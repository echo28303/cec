//! Pinned native verifier invocation. Only public files cross this boundary.
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::fd::AsRawFd,
    os::unix::fs::OpenOptionsExt,
    path::Path,
    process::{Child, ChildStdout, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

pub const DPOS_S01_OBSERVER_LOCK: &[u8] =
    include_bytes!("../../../artifacts/abci-observer-dpos-s01-lock.json");
pub const DPOS_S02_OBSERVER_LOCK: &[u8] =
    include_bytes!("../../../artifacts/abci-observer-dpos-s02-lock.json");

pub const DEFAULT_NATIVE_WAIT: Duration = Duration::from_secs(30 * 60);
pub const MAX_NATIVE_JSON_LINE: usize = 128 * 1024 * 1024;
const MAX_REPLAY_METADATA: usize = 128 * 1024;
const MAX_REPLAY_PAYLOAD: usize = 64 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    #[error("NATIVE_VERIFIER_IO")]
    Io(#[from] std::io::Error),
    #[error("NATIVE_VERIFIER_ENCODING")]
    Encoding(#[from] serde_json::Error),
    #[error("NATIVE_VERIFIER_REPLAY_PROTOCOL")]
    Protocol,
    #[error("NATIVE_VERIFIER_BINARY_PIN_MISMATCH")]
    BinaryPin,
    #[error("NATIVE_VERIFIER_INPUT_OR_OUTPUT_LIMIT")]
    Limit,
    #[error("NATIVE_VERIFIER_REJECTED")]
    Rejected,
    #[error("NATIVE_VERIFIER_INCOMPLETE_OUTPUT")]
    Incomplete,
    #[error("NATIVE_VERIFIER_CANCELLED")]
    Cancelled,
    #[error("NATIVE_VERIFIER_TIMEOUT")]
    Timeout,
    #[error("NATIVE_VERIFIER_PLATFORM_UNSUPPORTED")]
    Unsupported,
}

#[derive(Deserialize)]
struct BuildLock {
    schema: String,
    status: String,
    binary_sha256: String,
    engine_lock_sha256: String,
    replay_protocol: String,
}
#[derive(Deserialize)]
struct S06SubsetLock {
    #[serde(flatten)]
    build: BuildLock,
    capability: String,
}
impl S06SubsetLock {
    fn validate(&self) -> Result<(), NativeError> {
        self.build.validate()?;
        if self.capability != "cec-dpos-s06-known-subset-v1" {
            return Err(NativeError::BinaryPin);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct SwapsS04FixedFourLock {
    #[serde(flatten)]
    build: BuildLock,
    capability: String,
}
impl SwapsS04FixedFourLock {
    fn validate(&self) -> Result<(), NativeError> {
        self.build.validate()?;
        if self.capability != "cec-swaps-s04-fixed-four-v1" {
            return Err(NativeError::BinaryPin);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
struct SwapsS08TailLock {
    #[serde(flatten)]
    fixed_four: SwapsS04FixedFourLock,
    finalized_block_transport: String,
}
impl SwapsS08TailLock {
    fn validate(&self) -> Result<(), NativeError> {
        self.fixed_four.validate()?;
        if self.finalized_block_transport != "rpc-or-fixed-tail-blocks-v1" {
            return Err(NativeError::BinaryPin);
        }
        Ok(())
    }
}
/// Public build DATA only; original S08 enrollment and its lock remain exact.
pub fn swaps_s08_tail_build_lock() -> &'static [u8] {
    include_bytes!("../../../artifacts/abci-observer-swaps-s08-tail-lock.json")
}

impl BuildLock {
    fn validate(&self) -> Result<(), NativeError> {
        if self.schema != "cec-native-observer-build-v1"
            || self.replay_protocol != "cec-native-observer-frames-v2"
            || self.status != "VERIFIED_LOCAL_BUILD"
            || self.engine_lock_sha256
                != hex::encode(Sha256::digest(include_bytes!(
                    "../../../artifacts/abci-engine-lock.json"
                )))
        {
            return Err(NativeError::BinaryPin);
        }
        Ok(())
    }
}

/// Actual application reads of the pinned executable, distinct from history
/// files read by Go. Timings cover the measured open/metadata/read/hash check.
#[derive(Clone, Copy, Debug, Default)]
pub struct VerifierPinWork {
    pub files: u64,
    pub bytes: u64,
    pub elapsed_ns: u64,
}
pub fn check_control(cancel: &AtomicBool, deadline: Instant) -> Result<(), NativeError> {
    if cancel.load(Ordering::Acquire) {
        return Err(NativeError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(NativeError::Timeout);
    }
    Ok(())
}
// Linux poll/fcntl ABI, keeping the existing dependency graph unchanged.
#[repr(C)]
struct PollFd {
    fd: i32,
    events: i16,
    revents: i16,
}
const POLLIN: i16 = 1;
const POLLOUT: i16 = 4;
const POLLERR: i16 = 8;
const POLLHUP: i16 = 16;
const POLLNVAL: i16 = 32;
unsafe extern "C" {
    fn fcntl(fd: i32, command: i32, ...) -> i32;
    fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
}
fn nonblocking(fd: std::os::fd::RawFd) -> Result<(), NativeError> {
    if !cfg!(all(
        target_os = "linux",
        any(target_arch = "x86_64", target_arch = "aarch64")
    )) {
        return Err(NativeError::Unsupported);
    }
    let flags = unsafe { fcntl(fd, 3) };
    if flags < 0 || unsafe { fcntl(fd, 4, flags | 0x800) } < 0 {
        return Err(std::io::Error::last_os_error().into());
    }
    Ok(())
}
fn wait_ready(
    fd: std::os::fd::RawFd,
    events: i16,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<(), NativeError> {
    loop {
        check_control(cancel, deadline)?;
        let millis = deadline
            .saturating_duration_since(Instant::now())
            .as_millis()
            .clamp(1, 50) as i32;
        let mut descriptor = PollFd {
            fd,
            events,
            revents: 0,
        };
        let result = unsafe { poll(&mut descriptor, 1, millis) };
        if result < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() == std::io::ErrorKind::Interrupted {
                continue;
            }
            return Err(error.into());
        }
        if result > 0 {
            if descriptor.revents & POLLNVAL != 0 {
                return Err(std::io::Error::from(std::io::ErrorKind::BrokenPipe).into());
            }
            if descriptor.revents & (events | POLLHUP | POLLERR) != 0 {
                return Ok(());
            }
        }
    }
}
#[cfg(test)]
fn inspect_executable(
    binary: &Path,
    expected: &str,
    work: &mut VerifierPinWork,
) -> Result<File, NativeError> {
    inspect_executable_controlled(
        binary,
        expected,
        work,
        &AtomicBool::new(false),
        Instant::now() + DEFAULT_NATIVE_WAIT,
    )
}
fn inspect_executable_controlled(
    binary: &Path,
    expected: &str,
    work: &mut VerifierPinWork,
    cancel: &AtomicBool,
    deadline: Instant,
) -> Result<File, NativeError> {
    let started = Instant::now();
    let result = (|| {
        check_control(cancel, deadline)?;
        if !cfg!(all(
            target_os = "linux",
            any(target_arch = "x86_64", target_arch = "aarch64")
        )) {
            return Err(NativeError::Unsupported);
        }
        let mut executable = OpenOptions::new()
            .read(true)
            .custom_flags(0x800)
            .open(binary)?;
        work.files = work.files.checked_add(1).ok_or(NativeError::Limit)?;
        let metadata = executable.metadata()?;
        if !metadata.is_file() || metadata.len() > 256 * 1024 * 1024 {
            return Err(NativeError::Limit);
        }
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 64 * 1024];
        loop {
            check_control(cancel, deadline)?;
            let size = executable.read(&mut buffer)?;
            work.bytes = work
                .bytes
                .checked_add(size as u64)
                .ok_or(NativeError::Limit)?;
            if work.bytes > 256 * 1024 * 1024 {
                return Err(NativeError::Limit);
            }
            if size == 0 {
                break;
            }
            digest.update(&buffer[..size]);
        }
        if hex::encode(digest.finalize()) != expected {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    })();
    work.elapsed_ns = work
        .elapsed_ns
        .checked_add(u64::try_from(started.elapsed().as_nanos()).map_err(|_| NativeError::Limit)?)
        .ok_or(NativeError::Limit)?;
    result
}

// Two 1024-entry u64 decimal vectors need at most 2*1024*21 bytes.
// The bounded chain id, hashes and scalar context fit within another 4096.
const MAX_NATIVE_PREFIX_BYTES: usize = 64 * 1024;
const _: () = assert!(2 * 1024 * 21 + 4096 <= MAX_NATIVE_PREFIX_BYTES);

/// An inspected executable inode retained for one managed application startup.
/// Only this module can construct it; path replacement cannot change its FD.
enum ObserverExecution {
    Original,
    S06KnownSubset,
    SwapsS04FixedFour,
    SwapsS18,
    S07Evidence,
    S08Rotation,
    S08OperationalEntry,
    B01NativeLifecycle,
    B03AuthorityContinuity,
    B10Admission,
    B10OwnerAdmission,
    B10SupplyVestingAdmission,
    B10SupplyVestingF1Admission,
    B10ConditionalAdmission,
    B10SwapAdmission,
    B10IntegratedAdmission,
    B10LifetimeAdmission,
    B10RetainedAdmission,
    B10RetainedFrontierAdmission,
    B10A7LiveLocal,
    B10A8LiveLocal,
    DposS01Candidate,
    DposS02Candidate,
    B09Participation,
}
pub struct NativeExecutable {
    file: File,
    execution: ObserverExecution,
}
impl NativeExecutable {
    /// DEVELOPMENT evidence verification only. Old native execution pins stay intact.
    pub fn pin_s07_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s07-evidence-lock.json"),
        )
    }
    /// Fresh retirement input contract; historical S07 helper pins stay intact.
    pub fn pin_s08_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s08-retirement-lock.json"),
        )
    }
    /// Fresh original-key subset emergency-removal input contract.
    pub fn pin_emergency_removal_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s08-emergency-removal-lock.json"),
        )
    }
    pub fn pin_rotation_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s08-rotation-lock.json"),
        )
    }
    pub fn pin_rotation_removal_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s08-rotation-removal-lock.json"),
        )
    }
    pub fn pin_operational_entry_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-s08-operational-entry-lock.json"),
        )?;
        if !executable.operational_entry() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_native_lifecycle_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b01-native-lifecycle-lock.json"),
        )?;
        if !executable.native_lifecycle() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh B04 helper pin; the historical B03 executable/lock remain unchanged.
    pub fn pin_b04_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b04-lock.json"),
        )?;
        if !executable.authority_continuity() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh B06 helper pin; the historical B03 executable/lock remain unchanged.
    pub fn pin_b06_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b06-f1-lock.json"),
        )?;
        if !executable.authority_continuity() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh normal B10 helper. Historical and B09 diagnostic pins stay exact.
    pub fn pin_b10_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-lock.json"),
        )?;
        if !matches!(executable.execution, ObserverExecution::B10Admission) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Distinct P2 pin: never reuse the P1 lock after source-including changes.
    pub fn pin_b10_owner_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p2-lock.json"),
        )?;
        if !matches!(executable.execution, ObserverExecution::B10OwnerAdmission) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Distinct P3 normal pin; historical P1/P2 locks remain frozen.
    pub fn pin_b10_supply_vesting_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p3-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10SupplyVestingAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Exact fresh F1 pin; the original P3 role and lock remain frozen.
    pub fn pin_b10_supply_vesting_f1_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p3-f1-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10SupplyVestingF1Admission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Distinct P4 conditional role; historical helper pins remain frozen.
    pub fn pin_b10_conditional_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p4-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10ConditionalAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Distinct P5 native Swap role; historical helper pins remain frozen.
    pub fn pin_b10_swap_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p5-lock.json"),
        )?;
        if !matches!(executable.execution, ObserverExecution::B10SwapAdmission) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Current inactive configuration has a distinct normal helper capability.
    pub fn pin_b10_integrated_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p6-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10IntegratedAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Current inactive configuration has a distinct normal helper capability.
    pub fn pin_b10_lifetime_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-p7-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10LifetimeAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }

    pub fn pin_b10_retained_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-a1-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10RetainedAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh V2 state codecs use a separate immutable observer closure. The
    /// historical A1 binary/lock retain their original execution meaning.
    pub fn pin_b10_retained_frontier_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-a6-v2-lock.json"),
        )?;
        if !matches!(
            executable.execution,
            ObserverExecution::B10RetainedFrontierAdmission
        ) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_b10_a7_live_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-a7-lock.json"),
        )?;
        if !matches!(executable.execution, ObserverExecution::B10A7LiveLocal) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_b10_a8_live_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b10-a8-lock.json"),
        )?;
        if !matches!(executable.execution, ObserverExecution::B10A8LiveLocal) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_dpos_s01_candidate_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable =
            Self::pin_evidence_controlled(binary, cancel, deadline, DPOS_S01_OBSERVER_LOCK)?;
        if !matches!(executable.execution, ObserverExecution::DposS01Candidate) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_dpos_s02_candidate_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable =
            Self::pin_evidence_controlled(binary, cancel, deadline, DPOS_S02_OBSERVER_LOCK)?;
        if !matches!(executable.execution, ObserverExecution::DposS02Candidate) {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh B08 helper pin; the historical B03 executable/lock remain unchanged.
    pub fn pin_b08_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b08-lock.json"),
        )?;
        if !executable.authority_continuity() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Fresh B07 helper pin; the historical B03 executable/lock remain unchanged.
    pub fn pin_b07_local_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b07-lock.json"),
        )?;
        if !executable.authority_continuity() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    pub fn pin_authority_continuity_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-b03-authority-continuity-lock.json"),
        )?;
        if !executable.authority_continuity() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// Read-only B09 diagnostic role. Historical and live execution pins are
    /// unchanged; only the public participation loader selects this executable.
    pub fn pin_participation_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-participation-lock.json"),
        )
    }
    fn pin_evidence_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
        bytes: &[u8],
    ) -> Result<Self, NativeError> {
        #[derive(Deserialize)]
        struct EvidenceLock {
            #[serde(flatten)]
            build: BuildLock,
            capability: String,
        }
        let lock: EvidenceLock = serde_json::from_slice(bytes)?;
        lock.build.validate()?;
        let execution = match lock.capability.as_str() {
            "cec-swaps-s18-local-v1" => ObserverExecution::SwapsS18,
            "cec-dpos-s07-evidence-v1" => ObserverExecution::S07Evidence,
            "cec-dpos-s08-rotation-v1" => ObserverExecution::S08Rotation,
            "cec-dpos-s08-operational-entry-v1" => ObserverExecution::S08OperationalEntry,
            "cec-dpos-b01-native-lifecycle-v1" => ObserverExecution::B01NativeLifecycle,
            "cec-dpos-b03-authority-continuity-v1" => ObserverExecution::B03AuthorityContinuity,
            "cec-dpos-b10-admission-v1" => ObserverExecution::B10Admission,
            "cec-dpos-b10-owner-admission-v1" => ObserverExecution::B10OwnerAdmission,
            "cec-dpos-b10-supply-vesting-admission-v1" => {
                ObserverExecution::B10SupplyVestingAdmission
            }
            "cec-dpos-b10-supply-vesting-admission-f1-v1" => {
                ObserverExecution::B10SupplyVestingF1Admission
            }
            "cec-dpos-b10-conditional-admission-v1" => ObserverExecution::B10ConditionalAdmission,
            "cec-dpos-b10-swap-admission-v1" => ObserverExecution::B10SwapAdmission,
            "cec-dpos-b10-integrated-admission-v1" => ObserverExecution::B10IntegratedAdmission,
            "cec-dpos-b10-lifetime-admission-v1" => ObserverExecution::B10LifetimeAdmission,
            "cec-dpos-b10-retained-admission-v1" => ObserverExecution::B10RetainedAdmission,
            "cec-dpos-b10-retained-frontier-admission-v2" => {
                ObserverExecution::B10RetainedFrontierAdmission
            }
            "cec-dpos-b10-a7-live-local-v1" => ObserverExecution::B10A7LiveLocal,
            "cec-dpos-b10-a8-live-membership-v1" => ObserverExecution::B10A8LiveLocal,
            "cec-dpos-s01-candidate-v1" => ObserverExecution::DposS01Candidate,
            "cec-dpos-s02-candidate-v1" => ObserverExecution::DposS02Candidate,
            "cec-dpos-b09-participation-v1" => ObserverExecution::B09Participation,
            _ => return Err(NativeError::BinaryPin),
        };
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self { file, execution })
    }
    pub fn participation_binary_sha256() -> Result<String, NativeError> {
        let lock: BuildLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-participation-lock.json"
        ))?;
        lock.validate()?;
        Ok(lock.binary_sha256)
    }
    pub fn pin_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: BuildLock =
            serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::Original,
        })
    }
    pub fn pin_s06_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let lock: S06SubsetLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-s06-subset-lock.json"
        ))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::S06KnownSubset,
        })
    }
    pub fn pin_swaps_s04_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-swaps-s04-lock.json"
        ))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::SwapsS04FixedFour,
        })
    }
    /// Distinct S18 fixed-four verifier, including authenticated same-key power
    /// transitions. Historical S08 helpers and their locks remain untouched.
    pub fn pin_swaps_s18_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let executable = Self::pin_evidence_controlled(
            binary,
            cancel,
            deadline,
            include_bytes!("../../../artifacts/abci-observer-swaps-s18-lock.json"),
        )?;
        if !executable.swaps_s18() {
            return Err(NativeError::BinaryPin);
        }
        Ok(executable)
    }
    /// The same S18 verifier supports the exact initial public-file transport;
    /// the ABCI callback independently owns its height/root/context selection.
    pub fn pin_swaps_s18_initial_handshake_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_swaps_s18_controlled(binary, cancel, deadline)
    }
    pub fn swaps_s18(&self) -> bool {
        matches!(self.execution, ObserverExecution::SwapsS18)
    }
    /// S08 selects a separate record for the unchanged fixed-four observer
    /// executable. Native admission still verifies its distinct S08 permit.
    pub fn pin_swaps_s08_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-swaps-s08-lock.json"
        ))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::SwapsS04FixedFour,
        })
    }
    /// Qualified tail reader, appointed only after the original genesis has
    /// been checked and a typed operational-tail permit is attached.
    pub fn pin_swaps_s08_tail_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: SwapsS08TailLock = serde_json::from_slice(swaps_s08_tail_build_lock())?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.fixed_four.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::SwapsS04FixedFour,
        })
    }
    /// Supplemental S09 H1 public-file inspector. This pins executable
    /// capability only; the S09 callback owns the exact root/height/context.
    /// No S08 extension, tail permit or replacement authority is selected.
    pub fn pin_swaps_s09_initial_handshake_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: SwapsS08TailLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-swaps-s08-tail-lock.json"
        ))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.fixed_four.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::SwapsS04FixedFour,
        })
    }
    /// S09 reuses the reviewed complete fixed-four observer executable; its
    /// profile, genesis, exact root and effect permit remain independently checked.
    pub fn pin_swaps_s09_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        Self::pin_swaps_s07_controlled(binary, cancel, deadline)
    }
    pub fn pin_swaps_s07_controlled(
        binary: &Path,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(include_bytes!(
            "../../../artifacts/abci-observer-swaps-s07-lock.json"
        ))?;
        lock.validate()?;
        let mut work = VerifierPinWork::default();
        let file = inspect_executable_controlled(
            binary,
            &lock.build.binary_sha256,
            &mut work,
            &cancel,
            deadline,
        )?;
        Ok(Self {
            file,
            execution: ObserverExecution::SwapsS04FixedFour,
        })
    }
    pub fn s06_subset(&self) -> bool {
        matches!(self.execution, ObserverExecution::S06KnownSubset)
    }
    pub fn rotation(&self) -> bool {
        matches!(self.execution, ObserverExecution::S08Rotation)
    }
    pub fn operational_entry(&self) -> bool {
        matches!(self.execution, ObserverExecution::S08OperationalEntry)
    }
    pub fn native_lifecycle(&self) -> bool {
        matches!(self.execution, ObserverExecution::B01NativeLifecycle)
    }
    pub fn authority_continuity(&self) -> bool {
        matches!(
            self.execution,
            ObserverExecution::B03AuthorityContinuity
                | ObserverExecution::B10Admission
                | ObserverExecution::B10OwnerAdmission
                | ObserverExecution::B10SupplyVestingAdmission
                | ObserverExecution::B10SupplyVestingF1Admission
                | ObserverExecution::B10ConditionalAdmission
                | ObserverExecution::B10SwapAdmission
                | ObserverExecution::B10IntegratedAdmission
                | ObserverExecution::B10LifetimeAdmission
                | ObserverExecution::B10RetainedAdmission
                | ObserverExecution::B10RetainedFrontierAdmission
                | ObserverExecution::B10A7LiveLocal
                | ObserverExecution::B10A8LiveLocal
                | ObserverExecution::DposS01Candidate
                | ObserverExecution::DposS02Candidate
                | ObserverExecution::B09Participation
        )
    }
    pub fn participation(&self) -> bool {
        matches!(self.execution, ObserverExecution::B09Participation)
    }
    pub fn operational_native(&self) -> bool {
        !self.participation()
            && (self.operational_entry() || self.native_lifecycle() || self.authority_continuity())
    }
    pub fn evidence_history(&self) -> bool {
        self.s07_evidence()
            || self.rotation()
            || self.operational_native()
            || self.participation()
            || self.swaps_s18()
    }
    pub fn s07_evidence(&self) -> bool {
        matches!(self.execution, ObserverExecution::S07Evidence)
    }
}

pub struct NativeProcess {
    child: Child,
    output: BufReader<ChildStdout>,
    // Execute the inspected open file through procfs, so replacing the original
    // path after hashing cannot substitute a different verifier executable.
    _executable: File,
    completed: bool,
    pin_work: VerifierPinWork,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
}

impl NativeProcess {
    pub fn spawn(binary: &Path, arguments: &[&std::ffi::OsStr]) -> Result<Self, NativeError> {
        Self::spawn_with_prefix(binary, arguments, None)
    }

    /// Only the observer supplies this bounded public native continuation.
    pub fn spawn_with_prefix(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
    ) -> Result<Self, NativeError> {
        let mut work = VerifierPinWork::default();
        Self::spawn_accounted(binary, arguments, prefix, &mut work)
    }
    pub fn spawn_accounted(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
        work: &mut VerifierPinWork,
    ) -> Result<Self, NativeError> {
        Self::spawn_controlled(
            binary,
            arguments,
            prefix,
            work,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + DEFAULT_NATIVE_WAIT,
        )
    }
    pub fn spawn_controlled(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
        work: &mut VerifierPinWork,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        if prefix.is_some_and(|bytes| bytes.len() > MAX_NATIVE_PREFIX_BYTES) {
            return Err(NativeError::Limit);
        }
        let lock: BuildLock =
            serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))?;
        lock.validate()?;
        let executable =
            inspect_executable_controlled(binary, &lock.binary_sha256, work, &cancel, deadline)?;
        Self::spawn_inspected(executable, arguments, prefix, *work, cancel, deadline)
    }
    /// Reuse the startup-validated open inode. Current input, cancellation and
    /// deadlines remain checked for every child; no path is reopened here.
    pub fn spawn_pinned(
        executable: &NativeExecutable,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        if prefix.is_some_and(|bytes| bytes.len() > MAX_NATIVE_PREFIX_BYTES) {
            return Err(NativeError::Limit);
        }
        // Diagnostic callers use canonical separate arguments. Reject Go's
        // single-hyphen and --boolean=value spellings so neither can evade
        // the live-mode boundary.
        if executable.participation()
            && arguments.iter().any(|argument| {
                argument.to_str().is_some_and(|value| {
                    value.starts_with('-') && (!value.starts_with("--") || value.contains('='))
                })
            })
        {
            return Err(NativeError::Protocol);
        }
        let live_evidence = arguments
            .iter()
            .any(|a| *a == std::ffi::OsStr::new("--verify-finalized-evidence"));
        if live_evidence && !(executable.s07_evidence() || executable.operational_native()) {
            return Err(NativeError::Protocol);
        }
        if (executable.rotation() || executable.participation())
            && arguments.iter().any(|a| {
                *a == std::ffi::OsStr::new("--inspect-finalized-block")
                    || *a == std::ffi::OsStr::new("--verify-finalized-evidence")
            })
        {
            return Err(NativeError::Protocol);
        }
        if executable.evidence_history()
            && !arguments.iter().any(|a| {
                [
                    "--verify-evidence",
                    "--verify-finalized-evidence",
                    "--inspect-finalized-block",
                    "--inspect-genesis",
                    "--inspect-prefix",
                    "--stream-v2",
                ]
                .iter()
                .any(|allowed| *a == std::ffi::OsStr::new(allowed))
            })
        {
            return Err(NativeError::Protocol);
        }
        if matches!(
            executable.execution,
            ObserverExecution::SwapsS04FixedFour | ObserverExecution::SwapsS18
        ) && arguments
            .iter()
            .any(|argument| *argument == std::ffi::OsStr::new("--s06-known-subset"))
        {
            return Err(NativeError::Protocol);
        }
        let mut selected_arguments = arguments.to_vec();
        if executable.swaps_s18() {
            selected_arguments.push(std::ffi::OsStr::new("--cec-swaps-s18"));
        }
        if matches!(executable.execution, ObserverExecution::B10A7LiveLocal) {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-b10-a7-live-local"));
        } else if matches!(executable.execution, ObserverExecution::B10A8LiveLocal) {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-b10-a8-live-membership"));
        } else if matches!(executable.execution, ObserverExecution::DposS01Candidate) {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-s01-candidate"));
        } else if matches!(executable.execution, ObserverExecution::DposS02Candidate) {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-s02-candidate"));
        } else if executable.authority_continuity() {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-b03-authority-continuity"));
        }
        if executable.native_lifecycle() {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-b01-native-lifecycle"));
        } else if executable.operational_entry() {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-s08-operational-entry"));
        } else if executable.rotation() {
            selected_arguments.push(std::ffi::OsStr::new("--cec-dpos-s08-rotation"));
        } else if executable.s06_subset() || executable.s07_evidence() {
            selected_arguments.push(std::ffi::OsStr::new("--s06-known-subset"));
        }
        Self::spawn_inspected(
            executable.file.try_clone()?,
            &selected_arguments,
            prefix,
            VerifierPinWork::default(),
            cancel,
            deadline,
        )
    }
    fn spawn_inspected(
        executable: File,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
        work: VerifierPinWork,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        let path = format!("/proc/self/fd/{}", executable.as_raw_fd());
        let mut child = Command::new(path)
            .args(arguments)
            .stdin(if prefix.is_some() {
                Stdio::piped()
            } else {
                Stdio::null()
            })
            .stdout(Stdio::piped())
            // Decoder and filesystem diagnostics may include caller-supplied
            // bytes or paths. Expose only our typed, fixed errors and status.
            .stderr(Stdio::null())
            .env("GOMAXPROCS", "2")
            .spawn()?;
        let stdout = match child.stdout.take() {
            Some(stdout) => stdout,
            None => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(NativeError::Incomplete);
            }
        };
        let output = BufReader::new(stdout);
        let mut process = Self {
            child,
            output,
            _executable: executable,
            completed: false,
            pin_work: work,
            cancel,
            deadline,
        };
        nonblocking(process.output.get_ref().as_raw_fd())?;
        if let Some(bytes) = prefix {
            // Closing stdin completes the bounded single-record input. The Go
            // helper reads it before producing output; failure drops/reaps child.
            let mut input = process.child.stdin.take().ok_or(NativeError::Incomplete)?;
            nonblocking(input.as_raw_fd())?;
            let mut offset = 0;
            while offset < bytes.len() {
                check_control(&process.cancel, process.deadline)?;
                match input.write(&bytes[offset..]) {
                    Ok(0) => return Err(std::io::Error::from(std::io::ErrorKind::WriteZero).into()),
                    Ok(size) => offset += size,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => wait_ready(
                        input.as_raw_fd(),
                        POLLOUT,
                        &process.cancel,
                        process.deadline,
                    )?,
                    Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(error) => return Err(error.into()),
                }
            }
        }
        Ok(process)
    }

    pub fn pin_work(&self) -> VerifierPinWork {
        self.pin_work
    }

    /// Bounded exact reads retain the same nonblocking process owner and
    /// absolute control budget as inspection line reads. Never read a whole
    /// block frame merely to decode it into a second set of entry buffers.
    fn exact(&mut self, mut bytes: &mut [u8]) -> Result<(), NativeError> {
        while !bytes.is_empty() {
            check_control(&self.cancel, self.deadline)?;
            let chunk = bytes.len().min(64 * 1024);
            match self.output.read(&mut bytes[..chunk]) {
                Ok(0) => return Err(NativeError::Incomplete),
                Ok(n) => bytes = &mut bytes[n..],
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_ready(
                        self.output.get_ref().as_raw_fd(),
                        POLLIN,
                        &self.cancel,
                        self.deadline,
                    )?;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        check_control(&self.cancel, self.deadline)
    }
    pub fn frame(&mut self, kind: u8) -> Result<NativeFrame<'_>, NativeError> {
        let mut header = [0; 16];
        self.exact(&mut header)?;
        if &header[..8] != b"CECOBS2\0"
            || !(1..=3).contains(&kind)
            || header[8] != kind
            || header[9..12] != [0; 3]
        {
            return Err(NativeError::Protocol);
        }
        let remaining = u32::from_be_bytes(header[12..].try_into().unwrap()) as usize;
        let maximum = if kind == 2 {
            MAX_REPLAY_PAYLOAD
        } else {
            MAX_REPLAY_METADATA
        };
        if remaining > maximum {
            return Err(NativeError::Limit);
        }
        Ok(NativeFrame {
            process: self,
            remaining,
            kind,
        })
    }
    pub fn frame_json<T: serde::de::DeserializeOwned>(
        &mut self,
        kind: u8,
    ) -> Result<T, NativeError> {
        let mut frame = self.frame(kind)?;
        if kind == 2 {
            return Err(NativeError::Protocol);
        }
        let length = frame.remaining;
        let value = frame.json(length)?;
        frame.end()?;
        Ok(value)
    }
    pub fn line<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, NativeError> {
        let mut bytes = Vec::new();
        loop {
            check_control(&self.cancel, self.deadline)?;
            let buffer = match self.output.fill_buf() {
                Ok([]) => return Err(NativeError::Incomplete),
                Ok(buffer) => buffer,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    wait_ready(
                        self.output.get_ref().as_raw_fd(),
                        POLLIN,
                        &self.cancel,
                        self.deadline,
                    )?;
                    continue;
                }
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error) => return Err(error.into()),
            };
            let newline = buffer.iter().position(|byte| *byte == b'\n');
            let count = newline
                .map_or(buffer.len(), |index| index + 1)
                .min(MAX_NATIVE_JSON_LINE + 1 - bytes.len());
            bytes.extend_from_slice(&buffer[..count]);
            self.output.consume(count);
            if bytes.len() > MAX_NATIVE_JSON_LINE {
                return Err(NativeError::Limit);
            }
            if bytes.last() == Some(&b'\n') {
                break;
            }
        }
        Ok(serde_json::from_slice(&bytes)?)
    }
    pub fn finish(mut self) -> Result<(), NativeError> {
        let mut extra = [0u8; 1];
        loop {
            check_control(&self.cancel, self.deadline)?;
            match self.output.read(&mut extra) {
                Ok(0) => break,
                Ok(_) => return Err(NativeError::Incomplete),
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => wait_ready(
                    self.output.get_ref().as_raw_fd(),
                    POLLIN,
                    &self.cancel,
                    self.deadline,
                )?,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => {}
                Err(error) => return Err(error.into()),
            }
        }
        let status = loop {
            check_control(&self.cancel, self.deadline)?;
            if let Some(status) = self.child.try_wait()? {
                break status;
            }
            thread::sleep(
                self.deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_millis(20)),
            );
        };
        self.completed = true;
        if !status.success() {
            return Err(NativeError::Rejected);
        }
        Ok(())
    }
}

/// A finite borrowed frame, never a verification or completion capability.
/// Dropping an incomplete frame cannot bypass its parent's eventual EOF check.
pub struct NativeFrame<'a> {
    process: &'a mut NativeProcess,
    remaining: usize,
    kind: u8,
}
impl NativeFrame<'_> {
    fn take(&mut self, bytes: &mut [u8]) -> Result<(), NativeError> {
        self.remaining = self
            .remaining
            .checked_sub(bytes.len())
            .ok_or(NativeError::Protocol)?;
        self.process.exact(bytes)
    }
    fn integer(&mut self) -> Result<usize, NativeError> {
        let mut bytes = [0; 4];
        self.take(&mut bytes)?;
        Ok(u32::from_be_bytes(bytes) as usize)
    }
    fn json<T: serde::de::DeserializeOwned>(&mut self, length: usize) -> Result<T, NativeError> {
        if length > MAX_REPLAY_METADATA || length > self.remaining {
            return Err(NativeError::Limit);
        }
        let mut bytes = vec![0; length];
        self.take(&mut bytes)?;
        let value = serde_json::from_slice(&bytes)?;
        check_control(&self.process.cancel, self.process.deadline)?;
        Ok(value)
    }
    pub fn metadata<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, NativeError> {
        if self.kind != 2 {
            return Err(NativeError::Protocol);
        }
        let length = self.integer()?;
        if self.remaining < 4 || length > self.remaining - 4 {
            return Err(NativeError::Protocol);
        }
        self.json(length)
    }
    pub fn entries(
        mut self,
        maximum_count: usize,
        maximum_bytes: usize,
    ) -> Result<(Vec<Vec<u8>>, usize), NativeError> {
        let count = self.integer()?;
        if count > maximum_count || count > self.remaining / 4 {
            return Err(NativeError::Limit);
        }
        let mut entries = Vec::with_capacity(count);
        let mut total = 0usize;
        for _ in 0..count {
            let length = self.integer()?;
            total = total
                .checked_add(length)
                .filter(|n| *n <= maximum_bytes)
                .ok_or(NativeError::Limit)?;
            if length > self.remaining {
                return Err(NativeError::Protocol);
            }
            let mut entry = vec![0; length];
            self.take(&mut entry)?;
            entries.push(entry);
        }
        self.end()?;
        Ok((entries, total))
    }
    fn end(self) -> Result<(), NativeError> {
        if self.remaining != 0 {
            return Err(NativeError::Protocol);
        }
        check_control(&self.process.cancel, self.process.deadline)
    }
}

impl Drop for NativeProcess {
    fn drop(&mut self) {
        if !self.completed {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn swaps_s18_observer_keeps_historical_pins_and_fixed_cohort_mode() {
        let raw = include_bytes!("../../../artifacts/abci-observer-swaps-s18-lock.json");
        let lock: BuildLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        let fields: serde_json::Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(fields["capability"], "cec-swaps-s18-local-v1");
        for historical in [
            include_bytes!("../../../artifacts/abci-observer-swaps-s08-lock.json").as_slice(),
            include_bytes!("../../../artifacts/abci-observer-swaps-s08-tail-lock.json").as_slice(),
        ] {
            let old: BuildLock = serde_json::from_slice(historical).unwrap();
            assert_ne!(lock.binary_sha256, old.binary_sha256);
            assert!(
                serde_json::from_slice::<SwapsS04FixedFourLock>(raw)
                    .unwrap()
                    .validate()
                    .is_err()
            );
        }
        assert!(matches!(
            NativeExecutable::pin_swaps_s18_controlled(
                Path::new("/bin/true"),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(NativeError::BinaryPin)
        ));
        let selected = NativeExecutable {
            file: File::open("/bin/true").unwrap(),
            execution: ObserverExecution::SwapsS18,
        };
        assert!(selected.swaps_s18());
        assert!(!selected.operational_native());
        assert!(!selected.s06_subset());
        assert!(matches!(
            NativeProcess::spawn_pinned(
                &selected,
                &[std::ffi::OsStr::new("--s06-known-subset")],
                None,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(NativeError::Protocol)
        ));
    }
    #[test]
    fn swaps_s09_initial_handshake_requires_supplemental_file_transport_pin() {
        let raw = include_bytes!("../../../artifacts/abci-observer-swaps-s08-tail-lock.json");
        let lock: SwapsS08TailLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        assert_eq!(
            lock.fixed_four.build.binary_sha256,
            "908a87e42a514550319d8b56f14801faec15cc7322cb1654e6858aaa535f6f47"
        );
        assert!(
            serde_json::from_slice::<SwapsS08TailLock>(include_bytes!(
                "../../../artifacts/abci-observer-swaps-s07-lock.json"
            ))
            .is_err()
        );
        let mut crossed: SwapsS08TailLock = serde_json::from_slice(raw).unwrap();
        crossed.finalized_block_transport = "rpc-only".into();
        assert!(crossed.validate().is_err());
        assert!(matches!(
            NativeExecutable::pin_swaps_s09_initial_handshake_controlled(
                Path::new("/bin/true"),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(NativeError::BinaryPin)
        ));
    }
    #[test]
    fn swaps_s08_tail_observer_keeps_original_lock_and_requires_reviewed_transport() {
        let raw = swaps_s08_tail_build_lock();
        let lock: SwapsS08TailLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        let original = include_bytes!("../../../artifacts/abci-observer-swaps-s08-lock.json");
        let old: SwapsS04FixedFourLock = serde_json::from_slice(original).unwrap();
        old.validate().unwrap();
        assert_ne!(lock.fixed_four.build.binary_sha256, old.build.binary_sha256);
        assert!(serde_json::from_slice::<SwapsS08TailLock>(original).is_err());
        let mut crossed: SwapsS08TailLock = serde_json::from_slice(raw).unwrap();
        crossed.finalized_block_transport = "unchecked-files".into();
        assert!(crossed.validate().is_err());
        assert!(matches!(
            NativeExecutable::pin_swaps_s08_tail_controlled(
                Path::new("/bin/true"),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1)
            ),
            Err(NativeError::BinaryPin)
        ));
    }
    #[test]
    fn swaps_s08_observer_uses_reviewed_fixed_four_record() {
        let raw = include_bytes!("../../../artifacts/abci-observer-swaps-s08-lock.json");
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        for historical in [
            include_bytes!("../../../artifacts/abci-observer-swaps-s04-lock.json").as_slice(),
            include_bytes!("../../../artifacts/abci-observer-swaps-s06-lock.json").as_slice(),
        ] {
            let old: SwapsS04FixedFourLock = serde_json::from_slice(historical).unwrap();
            old.validate().unwrap();
            assert_ne!(lock.build.binary_sha256, old.build.binary_sha256);
        }
        for change in 0..4 {
            let mut wrong: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
            match change {
                0 => wrong.build.replay_protocol = "unknown".into(),
                1 => wrong.capability = "cec-dpos-s06-known-subset-v1".into(),
                2 => wrong.build.engine_lock_sha256 = "00".repeat(32),
                _ => wrong.build.status = "UNVERIFIED".into(),
            }
            assert!(wrong.validate().is_err());
        }
        assert!(matches!(
            NativeExecutable::pin_swaps_s08_controlled(
                Path::new("/bin/true"),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(NativeError::BinaryPin)
        ));
        // The shared fixed-four mode must still refuse subset replay.
        let selected = NativeExecutable {
            file: File::open("/dev/null").unwrap(),
            execution: ObserverExecution::SwapsS04FixedFour,
        };
        assert!(!selected.s06_subset());
        assert!(!selected.s07_evidence());
        assert!(matches!(
            NativeProcess::spawn_pinned(
                &selected,
                &[std::ffi::OsStr::new("--s06-known-subset")],
                None,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(NativeError::Protocol)
        ));
    }
    #[test]
    fn swaps_s07_observer_uses_distinct_build_pin_and_fixed_four_mode() {
        let raw = include_bytes!("../../../artifacts/abci-observer-swaps-s07-lock.json");
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        for historical in [
            include_bytes!("../../../artifacts/abci-observer-swaps-s04-lock.json").as_slice(),
            include_bytes!("../../../artifacts/abci-observer-swaps-s06-lock.json").as_slice(),
        ] {
            let old: SwapsS04FixedFourLock = serde_json::from_slice(historical).unwrap();
            old.validate().unwrap();
            assert_ne!(lock.build.binary_sha256, old.build.binary_sha256);
        }
        for change in 0..4 {
            let mut wrong: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
            match change {
                0 => wrong.build.replay_protocol = "unknown".into(),
                1 => wrong.capability = "cec-dpos-s06-known-subset-v1".into(),
                2 => wrong.build.engine_lock_sha256 = "00".repeat(32),
                _ => wrong.build.status = "UNVERIFIED".into(),
            }
            assert!(wrong.validate().is_err());
        }
        assert!(matches!(
            NativeExecutable::pin_swaps_s07_controlled(
                Path::new("/bin/true"),
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(NativeError::BinaryPin)
        ));
        // The shared fixed-four mode must still refuse subset replay.
        let selected = NativeExecutable {
            file: File::open("/dev/null").unwrap(),
            execution: ObserverExecution::SwapsS04FixedFour,
        };
        assert!(!selected.s06_subset());
        assert!(!selected.s07_evidence());
        assert!(matches!(
            NativeProcess::spawn_pinned(
                &selected,
                &[std::ffi::OsStr::new("--s06-known-subset")],
                None,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(NativeError::Protocol)
        ));
    }
    #[test]
    fn swaps_s04_observer_lock_refuses_wrong_mode_and_keeps_fixed_four() {
        let raw = include_bytes!("../../../artifacts/abci-observer-swaps-s04-lock.json");
        let lock: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        for change in 0..4 {
            let mut wrong: SwapsS04FixedFourLock = serde_json::from_slice(raw).unwrap();
            match change {
                0 => wrong.build.replay_protocol = "unknown".into(),
                1 => wrong.capability = "cec-dpos-s06-known-subset-v1".into(),
                2 => wrong.build.engine_lock_sha256 = "00".repeat(32),
                _ => wrong.build.status = "UNVERIFIED".into(),
            }
            assert!(wrong.validate().is_err());
        }
        let selected = NativeExecutable {
            file: File::open("/dev/null").unwrap(),
            execution: ObserverExecution::SwapsS04FixedFour,
        };
        assert!(!selected.s06_subset());
        assert!(matches!(
            NativeProcess::spawn_pinned(
                &selected,
                &[std::ffi::OsStr::new("--s06-known-subset")],
                None,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(1),
            ),
            Err(NativeError::Protocol)
        ));
    }
    #[test]
    fn s06_subset_lock_requires_reviewed_mode_and_engine_binding() {
        let raw = include_bytes!("../../../artifacts/abci-observer-s06-subset-lock.json");
        let lock: S06SubsetLock = serde_json::from_slice(raw).unwrap();
        lock.validate().unwrap();
        for change in 0..4 {
            let mut wrong: S06SubsetLock = serde_json::from_slice(raw).unwrap();
            match change {
                0 => wrong.build.replay_protocol = "unknown".into(),
                1 => wrong.capability.push('x'),
                2 => wrong.build.engine_lock_sha256 = "00".repeat(32),
                _ => wrong.build.status = "UNVERIFIED".into(),
            }
            assert!(wrong.validate().is_err());
        }
    }
    use std::sync::atomic::AtomicU64;
    mod frames {
        use super::*;
        include!("native_frames_tests.rs");
    }
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    /// IO-only owned child, never a verified helper or replay capability.
    fn child(command: &str, cancel: Arc<AtomicBool>, wait: Duration) -> NativeProcess {
        let mut child = Command::new("/bin/sh")
            .arg("-c")
            .arg(command)
            .stdin(Stdio::null())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .expect("owned test child");
        let output = BufReader::new(child.stdout.take().expect("owned stdout"));
        nonblocking(output.get_ref().as_raw_fd()).expect("nonblocking test pipe");
        NativeProcess {
            child,
            output,
            _executable: File::open("/dev/null").expect("IO-only fixture"),
            completed: false,
            pin_work: VerifierPinWork::default(),
            cancel,
            deadline: Instant::now() + wait,
        }
    }
    fn reaped(pid: u32) {
        assert!(
            !Path::new(&format!("/proc/{pid}")).exists(),
            "owned child was not reaped"
        );
    }
    #[test]
    fn stuck_output_times_out_and_owned_child_is_reaped() {
        let mut process = child(
            "exec sleep 30",
            Arc::new(AtomicBool::new(false)),
            Duration::from_millis(80),
        );
        let pid = process.child.id();
        let started = Instant::now();
        assert!(matches!(
            process.line::<serde_json::Value>(),
            Err(NativeError::Timeout)
        ));
        drop(process);
        assert!(started.elapsed() < Duration::from_secs(2));
        reaped(pid);
    }
    #[test]
    fn cancellation_interrupts_wait_and_reaps_owned_child() {
        let cancel = Arc::new(AtomicBool::new(false));
        let mut process = child("exec sleep 30", cancel.clone(), Duration::from_secs(5));
        let pid = process.child.id();
        let interrupt = thread::spawn(move || {
            thread::sleep(Duration::from_millis(30));
            cancel.store(true, Ordering::Release);
        });
        assert!(matches!(
            process.line::<serde_json::Value>(),
            Err(NativeError::Cancelled)
        ));
        drop(process);
        interrupt.join().expect("fixture cancellation");
        reaped(pid);
    }
    #[test]
    fn valid_line_does_not_replace_eof_and_successful_exit() {
        let mut process = child(
            "printf '{}\\n'; exec sleep 30",
            Arc::new(AtomicBool::new(false)),
            Duration::from_millis(100),
        );
        let pid = process.child.id();
        assert!(process.line::<serde_json::Value>().is_ok());
        assert!(matches!(process.finish(), Err(NativeError::Timeout)));
        reaped(pid);
        let mut extra = child(
            "printf '{}\\n{}\\n'",
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(2),
        );
        let pid = extra.child.id();
        assert!(extra.line::<serde_json::Value>().is_ok());
        assert!(matches!(extra.finish(), Err(NativeError::Incomplete)));
        reaped(pid);
        let mut failed = child(
            "printf '{}\\n'; exit 7",
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(2),
        );
        assert!(failed.line::<serde_json::Value>().is_ok());
        assert!(matches!(failed.finish(), Err(NativeError::Rejected)));
    }
    #[test]
    fn truncated_line_is_not_a_completed_native_record() {
        let mut process = child(
            "printf '{}'",
            Arc::new(AtomicBool::new(false)),
            Duration::from_secs(2),
        );
        let pid = process.child.id();
        assert!(matches!(
            process.line::<serde_json::Value>(),
            Err(NativeError::Incomplete)
        ));
        drop(process);
        reaped(pid);
    }
    #[test]
    fn pin_counts_actual_bytes_even_when_hash_refuses() {
        let path = std::env::temp_dir().join(format!(
            "cec-pin-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        let bytes = b"public pin counter fixture";
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&path)
            .expect("new public fixture");
        file.write_all(bytes).expect("fixture write");
        drop(file);
        let mut work = VerifierPinWork::default();
        assert!(matches!(
            inspect_executable(&path, &"00".repeat(32), &mut work),
            Err(NativeError::BinaryPin)
        ));
        assert_eq!(work.files, 1);
        assert_eq!(work.bytes, bytes.len() as u64);
        let mut work = VerifierPinWork::default();
        let file = inspect_executable(&path, &hex::encode(Sha256::digest(bytes)), &mut work)
            .expect("matching actual pin");
        assert_eq!(work.files, 1);
        assert_eq!(work.bytes, bytes.len() as u64);
        drop(file);
        std::fs::remove_file(&path).expect("owned public fixture cleanup");
    }
    #[test]
    fn pinned_child_reuses_open_inode_after_path_replacement() {
        let directory = std::env::temp_dir().join(format!(
            "cec-pin-spawn-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&directory).unwrap();
        let path = directory.join("helper");
        let replacement = directory.join("replacement");
        std::fs::copy("/bin/echo", &path).unwrap();
        let raw = std::fs::read(&path).unwrap();
        let mut work = VerifierPinWork::default();
        // This is an owned IO-only executable fixture, never a replay verifier.
        let executable = NativeExecutable {
            file: inspect_executable(&path, &hex::encode(Sha256::digest(&raw)), &mut work).unwrap(),
            execution: ObserverExecution::Original,
        };
        std::fs::copy("/bin/false", &replacement).unwrap();
        std::fs::rename(&replacement, &path).unwrap();
        for _ in 0..2 {
            let mut child = NativeProcess::spawn_pinned(
                &executable,
                &[std::ffi::OsStr::new("\"same inode\"")],
                None,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(2),
            )
            .unwrap();
            assert_eq!(child.pin_work().files, 0);
            assert_eq!(child.line::<String>().unwrap(), "same inode");
            child.finish().unwrap();
        }
        assert_eq!(work.files, 1);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
