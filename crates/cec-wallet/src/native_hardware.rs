//! Native Linux USB-HID, Client-PIN-verified hmac-secret vault factor.
//!
//! No provider handle crosses a thread. Cancellation revokes the result immediately;
//! an outstanding CTAP call finishes within its finite I/O budget before join/free.
//! Enrollment is an irreversible device effect: callers must admit the exact native
//! method action before starting it. This module never retries PIN or makeCredential.
use hkdf::Hkdf;
use rand_core::{OsRng, RngCore};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    io::Write,
    os::fd::AsRawFd,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::JoinHandle,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod ffi;

pub const RP: &str = "cec-wallet-local.dev.invalid";
pub const MAX_CREDENTIAL_ID: usize = 1024;
// Canonical fixed fields plus bounded credential ID; RP length is part of this format.
pub const MAX_DESCRIPTOR_BYTES: usize =
    8 + 8 + 32 + 16 + 32 + 32 + 32 + RP.len() + 2 + MAX_CREDENTIAL_ID + 64;
pub const IO_BUDGET: Duration = Duration::from_secs(30);
pub const MAX_OPERATION: Duration = Duration::from_secs(120);
static CEREMONY: std::sync::Mutex<()> = std::sync::Mutex::new(());
const MAGIC: &[u8; 8] = b"CECHW001";
// local unlock, libfido2 hmac-secret v1, HKDF v1, USB HID,
// non-discoverable ES256, UP required, existing Client PIN UV required.
const PROFILE: [u8; 8] = [1, 1, 1, 1, 1, 1, 1, 1];

pub type Result<T> = std::result::Result<T, Error>;

/// Redacted registration phase. These enums never contain device response bytes.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentStage {
    MakeCredential,
    ResponseContext,
    AuthenticatorData,
    CeremonyChallenge,
    AttestationFormat,
    AttestationVerification,
    CredentialMetadata,
    DescriptorEncoding,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum EnrollmentCause {
    PinInvalid,
    PinBlocked,
    PinPrerequisite,
    Denied,
    Cancelled,
    Deadline,
    IoTimeout,
    Io,
    Unsupported,
    WrongContext,
    VerificationRejected,
    MalformedResponse,
    Unavailable,
    Unknown,
}

/// Local prompt rejection, before any PIN is submitted to the authenticator.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinInputProblem {
    Empty,
    InvalidUtf8,
    TooLong,
}
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum Error {
    #[error("native security-key provider unavailable")]
    Unavailable,
    #[error("security key absent or inaccessible")]
    Absent,
    #[error("unsupported security-key capability or profile")]
    Unsupported,
    #[error("security key needs an existing configured Client PIN")]
    PinPrerequisite,
    #[error("security-key PIN input rejected locally ({problem:?}); no PIN was submitted")]
    PinInput { problem: PinInputProblem },
    #[error("security-key assertion PIN prerequisite refused (CTAP status {status})")]
    AssertionPinPrerequisite { status: i32 },
    #[error("security-key PIN rejected; no retry was attempted")]
    PinInvalid,
    #[error("security-key PIN blocked")]
    PinBlocked,
    #[error("security-key interaction denied")]
    Denied,
    #[error("security-key interaction cancelled")]
    Cancelled,
    #[error("security-key operation deadline exceeded")]
    Deadline,
    #[error("security-key I/O failed")]
    Io,
    #[error("wrong security-key credential or assertion context")]
    WrongCredential,
    #[error("malformed security-key secret")]
    MalformedSecret,
    #[error("invalid or unsupported hardware descriptor")]
    Descriptor,
    #[error("stale hardware operation context")]
    StaleContext,
    #[error("native PIN terminal unavailable")]
    PromptUnavailable,
    #[error("credential creation may have occurred; do not reenroll automatically")]
    EnrollmentUncertain,
    #[error(
        "credential creation uncertain at {stage:?} ({cause:?}, status {status:?}); do not reenroll automatically"
    )]
    EnrollmentUncertainDetails {
        stage: EnrollmentStage,
        cause: EnrollmentCause,
        /// A libfido2/CTAP return code only. Never response bytes or a PIN.
        status: Option<i32>,
    },
}

impl Error {
    pub(crate) fn enrollment_uncertain(self, stage: EnrollmentStage, status: Option<i32>) -> Self {
        let cause = match self {
            Self::PinInvalid => EnrollmentCause::PinInvalid,
            Self::PinBlocked => EnrollmentCause::PinBlocked,
            Self::PinPrerequisite
            | Self::PinInput { .. }
            | Self::AssertionPinPrerequisite { .. } => EnrollmentCause::PinPrerequisite,
            Self::Denied => EnrollmentCause::Denied,
            Self::Cancelled => EnrollmentCause::Cancelled,
            Self::Deadline => EnrollmentCause::Deadline,
            Self::Io => EnrollmentCause::Io,
            Self::Unsupported => EnrollmentCause::Unsupported,
            Self::WrongCredential => EnrollmentCause::WrongContext,
            Self::Descriptor | Self::MalformedSecret => EnrollmentCause::MalformedResponse,
            Self::Unavailable | Self::Absent | Self::PromptUnavailable => {
                EnrollmentCause::Unavailable
            }
            Self::StaleContext => EnrollmentCause::WrongContext,
            Self::EnrollmentUncertain | Self::EnrollmentUncertainDetails { .. } => {
                EnrollmentCause::Unknown
            }
        };
        Self::EnrollmentUncertainDetails {
            stage,
            cause,
            status,
        }
    }
    /// Only failures which this adapter emits before makeCredential can release
    /// a durable enrollment intent. This classifier is registration-only: a late
    /// successful registration returns its public receipt, not these errors.
    /// All uncertain cases retain that intent.
    pub fn creation_definitely_not_occurred(&self) -> bool {
        matches!(
            self,
            Self::Absent
                | Self::Unsupported
                | Self::PinPrerequisite
                | Self::PinInput { .. }
                | Self::PromptUnavailable
                | Self::Cancelled
                | Self::Deadline
                | Self::StaleContext
        )
    }
}

/// Public enrollment metadata, still untrusted until vault authentication succeeds.
/// No Debug/Serde projection: credential IDs do not belong in routine diagnostics.
#[derive(Clone, PartialEq, Eq)]
pub struct HardwareDescriptor {
    vault: [u8; 32],
    slot: [u8; 16],
    hmac_salt: [u8; 32],
    kdf_salt: [u8; 32],
    user: [u8; 32],
    credential: Vec<u8>,
    public_key: [u8; 64],
}
impl HardwareDescriptor {
    pub fn vault_id(&self) -> [u8; 32] {
        self.vault
    }
    pub fn slot_id(&self) -> [u8; 16] {
        self.slot
    }
    pub fn encode(&self) -> Vec<u8> {
        let mut b = Vec::with_capacity(MAX_DESCRIPTOR_BYTES);
        b.extend_from_slice(MAGIC);
        b.extend_from_slice(&PROFILE);
        b.extend_from_slice(&self.vault);
        b.extend_from_slice(&self.slot);
        b.extend_from_slice(&self.hmac_salt);
        b.extend_from_slice(&self.kdf_salt);
        b.extend_from_slice(&self.user);
        b.extend_from_slice(RP.as_bytes());
        b.extend_from_slice(&(self.credential.len() as u16).to_le_bytes());
        b.extend_from_slice(&self.credential);
        b.extend_from_slice(&self.public_key);
        b
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        let fixed = 8 + 8 + 32 + 16 + 32 + 32 + 32 + RP.len() + 2 + 64;
        if b.len() <= fixed || b.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Error::Descriptor);
        }
        let mut r = Reader(b);
        if r.take(8)? != MAGIC || r.take(8)? != PROFILE {
            return Err(Error::Descriptor);
        }
        let vault = r.array()?;
        let slot = r.array()?;
        let hmac_salt = r.array()?;
        let kdf_salt = r.array()?;
        let user = r.array()?;
        if r.take(RP.len())? != RP.as_bytes() {
            return Err(Error::Descriptor);
        }
        let n = u16::from_le_bytes(r.array()?) as usize;
        if n == 0 || n > MAX_CREDENTIAL_ID {
            return Err(Error::Descriptor);
        }
        let credential = r.take(n)?.to_vec();
        let public_key = r.array()?;
        if !r.0.is_empty() || public_key == [0; 64] || user == [0; 32] {
            return Err(Error::Descriptor);
        }
        Ok(Self {
            vault,
            slot,
            hmac_salt,
            kdf_salt,
            user,
            credential,
            public_key,
        })
    }
}
#[cfg(test)]
impl HardwareDescriptor {
    pub(crate) fn test_fixture(vault: [u8; 32], slot: [u8; 16], tag: u8) -> Self {
        Self {
            vault,
            slot,
            hmac_salt: [tag; 32],
            kdf_salt: [tag.wrapping_add(1); 32],
            user: [1; 32],
            credential: vec![tag; 32],
            public_key: [1; 64],
        }
    }
}
#[cfg(test)]
impl HardwareMaterial {
    pub(crate) fn test_fixture(
        descriptor: HardwareDescriptor,
        key: [u8; 32],
        operation: [u8; 32],
    ) -> Self {
        Self {
            descriptor,
            key: std::sync::Mutex::new(Some(Zeroizing::new(key))),
            operation,
            deadline: Instant::now() + MAX_OPERATION,
            cancelled: Arc::new(AtomicBool::new(false)),
        }
    }
}

struct Reader<'a>(&'a [u8]);
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let v = self.0.get(..n).ok_or(Error::Descriptor)?;
        self.0 = &self.0[n..];
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Descriptor)
    }
}

/// Only immutable public assertion identity crosses into the shared verifier.
struct HardwareAssertionIdentity<'a> {
    credential: &'a [u8],
    public_key: &'a [u8; 64],
}

/// One exact native operation's private, expiring KEK. Never stored in a session.
pub struct HardwareMaterial {
    descriptor: HardwareDescriptor,
    key: std::sync::Mutex<Option<Zeroizing<[u8; 32]>>>,
    operation: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}
impl HardwareMaterial {
    pub fn descriptor(&self) -> &HardwareDescriptor {
        &self.descriptor
    }
    pub(crate) fn retire(&self) {
        if let Ok(mut key) = self.key.lock() {
            *key = None;
        }
    }
    pub(crate) fn operation_id(&self) -> [u8; 32] {
        self.operation
    }
    pub(crate) fn key_for(
        &self,
        descriptor: &HardwareDescriptor,
        operation: [u8; 32],
    ) -> Result<Zeroizing<[u8; 32]>> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        if descriptor != &self.descriptor || operation != self.operation {
            return Err(Error::StaleContext);
        }
        self.key
            .lock()
            .map_err(|_| Error::Unavailable)?
            .as_ref()
            .map(|k| Zeroizing::new(**k))
            .ok_or(Error::StaleContext)
    }
}

/// Saved-candidate verification obtains a *new* ceremony from actual saved metadata.
pub trait HardwareReadback {
    fn check_current(&self) -> Result<()>;
    fn authenticate(&self, descriptor: &HardwareDescriptor) -> Result<HardwareMaterial>;
}
#[derive(Clone)]
pub struct DeviceHint {
    path: std::ffi::CString,
    product: String,
}
impl DeviceHint {
    pub fn product(&self) -> &str {
        &self.product
    }
}

pub struct NativeHardware;
impl NativeHardware {
    /// Select the exact USB-HID node admitted by the native host. This is route
    /// data only: getInfo and every assertion still verify capabilities, the
    /// enrolled credential, signature, presence and PIN verification. A confined
    /// host can use this without exposing sysfs for device discovery.
    pub fn selected_device(path: &std::path::Path) -> Result<DeviceHint> {
        let name = path.to_str().ok_or(Error::Unsupported)?;
        let number = name.strip_prefix("/dev/hidraw").ok_or(Error::Unsupported)?;
        if number.is_empty() || number.len() > 8 || !number.bytes().all(|b| b.is_ascii_digit()) {
            return Err(Error::Unsupported);
        }
        use std::os::unix::fs::FileTypeExt;
        let metadata = std::fs::symlink_metadata(path).map_err(|_| Error::Absent)?;
        if !metadata.file_type().is_char_device() || metadata.file_type().is_symlink() {
            return Err(Error::Unsupported);
        }
        Ok(DeviceHint {
            path: std::ffi::CString::new(name).map_err(|_| Error::Unsupported)?,
            product: "Explicitly selected USB HID security key".into(),
        })
    }
    /// Read-only discovery; no PIN, credential listing, or authenticator mutation.
    pub fn discover() -> Result<Vec<DeviceHint>> {
        ffi::discover()
    }
    /// Read-only getInfo and exact loaded-library provenance. Does not qualify hardware.
    pub fn inspect(hint: &DeviceHint) -> Result<DeviceCapabilities> {
        ffi::inspect(hint)
    }
}
#[derive(Debug, Clone)]
pub struct DeviceCapabilities {
    pub library_path: String,
    pub product: String,
    pub ctap2: bool,
    pub hmac_secret: bool,
    pub client_pin_set: bool,
    pub pin_protocols: Vec<u8>,
    pub es256: bool,
    pub aaguid: [u8; 16],
    /// CTAP getInfo firmwareVersion, when nonzero; HID version is never firmware.
    pub firmware_version: Option<u64>,
}

#[cfg(test)]
pub(crate) struct NativeHardwareReadback {
    hint: DeviceHint,
    operation: [u8; 32],
    deadline: Instant,
}
#[cfg(test)]
impl NativeHardwareReadback {
    pub(crate) fn new(hint: DeviceHint, operation: [u8; 32], deadline: Instant) -> Self {
        Self {
            hint,
            operation,
            deadline,
        }
    }
}
#[cfg(test)]
impl HardwareReadback for NativeHardwareReadback {
    fn check_current(&self) -> Result<()> {
        if Instant::now() >= self.deadline {
            Err(Error::Deadline)
        } else {
            Ok(())
        }
    }
    fn authenticate(&self, descriptor: &HardwareDescriptor) -> Result<HardwareMaterial> {
        HardwareWorker::authenticate(
            descriptor.clone(),
            self.operation,
            self.deadline,
            self.hint.clone(),
        )?
        .join()
    }
}

/// One owned native job; its result is either a public registration receipt or a
/// private assertion result. This internal helper never shares C handles.
pub(crate) struct OwnedWorker<T> {
    cancelled: Arc<AtomicBool>,
    worker: Option<JoinHandle<Result<T>>>,
}
pub(crate) type HardwareWorker = OwnedWorker<HardwareMaterial>;
pub(crate) type RegistrationWorker = OwnedWorker<HardwareDescriptor>;
impl RegistrationWorker {
    /// Must follow durable admission of the original exact enrollment action.
    /// A successful receipt is returned even after late cancellation, so callers
    /// can retain the known credential before refusing further authority.
    pub(crate) fn register(
        vault: [u8; 32],
        slot: [u8; 16],
        operation: [u8; 32],
        deadline: Instant,
        hint: DeviceHint,
    ) -> Result<Self> {
        Self::spawn_inner(operation, deadline, true, move |control| {
            ffi::register(&hint, vault, slot, control)
        })
    }
}
impl HardwareWorker {
    pub(crate) fn authenticate(
        descriptor: HardwareDescriptor,
        operation: [u8; 32],
        deadline: Instant,
        hint: DeviceHint,
    ) -> Result<Self> {
        HardwareDescriptor::decode(&descriptor.encode())?;
        Self::spawn(operation, deadline, move |control| {
            ffi::authenticate(&hint, descriptor, control)
        })
    }
}
impl<T: Send + 'static> OwnedWorker<T> {
    fn spawn(
        operation: [u8; 32],
        deadline: Instant,
        run: impl FnOnce(&Control) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        Self::spawn_inner(operation, deadline, false, run)
    }
    fn spawn_inner(
        operation: [u8; 32],
        deadline: Instant,
        registration: bool,
        run: impl FnOnce(&Control) -> Result<T> + Send + 'static,
    ) -> Result<Self> {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(Error::Deadline)?;
        if remaining > MAX_OPERATION || operation == [0; 32] {
            return Err(Error::StaleContext);
        }
        let cancelled = Arc::new(AtomicBool::new(false));
        let control = Control {
            operation,
            deadline,
            cancelled: cancelled.clone(),
        };
        let worker = std::thread::Builder::new()
            .name("cec-native-hardware".into())
            .spawn(move || {
                control.check()?;
                let _ceremony = loop {
                    control.check()?;
                    match CEREMONY.try_lock() {
                        Ok(guard) => break guard,
                        Err(std::sync::TryLockError::WouldBlock) => {
                            std::thread::sleep(Duration::from_millis(10))
                        }
                        Err(std::sync::TryLockError::Poisoned(_)) => {
                            return Err(Error::Unavailable);
                        }
                    }
                };
                let result = run(&control)?;
                // Registration metadata confers no authority. Preserve an exact known
                // receipt even after revocation rather than lose a device-side effect.
                if !registration {
                    control.check()?;
                }
                Ok(result)
            })
            .map_err(|_| Error::Unavailable)?;
        Ok(Self {
            cancelled,
            worker: Some(worker),
        })
    }
    pub(crate) fn join(mut self) -> Result<T> {
        self.worker
            .take()
            .ok_or(Error::Cancelled)?
            .join()
            .map_err(|_| Error::Unavailable)?
    }
    #[cfg(test)]
    pub(crate) fn test_worker(run: impl FnOnce() -> Result<T> + Send + 'static) -> Self {
        Self {
            cancelled: Arc::new(AtomicBool::new(false)),
            worker: Some(std::thread::spawn(run)),
        }
    }
}
impl<T> OwnedWorker<T> {
    pub(crate) fn is_finished(&self) -> bool {
        self.worker.as_ref().is_none_or(|w| w.is_finished())
    }
    pub(crate) fn cancel(&self) {
        self.cancelled.store(true, Ordering::Release);
    }
}
impl<T> Drop for OwnedWorker<T> {
    fn drop(&mut self) {
        if let Some(w) = self.worker.take() {
            self.cancel();
            let _ = w.join();
        }
    }
}
struct Control {
    operation: [u8; 32],
    deadline: Instant,
    cancelled: Arc<AtomicBool>,
}
impl Control {
    fn check(&self) -> Result<()> {
        if self.cancelled.load(Ordering::Acquire) {
            return Err(Error::Cancelled);
        }
        if Instant::now() >= self.deadline {
            return Err(Error::Deadline);
        }
        Ok(())
    }
    fn timeout_ms(&self) -> Result<i32> {
        self.check()?;
        Ok(self
            .deadline
            .saturating_duration_since(Instant::now())
            .min(IO_BUDGET)
            .as_millis()
            .max(1) as i32)
    }
    fn material(&self, descriptor: HardwareDescriptor, secret: &[u8]) -> Result<HardwareMaterial> {
        self.check()?;
        if secret.len() != 32 {
            return Err(Error::MalformedSecret);
        }
        let mut key = Zeroizing::new([0; 32]);
        let (mut prk, hkdf) = Hkdf::<Sha256>::extract(Some(&descriptor.kdf_salt), secret);
        use zeroize::Zeroize;
        prk.as_mut_slice().zeroize();
        let mut info = b"CEC/native-hardware/local-unlock/KEK/v1".to_vec();
        info.extend_from_slice(&descriptor.encode());
        hkdf.expand(&info, key.as_mut())
            .map_err(|_| Error::MalformedSecret)?;
        Ok(HardwareMaterial {
            descriptor,
            key: std::sync::Mutex::new(Some(key)),
            operation: self.operation,
            deadline: self.deadline,
            cancelled: self.cancelled.clone(),
        })
    }
}

fn random<const N: usize>() -> [u8; N] {
    let mut b = [0; N];
    OsRng.fill_bytes(&mut b);
    b
}
fn challenge(control: &Control, descriptor_context: &[u8]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC/native-hardware/ceremony/v1");
    h.update(random::<32>());
    h.update(control.operation);
    h.update(descriptor_context);
    h.finalize().into()
}

/// Trusted controlling-terminal prompt. Echo restoration is RAII even on cancellation.
/// No subprocess, argv, environment, renderer DTO, PIN retry, or unbounded input.
pub(crate) fn ceremony_notice(message: &str) -> Result<()> {
    // Callers provide fixed native purpose labels only, never secret values.
    let mut tty = OpenOptions::new()
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Error::PromptUnavailable)?;
    writeln!(tty, "\n{message}").map_err(|_| Error::Io)?;
    tty.flush().map_err(|_| Error::Io)
}
fn prompt_pin(control: &Control) -> Result<Zeroizing<Vec<u8>>> {
    prompt_pin_for(control, false)
}
fn prompt_pin_for(control: &Control, package: bool) -> Result<Zeroizing<Vec<u8>>> {
    let mut tty = OpenOptions::new()
        .read(true)
        .write(true)
        .open("/dev/tty")
        .map_err(|_| Error::PromptUnavailable)?;
    let fd = tty.as_raw_fd();
    let mut old = std::mem::MaybeUninit::<libc::termios>::uninit();
    // SAFETY: fd owns an open terminal; termios storage is valid.
    if unsafe { libc::tcgetattr(fd, old.as_mut_ptr()) } != 0 {
        return Err(Error::PromptUnavailable);
    }
    let old = unsafe { old.assume_init() };
    let mut hidden = old;
    hidden.c_lflag &= !(libc::ECHO | libc::ECHONL | libc::ISIG | libc::ICANON);
    hidden.c_cc[libc::VMIN] = 0;
    hidden.c_cc[libc::VTIME] = 0;
    if unsafe { libc::tcsetattr(fd, libc::TCSAFLUSH, &hidden) } != 0 {
        return Err(Error::PromptUnavailable);
    }
    struct Restore(i32, libc::termios);
    impl Drop for Restore {
        fn drop(&mut self) {
            unsafe {
                libc::tcsetattr(self.0, libc::TCSAFLUSH, &self.1);
            }
        }
    }
    let _restore = Restore(fd, old);
    let label: &[u8] = if package {
        b"CEC portable recovery package: enter existing security-key PIN for this ceremony (hidden; required each ceremony; Esc/Ctrl-C cancels): "
    } else {
        b"CEC local vault: enter existing security-key PIN for this ceremony (hidden; required each ceremony; Esc/Ctrl-C cancels): "
    };
    tty.write_all(label).map_err(|_| Error::PromptUnavailable)?;
    tty.flush().map_err(|_| Error::PromptUnavailable)?;
    let mut pin = Zeroizing::new(Vec::with_capacity(64));
    loop {
        control.check()?;
        let mut pfd = libc::pollfd {
            fd,
            events: libc::POLLIN,
            revents: 0,
        };
        let r = unsafe { libc::poll(&mut pfd, 1, 100) };
        if r < 0 {
            return Err(Error::PromptUnavailable);
        }
        if r == 0 {
            continue;
        }
        let mut byte = Zeroizing::new([0u8; 1]);
        let n = unsafe { libc::read(fd, byte.as_mut_ptr().cast(), 1) };
        if n != 1 {
            return Err(Error::Cancelled);
        }
        match byte[0] {
            b'\n' | b'\r' => break,
            0 | 3 | 4 | 27 => return Err(Error::Cancelled),
            8 | 127 => {
                pin.pop();
            }
            b => {
                if pin.len() >= 63 {
                    return Err(Error::PinInput {
                        problem: PinInputProblem::TooLong,
                    });
                }
                pin.push(b);
            }
        }
    }
    validate_pin_input(&pin)?;
    let _ = tty.write_all(b"\nTouch the security key when it flashes.\n");
    pin.push(0);
    Ok(pin)
}

fn validate_pin_input(pin: &[u8]) -> Result<()> {
    let problem = if pin.is_empty() {
        Some(PinInputProblem::Empty)
    } else if pin.len() > 63 {
        Some(PinInputProblem::TooLong)
    } else if std::str::from_utf8(pin).is_err() {
        Some(PinInputProblem::InvalidUtf8)
    } else {
        None
    };
    match problem {
        Some(problem) => Err(Error::PinInput { problem }),
        None => Ok(()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn descriptor() -> HardwareDescriptor {
        HardwareDescriptor {
            vault: [1; 32],
            slot: [2; 16],
            hmac_salt: [3; 32],
            kdf_salt: [4; 32],
            user: [5; 32],
            credential: vec![6; MAX_CREDENTIAL_ID],
            public_key: [7; 64],
        }
    }
    #[test]
    fn canonical_descriptor_is_bounded_and_rejects_unknown_truncated_context() {
        let d = descriptor();
        let b = d.encode();
        assert_eq!(b.len(), MAX_DESCRIPTOR_BYTES);
        assert!(HardwareDescriptor::decode(&b).is_ok());
        for end in 0..b.len() {
            assert!(HardwareDescriptor::decode(&b[..end]).is_err());
        }
        for i in [0, 8, 9, 10, 11, 12, 13, 14, 15, 176] {
            let mut altered = b.clone();
            altered[i] ^= 1;
            assert!(HardwareDescriptor::decode(&altered).is_err());
        }
        let mut trailing = b;
        trailing.push(0);
        assert!(HardwareDescriptor::decode(&trailing).is_err());
    }
    #[test]
    fn hkdf_material_is_exact_operation_context_and_deadline_bound() {
        let c = Control {
            operation: [8; 32],
            deadline: Instant::now() + Duration::from_secs(2),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let d = descriptor();
        let m = c.material(d.clone(), &[9; 32]).unwrap();
        assert!(m.key_for(&d, [8; 32]).is_ok());
        assert_eq!(m.key_for(&d, [7; 32]).err(), Some(Error::StaleContext));
        let mut foreign = d.clone();
        foreign.slot[0] ^= 1;
        assert!(m.key_for(&foreign, [8; 32]).is_err());
        assert!(c.material(d.clone(), &[9; 31]).is_err());
        c.cancelled.store(true, Ordering::Release);
        assert_eq!(m.key_for(&d, [8; 32]).err(), Some(Error::Cancelled));
    }
    #[test]
    fn registration_preserves_known_receipt_after_late_cancellation() {
        let (started, ready) = std::sync::mpsc::channel();
        let w = RegistrationWorker::spawn_inner(
            [1; 32],
            Instant::now() + Duration::from_secs(2),
            true,
            move |c| {
                started.send(()).unwrap();
                while !c.cancelled.load(Ordering::Acquire) {
                    std::thread::sleep(Duration::from_millis(1));
                }
                Ok(descriptor())
            },
        )
        .unwrap();
        ready.recv_timeout(Duration::from_secs(1)).unwrap();
        w.cancel();
        let receipt = w.join().unwrap();
        assert!(receipt == descriptor());
    }
    #[test]
    fn retired_enrollment_material_cannot_service_saved_readback() {
        let c = Control {
            operation: [8; 32],
            deadline: Instant::now() + Duration::from_secs(2),
            cancelled: Arc::new(AtomicBool::new(false)),
        };
        let d = descriptor();
        let m = c.material(d.clone(), &[9; 32]).unwrap();
        assert!(m.key_for(&d, [8; 32]).is_ok());
        m.retire();
        assert_eq!(m.key_for(&d, [8; 32]).err(), Some(Error::StaleContext));
    }
    #[test]
    fn local_pin_input_refusal_is_distinct_from_capability_and_ctap_status() {
        assert_eq!(
            validate_pin_input(&[]),
            Err(Error::PinInput {
                problem: PinInputProblem::Empty
            })
        );
        assert_eq!(
            validate_pin_input(&[0xff]),
            Err(Error::PinInput {
                problem: PinInputProblem::InvalidUtf8
            })
        );
        assert_eq!(
            validate_pin_input(&[b'x'; 64]),
            Err(Error::PinInput {
                problem: PinInputProblem::TooLong
            })
        );
        assert!(validate_pin_input(b"test-only-valid-input").is_ok());
        assert!(
            Error::PinInput {
                problem: PinInputProblem::Empty
            }
            .creation_definitely_not_occurred()
        );
        assert!(
            !Error::AssertionPinPrerequisite { status: 0x36 }.creation_definitely_not_occurred()
        );
        assert_ne!(
            Error::PinPrerequisite,
            Error::AssertionPinPrerequisite { status: 0x36 }
        );
    }
    #[test]
    fn enrollment_uncertainty_keeps_redacted_phase_cause_and_provider_status() {
        let invalid_pin = ffi::status_error(0x31, false, false)
            .enrollment_uncertain(EnrollmentStage::MakeCredential, Some(0x31));
        assert_eq!(
            invalid_pin,
            Error::EnrollmentUncertainDetails {
                stage: EnrollmentStage::MakeCredential,
                cause: EnrollmentCause::PinInvalid,
                status: Some(0x31)
            }
        );
        assert!(!invalid_pin.creation_definitely_not_occurred());
        let metadata =
            Error::WrongCredential.enrollment_uncertain(EnrollmentStage::AuthenticatorData, None);
        assert_eq!(
            metadata,
            Error::EnrollmentUncertainDetails {
                stage: EnrollmentStage::AuthenticatorData,
                cause: EnrollmentCause::WrongContext,
                status: None
            }
        );
        assert!(!metadata.creation_definitely_not_occurred());
        let text = invalid_pin.to_string();
        assert!(
            text.contains("MakeCredential") && text.contains("PinInvalid") && text.contains("49")
        );
    }
    #[test]
    fn error_mapping_never_retries_pin_or_confuses_rx_with_timeout() {
        assert_eq!(ffi::status_error(0x31, false, false), Error::PinInvalid);
        assert_eq!(ffi::status_error(-2, false, false), Error::Io);
        assert_eq!(ffi::status_error(-2, true, false), Error::Deadline);
        assert_eq!(
            ffi::status_error(0x2e, false, false),
            Error::WrongCredential
        );
    }
    #[test]
    fn drop_cancels_and_joins_owned_worker_and_late_material_refuses() {
        let w = HardwareWorker::spawn([1; 32], Instant::now() + Duration::from_secs(1), |c| {
            while c.check().is_ok() {
                std::thread::sleep(Duration::from_millis(1));
            }
            Err(Error::Cancelled)
        })
        .unwrap();
        let flag = w.cancelled.clone();
        drop(w);
        assert!(flag.load(Ordering::Acquire));
    }
}

#[path = "native_hardware_package.rs"]
mod package;
pub(crate) use package::PackageHardwareWorker;
pub use package::{PackageHardwareDescriptor, PackageHardwareMaterial};

#[path = "native_hardware_recovery_set.rs"]
mod recovery_set;
pub(crate) use recovery_set::RecoverySetHardwareWorker;
pub use recovery_set::{RecoverySetHardwareDescriptor, RecoverySetHardwareMaterial};
