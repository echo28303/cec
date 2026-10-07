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
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    thread,
    time::{Duration, Instant},
};

pub(crate) const DEFAULT_NATIVE_WAIT: Duration = Duration::from_secs(30 * 60);
pub(crate) const MAX_NATIVE_JSON_LINE: usize = 128 * 1024 * 1024;

#[derive(Debug, thiserror::Error)]
pub enum NativeError {
    #[error("NATIVE_VERIFIER_IO")]
    Io(#[from] std::io::Error),
    #[error("NATIVE_VERIFIER_ENCODING")]
    Encoding(#[from] serde_json::Error),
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
}

/// Actual application reads of the pinned executable, distinct from history
/// files read by Go. Timings cover the measured open/metadata/read/hash check.
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct VerifierPinWork {
    pub(crate) files: u64,
    pub(crate) bytes: u64,
    pub(crate) elapsed_ns: u64,
}
pub(crate) fn check_control(cancel: &AtomicBool, deadline: Instant) -> Result<(), NativeError> {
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

pub(crate) struct NativeProcess {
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
    pub(crate) fn spawn(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
    ) -> Result<Self, NativeError> {
        Self::spawn_with_prefix(binary, arguments, None)
    }

    /// Only the observer supplies this bounded public native continuation.
    pub(crate) fn spawn_with_prefix(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
    ) -> Result<Self, NativeError> {
        let mut work = VerifierPinWork::default();
        Self::spawn_accounted(binary, arguments, prefix, &mut work)
    }
    pub(crate) fn spawn_accounted(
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
    pub(crate) fn spawn_controlled(
        binary: &Path,
        arguments: &[&std::ffi::OsStr],
        prefix: Option<&[u8]>,
        work: &mut VerifierPinWork,
        cancel: Arc<AtomicBool>,
        deadline: Instant,
    ) -> Result<Self, NativeError> {
        check_control(&cancel, deadline)?;
        if prefix.is_some_and(|bytes| bytes.len() > 16 * 1024) {
            return Err(NativeError::Limit);
        }
        let lock: BuildLock =
            serde_json::from_slice(include_bytes!("../../../artifacts/abci-observer-lock.json"))?;
        if lock.schema != "cec-native-observer-build-v0"
            || lock.status != "VERIFIED_LOCAL_BUILD"
            || lock.engine_lock_sha256
                != hex::encode(Sha256::digest(include_bytes!(
                    "../../../artifacts/abci-engine-lock.json"
                )))
        {
            return Err(NativeError::BinaryPin);
        }
        let executable =
            inspect_executable_controlled(binary, &lock.binary_sha256, work, &cancel, deadline)?;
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
            pin_work: *work,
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

    pub(crate) fn pin_work(&self) -> VerifierPinWork {
        self.pin_work
    }

    pub(crate) fn line<T: serde::de::DeserializeOwned>(&mut self) -> Result<T, NativeError> {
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
    pub(crate) fn finish(mut self) -> Result<(), NativeError> {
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
    use std::sync::atomic::AtomicU64;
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
}
