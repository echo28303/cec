//! Shared descriptor-pinned, finite local helper transport. Success observes
//! authenticated application response separately; this module only establishes
//! bounded complete pipes, empty diagnostics, and a reaped normal child exit.
use sha2::{Digest, Sha256};
use std::{
    fs::{File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, RawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::Path,
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;
/// Explicit per-protocol bounds. Arguments are fixed by the trusted role adapter.
#[derive(Clone, Copy)]
pub struct Limits {
    pub input: usize,
    pub output: usize,
    pub diagnostic: usize,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorKind {
    Worker,
    Input,
    Random,
    Spawn,
    Io,
    Timeout,
    Output,
    Child,
}
/// Captures have no Debug/Display/serde implementation. Callers may retain them
/// only in owner-private evidence; public reporting uses kind and numeric exits.
pub struct SealError {
    kind: ErrorKind,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
    status: Option<ExitStatus>,
}
impl SealError {
    pub fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            stdout: Zeroizing::new(Vec::new()),
            stderr: Zeroizing::new(Vec::new()),
            status: None,
        }
    }
    pub fn set_kind(&mut self, kind: ErrorKind) {
        self.kind = kind;
    }
    pub fn into_stdout(self) -> Zeroizing<Vec<u8>> {
        self.stdout
    }
    pub fn status(&self) -> Option<ExitStatus> {
        self.status
    }
    pub fn kind(&self) -> ErrorKind {
        self.kind
    }
    pub fn stdout_capture(&self) -> &[u8] {
        &self.stdout
    }
    pub fn stderr_capture(&self) -> &[u8] {
        &self.stderr
    }
    pub fn exit_code(&self) -> Option<i32> {
        self.status.and_then(|s| s.code())
    }
    pub fn signal(&self) -> Option<i32> {
        self.status.and_then(|s| s.signal())
    }
}
pub type Result<T> = std::result::Result<T, SealError>;

/// A held descriptor pins the selected immutable executable bytes across pathname
/// replacement. Expected hash comes from the reviewed source-bound role manifest.
pub struct PinnedSealWorker {
    executable: File,
}
impl PinnedSealWorker {
    pub fn pin(path: &Path, expected_sha256: [u8; 32]) -> Result<Self> {
        let mut executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| SealError::new(ErrorKind::Worker))?;
        let meta = executable
            .metadata()
            .map_err(|_| SealError::new(ErrorKind::Worker))?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o222 != 0
            || meta.mode() & 0o111 == 0
            || meta.mode() & 0o7000 != 0
            || meta.len() == 0
            || meta.len() > 2 * 1024 * 1024 * 1024
        {
            return Err(SealError::new(ErrorKind::Worker));
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = executable
                .read(&mut buffer)
                .map_err(|_| SealError::new(ErrorKind::Worker))?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        if <[u8; 32]>::from(hash.finalize()) != expected_sha256 {
            return Err(SealError::new(ErrorKind::Worker));
        }
        Ok(Self { executable })
    }
}
struct OwnedChild {
    child: Child,
    reaped: bool,
}
impl OwnedChild {
    fn terminate(&mut self) -> Option<ExitStatus> {
        if self.reaped {
            return None;
        }
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let _ = self.child.kill();
        let status = self.child.wait().ok();
        self.reaped = status.is_some();
        status
    }
    fn reap_exited(&mut self) -> std::io::Result<Option<ExitStatus>> {
        let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
        if unsafe {
            libc::waitid(
                libc::P_PID,
                self.child.id(),
                &mut info,
                libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
            )
        } != 0
        {
            return Err(std::io::Error::last_os_error());
        }
        if unsafe { info.si_pid() } == 0 {
            return Ok(None);
        }
        // Leave the leader unreaped until group cleanup: its PID cannot be
        // reused while descendants are killed and the normal exit is retained.
        unsafe {
            libc::kill(-(self.child.id() as i32), libc::SIGKILL);
        }
        let status = self.child.wait()?;
        self.reaped = true;
        Ok(Some(status))
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        self.terminate();
    }
}
fn nonblocking(fd: RawFd) -> std::io::Result<()> {
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFL) };
    if flags < 0 || unsafe { libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}
fn drain(
    input: &mut impl Read,
    out: &mut Vec<u8>,
    cap: usize,
) -> std::result::Result<bool, ErrorKind> {
    let mut buffer = Zeroizing::new([0; 4096]);
    loop {
        match input.read(buffer.as_mut()) {
            Ok(0) => return Ok(true),
            Ok(n) => {
                let remaining = cap.saturating_sub(out.len());
                out.extend_from_slice(&buffer[..n.min(remaining)]);
                if n > remaining {
                    return Err(ErrorKind::Output);
                }
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(ErrorKind::Io),
        }
    }
}

/// One bounded pipe exchange, also used by sentinel tests. Success requires both
/// output EOFs and a reaped normal exit, not merely a complete-looking response.
pub fn exchange(
    worker: &PinnedSealWorker,
    raw: &[u8],
    deadline: Instant,
    limits: Limits,
    args: &[&str],
) -> Result<SealError> {
    if raw.is_empty()
        || raw.len() > limits.input
        || limits.output == 0
        // Network reader evidence has its own explicit finite 4 MiB bound.
        // Pure S04 callers retain their smaller limits and 30-second deadlines.
        || limits.output > 8 * 1024 * 1024
        || limits.diagnostic > 1024 * 1024
        || deadline <= Instant::now()
        || deadline.duration_since(Instant::now()) > Duration::from_secs(120)
    {
        return Err(SealError::new(ErrorKind::Input));
    }
    let executable_fd = worker.executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{executable_fd}"));
    command
        .args(args)
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            libc::umask(0o077);
            let no_core = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setrlimit(libc::RLIMIT_CORE, &no_core) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            // CLOEXEC keeps std's exec-error pipe usable; close-all would break it.
            if libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) != 0 {
                return Err(std::io::Error::last_os_error());
            }
            if libc::fcntl(executable_fd, libc::F_SETFD, 0) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut owned = OwnedChild {
        child: command
            .spawn()
            .map_err(|_| SealError::new(ErrorKind::Spawn))?,
        reaped: false,
    };
    let mut stdin = owned.child.stdin.take();
    let mut stdout = owned
        .child
        .stdout
        .take()
        .ok_or_else(|| SealError::new(ErrorKind::Io))?;
    let mut stderr = owned
        .child
        .stderr
        .take()
        .ok_or_else(|| SealError::new(ErrorKind::Io))?;
    if let Some(input) = &stdin {
        nonblocking(input.as_raw_fd()).map_err(|_| SealError::new(ErrorKind::Io))?;
    }
    nonblocking(stdout.as_raw_fd()).map_err(|_| SealError::new(ErrorKind::Io))?;
    nonblocking(stderr.as_raw_fd()).map_err(|_| SealError::new(ErrorKind::Io))?;
    let mut evidence = SealError::new(ErrorKind::Io);
    let mut written = 0;
    let mut stdout_eof = false;
    let mut stderr_eof = false;
    let result = (|| -> std::result::Result<(), ErrorKind> {
        loop {
            if Instant::now() >= deadline {
                return Err(ErrorKind::Timeout);
            }
            if let Some(input) = &mut stdin {
                match input.write(&raw[written..]) {
                    Ok(0) => return Err(ErrorKind::Io),
                    Ok(n) => written += n,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            || e.kind() == std::io::ErrorKind::Interrupted => {}
                    Err(_) => return Err(ErrorKind::Io),
                }
                if written == raw.len() {
                    stdin.take();
                }
            }
            if !stdout_eof {
                stdout_eof = drain(&mut stdout, &mut evidence.stdout, limits.output)?;
            }
            if !stderr_eof {
                stderr_eof = drain(&mut stderr, &mut evidence.stderr, limits.diagnostic)?;
            }
            if evidence.status.is_none() && stdout_eof && stderr_eof {
                evidence.status = owned.reap_exited().map_err(|_| ErrorKind::Io)?;
            }
            if evidence.status.is_some() && stdout_eof && stderr_eof {
                break;
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        if written != raw.len() {
            return Err(ErrorKind::Io);
        }
        if !evidence
            .status
            .is_some_and(|status| status.code() == Some(0))
        {
            return Err(ErrorKind::Child);
        }
        if !evidence.stderr.is_empty() {
            return Err(ErrorKind::Output);
        }
        Ok(())
    })();
    if let Err(kind) = result {
        evidence.kind = kind;
        if evidence.status.is_none() {
            evidence.status = owned.terminate();
        }
        return Err(evidence);
    }
    Ok(evidence)
}
