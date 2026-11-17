//! Default-off native ND1 open boundary. Only this module constructs the sealed
//! authenticated result; it conveys envelope integrity, never sender/history credit.
use cec_crypto::pndr_nd1::{self as codec, Association, Context, Payload};
use rand_core::{OsRng, RngCore};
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
    Authentication,
}
/// Captures have no Debug/Display/serde implementation. Callers may retain them
/// only in owner-private evidence; public reporting uses kind and numeric exits.
pub struct EnvelopeError {
    kind: ErrorKind,
    stdout: Zeroizing<Vec<u8>>,
    stderr: Zeroizing<Vec<u8>>,
    status: Option<ExitStatus>,
}
impl EnvelopeError {
    fn new(kind: ErrorKind) -> Self {
        Self {
            kind,
            stdout: Zeroizing::new(Vec::new()),
            stderr: Zeroizing::new(Vec::new()),
            status: None,
        }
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
pub type Result<T> = std::result::Result<T, EnvelopeError>;

/// Open descriptor pins the selected immutable executable bytes across pathname
/// replacement. Expected hash comes from the reviewed source-bound role manifest.
pub struct PinnedWorker {
    executable: File,
}
impl PinnedWorker {
    pub(crate) fn executable(&self) -> &File {
        &self.executable
    }
    pub fn pin(path: &Path, expected_sha256: [u8; 32]) -> Result<Self> {
        let mut executable = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path)
            .map_err(|_| EnvelopeError::new(ErrorKind::Worker))?;
        let meta = executable
            .metadata()
            .map_err(|_| EnvelopeError::new(ErrorKind::Worker))?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || meta.mode() & 0o222 != 0
            || meta.mode() & 0o111 == 0
            || meta.mode() & 0o7000 != 0
            || meta.len() == 0
            || meta.len() > 2 * 1024 * 1024 * 1024
        {
            return Err(EnvelopeError::new(ErrorKind::Worker));
        }
        let mut hash = Sha256::new();
        let mut buffer = [0; 65536];
        loop {
            let n = executable
                .read(&mut buffer)
                .map_err(|_| EnvelopeError::new(ErrorKind::Worker))?;
            if n == 0 {
                break;
            }
            hash.update(&buffer[..n]);
        }
        if <[u8; 32]>::from(hash.finalize()) != expected_sha256 {
            return Err(EnvelopeError::new(ErrorKind::Worker));
        }
        Ok(Self { executable })
    }
}
/// Scoped local retained-generation grant. No FVK, spending authority or path.
pub struct DeliveryGrant {
    seed: Zeroizing<[u8; 32]>,
    context: Context,
    association: Association,
}
impl DeliveryGrant {
    pub fn new(seed: [u8; 32], context: Context, association: Association) -> Self {
        Self {
            seed: Zeroizing::new(seed),
            context,
            association,
        }
    }
    pub fn association(&self) -> &Association {
        &self.association
    }
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub(crate) fn seed_copy(&self) -> Zeroizing<[u8; 32]> {
        Zeroizing::new(*self.seed)
    }
}

/// Sealed local authority: no raw/public constructor, deserializer, or Clone.
pub struct AuthenticatedEnvelope {
    context: Context,
    plaintext: Zeroizing<Vec<u8>>,
    child_status: ExitStatus,
    request_binding: Zeroizing<[u8; 32]>,
    response_binding: Zeroizing<[u8; 32]>,
}
impl AuthenticatedEnvelope {
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn plaintext(&self) -> &[u8] {
        &self.plaintext
    }
    pub fn payload(&self) -> std::result::Result<Payload, codec::Reject> {
        Payload::decode(&self.plaintext).map_err(|_| codec::Reject::Encoding)
    }
    /// Constructed only after exact request/response binding, full pipe EOF and
    /// normal status zero. These are local IPC facts, not remote sender identity.
    pub fn request_bound(&self) -> bool {
        *self.request_binding == *self.response_binding
    }
    pub fn child_exit_code(&self) -> i32 {
        self.child_status.code().unwrap_or(-1)
    }
    pub fn child_signal(&self) -> Option<i32> {
        self.child_status.signal()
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

/// One open-only child with private pipes, bounded buffers and a finite deadline.
/// No child bytes, exception strings, or secret-bearing paths are forwarded.
pub fn open(
    worker: &PinnedWorker,
    grant: &DeliveryGrant,
    frame: &[u8],
    timeout: Duration,
) -> Result<AuthenticatedEnvelope> {
    codec::check_association(&grant.context, &grant.association)
        .map_err(|_| EnvelopeError::new(ErrorKind::Input))?;
    codec::parse_frame(frame, grant.context.purpose())
        .map_err(|_| EnvelopeError::new(ErrorKind::Input))?;
    if timeout.is_zero() || timeout > Duration::from_secs(120) {
        return Err(EnvelopeError::new(ErrorKind::Input));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| EnvelopeError::new(ErrorKind::Input))?;
    let mut association = [0; 32];
    OsRng
        .try_fill_bytes(&mut association)
        .map_err(|_| EnvelopeError::new(ErrorKind::Random))?;
    let raw = codec::OpenRequest {
        association,
        context: grant.context.clone(),
        seed: Zeroizing::new(*grant.seed),
        grant: grant.association.clone(),
        frame: frame.to_vec(),
    }
    .encode()
    .map_err(|_| EnvelopeError::new(ErrorKind::Input))?;
    let binding = codec::request_binding(&raw);
    let executable_fd = worker.executable.as_raw_fd();
    let mut command = Command::new(format!("/proc/self/fd/{executable_fd}"));
    command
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
            .map_err(|_| EnvelopeError::new(ErrorKind::Spawn))?,
        reaped: false,
    };
    let mut stdin = owned.child.stdin.take();
    let mut stdout = owned
        .child
        .stdout
        .take()
        .ok_or_else(|| EnvelopeError::new(ErrorKind::Io))?;
    let mut stderr = owned
        .child
        .stderr
        .take()
        .ok_or_else(|| EnvelopeError::new(ErrorKind::Io))?;
    if let Some(input) = &stdin {
        nonblocking(input.as_raw_fd()).map_err(|_| EnvelopeError::new(ErrorKind::Io))?;
    }
    nonblocking(stdout.as_raw_fd()).map_err(|_| EnvelopeError::new(ErrorKind::Io))?;
    nonblocking(stderr.as_raw_fd()).map_err(|_| EnvelopeError::new(ErrorKind::Io))?;
    let mut evidence = EnvelopeError::new(ErrorKind::Io);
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
                stdout_eof = drain(&mut stdout, &mut evidence.stdout, codec::OUTPUT_CAP)?;
            }
            if !stderr_eof {
                stderr_eof = drain(&mut stderr, &mut evidence.stderr, codec::DIAGNOSTIC_CAP)?;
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
        match codec::decode_response(&evidence.stdout, &binding, &grant.context)
            .map_err(|_| ErrorKind::Output)?
        {
            codec::OpenResponse::Authenticated(plaintext) => {
                let payload = Payload::decode(plaintext).map_err(|_| ErrorKind::Output)?;
                if payload.association != grant.association {
                    return Err(ErrorKind::Authentication);
                }
            }
            codec::OpenResponse::Refused => return Err(ErrorKind::Authentication),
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
    let plaintext = match codec::decode_response(&evidence.stdout, &binding, &grant.context)
        .map_err(|_| EnvelopeError::new(ErrorKind::Output))?
    {
        codec::OpenResponse::Authenticated(plaintext) => plaintext,
        codec::OpenResponse::Refused => return Err(EnvelopeError::new(ErrorKind::Authentication)),
    };
    Ok(AuthenticatedEnvelope {
        context: grant.context.clone(),
        plaintext: Zeroizing::new(plaintext.to_vec()),
        child_status: evidence
            .status
            .ok_or_else(|| EnvelopeError::new(ErrorKind::Child))?,
        request_binding: Zeroizing::new(binding),
        response_binding: Zeroizing::new(
            codec::response_request_binding(&evidence.stdout)
                .map_err(|_| EnvelopeError::new(ErrorKind::Output))?,
        ),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
    };
    fn good<T>(value: std::result::Result<T, impl Sized>) -> T {
        match value {
            Ok(v) => v,
            Err(_) => panic!("ND1_CONTROL_SETUP"),
        }
    }
    fn invoke(path: &Path, input: &[u8]) -> Zeroizing<Vec<u8>> {
        let mut child = good(
            Command::new(path)
                .env_clear()
                .stdin(Stdio::piped())
                .stdout(Stdio::piped())
                .stderr(Stdio::piped())
                .spawn(),
        );
        good(
            child
                .stdin
                .take()
                .expect("ND1_CONTROL_STDIN")
                .write_all(input),
        );
        let deadline = Instant::now() + Duration::from_secs(5);
        loop {
            if good(child.try_wait()).is_some() {
                break;
            }
            if Instant::now() >= deadline {
                let _ = child.kill();
                let _ = child.wait();
                panic!("ND1_CONTROL_FIXTURE_TIMEOUT");
            }
            std::thread::sleep(Duration::from_millis(2));
        }
        let output = good(child.wait_with_output());
        assert!(output.status.success(), "ND1_CONTROL_FIXTURE");
        assert!(output.stderr.is_empty(), "ND1_CONTROL_FIXTURE_STDERR");
        Zeroizing::new(output.stdout)
    }
    fn refused(result: Result<AuthenticatedEnvelope>) -> EnvelopeError {
        match result {
            Ok(_) => panic!("ND1_CONTROL_UNEXPECTED_TOKEN"),
            Err(error) => error,
        }
    }
    /// Requires final source-bound immutable roles and a fresh owner-private
    /// parent. Explicit ignored selection keeps ordinary/default tests inert.
    #[test]
    #[ignore = "requires the S16 pinned ND1 roles and exclusive private capture root"]
    fn real_worker_and_six_caller_controls() {
        let worker_path =
            PathBuf::from(std::env::var_os("CEC_PNDR_ND1_WORKER").expect("ND1_CONTROL_WORKER"));
        let fixture_path =
            PathBuf::from(std::env::var_os("CEC_PNDR_ND1_FIXTURE").expect("ND1_CONTROL_FIXTURE"));
        let root =
            PathBuf::from(std::env::var_os("CEC_PNDR_ND1_CONTROL_ROOT").expect("ND1_CONTROL_ROOT"));
        good(fs::DirBuilder::new().mode(0o700).create(&root));
        let meta = good(fs::metadata(&root));
        assert_eq!(meta.mode() & 0o7777, 0o700);
        assert_eq!(meta.uid(), unsafe { libc::geteuid() });
        let expected: [u8; 32] = Sha256::digest(good(fs::read(&worker_path))).into();
        let worker = good(PinnedWorker::pin(&worker_path, expected));
        let generated = invoke(&fixture_path, b"PNDRNAMF\x01\x01");
        assert_eq!(generated.len(), 1248);
        let seed: [u8; 32] = good(generated[..32].try_into());
        let context = good(Context::new(
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            codec::Purpose::Delivery,
            1,
            1,
        ));
        let recovered = invoke(&fixture_path, b"PNDRNAMF\x01\x01");
        let mut owner = [0; 32];
        owner[0] = 11;
        let mut rho = [0; 32];
        rho[0] = 13;
        let association = codec::Association {
            recipient: owner,
            delivery_key: good(codec::key_id(&generated[32..])),
            recovery_key: good(codec::key_id(&recovered[32..])),
            generation: 1,
            purpose: codec::KeyPurpose::Delivery,
        };
        let plain = good(
            Payload {
                request: None,
                context: [8; 32],
                transaction: [9; 32],
                output_index: 6,
                opening: codec::Opening {
                    asset: [7; 32],
                    amount: 17,
                    owner: good(codec::FieldBytes::new(owner)),
                    rho: good(codec::FieldBytes::new(rho)),
                },
                association: association.clone(),
            }
            .encode(),
        );
        let mut q = Zeroizing::new(b"PNDRNAMF\x01\x02".to_vec());
        q.extend(seed);
        q.extend(context.encode().as_slice());
        q.extend(plain.as_slice());
        let frame = invoke(&fixture_path, &q);
        let grant = DeliveryGrant::new(seed, context.clone(), association.clone());
        let token = good(open(&worker, &grant, &frame, Duration::from_secs(5)));
        assert!(token.request_bound());
        assert_eq!(token.child_exit_code(), 0);
        assert!(token.payload().is_ok());
        let wrong = DeliveryGrant::new([0; 32], context.clone(), association.clone());
        let error = refused(open(&worker, &wrong, &frame, Duration::from_secs(5)));
        assert_eq!(error.kind(), ErrorKind::Authentication);
        assert_eq!(error.exit_code(), Some(0));
        let mut altered = frame.to_vec();
        *altered.last_mut().expect("ND1_CONTROL_FRAME") ^= 1;
        assert_eq!(
            refused(open(&worker, &grant, &altered, Duration::from_secs(5))).kind(),
            ErrorKind::Authentication
        );
        let foreign = good(Context::new(
            [0; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            codec::Purpose::Delivery,
            1,
            1,
        ));
        assert_eq!(
            refused(open(
                &worker,
                &DeliveryGrant::new(seed, foreign, association.clone()),
                &frame,
                Duration::from_secs(5)
            ))
            .kind(),
            ErrorKind::Authentication
        );
        let encoded_path = hex::encode(worker_path.as_os_str().as_encoded_bytes());
        for (index, mutation, kind) in [
            (0, "r=b''", ErrorKind::Output),
            (1, "r=r+b'!'", ErrorKind::Output),
            (2, "r=r[:-1]", ErrorKind::Output),
            (3, "r=r[:15]+bytes([r[15]^1])+r[16:]", ErrorKind::Output),
            (
                4,
                "sys.stdout.buffer.write(r);sys.stdout.buffer.flush();sys.exit(7)",
                ErrorKind::Child,
            ),
            (5, "time.sleep(10)", ErrorKind::Timeout),
        ] {
            let script = format!(
                "#!/usr/bin/python3\nimport sys,os,subprocess,time\nq=sys.stdin.buffer.read(32769)\np=subprocess.run([os.fsdecode(bytes.fromhex('{encoded_path}'))],input=q,stdout=subprocess.PIPE,stderr=subprocess.PIPE,timeout=5)\nr=p.stdout\n{mutation}\nsys.stdout.buffer.write(r)\n"
            );
            let path = root.join(format!("control-{index}"));
            good(fs::write(&path, script.as_bytes()));
            good(fs::set_permissions(
                &path,
                fs::Permissions::from_mode(0o500),
            ));
            let digest = Sha256::digest(script.as_bytes()).into();
            let pinned = good(PinnedWorker::pin(&path, digest));
            let error = refused(open(
                &pinned,
                &grant,
                &frame,
                if index == 5 {
                    Duration::from_millis(100)
                } else {
                    Duration::from_secs(5)
                },
            ));
            assert_eq!(error.kind(), kind, "ND1_CONTROL_CLASS");
            let out = root.join(format!("control-{index}-stdout"));
            let err = root.join(format!("control-{index}-stderr"));
            for (path, bytes) in [(out, error.stdout_capture()), (err, error.stderr_capture())] {
                let mut output = good(
                    OpenOptions::new()
                        .write(true)
                        .create_new(true)
                        .mode(0o600)
                        .open(path),
                );
                good(output.write_all(bytes));
            }
        }
    }
}
