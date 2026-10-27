//! Default-off native S17 ND1 seal boundary. Public-key-only requests use a
//! separately pinned role; sealing alone conveys no release or monetary authority.
use cec_crypto::pndr_nd1::{self as codec, Context};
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
/// Exact returned ciphertext, constructed only by the pinned seal caller after
/// bounded request binding, complete EOF, empty diagnostics, and normal exit.
/// This token is private DATA, not a provider receipt or outward release grant.
pub struct SealedEnvelope {
    context: Context,
    frame: Zeroizing<Vec<u8>>,
    child_status: ExitStatus,
}
impl SealedEnvelope {
    pub fn context(&self) -> &Context {
        &self.context
    }
    pub fn frame(&self) -> &[u8] {
        &self.frame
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

/// One public-key-only child. The expected executable digest must originate in
/// the reviewed source/role manifest, never a digest discovered from this path.
/// Call once for a new exact candidate; retries retain returned frame bytes.
pub fn seal(
    worker: &PinnedSealWorker,
    public_key: &[u8],
    plaintext: &[u8],
    context: &Context,
    timeout: Duration,
) -> Result<SealedEnvelope> {
    seal_with_policy(
        worker,
        public_key,
        plaintext,
        context,
        timeout,
        codec::EnvelopePolicy::Current,
    )
}
/// Persist and retry the exact bytes from the sole current envelope class.
pub fn seal_with_policy(
    worker: &PinnedSealWorker,
    public_key: &[u8],
    plaintext: &[u8],
    context: &Context,
    timeout: Duration,
    policy: codec::EnvelopePolicy,
) -> Result<SealedEnvelope> {
    context
        .validate_plaintext(plaintext)
        .map_err(|_| SealError::new(ErrorKind::Input))?;
    let public_key = public_key
        .try_into()
        .map_err(|_| SealError::new(ErrorKind::Input))?;
    if timeout.is_zero() || timeout > Duration::from_secs(120) {
        return Err(SealError::new(ErrorKind::Input));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| SealError::new(ErrorKind::Input))?;
    let mut association = [0; 32];
    OsRng
        .try_fill_bytes(&mut association)
        .map_err(|_| SealError::new(ErrorKind::Random))?;
    let raw = codec::SealRequest {
        association,
        context: context.clone(),
        public_key,
        plaintext: Zeroizing::new(plaintext.to_vec()),
    }
    .encode_for_policy(policy)
    .map_err(|_| SealError::new(ErrorKind::Input))?;
    let binding = codec::request_binding(&raw);
    let mut evidence = exchange(worker, &raw, deadline)?;
    let frame =
        match codec::decode_seal_response_for_policy(&evidence.stdout, &binding, context, policy) {
            Ok(frame) => frame,
            Err(_) => {
                evidence.kind = ErrorKind::Output;
                return Err(evidence);
            }
        };
    Ok(SealedEnvelope {
        context: context.clone(),
        frame: Zeroizing::new(frame.to_vec()),
        child_status: evidence
            .status
            .ok_or_else(|| SealError::new(ErrorKind::Child))?,
    })
}

/// Bounded shared local IPC transport. The contact-history role has its own
/// pinned wrapper and grammar; this returns bytes, never a live authorization.
pub(crate) fn exchange_bounded(
    worker: &PinnedSealWorker,
    raw: &[u8],
    timeout: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    if raw.is_empty()
        || raw.len() > codec::INPUT_CAP
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(SealError::new(ErrorKind::Input));
    }
    let deadline = Instant::now()
        .checked_add(timeout)
        .ok_or_else(|| SealError::new(ErrorKind::Input))?;
    Ok(exchange(worker, raw, deadline)?.stdout)
}

/// One bounded pipe exchange, also used by sentinel tests. Success requires both
/// output EOFs and a reaped normal exit, not merely a complete-looking response.
fn exchange(worker: &PinnedSealWorker, raw: &[u8], deadline: Instant) -> Result<SealError> {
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

#[cfg(test)]
mod tests {
    use super::*;
    use cec_crypto::pndr_nd1::{Association, KeyPurpose, Payload, Purpose};
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        path::PathBuf,
    };
    fn good<T>(result: std::result::Result<T, impl Sized>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => panic!("SEAL_CONTROL_SETUP"),
        }
    }
    fn refused(result: Result<SealedEnvelope>) -> SealError {
        match result {
            Err(error) => error,
            Ok(_) => panic!("SEAL_CONTROL_UNEXPECTED"),
        }
    }
    fn data() -> (Context, Zeroizing<Vec<u8>>) {
        let context = good(Context::new(
            [1; 32],
            [2; 32],
            [3; 32],
            [4; 32],
            Purpose::Delivery,
            1,
            1,
        ));
        let mut owner = [0; 32];
        owner[0] = 11;
        let mut rho = [0; 32];
        rho[0] = 13;
        let plain = good(
            Payload {
                context: [8; 32],
                transaction: [9; 32],
                output_index: 6,
                opening: codec::Opening {
                    asset: [7; 32],
                    amount: 17,
                    owner: good(codec::FieldBytes::new(owner)),
                    rho: good(codec::FieldBytes::new(rho)),
                },
                association: Association {
                    recipient: owner,
                    delivery_key: good(codec::key_id(&[0; codec::DELIVERY_PUBLIC_KEY_LEN])),
                    recovery_key: [2; 32],
                    generation: 1,
                    purpose: KeyPurpose::Delivery,
                },
            }
            .encode(),
        );
        (context, plain)
    }
    fn private_root() -> PathBuf {
        let parent = PathBuf::from(
            std::env::var_os("CEC_PNDR_SEAL_CONTROL_ROOT").expect("SEAL_CONTROL_ROOT"),
        );
        let metadata = good(fs::symlink_metadata(&parent));
        assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
        assert_eq!(metadata.mode() & 0o7777, 0o700);
        assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
        let mut nonce = [0; 16];
        good(OsRng.try_fill_bytes(&mut nonce));
        let root = parent.join(format!("seal_controls_{}", hex::encode(nonce)));
        good(fs::DirBuilder::new().mode(0o700).create(&root));
        root
    }
    fn control(root: &Path, name: &str, body: &str) -> PinnedSealWorker {
        let path = root.join(name);
        let script = format!(
            "#!/usr/bin/python3\nimport sys,hashlib,struct,time,os\nq=sys.stdin.buffer.read(32769)\nf=b'PNDRNAME\\x01\\x00\\x64\\x7a\\x00\\x01\\x00\\x03'+struct.pack('>HI',1120,906)+bytes(1120+906)\nr=b'CEC-NAM-SEAL-R\\x01'+hashlib.sha256(q).digest()+struct.pack('>I',len(f))+f\n{body}\n"
        );
        let mut file = good(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(&path),
        );
        good(file.write_all(script.as_bytes()));
        drop(file);
        good(fs::set_permissions(
            &path,
            fs::Permissions::from_mode(0o500),
        ));
        let digest: [u8; 32] = Sha256::digest(script.as_bytes()).into();
        let mut manifest = good(
            OpenOptions::new()
                .append(true)
                .create(true)
                .mode(0o600)
                .open(root.join("seal_control_roles.jsonl")),
        );
        let row = serde_json::json!({"role":name,"sha256":hex::encode(digest),"mode":"0500",
            "source":"crates/cec-wallet/src/pndr_seal.rs::tests::control",
            "synthetic_only":true});
        good(writeln!(manifest, "{row}"));
        good(PinnedSealWorker::pin(&path, digest))
    }
    fn retain(root: &Path, name: &str, error: &SealError) {
        for (suffix, bytes) in [
            ("stdout", error.stdout_capture()),
            ("stderr", error.stderr_capture()),
        ] {
            let mut file = good(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(root.join(format!("{name}_{suffix}"))),
            );
            good(file.write_all(bytes));
        }
    }
    #[test]
    #[ignore = "requires exclusive S24 private capture parent"]
    fn s24_requested_profile_refuses_downgrade() {
        let root = private_root();
        let (context, plain) = data();
        let public_key = [0; codec::DELIVERY_PUBLIC_KEY_LEN];
        let worker = control(
            &root,
            "old_frame",
            "r=r.replace(b\'PNDRNAME\',b\'PNDRND1E\',1)\nsys.stdout.buffer.write(r)",
        );
        let error = refused(seal_with_policy(
            &worker,
            &public_key,
            &plain,
            &context,
            Duration::from_secs(5),
            codec::EnvelopePolicy::Current,
        ));
        retain(&root, "downgrade", &error);
        assert_eq!(error.kind(), ErrorKind::Output);
        assert_eq!(error.exit_code(), Some(0));
        assert_eq!(error.signal(), None);
        let worker = control(
            &root,
            "s24_matching",
            "assert q[:15] == b'CEC-NAM-SEAL-Q\\x01'\nf=b'PNDRNAME\\x01\\x00\\x64\\x7a\\x00\\x01\\x00\\x03'+struct.pack('>HI',1120,906)+bytes(1120+906)\nr=b'CEC-NAM-SEAL-R\\x01'+hashlib.sha256(q).digest()+struct.pack('>I',len(f))+f\nsys.stdout.buffer.write(r)",
        );
        let token = good(seal_with_policy(
            &worker,
            &public_key,
            &plain,
            &context,
            Duration::from_secs(5),
            codec::EnvelopePolicy::Current,
        ));
        assert_eq!(token.frame().len(), codec::PADDED_FRAME_LEN);
        assert_eq!(token.child_exit_code(), 0);
    }

    /// No secrets or crypto are used. Synthetic sentinel children exercise the
    /// actual pinned process caller before the real worker receives plaintext.
    #[test]
    #[ignore = "requires exclusive S17 private capture parent"]
    fn synthetic_caller_controls() {
        let root = private_root();
        let (context, plain) = data();
        let public_key = [0; codec::DELIVERY_PUBLIC_KEY_LEN];
        let worker = control(&root, "valid", "sys.stdout.buffer.write(r)");
        let token = good(seal(
            &worker,
            &public_key,
            &plain,
            &context,
            Duration::from_secs(5),
        ));
        assert_eq!(token.child_exit_code(), 0);
        assert!(token.child_signal().is_none());
        assert_eq!(token.frame().len(), codec::NOTE_FRAME_LEN);
        assert!(token.context() == &context);
        for (name, body, kind, timeout) in [
            ("empty", "pass", ErrorKind::Output, 5000),
            (
                "trailing",
                "sys.stdout.buffer.write(r+b'!')",
                ErrorKind::Output,
                5000,
            ),
            (
                "truncated",
                "sys.stdout.buffer.write(r[:-1])",
                ErrorKind::Output,
                5000,
            ),
            (
                "wrong_binding",
                "r=bytearray(r);r[15]^=1;sys.stdout.buffer.write(r)",
                ErrorKind::Output,
                5000,
            ),
            (
                "nonzero",
                "sys.stdout.buffer.write(r);sys.exit(7)",
                ErrorKind::Child,
                5000,
            ),
            (
                "signal",
                "sys.stdout.buffer.write(r);sys.stdout.buffer.flush();os.kill(os.getpid(),15)",
                ErrorKind::Child,
                5000,
            ),
            (
                "stderr",
                "sys.stdout.buffer.write(r);sys.stderr.buffer.write(b'SYNTHETIC_DIAGNOSTIC_SENTINEL')",
                ErrorKind::Output,
                5000,
            ),
            (
                "overflow",
                "sys.stdout.buffer.write(bytes(8193))",
                ErrorKind::Output,
                5000,
            ),
            ("timeout", "time.sleep(10)", ErrorKind::Timeout, 100),
            (
                "missing_eof",
                "sys.stdout.buffer.write(r);sys.stdout.buffer.flush();time.sleep(10)",
                ErrorKind::Timeout,
                100,
            ),
            (
                "descendant_eof",
                "pid=os.fork()\nif pid==0: time.sleep(10)\nelse: sys.stdout.buffer.write(r)",
                ErrorKind::Timeout,
                100,
            ),
        ] {
            let worker = control(&root, name, body);
            let error = refused(seal(
                &worker,
                &public_key,
                &plain,
                &context,
                Duration::from_millis(timeout),
            ));
            assert_eq!(error.kind(), kind, "SEAL_CONTROL_CLASS");
            if name == "nonzero" {
                assert_eq!(error.exit_code(), Some(7));
            }
            if name == "signal" {
                assert_eq!(error.signal(), Some(15));
            }
            if name == "stderr" {
                assert!(error.stderr_capture() == b"SYNTHETIC_DIAGNOSTIC_SENTINEL");
            }
            retain(&root, name, &error);
        }
        let path = root.join("valid");
        let pin_error = match PinnedSealWorker::pin(&path, [0; 32]) {
            Err(error) => error,
            Ok(_) => panic!("SEAL_CONTROL_WRONG_PIN"),
        };
        assert_eq!(pin_error.kind(), ErrorKind::Worker);
        // The held descriptor continues to select the reviewed bytes after a
        // pathname rename/replacement; this does not pin a mutable pathname.
        good(fs::rename(&path, root.join("valid-retained")));
        let replacement = control(&root, "valid", "sys.exit(7)");
        assert!(
            seal(
                &worker,
                &public_key,
                &plain,
                &context,
                Duration::from_secs(5)
            )
            .is_ok()
        );
        assert_eq!(
            refused(seal(
                &replacement,
                &public_key,
                &plain,
                &context,
                Duration::from_secs(5)
            ))
            .kind(),
            ErrorKind::Child
        );
        assert_eq!(
            refused(seal(
                &worker,
                &public_key[..12],
                &plain,
                &context,
                Duration::from_secs(1)
            ))
            .kind(),
            ErrorKind::Input
        );
        assert_eq!(
            refused(seal(&worker, &public_key, &plain, &context, Duration::ZERO)).kind(),
            ErrorKind::Input
        );
    }
    /// Requires a source-bound product sealer. Key generation/opening use the
    /// distinct fixture/open roles, and are never selected by the product IPC.
    #[test]
    #[ignore = "requires source-bound S17 seal, S16 open and fixture role pins"]
    fn real_seal_worker_roundtrip() {
        use crate::pndr_envelope::{DeliveryGrant, PinnedWorker};
        let role_path = |name: &str| PathBuf::from(std::env::var_os(name).expect("SEAL_ROLE_PATH"));
        let pin_hash = |name: &str| -> [u8; 32] {
            let raw = good(hex::decode(std::env::var(name).expect("SEAL_ROLE_PIN")));
            good(raw.as_slice().try_into())
        };
        let seal_path = role_path("CEC_PNDR_SEAL_WORKER");
        let open_path = role_path("CEC_PNDR_ND1_WORKER");
        let fixture_path = role_path("CEC_PNDR_ND1_FIXTURE");
        let worker = good(PinnedSealWorker::pin(
            &seal_path,
            pin_hash("CEC_PNDR_SEAL_WORKER_SHA256"),
        ));
        let opener = good(PinnedWorker::pin(
            &open_path,
            pin_hash("CEC_PNDR_ND1_WORKER_SHA256"),
        ));
        // The fixture is pinned with the same checked immutable descriptor, then
        // invoked through its descriptor without accepting a raw mutable path.
        let fixture = good(PinnedSealWorker::pin(
            &fixture_path,
            pin_hash("CEC_PNDR_ND1_FIXTURE_SHA256"),
        ));
        let generated = good(exchange(
            &fixture,
            b"PNDRNAMF\x01\x01",
            Instant::now() + Duration::from_secs(5),
        ));
        let generated = generated.stdout;
        assert_eq!(generated.len(), 32 + codec::DELIVERY_PUBLIC_KEY_LEN);
        let seed = good(generated[..32].try_into());
        let recovered = good(exchange(
            &fixture,
            b"PNDRNAMF\x01\x01",
            Instant::now() + Duration::from_secs(5),
        ));
        let (context, plain) = data();
        let mut payload = good(Payload::decode(&plain));
        payload.association.delivery_key = good(codec::key_id(&generated[32..]));
        payload.association.recovery_key = good(codec::key_id(&recovered.stdout[32..]));
        let association = payload.association.clone();
        let plain = good(payload.encode());
        let sealed = good(seal(
            &worker,
            &generated[32..],
            &plain,
            &context,
            Duration::from_secs(5),
        ));
        let grant = DeliveryGrant::new(seed, context.clone(), association);
        let opened = good(crate::pndr_envelope::open(
            &opener,
            &grant,
            sealed.frame(),
            Duration::from_secs(5),
        ));
        assert!(
            opened.plaintext() == plain.as_slice(),
            "SEAL_REAL_ROUNDTRIP"
        );
        // An open-only role cannot satisfy the seal-only grammar.
        let wrong_role = good(PinnedSealWorker::pin(
            &open_path,
            pin_hash("CEC_PNDR_ND1_WORKER_SHA256"),
        ));
        let error = refused(seal(
            &wrong_role,
            &generated[32..],
            &plain,
            &context,
            Duration::from_secs(5),
        ));
        assert_eq!(error.kind(), ErrorKind::Child);
    }
}
