//! S12b finite component suite; native and X use separate executables/locks.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Seek, SeekFrom, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, Command, ExitStatus, Stdio},
    time::{Duration, Instant},
};
use subject::authority_vault::recovery_contents::financial_journal::{
    self as j, test_support as seam, *,
};
use subject::authority_vault::{self as v, *};
use zeroize::Zeroizing;
const CASES: [&str; 24] = [
    "T01.native_complete_export",
    "T01.metadata_counters",
    "T01.signed_outboxes",
    "T02.prepared_and_lineage",
    "T02.notes_and_change",
    "T02.large_native_blob",
    "T03.native_exact_import",
    "T03.ancestry_not_compacted",
    "T04.known_older_selection",
    "T04.same_position_substitution",
    "T04.unknown_freshness_guarded",
    "T05.owner_manifest_and_chunks",
    "T05.wrong_root_route_context",
    "T05.base_reseal_not_owner",
    "T06.chunk_integrity",
    "T06.order_omission_transplant",
    "T06.canonical_bounds",
    "T07.missing_native_ancestor",
    "T07.corrupt_native_dependency",
    "T07.native_guard_preservation",
    "T08.scoped_authority",
    "T08.no_live_conversion",
    "T08.private_evidence_and_handoff",
    "T03.fresh_restore_zero_regeneration",
];
const IPC: usize = 65532;
fn io<T>(x: std::io::Result<T>) -> Result<T> {
    x.map_err(|_| Error::Storage)
}
fn need(x: bool) -> Result<()> {
    if x { Ok(()) } else { Err(Error::Encoding) }
}
fn refused<T>(x: Result<T>, e: Error) -> Result<()> {
    match x {
        Err(actual) if actual == e => Ok(()),
        _ => Err(Error::Encoding),
    }
}
fn frame(s: &mut UnixStream, b: &[u8]) -> Result<()> {
    need(b.len() <= IPC)?;
    io(s.write_all(&(b.len() as u32).to_be_bytes()))?;
    io(s.write_all(b))
}
fn recv(s: &mut UnixStream) -> Result<Zeroizing<Vec<u8>>> {
    let mut n = [0; 4];
    io(s.read_exact(&mut n))?;
    let n = u32::from_be_bytes(n) as usize;
    need(n <= IPC)?;
    let mut b = Zeroizing::new(vec![0; n]);
    io(s.read_exact(&mut b))?;
    Ok(b)
}
fn file_new(p: &Path) -> Result<File> {
    io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(p))
}
fn send_file(s: &mut UnixStream, f: &mut File) -> Result<()> {
    let mut b = Zeroizing::new([0; IPC]);
    let mut n = 0u64;
    loop {
        let k = io(f.read(&mut *b))?;
        if k == 0 {
            break;
        }
        n += k as u64;
        need(n <= 200 * 1024 * 1024)?;
        frame(s, &b[..k])?;
    }
    frame(s, &[])
}
fn recv_file(s: &mut UnixStream, p: &Path) -> Result<()> {
    let mut f = file_new(p)?;
    let mut n = 0u64;
    loop {
        let b = recv(s)?;
        if b.is_empty() {
            break;
        }
        n += b.len() as u64;
        need(n <= 200 * 1024 * 1024)?;
        io(f.write_all(&b))?;
    }
    io(f.sync_all())
}
fn dir(p: &Path) -> Result<()> {
    io(fs::DirBuilder::new().mode(0o700).create(p))
}
fn random() -> Result<[u8; 32]> {
    let mut b = [0; 32];
    getrandom::fill(&mut b).map_err(|_| Error::Random)?;
    Ok(b)
}
fn enrolled(bytes: &[u8]) -> Result<Enrollment> {
    let mut r = v::Reader::new(bytes);
    let e = Enrollment::decode(&mut r)?;
    r.end()?;
    Ok(e)
}
fn encode_enrollment(e: &Enrollment) -> Vec<u8> {
    let mut b = Vec::new();
    e.encode(&mut b);
    b
}
fn identity(pid: u32) -> Result<u64> {
    let t = io(fs::read_to_string(format!("/proc/{pid}/stat")))?;
    t.rsplit_once(')')
        .ok_or(Error::Storage)?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or(Error::Storage)?
        .parse()
        .map_err(|_| Error::Storage)
}
fn private_root(root: &Path) -> Result<File> {
    need(root.is_absolute())?;
    for ancestor in root.ancestors() {
        need(io(fs::symlink_metadata(ancestor))?.is_dir())?;
    }
    let f = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root))?;
    let m = io(f.metadata())?;
    need(m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700)?;
    Ok(f)
}
fn absent(p: &Path) -> Result<()> {
    match fs::symlink_metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(()),
        _ => Err(Error::Storage),
    }
}
fn private_file(f: &File, limit: u64) -> Result<()> {
    let m = io(f.metadata())?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600
            && m.nlink() == 1
            && m.len() <= limit,
    )
}
fn sink(parent: &File, name: &str, append: bool) -> Result<File> {
    let name = std::ffi::CString::new(name).map_err(|_| Error::Storage)?;
    let flags = libc::O_WRONLY | libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK;
    let flags = flags | if append { libc::O_APPEND } else { 0 };
    let mut fd = unsafe {
        libc::openat(
            parent.as_raw_fd(),
            name.as_ptr(),
            flags | libc::O_CREAT | libc::O_EXCL,
            0o600,
        )
    };
    if fd < 0
        && append
        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::AlreadyExists
    {
        fd = unsafe { libc::openat(parent.as_raw_fd(), name.as_ptr(), flags) };
    }
    if fd < 0 {
        return Err(Error::Storage);
    }
    let f = unsafe { File::from_raw_fd(fd) };
    private_file(&f, if append { 1024 } else { 0 })?;
    Ok(f)
}
fn setup_root(root: &Path) -> Result<()> {
    let _parent = private_root(root)?;
    for name in [
        "producer",
        "batch",
        "fresh-restore",
        "exits.txt",
        "child-1.stdout",
        "child-1.stderr",
        "child-2.stdout",
        "child-2.stderr",
        "child-4.stdout",
        "child-4.stderr",
    ] {
        absent(&root.join(name))?;
    }
    Ok(())
}
struct Owned {
    child: Child,
    start: u64,
    executable: (u64, u64),
    reaped: Option<ExitStatus>,
    socket: UnixStream,
    role: u8,
    exits: File,
    stdout_sink: File,
    stderr_sink: File,
    diagnostics: Option<(Vec<u8>, Vec<u8>)>,
    evidence_failed: bool,
}
impl Owned {
    fn record(&mut self, s: ExitStatus) -> Result<()> {
        // Observation precedes every fallible retention operation. A failed
        // ledger write must never turn a reaped child back into a live child.
        self.reaped = Some(s);
        let text = format!("EXIT {} {:?} {:?}\n", self.role, s.code(), s.signal());
        if self.role != 3 {
            let mut out = std::io::stdout().lock();
            if out
                .write_all(text.as_bytes())
                .and_then(|_| out.flush())
                .is_err()
            {
                self.evidence_failed = true;
            }
        }
        // Role3's established parent capture is this pre-opened private ledger;
        // successful fresh-probe stdout must remain empty. On retention error,
        // its already-open stderr pipe carries the actual observation instead.
        if self
            .exits
            .write_all(text.as_bytes())
            .and_then(|_| self.exits.sync_data())
            .is_err()
        {
            self.evidence_failed = true;
        }
        if self.evidence_failed {
            self.evidence_failure();
            return Err(Error::Storage);
        }
        Ok(())
    }
    fn evidence_failure(&mut self) {
        self.evidence_failed = true;
        if let Some(s) = self.reaped {
            let _ = writeln!(
                std::io::stderr(),
                "EXIT {} {:?} {:?}",
                self.role,
                s.code(),
                s.signal()
            );
        }
        let _ = writeln!(
            std::io::stderr(),
            "S12B_EVIDENCE_RETENTION_FAILURE {}",
            self.role
        );
    }
    fn drain(&mut self) -> Result<()> {
        if self.diagnostics.is_none() {
            fn read_pipe<P: Read + AsRawFd>(
                pipe: Option<P>,
                data: &mut Vec<u8>,
            ) -> std::io::Result<()> {
                if let Some(mut p) = pipe {
                    // Do not block on an inherited writer after reaping. A
                    // partial/oversize diagnostic is retained and refuses.
                    let flags = unsafe { libc::fcntl(p.as_raw_fd(), libc::F_GETFL) };
                    if flags < 0
                        || unsafe {
                            libc::fcntl(p.as_raw_fd(), libc::F_SETFL, flags | libc::O_NONBLOCK)
                        } < 0
                    {
                        return Err(std::io::Error::last_os_error());
                    }
                    Read::by_ref(&mut p).take(4097).read_to_end(data)?;
                }
                Ok(())
            }
            let mut out = Vec::new();
            let mut err = Vec::new();
            let out_read = read_pipe(self.child.stdout.take(), &mut out);
            let err_read = read_pipe(self.child.stderr.take(), &mut err);
            let out_write = self
                .stdout_sink
                .write_all(&out)
                .and_then(|_| self.stdout_sink.sync_data());
            let err_write = self
                .stderr_sink
                .write_all(&err)
                .and_then(|_| self.stderr_sink.sync_data());
            self.diagnostics = Some((out, err));
            if out_read.is_err() || err_read.is_err() || out_write.is_err() || err_write.is_err() {
                self.evidence_failure();
            }
        }
        if self.evidence_failed {
            Err(Error::Storage)
        } else {
            Ok(())
        }
    }
    fn finish(&mut self) -> Result<()> {
        let waited = (|| {
            let waiting = Instant::now();
            while self.reaped.is_none() {
                if let Some(s) = io(self.child.try_wait())? {
                    self.record(s)?;
                    break;
                }
                if waiting.elapsed() > Duration::from_secs(180) {
                    let _ = writeln!(
                        std::io::stderr(),
                        "S12B_POST_PROTOCOL_TIMEOUT {}",
                        self.role
                    );
                    return Err(Error::Storage);
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(())
        })();
        // Cleanup and drain happen even if observation/retention failed.
        let stopped = if self.reaped.is_none() {
            self.stop()
        } else {
            Ok(())
        };
        let drained = self.drain();
        if stopped.is_err() && self.reaped.is_none() {
            let _ = writeln!(std::io::stderr(), "S12B_OWNED_REAP_FAILURE {}", self.role);
        }
        waited?;
        stopped?;
        drained?;
        let s = self.reaped.ok_or(Error::Storage)?;
        let (out, err) = self.diagnostics.as_ref().ok_or(Error::Storage)?;
        need(s.success() && err.is_empty() && out.len() <= 4096)?;
        if self.role != 4 {
            let t = std::str::from_utf8(out).map_err(|_| Error::Encoding)?;
            need(t.contains("1 passed; 0 failed") && !t.contains("FAILED"))?;
        } else {
            need(out.is_empty())?;
        }
        Ok(())
    }
    fn stop(&mut self) -> Result<()> {
        if self.reaped.is_some() {
            return Ok(());
        }
        if let Some(s) = io(self.child.try_wait())? {
            return self.record(s);
        }
        self.check_identity()?;
        if unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) } != 0 {
            return Err(Error::Storage);
        }
        let _ = writeln!(std::io::stderr(), "S12B_CLEANUP_SIGNAL {} 15", self.role);
        let until = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(s) = io(self.child.try_wait())? {
                return self.record(s);
            }
            if Instant::now() >= until {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        self.check_identity()?;
        io(self.child.kill())?;
        let _ = writeln!(std::io::stderr(), "S12B_CLEANUP_SIGNAL {} 9", self.role);
        let s = io(self.child.wait())?;
        self.record(s)
    }
    fn check_identity(&self) -> Result<()> {
        need(identity(self.child.id())? == self.start)?;
        let m = io(fs::metadata(format!("/proc/{}/exe", self.child.id())))?;
        need((m.dev(), m.ino()) == self.executable)
    }
}
impl Drop for Owned {
    fn drop(&mut self) {
        if self.stop().is_err() && self.reaped.is_none() {
            let _ = writeln!(std::io::stderr(), "S12B_OWNED_REAP_FAILURE {}", self.role);
        }
        let _ = self.drain();
    }
}
fn spawn(
    exe: &Path,
    native: bool,
    root: &Path,
    childroot: &Path,
    helper: &Path,
    role: u8,
) -> Result<Owned> {
    let parent_dir = private_root(root)?;
    need(childroot.parent() == Some(root))?;
    absent(childroot)?;
    // All fallible sink creation/validation precedes the child. These owned
    // CLOEXEC handles are also used by finish/drop; never reopen create-only files.
    let stdout_sink = sink(&parent_dir, &format!("child-{role}.stdout"), false)?;
    let stderr_sink = sink(&parent_dir, &format!("child-{role}.stderr"), false)?;
    let exits = sink(&parent_dir, "exits.txt", true)?;
    let executable = io(fs::symlink_metadata(exe))?;
    need(executable.is_file())?;
    let executable = (executable.dev(), executable.ino());
    let (parent, child) = io(UnixStream::pair())?;
    io(parent.set_read_timeout(Some(Duration::from_secs(150))))?;
    io(parent.set_write_timeout(Some(Duration::from_secs(150))))?;
    let endpoint = child.as_raw_fd();
    let ppid = unsafe { libc::getpid() };
    let mut command = Command::new(exe);
    if native {
        command.args([
            "--exact",
            "wallet_store::pndr_recovery::tests::ipc_driver",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ]);
        command.env("PNDR_S12B_NATIVE_ROOT", childroot);
    } else {
        command.arg("__restore");
        command
            .env("PNDR_S12B_PRIVATE_DIR", childroot)
            .env("PNDR_S12B_NATIVE_BIN", helper);
    }
    // env_clear must precede the explicit nonsecret settings above.
    command.env_remove("RUST_BACKTRACE");
    let native_root = childroot.to_owned();
    let native_exe = helper.to_owned();
    command.env_clear().env("RAYON_NUM_THREADS", "4");
    if native {
        command.env("PNDR_S12B_NATIVE_ROOT", &native_root);
    } else {
        command
            .env("PNDR_S12B_PRIVATE_DIR", &native_root)
            .env("PNDR_S12B_NATIVE_BIN", &native_exe);
    }
    command
        .current_dir("/")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    unsafe {
        command.pre_exec(move || {
            let zero = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            if libc::setsid() < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGTERM) < 0
                || libc::getppid() != ppid
                || libc::setrlimit(libc::RLIMIT_CORE, &zero) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            if libc::dup2(endpoint, 3) < 0
                || libc::fcntl(3, libc::F_SETFD, 0) < 0
                || libc::close_range(4, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let process = command.spawn().map_err(|_| {
        let _ = writeln!(std::io::stderr(), "S12B_SPAWN_NOT_STARTED {role}");
        Error::Storage
    })?;
    drop(child);
    let mut owned = Owned {
        child: process,
        start: 0,
        executable,
        reaped: None,
        socket: parent,
        role,
        exits,
        stdout_sink,
        stderr_sink,
        diagnostics: None,
        evidence_failed: false,
    };
    match identity(owned.child.id()) {
        Ok(start) => owned.start = start,
        Err(error) => {
            let _ = writeln!(std::io::stderr(), "S12B_IDENTITY_FAILURE {role}");
            // Only this unreaped child owns the peer. Closing IPC makes both
            // fixed helpers stop; do not signal an unverified PID identity.
            // The enclosing suite deadline and parent-death control remain.
            let closed = owned.socket.shutdown(std::net::Shutdown::Both);
            match owned.child.wait() {
                Ok(status) => {
                    let _ = owned.record(status);
                }
                Err(_) => {
                    let _ = writeln!(std::io::stderr(), "S12B_OWNED_REAP_FAILURE {role}");
                }
            }
            if closed.is_err() {
                let _ = writeln!(std::io::stderr(), "S12B_IPC_CLOSE_FAILURE {role}");
            }
            return Err(error);
        }
    }
    Ok(owned)
}
fn counts(b: &[u8], role: u8) -> Result<[u64; 6]> {
    need(b.len() == 48)?;
    let mut r = v::Reader::new(b);
    let mut out = [0; 6];
    for n in &mut out {
        *n = r.u64()?;
    }
    println!(
        "NATIVE_COUNTS {role} proofs={} candidate_verifications={} stored_positive_kats={} note_checks={} imports={} domain_audits={}",
        out[0], out[1], out[2], out[3], out[4], out[5]
    );
    Ok(out)
}
struct Capture {
    descriptor: Zeroizing<Vec<u8>>,
    projection: Zeroizing<Vec<u8>>,
    native: PathBuf,
    stream: PathBuf,
    capsule: Capsule,
    bytes: u64,
    pieces: u64,
}
struct Fixture {
    e: Enrollment,
    recovery: SoftwareBackend,
    grant: SealingGrant,
    early: Capture,
    late: Capture,
    batch: Owned,
    root: PathBuf,
    helper: PathBuf,
    seq: u64,
}
fn capture(producer: &mut Owned, root: &Path, name: &str, g: &SealingGrant) -> Result<Capture> {
    let b = recv(&mut producer.socket)?;
    let mut r = v::Reader::new(&b);
    let descriptor = Zeroizing::new(r.blob(4096)?.to_vec());
    let projection = Zeroizing::new(r.blob(112)?.to_vec());
    r.end()?;
    need(projection.len() == 112)?;
    let native = root.join(format!("{name}.native"));
    recv_file(&mut producer.socket, &native)?;
    let stream = root.join(format!("{name}.stream"));
    let mut out = file_new(&stream)?;
    let mut input = io(File::open(&native))?;
    let (capsule, m) = j::seal_archive(g, &descriptor, &mut input, &mut out)?;
    io(out.sync_all())?;
    io(file_new(&root.join(format!("{name}.capsule")))?.write_all(&capsule.encode()?))?;
    println!(
        "ARCHIVE {name} bytes={} pieces={} max_plain_buffer={} max_frame={}",
        m.bytes, m.pieces, m.max_plain_buffer, m.max_frame
    );
    Ok(Capture {
        descriptor,
        projection,
        native,
        stream,
        capsule,
        bytes: m.bytes,
        pieces: m.pieces,
    })
}
fn setup(root: &Path, helper: &Path) -> Result<Fixture> {
    setup_root(root)?;
    let mut producer = spawn(helper, true, root, &root.join("producer"), helper, 1)?;
    let mut b = vec![1];
    b.extend(random()?);
    b.extend(random()?);
    b.extend(cec_crypto::reference_profile_id());
    b.extend(random()?);
    frame(&mut producer.socket, &b)?;
    let e = enrolled(&recv(&mut producer.socket)?)?;
    let recovery = SoftwareBackend::enroll(e.clone(), Route::Recovery)?;
    let grant = recovery.sealing_grant()?;
    let early = capture(&mut producer, root, "early", &grant)?;
    let late = capture(&mut producer, root, "late", &grant)?;
    let c = counts(&recv(&mut producer.socket)?, 1)?;
    need(c[0] == 2 && c[1] >= 5 && c[2] == 4)?;
    producer.finish()?;
    drop(producer);
    let mut batch = spawn(helper, true, root, &root.join("batch"), helper, 2)?;
    frame(&mut batch.socket, &[2])?;
    Ok(Fixture {
        e,
        recovery,
        grant,
        early,
        late,
        batch,
        root: root.to_owned(),
        helper: helper.to_owned(),
        seq: 0,
    })
}
fn native_import(
    batch: &mut Owned,
    e: &Enrollment,
    d: &[u8],
    f: &mut File,
    known: Option<(u64, &[u8])>,
    guard: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut b = Zeroizing::new(vec![if guard { 3 } else { 2 }]);
    b.extend(encode_enrollment(e));
    v::blob(&mut b, d);
    if let Some((g, h)) = known {
        b.push(1);
        b.extend(g.to_be_bytes());
        v::blob(&mut b, h);
    } else {
        b.push(0);
    }
    frame(&mut batch.socket, &b)?;
    send_file(&mut batch.socket, f)?;
    recv(&mut batch.socket)
}
fn descriptor_position(d: &[u8]) -> Result<(u64, Vec<u8>)> {
    let mut r = v::Reader::new(d);
    r.take(10)?;
    r.blob(64)?;
    r.take(160)?;
    r.u64()?;
    let g = r.u64()?;
    r.take(32)?;
    let h = r.blob(2048)?.to_vec();
    Ok((g, h))
}
impl Fixture {
    fn stage(&mut self, c: &Capsule, path: &Path) -> Result<j::AuthenticatedArchive> {
        self.seq += 1;
        j::authenticate_to(
            &self.recovery,
            &self.e,
            c,
            &mut io(File::open(path))?,
            &self.root.join(format!("stage-{}.partial", self.seq)),
        )
    }
    fn checked_import(
        &mut self,
        early: bool,
        known: Option<(u64, &[u8])>,
        guard: bool,
    ) -> Result<Zeroizing<Vec<u8>>> {
        self.seq += 1;
        let cap = if early { &self.early } else { &self.late };
        let staged = j::authenticate_to(
            &self.recovery,
            &self.e,
            &cap.capsule,
            &mut io(File::open(&cap.stream))?,
            &self.root.join(format!("stage-{}.partial", self.seq)),
        )?;
        staged.with_native_input(|d, file| {
            native_import(&mut self.batch, &self.e, d, file, known, guard)
        })
    }
    fn compare(&mut self, early: bool, guard: bool) -> Result<()> {
        let got = self.checked_import(early, None, guard)?;
        need(got.first() == Some(&0))?;
        need(
            &got[1..]
                == (if early {
                    &*self.early.projection
                } else {
                    &*self.late.projection
                }),
        )
    }
    fn refuse_stream(&mut self, c: &Capsule, path: &Path, e: Error) -> Result<()> {
        refused(self.stage(c, path), e)
    }
}
// Streaming edit of retained outer frame objects, never a whole-stream Vec.
fn transform(
    input: &Path,
    output: &Path,
    mut f: impl FnMut(u64, &[u8]) -> Result<Vec<Vec<u8>>>,
    tail: &[u8],
) -> Result<()> {
    let mut r = io(File::open(input))?;
    let mut w = file_new(output)?;
    let mut magic = [0; 9];
    io(r.read_exact(&mut magic))?;
    io(w.write_all(&magic))?;
    let mut index = 0;
    loop {
        let mut n = [0; 4];
        io(r.read_exact(&mut n))?;
        let n = u32::from_be_bytes(n) as usize;
        if n == 0 {
            break;
        }
        need(n <= v::FRAME_CAP)?;
        let mut b = vec![0; n];
        io(r.read_exact(&mut b))?;
        for frame in f(index, &b)? {
            need(frame.len() <= v::FRAME_CAP)?;
            io(w.write_all(&(frame.len() as u32).to_be_bytes()))?;
            io(w.write_all(&frame))?;
        }
        index += 1;
    }
    io(w.write_all(&0u32.to_be_bytes()))?;
    io(w.write_all(tail))?;
    io(w.sync_all())
}
fn outer_copy(c: &Capsule) -> Result<Capsule> {
    Capsule::decode(&c.encode()?)
}
fn native_damage(input: &Path, output: &Path, omit: Option<[u8; 32]>, corrupt: bool) -> Result<()> {
    let mut r = io(File::open(input))?;
    let mut w = file_new(output)?;
    let mut magic = vec![0; b"CEC-WALLET-INDEXED-EXPORT-v2\n".len()];
    io(r.read_exact(&mut magic))?;
    io(w.write_all(&magic))?;
    let mut n = [0; 4];
    io(r.read_exact(&mut n))?;
    let len = u32::from_le_bytes(n) as usize;
    need(len <= 2048)?;
    let mut head = vec![0; len];
    io(r.read_exact(&mut head))?;
    io(w.write_all(&n))?;
    io(w.write_all(&head))?;
    let mut index = 0;
    let mut changed = false;
    loop {
        let mut hash = [0; 32];
        io(r.read_exact(&mut hash))?;
        io(r.read_exact(&mut n))?;
        let len = u32::from_le_bytes(n) as usize;
        if hash == [0; 32] && len == 0 {
            io(w.write_all(&hash))?;
            io(w.write_all(&n))?;
            break;
        }
        need(len > 0 && len <= 2 * 1024 * 1024 + 65536)?;
        let mut bytes = vec![0; len];
        io(r.read_exact(&mut bytes))?;
        if omit == Some(hash) {
            changed = true;
            continue;
        }
        if corrupt && index == 1 {
            bytes[len - 1] ^= 1;
            changed = true;
        }
        io(w.write_all(&hash))?;
        io(w.write_all(&n))?;
        io(w.write_all(&bytes))?;
        index += 1;
    }
    need(changed)?;
    io(w.sync_all())
}
fn selected_manifest(p: &Path) -> Result<[u8; 32]> {
    let mut f = io(File::open(p))?;
    io(f.seek(SeekFrom::Start(
        b"CEC-WALLET-INDEXED-EXPORT-v2\n".len() as u64
    )))?;
    let mut n = [0; 4];
    io(f.read_exact(&mut n))?;
    io(f.seek(SeekFrom::Current(u32::from_le_bytes(n) as i64)))?;
    let mut hash = [0; 32];
    io(f.read_exact(&mut hash))?;
    Ok(hash)
}
fn rewrap_bad(f: &mut Fixture, missing: bool) -> Result<()> {
    let native = f.root.join(if missing {
        "missing-ancestor.native"
    } else {
        "corrupt-index.native"
    });
    native_damage(
        &f.late.native,
        &native,
        if missing {
            Some(selected_manifest(&f.early.native)?)
        } else {
            None
        },
        !missing,
    )?;
    let stream = f.root.join(if missing {
        "missing-ancestor.stream"
    } else {
        "corrupt-index.stream"
    });
    let (c, _) = j::seal_archive(
        &f.grant,
        &f.late.descriptor,
        &mut io(File::open(native))?,
        &mut file_new(&stream)?,
    )?;
    let authenticated = f.stage(&c, &stream)?;
    let result = authenticated
        .with_native_input(|d, file| native_import(&mut f.batch, &f.e, d, file, None, false))?;
    need(result.as_slice() == [1])
}
fn ordinary_case(i: usize, f: &mut Fixture) -> Result<()> {
    match i {
        1 => {
            need(f.late.projection[..32] != f.early.projection[..32])?;
            let (a, _) = descriptor_position(&f.early.descriptor)?;
            let (b, _) = descriptor_position(&f.late.descriptor)?;
            need(b > a)
        }
        2 | 3 | 4 => need(
            f.late.projection.len() == 112
                && f.late.projection[32..64] != f.early.projection[32..64],
        ),
        5 => need(f.late.bytes > 131073 && f.late.pieces > 32),
        6 => f.compare(false, false),
        7 => {
            f.compare(true, false)?;
            let old = selected_manifest(&f.early.native)?;
            let p = f.root.join("ancestry-presence.native");
            native_damage(&f.late.native, &p, Some(old), false)
        }
        8 => {
            let (g, h) = descriptor_position(&f.late.descriptor)?;
            let result = f.checked_import(true, Some((g, &h)), false)?;
            need(result.as_slice() == [2])
        }
        9 => {
            let (g, mut h) = descriptor_position(&f.late.descriptor)?;
            h[0] ^= 1;
            let result = f.checked_import(false, Some((g, &h)), false)?;
            need(result.as_slice() == [2])?;
            let cap =
                seam::wrong_descriptor(&f.recovery, &f.e, &f.late.capsule, &f.early.descriptor)?;
            let stream = f.late.stream.clone();
            let stage = f.stage(&cap, &stream)?;
            let result = stage.with_native_input(|d, file| {
                native_import(&mut f.batch, &f.e, d, file, None, false)
            })?;
            need(result.as_slice() == [2])
        }
        10 => f.compare(true, false),
        11 => {
            let before = v::metrics();
            let a = f.late.capsule.encode()?;
            let b = f.late.capsule.encode()?;
            need(a == b && v::metrics().seals == before.seals)?;
            let cap = outer_copy(&f.late.capsule)?;
            let path = f.late.stream.clone();
            f.stage(&cap, &path)?;
            let bad = seam::root_tamper(&cap);
            let before = v::metrics();
            refused(f.stage(&bad, &path), Error::CapsuleAuthentication)?;
            need(v::metrics().opens == before.opens)
        }
        12 => {
            let wrong = SoftwareBackend::enroll(f.e.clone(), Route::Recovery)?;
            let path = f.late.stream.clone();
            f.seq += 1;
            refused(
                j::authenticate_to(
                    &wrong,
                    &f.e,
                    &f.late.capsule,
                    &mut io(File::open(&path))?,
                    &f.root.join(format!("wrong-{}", f.seq)),
                ),
                Error::CapsuleAuthentication,
            )?;
            let c = seam::local_route(&f.late.capsule);
            refused(f.stage(&c, &path), Error::Permission)?;
            let mut foreign = f.e.clone();
            foreign.network = random()?;
            foreign.vault = random()?;
            f.seq += 1;
            refused(
                j::authenticate_to(
                    &f.recovery,
                    &foreign,
                    &f.late.capsule,
                    &mut io(File::open(&path))?,
                    &f.root.join(format!("foreign-{}", f.seq)),
                ),
                Error::Context,
            )
        }
        13 => {
            let (c, control) = seam::root_reseal_without_mac(&f.recovery, &f.e, &f.late.capsule)?;
            need(control)?;
            let p = f.late.stream.clone();
            refused(f.stage(&c, &p), Error::CapsuleAuthentication)
        }
        14 => {
            for (n, offset) in [(0, 22usize), (1, 1142), (2, usize::MAX)] {
                let out = f.root.join(format!("changed-{n}.stream"));
                transform(
                    &f.late.stream,
                    &out,
                    |i, b| {
                        let mut b = b.to_vec();
                        if i == 0 {
                            let at = if offset == usize::MAX {
                                b.len() - 1
                            } else {
                                offset
                            };
                            b[at] ^= 1;
                        }
                        Ok(vec![b])
                    },
                    &[],
                )?;
                let cap = outer_copy(&f.late.capsule)?;
                f.refuse_stream(&cap, &out, Error::HpkeAuthentication)?;
            }
            let out = f.root.join("semantic.stream");
            transform(
                &f.late.stream,
                &out,
                |i, b| {
                    Ok(vec![if i == 0 {
                        seam::semantic_piece(&f.recovery, &f.e, &f.late.capsule, i, b)?
                    } else {
                        b.to_vec()
                    }])
                },
                &[],
            )?;
            let cap = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&cap, &out, Error::Completeness)
        }
        15 => {
            let last = f.late.pieces - 1;
            for (label, target) in [("middle", 1), ("last", last)] {
                let out = f.root.join(format!("omit-{label}.stream"));
                transform(
                    &f.late.stream,
                    &out,
                    |i, b| {
                        Ok(if i == target {
                            vec![]
                        } else {
                            vec![b.to_vec()]
                        })
                    },
                    &[],
                )?;
                let cap = outer_copy(&f.late.capsule)?;
                let e = if target == last {
                    Error::Bounds
                } else {
                    Error::HpkeAuthentication
                };
                f.refuse_stream(&cap, &out, e)?;
            }
            let out = f.root.join("duplicate.stream");
            transform(
                &f.late.stream,
                &out,
                |i, b| {
                    Ok(if i == 0 {
                        vec![b.to_vec(), b.to_vec()]
                    } else {
                        vec![b.to_vec()]
                    })
                },
                &[],
            )?;
            let c = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&c, &out, Error::HpkeAuthentication)?;
            let out = f.root.join("reorder.stream");
            let mut first = None;
            transform(
                &f.late.stream,
                &out,
                |i, b| {
                    if i == 0 {
                        first = Some(b.to_vec());
                        Ok(vec![])
                    } else if i == 1 {
                        Ok(vec![b.to_vec(), first.take().ok_or(Error::Encoding)?])
                    } else {
                        Ok(vec![b.to_vec()])
                    }
                },
                &[],
            )?;
            let c = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&c, &out, Error::HpkeAuthentication)?;
            let mut other = io(File::open(&f.early.stream))?;
            io(other.seek(SeekFrom::Start(9)))?;
            let mut n = [0; 4];
            io(other.read_exact(&mut n))?;
            let mut foreign = vec![0; u32::from_be_bytes(n) as usize];
            io(other.read_exact(&mut foreign))?;
            let out = f.root.join("transplant.stream");
            transform(
                &f.late.stream,
                &out,
                |i, b| Ok(vec![if i == 0 { foreign.clone() } else { b.to_vec() }]),
                &[],
            )?;
            let c = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&c, &out, Error::HpkeAuthentication)
        }
        16 => {
            let out = f.root.join("truncated.stream");
            let mut input = io(File::open(&f.late.stream))?;
            let len = io(input.metadata())?.len();
            io(std::io::copy(
                &mut Read::by_ref(&mut input).take(len - 1),
                &mut file_new(&out)?,
            ))?;
            let c = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&c, &out, Error::Storage)?;
            let out = f.root.join("trailing.stream");
            transform(&f.late.stream, &out, |_, b| Ok(vec![b.to_vec()]), &[1])?;
            let c = outer_copy(&f.late.capsule)?;
            f.refuse_stream(&c, &out, Error::Encoding)?;
            for (name, b) in [
                ("version", b"PNDRS12J\x02".to_vec()),
                (
                    "overflow",
                    [b"PNDRS12J\x01".as_slice(), &u32::MAX.to_be_bytes()].concat(),
                ),
            ] {
                let out = f.root.join(format!("{name}.stream"));
                io(file_new(&out)?.write_all(&b))?;
                let c = outer_copy(&f.late.capsule)?;
                f.refuse_stream(
                    &c,
                    &out,
                    if name == "version" {
                        Error::Encoding
                    } else {
                        Error::Bounds
                    },
                )?;
            }
            let over = seam::over_limit(&f.recovery, &f.e, &f.late.capsule)?;
            let p = f.late.stream.clone();
            refused(f.stage(&over, &p), Error::Bounds)
        }
        17 => rewrap_bad(f, true),
        18 => rewrap_bad(f, false),
        19 => f.compare(false, true),
        20 => {
            for domain in [
                Domain::Delivery,
                Domain::Viewing,
                Domain::Discovery,
                Domain::Writer,
            ] {
                let seed = v::Secret::random()?;
                let mut d = v::Descriptor {
                    domain,
                    generation: 1,
                    id: random()?,
                    length: 0,
                    hash: [0; 32],
                };
                let frame = v::encrypt(
                    &seed.public()?,
                    &v::record_plain(&d, b"S12b grant authority control")?,
                    &d.info(&f.e),
                )?;
                d.length = frame.len() as u32;
                d.hash = v::digest(&frame);
                let grant = DomainGrant {
                    enrollment: f.e.clone(),
                    entry: v::Entry {
                        descriptor: d,
                        seed,
                    },
                    frame,
                };
                refused(grant.request_root_administration(), Error::Permission)?;
                refused(
                    seam::raw_wrong_key(&grant.entry.seed, &f.e, &f.late.capsule),
                    Error::HpkeAuthentication,
                )?;
            }
            Ok(())
        }
        21 => {
            f.compare(false, false)?;
            Ok(())
        }
        22 => {
            let m = io(fs::metadata(&f.root))?;
            need(m.mode() & 0o777 == 0o700)?;
            for capture in [&f.early, &f.late] {
                need(capture.pieces <= PIECES_CAP && capture.bytes <= STREAM_CAP)?;
                need(capture.capsule.encode()?.len() < 65536)?;
            }
            Ok(())
        }
        _ => Err(Error::Encoding),
    }
}
fn restore_process() -> Result<()> {
    let root = PathBuf::from(std::env::var_os("PNDR_S12B_PRIVATE_DIR").ok_or(Error::Storage)?);
    let helper = PathBuf::from(std::env::var_os("PNDR_S12B_NATIVE_BIN").ok_or(Error::Storage)?);
    dir(&root)?;
    let mut socket = unsafe { UnixStream::from_raw_fd(3) };
    io(socket.set_read_timeout(Some(Duration::from_secs(150))))?;
    io(socket.set_write_timeout(Some(Duration::from_secs(150))))?;
    let b = recv(&mut socket)?;
    let mut r = v::Reader::new(&b);
    let e = Enrollment::decode(&mut r)?;
    let recovery = SoftwareBackend {
        seed: v::Secret(Zeroizing::new(r.array()?)),
        mac: v::Secret(Zeroizing::new(r.array()?)),
        enrollment: e.clone(),
        route: Route::Recovery,
    };
    let cap = Capsule::decode(r.blob(16431)?)?;
    r.end()?;
    drop(b);
    let stream = root.join("recovered.stream");
    recv_file(&mut socket, &stream)?;
    let a = j::authenticate_to(
        &recovery,
        &e,
        &cap,
        &mut io(File::open(&stream))?,
        &root.join("recovered-native.partial"),
    )?;
    let mut native = spawn(&helper, true, &root, &root.join("native"), &helper, 3)?;
    frame(&mut native.socket, &[2])?;
    let reply =
        a.with_native_input(|d, file| native_import(&mut native, &e, d, file, None, false))?;
    need(reply.first() == Some(&0))?;
    frame(&mut native.socket, &[0])?;
    let counts = recv(&mut native.socket)?;
    need(counts.len() == 48 && counts[..8] == [0; 8])?;
    // Child exit and counters travel privately; stdout remains empty in this probe.
    native.finish()?;
    let mut output = Zeroizing::new(reply.to_vec());
    output.extend_from_slice(&counts);
    frame(&mut socket, &output)
}
fn last_restore(f: Fixture) -> Result<()> {
    let Fixture {
        e,
        recovery,
        grant,
        early,
        late,
        mut batch,
        root,
        helper,
        seq: _,
    } = f;
    frame(&mut batch.socket, &[0])?;
    let c = counts(&recv(&mut batch.socket)?, 2)?;
    need(c[0] == 0)?;
    batch.finish()?;
    drop(batch);
    let expected = Zeroizing::new(late.projection.to_vec());
    let stream = late.stream.clone();
    let capsule = late.capsule.encode()?;
    let mut input = Zeroizing::new(encode_enrollment(&e));
    input.extend(recovery.seed.0.as_slice());
    input.extend(recovery.mac.0.as_slice());
    v::blob(&mut input, &capsule);
    drop(grant);
    drop(early);
    drop(late);
    drop(recovery);
    drop(e);
    let mut child = spawn(
        &io(std::env::current_exe())?,
        false,
        &root,
        &root.join("fresh-restore"),
        &helper,
        4,
    )?;
    frame(&mut child.socket, &input)?;
    drop(input);
    send_file(&mut child.socket, &mut io(File::open(&stream))?)?;
    let reply = recv(&mut child.socket)?;
    need(reply.len() == 1 + 112 + 48 && reply[0] == 0 && reply[1..113] == *expected)?;
    let c = counts(&reply[113..], 3)?;
    need(c[0] == 0 && c[4] == 1)?;
    child.finish()?;
    // The probe has stopped. Forward only its actual bounded native exit
    // record, never a status inferred from a successful delegated reply.
    let _parent = private_root(&root.join("fresh-restore"))?;
    let mut exit_record = io(OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(root.join("fresh-restore/exits.txt")))?;
    private_file(&exit_record, 1024)?;
    let mut text = String::new();
    io(Read::by_ref(&mut exit_record)
        .take(1025)
        .read_to_string(&mut text))?;
    need(text == "EXIT 3 Some(0) None\n")?;
    print!("{text}");
    Ok(())
}
fn run() -> Result<()> {
    let root = PathBuf::from(std::env::var_os("PNDR_S12B_PRIVATE_DIR").ok_or(Error::Storage)?);
    let helper = PathBuf::from(std::env::var_os("PNDR_S12B_NATIVE_BIN").ok_or(Error::Storage)?);
    let mut fixture = None;
    for (i, name) in CASES.iter().enumerate() {
        println!("START {name}");
        let result = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| -> Result<()> {
            if i == 0 {
                let f = setup(&root, &helper)?;
                need(f.early.bytes > 0 && f.late.bytes > f.early.bytes)?;
                fixture = Some(f);
                Ok(())
            } else if i == 23 {
                last_restore(fixture.take().ok_or(Error::Completeness)?)
            } else {
                ordinary_case(i, fixture.as_mut().ok_or(Error::Completeness)?)
            }
        }));
        match result {
            Ok(Ok(())) => println!("PASS {name}"),
            failure => {
                println!("FAIL {name}");
                match failure {
                    Ok(Err(e)) => eprintln!("S12B_FIXED_{e:?}"),
                    _ => eprintln!("S12B_PANIC"),
                };
                for name in &CASES[i + 1..] {
                    println!("NOT_RUN {name}");
                }
                drop(fixture);
                println!("METRICS {:?}", v::metrics());
                return Err(Error::Crypto);
            }
        }
    }
    println!("METRICS {:?}", v::metrics());
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let zero = libc::rlimit {
        rlim_cur: 0,
        rlim_max: 0,
    };
    if unsafe { libc::setrlimit(libc::RLIMIT_CORE, &zero) } != 0 {
        std::process::exit(10);
    }
    let restore = std::env::args().nth(1).as_deref() == Some("__restore");
    let result = if restore { restore_process() } else { run() };
    if result.is_err() {
        std::process::exit(10);
    }
}
