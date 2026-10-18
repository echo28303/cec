//! Finite local S12E service corpus. Runtime values stay in private pipes/files.
//! These tests do not establish native payment or global journal authority.
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;
use mailbox::store::journal as j;
use mailbox::{
    Error, Metrics, Node, Stage, admission as a, catalog as c, metric, protocol as p,
    store::{Limits, Provisioned, Store},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt},
            net::UnixStream,
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Path, PathBuf},
    process::{Child, ChildStdin, ChildStdout, Command, Stdio},
    sync::{
        Arc, Condvar, Mutex, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

enum Failure {
    Service,
    Check,
    Io,
}
impl From<Error> for Failure {
    fn from(_: Error) -> Self {
        Self::Service
    }
}
impl From<std::io::Error> for Failure {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
type R<T = ()> = std::result::Result<T, Failure>;
macro_rules! check {
    ($v:expr) => {
        if !$v {
            return Err(Failure::Check);
        }
    };
}
const CASES: [&str; 24] = [
    "T01.enrolled_empty_cut",
    "T01.prepare_select_roundtrip",
    "T01.exact_retry",
    "T02.context_and_rights",
    "T02.immutable_conflict",
    "T02.stale_parent",
    "T03.prepare_survives_lost_reply",
    "T03.select_reply_loss",
    "T03.obligation_cut_complete",
    "T04.observe_challenge_and_floor",
    "T04.expiry_preserves",
    "T04.corrupt_reopen",
    "T05.fence_success",
    "T05.fence_retry",
    "T05.competing_fences",
    "T06.delayed_old_request",
    "T06.kill_before_fence",
    "T06.kill_after_fence",
    "T07.survivor_A",
    "T07.survivor_B",
    "T07.hidden_suffix_limit",
    "T08.bounds_and_capacity",
    "T08.legacy_isolation",
    "T08.privacy_and_local_scope",
];
#[derive(Default)]
struct Ledger {
    fixtures: u64,
    starts: u64,
    probes: u64,
    live: u64,
    peak: u64,
    kills: u64,
    corrupt: u64,
    abnormal: u64,
    completed: usize,
    failed: bool,
    pending: bool,
    metrics: Vec<u64>,
    partial: bool,
}
static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
fn ledger() -> &'static Mutex<Ledger> {
    LEDGER.get_or_init(|| Mutex::new(Ledger::default()))
}
fn accumulate(m: &[u64]) {
    let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
    if l.metrics.is_empty() {
        l.metrics.resize(m.len(), 0)
    }
    for (i, v) in m.iter().enumerate() {
        if i < l.metrics.len() {
            l.metrics[i] = l.metrics[i].saturating_add(*v)
        }
    }
}
fn case<F: FnOnce() -> R>(i: usize, f: F) -> R {
    println!(
        "{{\"kind\":\"case\",\"id\":\"{}\",\"status\":\"START\"}}",
        CASES[i]
    );
    std::io::stdout().flush()?;
    ledger().lock().unwrap_or_else(|e| e.into_inner()).pending = true;
    let result = f();
    let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
    l.completed = i + 1;
    l.pending = false;
    l.failed = result.is_err();
    println!(
        "{{\"kind\":\"case\",\"id\":\"{}\",\"status\":\"{}\"}}",
        CASES[i],
        if result.is_ok() { "PASS" } else { "FAIL" }
    );
    result
}
fn nullable(v: Option<i32>) -> String {
    v.map_or_else(|| "null".to_owned(), |n| n.to_string())
}
fn child_line(role: &str, slot: u64, s: std::process::ExitStatus, expected: &str) {
    println!(
        "{{\"kind\":\"child\",\"role\":\"{role}\",\"slot\":{slot},\"code\":{},\"signal\":{},\"expected\":\"{expected}\"}}",
        nullable(s.code()),
        nullable(s.signal())
    );
}
fn random() -> R<p::Id> {
    let mut x = [0; 32];
    getrandom::fill(&mut x).map_err(|_| Failure::Io)?;
    Ok(x)
}
fn secret_file(path: &Path) -> R<File> {
    Ok(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)?)
}
fn own_spawn(cmd: &mut Command) -> R<Child> {
    let parent = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
                || libc::getppid() != parent
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    Ok(cmd.spawn()?)
}
fn identity(pid: u32) -> R<String> {
    let raw = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    Ok(raw
        .rsplit_once(')')
        .ok_or(Failure::Check)?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or(Failure::Check)?
        .to_owned())
}
fn bounded_read(reader: &mut ChildStdout, n: usize) -> R<Vec<u8>> {
    check!(n <= 131072);
    let mut raw = vec![0; n];
    let mut offset = 0;
    let end = Instant::now() + Duration::from_secs(8);
    while offset < n {
        let left = end
            .checked_duration_since(Instant::now())
            .ok_or(Failure::Check)?;
        let mut fd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        check!(
            unsafe { libc::poll(&mut fd, 1, left.as_millis().min(i32::MAX as u128) as i32) } > 0
        );
        let got = reader.read(&mut raw[offset..])?;
        check!(got > 0);
        offset += got;
    }
    Ok(raw)
}
fn descriptor_scope() -> bool {
    std::env::vars_os().next().is_none()
        && fs::read_dir("/proc/self/fd").is_ok_and(|r| {
            !r.filter_map(|e| e.ok())
                .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
                .any(|fd| fd > 3)
        })
}
fn emit(out: &Arc<Mutex<std::io::Stdout>>, tag: u8, raw: &[u8]) {
    let mut o = out.lock().unwrap_or_else(|e| e.into_inner());
    let _ = o.write_all(&[tag]);
    let _ = o.write_all(&(raw.len() as u32).to_be_bytes());
    let _ = o.write_all(raw);
    let _ = o.flush();
}
fn words(v: &[u64]) -> Vec<u8> {
    v.iter().flat_map(|n| n.to_be_bytes()).collect()
}
struct TestClock(AtomicU64);
impl a::Clock for TestClock {
    fn seconds(&self) -> mailbox::Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}

struct Proc {
    child: Child,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
    capture: File,
    root: PathBuf,
    start: String,
    slot: u64,
    done: bool,
    expected: &'static str,
}
impl Proc {
    fn spawn(root: &Path, mode: u8) -> R<Self> {
        let slot = {
            let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
            check!(l.starts < 32 && l.live < 2);
            l.starts += 1;
            l.starts
        };
        let err = secret_file(&root.join(format!("provider-{slot}.stderr")))?;
        let capture = secret_file(&root.join(format!("provider-{slot}.pipe")))?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__provider")
            .arg(root)
            .arg(mode.to_string())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(err);
        let child = own_spawn(&mut cmd)?;
        {
            let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
            l.live += 1;
            l.peak = l.peak.max(l.live);
        }
        let mut owned = Self {
            child,
            input: None,
            output: None,
            capture,
            root: root.to_owned(),
            start: String::new(),
            slot,
            done: false,
            expected: "NORMAL",
        };
        owned.input = owned.child.stdin.take();
        owned.output = owned.child.stdout.take();
        owned.start = identity(owned.child.id())?;
        let mut file = OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(
                root.parent()
                    .ok_or(Failure::Check)?
                    .join("owned-processes.txt"),
            )?;
        writeln!(
            file,
            "{} {} {}",
            owned.child.id(),
            owned.start,
            std::env::current_exe()?.display()
        )?;
        file.sync_all()?;
        Ok(owned)
    }
    fn start(root: &Path, mode: u8) -> R<Self> {
        let mut n = Self::spawn(root, mode)?;
        check!(n.event()?.0 == b'R');
        Ok(n)
    }
    fn event(&mut self) -> R<(u8, Vec<u8>)> {
        let out = self.output.as_mut().ok_or(Failure::Check)?;
        let header = bounded_read(out, 5)?;
        let len = u32::from_be_bytes(header[1..5].try_into().map_err(|_| Failure::Check)?) as usize;
        check!(len <= 131072);
        let raw = bounded_read(out, len)?;
        self.capture.write_all(&header)?;
        self.capture.write_all(&raw)?;
        Ok((header[0], raw))
    }
    fn command(&mut self, tag: u8, raw: &[u8]) -> R {
        let input = self.input.as_mut().ok_or(Failure::Check)?;
        input.write_all(&[tag])?;
        input.write_all(&(raw.len() as u32).to_be_bytes())?;
        input.write_all(raw)?;
        input.flush()?;
        Ok(())
    }
    fn ask(&mut self, tag: u8, raw: &[u8]) -> R<Vec<u8>> {
        self.command(tag, raw)?;
        let e = self.event()?;
        check!(e.0 == tag.to_ascii_uppercase());
        Ok(e.1)
    }
    fn oracle(&mut self) -> R<Vec<u64>> {
        let raw = self.ask(b'a', &[])?;
        check!(raw.len() == 64);
        Ok(raw
            .chunks_exact(8)
            .map(|n| u64::from_be_bytes(n.try_into().unwrap()))
            .collect())
    }
    fn metrics(&mut self) -> R<Vec<u64>> {
        let raw = self.ask(b'm', &[])?;
        check!(raw.len() % 8 == 0);
        Ok(raw
            .chunks_exact(8)
            .map(|n| u64::from_be_bytes(n.try_into().unwrap()))
            .collect())
    }
    fn clock(&mut self, now: u64) -> R {
        check!(self.ask(b't', &now.to_be_bytes())? == [0]);
        Ok(())
    }
    fn barrier(&mut self, s: Stage) -> R {
        let e = self.event()?;
        check!(e.0 == b'B' && e.1 == [s as u8]);
        Ok(())
    }
    fn release(&mut self) -> R {
        self.command(b'r', &[])
    }
    fn status(&mut self, s: std::process::ExitStatus) {
        if self.done {
            return;
        }
        self.done = true;
        child_line("provider", self.slot, s, self.expected);
        let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
        l.live = l.live.saturating_sub(1);
        match self.expected {
            "INTENTIONAL_KILL" if s.signal() == Some(9) => l.kills += 1,
            "CORRUPTION_REFUSAL" if s.code() == Some(20) && s.signal().is_none() => l.corrupt += 1,
            "NORMAL" if s.code() == Some(0) && s.signal().is_none() => {}
            _ => l.abnormal += 1,
        };
    }
    fn wait(&mut self) -> R<std::process::ExitStatus> {
        let end = Instant::now() + Duration::from_secs(8);
        loop {
            if let Some(s) = self.child.try_wait()? {
                self.status(s);
                return Ok(s);
            }
            check!(Instant::now() < end);
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn clean_socket(&self) -> R {
        let socket = self.root.join("m.sock");
        match fs::symlink_metadata(&socket) {
            Ok(m) => {
                check!(m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() });
                fs::remove_file(socket)?;
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(Failure::Io),
        }
        Ok(())
    }
    fn stop(&mut self) -> R {
        if self.done {
            return Ok(());
        }
        self.command(b'q', &[])?;
        let e = self.event()?;
        check!(e.0 == b'F' && e.1.len() % 8 == 0);
        let m: Vec<_> =
            e.1.chunks_exact(8)
                .map(|n| u64::from_be_bytes(n.try_into().unwrap()))
                .collect();
        accumulate(&m);
        let s = self.wait()?;
        check!(s.code() == Some(0) && s.signal().is_none());
        check!(!self.root.join("m.sock").exists());
        Ok(())
    }
    fn kill(&mut self) -> R {
        check!(identity(self.child.id())? == self.start);
        let m = self.metrics()?;
        accumulate(&m);
        self.expected = "INTENTIONAL_KILL";
        self.child.kill()?;
        let s = self.wait()?;
        check!(s.code().is_none() && s.signal() == Some(9));
        self.clean_socket()
    }
    fn refused(root: &Path) -> R {
        let mut n = Self::spawn(root, 0)?;
        n.expected = "CORRUPTION_REFUSAL";
        let e = n.event()?;
        check!(e.0 == b'E' && e.1 == [Error::IntegrityFailure as u8]);
        let s = n.wait()?;
        check!(s.code() == Some(20) && s.signal().is_none());
        Ok(())
    }
}
impl Drop for Proc {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        let _ = self.command(b'q', &[]);
        self.input.take();
        let end = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = self.child.kill();
                    break self.child.wait();
                }
            }
        };
        match status {
            Ok(s) => self.status(s),
            Err(_) => {
                eprintln!("S12E_REAP_FAILURE");
                ledger().lock().unwrap_or_else(|e| e.into_inner()).abnormal += 1
            }
        }
        if self.done {
            if self.clean_socket().is_err() {
                eprintln!("S12E_REAP_FAILURE")
            }
        }
    }
}

fn exchange(endpoint: &Path, raw: &[u8]) -> R<Vec<u8>> {
    let mut socket = UnixStream::connect(endpoint)?;
    socket.set_read_timeout(Some(Duration::from_secs(4)))?;
    socket.set_write_timeout(Some(Duration::from_secs(4)))?;
    socket.write_all(raw)?;
    let mut prefix = [0; 4];
    socket.read_exact(&mut prefix)?;
    let n = u32::from_be_bytes(prefix) as usize;
    check!((43..=131072).contains(&n));
    let mut out = prefix.to_vec();
    out.resize(n + 4, 0);
    socket.read_exact(&mut out[4..])?;
    Ok(out)
}
fn refusal(raw: &[u8], e: Error) -> R {
    check!(raw.len() == 47 && raw[14] == e as u8);
    Ok(())
}

fn provider(root: &Path, mode: u8) -> i32 {
    if !descriptor_scope() {
        return 21;
    }
    let clock = Arc::new(TestClock(AtomicU64::new(100)));
    let metrics = Arc::new(Metrics::default());
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let stop = Arc::new(AtomicBool::new(false));
    let release = Arc::new((Mutex::new(0u64), Condvar::new()));
    let mut node = match Node::open_with_clock(root, metrics.clone(), clock.clone()) {
        Ok(n) => n,
        Err(e) => {
            emit(&out, b'E', &[e as u8]);
            return 20;
        }
    };
    let once = Arc::new(AtomicBool::new(false));
    let hook_out = out.clone();
    let hook_stop = stop.clone();
    let hook_release = release.clone();
    node.set_hook(Arc::new(move |stage| {
        let hit = (mode == 1 && stage == Stage::AfterJournalPrepareSync)
            || (mode == 2 && stage == Stage::BeforeJournalBatch)
            || (mode == 3 && stage == Stage::AfterJournalFenceSync)
            || (mode == 4 && stage == Stage::BeforeJournalWork);
        if hit && !once.swap(true, Ordering::SeqCst) {
            emit(&hook_out, b'B', &[stage as u8]);
            let (lock, cv) = &*hook_release;
            let mut n = lock.lock().map_err(|_| Error::StorageUnavailable)?;
            while *n == 0 && !hook_stop.load(Ordering::SeqCst) {
                n = cv.wait(n).map_err(|_| Error::StorageUnavailable)?;
            }
            if hook_stop.load(Ordering::SeqCst) {
                return Err(Error::StorageUnavailable);
            }
            *n -= 1;
        }
        Ok(())
    }));
    let oracle = node.test_store();
    let ctl_stop = stop.clone();
    let ctl_release = release.clone();
    let ctl_out = out.clone();
    let ctl_metrics = metrics.clone();
    let control = thread::spawn(move || {
        let mut input = std::io::stdin();
        loop {
            let mut header = [0; 5];
            if input.read_exact(&mut header).is_err() {
                break;
            }
            let n = u32::from_be_bytes(header[1..].try_into().unwrap()) as usize;
            if n > 131072 {
                break;
            }
            let mut body = Zeroizing::new(vec![0; n]);
            if input.read_exact(&mut body).is_err() {
                break;
            }
            match header[0] {
                b'm' => emit(&ctl_out, b'M', &words(&ctl_metrics.snapshot_s12())),
                b'a' => match oracle.test_journal_oracle() {
                    Ok(a) => emit(&ctl_out, b'A', &words(&a)),
                    Err(e) => emit(&ctl_out, b'E', &[e as u8]),
                },
                b't' if n == 8 => {
                    clock.0.store(
                        u64::from_be_bytes(body[..].try_into().unwrap()),
                        Ordering::SeqCst,
                    );
                    emit(&ctl_out, b'T', &[0])
                }
                b's' if n == 40 => {
                    let query = body[..32].try_into().unwrap();
                    let count = u64::from_be_bytes(body[32..].try_into().unwrap());
                    match oracle.test_observation(query, count as usize, None) {
                        Ok(raw) => emit(&ctl_out, b'S', &raw),
                        Err(e) => emit(&ctl_out, b'E', &[e as u8]),
                    }
                }
                b'd' if n == 0 => {
                    let result = (|| -> mailbox::Result<c::Discover> {
                        let e = oracle.enrollment12()?;
                        oracle.test_discover(c::DiscoverFields::new(
                            e.namespace,
                            [90; 32],
                            [91; 32],
                            1,
                            2,
                        )?)
                    })();
                    match result {
                        Ok(cap) => emit(&ctl_out, b'D', cap.bytes()),
                        Err(e) => emit(&ctl_out, b'E', &[e as u8]),
                    }
                }
                b'k' if n == 1 => {
                    let result = (|| -> mailbox::Result<j::Capability12> {
                        let e = oracle.enrollment12()?;
                        let mut f = j::CapabilityFields {
                            namespace: e.namespace,
                            account: e.account,
                            policy: e.policy,
                            lane: e.lane.lane,
                            config: e.lane.config,
                            grant: e.lane.writer_grant,
                            session: e.lane.writer_session,
                            generation: e.lane.writer_generation,
                            right: j::WRITER,
                        };
                        match body[0] {
                            1 => f.lane = [97; 32],
                            2 => f.config = [98; 32],
                            3 => f.grant = [99; 32],
                            _ => return Err(Error::Invalid),
                        }
                        oracle.test_journal_capability(f)
                    })();
                    match result {
                        Ok(cap) => emit(&ctl_out, b'K', cap.bytes()),
                        Err(e) => emit(&ctl_out, b'E', &[e as u8]),
                    }
                }
                b'v' if n == 152 => {
                    let query = body[..32].try_into().unwrap();
                    let count = u64::from_be_bytes(body[32..40].try_into().unwrap());
                    let expected = j::Expected {
                        revision: u64::from_be_bytes(body[40..48].try_into().unwrap()),
                        cut: body[48..80].try_into().unwrap(),
                        selected: body[80..112].try_into().unwrap(),
                        generation: u64::from_be_bytes(body[112..120].try_into().unwrap()),
                        session: body[120..152].try_into().unwrap(),
                    };
                    match oracle.test_observation(query, count as usize, Some(expected)) {
                        Ok(raw) => emit(&ctl_out, b'V', &raw),
                        Err(e) => emit(&ctl_out, b'E', &[e as u8]),
                    }
                }
                b'r' => {
                    *ctl_release.0.lock().unwrap_or_else(|e| e.into_inner()) += 1;
                    ctl_release.1.notify_one()
                }
                b'q' => break,
                _ => break,
            }
        }
        ctl_stop.store(true, Ordering::SeqCst);
        ctl_release.1.notify_all();
    });
    emit(&out, b'R', &[]);
    let result = node.serve(stop);
    let _ = control.join();
    emit(&out, b'F', &words(&metrics.snapshot_s12()));
    if result.is_ok() { 0 } else { 10 }
}

struct Fixture {
    root: PathBuf,
    setup: Provisioned,
    permissions: Vec<a::Permission>,
    policy: a::Policy,
    declared: Mutex<Vec<a::Association>>,
    enrollment: j::Enrollment,
    credentials: j::Credentials,
}
impl Fixture {
    fn new(parent: &Path, num: u8, max_generation: bool, m: Arc<Metrics>) -> R<Self> {
        let root = parent.join(format!("F{num:02}"));
        check!(root.join("m.sock").as_os_str().len() <= 100);
        let network = random()?;
        let namespace = random()?;
        let mut grants = vec![];
        for right in [1, 1, 2] {
            grants.push(p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id: random()?,
                right,
                max_object: 65536,
                max_bytes: 1048576,
                max_objects: 64,
                generation: 1,
            });
        }
        let policy = a::Policy::laboratory(random()?, random()?);
        let mut fields = vec![];
        for i in 0..4 {
            let sender = i % 2;
            let stage = grants[sender].id;
            fields.push(a::PermissionFields {
                namespace,
                grant: if i < 2 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: [0; 32],
                generation: 1,
                right: if i < 2 { 1 } else { 2 },
            });
        }
        // Funded enrollment requires all three permission rights. This retained
        // setup-only renewal credential is never handed to a survivor client.
        fields.push(a::PermissionFields {
            namespace,
            grant: random()?,
            account: policy.account,
            policy: policy.id,
            stage: grants[0].id,
            set_request: [50; 32],
            generation: policy.generation,
            right: 3,
        });
        let discover = c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?;
        let reserved = c::reserved_metadata(&policy)?;
        let lane = j::LaneFields {
            lane: random()?,
            config: random()?,
            writer_generation: if max_generation { u64::MAX } else { 1 },
            writer_session: random()?,
            writer_grant: random()?,
            read_grant: random()?,
            recovery_grant: random()?,
        };
        let (f, enrollment, credentials) = Store::provision_journal(
            &root,
            network,
            namespace,
            Limits {
                objects: 32,
                bytes: 32768,
            },
            grants,
            policy.clone(),
            fields,
            discover,
            reserved,
            lane,
            m.clone(),
        )?;
        {
            let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
            check!(l.fixtures < 14);
            l.fixtures += 1;
        }
        Ok(Self {
            root,
            setup: f.legacy,
            permissions: f.permissions,
            policy,
            declared: Mutex::new(vec![]),
            enrollment,
            credentials,
        })
    }
    fn socket(&self) -> PathBuf {
        self.root.join("m.sock")
    }
    fn stage(&self, i: usize) -> &a::Permission {
        &self.permissions[i]
    }
    fn sponsor(&self, i: usize) -> &a::Permission {
        &self.permissions[2 + i]
    }
}
fn request10(f: &Fixture, op: u8, cap: &a::Permission, q: p::Id, body: &[u8]) -> R<Vec<u8>> {
    let raw = exchange(&f.socket(), &a::request(op, cap, q, body)?)?;
    Ok(a::response_body(&raw, op, &q)?.to_vec())
}
fn deposit(f: &Fixture, sender: usize, id: u8, m: &Metrics) -> R<p::Receipt> {
    let bytes = vec![id; 41];
    let q = [id; 32];
    let digest = p::hash(&bytes, m);
    let fields = a::TicketFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        stage: f.stage(sender).fields().grant,
        request: q,
        object: q,
        digest,
        generation: 1,
        length: 41,
        admitted_at: 100,
        expires: 140,
    };
    let raw = request10(
        f,
        1,
        f.stage(sender),
        q,
        &a::reserve_body(q, 41, digest, 140),
    )?;
    let ticket = a::Ticket::verify(&raw, &f.setup.pin, &fields, m)?;
    let mut body = ticket.bytes().to_vec();
    body.extend_from_slice(&bytes);
    let raw = request10(f, 2, f.stage(sender), q, &body)?;
    let receipt = p::Receipt::verify(&raw, &f.setup.pin, &f.setup.namespace, &q, m)?;
    receipt.verify_bytes(&bytes, m)?;
    f.declared
        .lock()
        .map_err(|_| Failure::Check)?
        .push(a::Association::from_receipt(&receipt));
    Ok(receipt)
}
fn protect(
    f: &Fixture,
    sender: usize,
    id: u8,
    receipts: &[p::Receipt],
    m: &Metrics,
) -> R<j::ProtectionRef> {
    let members: Vec<_> = receipts.iter().map(a::Association::from_receipt).collect();
    let units = a::set_units(&members)?;
    let grant = f.sponsor(sender).fields().grant;
    let q = [id; 32];
    let expected = a::ProtectedFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        original_grant: grant,
        original_request: q,
        operation_grant: grant,
        operation_request: q,
        previous: [0; 32],
        generation: 1,
        admitted_at: 100,
        recorded_at: 100,
        until: if sender == 0 { 130 } else { 120 },
        charge: a::cost(units, 100, if sender == 0 { 130 } else { 120 })?,
        units,
        step: 0,
        members,
    };
    let raw = request10(
        f,
        3,
        f.sponsor(sender),
        q,
        &a::protect_body(expected.until, &expected.members)?,
    )?;
    a::Protected::verify(&raw, &f.setup.pin, &expected, m)?;
    Ok(j::ProtectionRef { grant, request: q })
}
fn funded(f: &Fixture, m: &Metrics) -> R<Vec<j::Entry>> {
    let mut entries = vec![];
    let mut protections = vec![];
    for i in 0..2 {
        let r = deposit(f, i, 10 + i as u8 * 2, m)?;
        let dep = deposit(f, i, 11 + i as u8 * 2, m)?;
        let root = a::Association::from_receipt(&r);
        protections.push(protect(f, i, 50 + i as u8, &[r, dep], m)?);
        entries.push(j::Entry {
            id: [70 + i as u8; 32],
            parent: [0; 32],
            root,
            protections: vec![],
        });
    }
    protections.sort_by_key(|p| (p.grant, p.request));
    for e in &mut entries {
        e.protections = protections.clone();
    }
    Ok(entries)
}
fn request12_at(
    endpoint: &Path,
    op: u8,
    cap: &j::Capability12,
    q: p::Id,
    body: &[u8],
) -> R<Vec<u8>> {
    let raw = exchange(endpoint, &j::request(op, cap, q, body)?)?;
    Ok(j::response_body(&raw, op, &q)?.to_vec())
}
fn request12(f: &Fixture, op: u8, cap: &j::Capability12, q: p::Id, body: &[u8]) -> R<Vec<u8>> {
    request12_at(&f.socket(), op, cap, q, body)
}
fn observe_at(
    endpoint: &Path,
    e: &j::Enrollment,
    read: &j::Capability12,
    m: &Metrics,
) -> R<j::Observation> {
    let q = random()?;
    let body = request12_at(endpoint, j::OBSERVE, read, q, &[])?;
    Ok(j::Observation::verify(&body, e, &q, None, m).map_err(|_| Failure::Check)?)
}
fn observe(f: &Fixture, m: &Metrics) -> R<j::Observation> {
    observe_at(&f.socket(), &f.enrollment, &f.credentials.read, m)
}
fn prepare(
    f: &Fixture,
    cap: &j::Capability12,
    expected: &j::Expected,
    e: &j::Entry,
    q: p::Id,
    m: &Metrics,
) -> R<Vec<u8>> {
    let raw = request12(f, j::PREPARE, cap, q, &j::prepare_body(expected, e)?)?;
    j::SignedReceipt::verify_intent(
        &raw,
        &f.enrollment,
        1,
        &q,
        expected,
        &cap.fields().grant,
        &e.encode()?,
        m,
    )
    .map_err(|_| Failure::Check)?;
    Ok(raw)
}
fn select(
    f: &Fixture,
    cap: &j::Capability12,
    expected: &j::Expected,
    e: p::Id,
    q: p::Id,
    m: &Metrics,
) -> R<Vec<u8>> {
    let raw = request12(f, j::SELECT, cap, q, &j::select_body(expected, e))?;
    verify_select_transition(
        &raw,
        &f.enrollment,
        &q,
        expected,
        &cap.fields().grant,
        &e,
        m,
    )?;
    Ok(raw)
}
fn verify_select_transition(
    raw: &[u8],
    enrollment: &j::Enrollment,
    request: &p::Id,
    expected: &j::Expected,
    actor: &p::Id,
    entry: &p::Id,
    m: &Metrics,
) -> R<j::Expected> {
    let receipt = j::SignedReceipt::verify_intent(
        raw,
        enrollment,
        j::SELECT,
        request,
        expected,
        actor,
        entry,
        m,
    )
    .map_err(|_| Failure::Check)?;
    let after = receipt.expected_after(m)?;
    check!(
        after.revision == expected.revision.checked_add(1).ok_or(Failure::Check)?
            && after.selected == *entry
            && after.generation == expected.generation
            && after.session == expected.session
    );
    Ok(after)
}
fn fence(
    f: &Fixture,
    cap: &j::Capability12,
    expected: &j::Expected,
    q: p::Id,
    session: p::Id,
    grant: p::Id,
    m: &Metrics,
) -> R<j::FenceResult> {
    let raw = request12(
        f,
        j::FENCE,
        cap,
        q,
        &j::fence_body(expected, session, grant),
    )?;
    Ok(j::FenceResult::verify_intent(
        &raw,
        &f.enrollment,
        &q,
        expected,
        &cap.fields().grant,
        &session,
        &grant,
        m,
    )
    .map_err(|_| Failure::Check)?)
}
fn wire12(op: u8, cap: &j::Capability12, q: p::Id, body: &[u8]) -> Vec<u8> {
    let mut v = ((j::HEADER + body.len()) as u32).to_be_bytes().to_vec();
    v.extend_from_slice(b"PNDRJ12Q\x01");
    v.push(op);
    v.extend_from_slice(cap.bytes());
    v.extend_from_slice(&q);
    v.extend_from_slice(&(body.len() as u32).to_be_bytes());
    v.extend_from_slice(body);
    v
}
fn reject12(
    f: &Fixture,
    op: u8,
    cap: &j::Capability12,
    q: p::Id,
    body: &[u8],
    expected: Error,
) -> R {
    refusal(&exchange(&f.socket(), &wire12(op, cap, q, body))?, expected)
}

fn read_root(f: &Fixture, entry: &j::Entry, m: &Metrics) -> R {
    let q = random()?;
    let cap = f
        .setup
        .capabilities
        .iter()
        .find(|c| c.grant().right == 2)
        .ok_or(Failure::Check)?;
    let raw = exchange(&f.socket(), &p::request(2, cap, q, entry.root.object, &[])?)?;
    let (receipt, bytes) = p::verify_get(
        &raw,
        &q,
        &f.setup.namespace,
        &entry.root.object,
        &f.setup.pin,
        m,
    )?;
    check!(a::Association::from_receipt(&receipt) == entry.root);
    receipt.verify_bytes(&bytes, m)?;
    Ok(())
}
fn read_all(f: &Fixture, m: &Metrics) -> R {
    let declared = f.declared.lock().map_err(|_| Failure::Check)?.clone();
    check!(declared.len() == 4);
    let cap = f
        .setup
        .capabilities
        .iter()
        .find(|c| c.grant().right == 2)
        .ok_or(Failure::Check)?;
    for association in declared {
        let q = random()?;
        let raw = exchange(
            &f.socket(),
            &p::request(2, cap, q, association.object, &[])?,
        )?;
        let (receipt, bytes) = p::verify_get(
            &raw,
            &q,
            &f.setup.namespace,
            &association.object,
            &f.setup.pin,
            m,
        )?;
        check!(
            a::Association::from_receipt(&receipt) == association
                && bytes == vec![association.object[0]; 41]
        );
        receipt.verify_bytes(&bytes, m)?;
    }
    Ok(())
}
fn probe_input(live: &Fixture, offline: &Fixture) -> R<Zeroizing<Vec<u8>>> {
    let mut raw = Zeroizing::new(b"PNDRS12I\x01".to_vec());
    for f in [live, offline] {
        let endpoint = f.socket();
        let name = endpoint.as_os_str().as_encoded_bytes();
        check!(name.len() <= 100);
        raw.push(name.len() as u8);
        raw.extend_from_slice(name);
        raw.extend_from_slice(f.setup.pin.network());
        raw.extend_from_slice(f.setup.pin.public_key());
        let e = f.enrollment.encode();
        raw.extend_from_slice(&(e.len() as u32).to_be_bytes());
        raw.extend_from_slice(&e);
        raw.extend_from_slice(f.credentials.read.bytes());
        raw.extend_from_slice(f.credentials.recovery.bytes());
    }
    check!(raw.len() <= 16384);
    Ok(raw)
}
struct ProbeEnrollment {
    endpoint: PathBuf,
    enrollment: j::Enrollment,
    read: j::Capability12,
    recovery: j::Capability12,
}
/// Decode the same journal-only input in the survivor and direct privacy control.
/// No endpoint is contacted until both original enrollments and exact EOF validate.
fn decode_probe_input(raw: &[u8], m: &Metrics) -> R<[ProbeEnrollment; 2]> {
    check!(raw.len() <= 16384);
    let mut cur = c::Cursor::new(raw);
    check!(cur.take(9)? == b"PNDRS12I\x01");
    let mut entries = vec![];
    for _ in 0..2 {
        let len = cur.u8()? as usize;
        check!(len > 0 && len <= 100);
        let endpoint =
            PathBuf::from(std::str::from_utf8(cur.take(len)?).map_err(|_| Failure::Check)?);
        check!(endpoint.is_absolute() && endpoint.file_name().is_some_and(|n| n == "m.sock"));
        let pin = p::Pin::new(cur.id()?, cur.id()?, m)?;
        let n = cur.u32()?;
        check!(n <= 4096);
        let enrollment = j::Enrollment::parse(cur.take(n)?, &pin, m)?;
        let read = j::Capability12::parse(cur.take(j::CAP_LEN12)?, &pin, m)?;
        let recovery = j::Capability12::parse(cur.take(j::CAP_LEN12)?, &pin, m)?;
        for (cap, right, grant) in [
            (&read, j::READ, enrollment.lane.read_grant),
            (&recovery, j::RECOVERY, enrollment.lane.recovery_grant),
        ] {
            let f = cap.fields();
            check!(
                f.namespace == enrollment.namespace
                    && f.account == enrollment.account
                    && f.policy == enrollment.policy
                    && f.lane == enrollment.lane.lane
                    && f.config == enrollment.lane.config
                    && f.right == right
                    && f.grant == grant
                    && f.session == [0; 32]
                    && f.generation == 0
            );
        }
        entries.push(ProbeEnrollment {
            endpoint,
            enrollment,
            read,
            recovery,
        });
    }
    cur.end()?;
    entries.try_into().map_err(|_| Failure::Check)
}

/// Each invocation runs in one of T07.survivor_A / T07.survivor_B.
/// Reuse genuine reply bytes; change exactly one saved independent expectation.
fn fence_intent_controls(
    raw: &[u8],
    enrollment: &j::Enrollment,
    request: p::Id,
    expected: j::Expected,
    actor: p::Id,
    session: p::Id,
    grant: p::Id,
    m: &Metrics,
) -> R {
    for assertion in [
        "F01.request",
        "F02.cut",
        "F03.actor",
        "F04.session",
        "F05.grant",
    ] {
        // Unchanged-intent positive control for this named negative.
        check!(
            j::FenceResult::verify_intent(
                raw, enrollment, &request, &expected, &actor, &session, &grant, m
            )
            .is_ok()
        );
        let (mut q, mut predecessor, mut recovery, mut replacement_session, mut replacement_grant) =
            (request, expected, actor, session, grant);
        match assertion {
            "F01.request" => q[0] ^= 1,
            "F02.cut" => predecessor.cut[0] ^= 1,
            "F03.actor" => recovery[0] ^= 1,
            "F04.session" => replacement_session[0] ^= 1,
            "F05.grant" => replacement_grant[0] ^= 1,
            _ => return Err(Failure::Check),
        }
        check!(
            j::FenceResult::verify_intent(
                raw,
                enrollment,
                &q,
                &predecessor,
                &recovery,
                &replacement_session,
                &replacement_grant,
                m,
            )
            .is_err()
        );
    }
    Ok(())
}
fn select_intent_controls(
    raw: &[u8],
    enrollment: &j::Enrollment,
    request: p::Id,
    expected: j::Expected,
    actor: p::Id,
    entry: p::Id,
    m: &Metrics,
) -> R {
    for assertion in ["S01.request", "S02.cut", "S03.actor", "S04.entry"] {
        // Unchanged-intent positive control for this named negative.
        check!(
            verify_select_transition(raw, enrollment, &request, &expected, &actor, &entry, m)
                .is_ok()
        );
        let (mut q, mut predecessor, mut writer, mut target) = (request, expected, actor, entry);
        match assertion {
            "S01.request" => q[0] ^= 1,
            "S02.cut" => predecessor.cut[0] ^= 1,
            "S03.actor" => writer[0] ^= 1,
            "S04.entry" => target[0] ^= 1,
            _ => return Err(Failure::Check),
        }
        check!(
            verify_select_transition(raw, enrollment, &q, &predecessor, &writer, &target, m)
                .is_err()
        );
    }
    Ok(())
}
fn recovery_probe() -> i32 {
    if !descriptor_scope() {
        return 21;
    }
    let result = (|| -> R {
        let mut raw = Zeroizing::new(Vec::new());
        std::io::stdin().take(16385).read_to_end(&mut raw)?;
        let m = Metrics::default();
        let entries = decode_probe_input(&raw, &m)?;
        drop(raw);
        let live = &entries[0];
        let offline = &entries[1];
        check!(UnixStream::connect(&offline.endpoint).is_err());
        let observation = observe_at(&live.endpoint, &live.enrollment, &live.read, &m)?;
        let discovered = observation.entries()?;
        check!(!discovered.is_empty());
        // Retain all caller intent independently before the FENCE request is sent.
        let expected = observation.expected();
        let actor = live.recovery.fields().grant;
        let session = random()?;
        let grant = random()?;
        let q = random()?;
        let raw = request12_at(
            &live.endpoint,
            j::FENCE,
            &live.recovery,
            q,
            &j::fence_body(&expected, session, grant),
        )?;
        fence_intent_controls(
            &raw,
            &live.enrollment,
            q,
            expected,
            actor,
            session,
            grant,
            &m,
        )?;
        let replacement = j::FenceResult::verify_intent(
            &raw,
            &live.enrollment,
            &q,
            &expected,
            &actor,
            &session,
            &grant,
            &m,
        )
        .map_err(|_| Failure::Check)?;
        let fenced = replacement.receipt.expected_after(&m)?;
        // A new challenge plus the independently verified fence floor forbids rewind.
        let challenge = random()?;
        let raw = request12_at(&live.endpoint, j::OBSERVE, &live.read, challenge, &[])?;
        let adopted = j::Observation::verify(
            &raw,
            &live.enrollment,
            &challenge,
            Some(j::Floor {
                revision: fenced.revision,
                cut: fenced.cut,
            }),
            &m,
        )?;
        check!(adopted.expected() == fenced && adopted.writer_grant() == grant);
        let target = adopted
            .entries()?
            .into_iter()
            .find(|entry| entry.parent == fenced.selected)
            .ok_or(Failure::Check)?
            .id;
        // Save the full verified predecessor, actor and selected entry before sending.
        let expected = adopted.expected();
        let actor = replacement.writer.fields().grant;
        let q = random()?;
        let raw = request12_at(
            &live.endpoint,
            j::SELECT,
            &replacement.writer,
            q,
            &j::select_body(&expected, target),
        )?;
        select_intent_controls(&raw, &live.enrollment, q, expected, actor, target, &m)?;
        let selected =
            verify_select_transition(&raw, &live.enrollment, &q, &expected, &actor, &target, &m)?;
        check!(selected.selected == target);
        std::io::stdout().write_all(&[1, 1, 1, 1])?;
        Ok(())
    })();
    if result.is_ok() { 0 } else { 30 }
}
struct Probe {
    child: Child,
    done: bool,
    slot: u64,
}
impl Probe {
    fn record(&mut self, s: std::process::ExitStatus) {
        if self.done {
            return;
        }
        self.done = true;
        child_line("recovery_probe", self.slot, s, "NORMAL");
        let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
        l.live = l.live.saturating_sub(1);
        if s.code() != Some(0) || s.signal().is_some() {
            l.abnormal += 1
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if Instant::now() < end => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = self.child.kill();
                    break self.child.wait();
                }
            }
        };
        match status {
            Ok(s) => self.record(s),
            Err(_) => eprintln!("S12E_REAP_FAILURE"),
        }
    }
}
fn probe(parent: &Path, input: &[u8]) -> R {
    check!(input.len() <= 16384);
    let slot = {
        let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
        check!(l.probes < 2);
        l.probes += 1;
        l.probes
    };
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("__recovery")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(secret_file(&parent.join(format!("probe-{slot}.stderr")))?);
    let mut capture = secret_file(&parent.join(format!("probe-{slot}.pipe")))?;
    let mut owned = Probe {
        child: own_spawn(&mut cmd)?,
        done: false,
        slot,
    };
    ledger().lock().unwrap_or_else(|e| e.into_inner()).live += 1;
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .mode(0o600)
        .open(parent.join("owned-processes.txt"))?;
    writeln!(
        file,
        "{} {} {}",
        owned.child.id(),
        identity(owned.child.id())?,
        std::env::current_exe()?.display()
    )?;
    file.sync_all()?;
    let mut input_pipe = owned.child.stdin.take().ok_or(Failure::Check)?;
    input_pipe.write_all(input)?;
    drop(input_pipe);
    let mut output = owned.child.stdout.take().ok_or(Failure::Check)?;
    let raw = bounded_read(&mut output, 4)?;
    check!(raw == [1, 1, 1, 1]);
    capture.write_all(&raw)?;
    capture.sync_all()?;
    let end = Instant::now() + Duration::from_secs(8);
    loop {
        if let Some(s) = owned.child.try_wait()? {
            owned.record(s);
            check!(s.code() == Some(0) && s.signal().is_none());
            break;
        }
        check!(Instant::now() < end);
        thread::sleep(Duration::from_millis(5));
    }
    let mut extra = [0; 1];
    check!(output.read(&mut extra)? == 0);
    Ok(())
}

fn signed_prefix(
    n: &mut Proc,
    q: p::Id,
    count: usize,
    override_expected: Option<j::Expected>,
) -> R<Vec<u8>> {
    let mut raw = q.to_vec();
    raw.extend_from_slice(&(count as u64).to_be_bytes());
    if let Some(x) = override_expected {
        raw.extend_from_slice(&x.revision.to_be_bytes());
        raw.extend_from_slice(&x.cut);
        raw.extend_from_slice(&x.selected);
        raw.extend_from_slice(&x.generation.to_be_bytes());
        raw.extend_from_slice(&x.session);
        n.ask(b'v', &raw)
    } else {
        n.ask(b's', &raw)
    }
}
fn async_exchange(endpoint: PathBuf, raw: Vec<u8>) -> thread::JoinHandle<R<Vec<u8>>> {
    thread::spawn(move || exchange(&endpoint, &raw))
}
fn join(h: thread::JoinHandle<R<Vec<u8>>>) -> R<Vec<u8>> {
    h.join().map_err(|_| Failure::Check)?
}
fn run(parent: &Path, m: Arc<Metrics>) -> R {
    let (mut f1, mut n1) = (None, None);
    let mut entries = vec![];
    let mut original = j::Expected {
        revision: 0,
        cut: [0; 32],
        selected: [0; 32],
        generation: 0,
        session: [0; 32],
    };
    let (mut prep_receipt, mut select_receipt) = (vec![], vec![]);
    let mut select_expected = original;
    case(0, || {
        let f = Fixture::new(parent, 1, false, m.clone())?;
        let mut n = Proc::start(&f.root, 0)?;
        let o = observe(&f, &m)?;
        check!(
            o.expected() == f.enrollment.initial(&m)
                && o.records().is_empty()
                && o.entries()?.is_empty()
        );
        original = o.expected();
        for variant in [2, 3] {
            let cap = j::Capability12::parse(&n.ask(b'k', &[variant])?, &f.setup.pin, &m)?;
            reject12(&f, j::OBSERVE, &cap, random()?, &[], Error::Denied)?;
        }
        f1 = Some(f);
        n1 = Some(n);
        Ok(())
    })?;
    case(1, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        entries = funded(f, &m)?;
        let mixed_members = vec![entries[0].root.clone(), entries[1].root.clone()];
        let mixed_raw = a::request(
            3,
            f.sponsor(0),
            [163; 32],
            &a::protect_body(120, &mixed_members)?,
        )?;
        refusal(&exchange(&f.socket(), &mixed_raw)?, Error::Denied)?;
        let o = observe(f, &m)?;
        prep_receipt = prepare(
            f,
            &f.credentials.writer,
            &o.expected(),
            &entries[0],
            [101; 32],
            &m,
        )?;
        let o = observe(f, &m)?;
        prepare(
            f,
            &f.credentials.writer,
            &o.expected(),
            &entries[1],
            [102; 32],
            &m,
        )?;
        let o = observe(f, &m)?;
        check!(o.expected().selected == [0; 32] && o.prepares() == 2);
        let mut mixed = entries[0].clone();
        mixed.id = [73; 32];
        mixed.protections = vec![
            entries[1]
                .protections
                .iter()
                .find(|p| p.request == [51; 32])
                .ok_or(Failure::Check)?
                .clone(),
        ];
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [103; 32],
            &j::prepare_body(&o.expected(), &mixed)?,
            Error::Denied,
        )?;
        select_expected = o.expected();
        select_receipt = select(
            f,
            &f.credentials.writer,
            &select_expected,
            entries[0].id,
            [104; 32],
            &m,
        )?;
        let o = observe(f, &m)?;
        check!(o.expected().selected == entries[0].id && o.entries()?.len() == 2);
        for e in o.entries()? {
            read_root(f, &e, &m)?;
        }
        read_all(f, &m)?;
        Ok(())
    })?;
    case(2, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        let n = n1.as_mut().ok_or(Failure::Check)?;
        let before = n.oracle()?;
        check!(
            prepare(
                f,
                &f.credentials.writer,
                &original,
                &entries[0],
                [101; 32],
                &m
            )? == prep_receipt
        );
        check!(
            select(
                f,
                &f.credentials.writer,
                &select_expected,
                entries[0].id,
                [104; 32],
                &m
            )? == select_receipt
        );
        check!(n.oracle()? == before);
        Ok(())
    })?;
    case(3, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        let n = n1.as_mut().ok_or(Failure::Check)?;
        let expected = observe(f, &m)?.expected();
        let before = n.oracle()?;
        let body = j::prepare_body(&expected, &entries[1])?;
        reject12(
            f,
            j::PREPARE,
            &f.credentials.read,
            [110; 32],
            &body,
            Error::Denied,
        )?;
        reject12(
            f,
            j::FENCE,
            &f.credentials.writer,
            [111; 32],
            &j::fence_body(&expected, [2; 32], [3; 32]),
            Error::Denied,
        )?;
        reject12(
            f,
            j::PREPARE,
            &f.credentials.recovery,
            [112; 32],
            &body,
            Error::Denied,
        )?;
        let cap = j::Capability12::parse(&n.ask(b'k', &[1])?, &f.setup.pin, &m)?;
        reject12(f, j::PREPARE, &cap, [113; 32], &body, Error::Denied)?;
        let old_discover = n.ask(b'd', &[])?;
        for cap in [
            f.stage(0).bytes(),
            f.sponsor(0).bytes(),
            f.setup.capabilities[2].bytes(),
            old_discover.as_slice(),
        ] {
            let mut raw = j::request(j::PREPARE, &f.credentials.writer, [114; 32], &body)?.to_vec();
            let start = 14;
            raw.splice(start..start + j::CAP_LEN12, cap.iter().copied());
            let raw_len = raw.len() - 4;
            raw[..4].copy_from_slice(&(raw_len as u32).to_be_bytes());
            check!(exchange(&f.socket(), &raw)?[14] != 0);
        }
        check!(n.oracle()? == before);
        let o = observe(f, &m)?;
        check!(o.expected() == expected);
        Ok(())
    })?;
    case(4, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        let n = n1.as_mut().ok_or(Failure::Check)?;
        let before = n.oracle()?;
        let mut changed = entries[0].clone();
        changed.root.digest = [99; 32];
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [101; 32],
            &j::prepare_body(&original, &changed)?,
            Error::ImmutableConflict,
        )?;
        let mut changed = entries[0].clone();
        changed.root = entries[1].root.clone();
        changed.protections = entries[1].protections.clone();
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [115; 32],
            &j::prepare_body(&observe(f, &m)?.expected(), &changed)?,
            Error::ImmutableConflict,
        )?;
        check!(n.oracle()? == before);
        Ok(())
    })?;
    case(5, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        let n = n1.as_mut().ok_or(Failure::Check)?;
        let before = n.oracle()?;
        let mut e = entries[1].clone();
        e.id = [74; 32];
        e.parent = observe(f, &m)?.expected().selected;
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [116; 32],
            &j::prepare_body(&original, &e)?,
            Error::ImmutableConflict,
        )?;
        reject12(
            f,
            j::SELECT,
            &f.credentials.writer,
            [117; 32],
            &j::select_body(&original, entries[1].id),
            Error::ImmutableConflict,
        )?;
        check!(n.oracle()? == before);
        let expected = observe(f, &m)?.expected();
        prepare(f, &f.credentials.writer, &expected, &e, [118; 32], &m)?;
        select(
            f,
            &f.credentials.writer,
            &observe(f, &m)?.expected(),
            e.id,
            [119; 32],
            &m,
        )?;
        j::SignedReceipt::verify(&prep_receipt, &f.enrollment, 1, &m)?;
        Ok(())
    })?;
    n1.as_mut().ok_or(Failure::Check)?.stop()?;
    case(6, || {
        let f = Fixture::new(parent, 2, false, m.clone())?;
        let mut n = Proc::start(&f.root, 1)?;
        let e = funded(&f, &m)?.remove(0);
        let expected = observe(&f, &m)?.expected();
        let raw = j::request(
            j::PREPARE,
            &f.credentials.writer,
            [120; 32],
            &j::prepare_body(&expected, &e)?,
        )?
        .to_vec();
        let pending = async_exchange(f.socket(), raw);
        n.barrier(Stage::AfterJournalPrepareSync)?;
        n.kill()?;
        check!(join(pending).is_err());
        let mut n = Proc::start(&f.root, 0)?;
        let o = observe(&f, &m)?;
        check!(o.prepares() == 1 && o.expected().selected == [0; 32]);
        let before = n.oracle()?;
        let retry = prepare(&f, &f.credentials.writer, &expected, &e, [120; 32], &m)?;
        check!(retry == o.records()[0] && n.oracle()? == before);
        n.stop()
    })?;
    case(7, || {
        let f = f1.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let mut e = entries[1].clone();
        e.id = [75; 32];
        e.parent = observe(f, &m)?.expected().selected;
        prepare(
            f,
            &f.credentials.writer,
            &observe(f, &m)?.expected(),
            &e,
            [121; 32],
            &m,
        )?;
        let expected = observe(f, &m)?.expected();
        let received_then_discarded =
            select(f, &f.credentials.writer, &expected, e.id, [122; 32], &m)?;
        drop(received_then_discarded);
        let cut = observe(f, &m)?.expected();
        let before = n.oracle()?;
        n.stop()?;
        let mut n = Proc::start(&f.root, 0)?;
        check!(observe(f, &m)?.expected() == cut && n.oracle()? == before);
        let retry = select(f, &f.credentials.writer, &expected, e.id, [122; 32], &m)?;
        let o = observe(f, &m)?;
        check!(retry == *o.records().last().ok_or(Failure::Check)? && n.oracle()? == before);
        n.stop()
    })?;
    let (mut f3, mut retained, mut replacement) = (None, None, None);
    case(8, || {
        let f = Fixture::new(parent, 3, false, m.clone())?;
        let mut n = Proc::start(&f.root, 0)?;
        let mut es = funded(&f, &m)?;
        prepare(
            &f,
            &f.credentials.writer,
            &observe(&f, &m)?.expected(),
            &es[0],
            [123; 32],
            &m,
        )?;
        let cut = observe(&f, &m)?;
        let result = fence(
            &f,
            &f.credentials.recovery,
            &cut.expected(),
            [124; 32],
            [4; 32],
            [5; 32],
            &m,
        )?;
        let o = observe(&f, &m)?;
        check!(o.entries()?.iter().any(|e| e.id == es[0].id));
        let q = random()?;
        let omitted = signed_prefix(&mut n, q, o.records().len() - 1, Some(o.expected()))?;
        check!(j::Observation::verify(&omitted, &f.enrollment, &q, None, &m).is_err());
        select(&f, &result.writer, &o.expected(), es[0].id, [155; 32], &m)?;
        let adopted = observe(&f, &m)?;
        es[1].id = [76; 32];
        es[1].parent = adopted.expected().selected;
        prepare(
            &f,
            &result.writer,
            &adopted.expected(),
            &es[1],
            [125; 32],
            &m,
        )?;
        check!(observe(&f, &m)?.entries()?.len() == 2);
        retained = Some(es);
        replacement = Some(result.writer);
        n.stop()?;
        f3 = Some(f);
        Ok(())
    })?;
    let (mut f4, mut observation_before_expiry) = (None, None);
    case(9, || {
        let f = Fixture::new(parent, 4, false, m.clone())?;
        let mut n = Proc::start(&f.root, 0)?;
        let es = funded(&f, &m)?;
        let empty = observe(&f, &m)?;
        prepare(
            &f,
            &f.credentials.writer,
            &empty.expected(),
            &es[0],
            [126; 32],
            &m,
        )?;
        let current = observe(&f, &m)?;
        check!(j::Observation::verify(empty.bytes(), &f.enrollment, &random()?, None, &m).is_err());
        let q = random()?;
        let older = signed_prefix(&mut n, q, 0, None)?;
        check!(
            j::Observation::verify(&older, &f.enrollment, &q, Some(current.floor()), &m).is_err()
        );
        let mut altered = current.expected();
        altered.cut = [96; 32];
        let q = random()?;
        let forged = signed_prefix(&mut n, q, current.records().len(), Some(altered))?;
        check!(
            j::Observation::verify(&forged, &f.enrollment, &q, Some(current.floor()), &m).is_err()
        );
        observation_before_expiry = Some((es, current));
        n.stop()?;
        f4 = Some(f);
        Ok(())
    })?;
    case(10, || {
        let f = f4.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let (es, prior) = observation_before_expiry.as_ref().ok_or(Failure::Check)?;
        let o = observe(f, &m)?;
        check!(o.expected() == prior.expected());
        let mut missing = es[0].clone();
        missing.id = [79; 32];
        missing
            .protections
            .iter_mut()
            .find(|set| set.request == [51; 32])
            .ok_or(Failure::Check)?
            .request = [99; 32];
        missing.protections.sort();
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [164; 32],
            &j::prepare_body(&o.expected(), &missing)?,
            Error::Denied,
        )?;
        n.clock(120)?;
        let mut live_root_only = es[0].clone();
        live_root_only.id = [80; 32];
        live_root_only
            .protections
            .retain(|set| set.request == [50; 32]);
        prepare(
            f,
            &f.credentials.writer,
            &o.expected(),
            &live_root_only,
            [165; 32],
            &m,
        )?;
        let o = observe(f, &m)?;
        let mut all_sets = es[0].clone();
        all_sets.id = [81; 32];
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [166; 32],
            &j::prepare_body(&o.expected(), &all_sets)?,
            Error::Denied,
        )?;
        reject12(
            f,
            j::SELECT,
            &f.credentials.writer,
            [167; 32],
            &j::select_body(&o.expected(), es[0].id),
            Error::Denied,
        )?;
        n.clock(200)?;
        let o = observe(f, &m)?;
        read_root(f, &es[0], &m)?;
        j::SignedReceipt::verify(&o.records()[0], &f.enrollment, 1, &m)?;
        let mut candidate = es[1].clone();
        candidate.id = [77; 32];
        reject12(
            f,
            j::PREPARE,
            &f.credentials.writer,
            [127; 32],
            &j::prepare_body(&o.expected(), &candidate)?,
            Error::Denied,
        )?;
        reject12(
            f,
            j::SELECT,
            &f.credentials.writer,
            [128; 32],
            &j::select_body(&o.expected(), es[0].id),
            Error::Denied,
        )?;
        let before = n.oracle()?;
        let result = fence(
            f,
            &f.credentials.recovery,
            &o.expected(),
            [129; 32],
            [6; 32],
            [7; 32],
            &m,
        )?;
        j::SignedReceipt::verify(result.receipt.bytes(), &f.enrollment, 4, &m)?;
        let after = n.oracle()?;
        check!(after[7] == before[7] && observe(f, &m)?.entries()?.len() == 2);
        n.stop()
    })?;
    case(11, || {
        for (num, kind) in [(5, 1), (6, 2)] {
            let f = Fixture::new(parent, num, false, m.clone())?;
            let mut n = Proc::start(&f.root, 0)?;
            let es = funded(&f, &m)?;
            prepare(
                &f,
                &f.credentials.writer,
                &observe(&f, &m)?.expected(),
                &es[0],
                [130; 32],
                &m,
            )?;
            n.stop()?;
            Store::test_corrupt_journal(&f.root, kind)?;
            Proc::refused(&f.root)?;
            check!(f.root.join("db").is_dir());
        }
        Ok(())
    })?;
    let (mut f7, mut fenced_expected, mut fenced_result, mut fence_original) =
        (None, None, None, None);
    case(12, || {
        let f = Fixture::new(parent, 7, false, m.clone())?;
        let mut n = Proc::start(&f.root, 0)?;
        let mut es = funded(&f, &m)?;
        prepare(
            &f,
            &f.credentials.writer,
            &observe(&f, &m)?.expected(),
            &es[0],
            [131; 32],
            &m,
        )?;
        let before = observe(&f, &m)?.expected();
        let result = fence(
            &f,
            &f.credentials.recovery,
            &before,
            [132; 32],
            [8; 32],
            [9; 32],
            &m,
        )?;
        let o = observe(&f, &m)?;
        check!(
            o.expected().generation == before.generation + 1
                && o.expected().session == [8; 32]
                && o.writer_grant() == [9; 32]
                && o.entries()?.len() == 1
        );
        reject12(
            &f,
            j::PREPARE,
            &f.credentials.writer,
            [133; 32],
            &j::prepare_body(&o.expected(), &es[1])?,
            Error::Denied,
        )?;
        reject12(
            &f,
            j::SELECT,
            &f.credentials.writer,
            [134; 32],
            &j::select_body(&o.expected(), es[0].id),
            Error::Denied,
        )?;
        es[1].id = [78; 32];
        prepare(&f, &result.writer, &o.expected(), &es[1], [135; 32], &m)?;
        reject12(
            &f,
            j::FENCE,
            &f.credentials.read,
            [136; 32],
            &j::fence_body(&observe(&f, &m)?.expected(), [10; 32], [11; 32]),
            Error::Denied,
        )?;
        fence_original = Some(before);
        fenced_expected = Some(observe(&f, &m)?.expected());
        fenced_result = Some(result);
        n.stop()?;
        f7 = Some(f);
        Ok(())
    })?;
    case(13, || {
        let f = f7.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let before = n.oracle()?;
        let retry = fence(
            f,
            &f.credentials.recovery,
            &fence_original.ok_or(Failure::Check)?,
            [132; 32],
            [8; 32],
            [9; 32],
            &m,
        )?;
        let first = fenced_result.as_ref().ok_or(Failure::Check)?;
        check!(
            retry.receipt.bytes() == first.receipt.bytes()
                && retry.writer.bytes() == first.writer.bytes()
                && n.oracle()? == before
        );
        let next_parent = observe(f, &m)?.expected();
        let discarded = fence(
            f,
            &f.credentials.recovery,
            &next_parent,
            [137; 32],
            [10; 32],
            [11; 32],
            &m,
        )?;
        drop(discarded);
        let cut = observe(f, &m)?;
        let oracle = n.oracle()?;
        let retry2 = fence(
            f,
            &f.credentials.recovery,
            &next_parent,
            [137; 32],
            [10; 32],
            [11; 32],
            &m,
        )?;
        check!(
            retry2.receipt.bytes() == cut.records().last().ok_or(Failure::Check)?.as_slice()
                && n.oracle()? == oracle
        );
        reject12(
            f,
            j::FENCE,
            &f.credentials.recovery,
            [161; 32],
            &j::fence_body(&next_parent, [12; 32], [13; 32]),
            Error::ImmutableConflict,
        )?;
        let historical = fence(
            f,
            &f.credentials.recovery,
            &fence_original.ok_or(Failure::Check)?,
            [132; 32],
            [8; 32],
            [9; 32],
            &m,
        )?;
        reject12(
            f,
            j::SELECT,
            &historical.writer,
            [162; 32],
            &j::select_body(&cut.expected(), [78; 32]),
            Error::Denied,
        )?;
        n.stop()
    })?;
    case(14, || {
        let f = f7.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let expected = observe(f, &m)?.expected();
        let raw1 = j::request(
            j::FENCE,
            &f.credentials.recovery,
            [138; 32],
            &j::fence_body(&expected, [12; 32], [13; 32]),
        )?
        .to_vec();
        let raw2 = j::request(
            j::FENCE,
            &f.credentials.recovery,
            [139; 32],
            &j::fence_body(&expected, [14; 32], [15; 32]),
        )?
        .to_vec();
        let h1 = async_exchange(f.socket(), raw1);
        let h2 = async_exchange(f.socket(), raw2);
        let replies = [join(h1)?, join(h2)?];
        check!(replies.iter().filter(|r| r[14] == 0).count() == 1);
        check!(
            replies
                .iter()
                .filter(|r| r[14] == Error::ImmutableConflict as u8)
                .count()
                == 1
        );
        let cut = observe(f, &m)?.expected();
        let oracle = n.oracle()?;
        check!(cut.generation == expected.generation + 1);
        n.stop()?;
        let mut n = Proc::start(&f.root, 0)?;
        check!(observe(f, &m)?.expected() == cut && n.oracle()? == oracle);
        n.stop()
    })?;
    case(15, || {
        let f = Fixture::new(parent, 8, false, m.clone())?;
        let mut n = Proc::start(&f.root, 0)?;
        let es = funded(&f, &m)?;
        let old = observe(&f, &m)?.expected();
        n.stop()?;
        let mut n = Proc::start(&f.root, 4)?;
        let h = async_exchange(
            f.socket(),
            j::request(
                j::PREPARE,
                &f.credentials.writer,
                [140; 32],
                &j::prepare_body(&old, &es[0])?,
            )?
            .to_vec(),
        );
        n.barrier(Stage::BeforeJournalWork)?;
        fence(
            &f,
            &f.credentials.recovery,
            &old,
            [141; 32],
            [16; 32],
            [17; 32],
            &m,
        )?;
        let before = n.oracle()?;
        n.release()?;
        refusal(&join(h)?, Error::Denied)?;
        check!(n.oracle()? == before && observe(&f, &m)?.prepares() == 0);
        n.stop()
    })?;
    case(16, || {
        let f = Fixture::new(parent, 9, false, m.clone())?;
        let mut n = Proc::start(&f.root, 2)?;
        let es = funded(&f, &m)?;
        let old = observe(&f, &m)?.expected();
        let h = async_exchange(
            f.socket(),
            j::request(
                j::FENCE,
                &f.credentials.recovery,
                [142; 32],
                &j::fence_body(&old, [18; 32], [19; 32]),
            )?
            .to_vec(),
        );
        n.barrier(Stage::BeforeJournalBatch)?;
        n.kill()?;
        check!(join(h).is_err());
        let mut n = Proc::start(&f.root, 0)?;
        check!(observe(&f, &m)?.expected() == old);
        prepare(&f, &f.credentials.writer, &old, &es[0], [143; 32], &m)?;
        n.stop()
    })?;
    case(17, || {
        let f = Fixture::new(parent, 10, false, m.clone())?;
        let mut n = Proc::start(&f.root, 3)?;
        let es = funded(&f, &m)?;
        let old = observe(&f, &m)?.expected();
        let h = async_exchange(
            f.socket(),
            j::request(
                j::FENCE,
                &f.credentials.recovery,
                [144; 32],
                &j::fence_body(&old, [20; 32], [21; 32]),
            )?
            .to_vec(),
        );
        n.barrier(Stage::AfterJournalFenceSync)?;
        n.kill()?;
        check!(join(h).is_err());
        let mut n = Proc::start(&f.root, 0)?;
        let o = observe(&f, &m)?;
        check!(o.expected().generation == old.generation + 1 && o.expected().session == [20; 32]);
        reject12(
            &f,
            j::PREPARE,
            &f.credentials.writer,
            [145; 32],
            &j::prepare_body(&o.expected(), &es[0])?,
            Error::Denied,
        )?;
        let before = n.oracle()?;
        let retry = fence(
            &f,
            &f.credentials.recovery,
            &old,
            [144; 32],
            [20; 32],
            [21; 32],
            &m,
        )?;
        check!(
            retry.writer.fields().generation == o.expected().generation && n.oracle()? == before
        );
        prepare(&f, &retry.writer, &o.expected(), &es[0], [146; 32], &m)?;
        n.stop()
    })?;
    let (mut fa, mut fb, mut input_a, mut input_b, mut a_cut) = (None, None, None, None, None);
    case(18, || {
        let a = Fixture::new(parent, 11, false, m.clone())?;
        let b = Fixture::new(parent, 12, false, m.clone())?;
        input_a = Some(probe_input(&a, &b)?);
        input_b = Some(probe_input(&b, &a)?);
        let mut na = Proc::start(&a.root, 0)?;
        let mut nb = Proc::start(&b.root, 0)?;
        for f in [&a, &b] {
            let mut es = funded(f, &m)?;
            prepare(
                f,
                &f.credentials.writer,
                &observe(f, &m)?.expected(),
                &es[0],
                [147; 32],
                &m,
            )?;
            select(
                f,
                &f.credentials.writer,
                &observe(f, &m)?.expected(),
                es[0].id,
                [159; 32],
                &m,
            )?;
            es[1].parent = es[0].id;
            prepare(
                f,
                &f.credentials.writer,
                &observe(f, &m)?.expected(),
                &es[1],
                [160; 32],
                &m,
            )?;
        }
        let oldb = observe(&b, &m)?.expected();
        nb.stop()?;
        check!(UnixStream::connect(b.socket()).is_err());
        probe(parent, input_a.as_ref().ok_or(Failure::Check)?)?;
        let current = observe(&a, &m)?;
        check!(current.fences() == 1 && current.expected().selected == [71; 32]);
        a_cut = Some(current.expected());
        na.stop()?;
        let mut nb = Proc::start(&b.root, 0)?;
        check!(observe(&b, &m)?.expected() == oldb);
        nb.stop()?;
        fa = Some(a);
        fb = Some(b);
        Ok(())
    })?;
    case(19, || {
        let a = fa.as_ref().ok_or(Failure::Check)?;
        let b = fb.as_ref().ok_or(Failure::Check)?;
        let mut nb = Proc::start(&b.root, 0)?;
        check!(UnixStream::connect(a.socket()).is_err());
        probe(parent, input_b.as_ref().ok_or(Failure::Check)?)?;
        let bcut = observe(b, &m)?.expected();
        check!(bcut.selected == [71; 32] && bcut.cut != a_cut.ok_or(Failure::Check)?.cut);
        nb.stop()?;
        let mut na = Proc::start(&a.root, 0)?;
        check!(observe(a, &m)?.expected() == a_cut.ok_or(Failure::Check)?);
        na.stop()
    })?;
    case(20, || {
        let f = fa.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let current = observe(f, &m)?;
        let q = random()?;
        let older = signed_prefix(&mut n, q, 1, None)?;
        let accepted = j::Observation::verify(&older, &f.enrollment, &q, None, &m)?;
        check!(accepted.expected().revision < current.expected().revision);
        check!(
            j::Observation::verify(&older, &f.enrollment, &q, Some(current.floor()), &m).is_err()
        );
        n.stop()
    })?;
    case(21, || {
        let f = f3.as_ref().ok_or(Failure::Check)?;
        let cap = replacement.as_ref().ok_or(Failure::Check)?;
        let mut n = Proc::start(&f.root, 0)?;
        let raw = j::request(j::OBSERVE, &f.credentials.read, [148; 32], &[])?.to_vec();
        for mode in 0..3 {
            let before = n.metrics()?;
            let mut invalid = raw.clone();
            if mode == 0 {
                invalid[12] = 2;
            } else if mode == 1 {
                invalid.truncate(13);
                invalid[..4].copy_from_slice(&((j::MAX_WIRE + 1) as u32).to_be_bytes());
            } else {
                invalid.push(0);
                let len = invalid.len() - 4;
                invalid[..4].copy_from_slice(&(len as u32).to_be_bytes());
            }
            check!(exchange(&f.socket(), &invalid)?[14] != 0);
            let after = n.metrics()?;
            check!(after[metric::BODY_ALLOCS] == before[metric::BODY_ALLOCS]);
        }
        let seed = retained.as_ref().ok_or(Failure::Check)?[1].clone();
        while observe(f, &m)?.prepares() < 8 {
            let o = observe(f, &m)?;
            let mut e = seed.clone();
            e.id = [150 + o.prepares(); 32];
            e.parent = o.expected().selected;
            prepare(f, cap, &o.expected(), &e, random()?, &m)?;
        }
        let full = observe(f, &m)?;
        let mut ninth = seed.clone();
        ninth.id = [170; 32];
        ninth.parent = full.expected().selected;
        reject12(
            f,
            j::PREPARE,
            cap,
            [149; 32],
            &j::prepare_body(&full.expected(), &ninth)?,
            Error::Busy,
        )?;
        let before = observe(f, &m)?;
        let new = fence(
            f,
            &f.credentials.recovery,
            &before.expected(),
            [151; 32],
            [22; 32],
            [23; 32],
            &m,
        )?;
        let cut = observe(f, &m)?;
        select(f, &new.writer, &cut.expected(), seed.id, [150; 32], &m)?;
        let cut = observe(f, &m)?;
        check!(cut.prepares() == 8 && cut.entries()?.len() == 8);
        read_root(f, &seed, &m)?;
        let mut reader_fields = f.credentials.read.fields().clone();
        reader_fields.right = j::WRITER;
        reader_fields.generation = cut.expected().generation;
        reader_fields.session = cut.expected().session;
        reader_fields.grant = cut.writer_grant();
        let mut harvested = f.credentials.read.bytes().to_vec();
        harvested[9 + 7 * 32..9 + 8 * 32].copy_from_slice(&cut.writer_grant());
        harvested[265..297].copy_from_slice(&cut.expected().session);
        harvested[297..305].copy_from_slice(&cut.expected().generation.to_be_bytes());
        harvested[305] = j::WRITER;
        let mut raw = wire12(
            j::PREPARE,
            &f.credentials.read,
            [152; 32],
            &j::prepare_body(&cut.expected(), &ninth)?,
        );
        raw[14..14 + j::CAP_LEN12].copy_from_slice(&harvested);
        refusal(&exchange(&f.socket(), &raw)?, Error::Denied)?;
        check!(j::Capability12::parse(&harvested, &f.setup.pin, &m).is_err());
        let mut candidate = seed.clone();
        candidate.id = [171; 32];
        candidate.parent = cut.expected().selected;
        reject12(
            f,
            j::PREPARE,
            &new.writer,
            [153; 32],
            &j::prepare_body(&cut.expected(), &candidate)?,
            Error::Busy,
        )?;
        let success = observe_at(&f.socket(), &f.enrollment, &new.writer, &m)?;
        check!(success.expected() == cut.expected());
        for (q, session, grant) in [(156, 26, 27), (157, 28, 29)] {
            let o = observe(f, &m)?;
            fence(
                f,
                &f.credentials.recovery,
                &o.expected(),
                [q; 32],
                [session; 32],
                [grant; 32],
                &m,
            )?;
        }
        let o = observe(f, &m)?;
        check!(o.fences() == 4);
        reject12(
            f,
            j::FENCE,
            &f.credentials.recovery,
            [158; 32],
            &j::fence_body(&o.expected(), [30; 32], [31; 32]),
            Error::Busy,
        )?;
        n.stop()?;
        let overflow = Fixture::new(parent, 13, true, m.clone())?;
        let mut n = Proc::start(&overflow.root, 0)?;
        let o = observe(&overflow, &m)?;
        reject12(
            &overflow,
            j::FENCE,
            &overflow.credentials.recovery,
            [154; 32],
            &j::fence_body(&o.expected(), [24; 32], [25; 32]),
            Error::IntegrityFailure,
        )?;
        n.stop()
    })?;
    case(22, || {
        let root = parent.join("F14");
        check!(root.join("m.sock").as_os_str().len() <= 100);
        let network = random()?;
        let namespace = random()?;
        let stage_id = random()?;
        let grants = vec![
            p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id: stage_id,
                right: 1,
                max_object: 1024,
                max_bytes: 8192,
                max_objects: 4,
                generation: 1,
            },
            p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id: random()?,
                right: 2,
                max_object: 1024,
                max_bytes: 8192,
                max_objects: 4,
                generation: 1,
            },
        ];
        let policy = a::Policy::laboratory(random()?, random()?);
        let mut fields = vec![a::PermissionFields {
            namespace,
            grant: stage_id,
            account: policy.account,
            policy: policy.id,
            stage: stage_id,
            set_request: [0; 32],
            generation: 1,
            right: 1,
        }];
        for right in [2, 3] {
            fields.push(a::PermissionFields {
                namespace,
                grant: random()?,
                account: policy.account,
                policy: policy.id,
                stage: stage_id,
                set_request: if right == 3 { [50; 32] } else { [0; 32] },
                generation: policy.generation,
                right,
            });
        }
        let reserved = c::reserved_metadata(&policy)?;
        let (f, e) = Store::provision_catalog(
            &root,
            network,
            namespace,
            Limits {
                objects: 32,
                bytes: 32768,
            },
            grants,
            policy.clone(),
            fields,
            c::DiscoverFields::new(namespace, random()?, random()?, 1, 2)?,
            reserved,
            m.clone(),
        )?;
        ledger().lock().unwrap_or_else(|e| e.into_inner()).fixtures += 1;
        let borrowed = f1.as_ref().ok_or(Failure::Check)?;
        let control = Fixture {
            root: root.clone(),
            setup: f.legacy,
            permissions: f.permissions,
            policy,
            declared: Mutex::new(vec![]),
            enrollment: borrowed.enrollment.clone(),
            credentials: borrowed.credentials.clone(),
        };
        let mut n = Proc::start(&root, 0)?;
        let receipt = deposit(&control, 0, 32, &m)?;
        let q = random()?;
        let raw = exchange(&root.join("m.sock"), &c::request(1, e.discover(), q, &[])?)?;
        let head = c::Head::verify(c::response_body(&raw, 1, &q)?, &e, &q, &m)?;
        check!(head.count() == 1);
        let q = random()?;
        let raw = exchange(
            &root.join("m.sock"),
            &p::request(2, e.read(), q, receipt.fields().object, &[])?,
        )?;
        let (saved, bytes) = p::verify_get(
            &raw,
            &q,
            &namespace,
            &receipt.fields().object,
            &control.setup.pin,
            &m,
        )?;
        check!(saved.bytes() == receipt.bytes() && bytes == vec![32; 41]);
        check!(
            exchange(
                &root.join("m.sock"),
                &j::request(j::OBSERVE, &borrowed.credentials.read, random()?, &[])?
            )?[14]
                != 0
        );
        n.stop()
    })?;
    case(23, || {
        let l = ledger().lock().unwrap_or_else(|e| e.into_inner());
        check!(
            l.fixtures <= 14
                && l.starts <= 32
                && l.kills == 3
                && l.corrupt == 2
                && l.probes == 2
                && l.live == 0
                && l.peak <= 2
                && l.abnormal == 0
        );
        drop(l);
        // D01.legacy_trailing: shared decoder refuses a genuine legacy READ bearer
        // appended to otherwise valid journal-only input, before any endpoint call.
        let valid = input_a.as_ref().ok_or(Failure::Check)?;
        check!(decode_probe_input(valid, &m).is_ok());
        let legacy = fa
            .as_ref()
            .ok_or(Failure::Check)?
            .setup
            .capabilities
            .iter()
            .find(|cap| cap.grant().right == 2)
            .ok_or(Failure::Check)?;
        let mut trailing = Zeroizing::new(valid.to_vec());
        trailing.extend_from_slice(legacy.bytes());
        check!(decode_probe_input(&trailing, &m).is_err());
        check!(socket_count(parent)? == 0);
        private_retained(parent)?;
        Ok(())
    })?;
    Ok(())
}

fn socket_count(root: &Path) -> R<u64> {
    let mut count = 0;
    for item in fs::read_dir(root)? {
        let entry = item?;
        let meta = fs::symlink_metadata(entry.path())?;
        check!(!meta.file_type().is_symlink());
        if meta.is_dir() {
            count += socket_count(&entry.path())?;
        } else if meta.file_type().is_socket() {
            count += 1;
        }
    }
    Ok(count)
}
fn private_retained(root: &Path) -> R {
    let meta = fs::symlink_metadata(root)?;
    check!(
        meta.is_dir() && meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o777 == 0o700
    );
    for item in fs::read_dir(root)? {
        let entry = item?;
        let meta = fs::symlink_metadata(entry.path())?;
        check!(meta.uid() == unsafe { libc::geteuid() } && !meta.file_type().is_symlink());
        if meta.is_dir() {
            private_retained(&entry.path())?;
        } else {
            check!(meta.is_file() && meta.mode() & 0o777 == 0o600);
        }
    }
    Ok(())
}
fn final_counters() {
    let l = ledger().lock().unwrap_or_else(|e| e.into_inner());
    let get = |i: usize| -> String {
        if l.partial || i >= l.metrics.len() {
            "null".to_owned()
        } else {
            l.metrics[i].to_string()
        }
    };
    let signatures = if l.partial || l.metrics.len() < metric::S12_COUNT {
        "null".to_owned()
    } else {
        (l.metrics[metric::CAP_SIGN]
            + l.metrics[metric::RECEIPT_SIGN]
            + l.metrics[metric::CAT_HEAD_SIGN]
            + l.metrics[metric::CAT_PAGE_SIGN])
            .to_string()
    };
    println!(
        "{{\"kind\":\"counters\",\"scope\":\"CAPTURED_SERVICE_CALLS_ONLY\",\"values\":{{\"service_key_generations\":null,\"service_signatures\":{signatures},\"service_verifications\":{},\"sync_batches\":{},\"wal_barriers\":{},\"readbacks\":{},\"prepare_commits\":{},\"select_commits\":{},\"fence_commits\":{},\"fresh_observations\":{},\"exact_retries\":{},\"journal_records_observed\":null,\"journal_metadata_bytes_observed\":null}}}}",
        get(metric::VERIFY),
        get(metric::SYNC_BATCH),
        get(metric::WAL_BARRIER),
        get(metric::READBACK),
        get(metric::JOURNAL_PREPARED),
        get(metric::JOURNAL_SELECTED),
        get(metric::JOURNAL_FENCED),
        get(metric::JOURNAL_OBSERVED),
        get(metric::EXACT_RETRY)
    );
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S12E_PANIC")));
    unsafe {
        libc::umask(0o077);
        let limit = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &limit);
    }
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 4 && args[1] == "__provider" {
        std::process::exit(provider(
            Path::new(&args[2]),
            args[3].to_str().and_then(|s| s.parse().ok()).unwrap_or(255),
        ))
    }
    if args.len() == 2 && args[1] == "__recovery" {
        std::process::exit(recovery_probe())
    }
    let root = std::env::var_os("PNDR_S12E_PRIVATE_DIR").map(PathBuf::from);
    let result = std::panic::catch_unwind(|| -> R {
        let root = root.as_ref().ok_or(Failure::Check)?;
        mailbox::private_root(root)?;
        run(root, Arc::new(Metrics::default()))
    });
    let ok = matches!(result, Ok(Ok(())));
    if !ok {
        eprintln!("S12E_FAILURE");
    }
    let completed = {
        let mut l = ledger().lock().unwrap_or_else(|e| e.into_inner());
        if l.pending && l.completed < CASES.len() {
            println!(
                "{{\"kind\":\"case\",\"id\":\"{}\",\"status\":\"FAIL\"}}",
                CASES[l.completed]
            );
            l.completed += 1;
            l.pending = false;
        }
        l.completed
    };
    for id in &CASES[completed..] {
        println!("{{\"kind\":\"case\",\"id\":\"{id}\",\"status\":\"NOT_RUN\"}}");
    }
    final_counters();
    let live = ledger().lock().unwrap_or_else(|e| e.into_inner()).live;
    let sockets = root.as_ref().and_then(|p| socket_count(p).ok());
    let retained = root.as_ref().is_some_and(|p| private_retained(p).is_ok());
    if !retained {
        eprintln!("S12E_PRIVATE_RETENTION_FAILURE");
    }
    let success = ok && live == 0 && sockets == Some(0) && retained;
    println!(
        "{{\"kind\":\"end\",\"status\":\"{}\",\"owned_remaining\":{live},\"sockets_remaining\":{}}}",
        if success { "PASS" } else { "FAIL" },
        sockets.unwrap_or(1)
    );
    std::process::exit(if success { 0 } else { 10 });
}
