//! Finite S11 corpus. Node/pipe/client helpers are adapted from S10b
//! tests/admission.rs at c060aa65f67cade41241955b526422d51a3f424e.
//! New supervisors retain actual wait status on normal, error and Drop paths.
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;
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

#[derive(Debug)]
enum Failure {
    Service(Error),
    Check(&'static str),
    Io,
}
impl From<Error> for Failure {
    fn from(e: Error) -> Self {
        Self::Service(e)
    }
}
impl From<c::ClientError> for Failure {
    fn from(_: c::ClientError) -> Self {
        Self::Check("catalog verifier refused")
    }
}
impl From<std::io::Error> for Failure {
    fn from(_: std::io::Error) -> Self {
        Self::Io
    }
}
type TestResult<T = ()> = std::result::Result<T, Failure>;
macro_rules! ensure {
    ($v:expr,$s:literal) => {
        if !($v) {
            return Err(Failure::Check($s));
        }
    };
}
const CASES: [&str; 32] = [
    "T01.enrollment_only_later",
    "T01.sender_absent",
    "T01.authenticated_empty",
    "T01.missing_not_empty",
    "T02.discovery_read_separation",
    "T02.public_grants_denied",
    "T02.foreign_context",
    "T02.no_append_admin",
    "T03.materialization_atomic",
    "T03.exact_retry",
    "T03.lost_reply",
    "T03.concurrent_senders",
    "T04.protected_dependencies",
    "T04.renewal_exact_once",
    "T04.expiry_drain_preserves",
    "T04.metadata_reserved",
    "T05.multi_page_coverage",
    "T05.omission_duplicate_order",
    "T05.snapshot_query_binding",
    "T05.append_and_reopen",
    "T06.known_rollback",
    "T06.equal_height_fork",
    "T06.hidden_suffix_limit",
    "T06.bounded_decoding",
    "T07.survive_A",
    "T07.survive_B",
    "T07.independent_order",
    "T07.partial_not_complete",
    "T08.kill_before_batch",
    "T08.kill_after_protection_sync",
    "T08.corrupt_dependency",
    "T08.private_scope_cleanup",
];
static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
struct Ledger {
    fixtures: u64,
    starts: u64,
    reopens: u64,
    normal: u64,
    kills: u64,
    abnormal: u64,
    probes: u64,
    probe_normal: u64,
    live: u64,
    peak: u64,
    exchanges: u64,
    s11_exchanges: u64,
    restore_attempts: u64,
    metrics: [u64; metric::S11_COUNT],
}
impl Default for Ledger {
    fn default() -> Self {
        Self {
            fixtures: 0,
            starts: 0,
            reopens: 0,
            normal: 0,
            kills: 0,
            abnormal: 0,
            probes: 0,
            probe_normal: 0,
            live: 0,
            peak: 0,
            exchanges: 0,
            s11_exchanges: 0,
            restore_attempts: 0,
            metrics: [0; metric::S11_COUNT],
        }
    }
}
fn ledger() -> &'static Mutex<Ledger> {
    LEDGER.get_or_init(|| Mutex::new(Ledger::default()))
}
fn accumulate(m: [u64; metric::S11_COUNT]) {
    let mut l = ledger().lock().unwrap();
    for (i, v) in m.into_iter().enumerate() {
        if [metric::WORKER_PEAK, metric::BODY_PEAK].contains(&i) {
            l.metrics[i] = l.metrics[i].max(v);
        } else {
            l.metrics[i] += v;
        }
    }
}
fn emit(out: &Arc<Mutex<std::io::Stdout>>, tag: u8, values: &[u64]) {
    let mut o = out.lock().unwrap();
    let _ = o.write_all(&[tag]);
    for v in values {
        let _ = o.write_all(&v.to_be_bytes());
    }
    let _ = o.flush();
}
struct TestClock(AtomicU64);
impl a::Clock for TestClock {
    fn seconds(&self) -> mailbox::Result<u64> {
        Ok(self.0.load(Ordering::SeqCst))
    }
}
fn worker(root: &Path, mode: u8) -> i32 {
    if std::env::vars_os().next().is_some() {
        return 21;
    }
    let descriptors: Vec<_> = fs::read_dir("/proc/self/fd")
        .unwrap()
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .collect();
    // read_dir itself owns fd3; only stdin/stdout/stderr may be inherited.
    if descriptors.iter().any(|fd| *fd > 3) {
        return 22;
    }
    let clock = Arc::new(TestClock(AtomicU64::new(100)));
    let metrics = Arc::new(Metrics::default());
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let stop = Arc::new(AtomicBool::new(false));
    let release = Arc::new((Mutex::new(0u64), Condvar::new()));
    let mut node = match Node::open_with_clock(root, metrics.clone(), clock.clone()) {
        Ok(n) => n,
        Err(e) => {
            emit(&out, b'E', &[e as u64]);
            return 20;
        }
    };
    let calls = Arc::new(AtomicU64::new(0));
    let hook_out = out.clone();
    let hook_stop = stop.clone();
    let hook_release = release.clone();
    node.set_hook(Arc::new(move |stage| {
        if mode == 5 && stage == Stage::AfterReserveSync {
            return Err(Error::PersistenceUncertain);
        }
        let matches = (mode == 1 && stage == Stage::BeforeBatch)
            || (mode == 2 && stage == Stage::AfterProtectSync)
            || (mode == 3 && stage == Stage::AfterProtectAck)
            || (mode == 4 && stage == Stage::BeforeProtectWork);
        if matches && (mode != 4 || calls.fetch_add(1, Ordering::SeqCst) < 2) {
            emit(&hook_out, b'B', &[stage as u64]);
            let (lock, cv) = &*hook_release;
            let mut count = lock.lock().unwrap();
            while *count == 0 && !hook_stop.load(Ordering::SeqCst) {
                count = cv.wait(count).unwrap();
            }
            if hook_stop.load(Ordering::SeqCst) {
                return Err(Error::StorageUnavailable);
            }
            *count -= 1;
        }
        Ok(())
    }));
    let oracle = node.test_store();
    let ctl_metrics = metrics.clone();
    let ctl_out = out.clone();
    let ctl_stop = stop.clone();
    let ctl_release = release.clone();
    let control = thread::spawn(move || {
        let mut input = std::io::stdin();
        let mut b = [0];
        loop {
            if input.read_exact(&mut b).is_err() {
                ctl_stop.store(true, Ordering::SeqCst);
                ctl_release.1.notify_all();
                break;
            }
            match b[0] {
                b'm' => emit(&ctl_out, b'M', &ctl_metrics.snapshot_s11()),
                b'a' => match oracle.admission_oracle() {
                    Ok(a) => emit(&ctl_out, b'A', &a),
                    Err(e) => emit(&ctl_out, b'E', &[e as u64]),
                },
                b't' => {
                    let mut raw = [0; 8];
                    if input.read_exact(&mut raw).is_err() {
                        break;
                    }
                    clock.0.store(u64::from_be_bytes(raw), Ordering::SeqCst);
                    emit(&ctl_out, b'C', &[0]);
                }
                b'd' => {
                    let mut raw = [0; 32];
                    if input.read_exact(&mut raw).is_err() {
                        break;
                    }
                    let r = oracle.disable_grant(raw);
                    emit(&ctl_out, b'C', &[r.err().map_or(0, |e| e as u64)]);
                }
                b'c' => {
                    let r = oracle.close_admission();
                    emit(&ctl_out, b'C', &[r.err().map_or(0, |e| e as u64)]);
                }
                b'z' => {
                    let r = oracle.close_completed();
                    emit(&ctl_out, b'C', &[r.err().map_or(0, |e| e as u64)]);
                }
                b'r' => {
                    *ctl_release.0.lock().unwrap() += 1;
                    ctl_release.1.notify_one();
                }
                b'q' => {
                    ctl_stop.store(true, Ordering::SeqCst);
                    ctl_release.1.notify_all();
                    break;
                }
                _ => {
                    ctl_stop.store(true, Ordering::SeqCst);
                    ctl_release.1.notify_all();
                    break;
                }
            }
        }
    });
    emit(&out, b'R', &[]);
    let result = node.serve(stop);
    let _ = control.join();
    emit(&out, b'F', &metrics.snapshot_s11());
    if result.is_ok() { 0 } else { 10 }
}
fn start_identity(pid: u32) -> TestResult<String> {
    let t = fs::read_to_string(format!("/proc/{pid}/stat"))?;
    Ok(t.rsplit_once(')')
        .ok_or(Failure::Check("proc stat"))?
        .1
        .split_whitespace()
        .nth(19)
        .ok_or(Failure::Check("proc start"))?
        .to_owned())
}
fn wait_pipe(reader: &mut ChildStdout, n: usize) -> TestResult<Vec<u8>> {
    let end = Instant::now() + Duration::from_secs(5);
    let mut v = vec![0; n];
    let mut offset = 0;
    while offset < n {
        let left = end
            .checked_duration_since(Instant::now())
            .ok_or(Failure::Check("event deadline"))?;
        let mut fd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let ret = unsafe { libc::poll(&mut fd, 1, left.as_millis().min(i32::MAX as u128) as i32) };
        ensure!(ret > 0, "event pipe wait");
        let got = reader.read(&mut v[offset..])?;
        ensure!(got > 0, "event pipe EOF");
        offset += got;
    }
    Ok(v)
}
struct Proc {
    child: Child,
    input: Option<ChildStdin>,
    output: Option<ChildStdout>,
    capture: File,
    root: PathBuf,
    start: String,
    done: bool,
}
impl Proc {
    fn start(root: &Path, mode: u8, reopen: bool) -> TestResult<Self> {
        let mut p = Self::spawn(root, mode, reopen)?;
        ensure!(p.event()?.0 == b'R', "worker ready");
        Ok(p)
    }
    fn spawn(root: &Path, mode: u8, reopen: bool) -> TestResult<Self> {
        {
            let mut l = ledger().lock().unwrap();
            ensure!(l.starts < 40, "node start limit");
            ensure!(l.live < 2, "node concurrency ceiling");
            l.starts += 1;

            if reopen {
                l.reopens += 1;
            }
        }
        let count = ledger().lock().unwrap().starts;
        let stderr = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("worker-{count}.stderr")))?;
        let capture = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(root.join(format!("worker-{count}.stdout")))?;
        let mut cmd = Command::new(std::env::current_exe()?);
        cmd.arg("__node")
            .arg(root)
            .arg(mode.to_string())
            .env_clear()
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(stderr);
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
        let child = cmd.spawn()?;
        {
            let mut l = ledger().lock().unwrap();
            l.live += 1;
            l.peak = l.peak.max(l.live);
        }
        // Ownership guard exists immediately after successful spawn, before setup.
        let mut p = Self {
            child,
            input: None,
            output: None,
            capture,
            root: root.to_owned(),
            start: String::new(),
            done: false,
        };
        p.input = p.child.stdin.take();
        p.output = p.child.stdout.take();
        ensure!(
            p.input.is_some() && p.output.is_some(),
            "child control pipes"
        );
        p.start = start_identity(p.child.id())?;
        let mut own = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(root.parent().unwrap().join("owned-processes.txt"))?;
        writeln!(
            own,
            "{} {} {} {}",
            p.child.id(),
            p.start,
            std::env::current_exe()?.display(),
            root.display()
        )?;
        own.sync_all()?;
        Ok(p)
    }
    fn event(&mut self) -> TestResult<(u8, Vec<u64>)> {
        let tag = wait_pipe(
            self.output
                .as_mut()
                .ok_or(Failure::Check("control output"))?,
            1,
        )?[0];
        let n = match tag {
            b'R' => 0,
            b'B' | b'E' | b'C' => 1,
            b'M' | b'F' => metric::S11_COUNT,
            b'A' => 16,
            _ => return Err(Failure::Check("event grammar")),
        };
        let raw = wait_pipe(
            self.output
                .as_mut()
                .ok_or(Failure::Check("control output"))?,
            n * 8,
        )?;
        self.capture.write_all(&[tag])?;
        self.capture.write_all(&raw)?;
        Ok((
            tag,
            raw.chunks_exact(8)
                .map(|x| u64::from_be_bytes(x.try_into().unwrap()))
                .collect(),
        ))
    }
    fn cmd(&mut self, b: u8) -> TestResult {
        self.input
            .as_mut()
            .ok_or(Failure::Check("control input"))?
            .write_all(&[b])?;
        self.input
            .as_mut()
            .ok_or(Failure::Check("control input"))?
            .flush()?;
        Ok(())
    }
    fn stage(&mut self, expected: Stage) -> TestResult {
        let e = self.event()?;
        ensure!(
            e.0 == b'B' && e.1 == [expected as u64],
            "exact barrier stage"
        );
        Ok(())
    }
    fn metrics(&mut self) -> TestResult<[u64; metric::S11_COUNT]> {
        self.cmd(b'm')?;
        let e = self.event()?;
        ensure!(e.0 == b'M', "metrics event");
        e.1.try_into().map_err(|_| Failure::Check("metrics size"))
    }
    fn oracle(&mut self) -> TestResult<[u64; 16]> {
        self.cmd(b'a')?;
        let e = self.event()?;
        ensure!(e.0 == b'A', "oracle event");
        e.1.try_into().map_err(|_| Failure::Check("oracle size"))
    }
    fn control(&mut self, tag: u8, body: &[u8]) -> TestResult<u64> {
        self.input
            .as_mut()
            .ok_or(Failure::Check("control input"))?
            .write_all(&[tag])?;
        self.input
            .as_mut()
            .ok_or(Failure::Check("control input"))?
            .write_all(body)?;
        self.input
            .as_mut()
            .ok_or(Failure::Check("control input"))?
            .flush()?;
        let e = self.event()?;
        ensure!(e.0 == b'C', "control response");
        Ok(e.1[0])
    }
    fn time(&mut self, now: u64) -> TestResult {
        ensure!(
            self.control(b't', &now.to_be_bytes())? == 0,
            "virtual clock"
        );
        Ok(())
    }
    fn disable(&mut self, id: p::Id) -> TestResult {
        ensure!(self.control(b'd', &id)? == 0, "local disable");
        Ok(())
    }
    fn drain(&mut self) -> TestResult {
        ensure!(self.control(b'c', &[])? == 0, "local draining");
        Ok(())
    }
    fn no_closed(&mut self) -> TestResult {
        ensure!(
            self.control(b'z', &[])? == Error::Busy as u64,
            "obligations forbid CLOSED"
        );
        Ok(())
    }
    fn wait_idle(&mut self) -> TestResult {
        let end = Instant::now() + Duration::from_secs(3);
        loop {
            let m = self.metrics()?;
            if m[metric::ACTIVE] == 0 {
                ensure!(m[metric::BODY_LIVE] == 0, "body released");
                return Ok(());
            }
            ensure!(Instant::now() < end, "workers release deadline");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn wait_exit(&mut self) -> TestResult<std::process::ExitStatus> {
        let end = Instant::now() + Duration::from_secs(5);
        loop {
            if let Some(status) = self.child.try_wait()? {
                return Ok(status);
            }
            ensure!(Instant::now() < end, "child reap deadline");
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn stop(&mut self) -> TestResult {
        if self.done {
            return Ok(());
        }
        self.cmd(b'q')?;
        let e = self.event()?;
        ensure!(e.0 == b'F', "final metrics");
        accumulate(
            e.1.try_into()
                .map_err(|_| Failure::Check("final metric size"))?,
        );
        let status = self.wait_exit()?;
        self.record_status(status, "STOP");
        println!(
            "CHILD requested=STOP code={:?} signal={:?}",
            status.code(),
            status.signal()
        );
        if status.code() == Some(0) && status.signal().is_none() {
            // record_status already retained this observed exit.
        } else {
            return Err(Failure::Check("normal child exit"));
        }
        ensure!(
            !Path::new(&format!("/proc/{}", self.child.id())).exists(),
            "normal child absent"
        );
        ensure!(!self.root.join("m.sock").exists(), "normal socket removed");
        Ok(())
    }
    fn kill_expected(&mut self) -> TestResult {
        ensure!(
            start_identity(self.child.id())? == self.start,
            "owned child start identity"
        );
        let m = self.metrics()?;
        accumulate(m);
        self.child.kill()?;
        let status = self.child.wait()?;
        self.record_status(status, "SIGKILL");
        ensure!(
            status.signal() == Some(9) && status.code().is_none(),
            "observed signal9 not numeric137"
        );

        println!("CHILD requested=SIGKILL code=null signal=9");
        ensure!(
            !Path::new(&format!("/proc/{}", self.child.id())).exists(),
            "killed child absent"
        );
        let socket = self.root.join("m.sock");
        let meta = fs::symlink_metadata(&socket)?;
        ensure!(
            meta.file_type().is_socket() && meta.uid() == unsafe { libc::geteuid() },
            "owned stale socket"
        );
        fs::remove_file(socket)?;
        Ok(())
    }
}
impl Proc {
    fn record_status(&mut self, status: std::process::ExitStatus, reason: &str) {
        if self.done {
            return;
        }
        self.done = true;
        println!(
            "EXIT role=node reason={reason} code={:?} signal={:?}",
            status.code(),
            status.signal()
        );
        let mut l = ledger().lock().unwrap();
        l.live -= 1;
        if status.code() == Some(0) {
            l.normal += 1
        } else if reason == "SIGKILL" && status.signal() == Some(9) {
            l.kills += 1
        } else if reason != "EXPECTED_REFUSAL" {
            l.abnormal += 1
        }
    }
    fn expected_refusal(root: &Path) -> TestResult {
        let mut p = Self::spawn(root, 0, true)?;
        let event = p.event()?;
        ensure!(
            event.0 == b'E' && event.1 == [Error::IntegrityFailure as u64],
            "independent reopen integrity refusal"
        );
        let status = p.wait_exit()?;
        p.record_status(status, "EXPECTED_REFUSAL");
        ensure!(
            status.code() == Some(20) && status.signal().is_none(),
            "reopen refusal exit20"
        );
        Ok(())
    }
}
impl Drop for Proc {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        if let Some(i) = &mut self.input {
            let _ = i.write_all(b"q");
        }
        self.input.take();
        let until = Instant::now() + Duration::from_secs(3);
        let status = loop {
            match self.child.try_wait() {
                Ok(Some(s)) => break Ok(s),
                Ok(None) if Instant::now() < until => thread::sleep(Duration::from_millis(5)),
                _ => {
                    let _ = self.child.kill();
                    break self.child.wait();
                }
            }
        };
        match status {
            Ok(s) => self.record_status(s, "DROP"),
            Err(_) => {
                eprintln!("S11_WAIT_FAILED");
                ledger().lock().unwrap().abnormal += 1;
            }
        }
        if self.done && !Path::new(&format!("/proc/{}", self.child.id())).exists() {
            let socket = self.root.join("m.sock");
            if fs::symlink_metadata(&socket)
                .is_ok_and(|m| m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() })
            {
                let _ = fs::remove_file(socket);
            }
        }
    }
}
fn random() -> TestResult<p::Id> {
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Failure::Check("OS random"))?;
    Ok(id)
}
struct Fixture {
    root: PathBuf,
    setup: Provisioned,
    permissions: Vec<a::Permission>,
    policy: a::Policy,
    enrollment: c::Enrollment,
    foreign: c::Discover,
    unregistered: c::Discover,
}
impl Fixture {
    fn new(parent: &Path, name: &str, variant: u8, m: Arc<Metrics>) -> TestResult<Self> {
        let root = parent.join(name);
        ensure!(
            root.join("m.sock").as_os_str().len() <= 100,
            "socket path cap including correction"
        );
        let network = random()?;
        let namespace = random()?;
        let catalog = random()?;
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
            })
        }
        let mut policy = a::Policy::laboratory(random()?, random()?);
        if variant == 1 {
            policy.stage_objects = 1;
            policy.stage_bytes = 1024;
        }
        let mut fields = vec![];
        for i in 0..6 {
            let right = if i < 2 {
                1
            } else if i < 4 {
                2
            } else {
                3
            };
            let sender = i % 2;
            let stage = grants[sender].id;
            fields.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 {
                    [50 + sender as u8; 32]
                } else {
                    [0; 32]
                },
                generation: 1,
                right,
            });
        }
        let df = c::DiscoverFields::new(namespace, catalog, random()?, 1, 2)?;
        let reserved = c::reserved_metadata(&policy)?;
        let (f, enrollment) = Store::provision_catalog(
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
            df,
            if variant == 2 { reserved - 1 } else { reserved },
            m.clone(),
        )?;
        {
            let mut l = ledger().lock().unwrap();
            ensure!(l.fixtures < 24, "fixture ceiling");
            l.fixtures += 1;
        }
        let db = Store::open(&root, m)?;
        let foreign = db.test_discover(c::DiscoverFields::new(
            namespace,
            random()?,
            random()?,
            1,
            2,
        )?)?;
        let unregistered =
            db.test_discover(c::DiscoverFields::new(namespace, catalog, random()?, 1, 2)?)?;
        drop(db);
        Ok(Self {
            root,
            setup: f.legacy,
            permissions: f.permissions,
            policy,
            enrollment,
            foreign,
            unregistered,
        })
    }
    fn socket(&self) -> PathBuf {
        self.root.join("m.sock")
    }
    fn stage(&self, sender: usize) -> &a::Permission {
        &self.permissions[sender]
    }
    fn sponsor(&self, sender: usize) -> &a::Permission {
        &self.permissions[2 + sender]
    }
    fn renewal(&self, sender: usize) -> &a::Permission {
        &self.permissions[4 + sender]
    }
}
fn payload(id: u8) -> Vec<u8> {
    vec![id; 41]
}
fn socket_exchange(endpoint: &Path, raw: &[u8], max: usize) -> TestResult<Vec<u8>> {
    {
        let mut l = ledger().lock().unwrap();
        l.exchanges += 1;
        if raw.len() > 13 && &raw[4..12] == b"PNDRS11Q" {
            l.s11_exchanges += 1
        }
    }
    let mut s = UnixStream::connect(endpoint)?;
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    s.write_all(raw)?;
    let mut prefix = [0; 4];
    s.read_exact(&mut prefix)?;
    let n = u32::from_be_bytes(prefix) as usize;
    ensure!(
        (43..=max).contains(&n),
        "bounded response before allocation"
    );
    let mut out = prefix.to_vec();
    out.resize(n + 4, 0);
    s.read_exact(&mut out[4..])?;
    Ok(out)
}
fn exchange(f: &Fixture, raw: &[u8]) -> TestResult<Vec<u8>> {
    socket_exchange(
        &f.socket(),
        raw,
        if raw.len() > 12 && &raw[4..12] == b"PNDRS11Q" {
            c::MAX_RESPONSE11
        } else {
            p::MAX_RESPONSE
        },
    )
}
fn status(raw: &[u8], expected: Error) -> TestResult {
    ensure!(
        raw.len() == 47 && raw[14] == expected as u8,
        "fixed distinct refusal class"
    );
    Ok(())
}
fn request10(
    f: &Fixture,
    op: u8,
    cap: &a::Permission,
    query: p::Id,
    body: &[u8],
) -> TestResult<Vec<u8>> {
    let out = exchange(f, &a::request(op, cap, query, body)?)?;
    Ok(a::response_body(&out, op, &query)?.to_vec())
}
fn reserve(f: &Fixture, sender: usize, id: u8, m: &Metrics) -> TestResult<a::Ticket> {
    let fields = a::TicketFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        stage: f.stage(sender).fields().grant,
        request: [id; 32],
        object: [id; 32],
        digest: p::hash(&payload(id), m),
        generation: 1,
        length: 41,
        admitted_at: 100,
        expires: 140,
    };
    let raw = request10(
        f,
        1,
        f.stage(sender),
        [id; 32],
        &a::reserve_body(fields.object, 41, fields.digest, 140),
    )?;
    Ok(a::Ticket::verify(&raw, &f.setup.pin, &fields, m)?)
}
fn stage_request(f: &Fixture, sender: usize, t: &a::Ticket) -> TestResult<Zeroizing<Vec<u8>>> {
    let mut body = t.bytes().to_vec();
    body.extend_from_slice(&payload(t.fields().object[0]));
    Ok(a::request(2, f.stage(sender), t.fields().request, &body)?)
}
fn stage(f: &Fixture, sender: usize, t: &a::Ticket, m: &Metrics) -> TestResult<p::Receipt> {
    let out = exchange(f, &stage_request(f, sender, t)?)?;
    let raw = a::response_body(&out, 2, &t.fields().request)?;
    let r = p::Receipt::verify(raw, &f.setup.pin, &f.setup.namespace, &t.fields().object, m)?;
    ensure!(
        r.fields().put_grant == f.stage(sender).fields().stage
            && r.fields().put_request == t.fields().request,
        "independent materialization intent"
    );
    r.verify_bytes(&payload(t.fields().object[0]), m)?;
    Ok(r)
}
fn deposit(f: &Fixture, sender: usize, id: u8, m: &Metrics) -> TestResult<p::Receipt> {
    let t = reserve(f, sender, id, m)?;
    stage(f, sender, &t, m)
}
fn protection_expected(
    f: &Fixture,
    sender: usize,
    r: &p::Receipt,
    until: u64,
) -> TestResult<a::ProtectedFields> {
    let members = vec![a::Association::from_receipt(r)];
    let units = a::set_units(&members)?;
    let grant = f.sponsor(sender).fields().grant;
    let request = [50 + sender as u8; 32];
    Ok(a::ProtectedFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        original_grant: grant,
        original_request: request,
        operation_grant: grant,
        operation_request: request,
        previous: [0; 32],
        generation: 1,
        admitted_at: 100,
        recorded_at: 100,
        until,
        charge: a::cost(units, 100, until)?,
        units,
        step: 0,
        members,
    })
}
fn protect(f: &Fixture, sender: usize, r: &p::Receipt, m: &Metrics) -> TestResult<a::Protected> {
    let expected = protection_expected(f, sender, r, 120)?;
    let raw = request10(
        f,
        3,
        f.sponsor(sender),
        expected.operation_request,
        &a::protect_body(120, &expected.members)?,
    )?;
    Ok(a::Protected::verify(&raw, &f.setup.pin, &expected, m)?)
}
fn renew(f: &Fixture, sender: usize, old: &a::Protected, m: &Metrics) -> TestResult<a::Protected> {
    let mut expected = old.fields().clone();
    expected.operation_grant = f.renewal(sender).fields().grant;
    expected.operation_request = [60 + sender as u8; 32];
    expected.previous = old.body_identity(m);
    expected.recorded_at = 100;
    expected.until = 130;
    expected.charge = a::cost(expected.units, old.fields().until, 130)?;
    expected.step += 1;
    let body = a::renew_body(
        expected.original_grant,
        expected.original_request,
        expected.previous,
        130,
    );
    let raw = request10(f, 4, f.renewal(sender), expected.operation_request, &body)?;
    Ok(a::Protected::verify(&raw, &f.setup.pin, &expected, m)?)
}
fn open_at(
    endpoint: &Path,
    e: &c::Enrollment,
    challenge: p::Id,
    m: &Metrics,
) -> TestResult<c::Head> {
    let raw = socket_exchange(
        endpoint,
        &c::request(1, e.discover(), challenge, &[])?,
        c::MAX_RESPONSE11,
    )?;
    Ok(c::Head::verify(
        c::response_body(&raw, 1, &challenge)?,
        e,
        &challenge,
        m,
    )?)
}
fn open(f: &Fixture, m: &Metrics) -> TestResult<(c::Head, p::Id)> {
    let q = random()?;
    Ok((open_at(&f.socket(), &f.enrollment, q, m)?, q))
}
fn page_at(
    endpoint: &Path,
    e: &c::Enrollment,
    h: &c::Head,
    offset: u64,
    limit: u8,
    query: p::Id,
    m: &Metrics,
) -> TestResult<c::Page> {
    let raw = socket_exchange(
        endpoint,
        &c::request(2, e.discover(), query, &c::page_body(h, offset, limit))?,
        c::MAX_RESPONSE11,
    )?;
    Ok(c::Page::parse(
        c::response_body(&raw, 2, &query)?,
        e.pin(),
        m,
    )?)
}
fn pages(f: &Fixture, h: &c::Head, m: &Metrics) -> TestResult<Vec<(c::Page, p::Id)>> {
    let mut out = vec![];
    let mut next = 0;
    while next < h.count() {
        let q = random()?;
        let p = page_at(&f.socket(), &f.enrollment, h, next, 2, q, m)?;
        next += p.returned() as u64;
        ensure!(p.returned() > 0, "progress before signed end");
        out.push((p, q));
        ensure!(out.len() <= 128, "bounded pages")
    }
    Ok(out)
}
fn verify_pages(
    e: &c::Enrollment,
    h: &c::Head,
    challenge: p::Id,
    pages: &[(c::Page, p::Id)],
    m: &Metrics,
) -> TestResult<c::VerifiedCatalogPrefix> {
    let mut v = c::Verifier::begin(e.clone(), h.bytes(), challenge, None, m)?;
    for (p, q) in pages {
        v.accept(p.bytes(), *q, 2, m)?;
    }
    Ok(v.finish()?)
}
fn get_at(endpoint: &Path, e: &c::Enrollment, r: &p::Receipt, m: &Metrics) -> TestResult<Vec<u8>> {
    let q = random()?;
    let raw = socket_exchange(
        endpoint,
        &p::request(2, e.read(), q, r.fields().object, &[])?,
        p::MAX_RESPONSE,
    )?;
    let (saved, bytes) = p::verify_get(&raw, &q, e.namespace(), &r.fields().object, e.pin(), m)?;
    ensure!(
        saved.bytes() == r.bytes(),
        "exact original discovered receipt"
    );
    Ok(bytes)
}
fn collect(f: &Fixture, m: &Metrics) -> TestResult<c::VerifiedCatalogPrefix> {
    let (h, q) = open(f, m)?;
    verify_pages(&f.enrollment, &h, q, &pages(f, &h, m)?, m)
}
fn fill_five(f: &Fixture, reverse: bool, m: &Metrics) -> TestResult {
    let (r0, r1) = if reverse {
        let b = deposit(f, 1, 11, m)?;
        let a = deposit(f, 0, 10, m)?;
        (a, b)
    } else {
        (deposit(f, 0, 10, m)?, deposit(f, 1, 11, m)?)
    };
    let p0 = protect(f, 0, &r0, m)?;
    protect(f, 1, &r1, m)?;
    renew(f, 0, &p0, m)?;
    Ok(())
}
fn case<F: FnOnce() -> TestResult>(id: &str, f: F) -> TestResult {
    println!("START {id}");
    std::io::stdout().flush()?;
    match f() {
        Ok(()) => {
            println!("PASS {id}");
            Ok(())
        }
        Err(e) => {
            println!("FAIL {id} {e:?}");
            Err(e)
        }
    }
}

// Only original enrollment is serialized, before later deposits. No fixture root,
// sender grants, answer list, object IDs, floor, latest count, or cursor is a field.
fn enrollment_input(entries: &[(PathBuf, c::Enrollment)]) -> TestResult<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(b"PNDRS11I\x01".to_vec());
    out.push(entries.len() as u8);
    for (endpoint, e) in entries {
        let path = endpoint.as_os_str().as_encoded_bytes();
        ensure!(path.len() <= 100, "endpoint bound");
        out.push(path.len() as u8);
        out.extend_from_slice(path);
        for id in [
            e.pin().network(),
            e.pin().public_key(),
            e.namespace(),
            e.catalog(),
            e.config_digest(),
            e.account(),
            e.policy(),
        ] {
            out.extend_from_slice(id)
        }
        out.extend_from_slice(&e.max_events().to_be_bytes());
        out.extend_from_slice(&e.generation().to_be_bytes());
        out.extend_from_slice(e.discover().bytes());
        out.extend_from_slice(e.read().bytes());
    }
    ensure!(out.len() <= 16384, "restore input cap");
    Ok(out)
}
fn decode_enrollment(raw: &[u8], m: &Metrics) -> TestResult<Vec<(PathBuf, c::Enrollment)>> {
    ensure!(raw.len() <= 16384, "restore input cap");
    let mut cur = c::Cursor::new(raw);
    ensure!(
        cur.take(9)? == b"PNDRS11I\x01" && cur.u8()? == 2,
        "exact original two enrollments"
    );
    let mut out = vec![];
    for _ in 0..2 {
        let n = cur.u8()? as usize;
        ensure!(n > 0 && n <= 100, "endpoint bytes");
        let path =
            std::str::from_utf8(cur.take(n)?).map_err(|_| Failure::Check("endpoint encoding"))?;
        let endpoint = PathBuf::from(path);
        ensure!(
            endpoint.is_absolute() && endpoint.file_name().is_some_and(|n| n == "m.sock"),
            "endpoint only"
        );
        let network = cur.id()?;
        let public = cur.id()?;
        let namespace = cur.id()?;
        let catalog = cur.id()?;
        let config = cur.id()?;
        let account = cur.id()?;
        let policy = cur.id()?;
        let max_events = cur.u64()?;
        let generation = cur.u64()?;
        let pin = p::Pin::new(network, public, m)?;
        let discover = c::Discover::parse(cur.take(c::CAP_LEN11)?, &pin, m)?;
        let read = p::Capability::parse(cur.take(p::CAP_LEN)?, &pin, m)?;
        let e = c::Enrollment::new(
            pin, namespace, catalog, config, max_events, account, policy, generation, discover,
            read, m,
        )?;
        out.push((endpoint, e));
    }
    cur.end()?;
    Ok(out)
}
struct Recovery {
    complete: bool,
    events: u64,
    objects: Vec<(p::Id, Vec<u8>)>,
}
fn recover_with<F: FnMut(&[u8], usize) -> TestResult<Vec<u8>>>(
    e: &c::Enrollment,
    m: &Metrics,
    mut exchange: F,
) -> Recovery {
    let mut result = Recovery {
        complete: false,
        events: 0,
        objects: vec![],
    };
    let attempt = (|| -> TestResult {
        let challenge = random()?;
        let response = exchange(
            &c::request(1, e.discover(), challenge, &[])?,
            c::MAX_RESPONSE11,
        )?;
        let h = c::Head::verify(
            c::response_body(&response, 1, &challenge)?,
            e,
            &challenge,
            m,
        )?;
        let mut v = c::Verifier::begin(e.clone(), h.bytes(), challenge, None, m)?;
        let mut offset = 0;
        while offset < h.count() {
            let q = random()?;
            let response = exchange(
                &c::request(
                    2,
                    e.discover(),
                    q,
                    &c::page_body(&h, offset, e.discover().max_page()),
                )?,
                c::MAX_RESPONSE11,
            )?;
            let page = c::Page::parse(c::response_body(&response, 2, &q)?, e.pin(), m)?;
            v.accept(page.bytes(), q, e.discover().max_page(), m)?;
            ensure!(page.returned() > 0, "no false page end");
            offset += page.returned() as u64;
        }
        let prefix = v.finish()?;
        result.events = prefix.count();
        let mut ipc_bytes = 0;
        for r in prefix.objects() {
            let q = random()?;
            let response = exchange(
                &p::request(2, e.read(), q, r.fields().object, &[])?,
                p::MAX_RESPONSE,
            )?;
            let (saved, bytes) =
                p::verify_get(&response, &q, e.namespace(), &r.fields().object, e.pin(), m)?;
            ensure!(
                saved.bytes() == r.bytes(),
                "exact discovered GET association"
            );
            ipc_bytes += 36 + bytes.len();
            ensure!(ipc_bytes <= 60000, "bounded fixture IPC output");
            result.objects.push((r.fields().object, bytes));
        }
        result.complete = true;
        Ok(())
    })();
    let _ = attempt;
    result
}
fn recover_one(endpoint: &Path, e: &c::Enrollment, m: &Metrics) -> Recovery {
    recover_with(e, m, |raw, max| socket_exchange(endpoint, raw, max))
}
fn restore_worker() -> i32 {
    if std::env::vars_os().next().is_some() {
        return 21;
    }
    let descriptors = match fs::read_dir("/proc/self/fd") {
        Ok(x) => x,
        Err(_) => return 22,
    };
    if descriptors
        .filter_map(|e| e.ok())
        .filter_map(|e| e.file_name().to_str().and_then(|s| s.parse::<u32>().ok()))
        .any(|fd| fd > 3)
    {
        return 22;
    }

    let result = (|| -> TestResult {
        let mut input = Zeroizing::new(Vec::new());
        std::io::stdin().take(16385).read_to_end(&mut input)?;
        let m = Metrics::default();
        let entries = decode_enrollment(&input, &m)?;
        drop(input);
        let mut output = Zeroizing::new(b"PNDRS11O\x01".to_vec());
        for (endpoint, e) in &entries {
            let r = recover_one(endpoint, e, &m);
            output.push(u8::from(r.complete));
            output.extend_from_slice(&r.events.to_be_bytes());
            output.extend_from_slice(&(r.objects.len() as u16).to_be_bytes());
            for (id, bytes) in r.objects {
                output.extend_from_slice(&id);
                output.extend_from_slice(&(bytes.len() as u32).to_be_bytes());
                output.extend_from_slice(&bytes)
            }
        }
        for n in m.snapshot_s11() {
            output.extend_from_slice(&n.to_be_bytes())
        }
        let l = ledger().lock().unwrap();
        for n in [l.exchanges, l.s11_exchanges] {
            output.extend_from_slice(&n.to_be_bytes())
        }
        drop(l);
        ensure!(output.len() <= 65536, "restore output cap");
        std::io::stdout().write_all(&output)?;
        Ok(())
    })();
    if result.is_ok() { 0 } else { 30 }
}
struct Probe {
    child: Child,
    done: bool,
}
impl Probe {
    fn record(&mut self, s: std::process::ExitStatus) {
        self.done = true;
        println!(
            "EXIT role=restore code={:?} signal={:?}",
            s.code(),
            s.signal()
        );
        if s.code() == Some(0) {
            ledger().lock().unwrap().probe_normal += 1
        } else {
            ledger().lock().unwrap().abnormal += 1
        }
    }
}
impl Drop for Probe {
    fn drop(&mut self) {
        if self.done {
            return;
        }
        // Child is unreaped and directly owned; TERM, bounded grace, then KILL.
        unsafe {
            libc::kill(self.child.id() as i32, libc::SIGTERM);
        }
        let end = Instant::now() + Duration::from_secs(5);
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
            Err(_) => {
                eprintln!("S11_PROBE_WAIT_FAILED");
                ledger().lock().unwrap().abnormal += 1;
            }
        }
    }
}
fn probe(input: &[u8], parent: &Path) -> TestResult<Vec<Recovery>> {
    {
        let mut l = ledger().lock().unwrap();
        ensure!(l.probes < 2, "exactly bounded survivor probes");
        l.probes += 1;
        l.restore_attempts += 2;
    }
    ensure!(input.len() <= 16384, "probe input cap");
    let mut cmd = Command::new(std::env::current_exe()?);
    cmd.arg("__restore")
        .env_clear()
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    let owner = unsafe { libc::getpid() };
    unsafe {
        cmd.pre_exec(move || {
            if libc::setsid() < 0
                || libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL) < 0
                || libc::getppid() != owner
                || libc::close_range(3, u32::MAX, libc::CLOSE_RANGE_CLOEXEC as libc::c_int) < 0
            {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut p = Probe {
        child: cmd.spawn()?,
        done: false,
    };
    let start = start_identity(p.child.id())?;
    let mut own = OpenOptions::new()
        .append(true)
        .create(true)
        .mode(0o600)
        .open(parent.join("owned-probes.txt"))?;
    writeln!(
        own,
        "{} {} {}",
        p.child.id(),
        start,
        std::env::current_exe()?.display()
    )?;
    own.sync_all()?;
    let mut stdin = p.child.stdin.take().ok_or(Failure::Check("probe stdin"))?;
    stdin.write_all(input)?;
    drop(stdin);
    let mut stdout = p
        .child
        .stdout
        .take()
        .ok_or(Failure::Check("probe stdout"))?;
    let fd = stdout.as_raw_fd();
    unsafe {
        let flags = libc::fcntl(fd, libc::F_GETFL);
        if flags < 0 || libc::fcntl(fd, libc::F_SETFL, flags | libc::O_NONBLOCK) < 0 {
            return Err(Failure::Io);
        }
    }
    let end = Instant::now() + Duration::from_secs(30);
    let mut raw = Zeroizing::new(Vec::new());
    let mut eof = false;
    let mut observed = None;
    let status = loop {
        let mut buf = [0; 4096];
        match stdout.read(&mut buf) {
            Ok(0) => eof = true,
            Ok(n) => {
                ensure!(raw.len() + n <= 65536, "probe bounded output");
                raw.extend_from_slice(&buf[..n])
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => (),
            Err(_) => return Err(Failure::Io),
        }
        if observed.is_none() {
            if let Some(status) = p.child.try_wait()? {
                // Reaping ends PID ownership immediately, even while output remains.
                // Any later drain/validation error must never signal that numeric PID.
                p.record(status);
                observed = Some(status);
            }
        }
        if eof {
            if let Some(status) = observed {
                break status;
            }
        }
        ensure!(Instant::now() < end, "probe 30 second deadline");
        thread::sleep(Duration::from_millis(2));
    };
    ensure!(
        status.code() == Some(0) && status.signal().is_none(),
        "fresh exec probe exit0"
    );
    let mut cur = c::Cursor::new(&raw);
    ensure!(cur.take(9)? == b"PNDRS11O\x01", "probe output tag");
    let mut results = vec![];
    for _ in 0..2 {
        let state = cur.u8()?;
        ensure!(state <= 1, "recovery status");
        let events = cur.u64()?;
        let n = u16::from_be_bytes(cur.take(2)?.try_into().unwrap()) as usize;
        ensure!(n <= 256, "recovery inventory cap");
        let mut objects = vec![];
        for _ in 0..n {
            let id = cur.id()?;
            let n = cur.u32()?;
            ensure!(n <= p::MAX_OBJECT, "recovered object bound");
            objects.push((id, cur.take(n)?.to_vec()));
        }
        results.push(Recovery {
            complete: state == 1,
            events,
            objects,
        });
    }
    let mut metrics = [0; metric::S11_COUNT];
    for x in &mut metrics {
        *x = cur.u64()?
    }
    accumulate(metrics);
    let exchanges = cur.u64()?;
    let s11 = cur.u64()?;
    {
        let mut l = ledger().lock().unwrap();
        l.exchanges += exchanges;
        l.s11_exchanges += s11;
    }
    cur.end()?;
    Ok(results)
}
fn run(parent: &Path, m: Arc<Metrics>) -> TestResult {
    let f = Fixture::new(parent, "a", 0, m.clone())?;
    let original = f.enrollment.clone();
    let mut n = Proc::start(&f.root, 0, false)?;
    case(CASES[0], || {
        deposit(&f, 0, 10, &m)?;
        let recovered = recover_one(&f.socket(), &original, &m);
        ensure!(
            recovered.complete
                && recovered.events == 1
                && recovered.objects == vec![([10; 32], payload(10))],
            "original enrollment later unknown object"
        );
        Ok(())
    })?;
    case(CASES[1], || {
        let input = enrollment_input(&[
            (f.socket(), original.clone()),
            (f.socket(), original.clone()),
        ])?;
        for cap in &f.permissions {
            ensure!(
                !input.windows(cap.bytes().len()).any(|w| w == cap.bytes()),
                "sender credentials absent from restore input"
            )
        }
        let r = recover_one(&f.socket(), &original, &m);
        ensure!(
            r.complete && r.objects.len() == 1,
            "no sender callback or receipt input"
        );
        Ok(())
    })?;
    let empty = Fixture::new(parent, "b", 0, m.clone())?;
    let mut en = Proc::start(&empty.root, 0, false)?;
    case(CASES[2], || {
        let (h, q) = open(&empty, &m)?;
        ensure!(
            h.count() == 0 && h.tail() == empty.enrollment.anchor(&m),
            "authenticated initial H0"
        );
        let p = verify_pages(&empty.enrollment, &h, q, &[], &m)?;
        ensure!(p.objects().is_empty(), "exact empty completion");
        en.stop()
    })?;
    case(CASES[3], || {
        c::corrupt_catalog_stopped(&empty.root, 0)?;
        Proc::expected_refusal(&empty.root)?;
        let r = recover_one(&empty.socket(), &empty.enrollment, &m);
        ensure!(!r.complete, "missing or unavailable is not empty success");
        Ok(())
    })?;
    // Complete records reach the same semantic access decisions as Node OPEN/PAGE/GET.
    n.stop()?;
    let db = Store::open(&f.root, m.clone())?;
    case(CASES[4], || {
        ensure!(
            db.authorize_catalog_access(original.read().bytes(), c::Access::Discover)
                == Err(Error::Denied),
            "registered READ cannot enumerate"
        );
        ensure!(
            db.authorize_catalog_access(original.discover().bytes(), c::Access::Read)
                == Err(Error::Denied),
            "registered DISCOVER cannot GET"
        );
        db.authorize_catalog_access(original.read().bytes(), c::Access::Read)?;
        db.authorize_catalog_access(original.discover().bytes(), c::Access::Discover)?;
        Ok(())
    })?;
    case(CASES[5], || {
        let before = db.admission_oracle()?;
        for raw in [
            f.setup.capabilities[0].bytes(),
            f.stage(0).bytes(),
            f.sponsor(0).bytes(),
        ] {
            ensure!(
                db.authorize_catalog_access(raw, c::Access::Discover) == Err(Error::Denied),
                "genuine registered public grants have no discovery right"
            )
        }
        db.authorize_catalog_access(original.discover().bytes(), c::Access::Discover)?;
        ensure!(
            db.admission_oracle()? == before,
            "denial preserves accounting"
        );
        Ok(())
    })?;
    case(CASES[6], || {
        let before = db.admission_oracle()?;
        ensure!(
            db.authorize11(empty.enrollment.discover()) == Err(Error::Denied),
            "wrong service substitution denied"
        );
        ensure!(
            db.authorize11(&f.foreign) == Err(Error::Denied),
            "signed wrong catalog substitution denied"
        );
        ensure!(
            db.authorize11(&f.unregistered) == Err(Error::Denied),
            "signature cannot register grant"
        );
        db.authorize11(original.discover())?;
        ensure!(
            db.admission_oracle()? == before,
            "foreign controls no state change"
        );
        Ok(())
    })?;
    drop(db);
    n = Proc::start(&f.root, 0, true)?;
    case(CASES[7], || {
        let before = collect(&f, &m)?;
        let account = n.oracle()?;
        for op in [3, 4, 7, 8] {
            let response = exchange(&f, &c::request(op, original.discover(), random()?, &[])?)?;
            status(&response, Error::Invalid)?;
        }
        let after = collect(&f, &m)?;
        ensure!(
            before.count() == after.count()
                && before.tail() == after.tail()
                && n.oracle()? == account,
            "no PUT protect append reset delete discovery opcode"
        );
        let r = recover_one(&f.socket(), &original, &m);
        ensure!(
            r.complete && r.objects.len() == 1,
            "correct paired credentials still work"
        );
        n.stop()
    })?;

    let g = Fixture::new(parent, "c", 0, m.clone())?;
    let mut gn = Proc::start(&g.root, 0, false)?;
    let t = reserve(&g, 0, 20, &m)?;
    let mut saved = None;
    case(CASES[8], || {
        let before = gn.oracle()?;
        let r = stage(&g, 0, &t, &m)?;
        let prefix = collect(&g, &m)?;
        let after = gn.oracle()?;
        ensure!(
            prefix.count() == 1
                && prefix.objects()[0].bytes() == r.bytes()
                && after[0] == before[0]
                && after[10] == 1
                && after[11] == 41
                && after[8] == 0,
            "OIR catalog quota same batch readback"
        );
        saved = Some(r);
        Ok(())
    })?;
    case(CASES[9], || {
        gn.wait_idle()?;
        let before = gn.oracle()?;
        let metrics = gn.metrics()?;
        let prefix = collect(&g, &m)?;
        let r = stage(&g, 0, &t, &m)?;
        gn.wait_idle()?;
        ensure!(
            r.bytes() == saved.as_ref().unwrap().bytes()
                && gn.oracle()? == before
                && collect(&g, &m)?.tail() == prefix.tail()
                && gn.metrics()?[metric::SYNC_BATCH] == metrics[metric::SYNC_BATCH],
            "exact materialization no event charge allocation batch"
        );
        Ok(())
    })?;
    case(CASES[10], || {
        let t = reserve(&g, 1, 21, &m)?;
        let discarded = stage(&g, 1, &t, &m)?;
        let raw = discarded.bytes().to_vec();
        drop(discarded);
        let before = gn.oracle()?;
        let r = stage(&g, 1, &t, &m)?;
        ensure!(
            r.bytes() == raw && collect(&g, &m)?.count() == 2 && gn.oracle()? == before,
            "simulated receive discard reply loss exactly once"
        );
        Ok(())
    })?;
    case(CASES[11], || {
        let t0 = reserve(&g, 0, 22, &m)?;
        let t1 = reserve(&g, 1, 23, &m)?;
        let b0 = stage_request(&g, 0, &t0)?;
        let b1 = stage_request(&g, 1, &t1)?;
        let socket = g.socket();
        let other = socket.clone();
        let a = thread::spawn(move || socket_exchange(&socket, &b0, p::MAX_RESPONSE));
        let b = thread::spawn(move || socket_exchange(&other, &b1, p::MAX_RESPONSE));
        let ra = a.join().map_err(|_| Failure::Check("sender thread"))??;
        let rb = b.join().map_err(|_| Failure::Check("sender thread"))??;
        let r0 = p::Receipt::verify(
            a::response_body(&ra, 2, &[22; 32])?,
            &g.setup.pin,
            &g.setup.namespace,
            &[22; 32],
            &m,
        )?;
        let r1 = p::Receipt::verify(
            a::response_body(&rb, 2, &[23; 32])?,
            &g.setup.pin,
            &g.setup.namespace,
            &[23; 32],
            &m,
        )?;
        ensure!(
            r0.fields().sequence != r1.fields().sequence,
            "distinct independent sender sequences"
        );
        let prefix = collect(&g, &m)?;
        ensure!(
            prefix.count() == 4 && prefix.objects().len() == 4 && gn.oracle()?[10] == 4,
            "contiguous no lost overwrite"
        );
        gn.stop()
    })?;

    let h = Fixture::new(parent, "d", 0, m.clone())?;
    let mut hn = Proc::start(&h.root, 0, false)?;
    let r0 = deposit(&h, 0, 10, &m)?;
    let r1 = deposit(&h, 1, 11, &m)?;
    let mut protected = None;
    case(CASES[12], || {
        let mut missing = a::Association::from_receipt(&r0);
        missing.object = [99; 32];
        missing.request = [99; 32];
        let before = hn.oracle()?;
        let rejected = exchange(
            &h,
            &a::request(
                3,
                h.sponsor(0),
                [99; 32],
                &a::protect_body(120, &[missing])?,
            )?,
        )?;
        status(&rejected, Error::MissingObject)?;
        ensure!(
            hn.oracle()? == before,
            "missing protection dependency unchanged"
        );
        let first = protect(&h, 0, &r0, &m)?;
        protect(&h, 1, &r1, &m)?;
        let prefix = collect(&h, &m)?;
        ensure!(
            prefix.count() == 4 && prefix.objects().len() == 2 && hn.oracle()?[8] == 120,
            "two member coverage and same batch protection"
        );
        protected = Some(first);
        Ok(())
    })?;
    case(CASES[13], || {
        let old = protected.as_ref().unwrap();
        let original = old.bytes().to_vec();
        let one = renew(&h, 0, old, &m)?;
        let before = hn.oracle()?;
        let prefix = collect(&h, &m)?;
        let retry = renew(&h, 0, old, &m)?;
        let old_again = protect(&h, 0, &r0, &m)?;
        ensure!(
            one.bytes() == retry.bytes()
                && old_again.bytes() == original
                && prefix.count() == 5
                && collect(&h, &m)?.tail() == prefix.tail()
                && before == hn.oracle()?
                && before[8] == 150
                && before[9] == 1,
            "renew event and debit exact once original receipt retained"
        );
        Ok(())
    })?;
    case(CASES[14], || {
        let before = hn.oracle()?;
        let prefix = collect(&h, &m)?;
        hn.time(201)?;
        hn.drain()?;
        let r = recover_one(&h.socket(), &h.enrollment, &m);
        ensure!(
            r.complete && r.events == 5 && r.objects.len() == 2,
            "expiry drain discover and GET retained"
        );
        let rejected = exchange(
            &h,
            &a::request(
                1,
                h.stage(0),
                [24; 32],
                &a::reserve_body([24; 32], 41, p::hash(&payload(24), &m), 241),
            )?,
        )?;
        status(&rejected, Error::Busy)?;
        let after = hn.oracle()?;
        ensure!(
            after[8] == before[8]
                && after[10] == before[10]
                && collect(&h, &m)?.tail() == prefix.tail()
                && protected.as_ref().unwrap().current_at(201) == Err(Error::Denied),
            "no refund erase or current term claim"
        );
        hn.stop()
    })?;
    case(CASES[15], || {
        ensure!(
            matches!(
                Fixture::new(parent, "e0", 2, m.clone()),
                Err(Failure::Service(Error::Invalid))
            ),
            "underprovisioned fresh config refuses"
        );
        ensure!(
            !parent.join("e0").exists(),
            "no partial underprovisioned store"
        );
        let small = Fixture::new(parent, "e", 1, m.clone())?;
        let mut sn = Proc::start(&small.root, 0, false)?;
        let t = reserve(&small, 0, 10, &m)?;
        let busy = exchange(
            &small,
            &a::request(
                1,
                small.stage(1),
                [11; 32],
                &a::reserve_body([11; 32], 41, p::hash(&payload(11), &m), 140),
            )?,
        )?;
        status(&busy, Error::Busy)?;
        let r = stage(&small, 0, &t, &m)?;
        let set = protect(&small, 0, &r, &m)?;
        renew(&small, 0, &set, &m)?;
        ensure!(
            collect(&small, &m)?.count() == 3 && sn.oracle()?[8] == 90,
            "reserved materialization protection renewal completes under pressure"
        );
        sn.stop()
    })?;

    let j = Fixture::new(parent, "f", 0, m.clone())?;
    let mut jn = Proc::start(&j.root, 0, false)?;
    fill_five(&j, false, &m)?;
    let (head, challenge) = open(&j, &m)?;
    let ps = pages(&j, &head, &m)?;
    case(CASES[16], || {
        ensure!(
            ps.iter().map(|x| x.0.returned()).collect::<Vec<_>>() == [2, 2, 1],
            "five events three bounded pages"
        );
        let v = verify_pages(&j.enrollment, &head, challenge, &ps, &m)?;
        ensure!(
            v.count() == 5 && v.objects().len() == 2,
            "full receipt coverage"
        );
        for r in v.objects() {
            ensure!(
                get_at(&j.socket(), &j.enrollment, r, &m)? == payload(r.fields().object[0]),
                "all discovered opaque bytes"
            )
        }
        Ok(())
    })?;
    case(CASES[17], || {
        for order in [vec![0, 2], vec![0, 0, 1, 2], vec![1, 0, 2]] {
            let mut v =
                c::Verifier::begin(j.enrollment.clone(), head.bytes(), challenge, None, &m)?;
            let mut rejected = false;
            for i in order {
                match v.accept(ps[i].0.bytes(), ps[i].1, 2, &m) {
                    Ok(()) => (),
                    Err(c::ClientError::Incomplete) => {
                        rejected = true;
                        break;
                    }
                    Err(_) => return Err(Failure::Check("intended coverage rejection")),
                }
            }
            ensure!(
                rejected,
                "signed omission duplicate swapped range coverage rejected"
            )
        }
        verify_pages(&j.enrollment, &head, challenge, &ps, &m)?;
        Ok(())
    })?;
    case(CASES[18], || {
        let mut v = c::Verifier::begin(j.enrollment.clone(), head.bytes(), challenge, None, &m)?;
        ensure!(
            v.accept(ps[0].0.bytes(), random()?, 2, &m)
                == Err(c::ClientError::Refused(Error::Denied)),
            "cross-query page context"
        );
        let (h2, q2) = open(&j, &m)?;
        let mut mixed = c::Verifier::begin(j.enrollment.clone(), h2.bytes(), q2, None, &m)?;
        ensure!(
            mixed.accept(ps[0].0.bytes(), ps[0].1, 2, &m)
                == Err(c::ClientError::Refused(Error::Denied)),
            "different valid snapshot body identity"
        );
        verify_pages(&j.enrollment, &h2, q2, &pages(&j, &h2, &m)?, &m)?;
        Ok(())
    })?;
    let mut newer = None;
    let mut all_events = vec![];
    case(CASES[19], || {
        let mut v = c::Verifier::begin(j.enrollment.clone(), head.bytes(), challenge, None, &m)?;
        v.accept(ps[0].0.bytes(), ps[0].1, 2, &m)?;
        deposit(&j, 0, 12, &m)?;
        jn.stop()?;
        jn = Proc::start(&j.root, 0, true)?;
        for offset in [2, 4] {
            let q = random()?;
            let p = page_at(&j.socket(), &j.enrollment, &head, offset, 2, q, &m)?;
            v.accept(p.bytes(), q, 2, &m)?;
        }
        ensure!(
            v.finish()?.count() == 5,
            "old immutable prefix after append restart"
        );
        let (h, q) = open(&j, &m)?;
        let p = pages(&j, &h, &m)?;
        let got = verify_pages(&j.enrollment, &h, q, &p, &m)?;
        ensure!(
            got.count() == 6 && got.objects().len() == 3,
            "new OPEN finds later third object"
        );
        all_events = p.iter().flat_map(|(p, _)| c::test_events(p)).collect();
        newer = Some(h);
        jn.stop()
    })?;
    let signer = Store::open(&j.root, m.clone())?;
    let current = newer.as_ref().unwrap();
    case(CASES[20], || {
        let q = random()?;
        let old = signer.test_head(j.enrollment.clone(), q, head.count(), head.tail())?;
        let floor = c::Floor::independently_retained(current.count(), current.tail());
        ensure!(
            matches!(
                c::Verifier::begin(j.enrollment.clone(), old.bytes(), q, Some(floor), &m),
                Err(c::ClientError::KnownRollback)
            ),
            "freshly signed old prefix below independent floor"
        );
        Ok(())
    })?;
    case(CASES[21], || {
        let q = random()?;
        let fork = signer.test_head(j.enrollment.clone(), q, current.count(), random()?)?;
        let floor = c::Floor::independently_retained(current.count(), current.tail());
        ensure!(
            matches!(
                c::Verifier::begin(j.enrollment.clone(), fork.bytes(), q, Some(floor), &m),
                Err(c::ClientError::KnownFork)
            ),
            "equal provider height independent fork floor"
        );
        Ok(())
    })?;
    case(CASES[22], || {
        let short = all_events[..5].to_vec();
        let long = all_events.clone();
        ensure!(
            short.len() == 5 && long.len() == 6,
            "two distinct fixture histories"
        );
        let q = random()?;
        let mut results = vec![];
        for history in [&short, &long] {
            let disclosed = &history[..5];
            let tail = c::test_event_hash(disclosed.last().unwrap(), &m)?;
            let h = signer.test_head(j.enrollment.clone(), q, 5, tail)?;
            let mut v = c::Verifier::begin(j.enrollment.clone(), h.bytes(), q, None, &m)?;
            for (offset, chunk) in disclosed.chunks(2).enumerate() {
                let pq = [200 + offset as u8; 32];
                let page =
                    signer.test_page(&h, pq, (offset * 2) as u64, 2, chunk.to_vec(), offset < 2)?;
                v.accept(page.bytes(), pq, 2, &m)?;
            }
            let p = v.finish()?;
            ensure!(
                p.class() == "AUTHENTICATED_LOCAL_PREFIX"
                    && p.coverage() == "MATERIALIZATIONS_AND_PROTECTION_EVENTS",
                "no latest claim"
            );
            results.push((
                p.count(),
                p.tail(),
                p.objects()
                    .iter()
                    .map(a::Association::from_receipt)
                    .collect::<Vec<_>>(),
            ));
        }
        ensure!(
            results[0] == results[1],
            "fresh challenge hidden suffix indistinguishable without floor"
        );
        Ok(())
    })?;
    drop(signer);
    jn = Proc::start(&j.root, 0, true)?;
    case(CASES[23], || {
        jn.wait_idle()?;
        let before = jn.metrics()?;
        let response = exchange(&j, &70000u32.to_be_bytes())?;
        status(&response, Error::Invalid)?;
        for (offset, limit) in [(0, 0), (u64::MAX, 2)] {
            let q = random()?;
            let response = exchange(
                &j,
                &c::request(
                    2,
                    j.enrollment.discover(),
                    q,
                    &c::page_body(current, offset, limit),
                )?,
            )?;
            status(&response, Error::Invalid)?;
        }
        ensure!(
            matches!(
                c::Page::parse(
                    &ps[0].0.bytes()[..ps[0].0.bytes().len() - 1],
                    j.enrollment.pin(),
                    &m
                ),
                Err(Error::Invalid)
            ),
            "truncated signed page grammar"
        );
        c::Page::parse(ps[0].0.bytes(), j.enrollment.pin(), &m)?;
        jn.wait_idle()?;
        ensure!(
            jn.metrics()?[metric::BODY_ALLOCS] == before[metric::BODY_ALLOCS],
            "four bounded controls no dynamic body allocation"
        );
        jn.stop()
    })?;

    let aa = Fixture::new(parent, "g", 0, m.clone())?;
    let bb = Fixture::new(parent, "h", 0, m.clone())?;
    let enrollment = enrollment_input(&[
        (aa.socket(), aa.enrollment.clone()),
        (bb.socket(), bb.enrollment.clone()),
    ])?;
    let mut an = Proc::start(&aa.root, 0, false)?;
    let mut bn = Proc::start(&bb.root, 0, false)?;
    fill_five(&aa, false, &m)?;
    fill_five(&bb, true, &m)?;
    let pa = collect(&aa, &m)?;
    let pb = collect(&bb, &m)?;
    let root_b = bb.root.clone();
    let endpoint_b = bb.socket();
    let enrollment_b = bb.enrollment.clone();
    // Destroy original sender/provisioning client state before either exec probe.
    drop(aa);
    drop(bb);
    let mut recovered_a = None;
    let mut recovered_b = None;
    case(CASES[24], || {
        bn.stop()?;
        ensure!(!endpoint_b.exists(), "B unavailable by actual socket");
        let results = probe(&enrollment, parent)?;
        ensure!(
            results[0].complete && !results[1].complete && results[0].events == 5,
            "survivor A fresh exec no flag"
        );
        let mut objects = results[0].objects.clone();
        objects.sort_by_key(|x| x.0);
        ensure!(
            objects == vec![([10; 32], payload(10)), ([11; 32], payload(11))],
            "parent compares actual A returned bytes afterward"
        );
        recovered_a = Some(objects);
        Ok(())
    })?;
    case(CASES[25], || {
        an.stop()?;
        bn = Proc::start(&root_b, 0, true)?;
        let results = probe(&enrollment, parent)?;
        ensure!(
            !results[0].complete && results[1].complete && results[1].events == 5,
            "survivor B fresh exec independent input only"
        );
        let mut objects = results[1].objects.clone();
        objects.sort_by_key(|x| x.0);
        ensure!(
            objects == vec![([10; 32], payload(10)), ([11; 32], payload(11))],
            "parent compares actual B returned bytes afterward"
        );
        recovered_b = Some(objects);
        Ok(())
    })?;
    case(CASES[26], || {
        ensure!(
            pa.objects()
                .iter()
                .map(|r| r.fields().object)
                .collect::<Vec<_>>()
                == [[10; 32], [11; 32]]
                && pb
                    .objects()
                    .iter()
                    .map(|r| r.fields().object)
                    .collect::<Vec<_>>()
                    == [[11; 32], [10; 32]],
            "opposite provider local materialization order"
        );
        ensure!(
            pa.tail() != pb.tail() && recovered_a == recovered_b,
            "equal inventory not equal roots not note credit"
        );
        Ok(())
    })?;
    case(CASES[27], || {
        let mut gets = 0;
        let partial = recover_with(&enrollment_b, &m, |raw, max| {
            let mut response = socket_exchange(&endpoint_b, raw, max)?;
            if raw.len() > 12 && &raw[4..12] == b"PNDRS09Q" {
                gets += 1;
                if gets == 2 {
                    response.pop();
                }
            }
            Ok(response)
        });
        ensure!(
            !partial.complete && partial.events == 5 && partial.objects.len() == 1,
            "incomplete GET preserves verified prefix and earlier object no complete empty balance"
        );
        bn.stop()
    })?;

    let crash = Fixture::new(parent, "i", 0, m.clone())?;
    let mut cn = Proc::start(&crash.root, 1, false)?;
    let ticket = reserve(&crash, 0, 10, &m)?;
    case(CASES[28], || {
        let mut stream = UnixStream::connect(crash.socket())?;
        stream.write_all(&stage_request(&crash, 0, &ticket)?)?;
        cn.stage(Stage::BeforeBatch)?;
        stream.set_nonblocking(true)?;
        let mut byte = [0];
        ensure!(
            matches!(stream.read(&mut byte),Err(e)if e.kind()==std::io::ErrorKind::WouldBlock),
            "no prebatch successful ACK"
        );
        cn.kill_expected()?;
        drop(stream);
        cn = Proc::start(&crash.root, 0, true)?;
        let counts = cn.oracle()?;
        ensure!(
            collect(&crash, &m)?.count() == 0
                && counts[0] == 1
                && counts[10] == 0
                && counts[1] == 1,
            "same store reservation retained object and event absent"
        );
        stage(&crash, 0, &ticket, &m)?;
        let before = cn.oracle()?;
        stage(&crash, 0, &ticket, &m)?;
        ensure!(
            collect(&crash, &m)?.count() == 1 && cn.oracle()? == before,
            "completion once after prebatch kill"
        );
        cn.stop()
    })?;
    let crash = Fixture::new(parent, "j", 0, m.clone())?;
    let mut cn = Proc::start(&crash.root, 2, false)?;
    let r = deposit(&crash, 0, 10, &m)?;
    case(CASES[29], || {
        let expected = protection_expected(&crash, 0, &r, 120)?;
        let raw = a::request(
            3,
            crash.sponsor(0),
            [50; 32],
            &a::protect_body(120, &expected.members)?,
        )?;
        let mut stream = UnixStream::connect(crash.socket())?;
        stream.write_all(&raw)?;
        cn.stage(Stage::AfterProtectSync)?;
        cn.kill_expected()?;
        drop(stream);
        cn = Proc::start(&crash.root, 0, true)?;
        let before = cn.oracle()?;
        let prefix = collect(&crash, &m)?;
        ensure!(
            prefix.count() == 2 && before[5] == 1 && before[8] == 60,
            "whole protected catalog debit after sync crash"
        );
        let saved = protect(&crash, 0, &r, &m)?;
        let retry = protect(&crash, 0, &r, &m)?;
        ensure!(
            saved.bytes() == retry.bytes()
                && before == cn.oracle()?
                && collect(&crash, &m)?.tail() == prefix.tail(),
            "original receipt exact retry no event debit"
        );
        cn.stop()
    })?;
    case(CASES[30], || {
        for (name, mode) in [("k", 1), ("l", 2)] {
            let corrupt = Fixture::new(parent, name, 0, m.clone())?;
            let mut child = Proc::start(&corrupt.root, 0, false)?;
            fill_five(&corrupt, false, &m)?;
            child.stop()?;
            c::corrupt_catalog_stopped(&corrupt.root, mode)?;
            Proc::expected_refusal(&corrupt.root)?;
            ensure!(
                !corrupt.socket().exists(),
                "corrupt fixture retained unavailable"
            );
        }
        Ok(())
    })?;
    case(CASES[31], || {
        let l = ledger().lock().unwrap();
        ensure!(
            l.live == 0
                && l.kills == 2
                && l.abnormal == 0
                && l.probes == 2
                && l.probe_normal == 2
                && l.starts <= 40
                && l.fixtures <= 24
                && l.peak <= 2,
            "owned exact exit process bounds"
        );
        drop(l);
        for fixture in fs::read_dir(parent)? {
            let path = fixture?.path();
            if !path.is_dir() {
                continue;
            }
            for file in fs::read_dir(path)? {
                let file = file?;
                if file.file_name().to_string_lossy().starts_with("worker-") {
                    let raw = fs::read(file.path())?;
                    for secret in [
                        original.discover().bytes(),
                        original.read().bytes(),
                        f.stage(0).bytes(),
                        payload(10).as_slice(),
                    ] {
                        ensure!(
                            !raw.windows(secret.len()).any(|w| w == secret),
                            "fixed worker diagnostics no bearer or payload"
                        )
                    }
                }
            }
        }
        ensure!(
            pa.class() == "AUTHENTICATED_LOCAL_PREFIX"
                && pa.coverage() == "MATERIALIZATIONS_AND_PROTECTION_EVENTS",
            "prefix grants no financial cross provider permit"
        );
        physical(parent)?;
        Ok(())
    })?;
    Ok(())
}
fn physical(root: &Path) -> TestResult<(u64, u64, u64)> {
    let (mut bytes, mut allocated, mut files) = (0, 0, 0);
    for e in fs::read_dir(root)? {
        let p = e?.path();
        let m = fs::symlink_metadata(&p)?;
        ensure!(!m.file_type().is_symlink(), "no fixture symlink");
        if m.is_dir() {
            let (b, a, f) = physical(&p)?;
            bytes += b;
            allocated += a;
            files += f;
        } else {
            ensure!(!m.file_type().is_socket(), "no remaining owned socket");
            ensure!(m.mode() & 0o777 == 0o600, "private fixture file mode");
            bytes += m.len();
            allocated += m.blocks() * 512;
            files += 1;
        }
    }
    Ok((bytes, allocated, files))
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S11_FIXED_PANIC")));
    unsafe {
        libc::umask(0o077);
        let r = libc::rlimit {
            rlim_cur: 0,
            rlim_max: 0,
        };
        libc::setrlimit(libc::RLIMIT_CORE, &r);
    }
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 4 && args[1] == "__node" {
        std::process::exit(worker(
            Path::new(&args[2]),
            args[3].to_str().and_then(|s| s.parse().ok()).unwrap_or(255),
        ))
    }
    if args.len() == 2 && args[1] == "__restore" {
        std::process::exit(restore_worker())
    }
    let begin = Instant::now();
    let m = Arc::new(Metrics::default());
    let result = std::panic::catch_unwind({
        let m = m.clone();
        move || -> TestResult {
            let root = PathBuf::from(
                std::env::var_os("PNDR_S11_PRIVATE_DIR").ok_or(Failure::Check("private root"))?,
            );
            mailbox::private_root(&root)?;
            run(&root, m)?;
            let (b, a, f) = physical(&root)?;
            println!("OBS physical apparent_bytes={b} allocated_bytes={a} files={f}");
            let (mut dbb, mut dba, mut dbf) = (0, 0, 0);
            for e in fs::read_dir(&root)? {
                let p = e?.path().join("db");
                if p.is_dir() {
                    let (b, a, f) = physical(&p)?;
                    dbb += b;
                    dba += a;
                    dbf += f;
                }
            }
            println!("OBS database apparent_bytes={dbb} allocated_bytes={dba} files={dbf}");
            Ok(())
        }
    });
    accumulate(m.snapshot_s11());
    let l = ledger().lock().unwrap();
    println!(
        "OBS processes fixtures={} starts={} reopens={} normal_exits={} intentional_signal9={} abnormal={} live={} peak={} probes={} probe_normal={} restore_attempts={}",
        l.fixtures,
        l.starts,
        l.reopens,
        l.normal,
        l.kills,
        l.abnormal,
        l.live,
        l.peak,
        l.probes,
        l.probe_normal,
        l.restore_attempts
    );
    println!(
        "OBS exchanges all={} discovery={}",
        l.exchanges, l.s11_exchanges
    );
    println!("OBS metrics {:?}", l.metrics);
    println!("OBS elapsed_ms {}", begin.elapsed().as_millis());
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("S11_FIXED_FAILURE {e:?}");
            10
        }
        Err(_) => 10,
    };
    drop(l);
    std::process::exit(code);
}
