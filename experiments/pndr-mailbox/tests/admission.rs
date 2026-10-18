//! Fixed S10 corpus. The worker includes the same normal library source; only
//! cfg(test) adds inherited-pipe barriers and stopped-fixture corruption access.
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;
use mailbox::{
    Error, Metrics, Node, Stage, admission as a, metric, protocol as p,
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
    "T01.reservation_exact_retry",
    "T01.reservation_conflict",
    "T01.stage_put_atomic",
    "T01.unused_expiry_tombstone",
    "T02.complete_set",
    "T02.promotion_retry_lost_reply",
    "T02.incomplete_set",
    "T02.concurrent_final_budget",
    "T03.public_cannot_protect",
    "T03.public_cannot_read_prior",
    "T03.public_cannot_delete_admin",
    "T03.foreign_unregistered",
    "T04.sponsor_scope",
    "T04.disabled_grant",
    "T04.canonical_bounds",
    "T04.legacy_not_protected",
    "T05.zero_balance_sponsored",
    "T05.staging_pressure",
    "T05.protected_exhaustion",
    "T05.no_false_refund",
    "T06.renew_exact_once",
    "T06.renew_refusals",
    "T06.expiry_preserves",
    "T06.drain_clock_floor",
    "T07.kill_before_protect",
    "T07.kill_after_protect_sync",
    "T07.kill_after_protect_ack",
    "T07.uncertain_reservation",
    "T08.rebuild_accounting",
    "T08.corrupt_protection",
    "T08.disconnect_ownership",
    "T08.private_receipt_limits",
];
static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
#[derive(Default)]
struct Ledger {
    fixtures: u64,
    starts: u64,
    reopens: u64,
    normal: u64,
    kills: u64,
    abnormal: u64,
    metrics: [u64; metric::COUNT],
}
fn ledger() -> &'static Mutex<Ledger> {
    LEDGER.get_or_init(|| Mutex::new(Ledger::default()))
}
fn accumulate(m: [u64; metric::COUNT]) {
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
        let matches = (mode == 1 && stage == Stage::BeforeProtect)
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
                b'm' => emit(&ctl_out, b'M', &ctl_metrics.snapshot()),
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
    emit(&out, b'F', &metrics.snapshot());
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
    input: ChildStdin,
    output: ChildStdout,
    capture: File,
    root: PathBuf,
    start: String,
    done: bool,
}
impl Proc {
    fn start(root: &Path, mode: u8, reopen: bool) -> TestResult<Self> {
        {
            let mut l = ledger().lock().unwrap();
            ensure!(l.starts < 40, "node start limit");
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
        let mut child = cmd.spawn()?;
        let start = String::new();
        let input = child.stdin.take().ok_or(Failure::Check("child stdin"))?;
        let output = child.stdout.take().ok_or(Failure::Check("child stdout"))?;
        let mut p = Self {
            child,
            input,
            output,
            capture,
            root: root.to_owned(),
            start,
            done: false,
        };
        p.start = start_identity(p.child.id())?;
        let mut own = OpenOptions::new()
            .append(true)
            .create(true)
            .mode(0o600)
            .open(root.parent().unwrap().join("owned-processes.txt"))?;
        writeln!(own, "{} {} {}", p.child.id(), p.start, root.display())?;
        own.sync_all()?;
        ensure!(p.event()?.0 == b'R', "worker ready");
        Ok(p)
    }
    fn event(&mut self) -> TestResult<(u8, Vec<u64>)> {
        let tag = wait_pipe(&mut self.output, 1)?[0];
        let n = match tag {
            b'R' => 0,
            b'B' | b'E' | b'C' => 1,
            b'M' | b'F' => metric::COUNT,
            b'A' => 16,
            _ => return Err(Failure::Check("event grammar")),
        };
        let raw = wait_pipe(&mut self.output, n * 8)?;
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
        self.input.write_all(&[b])?;
        self.input.flush()?;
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
    fn metrics(&mut self) -> TestResult<[u64; metric::COUNT]> {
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
        self.input.write_all(&[tag])?;
        self.input.write_all(body)?;
        self.input.flush()?;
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
        self.done = true;
        println!(
            "CHILD requested=STOP code={:?} signal={:?}",
            status.code(),
            status.signal()
        );
        if status.code() == Some(0) && status.signal().is_none() {
            ledger().lock().unwrap().normal += 1;
        } else {
            ledger().lock().unwrap().abnormal += 1;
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
        self.done = true;
        ensure!(
            status.signal() == Some(9) && status.code().is_none(),
            "observed signal9 not numeric137"
        );
        ledger().lock().unwrap().kills += 1;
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
impl Drop for Proc {
    fn drop(&mut self) {
        if !self.done {
            let _ = self.input.write_all(b"q");
            let until = Instant::now() + Duration::from_secs(3);
            loop {
                match self.child.try_wait() {
                    Ok(Some(_)) => break,
                    _ if Instant::now() < until => thread::sleep(Duration::from_millis(10)),
                    _ => {
                        let _ = self.child.kill();
                        let _ = self.child.wait();
                        break;
                    }
                }
            }
            self.done = true;
            ledger().lock().unwrap().abnormal += 1;
            if !Path::new(&format!("/proc/{}", self.child.id())).exists() {
                let socket = self.root.join("m.sock");
                if fs::symlink_metadata(&socket).is_ok_and(|m| {
                    m.file_type().is_socket() && m.uid() == unsafe { libc::geteuid() }
                }) {
                    let _ = fs::remove_file(socket);
                }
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
    foreign: a::Permission,
    unregistered: a::Permission,
    wrong_account: a::Permission,
    foreign_read: p::Capability,
}
impl Fixture {
    fn new(parent: &Path, name: &str, variant: u8, m: Arc<Metrics>) -> TestResult<Self> {
        {
            let mut l = ledger().lock().unwrap();
            ensure!(l.fixtures < 24, "fixture ceiling");
            l.fixtures += 1;
        }
        let root = parent.join(name);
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
        let mut policy = a::Policy::laboratory(random()?, random()?);
        if matches!(variant, 1 | 3) {
            policy.prepaid = 60;
        }
        if variant == 2 {
            policy.stage_objects = 1;
            policy.stage_bytes = 1024;
        }
        if variant == 3 {
            policy.protected_sets = 1;
            policy.protected_members = 1;
            policy.completion_records = 2;
            policy.stage_objects = 2;
            policy.stage_bytes = 2048;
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
            let stage = grants[if i == 1 || i == 3 { 1 } else { 0 }].id;
            fields.push(a::PermissionFields {
                namespace,
                grant: if right == 1 { stage } else { random()? },
                account: policy.account,
                policy: policy.id,
                stage,
                set_request: if right == 3 {
                    [50 + (i - 4) as u8; 32]
                } else {
                    [0; 32]
                },
                generation: 1,
                right,
            });
        }
        let (setup, permissions) = if variant == 9 {
            let s = Store::provision(
                &root,
                network,
                namespace,
                Limits {
                    objects: 32,
                    bytes: 32768,
                },
                grants,
                m.clone(),
            )?;
            let db = Store::open(&root, m.clone())?;
            let caps = fields
                .iter()
                .cloned()
                .map(|f| db.test_permission(f))
                .collect::<mailbox::Result<Vec<_>>>()?;
            drop(db);
            (s, caps)
        } else {
            let f = Store::provision_funded(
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
                m.clone(),
            )?;
            (f.legacy, f.permissions)
        };
        let db = Store::open(&root, m)?;
        let mut f = permissions[2].fields().clone();
        f.namespace = random()?;
        let foreign = db.test_permission(f)?;
        let mut f = permissions[2].fields().clone();
        f.grant = random()?;
        let unregistered = db.test_permission(f)?;
        let mut f = permissions[2].fields().clone();
        f.account = random()?;
        let wrong_account = db.test_permission(f)?;
        let mut g = setup.capabilities[2].grant().clone();
        g.namespace = random()?;
        let foreign_read = db.test_capability(g)?;
        drop(db);
        Ok(Self {
            root,
            setup,
            permissions,
            policy,
            foreign,
            unregistered,
            wrong_account,
            foreign_read,
        })
    }
    fn stage(&self) -> &a::Permission {
        &self.permissions[0]
    }
    fn sponsor(&self) -> &a::Permission {
        &self.permissions[2]
    }
    fn renewal(&self) -> &a::Permission {
        &self.permissions[4]
    }
    fn put(&self) -> &p::Capability {
        &self.setup.capabilities[0]
    }
    fn read(&self) -> &p::Capability {
        &self.setup.capabilities[2]
    }
    fn socket(&self) -> PathBuf {
        self.root.join("m.sock")
    }
}
fn connect(f: &Fixture) -> TestResult<UnixStream> {
    let s = UnixStream::connect(f.socket())?;
    s.set_read_timeout(Some(Duration::from_secs(4)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    Ok(s)
}
fn receive(s: &mut UnixStream) -> TestResult<Vec<u8>> {
    let mut b = [0; 4];
    s.read_exact(&mut b)?;
    let n = u32::from_be_bytes(b) as usize;
    ensure!(
        (43..=a::MAX_FRAME).contains(&n),
        "response allocation bound"
    );
    let mut v = b.to_vec();
    v.resize(4 + n, 0);
    s.read_exact(&mut v[4..])?;
    Ok(v)
}
fn exchange(f: &Fixture, raw: &[u8]) -> TestResult<Vec<u8>> {
    let mut s = connect(f)?;
    s.write_all(raw)?;
    receive(&mut s)
}
fn status(raw: &[u8], expected: Error) -> TestResult {
    ensure!(
        raw.len() == 47
            && raw[14] == expected as u8
            && (&raw[4..13] == b"PNDRS10R\x01" || &raw[4..13] == b"PNDRS09R\x01"),
        "exact refusal status"
    );
    Ok(())
}
fn reject(f: &Fixture, raw: &[u8], expected: Error) -> TestResult {
    status(&exchange(f, raw)?, expected)
}
fn request(f: &Fixture, op: u8, cap: &a::Permission, id: u8, body: &[u8]) -> TestResult<Vec<u8>> {
    let raw = a::request(op, cap, [id; 32], body)?;
    let out = exchange(f, &raw)?;
    Ok(a::response_body(&out, op, &[id; 32])?.to_vec())
}
fn payload() -> Vec<u8> {
    b"S10_PRIVATE_SYNTHETIC_OPAQUE_PAYLOAD_ONLY".to_vec()
}
fn reserve(f: &Fixture, id: u8, now: u64, m: &Metrics) -> TestResult<a::Ticket> {
    let bytes = payload();
    let cf = f.stage().fields();
    let fields = a::TicketFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        stage: cf.grant,
        request: [id; 32],
        object: [id; 32],
        digest: p::hash(&bytes, m),
        generation: 1,
        length: bytes.len() as u32,
        admitted_at: now,
        expires: now + 40,
    };
    let raw = request(
        f,
        1,
        f.stage(),
        id,
        &a::reserve_body(fields.object, fields.length, fields.digest, fields.expires),
    )?;
    Ok(a::Ticket::verify(&raw, &f.setup.pin, &fields, m)?)
}
fn stage(f: &Fixture, t: &a::Ticket, m: &Metrics) -> TestResult<p::Receipt> {
    let mut body = t.bytes().to_vec();
    body.extend_from_slice(&payload());
    let id = t.fields().request[0];
    let raw = request(f, 2, f.stage(), id, &body)?;
    let r = p::Receipt::verify(
        &raw,
        &f.setup.pin,
        &f.setup.namespace,
        &t.fields().object,
        m,
    )?;
    ensure!(
        r.fields().put_grant == f.put().grant().id
            && r.fields().put_request == t.fields().request
            && r.fields().generation == 1,
        "stage original association"
    );
    r.verify_bytes(&payload(), m)?;
    Ok(r)
}
fn deposit(f: &Fixture, id: u8, now: u64, m: &Metrics) -> TestResult<p::Receipt> {
    let t = reserve(f, id, now, m)?;
    stage(f, &t, m)
}
fn members(receipts: &[p::Receipt]) -> Vec<a::Association> {
    let mut a: Vec<_> = receipts.iter().map(a::Association::from_receipt).collect();
    a.sort_by_key(|x| x.object);
    a
}
fn expectation(
    f: &Fixture,
    id: u8,
    now: u64,
    until: u64,
    ms: &[a::Association],
) -> TestResult<a::ProtectedFields> {
    let units = a::set_units(ms)?;
    Ok(a::ProtectedFields {
        namespace: f.setup.namespace,
        account: f.policy.account,
        policy: f.policy.id,
        original_grant: f.sponsor().fields().grant,
        original_request: [id; 32],
        operation_grant: f.sponsor().fields().grant,
        operation_request: [id; 32],
        previous: [0; 32],
        generation: 1,
        admitted_at: now,
        recorded_at: now,
        until,
        charge: a::cost(units, now, until)?,
        units,
        step: 0,
        members: ms.to_vec(),
    })
}
fn protect(
    f: &Fixture,
    id: u8,
    now: u64,
    until: u64,
    ms: &[a::Association],
    m: &Metrics,
) -> TestResult<a::Protected> {
    let raw = request(f, 3, f.sponsor(), id, &a::protect_body(until, ms)?)?;
    Ok(a::Protected::verify(
        &raw,
        &f.setup.pin,
        &expectation(f, id, now, until, ms)?,
        m,
    )?)
}
fn renewal_expect(
    f: &Fixture,
    id: u8,
    now: u64,
    until: u64,
    old: &a::Protected,
    m: &Metrics,
) -> TestResult<a::ProtectedFields> {
    let mut fields = old.fields().clone();
    fields.operation_grant = f.renewal().fields().grant;
    fields.operation_request = [id; 32];
    fields.previous = old.body_identity(m);
    fields.recorded_at = now;
    fields.until = until;
    fields.charge = a::cost(fields.units, old.fields().until, until)?;
    fields.step += 1;
    Ok(fields)
}
fn renew(
    f: &Fixture,
    id: u8,
    now: u64,
    until: u64,
    old: &a::Protected,
    m: &Metrics,
) -> TestResult<a::Protected> {
    let pf = old.fields();
    let body = a::renew_body(
        pf.original_grant,
        pf.original_request,
        old.body_identity(m),
        until,
    );
    let raw = request(f, 4, f.renewal(), id, &body)?;
    Ok(a::Protected::verify(
        &raw,
        &f.setup.pin,
        &renewal_expect(f, id, now, until, old, m)?,
        m,
    )?)
}
fn get(f: &Fixture, object: u8, m: &Metrics) -> TestResult<(p::Receipt, Vec<u8>)> {
    let out = exchange(f, &p::request(2, f.read(), [250; 32], [object; 32], &[])?)?;
    Ok(p::verify_get(
        &out,
        &[250; 32],
        &f.setup.namespace,
        &[object; 32],
        &f.setup.pin,
        m,
    )?)
}
fn latest(f: &Fixture, original: &a::Protected, m: &Metrics) -> TestResult<a::Protected> {
    let fields = original.fields();
    let mut body = fields.original_grant.to_vec();
    body.extend_from_slice(&fields.original_request);
    let raw = request(f, 5, f.sponsor(), 249, &body)?;
    Ok(a::Protected::parse(&raw, &f.setup.pin, m)?)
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
fn stable_reject(f: &Fixture, n: &mut Proc, raw: &[u8], error: Error) -> TestResult {
    n.wait_idle()?;
    let before = n.oracle()?;
    reject(f, raw, error)?;
    n.wait_idle()?;
    ensure!(n.oracle()? == before, "refusal preserves full accounting");
    Ok(())
}
fn run(parent: &Path, m: Arc<Metrics>) -> TestResult {
    let f = Fixture::new(parent, "F01", 0, m.clone())?;
    let mut n = Proc::start(&f.root, 0, false)?;
    let mut ticket = None;
    let mut stored = None;
    case(CASES[0], || {
        let t = reserve(&f, 10, 100, &m)?;
        let before = n.oracle()?;
        let r = reserve(&f, 10, 100, &m)?;
        ensure!(
            r.bytes() == t.bytes() && r.fields().expires == 140 && n.oracle()? == before,
            "reservation exact retry"
        );
        ticket = Some(t);
        Ok(())
    })?;
    case(CASES[1], || {
        let t = ticket.as_ref().unwrap();
        for which in 0..2 {
            let mut digest = t.fields().digest;
            let mut length = t.fields().length;
            if which == 0 {
                length += 1;
            } else {
                digest[0] ^= 1;
            }
            let raw = a::request(
                1,
                f.stage(),
                [10; 32],
                &a::reserve_body([10; 32], length, digest, 140),
            )?;
            stable_reject(&f, &mut n, &raw, Error::ImmutableConflict)?;
        }
        ensure!(
            reserve(&f, 10, 100, &m)?.bytes() == t.bytes(),
            "conflict control"
        );
        Ok(())
    })?;
    case(CASES[2], || {
        let before = n.metrics()?;
        let r = stage(&f, ticket.as_ref().unwrap(), &m)?;
        let counts = n.oracle()?;
        ensure!(
            counts[0] == 1
                && counts[1] == 0
                && counts[3] == 1
                && counts[10] == 1
                && counts[11] == payload().len() as u64,
            "OIR and stage transition agree"
        );
        ensure!(
            n.metrics()?[metric::SYNC_BATCH] == before[metric::SYNC_BATCH] + 1,
            "one atomic stage batch"
        );
        let (read, bytes) = get(&f, 10, &m)?;
        ensure!(
            read.bytes() == r.bytes() && bytes == payload() && r.bytes()[9] == 1,
            "LOCAL_STORED_ONLY preserved"
        );
        stored = Some(r);
        Ok(())
    })?;
    case(CASES[3], || {
        let unused = reserve(&f, 11, 100, &m)?;
        n.time(141)?;
        request(&f, 6, f.stage(), 11, unused.bytes())?;
        let before = n.oracle()?;
        ensure!(
            before[0] == 2 && before[1] == 0 && before[12] == 1 && before[10] == 1,
            "only unused live hold released"
        );
        ensure!(
            reserve(&f, 11, 100, &m)?.bytes() == unused.bytes(),
            "historical ticket unchanged"
        );
        let mut body = unused.bytes().to_vec();
        body.extend_from_slice(&payload());
        stable_reject(
            &f,
            &mut n,
            &a::request(2, f.stage(), [11; 32], &body)?,
            Error::Busy,
        )?;
        ensure!(
            n.oracle()? == before && get(&f, 10, &m)?.0.bytes() == stored.as_ref().unwrap().bytes(),
            "no expired identity revival or payload reclaim"
        );
        n.stop()
    })?;

    let f = Fixture::new(parent, "F02", 0, m.clone())?;
    let mut n = Proc::start(&f.root, 0, false)?;
    let r1 = deposit(&f, 10, 100, &m)?;
    let r2 = deposit(&f, 11, 100, &m)?;
    let ms = members(&[r1.clone(), r2.clone()]);
    let mut protected = None;
    case(CASES[4], || {
        let p = protect(&f, 50, 100, 120, &ms, &m)?;
        p.current_at(100)?;
        let c = n.oracle()?;
        ensure!(
            c[5] == 1
                && c[6] == 2
                && c[7] == 2 * payload().len() as u64
                && c[8] == 100
                && c[3] == 0
                && c[10] == 2,
            "multiobject charge protection and physical uniqueness"
        );
        protected = Some(p);
        Ok(())
    })?;
    case(CASES[5], || {
        let before = n.oracle()?;
        let received = protect(&f, 51, 100, 120, &ms, &m)?;
        let body = received.bytes().to_vec();
        drop(received);
        let retry = protect(&f, 51, 100, 120, &ms, &m)?;
        let c = n.oracle()?;
        ensure!(
            retry.bytes() == body
                && c[5] == before[5] + 1
                && c[8] == before[8] + 100
                && c[6] == 4
                && c[10] == 2,
            "receive discard exact retry charges once; shared member counted per set"
        );
        ensure!(
            protect(&f, 50, 100, 120, &ms, &m)?.bytes() == protected.as_ref().unwrap().bytes(),
            "old operation receipt immutable"
        );
        Ok(())
    })?;
    case(CASES[6], || {
        let mut missing = ms.clone();
        missing[1].object = [99; 32];
        missing[1].request = [99; 32];
        let mut changed = ms.clone();
        changed[0].digest[0] ^= 1;
        for (set, error) in [
            (missing, Error::MissingObject),
            (changed, Error::ImmutableConflict),
        ] {
            stable_reject(
                &f,
                &mut n,
                &a::request(3, f.sponsor(), [52; 32], &a::protect_body(120, &set)?)?,
                error,
            )?;
        }
        ensure!(
            protect(&f, 50, 100, 120, &ms, &m)?.bytes() == protected.as_ref().unwrap().bytes(),
            "incomplete-set valid control"
        );
        Ok(())
    })?;
    case(CASES[7], || {
        let f = Fixture::new(parent, "F03", 1, m.clone())?;
        let mut child = Proc::start(&f.root, 0, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let set = members(&[r]);
        child.wait_idle()?;
        let gate = Arc::new(std::sync::Barrier::new(3));
        let mut hs = vec![];
        for id in [50, 51] {
            let raw = a::request(3, f.sponsor(), [id; 32], &a::protect_body(120, &set)?)?;
            let socket = f.socket();
            let g = gate.clone();
            hs.push(thread::spawn(move || -> TestResult<Vec<u8>> {
                let mut c = UnixStream::connect(socket)?;
                c.set_read_timeout(Some(Duration::from_secs(4)))?;
                g.wait();
                c.write_all(&raw)?;
                receive(&mut c)
            }));
        }
        gate.wait();
        let mut replies = vec![];
        for h in hs {
            replies.push(
                h.join()
                    .map_err(|_| Failure::Check("contention thread panic"))??,
            );
        }
        ensure!(
            replies.iter().filter(|r| r[14] == 0).count() == 1,
            "one final-budget winner"
        );
        for (i, r) in replies.iter().enumerate() {
            if r[14] == 0 {
                let raw = a::response_body(r, 3, &[50 + i as u8; 32])?;
                a::Protected::verify(
                    raw,
                    &f.setup.pin,
                    &expectation(&f, 50 + i as u8, 100, 120, &set)?,
                    &m,
                )?;
            } else {
                status(r, Error::Busy)?;
            }
        }
        let c = child.oracle()?;
        ensure!(c[5] == 1 && c[8] == 60, "serialized one debit");
        child.stop()
    })?;
    case(CASES[8], || {
        stable_reject(
            &f,
            &mut n,
            &a::request(3, f.stage(), [52; 32], &a::protect_body(120, &ms)?)?,
            Error::Denied,
        )?;
        ensure!(
            protect(&f, 50, 100, 120, &ms, &m)?.bytes() == protected.as_ref().unwrap().bytes(),
            "private sponsor control"
        );
        Ok(())
    })?;
    case(CASES[9], || {
        stable_reject(
            &f,
            &mut n,
            &p::request(2, f.put(), [70; 32], [10; 32], &[])?,
            Error::Denied,
        )?;
        let mut body = f.sponsor().fields().grant.to_vec();
        body.extend_from_slice(&[50; 32]);
        stable_reject(
            &f,
            &mut n,
            &a::request(5, f.stage(), [71; 32], &body)?,
            Error::Denied,
        )?;
        let t = reserve(&f, 10, 100, &m)?;
        ensure!(
            stage(&f, &t, &m)?.bytes() == r1.bytes() && get(&f, 10, &m)?.1 == payload(),
            "own exact write retry and separately authorized READ"
        );
        Ok(())
    })?;
    case(CASES[10], || {
        for op in [7, 8] {
            stable_reject(
                &f,
                &mut n,
                &a::request(op, f.stage(), [72; 32], &[])?,
                Error::Invalid,
            )?;
        }
        ensure!(
            get(&f, 10, &m)?.1 == payload(),
            "no delete or administration authority"
        );
        Ok(())
    })?;
    case(CASES[11], || {
        for cap in [&f.foreign, &f.unregistered] {
            stable_reject(
                &f,
                &mut n,
                &a::request(3, cap, [52; 32], &a::protect_body(120, &ms)?)?,
                Error::Denied,
            )?;
        }
        stable_reject(
            &f,
            &mut n,
            &p::request(2, &f.foreign_read, [70; 32], [10; 32], &[])?,
            Error::Denied,
        )?;
        ensure!(
            protect(&f, 50, 100, 120, &ms, &m)?.bytes() == protected.as_ref().unwrap().bytes(),
            "registered control after authorization refusals"
        );
        Ok(())
    })?;
    case(CASES[12], || {
        for cap in [&f.wrong_account, &f.permissions[3]] {
            stable_reject(
                &f,
                &mut n,
                &a::request(3, cap, [52; 32], &a::protect_body(120, &ms)?)?,
                Error::Denied,
            )?;
        }
        // Two registered sponsor scopes deliberately reuse one original request ID.
        // The stage-A renewal permission must not reveal stage-B receipt membership.
        let bcap = &f.permissions[1];
        let bfields = a::TicketFields {
            namespace: f.setup.namespace,
            account: f.policy.account,
            policy: f.policy.id,
            stage: bcap.fields().grant,
            request: [12; 32],
            object: [12; 32],
            digest: p::hash(&payload(), &m),
            generation: 1,
            length: payload().len() as u32,
            admitted_at: 100,
            expires: 140,
        };
        let raw = request(
            &f,
            1,
            bcap,
            12,
            &a::reserve_body([12; 32], bfields.length, bfields.digest, 140),
        )?;
        let ticket = a::Ticket::verify(&raw, &f.setup.pin, &bfields, &m)?;
        let mut body = ticket.bytes().to_vec();
        body.extend_from_slice(&payload());
        let raw = request(&f, 2, bcap, 12, &body)?;
        let receipt = p::Receipt::verify(&raw, &f.setup.pin, &f.setup.namespace, &[12; 32], &m)?;
        receipt.verify_bytes(&payload(), &m)?;
        let bset = members(&[receipt]);
        let sponsor = &f.permissions[3];
        let raw = request(&f, 3, sponsor, 50, &a::protect_body(120, &bset)?)?;
        let mut expected = expectation(&f, 50, 100, 120, &bset)?;
        expected.original_grant = sponsor.fields().grant;
        expected.operation_grant = sponsor.fields().grant;
        let saved = a::Protected::verify(&raw, &f.setup.pin, &expected, &m)?;
        let mut query = sponsor.fields().grant.to_vec();
        query.extend_from_slice(&[50; 32]);
        stable_reject(
            &f,
            &mut n,
            &a::request(5, f.renewal(), [80; 32], &query)?,
            Error::Denied,
        )?;
        let own = request(&f, 5, sponsor, 80, &query)?;
        ensure!(
            own == saved.bytes(),
            "registered sponsor status control; renewal status obeys stage scope"
        );
        ensure!(
            get(&f, 11, &m)?.1 == payload(),
            "scope refusal preserves existing data"
        );
        Ok(())
    })?;
    case(CASES[13], || {
        let f = Fixture::new(parent, "F04", 0, m.clone())?;
        let mut child = Proc::start(&f.root, 0, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let set = members(&[r]);
        let first = protect(&f, 50, 100, 120, &set, &m)?;
        let ext = renew(&f, 60, 100, 140, &first, &m)?;
        child.disable(f.sponsor().fields().grant)?;
        child.disable(f.renewal().fields().grant)?;
        stable_reject(
            &f,
            &mut child,
            &a::request(3, f.sponsor(), [51; 32], &a::protect_body(120, &set)?)?,
            Error::Denied,
        )?;
        stable_reject(
            &f,
            &mut child,
            &a::request(
                4,
                f.renewal(),
                [61; 32],
                &a::renew_body(
                    first.fields().original_grant,
                    [50; 32],
                    ext.body_identity(&m),
                    160,
                ),
            )?,
            Error::Denied,
        )?;
        let before = child.oracle()?;
        ensure!(
            protect(&f, 50, 100, 120, &set, &m)?.bytes() == first.bytes()
                && renew(&f, 60, 100, 140, &first, &m)?.bytes() == ext.bytes()
                && get(&f, 10, &m)?.1 == payload()
                && child.oracle()? == before,
            "disabled exact committed receipts and READ survive"
        );
        child.stop()
    })?;
    case(CASES[14], || {
        let valid = a::request(3, f.sponsor(), [52; 32], &a::protect_body(120, &ms)?)?;
        let mut version = valid.to_vec();
        version[12] = 2;
        stable_reject(&f, &mut n, &version, Error::Invalid)?;
        let mut duplicate = valid.to_vec();
        let start = 4 + a::HEADER + 9;
        let first = duplicate[start..start + a::MEMBER].to_vec();
        duplicate[start + a::MEMBER..start + 2 * a::MEMBER].copy_from_slice(&first);
        stable_reject(&f, &mut n, &duplicate, Error::Invalid)?;
        let before = n.oracle()?;
        let mut c = connect(&f)?;
        c.write_all(&valid[..valid.len() - 1])?;
        c.shutdown(std::net::Shutdown::Write)?;
        status(&receive(&mut c)?, Error::Invalid)?;
        ensure!(n.oracle()? == before, "truncation no state change");
        let mut overflow = valid.to_vec();
        overflow[384..388].copy_from_slice(&u32::MAX.to_be_bytes());
        stable_reject(&f, &mut n, &overflow, Error::Invalid)?;
        ensure!(
            protect(&f, 50, 100, 120, &ms, &m)?.bytes() == protected.as_ref().unwrap().bytes(),
            "framing valid control"
        );
        Ok(())
    })?;
    case(CASES[15], || {
        let legacy = Fixture::new(parent, "F05", 9, m.clone())?;
        let mut child = Proc::start(&legacy.root, 0, false)?;
        let bytes = payload();
        let out = exchange(
            &legacy,
            &p::request(1, legacy.put(), [10; 32], [10; 32], &bytes)?,
        )?;
        let receipt = p::verify_put(
            &out,
            legacy.put(),
            &[10; 32],
            &[10; 32],
            &bytes,
            &legacy.setup.pin,
            &m,
        )?;
        ensure!(
            receipt.bytes()[9] == 1 && get(&legacy, 10, &m)?.1 == bytes,
            "fresh legacy control local class"
        );
        reject(
            &legacy,
            &a::request(
                3,
                legacy.sponsor(),
                [50; 32],
                &a::protect_body(120, &members(&[receipt]))?,
            )?,
            Error::Denied,
        )?;
        child.stop()?;
        stable_reject(
            &f,
            &mut n,
            &p::request(1, f.put(), [13; 32], [13; 32], &bytes)?,
            Error::Denied,
        )?;
        n.stop()?;
        let s = Store::open(&f.root, m.clone())?;
        ensure!(
            matches!(
                s.put(f.put(), [13; 32], [13; 32], &bytes),
                Err(Error::Denied)
            ),
            "direct public Store cannot bypass funded admission"
        );
        ensure!(
            s.put(f.put(), [10; 32], [10; 32], &bytes)?.bytes() == r1.bytes(),
            "direct existing exact retry association retained"
        );
        Ok(())
    })?;
    case(CASES[16], || {
        let f = Fixture::new(parent, "F06", 0, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        ensure!(
            fs::read(format!("/proc/{}/environ", n.child.id()))?.is_empty(),
            "no inherited financial environment"
        );
        let r = deposit(&f, 10, 100, &m)?;
        let p = protect(&f, 50, 100, 120, &members(&[r]), &m)?;
        ensure!(
            p.fields().charge == 60 && n.oracle()?[8] == 60 && get(&f, 10, &m)?.1 == payload(),
            "operator allowance alone supports incoming storage"
        );
        n.stop()
    })?;
    case(CASES[17], || {
        let f = Fixture::new(parent, "F07", 2, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let body = a::reserve_body(
            [11; 32],
            payload().len() as u32,
            p::hash(&payload(), &m),
            140,
        );
        stable_reject(
            &f,
            &mut n,
            &a::request(1, f.stage(), [11; 32], &body)?,
            Error::Busy,
        )?;
        let p = protect(&f, 50, 100, 120, &members(&[r]), &m)?;
        let c = n.oracle()?;
        ensure!(
            c[5] == 1 && c[8] == 60 && c[3] == 0 && c[10] == 1,
            "public staging pressure cannot consume protection reserve"
        );
        let ext = renew(&f, 60, 100, 140, &p, &m)?;
        ensure!(ext.fields().step == 1, "completion reserve remains usable");
        n.stop()
    })?;
    let exhausted = Fixture::new(parent, "F08", 3, m.clone())?;
    let mut en = Proc::start(&exhausted.root, 0, false)?;
    let er = deposit(&exhausted, 10, 100, &m)?;
    let ems = members(&[er]);
    let ep = protect(&exhausted, 50, 100, 120, &ems, &m)?;
    case(CASES[18], || {
        stable_reject(
            &exhausted,
            &mut en,
            &a::request(
                3,
                exhausted.sponsor(),
                [51; 32],
                &a::protect_body(120, &ems)?,
            )?,
            Error::Busy,
        )?;
        reserve(&exhausted, 11, 100, &m)?;
        reserve(&exhausted, 12, 100, &m)?;
        stable_reject(
            &exhausted,
            &mut en,
            &a::request(
                1,
                exhausted.stage(),
                [13; 32],
                &a::reserve_body(
                    [13; 32],
                    payload().len() as u32,
                    p::hash(&payload(), &m),
                    140,
                ),
            )?,
            Error::Busy,
        )?;
        ensure!(
            exhausted.policy.prepaid - en.oracle()?[8] == 0
                && get(&exhausted, 10, &m)?.1 == payload()
                && protect(&exhausted, 50, 100, 120, &ems, &m)?.bytes() == ep.bytes(),
            "zero remaining units and exhausted new staging preserve read retry"
        );
        Ok(())
    })?;
    case(CASES[19], || {
        let before = en.oracle()?;
        get(&exhausted, 10, &m)?;
        reject(
            &exhausted,
            &a::request(7, exhausted.stage(), [75; 32], &[])?,
            Error::Invalid,
        )?;
        for _ in 0..2 {
            let mut c = connect(&exhausted)?;
            c.write_all(&(a::HEADER as u32).to_be_bytes())?;
            status(&receive(&mut c)?, Error::Invalid)?;
        }
        en.wait_idle()?;
        ensure!(
            en.oracle()? == before
                && protect(&exhausted, 50, 100, 120, &ems, &m)?.bytes() == ep.bytes(),
            "download cancel and two actual request deadlines do not refund"
        );
        en.stop()
    })?;

    let rf = Fixture::new(parent, "F09", 0, m.clone())?;
    let mut rn = Proc::start(&rf.root, 0, false)?;
    let rr = deposit(&rf, 10, 100, &m)?;
    let rms = members(&[rr.clone()]);
    let original = protect(&rf, 50, 100, 120, &rms, &m)?;
    let mut last = None;
    case(CASES[20], || {
        let before = rn.oracle()?;
        let received = renew(&rf, 60, 100, 140, &original, &m)?;
        let saved = received.bytes().to_vec();
        drop(received);
        let retry = renew(&rf, 60, 100, 140, &original, &m)?;
        let c = rn.oracle()?;
        ensure!(
            retry.bytes() == saved
                && c[9] == 1
                && c[8] == before[8] + 60
                && retry.fields().members == original.fields().members
                && get(&rf, 10, &m)?.0.bytes() == rr.bytes(),
            "one incremental renewal charge; unchanged data origins membership"
        );
        ensure!(
            protect(&rf, 50, 100, 120, &rms, &m)?.bytes() == original.bytes(),
            "old protection retry never acquires renewed term"
        );
        last = Some(retry);
        Ok(())
    })?;
    case(CASES[21], || {
        let prior = last.as_ref().unwrap();
        let body = a::renew_body(
            original.fields().original_grant,
            [50; 32],
            prior.body_identity(&m),
            160,
        );
        stable_reject(
            &rf,
            &mut rn,
            &a::request(4, rf.sponsor(), [61; 32], &body)?,
            Error::Denied,
        )?;
        let poor = Fixture::new(parent, "F10", 1, m.clone())?;
        let mut pn = Proc::start(&poor.root, 0, false)?;
        let r = deposit(&poor, 10, 100, &m)?;
        let set = members(&[r]);
        let p = protect(&poor, 50, 100, 120, &set, &m)?;
        stable_reject(
            &poor,
            &mut pn,
            &a::request(
                4,
                poor.renewal(),
                [60; 32],
                &a::renew_body(
                    p.fields().original_grant,
                    [50; 32],
                    p.body_identity(&m),
                    140,
                ),
            )?,
            Error::Busy,
        )?;
        ensure!(
            latest(&poor, &p, &m)?.bytes() == p.bytes(),
            "unfunded extension preserves old term"
        );
        pn.stop()?;
        stable_reject(
            &rf,
            &mut rn,
            &a::request(
                4,
                rf.renewal(),
                [61; 32],
                &a::renew_body(
                    original.fields().original_grant,
                    [50; 32],
                    prior.body_identity(&m),
                    u64::MAX,
                ),
            )?,
            Error::Invalid,
        )?;
        ensure!(
            latest(&rf, &original, &m)?.bytes() == prior.bytes(),
            "overflow leaves latest unchanged"
        );
        let second = renew(&rf, 61, 100, 160, prior, &m)?;
        stable_reject(
            &rf,
            &mut rn,
            &a::request(
                4,
                rf.renewal(),
                [62; 32],
                &a::renew_body(
                    original.fields().original_grant,
                    [50; 32],
                    second.body_identity(&m),
                    180,
                ),
            )?,
            Error::Invalid,
        )?;
        ensure!(
            latest(&rf, &original, &m)?.bytes() == second.bytes()
                && protect(&rf, 50, 100, 120, &rms, &m)?.bytes() == original.bytes(),
            "third extension refused and original receipt preserved"
        );
        last = Some(second);
        Ok(())
    })?;
    case(CASES[22], || {
        let before = rn.oracle()?;
        rn.time(170)?;
        let t = reserve(&rf, 10, 100, &m)?;
        request(&rf, 6, rf.stage(), 10, t.bytes())?;
        let c = rn.oracle()?;
        ensure!(
            c[10] == before[10]
                && c[11] == before[11]
                && c[8] == before[8]
                && c[5] == 1
                && c[12] == 0,
            "materialized expiry never frees physical or funded obligation"
        );
        ensure!(
            matches!(
                latest(&rf, &original, &m)?.current_at(170),
                Err(Error::Denied)
            ) && get(&rf, 10, &m)?.1 == payload(),
            "EXPIRED_HOLD historical receipt but no current assurance"
        );
        rn.no_closed()?;
        Ok(())
    })?;
    case(CASES[23], || {
        let ticket = reserve(&rf, 90, 170, &m)?;
        rn.time(200)?;
        reject(
            &rf,
            &a::request(
                1,
                rf.stage(),
                [91; 32],
                &a::reserve_body(
                    [91; 32],
                    payload().len() as u32,
                    p::hash(&payload(), &m),
                    240,
                ),
            )?,
            Error::Busy,
        )?;
        ensure!(rn.oracle()?[14] == 1, "cutoff persisted DRAINING");
        stage(&rf, &ticket, &m)?;
        ensure!(
            get(&rf, 90, &m)?.1 == payload(),
            "admitted upload finishes during drain"
        );
        let before = rn.oracle()?;
        rn.time(199)?;
        for (op, cap, body) in [
            (
                1,
                rf.stage(),
                a::reserve_body(
                    [91; 32],
                    payload().len() as u32,
                    p::hash(&payload(), &m),
                    239,
                ),
            ),
            (3, rf.sponsor(), a::protect_body(240, &rms)?),
            (
                4,
                rf.renewal(),
                a::renew_body(
                    original.fields().original_grant,
                    [50; 32],
                    last.as_ref().unwrap().body_identity(&m),
                    240,
                ),
            ),
        ] {
            stable_reject(
                &rf,
                &mut rn,
                &a::request(op, cap, [92; 32], &body)?,
                Error::Invalid,
            )?;
        }
        ensure!(
            get(&rf, 10, &m)?.1 == payload()
                && protect(&rf, 50, 100, 120, &rms, &m)?.bytes() == original.bytes()
                && rn.oracle()? == before,
            "backward clock preserves historical read receipts and floor"
        );
        rn.no_closed()?;
        rn.stop()?;
        let f = Fixture::new(parent, "F11", 0, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let p = protect(&f, 50, 100, 120, &members(&[r]), &m)?;
        n.drain()?;
        stable_reject(
            &f,
            &mut n,
            &a::request(
                1,
                f.stage(),
                [11; 32],
                &a::reserve_body(
                    [11; 32],
                    payload().len() as u32,
                    p::hash(&payload(), &m),
                    140,
                ),
            )?,
            Error::Busy,
        )?;
        ensure!(
            renew(&f, 60, 100, 140, &p, &m)?.fields().until == 140,
            "prefunded renewal works after explicit closure of new admission"
        );
        n.no_closed()?;
        n.stop()
    })?;

    for (index, mode, barrier) in [
        (24, 1, Stage::BeforeProtect),
        (25, 2, Stage::AfterProtectSync),
        (26, 3, Stage::AfterProtectAck),
    ] {
        case(CASES[index], || {
            let f = Fixture::new(parent, &format!("F{}", 12 + mode - 1), 0, m.clone())?;
            let mut n = Proc::start(&f.root, mode, false)?;
            let r = deposit(&f, 10, 100, &m)?;
            let set = members(&[r]);
            let raw = a::request(3, f.sponsor(), [50; 32], &a::protect_body(120, &set)?)?;
            let mut client = connect(&f)?;
            client.write_all(&raw)?;
            let ack = if mode == 3 {
                let out = receive(&mut client)?;
                Some(a::Protected::verify(
                    a::response_body(&out, 3, &[50; 32])?,
                    &f.setup.pin,
                    &expectation(&f, 50, 100, 120, &set)?,
                    &m,
                )?)
            } else {
                None
            };
            n.stage(barrier)?;
            if mode != 3 {
                let mut byte = 0u8;
                let got = unsafe {
                    libc::recv(
                        client.as_raw_fd(),
                        (&mut byte as *mut u8).cast(),
                        1,
                        libc::MSG_PEEK | libc::MSG_DONTWAIT,
                    )
                };
                ensure!(
                    got < 0
                        && std::io::Error::last_os_error().kind() == std::io::ErrorKind::WouldBlock,
                    "no reply before selected crash seam"
                );
            }
            n.kill_expected()?;
            drop(client);
            let mut reopened = Proc::start(&f.root, 0, true)?;
            let before = reopened.oracle()?;
            ensure!(
                before[5] == if mode == 1 { 0 } else { 1 }
                    && before[8] == if mode == 1 { 0 } else { 60 },
                "zero or one protection/debit after exact reopen"
            );
            let saved = protect(&f, 50, 100, 120, &set, &m)?;
            let after = reopened.oracle()?;
            ensure!(
                after[5] == 1 && after[8] == 60 && get(&f, 10, &m)?.1 == payload(),
                "crash retry reconciles once"
            );
            if let Some(ack) = ack {
                ensure!(
                    ack.bytes() == saved.bytes(),
                    "verified ACK retained after SIGKILL"
                );
            }
            reopened.stop()
        })?;
    }
    case(CASES[27], || {
        let f = Fixture::new(parent, "F15", 0, m.clone())?;
        let mut n = Proc::start(&f.root, 5, false)?;
        let body = a::reserve_body(
            [10; 32],
            payload().len() as u32,
            p::hash(&payload(), &m),
            140,
        );
        reject(
            &f,
            &a::request(1, f.stage(), [10; 32], &body)?,
            Error::PersistenceUncertain,
        )?;
        reject(
            &f,
            &a::request(1, f.stage(), [10; 32], &body)?,
            Error::StorageUnavailable,
        )?;
        n.stop()?;
        let mut reopened = Proc::start(&f.root, 0, true)?;
        let before = reopened.oracle()?;
        ensure!(
            before[0] == 1 && before[1] == 1,
            "uncertain sync retained reservation no refund"
        );
        let t = reserve(&f, 10, 100, &m)?;
        ensure!(
            reopened.oracle()? == before,
            "exact uncertain reservation retry allocates no second identity"
        );
        stage(&f, &t, &m)?;
        ensure!(
            reopened.oracle()?[10] == 1,
            "recovered admitted write control"
        );
        reopened.stop()
    })?;
    case(CASES[28], || {
        let mut n = Proc::start(&rf.root, 0, true)?;
        let c = n.oracle()?;
        ensure!(
            c[0] == 2
                && c[10] == 2
                && c[5] == 1
                && c[6] == 1
                && c[8] == 180
                && c[9] == 2
                && c[13] == 200
                && c[14] == 1,
            "independent reopen accounting term chain and floor"
        );
        ensure!(
            latest(&rf, &original, &m)?.bytes() == last.as_ref().unwrap().bytes()
                && get(&rf, 10, &m)?.0.bytes() == rr.bytes(),
            "exact original origin and latest retained term"
        );
        n.no_closed()?;
        n.stop()
    })?;
    case(CASES[29], || {
        for (label, missing) in [("F16", true), ("F17", false)] {
            let f = Fixture::new(parent, label, 0, m.clone())?;
            let mut n = Proc::start(&f.root, 0, false)?;
            let r = deposit(&f, 10, 100, &m)?;
            let set = members(&[r]);
            protect(&f, 50, 100, 120, &set, &m)?;
            n.stop()?;
            {
                let s = Store::open(&f.root, m.clone())?;
                ensure!(s.admission_oracle()?[8] == 60, "uncorrupted reopen control");
            }
            a::corrupt_funded_stopped(&f.root, missing)?;
            ensure!(
                matches!(
                    Store::open(&f.root, m.clone()),
                    Err(Error::IntegrityFailure)
                ),
                "missing protection dependency or changed debit counter refuses without repair"
            );
        }
        Ok(())
    })?;
    case(CASES[30], || {
        let f = Fixture::new(parent, "F18", 0, m.clone())?;
        let mut n = Proc::start(&f.root, 4, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let set = members(&[r]);
        n.wait_idle()?;
        let mut one = connect(&f)?;
        one.write_all(&a::request(
            3,
            f.sponsor(),
            [50; 32],
            &a::protect_body(120, &set)?,
        )?)?;
        n.stage(Stage::BeforeProtectWork)?;
        let mut two = connect(&f)?;
        two.write_all(&a::request(
            3,
            f.sponsor(),
            [51; 32],
            &a::protect_body(120, &set)?,
        )?)?;
        n.stage(Stage::BeforeProtectWork)?;
        drop(one);
        let c = n.metrics()?;
        ensure!(
            c[metric::ACTIVE] == 2 && c[metric::BODY_LIVE] == 2 * (9 + a::MEMBER) as u64,
            "disconnected native request retains slot and body"
        );
        let mut excess = connect(&f)?;
        status(&receive(&mut excess)?, Error::Busy)?;
        n.cmd(b'r')?;
        n.cmd(b'r')?;
        let out = receive(&mut two)?;
        a::Protected::verify(
            a::response_body(&out, 3, &[51; 32])?,
            &f.setup.pin,
            &expectation(&f, 51, 100, 120, &set)?,
            &m,
        )?;
        n.wait_idle()?;
        ensure!(
            n.oracle()?[5] == 2
                && n.oracle()?[8] == 120
                && protect(&f, 50, 100, 120, &set, &m)?.fields().charge == 60,
            "both owned protection writes finish despite disconnect"
        );
        n.stop()
    })?;
    case(CASES[31], || {
        let f = Fixture::new(parent, "F19", 0, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        let r = deposit(&f, 10, 100, &m)?;
        let set = members(&[r.clone()]);
        let p = protect(&f, 50, 100, 120, &set, &m)?;
        let expected = expectation(&f, 50, 100, 120, &set)?;
        a::Protected::verify(p.bytes(), &f.setup.pin, &expected, &m)?;
        let mut wrong = expected.clone();
        wrong.account[0] ^= 1;
        ensure!(
            matches!(
                a::Protected::verify(p.bytes(), &f.setup.pin, &wrong, &m),
                Err(Error::Denied)
            ),
            "independent account expectation"
        );
        wrong = expected.clone();
        wrong.until += 1;
        ensure!(
            matches!(
                a::Protected::verify(p.bytes(), &f.setup.pin, &wrong, &m),
                Err(Error::Denied)
            ),
            "independent exact term expectation"
        );
        let mut class = p.bytes().to_vec();
        class[9] = 1;
        ensure!(
            matches!(
                a::Protected::verify(&class, &f.setup.pin, &expected, &m),
                Err(Error::Invalid)
            ),
            "class cannot be converted"
        );
        let mut signature = p.bytes().to_vec();
        let end = signature.len() - 1;
        signature[end] ^= 1;
        ensure!(
            matches!(
                a::Protected::verify(&signature, &f.setup.pin, &expected, &m),
                Err(Error::Denied)
            ),
            "signature rejection distinct"
        );
        ensure!(
            matches!(
                a::Protected::verify(r.bytes(), &f.setup.pin, &expected, &m),
                Err(Error::Invalid)
            ) && matches!(
                p::Receipt::verify(p.bytes(), &f.setup.pin, &f.setup.namespace, &[10; 32], &m),
                Err(Error::Invalid)
            ),
            "receipt classes distinct"
        );
        ensure!(
            matches!(p.current_at(120), Err(Error::Denied)) && p.current_at(119).is_ok(),
            "historical signature does not promise expired current term"
        );
        n.no_closed()?;
        let before = n.oracle()?;
        reject(
            &f,
            &a::request(17, f.sponsor(), [99; 32], &[])?,
            Error::Invalid,
        )?;
        ensure!(
            n.oracle()? == before && get(&f, 10, &m)?.1 == payload(),
            "no financial-release or erase conversion"
        );
        n.stop()?;
        for e in fs::read_dir(&f.root)? {
            let e = e?;
            if e.file_name().to_string_lossy().contains("worker-") {
                let raw = fs::read(e.path())?;
                for secret in [
                    payload().as_slice(),
                    f.stage().bytes(),
                    f.sponsor().bytes(),
                    f.renewal().bytes(),
                ] {
                    ensure!(
                        !raw.windows(secret.len()).any(|w| w == secret),
                        "safe fixed service diagnostics"
                    );
                }
            }
        }
        let projection = format!(
            "S10 cases={} coverage=DECLARED_OPAQUE_SET_ONLY no_financial_permission",
            CASES.len()
        );
        ensure!(
            !projection.contains("S10_PRIVATE_SYNTHETIC"),
            "safe projection"
        );
        Ok(())
    })?;
    let l = ledger().lock().unwrap();
    ensure!(
        l.fixtures <= 24 && l.starts <= 40 && l.kills == 3 && l.abnormal == 0,
        "finite process fixture signal inventory"
    );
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
            ensure!(!m.file_type().is_socket(), "no remaining socket");
            ensure!(m.mode() & 0o777 == 0o600, "private ordinary fixture file");
            bytes += m.len();
            allocated += m.blocks() * 512;
            files += 1;
        }
    }
    Ok((bytes, allocated, files))
}
// S20 focused pressure bundle. Reuses the maintained worker, signed policy,
// native Store accounting and exact retry protocol; no financial network.
fn s20_pressure(parent: &Path, m: Arc<Metrics>) -> TestResult {
    case("S20.admission_pressure", || {
        let f = Fixture::new(parent, "pressure", 2, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        let ticket = reserve(&f, 10, 100, &m)?;
        let reserved = n.oracle()?;
        ensure!(
            reserve(&f, 10, 100, &m)?.bytes() == ticket.bytes(),
            "same reservation"
        );
        ensure!(
            n.oracle()? == reserved,
            "retry unchanged admission accounting"
        );
        let body = a::reserve_body(
            [11; 32],
            payload().len() as u32,
            p::hash(&payload(), &m),
            140,
        );
        stable_reject(
            &f,
            &mut n,
            &a::request(1, f.stage(), [11; 32], &body)?,
            Error::Busy,
        )?;
        // The reserved obligation can still materialize and acquire its full
        // protection/completion allocation after new admission is refused.
        let receipt = stage(&f, &ticket, &m)?;
        let protected = protect(&f, 50, 100, 120, &members(&[receipt.clone()]), &m)?;
        let extended = renew(&f, 60, 100, 140, &protected, &m)?;
        let completed = n.oracle()?;
        ensure!(
            stage(&f, &ticket, &m)?.bytes() == receipt.bytes(),
            "same object"
        );
        ensure!(
            protect(&f, 50, 100, 120, &members(&[receipt]), &m)?.bytes() == protected.bytes(),
            "same protection"
        );
        ensure!(
            renew(&f, 60, 100, 140, &protected, &m)?.bytes() == extended.bytes(),
            "same completion"
        );
        ensure!(
            n.oracle()? == completed,
            "retry does not charge or create identity"
        );
        ensure!(
            get(&f, 10, &m)?.1 == payload(),
            "admitted bytes remain readable"
        );
        n.stop()?;
        let mut reopened = Proc::start(&f.root, 0, true)?;
        ensure!(
            reopened.oracle()? == completed,
            "reopen preserves partitions and counters"
        );
        ensure!(
            get(&f, 10, &m)?.1 == payload(),
            "reopened obligation readable"
        );
        reopened.stop()
    })
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S10_FIXED_PANIC")));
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
        ));
    }
    let begin = Instant::now();
    let m = Arc::new(Metrics::default());
    let result = std::panic::catch_unwind({
        let m = m.clone();
        move || -> TestResult {
            let root = PathBuf::from(
                std::env::var_os("PNDR_S10_PRIVATE_DIR").ok_or(Failure::Check("private root"))?,
            );
            mailbox::private_root(&root)?;
            let parent = root.join("suite-01");
            fs::create_dir(&parent)?;
            if args.len() == 2 && args[1] == "--s20-pressure" {
                s20_pressure(&parent, m)?;
            } else {
                ensure!(args.len() == 1, "known selector required");
                run(&parent, m)?;
            }
            let (b, a, f) = physical(&parent)?;
            println!("OBS physical apparent_bytes={b} allocated_bytes={a} files={f}");
            Ok(())
        }
    });
    accumulate(m.snapshot());
    let l = ledger().lock().unwrap();
    println!(
        "OBS processes fixtures={} starts={} reopens={} normal_exits={} intentional_signal9={} abnormal={}",
        l.fixtures, l.starts, l.reopens, l.normal, l.kills, l.abnormal
    );
    println!("OBS metrics {:?}", l.metrics);
    println!("OBS elapsed_ms {}", begin.elapsed().as_millis());
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("S10_FIXED_FAILURE {e:?}");
            10
        }
        Err(_) => 10,
    };
    drop(l);
    std::process::exit(code);
}
