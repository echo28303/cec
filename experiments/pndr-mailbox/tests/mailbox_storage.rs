//! Fixed S09 corpus. The worker includes the same normal library source; only
//! cfg(test) adds inherited-pipe barriers and stopped-fixture corruption access.
#[path = "../src/lib.rs"]
mod mailbox;
use mailbox::pndr_publication;
use mailbox::{
    Error, Metrics, Node, Stage, metric, protocol as p,
    store::{self, Corruption, Limits, Provisioned, Store},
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
    "T01.put_get",
    "T01.index_binding",
    "T01.normal_reopen",
    "T01.receipt_authentication",
    "T02.identical_put",
    "T02.lost_reply",
    "T02.changed_payload",
    "T02.changed_binding",
    "T03.invalid_capability",
    "T03.read_cannot_put",
    "T03.put_cannot_read",
    "T03.foreign_scope",
    "T04.oversize_before_body",
    "T04.truncated_request",
    "T04.trailing_or_version",
    "T04.kind_or_length",
    "T05.disconnect_ownership",
    "T05.absolute_deadline",
    "T05.quota_preserves_reads",
    "T05.concurrent_same_id",
    "T06.kill_before_batch",
    "T06.kill_after_sync",
    "T06.kill_after_ack",
    "T07.uncertain_before_write",
    "T07.uncertain_after_commit",
    "T07.missing_index",
    "T07.changed_object",
    "T07.missing_store_or_schema",
    "T08.reconstructed_accounting",
    "T08.provider_authority_boundary",
    "T08.safe_diagnostics",
    "T08.no_protection_upgrade",
];
static LEDGER: OnceLock<Mutex<Ledger>> = OnceLock::new();
#[derive(Default)]
struct Ledger {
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
fn worker(root: &Path, mode: u8) -> i32 {
    let metrics = Arc::new(Metrics::default());
    let out = Arc::new(Mutex::new(std::io::stdout()));
    let stop = Arc::new(AtomicBool::new(false));
    let release = Arc::new((Mutex::new(0u64), Condvar::new()));
    let mut node = match Node::open(root, metrics.clone()) {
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
        if (mode == 5 && stage == Stage::BeforeBatch) || (mode == 6 && stage == Stage::AfterSync) {
            return Err(Error::PersistenceUncertain);
        }
        let matches = (mode == 1 && stage == Stage::BeforeBatch)
            || (mode == 2 && stage == Stage::AfterSync)
            || (mode == 3 && stage == Stage::AfterAck)
            || (mode == 4 && stage == Stage::BeforeWork);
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
                b'a' => match oracle.test_oracle() {
                    Ok(a) => emit(&ctl_out, b'A', &a),
                    Err(e) => emit(&ctl_out, b'E', &[e as u64]),
                },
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
            ensure!(l.starts < 16, "node start limit");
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
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        let start = start_identity(child.id())?;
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
        ensure!(p.event()?.0 == b'R', "worker ready");
        Ok(p)
    }
    fn event(&mut self) -> TestResult<(u8, Vec<u64>)> {
        let tag = wait_pipe(&mut self.output, 1)?[0];
        let n = match tag {
            b'R' => 0,
            b'B' | b'E' => 1,
            b'M' | b'F' => metric::COUNT,
            b'A' => 6,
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
    fn oracle(&mut self) -> TestResult<[u64; 6]> {
        self.cmd(b'a')?;
        let e = self.event()?;
        ensure!(e.0 == b'A', "oracle event");
        e.1.try_into().map_err(|_| Failure::Check("oracle size"))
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
// A live /proc/<pid>/fd enumeration is not a snapshot: background database
// threads may close an entry before read_link. Stop every thread in this owned
// child for the complete census rather than accepting a missing descriptor.
struct StoppedChild<'a> {
    process: &'a mut Proc,
    deadline: Instant,
    resume_needed: bool,
}
impl<'a> StoppedChild<'a> {
    fn new(process: &'a mut Proc) -> TestResult<Self> {
        let pid = process.child.id();
        ensure!(
            start_identity(pid).map_err(|_| Failure::Check("census identity read"))?
                == process.start,
            "census owned child identity"
        );
        ensure!(
            process
                .child
                .try_wait()
                .map_err(|_| Failure::Check("census child status"))?
                .is_none(),
            "census child alive"
        );
        // Arm the guard immediately after SIGSTOP succeeds, before waiting
        // for its kernel acknowledgement. No exit status is consumed here.
        let mut stopped = Self {
            process,
            deadline: Instant::now() + Duration::from_secs(5),
            resume_needed: false,
        };
        ensure!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGSTOP) } == 0,
            "census stop signal"
        );
        stopped.resume_needed = true;
        loop {
            stopped.within_deadline()?;
            let mut info: libc::siginfo_t = unsafe { std::mem::zeroed() };
            let result = unsafe {
                libc::waitid(
                    libc::P_PID,
                    pid as libc::id_t,
                    &mut info,
                    libc::WSTOPPED | libc::WEXITED | libc::WNOHANG | libc::WNOWAIT,
                )
            };
            if result != 0 {
                if std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted {
                    continue;
                }
                return Err(Failure::Check("census kernel stop wait"));
            }
            if unsafe { info.si_pid() } != 0 {
                ensure!(
                    unsafe { info.si_pid() } == pid as libc::pid_t,
                    "census kernel child identity"
                );
                if matches!(
                    info.si_code,
                    libc::CLD_EXITED | libc::CLD_KILLED | libc::CLD_DUMPED
                ) {
                    // WNOWAIT keeps this terminal child owned and unreaped for
                    // the existing Child cleanup; a dead child needs no resume.
                    stopped.resume_needed = false;
                    return Err(Failure::Check("census child terminated before stop"));
                }
                ensure!(
                    unsafe { info.si_pid() } == pid as libc::pid_t
                        && info.si_code == libc::CLD_STOPPED
                        && unsafe { info.si_status() } == libc::SIGSTOP,
                    "census kernel group stop"
                );
                return Ok(stopped);
            }
            thread::sleep(Duration::from_millis(5));
        }
    }
    fn within_deadline(&self) -> TestResult {
        ensure!(Instant::now() < self.deadline, "census stop deadline");
        Ok(())
    }
    fn resume(&mut self) -> TestResult {
        if !self.resume_needed {
            return Ok(());
        }
        let pid = self.process.child.id();
        ensure!(
            start_identity(pid).map_err(|_| Failure::Check("census resume identity read"))?
                == self.process.start,
            "census resume owned identity"
        );
        ensure!(
            unsafe { libc::kill(pid as libc::pid_t, libc::SIGCONT) } == 0,
            "census resume signal"
        );
        self.resume_needed = false;
        Ok(())
    }
}
impl Drop for StoppedChild<'_> {
    fn drop(&mut self) {
        if self.resume_needed && self.resume().is_err() {
            // Existing Proc cleanup still owns, terminates and reaps the child.
            // Never include PID, paths, descriptor targets or process bytes.
            eprintln!("S09_CENSUS_RESUME_REFUSED");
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
    foreign_namespace: p::Capability,
}
impl Fixture {
    fn new(parent: &Path, name: &str, small: bool, metrics: Arc<Metrics>) -> TestResult<Self> {
        let root = parent.join(name);
        let network = random()?;
        let namespace = random()?;
        let mut grants = Vec::new();
        for (i, right) in [(1, 1), (2, 1), (3, 2)] {
            let mut id = [i; 32];
            if i == 1 {
                id[..27].copy_from_slice(b"S09_PRIVATE_BEARER_SENTINEL");
            }
            grants.push(p::Grant {
                capacity: p::Capacity::Legacy,
                namespace,
                id,
                right,
                max_object: if small { 512 } else { 65536 },
                max_bytes: if small { 512 } else { 1048576 },
                max_objects: if small { 1 } else { 64 },
                generation: 1,
            });
        }
        let setup = Store::provision(
            &root,
            network,
            namespace,
            if small {
                Limits {
                    objects: 1,
                    bytes: 512,
                }
            } else {
                Limits::default()
            },
            grants,
            metrics.clone(),
        )?;
        let s = Store::open(&root, metrics)?;
        let mut other = setup.capabilities[0].grant().clone();
        other.namespace = random()?;
        let foreign_namespace = s.test_capability(other)?;
        drop(s);
        Ok(Self {
            root,
            setup,
            foreign_namespace,
        })
    }
    fn put(&self) -> &p::Capability {
        &self.setup.capabilities[0]
    }
    fn put2(&self) -> &p::Capability {
        &self.setup.capabilities[1]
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
    s.set_read_timeout(Some(Duration::from_secs(3)))?;
    s.set_write_timeout(Some(Duration::from_secs(3)))?;
    Ok(s)
}
fn receive(s: &mut UnixStream) -> TestResult<Vec<u8>> {
    let mut prefix = [0; 4];
    s.read_exact(&mut prefix)?;
    let n = u32::from_be_bytes(prefix) as usize;
    ensure!(
        n <= p::MAX_RESPONSE && n >= p::RESPONSE_FIXED,
        "response allocation bound"
    );
    let mut out = prefix.to_vec();
    out.resize(n + 4, 0);
    s.read_exact(&mut out[4..])?;
    Ok(out)
}
fn exchange(f: &Fixture, raw: &[u8]) -> TestResult<Vec<u8>> {
    let mut s = connect(f)?;
    s.write_all(raw)?;
    receive(&mut s)
}
fn put(f: &Fixture, request: u8, object: u8, bytes: &[u8], m: &Metrics) -> TestResult<p::Receipt> {
    let cap = f.put();
    let raw = p::request(1, cap, [request; 32], [object; 32], bytes)?;
    let out = exchange(f, &raw)?;
    Ok(p::verify_put(
        &out,
        cap,
        &[request; 32],
        &[object; 32],
        bytes,
        &f.setup.pin,
        m,
    )?)
}
fn get(f: &Fixture, object: u8, m: &Metrics) -> TestResult<(p::Receipt, Vec<u8>)> {
    let raw = p::request(2, f.read(), [250; 32], [object; 32], &[])?;
    let out = exchange(f, &raw)?;
    Ok(p::verify_get(
        &out,
        &[250; 32],
        &f.setup.namespace,
        &[object; 32],
        &f.setup.pin,
        m,
    )?)
}
fn status(raw: &[u8], expected: Error) -> TestResult {
    ensure!(
        raw.len() == 47 && &raw[4..13] == b"PNDRS09R\x01" && raw[14] == expected as u8,
        "exact refusal class without receipt"
    );
    Ok(())
}
fn reject(f: &Fixture, raw: &[u8], expected: Error) -> TestResult {
    status(&exchange(f, raw)?, expected)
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
fn snapshot_stopped(f: &Fixture, m: Arc<Metrics>) -> TestResult<[u64; 6]> {
    Ok(Store::open(&f.root, m)?.test_oracle()?)
}
fn run(parent: &Path, m: Arc<Metrics>) -> TestResult {
    let mut main = None;
    let mut proc = None;
    let mut first = None;
    let mut payload = Zeroizing::new(b"S09_SYNTHETIC_OPAQUE_SENTINEL".to_vec());
    payload.extend_from_slice(&random()?);
    case(CASES[0], || {
        let f = Fixture::new(parent, "main", false, m.clone())?;
        let mut n = Proc::start(&f.root, 0, false)?;
        let receipt = put(&f, 10, 11, &payload, &m)?;
        let (read, bytes) = get(&f, 11, &m)?;
        ensure!(
            bytes == *payload && read.bytes() == receipt.bytes(),
            "exact PUT GET"
        );
        let metrics = n.metrics()?;
        ensure!(
            metrics[metric::SYNC_BATCH] == 1 && metrics[metric::READBACK] >= 2,
            "sync batch and database readback calls"
        );
        first = Some(receipt);
        main = Some(f);
        proc = Some(n);
        Ok(())
    })?;
    let f = main.as_ref().unwrap();
    let original = first.as_ref().unwrap();
    case(CASES[1], || {
        let a = proc.as_mut().unwrap().oracle()?;
        ensure!(
            a == [1, 1, 1, 1, 1, payload.len() as u64],
            "object index retry quota sequence binding"
        );
        Ok(())
    })?;
    case(CASES[2], || {
        proc.as_mut().unwrap().stop()?;
        proc = Some(Proc::start(&f.root, 0, true)?);
        let (r, b) = get(f, 11, &m)?;
        ensure!(
            r.bytes() == original.bytes() && b == *payload,
            "normal reopen same identity receipt bytes"
        );
        Ok(())
    })?;
    case(CASES[3], || {
        p::Receipt::verify(
            original.bytes(),
            &f.setup.pin,
            &f.setup.namespace,
            &[11; 32],
            &m,
        )?;
        let mut changed = original.bytes().to_vec();
        changed[206] ^= 1;
        ensure!(
            p::Receipt::verify(&changed, &f.setup.pin, &f.setup.namespace, &[11; 32], &m).is_err(),
            "changed digest refused"
        );
        let foreign = Fixture::new(parent, "foreign", false, m.clone())?;
        ensure!(
            p::Receipt::verify(
                original.bytes(),
                &foreign.setup.pin,
                &f.setup.namespace,
                &[11; 32],
                &m
            )
            .is_err(),
            "foreign pin refused"
        );
        ensure!(
            p::Receipt::verify(original.bytes(), &f.setup.pin, &[99; 32], &[11; 32], &m).is_err(),
            "changed namespace refused"
        );
        let request = p::request(1, f.put(), [10; 32], [11; 32], &payload)?;
        let mut reply = exchange(f, &request)?;
        reply[15..47].fill(12);
        ensure!(
            p::verify_put(
                &reply,
                f.put(),
                &[12; 32],
                &[11; 32],
                &payload,
                &f.setup.pin,
                &m
            )
            .is_err(),
            "unsigned query cannot substitute signed PUT request"
        );
        Ok(())
    })?;
    case(CASES[4], || {
        let before = proc.as_mut().unwrap().oracle()?;
        let r = put(f, 10, 11, &payload, &m)?;
        ensure!(
            r.bytes() == original.bytes() && proc.as_mut().unwrap().oracle()? == before,
            "exact retry no accounting or sequence charge"
        );
        Ok(())
    })?;
    case(CASES[5], || {
        let before = proc.as_mut().unwrap().oracle()?;
        let raw = p::request(1, f.put(), [20; 32], [21; 32], &payload)?;
        drop(exchange(f, &raw)?);
        let committed = proc.as_mut().unwrap().oracle()?;
        ensure!(committed[0] == before[0] + 1, "lost reply committed once");
        let r = put(f, 20, 21, &payload, &m)?;
        let (g, b) = get(f, 21, &m)?;
        ensure!(
            r.bytes() == g.bytes()
                && b == *payload
                && r.fields().sequence == before[3] + 1
                && proc.as_mut().unwrap().oracle()? == committed,
            "lost reply same original association"
        );
        Ok(())
    })?;
    case(CASES[6], || {
        let before = proc.as_mut().unwrap().oracle()?;
        let mut different = payload.to_vec();
        different[0] ^= 1;
        reject(
            f,
            &p::request(1, f.put(), [10; 32], [11; 32], &different)?,
            Error::ImmutableConflict,
        )?;
        ensure!(
            get(f, 11, &m)?.1 == *payload && proc.as_mut().unwrap().oracle()? == before,
            "changed payload preserved original"
        );
        Ok(())
    })?;
    case(CASES[7], || {
        let before = proc.as_mut().unwrap().oracle()?;
        reject(
            f,
            &p::request(1, f.put(), [10; 32], [31; 32], &payload)?,
            Error::ImmutableConflict,
        )?;
        reject(
            f,
            &p::request(1, f.put2(), [30; 32], [11; 32], &payload)?,
            Error::ImmutableConflict,
        )?;
        ensure!(
            proc.as_mut().unwrap().oracle()? == before,
            "binding changes refused"
        );
        Ok(())
    })?;
    case(CASES[8], || {
        proc.as_mut().unwrap().wait_idle()?;
        let before = proc.as_mut().unwrap().metrics()?;
        // A truncated fixed capability/header is structurally invalid, not a timeout denial.
        reject(f, &303u32.to_be_bytes(), Error::Invalid)?;
        let mut changed = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        changed[4 + 10 + 225] ^= 1;
        reject(f, &changed, Error::Denied)?;
        proc.as_mut().unwrap().wait_idle()?;
        let after = proc.as_mut().unwrap().metrics()?;
        ensure!(
            after[metric::LOOKUP] == before[metric::LOOKUP]
                && after[metric::BODY_ALLOCS] == before[metric::BODY_ALLOCS],
            "invalid capabilities no object lookup or body allocation"
        );
        ensure!(
            put(f, 10, 11, &payload, &m)?.bytes() == original.bytes(),
            "authorized positive control"
        );
        Ok(())
    })?;
    case(CASES[9], || {
        let before = proc.as_mut().unwrap().oracle()?;
        reject(
            f,
            &p::request(1, f.read(), [40; 32], [41; 32], &payload)?,
            Error::Denied,
        )?;
        ensure!(
            proc.as_mut().unwrap().oracle()? == before,
            "READ cannot allocate PUT"
        );
        Ok(())
    })?;
    case(CASES[10], || {
        reject(
            f,
            &p::request(2, f.put(), [40; 32], [11; 32], &[])?,
            Error::Denied,
        )?;
        Ok(())
    })?;
    case(CASES[11], || {
        let foreign_root = parent.join("foreign");
        let foreign_store = Store::open(&foreign_root, m.clone())?;
        let mut foreign_grant = f.put().grant().clone();
        foreign_grant.namespace = random()?;
        let foreign_cap = foreign_store.test_capability(foreign_grant)?;
        drop(foreign_store);
        let before = proc.as_mut().unwrap().metrics()?;
        reject(
            f,
            &p::request(1, &foreign_cap, [40; 32], [41; 32], &payload)?,
            Error::Denied,
        )?;
        reject(
            f,
            &p::request(1, &f.foreign_namespace, [40; 32], [41; 32], &payload)?,
            Error::Denied,
        )?;
        proc.as_mut().unwrap().wait_idle()?;
        let after = proc.as_mut().unwrap().metrics()?;
        ensure!(
            after[metric::LOOKUP] == before[metric::LOOKUP]
                && after[metric::BODY_ALLOCS] == before[metric::BODY_ALLOCS],
            "foreign signature never installs authorization"
        );
        Ok(())
    })?;
    case(CASES[12], || {
        proc.as_mut().unwrap().wait_idle()?;
        let before = proc.as_mut().unwrap().metrics()?;
        reject(
            f,
            &((p::MAX_REQUEST + 1) as u32).to_be_bytes(),
            Error::Invalid,
        )?;
        let mut header = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        header.truncate(4 + p::REQUEST_FIXED);
        header[..4].copy_from_slice(&(p::MAX_REQUEST as u32).to_be_bytes());
        header[304..308].copy_from_slice(&65537u32.to_be_bytes());
        reject(f, &header, Error::Invalid)?;
        proc.as_mut().unwrap().wait_idle()?;
        let after = proc.as_mut().unwrap().metrics()?;
        ensure!(
            after[metric::BODY_ALLOCS] == before[metric::BODY_ALLOCS]
                && after[metric::LOOKUP] == before[metric::LOOKUP],
            "oversize fixed input refusal before allocation"
        );
        Ok(())
    })?;
    case(CASES[13], || {
        let before = proc.as_mut().unwrap().oracle()?;
        let raw = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        let mut client = connect(f)?;
        client.write_all(&raw[..4 + p::REQUEST_FIXED + 3])?;
        client.shutdown(std::net::Shutdown::Write)?;
        status(&receive(&mut client)?, Error::Invalid)?;
        proc.as_mut().unwrap().wait_idle()?;
        ensure!(
            proc.as_mut().unwrap().oracle()? == before,
            "truncated body no partial association"
        );
        Ok(())
    })?;
    case(CASES[14], || {
        let mut trailing = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        trailing.push(0);
        let len = (trailing.len() - 4) as u32;
        trailing[..4].copy_from_slice(&len.to_be_bytes());
        reject(f, &trailing, Error::Invalid)?;
        let mut version = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        version[12] = 2;
        reject(f, &version, Error::Invalid)?;
        Ok(())
    })?;
    case(CASES[15], || {
        let mut kind = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        kind[13] = 99;
        reject(f, &kind, Error::Invalid)?;
        let mut length = p::request(1, f.put(), [40; 32], [41; 32], &payload)?;
        length[304..308].copy_from_slice(&u32::MAX.to_be_bytes());
        reject(f, &length, Error::Invalid)?;
        Ok(())
    })?;
    case(CASES[16], || {
        proc.as_mut().unwrap().stop()?;
        proc = Some(Proc::start(&f.root, 4, true)?);
        let mut a = connect(f)?;
        a.write_all(&p::request(1, f.put(), [50; 32], [51; 32], &payload)?)?;
        proc.as_mut().unwrap().stage(Stage::BeforeWork)?;
        let mut b = connect(f)?;
        b.write_all(&p::request(1, f.put(), [52; 32], [53; 32], &payload)?)?;
        proc.as_mut().unwrap().stage(Stage::BeforeWork)?;
        drop(a);
        let held = proc.as_mut().unwrap().metrics()?;
        ensure!(
            held[metric::ACTIVE] == 2 && held[metric::BODY_LIVE] == 2 * payload.len() as u64,
            "disconnect retains native work reservation"
        );
        let mut third = connect(f)?;
        status(&receive(&mut third)?, Error::Busy)?;
        let refused = proc.as_mut().unwrap().metrics()?;
        ensure!(
            refused[metric::ACTIVE] == 2
                && refused[metric::REFUSED_SLOTS] == held[metric::REFUSED_SLOTS] + 1,
            "third slot refused without spawning"
        );
        proc.as_mut().unwrap().cmd(b'r')?;
        proc.as_mut().unwrap().cmd(b'r')?;
        p::verify_put(
            &receive(&mut b)?,
            f.put(),
            &[52; 32],
            &[53; 32],
            &payload,
            &f.setup.pin,
            &m,
        )?;
        proc.as_mut().unwrap().wait_idle()?;
        ensure!(
            get(f, 51, &m)?.1 == *payload && get(f, 53, &m)?.1 == *payload,
            "both disconnected and connected work complete"
        );
        Ok(())
    })?;
    case(CASES[17], || {
        let before = proc.as_mut().unwrap().oracle()?;
        let mut client = connect(f)?;
        let prefix = 304u32.to_be_bytes();
        let began = Instant::now();
        client.write_all(&prefix[..1])?;
        thread::sleep(Duration::from_millis(600));
        client.write_all(&prefix[1..2])?;
        thread::sleep(Duration::from_millis(600));
        client.write_all(&prefix[2..3])?;
        let _ = receive(&mut client);
        let elapsed = began.elapsed();
        ensure!(
            elapsed >= Duration::from_millis(1800) && elapsed < Duration::from_millis(2800),
            "absolute deadline rather than sliding per-read timeout"
        );
        proc.as_mut().unwrap().wait_idle()?;
        ensure!(
            proc.as_mut().unwrap().metrics()?[metric::DEADLINE] >= 1
                && proc.as_mut().unwrap().oracle()? == before
                && get(f, 11, &m)?.1 == *payload,
            "deadline releases and retains committed state"
        );
        println!("OBS deadline_ms {}", elapsed.as_millis());
        Ok(())
    })?;
    case(CASES[18], || {
        let quota = Fixture::new(parent, "quota", true, m.clone())?;
        let mut n = Proc::start(&quota.root, 0, false)?;
        let first = put(&quota, 10, 11, &payload, &m)?;
        let before = n.oracle()?;
        reject(
            &quota,
            &p::request(1, quota.put(), [12; 32], [13; 32], &payload)?,
            Error::Busy,
        )?;
        ensure!(
            put(&quota, 10, 11, &payload, &m)?.bytes() == first.bytes()
                && get(&quota, 11, &m)?.1 == *payload
                && n.oracle()? == before,
            "quota preserves retry and reads without double charge"
        );
        n.stop()?;
        Ok(())
    })?;
    case(CASES[19], || {
        proc.as_mut().unwrap().wait_idle()?;
        let before = proc.as_mut().unwrap().oracle()?;
        let mut other = payload.to_vec();
        other[0] ^= 1;
        let a = p::request(1, f.put(), [60; 32], [61; 32], &payload)?;
        let b = p::request(1, f.put(), [60; 32], [61; 32], &other)?;
        let socket = f.socket();
        let gate = Arc::new(std::sync::Barrier::new(3));
        let mut handles = Vec::new();
        for raw in [a, b] {
            let socket = socket.clone();
            let gate = gate.clone();
            handles.push(thread::spawn(move || -> TestResult<Vec<u8>> {
                let mut c = UnixStream::connect(socket)?;
                c.set_read_timeout(Some(Duration::from_secs(3)))?;
                gate.wait();
                c.write_all(&raw)?;
                receive(&mut c)
            }));
        }
        gate.wait();
        let mut replies = Vec::new();
        for h in handles {
            replies.push(
                h.join()
                    .map_err(|_| Failure::Check("race thread panic"))??,
            );
        }
        ensure!(
            replies.iter().filter(|r| r[14] == 0).count() == 1,
            "exactly one race winner"
        );
        for r in &replies {
            if r[14] != 0 {
                status(r, Error::ImmutableConflict)?;
            }
        }
        let (winner, bytes) = get(f, 61, &m)?;
        ensure!(
            bytes == *payload || bytes == other,
            "actual winner belongs to submitted pair"
        );
        let success = replies.iter().find(|r| r[14] == 0).unwrap();
        let verified = p::verify_put(
            success,
            f.put(),
            &[60; 32],
            &[61; 32],
            &bytes,
            &f.setup.pin,
            &m,
        )?;
        ensure!(
            verified.bytes() == winner.bytes()
                && proc.as_mut().unwrap().oracle()?[0] == before[0] + 1,
            "one race association charge"
        );
        proc.as_mut().unwrap().stop()?;
        Ok(())
    })?;
    for (index, mode, stage) in [
        (20, 1, Stage::BeforeBatch),
        (21, 2, Stage::AfterSync),
        (22, 3, Stage::AfterAck),
    ] {
        case(CASES[index], || {
            let crash = Fixture::new(parent, &format!("kill{mode}"), false, m.clone())?;
            let mut n = Proc::start(&crash.root, mode, false)?;
            let mut client = connect(&crash)?;
            client.write_all(&p::request(1, crash.put(), [10; 32], [11; 32], &payload)?)?;
            let before_ack = if mode == 3 {
                Some(p::verify_put(
                    &receive(&mut client)?,
                    crash.put(),
                    &[10; 32],
                    &[11; 32],
                    &payload,
                    &crash.setup.pin,
                    &m,
                )?)
            } else {
                None
            };
            n.stage(stage)?;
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
                    "no ACK bytes before crash stage"
                );
            }
            n.kill_expected()?;
            drop(client);
            let snapshot = snapshot_stopped(&crash, m.clone())?;
            ensure!(
                snapshot[0] == if mode == 1 { 0 } else { 1 },
                "crash expected atomic survival"
            );
            let saved = if mode == 1 {
                None
            } else {
                Some(
                    Store::open(&crash.root, m.clone())?
                        .get(crash.read(), [11; 32])?
                        .0,
                )
            };
            let mut reopened = Proc::start(&crash.root, 0, true)?;
            let retry = put(&crash, 10, 11, &payload, &m)?;
            ensure!(
                reopened.oracle()? == [1, 1, 1, 1, 1, payload.len() as u64],
                "crash retry exactly once"
            );
            if let Some(saved) = saved {
                ensure!(
                    saved.bytes() == retry.bytes(),
                    "postcrash same persisted receipt"
                );
            }
            if let Some(ack) = before_ack {
                ensure!(ack.bytes() == retry.bytes(), "ACK survives SIGKILL");
            }
            ensure!(
                get(&crash, 11, &m)?.1 == *payload,
                "crash reopened exact bytes"
            );
            reopened.stop()?;
            Ok(())
        })?;
    }
    for (index, mode) in [(23, 5), (24, 6)] {
        case(CASES[index], || {
            let uncertain = Fixture::new(parent, &format!("uncertain{mode}"), false, m.clone())?;
            let mut n = Proc::start(&uncertain.root, mode, false)?;
            reject(
                &uncertain,
                &p::request(1, uncertain.put(), [10; 32], [11; 32], &payload)?,
                Error::PersistenceUncertain,
            )?;
            reject(
                &uncertain,
                &p::request(2, uncertain.read(), [12; 32], [11; 32], &[])?,
                Error::StorageUnavailable,
            )?;
            n.stop()?;
            let before = snapshot_stopped(&uncertain, m.clone())?;
            ensure!(
                before[0] == if mode == 5 { 0 } else { 1 },
                "adapter uncertainty does not infer absence or success"
            );
            let saved = if mode == 6 {
                Some(
                    Store::open(&uncertain.root, m.clone())?
                        .get(uncertain.read(), [11; 32])?
                        .0,
                )
            } else {
                None
            };
            let mut reopened = Proc::start(&uncertain.root, 0, true)?;
            let retry = put(&uncertain, 10, 11, &payload, &m)?;
            ensure!(
                reopened.oracle()? == [1, 1, 1, 1, 1, payload.len() as u64],
                "uncertain reconciliation one association"
            );
            if let Some(saved) = saved {
                ensure!(
                    saved.bytes() == retry.bytes(),
                    "uncertain committed exact saved receipt"
                );
            }
            reopened.stop()?;
            Ok(())
        })?;
    }
    for (index, name, corruption) in [
        (25, "missing-index", Corruption::MissingIndex([11; 32])),
        (26, "changed-object", Corruption::ChangedObject([11; 32])),
    ] {
        case(CASES[index], || {
            let fixture = Fixture::new(parent, name, false, m.clone())?;
            let s = Store::open(&fixture.root, m.clone())?;
            s.put(fixture.put(), [10; 32], [11; 32], &payload)?;
            drop(s);
            store::corrupt_stopped(&fixture.root, &fixture.setup.namespace, corruption)?;
            ensure!(
                matches!(
                    Store::open(&fixture.root, m.clone()),
                    Err(Error::IntegrityFailure)
                ),
                "logical corruption refuses without repair"
            );
            Ok(())
        })?;
    }
    case(CASES[27], || {
        let missing = Fixture::new(parent, "missing-store", false, m.clone())?;
        let before = mailbox::private_read(&missing.root, "seed", 32)?;
        fs::rename(missing.root.join("db"), missing.root.join("db-retained"))?;
        ensure!(
            Store::open(&missing.root, m.clone()).is_err() && !missing.root.join("db").exists(),
            "missing database never recreated"
        );
        ensure!(
            *mailbox::private_read(&missing.root, "seed", 32)? == *before,
            "missing database never replaces signing identity"
        );
        let schema = Fixture::new(parent, "missing-schema", false, m.clone())?;
        store::corrupt_stopped(
            &schema.root,
            &schema.setup.namespace,
            Corruption::MissingSchema,
        )?;
        ensure!(
            matches!(
                Store::open(&schema.root, m.clone()),
                Err(Error::IntegrityFailure)
            ),
            "missing schema never initialized"
        );
        Ok(())
    })?;
    case(CASES[28], || {
        let accounting = Fixture::new(parent, "accounting", false, m.clone())?;
        let s = Store::open(&accounting.root, m.clone())?;
        s.put(accounting.put(), [10; 32], [11; 32], &payload)?;
        s.put(accounting.put2(), [12; 32], [13; 32], &payload)?;
        drop(s);
        ensure!(
            snapshot_stopped(&accounting, m.clone())? == [2, 2, 2, 2, 2, 2 * payload.len() as u64],
            "startup independently reconstructed exact accounting"
        );
        store::corrupt_stopped(
            &accounting.root,
            &accounting.setup.namespace,
            Corruption::BadCount,
        )?;
        ensure!(
            matches!(
                Store::open(&accounting.root, m.clone()),
                Err(Error::IntegrityFailure)
            ),
            "inconsistent counter refuses instead of resetting"
        );
        Ok(())
    })?;
    case(CASES[29], || {
        proc = Some(Proc::start(&f.root, 0, true)?);
        let pid = proc.as_ref().unwrap().child.id();
        let mut stopped = StoppedChild::new(proc.as_mut().unwrap())?;
        stopped.within_deadline()?;
        ensure!(
            fs::read(format!("/proc/{pid}/environ"))?.is_empty(),
            "worker empty environment"
        );
        stopped.within_deadline()?;
        let args = fs::read(format!("/proc/{pid}/cmdline"))?;
        let expected = std::env::current_exe()?;
        let fields: Vec<_> = args.split(|x| *x == 0).filter(|x| !x.is_empty()).collect();
        use std::os::unix::ffi::OsStrExt;
        ensure!(
            fields.len() == 4
                && fields[0] == expected.as_os_str().as_bytes()
                && fields[1] == b"__node"
                && fields[2] == f.root.as_os_str().as_bytes()
                && fields[3] == b"0",
            "worker receives only owned root and test mode"
        );
        stopped.within_deadline()?;
        for fd in fs::read_dir(format!("/proc/{pid}/fd"))? {
            stopped.within_deadline()?;
            let target = fs::read_link(fd?.path())?;
            let value = target.to_string_lossy();
            ensure!(
                target.starts_with(&f.root)
                    || value.starts_with("pipe:[")
                    || value.starts_with("socket:[")
                    || value.starts_with("anon_inode:"),
                "worker descriptor authority allowlist"
            );
        }
        stopped.within_deadline()?;
        stopped.resume()?;
        drop(stopped);
        let link = parent.join("symlink-root");
        std::os::unix::fs::symlink(&f.root, &link)?;
        ensure!(
            matches!(Store::open(&link, m.clone()), Err(Error::Denied)),
            "symlink private root rejected before database open"
        );
        Ok(())
    })?;
    case(CASES[30], || {
        let sentinels: [&[u8]; 2] = [
            b"S09_SYNTHETIC_OPAQUE_SENTINEL",
            b"S09_PRIVATE_BEARER_SENTINEL",
        ];
        for directory in fs::read_dir(parent)? {
            let path = directory?.path();
            if fs::symlink_metadata(&path)?.file_type().is_symlink() || !path.is_dir() {
                continue;
            }
            for file in fs::read_dir(&path)? {
                let file = file?.path();
                if matches!(
                    file.extension().and_then(|x| x.to_str()),
                    Some("stdout" | "stderr")
                ) {
                    let raw = fs::read(&file)?;
                    ensure!(raw.len() <= 16384, "bounded worker diagnostics");
                    for sentinel in sentinels {
                        ensure!(
                            !raw.windows(sentinel.len()).any(|w| w == sentinel),
                            "sentinel absent from service diagnostics"
                        );
                    }
                    for cap in &f.setup.capabilities {
                        ensure!(
                            !raw.windows(cap.bytes().len()).any(|w| w == cap.bytes()),
                            "bearer absent from service diagnostics"
                        );
                    }
                }
            }
        }
        let projection = format!(
            "S09 fixed cases={} worker_starts={} LOCAL_STORED_ONLY",
            CASES.len(),
            ledger().lock().unwrap().starts
        );
        for sentinel in sentinels {
            ensure!(
                !projection
                    .as_bytes()
                    .windows(sentinel.len())
                    .any(|w| w == sentinel),
                "safe public projection"
            );
        }
        Ok(())
    })?;
    case(CASES[31], || {
        let before = proc.as_mut().unwrap().oracle()?;
        for op in [3, 4, 5, 6] {
            let raw = p::request(op, f.put(), [80; 32], [81; 32], &payload)?;
            reject(f, &raw, Error::Invalid)?;
        }
        let (r, bytes) = get(f, 11, &m)?;
        ensure!(
            r.bytes()[9] == 1
                && r.bytes() == original.bytes()
                && bytes == *payload
                && proc.as_mut().unwrap().oracle()? == before,
            "no protection upgrade or lifecycle mutation"
        );
        proc.as_mut().unwrap().stop()?;
        Ok(())
    })?;
    ensure!(
        {
            let l = ledger().lock().unwrap();
            l.starts <= 16 && l.kills == 3
        },
        "fixed process and intentional kill inventory"
    );
    Ok(())
}
fn physical(root: &Path) -> TestResult<(u64, u64)> {
    let mut bytes = 0;
    let mut files = 0;
    for entry in fs::read_dir(root)? {
        let path = entry?.path();
        let meta = fs::symlink_metadata(&path)?;
        if meta.file_type().is_symlink() {
            continue;
        }
        if meta.is_dir() {
            let (b, f) = physical(&path)?;
            bytes += b;
            files += f;
        } else {
            bytes += meta.len();
            files += 1;
        }
    }
    Ok((bytes, files))
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S09_FIXED_PANIC")));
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
        let code = worker(
            Path::new(&args[2]),
            args[3].to_str().and_then(|s| s.parse().ok()).unwrap_or(255),
        );
        std::process::exit(code);
    }
    let begin = Instant::now();
    let m = Arc::new(Metrics::default());
    let result = std::panic::catch_unwind({
        let m = m.clone();
        move || -> TestResult {
            let root = PathBuf::from(
                std::env::var_os("PNDR_S09_PRIVATE_DIR")
                    .ok_or(Failure::Check("private evidence root"))?,
            );
            mailbox::private_root(&root)?;
            let parent = root.join("suite-01");
            fs::create_dir(&parent)?;
            run(&parent, m)?;
            let (bytes, files) = physical(&parent)?;
            println!("OBS physical_bytes {bytes} files {files}");
            Ok(())
        }
    });
    accumulate(m.snapshot());
    let l = ledger().lock().unwrap();
    println!(
        "OBS processes starts={} reopens={} normal_exits={} intentional_signal9={} abnormal={}",
        l.starts, l.reopens, l.normal, l.kills, l.abnormal
    );
    println!("OBS metrics {:?}", l.metrics);
    println!("OBS elapsed_ms {}", begin.elapsed().as_millis());
    let code = match result {
        Ok(Ok(())) => 0,
        Ok(Err(e)) => {
            eprintln!("S09_FIXED_FAILURE {e:?}");
            10
        }
        Err(_) => 10,
    };
    drop(l);
    std::process::exit(code);
}
