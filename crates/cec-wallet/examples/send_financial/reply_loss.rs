//! Explicit disposable same-process transport fault: forward unchanged authorized
//! bytes, read the real actor reply, drop that one reply, then serve all lookups.
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::Shutdown,
    os::unix::{
        fs::{OpenOptionsExt, PermissionsExt},
        net::{UnixListener, UnixStream},
    },
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicUsize, Ordering},
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
pub struct ReplyLoss {
    stop: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    pub dropped: Arc<AtomicBool>,
    counts: Arc<FinancialDispatches>,
    forwarded: Arc<FinancialDispatches>,
    observations: Arc<AtomicUsize>,
    observation_hold: Arc<Mutex<Option<ObservationHold>>>,
    target: Arc<LossTarget>,
    paths: Vec<(PathBuf, cec_core::local_socket::PinnedSocketPath)>,
}
struct ObservationHold {
    reached: SyncSender<()>,
    resume: Receiver<()>,
}

#[derive(Default)]
struct FinancialDispatches {
    confirm: AtomicUsize,
    reserve: AtomicUsize,
    contribute: AtomicUsize,
    continue_original: AtomicUsize,
}

impl FinancialDispatches {
    fn for_command(&self, typed: &Value) -> Option<&AtomicUsize> {
        match typed["command"].as_str() {
            Some("contact_payment") => match typed["operation"]["operation"].as_str() {
                Some("confirm") => Some(&self.confirm),
                Some("reserve") => Some(&self.reserve),
                Some("contribute") => Some(&self.contribute),
                Some("continue") => Some(&self.continue_original),
                _ => None,
            },
            Some("recovered_operation_continue") => Some(&self.continue_original),
            _ => None,
        }
    }
}

enum LossTarget {
    FirstAccepted,
    Exact(Mutex<Option<String>>),
    Contribution(Mutex<Option<String>>),
    ObserveOnly,
}

fn read(stream: &mut UnixStream) -> Vec<u8> {
    let mut len = [0; 4];
    stream.read_exact(&mut len).unwrap();
    let n = u32::from_be_bytes(len) as usize;
    assert!((1..=4 * 1024 * 1024).contains(&n));
    let mut raw = vec![0; n];
    stream.read_exact(&mut raw).unwrap();
    let mut eof = [0];
    assert_eq!(stream.read(&mut eof).unwrap(), 0);
    raw
}
fn write(stream: &mut UnixStream, raw: &[u8]) -> std::io::Result<()> {
    stream.write_all(&(raw.len() as u32).to_be_bytes())?;
    stream.write_all(raw)?;
    stream.shutdown(Shutdown::Write)
}
impl ReplyLoss {
    pub fn start(path: &Path, actor: &Path, receipt: &Path) -> Self {
        Self::with_target(path, actor, receipt, LossTarget::FirstAccepted)
    }

    pub fn exact(path: &Path, actor: &Path, receipt: &Path) -> Self {
        Self::with_target(path, actor, receipt, LossTarget::Exact(Mutex::new(None)))
    }

    pub fn contribution(path: &Path, actor: &Path, receipt: &Path) -> Self {
        Self::with_target(
            path,
            actor,
            receipt,
            LossTarget::Contribution(Mutex::new(None)),
        )
    }

    pub fn observe_only(path: &Path, actor: &Path, receipt: &Path) -> Self {
        Self::with_target(path, actor, receipt, LossTarget::ObserveOnly)
    }

    pub fn withhold_once(&self, original_id: &str) {
        let selected = match self.target.as_ref() {
            LossTarget::Exact(selected) | LossTarget::Contribution(selected) => selected,
            _ => panic!("reply withholding requires the exact-target proxy"),
        };
        assert_eq!(original_id.len(), 32);
        assert!(
            selected
                .lock()
                .unwrap()
                .replace(original_id.to_owned())
                .is_none()
        );
    }

    pub fn financial_dispatches(&self) -> [usize; 3] {
        [
            self.counts.confirm.load(Ordering::Acquire),
            self.counts.reserve.load(Ordering::Acquire),
            self.counts.continue_original.load(Ordering::Acquire),
        ]
    }

    pub fn contribution_dispatches(&self) -> usize {
        self.counts.contribute.load(Ordering::Acquire)
    }

    pub fn forwarded_financial(&self) -> [usize; 4] {
        [
            self.forwarded.confirm.load(Ordering::Acquire),
            self.forwarded.reserve.load(Ordering::Acquire),
            self.forwarded.contribute.load(Ordering::Acquire),
            self.forwarded.continue_original.load(Ordering::Acquire),
        ]
    }

    pub fn observation_forwards(&self) -> usize {
        self.observations.load(Ordering::Acquire)
    }

    pub fn hold_next_observation(&self) -> (Receiver<()>, SyncSender<()>) {
        let (reached, response) = sync_channel(1);
        let (release, resume) = sync_channel(1);
        assert!(
            self.observation_hold
                .lock()
                .unwrap()
                .replace(ObservationHold { reached, resume })
                .is_none()
        );
        (response, release)
    }

    fn with_target(path: &Path, actor: &Path, receipt: &Path, target: LossTarget) -> Self {
        let stop = Arc::new(AtomicBool::new(false));
        let dropped = Arc::new(AtomicBool::new(false));
        let counts = Arc::new(FinancialDispatches::default());
        let forwarded = Arc::new(FinancialDispatches::default());
        let observations = Arc::new(AtomicUsize::new(0));
        let observation_hold = Arc::new(Mutex::new(None::<ObservationHold>));
        let target = Arc::new(target);
        let mut threads = Vec::new();
        let mut paths = Vec::new();
        for control in [false, true] {
            let suffix = |path: &Path| {
                let mut name = path.as_os_str().to_os_string();
                if control {
                    name.push(".control");
                }
                PathBuf::from(name)
            };
            let path = suffix(path);
            let actor = suffix(actor);
            assert!(!path.exists());
            let address = cec_core::local_socket::PinnedSocketPath::new(&path).unwrap();
            address.check_current().unwrap();
            let listener = UnixListener::bind(address.kernel_path()).unwrap();
            address.check_current().unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
            listener.set_nonblocking(true).unwrap();
            let s = stop.clone();
            let d = dropped.clone();
            let counts = counts.clone();
            let forwarded = forwarded.clone();
            let observations = observations.clone();
            let observation_hold = observation_hold.clone();
            let target = target.clone();
            let actor = cec_core::local_socket::PinnedSocketPath::new(&actor).unwrap();
            let receipt = receipt.to_owned();
            let thread = thread::spawn(move || {
                while !s.load(Ordering::Acquire) {
                    let (mut peer, _) = match listener.accept() {
                        Ok(v) => v,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(20));
                            continue;
                        }
                        Err(e) => panic!("local proxy accept: {e}"),
                    };
                    peer.set_read_timeout(Some(Duration::from_secs(120)))
                        .unwrap();
                    let request = read(&mut peer);
                    let parsed: Value = serde_json::from_slice(&request).unwrap();
                    let typed = parsed
                        .get("request")
                        .unwrap_or(&parsed)
                        .get("command")
                        .unwrap();
                    let operation = &typed["operation"];
                    if let Some(count) = counts.for_command(typed) {
                        count.fetch_add(1, Ordering::AcqRel);
                        if matches!(*target, LossTarget::ObserveOnly) {
                            continue;
                        }
                    }
                    let selected_id = |id: &Mutex<Option<String>>| {
                        id.lock()
                            .unwrap()
                            .as_deref()
                            .is_some_and(|id| operation["command_id"] == id)
                    };
                    let selected = typed["command"] == "contact_payment"
                        && match target.as_ref() {
                            LossTarget::FirstAccepted => operation["operation"] == "confirm",
                            LossTarget::Exact(id) => {
                                operation["operation"] == "confirm" && selected_id(id)
                            }
                            LossTarget::Contribution(id) => {
                                operation["operation"] == "contribute" && selected_id(id)
                            }
                            LossTarget::ObserveOnly => false,
                        };
                    let started = Instant::now();
                    actor.check_current().unwrap();
                    let mut backend = UnixStream::connect(actor.kernel_path()).unwrap();
                    actor.check_current().unwrap();
                    backend
                        .set_read_timeout(Some(Duration::from_secs(120)))
                        .unwrap();
                    write(&mut backend, &request).unwrap();
                    if let Some(count) = forwarded.for_command(typed) {
                        count.fetch_add(1, Ordering::AcqRel);
                    }
                    let response = read(&mut backend);
                    if typed["command"] == "contact_payment"
                        && operation["operation"] == "observe_original"
                    {
                        observations.fetch_add(1, Ordering::AcqRel);
                        let hold = observation_hold.lock().unwrap().take();
                        if let Some(ObservationHold { reached, resume }) = hold {
                            reached.send(()).unwrap();
                            resume.recv_timeout(Duration::from_secs(10)).unwrap();
                        }
                    }
                    let reply: Value = serde_json::from_slice(&response).unwrap();
                    if matches!(
                        typed["operation"]["operation"].as_str(),
                        Some("preview_contact" | "accept_contact" | "verify_contact")
                    ) {
                        let path = receipt.parent().unwrap().join(format!(
                            "contact-reply-{}.json",
                            hex::encode(Sha256::digest(&request))
                        ));
                        let record = json!({"scope":"actual actor reply; no financial effect claim", "operation":typed["operation"]["operation"], "actor_status":reply["status"], "actor_error_code":reply["error_code"], "backend_elapsed_ms":started.elapsed().as_millis()});
                        let mut file = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)
                            .unwrap();
                        file.write_all(&serde_json::to_vec(&record).unwrap())
                            .unwrap();
                        file.sync_all().unwrap();
                    }
                    let eligible_reply = reply["status"] == "accepted"
                        || (matches!(target.as_ref(), LossTarget::Exact(_))
                            && reply["status"] == "unknown")
                        || matches!(target.as_ref(), LossTarget::Contribution(_));
                    if selected && eligible_reply && !d.swap(true, Ordering::AcqRel) {
                        let record = if matches!(target.as_ref(), LossTarget::Contribution(_)) {
                            json!({
                                "boundary":"real actor Contribute reply received then deliberately dropped",
                                "request_envelope_sha256":hex::encode(Sha256::digest(&request)),
                                "command_id":operation["command_id"],
                                "actor_status":reply["status"],
                                "actor_response_sha256":hex::encode(Sha256::digest(&response)),
                                "actor_response_b64":cec_api::encode(&response),
                                "backend_elapsed_ms":started.elapsed().as_millis(),
                            })
                        } else {
                            json!({
                                "boundary":"real actor Confirm reply received then deliberately dropped",
                                "request_envelope_sha256":hex::encode(Sha256::digest(&request)),
                                "command_id":operation["command_id"],
                                "actor_status":reply["status"],
                                "actor_response_sha256":hex::encode(Sha256::digest(&response)),
                                "actor_response_b64":cec_api::encode(&response),
                                "backend_elapsed_ms":started.elapsed().as_millis(),
                            })
                        };
                        let mut file = fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(&receipt)
                            .unwrap();
                        file.write_all(&serde_json::to_vec(&record).unwrap())
                            .unwrap();
                        file.sync_all().unwrap();
                        drop(peer)
                    } else {
                        // A caller may already have recorded authentic Unknown.
                        // Losing its late reply never repeats the forwarded request.
                        let _ = write(&mut peer, &response);
                    }
                }
            });
            threads.push(thread);
            paths.push((path, address));
        }
        Self {
            stop,
            threads,
            dropped,
            counts,
            forwarded,
            observations,
            observation_hold,
            target,
            paths,
        }
    }
}
impl Drop for ReplyLoss {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            thread.join().unwrap();
        }
        for (path, address) in &self.paths {
            if address.check_current().is_ok() {
                let _ = fs::remove_file(path);
            }
        }
    }
}
