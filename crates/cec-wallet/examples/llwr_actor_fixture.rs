//! Standalone actor/Unix-transport model fixture. Synthetic IDs, jobs and durable
//! phase records exercise scheduling; this example proves no CEC payment.
#[path = "../src/runtime_actor.rs"]
mod runtime_actor;
#[path = "../src/runtime_ipc.rs"]
mod runtime_ipc;

use runtime_actor::*;
use runtime_ipc::{
    ActorMessage, ResponseCode, ResponseStatus, RuntimeRequest, RuntimeResponse, StatusPayload,
    TypedRuntimeCommand, NORMAL_CAPACITY,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions, Permissions},
    io::{Read, Write},
    os::unix::fs::{OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, AtomicU64, Ordering},
        Arc, Mutex,
    },
    thread::{self, ThreadId},
    time::{Duration, Instant},
};
const MODEL_CAPACITY: usize = 32;
const MODEL_MAX_BYTES: u64 = 16384;
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Phase {
    ProofReady,
    ProofRunning,
    NetworkReady,
    NetworkRunning,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Row {
    id: [u8; 32],
    generation: u64,
    phase: Phase,
    attempts: u8,
}
#[derive(Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct Snapshot {
    generation: u64,
    paused: bool,
    completed: u64,
    cancelled: u64,
    cursor: usize,
    rows: Vec<Row>,
}
#[derive(Default)]
struct Signals {
    writer: Mutex<Option<ThreadId>>,
    wrong_writer: AtomicBool,
    cancelled: AtomicBool,
    completed: AtomicU64,
    entered: AtomicBool,
    hold: AtomicBool,
    selected: AtomicU64,
}
struct Model {
    path: PathBuf,
    snapshot: Snapshot,
    signals: Arc<Signals>,
    panic_once: bool,
}
struct ModelJob {
    generation: u64,
    panic: bool,
}
struct ModelResult {
    generation: u64,
}
impl Model {
    fn open(path: &Path, signals: Arc<Signals>, panic_once: bool) -> Result<Self, ActorError> {
        let snapshot = match File::open(path) {
            Ok(mut file) => {
                if file.metadata().map_err(|_| ActorError::Backend)?.len() > MODEL_MAX_BYTES {
                    return Err(ActorError::Backend);
                }
                let mut bytes = Vec::new();
                file.read_to_end(&mut bytes)
                    .map_err(|_| ActorError::Backend)?;
                let mut value: Snapshot =
                    serde_json::from_slice(&bytes).map_err(|_| ActorError::Backend)?;
                if value.rows.len() > MODEL_CAPACITY || value.cursor > MODEL_CAPACITY {
                    return Err(ActorError::Backend);
                }
                for row in &mut value.rows {
                    row.phase = match row.phase {
                        Phase::ProofRunning => Phase::ProofReady,
                        Phase::NetworkRunning => Phase::NetworkReady,
                        phase => phase,
                    };
                }
                value
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Snapshot::default(),
            Err(_) => return Err(ActorError::Backend),
        };
        signals
            .completed
            .store(snapshot.completed, Ordering::Release);
        Ok(Self {
            path: path.into(),
            snapshot,
            signals,
            panic_once,
        })
    }
    fn writer(&self) {
        let current = thread::current().id();
        let mut writer = self.signals.writer.lock().unwrap();
        if let Some(previous) = *writer {
            if previous != current {
                self.signals.wrong_writer.store(true, Ordering::Release);
            }
        } else {
            *writer = Some(current);
        }
    }
    fn persist(&self) -> Result<(), ActorError> {
        // Private, bounded synthetic fixture state, not a wallet persistence format.
        let bytes = serde_json::to_vec(&self.snapshot).map_err(|_| ActorError::Backend)?;
        if bytes.len() as u64 > MODEL_MAX_BYTES {
            return Err(ActorError::Backend);
        }
        let next = self.path.with_extension("next");
        let mut file = OpenOptions::new()
            .write(true)
            .create(true)
            .truncate(true)
            .mode(0o600)
            .open(&next)
            .map_err(|_| ActorError::Backend)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| ActorError::Backend)?;
        fs::rename(&next, &self.path).map_err(|_| ActorError::Backend)?;
        File::open(self.path.parent().ok_or(ActorError::Backend)?)
            .and_then(|dir| dir.sync_all())
            .map_err(|_| ActorError::Backend)
    }
    fn work(job: ModelJob) -> Result<ModelResult, WorkerError> {
        thread::sleep(Duration::from_millis(40));
        if job.panic {
            panic!("SYNTHETIC_MODEL_WORKER_PANIC");
        }
        Ok(ModelResult {
            generation: job.generation,
        })
    }
}
impl Backend for Model {
    type ProofJob = ModelJob;
    type NetworkJob = ModelJob;
    type ProofResult = ModelResult;
    type NetworkResult = ModelResult;
    fn execute(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        self.writer();
        match request.command {
            TypedRuntimeCommand::Status => {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.payload = Some(StatusPayload {
                    generation: self.snapshot.generation,
                    verified_height: 0,
                    private_scan_height: 0,
                    pending_commands: self.snapshot.rows.len() as u32,
                    active_recovery_roots: 0,
                    policy_enabled: false,
                    paused: self.snapshot.paused,
                    sync_phase: runtime_ipc::SyncPhase::Cached,
                    seed_only_guard: false,
                    contradiction_guard: false,
                    requested_target_height: None,
                    untrusted_target_height: None,
                });
                Ok(response)
            }
            TypedRuntimeCommand::Pause => {
                self.snapshot.paused = true;
                self.snapshot.generation += 1;
                self.persist()?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Resume => {
                self.snapshot.paused = false;
                self.persist()?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Send { command_id, .. } => {
                self.signals.entered.store(true, Ordering::Release);
                let deadline = Instant::now() + Duration::from_millis(300);
                while self.signals.hold.load(Ordering::Acquire) && Instant::now() < deadline {
                    thread::sleep(Duration::from_millis(1));
                }
                let bytes = hex::decode(command_id).map_err(|_| ActorError::Backend)?;
                let id: [u8; 32] = Sha256::digest(bytes).into();
                if self.snapshot.rows.len() == MODEL_CAPACITY {
                    return Ok(RuntimeResponse::new(ResponseStatus::Deferred));
                }
                if !self.snapshot.rows.iter().any(|row| row.id == id) {
                    self.snapshot.rows.push(Row {
                        id,
                        generation: self.snapshot.generation,
                        phase: Phase::ProofReady,
                        attempts: 0,
                    });
                    self.persist()?;
                }
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Export { path, .. } if path == "/fixture-panic" => {
                panic!("SYNTHETIC_MODEL_ACTOR_PANIC")
            }
            _ => Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused)),
        }
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> Result<Option<WorkJob<ModelJob, ModelJob>>, ActorError> {
        self.writer();
        if self.snapshot.paused {
            return Ok(None);
        }
        let len = self.snapshot.rows.len();
        for offset in 0..len {
            let index = (self.snapshot.cursor + offset) % len;
            let row = &mut self.snapshot.rows[index];
            let ready = matches!(
                (pool, row.phase),
                (Pool::Proof, Phase::ProofReady) | (Pool::Network, Phase::NetworkReady)
            );
            if !ready {
                continue;
            }
            row.generation = self.snapshot.generation;
            row.phase = match pool {
                Pool::Proof => Phase::ProofRunning,
                Pool::Network => Phase::NetworkRunning,
            };
            let ticket = JobTicket {
                id: row.id,
                generation: row.generation,
            };
            let job = ModelJob {
                generation: row.generation,
                panic: self.panic_once && row.attempts == 0 && pool == Pool::Proof,
            };
            self.snapshot.cursor = (index + 1) % len;
            self.persist()?;
            self.signals.selected.fetch_add(1, Ordering::AcqRel);
            return Ok(Some(match pool {
                Pool::Proof => WorkJob::Proof { ticket, job },
                Pool::Network => WorkJob::Network { ticket, job },
            }));
        }
        Ok(None)
    }
    fn prove(job: ModelJob) -> Result<ModelResult, WorkerError> {
        Self::work(job)
    }
    fn network(job: ModelJob) -> Result<ModelResult, WorkerError> {
        Self::work(job)
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<ModelResult, ModelResult>,
    ) -> Result<Apply, ActorError> {
        self.writer();
        let index = self
            .snapshot
            .rows
            .iter()
            .position(|r| r.id == ticket.id)
            .ok_or(ActorError::Backend)?;
        let (network, result) = match result {
            WorkerResult::Proof(result) => (false, result),
            WorkerResult::Network(result) => (true, result),
        };
        let row = &mut self.snapshot.rows[index];
        let expected = matches!(
            (network, row.phase),
            (false, Phase::ProofRunning) | (true, Phase::NetworkRunning)
        );
        if !expected {
            return Err(ActorError::Backend);
        }
        if ticket.generation != self.snapshot.generation
            || result
                .as_ref()
                .map(|r| r.generation != ticket.generation)
                .unwrap_or(false)
        {
            row.phase = if network {
                Phase::NetworkReady
            } else {
                Phase::ProofReady
            };
            self.persist()?;
            return Ok(Apply::StaleRetained);
        }
        if result.is_err() {
            row.attempts = row.attempts.saturating_add(1);
            row.phase = if network {
                Phase::NetworkReady
            } else {
                Phase::ProofReady
            };
            self.persist()?;
            return Ok(Apply::DeferredRetained);
        }
        if network {
            self.snapshot.rows.remove(index);
            self.snapshot.cursor = 0;
            self.snapshot.completed += 1;
        } else {
            row.phase = Phase::NetworkReady;
        }
        self.persist()?;
        self.signals
            .completed
            .store(self.snapshot.completed, Ordering::Release);
        Ok(Apply::Applied)
    }
    fn defer(&mut self, ticket: JobTicket, _reason: DeferReason) -> Result<(), ActorError> {
        self.writer();
        let row = self
            .snapshot
            .rows
            .iter_mut()
            .find(|row| row.id == ticket.id)
            .ok_or(ActorError::Backend)?;
        row.phase = match row.phase {
            Phase::ProofRunning => Phase::ProofReady,
            Phase::NetworkRunning => Phase::NetworkReady,
            _ => return Err(ActorError::Backend),
        };
        self.persist()
    }
    fn cancel_all_durable(&mut self, _reason: DeferReason) -> Result<(), ActorError> {
        self.writer();
        self.snapshot.cancelled += 1;
        for row in &mut self.snapshot.rows {
            row.phase = match row.phase {
                Phase::ProofRunning => Phase::ProofReady,
                Phase::NetworkRunning => Phase::NetworkReady,
                phase => phase,
            };
        }
        self.persist()?;
        self.signals.cancelled.store(true, Ordering::Release);
        Ok(())
    }
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cec-actor-model-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::AcqRel)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o700)).unwrap();
        Self(fs::canonicalize(path).unwrap())
    }
    fn socket(&self) -> PathBuf {
        self.0.join("actor.sock")
    }
    fn state(&self) -> PathBuf {
        self.0.join("model.json")
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}
fn send(id: u8) -> TypedRuntimeCommand {
    TypedRuntimeCommand::Send {
        command_id: hex::encode([id; 16]),
        address: "synthetic-fixture".into(),
        amount: 1,
    }
}
fn wait_until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(3);
    while !predicate() {
        assert!(Instant::now() < deadline, "MODEL_WAIT_TIMEOUT");
        thread::sleep(Duration::from_millis(2));
    }
}
fn start(directory: &Directory, signals: Arc<Signals>, panic_once: bool) -> RuntimeActor {
    RuntimeActor::start(
        &directory.socket(),
        Model::open(&directory.state(), signals, panic_once).unwrap(),
    )
    .unwrap()
}
fn stop(directory: &Directory, actor: RuntimeActor, signals: &Signals) -> ActorReport {
    let response = runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Stop).unwrap();
    assert!(response.status == ResponseStatus::Stopped);
    assert!(signals.cancelled.load(Ordering::Acquire));
    let report = actor.join().unwrap();
    assert!(!directory.socket().exists());
    assert!(!directory.0.join("actor.sock.control").exists());
    report
}
fn smoke() {
    let directory = Directory::new();
    let signals = Arc::new(Signals::default());
    let actor = start(&directory, signals.clone(), false);
    for id in 0..6 {
        assert!(
            runtime_ipc::call(&directory.socket(), send(id))
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
    }
    wait_until(|| signals.completed.load(Ordering::Acquire) == 6);
    let report = stop(&directory, actor, &signals);
    assert_eq!(report.result, Ok(()));
    assert_eq!(report.stats.proof_jobs_started, 6);
    assert_eq!(report.stats.network_jobs_started, 6);
    assert!(!signals.wrong_writer.load(Ordering::Acquire));
}
fn main() {
    smoke();
    println!("PASS synthetic serialized actor/Unix fixture; no payment claim");
}

#[cfg(test)]
mod actor_tests {
    use super::*;
    use std::sync::mpsc::{self, TrySendError};
    fn direct(
        sender: &std::sync::mpsc::SyncSender<ActorMessage>,
        command: TypedRuntimeCommand,
    ) -> std::sync::mpsc::Receiver<RuntimeResponse> {
        let (tx, rx) = mpsc::sync_channel(1);
        sender
            .try_send(ActorMessage { command, reply: tx })
            .unwrap_or_else(|_| panic!("MODEL_LANE_FULL"));
        rx
    }
    #[test]
    fn real_unix_commands_are_serialized_and_worker_pools_bounded() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), false);
        let mut clients = Vec::with_capacity(8);
        for id in 0..8 {
            let socket = directory.socket();
            clients.push(thread::spawn(move || runtime_ipc::call(&socket, send(id))));
        }
        for client in clients {
            assert!(client.join().unwrap().unwrap().status == ResponseStatus::Accepted);
        }
        wait_until(|| signals.completed.load(Ordering::Acquire) == 8);
        let report = stop(&directory, actor, &signals);
        assert_eq!(report.result, Ok(()));
        assert_eq!(report.stats.results_applied, 16);
        assert_eq!(report.stats.completions, 16);
        assert!(
            report.stats.proof_max_concurrency <= 2 && report.stats.network_max_concurrency <= 2
        );
        assert!(
            report.stats.max_outstanding_proof <= 4 && report.stats.max_outstanding_network <= 4
        );
        assert_eq!(report.stats.completion_delivery_failures, 0);
        assert!(!signals.wrong_writer.load(Ordering::Acquire));
    }
    #[test]
    fn saturated_normal_lane_reserves_status_and_emergency_stop() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        signals.hold.store(true, Ordering::Release);
        let actor = start(&directory, signals.clone(), false);
        let channels = actor.channels();
        let first = direct(&channels.normal, send(0));
        wait_until(|| signals.entered.load(Ordering::Acquire));
        for _ in 0..NORMAL_CAPACITY {
            let (tx, _rx) = mpsc::sync_channel(1);
            assert!(channels
                .normal
                .try_send(ActorMessage {
                    command: send(1),
                    reply: tx
                })
                .is_ok());
        }
        let (tx, _rx) = mpsc::sync_channel(1);
        assert!(matches!(
            channels.normal.try_send(ActorMessage {
                command: send(1),
                reply: tx
            }),
            Err(TrySendError::Full(_))
        ));
        let status = direct(&channels.control, TypedRuntimeCommand::Status);
        signals.hold.store(false, Ordering::Release);
        assert!(
            first.recv_timeout(Duration::from_secs(1)).unwrap().status == ResponseStatus::Accepted
        );
        assert!(
            status.recv_timeout(Duration::from_secs(1)).unwrap().status == ResponseStatus::Observed
        );
        let stopped = direct(&channels.emergency, TypedRuntimeCommand::Stop);
        assert!(
            stopped.recv_timeout(Duration::from_secs(1)).unwrap().status == ResponseStatus::Stopped
        );
        assert!(signals.cancelled.load(Ordering::Acquire));
        let report = actor.join().unwrap();
        assert_eq!(report.result, Ok(()));
        assert!(report.stats.normal_commands < NORMAL_CAPACITY as u64);
        assert_eq!(report.stats.emergency_commands, 1);
        assert!(!directory.socket().exists());
    }
    #[test]
    fn pause_rejects_stale_completion_retains_intent_and_resumes() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), false);
        assert!(
            runtime_ipc::call(&directory.socket(), send(2))
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        wait_until(|| signals.selected.load(Ordering::Acquire) > 0);
        assert!(
            runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Pause)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        thread::sleep(Duration::from_millis(70));
        let response = runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Status).unwrap();
        assert!(response.payload.unwrap().paused);
        assert_eq!(signals.completed.load(Ordering::Acquire), 0);
        assert!(
            runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Resume)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        wait_until(|| signals.completed.load(Ordering::Acquire) == 1);
        let report = stop(&directory, actor, &signals);
        assert_eq!(report.result, Ok(()));
        assert!(report.stats.stale_results_retained >= 1);
    }
    #[test]
    fn worker_panic_is_deferred_and_retry_preserves_intent() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), true);
        assert!(
            runtime_ipc::call(&directory.socket(), send(3))
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        wait_until(|| signals.completed.load(Ordering::Acquire) == 1);
        let report = stop(&directory, actor, &signals);
        assert_eq!(report.result, Ok(()));
        assert_eq!(report.stats.worker_failures, 1);
        assert_eq!(report.stats.deferred_results_retained, 1);
        assert_eq!(report.stats.proof_jobs_started, 2);
    }
    #[test]
    fn actor_panic_cancels_durably_and_joins_without_completion_deadlock() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), false);
        for id in 0..8 {
            assert!(
                runtime_ipc::call(&directory.socket(), send(id))
                    .unwrap()
                    .status
                    == ResponseStatus::Accepted
            );
        }
        let _response = runtime_ipc::call(
            &directory.socket(),
            TypedRuntimeCommand::Export {
                command_id: hex::encode([9; 16]),
                path: "/fixture-panic".into(),
            },
        );
        let report = actor.join().unwrap();
        assert_eq!(report.result, Err(ActorError::Panic));
        assert!(signals.cancelled.load(Ordering::Acquire));
        assert!(!directory.socket().exists());
        assert_eq!(report.stats.completion_delivery_failures, 0);
    }
    #[test]
    fn stopped_pending_work_reopens_without_erasing_intent() {
        let directory = Directory::new();
        let first = Arc::new(Signals::default());
        let actor = start(&directory, first.clone(), false);
        assert!(
            runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Pause)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        assert!(
            runtime_ipc::call(&directory.socket(), send(4))
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        let report = stop(&directory, actor, &first);
        assert_eq!(report.result, Ok(()));
        let second = Arc::new(Signals::default());
        let model = Model::open(&directory.state(), second.clone(), false).unwrap();
        assert_eq!(model.snapshot.rows.len(), 1);
        assert_eq!(model.snapshot.cancelled, 1);
        let actor = RuntimeActor::start(&directory.socket(), model).unwrap();
        assert!(
            runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Resume)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        wait_until(|| second.completed.load(Ordering::Acquire) == 1);
        assert_eq!(stop(&directory, actor, &second).result, Ok(()));
    }
    #[test]
    fn owner_shutdown_preserves_queued_work_and_removes_both_sockets() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), false);
        assert!(
            runtime_ipc::call(&directory.socket(), TypedRuntimeCommand::Pause)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        assert!(
            runtime_ipc::call(&directory.socket(), send(5))
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        let report = actor.shutdown().unwrap();
        assert_eq!(report.result, Ok(()));
        assert!(signals.cancelled.load(Ordering::Acquire));
        assert!(!directory.socket().exists());
        assert!(!directory.0.join("actor.sock.control").exists());
        let reopened =
            Model::open(&directory.state(), Arc::new(Signals::default()), false).unwrap();
        assert_eq!(reopened.snapshot.rows.len(), 1);
    }
    #[test]
    fn direct_typed_bounds_and_wrong_lane_cannot_bypass_transport_validation() {
        let directory = Directory::new();
        let signals = Arc::new(Signals::default());
        let actor = start(&directory, signals.clone(), false);
        let channels = actor.channels();
        let response = direct(&channels.normal, TypedRuntimeCommand::Status)
            .recv_timeout(Duration::from_secs(1))
            .unwrap();
        assert!(response.error_code == Some(ResponseCode::WrongLane));
        let response = direct(
            &channels.normal,
            TypedRuntimeCommand::Send {
                command_id: "invalid".into(),
                address: "synthetic".into(),
                amount: 0,
            },
        )
        .recv_timeout(Duration::from_secs(1))
        .unwrap();
        assert!(response.error_code == Some(ResponseCode::InvalidFrame));
        assert_eq!(stop(&directory, actor, &signals).result, Ok(()));
    }
}
