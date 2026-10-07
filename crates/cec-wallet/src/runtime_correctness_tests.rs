//! Bounded genuine local runtime tests. Gates coordinate real workers only;
//! all wallet authority still comes from production bootstrap/check/prove paths.
use super::*;
use crate::{runtime_actor::RuntimeActor, runtime_client::RuntimeClient, runtime_ipc};
use std::{io::Write, os::unix::net::UnixStream, sync::Condvar, thread};

pub(crate) struct WorkerGate {
    state: Mutex<(u8, u8, [usize; 3])>,
    changed: Condvar,
    pub(crate) census: Mutex<Option<crate::indexed_store::RuntimeExportCensus>>,
    pub(crate) partial: Mutex<Option<(PathBuf, u64)>>,
    pub(crate) turn_armed: AtomicBool,
    pub(crate) delivered: Arc<AtomicBool>,
}
impl WorkerGate {
    fn new() -> Arc<Self> {
        Arc::new(Self {
            state: Mutex::new((0, 0, [0; 3])),
            changed: Condvar::new(),
            census: Mutex::new(None),
            partial: Mutex::new(None),
            turn_armed: AtomicBool::new(false),
            delivered: Arc::new(AtomicBool::new(false)),
        })
    }
    pub(crate) fn block(&self, phase: u8) -> Result<(), WorkerError> {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut state = self.state.lock().map_err(|_| WorkerError::Failed)?;
        state.0 = state.0.max(phase);
        state.2[phase as usize] += 1;
        self.changed.notify_all();
        while state.1 < phase {
            let wait = deadline
                .checked_duration_since(Instant::now())
                .ok_or(WorkerError::Failed)?;
            let result = self
                .changed
                .wait_timeout(state, wait)
                .map_err(|_| WorkerError::Failed)?;
            state = result.0;
            if result.1.timed_out() && state.1 < phase {
                return Err(WorkerError::Failed);
            }
        }
        Ok(())
    }
    fn reached(&self, phase: u8) {
        self.reached_count(phase, 1);
    }
    fn reached_count(&self, phase: u8, count: usize) {
        let deadline = Instant::now() + Duration::from_secs(60);
        let mut state = must(self.state.lock(), "T11_GATE_LOCK");
        while state.2[phase as usize] < count {
            let wait = deadline
                .checked_duration_since(Instant::now())
                .expect("T11_GATE_DEADLINE");
            state = must(self.changed.wait_timeout(state, wait), "T11_GATE_WAIT").0;
        }
    }
    fn release(&self, phase: u8) {
        let mut state = must(self.state.lock(), "T11_GATE_LOCK");
        state.1 = state.1.max(phase);
        self.changed.notify_all();
    }
}
struct ReleaseOnDrop(Arc<WorkerGate>);
impl Drop for ReleaseOnDrop {
    fn drop(&mut self) {
        self.0.release(u8::MAX);
    }
}
fn wait_delivered(gate: &WorkerGate) {
    let deadline = Instant::now() + Duration::from_secs(60);
    while !gate.delivered.load(Ordering::Acquire) {
        check(
            Instant::now() < deadline,
            "T11_COMPLETION_DELIVERY_DEADLINE",
        );
        thread::sleep(Duration::from_millis(1));
    }
}
fn queued(
    channels: &runtime_ipc::RuntimeChannels,
    command: TypedRuntimeCommand,
) -> std::sync::mpsc::Receiver<RuntimeResponse> {
    let (reply, receive) = std::sync::mpsc::sync_channel(1);
    check(
        channels
            .normal
            .try_send(runtime_ipc::ActorMessage { command, reply })
            .is_ok(),
        "T11_REAL_NORMAL_QUEUE_SLOT",
    );
    receive
}
fn full(channels: &runtime_ipc::RuntimeChannels, command: TypedRuntimeCommand) {
    let (reply, _receive) = std::sync::mpsc::sync_channel(1);
    check(
        matches!(
            channels
                .normal
                .try_send(runtime_ipc::ActorMessage { command, reply }),
            Err(std::sync::mpsc::TrySendError::Full(_))
        ),
        "T11_REAL_NORMAL_QUEUE_FULL",
    );
}
fn call(path: &Path, command: TypedRuntimeCommand) -> RuntimeResponse {
    must(runtime_ipc::call(path, command), "T11_ADAPTER_CALL")
}
fn request(address: &str, local: [u8; 16], amount: u64) -> TypedRuntimeCommand {
    TypedRuntimeCommand::Prepare {
        command_id: hex::encode(local),
        address: address.into(),
        amount,
    }
}
fn status(path: &Path, local: [u8; 16]) -> RuntimeResponse {
    call(
        path,
        TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        },
    )
}
fn wait_progress(path: &Path, local: [u8; 16], progress: CommandProgress) -> RuntimeResponse {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let response = status(path, local);
        if response.command_progress == Some(progress) {
            return response;
        }
        check(Instant::now() < deadline, "T11_PROGRESS_DEADLINE");
        thread::sleep(Duration::from_millis(10));
    }
}
fn socket_root(f: &Fixture) -> PathBuf {
    let root = std::env::temp_dir().join(format!(
        "cec-llwr-{}-{}",
        std::process::id(),
        hex::encode(&f.context().network[..4])
    ));
    private_dir(&root);
    private_dir(&root.join("client"));
    // Retained private locator lets the existing scanner include client IPC data.
    write600(
        &f.config
            .wallet_dir
            .parent()
            .expect("T11_ROOT")
            .join("ipc-root.private"),
        root.as_os_str().as_encoded_bytes(),
    );
    root
}
// A held fresh ephemeral listener is deliberately NOT a validator/API service.
// Every network worker is prospectively rebound here, including restart, so it
// cannot contact a retained-network endpoint from the public config template.
fn isolate_endpoint(b: &mut RuntimeBackend) -> std::net::TcpListener {
    let listener = must(
        std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)),
        "T11_ISOLATED_ENDPOINT",
    );
    Arc::get_mut(&mut b.config)
        .expect("T11_UNSHARED_NEW_CONFIG")
        .endpoints = vec![must(listener.local_addr(), "T11_ENDPOINT_ADDRESS")];
    listener
}
fn disabled() -> RuntimePolicy {
    RuntimePolicy {
        version: 1,
        enabled: false,
        max_candidates_per_root: 0,
        max_fee_per_root: 0,
        aggregate_fee_limit: 0,
        max_active_roots: 0,
        scope: None,
    }
}
fn enabled(original: Id) -> RuntimePolicy {
    RuntimePolicy {
        version: 1,
        enabled: true,
        max_candidates_per_root: 1,
        max_fee_per_root: 1,
        aggregate_fee_limit: 1,
        max_active_roots: 1,
        scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(
            original,
        )])),
    }
}
// A real second process attempts the production protected writer open. Paths,
// IDs and context are private DATA; no descriptor/verified capability is minted.
#[test]
#[ignore = "internal second-process probe; only authenticated parent invokes"]
fn second_process_writer_probe() {
    let path = PathBuf::from(std::env::var_os("CEC_LLWR_WRITER_PROBE").expect("T11_PARENT_PROBE"));
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct Probe {
        keyring: PathBuf,
        objects: PathBuf,
        context: Context,
        wallet: Id,
    }
    let p: Probe = must(
        serde_json::from_slice(&read_bounded(&path, 16384)),
        "T11_PROBE_CODEC",
    );
    check(
        matches!(
            OpenedJointHead::open(&p.keyring, &p.objects, p.context, p.wallet),
            Err(cec_abci::joint_head::Error::Busy)
        ),
        "T11_SECOND_WRITER_BUSY",
    );
}
fn writer_probe(f: &Fixture, b: &RuntimeBackend, root: &Path) {
    let path = root.join("writer-probe.private");
    write600(
        &path,
        &must(
            serde_json::to_vec(&serde_json::json!({"keyring":f.config.keyring_dir,
        "objects":f.objects().join("objects"),"context":f.context(),"wallet":b.meta.wallet})),
            "T11_PROBE_DATA",
        ),
    );
    use std::os::unix::fs::OpenOptionsExt;
    let output_file = |name: &str| {
        must(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(root.join(name)),
            "T11_CHILD_PRIVATE_LOG",
        )
    };
    struct Child(std::process::Child);
    impl Drop for Child {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let mut child=Child(must(std::process::Command::new(must(std::env::current_exe(),"T11_IMAGE"))
        .args(["runtime_backend::runtime_backend_fairness_tests::correctness_tests::second_process_writer_probe", "--exact", "--ignored", "--test-threads=1"])
        .env("CEC_LLWR_WRITER_PROBE", &path)
        .stdout(output_file("writer-probe.stdout.private")).stderr(output_file("writer-probe.stderr.private"))
        .spawn(),"T11_CHILD_LAUNCH"));
    let deadline = Instant::now() + Duration::from_secs(10);
    loop {
        if let Some(status) = must(child.0.try_wait(), "T11_CHILD_WAIT") {
            check(status.success(), "T11_SECOND_PROCESS_REFUSAL");
            break;
        }
        check(Instant::now() < deadline, "T11_CHILD_DEADLINE");
        thread::sleep(Duration::from_millis(10));
    }
}
// Deliberately drops the reply after writing a valid one-frame request. This
// tests delivery uncertainty, independently of client response normalization.
fn lost_reply(path: &Path, command: TypedRuntimeCommand) {
    let raw = must(
        serde_json::to_vec(&RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command,
        }),
        "T11_FRAME",
    );
    let mut socket = must(UnixStream::connect(path), "T11_UNCERTAIN_CONNECT");
    must(
        socket.write_all(&(raw.len() as u32).to_be_bytes()),
        "T11_UNCERTAIN_FRAME",
    );
    must(socket.write_all(&raw), "T11_UNCERTAIN_FRAME");
    must(
        socket.shutdown(std::net::Shutdown::Write),
        "T11_UNCERTAIN_EOF",
    );
    drop(socket);
}
#[test]
#[ignore = "fresh genuine production backend; private pinned qualification plan required"]
fn genuine_runtime_adapter_concurrent_idempotency_and_stop_reopen() {
    let plan = Plan::load();
    plan.verify();
    let f = Fixture::fresh(&plan.fixture_root.join("runtime-concurrent"), &plan);
    let mut b = f.migrate();
    let _endpoint = isolate_endpoint(&mut b);
    let root = socket_root(&f);
    let socket = root.join("runtime.sock");
    writer_probe(&f, &b, &root);
    let gate = WorkerGate::new();
    b.proof_gate = Some(gate.clone());
    let actor = must(RuntimeActor::start(&socket, b), "T11_ACTOR_START");
    let release = ReleaseOnDrop(gate.clone()); // dropped before actor on failure
    let client = must(
        RuntimeClient::open(&socket, &root.join("client")),
        "T11_CLIENT",
    );
    let command = request(&f.address, [11; 16], 100);
    let retained = must(client.retain(command.clone()), "T11_CLIENT_RETAIN");
    // Before delivery there is no operation; reuse the owner-local retained action.
    check(
        status(&socket, [11; 16]).status == ResponseStatus::Unknown,
        "T11_BEFORE_DELIVERY_UNKNOWN",
    );
    lost_reply(&socket, command.clone());
    gate.reached(1);
    let workers: Vec<_> = (0..6)
        .map(|_| {
            let socket = socket.clone();
            let command = command.clone();
            thread::spawn(move || call(&socket, command))
        })
        .collect();
    for worker in workers {
        check(
            must(worker.join(), "T11_DUPLICATE_JOIN").status == ResponseStatus::Observed,
            "T11_SAME_REQUEST_ONE_INTENT",
        );
    }
    let result = must(client.deliver_once(&retained), "T11_CLIENT_EXACT_RETRY");
    check(
        result.command_progress == Some(CommandProgress::IntentReserved),
        "T11_CLIENT_DURABLE_INTENT",
    );
    check(
        call(&socket, request(&f.address, [11; 16], 99)).status == ResponseStatus::Refused,
        "T11_MISMATCH_BEFORE_PROOF",
    );
    // Both original notes have aggregate value 202. The first payment locks one
    // 101 note; a 200 payment cannot reserve those already owned inputs again.
    lost_reply(&socket, request(&f.address, [12; 16], 200));
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let response = status(&socket, [12; 16]);
        if response.status == ResponseStatus::Deferred
            && response.error_code == Some(ResponseCode::InsufficientValue)
        {
            check(
                response.command_progress.is_none() && response.transaction_id_hex.is_none(),
                "T12_INSUFFICIENT_NO_FINANCIAL_PROGRESS",
            );
            break;
        }
        check(
            Instant::now() < deadline,
            "T12_INSUFFICIENT_REASON_DEADLINE",
        );
        thread::sleep(Duration::from_millis(10));
    }
    // A later eligible 100 payment must progress despite this earlier retained
    // unresolved 200 request; both actual workers hold distinct real notes.
    check(
        call(&socket, request(&f.address, [14; 16], 100)).status == ResponseStatus::Accepted,
        "T12_LATER_ELIGIBLE_ADMITTED",
    );
    wait_progress(&socket, [14; 16], CommandProgress::IntentReserved);
    gate.reached_count(1, 2);
    let observed = call(&socket, TypedRuntimeCommand::Status)
        .payload
        .expect("T11_STATUS_PAYLOAD");
    check(
        observed.pending_commands == 3
            && observed.verified_height == 0
            && observed.private_scan_height == 0,
        "T11_COHERENT_ACTOR_STATUS",
    );
    check(
        matches!(
            call(&socket, TypedRuntimeCommand::Sync).status,
            ResponseStatus::Accepted | ResponseStatus::Deferred
        ),
        "T11_SYNC_CONTROL_WHILE_PROOF",
    );
    check(
        call(
            &socket,
            TypedRuntimeCommand::Recover {
                command_id: hex::encode([13; 16]),
                original_tx_id_hex: hex::encode([1; 32]),
            },
        )
        .error_code
            == Some(ResponseCode::RecoveryPolicyDisabled),
        "T11_DEFAULT_RECOVERY_OBSERVE_ONLY",
    );
    let channels = actor.channels();
    check(
        matches!(runtime_ipc::UnixServer::bind(&socket, channels), Err(_)),
        "T11_COMPETING_ADAPTER_REFUSED",
    );
    // Complete genuine proof, then hold its result away from serialized commit.
    gate.release(1);
    gate.reached_count(2, 2);
    check(
        call(&socket, request(&f.address, [11; 16], 99)).status == ResponseStatus::Refused,
        "T11_MISMATCH_AFTER_PROOF",
    );
    check(
        call(&socket, TypedRuntimeCommand::Stop).status == ResponseStatus::Stopped,
        "T11_STOP_ACK_DURABLE_BEFORE_WORKER_JOIN",
    );
    gate.release(2);
    drop(release);
    let report = must(actor.join(), "T11_ACTOR_JOIN");
    check(
        report.result.is_ok()
            && report.stats.proof_jobs_started == 2
            && report.stats.proof_max_concurrency <= 2
            && report.stats.max_outstanding_proof <= 4
            && report.stats.completion_delivery_failures == 0,
        "T11_BOUNDED_WORKER_ACCOUNTING",
    );
    let mut b = f.reopen();
    let intent = b.id(&hex::encode([11; 16])).expect("T11_ID");
    let blocked = b.id(&hex::encode([12; 16])).expect("T11_ID");
    let later = b.id(&hex::encode([14; 16])).expect("T12_LATER_ID");
    let first_intent = must(b.wallet.store.intent_data(&intent), "T12_FIRST_INPUTS");
    let later_intent = must(b.wallet.store.intent_data(&later), "T12_LATER_INPUTS");
    check(
        first_intent
            .inputs
            .iter()
            .all(|nf| !later_intent.inputs.contains(nf)),
        "T12_ACTOR_FAIR_DISJOINT_RESERVATIONS",
    );
    let mut later_row = must(b.row(&later), "T12_LATER_ROW").expect("T12_ROW");
    later_row.retry_after_ms = b.clock().expect("T12_CLOCK") + 30_000;
    later_row.retry_epoch = b.boot_epoch;
    must(
        b.persist(Some(&later_row), false, false),
        "T12_LATER_BACKOFF_RETAINED",
    );
    check(
        matches!(
            must(b.wallet.command_status(&intent), "T11_REOPEN_NATIVE"),
            CommandStatus::Reserved
        ),
        "T11_STOP_RESERVATION_RETAINED",
    );
    check(
        matches!(
            must(b.wallet.command_status(&blocked), "T11_REOPEN_COMPETITOR"),
            CommandStatus::Unknown
        ),
        "T11_NO_DOUBLE_RESERVATION",
    );
    let response = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode([12; 16]),
        }),
        "T12_REOPEN_INSUFFICIENT_REASON",
    );
    check(
        response.status == ResponseStatus::Deferred
            && response.error_code == Some(ResponseCode::InsufficientValue)
            && response.command_progress.is_none()
            && response.transaction_id_hex.is_none(),
        "T12_DURABLE_INSUFFICIENT_REASON_REOPEN",
    );
    let reason_row = must(b.row(&blocked), "T12_INSUFFICIENT_ROW").expect("T12_ROW");
    check(
        !reason_row.charged && reason_row.fee_reserved == 0 && reason_row.tx.is_none(),
        "T12_INSUFFICIENT_NO_MONETARY_CHANGE",
    );
    let snapshot = intent_snapshot(&mut b, intent);
    let response = must(b.commands(command.clone()), "T11_REOPEN_EXACT_RETRY");
    check(
        response.command_progress == Some(CommandProgress::IntentReserved)
            && snapshot.as_slice() == intent_snapshot(&mut b, intent).as_slice(),
        "T11_RETRY_REUSES_EXACT_DURABLE_INTENT",
    );
    // Backoff remains bounded across reopen; make only scheduling DATA due.
    let mut row = must(b.row(&intent), "T11_ROW").expect("T11_ROW_PRESENT");
    row.retry_after_ms = 0;
    row.retry_epoch = b.boot_epoch;
    b.meta.cursor = None;
    must(b.persist(Some(&row), false, false), "T11_RETRY_DUE");
    let turn_gate = WorkerGate::new();
    b.turn_gate = Some(turn_gate.clone());
    let commit_gate = WorkerGate::new();
    b.proof_gate = Some(commit_gate.clone());
    let _commit_endpoint = isolate_endpoint(&mut b);
    let actor = must(RuntimeActor::start(&socket, b), "T11_REOPEN_COMMIT_ACTOR");
    let commit_release = ReleaseOnDrop(commit_gate.clone());
    let turn_release = ReleaseOnDrop(turn_gate.clone());
    commit_gate.reached(1);
    commit_gate.release(1);
    commit_gate.reached(2);
    let before = call(&socket, TypedRuntimeCommand::Status)
        .payload
        .expect("T11_RECHECK_STATUS")
        .generation;
    let receive = must(client.receive(), "T11_RECHECK_RETAIN_RECEIVE");
    check(
        must(client.deliver_once(&receive), "T11_RECHECK_RECEIVE")
            .receive_address
            .is_some(),
        "T11_REAL_ACTOR_COUNTER_MUTATION",
    );
    check(
        call(&socket, TypedRuntimeCommand::Status)
            .payload
            .expect("T11_RECHECK_STATUS")
            .generation
            > before,
        "T11_REAL_ACTOR_GENERATION_CHANGE",
    );
    check(
        call(&socket, TypedRuntimeCommand::Policy { policy: disabled() }).status
            == ResponseStatus::Accepted,
        "T11_ACTOR_POLICY_MUTATION",
    );
    // Hold the real serialized actor turn, then saturate its maintained normal
    // command queue with owner queries while a genuine completion is queued.
    turn_gate.turn_armed.store(true, Ordering::Release);
    turn_gate.reached(1);
    let channels = actor.channels();
    let query = TypedRuntimeCommand::CommandStatus {
        command_id: hex::encode([11; 16]),
    };
    let waiting: Vec<_> = (0..runtime_ipc::NORMAL_CAPACITY)
        .map(|_| queued(&channels, query.clone()))
        .collect();
    full(&channels, query.clone());
    let response = call(&socket, query);
    check(
        response.status == ResponseStatus::Deferred
            && response.error_code == Some(ResponseCode::TransportBusy),
        "T11_UNIX_BACKPRESSURE_REAL_QUEUE",
    );
    commit_gate.release(2);
    wait_delivered(&commit_gate);
    // Delivery observer is set only AFTER real completion channel try_send.
    turn_gate.release(1);
    let mut completed_with_pending = false;
    for receive in waiting {
        let response = must(
            receive.recv_timeout(Duration::from_secs(30)),
            "T11_QUERY_REPLY_BOUND",
        );
        check(
            response.status == ResponseStatus::Observed,
            "T11_QUEUED_QUERY_COHERENT",
        );
        completed_with_pending |= response.command_progress == Some(CommandProgress::ProvedHeld);
    }
    check(
        completed_with_pending,
        "T11_COMPLETION_RESERVED_DESPITE_PENDING_NORMAL_QUEUE",
    );
    wait_progress(&socket, [11; 16], CommandProgress::ProvedHeld);
    check(
        call(&socket, TypedRuntimeCommand::Stop).status == ResponseStatus::Stopped,
        "T11_SUCCESSFUL_ACTOR_STOP",
    );
    drop(commit_release);
    drop(turn_release);
    let report = must(actor.join(), "T11_SUCCESSFUL_ACTOR_JOIN");
    check(
        report.result.is_ok()
            && report.stats.proof_jobs_started == 1
            && report.stats.results_applied >= 1
            && report.stats.completion_delivery_failures == 0,
        "T11_ACTUAL_WORKER_RESULT_COMMIT",
    );
    let mut b = f.reopen();
    let exact = must(
        b.wallet.selected_outbox(&b.crypto, &mut b.view, intent),
        "T11_EXACT_OUTBOX",
    )
    .bytes()
    .to_vec();
    let tx = must(b.row(&intent), "T11_OUTBOX_ROW")
        .expect("T11_ROW")
        .tx
        .expect("T11_TX");
    drop(b);
    let mut b = f.reopen();
    let _restart_endpoint = isolate_endpoint(&mut b);
    let actor = must(RuntimeActor::start(&socket, b), "T11_RESTART_ACTOR");
    let retained = must(
        client.load(retained.local_request_id()),
        "T11_RELOAD_OWNER_ACTION",
    );
    check(
        client.deliver_once(&retained).is_err(),
        "T11_OWNER_ACTION_NOT_REDELIVERED",
    );
    lost_reply(&socket, command);
    let response = must(client.query_original(&retained), "T11_REOPEN_CLIENT_QUERY");
    check(
        response.transaction_id_hex == Some(hex::encode(tx)),
        "T11_LOST_REPLY_SAME_TRANSACTION",
    );
    check(
        call(&socket, TypedRuntimeCommand::Stop).status == ResponseStatus::Stopped,
        "T11_SECOND_STOP",
    );
    check(
        must(actor.join(), "T11_SECOND_JOIN").result.is_ok(),
        "T11_SECOND_ACTOR_OK",
    );
    let mut b = f.reopen();
    check(
        exact.as_slice()
            == must(
                b.wallet.selected_outbox(&b.crypto, &mut b.view, intent),
                "T11_FINAL_OUTBOX",
            )
            .bytes(),
        "T11_EXACT_BYTES_REOPEN",
    );
    check(
        b.meta.active == 3
            && b.meta.reserved_recovery_fee == 0
            && b.meta.active_recovery_roots == 0,
        "T11_NO_EXTRA_AUTHORIZATION",
    );
    let stop_gate = WorkerGate::new();
    stop_gate.turn_armed.store(true, Ordering::Release);
    b.turn_gate = Some(stop_gate.clone());
    let _stop_endpoint = isolate_endpoint(&mut b);
    let actor = must(RuntimeActor::start(&socket, b), "T11_SATURATED_STOP_ACTOR");
    let stop_release = ReleaseOnDrop(stop_gate.clone());
    stop_gate.reached(1);
    let channels = actor.channels();
    let pending = request(&f.address, [41; 16], 1);
    let refused: Vec<_> = (0..runtime_ipc::NORMAL_CAPACITY)
        .map(|_| queued(&channels, pending.clone()))
        .collect();
    full(&channels, pending);
    let response = call(&socket, request(&f.address, [42; 16], 1));
    check(
        response.status == ResponseStatus::Deferred
            && response.error_code == Some(ResponseCode::TransportBusy),
        "T11_SATURATED_STOP_UNIX_BACKPRESSURE",
    );
    let (reply, stopped) = std::sync::mpsc::sync_channel(1);
    check(
        channels
            .emergency
            .try_send(runtime_ipc::ActorMessage {
                command: TypedRuntimeCommand::Stop,
                reply,
            })
            .is_ok(),
        "T11_RESERVED_EMERGENCY_STOP_ADMITTED",
    );
    stop_gate.release(1);
    check(
        must(
            stopped.recv_timeout(Duration::from_secs(10)),
            "T11_STOP_ACK_BOUND",
        )
        .status
            == ResponseStatus::Stopped,
        "T11_STOP_DURABLE_ACK_WITH_FULL_NORMAL_QUEUE",
    );
    drop(stop_release);
    let report = must(actor.join(), "T11_SATURATED_STOP_JOIN");
    check(
        report.result.is_ok()
            && report.stats.normal_commands == 0
            && report.stats.emergency_commands == 1
            && report.stats.proof_jobs_started == 0,
        "T11_SATURATED_STOP_NO_NEW_AUTHORIZATION",
    );
    for receive in refused {
        let response = must(
            receive.recv_timeout(Duration::from_secs(10)),
            "T11_REFUSAL_REPLY_BOUND",
        );
        check(
            response.status == ResponseStatus::Refused
                && response.error_code == Some(ResponseCode::ActorUnavailable),
            "T11_QUEUED_REQUESTS_EXPLICITLY_REFUSED",
        );
    }
    let mut b = f.reopen();
    check(
        b.meta.active == 3
            && must(
                b.row(&b.id(&hex::encode([41; 16])).expect("T11_PENDING_ID")),
                "T11_PENDING_ROW",
            )
            .is_none()
            && must(
                b.row(&b.id(&hex::encode([42; 16])).expect("T11_PENDING_ID")),
                "T11_PENDING_ROW",
            )
            .is_none(),
        "T11_SATURATION_CREATED_NO_SHADOW_OPERATION",
    );
    check(
        exact.as_slice()
            == must(
                b.wallet.selected_outbox(&b.crypto, &mut b.view, intent),
                "T11_SATURATION_EXACT_BYTES",
            )
            .bytes(),
        "T11_SATURATION_REOPEN_RETAINS_ORIGINAL",
    );
    plan.verify();
}
fn due_reserved(b: &mut RuntimeBackend, id: Id) {
    let mut row = must(b.row(&id), "T12_RESERVED_ROW").expect("T12_ROW_PRESENT");
    check(row.stage == Stage::Reserved, "T12_ALREADY_AUTHORIZED");
    row.retry_after_ms = 0;
    row.retry_epoch = b.boot_epoch;
    b.meta.cursor = None;
    b.meta.discovery_after_ms = u64::MAX;
    must(b.persist(Some(&row), false, false), "T12_RESERVED_DUE");
}
// Recovery keeps original-owned input authority. A child is the current
// reservation holder but never replaces the original lineage identity.
fn child_intent_snapshot(b: &mut RuntimeBackend, child: Id, original: Id) -> Zeroizing<Vec<u8>> {
    let intent = must(b.wallet.store.intent_data(&child), "T12_CHILD_INTENT");
    check(
        intent.id == child && intent.original == Some(original),
        "T12_CHILD_INTENT_ORIGINAL_BINDING",
    );
    let mut locks = Vec::new();
    for nf in &intent.inputs {
        check(
            must(b.view.spend(nf), "T12_CHILD_NATIVE_SPEND").is_none(),
            "T12_CHILD_INPUT_UNSPENT",
        );
        let lock =
            must(b.wallet.store.lock_data(nf), "T12_CHILD_LOCK").expect("T12_CHILD_LOCK_PRESENT");
        check(
            lock.original == original && lock.current_child == Some(child),
            "T12_CHILD_LOCK_ORIGINAL_AND_CURRENT_CHILD",
        );
        locks.push(lock);
    }
    encoded(&(intent, locks))
}
#[test]
#[ignore = "fresh genuine production backend; private pinned qualification plan required"]
fn genuine_runtime_backend_stale_worker_and_authorized_policy_retention() {
    let plan = Plan::load();
    plan.verify();
    let f = Fixture::fresh(&plan.fixture_root.join("runtime-policy"), &plan);
    let mut b = f.migrate();
    let ordinary = prepare(&mut b, &f.address, [21; 16]);
    let (ticket, job) = proof(&mut b);
    let result = must(RuntimeBackend::prove(job), "T12_STALE_GENUINE_PROOF");
    let intact = intent_snapshot(&mut b, ordinary);
    // A cancelled generation no longer owns the worker completion. Result is
    // genuine; cancellation must not erase the retained intent or locks.
    must(
        b.defer(ticket, DeferReason::Stopping),
        "T12_CANCEL_GENERATION",
    );
    check(
        must(
            b.apply_result(ticket, WorkerResult::Proof(Ok(result))),
            "T12_STALE_APPLY",
        ) == Apply::StaleRetained,
        "T12_CANCELLED_RESULT_RETAINED",
    );
    check(
        intact.as_slice() == intent_snapshot(&mut b, ordinary).as_slice(),
        "T12_STALE_NO_AUTHORITY_CHANGE",
    );
    due_reserved(&mut b, ordinary);
    let (new_ticket, job) = proof(&mut b);
    check(
        new_ticket.generation > ticket.generation,
        "T12_NEW_TICKET_GENERATION",
    );
    let result = must(RuntimeBackend::prove(job), "T12_CURRENT_GENUINE_PROOF");
    let prior = must(b.wallet.runtime_status(), "T12_COUNTER_BEFORE").2;
    let response = must(
        b.commands(TypedRuntimeCommand::Receive {
            command_id: hex::encode([22; 16]),
        }),
        "T12_REAL_COUNTER_CHANGE",
    );
    check(
        response.receive_address.is_some()
            && must(b.wallet.runtime_status(), "T12_COUNTER_AFTER").2 > prior,
        "T12_ACTUAL_SELECTED_GENERATION_ADVANCED",
    );
    // Unrelated counter changes require a fresh proof/context recheck; they do
    // not revoke a previously authorized payment or allocate its outputs again.
    check(
        must(
            b.apply_result(new_ticket, WorkerResult::Proof(Ok(result))),
            "T12_REVALIDATED_COMMIT",
        ) == Apply::Applied,
        "T12_CURRENT_OWNERSHIP_RECHECK",
    );
    let original = must(b.row(&ordinary), "T12_ORIGINAL_ROW")
        .expect("T12_ROW")
        .tx
        .expect("T12_TX");
    let original_bytes = encoded(
        &must(b.wallet.store.operation(&original), "T12_ORIGINAL_HISTORY").expect("T12_ORIGINAL"),
    );
    check(
        must(
            b.commands(TypedRuntimeCommand::Recover {
                command_id: hex::encode([23; 16]),
                original_tx_id_hex: hex::encode(original),
            }),
            "T12_DEFAULT_POLICY",
        )
        .error_code
            == Some(ResponseCode::RecoveryPolicyDisabled),
        "T12_EXPLICIT_OPT_IN_REQUIRED",
    );
    must(
        b.commands(TypedRuntimeCommand::Policy {
            policy: enabled(original),
        }),
        "T12_EXPLICIT_POLICY",
    );
    let r = must(
        b.commands(TypedRuntimeCommand::Recover {
            command_id: hex::encode([23; 16]),
            original_tx_id_hex: hex::encode(original),
        }),
        "T12_RECOVERY_ADMISSION",
    );
    check(
        r.status == ResponseStatus::Accepted,
        "T12_RECOVERY_POLICY_BINDING",
    );
    let child = b.id(&hex::encode([23; 16])).expect("T12_CHILD_ID");
    // The separate fairness test covers auto discovery. This selected policy
    // case exercises the explicit child's exact durable association only.
    b.meta.discovery_after_ms = u64::MAX;
    must(b.persist(None, false, false), "T12_MANUAL_SCHEDULER_DATA");
    let (ticket, job) = proof(&mut b);
    check(ticket.id == child, "T12_CHILD_SELECTED");
    let result = must(RuntimeBackend::prove(job), "T12_GENUINE_RECOVERY_PROOF");
    let private = child_intent_snapshot(&mut b, child, original);
    let financial = encoded(must(b.wallet.store.metadata(), "T12_FINANCIAL"));
    let budget: RootBudget = must(
        decode(
            &must(
                b.wallet.runtime_record(&key(BUDGET_PREFIX, &original)),
                "T12_BUDGET",
            )
            .expect("T12_BUDGET_PRESENT"),
        ),
        "T12_BUDGET_CODEC",
    );
    check(
        budget.candidates == 1
            && budget.reserved_fee == 1
            && b.meta.reserved_recovery_fee == 1
            && b.meta.active_recovery_roots == 1,
        "T12_CONSERVATIVE_ONE_CANDIDATE_FEE",
    );
    // Policy disablement stops new authority while preserving this already
    // durably authorized real child, its result, original locks and fee debit.
    must(
        b.commands(TypedRuntimeCommand::Policy { policy: disabled() }),
        "T12_DISABLE_INFLIGHT",
    );
    check(
        private.as_slice() == child_intent_snapshot(&mut b, child, original).as_slice()
            && financial.as_slice()
                == encoded(must(b.wallet.store.metadata(), "T12_FINANCIAL_AFTER")).as_slice(),
        "T12_DISABLE_NO_FINANCIAL_ERASURE",
    );
    check(
        must(
            b.commands(TypedRuntimeCommand::Recover {
                command_id: hex::encode([24; 16]),
                original_tx_id_hex: hex::encode(original),
            }),
            "T12_DISABLED_NEW_REQUEST",
        )
        .error_code
            == Some(ResponseCode::RecoveryPolicyDisabled),
        "T12_DISABLED_STOPS_NEW_AUTHORIZATION",
    );
    check(
        must(
            b.apply_result(ticket, WorkerResult::Proof(Ok(result))),
            "T12_AUTHORIZED_RESULT",
        ) == Apply::Applied,
        "T12_AUTHORIZED_CHILD_SURVIVES_DISABLE",
    );
    let exact = must(
        b.wallet.selected_outbox(&b.crypto, &mut b.view, child),
        "T12_AUTHORIZED_OUTBOX",
    )
    .bytes()
    .to_vec();
    let row = must(b.row(&child), "T12_AUTHORIZED_ROW").expect("T12_ROW");
    let tx = row.tx.expect("T12_CHILD_TX");
    must(
        b.commands(TypedRuntimeCommand::Recover {
            command_id: hex::encode([23; 16]),
            original_tx_id_hex: hex::encode(original),
        }),
        "T12_DISABLED_EXACT_RETRY",
    );
    check(
        b.meta.reserved_recovery_fee == 1 && b.meta.active_recovery_roots == 1,
        "T12_EXACT_RETRY_NO_EXTRA_FEE",
    );
    let saved = encoded(must(b.wallet.store.metadata(), "T12_SAVED_FINANCIAL"));
    drop(b);
    let mut b = f.reopen();
    check(
        !b.meta.policy.enabled
            && saved.as_slice()
                == encoded(must(b.wallet.store.metadata(), "T12_REOPEN_FINANCIAL")).as_slice(),
        "T12_DURABLE_DISABLED_POLICY_AND_AUTHORITY",
    );
    check(
        exact.as_slice()
            == must(
                b.wallet.selected_outbox(&b.crypto, &mut b.view, child),
                "T12_REOPEN_CHILD_BYTES",
            )
            .bytes()
            && must(b.row(&child), "T12_REOPEN_ROW").expect("T12_ROW").tx == Some(tx),
        "T12_REOPEN_EXACT_CHILD",
    );
    check(
        original_bytes.as_slice()
            == encoded(
                &must(b.wallet.store.operation(&original), "T12_ORIGINAL_HISTORY")
                    .expect("T12_ORIGINAL"),
            )
            .as_slice(),
        "T12_ORIGINAL_HISTORY_UNERASED",
    );
    // Re-enable a finite exhausted policy: a new distinct request must refuse;
    // an exact existing retry remains the same operation and high-water debit.
    must(
        b.commands(TypedRuntimeCommand::Policy {
            policy: enabled(original),
        }),
        "T12_REENABLE_FINITE",
    );
    check(
        must(
            b.commands(TypedRuntimeCommand::Recover {
                command_id: hex::encode([25; 16]),
                original_tx_id_hex: hex::encode(original),
            }),
            "T12_EXHAUSTED",
        )
        .error_code
            == Some(ResponseCode::RecoveryBudgetExhausted),
        "T12_EXHAUSTED_STOPS_NEW_AUTHORIZATION",
    );
    let mut excluded = enabled(original);
    excluded.scope = Some(RecoveryScope::SelectedOriginals(vec![hex::encode([7; 32])]));
    must(
        b.commands(TypedRuntimeCommand::Policy { policy: excluded }),
        "T12_SCOPE_EXCLUSION",
    );
    check(
        must(
            b.commands(TypedRuntimeCommand::Recover {
                command_id: hex::encode([26; 16]),
                original_tx_id_hex: hex::encode(original),
            }),
            "T12_SCOPE_REFUSAL",
        )
        .error_code
            == Some(ResponseCode::RecoveryScopeExcluded),
        "T12_SCOPE_BOUND",
    );
    check(
        exact.as_slice()
            == must(
                b.wallet.selected_outbox(&b.crypto, &mut b.view, child),
                "T12_FINAL_EXACT_BYTES",
            )
            .bytes()
            && b.meta.reserved_recovery_fee == 1,
        "T12_POLICY_CHANGES_NO_UNLOCK_OR_EXTRA_FEE",
    );
    plan.verify();
}
fn wait_export(path: &Path, local: [u8; 16], progress: ExportProgress) -> RuntimeResponse {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        let response = status(path, local);
        if response.export_progress == Some(progress) {
            return response;
        }
        check(Instant::now() < deadline, "T14_EXPORT_DEADLINE");
        thread::sleep(Duration::from_millis(10));
    }
}
#[test]
#[ignore = "fresh genuine production backend; active streamed export and private pinned plan"]
fn genuine_active_runtime_streamed_export_coherent_capture_and_restore() {
    let plan = Plan::load();
    plan.verify();
    let f = Fixture::fresh(&plan.fixture_root.join("runtime-export"), &plan);
    let mut b = f.migrate();
    let _endpoint = isolate_endpoint(&mut b);
    let wallet = b.meta.wallet;
    let root = socket_root(&f);
    let socket = root.join("runtime.sock");
    let archive = plan
        .fixture_root
        .join("runtime-export")
        .join("captured.age");
    let gate = WorkerGate::new();
    b.export_gate = Some(gate.clone());
    let actor = must(RuntimeActor::start(&socket, b), "T14_ACTOR_START");
    let release = ReleaseOnDrop(gate.clone());
    let client = must(
        RuntimeClient::open(&socket, &root.join("client")),
        "T14_OWNER_CLIENT",
    );
    let retained = must(
        client.retain(TypedRuntimeCommand::Export {
            command_id: hex::encode([31; 16]),
            path: archive.to_str().expect("T14_PATH").into(),
        }),
        "T14_RETAIN_EXPORT",
    );
    let response = must(client.deliver_once(&retained), "T14_EXPORT_ADMIT");
    check(
        matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "T14_EXPORT_ACCEPTED",
    );
    gate.reached(1);
    let captured = must(gate.census.lock(), "T14_CAPTURE_LOCK")
        .take()
        .expect("T14_ACTUAL_CAPTURE");
    let (partial, written) = must(gate.partial.lock(), "T14_PARTIAL_LOCK")
        .clone()
        .expect("T14_PARTIAL_PRESENT");
    check(
        written > 0
            && must(fs::metadata(&partial), "T14_PARTIAL_METADATA").len() == written
            && !archive.exists(),
        "T14_ACTUAL_PARTIAL_FRAME_WRITTEN",
    );
    // This is a real durable receive-counter transition after actual header and
    // first ciphertext frame I/O, while the owning runtime streams its archive.
    let receive = must(client.receive(), "T14_RETAIN_RECEIVE");
    let address = must(client.deliver_once(&receive), "T14_RECEIVE_WHILE_EXPORT");
    check(
        address.receive_address.is_some(),
        "T14_REAL_RECEIVE_MUTATION",
    );
    let latest = call(&socket, TypedRuntimeCommand::Status)
        .payload
        .expect("T14_STATUS");
    check(
        latest.generation > captured.generation,
        "T14_CAPTURE_INDEPENDENT_OF_CURRENT_HEAD",
    );
    gate.release(1);
    let finished = wait_export(&socket, [31; 16], ExportProgress::Complete);
    check(
        finished.captured_generation == Some(captured.generation),
        "T14_EXACT_CAPTURED_GENERATION_REPORTED",
    );
    let audit = must(
        crate::indexed_store::runtime_fixture_archive_census(
            &archive,
            &f.config.keyring_dir,
            f.context(),
            wallet,
            &captured.head,
        ),
        "T14_PRODUCTION_ARCHIVE_AUDIT",
    );
    check(
        audit == captured,
        "T14_COMPLETE_LOGICAL_ROWS_METADATA_HEAD_MATCH_CAPTURE",
    );
    check(
        call(&socket, TypedRuntimeCommand::Stop).status == ResponseStatus::Stopped,
        "T14_STOP",
    );
    drop(release);
    check(
        must(actor.join(), "T14_JOIN").result.is_ok(),
        "T14_ACTOR_CLOSED",
    );
    // The authentic older archive cannot restore beneath the advanced retained
    // independent anchor. No keyring/head rewind and no writable clone occurs.
    let stale_destination = plan
        .fixture_root
        .join("runtime-export")
        .join("stale-restore");
    check(!stale_destination.exists(), "T14_STALE_DESTINATION_FRESH");
    check(
        matches!(
            crate::indexed_store::IndexedStore::restore_joint(
                &stale_destination,
                &f.config.keyring_dir,
                &archive,
                f.context(),
                wallet
            ),
            Err(WalletError::JournalRollback)
        ),
        "T14_STALE_RESTORE_REFUSED",
    );
    check(
        !stale_destination.exists(),
        "T14_STALE_REFUSAL_CREATED_NO_DESTINATION",
    );
    let mut b = f.reopen();
    let current = plan.fixture_root.join("runtime-export").join("current.age");
    let mut snapshot = must(b.wallet.prepare_export(), "T14_CURRENT_CAPTURE");
    let expected = must(snapshot.runtime_fixture_census(), "T14_CURRENT_CENSUS");
    let report = must(
        snapshot.write_to(
            &current,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(60),
        ),
        "T14_CURRENT_STREAM",
    );
    check(
        report.generation == expected.generation,
        "T14_CURRENT_GENERATION",
    );
    let audit = must(
        crate::indexed_store::runtime_fixture_archive_census(
            &current,
            &f.config.keyring_dir,
            f.context(),
            wallet,
            &expected.head,
        ),
        "T14_CURRENT_ARCHIVE_AUDIT",
    );
    check(audit == expected, "T14_CURRENT_COMPLETE_CAPTURE");
    drop(b);
    // Production recovery creates a fresh object destination while reusing the
    // original independent keyring/current head, after the owning actor closes.
    // Preserve the source store; the restored store shares its sole writer lock.
    let destination = plan
        .fixture_root
        .join("runtime-export")
        .join("restored-current");
    let restored = must(
        crate::indexed_store::IndexedStore::restore_joint(
            &destination,
            &f.config.keyring_dir,
            &current,
            f.context(),
            wallet,
        ),
        "T14_CURRENT_RESTORE_NEW_DESTINATION",
    );
    check(
        restored.generation() == expected.generation,
        "T14_RESTORED_CURRENT_GENERATION",
    );
    check(
        matches!(
            OpenedJointHead::open(
                &f.config.keyring_dir,
                &f.objects().join("objects"),
                f.context(),
                wallet
            ),
            Err(cec_abci::joint_head::Error::Busy)
        ),
        "T14_RESTORE_OWNS_ORIGINAL_KEYRING_WRITER",
    );
    drop(restored);
    // Real encrypted reopen of the restored object destination. Original state
    // and the new destination can never be independent signing writers because
    // both must acquire the SAME retained protected keyring writer lease.
    let head = must(
        OpenedJointHead::open(
            &f.config.keyring_dir,
            &destination.join("objects"),
            f.context(),
            wallet,
        ),
        "T14_RESTORED_HEAD_REOPEN",
    );
    let store = must(
        WalletStore::open_joint(&destination, head),
        "T14_RESTORED_PRIVATE_REOPEN",
    );
    let view = must(
        VerifiedIncremental::restore(
            &f.genesis,
            must(store.joint_head(), "T14_RESTORED_HEAD"),
            &f.pages(),
        ),
        "T14_RESTORED_VERIFIED_VIEW",
    );
    let mut b = must(
        RuntimeBackend::new(
            WalletV2::from_store(store),
            view,
            f.backend_config(),
            f.genesis.crypto(),
        ),
        "T14_RESTORED_BACKEND",
    );
    check(
        must(b.wallet.runtime_status(), "T14_FINAL_REOPEN").2 == expected.generation,
        "T14_VALID_ENCRYPTED_REOPEN",
    );
    check(
        matches!(
            OpenedJointHead::open(
                &f.config.keyring_dir,
                &f.objects().join("objects"),
                f.context(),
                wallet
            ),
            Err(cec_abci::joint_head::Error::Busy)
        ),
        "T14_NO_INDEPENDENT_SHADOW_WRITER_AFTER_REOPEN",
    );
    drop(b);
    let mut original = f.reopen();
    check(
        must(original.wallet.runtime_status(), "T14_ORIGINAL_REOPEN").2 == expected.generation,
        "T14_SOURCE_STORE_PRESERVED_INTACT",
    );
    plan.verify();
}
