//! Protected-scan and signed-public Sync fixtures over genuine public corpora.
//! Distinct fresh unfunded wallets; isolated loopback HTTP where required.
//! No live native-network/API calls or original private wallet/signing keys.
use super::*;
#[path = "../test-support/checkpoint_records.rs"]
mod checkpoint_records;
use crate::runtime_actor::{ActorReport, RuntimeActor};
use crate::runtime_ipc::ActorMessage;
use std::sync::{Condvar, mpsc};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScanPlan {
    schema: String,
    output: PathBuf,
    config: Pin,
    engine_genesis: Pin,
    observer: Pin,
    profile: Pin,
    lock: Pin,
    vk: Pin,
    cargo: Pin,
    test_binary: Pin,
    closure: Pin,
    public_history: PathBuf,
    public_files: Vec<Pin>,
    source_files: Vec<Pin>,
    source_height: u64,
    target_height: u64,
}
impl ScanPlan {
    fn verify(&self) {
        check(
            self.schema == "cec-runtime-scan-progress-public-plan-v1"
                && self.source_height < self.target_height
                && self.target_height <= 240
                && self.public_files.len() == 2 * self.target_height as usize
                && self.source_files.len() >= 4,
            "SCAN_PLAN_BOUND",
        );
        check(
            must(std::env::current_exe(), "SCAN_EXE") == self.test_binary.path,
            "SCAN_EXACT_IMAGE",
        );
        for pin in [
            &self.config,
            &self.engine_genesis,
            &self.observer,
            &self.profile,
            &self.lock,
            &self.vk,
            &self.cargo,
            &self.test_binary,
            &self.closure,
        ]
        .into_iter()
        .chain(self.public_files.iter())
        .chain(self.source_files.iter())
        {
            check(
                sha(&read_bounded(&pin.path, 1024 * 1024 * 1024)) == pin.sha256,
                "SCAN_PUBLIC_PIN",
            );
        }
        let closure: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&self.closure.path, 4 * 1024 * 1024)),
            "SCAN_CLOSURE",
        );
        check(
            closure["height"] == self.target_height
                && closure["status"] == "PASS"
                && closure["before_after_equal"] == true,
            "SCAN_AUTHENTICATED_CLOSURE",
        );
        let run = self.closure.path.ancestors().nth(3).expect("SCAN_RUN_PATH");
        for pin in &self.public_files {
            check(
                pin.path.parent() == Some(self.public_history.as_path()),
                "SCAN_HISTORY_SCOPE",
            );
            let relative = must(pin.path.strip_prefix(run), "SCAN_CLOSURE_SCOPE");
            check(
                closure["input_files_sha256"][relative.to_str().expect("SCAN_PATH")] == pin.sha256,
                "SCAN_CLOSURE_FILE_PIN",
            );
        }
    }
    fn fixture(&self, mode: &str) -> Fixture {
        self.fixture_with_isolated_api(mode, None)
    }
    fn fixture_with_isolated_api(
        &self,
        mode: &str,
        address: Option<std::net::SocketAddr>,
    ) -> Fixture {
        let root = self.output.join(mode);
        private_dir(&root);
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        let pages = root.join("public-pages");
        let mut value: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&self.config.path, 65536)),
            "SCAN_CONFIG",
        );
        value["wallet_dir"] = serde_json::json!(wallet);
        value["keyring_dir"] = serde_json::json!(keyring);
        value["public_pages_v2"] = serde_json::json!(pages);
        value["history_cache"] = serde_json::json!(self.public_history);
        value["proof_threads"] = serde_json::json!(2);
        if let Some(address) = address {
            value["api_address"] = serde_json::json!(address);
        }
        let path = root.join("config.json");
        write600(
            &path,
            &must(serde_json::to_vec(&value), "SCAN_CONFIG_CODEC"),
        );
        let config = must(Config::read(&path), "SCAN_CONFIG_VALID");
        check(
            config.engine_genesis_file == self.engine_genesis.path
                && config.native_observer == self.observer.path
                && config.crypto_profile == self.profile.path
                && config.crypto_lock == self.lock.path
                && config.verification_key == self.vk.path
                && config.cargo_lock == self.cargo.path,
            "SCAN_CONFIG_PUBLIC_BINDING",
        );
        let genesis = Arc::new(must(
            config.bootstrap_with_cancel(
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(300),
            ),
            "SCAN_PUBLIC_GENESIS",
        ));
        let setup = must(
            crate::wallet_setup::WalletSetup::create(
                &wallet,
                &keyring,
                genesis.ledger().context().network,
                genesis.ledger().context().profile,
            ),
            "SCAN_FRESH_UNFUNDED_WALLET",
        );
        let address = must(setup.receiver(), "SCAN_FRESH_RECEIVER");
        drop(setup);
        Fixture {
            config,
            genesis,
            address,
            signers: None,
        }
    }
}
#[derive(Default)]
struct Observation {
    committed: bool,
    chunks: u64,
    scan_ns: u64,
    elapsed_ns: u64,
    deferred_queries: u64,
    selected_height: u64,
    selected_hash: String,
}
struct ReplayBackend {
    backend: RuntimeBackend,
    suppress: bool,
    start: Instant,
    observation: Arc<Mutex<Observation>>,
    first_turn: Arc<(Mutex<bool>, Condvar)>,
}
impl Backend for ReplayBackend {
    type ProofJob = NativeProofJob;
    type NetworkJob = NativeNetworkJob;
    type ProofResult = NativeProofResult;
    type NetworkResult = NativeNetworkResult;
    fn before_actor_turn(&mut self) -> Result<(), ActorError> {
        let (lock, cv) = &*self.first_turn;
        let (ready, timeout) = cv
            .wait_timeout_while(lock.lock().unwrap(), Duration::from_secs(10), |x| !*x)
            .unwrap();
        if !*ready || timeout.timed_out() {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
    fn execute(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        let response = self.backend.execute(request)?;
        if response.error_code == Some(ResponseCode::TransportBusy) {
            self.observation.lock().unwrap().deferred_queries += 1;
        }
        Ok(response)
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        // This unfunded component exercises the real protected scan only.
        // No online suffix/HTTP or unrelated jobs are selected after commit.
        if self.backend.scan.is_none() {
            return Ok(None);
        }
        let job = self.backend.select_work(pool)?;
        let mut o = self.observation.lock().unwrap();
        o.chunks = self.backend.work.scan_chunks_completed;
        o.scan_ns = self.backend.work.scan_elapsed_ns;
        if self.backend.scan.is_none() {
            o.committed = true;
            o.elapsed_ns = u64::try_from(self.start.elapsed().as_nanos()).unwrap();
            o.selected_height = self.backend.view.height();
            o.selected_hash = hex::encode(self.backend.view.state_hash());
        }
        Ok(job)
    }
    fn take_background_progress(&mut self) -> bool {
        let progress = self.backend.take_background_progress();
        progress && !self.suppress
    }
    fn prove(job: NativeProofJob) -> Result<NativeProofResult, WorkerError> {
        RuntimeBackend::prove(job)
    }
    fn network(job: NativeNetworkJob) -> Result<NativeNetworkResult, WorkerError> {
        RuntimeBackend::network(job)
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<NativeProofResult, NativeNetworkResult>,
    ) -> Result<Apply, ActorError> {
        self.backend.apply_result(ticket, result)
    }
    fn defer(&mut self, ticket: JobTicket, reason: DeferReason) -> Result<(), ActorError> {
        self.backend.defer(ticket, reason)
    }
    fn cancel_all_durable(&mut self, reason: DeferReason) -> Result<(), ActorError> {
        self.backend.cancel_all_durable(reason)
    }
}
fn query(
    channels: &crate::runtime_ipc::RuntimeChannels,
    control: bool,
) -> mpsc::Receiver<RuntimeResponse> {
    let (tx, rx) = mpsc::sync_channel(1);
    let message = ActorMessage {
        command: if control {
            TypedRuntimeCommand::Status
        } else {
            TypedRuntimeCommand::CommandStatus {
                command_id: hex::encode([0; 16]),
            }
        },
        reply: tx,
    };
    must(
        if control {
            channels.control.send(message)
        } else {
            channels.normal.send(message)
        },
        "SCAN_QUERY_SEND",
    );
    rx
}
fn run_mode(plan: &ScanPlan, mode: &str, suppress: bool) -> (Observation, ActorReport) {
    let fixture = plan.fixture(mode);
    let mut backend = fixture.migrate_at_height(plan.source_height);
    let completed = must(
        must(
            backend
                .wallet
                .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
            "SCAN_ROOTED_SUFFIX",
        )
        .replay_with_cancel(
            &fixture.genesis,
            &fixture.pages(),
            &fixture.config.native_observer,
            &fixture.config.engine_genesis_file,
            &fixture.config.history_cache,
            plan.target_height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(300),
        ),
        "SCAN_REAL_COMPLETED_REPLAY",
    );
    check(
        completed.source_height() == plan.source_height && completed.height() == plan.target_height,
        "SCAN_EXACT_SUFFIX",
    );
    let before_hash = backend.view.state_hash();
    backend.requested_target = Some(plan.target_height);
    backend.scan = Some(must(
        backend.wallet.begin_runtime_scan(completed),
        "SCAN_COHERENT_BEGIN",
    ));
    check(
        backend.wallet.store.synchronizing() && backend.view.state_hash() == before_hash,
        "SCAN_OLD_SELECTED_BEFORE_COMMIT",
    );
    let observation = Arc::new(Mutex::new(Observation::default()));
    let gate = Arc::new((Mutex::new(false), Condvar::new()));
    let socket_dir =
        std::env::temp_dir().join(format!("cec-real-scan-{}-{mode}", std::process::id()));
    private_dir(&socket_dir);
    let actor = must(
        RuntimeActor::start(
            &socket_dir.join("actor.sock"),
            ReplayBackend {
                backend,
                suppress,
                start: Instant::now(),
                observation: observation.clone(),
                first_turn: gate.clone(),
            },
        ),
        "SCAN_REAL_ACTOR",
    );
    let channels = actor.channels();
    let control = query(&channels, true);
    let normal = query(&channels, false);
    *gate.0.lock().unwrap() = true;
    gate.1.notify_all();
    check(
        must(
            control.recv_timeout(Duration::from_secs(10)),
            "SCAN_CONTROL_FAIRNESS",
        )
        .status
            == ResponseStatus::Observed,
        "SCAN_CONTROL_RESPONSE",
    );
    check(
        must(
            normal.recv_timeout(Duration::from_secs(10)),
            "SCAN_NORMAL_FAIRNESS",
        )
        .error_code
            == Some(ResponseCode::TransportBusy),
        "SCAN_PROTECTED_QUERY_DEFERRED",
    );
    let deadline = Instant::now() + Duration::from_secs(300);
    while !observation.lock().unwrap().committed {
        check(Instant::now() < deadline, "SCAN_COMPONENT_DEADLINE");
        std::thread::sleep(Duration::from_millis(1));
    }
    let report = must(actor.shutdown(), "SCAN_ACTOR_JOIN");
    check(
        report.result.is_ok()
            && report.stats.network_jobs_dispatched == 0
            && report.stats.proof_jobs_dispatched == 0,
        "SCAN_NO_ONLINE_WORK",
    );
    let final_observation = std::mem::take(&mut *observation.lock().unwrap());
    let reopened = fixture.reopen();
    check(
        reopened.view.height() == plan.target_height
            && hex::encode(reopened.view.state_hash()) == final_observation.selected_hash
            && !reopened.wallet.store.synchronizing(),
        "SCAN_DURABLE_REOPEN",
    );
    (final_observation, report)
}
fn cancel_partial_scan(plan: &ScanPlan) {
    let fixture = plan.fixture("cancel-partial");
    let mut backend = fixture.migrate_at_height(plan.source_height);
    let selected = backend.view.state_hash();
    let completed = must(
        must(
            backend
                .wallet
                .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
            "SCAN_CANCEL_SUFFIX",
        )
        .replay_with_cancel(
            &fixture.genesis,
            &fixture.pages(),
            &fixture.config.native_observer,
            &fixture.config.engine_genesis_file,
            &fixture.config.history_cache,
            plan.target_height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(300),
        ),
        "SCAN_CANCEL_REAL_REPLAY",
    );
    backend.scan = Some(must(
        backend.wallet.begin_runtime_scan(completed),
        "SCAN_CANCEL_BEGIN",
    ));
    check(!backend.take_background_progress(), "SCAN_NO_PRIOR_SIGNAL");
    must(backend.advance_scan(), "SCAN_CANCEL_ONE_UNIT");
    check(
        backend.scan.is_some()
            && backend.work.scan_chunks_completed == 1
            && backend.take_background_progress()
            && !backend.take_background_progress(),
        "SCAN_CONSUMED_UNIT_SIGNAL",
    );
    must(
        backend.cancel_all_durable(DeferReason::Stopping),
        "SCAN_REAL_CANCEL",
    );
    check(
        !backend.wallet.store.synchronizing()
            && backend.scan.is_none()
            && backend.view.state_hash() == selected
            && !backend.take_background_progress(),
        "SCAN_CANCEL_NO_SELECTION_OR_STALE_SIGNAL",
    );
    drop(backend);
    let reopened = fixture.reopen();
    check(
        reopened.view.height() == plan.source_height
            && reopened.view.state_hash() == selected
            && !reopened.wallet.store.synchronizing(),
        "SCAN_CANCEL_DURABLE_ORIGINAL_SELECTION",
    );
}

#[test]
#[ignore = "exact owner600 public corpus plan; no HTTP/native network; two distinct unfunded wallets"]
fn genuine_public_replay_compares_idle_suppression_and_progress_signal() {
    let path = PathBuf::from(
        std::env::var_os("CEC_RUNTIME_SCAN_PUBLIC_PLAN").expect("SCAN_PLAN_REQUIRED"),
    );
    check(
        must(fs::symlink_metadata(&path), "SCAN_PLAN_MODE").mode() & 0o077 == 0,
        "SCAN_PRIVATE_PLAN",
    );
    let plan: ScanPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "SCAN_PLAN_CODEC",
    );
    plan.verify();
    let (red, red_report) = run_mode(&plan, "baseline-suppressed", true);
    let (green, green_report) = run_mode(&plan, "candidate-progress", false);
    check(
        red.chunks > 1
            && red.chunks == green.chunks
            && red.selected_hash == green.selected_hash
            && red.deferred_queries == 1
            && green.deferred_queries == 1,
        "SCAN_SAME_AUTHENTICATED_WORK_AND_FAIRNESS",
    );
    check(
        red_report.stats.background_progress_turns == 0
            && green_report.stats.background_progress_turns == green.chunks
            && red_report.stats.idle_sleep_turns >= red.chunks - 1,
        "SCAN_ACTUAL_PROGRESS_AND_IDLE_COUNTS",
    );
    cancel_partial_scan(&plan);
    let rows = |o: &Observation, r: &ActorReport| {
        serde_json::json!({
        "completed_chunks":o.chunks,"chunk_and_commit_wall_ns":o.scan_ns,
        "actor_commit_wall_ns":o.elapsed_ns,"background_progress_turns":r.stats.background_progress_turns,
        "idle_sleep_turns":r.stats.idle_sleep_turns,"deferred_normal_queries":o.deferred_queries,
        "control_commands":r.stats.control_commands,"normal_commands":r.stats.normal_commands,
        "durable_selected_height":o.selected_height,"durable_selected_state_sha256":o.selected_hash})
    };
    write600(
        &plan.output.join("comparison.json"),
        &must(
            serde_json::to_vec_pretty(&serde_json::json!({
        "schema":"cec-runtime-public-scan-progress-comparison-v1","status":"COMPONENT_PASS",
        "same_executable_paired_modes":true,"test_image_sha256":plan.test_binary.sha256,
        "source_height":plan.source_height,"target_height":plan.target_height,
        "scan_chunk_budget":1,"partial_scan_cancellation":"PASS_DURABLE_OLD_SELECTION_NO_STALE_SIGNAL","baseline":rows(&red,&red_report),"candidate":rows(&green,&green_report),
        "native_initializations":0,"api_calls":0,"monetary_actions_created":0,
        "limitations":"unfunded genuine replay scheduler component; no release/proof/outbox lifecycle or gate throughput claim; wall spans overlap and do not measure CPU"})),
            "SCAN_RESULT_CODEC",
        ),
    );
    plan.verify();
}

// Diagnosis-only public transport fixture: exact signed block/commit bytes,
// production one-checkpoint envelope, serial loopback, no node/storage pressure.
struct SyncCostServer {
    address: std::net::SocketAddr,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl SyncCostServer {
    fn new(history: Vec<cec_api::checkpoints::Checkpoint>, tip: u64) -> Self {
        use std::io::{BufRead, BufReader, Read, Write};
        let listener = must(std::net::TcpListener::bind("127.0.0.1:0"), "SYNC_COST_BIND");
        must(listener.set_nonblocking(true), "SYNC_COST_NONBLOCK");
        let address = must(listener.local_addr(), "SYNC_COST_ADDRESS");
        let stop = Arc::new(AtomicBool::new(false));
        let cancel = stop.clone();
        let thread = std::thread::spawn(move || {
            while !cancel.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(value) => value,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(_) => break,
                };
                must(
                    stream.set_read_timeout(Some(Duration::from_secs(3))),
                    "SYNC_COST_READ_BOUND",
                );
                must(
                    stream.set_write_timeout(Some(Duration::from_secs(3))),
                    "SYNC_COST_WRITE_BOUND",
                );
                let mut reader = BufReader::new(&mut stream);
                let mut length = None;
                let mut total = 0;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    total += line.len();
                    check(total <= 8192, "SYNC_COST_HEADER_BOUND");
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = value.trim().parse::<usize>().ok();
                    }
                }
                let length = length.filter(|v| *v <= 4096).expect("SYNC_COST_BODY_BOUND");
                let mut body = vec![0; length];
                must(reader.read_exact(&mut body), "SYNC_COST_REQUEST_READ");
                let request: Request =
                    must(serde_json::from_slice(&body), "SYNC_COST_REQUEST_CODEC");
                let Request::StreamCheckpoints {
                    from_height,
                    limit: 1,
                } = request
                else {
                    panic!("SYNC_COST_EXACT_PUBLIC_OPERATION");
                };
                let checkpoints = if from_height > tip {
                    vec![]
                } else {
                    vec![history[(from_height - 1) as usize].clone()]
                };
                let next_height = from_height + u64::from(!checkpoints.is_empty());
                let bytes = must(
                    cec_api::checkpoints::encode(
                        cec_api::checkpoints::Operation::Stream {
                            from_height,
                            limit: 1,
                        },
                        Ok(cec_api::checkpoints::Page {
                            checkpoints,
                            next_height,
                            tip_height: tip,
                        }),
                    ),
                    "SYNC_COST_RESPONSE_CODEC",
                );
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    cec_api::checkpoints::MEDIA_TYPE,
                    bytes.len()
                );
                must(
                    stream.write_all(header.as_bytes()),
                    "SYNC_COST_RESPONSE_HEADER",
                );
                must(stream.write_all(&bytes), "SYNC_COST_RESPONSE_BODY");
            }
        });
        Self {
            address,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for SyncCostServer {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            must(thread.join(), "SYNC_COST_SERVER_JOIN");
        }
    }
}
#[test]
#[ignore = "bounded genuine public suffix diagnosis; explicit pinned plan required"]
fn genuine_public_sync_separates_download_replay_and_nochange() {
    let path = PathBuf::from(
        std::env::var_os("CEC_RUNTIME_SCAN_PUBLIC_PLAN").expect("SYNC_COST_PLAN_REQUIRED"),
    );
    let plan: ScanPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "SYNC_COST_PLAN_CODEC",
    );
    plan.verify();
    let fixture = plan.fixture("sync-cost");
    run_sync_cost(&plan, &fixture, "sync-cost", plan.target_height);
    plan.verify();
}
fn run_sync_cost(
    plan: &ScanPlan,
    fixture: &Fixture,
    mode: &str,
    measured_target: u64,
) -> serde_json::Value {
    run_sync_cost_retained(plan, fixture, mode, measured_target, None, None, 1).0
}
fn run_sync_cost_retained(
    plan: &ScanPlan,
    fixture: &Fixture,
    mode: &str,
    measured_target: u64,
    foreign: Option<&mut RuntimeBackend>,
    prepared: Option<RuntimeBackend>,
    chunk_limit: usize,
) -> (serde_json::Value, RuntimeBackend) {
    run_sync_cost_retained_from(
        plan,
        fixture,
        mode,
        plan.source_height,
        measured_target,
        foreign,
        prepared,
        chunk_limit,
    )
}
fn run_sync_cost_retained_from(
    plan: &ScanPlan,
    fixture: &Fixture,
    mode: &str,
    measured_source: u64,
    measured_target: u64,
    foreign: Option<&mut RuntimeBackend>,
    prepared: Option<RuntimeBackend>,
    chunk_limit: usize,
) -> (serde_json::Value, RuntimeBackend) {
    let mut backend = prepared.unwrap_or_else(|| fixture.migrate_at_height(measured_source));
    // Public fixture setup precedes every measured Sync interval.
    let records = must(
        checkpoint_records::verified_records(
            &fixture.genesis,
            &plan.observer.path,
            &plan.engine_genesis.path,
            &plan.public_history,
            measured_target,
            Instant::now() + Duration::from_secs(1800),
        ),
        "SYNC_COST_CURRENT_METADATA",
    );
    let server = SyncCostServer::new(records, measured_target);
    let cache = plan.output.join(format!("{mode}-download-cache"));
    private_dir(&cache);
    let source = &backend.config;
    let config = Arc::new(RuntimeBackendConfig {
        private_network: None,
        endpoints: vec![server.address],
        rpc_timeout: Duration::from_secs(30),
        job_timeout: Duration::from_secs(1800),
        max_response: source.max_response,
        max_sync_blocks: runtime_history::MAX_TURN,
        genesis: source.genesis.clone(),
        observer: source.observer.clone(),
        engine_genesis: source.engine_genesis.clone(),
        block_cache: cache,
        public_pages: source.public_pages.clone(),
    });
    let start = must(
        backend
            .wallet
            .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
        "SYNC_COST_BASIS",
    );
    let clock = Arc::new(JobClock::new(Instant::now()));
    let crypto_before = fixture.genesis.crypto().verification_stats();
    let began = Instant::now();
    let result = must(
        RuntimeBackend::network(NativeNetworkJob::Sync {
            clock: clock.clone(),
            start,
            start_height: measured_source,
            address: server.address,
            config: config.clone(),
            cancel: Arc::new(AtomicBool::new(false)),
        }),
        "SYNC_COST_ACTUAL_JOB",
    );
    let whole_ns = began.elapsed().as_nanos() as u64;
    let NativeNetworkResult::Sync {
        completed,
        target,
        hint: _,
        history_work,
    } = result
    else {
        panic!("SYNC_COST_CHANGED_RESULT");
    };
    check(
        target == measured_target
            && completed.source_height() == measured_source
            && completed.height() == target,
        "SYNC_COST_GENUINE_SUFFIX",
    );
    let crypto_after = fixture.genesis.crypto().verification_stats();
    let crypto_work = crypto_delta_json(&crypto_after, &crypto_before);
    backend.replay_observation(&completed);
    let public_work = backend.replay_turns.back().unwrap().clone();
    let native = completed.work();
    let native_fields = serde_json::json!({"verifier_pin_ns":native.verifier_pin_ns,"verifier_pin_bytes":native.verifier_pin_bytes,"checkpoints":native.checkpoints,"native_bytes":native.native_bytes,"native_commits":native.native_commits,"proof_checks":native.proof_checks,"authorization_checks":native.authorization_checks});
    crate::wallet_v2::take_scan_fvk_probe();
    let scan_started = Instant::now();
    let mut scan = must(
        backend.wallet.begin_runtime_scan(completed),
        "SYNC_COST_SCAN_START",
    );
    check(
        matches!(
            backend
                .wallet
                .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, 0),
            Err(WalletError::Limit)
        ) && matches!(
            backend
                .wallet
                .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, 33),
            Err(WalletError::Limit)
        ),
        "SCAN_LOCAL_UNCHANGED_LIMIT_REFUSAL",
    );
    if let Some(other) = foreign {
        check(
            other.view.height() == backend.view.height()
                && other.view.height() == measured_source
                && must(other.wallet.store.metadata(), "SCAN_OWNER_FOREIGN_COUNT")
                    .public_scan_count
                    == must(backend.wallet.store.metadata(), "SCAN_OWNER_SOURCE_COUNT")
                        .public_scan_count,
            "SCAN_OWNER_IDENTICAL_AUTHENTICATED_SOURCE_HEIGHT_AND_COUNT",
        );
        let cursor = scan.test_scan_cursor();
        let selected = must(other.wallet.store.joint_head(), "SCAN_OWNER_HEAD")
            .selection_hash()
            .unwrap();
        must(
            other.wallet.store.begin_coherent_update(),
            "SCAN_OWNER_FOREIGN_SYNC",
        );
        let before = other.wallet.runtime_work();
        check(
            matches!(
                other
                    .wallet
                    .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, 1),
                Err(WalletError::History)
            ),
            "SCAN_OWNER_FOREIGN_WALLET_REFUSAL",
        );
        let after = other.wallet.runtime_work();
        check(
            scan.test_scan_cursor() == cursor,
            "SCAN_OWNER_FOREIGN_CURSOR_UNCHANGED",
        );
        check(
            before.ciphertext_written == after.ciphertext_written && before.syncs == after.syncs,
            "SCAN_OWNER_FOREIGN_REFUSAL_BEFORE_WRITES",
        );
        must(
            other.wallet.store.abort_coherent_update(),
            "SCAN_OWNER_FOREIGN_ABORT",
        );
        check(
            must(other.wallet.store.joint_head(), "SCAN_OWNER_HEAD_AFTER")
                .selection_hash()
                .unwrap()
                == selected,
            "SCAN_OWNER_FOREIGN_SELECTED_HEAD_UNCHANGED",
        );
    }
    let mut turns = 1;
    while !must(
        backend
            .wallet
            .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, chunk_limit),
        "SYNC_COST_SCAN_CHUNK",
    ) {
        turns += 1;
    }
    backend.view = must(
        backend
            .wallet
            .commit_runtime_replay(scan, &fixture.genesis, &fixture.pages()),
        "SYNC_COST_DURABLE_COMMIT",
    );
    let scan_ns = scan_started.elapsed().as_nanos() as u64;
    let fvk_probe = crate::wallet_v2::take_scan_fvk_probe();
    check(
        fvk_probe.calls == 1 && turns > fvk_probe.calls,
        "SYNC_COST_SCAN_LOCAL_FVK_ONE_DERIVATION",
    );
    check(backend.view.height() == target, "SYNC_COST_DURABLE_HEIGHT");
    let nochange_start = must(
        backend
            .wallet
            .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
        "SYNC_COST_NOCHANGE_BASIS",
    );
    let nochange_clock = Arc::new(JobClock::new(Instant::now()));
    let nochange_began = Instant::now();
    let nochange = must(
        RuntimeBackend::network(NativeNetworkJob::Sync {
            clock: nochange_clock.clone(),
            start: nochange_start,
            start_height: target,
            address: server.address,
            config,
            cancel: Arc::new(AtomicBool::new(false)),
        }),
        "SYNC_COST_NOCHANGE_JOB",
    );
    let nochange_ns = nochange_began.elapsed().as_nanos() as u64;
    let NativeNetworkResult::SyncNoChange {
        history_work: nochange_work,
        ..
    } = nochange
    else {
        panic!("SYNC_COST_NOCHANGE_RESULT");
    };
    check(
        nochange_clock.sync_replay_ns.load(Ordering::Acquire) == 0
            && nochange_work.files_written == 0,
        "SYNC_COST_NOCHANGE_NO_NATIVE_OR_CACHE_WRITE",
    );
    let metadata = must(
        backend.wallet.store.metadata(),
        "SCAN_LOCAL_CENSUS_METADATA",
    );
    let census = serde_json::json!({"public_scan_count":metadata.public_scan_count,"operation_count":metadata.operation_count,"receipt_count":metadata.receipt_count,"event_count":metadata.event_count,"intent_count":metadata.intent_count,"active_ordinary":metadata.active_ordinary,"active_recovery":metadata.active_recovery});
    check(
        metadata.operation_count == 0
            && metadata.receipt_count == 0
            && metadata.intent_count == 0
            && metadata.active_ordinary == 0
            && metadata.active_recovery == 0,
        "SCAN_LOCAL_UNFUNDED_PRIVATE_CENSUS",
    );
    let result = serde_json::json!({"schema":"cec-genuine-public-sync-cost-v1","status":"COMPONENT_PASS","source_height":measured_source,"target_height":target,"changed":{"worker_wall_ns":whole_ns,"download_cache_wall_ns":clock.sync_download_ns.load(Ordering::Acquire),"native_public_replay_wall_ns":clock.sync_replay_ns.load(Ordering::Acquire),"private_scan_commit_wall_ns":scan_ns,"scan_chunk_budget":chunk_limit,"scan_turns":turns,"fvk_probe":fvk_probe,"history_requests":history_work.requests_attempted,"history_bytes_written":history_work.bytes_written,"history_files_written":history_work.files_written,"native":native_fields,"crypto":crypto_work,"public_replay_counters":public_work},"nochange":{"worker_wall_ns":nochange_ns,"download_cache_wall_ns":nochange_clock.sync_download_ns.load(Ordering::Acquire),"native_public_replay_wall_ns":nochange_clock.sync_replay_ns.load(Ordering::Acquire),"history_requests":nochange_work.requests_attempted,"history_files_written":nochange_work.files_written},"private_census":census,"selected_public_state_sha256":hex::encode(backend.view.state_hash()),"limitations":"serial loopback genuine public corpus; no live node contention, signing, funded actions, gate or sustained rate claim","native_initializations":0,"old_network_api_calls":0});
    write600(
        &plan.output.join(format!("{mode}.json")),
        &must(serde_json::to_vec_pretty(&result), "SYNC_COST_RESULT_CODEC"),
    );
    drop(server);
    (result, backend)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct WarmSyncPlan {
    public: ScanPlan,
    measured_source_height: u64,
    measured_target_height: u64,
}
impl WarmSyncPlan {
    fn verify(&self) {
        // Original exact-height authority checker remains unchanged. The new
        // test consumes only an independently verified prefix of those pins.
        self.public.verify();
        check(
            self.measured_source_height == self.public.source_height
                && self.measured_source_height == 227
                && self.measured_target_height == 237
                && self.measured_target_height <= self.public.target_height,
            "WARM_EXACT_AUTHENTICATED_PREFIX",
        );
    }
}
#[test]
#[ignore = "ONE bounded warm public Sync decomposition; exact private plan required"]
fn genuine_warm_public_sync_decomposes_exact_signed_prefix() {
    let path =
        PathBuf::from(std::env::var_os("CEC_RUNTIME_WARM_SYNC_PLAN").expect("WARM_PLAN_REQUIRED"));
    let plan: WarmSyncPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "WARM_PLAN_CODEC",
    );
    plan.verify();
    let prime_fixture = plan.public.fixture("prime-wallet");
    let mut warm_fixture = plan.public.fixture("warm-wallet");
    check(
        prime_fixture.config.wallet_dir != warm_fixture.config.wallet_dir
            && prime_fixture.config.keyring_dir != warm_fixture.config.keyring_dir
            && prime_fixture.address != warm_fixture.address,
        "WARM_FRESH_DISTINCT_PRIVATE_STATES",
    );
    // Only public genesis/crypto is shared. Both distinct wallets initialize
    // directly at the identical source before either scan advances its public head.
    warm_fixture.genesis = prime_fixture.genesis.clone();
    let mut warm_prepared = warm_fixture.migrate_at_height(plan.measured_source_height);
    let (prime, prime_backend) = run_sync_cost_retained(
        &plan.public,
        &prime_fixture,
        "prime",
        plan.measured_target_height,
        Some(&mut warm_prepared),
        None,
        1,
    );
    let (warm, mut warm_backend) = run_sync_cost_retained(
        &plan.public,
        &warm_fixture,
        "warm",
        plan.measured_target_height,
        None,
        Some(warm_prepared),
        32,
    );
    check(
        prime["private_census"] == warm["private_census"]
            && prime["changed"]["scan_turns"].as_u64().unwrap()
                > warm["changed"]["scan_turns"].as_u64().unwrap()
            && prime["changed"]["scan_chunk_budget"] == 1
            && warm["changed"]["scan_chunk_budget"] == 32,
        "SCAN_LOCAL_LIMIT1_LIMIT32_SAME_LOGICAL_OUTCOME",
    );
    let expected = warm_backend.view.state_hash();
    let count = must(
        warm_backend.wallet.store.metadata(),
        "SCAN_LOCAL_FINAL_METADATA",
    )
    .public_scan_count;
    drop(warm_backend);
    let mut reopened = warm_fixture.reopen();
    check(
        reopened.view.state_hash() == expected
            && reopened.view.height() == plan.measured_target_height
            && must(
                reopened.wallet.store.metadata(),
                "SCAN_LOCAL_REOPEN_METADATA",
            )
            .public_scan_count
                == count
            && !reopened.wallet.store.synchronizing(),
        "SCAN_LOCAL_DURABLE_REOPEN",
    );
    drop(reopened);
    drop(prime_backend);
    check(
        prime["selected_public_state_sha256"] == warm["selected_public_state_sha256"],
        "WARM_SAME_GENUINE_PUBLIC_SELECTION",
    );
    write600(
        &plan.public.output.join("warm-comparison.json"),
        &must(
            serde_json::to_vec_pretty(
                &serde_json::json!({"schema":"cec-r09-warm-public-sync-decomposition-v1","status":"COMPONENT_PASS","authority_height":plan.public.target_height,"source_height":plan.measured_source_height,"target_height":plan.measured_target_height,"same_executable":true,"shared_public_genesis_crypto_only":true,"private_wallets_distinct":true,"prime":prime,"warm":warm,"limitations":"one serial fixture; warm misses reported without retry; original nearzeroqueue guard and 1000action deadline feasibility remain unqualified"}),
            ),
            "WARM_RESULT_CODEC",
        ),
    );
    plan.verify();
}

#[test]
#[ignore = "bounded scan-local FVK cancellation over exact genuine public prefix"]
fn genuine_scan_local_fvk_cancel_preserves_selected_head() {
    let path =
        PathBuf::from(std::env::var_os("CEC_RUNTIME_WARM_SYNC_PLAN").expect("WARM_PLAN_REQUIRED"));
    let plan: WarmSyncPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "WARM_PLAN_CODEC",
    );
    plan.verify();
    cancel_partial_scan(&plan.public);
    plan.verify();
}

#[test]
#[ignore = "bounded scan-local key per-chunk protected-head refusal; disposable wallet only"]
fn genuine_scan_local_fvk_refuses_missing_protected_head_between_chunks() {
    let path =
        PathBuf::from(std::env::var_os("CEC_RUNTIME_WARM_SYNC_PLAN").expect("WARM_PLAN_REQUIRED"));
    let plan: WarmSyncPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "WARM_PLAN_CODEC",
    );
    plan.verify();
    let fixture = plan.public.fixture("protected-head-refusal");
    let mut backend = fixture.migrate_at_height(plan.measured_source_height);
    let completed = must(
        must(
            backend
                .wallet
                .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
            "SCAN_HEAD_SUFFIX",
        )
        .replay_with_cancel(
            &fixture.genesis,
            &fixture.pages(),
            &fixture.config.native_observer,
            &fixture.config.engine_genesis_file,
            &fixture.config.history_cache,
            plan.measured_target_height,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(60),
        ),
        "SCAN_HEAD_GENUINE_REPLAY",
    );
    let mut scan = must(
        backend.wallet.begin_runtime_scan(completed),
        "SCAN_HEAD_BEGIN",
    );
    check(
        !must(
            backend
                .wallet
                .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, 1),
            "SCAN_HEAD_FIRST_VALID_CHUNK",
        ),
        "SCAN_HEAD_GENUINE_PENDING_SCAN",
    );
    let cursor = scan.test_scan_cursor();
    let before = backend.wallet.runtime_work();
    // Retain the exact protected file in place as fault evidence; do not read,
    // restore or reset wallet state. Only this fresh disposable fixture is hit.
    must(
        fs::rename(
            fixture.config.keyring_dir.join("current-head"),
            fixture
                .config
                .keyring_dir
                .join("current-head-retained-fault-evidence"),
        ),
        "SCAN_HEAD_RETAIN_FAULT_FILE",
    );
    check(
        matches!(
            backend
                .wallet
                .scan_runtime_chunk(&fixture.genesis.crypto(), &mut scan, 1),
            Err(WalletError::Permissions)
        ),
        "SCAN_HEAD_PER_CHUNK_PROTECTED_REFUSAL",
    );
    let after = backend.wallet.runtime_work();
    check(
        scan.test_scan_cursor() == cursor
            && before.ciphertext_written == after.ciphertext_written
            && before.syncs == after.syncs,
        "SCAN_HEAD_REFUSAL_BEFORE_MUTATION",
    );
    drop(scan);
    drop(backend);
    plan.verify();
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AgedSuffixPlan {
    schema: String,
    public: ScanPlan,
    manifest: Pin,
    app_state: Pin,
    measured_source_height: u64,
    measured_target_height: u64,
}
impl AgedSuffixPlan {
    fn verify(&self) {
        let p = &self.public;
        check(
            self.schema == "cec-aged-r07-public-suffix-plan-v1"
                && p.schema == "cec-runtime-scan-progress-public-plan-v1"
                && p.source_height == 212
                && p.target_height == 921
                && self.measured_source_height == 212
                && self.measured_target_height == 867
                && p.public_files.len() == 1842
                && (4..=64).contains(&p.source_files.len()),
            "AGED_EXACT_R07_HEIGHTS_AND_BOUNDS",
        );
        check(
            must(std::env::current_exe(), "AGED_EXE") == p.test_binary.path,
            "AGED_EXACT_IMAGE",
        );
        let run = p.closure.path.ancestors().nth(3).expect("AGED_RUN_PATH");
        check(
            run.file_name().is_some_and(|v| v == "B1-N9-07")
                && p.public_history == run.join("evidence/verify-20261009T035014-6aa68287/v000")
                && self.manifest.path == run.join("manifest.json")
                && self.app_state.path == run.join("app-state.json")
                && !p.output.starts_with(run),
            "AGED_EXACT_PUBLIC_SCOPE_NO_OLD_STATE_OUTPUT",
        );
        for (pin, digest) in [
            (
                &p.closure,
                "255f33a7fb820e3920681721ad0d4536cb72645b711255f51f13ab8ad6622ee6",
            ),
            (
                &p.config,
                "545c341c987fe2852e828e74fff9648ca465d3ada88aa1ab07d356e88c8c12d3",
            ),
            (
                &p.engine_genesis,
                "20022b7a1ca256190567134fcae37d0380c8f31eeaacf3f0ea044beb0c4ff174",
            ),
            (
                &p.observer,
                "5cec5698e8adc0878f5204d094fab7956aca334c552c0f1ab2874563595ed496",
            ),
            (
                &p.profile,
                "4f862da0bad7904599859b92ad62904b84b03b84c20a2592d7f104b82e98bad4",
            ),
            (
                &p.lock,
                "e16e280487f1671f27587c368e78e331cb19e36beb8769ee594ae16a2ee97a89",
            ),
            (
                &p.vk,
                "c271fb29e25d3a16290593e93e3d8a5bb2c167ae4e0d087f4691429fb0a2f387",
            ),
            (
                &p.cargo,
                "850109f2950faafc6bb28d978412bad862aac27caf958d6a58f8b44f102f8f59",
            ),
            (
                &self.manifest,
                "1ff0c6f7cdddf484ca474dafaefde23076add268cd9ac03aa399c4b3699ad272",
            ),
            (
                &self.app_state,
                "6e1642ba6d67cbc200895db22c30bd47a687fa436819a0f482e86539e658e391",
            ),
        ] {
            check(
                pin.sha256 == digest && sha(&read_bounded(&pin.path, 128 * 1024 * 1024)) == digest,
                "AGED_FIXED_AUTHORITY_PIN",
            );
        }
        for required in [
            "runtime_scan_replay_tests.rs",
            "runtime_backend.rs",
            "wallet_v2.rs",
            "runtime_history.rs",
        ] {
            check(
                p.source_files
                    .iter()
                    .any(|pin| pin.path.file_name().is_some_and(|v| v == required)),
                "AGED_REQUIRED_COMPILED_SOURCE_ROLES",
            );
        }
        for pin in std::iter::once(&p.test_binary).chain(p.source_files.iter()) {
            check(
                sha(&read_bounded(&pin.path, 1024 * 1024 * 1024)) == pin.sha256,
                "AGED_CURRENT_SOURCE_IMAGE_PIN",
            );
        }
        let closure: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&p.closure.path, 4 * 1024 * 1024)),
            "AGED_CLOSURE_CODEC",
        );
        check(
            closure["height"] == 921
                && closure["status"] == "PASS"
                && closure["before_after_equal"] == true,
            "AGED_H921_AUTHORITY_INDEPENDENT_OF_H867",
        );
        let config: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&p.config.path, 65536)),
            "AGED_CONFIG_CODEC",
        );
        let manifest: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&self.manifest.path, 4 * 1024 * 1024)),
            "AGED_MANIFEST_CODEC",
        );
        let app: serde_json::Value = must(
            serde_json::from_slice(&read_bounded(&self.app_state.path, 128 * 1024 * 1024)),
            "AGED_APP_STATE_CODEC",
        );
        check(
            config["expected_config_hash"] == manifest["config_hash_hex"]
                && config["expected_config_hash"] == app["config_hash_hex"]
                && config["expected_engine_sha256"] == p.engine_genesis.sha256,
            "AGED_PUBLIC_CONFIG_GENESIS_FILE_BINDING",
        );
        let mut roster = std::collections::BTreeSet::new();
        for pin in &p.public_files {
            check(
                pin.path.parent() == Some(p.public_history.as_path())
                    && roster.insert(pin.path.clone()),
                "AGED_UNIQUE_PUBLIC_ROSTER",
            );
            let relative = must(pin.path.strip_prefix(run), "AGED_CLOSURE_SCOPE");
            check(
                closure["input_files_sha256"][relative.to_str().expect("AGED_PATH")] == pin.sha256
                    && sha(&read_bounded(&pin.path, 48 * 1024 * 1024)) == pin.sha256,
                "AGED_AUTHENTICATED_PUBLIC_FILE_PIN",
            );
        }
        for height in 1..=921 {
            for kind in ["block", "commit"] {
                check(
                    roster.contains(&p.public_history.join(format!("{kind}-{height}.json"))),
                    "AGED_EXACT_COMPLETE_AUTHORITY_ROSTER",
                );
            }
        }
        for height in 213..=867 {
            let block: serde_json::Value = must(
                serde_json::from_slice(&read_bounded(
                    &p.public_history.join(format!("block-{height}.json")),
                    48 * 1024 * 1024,
                )),
                "AGED_BLOCK_CODEC",
            );
            let txs = block
                .pointer("/result/block/data/txs")
                .expect("AGED_BLOCK_TXS_FIELD");
            let count = if txs.is_null() {
                0
            } else {
                txs.as_array().expect("AGED_BLOCK_TXS_ARRAY").len()
            };
            check(
                count == if height == 867 { 4 } else { 0 },
                "AGED_EXACT_654_EMPTY_AND_FOUR_ENDPOINT_TXS",
            );
        }
    }
}
#[test]
#[ignore = "ONE separately reviewed R07 long-age public prefix component; exact private plan required"]
fn genuine_aged_public_sync_commits_exact_r07_prefix() {
    let path =
        PathBuf::from(std::env::var_os("CEC_RUNTIME_AGED_SYNC_PLAN").expect("AGED_PLAN_REQUIRED"));
    check(
        must(fs::symlink_metadata(&path), "AGED_PLAN_METADATA").mode() & 0o077 == 0,
        "AGED_PLAN_PRIVATE",
    );
    let plan: AgedSuffixPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "AGED_PLAN_CODEC",
    );
    plan.verify();
    // Original config's wallet/keyring/cache/API values are never used. Public
    // genesis/profile authority is retained; all private component state is new.
    let fixture = plan
        .public
        .fixture_with_isolated_api("aged-fresh-wallet", Some("127.0.0.1:1".parse().unwrap()));
    let result = run_sync_cost(&plan.public, &fixture, "aged", plan.measured_target_height);
    check(
        result["changed"]["native"]["checkpoints"] == 655
            && result["changed"]["fvk_probe"]["calls"] == 1,
        "AGED_ACTUAL_655_CHECKPOINT_SYNC_AND_SCAN_LOCAL_KEY",
    );
    let reopened = fixture.reopen();
    check(
        reopened.view.height() == 867
            && hex::encode(reopened.view.state_hash()) == result["selected_public_state_sha256"]
            && !reopened.wallet.store.synchronizing(),
        "AGED_AUTHENTICATED_DURABLE_PRIVATE_REOPEN",
    );
    drop(reopened);
    write600(
        &plan.public.output.join("aged-result.json"),
        &must(
            serde_json::to_vec_pretty(
                &serde_json::json!({"schema":"cec-aged-r07-public-sync-component-v1","status":"COMPONENT_PASS","authority_height":921,
            "source_height":212,"target_height":867,"suffix_checkpoints":655,"empty_checkpoints":654,"endpoint_transactions":4,
            "fresh_unfunded_wallet":true,"result":result,"native_debit":0,"old_network_api_calls":0,
            "limitations":"serial loopback public fixture; fresh crypto state disclosed; no funded command/reopen/fullissuer/live contention/sustained1000 or gate acceptance claim"}),
            ),
            "AGED_RESULT_CODEC",
        ),
    );
    plan.verify();
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DenseSuffixPlan {
    schema: String,
    authority: AgedSuffixPlan,
    measured_source_height: u64,
    measured_target_height: u64,
}
impl DenseSuffixPlan {
    fn verify(&self) {
        // Reuse the exact retained H921 authority without relaxing its original
        // H212-to-H867 aged-component contract or accessing any old private state.
        self.authority.verify();
        check(
            self.schema == "cec-dense-r07-public-suffix-plan-v1"
                && self.measured_source_height == 867
                && self.measured_target_height == 921,
            "DENSE_EXACT_R07_SUFFIX",
        );
        let p = &self.authority.public;
        let mut transactions = 0usize;
        let mut nonempty = 0usize;
        for height in 868..=921 {
            let block: serde_json::Value = must(
                serde_json::from_slice(&read_bounded(
                    &p.public_history.join(format!("block-{height}.json")),
                    48 * 1024 * 1024,
                )),
                "DENSE_BLOCK_CODEC",
            );
            let txs = block
                .pointer("/result/block/data/txs")
                .expect("DENSE_TXS_FIELD");
            let count = if txs.is_null() {
                0
            } else {
                txs.as_array().expect("DENSE_TXS_ARRAY").len()
            };
            transactions += count;
            nonempty += usize::from(count != 0);
        }
        check(
            transactions == 314 && nonempty == 30,
            "DENSE_AUTHENTICATED_RAW_ENTRY_CENSUS",
        );
    }
}
#[test]
#[ignore = "bounded genuine dense R07 public suffix; exact fresh pinned plan required"]
fn genuine_dense_public_sync_commits_exact_r07_suffix() {
    let path = PathBuf::from(
        std::env::var_os("CEC_RUNTIME_DENSE_SYNC_PLAN").expect("DENSE_PLAN_REQUIRED"),
    );
    check(
        must(fs::symlink_metadata(&path), "DENSE_PLAN_METADATA").mode() & 0o077 == 0,
        "DENSE_PLAN_PRIVATE",
    );
    let plan: DenseSuffixPlan = must(
        serde_json::from_slice(&read_bounded(&path, 4 * 1024 * 1024)),
        "DENSE_PLAN_CODEC",
    );
    plan.verify();
    let public = &plan.authority.public;
    let fixture = public
        .fixture_with_isolated_api("dense-fresh-wallet", Some("127.0.0.1:1".parse().unwrap()));
    let (result, backend) = run_sync_cost_retained_from(
        public,
        &fixture,
        "dense",
        plan.measured_source_height,
        plan.measured_target_height,
        None,
        None,
        1,
    );
    check(
        result["changed"]["native"]["checkpoints"] == 54
            && result["changed"]["fvk_probe"]["calls"] == 1,
        "DENSE_ACTUAL_54_CHECKPOINT_SYNC_AND_SCAN_LOCAL_KEY",
    );
    drop(backend);
    let reopened = fixture.reopen();
    check(
        reopened.view.height() == 921
            && hex::encode(reopened.view.state_hash()) == result["selected_public_state_sha256"]
            && !reopened.wallet.store.synchronizing(),
        "DENSE_AUTHENTICATED_DURABLE_PRIVATE_REOPEN",
    );
    drop(reopened);
    write600(
        &public.output.join("dense-result.json"),
        &must(
            serde_json::to_vec_pretty(&serde_json::json!({
                "schema":"cec-dense-r07-public-sync-component-v1", "status":"COMPONENT_PASS",
                "authority_height":921, "source_height":867, "target_height":921,
                "suffix_checkpoints":54, "raw_transactions":314, "nonempty_checkpoints":30,
                "fresh_unfunded_wallet":true, "result":result, "native_debit":0,
                "old_network_api_calls":0,
                "limitations":"serial loopback public fixture; fresh unfunded wallet; raw entries are not claimed valid payments; no funded issuer/recipient or live contention/sustained1000/capacity qualification"
            })),
            "DENSE_RESULT_CODEC",
        ),
    );
    plan.verify();
}
