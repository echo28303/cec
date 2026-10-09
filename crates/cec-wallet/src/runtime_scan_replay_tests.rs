//! Paired scheduler modes over one genuine public corpus, distinct unfunded
//! wallets, same executable. No HTTP, validators, signing, or original keys.
use super::*;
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
        let mut legacy = must(
            Wallet::create(
                &wallet,
                &keyring,
                genesis.ledger().context().network,
                genesis.ledger().context().profile,
            ),
            "SCAN_FRESH_UNFUNDED_WALLET",
        );
        let address = must(legacy.receiver(), "SCAN_FRESH_RECEIVER");
        must(
            legacy.initialize_genesis(
                &genesis.crypto(),
                genesis.ledger(),
                genesis.ledger().genesis_hash(),
            ),
            "SCAN_FRESH_GENESIS_SCAN",
        );
        drop(legacy);
        Fixture {
            config,
            genesis,
            address,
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
    type ProofResult = ProofResult;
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
    fn prove(job: NativeProofJob) -> Result<ProofResult, WorkerError> {
        RuntimeBackend::prove(job)
    }
    fn network(job: NativeNetworkJob) -> Result<NativeNetworkResult, WorkerError> {
        RuntimeBackend::network(job)
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<ProofResult, NativeNetworkResult>,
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
