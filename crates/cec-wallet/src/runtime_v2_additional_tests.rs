//! SOURCE-ONLY retained WalletV2 episodes. This cfg(test) child is wired only
//! after root source review. The bridge controls original transport processes,
//! never wallet authority. All monetary observations come from real Backend
//! Sync completion/current protected views and independent full native replay.
//! Fresh proof randomness stays within ONE original owner writer lease; no
//! wallet/signing-history clone, caller decoded capability or mock evaluator.
use super::*;
use crate::{
    runtime_actor::{Apply, Backend, Pool, WorkJob, WorkerResult},
    runtime_backend::{BackendReport, RuntimeBackend, RuntimeBackendConfig},
    runtime_ipc::{
        CommandProgress, RecoveryScope, ResponseStatus, RuntimePolicy, RuntimeRequest,
        RuntimeResponse, TypedRuntimeCommand,
    },
};
use cec_core::{
    certificate::{Certificate, Receipt, Vote},
    wire::{Frame, Phase},
};
use std::{
    ffi::CString,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);
/// Publication is visible only after complete durable bytes. Failed temporary
/// objects are retained; exact phase IDs are never overwritten or replayed.
fn atomic_publish(path: &Path, raw: &[u8]) {
    owner(
        checked(path.parent().ok_or(()), "T13_OUTPUT_PARENT"),
        true,
        false,
    );
    let seq = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temp = path.with_file_name(format!(".t13-{}-{seq}.pending", std::process::id()));
    let mut f = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&temp),
        "T13_EXCLUSIVE_TEMP",
    );
    checked(f.write_all(raw), "T13_TEMP_WRITE");
    checked(f.sync_all(), "T13_TEMP_SYNC");
    drop(f);
    use std::os::unix::ffi::OsStrExt;
    let from = checked(CString::new(temp.as_os_str().as_bytes()), "T13_PATH_CODEC");
    let to = checked(CString::new(path.as_os_str().as_bytes()), "T13_PATH_CODEC");
    need(
        unsafe {
            libc::renameat2(
                libc::AT_FDCWD,
                from.as_ptr(),
                libc::AT_FDCWD,
                to.as_ptr(),
                libc::RENAME_NOREPLACE,
            )
        } == 0,
        "T13_ATOMIC_NOREPLACE_PUBLICATION",
    );
    checked(
        checked(File::open(path.parent().unwrap()), "T13_DIRECTORY_OPEN").sync_all(),
        "T13_DIRECTORY_SYNC",
    );
}
fn json_publish(path: &Path, value: Value) {
    atomic_publish(path, &checked(serde_json::to_vec(&value), "T13_JSON_CODEC"));
}
fn pin_json(path: &Path, raw: &[u8]) -> Value {
    json!({"path":path,"sha256":hex::encode(Sha256::digest(raw))})
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BridgeResponse {
    schema: String,
    status: String,
    continuation_label: String,
    role: String,
    sequence: u32,
    action: String,
    request_sha256: String,
    plan_sha256: String,
    manifest_sha256: String,
    network_id_hex: String,
    config_hash_hex: String,
    profile_id_hex: String,
    no_initializer: bool,
    response_frames: Vec<Pin>,
}
struct Bridge {
    directory: PathBuf,
    transport: PathBuf,
    sequence: u32,
    plan_sha: String,
}
impl Bridge {
    fn new(p: &Plan) -> Self {
        let plan = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "T13_PLAN_REQUIRED",
        ));
        let transport = p
            .run_directory
            .join("evidence/recovery-convergence")
            .join(format!("llwr-v2-{}-transport-v1", p.sender_role));
        if !transport.exists() {
            new_dir(&transport);
        } else {
            owner(&transport, true, false);
        }
        Self {
            directory: checked(p.phase_directory.clone().ok_or(()), "T13_PHASE_DIRECTORY"),
            transport,
            sequence: 0,
            plan_sha: hex::encode(Sha256::digest(read(&plan, 65536, true))),
        }
    }
    fn request(
        &mut self,
        p: &Plan,
        g: &ApplicationGenesis,
        deadline: Instant,
        action: &str,
        payment: Option<(&Path, &[u8], Id)>,
        reserve: Option<(&Path, &[u8])>,
        seal: Option<Id>,
    ) -> Vec<Pin> {
        control(deadline);
        self.sequence = checked(self.sequence.checked_add(1).ok_or(()), "T13_PHASE_SEQUENCE");
        need(self.sequence <= 16, "T13_FINITE_PHASES");
        need(
            matches!(
                action,
                "hold_checkpoint_quorum"
                    | "deliver_reserve"
                    | "deliver_publish"
                    | "heal_to_committed_seal_then_hold"
                    | "heal_checkpoint_quorum"
            ),
            "T13_ACTION_ALLOWLIST",
        );
        let cx = g.ledger().context();
        let mut request = json!({"schema":"cec-llwr-v2-phase-request-v1","continuation_label":p.continuation_label,"role":p.sender_role,"sequence":self.sequence,"action":action,
            "plan_sha256":self.plan_sha,"manifest_sha256":p.original_manifest.sha256,"network_id_hex":hex::encode(cx.network),"config_hash_hex":hex::encode(cx.config),"profile_id_hex":hex::encode(cx.profile)});
        if let Some((path, raw, tx)) = payment {
            need(
                path.starts_with(&self.transport),
                "T13_TRANSPORT_PUBLIC_SCOPE",
            );
            request["payment"] = pin_json(path, raw);
            request["tx_id_hex"] = hex::encode(tx).into();
        }
        if let Some((path, raw)) = reserve {
            need(
                path.starts_with(&self.transport),
                "T13_TRANSPORT_CERT_SCOPE",
            );
            request["reserve"] = pin_json(path, raw);
        }
        if let Some(id) = seal {
            request["seal_id_hex"] = hex::encode(id).into();
        }
        let raw = checked(serde_json::to_vec(&request), "T13_REQUEST_CODEC");
        let request_sha = hex::encode(Sha256::digest(&raw));
        let path = self
            .directory
            .join(format!("request-{:04}.json", self.sequence));
        atomic_publish(&path, &raw);
        let response_path = self
            .directory
            .join(format!("response-{:04}.json", self.sequence));
        for _ in 0..3000 {
            control(deadline);
            if response_path.exists() {
                break;
            }
            thread::sleep(Duration::from_millis(100));
        }
        control(deadline);
        let r: BridgeResponse = checked(
            serde_json::from_slice(&read(&response_path, 65536, true)),
            "T13_RESPONSE_CODEC",
        );
        need(
            r.schema == "cec-llwr-v2-phase-response-v1"
                && r.status == "ACK"
                && r.continuation_label == p.continuation_label
                && r.role == p.sender_role
                && r.sequence == self.sequence
                && r.action == action
                && r.request_sha256 == request_sha
                && r.plan_sha256 == self.plan_sha
                && r.manifest_sha256 == p.original_manifest.sha256
                && r.network_id_hex == hex::encode(cx.network)
                && r.config_hash_hex == hex::encode(cx.config)
                && r.profile_id_hex == hex::encode(cx.profile)
                && r.no_initializer
                && r.response_frames.len() <= 3
                && read(&path, 65536, true) == raw,
            "T13_RESPONSE_BINDING",
        );
        for f in &r.response_frames {
            need(f.path.starts_with(&self.transport), "T13_RESPONSE_SCOPE");
            pin(f);
            owner(&f.path, false, true);
        }
        r.response_frames
    }
    /// Genuine old reserve/publish signatures are obtained before the Seal.
    /// A certificate authenticates statements only; subsequent native replay
    /// is still mandatory for monetary inclusion, exclusions and fee effects.
    fn ordinary_receipt(
        &mut self,
        p: &Plan,
        g: &ApplicationGenesis,
        deadline: Instant,
        label: &str,
        tx: Id,
        payment: &[u8],
    ) -> Vec<u8> {
        let path = self.transport.join(format!("{label}.payment"));
        atomic_publish(&path, payment);
        let reserve_frames = self.request(
            p,
            g,
            deadline,
            "deliver_reserve",
            Some((&path, payment, tx)),
            None,
            None,
        );
        let reserve = certificate(g, Phase::Reserve, tx, &reserve_frames);
        let reserve_bytes = checked(reserve.encode(), "T13_RESERVE_CERT_CODEC");
        let reserve_path = self.transport.join(format!("{label}.reserve"));
        atomic_publish(&reserve_path, &reserve_bytes);
        let publish_frames = self.request(
            p,
            g,
            deadline,
            "deliver_publish",
            Some((&path, payment, tx)),
            Some((&reserve_path, &reserve_bytes)),
            None,
        );
        let publish = certificate(g, Phase::Publish, tx, &publish_frames);
        let receipt = checked(
            Receipt::encode(payment, &reserve, &publish),
            "T13_GENUINE_RECEIPT_CODEC",
        );
        let verified = checked(
            Receipt::decode(
                &receipt,
                &g.ledger().context(),
                g.ledger().descriptor().roster(),
                cec_crypto::PAYMENT_BYTES,
            ),
            "T13_STRICT_RECEIPT_REVERIFY",
        );
        need(
            verified.payment == payment && !verified.is_recovery(),
            "T13_EXACT_ORDINARY_RECEIPT",
        );
        receipt
    }
}
fn certificate(g: &ApplicationGenesis, phase: Phase, tx: Id, frames: &[Pin]) -> Certificate {
    need(frames.len() == 3, "T13_REAL_QUORUM_FRAMES");
    let mut votes = Vec::new();
    let mut signers = BTreeSet::new();
    for f in frames {
        let raw = read(&f.path, 1024 * 1024, true);
        let frame = checked(
            Frame::decode(&raw, &g.ledger().context(), 1024 * 1024),
            "T13_NATIVE_FRAME",
        );
        need(
            frame.request_id == tx[..16]
                && frame.message_type == if phase == Phase::Reserve { 2 } else { 4 },
            "T13_VOTE_FRAME_BINDING",
        );
        let vote = checked(Vote::decode(frame.body), "T13_VOTE_CODEC");
        need(
            vote.tx == tx && vote.phase == phase && signers.insert(vote.signer),
            "T13_VOTE_BINDING",
        );
        checked(
            g.ledger()
                .descriptor()
                .roster()
                .verify_vote(&g.ledger().context(), &vote),
            "T13_STRICT_ED25519_VOTE",
        );
        votes.push(vote);
    }
    need(
        signers == BTreeSet::from([1, 2, 3]),
        "T13_EXACT_ORIGINAL_SIGNERS",
    );
    checked(
        Certificate::collect(
            &g.ledger().context(),
            g.ledger().descriptor().roster(),
            phase,
            tx,
            &votes,
        ),
        "T13_GENUINE_CERTIFICATE",
    )
}

struct Rig {
    p: Plan,
    g: Arc<ApplicationGenesis>,
    deadline: Instant,
    bridge: Bridge,
    backend: Option<RuntimeBackend>,
    sink: Arc<Mutex<Option<BackendReport>>>,
    reports: Vec<Value>,
    address: String,
    own_address: String,
    sockets: PathBuf,
    initial_height: u64,
    initial_tip: Id,
    initial_hash: Id,
    initial_burned: u128,
    initial_issued: u128,
    initial_applied: BTreeSet<Id>,
    initial_seals: BTreeSet<Id>,
    initial_tree: u64,
    initial_spent: usize,
}
impl Rig {
    fn new(role: &str) -> Self {
        let p = Plan::load_for(role);
        let deadline = Instant::now() + Duration::from_secs(p.deadline_seconds);
        need(
            head(&p) == id(&p.original_sender_head_sha256)
                && Id::from(Sha256::digest(read(
                    &p.recipient_keyring().join("current-head"),
                    4096,
                    true,
                ))) == id(&p.original_recipient_head_sha256),
            "T13_RETAINED_HEAD_BEFORE_ACTION",
        );
        new_dir(&p.evidence_directory);
        let c = p.config(false);
        let g = Arc::new(checked(
            c.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline),
            "T13_PINNED_GENESIS",
        ));
        need(
            g.ledger().payment_context().fee == 1
                && g.ledger().descriptor().recovery_v2_enabled()
                && g.ledger().genesis_hash() == id(&p.genesis_hash_hex)
                && g.ledger().context().network == id(&p.network_id_hex),
            "T13_FIXED_CONTEXT",
        );
        // Read the prospective old prefix with the actual helper. Previous role
        // effects are not double-counted: scenario baseline below is the actual
        // current retained native prefix, not this older minimum.
        let download = checked(
            runtime_history::download_suffix(
                &HistoryConfig {
                    private_network: None,
                    address: c.api_address,
                    cache: c.history_cache.clone(),
                    request_timeout: Duration::from_secs(30),
                },
                0,
                2048,
                Arc::new(AtomicBool::new(false)),
                deadline,
            ),
            "T13_REAL_INITIAL_CORPUS",
        );
        need(
            download.target_height >= p.initial_height,
            "T13_OLD_PREFIX_MISSING",
        );
        let initial_target = download.target_height;
        drop(download);
        let old = checked(
            VerifiedReplay::replay(
                &g,
                &p.native_observer.path,
                &p.engine_genesis.path,
                &c.history_cache,
                p.initial_height,
            ),
            "T13_OLD_GENUINE_PREFIX",
        );
        need(
            old.native_tip() == id(&p.initial_native_tip_sha256)
                && old.ledger().state_hash() == id(&p.initial_state_hash_hex),
            "T13_OLD_PREFIX_BINDING",
        );
        drop(old);
        let mut recipient = checked(
            Wallet::open(&p.recipient_wallet(), &p.recipient_keyring()),
            "T13_UNTOUCHED_RECIPIENT_LEASE",
        );
        let address = checked(recipient.receiver(), "T13_DURABLE_RECIPIENT_ADDRESS");
        drop(recipient);
        let sockets = p
            .socket_parent
            .join(format!("t13-{role}-{}", std::process::id()));
        new_dir(&sockets);
        need(sockets.as_os_str().len() + 17 < 104, "T13_SOCKET_BOUND");
        let environment = checked(
            RuntimeEnvironment::load_until(&p.sender_config.path, deadline),
            "T13_REAL_ENVIRONMENT",
        );
        let joint = p.sender_keyring().join("llwr-wallet-id").exists();
        let handle = checked(
            environment.start_until(
                &p.sender_config.path,
                &sockets.join("admit.sock"),
                RuntimeOpenOptions {
                    migrate_legacy: !joint,
                    offline_height: (!joint).then_some(p.initial_height),
                },
                deadline,
            ),
            "T13_RETAINED_ADMISSION",
        );
        checked(handle.shutdown(), "T13_ADMISSION_STOP");
        let (mut wallet, mut view) = p.wallet(&g);
        let own_address = checked(wallet.receiver(), "T13_DURABLE_OWNER_RETURN_ADDRESS");
        checked(wallet.refresh_view(&mut view), "T13_OWNER_VIEW_REFRESH");
        let sink = Arc::new(Mutex::new(None));
        let mut backend = make_backend(&p, g.clone(), wallet, view);
        backend.set_report_sink(sink.clone());
        let bridge = Bridge::new(&p);
        let mut r = Self {
            p,
            g,
            deadline,
            bridge,
            backend: Some(backend),
            sink,
            reports: Vec::new(),
            address,
            own_address,
            sockets,
            initial_height: 0,
            initial_tip: [0; 32],
            initial_hash: [0; 32],
            initial_burned: 0,
            initial_issued: 0,
            initial_applied: BTreeSet::new(),
            initial_seals: BTreeSet::new(),
            initial_tree: 0,
            initial_spent: 0,
        };
        // One actual Sync job plus finite coherent scan turns establishes the
        // baseline selected by the current original owner, then full comparison.
        r.wait(
            false,
            move |_, v| v.height() >= initial_target,
            "T13_ACTUAL_BASELINE_SYNC",
        );
        let full = r.oracle_restart();
        r.initial_height = full.ledger().height();
        r.initial_tip = full.native_tip();
        r.initial_hash = full.ledger().state_hash();
        r.initial_burned = full.ledger().burned();
        r.initial_issued = full.ledger().issued();
        r.initial_applied = full.ledger().applied().keys().copied().collect();
        r.initial_seals = full.ledger().recovery_seals().keys().copied().collect();
        r.initial_tree = full.ledger().tree_size();
        r.initial_spent = full.ledger().spends().len();
        drop(full);
        r
    }
    fn b(&mut self) -> &mut RuntimeBackend {
        checked(self.backend.as_mut().ok_or(()), "T13_BACKEND_LEASE")
    }
    fn command(&mut self, command: TypedRuntimeCommand) -> RuntimeResponse {
        control(self.deadline);
        let response = checked(
            self.b().execute(RuntimeRequest {
                schema: "cec-wallet-runtime-ipc-v1".into(),
                command,
            }),
            "T13_ACTUAL_BACKEND_COMMAND",
        );
        need(
            response.status != ResponseStatus::Refused,
            "T13_COMMAND_REFUSED",
        );
        response
    }
    fn tick(&mut self, proof: bool) {
        control(self.deadline);
        if proof {
            if let Some(WorkJob::Proof { ticket, job }) = checked(
                self.b().select_work(Pool::Proof),
                "T13_REAL_PROOF_SELECTION",
            ) {
                let result = RuntimeBackend::prove(job);
                control(self.deadline);
                need(result.is_ok(), "T13_REAL_PROOF_FAILURE");
                checked(
                    self.b().apply_result(ticket, WorkerResult::Proof(result)),
                    "T13_REAL_PROOF_APPLY",
                );
            }
        }
        if let Some(WorkJob::Network { ticket, job }) = checked(
            self.b().select_work(Pool::Network),
            "T13_REAL_NETWORK_SELECTION",
        ) {
            let result = RuntimeBackend::network(job);
            control(self.deadline);
            need(result.is_ok(), "T13_REAL_NETWORK_FAILURE");
            checked(
                self.b().apply_result(ticket, WorkerResult::Network(result)),
                "T13_REAL_NATIVE_APPLY",
            );
        }
        // A completed scan may consume a turn. Inspect monetary predicates only
        // after another actual scheduler turn has had its reconciliation chance.
    }
    fn wait(
        &mut self,
        proof: bool,
        mut predicate: impl FnMut(&mut WalletV2, &mut VerifiedIncremental) -> bool,
        code: &'static str,
    ) {
        for _ in 0..300 {
            self.tick(proof);
            let (w, v) = self.b().protected_fixture_wallet_view();
            let coherent = checked(w.store.metadata(), "T13_PRIVATE_FLOOR")
                .private_floor
                .as_ref()
                .is_some_and(|f| f.height == v.height());
            if coherent && predicate(w, v) {
                return;
            }
            thread::sleep(Duration::from_millis(1000));
        }
        panic!("{code}");
    }
    fn snapshot(&mut self, label: &str) {
        let value = checked(self.sink.lock(), "T13_REPORT_LOCK")
            .as_ref()
            .map(BackendReport::as_json)
            .unwrap_or(Value::Null);
        self.p.event(label, json!({"actual_backend_report":value}));
        self.reports.push(value);
    }
    fn restart(&mut self) {
        self.snapshot(&format!("restart-report-{}", self.reports.len()));
        drop(self.backend.take());
        let (w, v) = self.p.wallet(&self.g);
        let mut b = make_backend(&self.p, self.g.clone(), w, v);
        b.set_report_sink(self.sink.clone());
        self.backend = Some(b);
    }
    fn oracle_restart(&mut self) -> VerifiedReplay {
        let height = {
            let (w, v) = self.b().protected_fixture_wallet_view();
            checked(w.store.audit(), "T13_PRIVATE_AUDIT");
            v.height()
        };
        self.snapshot(&format!("oracle-report-{}", self.reports.len()));
        drop(self.backend.take());
        let full = compare(&self.p, &self.g, height, self.deadline);
        let (w, v) = self.p.wallet(&self.g);
        let mut b = make_backend(&self.p, self.g.clone(), w, v);
        b.set_report_sink(self.sink.clone());
        self.backend = Some(b);
        full
    }
    fn phase(&mut self, action: &str, seal: Option<Id>) {
        self.bridge
            .request(&self.p, &self.g, self.deadline, action, None, None, seal);
    }
    fn receipt(&mut self, label: &str, tx: Id, bytes: &[u8]) -> Vec<u8> {
        self.bridge
            .ordinary_receipt(&self.p, &self.g, self.deadline, label, tx, bytes)
    }
    fn submit(&mut self, bytes: &[u8], recovery: bool) -> Id {
        let g = self.g.clone();
        let context = g.ledger().payment_context();
        let verified = {
            let (_, v) = self.b().protected_fixture_wallet_view();
            checked(
                verify_payment(&g.crypto(), v, &context, bytes),
                "T13_PUBLIC_PAYMENT_VERIFY",
            )
        };
        let tx = *verified.tx_id();
        let response = api(
            &self.p.config(false),
            &if recovery {
                Request::SubmitRecovery {
                    payment_b64: cec_api::encode(bytes),
                }
            } else {
                Request::SubmitPayment {
                    payment_b64: cec_api::encode(bytes),
                }
            },
            self.deadline,
        );
        need(
            response["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
            "T13_NATIVE_ADMISSION_HINT_BINDING",
        );
        tx
    }
    fn policy(&mut self, enabled: bool, root: Id, bound: u32) {
        self.command(TypedRuntimeCommand::Policy {
            policy: RuntimePolicy {
                version: 1,
                enabled,
                max_candidates_per_root: bound,
                max_fee_per_root: u64::from(bound),
                aggregate_fee_limit: u64::from(bound),
                max_active_roots: 1,
                scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(root)])),
            },
        });
    }
    fn outbox(&mut self, local: [u8; 16]) -> (Id, Vec<u8>, Id) {
        let id = expanded(self.b(), local);
        self.wait(
            true,
            |w, _| {
                matches!(
                    checked(w.command_status(&id), "T13_EXACT_COMMAND_STATUS"),
                    CommandStatus::Outbox { .. }
                )
            },
            "T13_REAL_OUTBOX_TIMEOUT",
        );
        let (w, v) = self.b().protected_fixture_wallet_view();
        let tx = match checked(w.command_status(&id), "T13_OUTBOX_STATUS") {
            CommandStatus::Outbox { tx } => tx,
            _ => panic!("T13_OUTBOX_REQUIRED"),
        };
        let op = checked(
            checked(w.store.operation(&tx), "T13_OUTBOX_OPERATION").ok_or(()),
            "T13_OUTBOX_OPERATION_MISSING",
        );
        let raw = bytes(w, &op);
        need(
            checked(v.applied(&tx), "T13_HELD_PUBLIC_ABSENCE").is_none(),
            "T13_HELD_ALREADY_INCLUDED",
        );
        (tx, raw, id)
    }
    fn wait_dispatch(&mut self, command: Id) {
        let wanted = hex::encode(command);
        for _ in 0..60 {
            self.tick(true);
            let report = checked(self.sink.lock(), "T13_REPORT_LOCK")
                .as_ref()
                .map(BackendReport::as_json)
                .unwrap_or(Value::Null);
            if report["stages"].as_array().is_some_and(|stages| {
                stages
                    .iter()
                    .any(|s| s["phase"] == "network_submit_invoked" && s["id_hex"] == wanted)
            }) {
                return;
            }
            thread::sleep(Duration::from_millis(1000));
        }
        panic!("T13_REAL_CHILD_NOT_DISPATCHED");
    }
    fn budget(&mut self, root: Id) -> Value {
        let mut key = b"budget/".to_vec();
        key.extend(root);
        let (w, _) = self.b().protected_fixture_wallet_view();
        checked(
            serde_json::from_slice(&checked(
                checked(w.runtime_record(&key), "T13_ROOT_BUDGET").ok_or(()),
                "T13_ROOT_BUDGET_MISSING",
            )),
            "T13_ROOT_BUDGET_CODEC",
        )
    }
    fn successor(&mut self, amount: u64, local: [u8; 16]) -> Id {
        let address = self.address.clone();
        self.command(TypedRuntimeCommand::Send {
            command_id: hex::encode(local),
            address,
            amount,
        });
        let expanded = expanded(self.b(), local);
        self.wait(
            true,
            |w, v| match checked(w.command_status(&expanded), "T13_SUCCESSOR_COMMAND") {
                CommandStatus::Outbox { tx } => {
                    checked(v.applied(&tx), "T13_SUCCESSOR_NATIVE_QUERY").is_some()
                }
                _ => false,
            },
            "T13_SUCCESSOR_CHECKPOINT_TIMEOUT",
        );
        let (w, _) = self.b().protected_fixture_wallet_view();
        match checked(w.command_status(&expanded), "T13_SUCCESSOR_ID") {
            CommandStatus::Outbox { tx } => tx,
            _ => panic!("T13_SUCCESSOR_OUTBOX_REQUIRED"),
        }
    }
    fn seal_wait(&mut self, seal: Id, resolved: bool) {
        self.wait(
            true,
            move |_, v| {
                checked(v.seal(&seal), "T13_SEAL_NATIVE_QUERY")
                    .is_some_and(|s| !resolved || s.resolve_applied)
            },
            "T13_SEAL_NATIVE_TIMEOUT",
        );
    }
    fn require_resolve_job(&mut self, seal: Id) {
        // The actual target schedules honest native Resolve even with disabled
        // proof admission. A bridge ACK or a local timer never proves this.
        let wanted = hex::encode(seal);
        let mut seen = false;
        for _ in 0..60 {
            self.tick(true);
            let report = checked(self.sink.lock(), "T13_REPORT_LOCK")
                .as_ref()
                .map(BackendReport::as_json)
                .unwrap_or(Value::Null);
            if report["stages"].as_array().is_some_and(|stages| {
                stages
                    .iter()
                    .any(|s| s["phase"] == "resolve_recovery_rpc_invoked" && s["id_hex"] == wanted)
            }) {
                seen = true;
                break;
            }
            thread::sleep(Duration::from_millis(1000));
        }
        need(seen, "T13_TARGET_DID_NOT_SCHEDULE_NATIVE_RESOLVE");
        self.snapshot(&format!("resolve-{}", self.reports.len()));
    }
    fn finish(mut self, selected: [Id; 3], forbidden: Vec<Id>) {
        let full = self.oracle_restart();
        let l = full.ledger();
        let selected_set: BTreeSet<_> = selected.into_iter().collect();
        need(
            selected_set.len() == 3
                && l.applied()
                    .keys()
                    .filter(|tx| !self.initial_applied.contains(*tx))
                    .copied()
                    .collect::<BTreeSet<_>>()
                    == selected_set
                && forbidden.iter().all(|tx| !l.applied().contains_key(tx))
                && l.issued() == self.initial_issued
                && l.burned() == self.initial_burned + 3
                && l.tree_size() == self.initial_tree + 6
                && l.spends().len() == self.initial_spent + 6,
            "T13_EXACT_EFFECT_POPULATION_FEES",
        );
        let height = full.ledger().height();
        let tip = full.native_tip();
        let state = l.state_hash();
        let root = l.root();
        let burned = l.burned();
        let issued = l.issued();
        let controls=l.recovery_seals().iter().filter(|(id,_)|!self.initial_seals.contains(*id)).map(|(id,s)|{
            need(s.resolve_applied && s.disposition.is_some(),"T13_UNRESOLVED_FINAL_OBLIGATION");json!({"seal_id_hex":hex::encode(id),"disposition":s.disposition.unwrap() as u8,"selected_ids_hex":s.selected.iter().map(hex::encode).collect::<Vec<_>>()})}).collect::<Vec<_>>();
        self.snapshot("final-backend-report");
        drop(self.backend.take());
        for (i, o) in self.p.oracles.iter().enumerate() {
            control(self.deadline);
            let download = checked(
                runtime_history::download_suffix(
                    &HistoryConfig {
                        private_network: None,
                        address: o.address,
                        cache: o.cache.clone(),
                        request_timeout: Duration::from_secs(30),
                    },
                    0,
                    2048,
                    Arc::new(AtomicBool::new(false)),
                    self.deadline,
                ),
                "T13_FOUR_SIGNED_CORPORA",
            );
            need(
                download.target_height >= height,
                "T13_FINAL_NATIVE_PREFIX_MISSING",
            );
            drop(download);
            let other = checked(
                VerifiedReplay::replay(
                    &self.g,
                    &self.p.native_observer.path,
                    &self.p.engine_genesis.path,
                    &o.cache,
                    height,
                ),
                "T13_FOUR_FULL_NATIVE_REPLAYS",
            );
            control(self.deadline);
            need(
                other.native_tip() == tip
                    && other.ledger().state_hash() == state
                    && other.ledger().root() == root
                    && other.ledger().burned() == burned
                    && other.ledger().issued() == issued,
                "T13_FINAL_FOUR_NATIVE_DIVERGENCE",
            );
            let old = checked(
                VerifiedReplay::replay(
                    &self.g,
                    &self.p.native_observer.path,
                    &self.p.engine_genesis.path,
                    &o.cache,
                    self.initial_height,
                ),
                "T13_RETAINED_PREFIX_REVERIFY",
            );
            need(
                old.native_tip() == self.initial_tip
                    && old.ledger().state_hash() == self.initial_hash,
                "T13_RETAINED_PREFIX_CHANGED",
            );
            self.p.event(&format!("native-final-{i}"),json!({"height":height,"native_tip_hex":hex::encode(tip),"state_hash_hex":hex::encode(state),"burned_atomic":burned.to_string()}));
        }
        self.p.recheck_inputs();
        let mut report_pins = Vec::new();
        for (i, value) in self.reports.iter().enumerate() {
            let raw = checked(serde_json::to_vec(value), "T13_FINAL_REPORT_CODEC");
            need(raw.len() <= 4 * 1024 * 1024, "T13_BOUNDED_BACKEND_REPORT");
            let path = self
                .p
                .evidence_directory
                .join(format!("backend-report-{i:04}.json"));
            atomic_publish(&path, &raw);
            report_pins.push(pin_json(&path, &raw));
        }
        json_publish(
            &self.p.evidence_directory.join("result.json"),
            json!({"schema":"cec-llwr-retained-v2-additional-result-v2","status":"PASS","role":self.p.sender_role,"continuation_label":self.p.continuation_label,
            "native_initial_height":self.initial_height,"native_initial_tip_hex":hex::encode(self.initial_tip),"native_initial_state_hash_hex":hex::encode(self.initial_hash),
            "native_final_height":height,"native_final_tip_hex":hex::encode(tip),"native_final_state_hash_hex":hex::encode(state),
            "delta_effects":3,"delta_fee_atomic":"3","issued_atomic":issued.to_string(),"burned_atomic":burned.to_string(),
            "selected_ids_hex":selected.iter().map(hex::encode).collect::<Vec<_>>(),"forbidden_ids_hex":forbidden.iter().map(hex::encode).collect::<Vec<_>>(),"controls":controls,
            "actual_backend_reports":report_pins,"full_paged_native_oracle":"PASS","four_signed_corpora_comparisons":"PASS","private_clones":0,"initializers":0,"terminal_derived_budget_negative":if self.p.sender_role=="hidden" {"PASS_no_restore_fault_retained"}else{"NOT_APPLICABLE"}}),
        );
    }
}
fn make_backend(
    p: &Plan,
    g: Arc<ApplicationGenesis>,
    w: WalletV2,
    v: VerifiedIncremental,
) -> RuntimeBackend {
    checked(
        RuntimeBackend::new(
            w,
            v,
            RuntimeBackendConfig {
                private_network: None,
                endpoints: vec![p.config(false).api_address],
                rpc_timeout: Duration::from_secs(30),
                job_timeout: Duration::from_secs(p.deadline_seconds),
                max_response: MAX_JSON,
                max_sync_blocks: 128,
                genesis: g.clone(),
                observer: p.native_observer.path.clone(),
                engine_genesis: p.engine_genesis.path.clone(),
                block_cache: p.config(false).history_cache,
                public_pages: p.public_directory.clone(),
            },
            g.crypto(),
        ),
        "T13_ACTUAL_BACKEND_NEW",
    )
}
fn expanded(b: &mut RuntimeBackend, local: [u8; 16]) -> Id {
    let (w, v) = b.protected_fixture_wallet_view();
    let (_, wallet, _) = checked(w.runtime_status(), "T13_AUTHENTIC_WALLET_ID");
    let mut h = Sha256::new();
    h.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
    h.update(v.context().network);
    h.update(v.context().profile);
    h.update(wallet);
    h.update(local);
    h.finalize().into()
}
fn automatic_local(b: &mut RuntimeBackend, original: Id, ordinal: u32) -> [u8; 16] {
    let (w, v) = b.protected_fixture_wallet_view();
    let (_, wallet, _) = checked(w.runtime_status(), "T13_AUTHENTIC_WALLET_ID");
    let mut h = Sha256::new();
    h.update(b"CEC-WALLET-AUTOMATIC-RECOVERY-v1\0");
    h.update(v.context().network);
    h.update(v.context().profile);
    h.update(wallet);
    h.update(original);
    h.update(ordinal.to_be_bytes());
    let digest: Id = h.finalize().into();
    digest[..16].try_into().unwrap()
}
fn seal_id(g: &ApplicationGenesis, bytes: &[u8]) -> Id {
    checked(
        cec_core::recovery_v2::Seal {
            context: g.ledger().context(),
            payment: bytes.to_vec(),
        }
        .id(),
        "T13_REAL_SEAL_ID",
    )
}

/// Fixture-only additional driver proof from current owned notes. The output
/// address counter is durably consumed by the SAME retained owner before proof.
/// The payment is DATA until the real validators and native replay accept it.
fn other_driver_recovery(
    w: &mut WalletV2,
    v: &mut VerifiedIncremental,
    g: &ApplicationGenesis,
    real: &[Id],
    amount: u64,
    deadline: Instant,
) -> (Id, Vec<u8>, [Id; 2]) {
    need(!real.is_empty() && real.len() <= 2, "T13_REAL_INPUT_BOUND");
    let sk = checked(w.spending_key(), "T13_OWNER_KEY");
    let fvk = FullViewingKey::from(&sk);
    let mut inputs = Vec::new();
    let mut value = 0u64;
    for nf in real {
        let data = checked(
            checked(w.store.note_data(nf), "T13_NATIVE_OWNED_NOTE").ok_or(()),
            "T13_NOTE_MISSING",
        );
        let note = checked(reconstruct(&data, &fvk), "T13_REAL_NOTE_RECONSTRUCTION");
        let position = checked(data.position.ok_or(()), "T13_NOTE_POSITION");
        let path = checked(v.witness(position), "T13_NATIVE_CURRENT_WITNESS");
        need(
            checked(v.commitment(position), "T13_NOTE_COMMITMENT") == data.commitment
                && path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    == v.root()
                && checked(v.spend(nf), "T13_REAL_UNSPENT").is_none(),
            "T13_NATIVE_OWNED_INPUT_BINDING",
        );
        value = checked(
            value.checked_add(data.value).ok_or(()),
            "T13_VALUE_OVERFLOW",
        );
        inputs.push(SpendInput {
            spending_key: sk.clone(),
            note,
            path,
        });
    }
    need(
        value == checked(amount.checked_add(1).ok_or(()), "T13_VALUE_OVERFLOW"),
        "T13_FIXED_RECOVERY_AMOUNT",
    );
    let counter = checked(
        w.store.consume_counter(true),
        "T13_OTHER_DRIVER_DURABLE_COUNTER",
    );
    checked(w.refresh_view(v), "T13_OTHER_DRIVER_REFRESH");
    let anchor = checked(
        Option::<Anchor>::from(Anchor::from_bytes(v.root())).ok_or(()),
        "T13_NATIVE_ANCHOR",
    );
    let context = g.ledger().payment_context();
    control(deadline);
    let payment = checked(
        g.crypto().build_recovery_payment(
            &context,
            &inputs,
            &[PaymentOutput::new(
                fvk.address_at(counter, Scope::Internal),
                amount,
            )],
            anchor,
        ),
        "T13_OTHER_DRIVER_GENUINE_RECOVERY_PROOF",
    );
    control(deadline);
    let verified = checked(
        verify_payment(&g.crypto(), v, &context, &payment),
        "T13_OTHER_DRIVER_NATIVE_VERIFY",
    );
    need(
        verified.kind() == PaymentKind::Recovery
            && real.iter().all(|nf| verified.nullifiers().contains(nf)),
        "T13_OTHER_DRIVER_REAL_SCOPE",
    );
    (*verified.tx_id(), payment, *verified.nullifiers())
}
fn one_contender(
    selected: &SelectedIntent,
    v: &mut VerifiedIncremental,
    g: &ApplicationGenesis,
    value: u64,
    receiver: &str,
    deadline: Instant,
) -> (Id, Vec<u8>, Id) {
    let index = checked(
        selected
            .inputs
            .iter()
            .position(|i| i.note.value().inner() == value)
            .ok_or(()),
        "T13_FIXED_REAL_NOTE_VALUE",
    );
    let input = &selected.inputs[index];
    let real = selected.request.inputs[index];
    let receiver = checked(
        PaymentRequest::from_address(receiver, &v.context().network, value - 1),
        "T13_CONTENDER_RECEIVER",
    )
    .receiver;
    let anchor = checked(
        Option::<Anchor>::from(Anchor::from_bytes(selected.request.anchor)).ok_or(()),
        "T13_CONTENDER_ANCHOR",
    );
    control(deadline);
    let bytes = checked(
        g.crypto().build_payment(
            &selected.context,
            std::slice::from_ref(input),
            &[PaymentOutput::new(receiver, value - 1)],
            anchor,
        ),
        "T13_REAL_ORDINARY_CONTENDER",
    );
    control(deadline);
    let checked_payment = checked(
        verify_payment(&g.crypto(), v, &selected.context, &bytes),
        "T13_REAL_CONTENDER_VERIFY",
    );
    need(
        checked_payment.nullifiers().contains(&real),
        "T13_REAL_CONTENDER_BINDING",
    );
    (*checked_payment.tx_id(), bytes, real)
}

#[test]
#[ignore = "root-only prospective retained B1 n4 hidden continuation; actual native/crypto/IO, no initializer or rerun"]
fn retained_hidden_late_ordinary_invalidates_child_and_preserves_unspent_child_padding() {
    let mut r = Rig::new("hidden");
    let g = r.g.clone();
    let deadline = r.deadline;
    // These commands and bytes are retained from the six real child-SIGKILL
    // fixture. Never reconstruct the original wallet or redraw its child.
    let original_command = [0x61; 32];
    let child_command = [0x62; 32];
    let (
        original,
        original_bytes,
        old_child,
        old_child_bytes,
        real,
        original_dummy,
        child_dummy,
        authorized,
    ) = {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let original = match checked(
            w.command_status(&original_command),
            "T13_RETAINED_ORIGINAL_COMMAND",
        ) {
            CommandStatus::Outbox { tx } => tx,
            _ => panic!("T13_RETAINED_ORIGINAL_REQUIRED"),
        };
        let child = match checked(
            w.command_status(&child_command),
            "T13_RETAINED_CHILD_COMMAND",
        ) {
            CommandStatus::Outbox { tx } => tx,
            _ => panic!("T13_RETAINED_CHILD_REQUIRED"),
        };
        let parent = checked(
            checked(w.store.operation(&original), "T13_RETAINED_PARENT").ok_or(()),
            "T13_RETAINED_PARENT_MISSING",
        );
        let child_op = checked(
            checked(w.store.operation(&child), "T13_RETAINED_CHILD").ok_or(()),
            "T13_RETAINED_CHILD_MISSING",
        );
        need(
            parent.owned_real_inputs.len() == 1
                && child_op.owned_real_inputs == parent.owned_real_inputs
                && child_op.original == Some(original),
            "T13_RETAINED_SINGLE_REAL_LINEAGE",
        );
        let real = parent.owned_real_inputs[0];
        let parent_bytes = bytes(w, &parent);
        let child_bytes = bytes(w, &child_op);
        let context = g.ledger().payment_context();
        let p = checked(
            verify_payment(&g.crypto(), v, &context, &parent_bytes),
            "T13_RETAINED_NATIVE_PARENT",
        );
        let c = checked(
            verify_payment(&g.crypto(), v, &context, &child_bytes),
            "T13_RETAINED_NATIVE_CHILD",
        );
        need(
            p.kind() == PaymentKind::Ordinary
                && c.kind() == PaymentKind::Recovery
                && *p.tx_id() == original
                && *c.tx_id() == child
                && checked(v.applied(&original), "T13_PARENT_ABSENCE").is_none()
                && checked(v.applied(&child), "T13_CHILD_ABSENCE").is_none(),
            "T13_UNSUBMITTED_EXACT_RETAINED_BYTES",
        );
        let original_dummy = *checked(
            p.nullifiers().iter().find(|nf| **nf != real).ok_or(()),
            "T13_PARENT_PADDING",
        );
        let child_dummy = *checked(
            c.nullifiers().iter().find(|nf| **nf != real).ok_or(()),
            "T13_CHILD_PADDING",
        );
        let m = checked(w.store.metadata(), "T13_AUTHORIZED_METADATA").clone();
        (
            original,
            parent_bytes,
            child,
            child_bytes,
            real,
            original_dummy,
            child_dummy,
            m,
        )
    };
    r.policy(false, original, 1);
    r.phase("hold_checkpoint_quorum", None);
    let _hidden_receipt = r.receipt("hidden-original", original, &original_bytes);
    need(
        r.submit(&old_child_bytes, true) == old_child,
        "T13_EXACT_OLD_CHILD_ADMISSION",
    );
    let old_seal = seal_id(&g, &old_child_bytes);
    r.phase("heal_to_committed_seal_then_hold", Some(old_seal));
    r.seal_wait(old_seal, false);
    r.require_resolve_job(old_seal);
    r.phase("heal_checkpoint_quorum", None);
    r.seal_wait(old_seal, true);
    r.wait(
        true,
        |w, v| {
            checked(v.applied(&original), "T13_LATE_ORIGINAL_NATIVE").is_some()
                && checked(w.store.state_data(&original), "T13_LATE_ORIGINAL_STATE")
                    .is_some_and(|s| s.state == CurrentState::Checkpointed)
        },
        "T13_LATE_ORIGINAL_NOT_INCLUDED",
    );
    for _ in 0..4 {
        r.tick(true);
    }
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let seal = checked(
            checked(v.seal(&old_seal), "T13_OLD_SEAL").ok_or(()),
            "T13_OLD_SEAL_MISSING",
        );
        need(
            matches!(
                seal.disposition,
                Some(
                    cec_core::recovery_v2::Disposition::OrdinarySelected
                        | cec_core::recovery_v2::Disposition::AlreadyConsumed
                )
            ) && checked(v.applied(&old_child), "T13_REJECTED_CHILD_ABSENCE").is_none()
                && checked(v.spend(&real), "T13_SINGLE_REAL_WINNER") == Some(original)
                && checked(v.spend(&original_dummy), "T13_INCLUDED_ORDINARY_PADDING")
                    == Some(original)
                && checked(v.spend(&child_dummy), "T13_REJECTED_CHILD_PADDING").is_none(),
            "T13_REAL_TERMINAL_WITH_UNSPENT_CHILD_PADDING",
        );
        let immutable_parent = checked(
            checked(w.store.operation(&original), "T13_IMMUTABLE_PARENT").ok_or(()),
            "T13_PARENT_MISSING",
        );
        let immutable_child = checked(
            checked(w.store.operation(&old_child), "T13_IMMUTABLE_CHILD").ok_or(()),
            "T13_CHILD_MISSING",
        );
        need(
            checked(w.store.live_child(&original), "T13_LIVE_CHILD_RETIREMENT").is_none()
                && checked(
                    w.store.child_invalidation(&old_child),
                    "T13_CHILD_INVALIDATION",
                )
                .is_some()
                && checked(w.store.lock_data(&real), "T13_INCLUDED_REAL_LOCK").is_none()
                && bytes(w, &immutable_parent) == original_bytes
                && bytes(w, &immutable_child) == old_child_bytes,
            "T13_CHILD_INVALIDATED_BEFORE_PARENT_TERMINAL",
        );
        let m = checked(w.store.metadata(), "T13_LATE_METADATA");
        need(
            m.active_ordinary == 0
                && m.active_recovery == 0
                && m.completion.ordinary_open == 0
                && m.completion.recovery_open == 0
                && m.completion.object_remaining == 0
                && m.completion.head_remaining == 0
                && m.completion.future_object_remaining == 0
                && m.completion.future_head_remaining == 0
                && m.next_change == authorized.next_change
                && m.operation_count == authorized.operation_count
                && m.intent_count == authorized.intent_count
                && m.completion.future_object_drawn_highwater
                    == authorized.completion.future_object_drawn_highwater,
            "T13_LATE_INCLUDED_NO_REFUND_OR_CAPACITY_DEBT",
        );
        need(
            checked(
                w.runtime_command_retired(&g.crypto(), v, child_command),
                "T13_OLD_CHILD_RETIRED",
            ),
            "T13_OLD_CHILD_RETIRED_FALSE",
        );
    }
    let full = r.oracle_restart();
    need(
        full.ledger().burned() == r.initial_burned + 1,
        "T13_HIDDEN_FIRST_FEE",
    );
    drop(full);
    // Newly selected change99 is genuine owner money. Capture a second
    // ordinary98 before its replacement; keep its real child worker result
    // unpublished while native Resolve includes that exact parent.
    let parent_local = [0xb1; 16];
    let address = r.address.clone();
    r.command(TypedRuntimeCommand::Prepare {
        command_id: hex::encode(parent_local),
        address,
        amount: 98,
    });
    let (new_parent, new_parent_bytes, _parent_command) = r.outbox(parent_local);
    let (new_real, external_id, external_bytes, external_scope) = {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let parent = checked(
            checked(w.store.operation(&new_parent), "T13_NEW_PARENT_OPERATION").ok_or(()),
            "T13_NEW_PARENT_MISSING",
        );
        need(
            parent.owned_real_inputs.len() == 1,
            "T13_NEW_PARENT_SINGLE_REAL",
        );
        let real = parent.owned_real_inputs[0];
        let (tx, raw, scope) = other_driver_recovery(w, v, &g, &[real], 98, deadline);
        (real, tx, raw, scope)
    };
    r.phase("hold_checkpoint_quorum", None);
    let _late_new_receipt = r.receipt("new-hidden-parent", new_parent, &new_parent_bytes);
    r.policy(true, new_parent, 1);
    // Same stable automatic child ID is explicitly queued under the genuine
    // enabled policy. No Proof selection occurs in this parent process.
    let child_local = automatic_local(r.b(), new_parent, 0);
    let child_id = expanded(r.b(), child_local);
    r.command(TypedRuntimeCommand::Recover {
        command_id: hex::encode(child_local),
        original_tx_id_hex: hex::encode(new_parent),
    });
    queued_shape(r.b(), child_id, true);
    precharge_crash(&mut r, child_local, child_id, new_parent);
    let reserved = {
        let (w, _) = r.b().protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_PRECHARGE_CHILD_METADATA").clone();
        need(
            matches!(
                checked(w.command_status(&child_id), "T13_PRECHARGE_CHILD_STATE"),
                CommandStatus::Reserved
            ) && checked(w.store.intent_data(&child_id), "T13_PRECHARGE_CHILD_INTENT").original
                == Some(new_parent),
            "T13_REAL_PREPARED_CHILD_AFTER_SIGKILL",
        );
        m
    };
    queued_shape(r.b(), child_id, false);
    r.policy(false, new_parent, 1);
    need(
        r.submit(&external_bytes, true) == external_id,
        "T13_OTHER_DRIVER_EXACT_SEAL_SUBMISSION",
    );
    let second_seal = seal_id(&g, &external_bytes);
    r.phase("heal_to_committed_seal_then_hold", Some(second_seal));
    r.seal_wait(second_seal, false);
    r.require_resolve_job(second_seal);
    r.phase("heal_checkpoint_quorum", None);
    r.seal_wait(second_seal, true);
    r.wait(
        false,
        |w, v| {
            checked(v.applied(&new_parent), "T13_INCLUDED_PARENT_NATIVE").is_some()
                && checked(w.store.state_data(&new_parent), "T13_INCLUDED_PARENT_STATE")
                    .is_some_and(|s| s.state == CurrentState::Checkpointed)
        },
        "T13_PREPARED_CHILD_PARENT_NOT_INCLUDED",
    );
    for _ in 0..4 {
        need(
            checked(
                r.b().select_work(Pool::Proof),
                "T13_INCLUDED_PREPARED_CHILD_RECONCILE",
            )
            .is_none(),
            "T13_INCLUDED_PARENT_NEW_CHILD_PROOF",
        );
    }
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_INCLUDED_PREPARED_CHILD_FINAL").clone();
        need(
            matches!(
                checked(w.command_status(&child_id), "T13_CHILD_IMMUTABLE_PREPARED"),
                CommandStatus::Reserved
            ) && checked(
                w.store.terminal_prepared_parent(&child_id),
                "T13_CHILD_TERMINAL_MARKER",
            ) == Some(new_parent)
                && checked(
                    w.runtime_command_retired(&g.crypto(), v, child_id),
                    "T13_INCLUDED_PREPARED_CHILD_RETIRED",
                )
                && checked(
                    w.runtime_original_retired(&g.crypto(), v, new_parent),
                    "T13_INCLUDED_PARENT_ROW_RETIRED",
                )
                && checked(w.store.lock_data(&new_real), "T13_INCLUDED_CHILD_LOCK").is_none()
                && m.active_ordinary == 0
                && m.active_recovery == 0
                && m.completion.ordinary_open == 0
                && m.completion.recovery_open == 0
                && m.completion.object_remaining == 0
                && m.completion.head_remaining == 0
                && m.completion.future_object_remaining == 0
                && m.completion.future_head_remaining == 0
                && m.operation_count == reserved.operation_count
                && m.intent_count == reserved.intent_count
                && m.next_change == reserved.next_change
                && m.completion.future_object_drawn_highwater
                    == reserved.completion.future_object_drawn_highwater,
            "T13_INCLUDED_PARENT_PREPARED_CHILD_DEBT",
        );
        need(
            checked(v.applied(&external_id), "T13_EXTERNAL_CHILD_ABSENCE").is_none()
                && external_scope
                    .iter()
                    .filter(|nf| **nf != new_real)
                    .all(|nf| checked(v.spend(nf), "T13_EXTERNAL_UNSPENT_PADDING").is_none()),
            "T13_EXTERNAL_REAL_TERMINAL_NOT_DUMMY_TERMINAL",
        );
    }
    // No worker was issued before the selected-head kill, hence no fabricated
    // late ticket/result here. The recipient subepisode below tests a charged
    // child flight and Withheld tests a genuine ordinary held flight.
    retired_queue_shape(r.b(), child_id, 0, &g.crypto());
    r.restart();
    let (w, v) = r.b().protected_fixture_wallet_view();
    need(
        checked(
            w.runtime_command_retired(&g.crypto(), v, child_id),
            "T13_PREPARED_CHILD_REOPEN_TERMINAL",
        ),
        "T13_PREPARED_CHILD_REOPEN_REGRESSION",
    );
    // Recipient actually owns1+98 (99) from TWO genuine included originals;
    // its native current witnesses authorize the third,98, monetary effect.
    let (successor, rejected_recipient_driver) =
        recipient_successor(&mut r, [original, new_parent], 98, [0xb3; 16]);
    r.wait(
        true,
        |_, v| checked(v.applied(&successor), "T13_RECIPIENT_SUCCESSOR_NATIVE").is_some(),
        "T13_RECIPIENT_SUCCESSOR_TIMEOUT",
    );
    let (w, v) = r.b().protected_fixture_wallet_view();
    let owned = checked(
        w.received_spendability(v, &g.crypto(), successor),
        "T13_OWNER_SUCCESSOR_NATIVE_WITNESS",
    );
    need(
        owned.included
            && owned.owned_output_count > 0
            && owned.witness_verified_output_count == owned.owned_output_count,
        "T13_OWNER_SUCCESSOR_NOT_SPENDABLE",
    );
    r.finish(
        [original, new_parent, successor],
        vec![old_child, external_id, rejected_recipient_driver],
    );
}

#[test]
#[ignore = "root-only prospective retained B1 n4 continuation; genuine native partial invalidation/topup, no initializer/rerun"]
fn retained_continuation_partial_child_invalidation_policy_exhaustion_and_real_survivor() {
    let mut r = Rig::new("continuation");
    let g = r.g.clone();
    let deadline = r.deadline;
    let address = r.address.clone();
    // Counterexample60→59 derives from the selected owner's exact current
    // witness before the original and first child reserve their scopes.
    let (parent, parent_bytes, contender, contender_bytes, consumed, survivor) = {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let request = checked(
            PaymentRequest::from_address(&address, &v.context().network, 99),
            "T13_ORIGINAL99_REQUEST",
        );
        let selected = checked(
            w.select_payment(v, [0xc1; 32], &request),
            "T13_ORIGINAL60_40_SELECTION",
        );
        need(selected.inputs.len() == 2, "T13_TWO_REAL_ORIGINAL");
        let (tx, bytes, nf) = one_contender(&selected, v, &g, 60, &address, deadline);
        let survivor = *checked(
            selected.request.inputs.iter().find(|n| **n != nf).ok_or(()),
            "T13_REAL40_SURVIVOR",
        );
        // Actual Backend Prepare gets its own same selection after the fixture
        // DATA proof; the contender creates no financial reservation.
        (
            selected.request.inputs.clone(),
            selected,
            tx,
            bytes,
            nf,
            survivor,
        )
    };
    drop(parent_bytes); // immutable selected data was only a fixture witness
    let original_local = [0xc1; 16];
    r.command(TypedRuntimeCommand::Prepare {
        command_id: hex::encode(original_local),
        address: r.address.clone(),
        amount: 99,
    });
    let (original, original_bytes, original_command) = r.outbox(original_local);
    {
        let (w, _) = r.b().protected_fixture_wallet_view();
        let op = checked(
            checked(w.store.operation(&original), "T13_ACTOR_ORIGINAL").ok_or(()),
            "T13_ACTOR_ORIGINAL_MISSING",
        );
        need(
            op.owned_real_inputs == parent,
            "T13_EXACT_ORIGINAL_REAL_SET",
        );
    }
    r.phase("hold_checkpoint_quorum", None);
    let _contender_receipt = r.receipt("real60-winner", contender, &contender_bytes);
    r.policy(true, original, 1);
    let local1 = automatic_local(r.b(), original, 0);
    let (child1, child1_bytes, command1) = r.outbox(local1);
    r.wait_dispatch(command1);
    // The first recovery outbox is automatically released; one actual Network
    // turn submits its Seal while the bridge holds native checkpoint quorum.
    // (Submission failure is retained, never converted into native validity.)
    let first_seal = seal_id(&g, &child1_bytes);
    r.policy(false, original, 1);
    let budget = r.budget(original);
    need(
        budget["candidates"] == 1 && budget["reserved_fee"] == 1,
        "T13_FIRST_CANDIDATE_DURABLE_CHARGE",
    );
    let authorized = {
        let (w, _) = r.b().protected_fixture_wallet_view();
        checked(w.store.metadata(), "T13_FIRST_CHILD_METADATA").clone()
    };
    r.phase("heal_to_committed_seal_then_hold", Some(first_seal));
    r.seal_wait(first_seal, false);
    r.require_resolve_job(first_seal);
    r.phase("heal_checkpoint_quorum", None);
    r.seal_wait(first_seal, true);
    r.wait(
        true,
        |w, v| {
            checked(v.applied(&contender), "T13_REAL60_NATIVE_WINNER").is_some()
                && checked(
                    w.store.child_invalidation(&child1),
                    "T13_FIRST_CHILD_INVALIDATION",
                )
                .is_some()
        },
        "T13_PARTIAL_CHILD_INVALIDATION_TIMEOUT",
    );
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        need(
            checked(v.spend(&consumed), "T13_CONSUMED_REAL") == Some(contender)
                && checked(v.spend(&survivor), "T13_SURVIVOR_UNSPENT").is_none()
                && checked(v.applied(&child1), "T13_INVALIDATED_CHILD_ABSENCE").is_none()
                && checked(w.store.live_child(&original), "T13_WHOLE_CANDIDATE_CLOSED").is_none()
                && w.selected_outbox(&g.crypto(), v, command1).is_err(),
            "T13_WHOLE_CANDIDATE_INVALIDATION_REQUIRED",
        );
        let lock = checked(
            checked(w.store.lock_data(&survivor), "T13_SURVIVOR_LOCK").ok_or(()),
            "T13_SURVIVOR_UNLOCKED",
        );
        need(
            lock.original == original && lock.current_child.is_none(),
            "T13_SURVIVOR_OWNERSHIP",
        );
        let m = checked(w.store.metadata(), "T13_DISABLED_RESERVATIONS");
        need(
            m.active_ordinary == 1
                && m.active_recovery == 0
                && m.next_change == authorized.next_change
                && m.operation_count == authorized.operation_count,
            "T13_DISABLE_REFUNDED_OR_RELEASED_REAL_SURVIVOR",
        );
    }
    r.restart();
    r.policy(true, original, 1);
    for _ in 0..4 {
        r.tick(true);
        thread::sleep(Duration::from_millis(1000));
    }
    need(
        r.budget(original) == budget,
        "T13_EXHAUSTED_POLICY_NEW_DEBIT",
    );
    {
        let (w, _) = r.b().protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_EXHAUSTED_PRIVATE");
        need(
            m.next_change == authorized.next_change
                && m.operation_count == authorized.operation_count
                && m.intent_count == authorized.intent_count,
            "T13_EXHAUSTED_POLICY_NEW_COUNTER_OR_CHILD",
        );
    }
    // An explicit bounded policy topup precedes the fresh REAL40 candidate.
    r.policy(true, original, 2);
    let local2 = automatic_local(r.b(), original, 1);
    let (child2, child2_bytes, _command2) = r.outbox(local2);
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let old = checked(
            checked(w.store.operation(&child1), "T13_OLD_CHILD_RETAINED").ok_or(()),
            "T13_OLD_CHILD_MISSING",
        );
        let op = checked(
            checked(w.store.operation(&child2), "T13_SURVIVOR_CHILD").ok_or(()),
            "T13_SURVIVOR_CHILD_MISSING",
        );
        need(
            child2 != child1
                && op.original == Some(original)
                && op.owned_real_inputs == vec![survivor]
                && op.candidate_scope.contains(&survivor)
                && !op.candidate_scope.contains(&consumed)
                && bytes(w, &old) == child1_bytes
                && checked(v.applied(&original), "T13_ORIGINAL_ABSENCE").is_none(),
            "T13_REPLACEMENT_IS_GENUINE_OWNED_REAL_SURVIVOR",
        );
    }
    let second_seal = seal_id(&g, &child2_bytes);
    r.seal_wait(second_seal, true);
    r.wait(
        true,
        |w, v| {
            checked(v.applied(&child2), "T13_SURVIVOR_CHILD_INCLUDED").is_some()
                && checked(w.store.state_data(&original), "T13_RECOVERED_PARENT")
                    .is_some_and(|s| s.state == CurrentState::Recovered)
        },
        "T13_GENUINE_SURVIVOR_NOT_RECOVERED",
    );
    for _ in 0..4 {
        r.tick(true);
    }
    let charged = r.budget(original);
    need(
        charged["candidates"] == 2 && charged["reserved_fee"] == 2 && charged["closed"] == true,
        "T13_TOPUP_CHARGE_HIGHWATER_REFUNDED",
    );
    r.restart();
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_RECOVERED_RESTART");
        need(
            m.active_ordinary == 0
                && m.active_recovery == 0
                && m.completion.ordinary_open == 0
                && m.completion.recovery_open == 0
                && checked(
                    w.runtime_command_retired(&g.crypto(), v, original_command),
                    "T13_RECOVERED_PARENT_RETIRED",
                )
                && checked(w.store.state_data(&child2), "T13_RECOVERED_CHILD_STATE")
                    .is_some_and(|s| s.state == CurrentState::Checkpointed),
            "T13_RECOVERED_RESTART_DEBT",
        );
        let owned = checked(
            w.received_spendability(v, &g.crypto(), child2),
            "T13_RECOVERY_OWNER_WITNESS",
        );
        need(
            owned.included
                && owned.owned_output_count > 0
                && owned.witness_verified_output_count == owned.owned_output_count,
            "T13_RECOVERY_OUTPUT_NOT_OWNER_SPENDABLE",
        );
    }
    let successor = r.successor(38, [0xc3; 16]);
    r.finish([contender, child2, successor], vec![original, child1]);
}

#[test]
#[ignore = "root-only prospective retained B1 n4 extension; genuine other-driver Seal/no private child, no initializer/rerun"]
fn retained_extension_external_seal_discovery_without_private_child() {
    let mut r = Rig::new("extension");
    let g = r.g.clone();
    let deadline = r.deadline;
    let address = r.address.clone();
    let (contender, contender_bytes, consumed, original_real) = {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let request = checked(
            PaymentRequest::from_address(&address, &v.context().network, 99),
            "T13_EXTENSION_ORIGINAL_REQUEST",
        );
        let selected = checked(
            w.select_payment(v, [0xd1; 32], &request),
            "T13_EXTENSION_ORIGINAL_SELECTION",
        );
        need(
            selected
                .inputs
                .iter()
                .map(|i| i.note.value().inner())
                .collect::<BTreeSet<_>>()
                == BTreeSet::from([60, 40]),
            "T13_EXTENSION_MINIMUM_ORIGINAL60_40",
        );
        let (tx, raw, nf) = one_contender(&selected, v, &g, 60, &address, deadline);
        (tx, raw, nf, selected.request.inputs.clone())
    };
    let local = [0xd1; 16];
    r.command(TypedRuntimeCommand::Prepare {
        command_id: hex::encode(local),
        address: r.address.clone(),
        amount: 99,
    });
    let (original, original_bytes, original_command) = r.outbox(local);
    r.policy(true, original, 1);
    let queued_local = automatic_local(r.b(), original, 0);
    let queued_id = expanded(r.b(), queued_local);
    r.command(TypedRuntimeCommand::Recover {
        command_id: hex::encode(queued_local),
        original_tx_id_hex: hex::encode(original),
    });
    queued_shape(r.b(), queued_id, true);
    r.policy(false, original, 1);
    need(
        r.submit(&contender_bytes, false) == contender,
        "T13_EXTENSION_REAL60_SUBMITTED",
    );
    r.wait(
        true,
        |_, v| checked(v.applied(&contender), "T13_EXTENSION_NATIVE60_WINNER").is_some(),
        "T13_EXTENSION_WINNER_TIMEOUT",
    );
    queued_shape(r.b(), queued_id, true);
    let survivor = *checked(
        original_real.iter().find(|nf| **nf != consumed).ok_or(()),
        "T13_EXTENSION_REAL40_SURVIVOR",
    );
    let (external, external_bytes, scope, prior, extra) = {
        let (w, v) = r.b().protected_fixture_wallet_view();
        need(
            checked(w.store.live_child(&original), "T13_NO_PRIVATE_CHILD").is_none(),
            "T13_UNEXPECTED_PRIVATE_CHILD",
        );
        let mut found = None;
        let mut cursor: Option<Vec<u8>> = None;
        let mut ended = false;
        for _ in 0..16 {
            let (ids, next) = checked(
                w.store.candidate_ids_seek(cursor.as_deref(), 8),
                "T13_EXTRA_NOTE_PAGE",
            );
            for nf in ids {
                let note = checked(
                    checked(w.store.note_data(&nf), "T13_EXTRA_OWNED_NOTE").ok_or(()),
                    "T13_EXTRA_NOTE_MISSING",
                );
                if note.value == 50 && checked(v.spend(&nf), "T13_EXTRA_NOTE_UNSPENT").is_none() {
                    need(found.replace(nf).is_none(), "T13_EXTRA_NOTE_AMBIGUOUS");
                }
            }
            if next.is_none() {
                ended = true;
                break;
            }
            cursor = next;
        }
        need(ended, "T13_FIXTURE_NOTE_POPULATION_EXCEEDS_BOUND");
        let extra = checked(found.ok_or(()), "T13_EXTRA50_GENUINE_NOTE_REQUIRED");
        need(
            !original_real.contains(&extra),
            "T13_OTHER_DRIVER_ADDITIONAL_OWNED_INPUT",
        );
        let prior = checked(w.store.metadata(), "T13_OTHER_DRIVER_BEFORE").clone();
        let (tx, raw, scope) = other_driver_recovery(w, v, &g, &[survivor, extra], 89, deadline);
        (tx, raw, scope, prior, extra)
    };
    {
        let (w, _) = r.b().protected_fixture_wallet_view();
        let after = checked(w.store.metadata(), "T13_OTHER_DRIVER_AFTER");
        need(
            after.intent_count == prior.intent_count
                && after.operation_count == prior.operation_count
                && after.active_recovery == 0
                && after.next_change != prior.next_change,
            "T13_OTHER_DRIVER_NO_PRIVATE_CHILD_OR_COUNTER_REUSE",
        );
    }
    r.phase("hold_checkpoint_quorum", None);
    need(
        r.submit(&external_bytes, true) == external,
        "T13_OTHER_DRIVER_EXACT_ADMISSION",
    );
    let sid = seal_id(&g, &external_bytes);
    r.phase("heal_to_committed_seal_then_hold", Some(sid));
    r.seal_wait(sid, false);
    r.require_resolve_job(sid);
    r.phase("heal_checkpoint_quorum", None);
    r.seal_wait(sid, true);
    r.wait(
        true,
        |_, v| checked(v.applied(&external), "T13_OTHER_DRIVER_NATIVE_EFFECT").is_some(),
        "T13_OTHER_DRIVER_NATIVE_TIMEOUT",
    );
    for _ in 0..4 {
        r.tick(true);
    }
    {
        let (w, v) = r.b().protected_fixture_wallet_view();
        let seal = checked(
            checked(v.seal(&sid), "T13_OTHER_DRIVER_SELECTED_SEAL").ok_or(()),
            "T13_OTHER_DRIVER_SEAL_MISSING",
        );
        need(
            seal.resolve_applied
                && seal.disposition == Some(cec_core::recovery_v2::Disposition::RecoverySelected)
                && seal.selected == vec![external]
                && checked(v.applied(&original), "T13_EXTERNAL_PARENT_ABSENCE").is_none()
                && checked(v.spend(&survivor), "T13_EXTERNAL_REAL40_SPENT") == Some(external)
                && checked(v.spend(&extra), "T13_EXTERNAL_EXTRA50_SPENT") == Some(external)
                && scope
                    .iter()
                    .all(|nf| checked(v.spend(nf), "T13_EXTERNAL_FULL_SCOPE") == Some(external))
                && checked(w.store.live_child(&original), "T13_EXTERNAL_NO_LOCAL_CHILD").is_none()
                && checked(
                    w.runtime_command_retired(&g.crypto(), v, original_command),
                    "T13_EXTERNAL_TERMINAL_PARENT",
                ),
            "T13_OTHER_DRIVER_SEAL_NOT_GENUINE_TERMINAL",
        );
        let retained = checked(
            checked(
                w.store.operation(&original),
                "T13_EXTERNAL_IMMUTABLE_PARENT",
            )
            .ok_or(()),
            "T13_EXTERNAL_PARENT_MISSING",
        );
        need(
            bytes(w, &retained) == original_bytes,
            "T13_EXTERNAL_ORIGINAL_REWRITTEN",
        );
        let m = checked(w.store.metadata(), "T13_EXTERNAL_TERMINAL_DEBT");
        need(
            m.active_ordinary == 0
                && m.active_recovery == 0
                && m.completion.ordinary_open == 0
                && m.completion.recovery_open == 0
                && m.completion.object_remaining == 0
                && m.completion.head_remaining == 0
                && m.completion.future_object_remaining == 0
                && m.completion.future_head_remaining == 0,
            "T13_EXTERNAL_NO_LOCAL_CHILD_TERMINAL_DEBT",
        );
        let owned = checked(
            w.received_spendability(v, &g.crypto(), external),
            "T13_OTHER_DRIVER_OWNER_WITNESS",
        );
        need(
            owned.included
                && owned.owned_output_count > 0
                && owned.witness_verified_output_count == owned.owned_output_count,
            "T13_OTHER_DRIVER_OUTPUT_NOT_SPENDABLE",
        );
        need(
            checked(
                w.runtime_record(&[b"budget/".as_slice(), &original].concat()),
                "T13_DISABLED_NO_ROOT_BUDGET",
            )
            .is_none(),
            "T13_DISABLED_TARGET_CHARGED_PRIVATE_CANDIDATE",
        );
    }
    retired_queue_shape(r.b(), queued_id, 0, &g.crypto());
    r.restart();
    retired_queue_shape(r.b(), queued_id, 0, &g.crypto());
    let successor = r.successor(88, [0xd3; 16]);
    r.finish([contender, external, successor], vec![original]);
}

/// The third hidden effect is a genuine recipient ordinary98 selected by
/// native Resolve. Its charged child stays unpublished in a real worker flight;
/// inclusion retires its actual financial intent before the late result arrives.
fn recipient_successor(r: &mut Rig, incoming: [Id; 2], amount: u64, local: [u8; 16]) -> (Id, Id) {
    let height = {
        let (_, v) = r.b().protected_fixture_wallet_view();
        v.height()
    };
    let rc = r.p.config(true);
    let g = r.g.clone();
    let deadline = r.deadline;
    let download = checked(
        runtime_history::download_suffix(
            &HistoryConfig {
                private_network: None,
                address: rc.api_address,
                cache: rc.history_cache.clone(),
                request_timeout: Duration::from_secs(30),
            },
            0,
            2048,
            Arc::new(AtomicBool::new(false)),
            deadline,
        ),
        "T13_RECIPIENT_REAL_CORPUS",
    );
    need(
        download.target_height >= height,
        "T13_RECIPIENT_PREFIX_MISSING",
    );
    drop(download);
    let env = checked(
        RuntimeEnvironment::load_until(&r.p.recipient_config.path, deadline),
        "T13_RECIPIENT_REAL_ENVIRONMENT",
    );
    let socket = r.sockets.join("recipient.sock");
    let daemon = checked(
        env.start_until(
            &r.p.recipient_config.path,
            &socket,
            RuntimeOpenOptions {
                migrate_legacy: true,
                offline_height: Some(height),
            },
            deadline,
        ),
        "T13_RECIPIENT_COHERENT_ADMISSION",
    );
    r.reports
        .push(daemon.report_snapshot().unwrap_or(Value::Null));
    checked(daemon.shutdown(), "T13_RECIPIENT_ADMISSION_STOP");
    let (mut wallet, mut view) = config_wallet(&rc, &g);
    for tx in incoming {
        let owned = checked(
            wallet.received_spendability(&mut view, &g.crypto(), tx),
            "T13_RECIPIENT_EXACT_OWNED_WITNESS",
        );
        need(
            owned.included
                && owned.owned_output_count > 0
                && owned.witness_verified_output_count == owned.owned_output_count,
            "T13_RECIPIENT_NOT_OWNER_SPENDABLE",
        );
    }
    // Build the independent driver's genuine proof under this same recipient
    // lease before selecting its actual financial ordinary/child intents.
    let request = checked(
        PaymentRequest::from_address(&r.own_address, &view.context().network, amount),
        "T13_RECIPIENT_SUCCESSOR_REQUEST",
    );
    let selected = checked(
        wallet.select_payment(&mut view, [0xb3; 32], &request),
        "T13_RECIPIENT_GENUINE_SELECTION",
    );
    need(
        selected.inputs.len() == 2
            && selected
                .inputs
                .iter()
                .map(|i| i.note.value().inner())
                .collect::<BTreeSet<_>>()
                == BTreeSet::from([1, 98]),
        "T13_RECIPIENT_FIXED1_98_POPULATION",
    );
    let real = selected.request.inputs.clone();
    drop(selected);
    let (external, external_bytes, external_scope) =
        other_driver_recovery(&mut wallet, &mut view, &g, &real, 98, deadline);
    let mut backend = config_backend(&r.p, &rc, g.clone(), wallet, view);
    let sink = Arc::new(Mutex::new(None));
    backend.set_report_sink(sink.clone());
    execute_backend(
        &mut backend,
        TypedRuntimeCommand::Prepare {
            command_id: hex::encode(local),
            address: r.own_address.clone(),
            amount,
        },
    );
    let parent_command = expanded(&mut backend, local);
    backend_wait(
        &mut backend,
        deadline,
        true,
        |w, _| {
            matches!(
                checked(
                    w.command_status(&parent_command),
                    "T13_RECIPIENT_HELD_STATUS"
                ),
                CommandStatus::Outbox { .. }
            )
        },
        "T13_RECIPIENT_HELD_TIMEOUT",
    );
    let (parent, parent_bytes) = {
        let (w, v) = backend.protected_fixture_wallet_view();
        let parent = match checked(
            w.command_status(&parent_command),
            "T13_RECIPIENT_HELD_STATUS",
        ) {
            CommandStatus::Outbox { tx } => tx,
            _ => panic!("T13_RECIPIENT_HELD_REQUIRED"),
        };
        let op = checked(
            checked(w.store.operation(&parent), "T13_RECIPIENT_PUBLISHED_OUTBOX").ok_or(()),
            "T13_RECIPIENT_OUTBOX_MISSING",
        );
        need(
            op.owned_real_inputs == real
                && checked(v.applied(&parent), "T13_RECIPIENT_HELD_ABSENCE").is_none(),
            "T13_RECIPIENT_GENUINE_PUBLISHED_ORIGINAL",
        );
        (parent, bytes(w, &op))
    };
    r.phase("hold_checkpoint_quorum", None);
    let _ordinary_receipt = r.receipt("recipient-successor", parent, &parent_bytes);
    execute_backend(
        &mut backend,
        TypedRuntimeCommand::Policy {
            policy: policy_value(true, parent, 1),
        },
    );
    let child_local = automatic_local(&mut backend, parent, 0);
    let child_id = expanded(&mut backend, child_local);
    execute_backend(
        &mut backend,
        TypedRuntimeCommand::Recover {
            command_id: hex::encode(child_local),
            original_tx_id_hex: hex::encode(parent),
        },
    );
    let (ticket, job) = loop {
        control(deadline);
        match checked(
            backend.select_work(Pool::Proof),
            "T13_RECIPIENT_CHILD_REAL_SELECTION",
        ) {
            Some(WorkJob::Proof { ticket, job }) => {
                need(ticket.id == child_id, "T13_RECIPIENT_CHILD_REAL_TICKET");
                break (ticket, job);
            }
            Some(_) => panic!("T13_RECIPIENT_CHILD_POOL"),
            None => thread::sleep(Duration::from_millis(100)),
        }
    };
    let late = RuntimeBackend::prove(job);
    control(deadline);
    need(late.is_ok(), "T13_RECIPIENT_CHILD_GENUINE_WORKER_RESULT");
    let charged = {
        let (w, _) = backend.protected_fixture_wallet_view();
        let row = runtime_json(w, &[b"command/".as_slice(), &child_id].concat());
        let budget = runtime_json(w, &[b"budget/".as_slice(), &parent].concat());
        need(
            row["charged"] == true
                && row["fee_reserved"] == 1
                && row["generation"] == ticket.generation
                && row["tx"].is_null()
                && budget["candidates"] == 1
                && budget["reserved_fee"] == 1
                && budget["closed"] == false
                && matches!(
                    checked(w.command_status(&child_id), "T13_CHARGED_CHILD_PREPARED"),
                    CommandStatus::Reserved
                ),
            "T13_RECIPIENT_REAL_CHARGED_HELD_CHILD",
        );
        checked(w.store.metadata(), "T13_RECIPIENT_CHARGED_HIGHWATER").clone()
    };
    execute_backend(
        &mut backend,
        TypedRuntimeCommand::Policy {
            policy: policy_value(false, parent, 1),
        },
    );
    need(
        r.submit(&external_bytes, true) == external,
        "T13_RECIPIENT_OTHER_DRIVER_SEAL",
    );
    let sid = seal_id(&g, &external_bytes);
    r.phase("heal_to_committed_seal_then_hold", Some(sid));
    backend_wait(
        &mut backend,
        deadline,
        false,
        |_, v| checked(v.seal(&sid), "T13_RECIPIENT_NATIVE_SEAL").is_some(),
        "T13_RECIPIENT_SEAL_TIMEOUT",
    );
    let wanted = hex::encode(sid);
    let mut resolve_seen = false;
    for _ in 0..60 {
        backend_tick(&mut backend, deadline, false);
        let report = checked(sink.lock(), "T13_RECIPIENT_REPORT_LOCK")
            .as_ref()
            .map(BackendReport::as_json)
            .unwrap_or(Value::Null);
        if report["stages"].as_array().is_some_and(|stages| {
            stages
                .iter()
                .any(|s| s["phase"] == "resolve_recovery_rpc_invoked" && s["id_hex"] == wanted)
        }) {
            resolve_seen = true;
            r.reports.push(report);
            break;
        }
        thread::sleep(Duration::from_millis(1000));
    }
    need(resolve_seen, "T13_RECIPIENT_NATIVE_RESOLVE_NOT_SCHEDULED");
    r.phase("heal_checkpoint_quorum", None);
    backend_wait(
        &mut backend,
        deadline,
        false,
        |w, v| {
            checked(v.applied(&parent), "T13_RECIPIENT_NATIVE_SUCCESSOR").is_some()
                && checked(
                    w.store.terminal_prepared_parent(&child_id),
                    "T13_RECIPIENT_CHILD_TERMINAL_MARKER",
                ) == Some(parent)
        },
        "T13_RECIPIENT_INCLUDED_CHILD_CLEANUP_TIMEOUT",
    );
    for _ in 0..4 {
        need(
            checked(
                backend.select_work(Pool::Proof),
                "T13_RECIPIENT_FINAL_RECONCILE",
            )
            .is_none(),
            "T13_RECIPIENT_TERMINAL_NEW_PROOF",
        );
    }
    {
        let (w, v) = backend.protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_RECIPIENT_TERMINAL_HIGHWATER").clone();
        let budget = runtime_json(w, &[b"budget/".as_slice(), &parent].concat());
        need(
            m.active_ordinary == 0
                && m.active_recovery == 0
                && m.completion.ordinary_open == 0
                && m.completion.recovery_open == 0
                && m.completion.object_remaining == 0
                && m.completion.head_remaining == 0
                && m.completion.future_object_remaining == 0
                && m.completion.future_head_remaining == 0
                && m.intent_count == charged.intent_count
                && m.operation_count == charged.operation_count
                && m.next_change == charged.next_change
                && m.completion.future_object_drawn_highwater
                    == charged.completion.future_object_drawn_highwater
                && matches!(
                    checked(
                        w.command_status(&child_id),
                        "T13_RECIPIENT_CHILD_IMMUTABLE_STATE"
                    ),
                    CommandStatus::Reserved
                )
                && checked(
                    w.runtime_command_retired(&g.crypto(), v, child_id),
                    "T13_RECIPIENT_CHILD_NATIVE_RETIRED",
                )
                && budget["candidates"] == 1
                && budget["reserved_fee"] == 1
                && budget["closed"] == true,
            "T13_RECIPIENT_CHARGED_CHILD_TERMINAL_DEBT",
        );
        for nf in &real {
            need(
                checked(w.store.lock_data(nf), "T13_RECIPIENT_RETIRED_LOCK").is_none(),
                "T13_RECIPIENT_REAL_LOCK_RETAINED",
            );
        }
        need(
            checked(
                v.applied(&external),
                "T13_RECIPIENT_REJECTED_DRIVER_ABSENCE",
            )
            .is_none()
                && external_scope
                    .iter()
                    .all(|nf| checked(v.spend(nf), "T13_RECIPIENT_REAL_WINNER") == Some(parent)),
            "T13_RECIPIENT_EXACT_ORDINARY_SELECTED_SCOPE",
        );
    }
    need(
        checked(
            backend.apply_result(ticket, WorkerResult::Proof(late)),
            "T13_RECIPIENT_CHILD_LATE_REAL_RESULT",
        ) == Apply::StaleRetained,
        "T13_RECIPIENT_CHARGED_CHILD_LATE_RESULT_NOT_STALE",
    );
    // Positive charged retirement evidence is durable before the intentional
    // missing-derived-budget corruption. Historical objects/heads remain; no
    // restore, copied wallet, new row or authority boolean is introduced.
    {
        let (w, v) = backend.protected_fixture_wallet_view();
        let child_row = runtime_json(w, &[b"command/".as_slice(), &child_id].concat());
        need(
            child_row["generation"]
                .as_u64()
                .is_some_and(|n| n > ticket.generation)
                && checked(
                    w.runtime_record(&[b"active/".as_slice(), &child_id].concat()),
                    "T13_CHARGED_CHILD_ACTIVE_REMOVED",
                )
                .is_none(),
            "T13_CHARGED_CHILD_REAL_GENERATION_RETIREMENT",
        );
        checked(w.store.audit(), "T13_RECIPIENT_POSITIVE_AUDIT");
        let budget_key = [b"budget/".as_slice(), &parent].concat();
        let budget = checked(
            checked(w.runtime_record(&budget_key), "T13_CHARGED_BUDGET_BYTES").ok_or(()),
            "T13_CHARGED_BUDGET_MISSING_BEFORE_FAULT",
        );
        atomic_publish(
            &r.p.evidence_directory
                .join("recipient-charged-budget-before-negative.json"),
            &budget,
        );
        json_publish(
            &r.p.evidence_directory
                .join("recipient-charged-child-positive.json"),
            json!({"status":"PASS","parent_tx_hex":hex::encode(parent),"child_intent_hex":hex::encode(child_id),
            "real_ticket_generation":ticket.generation,"retained_generation":child_row["generation"],"late_worker":"StaleRetained","native_height":v.height(),"financial_remaining":0,"scope":"charged-child positive before deliberate derived-budget fault"}),
        );
        checked(
            w.runtime_commit(&[(budget_key, None)]),
            "T13_INTENTIONAL_DERIVED_BUDGET_FAULT",
        );
        checked(w.refresh_view(v), "T13_AFTER_DERIVED_FAULT_REFRESH");
    }
    let (generation, head_hash, financial_before, row_before, scheduler_before) = {
        let (w, _) = backend.protected_fixture_wallet_view();
        (
            w.store.generation(),
            checked(
                checked(w.store.joint_head(), "T13_FAULT_HEAD").selection_hash(),
                "T13_FAULT_SELECTION",
            ),
            checked(w.store.metadata(), "T13_FAULT_FINANCIAL_METADATA").clone(),
            runtime_json(w, &[b"command/".as_slice(), &child_id].concat()),
            runtime_json(w, b"meta"),
        )
    };
    need(
        matches!(
            backend.retire_retained_fixture_command(child_id),
            Err(crate::runtime_actor::ActorError::Backend)
        ),
        "T13_MISSING_CHARGED_BUDGET_NOT_REFUSED",
    );
    {
        let (w, v) = backend.protected_fixture_wallet_view();
        let m = checked(w.store.metadata(), "T13_FAULT_GUARD_AFTER").clone();
        need(
            w.store.generation() == generation
                && checked(
                    checked(w.store.joint_head(), "T13_AFTER_FAULT_HEAD").selection_hash(),
                    "T13_AFTER_FAULT_SELECTION",
                ) == head_hash
                && runtime_json(w, &[b"command/".as_slice(), &child_id].concat()) == row_before
                && runtime_json(w, b"meta") == scheduler_before
                && m.operation_count == financial_before.operation_count
                && m.intent_count == financial_before.intent_count
                && m.next_change == financial_before.next_change
                && m.completion.future_object_drawn_highwater
                    == financial_before.completion.future_object_drawn_highwater
                && checked(v.applied(&parent), "T13_FAULT_NATIVE_PARENT_STILL_INCLUDED").is_some(),
            "T13_MISSING_BUDGET_GUARD_MUTATED_RETAINED_STATE",
        );
    }
    json_publish(
        &r.p.evidence_directory
            .join("recipient-missing-budget-negative.json"),
        json!({"status":"PASS","guard":"actual retained charged row missing budget refuses","restore":false,"native_monetary_effects_added":0}),
    );
    r.reports.push(
        checked(sink.lock(), "T13_RECIPIENT_REPORT_LOCK")
            .as_ref()
            .map(BackendReport::as_json)
            .unwrap_or(Value::Null),
    );
    drop(backend);
    let (mut w, mut v) = config_wallet(&rc, &g);
    need(
        checked(
            w.runtime_command_retired(&g.crypto(), &mut v, child_id),
            "T13_RECIPIENT_CHILD_REOPEN_TERMINAL",
        ),
        "T13_RECIPIENT_CHILD_REOPEN_REGRESSION",
    );
    checked(w.store.audit(), "T13_RECIPIENT_PRIVATE_AUDIT");
    drop(v);
    drop(w);
    (parent, external)
}
fn config_wallet(c: &Config, g: &ApplicationGenesis) -> (WalletV2, VerifiedIncremental) {
    let wallet = checked(
        read(&c.keyring_dir.join("llwr-wallet-id"), 32, true).try_into(),
        "T13_RECIPIENT_ACTUAL_WALLET_ID",
    );
    let root = c.wallet_dir.join("indexed-objects-v2");
    let head = checked(
        OpenedJointHead::open(
            &c.keyring_dir,
            &root.join("objects"),
            Context {
                network: g.ledger().context().network,
                config: g.ledger().context().config,
                profile: g.ledger().context().profile,
                genesis: g.ledger().genesis_hash(),
            },
            wallet,
        ),
        "T13_RECIPIENT_SOLE_WRITER",
    );
    let store = checked(
        WalletStore::open_joint(&root, head),
        "T13_RECIPIENT_PRIVATE_ROOT",
    );
    let pages = checked(
        c.public_pages_v2.as_ref().ok_or(()),
        "T13_RECIPIENT_PUBLIC_REPOSITORY",
    );
    let view = checked(
        VerifiedIncremental::restore(
            g,
            checked(store.joint_head(), "T13_RECIPIENT_PROTECTED_HEAD"),
            pages,
        ),
        "T13_RECIPIENT_PROTECTED_NATIVE_VIEW",
    );
    (WalletV2::from_store(store), view)
}
fn config_backend(
    p: &Plan,
    c: &Config,
    g: Arc<ApplicationGenesis>,
    w: WalletV2,
    v: VerifiedIncremental,
) -> RuntimeBackend {
    checked(
        RuntimeBackend::new(
            w,
            v,
            RuntimeBackendConfig {
                private_network: None,
                endpoints: vec![c.api_address],
                rpc_timeout: Duration::from_secs(30),
                job_timeout: Duration::from_secs(p.deadline_seconds),
                max_response: MAX_JSON,
                max_sync_blocks: 128,
                genesis: g.clone(),
                observer: p.native_observer.path.clone(),
                engine_genesis: p.engine_genesis.path.clone(),
                block_cache: c.history_cache.clone(),
                public_pages: checked(
                    c.public_pages_v2.clone().ok_or(()),
                    "T13_RECIPIENT_PUBLIC_PAGES",
                ),
            },
            g.crypto(),
        ),
        "T13_RECIPIENT_ACTUAL_BACKEND",
    )
}
fn execute_backend(b: &mut RuntimeBackend, command: TypedRuntimeCommand) {
    let response = checked(
        b.execute(RuntimeRequest {
            schema: "cec-wallet-runtime-ipc-v1".into(),
            command,
        }),
        "T13_ACTUAL_RECIPIENT_COMMAND",
    );
    need(
        response.status != ResponseStatus::Refused,
        "T13_RECIPIENT_COMMAND_REFUSED",
    );
}
fn policy_value(enabled: bool, parent: Id, bound: u32) -> RuntimePolicy {
    RuntimePolicy {
        version: 1,
        enabled,
        max_candidates_per_root: bound,
        max_fee_per_root: u64::from(bound),
        aggregate_fee_limit: u64::from(bound),
        max_active_roots: 1,
        scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(parent)])),
    }
}
fn backend_tick(b: &mut RuntimeBackend, deadline: Instant, proof: bool) {
    control(deadline);
    if proof {
        if let Some(WorkJob::Proof { ticket, job }) = checked(
            b.select_work(Pool::Proof),
            "T13_RECIPIENT_REAL_PROOF_SELECTION",
        ) {
            let result = RuntimeBackend::prove(job);
            control(deadline);
            need(result.is_ok(), "T13_RECIPIENT_REAL_PROOF_FAILED");
            checked(
                b.apply_result(ticket, WorkerResult::Proof(result)),
                "T13_RECIPIENT_REAL_PROOF_APPLY",
            );
        }
    }
    if let Some(WorkJob::Network { ticket, job }) = checked(
        b.select_work(Pool::Network),
        "T13_RECIPIENT_REAL_NETWORK_SELECTION",
    ) {
        let result = RuntimeBackend::network(job);
        control(deadline);
        need(result.is_ok(), "T13_RECIPIENT_REAL_NETWORK_FAILED");
        checked(
            b.apply_result(ticket, WorkerResult::Network(result)),
            "T13_RECIPIENT_REAL_NETWORK_APPLY",
        );
    }
}
fn backend_wait(
    b: &mut RuntimeBackend,
    deadline: Instant,
    proof: bool,
    mut predicate: impl FnMut(&mut WalletV2, &mut VerifiedIncremental) -> bool,
    code: &'static str,
) {
    for _ in 0..300 {
        backend_tick(b, deadline, proof);
        let (w, v) = b.protected_fixture_wallet_view();
        if checked(w.store.metadata(), "T13_RECIPIENT_COHERENT_FLOOR")
            .private_floor
            .as_ref()
            .is_some_and(|f| f.height == v.height())
            && predicate(w, v)
        {
            return;
        }
        thread::sleep(Duration::from_millis(1000));
    }
    panic!("{code}");
}

fn runtime_json(w: &mut WalletV2, key: &[u8]) -> Value {
    let raw = checked(
        checked(w.runtime_record(key), "T13_RUNTIME_DATA_POINT").ok_or(()),
        "T13_RUNTIME_DATA_MISSING",
    );
    checked(serde_json::from_slice(&raw), "T13_RUNTIME_DATA_CODEC")
}
fn queued_shape(b: &mut RuntimeBackend, command: Id, unallocated: bool) {
    let (w, _) = b.protected_fixture_wallet_view();
    let row = runtime_json(w, &[b"command/".as_slice(), &command].concat());
    need(
        row["stage"] == "queued"
            && row["generation"] == 0
            && row["charged"] == false
            && row["fee_reserved"] == 0
            && row["tx"].is_null()
            && checked(
                w.runtime_record(&[b"active/".as_slice(), &command].concat()),
                "T13_QUEUE_ACTIVE",
            )
            .is_some(),
        "T13_GENUINE_PRECHARGE_QUEUE_SHAPE",
    );
    need(
        checked(
            w.runtime_intent_unallocated(command),
            "T13_NATIVE_INTENT_UNALLOCATED",
        ) == unallocated,
        "T13_QUEUE_FINANCIAL_ALLOCATION_MISMATCH",
    );
    let original: Id = checked(
        serde_json::from_value(row["association"]["original"].clone()),
        "T13_QUEUE_ACTUAL_ORIGINAL",
    );
    need(
        checked(
            w.runtime_record(&[b"budget/".as_slice(), &original].concat()),
            "T13_PRECHARGE_ROOT_BUDGET",
        )
        .is_none(),
        "T13_PRECHARGE_ROOT_BUDGET_ALREADY_CHARGED",
    );
}
fn retired_queue_shape(
    b: &mut RuntimeBackend,
    command: Id,
    prior_generation: u64,
    crypto: &NativeCrypto,
) {
    let (w, v) = b.protected_fixture_wallet_view();
    let row = runtime_json(w, &[b"command/".as_slice(), &command].concat());
    need(
        row["stage"] == "queued"
            && row["charged"] == false
            && row["fee_reserved"] == 0
            && row["tx"].is_null()
            && row["generation"]
                .as_u64()
                .is_some_and(|n| n > prior_generation)
            && checked(
                w.runtime_record(&[b"active/".as_slice(), &command].concat()),
                "T13_RETIRED_QUEUE_ACTIVE",
            )
            .is_none(),
        "T13_BUDGETLESS_QUEUE_NOT_RETIRED",
    );
    let original: Id = checked(
        serde_json::from_value(row["association"]["original"].clone()),
        "T13_QUEUE_ACTUAL_ORIGINAL",
    );
    need(
        checked(
            w.runtime_record(&[b"budget/".as_slice(), &original].concat()),
            "T13_RETIRED_QUEUE_ROOT_BUDGET",
        )
        .is_none()
            && checked(
                w.runtime_budgetless_child_retired(crypto, v, command, original),
                "T13_NATIVE_BUDGETLESS_RETIREMENT",
            ),
        "T13_BUDGETLESS_QUEUE_FALSE_AUTHORITY",
    );
}
// Each helper receives the real crypto from the caller; never construct a
// NativeCrypto/capability from arbitrary serialized data or expose its secrets.
const PRECHARGE_ENV: &str = "CEC_LLWR_T13_PRECHARGE_PLAN600";
const PRECHARGE_FD_ENV: &str = "CEC_LLWR_T13_PRECHARGE_FD";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrechargePlan {
    schema: String,
    plan_sha256: String,
    source_head_sha256: String,
    child_local_hex: String,
    child_intent_hex: String,
    original_tx_hex: String,
}
struct OwnedCrashChild {
    inner: std::process::Child,
    reaped: bool,
}
impl Drop for OwnedCrashChild {
    fn drop(&mut self) {
        if !self.reaped {
            unsafe {
                libc::kill(-(self.inner.id() as i32), libc::SIGKILL);
            }
            let _ = self.inner.wait();
        }
    }
}
fn precharge_crash(r: &mut Rig, local: [u8; 16], command: Id, original: Id) {
    use std::os::unix::{
        io::{AsRawFd, FromRawFd},
        process::{CommandExt, ExitStatusExt},
    };
    use std::process::{Command, Stdio};
    // Release the parent sole writer before the child opens the SAME original
    // keyring. Root-selected-head linkage is checked again under that lease.
    r.snapshot("before-precharge-crash");
    drop(r.backend.take());
    let source = head(&r.p);
    let phase_plan = r.p.evidence_directory.join("precharge-child-plan.json");
    json_publish(
        &phase_plan,
        json!({"schema":"cec-llwr-v2-precharge-child-v1","plan_sha256":r.bridge.plan_sha,"source_head_sha256":hex::encode(source),
        "child_local_hex":hex::encode(local),"child_intent_hex":hex::encode(command),"original_tx_hex":hex::encode(original)}),
    );
    let mut descriptors = [-1; 2];
    need(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "T13_CRASH_PIPE",
    );
    let mut reader = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    let write_fd = writer.as_raw_fd();
    let logs = r.p.evidence_directory.join("precharge-child.stdout");
    let errors = r.p.evidence_directory.join("precharge-child.stderr");
    let stdout = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&logs),
        "T13_CHILD_LOG",
    );
    let stderr = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&errors),
        "T13_CHILD_LOG",
    );
    let mut process = Command::new(&r.p.test_binary.path);
    process
        .args([
            "--exact",
            "wallet_v2::dispositions::additional::retained_hidden_precharge_child",
            "--ignored",
            "--test-threads=1",
        ])
        .env_clear()
        .env("RAYON_NUM_THREADS", "2")
        .env("GOMAXPROCS", "1")
        .env(
            PLAN_ENV,
            checked(std::env::var_os(PLAN_ENV).ok_or(()), "T13_PARENT_PLAN"),
        )
        .env(PRECHARGE_ENV, &phase_plan)
        .env(PRECHARGE_FD_ENV, "198")
        .current_dir(&r.p.source_repository)
        .stdin(Stdio::null())
        .stdout(stdout)
        .stderr(stderr);
    for key in ["PATH", "HOME", "LD_LIBRARY_PATH"] {
        if let Some(value) = std::env::var_os(key) {
            process.env(key, value);
        }
    }
    unsafe {
        process.pre_exec(move || {
            if libc::setpgid(0, 0) != 0 || libc::dup2(write_fd, 198) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut child = OwnedCrashChild {
        inner: checked(process.spawn(), "T13_OWNED_CRASH_CHILD"),
        reaped: false,
    };
    drop(writer);
    let child_deadline = r.deadline.min(Instant::now() + Duration::from_secs(300));
    let status = loop {
        if let Some(status) = checked(child.inner.try_wait(), "T13_CHILD_WAIT") {
            break status;
        }
        if Instant::now() >= child_deadline {
            unsafe {
                libc::kill(-(child.inner.id() as i32), libc::SIGKILL);
            }
            checked(child.inner.wait(), "T13_TIMED_OUT_CHILD_REAP");
            child.reaped = true;
            panic!("T13_PRECHARGE_CRASH_TIMEOUT_UNKNOWN");
        }
        thread::sleep(Duration::from_millis(100));
    };
    child.reaped = true;
    let mut marker = [0u8; 128];
    let n = checked(reader.read(&mut marker), "T13_CRASH_RECEIPT_MISSING");
    need(
        status.signal() == Some(libc::SIGKILL) && &marker[..n] == b"LLWR_KILL_HEAD_DURABLE\n",
        "T13_WRONG_CRASH_BOUNDARY_OR_SIGNAL",
    );
    need(
        head(&r.p) != source,
        "T13_SELECTED_FINANCIAL_HEAD_NOT_DURABLE",
    );
    r.p.event("precharge-sigkill-receipt",json!({"signal":libc::SIGKILL,"marker":"LLWR_KILL_HEAD_DURABLE","source_head_sha256":hex::encode(source),"selected_head_sha256":hex::encode(head(&r.p)),"proof_worker_issued":false,"scheduler_charge_written":false}));
    let (w, v) = r.p.wallet(&r.g);
    let mut backend = make_backend(&r.p, r.g.clone(), w, v);
    backend.set_report_sink(r.sink.clone());
    r.backend = Some(backend);
    // Disable before the first Proof turn; ordinary authenticated observation
    // and Resolve work remain obligations under the real selected head.
    r.policy(false, original, 1);
}
#[test]
#[ignore = "owned child of the prospectively charged Hidden episode; actual selected-head SIGKILL; never launch independently"]
fn retained_hidden_precharge_child() {
    use std::os::unix::io::FromRawFd;
    let p = Plan::load_for("hidden");
    let phase = PathBuf::from(checked(
        std::env::var_os(PRECHARGE_ENV).ok_or(()),
        "T13_PRECHARGE_CHILD_PLAN",
    ));
    need(
        phase == p.evidence_directory.join("precharge-child-plan.json"),
        "T13_PRECHARGE_CHILD_SCOPE",
    );
    let phase: PrechargePlan = checked(
        serde_json::from_slice(&read(&phase, 65536, true)),
        "T13_PRECHARGE_CHILD_CODEC",
    );
    let parent_path = PathBuf::from(checked(
        std::env::var_os(PLAN_ENV).ok_or(()),
        "T13_PARENT_PLAN",
    ));
    need(
        phase.schema == "cec-llwr-v2-precharge-child-v1"
            && phase.plan_sha256 == hex::encode(Sha256::digest(read(&parent_path, 65536, true)))
            && head(&p) == id(&phase.source_head_sha256),
        "T13_CHILD_SOURCE_BINDING",
    );
    let local: [u8; 16] = checked(
        checked(hex::decode(&phase.child_local_hex), "T13_CHILD_LOCAL_CODEC").try_into(),
        "T13_CHILD_LOCAL_CODEC",
    );
    let command = id(&phase.child_intent_hex);
    let original = id(&phase.original_tx_hex);
    need(
        checked(std::env::var(PRECHARGE_FD_ENV), "T13_CRASH_FD") == "198",
        "T13_CRASH_FD",
    );
    let mut st: libc::stat = unsafe { std::mem::zeroed() };
    need(
        unsafe { libc::fstat(198, &mut st) } == 0 && st.st_mode & libc::S_IFMT == libc::S_IFIFO,
        "T13_CRASH_PIPE_REQUIRED",
    );
    let receipt = unsafe { File::from_raw_fd(198) };
    crate::indexed_store::IndexedStore::set_crash_receipt(receipt);
    let deadline = Instant::now() + Duration::from_secs(240);
    let config = p.config(false);
    let g = Arc::new(checked(
        config.bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline),
        "T13_CHILD_PINNED_GENESIS",
    ));
    let (w, v) = p.wallet(&g);
    let mut backend = make_backend(&p, g.clone(), w, v);
    need(
        expanded(&mut backend, local) == command,
        "T13_CHILD_COMMAND_DOMAIN",
    );
    queued_shape(&mut backend, command, true);
    {
        let (w, _) = backend.protected_fixture_wallet_view();
        let row = runtime_json(w, &[b"command/".as_slice(), &command].concat());
        need(
            checked(
                serde_json::from_value::<Id>(row["association"]["original"].clone()),
                "T13_CHILD_ORIGINAL_CODEC",
            ) == original,
            "T13_CHILD_ORIGINAL_ASSOCIATION",
        );
    }
    {
        let (w, _) = backend.protected_fixture_wallet_view();
        checked(
            w.store.fail_next_intent_reservation(
                command,
                crate::indexed_store::Failpoint::KillHeadDurable,
            ),
            "T13_EXACT_RESERVATION_KILL_HOOK",
        );
    }
    for _ in 0..300 {
        control(deadline);
        let work = checked(
            backend.select_work(Pool::Proof),
            "T13_CHILD_GENUINE_SELECTION",
        );
        // A return containing this proof would mean the required durable
        // boundary was missed; never run or submit that worker job.
        need(
            work.is_none(),
            "T13_RESERVATION_KILL_DID_NOT_PRECEDE_WORKER",
        );
        thread::sleep(Duration::from_millis(100));
    }
    panic!("T13_PRECHARGE_KILL_NOT_REACHED");
}
