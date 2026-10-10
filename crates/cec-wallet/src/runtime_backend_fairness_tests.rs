//! Genuine production-backend fairness qualification; no authority API.
//! The ignored test uses a reviewed fresh genesis-only Go wrapper DATA builder.
//! No serialized Config/Ledger roots
//! confer authority; production bootstrap and protected migration do. No HTTP.
use super::*;
#[path = "runtime_correctness_tests.rs"]
pub(super) mod correctness_tests;
use crate::{
    Wallet, cli::Config, indexed_store::IndexedStore, migration_v2::LockedLegacySource,
    wallet_store::WalletStore,
};
use cec_abci::{
    incremental,
    joint_head::{Context, OpenedJointHead},
};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, MetadataExt},
    path::{Path, PathBuf},
};

fn must<T, E>(r: std::result::Result<T, E>, code: &'static str) -> T {
    r.unwrap_or_else(|_| panic!("{code}"))
}
fn check(ok: bool, code: &'static str) {
    assert!(ok, "{code}");
}
fn private_dir(path: &Path) {
    must(
        fs::DirBuilder::new().mode(0o700).create(path),
        "T12_FRESH_DIRECTORY",
    );
}
fn encoded<T: Serialize>(value: &T) -> Zeroizing<Vec<u8>> {
    Zeroizing::new(must(serde_json::to_vec(value), "T12_PRIVATE_CODEC"))
}
struct Fixture {
    config: Config,
    genesis: Arc<ApplicationGenesis>,
    address: String,
}
impl Fixture {
    fn fresh(root: &Path, plan: &Plan) -> Self {
        Self::fresh_with_prefix(root, plan, false)
    }
    fn fresh_with_prefix(root: &Path, plan: &Plan, advancing: bool) -> Self {
        check(root.is_absolute(), "T12_ABSOLUTE_ROOT");
        private_dir(root);
        let (descriptor_bytes, native_public, native_seeds) = fresh_descriptor();
        let descriptor = must(
            cec_ledger::NetworkDescriptor::parse(&descriptor_bytes),
            "T12_DESCRIPTOR",
        );
        let network = descriptor.network_id();
        let profile = descriptor.profile_id();
        let wallet = root.join("wallet");
        let keyring = root.join("keyring");
        let mut legacy = must(
            Wallet::create(&wallet, &keyring, network, profile),
            "T12_CREATE",
        );
        let address = must(legacy.receiver(), "T12_RECEIVE");
        let receiver = must(
            crate::address::decode_address(&address, &network),
            "T12_RECEIVER_DATA",
        );
        let crypto = plan.crypto();
        let generated = must(
            cec_ledger::generate_genesis(
                &crypto,
                &descriptor,
                &[
                    cec_crypto::PaymentOutput::new(receiver, 101),
                    cec_crypto::PaymentOutput::new(receiver, 101),
                ],
            ),
            "T12_GENUINE_GENESIS_BUILD",
        );
        let ledger = must(
            cec_ledger::Ledger::initialize(
                &crypto,
                &descriptor_bytes,
                &generated.metadata,
                &generated.bundles,
            ),
            "T12_LOCAL_GENESIS_REFERENCE",
        );
        let wrapper = cec_abci::genesis::EngineAppState {
            network_descriptor: descriptor_bytes,
            crypto_profile_descriptor: plan.read(&plan.profile, 1024 * 1024),
            genesis_metadata: generated.metadata,
            genesis_bundles: generated.bundles,
            config_hash: ledger.context().config,
        };
        let cache = root.join("blocks");
        let pages = root.join("public-pages");
        private_dir(&cache);
        private_dir(&pages);
        let mut prefix_rows = Vec::new();
        if advancing {
            let mut reference = ledger.clone();
            for height in 1..=2 {
                let previous = reference.state_hash();
                let prepared = must(
                    reference.prepare(&crypto, height, &[]),
                    "T12_EMPTY_PREFIX_PREPARE",
                );
                must(reference.activate(&prepared), "T12_EMPTY_PREFIX_ACTIVATE");
                prefix_rows.push(serde_json::json!({
                    "schema":"cec-llwr-signed-schedule-row-v1", "height":height,
                    "header_app_hash_hex":hex::encode(previous),
                    "post_app_hash_hex":hex::encode(reference.state_hash()),
                    "entries_hex":[]}));
            }
            check(
                reference.issued() == 202
                    && reference.burned() == 0
                    && reference.tree_size() == 2
                    && reference.applied().is_empty(),
                "T12_EMPTY_PREFIX_NO_MONETARY_EFFECTS",
            );
        }
        let request = root.join("wrapper-request.json");
        let engine = root.join("engine-genesis.json");
        let app = must(wrapper.encode(), "T12_WRAPPER_DATA_CODEC");
        let raw = must(
            serde_json::to_vec(
                &serde_json::json!({"schema":"cec-llwr-backend-fairness-wrapper-v1",
            "output":engine,"chain_id":ledger.chain_id(),"app_hash_hex":hex::encode(ledger.state_hash()),
            "app_state":must(serde_json::from_slice::<serde_json::Value>(&app),"T12_APP_STATE_CODEC"),
            "native_public_keys_hex":native_public,"empty_prefix_rows":prefix_rows}),
            ),
            "T12_WRAPPER_REQUEST_CODEC",
        );
        write600(&request, &raw);
        run_wrapper(
            plan,
            &request,
            &sha(&raw),
            root,
            advancing.then_some(native_seeds.as_slice()),
        );
        // Template supplies only pinned public profile/helper inputs. All private
        // and public repository locations and genesis/context pins are replaced
        // prospectively for this NEW fixture before real bootstrap.
        let mut value: serde_json::Value = must(
            serde_json::from_slice(&plan.read(&plan.template_config, 65536)),
            "T12_CONFIG_TEMPLATE",
        );
        value["wallet_dir"] = serde_json::json!(wallet);
        value["keyring_dir"] = serde_json::json!(keyring);
        value["engine_genesis_file"] = serde_json::json!(engine);
        value["expected_engine_sha256"] =
            serde_json::json!(sha(&read_bounded(&engine, 8 * 1024 * 1024)));
        value["expected_config_hash"] = serde_json::json!(hex::encode(ledger.context().config));
        value["history_cache"] = serde_json::json!(cache);
        value["public_pages_v2"] = serde_json::json!(pages);
        value["proof_threads"] = serde_json::json!(2);
        let config_file = root.join("config.json");
        write600(
            &config_file,
            &must(serde_json::to_vec(&value), "T12_CONFIG_CODEC"),
        );
        let config = must(Config::read(&config_file), "T12_CONFIG_VALIDATE");
        check(
            config.native_observer == plan.observer.path
                && config.crypto_profile == plan.profile.path
                && config.crypto_lock == plan.lock.path
                && config.verification_key == plan.vk.path
                && config.cargo_lock == plan.cargo.path,
            "T12_CONFIG_PUBLIC_PIN_PATHS",
        );
        let genesis = Arc::new(must(
            config.bootstrap_with_cancel(
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(300),
            ),
            "T12_GENUINE_GENESIS",
        ));
        check(
            genesis.ledger().height() == 0
                && genesis.ledger().issued() == 202
                && genesis.ledger().burned() == 0
                && genesis.ledger().tree_size() == 2
                && genesis.ledger().context().network == network
                && genesis.ledger().context().profile == profile
                && genesis.ledger().descriptor().recovery_v2_enabled()
                && genesis.ledger().state_hash() == ledger.state_hash(),
            "T12_GENESIS_BINDING",
        );
        must(
            legacy.initialize_genesis(
                &genesis.crypto(),
                genesis.ledger(),
                genesis.ledger().genesis_hash(),
            ),
            "T12_GENUINE_OWNED_GENESIS_SCAN",
        );
        drop(legacy);
        Self {
            config,
            genesis,
            address,
        }
    }
    fn context(&self) -> Context {
        let l = self.genesis.ledger();
        Context {
            network: l.context().network,
            profile: l.context().profile,
            config: l.context().config,
            genesis: l.genesis_hash(),
        }
    }
    fn objects(&self) -> PathBuf {
        self.config.wallet_dir.join("indexed-objects-v2")
    }
    fn pages(&self) -> PathBuf {
        self.config
            .public_pages_v2
            .clone()
            .expect("T12_PUBLIC_PATH")
    }
    fn backend_config(&self) -> RuntimeBackendConfig {
        RuntimeBackendConfig {
            endpoints: vec![self.config.api_address],
            rpc_timeout: Duration::from_secs(1),
            job_timeout: Duration::from_secs(300),
            max_response: 64 * 1024 * 1024,
            max_sync_blocks: 1,
            genesis: self.genesis.clone(),
            observer: self.config.native_observer.clone(),
            engine_genesis: self.config.engine_genesis_file.clone(),
            block_cache: self.config.history_cache.clone(),
            public_pages: self.pages(),
        }
    }
    fn migrate(&self) -> RuntimeBackend {
        self.migrate_at_height(0)
    }
    fn migrate_at_height(&self, height: u64) -> RuntimeBackend {
        let objects = self.objects();
        let object_files = objects.join("objects");
        let pages = self.pages();
        for p in [&objects, &object_files, &pages, &self.config.history_cache] {
            if !p.exists() {
                private_dir(p);
            }
            let m = must(fs::symlink_metadata(p), "T12_PRIVATE_DIRECTORY");
            check(
                m.is_dir()
                    && !m.file_type().is_symlink()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.mode() & 0o077 == 0,
                "T12_PRIVATE_DIRECTORY",
            );
        }
        let mut locked = must(
            LockedLegacySource::open(&self.config.wallet_dir, &self.config.keyring_dir),
            "T12_LEGACY_LEASE",
        );
        let id = must(locked.prepare_wallet_identity(), "T12_IDENTITY");
        let source = must(locked.release(), "T12_LEASE_HANDOFF");
        let head = must(
            OpenedJointHead::open_for_migration(
                &self.config.keyring_dir,
                &object_files,
                self.context(),
                id,
                source.expected_anchor_sha(),
            ),
            "T12_PROTECTED_MIGRATION",
        );
        let completed = must(
            incremental::bootstrap_with_cancel(
                &self.genesis,
                &head,
                &self.pages(),
                &self.config.native_observer,
                &self.config.engine_genesis_file,
                &self.config.history_cache,
                height,
                Arc::new(AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(300),
            ),
            "T12_GENUINE_COMPLETION",
        );
        let engine = must(
            IndexedStore::stage_joint_migration(&objects, head, source.original_ciphertext()),
            "T12_STAGE",
        );
        let (wallet, view) = must(
            WalletV2::migrate(
                source,
                engine,
                &self.genesis.crypto(),
                &self.genesis,
                completed,
                &self.pages(),
            ),
            "T12_MIGRATE",
        );
        must(
            RuntimeBackend::new(wallet, view, self.backend_config(), self.genesis.crypto()),
            "T12_BACKEND_NEW",
        )
    }
    fn reopen(&self) -> RuntimeBackend {
        let raw = must(
            crate::secret_store::read_private(&self.config.keyring_dir.join("llwr-wallet-id"), 32),
            "T12_IDENTITY_READ",
        );
        let id: Id = must(raw.try_into(), "T12_IDENTITY_LENGTH");
        let head = must(
            OpenedJointHead::open(
                &self.config.keyring_dir,
                &self.objects().join("objects"),
                self.context(),
                id,
            ),
            "T12_PROTECTED_REOPEN",
        );
        let store = must(
            WalletStore::open_joint(&self.objects(), head),
            "T12_STORE_REOPEN",
        );
        let view = must(
            VerifiedIncremental::restore(
                &self.genesis,
                must(store.joint_head(), "T12_HEAD"),
                &self.pages(),
            ),
            "T12_VIEW_RESTORE",
        );
        must(
            RuntimeBackend::new(
                WalletV2::from_store(store),
                view,
                self.backend_config(),
                self.genesis.crypto(),
            ),
            "T12_BACKEND_REOPEN",
        )
    }
}
fn prepare(backend: &mut RuntimeBackend, address: &str, id: [u8; 16]) -> Id {
    let r = must(
        backend.commands(TypedRuntimeCommand::Prepare {
            command_id: hex::encode(id),
            address: address.into(),
            amount: 100,
        }),
        "T12_PREPARE",
    );
    check(
        matches!(
            r.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "T12_PREPARE_ACCEPTED",
    );
    expand_command(
        &backend.meta.network,
        &backend.meta.profile,
        &backend.meta.wallet,
        &id,
    )
}
fn proof(backend: &mut RuntimeBackend) -> (JobTicket, NativeProofJob) {
    let end = Instant::now() + Duration::from_secs(30);
    for _ in 0..128 {
        check(Instant::now() < end, "T12_BOUNDED_PROOF_SELECTION");
        match must(backend.select_work(Pool::Proof), "T12_SELECT") {
            Some(WorkJob::Proof { ticket, job }) => return (ticket, job),
            None => {}
            Some(WorkJob::Network { .. }) => panic!("T12_WRONG_POOL"),
        }
    }
    panic!("T12_SELECTION_TURN_LIMIT")
}
fn publish_held(backend: &mut RuntimeBackend) -> Id {
    let (ticket, job) = proof(backend);
    let result = must(RuntimeBackend::prove(job), "T12_GENUINE_PROVE");
    check(
        matches!(
            must(
                backend.apply_result(ticket, WorkerResult::Proof(Ok(result))),
                "T12_PUBLISH"
            ),
            Apply::Applied
        ),
        "T12_APPLIED",
    );
    let row = must(backend.row(&ticket.id), "T12_ROW").expect("T12_ROW_PRESENT");
    check(
        row.stage == Stage::Outbox && !row.released,
        "T12_HELD_EXACT_OUTBOX",
    );
    row.tx.expect("T12_TX_PRESENT")
}
fn original_snapshot(b: &mut RuntimeBackend, tx: Id) -> Zeroizing<Vec<u8>> {
    let op = must(b.wallet.store.operation(&tx), "T12_OPERATION").expect("T12_OPERATION_PRESENT");
    let state = must(b.wallet.store.state_data(&tx), "T12_STATE").expect("T12_STATE_PRESENT");
    let mut locks = Vec::with_capacity(2);
    for nf in &op.owned_real_inputs {
        check(
            must(b.view.spend(nf), "T12_NATIVE_SPEND").is_none(),
            "T12_ORIGINAL_UNSPENT",
        );
        let lock = must(b.wallet.store.lock_data(nf), "T12_LOCK").expect("T12_LOCK_PRESENT");
        check(
            lock.original == tx && lock.current_child.is_none(),
            "T12_ORIGINAL_LOCK_RETAINED",
        );
        locks.push(lock);
    }
    encoded(&(op, state, locks))
}
fn intent_snapshot(b: &mut RuntimeBackend, id: Id) -> Zeroizing<Vec<u8>> {
    let intent = must(b.wallet.store.intent_data(&id), "T12_INTENT");
    let mut locks = Vec::with_capacity(2);
    for nf in &intent.inputs {
        check(
            must(b.view.spend(nf), "T12_INTENT_NATIVE_SPEND").is_none(),
            "T12_INTENT_UNSPENT",
        );
        let lock =
            must(b.wallet.store.lock_data(nf), "T12_INTENT_LOCK").expect("T12_INTENT_LOCK_PRESENT");
        check(
            lock.original == id && lock.current_child.is_none(),
            "T12_INTENT_LOCK_OWNER",
        );
        locks.push(lock);
    }
    encoded(&(intent, locks))
}
fn saved_meta(b: &mut RuntimeBackend) -> Scheduler {
    must(
        decode(
            &must(b.wallet.runtime_record(META_KEY), "T12_SAVED_META")
                .expect("T12_SAVED_META_PRESENT"),
        ),
        "T12_META_CODEC",
    )
}
// Bounded test-only scheduling clock/cursor DATA. Never native authority.
fn due_queued_reason(b: &mut RuntimeBackend, child: Id) {
    let mut row = must(b.row(&child), "T12_REASON_ROW").expect("T12_REASON_ROW_PRESENT");
    check(queued_reason_shape(&row), "T12_REASON_QUEUED_SHAPE");
    row.retry_after_ms = 0;
    row.retry_epoch = b.boot_epoch;
    b.meta.cursor = None;
    b.meta.discovery_after_ms = u64::MAX;
    must(b.persist(Some(&row), false, false), "T12_REASON_DUE_DATA");
}
fn queued_reason_status(
    b: &mut RuntimeBackend,
    child: Id,
    local: [u8; 16],
    reason: RecoveryReason,
) {
    let response = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        }),
        "T12_REASON_STATUS",
    );
    check(
        response.status == ResponseStatus::Deferred
            && response.error_code == reason.code()
            && response.command_progress.is_none()
            && response.transaction_id_hex.is_none(),
        "T12_REASON_SAFE_DEFERRED_STATUS",
    );
    check(
        matches!(
            must(b.wallet.command_status(&child), "T12_REASON_NATIVE_STATUS"),
            CommandStatus::Unknown
        ),
        "T12_REASON_NO_INTENT",
    );
    let row = must(b.row(&child), "T12_REASON_ROW").expect("T12_REASON_ROW_PRESENT");
    let saved = must(b.recovery_reason(&row), "T12_REASON_DATA").expect("T12_REASON_DATA_PRESENT");
    check(
        saved.reason == reason && !row.charged && row.fee_reserved == 0 && row.tx.is_none(),
        "T12_REASON_DURABLE_NO_CHARGE",
    );
}
fn queued_reason_turn(
    b: &mut RuntimeBackend,
    child: Id,
    local: [u8; 16],
    policy: RuntimePolicy,
    reason: RecoveryReason,
) {
    let response = must(
        b.commands(TypedRuntimeCommand::Policy { policy }),
        "T12_REASON_POLICY",
    );
    check(
        response.status == ResponseStatus::Accepted,
        "T12_REASON_POLICY_SELECTED",
    );
    due_queued_reason(b, child);
    for _ in 0..2 {
        check(
            must(b.select_work(Pool::Proof), "T12_REASON_SELECT").is_none(),
            "T12_REASON_NO_NEW_PROOF",
        );
    }
    queued_reason_status(b, child, local, reason);
}
fn discovery(f: &Fixture) {
    let mut b = f.migrate();
    prepare(&mut b, &f.address, [1; 16]);
    let first = publish_held(&mut b);
    prepare(&mut b, &f.address, [2; 16]);
    let second = publish_held(&mut b);
    let (a, z) = if first < second {
        (first, second)
    } else {
        (second, first)
    };
    let ao = must(b.wallet.store.operation(&a), "T12_PARENT_A").expect("T12_PARENT_A_PRESENT");
    let zo = must(b.wallet.store.operation(&z), "T12_PARENT_B").expect("T12_PARENT_B_PRESENT");
    check(
        ao.owned_real_inputs.len() == 1
            && zo.owned_real_inputs.len() == 1
            && ao.owned_real_inputs[0] != zo.owned_real_inputs[0],
        "T12_DISTINCT_REAL_INPUTS",
    );
    let retained_a = original_snapshot(&mut b, a);
    let fee = b.view.network_descriptor().fee();
    check(fee == 1, "T12_FEE");
    let r = must(
        b.commands(TypedRuntimeCommand::Policy {
            policy: RuntimePolicy {
                version: 1,
                enabled: true,
                max_candidates_per_root: 1,
                max_fee_per_root: fee,
                aggregate_fee_limit: fee,
                max_active_roots: 1,
                scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(z)])),
            },
        }),
        "T12_POLICY",
    );
    check(r.status == ResponseStatus::Accepted, "T12_POLICY_DURABLE");
    let before = b.wallet.runtime_work();
    b.meta.discovery_after_ms = 0;
    must(b.persist(None, false, false), "T12_CLOCK_DATA_PERSIST");
    must(b.discover_recovery(), "T12_DISCOVER_A");
    check(
        saved_meta(&mut b).discovery_cursor == Some(a),
        "T12_ATTEMPTED_A_CURSOR_DURABLE",
    );
    check(
        must(
            b.wallet.runtime_record(&key(BUDGET_PREFIX, &a)),
            "T12_A_BUDGET",
        )
        .is_none(),
        "T12_A_NO_CHILD_DEBIT",
    );
    b.meta.discovery_after_ms = 0;
    must(b.persist(None, false, false), "T12_CLOCK_DATA_PERSIST");
    must(b.discover_recovery(), "T12_DISCOVER_B");
    check(
        saved_meta(&mut b).discovery_cursor.is_none(),
        "T12_COMPLETE_DISCOVERY_WRAP_DURABLE",
    );
    let local = automatic_local_id(&b.meta, &z, 0);
    let child = expand_command(&b.meta.network, &b.meta.profile, &b.meta.wallet, &local);
    check(
        must(b.row(&child), "T12_AUTOMATIC_ROW").is_some(),
        "T12_LATER_ROOT_ADMITTED",
    );
    let queued = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        }),
        "T12_QUEUED_STATUS",
    );
    check(
        queued.status == ResponseStatus::Observed
            && queued.command_progress == Some(CommandProgress::Queued)
            && queued.error_code.is_none()
            && queued.transaction_id_hex.is_none(),
        "T12_KNOWN_QUEUED_NOT_UNKNOWN",
    );
    check(
        matches!(
            must(b.wallet.command_status(&child), "T12_QUEUED_NATIVE"),
            CommandStatus::Unknown
        ),
        "T12_QUEUED_IS_DATA_ONLY",
    );
    let unknown_local = [88; 16];
    let unknown = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(unknown_local),
        }),
        "T12_UNKNOWN_STATUS",
    );
    check(
        unknown.status == ResponseStatus::Unknown
            && unknown.command_progress == Some(CommandProgress::Unknown)
            && unknown.error_code.is_none(),
        "T12_ABSENT_UNKNOWN_UNCHANGED",
    );
    // Same genuine parents/child; no extra network, fixture or monetary proof.
    // Policy changes and backoff are DATA; actual intent stays Unknown.
    let financial_before_reason = encoded(must(b.wallet.store.metadata(), "T12_REASON_META"));
    let retained_z = original_snapshot(&mut b, z);
    let mut policy = b.meta.policy.clone();
    policy.enabled = false;
    queued_reason_turn(
        &mut b,
        child,
        local,
        policy.clone(),
        RecoveryReason::PolicyDisabled,
    );
    check(
        financial_before_reason.as_slice()
            == encoded(must(b.wallet.store.metadata(), "T12_REASON_META")).as_slice()
            && retained_z.as_slice() == original_snapshot(&mut b, z).as_slice(),
        "T12_REASON_NO_FINANCIAL_CHANGE",
    );
    let pre_reopen_work = b.wallet.runtime_work();
    drop(b);
    let mut b = f.reopen();
    let reopened_before = b.wallet.runtime_work();
    let unknown = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(unknown_local),
        }),
        "T12_REOPEN_UNKNOWN_STATUS",
    );
    check(
        unknown.status == ResponseStatus::Unknown
            && unknown.command_progress == Some(CommandProgress::Unknown),
        "T12_REOPEN_ABSENT_UNKNOWN_UNCHANGED",
    );
    queued_reason_status(&mut b, child, local, RecoveryReason::PolicyDisabled);
    check(
        financial_before_reason.as_slice()
            == encoded(must(b.wallet.store.metadata(), "T12_REASON_REOPEN_META")).as_slice(),
        "T12_REASON_REOPEN_NO_FINANCIAL_CHANGE",
    );
    policy.enabled = true;
    policy.scope = Some(RecoveryScope::SelectedOriginals(vec![hex::encode(a)]));
    queued_reason_turn(
        &mut b,
        child,
        local,
        policy.clone(),
        RecoveryReason::ScopeExcluded,
    );
    policy.scope = Some(RecoveryScope::SelectedOriginals(vec![hex::encode(z)]));
    policy.max_fee_per_root = 0;
    queued_reason_turn(
        &mut b,
        child,
        local,
        policy.clone(),
        RecoveryReason::BudgetExhausted,
    );
    check(
        financial_before_reason.as_slice()
            == encoded(must(b.wallet.store.metadata(), "T12_REASON_META")).as_slice()
            && retained_z.as_slice() == original_snapshot(&mut b, z).as_slice()
            && b.meta.reserved_recovery_fee == 0
            && b.meta.active_recovery_roots == 0,
        "T12_REASON_NO_DEBIT_OR_UNLOCK",
    );
    policy.max_fee_per_root = fee;
    must(
        b.commands(TypedRuntimeCommand::Policy { policy }),
        "T12_REASON_ELIGIBLE_POLICY",
    );
    due_queued_reason(&mut b, child);
    let (ticket, job) = proof(&mut b);
    let row = must(b.row(&child), "T12_REASON_CLEAR_ROW").expect("T12_REASON_CLEAR_ROW_PRESENT");
    check(
        must(b.recovery_reason(&row), "T12_REASON_CLEAR")
            .is_some_and(|r| r.reason == RecoveryReason::Clear),
        "T12_REASON_CLEARED_BEFORE_NATIVE_DISPATCH",
    );
    let observed = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        }),
        "T12_REASON_RESERVED_STATUS",
    );
    check(
        observed.status == ResponseStatus::Observed
            && observed.error_code.is_none()
            && observed.command_progress == Some(CommandProgress::IntentReserved),
        "T12_REASON_REAL_RESERVED_PROGRESS",
    );
    check(
        ticket.id == child
            && matches!(
                must(b.wallet.command_status(&child), "T12_CHILD_STATUS"),
                CommandStatus::Reserved
            ),
        "T12_NATIVE_CHILD_RESERVED",
    );
    check(
        retained_a.as_slice() == original_snapshot(&mut b, a).as_slice(),
        "T12_A_FINANCIAL_BYTES_UNCHANGED",
    );
    check(
        must(
            b.wallet.runtime_record(&key(BUDGET_PREFIX, &a)),
            "T12_A_BUDGET",
        )
        .is_none(),
        "T12_A_NO_CHILD_DEBIT",
    );
    let budget: RootBudget = must(
        decode(
            &must(
                b.wallet.runtime_record(&key(BUDGET_PREFIX, &z)),
                "T12_B_BUDGET",
            )
            .expect("T12_B_BUDGET_PRESENT"),
        ),
        "T12_B_BUDGET_CODEC",
    );
    check(
        budget.candidates == 1 && budget.reserved_fee == fee,
        "T12_B_EXACT_DEBIT",
    );
    let after = b.wallet.runtime_work();
    check(
        pre_reopen_work
            .records_decoded
            .checked_sub(before.records_decoded)
            .and_then(|first| {
                after
                    .records_decoded
                    .checked_sub(reopened_before.records_decoded)
                    .and_then(|second| first.checked_add(second))
            })
            .is_some_and(|n| n <= 4096),
        "T12_BOUNDED_INDEX_RECORD_WORK",
    );
    drop(job);
    must(b.defer(ticket, DeferReason::Stopping), "T12_DEFER_DURABLE");
    let private = encoded(must(b.wallet.store.metadata(), "T12_METADATA"));
    drop(b);
    let mut reopened = f.reopen();
    check(
        private.as_slice()
            == encoded(must(reopened.wallet.store.metadata(), "T12_METADATA")).as_slice(),
        "T12_REOPEN_FINANCIAL_METADATA",
    );
    check(
        retained_a.as_slice() == original_snapshot(&mut reopened, a).as_slice(),
        "T12_REOPEN_A_LOCKS",
    );
    check(
        matches!(
            must(reopened.wallet.command_status(&child), "T12_REOPEN_CHILD"),
            CommandStatus::Reserved
        ),
        "T12_REOPEN_RESERVED_CHILD",
    );
}
fn queued_request_status(b: &mut RuntimeBackend, local: [u8; 16], intent: Id) {
    let response = must(
        b.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        }),
        "T12_KNOWN_QUEUED_STATUS",
    );
    check(
        response.status == ResponseStatus::Observed
            && response.command_progress == Some(CommandProgress::Queued)
            && response.transaction_id_hex.is_none()
            && response.error_code.is_none(),
        "T12_QUEUED_REQUEST_DATA",
    );
    check(
        matches!(
            must(
                b.wallet.command_status(&intent),
                "T12_QUEUED_NATIVE_INTENT_STATUS"
            ),
            CommandStatus::Unknown
        ),
        "T12_QUEUED_NOT_NATIVE_RESERVED",
    );
}
fn queue_and_rebase(f: &Fixture) {
    let mut b = f.migrate();
    let mut locals = [[3; 16], [4; 16]];
    locals.sort_by_key(|local| {
        expand_command(&b.meta.network, &b.meta.profile, &b.meta.wallet, local)
    });
    let early = prepare(&mut b, &f.address, locals[0]);
    let later = prepare(&mut b, &f.address, locals[1]);
    let queued_financial = encoded(must(b.wallet.store.metadata(), "T12_QUEUED_META"));
    let queued_head = b.view.state_hash();
    for (local, intent) in [(locals[0], early), (locals[1], later)] {
        queued_request_status(&mut b, local, intent);
    }
    drop(b);
    let mut b = f.reopen();
    check(
        queued_financial.as_slice()
            == encoded(must(b.wallet.store.metadata(), "T12_REOPEN_QUEUED_META")).as_slice()
            && queued_head == b.view.state_hash(),
        "T12_REOPEN_QUEUED_NO_FINANCIAL_INTENT",
    );
    for (local, intent) in [(locals[0], early), (locals[1], later)] {
        queued_request_status(&mut b, local, intent);
    }
    let (a, job) = proof(&mut b);
    check(a.id == early, "T12_FIRST_SORTED_COMMAND");
    drop(job);
    must(
        b.defer(a, DeferReason::Stopping),
        "T12_ACTUAL_DEFER_BACKOFF",
    );
    let first = must(b.row(&early), "T12_FIRST_ROW").expect("T12_FIRST_ROW_PRESENT");
    check(
        first.failures == 1 && first.retry_after_ms > must(b.clock(), "T12_CLOCK"),
        "T12_BACKOFF_PERSISTED",
    );
    let (z, job) = proof(&mut b);
    check(z.id == later, "T12_LATER_PASSES_DEFERRED");
    drop(job);
    must(b.defer(z, DeferReason::Stopping), "T12_SECOND_DEFER");
    let mut past = must(b.row(&early), "T12_ROW").expect("T12_ROW_PRESENT");
    let mut future = must(b.row(&later), "T12_ROW").expect("T12_ROW_PRESENT");
    past.retry_after_ms = 0;
    future.retry_after_ms = u64::MAX;
    past.retry_epoch = [0; 32];
    future.retry_epoch = [0; 32];
    b.meta.sync_after_ms = u64::MAX;
    b.meta.discovery_after_ms = u64::MAX;
    b.meta.control_after_ms = 0;
    must(
        b.persist(Some(&past), false, false),
        "T12_PAST_DATA_PERSIST",
    );
    must(
        b.persist(Some(&future), false, false),
        "T12_FUTURE_DATA_PERSIST",
    );
    let financial = encoded(must(b.wallet.store.metadata(), "T12_METADATA"));
    let p = intent_snapshot(&mut b, early);
    let q = intent_snapshot(&mut b, later);
    let root = b.view.state_hash();
    let saved_cursor = b.meta.cursor.clone();
    let saved_active = b.meta.active;
    let saved_fee = b.meta.reserved_recovery_fee;
    drop(b);
    let mut b = f.reopen();
    let boot = b.boot_clock_ms;
    check(
        b.meta.cursor == saved_cursor
            && b.meta.active == saved_active
            && b.meta.reserved_recovery_fee == saved_fee,
        "T12_REOPEN_SCHEDULER_NO_RESET",
    );
    check(
        b.meta.sync_after_ms >= boot && b.meta.sync_after_ms <= boot + SYNC_INTERVAL_MS,
        "T12_SYNC_REOPEN_CLAMP",
    );
    check(
        b.meta.discovery_after_ms >= boot && b.meta.discovery_after_ms <= boot + 250,
        "T12_DISCOVERY_REOPEN_CLAMP",
    );
    check(b.meta.control_after_ms == boot, "T12_PAST_CONTROL_DUE");
    // Simulate delayed DATA-row loading, never a system-clock change or financial write.
    b.clock_floor_ms = must(
        boot.checked_add(MAX_REOPEN_BACKOFF_MS + 1).ok_or(()),
        "T12_CLOCK_BOUND",
    );
    let past = must(b.row(&early), "T12_ROW").expect("T12_ROW_PRESENT");
    let future = must(b.row(&later), "T12_ROW").expect("T12_ROW_PRESENT");
    check(
        past.retry_after_ms == boot
            && future.retry_after_ms == boot + MAX_REOPEN_BACKOFF_MS
            && future.retry_after_ms < b.clock_floor_ms
            && past.failures == 1
            && future.failures == 1,
        "T12_LAZY_ROW_BOOT_CLAMP",
    );
    check(
        financial.as_slice() == encoded(must(b.wallet.store.metadata(), "T12_METADATA")).as_slice()
            && p.as_slice() == intent_snapshot(&mut b, early).as_slice()
            && q.as_slice() == intent_snapshot(&mut b, later).as_slice()
            && root == b.view.state_hash(),
        "T12_REOPEN_NO_FINANCIAL_RESET",
    );
    check(
        matches!(
            must(b.wallet.command_status(&early), "T12_STATUS"),
            CommandStatus::Reserved
        ) && matches!(
            must(b.wallet.command_status(&later), "T12_STATUS"),
            CommandStatus::Reserved
        ),
        "T12_REOPEN_RESERVATIONS_RETAINED",
    );
}
#[test]
#[ignore = "fresh genuine profile/backend qualification; explicit private plan and frozen builder image required"]
fn genuine_production_backend_discovery_queue_and_reopen_fairness() {
    let plan = Plan::load();
    plan.verify();
    discovery(&Fixture::fresh(&plan.fixture_root.join("discovery"), &plan));
    queue_and_rebase(&Fixture::fresh(&plan.fixture_root.join("queue"), &plan));
    plan.verify();
}

#[test]
#[ignore = "fresh genuine held proof and protected coherent scan; explicit pinned fixture plan required"]
fn genuine_command_status_defers_during_scan_and_preserves_released_original() {
    let plan = Plan::load();
    plan.verify();
    let fixture = Fixture::fresh_with_prefix(
        &plan.fixture_root.join("command-status-active-scan"),
        &plan,
        true,
    );
    let local = [47; 16];
    let mut backend = fixture.migrate();
    let intent = prepare(&mut backend, &fixture.address, local);
    let tx = publish_held(&mut backend);
    let original = original_snapshot(&mut backend, tx);
    drop(backend);
    let mut backend = fixture.reopen();
    let command = TypedRuntimeCommand::CommandStatus {
        command_id: hex::encode(local),
    };
    let held = must(backend.commands(command.clone()), "T12_SCAN_REOPEN_STATUS");
    check(
        held.command_progress == Some(CommandProgress::ProvedHeld)
            && held.transaction_id_hex == Some(hex::encode(tx)),
        "T12_SCAN_REOPEN_HELD_ORIGINAL",
    );
    let released = must(
        backend.commands(TypedRuntimeCommand::Release {
            command_id: hex::encode(local),
        }),
        "T12_SCAN_RELEASE",
    );
    check(
        released.command_progress == Some(CommandProgress::Released),
        "T12_SCAN_RELEASE_DURABLE",
    );
    let retained_command = encoded(
        &must(backend.row(&intent), "T12_SCAN_RETAINED_ROW")
            .expect("T12_SCAN_RETAINED_ROW_PRESENT"),
    );
    let retained_policy = encoded(&backend.meta.policy);
    let active = backend.meta.active;
    // Advance the actual selected H0 with genuine signed empty H1/H2 blocks
    // for this exact fresh genesis. Same-height completions are deliberately
    // rejected by protected selection and never enter production Sync scans.
    let target = 2;
    check(backend.view.height() == 0, "T12_SCAN_SELECTED_GENESIS_ONLY");
    let completed = must(
        must(
            backend
                .wallet
                .begin_runtime_suffix(&fixture.genesis, &fixture.pages()),
            "T12_SCAN_AUTHENTICATED_BASIS",
        )
        .replay_with_cancel(
            &fixture.genesis,
            &fixture.pages(),
            &fixture.config.native_observer,
            &fixture.config.engine_genesis_file,
            &fixture.config.history_cache,
            target,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(30),
        ),
        "T12_SCAN_AUTHENTICATED_REPLAY",
    );
    check(
        completed.height() == target
            && target > backend.view.height()
            && completed.payment_count() == 0,
        "T12_SCAN_REAL_ADVANCING_NATIVE_AND_CEC_COMPLETION",
    );
    backend.requested_target = Some(target);
    backend.scan = Some(must(
        backend.wallet.begin_runtime_scan(completed),
        "T12_SCAN_REAL_COHERENT_BEGIN",
    ));
    check(
        backend.wallet.store.synchronizing(),
        "T12_SCAN_REAL_BUSY_PRECONDITION",
    );
    check(
        matches!(
            backend.wallet.receiver_status(intent),
            Err(WalletError::Busy)
        ),
        "T12_SCAN_RECEIVER_QUERY_BUSY_PRECONDITION",
    );
    // Keep malformed IDs rejected before the scan guard; the typed actor path
    // also rejects this frame before calling the backend.
    let malformed = TypedRuntimeCommand::CommandStatus {
        command_id: "invalid".into(),
    };
    let malformed_request = RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: malformed.clone(),
    };
    check(
        crate::runtime_ipc::decode_request(&encoded(&malformed_request)).is_err()
            && backend.commands(malformed).is_err(),
        "T12_SCAN_MALFORMED_ID_STILL_REJECTED",
    );
    let before = backend.wallet.runtime_work();
    let deferred = must(
        backend.execute(RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: command.clone(),
        }),
        "T12_SCAN_COMMAND_STATUS_MUST_NOT_FAIL_BACKEND",
    );
    check(
        deferred.status == ResponseStatus::Deferred
            && deferred.error_code == Some(ResponseCode::TransportBusy)
            && deferred.command_progress.is_none()
            && deferred.transaction_id_hex.is_none(),
        "T12_SCAN_COMMAND_STATUS_SAFE_DEFERRED",
    );
    let after = backend.wallet.runtime_work();
    check(
        before.ciphertext_written == after.ciphertext_written && before.syncs == after.syncs,
        "T12_SCAN_QUERY_MUST_NOT_PERSIST_NEW_HISTORY",
    );
    must(backend.advance_scan(), "T12_SCAN_REAL_COMMIT");
    check(
        backend.scan.is_none()
            && backend.view.height() == target
            && backend.verified_target == Some(target),
        "T12_SCAN_COMMIT_FINISHED",
    );
    let observed = must(
        backend.execute(RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command,
        }),
        "T12_SCAN_QUERY_AFTER_COMMIT",
    );
    check(
        observed.status == ResponseStatus::Observed
            && observed.command_id == Some(hex::encode(local))
            && observed.command_progress == Some(CommandProgress::Released)
            && observed.transaction_id_hex == Some(hex::encode(tx)),
        "T12_SCAN_EVENTUAL_SAME_RELEASED_ORIGINAL",
    );
    check(
        retained_command.as_slice()
            == encoded(
                &must(backend.row(&intent), "T12_SCAN_AFTER_ROW")
                    .expect("T12_SCAN_AFTER_ROW_PRESENT"),
            )
            .as_slice()
            && retained_policy.as_slice() == encoded(&backend.meta.policy).as_slice()
            && backend.meta.active == active
            && original.as_slice() == original_snapshot(&mut backend, tx).as_slice(),
        "T12_SCAN_COMMAND_POLICY_OUTBOX_RESERVATIONS_UNCHANGED",
    );
    drop(backend);
    let mut reopened = fixture.reopen();
    let observed = must(
        reopened.commands(TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(local),
        }),
        "T12_SCAN_DURABLE_REOPEN_QUERY",
    );
    check(
        observed.command_progress == Some(CommandProgress::Released)
            && observed.transaction_id_hex == Some(hex::encode(tx))
            && original.as_slice() == original_snapshot(&mut reopened, tx).as_slice(),
        "T12_SCAN_REOPEN_PRESERVES_ORIGINAL",
    );
    drop(reopened);
    plan.verify();
}

#[test]
#[ignore = "fresh genuine protected synthetic wallet, one held proof, real actor IPC; explicit pinned component plan required"]
fn genuine_action1_observation_only_dispatch_preserves_authority_and_outbox() {
    let plan = Plan::load();
    plan.verify();
    let fixture = Fixture::fresh(&plan.fixture_root.join("action1-observation"), &plan);
    let local = [71; 16];
    let other = [72; 16];
    let mut backend = fixture.migrate();
    let intent = prepare(&mut backend, &fixture.address, local);
    let tx = publish_held(&mut backend);
    check(
        backend
            .set_observation_only(ObservationScope {
                local_command: Some(local),
                tx,
            })
            .is_err(),
        "B_HELD_IS_NOT_PRIOR_OFFER",
    );
    must(
        backend.commands(TypedRuntimeCommand::Release {
            command_id: hex::encode(local),
        }),
        "B_PRIOR_RELEASE",
    );
    let queued = prepare(&mut backend, &fixture.address, other);
    let financial = original_snapshot(&mut backend, tx);
    let prior_intent = encoded(&must(
        backend.wallet.store.intent_data(&intent),
        "B_PRIOR_INTENT",
    ));
    let queued_intent = must(
        backend.wallet.runtime_record(&key(COMMAND_PREFIX, &queued)),
        "B_QUEUED_ROW",
    )
    .expect("B_QUEUED_PRESENT");
    drop(backend);
    let mut backend = fixture.reopen();
    check(
        backend
            .set_observation_only(ObservationScope {
                local_command: Some(local),
                tx: [0; 32],
            })
            .is_err(),
        "B_WRONG_TRANSACTION_REFUSED",
    );
    must(
        backend.set_observation_only(ObservationScope {
            local_command: Some(local),
            tx,
        }),
        "B_SCOPE_BEFORE_ACTOR",
    );
    backend.meta.sync_after_ms = backend.clock().unwrap() + 100_000;
    backend.meta.control_after_ms = 0;
    backend.meta.discovery_after_ms = 0;
    let scheduler_cursor = encoded(&(
        &backend.control_turn,
        &backend.meta.control_after_ms,
        &backend.meta.discovery_after_ms,
        &backend.meta.cursor,
        &backend.meta.control_cursor,
        &backend.meta.discovery_cursor,
        &backend.meta.policy,
    ));
    check(
        must(backend.select_work(Pool::Proof), "B_PROOF_SELECT").is_none(),
        "B_NO_AUTOMATIC_PROOF",
    );
    let listener = must(
        std::net::TcpListener::bind("127.0.0.1:0"),
        "B_QUERY_TRANSPORT_BIND",
    );
    let mut config = fixture.backend_config();
    config.endpoints = vec![listener.local_addr().unwrap()];
    config.rpc_timeout = Duration::from_secs(3);
    config.job_timeout = Duration::from_secs(5);
    backend.config = Arc::new(config);
    let responder = std::thread::spawn(move || {
        use std::io::{Read, Write};
        let (mut stream, _) = listener.accept().expect("B_QUERY_TRANSPORT_ACCEPT");
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .unwrap();
        let mut raw = Vec::new();
        let mut block = [0u8; 4096];
        loop {
            let n = stream.read(&mut block).expect("B_QUERY_TRANSPORT_READ");
            check(n > 0 && raw.len() + n < 65536, "B_QUERY_TRANSPORT_BOUND");
            raw.extend_from_slice(&block[..n]);
            if let Some(split) = raw.windows(4).position(|w| w == b"\r\n\r\n") {
                let header = std::str::from_utf8(&raw[..split]).unwrap();
                let length: usize = header
                    .lines()
                    .find_map(|line| {
                        line.split_once(':')
                            .filter(|(name, _)| name.eq_ignore_ascii_case("content-length"))
                            .map(|(_, value)| value.trim().parse().unwrap())
                    })
                    .expect("B_QUERY_TRANSPORT_LENGTH");
                if raw.len() >= split + 4 + length {
                    let request: serde_json::Value = must(
                        serde_json::from_slice(&raw[split + 4..split + 4 + length]),
                        "B_QUERY_TRANSPORT_CODEC",
                    );
                    check(
                        request["operation"] == "get_artifact" && request["kind"] == "receipt",
                        "B_ONLY_ACTUAL_RECEIPT_QUERY_NO_SUBMIT",
                    );
                    let body = must(
                        serde_json::to_vec(&cec_api::Response::error(cec_api::Code::NotFound)),
                        "B_QUERY_RESPONSE",
                    );
                    let header = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    );
                    stream.write_all(header.as_bytes()).unwrap();
                    stream.write_all(&body).unwrap();
                    break;
                }
            }
        }
    });
    let job = must(backend.select_work(Pool::Network), "B_QUERY_SELECT").expect("B_QUERY_SELECTED");
    match job {
        WorkJob::Network { ticket, job } => {
            check(
                matches!(&job, NativeNetworkJob::Outbox { submit: false, recovery: false, bytes, tx: exact, .. } if bytes.is_empty() && *exact == tx)
                    && ticket.id == intent,
                "B_EXACT_QUERY_ONLY_NO_PAYMENT_BYTES",
            );
            let result = must(RuntimeBackend::network(job), "B_ACTUAL_QUERY_WORKER");
            must(responder.join(), "B_QUERY_TRANSPORT_JOIN");
            check(
                matches!(&result, NativeNetworkResult::Outbox { tx: exact, admission_reported: false, submit_invoked_ns: None, receipt: None, .. } if *exact == tx),
                "B_QUERY_NOT_FINANCIAL_AUTHORITY",
            );
            must(
                backend.apply_result(ticket, WorkerResult::Network(Ok(result))),
                "B_QUERY_RESULT_REAL_BOUNDARY",
            );
        }
        _ => panic!("B_WRONG_OBSERVATION_JOB"),
    }
    check(
        scheduler_cursor.as_slice()
            == encoded(&(
                &backend.control_turn,
                &backend.meta.control_after_ms,
                &backend.meta.discovery_after_ms,
                &backend.meta.cursor,
                &backend.meta.control_cursor,
                &backend.meta.discovery_cursor,
                &backend.meta.policy,
            ))
            .as_slice(),
        "B_NO_RECOVERY_OR_GENERAL_SCHEDULER_SWEEP",
    );
    let mut prior_row = must(backend.row(&intent), "B_ROW").unwrap();
    prior_row.retry_after_ms = backend.clock().unwrap() + 100_000;
    must(
        backend.persist(Some(&prior_row), false, false),
        "B_QUERY_BACKOFF",
    );
    let reports = Arc::new(std::sync::Mutex::new(None));
    backend.set_report_sink(reports.clone());
    let socket_root = PathBuf::from(
        std::env::var_os("CEC_LLWR_M4B_SOCKET_ROOT").expect("B_SHORT_SOCKET_ROOT_REQUIRED"),
    );
    private_dir(&socket_root);
    let socket = socket_root.join("w.sock");
    let actor = must(
        crate::runtime_actor::RuntimeActor::start(&socket, backend),
        "B_REAL_ACTOR_START",
    );
    let blocked = vec![
        TypedRuntimeCommand::Prepare {
            command_id: hex::encode([73; 16]),
            address: fixture.address.clone(),
            amount: 100,
        },
        TypedRuntimeCommand::Send {
            command_id: hex::encode([74; 16]),
            address: fixture.address.clone(),
            amount: 100,
        },
        TypedRuntimeCommand::Release {
            command_id: hex::encode(local),
        },
        TypedRuntimeCommand::Recover {
            command_id: hex::encode([75; 16]),
            original_tx_id_hex: hex::encode(tx),
        },
        TypedRuntimeCommand::Receive {
            command_id: hex::encode([76; 16]),
        },
        TypedRuntimeCommand::Resume,
        TypedRuntimeCommand::Pause,
        TypedRuntimeCommand::Policy {
            policy: Scheduler::fresh([0; 32], [0; 32], [0; 32]).policy,
        },
        TypedRuntimeCommand::Export {
            command_id: hex::encode([77; 16]),
            path: plan
                .fixture_root
                .join("forbidden-export")
                .display()
                .to_string(),
        },
        TypedRuntimeCommand::CommandStatus {
            command_id: hex::encode(other),
        },
        TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: hex::encode([0; 32]),
        },
    ];
    let refusal_count = blocked.len();
    for command in blocked {
        let response = must(
            crate::runtime_ipc::call(&socket, command),
            "B_REAL_IPC_DISPATCH",
        );
        check(
            response.status == ResponseStatus::Refused
                && response.error_code == Some(ResponseCode::AuthorityGuarded),
            "B_BEFORE_EFFECT_REFUSAL",
        );
    }
    let observed = must(
        crate::runtime_ipc::call(
            &socket,
            TypedRuntimeCommand::CommandStatus {
                command_id: hex::encode(local),
            },
        ),
        "B_EXACT_PRIOR_QUERY",
    );
    check(
        observed.transaction_id_hex == Some(hex::encode(tx))
            && observed.command_progress == Some(CommandProgress::Released),
        "B_ACK_NOT_FINAL",
    );
    let result = must(actor.shutdown(), "B_REAL_ACTOR_SHUTDOWN");
    check(
        result.result.is_ok()
            && result.stats.proof_jobs_started == 0
            && result.stats.network_jobs_started == 0,
        "B_ZERO_BACKGROUND_FINANCIAL_WORK",
    );
    let report = reports.lock().unwrap().as_ref().unwrap().as_json();
    check(
        report["observation_only"] == true
            && report["observation_authority_refusals"] == refusal_count
            && report["financial_command_dispatches"] == 0
            && report["address_allocation_invocations"] == 0
            && report["financial_network_submissions"] == 0,
        "B_ACTUAL_DISPATCH_COUNTERS",
    );
    let mut backend = fixture.reopen();
    check(
        financial.as_slice() == original_snapshot(&mut backend, tx).as_slice()
            && prior_intent.as_slice()
                == encoded(&must(
                    backend.wallet.store.intent_data(&intent),
                    "B_PRIOR_INTENT_REOPEN",
                ))
                .as_slice()
            && queued_intent.as_slice()
                == must(
                    backend.wallet.runtime_record(&key(COMMAND_PREFIX, &queued)),
                    "B_QUEUED_REOPEN",
                )
                .unwrap()
                .as_slice(),
        "B_DURABLE_RESERVATIONS_OUTBOX_QUEUED_INTENT_UNCHANGED",
    );
    // Synthetic scheduler fixture for the state left by genuine receipt
    // authentication. No receipt/network finality claim is made by this DATA.
    must(
        backend.set_observation_only(ObservationScope {
            local_command: Some(local),
            tx,
        }),
        "B_REOPEN_SCOPE",
    );
    backend.meta.sync_after_ms = backend.clock().unwrap() + 100_000;
    let mut receipt_row = must(backend.row(&intent), "B_RECEIPT_ROW").unwrap();
    receipt_row.observe_authenticated_final();
    receipt_row.retry_after_ms = 0;
    must(
        backend.persist(Some(&receipt_row), false, false),
        "B_RECEIPT_STAGE_FIXTURE",
    );
    check(
        must(
            backend.select_work(Pool::Network),
            "B_RECEIPT_BEFORE_CHECKPOINT",
        )
        .is_none(),
        "B_RECEIPT_RETAINS_NO_RESUBMIT_NO_FATAL",
    );
    check(
        financial.as_slice() == original_snapshot(&mut backend, tx).as_slice(),
        "B_RECEIPT_STAGE_NOT_UNLOCK_AUTHORITY",
    );
    backend.meta.sync_after_ms = 0;
    let sync_job = must(
        backend.select_work(Pool::Network),
        "B_AUTHENTICATED_SUFFIX_SELECTION",
    )
    .expect("B_SUFFIX_JOB_SELECTED");
    check(
        matches!(
            sync_job,
            WorkJob::Network {
                job: NativeNetworkJob::Sync { .. },
                ..
            }
        ),
        "B_REAL_SYNC_PATH_PRESERVED",
    );
    must(
        backend.cancel_all_durable(DeferReason::Stopping),
        "B_SUFFIX_CANCEL_RETAINS_LOCKS",
    );
    check(
        !plan.fixture_root.join("forbidden-export").exists(),
        "B_NO_FORBIDDEN_EXPORT",
    );
    write600(
        &plan.fixture_root.join("observation-boundary-result.json"),
        &must(
            serde_json::to_vec(
                &serde_json::json!({"schema":"cec-llwr-m4-action1-observation-component-v1","status":"PASS_COMPONENT","real_actor_ipc":true,"refused_commands":refusal_count,"automatic_proof_jobs":0,"financial_network_submissions":0,"exact_prior_receipt_query_only":true,"original_financial_authority_preserved":true,"native_continuations":0,"native_financial_outcome":"NOT_RUN"}),
            ),
            "B_RESULT_ENCODING",
        ),
    );
    plan.verify();
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    fixture_root: PathBuf,
    template_config: Pin,
    observer: Pin,
    profile: Pin,
    lock: Pin,
    vk: Pin,
    cargo: Pin,
    wrapper_binary: Pin,
    test_binary: Pin,
    wrapper_source: Pin,
    candidate_source: Pin,
    source_manifest: BTreeMap<PathBuf, String>,
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn read_bounded(path: &Path, limit: usize) -> Vec<u8> {
    use std::io::Read;
    use std::os::unix::fs::OpenOptionsExt;
    check(
        path.is_absolute() && must(path.canonicalize(), "T12_CANONICAL_PATH") == path,
        "T12_CANONICAL_PATH",
    );
    let mut f = must(
        fs::OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "T12_PIN_OPEN",
    );
    let before = must(f.metadata(), "T12_PIN_METADATA");
    check(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.len() <= limit as u64,
        "T12_PIN_BOUND",
    );
    let mut bytes = Vec::with_capacity(before.len() as usize);
    must(
        std::io::Read::by_ref(&mut f)
            .take(limit as u64 + 1)
            .read_to_end(&mut bytes),
        "T12_PIN_READ",
    );
    let after = must(f.metadata(), "T12_PIN_METADATA");
    let path_after = must(fs::symlink_metadata(path), "T12_PIN_METADATA");
    check(
        bytes.len() <= limit
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.len() == after.len()
            && before.mtime() == after.mtime()
            && before.mtime_nsec() == after.mtime_nsec()
            && before.ctime() == after.ctime()
            && before.ctime_nsec() == after.ctime_nsec()
            && after.dev() == path_after.dev()
            && after.ino() == path_after.ino()
            && !path_after.file_type().is_symlink(),
        "T12_PIN_STABLE",
    );
    bytes
}
fn write600(path: &Path, bytes: &[u8]) {
    use std::io::Write;
    use std::os::unix::fs::OpenOptionsExt;
    let mut f = must(
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "T12_NEW_PRIVATE_FILE",
    );
    must(f.write_all(bytes), "T12_PRIVATE_WRITE");
    must(f.sync_all(), "T12_PRIVATE_SYNC");
    drop(f);
    must(
        must(
            fs::File::open(path.parent().expect("T12_PARENT")),
            "T12_DIRECTORY",
        )
        .sync_all(),
        "T12_DIRECTORY_SYNC",
    );
}
impl Plan {
    fn load() -> Self {
        let path = PathBuf::from(
            std::env::var_os("CEC_LLWR_BACKEND_FAIRNESS_PLAN").expect("T12_PRIVATE_PLAN_REQUIRED"),
        );
        let m = must(fs::symlink_metadata(&path), "T12_PLAN_METADATA");
        check(
            m.is_file() && !m.file_type().is_symlink() && m.mode() & 0o077 == 0,
            "T12_PLAN_PRIVATE",
        );
        let p: Self = must(
            serde_json::from_slice(&read_bounded(&path, 1024 * 1024)),
            "T12_PLAN_CODEC",
        );
        check(
            p.schema == "cec-llwr-backend-fairness-plan-v1"
                && (8..=256).contains(&p.source_manifest.len()),
            "T12_PLAN_SCHEMA",
        );
        let m = must(fs::symlink_metadata(&p.fixture_root), "T12_FIXTURE_PARENT");
        check(
            m.is_dir()
                && !m.file_type().is_symlink()
                && m.uid() == unsafe { libc::geteuid() }
                && m.mode() & 0o077 == 0
                && p.fixture_root.is_absolute()
                && must(p.fixture_root.canonicalize(), "T12_FIXTURE_PARENT") == p.fixture_root,
            "T12_FIXTURE_PARENT",
        );
        for source in [&p.wrapper_source, &p.candidate_source] {
            check(
                p.source_manifest.get(&source.path) == Some(&source.sha256),
                "T12_COMPILED_SOURCE_REQUIRED",
            );
        }
        for required in [
            "runtime_backend.rs",
            "wallet_v2.rs",
            "wallet_store.rs",
            "incremental.rs",
            "main.go",
            "llwr_history_fixture_test.go",
        ] {
            check(
                p.source_manifest
                    .keys()
                    .any(|path| path.file_name().is_some_and(|n| n == required)),
                "T12_REQUIRED_SOURCE_CONTEXT",
            );
        }
        p
    }
    fn read(&self, pin: &Pin, limit: usize) -> Vec<u8> {
        check(
            pin.sha256.len() == 64
                && pin
                    .sha256
                    .bytes()
                    .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c)),
            "T12_PIN_CODEC",
        );
        let bytes = read_bounded(&pin.path, limit);
        check(sha(&bytes) == pin.sha256, "T12_INPUT_PIN");
        bytes
    }
    fn verify(&self) {
        check(
            must(std::env::current_exe(), "T12_TEST_IMAGE") == self.test_binary.path,
            "T12_EXACT_TEST_IMAGE",
        );
        self.read(&self.test_binary, 1024 * 1024 * 1024);
        for image in [&self.test_binary, &self.wrapper_binary, &self.observer] {
            let m = must(fs::symlink_metadata(&image.path), "T12_IMAGE_METADATA");
            check(
                m.mode() & 0o222 == 0 && m.mode() & 0o111 != 0,
                "T12_IMMUTABLE_EXECUTABLE",
            );
        }
        self.read(&self.template_config, 65536);
        self.read(&self.observer, 128 * 1024 * 1024);
        self.read(&self.profile, 1024 * 1024);
        self.read(&self.lock, 1024 * 1024);
        self.read(&self.vk, 1024 * 1024);
        self.read(&self.cargo, 4 * 1024 * 1024);
        self.read(&self.wrapper_binary, 128 * 1024 * 1024);
        for (path, hash) in &self.source_manifest {
            self.read(
                &Pin {
                    path: path.clone(),
                    sha256: hash.clone(),
                },
                4 * 1024 * 1024,
            );
        }
    }
    fn crypto(&self) -> NativeCrypto {
        let profile = self.read(&self.profile, 1024 * 1024);
        let lock = self.read(&self.lock, 1024 * 1024);
        let vk = self.read(&self.vk, 1024 * 1024);
        let cargo = self.read(&self.cargo, 4 * 1024 * 1024);
        must(
            NativeCrypto::checked_with_profile(
                cec_crypto::ProfileArtifacts {
                    profile: Some(&profile),
                    lock: Some(&lock),
                    verification_key: Some(&vk),
                    cargo_lock: Some(&cargo),
                },
                &cec_crypto::reference_profile_id(),
            ),
            "T12_PROFILE_PINS",
        )
    }
}
fn fresh_descriptor() -> (Vec<u8>, Vec<String>, Zeroizing<Vec<u8>>) {
    use ed25519_dalek::SigningKey;
    let mut seed = Zeroizing::new([0u8; 32]);
    let mut native = Vec::with_capacity(4);
    let mut native_seeds = Zeroizing::new(Vec::with_capacity(128));
    let mut members = Vec::with_capacity(4);
    for _ in 0..4 {
        must(OsRng.try_fill_bytes(&mut seed[..]), "T12_FRESH_ENTROPY");
        let cec = SigningKey::from_bytes(&seed).verifying_key();
        must(OsRng.try_fill_bytes(&mut seed[..]), "T12_FRESH_ENTROPY");
        let comet = SigningKey::from_bytes(&seed).verifying_key();
        native_seeds.extend_from_slice(&seed[..]);
        native.push(hex::encode(comet.to_bytes()));
        must(OsRng.try_fill_bytes(&mut seed[..]), "T12_FRESH_ENTROPY");
        let peer = must(
            libp2p_identity::Keypair::ed25519_from_bytes(&mut seed[..]),
            "T12_FRESH_TRANSPORT",
        )
        .public()
        .to_peer_id()
        .to_string();
        members.push(
            serde_json::json!({"cec_public_key_hex":hex::encode(cec.to_bytes()),
            "comet_public_key_hex":hex::encode(comet.to_bytes()),"transport_peer_id":peer}),
        );
    }
    must(OsRng.try_fill_bytes(&mut seed[..]), "T12_FRESH_ENTROPY");
    let bytes = must(
        cec_core::cj::encode(
            &serde_json::json!({"schema_version":"cec-network-descriptor-v2",
        "recovery_contract":"cec-recovery-convergence-v2","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(&seed[..]),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
        "max_checkpoint_bytes":16777216,"max_checkpoint_transactions":1024}}),
        ),
        "T12_DESCRIPTOR_CODEC",
    );
    (bytes, native, native_seeds)
}
struct OwnedWrapperChild {
    child: std::process::Child,
    terminal: bool,
}
impl Drop for OwnedWrapperChild {
    fn drop(&mut self) {
        if !self.terminal {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}
fn run_wrapper(
    plan: &Plan,
    request: &Path,
    request_hash: &str,
    root: &Path,
    native_seeds: Option<&[u8]>,
) {
    use std::io::Write;
    check(
        native_seeds.is_none_or(|seeds| seeds.len() == 128),
        "T12_RAM_SIGNER_BOUND",
    );
    use std::os::unix::fs::OpenOptionsExt;
    use std::os::unix::process::CommandExt;
    plan.read(&plan.wrapper_binary, 128 * 1024 * 1024);
    plan.read(&plan.wrapper_source, 4 * 1024 * 1024);
    let log = |name: &str| {
        must(
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(root.join(name)),
            "T12_WRAPPER_LOG",
        )
    };
    let child = must(
        std::process::Command::new(&plan.wrapper_binary.path)
            .arg("-test.run=^TestLLWRBackendFairnessGenesisWrapper$")
            .arg("-test.timeout=300s")
            .env_clear()
            .env("GOMAXPROCS", "2")
            .env("CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST", request)
            .env(
                "CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_REQUEST_SHA256",
                request_hash,
            )
            .env(
                "CEC_LLWR_BACKEND_FAIRNESS_WRAPPER_SOURCE_SHA256",
                &plan.wrapper_source.sha256,
            )
            .stdin(if native_seeds.is_some() {
                std::process::Stdio::piped()
            } else {
                std::process::Stdio::null()
            })
            .stdout(log("wrapper.stdout"))
            .stderr(log("wrapper.stderr"))
            .process_group(0)
            .spawn(),
        "T12_WRAPPER_SPAWN",
    );
    let mut owned = OwnedWrapperChild {
        child,
        terminal: false,
    };
    // Fresh native seeds cross only a bounded same-owner private pipe. They
    // never enter requests, environment, logs or retained files.
    if let Some(seeds) = native_seeds {
        let mut input = owned.child.stdin.take().expect("T12_RAM_SIGNER_PIPE");
        must(input.write_all(seeds), "T12_RAM_SIGNER_WRITE");
        drop(input);
    }
    let end = Instant::now() + Duration::from_secs(300);
    loop {
        if let Some(status) = must(owned.child.try_wait(), "T12_WRAPPER_WAIT") {
            owned.terminal = true;
            check(status.success(), "T12_WRAPPER_FAILED");
            break;
        }
        check(Instant::now() < end, "T12_WRAPPER_TIMEOUT");
        std::thread::sleep(Duration::from_millis(20));
    }
    plan.read(&plan.wrapper_binary, 128 * 1024 * 1024);
    plan.read(&plan.wrapper_source, 4 * 1024 * 1024);
    check(
        sha(&read_bounded(request, 8 * 1024 * 1024)) == request_hash,
        "T12_WRAPPER_REQUEST_CHANGED",
    );
}

#[path = "runtime_scan_replay_tests.rs"]
mod scan_replay_tests;
