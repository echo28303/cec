//! Genuine qualification of the integrated runtime against a pinned fixture.
//!
//! One serialized ignored driver advances the SAME original fixture recipient.
//! It never copies/reset wallets, creates a trusted snapshot, or invokes a live
//! native campaign. Public cache/config variants and retained failed objects are
//! DATA. Monetary authority comes from the pinned native verifier, the shared
//! ledger evaluator, CompletedReplay, and the actual protected joint selector.
//!
//! T03/T04/T07/T09/T10/T14 pieces are reported separately. The ordinary signed
//! fixture supplies no v2 Seal/Resolve or genuine competing signed branch: those
//! remain separate required tests, not successes inferred from this driver.
use crate::{
    PaymentRequest,
    cli::Config,
    indexed_store::{Failpoint, IndexedStore},
    runtime_client::RuntimeClient,
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    wallet_store::{HistoryItem, HistoryKind, WalletStore},
    wallet_v2::{CommandStatus, ReservedSend, WalletV2},
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use cec_core::Id;
use cec_crypto::{FullViewingKey, Scope, SpendingKey};
use cec_ledger::paged_state::{PagedLedger, PagedStateDescriptor};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{BufRead, BufReader, Read, Write},
    os::fd::{AsRawFd, FromRawFd},
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::{CommandExt, ExitStatusExt},
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread,
    time::{Duration, Instant},
};

const PLAN_ENV: &str = "CEC_LLWR_SIGNED_FIXTURE_PLAN600";
const CHILD_ENV: &str = "CEC_LLWR_INTEGRATION_CHILD";
const CONFIG_ENV: &str = "CEC_LLWR_INTEGRATION_CONFIG600";
const RECEIPT_FD_ENV: &str = "CEC_LLWR_INTEGRATION_RECEIPT_FD";
const HEIGHT: u64 = 8192;
const PREFIX: u64 = 4096;
const RECEIPT_HEIGHTS: [u64; 4] = [4095, 4096, 4097, 8192];
const REQUEST: Id = [0x51; 32];
const RECEIVER_REQUEST: Id = [0x52; 32];
const SECOND_REQUEST: Id = [0x53; 32];
const CHILD_TEST: &str = "runtime_integration_tests::genuine_runtime_sigkill_child";
static NEXT: AtomicU64 = AtomicU64::new(0);

fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("{code}"),
    }
}
fn need(condition: bool, code: &'static str) {
    assert!(condition, "{code}");
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(1800)
}
fn cancelled() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    fixture_directory: PathBuf,
    recipient_config: PinnedFile,
    native_observer: PinnedFile,
    engine_genesis: PinnedFile,
    crypto_profile: PinnedFile,
    crypto_lock: PinnedFile,
    verification_key: PinnedFile,
    cargo_lock: PinnedFile,
    schedule: PinnedFile,
    manifest: PinnedFile,
    recipient_wallet: PathBuf,
    recipient_keyring: PathBuf,
    history_cache: PathBuf,
    evidence_directory: PathBuf,
    heights: u64,
    receipt_heights: [u64; 4],
    recipient_amount_per_payment: u64,
}
fn canonical(path: &Path) {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "FIXTURE_CANONICAL_PATH",
    );
    need(
        checked(path.canonicalize(), "FIXTURE_PATH_IO") == path,
        "FIXTURE_SYMLINK_REFUSED",
    );
}
fn owner_directory(path: &Path) {
    canonical(path);
    let metadata = checked(fs::symlink_metadata(path), "FIXTURE_PATH_IO");
    need(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "FIXTURE_OWNER_DIRECTORY_REQUIRED",
    );
}
fn make_directory(path: &Path) {
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "FIXTURE_NEW_DIRECTORY_REQUIRED",
    );
    owner_directory(path);
}
fn read600(path: &Path, bound: usize) -> Vec<u8> {
    canonical(path);
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "FIXTURE_FILE_IO",
    );
    let metadata = checked(file.metadata(), "FIXTURE_FILE_IO");
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600
            && metadata.len() <= bound as u64,
        "FIXTURE_OWNER600_REQUIRED",
    );
    let mut bytes = Vec::new();
    checked(
        (&mut file).take(bound as u64 + 1).read_to_end(&mut bytes),
        "FIXTURE_FILE_IO",
    );
    need(bytes.len() <= bound, "FIXTURE_FILE_BOUND");
    bytes
}
fn pin(pin: &PinnedFile) {
    canonical(&pin.path);
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&pin.path),
        "FIXTURE_PIN_IO",
    );
    let metadata = checked(file.metadata(), "FIXTURE_PIN_IO");
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.len() <= 512 * 1024 * 1024,
        "FIXTURE_PIN_FILE_BOUND",
    );
    let mut digest = Sha256::new();
    let mut buffer = [0; 65536];
    let mut bounded = (&mut file).take(metadata.len() + 1);
    let mut total = 0u64;
    loop {
        let length = checked(bounded.read(&mut buffer), "FIXTURE_PIN_IO");
        if length == 0 {
            break;
        }
        total += length as u64;
        need(total <= metadata.len(), "FIXTURE_PIN_CHANGED_LENGTH");
        digest.update(&buffer[..length]);
    }
    need(total == metadata.len(), "FIXTURE_PIN_CHANGED_LENGTH");
    need(
        hex::encode(digest.finalize()) == pin.sha256,
        "FIXTURE_PIN_MISMATCH",
    );
}
fn write600(path: &Path, bytes: &[u8]) {
    owner_directory(checked(path.parent().ok_or(()), "FIXTURE_FILE_PARENT"));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "FIXTURE_NEW_FILE_REQUIRED",
    );
    checked(file.write_all(bytes), "FIXTURE_WRITE");
    checked(file.sync_all(), "FIXTURE_SYNC");
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "FIXTURE_SYNC",
    );
}
struct RetainedRename {
    original: PathBuf,
    retained: PathBuf,
    active: bool,
}
impl RetainedRename {
    fn new(original: &Path, retained: &Path) -> Self {
        need(!retained.exists(), "FAULT_EVIDENCE_TARGET_EXISTS");
        checked(fs::rename(original, retained), "FAULT_EVIDENCE_RENAME");
        Self {
            original: original.to_path_buf(),
            retained: retained.to_path_buf(),
            active: true,
        }
    }
    fn restore(mut self) {
        checked(
            fs::rename(&self.retained, &self.original),
            "FAULT_EVIDENCE_RESTORE",
        );
        self.active = false;
    }
}
impl Drop for RetainedRename {
    fn drop(&mut self) {
        if self.active && !self.original.exists() {
            // Panic cleanup preserves the original immutable bytes. A failure
            // leaves the uniquely named evidence available for owner recovery.
            let _ = fs::rename(&self.retained, &self.original);
        }
    }
}
impl Plan {
    fn load() -> Self {
        let path = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "CEC_LLWR_SIGNED_FIXTURE_PLAN600_REQUIRED",
        ));
        let plan: Self = checked(
            serde_json::from_slice(&read600(&path, 65536)),
            "FIXTURE_PLAN_CODEC",
        );
        need(
            plan.schema == "cec-llwr-signed-fixture-plan-v1"
                && plan.heights == HEIGHT
                && plan.receipt_heights == RECEIPT_HEIGHTS
                && plan.recipient_amount_per_payment == 10,
            "FIXTURE_PLAN_SCOPE",
        );
        owner_directory(&plan.fixture_directory);
        for directory in [
            &plan.recipient_wallet,
            &plan.recipient_keyring,
            &plan.history_cache,
        ] {
            owner_directory(directory);
            need(
                directory.starts_with(&plan.fixture_directory),
                "FIXTURE_ORIGINAL_SCOPE",
            );
        }
        need(
            plan.recipient_wallet == plan.fixture_directory.join("recipient-wallet")
                && plan.recipient_keyring == plan.fixture_directory.join("recipient-keyring")
                && plan.evidence_directory.parent() == Some(plan.fixture_directory.as_path()),
            "FIXTURE_ORIGINAL_RECIPIENT_REQUIRED",
        );
        for file in [
            &plan.recipient_config,
            &plan.native_observer,
            &plan.engine_genesis,
            &plan.crypto_profile,
            &plan.crypto_lock,
            &plan.verification_key,
            &plan.cargo_lock,
            &plan.schedule,
            &plan.manifest,
        ] {
            pin(file);
        }
        let config = checked(
            Config::read(&plan.recipient_config.path),
            "FIXTURE_CONFIG_CODEC",
        );
        plan.check_config(&config);
        plan
    }
    fn check_config(&self, config: &Config) {
        need(
            config.wallet_dir == self.recipient_wallet
                && config.keyring_dir == self.recipient_keyring
                && config.history_cache == self.history_cache
                && config.native_observer == self.native_observer.path
                && config.engine_genesis_file == self.engine_genesis.path
                && config.crypto_profile == self.crypto_profile.path
                && config.crypto_lock == self.crypto_lock.path
                && config.verification_key == self.verification_key.path
                && config.cargo_lock == self.cargo_lock.path
                && config.expected_engine_sha256 == self.engine_genesis.sha256,
            "FIXTURE_CONFIG_BINDING",
        );
    }
    fn config_variant(&self, name: &str, public: &Path) -> PathBuf {
        let mut config: Value = checked(
            serde_json::from_slice(&read600(&self.recipient_config.path, 65536)),
            "FIXTURE_CONFIG_CODEC",
        );
        config["public_pages_v2"] = json!(public);
        let path = self.evidence_directory.join(format!("{name}.config.json"));
        write600(
            &path,
            &checked(serde_json::to_vec(&config), "FIXTURE_CONFIG_CODEC"),
        );
        self.check_config(&checked(Config::read(&path), "FIXTURE_CONFIG_CODEC"));
        path
    }
    fn genesis(&self) -> ApplicationGenesis {
        checked(
            checked(
                Config::read(&self.recipient_config.path),
                "FIXTURE_CONFIG_CODEC",
            )
            .bootstrap_with_cancel(cancelled(), deadline()),
            "GENUINE_GENESIS_BOOTSTRAP_FAILED",
        )
    }
    fn context(&self, genesis: &ApplicationGenesis) -> Context {
        let ledger = genesis.ledger();
        Context {
            network: ledger.context().network,
            config: ledger.context().config,
            genesis: ledger.genesis_hash(),
            profile: ledger.context().profile,
        }
    }
    fn root(&self) -> PathBuf {
        self.recipient_wallet.join("indexed-objects-v2")
    }
    fn selected_bytes(&self) -> Vec<u8> {
        read600(&self.recipient_keyring.join("current-head"), 4096)
    }
    fn store(&self, genesis: &ApplicationGenesis) -> WalletStore {
        let id: Id = checked(
            read600(&self.recipient_keyring.join("llwr-wallet-id"), 32).try_into(),
            "FIXTURE_WALLET_ID",
        );
        let head = checked(
            OpenedJointHead::open(
                &self.recipient_keyring,
                &self.root().join("objects"),
                self.context(genesis),
                id,
            ),
            "REAL_JOINT_HEAD_REOPEN_FAILED",
        );
        checked(
            WalletStore::open_joint(&self.root(), head),
            "REAL_PRIVATE_STORE_REOPEN_FAILED",
        )
    }
    fn wallet(
        &self,
        genesis: &ApplicationGenesis,
        public: &Path,
    ) -> (WalletV2, VerifiedIncremental) {
        let store = self.store(genesis);
        let view = checked(
            VerifiedIncremental::restore(genesis, checked(store.joint_head(), "REAL_HEAD"), public),
            "REAL_PROTECTED_VIEW_RESTORE_FAILED",
        );
        (WalletV2::from_store(store), view)
    }
}

fn socket_directory() -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "llwr-it-{}-{}",
        std::process::id(),
        NEXT.fetch_add(1, Ordering::Relaxed)
    ));
    make_directory(&path);
    path
}
fn actual_daemon(
    environment: &RuntimeEnvironment,
    plan: &Plan,
    config: &Path,
    migrate: bool,
    height: u64,
) {
    let directory = socket_directory();
    let state = directory.join("client");
    make_directory(&state);
    let socket = directory.join("runtime.sock");
    let runtime = checked(
        environment.start_until(
            config,
            &socket,
            RuntimeOpenOptions {
                migrate_legacy: migrate,
                offline_height: migrate.then_some(height),
            },
            deadline(),
        ),
        "ACTUAL_DAEMON_ADMISSION_FAILED",
    );
    let client = checked(
        RuntimeClient::open(&socket, &state),
        "ACTUAL_RUNTIME_CLIENT_FAILED",
    );
    let status = checked(client.status_details(), "ACTUAL_RUNTIME_STATUS_FAILED");
    need(
        status.verified_height == height
            && status.private_scan_height == height
            && !status.seed_only_guard
            && !status.contradiction_guard,
        "ACTUAL_RUNTIME_FLOOR_OR_GUARD",
    );
    checked(runtime.shutdown(), "ACTUAL_DAEMON_STOP_FAILED");
    need(!socket.exists(), "ACTUAL_DAEMON_SOCKET_CLEANUP");
    need(
        plan.selected_bytes()
            .starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"),
        "ACTUAL_SELECTED_JOINT_HEAD_REQUIRED",
    );
}

fn oracle(plan: &Plan, genesis: &ApplicationGenesis, height: u64) -> VerifiedReplay {
    checked(
        VerifiedReplay::replay(
            genesis,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.history_cache,
            height,
        ),
        "GENUINE_NATIVE_FULL_ORACLE_FAILED",
    )
}
fn compare(
    plan: &Plan,
    genesis: &ApplicationGenesis,
    public: &Path,
    full: &VerifiedReplay,
    expected_receipts: u64,
) {
    let before = plan.selected_bytes();
    let mut store = plan.store(genesis);
    let mut view = checked(
        VerifiedIncremental::restore(genesis, checked(store.joint_head(), "REAL_HEAD"), public),
        "REAL_PROTECTED_VIEW_RESTORE_FAILED",
    );
    let ledger = full.ledger();
    need(
        view.height() == ledger.height()
            && view.state_hash() == ledger.state_hash()
            && view.root() == ledger.root()
            && view.tree_size() == ledger.tree_size()
            && view.context() == ledger.context()
            && view.genesis_hash() == ledger.genesis_hash(),
        "GENUINE_FULL_INCREMENTAL_STATE_MISMATCH",
    );
    for (index, root) in ledger.accepted_roots().iter().enumerate() {
        need(
            checked(view.accepted_root(root), "ACTUAL_ROOT_QUERY"),
            "HISTORICAL_ROOT_LOST",
        );
        if index > 0 {
            need(
                checked(view.state_hash_at(index as u64), "ACTUAL_STATE_QUERY")
                    == full.blocks()[index - 1].state_hash,
                "HISTORICAL_STATE_MISMATCH",
            );
        }
    }
    for (position, commitment) in ledger.commitments().iter().enumerate() {
        need(
            checked(view.commitment(position as u64), "ACTUAL_COMMITMENT_QUERY") == *commitment,
            "GENUINE_COMMITMENT_MISMATCH",
        );
        let witness = checked(view.witness(position as u64), "ACTUAL_WITNESS_QUERY");
        let memory = checked(
            ledger.tree().witness(position as u64),
            "FULL_ORACLE_WITNESS",
        );
        need(
            witness.auth_path() == memory.auth_path() && witness.position() == memory.position(),
            "GENUINE_WITNESS_MISMATCH",
        );
    }
    let tree_work = checked(view.tree_work(), "ACTUAL_TREE_COUNTER_QUERY");
    need(
        tree_work.witnesses == ledger.tree_size()
            && tree_work.pages_read > 0
            && tree_work.bytes_read > 0,
        "ACTUAL_WITNESS_WORK_NOT_ACCOUNTED",
    );
    for (nf, tx) in ledger.spends() {
        need(
            checked(view.spend(nf), "ACTUAL_SPEND_QUERY") == Some(*tx),
            "GENUINE_SPENT_MISMATCH",
        );
    }
    for (tx, position) in ledger.applied() {
        need(
            checked(view.applied(tx), "ACTUAL_APPLIED_QUERY") == Some(*position),
            "GENUINE_APPLIED_MISMATCH",
        );
    }
    need(
        checked(view.unresolved_seals(None, 16), "ACTUAL_CURRENT_SEAL_QUERY")
            .rows
            .is_empty(),
        "ORDINARY_FIXTURE_UNEXPECTED_CONTROL_EFFECT",
    );
    let mut descriptor = None;
    for (_, bytes) in checked(
        checked(store.joint_head(), "REAL_HEAD").selected_backup_objects(),
        "ACTUAL_BACKUP_BINDING",
    ) {
        if let Ok(decoded) = PagedStateDescriptor::decode(&bytes) {
            descriptor = Some(decoded);
        }
    }
    let descriptor = checked(descriptor.ok_or(()), "ACTUAL_ROOTED_DESCRIPTOR_MISSING");
    need(
        descriptor.state_hash() == view.state_hash()
            && descriptor.height() == view.height()
            && descriptor.index_roots().len() == 12,
        "ACTUAL_ROOTED_DESCRIPTOR_BINDING",
    );
    // Decoded descriptors remain DATA. This extra reader only compares rows;
    // all wallet authority above/below still uses the opaque protected view.
    let mut rows = checked(
        PagedLedger::open(public, ledger.descriptor().bytes(), &descriptor),
        "ROOTED_DATA_ORACLE_OPEN",
    );
    for (index, root) in ledger.accepted_roots().iter().enumerate() {
        need(
            checked(rows.root_at(index as u64), "ROOTED_ORDERED_ROOT_QUERY") == *root,
            "ORDERED_HISTORICAL_ROOT_MISMATCH",
        );
    }
    let counts = descriptor
        .index_roots()
        .iter()
        .map(|r| r.count())
        .collect::<Vec<_>>();
    let unique_roots = ledger
        .accepted_roots()
        .iter()
        .copied()
        .collect::<std::collections::BTreeSet<_>>();
    need(
        counts[0] == ledger.spends().len() as u64
            && counts[1] == ledger.applied().len() as u64
            && counts[2] == 0
            && counts[3] == 0
            && counts[4] == 0
            && counts[5] == unique_roots.len() as u64
            && counts[6] == ledger.tree_size()
            && counts[7] == ledger.accepted_roots().len() as u64
            && counts[8] == ledger.committed_payments().len() as u64
            && counts[9] == 0
            && counts[10] == 0
            && counts[11] == 0,
        "FULL_ORDINARY_INDEX_COMPLETENESS_MISMATCH",
    );
    drop(rows);
    let data: Value = checked(
        serde_json::from_slice(&checked(descriptor.encode(), "DESCRIPTOR_CODEC")),
        "DESCRIPTOR_CODEC",
    );
    need(
        data["issued"] == ledger.issued().to_string()
            && data["burned"] == ledger.burned().to_string(),
        "GENUINE_SUPPLY_OR_FEES_MISMATCH",
    );
    let metadata = checked(store.metadata(), "ACTUAL_PRIVATE_METADATA").clone();
    need(
        metadata
            .private_floor
            .as_ref()
            .is_some_and(|f| f.height == view.height() && f.state_hash == view.state_hash())
            && metadata.observed_floor == metadata.private_floor
            && metadata.public_scan_count == ledger.committed_payments().len() as u64
            && metadata.receipt_count == expected_receipts
            && !metadata.seed_only_guard
            && !metadata.contradiction_guard,
        "ACTUAL_PRIVATE_PUBLIC_FLOOR_OR_RECEIPT_MISMATCH",
    );
    let seed = checked(store.seed_copy(), "ACTUAL_PRIVATE_SEED");
    let key = checked(
        SpendingKey::from_zip32_seed(seed.as_ref(), 1, zip32::AccountId::ZERO),
        "ACTUAL_PRIVATE_KEY_DERIVATION",
    );
    let fvk = FullViewingKey::from(&key);
    let mut positive = 0u64;
    for committed in ledger.committed_payments() {
        let payment = committed
            .payment()
            .legacy()
            .expect("LEGACY_FIXTURE_REQUIRED");
        for scope in [Scope::External, Scope::Internal] {
            for received in payment.trial_decrypt(&fvk.to_ivk(scope)) {
                if received.note.value().inner() == 0 {
                    continue;
                }
                positive += 1;
                let nf = received.note.nullifier(&fvk).to_bytes();
                let saved = checked(
                    checked(store.note_data(&nf), "ACTUAL_PRIVATE_NOTE").ok_or(()),
                    "OWNED_NOTE_MISSING",
                );
                let position = committed.first_position() + received.action_index as u64;
                need(
                    saved.origin == *payment.tx_id()
                        && saved.nullifier == nf
                        && saved.value == 10
                        && saved.position == Some(position)
                        && saved.commitment == payment.commitments()[received.action_index],
                    "GENUINE_OWNED_NOTE_MISMATCH",
                );
                need(
                    checked(view.spend(&nf), "ACTUAL_SPEND_ABSENCE")
                        == ledger.spends().get(&nf).copied(),
                    "GENUINE_OWNED_SPEND_ABSENCE_MISMATCH",
                );
            }
        }
    }
    need(
        positive == ledger.committed_payments().len() as u64,
        "GENUINE_RECIPIENT_NOTE_DENOMINATOR",
    );
    drop(view);
    drop(store);
    need(
        plan.selected_bytes() == before,
        "READ_ONLY_DIFFERENTIAL_CHANGED_SELECTED_HEAD",
    );
}

fn apply_suffix(plan: &Plan, genesis: &ApplicationGenesis, public: &Path, target: u64) {
    let (mut wallet, view) = plan.wallet(genesis, public);
    drop(view);
    let start = checked(
        wallet.begin_runtime_suffix(genesis, public),
        "ACTUAL_SUFFIX_CAPABILITY_FAILED",
    );
    let completed = checked(
        start.replay_with_cancel(
            genesis,
            public,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.history_cache,
            target,
            cancelled(),
            deadline(),
        ),
        "GENUINE_NATIVE_SUFFIX_FAILED",
    );
    need(
        completed.height() == target && completed.work().history_counters_complete,
        "ACTUAL_SUFFIX_COUNTERS_INCOMPLETE",
    );
    let suffix = target - completed.source_height();
    need(
        (1..=2048).contains(&suffix)
            && completed.work().checkpoints == suffix
            // Each post-genesis block verifies its own commit and LastCommit.
            && completed.work().native_commits == 2 * suffix
            && completed.work().native_files >= 2 * suffix,
        "ACTUAL_SUFFIX_REPLAYED_OLD_PREFIX_OR_MISSING_NATIVE_WORK",
    );
    need(
        completed.candidate_tree_work().attempts == suffix
            && completed.candidate_tree_work().unknown_attempts == 0
            && completed.work().verifier_pin_files == 1
            && completed.work().verifier_pin_bytes
                == checked(
                    fs::metadata(&plan.native_observer.path),
                    "PINNED_HELPER_METADATA",
                )
                .len(),
        "ACTUAL_SUFFIX_TREE_OR_PIN_WORK_INCOMPLETE",
    );
    let mut scan = checked(
        wallet.begin_runtime_scan(completed),
        "ACTUAL_PRIVATE_SCAN_BEGIN_FAILED",
    );
    let mut turns = 0usize;
    while !checked(
        wallet.scan_runtime_chunk(&genesis.crypto(), &mut scan, 1),
        "ACTUAL_PRIVATE_SCAN_CHUNK_FAILED",
    ) {
        turns += 1;
        need(turns <= 64, "PRIVATE_SCAN_NOT_BOUNDED_FOR_FOUR_PAYMENTS");
    }
    let view = checked(
        wallet.commit_runtime_replay(scan, genesis, public),
        "ACTUAL_JOINT_SUFFIX_COMMIT_FAILED",
    );
    need(view.height() == target, "ACTUAL_SUFFIX_SELECTION_MISMATCH");
}

fn counters(plan: &Plan, genesis: &ApplicationGenesis) -> ([u8; 11], [u8; 11]) {
    let mut store = plan.store(genesis);
    let metadata = checked(store.metadata(), "ACTUAL_COUNTER_READ");
    (metadata.next_receiver, metadata.next_change)
}
fn increment_counter(mut counter: [u8; 11]) -> [u8; 11] {
    for digit in &mut counter {
        if *digit == 255 {
            *digit = 0;
        } else {
            *digit += 1;
            return counter;
        }
    }
    panic!("FIXTURE_COUNTER_OVERFLOW");
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ScheduleRow {
    schema: String,
    height: u64,
    header_app_hash_hex: String,
    post_app_hash_hex: String,
    entries_hex: Vec<String>,
}
fn retain_genuine_receipts(
    plan: &Plan,
    genesis: &ApplicationGenesis,
    public: &Path,
    full: &VerifiedReplay,
) -> Vec<(Id, Vec<u8>)> {
    // The schedule is DATA: each selected receipt is passed through the actual
    // native crypto/certificate path against the protected selected capability.
    let file = checked(File::open(&plan.schedule.path), "SCHEDULE_IO");
    let mut reader = BufReader::new(file);
    let before_counters = counters(plan, genesis);
    let mut retained = 0u64;
    let mut exact_receipts = Vec::with_capacity(4);
    for height in 1..=HEIGHT {
        let mut line = Vec::new();
        checked(
            (&mut reader)
                .take(1024 * 1024 + 1)
                .read_until(b'\n', &mut line),
            "SCHEDULE_IO",
        );
        need(
            !line.is_empty() && line.len() <= 1024 * 1024 && line.last() == Some(&b'\n'),
            "SCHEDULE_LINE_BOUND",
        );
        let row: ScheduleRow = checked(serde_json::from_slice(&line), "SCHEDULE_CODEC");
        need(
            row.schema == "cec-llwr-signed-schedule-row-v1" && row.height == height,
            "SCHEDULE_ORDER",
        );
        let post: Id = checked(
            checked(hex::decode(row.post_app_hash_hex), "SCHEDULE_HASH").try_into(),
            "SCHEDULE_HASH",
        );
        let previous: Id = checked(
            checked(hex::decode(row.header_app_hash_hex), "SCHEDULE_HASH").try_into(),
            "SCHEDULE_HASH",
        );
        need(
            post == full.blocks()[height as usize - 1].state_hash
                && previous
                    == if height == 1 {
                        genesis.ledger().state_hash()
                    } else {
                        full.blocks()[height as usize - 2].state_hash
                    },
            "SCHEDULE_GENUINE_FULL_HASH_MISMATCH",
        );
        if !RECEIPT_HEIGHTS.contains(&height) {
            need(
                row.entries_hex.is_empty(),
                "SCHEDULE_UNEXPECTED_MONETARY_EFFECT",
            );
            continue;
        }
        need(row.entries_hex.len() == 1, "SCHEDULE_PAYMENT_DENOMINATOR");
        let entry = checked(hex::decode(&row.entries_hex[0]), "SCHEDULE_ENTRY");
        let mut wire = checked(
            cec_core::wire::Reader::new(&entry, 512 * 1024),
            "SCHEDULE_ENTRY_BOUND",
        );
        let receipt = checked(wire.bytes(512 * 1024), "SCHEDULE_RECEIPT_WIRE");
        checked(wire.finish(), "SCHEDULE_RECEIPT_TRAILING_BYTES");
        let committed = checked(
            full.ledger()
                .committed_payments()
                .iter()
                .find(|p| p.height() == height)
                .ok_or(()),
            "GENUINE_COMMITTED_PAYMENT_MISSING",
        );
        let tx = *committed.payment().tx_id();
        let (mut wallet, mut view) = plan.wallet(genesis, public);
        need(
            checked(
                wallet.learn_receipt(&genesis.crypto(), &mut view, tx, receipt),
                "GENUINE_RECEIPT_INGEST_FAILED",
            ) == tx,
            "GENUINE_RECEIPT_TX_MISMATCH",
        );
        drop(view);
        drop(wallet);
        retained += 1;
        need(exact_receipts.len() < 4, "EXACT_RECEIPT_POPULATION_BOUND");
        exact_receipts.push((tx, receipt.to_vec()));
        let selected = plan.selected_bytes();
        let (mut wallet, mut view) = plan.wallet(genesis, public);
        need(
            checked(
                wallet.learn_receipt(&genesis.crypto(), &mut view, tx, receipt),
                "GENUINE_RECEIPT_RETRY_FAILED",
            ) == tx,
            "GENUINE_RECEIPT_RETRY_TX_MISMATCH",
        );
        drop(view);
        drop(wallet);
        need(
            plan.selected_bytes() == selected && counters(plan, genesis) == before_counters,
            "RECEIPT_RETRY_OR_INGEST_DEBITED_COUNTER",
        );
        compare(plan, genesis, public, full, retained);
    }
    need(
        checked(reader.fill_buf(), "SCHEDULE_IO").is_empty() && retained == 4,
        "SCHEDULE_FINAL_DENOMINATOR",
    );
    exact_receipts
}

/// Genuine receipt inputs were authenticated above. The schedule bytes are
/// comparison DATA, never replay authority. Four rows, page size1, finite
/// bounded chunk comparison; no archive-sized allocation or secret diagnostics.
fn exact_receipt_history(
    plan: &Plan,
    genesis: &ApplicationGenesis,
    public: &Path,
    expected: &[(Id, Vec<u8>)],
) {
    need(expected.len() == 4, "GENUINE_RECEIPT_POPULATION_BOUND");
    let source_head = plan.selected_bytes();
    let (mut wallet, view) = plan.wallet(genesis, public);
    let limit = checked(
        crate::wallet_store::receipt_parser_max(view.network_descriptor().roster()),
        "GENUINE_RECEIPT_PARSER_BOUND",
    );
    let mut cursor = None;
    let mut txs = Vec::with_capacity(4);
    for sequence in 1..=4u64 {
        let page = checked(
            wallet.history(HistoryKind::Receipts, cursor.as_ref(), 1),
            "GENUINE_ONE_ROW_HISTORY",
        );
        need(page.items.len() == 1, "GENUINE_ONE_ROW_HISTORY_SIZE");
        let Some(HistoryItem::Receipt(record)) = page.items.into_iter().next() else {
            panic!("GENUINE_RECEIPT_HISTORY_KIND");
        };
        need(
            record.sequence == sequence
                && record.tx == expected[(sequence - 1) as usize].0
                && !txs.contains(&record.tx)
                && record.bytes.length > 0
                && record.bytes.length <= limit as u64,
            "GENUINE_RECEIPT_HISTORY_ORDER_OR_BOUND",
        );
        txs.push(record.tx);
        cursor = page.next;
        need(
            cursor.is_some() == (sequence < 4),
            "GENUINE_RECEIPT_OPAQUE_TERMINATION",
        );
    }
    drop(view);
    drop(wallet);
    struct Compare<'a> {
        expected: &'a [u8],
        offset: usize,
    }
    impl Write for Compare<'_> {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            let end = self
                .offset
                .checked_add(bytes.len())
                .ok_or(std::io::ErrorKind::InvalidData)?;
            if self.expected.get(self.offset..end) != Some(bytes) {
                return Err(std::io::ErrorKind::InvalidData.into());
            }
            self.offset = end;
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut store = plan.store(genesis);
    for (tx, raw) in expected {
        need(raw.len() <= limit, "GENUINE_SOURCE_RECEIPT_BOUND");
        let record = checked(
            checked(store.receipt(tx), "GENUINE_RETAINED_RECEIPT").ok_or(()),
            "GENUINE_RECEIPT_MISSING",
        );
        need(
            record.bytes.length == raw.len() as u64,
            "GENUINE_RETAINED_RECEIPT_LENGTH",
        );
        let mut comparison = Compare {
            expected: raw,
            offset: 0,
        };
        checked(
            store.stream_blob(&record.bytes, &mut comparison),
            "GENUINE_RETAINED_RECEIPT_EXACT_BYTES",
        );
        need(
            comparison.offset == raw.len(),
            "GENUINE_RETAINED_RECEIPT_TRUNCATED",
        );
    }
    drop(store);
    need(
        plan.selected_bytes() == source_head,
        "GENUINE_RECEIPT_HISTORY_CHANGED_HEAD",
    );
}

/// A second REAL selection uses a different currently owned unlocked note.
/// Only numeric active admission refuses reservation: no fabricated selection
/// or financial capability, and the original durable intent remains intact.
fn second_genuine_intent_is_backpressured(
    plan: &Plan,
    genesis: &ApplicationGenesis,
    public: &Path,
) {
    fn snapshot(store: &mut WalletStore) -> (Id, Vec<(Id, Option<(Id, Option<Id>)>)>) {
        let intent = checked(store.intent_data(&REQUEST), "ORIGINAL_GENUINE_INTENT");
        let digest: Id = Sha256::digest(checked(
            serde_json::to_vec(&intent),
            "ORIGINAL_INTENT_CODEC",
        ))
        .into();
        let (notes, next) = checked(
            store.candidate_ids_seek(None, 8),
            "GENUINE_BOUNDED_NOTE_INDEX",
        );
        need(
            !notes.is_empty() && notes.len() <= 4 && next.is_none(),
            "GENUINE_FOUR_NOTE_BOUND",
        );
        let locks = notes
            .into_iter()
            .map(|nf| {
                let lock = checked(store.lock_data(&nf), "GENUINE_ORIGINAL_INPUT_LOCK")
                    .map(|l| (l.original, l.current_child));
                (nf, lock)
            })
            .collect();
        (digest, locks)
    }
    let selected_head = plan.selected_bytes();
    let saved_counters = counters(plan, genesis);
    let mut store = plan.store(genesis);
    let before = snapshot(&mut store);
    need(
        checked(store.metadata(), "SMALL_ADMISSION_METADATA").active_ordinary == 1,
        "GENUINE_ACTIVE_BOUND_NOT_REACHED",
    );
    drop(store);
    let (mut wallet, mut view) = plan.wallet(genesis, public);
    need(
        matches!(
            checked(wallet.command_status(&REQUEST), "ORIGINAL_RESERVED_STATUS"),
            CommandStatus::Reserved
        ),
        "ORIGINAL_INTENT_NOT_RESERVED",
    );
    let address = checked(
        checked(
            wallet.receiver_status(RECEIVER_REQUEST),
            "GENUINE_RECEIVER_STATUS",
        )
        .ok_or(()),
        "GENUINE_RECEIVER_MISSING",
    );
    let request = checked(
        PaymentRequest::from_address(&address, &view.context().network, 1),
        "SECOND_GENUINE_REQUEST",
    );
    let selected = checked(
        wallet.select_payment(&mut view, SECOND_REQUEST, &request),
        "SECOND_GENUINE_OWNED_SELECTION",
    );
    need(
        matches!(
            wallet.reserve_selected(selected),
            Err(crate::WalletError::Limit)
        ),
        "SMALL_ACTIVE_LIMIT_FAILED",
    );
    need(
        matches!(
            checked(
                wallet.command_status(&SECOND_REQUEST),
                "SECOND_GENUINE_STATUS"
            ),
            CommandStatus::Unknown
        ),
        "REFUSED_SECOND_INTENT_WAS_SELECTED",
    );
    need(
        matches!(
            checked(wallet.command_status(&REQUEST), "ORIGINAL_RESERVED_STATUS"),
            CommandStatus::Reserved
        ),
        "REFUSAL_CHANGED_ORIGINAL_INTENT_STATUS",
    );
    drop(view);
    drop(wallet);
    let mut store = plan.store(genesis);
    let after = snapshot(&mut store);
    drop(store);
    need(
        before == after
            && counters(plan, genesis) == saved_counters
            && plan.selected_bytes() == selected_head,
        "SMALL_ADMISSION_REFUSAL_CHANGED_INTENT_INPUT_LOCK_COUNTER_OR_HEAD",
    );
}

fn child(plan: &Plan, mode: &str, config_file: &Path) {
    let config = checked(Config::read(config_file), "CHILD_CONFIG_CODEC");
    plan.check_config(&config);
    let public = config
        .public_pages_v2
        .clone()
        .unwrap_or_else(|| plan.recipient_wallet.join("public-pages-v2"));
    let boundary = if mode.ends_with("object") {
        Failpoint::KillObjectDurable
    } else if mode.ends_with("manifest") {
        Failpoint::KillManifestDurable
    } else {
        Failpoint::KillHeadDurable
    };
    if mode.starts_with("migration-") {
        // Root-owned one-shot cfg(test) hook; the actual daemon still constructs
        // the engine only after its real protected-head/source checks.
        IndexedStore::fail_next_joint_migration(boundary);
        let environment = checked(
            RuntimeEnvironment::load_until(config_file, deadline()),
            "CHILD_GENESIS_BOOTSTRAP",
        );
        actual_daemon(&environment, plan, config_file, true, PREFIX);
    } else {
        let genesis = plan.genesis();
        let (mut wallet, mut view) = plan.wallet(&genesis, &public);
        if mode.starts_with("suffix-") {
            drop(view);
            let completed = checked(
                checked(
                    wallet.begin_runtime_suffix(&genesis, &public),
                    "CHILD_SUFFIX_START",
                )
                .replay_with_cancel(
                    &genesis,
                    &public,
                    &plan.native_observer.path,
                    &plan.engine_genesis.path,
                    &plan.history_cache,
                    PREFIX + 1,
                    cancelled(),
                    deadline(),
                ),
                "CHILD_GENUINE_SUFFIX",
            );
            let mut scan = checked(wallet.begin_runtime_scan(completed), "CHILD_SCAN_BEGIN");
            if mode.ends_with("object") {
                wallet.fail_once(boundary);
            }
            let mut turns = 0;
            while !checked(
                wallet.scan_runtime_chunk(&genesis.crypto(), &mut scan, 1),
                "CHILD_SCAN_CHUNK",
            ) {
                turns += 1;
                need(turns <= 64, "CHILD_SCAN_BOUND");
            }
            if !mode.ends_with("object") {
                wallet.fail_once(boundary);
            }
            let _ = checked(
                wallet.commit_runtime_replay(scan, &genesis, &public),
                "CHILD_JOINT_SUFFIX_COMMIT",
            );
        } else if mode.starts_with("receive-") {
            wallet.fail_once(boundary);
            let _ = checked(
                wallet.receive_for_command(RECEIVER_REQUEST),
                "CHILD_RECEIVER_ASSIGNMENT",
            );
        } else if mode.starts_with("intent-") {
            let address = checked(
                wallet.receiver_status(RECEIVER_REQUEST),
                "CHILD_RECEIVER_READ",
            )
            .unwrap_or_else(|| panic!("CHILD_ORIGINAL_RECEIVER_REQUIRED"));
            let request = checked(
                PaymentRequest::from_address(&address, &view.context().network, 1),
                "CHILD_PAYMENT_REQUEST",
            );
            let selected = checked(
                wallet.select_payment(&mut view, REQUEST, &request),
                "CHILD_GENUINE_PAYMENT_SELECTION",
            );
            drop(view);
            wallet.fail_once(boundary);
            need(
                matches!(
                    checked(
                        wallet.reserve_selected(selected),
                        "CHILD_INTENT_RESERVATION"
                    ),
                    ReservedSend::Proof(_)
                ),
                "CHILD_NEW_INTENT_EXPECTED",
            );
        } else if mode.starts_with("outbox-") {
            let proof = checked(
                wallet.retry_reserved(&mut view, REQUEST),
                "CHILD_EXACT_RESERVED_INTENT",
            );
            let proof = checked(proof.prove(&genesis.crypto()), "CHILD_GENUINE_PROOF_BUILD");
            let proof = checked(
                wallet.check_proof(&genesis.crypto(), &mut view, proof),
                "CHILD_GENUINE_PROOF_RECHECK",
            );
            drop(view);
            let source_receipt = checked(
                OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                    .open(
                        plan.evidence_directory
                            .join(format!("{mode}-selection-basis")),
                    ),
                "CHILD_FINAL_OPERATION_SOURCE_RECEIPT",
            );
            wallet.fail_next_operation_selection(REQUEST, boundary, Some(source_receipt));
            let _ = checked(
                wallet.publish_checked(proof),
                "CHILD_AUTHORIZED_OUTBOX_PUBLICATION",
            );
        } else {
            panic!("CHILD_MODE_REFUSED");
        }
    }
    panic!("ACTUAL_SIGKILL_BOUNDARY_NOT_REACHED");
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn kill_child(mode: &str, config: &Path) {
    let mut descriptors = [-1; 2];
    need(
        unsafe { libc::pipe2(descriptors.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "CHILD_RECEIPT_PIPE_FAILED",
    );
    let mut receipt = unsafe { File::from_raw_fd(descriptors[0]) };
    let writer = unsafe { File::from_raw_fd(descriptors[1]) };
    let writer_fd = writer.as_raw_fd();
    let mut command = Command::new(checked(std::env::current_exe(), "CHILD_EXECUTABLE"));
    command
        .args(["--exact", CHILD_TEST, "--ignored", "--test-threads=1"])
        .env(CHILD_ENV, mode)
        .env(CONFIG_ENV, config)
        .env(RECEIPT_FD_ENV, writer_fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(writer_fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(writer_fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let mut process = OwnedChild(checked(command.spawn(), "CHILD_START_FAILED"));
    drop(writer);
    let end = deadline();
    loop {
        if let Some(status) = checked(process.0.try_wait(), "CHILD_WAIT_FAILED") {
            need(
                status.signal() == Some(libc::SIGKILL),
                "CHILD_DID_NOT_DIE_AT_ACTUAL_SIGKILL_BOUNDARY",
            );
            let mut bytes = Vec::new();
            checked(
                (&mut receipt).take(128).read_to_end(&mut bytes),
                "CHILD_CRASH_RECEIPT_IO",
            );
            let boundary = checked(mode.rsplit('-').next().ok_or(()), "CHILD_MODE_REFUSED");
            need(
                bytes
                    == format!("LLWR_KILL_{}_DURABLE\n", boundary.to_ascii_uppercase()).as_bytes(),
                "CHILD_ACTUAL_BOUNDARY_RECEIPT_MISMATCH",
            );
            return;
        }
        if Instant::now() >= end {
            let _ = process.0.kill();
            let _ = process.0.wait();
            panic!("CHILD_DEADLINE_NOT_A_SIGKILL_TEST_PASS");
        }
        thread::sleep(Duration::from_millis(25));
    }
}

#[test]
#[ignore = "requires exact owner600 CEC_LLWR_SIGNED_FIXTURE_PLAN600; actual native/proof/IO/SIGKILL; root-only after G0"]
fn genuine_runtime_signed_fixture_lifecycle_and_sigkill() {
    let plan = Plan::load();
    make_directory(&plan.evidence_directory); // A retained run is never reset/reused.
    let original_head = plan.selected_bytes();
    need(
        original_head.starts_with(b"CEC-WALLET-HEAD-v1\n"),
        "ORIGINAL_RECIPIENT_ALREADY_ADVANCED_NO_RESET",
    );
    let environment = checked(
        RuntimeEnvironment::load_until(&plan.recipient_config.path, deadline()),
        "GENUINE_RUNTIME_ENVIRONMENT",
    );
    let original_counters = {
        let legacy = checked(
            crate::Wallet::open(&plan.recipient_wallet, &plan.recipient_keyring),
            "ORIGINAL_AUTHENTICATED_WALLET_REOPEN",
        );
        need(
            !legacy.disk.seed_only_guard && legacy.disk.operations.is_empty(),
            "ORIGINAL_FULL_RECIPIENT_REQUIRED",
        );
        (legacy.disk.next_receiver, legacy.disk.next_change)
    };
    let mut public = plan.evidence_directory.join("migration-public");
    let mut config = plan.config_variant("migration", &public);
    for boundary in ["object", "manifest", "head"] {
        kill_child(&format!("migration-{boundary}"), &config);
        if boundary != "head" {
            need(
                plan.selected_bytes() == original_head,
                "MIGRATION_PRESELECT_KILL_CHANGED_LEGACY_HEAD",
            );
        } else {
            need(
                plan.selected_bytes()
                    .starts_with(b"CEC-WALLET-JOINT-HEAD-v2\n"),
                "MIGRATION_HEAD_KILL_DID_NOT_SELECT_COMPLETE_JOINT",
            );
        }
    }
    let genesis = plan.genesis();
    let mut store = plan.store(&genesis);
    checked(
        store.configure_small_admission_for_test(),
        "GENUINE_SMALL_ADMISSION_COMMIT",
    );
    drop(store);
    let (wallet, view) = plan.wallet(&genesis, &public);
    drop(view);
    drop(wallet);
    let mut store = plan.store(&genesis);
    let metadata = checked(store.metadata(), "GENUINE_SMALL_ADMISSION_REOPEN");
    need(
        metadata.admission.ordinary_active == 1
            && metadata.admission.recovery_reserve == 1
            && metadata.active_ordinary == 0
            && metadata.active_recovery == 0,
        "GENUINE_SMALL_ADMISSION_NOT_RETAINED",
    );
    drop(store);
    need(
        counters(&plan, &genesis) == original_counters,
        "MIGRATION_REWOUND_OR_DEBITED_PRIVATE_COUNTERS",
    );
    compare(
        &plan,
        &genesis,
        &public,
        &oracle(&plan, &genesis, PREFIX),
        0,
    );
    actual_daemon(&environment, &plan, &config, false, PREFIX);
    let suffix_head = plan.selected_bytes();
    for boundary in ["object", "manifest", "head"] {
        kill_child(&format!("suffix-{boundary}"), &config);
        if boundary != "head" {
            need(
                plan.selected_bytes() == suffix_head,
                "SUFFIX_PRESELECT_KILL_CHANGED_CURRENT_HEAD",
            );
            compare(
                &plan,
                &genesis,
                &public,
                &oracle(&plan, &genesis, PREFIX),
                0,
            );
        } else {
            compare(
                &plan,
                &genesis,
                &public,
                &oracle(&plan, &genesis, PREFIX + 1),
                0,
            );
        }
    }
    for target in [6145, HEIGHT] {
        apply_suffix(&plan, &genesis, &public, target);
    }
    let full = oracle(&plan, &genesis, HEIGHT);
    need(
        full.ledger().issued() == 100
            && full.ledger().burned() == 4
            && full.ledger().committed_payments().len() == 4,
        "SIGNED_FIXTURE_EXACT_DENOMINATOR",
    );
    compare(&plan, &genesis, &public, &full, 0);
    need(
        counters(&plan, &genesis) == original_counters,
        "SUFFIX_REPLAY_DEBITED_PRIVATE_COUNTERS",
    );
    let exact_receipts = retain_genuine_receipts(&plan, &genesis, &public, &full);
    exact_receipt_history(&plan, &genesis, &public, &exact_receipts);
    let selected = plan.selected_bytes();
    // A no-change turn can return a genuine inspection seal, but performs no
    // native work and selects no head. An absent helper proves no helper IO.
    let store = plan.store(&genesis);
    let no_change = checked(
        incremental::replay_suffix(
            &genesis,
            checked(store.joint_head(), "REAL_HEAD"),
            &public,
            &plan.evidence_directory.join("absent-helper-never-started"),
            &plan.engine_genesis.path,
            &plan.history_cache,
            HEIGHT,
        ),
        "NO_CHANGE_REPLAY_FAILED",
    );
    need(
        no_change.height() == HEIGHT
            && no_change.source_height() == HEIGHT
            && no_change.work().native_files == 0
            && no_change.work().native_bytes == 0
            && no_change.work().native_commits == 0
            && no_change.work().checkpoints == 0
            && no_change.work().verifier_pin_files == 0
            && no_change.work().verifier_pin_bytes == 0
            && no_change.candidate_tree_work().attempts == 0,
        "NO_CHANGE_REPLAYED_NATIVE_OR_OLD_PREFIX",
    );
    drop(no_change);
    drop(store);
    need(
        plan.selected_bytes() == selected,
        "NO_CHANGE_SELECTED_A_NEW_HEAD",
    );
    actual_daemon(&environment, &plan, &config, false, HEIGHT);
    compare(&plan, &genesis, &public, &full, 4);
    let store = plan.store(&genesis);
    let mut retained_view = checked(
        VerifiedIncremental::restore(&genesis, checked(store.joint_head(), "REAL_HEAD"), &public),
        "REAL_READ_LEASE_RESTORE",
    );
    let owned_wallet = checked(
        checked(store.joint_head(), "REAL_HEAD").wallet_identity(),
        "ACTUAL_WALLET_ID",
    );
    drop(store);
    need(
        OpenedJointHead::open(
            &plan.recipient_keyring,
            &plan.root().join("objects"),
            plan.context(&genesis),
            owned_wallet,
        )
        .is_err(),
        "READ_LEASE_DROPPED_SOLE_WRITER_LOCK",
    );
    need(
        checked(retained_view.commitment(0), "OWNED_READ_LEASE_QUERY")
            == full.ledger().commitments()[0],
        "OWNED_READ_LEASE_LOST_AUTHENTICATED_CACHE",
    );
    drop(retained_view);
    let store = plan.store(&genesis);
    let before_cancel = plan.selected_bytes();
    need(
        incremental::replay_suffix(
            &genesis,
            checked(store.joint_head(), "REAL_HEAD"),
            &public,
            &plan.evidence_directory.join("absent-helper-never-started"),
            &plan.engine_genesis.path,
            &plan.history_cache,
            HEIGHT - 1,
        )
        .is_err(),
        "LOWER_PREFIX_ACCEPTED",
    );
    let start = checked(
        incremental::begin_suffix(&genesis, checked(store.joint_head(), "REAL_HEAD"), &public),
        "ACTUAL_CANCELLED_REPLAY_START",
    );
    let error = checked(
        start
            .replay_with_cancel(
                &genesis,
                &public,
                &plan.evidence_directory.join("absent-helper-never-started"),
                &plan.engine_genesis.path,
                &plan.history_cache,
                HEIGHT + 1,
                Arc::new(AtomicBool::new(true)),
                deadline(),
            )
            .err()
            .ok_or(()),
        "CANCELLED_REPLAY_MINTED_COMPLETION",
    );
    need(
        error.to_string() == "NATIVE_VERIFIER_CANCELLED",
        "CANCELLED_REPLAY_SAFE_ERROR_CLASS",
    );
    drop(store);
    need(
        plan.selected_bytes() == before_cancel,
        "LOWER_OR_CANCELLED_REPLAY_CHANGED_SELECTED_HEAD",
    );

    // Genuine full replay makes corruption of retained public cache repairable,
    // while stale/arbitrary descriptors alone cannot mint a read capability.
    let store = plan.store(&genesis);
    let head = checked(store.joint_head(), "REAL_HEAD");
    let anchor = checked(head.private_selection(), "ACTUAL_PRIVATE_SELECTION");
    let mut foreign = plan.context(&genesis);
    foreign.config[0] ^= 1;
    let wallet = checked(head.wallet_identity(), "ACTUAL_WALLET_ID");
    let before = plan.selected_bytes();
    drop(store);
    need(
        OpenedJointHead::open(
            &plan.recipient_keyring,
            &plan.root().join("objects"),
            foreign,
            wallet,
        )
        .is_err(),
        "FOREIGN_CONTEXT_ACCEPTED",
    );
    let unanchored = plan.evidence_directory.join("unanchored-keyring");
    make_directory(&unanchored);
    need(
        OpenedJointHead::open(
            &unanchored,
            &plan.root().join("objects"),
            plan.context(&genesis),
            wallet,
        )
        .is_err(),
        "PRIVATE_PUBLIC_OBJECTS_WITHOUT_RETAINED_ANCHOR_ACCEPTED",
    );
    let hidden_head = RetainedRename::new(
        &plan.recipient_keyring.join("current-head"),
        &plan
            .evidence_directory
            .join("missing-independent-head.evidence"),
    );
    need(
        OpenedJointHead::open(
            &plan.recipient_keyring,
            &plan.root().join("objects"),
            plan.context(&genesis),
            wallet,
        )
        .is_err(),
        "MISSING_INDEPENDENT_HEAD_ACCEPTED",
    );
    hidden_head.restore();
    let object = plan
        .root()
        .join("objects")
        .join(hex::encode(anchor.manifest_cipher_sha));
    let retained = plan
        .evidence_directory
        .join("missing-selected-private-manifest.evidence");
    let hidden_manifest = RetainedRename::new(&object, &retained);
    need(
        OpenedJointHead::open(
            &plan.recipient_keyring,
            &plan.root().join("objects"),
            plan.context(&genesis),
            wallet,
        )
        .is_err(),
        "MISSING_SELECTED_PRIVATE_MANIFEST_ACCEPTED",
    );
    hidden_manifest.restore();
    need(
        plan.selected_bytes() == before,
        "CORRUPTION_TEST_CHANGED_PROTECTED_ANCHOR",
    );
    let damaged = plan
        .evidence_directory
        .join("retained-original-public-cache");
    checked(
        fs::rename(&public, &damaged),
        "PUBLIC_CACHE_EVIDENCE_RENAME",
    );
    let store = plan.store(&genesis);
    need(
        VerifiedIncremental::restore(&genesis, checked(store.joint_head(), "REAL_HEAD"), &public)
            .is_err(),
        "MISSING_PUBLIC_CACHE_ACCEPTED",
    );
    drop(store);
    let repaired = plan
        .evidence_directory
        .join("genuine-repaired-public-cache");
    checked(
        environment.repair_cache(&config, &repaired, deadline()),
        "EXPLICIT_GENUINE_REPAIR_FAILED",
    );
    need(
        plan.selected_bytes() == before,
        "PUBLIC_REPAIR_CHANGED_PRIVATE_GENERATION",
    );
    public = repaired;
    config = plan.config_variant("repaired", &public);
    compare(&plan, &genesis, &public, &full, 4);
    need(
        counters(&plan, &genesis) == original_counters,
        "PUBLIC_REPAIR_DEBITED_PRIVATE_COUNTERS",
    );

    // Real complete encrypted archive restores only against its retained current
    // independent anchor; private source bytes stay retained under evidence.
    let (mut wallet, view) = plan.wallet(&genesis, &public);
    drop(view);
    let archive = plan
        .evidence_directory
        .join("current-private-history.age-archive");
    checked(
        checked(wallet.prepare_export(), "ACTUAL_EXPORT_CAPTURE").write_to(
            &archive,
            cancelled(),
            deadline(),
        ),
        "ACTUAL_COHERENT_ARCHIVE_EXPORT_FAILED",
    );
    drop(wallet);
    let exported_head = plan.selected_bytes();
    let retained_store = plan.evidence_directory.join("retained-export-source-store");
    checked(
        fs::rename(plan.root(), &retained_store),
        "ARCHIVE_SOURCE_EVIDENCE_RENAME",
    );
    checked(
        environment.restore_archive(&config, &archive, deadline()),
        "EXACT_CURRENT_ARCHIVE_RESTORE_FAILED",
    );
    need(
        plan.selected_bytes() == exported_head,
        "ARCHIVE_RESTORE_REWOUND_OR_ADVANCED_HEAD",
    );
    compare(&plan, &genesis, &public, &full, 4);
    exact_receipt_history(&plan, &genesis, &public, &exact_receipts);
    need(
        counters(&plan, &genesis) == original_counters,
        "ARCHIVE_RESTORE_REWOUND_PRIVATE_COUNTERS",
    );
    let receiver_head = plan.selected_bytes();
    for boundary in ["object", "manifest", "head"] {
        kill_child(&format!("receive-{boundary}"), &config);
        let saved = counters(&plan, &genesis);
        need(
            saved
                == if boundary == "head" {
                    (increment_counter(original_counters.0), original_counters.1)
                } else {
                    original_counters
                },
            "RECEIVE_CRASH_EXPOSED_MIXED_COUNTER",
        );
        if boundary != "head" {
            need(
                plan.selected_bytes() == receiver_head,
                "RECEIVE_PRESELECT_KILL_CHANGED_HEAD",
            );
        }
    }
    let (mut wallet, view) = plan.wallet(&genesis, &public);
    drop(view);
    let captured = plan.selected_bytes();
    let first = checked(
        wallet.receive_for_command(RECEIVER_REQUEST),
        "EXACT_RECEIVER_RESUME_FAILED",
    );
    let again = checked(
        wallet.receive_for_command(RECEIVER_REQUEST),
        "EXACT_RECEIVER_RETRY_FAILED",
    );
    need(
        first == again && plan.selected_bytes() == captured,
        "RECEIVER_RETRY_DEBITED_COUNTER_OR_CHANGED_ADDRESS",
    );
    drop(wallet);
    need(
        plan.selected_bytes() != exported_head,
        "POST_EXPORT_PRIVATE_ADVANCE_MISSING",
    );
    need(
        environment
            .restore_archive(&config, &archive, deadline())
            .is_err(),
        "STALE_ARCHIVE_ACCEPTED",
    );
    need(
        plan.selected_bytes() == captured,
        "STALE_ARCHIVE_REWOUND_CURRENT_HEAD",
    );

    let intent_head = plan.selected_bytes();
    let before_intent = counters(&plan, &genesis);
    for boundary in ["object", "manifest", "head"] {
        kill_child(&format!("intent-{boundary}"), &config);
        let (mut wallet, view) = plan.wallet(&genesis, &public);
        drop(view);
        let state = checked(wallet.command_status(&REQUEST), "ACTUAL_INTENT_REOPEN");
        need(
            if boundary == "head" {
                matches!(state, CommandStatus::Reserved)
            } else {
                matches!(state, CommandStatus::Unknown)
            },
            "PAYMENT_INTENT_KILL_EXPOSED_MIXED_LOCK_OR_COUNTER_STATE",
        );
        if boundary != "head" {
            need(
                plan.selected_bytes() == intent_head,
                "INTENT_PRESELECT_KILL_CHANGED_HEAD",
            );
        }
        drop(wallet);
        let saved = counters(&plan, &genesis);
        need(
            saved
                == if boundary == "head" {
                    (before_intent.0, increment_counter(before_intent.1))
                } else {
                    before_intent
                },
            "INTENT_CRASH_EXPOSED_MIXED_COUNTER",
        );
    }
    second_genuine_intent_is_backpressured(&plan, &genesis, &public);
    let reserved_counters = counters(&plan, &genesis);
    for boundary in ["object", "manifest", "head"] {
        kill_child(&format!("outbox-{boundary}"), &config);
        let (mut wallet, view) = plan.wallet(&genesis, &public);
        drop(view);
        let state = checked(wallet.command_status(&REQUEST), "ACTUAL_OUTBOX_REOPEN");
        need(
            if boundary == "head" {
                matches!(state, CommandStatus::Outbox { .. })
            } else {
                matches!(state, CommandStatus::Reserved)
            },
            "OUTBOX_KILL_EXPOSED_UNAUTHORIZED_OR_MIXED_STATE",
        );
        // Blob chunks and their descriptor select complete private generations
        // before the final operation batch. Compare with the exact source head
        // at that phase, rather than the earlier Reserved head.
        let selection_basis = read600(
            &plan
                .evidence_directory
                .join(format!("outbox-{boundary}-selection-basis")),
            4096,
        );
        need(
            (plan.selected_bytes() == selection_basis) == (boundary != "head"),
            "OUTBOX_FINAL_SELECTION_EXPOSED_WRONG_GENERATION",
        );
        drop(wallet);
        need(
            counters(&plan, &genesis) == reserved_counters,
            "OUTBOX_RETRY_DEBITED_COUNTER",
        );
    }
    let (mut wallet, mut view) = plan.wallet(&genesis, &public);
    let exact = checked(
        wallet.selected_outbox(&genesis.crypto(), &mut view, REQUEST),
        "ACTUAL_OUTBOX_AUTHORITY_RECHECK",
    );
    let again = checked(
        wallet.selected_outbox(&genesis.crypto(), &mut view, REQUEST),
        "ACTUAL_OUTBOX_EXACT_RETRY",
    );
    need(
        exact.tx_id() == again.tx_id() && exact.bytes() == again.bytes(),
        "OUTBOX_RETRY_CHANGED_EXACT_AUTHORIZED_BYTES",
    );
    drop(view);
    drop(wallet);
    compare(&plan, &genesis, &public, &full, 4);
    write600(
        &plan.evidence_directory.join("source-driver-result.json"),
        &checked(
            serde_json::to_vec(&json!({
                "schema":"cec-llwr-genuine-runtime-integration-result-v1",
                "classification":"offline signed native/common replay and actual original private wallet; no live native campaign",
                "signed_heights":HEIGHT,"monetary_effects":4,"retained_genuine_receipts":4,"sigkill_boundaries":15,
                "same_original_recipient":true,"financial_snapshot_reset":false,
                "test_active_ordinary_limit":1,"test_recovery_reserve":1,"genuine_receipt_history_page_rows":1,
                "genuine_receipt_exact_bytes_pre_and_post_archive":4,"second_genuine_intent_capacity_refusal":true,
                "v2_recovery_effects":"NOT_COVERED_BY_ORDINARY_FIXTURE",
                "competing_genuinely_signed_tip":"NOT_COVERED_BY_SINGLE_CHAIN_FIXTURE",
                "seed_only_restore_guard":"NOT_COVERED_BY_RETAINED_ORIGINAL_WALLET",
                "transport_above_one_gib":"SEPARATE_STRUCTURAL_TEST_REQUIRED"
            })),
            "RESULT_CODEC",
        ),
    );
}

#[test]
#[ignore = "subprocess-only actual genuine-runtime SIGKILL boundary; never run directly"]
fn genuine_runtime_sigkill_child() {
    let plan = Plan::load();
    let mode = checked(
        std::env::var(CHILD_ENV),
        "PARENT_OWNED_SIGKILL_CHILD_REQUIRED",
    );
    let config = PathBuf::from(checked(
        std::env::var_os(CONFIG_ENV).ok_or(()),
        "CHILD_CONFIG600_REQUIRED",
    ));
    need(
        config.parent() == Some(plan.evidence_directory.as_path()),
        "CHILD_CONFIG_SCOPE",
    );
    let _ = read600(&config, 65536);
    let raw_fd: i32 = checked(
        checked(
            std::env::var(RECEIPT_FD_ENV),
            "PARENT_RECEIPT_PIPE_REQUIRED",
        )
        .parse(),
        "PARENT_RECEIPT_PIPE_REQUIRED",
    );
    need(raw_fd >= 3, "PARENT_RECEIPT_PIPE_REQUIRED");
    let writer = unsafe { File::from_raw_fd(raw_fd) };
    need(
        checked(writer.metadata(), "PARENT_RECEIPT_PIPE_IO").mode() & libc::S_IFMT == libc::S_IFIFO,
        "PARENT_RECEIPT_PIPE_REQUIRED",
    );
    // Child owns the inherited pipe; subsequent native execs cannot retain it.
    let flags = unsafe { libc::fcntl(raw_fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(raw_fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "PARENT_RECEIPT_PIPE_FLAGS",
    );
    IndexedStore::set_crash_receipt(writer);
    child(&plan, &mode, &config);
}

#[path = "runtime_seed_restore_tests.rs"]
mod seed_restore_tests;
