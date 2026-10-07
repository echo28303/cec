//! Unwired genuine T03 competing-tip qualification. Root includes this child
//! only after the current frozen source-bound run finishes, then runs explicitly.
//! Two COMPLETE independently native+CEC-verified branches are prerequisites.
//! No serialized prefix, root, plan assertion or history file creates authority.
//! Same original fresh recipient/age identity/sole writer lease throughout.
//!
//! The plan pins exactly three block/commit pairs per branch. A/B share exact
//! height1 and fork at2. Native branches may differ only by an in-roster proposer;
//! their CEC state can be identical. A genuine common-height monetary receipt
//! supplying this recipient is required to test a NONEMPTY retained intent.
//! Empty-CEC Go competing fixtures do not satisfy that requirement.
use crate::{
    cli::Config,
    indexed_store::IndexedStore,
    migration_v2::LockedLegacySource,
    wallet_store::WalletStore,
    wallet_v2::{CommandStatus, ReservedSend, WalletV2},
    PaymentRequest,
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
    observer::{ReplayError, VerifiedReplay},
};
use cec_core::Id;
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const PLAN_ENV: &str = "CEC_LLWR_COMPETING_TIP_PLAN600";
const REQUEST: Id = [0x71; 32];
const RECEIVER: Id = [0x72; 32];
const HEIGHTS: usize = 3;

fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> T {
    result.unwrap_or_else(|_| panic!("{code}"))
}
fn need(ok: bool, code: &'static str) {
    assert!(ok, "{code}");
}
fn cancelled() -> Arc<AtomicBool> {
    Arc::new(AtomicBool::new(false))
}
fn deadline() -> Instant {
    Instant::now() + Duration::from_secs(1800)
}
fn canonical(path: &Path) {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
            && checked(path.canonicalize(), "COMPETING_PATH_IO") == path,
        "COMPETING_CANONICAL_PATH_REQUIRED",
    );
}
fn owner_directory(path: &Path) {
    canonical(path);
    let metadata = checked(fs::symlink_metadata(path), "COMPETING_DIRECTORY_IO");
    need(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o077 == 0,
        "COMPETING_OWNER_DIRECTORY_REQUIRED",
    );
}
fn new_directory(path: &Path) {
    owner_directory(checked(
        path.parent().ok_or(()),
        "COMPETING_PARENT_REQUIRED",
    ));
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "COMPETING_NEW_DIRECTORY_REQUIRED",
    );
    owner_directory(path);
}
fn read600(path: &Path, limit: u64) -> Vec<u8> {
    canonical(path);
    let mut file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "COMPETING_PRIVATE_FILE_IO",
    );
    let metadata = checked(file.metadata(), "COMPETING_PRIVATE_FILE_IO");
    need(
        metadata.is_file()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o777 == 0o600
            && metadata.len() <= limit,
        "COMPETING_OWNER600_BOUND_REQUIRED",
    );
    let mut raw = Vec::new();
    checked(
        (&mut file).take(limit + 1).read_to_end(&mut raw),
        "COMPETING_PRIVATE_FILE_IO",
    );
    need(raw.len() as u64 <= limit, "COMPETING_PRIVATE_FILE_BOUND");
    raw
}
fn write600(path: &Path, raw: &[u8]) {
    owner_directory(checked(
        path.parent().ok_or(()),
        "COMPETING_OUTPUT_PARENT_REQUIRED",
    ));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "COMPETING_OUTPUT_MUST_BE_NEW",
    );
    checked(file.write_all(raw), "COMPETING_OUTPUT_IO");
    checked(file.sync_all(), "COMPETING_OUTPUT_SYNC");
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "COMPETING_OUTPUT_SYNC",
    );
}
fn parse_hash(text: &str) -> Id {
    need(
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "COMPETING_HASH_SHAPE",
    );
    checked(
        checked(hex::decode(text), "COMPETING_HASH_SHAPE").try_into(),
        "COMPETING_HASH_SHAPE",
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PinnedFile {
    path: PathBuf,
    sha256: String,
}
impl PinnedFile {
    fn check(&self, limit: u64) {
        canonical(&self.path);
        let mut file = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
                .open(&self.path),
            "COMPETING_PIN_IO",
        );
        let metadata = checked(file.metadata(), "COMPETING_PIN_IO");
        need(
            metadata.is_file()
                && metadata.uid() == unsafe { libc::geteuid() }
                && metadata.mode() & 0o022 == 0
                && metadata.len() <= limit,
            "COMPETING_PIN_FILE_BOUND",
        );
        let mut digest = Sha256::new();
        let mut buffer = [0u8; 65536];
        let mut total = 0u64;
        loop {
            let length = checked(file.read(&mut buffer), "COMPETING_PIN_IO");
            if length == 0 {
                break;
            }
            total = checked(
                total.checked_add(length as u64).ok_or(()),
                "COMPETING_PIN_BOUND",
            );
            need(total <= metadata.len(), "COMPETING_PIN_CHANGED");
            digest.update(&buffer[..length]);
        }
        let actual: Id = digest.finalize().into();
        need(
            total == metadata.len() && actual == parse_hash(&self.sha256),
            "COMPETING_PIN_MISMATCH",
        );
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Branch {
    directory: PathBuf,
    blocks: Vec<PinnedFile>,
    commits: Vec<PinnedFile>,
}
impl Branch {
    fn check(&self, fixture: &Path) {
        owner_directory(&self.directory);
        need(
            self.directory.starts_with(fixture)
                && self.blocks.len() == HEIGHTS
                && self.commits.len() == HEIGHTS,
            "COMPETING_BRANCH_SCOPE",
        );
        for height in 1..=HEIGHTS {
            for (pin, kind) in [
                (&self.blocks[height - 1], "block"),
                (&self.commits[height - 1], "commit"),
            ] {
                need(
                    pin.path == self.directory.join(format!("{kind}-{height}.json")),
                    "COMPETING_BRANCH_ORDER",
                );
                pin.check(32 * 1024 * 1024);
            }
        }
    }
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
    recipient_wallet: PathBuf,
    recipient_keyring: PathBuf,
    evidence_directory: PathBuf,
    branch_a: Branch,
    branch_b: Branch,
    common_height: u64,
    selected_height: u64,
    target_height: u64,
    original_head_sha256: String,
}
impl Plan {
    fn load() -> Self {
        let path = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "CEC_LLWR_COMPETING_TIP_PLAN600_REQUIRED",
        ));
        let plan: Self = checked(
            serde_json::from_slice(&read600(&path, 65536)),
            "COMPETING_PLAN_CODEC",
        );
        need(
            plan.schema == "cec-llwr-competing-tip-plan-v1"
                && plan.common_height == 1
                && plan.selected_height == 2
                && plan.target_height == 3,
            "COMPETING_PLAN_SCOPE",
        );
        owner_directory(&plan.fixture_directory);
        for directory in [&plan.recipient_wallet, &plan.recipient_keyring] {
            owner_directory(directory);
            need(
                directory.parent() == Some(plan.fixture_directory.as_path()),
                "COMPETING_ORIGINAL_SCOPE",
            );
        }
        need(
            plan.recipient_wallet == plan.fixture_directory.join("recipient-wallet")
                && plan.recipient_keyring == plan.fixture_directory.join("recipient-keyring")
                && plan.evidence_directory.parent() == Some(plan.fixture_directory.as_path()),
            "COMPETING_FRESH_ORIGINAL_RECIPIENT_REQUIRED",
        );
        for pin in [
            &plan.recipient_config,
            &plan.native_observer,
            &plan.engine_genesis,
            &plan.crypto_profile,
            &plan.crypto_lock,
            &plan.verification_key,
            &plan.cargo_lock,
        ] {
            pin.check(1024 * 1024 * 1024);
        }
        plan.branch_a.check(&plan.fixture_directory);
        plan.branch_b.check(&plan.fixture_directory);
        need(
            plan.branch_a.directory != plan.branch_b.directory
                && plan.branch_a.blocks[0].sha256 == plan.branch_b.blocks[0].sha256
                && plan.branch_a.commits[0].sha256 == plan.branch_b.commits[0].sha256
                && plan.branch_a.blocks[1].sha256 != plan.branch_b.blocks[1].sha256
                && plan.branch_a.blocks[2].sha256 != plan.branch_b.blocks[2].sha256,
            "COMPETING_EXACT_COMMON_AND_DIFFERENT_TARGET_REQUIRED",
        );
        let config = checked(
            Config::read(&plan.recipient_config.path),
            "COMPETING_CONFIG_CODEC",
        );
        need(
            config.wallet_dir == plan.recipient_wallet
                && config.keyring_dir == plan.recipient_keyring
                && config.native_observer == plan.native_observer.path
                && config.engine_genesis_file == plan.engine_genesis.path
                && config.crypto_profile == plan.crypto_profile.path
                && config.crypto_lock == plan.crypto_lock.path
                && config.verification_key == plan.verification_key.path
                && config.cargo_lock == plan.cargo_lock.path
                && config.expected_engine_sha256 == plan.engine_genesis.sha256,
            "COMPETING_CONFIG_BINDING",
        );
        let anchor = plan.selected_bytes();
        need(
            anchor.starts_with(b"CEC-WALLET-HEAD-v1\n")
                && <Id>::from(Sha256::digest(&anchor)) == parse_hash(&plan.original_head_sha256),
            "COMPETING_FRESH_V1_HEAD_REQUIRED",
        );
        plan
    }
    fn selected_bytes(&self) -> Vec<u8> {
        read600(&self.recipient_keyring.join("current-head"), 4096)
    }
    fn genesis(&self) -> ApplicationGenesis {
        checked(
            checked(
                Config::read(&self.recipient_config.path),
                "COMPETING_CONFIG_CODEC",
            )
            .bootstrap_with_cancel(cancelled(), deadline()),
            "COMPETING_GENUINE_GENESIS_REQUIRED",
        )
    }
    fn context(&self, genesis: &ApplicationGenesis) -> Context {
        Context {
            network: genesis.ledger().context().network,
            config: genesis.ledger().context().config,
            genesis: genesis.ledger().genesis_hash(),
            profile: genesis.ledger().context().profile,
        }
    }
    fn root(&self) -> PathBuf {
        self.recipient_wallet.join("indexed-objects-v2")
    }
    fn store(&self, genesis: &ApplicationGenesis) -> WalletStore {
        let identity = checked(
            read600(&self.recipient_keyring.join("llwr-wallet-id"), 32).try_into(),
            "COMPETING_RETAINED_IDENTITY_REQUIRED",
        );
        let head = checked(
            OpenedJointHead::open(
                &self.recipient_keyring,
                &self.root().join("objects"),
                self.context(genesis),
                identity,
            ),
            "COMPETING_SAME_JOINT_LEASE_REQUIRED",
        );
        checked(
            WalletStore::open_joint(&self.root(), head),
            "COMPETING_ACTUAL_STORE_REQUIRED",
        )
    }
    fn wallet(
        &self,
        genesis: &ApplicationGenesis,
        pages: &Path,
    ) -> (WalletV2, VerifiedIncremental) {
        let store = self.store(genesis);
        let view = checked(
            VerifiedIncremental::restore(
                genesis,
                checked(store.joint_head(), "COMPETING_ACTUAL_HEAD_REQUIRED"),
                pages,
            ),
            "COMPETING_PROTECTED_VIEW_REQUIRED",
        );
        (WalletV2::from_store(store), view)
    }
}

// Hashes are transient equality DATA and are never printed or made authority.
// Metadata buffers can contain the test seed and are immediately zeroized.
fn private_fingerprint(
    plan: &Plan,
    genesis: &ApplicationGenesis,
) -> (Vec<u8>, u64, Id, Id, Vec<(Id, Id, Option<Id>)>) {
    let mut store = plan.store(genesis);
    let generation = store.generation();
    let metadata_digest: Id = Sha256::digest(
        Zeroizing::new(checked(
            serde_json::to_vec(checked(store.metadata(), "COMPETING_SELECTED_METADATA")),
            "COMPETING_METADATA_CODEC",
        ))
        .as_slice(),
    )
    .into();
    let intent = checked(
        store.intent_data(&REQUEST),
        "COMPETING_GENUINE_RETAINED_INTENT",
    );
    need(
        !intent.inputs.is_empty() && intent.inputs.len() <= 2,
        "COMPETING_REAL_LOCK_DENOMINATOR",
    );
    let intent_digest: Id = Sha256::digest(
        Zeroizing::new(checked(
            serde_json::to_vec(&intent),
            "COMPETING_INTENT_CODEC",
        ))
        .as_slice(),
    )
    .into();
    let locks = intent
        .inputs
        .iter()
        .map(|nf| {
            let lock = checked(
                checked(store.lock_data(nf), "COMPETING_REAL_INPUT_LOCK").ok_or(()),
                "COMPETING_REAL_INPUT_UNLOCKED",
            );
            need(
                lock.original == REQUEST && lock.current_child.is_none(),
                "COMPETING_ORIGINAL_INTENT_LOCK_ASSOCIATION",
            );
            (*nf, lock.original, lock.current_child)
        })
        .collect();
    drop(store);
    (
        plan.selected_bytes(),
        generation,
        metadata_digest,
        intent_digest,
        locks,
    )
}
fn native_rejected(error: &ReplayError) -> bool {
    match error {
        ReplayError::Native(source) => matches!(
            source.to_string().as_str(),
            "NATIVE_VERIFIER_REJECTED" | "NATIVE_VERIFIER_INCOMPLETE_OUTPUT"
        ),
        ReplayError::Observed { source, .. } => native_rejected(source),
        _ => false,
    }
}
fn protected_refused(error: &ReplayError) -> bool {
    match error {
        ReplayError::ProtectedState => true,
        ReplayError::Observed { source, .. } => protected_refused(source),
        _ => false,
    }
}
fn apply_a(plan: &Plan, genesis: &ApplicationGenesis, pages: &Path, target: u64) {
    let (mut wallet, view) = plan.wallet(genesis, pages);
    drop(view);
    let completed = checked(
        checked(
            wallet.begin_runtime_suffix(genesis, pages),
            "COMPETING_REAL_SUFFIX_BASIS",
        )
        .replay_with_cancel(
            genesis,
            pages,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.branch_a.directory,
            target,
            cancelled(),
            deadline(),
        ),
        "COMPETING_MATCHING_A_SUFFIX_MUST_COMPLETE",
    );
    need(
        completed.source_height() + 1 == target
            && completed.height() == target
            && completed.work().history_counters_complete,
        "COMPETING_MATCHING_A_SUFFIX_COVERAGE",
    );
    let mut scan = checked(
        wallet.begin_runtime_scan(completed),
        "COMPETING_REAL_PRIVATE_SCAN",
    );
    for turn in 0..4 {
        if checked(
            wallet.scan_runtime_chunk(&genesis.crypto(), &mut scan, 1),
            "COMPETING_REAL_PRIVATE_SCAN_CHUNK",
        ) {
            let view = checked(
                wallet.commit_runtime_replay(scan, genesis, pages),
                "COMPETING_REAL_JOINT_A_SELECTION",
            );
            need(view.height() == target, "COMPETING_SELECTED_A_HEIGHT");
            return;
        }
        need(turn < 3, "COMPETING_PRIVATE_SCAN_BOUND");
    }
    unreachable!();
}

#[test]
#[ignore = "root-only fresh owner600 competing plan; genuine crypto/native verification and retained wallet mutation; no live campaign"]
fn genuine_competing_tip_preserves_selected_private_state() {
    let plan = Plan::load();
    new_directory(&plan.evidence_directory);
    let genesis = plan.genesis();
    // Neither a signed but invalid CEC state transition nor missing native
    // Complete can make this test pass as a competing-chain refusal.
    let full_a = checked(
        VerifiedReplay::replay(
            &genesis,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.branch_a.directory,
            plan.target_height,
        ),
        "COMPETING_A_COMPLETE_NATIVE_AND_CEC_REQUIRED",
    );
    let full_b = checked(
        VerifiedReplay::replay(
            &genesis,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.branch_b.directory,
            plan.target_height,
        ),
        "COMPETING_B_COMPLETE_NATIVE_AND_CEC_REQUIRED",
    );
    need(
        full_a.blocks().len() == HEIGHTS
            && full_b.blocks().len() == HEIGHTS
            && full_a.native_tip() != full_b.native_tip()
            && full_a.blocks()[0].block_hash == full_b.blocks()[0].block_hash
            && full_a.blocks()[0].commit_file_sha256 == full_b.blocks()[0].commit_file_sha256
            && full_a.blocks()[1].block_hash != full_b.blocks()[1].block_hash
            && full_a.ledger().committed_payments().len() == 1
            && full_b.ledger().committed_payments().len() == 1
            && full_a.ledger().committed_payments()[0].height() == plan.common_height,
        "COMPETING_GENUINE_COMMON_PAYMENT_AND_FORK_REQUIRED",
    );
    for (a, b) in full_a.blocks().iter().zip(full_b.blocks()) {
        need(
            a.state_hash == b.state_hash
                && a.data_hash == b.data_hash
                && a.result_hash == b.result_hash
                && a.validator_hash == b.validator_hash,
            "COMPETING_ISOLATED_NATIVE_LINK_FORK_REQUIRED",
        );
    }
    let pages = plan.evidence_directory.join("selected-public-a");
    new_directory(&pages);
    let mut locked = checked(
        LockedLegacySource::open(&plan.recipient_wallet, &plan.recipient_keyring),
        "COMPETING_ORIGINAL_LEGACY_REQUIRED",
    );
    checked(
        locked.prepare_wallet_identity(),
        "COMPETING_RETAINED_RANDOM_IDENTITY",
    );
    let source = checked(locked.release(), "COMPETING_SAME_LEASE_HANDOFF");
    need(
        source.disk_data().operations.is_empty()
            && !source.disk_data().seed_only_guard
            && !source.disk_data().contradiction_guard,
        "COMPETING_FRESH_FULL_PRIVATE_SOURCE_REQUIRED",
    );
    new_directory(&plan.root());
    new_directory(&plan.root().join("objects"));
    let head = checked(
        OpenedJointHead::open_for_migration(
            &plan.recipient_keyring,
            &plan.root().join("objects"),
            plan.context(&genesis),
            source.wallet_identity(),
            source.expected_anchor_sha(),
        ),
        "COMPETING_OLD_ANCHOR_CAS_REQUIRED",
    );
    let completed = checked(
        incremental::bootstrap_with_cancel(
            &genesis,
            &head,
            &pages,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.branch_a.directory,
            plan.common_height,
            cancelled(),
            deadline(),
        ),
        "COMPETING_GENUINE_COMMON_BOOTSTRAP",
    );
    let engine = checked(
        IndexedStore::stage_joint_migration(&plan.root(), head, source.original_ciphertext()),
        "COMPETING_ACTUAL_MIGRATION_STAGE",
    );
    let (mut wallet, mut view) = checked(
        WalletV2::migrate(
            source,
            engine,
            &genesis.crypto(),
            &genesis,
            completed,
            &pages,
        ),
        "COMPETING_ACTUAL_WALLET_MIGRATION",
    );
    let address = checked(
        wallet.receive_for_command(RECEIVER),
        "COMPETING_REAL_RECEIVER",
    );
    checked(
        wallet.refresh_view(&mut view),
        "COMPETING_PRIVATE_COMMIT_VIEW_REFRESH",
    );
    let request = checked(
        PaymentRequest::from_address(&address, &view.context().network, 5),
        "COMPETING_REAL_REQUEST",
    );
    let selected = checked(
        wallet.select_payment(&mut view, REQUEST, &request),
        "COMPETING_GENUINE_OWNED_WITNESS_SELECTION",
    );
    drop(view);
    need(
        matches!(
            checked(
                wallet.reserve_selected(selected),
                "COMPETING_DURABLE_INTENT_BEFORE_PROOF"
            ),
            ReservedSend::Proof(_)
        ),
        "COMPETING_NO_PROOF_WITHOUT_REAL_RESERVATION",
    );
    drop(wallet); // No proof is run and no endpoint receives any bytes.
    let before_a = private_fingerprint(&plan, &genesis);
    apply_a(&plan, &genesis, &pages, plan.selected_height);
    let before = private_fingerprint(&plan, &genesis);
    need(
        before.3 == before_a.3 && before.4 == before_a.4,
        "MATCHING_SUFFIX_CHANGED_RETAINED_INTENT_OR_LOCKS",
    );
    let (mut wallet, view) = plan.wallet(&genesis, &pages);
    need(
        view.height() == plan.selected_height
            && matches!(
                checked(
                    wallet.command_status(&REQUEST),
                    "COMPETING_SELECTED_INTENT_STATUS"
                ),
                CommandStatus::Reserved
            ),
        "COMPETING_SELECTED_BASELINE_REQUIRED",
    );
    drop(view);
    let rejected = checked(
        wallet.begin_runtime_suffix(&genesis, &pages),
        "COMPETING_PROTECTED_SUFFIX_START",
    )
    .replay_with_cancel(
        &genesis,
        &pages,
        &plan.native_observer.path,
        &plan.engine_genesis.path,
        &plan.branch_b.directory,
        plan.target_height,
        cancelled(),
        deadline(),
    );
    let Err(error) = rejected else {
        panic!("COMPETING_SIGNED_SUFFIX_WRONGLY_COMPLETED");
    };
    // Go may end the stream before Rust can receive a complete block frame.
    // Both branches completed independently above and remain exact pinned
    // inputs; after this same-genesis Start there must be no verified suffix
    // block. Missing pins/profile errors/timeouts cannot pass this condition.
    need(
        native_rejected(&error)
            && error
                .observed_work()
                .is_some_and(|work| work.checkpoints == 0 && work.native_files == 1),
        "COMPETING_REFUSAL_NOT_NATIVE_LINKAGE_BEFORE_FIRST_SUFFIX_BLOCK",
    );
    drop(wallet);
    need(
        private_fingerprint(&plan, &genesis) == before,
        "COMPETING_SUFFIX_CHANGED_SELECTED_PRIVATE_STATE",
    );
    // A2->A3 is legitimate; a prior genuine refusal must not block progress.
    apply_a(&plan, &genesis, &pages, plan.target_height);
    let final_before = private_fingerprint(&plan, &genesis);
    need(
        final_before.3 == before.3 && final_before.4 == before.4,
        "LEGITIMATE_A3_CHANGED_RETAINED_INTENT_OR_LOCKS",
    );
    let before = final_before;
    // Full replay of B at the current height is genuinely valid; it still must
    // not repair the protected A continuation or rewind any private floor.
    let repair_pages = plan.evidence_directory.join("refused-public-b-repair");
    new_directory(&repair_pages);
    let store = plan.store(&genesis);
    let repaired = incremental::repair_with_cancel(
        &genesis,
        checked(store.joint_head(), "COMPETING_ACTUAL_HEAD"),
        &repair_pages,
        &plan.native_observer.path,
        &plan.engine_genesis.path,
        &plan.branch_b.directory,
        plan.target_height,
        cancelled(),
        deadline(),
    );
    let Err(error) = repaired else {
        panic!("COMPETING_SAME_HEIGHT_REPAIR_CHANGED_AUTHORITY");
    };
    need(
        protected_refused(&error)
            && error.observed_work().is_some_and(|w| {
                w.history_counters_complete && w.checkpoints == plan.target_height
            }),
        "COMPETING_REPAIR_NOT_COMPLETE_NATIVE_THEN_PROTECTED_REFUSAL",
    );
    drop(store);
    need(
        private_fingerprint(&plan, &genesis) == before,
        "COMPETING_REPAIR_CHANGED_SELECTED_PRIVATE_STATE",
    );
    // An older exact common boundary is DATA once A3 is selected, never a way
    // to rewind the private/public head. Existing immutable source files stay.
    let (wallet, view) = plan.wallet(&genesis, &pages);
    drop(view);
    let rewind = checked(
        wallet.begin_runtime_suffix(&genesis, &pages),
        "COMPETING_REWIND_START",
    )
    .replay_with_cancel(
        &genesis,
        &pages,
        &plan.native_observer.path,
        &plan.engine_genesis.path,
        &plan.branch_a.directory,
        plan.common_height,
        cancelled(),
        deadline(),
    );
    need(
        matches!(rewind, Err(ReplayError::Evidence)),
        "COMPETING_OLD_COMMON_BOUNDARY_REWIND_ACCEPTED",
    );
    drop(wallet);
    need(
        private_fingerprint(&plan, &genesis) == before,
        "COMPETING_REWIND_CHANGED_SELECTED_PRIVATE_STATE",
    );
    // Same-height no-change is the selected A3 continuation; it authenticates
    // no B3 files and must never be reported as successful adoption of B3.
    let (wallet, view) = plan.wallet(&genesis, &pages);
    let selected_source = view.selection_hash();
    drop(view);
    let unchanged = checked(
        checked(
            wallet.begin_runtime_suffix(&genesis, &pages),
            "COMPETING_SAME_HEIGHT_BASIS",
        )
        .replay_with_cancel(
            &genesis,
            &pages,
            &plan.native_observer.path,
            &plan.engine_genesis.path,
            &plan.branch_b.directory,
            plan.target_height,
            cancelled(),
            deadline(),
        ),
        "COMPETING_SELECTED_NO_CHANGE_FAILED",
    );
    need(
        unchanged.source_selection_hash() == selected_source
            && unchanged.source_height() == plan.target_height
            && unchanged.height() == plan.target_height
            && unchanged.work().checkpoints == 0
            && unchanged.work().native_commits == 0,
        "COMPETING_NO_CHANGE_INVENTED_B3_VERIFICATION",
    );
    drop(unchanged);
    drop(wallet);
    need(
        private_fingerprint(&plan, &genesis) == before,
        "COMPETING_NO_CHANGE_REPLACED_SELECTED_A3",
    );
    plan.branch_a.check(&plan.fixture_directory);
    plan.branch_b.check(&plan.fixture_directory);
    let (mut wallet, view) = plan.wallet(&genesis, &pages);
    let (status, _, generation) =
        checked(wallet.runtime_status(), "COMPETING_FINAL_SELECTED_STATUS");
    need(
        generation == before.1
            && view.height() == plan.target_height
            && status.private_floor.as_ref().is_some_and(|f| {
                f.height == plan.target_height && f.state_hash == view.state_hash()
            })
            && status.observed_floor.as_ref().is_some_and(|f| {
                f.height == plan.target_height && f.state_hash == view.state_hash()
            })
            && !status.synchronizing
            && status.active_ordinary == 1
            && status.active_recovery == 0,
        "COMPETING_FINAL_SELECTED_FLOOR_OR_RESERVATION_CHANGED",
    );
    drop(view);
    drop(wallet);
    write600(
        &plan.evidence_directory.join("competing-tip-result.json"),
        &checked(
            serde_json::to_vec(
                &serde_json::json!({"schema":"cec-llwr-competing-tip-result-v1","status":"PASS","scope":"genuine protected WalletV2 competing-tip refusal; offline signed test branches","common_height":1,"initial_selected_height":2,"final_selected_height":3,"competing_target_height":3,"independently_completed_native_cec_branches":2,"nonempty_durable_intents_preserved":1,"selected_head_generation_metadata_floors_counters_locks_unchanged":true,"same_height_competing_repair_refused_after_complete_replay":true,"older_common_boundary_rewind_refused":true,"same_height_no_change_preserves_A3_without_verifying_B3":true,"proofs_or_submissions_for_reserved_intent":0,"original_public_branch_pins_unchanged":true}),
            ),
            "COMPETING_RESULT_CODEC",
        ),
    );
}
