//! Authenticated offline recovery-child component checks. No validator process,
//! native submission/finality or public reconstruction of missing private state.
//! Tests are ignored and require an explicit pinned owner600 component plan.
use crate::{
    PaymentRequest,
    cli::Config,
    indexed_store::{Failpoint, IndexedStore},
    wallet_store::WalletStore,
    wallet_v2::{CommandStatus, ReservedSend, WalletV2},
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{self, VerifiedIncremental},
    joint_head::{Context, OpenedJointHead},
    observer::VerifiedReplay,
};
use cec_core::Id;
use cec_ledger::paged_state::{PagedLedger, PagedStateDescriptor};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::TcpListener,
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
            process::{CommandExt, ExitStatusExt},
        },
    },
    path::{Component, Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{Arc, atomic::AtomicBool},
    thread,
    time::{Duration, Instant},
};

use crate::{
    runtime_actor::{Backend, Pool, WorkJob, WorkerResult},
    runtime_backend::{NativeNetworkJob, RuntimeBackend, RuntimeBackendConfig},
    runtime_ipc::{
        RecoveryScope, ResponseStatus, RuntimePolicy, RuntimeRequest, TypedRuntimeCommand,
    },
};
use orchard::{
    keys::{FullViewingKey, Scope},
    note::ExtractedNoteCommitment,
};
use zeroize::Zeroizing;
#[path = "../examples/llwr_fixture_support/child_setup_contract.rs"]
mod child_setup_contract;
const PLAN_ENV: &str = "CEC_LLWR_CHILD_COMPONENT_PLAN600";
const MODE_ENV: &str = "CEC_LLWR_CHILD_COMPONENT_MODE";
const RECEIPT_ENV: &str = "CEC_LLWR_CHILD_COMPONENT_RECEIPT_FD";
const CHILD_TEST: &str = "runtime_child_offline_tests::authenticated_offline_child_process";
const ORIGINAL_REQUEST: Id = [0x61; 32];
const TIMEOUT: Duration = Duration::from_secs(600);
fn checked<T, E>(r: std::result::Result<T, E>, code: &'static str) -> T {
    r.unwrap_or_else(|_| panic!("{code}"))
}
fn need(condition: bool, code: &'static str) {
    assert!(condition, "{code}");
}
fn deadline() -> Instant {
    Instant::now() + TIMEOUT
}
fn canonical(path: &Path) {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|c| matches!(c, Component::RootDir | Component::Normal(_))),
        "CHILD_PLAN_PATH",
    );
    need(
        checked(path.canonicalize(), "CHILD_PATH_IO") == path,
        "CHILD_SYMLINK_REFUSED",
    );
}
fn owner_dir(path: &Path) {
    canonical(path);
    let m = checked(fs::symlink_metadata(path), "CHILD_DIRECTORY_IO");
    need(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o077 == 0,
        "CHILD_OWNER_DIRECTORY_REQUIRED",
    );
}
fn new_dir(path: &Path) {
    owner_dir(checked(path.parent().ok_or(()), "CHILD_DIRECTORY_PARENT"));
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "CHILD_NEW_DIRECTORY_REQUIRED",
    );
    owner_dir(path);
}
fn read600(path: &Path, bound: u64) -> Vec<u8> {
    canonical(path);
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "CHILD_PRIVATE_FILE_IO",
    );
    let m = checked(f.metadata(), "CHILD_PRIVATE_FILE_IO");
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o777 == 0o600
            && m.len() <= bound,
        "CHILD_OWNER600_REQUIRED",
    );
    let mut raw = Vec::new();
    checked(
        (&mut f).take(bound + 1).read_to_end(&mut raw),
        "CHILD_PRIVATE_FILE_IO",
    );
    need(raw.len() as u64 <= bound, "CHILD_PRIVATE_FILE_BOUND");
    raw
}
fn create600(path: &Path) -> File {
    owner_dir(checked(path.parent().ok_or(()), "CHILD_OUTPUT_PARENT"));
    checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "CHILD_NEW_OUTPUT_REQUIRED",
    )
}
fn write600(path: &Path, bytes: &[u8]) {
    let mut f = create600(path);
    checked(f.write_all(bytes), "CHILD_OUTPUT_IO");
    checked(f.sync_all(), "CHILD_OUTPUT_SYNC");
    checked(
        File::open(path.parent().unwrap()).and_then(|f| f.sync_all()),
        "CHILD_OUTPUT_SYNC",
    );
}
fn id(text: &str) -> Id {
    need(
        text.len() == 64
            && text
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "CHILD_PLAN_HASH_CODEC",
    );
    checked(
        checked(hex::decode(text), "CHILD_PLAN_HASH_CODEC").try_into(),
        "CHILD_PLAN_HASH_CODEC",
    )
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Pin {
    path: PathBuf,
    sha256: String,
}
fn pin(p: &Pin) {
    canonical(&p.path);
    let mut f = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&p.path),
        "CHILD_PIN_IO",
    );
    let m = checked(f.metadata(), "CHILD_PIN_IO");
    need(
        m.is_file() && m.uid() == unsafe { libc::geteuid() } && m.len() <= 1024 * 1024 * 1024,
        "CHILD_PIN_BOUND",
    );
    let mut hash = Sha256::new();
    let mut buffer = [0; 65536];
    let mut input = (&mut f).take(m.len() + 1);
    let mut length = 0u64;
    loop {
        let n = checked(input.read(&mut buffer), "CHILD_PIN_IO");
        if n == 0 {
            break;
        }
        length += n as u64;
        hash.update(&buffer[..n]);
    }
    need(
        length == m.len() && Id::from(hash.finalize()) == id(&p.sha256),
        "CHILD_PIN_MISMATCH",
    );
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    fixture_directory: PathBuf,
    source_repository: PathBuf,
    source_files: Vec<Pin>,
    test_binary: Pin,
    sender_config: Pin,
    native_observer: Pin,
    engine_genesis: Pin,
    crypto_profile: Pin,
    crypto_lock: Pin,
    verification_key: Pin,
    cargo_lock: Pin,
    public_directory: PathBuf,
    history_cache: PathBuf,
    evidence_directory: PathBuf,
    height: u64,
    native_tip_sha256: String,
    state_hash_hex: String,
    genesis_hash_hex: String,
    network_id_hex: String,
    expected_sender_atomic: u64,
    fee_atomic: u64,
}
impl Plan {
    fn load() -> Self {
        let path = PathBuf::from(checked(
            std::env::var_os(PLAN_ENV).ok_or(()),
            "COMPONENT_PLAN_REQUIRED",
        ));
        let p: Self = checked(
            serde_json::from_slice(&read600(&path, 65536)),
            "COMPONENT_PLAN_CODEC",
        );
        need(
            p.schema == "cec-llwr-child-component-plan-v1"
                && p.height == 3
                && matches!(p.expected_sender_atomic, 100 | 101 | 102)
                && p.fee_atomic == 1,
            "COMPONENT_SCOPE",
        );
        owner_dir(&p.fixture_directory);
        canonical(&p.source_repository);
        need(
            !p.source_files.is_empty(),
            "COMPONENT_SOURCE_BINDINGS_REQUIRED",
        );
        for item in p.source_files.iter().chain([
            &p.test_binary,
            &p.sender_config,
            &p.native_observer,
            &p.engine_genesis,
            &p.crypto_profile,
            &p.crypto_lock,
            &p.verification_key,
            &p.cargo_lock,
        ]) {
            pin(item);
        }
        need(
            checked(std::env::current_exe(), "COMPONENT_EXEC") == p.test_binary.path,
            "COMPONENT_EXEC_PIN",
        );
        for item in &p.source_files {
            need(
                item.path.starts_with(&p.source_repository),
                "COMPONENT_SOURCE_SCOPE",
            );
        }
        let c = p.config();
        for path in [
            &c.wallet_dir,
            &c.keyring_dir,
            &p.public_directory,
            &p.history_cache,
        ] {
            owner_dir(path);
            need(
                path.starts_with(&p.fixture_directory),
                "COMPONENT_STATE_SCOPE",
            );
        }
        need(
            p.evidence_directory.starts_with(&p.fixture_directory)
                && c.history_cache == p.history_cache
                && c.public_pages_v2.as_ref() == Some(&p.public_directory)
                && c.native_observer == p.native_observer.path
                && c.engine_genesis_file == p.engine_genesis.path
                && c.crypto_profile == p.crypto_profile.path
                && c.crypto_lock == p.crypto_lock.path
                && c.verification_key == p.verification_key.path
                && c.cargo_lock == p.cargo_lock.path
                && c.expected_engine_sha256 == p.engine_genesis.sha256,
            "COMPONENT_CONFIG_BINDING",
        );
        for value in [
            &p.native_tip_sha256,
            &p.state_hash_hex,
            &p.genesis_hash_hex,
            &p.network_id_hex,
        ] {
            let _ = id(value);
        }
        p
    }
    fn config(&self) -> Config {
        checked(Config::read(&self.sender_config.path), "COMPONENT_CONFIG")
    }
    fn sender_wallet(&self) -> PathBuf {
        self.config().wallet_dir
    }
    fn sender_keyring(&self) -> PathBuf {
        self.config().keyring_dir
    }
    fn genesis(&self) -> ApplicationGenesis {
        checked(
            self.config()
                .bootstrap_with_cancel(Arc::new(AtomicBool::new(false)), deadline()),
            "COMPONENT_BOOTSTRAP",
        )
    }
    fn selected(&self) -> Vec<u8> {
        read600(&self.sender_keyring().join("current-head"), 4096)
    }
    fn context(&self, g: &ApplicationGenesis) -> Context {
        Context {
            network: g.ledger().context().network,
            config: g.ledger().context().config,
            profile: g.ledger().context().profile,
            genesis: g.ledger().genesis_hash(),
        }
    }
    fn wallet_id(&self) -> Id {
        checked(
            read600(&self.sender_keyring().join("llwr-wallet-id"), 32).try_into(),
            "COMPONENT_WALLET_ID",
        )
    }
    fn store_result(&self, g: &ApplicationGenesis) -> crate::Result<WalletStore> {
        let root = self.sender_wallet().join("indexed-objects-v2");
        let head = OpenedJointHead::open(
            &self.sender_keyring(),
            &root.join("objects"),
            self.context(g),
            self.wallet_id(),
        )
        .map_err(|_| crate::WalletError::History)?;
        WalletStore::open_joint(&root, head)
    }
    fn store(&self, g: &ApplicationGenesis) -> WalletStore {
        checked(self.store_result(g), "COMPONENT_SELECTED_STORE")
    }
    fn wallet(&self, g: &ApplicationGenesis) -> (WalletV2, VerifiedIncremental) {
        let store = self.store(g);
        let view = checked(
            VerifiedIncremental::restore(
                g,
                checked(store.joint_head(), "COMPONENT_HEAD"),
                &self.public_directory,
            ),
            "COMPONENT_SELECTED_VIEW",
        );
        (WalletV2::from_store(store), view)
    }
    fn original(&self) -> Id {
        checked(
            read600(&self.evidence_directory.join("original-id"), 32).try_into(),
            "COMPONENT_ORIGINAL_ID",
        )
    }
    fn child_local(&self, g: &ApplicationGenesis) -> [u8; 16] {
        let mut h = Sha256::new();
        h.update(b"CEC-WALLET-AUTOMATIC-RECOVERY-v1\0");
        h.update(g.ledger().context().network);
        h.update(g.ledger().context().profile);
        h.update(self.wallet_id());
        h.update(self.original());
        h.update(0u32.to_be_bytes());
        let digest = h.finalize();
        let mut out = [0; 16];
        out.copy_from_slice(&digest[..16]);
        out
    }
    fn child_request(&self, g: &ApplicationGenesis) -> Id {
        let mut h = Sha256::new();
        h.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
        h.update(g.ledger().context().network);
        h.update(g.ledger().context().profile);
        h.update(self.wallet_id());
        h.update(self.child_local(g));
        h.finalize().into()
    }
    fn backend(&self, g: Arc<ApplicationGenesis>) -> RuntimeBackend {
        self.backend_at(g, None)
    }
    fn backend_at(
        &self,
        g: Arc<ApplicationGenesis>,
        endpoint: Option<std::net::SocketAddr>,
    ) -> RuntimeBackend {
        let (w, v) = self.wallet(&g);
        let c = self.config();
        checked(
            RuntimeBackend::new(
                w,
                v,
                RuntimeBackendConfig {
                    private_network: None,
                    endpoints: vec![endpoint.unwrap_or(c.api_address)],
                    rpc_timeout: Duration::from_secs(5),
                    job_timeout: TIMEOUT,
                    max_response: 64 * 1024 * 1024,
                    max_sync_blocks: 1,
                    genesis: g.clone(),
                    observer: self.native_observer.path.clone(),
                    engine_genesis: self.engine_genesis.path.clone(),
                    block_cache: self.history_cache.clone(),
                    public_pages: self.public_directory.clone(),
                },
                g.crypto(),
            ),
            "COMPONENT_BACKEND",
        )
    }
}
fn increment(mut counter: [u8; 11]) -> [u8; 11] {
    for digit in &mut counter {
        if *digit == 255 {
            *digit = 0;
        } else {
            *digit += 1;
            return counter;
        }
    }
    panic!("COMPONENT_COUNTER_OVERFLOW")
}
fn compare(p: &Plan, g: &ApplicationGenesis) {
    let full = checked(
        VerifiedReplay::replay(
            g,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &p.history_cache,
            p.height,
        ),
        "CHILD_GENUINE_FULL_ORACLE",
    );
    let l = full.ledger();
    need(
        full.native_tip() == id(&p.native_tip_sha256)
            && l.state_hash() == id(&p.state_hash_hex)
            && l.genesis_hash() == id(&p.genesis_hash_hex)
            && l.context().network == id(&p.network_id_hex)
            && l.payment_context().fee == p.fee_atomic
            && l.tree_size() <= 2048
            && l.descriptor().recovery_v2_enabled(),
        "CHILD_FULL_PLAN_BINDING",
    );
    compare_authenticated_prefix(p, g, &full);
}
/// Shared read-only oracle after a real independently authenticated full replay.
fn compare_authenticated_prefix(p: &Plan, g: &ApplicationGenesis, full: &VerifiedReplay) {
    compare_authenticated_prefix_with_guard(p, g, full, None)
}
fn compare_authenticated_prefix_with_guard(
    p: &Plan,
    g: &ApplicationGenesis,
    full: &VerifiedReplay,
    expected_guard: Option<Id>,
) {
    let l = full.ledger();
    let before = p.selected();
    let mut s = p.store(g);
    let public_record_hash = checked(
        checked(s.joint_head(), "COMPONENT_PUBLIC_RECORD_HEAD").public_record_hash(),
        "COMPONENT_PUBLIC_RECORD_HASH",
    );
    let selected_objects = checked(
        checked(s.joint_head(), "COMPONENT_PUBLIC_RECORD_HEAD").selected_backup_objects(),
        "COMPONENT_PUBLIC_RECORD_OBJECTS",
    );
    let selected_public = checked(
        selected_objects
            .iter()
            .find(|(hash, _)| *hash == public_record_hash)
            .ok_or(()),
        "COMPONENT_AUTHENTICATED_PUBLIC_RECORD_MISSING",
    );
    // Read-only authenticated DATA, never a replay capability constructor.
    let public: serde_json::Value = checked(
        serde_json::from_slice(&selected_public.1),
        "COMPONENT_PUBLIC_RECORD_CODEC",
    );
    let last = checked(
        full.blocks().last().ok_or(()),
        "COMPONENT_FULL_NATIVE_BLOCK_MISSING",
    );
    need(
        public["version"] == 2
            && public["context"] == json!(p.context(g))
            && public["wallet"] == json!(p.wallet_id())
            && public["height"] == l.height()
            && public["native_block_hash"] == json!(full.native_tip())
            && public["native_block_hash"] == json!(last.block_hash)
            && public["validators_hash"] == json!(last.validator_hash)
            && public["results_hash"] == json!(last.result_hash)
            && public["engine_genesis_sha"] == json!(id(&p.engine_genesis.sha256))
            && public["app_hash"] == json!(l.state_hash()),
        "COMPONENT_FULL_SELECTED_NATIVE_PREFIX_MISMATCH",
    );
    let mut v = checked(
        VerifiedIncremental::restore(
            g,
            checked(s.joint_head(), "CHILD_REAL_HEAD"),
            &p.public_directory,
        ),
        "CHILD_PROTECTED_ORACLE_VIEW",
    );
    need(
        v.height() == l.height()
            && v.state_hash() == l.state_hash()
            && v.root() == l.root()
            && v.tree_size() == l.tree_size()
            && v.context() == l.context()
            && v.genesis_hash() == l.genesis_hash(),
        "CHILD_FULL_INCREMENTAL_MISMATCH",
    );
    for (i, r) in l.accepted_roots().iter().enumerate() {
        need(
            checked(v.accepted_root(r), "CHILD_ROOT_QUERY"),
            "CHILD_ROOT_HISTORY_MISMATCH",
        );
        if i > 0 {
            need(
                checked(v.state_hash_at(i as u64), "CHILD_HISTORY_QUERY")
                    == full.blocks()[i - 1].state_hash,
                "CHILD_STATE_HISTORY_MISMATCH",
            );
        }
    }
    for (i, cm) in l.commitments().iter().enumerate() {
        need(
            checked(v.commitment(i as u64), "CHILD_COMMITMENT_QUERY") == *cm,
            "CHILD_COMMITMENT_MISMATCH",
        );
        let w = checked(v.witness(i as u64), "CHILD_WITNESS_QUERY");
        let old = checked(l.tree().witness(i as u64), "CHILD_FULL_WITNESS");
        need(
            w.auth_path() == old.auth_path() && w.position() == old.position(),
            "CHILD_WITNESS_MISMATCH",
        );
    }
    for (nf, tx) in l.spends() {
        need(
            checked(v.spend(nf), "CHILD_SPEND_QUERY") == Some(*tx),
            "CHILD_SPEND_MISMATCH",
        );
    }
    for (tx, position) in l.applied() {
        need(
            checked(v.applied(tx), "CHILD_APPLIED_QUERY") == Some(*position),
            "CHILD_APPLIED_MISMATCH",
        );
    }
    for (nf, seal) in l.sealed_nullifiers() {
        need(
            checked(v.sealed_by(nf), "CHILD_SEALED_QUERY") == Some(*seal),
            "CHILD_SEALED_MISMATCH",
        );
    }
    for (seal_id, seal) in l.recovery_seals() {
        let row = checked(
            checked(v.seal(seal_id), "CHILD_SEAL_QUERY").ok_or(()),
            "CHILD_SEAL_MISSING",
        );
        need(
            row.seal_id == seal.seal_id
                && row.payment == seal.payment
                && row.recovery_id == seal.recovery_id
                && row.scope == seal.scope
                && row.first_height == seal.first_height
                && row.resolve_applied == seal.resolve_applied
                && row.disposition == seal.disposition
                && row.selected == seal.selected,
            "CHILD_SEAL_MISMATCH",
        );
    }
    for (control, position) in l.recovery_controls() {
        need(
            checked(v.control_position(control), "CHILD_CONTROL_QUERY") == Some(*position),
            "CHILD_CONTROL_MISMATCH",
        );
    }
    let mut descriptor = None;
    for (_, raw) in checked(
        checked(s.joint_head(), "CHILD_REAL_HEAD").selected_backup_objects(),
        "CHILD_ROOTED_OBJECTS",
    ) {
        if let Ok(d) = PagedStateDescriptor::decode(&raw) {
            need(descriptor.is_none(), "CHILD_DUPLICATE_DESCRIPTOR");
            descriptor = Some(d);
        }
    }
    let d = checked(descriptor.ok_or(()), "CHILD_DESCRIPTOR_MISSING");
    let mut data = checked(
        PagedLedger::open(&p.public_directory, l.descriptor().bytes(), &d),
        "CHILD_DATA_ORACLE_OPEN",
    );
    for (i, root) in l.accepted_roots().iter().enumerate() {
        need(
            checked(data.root_at(i as u64), "CHILD_ORDERED_ROOT_QUERY") == *root,
            "CHILD_ORDERED_ROOT_MISMATCH",
        );
    }
    let unresolved: BTreeSet<_> = l
        .recovery_seals()
        .iter()
        .filter(|(_, seal)| !seal.resolve_applied)
        .map(|(id, _)| *id)
        .collect();
    let mut found = BTreeSet::new();
    let mut after = None;
    loop {
        let page = checked(
            v.unresolved_seals(after.as_ref(), 16),
            "CHILD_UNRESOLVED_QUERY",
        );
        for row in page.rows {
            need(found.insert(row), "CHILD_UNRESOLVED_DUPLICATE");
        }
        match page.next {
            Some(next) => {
                need(
                    after.is_none_or(|old| old < next),
                    "CHILD_UNRESOLVED_CURSOR",
                );
                after = Some(next);
            }
            None => break,
        }
        need(
            found.len() <= l.recovery_seals().len(),
            "CHILD_UNRESOLVED_BOUND",
        );
    }
    need(found == unresolved, "CHILD_UNRESOLVED_COMPLETENESS");
    let counts = d
        .index_roots()
        .iter()
        .map(|r| r.count())
        .collect::<Vec<_>>();
    let roots = l.accepted_roots().iter().copied().collect::<BTreeSet<_>>();
    need(
        counts
            == vec![
                l.spends().len() as u64,
                l.applied().len() as u64,
                l.sealed_nullifiers().len() as u64,
                l.recovery_seals().len() as u64,
                l.recovery_controls().len() as u64,
                roots.len() as u64,
                l.tree_size(),
                l.accepted_roots().len() as u64,
                l.committed_payments().len() as u64,
                l.recovery_seals().len() as u64,
                (unresolved.len() as u64) * 2,
                unresolved.len() as u64,
            ]
            && d.recovery_digest() == l.recovery_state_digest(),
        "CHILD_ALL_INDEX_COUNTS_MISMATCH",
    );
    let encoded: serde_json::Value = checked(
        serde_json::from_slice(&checked(d.encode(), "CHILD_DESCRIPTOR_CODEC")),
        "CHILD_DESCRIPTOR_CODEC",
    );
    need(
        encoded["issued"] == l.issued().to_string()
            && encoded["fees"] == l.collected_fees().to_string(),
        "CHILD_SUPPLY_FEE_MISMATCH",
    );
    let m = checked(s.metadata(), "CHILD_METADATA");
    need(
        !m.seed_only_guard
            && m.contradiction_guard == expected_guard.is_some()
            && m.contradiction == expected_guard
            && m.recovery_v2
            && m.private_floor == m.observed_floor
            && m.private_floor
                .as_ref()
                .is_some_and(|f| f.height == l.height() && f.state_hash == l.state_hash())
            && m.public_scan_count == l.committed_payments().len() as u64,
        "CHILD_PRIVATE_FLOOR_MISMATCH",
    );
    checked(s.audit(), "CHILD_COMPLETE_PRIVATE_AUDIT");
    drop(data);
    drop(v);
    drop(s);
    need(
        p.selected() == before,
        "CHILD_READONLY_ORACLE_CHANGED_SELECTION",
    );
}

#[derive(Clone)]
struct Snapshot {
    selected: Vec<u8>,
    generation: u64,
    metadata: serde_json::Value,
    rows: BTreeMap<Vec<u8>, serde_json::Value>,
}
fn record_data(raw: &[u8]) -> serde_json::Value {
    let record: serde_json::Value =
        checked(serde_json::from_slice(raw), "COMPONENT_ORACLE_RECORD_CODEC");
    need(
        record.as_object().is_some_and(|r| r.len() == 2)
            && record["schema"] == crate::wallet_store::DOMAIN,
        "COMPONENT_ORACLE_RECORD_DOMAIN",
    );
    record["data"].clone()
}
fn snapshot(p: &Plan, g: &ApplicationGenesis, label: &str) -> Snapshot {
    let mut store = p.store(g);
    snapshot_owned(p, &mut store, label)
}
fn snapshot_owned(p: &Plan, s: &mut WalletStore, label: &str) -> Snapshot {
    let selected = p.selected();
    let generation = s.generation();
    let metadata = record_data(&checked(
        s.child_component_oracle_metadata(),
        "COMPONENT_ORACLE_METADATA",
    ));
    let expected = s.child_component_oracle_count();
    let mut rows = BTreeMap::new();
    let mut cursor = None;
    loop {
        let page = checked(
            s.child_component_oracle_page(cursor.as_ref(), 32),
            "COMPONENT_ORACLE_AUTHENTICATED_PAGE",
        );
        for (key, raw) in page.rows {
            let decoded = if key.starts_with(b"p/chunk/") {
                // Blob chunks are authenticated raw payloads, not domain DTOs.
                json!(raw.as_slice())
            } else if key.starts_with(b"p/index/runtime/") {
                checked(serde_json::from_slice(&raw), "COMPONENT_RUNTIME_ROW_CODEC")
            } else {
                record_data(&raw)
            };
            need(
                rows.insert(key, decoded).is_none(),
                "COMPONENT_ORACLE_DUPLICATE",
            );
        }
        need(
            rows.len() as u64 <= expected,
            "COMPONENT_ORACLE_COUNT_BOUND",
        );
        cursor = page.next;
        if cursor.is_none() {
            break;
        }
    }
    need(
        rows.len() as u64 == expected,
        "COMPONENT_ORACLE_INDEX_COMPLETENESS",
    );
    checked(s.audit(), "COMPONENT_ORACLE_COMPLETE_DOMAIN_AUDIT");
    need(
        selected == p.selected(),
        "COMPONENT_ORACLE_CHANGED_AUTHORITY",
    );
    let raw = checked(
        serde_json::to_vec(
            &json!({"generation":generation,"selected":selected,"metadata":metadata,"rows":rows.iter().map(|(k,v)|(hex::encode(k),v)).collect::<Vec<_>>() }),
        ),
        "COMPONENT_PRIVATE_SNAPSHOT_CODEC",
    );
    write600(
        &p.evidence_directory.join(format!("{label}-private.json")),
        &raw,
    );
    Snapshot {
        selected,
        generation,
        metadata,
        rows,
    }
}
fn same(a: &Snapshot, b: &Snapshot) {
    need(
        a.selected == b.selected
            && a.generation == b.generation
            && a.metadata == b.metadata
            && a.rows == b.rows,
        "COMPONENT_COMPLETE_PRIVATE_RESTART_MISMATCH",
    );
}
fn same_financial(a: &Snapshot, b: &Snapshot) {
    need(
        a.metadata == b.metadata
            && a.rows
                .iter()
                .filter(|(key, _)| !key.starts_with(b"p/index/runtime/"))
                .eq(b
                    .rows
                    .iter()
                    .filter(|(key, _)| !key.starts_with(b"p/index/runtime/"))),
        "COMPONENT_RECONCILIATION_FINANCIAL_STATE_CHANGED",
    );
}
fn saved_snapshot(p: &Plan, label: &str) -> Snapshot {
    let raw = read600(
        &p.evidence_directory.join(format!("{label}-private.json")),
        16 * 1024 * 1024,
    );
    let value: serde_json::Value = checked(
        serde_json::from_slice(&raw),
        "COMPONENT_FROZEN_SNAPSHOT_CODEC",
    );
    let rows: Vec<(String, serde_json::Value)> = checked(
        serde_json::from_value(value["rows"].clone()),
        "COMPONENT_FROZEN_SNAPSHOT_ROWS",
    );
    Snapshot {
        selected: checked(
            serde_json::from_value(value["selected"].clone()),
            "COMPONENT_FROZEN_SNAPSHOT_HEAD",
        ),
        generation: checked(
            value["generation"].as_u64().ok_or(()),
            "COMPONENT_FROZEN_SNAPSHOT_GENERATION",
        ),
        metadata: value["metadata"].clone(),
        rows: rows
            .into_iter()
            .map(|(key, value)| {
                (
                    checked(hex::decode(key), "COMPONENT_FROZEN_SNAPSHOT_KEY"),
                    value,
                )
            })
            .collect(),
    }
}
fn row_key(prefix: &[u8], id: &Id) -> Vec<u8> {
    [prefix, id.as_slice()].concat()
}
fn row<'a>(s: &'a Snapshot, prefix: &[u8], id: &Id) -> &'a serde_json::Value {
    checked(
        s.rows.get(&row_key(prefix, id)).ok_or(()),
        "COMPONENT_REFERENCE_RECORD_MISSING",
    )
}
fn rows<'a>(
    s: &'a Snapshot,
    prefix: &'a [u8],
) -> impl Iterator<Item = (&'a Vec<u8>, &'a serde_json::Value)> {
    s.rows
        .iter()
        .filter(move |(key, _)| key.starts_with(prefix))
}
fn value_id(v: &serde_json::Value) -> Id {
    checked(
        serde_json::from_value(v.clone()),
        "COMPONENT_REFERENCE_ID_CODEC",
    )
}
fn blob(s: &Snapshot, reference: &serde_json::Value) -> Zeroizing<Vec<u8>> {
    let id = value_id(&reference["id"]);
    let descriptor = row(s, b"p/blob/", &id);
    need(
        descriptor == reference,
        "COMPONENT_REFERENCE_BLOB_DESCRIPTOR",
    );
    let count = checked(
        reference["chunks"].as_u64().ok_or(()),
        "COMPONENT_REFERENCE_CHUNKS",
    );
    need(count <= 512, "COMPONENT_REFERENCE_BLOB_BOUND");
    let mut bytes = Zeroizing::new(Vec::new());
    for index in 0..count {
        let key = [
            row_key(b"p/chunk/", &id),
            (index as u32).to_be_bytes().to_vec(),
        ]
        .concat();
        let chunk = checked(
            s.rows.get(&key).ok_or(()),
            "COMPONENT_REFERENCE_CHUNK_MISSING",
        );
        let chunk: Vec<u8> = checked(
            serde_json::from_value(chunk.clone()),
            "COMPONENT_REFERENCE_CHUNK_CODEC",
        );
        bytes.extend(chunk);
    }
    need(
        reference["length"].as_u64() == Some(bytes.len() as u64)
            && value_id(&reference["digest"]) == Id::from(Sha256::digest(&*bytes)),
        "COMPONENT_REFERENCE_BLOB_BYTES",
    );
    bytes
}
/// Independent V3 full-history trial decryption. This oracle never reads the
/// indexed wallet note projection that it checks.
struct OracleNote {
    origin: Id,
    action: usize,
    commitment: Id,
    nullifier: Id,
    note: cec_crypto::Note,
    position: Option<u64>,
}
fn collect_reference_notes(
    notes: &mut BTreeMap<Id, OracleNote>,
    fvk: &FullViewingKey,
    origin: Id,
    commitments: &[Id; 2],
    decrypted: Vec<cec_crypto::ReceivedNote>,
    first: Option<u64>,
) {
    for received in decrypted {
        let commitment = ExtractedNoteCommitment::from(received.note.commitment()).to_bytes();
        need(
            received.action_index < 2
                && commitments[received.action_index] == commitment
                && received.note.recipient() == received.address
                && fvk.scope_for_address(&received.address).is_some()
                && received.note.version() == orchard::note::NoteVersion::V3,
            "COMPONENT_REFERENCE_CURRENT_NOTE_BINDING",
        );
        let nullifier = received.note.nullifier(fvk).to_bytes();
        let position = first.map(|n| {
            n.checked_add(received.action_index as u64)
                .expect("COMPONENT_REFERENCE_POSITION")
        });
        if let Some(prior) = notes.get(&nullifier) {
            need(
                prior.origin == origin
                    && prior.action == received.action_index
                    && prior.commitment == commitment
                    && prior.position == position,
                "COMPONENT_REFERENCE_DUPLICATE_NOTE_BINDING",
            );
        } else {
            notes.insert(
                nullifier,
                OracleNote {
                    origin,
                    action: received.action_index,
                    commitment,
                    nullifier,
                    note: received.note,
                    position,
                },
            );
        }
    }
}
fn collect_reference_payment(
    notes: &mut BTreeMap<Id, OracleNote>,
    fvk: &FullViewingKey,
    payment: &cec_crypto::VerifiedPayment,
    first: Option<u64>,
) {
    for scope in [Scope::External, Scope::Internal] {
        collect_reference_notes(
            notes,
            fvk,
            *payment.tx_id(),
            payment.commitments(),
            payment.trial_decrypt(&fvk.to_ivk(scope)),
            first,
        );
    }
}
fn expected_notes(full: &VerifiedReplay, fvk: &FullViewingKey) -> BTreeMap<Id, OracleNote> {
    let mut notes = BTreeMap::new();
    let ledger = full.ledger();
    for (index, entry) in ledger.genesis_entries().iter().enumerate() {
        for scope in [Scope::External, Scope::Internal] {
            collect_reference_notes(
                &mut notes,
                fvk,
                *entry.entry_id(),
                entry.commitments(),
                entry.trial_decrypt(&fvk.to_ivk(scope)),
                Some(index as u64 * 2),
            );
        }
    }
    for payment in ledger.committed_payments() {
        collect_reference_payment(
            &mut notes,
            fvk,
            checked(
                payment.payment().legacy().ok_or(()),
                "COMPONENT_CURRENT_BASE_FIXTURE_REQUIRED",
            ),
            Some(payment.first_position()),
        );
    }
    notes
}
#[derive(Serialize)]
struct OracleRecoveryAssociation {
    schema: &'static str,
    local_id: [u8; 16],
    kind: &'static str,
    address: Option<String>,
    amount: Option<u64>,
    original: Option<Id>,
}
fn validate_private(
    p: &Plan,
    g: &ApplicationGenesis,
    full: &VerifiedReplay,
    fvk: &FullViewingKey,
    s: &Snapshot,
    phase: u8,
    original: &[u8],
    original_address: &str,
    child: Option<&[u8]>,
    initial_metadata: &serde_json::Value,
    charged: bool,
    reconciled: bool,
) {
    let l = full.ledger();
    let m = &s.metadata;
    let original_id = cec_crypto::transaction_id(original);
    let command = p.child_request(g);
    need(
        m["network"] == json!(l.context().network)
            && m["profile"] == json!(l.context().profile)
            && m["binding"]
                == json!({"config":l.context().config,"genesis":l.genesis_hash(),"fee":1})
            && m["recovery_v2"] == true
            && m["seed_only_guard"] == false
            && m["contradiction_guard"] == false
            && m["contradiction"].is_null()
            && m["private_floor"] == json!({"height":l.height(),"state_hash":l.state_hash()})
            && m["observed_floor"] == m["private_floor"]
            && m["public_scan_count"].as_u64() == Some(l.committed_payments().len() as u64)
            && m["seed"] == initial_metadata["seed"]
            && m["next_receiver"] == initial_metadata["next_receiver"]
            && m["resolution_cursor"] == initial_metadata["resolution_cursor"],
        "COMPONENT_REFERENCE_CONTEXT_COUNTER_GUARDS",
    );
    let expected = expected_notes(full, fvk);
    exhaustive_private_domains(
        s,
        phase,
        original_id,
        child.map(cec_crypto::transaction_id),
        command,
        expected.len(),
    );
    need(
        rows(s, b"p/index/note/").count() == expected.len()
            && rows(s, b"p/note/").count() == expected.len()
            && rows(s, b"p/note-nullifier/").count() == expected.len(),
        "COMPONENT_REFERENCE_NOTE_COMPLETENESS",
    );
    let mut value = 0u64;
    let mut real_inputs = Vec::new();
    for (nf, n) in &expected {
        let data: crate::wallet_store::NoteData = checked(
            serde_json::from_value(row(s, b"p/index/note/", nf).clone()),
            "COMPONENT_REFERENCE_NOTE_CODEC",
        );
        need(
            data.origin == n.origin
                && usize::from(data.action) == n.action
                && data.nullifier == n.nullifier
                && data.commitment == n.commitment
                && data.position == n.position
                && data.value == n.note.value().inner()
                && data.recipient == n.note.recipient().to_raw_address_bytes()
                && data.rho == n.note.rho().to_bytes()
                && data.rseed == *n.note.rseed().as_bytes()
                && data.note_version == 3
                && data.internal
                    == (fvk.scope_for_address(&n.note.recipient()) == Some(Scope::Internal)),
            "COMPONENT_REFERENCE_NOTE_SEMANTICS",
        );
        let note = checked(
            crate::wallet_v2::reconstruct(&data, fvk),
            "COMPONENT_REFERENCE_NOTE_RECONSTRUCTION",
        );
        if let Some(position) = n.position {
            let witness = checked(
                l.tree().witness(position),
                "COMPONENT_REFERENCE_NOTE_WITNESS",
            );
            need(
                witness
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    == l.root()
                    && l.commitments()[position as usize] == n.commitment,
                "COMPONENT_REFERENCE_WITNESS_VALIDITY",
            );
        }
        need(
            !l.spends().contains_key(nf),
            "COMPONENT_REFERENCE_NOTE_SPENT_STATE",
        );
        let retained_key = [row_key(b"p/note/", &n.origin), vec![n.action as u8]].concat();
        need(
            s.rows.get(&retained_key) == Some(row(s, b"p/index/note/", nf)),
            "COMPONENT_REFERENCE_RETAINED_NOTE",
        );
        need(
            row(s, b"p/note-nullifier/", nf) == &json!((n.origin, n.action as u8)),
            "COMPONENT_REFERENCE_NOTE_REVERSE",
        );
        if data.value > 0 {
            value = checked(
                value.checked_add(data.value).ok_or(()),
                "COMPONENT_REFERENCE_NOTE_VALUE",
            );
            real_inputs.push(*nf);
            let lock = row(s, b"p/index/lock/", nf);
            need(
                lock["original"] == json!(original_id)
                    && lock["current_child"]
                        == if phase == 0 {
                            serde_json::Value::Null
                        } else if phase == 1 {
                            json!(command)
                        } else {
                            json!(cec_crypto::transaction_id(checked(
                                child.ok_or(()),
                                "COMPONENT_REFERENCE_CHILD_REQUIRED"
                            )))
                        },
                "COMPONENT_REFERENCE_ORIGINAL_LOCK",
            );
        }
    }
    need(
        value == 101
            && real_inputs.len() == 1
            && rows(s, b"p/index/lock/").count() == 1
            && rows(s, b"p/index/note-value/").count() == 0,
        "COMPONENT_REFERENCE_OWNED_INPUT_COVERAGE",
    );
    let op_count = if phase == 2 { 2 } else { 1 };
    let intent_count = if phase == 0 { 1 } else { 2 };
    need(
        m["operation_count"].as_u64() == Some(op_count)
            && m["intent_count"].as_u64() == Some(intent_count)
            && m["receipt_count"] == 0
            && m["active_ordinary"] == 1
            && m["active_recovery"] == u64::from(phase > 0)
            && rows(s, b"p/op/").count() == op_count as usize
            && rows(s, b"p/op-seq/").count() == op_count as usize
            && rows(s, b"p/intent/").count() == intent_count as usize
            && rows(s, b"p/intent-seq/").count() == intent_count as usize
            && rows(s, b"p/receipt/").count() == 0
            && rows(s, b"p/receipt-seq/").count() == 0
            && rows(s, b"p/child/").count() == usize::from(phase == 2)
            && rows(s, b"p/index/invalidation/").count() == 0
            && rows(s, b"p/index/terminal-conflict/").count() == 0
            && rows(s, b"p/index/terminal-prepared/").count() == 0,
        "COMPONENT_REFERENCE_PRIVATE_HISTORY_COMPLETENESS",
    );
    let next_change: [u8; 11] = checked(
        serde_json::from_value(initial_metadata["next_change"].clone()),
        "COMPONENT_REFERENCE_COUNTER",
    );
    need(
        m["next_change"]
            == json!(if phase > 0 {
                increment(next_change)
            } else {
                next_change
            }),
        "COMPONENT_REFERENCE_NO_COUNTER_ROLLBACK_OR_DOUBLE_DRAW",
    );
    let verified_original = checked(
        g.crypto()
            .verify_payment(original, &l.payment_context(), l.accepted_roots()),
        "COMPONENT_REFERENCE_ORIGINAL_NATIVE_PROOF",
    );
    let original_request = checked(
        PaymentRequest::from_address(original_address, &l.context().network, 100),
        "COMPONENT_REFERENCE_DECLARED_ORIGINAL_DESTINATION",
    );
    let expected_original_receiver = original_request.receiver.to_raw_address_bytes();
    need(
        row(s, b"p/intent/", &ORIGINAL_REQUEST)["receiver"]
            == json!(expected_original_receiver.as_slice()),
        "COMPONENT_REFERENCE_ORIGINAL_DESTINATION_BINDING",
    );
    let expected_child_receiver =
        fvk.address_at(zip32::DiversifierIndex::from(next_change), Scope::Internal);
    need(
        verified_original.anchor() == &l.root() && verified_original.fee() == 1,
        "COMPONENT_REFERENCE_ORIGINAL_ANCHOR_FEE",
    );
    let original_outputs = verified_original.trial_decrypt(&fvk.to_ivk(Scope::External));
    let positive_original = original_outputs
        .iter()
        .filter(|note| note.note.value().inner() > 0)
        .collect::<Vec<_>>();
    need(
        positive_original.len() == 1
            && positive_original[0].note.value().inner() == 100
            && positive_original[0].address == original_request.receiver,
        "COMPONENT_REFERENCE_ORIGINAL_OUTPUT_VALUE_DESTINATION",
    );
    if phase > 0 {
        need(
            row(s, b"p/intent/", &command)["receiver"]
                == json!(expected_child_receiver.to_raw_address_bytes().as_slice()),
            "COMPONENT_REFERENCE_CHILD_COUNTER_DERIVED_RECEIVER",
        );
    }
    if let Some(bytes) = child {
        let verified = checked(
            g.crypto()
                .verify_payment(bytes, &l.payment_context(), l.accepted_roots()),
            "COMPONENT_REFERENCE_CHILD_NATIVE_PROOF",
        );
        need(
            verified.kind() == cec_crypto::PaymentKind::Recovery
                && verified.anchor() == &l.root()
                && verified.fee() == 1,
            "COMPONENT_REFERENCE_CHILD_RECOVERY_ANCHOR_FEE",
        );
        let outputs = verified.trial_decrypt(&fvk.to_ivk(Scope::Internal));
        let positive = outputs
            .iter()
            .filter(|note| note.note.value().inner() > 0)
            .collect::<Vec<_>>();
        need(
            positive.len() == 1
                && positive[0].note.value().inner() == 100
                && positive[0].address == expected_child_receiver
                && positive[0].note.recipient() == expected_child_receiver
                && fvk.scope_for_address(&positive[0].address) == Some(Scope::Internal)
                && verified
                    .trial_decrypt(&fvk.to_ivk(Scope::External))
                    .iter()
                    .all(|note| note.note.value().inner() == 0),
            "COMPONENT_REFERENCE_CHILD_OUTPUT_VALUE_SELF_DESTINATION",
        );
        need(
            positive[0].note.value().inner().checked_add(verified.fee()) == Some(101),
            "COMPONENT_REFERENCE_CHILD_NATIVE_FEE_CONSERVATION",
        );
    }
    for bytes in std::iter::once(original).chain(child) {
        let tx = cec_crypto::transaction_id(bytes);
        let op = row(s, b"p/op/", &tx);
        let native = checked(
            g.crypto()
                .verify_payment(bytes, &l.payment_context(), l.accepted_roots()),
            "COMPONENT_REFERENCE_TRANSACTION_PROOF",
        );
        need(
            blob(s, &op["bytes"]).as_slice() == bytes
                && op["tx"] == json!(tx)
                && op["owned_real_inputs"] == json!(real_inputs)
                && op["candidate_scope"] == json!(native.nullifiers())
                && op["original"]
                    == if tx == original_id {
                        serde_json::Value::Null
                    } else {
                        json!(original_id)
                    }
                && row(s, b"p/index/state/", &tx)["state"] == "Pending"
                && !l.applied().contains_key(&tx),
            "COMPONENT_REFERENCE_EXACT_TRANSACTION_LINEAGE_STATE",
        );
        for nf in native.nullifiers() {
            let k = [row_key(b"p/candidate/", nf), tx.to_vec()].concat();
            need(
                s.rows.get(&k) == Some(&json!(tx)),
                "COMPONENT_REFERENCE_CANDIDATE_REVERSE",
            );
        }
    }
    need(
        verified_original.kind() == cec_crypto::PaymentKind::Ordinary
            && rows(s, b"p/candidate/").count() == 2 * op_count as usize
            && rows(s, b"p/index/candidate/").count() == 2 * op_count as usize,
        "COMPONENT_REFERENCE_SCOPE_COMPLETENESS",
    );
    let original_intent = row(s, b"p/intent/", &ORIGINAL_REQUEST);
    need(
        original_intent["amount"] == 100
            && original_intent["change"] == 0
            && original_intent["inputs"] == json!(real_inputs),
        "COMPONENT_REFERENCE_ORIGINAL_FEE_CONSERVATION",
    );
    for (_, intent) in rows(s, b"p/intent/") {
        need(
            intent["snapshot"] == m["private_floor"] && intent["anchor"] == json!(l.root()),
            "COMPONENT_REFERENCE_ALL_INTENT_PREFIX_BINDINGS",
        );
        for witness in checked(
            intent["witnesses"].as_array().ok_or(()),
            "COMPONENT_REFERENCE_ALL_INTENT_WITNESSES",
        ) {
            let position = checked(
                witness["position"].as_u64().ok_or(()),
                "COMPONENT_REFERENCE_ALL_INTENT_POSITION",
            );
            let path = checked(
                l.tree().witness(position),
                "COMPONENT_REFERENCE_ALL_INTENT_FULL_WITNESS",
            );
            need(
                witness["siblings"]
                    == json!(
                        path.auth_path()
                            .iter()
                            .map(|node| node.to_bytes())
                            .collect::<Vec<_>>()
                    ),
                "COMPONENT_REFERENCE_ALL_INTENT_WITNESS_VALIDITY",
            );
        }
    }
    if phase > 0 {
        let intent = row(s, b"p/intent/", &command);
        need(
            intent["original"] == json!(original_id)
                && intent["inputs"] == json!(real_inputs)
                && intent["amount"] == 100
                && intent["change"] == 0
                && intent["snapshot"] == m["private_floor"]
                && intent["anchor"] == json!(l.root()),
            "COMPONENT_REFERENCE_CHILD_FEE_AND_SURVIVOR_COVERAGE",
        );
        for witness in checked(
            intent["witnesses"].as_array().ok_or(()),
            "COMPONENT_REFERENCE_INTENT_WITNESSES",
        ) {
            let position = checked(
                witness["position"].as_u64().ok_or(()),
                "COMPONENT_REFERENCE_INTENT_WITNESS_POSITION",
            );
            let path = checked(
                l.tree().witness(position),
                "COMPONENT_REFERENCE_INTENT_FULL_WITNESS",
            );
            let expected = path
                .auth_path()
                .iter()
                .map(|node| node.to_bytes())
                .collect::<Vec<_>>();
            need(
                witness["siblings"] == json!(expected),
                "COMPONENT_REFERENCE_INTENT_WITNESS_PATH",
            );
        }
    }
    let lineage = row(s, b"p/index/lineage/", &original_id);
    need(
        lineage["original"] == json!(original_id)
            && lineage["child_count"] == u64::from(phase == 2)
            && lineage["live_child"]
                == if phase == 2 {
                    json!(cec_crypto::transaction_id(checked(
                        child.ok_or(()),
                        "COMPONENT_REFERENCE_CHILD_REQUIRED"
                    )))
                } else {
                    serde_json::Value::Null
                },
        "COMPONENT_REFERENCE_ALL_CHILD_IDENTITIES",
    );
    let scheduler = checked(
        s.rows.get(b"p/index/runtime/meta".as_slice()).ok_or(()),
        "COMPONENT_REFERENCE_POLICY_MISSING",
    );
    need(
        scheduler["network"] == json!(l.context().network)
            && scheduler["profile"] == json!(l.context().profile)
            && scheduler["wallet"] == json!(p.wallet_id())
            && scheduler["policy"]
                == json!({"version":1,"enabled":true,"max_candidates_per_root":1,"max_fee_per_root":1,"aggregate_fee_limit":1,"max_active_roots":1,"scope":{"scope":"selected_originals","original_ids":[hex::encode(original_id)]}})
            && scheduler["reserved_recovery_fee"] == u64::from(charged)
            && scheduler["active_recovery_roots"] == u64::from(charged),
        "COMPONENT_REFERENCE_DURABLE_POLICY_ACCOUNTING",
    );
    let budgetkey = row_key(b"p/index/runtime/budget/", &original_id);
    if charged {
        let budget = checked(
            s.rows.get(&budgetkey).ok_or(()),
            "COMPONENT_REFERENCE_POLICY_BUDGET_MISSING",
        );
        need(
            budget["candidates"] == 1 && budget["reserved_fee"] == 1 && budget["closed"] == false,
            "COMPONENT_REFERENCE_POLICY_NO_DOUBLE_AUTHORIZATION",
        );
    } else {
        need(
            !s.rows.contains_key(&budgetkey),
            "COMPONENT_REFERENCE_UNCHARGED_POLICY_ABSENCE",
        );
    }
    need(
        rows(s, b"p/index/runtime/budget/").count() == usize::from(charged)
            && rows(s, b"p/index/runtime/command/").count() == 1,
        "COMPONENT_REFERENCE_POLICY_INDEX_COMPLETENESS",
    );
    let commandrow = row(s, b"p/index/runtime/command/", &command);
    need(
        commandrow["intent"] == json!(command)
            && commandrow["association"]["local_id"] == json!(p.child_local(g))
            && commandrow["association"]["kind"] == "recover"
            && commandrow["association"]["original"] == json!(original_id)
            && commandrow["charged"] == charged
            && commandrow["fee_reserved"] == u64::from(charged),
        "COMPONENT_REFERENCE_COMMAND_ASSOCIATION",
    );
    let association = OracleRecoveryAssociation {
        schema: "cec-wallet-runtime-backend-v1",
        local_id: p.child_local(g),
        kind: "recover",
        address: None,
        amount: None,
        original: Some(original_id),
    };
    let canonical = Zeroizing::new(checked(
        serde_json::to_vec(&association),
        "COMPONENT_REFERENCE_ASSOCIATION_CODEC",
    ));
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0");
    hash.update(&*canonical);
    need(
        commandrow["association"]
            == checked(
                serde_json::to_value(&association),
                "COMPONENT_REFERENCE_ASSOCIATION_CODEC",
            )
            && commandrow["payload_hash"] == json!(Id::from(hash.finalize()))
            && commandrow["released"] == true
            && commandrow["capacity_deferred"] == false
            && commandrow["stage"]
                == if reconciled {
                    json!("outbox")
                } else if charged {
                    json!("reserved")
                } else {
                    json!("queued")
                }
            && commandrow["tx"]
                == if reconciled {
                    json!(cec_crypto::transaction_id(checked(
                        child.ok_or(()),
                        "COMPONENT_REFERENCE_RECONCILED_CHILD"
                    )))
                } else {
                    serde_json::Value::Null
                },
        "COMPONENT_REFERENCE_COMMAND_DURABLE_STAGE_AND_PAYLOAD",
    );
    let event_count = checked(
        m["event_count"].as_u64().ok_or(()),
        "COMPONENT_REFERENCE_EVENT_COUNT",
    );
    need(
        rows(s, b"p/event/").count() == event_count as usize,
        "COMPONENT_REFERENCE_EVENT_COMPLETENESS",
    );
    for sequence in 1..=event_count {
        let key = [b"p/event/".to_vec(), sequence.to_be_bytes().to_vec()].concat();
        let event = checked(
            s.rows.get(&key).ok_or(()),
            "COMPONENT_REFERENCE_EVENT_OMISSION",
        );
        need(
            event["sequence"] == sequence,
            "COMPONENT_REFERENCE_EVENT_SEQUENCE",
        );
    }
    for (prefix, count, target) in [
        (b"p/op-seq/".as_slice(), op_count, b"p/op/".as_slice()),
        (
            b"p/intent-seq/".as_slice(),
            intent_count,
            b"p/intent/".as_slice(),
        ),
    ] {
        for sequence in 1..=count {
            let key = [prefix.to_vec(), sequence.to_be_bytes().to_vec()].concat();
            let record = checked(
                s.rows.get(&key).ok_or(()),
                "COMPONENT_REFERENCE_SEQUENCE_OMISSION",
            );
            need(
                row(s, target, &value_id(record))["sequence"] == sequence,
                "COMPONENT_REFERENCE_SEQUENCE_BINDING",
            );
        }
    }
    for (_, reference) in rows(s, b"p/blob/") {
        let _ = blob(s, reference);
    }
    let budget = row(s, b"p/index/recovery-budget/", &ORIGINAL_REQUEST);
    need(
        budget["root"] == json!(ORIGINAL_REQUEST)
            && budget["assigned"] == 1
            && budget["drawn"] == u64::from(phase > 0)
            && budget["closed"] == false,
        "COMPONENT_REFERENCE_FINANCIAL_DRAW_HISTORY",
    );
    let completion = &m["completion"];
    need(
        completion["ordinary_open"] == 1
            && completion["recovery_open"] == u64::from(phase > 0)
            && completion["future_object_assigned_highwater"]
                == initial_metadata["completion"]["future_object_assigned_highwater"]
            && completion["future_head_assigned_highwater"]
                == initial_metadata["completion"]["future_head_assigned_highwater"]
            && completion["future_object_released_highwater"]
                == initial_metadata["completion"]["future_object_released_highwater"]
            && completion["future_head_released_highwater"]
                == initial_metadata["completion"]["future_head_released_highwater"],
        "COMPONENT_REFERENCE_COMPLETION_RESERVATIONS",
    );
    for (prefix, count) in [
        (b"p/credit-assignment/".as_slice(), intent_count),
        (b"p/index/completion/".as_slice(), intent_count),
    ] {
        need(
            rows(s, prefix).count() == count as usize,
            "COMPONENT_REFERENCE_COMPLETION_INDEX_COUNT",
        );
    }
    // Genesis nullifiers are immutable anti-replay spends. The empty signed
    // suffix must preserve those exact bindings, rather than erase them.
    let genesis_spends = g
        .ledger()
        .genesis_entries()
        .iter()
        .flat_map(|entry| entry.nullifiers().iter().map(|nf| (*nf, *entry.entry_id())))
        .collect::<BTreeMap<_, _>>();
    need(
        l.collected_fees() == 0
            && l.issued() == 101
            && l.spends()
                .iter()
                .map(|(nf, tx)| (*nf, *tx))
                .collect::<BTreeMap<_, _>>()
                == genesis_spends
            && l.applied().is_empty()
            && l.recovery_seals().is_empty(),
        "COMPONENT_REFERENCE_NO_PUBLIC_EFFECT_OR_FEE_BURN",
    );
}

fn exhaustive_private_domains(
    s: &Snapshot,
    phase: u8,
    original: Id,
    child: Option<Id>,
    command: Id,
    notes: usize,
) {
    let op_count = if phase == 2 { 2 } else { 1 };
    let intents = if phase == 0 { 1 } else { 2 };
    let families: [(&[u8], usize); 20] = [
        (b"p/index/active/", op_count),
        (b"p/index/active-intent/", usize::from(phase == 1)),
        (b"p/index/proof-intent/", intents),
        (b"p/index/state/", op_count),
        (b"p/index/original/", 1),
        (b"p/index/lineage/", 1),
        (b"p/lineage/", 1),
        (b"p/index/note-event/", notes),
        (b"p/receiver-command/", 0),
        (b"p/invalidation/", 0),
        (b"p/index/receipt-final/", 0),
        (b"p/index/public-payment/", 0),
        (b"p/terminal-conflict/", 0),
        (b"p/terminal-prepared/", 0),
        (b"p/terminal-prepared-child/", 0),
        (b"p/credit-final/", 0),
        (b"p/recovery-budget-final/", 0),
        (b"p/recovery-budget-topup/", 1),
        (b"p/recovery-budget-draw/", usize::from(phase > 0)),
        (b"p/index/recovery-budget/", 1),
    ];
    for (prefix, count) in families {
        need(
            rows(s, prefix).count() == count,
            "COMPONENT_REFERENCE_DOMAIN_COMPLETENESS_AND_ABSENCE",
        );
    }
    let allowed: [&[u8]; 34] = [
        b"p/blob/",
        b"p/chunk/",
        b"p/candidate/",
        b"p/child/",
        b"p/credit-assignment/",
        b"p/credit-owner/",
        b"p/event/",
        b"p/intent/",
        b"p/intent-seq/",
        b"p/lineage/",
        b"p/note/",
        b"p/note-nullifier/",
        b"p/op/",
        b"p/op-seq/",
        b"p/recovery-budget-topup/",
        b"p/recovery-budget-draw/",
        b"p/index/active/",
        b"p/index/active-intent/",
        b"p/index/candidate/",
        b"p/index/completion/",
        b"p/index/lineage/",
        b"p/index/lock/",
        b"p/index/note/",
        b"p/index/note-event/",
        b"p/index/original/",
        b"p/index/proof-intent/",
        b"p/index/recovery-budget/",
        b"p/index/state/",
        b"p/index/runtime/meta",
        b"p/index/runtime/command/",
        b"p/index/runtime/active/",
        b"p/index/runtime/budget/",
        b"p/index/runtime/recovery-reason/",
        b"p/index/note-value/",
    ];
    need(
        s.rows
            .keys()
            .all(|key| allowed.iter().any(|prefix| key.starts_with(prefix))),
        "COMPONENT_REFERENCE_UNEXPECTED_AUTHENTICATED_RECORD",
    );
    for (id, tx) in [(ORIGINAL_REQUEST, Some(original)), (command, child)] {
        if id == command && phase == 0 {
            continue;
        }
        let intent = row(s, b"p/intent/", &id);
        need(
            intent["id"] == json!(id)
                && intent["change_index"].is_null()
                && intent["selection_hash"]
                    .as_array()
                    .is_some_and(|v| v.len() == 32),
            "COMPONENT_REFERENCE_INTENT_BINDINGS",
        );
        let state = row(s, b"p/index/proof-intent/", &id);
        if let Some(tx) = tx {
            need(
                state == &json!({"Proved":{"tx":tx}}),
                "COMPONENT_REFERENCE_PROVED_INTENT",
            );
            need(
                row(s, b"p/credit-owner/", &tx) == &json!(id),
                "COMPONENT_REFERENCE_EXACT_CREDIT_OWNER",
            );
        } else {
            need(
                state == "Prepared" && row(s, b"p/index/active-intent/", &id) == &json!(id),
                "COMPONENT_REFERENCE_RETAINED_UNPUBLISHED_INTENT",
            );
        }
    }
    if let Some(child) = child {
        let key = [row_key(b"p/child/", &original), 1u64.to_be_bytes().to_vec()].concat();
        need(
            s.rows.get(&key) == Some(&json!(child)),
            "COMPONENT_REFERENCE_ALL_RETAINED_CHILD_IDS",
        );
    }
    need(
        rows(s, b"p/index/runtime/meta").count() == 1
            && s.rows.contains_key(b"p/index/runtime/meta".as_slice())
            && rows(s, b"p/index/runtime/active/").count() == 1
            && rows(s, b"p/index/runtime/active/")
                .all(|(key, _)| key == &row_key(b"p/index/runtime/active/", &command))
            && rows(s, b"p/index/runtime/recovery-reason/")
                .all(|(key, _)| key == &row_key(b"p/index/runtime/recovery-reason/", &command)),
        "COMPONENT_REFERENCE_RUNTIME_INDEX_CARDINALITY",
    );
    let mut event_kinds: BTreeMap<String, u64> = BTreeMap::new();
    for (_, event) in rows(s, b"p/event/") {
        let kind = checked(
            event["data"]["kind"].as_str().ok_or(()),
            "COMPONENT_REFERENCE_EVENT_KIND",
        );
        *event_kinds.entry(kind.into()).or_default() += 1;
    }
    let mut expected = BTreeMap::from([
        ("Note".to_string(), notes as u64),
        ("Intent".to_string(), intents as u64),
        ("Operation".to_string(), op_count as u64),
        ("IntentProved".to_string(), op_count as u64),
    ]);
    // Direct construction precedes the explicit original receive allocation;
    // that genuine external counter event remains in current private history.
    expected.insert("Counter".into(), 1 + u64::from(phase > 0));
    need(
        event_kinds == expected,
        "COMPONENT_REFERENCE_COMPLETE_EVENT_SEMANTICS",
    );
    let mut assigned_objects = 0u64;
    let mut assigned_heads = 0u64;
    let mut remaining_objects = 0u64;
    let mut remaining_heads = 0u64;
    for (_, assigned) in rows(s, b"p/credit-assignment/") {
        let id = value_id(&assigned["id"]);
        need(
            id == ORIGINAL_REQUEST || id == command,
            "COMPONENT_REFERENCE_FOREIGN_COMPLETION",
        );
        let current = row(s, b"p/index/completion/", &id);
        for field in [
            "id",
            "objects",
            "heads",
            "recovery",
            "recovery_root",
            "draw_sequence",
        ] {
            need(
                current[field] == assigned[field],
                "COMPONENT_REFERENCE_COMPLETION_ASSIGNMENT_BINDING",
            );
        }
        need(
            assigned["done"] == 0 && assigned["recovery"] == (id == command),
            "COMPONENT_REFERENCE_COMPLETION_AUTHORIZATION",
        );
        let done = checked(
            current["done"].as_u64().ok_or(()),
            "COMPONENT_REFERENCE_COMPLETION_PHASE",
        );
        need(
            done == u64::from(id == ORIGINAL_REQUEST || phase == 2),
            "COMPONENT_REFERENCE_COMPLETION_TERMINAL_GUARDS",
        );
        for (field, total, remaining) in [
            ("objects", &mut assigned_objects, &mut remaining_objects),
            ("heads", &mut assigned_heads, &mut remaining_heads),
        ] {
            let values: Vec<u64> = checked(
                serde_json::from_value(assigned[field].clone()),
                "COMPONENT_REFERENCE_COMPLETION_VECTOR",
            );
            need(values.len() == 4, "COMPONENT_REFERENCE_COMPLETION_PHASES");
            for (index, value) in values.iter().enumerate() {
                *total = checked(
                    total.checked_add(*value).ok_or(()),
                    "COMPONENT_REFERENCE_COMPLETION_SUM",
                );
                if done & (1 << index) == 0 {
                    *remaining = checked(
                        remaining.checked_add(*value).ok_or(()),
                        "COMPONENT_REFERENCE_COMPLETION_SUM",
                    );
                }
            }
        }
    }
    let m = &s.metadata["completion"];
    need(
        m["object_assigned_highwater"] == assigned_objects
            && m["head_assigned_highwater"] == assigned_heads
            && m["object_remaining"] == remaining_objects
            && m["head_remaining"] == remaining_heads
            && m["object_consumed_highwater"] == assigned_objects - remaining_objects
            && m["head_consumed_highwater"] == assigned_heads - remaining_heads,
        "COMPONENT_REFERENCE_COMPLETE_FINANCIAL_CREDIT_ACCOUNTING",
    );
    let budget = row(s, b"p/index/recovery-budget/", &ORIGINAL_REQUEST);
    let unit_object = checked(
        budget["unit_objects"].as_u64().ok_or(()),
        "COMPONENT_REFERENCE_FUTURE_UNIT",
    );
    let unit_head = checked(
        budget["unit_heads"].as_u64().ok_or(()),
        "COMPONENT_REFERENCE_FUTURE_UNIT",
    );
    need(
        m["future_object_assigned_highwater"] == unit_object
            && m["future_head_assigned_highwater"] == unit_head
            && m["future_object_drawn_highwater"] == if phase > 0 { unit_object } else { 0 }
            && m["future_head_drawn_highwater"] == if phase > 0 { unit_head } else { 0 }
            && m["future_object_remaining"] == if phase > 0 { 0 } else { unit_object }
            && m["future_head_remaining"] == if phase > 0 { 0 } else { unit_head }
            && m["future_object_released_highwater"] == 0
            && m["future_head_released_highwater"] == 0,
        "COMPONENT_REFERENCE_COMPLETE_FUTURE_BACKING_ACCOUNTING",
    );
    if phase > 0 {
        let key = [
            row_key(b"p/recovery-budget-draw/", &ORIGINAL_REQUEST),
            1u32.to_be_bytes().to_vec(),
        ]
        .concat();
        need(
            s.rows.get(&key) == Some(&json!(command)),
            "COMPONENT_REFERENCE_IMMUTABLE_CHILD_DRAW",
        );
    }
}

fn initialize_batch_one(p: &Plan, g: &ApplicationGenesis) {
    let environment = checked(
        crate::runtime_daemon::RuntimeEnvironment::load_until(&p.sender_config.path, deadline()),
        "COMPONENT_CURRENT_ENVIRONMENT",
    );
    checked(
        environment.initialize_fresh(&p.sender_config.path, 1),
        "COMPONENT_DIRECT_CURRENT_INITIALIZATION",
    );
    let (mut wallet, mut view) = p.wallet(g);
    need(view.height() == 1, "COMPONENT_CURRENT_INITIAL_PREFIX");
    for target in 2..=p.height {
        let start = checked(
            incremental::begin_suffix(
                g,
                checked(wallet.store.joint_head(), "COMPONENT_SUFFIX_HEAD"),
                &p.public_directory,
            ),
            "COMPONENT_GENUINE_SUFFIX_START",
        );
        let completed = checked(
            start.replay_with_cancel(
                g,
                &p.public_directory,
                &p.native_observer.path,
                &p.engine_genesis.path,
                &p.history_cache,
                target,
                Arc::new(AtomicBool::new(false)),
                deadline(),
            ),
            "COMPONENT_GENUINE_SUFFIX_COMPLETION",
        );
        let mut scan = checked(
            wallet.begin_runtime_scan(completed),
            "COMPONENT_PRIVATE_SUFFIX_START",
        );
        while !checked(
            wallet.scan_runtime_chunk(&g.crypto(), &mut scan, 1),
            "COMPONENT_PRIVATE_BATCH_ONE",
        ) {}
        drop(view);
        view = checked(
            wallet.commit_runtime_replay(scan, g, &p.public_directory),
            "COMPONENT_COHERENT_PREFIX_SELECTION",
        );
        need(view.height() == target, "COMPONENT_ONE_HEIGHT_PROGRESS");
    }
}
fn pristine_current(
    p: &Plan,
    g: &ApplicationGenesis,
) -> (
    FullViewingKey,
    cec_crypto::SpendingKey,
    String,
    Zeroizing<[u8; 32]>,
) {
    let (mut wallet, view) = p.wallet(g);
    let metadata = checked(wallet.store.metadata(), "COMPONENT_CURRENT_METADATA");
    need(
        metadata.operation_count == 0
            && metadata.receipt_count == 0
            && !metadata.seed_only_guard
            && !metadata.contradiction_guard
            && metadata.next_change == [0; 11]
            && metadata.next_receiver == increment([0; 11]),
        "COMPONENT_PRISTINE_CURRENT_COUNTERS",
    );
    drop(view);
    let seed = checked(wallet.store.seed_copy(), "COMPONENT_CURRENT_RETAINED_SEED");
    let key = checked(wallet.spending_key(), "COMPONENT_CURRENT_SPENDING_KEY");
    let fvk = FullViewingKey::from(&key);
    let address = checked(wallet.receiver(), "COMPONENT_CURRENT_RECEIVER");
    (fvk, key, address, seed)
}
fn execute(backend: &mut RuntimeBackend, command: TypedRuntimeCommand) {
    let response = checked(
        backend.execute(RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command,
        }),
        "COMPONENT_RUNTIME_COMMAND",
    );
    need(
        response.status == ResponseStatus::Accepted || response.status == ResponseStatus::Observed,
        "COMPONENT_RUNTIME_COMMAND_ADMISSION",
    );
}

// These tests require separately generated, pristine component identities.
// Each owns its original fixture state; no retained-native wallet is opened.
fn persisted_ordinary_setup(amount: u64, change: u64, expected_counter: u8) {
    use child_setup_contract::{counter_digest, original_setup_predicates};
    let p = Plan::load();
    need(
        p.expected_sender_atomic == 101 + change,
        "SETUP_COMPONENT_EXACT_FUNDING_PRECONDITION",
    );
    new_dir(&p.evidence_directory);
    let g = Arc::new(p.genesis());
    initialize_batch_one(&p, &g);
    let (_, _, address, _) = pristine_current(&p, &g);
    compare(&p, &g);
    let local = [0x41; 16];
    let mut expanded = Sha256::new();
    expanded.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
    expanded.update(g.ledger().context().network);
    expanded.update(g.ledger().context().profile);
    expanded.update(p.wallet_id());
    expanded.update(local);
    let command: Id = expanded.finalize().into();
    let request = RuntimeRequest {
        schema: crate::runtime_ipc::SCHEMA.into(),
        command: TypedRuntimeCommand::Prepare {
            command_id: hex::encode(local),
            address: address.clone(),
            amount,
        },
    };
    let mut backend = p.backend(g.clone());
    let response = checked(backend.execute(request.clone()), "SETUP_COMPONENT_REQUEST");
    need(
        response.status == ResponseStatus::Accepted,
        "SETUP_COMPONENT_REQUEST_ACCEPTED",
    );
    let end = deadline();
    let (ticket, job) = loop {
        need(
            Instant::now() < end,
            "SETUP_COMPONENT_PROOF_SELECTION_DEADLINE",
        );
        match checked(
            backend.select_work(Pool::Proof),
            "SETUP_COMPONENT_PROOF_SELECTION",
        ) {
            Some(WorkJob::Proof { ticket, job }) => {
                need(ticket.id == command, "SETUP_COMPONENT_EXACT_REQUEST_OWNER");
                break (ticket, job);
            }
            Some(_) => panic!("SETUP_COMPONENT_UNEXPECTED_NETWORK_WORK"),
            None => thread::sleep(Duration::from_millis(20)),
        }
    };
    let before_proof = {
        let (wallet, _) = backend.protected_fixture_wallet_view();
        let intent = checked(
            wallet.store.intent_data(&command),
            "SETUP_COMPONENT_PERSISTED_INTENT",
        );
        need(
            intent.amount == amount
                && intent.change == change
                && intent.inputs.len() == 1
                && intent.original.is_none()
                && intent.change_index == (change > 0).then_some([0; 11]),
            "SETUP_COMPONENT_EXACT_PERSISTED_INTENT",
        );
        let nf = intent.inputs[0];
        let input = checked(wallet.store.note_data(&nf), "SETUP_COMPONENT_NOTE").unwrap();
        need(
            input.value == 101 + change
                && u128::from(input.value) == u128::from(amount) + u128::from(change) + 1,
            "SETUP_COMPONENT_AUTHENTICATED_INPUT_FEE_CONSERVATION",
        );
        need(
            checked(wallet.store.lock_data(&nf), "SETUP_COMPONENT_RESERVATION")
                .is_some_and(|lock| lock.original == command && lock.current_child.is_none()),
            "SETUP_COMPONENT_RESERVATION_BEFORE_PROOF",
        );
        nf
    };
    let proof = checked(RuntimeBackend::prove(job), "SETUP_COMPONENT_GENUINE_PROOF");
    checked(
        backend.apply_result(ticket, WorkerResult::Proof(Ok(proof))),
        "SETUP_COMPONENT_DURABLE_OUTBOX",
    );
    drop(backend);
    let environment = checked(
        crate::runtime_daemon::RuntimeEnvironment::load_until(&p.sender_config.path, deadline()),
        "SETUP_COMPONENT_INSPECTION_BOOTSTRAP",
    );
    let inspection = checked(
        environment.inspect_command(&p.sender_config.path, local, deadline()),
        "SETUP_COMPONENT_GENUINE_SELECTED_INSPECTION",
    );
    let data = checked(
        serde_json::to_value(&inspection),
        "SETUP_COMPONENT_INSPECTION_CODEC",
    );
    need(
        data["ordinary_change_draw"] == (change > 0)
            && data["internal_counter_digest"] == counter_digest(expected_counter, false)
            && data["external_counter_digest"] == counter_digest(2, true)
            && data["owned_input_count"] == 1
            && data["reservation_owned_count"] == 1
            && data["authenticated_spent_count"] == 0,
        "SETUP_COMPONENT_EXACT_AUTHENTICATED_COUNTER_OWNERSHIP_UNSPENT",
    );
    let mut store = p.store(&g);
    let intent = checked(store.intent_data(&command), "SETUP_COMPONENT_REOPEN_INTENT");
    let tx = checked(store.intent_state(&command), "SETUP_COMPONENT_REOPEN_STATE");
    let tx = match tx {
        Some(crate::wallet_store::IntentState::Proved { tx }) => tx,
        _ => panic!("SETUP_COMPONENT_EXACT_PROVED_STATE"),
    };
    let op = checked(store.operation(&tx), "SETUP_COMPONENT_REOPEN_OUTBOX").unwrap();
    need(
        intent.inputs == vec![before_proof]
            && op.owned_real_inputs == intent.inputs
            && intent.amount == amount
            && intent.change == change
            && op.original.is_none()
            && inspection.transaction_id_hex == Some(hex::encode(tx))
            && checked(
                store.lock_data(&before_proof),
                "SETUP_COMPONENT_REOPEN_LOCK",
            )
            .is_some_and(|lock| lock.original == tx && lock.current_child.is_none()),
        "SETUP_COMPONENT_EXACT_PERSISTED_REQUEST_OUTBOX_RESERVATION",
    );
    #[derive(Serialize)]
    struct Association<'a> {
        schema: &'static str,
        local_id: [u8; 16],
        kind: &'static str,
        address: Option<&'a str>,
        amount: Option<u64>,
        original: Option<Id>,
    }
    let association = Association {
        schema: "cec-wallet-runtime-backend-v1",
        local_id: local,
        kind: "prepare",
        address: Some(&address),
        amount: Some(amount),
        original: None,
    };
    let canonical = Zeroizing::new(checked(
        serde_json::to_vec(&association),
        "SETUP_COMPONENT_REQUEST_CODEC",
    ));
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0");
    hash.update(&*canonical);
    let payload = hex::encode(hash.finalize());
    need(
        inspection.payload_sha256 == payload,
        "SETUP_COMPONENT_EXACT_REQUEST_ASSOCIATION",
    );
    let row = checked(
        store.runtime_record(&row_key(b"command/", &command)),
        "SETUP_COMPONENT_REQUEST_ROW",
    )
    .unwrap();
    let row: serde_json::Value = checked(
        serde_json::from_slice(&row),
        "SETUP_COMPONENT_REQUEST_ROW_CODEC",
    );
    need(
        row["association"]
            == checked(
                serde_json::to_value(&association),
                "SETUP_COMPONENT_ASSOCIATION_CODEC",
            )
            && row["intent"] == json!(command)
            && row["tx"] == json!(tx)
            && row["stage"] == "outbox"
            && row["released"] == false,
        "SETUP_COMPONENT_EXACT_HELD_REQUEST_OUTBOX",
    );
    let mut bytes = Zeroizing::new(Vec::new());
    checked(
        store.stream_blob(&op.bytes, &mut *bytes),
        "SETUP_COMPONENT_EXACT_OUTBOX_BYTES",
    );
    need(
        inspection.outbox_sha256 == Some(hex::encode(Sha256::digest(&*bytes)))
            && cec_crypto::transaction_id(&bytes) == tx,
        "SETUP_COMPONENT_EXACT_OUTBOX_IDENTITY",
    );
    let generation = store.generation();
    let predicates = original_setup_predicates(&data, Some(&payload));
    need(
        predicates.accepted() == (change > 0)
            && predicates.required_change_draw == (change > 0)
            && predicates.internal_counter_one == (expected_counter == 1),
        "SETUP_COMPONENT_EXACT_ONE_DRAW_GUARD",
    );
    // Counter refusal uses a real persisted-intent DTO as its baseline. It
    // changes only observation DATA, never selected private state or payment.
    let mut wrong = data.clone();
    wrong["internal_counter_digest"] = json!(counter_digest(2, false));
    let wrong = original_setup_predicates(&wrong, Some(&payload));
    need(
        !wrong.accepted() && !wrong.internal_counter_one,
        "SETUP_COMPONENT_INCORRECT_COUNTER_REFUSED",
    );
    let encoded = checked(
        serde_json::to_value(&wrong),
        "SETUP_COMPONENT_PREDICATES_CODEC",
    );
    need(
        encoded
            .as_object()
            .is_some_and(|m| m.len() == 10 && m.values().all(serde_json::Value::is_boolean)),
        "SETUP_COMPONENT_PRIVATE_PREDICATE_OUTPUT_BOUND",
    );
    need(
        store.generation() == generation,
        "SETUP_COMPONENT_GUARD_REFUSAL_NO_MUTATION",
    );
    write600(
        &p.evidence_directory.join("persisted-setup-result.json"),
        &checked(
            serde_json::to_vec(&json!({"schema":"cec-llwr-persisted-setup-component-v1",
            "status":"PASS","zero_change":change==0,"one_draw_guard_accepted":predicates.accepted(),
            "incorrect_counter_refused":true,"private_predicates_only":encoded,
            "native_initializations":0,"native_continuations":0})),
            "SETUP_COMPONENT_RESULT_CODEC",
        ),
    );
}
#[test]
#[ignore = "explicit fresh pinned signed offline component wallet; genuine persisted intent/proof/outbox, no native processes"]
fn genuine_persisted_zero_change_setup_counter_zero() {
    persisted_ordinary_setup(100, 0, 0);
}
#[test]
#[ignore = "separate fresh pinned signed offline component wallet; genuine persisted intent/proof/outbox, no native processes"]
fn genuine_persisted_positive_change_setup_counter_one_and_incorrect_counter_refusal() {
    persisted_ordinary_setup(100, 1, 1);
}

// Uses the same fresh, pinned producer contract as the direct-store checks,
// with directly initialized current state and command delivery through real IPC.
// An unavailable loopback endpoint is deliberate: the selected signed prefix,
// not an HTTP hint, authorizes preparation. Background failures remain measured.
fn genuine_funded_runtime_prepare(change: u64, expected_counter: u8) {
    use crate::{
        runtime_client::{QueryBudget, RuntimeClient},
        runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
        runtime_ipc::CommandProgress,
    };
    let p = Plan::load();
    need(
        p.expected_sender_atomic == 101 + change && change <= 1,
        "FUNDED_RUNTIME_EXACT_FUNDING_PRECONDITION",
    );
    new_dir(&p.evidence_directory);
    let end = deadline();
    let endpoint = p.config().api_address;
    need(
        endpoint.ip().is_loopback()
            && endpoint.port() != 0
            && std::net::TcpStream::connect_timeout(&endpoint, Duration::from_millis(100))
                .is_err_and(|e| e.kind() == std::io::ErrorKind::ConnectionRefused),
        "FUNDED_RUNTIME_UNAVAILABLE_LOOPBACK_REQUIRED",
    );
    let initialization = Instant::now();
    let g = p.genesis();
    initialize_batch_one(&p, &g);
    let (_, _, address, _) = pristine_current(&p, &g);
    let fresh_initialization_seconds = initialization.elapsed().as_secs_f64();
    let client_directory = p.evidence_directory.join("client");
    new_dir(&client_directory);
    let socket_root = PathBuf::from(checked(
        std::env::var_os("CEC_LLWR_FUNDED_SOCKET_ROOT").ok_or(()),
        "FUNDED_RUNTIME_SHORT_SOCKET_ROOT_REQUIRED",
    ));
    owner_dir(&socket_root);
    let socket = socket_root.join("runtime.sock");
    let client = checked(
        RuntimeClient::open(&socket, &client_directory),
        "FUNDED_RUNTIME_OWNER_LOCAL_CLIENT",
    );
    let local = [0x41; 16];
    let authorized = TypedRuntimeCommand::Prepare {
        command_id: hex::encode(local),
        address: address.clone(),
        amount: 100,
    };
    let retained = checked(client.retain(authorized.clone()), "FUNDED_RUNTIME_RETAIN");
    let request_path = checked(
        client.request_file(&retained),
        "FUNDED_RUNTIME_REQUEST_PATH",
    );
    let original_request_bytes = Zeroizing::new(read600(&request_path, 65536));
    let started = Instant::now();
    let environment = checked(
        RuntimeEnvironment::load_until(&p.sender_config.path, end),
        "FUNDED_RUNTIME_ENVIRONMENT_LOAD",
    );
    let environment_seconds = started.elapsed().as_secs_f64();
    let started = Instant::now();
    let runtime = checked(
        environment.start_until(
            &p.sender_config.path,
            &socket,
            RuntimeOpenOptions::default(),
            end,
        ),
        "FUNDED_RUNTIME_CURRENT_ADMISSION",
    );
    let admission_seconds = started.elapsed().as_secs_f64();
    let started = Instant::now();
    let response = checked(
        client.deliver_once(&retained),
        "FUNDED_RUNTIME_PREPARE_DELIVERY",
    );
    need(
        matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        "FUNDED_RUNTIME_PREPARE_ACCEPTED",
    );
    let remaining = checked(
        end.checked_duration_since(Instant::now()).ok_or(()),
        "FUNDED_RUNTIME_DEADLINE",
    );
    let held = checked(
        client.wait_prepared(
            &retained,
            QueryBudget {
                timeout: remaining,
                interval: Duration::from_millis(100),
                max_queries: 6000,
            },
        ),
        "FUNDED_RUNTIME_PREPARE_TO_DURABLE_HELD",
    );
    let prepare_seconds = started.elapsed().as_secs_f64();
    let held_tx = checked(
        held.transaction_id_hex.clone().ok_or(()),
        "FUNDED_RUNTIME_HELD_ID",
    );
    let exact_held = |response: &crate::runtime_ipc::RuntimeResponse| {
        need(
            response.status == ResponseStatus::Observed
                && response.command_id.as_deref() == Some(hex::encode(local).as_str())
                && response.command_progress == Some(CommandProgress::ProvedHeld)
                && response.transaction_id_hex.as_ref() == Some(&held_tx),
            "FUNDED_RUNTIME_SAME_AUTHORIZED_HELD_RESULT",
        );
    };
    let started = Instant::now();
    let queried = checked(
        client.query_original(&retained),
        "FUNDED_RUNTIME_WARM_QUERY",
    );
    let query_seconds = started.elapsed().as_secs_f64();
    exact_held(&queried);
    // RuntimeClient deliberately refuses a second delivery of the same local
    // action. A separately retained delivery of the byte-identical authorized
    // command exercises backend idempotence without assigning a new payment ID.
    let retry = checked(
        client.retain(authorized),
        "FUNDED_RUNTIME_RETAIN_EXACT_RETRY",
    );
    need(
        retry.command_id() == retained.command_id()
            && retry.request_sha256_hex() == retained.request_sha256_hex(),
        "FUNDED_RUNTIME_RETRY_EXACT_AUTHORIZED_REQUEST",
    );
    let started = Instant::now();
    let repeated = checked(client.deliver_once(&retry), "FUNDED_RUNTIME_EXACT_RETRY");
    let retry_seconds = started.elapsed().as_secs_f64();
    need(
        repeated.status == ResponseStatus::Observed
            && repeated.command_id == held.command_id
            && repeated.command_progress == Some(CommandProgress::ProvedHeld),
        "FUNDED_RUNTIME_RETRY_HELD_WITHOUT_NEW_PAYMENT",
    );
    exact_held(&checked(
        client.query_original(&retry),
        "FUNDED_RUNTIME_RETRY_QUERY",
    ));
    need(
        read600(&request_path, 65536) == *original_request_bytes,
        "FUNDED_RUNTIME_RETAINED_REQUEST_UNCHANGED",
    );
    let running_report = runtime.report_snapshot();
    write600(
        &p.evidence_directory
            .join("funded-running-report-private.json"),
        &checked(
            serde_json::to_vec(&running_report),
            "FUNDED_RUNTIME_REPORT_CODEC",
        ),
    );
    let started = Instant::now();
    let stopped = checked(runtime.shutdown(), "FUNDED_RUNTIME_CLEAN_STOP");
    let stop_seconds = started.elapsed().as_secs_f64();
    need(
        stopped.proof_jobs_started == 1 && stopped.worker_failures == 0,
        "FUNDED_RUNTIME_ONE_GENUINE_PROOF_JOB",
    );
    let g = p.genesis();
    let before = funded_runtime_inspect(
        &p,
        &g,
        &environment,
        local,
        (&address, change, expected_counter, &held_tx),
        "funded-before-reopen",
    );
    compare(&p, &g);
    let started = Instant::now();
    let reopened = checked(
        environment.start_until(
            &p.sender_config.path,
            &socket,
            RuntimeOpenOptions::default(),
            end,
        ),
        "FUNDED_RUNTIME_INTACT_JOINT_REOPEN",
    );
    let reopen_seconds = started.elapsed().as_secs_f64();
    let original = checked(
        client.load(retained.local_request_id()),
        "FUNDED_RUNTIME_LOAD_ORIGINAL",
    );
    need(
        original.request_sha256_hex() == retained.request_sha256_hex(),
        "FUNDED_RUNTIME_REOPEN_ORIGINAL_REQUEST",
    );
    let started = Instant::now();
    let reopened_query = checked(
        client.query_original(&original),
        "FUNDED_RUNTIME_REOPEN_QUERY",
    );
    let reopen_query_seconds = started.elapsed().as_secs_f64();
    exact_held(&reopened_query);
    let reopen_report = reopened.report_snapshot();
    write600(
        &p.evidence_directory
            .join("funded-reopened-report-private.json"),
        &checked(
            serde_json::to_vec(&reopen_report),
            "FUNDED_RUNTIME_REPORT_CODEC",
        ),
    );
    let started = Instant::now();
    let restopped = checked(reopened.shutdown(), "FUNDED_RUNTIME_REOPEN_CLEAN_STOP");
    let reopen_stop_seconds = started.elapsed().as_secs_f64();
    need(
        restopped.proof_jobs_started == 0 && restopped.worker_failures == 0,
        "FUNDED_RUNTIME_REOPEN_NO_NEW_PROOF",
    );
    let after = funded_runtime_inspect(
        &p,
        &g,
        &environment,
        local,
        (&address, change, expected_counter, &held_tx),
        "funded-after-reopen",
    );
    same_financial(&before, &after);
    need(
        after.generation >= before.generation
            && rows(&before, b"p/index/runtime/command/")
                .eq(rows(&after, b"p/index/runtime/command/"))
            && read600(&request_path, 65536) == *original_request_bytes
            && !socket.exists(),
        "FUNDED_RUNTIME_REOPEN_EXACT_REQUEST_GENERATION_AND_CLEANUP",
    );
    let background = |report: &Option<serde_json::Value>| match report {
        Some(report) => json!({"requests_attempted":report["history"]["requests_attempted"],
            "history_failed_jobs":report["history_failed_jobs"],
            "failed_sync_worker_work_unknown_jobs":report["failed_sync_worker_work_unknown_jobs"],
            "cancelled_worker_work_unknown_jobs":report["cancelled_worker_work_unknown_jobs"]}),
        None => serde_json::Value::Null,
    };
    write600(
        &p.evidence_directory.join("funded-runtime-result.json"),
        &checked(
            serde_json::to_vec(&json!({
                "schema":"cec-llwr-funded-runtime-component-v1","status":"PASS",
                "payment_atomic":100,"fee_atomic":1,"funding_atomic":101+change,"change_atomic":change,
                "external_counter":2,"internal_counter":expected_counter,
                "environment_seconds":environment_seconds,"current_admission_seconds":admission_seconds,"fresh_initialization_seconds":fresh_initialization_seconds,
                "prepare_to_durable_held_seconds":prepare_seconds,"warm_query_seconds":query_seconds,
                "exact_retry_delivery_seconds":retry_seconds,"clean_stop_seconds":stop_seconds,
                "joint_reopen_seconds":reopen_seconds,"reopen_query_seconds":reopen_query_seconds,
                "reopen_clean_stop_seconds":reopen_stop_seconds,
                "proof_jobs_started":stopped.proof_jobs_started,"reopen_proof_jobs_started":restopped.proof_jobs_started,
            "background_endpoint":"unavailable_loopback","running_background":background(&running_report),
            "reopened_background":background(&reopen_report),
            "background_snapshot_scope":"before shutdown; final history-failure tail not exposed by RuntimeHandle",
            "running_final_network_jobs_started":stopped.network_jobs_started,
            "reopened_final_network_jobs_started":restopped.network_jobs_started,
            "running_final_worker_failures":stopped.worker_failures,
            "reopened_final_worker_failures":restopped.worker_failures,
            "running_final_deferred_results_retained":stopped.deferred_results_retained,
            "reopened_final_deferred_results_retained":restopped.deferred_results_retained,
                "runtime_stats":stopped,"reopened_runtime_stats":restopped,
                "exact_request_outbox_reservation_preserved":true,"intact_generation_binding":true,
                "native_delivery":"NOT_RUN","consensus_finality":"NOT_RUN",
                "native_initializations":0,"native_continuations":0
            })),
            "FUNDED_RUNTIME_RESULT_CODEC",
        ),
    );
}

fn funded_runtime_inspect(
    p: &Plan,
    g: &ApplicationGenesis,
    environment: &crate::runtime_daemon::RuntimeEnvironment,
    local: [u8; 16],
    expected: (&str, u64, u8, &str),
    label: &str,
) -> Snapshot {
    use child_setup_contract::counter_digest;
    let (address, change, expected_counter, held_tx) = expected;
    let inspection = checked(
        environment.inspect_command(&p.sender_config.path, local, deadline()),
        "FUNDED_RUNTIME_GENUINE_AUTHENTICATED_INSPECTION",
    );
    need(
        inspection.coherent
            && inspection.kind == "prepare"
            && inspection.verified_height == p.height
            && inspection.private_scan_height == p.height
            && inspection.transaction_id_hex.as_deref() == Some(held_tx)
            && inspection.ordinary_change_draw == Some(change > 0)
            && inspection.internal_counter_digest == counter_digest(expected_counter, false)
            && inspection.external_counter_digest == counter_digest(2, true)
            && inspection.owned_input_count == 1
            && inspection.reservation_owned_count == 1
            && inspection.authenticated_spent_count == 0,
        "FUNDED_RUNTIME_PROOF_OWNERSHIP_COUNTERS_AND_AUTHENTICATED_PREFIX",
    );
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
    hash.update(g.ledger().context().network);
    hash.update(g.ledger().context().profile);
    hash.update(p.wallet_id());
    hash.update(local);
    let command: Id = hash.finalize().into();
    let tx = id(held_tx);
    let mut store = p.store(g);
    let intent = checked(
        store.intent_data(&command),
        "FUNDED_RUNTIME_PERSISTED_INTENT",
    );
    let request = checked(
        PaymentRequest::from_address(address, &g.ledger().context().network, 100),
        "FUNDED_RUNTIME_EXPECTED_REQUEST",
    );
    need(
        intent.amount == 100
            && intent.change == change
            && intent.inputs.len() == 1
            && intent.original.is_none()
            && intent.change_index == (change > 0).then_some([0; 11])
            && intent.receiver == request.receiver().to_raw_address_bytes().as_slice()
            && matches!(checked(store.intent_state(&command), "FUNDED_RUNTIME_INTENT_STATE"),
                Some(crate::wallet_store::IntentState::Proved { tx: actual }) if actual == tx),
        "FUNDED_RUNTIME_EXACT_INTENT_REQUEST_CHANGE",
    );
    let input = checked(store.note_data(&intent.inputs[0]), "FUNDED_RUNTIME_INPUT").unwrap();
    need(
        input.value == 101 + change
            && checked(store.lock_data(&intent.inputs[0]), "FUNDED_RUNTIME_LOCK")
                .is_some_and(|lock| lock.original == tx && lock.current_child.is_none()),
        "FUNDED_RUNTIME_EXACT_INPUT_FUNDING_AND_RESERVATION",
    );
    let operation = checked(store.operation(&tx), "FUNDED_RUNTIME_OUTBOX").unwrap();
    need(
        operation.original.is_none() && operation.owned_real_inputs == intent.inputs,
        "FUNDED_RUNTIME_OUTBOX_INPUT_IDENTITY",
    );
    let mut bytes = Zeroizing::new(Vec::new());
    checked(
        store.stream_blob(&operation.bytes, &mut *bytes),
        "FUNDED_RUNTIME_OUTBOX_BYTES",
    );
    need(
        cec_crypto::transaction_id(&bytes) == tx
            && inspection.outbox_sha256 == Some(hex::encode(Sha256::digest(&*bytes))),
        "FUNDED_RUNTIME_EXACT_GENUINE_TRANSACTION_BYTES",
    );
    let association = OracleRecoveryAssociation {
        schema: "cec-wallet-runtime-backend-v1",
        local_id: local,
        kind: "prepare",
        address: Some(address.into()),
        amount: Some(100),
        original: None,
    };
    let association_bytes = Zeroizing::new(checked(
        serde_json::to_vec(&association),
        "FUNDED_RUNTIME_ASSOCIATION_CODEC",
    ));
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0");
    hash.update(&*association_bytes);
    let payload: Id = hash.finalize().into();
    let raw = checked(
        store.runtime_record(&row_key(b"command/", &command)),
        "FUNDED_RUNTIME_COMMAND_ROW",
    )
    .unwrap();
    let row: serde_json::Value = checked(
        serde_json::from_slice(&raw),
        "FUNDED_RUNTIME_COMMAND_ROW_CODEC",
    );
    need(
        row["association"]
            == checked(
                serde_json::to_value(&association),
                "FUNDED_RUNTIME_ASSOCIATION_CODEC",
            )
            && row["intent"] == json!(command)
            && row["tx"] == json!(tx)
            && row["payload_hash"] == json!(payload)
            && row["stage"] == "outbox"
            && row["released"] == false
            && row["generation"].as_u64().is_some_and(|n| n > 0)
            && inspection.payload_sha256 == hex::encode(payload)
            && inspection.generation == store.generation(),
        "FUNDED_RUNTIME_EXACT_HELD_ASSOCIATION_AND_GENERATION",
    );
    let result = snapshot_owned(p, &mut store, label);
    need(
        result.metadata["operation_count"] == 1
            && result.metadata["intent_count"] == 1
            && result.metadata["receipt_count"] == 0
            && rows(&result, b"p/op/").count() == 1
            && rows(&result, b"p/intent/").count() == 1
            && rows(&result, b"p/index/lock/").count() == 1,
        "FUNDED_RUNTIME_EXACT_ONE_PAYMENT_NO_RECEIPT",
    );
    result
}

#[test]
#[ignore = "fresh pinned authenticated offline component wallet; real runtime/client, one genuine zero-change held preparation, no native processes"]
fn genuine_funded_runtime_zero_change_prepare_repeat_and_reopen() {
    genuine_funded_runtime_prepare(0, 0);
}
#[test]
#[ignore = "separate fresh pinned authenticated offline component wallet; real runtime/client, one genuine positive-change held preparation, no native processes"]
fn genuine_funded_runtime_positive_change_prepare_repeat_and_reopen() {
    genuine_funded_runtime_prepare(1, 1);
}
struct OwnedChild(Child);
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn spawn_child(
    p: &Plan,
    mode: &str,
    transport: Option<std::net::SocketAddr>,
) -> (OwnedChild, File) {
    spawn_selected_child(p, mode, transport, CHILD_TEST)
}
fn spawn_selected_child(
    p: &Plan,
    mode: &str,
    transport: Option<std::net::SocketAddr>,
    selector: &str,
) -> (OwnedChild, File) {
    let mut fds = [-1; 2];
    need(
        unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } == 0,
        "COMPONENT_RECEIPT_PIPE",
    );
    let input = unsafe { File::from_raw_fd(fds[0]) };
    let writer = unsafe { File::from_raw_fd(fds[1]) };
    let fd = writer.as_raw_fd();
    let mut command = Command::new(&p.test_binary.path);
    command
        .args(["--exact", selector, "--ignored", "--test-threads=1"])
        .env(MODE_ENV, mode)
        .env(RECEIPT_ENV, fd.to_string())
        .stdin(Stdio::null())
        .stdout(Stdio::from(create600(
            &p.evidence_directory.join(format!("{mode}-child.stdout")),
        )))
        .stderr(Stdio::from(create600(
            &p.evidence_directory.join(format!("{mode}-child.stderr")),
        )));
    if let Some(address) = transport {
        command.env("CEC_LLWR_CHILD_COMPONENT_TRANSPORT", address.to_string());
    }
    unsafe {
        command.pre_exec(move || {
            let flags = libc::fcntl(fd, libc::F_GETFD);
            if flags < 0 || libc::fcntl(fd, libc::F_SETFD, flags & !libc::FD_CLOEXEC) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let child = OwnedChild(checked(command.spawn(), "COMPONENT_CHILD_START"));
    drop(writer);
    (child, input)
}
fn reap(p: &Plan, mode: &str, mut child: OwnedChild, mut input: File, expected: &[u8]) {
    let end = deadline();
    loop {
        if let Some(status) = checked(child.0.try_wait(), "COMPONENT_CHILD_WAIT") {
            need(
                status.signal() == Some(libc::SIGKILL),
                "COMPONENT_ACTUAL_SIGKILL_REQUIRED",
            );
            let mut receipt = Vec::new();
            checked(
                (&mut input).take(128).read_to_end(&mut receipt),
                "COMPONENT_MARKER_READ",
            );
            need(receipt == expected, "COMPONENT_BOUNDARY_MARKER");
            write600(
                &p.evidence_directory.join(format!("{mode}-kill.json")),
                &checked(
                    serde_json::to_vec(
                        &json!({"mode":mode,"marker":String::from_utf8_lossy(expected),"signal":libc::SIGKILL,"exit_code":null,"signal_exit":true,"reaped":true,"parent_wait_completed":true}),
                    ),
                    "COMPONENT_KILL_RECEIPT_CODEC",
                ),
            );
            return;
        }
        need(Instant::now() < end, "COMPONENT_CHILD_DEADLINE_FAIL");
        thread::sleep(Duration::from_millis(20));
    }
}
fn crash(p: &Plan, mode: &str) {
    let (child, input) = spawn_child(p, mode, None);
    let boundary = checked(mode.rsplit('-').next().ok_or(()), "COMPONENT_BOUNDARY");
    reap(
        p,
        mode,
        child,
        input,
        format!("LLWR_KILL_{}_DURABLE\n", boundary.to_ascii_uppercase()).as_bytes(),
    );
}
fn simulated_transport(p: &Plan, g: &ApplicationGenesis, mode: &str, expected: &[u8]) {
    let listener = checked(TcpListener::bind("127.0.0.1:0"), "COMPONENT_TRANSPORT_BIND");
    checked(
        listener.set_nonblocking(true),
        "COMPONENT_TRANSPORT_NONBLOCK",
    );
    let address = checked(listener.local_addr(), "COMPONENT_TRANSPORT_ADDRESS");
    let (mut child, input) = spawn_child(p, mode, Some(address));
    if mode == "before-submit" {
        reap(
            p,
            mode,
            child,
            input,
            b"LLWR_CHILD_AUTHORITY_BEFORE_SUBMIT\n",
        );
        need(
            listener
                .accept()
                .is_err_and(|e| e.kind() == std::io::ErrorKind::WouldBlock),
            "COMPONENT_BEFORE_SUBMIT_TRANSPORT_USED",
        );
        write600(&p.evidence_directory.join("before-submit-transport.json"),b"{\"simulated_transport\":true,\"production_outbox_job_selected\":true,\"production_http_call_invoked\":false,\"connections\":0}\n");
        return;
    }
    let end = deadline();
    let (mut stream, _) = loop {
        match listener.accept() {
            Ok(pair) => break pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                need(Instant::now() < end, "COMPONENT_TRANSPORT_ACCEPT_DEADLINE");
                thread::sleep(Duration::from_millis(10));
            }
            Err(_) => panic!("COMPONENT_TRANSPORT_ACCEPT"),
        }
    };
    checked(
        stream.set_nonblocking(false),
        "COMPONENT_TRANSPORT_BLOCKING",
    );
    checked(
        stream.set_read_timeout(Some(Duration::from_secs(5))),
        "COMPONENT_TRANSPORT_TIMEOUT",
    );
    let mut header = Vec::new();
    let mut byte = [0; 1];
    while !header.ends_with(b"\r\n\r\n") {
        need(header.len() < 8192, "COMPONENT_TRANSPORT_HEADER_BOUND");
        checked(
            stream.read_exact(&mut byte),
            "COMPONENT_TRANSPORT_HTTP_HEADER",
        );
        header.push(byte[0]);
    }
    let header = checked(
        std::str::from_utf8(&header),
        "COMPONENT_TRANSPORT_HTTP_CODEC",
    );
    let mut lines = header.split("\r\n");
    need(
        lines.next() == Some("POST /v0 HTTP/1.1"),
        "COMPONENT_TRANSPORT_HTTP_REQUEST_LINE",
    );
    let mut length = None;
    for line in lines.filter(|line| !line.is_empty()) {
        let (name, value) = checked(
            line.split_once(':').ok_or(()),
            "COMPONENT_TRANSPORT_HTTP_FIELDS",
        );
        need(
            !name.eq_ignore_ascii_case("transfer-encoding"),
            "COMPONENT_TRANSPORT_TRANSFER_ENCODING_REFUSED",
        );
        if name.eq_ignore_ascii_case("content-length") {
            need(length.is_none(), "COMPONENT_TRANSPORT_DUPLICATE_LENGTH");
            length = Some(checked(
                value.trim().parse::<usize>(),
                "COMPONENT_TRANSPORT_HTTP_LENGTH",
            ));
        }
    }
    let length = checked(length.ok_or(()), "COMPONENT_TRANSPORT_HTTP_LENGTH_REQUIRED");
    need(
        length > 0 && length <= 2 * cec_crypto::PAYMENT_BYTES + 1024,
        "COMPONENT_TRANSPORT_HTTP_BODY_BOUND",
    );
    let mut request = Zeroizing::new(vec![0; length]);
    checked(
        stream.read_exact(&mut request),
        "COMPONENT_TRANSPORT_HTTP_BODY",
    );
    let parsed: cec_api::Request = checked(
        serde_json::from_slice(&request),
        "COMPONENT_TRANSPORT_PRODUCTION_REQUEST_CODEC",
    );
    let raw = match parsed {
        cec_api::Request::SubmitRecovery { payment_b64 } => Zeroizing::new(checked(
            cec_api::decode(&payment_b64, cec_crypto::PAYMENT_BYTES),
            "COMPONENT_TRANSPORT_RECOVERY_CODEC",
        )),
        _ => panic!("COMPONENT_TRANSPORT_NOT_PRODUCTION_RECOVERY_SUBMISSION"),
    };
    need(
        raw.as_slice() == expected,
        "COMPONENT_TRANSPORT_EXACT_AUTHORIZED_BYTES",
    );
    write600(
        &p.evidence_directory
            .join("simulated-transport-acknowledged-body"),
        &raw,
    );
    write600(
        &p.evidence_directory
            .join("simulated-production-http-request"),
        &request,
    );
    let response = checked(
        serde_json::to_vec(&cec_api::Response::success(
            json!({"status":"PENDING_UNKNOWN","tx_id_hex":hex::encode(cec_crypto::transaction_id(&raw))}),
        )),
        "COMPONENT_TRANSPORT_SIMULATED_RESPONSE_CODEC",
    );
    write600(
        &p.evidence_directory.join("simulated-withheld-response"),
        &response,
    );
    write600(
        &p.evidence_directory.join("simulated-transport-ack.json"),
        &checked(
            serde_json::to_vec(
                &json!({"simulated_transport":true,"production_http_path":"RuntimeBackend::network Outbox SubmitRecovery/post_blocking","accepted_bytes_sha256":hex::encode(Sha256::digest(&*raw)),"tx_id_hex":hex::encode(cec_crypto::transaction_id(&raw)),"durable_simulated_acknowledgement":true,"native_delivery":false,"consensus_finality":false,"response_forwarded_bytes":0,"parent_signal":libc::SIGKILL}),
            ),
            "COMPONENT_TRANSPORT_RECEIPT",
        ),
    );
    // HTTP response is retained locally and no byte is forwarded. Kill the
    // authenticated owned subprocess while its production HTTP call waits.
    checked(child.0.kill(), "COMPONENT_PENDING_PRODUCTION_HTTP_SIGKILL");
    reap(
        p,
        mode,
        child,
        input,
        b"LLWR_PRODUCTION_SUBMIT_INVOCATION_PENDING\n",
    );
    let (mut wallet, mut view) = p.wallet(g);
    let retained = checked(
        wallet.selected_outbox(&g.crypto(), &mut view, p.child_request(g)),
        "COMPONENT_ACK_RESTART_OUTBOX",
    );
    need(
        retained.bytes() == expected,
        "COMPONENT_ACK_CHILD_DISAPPEARED",
    );
}
/// Rename/restore only one selected immutable object, retaining original and
/// corruption evidence. Never rewind a protected head or overwrite a keyring.
struct MissingObject {
    original: PathBuf,
    saved: PathBuf,
    corrupt: PathBuf,
}
impl Drop for MissingObject {
    fn drop(&mut self) {
        if self.original.exists() {
            let _ = fs::rename(&self.original, &self.corrupt);
        }
        if self.saved.exists() {
            let _ = fs::rename(&self.saved, &self.original);
        }
    }
}
fn object_names(p: &Plan) -> BTreeSet<PathBuf> {
    let root = p.sender_wallet().join("indexed-objects-v2/objects");
    checked(fs::read_dir(&root), "COMPONENT_OBJECT_CENSUS")
        .map(|entry| {
            let path = checked(entry, "COMPONENT_OBJECT_CENSUS").path();
            let metadata = checked(fs::symlink_metadata(&path), "COMPONENT_OBJECT_CENSUS");
            need(
                metadata.is_file() && !metadata.file_type().is_symlink(),
                "COMPONENT_OBJECT_CENSUS_TYPE",
            );
            path
        })
        .collect()
}
fn authority_negatives(p: &Plan, g: &ApplicationGenesis, candidates: &[PathBuf]) {
    let baseline = snapshot(p, g, "before-authority-negatives");
    let root = p.sender_wallet().join("indexed-objects-v2/objects");
    let selected = {
        let store = p.store(g);
        checked(
            checked(store.joint_head(), "COMPONENT_NEGATIVE_HEAD").selected_backup_objects(),
            "COMPONENT_SELECTED_OBJECTS",
        )
    };
    let mut foreign = p.context(g);
    foreign.network[0] ^= 1;
    need(
        OpenedJointHead::open(&p.sender_keyring(), &root, foreign, p.wallet_id()).is_err(),
        "COMPONENT_WRONG_CONTEXT_ACCEPTED",
    );
    let target = root.join(hex::encode(selected[0].0));
    canonical(&target);
    let guard = MissingObject {
        original: target.clone(),
        saved: p.evidence_directory.join("missing-authoritative-original"),
        corrupt: p.evidence_directory.join("corrupt-authoritative-retained"),
    };
    checked(
        fs::rename(&target, &guard.saved),
        "COMPONENT_REMOVE_AUTHORITY_RECORD",
    );
    need(
        p.store_result(g).is_err(),
        "COMPONENT_MISSING_AUTHORITY_ACCEPTED",
    );
    let mut raw = checked(fs::read(&guard.saved), "COMPONENT_CORRUPTION_INPUT");
    need(!raw.is_empty(), "COMPONENT_CORRUPTION_BOUND");
    raw[0] ^= 1;
    write600(&target, &raw);
    checked(
        fs::set_permissions(
            &target,
            checked(fs::metadata(&guard.saved), "COMPONENT_CORRUPT_METADATA").permissions(),
        ),
        "COMPONENT_CORRUPT_METADATA",
    );
    need(
        p.store_result(g).is_err(),
        "COMPONENT_CORRUPT_AUTHORITY_ACCEPTED",
    );
    drop(guard);
    // Select only a newly written publication object that is genuinely reached
    // by the authoritative child's retained record. The store itself must still
    // open: this separates missing private history from a missing manifest.
    let child: Id = checked(
        read600(&p.evidence_directory.join("child-id"), 32).try_into(),
        "COMPONENT_CHILD_ID",
    );
    let excluded = selected
        .iter()
        .map(|(hash, _)| root.join(hex::encode(hash)))
        .collect::<BTreeSet<_>>();
    need(candidates.len() <= 256, "COMPONENT_RECORD_NEGATIVE_BOUNDED");
    let mut found = false;
    for (index, candidate) in candidates.iter().enumerate() {
        if excluded.contains(candidate) {
            continue;
        }
        let guard = MissingObject {
            original: candidate.clone(),
            saved: p
                .evidence_directory
                .join(format!("record-probe-{index}-original")),
            corrupt: p
                .evidence_directory
                .join(format!("record-probe-{index}-corrupt")),
        };
        checked(
            fs::rename(candidate, &guard.saved),
            "COMPONENT_RECORD_NEGATIVE_RENAME",
        );
        let missing = match p.store_result(g) {
            Ok(mut store) => {
                let failed = store.operation(&child).is_err();
                if failed {
                    need(
                        store.audit().is_err(),
                        "COMPONENT_MISSING_SELECTED_HISTORY_AUDIT_ACCEPTED",
                    );
                }
                failed
            }
            Err(_) => false,
        };
        if missing {
            let mut corrupt = checked(fs::read(&guard.saved), "COMPONENT_RECORD_CORRUPT_INPUT");
            need(!corrupt.is_empty(), "COMPONENT_RECORD_CORRUPT_BOUND");
            corrupt[0] ^= 1;
            write600(candidate, &corrupt);
            checked(
                fs::set_permissions(
                    candidate,
                    checked(fs::metadata(&guard.saved), "COMPONENT_RECORD_MODE").permissions(),
                ),
                "COMPONENT_RECORD_MODE",
            );
            match p.store_result(g) {
                Ok(mut store) => need(
                    store.operation(&child).is_err() && store.audit().is_err(),
                    "COMPONENT_CORRUPT_SELECTED_HISTORY_ACCEPTED",
                ),
                Err(_) => {}
            }
            write600(
                &p.evidence_directory
                    .join("selected-child-record-negative.json"),
                &checked(
                    serde_json::to_vec(
                        &json!({"store_open_with_missing_record":true,"authenticated_child_record_read":"REFUSED","complete_private_audit":"REFUSED","corrupt_child_record":"REFUSED","ciphertext_path":candidate,"protected_head_changed":false}),
                    ),
                    "COMPONENT_RECORD_NEGATIVE_RECEIPT",
                ),
            );
            found = true;
        }
        drop(guard);
        if found {
            break;
        }
    }
    need(
        found,
        "COMPONENT_AUTHORITATIVE_CHILD_RECORD_NEGATIVE_NOT_REACHED",
    );
    let restored = snapshot(p, g, "after-authority-negatives");
    same(&baseline, &restored);
    write600(&p.evidence_directory.join("authority-negatives.json"),b"{\"foreign_context\":\"REFUSED\",\"missing_authoritative_object\":\"REFUSED\",\"corrupt_authoritative_object\":\"REFUSED\",\"intact_restored_authority\":\"USABLE\",\"selected_head_rewound\":false}\n");
}

#[test]
#[ignore = "explicit pinned authenticated offline component fixture; production proofs/private persistence and eight actual process SIGKILLs; never starts validators"]
fn authenticated_offline_child_crashes_and_replay() {
    let p = Plan::load();
    new_dir(&p.evidence_directory);
    let g = Arc::new(p.genesis());
    initialize_batch_one(&p, &g);
    let (fvk, _, address, initial_seed) = pristine_current(&p, &g);
    compare(&p, &g);
    let full = checked(
        VerifiedReplay::replay(
            &g,
            &p.native_observer.path,
            &p.engine_genesis.path,
            &p.history_cache,
            p.height,
        ),
        "COMPONENT_INDEPENDENT_FULL_REFERENCE",
    );
    need(
        full.native_tip() == id(&p.native_tip_sha256)
            && full.ledger().state_hash() == id(&p.state_hash_hex),
        "COMPONENT_REFERENCE_SAME_AUTHENTICATED_PREFIX",
    );
    {
        let (mut wallet, mut view) = p.wallet(&g);
        checked(
            wallet.store.configure_small_admission_for_test(),
            "COMPONENT_SMALL_CAPACITY",
        );
        checked(wallet.refresh_view(&mut view), "COMPONENT_SMALL_VIEW");
        let request = checked(
            PaymentRequest::from_address(&address, &view.context().network, 100),
            "COMPONENT_ORIGINAL100",
        );
        let selected = checked(
            wallet.select_payment(&mut view, ORIGINAL_REQUEST, &request),
            "COMPONENT_ORIGINAL_SELECTION",
        );
        drop(view);
        let proof = match checked(
            wallet.reserve_selected(selected),
            "COMPONENT_ORIGINAL_RESERVATION",
        ) {
            ReservedSend::Proof(proof) => proof,
            _ => panic!("COMPONENT_ORIGINAL_NEW_PROOF"),
        };
        let proof = checked(proof.prove(&g.crypto()), "COMPONENT_ORIGINAL_GENUINE_PROOF");
        drop(wallet);
        let (mut wallet, mut view) = p.wallet(&g);
        let proof = checked(
            wallet.check_proof(&g.crypto(), &mut view, proof),
            "COMPONENT_ORIGINAL_PROOF_RECHECK",
        );
        drop(view);
        let original = checked(
            wallet.publish_checked(proof),
            "COMPONENT_ORIGINAL_DURABLE_OUTBOX",
        );
        write600(&p.evidence_directory.join("original-id"), original.tx_id());
        write600(
            &p.evidence_directory.join("original-bytes"),
            original.bytes(),
        );
    }
    let original = Zeroizing::new(read600(
        &p.evidence_directory.join("original-bytes"),
        cec_crypto::PAYMENT_BYTES as u64,
    ));
    {
        let mut backend = p.backend(g.clone());
        execute(&mut backend, TypedRuntimeCommand::Pause);
        execute(
            &mut backend,
            TypedRuntimeCommand::Policy {
                policy: RuntimePolicy {
                    version: 1,
                    enabled: true,
                    max_candidates_per_root: 1,
                    max_fee_per_root: 1,
                    aggregate_fee_limit: 1,
                    max_active_roots: 1,
                    scope: Some(RecoveryScope::SelectedOriginals(vec![hex::encode(
                        p.original(),
                    )])),
                },
            },
        );
        execute(
            &mut backend,
            TypedRuntimeCommand::Recover {
                command_id: hex::encode(p.child_local(&g)),
                original_tx_id_hex: hex::encode(p.original()),
            },
        );
    }
    let baseline = snapshot(&p, &g, "original-queued-child");
    need(
        baseline.metadata["seed"] == json!(*initial_seed),
        "COMPONENT_PRIVATE_SEED_PRESERVED",
    );
    validate_private(
        &p,
        &g,
        &full,
        &fvk,
        &baseline,
        0,
        &original,
        &address,
        None,
        &baseline.metadata,
        false,
        false,
    );
    let old_cursor = {
        let mut store = p.store(&g);
        checked(
            store.child_component_oracle_page(None, 1),
            "COMPONENT_STALE_CURSOR_CAPTURE",
        )
        .next
    };
    need(old_cursor.is_some(), "COMPONENT_CURSOR_TEST_NOT_COVERED");
    for boundary in ["object", "manifest", "head"] {
        let mode = format!("reserve-{boundary}");
        let before = snapshot(&p, &g, &format!("before-{mode}"));
        crash(&p, &mode);
        let after = snapshot(&p, &g, &format!("after-{mode}"));
        let phase = u8::from(boundary == "head");
        if phase == 0 {
            same(&before, &after);
        } else {
            need(
                after.generation > before.generation && after.selected != before.selected,
                "COMPONENT_RESERVE_SELECTED_GENERATION",
            );
        }
        let (mut wallet, mut view) = p.wallet(&g);
        need(
            if phase == 0 {
                matches!(
                    checked(
                        wallet.command_status(&p.child_request(&g)),
                        "COMPONENT_RESERVE_STATUS"
                    ),
                    CommandStatus::Unknown
                )
            } else {
                matches!(
                    checked(
                        wallet.command_status(&p.child_request(&g)),
                        "COMPONENT_RESERVE_STATUS"
                    ),
                    CommandStatus::Reserved
                )
            },
            "COMPONENT_RESERVE_RESTART_USABLE",
        );
        need(
            checked(
                view.applied(&p.original()),
                "COMPONENT_PUBLIC_ORIGINAL_ABSENCE",
            )
            .is_none(),
            "COMPONENT_UNSUBMITTED_ORIGINAL_EFFECT",
        );
        drop(view);
        drop(wallet);
        compare(&p, &g);
        validate_private(
            &p,
            &g,
            &full,
            &fvk,
            &after,
            phase,
            &original,
            &address,
            None,
            &baseline.metadata,
            false,
            false,
        );
        let reopen = snapshot(&p, &g, &format!("reopened-{mode}"));
        same(&after, &reopen);
    }
    {
        let mut store = p.store(&g);
        need(
            store
                .child_component_oracle_page(old_cursor.as_ref(), 1)
                .is_err(),
            "COMPONENT_STALE_GENERATION_CURSOR_ACCEPTED",
        );
        checked(
            store.child_component_oracle_page(None, 1),
            "COMPONENT_CURRENT_GENERATION_CURSOR_REFUSED",
        );
    }
    let mut child_record_candidates = Vec::new();
    for boundary in ["object", "manifest", "head"] {
        let objects_before = object_names(&p);
        let mode = format!("publish-{boundary}");
        crash(&p, &mode);
        let after = snapshot(&p, &g, &format!("after-{mode}"));
        if boundary == "head" {
            child_record_candidates = object_names(&p)
                .difference(&objects_before)
                .cloned()
                .collect();
        }
        let (mut wallet, mut view) = p.wallet(&g);
        let phase = if boundary == "head" { 2 } else { 1 };
        let child = if phase == 2 {
            let child = checked(
                wallet.selected_outbox(&g.crypto(), &mut view, p.child_request(&g)),
                "COMPONENT_SELECTED_CHILD_OUTBOX",
            );
            write600(&p.evidence_directory.join("child-id"), child.tx_id());
            write600(&p.evidence_directory.join("child-bytes"), child.bytes());
            Some(Zeroizing::new(child.bytes().to_vec()))
        } else {
            need(
                matches!(
                    checked(
                        wallet.command_status(&p.child_request(&g)),
                        "COMPONENT_PUBLICATION_STATUS"
                    ),
                    CommandStatus::Reserved
                ),
                "COMPONENT_UNSELECTED_CHILD_AUTHORITY",
            );
            None
        };
        drop(view);
        drop(wallet);
        compare(&p, &g);
        validate_private(
            &p,
            &g,
            &full,
            &fvk,
            &after,
            phase,
            &original,
            &address,
            child.as_deref().map(|x| x.as_slice()),
            &baseline.metadata,
            true,
            false,
        );
        let basis = read600(
            &p.evidence_directory.join(format!("{mode}-selection-basis")),
            4096,
        );
        need(
            (p.selected() == basis) == (phase != 2),
            "COMPONENT_PUBLICATION_ANCHOR_GENERATION",
        );
        let reopened = snapshot(&p, &g, &format!("reopened-{mode}"));
        same(&after, &reopened);
    }
    let child = Zeroizing::new(read600(
        &p.evidence_directory.join("child-bytes"),
        cec_crypto::PAYMENT_BYTES as u64,
    ));
    let before_reconcile = snapshot(&p, &g, "before-runtime-reconciliation");
    {
        let mut backend = p.backend(g.clone());
        let end = deadline();
        loop {
            need(Instant::now() < end, "COMPONENT_RECONCILIATION_DEADLINE");
            need(
                checked(
                    backend.select_work(Pool::Proof),
                    "COMPONENT_PRODUCTION_RECONCILE",
                )
                .is_none(),
                "COMPONENT_RECONCILIATION_ISSUED_NEW_PROOF",
            );
            let (wallet, _) = backend.protected_fixture_wallet_view();
            let raw = checked(
                wallet.runtime_record(&row_key(b"command/", &p.child_request(&g))),
                "COMPONENT_RECONCILIATION_ROW",
            );
            let row: serde_json::Value = checked(
                serde_json::from_slice(&checked(
                    raw.ok_or(()),
                    "COMPONENT_RECONCILIATION_ROW_MISSING",
                )),
                "COMPONENT_RECONCILIATION_ROW_CODEC",
            );
            if row["stage"] == "outbox" {
                need(
                    row["tx"] == json!(cec_crypto::transaction_id(&child)),
                    "COMPONENT_RECONCILIATION_CHILD_IDENTITY",
                );
                break;
            }
            thread::sleep(Duration::from_millis(20));
        }
    }
    let selected = snapshot(&p, &g, "selected-before-transport");
    same_financial(&before_reconcile, &selected);
    need(
        selected.generation > before_reconcile.generation
            && selected.selected != before_reconcile.selected,
        "COMPONENT_RECONCILIATION_REAL_GENERATION",
    );
    validate_private(
        &p,
        &g,
        &full,
        &fvk,
        &selected,
        2,
        &original,
        &address,
        Some(&child),
        &baseline.metadata,
        true,
        true,
    );
    write600(&p.evidence_directory.join("runtime-reconciliation.json"),b"{\"production_reconciliation\":true,\"durable_scheduler_stage_before\":\"reserved\",\"durable_scheduler_stage_after\":\"outbox\",\"private_generation_advance\":true,\"new_proof_issued\":false,\"financial_state_changed\":false}\n");
    for mode in ["before-submit", "submit-response-lost"] {
        simulated_transport(&p, &g, mode, &child);
        let after = snapshot(&p, &g, &format!("after-{mode}"));
        same_financial(&selected, &after);
        same(&saved_snapshot(&p, &format!("{mode}-precall")), &after);
        validate_private(
            &p,
            &g,
            &full,
            &fvk,
            &after,
            2,
            &original,
            &address,
            Some(&child),
            &baseline.metadata,
            true,
            true,
        );
        compare(&p, &g);
    }
    {
        let (mut wallet, mut view) = p.wallet(&g);
        let retry = checked(
            wallet.selected_outbox(&g.crypto(), &mut view, p.child_request(&g)),
            "COMPONENT_FINAL_RETRY",
        );
        need(
            retry.bytes() == child.as_slice(),
            "COMPONENT_ACKNOWLEDGED_CHILD_CHANGED",
        );
        need(
            wallet
                .selected_outbox(&g.crypto(), &mut view, ORIGINAL_REQUEST)
                .is_err(),
            "COMPONENT_ANCESTOR_SECOND_AUTHORIZATION",
        );
        need(
            wallet
                .select_recovery(&g.crypto(), &mut view, [0x63; 32], p.original())
                .is_err(),
            "COMPONENT_SECOND_CHILD_AUTHORIZATION",
        );
    }
    authority_negatives(&p, &g, &child_record_candidates);
    let final_state = snapshot(&p, &g, "final-original-state");
    same_financial(&selected, &final_state);
    same(
        &saved_snapshot(&p, "submit-response-lost-precall"),
        &final_state,
    );
    write600(
        &p.evidence_directory.join("result.json"),
        &checked(
            serde_json::to_vec(
                &json!({"schema":"cec-llwr-offline-child-component-result-v1","status":"PASS","signed_height":3,"full_reference":"genuine independent VerifiedReplay","incremental_batch_heights":[1,2,3],"actual_sigkill_boundaries":["reserve-object","reserve-manifest","reserve-head","publish-object","publish-manifest","publish-head","before-submit","submit-response-lost"],"actual_signal":libc::SIGKILL,"reaped":8,"intact_original_state_restart":"USABLE","full_private_index_enumerated":true,"private_notes_witnesses_and_history":"PASS","complete_private_reopen_equivalence":"PASS","policy_scope_and_one_candidate_fee_reservation":"PASS","pending_recovery_output":100,"fee_reserved":1,"committed_fees_collected":0,"simulated_transport":true,"native_delivery":"NOT_RUN","consensus_finality":"NOT_RUN","committed_child_invalidation_and_partial_survivor_cases":"NOT_RUN","private_writable_clones":0,"native_initializations":0,"native_continuations":0}),
            ),
            "COMPONENT_SAFE_RESULT",
        ),
    );
}

#[test]
#[ignore = "parent-owned authenticated offline process-death fixture only; never invoke directly"]
fn authenticated_offline_child_process() {
    let p = Plan::load();
    let mode = checked(std::env::var(MODE_ENV), "COMPONENT_PARENT_MODE_REQUIRED");
    need(
        [
            "reserve-object",
            "reserve-manifest",
            "reserve-head",
            "publish-object",
            "publish-manifest",
            "publish-head",
            "before-submit",
            "submit-response-lost",
        ]
        .contains(&mode.as_str()),
        "COMPONENT_MODE_REFUSED",
    );
    let fd: i32 = checked(
        checked(
            std::env::var(RECEIPT_ENV),
            "COMPONENT_PARENT_RECEIPT_REQUIRED",
        )
        .parse(),
        "COMPONENT_RECEIPT_FD",
    );
    need(fd >= 3, "COMPONENT_RECEIPT_FD");
    let mut writer = unsafe { File::from_raw_fd(fd) };
    let info = checked(writer.metadata(), "COMPONENT_RECEIPT_METADATA");
    need(
        info.mode() & libc::S_IFMT == libc::S_IFIFO && info.uid() == unsafe { libc::geteuid() },
        "COMPONENT_OWNED_RECEIPT_PIPE",
    );
    let flags = unsafe { libc::fcntl(fd, libc::F_GETFD) };
    need(
        flags >= 0 && unsafe { libc::fcntl(fd, libc::F_SETFD, flags | libc::FD_CLOEXEC) } == 0,
        "COMPONENT_RECEIPT_CLOEXEC",
    );
    let g = Arc::new(p.genesis());
    let child = p.child_request(&g);
    if mode == "before-submit" || mode == "submit-response-lost" {
        let endpoint: std::net::SocketAddr = checked(
            checked(
                std::env::var("CEC_LLWR_CHILD_COMPONENT_TRANSPORT"),
                "COMPONENT_TRANSPORT_PARENT_REQUIRED",
            )
            .parse(),
            "COMPONENT_TRANSPORT_ENDPOINT",
        );
        need(
            endpoint.ip().is_loopback() && endpoint.port() != 0,
            "COMPONENT_TRANSPORT_LOOPBACK",
        );
        let mut backend = p.backend_at(g.clone(), Some(endpoint));
        let end = deadline();
        let mut unexecuted_sync_jobs = 0u32;
        let job = loop {
            need(
                Instant::now() < end,
                "COMPONENT_OUTBOX_NETWORK_SELECTION_DEADLINE",
            );
            if let Some(work) = checked(
                backend.select_work(Pool::Network),
                "COMPONENT_PRODUCTION_NETWORK_SELECTION",
            ) {
                match work {
                    WorkJob::Network { ticket, job } => match &job {
                        NativeNetworkJob::Outbox {
                            tx,
                            bytes,
                            recovery,
                            submit,
                            address,
                            ..
                        } => {
                            let expected_id: Id = checked(
                                read600(&p.evidence_directory.join("child-id"), 32).try_into(),
                                "COMPONENT_PRODUCTION_CHILD_ID",
                            );
                            need(
                                ticket.id == child
                                    && *recovery
                                    && *submit
                                    && *address == endpoint
                                    && *tx == expected_id
                                    && bytes.as_slice()
                                        == read600(
                                            &p.evidence_directory.join("child-bytes"),
                                            cec_crypto::PAYMENT_BYTES as u64,
                                        ),
                                "COMPONENT_PRODUCTION_JOB_EXACT_CHILD_BYTES",
                            );
                            break job;
                        }
                        NativeNetworkJob::Sync { .. } => {
                            unexecuted_sync_jobs += 1;
                            need(
                                unexecuted_sync_jobs <= 1,
                                "COMPONENT_UNEXPECTED_SYNC_SELECTIONS",
                            );
                        }
                        _ => panic!("COMPONENT_UNEXPECTED_NETWORK_WORK"),
                    },
                    _ => panic!("COMPONENT_UNEXPECTED_PROOF_WORK"),
                }
            }
            thread::sleep(Duration::from_millis(10));
        };
        let (wallet, _) = backend.protected_fixture_wallet_view();
        let before = snapshot_owned(&p, &mut wallet.store, &format!("{mode}-precall"));
        need(
            before
                .rows
                .get(&row_key(b"p/index/runtime/command/", &child))
                .is_some_and(|row| row["stage"] == "outbox" && row["charged"] == true),
            "COMPONENT_PRODUCTION_PRECALL_AUTHORITY",
        );
        write600(
            &p.evidence_directory.join(format!("{mode}-selection.json")),
            &checked(
                serde_json::to_vec(
                    &json!({"production_outbox_selected":true,"sync_jobs_selected_but_not_executed":unexecuted_sync_jobs,"sync_workers_executed":0,"generation":before.generation,"same_authorized_child":true}),
                ),
                "COMPONENT_NETWORK_SELECTION_RECEIPT",
            ),
        );
        if mode == "before-submit" {
            checked(
                writer.write_all(b"LLWR_CHILD_AUTHORITY_BEFORE_SUBMIT\n"),
                "COMPONENT_BEFORE_SUBMIT_MARKER",
            );
            unsafe {
                libc::kill(libc::getpid(), libc::SIGKILL);
            }
            panic!("COMPONENT_SIGKILL_FAILED");
        }
        checked(
            writer.write_all(b"LLWR_PRODUCTION_SUBMIT_INVOCATION_PENDING\n"),
            "COMPONENT_PRODUCTION_SUBMIT_MARKER",
        );
        let _ = RuntimeBackend::network(job);
        panic!("COMPONENT_PENDING_HTTP_SIGKILL_NOT_REACHED");
    }
    IndexedStore::set_crash_receipt(writer);
    let point = if mode.ends_with("object") {
        Failpoint::KillObjectDurable
    } else if mode.ends_with("manifest") {
        Failpoint::KillManifestDurable
    } else {
        Failpoint::KillHeadDurable
    };
    if mode.starts_with("reserve-") {
        let (mut wallet, mut view) = p.wallet(&g);
        let selected = checked(
            wallet.select_recovery(&g.crypto(), &mut view, child, p.original()),
            "COMPONENT_NATIVE_RECOVERY_SELECTION",
        );
        drop(view);
        wallet.fail_once(point);
        let _ = checked(
            wallet.reserve_selected(selected),
            "COMPONENT_CRASH_RESERVATION",
        );
    } else {
        let mut backend = p.backend(g.clone());
        execute(&mut backend, TypedRuntimeCommand::Resume);
        let end = deadline();
        let (ticket, job) = loop {
            need(Instant::now() < end, "COMPONENT_PROOF_SELECTION_DEADLINE");
            if let Some(work) = checked(
                backend.select_work(Pool::Proof),
                "COMPONENT_PRODUCTION_PROOF_SELECTION",
            ) {
                match work {
                    WorkJob::Proof { ticket, job } => {
                        need(ticket.id == child, "COMPONENT_OTHER_CHILD_AUTHORIZATION");
                        break (ticket, job);
                    }
                    _ => panic!("COMPONENT_UNEXPECTED_NETWORK_WORK"),
                }
            }
            thread::sleep(Duration::from_millis(20));
        };
        let proof = checked(
            RuntimeBackend::prove(job),
            "COMPONENT_PRODUCTION_RECOVERY_PROOF",
        );
        let receipt = create600(&p.evidence_directory.join(format!("{mode}-selection-basis")));
        backend
            .protected_fixture_wallet_view()
            .0
            .fail_next_operation_selection(child, point, Some(receipt));
        let _ = checked(
            backend.apply_result(ticket, WorkerResult::Proof(Ok(proof))),
            "COMPONENT_PRODUCTION_PUBLICATION",
        );
    }
    panic!("COMPONENT_REAL_CRASH_BOUNDARY_NOT_REACHED");
}

#[path = "runtime_t13_survivor_offline_tests.rs"]
mod t13_survivor;
