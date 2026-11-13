//! Genuine core composition. Legacy public inputs are COMPONENT DATA; the S07
//! mode independently verifies a fresh scripted signed history with the pinned observer.
#[path = "../../cec-abci/src/s07_fixture.rs"]
mod signed_fixture;
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Roster, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    BlockContext, ConsensusTime, InitializationTrust, Ledger, NativeBlockInput, NativePower,
    paged_state::{PagedLedger, PublicPaymentRow},
};
use cec_nam::{
    dpos::{self, Witness},
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis},
    genesis_partition as gp,
    note::{self, FieldBytes, NATIVE},
    operation::{Candidate, Kind},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use cec_store::{
    DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig, WriterResourceLimits,
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use signed_fixture::{BlockRequest as SignedBlockRequest, Driver as SignedDriver};
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

/// Narrow fresh-component selection. A consumed selection is never a resume API.
pub(super) fn select_b05_f1_root(purpose: &str) -> PathBuf {
    let worktree = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap();
    let selections = worktree.join(".local/dpos-b05-f1");
    if !selections.exists() {
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&selections)
            .unwrap();
        std::fs::File::open(selections.parent().unwrap())
            .unwrap()
            .sync_all()
            .unwrap();
    }
    check_b05_private_directory(&selections);
    let root = match purpose {
        "timing" => {
            let parent = worktree.join(".local/dpos-b05/offline-timing");
            check_b05_private_directory(&parent);
            let mut nonce = [0; 16];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut nonce);
            parent.join(format!("joined-{}", hex::encode(nonce)))
        }
        "timely-owner" => selections.join("offline-timely-owner"),
        _ => panic!("unknown F1 component purpose"),
    };
    assert!(!root.exists());
    let selection = serde_json::json!({"schema":"cec-b05-f1-component-selection-v1",
        "purpose":purpose,"root":root,"independent_fresh_context":true,
        "saved_seeds_are_not_restart_authority":true});
    retain_b05_private(
        &selections.join(format!("{purpose}-selection.json")),
        &serde_json::to_vec_pretty(&selection).unwrap(),
    );
    std::fs::DirBuilder::new()
        .mode(0o700)
        .create(&root)
        .unwrap();
    std::fs::File::open(root.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    retain_b05_private(
        &root.join("f1-selection.json"),
        &serde_json::to_vec(&selection).unwrap(),
    );
    root
}

fn check_b05_private_directory(path: &Path) {
    let metadata = std::fs::symlink_metadata(path).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    // Neither a private leaf nor any of its ancestors may redirect custody.
    for ancestor in path.ancestors() {
        assert!(
            !std::fs::symlink_metadata(ancestor)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
}

/// Existing create-new private-file pattern, including parent durability and
/// byte readback. Never prints retained values or overwrites a prior intent.
pub(super) fn retain_b05_private(path: &Path, bytes: &[u8]) {
    let parent = path.parent().unwrap();
    check_b05_private_directory(parent);
    let mut file = std::fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    std::fs::File::open(parent).unwrap().sync_all().unwrap();
    assert_eq!(
        std::fs::metadata(path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    // Boolean comparison keeps secret bytes out of panic diagnostics.
    assert!(std::fs::read(path).unwrap() == bytes);
}

fn retain_b05_signing_key(root: &Path, name: &str, key: &SigningKey) {
    let path = root.join(name);
    retain_b05_private(&path, &key.to_bytes());
    let saved: [u8; 32] = std::fs::read(path).unwrap().as_slice().try_into().unwrap();
    assert_eq!(
        SigningKey::from_bytes(&saved).verifying_key(),
        key.verifying_key()
    );
}

const PUBLIC_RAW_CAP: usize = 32 * 1024 * 1024;
const PUBLIC_JSON_CAP: usize = 48 * 1024 * 1024;
const PUBLIC_FILE_CAP: usize = 20_000;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentPublicClosure {
    version: u8,
    descriptor: String,
    genesis: String,
    pins: [[u8; 32]; 4],
    head: String,
    state_hashes: BTreeMap<u64, [u8; 32]>,
    files: BTreeMap<String, String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    signed: Option<SignedPublicClosure>,
}

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct SignedPublicClosure {
    genesis_sha: [u8; 32],
    files: BTreeMap<String, String>,
}

struct SignedState {
    driver: Option<SignedDriver>,
    genesis: ApplicationGenesis,
    replay: Option<VerifiedReplay>,
    helper: PathBuf,
    public_root: PathBuf,
    financial_height: u64,
    current_application: Option<CurrentApplication>,
}

/// B05 uses the ordinary current application over the original writer, while
/// the independent signed replay still owns its own verification boundary.
struct CurrentApplication {
    genesis: Arc<ApplicationGenesis>,
    engine: PathBuf,
    rpc: signed_fixture::PublicRpc,
}

/// Selects genuine scripted misconduct; it supplies no verified Rust authority.
/// The selected heights are checked against the retained signed canonical history.
pub(super) struct SignedEvidence<'a> {
    pub case: &'a str,
    pub reference_height: u64,
    pub conflicting_height: u64,
    pub duplicate_consensus: Option<[u8; 32]>,
}

fn extend_signed_history(
    prior: Option<&VerifiedReplay>,
    genesis: &ApplicationGenesis,
    helper: &Path,
    root: &Path,
    height: u64,
) -> VerifiedReplay {
    let deadline = Instant::now() + Duration::from_secs(120);
    if let Some(prior) = prior {
        #[cfg(feature = "local-fault-tests")]
        return prior
            .qualification_extend_until(
                genesis,
                helper,
                &root.join("engine-genesis.json"),
                &root.join("blocks"),
                height,
                deadline,
            )
            .unwrap();
        #[cfg(not(feature = "local-fault-tests"))]
        {
            let _ = prior;
            panic!("S07 incremental component requires local-fault-tests");
        }
    }
    VerifiedReplay::replay_until(
        genesis,
        helper,
        &root.join("engine-genesis.json"),
        &root.join("blocks"),
        height,
        deadline,
    )
    .unwrap()
}

fn context_from_answer(
    height: u64,
    seconds: u64,
    nanos: u32,
    answer: &serde_json::Value,
) -> BlockContext {
    BlockContext {
        height,
        time: Some(ConsensusTime {
            seconds: i64::try_from(seconds).unwrap(),
            nanos,
        }),
        engine_hash: Some(
            hex::decode(answer["block_hash_hex"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap(),
        ),
    }
}

fn public_page_name(relative: &str) -> bool {
    let parts = relative.split('/').collect::<Vec<_>>();
    let hash = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    match parts.as_slice() {
        ["orchard", file] => file.strip_suffix(".tree").is_some_and(hash),
        [namespace, "objects", file] => {
            cec_ledger::paged_state::PagedStateDescriptor::index_names().contains(namespace)
                && hash(file)
        }
        _ => false,
    }
}

fn public_page_directory(relative: &str) -> bool {
    let parts = relative.split('/').collect::<Vec<_>>();
    match parts.as_slice() {
        ["orchard"] => true,
        [namespace] | [namespace, "objects"] => {
            cec_ledger::paged_state::PagedStateDescriptor::index_names().contains(namespace)
        }
        _ => false,
    }
}

fn read_public_file(path: &Path) -> crate::Result<Vec<u8>> {
    use crate::WalletError;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file() || metadata.len() > PUBLIC_RAW_CAP as u64 {
        return Err(WalletError::Limit);
    }
    let mut bytes = Vec::new();
    file.take(PUBLIC_RAW_CAP as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    if bytes.len() > PUBLIC_RAW_CAP {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}

fn collect_public_pages(root: &Path) -> crate::Result<BTreeMap<String, Vec<u8>>> {
    use crate::WalletError;
    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    while let Some(directory) = pending.pop() {
        if !std::fs::symlink_metadata(&directory)
            .map_err(|_| WalletError::Io)?
            .file_type()
            .is_dir()
        {
            return Err(WalletError::Artifact);
        }
        for entry in std::fs::read_dir(&directory).map_err(|_| WalletError::Io)? {
            let entry = entry.map_err(|_| WalletError::Io)?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .map_err(|_| WalletError::Artifact)?
                .to_str()
                .ok_or(WalletError::Artifact)?;
            let kind = entry.file_type().map_err(|_| WalletError::Io)?;
            if kind.is_dir() && public_page_directory(relative) {
                pending.push(path);
            } else if kind.is_file() && public_page_name(relative) {
                let bytes = read_public_file(&path)?;
                total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
                if total > PUBLIC_RAW_CAP || files.len() >= PUBLIC_FILE_CAP {
                    return Err(WalletError::Limit);
                }
                files.insert(relative.to_owned(), bytes);
            } else if kind.is_file() && {
                // PageStore publication remnants are unselected scratch, not
                // content-addressed dependencies. Preserve them at the source.
                let parts = relative.split('/').collect::<Vec<_>>();
                match parts.as_slice() {
                    [namespace, "objects", name]
                        if cec_ledger::paged_state::PagedStateDescriptor::index_names()
                            .contains(namespace) =>
                    {
                        name.strip_prefix(".publication-").is_some_and(|suffix| {
                            let numbers = suffix.split('-').collect::<Vec<_>>();
                            numbers.len() == 3
                                && numbers
                                    .iter()
                                    .all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                        })
                    }
                    _ => false,
                }
            } {
                continue;
            } else {
                return Err(WalletError::Artifact);
            }
        }
    }
    Ok(files)
}

/// Exact public signed dependency set. Native keys, CEC writer identities and
/// private journals are deliberately outside this inventory.
fn signed_public_files(root: &Path, height: u64) -> crate::Result<BTreeMap<String, Vec<u8>>> {
    use crate::WalletError;
    if height == 0 || height > 64 {
        return Err(WalletError::Limit);
    }
    for directory in [root.to_path_buf(), root.join("blocks")] {
        if !std::fs::symlink_metadata(directory)
            .map_err(|_| WalletError::Io)?
            .file_type()
            .is_dir()
        {
            return Err(WalletError::Artifact);
        }
    }
    let mut expected = std::collections::BTreeSet::new();
    for h in 1..=height {
        expected.insert(format!("block-{h}.json"));
        expected.insert(format!("commit-{h}.json"));
    }
    for h in 1..=height + 1 {
        expected.insert(format!("validators-{h}.json"));
    }
    let actual = std::fs::read_dir(root.join("blocks"))
        .map_err(|_| WalletError::Io)?
        .map(|entry| {
            entry.map_err(|_| WalletError::Io).and_then(|entry| {
                entry
                    .file_name()
                    .into_string()
                    .map_err(|_| WalletError::Artifact)
            })
        })
        .collect::<crate::Result<std::collections::BTreeSet<_>>>()?;
    if actual != expected {
        return Err(WalletError::History);
    }
    let mut files = BTreeMap::new();
    files.insert(
        "engine-genesis.json".to_owned(),
        read_public_file(&root.join("engine-genesis.json"))?,
    );
    let mut total = files.values().map(Vec::len).sum::<usize>();
    for name in expected {
        let path = format!("blocks/{name}");
        let bytes = read_public_file(&root.join(&path))?;
        total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
        if total > PUBLIC_RAW_CAP {
            return Err(WalletError::Limit);
        }
        files.insert(path, bytes);
    }
    Ok(files)
}

#[derive(Clone, Copy)]
enum AdminMode {
    None,
    Retire,
    Rotate,
    EmergencyRemove,
    RotationRemoval,
    AuthorityContinuity,
}
pub(super) struct Core {
    pub ledger: Ledger,
    pub initial: Ledger,
    pub pages: PagedLedger,
    pub writers: Vec<DurableWriter>,
    pub proofs: dpos::Artifacts,
    pub proof_count: usize,
    pub own_pool: [u8; 32],
    pub foreign_pool: [u8; 32],
    crypto: NativeCrypto,
    initial_backing: BTreeMap<[u8; 32], dpos::Units>,
    root: std::path::PathBuf,
    journal: Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>,
    pub state_hashes: BTreeMap<u64, [u8; 32]>,
    signed: Option<SignedState>,
    rotation_successor: Option<SigningKey>,
    operator_admins: BTreeMap<[u8; 32], SigningKey>,
}

pub(super) fn field(n: u64) -> FieldBytes {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(b).unwrap()
}
fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(note::owner(secret.field()).unwrap())
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn vote(result: VoteOutcome) -> Vote {
    match result {
        VoteOutcome::Vote(v) => v.vote,
        other => panic!("guarded vote required: {other:?}"),
    }
}
fn certificate(l: &Ledger, r: &Roster, phase: Phase, votes: &[Vote]) -> Certificate {
    Certificate::collect(&l.context(), r, phase, votes[0].tx, votes).unwrap()
}

/// Roster keys retain all original descriptor slots. Only positive-power slots
/// may sign at the selected cut; a retained historical key is not active duty.
fn active_writer(roster: &Roster, writer: &DurableWriter) -> bool {
    let key = writer.public_key().unwrap();
    roster
        .keys()
        .enumerate()
        .any(|(i, member)| member == key && roster.power(i as u32) > 0)
}
fn active_writer_count(roster: &Roster) -> usize {
    roster
        .keys()
        .enumerate()
        .filter(|(i, _)| roster.power(*i as u32) > 0)
        .count()
}

impl Core {
    /// Real protected owner initialization from this component's independently
    /// authenticated genesis and signed public inputs. This never converts the
    /// fixture's public replay into a private authority capability.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn protected_owner(
        &self,
        root: &Path,
        seed: [u8; 32],
    ) -> (
        crate::wallet_v2::WalletV2,
        cec_abci::incremental::VerifiedIncremental,
    ) {
        self.protected_owner_at(root, seed, self.ledger.height())
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn protected_owner_at(
        &self,
        root: &Path,
        seed: [u8; 32],
        height: u64,
    ) -> (
        crate::wallet_v2::WalletV2,
        cec_abci::incremental::VerifiedIncremental,
    ) {
        assert!(height <= self.ledger.height());
        let signed = self.signed.as_ref().expect("signed component");
        let engine = signed.public_root.join("engine-genesis.json");
        let blocks = signed.public_root.join("blocks");
        let pages = root.join("public-pages");
        crate::pndr_import_history::create_fresh_local_network_until(
            &root.join("wallet"),
            &root.join("keyring"),
            zeroize::Zeroizing::new(seed),
            &signed.genesis,
            &crate::pndr_import_history::HistoryPaths {
                helper: &signed.helper,
                engine_genesis: &engine,
                blocks: &blocks,
                pages: &pages,
            },
            height,
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap()
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn advance_protected_owner(
        &self,
        root: &Path,
        wallet: &mut crate::wallet_v2::WalletV2,
    ) -> cec_abci::incremental::VerifiedIncremental {
        let signed = self.signed.as_ref().expect("signed component");
        crate::pndr_import_history::advance_until(
            wallet,
            &signed.genesis,
            &crate::pndr_import_history::HistoryPaths {
                helper: &signed.helper,
                engine_genesis: &signed.public_root.join("engine-genesis.json"),
                blocks: &signed.public_root.join("blocks"),
                pages: &root.join("public-pages"),
            },
            self.ledger.height(),
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap()
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn reopen_protected_owner(
        &self,
        root: &Path,
    ) -> (
        crate::wallet_v2::WalletV2,
        cec_abci::incremental::VerifiedIncremental,
    ) {
        let signed = self.signed.as_ref().expect("signed component");
        crate::pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &signed.genesis,
            &root.join("public-pages"),
        )
        .unwrap()
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn signed_genesis(&self) -> &ApplicationGenesis {
        &self.signed.as_ref().expect("signed component").genesis
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn restore_protected_owner(
        &self,
        root: &Path,
        wallet: &crate::wallet_v2::WalletV2,
    ) -> cec_abci::incremental::VerifiedIncremental {
        cec_abci::incremental::VerifiedIncremental::restore(
            self.signed_genesis(),
            wallet.store.joint_head().unwrap(),
            &root.join("public-pages"),
        )
        .unwrap()
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn reopen_published_owner(
        &self,
        root: &Path,
        identity: cec_core::Id,
        authority: Arc<cec_abci::pndr_publication::Authority>,
    ) -> (
        crate::wallet_v2::WalletV2,
        cec_abci::incremental::VerifiedIncremental,
    ) {
        let signed = self.signed.as_ref().unwrap();
        crate::pndr_import_history::reopen_publication_with_history(
            &root.join("wallet/indexed-objects-v2"),
            &root.join("keyring"),
            identity,
            &signed.genesis,
            &crate::pndr_import_history::HistoryPaths {
                helper: &signed.helper,
                engine_genesis: &signed.public_root.join("engine-genesis.json"),
                blocks: &signed.public_root.join("blocks"),
                pages: &root.join("public-pages"),
            },
            authority,
        )
        .unwrap()
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn verify_guarded_owner(
        &self,
        guarded: super::pndr_recovery::GuardedJointRecovery,
        destination: &Path,
    ) -> super::pndr_recovery::HistoryBoundJointRecovery {
        let signed = self.signed.as_ref().unwrap();
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(destination)
            .unwrap();
        // All monetary history comes from the archive's complete source closure.
        // Genesis and the verifier are independently selected; no source cache,
        // wallet or private opening is available to this importer.
        guarded
            .verify_history(
                &signed.genesis,
                &destination.join("public"),
                &signed.helper,
                &signed.public_root.join("engine-genesis.json"),
                &destination.join("no-external-blocks"),
                Arc::new(std::sync::atomic::AtomicBool::new(false)),
                Instant::now() + Duration::from_secs(120),
            )
            .unwrap()
    }

    pub fn new(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(
            root, own, foreign, false, false, false, false, false, false, None,
        )
    }
    pub fn new_delegation(root: &Path, own: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, own, operator, true, false, false, false, false, false, None,
        )
    }
    pub fn new_reserve(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, false, false, false, false, None,
        )
    }
    pub fn new_inactive(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, true, false, false, false, None,
        )
    }
    pub fn new_move(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, false, true, false, false, None,
        )
    }
    pub fn new_funded(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(
            root, own, foreign, false, false, false, false, true, false, None,
        )
    }
    pub fn new_entry(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(
            root, own, foreign, false, false, false, false, true, true, None,
        )
    }
    /// Fresh S07 component: old delegated principal, a separate liquid owner,
    /// and four solvent operators. No prior native signing state is reused.
    pub fn new_s07(root: &Path, old: FieldBytes, later: FieldBytes, operator: FieldBytes) -> Self {
        assert!(
            cfg!(feature = "local-fault-tests"),
            "S07 requires local-fault-tests"
        );
        assert!(old != later && old != operator && later != operator);
        Self::new_mode(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
        )
    }
    /// P3 uses a genuinely minority source (110m / 410m initial power).
    /// P2's retained constructor and financial sizing remain unchanged.
    pub fn new_s07_p3(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        assert!(cfg!(feature = "local-fault-tests"));
        assert!(old != later && old != operator && later != operator);
        Self::new_mode_with_s07_principal(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            10_000_000,
            100_000_000,
        )
    }
    /// Current B03 authority/history, independently funded P10 owner lineage.
    /// No old instance, custody, or native campaign authority is reused.
    pub fn new_b05(root: &Path, old: FieldBytes, later: FieldBytes, operator: FieldBytes) -> Self {
        assert!(cfg!(feature = "local-fault-tests"));
        assert!(old != later && old != operator && later != operator);
        Self::new_mode_with_admin(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            10_000_000,
            100_000_000,
            AdminMode::AuthorityContinuity,
        )
    }
    /// P4 isolates reward redistribution from a dominant removed source to
    /// small surviving pools. These are genuine genesis funding parameters.
    pub fn new_s07_p4(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        assert!(cfg!(feature = "local-fault-tests"));
        assert!(old != later && old != operator && later != operator);
        Self::new_mode_with_s07_principal(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1_000_000_000_000,
            6,
        )
    }
    /// P4 follow-on: tiny initial pools, with the existing liquid PublicRecipient
    /// allocation funding a later entry and fee. No allocation/lock rule changes.
    pub fn new_s07_p4_fee(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        assert!(cfg!(feature = "local-fault-tests"));
        assert!(old != later && old != operator && later != operator);
        Self::new_mode_with_s07_principal(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1,
            6,
        )
    }
    fn new_mode(
        root: &Path,
        own: FieldBytes,
        foreign: FieldBytes,
        delegation: bool,
        reserve: bool,
        inactive: bool,
        move_mode: bool,
        fee_funding: bool,
        entry: bool,
        s07: Option<FieldBytes>,
    ) -> Self {
        Self::new_mode_with_s07_principal(
            root,
            own,
            foreign,
            delegation,
            reserve,
            inactive,
            move_mode,
            fee_funding,
            entry,
            s07,
            1_200_000_000,
            100_000_000,
        )
    }
    fn new_mode_with_s07_principal(
        root: &Path,
        own: FieldBytes,
        foreign: FieldBytes,
        delegation: bool,
        reserve: bool,
        inactive: bool,
        move_mode: bool,
        fee_funding: bool,
        entry: bool,
        s07: Option<FieldBytes>,
        s07_principal: u64,
        s07_self_bond: u64,
    ) -> Self {
        Self::new_mode_with_admin(
            root,
            own,
            foreign,
            delegation,
            reserve,
            inactive,
            move_mode,
            fee_funding,
            entry,
            s07,
            s07_principal,
            s07_self_bond,
            AdminMode::None,
        )
    }
    /// Same specialized signed fixture and clocks, fresh identities and format.
    pub fn new_s08(root: &Path, old: FieldBytes, later: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode_with_admin(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1,
            100_000_000,
            AdminMode::Retire,
        )
    }
    pub fn new_s08_rotation(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        Self::new_mode_with_admin(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1,
            100_000_000,
            AdminMode::Rotate,
        )
    }
    pub fn new_s08_rotation_removal(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        Self::new_mode_with_admin(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1,
            100_000_000,
            AdminMode::RotationRemoval,
        )
    }
    pub fn new_s08_emergency_removal(
        root: &Path,
        old: FieldBytes,
        later: FieldBytes,
        operator: FieldBytes,
    ) -> Self {
        Self::new_mode_with_admin(
            root,
            old,
            operator,
            true,
            true,
            false,
            true,
            false,
            false,
            Some(later),
            1,
            100_000_000,
            AdminMode::EmergencyRemove,
        )
    }
    fn new_mode_with_admin(
        root: &Path,
        own: FieldBytes,
        foreign: FieldBytes,
        delegation: bool,
        reserve: bool,
        inactive: bool,
        move_mode: bool,
        fee_funding: bool,
        entry: bool,
        s07: Option<FieldBytes>,
        s07_principal: u64,
        s07_self_bond: u64,
        admin: AdminMode,
    ) -> Self {
        let authority_continuity = matches!(admin, AdminMode::AuthorityContinuity);
        if authority_continuity {
            check_b05_private_directory(root);
            // The caller independently selected these financial owners. Save
            // every allocation owner before genesis owner proofs or signatures.
            for (name, secret) in [
                ("delegation-owner", own),
                ("operator-financial-owner", foreign),
                ("liquid-owner", s07.unwrap()),
                ("fixture-remainder-owner", field(44)),
            ] {
                retain_b05_private(&root.join(format!("{name}.field")), &secret.bytes());
                let saved = FieldBytes::new(
                    std::fs::read(root.join(format!("{name}.field")))
                        .unwrap()
                        .as_slice()
                        .try_into()
                        .unwrap(),
                )
                .unwrap();
                assert!(owner(saved) == owner(secret));
            }
        }
        let retirement = matches!(admin, AdminMode::Retire);
        let combined = matches!(admin, AdminMode::RotationRemoval);
        let rotation = matches!(admin, AdminMode::Rotate | AdminMode::RotationRemoval);
        let emergency_removal = matches!(admin, AdminMode::EmergencyRemove);
        let rotation_successor = if rotation {
            let mut seed = [0; 32];
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut seed);
            let key = SigningKey::from_bytes(&seed);
            let mut file = std::fs::OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(root.join("successor-consensus.key"))
                .unwrap();
            file.write_all(&seed).unwrap();
            file.sync_all().unwrap();
            Some(key)
        } else {
            None
        };
        let identities = (0..4)
            .map(|i| ProvisionedIdentity::provision(&config(root, i).identity).unwrap())
            .collect::<Vec<_>>();
        let public = identities
            .iter()
            .map(ProvisionedIdentity::public_key)
            .collect::<Vec<_>>();
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let policy = ResourcePolicy {
            weights: ResourceUsage {
                public_bytes: 1,
                decode_items: 1,
                monetary_proofs: 1,
                auth_signatures: 1,
                state_queries: 1,
                nullifier_writes: 1,
                output_appends: 1,
            },
            max_public_bytes: 1_048_576,
            max_work: 2_000_000,
        };
        let mut finalizer_seed = [41; 32];
        if reserve || fee_funding {
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut finalizer_seed);
        }
        let finalizer = SigningKey::from_bytes(&finalizer_seed);
        if authority_continuity {
            retain_b05_signing_key(root, "genesis-finalizer.key", &finalizer);
        }
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: finalizer.verifying_key().to_bytes(),
        }
        .encode()
        .unwrap();
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let registry = supply::encode_registry(&native, &[]).unwrap();
        // Ordinary fixtures fully self-bond these allocations. The funded-fee
        // case leaves CEC30 liquid from the same conserved partition.
        let own_amount = if s07.is_some() {
            s07_principal
        } else if entry {
            1_200_030_000
        } else if fee_funding {
            1_200_000_030
        } else if inactive {
            300
        } else if reserve && !move_mode {
            2
        } else {
            1_200_000_000
        };
        let foreign_amount = if inactive {
            100
        } else if reserve && !move_mode {
            4
        } else if delegation {
            400_000_000
        } else {
            100_000_000
        };
        let mut allocations = vec![
            Allocation {
                asset: NATIVE,
                ordinal: 0,
                amount: own_amount,
                owner: owner(own),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 1,
                amount: foreign_amount,
                owner: owner(foreign),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 2,
                amount: 150 * gp::TRILLION - own_amount - foreign_amount,
                owner: owner(s07.unwrap_or_else(|| field(44))),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 3,
                amount: 50 * gp::TRILLION,
                owner: owner(field(44)),
            },
        ];
        if retirement {
            allocations[2].amount -= 10;
            allocations.push(Allocation {
                asset: NATIVE,
                ordinal: 4,
                amount: 10,
                owner: owner(s07.expect("S08 liquid fixture owner")),
            });
        }
        let allocation_bytes = supply::encode_allocations(&allocations).unwrap();
        let input = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocation_bytes,
        };
        let unpartitioned =
            genesis::build(&input, artifacts.identity(), policy.id().unwrap()).unwrap();
        let trust = genesis::Trust {
            artifact: genesis::artifact_identity(&unpartitioned),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let ordinary = Genesis::authenticate(&unpartitioned, &trust).unwrap();
        let mut plan = gp::Plan {
            config: gp::Config {
                network: [9; 32],
                campaign: [181; 32],
                rules: [182; 32],
                cutoff_policy: [183; 32],
                finalizer: finalizer.verifying_key().to_bytes(),
                protocol_self_bond_minimum: 1,
                schedule: gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
                classes: vec![
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PeerLync,
                ],
            },
            registrations: vec![],
            instructions: vec![],
            finalizer_signature: [0; 64],
        };
        if retirement {
            plan.config
                .classes
                .push(gp::AllocationClass::PublicRecipient);
        }
        let rc = plan
            .registration_context(
                ordinary.allocations(),
                artifacts.identity(),
                policy.id().unwrap(),
            )
            .unwrap();
        let mut order = (0..if inactive { 5u8 } else { 4u8 })
            .map(|i| {
                let mut admin_seed = [111 + i; 32];
                let mut consensus_seed = [121 + i; 32];
                if reserve || fee_funding {
                    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut admin_seed);
                    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut consensus_seed);
                }
                let admin = SigningKey::from_bytes(&admin_seed);
                let consensus = SigningKey::from_bytes(&consensus_seed);
                (
                    gp::stable_pool_id([9; 32], admin.verifying_key().to_bytes()),
                    admin,
                    consensus,
                )
            })
            .collect::<Vec<_>>();
        order.sort_by_key(|(pool, _, _)| *pool);
        if authority_continuity {
            for (pool, admin, consensus) in &order {
                retain_b05_signing_key(
                    root,
                    &format!("operator-admin-{}.key", hex::encode(pool)),
                    admin,
                );
                retain_b05_signing_key(
                    root,
                    &format!(
                        "native-consensus-{}.key",
                        hex::encode(consensus.verifying_key().to_bytes())
                    ),
                    consensus,
                );
            }
            // Provisioned financial identities already use their protected
            // create/fsync path; read the pristine custody back before use.
            for identity in &identities {
                let saved = ProvisionedIdentity::open_unbound(identity.directory()).unwrap();
                assert_eq!(saved.public_key(), identity.public_key());
            }
        }
        // Fixture roles use stable sorted slots, independently of commission.
        let own_pool = order[1].0;
        let foreign_pool = order[2].0;
        let native_signers = if s07.is_some() {
            order
                .iter()
                .map(|(_, _, key)| key.clone())
                .collect::<Vec<_>>()
        } else {
            vec![]
        };
        let operator_admins = if retirement || rotation || emergency_removal || authority_continuity
        {
            order
                .iter()
                .map(|(pool, admin, _)| {
                    let path = root.join(format!(
                        "{}-{}.key",
                        if rotation || emergency_removal || authority_continuity {
                            "operator-admin"
                        } else {
                            "retirement-admin"
                        },
                        hex::encode(pool)
                    ));
                    if !authority_continuity {
                        let mut file = std::fs::OpenOptions::new()
                            .write(true)
                            .create_new(true)
                            .mode(0o600)
                            .open(path)
                            .unwrap();
                        file.write_all(&admin.to_bytes()).unwrap();
                        file.sync_all().unwrap();
                    }
                    (*pool, admin.clone())
                })
                .collect()
        } else {
            BTreeMap::new()
        };
        for (rank, (_, operator, consensus)) in order.into_iter().enumerate() {
            let paused = inactive && rank == 1;
            let rate = if s07.is_some() && rank == 1 {
                // Keep S07 input selection independent of unknown future
                // commission-origin hashes; destination commission stays priced.
                0
            } else if reserve && rank == 1 {
                333_333
            } else {
                [0, 250_000, 500_000, 1_000_000][rank % 4]
            };
            let registration = gp::Registration {
                pool: gp::stable_pool_id([9; 32], operator.verifying_key().to_bytes()),
                operator: operator.verifying_key().to_bytes(),
                consensus: consensus.verifying_key().to_bytes(),
                financial_owner: owner(if inactive && !paused {
                    field(44)
                } else if delegation || rank == 2 {
                    foreign
                } else {
                    own
                }),
                initial_commission: rate,
                commission: rate,
                maximum_commission: rate,
                self_bond_minimum: 1,
                metadata: "Core component pool".into(),
                sequence: 0,
                paused,
                retired: false,
            };
            plan.registrations.push(gp::SignedRegistration {
                admin_signature: operator
                    .sign(&registration.admin_message(rc).unwrap())
                    .to_bytes(),
                consensus_pop: consensus
                    .sign(&registration.pop_message(rc).unwrap())
                    .to_bytes(),
                registration,
            });
        }
        plan.registrations.sort_by_key(|r| r.registration.pool);
        let ic = plan
            .instruction_context(
                ordinary.allocations(),
                artifacts.identity(),
                policy.id().unwrap(),
            )
            .unwrap();
        let owners = gp::OwnerArtifacts::derive().unwrap();
        let funding = if inactive {
            vec![(0, own), (1, foreign), (2, field(44))]
        } else {
            vec![(0, own), (1, foreign)]
        };
        for (ordinal, secret) in funding {
            let instruction = gp::Instruction {
                allocation: gp::AllocationKey {
                    asset: NATIVE,
                    ordinal,
                },
                revision: 1,
                legs: if delegation && ordinal == 0 {
                    vec![gp::Leg {
                        pool: own_pool,
                        amount: own_amount,
                        role: gp::Role::Delegation,
                    }]
                } else {
                    plan.registrations
                        .iter()
                        .filter(|r| r.registration.financial_owner == owner(secret))
                        .map(|r| gp::Leg {
                            pool: r.registration.pool,
                            amount: if inactive && r.registration.paused {
                                foreign_amount
                            } else if reserve && !move_mode {
                                1
                            } else if !delegation && r.registration.pool == own_pool {
                                1_000_000_000
                            } else if s07.is_some() {
                                s07_self_bond
                            } else {
                                100_000_000
                            },
                            role: gp::Role::SelfBond,
                        })
                        .collect()
                },
            };
            plan.instructions.push(gp::SignedInstruction {
                evidence: owners
                    .prove(secret.field(), instruction.message(ic).unwrap())
                    .unwrap(),
                instruction,
            });
        }
        plan.finalizer_signature = finalizer
            .sign(
                &plan
                    .manifest_message(
                        ordinary.allocations(),
                        artifacts.identity(),
                        policy.id().unwrap(),
                    )
                    .unwrap(),
            )
            .to_bytes();
        let bytes = genesis::build_partitioned(
            &input,
            artifacts.identity(),
            policy.id().unwrap(),
            &plan.encode().unwrap(),
        )
        .unwrap();
        let trust = genesis::Trust {
            artifact: genesis::artifact_identity(&bytes),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let g = Genesis::authenticate(&bytes, &trust).unwrap();
        let roster = g.partition().pools().iter().filter(|p| p.selected).zip(&public).enumerate().map(|(i, (p, key))| serde_json::json!({ "cec_public_key_hex":hex::encode(key), "comet_public_key_hex":hex::encode(p.registration.consensus), "transport_peer_id":Keypair::ed25519_from_bytes([131 + i as u8; 32]).unwrap().public().to_peer_id().to_string() })).collect::<Vec<_>>();
        let descriptor = cj::encode(&serde_json::json!({
            "schema_version":if authority_continuity {"cec-network-dpos-b03-authority-continuity-local-v1"} else if combined {"cec-network-dpos-s08-rotation-removal-core-v1"} else if emergency_removal {"cec-network-dpos-s08-emergency-removal-core-v1"} else if rotation {"cec-network-dpos-s08-rotation-core-v1"} else if retirement {"cec-network-dpos-s08-retirement-core-v1"} else if s07.is_some() {"cec-network-dpos-s07-core-v1"} else if entry {"cec-network-dpos-s06-entry-core-v1"} else {"cec-network-dpos-s05-p8-core-v1"}, "genesis_artifact":hex::encode(trust.artifact), "profile_id":hex::encode(artifacts.identity()), "roster":roster,
            "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
            "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()},
            "staking":{"initial_height":1,"protocol_minimum":1,"trust_seconds":if delegation {432000}else{5},"evidence_seconds":if delegation {518400}else{6},"unbonding_seconds":if delegation {604800}else{7},"local_profile_hex":hex::encode(if authority_continuity {cec_ledger::staking::authority_continuity_profile()} else if combined {cec_ledger::staking::rotation_removal_profile()} else if emergency_removal {cec_ledger::staking::emergency_removal_profile()} else if rotation {cec_ledger::staking::rotation_profile()} else if retirement {cec_ledger::staking::s08_profile()} else if s07.is_some() {cec_ledger::staking::s07_profile()} else if entry {cec_ledger::staking::funded_entry_core_profile()} else {cec_ledger::staking::reserve_core_profile()})}
        })).unwrap();
        let trust = InitializationTrust {
            genesis: trust,
            descriptor: cec_ledger::descriptor_digest(&descriptor),
        };
        if delegation || fee_funding {
            std::fs::write(root.join("descriptor.json"), &descriptor).unwrap();
            std::fs::write(root.join("genesis.bin"), &bytes).unwrap();
            std::fs::write(
                root.join("pins.json"),
                serde_json::to_vec(&[
                    trust.genesis.artifact,
                    trust.genesis.proof,
                    trust.genesis.policy,
                    trust.descriptor,
                ])
                .unwrap(),
            )
            .unwrap();
        }
        if authority_continuity {
            for pool in g.partition().pools() {
                let registration = &pool.registration;
                for (filename, expected) in [
                    (
                        format!("operator-admin-{}.key", hex::encode(registration.pool)),
                        registration.operator,
                    ),
                    (
                        format!(
                            "native-consensus-{}.key",
                            hex::encode(registration.consensus)
                        ),
                        registration.consensus,
                    ),
                ] {
                    let seed: [u8; 32] = std::fs::read(root.join(filename))
                        .unwrap()
                        .as_slice()
                        .try_into()
                        .unwrap();
                    assert_eq!(
                        SigningKey::from_bytes(&seed).verifying_key().to_bytes(),
                        expected
                    );
                }
            }
            retain_b05_private(&root.join("custody-public-binding.json"), &serde_json::to_vec_pretty(
                &serde_json::json!({"descriptor_sha256": hex::encode(trust.descriptor),
                    "genesis_artifact":hex::encode(trust.genesis.artifact),
                    "profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
                    "financial_roster":public.iter().map(hex::encode).collect::<Vec<_>>(),
                    "consensus_roster":g.partition().pools().iter().map(|p|hex::encode(p.registration.consensus)).collect::<Vec<_>>(),
                    "seeds_are_not_private_signing_history":true})).unwrap());
        }
        let crypto = NativeCrypto::new();
        let make_ledger = || {
            Ledger::initialize_nam(&crypto, artifacts.clone(), &descriptor, &bytes, &trust).unwrap()
        };
        let unbound = make_ledger();
        let (ledger, signed) = if s07.is_some() {
            assert_eq!(unbound.staking().unwrap().config().epoch_blocks(), 5);
            assert!(!unbound.descriptor().network_admission_allowed());
            let helper =
                PathBuf::from(std::env::var("CEC_S07_OBSERVER").expect("pinned S07 observer"));
            let binary = PathBuf::from(
                std::env::var("CEC_S07_FIXTURE_BIN").expect("fresh S07 test fixture"),
            );
            let public_root = root.join("signed-public");
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&public_root)
                .unwrap();
            let app = EngineAppState {
                network_descriptor: descriptor.clone(),
                nam_genesis: bytes.clone(),
                config_hash: unbound.context().config,
            };
            let powers = unbound.staking().unwrap().authority_at(1).unwrap();
            let validators = native_signers.iter().map(|key| serde_json::json!({
                "seed_hex": hex::encode(key.to_bytes()),
                "power": powers.iter().find(|p| p.consensus == key.verifying_key().to_bytes()).unwrap().power,
            })).collect::<Vec<_>>();
            let mut driver = if authority_continuity {
                SignedDriver::with_retained_timeout(&binary, &public_root, Duration::from_secs(600))
            } else {
                SignedDriver::with_timeout(&binary, &public_root, Duration::from_secs(1200))
            };
            let mut init_request = serde_json::json!({"op":"init", "chain_id":unbound.chain_id(), "app_state_hex":hex::encode(app.encode().unwrap()), "app_hash_hex":hex::encode(unbound.state_hash()), "validators":validators});
            if let Some(key) = &rotation_successor {
                init_request["successor_seed_hex"] = serde_json::json!(hex::encode(key.to_bytes()));
            }
            // Keep fresh B05 test custody before handing it to the process.
            // This does not reconstruct the lost original timing attempt.
            if rotation || emergency_removal {
                for old in &native_signers {
                    let mut file = std::fs::OpenOptions::new()
                        .create_new(true)
                        .write(true)
                        .mode(0o600)
                        .open(root.join(format!(
                            "native-consensus-{}.key",
                            hex::encode(old.verifying_key().to_bytes())
                        )))
                        .unwrap();
                    file.write_all(&old.to_bytes()).unwrap();
                    file.sync_all().unwrap();
                }
            }
            let init = driver.call(init_request);
            if let Some(key) = &rotation_successor {
                assert_eq!(
                    init["successor_public_key_hex"],
                    hex::encode(key.verifying_key().to_bytes())
                );
            }
            drop(native_signers);
            let engine_sha = hex::decode(init["genesis_sha256"].as_str().unwrap())
                .unwrap()
                .try_into()
                .unwrap();
            let load = if authority_continuity {
                ApplicationGenesis::load_authority_continuity_component
            } else if combined {
                ApplicationGenesis::load_rotation_removal_component
            } else if emergency_removal {
                ApplicationGenesis::load_emergency_removal_component
            } else if rotation {
                ApplicationGenesis::load_rotation_component
            } else if retirement {
                ApplicationGenesis::load_s08_component
            } else {
                ApplicationGenesis::load_s07_component
            };
            let genesis = load(
                &helper,
                &public_root.join("engine-genesis.json"),
                &public_root.join("blocks"),
                engine_sha,
                unbound.context().config,
                artifacts.clone(),
                &trust,
            )
            .unwrap();
            let current_application = if authority_continuity {
                // Projection paths follow the ordinary node engine layout.
                let engine_root = root.join("application-engine");
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&engine_root)
                    .unwrap();
                let directory = engine_root.join("config");
                std::fs::DirBuilder::new()
                    .mode(0o700)
                    .create(&directory)
                    .unwrap();
                let engine = directory.join("genesis.json");
                std::fs::copy(public_root.join("engine-genesis.json"), &engine).unwrap();
                let rpc = signed_fixture::PublicRpc::new(public_root.join("blocks"));
                let application_genesis = ApplicationGenesis::load_authority_continuity(
                    &helper,
                    &engine,
                    &rpc.url(),
                    engine_sha,
                    unbound.context().config,
                    artifacts.clone(),
                    &trust,
                )
                .unwrap();
                assert_eq!(
                    application_genesis.ledger().state_hash(),
                    genesis.ledger().state_hash()
                );
                Some(CurrentApplication {
                    genesis: Arc::new(application_genesis),
                    engine,
                    rpc,
                })
            } else {
                None
            };
            (
                genesis.ledger().clone(),
                Some(SignedState {
                    driver: Some(driver),
                    genesis,
                    replay: None,
                    helper,
                    public_root,
                    financial_height: 1,
                    current_application,
                }),
            )
        } else {
            (unbound, None)
        };
        let initial_backing = ledger
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|p| {
                (
                    p,
                    ledger
                        .staking()
                        .unwrap()
                        .diagnostics_for(p)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        let pages = PagedLedger::import_genesis(&root.join("pages"), &ledger).unwrap();
        let writer_initial = signed
            .as_ref()
            .and_then(|signed| signed.current_application.as_ref())
            .map_or_else(
                || ledger.clone(),
                |current| current.genesis.ledger().clone(),
            );
        let writers = identities
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                DurableWriter::create_nam_with_limits(
                    config(root, i),
                    id,
                    writer_initial.clone(),
                    WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        if s07.is_some() {
            eprintln!(
                "S07 initial_state_bound_bytes={} reserved_journal_bytes={}",
                ledger.staking().unwrap().maximum_encoded_bytes().unwrap(),
                writers[0]
                    .financial_handover_status()
                    .unwrap()
                    .reserved_journal_bytes
            );
        }
        Self {
            initial: ledger.clone(),
            ledger,
            pages,
            writers,
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 0,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal: vec![],
            state_hashes: BTreeMap::new(),
            signed,
            operator_admins,
            rotation_successor,
        }
    }
    /// Observe only the completed S07 33-block component. Replay the public
    /// signed closure into fresh pages; never open a writer or signing driver.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_retained(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 33, 33)
    }
    /// Reuse only the public prefix of the failed P4 component, including the
    /// retained E12 signed input. No signer, writer or private owner is opened.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_p4_obstruction(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 11, 12)
    }
    /// Finish P10 public verification after a collector failure, preserving its
    /// completed financial history. Never open a signer, owner or writer store.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_p10(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 11, 12)
    }
    /// P12's saved F11 cut and signed H12, read from public files only.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_p12(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 11, 12)
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn signed_replay(&self) -> &VerifiedReplay {
        self.signed
            .as_ref()
            .expect("signed component")
            .replay
            .as_ref()
            .unwrap()
    }
    /// Observe the completed QN01 financial component without reopening any
    /// validator writer or producing another signature, proof or payment.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_qn01(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 15, 15)
    }
    /// Observe the failed sender-join prefix, without opening any signer.
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_qn01_sender_prefix(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 5, 5)
    }
    #[cfg(feature = "local-fault-tests")]
    pub fn observe_s07_qn01_sender_confirmation(source: &Path, root: &Path) -> Self {
        Self::observe_s07_prefix(source, root, 7, 7)
    }
    #[cfg(feature = "local-fault-tests")]
    fn observe_s07_prefix(source: &Path, root: &Path, height: u64, files_height: u64) -> Self {
        use sha2::{Digest, Sha256};
        assert!(matches!(
            (height, files_height),
            (33, 33) | (11, 12) | (15, 15) | (5, 5) | (7, 7) | (7, 8) | (12, 13)
        ));
        for name in ["descriptor.json", "genesis.bin", "pins.json"] {
            std::fs::write(
                root.join(name),
                read_public_file(&source.join(name)).unwrap(),
            )
            .unwrap();
        }
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&read_public_file(&root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").expect("pinned S07 observer"));
        let public_root = source.join("signed-public");
        let files = signed_public_files(&public_root, files_height).unwrap();
        let engine_sha = Sha256::digest(&files["engine-genesis.json"]).into();
        let crypto = NativeCrypto::new();
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let unbound = Ledger::initialize_nam(
            &crypto,
            artifacts.clone(),
            &read_public_file(&root.join("descriptor.json")).unwrap(),
            &read_public_file(&root.join("genesis.bin")).unwrap(),
            &trust,
        )
        .unwrap();
        assert!(unbound.descriptor().dpos_s07_core());
        let load = if unbound.descriptor().dpos_authority_continuity() {
            ApplicationGenesis::load_authority_continuity_component
        } else if unbound
            .descriptor()
            .staking_config()
            .is_some_and(|c| c.rotation_removal())
        {
            ApplicationGenesis::load_rotation_removal_component
        } else if unbound
            .descriptor()
            .staking_config()
            .is_some_and(|c| c.emergency_removal())
        {
            ApplicationGenesis::load_emergency_removal_component
        } else if unbound
            .descriptor()
            .staking_config()
            .is_some_and(|c| c.rotation())
        {
            ApplicationGenesis::load_rotation_component
        } else if unbound
            .descriptor()
            .staking_config()
            .is_some_and(|c| c.retirement())
        {
            ApplicationGenesis::load_s08_component
        } else {
            ApplicationGenesis::load_s07_component
        };
        let genesis = load(
            &helper,
            &public_root.join("engine-genesis.json"),
            &public_root.join("blocks"),
            engine_sha,
            unbound.context().config,
            artifacts,
            &trust,
        )
        .unwrap();
        let initial = genesis.ledger().clone();
        let replay = VerifiedReplay::replay_until(
            &genesis,
            &helper,
            &public_root.join("engine-genesis.json"),
            &public_root.join("blocks"),
            height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        let ledger = replay.ledger().clone();
        assert_eq!(ledger.height(), height);
        let mut pages = PagedLedger::import_genesis(&root.join("pages"), &initial).unwrap();
        let mut state_hashes = BTreeMap::new();
        for block in replay.blocks() {
            let raw: serde_json::Value =
                serde_json::from_slice(&files[&format!("blocks/block-{}.json", block.height)])
                    .unwrap();
            let entries = raw["block"]["data"]["txs"]
                .as_array()
                .map(|rows| {
                    rows.iter()
                        .map(|row| cec_api::decode(row.as_str().unwrap(), 512 * 1024).unwrap())
                        .collect::<Vec<_>>()
                })
                .unwrap_or_default();
            let context = BlockContext {
                height: block.height,
                time: block.consensus_time,
                engine_hash: Some(block.block_hash),
            };
            let native = ledger
                .staking()
                .unwrap()
                .finalized_native_input(block.height)
                .unwrap();
            let prepared = pages
                .prepare_with_native_context(&crypto, context, &entries, &native)
                .unwrap();
            assert_eq!(prepared.state_hash(), block.state_hash);
            pages.activate(&prepared).unwrap();
            state_hashes.insert(block.height, block.state_hash);
        }
        assert_eq!(pages.state_hash(), ledger.state_hash());
        assert_eq!(
            pages.staking().unwrap().encode().unwrap(),
            ledger.staking().unwrap().encode().unwrap()
        );
        let pools = initial.descriptor().nam_genesis().partition().pools();
        let own_pool = initial
            .descriptor()
            .nam_genesis()
            .partition()
            .entitlements()
            .iter()
            .find(|entitlement| entitlement.role == gp::Role::Delegation)
            .unwrap()
            .pool;
        let foreign_pool = pools
            .iter()
            .find(|pool| pool.registration.commission == 500_000)
            .unwrap()
            .registration
            .pool;
        let initial_backing = initial
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|pool| {
                (
                    pool,
                    initial
                        .staking()
                        .unwrap()
                        .diagnostics_for(pool)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        Self {
            ledger,
            initial,
            pages,
            writers: vec![],
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 0,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal: vec![],
            state_hashes,
            rotation_successor: None,
            operator_admins: BTreeMap::new(),
            signed: Some(SignedState {
                current_application: None,
                driver: None,
                genesis,
                replay: Some(replay),
                helper,
                public_root,
                financial_height: 1,
            }),
        }
    }
    /// Exact selected F1 timing H2 continuation. The worker first reconciles
    /// all original duties; reopening the same guarded stores preserves their
    /// private signing histories. No constructor or genesis signing runs here.
    pub fn resume_b05_f1_timing_h2(root: &Path) -> Self {
        Self::resume_b05_f1_timing(root, 2)
    }
    pub fn resume_b05_f1_timing_h6(root: &Path) -> Self {
        Self::resume_b05_f1_timing(root, 6)
    }
    fn resume_b05_f1_timing(root: &Path, retained_height: u64) -> Self {
        assert!(matches!(retained_height, 2 | 6));
        use sha2::{Digest, Sha256};
        check_b05_private_directory(root);
        let selection: serde_json::Value = serde_json::from_slice(
            &std::fs::read(
                Path::new(env!("CARGO_MANIFEST_DIR"))
                    .join("../../.local/dpos-b05-f1/timing-selection.json"),
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(selection["purpose"], "timing");
        assert_eq!(Path::new(selection["root"].as_str().unwrap()), root);
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&std::fs::read(root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        let artifacts = Arc::new(Artifacts::derive().unwrap());
        let crypto = NativeCrypto::new();
        let unbound = Ledger::initialize_nam(
            &crypto,
            artifacts.clone(),
            &std::fs::read(root.join("descriptor.json")).unwrap(),
            &std::fs::read(root.join("genesis.bin")).unwrap(),
            &trust,
        )
        .unwrap();
        assert!(unbound.descriptor().dpos_authority_continuity());
        let helper = PathBuf::from(std::env::var("CEC_S07_OBSERVER").unwrap());
        let worker = PathBuf::from(std::env::var("CEC_S07_FIXTURE_BIN").unwrap());
        let public_root = root.join("signed-public");
        let engine_sha: [u8; 32] =
            Sha256::digest(std::fs::read(public_root.join("engine-genesis.json")).unwrap()).into();
        let genesis = ApplicationGenesis::load_authority_continuity_component(
            &helper,
            &public_root.join("engine-genesis.json"),
            &public_root.join("blocks"),
            engine_sha,
            unbound.context().config,
            artifacts.clone(),
            &trust,
        )
        .unwrap();
        let replay = VerifiedReplay::replay_until(
            &genesis,
            &helper,
            &public_root.join("engine-genesis.json"),
            &public_root.join("blocks"),
            retained_height,
            Instant::now() + Duration::from_secs(120),
        )
        .unwrap();
        let ledger = replay.ledger().clone();
        assert_eq!(ledger.height(), retained_height);
        let tip: serde_json::Value = serde_json::from_slice(
            &std::fs::read(root.join(format!(
                "driver-decisions/{:04}-response.json",
                if retained_height == 2 { 2 } else { 8 }
            )))
            .unwrap(),
        )
        .unwrap();
        let mut driver = if retained_height == 2 {
            SignedDriver::with_retained_continuation(
                &worker,
                &public_root,
                Duration::from_secs(600),
            )
        } else {
            SignedDriver::with_retained_timing_h6(&worker, &public_root, Duration::from_secs(600))
        };
        let resume_operation = if retained_height == 2 {
            "resume_b05_f1_h2"
        } else {
            "resume_b05_f1_timing_h6"
        };
        let resumed = driver.call(serde_json::json!({"op":resume_operation,"purpose":"timing",
            "genesis_sha256":hex::encode(engine_sha),"tip_block_hash_hex":tip["block_hash_hex"]}));
        assert_eq!(resumed["op"], resume_operation);
        assert_eq!(resumed["height"], retained_height);
        assert_eq!(resumed["new_signatures"], 0);
        let engine = root.join("application-engine/config/genesis.json");
        assert!(
            std::fs::read(&engine).unwrap()
                == std::fs::read(public_root.join("engine-genesis.json")).unwrap()
        );
        let rpc = signed_fixture::PublicRpc::new(public_root.join("blocks"));
        let live_genesis = Arc::new(
            ApplicationGenesis::load_authority_continuity(
                &helper,
                &engine,
                &rpc.url(),
                engine_sha,
                unbound.context().config,
                artifacts,
                &trust,
            )
            .unwrap(),
        );
        assert!(live_genesis.ledger().evidence_rpc_matches(&rpc.url()));
        let writers = (0..4)
            .map(|i| {
                DurableWriter::open_nam_with_limits(
                    config(root, i),
                    live_genesis.ledger().clone(),
                    limits(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        let mut rows = Vec::new();
        for (index, writer) in writers.iter().enumerate() {
            let snapshot = writer.snapshot().unwrap();
            assert_eq!(snapshot.height(), retained_height);
            assert_eq!(snapshot.state_hash(), ledger.state_hash());
            assert!(!writer.status().unwrap().signing_halted);
            assert!(
                writer
                    .checkpoint_record(retained_height + 1)
                    .unwrap()
                    .is_none()
            );
            for height in 1..=retained_height {
                let record = writer.checkpoint_record(height).unwrap().unwrap();
                assert!(record.committed);
                assert_eq!(
                    record,
                    writers[0].checkpoint_record(height).unwrap().unwrap()
                );
            }
            rows.push(serde_json::json!({"writer":index,"sequence":writer.status().unwrap().durable_sequence,
                "reserve_count":writer.status().unwrap().reserve_count,"state_hash":hex::encode(snapshot.state_hash()),
                "height":snapshot.height()}));
        }
        retain_b05_private(
            &root.join(format!(
                "continuation-h{retained_height}-writer-reconciliation.json"
            )),
            &serde_json::to_vec(&rows).unwrap(),
        );
        // Public pages are a derived evaluator cache, never private authority.
        // Reconstruct them beside the preserved original pages from exact input.
        let initial = genesis.ledger().clone();
        let mut pages = PagedLedger::import_genesis(
            &root.join(if retained_height == 2 {
                "continued-public-pages"
            } else {
                "continued-public-pages-h6"
            }),
            &initial,
        )
        .unwrap();
        let mut journal = Vec::new();
        let mut state_hashes = BTreeMap::new();
        for height in 1..=retained_height {
            let record = writers[0].checkpoint_record(height).unwrap().unwrap();
            let context = BlockContext {
                height,
                time: record.time,
                engine_hash: Some(record.engine_block_hash),
            };
            let native = record.native_input.unwrap();
            let prepared = pages
                .prepare_with_native_context(&crypto, context, &record.entries, &native)
                .unwrap();
            assert_eq!(prepared.state_hash(), record.state_hash);
            pages.activate(&prepared).unwrap();
            state_hashes.insert(height, record.state_hash);
            journal.push((context, record.entries, native));
        }
        assert_eq!(pages.state_hash(), ledger.state_hash());
        let own_pool = initial
            .descriptor()
            .nam_genesis()
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.role == gp::Role::Delegation)
            .unwrap()
            .pool;
        let foreign_pool = initial
            .descriptor()
            .nam_genesis()
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.commission == 500_000)
            .unwrap()
            .registration
            .pool;
        let initial_backing = initial
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|pool| {
                (
                    pool,
                    initial
                        .staking()
                        .unwrap()
                        .diagnostics_for(pool)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        if retained_height == 6 {
            for writer in &writers {
                let status = writer.financial_handover_status().unwrap();
                assert!(status.sealed && !status.ready);
                assert_eq!(status.financial.unwrap().effective_height, 1);
                assert_eq!(status.effective.unwrap().effective_height, 7);
            }
        }
        let financial_height = writers[0]
            .financial_handover_status()
            .unwrap()
            .financial
            .unwrap()
            .effective_height;
        Self {
            ledger,
            initial,
            pages,
            writers,
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 2,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal,
            state_hashes,
            rotation_successor: None,
            operator_admins: BTreeMap::new(),
            signed: Some(SignedState {
                driver: Some(driver),
                genesis,
                replay: Some(replay),
                helper,
                public_root,
                financial_height,
                current_application: Some(CurrentApplication {
                    genesis: live_genesis,
                    engine,
                    rpc,
                }),
            }),
        }
    }
    /// Test-only continuation of the current retained two-block component.
    /// Original signed checkpoint records and all four guarded stores own the
    /// result. Rebuild only a fresh public view; never issue votes or proofs.
    pub fn reopen_retained_component(root: &Path) -> Self {
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&std::fs::read(root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        let crypto = NativeCrypto::new();
        let initial = Ledger::initialize_nam(
            &crypto,
            Arc::new(Artifacts::derive().unwrap()),
            &std::fs::read(root.join("descriptor.json")).unwrap(),
            &std::fs::read(root.join("genesis.bin")).unwrap(),
            &trust,
        )
        .expect("retained current profile/context must match; no conversion");
        let writers = (0..4)
            .map(|i| {
                DurableWriter::open_nam_with_limits(config(root, i), initial.clone(), limits())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let final_snapshot = writers[0].snapshot().unwrap();
        assert_eq!(
            final_snapshot.height(),
            2,
            "retained prepared-archive fixture cut"
        );
        for writer in &writers {
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                final_snapshot.state_hash()
            );
        }
        let mut suffix = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut suffix);
        let pages_root = root.join(format!("retained-public-pages-{}", hex::encode(suffix)));
        let mut pages = PagedLedger::import_genesis(&pages_root, &initial).unwrap();
        let mut ledger = initial.clone();
        let mut journal = Vec::new();
        let mut state_hashes = BTreeMap::new();
        for height in 1..=final_snapshot.height() {
            let record = writers[0].checkpoint_record(height).unwrap().unwrap();
            assert!(record.committed);
            assert_eq!(record.height, height);
            assert_eq!(record.previous_hash, ledger.state_hash());
            for writer in &writers {
                assert_eq!(
                    writer.checkpoint_record(height).unwrap().as_ref(),
                    Some(&record)
                );
            }
            let context = BlockContext {
                height,
                time: record.time,
                engine_hash: Some(record.engine_block_hash),
            };
            let native = record
                .native_input
                .clone()
                .expect("original native component input required");
            let checked = ledger
                .prepare_with_native_context(&crypto, context, &record.entries, &native)
                .unwrap();
            let paged = pages
                .prepare_with_native_context(&crypto, context, &record.entries, &native)
                .unwrap();
            assert_eq!(checked.input_hash(), record.input_hash);
            assert_eq!(checked.state_hash(), record.state_hash);
            assert_eq!(paged.state_hash(), record.state_hash);
            assert_eq!(paged.root(), record.root);
            ledger.activate(&checked).unwrap();
            pages.activate(&paged).unwrap();
            assert_eq!(pages.tree_size(), record.tree_size);
            state_hashes.insert(height, record.state_hash);
            journal.push((context, record.entries, native));
        }
        assert_eq!(ledger.state_hash(), final_snapshot.state_hash());
        assert_eq!(pages.state_hash(), final_snapshot.state_hash());
        assert_eq!(
            ledger.staking().unwrap().encode().unwrap(),
            final_snapshot.staking().unwrap().encode().unwrap()
        );
        let initial_backing = initial
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|pool| {
                (
                    pool,
                    initial
                        .staking()
                        .unwrap()
                        .diagnostics_for(pool)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        let pools = initial.descriptor().nam_genesis().partition().pools();
        let own_pool = pools
            .iter()
            .find(|p| p.registration.commission == 250_000)
            .unwrap()
            .registration
            .pool;
        let foreign_pool = pools
            .iter()
            .find(|p| p.registration.commission == 500_000)
            .unwrap()
            .registration
            .pool;
        Self {
            ledger,
            initial,
            pages,
            writers,
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 0,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal,
            state_hashes,
            signed: None,
            rotation_successor: None,
            operator_admins: BTreeMap::new(),
        }
    }
    pub fn rotation_request(&self, pool: [u8; 32]) -> cec_nam::dpos::admin::Rotate {
        let state = self.ledger.staking().unwrap();
        assert!(state.config().rotation_history());
        let old = self
            .initial
            .staking()
            .unwrap()
            .consensus_at(pool, 1)
            .unwrap()
            .unwrap();
        let new = self.rotation_successor.as_ref().unwrap();
        let mut request_id = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request_id);
        let mut r = cec_nam::dpos::admin::Rotate {
            context: self.ledger.descriptor().retirement_context(state),
            pool,
            old_key: old,
            new_key: new.verifying_key().to_bytes(),
            request_id,
            sequence: 1,
            admin_signature: [0; 64],
            possession: [0; 64],
        };
        r.admin_signature = self.operator_admins[&pool]
            .sign(&r.admin_message().unwrap())
            .to_bytes();
        r.possession = new.sign(&r.possession_message().unwrap()).to_bytes();
        r
    }
    pub fn retirement_request(&self, pool: [u8; 32]) -> cec_nam::dpos::admin::Retire {
        let state = self.ledger.staking().unwrap();
        assert!(state.config().retirement());
        let registration = &self
            .ledger
            .descriptor()
            .nam_genesis()
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == pool)
            .unwrap()
            .registration;
        let mut request_id = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request_id);
        let mut request = cec_nam::dpos::admin::Retire {
            context: self.ledger.descriptor().retirement_context(state),
            pool,
            consensus: registration.consensus,
            request_id,
            sequence: 1,
            signature: [0; 64],
        };
        request.signature = self.operator_admins[&pool]
            .sign(&request.message().unwrap())
            .to_bytes();
        request
    }
    pub fn emergency_removal_request(
        &self,
        pool: [u8; 32],
    ) -> cec_nam::dpos::admin::EmergencyRemove {
        let state = self.ledger.staking().unwrap();
        assert!(state.config().emergency_removal());
        let registration = &self
            .ledger
            .descriptor()
            .nam_genesis()
            .partition()
            .pools()
            .iter()
            .find(|p| p.registration.pool == pool)
            .unwrap()
            .registration;
        let mut request_id = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request_id);
        let mut request = cec_nam::dpos::admin::EmergencyRemove {
            context: self.ledger.descriptor().emergency_removal_context(state),
            pool,
            consensus: registration.consensus,
            request_id,
            sequence: 1,
            signature: [0; 64],
        };
        request.signature = self.operator_admins[&pool]
            .sign(&request.message().unwrap())
            .to_bytes();
        request
    }
    pub fn remove_after_rotation_request(
        &self,
        pool: [u8; 32],
    ) -> cec_nam::dpos::admin::RemoveAfterRotation {
        let state = self.ledger.staking().unwrap();
        assert!(state.config().rotation_removal());
        let mut request_id = [0; 32];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut request_id);
        let mut request = cec_nam::dpos::admin::RemoveAfterRotation {
            context: self.ledger.descriptor().rotation_removal_context(state),
            pool,
            consensus: state
                .consensus_at(pool, self.ledger.height() + 1)
                .unwrap()
                .unwrap(),
            request_id,
            sequence: 2,
            signature: [0; 64],
        };
        request.signature = self.operator_admins[&pool]
            .sign(&request.message().unwrap())
            .to_bytes();
        request
    }
    pub fn share(&self, pool: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        let credit = s
            .commission_credit_through(pool, self.ledger.height())
            .unwrap();
        Witness::adoption(
            s.binding(),
            s.checkpoint(),
            credit.identity,
            secret.field(),
            credit.metadata.clone(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
        .with_commission_selection(credit.selection())
        .unwrap()
    }
    pub fn capture(&self, pool: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        Witness::reserve_capture(
            s.binding(),
            s.checkpoint(),
            s.reserve_selection(pool).unwrap(),
            secret.field(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
    }
    pub fn realize(&self, result: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        Witness::reserve_realization(
            s.binding(),
            s.checkpoint(),
            result,
            secret.field(),
            s.reserve_realization_metadata(result).unwrap(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
    }
    pub fn prove(&mut self, witness: &Witness) -> Candidate {
        let started = Instant::now();
        if self.ledger.descriptor().dpos_authority_continuity() {
            // Freeze randomized claim openings and the exact selected intent
            // before the prover can consume them. Retained custody never grants
            // a replacement operation over an uncertain result.
            retain_b05_private(&self.root.join(format!("owner-witness-{}.json", self.proof_count + 1)),
                &serde_json::to_vec(&serde_json::json!({
                    "statement_hex":hex::encode(witness.statement.encode().unwrap()),
                    "inputs_hex":witness.input_claims().iter().map(|c|hex::encode(c.encode().unwrap())).collect::<Vec<_>>(),
                    "outputs_hex":witness.output_claims().iter().map(|c|hex::encode(c.encode().unwrap())).collect::<Vec<_>>(),
                    "memberships":witness.input_memberships().iter().map(|m|serde_json::json!({"position":m.position,
                        "siblings_hex":m.siblings.iter().map(|s|hex::encode(s.bytes())).collect::<Vec<_>>()})).collect::<Vec<_>>(),
                    "payout_hex":witness.payout_opening().map(|n|hex::encode(n.encode().unwrap()))
                })).unwrap());
        }
        let candidate = cec_nam::proof::Prover::new(self.ledger.descriptor().nam_artifacts())
            .unwrap()
            .fund_claim(
                self.ledger.descriptor().nam_context(),
                &self.proofs,
                witness,
                vec![],
                &[],
                0,
            )
            .unwrap();
        self.proof_count += 1;
        if self.ledger.descriptor().dpos_authority_continuity() {
            retain_b05_private(
                &self.root.join(format!(
                    "owner-candidate-{}.bin",
                    hex::encode(candidate.identity().unwrap())
                )),
                &candidate.encode().unwrap(),
            );
        }
        if self.signed.is_some() {
            eprintln!(
                "S07 owner_prove action={:?} elapsed_ms={}",
                witness.statement.action,
                started.elapsed().as_millis()
            );
        }
        candidate
    }
    pub fn rejects_candidate(&self, candidate: &Candidate) -> bool {
        match candidate.encode() {
            Ok(bytes) => self.ledger.verify_payment(&self.crypto, &bytes).is_err(),
            Err(_) => true,
        }
    }
    pub fn apply(&mut self, candidate: Option<&Candidate>) {
        self.apply_inner(candidate, false, None, vec![])
    }
    pub fn apply_with_stage_interruption(&mut self, candidate: &Candidate) {
        self.apply_inner(Some(candidate), true, None, vec![])
    }
    pub fn apply_at(
        &mut self,
        candidate: Option<&Candidate>,
        seconds: u64,
        nanos: u32,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) {
        self.apply_inner(candidate, false, Some((seconds, nanos)), evidence)
    }
    pub fn apply_at_with_stage_interruption(
        &mut self,
        candidate: &Candidate,
        seconds: u64,
        nanos: u32,
    ) {
        self.apply_inner(Some(candidate), true, Some((seconds, nanos)), vec![])
    }
    /// Exercise a scheduler-owned effective debit, without an owner callback at E.
    pub fn apply_empty_at_with_stage_interruption(&mut self, seconds: u64, nanos: u32) {
        self.apply_inner(None, true, Some((seconds, nanos)), vec![])
    }
    /// Complete the emitted financial transition with every old-member report
    /// and every target-member install. Retired writers keep their sealed history.
    pub fn complete_signed_handover(&mut self) {
        let old = self
            .signed
            .as_ref()
            .expect("S07 signed mode")
            .financial_height;
        let target = self.ledger.cec_roster_at(self.ledger.height() + 1).unwrap();
        let next = target.authority_tag().unwrap().effective_height;
        if next == old {
            return;
        }
        assert!(next > old);
        self.complete_handover(old, next);
        self.signed.as_mut().unwrap().financial_height = next;
    }

    /// Generate one signed COMPONENT block and apply its verified exact input.
    /// Money, proofs, public pages and each writer still cross their own checks.
    pub fn apply_signed_at(
        &mut self,
        candidate: Option<&Candidate>,
        seconds: u64,
        nanos: u32,
        evidence: Option<SignedEvidence<'_>>,
        interrupt: bool,
    ) {
        self.apply_signed_selected(candidate, seconds, nanos, evidence, None, interrupt);
    }

    /// P10 materializes and verifies public misconduct before delayed inclusion.
    /// This does not insert a verdict or produce a Rust authority token.
    pub fn materialize_signed_evidence(
        &mut self,
        evidence: SignedEvidence<'_>,
    ) -> serde_json::Value {
        self.signed
            .as_mut()
            .expect("S07 signed mode")
            .driver
            .as_mut()
            .expect("fixture still live")
            .call(serde_json::json!({
                "op":"materialize_evidence", "evidence_case":evidence.case,
                "reference_height":evidence.reference_height,
                "duplicate_consensus_hex":evidence.duplicate_consensus.map(hex::encode),
            }))
    }

    /// Include exactly the previously materialized canonical proof, not a newly
    /// constructed backdated proof. The ordinary verifier still owns admission.
    pub fn apply_signed_retained_at(
        &mut self,
        candidate: &Candidate,
        seconds: u64,
        nanos: u32,
        native_evidence_hash: [u8; 32],
        interrupt: bool,
    ) -> serde_json::Value {
        self.apply_signed_selected(
            Some(candidate),
            seconds,
            nanos,
            None,
            Some(native_evidence_hash),
            interrupt,
        )
    }

    fn apply_signed_selected(
        &mut self,
        candidate: Option<&Candidate>,
        seconds: u64,
        nanos: u32,
        evidence: Option<SignedEvidence<'_>>,
        retained: Option<[u8; 32]>,
        interrupt: bool,
    ) -> serde_json::Value {
        if self.ledger.descriptor().dpos_authority_continuity() {
            self.complete_signed_handover();
        }
        let entries = self.certified_entries(candidate);
        self.apply_signed_entries_at(entries, seconds, nanos, evidence, retained, interrupt)
    }
    /// FinalizeBlock owns the checked native join, durable Stage and Commit.
    /// The original financial writer is temporarily shared with the callback;
    /// no copied private signing history or alternate identity is introduced.
    fn apply_current_application(
        &mut self,
        context: BlockContext,
        entries: &[Vec<u8>],
        interrupt: bool,
    ) {
        use cec_abci::{NativeApplication, application::CecApplication, native_messages::*};
        let current = self
            .signed
            .as_ref()
            .unwrap()
            .current_application
            .as_ref()
            .unwrap();
        let public = &self.signed.as_ref().unwrap().public_root;
        let height = context.height;
        let commit = public.join(format!("blocks/commit-{height}.json"));
        let held = public.join(format!("held-commit-{height}.json"));
        std::fs::rename(&commit, &held).unwrap();
        assert!(
            !public
                .join(format!("blocks/block-{}.json", height + 1))
                .exists()
        );
        let before = self.ledger.state_hash();
        assert!(
            current
                .genesis
                .ledger()
                .evidence_rpc_matches(&current.rpc.url()),
            "Stage reopen must retain the live finalized source while current Commit is withheld"
        );
        let mut writer = Arc::new(self.writers.remove(0));
        let request = RequestFinalizeBlock {
            height: height as i64,
            time: Some(Default::default()),
            hash: context.engine_hash.unwrap().to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        };
        let time = context.time.unwrap();
        let mut request = request;
        request.time.as_mut().unwrap().seconds = time.seconds;
        request.time.as_mut().unwrap().nanos = time.nanos as i32;
        let open = |writer: Arc<DurableWriter>| {
            CecApplication::new_dpos_authority_continuity(
                writer,
                current.genesis.clone(),
                &current.engine,
                &current.rpc.url(),
            )
            .unwrap()
        };
        retain_b05_private(
            &self.root.join(format!("finalize-{height}-request.json")),
            &serde_json::to_vec(&serde_json::json!({"height":height,"seconds":time.seconds,
                "nanos":time.nanos,"engine_hash":hex::encode(context.engine_hash.unwrap()),
                "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),
                "same_writer":0}))
            .unwrap(),
        );
        let mut app = open(writer.clone());
        let finalized = app.finalize_block(request.clone());
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(writer.snapshot().unwrap().state_hash(), before);
        let staged = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(!staged.committed);
        let staged_sequence = writer.status().unwrap().durable_sequence;
        retain_b05_private(
            &self.root.join(format!("finalize-{height}-stage.txt")),
            format!("sequence={staged_sequence}\n{staged:?}\n").as_bytes(),
        );
        if interrupt {
            drop(app);
            drop(
                Arc::try_unwrap(writer)
                    .ok()
                    .expect("application releases original writer"),
            );
            writer = Arc::new(
                DurableWriter::open_nam_with_limits(
                    config(&self.root, 0),
                    current.genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            );
            assert_eq!(writer.snapshot().unwrap().state_hash(), before);
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            assert_eq!(writer.status().unwrap().durable_sequence, staged_sequence);
            app = open(writer.clone());
            let retried = app.finalize_block(request.clone());
            assert_eq!(retried.app_hash, finalized.app_hash);
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            assert_eq!(writer.status().unwrap().durable_sequence, staged_sequence);
        }
        app.commit();
        let committed = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(committed.committed);
        let committed_sequence = writer.status().unwrap().durable_sequence;
        assert_eq!(committed_sequence, staged_sequence + 1);
        retain_b05_private(
            &self.root.join(format!("finalize-{height}-commit.txt")),
            format!("sequence={committed_sequence}\n{committed:?}\n").as_bytes(),
        );
        assert_eq!(committed.state_hash.as_slice(), finalized.app_hash.as_ref());
        if interrupt {
            let state = writer.snapshot().unwrap().state_hash();
            // The changed Redeem boundary retries the same callback after Commit.
            let retried = app.finalize_block(request);
            assert_eq!(retried.app_hash, finalized.app_hash);
            app.commit();
            assert_eq!(writer.snapshot().unwrap().state_hash(), state);
            assert_eq!(
                writer.status().unwrap().durable_sequence,
                committed_sequence
            );
            retain_b05_private(
                &self
                    .root
                    .join(format!("finalize-{height}-exact-retry.json")),
                &serde_json::to_vec(&serde_json::json!({"unchanged_sequence":committed_sequence,
                    "unchanged_state_hash":hex::encode(state),"stage_reopen_retry":true}))
                .unwrap(),
            );
            assert_eq!(
                writer.checkpoint_record(height).unwrap().unwrap(),
                committed
            );
        }
        drop(app);
        self.writers.insert(
            0,
            Arc::try_unwrap(writer)
                .ok()
                .expect("application releases writer"),
        );
        std::fs::rename(&held, &commit).unwrap();
    }

    pub fn apply_signed_entries_at(
        &mut self,
        entries: Vec<Vec<u8>>,
        seconds: u64,
        nanos: u32,
        evidence: Option<SignedEvidence<'_>>,
        retained: Option<[u8; 32]>,
        interrupt: bool,
    ) -> serde_json::Value {
        let started = Instant::now();
        let height = self.ledger.height() + 1;
        // Fixture vectors retain genesis-key order. Zero removes an original
        // key; it never fabricates a minimum power or permits an unknown key.
        let mut original = self.initial.staking().unwrap().authority_at(1).unwrap();
        original.sort_by_key(|v| v.consensus);
        assert_eq!(original.len(), 4);
        let powers = |at| {
            let values = self.ledger.staking().unwrap().authority_at(at).unwrap();
            assert!(
                !values.is_empty(),
                "empty authority is not an owner fixture"
            );
            assert!(
                values
                    .iter()
                    .all(|v| original.iter().any(|p| p.consensus == v.consensus))
            );
            original
                .iter()
                .map(|p| {
                    values
                        .iter()
                        .find(|v| v.consensus == p.consensus)
                        .map_or(0, |v| v.power)
                })
                .collect::<Vec<_>>()
        };
        let staking_config = self.ledger.staking().unwrap().config();
        let rotation = staking_config.rotation_history() || staking_config.authority_continuity();
        let current = if rotation { vec![] } else { powers(height) };
        let next = if rotation { vec![] } else { powers(height + 1) };
        let keyed = |at| {
            let mut values = self
                .ledger
                .staking()
                .unwrap()
                .authority_at(at)
                .unwrap()
                .into_iter()
                .map(|p| NativePower {
                    consensus: p.consensus,
                    power: p.power,
                })
                .collect::<Vec<_>>();
            values.sort_by_key(|p| p.consensus);
            values
        };
        let keyed_current = if rotation { keyed(height) } else { vec![] };
        let keyed_next = if rotation { keyed(height + 1) } else { vec![] };
        let keyed_previous = if rotation {
            keyed(if height == 1 { 1 } else { height - 1 })
        } else {
            vec![]
        };
        let signed = self.signed.as_mut().expect("S07 signed mode");
        let mut request = SignedBlockRequest::new(height, self.ledger.state_hash(), &entries);
        if rotation {
            request.previous_validators = Some(&keyed_previous);
            request.current_validators = Some(&keyed_current);
            request.next_validators = Some(&keyed_next);
        } else {
            request.current_powers = Some(&current);
            request.next_powers = Some(&next);
        }
        request.time = Some((seconds, nanos));
        request.retained_evidence_hash = retained;
        if let Some(evidence) = evidence {
            request.evidence_case = evidence.case;
            request.reference_height = Some(evidence.reference_height);
            request.conflicting_height = Some(evidence.conflicting_height);
            request.duplicate_consensus = evidence.duplicate_consensus;
        }
        let answer = signed
            .driver
            .as_mut()
            .expect("fixture still live")
            .block(request);
        if signed.current_application.is_some() {
            self.apply_current_application(
                context_from_answer(height, seconds, nanos, &answer),
                &entries,
                interrupt,
            );
        }
        let signed = self.signed.as_ref().unwrap();
        let verify_started = Instant::now();
        let verified = extend_signed_history(
            signed.replay.as_ref(),
            &signed.genesis,
            &signed.helper,
            &signed.public_root,
            height,
        );
        let verified_ms = verify_started.elapsed().as_millis();
        let target = verified.ledger();
        let context = target.block_context();
        let engine = context.engine_hash.unwrap();
        assert_eq!(
            hex::encode(engine),
            answer["block_hash_hex"].as_str().unwrap()
        );
        let native = target
            .staking()
            .unwrap()
            .finalized_native_input(height)
            .unwrap()
            .clone();
        let prepared = self
            .ledger
            .prepare_with_native_context(&self.crypto, context, &entries, &native)
            .unwrap();
        assert_eq!(prepared.state_hash(), target.state_hash());
        let paged = self
            .pages
            .prepare_with_native_context(&self.crypto, context, &entries, &native)
            .unwrap();
        assert_eq!(paged.state_hash(), target.state_hash());
        let stage_started = Instant::now();
        if interrupt && self.signed.as_ref().unwrap().current_application.is_none() {
            let staged = self.writers[0]
                .prepare_checkpoint_with_native_context(context, &entries, engine, &native)
                .unwrap();
            assert!(!staged.committed);
            assert_eq!(
                self.writers[0].snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
            // Close the original store and open the SAME identity, database,
            // guard and private journal. No private signing state is copied.
            drop(self.writers.remove(0));
            let writer = DurableWriter::open_nam_with_limits(
                config(&self.root, 0),
                self.initial.clone(),
                limits(),
            )
            .unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
            assert_eq!(writer.checkpoint_record(height).unwrap().unwrap(), staged);
            let retried = writer
                .prepare_checkpoint_with_native_context(context, &entries, engine, &native)
                .unwrap();
            assert_eq!(retried, staged);
            self.writers.insert(0, writer);
        }
        for writer in &self.writers {
            let record = writer
                .prepare_checkpoint_with_native_context(context, &entries, engine, &native)
                .unwrap();
            writer.commit_checkpoint(height, record.input_hash).unwrap();
            assert_eq!(writer.snapshot().unwrap().state_hash(), target.state_hash());
        }
        self.ledger.activate(&prepared).unwrap();
        self.pages.activate(&paged).unwrap();
        if interrupt {
            let retried = self.writers[0]
                .prepare_checkpoint_with_native_context(context, &entries, engine, &native)
                .unwrap();
            assert!(retried.committed);
            assert_eq!(retried.state_hash, self.ledger.state_hash());
        }
        self.signed.as_mut().unwrap().replay = Some(verified);
        self.state_hashes.insert(height, self.ledger.state_hash());
        self.journal.push((context, entries, native));
        self.conservation();
        eprintln!(
            "S07 signed height={height} verified_replay_ms={verified_ms} stage_reopen_activate_ms={} total_ms={}",
            stage_started.elapsed().as_millis(),
            started.elapsed().as_millis()
        );
        answer
    }

    /// One signed empty suffix whose application is expected to fail. Keep the
    /// authenticated prefix and all durable writers at their original height.
    #[cfg(feature = "local-fault-tests")]
    pub fn refuse_signed_empty(&mut self) -> cec_abci::observer::ReplayError {
        let height = self.ledger.height() + 1;
        let mut original = self.initial.staking().unwrap().authority_at(1).unwrap();
        original.sort_by_key(|p| p.consensus);
        let powers = |at| {
            let values = self.ledger.staking().unwrap().authority_at(at).unwrap();
            original
                .iter()
                .map(|p| {
                    values
                        .iter()
                        .find(|v| v.consensus == p.consensus)
                        .map_or(0, |v| v.power)
                })
                .collect::<Vec<_>>()
        };
        let current = powers(height);
        let next = powers(height + 1);
        let time = self.ledger.block_context().time.unwrap();
        let mut request = SignedBlockRequest::new(height, self.ledger.state_hash(), &[]);
        request.current_powers = Some(&current);
        request.next_powers = Some(&next);
        request.time = Some((u64::try_from(time.seconds).unwrap() + 1, time.nanos));
        let signed = self.signed.as_mut().expect("S07 signed mode");
        signed.driver.as_mut().unwrap().block(request);
        self.refused_signed_suffix()
    }
    /// Re-evaluate an already retained suffix without producing another block.
    #[cfg(feature = "local-fault-tests")]
    pub fn refused_signed_suffix(&self) -> cec_abci::observer::ReplayError {
        let signed = self.signed.as_ref().expect("S07 signed mode");
        signed
            .replay
            .as_ref()
            .unwrap()
            .qualification_extend_until(
                &signed.genesis,
                &signed.helper,
                &signed.public_root.join("engine-genesis.json"),
                &signed.public_root.join("blocks"),
                self.ledger.height() + 1,
                Instant::now() + Duration::from_secs(120),
            )
            .err()
            .expect("signed suffix must fail application")
    }

    /// Stop the owned fixture normally after the final signed block. Archive
    /// reads and independent replay need no live signer and remain available.
    pub fn finish_signed(&mut self) {
        self.signed
            .as_mut()
            .expect("S07 signed mode")
            .driver
            .take()
            .expect("finish once")
            .finish();
    }

    pub fn certified_entries(&self, candidate: Option<&Candidate>) -> Vec<Vec<u8>> {
        candidate
            .map(|c| {
                let bytes = c.encode().unwrap();
                self.ledger.verify_payment(&self.crypto, &bytes).unwrap();
                let r = self.ledger.cec_roster_at(self.ledger.height() + 1).unwrap();
                let selected = self
                    .writers
                    .iter()
                    .filter(|w| active_writer(&r, w))
                    .collect::<Vec<_>>();
                assert_eq!(selected.len(), active_writer_count(&r));
                let rv = selected
                    .iter()
                    .map(|w| vote(w.reserve(&bytes).unwrap()))
                    .collect::<Vec<_>>();
                let rc = certificate(&self.ledger, &r, Phase::Reserve, &rv);
                let pv = selected
                    .iter()
                    .map(|w| vote(w.publish(&bytes, &rc.encode().unwrap()).unwrap()))
                    .collect::<Vec<_>>();
                let pc = certificate(&self.ledger, &r, Phase::Publish, &pv);
                let mut entry = vec![];
                put_bytes(
                    &mut entry,
                    &Receipt::encode_selected(&bytes, &rc, &pc, ReceiptProfile::Nam).unwrap(),
                )
                .unwrap();
                vec![entry]
            })
            .unwrap_or_default()
    }
    /// Deliberately supplied time/evidence are COMPONENT DATA, not native input verification.
    pub fn next_input(
        &self,
        seconds: u64,
        nanos: u32,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) -> (BlockContext, NativeBlockInput) {
        let h = self.ledger.height() + 1;
        let mut engine = [91; 32];
        engine[..8].copy_from_slice(&h.to_le_bytes());
        let ctx = BlockContext {
            height: h,
            time: Some(ConsensusTime {
                seconds: seconds as i64,
                nanos,
            }),
            engine_hash: Some(engine),
        };
        let powers = |height| {
            let mut p = self
                .ledger
                .staking()
                .unwrap()
                .authority_at(height)
                .unwrap()
                .into_iter()
                .map(|v| NativePower {
                    consensus: v.consensus,
                    power: v.power,
                })
                .collect::<Vec<_>>();
            p.sort_by_key(|p| p.consensus);
            p
        };
        let native = NativeBlockInput {
            current: powers(h),
            next: powers(h + 1),
            evidence_hash: [188; 32],
            evidence,
        };
        (ctx, native)
    }
    fn apply_inner(
        &mut self,
        candidate: Option<&Candidate>,
        interrupt: bool,
        time: Option<(u64, u32)>,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) {
        if self.signed.is_some() {
            assert!(
                evidence.is_empty(),
                "S07 evidence must come from the signed fixture"
            );
            let time = time.unwrap_or_else(|| {
                if self.ledger.height() == 0 {
                    (100, 123)
                } else {
                    let t = self.ledger.block_context().time.unwrap();
                    let cadence = if self.ledger.descriptor().dpos_authority_continuity() {
                        12
                    } else {
                        1
                    };
                    ((t.seconds as u64).checked_add(cadence).unwrap(), t.nanos)
                }
            });
            self.apply_signed_at(candidate, time.0, time.1, None, interrupt);
            return;
        }
        let entries = self.certified_entries(candidate);
        let h = self.ledger.height() + 1;
        let (seconds, nanos) = time.unwrap_or((h, 37));
        let (ctx, native) = self.next_input(seconds, nanos, evidence);
        let engine = ctx.engine_hash.unwrap();
        if !entries.is_empty() {
            // Both maintained proposal interfaces are ordered transient folds.
            let selected = self
                .ledger
                .proposal_candidates_with_context(&self.crypto, ctx, entries.clone())
                .prepare_selected(&[0])
                .unwrap();
            let processed = self
                .ledger
                .prepare_with_context(&self.crypto, ctx, &entries)
                .unwrap();
            for preview in [&selected, &processed] {
                assert!(!preview.native_authenticated());
                if matches!(candidate.unwrap().body.kind, Kind::DposClaim { .. }) {
                    assert!(preview.staking().unwrap().encode().is_err());
                }
                assert!(self.ledger.clone().activate(preview).is_err());
            }
            assert!(
                self.ledger
                    .proposal_candidates_with_context(
                        &self.crypto,
                        ctx,
                        vec![entries[0].clone(), entries[0].clone()]
                    )
                    .prepare_selected(&[0, 1])
                    .is_err()
            );
            assert!(
                self.ledger
                    .prepare_with_context(
                        &self.crypto,
                        ctx,
                        &[entries[0].clone(), entries[0].clone()]
                    )
                    .is_err()
            );
            assert!(self.writers[0].stage_checkpoint(processed, engine).is_err());
        }
        let expected = self
            .ledger
            .prepare_with_native_context(&self.crypto, ctx, &entries, &native)
            .unwrap();
        let pages = self
            .pages
            .prepare_with_native_context(&self.crypto, ctx, &entries, &native)
            .unwrap();
        assert_eq!(expected.state_hash(), pages.state_hash());
        if interrupt {
            std::fs::write(
                self.root.join("stage-entry.bin"),
                entries.first().map(Vec::as_slice).unwrap_or_default(),
            )
            .unwrap();
            std::fs::write(
                self.root.join("stage-time.json"),
                serde_json::to_vec(&(seconds, nanos)).unwrap(),
            )
            .unwrap();
            drop(self.writers.remove(0));
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "wallet_store::dpos_mixed_tests::exit_tests::genuine_partial_delegation_exit_archive_and_replay", "--ignored", "--nocapture", "--test-threads=1"])
                .env("CEC_S06_P1_STAGE_CHILD", &self.root)
                .output().unwrap();
            assert_eq!(
                child.status.code(),
                Some(73),
                "Stage child: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let writer = DurableWriter::open_nam_with_limits(
                config(&self.root, 0),
                self.initial.clone(),
                limits(),
            )
            .unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
            assert!(!writer.checkpoint_record(h).unwrap().unwrap().committed);
            self.writers.insert(0, writer);
        }
        for writer in &self.writers {
            let record = writer
                .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
                .unwrap();
            writer.commit_checkpoint(h, record.input_hash).unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                expected.state_hash()
            );
        }
        self.ledger.activate(&expected).unwrap();
        self.pages.activate(&pages).unwrap();
        if interrupt {
            let retried = self.writers[0]
                .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
                .unwrap();
            assert!(retried.committed);
            assert_eq!(
                self.writers[0].snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
        }
        self.state_hashes.insert(h, self.ledger.state_hash());
        self.journal.push((ctx, entries, native));
        self.conservation();
    }
    pub fn complete_handover(&self, old_height: u64, new_height: u64) {
        use cec_core::handover::{Capacity, Completion, Manifest};
        let old = self.ledger.cec_roster_at(old_height).unwrap();
        let new = self.ledger.cec_roster_at(new_height).unwrap();
        let old_writers = self
            .writers
            .iter()
            .filter(|w| active_writer(&old, w))
            .collect::<Vec<_>>();
        let new_writers = self
            .writers
            .iter()
            .filter(|w| active_writer(&new, w))
            .collect::<Vec<_>>();
        assert_eq!(old_writers.len(), active_writer_count(&old));
        assert_eq!(new_writers.len(), active_writer_count(&new));
        let transition = old_writers[0].handover_transition().unwrap();
        if self.signed.is_some() {
            eprintln!(
                "S07 financial_handover old={old_height} new={new_height} reports={} acknowledgements={}",
                old_writers.len(),
                new_writers.len()
            );
        }
        let reports = old_writers
            .iter()
            .map(|w| {
                let sealed = w.financial_handover_status().unwrap().sealed;
                let sequence = w.status().unwrap().durable_sequence;
                let report = w.seal_financial(&transition).unwrap();
                if sealed {
                    assert_eq!(
                        w.status().unwrap().durable_sequence,
                        sequence,
                        "exact retry reuses the original sealed report"
                    );
                }
                report
            })
            .collect();
        let capacity = if self.ledger.descriptor().dpos_authority_continuity() {
            Capacity::DposB03Local
        } else {
            Capacity::Legacy
        };
        let manifest = Manifest::new_with_capacity(reports, &old, &new, capacity).unwrap();
        let acks = new_writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&old, &new, capacity)
            .unwrap();
        for w in new_writers {
            w.release_financial(&completion).unwrap();
        }
    }
    pub fn contradictory_stage_refuses(&self) {
        let (ctx, entries, native) = self.journal.last().unwrap();
        let mut conflicting = native.clone();
        conflicting.evidence_hash[0] ^= 1;
        let head = self.writers[0].committed_head().unwrap();
        assert!(matches!(
            self.writers[0].prepare_checkpoint_with_native_context(
                *ctx,
                entries,
                ctx.engine_hash.unwrap(),
                &conflicting
            ),
            Err(cec_store::StoreError::ReplayMismatch)
        ));
        assert!(self.writers[0].status().unwrap().signing_halted);
        assert_eq!(self.writers[0].committed_head().unwrap(), head);
        assert_eq!(
            self.writers[0].snapshot().unwrap().state_hash(),
            self.ledger.state_hash()
        );
    }
    /// Retain the owning public dependency closure. S07 includes exact signed
    /// engine input; private signers, wallets and journals are never copied.
    pub fn archive_public_closure(&self) -> Vec<u8> {
        let files = collect_public_pages(&self.root.join("pages")).unwrap();
        let descriptor = read_public_file(&self.root.join("descriptor.json")).unwrap();
        let genesis = read_public_file(&self.root.join("genesis.bin")).unwrap();
        let pins = serde_json::from_slice(&read_public_file(&self.root.join("pins.json")).unwrap())
            .unwrap();
        let head = self.pages.descriptor().encode().unwrap();
        assert!(
            files.values().map(Vec::len).sum::<usize>()
                + descriptor.len()
                + genesis.len()
                + head.len()
                <= PUBLIC_RAW_CAP
        );
        let signed = self.signed.as_ref().map(|signed| {
            let native = signed_public_files(&signed.public_root, self.ledger.height()).unwrap();
            let public_bytes = files.values().map(Vec::len).sum::<usize>();
            assert!(
                public_bytes
                    + native.values().map(Vec::len).sum::<usize>()
                    + descriptor.len()
                    + genesis.len()
                    + head.len()
                    <= PUBLIC_RAW_CAP
            );
            SignedPublicClosure {
                genesis_sha: signed.genesis.engine_sha256(),
                files: native
                    .into_iter()
                    .map(|(path, bytes)| (path, cec_api::encode(&bytes)))
                    .collect(),
            }
        });
        let bytes = serde_json::to_vec(&ComponentPublicClosure {
            version: 1,
            descriptor: cec_api::encode(&descriptor),
            genesis: cec_api::encode(&genesis),
            pins,
            head: cec_api::encode(&head),
            state_hashes: self.state_hashes.clone(),
            files: files
                .into_iter()
                .map(|(path, bytes)| (path, cec_api::encode(&bytes)))
                .collect(),
            signed,
        })
        .unwrap();
        assert!(bytes.len() <= PUBLIC_JSON_CAP);
        bytes
    }

    fn reopen_signed_public(
        &self,
        store: &crate::indexed_store::IndexedStore,
        closure: &SignedPublicClosure,
        head: &cec_ledger::paged_state::PagedStateDescriptor,
        hashes: &BTreeMap<u64, [u8; 32]>,
        page_bytes: usize,
    ) -> crate::Result<Ledger> {
        use crate::WalletError;
        let signed = self.signed.as_ref().ok_or(WalletError::History)?;
        if closure.genesis_sha != signed.genesis.engine_sha256()
            || closure.files.len() > PUBLIC_FILE_CAP
        {
            return Err(WalletError::History);
        }
        let mut files = BTreeMap::new();
        let mut total = page_bytes;
        for (path, encoded) in &closure.files {
            let bytes =
                cec_api::decode(encoded, PUBLIC_RAW_CAP).map_err(|_| WalletError::Artifact)?;
            total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
            if total > PUBLIC_RAW_CAP {
                return Err(WalletError::Limit);
            }
            files.insert(path.clone(), bytes);
        }
        let mut expected = std::collections::BTreeSet::from(["engine-genesis.json".to_owned()]);
        if head.height() == 0 || head.height() > 64 {
            return Err(WalletError::Limit);
        }
        for height in 1..=head.height() {
            expected.insert(format!("blocks/block-{height}.json"));
            expected.insert(format!("blocks/commit-{height}.json"));
        }
        for height in 1..=head.height() + 1 {
            expected.insert(format!("blocks/validators-{height}.json"));
        }
        if files
            .keys()
            .cloned()
            .collect::<std::collections::BTreeSet<_>>()
            != expected
        {
            return Err(WalletError::History);
        }
        let directory = store
            .joint_head()?
            .objects_directory()
            .parent()
            .ok_or(WalletError::Artifact)?
            .join("component-signed-history");
        if directory.exists() || std::fs::symlink_metadata(&directory).is_ok() {
            if signed_public_files(&directory, head.height())? != files {
                return Err(WalletError::History);
            }
        } else {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|_| WalletError::Io)?;
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(directory.join("blocks"))
                .map_err(|_| WalletError::Io)?;
            for (path, bytes) in files {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o444)
                    .custom_flags(0x20000)
                    .open(directory.join(path))
                    .map_err(|_| WalletError::Io)?;
                file.write_all(&bytes).map_err(|_| WalletError::Io)?;
                file.sync_all().map_err(|_| WalletError::Io)?;
            }
        }
        let initial = self.initial.descriptor();
        let g = initial.nam_genesis();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: g.artifact_identity(),
                proof: g.context().proof,
                policy: g.context().policy,
            },
            descriptor: cec_ledger::descriptor_digest(initial.bytes()),
        };
        let load = if initial.dpos_authority_continuity() {
            ApplicationGenesis::load_authority_continuity_component
        } else if initial
            .staking_config()
            .is_some_and(|c| c.rotation_removal())
        {
            ApplicationGenesis::load_rotation_removal_component
        } else if initial
            .staking_config()
            .is_some_and(|c| c.emergency_removal())
        {
            ApplicationGenesis::load_emergency_removal_component
        } else if initial.staking_config().is_some_and(|c| c.rotation()) {
            ApplicationGenesis::load_rotation_component
        } else if initial.staking_config().is_some_and(|c| c.retirement()) {
            ApplicationGenesis::load_s08_component
        } else {
            ApplicationGenesis::load_s07_component
        };
        let imported = load(
            &signed.helper,
            &directory.join("engine-genesis.json"),
            &directory.join("blocks"),
            closure.genesis_sha,
            self.initial.context().config,
            initial.nam_artifacts(),
            &trust,
        )
        .map_err(|_| WalletError::History)?;
        let started = Instant::now();
        let replay = VerifiedReplay::replay_until(
            &imported,
            &signed.helper,
            &directory.join("engine-genesis.json"),
            &directory.join("blocks"),
            head.height(),
            Instant::now() + Duration::from_secs(120),
        )
        .map_err(|_| WalletError::History)?;
        if replay.ledger().state_hash() != head.state_hash()
            || replay
                .blocks()
                .iter()
                .map(|block| (block.height, block.state_hash))
                .collect::<BTreeMap<_, _>>()
                != *hashes
        {
            return Err(WalletError::History);
        }
        eprintln!(
            "S07 independent signed archive height={} import_replay_ms={}",
            head.height(),
            started.elapsed().as_millis()
        );
        Ok(imported.ledger().clone())
    }

    /// Reopen exclusively from the imported archive's selected public objects.
    /// An existing extraction must still be byte complete; never heal a missing
    /// dependency from this fixture or silently re-extract it on later reopen.
    pub fn reopen_archived_public(
        &self,
        store: &crate::indexed_store::IndexedStore,
    ) -> crate::Result<(PagedLedger, BTreeMap<u64, [u8; 32]>)> {
        use crate::WalletError;
        let bytes = store.component_retained_public_closure()?;
        if bytes.len() > PUBLIC_JSON_CAP {
            return Err(WalletError::Limit);
        }
        let closure: ComponentPublicClosure =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if closure.version != 1 || closure.files.len() > PUBLIC_FILE_CAP {
            return Err(WalletError::Artifact);
        }
        let decode =
            |value: &str| cec_api::decode(value, PUBLIC_RAW_CAP).map_err(|_| WalletError::Artifact);
        let descriptor = decode(&closure.descriptor)?;
        let genesis = decode(&closure.genesis)?;
        let head_bytes = decode(&closure.head)?;
        let initial = self.initial.descriptor();
        let initial_genesis = initial.nam_genesis();
        let expected_pins = [
            initial_genesis.artifact_identity(),
            initial_genesis.context().proof,
            initial_genesis.context().policy,
            cec_ledger::descriptor_digest(initial.bytes()),
        ];
        if descriptor != initial.bytes()
            || genesis != initial_genesis.bytes()
            || closure.pins != expected_pins
        {
            return Err(WalletError::Network);
        }
        let metadata = store
            .joint_head()?
            .selected_backup_objects()
            .map_err(|_| WalletError::Artifact)?;
        if metadata
            .get(2)
            .is_none_or(|(_, bytes)| *bytes != head_bytes)
        {
            return Err(WalletError::History);
        }
        let head = cec_ledger::paged_state::PagedStateDescriptor::decode(&head_bytes)
            .map_err(|_| WalletError::Artifact)?;
        if head.context() != self.initial.context()
            || head.genesis() != self.initial.genesis_hash()
            || closure.state_hashes.len() as u64 != head.height()
            || closure.state_hashes.keys().copied().ne(1..=head.height())
            || closure.state_hashes.get(&head.height()) != Some(&head.state_hash())
        {
            return Err(WalletError::History);
        }
        let mut files = BTreeMap::new();
        let mut total = descriptor.len() + genesis.len() + head_bytes.len();
        for (name, encoded) in closure.files {
            if !public_page_name(&name) {
                return Err(WalletError::Artifact);
            }
            let bytes = decode(&encoded)?;
            total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
            if total > PUBLIC_RAW_CAP {
                return Err(WalletError::Limit);
            }
            files.insert(name, bytes);
        }
        let directory = store
            .joint_head()?
            .objects_directory()
            .parent()
            .ok_or(WalletError::Artifact)?
            .join("component-public-pages");
        if directory.exists() || std::fs::symlink_metadata(&directory).is_ok() {
            if collect_public_pages(&directory)? != files {
                return Err(WalletError::History);
            }
        } else {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|_| WalletError::Io)?;
            for namespace in cec_ledger::paged_state::PagedStateDescriptor::index_names() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(directory.join(namespace).join("objects"))
                    .map_err(|_| WalletError::Io)?;
            }
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(directory.join("orchard"))
                .map_err(|_| WalletError::Io)?;
            for (name, bytes) in files {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o444)
                    .custom_flags(0x20000)
                    .open(directory.join(name))
                    .map_err(|_| WalletError::Io)?;
                file.write_all(&bytes).map_err(|_| WalletError::Io)?;
                file.sync_all().map_err(|_| WalletError::Io)?;
            }
        }
        let imported_initial = if self.initial.descriptor().dpos_s07_core() {
            Some(self.reopen_signed_public(
                store,
                closure.signed.as_ref().ok_or(WalletError::History)?,
                &head,
                &closure.state_hashes,
                total,
            )?)
        } else {
            if closure.signed.is_some() {
                return Err(WalletError::Artifact);
            }
            None
        };
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: closure.pins[0],
                proof: closure.pins[1],
                policy: closure.pins[2],
            },
            descriptor: closure.pins[3],
        };
        let pages = if let Some(initial) = imported_initial {
            PagedLedger::open_from_genesis(&directory, &initial, &head)
                .map_err(|_| WalletError::History)?
        } else {
            PagedLedger::open_nam(
                &directory,
                &descriptor,
                &genesis,
                &trust,
                initial.nam_artifacts(),
                &head,
            )
            .map_err(|_| WalletError::History)?
        };
        Ok((pages, closure.state_hashes))
    }

    pub fn reopen_pages(
        &self,
        descriptor: &cec_ledger::paged_state::PagedStateDescriptor,
    ) -> PagedLedger {
        if self.signed.is_some() {
            return PagedLedger::open_from_genesis(
                &self.root.join("pages"),
                &self.initial,
                descriptor,
            )
            .unwrap();
        }
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&std::fs::read(self.root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        PagedLedger::open_nam(
            &self.root.join("pages"),
            &std::fs::read(self.root.join("descriptor.json")).unwrap(),
            &std::fs::read(self.root.join("genesis.bin")).unwrap(),
            &trust,
            self.initial.descriptor().nam_artifacts(),
            descriptor,
        )
        .unwrap()
    }
    pub fn replay_and_reopen(&mut self) {
        let mut replay = self.initial.clone();
        for (context, entries, native) in &self.journal {
            let checked = replay
                .prepare_with_native_context(&self.crypto, *context, entries, native)
                .unwrap();
            replay.activate(&checked).unwrap();
        }
        assert_eq!(replay.state_hash(), self.ledger.state_hash());
        assert_eq!(
            replay.staking().unwrap().encode().unwrap(),
            self.ledger.staking().unwrap().encode().unwrap()
        );
        if self.root.join("pins.json").is_file() {
            let reopened = self.reopen_pages(&self.pages.descriptor());
            assert_eq!(reopened.state_hash(), self.ledger.state_hash());
            assert_eq!(
                reopened.staking().unwrap().encode().unwrap(),
                self.ledger.staking().unwrap().encode().unwrap()
            );
            self.pages = reopened;
        }
        self.writers.clear();
        self.writers = (0..4)
            .map(|i| {
                let writer = DurableWriter::open_nam_with_limits(
                    config(&self.root, i),
                    self.initial.clone(),
                    WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert_eq!(
                    writer.snapshot().unwrap().state_hash(),
                    self.ledger.state_hash()
                );
                assert_eq!(
                    writer
                        .snapshot()
                        .unwrap()
                        .staking()
                        .unwrap()
                        .encode()
                        .unwrap(),
                    self.ledger.staking().unwrap().encode().unwrap()
                );
                writer
            })
            .collect();
    }
    pub fn public_accounting(&self) -> serde_json::Value {
        let state = self.ledger.staking().unwrap();
        let pools = state.pool_ids().into_iter().map(|pool| {
            let d = state.diagnostics_for(pool).unwrap();
            serde_json::json!({"pool":hex::encode(pool),"backing_quanta":d.backing.get(),"live_reserve_quanta":d.commission_reserve.get(),"held_reserve_quanta":d.held_reserve.get(),"funded_reward_quanta":d.funded_rewards.to_string(),"minted_share_units":d.commission_units.get(),"materialized_share_units":d.commission_materialized_units.get(),"outstanding_share_units":d.commission_units.checked_sub(d.commission_materialized_units).unwrap().get(),"pending_reserve_quanta":d.commission_pending_reserve.get(),"realized_reserve_quanta":d.commission_materialized_reserve.get(),"paid_native_quanta":d.paid_native.to_string()})
        }).collect::<Vec<_>>();
        serde_json::json!({"height":self.ledger.height(),"funded_subsidy_atoms":state.funded_subsidy_atoms().to_string(),"funded_fee_atoms":state.funded_fee_atoms().to_string(),"ordinary_tree_count_initial":self.initial.tree_size(),"ordinary_tree_count_final":self.ledger.tree_size(),"ordinary_tree_root_unchanged":self.initial.root()==self.ledger.root(),"pools":pools})
    }
    pub fn accrue(&mut self, require_share: bool) {
        for _ in 0..96 {
            self.apply(None);
            let s = self.ledger.staking().unwrap();
            if s.diagnostics_for(self.own_pool).unwrap().commission_reserve > dpos::Units::ZERO
                && (!require_share
                    || s.commission_credit_through(self.own_pool, self.ledger.height())
                        .is_ok())
            {
                return;
            }
        }
        panic!("bounded funded accounting did not produce mixed commission inventory");
    }
    pub fn conservation(&self) {
        let s = self.ledger.staking().unwrap();
        let mut assets = 0u128;
        let penalty_outflows = if self.signed.is_some() {
            s.penalty_outflows()
        } else {
            BTreeMap::new()
        };
        let treasury = if self.signed.is_some() {
            u128::from(s.locked_treasury().get())
        } else {
            0
        };
        assert_eq!(
            penalty_outflows
                .values()
                .map(|v| u128::from(v.get()))
                .sum::<u128>(),
            treasury
        );
        for pool in s.pool_ids() {
            let d = s.diagnostics_for(pool).unwrap();
            let actual = u128::from(d.backing.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native;
            assert_eq!(
                actual,
                u128::from(self.initial_backing[&pool].get())
                    + d.funded_rewards
                    + d.funded_deposits
                    + d.transfer_in
                    - d.transfer_out
                    - penalty_outflows
                        .get(&pool)
                        .map_or(0, |v| u128::from(v.get()))
            );
            assets += actual;
        }
        assert_eq!(
            assets + treasury,
            self.initial_backing
                .values()
                .map(|x| u128::from(x.get()))
                .sum::<u128>()
                + (s.funded_subsidy_atoms() + s.funded_fee_atoms()) * u128::from(dpos::Q)
                + s.pool_ids()
                    .iter()
                    .map(|pool| s.diagnostics_for(*pool).unwrap().funded_deposits)
                    .sum::<u128>()
        );
    }
}

impl crate::wallet_store::pndr_recovery::DposRecoveryView for Core {
    fn commitment(&mut self, position: u64) -> crate::Result<[u8; 32]> {
        self.ledger
            .commitments()
            .get(position as usize)
            .copied()
            .ok_or(crate::WalletError::History)
    }
    fn spend(&mut self, nf: &[u8; 32]) -> crate::Result<Option<[u8; 32]>> {
        Ok(self.ledger.spends().get(nf).copied())
    }
    fn state_hash_at(&mut self, height: u64) -> crate::Result<[u8; 32]> {
        if height == 0 {
            return Ok(self.initial.state_hash());
        }
        self.state_hashes
            .get(&height)
            .copied()
            .ok_or(crate::WalletError::History)
    }
    fn note_tree(&mut self) -> crate::Result<([u8; 32], u64)> {
        Ok((self.ledger.root(), self.ledger.tree_size()))
    }
    fn staking(&mut self) -> crate::Result<Option<cec_ledger::staking::State>> {
        Ok(self.ledger.staking().cloned())
    }
    fn accepted_root(&mut self, root: &[u8; 32]) -> crate::Result<bool> {
        Ok(self.ledger.accepted_roots().contains(root))
    }
    fn applied(&mut self, tx: &[u8; 32]) -> crate::Result<Option<(u64, u32)>> {
        Ok(self.ledger.applied().get(tx).copied())
    }
    fn payment_count(&self) -> crate::Result<u64> {
        Ok(self.ledger.committed_payments().len() as u64)
    }
    fn payment(&mut self, index: u64) -> crate::Result<PublicPaymentRow> {
        self.pages
            .payment(index)
            .map_err(|_| crate::WalletError::History)
    }
}

fn limits() -> WriterResourceLimits {
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}
/// A real child stops after durable Stage, before Activate; reopens the SAME guard.
pub(super) fn stage_child() -> bool {
    let Ok(root) = std::env::var("CEC_S06_P1_STAGE_CHILD") else {
        return false;
    };
    let root = std::path::PathBuf::from(root);
    let pins: [[u8; 32]; 4] =
        serde_json::from_slice(&std::fs::read(root.join("pins.json")).unwrap()).unwrap();
    let trust = InitializationTrust {
        genesis: genesis::Trust {
            artifact: pins[0],
            proof: pins[1],
            policy: pins[2],
        },
        descriptor: pins[3],
    };
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam_with_limits(config(&root, 0), ledger, limits()).unwrap();
    let ledger = writer.snapshot().unwrap();
    let h = ledger.height() + 1;
    let (seconds, nanos): (u64, u32) =
        serde_json::from_slice(&std::fs::read(root.join("stage-time.json")).unwrap()).unwrap();
    let mut engine = [91; 32];
    engine[..8].copy_from_slice(&h.to_le_bytes());
    let ctx = BlockContext {
        height: h,
        time: Some(ConsensusTime {
            seconds: seconds as i64,
            nanos,
        }),
        engine_hash: Some(engine),
    };
    let powers = |height| {
        let mut p = ledger
            .staking()
            .unwrap()
            .authority_at(height)
            .unwrap()
            .into_iter()
            .map(|v| NativePower {
                consensus: v.consensus,
                power: v.power,
            })
            .collect::<Vec<_>>();
        p.sort_by_key(|p| p.consensus);
        p
    };
    let native = NativeBlockInput {
        current: powers(h),
        next: powers(h + 1),
        evidence_hash: [188; 32],
        evidence: vec![],
    };
    let entry = std::fs::read(root.join("stage-entry.bin")).unwrap();
    let entries = if entry.is_empty() {
        vec![]
    } else {
        vec![entry]
    };
    let record = writer
        .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
        .unwrap();
    assert!(!record.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
    std::process::exit(73);
}

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s08_retirement_tests.rs"]
mod s08_retirement_tests;
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s08_rotation_tests.rs"]
mod s08_rotation_tests;

// These tests require the genuine signed-history observer, like retirement and
// rotation above; a non-fault wallet build must not substitute a weaker helper.
#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "dpos_s08_emergency_removal_tests.rs"]
mod s08_emergency_removal_tests;

#[path = "dpos_s08_rotation_removal_tests.rs"]
mod s08_rotation_removal_tests;
