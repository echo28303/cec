//! One fresh protected owner, real local services and original-account recovery.
//! The enclosing empty-filesystem launcher exposes only encrypted account paths
//! from ordinary storage. This fixture never loads retained campaign authority.
use crate::{Result, WalletError};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{Id, cj, pndr_wallet_s01b_binding as binding};
use ed25519_dalek::SigningKey;
use rand_core::{OsRng, RngCore};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    ffi::CString,
    fs::{self, OpenOptions},
    io::Write,
    os::unix::{
        ffi::OsStrExt,
        fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant},
};

#[path = "wallet_w06_w10_s06_certificates.rs"]
pub(crate) mod certificates;
#[path = "../../cec-abci/src/nam_fixtures.rs"]
pub(crate) mod financial_fixture;
#[path = "../../cec-abci/src/s07_fixture.rs"]
pub(crate) mod signed_fixture;

const AUTHORIZATION_SCHEMA: &str = "cec-wallet-w04-w05-s01b-local-network-authorization-v1";
const HISTORY_ADDRESS: &str = "127.0.0.1:29201";
pub(crate) fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
}
pub(crate) fn random() -> Id {
    let mut value = [0; 32];
    OsRng.fill_bytes(&mut value);
    value
}
fn hash(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
pub(crate) fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
}
pub(crate) fn write(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}
pub(crate) fn save(path: &Path, value: &Value) {
    write(path, &serde_json::to_vec(value).unwrap());
}
fn tmpfs(path: &Path) {
    let name = CString::new(path.as_os_str().as_bytes()).unwrap();
    let mut info: libc::statfs = unsafe { std::mem::zeroed() };
    assert_eq!(unsafe { libc::statfs(name.as_ptr(), &mut info) }, 0);
    assert_eq!(info.f_type, libc::TMPFS_MAGIC);
}
fn retained_runtime_resume() -> bool {
    [
        "CEC_S01B_RESUME_PROTECTION",
        "CEC_S08_RESUME_PROTECTION",
        "CEC_W06_W10_S05B_RESUME_CAPTURE",
        "CEC_W04_W05_S09_RESUME_PROTECTED",
        "CEC_W04_W05_S09_RESUME_OWNER",
        "CEC_W04_W05_S10_RESUME_SAVED",
        "CEC_W04_W05_S10_RESUME_COMPLETE_SET",
        "CEC_W04_W05_S10_RESUME_PRE_FENCE",
        "CEC_S01B_RESUME_OWNER_BEFORE_FIRST_DELIVERY",
        "CEC_S01B_RESUME_OWNER_UNKNOWN_BEFORE_START",
        "CEC_S01B_RESUME_AFTER_PAUSE_REOPEN",
        "CEC_S01B_RESUME_IMPORT_BEFORE_FENCE",
        "CEC_S01B_RESUME_FENCED_RESTORATION",
        "CEC_S01B_RESUME_COMPLETED_RESTORATION",
    ]
    .into_iter()
    .any(|name| std::env::var(name).as_deref() == Ok("1"))
}
pub(crate) fn isolation() {
    assert_eq!(std::env::var("CEC_S01B_ISOLATED").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    tmpfs(Path::new("/"));
    tmpfs(root());
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    let interfaces = fs::read_to_string("/proc/net/dev").unwrap();
    assert!(
        interfaces
            .lines()
            .skip(2)
            .all(|line| line.split(':').next().unwrap().trim() == "lo")
    );
    if !retained_runtime_resume() {
        assert!(!root().join("w").exists(), "fresh service state required");
    }
}

#[derive(serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct Selection {
    schema: String,
    roles: BTreeMap<String, Role>,
    source_files_sha256: BTreeMap<String, String>,
}
#[derive(Clone, serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Role {
    pub path: PathBuf,
    pub sha256_hex: String,
}
impl Role {
    pub(crate) fn pin(&self) -> crate::pndr_owner_runtime::PinnedFile {
        crate::pndr_owner_runtime::PinnedFile {
            path: self.path.clone(),
            sha256_hex: self.sha256_hex.clone(),
        }
    }
    pub(crate) fn archive(&self) -> crate::pndr_recovery_kit::ArchiveWorkerPin {
        crate::pndr_recovery_kit::ArchiveWorkerPin {
            path: self.path.clone(),
            sha256: hex::decode(&self.sha256_hex).unwrap().try_into().unwrap(),
        }
    }
}
pub(crate) fn roles() -> BTreeMap<String, Role> {
    selected_roles("cec-wallet-w04-w05-s01b-artifacts-v1")
}
pub(crate) fn selected_roles(schema: &str) -> BTreeMap<String, Role> {
    let path = PathBuf::from(
        std::env::var_os("CEC_S01B_ROLES").expect("explicit current artifact selection"),
    );
    let bytes = fs::read(path).unwrap();
    assert!(bytes.len() <= 262144);
    let selected: Selection = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(selected.schema, schema);
    assert!(!selected.source_files_sha256.is_empty());
    for role in selected.roles.values() {
        assert!(role.path.is_absolute());
        assert_eq!(
            hex::encode(hash(&fs::read(&role.path).unwrap())),
            role.sha256_hex
        );
        assert_eq!(
            role.path.file_name().unwrap().to_str().unwrap(),
            role.sha256_hex
        );
    }
    selected.roles
}

/// The current public history server requires exactly the successor rosters
/// named by signed hash transitions, rather than every generated roster file.
pub(crate) fn s08_roster_pins(history: &Path, target: u64) -> Vec<Value> {
    let mut needed = std::collections::BTreeSet::new();
    for height in 1..=target {
        let raw = fs::read(history.join(format!("block-{height}.json"))).unwrap();
        let value: Value = serde_json::from_slice(&raw).unwrap();
        let result = value.get("result").unwrap_or(&value);
        let header = &result["block"]["header"];
        let current = id(&header["validators_hash"]);
        let next = id(&header["next_validators_hash"]);
        if current != next {
            needed.insert(height + 1);
        }
    }
    needed
        .into_iter()
        .map(|height| {
            let path = history.join(format!("validators-{height}.json"));
            let raw = fs::read(&path).unwrap();
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            json!({"height":height,"sha256":hex::encode(hash(&raw)),"bytes":raw.len()})
        })
        .collect()
}
pub(crate) struct NativeFixture {
    pub run: PathBuf,
    pub genesis: Arc<ApplicationGenesis>,
    pub engine: PathBuf,
    pub history: PathBuf,
    pub roles: BTreeMap<String, Role>,
    pub history_trust: PathBuf,
    // Fresh R5 financial custody only; never included in environment/exports.
    pub certificates: std::cell::RefCell<Option<certificates::Custody>>,
}
impl NativeFixture {
    /// Open the exact retained runtime without creating or rewriting inputs.
    pub(crate) fn load_existing(selected_roles: BTreeMap<String, Role>) -> Self {
        let native = root().join("native");
        let engine = native.join("public/engine-genesis.json");
        let history = native.join("public/blocks");
        let authorization = fs::read(native.join("pndr-local-authorization.json")).unwrap();
        let permit = cj::parse(&authorization, 262144).unwrap();
        assert_eq!(permit["schema_version"], AUTHORIZATION_SCHEMA);
        let bound = binding::verify(&permit["pndr_binding"]).unwrap();
        for name in binding::ROLES {
            assert_eq!(bound.workers[name].path, selected_roles[name].path);
            assert_eq!(
                hex::encode(bound.workers[name].sha256),
                selected_roles[name].sha256_hex
            );
        }
        for (name, field) in [
            ("helper", "observer_sha256_hex"),
            ("engine", "engine_sha256_hex"),
            ("engine_guard", "guard_sha256_hex"),
        ] {
            assert_eq!(
                permit["native_artifacts"][field],
                selected_roles[name].sha256_hex
            );
        }
        // Each role is independently bound by the original permit above.
        let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
        let genesis = Arc::new(
            ApplicationGenesis::load_dpos_s06_local(
                &selected_roles["helper"].path,
                &engine,
                id(&permit["engine_genesis_sha256_hex"]),
                id(&permit["config_hash_hex"]),
                profile.artifacts(),
                profile.trust(),
                &authorization,
            )
            .unwrap(),
        );
        Self {
            run: root().to_owned(),
            genesis,
            engine,
            history,
            history_trust: native.join("history-trust"),
            roles: selected_roles,
            certificates: std::cell::RefCell::new(None),
        }
    }
    /// Continue the original initialized allocation using only its retained
    /// public bootstrap. No fixture driver, signing key, or new permit is made.
    fn load_retained(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        let retained = root().join("public-retained");
        let native = root().join("native");
        directory(&native);
        let public = native.join("public");
        directory(&public);
        let copy = |from: &Path, to: &Path| {
            let metadata = fs::symlink_metadata(from).unwrap();
            assert!(metadata.is_file() && metadata.len() <= 32 * 1024 * 1024);
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o400);
            write(to, &fs::read(from).unwrap());
            // The retained-history reader requires exact owner-read-only
            // public files, including both manifest and raw block/commit data.
            fs::set_permissions(to, fs::Permissions::from_mode(0o400)).unwrap();
        };
        let engine = public.join("engine-genesis.json");
        copy(&retained.join("engine-genesis.json"), &engine);
        let authorization = fs::read(retained.join("pndr-local-authorization.json")).unwrap();
        assert!(authorization.len() <= 262144);
        let permit = cj::parse(&authorization, 262144).unwrap();
        assert_eq!(permit["schema_version"], AUTHORIZATION_SCHEMA);
        let selected = &permit["pndr_binding"];
        let original_binding = binding::verify(selected).unwrap();
        assert_eq!(original_binding.owners[0].owner_key, owner);
        for name in binding::ROLES {
            let old = &original_binding.workers[name];
            assert_eq!(old.path, roles[name].path);
            assert_eq!(hex::encode(old.sha256), roles[name].sha256_hex);
        }
        // The coordinator executes the provider/current-discovery artifact.
        assert_eq!(roles["coordinator"].path, roles["provider"].path);
        assert_eq!(
            roles["coordinator"].sha256_hex,
            roles["provider"].sha256_hex
        );
        for (name, field) in [
            ("helper", "observer_sha256_hex"),
            ("engine", "engine_sha256_hex"),
            ("engine_guard", "guard_sha256_hex"),
        ] {
            assert_eq!(permit["native_artifacts"][field], roles[name].sha256_hex);
        }
        write(
            &native.join("pndr-local-authorization.json"),
            &authorization,
        );
        let profile = native.join("profile");
        directory(&profile);
        for name in [
            "nam-parameters.bin",
            "nam-verifier.bin",
            "Cargo.lock",
            "initialization-trust.json",
        ] {
            copy(&retained.join("profile").join(name), &profile.join(name));
        }
        // Recreate only the same literal public, unlaunched validator config
        // whose path and digest the original permit authenticates.
        let validators = native.join("validators");
        directory(&validators);
        let nodes = permit["nodes"].as_array().unwrap();
        assert_eq!(nodes.len(), 4);
        for (index, node) in nodes.iter().enumerate() {
            let folder = validators.join(format!("v{index}"));
            directory(&folder);
            let config = folder.join("signed-fixture-config");
            assert_eq!(
                node["engine_config_path"].as_str().unwrap(),
                config.to_str().unwrap()
            );
            let bytes = b"S01B signed-history component; cadence_ms=12000; epoch_blocks=5\n";
            assert_eq!(node["engine_config_sha256_hex"], hex::encode(hash(bytes)));
            write(&config, bytes);
        }
        let profile = cec_abci::cli::NamProfileFiles::load(&profile).unwrap();
        let genesis = Arc::new(
            ApplicationGenesis::load_dpos_s06_local(
                &roles["helper"].path,
                &engine,
                id(&permit["engine_genesis_sha256_hex"]),
                id(&permit["config_hash_hex"]),
                profile.artifacts(),
                profile.trust(),
                &authorization,
            )
            .unwrap(),
        );
        assert_eq!(
            genesis.ledger().staking().unwrap().config().epoch_blocks(),
            5
        );
        assert_eq!(
            cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
        let history = public.join("blocks");
        directory(&history);
        copy(
            &retained.join("history/manifest.json"),
            &history.join("manifest.json"),
        );
        let manifest: Value =
            serde_json::from_slice(&fs::read(history.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest["schema"], "cec-retained-checkpoint-history-v3");
        assert_eq!(manifest["checkpoint_format"], "cometbft_result_v1");
        assert_eq!(manifest["archived_height"], 2);
        assert_eq!(manifest["checkpoints"].as_array().unwrap().len(), 2);
        for height in 1..=3 {
            let name = format!("validators-{height}.json");
            let from = retained.join("history").join(&name);
            if from.exists() {
                copy(&from, &history.join(name));
            }
        }
        for height in 1..=2 {
            let entry = &manifest["checkpoints"][height as usize - 1];
            assert_eq!(entry["height"], height);
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{height}.json");
                copy(&retained.join("history").join(&name), &history.join(&name));
                let bytes = fs::read(history.join(name)).unwrap();
                assert_eq!(entry[format!("{kind}_sha256")], hex::encode(hash(&bytes)));
                assert_eq!(entry[format!("{kind}_bytes")], bytes.len());
            }
            let replay =
                VerifiedReplay::replay(&genesis, &roles["helper"].path, &engine, &history, height)
                    .unwrap();
            assert_eq!(
                entry["replay"]["state_hash_hex"],
                hex::encode(replay.ledger().state_hash())
            );
            assert_eq!(
                entry["replay"]["root_hex"],
                hex::encode(replay.ledger().root())
            );
            assert_eq!(entry["replay"]["tree_size"], replay.ledger().tree_size());
            assert_eq!(
                entry["replay"]["engine_block_hash_hex"],
                hex::encode(replay.native_tip())
            );
        }
        write(&root().join("clock"), &112u64.to_be_bytes());
        write(&root().join("funding-origin"), &112u64.to_be_bytes());
        let history_trust = native.join("history-trust");
        let trust = profile.trust();
        save(
            &history_trust,
            &json!({"schema":crate::pndr_owner_restore::WALLET_S01B_HISTORY_SOURCE_SCHEMA,
            "history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,
            "profile":"wallet-w04-w05-s01b-local-v1","source":{"schema":crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA,
            "engine_genesis_sha256_hex":hex::encode(genesis.engine_sha256()),"address":HISTORY_ADDRESS},
            "genesis_artifact_hex":hex::encode(trust.genesis.artifact),"proof_hex":hex::encode(trust.genesis.proof),
            "policy_hex":hex::encode(trust.genesis.policy),"descriptor_hex":hex::encode(trust.descriptor),
            "local_authorization_b64":cec_api::encode(&authorization)},
            "history_helper_path":roles["helper"].path,"history_helper_sha256_hex":roles["helper"].sha256_hex,"binding":selected}),
        );
        Self {
            run: root().to_owned(),
            genesis,
            engine,
            history,
            roles,
            history_trust,
            certificates: std::cell::RefCell::new(None),
        }
    }
    /// Genuine cryptography and nonzero signed empty history. The existing
    /// generic Go signed-history driver is used with a freshly authenticated
    /// 12-second/five-block profile; no S07/S06 runtime permit is reused.
    pub(crate) fn build(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(roles, owner, false, root(), false, false, None)
    }
    pub(crate) fn build_s02(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(roles, owner, true, root(), false, false, None)
    }
    /// Exact fresh S05B signed funded history, independent of historical S09.
    pub(crate) fn build_s05b(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(
            roles,
            owner,
            true,
            Path::new(cec_core::pndr_wallet_s05b_binding::RUN_ROOT),
            false,
            false,
            None,
        )
    }
    pub(crate) fn build_gui_s11(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind_with_clock(
            roles,
            owner,
            true,
            Path::new(cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT),
            false,
            false,
            None,
            Some(crate::wallet_w06_w10_s05b_native::gui_s11::current_seconds()),
            2,
        )
    }
    /// Fresh S09 cryptographic history; no historical permit is reselected.
    pub(crate) fn build_s09(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(
            roles,
            owner,
            true,
            Path::new(cec_core::pndr_wallet_s09_binding::RUN_ROOT),
            true,
            false,
            None,
        )
    }
    /// Fresh S10 Linux authority, established before recovery custody exists.
    pub(crate) fn build_s10(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(
            roles,
            owner,
            true,
            Path::new(cec_core::pndr_wallet_s10_binding::RUN_ROOT),
            false,
            true,
            None,
        )
    }
    /// One fresh S06 signer lives independently of cold wallet processes.
    pub(crate) fn build_w06_s06(
        roles: BTreeMap<String, Role>,
        owner: Id,
    ) -> (Self, signed_fixture::Driver) {
        let mut driver = None;
        let fixture = Self::build_kind(
            roles,
            owner,
            true,
            crate::wallet_w06_w10_s05b_native::root(),
            false,
            false,
            Some(&mut driver),
        );
        (fixture, driver.unwrap())
    }
    /// Install signing ownership in the finite caller before any fallible
    /// initialization, enrollment or publication can unwind.
    pub(crate) fn build_w06_s06_carried(
        roles: BTreeMap<String, Role>,
        owner: Id,
        driver: &mut Option<signed_fixture::Driver>,
    ) -> Self {
        assert!(driver.is_none());
        Self::build_kind(
            roles,
            owner,
            true,
            crate::wallet_w06_w10_s05b_native::root(),
            false,
            false,
            Some(driver),
        )
    }
    /// Fresh unfunded S07-R1 original-factor setup, with finite bootstrap signer.
    pub(crate) fn build_s07r1(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        Self::build_kind(
            roles,
            owner,
            false,
            Path::new(cec_core::pndr_wallet_s07r1_binding::RUN_ROOT),
            false,
            false,
            None,
        )
    }
    /// S09 uses only the authenticated H1/H2 bootstrap; the signer is joined
    /// before this returns, so no further signing state is reconstructed.
    pub(crate) fn build_w06_s09(
        roles: BTreeMap<String, Role>,
        owner: Id,
        route: cec_core::pndr_wallet_w06_s09_binding::Route,
    ) -> Self {
        assert_eq!(
            cec_core::pndr_wallet_w06_s09_binding::for_root(Path::new(route.root)),
            Some(route)
        );
        Self::build_kind(
            roles,
            owner,
            true,
            Path::new(route.root),
            false,
            false,
            None,
        )
    }
    /// Fresh unfunded onboarding setup, with signed 12s/five-block bootstrap.
    pub(crate) fn build_w06_s10(
        roles: BTreeMap<String, Role>,
        owner: Id,
        route: cec_core::pndr_wallet_w06_s10_binding::Route,
    ) -> Self {
        assert_eq!(
            cec_core::pndr_wallet_w06_s10_binding::for_root(Path::new(route.root)),
            Some(route)
        );
        Self::build_kind(
            roles,
            owner,
            false,
            Path::new(route.root),
            false,
            false,
            None,
        )
    }
    /// S13 selects fresh signed history independently of any future wallet.
    pub(crate) fn build_gui_s13(
        roles: BTreeMap<String, Role>,
        admission_public_key: Id,
        clock_seconds: u64,
    ) -> Self {
        let route = cec_core::pndr_wallet_w06_s10_binding::ROUTES[0];
        Self::build_kind_with_clock(
            roles,
            admission_public_key,
            false,
            Path::new(route.root),
            false,
            false,
            None,
            Some(clock_seconds),
            10,
        )
    }
    /// Fresh S08 enrollment over the existing generic protected-owner profile.
    /// The launcher exposes a NEW private backing at the generic logical root;
    /// no historical state, signing identity, permit or clock is selected.
    pub(crate) fn build_s08(roles: BTreeMap<String, Role>, owner: Id) -> Self {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs();
        Self::build_kind_with_clock(
            roles,
            owner,
            false,
            root(),
            false,
            false,
            None,
            Some(now),
            10,
        )
    }
    fn build_kind(
        roles: BTreeMap<String, Role>,
        owner: Id,
        s02: bool,
        run: &Path,
        s09: bool,
        s10: bool,
        retained_driver: Option<&mut Option<signed_fixture::Driver>>,
    ) -> Self {
        Self::build_kind_with_clock(roles, owner, s02, run, s09, s10, retained_driver, None, 2)
    }
    #[allow(clippy::too_many_arguments)]
    fn build_kind_with_clock(
        roles: BTreeMap<String, Role>,
        owner: Id,
        s02: bool,
        run: &Path,
        s09: bool,
        s10: bool,
        retained_driver: Option<&mut Option<signed_fixture::Driver>>,
        current_clock: Option<u64>,
        history_target: u64,
    ) -> Self {
        let w06_s10 = cec_core::pndr_wallet_w06_s10_binding::for_root(run);
        let w06_s09 = cec_core::pndr_wallet_w06_s09_binding::for_root(run);
        let r2 = cec_core::pndr_wallet_w06_s06_r2_binding::for_root(run);
        let w06_s06 = r2.is_some() || cec_core::pndr_wallet_w06_s06_binding::is_fixture_root(run);
        let s05b = cec_core::pndr_wallet_s05b_binding::is_fixture_root(run);
        let gui_s11 = cec_core::pndr_wallet_gui_s11_binding::is_fixture_root(run);
        let s07r1 = cec_core::pndr_wallet_s07r1_binding::is_fixture_root(run);
        let native = run.join("native");
        directory(&native);
        let public = native.join("public");
        directory(&public);
        let r5 = r2.is_some_and(|route| {
            matches!(
                route.profile,
                "wallet-w06-w10-s06-r5-primary-local-v1"
                    | "wallet-w06-w10-s06-r5-replacement-local-v1"
                    | "wallet-w06-w10-s06-r5-final-local-v1"
            )
        });
        let mut certificates =
            r5.then(|| certificates::Custody::provision(&native.join("cec-certificates")));
        let cec_keys: Option<[SigningKey; 4]> =
            (!r5).then(|| std::array::from_fn(|_| SigningKey::from_bytes(&random())));
        let native_keys: [SigningKey; 4] =
            std::array::from_fn(|_| SigningKey::from_bytes(&random()));
        let public_keys = certificates.as_ref().map_or_else(
            || {
                cec_keys
                    .as_ref()
                    .unwrap()
                    .each_ref()
                    .map(|key| key.verifying_key().to_bytes())
            },
            certificates::Custody::public_keys,
        );
        let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
        let mut fixture = if s02 {
            financial_fixture::financial_handover::fixture_with_native_keys_and_liquid_owner(
                &public_keys,
                artifacts.clone(),
                &native_keys,
                owner,
            )
        } else {
            financial_fixture::financial_handover::fixture_with_native_keys(
                &public_keys,
                artifacts.clone(),
                &native_keys,
            )
        };
        if s02 {
            let opening = fixture.genesis.opening(0).unwrap();
            assert_eq!(opening.owner.bytes(), owner);
            assert_eq!(opening.amount, 1000);
        }
        let binding_schema = if w06_s10.is_some() {
            cec_core::pndr_wallet_w06_s10_binding::SCHEMA
        } else if let Some(route) = w06_s09 {
            route.schema
        } else if let Some(route) = r2 {
            route.schema
        } else if w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::SCHEMA
        } else if s07r1 {
            cec_core::pndr_wallet_s07r1_binding::SCHEMA
        } else if s05b {
            cec_core::pndr_wallet_s05b_binding::SCHEMA
        } else if gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::SCHEMA
        } else if s10 {
            cec_core::pndr_wallet_s10_binding::SCHEMA
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::SCHEMA
        } else if s02 {
            cec_core::pndr_wallet_s02_binding::SCHEMA
        } else {
            binding::SCHEMA
        };
        let authorization_schema = if w06_s10.is_some() {
            cec_core::pndr_wallet_w06_s10_binding::AUTHORIZATION_SCHEMA
        } else if let Some(route) = w06_s09 {
            route.authorization
        } else if let Some(route) = r2 {
            route.authorization
        } else if w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
        } else if s07r1 {
            cec_core::pndr_wallet_s07r1_binding::AUTHORIZATION_SCHEMA
        } else if s05b {
            cec_core::pndr_wallet_s05b_binding::AUTHORIZATION_SCHEMA
        } else if gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::AUTHORIZATION_SCHEMA
        } else if s10 {
            cec_core::pndr_wallet_s10_binding::AUTHORIZATION_SCHEMA
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::AUTHORIZATION_SCHEMA
        } else if s02 {
            cec_core::pndr_wallet_s02_binding::AUTHORIZATION_SCHEMA
        } else {
            AUTHORIZATION_SCHEMA
        };
        drop(cec_keys);
        let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
        descriptor["schema_version"] = json!("cec-network-dpos-s06-local-v3");
        descriptor["staking"] = json!({"initial_height":1,"protocol_minimum":1,
            "trust_seconds":3000,"evidence_seconds":3600,"unbonding_seconds":4200,
            "local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity())});
        fixture.descriptor = cj::encode(&descriptor).unwrap();
        fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
        let initial = fixture.ledger(&cec_crypto::NativeCrypto::new());
        assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
        assert_eq!(
            cec_core::pndr_s28_capacity::DposS06Local::BLOCK_INTERVAL_MS,
            12000
        );
        let state = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: initial.context().config,
        };
        let powers = initial.staking().unwrap().authority_at(1).unwrap();
        let validators = native_keys.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),
            "power":powers.iter().find(|power| power.consensus == key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
        let retain_driver = retained_driver.is_some();
        let mut local_driver = None;
        let driver_slot = retained_driver.unwrap_or(&mut local_driver);
        *driver_slot = Some(if current_clock.is_some() {
            // Retain private initialization and every exact request BEFORE
            // handing them to this fresh signer. These owner-only transcripts
            // permit reconciliation; they never authorize repeating a duty.
            signed_fixture::Driver::with_retained_timeout(
                &roles["signed_fixture"].path,
                &public,
                Duration::from_secs(600),
            )
        } else if r2.is_some() {
            signed_fixture::Driver::with_owned_lifetime(&roles["signed_fixture"].path, &public)
        } else {
            signed_fixture::Driver::with_timeout(
                &roles["signed_fixture"].path,
                &public,
                if w06_s06 {
                    crate::wallet_w06_w10_s06_native::signer_remaining()
                } else {
                    Duration::from_secs(600)
                },
            )
        });
        let driver = driver_slot.as_mut().unwrap();
        let mut init_request = json!({"op":"init","chain_id":initial.chain_id(),"app_state_hex":hex::encode(state.encode().unwrap()),
            "app_hash_hex":hex::encode(initial.state_hash()),"validators":validators});
        if let Some(now) = current_clock {
            init_request["initial_seconds"] = json!(now - (history_target - 1) * 12);
            init_request["initial_nanos"] = json!(123);
        }
        let initialized = driver.call(init_request);
        drop(native_keys);
        let engine = public.join("engine-genesis.json");
        let workers = binding::ROLES
            .into_iter()
            .map(|name| {
                let role = &roles[name];
                (
                    name.to_owned(),
                    json!({"path":role.path,"sha256_hex":role.sha256_hex,"abi":binding::abi(name)}),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let restored_root = if let Some(route) = w06_s10 {
            route.restored
        } else if let Some(route) = w06_s09 {
            route.restored
        } else if let Some(route) = r2 {
            route.restored
        } else if w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::RESTORED_OWNER_ROOT
        } else if s07r1 {
            cec_core::pndr_wallet_s07r1_binding::RESTORED_OWNER_ROOT
        } else if s05b {
            cec_core::pndr_wallet_s05b_binding::RESTORED_OWNER_ROOT
        } else if gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::RESTORED_OWNER_ROOT
        } else if s10 {
            cec_core::pndr_wallet_s10_binding::RESTORED_OWNER_ROOT
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::RESTORED_OWNER_ROOT
        } else {
            binding::RESTORED_OWNER_ROOT
        };
        let owner_root = if let Some(route) = w06_s10 {
            route.owner
        } else if let Some(route) = w06_s09 {
            route.owner
        } else if let Some(route) = r2 {
            route.owner
        } else if w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::OWNER_ROOT
        } else if s07r1 {
            cec_core::pndr_wallet_s07r1_binding::OWNER_ROOT
        } else if s05b {
            cec_core::pndr_wallet_s05b_binding::OWNER_ROOT
        } else if gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::OWNER_ROOT
        } else if s10 {
            cec_core::pndr_wallet_s10_binding::OWNER_ROOT
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::OWNER_ROOT
        } else {
            binding::OWNER_ROOT
        };
        let mut selected = json!({"schema_version":binding_schema,"restored_owner_root":restored_root,
            "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
            "owners":[{"owner":"alice","owner_key_hex":hex::encode(owner),"owner_root":owner_root,"endpoint_root":run.join("p")}],"workers":workers});
        if w06_s10.is_some() {
            cec_core::pndr_wallet_w06_s10_binding::verify(&selected).unwrap();
        } else if let Some(route) = w06_s09 {
            selected["import_owner_root"] = json!(route.import_root);
            selected["return_owner_root"] = json!(route.return_root);
            let dispatch_seed = zeroize::Zeroizing::new(random());
            let dispatch = SigningKey::from_bytes(&dispatch_seed);
            let public = dispatch.verifying_key().to_bytes();
            write(&native.join("s09-dispatch-seed"), dispatch_seed.as_slice());
            write(&native.join("s09-dispatch-key"), &public);
            fs::set_permissions(
                native.join("s09-dispatch-key"),
                fs::Permissions::from_mode(0o400),
            )
            .unwrap();
            selected["dispatch_key_hex"] = json!(hex::encode(public));
            cec_core::pndr_wallet_w06_s09_binding::verify(&selected).unwrap();
        } else if r2.is_some() {
            cec_core::pndr_wallet_w06_s06_r2_binding::verify(&selected).unwrap();
        } else if w06_s06 {
            cec_core::pndr_wallet_w06_s06_binding::verify(&selected).unwrap();
        } else if s07r1 {
            cec_core::pndr_wallet_s07r1_binding::verify(&selected).unwrap();
        } else if s05b {
            cec_core::pndr_wallet_s05b_binding::verify(&selected).unwrap();
        } else if gui_s11 {
            cec_core::pndr_wallet_gui_s11_binding::verify(&selected).unwrap();
        } else if s10 {
            cec_core::pndr_wallet_s10_binding::verify(&selected).unwrap();
        } else if s09 {
            cec_core::pndr_wallet_s09_binding::verify(&selected).unwrap();
        } else if s02 {
            cec_core::pndr_wallet_s02_binding::verify(&selected).unwrap();
        } else {
            binding::verify(&selected).unwrap();
        }
        let validators_root = native.join("validators");
        directory(&validators_root);
        let nodes = initial.descriptor().members().iter().enumerate().map(|(index, member)| {
            let folder = validators_root.join(format!("v{index}")); directory(&folder);
            let config = folder.join("signed-fixture-config");
            // This public input identifies the unlaunched native configuration.
            // There is no Comet process or application API in this fixture.
            write(&config, if w06_s09.is_some() { b"W06 S09 signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else if w06_s06 { b"W06 S06 signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else if s05b { b"S05B signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else if gui_s11 { b"GUI S11 signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else if s10 { b"S10 signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else if s09 { b"S09 signed-history component; cadence_ms=12000; epoch_blocks=5\n" } else { b"S01B signed-history component; cadence_ms=12000; epoch_blocks=5\n" });
            let pool = fixture.genesis.partition().pools().iter().find(|pool| pool.registration.consensus == member.comet_public_key).unwrap();
            json!({"cec_public_key_hex":hex::encode(member.cec_public_key),"comet_public_key_hex":hex::encode(member.comet_public_key),
                "transport_peer_id":member.transport_peer_id.to_string(),"engine_node_id":format!("{:040x}", index+1),
                "api_address":format!("127.0.0.1:{}", if w06_s06 && index==1 {29201} else {29300+index}),"abci_address":format!("127.0.0.1:{}",29400+index),
                "engine_rpc":format!("127.0.0.1:{}",29500+index),"engine_p2p_address":format!("127.0.0.1:{}",29600+index),
                "transport_address":format!("/ip4/127.0.0.1/tcp/{}",29700+index),
                "engine_config_path":config,"engine_config_sha256_hex":hex::encode(hash(&fs::read(&config).unwrap())),
                "pool_id_hex":hex::encode(pool.registration.pool),"operator_public_key_hex":hex::encode(pool.registration.operator),"initial_power":pool.power})
        }).collect::<Vec<_>>();
        let profile = native.join("profile");
        directory(&profile);
        write(
            &profile.join("nam-parameters.bin"),
            artifacts.parameter_bytes(),
        );
        write(
            &profile.join("nam-verifier.bin"),
            artifacts.verifier_bytes(),
        );
        write(
            &profile.join("Cargo.lock"),
            include_bytes!("../../../Cargo.lock"),
        );
        save(
            &profile.join("initialization-trust.json"),
            &json!({"schema":"cec-nam-initialization-trust-v1",
            "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
        );
        let context = initial.context();
        let authorization = json!({"schema_version":authorization_schema,"run_id":hex::encode(&random()[..16]),
            "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),
            "genesis_hash_hex":hex::encode(initial.genesis_hash()),"engine_genesis_sha256_hex":initialized["genesis_sha256"],
            "proof_profile_id_hex":hex::encode(artifacts.identity()),"genesis_artifact_hex":hex::encode(fixture.trust.genesis.artifact),
            "resource_policy_id_hex":hex::encode(fixture.trust.genesis.policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),
            "nodes":nodes,"local_profile_hex":hex::encode(cec_core::pndr_s28_capacity::DposS06Local::identity()),
            "native_artifacts":{"engine_sha256_hex":roles["engine"].sha256_hex,"guard_sha256_hex":roles["engine_guard"].sha256_hex,"observer_sha256_hex":roles["helper"].sha256_hex},
            "optional_selection":{"max_public_bytes":1048576,"max_work":"2000000"},"pndr_binding":selected});
        let authorization = cj::encode(&authorization).unwrap();
        write(
            &native.join("pndr-local-authorization.json"),
            &authorization,
        );
        let genesis = Arc::new(
            ApplicationGenesis::load_dpos_s06_local(
                &roles["helper"].path,
                &engine,
                id(&initialized["genesis_sha256"]),
                context.config,
                artifacts,
                &fixture.trust,
                &authorization,
            )
            .unwrap(),
        );
        let history = public.join("blocks");
        if let Some(custody) = certificates.as_mut() {
            custody.initialize(genesis.ledger());
        }
        let mut replay: Option<VerifiedReplay> = None;
        let mut checkpoints = Vec::new();
        for height in 1..=history_target {
            let before = replay
                .as_ref()
                .map_or(genesis.ledger(), VerifiedReplay::ledger);
            let mut request = signed_fixture::BlockRequest::new(height, before.state_hash(), &[]);
            let first_time = current_clock.map_or(100, |now| now - (history_target - 1) * 12);
            request.time = Some((first_time + (height - 1) * 12, 123));
            // This authenticated DposS06 profile keeps the original four
            // identities and accepts powers in lexicographic genesis-key order.
            // It is not the separate keyed-rotation fixture capability.
            let fixed_powers = current_clock.map(|_| {
                let genesis_keys = initial
                    .staking()
                    .unwrap()
                    .authority_at(1)
                    .unwrap()
                    .iter()
                    .map(|p| p.consensus)
                    .collect::<std::collections::BTreeSet<_>>();
                assert_eq!(genesis_keys.len(), 4);
                let powers = |at| {
                    let mut rows = before.staking().unwrap().authority_at(at).unwrap();
                    rows.sort_by_key(|p| p.consensus);
                    assert!(
                        rows.iter()
                            .map(|p| p.consensus)
                            .collect::<std::collections::BTreeSet<_>>()
                            == genesis_keys,
                        "S08_FIXED_GENESIS_IDENTITIES_REQUIRED"
                    );
                    rows.into_iter().map(|p| p.power).collect::<Vec<_>>()
                };
                (powers(height), powers(height + 1))
            });
            if let Some((current, next)) = &fixed_powers {
                request.current_powers = Some(current);
                request.next_powers = Some(next);
            }
            driver.block(request);
            let deadline = Instant::now() + Duration::from_secs(30);
            let verified = if let Some(previous) =
                replay.as_ref().filter(|_| current_clock.is_some())
            {
                previous.qualification_extend_until(
                    &genesis,
                    &roles["helper"].path,
                    &engine,
                    &history,
                    height,
                    deadline,
                )
            } else if current_clock.is_some() {
                VerifiedReplay::replay_until(
                    &genesis,
                    &roles["helper"].path,
                    &engine,
                    &history,
                    height,
                    deadline,
                )
            } else {
                VerifiedReplay::replay(&genesis, &roles["helper"].path, &engine, &history, height)
            }
            .unwrap();
            if current_clock.is_some() && [1, 5, 10].contains(&height) {
                assert_eq!(verified.ledger().height(), height);
                assert_eq!(
                    verified.ledger().staking().unwrap().config().epoch_blocks(),
                    5
                );
                eprintln!(
                    "S08_BASIC_GATE verified_height={height} epoch_blocks=5 block_interval_ms=12000"
                );
            }
            let ledger = verified.ledger();
            if let Some(custody) = certificates.as_mut() {
                custody.advance(ledger, &[]).unwrap();
            }
            let mut entry = json!({"height":height,"replay":{"state_hash_hex":hex::encode(ledger.state_hash()),
                "root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"engine_block_hash_hex":hex::encode(verified.native_tip())}});
            for kind in ["block", "commit"] {
                let path = history.join(format!("{kind}-{height}.json"));
                let bytes = fs::read(&path).unwrap();
                entry[format!("{kind}_sha256")] = json!(hex::encode(hash(&bytes)));
                entry[format!("{kind}_bytes")] = json!(bytes.len());
                fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
            }
            checkpoints.push(entry);
            replay = Some(verified);
        }
        if !retain_driver {
            driver.finish();
        }
        let native_validators = if current_clock.is_some() {
            s08_roster_pins(&history, history_target)
        } else {
            Vec::new()
        };
        save(
            &history.join("manifest.json"),
            &json!({"schema":"cec-retained-checkpoint-history-v3","checkpoint_format":"cometbft_result_v1", "archived_height":history_target,"checkpoints":checkpoints,"native_validators":native_validators}),
        );
        fs::set_permissions(
            history.join("manifest.json"),
            fs::Permissions::from_mode(0o400),
        )
        .unwrap();
        write(
            &run.join("clock"),
            &current_clock.unwrap_or(112).to_be_bytes(),
        );
        write(
            &run.join("funding-origin"),
            &current_clock.unwrap_or(112).to_be_bytes(),
        );
        let history_trust = native.join("history-trust");
        save(
            &history_trust,
            &json!({"schema":if w06_s10.is_some() { cec_core::pndr_wallet_w06_s10_binding::HISTORY_SCHEMA } else if let Some(route)=w06_s09 { route.history_schema } else if let Some(route)=r2 { route.history_schema } else if w06_s06 { crate::pndr_owner_restore::WALLET_W06_S06_HISTORY_SOURCE_SCHEMA } else if s07r1 { crate::pndr_owner_restore::WALLET_S07R1_HISTORY_SOURCE_SCHEMA } else if s05b { crate::pndr_owner_restore::WALLET_S05B_HISTORY_SOURCE_SCHEMA } else if gui_s11 { cec_core::pndr_wallet_gui_s11_binding::HISTORY_SCHEMA } else if s10 { crate::pndr_owner_restore::WALLET_S10_HISTORY_SOURCE_SCHEMA } else if s09 { crate::pndr_owner_restore::WALLET_S09_HISTORY_SOURCE_SCHEMA } else if s02 { crate::pndr_owner_restore::WALLET_S02_HISTORY_SOURCE_SCHEMA } else { crate::pndr_owner_restore::WALLET_S01B_HISTORY_SOURCE_SCHEMA },
            "history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,
                "profile":if let Some(route)=w06_s10 { route.profile } else if let Some(route)=w06_s09 { route.profile } else if let Some(route)=r2 { route.profile } else if w06_s06 { cec_core::pndr_wallet_w06_s06_binding::PROFILE } else if s07r1 { cec_core::pndr_wallet_s07r1_binding::PROFILE } else if s05b { cec_core::pndr_wallet_s05b_binding::PROFILE } else if gui_s11 { cec_core::pndr_wallet_gui_s11_binding::PROFILE } else if s10 { cec_core::pndr_wallet_s10_binding::PROFILE } else if s09 { cec_core::pndr_wallet_s09_binding::PROFILE } else if s02 { "wallet-w04-w05-s02-local-v1" } else { "wallet-w04-w05-s01b-local-v1" }, "source":{"schema":crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA,
                "engine_genesis_sha256_hex":hex::encode(genesis.engine_sha256()),"address":HISTORY_ADDRESS},
                "genesis_artifact_hex":hex::encode(fixture.trust.genesis.artifact),"proof_hex":hex::encode(fixture.trust.genesis.proof),
                "policy_hex":hex::encode(fixture.trust.genesis.policy),"descriptor_hex":hex::encode(fixture.trust.descriptor),
                "local_authorization_b64":cec_api::encode(&authorization)},
            "history_helper_path":roles["helper"].path,"history_helper_sha256_hex":roles["helper"].sha256_hex,"binding":selected}),
        );
        // Retain only the explicitly public, already verified bootstrap. No
        // private fixture directory, diagnostic file, signing seed or service
        // capability crosses this separate ordinary-storage mount.
        let retained = run.join("public-retained");
        assert!(fs::read_dir(&retained).unwrap().next().is_none());
        let copy_public = |from: &Path, to: &Path| {
            assert!(fs::metadata(from).unwrap().len() <= 32 * 1024 * 1024);
            let bytes = fs::read(from).unwrap();
            write(to, &bytes);
            fs::set_permissions(to, fs::Permissions::from_mode(0o400)).unwrap();
        };
        copy_public(&engine, &retained.join("engine-genesis.json"));
        copy_public(
            &native.join("pndr-local-authorization.json"),
            &retained.join("pndr-local-authorization.json"),
        );
        let kept_profile = retained.join("profile");
        directory(&kept_profile);
        for name in [
            "nam-parameters.bin",
            "nam-verifier.bin",
            "Cargo.lock",
            "initialization-trust.json",
        ] {
            copy_public(&native.join("profile").join(name), &kept_profile.join(name));
        }
        let kept_history = retained.join("history");
        directory(&kept_history);
        copy_public(
            &history.join("manifest.json"),
            &kept_history.join("manifest.json"),
        );
        for height in 1..=history_target {
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{height}.json");
                copy_public(&history.join(&name), &kept_history.join(name));
            }
        }
        for height in 1..=history_target + 1 {
            let name = format!("validators-{height}.json");
            let path = history.join(&name);
            if path.exists() {
                copy_public(&path, &kept_history.join(name));
            }
        }
        Self {
            run: run.to_owned(),
            genesis,
            engine,
            history,
            roles,
            history_trust,
            certificates: std::cell::RefCell::new(certificates),
        }
    }
    pub(crate) fn environment(&self) -> crate::pndr_owner_setup::SetupEnvironment<'_> {
        crate::pndr_owner_setup::SetupEnvironment {
            genesis: self.genesis.clone(),
            history_helper: &self.roles["helper"].path,
            engine_genesis: &self.engine,
            history_blocks: &self.history,
            original_height: 1,
            archive_worker: self.roles["archive"].archive(),
        }
    }
}

pub(crate) struct ServiceProcess(
    Child,
    PathBuf,
    crate::protected_records::SelectedRecordKey,
    PathBuf,
);
impl ServiceProcess {
    fn start(
        role: &Role,
        args: &[&std::ffi::OsStr],
        label: &str,
        selected: &crate::protected_setup::SelectedOwner,
    ) -> Self {
        Self::start_at(root(), role, args, label, selected, false)
    }
    pub(crate) fn start_at(
        run: &Path,
        role: &Role,
        args: &[&std::ffi::OsStr],
        label: &str,
        selected: &crate::protected_setup::SelectedOwner,
        isolate_network: bool,
    ) -> Self {
        Self::start_in_view(run, role, args, label, selected, isolate_network, &[])
    }

    pub(crate) fn start_in_view(
        run: &Path,
        role: &Role,
        args: &[&std::ffi::OsStr],
        label: &str,
        selected: &crate::protected_setup::SelectedOwner,
        isolate_network: bool,
        hidden: &[&str],
    ) -> Self {
        assert!(isolate_network || hidden.is_empty());
        let captures = run.join("runtime-captures");
        if !captures.exists() {
            directory(&captures);
        }
        tmpfs(&captures);
        let log = |kind: &str| {
            OpenOptions::new()
                .create_new(true)
                .write(true)
                .mode(0o600)
                .open(captures.join(format!("{label}.{kind}")))
                .unwrap()
        };
        let mut command = if isolate_network {
            // The outer caller has the native loopback API. The Unix-only
            // coordinator keeps the existing empty-network admission check.
            let mut sandbox = Command::new("/usr/bin/bwrap");
            sandbox.args([
                "--unshare-user",
                "--unshare-pid",
                "--unshare-net",
                "--die-with-parent",
                "--bind",
                "/",
                "/",
                "--proc",
                "/proc",
                "--dev-bind",
                "/dev/null",
                "/dev/null",
                "--dev-bind",
                "/dev/urandom",
                "/dev/urandom",
                "--tmpfs",
            ]);
            sandbox
                .arg(run.join("a"))
                .arg("--tmpfs")
                .arg(run.join("b"))
                .arg("--tmpfs")
                .arg(run.join("c"))
                .args(["--tmpfs", "/inputs"]);
            for relative in hidden {
                let path = run.join(relative);
                match fs::symlink_metadata(&path) {
                    Ok(entry) if entry.is_dir() => {
                        sandbox
                            .arg("--tmpfs")
                            .arg(&path)
                            .arg("--remount-ro")
                            .arg(path);
                    }
                    Ok(entry) if entry.is_file() => {
                        sandbox.args(["--ro-bind", "/dev/null"]).arg(path);
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => panic!("unexpected service mask input"),
                }
            }
            sandbox.args(["--remount-ro", "/", "--"]).arg(&role.path);
            sandbox
        } else {
            Command::new(&role.path)
        };
        command
            .args(args)
            .env_clear()
            .env("RAYON_NUM_THREADS", "4")
            .stdin(Stdio::null())
            .stdout(log("stdout"))
            .stderr(log("stderr"));
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                let limit = libc::rlimit {
                    rlim_cur: 0,
                    rlim_max: 0,
                };
                if libc::setrlimit(libc::RLIMIT_CORE, &limit) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let saved = selected.directory().join("service-captures");
        if !saved.exists() {
            directory(&saved);
        }
        let saved_label =
            if std::env::var("CEC_S01B_RESUME_ENROLLED_BEFORE_PROTECTION").as_deref() == Ok("1") {
                format!(
                    "{label}-enrolled-continuation-{}",
                    hex::encode(&random()[..16])
                )
            } else {
                label.to_owned()
            };
        Self(
            command.spawn().unwrap(),
            captures.join(label),
            selected.records().clone(),
            saved.join(saved_label),
        )
    }
    pub(crate) fn wait_path(&mut self, path: &Path, deadline: Instant) {
        while !path.exists() {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "service stopped before readiness"
            );
            assert!(Instant::now() < deadline, "bounded service startup expired");
            std::thread::sleep(Duration::from_millis(20));
        }
    }
    pub(crate) fn expect_startup_refusal(&mut self, stage: &str, deadline: Instant) {
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(!status.success(), "service accepted a refused startup");
                let log = fs::read_to_string(self.1.with_extension("stderr")).unwrap();
                assert!(
                    log.lines()
                        .any(|line| line.starts_with("CURRENT_LOCAL_STARTUP_FAIL stage=")
                            && line.split_whitespace().nth(1) == Some(stage))
                );
                return;
            }
            assert!(
                Instant::now() < deadline,
                "service did not terminate on refused startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn stop_peer(&mut self, pid: u32, deadline: Instant) {
        let pid = i32::try_from(pid).unwrap();
        assert!(pid > 0 && self.0.try_wait().unwrap().is_none());
        // The socket peer is the real service. Signaling bwrap would
        // bypass orderly shutdown of the service and its provider children.
        assert_eq!(unsafe { libc::getpgid(pid) }, self.0.id() as i32);
        assert_eq!(unsafe { libc::kill(pid, libc::SIGTERM) }, 0);
        loop {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "service shutdown failed: {status}");
                return;
            }
            assert!(Instant::now() < deadline, "service did not stop after TERM");
            std::thread::sleep(Duration::from_millis(20));
        }
    }

    pub(crate) fn stop_child(&mut self, deadline: Instant) {
        self.stop_peer(self.0.id(), deadline);
    }

    pub(crate) fn is_live(&mut self) -> bool {
        self.0.try_wait().unwrap().is_none()
    }
}
impl Drop for ServiceProcess {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(self.0.id() as i32, libc::SIGTERM);
            }
            let end = Instant::now() + Duration::from_secs(15);
            while Instant::now() < end && self.0.try_wait().ok().flatten().is_none() {
                std::thread::sleep(Duration::from_millis(20));
            }
            if self.0.try_wait().ok().flatten().is_none() {
                unsafe {
                    libc::kill(-(self.0.id() as i32), libc::SIGKILL);
                }
                let _ = self.0.wait();
            }
        }
        // Retain bounded failed/stop diagnostics as encrypted selected binary
        // records before the enclosing tmpfs namespace disappears. Failure here
        // cannot replace the operation outcome or print the private bytes.
        for kind in ["stdout", "stderr"] {
            let result = (|| -> std::io::Result<()> {
                use std::io::Read;
                let mut bytes = zeroize::Zeroizing::new(Vec::new());
                fs::File::open(self.1.with_extension(kind))?
                    .take(1024 * 1024)
                    .read_to_end(&mut bytes)?;
                let path = self.3.with_extension(format!("{kind}.cec"));
                let sealed = self.2.seal(
                    &path,
                    crate::protected_records::RecordPurpose::BinaryOutput,
                    &bytes,
                    1024 * 1024,
                )?;
                let mut output = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(path)?;
                output.write_all(&sealed)?;
                output.sync_all()
            })();
            if result.is_err() {
                eprintln!("S01B_ENCRYPTED_SERVICE_DIAGNOSTIC_UNAVAILABLE");
            }
        }
    }
}
pub(crate) fn path_blob(out: &mut Vec<u8>, path: &Path) {
    let raw = path.as_os_str().as_bytes();
    assert!(raw.len() <= 1000);
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw);
}
fn physical_pin(path: &Path) -> crate::pndr_owner_runtime::PinnedFile {
    tmpfs(path.parent().unwrap());
    crate::pndr_owner_runtime::PinnedFile {
        path: path.to_owned(),
        sha256_hex: hex::encode(hash(&fs::read(path).unwrap())),
    }
}
fn selected_pin(
    selected: &crate::protected_setup::SelectedOwner,
    name: &str,
    maximum: usize,
) -> crate::pndr_owner_runtime::PinnedFile {
    let path = selected.directory().join(name);
    let inner = selected.read(&path, maximum).unwrap();
    crate::pndr_owner_runtime::PinnedFile {
        path,
        sha256_hex: hex::encode(hash(&inner)),
    }
}
impl NativeFixture {
    pub(crate) fn services(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
    ) -> ServiceProcess {
        let resume = retained_runtime_resume();
        let staging = self.run.as_path().join("w");
        if !resume {
            directory(&staging);
        }
        let staging = staging.join("p");
        if !resume {
            directory(&staging);
        }
        tmpfs(&staging);
        selected
            .with_service_bootstrap(|original, backend, receive, change, _owner| {
                for (name, bytes) in [
                    ("original", original.as_slice()),
                    ("recovery-backend", backend.as_slice()),
                    ("receive-key.cipher", receive),
                    ("change-key.cipher", change),
                ] {
                    if resume {
                        assert!(
                            zeroize::Zeroizing::new(fs::read(staging.join(name)).unwrap())
                                .as_slice()
                                == bytes,
                            "retained bootstrap changed"
                        );
                    } else {
                        write(&staging.join(name), bytes);
                    }
                }
                Ok(())
            })
            .unwrap();
        let mut plan = b"PNDRW03STAGE\x01".to_vec();
        plan.push(1);
        for path in [
            self.run.as_path(),
            &self.run.as_path().join("clock"),
            &self.roles["archive"].path,
        ] {
            path_blob(&mut plan, path);
        }
        plan.extend(hex::decode(&self.roles["archive"].sha256_hex).unwrap());
        plan.extend([1, 0]);
        let path = self.run.as_path().join("services.plan");
        if resume {
            assert!(
                fs::read(&path).unwrap() == plan,
                "retained service plan changed"
            );
            let origin = fs::read(self.run.join("funding-origin")).unwrap();
            let expected = if std::env::var("CEC_S08_RESUME_PROTECTION").as_deref() == Ok("1") {
                assert_eq!(origin.len(), 8);
                origin
            } else {
                112u64.to_be_bytes().to_vec()
            };
            for name in ["clock", "funding-origin"] {
                assert_eq!(fs::read(self.run.join(name)).unwrap(), expected);
            }
        } else {
            write(&path, &plan);
        }
        let label = if resume {
            format!(
                "coordinator-protection-resume-{}",
                hex::encode(&random()[..16])
            )
        } else {
            "coordinator".to_owned()
        };
        let gui_s11 = cec_core::pndr_wallet_gui_s11_binding::is_fixture_root(&self.run);
        let mut process = ServiceProcess::start_in_view(
            &self.run,
            &self.roles["coordinator"],
            &[std::ffi::OsStr::new("--local-current"), path.as_os_str()],
            &label,
            selected,
            cec_core::pndr_wallet_s09_binding::is_fixture_root(&self.run)
                || cec_core::pndr_wallet_s10_binding::is_fixture_root(&self.run)
                || cec_core::pndr_wallet_s05b_binding::is_fixture_root(&self.run)
                || gui_s11
                || cec_core::pndr_wallet_s07r1_binding::is_fixture_root(&self.run)
                || cec_core::pndr_wallet_w06_s09_binding::is_fixture_root(&self.run)
                || cec_core::pndr_wallet_w06_s10_binding::is_fixture_root(&self.run),
            if gui_s11 {
                &["inputs", "recovery", "trust", "witness"]
            } else {
                &[]
            },
        );
        process.wait_path(
            &self.run.as_path().join("p/c.sock"),
            Instant::now() + Duration::from_secs(180),
        );
        process
    }
    pub(crate) fn history_service(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
    ) -> ServiceProcess {
        self.history_service_manifest(selected, &self.history.join("manifest.json"))
    }
    pub(crate) fn history_service_manifest(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
        manifest: &Path,
    ) -> ServiceProcess {
        let digest = hex::encode(hash(&fs::read(manifest).unwrap()));
        let label = if retained_runtime_resume() {
            format!("history-protection-resume-{}", hex::encode(&random()[..16]))
        } else {
            "history".to_owned()
        };
        let mut process = ServiceProcess::start_at(
            &self.run,
            &self.roles["history"],
            &[
                std::ffi::OsStr::new("--manifest"),
                manifest.as_os_str(),
                std::ffi::OsStr::new("--manifest-sha256"),
                std::ffi::OsStr::new(&digest),
                std::ffi::OsStr::new("--address"),
                std::ffi::OsStr::new(HISTORY_ADDRESS),
                std::ffi::OsStr::new("--lifetime-seconds"),
                std::ffi::OsStr::new("3600"),
            ],
            &label,
            selected,
            false,
        );
        let end = Instant::now() + Duration::from_secs(30);
        while std::net::TcpStream::connect(HISTORY_ADDRESS).is_err() {
            assert!(
                process.0.try_wait().unwrap().is_none(),
                "history service exited before readiness"
            );
            assert!(Instant::now() < end, "history service startup expired");
            std::thread::sleep(Duration::from_millis(20));
        }
        process
    }
    pub(crate) fn settings(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
    ) -> crate::pndr_owner_runtime::ServiceSettings {
        let endpoint = self.run.as_path().join("p");
        let funding_origin = if cec_core::pndr_wallet_gui_s11_binding::is_fixture_root(&self.run) {
            u64::from_be_bytes(
                fs::read(self.run.join("funding-origin"))
                    .unwrap()
                    .try_into()
                    .unwrap(),
            )
        } else {
            112
        };
        let receive = selected_pin(selected, "receive-key.cipher", 65536);
        let recipients = BTreeMap::from([(
            receive.sha256_hex.clone(),
            json!({
                "enrollment":physical_pin(&endpoint.join("own-receive-enrollment")),
                "key_cipher":receive,
            }),
        )]);
        serde_json::from_value(json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":physical_pin(&self.run.as_path().join("provider-setup-plan-p")),
            "endpoint_root":endpoint,"enrollment":physical_pin(&endpoint.join("enrollment")),"receive_enrollment":physical_pin(&endpoint.join("own-receive-enrollment")),
            "writer_context":physical_pin(&endpoint.join("writer-context")),"original":selected_pin(selected,"original",160),
            "recovery_backend":selected_pin(selected,"recovery-backend",234),"clock":self.run.as_path().join("clock"),"recipients":recipients,
            "sender_key_cipher":selected_pin(selected,"change-key.cipher",65536),"discovery_original":physical_pin(&endpoint.join("own-receive-original")),
            "discovery_key_cipher":selected_pin(selected,"receive-key.cipher",65536),"archive_worker":self.roles["archive"].pin(),
            "archive_verifier":self.roles["verifier"].pin(),"envelope_worker":self.roles["envelope"].pin(),"provider_worker":self.roles["provider"].pin(),
            "current_discovery_worker":self.roles["current_discovery"].pin(),"required_until":funding_origin+cec_core::pndr_publication::S28Local::FUNDED_SECONDS-1})).unwrap()
    }
    pub(crate) fn config(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
        card: &crate::pndr_recovery_kit::KitTrust,
    ) -> crate::pndr_owner_runtime::OwnerRuntimeConfig {
        serde_json::from_value(self.config_value(selected, card)).unwrap()
    }
    pub(crate) fn config_value(
        &self,
        selected: &crate::protected_setup::SelectedOwner,
        card: &crate::pndr_recovery_kit::KitTrust,
    ) -> Value {
        let c = self.genesis.ledger().context();
        let owner = selected.directory();
        let settings = self.settings(selected);
        json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":owner,"wallet_directory":owner.join("wallet"),
            "keyring_directory":owner.join("keyring"),"socket":self.run.as_path().join("o"),"open_mode":"published",
            "expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(self.genesis.ledger().genesis_hash())},
            "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),
            "engine_genesis":physical_pin(&self.engine),"profile_directory":self.run.as_path().join("native/profile"),"history_helper":self.roles["helper"].pin(),
            "history_blocks":self.history,"public_pages":owner.join("public-pages"),"contact_history_worker":self.roles["contact"].pin(),"seal_worker":self.roles["seal"].pin(),
            "escrow_worker":null,"services":settings_value(&settings),"release":{"mode":"local","authorization":physical_pin(&self.run.as_path().join("native/pndr-local-authorization.json")),
            "api_address":"127.0.0.1:29300","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
            "startup_timeout_seconds":300,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":2})
    }
}
pub(crate) fn settings_value(s: &crate::pndr_owner_runtime::ServiceSettings) -> Value {
    let recipients = s
        .recipients
        .iter()
        .map(|(route, recipient)| {
            (
                route.clone(),
                json!({"enrollment":recipient.enrollment,"key_cipher":recipient.key_cipher}),
            )
        })
        .collect::<BTreeMap<_, _>>();
    json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":s.current_local_plan,"endpoint_root":s.endpoint_root,
        "enrollment":s.enrollment,"receive_enrollment":s.receive_enrollment,"writer_context":s.writer_context,"original":s.original,
        "recovery_backend":s.recovery_backend,"clock":s.clock,"recipients":recipients,"sender_key_cipher":s.sender_key_cipher,
        "discovery_original":s.discovery_original,"discovery_key_cipher":s.discovery_key_cipher,"archive_worker":s.archive_worker,"archive_verifier":s.archive_verifier,
        "envelope_worker":s.envelope_worker,"provider_worker":s.provider_worker,"current_discovery_worker":s.current_discovery_worker,"required_until":s.required_until})
}
/// Supplement source-path inspection with exact private sentinel checks over
/// the only two writable ordinary-storage mounts. No plaintext is printed.
fn audit_durable(selected: &crate::protected_setup::SelectedOwner) {
    selected
        .with_service_bootstrap(|_original, backend, _receive, _change, _owner| {
            fn scan(path: &Path, backend: &[u8]) {
                for entry in fs::read_dir(path).unwrap() {
                    let entry = entry.unwrap();
                    let path = entry.path();
                    let metadata = entry.file_type().unwrap();
                    assert!(!metadata.is_symlink());
                    if metadata.is_dir() {
                        scan(&path, backend);
                    } else if metadata.is_file() {
                        assert_ne!(
                            path.file_name().and_then(|n| n.to_str()),
                            Some("identity.txt")
                        );
                        use std::io::Read;
                        let mut file = fs::File::open(&path).unwrap();
                        let mut pending = Vec::new();
                        let mut buffer = [0u8; 65536];
                        loop {
                            let count = file.read(&mut buffer).unwrap();
                            if count == 0 {
                                break;
                            }
                            pending.extend_from_slice(&buffer[..count]);
                            assert!(
                                !pending.windows(backend.len()).any(|bytes| bytes == backend),
                                "raw backend in durable storage"
                            );
                            assert!(
                                !pending
                                    .windows(15)
                                    .any(|bytes| bytes == b"AGE-SECRET-KEY-1"),
                                "raw age identity in durable storage"
                            );
                            if pending.len() > backend.len() {
                                pending.drain(..pending.len() - backend.len());
                            }
                        }
                    }
                }
            }
            for name in ["retained", "restored"] {
                scan(&root().join(name), backend);
            }
            Ok(())
        })
        .unwrap();
}

pub(crate) fn healthy(report: &crate::pndr_owner_runtime::OwnerRuntimeReport) {
    assert!(matches!(
        report.outcome,
        crate::pndr_owner_runtime::OwnerOutcome::Stopped
    ));
    assert!(report.terminal_error.is_none());
    assert_eq!(report.worker_failures, 0);
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
}

fn local_consumers(
    fixture: &NativeFixture,
    selected: &crate::protected_setup::SelectedOwner,
    request: &crate::pndr_owner_setup::CreateWallet,
    env: &crate::pndr_owner_setup::SetupEnvironment<'_>,
    current: &mut crate::CurrentWallet,
    deadline: Instant,
) {
    let data = selected.directory().join("annotations-data");
    let keys = selected.directory().join("annotations-keys");
    let mut annotations = selected.annotations_create(current, &data, &keys).unwrap();
    let annotation = random();
    assert!(
        annotations
            .read(selected, current, annotation)
            .unwrap()
            .is_none()
    );
    // Annotation authority never manufactures a missing native send command.
    assert!(
        annotations
            .annotate(selected, current, annotation, random(), b"fixture note")
            .is_err()
    );
    drop(annotations);
    let mut annotations = selected.annotations_open(current, &data, &keys).unwrap();
    assert!(
        annotations
            .read(selected, current, annotation)
            .unwrap()
            .is_none()
    );
    drop(annotations);
    use cec_disclosure::{
        account_observer::Histories, account_reader::PinnedReader, account_view as portable,
    };
    let digest = |name: &str| {
        hex::decode(&fixture.roles[name].sha256_hex)
            .unwrap()
            .try_into()
            .unwrap()
    };
    let helpers = portable::PinnedHelpers::pin(
        &fixture.roles["view_crypto"].path,
        digest("view_crypto"),
        &fixture.roles["view_scopes"].path,
        digest("view_scopes"),
    )
    .unwrap()
    .with_deadline(deadline);
    let reader =
        PinnedReader::pin(&fixture.roles["view_reader"].path, digest("view_reader")).unwrap();
    let recipient = portable::Identity::generate();
    let settings = fixture.settings(selected);
    let preview = selected
        .account_view_preview(
            request,
            env,
            &settings,
            &fixture.history_trust,
            &recipient.to_public(),
            &helpers,
        )
        .unwrap();
    assert_eq!(
        preview.owner,
        selected.expected_kit_account().unwrap().owner
    );
    assert_eq!(preview.deliveries.len(), 2);
    assert_eq!(preview.scopes.len(), 4);
    let package = selected.directory().join("saved/account-view.cecav");
    selected
        .account_view_export(
            request,
            env,
            &settings,
            &fixture.history_trust,
            &recipient.to_public(),
            &preview,
            &helpers,
            &package,
        )
        .unwrap();
    let ciphertext = fs::read(package).unwrap();
    let expected = portable::ImportExpectations {
        owner: preview.owner,
        context: preview.context,
        content_digest: preview.content_digest,
    };
    let view = portable::import(&ciphertext, &recipient, &expected, &helpers).unwrap();
    assert_eq!(view.owner(), expected.owner);
    assert_eq!(view.content_digest(), expected.content_digest);
    let cache = selected.directory().join("observation-cache");
    let observer = selected
        .observer_create(
            request,
            env,
            &cache,
            &ciphertext,
            &recipient,
            &expected,
            &helpers,
        )
        .unwrap();
    assert_eq!(observer.package_digest().unwrap(), preview.content_digest);
    assert_eq!(observer.latest_anchor().unwrap(), 0);
    drop(observer);
    let observer = selected
        .observer_reopen(
            request,
            env,
            &cache,
            &recipient,
            &expected,
            &helpers,
            &reader,
            &Histories::new(),
            deadline,
        )
        .unwrap();
    assert_eq!(observer.package_digest().unwrap(), preview.content_digest);
    assert_eq!(observer.latest_anchor().unwrap(), 0);
}

fn financial_metadata(store: &mut crate::wallet_store::WalletStore) -> Id {
    let m = store.metadata().unwrap();
    hash(&serde_json::to_vec(&json!({"network":m.network,"profile":m.profile,"binding":m.binding,
        "seed_only_guard":m.seed_only_guard,"contradiction_guard":m.contradiction_guard,
        "observed_floor":m.observed_floor,"private_floor":m.private_floor,"operation_count":m.operation_count,
        "receipt_count":m.receipt_count,"event_count":m.event_count,"intent_count":m.intent_count,
        "public_scan_count":m.public_scan_count,"active_ordinary":m.active_ordinary})).unwrap())
}

fn financial_invariants(store: &mut crate::wallet_store::WalletStore) -> Id {
    let m = store.metadata().unwrap();
    hash(&serde_json::to_vec(&json!({"network":m.network,"profile":m.profile,"binding":m.binding,
        "seed_only_guard":m.seed_only_guard,"contradiction_guard":m.contradiction_guard,
        "operation_count":m.operation_count,"receipt_count":m.receipt_count,"event_count":m.event_count,
        "intent_count":m.intent_count,"active_ordinary":m.active_ordinary})).unwrap())
}
struct SourceReference {
    invariants: Id,
    verified_height: u64,
    private_floor: u64,
    observed_floor: u64,
    pending_commands: u32,
    paused: bool,
    seed_only_guard: bool,
    contradiction_guard: bool,
    status: Option<crate::runtime_ipc::StatusPayload>,
}
fn source_reference(
    store: &mut crate::wallet_store::WalletStore,
    height: u64,
    paused: bool,
    status: Option<crate::runtime_ipc::StatusPayload>,
) -> SourceReference {
    let invariants = financial_invariants(store);
    let m = store.metadata().unwrap();
    SourceReference {
        invariants,
        verified_height: height,
        private_floor: m.private_floor.as_ref().map_or(0, |f| f.height),
        observed_floor: m.observed_floor.as_ref().map_or(0, |f| f.height),
        pending_commands: u32::from(m.active_ordinary),
        paused,
        seed_only_guard: m.seed_only_guard,
        contradiction_guard: m.contradiction_guard,
        status,
    }
}
fn original_restore_request(
    fixture: &NativeFixture,
    card: &crate::pndr_recovery_kit::KitTrust,
    kit: PathBuf,
) -> crate::pndr_owner_restore::OwnerRestoreRequest {
    crate::pndr_owner_restore::OwnerRestoreRequest {
        kit: crate::pndr_recovery_kit::KitCheckRequest {
            trust: card.clone(),
            factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
            kit,
            worker: fixture.roles["archive"].archive(),
            workspace: root().join("unused-restore-workspace"),
        },
        destination: PathBuf::from(binding::RESTORED_OWNER_ROOT),
        coordinator: root().join("p/c.sock"),
        archive_verifier: fixture.roles["verifier"].archive(),
        envelope_worker: fixture.roles["envelope"].archive(),
        provider_worker: fixture.roles["provider"].archive(),
        history_helper: fixture.roles["helper"].archive(),
        engine_genesis: fixture.engine.clone(),
        clock: root().join("clock"),
        archive_codec: crate::pndr_owner_runtime::ArchiveCodecSettings::DposI5LocalV1,
        // Op3 needs its full maintained600s allowance after setup; the former
        // 600s invocation had588.44s remaining and refused before dispatch.
        timeout_seconds: 900,
    }
}

fn runtime_bytes(selected: &crate::protected_setup::SelectedOwner, path: &Path) -> Vec<u8> {
    selected
        .records()
        .open(
            path,
            crate::protected_records::RecordPurpose::RuntimeRecord,
            &fs::read(path).unwrap(),
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap()
        .to_vec()
}
#[test]
#[ignore = "fresh S01B empty-filesystem tmpfs launcher and current immutable workers required"]
fn representative_protected_owner_recovery() {
    use crate::{
        pndr_owner_setup::{CreateWallet, SetupState},
        pndr_recovery_kit::TransportMode,
        protected_setup::{Credential, ProtectedSetup, Protection},
        runtime_client::{ClientError, OperatorResult, PrivateOutput},
        runtime_ipc::ResponseStatus,
        wallet_accounts::{AccountBinding, AccountContext},
    };
    isolation();
    let started = Instant::now();
    let deadline = started + Duration::from_secs(3300);
    let selector = |name| match std::env::var(name) {
        Ok(value) => {
            assert_eq!(value, "1");
            true
        }
        Err(std::env::VarError::NotPresent) => false,
        Err(_) => panic!("invalid continuation selector"),
    };
    let resume_pre_enrollment = selector("CEC_S01B_RESUME_PRE_ENROLLMENT");
    let resume_enrolled = selector("CEC_S01B_RESUME_ENROLLED_BEFORE_PROTECTION");
    let resume_protection = selector("CEC_S01B_RESUME_PROTECTION");
    let resume_before_first_delivery = selector("CEC_S01B_RESUME_OWNER_BEFORE_FIRST_DELIVERY");
    let resume_unknown = selector("CEC_S01B_RESUME_OWNER_UNKNOWN_BEFORE_START");
    let resume_pause_only = selector("CEC_S01B_RESUME_AFTER_PAUSE_REOPEN");
    let resume_import = selector("CEC_S01B_RESUME_IMPORT_BEFORE_FENCE");
    let resume_fenced = selector("CEC_S01B_RESUME_FENCED_RESTORATION");
    let resume_completed = selector("CEC_S01B_RESUME_COMPLETED_RESTORATION");
    let resume_after_pause =
        resume_pause_only || resume_import || resume_fenced || resume_completed;
    let resume_owner = resume_before_first_delivery || resume_unknown || resume_after_pause;
    assert!(
        [
            resume_pre_enrollment,
            resume_enrolled,
            resume_protection,
            resume_before_first_delivery,
            resume_unknown,
            resume_pause_only,
            resume_import,
            resume_fenced,
            resume_completed
        ]
        .into_iter()
        .filter(|v| *v)
        .count()
            <= 1
    );
    let resume = resume_pre_enrollment || resume_enrolled || resume_protection || resume_owner;
    let slot = [0x53; 16];
    let password = b"S01B independent fixture password";
    let credential = || Credential::Password { slot, password };
    let vault_directory = root().join("retained/v");
    let vault_id = if resume {
        if !resume_import && !resume_fenced && !resume_completed {
            assert!(
                fs::read_dir(root().join("restored"))
                    .unwrap()
                    .next()
                    .is_none()
            );
        }
        cec_abci::local_custody::read_marker(&vault_directory)
            .unwrap()
            .unwrap()
    } else {
        random()
    };
    let mut vault = if resume {
        ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap()
    } else {
        ProtectedSetup::create(
            &vault_directory,
            vault_id,
            Protection::Password { slot, password },
            random(),
            random(),
            "S01B fresh owner",
        )
        .unwrap()
    };
    let owner = vault.public_owner().unwrap();
    let fixture = if resume_protection || resume_owner {
        let existing = NativeFixture::load_existing(roles());
        let permit = cj::parse(
            &fs::read(root().join("native/pndr-local-authorization.json")).unwrap(),
            262144,
        )
        .unwrap();
        assert_eq!(
            binding::verify(&permit["pndr_binding"]).unwrap().owners[0].owner_key,
            owner
        );
        existing
    } else if resume {
        NativeFixture::load_retained(roles(), owner)
    } else {
        NativeFixture::build(roles(), owner)
    };
    let env = fixture.environment();
    let c = fixture.genesis.ledger().context();
    let request = CreateWallet {
        command_id: [0x51; 16],
        directory: vault_directory.join("account"),
        transport: TransportMode::Off,
    };
    let account_binding = if resume_completed {
        vault
            .resume_completed_restoration_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_fenced {
        vault
            .resume_fenced_restoration_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_import {
        vault
            .resume_import_before_fence_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_after_pause {
        vault
            .resume_after_pause_reopen_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_unknown {
        vault
            .resume_owner_unknown_before_start_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_owner {
        vault
            .resume_owner_before_first_delivery_binding(credential(), &request, &env)
            .unwrap()
    } else if resume_protection {
        vault.resume_protection_binding(&request, &env).unwrap()
    } else if resume_enrolled {
        vault
            .resume_enrolled_before_protection_binding(&request, &env)
            .unwrap()
    } else if resume_pre_enrollment {
        vault.resume_pre_enrollment_binding(&request, &env).unwrap()
    } else {
        AccountBinding {
            context: AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: random(),
                version: 1,
                genesis: fixture.genesis.ledger().genesis_hash(),
                configuration: c.config,
                profile: c.profile,
            },
        }
    };
    let selected = if resume_protection || resume_enrolled || resume_owner {
        eprintln!("S01B_PHASE_RETAINED_ENROLLMENT_AUDITED");
        vault
            .selected_owner(credential(), &account_binding, &request, &env)
            .unwrap()
    } else {
        let initial = vault
            .initialize(credential(), &account_binding, &request, &env)
            .unwrap();
        assert_eq!(initial.verified_height, 1);
        eprintln!("S01B_PHASE_INITIALIZED");
        vault
            .enroll(credential(), &account_binding, &request, &env)
            .unwrap()
    };
    eprintln!("S01B_PHASE_ENROLLED");
    let original = selected.original().unwrap().0;
    if resume_fenced || resume_completed {
        let card = selected.retained_recovery_trust().unwrap();
        let owner = selected.directory();
        let context = cec_abci::joint_head::Context {
            network: c.network,
            config: c.config,
            profile: c.profile,
            genesis: fixture.genesis.ledger().genesis_hash(),
        };
        let (reader, source_lock, height) =
            crate::indexed_store::IndexedStore::s01b_retained_source_data(
                &owner.join("wallet/indexed-objects-v2"),
                &owner.join("keyring"),
                context,
                original[128..].try_into().unwrap(),
                selected.identity(),
            )
            .unwrap();
        let mut policy_id = Sha256::new();
        policy_id.update(b"CEC-PNDR-S25-OWNER-POLICY\x01");
        policy_id.update(c.network);
        policy_id.update(fixture.genesis.ledger().genesis_hash());
        policy_id.update(card.receive_root);
        let policy = reader
            .s01b_source_policy(policy_id.finalize().into())
            .unwrap();
        let policy: Value = serde_json::from_slice(&policy).unwrap();
        assert_eq!(policy["schema"], "cec-pndr-s25-owner-policy-v1");
        let paused = policy["paused"].as_bool().unwrap();
        assert!(paused);
        let mut data =
            crate::wallet_store::pndr_recovery::retained_projection_store(reader).unwrap();
        assert!(matches!(
            data.check_native_writable(),
            Err(WalletError::Permissions)
        ));
        let source = source_reference(&mut data, height, paused, None);
        assert!(source.verified_height > 0);
        drop(data);
        drop(source_lock);
        eprintln!("S01B_PHASE_FENCED_SOURCE_DATA_AUDITED authority=NONE");
        let _services = fixture.services(&selected);
        let _history = fixture.history_service(&selected);
        let destination = PathBuf::from(binding::RESTORED_OWNER_ROOT);
        if resume_completed {
            let configs = [
                fixture.config(&selected, &card),
                fixture.config(&selected, &card),
                fixture.config(&selected, &card),
            ];
            let fence =
                crate::secret_store::read_private(&destination.join("same-pair-fence"), 262144)
                    .unwrap();
            let recovered = vault
                .selected_recovered_owner(credential(), &account_binding, &request, &env)
                .unwrap();
            drop(selected);
            exercise_recovered_owner(
                &fixture,
                vault,
                &account_binding,
                &request,
                recovered,
                configs,
                fence,
                source,
                deadline,
                started,
            );
            return;
        }
        let records = vault
            .prepare_restore_records(credential(), &account_binding, &request, &env, &destination)
            .unwrap();
        let fence = crate::secret_store::read_private(&destination.join("same-pair-fence"), 262144)
            .unwrap();
        let kit = selected.directory().join("saved/original-kit.cec");
        let saved_card = selected.directory().join("saved/original-card.cec");
        complete_original_restoration(
            &fixture,
            vault,
            &account_binding,
            &request,
            selected,
            card,
            kit,
            saved_card,
            records,
            fence,
            source,
            deadline,
            started,
        );
        return;
    }
    // Exercise refusal through the same real enrolled worker. Failed opens
    // must not replace its retained factor or write a plaintext disk identity.
    if !resume_protection && !resume_owner {
        use crate::wallet_store::pndr_recovery::Original;
        use cec_crypto::pndr_nd1::{Context, Purpose};
        let backend = selected.directory().join("recovery-backend");
        let authority = selected.directory().join("owner-authorities");
        let backend_before = fs::read(&backend).unwrap();
        let authority_before = fs::read(&authority).unwrap();
        let worker = selected.worker(&env.archive_worker).unwrap();
        let mut tampered = selected.read(&authority, 65536).unwrap();
        let last = tampered.len().checked_sub(1).unwrap();
        tampered[last] ^= 1;
        assert!(
            worker
                .open_owner_record(
                    &Original(original),
                    &backend,
                    &tampered,
                    selected.directory()
                )
                .is_err()
        );
        let mut foreign = Original(original);
        foreign.0[0] ^= 1;
        assert!(
            worker
                .recovery_public_key(&foreign, &backend, selected.directory())
                .is_err()
        );
        let mut network = c.network;
        network[0] ^= 1;
        let foreign_context = Context::new(
            network,
            c.config,
            c.profile,
            fixture.genesis.ledger().genesis_hash(),
            Purpose::Delivery,
            1,
            1,
        )
        .unwrap();
        let delivery_seed: &[u8; 32] = selected.secrets()[32..64].try_into().unwrap();
        assert!(
            worker
                .protect_delivery_key(
                    &Original(original),
                    &backend,
                    &foreign_context,
                    selected.expected_kit_account().unwrap().owner,
                    delivery_seed,
                    selected.directory()
                )
                .is_err()
        );
        assert!(
            fs::read(&backend).unwrap() == backend_before,
            "refusal replaced retained backend"
        );
        assert!(
            fs::read(&authority).unwrap() == authority_before,
            "refusal changed retained owner authority"
        );
        assert!(!selected.directory().join("keyring/identity.txt").exists());
    }
    if resume_protection || resume_owner {
        let settings = fixture.settings(&selected);
        let enrollment = fs::read(root().join("p/enrollment")).unwrap();
        let expected = crate::pndr_owner_setup::protection_context(
            &request,
            &env,
            &settings,
            &fixture.history_trust,
            &selected.original().unwrap(),
            &enrollment,
        )
        .unwrap();
        assert!(
            selected
                .read(&selected.directory().join("protection-context"), 32)
                .unwrap()
                .as_slice()
                == expected,
            "retained protection intent changed"
        );
        eprintln!("S01B_PHASE_RETAINED_PROTECTION_AUTHENTICATED");
    }
    let saved_before = if resume_owner {
        Some([
            hash(&fs::read(selected.directory().join("saved/original-kit.cec")).unwrap()),
            hash(&fs::read(selected.directory().join("saved/original-card.cec")).unwrap()),
        ])
    } else {
        None
    };
    let _services = fixture.services(&selected);
    let _history = fixture.history_service(&selected);
    if resume_owner {
        let mut current = selected
            .open_current(&request, &env, &fixture.settings(&selected), deadline)
            .unwrap();
        current.wallet.store.check_native_writable().unwrap();
        let metadata = current.wallet.store.metadata().unwrap();
        assert_eq!(
            (
                metadata.operation_count,
                metadata.receipt_count,
                metadata.intent_count
            ),
            (0, 0, 0)
        );
        let mut policy = Sha256::new();
        policy.update(b"CEC-PNDR-S25-OWNER-POLICY\x01");
        policy.update(c.network);
        policy.update(fixture.genesis.ledger().genesis_hash());
        policy.update(&selected.secrets()[128..160]);
        let policy = current
            .wallet
            .store
            .runtime_job_record(policy.finalize().into())
            .unwrap();
        if resume_after_pause {
            let policy: Value =
                serde_json::from_slice(policy.as_ref().expect("retained paused policy")).unwrap();
            assert_eq!(policy["schema"], "cec-pndr-s25-owner-policy-v1");
            assert_eq!(policy["paused"], true);
            assert!(policy["generation"].as_u64().is_some());
        } else {
            assert!(policy.is_none());
        }
        assert!(
            current
                .wallet
                .store
                .runtime_job_active(None, 32)
                .unwrap()
                .is_empty()
        );
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut current.wallet.store)
            .unwrap();
        eprintln!("S01B_PHASE_RETAINED_OWNER_BEFORE_FIRST_DELIVERY_AUTHENTICATED");
        drop(current);
    }
    let protected = selected
        .protect(
            &request,
            &env,
            fixture.settings(&selected),
            fixture.history_trust.clone(),
        )
        .unwrap();
    let card = protected.recovery_card();
    let saved = selected.directory().join("saved");
    if !resume_owner {
        directory(&saved);
    }
    let kit = saved.join("original-kit.cec");
    let saved_card = saved.join("original-card.cec");
    if !resume_owner {
        let checked = selected
            .save_recovery(&protected, &kit, &saved_card)
            .unwrap();
        assert!(checked.report.read_back_authenticated);
    }
    let readiness = selected.protection_status(&protected).unwrap();
    assert_eq!(readiness.state, SetupState::ReadyToReceive);
    assert!(readiness.service_protection_verified);
    if let Some(before) = saved_before {
        assert_eq!(
            before,
            [
                hash(&fs::read(&kit).unwrap()),
                hash(&fs::read(&saved_card).unwrap())
            ]
        );
    }
    eprintln!("S01B_PHASE_SAVED_READY");
    assert!(!fs::read(&kit).unwrap().starts_with(b"CECS26KIT"));
    let client_state = selected.directory().join("runtime-client");
    if !resume_owner {
        directory(&client_state);
    }
    let client_cap = vault
        .selected_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    let client = client_cap
        .runtime_client(&root().join("o"), &client_state)
        .unwrap();
    assert!(!root().join("o").exists());
    let unknown = if resume_owner {
        client
            .load_retained_file(&client_state.join("b96583ebfcec9d117a4c42e461abec60.request.json"))
            .unwrap()
    } else {
        client
            .retain_swap(crate::swap_owner::Command::Refund {
                admission: None,
                command_id: hex::encode(&random()[..16]),
                trade_id_hex: hex::encode(random()),
                fee: 1,
            })
            .unwrap()
    };
    let unknown_id = unknown.local_request_id().to_owned();
    let unknown_command = unknown.command_id().unwrap().to_owned();
    let unknown_digest = unknown.request_sha256_hex().to_owned();
    let unknown_request = client.request_file(&unknown).unwrap();
    let unknown_receipt = client.receipt_file(&unknown).unwrap();
    let unknown_bytes = runtime_bytes(&client_cap, &unknown_request);
    let unknown_receipt_bytes = if resume_unknown || resume_after_pause {
        let cipher = fs::read(&unknown_receipt).unwrap();
        let plain = runtime_bytes(&client_cap, &unknown_receipt);
        assert!(matches!(
            client.deliver_once(&unknown),
            Err(ClientError::AlreadyAttempted)
        ));
        assert!(
            fs::read(&unknown_receipt).unwrap() == cipher,
            "refusal modified original UNKNOWN receipt"
        );
        plain
    } else {
        let unavailable = client.deliver_once(&unknown).unwrap();
        assert!(matches!(unavailable.status, ResponseStatus::Unknown));
        assert_eq!(
            unavailable.command_id.as_deref(),
            Some(unknown_command.as_str())
        );
        runtime_bytes(&client_cap, &unknown_receipt)
    };
    // Ordinary actors run after coordinator master custody and its lease drop.
    drop(vault);
    let (local_id, canonical_digest, request_path, receipt_path, canonical_request, receipt) =
        if resume_after_pause {
            let pause = client.load("ba43be283032e0ddbedaab52996a3374").unwrap();
            let local_id = pause.local_request_id().to_owned();
            let canonical_digest = pause.request_sha256_hex().to_owned();
            let request_path = client.request_file(&pause).unwrap();
            let receipt_path = client.receipt_file(&pause).unwrap();
            let canonical_request = runtime_bytes(&client_cap, &request_path);
            let receipt = runtime_bytes(&client_cap, &receipt_path);
            assert!(matches!(
                client.deliver_once(&pause),
                Err(ClientError::AlreadyAttempted)
            ));
            assert!(
                runtime_bytes(&client_cap, &receipt_path) == receipt,
                "retained Pause receipt changed"
            );
            drop(selected);
            drop(client);
            drop(client_cap);
            drop(protected);
            (
                local_id,
                canonical_digest,
                request_path,
                receipt_path,
                canonical_request,
                receipt,
            )
        } else {
            let actor = selected
                .start(fixture.config(&client_cap, &card), deadline)
                .unwrap();
            let request_before_lookup = fs::read(&unknown_request).unwrap();
            let receipt_before_lookup = fs::read(&unknown_receipt).unwrap();
            let lookup = client.query_original(&unknown).unwrap();
            assert!(matches!(lookup.status, ResponseStatus::Refused));
            assert!(matches!(
                lookup.error_code,
                Some(crate::runtime_ipc::ResponseCode::RuntimeRefused)
            ));
            assert_eq!(lookup.command_id.as_deref(), Some(unknown_command.as_str()));
            assert!(
                fs::read(&unknown_request).unwrap() == request_before_lookup,
                "informational refusal altered original request ciphertext"
            );
            assert!(
                fs::read(&unknown_receipt).unwrap() == receipt_before_lookup,
                "informational refusal altered original UNKNOWN receipt ciphertext"
            );
            assert!(
                runtime_bytes(&client_cap, &unknown_request) == unknown_bytes,
                "informational refusal altered original request"
            );
            assert!(
                runtime_bytes(&client_cap, &unknown_receipt) == unknown_receipt_bytes,
                "informational refusal altered original UNKNOWN receipt"
            );
            eprintln!(
                "S01B_ORIGINAL_LOOKUP status=REFUSED code=RUNTIME_REFUSED retained=UNCHANGED"
            );
            assert!(
                runtime_bytes(&client_cap, &unknown_receipt) == unknown_receipt_bytes,
                "informational query altered attempted UNKNOWN"
            );
            assert!(matches!(
                client.deliver_once(&unknown),
                Err(ClientError::AlreadyAttempted)
            ));
            let pause = client.pause().unwrap();
            assert!(pause.command_id().is_none());
            let canonical_digest = pause.request_sha256_hex().to_owned();
            let local_id = pause.local_request_id().to_owned();
            let request_path = client.request_file(&pause).unwrap();
            let receipt_path = client.receipt_file(&pause).unwrap();
            let canonical_request = runtime_bytes(&client_cap, &request_path);
            let mut result = OperatorResult::before_delivery(&client, &pause).unwrap();
            let output = PrivateOutput::reserve_protected(
                &saved.join("pause-result.cec"),
                &result,
                client_cap.records().clone(),
            )
            .unwrap();
            let response = client.deliver_once(&pause).unwrap();
            assert!(matches!(response.status, ResponseStatus::Observed));
            assert!(response.command_id.is_none());
            result.response = response;
            output.finish(&result).unwrap();
            let receipt = runtime_bytes(&client_cap, &receipt_path);
            healthy(&actor.stop().unwrap());
            eprintln!("S01B_PHASE_SOURCE_STOPPED");
            drop(client);
            drop(client_cap);
            drop(protected);
            (
                local_id,
                canonical_digest,
                request_path,
                receipt_path,
                canonical_request,
                receipt,
            )
        };
    // Password reopen, exact retained receipt and real paused policy survive
    // owner history/publication progress; no new action replaces the original.
    let mut vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let selected = vault
        .selected_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    assert_eq!(selected.original().unwrap().0, original);
    let client_cap = vault
        .selected_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    let client = client_cap
        .runtime_client(&root().join("o"), &client_state)
        .unwrap();
    drop(vault);
    let actor = selected
        .start(fixture.config(&client_cap, &card), deadline)
        .unwrap();
    let source_status = client.status_details().unwrap();
    assert!(source_status.paused);
    let unknown_reopened = client.load(&unknown_id).unwrap();
    assert_eq!(unknown_reopened.request_sha256_hex(), unknown_digest);
    assert_eq!(
        unknown_reopened.command_id(),
        Some(unknown_command.as_str())
    );
    assert!(
        runtime_bytes(&client_cap, &unknown_request) == unknown_bytes,
        "UNKNOWN original request changed"
    );
    assert!(
        runtime_bytes(&client_cap, &unknown_receipt) == unknown_receipt_bytes,
        "UNKNOWN original receipt changed"
    );
    let request_before_lookup = fs::read(&unknown_request).unwrap();
    let receipt_before_lookup = fs::read(&unknown_receipt).unwrap();
    let lookup = client.query_original(&unknown_reopened).unwrap();
    assert!(matches!(lookup.status, ResponseStatus::Refused));
    assert!(matches!(
        lookup.error_code,
        Some(crate::runtime_ipc::ResponseCode::RuntimeRefused)
    ));
    assert_eq!(lookup.command_id.as_deref(), Some(unknown_command.as_str()));
    assert!(
        fs::read(&unknown_request).unwrap() == request_before_lookup,
        "informational refusal altered original request ciphertext"
    );
    assert!(
        fs::read(&unknown_receipt).unwrap() == receipt_before_lookup,
        "informational refusal altered original UNKNOWN receipt ciphertext"
    );
    assert!(
        runtime_bytes(&client_cap, &unknown_request) == unknown_bytes,
        "informational refusal altered original request"
    );
    assert!(
        runtime_bytes(&client_cap, &unknown_receipt) == unknown_receipt_bytes,
        "informational refusal altered original UNKNOWN receipt"
    );
    eprintln!("S01B_ORIGINAL_LOOKUP status=REFUSED code=RUNTIME_REFUSED retained=UNCHANGED");
    assert!(matches!(
        client.deliver_once(&unknown_reopened),
        Err(ClientError::AlreadyAttempted)
    ));
    let retained = client.load(&local_id).unwrap();
    assert_eq!(retained.request_sha256_hex(), canonical_digest);
    assert!(
        runtime_bytes(&client_cap, &request_path) == canonical_request,
        "retained canonical request changed"
    );
    assert!(
        runtime_bytes(&client_cap, &receipt_path) == receipt,
        "retained receipt changed"
    );
    assert!(matches!(
        client.deliver_once(&retained),
        Err(ClientError::AlreadyAttempted)
    ));
    assert!(
        runtime_bytes(&client_cap, &receipt_path) == receipt,
        "redelivery modified retained receipt"
    );
    healthy(&actor.stop().unwrap());
    eprintln!("S01B_PHASE_PASSWORD_REOPENED");
    drop(client);
    drop(client_cap);
    let mut vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let selected = vault
        .selected_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    let mut current = selected
        .open_current(&request, &env, &fixture.settings(&selected), deadline)
        .unwrap();
    assert!(source_status.verified_height > 0);
    assert_eq!(current.view.height(), source_status.verified_height);
    assert!(
        current.wallet.store.seed_copy().unwrap().as_slice() == &selected.secrets()[..32],
        "same selected financial identity required"
    );
    if !resume_import {
        local_consumers(&fixture, &selected, &request, &env, &mut current, deadline);
        // Actual source archive grammar, supplied original identity, full private
        // census/audits and interrupted encrypted reconstruction continuation.
        let regression = root().join("reconstruction-regression");
        directory(&regression);
        tmpfs(&regression);
        let verifier = cec_abci::pndr_archive::Verifier::pin(
            &fixture.roles["verifier"].path,
            hex::decode(&fixture.roles["verifier"].sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
            &regression,
            300,
        )
        .unwrap()
        .with_public_dependency(
            &fixture.roles["helper"].path,
            hex::decode(&fixture.roles["helper"].sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap()
        .with_public_dependency(&fixture.engine, fixture.genesis.engine_sha256())
        .unwrap();
        crate::wallet_store::pndr_recovery::check_protected_child_import_continuation(
            &mut current.wallet.store,
            &verifier,
            selected.identity(),
            vault_id,
            deadline,
        )
        .unwrap();
        eprintln!("S01B_PHASE_CHILD_IMPORT_CHECKED");
    } else {
        let annotations = selected
            .annotations_open(
                &mut current,
                &selected.directory().join("annotations-data"),
                &selected.directory().join("annotations-keys"),
            )
            .unwrap();
        drop(annotations);
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut current.wallet.store)
            .unwrap();
        eprintln!("S01B_PHASE_RETAINED_CONSUMERS_AND_CHILD_IMPORT_REUSED");
    }
    let source_reference = source_reference(
        &mut current.wallet.store,
        current.view.height(),
        source_status.paused,
        Some(source_status),
    );
    drop(current);
    let destination = PathBuf::from(binding::RESTORED_OWNER_ROOT);
    let restore_records = vault
        .prepare_restore_records(credential(), &account_binding, &request, &env, &destination)
        .unwrap();
    let restore_request = |kit| original_restore_request(&fixture, &card, kit);
    if !resume_import {
        // Missing selected ciphertext refuses before any takeover. The original
        // encrypted saved file remains untouched and is reauthenticated below.
        assert!(
            selected
                .with_kit_custody(&card, |custody| {
                    crate::pndr_owner_restore::restore_protected(
                        restore_request(saved.join("missing-kit.cec")),
                        custody,
                        &saved_card,
                        &restore_records,
                        false,
                    )
                })
                .is_err()
        );
    }
    assert!(!destination.join("same-pair-fence").exists());
    let guarded = selected
        .with_kit_custody(&card, |custody| {
            if resume_import {
                crate::pndr_owner_restore::restore_protected_existing_to_fence(
                    restore_request(kit.clone()),
                    custody,
                    &saved_card,
                    &restore_records,
                )
            } else {
                crate::pndr_owner_restore::restore_protected_to_fence(
                    restore_request(kit.clone()),
                    custody,
                    &saved_card,
                    &restore_records,
                )
            }
        })
        .unwrap();
    assert!(!guarded.disk_reopened);
    let fence = fs::read(destination.join("same-pair-fence")).unwrap();
    assert!(
        guarded
            .keyring
            .join(crate::pndr_owner_runtime::RESTORE_INCOMPLETE_MARKER)
            .exists()
    );
    assert!(!destination.join("restore-complete").exists());
    eprintln!("S01B_PHASE_FENCE_INTERRUPTED");
    complete_original_restoration(
        &fixture,
        vault,
        &account_binding,
        &request,
        selected,
        card,
        kit,
        saved_card,
        restore_records,
        fence,
        source_reference,
        deadline,
        started,
    );
}

fn complete_original_restoration(
    fixture: &NativeFixture,
    vault: crate::protected_setup::ProtectedSetup,
    account_binding: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    selected: crate::protected_setup::SelectedOwner,
    card: crate::pndr_recovery_kit::KitTrust,
    kit: PathBuf,
    saved_card: PathBuf,
    restore_records: crate::protected_records::SelectedRecordKey,
    fence: Vec<u8>,
    source: SourceReference,
    deadline: Instant,
    started: Instant,
) {
    let destination = PathBuf::from(binding::RESTORED_OWNER_ROOT);
    let original = selected.original().unwrap().0;
    let restore_request = |kit| original_restore_request(fixture, &card, kit);
    let source_config = fixture.config(&selected, &card);
    let reopen_config = fixture.config(&selected, &card);
    let mode_config = fixture.config(&selected, &card);
    let recovered = selected
        .restore(
            restore_request(kit.clone()),
            &card,
            &saved_card,
            restore_records,
            true,
        )
        .unwrap();
    assert!(
        fs::read(destination.join("same-pair-fence")).unwrap() == fence,
        "resume replaced original FENCE"
    );
    assert_eq!(recovered.original().unwrap().0, original);
    exercise_recovered_owner(
        fixture,
        vault,
        account_binding,
        request,
        recovered,
        [source_config, reopen_config, mode_config],
        fence,
        source,
        deadline,
        started,
    );
}

fn exercise_recovered_owner(
    fixture: &NativeFixture,
    vault: crate::protected_setup::ProtectedSetup,
    account_binding: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    recovered: crate::protected_setup::SelectedOwner,
    configs: [crate::pndr_owner_runtime::OwnerRuntimeConfig; 3],
    fence: Vec<u8>,
    source: SourceReference,
    deadline: Instant,
    started: Instant,
) {
    use crate::protected_setup::{Credential, ProtectedSetup};
    let [source_config, reopen_config, mode_config] = configs;
    let env = fixture.environment();
    let destination = PathBuf::from(binding::RESTORED_OWNER_ROOT);
    let vault_directory = root().join("retained/v");
    let vault_id = cec_abci::local_custody::read_marker(&vault_directory)
        .unwrap()
        .unwrap();
    let slot = [0x53; 16];
    let password = b"S01B independent fixture password";
    let credential = || Credential::Password { slot, password };
    let original = recovered.original().unwrap().0;
    let config = recovered.configure_restored(source_config).unwrap();
    let mut reopened = recovered
        .open_current(&request, &env, &config.services, deadline)
        .unwrap();
    assert!(
        financial_invariants(&mut reopened.wallet.store) == source.invariants,
        "restored financial rows or metadata changed"
    );
    let m = reopened.wallet.store.metadata().unwrap();
    assert!(reopened.view.height() >= source.verified_height);
    assert_eq!(
        reopened.view.height(),
        2,
        "actual authenticated signed history tip"
    );
    assert!(m.private_floor.as_ref().map_or(0, |f| f.height) >= source.private_floor);
    assert!(m.observed_floor.as_ref().map_or(0, |f| f.height) >= source.observed_floor);
    let restored_baseline = financial_metadata(&mut reopened.wallet.store);
    // Source Pause was separately observed after its actual password reopen.
    // The original recovery archive roots financial state, not local export-job
    // sidecars. Check the target's real record before accepting its default.
    assert!(source.paused, "retained source A02 Pause evidence");
    let mut policy_id = Sha256::new();
    policy_id.update(b"CEC-PNDR-S25-OWNER-POLICY\x01");
    policy_id.update(fixture.genesis.ledger().context().network);
    policy_id.update(fixture.genesis.ledger().genesis_hash());
    policy_id.update(hex::decode(&config.own_contact_root_hex).unwrap());
    let restored_policy_id: Id = policy_id.finalize().into();
    assert!(
        reopened
            .wallet
            .store
            .runtime_job_record(restored_policy_id)
            .unwrap()
            .is_none(),
        "native recovery unexpectedly supplied an owner-local pause policy"
    );
    let policy_path = config
        .keyring_directory
        .join("export-jobs-v1/records")
        .join(hex::encode(restored_policy_id));
    assert!(matches!(fs::symlink_metadata(&policy_path), Err(error)
        if error.kind() == std::io::ErrorKind::NotFound));
    drop(reopened);
    let keyring = config.keyring_directory.clone();
    let restored_client = destination.join("runtime-client");
    if std::env::var("CEC_S01B_RESUME_COMPLETED_RESTORATION").as_deref() == Ok("1") {
        assert_eq!(
            fs::read_dir(&restored_client)
                .unwrap()
                .map(|e| e.unwrap().file_name())
                .collect::<Vec<_>>(),
            vec![std::ffi::OsString::from("context.json")]
        );
    } else {
        directory(&restored_client);
    }
    let client = recovered
        .runtime_client(&config.socket, &restored_client)
        .unwrap();
    drop(vault);
    let actor = recovered.start(config, deadline).unwrap();
    let restored_status = client.status_details().unwrap();
    assert!(
        !restored_status.paused,
        "absent target-local policy defaults unpaused"
    );
    assert!(restored_status.verified_height >= source.verified_height);
    assert!(restored_status.private_scan_height >= source.private_floor);
    assert_eq!(restored_status.pending_commands, source.pending_commands);
    assert_eq!(restored_status.seed_only_guard, source.seed_only_guard);
    assert_eq!(
        restored_status.contradiction_guard,
        source.contradiction_guard
    );
    if let Some(previous) = source.status.as_ref() {
        assert!(restored_status.verified_height >= previous.verified_height);
        assert!(restored_status.private_scan_height >= previous.private_scan_height);
        assert_eq!(restored_status.pending_commands, previous.pending_commands);
    }
    healthy(&actor.stop().unwrap());
    drop(client);
    assert!(!keyring.join("identity.txt").exists());
    // Reopen through the password and durable restored association. This issues
    // no new Catalog account, root, leaf, original factor or takeover.
    let mut vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let recovered = vault
        .selected_recovered_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    let config = recovered.configure_restored(reopen_config).unwrap();
    let client = recovered
        .runtime_client(&config.socket, &restored_client)
        .unwrap();
    drop(vault);
    let actor = recovered.start(config, deadline).unwrap();
    let reopened_status = client.status_details().unwrap();
    assert_eq!(reopened_status.paused, restored_status.paused);
    assert_eq!(
        reopened_status.verified_height,
        restored_status.verified_height
    );
    assert_eq!(
        reopened_status.private_scan_height,
        restored_status.private_scan_height
    );
    healthy(&actor.stop().unwrap());
    eprintln!("S01B_PHASE_RECOVERED_REOPENED");
    drop(client);
    // Explicit unprotected opening changes the local method only. The same
    // selected record keys, financial identity, FENCE and floors stay binding.
    let mut vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let generation = vault.generation();
    vault
        .change_method(
            random(),
            generation,
            credential(),
            crate::protected_setup::MethodChange::Unprotect,
        )
        .unwrap();
    assert!(!vault.is_protected().unwrap());
    drop(vault);
    let mut vault =
        ProtectedSetup::open(&vault_directory, vault_id, Credential::Unprotected).unwrap();
    let recovered = vault
        .selected_recovered_owner(Credential::Unprotected, &account_binding, &request, &env)
        .unwrap();
    assert_eq!(recovered.original().unwrap().0, original);
    let mode_config = recovered.configure_restored(mode_config).unwrap();
    assert!(
        crate::runtime_client::RuntimeClient::open(&mode_config.socket, &restored_client).is_err(),
        "unprotected mode must not admit a legacy managed-record reader"
    );
    let client = recovered
        .runtime_client(&mode_config.socket, &restored_client)
        .unwrap();
    drop(client);
    let mut current = recovered
        .open_current(&request, &env, &mode_config.services, deadline)
        .unwrap();
    assert!(
        financial_metadata(&mut current.wallet.store) == restored_baseline,
        "unprotected opening changed financial state or floors"
    );
    drop(current);
    drop(recovered);
    let generation = vault.generation();
    vault
        .change_method(
            random(),
            generation,
            Credential::Unprotected,
            crate::protected_setup::MethodChange::Protect { slot, password },
        )
        .unwrap();
    assert!(vault.is_protected().unwrap());
    drop(vault);
    let vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let recovered = vault
        .selected_recovered_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    assert_eq!(recovered.original().unwrap().0, original);
    let mode_config = recovered.configure_restored(mode_config).unwrap();
    let mut current = recovered
        .open_current(&request, &env, &mode_config.services, deadline)
        .unwrap();
    assert!(
        financial_metadata(&mut current.wallet.store) == restored_baseline,
        "password reprotection changed financial state or floors"
    );
    drop(current);
    drop(recovered);
    // Declared retained vault custody can audit its original scoped credential;
    // this performs no source owner open after the genuine FENCE.
    let source_audit = vault
        .selected_owner(credential(), &account_binding, &request, &env)
        .unwrap();
    audit_durable(&source_audit);
    drop(source_audit);
    drop(vault);
    assert!(
        fs::read(destination.join("same-pair-fence")).unwrap() == fence,
        "completed reopening changed original FENCE"
    );
    assert!(Instant::now() < deadline);
    // This proof uses retained authenticated vault custody. The actual archive
    // and verifier children see only scoped tmpfs inputs and selected binaries;
    // no source wallet, master vault or private provider stores are mounted.
    println!(
        "S01B_REPRESENTATIVE_PASS signed_history_height=2 source_verified_height={} epoch_blocks=5 block_interval_ms=12000 retained_pause=observed restore_fence=verified elapsed_ms={}",
        source.verified_height,
        started.elapsed().as_millis()
    );
}

/// One retained attempt04 validator diagnosis. This neither resumes the owner
/// campaign nor creates a publication guard, remote decision or new Original.
#[test]
#[ignore = "one explicitly selected retained attempt04 verifier diagnosis in original runtime namespace"]
fn retained_attempt04_verifier_only_diagnostic() {
    use crate::{
        pndr_owner_setup::CreateWallet,
        pndr_recovery_kit::TransportMode,
        protected_setup::{Credential, ProtectedSetup},
    };
    use age::secrecy::ExposeSecret;
    fn snapshot(path: &Path) -> Vec<(PathBuf, Id)> {
        fn visit(root: &Path, path: &Path, out: &mut Vec<(PathBuf, Id)>) {
            for entry in fs::read_dir(path).unwrap() {
                let path = entry.unwrap().path();
                let metadata = fs::symlink_metadata(&path).unwrap();
                assert!(!metadata.file_type().is_symlink());
                if metadata.is_dir() {
                    visit(root, &path, out);
                } else {
                    assert!(metadata.is_file() && metadata.len() <= 64 * 1024 * 1024);
                    out.push((
                        path.strip_prefix(root).unwrap().to_path_buf(),
                        hash(&fs::read(path).unwrap()),
                    ));
                }
            }
        }
        let mut result = Vec::new();
        visit(path, path, &mut result);
        result.sort();
        result
    }
    assert_eq!(std::env::var("CEC_S01B_ISOLATED").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    tmpfs(Path::new("/"));
    tmpfs(root());
    let deadline = Instant::now() + Duration::from_secs(300);
    let fixture = NativeFixture::load_existing(roles());
    let env = fixture.environment();
    let vault_directory = root().join("retained/v");
    let account = vault_directory.join("account");
    let before = snapshot(&account);
    let vault_id = cec_abci::local_custody::read_marker(&vault_directory)
        .unwrap()
        .unwrap();
    let credential = || Credential::Password {
        slot: [0x53; 16],
        password: b"S01B independent fixture password",
    };
    let vault = ProtectedSetup::open(&vault_directory, vault_id, credential()).unwrap();
    let request = CreateWallet {
        command_id: [0x51; 16],
        directory: account.clone(),
        transport: TransportMode::Off,
    };
    let selected = vault
        .verifier_diagnostic_selected_owner(credential(), &request, &env)
        .unwrap();
    let permit = cj::parse(
        &fs::read(root().join("native/pndr-local-authorization.json")).unwrap(),
        262144,
    )
    .unwrap();
    assert_eq!(
        vault.public_owner().unwrap(),
        binding::verify(&permit["pndr_binding"]).unwrap().owners[0].owner_key
    );
    let original = selected.original().unwrap();
    let _setup = selected.setup_lease().unwrap();
    let (mut wallet, view) = crate::pndr_import_history::reopen_with_identity(
        &account.join("wallet"),
        &account.join("keyring"),
        &fixture.genesis,
        &account.join("public-pages"),
        selected.identity(),
    )
    .unwrap();
    selected.check_store(&mut wallet.store).unwrap();
    wallet.store.check_native_writable().unwrap();
    assert_eq!(view.height(), 1);
    let head = wallet.store.joint_head().unwrap();
    assert!(!head.requires_publication_archive() && head.publication_authority().is_none());
    let selected_head = zeroize::Zeroizing::new(head.selected_head_bytes().unwrap());
    let selected_sha = head.selection_hash().unwrap();
    let selected_generation = head.generation().unwrap();
    let private = head.private_selection().unwrap();
    let public_record = head.public_record_hash().unwrap();
    let source_private = zeroize::Zeroizing::new(serde_json::to_vec(&private).unwrap());
    let workspace = crate::protected_worker::MemoryWorkspace::new().unwrap();
    let verifier = Arc::new(
        cec_abci::pndr_archive::Verifier::pin(
            &fixture.roles["verifier"].path,
            hex::decode(&fixture.roles["verifier"].sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
            workspace.path(),
            240,
        )
        .unwrap()
        .with_public_dependency(
            &fixture.roles["helper"].path,
            hex::decode(&fixture.roles["helper"].sha256_hex)
                .unwrap()
                .try_into()
                .unwrap(),
        )
        .unwrap()
        .with_public_dependency(&fixture.engine, fixture.genesis.engine_sha256())
        .unwrap(),
    );
    let (pair, _, _) = crate::pndr_send_protection::enrollment_context(
        &fs::read(root().join("p/enrollment")).unwrap(),
    )
    .unwrap();
    assert!(pair.original == original.0);
    assert_eq!(
        pair.capacity,
        cec_core::pndr_publication::Capacity::DposI5LocalV1
    );
    let writer = fs::read(root().join("p/writer-context")).unwrap();
    assert_eq!(writer.len(), 40);
    eprintln!("S01B_VERIFIER_DIAGNOSTIC stage=RESTART_RETAINED_COORDINATOR");
    let plan = root().join("services.plan");
    assert!(plan.is_file(), "retained service plan missing");
    let diagnostic_label = format!(
        "verifier-diagnostic-coordinator-{}",
        hex::encode(&random()[..8])
    );
    let mut coordinator = ServiceProcess::start(
        &fixture.roles["coordinator"],
        &[std::ffi::OsStr::new("--local-current"), plan.as_os_str()],
        &diagnostic_label,
        &selected,
    );
    coordinator.wait_path(
        &root().join("p/c.sock"),
        Instant::now() + Duration::from_secs(60),
    );
    eprintln!("S01B_VERIFIER_DIAGNOSTIC stage=RETAINED_COORDINATOR_SOCKET_READY");
    let endpoint = root().join("p/c.sock");
    let transport = cec_abci::pndr_transport::UnixTransport::new_for_capacity_with_archive_codec(
        &endpoint,
        pair.capacity,
        cec_abci::pndr_transport::ArchiveCodec::DposI5LocalV1,
    )
    .unwrap();
    let floor = cec_abci::pndr_publication::Floor::genesis(&pair).unwrap();
    let authority = cec_abci::pndr_publication::Authority::connect(
        pair,
        u64::from_be_bytes(writer[..8].try_into().unwrap()),
        writer[8..].try_into().unwrap(),
        [floor; 2],
        Arc::new(transport),
        verifier.clone(),
    )
    .unwrap();
    // This selects only the real signed pair's read/export bounds. No attach,
    // current query, service connection, bootstrap, guard or remote decision.
    wallet
        .store
        .install_local_capacity(
            &authority,
            cec_core::pndr_publication::Capacity::DposI5LocalV1,
        )
        .unwrap();
    let archive_path = workspace.path().join("same-original.native");
    crate::wallet_store::pndr_recovery::export_joint(&mut wallet.store, &original, &archive_path)
        .unwrap();
    let archive = zeroize::Zeroizing::new(fs::read(&archive_path).unwrap());
    assert!(!archive.is_empty() && archive.len() <= 64 * 1024 * 1024);
    let mut command = b"CEC-PNDR-NATIVE-SELECT-v1\0".to_vec();
    command.extend([0u8; 32]);
    command.extend(private.manifest_cipher_sha);
    command.extend(public_record);
    command.push(3);
    let binding = cec_core::pndr_publication::NativeBinding {
        parent: [0; 32],
        head: selected_sha,
        private_manifest: private.manifest_cipher_sha,
        public_record,
        command: hash(&command),
        command_kind: 3,
        archive_digest: hash(&archive),
        archive_length: archive.len() as u64,
    };
    eprintln!("S01B_VERIFIER_DIAGNOSTIC stage=ACTUAL_RETAINED_BOOTSTRAP");
    let identity = selected.identity().to_string();
    let result = verifier.audit_archive(
        original.0,
        binding,
        &selected_head,
        &selected_head,
        &source_private,
        identity.expose_secret().as_bytes(),
        archive.to_vec(),
    );
    for entry in fs::read_dir(workspace.path()).unwrap() {
        let path = entry.unwrap().path();
        if path.extension().is_some_and(|value| value == "status") {
            let bytes = fs::read(&path).unwrap();
            assert!(bytes.len() <= 512);
            let status = std::str::from_utf8(&bytes).unwrap().trim();
            assert!(
                status
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'=' | b' '))
            );
            eprintln!("S01B_VERIFIER_DIAGNOSTIC {status}");
        }
    }
    assert_eq!(
        wallet.store.joint_head().unwrap().selection_hash().unwrap(),
        selected_sha
    );
    assert_eq!(
        wallet.store.joint_head().unwrap().generation().unwrap(),
        selected_generation
    );
    selected.check_store(&mut wallet.store).unwrap();
    drop(coordinator);
    eprintln!("S01B_VERIFIER_DIAGNOSTIC stage=RETAINED_COORDINATOR_JOINED");
    let after = snapshot(&account);
    for (path, digest) in &before {
        assert!(
            after
                .iter()
                .any(|(current, hash)| current == path && hash == digest),
            "diagnostic changed pre-existing retained bytes"
        );
    }
    let mut appended = 0usize;
    for (path, _) in &after {
        if !before.iter().any(|(prior, _)| prior == path) {
            let bytes = fs::read(account.join(path)).unwrap();
            if bytes.starts_with(b"age-encryption.org/v1\n") {
                appended += 1;
            } else {
                assert!(
                    path.parent() == Some(Path::new("service-captures"))
                        && [
                            format!("{diagnostic_label}.stdout.cec"),
                            format!("{diagnostic_label}.stderr.cec"),
                        ]
                        .iter()
                        .any(|name| path.file_name().is_some_and(|value| value == name.as_str())),
                    "diagnostic retained an unexpected record"
                );
                selected
                    .records()
                    .open(
                        &account.join(path),
                        crate::protected_records::RecordPurpose::BinaryOutput,
                        &bytes,
                        1024 * 1024,
                    )
                    .unwrap();
            }
        }
    }
    eprintln!("S01B_VERIFIER_DIAGNOSTIC appended_engine_ciphertexts={appended}");
    result.unwrap_or_else(|_| panic!("S01B_VERIFIER_DIAGNOSTIC actual pinned verifier refused"));
    eprintln!("S01B_VERIFIER_DIAGNOSTIC audit=PASS publication=NOT_RUN activation=NOT_RUN");
}
