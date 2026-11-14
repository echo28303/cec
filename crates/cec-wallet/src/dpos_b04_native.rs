//! Private fresh-fixture setup only. The normal caller lives in tests/ and links
//! the production wallet. Registration is deliberately beneath protected_setup,
//! so no root/leaf-export API is added to the normal library.
use super::*;
use crate::wallet_w04_w05_s01b_native::{self as common, NativeFixture, Role};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{cj, pndr_dpos_b04_binding as binding};
use ed25519_dalek::SigningKey;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod financial;
use common::signed_fixture as signed;

const SLOT: [u8; 16] = [0xb4; 16];
const ROLES_SCHEMA: &str = "cec-dpos-b04-artifacts-v1";
fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
}
// One extra private-fixture role: only Bob's imported mode3 coordinator.
// Its artifact/source selection never replaces a bound worker or saved kit pin.
fn checked_recipient_coordinator(roles: &Value) -> Option<Value> {
    use std::os::unix::fs::MetadataExt;
    let pin = roles["roles"].get("recipient_coordinator")?;
    let fields = pin.as_object().unwrap();
    assert!(fields.len() == 2 && fields.contains_key("path") && fields.contains_key("sha256_hex"));
    let path = Path::new(pin["path"].as_str().unwrap());
    let expected = pin["sha256_hex"].as_str().unwrap();
    assert!(path.is_absolute());
    assert_eq!(path.file_name().unwrap().to_str().unwrap(), expected);
    assert_eq!(hex::decode(expected).unwrap().len(), 32);
    let mut file = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    let metadata = file.metadata().unwrap();
    assert!(
        metadata.is_file()
            && metadata.mode() & 0o022 == 0
            && metadata.mode() & 0o111 != 0
            && metadata.len() > 0
            && metadata.len() <= 512 * 1024 * 1024
    );
    let mut bytes = Vec::new();
    file.read_to_end(&mut bytes).unwrap();
    assert_eq!(hex::encode(sha(&bytes)), expected);
    for source in [
        "scripts/dpos-b04.py",
        "crates/cec-wallet/src/dpos_b04_native.rs",
        "experiments/pndr-mailbox/src/bin/s17_coordinator/w03_staged.rs",
        "experiments/pndr-mailbox/src/bin/s17_coordinator/publication.rs",
        "experiments/pndr-mailbox/src/bin/s17_coordinator/s19.rs",
    ] {
        // The launching owner checks these exact source hashes before mounting
        // this immutable selection; a backup/renderer supplies none of them.
        assert_eq!(
            hex::decode(roles["source_files_sha256"][source].as_str().unwrap())
                .unwrap()
                .len(),
            32
        );
    }
    assert_eq!(roles["roles"]["coordinator"], roles["roles"]["provider"]);
    assert_eq!(
        roles["roles"]["coordinator"],
        roles["roles"]["current_discovery"]
    );
    Some(pin.clone())
}
/// One explicitly selected B04 refresh of two bound worker pins and the
/// coordinator executable alias of the provider. Original bindings
/// remain byte-for-byte historical evidence; no request or backup selects it.
fn selected_role_paths() -> &'static (PathBuf, PathBuf) {
    static PATHS: std::sync::OnceLock<(PathBuf, PathBuf)> = std::sync::OnceLock::new();
    PATHS.get_or_init(|| {
        let native = root().join("native");
        let original_authorization = native.join("pndr-local-authorization.json");
        let original_history = native.join("history-trust");
        let selection = native.join("current-role-selection.json");
        if !selection.exists() {
            return (original_authorization, original_history);
        }
        let read = |path: &Path, maximum: usize| {
            use std::os::unix::fs::MetadataExt;
            let mut file = fs::OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
                .open(path)
                .unwrap();
            let m = file.metadata().unwrap();
            assert!(
                m.is_file()
                    && m.uid() == unsafe { libc::geteuid() }
                    && m.mode() & 0o077 == 0
                    && m.nlink() == 1
                    && m.len() <= maximum as u64
            );
            let mut bytes = Vec::new();
            file.take(maximum as u64 + 1)
                .read_to_end(&mut bytes)
                .unwrap();
            assert!(bytes.len() <= maximum);
            bytes
        };
        let raw = read(&selection, 262144);
        let value: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value.as_object().unwrap().len(), 6);
        assert_eq!(value["schema"], "cec-dpos-b04-current-role-selection-v1");
        let supplied_roles_raw = read(Path::new("/inputs/b04-roles.json"), 262144);
        let capacity_selection_path = native.join("current-role-selection-02.json");
        let capacity_selection: Option<Value> = capacity_selection_path.exists().then(|| {
            let v: Value = serde_json::from_slice(&read(&capacity_selection_path,262144)).unwrap();
            let fields = ["schema","predecessor_selection","roles_origin","roles_sha256_hex",
                "authorization","history_trust","capacity_extension"];
            assert!(v.as_object().is_some_and(|m|m.len()==fields.len() && fields.iter().all(|k|m.contains_key(*k))));
            assert_eq!(v["schema"],"cec-dpos-b04-capacity-role-selection-v1");
            assert_eq!(v["predecessor_selection"],json!({"path":selection,"sha256_hex":hex::encode(sha(&raw))}));
            v
        });
        // Validate the immutable current01 predecessor against its own original
        // selected roles before considering the explicit capacity successor.
        let roles_raw = if let Some(v) = &capacity_selection {
            let path = native.join("current-role-origin-02.json");
            assert_eq!(v["roles_origin"]["path"],json!(path));
            assert_eq!(v["roles_origin"].as_object().unwrap().len(),2);
            let bytes = read(&path,262144);
            assert_eq!(v["roles_origin"]["sha256_hex"],hex::encode(sha(&bytes)));
            bytes
        } else { supplied_roles_raw.clone() };
        let roles:Value=serde_json::from_slice(&roles_raw).unwrap();
        assert_eq!(roles["schema"],ROLES_SCHEMA);
        if hex::encode(sha(&roles_raw))!=value["roles_sha256_hex"] {
            // One caller-only correction preserves the already admitted worker
            // selection. The original selected bytes remain independently pinned.
            let origin_raw=read(&native.join("current-role-origin.json"),262144);
            assert_eq!(hex::encode(sha(&origin_raw)),value["roles_sha256_hex"]);
            let origin:Value=serde_json::from_slice(&origin_raw).unwrap();
            assert_eq!(origin["schema"],ROLES_SCHEMA);
            assert_eq!(origin.as_object().unwrap().keys().collect::<Vec<_>>(),roles.as_object().unwrap().keys().collect::<Vec<_>>());
            assert!(roles["source_files_sha256"].as_object().is_some_and(|entries|!entries.is_empty()));
            let mut old_workers=origin["roles"].as_object().unwrap().clone();
            let mut new_workers=roles["roles"].as_object().unwrap().clone();
            for caller in ["wallet_test","normal_caller"] {
                assert_eq!(old_workers.remove(caller).unwrap().as_object().unwrap().len(),2);
                assert_eq!(new_workers.remove(caller).unwrap().as_object().unwrap().len(),2);
            }
            assert_eq!(old_workers,new_workers,"caller-only correction cannot alter any provider, proof, archive, observer or native role");
        }
        // Coordinator is an executable alias, not an eighth binding role.
        for field in ["path", "sha256_hex"] {
            assert!(roles["roles"]["provider"][field].is_string());
            assert_eq!(
                roles["roles"]["coordinator"][field],
                roles["roles"]["provider"][field]
            );
        }
        let old_authorization = read(&original_authorization, 262144);
        let old_history = read(&original_history, 262144);
        assert_eq!(
            hex::encode(sha(&old_authorization)),
            value["original_authorization_sha256_hex"]
        );
        assert_eq!(
            hex::encode(sha(&old_history)),
            value["original_history_trust_sha256_hex"]
        );
        let selected_pin = |field: &str, name: &str| {
            let row = &value[field];
            assert_eq!(row.as_object().unwrap().len(), 2);
            let path: PathBuf = serde_json::from_value(row["path"].clone()).unwrap();
            assert_eq!(path.as_os_str(), native.join(name).as_os_str());
            let raw = read(&path, 262144);
            assert_eq!(hex::encode(sha(&raw)), row["sha256_hex"]);
            (path, raw)
        };
        let (authorization, auth_raw) =
            selected_pin("authorization", "pndr-local-authorization-current-01.json");
        let (history, history_raw) = selected_pin("history_trust", "history-trust-current-01.json");
        let mut old_auth: Value = serde_json::from_slice(&old_authorization).unwrap();
        let mut new_auth: Value = serde_json::from_slice(&auth_raw).unwrap();
        binding::verify(&old_auth["pndr_binding"]).unwrap();
        binding::verify(&new_auth["pndr_binding"]).unwrap();
        for name in ["provider", "current_discovery"] {
            assert_eq!(
                new_auth["pndr_binding"]["workers"][name]["abi"],
                old_auth["pndr_binding"]["workers"][name]["abi"]
            );
            assert_eq!(
                new_auth["pndr_binding"]["workers"][name]["path"],
                roles["roles"][name]["path"]
            );
            assert_eq!(
                new_auth["pndr_binding"]["workers"][name]["sha256_hex"],
                roles["roles"][name]["sha256_hex"]
            );
            old_auth["pndr_binding"]["workers"]
                .as_object_mut()
                .unwrap()
                .remove(name)
                .unwrap();
            new_auth["pndr_binding"]["workers"]
                .as_object_mut()
                .unwrap()
                .remove(name)
                .unwrap();
        }
        assert_eq!(
            old_auth, new_auth,
            "compatible worker refresh cannot alter context, owner, archive or native bindings"
        );
        let mut old: Value = serde_json::from_slice(&old_history).unwrap();
        let mut new: Value = serde_json::from_slice(&history_raw).unwrap();
        assert_eq!(
            new["history"]["local_authorization_b64"],
            cec_api::encode(&auth_raw)
        );
        new["history"]["local_authorization_b64"] =
            old["history"]["local_authorization_b64"].clone();
        binding::verify(&old["binding"]).unwrap();
        binding::verify(&new["binding"]).unwrap();
        for name in ["provider", "current_discovery"] {
            assert_eq!(
                new["binding"]["workers"][name]["abi"],
                old["binding"]["workers"][name]["abi"]
            );
            assert_eq!(
                new["binding"]["workers"][name]["path"],
                roles["roles"][name]["path"]
            );
            assert_eq!(
                new["binding"]["workers"][name]["sha256_hex"],
                roles["roles"][name]["sha256_hex"]
            );
            old["binding"]["workers"]
                .as_object_mut()
                .unwrap()
                .remove(name)
                .unwrap();
            new["binding"]["workers"]
                .as_object_mut()
                .unwrap()
                .remove(name)
                .unwrap();
        }
        assert_eq!(
            old, new,
            "compatible history envelope refresh cannot alter trust or history selection"
        );
        let Some(capacity) = capacity_selection else { return (authorization,history); };
        let current_roles: Value = serde_json::from_slice(&supplied_roles_raw).unwrap();
        let recipient_coordinator = checked_recipient_coordinator(&current_roles);
        if capacity["roles_sha256_hex"]!=hex::encode(sha(&supplied_roles_raw)) {
            // One exact caller-only continuation of frozen selected roles11.
            // Current02 authorization/history/supplement bytes stay immutable.
            let caller_origin=read(&native.join("current-role-caller-origin-02.json"),262144);
            assert_eq!(hex::encode(sha(&caller_origin)),capacity["roles_sha256_hex"]);
            let prior:Value=serde_json::from_slice(&caller_origin).unwrap();
            assert_eq!(prior["schema"],ROLES_SCHEMA);
            assert_eq!(prior.as_object().unwrap().keys().collect::<Vec<_>>(),current_roles.as_object().unwrap().keys().collect::<Vec<_>>());
            assert!(current_roles["source_files_sha256"].as_object().is_some_and(|m|!m.is_empty()));
            let mut prior_workers=prior["roles"].as_object().unwrap().clone();
            let mut current_workers=current_roles["roles"].as_object().unwrap().clone();
            for caller in ["wallet_test","normal_caller"] {
                assert_eq!(prior_workers.remove(caller).unwrap().as_object().unwrap().len(),2);
                assert_eq!(current_workers.remove(caller).unwrap().as_object().unwrap().len(),2);
            }
            if let Some(pin) = &recipient_coordinator {
                assert!(!prior_workers.contains_key("recipient_coordinator"));
                assert_eq!(current_workers.remove("recipient_coordinator").as_ref(), Some(pin));
            }
            assert_eq!(prior_workers,current_workers,"caller correction cannot change any admitted writer, producer or worker executable");
        }
        assert_eq!(current_roles["schema"],ROLES_SCHEMA);
        assert_eq!(current_roles.as_object().unwrap().keys().collect::<Vec<_>>(),roles.as_object().unwrap().keys().collect::<Vec<_>>());
        let mut old_workers=roles["roles"].as_object().unwrap().clone();
        let mut current_workers=current_roles["roles"].as_object().unwrap().clone();
        for affected in ["wallet_test","normal_caller","node","history","verifier","signed_fixture"] {
            assert_eq!(old_workers.remove(affected).unwrap().as_object().unwrap().len(),2);
            assert_eq!(current_workers.remove(affected).unwrap().as_object().unwrap().len(),2);
        }
        if let Some(pin) = &recipient_coordinator {
            assert!(!old_workers.contains_key("recipient_coordinator"));
            assert_eq!(current_workers.remove("recipient_coordinator").as_ref(), Some(pin));
        }
        assert_eq!(old_workers,current_workers,"B04 capacity successor preserves every unaffected executable");
        let pin02 = |field: &str, name: &str| {
            let path = native.join(name);
            let row = &capacity[field];
            assert_eq!(row.as_object().unwrap().len(),2);
            assert_eq!(row["path"],json!(path));
            let bytes=read(&path,262144);
            assert_eq!(row["sha256_hex"],hex::encode(sha(&bytes)));
            (path,bytes)
        };
        let (authorization02,auth02)=pin02("authorization","pndr-local-authorization-current-02.json");
        let (history02,history02_raw)=pin02("history_trust","history-trust-current-02.json");
        let (_,supplement)=pin02("capacity_extension","local-capacity-20.json");
        let supplement_sha=sha(&supplement);
        cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity::verify(&supplement,supplement_sha).unwrap();
        let old_auth:Value=serde_json::from_slice(&auth_raw).unwrap();
        let new_auth:Value=serde_json::from_slice(&auth02).unwrap();
        binding::verify(&new_auth["pndr_binding"]).unwrap();
        let mut normalized=new_auth.clone();
        assert!(old_auth.get("local_capacity_extension_sha256_hex").is_none());
        assert_eq!(normalized.as_object_mut().unwrap().remove("local_capacity_extension_sha256_hex").unwrap(),hex::encode(supplement_sha));
        let verifier=&normalized["pndr_binding"]["workers"]["verifier"];
        assert_eq!(verifier["abi"],old_auth["pndr_binding"]["workers"]["verifier"]["abi"]);
        for field in ["path","sha256_hex"] {
            assert_eq!(verifier[field],current_roles["roles"]["verifier"][field]);
        }
        normalized["pndr_binding"]["workers"]["verifier"]=old_auth["pndr_binding"]["workers"]["verifier"].clone();
        assert_eq!(normalized,old_auth,"capacity authorization changes only its independent supplement pin and verifier executable");
        let old_history:Value=serde_json::from_slice(&history_raw).unwrap();
        let mut next_history:Value=serde_json::from_slice(&history02_raw).unwrap();
        binding::verify(&next_history["binding"]).unwrap();
        assert_eq!(next_history["history"]["local_authorization_b64"],cec_api::encode(&auth02));
        assert_eq!(next_history["binding"]["workers"]["verifier"],new_auth["pndr_binding"]["workers"]["verifier"]);
        next_history["history"]["local_authorization_b64"]=old_history["history"]["local_authorization_b64"].clone();
        next_history["binding"]["workers"]["verifier"]=old_history["binding"]["workers"]["verifier"].clone();
        assert_eq!(next_history,old_history,"capacity history successor preserves original context and trust selection");
        (authorization02,history02)
    })
}
fn selected_authorization_path() -> PathBuf {
    selected_role_paths().0.clone()
}
fn selected_history_path() -> PathBuf {
    selected_role_paths().1.clone()
}
/// Wallet custody retains its checked immutable current01 transport and kit
/// binding. The current02 supplement belongs only to the local signing writers.
fn wallet_role_paths() -> (PathBuf, PathBuf) {
    let selected = selected_role_paths(); // validates the complete append-only selection first
    if selected.0 == root().join("native/pndr-local-authorization-current-02.json") {
        (
            root().join("native/pndr-local-authorization-current-01.json"),
            root().join("native/history-trust-current-01.json"),
        )
    } else {
        selected.clone()
    }
}
fn wallet_verifier(fixture: &NativeFixture) -> Role {
    if wallet_role_paths().0 == selected_authorization_path() {
        return fixture.roles["verifier"].clone();
    }
    let raw = crate::secret_store::read_private(&wallet_role_paths().0, 262144).unwrap();
    let permit: Value = serde_json::from_slice(&raw).unwrap();
    let checked = binding::verify(&permit["pndr_binding"]).unwrap();
    let worker = &checked.workers["verifier"];
    assert!(sha(&fs::read(&worker.path).unwrap()) == worker.sha256);
    Role {
        path: worker.path.clone(),
        sha256_hex: hex::encode(worker.sha256),
    }
}
fn wallet_genesis(fixture: &NativeFixture, deadline: Instant) -> Arc<ApplicationGenesis> {
    if wallet_role_paths().0 == selected_authorization_path() {
        return fixture.genesis.clone();
    }
    static WALLET: std::sync::OnceLock<Arc<ApplicationGenesis>> = std::sync::OnceLock::new();
    WALLET
        .get_or_init(|| {
            let raw = crate::secret_store::read_private(&wallet_role_paths().0, 262144).unwrap();
            let value: Value = serde_json::from_slice(&raw).unwrap();
            let profile =
                cec_abci::cli::NamProfileFiles::load(&root().join("native/profile")).unwrap();
            let genesis = Arc::new(
                ApplicationGenesis::load_dpos_b04_local_with_cancel(
                    &fixture.roles["helper"].path,
                    &fixture.engine,
                    id(&value["engine_genesis_sha256_hex"]),
                    id(&value["config_hash_hex"]),
                    profile.artifacts(),
                    profile.trust(),
                    &raw,
                    Arc::new(AtomicBool::new(false)),
                    deadline,
                )
                .unwrap(),
            );
            assert_eq!(
                genesis.ledger().context(),
                fixture.genesis.ledger().context()
            );
            assert_eq!(
                genesis.ledger().genesis_hash(),
                fixture.genesis.ledger().genesis_hash()
            );
            assert!(
                genesis.ledger().descriptor().bytes()
                    == fixture.genesis.ledger().descriptor().bytes()
            );
            assert!(
                genesis
                    .ledger()
                    .descriptor()
                    .b04_local_capacity_extension_pin()
                    .is_none()
            );
            genesis
        })
        .clone()
}
fn wallet_environment(
    fixture: &NativeFixture,
    deadline: Instant,
) -> crate::pndr_owner_setup::SetupEnvironment<'_> {
    crate::pndr_owner_setup::SetupEnvironment {
        genesis: wallet_genesis(fixture, deadline),
        history_helper: &fixture.roles["helper"].path,
        engine_genesis: &fixture.engine,
        history_blocks: &fixture.history,
        original_height: 1,
        archive_worker: fixture.roles["archive"].archive(),
    }
}
fn put(path: &Path, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn save(path: &Path, value: &Value) {
    put(path, &serde_json::to_vec(value).unwrap());
}
// Result publication precedes child shutdown inside the normal callers. Only
// their successful exit proves that the existing healthy-close assertion ran.
fn child_completion_value(
    input: &Path,
    output: &Path,
    label: &str,
    role: &str,
    command: &Value,
) -> Value {
    json!({"schema":"cec-dpos-b04-child-complete-v1","label":label,"role":role,"command":command,
        "input_path":input,"input_sha256":hex::encode(sha(&fs::read(input).unwrap())),
        "output_path":output,"output_sha256":hex::encode(sha(&fs::read(output).unwrap())),"child_exit":"SUCCESS"})
}
fn require_child_completion(
    receipt: &Path,
    output: &Path,
    label: &str,
    role: &str,
    command: &Value,
) {
    let saved: Value = serde_json::from_slice(&fs::read(receipt)
        .expect("raw child output without successful-close receipt requires diagnosed original reconciliation")).unwrap();
    let input: PathBuf = serde_json::from_value(saved["input_path"].clone()).unwrap();
    assert_eq!(input.parent(), Some(root().join("native").as_path()));
    assert_eq!(
        saved,
        child_completion_value(&input, output, label, role, command),
        "cached child result must bind exact input/output and successful close"
    );
}
fn mkdir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn fresh_seed(directory: &Path, purpose: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    put(&directory.join(purpose), &bytes);
    bytes
}
fn id(value: &Value) -> Id {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn end() -> Instant {
    let limit: u64 = std::env::var("CEC_B04_ACTION_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) },
        0
    );
    let now = t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64;
    assert!(limit > now && limit - now <= 1_020_000_000_000);
    Instant::now() + Duration::from_nanos(limit - now)
}
/// The component test clock follows the original case's monotonic lifetime,
/// including time spent in earlier invocations. Signed economic timestamps are
/// unchanged. Production guarded trust still authenticates/enforces its floor.
fn prefix_clock(planned_seconds: u64) -> cec_ledger::ConsensusTime {
    let origin: u64 = std::env::var("CEC_B04_ORIGINAL_STARTED_MONOTONIC_NS")
        .expect("original controller monotonic origin")
        .parse()
        .unwrap();
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) },
        0
    );
    let now = (t.tv_sec as u64)
        .checked_mul(1_000_000_000)
        .unwrap()
        .checked_add(t.tv_nsec as u64)
        .unwrap();
    prefix_clock_at(planned_seconds, origin, now)
}
fn prefix_clock_at(planned_seconds: u64, origin: u64, now: u64) -> cec_ledger::ConsensusTime {
    assert!(origin > 0 && origin <= now);
    let elapsed = now - origin;
    cec_ledger::ConsensusTime {
        seconds: i64::try_from(
            planned_seconds
                .checked_add(1)
                .unwrap()
                .checked_add(elapsed / 1_000_000_000)
                .unwrap(),
        )
        .unwrap(),
        nanos: (elapsed % 1_000_000_000) as u32,
    }
}
fn isolation() {
    assert_eq!(std::env::var("CEC_B04_ISOLATED").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
    crate::protected_worker::require_tmpfs(root()).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(
        fs::read_to_string("/proc/net/dev")
            .unwrap()
            .lines()
            .skip(2)
            .all(|line| line.split(':').next().unwrap().trim() == "lo")
    );
}
fn powers(ledger: &cec_ledger::Ledger, height: u64) -> Vec<cec_ledger::NativePower> {
    let mut out = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .iter()
        .map(|p| cec_ledger::NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    out.sort_by_key(|p| p.consensus);
    out
}

/// Make exactly one genesis from the already-durable protected master. Every
/// fresh signing identity is retained before the producer receives any request.
fn fresh_fixture(
    roles: BTreeMap<String, Role>,
    vault: &ProtectedSetup,
    namespace: Id,
    recipient: Id,
    deadline: Instant,
) -> (NativeFixture, signed::Driver) {
    let native = root().join("native");
    mkdir(&native);
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 2 * 604800
        - 3600;
    put(&native.join("initial-seconds"), &base.to_be_bytes());
    save(
        &native.join("clock-plan.json"),
        &economics::Timeline { base_seconds: base }.description(),
    );
    let custody = native.join("producer-custody");
    mkdir(&custody);
    put(
        &custody.join("purpose"),
        b"CEC-DPoS-B04 financial-01; complete private signing duties required\n",
    );
    let data = vault.load().unwrap();
    let derived = cec_wallet_keys::RootSecret::from_bytes(data.root).derive_nam_account_seed(
        cec_wallet_keys::DerivationPath {
            version: cec_wallet_keys::DerivationVersion::DevV1,
            network_namespace: namespace,
            account_index: 0,
            purpose: cec_wallet_keys::Purpose::FinancialSeed,
        },
    );
    let owner_secret = crate::nam_spending_secret(derived.borrow_for_nam()).unwrap();
    assert_eq!(
        crate::nam_owner_from_seed(derived.borrow_for_nam()).unwrap(),
        vault.public_owner().unwrap()
    );
    drop(data);
    let native_keys: [SigningKey; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh_seed(&custody, &format!("native-{i}")))
    });
    let operators: [SigningKey; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh_seed(&custody, &format!("operator-{i}")))
    });
    let finalizer = SigningKey::from_bytes(&fresh_seed(&custody, "finalizer"));
    let mut certificates =
        common::certificates::Custody::provision(&native.join("cec-certificates"));
    let artifacts = Arc::new(cec_nam::proof::Artifacts::derive().unwrap());
    let (mut fixture, plan) =
        financial::financial_handover::fixture_with_operational_entry_keys_and_sign_sink(
            &certificates.public_keys(),
            artifacts.clone(),
            &native_keys,
            &financial::financial_handover::OperationalEntryFixtureKeys {
                operators: &operators,
                finalizer: &finalizer,
                bond_secret: owner_secret,
                network: fresh_seed(&custody, "network"),
            },
            &mut |purpose, public, message, signature| {
                let phase = if signature.is_some() {
                    "response"
                } else {
                    "request"
                };
                save(
                    &custody.join(format!("genesis-{purpose}-{phase}.json")),
                    &json!({"purpose":purpose,"public_key":hex::encode(public),"message":hex::encode(message),"signature":signature.map(hex::encode)}),
                );
            },
        );
    put(
        &custody.join("genesis-partition-plan"),
        &plan.encode().unwrap(),
    );
    save(
        &native.join("owner-entitlement.json"),
        &json!({"entitlement":hex::encode(fixture.genesis.partition().entitlements().iter().find(|e|e.owner.bytes()==vault.public_owner().unwrap()).unwrap().identity)}),
    );
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!(binding::DESCRIPTOR_SCHEMA);
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(432000);
    descriptor["staking"]["evidence_seconds"] = json!(518400);
    descriptor["staking"]["unbonding_seconds"] = json!(604800);
    fixture.descriptor = cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    put(&custody.join("descriptor"), &fixture.descriptor);
    put(&custody.join("nam-genesis"), &fixture.genesis_bytes);
    let initial = fixture.ledger(&cec_crypto::NativeCrypto::new());
    assert!(
        initial.descriptor().dpos_b04_local() && !initial.descriptor().network_admission_allowed()
    );
    assert_eq!(initial.staking().unwrap().config().epoch_blocks(), 5);
    let public = native.join("public");
    mkdir(&public);
    let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(remaining > 0);
    let mut driver = signed::Driver::with_retained_timeout(
        &roles["signed_fixture"].path,
        &public,
        Duration::from_secs(remaining),
    );
    let initialized = driver.call(json!({"op":"init","chain_id":initial.chain_id(),"initial_seconds":base,"initial_nanos":0,
        "app_state_hex":hex::encode(EngineAppState { network_descriptor: fixture.descriptor.clone(), nam_genesis: fixture.genesis_bytes.clone(), config_hash: initial.context().config }.encode().unwrap()),
        "app_hash_hex":hex::encode(initial.state_hash()),"validators":native_keys.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),
            "power":powers(&initial,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>() }));
    drop(native_keys);
    let workers = cec_core::pndr_wallet_s01b_binding::ROLES.into_iter().map(|name| (name.to_owned(), json!({"path":roles[name].path,"sha256_hex":roles[name].sha256_hex,"abi":cec_core::pndr_wallet_s01b_binding::abi(name)}))).collect::<serde_json::Map<_,_>>();
    let selected = json!({"schema_version":binding::SCHEMA,"restored_owner_root":binding::RESTORED_OWNER_ROOT,
        "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
        "owners":[{"owner":"alice","owner_key_hex":hex::encode(vault.public_owner().unwrap()),"owner_root":binding::OWNER_ROOT,"endpoint_root":root().join("p")},{"owner":"bob","owner_key_hex":hex::encode(recipient),"owner_root":binding::RECIPIENT_ROOT,"endpoint_root":root().join("q")}],"workers":workers});
    binding::verify(&selected).unwrap();
    let validators = native.join("validators");
    mkdir(&validators);
    let nodes = initial.descriptor().members().iter().enumerate().map(|(i, member)| {
        let directory = validators.join(format!("v{i}")); mkdir(&directory);
        let transport:Value=serde_json::from_slice(&fs::read(custody.join(format!("genesis-transport-key-{i}-request.json"))).unwrap()).unwrap();
        put(&directory.join("transport-key"),&hex::decode(transport["message"].as_str().unwrap()).unwrap());
        put(&directory.join("metrics-token"),hex::encode(fresh_seed(&custody,&format!("metrics-{i}"))).as_bytes());
        let config=directory.join("signed-fixture-config");
        put(&config, b"B04 finite signed offline history; cadence_ms=12000; epoch_blocks=5\n");
        let pool=fixture.genesis.partition().pools().iter().find(|p|p.registration.consensus==member.comet_public_key).unwrap();
        json!({"cec_public_key_hex":hex::encode(member.cec_public_key),"comet_public_key_hex":hex::encode(member.comet_public_key),"transport_peer_id":member.transport_peer_id.to_string(),
            "engine_node_id":format!("{:040x}",i+1),"api_address":format!("127.0.0.1:{}",29300+i),"abci_address":format!("127.0.0.1:{}",29400+i),
            "engine_rpc":format!("127.0.0.1:{}",29500+i),"engine_p2p_address":format!("127.0.0.1:{}",29600+i),"transport_address":format!("/ip4/127.0.0.1/tcp/{}",29700+i),
            "engine_config_path":config,"engine_config_sha256_hex":hex::encode(sha(&fs::read(&config).unwrap())),"pool_id_hex":hex::encode(pool.registration.pool),
            "operator_public_key_hex":hex::encode(pool.registration.operator),"initial_power":pool.power})
    }).collect::<Vec<_>>();
    let profile = native.join("profile");
    mkdir(&profile);
    put(
        &profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        &profile.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        &profile.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(
        &profile.join("initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
        "proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
    );
    let c = initial.context();
    let authorization=cj::encode(&json!({"schema_version":binding::AUTHORIZATION_SCHEMA,"run_id":hex::encode(common::random()[..16].to_vec()),"network_id_hex":hex::encode(c.network),"config_hash_hex":hex::encode(c.config),
        "genesis_hash_hex":hex::encode(initial.genesis_hash()),"engine_genesis_sha256_hex":initialized["genesis_sha256"],"proof_profile_id_hex":hex::encode(artifacts.identity()),
        "genesis_artifact_hex":hex::encode(fixture.trust.genesis.artifact),"resource_policy_id_hex":hex::encode(fixture.trust.genesis.policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),
        "local_profile_hex":hex::encode(cec_ledger::staking::authority_continuity_profile()),"nodes":nodes,"native_artifacts":{"engine_sha256_hex":roles["engine"].sha256_hex,"guard_sha256_hex":roles["engine_guard"].sha256_hex,"observer_sha256_hex":roles["helper"].sha256_hex},"pndr_binding":selected})).unwrap();
    put(
        &native.join("pndr-local-authorization.json"),
        &authorization,
    );
    let engine = native.join("engine-genesis.json");
    put(
        &engine,
        &fs::read(public.join("engine-genesis.json")).unwrap(),
    );
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b04_local_with_cancel(
            &roles["helper"].path,
            &engine,
            id(&initialized["genesis_sha256"]),
            c.config,
            artifacts,
            &fixture.trust,
            &authorization,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    certificates.initialize(genesis.ledger());
    let history = public.join("blocks");
    let mut replay: Option<VerifiedReplay> = None;
    let mut checkpoints = Vec::new();
    for height in 1u64..=2 {
        let before = replay
            .as_ref()
            .map_or(genesis.ledger(), VerifiedReplay::ledger);
        let previous = powers(before, height.saturating_sub(1).max(1));
        let current = powers(before, height);
        let next = powers(before, height + 1);
        let mut request = signed::BlockRequest::new(height, before.state_hash(), &[]);
        request.previous_validators = Some(&previous);
        request.current_validators = Some(&current);
        request.next_validators = Some(&next);
        request.time = Some((base + 12 * (height - 1), 0));
        let answer = driver.block(request);
        let verified = VerifiedReplay::replay_until(
            &genesis,
            &roles["helper"].path,
            &engine,
            &history,
            height,
            deadline,
        )
        .unwrap();
        if height == 1 {
            certificates.advance(verified.ledger(), &[]).unwrap();
        }
        let mut entry = json!({"height":height,"replay":{"state_hash_hex":hex::encode(verified.ledger().state_hash()),"root_hex":hex::encode(verified.ledger().root()),"tree_size":verified.ledger().tree_size(),"engine_block_hash_hex":hex::encode(verified.native_tip())}});
        for kind in ["block", "commit"] {
            let path = history.join(format!("{kind}-{height}.json"));
            let bytes = fs::read(&path).unwrap();
            entry[format!("{kind}_sha256")] = json!(hex::encode(sha(&bytes)));
            entry[format!("{kind}_bytes")] = json!(bytes.len());
            fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
        }
        if height == 2 {
            let pin = json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":initial.chain_id(),"engine_genesis_sha256":initialized["genesis_sha256"],"cec_genesis_hash":hex::encode(initial.genesis_hash()),
                "descriptor":hex::encode(fixture.trust.descriptor),"config_hash":hex::encode(c.config),"local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),"header_height":height,"header_hash":answer["block_hash_hex"]});
            save(&native.join("independent-pin-2.json"), &pin);
        }
        checkpoints.push(entry);
        replay = Some(verified);
    }
    save(
        &history.join("manifest.json"),
        &json!({"schema":"cec-retained-checkpoint-history-v3","checkpoint_format":"cometbft_result_v1","archived_height":2,"checkpoints":checkpoints,"native_validators":[]}),
    );
    fs::set_permissions(
        history.join("manifest.json"),
        fs::Permissions::from_mode(0o400),
    )
    .unwrap();
    put(&root().join("clock"), &112u64.to_be_bytes());
    put(&root().join("funding-origin"), &112u64.to_be_bytes());
    let history_trust = native.join("history-trust");
    save(
        &history_trust,
        &json!({"schema":crate::pndr_owner_restore::DPOS_B04_HISTORY_SOURCE_SCHEMA,"history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,"profile":binding::PROFILE,
        "source":{"schema":crate::pndr_owner_restore::HISTORY_SOURCE_SCHEMA,"engine_genesis_sha256_hex":initialized["genesis_sha256"],"address":"127.0.0.1:29201"},
        "genesis_artifact_hex":hex::encode(fixture.trust.genesis.artifact),"proof_hex":hex::encode(fixture.trust.genesis.proof),"policy_hex":hex::encode(fixture.trust.genesis.policy),"descriptor_hex":hex::encode(fixture.trust.descriptor),"local_authorization_b64":cec_api::encode(&authorization)},
        "history_helper_path":roles["helper"].path,"history_helper_sha256_hex":roles["helper"].sha256_hex,"binding":selected}),
    );
    (
        NativeFixture {
            run: root().to_owned(),
            genesis,
            engine,
            history,
            roles,
            history_trust,
            certificates: std::cell::RefCell::new(Some(certificates)),
        },
        driver,
    )
}

fn advance_original_writers(
    fixture: &NativeFixture,
    target: &cec_ledger::Ledger,
    entries: &[Vec<u8>],
) {
    if let Some(custody) = fixture.certificates.borrow_mut().as_mut() {
        custody.advance(target, entries).unwrap();
    } else {
        let writers = open_writers(fixture);
        advance_writers(&writers, target, entries);
    }
}

fn selected_cut() -> u64 {
    let native = root().join("native");
    fs::read_dir(native)
        .unwrap()
        .filter_map(|entry| {
            let name = entry.unwrap().file_name().into_string().ok()?;
            name.strip_prefix("independent-pin-")?
                .strip_suffix(".json")?
                .parse::<u64>()
                .ok()
        })
        .max()
        .unwrap()
}
fn open_writers(fixture: &NativeFixture) -> Vec<cec_store::DurableWriter> {
    (0..4)
        .map(|i| {
            cec_store::DurableWriter::open_nam_with_limits(
                cec_store::WriterConfig {
                    database: root().join(format!("native/cec-certificates/db-{i}")),
                    identity: root().join(format!("native/cec-certificates/identity-{i}")),
                },
                fixture.genesis.ledger().clone(),
                cec_store::WriterResourceLimits {
                    max_journal_bytes: 64 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
            )
            .unwrap()
        })
        .collect()
}
fn advance_writers(
    writers: &[cec_store::DurableWriter],
    target: &cec_ledger::Ledger,
    entries: &[Vec<u8>],
) {
    let native = target
        .staking()
        .unwrap()
        .finalized_native_input(target.height())
        .unwrap();
    for writer in writers {
        let snapshot = writer.snapshot().unwrap();
        if snapshot.height() == target.height() {
            assert_eq!(snapshot.state_hash(), target.state_hash());
            continue;
        }
        assert_eq!(snapshot.height() + 1, target.height());
        let record = writer
            .prepare_checkpoint_with_native_context(
                target.block_context(),
                entries,
                target.block_context().engine_hash.unwrap(),
                &native,
            )
            .unwrap();
        assert_eq!(record.state_hash, target.state_hash());
        writer
            .commit_checkpoint(record.height, record.input_hash)
            .unwrap();
    }
}
fn selected_history_manifest(history: &Path, height: u64) -> PathBuf {
    history.join(if height == 2 {
        "manifest.json".to_owned()
    } else {
        format!("manifest-{height}.json")
    })
}
/// Public DATA collector only. The unchanged native verifier authenticates the
/// roster against signed headers, and the unchanged history service owns corpus
/// shape/hash checks. Never synthesize a roster from summary or ledger powers.
fn collect_native_validators(history: &Path, manifest: &mut Value) {
    let height = manifest["archived_height"].as_u64().unwrap();
    let mut pins = Vec::new();
    for h in 1..=height {
        let block: Value =
            serde_json::from_slice(&fs::read(history.join(format!("block-{h}.json"))).unwrap())
                .unwrap();
        let header = &block["block"]["header"];
        let current = header["validators_hash"].as_str().unwrap();
        let next = header["next_validators_hash"].as_str().unwrap();
        assert_eq!(hex::decode(current).unwrap().len(), 32);
        assert_eq!(hex::decode(next).unwrap().len(), 32);
        if !current.eq_ignore_ascii_case(next) {
            let path = history.join(format!("validators-{}.json", h + 1));
            let raw = fs::read(&path).unwrap();
            assert!(!raw.is_empty() && raw.len() <= cec_api::MAX_NATIVE_VALIDATORS);
            let before = sha(&raw);
            let mode = fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777;
            assert!(matches!(mode, 0o400 | 0o600));
            fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
            assert_eq!(sha(&fs::read(&path).unwrap()), before);
            pins.push(json!({"height":h+1,"sha256":hex::encode(before),"bytes":raw.len()}));
        }
    }
    manifest["native_validators"] = json!(pins);
}
/// Production ordered receipt/proof evaluation precedes each signature. Signed
/// bytes are never replaced, and only independent replay advances private keys.
fn append_block(
    fixture: &NativeFixture,
    driver: &mut signed::Driver,
    height: u64,
    time: u64,
    entries: Vec<Vec<u8>>,
    deadline: Instant,
) -> VerifiedReplay {
    assert!(Instant::now() < deadline);
    let prior = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        height - 1,
        deadline,
    )
    .unwrap();
    let before = prior.ledger();
    before
        .validate_operational_native_controls(
            &cec_crypto::NativeCrypto::new(),
            cec_ledger::BlockContext {
                height,
                time: Some(cec_ledger::ConsensusTime {
                    seconds: time as i64,
                    nanos: 0,
                }),
                engine_hash: None,
            },
            &entries,
        )
        .unwrap();
    let previous = powers(before, (height - 1).max(1));
    let current = powers(before, height);
    let next = powers(before, height + 1);
    let mut request = signed::BlockRequest::new(height, before.state_hash(), &entries);
    request.previous_validators = Some(&previous);
    request.current_validators = Some(&current);
    request.next_validators = Some(&next);
    request.time = Some((time, 0));
    let answer = driver.block(request);
    let verified = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        height,
        deadline,
    )
    .unwrap();
    let c = fixture.genesis.ledger().context();
    save(
        &root().join(format!("native/independent-pin-{height}.json")),
        &json!({"schema":"cec-s07-independent-header-pin-v1","chain_id":fixture.genesis.ledger().chain_id(),"engine_genesis_sha256":hex::encode(fixture.genesis.engine_sha256()),"cec_genesis_hash":hex::encode(fixture.genesis.ledger().genesis_hash()),
        "descriptor":hex::encode(cec_ledger::descriptor_digest(fixture.genesis.ledger().descriptor().bytes())),"config_hash":hex::encode(c.config),"local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),"header_height":height,"header_hash":answer["block_hash_hex"]}),
    );
    let previous_manifest = selected_history_manifest(&fixture.history, height - 1);
    let mut manifest: Value =
        serde_json::from_slice(&fs::read(previous_manifest).unwrap()).unwrap();
    let ledger = verified.ledger();
    let mut entry = json!({"height":height,"replay":{"state_hash_hex":hex::encode(ledger.state_hash()),"root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"engine_block_hash_hex":hex::encode(verified.native_tip())}});
    for kind in ["block", "commit"] {
        let path = fixture.history.join(format!("{kind}-{height}.json"));
        let bytes = fs::read(&path).unwrap();
        entry[format!("{kind}_sha256")] = json!(hex::encode(sha(&bytes)));
        entry[format!("{kind}_bytes")] = json!(bytes.len());
        fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
    }
    manifest["archived_height"] = json!(height);
    manifest["checkpoints"].as_array_mut().unwrap().push(entry);
    collect_native_validators(&fixture.history, &mut manifest);
    let path = fixture.history.join(format!("manifest-{height}.json"));
    save(&path, &manifest);
    fs::set_permissions(path, fs::Permissions::from_mode(0o400)).unwrap();
    verified
}

/// B04 owns only these service process groups. All waits share the outer action
/// cutoff; Drop stops and reaps them inside the separately reserved cleanup.
struct B04Service(std::process::Child);
impl B04Service {
    fn start(role: &Role, args: &[&std::ffi::OsStr], label: &str, deadline: Instant) -> Self {
        use std::os::unix::process::CommandExt;
        assert!(Instant::now() < deadline);
        let logs = root().join("runtime-captures");
        if !logs.exists() {
            mkdir(&logs);
        }
        let log = |kind: &str| {
            fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(logs.join(format!("{label}.{kind}")))
                .unwrap()
        };
        let mut command = std::process::Command::new(&role.path);
        command
            .args(args)
            .env_clear()
            .env("RAYON_NUM_THREADS", "4")
            .stdin(std::process::Stdio::null())
            .stdout(log("stdout"))
            .stderr(log("stderr"));
        unsafe {
            command.pre_exec(|| {
                if libc::setpgid(0, 0) != 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        Self(command.spawn().unwrap())
    }
    fn close(mut self, deadline: Instant) {
        if let Some(status) = self.0.try_wait().unwrap() {
            assert!(status.success(), "owned B04 service did not close healthy");
            return;
        }
        unsafe {
            libc::kill(-(self.0.id() as i32), libc::SIGTERM);
        }
        let until = deadline
            .min(cleanup_end())
            .min(Instant::now() + Duration::from_secs(10));
        while Instant::now() < until {
            if let Some(status) = self.0.try_wait().unwrap() {
                assert!(status.success(), "owned B04 service did not close healthy");
                return;
            }
            std::thread::sleep(Duration::from_millis(20));
        }
        // Drop retains the existing bounded forced-cleanup owner on refusal.
        panic!("owned B04 service required forced cleanup");
    }
    fn wait_path(&mut self, path: &Path, deadline: Instant) {
        while !path.exists() {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "owned B04 service stopped"
            );
            assert!(
                Instant::now() < deadline,
                "parent action cutoff at service startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for B04Service {
    fn drop(&mut self) {
        if self.0.try_wait().ok().flatten().is_some() {
            return;
        }
        let pid = self.0.id() as i32;
        unsafe {
            libc::kill(-pid, libc::SIGTERM);
        }
        let cleanup = cleanup_end();
        let polite = (Instant::now() + Duration::from_secs(5)).min(cleanup);
        while Instant::now() < polite && self.0.try_wait().ok().flatten().is_none() {
            std::thread::sleep(Duration::from_millis(20));
        }
        if self.0.try_wait().ok().flatten().is_none() {
            unsafe {
                libc::kill(-pid, libc::SIGKILL);
            }
            let _ = self.0.wait();
        }
    }
}
fn cleanup_end() -> Instant {
    let limit: u64 = std::env::var("CEC_B04_CLEANUP_DEADLINE_NS")
        .unwrap()
        .parse()
        .unwrap();
    let mut t = libc::timespec {
        tv_sec: 0,
        tv_nsec: 0,
    };
    assert_eq!(
        unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut t) },
        0
    );
    let now = t.tv_sec as u64 * 1_000_000_000 + t.tv_nsec as u64;
    Instant::now() + Duration::from_nanos(limit.saturating_sub(now))
}
// The native HTTP write guard can run after connect, before its first byte.
// Each idle wait remains capped by the same absolute parent action deadline.
trait B04HttpSocket: Read + Write {
    fn set_http_timeout(&self, timeout: Duration) -> std::io::Result<()>;
}
impl B04HttpSocket for std::net::TcpStream {
    fn set_http_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))
    }
}
impl B04HttpSocket for std::os::unix::net::UnixStream {
    fn set_http_timeout(&self, timeout: Duration) -> std::io::Result<()> {
        self.set_read_timeout(Some(timeout))?;
        self.set_write_timeout(Some(timeout))
    }
}
fn http_wait(deadline: Instant) -> std::io::Result<Duration> {
    let remaining = deadline.saturating_duration_since(Instant::now());
    if remaining.is_zero() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::TimedOut,
            "B04 HTTP parent deadline",
        ));
    }
    Ok(remaining.min(Duration::from_secs(30)))
}
fn http_write(
    stream: &mut impl B04HttpSocket,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        stream.set_http_timeout(http_wait(deadline)?)?;
        let count = stream.write(bytes)?;
        if count == 0 {
            return Err(std::io::Error::from(std::io::ErrorKind::WriteZero));
        }
        bytes = &bytes[count..];
    }
    http_wait(deadline)?;
    Ok(())
}
fn http_message(
    stream: &mut impl B04HttpSocket,
    maximum: usize,
    deadline: Instant,
) -> std::io::Result<Vec<u8>> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let mut target = None;
    loop {
        stream.set_http_timeout(http_wait(deadline)?)?;
        let count = stream.read(&mut buf)?;
        http_wait(deadline)?;
        assert!(count > 0, "bounded HTTP peer closed before complete frame");
        bytes.extend_from_slice(&buf[..count]);
        assert!(bytes.len() <= maximum);
        if target.is_none() {
            if let Some(end) = bytes.windows(4).position(|b| b == b"\r\n\r\n") {
                let header = std::str::from_utf8(&bytes[..end]).unwrap();
                let length = header
                    .lines()
                    .filter_map(|line| line.split_once(':'))
                    .find_map(|(name, value)| {
                        name.eq_ignore_ascii_case("content-length")
                            .then(|| value.trim().parse::<usize>().unwrap())
                    })
                    .unwrap();
                target = Some(end + 4 + length);
                assert!(target.unwrap() <= maximum);
            }
        }
        if target.is_some_and(|n| bytes.len() >= n) {
            assert_eq!(bytes.len(), target.unwrap());
            return Ok(bytes);
        }
    }
}
#[test]
fn bounded_http_reader_allows_native_guard_silence_and_preserves_parent_deadline() {
    use std::os::unix::net::UnixStream;
    let frame = b"POST /v0 HTTP/1.1\r\nContent-Length: 2\r\n\r\n{}";
    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    let delayed = std::thread::spawn(move || {
        std::thread::sleep(Duration::from_millis(2200));
        writer.write_all(frame).unwrap();
    });
    assert_eq!(
        http_message(&mut reader, 1024, Instant::now() + Duration::from_secs(5)).unwrap(),
        frame
    );
    delayed.join().unwrap();

    let (mut reader, mut writer) = UnixStream::pair().unwrap();
    let chunks = std::thread::spawn(move || {
        for _ in 0..40 {
            if writer.write_all(b"x").is_err() {
                break;
            }
            std::thread::sleep(Duration::from_millis(5));
        }
    });
    let began = Instant::now();
    let error = http_message(&mut reader, 1024, began + Duration::from_millis(30)).unwrap_err();
    assert!(matches!(
        error.kind(),
        std::io::ErrorKind::TimedOut | std::io::ErrorKind::WouldBlock
    ));
    assert!(
        began.elapsed() < Duration::from_millis(250),
        "chunks cannot renew the parent deadline"
    );
    drop(reader);
    chunks.join().unwrap();
}

fn http_body(raw: &[u8]) -> &[u8] {
    let end = raw.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    &raw[end + 4..]
}
fn actual_unix_request(raw: &[u8], deadline: Instant) -> Vec<u8> {
    use std::os::unix::net::UnixStream;
    let path = PathBuf::from("/tmp/b04-api/socket");
    let selected = cec_core::local_socket::PinnedSocketPath::new(&path).unwrap();
    let mut upstream = UnixStream::connect(selected.kernel_path()).unwrap();
    selected.check_current().unwrap();
    http_write(&mut upstream, raw, deadline).unwrap();
    http_message(&mut upstream, 256 * 1024, deadline).unwrap()
}
fn actual_node_status(tx: &str, deadline: Instant) -> cec_api::Response {
    let body = serde_json::to_vec(&cec_api::Request::GetPaymentStatus {
        tx_id_hex: tx.into(),
    })
    .unwrap();
    let mut request=format!("POST /v0 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    request.extend(body);
    let response = actual_unix_request(&request, deadline);
    serde_json::from_slice::<cec_api::Response>(http_body(&response)).unwrap()
}
fn query_actual_node(tx: &str, deadline: Instant) -> Value {
    actual_node_status(tx, deadline).into_result().unwrap()
}
struct LostReplyProxy {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    accepted: std::sync::mpsc::Receiver<Value>,
}
impl LostReplyProxy {
    fn start(deadline: Instant) -> Self {
        Self::start_named(deadline, true, "original-unknown")
    }
    fn forward(deadline: Instant, label: &str) -> Self {
        Self::start_named(deadline, false, label)
    }
    fn start_named(deadline: Instant, lose_reply: bool, label: &str) -> Self {
        use std::sync::atomic::Ordering;
        let label = label.to_owned();
        let listener = std::net::TcpListener::bind("127.0.0.1:29302").unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            let mut submitted = 0u32;
            while !done.load(Ordering::Acquire) && Instant::now() < deadline {
                let (mut downstream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => panic!("private proxy accept failed: {e}"),
                };
                let request = http_message(
                    &mut downstream,
                    2 * cec_nam::operation::MAX_CANDIDATE + 8192,
                    deadline,
                )
                .unwrap();
                let typed: cec_api::Request = serde_json::from_slice(http_body(&request)).unwrap();
                let is_submit = matches!(typed, cec_api::Request::SubmitPayment { .. });
                assert!(
                    label != "recipient-readback" || !is_submit,
                    "readback cannot submit a payment"
                );
                if is_submit {
                    assert!(
                        !lose_reply || submitted == 0,
                        "only original one lost-reply Submit allowed"
                    );
                    submitted += 1;
                    put(
                        &root().join(format!("native/{label}-submit-{submitted}-http-request")),
                        &request,
                    );
                }
                let response = actual_unix_request(&request, deadline);
                if is_submit {
                    put(
                        &root().join(format!("native/{label}-submit-{submitted}-http-response")),
                        &response,
                    );
                    let reply: cec_api::Response =
                        serde_json::from_slice(http_body(&response)).unwrap();
                    let data = reply.into_result().unwrap();
                    let id = data["tx_id_hex"].as_str().unwrap();
                    loop {
                        assert!(Instant::now() < deadline);
                        let status = query_actual_node(id, deadline);
                        if status["receipt_b64"].as_str().is_some_and(|v| {
                            cec_api::decode(v, 64 * 1024).is_ok_and(|b| !b.is_empty())
                        }) {
                            save(
                                &root().join(format!(
                                    "native/{label}-submit-{submitted}-durable-receipt"
                                )),
                                &status,
                            );
                            if lose_reply {
                                tx.send(status).unwrap();
                            }
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // Real API accepted and real writer receipt is durable.
                    // Lose only this original transport reply after those effects.
                    if lose_reply {
                        drop(downstream);
                    } else {
                        http_write(&mut downstream, &response, deadline).unwrap();
                    }
                } else {
                    http_write(&mut downstream, &response, deadline).unwrap();
                }
            }
        });
        Self {
            stop,
            thread: Some(thread),
            accepted: rx,
        }
    }
}
impl Drop for LostReplyProxy {
    fn drop(&mut self) {
        self.stop.store(true, std::sync::atomic::Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn stage() -> String {
    std::env::var("CEC_B04_STAGE").expect("exact durable stage")
}
fn stage_label(label: &str) -> String {
    format!("{}-{label}", std::env::var("CEC_B04_INVOCATION").unwrap())
}
fn history_service(fixture: &NativeFixture, deadline: Instant) -> B04Service {
    static LAUNCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let launch = LAUNCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let cut = selected_cut();
    let manifest = selected_history_manifest(&fixture.history, cut);
    let digest = hex::encode(sha(&fs::read(&manifest).unwrap()));
    let lifetime = deadline
        .saturating_duration_since(Instant::now())
        .as_secs()
        .to_string();
    let mut service = B04Service::start(
        &fixture.roles["history"],
        &[
            std::ffi::OsStr::new("--manifest"),
            manifest.as_os_str(),
            std::ffi::OsStr::new("--manifest-sha256"),
            std::ffi::OsStr::new(&digest),
            std::ffi::OsStr::new("--address"),
            std::ffi::OsStr::new("127.0.0.1:29201"),
            std::ffi::OsStr::new("--lifetime-seconds"),
            std::ffi::OsStr::new(&lifetime),
        ],
        &stage_label(&format!("history-{cut}-launch-{launch}")),
        deadline,
    );
    while std::net::TcpStream::connect("127.0.0.1:29201").is_err() {
        assert!(Instant::now() < deadline && service.0.try_wait().unwrap().is_none());
        std::thread::sleep(Duration::from_millis(20));
    }
    service
}
fn services(fixture: &NativeFixture, owners: &[&SelectedOwner], deadline: Instant) -> B04Service {
    let original = owners.len() == 2;
    assert!(
        original || owners.is_empty(),
        "exact original pair or provider-only restart required"
    );
    let staging = root().join("w");
    if original {
        let fresh = !staging.exists();
        if fresh {
            mkdir(&staging);
        }
        for (owner, label) in owners.iter().zip(["p", "q"]) {
            let directory = staging.join(label);
            if fresh {
                mkdir(&directory);
            }
            owner
                .with_service_bootstrap(|original, backend, receive, change, _| {
                    for (name, bytes) in [
                        ("original", original.as_slice()),
                        ("recovery-backend", backend.as_slice()),
                        ("receive-key.cipher", receive),
                        ("change-key.cipher", change),
                    ] {
                        let path = directory.join(name);
                        if fresh {
                            put(&path, bytes);
                        } else {
                            let retained = Zeroizing::new(fs::read(&path).unwrap());
                            assert!(
                                retained.as_slice() == bytes,
                                "same original staged bootstrap must remain byte-identical"
                            );
                        }
                    }
                    Ok(())
                })
                .unwrap();
        }
    } else {
        // Provider-only mode opens only retained public signed catalog scopes;
        // neither the source staging nor an owner coordinator is consulted.
        for role in ["p", "q"] {
            for domain in ["sa", "sb", "ra", "rb"] {
                assert!(
                    root()
                        .join(role)
                        .join(domain)
                        .join("catalog-readiness")
                        .is_file()
                );
            }
        }
    }
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(if original { 1 } else { 2 });
    for path in [
        root(),
        &root().join("clock"),
        &fixture.roles["archive"].path,
    ] {
        common::path_blob(&mut plan, path);
    }
    plan.extend(hex::decode(&fixture.roles["archive"].sha256_hex).unwrap());
    plan.extend([2, 0, 1]);
    // The laboratory's exact input gate admits services.plan and native/**.
    // Keep the original mode1 input immutable; mode2 has a separate fixed file.
    let path = root().join(if original {
        "services.plan"
    } else {
        "native/provider-services.plan"
    });
    if path.exists() {
        assert_eq!(fs::read(&path).unwrap(), plan);
    } else {
        put(&path, &plan);
    }
    let mut service = B04Service::start(
        &fixture.roles["coordinator"],
        &[std::ffi::OsStr::new("--local-current"), path.as_os_str()],
        &stage_label(if original { "coordinator" } else { "providers" }),
        deadline,
    );
    if original {
        for role in ["p", "q"] {
            service.wait_path(&root().join(role).join("c.sock"), deadline);
        }
    } else {
        for role in ["p", "q"] {
            for domain in ["sa", "sb", "ra", "rb"] {
                service.wait_path(&root().join(role).join(domain).join("m.sock"), deadline);
            }
        }
    }
    service
}
fn endpoint(selected: &SelectedOwner) -> &'static str {
    if selected.directory() == Path::new(binding::RECIPIENT_ROOT) {
        "q"
    } else {
        assert!(matches!(
            selected.directory().to_str(),
            Some(binding::OWNER_ROOT | binding::RESTORED_OWNER_ROOT)
        ));
        "p"
    }
}
fn pin_file(path: &Path) -> Value {
    json!({"path":path,"sha256_hex":hex::encode(sha(&fs::read(path).unwrap()))})
}
fn selected_pin(selected: &SelectedOwner, name: &str, maximum: usize) -> Value {
    let path = selected.directory().join(name);
    let raw = selected.read(&path, maximum).unwrap();
    json!({"path":path,"sha256_hex":hex::encode(sha(&raw))})
}
fn service_settings(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
) -> crate::pndr_owner_runtime::ServiceSettings {
    let ep = root().join(endpoint(selected));
    let receive = selected_pin(selected, "receive-key.cipher", 65536);
    let mut recipients = serde_json::Map::new();
    // Local own receive is always present. Peer routes are selected only from
    // original current coordinator-produced enrollments, never a forged card.
    recipients.insert(
        receive["sha256_hex"].as_str().unwrap().to_owned(),
        json!({"enrollment":pin_file(&ep.join("own-receive-enrollment")),"key_cipher":receive}),
    );
    for label in ["p", "q"] {
        if label == endpoint(selected) {
            continue;
        }
        let peer = root().join(label);
        let key = peer.join("receive-key.cipher");
        if key.exists() {
            let pinned = pin_file(&key);
            let route = pinned["sha256_hex"].as_str().unwrap();
            recipients.insert(route.to_owned(),json!({"enrollment":pin_file(&ep.join("routes").join(route).join("enrollment")),"key_cipher":pinned}));
        }
    }
    serde_json::from_value(json!({"archive_codec":"dpos_i5_local_v1","current_local_plan":pin_file(&root().join(format!("provider-setup-plan-{}",endpoint(selected)))),
        "endpoint_root":ep,"enrollment":pin_file(&ep.join("enrollment")),"receive_enrollment":pin_file(&ep.join("own-receive-enrollment")),"writer_context":pin_file(&ep.join("writer-context")),
        "original":selected_pin(selected,"original",160),"recovery_backend":selected_pin(selected,"recovery-backend",234),"clock":root().join("clock"),"recipients":recipients,
        "sender_key_cipher":selected_pin(selected,"change-key.cipher",65536),"discovery_original":pin_file(&ep.join("own-receive-original")),"discovery_key_cipher":selected_pin(selected,"receive-key.cipher",65536),
        "archive_worker":fixture.roles["archive"].pin(),"archive_verifier":wallet_verifier(fixture).pin(),"envelope_worker":fixture.roles["envelope"].pin(),"provider_worker":fixture.roles["provider"].pin(),"current_discovery_worker":fixture.roles["current_discovery"].pin(),
        "required_until":112+cec_core::pndr_publication::S28Local::FUNDED_SECONDS-1})).unwrap()
}
fn normal_runtime_config(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    card: &crate::pndr_recovery_kit::KitTrust,
) -> Value {
    let c = fixture.genesis.ledger().context();
    let owner = selected.directory();
    let settings = service_settings(fixture, selected);
    json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":owner,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),
        "socket":root().join(if endpoint(selected)=="q" {"recipient-actor"}else{"o"}),"open_mode":"published","expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(fixture.genesis.ledger().genesis_hash())},
        "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),"engine_genesis":pin_file(&fixture.engine),"profile_directory":root().join("native/profile"),
        "history_helper":fixture.roles["helper"].pin(),"history_blocks":fixture.history,"public_pages":owner.join("public-pages"),"contact_history_worker":fixture.roles["contact"].pin(),"seal_worker":fixture.roles["seal"].pin(),"escrow_worker":null,
        "services":common::settings_value(&settings),"release":{"mode":"local","authorization":pin_file(&wallet_role_paths().0),"api_address":"127.0.0.1:29302","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
        "startup_timeout_seconds":120,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":selected_cut()-1})
}
fn trust_input(fixture: &NativeFixture, role: &str) -> crate::native_chain_trust::NativeTrustInput {
    let pin = root().join(format!("native/independent-pin-{}.json", selected_cut()));
    let continuity = root().join(if role == "bob" {
        "recipient-continuity"
    } else {
        "host-continuity"
    });
    let mode = if continuity.exists() {
        cec_abci::client_trust::GuardMode::Open
    } else {
        cec_abci::client_trust::GuardMode::Create
    };
    crate::native_chain_trust::NativeTrustInput::new(
        sha(&fs::read(&pin).unwrap()),
        "B04 independent selected signed producer transcript".into(),
        pin,
        fixture.roles["helper"].path.clone(),
        fixture.engine.clone(),
        fixture.history.clone(),
        continuity,
        mode,
    )
    .unwrap()
}
fn native_open(
    fixture: &NativeFixture,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    deadline: Instant,
    test_time: Option<cec_ledger::ConsensusTime>,
) -> (
    crate::native_session::NativeWallet,
    crate::interactive_authority::Session,
) {
    let env = wallet_environment(&fixture, deadline);
    let vault = if request.directory == Path::new(binding::RECIPIENT_ROOT) {
        root().join("recipient")
    } else {
        root().join("vault")
    };
    let (mut wallet, session) = crate::native_session::NativeWallet::begin_open(&vault, vault_id)
        .unwrap()
        .open(
            Credential::Password {
                slot: SLOT,
                password,
            },
            account,
            request,
            &env,
        )
        .unwrap();
    let input = trust_input(
        fixture,
        if request.directory == Path::new(binding::RECIPIENT_ROOT) {
            "bob"
        } else {
            "alice"
        },
    );
    let provision = || {
        wallet.provision_chain_trust(
            &session,
            wallet_genesis(fixture, deadline),
            &input,
            deadline,
        )
    };
    if let Some(time) = test_time {
        crate::native_chain_trust::test_bootstrap_clock(time, provision).unwrap();
    } else {
        provision().unwrap();
    }
    let selected = wallet.selected(&session).unwrap();
    let card = selected.retained_recovery_trust().unwrap();
    let runtime = serde_json::from_value(normal_runtime_config(fixture, &selected, &card)).unwrap();
    wallet.start(&session, runtime, deadline).unwrap();
    (wallet, session)
}
fn save_stage(path: &Path, value: &Value) {
    let bytes = serde_json::to_vec(value).unwrap();
    if path.exists() {
        assert_eq!(fs::read(path).unwrap(), bytes);
    } else {
        put(path, &bytes);
    }
}
fn financial_owner(
    selected: &SelectedOwner,
    context: &crate::wallet_accounts::AccountContext,
) -> Id {
    selected.with_service_bootstrap(|original,_,_,_,owner|{
        let expected:[u8;128]=[context.network,context.configuration,context.profile,context.genesis].concat().try_into().unwrap();
        assert!(original[..128]==expected,"Joint original context must match this selected account independently of owner identity");
        Ok(owner)
    }).unwrap()
}
fn saved_operator(selected: &SelectedOwner, path: &Path) -> crate::runtime_client::OperatorResult {
    let raw = selected
        .records()
        .open(
            path,
            crate::protected_records::RecordPurpose::OperatorResult,
            &fs::read(path).unwrap(),
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    serde_json::from_slice(&raw).unwrap()
}
/// Completion DATA is selected by the original typed operation, never by a
/// permissive union of unrelated response fields. All results originate in the
/// normal owning runtime's protected-state/current-history checks.
fn operation_completed(operation: &crate::dpos_owner::Command, value: &Value) -> bool {
    use crate::dpos_owner::{self, Command};
    match operation {
        Command::Deposit {
            fee,
            pool,
            role,
            principal_atoms,
            source,
            ..
        } => {
            // LookupDeposit intentionally has no `audited` or `schema` field.
            // Its existing retained result is closed and bound to every original
            // Deposit selector; the owner, not this collector, audits its graph.
            let names = [
                "plan",
                "action",
                "inputs",
                "outputs",
                "fee",
                "payout_atoms",
                "funding_inputs",
                "policy",
                "source",
                "pool",
                "role",
                "principal_atoms",
                "retained",
                "original_advice_available",
            ];
            let hash = |v: &Value| v.as_str().is_some_and(|v| cec_api::id(v).is_ok());
            let hashes = |v: &Value| v.as_array().is_some_and(|rows| rows.iter().all(hash));
            value.as_object().is_some_and(|row| {
                row.len() == names.len() && names.iter().all(|name| row.contains_key(*name))
            }) && value["retained"] == true
                && value["original_advice_available"] == false
                && hash(&value["plan"])
                && hash(&value["policy"])
                && value["action"] == cec_nam::dpos::Action::Deposit as u8
                && value["fee"] == *fee
                && value["pool"].as_str() == Some(pool.as_str())
                && value["role"] == serde_json::to_value(role).unwrap()
                && value["principal_atoms"] == *principal_atoms
                && value["source"].as_str() == Some(source.as_str())
                && value["payout_atoms"] == 0
                && hashes(&value["inputs"])
                && hashes(&value["outputs"])
                && value["outputs"]
                    .as_array()
                    .is_some_and(|rows| rows.len() == 1)
                && hashes(&value["funding_inputs"])
                && value["funding_inputs"]
                    .as_array()
                    .is_some_and(|rows| !rows.is_empty())
        }
        Command::Prove { plan } => {
            dpos_owner::retained_plan_observation(value, plan)
                && value["proof_started"] == true
                && value["transaction"].is_string()
                && value["candidate_sha256"].is_string()
        }
        Command::Confirm { plan } => {
            dpos_owner::confirmation_observation(value, plan, true) && value["completed"] == true
        }
        Command::Status => dpos_owner::current_status_observation(value),
        original => dpos_owner::preparation_observation_key(original).is_some_and(|key| {
            dpos_owner::current_preparation_observation(value, &key) && value["retained"] == true
        }),
    }
}
#[test]
fn b04_collector_matches_original_operation() {
    use crate::dpos_owner::{Command, DepositRole};
    let plan = "11".repeat(32);
    let pool = "22".repeat(32);
    let source = "33".repeat(32);
    let deposit = Command::Deposit {
        fee: 7,
        pool: pool.clone(),
        role: DepositRole::Delegation,
        principal_atoms: 1_000_000_000_000,
        source: source.clone(),
        admission: crate::WalletAdmissionPolicy::NoExpiration,
    };
    // The actual existing LookupDeposit retained shape lacks audited/schema.
    let retained = json!({"plan":plan,"action":18,"inputs":[],"outputs":["44".repeat(32)],
        "fee":7,"payout_atoms":0,"funding_inputs":["55".repeat(32)],"policy":"66".repeat(32),
        "source":source,"pool":pool,"role":"delegation","principal_atoms":1_000_000_000_000_u64,
        "retained":true,"original_advice_available":false});
    assert!(operation_completed(&deposit, &retained));
    for (field, wrong) in [
        ("fee", json!(8)),
        ("source", json!("77".repeat(32))),
        ("pool", json!("88".repeat(32))),
        ("principal_atoms", json!(1)),
        ("role", json!("self_bond")),
        ("retained", json!(false)),
    ] {
        let mut crossed = retained.clone();
        crossed[field] = wrong;
        assert!(!operation_completed(&deposit, &crossed));
    }
    let confirm = Command::Confirm { plan: plan.clone() };
    assert!(!operation_completed(
        &confirm,
        &json!({"schema":"cec-dpos-owner-status-v1","audited":true,"confirmed":[3,0]})
    ));
    let incomplete = json!({"schema":"cec-dpos-confirmation-observation-v1","freshness":"current","plan":plan,"completed":false});
    assert!(!operation_completed(&confirm, &incomplete));
    let mut completed = json!({"schema":"cec-dpos-confirmation-observation-v1","freshness":"current",
        "plan":plan,"completed":true,"transaction":"99".repeat(32),"height":3,"action":18,
        "outputs":1,"payout_atoms":0,"payout_nullifier":null,"reserve_result":null});
    assert!(operation_completed(&confirm, &completed));
    completed["plan"] = json!("aa".repeat(32));
    assert!(!operation_completed(&confirm, &completed));
    let prove = Command::Prove { plan: plan.clone() };
    let mut proof = json!({"schema":"cec-dpos-retained-plan-v2","admission":{"policy":"no_expiration"},"freshness":"retained","audited":true,
        "plan":plan,"proof_started":true,"transaction":null,"candidate_sha256":null,
        "submission_reply":null,"submission_continuation":null,"confirmed":null});
    assert!(!operation_completed(&prove, &proof));
    proof["transaction"] = json!("bb".repeat(32));
    proof["candidate_sha256"] = json!("cc".repeat(32));
    assert!(operation_completed(&prove, &proof));
}
#[test]
fn b04_collector_clock_preserves_original_elapsed() {
    let origin = 1_000_000_000;
    let first = origin + 10_900_000_000;
    let next = first + 250_000_000;
    // A prior actor sampled its advancing clock just before it stopped. The
    // next same-cut bootstrap cannot move behind that authenticated sample.
    let prior = prefix_clock_at(100, origin, first);
    let prior_total = prior.seconds as u64 * 1_000_000_000 + prior.nanos as u64;
    let next_time = prefix_clock_at(100, origin, next);
    let next_total = next_time.seconds as u64 * 1_000_000_000 + next_time.nanos as u64;
    assert!(next_total >= prior_total + next - first);
    let stopped = prefix_clock_at(100, origin, origin + 216_324_000_000);
    assert!(
        stopped
            == cec_ledger::ConsensusTime {
                seconds: 317,
                nanos: 324_000_000
            }
    );
    assert!(prefix_clock_at(112, origin, next) >= prefix_clock_at(100, origin, next));
    // Reopening within the SAME second must retain fractional guard-floor time.
    assert!(prefix_clock_at(100, origin, first + 1) > prior);
}
fn native_operation(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    _card: &crate::pndr_recovery_kit::KitTrust,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    command: Value,
    test_time: Option<cec_ledger::ConsensusTime>,
    label: &str,
    deadline: Instant,
) -> Value {
    let _history = history_service(fixture, deadline);
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, test_time,
    );
    let socket = root().join(if endpoint(selected) == "q" {
        "recipient-actor"
    } else {
        "o"
    });
    let client = wallet
        .runtime_client(&session, &socket, &request.directory.join("runtime-client"))
        .unwrap();
    let operation: crate::dpos_owner::Command = serde_json::from_value(command).unwrap();
    let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: operation.clone(),
    };
    let intent = request
        .directory
        .join("saved")
        .join(format!("{label}-intent.cec"));
    let observed = request
        .directory
        .join("saved")
        .join(format!("{label}-observed.cec"));
    assert!(
        !observed.exists() || intent.exists(),
        "completed operation cannot lose its original intent"
    );
    let original = if intent.exists() {
        // Existing encrypted intent means query-only even after a lost reply.
        // No renderer/controller string can authorize a duplicate delivery.
        let result = saved_operator(selected, &intent);
        let original = client.load(&result.local_request_id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(&command).unwrap()
        );
        original
    } else {
        let original = client.retain(command.clone()).unwrap();
        let mut result =
            crate::runtime_client::OperatorResult::before_delivery(&client, &original).unwrap();
        client
            .reserve_output(&intent, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        result.response = if crate::interactive_authority::classify(&command)
            == crate::interactive_authority::ActionClass::Read
        {
            client.deliver_once(&original).unwrap()
        } else {
            let preview = wallet.preview_command(&session, &command).unwrap();
            let approval = wallet.approve(&session, &preview).unwrap();
            client
                .deliver_once_authorized(&original, &approval)
                .unwrap()
        };
        let delivery = request
            .directory
            .join("saved")
            .join(format!("{label}-delivery.cec"));
        client
            .reserve_output(&delivery, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        original
    };
    if observed.exists() {
        let result = saved_operator(selected, &observed);
        assert_eq!(result.local_request_id, original.local_request_id());
        assert!(matches!(
            result.response.status,
            crate::runtime_ipc::ResponseStatus::Observed
        ));
        let data = result.response.staking.unwrap();
        assert!(
            operation_completed(&operation, &data),
            "saved completion must match this exact operation"
        );
        drop(client);
        assert!(wallet.close().unwrap().unwrap().terminal_error.is_none());
        return data;
    }
    // Confirm's generic query_original route is Status. Retain a distinct exact
    // read-only LookupConfirmation instead; it cannot execute private effects.
    let confirmation_query = if let crate::dpos_owner::Command::Confirm { plan } = &operation {
        let path = request
            .directory
            .join("saved")
            .join(format!("{label}-confirmation-query.cec"));
        let query_command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupConfirmation { plan: plan.clone() },
        };
        let query = if path.exists() {
            let saved = saved_operator(selected, &path);
            client.load(&saved.local_request_id).unwrap()
        } else {
            let query = client.retain(query_command.clone()).unwrap();
            let saved =
                crate::runtime_client::OperatorResult::before_delivery(&client, &query).unwrap();
            client
                .reserve_output(&path, &saved)
                .unwrap()
                .finish(&saved)
                .unwrap();
            query
        };
        assert_eq!(
            serde_json::to_value(query.command()).unwrap(),
            serde_json::to_value(query_command).unwrap()
        );
        Some(query)
    } else {
        None
    };
    let response = loop {
        assert!(
            Instant::now() < deadline,
            "same original unresolved; exact-state reconciliation required"
        );
        let response = client
            .query_original(confirmation_query.as_ref().unwrap_or(&original))
            .unwrap();
        assert!(
            !matches!(response.status, crate::runtime_ipc::ResponseStatus::Refused),
            "normal owner operation refused"
        );
        if matches!(
            response.status,
            crate::runtime_ipc::ResponseStatus::Observed
        ) && response
            .staking
            .as_ref()
            .is_some_and(|value| operation_completed(&operation, value))
        {
            break response;
        }
        std::thread::sleep(Duration::from_millis(50));
    };
    // Reconcile the owning encrypted original delivery against its exact normal
    // retained readback before allowing proof/certification of a prepared plan.
    let delivery_path = request
        .directory
        .join("saved")
        .join(format!("{label}-delivery.cec"));
    if delivery_path.exists() {
        let delivered = saved_operator(selected, &delivery_path);
        assert_eq!(delivered.local_request_id, original.local_request_id());
        if operation.prepares_plan() {
            if let Some(prepared) = delivered.response.staking.as_ref() {
                let retained = response.staking.as_ref().unwrap();
                for field in [
                    "plan",
                    "action",
                    "inputs",
                    "outputs",
                    "payout_atoms",
                    "fee",
                    "policy",
                    "funding_inputs",
                ] {
                    assert_eq!(
                        prepared[field], retained[field],
                        "original delivery/retained preparation mismatch: {field}"
                    );
                }
            }
        }
    }
    let mut result =
        crate::runtime_client::OperatorResult::before_delivery(&client, &original).unwrap();
    result.response = response;
    client
        .reserve_output(&observed, &result)
        .unwrap()
        .finish(&result)
        .unwrap();
    let data = result.response.staking.unwrap();
    drop(client);
    assert!(wallet.close().unwrap().unwrap().terminal_error.is_none());
    data
}
fn load_fixture(roles: BTreeMap<String, Role>, deadline: Instant) -> NativeFixture {
    let native = root().join("native");
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let permit = fs::read(selected_authorization_path()).unwrap();
    let value: Value = serde_json::from_slice(&permit).unwrap();
    let bound = binding::verify(&value["pndr_binding"]).unwrap();
    for name in binding::ROLES {
        assert_eq!(bound.workers[name].path, roles[name].path);
        assert_eq!(
            hex::encode(bound.workers[name].sha256),
            roles[name].sha256_hex
        );
    }
    let engine = native.join("engine-genesis.json");
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b04_local_with_cancel(
            &roles["helper"].path,
            &engine,
            id(&value["engine_genesis_sha256_hex"]),
            id(&value["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &permit,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    NativeFixture {
        run: root().into(),
        genesis,
        engine,
        history: native.join("public/blocks"),
        roles,
        history_trust: selected_history_path(),
        certificates: std::cell::RefCell::new(None),
    }
}

#[path = "dpos_b04_accounting.rs"]
mod accounting;
#[path = "dpos_b04_economics.rs"]
mod economics;
#[path = "dpos_b04_handover.rs"]
mod handover;
#[path = "dpos_b04_payments.rs"]
mod payments;
#[path = "dpos_b04_recovery_tail.rs"]
mod recovery_tail;
struct OriginalOwner {
    vault_id: Id,
    account: crate::wallet_accounts::AccountBinding,
    request: crate::pndr_owner_setup::CreateWallet,
    selected: SelectedOwner,
}
fn original_owner(
    fixture: &NativeFixture,
    label: &str,
    password: &[u8],
    deadline: Instant,
) -> OriginalOwner {
    let kept: Value =
        serde_json::from_slice(&fs::read(root().join(format!("setup-{label}.json"))).unwrap())
            .unwrap();
    let vault_id: Id = serde_json::from_value(kept["vault_id"].clone()).unwrap();
    let vault_path = root().join(if label == "alice" {
        "vault"
    } else {
        "recipient"
    });
    let vault = ProtectedSetup::open(
        &vault_path,
        vault_id,
        Credential::Password {
            slot: SLOT,
            password,
        },
    )
    .unwrap();
    assert_eq!(kept["owner"], hex::encode(vault.public_owner().unwrap()));
    let env = wallet_environment(&fixture, deadline);
    let c = fixture.genesis.ledger().context();
    let account = crate::wallet_accounts::AccountBinding {
        context: crate::wallet_accounts::AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: serde_json::from_value(kept["backend_id"].clone()).unwrap(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    };
    let request = crate::pndr_owner_setup::CreateWallet {
        command_id: serde_json::from_value(kept["command_id"].clone()).unwrap(),
        directory: PathBuf::from(if label == "alice" {
            binding::OWNER_ROOT
        } else {
            binding::RECIPIENT_ROOT
        }),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    let selected = vault
        .selected_owner(
            Credential::Password {
                slot: SLOT,
                password,
            },
            &account,
            &request,
            &env,
        )
        .unwrap();
    drop(vault);
    OriginalOwner {
        vault_id,
        account,
        request,
        selected,
    }
}
fn setup(deadline: Instant, password: &[u8]) {
    if root().join("native").exists()
        || root().join("vault").exists()
        || root().join("recipient").exists()
    {
        match std::env::var("CEC_B04_INVOCATION").as_deref() {
            Ok("0001") => continue_original_setup(deadline, password),
            Ok("0002") | Ok("0003") | Ok("0004") => continue_enrolled_setup(deadline, password),
            _ => panic!("unselected partial original setup requires exact-state reconciliation"),
        }
        return;
    }
    assert!(
        !root().join("vault").exists()
            && !root().join("recipient").exists()
            && !root().join("native").exists(),
        "partial setup requires exact reconciliation; never regenerate identities"
    );
    let namespace = common::random();
    let alice_id = common::random();
    let bob_id = common::random();
    let mut alice = ProtectedSetup::create(
        &root().join("vault"),
        alice_id,
        Protection::Password {
            slot: SLOT,
            password,
        },
        common::random(),
        namespace,
        "B04 original funded owner",
    )
    .unwrap();
    let mut bob = ProtectedSetup::create(
        &root().join("recipient"),
        bob_id,
        Protection::Password {
            slot: SLOT,
            password,
        },
        common::random(),
        namespace,
        "B04 independent recipient",
    )
    .unwrap();
    let (fixture, driver) = fresh_fixture(
        common::selected_roles(ROLES_SCHEMA),
        &alice,
        namespace,
        bob.public_owner().unwrap(),
        deadline,
    );
    let env = wallet_environment(&fixture, deadline);
    let c = fixture.genesis.ledger().context();
    let mut owners = Vec::new();
    for (label, vault, vault_id, directory, command_id) in [
        (
            "alice",
            &mut alice,
            alice_id,
            binding::OWNER_ROOT,
            [0xb4; 16],
        ),
        ("bob", &mut bob, bob_id, binding::RECIPIENT_ROOT, [0x04; 16]),
    ] {
        let backend_id = common::random();
        save(
            &root().join(format!("setup-{label}.json")),
            &json!({"vault_id":vault_id,"backend_id":backend_id,"command_id":command_id,"namespace":namespace,"owner":hex::encode(vault.public_owner().unwrap())}),
        );
        let account = crate::wallet_accounts::AccountBinding {
            context: crate::wallet_accounts::AccountContext::from_setup(&env),
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: backend_id,
                version: 1,
                genesis: fixture.genesis.ledger().genesis_hash(),
                configuration: c.config,
                profile: c.profile,
            },
        };
        let request = crate::pndr_owner_setup::CreateWallet {
            command_id,
            directory: directory.into(),
            transport: crate::pndr_recovery_kit::TransportMode::Off,
        };
        vault
            .initialize(
                Credential::Password {
                    slot: SLOT,
                    password,
                },
                &account,
                &request,
                &env,
            )
            .unwrap();
        let selected = vault
            .enroll(
                Credential::Password {
                    slot: SLOT,
                    password,
                },
                &account,
                &request,
                &env,
            )
            .unwrap();
        owners.push((selected, request));
    }
    finish_setup(&fixture, &owners, deadline);
    drop(driver); // complete retained prefix; no resign
}
fn finish_setup(
    fixture: &NativeFixture,
    owners: &[(SelectedOwner, crate::pndr_owner_setup::CreateWallet)],
    deadline: Instant,
) {
    let env = wallet_environment(&fixture, deadline);
    let services = services(&fixture, &[&owners[0].0, &owners[1].0], deadline);
    let history = history_service(&fixture, deadline);
    let mut cards = Vec::new();
    let mut retention = Vec::new();
    for (selected, request) in owners {
        let reuse_alice = std::env::var("CEC_B04_INVOCATION").as_deref() == Ok("0004")
            && endpoint(selected) == "p";
        let (card, checked) = if reuse_alice {
            // This is an authenticated readback of the completed original
            // publication/kit. Never repeat Alice's protect or saved export.
            crate::pndr_owner_setup::private_directory(&selected.directory().join("saved"))
                .unwrap();
            crate::pndr_owner_setup::private_directory(
                &selected.directory().join("runtime-client"),
            )
            .unwrap();
            assert_eq!(
                fs::read_dir(selected.directory().join("saved"))
                    .unwrap()
                    .count(),
                2
            );
            assert_eq!(
                fs::read_dir(selected.directory().join("runtime-client"))
                    .unwrap()
                    .count(),
                0
            );
            let card = selected.retained_recovery_trust().unwrap();
            let checked = selected
                .with_kit_custody(&card, |custody| {
                    crate::pndr_recovery_kit::SoftwareRecoveryKitV1::check_protected(
                        custody,
                        &fixture.roles["archive"].archive(),
                        &selected.directory().join("saved/original-kit.cec"),
                        &selected.directory().join("saved/original-card.cec"),
                    )
                })
                .unwrap();
            assert!(checked.report.read_back_authenticated);
            (card, checked)
        } else {
            assert!(
                !selected.directory().join("saved").exists()
                    && !selected.directory().join("runtime-client").exists(),
                "unexpected prior protection must be reconciled, never overwritten"
            );
            let protected = selected
                .protect(
                    request,
                    &env,
                    service_settings(&fixture, selected),
                    fixture.history_trust.clone(),
                )
                .unwrap();
            mkdir(&selected.directory().join("saved"));
            let checked = selected
                .save_recovery(
                    &protected,
                    &selected.directory().join("saved/original-kit.cec"),
                    &selected.directory().join("saved/original-card.cec"),
                )
                .unwrap();
            assert!(
                selected
                    .protection_status(&protected)
                    .unwrap()
                    .service_protection_verified
            );
            mkdir(&selected.directory().join("runtime-client"));
            (protected.recovery_card(), checked)
        };
        // Public encrypted receive object only; the recipient's custody stays in
        // its independent vault. This object is permitted in restored namespace.
        let ep = root().join(endpoint(selected));
        let bytes = selected
            .read(&selected.directory().join("receive-key.cipher"), 65536)
            .unwrap();
        let public_cipher = ep.join("receive-key.cipher");
        if public_cipher.exists() {
            assert_eq!(fs::read(&public_cipher).unwrap(), bytes.as_slice());
        } else {
            put(&public_cipher, &bytes);
        }
        let enrollment = fs::read(ep.join("enrollment")).unwrap();
        let (pair, _, _) = crate::pndr_send_protection::enrollment_context(&enrollment).unwrap();
        assert!(pair.original == card.original);
        retention.push(json!({"owner":if endpoint(selected)=="p"{"alice"}else{"bob"},"owner_root":selected.directory(),"endpoint_root":ep,
            "receive_root":hex::encode(card.receive_root),"change_root":hex::encode(card.change_root),"required_until":card.required_until,
            "service_clock":112,"funding_origin":112,"configured_funded_seconds":cec_core::pndr_publication::S28Local::FUNDED_SECONDS,
            "provider_domains":pair.domains.iter().enumerate().map(|(domain,row)|json!({"domain":domain,"endpoint":ep.join(if domain==0{"sa/m.sock"}else{"sb/m.sock"}),"service":hex::encode(row.service),"key":hex::encode(row.key),"enrollment":hex::encode(row.enrollment)})).collect::<Vec<_>>(),
            "saved_kit":selected.directory().join("saved/original-kit.cec"),"saved_card":selected.directory().join("saved/original-card.cec"),
            "kit_readback_authenticated":checked.report.read_back_authenticated,"original_files":checked.report.original_files,
            "kit_roles":checked.roles.iter().map(|role|*role as u8).collect::<Vec<_>>(),
            "coverage_digests":{"delivery":checked.material.delivery.map(hex::encode),"contact":checked.material.contact.map(hex::encode),"recovery":hex::encode(checked.material.recovery),"provider":checked.material.provider.iter().map(hex::encode).collect::<Vec<_>>()},
            "service_protection_verified_at_setup":true,"completed_original_protection_reused":reuse_alice}));
        cards.push(card);
    }
    // Retain only public pins and normal runtime configuration after both
    // legitimate owners have completed protection and authenticated kit save.
    save(
        &root().join("admission-owner-config.json"),
        &normal_runtime_config(&fixture, &owners[0].0, &cards[0]),
    );
    save(
        &root().join("x03-setup-selection.json"),
        &json!({"schema":"cec-dpos-b04-x03-setup-selection-v1","scope":"actual setup protection and kit readback; not future provider availability or aged service retention",
        "owners":retention,"independent_saved_factors":"setup saved software kit/card per owner; FullWallet factors/expectations retained by later capture stage before source denial",
        "current_writer_requirement":"authenticated Joint DATA, original provider pair agreement and FENCE; setup summary grants no restore authority",
        "directory_discovery_requirement":"original signed receive/change bundles and current provider namespace; no replacement provider selected",
        "economic_clock":"scripted signed chronology in native/clock-plan.json; independent of provider service clock"}),
    );
    drop(history);
    drop(services);
}

/// Test-only old-prefix host authority uses the production native trust owner.
/// Every writer decision checks the complete independent F/F+1 snapshot with
/// its monotonic clock; no saved result, bool or callback grants readiness.
struct B04PrefixAuthority {
    genesis: Arc<ApplicationGenesis>,
    trust: Arc<crate::native_chain_trust::NativeChainTrust>,
}
impl cec_store::B06FinancialAuthority for B04PrefixAuthority {
    fn check(&self, ledger: &cec_ledger::Ledger) -> std::result::Result<(), cec_store::StoreError> {
        if ledger.context() != self.genesis.ledger().context()
            || ledger.genesis_hash() != self.genesis.ledger().genesis_hash()
        {
            return Err(cec_store::StoreError::FastPathDisabled);
        }
        self.trust
            .check_snapshot(
                &self.genesis,
                ledger.height(),
                ledger.state_hash(),
                ledger.root(),
            )
            .map_err(|_| cec_store::StoreError::FastPathDisabled)
    }
}
fn selected_local_capacity(fixture: &NativeFixture) -> Option<(Vec<u8>, Id)> {
    let expected = fixture
        .genesis
        .ledger()
        .descriptor()
        .b04_local_capacity_extension_pin()?;
    let raw =
        crate::secret_store::read_private(&root().join("native/local-capacity-20.json"), 262144)
            .unwrap();
    assert!(sha(&raw) == expected);
    cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity::verify(&raw, expected).unwrap();
    Some((raw, expected))
}
fn require_installed_capacity(fixture: &NativeFixture, writers: &[cec_store::DurableWriter]) {
    if let Some((_, expected)) = selected_local_capacity(fixture) {
        for writer in writers {
            assert!(
                writer.b04_local_capacity_identity().unwrap() == Some(expected),
                "selected supplement must be installed through the stopped original activation before financial work"
            );
        }
    }
}
fn bound_writers(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    deadline: Instant,
) -> Vec<cec_store::DurableWriter> {
    let writers = bind_prefix_writers(fixture, ledger, deadline);
    require_installed_capacity(fixture, &writers);
    writers
}
fn bind_prefix_writers(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    deadline: Instant,
) -> Vec<cec_store::DurableWriter> {
    let cut = selected_cut();
    assert_eq!(ledger.height() + 1, cut);
    let pin = root().join(format!("native/independent-pin-{cut}.json"));
    let guard = root().join("financial-continuity");
    let input = crate::native_chain_trust::NativeTrustInput::new(
        sha(&fs::read(&pin).unwrap()),
        "B04 independently selected old-prefix F+1 authority".into(),
        pin,
        fixture.roles["helper"].path.clone(),
        fixture.engine.clone(),
        fixture.history.clone(),
        guard.clone(),
        if guard.exists() {
            cec_abci::client_trust::GuardMode::Open
        } else {
            cec_abci::client_trust::GuardMode::Create
        },
    )
    .unwrap();
    let planned = u64::try_from(ledger.block_context().time.unwrap().seconds)
        .unwrap()
        .checked_add(12)
        .unwrap();
    let now = prefix_clock(planned);
    let trust = crate::native_chain_trust::test_bootstrap_clock(now, || {
        crate::native_chain_trust::NativeChainTrust::bootstrap(
            fixture.genesis.clone(),
            &input,
            deadline,
        )
    })
    .unwrap();
    if ledger.height() == 9 {
        if let Some((raw, expected)) = selected_local_capacity(fixture) {
            let extension =
                cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity::verify(&raw, expected)
                    .unwrap();
            // DATA comparison only after NativeChainTrust has independently
            // authenticated the selected signed H10. The supplement supplies no
            // trust root and cannot substitute a claimed header for verification.
            let authenticated = serde_json::to_value(trust.observe().unwrap()).unwrap();
            assert_eq!(authenticated["anchor_height"], 10);
            assert_eq!(
                authenticated["anchor_hash"],
                hex::encode(extension.authenticated_header())
            );
            trust
                .check_snapshot(
                    &fixture.genesis,
                    ledger.height(),
                    ledger.state_hash(),
                    ledger.root(),
                )
                .unwrap();
        }
    }
    let authority = Arc::new(B04PrefixAuthority {
        genesis: fixture.genesis.clone(),
        trust,
    });
    let writers = open_writers(fixture);
    for writer in &writers {
        writer
            .bind_b06_financial_authority(authority.clone())
            .unwrap();
    }
    writers
}
fn retained_block_entries(history: &Path, height: u64) -> Vec<Vec<u8>> {
    let value: Value =
        serde_json::from_slice(&fs::read(history.join(format!("block-{height}.json"))).unwrap())
            .unwrap();
    value["block"]["data"]["txs"]
        .as_array()
        .map_or_else(Vec::new, |rows| {
            rows.iter()
                .map(|row| cec_api::decode(row.as_str().unwrap(), 64 * 1024 * 1024).unwrap())
                .collect()
        })
}
fn certify_candidate(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    candidate: &[u8],
    label: &str,
) -> Vec<u8> {
    use cec_core::certificate::{Certificate, Receipt, Vote};
    use cec_core::wire::Phase;
    let directory = root().join("native/financial");
    if !directory.exists() {
        mkdir(&directory);
    }
    let directory = directory.join(label);
    if !directory.exists() {
        mkdir(&directory);
    }
    let retain = |name: &str, bytes: &[u8]| {
        let path = directory.join(name);
        if path.exists() {
            assert_eq!(fs::read(path).unwrap(), bytes);
        } else {
            put(&path, bytes);
        }
    };
    ledger
        .verify_payment_admission(&cec_crypto::NativeCrypto::new(), candidate)
        .unwrap();
    let tx = cec_nam::operation::Candidate::decode(candidate)
        .unwrap()
        .identity()
        .unwrap();
    retain("candidate", candidate);
    if let Some(entry) = retained_financial_entry(ledger, candidate, &directory) {
        // Completed original certification is observation-only. In particular,
        // writers may already have advanced to the signed predecessor after a
        // later collector failed; never rewind them or repeat Reserve/Publish.
        retain("entry", &entry);
        return entry;
    }
    let writers = bound_writers(fixture, ledger, end());
    handover::complete_until_ready(ledger, &writers, label, end());
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let selected = writers
        .iter()
        .enumerate()
        .filter(|(i, _)| roster.power(*i as u32) > 0)
        .map(|(_, writer)| writer)
        .collect::<Vec<_>>();
    for writer in &selected {
        let before = writer.snapshot().unwrap();
        assert_eq!(before.height(), ledger.height());
        assert_eq!(before.state_hash(), ledger.state_hash());
    }
    let vote =
        |result: std::result::Result<cec_store::VoteOutcome, cec_store::StoreError>| -> Vote {
            match result.unwrap() {
                cec_store::VoteOutcome::Vote(pending) => pending.vote,
                _ => panic!("original financial writer guarded"),
            }
        };
    let votes = selected
        .iter()
        .map(|writer| vote(writer.reserve(candidate)))
        .collect::<Vec<_>>();
    let reserve =
        Certificate::collect(&ledger.context(), &roster, Phase::Reserve, tx, &votes).unwrap();
    reserve.verify(&ledger.context(), &roster).unwrap();
    let reserve_bytes = reserve.encode().unwrap();
    retain("reserve", &reserve_bytes);
    let votes = selected
        .iter()
        .map(|writer| vote(writer.publish(candidate, &reserve_bytes)))
        .collect::<Vec<_>>();
    let publish =
        Certificate::collect(&ledger.context(), &roster, Phase::Publish, tx, &votes).unwrap();
    publish.verify(&ledger.context(), &roster).unwrap();
    retain("publish", &publish.encode().unwrap());
    let receipt = Receipt::encode_selected(
        candidate,
        &reserve,
        &publish,
        ledger.descriptor().receipt_profile(),
    )
    .unwrap();
    Receipt::decode_selected(
        &receipt,
        &ledger.context(),
        &roster,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
    )
    .unwrap();
    retain("receipt", &receipt);
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).unwrap();
    retain("entry", &entry);
    entry
}
fn retained_financial_entry(
    ledger: &cec_ledger::Ledger,
    candidate: &[u8],
    directory: &Path,
) -> Option<Vec<u8>> {
    let path = directory.join("receipt");
    if !path.exists() {
        assert!(
            !directory.join("entry").exists(),
            "entry cannot lose its receipt"
        );
        return None;
    }
    assert_eq!(fs::read(directory.join("candidate")).unwrap(), candidate);
    let receipt = fs::read(path).unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let checked = cec_core::certificate::Receipt::decode_selected(
        &receipt,
        &ledger.context(),
        &roster,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
    )
    .unwrap();
    assert_eq!(checked.payment, candidate);
    for (name, certificate) in [("reserve", &checked.reserve), ("publish", &checked.publish)] {
        assert_eq!(
            fs::read(directory.join(name)).unwrap(),
            certificate.certificate().encode().unwrap()
        );
    }
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).unwrap();
    if directory.join("entry").exists() {
        assert_eq!(fs::read(directory.join("entry")).unwrap(), entry);
    }
    Some(entry)
}

#[test]
#[ignore = "one stopped original F9 capacity supplement installation; no services or money"]
fn b04_install_retained_local_capacity() {
    let deadline = Instant::now() + Duration::from_secs(240);
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    assert_eq!(selected_cut(), 10);
    let current = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        9,
        deadline,
    )
    .unwrap();
    let (supplement, identity) = selected_local_capacity(&fixture)
        .expect("explicit independently pinned B04 supplement required");
    let wallet = wallet_genesis(&fixture, deadline);
    assert!(
        wallet
            .ledger()
            .descriptor()
            .b04_local_capacity_extension_pin()
            .is_none()
    );
    assert!(
        fixture
            .genesis
            .ledger()
            .descriptor()
            .b04_local_capacity_extension_pin()
            == Some(identity)
    );
    let baseline: Value =
        serde_json::from_slice(&fs::read(root().join("admission-owner-config.json")).unwrap())
            .unwrap();
    assert_eq!(
        baseline["release"]["authorization"],
        pin_file(&wallet_role_paths().0)
    );
    assert_eq!(
        baseline["services"]["archive_verifier"],
        serde_json::to_value(wallet_verifier(&fixture).pin()).unwrap()
    );
    let saved_history: Value =
        serde_json::from_slice(&fs::read(wallet_role_paths().1).unwrap()).unwrap();
    assert_eq!(
        saved_history["history"]["local_authorization_b64"],
        cec_api::encode(&fs::read(wallet_role_paths().0).unwrap())
    );
    assert_eq!(
        saved_history["binding"]["workers"]["verifier"]["path"],
        baseline["services"]["archive_verifier"]["path"]
    );
    assert_eq!(
        saved_history["binding"]["workers"]["verifier"]["sha256_hex"],
        baseline["services"]["archive_verifier"]["sha256_hex"]
    );
    let candidates = [3, 9, 11].map(|height| {
        fs::read(root().join(format!("native/financial/financial-h{height}/candidate"))).unwrap()
    });
    let txs = candidates
        .iter()
        .map(|bytes| {
            cec_nam::operation::Candidate::decode(bytes)
                .unwrap()
                .identity()
                .unwrap()
        })
        .collect::<Vec<_>>();
    assert!(
        !root()
            .join("native/financial/financial-h11/reserve")
            .exists()
    );
    let writers = open_writers(&fixture);
    let mut before = Vec::new();
    for writer in &writers {
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(snapshot.height(), 9);
        assert_eq!(snapshot.state_hash(), current.ledger().state_hash());
        let status = writer.status().unwrap();
        assert_eq!(status.reserve_count, 2);
        let duties = txs
            .iter()
            .map(|tx| writer.historical_payment_duties(*tx).unwrap())
            .collect::<Vec<_>>();
        assert!(
            !duties[2].has_duty(),
            "exact original Move cannot acquire a duty before stopped installation"
        );
        let installed = writer.b04_local_capacity_identity().unwrap();
        assert!(installed.is_none() || installed == Some(identity));
        before.push((
            status.durable_sequence,
            status.reserve_count,
            duties,
            installed.is_none(),
        ));
    }
    drop(writers);
    let writers = bind_prefix_writers(&fixture, current.ledger(), deadline);
    for (writer, (sequence, count, duties, fresh)) in writers.iter().zip(&before) {
        writer
            .install_b04_local_capacity(&supplement, &candidates[2])
            .unwrap();
        assert!(writer.b04_local_capacity_identity().unwrap() == Some(identity));
        let status = writer.status().unwrap();
        assert_eq!(status.durable_sequence, *sequence + u64::from(*fresh));
        assert_eq!(status.reserve_count, *count);
        assert_eq!(
            txs.iter()
                .map(|tx| writer.historical_payment_duties(*tx).unwrap())
                .collect::<Vec<_>>(),
            *duties
        );
    }
    drop(writers);
    // Reopen the SAME stores: WAL replay preserves the original sixteen-slot
    // prefix, then its one appended supplement. Reinstallation must append zero.
    let writers = bind_prefix_writers(&fixture, current.ledger(), deadline);
    for (writer, (sequence, count, duties, fresh)) in writers.iter().zip(&before) {
        assert!(writer.b04_local_capacity_identity().unwrap() == Some(identity));
        writer
            .install_b04_local_capacity(&supplement, &candidates[2])
            .unwrap();
        let status = writer.status().unwrap();
        assert_eq!(status.durable_sequence, *sequence + u64::from(*fresh));
        assert_eq!(status.reserve_count, *count);
        assert_eq!(
            txs.iter()
                .map(|tx| writer.historical_payment_duties(*tx).unwrap())
                .collect::<Vec<_>>(),
            *duties
        );
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            current.ledger().state_hash()
        );
    }
    drop(writers);
    for (height, bytes) in [3, 9, 11].into_iter().zip(&candidates) {
        assert_eq!(
            fs::read(root().join(format!("native/financial/financial-h{height}/candidate")))
                .unwrap(),
            *bytes
        );
    }
    assert_eq!(selected_cut(), 10);
    println!(
        "B04_CAPACITY_INSTALL_PASS original_stores=4 local_limit=20 original_reserve_counts=2 original_move_duties=0 wal_reopen=true reinstall_appends=0 new_proofs=0 new_signatures=0 new_services=0"
    );
}

#[test]
#[ignore = "stopped original move writer duty readback only; no services or signing calls"]
fn b04_retained_move_capacity_readback() {
    let deadline = Instant::now() + Duration::from_secs(240);
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    assert_eq!(selected_cut(), 10);
    let directory = root().join("native/financial/financial-h11");
    let bytes = fs::read(directory.join("candidate")).unwrap();
    let candidate = cec_nam::operation::Candidate::decode(&bytes).unwrap();
    let tx = candidate.identity().unwrap();
    let cec_nam::operation::Kind::DposClaim { statement } = &candidate.body.kind else {
        panic!("exact retained original move candidate required");
    };
    let statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert!(statement.action == cec_nam::dpos::Action::RequestMove);
    assert!(
        !directory.join("reserve").exists()
            && !directory.join("publish").exists()
            && !directory.join("receipt").exists()
            && !directory.join("entry").exists()
    );
    let original = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        9,
        deadline,
    )
    .unwrap();
    original
        .ledger()
        .verify_payment_admission(&cec_crypto::NativeCrypto::new(), &bytes)
        .unwrap();
    // No read-only DurableWriter replay API exists. The owning authenticated
    // reopen below may update RocksDB housekeeping; protocol journals must stay
    // byte-identical, and no signing/recovery/mutating writer method is called.
    let guard_paths = (0..4)
        .map(|i| {
            root().join(format!(
                "native/cec-certificates/identity-{i}/cec-continuity.bin"
            ))
        })
        .collect::<Vec<_>>();
    let guard_hashes = guard_paths
        .iter()
        .map(|p| sha(&fs::read(p).unwrap()))
        .collect::<Vec<_>>();
    let writers = open_writers(&fixture);
    let mut sequences = Vec::new();
    for (slot, writer) in writers.iter().enumerate() {
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(snapshot.height(), 9);
        assert_eq!(snapshot.state_hash(), original.ledger().state_hash());
        let status = writer.status().unwrap();
        let duties = writer.historical_payment_duties(tx).unwrap();
        let payment = writer.financial_candidate_status(tx).unwrap();
        let handover = writer.financial_handover_status().unwrap();
        sequences.push(status.durable_sequence);
        println!(
            "B04_MOVE_WRITER_READBACK {}",
            json!({"slot":slot,"height":snapshot.height(),
            "reserve_count":status.reserve_count,"reserve_budget":status.reserve_budget,
            "signing_halted":status.signing_halted,"durable_sequence":status.durable_sequence,
            "financial_ready":handover.ready,"financial_sealed":handover.sealed,
            "payment_known":payment.payment_known,"fact_known":payment.fact_known,
            "restriction_count":payment.restriction_count,"has_any_original_duty":duties.has_duty(),
            "ordinary_intents":duties.ordinary_intents,"ordinary_unsigned_intents":duties.ordinary_unsigned_intents,
            "ordinary_votes":duties.ordinary_votes,"financial_continuations":duties.financial_continuations,
            "financial_unsigned_continuations":duties.financial_unsigned_continuations,
            "financial_votes":duties.financial_votes,"outbox_rows":duties.outbox_rows,
            "pending_outbox_rows":duties.pending_outbox_rows,"reservation_history_rows":duties.reservation_history_rows,
            "authority_reservation_history_rows":duties.authority_reservation_history_rows,
            "active_reservation_rows":duties.active_reservation_rows,"local_reservation":duties.local_reservation,
            "financial_dependency":duties.financial_dependency})
        );
    }
    for (writer, before) in writers.iter().zip(sequences) {
        assert_eq!(writer.status().unwrap().durable_sequence, before);
    }
    drop(writers);
    for (path, before) in guard_paths.iter().zip(guard_hashes) {
        assert!(
            sha(&fs::read(path).unwrap()) == before,
            "diagnostic cannot alter original protocol journal"
        );
    }
    assert_eq!(fs::read(directory.join("candidate")).unwrap(), bytes);
    assert_eq!(selected_cut(), 10);
    println!(
        "B04_MOVE_WRITER_READBACK_PASS original_candidate=true protocol_journals_unchanged=true new_proofs=0 new_signatures=0 new_services=0"
    );
}

#[test]
#[ignore = "read-only genuine H31 Pause classification and bare-profile refusal"]
fn b04_retained_pause_public_control_precheck() {
    let deadline = Instant::now() + Duration::from_secs(240);
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    let wallet = wallet_genesis(&fixture, deadline);
    let replay = VerifiedReplay::replay_until(
        &wallet,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        39,
        deadline,
    )
    .unwrap();
    let rows = replay
        .ledger()
        .committed_payments()
        .iter()
        .filter(|row| row.height() == 31)
        .collect::<Vec<_>>();
    assert_eq!(rows.len(), 1);
    let row = rows[0];
    let candidate = row.payment().nam_candidate().unwrap();
    assert_eq!(candidate.identity().unwrap(), *row.payment().tx_id());
    assert_eq!(
        replay.ledger().applied().get(row.payment().tx_id()),
        Some(&(31, 0))
    );
    let cec_nam::operation::Kind::DposAdmin { statement } = &candidate.body.kind else {
        panic!("actual H31 public control required")
    };
    let control = cec_nam::dpos::admin::ControlRequest::decode(statement).unwrap();
    assert!(control.action == cec_nam::dpos::admin::ControlAction::Pause);
    let exit: economics::ExitStage =
        serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap()).unwrap();
    assert_eq!(control.pool, exit.movement.entry.destination_pool);
    assert_eq!(
        fs::read(root().join("native/pause-original-pools/candidate-0")).unwrap(),
        row.payment().bytes()
    );
    assert!(crate::pndr_import_history::is_admitted_b04_public_control(
        wallet.ledger().descriptor(),
        candidate
    ));
    let descriptor = wallet.ledger().descriptor();
    let bare = cec_ledger::NetworkDescriptor::parse_nam(
        descriptor.bytes(),
        descriptor.nam_genesis(),
        descriptor.nam_artifacts(),
        cec_ledger::descriptor_digest(descriptor.bytes()),
    )
    .unwrap();
    assert!(!crate::pndr_import_history::is_admitted_b04_public_control(
        &bare, candidate
    ));
    println!(
        "B04_RETAINED_PAUSE_CLASSIFICATION_PASS genuine_signed_height=31 admitted_wallet01=true bare_profile_refused=true new_proofs=0 new_signatures=0 new_services=0"
    );
}

#[test]
#[ignore = "read-only retained original Move H11 ordered proposal; no services or new duty"]
fn b04_retained_move_proposal_precheck() {
    let deadline = Instant::now() + Duration::from_secs(240);
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    assert_eq!(selected_cut(), 10);
    let prior = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        10,
        deadline,
    )
    .unwrap();
    let directory = root().join("native/financial/financial-h11");
    let candidate = fs::read(directory.join("candidate")).unwrap();
    let decoded = cec_nam::operation::Candidate::decode(&candidate).unwrap();
    let cec_nam::operation::Kind::DposClaim { statement } = &decoded.body.kind else {
        panic!("exact retained original Move required");
    };
    assert!(
        cec_nam::dpos::Statement::decode(statement).unwrap().action
            == cec_nam::dpos::Action::RequestMove
    );
    let entry = retained_financial_entry(prior.ledger(), &candidate, &directory)
        .expect("original complete Reserve/Publish receipt required; never certify again");
    assert_eq!(fs::read(directory.join("entry")).unwrap(), entry);
    let base = u64::from_be_bytes(
        fs::read(root().join("native/initial-seconds"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    prior
        .ledger()
        .validate_operational_native_controls(
            &cec_crypto::NativeCrypto::new(),
            cec_ledger::BlockContext {
                height: 11,
                time: Some(cec_ledger::ConsensusTime {
                    seconds: economics::Timeline { base_seconds: base }.seconds(11) as i64,
                    nanos: 0,
                }),
                engine_hash: None,
            },
            &[entry],
        )
        .unwrap();
    assert_eq!(selected_cut(), 10);
    assert!(!fixture.history.join("block-11.json").exists());
    assert_eq!(fs::read(directory.join("candidate")).unwrap(), candidate);
    println!(
        "B04_RETAINED_MOVE_PROPOSAL_PASS finalized_predecessor=10 proposed_height=11 original_proof_and_certificates=true ordered_monetary_fold=true new_proofs=0 new_signatures=0 new_services=0"
    );
}

#[test]
#[ignore = "read-only retained B04 original Deposit proposal check; no services or new proof"]
fn b04_retained_entry_proposal_precheck() {
    let deadline = Instant::now() + Duration::from_secs(240);
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    assert_eq!(selected_cut(), 2);
    let before = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        2,
        deadline,
    )
    .unwrap();
    let original = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        1,
        deadline,
    )
    .unwrap();
    let directory = root().join("native/financial/financial-h3");
    let candidate = fs::read(directory.join("candidate")).unwrap();
    original
        .ledger()
        .verify_payment_admission(&cec_crypto::NativeCrypto::new(), &candidate)
        .unwrap();
    let entry = retained_financial_entry(original.ledger(), &candidate, &directory).unwrap();
    let base = u64::from_be_bytes(
        fs::read(root().join("native/initial-seconds"))
            .unwrap()
            .try_into()
            .unwrap(),
    );
    before
        .ledger()
        .validate_operational_native_controls(
            &cec_crypto::NativeCrypto::new(),
            cec_ledger::BlockContext {
                height: 3,
                time: Some(cec_ledger::ConsensusTime {
                    seconds: economics::Timeline { base_seconds: base }.seconds(3) as i64,
                    nanos: 0,
                }),
                engine_hash: None,
            },
            &[entry],
        )
        .unwrap();
    assert!(!fixture.history.join("block-3.json").exists());
    println!(
        "B04_RETAINED_ENTRY_PROPOSAL_PASS original_proof_and_certificates=true new_proofs=0 new_signatures=0 new_services=0"
    );
}
struct Prefix<'a> {
    fixture: &'a NativeFixture,
    owner: &'a OriginalOwner,
    password: &'a [u8],
    driver: signed::Driver,
    current: VerifiedReplay,
    timeline: economics::Timeline,
    deadline: Instant,
}
impl Prefix<'_> {
    fn append(&mut self, height: u64, entries: Vec<Vec<u8>>) {
        assert_eq!(height, selected_cut() + 1);
        let prior = VerifiedReplay::replay_until(
            &self.fixture.genesis,
            &self.fixture.roles["helper"].path,
            &self.fixture.engine,
            &self.fixture.history,
            height - 1,
            self.deadline,
        )
        .unwrap();
        let prior_entries = retained_block_entries(&self.fixture.history, height - 1);
        advance_original_writers(self.fixture, prior.ledger(), &prior_entries);
        let _signed = append_block(
            self.fixture,
            &mut self.driver,
            height,
            self.timeline.seconds(height),
            entries,
            self.deadline,
        );
        self.current = prior;
    }
    fn command(&self, command: Value, label: &str) -> Value {
        let card = self.owner.selected.retained_recovery_trust().unwrap();
        native_operation(
            self.fixture,
            &self.owner.selected,
            &card,
            self.owner.vault_id,
            &self.owner.account,
            &self.owner.request,
            self.password,
            command,
            Some(prefix_clock(self.timeline.seconds(selected_cut()))),
            label,
            self.deadline,
        )
    }
}
impl economics::PrefixDriver for Prefix<'_> {
    fn advance_authenticated(&mut self, finalized_height: u64) {
        while selected_cut() < finalized_height + 1 {
            self.append(selected_cut() + 1, vec![]);
        }
        assert!(self.current.ledger().height() >= finalized_height);
    }
    fn operation(&mut self, command: Value, inclusion_height: u64) -> Value {
        assert!(inclusion_height > 1);
        while selected_cut() < inclusion_height - 1 {
            self.append(selected_cut() + 1, vec![]);
        }
        let label = format!("financial-h{inclusion_height}");
        let prepared = self.command(command, &format!("{label}-prepare"));
        let plan = prepared["plan"].as_str().unwrap();
        let proved = self.command(json!({"op":"prove","plan":plan}), &format!("{label}-prove"));
        assert_eq!(proved["plan"], plan);
        let mut current = self
            .owner
            .selected
            .open_current(
                &self.owner.request,
                &wallet_environment(self.fixture, self.deadline),
                &service_settings(self.fixture, &self.owner.selected),
                self.deadline,
            )
            .unwrap();
        let retained = current
            .wallet
            .store
            .dpos_candidate(&id(&prepared["plan"]))
            .unwrap()
            .unwrap();
        let candidate =
            cec_api::decode(&retained.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
        assert_eq!(hex::encode(sha(&candidate)), proved["candidate_sha256"]);
        drop(current);
        let transaction = cec_nam::operation::Candidate::decode(&candidate)
            .unwrap()
            .identity()
            .unwrap();
        if selected_cut() < inclusion_height {
            let entry = certify_candidate(self.fixture, self.current.ledger(), &candidate, &label);
            self.append(inclusion_height, vec![entry]);
        } else {
            let accepted = VerifiedReplay::replay_until(
                &self.fixture.genesis,
                &self.fixture.roles["helper"].path,
                &self.fixture.engine,
                &self.fixture.history,
                inclusion_height,
                self.deadline,
            )
            .unwrap();
            assert_eq!(
                accepted.ledger().applied().get(&transaction),
                Some(&(inclusion_height, 0)),
                "same accepted original only"
            );
        }
        if selected_cut() == inclusion_height {
            self.append(inclusion_height + 1, vec![]);
        }
        assert_eq!(
            self.current.ledger().applied().get(&transaction),
            Some(&(inclusion_height, 0))
        );
        let confirmed = self.command(
            json!({"op":"confirm","plan":plan}),
            &format!("{label}-confirm"),
        );
        assert!(
            crate::dpos_owner::confirmation_observation(&confirmed, plan, true)
                && confirmed["completed"] == true
        );
        prepared
    }
    fn ledger(&self) -> &cec_ledger::Ledger {
        self.current.ledger()
    }
    fn status(&mut self) -> Value {
        self.command(
            json!({"op":"status"}),
            &format!("status-h{}", selected_cut()),
        )
    }
}

#[test]
#[ignore = "one fresh B04 fixture, finite reviewed source-denied controller only"]
fn selected_financial_stage() {
    isolation();
    let deadline = end();
    let _parent = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let password = Zeroizing::new(fs::read("/inputs/b04-password").unwrap());
    assert_eq!(password.len(), 32);
    let phase = stage();
    if phase == "setup" {
        setup(deadline, &password);
    } else if phase == "recover" {
        let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
        if root().join("recovered/account/restore-complete").is_file() {
            // The same owner already completed its genuine 0022 restoration.
            // Resolve only its original certified Close before recovered Start;
            // no new Submit, proof or owner operation is selected here.
            assert_eq!(
                fs::read(root().join("recovered/account/restore-complete")).unwrap(),
                b"CEC-S26-RESTORED-REOPENED\n"
            );
            assert!(
                root()
                    .join("native/recovery-stage-readback-restore-continue-0022.json")
                    .is_file()
            );
            assert!(matches!(selected_cut(), 40 | 41 | 42));
            let unknown: Value = serde_json::from_slice(
                &fs::read(root().join("native/unknown-stage.json")).unwrap(),
            )
            .unwrap();
            let mut tail = SignedTail::open(&fixture, deadline);
            let original = tail.include_receipt(&unknown["actual_durable_receipt"], 41);
            assert_eq!(original["transaction"], unknown["transaction"]);
            assert_eq!(selected_cut(), 42);
            let ready = root().join("native/original-unknown-included-readiness.json");
            if ready.exists() {
                assert_eq!(
                    serde_json::from_slice::<Value>(&fs::read(&ready).unwrap()).unwrap(),
                    original
                );
            } else {
                tail.readiness("original-unknown-included");
                save(&ready, &original);
            }
        }
        let providers = services(&fixture, &[], deadline);
        let history = history_service(&fixture, deadline);
        let nodes = node_services(&fixture, deadline);
        let proxy = LostReplyProxy::forward(deadline, "recovered");
        recovery_tail::recover(&fixture, deadline);
        drop(proxy);
        drop(nodes);
        drop(history);
        drop(providers);
    } else if matches!(phase.as_str(), "payout-prepare" | "payout-prove" | "payout") {
        let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
        let providers = services(&fixture, &[], deadline);
        let mut tail = SignedTail::open(&fixture, deadline);
        payout_stage(&mut tail, &phase);
        drop(tail);
        drop(providers);
    } else if phase == "recipient-readback" {
        let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
        let providers = services(&fixture, &[], deadline);
        let tail = SignedTail::open(&fixture, deadline);
        payments::recipient_readback(&tail, deadline);
        drop(tail);
        drop(providers);
    } else if matches!(
        phase.as_str(),
        "recipient-contact-a"
            | "recipient-contact-b"
            | "recipient-contacts"
            | "recipient-send"
            | "recipient"
            | "onward-send"
            | "onward-discover"
            | "onward-receive"
            | "onward-spendability"
            | "onward"
            | "close-status"
            | "close"
    ) {
        let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
        let providers = services(&fixture, &[], deadline);
        let mut tail = SignedTail::open(&fixture, deadline);
        if matches!(
            phase.as_str(),
            "recipient-contact-a"
                | "recipient-contact-b"
                | "recipient-contacts"
                | "recipient-send"
                | "recipient"
        ) {
            let payout: Value =
                serde_json::from_slice(&fs::read(root().join("native/payout-stage.json")).unwrap())
                    .unwrap();
            let exit =
                serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap())
                    .unwrap();
            payments::payout_to_recipient(
                &mut tail,
                &exit,
                payout["prepared"]["plan"].as_str().unwrap(),
                deadline,
                &phase,
            );
        } else if matches!(
            phase.as_str(),
            "onward-send" | "onward-discover" | "onward-receive" | "onward-spendability" | "onward"
        ) {
            payments::recipient_onward(&mut tail, deadline, &phase);
        } else {
            close_stage(&mut tail, &password, &phase);
        }
        drop(tail);
        drop(providers);
    } else {
        let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
        let alice = original_owner(&fixture, "alice", &password, deadline);
        let bob = original_owner(&fixture, "bob", &password, deadline);
        let service = services(&fixture, &[&alice.selected, &bob.selected], deadline);
        let base = u64::from_be_bytes(
            fs::read(root().join("native/initial-seconds"))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let timeline = economics::Timeline { base_seconds: base };
        let cut = selected_cut();
        let current = VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            cut - 1,
            deadline,
        )
        .unwrap();
        let driver = if root()
            .join("native/surviving-prefix-selection.json")
            .exists()
        {
            signed::Driver::with_b04_surviving_continuation(
                &fixture.roles["signed_fixture"].path,
                &root().join("native/public"),
                Duration::from_secs(deadline.saturating_duration_since(Instant::now()).as_secs()),
            )
        } else {
            signed::Driver::with_b04_continuation(
                &fixture.roles["signed_fixture"].path,
                &root().join("native/public"),
                Duration::from_secs(deadline.saturating_duration_since(Instant::now()).as_secs()),
            )
        };
        let mut prefix = Prefix {
            fixture: &fixture,
            owner: &alice,
            password: &password,
            driver,
            current,
            timeline,
            deadline,
        };
        match phase.as_str() {
            "entry" => {
                let public = financial_owner(&alice.selected, &alice.account.context);
                let (_, opening) = economics::liquid_funding(
                    fixture.genesis.ledger(),
                    cec_nam::note::FieldBytes::new(public).unwrap(),
                );
                let pools = fixture
                    .genesis
                    .ledger()
                    .descriptor()
                    .nam_genesis()
                    .partition()
                    .pools();
                let result = economics::funded_entry(
                    &mut prefix,
                    pools[0].registration.pool,
                    pools[1].registration.pool,
                    opening.commitment().unwrap().bytes(),
                );
                save_stage(
                    &root().join("native/entry-stage.json"),
                    &serde_json::to_value(result).unwrap(),
                );
            }
            "move" => {
                assert!(
                    selected_local_capacity(&fixture).is_some(),
                    "reviewed same-original twenty-slot supplement required"
                );
                let installed = open_writers(&fixture);
                require_installed_capacity(&fixture, &installed);
                drop(installed);
                let input = serde_json::from_slice(
                    &fs::read(root().join("native/entry-stage.json")).unwrap(),
                )
                .unwrap();
                let result = economics::moved_claim(&mut prefix, input);
                save_stage(
                    &root().join("native/move-stage.json"),
                    &serde_json::to_value(result).unwrap(),
                );
            }
            "exit" => {
                let input = serde_json::from_slice(
                    &fs::read(root().join("native/move-stage.json")).unwrap(),
                )
                .unwrap();
                let result = economics::exited_claim(&mut prefix, input);
                save_stage(
                    &root().join("native/exit-stage.json"),
                    &serde_json::to_value(result).unwrap(),
                );
            }
            "handover" => {
                let input = serde_json::from_slice(
                    &fs::read(root().join("native/exit-stage.json")).unwrap(),
                )
                .unwrap();
                let result = handover::pause_origin_pools(&mut prefix, &input);
                save(&root().join("native/handover-stage.json"), &result);
                project_surviving_prefix(prefix.fixture, prefix.current.ledger());
            }
            "unknown" => {
                let unknown = unknown_stage(&mut prefix);
                recovery_tail::capture(&fixture, &alice, &unknown, deadline);
            }
            _ => panic!("stage is not selected by implemented financial boundary"),
        }
        drop(prefix);
        drop(service);
    }
    println!(
        "B04_STAGE_PASS stage={phase} canonical_signed_history=true public_native_consensus=false"
    );
}

#[test]
#[ignore = "source-denied immutable worker self-spawn preflight; no fixture state"]
fn source_denied_service_self_spawn() {
    isolation();
    let roles = common::selected_roles(ROLES_SCHEMA);
    for name in ["archive", "verifier"] {
        let executable = fs::File::open(&roles[name].path).unwrap();
        let libraries = cec_abci::pndr_archive::pinned_runtime_libraries(&executable).unwrap();
        assert!(
            !libraries.is_empty(),
            "actual protected worker runtime discovery required before fixture custody"
        );
    }
    println!("B04_LIBRARY_DISCOVERY_PASS archive=true verifier=true");
    let deadline = end().min(Instant::now() + Duration::from_secs(2));
    let mut child = B04Service::start(
        &roles["wallet_test"],
        &[std::ffi::OsStr::new("--list")],
        "self-spawn-list",
        deadline,
    );
    loop {
        assert!(Instant::now() < deadline);
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    let output = fs::read(root().join("runtime-captures/self-spawn-list.stdout")).unwrap();
    assert!(output.len() <= 4 * 1024 * 1024);
    assert_eq!(
        output
            .split(|b| *b == b'\n')
            .filter(
                |line| *line == b"protected_setup::dpos_b04_native::selected_financial_stage: test"
            )
            .count(),
        1
    );
    println!("B04_SERVICE_SELF_SPAWN_PASS");
}

fn normal_phase(
    fixture: &NativeFixture,
    owner: &OriginalOwner,
    command: crate::runtime_ipc::TypedRuntimeCommand,
    completion: Value,
    label: &str,
    deadline: Instant,
) -> crate::runtime_ipc::RuntimeResponse {
    let selected = &owner.selected;
    let card = selected.retained_recovery_trust().unwrap();
    let role = if endpoint(selected) == "q" {
        "bob"
    } else {
        "alice"
    };
    let pin = root().join(format!("native/independent-pin-{}.json", selected_cut()));
    let initial = selected
        .directory()
        .join("saved")
        .join(format!("{label}.cec"));
    let observed = selected
        .directory()
        .join("saved")
        .join(format!("{label}-observation.cec"));
    let command_value = serde_json::to_value(&command).unwrap();
    let closed = root().join(format!("native/normal-child-complete-{role}-{label}.json"));
    if observed.exists() {
        // Pre-tail UNKNOWN observations retain their historical scope. They are
        // exact original DATA, never newly asserted successful child closure.
        // Every selected recovery/payment/final tail cache requires its receipt.
        if matches!(
            stage().as_str(),
            "recover"
                | "payout-prepare"
                | "payout-prove"
                | "payout"
                | "recipient-readback"
                | "recipient-contact-a"
                | "recipient-contact-b"
                | "recipient-contacts"
                | "recipient-send"
                | "recipient"
                | "onward-send"
                | "onward-discover"
                | "onward-receive"
                | "onward-spendability"
                | "onward"
                | "close-status"
                | "close"
        ) {
            require_child_completion(&closed, &observed, label, role, &command_value);
        }
        return saved_operator(selected, &observed).response;
    }
    let original = initial.exists().then(|| saved_operator(selected, &initial));
    let continuity = root().join(if role == "bob" {
        "recipient-continuity"
    } else {
        "host-continuity"
    });
    let kit_expected = if role == "bob" {
        let expected = owner.selected.expected_kit_account().unwrap();
        json!({"owner":expected.owner,"network":expected.network,"config":expected.config,"profile":expected.profile,"genesis":expected.genesis,"association":expected.association})
    } else {
        Value::Null
    };
    let coordinator = if role == "bob" {
        if let Some(selected) = fixture.roles.get("recipient_coordinator") {
            assert!(fixture.genesis.ledger().descriptor().dpos_b04_local());
            assert_eq!(
                selected_authorization_path(),
                root().join("native/pndr-local-authorization-current-02.json")
            );
            selected
        } else {
            &fixture.roles["coordinator"]
        }
    } else {
        &fixture.roles["coordinator"]
    };
    let input = json!({"schema":"cec-dpos-b04-selected-caller-v1","vault_id":owner.vault_id,"backend_id":owner.account.backend.opaque_id,"setup_command_id":owner.request.command_id,
        "engine_sha256":fixture.genesis.engine_sha256(),"config_hash":fixture.genesis.ledger().context().config,"authorization":{"path":wallet_role_paths().0,"sha256":sha(&fs::read(wallet_role_paths().0).unwrap())},
        "archive":{"path":fixture.roles["archive"].path,"sha256":hex::decode(&fixture.roles["archive"].sha256_hex).unwrap()},
        "helper":fixture.roles["helper"].path,"helper_sha256":hex::decode(&fixture.roles["helper"].sha256_hex).unwrap(),"pin":pin,"pin_sha256":sha(&fs::read(&pin).unwrap()),
        "guard_mode":if continuity.exists(){"open"}else{"create"},"runtime_config":normal_runtime_config(fixture,selected,&card),"role":role,"kit_expected":kit_expected,"coordinator":{"path":coordinator.path,"sha256":hex::decode(&coordinator.sha256_hex).unwrap()},
        "phase":if original.is_some(){"query"}else{"execute"},"completion":completion,"command":if original.is_some(){Value::Null}else{serde_json::to_value(command).unwrap()},"original_request_id":original.as_ref().map(|r|r.local_request_id.clone()),"output_name":label});
    let raw = serde_json::to_vec(&input).unwrap();
    let kept = root().join(format!(
        "native/{}-caller-{label}.json",
        stage_label("input")
    ));
    put(&kept, &raw);
    // Only the untrusted carrier changes. Native expectation comes from the
    // independently selected exact input digest supplied before child parsing.
    fs::write("/inputs/b04-caller.json", &raw).unwrap();
    let logs = root().join("runtime-captures");
    if !logs.exists() {
        mkdir(&logs);
    }
    let log = |kind: &str| {
        fs::OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(logs.join(format!("{}-{label}.{kind}", stage_label("normal"))))
            .unwrap()
    };
    let mut child = std::process::Command::new(&fixture.roles["normal_caller"].path)
        .args([
            "--exact",
            "selected_real_clock_financial_phase",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_B04_CALLER_SHA256", hex::encode(sha(&raw)))
        .stdin(std::process::Stdio::null())
        .stdout(log("stdout"))
        .stderr(log("stderr"))
        .spawn()
        .unwrap();
    loop {
        assert!(
            Instant::now() < deadline,
            "normal actor retains original; parent owns bounded cleanup"
        );
        if let Some(status) = child.try_wait().unwrap() {
            assert!(
                status.success(),
                "normal SystemClock caller refused; preserve original captures"
            );
            break;
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    // Read/hash the exact first-pass protected output only after successful
    // child exit; preserve any raw output on failure without creating a receipt.
    save(
        &closed,
        &child_completion_value(&kept, &observed, label, role, &command_value),
    );
    saved_operator(selected, &observed).response
}

/// The selected unavailable validator belongs to the actual moved-descendant
/// exit claim, independently joined to the immutable original permit's pool.
fn exit_origin_slot() -> usize {
    let exit: economics::ExitStage =
        serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap()).unwrap();
    let permit: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let matches = permit["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, node)| id(&node["pool_id_hex"]) == exit.movement.entry.destination_pool)
        .map(|(slot, _)| slot)
        .collect::<Vec<_>>();
    assert_eq!(matches.len(), 1);
    matches[0]
}

/// Real production Node financial snapshot/API/peer collectors over the same
/// original durable writers. Inactive origin validators are never relaunched.
fn node_services(fixture: &NativeFixture, deadline: Instant) -> Vec<B04Service> {
    static LAUNCH: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    let launch = LAUNCH.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
    let api = Path::new("/tmp/b04-api");
    if !api.exists() {
        mkdir(api);
    }
    drop(fixture.certificates.borrow_mut().take());
    let permit_path = selected_authorization_path();
    let permit: Value = serde_json::from_slice(&fs::read(&permit_path).unwrap()).unwrap();
    let nodes = permit["nodes"].as_array().unwrap();
    let cut = selected_cut();
    let finalized = cut - 1;
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        finalized,
        deadline,
    )
    .unwrap();
    let active = replay.ledger().cec_roster_at(finalized + 1).unwrap();
    let origin_slot = exit_origin_slot();
    let active_slots = nodes
        .iter()
        .enumerate()
        .filter_map(|(i, node)| {
            let key = id(&node["cec_public_key_hex"]);
            active
                .keys()
                .enumerate()
                .any(|(slot, k)| k == key && active.power(slot as u32) > 0)
                .then_some(i)
        })
        .collect::<Vec<_>>();
    assert_eq!(active_slots.len(), 3);
    assert!(!active_slots.contains(&origin_slot));
    // Keep the already selected external proxy endpoint free. If its matching
    // node departs, another actual survivor owns the private API instead.
    let api_slot = if active_slots.contains(&2) {
        2
    } else {
        active_slots[0]
    };
    let routes = nodes
        .iter()
        .map(|n| json!({"peer_id":n["transport_peer_id"],"address":n["transport_address"]}))
        .collect::<Vec<_>>();
    let pin = root().join(format!("native/independent-pin-{cut}.json"));
    let mut children = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let key = id(&node["cec_public_key_hex"]);
        if !active
            .keys()
            .enumerate()
            .any(|(slot, k)| k == key && active.power(slot as u32) > 0)
        {
            continue;
        }
        let directory = root().join(format!("native/validators/v{i}"));
        let guard = directory.join("native-guard");
        if !guard.exists() {
            mkdir(&guard);
        }
        let config = json!({"schema":"cec-node-config-v1","pndr_local_authorization":permit_path,
            "dpos_b04_financial_history":{"schema":"cec-dpos-b04-financial-history-v1","acquisition_source":"native-selected-independent-header-pin","expected_anchor_height":cut,"verification_budget_ms":deadline.saturating_duration_since(Instant::now()).as_millis().min(60000) as u64,"blocks":fixture.history,"independent_pin":pin,"independent_pin_sha256_hex":hex::encode(sha(&fs::read(&pin).unwrap()))},
            "engine_genesis":fixture.engine,"engine_genesis_sha256_hex":hex::encode(fixture.genesis.engine_sha256()),"config_hash_hex":hex::encode(fixture.genesis.ledger().context().config),"native_observer":fixture.roles["helper"].path,"profile_dir":root().join("native/profile"),
            "database":root().join(format!("native/cec-certificates/db-{i}")),"identity":root().join(format!("native/cec-certificates/identity-{i}")),"transport_key":directory.join("transport-key"),"metrics_token":directory.join("metrics-token"),
            "abci_address":node["abci_address"],"api_address":node["api_address"],"private_api_unix":if i==api_slot{Some(PathBuf::from("/tmp/b04-api/socket"))}else{None},"engine_rpc":node["engine_rpc"],"engine_node_id":node["engine_node_id"],"routes":routes,
            "anchor_sync":{"run_id":permit["run_id"],"guard_directory":guard,"sources":nodes.iter().enumerate().filter(|(j,_)|*j!=i).map(|(_,n)|json!({"node_id":n["engine_node_id"],"rpc":n["engine_rpc"]})).collect::<Vec<_>>()},
            "verification_workers":2,"proof_threads":2,"collector_workers":1,"max_pending":8,"max_per_peer":8,"request_timeout_ms":30000,"minimum_free_disk_bytes":1073741824});
        let path = directory.join(format!(
            "{}-h{cut}-launch-{launch}-config.json",
            stage_label("node")
        ));
        save(&path, &config);
        children.push(B04Service::start(
            &fixture.roles["node"],
            &[std::ffi::OsStr::new("--config"), path.as_os_str()],
            &stage_label(&format!("node-{i}-h{cut}-launch-{launch}")),
            deadline,
        ));
    }
    assert_eq!(
        children.len(),
        3,
        "only the actual exit-origin validator is inactive/unavailable"
    );
    while !Path::new("/tmp/b04-api/socket").exists() {
        assert!(Instant::now() < deadline);
        for child in &mut children {
            assert!(child.0.try_wait().unwrap().is_none());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
    children
}

fn unknown_stage(prefix: &mut Prefix<'_>) -> Value {
    let resumed_cut40 = match selected_cut() {
        38 => {
            prefix.append(39, vec![]);
            prefix.append(40, vec![]);
            false
        }
        40 => {
            // The failed original already signed this exact empty aging tail.
            // Independently authenticate it; never append or replace either duty.
            let verified = VerifiedReplay::replay_until(
                &prefix.fixture.genesis,
                &prefix.fixture.roles["helper"].path,
                &prefix.fixture.engine,
                &prefix.fixture.history,
                40,
                prefix.deadline,
            )
            .unwrap();
            for h in [39, 40] {
                let context = verified
                    .ledger()
                    .staking()
                    .unwrap()
                    .committed_native_context(h)
                    .unwrap();
                assert!(
                    context.time
                        == Some(cec_ledger::ConsensusTime {
                            seconds: prefix.timeline.seconds(h) as i64,
                            nanos: 0
                        })
                );
                assert!(retained_block_entries(&prefix.fixture.history, h).is_empty());
                let raw = crate::secret_store::read_private(
                    &root().join(format!("native/independent-pin-{h}.json")),
                    4096,
                )
                .unwrap();
                let parsed = cec_abci::client_trust::IndependentHeaderPin::from_json(&raw).unwrap();
                assert_eq!(parsed.header_height(), h);
                let pin: Value = serde_json::from_slice(&raw).unwrap();
                assert_eq!(
                    pin,
                    json!({"schema":"cec-s07-independent-header-pin-v1",
                    "chain_id":prefix.fixture.genesis.ledger().chain_id(),"engine_genesis_sha256":hex::encode(prefix.fixture.genesis.engine_sha256()),
                    "cec_genesis_hash":hex::encode(prefix.fixture.genesis.ledger().genesis_hash()),
                    "descriptor":hex::encode(cec_ledger::descriptor_digest(prefix.fixture.genesis.ledger().descriptor().bytes())),
                    "config_hash":hex::encode(prefix.fixture.genesis.ledger().context().config),
                    "local_profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
                    "header_height":h,"header_hash":hex::encode(context.engine_hash.unwrap())})
                );
            }
            assert_eq!(prefix.current.ledger().height(), 39);
            true
        }
        _ => panic!("continue only original handover38 or retained signed40 boundary"),
    };
    let unknown_path = root().join("native/unknown-stage.json");
    if unknown_path.exists() {
        assert!(
            resumed_cut40,
            "retained UNKNOWN belongs only to this original signed40 cut"
        );
        let raw = crate::secret_store::read_private(&unknown_path, 2 * 1024 * 1024).unwrap();
        let unknown: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(unknown["schema"], "cec-dpos-b04-original-unknown-v1");
        assert_eq!(unknown["signed_cut"], 40);
        assert_eq!(unknown["verified_state"], 39);
        assert_eq!(unknown["new_submit_count"], 1);
        let exit: economics::ExitStage =
            serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap())
                .unwrap();
        assert_eq!(unknown["exit"], serde_json::to_value(&exit).unwrap());
        economics::assert_inactive(
            prefix.current.ledger(),
            exit.movement.entry.destination_pool,
        );
        let plan = unknown["plan"].as_str().unwrap();
        assert!(cec_api::id(plan).is_ok());
        let state = prefix.owner.request.directory.join("runtime-client");
        assert!(
            state.join("context.json").is_file(),
            "original protected client context cannot be created during reconciliation"
        );
        let client = crate::runtime_client::RuntimeClient::open_protected(
            &root().join("o"),
            &state,
            prefix.owner.selected.records().clone(),
        )
        .unwrap();
        for (label, operation, expected) in [
            (
                "mature-settle-prepare",
                crate::dpos_owner::Command::Close {
                    fee: 0,
                    claim: exit.exit_claim.clone(),
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
                &unknown["prepared"],
            ),
            (
                "mature-settle-prove",
                crate::dpos_owner::Command::Prove { plan: plan.into() },
                &unknown["proved"],
            ),
        ] {
            let result = saved_operator(
                &prefix.owner.selected,
                &prefix
                    .owner
                    .request
                    .directory
                    .join("saved")
                    .join(format!("{label}-observation.cec")),
            );
            assert!(matches!(
                result.response.status,
                crate::runtime_ipc::ResponseStatus::Observed
            ));
            assert_eq!(result.response.staking.as_ref().unwrap(), expected);
            assert_eq!(expected["plan"], plan);
            assert!(operation_completed(&operation, expected));
            let original = client.load(&result.local_request_id).unwrap();
            assert_eq!(
                serde_json::to_value(original.command()).unwrap(),
                serde_json::to_value(crate::runtime_ipc::TypedRuntimeCommand::Staking {
                    operation
                })
                .unwrap()
            );
        }
        let submitted = saved_operator(
            &prefix.owner.selected,
            &prefix
                .owner
                .request
                .directory
                .join("saved/mature-settle-submit-observation.cec"),
        );
        assert!(matches!(
            submitted.response.status,
            crate::runtime_ipc::ResponseStatus::Observed
        ));
        assert_eq!(
            Some(submitted.local_request_id.as_str()),
            unknown["request_original_id"].as_str()
        );
        let original = client.load(&submitted.local_request_id).unwrap();
        assert_eq!(
            serde_json::to_value(original.command()).unwrap(),
            serde_json::to_value(crate::runtime_ipc::TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit { plan: plan.into() }
            })
            .unwrap()
        );
        let observed = submitted.response.staking.as_ref().unwrap();
        assert!(crate::dpos_owner::retained_plan_observation(observed, plan));
        for field in [
            "plan",
            "transaction",
            "candidate_sha256",
            "submission_reply",
        ] {
            assert_eq!(observed[field], unknown[field]);
        }
        assert_eq!(
            observed["submission_reply"]["submission"]["status"],
            "UNKNOWN"
        );
        assert!(observed["confirmed"].is_null());
        assert_eq!(unknown["proved"]["transaction"], unknown["transaction"]);
        assert_eq!(
            unknown["proved"]["candidate_sha256"],
            unknown["candidate_sha256"]
        );
        let receipt: Value = serde_json::from_slice(
            &crate::secret_store::read_private(
                &root().join("native/original-unknown-submit-1-durable-receipt"),
                262144,
            )
            .unwrap(),
        )
        .unwrap();
        assert_eq!(receipt, unknown["actual_durable_receipt"]);
        assert_eq!(receipt["tx_id_hex"], unknown["transaction"]);
        let raw_receipt = cec_api::decode(
            receipt["receipt_b64"].as_str().unwrap(),
            cec_nam::operation::MAX_CANDIDATE + 65536,
        )
        .unwrap();
        let checked = retained_receipt(prefix.current.ledger(), &raw_receipt);
        let candidate = cec_nam::operation::Candidate::decode(checked.payment).unwrap();
        assert_eq!(
            hex::encode(candidate.identity().unwrap()),
            unknown["transaction"]
        );
        assert_eq!(
            hex::encode(sha(checked.payment)),
            unknown["candidate_sha256"]
        );
        let http = crate::secret_store::read_private(
            &root().join("native/original-unknown-submit-1-http-request"),
            2 * cec_nam::operation::MAX_CANDIDATE + 8192,
        )
        .unwrap();
        let cec_api::Request::SubmitPayment { payment_b64 } =
            serde_json::from_slice(http_body(&http)).unwrap()
        else {
            panic!("original submit carrier required")
        };
        assert_eq!(
            cec_api::decode(&payment_b64, cec_nam::operation::MAX_CANDIDATE).unwrap(),
            checked.payment
        );
        assert!(
            !prefix
                .current
                .ledger()
                .applied()
                .contains_key(&candidate.identity().unwrap())
        );
        drop(client);
        assert_eq!(fs::read(&unknown_path).unwrap(), raw);
        return unknown; // capture continuation only: no Prepare/Prove/Submit or new proxy
    }
    let exit: economics::ExitStage =
        serde_json::from_slice(&fs::read(root().join("native/exit-stage.json")).unwrap()).unwrap();
    assert!(
        prefix
            .current
            .ledger()
            .staking()
            .unwrap()
            .authority_at(selected_cut())
            .unwrap()
            .iter()
            .any(|member| member.pool == exit.movement.entry.source_pool),
        "the retained entry-source pool remains active; only the actual exit origin departs"
    );
    economics::assert_inactive(
        prefix.current.ledger(),
        exit.movement.entry.destination_pool,
    );
    let history = history_service(prefix.fixture, prefix.deadline);
    if resumed_cut40 {
        // The first failed child stopped in Start, before retaining its Close.
        // Ask the owning current wallet for all audited plan DATA before any new
        // preparation; existing monetary material remains lookup-only.
        let status_label = stage_label("cut40-retained-owner-status");
        let status = normal_phase(
            prefix.fixture,
            prefix.owner,
            crate::runtime_ipc::TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Status,
            },
            json!({"kind":"observed"}),
            &status_label,
            prefix.deadline,
        )
        .staking
        .unwrap();
        assert!(crate::dpos_owner::current_status_observation(&status));
        assert_eq!(status["height"], prefix.current.ledger().height());
        let retained = status["plans"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|plan| {
                plan["action"] == cec_nam::dpos::Action::Settle as u8
                    && plan["inputs"]
                        .as_array()
                        .is_some_and(|inputs| inputs.contains(&json!(exit.exit_claim)))
            })
            .collect::<Vec<_>>();
        let materials = fs::read_dir(prefix.owner.request.directory.join("saved"))
            .unwrap()
            .any(|entry| {
                entry
                    .unwrap()
                    .file_name()
                    .to_str()
                    .is_some_and(|name| name.starts_with("mature-settle-"))
            });
        if !retained.is_empty() || materials {
            if let Some(plan) = retained.first() {
                let exact = normal_phase(
                    prefix.fixture,
                    prefix.owner,
                    crate::runtime_ipc::TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::LookupPlan {
                            plan: plan["plan"].as_str().unwrap().into(),
                        },
                    },
                    json!({"kind":"observed"}),
                    &stage_label("cut40-retained-settle-lookup"),
                    prefix.deadline,
                );
                save(
                    &root().join(format!(
                        "native/{}.json",
                        stage_label("cut40-original-settle-readback")
                    )),
                    &serde_json::to_value(exact).unwrap(),
                );
            }
            panic!(
                "retained original Settle material is lookup-only; reconcile its exact operation before continuation"
            );
        }
    }
    let prepare = normal_phase(
        prefix.fixture,
        prefix.owner,
        crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Close {
                fee: 0,
                claim: exit.exit_claim.clone(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        },
        json!({"kind":"staking_preparation"}),
        "mature-settle-prepare",
        prefix.deadline,
    )
    .staking
    .unwrap();
    let plan = prepare["plan"].as_str().unwrap().to_owned();
    let prove = normal_phase(
        prefix.fixture,
        prefix.owner,
        crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Prove { plan: plan.clone() },
        },
        json!({"kind":"staking_proof","plan":plan}),
        "mature-settle-prove",
        prefix.deadline,
    )
    .staking
    .unwrap();
    let nodes = node_services(prefix.fixture, prefix.deadline);
    let proxy = LostReplyProxy::start(prefix.deadline);
    let submitted = normal_phase(
        prefix.fixture,
        prefix.owner,
        crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan: plan.clone() },
        },
        json!({"kind":"staking_submission","plan":plan}),
        "mature-settle-submit",
        prefix.deadline,
    )
    .staking
    .unwrap();
    assert_eq!(submitted["plan"], plan);
    assert_eq!(submitted["transaction"], prove["transaction"]);
    assert_eq!(submitted["candidate_sha256"], prove["candidate_sha256"]);
    assert_eq!(
        submitted["submission_reply"]["submission"]["status"],
        "UNKNOWN"
    );
    let receipt = proxy
        .accepted
        .recv_timeout(prefix.deadline.saturating_duration_since(Instant::now()))
        .unwrap();
    assert_eq!(receipt["tx_id_hex"], submitted["transaction"]);
    let raw = cec_api::decode(
        receipt["receipt_b64"].as_str().unwrap(),
        cec_nam::operation::MAX_CANDIDATE + 65536,
    )
    .unwrap();
    let decoded = cec_core::certificate::Receipt::decode_selected(
        &raw,
        &prefix.current.ledger().context(),
        &prefix
            .current
            .ledger()
            .cec_roster_at(prefix.current.ledger().height() + 1)
            .unwrap(),
        prefix
            .current
            .ledger()
            .descriptor()
            .limits()
            .max_transaction_bytes,
        prefix.current.ledger().descriptor().receipt_profile(),
    )
    .unwrap();
    let actual = cec_nam::operation::Candidate::decode(decoded.payment).unwrap();
    assert_eq!(
        hex::encode(actual.identity().unwrap()),
        submitted["transaction"]
    );
    assert_eq!(
        hex::encode(sha(decoded.payment)),
        submitted["candidate_sha256"]
    );
    drop(proxy);
    drop(nodes);
    drop(history);
    let original = saved_operator(
        &prefix.owner.selected,
        &prefix
            .owner
            .selected
            .directory()
            .join("saved/mature-settle-submit-observation.cec"),
    );
    let unknown = json!({"schema":"cec-dpos-b04-original-unknown-v1","plan":plan,"transaction":submitted["transaction"],"candidate_sha256":submitted["candidate_sha256"],"submission_reply":submitted["submission_reply"],"prepared":prepare,"proved":prove,
        "request_original_id":original.local_request_id,"actual_durable_receipt":receipt,"exit":exit,"signed_cut":40,"verified_state":39,"source_origin_validators_stopped":true,"new_submit_count":1});
    save(&root().join("native/unknown-stage.json"), &unknown);
    unknown
}

/// After source/origin denial, only the three original surviving writer histories
/// are opened. No departed validator seed, identity or database is read here.
fn open_surviving_writers(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
) -> Vec<cec_store::DurableWriter> {
    let permit: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let origin_slot = exit_origin_slot();
    permit["nodes"]
        .as_array()
        .unwrap()
        .iter()
        .enumerate()
        .filter(|(_, node)| {
            let key = id(&node["cec_public_key_hex"]);
            roster
                .keys()
                .enumerate()
                .any(|(slot, k)| k == key && roster.power(slot as u32) > 0)
        })
        .map(|(i, _)| {
            assert!(
                i != origin_slot,
                "actual exit-origin validator must remain unavailable after loss"
            );
            cec_store::DurableWriter::open_nam_with_limits(
                cec_store::WriterConfig {
                    database: root().join(format!("native/cec-certificates/db-{i}")),
                    identity: root().join(format!("native/cec-certificates/identity-{i}")),
                },
                fixture.genesis.ledger().clone(),
                cec_store::WriterResourceLimits {
                    max_journal_bytes: 64 * 1024 * 1024 * 1024,
                    ..Default::default()
                },
            )
            .unwrap()
        })
        .collect()
}
fn bind_surviving_real_clock(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    writers: &[cec_store::DurableWriter],
    deadline: Instant,
) {
    let cut = selected_cut();
    assert_eq!(ledger.height() + 1, cut);
    let pin = root().join(format!("native/independent-pin-{cut}.json"));
    let guard = root().join("financial-continuity");
    let input = crate::native_chain_trust::NativeTrustInput::new(
        sha(&fs::read(&pin).unwrap()),
        "B04 independent current real-clock surviving writer F+1".into(),
        pin,
        fixture.roles["helper"].path.clone(),
        fixture.engine.clone(),
        fixture.history.clone(),
        guard.clone(),
        if guard.exists() {
            cec_abci::client_trust::GuardMode::Open
        } else {
            cec_abci::client_trust::GuardMode::Create
        },
    )
    .unwrap();
    let trust = crate::native_chain_trust::NativeChainTrust::bootstrap(
        fixture.genesis.clone(),
        &input,
        deadline,
    )
    .unwrap();
    let authority = Arc::new(B04PrefixAuthority {
        genesis: fixture.genesis.clone(),
        trust,
    });
    for writer in writers {
        writer
            .bind_b06_financial_authority(authority.clone())
            .unwrap();
    }
    require_installed_capacity(fixture, writers);
}
struct SignedTail<'a> {
    fixture: &'a NativeFixture,
    driver: signed::Driver,
    current: VerifiedReplay,
    timeline: economics::Timeline,
    deadline: Instant,
}
impl<'a> SignedTail<'a> {
    fn open(fixture: &'a NativeFixture, deadline: Instant) -> Self {
        let cut = selected_cut();
        assert!(cut >= 40);
        let current = VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            cut - 1,
            deadline,
        )
        .unwrap();
        let base = u64::from_be_bytes(
            fs::read(root().join("native/initial-seconds"))
                .unwrap()
                .try_into()
                .unwrap(),
        );
        let driver = signed::Driver::with_b04_surviving_continuation(
            &fixture.roles["signed_fixture"].path,
            &root().join("native/public"),
            Duration::from_secs(deadline.saturating_duration_since(Instant::now()).as_secs()),
        );
        Self {
            fixture,
            driver,
            current,
            timeline: economics::Timeline { base_seconds: base },
            deadline,
        }
    }
    fn append(&mut self, height: u64, entries: Vec<Vec<u8>>) {
        assert_eq!(height, selected_cut() + 1);
        let prior = VerifiedReplay::replay_until(
            &self.fixture.genesis,
            &self.fixture.roles["helper"].path,
            &self.fixture.engine,
            &self.fixture.history,
            height - 1,
            self.deadline,
        )
        .unwrap();
        let writers = open_surviving_writers(self.fixture, prior.ledger());
        assert_eq!(writers.len(), 3);
        advance_writers(
            &writers,
            prior.ledger(),
            &retained_block_entries(&self.fixture.history, height - 1),
        );
        drop(writers);
        append_block(
            self.fixture,
            &mut self.driver,
            height,
            self.timeline.seconds(height),
            entries,
            self.deadline,
        );
        self.current = prior;
    }
    fn include_receipt(&mut self, receipt: &Value, height: u64) -> Value {
        assert!(selected_cut() + 1 >= height);
        let raw = cec_api::decode(
            receipt["receipt_b64"].as_str().unwrap(),
            cec_nam::operation::MAX_CANDIDATE + 65536,
        )
        .unwrap();
        let ledger = self.current.ledger();
        let decoded = retained_receipt(ledger, &raw);
        let candidate = cec_nam::operation::Candidate::decode(decoded.payment).unwrap();
        assert_eq!(
            hex::encode(candidate.identity().unwrap()),
            receipt["tx_id_hex"]
        );
        let transaction = candidate.identity().unwrap();
        let digest = sha(decoded.payment);
        let mut entry = Vec::new();
        cec_core::wire::put_bytes(&mut entry, &raw).unwrap();
        if selected_cut() < height {
            self.append(height, vec![entry]);
        } else {
            let accepted = VerifiedReplay::replay_until(
                &self.fixture.genesis,
                &self.fixture.roles["helper"].path,
                &self.fixture.engine,
                &self.fixture.history,
                height,
                self.deadline,
            )
            .unwrap();
            assert_eq!(
                accepted.ledger().applied().get(&transaction),
                Some(&(height, 0))
            );
        }
        if selected_cut() == height {
            self.append(height + 1, vec![]);
        }
        assert_eq!(
            self.current.ledger().applied().get(&transaction),
            Some(&(height, 0))
        );
        json!({"transaction":hex::encode(transaction),"candidate_sha256":hex::encode(digest),"height":height,"authenticated_by":height+1})
    }
    fn readiness_once(&self, label: &str, accepted: &Value) {
        let path = root().join(format!("native/{label}-readiness.json"));
        if path.exists() {
            assert_eq!(
                serde_json::from_slice::<Value>(&fs::read(path).unwrap()).unwrap(),
                *accepted
            );
        } else {
            self.readiness(label);
            save(&path, accepted);
        }
    }
    fn readiness(&self, label: &str) {
        let writers = open_surviving_writers(self.fixture, self.current.ledger());
        bind_surviving_real_clock(self.fixture, self.current.ledger(), &writers, self.deadline);
        handover::complete_until_ready(self.current.ledger(), &writers, label, self.deadline);
    }
}
fn payout_stage(tail: &mut SignedTail<'_>, phase: &str) {
    // Recovery already authenticated H41 through H42 and completed readiness.
    // Later retained Redeem cuts only read back that same original inclusion.
    assert!(matches!(selected_cut(), 42 | 43 | 44));
    if phase != "payout" {
        assert_eq!(selected_cut(), 42);
    }
    if phase != "payout-prepare" {
        for label in ["attach-original-settle", "payout-prepare"] {
            assert!(
                root()
                    .join(format!("native/recovery-output-{label}.json"))
                    .is_file(),
                "retained preparation required"
            );
        }
    }
    if phase == "payout" {
        assert!(
            root()
                .join("native/recovery-output-payout-prove.json")
                .is_file(),
            "retained proof required"
        );
    }
    if selected_cut() > 42 {
        assert!(
            root()
                .join("native/recovery-output-payout-submit.json")
                .is_file(),
            "original submitted output required"
        );
        assert!(
            root()
                .join("native/payout-submit-1-durable-receipt")
                .is_file(),
            "original submitted receipt required"
        );
    }
    let unknown: Value =
        serde_json::from_slice(&fs::read(root().join("native/unknown-stage.json")).unwrap())
            .unwrap();
    let original = tail.include_receipt(&unknown["actual_durable_receipt"], 41);
    assert_eq!(original["transaction"], unknown["transaction"]);
    assert_eq!(
        serde_json::from_slice::<Value>(
            &fs::read(root().join("native/original-unknown-included-readiness.json")).unwrap()
        )
        .unwrap(),
        original
    );
    let history = history_service(tail.fixture, tail.deadline);
    let nodes = node_services(tail.fixture, tail.deadline);
    let proxy = LostReplyProxy::forward(tail.deadline, "payout");
    let original_plan = unknown["plan"].as_str().unwrap();
    let attached = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Confirm {
                plan: original_plan.into(),
            },
        }),
        json!({"kind":"staking_confirmation","plan":original_plan}),
        "attach-original-settle",
        tail.deadline,
    )
    .staking
    .unwrap();
    assert_eq!(attached["plan"], original_plan);
    let claim = unknown["prepared"]["outputs"][0].as_str().unwrap();
    let prepared = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Redeem {
                fee: 0,
                claim: claim.into(),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        }),
        json!({"kind":"staking_preparation"}),
        "payout-prepare",
        tail.deadline,
    )
    .staking
    .unwrap();
    assert!(prepared["payout_atoms"].as_u64().unwrap() > 0);
    if phase == "payout-prepare" {
        return;
    }
    let plan = prepared["plan"].as_str().unwrap();
    let proved = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Prove { plan: plan.into() },
        }),
        json!({"kind":"staking_proof","plan":plan}),
        "payout-prove",
        tail.deadline,
    )
    .staking
    .unwrap();
    if phase == "payout-prove" {
        return;
    }
    let submitted = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan: plan.into() },
        }),
        json!({"kind":"staking_submission","plan":plan,"receipt_path":root().join("native/payout-submit-1-durable-receipt")}),
        "payout-submit",
        tail.deadline,
    )
    .staking
    .unwrap();
    assert_eq!(submitted["transaction"], proved["transaction"]);
    let receipt_path = root().join("native/payout-submit-1-durable-receipt");
    while !receipt_path.exists() {
        assert!(Instant::now() < tail.deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    let receipt: Value = serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
    assert_eq!(receipt["tx_id_hex"], submitted["transaction"]);
    drop(proxy);
    drop(nodes);
    drop(history);
    let accepted = tail.include_receipt(&receipt, 43);
    assert_eq!(accepted["transaction"], submitted["transaction"]);
    tail.readiness_once("payout-included", &accepted);
    let history = history_service(tail.fixture, tail.deadline);
    let nodes = node_services(tail.fixture, tail.deadline);
    let proxy = LostReplyProxy::forward(tail.deadline, "payout-confirm");
    let confirmed = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Confirm { plan: plan.into() },
        }),
        json!({"kind":"staking_confirmation","plan":plan}),
        "payout-confirm",
        tail.deadline,
    )
    .staking
    .unwrap();
    save(
        &root().join("native/payout-stage.json"),
        &json!({"schema":"cec-dpos-b04-payout-v1","original":original,"original_plan":original_plan,"same_original_attached":true,"new_original_submit_count":0,"prepared":prepared,"proved":proved,"submitted":submitted,"confirmed":confirmed,"receipt":receipt,"accepted":accepted,"source_denied":true,"original_validators_unavailable":true}),
    );
    drop(proxy);
    drop(nodes);
    drop(history);
}

/// Before the old signer becomes unavailable, hand complete surviving signing
/// history to its sole next producer. The projection contains NO departed seed;
/// signatures remain the original bytes and are reverified from public rosters.
fn project_surviving_prefix(fixture: &NativeFixture, ledger: &cec_ledger::Ledger) {
    assert_eq!(ledger.height(), 37);
    assert_eq!(
        ledger.genesis_hash(),
        fixture.genesis.ledger().genesis_hash()
    );
    assert_eq!(selected_cut(), 38);
    let native = root().join("native");
    let original = native.join("driver-decisions");
    let projected = native.join("surviving-driver-decisions");
    let custody = native.join("surviving-producer-custody");
    assert!(
        !projected.exists() && !custody.exists(),
        "same original projection must never be replaced"
    );
    let count = fs::read_dir(&original).unwrap().count();
    assert!(count >= 78 && count % 2 == 0);
    let initial: Value =
        serde_json::from_slice(&fs::read(original.join("0000-request.json")).unwrap()).unwrap();
    assert_eq!(initial["op"], "init");
    let validators = initial["validators"].as_array().unwrap();
    assert_eq!(validators.len(), 4);
    let mut public_keys = Vec::new();
    for (i, validator) in validators.iter().enumerate() {
        let seed =
            Zeroizing::new(fs::read(native.join(format!("producer-custody/native-{i}"))).unwrap());
        assert_eq!(hex::encode(seed.as_slice()), validator["seed_hex"]);
        let key = SigningKey::from_bytes(seed.as_slice().try_into().unwrap());
        public_keys.push(hex::encode(key.verifying_key().to_bytes()));
    }
    // Registrations are sorted by pool identity. Native key generation order
    // is independent of sorted pool/node/financial-writer slot order.
    let active = powers(ledger, 38)
        .into_iter()
        .filter(|row| row.power > 0)
        .map(|row| hex::encode(row.consensus))
        .collect::<std::collections::BTreeSet<_>>();
    let next = powers(ledger, 39)
        .into_iter()
        .filter(|row| row.power > 0)
        .map(|row| hex::encode(row.consensus))
        .collect::<std::collections::BTreeSet<_>>();
    assert_eq!(active, next);
    assert_eq!(active.len(), 3);
    let permit: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let origin = exit_origin_slot();
    assert!(
        !active.contains(
            permit["nodes"][origin]["comet_public_key_hex"]
                .as_str()
                .unwrap()
        ),
        "the exact exited claim's original validator must not survive its all-old handover"
    );
    let surviving_native_indices = public_keys
        .iter()
        .enumerate()
        .filter_map(|(index, key)| active.contains(key).then_some(index))
        .collect::<Vec<_>>();
    assert_eq!(surviving_native_indices.len(), 3);
    assert_eq!(
        surviving_native_indices
            .iter()
            .map(|i| public_keys[*i].clone())
            .collect::<std::collections::BTreeSet<_>>(),
        active
    );
    mkdir(&projected);
    mkdir(&custody);
    for i in &surviving_native_indices {
        let seed =
            Zeroizing::new(fs::read(native.join(format!("producer-custody/native-{i}"))).unwrap());
        put(&custody.join(format!("native-{i}")), &seed);
    }
    let mut pins = Vec::new();
    let mut height = 0;
    let mut tip = Value::Null;
    let mut genesis = Value::Null;
    for sequence in 0..count / 2 {
        for kind in ["request", "response"] {
            let name = format!("{sequence:04}-{kind}.json");
            let bytes = fs::read(original.join(&name)).unwrap();
            let mut value: Value = serde_json::from_slice(&bytes).unwrap();
            let selected = if sequence == 0 && kind == "request" {
                value["op"] = json!("init_public");
                value["validators"]=json!(validators.iter().zip(&public_keys).map(|(validator,public)|json!({"public_key_hex":public,"power":validator["power"]})).collect::<Vec<_>>());
                let mut raw = serde_json::to_vec(&value).unwrap();
                raw.push(b'\n');
                raw
            } else {
                bytes
            };
            if kind == "response" {
                match value["op"].as_str().unwrap() {
                    "init" => genesis = value["genesis_sha256"].clone(),
                    "block" => {
                        height = value["height"].as_u64().unwrap();
                        tip = value["block_hash_hex"].clone();
                    }
                    "resume_b04_exact_prefix" => assert_eq!(value["new_signatures"], 0),
                    _ => panic!("unselected original signing duty"),
                }
            }
            put(&projected.join(&name), &selected);
            pins.push(
                json!({"name":name,"sha256":hex::encode(sha(&selected)),"bytes":selected.len()}),
            );
        }
    }
    assert_eq!(height, 38);
    let path = native.join("surviving-prefix-selection.json");
    save(
        &path,
        &json!({"schema":"cec-dpos-b04-surviving-prefix-v1","purpose":"same-b04-financial-01-surviving-prefix","height":38,"genesis_sha256":genesis,"tip_block_hash_hex":tip,"original_public_keys_hex":public_keys,"surviving_native_indices":surviving_native_indices,"decisions":pins}),
    );
    fs::set_permissions(&path, fs::Permissions::from_mode(0o400)).unwrap();
}

fn close_stage(tail: &mut SignedTail<'_>, password: &[u8], phase: &str) {
    assert_eq!(selected_cut(), 48);
    assert!(matches!(phase, "close-status" | "close"));
    if phase == "close" {
        for path in [
            "native/recovery-output-final-recovered-inventory.json",
            "native/recovery-child-complete-final-recovered-inventory.json",
        ] {
            assert!(
                root().join(path).is_file(),
                "retained healthy final inventory required"
            );
        }
    }
    let recipient: Value =
        serde_json::from_slice(&fs::read(root().join("native/recipient-stage.json")).unwrap())
            .unwrap();
    let onward: Value =
        serde_json::from_slice(&fs::read(root().join("native/onward-stage.json")).unwrap())
            .unwrap();
    let unknown: Value =
        serde_json::from_slice(&fs::read(root().join("native/unknown-stage.json")).unwrap())
            .unwrap();
    let history = history_service(tail.fixture, tail.deadline);
    let nodes = node_services(tail.fixture, tail.deadline);
    let proxy = LostReplyProxy::forward(tail.deadline, "close");
    let recovered = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Status,
        }),
        json!({"kind":"observed"}),
        "final-recovered-inventory",
        tail.deadline,
    );
    assert_eq!(recovered.staking.as_ref().unwrap()["height"], 47);
    if phase == "close-status" {
        return;
    }
    let plan = unknown["plan"].as_str().unwrap();
    let original = recovery_tail::phase(
        tail.fixture,
        "execute",
        Some(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupPlan { plan: plan.into() },
        }),
        json!({"kind":"observed"}),
        "final-same-original",
        tail.deadline,
    );
    assert_eq!(
        original.staking.as_ref().unwrap()["transaction"],
        unknown["transaction"]
    );
    let bob = original_owner(tail.fixture, "bob", password, tail.deadline);
    // Financial Query is an inclusion observation, not private sender
    // retirement. The ordinary native-approved Sync reconciles the exact
    // already-applied outbox at this same verified height. Retain its own
    // healthy-close receipt, then query any saved final Status original.
    let recipient_sync = normal_phase(
        tail.fixture,
        &bob,
        crate::runtime_ipc::TypedRuntimeCommand::Sync,
        json!({"kind":"observed"}),
        "final-recipient-sync",
        tail.deadline,
    );
    assert_eq!(recipient_sync.payload.as_ref().unwrap().verified_height, 47);
    assert_eq!(recipient_sync.payload.as_ref().unwrap().pending_commands, 0);
    let recipient_view = normal_phase(
        tail.fixture,
        &bob,
        crate::runtime_ipc::TypedRuntimeCommand::Status,
        json!({"kind":"observed"}),
        "final-recipient-status",
        tail.deadline,
    );
    assert_eq!(recipient_view.payload.as_ref().unwrap().verified_height, 47);
    assert_eq!(recipient_view.payload.as_ref().unwrap().pending_commands, 0);
    let ledger = tail.current.ledger();
    assert_eq!(ledger.height(), 47);
    let payout_nf = id(&recipient["payout_nullifier"]);
    let received_nf = id(&recipient["recipient_nullifier"]);
    assert_eq!(
        ledger.spends().get(&payout_nf),
        Some(&id(&recipient["accepted"]["transaction"]))
    );
    assert_eq!(
        ledger.spends().get(&received_nf),
        Some(&id(&onward["accepted"]["transaction"]))
    );
    assert_eq!(
        recipient["payout_atoms"].as_u64().unwrap(),
        onward["onward_atoms"].as_u64().unwrap() + 14
    );
    let accounting = accounting::collect(
        ledger,
        tail.fixture.genesis.ledger(),
        recovered.staking.as_ref().unwrap(),
    );
    save(
        &root().join("native/final-result.json"),
        &json!({"schema":"cec-dpos-b04-financial-result-v1","status":"PASS","scope":"current-format local backend; canonical signed offline native financial/recovery integration",
        "finalized_height":47,"signed_successor":48,"state_hash":hex::encode(ledger.state_hash()),"root":hex::encode(ledger.root()),"accounting":accounting,
        "original_unknown":unknown["transaction"],"same_original_attached":true,"original_resubmits_after_recovery":0,
        "actual_recovered_mature_redeem":true,"payout_nullifier":hex::encode(payout_nf),"recipient_received_nullifier":hex::encode(received_nf),
        "exact_payout_spent":true,"independent_recipient_onward_spent":true,"ordinary_fee_atoms":14,"ordinary_change_atoms":0,
        "source_wallet_available_to_destination":false,"origin_validator_available_to_destination":false,
        "scripted_economic_clock":true,"normal_recovered_and_recipient_SystemClock":true,"public_native_consensus":"NOT_RUN","public_activation":"NOT_RUN"}),
    );
    drop(proxy);
    drop(nodes);
    drop(history);
    tail.driver.finish();
}

/// Match the production ledger's historical-authority receipt resolution.
/// Every explicit tag is resolved from authenticated staking history and must
/// already be effective at the next checkpoint; current power never substitutes
/// for the receipt's original signing authority.
fn retained_receipt<'a>(
    ledger: &cec_ledger::Ledger,
    raw: &'a [u8],
) -> cec_core::certificate::Receipt<'a> {
    let height = ledger.height().checked_add(1).unwrap();
    let baseline = ledger.cec_roster_at(height).unwrap();
    cec_core::certificate::Receipt::decode_selected_resolved(
        raw,
        &ledger.context(),
        &baseline,
        ledger.descriptor().limits().max_transaction_bytes,
        ledger.descriptor().receipt_profile(),
        |tag| {
            if !ledger.descriptor().dpos_enabled() || tag.effective_height > height {
                return Err(cec_core::Error::InvalidCertificate);
            }
            let roster = ledger
                .cec_roster_at(tag.effective_height)
                .map_err(|_| cec_core::Error::InvalidCertificate)?;
            if roster.authority_tag() != Some(tag) {
                return Err(cec_core::Error::InvalidCertificate);
            }
            Ok(roster)
        },
    )
    .unwrap()
}

/// One demonstrated setup-only correction of original invocation0000. This
/// resumes the authenticated Keys phase and the already-created Bob master;
/// no genesis, native signer, master root or selected account is recreated.
fn continue_original_setup(deadline: Instant, password: &[u8]) {
    assert_eq!(std::env::var("CEC_B04_INVOCATION").as_deref(), Ok("0001"));
    let original: Value = serde_json::from_slice(
        &fs::read(root().join("controller-captures/0000/selection.json")).unwrap(),
    )
    .unwrap();
    let failed: Value = serde_json::from_slice(
        &fs::read(root().join("controller-captures/0000/exit.json")).unwrap(),
    )
    .unwrap();
    let current: Value = serde_json::from_slice(
        &fs::read(root().join("controller-captures/0001/selection.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(original["stage"], "setup");
    assert!(failed["exit_code"].as_i64().unwrap() != 0);
    assert_eq!(current["stage"], "setup");
    assert!(current["same_original"] == true);
    assert!(
        current["reconciliation_sha256"]
            .as_str()
            .is_some_and(|value| cec_api::id(value).is_ok())
    );
    for absent in [
        "setup-bob.json",
        "w",
        "p",
        "q",
        "services.plan",
        "native/entry-stage.json",
        "native/financial",
        "retained",
    ] {
        assert!(
            !root().join(absent).exists(),
            "unexpected original progress requires reconciliation"
        );
    }
    assert_eq!(selected_cut(), 2);
    let decisions = root().join("native/driver-decisions");
    assert_eq!(fs::read_dir(&decisions).unwrap().count(), 6);
    let mut signing_history = serde_json::Map::new();
    for sequence in 0..3 {
        for kind in ["request", "response"] {
            let name = format!("{sequence:04}-{kind}.json");
            let bytes = fs::read(decisions.join(&name)).unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["op"], if sequence == 0 { "init" } else { "block" });
            if sequence > 0 {
                assert_eq!(value["height"], sequence as u64);
            }
            signing_history.insert(
                name,
                json!({"sha256":hex::encode(sha(&bytes)),"bytes":bytes.len()}),
            );
        }
    }
    let init: Value =
        serde_json::from_slice(&fs::read(decisions.join("0000-request.json")).unwrap()).unwrap();
    let validators = init["validators"].as_array().unwrap();
    assert_eq!(validators.len(), 4);
    for (index, validator) in validators.iter().enumerate() {
        let seed = Zeroizing::new(
            fs::read(root().join(format!("native/producer-custody/native-{index}"))).unwrap(),
        );
        let expected =
            Zeroizing::new(hex::decode(validator["seed_hex"].as_str().unwrap()).unwrap());
        assert!(
            seed.len() == 32 && seed.as_slice() == expected.as_slice(),
            "retained original native custody must match its exact initial signing request"
        );
    }
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        2,
        deadline,
    )
    .unwrap();
    let env = wallet_environment(&fixture, deadline);
    let selected: Value =
        serde_json::from_slice(&fs::read(root().join("setup-alice.json")).unwrap()).unwrap();
    let alice_id: Id = serde_json::from_value(selected["vault_id"].clone()).unwrap();
    let mut alice = ProtectedSetup::open(
        &root().join("vault"),
        alice_id,
        Credential::Password {
            slot: SLOT,
            password,
        },
    )
    .unwrap();
    assert_eq!(
        hex::encode(alice.public_owner().unwrap()),
        selected["owner"]
    );
    let alice_request = crate::pndr_owner_setup::CreateWallet {
        command_id: serde_json::from_value(selected["command_id"].clone()).unwrap(),
        directory: binding::OWNER_ROOT.into(),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    let alice_binding = alice
        .resume_pre_enrollment_binding(&alice_request, &env)
        .unwrap();
    assert_eq!(
        serde_json::to_value(alice_binding.backend.opaque_id).unwrap(),
        selected["backend_id"]
    );
    // The opaque marker selects an existing master. Authentication and the
    // independently retained permit still own its identity and allocation.
    let bob_id = cec_abci::local_custody::read_marker(&root().join("recipient"))
        .unwrap()
        .unwrap();
    let mut bob = ProtectedSetup::open(
        &root().join("recipient"),
        bob_id,
        Credential::Password {
            slot: SLOT,
            password,
        },
    )
    .unwrap();
    let permit: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let bound = binding::verify(&permit["pndr_binding"]).unwrap();
    assert_eq!(alice.public_owner().unwrap(), bound.owners[0].owner_key);
    assert_eq!(bob.public_owner().unwrap(), bound.owners[1].owner_key);
    {
        let data = bob.load().unwrap();
        assert!(
            data.material.is_none()
                && data.allocation_receipt.is_none()
                && data.catalog_expected.is_none()
        );
        assert!(matches!(data.catalog_phase, CatalogPhase::NeverCreated));
        assert!(!root().join("recipient/account").exists());
    }
    save(
        &root().join("native/setup-continuation-0001.json"),
        &json!({"schema":"cec-dpos-b04-original-setup-continuation-v1","original_invocation":"0000","continuation":"0001",
        "cause":"source-denied launcher omitted required ldd and bash for actual protected worker library discovery",
        "reconciliation_sha256":current["reconciliation_sha256"],"signed_native_tip":2,"state_hash":hex::encode(replay.ledger().state_hash()),
        "original_signing_history":signing_history,"alice":"authenticated initialized financial head; original operational Keys with no backend; resume existing enrollment",
        "bob":"authenticated original created master and permit owner; first account initialization not yet attempted",
        "new_roots":0,"new_genesis":0,"new_native_signatures":0,"new_funding_or_deposit":0}),
    );
    let alice_selected = alice
        .enroll(
            Credential::Password {
                slot: SLOT,
                password,
            },
            &alice_binding,
            &alice_request,
            &env,
        )
        .unwrap();
    let context = fixture.genesis.ledger().context();
    let bob_backend = common::random();
    let bob_command = [0x04; 16];
    save(
        &root().join("setup-bob.json"),
        &json!({"vault_id":bob_id,"backend_id":bob_backend,"command_id":bob_command,"namespace":selected["namespace"],"owner":hex::encode(bob.public_owner().unwrap())}),
    );
    let bob_binding = crate::wallet_accounts::AccountBinding {
        context: crate::wallet_accounts::AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: bob_backend,
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let bob_request = crate::pndr_owner_setup::CreateWallet {
        command_id: bob_command,
        directory: binding::RECIPIENT_ROOT.into(),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    bob.initialize(
        Credential::Password {
            slot: SLOT,
            password,
        },
        &bob_binding,
        &bob_request,
        &env,
    )
    .unwrap();
    let bob_selected = bob
        .enroll(
            Credential::Password {
                slot: SLOT,
                password,
            },
            &bob_binding,
            &bob_request,
            &env,
        )
        .unwrap();
    let owners = vec![(alice_selected, alice_request), (bob_selected, bob_request)];
    finish_setup(&fixture, &owners, deadline);
    assert_eq!(selected_cut(), 2);
    for (name, row) in signing_history {
        let bytes = fs::read(decisions.join(name)).unwrap();
        assert_eq!(hex::encode(sha(&bytes)), row["sha256"]);
        assert_eq!(bytes.len() as u64, row["bytes"].as_u64().unwrap());
    }
    assert!(!root().join("native/entry-stage.json").exists());
}

/// Exact correction after original0001 completed both enrollments and stopped
/// before STAGED_PLAN admission. The already-written unadmitted plan is retained
/// as failed evidence; the fixed input resumes the same staging and histories.
fn continue_enrolled_setup(deadline: Instant, password: &[u8]) {
    let invocation = std::env::var("CEC_B04_INVOCATION").unwrap();
    assert!(matches!(invocation.as_str(), "0002" | "0003" | "0004"));
    let prior = match invocation.as_str() {
        "0004" => "0003",
        "0003" => "0002",
        _ => "0001",
    };
    let previous: Value = serde_json::from_slice(
        &fs::read(root().join(format!("controller-captures/{prior}/selection.json"))).unwrap(),
    )
    .unwrap();
    let failed: Value = serde_json::from_slice(
        &fs::read(root().join(format!("controller-captures/{prior}/exit.json"))).unwrap(),
    )
    .unwrap();
    let current: Value = serde_json::from_slice(
        &fs::read(root().join(format!("controller-captures/{invocation}/selection.json"))).unwrap(),
    )
    .unwrap();
    assert_eq!(previous["stage"], "setup");
    assert!(failed["exit_code"].as_i64().unwrap() != 0);
    if invocation == "0003" {
        assert!(
            !root().join("native/setup-continuation-0002.json").exists(),
            "original0002 reached no continuation effect marker"
        );
    }
    assert_eq!(current["stage"], "setup");
    assert!(current["same_original"] == true);
    assert!(
        current["reconciliation_sha256"]
            .as_str()
            .is_some_and(|value| cec_api::id(value).is_ok())
    );
    let absent = if invocation == "0004" {
        for role in ["p", "q"] {
            assert!(root().join(role).is_dir());
        }
        assert!(root().join("services.plan").is_file());
        assert!(root().join("native/setup-continuation-0003.json").is_file());
        assert!(
            root()
                .join("vault/account/saved/original-kit.cec")
                .is_file()
        );
        assert!(
            root()
                .join("vault/account/saved/original-card.cec")
                .is_file()
        );
        vec![
            "native/provider-services.plan",
            "recipient/account/saved",
            "recipient/account/runtime-client",
            "recipient/account/protection-context",
            "recipient/account/protection-context.authority-stage",
            "native/entry-stage.json",
            "native/financial",
            "retained",
            "admission-owner-config.json",
            "x03-setup-selection.json",
        ]
    } else {
        vec![
            "p",
            "q",
            "services.plan",
            "native/provider-services.plan",
            "vault/account/saved",
            "recipient/account/saved",
            "native/entry-stage.json",
            "native/financial",
            "retained",
        ]
    };
    for absent in absent {
        assert!(
            !root().join(absent).exists(),
            "unexpected original progress requires reconciliation"
        );
    }
    assert_eq!(selected_cut(), 2);
    let decisions = root().join("native/driver-decisions");
    assert_eq!(fs::read_dir(&decisions).unwrap().count(), 6);
    let mut signing_history = serde_json::Map::new();
    for sequence in 0..3 {
        for kind in ["request", "response"] {
            let name = format!("{sequence:04}-{kind}.json");
            let bytes = fs::read(decisions.join(&name)).unwrap();
            let value: Value = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(value["op"], if sequence == 0 { "init" } else { "block" });
            if sequence > 0 {
                assert_eq!(value["height"], sequence as u64);
            }
            signing_history.insert(
                name,
                json!({"sha256":hex::encode(sha(&bytes)),"bytes":bytes.len()}),
            );
        }
    }
    let fixture = load_fixture(common::selected_roles(ROLES_SCHEMA), deadline);
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        2,
        deadline,
    )
    .unwrap();
    let alice = original_owner(&fixture, "alice", password, deadline);
    let bob = original_owner(&fixture, "bob", password, deadline);
    let bound: Value =
        serde_json::from_slice(&fs::read(selected_authorization_path()).unwrap()).unwrap();
    let binding = binding::verify(&bound["pndr_binding"]).unwrap();
    assert_eq!(
        financial_owner(&alice.selected, &alice.account.context),
        binding.owners[0].owner_key
    );
    assert_eq!(
        financial_owner(&bob.selected, &bob.account.context),
        binding.owners[1].owner_key
    );
    let mut expected = b"PNDRW03STAGE".to_vec();
    expected.push(1);
    for path in [
        root(),
        &root().join("clock"),
        &fixture.roles["archive"].path,
    ] {
        common::path_blob(&mut expected, path);
    }
    expected.extend(hex::decode(&fixture.roles["archive"].sha256_hex).unwrap());
    expected.extend([2, 0, 1]);
    let rejected = root().join("0001-coordinator-services.plan");
    let rejected_bytes = fs::read(&rejected).unwrap();
    assert_eq!(rejected_bytes, expected);
    // Validate complete source and recipient bootstrap equality BEFORE the
    // corrected service input can create provider state or spend any authority.
    for (owner, label) in [(&alice.selected, "p"), (&bob.selected, "q")] {
        owner
            .with_service_bootstrap(|original, backend, receive, change, _| {
                for (name, bytes) in [
                    ("original", original.as_slice()),
                    ("recovery-backend", backend.as_slice()),
                    ("receive-key.cipher", receive),
                    ("change-key.cipher", change),
                ] {
                    let retained =
                        Zeroizing::new(fs::read(root().join("w").join(label).join(name)).unwrap());
                    assert!(retained.as_slice() == bytes);
                }
                Ok(())
            })
            .unwrap();
    }
    let mut completed_alice = serde_json::Map::new();
    if invocation == "0004" {
        for relative in [
            "vault/account/keyring/current-head",
            "vault/account/keyring/pndr-publication-v1",
            "vault/account/saved/original-kit.cec",
            "vault/account/saved/original-card.cec",
            "vault/account/protection-context",
            "vault/account/saved-recovery-selection",
            "vault/account/saved-kit-exported",
            "vault/account/saved-kit-checked",
            "vault/account/protection-ready",
            "p/receive-key.cipher",
        ] {
            let bytes = fs::read(root().join(relative)).unwrap();
            completed_alice.insert(
                relative.into(),
                json!({"sha256":hex::encode(sha(&bytes)),"bytes":bytes.len()}),
            );
        }
    }
    save(
        &root().join(format!("native/setup-continuation-{invocation}.json")),
        &json!({"schema":"cec-dpos-b04-enrolled-setup-continuation-v1","original_invocation":"0000","failed_continuation":prior,"continuation":invocation,
        "cause":if invocation=="0004"{"original0003 completed Alice protection and saved recovery; Bob refused foreign enrollment with peer sender; resume only Bob protection using selected-owner routed enrollment"}else if invocation=="0003"{"original0002 confused Joint wallet identity with financial owner; refused before effect marker or provider creation"}else{"coordinator input filename rejected by exact laboratory gate before STAGED_PLAN; no provider state created"},
        "reconciliation_sha256":current["reconciliation_sha256"],"rejected_plan_sha256":hex::encode(sha(&rejected_bytes)),"fixed_original_plan":"services.plan","signed_native_tip":2,"state_hash":hex::encode(replay.ledger().state_hash()),"original_signing_history":signing_history,
        "alice_and_bob":"normal selected_owner authenticated; completed original enrollments and byte-identical staged bootstrap reused",
        "completed_alice_protection_reused":invocation=="0004","completed_alice_originals":completed_alice,"new_roots":0,"new_enrollments":0,"new_genesis":0,"new_native_signatures":0,"new_funding_or_deposit":0}),
    );
    let owners = vec![(alice.selected, alice.request), (bob.selected, bob.request)];
    finish_setup(&fixture, &owners, deadline);
    assert_eq!(selected_cut(), 2);
    for (relative, row) in completed_alice {
        let bytes = fs::read(root().join(relative)).unwrap();
        assert_eq!(hex::encode(sha(&bytes)), row["sha256"]);
        assert_eq!(bytes.len() as u64, row["bytes"].as_u64().unwrap());
    }

    for (name, row) in signing_history {
        let bytes = fs::read(decisions.join(name)).unwrap();
        assert_eq!(hex::encode(sha(&bytes)), row["sha256"]);
        assert_eq!(bytes.len() as u64, row["bytes"].as_u64().unwrap());
    }
    assert!(!root().join("native/entry-stage.json").exists());
}
