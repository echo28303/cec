//! Private fresh-fixture setup only. The normal caller lives in tests/ and links
//! the production wallet. Registration is deliberately beneath protected_setup,
//! so no root/leaf-export API is added to the normal library.
use super::*;
use crate::wallet_w04_w05_s01b_native::{self as common, NativeFixture, Role};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{cj, pndr_dpos_b06_binding as binding};
use ed25519_dalek::SigningKey;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::{atomic::AtomicBool, Arc},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

#[path = "../../cec-abci/src/nam_fixtures.rs"]
mod financial;
use common::signed_fixture as signed;

const SLOT: [u8; 16] = [0xb6; 16];
const ROLES_SCHEMA: &str = "cec-dpos-b06-f1-artifacts-v1";
fn root() -> &'static Path {
    Path::new(binding::RUN_ROOT)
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
    let limit: u64 = std::env::var("CEC_B06_F1_ACTION_DEADLINE_NS")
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
    assert!(limit > now && limit - now <= 540_000_000_000);
    Instant::now() + Duration::from_nanos(limit - now)
}
fn isolation() {
    assert_eq!(std::env::var("CEC_B06_F1_ISOLATED").as_deref(), Ok("1"));
    assert!(unsafe { libc::getpid() } <= 2);
    crate::protected_worker::require_tmpfs(Path::new("/")).unwrap();
    crate::protected_worker::require_tmpfs(root()).unwrap();
    assert!(!Path::new("/home").exists() && !Path::new("/run").exists());
    assert!(fs::read_to_string("/proc/net/dev")
        .unwrap()
        .lines()
        .skip(2)
        .all(|line| line.split(':').next().unwrap().trim() == "lo"));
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
    deadline: Instant,
) -> (NativeFixture, signed::Driver) {
    let native = root().join("native");
    mkdir(&native);
    let custody = native.join("producer-custody");
    mkdir(&custody);
    put(
        &custody.join("purpose"),
        b"CEC-DPoS-B06-F1 financial-01; complete private signing duties required\n",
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
        initial.descriptor().dpos_b06_local() && !initial.descriptor().network_admission_allowed()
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
    let base = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 432000
        - 48;
    put(&native.join("initial-seconds"), &base.to_be_bytes());
    let initialized = driver.call(json!({"op":"init","chain_id":initial.chain_id(),"initial_seconds":base,"initial_nanos":0,
        "app_state_hex":hex::encode(EngineAppState { network_descriptor: fixture.descriptor.clone(), nam_genesis: fixture.genesis_bytes.clone(), config_hash: initial.context().config }.encode().unwrap()),
        "app_hash_hex":hex::encode(initial.state_hash()),"validators":native_keys.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),
            "power":powers(&initial,1).iter().find(|p|p.consensus==key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>() }));
    drop(native_keys);
    let workers = cec_core::pndr_wallet_s01b_binding::ROLES.into_iter().map(|name| (name.to_owned(), json!({"path":roles[name].path,"sha256_hex":roles[name].sha256_hex,"abi":cec_core::pndr_wallet_s01b_binding::abi(name)}))).collect::<serde_json::Map<_,_>>();
    let selected = json!({"schema_version":binding::SCHEMA,"restored_owner_root":binding::RESTORED_OWNER_ROOT,
        "capacity_id_hex":hex::encode(cec_core::pndr_publication::Capacity::DposI5LocalV1.identity()),
        "owners":[{"owner":"alice","owner_key_hex":hex::encode(vault.public_owner().unwrap()),"owner_root":binding::OWNER_ROOT,"endpoint_root":root().join("p")}],"workers":workers});
    binding::verify(&selected).unwrap();
    let validators = native.join("validators");
    mkdir(&validators);
    let nodes = initial.descriptor().members().iter().enumerate().map(|(i, member)| {
        let directory = validators.join(format!("v{i}")); mkdir(&directory);
        let transport:Value=serde_json::from_slice(&fs::read(custody.join(format!("genesis-transport-key-{i}-request.json"))).unwrap()).unwrap();
        put(&directory.join("transport-key"),&hex::decode(transport["message"].as_str().unwrap()).unwrap());
        put(&directory.join("metrics-token"),hex::encode(fresh_seed(&custody,&format!("metrics-{i}"))).as_bytes());
        let config=directory.join("signed-fixture-config");
        put(&config, b"B06-F1 finite signed offline history; cadence_ms=12000; epoch_blocks=5\n");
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
        ApplicationGenesis::load_dpos_b06_local_with_cancel(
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
        &json!({"schema":crate::pndr_owner_restore::DPOS_B06_HISTORY_SOURCE_SCHEMA,"history":{"schema":crate::pndr_owner_restore::CURRENT_HISTORY_SOURCE_SCHEMA,"profile":binding::PROFILE,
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

/// Reopen only the exact stopped H2/pre-initialization allocation. No genesis,
/// identity, credential, binding, signed block or clock origin is regenerated.
fn retained_pre_init_fixture(
    roles: BTreeMap<String, Role>,
    vault: &ProtectedSetup,
    deadline: Instant,
    pre_enrollment: bool,
    pre_protection: bool,
    first_protection: bool,
    guarded_bootstrap: bool,
    before_prepare: bool,
    before_worker: bool,
) -> (NativeFixture, Option<signed::Driver>) {
    let native = root().join("native");
    let public = native.join("public");
    for path in [root().join("o"), root().join("o.control")] {
        assert!(
            !path.exists(),
            "original pre-initialization boundary changed"
        );
    }
    if pre_protection {
        for name in ["services.plan", "vault/account/identity-ready"] {
            assert!(root().join(name).is_file());
        }
        for name in ["w", "w/p", "p", "p/send", "p/recv", "p/own-recv"] {
            crate::pndr_owner_setup::private_directory(&root().join(name)).unwrap();
        }
        for namespace in ["sa", "sb", "ra", "rb"] {
            let p = root().join("p").join(namespace);
            crate::pndr_owner_setup::private_directory(&p).unwrap();
            crate::pndr_owner_setup::private_directory(&p.join("db")).unwrap();
            for name in [
                "config",
                "seed",
                "catalog-readiness",
                "db/CURRENT",
                "db/IDENTITY",
            ] {
                assert!(p.join(name).is_file());
            }
        }
        for name in [
            "service-a",
            "service-b",
            "domain-a",
            "domain-b",
            "session-a",
        ] {
            assert_eq!(fs::metadata(root().join(name)).unwrap().len(), 32);
        }
        assert!(!root().join("p/c.sock").exists());
    } else {
        for name in ["services.plan", "p", "w", "vault/account/identity-ready"] {
            assert!(!root().join(name).exists());
        }
    }
    for name in ["clock", "funding-origin"] {
        assert_eq!(fs::read(root().join(name)).unwrap(), 112u64.to_be_bytes());
    }
    assert_eq!(
        selected_cut(),
        if recovery15_selected() {
            13
        } else if effectful_tail12_selected() {
            11
        } else if original_submit11_selected() {
            9
        } else if original_submit_continuation_selected() {
            8
        } else if after_history_collector_selected() {
            6
        } else if before_worker {
            5
        } else if before_prepare {
            3
        } else {
            2
        }
    );
    assert_eq!(
        Path::new(binding::OWNER_ROOT).join("saved").is_dir(),
        before_prepare || before_worker
    );
    if before_prepare {
        assert!(!root().join("host-continuity").exists());
        assert!(
            fs::read_dir(Path::new(binding::OWNER_ROOT).join("runtime-client"))
                .unwrap()
                .next()
                .is_none()
        );
    }
    let bytes = fs::read("/inputs/f1-continuation.json").unwrap();
    let expected = std::env::var("CEC_B06_F1_CONTINUATION_SHA256").unwrap();
    assert_eq!(hex::encode(sha(&bytes)), expected);
    let controller: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        controller["boundary"],
        if recovery24_selected() {
            "before-recovery24"
        } else if recovery23_selected() {
            "before-recovery23"
        } else if recovery22_selected() {
            "before-recovery22"
        } else if recovery21_selected() {
            "before-recovery21"
        } else if recovery20_selected() {
            "before-recovery20"
        } else if recovery19_selected() {
            "before-recovery19"
        } else if recovery18_selected() {
            "before-recovery18"
        } else if recovery17_selected() {
            "before-recovery17"
        } else if recovery16_selected() {
            "before-recovery16"
        } else if recovery15_selected() {
            "before-recovery15"
        } else if effectful_tail14_selected() {
            "before-effectful-tail14"
        } else if effectful_tail13_selected() {
            "before-effectful-tail13"
        } else if effectful_tail12_selected() {
            "before-effectful-tail12"
        } else if original_submit11_selected() {
            "before-original-submit11"
        } else if original_submit_continuation_selected() {
            "before-submit-continuation"
        } else if after_history_collector_selected() {
            "after-history-collector"
        } else if worker_rejoin_selected() {
            "before-worker-rejoin"
        } else if before_worker {
            "before-worker-completion"
        } else if before_prepare {
            "before-prepare"
        } else if guarded_bootstrap {
            "guarded-bootstrap"
        } else if first_protection {
            "first-protection"
        } else if pre_protection {
            "pre-protection"
        } else if pre_enrollment {
            "pre-enrollment"
        } else {
            "pre-initialization"
        }
    );
    assert_eq!(controller["root"], binding::RUN_ROOT);
    if pre_protection {
        let snapshot = controller["original_setup_snapshot"].as_object().unwrap();
        assert!(
            !snapshot.is_empty()
                && snapshot.len()
                    <= if recovery23_selected() {
                        8192
                    } else if original_submit11_selected() || effectful_tail12_selected() {
                        4096
                    } else {
                        2048
                    }
        );
        for (relative, pin) in snapshot {
            let relative = Path::new(relative);
            assert!(
                !relative.is_absolute()
                    && relative
                        .components()
                        .all(|c| matches!(c, std::path::Component::Normal(_)))
            );
            let path = root().join(relative);
            let metadata = fs::symlink_metadata(&path).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            let mode = pin["mode"].as_u64().unwrap_or(0o600) as u32;
            assert!(
                matches!(mode, 0o400 | 0o600)
                    || before_worker && matches!(mode, 0o444 | 0o644 | 0o664)
            );
            assert_eq!(metadata.permissions().mode() & 0o777, mode);
            assert_eq!(metadata.len(), pin["bytes"].as_u64().unwrap());
            assert_eq!(
                hex::encode(sha(&fs::read(&path).unwrap())),
                pin["sha256_hex"]
            );
        }
    }

    let permit_bytes = fs::read(native.join("pndr-local-authorization.json")).unwrap();
    let permit = cj::parse(&permit_bytes, 262144).unwrap();
    assert_eq!(permit["schema_version"], binding::AUTHORIZATION_SCHEMA);
    let selected = binding::verify(&permit["pndr_binding"]).unwrap();
    assert_eq!(selected.owners[0].owner_key, vault.public_owner().unwrap());
    for name in cec_core::pndr_wallet_s01b_binding::ROLES {
        if name == "verifier" {
            continue;
        }
        assert_eq!(selected.workers[name].path, roles[name].path);
        assert_eq!(
            hex::encode(selected.workers[name].sha256),
            roles[name].sha256_hex
        );
    }
    for (name, field) in [
        ("helper", "observer_sha256_hex"),
        ("engine", "engine_sha256_hex"),
        ("engine_guard", "guard_sha256_hex"),
    ] {
        assert_eq!(permit["native_artifacts"][field], roles[name].sha256_hex);
    }
    assert_eq!(
        fs::read(native.join("engine-genesis.json")).unwrap(),
        fs::read(public.join("engine-genesis.json")).unwrap()
    );
    let successor = &controller["verifier_successor"];
    assert_eq!(
        successor["schema"],
        "cec-dpos-b06-f1-pre-enroll-verifier-successor-v1"
    );
    assert_eq!(
        successor["original_permit_sha256"],
        hex::encode(sha(&permit_bytes))
    );
    let old_pin = json!({"path":selected.workers["verifier"].path,"sha256_hex":hex::encode(selected.workers["verifier"].sha256)});
    let new_pin = json!({"path":roles["verifier"].path,"sha256_hex":roles["verifier"].sha256_hex});
    assert_eq!(successor["old"], old_pin);
    assert_eq!(successor["new"], new_pin);
    assert!(old_pin != new_pin);
    let mut current_permit = permit.clone();
    current_permit["pndr_binding"]["workers"]["verifier"]["path"] = new_pin["path"].clone();
    current_permit["pndr_binding"]["workers"]["verifier"]["sha256_hex"] =
        new_pin["sha256_hex"].clone();
    binding::verify(&current_permit["pndr_binding"]).unwrap();
    let current_bytes = cj::encode(&current_permit).unwrap();
    let current_auth = native.join("pndr-local-authorization-verifier-02.json");
    if pre_enrollment || pre_protection {
        assert_eq!(fs::read(&current_auth).unwrap(), current_bytes);
    } else {
        put(&current_auth, &current_bytes);
    }
    let original_history_bytes = fs::read(native.join("history-trust")).unwrap();
    let mut current_history: Value = serde_json::from_slice(&original_history_bytes).unwrap();
    assert_eq!(current_history["binding"], permit["pndr_binding"]);
    assert_eq!(
        cec_api::decode(
            current_history["history"]["local_authorization_b64"]
                .as_str()
                .unwrap(),
            262144
        )
        .unwrap(),
        permit_bytes
    );
    current_history["binding"] = current_permit["pndr_binding"].clone();
    current_history["history"]["local_authorization_b64"] = json!(cec_api::encode(&current_bytes));
    let current_history_path = native.join("history-trust-verifier-02.json");
    if pre_enrollment || pre_protection {
        assert_eq!(
            fs::read(&current_history_path).unwrap(),
            serde_json::to_vec(&current_history).unwrap()
        );
        let selection: Value = serde_json::from_slice(
            &fs::read(native.join("verifier-successor-02-selection.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(
            selection["original_permit_sha256"],
            hex::encode(sha(&permit_bytes))
        );
        assert_eq!(
            selection["successor_permit_sha256"],
            hex::encode(sha(&current_bytes))
        );
        assert_eq!(
            selection["successor_history_trust_sha256"],
            hex::encode(sha(&fs::read(&current_history_path).unwrap()))
        );
        assert_eq!(selection["old"], old_pin);
        assert_eq!(selection["new"], new_pin);
        assert_eq!(
            &selection["controller_sha256"],
            if pre_protection {
                &controller["verifier_controller_sha256"]
            } else {
                &controller["prior_continuation_sha256"]
            }
        );
    } else {
        save(&current_history_path, &current_history);
        save(
            &native.join("verifier-successor-02-selection.json"),
            &json!({"schema":"cec-dpos-b06-f1-pre-enroll-verifier-successor-v1","boundary":"HeadCreated before enrollment/protection/finance","reason":"current v7 archive grammar","original_permit_sha256":hex::encode(sha(&permit_bytes)),"successor_permit_sha256":hex::encode(sha(&current_bytes)),"original_history_trust_sha256":hex::encode(sha(&original_history_bytes)),"successor_history_trust_sha256":hex::encode(sha(&serde_json::to_vec(&current_history).unwrap())),"old":old_pin,"new":new_pin,"run_id":permit["run_id"],"network":permit["network_id_hex"],"config":permit["config_hash_hex"],"genesis":permit["genesis_hash_hex"],"engine_genesis_sha256":permit["engine_genesis_sha256_hex"],"owners":permit["pndr_binding"]["owners"],"restored_owner_root":permit["pndr_binding"]["restored_owner_root"],"original_setup_expectation_sha256":hex::encode(sha(&fs::read(root().join("setup-expectation.json")).unwrap())),"controller_sha256":expected}),
        );
    }
    if effectful_tail13_selected() && !effectful_tail14_selected() && !recovery15_selected() {
        let retained = &controller["retained_tail12"];
        assert_eq!(
            retained["command_sha256"],
            controller["prior_continuation_sha256"]
        );
        assert_eq!(
            retained["failure_exit_sha256"],
            controller["prior_continuation_failure_exit_sha256"]
        );
        let path = native.join("before-effectful-tail12.json");
        match fs::read(&path) {
            Ok(raw) => assert_eq!(retained["selection_sha256"], hex::encode(sha(&raw))),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                assert!(retained["selection_sha256"].is_null())
            }
            Err(error) => panic!("original tail12 selection unreadable: {error}"),
        }
    }
    if effectful_tail14_selected() {
        let bound = &controller["reconciled_zero_sign_h11_request"];
        assert_eq!(bound["sequence"], 22);
        assert_eq!(
            bound["previous_controller_sha256"],
            controller["prior_continuation_sha256"]
        );
        assert_eq!(
            bound["previous_failure_exit_sha256"],
            controller["prior_continuation_failure_exit_sha256"]
        );
        let selection_raw = fs::read(native.join("before-effectful-tail13.json")).unwrap();
        assert_eq!(
            bound["original_selection_sha256"],
            hex::encode(sha(&selection_raw))
        );
        let original_selection: Value = serde_json::from_slice(&selection_raw).unwrap();
        assert_eq!(
            original_selection["controller_sha256"],
            controller["prior_continuation_sha256"]
        );
        assert_eq!(
            original_selection["purpose"],
            "same-accepted-original09-after-tail12-height-fix"
        );
        assert_eq!(
            bound["sha256_hex"],
            hex::encode(sha(&fs::read(
                native.join("driver-decisions/0022-request.json")
            )
            .unwrap()))
        );
        assert!(!native.join("driver-decisions/0022-response.json").exists());
    }
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let engine = native.join("engine-genesis.json");
    let history = public.join("blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b06_local_with_cancel(
            &roles["helper"].path,
            &engine,
            id(&permit["engine_genesis_sha256_hex"]),
            id(&permit["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &current_bytes,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    let replay1 = VerifiedReplay::replay_until(
        &genesis,
        &roles["helper"].path,
        &engine,
        &history,
        1,
        deadline,
    )
    .unwrap();
    let replay2 = VerifiedReplay::replay_until(
        &genesis,
        &roles["helper"].path,
        &engine,
        &history,
        2,
        deadline,
    )
    .unwrap();
    let manifest: Value =
        serde_json::from_slice(&fs::read(history.join("manifest.json")).unwrap()).unwrap();
    assert_eq!(manifest["archived_height"], 2);
    assert_eq!(manifest["checkpoints"].as_array().unwrap().len(), 2);
    for (height, replay) in [(1, &replay1), (2, &replay2)] {
        let entry = &manifest["checkpoints"][height - 1];
        assert_eq!(entry["height"], height);
        assert_eq!(
            entry["replay"]["state_hash_hex"],
            hex::encode(replay.ledger().state_hash())
        );
        assert_eq!(
            entry["replay"]["engine_block_hash_hex"],
            hex::encode(replay.native_tip())
        );
    }
    let fixture = NativeFixture {
        run: root().to_owned(),
        genesis,
        engine,
        history,
        roles,
        history_trust: current_history_path,
        certificates: std::cell::RefCell::new(None),
    };
    let replay4 = before_worker.then(|| {
        VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            if recovery15_selected() {
                12
            } else if effectful_tail12_selected() {
                11
            } else if original_submit11_selected() {
                8
            } else if original_submit_continuation_selected() {
                7
            } else if after_history_collector_selected() {
                5
            } else {
                4
            },
            deadline,
        )
        .unwrap()
    });
    {
        let writers = open_writers(&fixture);
        for (i, writer) in writers.iter().enumerate() {
            let snapshot = writer.snapshot().unwrap();
            let expected = if before_worker {
                // Authenticate the full retained writer ledger independently.
                // It is separate from the wallet's signed F/F+1 trust cut.
                replay4.as_ref().unwrap().ledger()
            } else if before_prepare {
                replay2.ledger()
            } else {
                replay1.ledger()
            };
            assert_eq!(snapshot.height(), expected.height());
            assert_eq!(snapshot.state_hash(), expected.state_hash());
            assert_eq!(snapshot.context(), expected.context());
            assert_eq!(
                writer.public_key().unwrap(),
                fixture.genesis.ledger().descriptor().members()[i].cec_public_key
            );
            let status = writer.status().unwrap();
            if !effectful_tail12_selected() {
                assert_eq!(status.reserve_count, 0);
                assert!(writer.pending_votes().unwrap().is_empty());
            }
            assert!(!status.signing_halted);
        }
    }
    if recovery15_selected() {
        let pause = &controller["source_pause_recovery"];
        assert_eq!(pause["delivery_attempted"], recovery16_selected());
        let request = root().join(pause["request_file"].as_str().unwrap());
        assert_eq!(
            pause["request_sha256"],
            hex::encode(sha(&fs::read(&request).unwrap()))
        );
        assert_eq!(
            pause["previous_selection_sha256"],
            hex::encode(sha(&fs::read(native.join(if recovery24_selected() {
                "before-recovery22.json"
            } else if recovery23_selected() {
                "before-recovery22.json"
            } else if recovery22_selected() {
                "before-recovery21.json"
            } else if recovery21_selected() {
                "before-recovery20.json"
            } else if recovery20_selected() {
                "before-recovery19.json"
            } else if recovery18_selected() {
                "before-recovery17.json"
            } else if recovery17_selected() {
                "before-recovery16.json"
            } else if recovery16_selected() {
                "before-recovery15.json"
            } else {
                "before-effectful-tail14.json"
            }))
            .unwrap()))
        );
        if recovery24_selected() {
            let retained = &controller["retained_recovery23"];
            assert_eq!(
                retained["command_sha256"],
                controller["prior_continuation_sha256"]
            );
            assert_eq!(
                retained["failure_exit_sha256"],
                controller["prior_continuation_failure_exit_sha256"]
            );
            assert_eq!(retained["native_selection_present"], false);
            assert!(!native.join("before-recovery23.json").exists());
            assert!(!native
                .join("completed-restore-h13-continuation23.json")
                .exists());
        }
        if recovery19_selected() && !recovery20_selected() {
            let retained = &controller["retained_recovery18"];
            assert_eq!(
                retained["command_sha256"],
                controller["prior_continuation_sha256"]
            );
            assert_eq!(
                retained["failure_exit_sha256"],
                controller["prior_continuation_failure_exit_sha256"]
            );
            assert_eq!(retained["native_selection_present"], false);
            assert!(!native.join("before-recovery18.json").exists());
        }
        save(
            &native.join(if recovery24_selected() {
                "before-recovery24.json"
            } else if recovery23_selected() {
                "before-recovery23.json"
            } else if recovery22_selected() {
                "before-recovery22.json"
            } else if recovery21_selected() {
                "before-recovery21.json"
            } else if recovery20_selected() {
                "before-recovery20.json"
            } else if recovery19_selected() {
                "before-recovery19.json"
            } else if recovery18_selected() {
                "before-recovery18.json"
            } else if recovery17_selected() {
                "before-recovery17.json"
            } else if recovery16_selected() {
                "before-recovery16.json"
            } else {
                "before-recovery15.json"
            }),
            &json!({"schema":"cec-dpos-b06-f1-recovery-only-v1",
            "controller_sha256":expected,"source_pause_recovery":pause,"signing_driver_started":false,
            "previous_controller_sha256":controller["prior_continuation_sha256"],"previous_failure_exit_sha256":controller["prior_continuation_failure_exit_sha256"]}),
        );
        return (fixture, None);
    }
    if original_submit_continuation_selected() {
        let audit_path = native.join("original-submit-audit-02.json");
        let audit_bytes = fs::read(&audit_path).unwrap();
        let audit: Value = serde_json::from_slice(&audit_bytes).unwrap();
        let bound = &controller["original_stopped_audit02"];
        assert_eq!(hex::encode(sha(&audit_bytes)), bound["result_sha256"]);
        assert_eq!(audit["controller_sha256"], bound["command_sha256"]);
        assert_eq!(
            audit["verdict"],
            "NO_DURABLE_ORIGINAL_EFFECT_IN_ALL_FOUR_AUTHENTICATED_WRITER_HISTORIES"
        );
        assert_eq!(audit["retry_authority"], false);
        let exit = fs::read(root().join("controller-captures/original-submit-audit-02/exit.json"))
            .unwrap();
        assert_eq!(hex::encode(sha(&exit)), bound["exit_sha256"]);
        assert_eq!(
            serde_json::from_slice::<Value>(&exit).unwrap()["exit_code"],
            0
        );
        save(
            &native.join(if effectful_tail14_selected() {
                "before-effectful-tail14.json"
            } else if effectful_tail13_selected() {
                "before-effectful-tail13.json"
            } else if effectful_tail12_selected() {
                "before-effectful-tail12.json"
            } else if original_submit11_selected() {
                "before-submit-continuation11.json"
            } else {
                "before-submit-continuation10.json"
            }),
            &json!({
            "schema":"cec-dpos-b06-f1-before-submit-continuation-v1","purpose":if effectful_tail13_selected() { "same-accepted-original09-after-tail12-height-fix" } else if effectful_tail12_selected() { "same-accepted-original09-inclusion-recovery-only" } else if original_submit11_selected() { "same-original09-after-unconsumed10" } else { "same-original09-submit-continuation" },
            "root":native,"controller_sha256":expected,"original_stopped_audit02":bound,
            "previous_controller_sha256":controller["prior_continuation_sha256"],"previous_failure_exit_sha256":controller["prior_continuation_failure_exit_sha256"]}),
        );
    } else if after_history_collector_selected() {
        let original = fixture.history.join("manifest-6.json");
        let roster = fixture.history.join("validators-7.json");
        let amendment = &controller["history_collector_amendment"];
        assert_eq!(
            amendment["original_manifest_sha256"],
            hex::encode(sha(&fs::read(&original).unwrap()))
        );
        assert_eq!(
            amendment["original_manifest_bytes"],
            fs::metadata(&original).unwrap().len()
        );
        assert_eq!(
            amendment["validators7_sha256"],
            hex::encode(sha(&fs::read(&roster).unwrap()))
        );
        assert_eq!(
            amendment["validators7_bytes"],
            fs::metadata(&roster).unwrap().len()
        );
        let original_bytes = fs::read(&original).unwrap();
        let mut corrected: Value = serde_json::from_slice(&original_bytes).unwrap();
        assert_eq!(corrected["archived_height"], 6);
        assert_eq!(corrected["native_validators"], json!([]));
        collect_native_validators(&fixture.history, &mut corrected);
        let output = fixture.history.join("manifest-6-continuation09.json");
        save(&output, &corrected);
        fs::set_permissions(&output, fs::Permissions::from_mode(0o400)).unwrap();
        assert_eq!(fs::read(&original).unwrap(), original_bytes);
        save(
            &native.join("after-history-collector-continuation09.json"),
            &json!({"schema":"cec-dpos-b06-f1-after-history-collector-continuation-v1", "purpose":"same-original-after-history-collector",
                "root":native,"controller_sha256":expected, "previous_controller_sha256":controller["prior_continuation_sha256"],
                "previous_failure_exit_sha256":controller["prior_continuation_failure_exit_sha256"],
                "original_manifest_sha256":amendment["original_manifest_sha256"], "corrected_manifest_sha256":hex::encode(sha(&fs::read(&output).unwrap())),
                "validators7_sha256":amendment["validators7_sha256"],"collector_source_sha256":amendment["collector_source_sha256"]}),
        );
    } else if worker_rejoin_selected() {
        let selection = native.join("before-worker-completion-continuation.json");
        let pending = native.join("driver-decisions/0012-request.json");
        let reconciliation = &controller["reconciled_zero_sign_request"];
        assert_eq!(reconciliation["sequence"], 12);
        assert_eq!(
            reconciliation["original_selection_sha256"],
            hex::encode(sha(&fs::read(&selection).unwrap()))
        );
        assert_eq!(
            reconciliation["sha256_hex"],
            hex::encode(sha(&fs::read(&pending).unwrap()))
        );
        assert_eq!(
            reconciliation["previous_controller_sha256"],
            controller["prior_continuation_sha256"]
        );
        assert_eq!(
            reconciliation["previous_failure_exit_sha256"],
            controller["prior_continuation_failure_exit_sha256"]
        );
        let previous: Value = serde_json::from_slice(&fs::read(&selection).unwrap()).unwrap();
        assert_eq!(
            previous["controller_sha256"],
            controller["prior_continuation_sha256"]
        );
        // Preserve the original07 selection and intent. This separate08 record
        // binds reconciliation; it grants no signing or independent deadline.
        save(
            &native.join("before-worker-rejoin-continuation.json"),
            &json!({"schema":"cec-dpos-b06-f1-before-worker-rejoin-continuation-v1",
                "purpose":"same-original-zero-sign-h5-rejoin", "root":native,
                "controller_sha256":expected,
                "original_selection_sha256":reconciliation["original_selection_sha256"],
                "original_request_sha256":reconciliation["sha256_hex"],
                "previous_controller_sha256":controller["prior_continuation_sha256"],
                "previous_failure_exit_sha256":controller["prior_continuation_failure_exit_sha256"]}),
        );
    } else {
        save(
            &native.join(if before_worker {
                "before-worker-completion-continuation.json"
            } else if before_prepare {
                "before-prepare-continuation.json"
            } else if guarded_bootstrap {
                "guarded-bootstrap-continuation.json"
            } else if first_protection {
                "first-protection-continuation.json"
            } else if pre_protection {
                "pre-protection-continuation.json"
            } else if pre_enrollment {
                "pre-enrollment-continuation.json"
            } else {
                "pre-init-continuation.json"
            }),
            &json!({"schema":if before_worker { "cec-dpos-b06-f1-before-worker-completion-continuation-v1" } else if before_prepare { "cec-dpos-b06-f1-before-prepare-continuation-v1" } else if guarded_bootstrap { "cec-dpos-b06-f1-guarded-bootstrap-continuation-v1" } else if first_protection { "cec-dpos-b06-f1-first-protection-continuation-v1" } else if pre_protection { "cec-dpos-b06-f1-pre-protection-continuation-v1" } else if pre_enrollment { "cec-dpos-b06-f1-pre-enrollment-continuation-v1" } else { "cec-dpos-b06-f1-pre-init-continuation-v1" },"purpose":if before_worker { "same-prepared-original-before-worker-completion" } else if before_prepare { "same-protected-original-before-prepare" } else if guarded_bootstrap { "same-retained-guarded-bootstrap" } else if first_protection { "same-retained-first-protection" } else if pre_protection { "same-original-pre-protection" } else if pre_enrollment { "same-original-pre-enrollment" } else { "same-original-pre-initialization" },"root":native,"controller_sha256":expected,"original_controller_sha256":controller["original_controller_sha256"],"original_failure_exit_sha256":controller["original_failure_exit_sha256"]}),
        );
    }
    let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(remaining > 0);
    let tip3 = (before_prepare || before_worker).then(|| {
        VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            if effectful_tail12_selected() {
                11
            } else if original_submit11_selected() {
                9
            } else if original_submit_continuation_selected() {
                8
            } else if after_history_collector_selected() {
                6
            } else if before_worker {
                5
            } else {
                3
            },
            deadline,
        )
        .unwrap()
    });
    let tip = tip3.as_ref().unwrap_or(&replay2);
    let mut driver = if before_worker {
        signed::Driver::with_b06_before_worker_completion_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
            worker_rejoin_selected(),
            after_history_collector_selected(),
            original_submit_continuation_selected(),
            original_submit11_selected(),
            effectful_tail12_selected(),
            effectful_tail14_selected(),
            false,
        )
    } else if before_prepare {
        signed::Driver::with_b06_before_prepare_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    } else if guarded_bootstrap {
        signed::Driver::with_b06_guarded_bootstrap_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    } else if first_protection {
        signed::Driver::with_b06_first_protection_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    } else if pre_protection {
        signed::Driver::with_b06_pre_protection_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    } else if pre_enrollment {
        signed::Driver::with_b06_pre_enrollment_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    } else {
        signed::Driver::with_b06_pre_init_continuation(
            &fixture.roles["signed_fixture"].path,
            &public,
            Duration::from_secs(remaining),
        )
    };
    let response=driver.call(json!({"op":if effectful_tail12_selected() { "resume_b06_f1_effectful_tail_h11" } else if original_submit11_selected() { "resume_b06_f1_before_submit_continuation_h9" } else if original_submit_continuation_selected() { "resume_b06_f1_before_submit_continuation_h8" } else if after_history_collector_selected() { "resume_b06_f1_after_history_collector_h6" } else if before_worker { "resume_b06_f1_before_worker_completion_h5" } else if before_prepare { "resume_b06_f1_before_prepare_h3" } else if guarded_bootstrap { "resume_b06_f1_guarded_bootstrap_h2" } else if first_protection { "resume_b06_f1_first_protection_h2" } else if pre_protection { "resume_b06_f1_pre_protection_h2" } else if pre_enrollment { "resume_b06_f1_pre_enrollment_h2" } else { "resume_b06_f1_h2" },"purpose":if effectful_tail13_selected() { "same-accepted-original09-after-tail12-height-fix" } else if effectful_tail12_selected() { "same-accepted-original09-inclusion-recovery-only" } else if original_submit11_selected() { "same-original09-after-unconsumed10" } else if original_submit_continuation_selected() { "same-original09-submit-continuation" } else if after_history_collector_selected() { "same-original-after-history-collector" } else if before_worker { "same-prepared-original-before-worker-completion" } else if before_prepare { "same-protected-original-before-prepare" } else if guarded_bootstrap { "same-retained-guarded-bootstrap" } else if first_protection { "same-retained-first-protection" } else if pre_protection { "same-original-pre-protection" } else if pre_enrollment { "same-original-pre-enrollment" } else { "same-original-pre-initialization" },"genesis_sha256":hex::encode(fixture.genesis.engine_sha256()),"tip_block_hash_hex":hex::encode(tip.native_tip())}));
    assert_eq!(
        response["op"],
        if effectful_tail12_selected() {
            "resume_b06_f1_effectful_tail_h11"
        } else if original_submit11_selected() {
            "resume_b06_f1_before_submit_continuation_h9"
        } else if original_submit_continuation_selected() {
            "resume_b06_f1_before_submit_continuation_h8"
        } else if after_history_collector_selected() {
            "resume_b06_f1_after_history_collector_h6"
        } else if before_worker {
            "resume_b06_f1_before_worker_completion_h5"
        } else if before_prepare {
            "resume_b06_f1_before_prepare_h3"
        } else if guarded_bootstrap {
            "resume_b06_f1_guarded_bootstrap_h2"
        } else if first_protection {
            "resume_b06_f1_first_protection_h2"
        } else if pre_protection {
            "resume_b06_f1_pre_protection_h2"
        } else if pre_enrollment {
            "resume_b06_f1_pre_enrollment_h2"
        } else {
            "resume_b06_f1_h2"
        }
    );
    assert_eq!(
        response["height"],
        if effectful_tail12_selected() {
            11
        } else if original_submit11_selected() {
            9
        } else if original_submit_continuation_selected() {
            8
        } else if after_history_collector_selected() {
            6
        } else if before_worker {
            5
        } else if before_prepare {
            3
        } else {
            2
        }
    );
    assert_eq!(response["new_signatures"], 0);
    assert_eq!(response["block_hash_hex"], hex::encode(tip.native_tip()));
    (fixture, Some(driver))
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
    (2..=14)
        .rev()
        .find(|h| {
            root()
                .join(format!("native/independent-pin-{h}.json"))
                .exists()
        })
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
    if height == 2 {
        history.join("manifest.json")
    } else if height == 6 && after_history_collector_selected() {
        history.join("manifest-6-continuation09.json")
    } else {
        history.join(format!("manifest-{height}.json"))
    }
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
        .prepare_with_context(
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

/// F1 owns only these service process groups. All waits share the outer action
/// cutoff; Drop stops and reaps them inside the separately reserved cleanup.
struct F1Service(std::process::Child);
impl F1Service {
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
    fn wait_path(&mut self, path: &Path, deadline: Instant) {
        while !path.exists() {
            assert!(
                self.0.try_wait().unwrap().is_none(),
                "owned F1 service stopped"
            );
            assert!(
                Instant::now() < deadline,
                "parent action cutoff at service startup"
            );
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
impl Drop for F1Service {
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
    let limit: u64 = std::env::var("CEC_B06_F1_CLEANUP_DEADLINE_NS")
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
fn services(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    deadline: Instant,
    pre_protection: bool,
) -> F1Service {
    assert!(Instant::now() < deadline);
    let staging = root().join("w");
    if !pre_protection {
        mkdir(&staging);
    }
    let staging = staging.join("p");
    if !pre_protection {
        mkdir(&staging);
    }
    selected
        .with_service_bootstrap(|original, backend, receive, change, _| {
            for (name, bytes) in [
                ("original", original.as_slice()),
                ("recovery-backend", backend.as_slice()),
                ("receive-key.cipher", receive),
                ("change-key.cipher", change),
            ] {
                if pre_protection {
                    assert_eq!(fs::read(staging.join(name)).unwrap(), bytes);
                } else {
                    put(&staging.join(name), bytes);
                }
            }
            Ok(())
        })
        .unwrap();
    let mut plan = b"PNDRW03STAGE\x01".to_vec();
    plan.push(1);
    for path in [
        root(),
        &root().join("clock"),
        &fixture.roles["archive"].path,
    ] {
        common::path_blob(&mut plan, path);
    }
    plan.extend(hex::decode(&fixture.roles["archive"].sha256_hex).unwrap());
    plan.extend([1, 0]);
    let path = root().join("services.plan");
    if pre_protection {
        assert_eq!(fs::read(&path).unwrap(), plan);
    } else {
        put(&path, &plan);
    }
    let mut service = F1Service::start(
        &fixture.roles["coordinator"],
        &[std::ffi::OsStr::new("--local-current"), path.as_os_str()],
        if original_submit_continuation_selected() {
            if recovery24_selected() {
                "coordinator-continuation24"
            } else if recovery23_selected() {
                "coordinator-continuation23"
            } else if recovery22_selected() {
                "coordinator-continuation22"
            } else if recovery21_selected() {
                "coordinator-continuation21"
            } else if recovery20_selected() {
                "coordinator-continuation20"
            } else if recovery19_selected() {
                "coordinator-continuation19"
            } else if recovery18_selected() {
                "coordinator-continuation18"
            } else if recovery17_selected() {
                "coordinator-continuation17"
            } else if recovery16_selected() {
                "coordinator-continuation16"
            } else if recovery15_selected() {
                "coordinator-continuation15"
            } else if effectful_tail14_selected() {
                "coordinator-continuation14"
            } else if effectful_tail13_selected() {
                "coordinator-continuation13"
            } else if effectful_tail12_selected() {
                "coordinator-continuation12"
            } else if original_submit11_selected() {
                "coordinator-continuation11"
            } else {
                "coordinator-continuation10"
            }
        } else if after_history_collector_selected() {
            "coordinator-continuation09"
        } else if worker_rejoin_selected() {
            "coordinator-continuation08"
        } else if before_worker_completion_selected() {
            "coordinator-continuation07"
        } else if before_prepare_selected() {
            "coordinator-continuation06"
        } else if guarded_bootstrap_selected() {
            "coordinator-continuation05"
        } else if first_protection_selected() {
            "coordinator-continuation04"
        } else if pre_protection {
            "coordinator-continuation03"
        } else {
            "coordinator"
        },
        deadline,
    );
    service.wait_path(&root().join("p/c.sock"), deadline);
    service
}
fn node_services(fixture: &NativeFixture, deadline: Instant) -> Vec<F1Service> {
    mkdir(Path::new("/tmp/b06-f1-api"));
    // Release the original writer owners, then reopen those SAME durable rows in
    // ordinary node binaries. No key, journal or database is cloned.
    drop(fixture.certificates.borrow_mut().take());
    let authorization: Value =
        serde_json::from_slice(&fs::read(authorization_path(fixture)).unwrap()).unwrap();
    let nodes = authorization["nodes"].as_array().unwrap();
    let routes = nodes
        .iter()
        .map(|n| json!({"peer_id":n["transport_peer_id"],"address":n["transport_address"]}))
        .collect::<Vec<_>>();
    let cut = selected_cut();
    let pin = root().join(format!("native/independent-pin-{cut}.json"));
    let mut services = Vec::new();
    for (i, node) in nodes.iter().enumerate() {
        let directory = root().join(format!("native/validators/v{i}"));
        let guard = directory.join("native-guard");
        if original_submit_continuation_selected() {
            // Reuse and authenticate the original stopped native continuity;
            // neither the directory nor any guard record is reset or replaced.
            crate::pndr_owner_setup::private_directory(&guard).unwrap();
        } else {
            mkdir(&guard);
        }
        let config = json!({"schema":"cec-node-config-v1","pndr_local_authorization":authorization_path(fixture),
            "dpos_b06_financial_history":{"schema":"cec-dpos-b06-f1-financial-history-v1","acquisition_source":"native-selected-independent-header-pin","expected_anchor_height":cut,"verification_budget_ms":deadline.saturating_duration_since(Instant::now()).as_millis().min(60000) as u64,"blocks":fixture.history,"independent_pin":pin,"independent_pin_sha256_hex":hex::encode(sha(&fs::read(&pin).unwrap()))},
            "engine_genesis":fixture.engine,"engine_genesis_sha256_hex":hex::encode(fixture.genesis.engine_sha256()),"config_hash_hex":hex::encode(fixture.genesis.ledger().context().config),"native_observer":fixture.roles["helper"].path,"profile_dir":root().join("native/profile"),
            "database":root().join(format!("native/cec-certificates/db-{i}")),"identity":root().join(format!("native/cec-certificates/identity-{i}")),"transport_key":directory.join("transport-key"),"metrics_token":directory.join("metrics-token"),
            "abci_address":node["abci_address"],"api_address":node["api_address"],"private_api_unix":if i==0{Some(PathBuf::from("/tmp/b06-f1-api/socket"))}else{None},"engine_rpc":node["engine_rpc"],"engine_node_id":node["engine_node_id"],"routes":routes,
            "anchor_sync":{"run_id":authorization["run_id"],"guard_directory":guard,"sources":nodes.iter().enumerate().filter(|(j,_)|*j!=i).map(|(_,n)|json!({"node_id":n["engine_node_id"],"rpc":n["engine_rpc"]})).collect::<Vec<_>>()},
            "verification_workers":2,"proof_threads":2,"collector_workers":1,"max_pending":8,"max_per_peer":8,"request_timeout_ms":30000,"minimum_free_disk_bytes":1073741824});
        let path = directory.join(if original_submit_continuation_selected() {
            if original_submit11_selected() {
                "b06-node-config-continuation11.json"
            } else {
                "b06-node-config-continuation10.json"
            }
        } else {
            "b06-node-config.json"
        });
        if original_submit_continuation_selected() {
            let mut original: Value =
                serde_json::from_slice(&fs::read(directory.join("b06-node-config.json")).unwrap())
                    .unwrap();
            let mut current = config.clone();
            assert!(original
                .as_object_mut()
                .unwrap()
                .remove("dpos_b06_financial_history")
                .is_some());
            assert!(current
                .as_object_mut()
                .unwrap()
                .remove("dpos_b06_financial_history")
                .is_some());
            assert_eq!(
                original, current,
                "continuation changes only exact fresh signed history selection"
            );
        }
        save(&path, &config);
        services.push(F1Service::start(
            &fixture.roles["node"],
            &[std::ffi::OsStr::new("--config"), path.as_os_str()],
            &if original_submit_continuation_selected() {
                format!("node-{i}{}", submit_suffix())
            } else {
                format!("node-{i}")
            },
            deadline,
        ));
    }
    for (i, service) in services.iter_mut().enumerate() {
        if i == 0 {
            service.wait_path(&PathBuf::from("/tmp/b06-f1-api/socket"), deadline);
            continue;
        }
        let address = nodes[i]["api_address"].as_str().unwrap().parse().unwrap();
        loop {
            assert!(
                Instant::now() < deadline,
                "actual Node readiness exceeded parent cutoff"
            );
            assert!(
                service.0.try_wait().unwrap().is_none(),
                "actual Node stopped before readiness"
            );
            if cec_api::http::post_blocking(
                address,
                &cec_api::Request::GetHealth,
                65536,
                Duration::from_millis(500),
            )
            .and_then(cec_api::Response::into_result)
            .is_ok()
            {
                break;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
    }
    services
}

/// DATA from the same complete private writer histories immediately before the
/// ordinary Node owners reopen them. Audit02 is retained context, not authority
/// to overlook a subsequent duty or an incomplete original database.
fn original_submit11_writer_audit(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    transaction: Id,
) {
    assert!(original_submit11_selected());
    for i in 0..4 {
        for name in [
            format!("native/cec-certificates/db-{i}/CURRENT"),
            format!("native/cec-certificates/db-{i}/IDENTITY"),
            format!("native/cec-certificates/identity-{i}/cec-continuity.bin"),
            format!("native/cec-certificates/identity-{i}/cec-signing-key.bin"),
        ] {
            let meta = fs::symlink_metadata(root().join(name)).unwrap();
            assert!(meta.is_file() && !meta.file_type().is_symlink());
        }
    }
    let writers = open_writers(fixture);
    let mut rows = Vec::new();
    for (i, writer) in writers.iter().enumerate() {
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(snapshot.height(), ledger.height());
        assert_eq!(snapshot.state_hash(), ledger.state_hash());
        assert_eq!(snapshot.root(), ledger.root());
        assert_eq!(
            writer.public_key().unwrap(),
            fixture.genesis.ledger().descriptor().members()[i].cec_public_key
        );
        let before = writer.status().unwrap();
        let guard = root().join(format!(
            "native/cec-certificates/identity-{i}/cec-continuity.bin"
        ));
        let guard_hash = sha(&fs::read(&guard).unwrap());
        let duties = writer.historical_payment_duties(transaction).unwrap();
        assert!(!duties.has_duty(), "original duty exists: observation only");
        assert_eq!(before.reserve_count, 0);
        assert!(!before.signing_halted);
        assert!(writer.pending_votes().unwrap().is_empty());
        let facts = writer.financial_candidate_status(transaction).unwrap();
        assert!(!facts.payment_known && !facts.fact_known && facts.restriction_count == 0);
        assert!(writer
            .artifact("checkpoint_tx", &transaction)
            .unwrap()
            .is_none());
        assert!(writer
            .checkpoint_record(ledger.height() + 1)
            .unwrap()
            .is_none());
        for kind in [
            cec_store::ArtifactKind::Payment,
            cec_store::ArtifactKind::ReservationCertificate,
            cec_store::ArtifactKind::Receipt,
        ] {
            assert!(writer.artifacts(kind, transaction, 64).unwrap().is_empty());
        }
        let after = writer.status().unwrap();
        assert_eq!(before.durable_sequence, after.durable_sequence);
        assert_eq!(before.reserve_count, after.reserve_count);
        assert_eq!(sha(&fs::read(&guard).unwrap()), guard_hash);
        rows.push(json!({"writer":i,"private_history_replayed":true,"height":snapshot.height(),
            "state_hash":hex::encode(snapshot.state_hash()),"root":hex::encode(snapshot.root()),
            "durable_sequence_before":before.durable_sequence,"durable_sequence_after":after.durable_sequence,
            "historical_duties_present":false,"historical_duties":{
                "ordinary_intents":duties.ordinary_intents,"ordinary_unsigned_intents":duties.ordinary_unsigned_intents,
                "ordinary_votes":duties.ordinary_votes,"financial_continuations":duties.financial_continuations,
                "financial_unsigned_continuations":duties.financial_unsigned_continuations,"financial_votes":duties.financial_votes,
                "outbox_rows":duties.outbox_rows,"pending_outbox_rows":duties.pending_outbox_rows,
                "reservation_history_rows":duties.reservation_history_rows,"authority_reservation_history_rows":duties.authority_reservation_history_rows,
                "active_reservation_rows":duties.active_reservation_rows,"local_reservation":duties.local_reservation,"financial_dependency":duties.financial_dependency},
            "reserve_count":0,"pending_votes":0,
            "payment_known":false,"fact_known":false,"restriction_count":0,"proposal_present":false,
            "checkpoint_artifact_present":false,"guard_sha256":hex::encode(guard_hash)}));
    }
    save(
        &root().join("native/original-submit11-writer-audit.json"),
        &json!({
        "schema":"cec-dpos-b06-f1-original-submit11-current-writer-data-v1",
        "transaction":hex::encode(transaction),"writers":rows,"retry_authority":false}),
    );
}

/// One request is retained before each real owner API dispatch. There is no
/// retry/reissue path: interruption preserves the exact request and any response
/// for reconciliation of that original handover.
fn handover11_call(
    fixture: &NativeFixture,
    sequence: &mut usize,
    writer: usize,
    label: &str,
    request: cec_api::Request,
    deadline: Instant,
) -> Value {
    let stem = format!("native/handover11-{:03}-v{writer}-{label}", *sequence);
    *sequence += 1;
    let body = serde_json::to_vec(&request).unwrap();
    put(&root().join(format!("{stem}-request.json")), &body);
    let token = Zeroizing::new(
        fs::read_to_string(root().join(format!("native/validators/v{writer}/metrics-token")))
            .unwrap(),
    );
    assert_eq!(token.len(), 64);
    let authorization = Zeroizing::new(format!("Bearer {}", token.as_str()));
    let permit: Value =
        serde_json::from_slice(&fs::read(authorization_path(fixture)).unwrap()).unwrap();
    let remaining = deadline.saturating_duration_since(Instant::now());
    assert!(!remaining.is_zero());
    let allowance = remaining.min(Duration::from_secs(30));
    // Reuse the fixture's bounded real HTTP framing; the owner header remains
    // private in memory and is never part of a retained request or diagnostic.
    let mut wire = Zeroizing::new(format!("POST /v0 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nAuthorization: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", authorization.as_str(), body.len()).into_bytes());
    wire.extend(body);
    let raw = if writer == 0 {
        let path = PathBuf::from("/tmp/b06-f1-api/socket");
        let selected = cec_core::local_socket::PinnedSocketPath::new(&path).unwrap();
        let mut stream = std::os::unix::net::UnixStream::connect(selected.kernel_path()).unwrap();
        selected.check_current().unwrap();
        stream.set_read_timeout(Some(allowance)).unwrap();
        stream.set_write_timeout(Some(allowance)).unwrap();
        stream.write_all(&wire).unwrap();
        let response = http_message(&mut stream, 16 * 1024 * 1024);
        selected.check_current().unwrap();
        response
    } else {
        let address = permit["nodes"][writer]["api_address"]
            .as_str()
            .unwrap()
            .parse()
            .unwrap();
        let mut stream = std::net::TcpStream::connect_timeout(&address, allowance).unwrap();
        stream.set_read_timeout(Some(allowance)).unwrap();
        stream.set_write_timeout(Some(allowance)).unwrap();
        stream.write_all(&wire).unwrap();
        http_message(&mut stream, 16 * 1024 * 1024)
    };
    put(&root().join(format!("{stem}-response.json")), &raw);
    assert!(Instant::now() < deadline);
    serde_json::from_slice::<cec_api::Response>(http_body(&raw))
        .unwrap()
        .into_result()
        .unwrap()
}

fn original_submit11_handover(
    fixture: &NativeFixture,
    ledger: &cec_ledger::Ledger,
    deadline: Instant,
) {
    use cec_api::dpos_p5::{Action, RecordKind};
    use cec_core::handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition};
    let started = Instant::now();
    let capacity = Capacity::DposB03Local;
    let mut sequence = 0;
    let mut views = Vec::new();
    let mut statuses = Vec::new();
    for i in 0..4 {
        let status = handover11_call(
            fixture,
            &mut sequence,
            i,
            "status-before",
            cec_api::Request::DposP5Control {
                action: Action::Status {},
            },
            deadline,
        );
        assert_eq!(status["financial_ready"], false);
        assert_eq!(status["sealed"], false);
        assert!(
            status["pending_transition_b64"].is_null() && status["installed_root_hex"].is_null(),
            "partial original handover requires reconciliation"
        );
        statuses.push(status);
        views.push(handover11_call(
            fixture,
            &mut sequence,
            i,
            "transition",
            cec_api::Request::DposP5Control {
                action: Action::Transition {},
            },
            deadline,
        ));
    }
    for view in &views {
        assert_eq!(view, &views[0]);
    }
    assert_eq!(views[0]["pending"], false);
    let transition_raw =
        cec_api::decode(views[0]["transition_b64"].as_str().unwrap(), 1024).unwrap();
    let transition = Transition::decode_with_capacity(&transition_raw, capacity).unwrap();
    assert_eq!(transition.context, ledger.context());
    assert_eq!(
        transition.encode_with_capacity(capacity).unwrap(),
        transition_raw
    );
    assert_eq!(
        views[0]["transition_id_hex"],
        hex::encode(transition.id_with_capacity(capacity).unwrap())
    );
    let old = ledger
        .cec_roster_at(transition.old.tag.effective_height)
        .unwrap();
    let target = ledger
        .cec_roster_at(transition.target.tag.effective_height)
        .unwrap();
    assert_eq!(old.authority_tag(), Some(transition.old.tag));
    assert_eq!(target.authority_tag(), Some(transition.target.tag));
    transition
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    for (snapshot, roster) in [(&transition.old, &old), (&transition.target, &target)] {
        assert_eq!(
            snapshot.members,
            roster
                .keys()
                .enumerate()
                .map(|(i, key)| (key, roster.power(i as u32)))
                .collect::<Vec<_>>()
        );
    }
    let writer_for = |key: Id| {
        fixture
            .genesis
            .ledger()
            .descriptor()
            .members()
            .iter()
            .position(|member| member.cec_public_key == key)
            .unwrap()
    };
    let old_slots = transition.old.active_signers().collect::<Vec<_>>();
    let target_slots = transition.target.active_signers().collect::<Vec<_>>();
    for status in &statuses {
        assert_eq!(
            status["effective_authority_hex"],
            hex::encode(transition.target.tag.encode())
        );
        assert_eq!(
            status["financial_authority_hex"],
            hex::encode(transition.old.tag.encode())
        );
    }
    assert!(
        target_slots
            .iter()
            .all(|slot| transition.old.contains_signer(*slot)),
        "new target requires separately authorized join/observe"
    );
    save(
        &root().join("native/handover11-plan.json"),
        &json!({"schema":"cec-dpos-b06-f1-real-node-handover-plan-v1",
        "height":ledger.height(),"state_hash":hex::encode(ledger.state_hash()),"transition":views[0],"old_signers":old_slots,"target_signers":target_slots}),
    );
    let mut reports = Vec::new();
    for slot in &old_slots {
        let i = writer_for(transition.old.members[*slot as usize].0);
        let result = handover11_call(
            fixture,
            &mut sequence,
            i,
            "seal",
            cec_api::Request::DposP5Control {
                action: Action::SealTransition {
                    transition_b64: cec_api::encode(&transition_raw),
                },
            },
            deadline,
        );
        let report = Report::decode_with_capacity(
            &cec_api::decode(
                result["report_b64"].as_str().unwrap(),
                capacity.max_report_bytes(),
            )
            .unwrap(),
            capacity,
        )
        .unwrap();
        assert_eq!(report.transition, transition);
        assert_eq!(report.signer, *slot);
        reports.push(report);
    }
    let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
    manifest
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let manifest_raw = manifest.encode_with_capacity(capacity).unwrap();
    put(
        &root().join("native/handover11-manifest.bin"),
        &manifest_raw,
    );
    let manifest_root = manifest.root_with_capacity(capacity).unwrap();
    let upload = |sequence: &mut usize, i, kind, raw: &[u8]| {
        let hash = hex::encode(sha(raw));
        for (chunk_index, chunk) in raw.chunks(64 * 1024).enumerate() {
            let response = handover11_call(
                fixture,
                sequence,
                i,
                "upload",
                cec_api::Request::DposP5Control {
                    action: Action::Upload {
                        record: kind,
                        sha256_hex: hash.clone(),
                        total_bytes: raw.len().try_into().unwrap(),
                        offset: (chunk_index * 64 * 1024).try_into().unwrap(),
                        chunk_b64: cec_api::encode(chunk),
                    },
                },
                deadline,
            );
            assert_eq!(
                response["received_bytes"],
                (chunk_index * 64 * 1024 + chunk.len()) as u64
            );
            assert_eq!(
                response["complete"],
                chunk_index * 64 * 1024 + chunk.len() == raw.len()
            );
        }
        hash
    };
    let mut acks = Vec::new();
    for slot in &target_slots {
        let i = writer_for(transition.target.members[*slot as usize].0);
        let hash = upload(&mut sequence, i, RecordKind::Manifest, &manifest_raw);
        let result = handover11_call(
            fixture,
            &mut sequence,
            i,
            "install",
            cec_api::Request::DposP5Control {
                action: Action::Install { sha256_hex: hash },
            },
            deadline,
        );
        assert_eq!(result["installed_root_hex"], hex::encode(manifest_root));
        let ack = InstallAck::decode_with_capacity(
            &cec_api::decode(result["ack_b64"].as_str().unwrap(), 2048).unwrap(),
            capacity,
        )
        .unwrap();
        assert_eq!(ack.signer, *slot);
        acks.push(ack);
    }
    let completion = Completion { manifest, acks };
    completion
        .verify_with_capacity(&old, &target, capacity)
        .unwrap();
    let completion_raw = completion.encode_with_capacity(capacity).unwrap();
    put(
        &root().join("native/handover11-completion.bin"),
        &completion_raw,
    );
    for slot in &target_slots {
        let i = writer_for(transition.target.members[*slot as usize].0);
        let hash = upload(&mut sequence, i, RecordKind::Completion, &completion_raw);
        let result = handover11_call(
            fixture,
            &mut sequence,
            i,
            "release",
            cec_api::Request::DposP5Control {
                action: Action::Release { sha256_hex: hash },
            },
            deadline,
        );
        assert_eq!(result["released"], true);
        let status = handover11_call(
            fixture,
            &mut sequence,
            i,
            "status-after",
            cec_api::Request::DposP5Control {
                action: Action::Status {},
            },
            deadline,
        );
        assert_eq!(status["financial_ready"], true);
        assert_eq!(status["installed_root_hex"], hex::encode(manifest_root));
        let health = handover11_call(
            fixture,
            &mut sequence,
            i,
            "health-after",
            cec_api::Request::GetHealth,
            deadline,
        );
        assert_eq!(health["ready"], true);
        assert_eq!(health["financial"]["ready"], true);
        assert_eq!(
            health["financial"]["installed_root_hex"],
            hex::encode(manifest_root)
        );
        assert_eq!(health["signing_halted"], false);
    }
    save(
        &root().join("native/handover11-result.json"),
        &json!({"schema":"cec-dpos-b06-f1-real-node-handover-v1",
        "transition_id":hex::encode(transition.id_with_capacity(capacity).unwrap()),"manifest_root":hex::encode(manifest_root),
        "completion_root":hex::encode(completion.root_with_capacity(capacity).unwrap()),"reports":old_slots.len(),"acks":target_slots.len(),"api_requests":sequence,
        "elapsed_ms":started.elapsed().as_millis(),"financial_ready":true,"readiness_asserted_by_caller":false}),
    );
}

fn http_message(stream: &mut impl Read, maximum: usize) -> Vec<u8> {
    let mut bytes = Vec::new();
    let mut buf = [0; 8192];
    let mut target = None;
    loop {
        let count = stream.read(&mut buf).unwrap();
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
            return bytes;
        }
    }
}
fn http_body(raw: &[u8]) -> &[u8] {
    let end = raw.windows(4).position(|b| b == b"\r\n\r\n").unwrap();
    &raw[end + 4..]
}
fn actual_unix_request(raw: &[u8]) -> Vec<u8> {
    use std::os::unix::net::UnixStream;
    let path = PathBuf::from("/tmp/b06-f1-api/socket");
    let selected = cec_core::local_socket::PinnedSocketPath::new(&path).unwrap();
    let mut upstream = UnixStream::connect(selected.kernel_path()).unwrap();
    selected.check_current().unwrap();
    upstream
        .set_read_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    upstream
        .set_write_timeout(Some(Duration::from_secs(2)))
        .unwrap();
    upstream.write_all(raw).unwrap();
    http_message(&mut upstream, 256 * 1024)
}
fn query_actual_node(tx: &str) -> Value {
    let body = serde_json::to_vec(&cec_api::Request::GetPaymentStatus {
        tx_id_hex: tx.into(),
    })
    .unwrap();
    let mut request=format!("POST /v0 HTTP/1.1\r\nHost: localhost\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).into_bytes();
    request.extend(body);
    let response = actual_unix_request(&request);
    serde_json::from_slice::<cec_api::Response>(http_body(&response))
        .unwrap()
        .into_result()
        .unwrap()
}
struct LostReplyProxy {
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
    accepted: std::sync::mpsc::Receiver<Value>,
}
impl LostReplyProxy {
    fn start(deadline: Instant) -> Self {
        use std::sync::atomic::Ordering;
        let listener = std::net::TcpListener::bind("127.0.0.1:29300").unwrap();
        listener.set_nonblocking(true).unwrap();
        let stop = Arc::new(AtomicBool::new(false));
        let done = stop.clone();
        let (tx, rx) = std::sync::mpsc::sync_channel(1);
        let thread = std::thread::spawn(move || {
            let mut submitted = false;
            while !done.load(Ordering::Acquire) && Instant::now() < deadline {
                let (mut downstream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(10));
                        continue;
                    }
                    Err(e) => panic!("private proxy accept failed: {e}"),
                };
                downstream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                downstream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let request = http_message(
                    &mut downstream,
                    2 * cec_nam::operation::MAX_CANDIDATE + 8192,
                );
                let typed: cec_api::Request = serde_json::from_slice(http_body(&request)).unwrap();
                let is_submit = matches!(typed, cec_api::Request::SubmitPayment { .. });
                if is_submit {
                    assert!(!submitted, "only original one Submit allowed");
                    submitted = true;
                    put(
                        &root().join("native/lost-reply-original-http-request"),
                        &request,
                    );
                }
                let response = actual_unix_request(&request);
                if is_submit {
                    put(
                        &root().join("native/lost-reply-actual-http-response"),
                        &response,
                    );
                    let reply: cec_api::Response =
                        serde_json::from_slice(http_body(&response)).unwrap();
                    let data = reply.into_result().unwrap();
                    let id = data["tx_id_hex"].as_str().unwrap();
                    loop {
                        assert!(Instant::now() < deadline);
                        let status = query_actual_node(id);
                        if status["receipt_b64"].as_str().is_some_and(|v| {
                            cec_api::decode(v, 64 * 1024).is_ok_and(|b| !b.is_empty())
                        }) {
                            save(
                                &root().join("native/lost-reply-actual-durable-receipt"),
                                &status,
                            );
                            tx.send(status).unwrap();
                            break;
                        }
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    // Real API accepted and real writer receipt is durable.
                    // Lose only this original transport reply after those effects.
                    drop(downstream);
                } else {
                    downstream.write_all(&response).unwrap();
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

fn history_service(fixture: &NativeFixture, deadline: Instant) -> F1Service {
    let cut = selected_cut();
    let manifest = selected_history_manifest(&fixture.history, cut);
    let digest = hex::encode(sha(&fs::read(&manifest).unwrap()));
    let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(remaining > 0);
    let lifetime = remaining.to_string();
    let mut service = F1Service::start(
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
        &format!(
            "history-h{cut}{}",
            if recovery24_selected() {
                "-continuation24"
            } else if recovery23_selected() {
                "-continuation23"
            } else if recovery22_selected() {
                "-continuation22"
            } else if recovery21_selected() {
                "-continuation21"
            } else if recovery20_selected() {
                "-continuation20"
            } else if recovery19_selected() {
                "-continuation19"
            } else if recovery18_selected() {
                "-continuation18"
            } else if recovery17_selected() {
                "-continuation17"
            } else if recovery16_selected() {
                "-continuation16"
            } else if recovery15_selected() {
                "-continuation15"
            } else if effectful_tail14_selected() {
                "-continuation14"
            } else if effectful_tail13_selected() {
                "-continuation13"
            } else if effectful_tail12_selected() {
                "-continuation12"
            } else if original_submit_continuation_selected() {
                submit_suffix()
            } else if after_history_collector_selected() {
                "-continuation09"
            } else if worker_rejoin_selected() {
                "-continuation08"
            } else if before_worker_completion_selected() {
                "-continuation07"
            } else if before_prepare_selected() {
                "-continuation06"
            } else if guarded_bootstrap_selected() {
                "-continuation05"
            } else if first_protection_selected() {
                "-continuation04"
            } else {
                ""
            }
        ),
        deadline,
    );
    while std::net::TcpStream::connect("127.0.0.1:29201").is_err() {
        assert!(service.0.try_wait().unwrap().is_none());
        assert!(Instant::now() < deadline);
        std::thread::sleep(Duration::from_millis(20));
    }
    service
}

fn authorization_path(fixture: &NativeFixture) -> PathBuf {
    let path = match fixture.history_trust.file_name().and_then(|s| s.to_str()) {
        Some("history-trust") => root().join("native/pndr-local-authorization.json"),
        Some("history-trust-verifier-02.json") => {
            root().join("native/pndr-local-authorization-verifier-02.json")
        }
        _ => panic!("explicit selected local authorization required"),
    };
    let selected = cj::encode(
        fixture
            .genesis
            .ledger()
            .descriptor()
            .local_pndr_authorization()
            .unwrap()
            .manifest(),
    )
    .unwrap();
    assert_eq!(sha(&fs::read(&path).unwrap()), sha(&selected));
    path
}

fn pin_file(path: &Path) -> Value {
    json!({"path":path,"sha256_hex":hex::encode(sha(&fs::read(path).unwrap()))})
}
/// Normal-build input is separately pinned by the native parent, before the
/// external caller sees the file. No private fixture constructor crosses here.
fn normal_runtime_config(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    card: &crate::pndr_recovery_kit::KitTrust,
) -> Value {
    let c = fixture.genesis.ledger().context();
    let owner = selected.directory();
    let settings = fixture.settings(selected);
    json!({"schema":crate::pndr_owner_runtime::SCHEMA,"owner_root":owner,"wallet_directory":owner.join("wallet"),"keyring_directory":owner.join("keyring"),
        "socket":root().join("o"),"open_mode":"published","expected":{"network_hex":hex::encode(c.network),"config_hex":hex::encode(c.config),"profile_hex":hex::encode(c.profile),"genesis_hex":hex::encode(fixture.genesis.ledger().genesis_hash())},
        "own_contact_root_hex":hex::encode(card.receive_root),"own_change_root_hex":hex::encode(card.change_root),"engine_genesis":pin_file(&fixture.engine),"profile_directory":root().join("native/profile"),
        "history_helper":fixture.roles["helper"].pin(),"history_blocks":fixture.history,"public_pages":owner.join("public-pages"),"contact_history_worker":fixture.roles["contact"].pin(),"seal_worker":fixture.roles["seal"].pin(),"escrow_worker":null,
        "services":common::settings_value(&settings),"release":{"mode":"local","authorization":pin_file(&authorization_path(fixture)),"api_address":"127.0.0.1:29300","maximum_response_bytes":65536,"timeout_ms":30000},"requests":null,
        "startup_timeout_seconds":120,"proof_timeout_seconds":300,"seal_timeout_ms":30000,"history_target":selected_cut()-1})
}
/// Run one fresh phase; never resend a previous phase on missing output. The
/// normal client retained its original request/UNKNOWN before touching IPC.
fn normal_phase(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    card: &crate::pndr_recovery_kit::KitTrust,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    phase: &str,
    command: Value,
    deadline: Instant,
) -> Value {
    let output_name = format!(
        "normal-{phase}{}",
        if original_submit_continuation_selected() {
            submit_suffix()
        } else if after_history_collector_selected() {
            "-continuation09"
        } else if worker_rejoin_selected() {
            "-continuation08"
        } else if before_worker_completion_selected() {
            "-continuation07"
        } else if before_prepare_selected() {
            "-continuation06"
        } else {
            ""
        }
    );
    assert!(Instant::now() < deadline);
    assert!(matches!(
        phase,
        "prepare" | "prove" | "submit" | "continue-submit"
    ));
    let pin = root().join(format!("native/independent-pin-{}.json", selected_cut()));
    let original_request_id = if phase == "continue-submit" {
        let path = selected
            .directory()
            .join("saved/normal-submit-continuation09-observation.cec");
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let result: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
        Some(result.local_request_id)
    } else {
        None
    };
    let input = json!({"schema":"cec-dpos-b06-f1-selected-caller-v1","vault_id":vault_id,"backend_id":account.backend.opaque_id,"setup_command_id":request.command_id,
        "engine_sha256":fixture.genesis.engine_sha256(),"config_hash":fixture.genesis.ledger().context().config,"authorization":{"path":authorization_path(fixture),"sha256":sha(&fs::read(authorization_path(fixture)).unwrap())},
        "archive":{"path":fixture.roles["archive"].path,"sha256":hex::decode(&fixture.roles["archive"].sha256_hex).unwrap()},
        "helper":fixture.roles["helper"].path,"helper_sha256":hex::decode(&fixture.roles["helper"].sha256_hex).unwrap(),"pin":pin,"pin_sha256":sha(&fs::read(&pin).unwrap()),
        "guard_mode":if root().join("host-continuity").exists(){"open"}else{"create"},"runtime_config":normal_runtime_config(fixture,selected,card),
        "phase":phase,"command":command,"original_request_id":original_request_id,"output_name":output_name});
    if before_prepare_selected() && phase == "prepare" {
        let previous: Value = serde_json::from_slice(
            &fs::read(root().join("native/normal-prepare-input.json")).unwrap(),
        )
        .unwrap();
        assert_eq!(previous["command"], input["command"]);
        assert!(
            previous["original_request_id"].is_null() && input["original_request_id"].is_null()
        );
        assert_eq!(input["guard_mode"], "create");
    }
    let raw = serde_json::to_vec(&input).unwrap();
    let carrier = Path::new("/inputs/f1-caller.json");
    // Previous immutable per-phase inputs stay retained under native/. Only the
    // untrusted carrier is replaced for the next independently pinned phase.
    put(
        &root()
            .join("native")
            .join(format!("{output_name}-input.json")),
        &raw,
    );
    if carrier.exists() {
        fs::remove_file(carrier).unwrap();
    }
    put(carrier, &raw);
    let captures = root().join("runtime-captures");
    if !captures.exists() {
        mkdir(&captures);
    }
    let stdout = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(captures.join(format!("{output_name}.stdout")))
        .unwrap();
    let stderr = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(captures.join(format!("{output_name}.stderr")))
        .unwrap();
    let mut child = std::process::Command::new(&fixture.roles["normal_caller"].path)
        .args([
            "--exact",
            "selected_real_clock_financial_phase",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_B06_F1_CALLER_SHA256", hex::encode(sha(&raw)))
        .stdin(std::process::Stdio::null())
        .stdout(stdout)
        .stderr(stderr)
        .spawn()
        .unwrap();
    let status = loop {
        if let Some(status) = child.try_wait().unwrap() {
            break status;
        }
        if Instant::now() >= deadline {
            // This child is the sole normal actor owner; retain its entire
            // namespace and original requests rather than start another child.
            panic!("normal child exceeded shared action deadline; controller owns finite cleanup");
        }
        std::thread::sleep(Duration::from_millis(25));
    };
    assert!(
        status.success(),
        "normal caller failed; original private captures retained"
    );
    let path = selected
        .directory()
        .join("saved")
        .join(format!("{output_name}-observation.cec"));
    let raw = selected
        .records()
        .open(
            &path,
            crate::protected_records::RecordPurpose::OperatorResult,
            &fs::read(&path).unwrap(),
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let result: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
    assert!(matches!(
        result.response.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    result.response.staking.unwrap()
}

fn trust_input(
    fixture: &NativeFixture,
    mode: cec_abci::client_trust::GuardMode,
) -> crate::native_chain_trust::NativeTrustInput {
    let cut = selected_cut();
    let pin = root().join(format!("native/independent-pin-{cut}.json"));
    crate::native_chain_trust::NativeTrustInput::new(
        sha(&fs::read(&pin).unwrap()),
        "B06-F1 independently selected retained producer transcript".into(),
        pin,
        fixture.roles["helper"].path.clone(),
        fixture.engine.clone(),
        fixture.history.clone(),
        root().join("host-continuity"),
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
    test_time: Option<u64>,
) -> (
    crate::native_session::NativeWallet,
    crate::interactive_authority::Session,
) {
    let env = fixture.environment();
    let (mut wallet, session) =
        crate::native_session::NativeWallet::begin_open(&root().join("vault"), vault_id)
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
    let input = trust_input(fixture, cec_abci::client_trust::GuardMode::Open);
    let provision =
        || wallet.provision_chain_trust(&session, fixture.genesis.clone(), &input, deadline);
    if let Some(time) = test_time {
        crate::native_chain_trust::test_bootstrap_clock(
            cec_ledger::ConsensusTime {
                seconds: time as i64,
                nanos: 0,
            },
            provision,
        )
        .unwrap();
    } else {
        provision().unwrap();
    }
    let runtime = serde_json::from_value(normal_runtime_config(
        fixture,
        wallet.selected(&session).unwrap(),
        &wallet
            .selected(&session)
            .unwrap()
            .retained_recovery_trust()
            .unwrap(),
    ))
    .unwrap();
    if let Err(error) = wallet.start(&session, runtime, deadline) {
        // Only public trust status and typed refusal enter the private capture.
        match wallet.current_chain_observation(&session) {
            Ok(_) => {
                eprintln!("B06_F1_START_REFUSED error={error:?} current_chain_observation=current")
            }
            Err(trust) => eprintln!(
                "B06_F1_START_REFUSED error={error:?} current_chain_observation_error={trust:?}"
            ),
        }
        panic!("native Start refused; retained original state remains authoritative");
    }
    (wallet, session)
}
fn set_clock(wallet: &crate::native_session::NativeWallet, time: Option<u64>) {
    wallet
        .authority
        .chain_trust()
        .unwrap()
        .unwrap()
        .set_test_time(time.map(|seconds| cec_ledger::ConsensusTime {
            seconds: seconds as i64,
            nanos: 0,
        }))
        .unwrap();
}
fn save_operator(
    client: &crate::runtime_client::RuntimeClient,
    original: &crate::runtime_client::RetainedCommand,
    response: crate::runtime_ipc::RuntimeResponse,
    name: &str,
) {
    let mut value =
        crate::runtime_client::OperatorResult::before_delivery(client, original).unwrap();
    value.response = response;
    let path = Path::new(binding::OWNER_ROOT)
        .join("saved")
        .join(format!("{name}.cec"));
    let output = client.reserve_output(&path, &value).unwrap();
    output.finish(&value).unwrap();
}
fn actor_dispatch_expiry(
    fixture: &NativeFixture,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    plan: &str,
    expiry: u64,
    deadline: Instant,
) {
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Prove { plan: plan.into() },
    };
    let preview = wallet.preview_command(&session, &command).unwrap();
    let approval = wallet.approve(&session, &preview).unwrap();
    let original = client.retain(command).unwrap();
    let (entered, release) = crate::runtime_actor::test_hold_b06_actor_dispatch(plan);
    let waiting = std::thread::spawn(move || {
        let response = client
            .deliver_once_authorized(&original, &approval)
            .unwrap();
        (client, original, response)
    });
    entered
        .recv_timeout(
            deadline
                .saturating_duration_since(Instant::now())
                .min(Duration::from_secs(25)),
        )
        .unwrap();
    set_clock(&wallet, Some(expiry));
    release.try_send(()).unwrap();
    let (client, original, response) = waiting.join().unwrap();
    assert!(matches!(
        response.status,
        crate::runtime_ipc::ResponseStatus::Refused
    ));
    assert!(matches!(
        response.error_code,
        Some(crate::runtime_ipc::ResponseCode::ChainTrustGuarded)
    ));
    save_operator(&client, &original, response, "actor-dispatch-expired");
    let observed = client.query_original(&original).unwrap();
    let data = observed.staking.unwrap();
    assert_eq!(data["proof_started"], false);
    assert!(data["transaction"].is_null() && data["candidate_sha256"].is_null());
    drop(client);
    let report = wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
}
fn worker_completion_expiry(
    fixture: &NativeFixture,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    plan: &str,
    prepare_request_id: Option<&str>,
    expiry: u64,
    deadline: Instant,
) {
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    if let Some(original_id) = prepare_request_id {
        let original = client.load(original_id).unwrap();
        let entitlement: Value = serde_json::from_slice(
            &fs::read(root().join("native/owner-entitlement.json")).unwrap(),
        )
        .unwrap();
        match original.command() {
            crate::runtime_ipc::TypedRuntimeCommand::Staking {
                operation:
                    crate::dpos_owner::Command::Adopt {
                        fee,
                        entitlement: source,
                        admission: crate::WalletAdmissionPolicy::NoExpiration,
                    },
            } => {
                assert_eq!(*fee, 0);
                assert_eq!(source, entitlement["entitlement"].as_str().unwrap());
            }
            _ => panic!("retained Prepare request is not the exact original Adopt"),
        }
    }
    let lookup = client
        .retain(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupPlan { plan: plan.into() },
        })
        .unwrap();
    let lookup_reply = client.deliver_once(&lookup).unwrap();
    assert!(matches!(
        lookup_reply.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let observed = lookup_reply.staking.as_ref().unwrap();
    assert_eq!(observed["plan"], plan);
    assert_eq!(observed["proof_started"], false);
    assert!(observed["transaction"].is_null() && observed["candidate_sha256"].is_null());
    save_operator(
        &client,
        &lookup,
        lookup_reply,
        "worker-original-plan-audited",
    );
    let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Prove { plan: plan.into() },
    };
    let preview = wallet.preview_command(&session, &command).unwrap();
    let approval = wallet.approve(&session, &preview).unwrap();
    let original = client.retain(command).unwrap();
    let selected: Id = hex::decode(plan).unwrap().try_into().unwrap();
    let (entered, release) =
        crate::pndr_owner_runtime::test_hold_b06_proof_completion(selected).unwrap();
    let response = client
        .deliver_once_authorized(&original, &approval)
        .unwrap();
    save_operator(&client, &original, response, "worker-original-queued");
    let (actual, candidate) = entered
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap();
    assert_eq!(actual, selected);
    set_clock(&wallet, Some(expiry));
    release.try_send(()).unwrap();
    loop {
        assert!(Instant::now() < deadline);
        let observed = client.query_original(&original).unwrap();
        if let Some(data) = observed.staking {
            if data["candidate_sha256"] == hex::encode(candidate) && data["transaction"].is_null() {
                save_operator(
                    &client,
                    &original,
                    client.query_original(&original).unwrap(),
                    "worker-expired-retained",
                );
                break;
            }
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    assert!(matches!(
        wallet.current_chain_observation(&session),
        Err(crate::native_chain_trust::NativeTrustError::Verification(
            cec_abci::client_trust::ClientTrustError::Expired
        ))
    ));
    drop(client);
    let report = wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 1);
    assert_eq!(report.network_jobs_started, 0);
    assert!(report.stale_results_retained + report.deferred_results_retained > 0);
}

fn post_effect_expiry(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    plan: &str,
    transaction: &str,
    expiry: u64,
    deadline: Instant,
) {
    if original_submit_continuation_selected() {
        let path = request.directory.join(format!(
            "saved/normal-continue-submit{}-observation.cec",
            submit_suffix()
        ));
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let result: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
        let data = result.response.staking.unwrap();
        assert_eq!(data["plan"], plan);
        assert_eq!(data["transaction"], transaction);
        assert_eq!(data["submission_reply"]["submission"]["status"], "UNKNOWN");
        assert_eq!(
            data["submission_continuation"]["result"]["submission"]["status"],
            "UNKNOWN"
        );
        // Actual typed expiry and same-actor no-send observation ran inside the
        // separate normal caller before lifecycle Lock. No later actor is opened.
        return;
    }
    let path = request
        .directory
        .join(if original_submit_continuation_selected() {
            if original_submit11_selected() {
                "saved/normal-continue-submit-continuation11.cec"
            } else {
                "saved/normal-continue-submit-continuation10.cec"
            }
        } else if after_history_collector_selected() {
            "saved/normal-submit-continuation09.cec"
        } else if worker_rejoin_selected() {
            "saved/normal-submit-continuation08.cec"
        } else if before_worker_completion_selected() {
            "saved/normal-submit-continuation07.cec"
        } else if before_prepare_selected() {
            "saved/normal-submit-continuation06.cec"
        } else {
            "saved/normal-submit.cec"
        });
    let bytes = selected
        .records()
        .open(
            &path,
            crate::protected_records::RecordPurpose::OperatorResult,
            &fs::read(&path).unwrap(),
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let result: crate::runtime_client::OperatorResult = serde_json::from_slice(&bytes).unwrap();
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    let original = client.load(&result.local_request_id).unwrap();
    let request_file = client.request_file(&original).unwrap();
    let receipt_file = client.receipt_file(&original).unwrap();
    let before = (
        fs::read(&request_file).unwrap(),
        fs::read(&receipt_file).unwrap(),
    );
    set_clock(&wallet, Some(expiry));
    assert!(matches!(
        wallet.current_chain_observation(&session),
        Err(crate::native_chain_trust::NativeTrustError::Verification(
            cec_abci::client_trust::ClientTrustError::Expired
        ))
    ));
    let observed = client.query_original(&original).unwrap();
    assert!(matches!(
        observed.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let data = observed.staking.as_ref().unwrap();
    assert_eq!(data["plan"], plan);
    assert_eq!(data["transaction"], transaction);
    assert!(data["confirmed"].is_null());
    assert_eq!(data["submission_reply"]["submission"]["status"], "UNKNOWN");
    if original_submit_continuation_selected() {
        assert_eq!(
            data["submission_continuation"]["result"]["submission"]["status"],
            "UNKNOWN"
        );
        assert_eq!(data["submission_continuation"]["result"]["plan"], plan);
        assert_eq!(
            data["submission_continuation"]["result"]["transaction"],
            transaction
        );
    }
    save_operator(
        &client,
        &original,
        observed,
        "posteffect-expired-original-query",
    );
    assert_eq!(
        before,
        (
            fs::read(&request_file).unwrap(),
            fs::read(&receipt_file).unwrap()
        )
    );
    assert!(client.deliver_once(&original).is_err());
    assert_eq!(
        before,
        (
            fs::read(&request_file).unwrap(),
            fs::read(&receipt_file).unwrap()
        )
    );
    drop(client);
    let report = wallet.close().unwrap().unwrap();
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
}

fn wait_real_time(target: u64, deadline: Instant) {
    while SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        < target
    {
        assert!(
            Instant::now() < deadline,
            "real clock catchup exceeded shared action allowance"
        );
        std::thread::sleep(Duration::from_millis(50));
    }
}
fn native_confirm_and_pause(
    fixture: &NativeFixture,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    plan: &str,
    deadline: Instant,
) {
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Confirm { plan: plan.into() },
    };
    let preview = wallet.preview_command(&session, &command).unwrap();
    let approval = wallet.approve(&session, &preview).unwrap();
    let original = client.retain(command).unwrap();
    let reply = client
        .deliver_once_authorized(&original, &approval)
        .unwrap();
    save_operator(&client, &original, reply, "original-confirm-request");
    let observation = client
        .retain(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupConfirmation { plan: plan.into() },
        })
        .unwrap();
    let _first = client.deliver_once(&observation).unwrap();
    loop {
        assert!(Instant::now() < deadline);
        let reply = client.query_original(&observation).unwrap();
        if reply
            .staking
            .as_ref()
            .is_some_and(|v| v["completed"] == true || v["confirmed"].is_array())
        {
            save_operator(&client, &original, reply, "original-confirm-observed");
            break;
        }
        std::thread::sleep(Duration::from_millis(50));
    }
    let pause = client.pause().unwrap();
    let preview = wallet.preview_command(&session, pause.command()).unwrap();
    let approval = wallet.approve(&session, &preview).unwrap();
    let _transport = client.deliver_once_authorized(&pause, &approval).unwrap();
    save_source_quiescence(fixture, &wallet, &session, &client, &pause, true, deadline);
    drop(client);
    let report = wallet.close().unwrap().unwrap();
    assert!(report.terminal_error.is_none());
}

/// Pause's short transport wait may expire while the genuine backend persists
/// policy and refreshes its selected archive. Preserve that transport record;
/// only authenticated current policy owns the separate quiescence observation.
fn save_source_quiescence(
    fixture: &NativeFixture,
    wallet: &crate::native_session::NativeWallet,
    session: &crate::interactive_authority::Session,
    client: &crate::runtime_client::RuntimeClient,
    pause: &crate::runtime_client::RetainedCommand,
    newly_delivered: bool,
    deadline: Instant,
) {
    assert!(matches!(
        pause.command(),
        crate::runtime_ipc::TypedRuntimeCommand::Pause
    ));
    let request_path = client.request_file(pause).unwrap();
    let receipt_path = client.receipt_file(pause).unwrap();
    let delivery_path =
        request_path.with_file_name(format!("{}.delivery.lock", pause.local_request_id()));
    let original = (
        fs::read(&request_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
        fs::read(&delivery_path).unwrap(),
    );
    let selected = wallet.selected(session).unwrap();
    let raw = selected
        .records()
        .open(
            &receipt_path,
            crate::protected_records::RecordPurpose::RuntimeRecord,
            &original.1,
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let retained: Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(retained["schema"], "cec-wallet-runtime-client-receipt-v1");
    assert_eq!(retained["local_request_id"], pause.local_request_id());
    assert_eq!(retained["request_sha256_hex"], pause.request_sha256_hex());
    let response: crate::runtime_ipc::RuntimeResponse =
        serde_json::from_value(retained["response"].clone()).unwrap();
    eprintln!(
        "B06_F1_PAUSE_TRANSPORT phase={} status={} original_preserved=true new_delivery={newly_delivered}",
        retained["phase"],
        serde_json::to_value(response.status).unwrap()
    );
    assert!(
        match retained["phase"].as_str() {
            Some("reply_observed") => matches!(
                response.status,
                crate::runtime_ipc::ResponseStatus::Accepted
                    | crate::runtime_ipc::ResponseStatus::Observed
            ),
            Some("delivery_attempted_unknown") =>
                matches!(response.status, crate::runtime_ipc::ResponseStatus::Unknown),
            _ => false,
        },
        "uncertain/refused original Pause transport: observe only"
    );
    let prior_policy = if recovery17_selected() {
        let control: Value =
            serde_json::from_slice(&fs::read("/inputs/f1-continuation.json").unwrap()).unwrap();
        let bound = &control["retained_source_quiescence"];
        assert_eq!(bound["authority"], false);
        assert_eq!(
            bound["path"],
            if recovery20_selected() {
                "vault/account/saved/source-quiesced-continuation19.cec"
            } else if recovery18_selected() {
                "vault/account/saved/source-quiesced-continuation17.cec"
            } else {
                "vault/account/saved/source-quiesced.cec"
            }
        );
        let path = root().join(bound["path"].as_str().unwrap());
        let encoded = fs::read(&path).unwrap();
        assert_eq!(bound["sha256"], hex::encode(sha(&encoded)));
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &encoded,
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let data: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            data["schema"],
            "cec-dpos-b06-f1-source-policy-observation-v1"
        );
        assert_eq!(data["original_pause_id"], pause.local_request_id());
        assert_eq!(data["request_sha256"], hex::encode(sha(&original.0)));
        assert_eq!(data["receipt_sha256"], hex::encode(sha(&original.1)));
        assert_eq!(data["delivery_sha256"], hex::encode(sha(&original.2)));
        assert_eq!(data["transport_phase"], retained["phase"]);
        assert_eq!(
            data["transport_status"],
            serde_json::to_value(response.status).unwrap()
        );
        assert_eq!(data["recovery_authority_from_report"], false);
        // Authenticated historical DATA is retained, never substituted for the
        // fresh actual SDK policy and current-trust observations below.
        Some((path, encoded))
    } else {
        None
    };
    let expected = selected_cut() - 1;
    let policy = loop {
        assert!(
            Instant::now() < deadline,
            "original policy observation exceeded parent"
        );
        let policy = client.status_details().unwrap();
        let complete = policy.paused
            && policy.pending_commands == 0
            && policy.verified_height == expected
            && policy.private_scan_height == expected
            && matches!(policy.sync_phase, crate::runtime_ipc::SyncPhase::Cached)
            && !policy.seed_only_guard
            && !policy.contradiction_guard;
        eprintln!(
            "B06_F1_SOURCE_POLICY paused={} pending={} verified={} private={} cached={} guarded={}",
            policy.paused,
            policy.pending_commands,
            policy.verified_height,
            policy.private_scan_height,
            matches!(policy.sync_phase, crate::runtime_ipc::SyncPhase::Cached),
            policy.seed_only_guard || policy.contradiction_guard
        );
        if complete {
            break policy;
        }
        assert!(
            newly_delivered,
            "original policy unpaused/pending/guarded: observation only; never redeliver Pause"
        );
        std::thread::sleep(Duration::from_millis(50));
    };
    let trust = serde_json::to_value(wallet.current_chain_observation(session).unwrap()).unwrap();
    assert_eq!(trust["state_height"], expected);
    assert_eq!(trust["anchor_height"], selected_cut());
    assert_eq!(
        trust["config_hash"],
        hex::encode(fixture.genesis.ledger().context().config)
    );
    let path = selected.directory().join(if recovery20_selected() {
        "saved/source-quiesced-continuation20.cec"
    } else if recovery19_selected() {
        "saved/source-quiesced-continuation19.cec"
    } else if recovery18_selected() {
        "saved/source-quiesced-continuation18.cec"
    } else if recovery17_selected() {
        "saved/source-quiesced-continuation17.cec"
    } else {
        "saved/source-quiesced.cec"
    });
    let record = serde_json::to_vec(&json!({"schema":"cec-dpos-b06-f1-source-policy-observation-v1",
        "original_pause_id":pause.local_request_id(),"request_sha256":hex::encode(sha(&original.0)),
        "receipt_sha256":hex::encode(sha(&original.1)),"delivery_sha256":hex::encode(sha(&original.2)),
        "transport_phase":retained["phase"],"transport_status":response.status,
        "transport_reply_is_not_policy_authority":true,"policy":policy,"current_trust":trust,
        "new_pause_delivery":newly_delivered,"recovery_authority_from_report":false})).unwrap();
    let sealed = selected
        .records()
        .seal(
            &path,
            crate::protected_records::RecordPurpose::OperatorResult,
            &record,
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    put(&path, &sealed);
    if let Some((path, encoded)) = prior_policy {
        assert_eq!(fs::read(path).unwrap(), encoded);
    }
    assert_eq!(
        original,
        (
            fs::read(&request_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
            fs::read(&delivery_path).unwrap()
        )
    );
}
fn restore_request(
    fixture: &NativeFixture,
    card: &crate::pndr_recovery_kit::KitTrust,
    deadline: Instant,
) -> crate::pndr_owner_restore::OwnerRestoreRequest {
    let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(remaining > 0);
    crate::pndr_owner_restore::OwnerRestoreRequest {
        kit: crate::pndr_recovery_kit::KitCheckRequest {
            trust: card.clone(),
            factor: crate::pndr_recovery_kit::RecoveryFactor::SoftwareRecoveryKitV1,
            kit: Path::new(binding::OWNER_ROOT).join("saved/original-kit.cec"),
            worker: fixture.roles["archive"].archive(),
            workspace: root().join("restore-workspace"),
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
        timeout_seconds: remaining,
    }
}
/// Tighten only the empty scaffold left by the original nested namespace.
/// This never recreates a destination or touches retained recovery contents.
fn prepare_recovered_scaffold() {
    use std::os::unix::fs::MetadataExt;
    let path = root().join("recovered");
    let metadata = match fs::symlink_metadata(&path) {
        Ok(metadata) => metadata,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return,
        Err(error) => panic!("original recovered scaffold cannot be checked: {error}"),
    };
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    let mode = metadata.permissions().mode() & 0o7777;
    assert!(matches!(mode, 0o700 | 0o755));
    assert!(fs::read_dir(&path).unwrap().next().is_none());
    let directory = fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&path)
        .unwrap();
    let opened = directory.metadata().unwrap();
    assert_eq!(
        (opened.dev(), opened.ino()),
        (metadata.dev(), metadata.ino())
    );
    if mode == 0o755 {
        directory
            .set_permissions(fs::Permissions::from_mode(0o700))
            .unwrap();
        directory.sync_all().unwrap();
    }
    let after = fs::symlink_metadata(&path).unwrap();
    assert_eq!((after.dev(), after.ino()), (metadata.dev(), metadata.ino()));
    assert_eq!(after.permissions().mode() & 0o7777, 0o700);
    save(
        &root().join("native/recovered-scaffold-mode-05.json"),
        &json!({"schema":"cec-dpos-b06-f1-empty-recovered-scaffold-v1","device":after.dev(),"inode":after.ino(),"owner":after.uid(),"mode_before":mode,"mode_after":0o700,"empty":true}),
    );
}

/// The sole authorized successor for completed view13. Every old private
/// decision and key is rejoined before the new H14 signing intent is dispatched.
fn completed_restore_successor(fixture: &NativeFixture, transaction: &str, deadline: Instant) {
    assert!(recovery23_selected());
    assert_eq!(selected_cut(), 13);
    let native = root().join("native");
    let decisions = native.join("driver-decisions");
    let control_raw = fs::read("/inputs/f1-continuation.json").unwrap();
    let control: Value = serde_json::from_slice(&control_raw).unwrap();
    assert_eq!(
        control["boundary"],
        if recovery24_selected() {
            "before-recovery24"
        } else {
            "before-recovery23"
        }
    );
    let prefix = control["original_complete_decisions_sha256"]
        .as_object()
        .unwrap();
    assert_eq!(prefix.len(), 50);
    let check_prefix = || {
        for (name, digest) in prefix {
            assert_eq!(
                digest,
                &json!(hex::encode(sha(&fs::read(decisions.join(name)).unwrap())))
            );
        }
    };
    check_prefix();
    assert_eq!(fs::read_dir(&decisions).unwrap().count(), 50);
    assert!(!fixture.history.join("block-14.json").exists());
    assert!(!native.join("independent-pin-14.json").exists());
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        13,
        deadline,
    )
    .unwrap();
    let tx: Id = hex::decode(transaction).unwrap().try_into().unwrap();
    assert_eq!(replay.ledger().applied().get(&tx), Some(&(12, 0)));
    assert_eq!(
        replay
            .ledger()
            .staking()
            .unwrap()
            .funding_record(12)
            .unwrap()
            .fee_atoms,
        0
    );
    save(
        &native.join("completed-restore-h13-continuation23.json"),
        &json!({"schema":"cec-dpos-b06-f1-completed-restore-h13-v1","root":native,
        "purpose":"same-completed-original09-recovered-start-h14","controller_sha256":hex::encode(sha(&control_raw)),
        "original_complete_decisions_sha256":prefix,"tip_block_hash_hex":hex::encode(replay.native_tip()),
        "restore_complete_sha256":hex::encode(sha(&fs::read(Path::new(binding::RESTORED_OWNER_ROOT).join("restore-complete")).unwrap()))}),
    );
    let remaining = deadline.saturating_duration_since(Instant::now()).as_secs();
    assert!(remaining > 0);
    let mut driver = signed::Driver::with_b06_before_worker_completion_continuation(
        &fixture.roles["signed_fixture"].path,
        &native.join("public"),
        Duration::from_secs(remaining),
        false,
        true,
        true,
        false,
        true,
        false,
        true,
    );
    let response = driver.call(json!({"op":"resume_b06_f1_completed_restore_h13",
        "purpose":"same-completed-original09-recovered-start-h14",
        "genesis_sha256":hex::encode(fixture.genesis.engine_sha256()),"tip_block_hash_hex":hex::encode(replay.native_tip())}));
    assert_eq!(response["op"], "resume_b06_f1_completed_restore_h13");
    assert_eq!(response["height"], 13);
    assert_eq!(response["new_signatures"], 0);
    assert_eq!(response["block_hash_hex"], hex::encode(replay.native_tip()));
    let previous: Value =
        serde_json::from_slice(&fs::read(decisions.join("0024-response.json")).unwrap()).unwrap();
    let timestamp = (previous["time_seconds"].as_u64().unwrap() + 12).max(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs(),
    );
    wait_real_time(timestamp, deadline);
    let next = append_block(fixture, &mut driver, 14, timestamp, vec![], deadline);
    assert_eq!(next.ledger().applied(), replay.ledger().applied());
    assert_eq!(
        next.ledger()
            .staking()
            .unwrap()
            .funding_record(12)
            .unwrap()
            .fee_atoms,
        0
    );
    drop(driver);
    assert_eq!(selected_cut(), 14);
    assert_eq!(fs::read_dir(&decisions).unwrap().count(), 54);
    assert!(!fixture.history.join("block-15.json").exists());
    check_prefix();
}

fn recovered_controls(
    fixture: &NativeFixture,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    card: &crate::pndr_recovery_kit::KitTrust,
    mut source_config: Value,
    history: &mut Option<F1Service>,
    plan: &str,
    transaction: &str,
    expected_original_submission: &Value,
    expected_continuation_binding: &Value,
    deadline: Instant,
) {
    let env = fixture.environment();
    let mut retained_writer_identity = Vec::new();
    let credential = || Credential::Password {
        slot: SLOT,
        password,
    };
    let recovered_parent = root().join("recovered");
    match fs::symlink_metadata(&recovered_parent) {
        Ok(metadata) => {
            use std::os::unix::fs::MetadataExt;
            assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
            assert_eq!(metadata.permissions().mode() & 0o7777, 0o700);
            if recovery18_selected() {
                assert_eq!(
                    fs::read_dir(&recovered_parent)
                        .unwrap()
                        .map(|entry| entry.unwrap().file_name())
                        .collect::<std::collections::BTreeSet<_>>(),
                    std::collections::BTreeSet::from([std::ffi::OsString::from("account")])
                );
            } else {
                assert!(fs::read_dir(&recovered_parent).unwrap().next().is_none());
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => mkdir(&recovered_parent),
        Err(error) => panic!("retained recovered parent cannot be checked: {error}"),
    }
    if recovery18_selected() {
        use std::os::unix::fs::MetadataExt;
        let target = Path::new(binding::RESTORED_OWNER_ROOT);
        crate::pndr_owner_setup::private_directory(target).unwrap();
        let metadata = fs::symlink_metadata(target).unwrap();
        let control: Value =
            serde_json::from_slice(&fs::read("/inputs/f1-continuation.json").unwrap()).unwrap();
        let scaffold = &control["restore_scaffold"];
        assert_eq!(scaffold["path"], "recovered/account");
        assert_eq!(scaffold["resume_existing"], true);
        assert_eq!(scaffold["journal_present"], recovery21_selected());
        assert_eq!((metadata.dev(), metadata.ino()), (30, 160296));
        assert_eq!(scaffold["device"], metadata.dev());
        assert_eq!(scaffold["inode"], metadata.ino());
        assert_eq!(
            fs::read_dir(target)
                .unwrap()
                .map(|entry| entry.unwrap().file_name())
                .collect::<std::collections::BTreeSet<_>>(),
            if recovery23_selected() {
                std::collections::BTreeSet::from(
                    [
                        "custody-v1",
                        "engine-genesis.json",
                        "history-cache",
                        "owner",
                        "public-pages",
                        "public-pages.original-sources",
                        "reconstruction",
                        "restore-complete",
                        "same-pair-fence",
                        "writer-context",
                        "writer-context.authority-lock",
                    ]
                    .map(std::ffi::OsString::from),
                )
            } else if recovery21_selected() {
                std::collections::BTreeSet::from(
                    [
                        "custody-v1",
                        "engine-genesis.json",
                        "history-cache",
                        "owner",
                        "public-pages",
                        "public-pages.original-sources",
                        "reconstruction",
                        "same-pair-fence",
                        "writer-context",
                        "writer-context.authority-lock",
                    ]
                    .map(std::ffi::OsString::from),
                )
            } else if recovery20_selected() {
                std::collections::BTreeSet::from([
                    std::ffi::OsString::from("custody-v1"),
                    std::ffi::OsString::from("engine-genesis.json"),
                ])
            } else {
                std::collections::BTreeSet::from([std::ffi::OsString::from("custody-v1")])
            }
        );
        if recovery20_selected() {
            let engine = target.join("engine-genesis.json");
            let metadata = fs::symlink_metadata(&engine).unwrap();
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            assert_eq!(metadata.permissions().mode() & 0o777, 0o600);
            assert_eq!(metadata.len(), 17463);
            let retained = fs::read(&engine).unwrap();
            assert_eq!(retained, fs::read(&fixture.engine).unwrap());
            assert_eq!(scaffold["engine_sha256"], hex::encode(sha(&retained)));
            assert_eq!(scaffold["engine_bytes"], 17463);
            assert_eq!(scaffold["prearchive"], !recovery21_selected());
            if recovery21_selected() {
                assert!(root().join("p/restore-inputs").is_dir());
                assert_eq!(scaffold["resume_writer"], true);
                if recovery23_selected() {
                    assert_eq!(scaffold["engine_complete"], true);
                    assert_eq!(
                        fs::read(target.join("restore-complete")).unwrap(),
                        b"CEC-S26-RESTORED-REOPENED\n"
                    );
                    assert!(!target.join("restored-owner-selection").exists());
                } else {
                    assert!(!target.join("restore-complete").exists());
                }
                let mut identity_names = vec![
                    "same-pair-fence",
                    "writer-context",
                    "writer-context.authority-lock",
                ];
                if recovery23_selected() {
                    identity_names.push("restore-complete");
                }
                for name in identity_names {
                    let path = target.join(name);
                    let bytes = fs::read(&path).unwrap();
                    assert_eq!(
                        scaffold["identity_records"][name]["bytes"],
                        bytes.len() as u64
                    );
                    assert_eq!(
                        scaffold["identity_records"][name]["sha256"],
                        hex::encode(sha(&bytes))
                    );
                    retained_writer_identity.push((path, bytes));
                }
            } else {
                assert!(!root().join("p/restore-inputs").exists());
            }
        }
        assert_eq!(
            scaffold["custody_sha256"],
            hex::encode(sha(&fs::read(target.join("custody-v1")).unwrap()))
        );
        assert_eq!(
            cec_abci::local_custody::read_marker(target).unwrap(),
            Some(vault_id)
        );
        // The normal NativeWallet API and authenticated source RestoreScope
        // decide whether this exact pre-import scaffold can continue.
    } else {
        assert!(
            matches!(fs::symlink_metadata(Path::new(binding::RESTORED_OWNER_ROOT)), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
    }
    let (mut recovery, session) =
        crate::native_session::NativeWallet::begin_open(&root().join("vault"), vault_id)
            .unwrap()
            .open_recovery(credential())
            .unwrap();
    let action = recovery
        .recovery_preview(
            &session,
            account,
            request,
            &env,
            restore_request(fixture, card, deadline),
            &request.directory.join("saved/original-card.cec"),
            recovery18_selected(),
        )
        .unwrap();
    recovery
        .restore(&session, action, credential(), account, request, &env)
        .unwrap();
    recovery.close().unwrap();
    for (path, bytes) in &retained_writer_identity {
        assert_eq!(
            &fs::read(path).unwrap(),
            bytes,
            "existing FENCE/current writer identity must be reused"
        );
    }
    assert!(Path::new(binding::RESTORED_OWNER_ROOT)
        .join("same-pair-fence")
        .is_file());
    assert!(Path::new(binding::RESTORED_OWNER_ROOT)
        .join("restore-complete")
        .is_file());
    if recovery23_selected() {
        // Adopt the completed view13 first. The single independent successor
        // below precedes recovered trust and never advances restored history.
        drop(history.take());
        completed_restore_successor(fixture, transaction, deadline);
        source_config["history_target"] = json!(13);
        *history = Some(history_service(fixture, deadline));
    }
    let (mut wallet, session) =
        crate::native_session::NativeWallet::begin_open(&root().join("vault"), vault_id)
            .unwrap()
            .open_recovered(credential(), account, request, &env)
            .unwrap();
    let config = || {
        wallet
            .selected(&session)
            .unwrap()
            .configure_restored(serde_json::from_value(source_config.clone()).unwrap())
            .unwrap()
    };
    let settings = config().services;
    assert!(matches!(
        wallet.current_chain_observation(&session),
        Err(crate::native_chain_trust::NativeTrustError::Required)
    ));
    assert!(
        matches!(
            wallet.recovered_start_preview(&session, request, &env, &settings, false, deadline),
            Err(WalletError::RecoveryGuarded)
        ),
        "recovered preview requires independent trust before checkpoint synchronization"
    );
    assert!(matches!(
        wallet.current_chain_observation(&session),
        Err(crate::native_chain_trust::NativeTrustError::Required)
    ));
    assert!(wallet
        .runtime_client(
            &session,
            &root().join("r"),
            &Path::new(binding::RESTORED_OWNER_ROOT).join("runtime-client")
        )
        .is_err());
    for path in [root().join("r"), root().join("r.control")] {
        assert!(
            matches!(fs::symlink_metadata(path), Err(error) if error.kind() == std::io::ErrorKind::NotFound)
        );
    }
    let input = trust_input(fixture, cec_abci::client_trust::GuardMode::Open);
    wallet
        .provision_chain_trust(&session, fixture.genesis.clone(), &input, deadline)
        .unwrap();
    let action = wallet
        .recovered_start_preview(&session, request, &env, &settings, false, deadline)
        .unwrap();
    let approval = wallet
        .authorize_sensitive(&session, action.authorization_preview(), credential())
        .unwrap();
    wallet
        .rebootstrap_chain_trust(&session, &input, deadline)
        .unwrap();
    let selected = wallet.selected(&session).unwrap();
    let stale = selected
        .configure_restored(serde_json::from_value(source_config.clone()).unwrap())
        .unwrap();
    assert!(
        wallet
            .start_recovered(&session, action, &approval, request, &env, &settings, stale, deadline)
            .is_err(),
        "trust refresh retires recovered approval"
    );
    let config = wallet
        .selected(&session)
        .unwrap()
        .configure_restored(serde_json::from_value(source_config.clone()).unwrap())
        .unwrap();
    let action = wallet
        .recovered_start_preview(&session, request, &env, &settings, true, deadline)
        .unwrap();
    let approval = wallet
        .authorize_sensitive(&session, action.authorization_preview(), credential())
        .unwrap();
    wallet
        .start_recovered(
            &session, action, &approval, request, &env, &settings, config, deadline,
        )
        .unwrap();
    mkdir(&Path::new(binding::RESTORED_OWNER_ROOT).join("runtime-client"));
    let socket = root().join("r");
    let client = wallet
        .runtime_client(
            &session,
            &socket,
            &Path::new(binding::RESTORED_OWNER_ROOT).join("runtime-client"),
        )
        .unwrap();
    if original_submit_continuation_selected() {
        assert!(
            client.status_details().unwrap().paused,
            "recovered Start must retain pause_first policy"
        );
    }
    let lookup = client
        .retain(crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupPlan { plan: plan.into() },
        })
        .unwrap();
    let observed = client.deliver_once(&lookup).unwrap();
    assert!(matches!(
        observed.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let data = observed.staking.unwrap();
    assert_eq!(data["plan"], plan);
    assert_eq!(data["transaction"], transaction);
    assert!(data["confirmed"].is_array());
    if original_submit_continuation_selected() {
        let input: Value = serde_json::from_slice(
            &fs::read(root().join(format!(
                "native/normal-continue-submit{}-input.json",
                submit_suffix()
            )))
            .unwrap(),
        )
        .unwrap();
        let expected = &input["command"];
        assert_eq!(data["submission_reply"], *expected_original_submission);
        assert_eq!(data["submission_reply"]["submission"]["status"], "UNKNOWN");
        let continuation = data["submission_continuation"].clone();
        assert_eq!(continuation["binding"], *expected_continuation_binding);
        assert_eq!(continuation["binding"]["plan"], plan);
        assert_eq!(continuation["binding"]["transaction"], transaction);
        assert_eq!(
            continuation["binding"]["candidate_sha256"],
            expected["candidate_sha256"]
        );
        assert_eq!(
            continuation["binding"]["correction_id"],
            expected["correction_id"]
        );
        if !continuation["result"].is_null() {
            assert_eq!(continuation["result"]["submission"]["status"], "UNKNOWN");
        }
        save(
            &root().join(if recovery24_selected() {
                "native/recovered-submission-barriers24.json"
            } else if recovery23_selected() {
                "native/recovered-submission-barriers23.json"
            } else if recovery22_selected() {
                "native/recovered-submission-barriers22.json"
            } else if recovery21_selected() {
                "native/recovered-submission-barriers21.json"
            } else if recovery20_selected() {
                "native/recovered-submission-barriers20.json"
            } else if recovery19_selected() {
                "native/recovered-submission-barriers19.json"
            } else if recovery18_selected() {
                "native/recovered-submission-barriers18.json"
            } else if recovery17_selected() {
                "native/recovered-submission-barriers17.json"
            } else if recovery16_selected() {
                "native/recovered-submission-barriers16.json"
            } else if recovery15_selected() {
                "native/recovered-submission-barriers15.json"
            } else if effectful_tail14_selected() {
                "native/recovered-submission-barriers14.json"
            } else if effectful_tail13_selected() {
                "native/recovered-submission-barriers13.json"
            } else if effectful_tail12_selected() {
                "native/recovered-submission-barriers12.json"
            } else if original_submit11_selected() {
                "native/recovered-submission-barriers11.json"
            } else {
                "native/recovered-submission-barriers10.json"
            }),
            &json!({
            "schema":"cec-dpos-b06-f1-recovered-submission-barriers-v1","original_unknown_exact":true,
            "archived_consumed_slot":true,"continuation_result_archived":!continuation["result"].is_null(),
            "late_sidecar_result_is_not_backup_authority":true}),
        );
        let before = data.clone();
        let resume = crate::runtime_ipc::TypedRuntimeCommand::Resume;
        let preview = wallet.preview_command(&session, &resume).unwrap();
        let approval = wallet.approve(&session, &preview).unwrap();
        let resume = client.retain(resume).unwrap();
        let resumed = client.deliver_once_authorized(&resume, &approval).unwrap();
        assert!(matches!(
            resumed.status,
            crate::runtime_ipc::ResponseStatus::Accepted
                | crate::runtime_ipc::ResponseStatus::Observed
                | crate::runtime_ipc::ResponseStatus::Unknown
        ));
        // Resume uses the same short control transport wait as Pause. Retain
        // its actual ACK/UNKNOWN, never repeat it, and observe committed policy
        // separately before the already authorized restored barrier controls.
        let resume_request = client.request_file(&resume).unwrap();
        let resume_receipt = client.receipt_file(&resume).unwrap();
        let resume_delivery =
            resume_request.with_file_name(format!("{}.delivery.lock", resume.local_request_id()));
        let original_resume = (
            fs::read(&resume_request).unwrap(),
            fs::read(&resume_receipt).unwrap(),
            fs::read(&resume_delivery).unwrap(),
        );
        let mut transport =
            crate::runtime_client::OperatorResult::before_delivery(&client, &resume).unwrap();
        transport.response = resumed.clone();
        let transport_path =
            Path::new(binding::RESTORED_OWNER_ROOT).join("recovered-resume-transport.cec");
        client
            .reserve_output(&transport_path, &transport)
            .unwrap()
            .finish(&transport)
            .unwrap();
        let active = loop {
            assert!(
                Instant::now() < deadline,
                "restored original Resume observation exceeded parent"
            );
            let active = client.status_details().unwrap();
            if !active.paused
                && active.pending_commands == 0
                && active.verified_height == selected_cut() - 1
                && active.private_scan_height == selected_cut() - 1
                && matches!(active.sync_phase, crate::runtime_ipc::SyncPhase::Cached)
                && !active.seed_only_guard
                && !active.contradiction_guard
            {
                break active;
            }
            std::thread::sleep(Duration::from_millis(50));
        };
        let trust =
            serde_json::to_value(wallet.current_chain_observation(&session).unwrap()).unwrap();
        assert_eq!(trust["state_height"], selected_cut() - 1);
        assert_eq!(trust["anchor_height"], selected_cut());
        assert_eq!(
            trust["config_hash"],
            hex::encode(fixture.genesis.ledger().context().config)
        );
        let selected = wallet.selected(&session).unwrap();
        let raw = selected
            .records()
            .open(
                &resume_receipt,
                crate::protected_records::RecordPurpose::RuntimeRecord,
                &original_resume.1,
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let receipt: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(receipt["schema"], "cec-wallet-runtime-client-receipt-v1");
        assert_eq!(receipt["local_request_id"], resume.local_request_id());
        assert_eq!(receipt["request_sha256_hex"], resume.request_sha256_hex());
        assert_eq!(
            receipt["response"]["status"],
            serde_json::to_value(resumed.status).unwrap()
        );
        let policy_path =
            Path::new(binding::RESTORED_OWNER_ROOT).join("recovered-resume-policy.cec");
        let policy = serde_json::to_vec(&json!({"schema":"cec-dpos-b06-f1-restored-resume-policy-observation-v1",
            "original_resume_id":resume.local_request_id(),"transport_phase":receipt["phase"],"transport_status":resumed.status,
            "request_sha256":hex::encode(sha(&original_resume.0)),"receipt_sha256":hex::encode(sha(&original_resume.1)),
            "delivery_sha256":hex::encode(sha(&original_resume.2)),"policy":active,"current_trust":trust,
            "transport_reply_is_not_policy_authority":true,"resume_redelivered":false})).unwrap();
        let sealed = selected
            .records()
            .seal(
                &policy_path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &policy,
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        put(&policy_path, &sealed);
        assert_eq!(
            original_resume,
            (
                fs::read(&resume_request).unwrap(),
                fs::read(&resume_receipt).unwrap(),
                fs::read(&resume_delivery).unwrap()
            )
        );
        for correction in [
            expected["correction_id"].as_str().unwrap().to_owned(),
            hex::encode(sha(
                b"B06-F1 changed correction after genuine restored slot",
            )),
        ] {
            let command = crate::runtime_ipc::TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::ContinueSubmission {
                    plan: plan.into(),
                    original_request_sha256: continuation["binding"]["original_request_sha256"]
                        .as_str()
                        .unwrap()
                        .into(),
                    transaction: transaction.into(),
                    candidate_sha256: expected["candidate_sha256"].as_str().unwrap().into(),
                    correction_id: correction,
                },
            };
            let preview = wallet.preview_command(&session, &command).unwrap();
            let approval = wallet.approve(&session, &preview).unwrap();
            let duplicate = client.retain(command).unwrap();
            let reply = client
                .deliver_once_authorized(&duplicate, &approval)
                .unwrap();
            assert!(
                matches!(reply.status, crate::runtime_ipc::ResponseStatus::Observed),
                "consumed-slot continuation must reach actual lookup, not unrelated Busy/refusal"
            );
            let observed = client
                .deliver_once(
                    &client
                        .retain(crate::runtime_ipc::TypedRuntimeCommand::Staking {
                            operation: crate::dpos_owner::Command::LookupPlan { plan: plan.into() },
                        })
                        .unwrap(),
                )
                .unwrap();
            assert_eq!(observed.staking.unwrap(), before);
        }
        let active = client.status_details().unwrap();
        assert!(
            !active.paused
                && active.pending_commands == 0
                && matches!(active.sync_phase, crate::runtime_ipc::SyncPhase::Cached)
        );
        assert_eq!(active.verified_height, selected_cut() - 1);
        // Restored archived original+consumed slot make ordinary Submit refuse.
        let submit = crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan: plan.into() },
        };
        let preview = wallet.preview_command(&session, &submit).unwrap();
        let approval = wallet.approve(&session, &preview).unwrap();
        let duplicate = client.retain(submit).unwrap();
        let refused = client
            .deliver_once_authorized(&duplicate, &approval)
            .unwrap();
        assert!(matches!(
            refused.status,
            crate::runtime_ipc::ResponseStatus::Refused
        ));
        assert!(
            matches!(
                refused.error_code,
                Some(crate::runtime_ipc::ResponseCode::RuntimeRefused)
            ),
            "public refusal contract remains generic; source barrier is before preflight"
        );
    }
    drop(client);
    let report = wallet.close().unwrap().unwrap();
    assert!(
        report.terminal_error.is_none()
            && report.proof_jobs_started == 0
            && report.network_jobs_started == 0
    );
    // Final controlled expiry deliberately leaves its future continuity floor.
    // No later SystemClock fixture or attempt resets/recreates this guard.
    let (mut wallet, session) =
        crate::native_session::NativeWallet::begin_open(&root().join("vault"), vault_id)
            .unwrap()
            .open_recovered(credential(), account, request, &env)
            .unwrap();
    wallet
        .provision_chain_trust(&session, fixture.genesis.clone(), &input, deadline)
        .unwrap();
    let config = wallet
        .selected(&session)
        .unwrap()
        .configure_restored(serde_json::from_value(source_config).unwrap())
        .unwrap();
    let action = wallet
        .recovered_start_preview(&session, request, &env, &settings, false, deadline)
        .unwrap();
    let approval = wallet
        .authorize_sensitive(&session, action.authorization_preview(), credential())
        .unwrap();
    let time = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        selected_cut(),
        deadline,
    )
    .unwrap()
    .ledger()
    .block_context()
    .time
    .unwrap()
    .seconds as u64
        + 432000;
    set_clock(&wallet, Some(time));
    assert!(matches!(
        wallet.start_recovered(
            &session, action, &approval, request, &env, &settings, config, deadline
        ),
        Err(WalletError::RecoveryGuarded)
    ));
    assert!(matches!(
        wallet.current_chain_observation(&session),
        Err(crate::native_chain_trust::NativeTrustError::Verification(
            cec_abci::client_trust::ClientTrustError::Expired
        ))
    ));
    wallet.close().unwrap();
}

#[test]
#[ignore = "source-denied launcher preflight only; no fixture keys or services"]
fn source_denied_service_self_spawn() {
    isolation();
    let roles = common::selected_roles(ROLES_SCHEMA);
    let deadline = end().min(Instant::now() + Duration::from_secs(2));
    let mut child = F1Service::start(
        &roles["wallet_test"],
        &[std::ffi::OsStr::new("--list")],
        "self-spawn-list",
        deadline,
    );
    loop {
        for kind in ["stdout", "stderr"] {
            assert!(
                fs::metadata(root().join(format!("runtime-captures/self-spawn-list.{kind}")))
                    .unwrap()
                    .len()
                    <= 4 * 1024 * 1024
            );
        }
        assert!(
            Instant::now() < deadline,
            "selected self-spawn list exceeded two seconds"
        );
        if let Some(status) = child.0.try_wait().unwrap() {
            assert!(status.success());
            break;
        }
        std::thread::sleep(Duration::from_millis(5));
    }
    for kind in ["stdout", "stderr"] {
        assert!(
            fs::metadata(root().join(format!("runtime-captures/self-spawn-list.{kind}")))
                .unwrap()
                .len()
                <= 4 * 1024 * 1024
        );
    }
    let output = fs::read(root().join("runtime-captures/self-spawn-list.stdout")).unwrap();
    let expected = b"protected_setup::dpos_b06_f1_native::fresh_financial_setup: test";
    assert_eq!(
        output
            .split(|b| *b == b'\n')
            .filter(|line| *line == expected)
            .count(),
        1
    );
    println!("F1_SERVICE_SELF_SPAWN_PASS");
}

fn recovery24_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY24").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original23 metadata-count continuation required"),
    }
}
fn recovery23_selected() -> bool {
    if recovery24_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY23").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original22 completed restore selection continuation required"),
    }
}
fn recovery22_selected() -> bool {
    if recovery23_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY22").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => {
            panic!("exact original21 fenced writer and successor coordinator continuation required")
        }
    }
}
fn recovery21_selected() -> bool {
    if recovery22_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY21").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact existing fenced writer and retained S23 history journal required"),
    }
}
fn recovery20_selected() -> bool {
    if recovery21_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY20").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original custody and retained engine prearchive continuation required"),
    }
}
fn recovery19_selected() -> bool {
    if recovery20_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY19").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact authenticated already-created B06 RestoreScope continuation required"),
    }
}
fn recovery18_selected() -> bool {
    if recovery19_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY18").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original protected-setup custody scaffold resume required"),
    }
}
fn recovery17_selected() -> bool {
    if recovery18_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY17").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact quiesced-original first B06 restore boundary required"),
    }
}
fn recovery16_selected() -> bool {
    if recovery17_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY16").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact attempted-original-Pause policy observation only required"),
    }
}
fn recovery15_selected() -> bool {
    if recovery16_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_RECOVERY15").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact confirmed-original source-Pause and recovery-only boundary required"),
    }
}
fn effectful_tail14_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_EFFECTFUL_TAIL14").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original unanswered H11 zero-sign request22 required"),
    }
}
fn effectful_tail13_selected() -> bool {
    if effectful_tail14_selected() || recovery15_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_EFFECTFUL_TAIL13").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact accepted-original tail12 height reconciliation required"),
    }
}
fn effectful_tail12_selected() -> bool {
    if effectful_tail13_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_EFFECTFUL_TAIL12").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact accepted-original inclusion/recovery-only boundary required"),
    }
}
fn original_submit11_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_ORIGINAL_SUBMIT11").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact unconsumed original09 after continuation10 required"),
    }
}
fn submit_suffix() -> &'static str {
    if original_submit11_selected() || effectful_tail12_selected() {
        "-continuation11"
    } else {
        "-continuation10"
    }
}
fn original_submit_continuation_selected() -> bool {
    if original_submit11_selected() || effectful_tail12_selected() {
        return true;
    }
    match std::env::var("CEC_B06_F1_RESUME_ORIGINAL_SUBMIT").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original09 Submit continuation required"),
    }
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

fn recovery15(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    card: &crate::pndr_recovery_kit::KitTrust,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    history: &mut Option<F1Service>,
    deadline: Instant,
) {
    assert!(recovery15_selected());
    assert_eq!(selected_cut(), 13);
    assert_eq!(
        fs::read_dir(root().join("native/driver-decisions"))
            .unwrap()
            .count(),
        50
    );
    let open_result = |name: &str| {
        let path = selected.directory().join("saved").join(name);
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        serde_json::from_slice::<crate::runtime_client::OperatorResult>(&raw).unwrap()
    };
    let original = open_result("normal-submit-continuation09-observation.cec");
    let continued = open_result("normal-continue-submit-continuation11-observation.cec");
    let confirmed = open_result("original-confirm-observed.cec");
    let submitted = continued.response.staking.unwrap();
    let original_data = original.response.staking.unwrap();
    let plan = submitted["plan"].as_str().unwrap();
    let transaction = submitted["transaction"].as_str().unwrap();
    assert_eq!(submitted["plan"], original_data["plan"]);
    assert_eq!(submitted["transaction"], original_data["transaction"]);
    assert_eq!(
        submitted["candidate_sha256"],
        original_data["candidate_sha256"]
    );
    assert_eq!(
        submitted["submission_reply"],
        original_data["submission_reply"]
    );
    assert_eq!(
        submitted["submission_reply"]["submission"]["status"],
        "UNKNOWN"
    );
    assert!(matches!(
        confirmed.response.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let confirmation = confirmed.response.staking.unwrap();
    assert!(crate::dpos_owner::confirmation_observation(
        &confirmation,
        plan,
        false
    ));
    assert_eq!(confirmation["completed"], true);
    assert_eq!(confirmation["transaction"], transaction);
    assert_eq!(confirmation["height"], 12);
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        13,
        deadline,
    )
    .unwrap();
    let transaction_id = id(&submitted["transaction"]);
    assert_eq!(
        replay.ledger().applied().get(&transaction_id),
        Some(&(12, 0))
    );
    assert_eq!(
        replay
            .ledger()
            .staking()
            .unwrap()
            .funding_record(12)
            .unwrap()
            .fee_atoms,
        0
    );
    let accepted: Value = serde_json::from_slice(
        &fs::read(root().join("native/lost-reply-actual-durable-receipt")).unwrap(),
    )
    .unwrap();
    assert_eq!(accepted["tx_id_hex"], transaction);
    let receipt = cec_api::decode(accepted["receipt_b64"].as_str().unwrap(), 64 * 1024).unwrap();
    let decoded = retained_receipt(replay.ledger(), &receipt);
    assert_eq!(
        hex::encode(sha(decoded.payment)),
        submitted["candidate_sha256"]
    );
    assert_eq!(
        cec_nam::operation::Candidate::decode(decoded.payment)
            .unwrap()
            .identity()
            .unwrap(),
        transaction_id
    );
    if recovery21_selected() {
        // FENCE revoked the old source writer. Its vault/catalog still
        // authenticate saved custody and historical DATA; never start/query an
        // old source actor to manufacture a new quiescence observation.
        let control: Value =
            serde_json::from_slice(&fs::read("/inputs/f1-continuation.json").unwrap()).unwrap();
        let pause = &control["source_pause_recovery"];
        for (path_field, hash_field) in [
            ("request_file", "request_sha256"),
            ("receipt_file", "receipt_sha256"),
            ("delivery_file", "delivery_sha256"),
        ] {
            assert_eq!(
                pause[hash_field],
                hex::encode(sha(&fs::read(
                    root().join(pause[path_field].as_str().unwrap())
                )
                .unwrap()))
            );
        }
        let bound = &control["retained_source_quiescence"];
        assert_eq!(bound["authority"], false);
        assert_eq!(
            bound["path"],
            "vault/account/saved/source-quiesced-continuation20.cec"
        );
        let path = root().join(bound["path"].as_str().unwrap());
        let encoded = fs::read(&path).unwrap();
        assert_eq!(bound["sha256"], hex::encode(sha(&encoded)));
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &encoded,
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let policy: Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(
            policy["schema"],
            "cec-dpos-b06-f1-source-policy-observation-v1"
        );
        for field in ["request_sha256", "receipt_sha256", "delivery_sha256"] {
            assert_eq!(policy[field], pause[field]);
        }
        assert_eq!(policy["policy"]["paused"], true);
        assert_eq!(policy["policy"]["pending_commands"], 0);
        assert_eq!(policy["recovery_authority_from_report"], false);
        let historical: crate::runtime_ipc::StatusPayload =
            serde_json::from_value(policy["policy"].clone()).unwrap();
        assert_eq!(historical.verified_height, 12);
        assert_eq!(historical.private_scan_height, 12);
        assert!(matches!(
            historical.sync_phase,
            crate::runtime_ipc::SyncPhase::Cached
        ));
        assert!(!historical.seed_only_guard && !historical.contradiction_guard);
        assert_eq!(policy["current_trust"]["state_height"], 12);
        assert_eq!(policy["current_trust"]["anchor_height"], 13);
        assert_eq!(
            policy["current_trust"]["config_hash"],
            hex::encode(fixture.genesis.ledger().context().config)
        );
        // Load exact retained original/Pause tickets using the existing protected
        // read API only. No source IPC dispatch, actor or wallet writer is opened.
        let state = request.directory.join("runtime-client");
        let context_before = fs::read(state.join("context.json")).unwrap();
        let client = selected.runtime_client(&root().join("o"), &state).unwrap();
        let original_ticket = client.load(&original.local_request_id).unwrap();
        assert!(
            matches!(original_ticket.command(), crate::runtime_ipc::TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan: exact }
        } if exact == plan)
        );
        let pause_id = Path::new(pause["request_file"].as_str().unwrap())
            .file_name()
            .unwrap()
            .to_str()
            .unwrap()
            .strip_suffix(".request.json")
            .unwrap();
        let pause_ticket = client.load(pause_id).unwrap();
        assert!(matches!(
            pause_ticket.command(),
            crate::runtime_ipc::TypedRuntimeCommand::Pause
        ));
        assert_eq!(policy["original_pause_id"], pause_id);
        assert_eq!(
            fs::read(state.join("context.json")).unwrap(),
            context_before
        );
        drop(client);
        let input: Value = serde_json::from_slice(
            &fs::read(root().join("native/normal-continue-submit-continuation11-input.json"))
                .unwrap(),
        )
        .unwrap();
        let mut source_config = input["runtime_config"].clone();
        assert_eq!(source_config["owner_root"], binding::OWNER_ROOT);
        assert_eq!(
            source_config["expected"]["network_hex"],
            hex::encode(fixture.genesis.ledger().context().network)
        );
        assert_eq!(
            source_config["expected"]["config_hex"],
            hex::encode(fixture.genesis.ledger().context().config)
        );
        assert_eq!(
            source_config["expected"]["profile_hex"],
            hex::encode(fixture.genesis.ledger().context().profile)
        );
        assert_eq!(
            source_config["expected"]["genesis_hex"],
            hex::encode(fixture.genesis.ledger().genesis_hash())
        );
        assert!(source_config["requests"].is_null());
        source_config["history_target"] = json!(selected_cut() - 1);
        recovered_controls(
            fixture,
            vault_id,
            account,
            request,
            password,
            card,
            source_config,
            history,
            plan,
            transaction,
            &submitted["submission_reply"],
            &submitted["submission_continuation"]["binding"],
            deadline,
        );
        assert_eq!(fs::read(&path).unwrap(), encoded);
        for (path_field, hash_field) in [
            ("request_file", "request_sha256"),
            ("receipt_file", "receipt_sha256"),
            ("delivery_file", "delivery_sha256"),
        ] {
            assert_eq!(
                pause[hash_field],
                hex::encode(sha(&fs::read(
                    root().join(pause[path_field].as_str().unwrap())
                )
                .unwrap()))
            );
        }
        drop(history.take());
        assert_eq!(
            fs::read_dir(root().join("native/driver-decisions"))
                .unwrap()
                .count(),
            if recovery23_selected() { 54 } else { 50 }
        );
        save(
            &root().join("native/financial-result.json"),
            &json!({"schema":"cec-dpos-b06-f1-financial-result-v1",
            "plan":plan,"transaction":transaction,"zero_fee":true,"node_submit_count":1,"durable_node_receipt":true,
            "scripted_inclusion_height":12,"signed_successor":13,"recovery_only":if recovery24_selected(){24}else if recovery23_selected(){23}else if recovery22_selected(){22}else{21},"old_source_writer_revoked":true,
            "source_actor_started":false,"source_quiescence_is_historical":true,"existing_fence_writer_reused":true,
            "signing_driver_started":recovery23_selected(),"empty_successor14_only":recovery23_selected(),"selected_native_head":selected_cut(),"duty_files":if recovery23_selected(){54}else{50},"actual_recovered_start":true,"native_consensus":false}),
        );
        return;
    }
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    let original_ticket = client.load(&original.local_request_id).unwrap();
    assert!(
        matches!(original_ticket.command(), crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Submit { plan: exact }
    } if exact == plan)
    );
    let observed = client.query_original(&original_ticket).unwrap();
    assert!(matches!(
        observed.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let data = observed.staking.unwrap();
    assert_eq!(data["plan"], plan);
    assert_eq!(data["transaction"], transaction);
    assert_eq!(data["candidate_sha256"], submitted["candidate_sha256"]);
    assert_eq!(data["confirmed"], json!([12, 0]));
    assert_eq!(data["submission_reply"], submitted["submission_reply"]);
    assert_eq!(
        data["submission_continuation"],
        submitted["submission_continuation"]
    );
    assert_eq!(data["submission_storage"]["original"], "archived");
    assert_eq!(
        data["submission_storage"]["continuation_result"],
        "archived"
    );
    let confirm_ticket = client.load(&confirmed.local_request_id).unwrap();
    assert!(
        matches!(confirm_ticket.command(), crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Confirm { plan: exact }
    } if exact == plan)
    );
    let state = request.directory.join("runtime-client");
    let mut pauses = Vec::new();
    for entry in fs::read_dir(&state).unwrap() {
        let entry = entry.unwrap();
        let name = entry.file_name();
        if let Some(id) = name.to_str().unwrap().strip_suffix(".request.json") {
            let ticket = client.load(id).unwrap();
            if matches!(
                ticket.command(),
                crate::runtime_ipc::TypedRuntimeCommand::Pause
            ) {
                pauses.push(ticket);
            }
        }
    }
    assert_eq!(pauses.len(), 1, "never create or substitute a source Pause");
    let pause = pauses.pop().unwrap();
    let request_path = client.request_file(&pause).unwrap();
    let original_pause = fs::read(&request_path).unwrap();
    let control: Value =
        serde_json::from_slice(&fs::read("/inputs/f1-continuation.json").unwrap()).unwrap();
    let bound = &control["source_pause_recovery"];
    assert_eq!(
        root().join(bound["request_file"].as_str().unwrap()),
        request_path
    );
    assert_eq!(bound["request_sha256"], hex::encode(sha(&original_pause)));
    let receipt_path = client.receipt_file(&pause).unwrap();
    let delivery_path = state.join(format!("{}.delivery.lock", pause.local_request_id()));
    let absent = |path: &Path| match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => true,
        Ok(metadata) => {
            assert!(metadata.is_file() && !metadata.file_type().is_symlink());
            false
        }
        Err(error) => panic!("original Pause attempt state unreadable: {error}"),
    };
    let retained_attempt = if recovery16_selected() {
        assert!(
            !absent(&receipt_path) && !absent(&delivery_path),
            "original Pause attempt evidence required; never redeliver"
        );
        let receipt_bytes = fs::read(&receipt_path).unwrap();
        let delivery_bytes = fs::read(&delivery_path).unwrap();
        assert_eq!(
            bound["receipt_file"],
            receipt_path.strip_prefix(root()).unwrap().to_str().unwrap()
        );
        assert_eq!(
            bound["delivery_file"],
            delivery_path
                .strip_prefix(root())
                .unwrap()
                .to_str()
                .unwrap()
        );
        assert_eq!(bound["receipt_sha256"], hex::encode(sha(&receipt_bytes)));
        assert_eq!(bound["delivery_sha256"], hex::encode(sha(&delivery_bytes)));
        Some((receipt_bytes, delivery_bytes))
    } else {
        None
    };
    let newly_delivered = !recovery16_selected() && absent(&receipt_path) && absent(&delivery_path);
    if newly_delivered {
        let preview = wallet.preview_command(&session, pause.command()).unwrap();
        let approval = wallet.approve(&session, &preview).unwrap();
        let _transport = client.deliver_once_authorized(&pause, &approval).unwrap();
    } else {
        assert!(
            !absent(&receipt_path) && !absent(&delivery_path),
            "incomplete original Pause attempt: observe only"
        );
    }
    save_source_quiescence(
        fixture,
        &wallet,
        &session,
        &client,
        &pause,
        newly_delivered,
        deadline,
    );
    assert_eq!(fs::read(&request_path).unwrap(), original_pause);
    if let Some((receipt_bytes, delivery_bytes)) = &retained_attempt {
        assert_eq!(&fs::read(&receipt_path).unwrap(), receipt_bytes);
        assert_eq!(&fs::read(&delivery_path).unwrap(), delivery_bytes);
    }
    drop(client);
    let report = wallet
        .close()
        .unwrap()
        .expect("original source actor stopped");
    assert!(report.terminal_error.is_none());
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
    recovered_controls(
        fixture,
        vault_id,
        account,
        request,
        password,
        card,
        normal_runtime_config(fixture, selected, card),
        history,
        plan,
        transaction,
        &submitted["submission_reply"],
        &submitted["submission_continuation"]["binding"],
        deadline,
    );
    drop(history.take());
    assert_eq!(
        fs::read_dir(root().join("native/driver-decisions"))
            .unwrap()
            .count(),
        50
    );
    save(
        &root().join("native/financial-result.json"),
        &json!({"schema":"cec-dpos-b06-f1-financial-result-v1",
        "plan":plan,"transaction":transaction,"zero_fee":true,"node_submit_count":1,"durable_node_receipt":true,
        "scripted_inclusion_height":12,"signed_successor":13,"recovery_only":if recovery20_selected() {20} else if recovery19_selected() {19} else if recovery18_selected() {18} else if recovery17_selected() {17} else if recovery16_selected() {16} else {15},"original_pause_retained":true,
        "no_financial_dispatch_in_recovery":true,"signing_driver_started":false,"duty_files":50,
        "source_quiesced":true,"actual_recovered_start":true,"native_consensus":false}),
    );
}

/// The original one-shot slot and real receipt already exist. This entry has no
/// Node/proxy/handover/normal-financial caller: only original DATA lookup followed
/// by the first receipt inclusion and the existing recovery path is reachable.
fn effectful_tail12(
    fixture: &NativeFixture,
    selected: &SelectedOwner,
    card: &crate::pndr_recovery_kit::KitTrust,
    vault_id: Id,
    account: &crate::wallet_accounts::AccountBinding,
    request: &crate::pndr_owner_setup::CreateWallet,
    password: &[u8],
    driver: &mut signed::Driver,
    history: &mut Option<F1Service>,
    deadline: Instant,
) {
    assert!(effectful_tail12_selected());
    assert_eq!(selected_cut(), 11);
    let open_result = |name: &str| {
        let path = selected.directory().join("saved").join(name);
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        serde_json::from_slice::<crate::runtime_client::OperatorResult>(&raw).unwrap()
    };
    let original = open_result("normal-submit-continuation09-observation.cec");
    let completed = open_result("normal-continue-submit-continuation11-observation.cec");
    assert_eq!(completed.local_request_id, original.local_request_id);
    assert!(matches!(
        completed.response.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let submitted = completed.response.staking.unwrap();
    let original_data = original.response.staking.unwrap();
    let plan = submitted["plan"].as_str().unwrap();
    let transaction = submitted["transaction"].as_str().unwrap();
    assert_eq!(submitted["plan"], original_data["plan"]);
    assert_eq!(submitted["transaction"], original_data["transaction"]);
    assert_eq!(
        submitted["candidate_sha256"],
        original_data["candidate_sha256"]
    );
    assert_eq!(
        submitted["submission_reply"],
        original_data["submission_reply"]
    );
    assert_eq!(
        submitted["submission_reply"]["submission"]["status"],
        "UNKNOWN"
    );
    assert_eq!(
        submitted["submission_continuation"]["result"]["submission"]["status"],
        "UNKNOWN"
    );
    assert!(submitted["submission_continuation"]["binding"].is_object());
    let accepted: Value = serde_json::from_slice(
        &fs::read(root().join("native/lost-reply-actual-durable-receipt")).unwrap(),
    )
    .unwrap();
    assert_eq!(accepted["tx_id_hex"], transaction);
    let receipt = cec_api::decode(accepted["receipt_b64"].as_str().unwrap(), 64 * 1024).unwrap();
    let replay = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        11,
        deadline,
    )
    .unwrap();
    assert_eq!(replay.ledger().height(), 11);
    let decoded = retained_receipt(replay.ledger(), &receipt);
    let candidate = cec_nam::operation::Candidate::decode(decoded.payment).unwrap();
    let transaction_id = candidate.identity().unwrap();
    assert_eq!(hex::encode(transaction_id), transaction);
    assert_eq!(
        hex::encode(sha(decoded.payment)),
        submitted["candidate_sha256"]
    );
    assert_eq!(candidate.body.fee, 0);
    assert!(!replay.ledger().applied().contains_key(&transaction_id));
    // Reauthenticate the original encrypted ticket and query its real archived
    // uncertainty/consumed slot through a fresh native actor under retained H11.
    let (wallet, session) = native_open(
        fixture, vault_id, account, request, password, deadline, None,
    );
    let client = wallet
        .runtime_client(
            &session,
            &root().join("o"),
            &request.directory.join("runtime-client"),
        )
        .unwrap();
    let ticket = client.load(&original.local_request_id).unwrap();
    assert!(
        matches!(ticket.command(), crate::runtime_ipc::TypedRuntimeCommand::Staking {
        operation: crate::dpos_owner::Command::Submit { plan: selected_plan }
    } if selected_plan == plan)
    );
    let ticket_path = client.request_file(&ticket).unwrap();
    let receipt_path = client.receipt_file(&ticket).unwrap();
    let correction_path = request.directory.join("runtime-client").join(format!(
        "{}.staking-submission-correction.json",
        original.local_request_id
    ));
    let before = [
        fs::read(&ticket_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
        fs::read(&correction_path).unwrap(),
    ];
    let observed = client.query_original(&ticket).unwrap();
    assert!(matches!(
        observed.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let data = observed.staking.unwrap();
    assert_eq!(data["plan"], plan);
    assert_eq!(data["transaction"], transaction);
    assert_eq!(data["candidate_sha256"], submitted["candidate_sha256"]);
    assert_eq!(data["submission_reply"], submitted["submission_reply"]);
    assert_eq!(
        data["submission_continuation"],
        submitted["submission_continuation"]
    );
    assert_eq!(data["submission_storage"]["original"], "archived");
    assert_eq!(
        data["submission_storage"]["continuation_result"],
        "archived"
    );
    assert!(data["confirmed"].is_null());
    assert_eq!(
        before,
        [
            fs::read(&ticket_path).unwrap(),
            fs::read(&receipt_path).unwrap(),
            fs::read(&correction_path).unwrap()
        ]
    );
    drop(client);
    let report = wallet
        .close()
        .unwrap()
        .expect("actual original observation actor stopped");
    assert!(report.terminal_error.is_none());
    assert_eq!(report.proof_jobs_started, 0);
    assert_eq!(report.network_jobs_started, 0);
    drop(history.take());
    let writers = open_writers(fixture);
    for writer in &writers {
        let state = writer.snapshot().unwrap();
        assert_eq!(state.height(), replay.ledger().height());
        assert_eq!(state.state_hash(), replay.ledger().state_hash());
    }
    // The signed time is already authenticated by replay. Preserve H11 and its
    // original fixed 12-second successor spacing even when wall time is later.
    let signed_time: u64 = replay.consensus_time().unwrap().seconds.try_into().unwrap();
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).unwrap();
    wait_real_time(signed_time + 12, deadline);
    let included = append_block(
        fixture,
        driver,
        12,
        signed_time + 12,
        vec![entry.clone()],
        deadline,
    );
    advance_writers(&writers, included.ledger(), &[entry]);
    assert_eq!(
        included.ledger().applied().get(&transaction_id),
        Some(&(12, 0))
    );
    assert_eq!(
        included.ledger().applied().len(),
        replay.ledger().applied().len() + 1
    );
    assert_eq!(
        included
            .ledger()
            .staking()
            .unwrap()
            .funding_record(12)
            .unwrap()
            .fee_atoms,
        0
    );
    wait_real_time(signed_time + 24, deadline);
    append_block(fixture, driver, 13, signed_time + 24, vec![], deadline);
    drop(writers);
    *history = Some(history_service(fixture, deadline));
    native_confirm_and_pause(
        fixture, vault_id, account, request, password, plan, deadline,
    );
    recovered_controls(
        fixture,
        vault_id,
        account,
        request,
        password,
        card,
        normal_runtime_config(fixture, selected, card),
        history,
        plan,
        transaction,
        &submitted["submission_reply"],
        &submitted["submission_continuation"]["binding"],
        deadline,
    );
    drop(history.take());
    driver.finish();
    save(
        &root().join("native/financial-result.json"),
        &json!({
        "schema":"cec-dpos-b06-f1-financial-result-v1","plan":plan,"transaction":transaction,
        "zero_fee":true,"node_submit_count":1,"durable_node_receipt":true,"scripted_inclusion_height":12,
        "signed_successor":13,"original09_continuation":true,"effectful_tail":if effectful_tail14_selected() { 14 } else if effectful_tail13_selected() { 13 } else { 12 },
        "no_financial_dispatch_in_effectful_tail":true,"receipt_sha256":hex::encode(sha(&receipt)),
        "source_quiesced":true,"actual_recovered_start":true,"native_consensus":false}),
    );
}
fn after_history_collector_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_AFTER_HISTORY_COLLECTOR").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact retained H6 history-collector continuation required"),
    }
}
fn worker_rejoin_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_WORKER_REJOIN").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact original zero-sign worker-rejoin boundary required"),
    }
}
fn before_worker_completion_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_BEFORE_WORKER_COMPLETION").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact before-worker-completion boundary required"),
    }
}
fn before_prepare_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_BEFORE_PREPARE").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact before-prepare boundary required"),
    }
}
fn guarded_bootstrap_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_GUARDED_BOOTSTRAP").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact guarded bootstrap boundary required"),
    }
}
fn first_protection_selected() -> bool {
    match std::env::var("CEC_B06_F1_RESUME_FIRST_PROTECTION").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact retained first-protection boundary required"),
    }
}

#[test]
#[ignore = "one fresh F1 protected fixture; explicit reviewed launcher only; never recreate on failure"]
fn fresh_financial_setup() {
    isolation();
    let deadline = end();
    let _parent_requests = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let continuation = match std::env::var("CEC_B06_F1_RESUME_PRE_INITIALIZATION").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact selected continuation boundary required"),
    };
    let pre_enrollment = match std::env::var("CEC_B06_F1_RESUME_PRE_ENROLLMENT").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact pre-enrollment boundary required"),
    };
    let pre_protection = match std::env::var("CEC_B06_F1_RESUME_PRE_PROTECTION").as_deref() {
        Ok("1") => true,
        Err(std::env::VarError::NotPresent) => false,
        _ => panic!("exact pre-protection boundary required"),
    };
    let first_protection = first_protection_selected();
    let guarded_bootstrap = guarded_bootstrap_selected();
    let before_prepare = before_prepare_selected();
    let submit_continuation = original_submit_continuation_selected();
    let after_collector = after_history_collector_selected();
    let worker_rejoin = worker_rejoin_selected();
    let before_worker = before_worker_completion_selected();
    assert!(
        [
            continuation,
            pre_enrollment,
            pre_protection,
            first_protection,
            guarded_bootstrap,
            before_prepare,
            before_worker,
            worker_rejoin,
            after_collector,
            submit_continuation
        ]
        .iter()
        .filter(|v| **v)
        .count()
            <= 1
    );
    let before_worker = before_worker || worker_rejoin || after_collector || submit_continuation;
    let first_protection = first_protection || guarded_bootstrap || before_prepare || before_worker;
    let pre_protection = pre_protection || first_protection;
    let continuation = continuation || pre_enrollment || pre_protection;
    let secret = Zeroizing::new(fs::read("/inputs/f1-password").unwrap());
    assert_eq!(secret.len(), 32);
    let credential = || Credential::Password {
        slot: SLOT,
        password: &secret,
    };
    let retained: Option<Value> = continuation.then(|| {
        serde_json::from_slice(&fs::read(root().join("setup-expectation.json")).unwrap()).unwrap()
    });
    let namespace: Id = retained.as_ref().map_or_else(common::random, |r| {
        serde_json::from_value(r["namespace"].clone()).unwrap()
    });
    let vault_id: Id = retained.as_ref().map_or_else(common::random, |r| {
        serde_json::from_value(r["vault_id"].clone()).unwrap()
    });
    let mut vault = if continuation {
        let vault = ProtectedSetup::open(&root().join("vault"), vault_id, credential()).unwrap();
        let data = vault.load().unwrap();
        let material = data
            .material
            .as_ref()
            .expect("original retained initialization material");
        if pre_protection || pre_enrollment {
            assert!(matches!(material.phase, FinancialPhase::Initialized));
            assert!(
                material.original.is_some()
                    && material.selected_head.is_some()
                    && material.generation.is_some()
            );
            let operation = material
                .operation
                .as_ref()
                .expect("original retained operational custody");
            assert!(if recovery18_selected() {
                operation.b06_created_restore_scope()
            } else if pre_protection {
                operation.b06_pre_protection()
            } else {
                operation.b06_pre_enrollment()
            });
        } else {
            assert!(matches!(material.phase, FinancialPhase::HeadCreated));
            assert!(material.operation.is_none());
        }
        assert_eq!(
            retained.as_ref().unwrap()["owner"],
            hex::encode(vault.public_owner().unwrap())
        );
        drop(data);
        vault
    } else {
        assert!(!root().join("vault").exists() && !root().join("native").exists());
        ProtectedSetup::create(
            &root().join("vault"),
            vault_id,
            Protection::Password {
                slot: SLOT,
                password: &secret,
            },
            common::random(),
            namespace,
            "B06-F1 purpose-bound fresh owner",
        )
        .unwrap()
    };
    let (fixture, driver) = if continuation {
        retained_pre_init_fixture(
            common::selected_roles(ROLES_SCHEMA),
            &vault,
            deadline,
            pre_enrollment,
            pre_protection,
            first_protection,
            guarded_bootstrap,
            before_prepare,
            before_worker,
        )
    } else {
        let (fixture, driver) = fresh_fixture(
            common::selected_roles(ROLES_SCHEMA),
            &vault,
            namespace,
            deadline,
        );
        (fixture, Some(driver))
    };
    if guarded_bootstrap {
        prepare_recovered_scaffold();
    }
    let env = fixture.environment();
    let c = fixture.genesis.ledger().context();
    let account = crate::wallet_accounts::AccountBinding {
        context: crate::wallet_accounts::AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: retained.as_ref().map_or_else(common::random, |r| {
                serde_json::from_value(r["backend_id"].clone()).unwrap()
            }),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: c.config,
            profile: c.profile,
        },
    };
    let request = crate::pndr_owner_setup::CreateWallet {
        command_id: [0xb6; 16],
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    if !continuation {
        save(
            &root().join("setup-expectation.json"),
            &json!({"vault_id":vault_id,"backend_id":account.backend.opaque_id,"setup_command_id":request.command_id,"namespace":namespace,
        "owner":hex::encode(vault.public_owner().unwrap()),"engine_sha256":hex::encode(fixture.genesis.engine_sha256()),"config_hash":hex::encode(c.config),
        "entitlement":serde_json::from_slice::<Value>(&fs::read(root().join("native/owner-entitlement.json")).unwrap()).unwrap()["entitlement"]}),
        );
    }
    if !pre_enrollment && !pre_protection {
        vault
            .initialize(credential(), &account, &request, &env)
            .unwrap();
    }
    if first_protection && !before_prepare && !before_worker {
        let recovered_binding = vault.resume_protection_binding(&request, &env).unwrap();
        assert!(
            recovered_binding.context == account.context
                && recovered_binding.backend == account.backend
        );
    }
    let selected = if pre_protection {
        vault
            .selected_owner(credential(), &account, &request, &env)
            .unwrap()
    } else {
        vault
            .enroll(credential(), &account, &request, &env)
            .unwrap()
    };
    if first_protection {
        let settings = fixture.settings(&selected);
        let original_bytes = selected
            .read(&request.directory.join("original"), 160)
            .unwrap();
        let original = crate::wallet_store::pndr_recovery::Original(
            original_bytes.as_slice().try_into().unwrap(),
        );
        let enrollment = fs::read(&settings.enrollment.path).unwrap();
        let context = crate::pndr_owner_setup::protection_context(
            &request,
            &env,
            &settings,
            &fixture.history_trust,
            &original,
            &enrollment,
        )
        .unwrap();
        assert_eq!(
            selected
                .read(&request.directory.join("protection-context"), 32)
                .unwrap()
                .as_slice(),
            context
        );
    }
    let _services = services(&fixture, &selected, deadline, pre_protection);
    let mut history = Some(history_service(&fixture, deadline));
    let card = if before_prepare || before_worker {
        selected.retained_recovery_trust().unwrap()
    } else {
        let protected = selected
            .protect(
                &request,
                &env,
                fixture.settings(&selected),
                fixture.history_trust.clone(),
            )
            .unwrap();
        mkdir(&selected.directory().join("saved"));
        selected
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
        let card = protected.recovery_card();
        drop(protected);
        card
    };
    // Hand master custody back before any native actor or external caller opens it.
    drop(vault);
    if recovery15_selected() {
        assert!(driver.is_none());
        recovery15(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            &secret,
            &mut history,
            deadline,
        );
        return;
    }
    let mut driver = driver.expect("explicit original signing continuation selected");
    if effectful_tail12_selected() {
        effectful_tail12(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            &secret,
            &mut driver,
            &mut history,
            deadline,
        );
        return;
    }
    // Select the first real-clock preparation window only after measured setup.
    // The stopped continuation preserves H3 and appends H4 for a new real-clock
    // window; subsequent heights shift once in this same signed history.
    let shift = if original_submit11_selected() {
        5
    } else if submit_continuation {
        4
    } else if after_collector {
        3
    } else if before_worker {
        2
    } else {
        u64::from(before_prepare)
    };
    let (plan, worker_expiry) = if submit_continuation {
        let path = selected
            .directory()
            .join("saved/normal-submit-continuation09-observation.cec");
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let original: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
        assert!(matches!(
            original.response.status,
            crate::runtime_ipc::ResponseStatus::Observed
        ));
        let data = original.response.staking.unwrap();
        assert_eq!(data["submission_reply"]["submission"]["status"], "UNKNOWN");
        assert_eq!(data["proof_started"], true);
        (data["plan"].as_str().unwrap().to_owned(), 0)
    } else if before_worker {
        // Authenticate the saved normal-build Prepare with the SAME protected
        // record keys. A controller/report plan string cannot grant authority.
        let path = selected
            .directory()
            .join("saved/normal-prepare-continuation06-observation.cec");
        let plaintext = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let retained: crate::runtime_client::OperatorResult =
            serde_json::from_slice(&plaintext).unwrap();
        assert!(matches!(
            retained.response.status,
            crate::runtime_ipc::ResponseStatus::Observed
        ));
        let prepared = retained.response.staking.as_ref().unwrap();
        let plan = prepared["plan"].as_str().unwrap().to_owned();
        let _: Id = hex::decode(&plan).unwrap().try_into().unwrap();
        assert_eq!(prepared["fee"], 0);
        // Validate the saved kit/card pair via the normal protected record API.
        let _ = selected.retained_recovery_trust().unwrap();
        drop(history.take());
        let anchor6 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 432000
            + 120;
        append_block(
            &fixture,
            &mut driver,
            if after_collector { 7 } else { 6 },
            anchor6,
            vec![],
            deadline,
        );
        let replay5 = VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            if after_collector { 6 } else { 5 },
            deadline,
        )
        .unwrap();
        advance_original_writers(&fixture, replay5.ledger(), &[]);
        history = Some(history_service(&fixture, deadline));
        worker_completion_expiry(
            &fixture,
            vault_id,
            &account,
            &request,
            &secret,
            &plan,
            Some(&retained.local_request_id),
            anchor6 + 432000,
            deadline,
        );
        (plan, anchor6 + 432000)
    } else {
        drop(history.take());
        let anchor3 = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_secs()
            - 432000
            + 120;
        append_block(&fixture, &mut driver, 3 + shift, anchor3, vec![], deadline);
        let replay2 = VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            2 + shift,
            deadline,
        )
        .unwrap();
        advance_original_writers(&fixture, replay2.ledger(), &[]);
        history = Some(history_service(&fixture, deadline));
        let entitlement: Value = serde_json::from_slice(
            &fs::read(root().join("native/owner-entitlement.json")).unwrap(),
        )
        .unwrap();
        let prepared = normal_phase(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            "prepare",
            json!({"op":"adopt","admission":{"policy":"no_expiration"},"fee":0,"entitlement":entitlement["entitlement"]}),
            deadline,
        );
        let plan = prepared["plan"].as_str().unwrap().to_owned();
        let expiry3 = anchor3 + 432000;
        actor_dispatch_expiry(
            &fixture, vault_id, &account, &request, &secret, &plan, expiry3, deadline,
        );
        drop(history.take());
        let replay3 = VerifiedReplay::replay_until(
            &fixture.genesis,
            &fixture.roles["helper"].path,
            &fixture.engine,
            &fixture.history,
            3 + shift,
            deadline,
        )
        .unwrap();
        append_block(
            &fixture,
            &mut driver,
            4 + shift,
            anchor3 + 12,
            vec![],
            deadline,
        );
        advance_original_writers(&fixture, replay3.ledger(), &[]);
        history = Some(history_service(&fixture, deadline));
        worker_completion_expiry(
            &fixture,
            vault_id,
            &account,
            &request,
            &secret,
            &plan,
            None,
            expiry3 + 12,
            deadline,
        );
        (plan, expiry3 + 12)
    };
    // Keep the same signing owner/services through a bounded real-time catchup.
    // The durable trust floor is never reset and no fake-to-real rollback occurs.
    wait_real_time(worker_expiry, deadline);
    assert!(
        deadline.saturating_duration_since(Instant::now()) >= Duration::from_secs(240),
        "remaining genuine cached-proof/submission/recovery tail does not fit"
    );
    drop(history.take());
    let anchor5 = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs()
        - 432000
        + if submit_continuation { 180 } else { 120 };
    append_block(&fixture, &mut driver, 5 + shift, anchor5, vec![], deadline);
    let replay4 = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        4 + shift,
        deadline,
    )
    .unwrap();
    advance_original_writers(&fixture, replay4.ledger(), &[]);
    if original_submit11_selected() {
        let path = selected
            .directory()
            .join("saved/normal-submit-continuation09-observation.cec");
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let original: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
        let data = original.response.staking.unwrap();
        assert_eq!(data["submission_reply"]["submission"]["status"], "UNKNOWN");
        assert!(data["submission_continuation"].is_null());
        original_submit11_writer_audit(&fixture, replay4.ledger(), id(&data["transaction"]));
    }
    history = Some(history_service(&fixture, deadline));
    let nodes = node_services(&fixture, deadline);
    if original_submit11_selected() {
        original_submit11_handover(&fixture, replay4.ledger(), deadline);
    }
    let proxy = LostReplyProxy::start(deadline);
    let submitted = if submit_continuation {
        let path = selected
            .directory()
            .join("saved/normal-submit-continuation09-observation.cec");
        let raw = selected
            .records()
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&path).unwrap(),
                crate::runtime_client::RECORD_BYTES,
            )
            .unwrap();
        let old: crate::runtime_client::OperatorResult = serde_json::from_slice(&raw).unwrap();
        let data = old.response.staking.unwrap();
        let mut correction = Sha256::new();
        correction.update(if original_submit11_selected() {
            b"CEC-B06-F1-ORIGINAL09-CORRECTION11-v1\0"
        } else {
            b"CEC-B06-F1-ORIGINAL09-CORRECTION10-v1\0"
        });
        correction.update(fixture.roles["normal_caller"].sha256_hex.as_bytes());
        correction.update(fixture.roles["wallet_test"].sha256_hex.as_bytes());
        let correction = hex::encode(correction.finalize());
        normal_phase(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            "continue-submit",
            json!({"plan":plan,"transaction":data["transaction"],"candidate_sha256":data["candidate_sha256"],"correction_id":correction}),
            deadline,
        )
    } else {
        let proved = normal_phase(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            "prove",
            json!({"op":"prove","plan":plan}),
            deadline,
        );
        let submitted = normal_phase(
            &fixture,
            &selected,
            &card,
            vault_id,
            &account,
            &request,
            "submit",
            json!({"op":"submit","plan":plan}),
            deadline,
        );
        assert_eq!(submitted["transaction"], proved["transaction"]);
        submitted
    };
    let transaction = submitted["transaction"].as_str().unwrap().to_owned();
    assert_eq!(submitted["plan"], plan);
    assert_eq!(submitted["transaction"], transaction);
    assert_eq!(
        submitted["submission_reply"]["submission"]["status"],
        "UNKNOWN"
    );
    let accepted = proxy
        .accepted
        .recv_timeout(deadline.saturating_duration_since(Instant::now()))
        .unwrap();
    assert_eq!(accepted["tx_id_hex"], transaction);
    let receipt = cec_api::decode(accepted["receipt_b64"].as_str().unwrap(), 64 * 1024).unwrap();
    drop(proxy);
    drop(nodes); // normal node shutdown reaps before writer reopen
    post_effect_expiry(
        &fixture,
        &selected,
        vault_id,
        &account,
        &request,
        &secret,
        &plan,
        &transaction,
        anchor5 + 432000,
        deadline,
    );
    wait_real_time(anchor5 + 432000, deadline);
    let writers = open_writers(&fixture);
    let replay5 = VerifiedReplay::replay_until(
        &fixture.genesis,
        &fixture.roles["helper"].path,
        &fixture.engine,
        &fixture.history,
        5 + shift,
        deadline,
    )
    .unwrap();
    advance_writers(&writers, replay5.ledger(), &[]);
    drop(history.take());
    let recent = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_secs();
    let replay6 = append_block(&fixture, &mut driver, 6 + shift, recent, vec![], deadline);
    advance_writers(&writers, replay6.ledger(), &[]);
    let before = replay6.ledger();
    let decoded = retained_receipt(before, &receipt);
    let candidate = cec_nam::operation::Candidate::decode(decoded.payment).unwrap();
    assert_eq!(hex::encode(candidate.identity().unwrap()), transaction);
    assert_eq!(candidate.body.fee, 0);
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).unwrap();
    wait_real_time(recent + 12, deadline);
    let replay7 = append_block(
        &fixture,
        &mut driver,
        7 + shift,
        recent + 12,
        vec![entry.clone()],
        deadline,
    );
    advance_writers(&writers, replay7.ledger(), &[entry]);
    assert_eq!(
        replay7
            .ledger()
            .applied()
            .get(&candidate.identity().unwrap()),
        Some(&(7 + shift, 0))
    );
    assert_eq!(replay7.ledger().applied().len(), before.applied().len() + 1);
    assert_eq!(
        replay7
            .ledger()
            .staking()
            .unwrap()
            .funding_record(7 + shift)
            .unwrap()
            .fee_atoms,
        0
    );
    wait_real_time(recent + 24, deadline);
    append_block(
        &fixture,
        &mut driver,
        8 + shift,
        recent + 24,
        vec![],
        deadline,
    );
    drop(writers);
    history = Some(history_service(&fixture, deadline));
    native_confirm_and_pause(
        &fixture, vault_id, &account, &request, &secret, &plan, deadline,
    );
    let source_config = normal_runtime_config(&fixture, &selected, &card);
    recovered_controls(
        &fixture,
        vault_id,
        &account,
        &request,
        &secret,
        &card,
        source_config,
        &mut history,
        &plan,
        &transaction,
        &submitted["submission_reply"],
        &submitted["submission_continuation"]["binding"],
        deadline,
    );
    drop(history.take());
    driver.finish();
    save(
        &root().join("native/financial-result.json"),
        &json!({"schema":"cec-dpos-b06-f1-financial-result-v1","plan":plan,"transaction":transaction,"zero_fee":true,"node_submit_count":1,"durable_node_receipt":true,"scripted_inclusion_height":7+shift,"signed_successor":8+shift,"normal_real_clock_prepare":true,"normal_real_clock_prove":true,"normal_real_clock_submit":true,"original09_continuation":submit_continuation,"proof_and_protection_reused_without_repeat":submit_continuation,"actor_dispatch_expiry":true,"late_proof_retained":true,"source_quiesced":true,"actual_recovered_start":true,"recovered_without_trust_preview_refused":true,"recovered_use_time_start_expired":true,"native_consensus":false,"service_clock":112,"future_guard_floor_retained":true}),
    );
    println!(
        "B06_F1_FINANCIAL_PASS normal_prepare=observed real_proof=retained submit=unknown_after_real_receipt recovered_start=observed scripted_inclusion={} signed_successor={} native_consensus=false",
        7 + shift,
        8 + shift
    );
}

/// Stopped DATA audit only. No NativeWallet Start, RuntimeClient delivery,
/// provider connection, signer fixture, reserve/publish or checkpoint mutation
/// is reachable here. Ordinary constructors may repair DB metadata; the private
/// signing journals and every logical financial counter must remain identical.
#[test]
#[ignore = "exact retained H8 original; source-denied read-only launcher only"]
fn original_stopped_submit_audit() {
    original_stopped_submit_audit_inner(false);
}
#[test]
#[ignore = "additive stopped original audit02; no financial effects"]
fn original_stopped_submit_audit02() {
    original_stopped_submit_audit_inner(true);
}
fn original_stopped_submit_audit_inner(audit02: bool) {
    isolation();
    assert_eq!(
        std::env::var(if audit02 {
            "CEC_B06_F1_ORIGINAL_SUBMIT_AUDIT02"
        } else {
            "CEC_B06_F1_ORIGINAL_SUBMIT_AUDIT"
        })
        .as_deref(),
        Ok("1")
    );
    let deadline = end();
    assert!(deadline.saturating_duration_since(Instant::now()) <= Duration::from_secs(110));
    let _scope = cec_abci::pndr_transport::request_deadline_scope(deadline);
    let bytes = fs::read("/inputs/f1-continuation.json").unwrap();
    assert_eq!(
        hex::encode(sha(&bytes)),
        std::env::var("CEC_B06_F1_CONTINUATION_SHA256").unwrap()
    );
    let control: Value = serde_json::from_slice(&bytes).unwrap();
    assert_eq!(
        control["schema"],
        "cec-dpos-b06-f1-original-submit-audit-controller-v1"
    );
    assert_eq!(control["boundary"], "original-submit-audit");
    assert_eq!(control["root"], binding::RUN_ROOT);
    if audit02 {
        let previous = &control["previous_stopped_audit"];
        let result_path = root().join("native/original-submit-audit-01.json");
        let result_bytes = fs::read(&result_path).unwrap();
        let result: Value = serde_json::from_slice(&result_bytes).unwrap();
        assert_eq!(hex::encode(sha(&result_bytes)), previous["result_sha256"]);
        assert_eq!(result["controller_sha256"], previous["command_sha256"]);
        assert_eq!(result["verdict"], "OBSERVE_ONLY_DURABLE_OR_GUARDED_STATE");
        assert_eq!(result["retry_authority"], false);
        let exit_bytes =
            fs::read(root().join("controller-captures/original-submit-audit-01/exit.json"))
                .unwrap();
        assert_eq!(hex::encode(sha(&exit_bytes)), previous["exit_sha256"]);
        assert_eq!(
            serde_json::from_slice::<Value>(&exit_bytes).unwrap()["exit_code"],
            0
        );
    }
    let snapshot = control["original_setup_snapshot"].as_object().unwrap();
    assert!(!snapshot.is_empty() && snapshot.len() <= 2048);
    for (relative, pin) in snapshot {
        let relative = Path::new(relative);
        assert!(
            !relative.is_absolute()
                && relative
                    .components()
                    .all(|c| matches!(c, std::path::Component::Normal(_)))
        );
        let path = root().join(relative);
        let metadata = fs::symlink_metadata(&path).unwrap();
        assert!(metadata.is_file() && !metadata.file_type().is_symlink());
        assert_eq!(
            metadata.permissions().mode() & 0o777,
            pin["mode"].as_u64().unwrap() as u32
        );
        assert_eq!(metadata.len(), pin["bytes"].as_u64().unwrap());
        assert_eq!(
            hex::encode(sha(&fs::read(path).unwrap())),
            pin["sha256_hex"]
        );
    }
    assert_eq!(selected_cut(), 8);
    for name in [
        "o",
        "o.control",
        "p/c.sock",
        "native/public/blocks/block-9.json",
    ] {
        assert!(!root().join(name).exists());
    }
    assert_eq!(
        fs::read_dir(root().join("native/driver-decisions"))
            .unwrap()
            .count(),
        34
    );
    let roles = common::selected_roles(ROLES_SCHEMA);
    let native = root().join("native");
    let permit = fs::read(native.join("pndr-local-authorization-verifier-02.json")).unwrap();
    let permit_value = cj::parse(&permit, 262144).unwrap();
    let worker_binding = binding::verify(&permit_value["pndr_binding"]).unwrap();
    for name in cec_core::pndr_wallet_s01b_binding::ROLES {
        assert_eq!(worker_binding.workers[name].path, roles[name].path);
        assert_eq!(
            hex::encode(worker_binding.workers[name].sha256),
            roles[name].sha256_hex
        );
    }
    let profile = cec_abci::cli::NamProfileFiles::load(&native.join("profile")).unwrap();
    let engine = native.join("engine-genesis.json");
    let history = native.join("public/blocks");
    let genesis = Arc::new(
        ApplicationGenesis::load_dpos_b06_local_with_cancel(
            &roles["helper"].path,
            &engine,
            id(&permit_value["engine_genesis_sha256_hex"]),
            id(&permit_value["config_hash_hex"]),
            profile.artifacts(),
            profile.trust(),
            &permit,
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .unwrap(),
    );
    let replay8 = VerifiedReplay::replay_until(
        &genesis,
        &roles["helper"].path,
        &engine,
        &history,
        8,
        deadline,
    )
    .unwrap();
    let replay7 = VerifiedReplay::replay_until(
        &genesis,
        &roles["helper"].path,
        &engine,
        &history,
        7,
        deadline,
    )
    .unwrap();
    let fixture = NativeFixture {
        run: root().to_owned(),
        genesis,
        engine,
        history,
        roles,
        history_trust: native.join("history-trust-verifier-02.json"),
        certificates: std::cell::RefCell::new(None),
    };
    let expectation: Value =
        serde_json::from_slice(&fs::read(root().join("setup-expectation.json")).unwrap()).unwrap();
    let vault_id: Id = serde_json::from_value(expectation["vault_id"].clone()).unwrap();
    let password = Zeroizing::new(fs::read("/inputs/f1-password").unwrap());
    assert_eq!(password.len(), 32);
    let vault = ProtectedSetup::open(
        &root().join("vault"),
        vault_id,
        Credential::Password {
            slot: SLOT,
            password: &password,
        },
    )
    .unwrap();
    assert_eq!(
        hex::encode(vault.public_owner().unwrap()),
        expectation["owner"]
    );
    assert_eq!(
        worker_binding.owners[0].owner_key,
        vault.public_owner().unwrap()
    );
    let env = fixture.environment();
    let context = fixture.genesis.ledger().context();
    let account = crate::wallet_accounts::AccountBinding {
        context: crate::wallet_accounts::AccountContext::from_setup(&env),
        backend: cec_wallet_catalog::BackendReference {
            opaque_id: serde_json::from_value(expectation["backend_id"].clone()).unwrap(),
            version: 1,
            genesis: fixture.genesis.ledger().genesis_hash(),
            configuration: context.config,
            profile: context.profile,
        },
    };
    let request = crate::pndr_owner_setup::CreateWallet {
        command_id: [0xb6; 16],
        directory: PathBuf::from(binding::OWNER_ROOT),
        transport: crate::pndr_recovery_kit::TransportMode::Off,
    };
    let selected = vault
        .selected_owner(
            Credential::Password {
                slot: SLOT,
                password: &password,
            },
            &account,
            &request,
            &env,
        )
        .unwrap();
    let _saved_trust = selected.retained_recovery_trust().unwrap();
    let _setup = selected.setup_lease().unwrap();
    let result_path = selected
        .directory()
        .join("saved/normal-submit-continuation09-observation.cec");
    let result_raw = selected
        .records()
        .open(
            &result_path,
            crate::protected_records::RecordPurpose::OperatorResult,
            &fs::read(&result_path).unwrap(),
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let original: crate::runtime_client::OperatorResult =
        serde_json::from_slice(&result_raw).unwrap();
    assert!(matches!(
        original.response.status,
        crate::runtime_ipc::ResponseStatus::Observed
    ));
    let observed = original.response.staking.as_ref().unwrap();
    let plan_text = observed["plan"].as_str().unwrap();
    let plan = id(&observed["plan"]);
    let transaction = id(&observed["transaction"]);
    let candidate_hash = id(&observed["candidate_sha256"]);
    let client = selected
        .runtime_client(&root().join("o"), &request.directory.join("runtime-client"))
        .unwrap();
    let ticket = client.load(&original.local_request_id).unwrap();
    assert!(
        matches!(ticket.command(),crate::runtime_ipc::TypedRuntimeCommand::Staking {operation:crate::dpos_owner::Command::Submit {plan}} if plan==plan_text)
    );
    assert_eq!(
        client.request_file(&ticket).unwrap().to_str().unwrap(),
        original.retained_request_file
    );
    let ticket_path = client.request_file(&ticket).unwrap();
    let receipt_path = client.receipt_file(&ticket).unwrap();
    let ticket_before = (
        fs::read(&ticket_path).unwrap(),
        fs::read(&receipt_path).unwrap(),
    );
    // Authenticate the already retained client receipt without IPC or rewrite.
    let receipt_plain = selected
        .records()
        .open(
            &receipt_path,
            crate::protected_records::RecordPurpose::RuntimeRecord,
            &ticket_before.1,
            crate::runtime_client::RECORD_BYTES,
        )
        .unwrap();
    let retained_receipt: Value = serde_json::from_slice(&receipt_plain).unwrap();
    assert_eq!(
        retained_receipt["local_request_id"],
        original.local_request_id
    );
    assert_eq!(
        retained_receipt["request_sha256_hex"],
        ticket.request_sha256_hex()
    );
    let keyring = request.directory.join("keyring");
    let wallet_root = request.directory.join("wallet");
    let wallet_id: Id = crate::secret_store::read_private(&keyring.join("llwr-wallet-id"), 32)
        .unwrap()
        .try_into()
        .unwrap();
    let joint_context = cec_abci::joint_head::Context {
        network: context.network,
        config: context.config,
        genesis: fixture.genesis.ledger().genesis_hash(),
        profile: context.profile,
    };
    let head_before = fs::read(keyring.join("current-head")).unwrap();
    let marker_before = fs::read(keyring.join("pndr-publication-v1")).unwrap();
    let head = cec_abci::joint_head::OpenedJointHead::open_guarded_custodied(
        &keyring,
        &wallet_root.join("indexed-objects-v2/objects"),
        joint_context,
        wallet_id,
        selected.identity().clone(),
        |opening, identity| {
            crate::financial_custody::authenticate_selection(
                &wallet_root,
                &keyring,
                opening,
                identity,
            )
            .map_err(|_| cec_abci::joint_head::Error::Corrupt)
        },
    )
    .unwrap();
    let mut store =
        crate::wallet_store::WalletStore::open_joint(&wallet_root.join("indexed-objects-v2"), head)
            .unwrap();
    selected.check_store(&mut store).unwrap();
    store.audit_dpos_owner().unwrap();
    let wallet_before =
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut store).unwrap();
    let mut view = cec_abci::incremental::VerifiedIncremental::restore(
        &fixture.genesis,
        store.joint_head().unwrap(),
        &request.directory.join("public-pages"),
    )
    .unwrap();
    assert_eq!(view.height(), 7);
    assert_eq!(view.state_hash(), replay7.ledger().state_hash());
    assert_eq!(view.root(), replay7.ledger().root());
    let retained_plan = store.dpos_plan(&plan).unwrap();
    let candidate = store.dpos_candidate(&plan).unwrap().unwrap();
    assert_eq!(candidate.id, transaction);
    let candidate_bytes =
        cec_api::decode(&candidate.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap();
    assert_eq!(sha(&candidate_bytes), candidate_hash);
    let parsed = cec_nam::operation::Candidate::decode(&candidate_bytes).unwrap();
    retained_plan.check_candidate(&parsed).unwrap();
    assert_eq!(
        crate::wallet_v2::native_verifier(fixture.genesis.ledger().descriptor())
            .unwrap()
            .verify(&candidate_bytes)
            .unwrap()
            .identity(),
        transaction
    );
    assert_eq!(
        view.validate_retained_payment(&candidate_bytes).unwrap(),
        transaction
    );
    let status_before = store.dpos_status(&plan).unwrap();
    assert!(status_before.proof_started && status_before.tx == Some(transaction));
    let mut submission_key = Sha256::new();
    submission_key.update(b"CEC-DPOS-OWNER-SUBMISSION-REPLY-v1\0");
    submission_key.update(plan);
    let submission_key: Id = submission_key.finalize().into();
    let submission_before = store.runtime_job_record(submission_key).unwrap().unwrap();
    let submission: Value = serde_json::from_slice(&submission_before).unwrap();
    assert_eq!(submission["plan"], plan_text);
    assert_eq!(submission["transaction"], hex::encode(transaction));
    assert_eq!(submission["candidate_sha256"], hex::encode(candidate_hash));
    assert_eq!(submission["submission"]["status"], "UNKNOWN");
    let mut rows = Vec::new();
    let mut any_effect = false;
    for i in 0..4 {
        assert!(Instant::now() < deadline);
        let database = native.join(format!("cec-certificates/db-{i}"));
        let identity = native.join(format!("cec-certificates/identity-{i}"));
        for path in [
            database.join("CURRENT"),
            database.join("IDENTITY"),
            identity.join("cec-continuity.bin"),
            identity.join("cec-signing-key.bin"),
        ] {
            assert!(fs::symlink_metadata(path).unwrap().is_file());
        }
        let db_census = || {
            let mut paths = fs::read_dir(&database)
                .unwrap()
                .map(|entry| entry.unwrap().path())
                .collect::<Vec<_>>();
            paths.sort();
            let mut digest = Sha256::new();
            for path in paths {
                let metadata = fs::symlink_metadata(&path).unwrap();
                assert!(metadata.is_file() && !metadata.file_type().is_symlink());
                digest.update(path.file_name().unwrap().as_encoded_bytes());
                digest.update(metadata.len().to_be_bytes());
                digest.update(sha(&fs::read(path).unwrap()));
            }
            hex::encode(digest.finalize())
        };
        let database_before = db_census();
        let guard = identity.join("cec-continuity.bin");
        let guard_before = sha(&fs::read(&guard).unwrap());
        // open_nam_with_limits replays every authenticated original guard batch;
        // existing CURRENT/IDENTITY/guard preconditions forbid its Create branch.
        let writer = cec_store::DurableWriter::open_nam_with_limits(
            cec_store::WriterConfig {
                database: database.clone(),
                identity,
            },
            fixture.genesis.ledger().clone(),
            cec_store::WriterResourceLimits {
                max_journal_bytes: 64 * 1024 * 1024 * 1024,
                ..Default::default()
            },
        )
        .unwrap();
        let state_before = writer.status().unwrap();
        let ledger_before = writer.snapshot().unwrap();
        let head_before_writer = writer.committed_head().unwrap();
        assert_eq!(
            writer.public_key().unwrap(),
            fixture.genesis.ledger().descriptor().members()[i].cec_public_key
        );
        assert_eq!(ledger_before.height(), 7);
        assert_eq!(ledger_before.state_hash(), replay7.ledger().state_hash());
        assert_eq!(ledger_before.root(), replay7.ledger().root());
        let facts = writer.financial_candidate_status(transaction).unwrap();
        let admission = writer
            .with_admission_view(
                &[cec_store::WriterAdmissionCandidate {
                    tx: transaction,
                    payment: &candidate_bytes,
                }],
                Clone::clone,
            )
            .unwrap();
        let admitted = &admission.entries[&transaction];
        let mut artifacts = Vec::new();
        let mut guarded_vote_read = false;
        for (name, kind) in [
            ("payment", cec_store::ArtifactKind::Payment),
            ("reserve_vote", cec_store::ArtifactKind::ReserveVote),
            ("publish_vote", cec_store::ArtifactKind::PublishVote),
            (
                "reservation_certificate",
                cec_store::ArtifactKind::ReservationCertificate,
            ),
            ("receipt", cec_store::ArtifactKind::Receipt),
        ] {
            match writer.artifacts(kind, transaction, 64) {
                Ok(values) => {
                    assert!(values.len() < 64);
                    for value in values {
                        if name == "payment" {
                            assert_eq!(value, candidate_bytes);
                        }
                        any_effect = true;
                        artifacts.push(json!({"kind":name,"sha256":hex::encode(sha(&value)),"bytes":value.len()}));
                    }
                }
                Err(cec_store::StoreError::SigningHalted)
                    if matches!(
                        kind,
                        cec_store::ArtifactKind::ReserveVote | cec_store::ArtifactKind::PublishVote
                    ) =>
                {
                    guarded_vote_read = true;
                    // Emission is correctly refused when no current intent
                    // exists. Only audit02's separate historical DATA query
                    // can establish whether there ever was a private duty.
                    if !audit02 {
                        any_effect = true;
                    }
                }
                Err(error) => panic!("writer API DATA read refused: {error:?}"),
            }
        }
        let historical_data = if audit02 {
            match writer.historical_payment_duties(transaction) {
                Ok(data) => {
                    any_effect |= data.has_duty();
                    json!({"status":"authenticated_complete_private_history","counts":{
                        "ordinary_intents":data.ordinary_intents,"ordinary_unsigned_intents":data.ordinary_unsigned_intents,
                        "ordinary_votes":data.ordinary_votes,"financial_continuations":data.financial_continuations,
                        "financial_unsigned_continuations":data.financial_unsigned_continuations,"financial_votes":data.financial_votes,
                        "outbox_rows":data.outbox_rows,"pending_outbox_rows":data.pending_outbox_rows,
                        "reservation_history_rows":data.reservation_history_rows,"authority_reservation_history_rows":data.authority_reservation_history_rows,
                        "active_reservation_rows":data.active_reservation_rows,"local_reservation":data.local_reservation,"financial_dependency":data.financial_dependency}})
                }
                Err(error) => {
                    any_effect = true;
                    json!({"status":"unavailable_observe_only","error":format!("{error:?}")})
                }
            }
        } else {
            json!({"status":"NOT_RUN_AUDIT01"})
        };
        let pending = writer.pending_votes();
        let pending_count = pending.as_ref().map(Vec::len).ok();
        if pending.as_ref().is_ok_and(|votes| !votes.is_empty()) || pending.is_err() {
            any_effect = true;
        }
        let included = writer.artifact("checkpoint_tx", &transaction).unwrap();
        let proposed = writer.checkpoint_record(8).unwrap();
        let has_proposal = proposed.is_some();
        any_effect |= facts.payment_known
            || facts.fact_known
            || facts.restriction_count > 0
            || admitted.class != cec_store::WriterAdmissionClass::Ordinary
            || admitted.terminal
            || admitted.receipt.is_some()
            || included.is_some()
            || has_proposal
            || state_before.reserve_count > 0
            || state_before.signing_halted;
        let api_status = if included.is_some() {
            "CHECKPOINTED"
        } else if artifacts.iter().any(|v| v["kind"] == "receipt") {
            "FINAL_NOT_YET_SPENDABLE"
        } else if artifacts.iter().any(|v| v["kind"] == "payment") {
            "PENDING_UNKNOWN"
        } else {
            "UNKNOWN"
        };
        assert_eq!(writer.status().unwrap(), state_before);
        assert_eq!(writer.committed_head().unwrap(), head_before_writer);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            ledger_before.state_hash()
        );
        rows.push(json!({"writer":i,"private_history_replayed":true,"durable_sequence_before":state_before.durable_sequence,"durable_sequence_after":writer.status().unwrap().durable_sequence,"height":7,"state_hash":hex::encode(ledger_before.state_hash()),"root":hex::encode(ledger_before.root()),"reserve_count_before":state_before.reserve_count,"reserve_count_after":writer.status().unwrap().reserve_count,"signing_halted":state_before.signing_halted,"payment_known":facts.payment_known,"fact_known":facts.fact_known,"restriction_count":facts.restriction_count,"admission_class":format!("{:?}",admitted.class),"terminal":admitted.terminal,"pending_votes":pending_count,"guarded_vote_read":guarded_vote_read,"historical_duties":historical_data,"checkpoint_artifact_present":included.is_some(),"proposal_present":has_proposal,"writer_api_status_equivalent":api_status,"artifacts":artifacts,"guard_sha256":hex::encode(guard_before)}));
        drop(writer);
        let database_after = db_census();
        let row = rows.last_mut().unwrap();
        row["database_files_digest_before"] = json!(database_before);
        row["database_files_digest_after"] = json!(database_after);
        row["database_physical_files_changed"] = json!(database_before != database_after);
        assert_eq!(sha(&fs::read(&guard).unwrap()), guard_before);
    }
    assert!(store.dpos_status(&plan).unwrap() == status_before);
    assert!(store.dpos_candidate(&plan).unwrap().unwrap() == candidate);
    assert_eq!(
        store
            .runtime_job_record(submission_key)
            .unwrap()
            .unwrap()
            .as_slice(),
        submission_before.as_slice()
    );
    assert!(
        crate::wallet_store::pndr_recovery::selected_financial_data(&mut store).unwrap()
            == wallet_before
    );
    assert_eq!(fs::read(keyring.join("current-head")).unwrap(), head_before);
    assert_eq!(
        fs::read(keyring.join("pndr-publication-v1")).unwrap(),
        marker_before
    );
    assert_eq!(
        (
            fs::read(&ticket_path).unwrap(),
            fs::read(&receipt_path).unwrap()
        ),
        ticket_before
    );
    assert_eq!(
        fs::read_dir(root().join("native/driver-decisions"))
            .unwrap()
            .count(),
        34
    );
    assert!(Instant::now() < deadline);
    save(
        &native.join(if audit02 {
            "original-submit-audit-02.json"
        } else {
            "original-submit-audit-01.json"
        }),
        &json!({"schema":if audit02 { "cec-dpos-b06-f1-original-submit-stopped-audit-v2" } else { "cec-dpos-b06-f1-original-submit-stopped-audit-v1" },"previous_stopped_audit":control["previous_stopped_audit"],"scope":"authenticated_original_wallet_and_all_four_original_writer_API_DATA","controller_sha256":hex::encode(sha(&bytes)),"plan":hex::encode(plan),"transaction":hex::encode(transaction),"candidate_sha256":hex::encode(candidate_hash),"original_request_id":original.local_request_id,"original_request_sha256":ticket.request_sha256_hex(),"signed_native_tip":8,"signed_native_hash":hex::encode(replay8.native_tip()),"wallet_and_writer_height":7,"proof_verified":true,"retained_protection_material_authenticated":true,"fresh_provider_protection":"NOT_RUN","normal_network_API":"NOT_RUN","wallet_logical_state_unchanged":true,"private_signing_journals_unchanged":true,"constructor_DB_metadata_recovery_may_occur":true,"submission_status":"UNKNOWN","verdict":if any_effect{"OBSERVE_ONLY_DURABLE_OR_GUARDED_STATE"}else{"NO_DURABLE_ORIGINAL_EFFECT_IN_ALL_FOUR_AUTHENTICATED_WRITER_HISTORIES"},"retry_authority":false,"new_signatures":0,"new_headers":0,"new_proofs":0,"new_submits":0,"writers":rows}),
    );
    println!(
        "{} writer_api_data=true all_four_private_histories=true unchanged_logical_state=true retry_authority=false",
        if audit02 {
            "B06_F1_ORIGINAL_SUBMIT_AUDIT02_PASS"
        } else {
            "B06_F1_ORIGINAL_SUBMIT_AUDIT_PASS"
        }
    );
}
