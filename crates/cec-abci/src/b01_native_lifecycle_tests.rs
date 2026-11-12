//! B01-only fixture and observations. Live consensus always uses cec-abci-node.
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
    s07_native_tests::{config, id, limits, read, save, trust},
};
use cec_crypto::NativeCrypto;
use cec_nam::{
    dpos::admin::{EmergencyRemove, RemoveAfterRotation, Retire, Rotate},
    note::FieldBytes,
    proof::Artifacts,
};
use cec_store::{DurableWriter, ProvisionedIdentity};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
#[path = "s07_fixture.rs"]
mod signed_fixture;
const SCHEMA: &str = "cec-b01-native-lifecycle-public-v1";
fn random_id() -> [u8; 32] {
    let mut b = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut b)
        .unwrap();
    b
}
fn fresh_key() -> SigningKey {
    let mut b = random_id();
    let k = SigningKey::from_bytes(&b);
    b.fill(0);
    k
}
fn write_bytes(path: impl AsRef<Path>, bytes: &[u8]) {
    let mut f = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    f.write_all(bytes).unwrap();
    f.sync_all().unwrap();
}
fn specialize(fixture: &mut f::Fixture) {
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-b01-native-lifecycle-local-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_ledger::staking::native_lifecycle_profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
}
fn native_key(path: &Path) -> SigningKey {
    // Current Comet Ed25519 private-key representation; private bytes never leave memory.
    let value = read(path);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = Vec::new();
    let (mut word, mut bits) = (0u32, 0);
    for c in value["priv_key"]["value"]
        .as_str()
        .unwrap()
        .bytes()
        .take(86)
    {
        let n = alphabet.iter().position(|v| *v == c).unwrap() as u32;
        word = (word << 6) | n;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((word >> bits) as u8);
        }
    }
    assert_eq!(out.len(), 64);
    let key = SigningKey::from_bytes(&out[..32].try_into().unwrap());
    assert_eq!(&out[32..], key.verifying_key().as_bytes());
    out.fill(0);
    key
}
fn initialize(root: &Path) {
    let network = read(root.join("network.json"));
    assert_eq!(network["schema"], "cec-b01-native-lifecycle-loopback-v1");
    assert_eq!(network["nodes"].as_array().unwrap().len(), 4);
    let public: [_; 4] = std::array::from_fn(|i| {
        fs::create_dir(root.join(format!("v{i}/writer"))).unwrap();
        ProvisionedIdentity::provision(&config(root, i).identity)
            .unwrap()
            .public_key()
    });
    let native: [_; 4] = std::array::from_fn(|i| {
        native_key(&root.join(format!("v{i}/engine/config/priv_validator_key.json")))
    });
    let operators = std::array::from_fn(|_| fresh_key());
    let finalizer = fresh_key();
    let mut secret = random_id();
    secret[30..].fill(0);
    secret[0] |= 1;
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: FieldBytes::new(secret).unwrap(),
        network: random_id(),
    };
    secret.fill(0);
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (mut fixture, plan) = financial_handover::fixture_with_operational_entry_keys(
        &public,
        artifacts.clone(),
        &native,
        &keys,
    );
    specialize(&mut fixture);
    assert_eq!(plan.registrations.len(), 4);
    assert_eq!(plan.instructions.len(), 1);
    let registration_context = plan
        .registration_context(
            fixture.genesis.allocations(),
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    let ledger = fixture.ledger(&NativeCrypto::new());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!ledger.descriptor().network_admission_allowed());
    let context = ledger
        .descriptor()
        .retirement_context(ledger.staking().unwrap());
    let removed = network["removed_index"].as_u64().unwrap() as usize;
    assert!(removed < 4);
    for (i, node) in network["nodes"].as_array().unwrap().iter().enumerate() {
        let registration = plan
            .registrations
            .iter()
            .find(|r| r.registration.consensus == id(&node["public_key_hex"]))
            .unwrap();
        let r = &registration.registration;
        assert_eq!(r.operator, operators[i].verifying_key().to_bytes());
        save(
            root.join(format!("genesis-pop-request-{i}.json")),
            &json!({"schema":"cec-dpos-b01-native-lifecycle-genesis-pop-v1","context_hex":hex::encode(registration_context),"registration":{"pool_hex":hex::encode(r.pool),"operator_hex":hex::encode(r.operator),"consensus_hex":hex::encode(r.consensus),"financial_owner_hex":hex::encode(r.financial_owner.bytes()),"initial_commission":r.initial_commission,"commission":r.commission,"maximum_commission":r.maximum_commission,"self_bond_minimum":r.self_bond_minimum,"metadata":r.metadata,"sequence":r.sequence,"paused":r.paused,"retired":r.retired}}),
        );
        save(
            root.join(format!("genesis-pop-expected-{i}.json")),
            &json!({"public_key_hex":hex::encode(r.consensus),"signature_hex":hex::encode(registration.consensus_pop)}),
        );
        if i == removed {
            let mut request = EmergencyRemove {
                context,
                pool: r.pool,
                consensus: r.consensus,
                request_id: random_id(),
                sequence: 1,
                signature: [0; 64],
            };
            request.signature = operators[i].sign(&request.message().unwrap()).to_bytes();
            let mut framed = Vec::new();
            cec_core::wire::put_bytes(&mut framed, &request.encode().unwrap()).unwrap();
            write_bytes(root.join("emergency-remove.bin"), &framed);
            save(
                root.join("control.json"),
                &json!({"request_identity_hex":hex::encode(request.identity().unwrap()),"pool_hex":hex::encode(r.pool),"consensus_hex":hex::encode(r.consensus),"operator_hex":hex::encode(r.operator),"framed_sha256":hex::encode(Sha256::digest(&framed))}),
            );
        }
    }
    let app = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    let powers = ledger.staking().unwrap().authority_at(1).unwrap();
    save(
        root.join("public.json"),
        &json!({"schema":SCHEMA,"chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),"app_hash_hex":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),"trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},"powers":powers.iter().map(|p|json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>()}),
    );
    fs::create_dir(root.join("profile")).unwrap();
    write_bytes(
        root.join("profile/nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    write_bytes(
        root.join("profile/nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    write_bytes(
        root.join("profile/Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(
        root.join("profile/initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1","genesis_artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),"policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
    );
}
fn load(root: &Path, helper: &Path, live: bool) -> Arc<ApplicationGenesis> {
    load_index(root, helper, live, 0)
}
fn load_index(root: &Path, helper: &Path, live: bool, index: usize) -> Arc<ApplicationGenesis> {
    let p = read(root.join("public.json"));
    assert_eq!(p["schema"], SCHEMA);
    let network = read(root.join("network.json"));
    let engine = root.join("engine-genesis.json");
    let sha = Sha256::digest(fs::read(&engine).unwrap()).into();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    Arc::new(
        if live {
            ApplicationGenesis::load_native_lifecycle(
                helper,
                &engine,
                network["nodes"][index]["rpc"].as_str().unwrap(),
                sha,
                id(&p["config_hash_hex"]),
                artifacts,
                &trust(&p),
            )
        } else {
            ApplicationGenesis::load_native_lifecycle_component(
                helper,
                &engine,
                &root.join("history"),
                sha,
                id(&p["config_hash_hex"]),
                artifacts,
                &trust(&p),
            )
        }
        .unwrap(),
    )
}
fn preflight(root: &Path, helper: &Path) {
    let genesis = load(root, helper, true);
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    assert_eq!(
        genesis.ledger().staking().unwrap().config().local_profile,
        cec_ledger::staking::native_lifecycle_profile()
    );
    // Original writer 0 is created once and retained. Live CLI must reopen it.
    let identity = ProvisionedIdentity::open_unbound(&config(root, 0).identity).unwrap();
    let writer = DurableWriter::create_nam_with_limits(
        config(root, 0),
        identity,
        genesis.ledger().clone(),
        limits(),
    )
    .unwrap();
    let status = writer.status().unwrap();
    let financial = writer.financial_handover_status().unwrap();
    let guard = fs::metadata(config(root, 0).identity.join("cec-continuity.bin"))
        .unwrap()
        .len();
    let headroom = guard
        .checked_add(financial.reserved_journal_bytes)
        .unwrap()
        .checked_add(67_109_054)
        .unwrap();
    assert!(headroom <= status.resources.max_journal_bytes);
    save(
        root.join("preflight.json"),
        &json!({"status":"PASS","writer0_retained":true,"journal_bytes":guard,"credit":financial.reserved_journal_bytes,"credit_plus_journal_and_margin":headroom,"ceiling":status.resources.max_journal_bytes,"initial_ready":financial.ready,"epoch_blocks":5,"block_interval_ms":12000}),
    );
}
fn economics(initial: &cec_ledger::Ledger, current: &cec_ledger::Ledger) {
    let state = current.staking().unwrap();
    let base = initial.staking().unwrap().diagnostics();
    let now = state.diagnostics();
    assert_eq!(
        current.issued(),
        initial.issued() + state.funded_subsidy_atoms()
    );
    assert_eq!(current.collected_fees(), 0);
    assert_eq!(state.funded_fee_atoms(), 0);
    assert_eq!(
        u128::from(now.backing.get())
            + u128::from(now.commission_reserve.get())
            + u128::from(state.locked_treasury().get()),
        u128::from(base.backing.get())
            + u128::from(base.commission_reserve.get())
            + state.funded_subsidy_atoms() * u128::from(cec_nam::dpos::Q)
    );
    assert_eq!(now.held_reserve, base.held_reserve);
    assert_eq!(now.paid_native, base.paid_native);
    assert_eq!(current.tree_size(), initial.tree_size());
    assert_eq!(current.spends(), initial.spends());
    assert!(state.serious_events().is_empty());
    assert_eq!(state.locked_treasury().get(), 0);
}
fn replay(root: &Path, helper: &Path) {
    let selection = read(root.join("selection.json"));
    let r = selection["R"].as_u64().unwrap();
    let e = selection["E"].as_u64().unwrap();
    assert_ne!(r % 5, 0);
    assert_eq!(e, r + 2);
    let genesis = load(root, helper, false);
    let end = Instant::now() + Duration::from_secs(240);
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        &root.join("engine-genesis.json"),
        &root.join("history"),
        e,
        end,
    )
    .unwrap();
    let follow = replay
        .verify_follow_on_until(
            &genesis,
            helper,
            &root.join("engine-genesis.json"),
            &root.join("history"),
            end,
        )
        .unwrap();
    assert_eq!(follow.height, e + 1);
    let ledger = replay.ledger();
    let receipt = ledger
        .staking()
        .unwrap()
        .emergency_removal_receipt()
        .unwrap();
    assert_eq!(receipt.accepted_height, r);
    assert_eq!(receipt.emitted_height, Some(r));
    assert_eq!(receipt.effective_height, Some(e));
    let control = read(root.join("control.json"));
    assert_eq!(
        hex::encode(receipt.request.identity().unwrap()),
        control["request_identity_hex"].as_str().unwrap()
    );
    let removed = receipt.request.consensus;
    let staking = ledger.staking().unwrap();
    assert!(
        staking
            .authority_at(r + 1)
            .unwrap()
            .iter()
            .any(|p| p.consensus == removed)
    );
    assert!(
        staking
            .authority_at(e)
            .unwrap()
            .iter()
            .all(|p| p.consensus != removed)
    );
    assert_eq!(staking.authority_at(e).unwrap().len(), 3);
    economics(genesis.ledger(), ledger);
    assert_eq!(
        ledger.descriptor().financial_pool_slots().unwrap(),
        genesis
            .ledger()
            .descriptor()
            .financial_pool_slots()
            .unwrap()
    );
    assert_eq!(
        ledger.cec_roster_at(e).unwrap().keys().collect::<Vec<_>>(),
        genesis
            .ledger()
            .cec_roster_at(1)
            .unwrap()
            .keys()
            .collect::<Vec<_>>()
    );
    let header = read(root.join(format!("history/block-{}.json", e + 1)));
    let header = &header.get("result").unwrap_or(&header)["block"]["header"];
    assert_eq!(
        hex::decode(header["app_hash"].as_str().unwrap()).unwrap(),
        ledger.state_hash()
    );
    save(
        root.join("replay.json"),
        &json!({"status":"PASS_SIGNED_NAMED_E_REPLAY","R":r,"E":e,"accepted_operation":receipt.accepted_operation,"request_identity_hex":hex::encode(receipt.request.identity().unwrap()),"S_E_hex":hex::encode(ledger.state_hash()),"E_block_hash_hex":hex::encode(replay.blocks().last().unwrap().block_hash),"follow_height":follow.height,"follow_block_hash_hex":hex::encode(follow.block_hash),"issued":ledger.issued().to_string(),"funded_subsidy":staking.funded_subsidy_atoms().to_string(),"tree_size":ledger.tree_size(),"spends":ledger.spends().len(),"financial_slots":4,"native_members_E":3}),
    );
}
fn financial(root: &Path, helper: &Path) {
    let mut rows = Vec::new();
    for i in 0..4 {
        let genesis = load_index(root, helper, true, i);
        let history = root.join(format!("stopped-history/slot-{i}"));
        let verifier = genesis.ledger().replay_history_verifier(&history).unwrap();
        let writer = DurableWriter::open_nam_with_limits_and_replay_history(
            config(root, i),
            genesis.ledger().clone(),
            limits(),
            &verifier,
        )
        .unwrap();
        let ledger = writer.snapshot().unwrap();
        let status = writer.status().unwrap();
        let f = writer.financial_handover_status().unwrap();
        let e = read(root.join("selection.json"))["E"].as_u64().unwrap();
        let checkpoint = writer.checkpoint_record(e).unwrap().unwrap();
        assert!(checkpoint.committed);
        assert_eq!(
            hex::encode(checkpoint.state_hash),
            read(root.join("replay.json"))["S_E_hex"]
        );
        assert!(!f.ready && !f.sealed && f.installed.is_none());
        assert_ne!(f.effective, f.financial);
        assert!(writer.pending_financial_transition().unwrap().is_none());
        assert!(writer.pending_votes().unwrap().is_empty());
        let authority = |tag: Option<cec_core::certificate::AuthorityTag>| {
            tag.map(|t| json!({"height":t.effective_height,"identity_hex":hex::encode(t.identity)}))
        };
        rows.push(json!({"index":i,"height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),"writer_key_hex":hex::encode(writer.public_key().unwrap()),"signer_index":writer.signer_index().unwrap(),"original_financial_slots_hex":ledger.descriptor().financial_pool_slots().unwrap().iter().map(hex::encode).collect::<Vec<_>>(),"original_financial_keys_hex":ledger.cec_roster_at(ledger.height()).unwrap().keys().map(hex::encode).collect::<Vec<_>>(),"effective":authority(f.effective),"financial":authority(f.financial),"ready":f.ready,"sealed":f.sealed,"installed":f.installed.map(hex::encode),"credit":f.reserved_journal_bytes,"ceiling":f.max_journal_bytes,"reserve_count":status.reserve_count,"durable_sequence":status.durable_sequence,"pending_votes":0,"pending_transition":false,"replay_only_open_may_recover":true,"live_rpc_retained":ledger.evidence_rpc_matches(read(root.join("network.json"))["nodes"][i]["rpc"].as_str().unwrap())}));
    }
    save(
        root.join("financial.json"),
        &json!({"status":"PASS_ACTUAL_INCOMPLETE_CUT","writers":rows}),
    );
}
#[test]
#[ignore = "one B01 fresh setup or stopped same-case collection; no services"]
fn fixture_phase() {
    let root = PathBuf::from(std::env::var("CEC_B01_ROOT").unwrap());
    assert_eq!(root.canonicalize().unwrap(), root);
    let m = fs::metadata(&root).unwrap();
    assert_eq!(m.uid(), unsafe { libc::geteuid() });
    assert_eq!(m.permissions().mode() & 0o777, 0o700);
    let phase = std::env::var("CEC_B01_PHASE").unwrap();
    if phase == "init" {
        return initialize(&root);
    }
    let helper = PathBuf::from(std::env::var("CEC_B01_HELPER").unwrap());
    match phase.as_str() {
        "preflight" => preflight(&root, &helper),
        "replay" => replay(&root, &helper),
        "financial" => financial(&root, &helper),
        _ => panic!("unsupported B01 phase"),
    }
}

fn frame(body: &[u8]) -> Vec<u8> {
    let mut out = Vec::new();
    cec_core::wire::put_bytes(&mut out, body).unwrap();
    out
}
/// One genuine genesis/proof shared by three isolated component histories. Each
/// writer owns a distinct original financial key; no native engine is launched.
#[test]
#[ignore = "finite genuine signed B01 handler coverage; explicit new component root/helper/fixture"]
fn signed_handler_paths() {
    use crate::{NativeApplication, application::CecApplication, native_messages::*};
    use signed_fixture::{BlockRequest, Driver, PublicRpc};
    let root = PathBuf::from(std::env::var("CEC_B01_COMPONENT_ROOT").unwrap());
    assert!(root.is_absolute() && !root.exists());
    fs::create_dir(&root).unwrap();
    fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
    let helper = PathBuf::from(std::env::var("CEC_B01_HELPER").unwrap());
    let worker = PathBuf::from(std::env::var("CEC_B01_FIXTURE_BIN").unwrap());
    let mut identities = Vec::new();
    for i in 0..3 {
        let branch = root.join(format!("case-{i}"));
        fs::create_dir(&branch).unwrap();
        fs::set_permissions(&branch, fs::Permissions::from_mode(0o700)).unwrap();
        identities.push(ProvisionedIdentity::provision(&branch.join("identity")).unwrap());
    }
    let public = [
        identities[0].public_key(),
        identities[1].public_key(),
        identities[2].public_key(),
        fresh_key().verifying_key().to_bytes(),
    ];
    let native: [_; 4] = std::array::from_fn(|_| fresh_key());
    let operators = std::array::from_fn(|_| fresh_key());
    let finalizer = fresh_key();
    let successor = fresh_key();
    let mut secret = random_id();
    secret[30..].fill(0);
    secret[0] |= 1;
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: FieldBytes::new(secret).unwrap(),
        network: random_id(),
    };
    secret.fill(0);
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let (mut fixture, plan) = financial_handover::fixture_with_operational_entry_keys(
        &public,
        artifacts.clone(),
        &native,
        &keys,
    );
    specialize(&mut fixture);
    let initial = fixture.ledger(&NativeCrypto::new());
    let context = initial
        .descriptor()
        .retirement_context(initial.staking().unwrap());
    let registration = plan
        .registrations
        .iter()
        .find(|r| r.registration.consensus == native[0].verifying_key().to_bytes())
        .unwrap()
        .registration
        .clone();
    let old = registration.consensus;
    let new = successor.verifying_key().to_bytes();
    let mut retire = Retire {
        context,
        pool: registration.pool,
        consensus: old,
        request_id: random_id(),
        sequence: 1,
        signature: [0; 64],
    };
    retire.signature = operators[0].sign(&retire.message().unwrap()).to_bytes();
    let mut emergency = EmergencyRemove {
        context,
        pool: registration.pool,
        consensus: old,
        request_id: random_id(),
        sequence: 1,
        signature: [0; 64],
    };
    emergency.signature = operators[0].sign(&emergency.message().unwrap()).to_bytes();
    let mut rotate = Rotate {
        context,
        pool: registration.pool,
        old_key: old,
        new_key: new,
        request_id: random_id(),
        sequence: 1,
        admin_signature: [0; 64],
        possession: [0; 64],
    };
    rotate.admin_signature = operators[0]
        .sign(&rotate.admin_message().unwrap())
        .to_bytes();
    rotate.possession = successor
        .sign(&rotate.possession_message().unwrap())
        .to_bytes();
    let mut removal = RemoveAfterRotation {
        context,
        pool: registration.pool,
        // R6 precedes the already promised E7 rotation.
        consensus: old,
        request_id: random_id(),
        sequence: 2,
        signature: [0; 64],
    };
    removal.signature = operators[0].sign(&removal.message().unwrap()).to_bytes();
    let mut results = Vec::new();
    for (case, identity) in identities.into_iter().enumerate() {
        let branch = root.join(format!("case-{case}"));
        let history = branch.join("public");
        fs::create_dir(&history).unwrap();
        fs::set_permissions(&history, fs::Permissions::from_mode(0o700)).unwrap();
        let mut driver = Driver::with_timeout(&worker, &history, Duration::from_secs(300));
        let app_state = EngineAppState {
            network_descriptor: fixture.descriptor.clone(),
            nam_genesis: fixture.genesis_bytes.clone(),
            config_hash: initial.context().config,
        };
        let validators=native.iter().map(|k|json!({"seed_hex":hex::encode(k.to_bytes()),"power":initial.staking().unwrap().authority_at(1).unwrap().iter().find(|p|p.consensus==k.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
        let init=driver.call(json!({"op":"init","chain_id":initial.chain_id(),"app_state_hex":hex::encode(app_state.encode().unwrap()),"app_hash_hex":hex::encode(initial.state_hash()),"validators":validators,"successor_seed_hex":hex::encode(successor.to_bytes())}));
        let rpc = PublicRpc::new(history.join("blocks"));
        let engine_config = branch.join("engine/config");
        fs::create_dir_all(&engine_config).unwrap();
        fs::set_permissions(&engine_config, fs::Permissions::from_mode(0o700)).unwrap();
        let engine = engine_config.join("genesis.json");
        write_bytes(
            &engine,
            &fs::read(history.join("engine-genesis.json")).unwrap(),
        );
        let genesis = Arc::new(
            ApplicationGenesis::load_native_lifecycle(
                &helper,
                &engine,
                &rpc.url(),
                id(&init["genesis_sha256"]),
                initial.context().config,
                artifacts.clone(),
                &fixture.trust,
            )
            .unwrap(),
        );
        let writer = Arc::new(
            DurableWriter::create_nam_with_limits(
                cec_store::WriterConfig {
                    database: branch.join("db"),
                    identity: branch.join("identity"),
                },
                identity,
                genesis.ledger().clone(),
                limits(),
            )
            .unwrap(),
        );
        let app = CecApplication::new_dpos_native_lifecycle(
            writer.clone(),
            genesis.clone(),
            &engine,
            &rpc.url(),
        )
        .unwrap();
        // Missing predecessor refuses through the live handler, without an accepted receipt.
        if case == 2 {
            assert_ne!(
                app.check_tx(RequestCheckTx {
                    tx: frame(&removal.encode().unwrap()).into(),
                    ..Default::default()
                })
                .code,
                0
            );
        }
        let mut predecessor_financial = None;
        for height in 1..=9u64 {
            let mut entries = Vec::new();
            if (case == 0 && height == 1)
                || (case == 1 && height == 3)
                || (case == 2 && (height == 1 || height == 6))
            {
                let body = match (case, height) {
                    (0, _) => retire.encode().unwrap(),
                    (1, _) => emergency.encode().unwrap(),
                    (2, 1) => rotate.encode().unwrap(),
                    _ => removal.encode().unwrap(),
                };
                let tx = frame(&body);
                let before = writer.status().unwrap().durable_sequence;
                assert_eq!(
                    app.check_tx(RequestCheckTx {
                        tx: tx.clone().into(),
                        ..Default::default()
                    })
                    .code,
                    0
                );
                let mut bad = body.clone();
                *bad.last_mut().unwrap() ^= 1;
                let mut trailing = tx.clone();
                trailing.push(0);
                for refused in [frame(&bad), body.clone(), trailing] {
                    assert_ne!(
                        app.check_tx(RequestCheckTx {
                            tx: refused.into(),
                            ..Default::default()
                        })
                        .code,
                        0
                    );
                }
                if case == 2 && height == 1 {
                    let mut q = rotate.clone();
                    q.possession = successor.sign(&q.admin_message().unwrap()).to_bytes();
                    assert_ne!(
                        app.check_tx(RequestCheckTx {
                            tx: frame(&q.encode().unwrap()).into(),
                            ..Default::default()
                        })
                        .code,
                        0
                    );
                }
                if case == 2 && height == 6 {
                    let mut q = removal.clone();
                    q.consensus = new;
                    q.signature = operators[0].sign(&q.message().unwrap()).to_bytes();
                    assert_ne!(
                        app.check_tx(RequestCheckTx {
                            tx: frame(&q.encode().unwrap()).into(),
                            ..Default::default()
                        })
                        .code,
                        0
                    );
                }
                // Genuine wrong-operator/context/pool/key/domain signatures cannot admit.
                let mut wrong = emergency.clone();
                wrong.signature = operators[1].sign(&wrong.message().unwrap()).to_bytes();
                let wrong_operator = wrong.encode().unwrap();
                wrong.context.configuration[0] ^= 1;
                wrong.signature = operators[0].sign(&wrong.message().unwrap()).to_bytes();
                let wrong_context = wrong.encode().unwrap();
                wrong = emergency.clone();
                wrong.pool = random_id();
                wrong.signature = operators[0].sign(&wrong.message().unwrap()).to_bytes();
                let wrong_pool = wrong.encode().unwrap();
                wrong = emergency.clone();
                wrong.consensus = new;
                wrong.signature = operators[0].sign(&wrong.message().unwrap()).to_bytes();
                let wrong_key = wrong.encode().unwrap();
                wrong = emergency.clone();
                wrong.signature = operators[0].sign(&retire.message().unwrap()).to_bytes();
                for refused in [
                    wrong_operator,
                    wrong_context,
                    wrong_pool,
                    wrong_key,
                    wrong.encode().unwrap(),
                ] {
                    assert_ne!(
                        app.check_tx(RequestCheckTx {
                            tx: frame(&refused).into(),
                            ..Default::default()
                        })
                        .code,
                        0
                    );
                }
                assert_eq!(writer.status().unwrap().durable_sequence, before);
                entries.push(tx);
            }
            let snapshot = writer.snapshot().unwrap();
            let seconds = 100 + 12 * (height - 1);
            let time = tendermint_proto::google::protobuf::Timestamp {
                seconds: seconds as i64,
                nanos: 123,
            };
            if !entries.is_empty() {
                let proposal = app.prepare_proposal(RequestPrepareProposal {
                    height: height as i64,
                    time: Some(time.clone()),
                    max_tx_bytes: 2_097_152,
                    txs: entries.iter().cloned().map(Into::into).collect(),
                    ..Default::default()
                });
                assert_eq!(
                    proposal.txs.iter().map(|b| b.to_vec()).collect::<Vec<_>>(),
                    entries
                );
                let process = app.process_proposal(RequestProcessProposal {
                    height: height as i64,
                    time: Some(time.clone()),
                    hash: vec![height as u8; 32].into(),
                    txs: proposal.txs,
                    ..Default::default()
                });
                assert_eq!(
                    process.status,
                    response_process_proposal::ProposalStatus::Accept as i32
                );
            }
            let vector = |at| {
                let mut rows = snapshot
                    .staking()
                    .unwrap()
                    .authority_at(at)
                    .unwrap()
                    .iter()
                    .map(|p| cec_ledger::NativePower {
                        consensus: p.consensus,
                        power: p.power,
                    })
                    .collect::<Vec<_>>();
                rows.sort_by_key(|p| p.consensus);
                rows
            };
            let previous = vector(height.saturating_sub(1).max(1));
            let current = vector(height);
            let next = vector(height + 1);
            let mut block = BlockRequest::new(height, snapshot.state_hash(), &entries);
            block.previous_validators = Some(&previous);
            block.current_validators = Some(&current);
            block.next_validators = Some(&next);
            block.time = Some((seconds, 123));
            let signed = driver.block(block);
            let finalized = app.finalize_block(RequestFinalizeBlock {
                height: height as i64,
                time: Some(time),
                hash: id(&signed["block_hash_hex"]).to_vec().into(),
                txs: entries.iter().cloned().map(Into::into).collect(),
                ..Default::default()
            });
            assert_eq!(finalized.tx_results.len(), entries.len());
            assert!(finalized.tx_results.iter().all(|r| r.code == 0));
            app.commit();
            let now = writer.snapshot().unwrap();
            assert_eq!(now.height(), height);
            economics(&initial, &now);
            if case == 2 && height == 7 {
                let status = writer.financial_handover_status().unwrap();
                assert!(!status.ready && !status.sealed && status.installed.is_none());
                assert_ne!(status.effective, status.financial);
                predecessor_financial = Some(status.financial);
            }
            if case == 2 && height >= 8 {
                let status = writer.financial_handover_status().unwrap();
                assert_eq!(status.financial, predecessor_financial.unwrap());
                assert!(!status.ready && !status.sealed && status.installed.is_none());
            }
            if !entries.is_empty() {
                let sequence = writer.status().unwrap().durable_sequence;
                // Exact historical retries remain admissible; changed requests
                // and a genuine second original pool do not consume the lane.
                assert_eq!(
                    app.check_tx(RequestCheckTx {
                        tx: entries[0].clone().into(),
                        ..Default::default()
                    })
                    .code,
                    0
                );
                let mut changed = match (case, height) {
                    (0, _) => {
                        let mut q = retire.clone();
                        q.request_id = random_id();
                        q.signature = operators[0].sign(&q.message().unwrap()).to_bytes();
                        q.encode().unwrap()
                    }
                    (1, _) => {
                        let mut q = emergency.clone();
                        q.request_id = random_id();
                        q.signature = operators[0].sign(&q.message().unwrap()).to_bytes();
                        q.encode().unwrap()
                    }
                    (2, 1) => {
                        let mut q = rotate.clone();
                        q.request_id = random_id();
                        q.admin_signature =
                            operators[0].sign(&q.admin_message().unwrap()).to_bytes();
                        q.possession = successor.sign(&q.possession_message().unwrap()).to_bytes();
                        q.encode().unwrap()
                    }
                    _ => {
                        let mut q = removal.clone();
                        q.request_id = random_id();
                        q.signature = operators[0].sign(&q.message().unwrap()).to_bytes();
                        q.encode().unwrap()
                    }
                };
                assert_ne!(
                    app.check_tx(RequestCheckTx {
                        tx: frame(&changed).into(),
                        ..Default::default()
                    })
                    .code,
                    0
                );
                changed.fill(0);
                let other = &plan
                    .registrations
                    .iter()
                    .find(|r| r.registration.consensus == native[1].verifying_key().to_bytes())
                    .unwrap()
                    .registration;
                let mut q = emergency.clone();
                q.pool = other.pool;
                q.consensus = other.consensus;
                q.signature = operators[1].sign(&q.message().unwrap()).to_bytes();
                assert_ne!(
                    app.check_tx(RequestCheckTx {
                        tx: frame(&q.encode().unwrap()).into(),
                        ..Default::default()
                    })
                    .code,
                    0
                );
                assert_eq!(writer.status().unwrap().durable_sequence, sequence);
            }
        }
        let ledger = writer.snapshot().unwrap();
        let staking = ledger.staking().unwrap();
        let (r, e) = match case {
            0 => {
                let r = staking.retirement_receipt().unwrap();
                assert_eq!(r.accepted_height, 1);
                assert_eq!(r.emitted_height, Some(5));
                assert_eq!(r.effective_height, Some(7));
                (1, 7)
            }
            1 => {
                let r = staking.emergency_removal_receipt().unwrap();
                assert_eq!(r.accepted_height, 3);
                assert_eq!(r.accepted_operation, 0);
                assert_eq!(r.emitted_height, Some(3));
                assert_eq!(r.effective_height, Some(5));
                (3, 5)
            }
            _ => {
                let first = staking.rotation_receipt().unwrap();
                assert_eq!(first.effective_height, Some(7));
                let r = staking.removal_after_rotation_receipt().unwrap();
                assert_eq!(r.accepted_height, 6);
                assert_eq!(r.emitted_height, Some(6));
                assert_eq!(r.effective_height, Some(8));
                assert!(
                    staking
                        .authority_at(7)
                        .unwrap()
                        .iter()
                        .any(|p| p.consensus == new)
                );
                (6, 8)
            }
        };
        assert_eq!(staking.authority_at(e).unwrap().len(), 3);
        assert_eq!(
            ledger.descriptor().financial_pool_slots().unwrap(),
            initial.descriptor().financial_pool_slots().unwrap()
        );
        let financial = writer.financial_handover_status().unwrap();
        assert!(!financial.ready && !financial.sealed && financial.installed.is_none());
        assert!(writer.pending_financial_transition().unwrap().is_none());
        assert_eq!(
            ledger.cec_roster_at(9).unwrap().keys().collect::<Vec<_>>(),
            initial.cec_roster_at(1).unwrap().keys().collect::<Vec<_>>()
        );
        let checkpoint = writer.checkpoint_record(r).unwrap().unwrap();
        assert_eq!(checkpoint.entries.len(), 1);
        let entry = initial.validate_checkpoint_entry_with_context(
            &NativeCrypto::new(),
            initial.block_context(),
            &checkpoint.entries[0],
        );
        if case != 2 {
            assert!(entry.is_ok());
        }
        results.push(json!({"case":case,"scope":"genuine signed component history and actual ABCI handlers; no native process","accepted_height":r,"effective_height":e,"native_members":3,"financial_members":4,"financial_ready":financial.ready,"sealed":financial.sealed,"reserved_credit":financial.reserved_journal_bytes,"issued":ledger.issued().to_string()}));
        let replay_genesis = ApplicationGenesis::load_native_lifecycle_component(
            &helper,
            &engine,
            &history.join("blocks"),
            id(&init["genesis_sha256"]),
            initial.context().config,
            artifacts.clone(),
            &fixture.trust,
        )
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(120);
        let replay = VerifiedReplay::replay_until(
            &replay_genesis,
            &helper,
            &engine,
            &history.join("blocks"),
            e,
            deadline,
        )
        .unwrap();
        assert_eq!(
            replay.ledger().state_hash(),
            writer.checkpoint_record(e).unwrap().unwrap().state_hash
        );
        assert_eq!(
            replay
                .verify_follow_on_until(
                    &replay_genesis,
                    &helper,
                    &engine,
                    &history.join("blocks"),
                    deadline
                )
                .unwrap()
                .height,
            e + 1
        );
        drop(app);
        drop(writer);
        let replay_source = genesis
            .ledger()
            .replay_history_verifier(&history.join("blocks"))
            .unwrap();
        let reopened = DurableWriter::open_nam_with_limits_and_replay_history(
            cec_store::WriterConfig {
                database: branch.join("db"),
                identity: branch.join("identity"),
            },
            genesis.ledger().clone(),
            limits(),
            &replay_source,
        )
        .unwrap();
        assert_eq!(
            reopened.snapshot().unwrap().state_hash(),
            ledger.state_hash()
        );
        assert!(!reopened.financial_handover_status().unwrap().ready);
        drop(reopened);
        driver.finish();
    }
    save(
        root.join("handler-results.json"),
        &json!({"status":"PASS_GENUINE_SIGNED_HANDLER_PATHS","profile_hex":hex::encode(cec_ledger::staking::native_lifecycle_profile()),"cases":results}),
    );
}
