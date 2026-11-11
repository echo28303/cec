//! The maintained fresh native fixture uses the production application and
//! guarded writer. The stopped verification phase consumes public files only.

use crate::{
    application::CecApplication,
    genesis::ApplicationGenesis,
    nam_fixtures::financial_handover::OperationalEntryFixtureKeys,
    observer::VerifiedReplay,
    s07_native_tests::{config, id, initialize_fixture, limits, read, save, trust},
};
use cec_core::certificate::AuthorityTag;
use cec_nam::{
    Id,
    dpos::admin::{ROTATION_BYTES, Rotate},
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
    thread,
    time::{Duration, Instant},
};

const ROTATING: usize = 0;
const HELD: usize = 3;
const PUBLIC_SCHEMA: &str = "cec-s08-operational-entry-native-public-v1";
const ENTRY_HEIGHT: u64 = 7;
// Fixture-only bound. The stop floor is H8 or H9, with at most one private
// signing height above it. The next higher commit is at most H11.
const RESTART_COMMIT_HEIGHTS: std::ops::RangeInclusive<u64> = 9..=11;

fn random_id() -> Id {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}

fn fresh_key() -> SigningKey {
    let mut bytes = random_id();
    let key = SigningKey::from_bytes(&bytes);
    bytes.fill(0);
    key
}

fn network(root: &Path) -> Value {
    let network = read(root.join("network.json"));
    assert_eq!(network["schema"], "cec-s08-operational-entry-loopback-v1");
    assert_eq!(network["rotating_index"], json!(ROTATING));
    assert_eq!(network["held_index"], json!(HELD));
    let nodes = network["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 4);
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(node["index"], json!(index));
    }
    network
}

fn initialize(root: &Path) {
    let network = network(root);
    let successor = id(&network["successor_public_key_hex"]);
    let operators = std::array::from_fn(|_| fresh_key());
    let finalizer = fresh_key();
    let mut bond_bytes = random_id();
    // A 240-bit integer fits this field. The sole genesis bond owner neither
    // operates the guard nor signs an owner action during the native case.
    bond_bytes[30..].fill(0);
    let bond_secret = FieldBytes::new(bond_bytes).unwrap();
    bond_bytes.fill(0);
    let keys = OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network: random_id(),
    };
    let (plan, registration_context, rotation_context) = initialize_fixture(root, Some(&keys));
    assert_eq!(plan.registrations.len(), 4);
    assert_eq!(plan.instructions.len(), 1);
    for (index, node) in network["nodes"].as_array().unwrap().iter().enumerate() {
        let registration = plan
            .registrations
            .iter()
            .find(|p| p.registration.consensus == id(&node["public_key_hex"]))
            .unwrap();
        let r = &registration.registration;
        assert_eq!(r.operator, operators[index].verifying_key().to_bytes());
        assert_ne!(r.operator, successor);
        assert_ne!(r.consensus, successor);
        save(
            root.join(format!("genesis-pop-request-{index}.json")),
            &json!({
                "schema":"cec-s08-operational-entry-genesis-pop-v1",
                "context_hex":hex::encode(registration_context),
                "registration":{
                    "pool_hex":hex::encode(r.pool),
                    "operator_hex":hex::encode(r.operator),
                    "consensus_hex":hex::encode(r.consensus),
                    "financial_owner_hex":hex::encode(r.financial_owner.bytes()),
                    "initial_commission":r.initial_commission,
                    "commission":r.commission,
                    "maximum_commission":r.maximum_commission,
                    "self_bond_minimum":r.self_bond_minimum,
                    "metadata":r.metadata,
                    "sequence":r.sequence,
                    "paused":r.paused,
                    "retired":r.retired
                }
            }),
        );
        save(
            root.join(format!("genesis-pop-expected-{index}.json")),
            &json!({
                "public_key_hex":hex::encode(r.consensus),
                "signature_hex":hex::encode(registration.consensus_pop)
            }),
        );
        if index == ROTATING {
            let mut request = Rotate {
                context: rotation_context,
                pool: r.pool,
                old_key: r.consensus,
                new_key: successor,
                request_id: random_id(),
                sequence: 1,
                admin_signature: [0; 64],
                possession: [0; 64],
            };
            request.admin_signature = operators[index]
                .sign(&request.admin_message().unwrap())
                .to_bytes();
            // Export only the exact body and administrator signature. The
            // successor's restricted guard supplies the possession signature.
            let bytes = request.encode().unwrap();
            let mut file = fs::OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join("rotation-admin.bin"))
                .unwrap();
            file.write_all(&bytes[..ROTATION_BYTES - 64]).unwrap();
            file.sync_all().unwrap();
        }
    }
}

fn authority(tag: Option<AuthorityTag>) -> Value {
    tag.map_or(Value::Null, |tag| {
        json!({
            "effective_height":tag.effective_height,
            "identity_hex":hex::encode(tag.identity)
        })
    })
}

fn restart_target(root: &Path, name: &str) -> Option<u64> {
    match fs::read(root.join(name)) {
        Ok(bytes) => {
            let target: Value = serde_json::from_slice(&bytes).unwrap();
            let height = target["commit_height"].as_u64().unwrap();
            assert!(RESTART_COMMIT_HEIGHTS.contains(&height));
            Some(height)
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => None,
        Err(error) => panic!("read bounded restart target: {error}"),
    }
}

fn financial_observation(root: PathBuf, writer: Arc<DurableWriter>) {
    let initial = writer.snapshot().unwrap();
    let initial_tag = writer.financial_handover_status().unwrap();
    let initial_status = writer.status().unwrap();
    let writer_key = writer.public_key().unwrap();
    let slots = initial.descriptor().financial_pool_slots().unwrap();
    let keys = initial.cec_roster_at(1).unwrap().keys().collect::<Vec<_>>();
    assert_eq!(slots.len(), 4);
    assert_eq!(keys.len(), 4);
    assert!(keys.contains(&writer_key));
    assert!(initial_tag.ready);
    assert!(writer.pending_votes().unwrap().is_empty());
    thread::spawn(move || {
        let deadline = Instant::now() + Duration::from_secs(900);
        let sample_at = |target| {
            loop {
                assert!(Instant::now() < deadline, "financial observation deadline");
                let head = writer.committed_head().unwrap();
                if head.height < target {
                    thread::sleep(Duration::from_millis(50));
                    continue;
                }
                assert_eq!(
                    head.height, target,
                    "financial observation missed its height"
                );
                let before = writer.status().unwrap();
                let checkpoint = writer.checkpoint_record(target).unwrap().unwrap();
                let e7 = writer.checkpoint_record(ENTRY_HEIGHT).unwrap().unwrap();
                let ledger = writer.snapshot().unwrap();
                let financial = writer.financial_handover_status().unwrap();
                let pending_votes = writer.pending_votes().unwrap();
                let pending_transition = writer.pending_financial_transition().unwrap();
                let key = writer.public_key().unwrap();
                let after = writer.health_snapshot().unwrap();
                if after.head != head
                    || after.status.durable_sequence != before.durable_sequence
                    || ledger.state_hash() != head.state_hash
                {
                    continue;
                }
                assert!(checkpoint.committed && e7.committed);
                assert_eq!(checkpoint.state_hash, head.state_hash);
                assert_eq!(checkpoint.root, head.root);
                assert_eq!(checkpoint.history, head.history);
                assert_eq!(checkpoint.tree_size, head.tree_size);
                assert_eq!(ledger.descriptor().financial_pool_slots().unwrap(), slots);
                let current = ledger.cec_roster_at(target).unwrap();
                assert_eq!(current.keys().collect::<Vec<_>>(), keys);
                assert_ne!(financial.effective, financial.financial);
                assert_eq!(financial.financial, initial_tag.financial);
                assert!(!financial.ready && !financial.sealed && financial.installed.is_none());
                assert!(pending_transition.is_none());
                assert_eq!(before.reserve_count, initial_status.reserve_count);
                assert!(!before.signing_halted && pending_votes.is_empty());
                assert!(before.durable_sequence > initial_status.durable_sequence);
                assert_eq!(key, writer_key);
                return json!({
                    "schema":"cec-s08-operational-entry-financial-observation-v1",
                    "height":target,
                    "app_hash_hex":hex::encode(checkpoint.state_hash),
                    "block_hash_hex":hex::encode(checkpoint.engine_block_hash),
                    "e7_app_hash_hex":hex::encode(e7.state_hash),
                    "original_financial_slots_hex":slots.iter().map(hex::encode).collect::<Vec<_>>(),
                    "original_financial_keys_hex":keys.iter().map(hex::encode).collect::<Vec<_>>(),
                    "writer_public_key_hex":hex::encode(key),
                    "initial_ready":initial_tag.ready,
                    "effective":authority(financial.effective),
                    "financial":authority(financial.financial),
                    "financial_ready":financial.ready,
                    "sealed":financial.sealed,
                    "installed":financial.installed,
                    "pending_transition":pending_transition.is_some(),
                    "initial_writer_sequence":initial_status.durable_sequence,
                    "writer_sequence":before.durable_sequence,
                    "reserve_count":before.reserve_count,
                    "reserved_journal_bytes":financial.reserved_journal_bytes,
                    "pending_votes":pending_votes.len()
                });
            }
        };
        let e7 = sample_at(ENTRY_HEIGHT);
        save(root.join("financial-v0.json"), &e7);
        while Instant::now() < deadline {
            let Some(target) = restart_target(&root, "restart-target.json") else {
                thread::sleep(Duration::from_millis(50));
                continue;
            };
            let restart = sample_at(target);
            assert_eq!(restart["financial"], e7["financial"]);
            // Ordinary Stage/Activate records consume journal runway. The
            // held financial authority and obligations stay unchanged.
            assert_eq!(restart["e7_app_hash_hex"], e7["app_hash_hex"]);
            assert!(
                restart["writer_sequence"].as_u64().unwrap()
                    > e7["writer_sequence"].as_u64().unwrap()
            );
            save(root.join("financial-restart-v0.json"), &restart);
            return;
        }
    });
}

fn serve(root: &Path, helper: &Path) {
    let index: usize = std::env::var("CEC_S08_NODE").unwrap().parse().unwrap();
    assert!(index < 4 && index != HELD);
    let network = network(root);
    let node = &network["nodes"][index];
    let rpc = node["rpc"].as_str().unwrap();
    let public = read(root.join("public.json"));
    assert_eq!(public["schema"], PUBLIC_SCHEMA);
    let engine_genesis = root.join(format!("v{index}/engine/config/genesis.json"));
    let genesis_sha = Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into();
    let genesis = Arc::new(
        ApplicationGenesis::load_operational_entry(
            helper,
            &engine_genesis,
            rpc,
            genesis_sha,
            id(&public["config_hash_hex"]),
            Arc::new(Artifacts::derive().unwrap()),
            &trust(&public),
        )
        .unwrap(),
    );
    let identity = ProvisionedIdentity::open_unbound(&config(root, index).identity).unwrap();
    let writer = Arc::new(
        DurableWriter::create_nam_with_limits(
            config(root, index),
            identity,
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap(),
    );
    if index == ROTATING {
        financial_observation(root.to_owned(), writer.clone());
    }
    let maximum = genesis.transport_frame_bytes();
    let app =
        CecApplication::new_dpos_operational_entry(writer, genesis, &engine_genesis, rpc).unwrap();
    crate::transport::serve_loopback_with_limits(
        node["abci"].as_str().unwrap().parse().unwrap(),
        app,
        crate::transport::TransportLimits {
            max_frame_bytes: maximum,
            ..Default::default()
        },
    )
    .unwrap();
}

fn last_commit_has(history: &Path, header: u64, key: Id) -> bool {
    let address = hex::encode_upper(&Sha256::digest(key)[..20]);
    let block = read(history.join(format!("block-{header}.json")));
    let block = block.get("result").unwrap_or(&block);
    block["block"]["last_commit"]["signatures"]
        .as_array()
        .unwrap()
        .iter()
        .any(|row| row["block_id_flag"] == json!(2) && row["validator_address"] == address)
}

fn replay(root: &Path, helper: &Path) {
    let public = read(root.join("public.json"));
    assert_eq!(public["schema"], PUBLIC_SCHEMA);
    let history = root.join("history");
    let engine_genesis = root.join("engine-genesis.json");
    let genesis_sha = Sha256::digest(fs::read(&engine_genesis).unwrap()).into();
    let genesis = ApplicationGenesis::load_operational_entry_component(
        helper,
        &engine_genesis,
        &history,
        genesis_sha,
        id(&public["config_hash_hex"]),
        Arc::new(Artifacts::derive().unwrap()),
        &trust(&public),
    )
    .unwrap();
    let endpoint = restart_target(root, "history-endpoint.json");
    if endpoint.is_some() {
        assert_eq!(endpoint, restart_target(root, "restart-target.json"));
    }
    let target = endpoint.unwrap_or(ENTRY_HEIGHT);
    let deadline = Instant::now() + Duration::from_secs(120);
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        &engine_genesis,
        &history,
        target,
        deadline,
    )
    .unwrap();
    let follow = replay
        .verify_follow_on_until(&genesis, helper, &engine_genesis, &history, deadline)
        .unwrap();
    assert_eq!(follow.height, target + 1);
    let ledger = replay.ledger();
    let initial = genesis.ledger();
    let staking = ledger.staking().unwrap();
    let rotation = staking.rotation_receipt().unwrap();
    let old = rotation.request.old_key;
    let successor = rotation.request.new_key;
    let pool = rotation.request.pool;
    let network = network(root);
    assert_eq!(old, id(&network["nodes"][ROTATING]["public_key_hex"]));
    assert_eq!(successor, id(&network["successor_public_key_hex"]));
    assert!(rotation.accepted_height < 5);
    assert_eq!(rotation.emitted_height, Some(5));
    assert_eq!(rotation.effective_height, Some(7));
    for height in 1..=target {
        assert_eq!(
            staking.consensus_at(pool, height).unwrap(),
            Some(if height < 7 { old } else { successor })
        );
    }
    assert!(last_commit_has(&history, 7, old));
    assert!(!last_commit_has(&history, 7, successor));
    assert!(!last_commit_has(&history, 8, old));
    assert!(last_commit_has(&history, 8, successor));
    let h6 = &replay.blocks()[5];
    let h7 = &replay.blocks()[6];
    let h8_header = read(history.join("block-8.json"));
    let h8_header = &h8_header.get("result").unwrap_or(&h8_header)["block"]["header"];
    assert_eq!(
        hex::decode(h8_header["app_hash"].as_str().unwrap()).unwrap(),
        h7.state_hash
    );
    let h6_header = read(history.join("block-6.json"));
    let h6_header = &h6_header.get("result").unwrap_or(&h6_header)["block"]["header"];
    assert_eq!(
        hex::decode(h6_header["app_hash"].as_str().unwrap()).unwrap(),
        replay.blocks()[4].state_hash
    );
    assert_ne!(replay.blocks()[4].state_hash, h6.state_hash);
    let committed = replay.blocks().last().unwrap();
    assert_eq!(ledger.height(), target);
    assert_eq!(ledger.state_hash(), committed.state_hash);
    assert_eq!(ledger.spends(), initial.spends());
    assert_eq!(ledger.tree_size(), initial.tree_size());
    assert_eq!(ledger.collected_fees(), 0);
    assert!(staking.serious_events().is_empty());
    assert_eq!(staking.locked_treasury().get(), 0);
    let slots = ledger.descriptor().financial_pool_slots().unwrap();
    let financial_keys = ledger
        .cec_roster_at(target)
        .unwrap()
        .keys()
        .collect::<Vec<_>>();
    assert_eq!(slots, initial.descriptor().financial_pool_slots().unwrap());
    assert_eq!(
        financial_keys,
        initial.cec_roster_at(1).unwrap().keys().collect::<Vec<_>>()
    );
    assert_eq!(slots.len(), 4);
    let h8_hash = if target == ENTRY_HEIGHT {
        follow.block_hash
    } else {
        replay.blocks()[7].block_hash
    };
    let mut public_result = json!({
            "status":"PASS_PUBLIC_H7_H8_AUTHENTICATION",
            "profile_hex":hex::encode(cec_ledger::staking::operational_entry_profile()),
            "request_identity_hex":hex::encode(rotation.request.identity().unwrap()),
            "accepted_height":rotation.accepted_height,
            "emitted_height":rotation.emitted_height,
            "effective_height":rotation.effective_height,
            "pool_hex":hex::encode(pool),
            "original_native_key_hex":hex::encode(old),
            "successor_native_key_hex":hex::encode(successor),
            "original_financial_slots_hex":slots.iter().map(hex::encode).collect::<Vec<_>>(),
            "original_financial_keys_hex":financial_keys.iter().map(hex::encode).collect::<Vec<_>>(),
            "H6_block_hash_hex":hex::encode(h6.block_hash),
            "H6_header_app_hash_hex":hex::encode(replay.blocks()[4].state_hash),
            "S6_hex":hex::encode(h6.state_hash),
            "H7_block_hash_hex":hex::encode(h7.block_hash),
            "S7_hex":hex::encode(h7.state_hash),
            "H8_block_hash_hex":hex::encode(h8_hash),
            "H8_header_app_hash_hex":hex::encode(h7.state_hash),
            "last_commit_H7":"ORIGINAL_KEY",
            "last_commit_H8":"SUCCESSOR_KEY"
    });
    if endpoint.is_some() {
        let stopped = read(root.join("restart-cut.json"));
        let floor = stopped["floor"]["height"].as_u64().unwrap();
        assert!((8..=9).contains(&floor) && floor < target);
        let floor = &replay.blocks()[usize::try_from(floor - 1).unwrap()];
        assert!(last_commit_has(&history, target + 1, successor));
        assert!(!last_commit_has(&history, target + 1, old));
        public_result["status"] = json!("PASS_PUBLIC_RESTART_AUTHENTICATION");
        public_result["commit_height"] = json!(target);
        public_result["commit_block_hash_hex"] = json!(hex::encode(committed.block_hash));
        public_result["commit_app_hash_hex"] = json!(hex::encode(committed.state_hash));
        public_result["follow_height"] = json!(follow.height);
        public_result["follow_block_hash_hex"] = json!(hex::encode(follow.block_hash));
        public_result["follow_app_hash_hex"] = json!(hex::encode(committed.state_hash));
        public_result["restart_floor_height"] = json!(floor.height);
        public_result["restart_floor_block_hash_hex"] = json!(hex::encode(floor.block_hash));
        public_result["restart_floor_app_hash_hex"] = json!(hex::encode(floor.state_hash));
    }
    save(root.join("replay.json"), &public_result);
}

#[test]
#[ignore = "one exact managed fresh S08 operational-entry fixture or its public replay only"]
fn s08_operational_entry_phase() {
    let root = PathBuf::from(std::env::var("CEC_S08_OPERATIONAL_ROOT").unwrap());
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::metadata(&root).unwrap();
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    let phase = std::env::var("CEC_S08_OPERATIONAL_PHASE").unwrap();
    if phase == "init" {
        return initialize(&root);
    }
    let helper = PathBuf::from(std::env::var("CEC_S08_OBSERVER").unwrap());
    match phase.as_str() {
        "serve" => serve(&root, &helper),
        "replay" => replay(&root, &helper),
        _ => panic!("unknown guarded successor phase"),
    }
}
