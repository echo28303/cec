//! One managed P4 fixture. No successor, owner operation, or replacement service.
use super::{NamProfileFiles, NodeOptions, operational_entry_writer_limits};
use crate::{
    genesis::ApplicationGenesis,
    nam_fixtures::financial_handover::OperationalEntryFixtureKeys,
    observer::VerifiedReplay,
    s07_native_tests::{config, id, initialize_fixture, read, save},
};
use cec_core::certificate::AuthorityTag;
use cec_ledger::Ledger;
use cec_nam::{note::FieldBytes, proof::Artifacts};
use cec_store::{CheckpointRecord, DurableWriter, ProvisionedIdentity, WriterResourceLimits};
use ed25519_dalek::SigningKey;
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    net::{SocketAddr, TcpStream},
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};
use tendermint_proto::v0_38::abci::{Request, RequestQuery, Response, request, response};

const MARGIN: u64 = 67_109_054;
const CEILING: u64 = 68_719_476_736;

fn write_bytes(path: impl AsRef<Path>, bytes: &[u8]) {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
}

fn random_id() -> [u8; 32] {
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
    assert_eq!(network["schema"], "cec-s11-p4-loopback-v1");
    assert_eq!(network["held_index"], 3);
    let nodes = network["nodes"].as_array().unwrap();
    assert_eq!(nodes.len(), 4);
    for (index, node) in nodes.iter().enumerate() {
        assert_eq!(node["index"], index);
    }
    assert!(network.get("successor_public_key_hex").is_none());
    network
}

fn initialize(root: &Path) {
    let network = network(root);
    let operators = std::array::from_fn(|_| fresh_key());
    let finalizer = fresh_key();
    let mut bond_bytes = random_id();
    bond_bytes[30..].fill(0);
    let bond_secret = FieldBytes::new(bond_bytes).unwrap();
    bond_bytes.fill(0);
    let keys = OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret,
        network: random_id(),
    };
    let (plan, registration_context, _) = initialize_fixture(root, Some(&keys));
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
        save(
            root.join(format!("genesis-pop-request-{index}.json")),
            &json!({
                "schema":"cec-s08-operational-entry-genesis-pop-v1",
                "context_hex":hex::encode(registration_context),
                "registration":{
                    "pool_hex":hex::encode(r.pool),"operator_hex":hex::encode(r.operator),
                    "consensus_hex":hex::encode(r.consensus),
                    "financial_owner_hex":hex::encode(r.financial_owner.bytes()),
                    "initial_commission":r.initial_commission,"commission":r.commission,
                    "maximum_commission":r.maximum_commission,"self_bond_minimum":r.self_bond_minimum,
                    "metadata":r.metadata,"sequence":r.sequence,"paused":r.paused,"retired":r.retired
                }
            }),
        );
        save(
            root.join(format!("genesis-pop-expected-{index}.json")),
            &json!({
                "public_key_hex":hex::encode(r.consensus),"signature_hex":hex::encode(registration.consensus_pop)
            }),
        );
    }
    let public = read(root.join("public.json"));
    let artifacts = Artifacts::derive().unwrap();
    assert_eq!(artifacts.identity(), id(&public["trust"]["proof"]));
    let profile = root.join("profile");
    fs::create_dir(&profile).unwrap();
    write_bytes(
        profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    write_bytes(profile.join("nam-verifier.bin"), artifacts.verifier_bytes());
    write_bytes(
        profile.join("Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(
        profile.join("initialization-trust.json"),
        &json!({
            "schema":"cec-nam-initialization-trust-v1",
            "genesis_artifact":public["trust"]["artifact"],"proof":public["trust"]["proof"],
            "policy":public["trust"]["policy"],"descriptor":public["trust"]["descriptor"]
        }),
    );
    let _ = NamProfileFiles::load(&profile).unwrap();
}

fn options(root: &Path, helper: &Path, index: usize, create: bool) -> NodeOptions {
    let public = read(root.join("public.json"));
    let network = network(root);
    let node = &network["nodes"][index];
    let genesis = root.join(format!("v{index}/engine/config/genesis.json"));
    let mut args = vec!["--dpos-operational-entry".to_owned()];
    for (flag, value) in [
        ("--genesis", genesis.display().to_string()),
        (
            "--genesis-sha256",
            // The controller's independent retained native wrapper owns this
            // pin; never derive expected identity from a slot's candidate.
            hex::encode(Sha256::digest(
                fs::read(root.join("engine-genesis.json")).unwrap(),
            )),
        ),
        (
            "--config-hash",
            public["config_hash_hex"].as_str().unwrap().to_owned(),
        ),
        ("--native-helper", helper.display().to_string()),
        ("--profile", root.join("profile").display().to_string()),
        (
            "--store",
            config(root, index).database.display().to_string(),
        ),
        (
            "--identity",
            config(root, index).identity.display().to_string(),
        ),
        ("--listen", node["abci"].as_str().unwrap().to_owned()),
        ("--engine-rpc", node["rpc"].as_str().unwrap().to_owned()),
    ] {
        args.extend([flag.to_owned(), value]);
    }
    if create {
        args.push("--create".to_owned());
    }
    NodeOptions::parse(args.into_iter()).unwrap()
}

fn genesis(root: &Path, helper: &Path) -> Arc<ApplicationGenesis> {
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let genesis = options(root, helper, 3, false)
        .load_genesis(&profile)
        .unwrap();
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    assert!(!genesis.ledger().descriptor().network_admission_allowed());
    genesis
}

fn limits_json(limits: WriterResourceLimits) -> Value {
    assert_eq!(limits.proof_workers, 2);
    assert_eq!(limits.queued_verifications, 64);
    assert_eq!(limits.max_pending_votes, 4096);
    assert_eq!(limits.max_journal_bytes, CEILING);
    json!({"proof_workers":limits.proof_workers,"queued_verifications":limits.queued_verifications,
        "max_pending_votes":limits.max_pending_votes,"max_journal_bytes":limits.max_journal_bytes})
}

fn authority(tag: Option<AuthorityTag>) -> Value {
    tag.map_or(Value::Null, |tag| {
        json!({"effective_height":tag.effective_height,
        "identity_hex":hex::encode(tag.identity)})
    })
}

pub(super) fn ledger_facts(ledger: &Ledger) -> Value {
    let staking = ledger.staking().unwrap();
    let economics = staking.diagnostics();
    assert!(staking.rotation_receipt().is_none());
    let slots = ledger.descriptor().financial_pool_slots().unwrap();
    let keys = ledger
        .cec_roster_at(ledger.height().max(1))
        .unwrap()
        .keys()
        .collect::<Vec<_>>();
    assert_eq!(slots.len(), 4);
    assert_eq!(keys.len(), 4);
    json!({"height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
        "root_hex":hex::encode(ledger.root()),"history_hex":hex::encode(ledger.history()),
        "tree_size":ledger.tree_size(),"spends":ledger.spends().len(),
        "issued":ledger.issued().to_string(),"fees":ledger.collected_fees().to_string(),
        "funded_rewards":economics.funded_rewards.to_string(),"backing":economics.backing.get().to_string(),
        "held_reserve":economics.held_reserve.get().to_string(),"paid_native":economics.paid_native.to_string(),
        "locked_treasury":staking.locked_treasury().get().to_string(),
        "original_financial_slots_hex":slots.iter().map(hex::encode).collect::<Vec<_>>(),
        "original_financial_keys_hex":keys.iter().map(hex::encode).collect::<Vec<_>>(),
        "original_financial_associations":slots.iter().zip(ledger.descriptor().members()).map(|(pool,member)|
            json!({"pool_hex":hex::encode(pool),"financial_hex":hex::encode(member.cec_public_key),
                "original_native_hex":hex::encode(member.comet_public_key)})).collect::<Vec<_>>(),
        "native_sets":(ledger.height().max(1)..=ledger.height()+2).map(|h| {
            json!({"height":h,"members":staking.authority_at(h).unwrap().iter().map(|p|
                json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power}))
                .collect::<Vec<_>>()})}).collect::<Vec<_>>(),"rotation_receipt":false})
}

pub(super) fn checkpoint_facts(checkpoint: &CheckpointRecord) -> Value {
    assert!(checkpoint.committed);
    assert!(checkpoint.entries.is_empty());
    json!({"height":checkpoint.height,"state_hash_hex":hex::encode(checkpoint.state_hash),
        "root_hex":hex::encode(checkpoint.root),"history_hex":hex::encode(checkpoint.history),
        "tree_size":checkpoint.tree_size,"block_hash_hex":hex::encode(checkpoint.engine_block_hash),
        "input_hash_hex":hex::encode(checkpoint.input_hash),"entries":checkpoint.entries.len(),
        "native_input_hex":checkpoint.native_input.as_ref().map(|n|hex::encode(n.encode().unwrap())),
        "committed":checkpoint.committed})
}

// Call only while holding the actual writer and with engines stopped. Hashes of
// retained credentials/history establish continuity without exporting their bytes.
pub(super) fn writer_facts(root: &Path, index: usize, writer: &DurableWriter) -> Value {
    let status = writer.status().unwrap();
    let financial = writer.financial_handover_status().unwrap();
    let ledger = writer.snapshot().unwrap();
    let guard = fs::read(config(root, index).identity.join("cec-continuity.bin")).unwrap();
    assert!(guard.len() >= 80);
    let key = writer.public_key().unwrap();
    assert_eq!(&guard[16..48], &key);
    assert!(!status.signing_halted);
    assert_eq!(status.reserve_count, 0);
    assert!(writer.pending_votes().unwrap().is_empty());
    assert!(writer.pending_financial_transition().unwrap().is_none());
    let checkpoint = if ledger.height() == 0 {
        Value::Null
    } else {
        checkpoint_facts(&writer.checkpoint_record(ledger.height()).unwrap().unwrap())
    };
    let projection = root.join(format!("v{index}/engine/config/cec-native-authority.json"));
    let projection = if projection.exists() {
        read(projection)
    } else {
        Value::Null
    };
    json!({"index":index,"ledger":ledger_facts(&ledger),"checkpoint":checkpoint,"projection":projection,
        "writer_public_key_hex":hex::encode(key),"signer_index":writer.signer_index().unwrap(),
        "guard_nonce_sha256":hex::encode(Sha256::digest(&guard[48..80])),
        "guard_header_sha256":hex::encode(Sha256::digest(&guard[..80])),
        "guard_sha256":hex::encode(Sha256::digest(&guard)),"guard_bytes":guard.len(),
        "durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,
        "signing_halted":status.signing_halted,"pending_votes":0,"pending_transition":false,
        "resources":limits_json(status.resources),"financial":{
            "effective":authority(financial.effective),"financial":authority(financial.financial),
            "ready":financial.ready,"sealed":financial.sealed,
            "installed_hex":financial.installed.map(hex::encode),
            "credit":financial.reserved_journal_bytes,"limit":financial.max_journal_bytes}})
}

fn pristine(root: &Path) -> Vec<Value> {
    (0..3)
        .map(|i| {
            assert!(!config(root, i).database.exists());
            let guard = fs::read(config(root, i).identity.join("cec-continuity.bin")).unwrap();
            assert_eq!(guard.len(), 80);
            json!({"index":i,"guard_sha256":hex::encode(Sha256::digest(&guard))})
        })
        .collect()
}

fn resource_facts(root: &Path, writer: &DurableWriter) -> Value {
    let facts = writer_facts(root, 3, writer);
    let g = facts["guard_bytes"].as_u64().unwrap();
    let credit = facts["financial"]["credit"].as_u64().unwrap();
    let total = g.checked_add(credit).unwrap().checked_add(MARGIN).unwrap();
    assert!(
        total <= CEILING,
        "genuine journal + credit + margin exceeds fixed policy"
    );
    json!({"G":g,"credit":credit,"margin":MARGIN,"total":total,"ceiling":CEILING,"writer":facts})
}

fn preflight(root: &Path, helper: &Path, retained_create: bool) {
    let pristine_before = pristine(root);
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    // Crossed independent public pins must fail before writer creation.
    for flag in ["--genesis-sha256", "--config-hash"] {
        let mut crossed = options(root, helper, 3, true);
        crossed.values.insert(flag.to_owned(), "00".repeat(32));
        assert!(crossed.load_genesis(&profile).is_err());
        assert_eq!(config(root, 3).database.exists(), retained_create);
    }
    let mut crossed_helper = options(root, helper, 3, true);
    crossed_helper
        .values
        .insert("--native-helper".to_owned(), "/bin/true".to_owned());
    assert!(crossed_helper.load_genesis(&profile).is_err());
    let mut crossed_profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    crossed_profile.trust.descriptor = [0; 32];
    assert!(
        options(root, helper, 3, true)
            .load_genesis(&crossed_profile)
            .is_err()
    );
    assert_eq!(config(root, 3).database.exists(), retained_create);
    let genesis = genesis(root, helper);
    let create = options(root, helper, 3, true);
    // Explicit collector continuation only: never reset or create with used
    // custody. The original successful create's sole Initialize must be intact.
    let retained =
        retained_create.then(|| read(root.join("retained-after-collector-failure.json")));
    let writer = if let Some(retained) = &retained {
        let guard_path = config(root, 3).identity.join("cec-continuity.bin");
        let guard_before = fs::read(&guard_path).unwrap();
        assert_eq!(json!(guard_before.len()), retained["3"]["guard_bytes"]);
        assert_eq!(
            json!(hex::encode(Sha256::digest(&guard_before))),
            retained["3"]["guard_sha256"]
        );
        let writer = options(root, helper, 3, false)
            .load_writer(&genesis)
            .unwrap();
        assert_eq!(
            guard_before,
            fs::read(&guard_path).unwrap(),
            "retained create repaired/appended history"
        );
        assert_eq!(writer.status().unwrap().durable_sequence, 1);
        assert_eq!(writer.snapshot().unwrap().height(), 0);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            genesis.ledger().state_hash()
        );
        writer
    } else {
        create.load_writer(&genesis).unwrap()
    };
    let created = resource_facts(root, &writer);
    assert!(
        create.load_writer(&genesis).is_err(),
        "existing DB/owned custody must refuse create"
    );
    assert!(
        options(root, helper, 3, false)
            .load_writer(&genesis)
            .is_err(),
        "held guard must refuse open"
    );
    drop(writer);
    assert!(
        ProvisionedIdentity::open_unbound(&config(root, 3).identity).is_err(),
        "used custody is not unbound"
    );
    let writer = options(root, helper, 3, false)
        .load_writer(&genesis)
        .unwrap();
    let reopened = resource_facts(root, &writer);
    assert_eq!(
        created, reopened,
        "clean retained open changed authenticated state or credit"
    );
    drop(writer);
    assert!(
        DurableWriter::open_nam(config(root, 3), genesis.ledger().clone()).is_err(),
        "ordinary 16 GiB envelope must not replace operational policy"
    );
    let refusals = root.join("identity-refusals");
    fs::create_dir(&refusals).unwrap();
    fs::set_permissions(&refusals, fs::Permissions::from_mode(0o700)).unwrap();
    for case in [
        "missing-key",
        "crossed-key",
        "missing-history",
        "nonprivate",
        "missing-db",
    ] {
        let case_root = refusals.join(case);
        fs::create_dir(&case_root).unwrap();
        fs::set_permissions(&case_root, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = case_root.join("identity");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        if case != "missing-key" {
            let source = if case == "crossed-key" { 0 } else { 3 };
            let mut seed =
                fs::read(config(root, source).identity.join("cec-signing-key.bin")).unwrap();
            write_bytes(directory.join("cec-signing-key.bin"), &seed);
            seed.fill(0);
        }
        if case != "missing-history" {
            write_bytes(
                directory.join("cec-continuity.bin"),
                &fs::read(config(root, 3).identity.join("cec-continuity.bin")).unwrap(),
            );
        }
        if case == "nonprivate" {
            fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        }
        let copied = cec_store::WriterConfig {
            database: case_root.join("db"),
            identity: directory.clone(),
        };
        let error = match DurableWriter::open_nam_with_limits(
            copied,
            genesis.ledger().clone(),
            operational_entry_writer_limits(),
        ) {
            Ok(_) => panic!("retained identity did not refuse: {case}"),
            Err(error) => error,
        };
        assert!(
            match case {
                "missing-key" | "missing-history" => matches!(error, cec_store::StoreError::Io(_)),
                "crossed-key" => matches!(error, cec_store::StoreError::Integrity),
                "nonprivate" => matches!(error, cec_store::StoreError::Permissions),
                "missing-db" => matches!(error, cec_store::StoreError::HistoryUnavailable),
                _ => unreachable!(),
            },
            "wrong refusal gate for {case}: {error}"
        );
        assert!(!case_root.join("db").exists());
    }
    let _writer = options(root, helper, 3, false)
        .load_writer(&genesis)
        .unwrap();
    assert_eq!(pristine_before, pristine(root));
    assert_eq!(
        WriterResourceLimits::default().max_journal_bytes,
        16 * 1024 * 1024 * 1024
    );
    assert_eq!(operational_entry_writer_limits().max_journal_bytes, CEILING);
    save(
        root.join("preflight.json"),
        &json!({"schema":"cec-s11-p4-preflight-v1","status":"PASS",
        "create":created,"reopen":reopened,"pristine_live_slots":pristine_before,
        "creation_boundary":if retained_create {"reconstructed from unchanged committed Initialize after collector failure"}
            else {"observed at initial create"},
        "refusals":["crossed-genesis-pin","crossed-config-pin","crossed-helper","crossed-profile-pin",
            "existing-db-create","owned-guard-open","used-custody-unbound","ordinary-resource-envelope",
            "missing-key","crossed-key","missing-history","nonprivate","missing-db"]}),
    );
}

// Existing loopback Query is the service observation interface. This phase
// cannot open the writer because each actual reopened node owns its guard.
fn reopened_client(root: &Path) {
    reopened_client_at(
        root,
        &root.join("stopped.json"),
        &root.join("reopened.json"),
    );
}

pub(super) fn reopened_client_at(root: &Path, stopped_path: &Path, output: &Path) {
    let stopped = read(stopped_path);
    let network = network(root);
    let public = read(root.join("public.json"));
    let rows = (0..3)
        .map(|index| {
            let address: SocketAddr = network["nodes"][index]["abci"]
                .as_str()
                .unwrap()
                .parse()
                .unwrap();
            assert!(address.ip().is_loopback() && address.port() != 0);
            let mut socket = TcpStream::connect_timeout(&address, Duration::from_secs(3)).unwrap();
            socket
                .set_read_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            socket
                .set_write_timeout(Some(Duration::from_secs(3)))
                .unwrap();
            let request = Request {
                value: Some(request::Value::Query(RequestQuery {
                    path: "/cec/state".to_owned(),
                    ..Default::default()
                })),
            };
            socket
                .write_all(&request.encode_length_delimited_to_vec())
                .unwrap();
            let mut length = 0usize;
            for shift in 0..4 {
                let mut byte = [0];
                socket.read_exact(&mut byte).unwrap();
                length |= usize::from(byte[0] & 127) << (7 * shift);
                if byte[0] & 128 == 0 {
                    break;
                }
                assert!(shift < 3, "oversized service response");
            }
            assert!(length <= 32 * 1024);
            let mut bytes = vec![0; length];
            socket.read_exact(&mut bytes).unwrap();
            let response::Value::Query(response) =
                Response::decode(bytes.as_slice()).unwrap().value.unwrap()
            else {
                panic!("wrong ABCI query reply");
            };
            assert_eq!(response.code, 0);
            assert_eq!(response.height, 2);
            let actual: Value = serde_json::from_slice(&response.value).unwrap();
            let before = &stopped["writers"][index];
            let ledger = &before["ledger"];
            assert_eq!(actual["config_hash"], public["config_hash_hex"]);
            for (reply, expected) in [
                ("height", "height"),
                ("state_hash", "state_hash_hex"),
                ("root", "root_hex"),
                ("tree_size", "tree_size"),
                ("spent_count", "spends"),
                ("issued_atomic", "issued"),
                ("collected_fees_atomic", "fees"),
            ] {
                assert_eq!(actual[reply], ledger[expected]);
            }
            assert!(actual["terminal"].is_null());
            let guard = fs::read(config(root, index).identity.join("cec-continuity.bin")).unwrap();
            assert_eq!(json!(guard.len()), before["guard_bytes"]);
            assert_eq!(
                json!(hex::encode(Sha256::digest(&guard))),
                before["guard_sha256"]
            );
            let projection =
                read(root.join(format!("v{index}/engine/config/cec-native-authority.json")));
            assert_eq!(projection, before["projection"]);
            json!({"index":index,"actual_service_query":actual,"actual_projection":projection,
            "guard_sha256":before["guard_sha256"],"guard_bytes":before["guard_bytes"],
            "retained_writer_facts_joined_by_identical_state_hash_and_guard":before,
            "fresh_initialize":false})
        })
        .collect::<Vec<_>>();
    save(
        output,
        &json!({"schema":"cec-s11-p4-reopened-service-v1",
        "status":"PASS_ACTUAL_REOPENED_BEFORE_ENGINES","writers":rows}),
    );
}

fn stopped(root: &Path, helper: &Path, name: &str, height: u64) {
    let genesis = genesis(root, helper);
    let rows = (0..3)
        .map(|index| {
            let writer = options(root, helper, index, false)
                .load_writer(&genesis)
                .unwrap();
            let facts = writer_facts(root, index, &writer);
            assert_eq!(facts["ledger"]["height"], height);
            facts
        })
        .collect::<Vec<_>>();
    assert_eq!(rows[0]["ledger"], rows[1]["ledger"]);
    assert_eq!(rows[0]["ledger"], rows[2]["ledger"]);
    save(
        root.join(name),
        &json!({"schema":"cec-s11-p4-stopped-writers-v1","height":height,"writers":rows}),
    );
}

fn replay(root: &Path, helper: &Path) {
    let selection = read(root.join("selection.json"));
    assert_eq!(selection["F"], 2);
    let l = selection["L"].as_u64().unwrap();
    assert!(l <= 3);
    let c = selection["C"].as_u64().unwrap();
    assert_eq!(c, 2.max(l) + 1);
    assert_eq!(selection["H"], c + 1);
    let profile = NamProfileFiles::load(&root.join("profile")).unwrap();
    let engine_genesis = root.join("engine-genesis.json");
    let history = root.join("history");
    let public = read(root.join("public.json"));
    let genesis = ApplicationGenesis::load_operational_entry_component(
        helper,
        &engine_genesis,
        &history,
        Sha256::digest(fs::read(&engine_genesis).unwrap()).into(),
        id(&public["config_hash_hex"]),
        profile.artifacts(),
        profile.trust(),
    )
    .unwrap();
    let deadline = Instant::now() + Duration::from_secs(120);
    let expected_f =
        VerifiedReplay::replay_until(&genesis, helper, &engine_genesis, &history, 2, deadline)
            .unwrap();
    let expected_c =
        VerifiedReplay::replay_until(&genesis, helper, &engine_genesis, &history, c, deadline)
            .unwrap();
    let follow = expected_c
        .verify_follow_on_until(&genesis, helper, &engine_genesis, &history, deadline)
        .unwrap();
    assert_eq!(follow.height, c + 1);
    let f_facts = ledger_facts(expected_f.ledger());
    let c_facts = ledger_facts(expected_c.ledger());
    let initial = ledger_facts(genesis.ledger());
    for facts in [&f_facts, &c_facts] {
        for field in [
            "original_financial_slots_hex",
            "original_financial_keys_hex",
            "original_financial_associations",
            "tree_size",
            "spends",
        ] {
            assert_eq!(facts[field], initial[field]);
        }
    }
    for h in 1..=c + 1 {
        let block = read(history.join(format!("block-{h}.json")));
        let block = block.get("result").unwrap_or(&block);
        let txs = &block["block"]["data"]["txs"];
        assert!(txs.is_null() || txs.as_array().unwrap().is_empty());
    }
    let stopped = read(root.join("stopped.json"));
    for row in stopped["writers"].as_array().unwrap() {
        assert_eq!(row["ledger"], f_facts);
    }
    let rows = (0..3).map(|index| {
        let writer = options(root, helper, index, false).load_writer(&genesis).unwrap();
        let before = &stopped["writers"][index];
        let final_facts = writer_facts(root,index,&writer);
        for field in ["writer_public_key_hex","signer_index","guard_nonce_sha256","guard_header_sha256"] {
            assert_eq!(final_facts[field],before[field]);
        }
        let guard = fs::read(config(root,index).identity.join("cec-continuity.bin")).unwrap();
        let old_length = usize::try_from(before["guard_bytes"].as_u64().unwrap()).unwrap();
        assert!(guard.len() >= old_length);
        assert_eq!(json!(hex::encode(Sha256::digest(&guard[..old_length]))),before["guard_sha256"]);
        assert_eq!(checkpoint_facts(&writer.checkpoint_record(2).unwrap().unwrap()),before["checkpoint"]);
        let checkpoint = writer.checkpoint_record(c).unwrap().unwrap();
        let committed = expected_c.blocks().last().unwrap();
        assert_eq!(checkpoint.state_hash, committed.state_hash);
        assert_eq!(checkpoint.engine_block_hash, committed.block_hash);
        assert_eq!(checkpoint.root, expected_c.ledger().root());
        assert_eq!(checkpoint.history, expected_c.ledger().history());
        assert_eq!(checkpoint.tree_size, expected_c.ledger().tree_size());
        let input = checkpoint.native_input.as_ref().unwrap();
        let staking = expected_c.ledger().staking().unwrap();
        for (actual, height) in [(&input.current, c), (&input.next, c+1)] {
            let mut expected = staking.authority_at(height).unwrap();
            expected.sort_by_key(|p|p.consensus);
            assert_eq!(actual.len(), expected.len());
            for (actual, expected) in actual.iter().zip(&expected) {
                assert_eq!(actual.consensus, expected.consensus);
                assert_eq!(actual.power, expected.power);
            }
        }
        // Economics belong to the named C ledger authenticated by this exact
        // checkpoint state hash; a later live snapshot is never used as S(C).
        json!({"index":index,"checkpoint_C":checkpoint_facts(&checkpoint),
            "C_ledger_joined_by_state_hash":c_facts,"final_writer":final_facts,"stopped_guard_prefix_preserved":true})
    }).collect::<Vec<_>>();
    save(
        root.join("replay.json"),
        &json!({"schema":"cec-s11-p4-replay-v1","status":"PASS_STRICT_S2_SC",
        "selection":selection,"expected_S2":f_facts,"expected_SC":c_facts,
        "signed_follow_height":follow.height,"signed_follow_block_hash_hex":hex::encode(follow.block_hash),
        "writers":rows,"empty_transaction_history":true,"rotation_receipt":false}),
    );
}

#[test]
#[ignore = "one exact managed fresh S11-P4 fixture and retained public replay"]
fn fixture_phase() {
    let root = PathBuf::from(std::env::var("CEC_S11_P4_ROOT").unwrap());
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::metadata(&root).unwrap();
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
    let phase = std::env::var("CEC_S11_P4_PHASE").unwrap();
    if phase == "init" {
        return initialize(&root);
    }
    let helper = PathBuf::from(std::env::var("CEC_S11_P4_HELPER").unwrap());
    assert!(helper.is_absolute());
    match phase.as_str() {
        "preflight" => preflight(&root, &helper, false),
        "preflight-retained-create" => preflight(&root, &helper, true),
        "stopped" => stopped(&root, &helper, "stopped.json", 2),
        "reopened-client" => reopened_client(&root),
        "replay" => replay(&root, &helper),
        _ => panic!("unknown S11-P4 phase"),
    }
}
