//! Offline producer and stopped consumer for the single authorized B07 service.
//! No phase starts a process, opens a listener, or signs a financial vote.
use crate::{
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
    s07_native_tests::{config, id, read, save, trust},
};
use cec_core::{
    certificate::AuthorityTag,
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
};
use cec_crypto::NativeCrypto;
use cec_nam::{
    Id,
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{Candidate, MAX_CANDIDATE},
    proof::{Artifacts, SpendWitness, TransferKind},
};
use cec_store::{
    DurableWriter, ProvisionedIdentity, WriterAdmissionCandidate, WriterResourceLimits,
};
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-b07-operator-service-public-v1";

fn limits() -> WriterResourceLimits {
    // Match the maintained ordinary native-financial runtime selection.
    WriterResourceLimits {
        proof_workers: 1,
        queued_verifications: 2,
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}

fn output(root: &Path) -> PathBuf {
    match std::env::var_os("CEC_B07_OUTPUT") {
        Some(selected) => {
            let selected = PathBuf::from(selected);
            assert_eq!(selected.canonicalize().unwrap(), selected);
            assert!(selected.starts_with(root.join("collections")));
            private(&selected, true);
            selected
        }
        None => root.to_path_buf(),
    }
}

fn history(root: &Path) -> PathBuf {
    let selected = std::env::var_os("CEC_B07_HISTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("history"));
    assert_eq!(selected.canonicalize().unwrap(), selected);
    assert!(selected == root.join("history") || selected.starts_with(root.join("captures")));
    assert!(selected.is_dir());
    selected
}

fn private(path: &Path, directory: bool) {
    let metadata = fs::symlink_metadata(path).unwrap();
    assert!(!metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.permissions().mode() & 0o077, 0);
    assert_eq!(metadata.is_dir(), directory);
    if !directory {
        assert!(metadata.is_file());
        assert_eq!(metadata.nlink(), 1);
    }
}
fn directory(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn put(path: impl AsRef<Path>, bytes: &[u8]) {
    let path = path.as_ref();
    let mut file = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn random() -> Id {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}
fn secret() -> FieldBytes {
    let mut bytes = random();
    // This is canonical and nonzero without reduction or a rejection loop.
    bytes[30..].fill(0);
    bytes[0] |= 1;
    FieldBytes::new(bytes).unwrap()
}
fn native_key(path: &Path) -> SigningKey {
    private(path, false);
    let mut value = read(path);
    let encoded = value["priv_key"]["value"].as_str().unwrap();
    assert_eq!(encoded.len(), 88);
    assert!(encoded.ends_with("=="));
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut word, mut bits) = (0u32, 0);
    let mut raw = Vec::with_capacity(64);
    for byte in encoded.bytes().take(86) {
        word = (word << 6) | alphabet.iter().position(|x| *x == byte).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            raw.push((word >> bits) as u8);
        }
    }
    assert_eq!(raw.len(), 64);
    assert_eq!(word & 15, 0);
    let key = SigningKey::from_bytes(&raw[..32].try_into().unwrap());
    assert_eq!(&raw[32..], key.verifying_key().as_bytes());
    raw.fill(0);
    value["priv_key"]["value"] = Value::Null;
    key
}

fn capacity_witness(root: &Path) {
    let capacity = Capacity::DposB03Local;
    let certificate =
        41 + AuthorityTag::SIZE + capacity.max_slots().div_ceil(8) + capacity.max_slots() * 64;
    let dependency = MAX_CANDIDATE + 3 * certificate + 128;
    assert!(4 <= capacity.max_active() && 4 <= capacity.max_slots());
    assert!(1 <= capacity.max_local_payments());
    assert!(dependency <= capacity.max_origin_dependency_bytes());
    assert!(4 * dependency <= capacity.global_dependency_bytes());
    // Transfer adds no DPoS claim/entry/exit branch or optional-completion
    // padding. The prospective original is the only collector obligation.
    save(
        root.join("capacity-before-proof.json"),
        &json!({
            "schema":"cec-b07-prospective-capacity-v1", "status":"PASS",
            "candidate_count":1,"original_slots":4,"active_validators":4,
            "candidate_upper_bound_bytes":MAX_CANDIDATE,
            "certificate_upper_bound_bytes":certificate,
            "origin_dependency_upper_bound_bytes":dependency,
            "origin_dependency_limit_bytes":capacity.max_origin_dependency_bytes(),
            "global_dependency_upper_bound_bytes":4*dependency,
            "global_dependency_limit_bytes":capacity.global_dependency_bytes(),
            "local_payment_limit":capacity.max_local_payments(),
            "max_transitions":capacity.max_transitions(),"native_height_limit":128,
            "new_claim_exit_branches":0,"optional_completion_padding":false,
            "b04_capacity_extension":false,"before_genesis_or_candidate_proof":true
        }),
    );
}

fn initialize(root: &Path) {
    assert!(
        !root.join("public.json").exists(),
        "never replace original custody"
    );
    capacity_witness(root);
    directory(&root.join("custody"));
    directory(&root.join("custody/signing"));
    let financial: [Id; 4] = std::array::from_fn(|i| {
        directory(&root.join(format!("v{i}/writer")));
        ProvisionedIdentity::provision(&config(root, i).identity)
            .unwrap()
            .public_key()
    });
    let native: [SigningKey; 4] = std::array::from_fn(|i| {
        native_key(&root.join(format!("v{i}/engine/config/priv_validator_key.json")))
    });
    let operators: [SigningKey; 4] = std::array::from_fn(|i| {
        let key = SigningKey::from_bytes(&random());
        put(
            root.join(format!("custody/operator-{i}.key")),
            &key.to_bytes(),
        );
        key
    });
    let finalizer = SigningKey::from_bytes(&random());
    put(root.join("custody/finalizer.key"), &finalizer.to_bytes());
    let bond = secret();
    let liquid = secret();
    let output_secret = secret();
    put(root.join("custody/bond.secret"), &bond.bytes());
    put(root.join("custody/liquid.secret"), &liquid.bytes());
    put(root.join("custody/output.secret"), &output_secret.bytes());
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: bond,
        network: random(),
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let mut transports = Vec::new();
    let mut sink = |purpose: &str, public: Id, message: &[u8], signature: Option<&[u8]>| {
        if purpose.starts_with("transport-key-") {
            assert!(signature.is_none());
            transports.push(message.to_vec());
        } else {
            let suffix = if signature.is_some() {
                "result"
            } else {
                "request"
            };
            save(
                root.join(format!("custody/signing/{purpose}-{suffix}.json")),
                &json!({"public_key_hex":hex::encode(public),"message_hex":hex::encode(message),
                    "signature_hex":signature.map(hex::encode)}),
            );
        }
    };
    let (mut fixture, plan) =
        financial_handover::fixture_with_operational_entry_keys_liquid_owner_and_sign_sink(
            &financial,
            artifacts.clone(),
            &native,
            &keys,
            FieldBytes::from_field(note::owner(liquid.field()).unwrap()),
            &mut sink,
        );
    assert_eq!(transports.len(), 4);
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    // Bind each ordinary native home to that same index's distinct financial
    // key. The shared helper initially zips keys to pool-sorted registrations.
    for i in 0..4 {
        descriptor["roster"][i]["comet_public_key_hex"] =
            json!(hex::encode(native[i].verifying_key().to_bytes()));
    }
    descriptor["schema_version"] = json!("cec-network-dpos-b07-service-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let ledger = fixture.ledger(&NativeCrypto::new());
    assert_eq!(ledger.staking().unwrap().config().epoch_blocks(), 5);
    assert!(!ledger.descriptor().network_admission_allowed());
    let powers = ledger.staking().unwrap().authority_at(1).unwrap();
    assert_eq!(powers.len(), 4);
    let total: u64 = powers.iter().map(|p| p.power).sum();
    for power in &powers {
        assert!(
            (total - power.power) * 3 > total * 2,
            "three must retain strict weighted quorum"
        );
    }
    let registration_context = plan
        .registration_context(
            fixture.genesis.allocations(),
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    let mut nodes = Vec::new();
    for i in 0..4 {
        let member = descriptor["roster"]
            .as_array()
            .unwrap()
            .iter()
            .position(|r| r["cec_public_key_hex"] == hex::encode(financial[i]))
            .unwrap();
        let transport = Keypair::from_protobuf_encoding(&transports[member]).unwrap();
        assert_eq!(
            transport.public().to_peer_id().to_string(),
            descriptor["roster"][member]["transport_peer_id"]
                .as_str()
                .unwrap()
        );
        put(
            root.join(format!("v{i}/transport.key")),
            &transports[member],
        );
        put(
            root.join(format!("v{i}/metrics.token")),
            hex::encode(random()).as_bytes(),
        );
        let registration = plan
            .registrations
            .iter()
            .find(|r| r.registration.consensus == native[i].verifying_key().to_bytes())
            .unwrap();
        let r = &registration.registration;
        save(
            root.join(format!("genesis-pop-request-{i}.json")),
            &json!({
            "schema":"cec-dpos-b03-authority-continuity-genesis-pop-v1",
            "context_hex":hex::encode(registration_context),"registration":{
                "pool_hex":hex::encode(r.pool),"operator_hex":hex::encode(r.operator),
                "consensus_hex":hex::encode(r.consensus),"financial_owner_hex":hex::encode(r.financial_owner.bytes()),
                "initial_commission":r.initial_commission,"commission":r.commission,
                "maximum_commission":r.maximum_commission,"self_bond_minimum":r.self_bond_minimum,
                "metadata":r.metadata,"sequence":r.sequence,"paused":r.paused,"retired":r.retired}}),
        );
        save(
            root.join(format!("genesis-pop-expected-{i}.json")),
            &json!({
            "public_key_hex":hex::encode(r.consensus),"signature_hex":hex::encode(registration.consensus_pop)}),
        );
        nodes.push(json!({"index":i,"financial_slot":member,
            "financial_public_key_hex":hex::encode(financial[i]),
            "native_public_key_hex":hex::encode(native[i].verifying_key().to_bytes()),
            "transport_peer_id":transport.public().to_peer_id().to_string()}));
    }
    let opening = fixture.genesis.opening(0).unwrap();
    assert_eq!(opening.amount, 1000);
    let membership = ledger.tree().nam_witness(0).unwrap();
    save(
        root.join("custody/original-membership.json"),
        &json!({
        "position":membership.position,"root_hex":hex::encode(ledger.root()),
        "siblings_hex":membership.siblings.iter().map(|x|hex::encode(x.bytes())).collect::<Vec<_>>() }),
    );
    let witness = SpendWitness::new(opening.clone(), liquid.field(), membership).unwrap();
    put(
        root.join("custody/original-input.opening"),
        &opening.encode().unwrap(),
    );
    let output = Opening::new(
        NATIVE,
        993,
        FieldBytes::from_field(note::owner(output_secret.field()).unwrap()),
    )
    .unwrap();
    put(
        root.join("custody/original-output.opening"),
        &output.encode().unwrap(),
    );
    let original = fixture
        .prover
        .build(
            ledger.descriptor().nam_context(),
            TransferKind::Payment,
            vec![witness],
            &[output],
            7,
        )
        .unwrap();
    assert!(original.len() <= MAX_CANDIDATE);
    let candidate = Candidate::decode(&original).unwrap();
    assert_eq!(candidate.body.nullifiers.len(), 1);
    put(root.join("original.candidate"), &original);
    let app = EngineAppState {
        network_descriptor: fixture.descriptor,
        nam_genesis: fixture.genesis_bytes,
        config_hash: ledger.context().config,
    };
    save(
        root.join("public.json"),
        &json!({"schema":SCHEMA,
        "profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "block_interval_ms":12000,"epoch_blocks":5,"chain_id":ledger.chain_id(),
        "config_hash_hex":hex::encode(ledger.context().config),"app_hash_hex":hex::encode(ledger.state_hash()),
        "app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),
        "trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},
        "original_tx_hex":hex::encode(candidate.identity().unwrap()),"original_sha256":hex::encode(Sha256::digest(&original)),
        "original_candidate_bytes":original.len(),"original_fee":7,"nodes":nodes,
        "permit_context":{"network_id_hex":hex::encode(ledger.descriptor().network_id()),
            "genesis_hash_hex":hex::encode(ledger.genesis_hash()),
            "proof_profile_id_hex":hex::encode(ledger.descriptor().profile_id()),
            "genesis_artifact_hex":hex::encode(fixture.trust.genesis.artifact),
            "resource_policy_id_hex":hex::encode(ledger.descriptor().nam_context().policy),
            "descriptor_id_hex":hex::encode(fixture.trust.descriptor)},
        "powers":powers.iter().map(|p|json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>() }),
    );
    directory(&root.join("profile"));
    put(
        root.join("profile/nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        root.join("profile/nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        root.join("profile/Cargo.lock"),
        include_bytes!("../../../Cargo.lock"),
    );
    save(
        root.join("profile/initialization-trust.json"),
        &json!({"schema":"cec-nam-initialization-trust-v1",
        "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
        "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)}),
    );
}

fn load(
    root: &Path,
    helper: &Path,
    index: usize,
    artifacts: Arc<Artifacts>,
) -> Arc<ApplicationGenesis> {
    let public = read(root.join("public.json"));
    assert_eq!(public["schema"], SCHEMA);
    let network = read(root.join("network.json"));
    Arc::new(
        ApplicationGenesis::load_dpos_b07_local(
            helper,
            &root.join(format!("v{index}/engine/config/genesis.json")),
            network["nodes"][index]["rpc"].as_str().unwrap(),
            Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into(),
            id(&public["config_hash_hex"]),
            artifacts,
            &trust(&public),
            &fs::read(root.join("authorization.json")).unwrap(),
        )
        .unwrap(),
    )
}

fn prepare_config(root: &Path, helper: &Path) {
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let genesis_sha = hex::encode(Sha256::digest(
        fs::read(root.join("engine-genesis.json")).unwrap(),
    ));
    let mut permit = public["permit_context"].clone();
    permit["schema_version"] = json!("cec-dpos-b07-service-local-network-authorization-v1");
    permit["run_id"] = network["run_id"].clone();
    permit["config_hash_hex"] = public["config_hash_hex"].clone();
    permit["engine_genesis_sha256_hex"] = json!(genesis_sha);
    permit["local_profile_hex"] = public["profile"].clone();
    permit["native_artifacts"] = json!({
        "engine_sha256_hex":hex::encode(Sha256::digest(fs::read(root.join("bin/engine")).unwrap())),
        "guard_sha256_hex":hex::encode(Sha256::digest(fs::read(root.join("bin/guard")).unwrap())),
        "observer_sha256_hex":hex::encode(Sha256::digest(fs::read(helper).unwrap()))});
    permit["nodes"] = json!((0..4).map(|i| {
        let n = &network["nodes"][i];
        let p = &public["nodes"][i];
        let pop = read(root.join(format!("genesis-pop-request-{i}.json")));
        let r = &pop["registration"];
        let power = public["powers"].as_array().unwrap().iter().find(|power|
            power["consensus_hex"] == p["native_public_key_hex"]).unwrap();
        let port = n["financial"].as_str().unwrap().strip_prefix("127.0.0.1:").unwrap().parse::<u16>().unwrap();
        json!({"cec_public_key_hex":p["financial_public_key_hex"],"comet_public_key_hex":p["native_public_key_hex"],
            "transport_peer_id":p["transport_peer_id"],"engine_node_id":n["node_id"],
            "api_address":n["api"],"abci_address":n["abci"],"engine_rpc":n["rpc"].as_str().unwrap().strip_prefix("http://").unwrap(),
            "engine_p2p_address":n["p2p"],"transport_address":format!("/ip4/127.0.0.1/tcp/{port}"),
            "engine_config_path":root.join(format!("v{i}/engine/config/config.toml")),
            "engine_config_sha256_hex":hex::encode(Sha256::digest(fs::read(root.join(format!("v{i}/engine/config/config.toml"))).unwrap())),
            "pool_id_hex":r["pool_hex"],"operator_public_key_hex":r["operator_hex"],"initial_power":power["power"],
            "financial_address":n["financial"],"financial_proxy_address":n["financial_proxy"]})
    }).collect::<Vec<_>>());
    put(
        root.join("authorization.json"),
        &f::cj::encode(&permit).unwrap(),
    );
    for i in 0..4 {
        let node = &network["nodes"][i];
        let sources = (0..4).filter(|j| *j != i).map(|j| json!({
            "node_id":network["nodes"][j]["node_id"],
            "rpc":network["nodes"][j]["rpc"].as_str().unwrap().strip_prefix("http://").unwrap()
        })).collect::<Vec<_>>();
        let routes = (0..4).map(|j| {
            let endpoint = network["nodes"][j][if i == j {"financial"} else {"financial_proxy"}].as_str().unwrap();
            let port = endpoint.strip_prefix("127.0.0.1:").unwrap().parse::<u16>().unwrap();
            json!({"peer_id":public["nodes"][j]["transport_peer_id"],"address":format!("/ip4/127.0.0.1/tcp/{port}")})
        }).collect::<Vec<_>>();
        save(
            root.join(format!("v{i}/node.json")),
            &json!({
                "schema":"cec-node-config-v1","dpos_b07_local_service":true,
                "pndr_local_authorization":root.join("authorization.json"),
                "engine_genesis":root.join(format!("v{i}/engine/config/genesis.json")),"engine_genesis_sha256_hex":genesis_sha,
                "config_hash_hex":public["config_hash_hex"],"native_observer":helper,"profile_dir":root.join("profile"),
                "database":config(root,i).database,"identity":config(root,i).identity,
                "transport_key":root.join(format!("v{i}/transport.key")),"metrics_token":root.join(format!("v{i}/metrics.token")),
                "abci_address":node["abci"],"api_address":node["api"],
                "engine_rpc":node["rpc"].as_str().unwrap().strip_prefix("http://").unwrap(),"engine_node_id":node["node_id"],
                "anchor_sync":{"run_id":network["run_id"],"guard_directory":root.join(format!("v{i}/guard")),"sources":sources},
                "routes":routes,"verification_workers":1,"proof_threads":1,"collector_workers":1,
                "max_pending":2,"max_per_peer":2,"request_timeout_ms":30000,"minimum_free_disk_bytes":1073741824u64
            }),
        );
    }
}

fn response(path: impl AsRef<Path>) -> Value {
    let value = read(path);
    if value.get("ok").is_some() {
        assert_eq!(value["ok"], true);
        value["data"].clone()
    } else {
        value
    }
}

pub(super) fn b64(value: &Value, maximum: usize) -> Vec<u8> {
    let encoded = value.as_str().unwrap().as_bytes();
    assert_eq!(encoded.len() % 4, 0);
    assert!(encoded.len() <= maximum.div_ceil(3) * 4);
    let padding = encoded.iter().rev().take_while(|b| **b == b'=').count();
    assert!(padding <= 2);
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut word, mut bits) = (0u32, 0);
    let mut bytes = Vec::with_capacity(encoded.len() / 4 * 3);
    for byte in &encoded[..encoded.len() - padding] {
        word = (word << 6) | alphabet.iter().position(|b| b == byte).unwrap() as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            bytes.push((word >> bits) as u8);
        }
    }
    assert_eq!(bits, padding * 2);
    assert_eq!(word & ((1 << bits) - 1), 0);
    assert!(bytes.len() <= maximum);
    bytes
}

fn compose_handover(root: &Path, helper: &Path, completion: bool) {
    let out = output(root);
    assert_ne!(
        out, root,
        "handover outputs require their selected fresh collection"
    );
    let capacity = Capacity::DposB03Local;
    let genesis = load(root, helper, 0, Arc::new(Artifacts::derive().unwrap()));
    let view = response(out.join("transition.json"));
    let raw = b64(&view["transition_b64"], capacity.max_transition_bytes());
    let transition = Transition::decode_with_capacity(&raw, capacity).unwrap();
    assert_eq!(transition.encode_with_capacity(capacity).unwrap(), raw);
    assert_eq!(transition.context, genesis.ledger().context());
    assert_eq!(
        view["transition_id_hex"],
        hex::encode(transition.id_with_capacity(capacity).unwrap())
    );
    assert_eq!(
        view["old_authority_hex"],
        hex::encode(transition.old.tag.encode())
    );
    assert_eq!(
        view["target_authority_hex"],
        hex::encode(transition.target.tag.encode())
    );
    // These are exact trusted original keys. The native service admits no
    // membership effects; the actual writer independently owns current-cut
    // acceptance at Seal/Install/Release. Pure composition creates no authority.
    let expected = genesis
        .ledger()
        .descriptor()
        .members()
        .iter()
        .map(|m| m.cec_public_key)
        .collect::<Vec<_>>();
    for snapshot in [&transition.old, &transition.target] {
        assert_eq!(
            snapshot.members.iter().map(|m| m.0).collect::<Vec<_>>(),
            expected
        );
        assert_eq!(snapshot.active_signers().count(), 4);
    }
    if !completion {
        let mut reports = (0..4)
            .map(|i| {
                let value = response(out.join(format!("report-{i}.json")));
                let report = Report::decode_with_capacity(
                    &b64(&value["report_b64"], capacity.max_report_bytes()),
                    capacity,
                )
                .unwrap();
                assert_eq!(report.transition, transition);
                assert_eq!(report.signer, i as u32);
                report
            })
            .collect::<Vec<_>>();
        reports.sort_by_key(|r| r.signer);
        let manifest = Manifest { reports };
        let raw = manifest.encode_with_capacity(capacity).unwrap();
        // The canonical decoder owns all-old signature verification and merged
        // safety/dependency validation; do not substitute unchecked encoding.
        assert_eq!(
            Manifest::decode_with_capacity(&raw, capacity).unwrap(),
            manifest
        );
        let incomplete = Manifest {
            reports: manifest.reports[..3].to_vec(),
        };
        assert!(incomplete.encode_with_capacity(capacity).is_err());
        put(out.join("manifest.bin"), &raw);
        save(
            out.join("manifest.json"),
            &json!({"status":"PASS_ALL_ORIGINAL_SIGNED_REPORTS",
            "transition_id_hex":view["transition_id_hex"],"manifest_root_hex":hex::encode(manifest.root_with_capacity(capacity).unwrap()),
            "manifest_sha256":hex::encode(Sha256::digest(&raw)),"reports":4,"withheld_report_refused":true,
            "new_signatures":0,"live_writer_current_cut_checks":"Seal/Install owning boundaries"}),
        );
    } else {
        let manifest =
            Manifest::decode_with_capacity(&fs::read(out.join("manifest.bin")).unwrap(), capacity)
                .unwrap();
        assert_eq!(manifest.transition().unwrap(), &transition);
        let root_id = manifest.root_with_capacity(capacity).unwrap();
        let mut acks = (0..4)
            .map(|i| {
                let value = response(out.join(format!("ack-{i}.json")));
                assert_eq!(value["installed_root_hex"], hex::encode(root_id));
                let ack = InstallAck::decode_with_capacity(
                    &b64(&value["ack_b64"], capacity.max_ack_bytes()),
                    capacity,
                )
                .unwrap();
                assert_eq!(ack.signer, i as u32);
                assert_eq!(ack.transition, transition);
                ack
            })
            .collect::<Vec<_>>();
        acks.sort_by_key(|a| a.signer);
        let completion = Completion { manifest, acks };
        let raw = completion.encode_with_capacity(capacity).unwrap();
        assert_eq!(
            Completion::decode_with_capacity(&raw, capacity).unwrap(),
            completion
        );
        let incomplete = Completion {
            manifest: completion.manifest.clone(),
            acks: completion.acks[..3].to_vec(),
        };
        assert!(incomplete.encode_with_capacity(capacity).is_err());
        put(out.join("completion.bin"), &raw);
        save(
            out.join("completion.json"),
            &json!({"status":"PASS_ALL_ORIGINAL_SIGNED_ACKS",
            "transition_id_hex":view["transition_id_hex"],"manifest_root_hex":hex::encode(root_id),
            "completion_sha256":hex::encode(Sha256::digest(&raw)),"acks":4,"withheld_ack_refused":true,
            "new_signatures":0,"live_writer_current_cut_checks":"Install/Release owning boundaries"}),
        );
    }
}

fn refusal_checks(
    root: &Path,
    helper: &Path,
    genesis: &ApplicationGenesis,
    artifacts: Arc<Artifacts>,
) {
    let permit = read(root.join("authorization.json"));
    let engine_sha: Id = Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap()).into();
    let mut valid = genesis.ledger().clone();
    valid
        .authorize_dpos_b07_local(&f::cj::encode(&permit).unwrap(), engine_sha)
        .unwrap();
    let mut results = Vec::new();
    for name in [
        "old_permit",
        "unexpected_capacity",
        "wrong_node_path",
        "wrong_node_index",
        "nonloopback_financial",
    ] {
        let mut wrong = permit.clone();
        match name {
            "old_permit" => {
                wrong["schema_version"] = json!("cec-dpos-b06-f1-local-network-authorization-v1")
            }
            "unexpected_capacity" => {
                wrong["local_capacity_extension_sha256_hex"] = json!("11".repeat(32))
            }
            "wrong_node_path" => {
                wrong["nodes"][0]["engine_config_path"] =
                    json!(root.join("v0/engine/config/other.toml"))
            }
            "wrong_node_index" => wrong["nodes"].as_array_mut().unwrap().swap(0, 1),
            "nonloopback_financial" => {
                wrong["nodes"][0]["financial_proxy_address"] = json!("192.0.2.1:1234")
            }
            _ => unreachable!(),
        }
        assert!(
            genesis
                .ledger()
                .clone()
                .authorize_dpos_b07_local(&f::cj::encode(&wrong).unwrap(), engine_sha)
                .is_err(),
            "{name}"
        );
        results.push(json!({"case":name,"refused":true,"boundary":"checked_ledger_permit"}));
    }
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    for name in ["wrong_rpc_context", "wrong_observer_pin"] {
        let mut wrong = permit.clone();
        let rpc = if name == "wrong_rpc_context" {
            network["nodes"][1]["rpc"].as_str().unwrap()
        } else {
            network["nodes"][0]["rpc"].as_str().unwrap()
        };
        if name == "wrong_observer_pin" {
            wrong["native_artifacts"]["observer_sha256_hex"] = json!("11".repeat(32));
        }
        assert!(
            ApplicationGenesis::load_dpos_b07_local(
                helper,
                &root.join("v0/engine/config/genesis.json"),
                rpc,
                engine_sha,
                id(&public["config_hash_hex"]),
                artifacts.clone(),
                &trust(&public),
                &f::cj::encode(&wrong).unwrap()
            )
            .is_err(),
            "{name}"
        );
        results.push(json!({"case":name,"refused":true,"boundary":"ordinary_loader_context"}));
    }
    save(
        root.join("offline-refusals.json"),
        &json!({"status":"PASS_EXACT_PRODUCER_CONSUMER_REFUSALS",
        "valid_producer_permit_accepted_first":true,"cases":results,"writers_created":0,"votes_signed":0}),
    );
}

fn preflight(root: &Path, helper: &Path) {
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let genesis = load(root, helper, 0, artifacts.clone());
    refusal_checks(root, helper, &genesis, artifacts.clone());
    genesis
        .ledger()
        .verify_payment(
            &NativeCrypto::new(),
            &fs::read(root.join("original.candidate")).unwrap(),
        )
        .unwrap();
    assert!(genesis.ledger().descriptor().network_admission_allowed());
    assert_eq!(
        genesis.ledger().staking().unwrap().config().epoch_blocks(),
        5
    );
    let network = read(root.join("network.json"));
    let mut rows = Vec::new();
    for i in 0..4 {
        let genesis = if i == 0 {
            genesis.clone()
        } else {
            load(root, helper, i, artifacts.clone())
        };
        assert!(
            !config(root, i).database.exists(),
            "preflight is create-once; restart never recreates"
        );
        let writer = Arc::new(
            DurableWriter::create_nam_with_limits(
                config(root, i),
                ProvisionedIdentity::open_unbound(&config(root, i).identity).unwrap(),
                genesis.ledger().clone(),
                limits(),
            )
            .unwrap(),
        );
        let app = CecApplication::new_dpos_authority_continuity(
            writer.clone(),
            genesis.clone(),
            &root.join(format!("v{i}/engine/config/genesis.json")),
            network["nodes"][i]["rpc"].as_str().unwrap(),
        )
        .unwrap();
        let status = writer.status().unwrap();
        assert!(!status.signing_halted);
        assert_eq!(writer.snapshot().unwrap().height(), 0);
        rows.push(
            json!({"index":i,"durable_sequence":status.durable_sequence,"head":0,
            "financial_ready":writer.financial_handover_status().unwrap().ready,
            "application_join":true,"candidate_reserved":false}),
        );
        drop(app);
        drop(writer);
        let reopened = DurableWriter::open_nam_with_limits(
            config(root, i),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        assert_eq!(
            reopened.status().unwrap().durable_sequence,
            status.durable_sequence
        );
    }
    save(
        root.join("offline-preflight.json"),
        &json!({"status":"PASS_ORDINARY_LOADER_WRITER_APPLICATION_JOIN",
        "writers":rows,"listeners_started":0,"financial_votes_signed":0,"future_launch_create":false}),
    );
}

fn stopped(root: &Path, helper: &Path) {
    let out = output(root);
    let selected_history = history(root);
    let selection = read(out.join("stopped-selection.json"));
    let height = selection["final_height"].as_u64().unwrap();
    assert!((1..128).contains(&height));
    let live_genesis = load(root, helper, 0, Arc::new(Artifacts::derive().unwrap()));
    let (genesis, _) = live_genesis
        .for_component_history(
            &root.join("v0/engine/config/genesis.json"),
            &selected_history,
        )
        .unwrap();
    let deadline = Instant::now() + Duration::from_secs(240);
    let replay = VerifiedReplay::replay_until(
        &genesis,
        helper,
        &root.join("v0/engine/config/genesis.json"),
        &selected_history,
        height,
        deadline,
    )
    .unwrap();
    let follow = replay
        .verify_follow_on_until(
            &genesis,
            helper,
            &root.join("v0/engine/config/genesis.json"),
            &selected_history,
            deadline,
        )
        .unwrap();
    assert_eq!(follow.height, height + 1);
    let original = fs::read(root.join("original.candidate")).unwrap();
    let public = read(root.join("public.json"));
    assert_eq!(
        hex::encode(Sha256::digest(&original)),
        public["original_sha256"].as_str().unwrap()
    );
    let candidate = Candidate::decode(&original).unwrap();
    let tx = candidate.identity().unwrap();
    assert_eq!(tx, id(&public["original_tx_hex"]));
    let ledger = replay.ledger();
    let inclusion = ledger.applied().get(&tx).map(|p| p.0);
    let count = ledger
        .committed_payments()
        .iter()
        .filter(|p| *p.payment().tx_id() == tx)
        .count();
    assert_eq!(count, usize::from(inclusion.is_some()));
    for nullifier in &candidate.body.nullifiers {
        assert_eq!(
            ledger.spends().get(&nullifier.bytes()).copied(),
            inclusion.map(|_| tx)
        );
    }
    let mut rows = Vec::new();
    for i in 0..4 {
        let writer = DurableWriter::open_nam_with_limits(
            config(root, i),
            genesis.ledger().clone(),
            limits(),
        )
        .unwrap();
        let before = writer.status().unwrap();
        let checkpoint = writer.checkpoint_record(height).unwrap().unwrap();
        assert!(checkpoint.committed);
        assert_eq!(checkpoint.state_hash, ledger.state_hash());
        let head = writer.snapshot().unwrap();
        let financial = writer.financial_handover_status().unwrap();
        let candidate_status = writer.financial_candidate_status(tx).unwrap();
        let duties = writer.historical_payment_duties(tx).unwrap();
        let receipt = writer
            .with_admission_view(
                &[WriterAdmissionCandidate {
                    tx,
                    payment: &original,
                }],
                |view| view.entries.get(&tx).unwrap().receipt.clone(),
            )
            .unwrap();
        let receipt_sha = receipt.as_ref().map(|raw| hex::encode(Sha256::digest(raw)));
        if let Some(receipt) = receipt {
            put(out.join(format!("stopped-v{i}-original.receipt")), &receipt);
        }
        let filepv = read(root.join(format!("v{i}/engine/data/priv_validator_state.json")));
        let native_floor = filepv["height"].as_str().unwrap().parse::<u64>().unwrap();
        assert!(
            native_floor >= height,
            "private native floor must retain F and possible F+1"
        );
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            before.durable_sequence
        );
        rows.push(json!({"index":i,"named_height":height,"named_state_hash_hex":hex::encode(checkpoint.state_hash),
            "actual_height":head.height(),"actual_state_hash_hex":hex::encode(head.state_hash()),
            "durable_sequence":before.durable_sequence,"signing_halted":before.signing_halted,
            "active_verifications":before.active_verifications,"queued_verifications":before.queued_verifications,
            "financial_ready":financial.ready,"financial_sealed":financial.sealed,
            "financial_installed":financial.installed.map(hex::encode),
            "candidate_payment_known":candidate_status.payment_known,"candidate_fact_known":candidate_status.fact_known,
            "candidate_restrictions":candidate_status.restriction_count,"receipt_sha256":receipt_sha,
            "ordinary_intents":duties.ordinary_intents,"ordinary_votes":duties.ordinary_votes,
            "financial_continuations":duties.financial_continuations,"financial_votes":duties.financial_votes,
            "outbox_rows":duties.outbox_rows,"pending_outbox_rows":duties.pending_outbox_rows,
            "active_reservation_rows":duties.active_reservation_rows,"local_reservation":duties.local_reservation,
            "financial_dependency":duties.financial_dependency,"native_private_floor":native_floor,
            "native_private_round":filepv["round"],"native_private_step":filepv["step"],
            "native_floor_source":"retained_FilePV_DATA_not_private_journal_reconstruction","nonvoting":true}));
    }
    save(
        out.join("stopped-verification.json"),
        &json!({"status":"PASS_SIGNED_NAMED_CHECKPOINT_AND_RETAINED_WRITERS",
        "final_height":height,"signed_follow_height":follow.height,"state_hash_hex":hex::encode(ledger.state_hash()),
        "original_tx_hex":hex::encode(tx),"original_inclusion_height":inclusion,"original_committed_count":count,
        "original_status":if inclusion.is_some(){"COMMITTED"}else{"RETAINED_PENDING_OR_ABSENT_SEE_WRITER_DUTIES"},
        "fee":candidate.body.fee,"writers":rows,"additional_financial_effects":0}),
    );
}

#[test]
#[ignore = "single authorized B07 service-01 offline phases; never spawns services"]
fn fixture_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B07_ROOT").unwrap());
    assert_eq!(root, checkout.join(".local/dpos-b07/service-01"));
    assert_eq!(root.canonicalize().unwrap(), root);
    let mut cursor = PathBuf::new();
    for component in root.components() {
        assert!(matches!(
            component,
            Component::RootDir | Component::Normal(_)
        ));
        cursor.push(component.as_os_str());
        assert!(
            !fs::symlink_metadata(&cursor)
                .unwrap()
                .file_type()
                .is_symlink()
        );
    }
    private(&root, true);
    let phase = std::env::var("CEC_B07_PHASE").unwrap();
    if phase == "init" {
        initialize(&root);
        return;
    }
    let helper = PathBuf::from(std::env::var("CEC_B07_HELPER").unwrap());
    match phase.as_str() {
        "prepare-config" => prepare_config(&root, &helper),
        "preflight" => preflight(&root, &helper),
        "handover-manifest" => compose_handover(&root, &helper, false),
        "handover-completion" => compose_handover(&root, &helper, true),
        "stopped" => stopped(&root, &helper),
        _ => panic!("unsupported B07 phase"),
    }
}
