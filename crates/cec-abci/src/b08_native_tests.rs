//! Offline producer and stopped consumer for the single authorized B08 service.
//! No phase starts a process, opens a listener, or signs a financial vote.
use crate::{
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
    s07_native_tests::{config, id, read, save, trust},
};
use age::{secrecy::ExposeSecret, x25519};
use cec_core::{
    certificate::AuthorityTag,
    handover::{Capacity, Completion, InstallAck, Manifest, Report, Transition},
};
use cec_crypto::NativeCrypto;
use cec_nam::{
    Id, genesis_partition as gp, genesis_publication as publication,
    note::{self, FieldBytes, NATIVE, Opening},
    operation::Kind,
    operation::{Candidate, MAX_CANDIDATE},
    proof::{Artifacts, SpendWitness, TransferKind},
    registry::GenesisConfig,
    supply, vesting,
};
use cec_store::{
    DurableWriter, ProvisionedIdentity, WriterAdmissionCandidate, WriterResourceLimits,
};
use ed25519_dalek::{Signer, SigningKey};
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

const SCHEMA: &str = "cec-b08-genesis-vesting-native-public-v1";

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
    match std::env::var_os("CEC_B08_OUTPUT") {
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
    let selected = std::env::var_os("CEC_B08_HISTORY")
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
    let capacity = Capacity::DposB08Local;
    let certificate =
        41 + AuthorityTag::SIZE + capacity.max_slots().div_ceil(8) + capacity.max_slots() * 64;
    let dependency = MAX_CANDIDATE + 3 * certificate + 128;
    assert!(4 <= capacity.max_active() && 4 <= capacity.max_slots());
    assert!(2 <= capacity.max_local_payments());
    assert!(capacity.max_transitions() >= 16);
    assert!(2 * dependency <= capacity.max_origin_dependency_bytes());
    assert!(8 * dependency <= capacity.global_dependency_bytes());
    // Two vesting originals require at most two dependency records per origin.
    // There are no entry/exit branches or optional-completion padding.
    save(
        root.join("capacity-before-proof.json"),
        &json!({
            "schema":"cec-b08-prospective-capacity-v1", "status":"PASS",
            "candidate_count":2,"original_slots":4,"active_validators":4,
            "candidate_upper_bound_bytes":MAX_CANDIDATE,
            "certificate_upper_bound_bytes":certificate,
            "origin_dependency_upper_bound_bytes":2*dependency,
            "origin_dependency_limit_bytes":capacity.max_origin_dependency_bytes(),
            "global_dependency_upper_bound_bytes":8*dependency,
            "global_dependency_limit_bytes":capacity.global_dependency_bytes(),
            "local_payment_limit":capacity.max_local_payments(),
            "max_transitions":capacity.max_transitions(),"native_height_limit":64,
            "minimum_final_height":46,"first_eligible_height":1,"last_eligible_height":45,
            "schedule_origin":0,"schedule_interval":1,"initial_height":1,
            "first_last_only":true,"unclaimed_intermediate_tranches":43,
            "block_interval_ms":12000,"epoch_blocks":5,"required_epoch_cuts_through_f63":12,
            "total_invocations_max":3,"per_invocation_seconds":1200,"aggregate_seconds":3600,
            "new_claim_exit_branches":0,"optional_completion_padding":false,
            "b04_capacity_extension":false,"before_genesis_or_candidate_proof":true, "protocol_self_bond_minimum":10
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
    let wallet_seed = random();
    put(root.join("custody/vesting-wallet.seed"), &wallet_seed);
    let archive_identity = x25519::Identity::generate();
    put(
        root.join("custody/vesting-archive.agekey"),
        archive_identity.to_string().expose_secret().as_bytes(),
    );
    let locked_secret = cec_wallet::nam_spending_secret(&wallet_seed).unwrap();
    let locked_owner =
        FieldBytes::new(cec_wallet::nam_owner_from_seed(&wallet_seed).unwrap()).unwrap();
    put(root.join("custody/locked.secret"), &locked_secret.bytes());
    put(root.join("custody/bond.secret"), &bond.bytes());
    put(root.join("custody/liquid.secret"), &liquid.bytes());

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
    let (mut fixture, plan) = financial_handover::fixture_with_prospective_genesis(
        &financial,
        artifacts.clone(),
        &native,
        &keys,
        FieldBytes::from_field(note::owner(liquid.field()).unwrap()),
        financial_handover::ProspectiveGenesisParameters {
            schedule: gp::Schedule {
                origin_height: 0,
                interval_blocks: 1,
            },
            self_bond_minimum: 10,
            locked_owner,
        },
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
    descriptor["schema_version"] = json!("cec-network-dpos-b08-synthetic-local-v1");
    descriptor["staking"]["local_profile_hex"] =
        json!(hex::encode(cec_core::pndr_dpos_b08_binding::profile()));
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
    assert_eq!(plan.config.schedule.origin_height, 0);
    assert_eq!(plan.config.schedule.interval_blocks, 1);
    assert_eq!(plan.config.protocol_self_bond_minimum, 10);
    let locked = fixture.genesis.partition().locked().unwrap();
    assert!(locked.owner == locked_owner);
    assert_eq!(locked.amount, 45 * gp::TRILLION);
    publish_genesis(root, &fixture, &plan, &finalizer);
    let vesting_artifacts = vesting::Artifacts::shared().unwrap();
    let mut candidates = Vec::new();
    for tranche in [1u8, 45] {
        let output = Opening::new(NATIVE, gp::TRILLION, locked_owner).unwrap();
        // Persist the exact private note before proof creation. Every retry uses
        // these same bytes; no replacement recipient or note is generated.
        put(
            root.join(format!("custody/tranche-{tranche}.opening")),
            &output.encode().unwrap(),
        );
        let statement = vesting::Statement::for_locked(
            ledger.descriptor().nam_context(),
            ledger.staking().unwrap().binding(),
            ledger.staking().unwrap().config().local_profile,
            locked,
            tranche,
            output.commitment().unwrap(),
        )
        .unwrap();
        put(
            root.join(format!("custody/tranche-{tranche}.statement")),
            &statement.encode().unwrap(),
        );
        let intent = cec_wallet::dpos_vesting::seal_intent(
            &wallet_seed,
            ledger.descriptor().nam_context(),
            FieldBytes::new(ledger.root()).unwrap(),
            cec_nam::operation::AdmissionPolicy::HistoricalNam2,
            &statement,
            &output,
            &archive_identity.to_public(),
        )
        .unwrap();
        put(
            root.join(format!("custody/tranche-{tranche}.intent.age")),
            &intent,
        );
        let candidate = vesting_artifacts
            .deliver(
                ledger.descriptor().nam_context(),
                FieldBytes::new(ledger.root()).unwrap(),
                cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                statement.clone(),
                locked_secret,
                &output,
            )
            .unwrap();
        let raw = candidate.encode().unwrap();
        let archive = cec_wallet::dpos_vesting::seal_archive(
            &wallet_seed,
            &candidate,
            &output,
            &archive_identity.to_public(),
        )
        .unwrap();
        put(
            root.join(format!("custody/tranche-{tranche}.archive.age")),
            &archive,
        );
        put(root.join(format!("tranche-{tranche}.candidate")), &raw);
        candidates.push(json!({"tranche":tranche,"tx_hex":hex::encode(candidate.identity().unwrap()),
            "sha256":hex::encode(Sha256::digest(&raw)),"candidate_bytes":raw.len(),"fee":0,
            "eligible_height":statement.eligible_height,"source_hex":hex::encode(statement.source()),
            "output_commitment_hex":hex::encode(output.commitment().unwrap().bytes())}));
    }
    let app = EngineAppState {
        network_descriptor: fixture.descriptor,
        nam_genesis: fixture.genesis_bytes,
        config_hash: ledger.context().config,
    };
    save(
        root.join("public.json"),
        &json!({"schema":SCHEMA,
        "profile":hex::encode(cec_core::pndr_dpos_b08_binding::profile()),
        "block_interval_ms":12000,"epoch_blocks":5,"chain_id":ledger.chain_id(),
        "config_hash_hex":hex::encode(ledger.context().config),"app_hash_hex":hex::encode(ledger.state_hash()),
        "app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),
        "trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},
        "candidates":candidates,"schedule":{"origin_height":0,"interval_blocks":1},
        "locked_allocation_hex":hex::encode(locked.identity),"nodes":nodes,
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

/// Canonical publication produced once, then reconstructed solely from disk by
/// the independent maintained reader. Same-finalizer adoption is a local receipt
/// assertion and does not prove global timeliness or censorship resistance.
fn publish_genesis(root: &Path, fixture: &f::Fixture, plan: &gp::Plan, finalizer: &SigningKey) {
    let state = fixture.genesis.allocations();
    let bootstrap = state.bootstrap().encode().unwrap();
    let registry = supply::encode_registry(state.native(), state.tokens()).unwrap();
    let allocations = supply::encode_allocations(state.allocations()).unwrap();
    let parameters = publication::Parameters {
        allocation_source: random(),
        profile: cec_core::pndr_dpos_b08_binding::profile(),
        initial_height: 1,
    };
    let mut unsigned = plan.clone();
    unsigned.instructions.clear();
    unsigned.finalizer_signature = [0; 64];
    let mut draft = publication::Draft::new(
        parameters,
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        unsigned,
        fixture.trust.genesis.proof,
        fixture.trust.genesis.policy,
    )
    .unwrap();
    for instruction in &plan.instructions {
        assert_eq!(
            draft.submit(instruction.clone()).unwrap(),
            publication::Disposition::Selected
        );
    }
    assert_eq!(
        draft.finalization_message().unwrap(),
        plan.manifest_message(
            state,
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy
        )
        .unwrap()
    );
    let prepared = draft.prepare_freeze(plan.finalizer_signature).unwrap();
    assert_eq!(prepared.genesis_bytes(), fixture.genesis_bytes);
    let message = prepared.adoption_message().unwrap();
    save(
        root.join("custody/signing/publication-adoption-request.json"),
        &json!({"message_hex":hex::encode(message),"public_key_hex":hex::encode(plan.config.finalizer)}),
    );
    let signature = finalizer.sign(&message).to_bytes();
    save(
        root.join("custody/signing/publication-adoption-result.json"),
        &json!({"message_hex":hex::encode(message),"signature_hex":hex::encode(signature)}),
    );
    let inner = prepared.seal(signature).unwrap();
    let complete = cec_ledger::genesis_publication::encode(&inner, &fixture.descriptor).unwrap();
    put(root.join("genesis-publication.bundle"), &complete);
    save(
        root.join("genesis-publication-trust.json"),
        &json!({
        "schema":"cec-genesis-publication-trust-v1",
        "allocation_source_hex":hex::encode(parameters.allocation_source),
        "profile_hex":hex::encode(parameters.profile),"initial_height":1,
        "network_hex":hex::encode(plan.config.network),"campaign_hex":hex::encode(plan.config.campaign),
        "rules_hex":hex::encode(plan.config.rules),"cutoff_policy_hex":hex::encode(plan.config.cutoff_policy),
        "finalizer_hex":hex::encode(plan.config.finalizer),"proof_hex":hex::encode(fixture.trust.genesis.proof),
        "policy_hex":hex::encode(fixture.trust.genesis.policy),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "descriptor_hex":hex::encode(fixture.trust.descriptor)}),
    );
}
fn verify_publication(root: &Path, ledger: &cec_ledger::Ledger, artifacts: Arc<Artifacts>) {
    let selected = read(root.join("genesis-publication-trust.json"));
    let trust = publication::Trust {
        parameters: publication::Parameters {
            allocation_source: id(&selected["allocation_source_hex"]),
            profile: cec_core::pndr_dpos_b08_binding::profile(),
            initial_height: 1,
        },
        network: id(&selected["network_hex"]),
        campaign: id(&selected["campaign_hex"]),
        rules: id(&selected["rules_hex"]),
        cutoff_policy: id(&selected["cutoff_policy_hex"]),
        finalizer: id(&selected["finalizer_hex"]),
        proof: id(&selected["proof_hex"]),
        policy: id(&selected["policy_hex"]),
    };
    let bytes = fs::read(root.join("genesis-publication.bundle")).unwrap();
    // These receiving pins are selected outside the bundle. The ordinary loader
    // already consumed the same independent initialization trust for this run.
    let initialization_trust = crate::s07_native_tests::trust(&read(root.join("public.json")));
    assert_eq!(selected["schema"], "cec-genesis-publication-trust-v1");
    assert_eq!(
        id(&selected["descriptor_hex"]),
        initialization_trust.descriptor
    );
    assert_eq!(
        id(&selected["genesis_artifact_hex"]),
        initialization_trust.genesis.artifact
    );
    let reconstruct = |raw: &[u8], receiving: &cec_ledger::InitializationTrust| {
        cec_ledger::genesis_publication::reconstruct(
            raw,
            &trust,
            receiving,
            &NativeCrypto::new(),
            artifacts.clone(),
        )
    };
    let reconstructed = reconstruct(&bytes, &initialization_trust).unwrap();
    let complete = &reconstructed.ledger;
    let actual_genesis = complete.descriptor().nam_genesis();
    let selected_genesis = ledger.descriptor().nam_genesis();
    // Full canonical bytes establish every allocation, receipt-selected plan,
    // roster, profile and resource limit, beyond comparing summary hashes.
    assert_eq!(actual_genesis.bytes(), selected_genesis.bytes());
    assert_eq!(complete.descriptor().bytes(), ledger.descriptor().bytes());
    assert_eq!(complete.context(), ledger.context());
    assert_eq!(complete.state_hash(), ledger.state_hash());
    assert_eq!(complete.genesis_hash(), ledger.genesis_hash());
    assert_eq!(
        complete.genesis_rights_bytes(),
        ledger.genesis_rights_bytes()
    );
    assert_eq!(
        complete.registry().encode_records().unwrap(),
        ledger.registry().encode_records().unwrap()
    );
    assert_eq!(
        complete.staking().unwrap().encode().unwrap(),
        ledger.staking().unwrap().encode().unwrap()
    );
    assert_eq!(complete.commitments(), ledger.commitments());
    assert_eq!(
        actual_genesis.artifact_identity(),
        id(&selected["genesis_artifact_hex"])
    );
    assert_eq!(
        actual_genesis.partition().state_digest(),
        selected_genesis.partition().state_digest()
    );
    assert!(actual_genesis.context() == ledger.descriptor().nam_context());
    assert_eq!(actual_genesis.root().bytes(), ledger.root());
    assert_eq!(
        actual_genesis.partition().totals().issued,
        supply::GENESIS_CEC
    );
    assert_eq!(
        actual_genesis.partition().totals().future_unissued,
        supply::FUTURE_CEC
    );
    assert_eq!(
        reconstructed.parameters.profile,
        cec_core::pndr_dpos_b08_binding::profile()
    );
    assert_eq!(
        reconstructed.parameters.initial_height,
        ledger.staking().unwrap().config().initial_height
    );
    let mut wrong_descriptor = initialization_trust;
    wrong_descriptor.descriptor[0] ^= 1;
    assert!(reconstruct(&bytes, &wrong_descriptor).is_err());
    let mut wrong_genesis = initialization_trust;
    wrong_genesis.genesis.artifact[0] ^= 1;
    assert!(reconstruct(&bytes, &wrong_genesis).is_err());
    assert!(reconstruct(&bytes[..bytes.len() - 1], &initialization_trust).is_err());
    let mut reader =
        cec_core::wire::Reader::new(&bytes, cec_ledger::genesis_publication::MAX_BUNDLE_BYTES)
            .unwrap();
    let tag = reader.fixed::<6>().unwrap();
    let inner = reader.bytes(publication::MAX_BUNDLE_BYTES).unwrap();
    let descriptor = reader
        .bytes(cec_ledger::descriptor::MAX_DESCRIPTOR_BYTES)
        .unwrap();
    reader.finish().unwrap();
    let reframe = |first: &[u8], second: &[u8]| {
        let mut raw = tag.to_vec();
        cec_core::wire::put_bytes(&mut raw, first).unwrap();
        cec_core::wire::put_bytes(&mut raw, second).unwrap();
        raw
    };
    for malformed in [
        reframe(descriptor, inner),
        reframe(inner, &[]),
        reframe(&[], descriptor),
    ] {
        assert!(reconstruct(&malformed, &initialization_trust).is_err());
    }
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(reconstruct(&trailing, &initialization_trust).is_err());
    save(
        root.join("independent-genesis-reconstruction.json"),
        &json!({
        "status":"PASS_COMPLETE_NETWORK_GENESIS_RECONSTRUCTION", "producer_objects_used":false,
        "publication_identity_hex":hex::encode(reconstructed.publication_identity),
        "nam_publication_identity_hex":hex::encode(reconstructed.nam_publication_identity),
        "genesis_artifact_hex":hex::encode(actual_genesis.artifact_identity()),
        "descriptor_hex":hex::encode(initialization_trust.descriptor),
        "config_hex":hex::encode(complete.context().config),"state_hash_hex":hex::encode(complete.state_hash()),
        "receipts":reconstructed.receipts.len(),"genesis_issued":supply::GENESIS_CEC.to_string(),
        "future_unissued":supply::FUTURE_CEC.to_string(),
        "full_genesis_descriptor_allocation_registry_staking_bytes_compared":true,
        "partition_digest_hex":hex::encode(actual_genesis.partition().state_digest()),
        "receipt_scope":"same finalizer local receipt and adoption; no global time/censorship guarantee",
        "refused":["wrong independent descriptor pin","wrong independent genesis pin", "truncated descriptor",
            "reordered wrapper fields","missing descriptor","missing input publication","trailing noncanonical content"]}),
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
        ApplicationGenesis::load_dpos_b08_local(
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
    permit["schema_version"] = json!("cec-dpos-b08-synthetic-local-network-authorization-v1");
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
                "schema":"cec-node-config-v1","dpos_b08_local_service":true,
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

fn b64(value: &Value, maximum: usize) -> Vec<u8> {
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
    let capacity = Capacity::DposB08Local;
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
        .authorize_dpos_b08_local(&f::cj::encode(&permit).unwrap(), engine_sha)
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
                .authorize_dpos_b08_local(&f::cj::encode(&wrong).unwrap(), engine_sha)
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
            ApplicationGenesis::load_dpos_b08_local(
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
    let original = fs::read(root.join("tranche-1.candidate")).unwrap();
    genesis
        .ledger()
        .verify_payment(&NativeCrypto::new(), &original)
        .unwrap();
    let early = fs::read(root.join("tranche-45.candidate")).unwrap();
    genesis
        .ledger()
        .verify_payment(&NativeCrypto::new(), &early)
        .unwrap();
    assert!(
        genesis
            .ledger()
            .verify_payment_admission(&NativeCrypto::new(), &early)
            .is_err()
    );
    assert!(
        genesis
            .ledger()
            .verify_payment_admission(&NativeCrypto::new(), &original)
            .is_err()
    );
    // Real monetary verification is a pure preview here: no right or note may
    // change, and no reservation/vote exists until the normal runtime owns it.
    assert_eq!(genesis.ledger().height(), 0);
    assert!(genesis.ledger().applied().is_empty());
    verify_publication(root, genesis.ledger(), artifacts.clone());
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

fn stopped(root: &Path, helper: &Path, prepare_spendability: bool, reconcile: bool) {
    let out = output(root);
    let selected_history = history(root);
    let selection = read(out.join("stopped-selection.json"));
    let height = selection["final_height"].as_u64().unwrap();
    if reconcile {
        assert_eq!(height, 44);
    } else {
        assert!((45..64).contains(&height));
    }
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
    let public = read(root.join("public.json"));
    let ledger = replay.ledger();
    let stake = ledger.staking().unwrap();
    let expected_bitmap = if reconcile { 1u64 } else { 1u64 | (1u64 << 44) };
    let delivered = if reconcile { 1u128 } else { 2u128 };
    let locked = stake.locked_allocation().unwrap();
    let eligible = (1..=45)
        .filter(|tranche| locked.schedule.height(*tranche).unwrap() <= ledger.height())
        .count();
    assert_eq!(eligible, if reconcile { 44 } else { 45 });
    assert_eq!(stake.vesting_consumed_bitmap(), expected_bitmap);
    assert_eq!(
        stake.vesting_delivered_atoms(),
        delivered * u128::from(gp::TRILLION)
    );
    assert_eq!(
        stake.vesting_locked_atoms(),
        (45 - delivered) * u128::from(gp::TRILLION)
    );
    // Delivery moves issued backing. Only ordinary finalized block subsidies
    // change the issued total; neither of the two delivery operations mints.
    assert_eq!(
        ledger.issued(),
        supply::GENESIS_CEC + u128::from(height) * supply::REWARD_CEC
    );
    assert_eq!(
        ledger.registry().native().future_issued,
        u128::from(height) * supply::REWARD_CEC
    );
    assert_eq!(ledger.fees(), 0);
    let archive_key_path = root.join("custody/vesting-archive.agekey");
    private(&archive_key_path, false);
    let archive_identity: x25519::Identity = fs::read_to_string(archive_key_path)
        .unwrap()
        .parse()
        .unwrap();
    let wrong_identity = x25519::Identity::generate();
    let mut deliveries = Vec::new();
    let mut owned_openings = Vec::new();
    let mut retained_candidates = Vec::new();
    let selected_candidates = public["candidates"].as_array().unwrap();
    assert_eq!(selected_candidates.len(), 2);
    assert_eq!(selected_candidates[0]["tranche"], 1);
    assert_eq!(selected_candidates[1]["tranche"], 45);
    for selected in selected_candidates {
        let tranche = selected["tranche"].as_u64().unwrap() as u8;
        let raw = fs::read(root.join(format!("tranche-{tranche}.candidate"))).unwrap();
        assert_eq!(hex::encode(Sha256::digest(&raw)), selected["sha256"]);
        let candidate = Candidate::decode(&raw).unwrap();
        let tx = candidate.identity().unwrap();
        assert_eq!(tx, id(&selected["tx_hex"]));
        let Kind::Vesting { statement } = &candidate.body.kind else {
            panic!("selected vesting candidate");
        };
        let statement = vesting::Statement::decode(statement).unwrap();
        retained_candidates.push((tranche, raw.clone(), tx, statement.clone()));
        if reconcile && tranche == 45 {
            assert!(!stake.source_consumed(statement.source()));
            assert!(ledger.applied().get(&tx).is_none());
            assert_eq!(
                ledger
                    .committed_payments()
                    .iter()
                    .filter(|p| *p.payment().tx_id() == tx)
                    .count(),
                0
            );
            assert!(
                !ledger
                    .commitments()
                    .iter()
                    .any(|cm| *cm == statement.output.bytes())
            );
            ledger.verify_payment(&NativeCrypto::new(), &raw).unwrap();
            assert!(
                ledger
                    .verify_payment_admission(&NativeCrypto::new(), &raw)
                    .is_err()
            );
            let opening_path = root.join("custody/tranche-45.opening");
            private(&opening_path, false);
            let opening = Opening::decode(&fs::read(opening_path).unwrap()).unwrap();
            assert!(opening.commitment().unwrap() == statement.output);
            assert!(opening.owner == statement.owner);
            assert_eq!(opening.amount, gp::TRILLION);
            let custody = [
                "custody/vesting-wallet.seed",
                "custody/locked.secret",
                "custody/vesting-archive.agekey",
                "custody/tranche-45.opening",
                "custody/tranche-45.statement",
                "custody/tranche-45.intent.age",
                "custody/tranche-45.archive.age",
            ]
            .iter()
            .map(|name| {
                let path = root.join(name);
                private(&path, false);
                let m = fs::symlink_metadata(&path).unwrap();
                json!({"path":path,"device":m.dev(),"inode":m.ino(),"size":m.len(),
                        "mode":m.mode(),"uid":m.uid(),"links":m.nlink(),
                        "mtime_seconds":m.mtime(),"mtime_nanoseconds":m.mtime_nsec(),
                        "ctime_seconds":m.ctime(),"ctime_nanoseconds":m.ctime_nsec(),
                        "scope":"retained private file identity metadata; contents not exported"})
            })
            .collect::<Vec<_>>();
            deliveries.push(json!({"tranche":45,"tx_hex":hex::encode(tx),
                "candidate_sha256":selected["sha256"],"source_hex":hex::encode(statement.source()),
                "eligible_height":statement.eligible_height,"committed_count":0,
                "consumed":false,"output_absent":true,"original_proof_still_valid":true,
                "early_at_authenticated_f44_refused":true,"opening_matches_exact_original":true,
                "custody":custody,"no_replacement_candidate_or_material":true}));
            continue;
        }
        assert!(stake.source_consumed(statement.source()));
        assert_eq!(statement.source(), id(&selected["source_hex"]));
        let inclusion = ledger.applied().get(&tx).unwrap().0;
        assert!(inclusion >= statement.eligible_height);
        let payments = ledger
            .committed_payments()
            .iter()
            .filter(|p| *p.payment().tx_id() == tx)
            .collect::<Vec<_>>();
        assert_eq!(payments.len(), 1);
        assert!(candidate.body.outputs == [statement.output]);
        assert_eq!(candidate.body.fee, 0);
        assert_eq!(
            payments[0].payment().commitments(),
            &[statement.output.bytes()]
        );
        let archive_path = root.join(format!("custody/tranche-{tranche}.archive.age"));
        private(&archive_path, false);
        let archive = fs::read(archive_path).unwrap();
        // The recovery API receives only saved ciphertext, the independent
        // archive identity and authenticated ledger: no original seed, opening,
        // intent file or live wallet is supplied or opened by this consumer.
        let recovered =
            cec_wallet::dpos_vesting::open_archive(&archive_identity, &archive, ledger).unwrap();
        assert_eq!(recovered.candidate().encode().unwrap(), raw);
        assert!(cec_wallet::dpos_vesting::open_archive(&wrong_identity, &archive, ledger).is_err());
        assert!(cec_wallet::dpos_vesting::open_archive(&archive_identity, &[], ledger).is_err());
        let mut corrupt = archive.clone();
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        assert!(
            cec_wallet::dpos_vesting::open_archive(&archive_identity, &corrupt, ledger).is_err()
        );
        assert!(
            cec_wallet::dpos_vesting::open_archive(
                &archive_identity,
                &archive[..archive.len() / 2],
                ledger
            )
            .is_err()
        );
        // Preparation ciphertext deliberately lacks the completed original.
        // Neither public replay nor that unfinished private archive may invent it.
        let intent = fs::read(root.join(format!("custody/tranche-{tranche}.intent.age"))).unwrap();
        assert!(
            cec_wallet::dpos_vesting::open_archive(&archive_identity, &intent, ledger).is_err()
        );
        let opening = recovered.opening().clone();
        assert_eq!(opening.amount, gp::TRILLION);
        assert!(opening.commitment().unwrap() == statement.output);
        assert!(opening.owner == statement.owner);
        let owner_secret = recovered.secret();
        assert_eq!(
            note::owner(owner_secret.field()).unwrap(),
            opening.owner.field()
        );
        let positions = ledger
            .commitments()
            .iter()
            .enumerate()
            .filter(|(_, cm)| **cm == statement.output.bytes())
            .map(|(i, _)| i)
            .collect::<Vec<_>>();
        assert_eq!(positions.len(), 1);
        let position = positions[0];
        let witness = recovered.spend_witness(ledger).unwrap();
        assert_eq!(witness.root().unwrap().bytes(), ledger.root());
        owned_openings.push((tranche, opening, owner_secret, witness));
        // Exact applied retry returns retained state where supported. The
        // original right itself refuses again at the owning economic guard.
        assert!(stake.check_vesting(&statement, ledger.height()).is_err());
        deliveries.push(json!({"tranche":tranche,"tx_hex":hex::encode(tx),"source_hex":hex::encode(statement.source()),
            "inclusion_height":inclusion,"eligible_height":statement.eligible_height,
            "committed_count":1,"position":position,"owner_opening_verified":true,"ciphertext_only_private_recovery":true,
            "missing_wrong_key_corrupt_truncated_and_incomplete_archive_refused":true,"duplicate_original_right_refused":true}));
    }
    let spendability = if reconcile {
        assert!(!prepare_spendability);
        json!({"status":"NOT_RUN_RECONCILIATION_ONLY", "new_proofs":0,"new_outputs":0})
    } else {
        let (_, _, owner_secret, witness) = owned_openings.remove(0);
        let source_tx = id(&public["candidates"][0]["tx_hex"]);
        let expected_nullifier = witness.nullifier().unwrap();
        if prepare_spendability {
            prepare_owning_spendability(root, ledger, source_tx, owner_secret, witness);
        }
        // Collection never replaces a missing, partial or inconsistent original.
        verify_owning_spendability(root, ledger, source_tx, expected_nullifier)
    };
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
        assert_eq!(
            head.staking().unwrap().vesting_consumed_bitmap(),
            expected_bitmap
        );
        let financial = writer.financial_handover_status().unwrap();
        if reconcile {
            assert_eq!(head.height(), 45);
            assert_eq!(financial.completed_handovers, 8);
            assert_eq!(financial.remaining_handovers, 8);
        }
        let mut originals = Vec::new();
        for (tranche, original, tx, statement) in &retained_candidates {
            if !(reconcile && *tranche == 45) {
                assert!(
                    head.staking()
                        .unwrap()
                        .check_vesting(statement, head.height())
                        .is_err()
                );
            } else {
                assert!(!head.staking().unwrap().source_consumed(statement.source()));
                assert!(head.applied().get(tx).is_none());
                assert_eq!(
                    head.committed_payments()
                        .iter()
                        .filter(|p| p.payment().tx_id() == tx)
                        .count(),
                    0
                );
            }
            let candidate_status = writer.financial_candidate_status(*tx).unwrap();
            let duties = writer.historical_payment_duties(*tx).unwrap();
            let receipt = writer
                .with_admission_view(
                    &[WriterAdmissionCandidate {
                        tx: *tx,
                        payment: original,
                    }],
                    |view| view.entries.get(tx).unwrap().receipt.clone(),
                )
                .unwrap();
            if reconcile && *tranche == 45 {
                assert!(!candidate_status.payment_known);
                assert!(!candidate_status.fact_known);
                assert_eq!(candidate_status.restriction_count, 0);
                assert!(
                    !duties.has_duty(),
                    "known NOT_READY must retain no hidden original duty"
                );
                assert!(receipt.is_none());
            }
            let receipt_sha = receipt.as_ref().map(|raw| hex::encode(Sha256::digest(raw)));
            if let Some(receipt) = receipt {
                put(
                    out.join(format!("stopped-v{i}-tranche-{tranche}.receipt")),
                    &receipt,
                );
            }
            originals.push(json!({"tranche":tranche,"payment_known":candidate_status.payment_known,
                "fact_known":candidate_status.fact_known,"restrictions":candidate_status.restriction_count,
                "receipt_sha256":receipt_sha,"ordinary_intents":duties.ordinary_intents,
                "ordinary_votes":duties.ordinary_votes,"financial_continuations":duties.financial_continuations,
                "financial_votes":duties.financial_votes,"outbox_rows":duties.outbox_rows,
                "pending_outbox_rows":duties.pending_outbox_rows,"active_reservation_rows":duties.active_reservation_rows,
                "local_reservation":duties.local_reservation,"financial_dependency":duties.financial_dependency,
                "ordinary_unsigned_intents":duties.ordinary_unsigned_intents,
                "financial_unsigned_continuations":duties.financial_unsigned_continuations,
                "reservation_history_rows":duties.reservation_history_rows,
                "authority_reservation_history_rows":duties.authority_reservation_history_rows,
                "has_any_historical_duty":duties.has_duty(),
                "duplicate_after_writer_reopen_refused":!(reconcile && *tranche == 45)}));
        }
        let filepv = read(root.join(format!("v{i}/engine/data/priv_validator_state.json")));
        let native_floor = filepv["height"].as_str().unwrap().parse::<u64>().unwrap();
        assert!(native_floor >= height);
        if reconcile {
            assert_eq!(native_floor, 45);
        }
        assert_eq!(
            writer.status().unwrap().durable_sequence,
            before.durable_sequence
        );
        rows.push(json!({"index":i,"named_height":height,"named_state_hash_hex":hex::encode(checkpoint.state_hash),
            "actual_height":head.height(),"actual_state_hash_hex":hex::encode(head.state_hash()),
            "durable_sequence":before.durable_sequence,"signing_halted":before.signing_halted,
            "active_verifications":before.active_verifications,"queued_verifications":before.queued_verifications,
            "financial_ready":financial.ready,"financial_sealed":financial.sealed,
            "financial_installed":financial.installed.map(hex::encode),"originals":originals,
            "financial_effective_authority_hex":financial.effective.map(|tag|hex::encode(tag.encode())),
            "financial_current_authority_hex":financial.financial.map(|tag|hex::encode(tag.encode())),
            "completed_handovers":financial.completed_handovers,"remaining_handovers":financial.remaining_handovers,
            "next_financial_cut_index":if reconcile {Some(financial.completed_handovers+1)}else{None},
            "native_private_floor":native_floor,"native_private_round":filepv["round"],"native_private_step":filepv["step"],
            "native_floor_source":"retained FilePV DATA; no private journal reconstruction","nonvoting":true}));
    }
    save(
        out.join(if reconcile {
            "reconciliation.json"
        } else {
            "stopped-verification.json"
        }),
        &json!({
        "status":if reconcile {"PASS_STOPPED_FIRST_ONCE_LAST_UNSTARTED_RECONCILIATION"}else{"PASS_SIGNED_NATIVE_FIRST_LAST_AND_RETAINED_WRITERS"},
        "final_height":height,"signed_follow_height":follow.height,"state_hash_hex":hex::encode(ledger.state_hash()),
        "deliveries":deliveries,"eligible_tranches_at_authenticated_f":eligible,"delivered_tranches":delivered,"unclaimed_eligible_tranches":eligible-usize::try_from(delivered).unwrap(),
        "genesis_locked_counters_are_immutable_not_runtime_delivery_counters":true,
        "consumed_bitmap":expected_bitmap,"delivered_atoms":stake.vesting_delivered_atoms().to_string(),
        "undelivered_atoms":stake.vesting_locked_atoms().to_string(),"issued":ledger.issued().to_string(),
        "future_issued":ledger.registry().native().future_issued.to_string(),
        "native_subsidy_blocks":height,"delivery_issuance_delta":0,"writers":rows,
        "owning_spend_proof_verified":!reconcile,"owning_spendability":spendability,
        "reconciliation_only":reconcile,"remaining_native_height_capacity":if reconcile {Some(19)}else{None},
        "no_new_signatures_proofs_outputs_or_reservations":reconcile,
        "new_proofs":u8::from(prepare_spendability),"spend_submitted":false,"additional_financial_effects":0}),
    );
}

fn owning_spendability_binding(root: &Path, ledger: &cec_ledger::Ledger, source_tx: Id) -> Value {
    let metadata = fs::symlink_metadata(root).unwrap();
    json!({"schema":"cec-b08-original-owning-spendability-v1", "root":root,
        "root_device":metadata.dev(),"root_inode":metadata.ino(),
        "height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
        "note_root_hex":hex::encode(ledger.root()),"source_delivery_tx_hex":hex::encode(source_tx),
        "config_hex":hex::encode(ledger.context().config),"genesis_hex":hex::encode(ledger.genesis_hash()),
        "profile_hex":hex::encode(cec_core::pndr_dpos_b08_binding::profile())})
}

/// Explicit once-only offline proof phase, distinct from stopped collection.
/// An interrupted directory is retained and refuses another preparation. Neither
/// collector retries nor a later proof-phase invocation may replace its original.
fn prepare_owning_spendability(
    root: &Path,
    ledger: &cec_ledger::Ledger,
    source_tx: Id,
    owner_secret: FieldBytes,
    witness: SpendWitness,
) {
    let fixed = root.join("custody/spendability");
    assert!(
        !fixed.exists(),
        "original owning proof may only be prepared once; retain partial custody"
    );
    directory(&fixed);
    let binding = owning_spendability_binding(root, ledger, source_tx);
    save(fixed.join("selection.json"), &binding);
    let output = Opening::new(
        NATIVE,
        gp::TRILLION,
        FieldBytes::from_field(note::owner(owner_secret.field()).unwrap()),
    )
    .unwrap();
    let output_bytes = output.encode().unwrap();
    put(fixed.join("output.opening"), &output_bytes);
    let spend = cec_nam::proof::Prover::new(Arc::new(Artifacts::derive().unwrap()))
        .unwrap()
        .build(
            ledger.descriptor().nam_context(),
            TransferKind::Payment,
            vec![witness],
            &[output],
            0,
        )
        .unwrap();
    put(fixed.join("original.candidate"), &spend);
    // Completion is selected last, after the exact output and proof are durable.
    save(
        fixed.join("complete.json"),
        &json!({"binding":binding,
        "opening_sha256":hex::encode(Sha256::digest(&output_bytes)),
        "candidate_sha256":hex::encode(Sha256::digest(&spend)),
        "candidate_tx_hex":hex::encode(Candidate::decode(&spend).unwrap().identity().unwrap()),
        "submitted":false}),
    );
    fs::File::open(&fixed).unwrap().sync_all().unwrap();
}

fn check_owning_spendability_completion(
    complete: &Value,
    expected: &Value,
    opening_sha: &str,
    candidate_sha: &str,
) -> Result<(), &'static str> {
    if complete["binding"] != *expected
        || complete["submitted"] != false
        || complete["opening_sha256"] != opening_sha
        || complete["candidate_sha256"] != candidate_sha
    {
        return Err("missing, partial or inconsistent original owning proof completion");
    }
    Ok(())
}

fn verify_owning_spendability(
    root: &Path,
    ledger: &cec_ledger::Ledger,
    source_tx: Id,
    expected_nullifier: FieldBytes,
) -> Value {
    let fixed = root.join("custody/spendability");
    private(&fixed, true);
    for name in [
        "selection.json",
        "output.opening",
        "original.candidate",
        "complete.json",
    ] {
        private(&fixed.join(name), false);
    }
    let expected = owning_spendability_binding(root, ledger, source_tx);
    let selected = read(fixed.join("selection.json"));
    let complete = read(fixed.join("complete.json"));
    assert_eq!(
        selected, expected,
        "original proof must retain its selected root, height and source"
    );
    let opening_bytes = fs::read(fixed.join("output.opening")).unwrap();
    let spend = fs::read(fixed.join("original.candidate")).unwrap();
    let opening_sha = hex::encode(Sha256::digest(&opening_bytes));
    let candidate_sha = hex::encode(Sha256::digest(&spend));
    check_owning_spendability_completion(&complete, &expected, &opening_sha, &candidate_sha)
        .unwrap();
    // The genuine saved original is the control for these bounded refusals;
    // no alternative output, proof or financial candidate is produced.
    assert!(
        check_owning_spendability_completion(&Value::Null, &expected, &opening_sha, &candidate_sha)
            .is_err()
    );
    let mut inconsistent = complete.clone();
    inconsistent["candidate_sha256"] = json!("00".repeat(32));
    assert!(
        check_owning_spendability_completion(
            &inconsistent,
            &expected,
            &opening_sha,
            &candidate_sha
        )
        .is_err()
    );
    let opening = Opening::decode(&opening_bytes).unwrap();
    let candidate = Candidate::decode(&spend).unwrap();
    assert!(matches!(candidate.body.kind, Kind::Transfer));
    assert_eq!(
        complete["candidate_tx_hex"],
        hex::encode(candidate.identity().unwrap())
    );
    assert_eq!(candidate.body.root.bytes(), ledger.root());
    assert!(candidate.body.nullifiers == [expected_nullifier]);
    assert!(candidate.body.outputs == [opening.commitment().unwrap()]);
    assert_eq!(opening.amount, gp::TRILLION);
    assert_eq!(candidate.body.fee, 0);
    ledger.verify_payment(&NativeCrypto::new(), &spend).unwrap();
    json!({"path":fixed,"candidate_sha256":complete["candidate_sha256"],
        "candidate_tx_hex":complete["candidate_tx_hex"],"verified_original":true,
        "missing_and_inconsistent_completion_refused":true,
        "new_proofs":0,"new_outputs":0,"submitted":false})
}

#[test]
#[ignore = "single authorized B08 native-01 offline phases; never spawns services"]
fn fixture_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var("CEC_B08_ROOT").unwrap());
    assert_eq!(root, checkout.join(".local/dpos-b08/native-01"));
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
    let phase = std::env::var("CEC_B08_PHASE").unwrap();
    if phase == "init" {
        initialize(&root);
        return;
    }
    let helper = PathBuf::from(std::env::var("CEC_B08_HELPER").unwrap());
    match phase.as_str() {
        "prepare-config" => prepare_config(&root, &helper),
        "preflight" => preflight(&root, &helper),
        "handover-manifest" => compose_handover(&root, &helper, false),
        "handover-completion" => compose_handover(&root, &helper, true),
        "spendability" => stopped(&root, &helper, true, false),
        "stopped" => stopped(&root, &helper, false, false),
        "reconcile" => stopped(&root, &helper, false, true),
        _ => panic!("unsupported B08 phase"),
    }
}
