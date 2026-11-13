//! One fresh B05 native intent. Phases never launch services or reset custody.
//! Proof preparation uses a disposable, genuinely checked claim fold; actual
//! admission, evidence, clocks and accounting always come from signed replay.
use crate::{
    genesis::{ApplicationGenesis, EngineAppState},
    nam_fixtures::{self as f, financial_handover},
    observer::VerifiedReplay,
    s07_native_tests::{config, id, limits, read, trust},
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    handover::{Capacity, Completion, Manifest},
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, staking::EvidenceDisposition};
use cec_nam::{
    Id,
    dpos::{
        self, Action, Claim, Witness,
        admin::{ControlAction, ControlRequest},
    },
    genesis_partition::Registration,
    note::FieldBytes,
    operation::{Candidate, Kind},
    proof::{Artifacts, NoteTree, Prover, Verifier},
};
use cec_store::{DurableWriter, ProvisionedIdentity};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
    sync::Arc,
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-b05-native-serious-owner-public-v1";
fn random() -> Id {
    let mut bytes = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut bytes)
        .unwrap();
    bytes
}
fn put(path: impl AsRef<Path>, bytes: &[u8]) {
    let path = path.as_ref();
    private(path.parent().unwrap(), true);
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    assert!(
        private_bytes(path) == bytes,
        "private retained bytes differ"
    );
}
fn private(path: &Path, directory: bool) {
    assert_eq!(
        path.canonicalize().unwrap(),
        path,
        "no symlink custody path"
    );
    let metadata = fs::symlink_metadata(path).unwrap();
    // SAFETY: geteuid has no arguments and returns this process's effective UID.
    assert_eq!(metadata.uid(), unsafe { libc::geteuid() });
    assert_eq!(metadata.is_dir(), directory);
    assert_eq!(
        metadata.permissions().mode() & 0o777,
        if directory { 0o700 } else { 0o600 }
    );
    if !directory {
        assert!(metadata.is_file());
    }
}
fn private_bytes(path: &Path) -> Vec<u8> {
    private(path, false);
    fs::read(path).unwrap()
}
fn private_seed(path: &Path) -> Id {
    private_bytes(path)
        .try_into()
        .unwrap_or_else(|_| panic!("private input has wrong length"))
}
fn directory(path: &Path) {
    private(path.parent().unwrap(), true);
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
    private(path, true);
}
fn save(path: impl AsRef<Path>, value: &Value) {
    let mut bytes = serde_json::to_vec(value).unwrap();
    bytes.push(b'\n');
    put(path, &bytes);
}
fn saved_key(path: &Path) -> SigningKey {
    let key = SigningKey::from_bytes(&random());
    put(path, &key.to_bytes());
    let saved = SigningKey::from_bytes(&private_seed(path));
    assert_eq!(saved.verifying_key(), key.verifying_key());
    saved
}
#[test]
fn private_custody_retains_exact_bytes_without_overwrite_or_symlink() {
    let root = std::env::temp_dir().join(format!(
        "cec-b05-custody-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    let actual = root.join("actual");
    directory(&actual);
    let path = actual.join("input");
    put(&path, b"non-secret-test-input");
    assert!(private_bytes(&path) == b"non-secret-test-input");
    assert!(std::panic::catch_unwind(|| put(&path, b"replacement")).is_err());
    assert!(private_bytes(&path) == b"non-secret-test-input");
    std::os::unix::fs::symlink(&actual, root.join("alias")).unwrap();
    assert!(std::panic::catch_unwind(|| put(root.join("alias/second"), b"test")).is_err());
    assert!(!actual.join("second").exists());
    fs::remove_dir_all(root).unwrap();
}
fn retain(path: impl AsRef<Path>, bytes: &[u8]) {
    if path.as_ref().exists() {
        assert!(
            private_bytes(path.as_ref()) == bytes,
            "retained bytes differ"
        );
    } else {
        put(path, bytes);
    }
}
fn native_key(path: &Path) -> SigningKey {
    private(path, false);
    let mut value = read(path);
    let text = value["priv_key"]["value"].as_str().unwrap();
    assert_eq!(text.len(), 88);
    assert!(text.ends_with("=="));
    let alphabet = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let (mut word, mut bits) = (0u32, 0);
    let mut raw = Vec::new();
    for c in text.bytes().take(86) {
        word = (word << 6) | alphabet.iter().position(|x| *x == c).unwrap() as u32;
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
fn registration_json(reg: &Registration) -> Value {
    json!({"pool_hex":hex::encode(reg.pool),"operator_hex":hex::encode(reg.operator),
        "consensus_hex":hex::encode(reg.consensus),"financial_owner_hex":hex::encode(reg.financial_owner.bytes()),
        "initial_commission":reg.initial_commission,"commission":reg.commission,
        "maximum_commission":reg.maximum_commission,"self_bond_minimum":reg.self_bond_minimum,
        "metadata":reg.metadata,"sequence":reg.sequence,"paused":reg.paused,"retired":reg.retired})
}
fn prove(ledger: &Ledger, witness: &Witness, artifacts: Arc<Artifacts>) -> Vec<u8> {
    Prover::new(artifacts)
        .unwrap()
        .fund_claim(
            ledger.descriptor().nam_context(),
            &dpos::Artifacts::derive().unwrap(),
            witness,
            vec![],
            &[],
            0,
        )
        .unwrap()
        .encode()
        .unwrap()
}
fn continuation(
    ledger: &Ledger,
    state: &cec_ledger::staking::State,
    secret: FieldBytes,
    input: &Claim,
    action: Action,
) -> Witness {
    let nf = input
        .nullifier(state.binding(), dpos::Artifacts::profile(), secret.field())
        .unwrap();
    let outputs = match action {
        Action::RequestExit => state
            .requested_metadata(
                &input.metadata,
                dpos::Shares::new(input.metadata.units.get() / 4),
                nf.bytes(),
            )
            .unwrap(),
        Action::RealizeExit => vec![state.realized_metadata(&input.metadata).unwrap()],
        _ => panic!("unsupported native owner action"),
    };
    let commitments = state.commitments();
    let cm = input
        .commitment(state.binding(), dpos::Artifacts::profile())
        .unwrap();
    let index = commitments.iter().position(|c| *c == cm).unwrap();
    let tree = NoteTree::new(commitments).unwrap();
    Witness::continuation(
        state.binding(),
        state.checkpoint(),
        tree.root(),
        std::slice::from_ref(input),
        vec![tree.membership(index as u32).unwrap()],
        secret.field(),
        outputs,
        action,
        None,
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap()
}
fn initialize(root: &Path) {
    private(root, true);
    assert!(!root.join("public.json").exists());
    let network = read(root.join("network.json"));
    assert_eq!(network["schema"], "cec-b05-native-loopback-v1");
    assert_eq!(network["nodes"].as_array().unwrap().len(), 5);
    let public: [Id; 4] = std::array::from_fn(|i| {
        directory(&root.join(format!("v{i}/writer")));
        let selected = ProvisionedIdentity::provision(&config(root, i).identity)
            .unwrap()
            .public_key();
        let saved = ProvisionedIdentity::open_unbound(&config(root, i).identity)
            .unwrap()
            .public_key();
        assert_eq!(saved, selected);
        saved
    });
    let native: [SigningKey; 5] = std::array::from_fn(|i| {
        let key = native_key(&root.join(format!("v{i}/engine/config/priv_validator_key.json")));
        assert_eq!(network["nodes"][i]["index"], i);
        assert_eq!(
            network["nodes"][i]["public_key_hex"],
            hex::encode(key.verifying_key().to_bytes())
        );
        key
    });
    // Complete and read back every input before the fixture helper's first
    // registration/genesis signature or owner proof. These seeds do not replace
    // the engine/financial guards' retained private signing history.
    let operators: [SigningKey; 4] =
        std::array::from_fn(|i| saved_key(&root.join(format!("operator-{i}.seed"))));
    let finalizer = saved_key(&root.join("finalizer.seed"));
    let mut bytes = random();
    bytes[30..].fill(0);
    bytes[0] |= 1;
    let secret = FieldBytes::new(bytes).unwrap();
    put(root.join("owner.secret"), &secret.bytes());
    let saved_secret = FieldBytes::new(private_seed(&root.join("owner.secret"))).unwrap();
    assert!(
        saved_secret.bytes() == secret.bytes(),
        "owner custody readback differs"
    );
    let network_id = random();
    put(root.join("network.context"), &network_id);
    assert_eq!(private_bytes(&root.join("network.context")), network_id);
    save(
        root.join("custody-context.json"),
        &json!({"root":root,"network_hex":hex::encode(network_id),
        "financial_public_hex":public.map(hex::encode),
        "native_public_hex":native.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
        "operator_public_hex":operators.iter().map(|k|hex::encode(k.verifying_key().to_bytes())).collect::<Vec<_>>(),
        "finalizer_public_hex":hex::encode(finalizer.verifying_key().to_bytes()),
        "owner_public_hex":hex::encode(cec_nam::note::owner(secret.field()).map(FieldBytes::from_field).unwrap().bytes()),
        "custody_saved_and_read_back_before_fixture":true}),
    );
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let origin: [SigningKey; 4] = std::array::from_fn(|i| native[i].clone());
    let keys = financial_handover::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: secret,
        network: network_id,
    };
    let (mut fixture, mut plan) = financial_handover::fixture_with_operational_entry_keys(
        &public,
        artifacts.clone(),
        &origin,
        &keys,
    );
    put(root.join("initial-partition.plan"), &plan.encode().unwrap());
    put(root.join("initial-nam-genesis.bin"), &fixture.genesis_bytes);
    put(
        root.join("initial-network-descriptor.json"),
        &fixture.descriptor,
    );
    // Prospectively replace the helper's equal bonds. This changes neither an
    // admitted genesis nor a historical binding; all affected proofs are signed.
    let state = fixture.genesis.allocations();
    assert_eq!(plan.instructions.len(), 1);
    for (leg, amount) in plan.instructions[0]
        .instruction
        .legs
        .iter_mut()
        .zip([10, 100, 100, 100])
    {
        leg.amount = amount;
    }
    let context = plan
        .instruction_context(
            state,
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    put(
        root.join("selected-owner-instruction-message.bin"),
        &plan.instructions[0].instruction.message(context).unwrap(),
    );
    plan.instructions[0].evidence = cec_nam::genesis_partition::OwnerArtifacts::derive()
        .unwrap()
        .prove(
            secret.field(),
            plan.instructions[0].instruction.message(context).unwrap(),
        )
        .unwrap();
    put(
        root.join("selected-finalizer-message.bin"),
        &plan
            .manifest_message(
                state,
                fixture.trust.genesis.proof,
                fixture.trust.genesis.policy,
            )
            .unwrap(),
    );
    plan.finalizer_signature = finalizer
        .sign(
            &plan
                .manifest_message(
                    state,
                    fixture.trust.genesis.proof,
                    fixture.trust.genesis.policy,
                )
                .unwrap(),
        )
        .to_bytes();
    put(
        root.join("selected-partition.plan"),
        &plan.encode().unwrap(),
    );
    let bootstrap = state.bootstrap().encode().unwrap();
    let registry = cec_nam::supply::encode_registry(state.native(), state.tokens()).unwrap();
    let allocations = cec_nam::supply::encode_allocations(state.allocations()).unwrap();
    let genesis = cec_nam::genesis::build_partitioned(
        &cec_nam::registry::GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        fixture.trust.genesis.proof,
        fixture.trust.genesis.policy,
        &plan.encode().unwrap(),
    )
    .unwrap();
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    fixture.genesis_bytes = genesis;
    fixture.trust.genesis.artifact = cec_nam::genesis::artifact_identity(&fixture.genesis_bytes);
    fixture.genesis =
        cec_nam::genesis::Genesis::authenticate(&fixture.genesis_bytes, &fixture.trust.genesis)
            .unwrap();
    descriptor["genesis_artifact"] = json!(hex::encode(fixture.trust.genesis.artifact));
    descriptor["schema_version"] = json!("cec-network-dpos-b03-authority-continuity-local-v1");
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(
        cec_ledger::staking::authority_continuity_profile()
    ));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = f::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    let ledger = fixture.ledger(&NativeCrypto::new());
    let staking = ledger.staking().unwrap();
    assert_eq!(staking.config().epoch_blocks(), 5);
    assert!(!ledger.descriptor().network_admission_allowed());
    let reg = &plan.registrations[0].registration;
    assert_eq!(
        fixture.genesis.allocations().bootstrap().network,
        network_id
    );
    for (i, key) in native[..4].iter().enumerate() {
        let selected = plan
            .registrations
            .iter()
            .find(|r| r.registration.consensus == key.verifying_key().to_bytes())
            .unwrap();
        assert_eq!(
            selected.registration.operator,
            operators[i].verifying_key().to_bytes()
        );
        assert_eq!(
            selected.registration.financial_owner.bytes(),
            cec_nam::note::owner(secret.field())
                .map(FieldBytes::from_field)
                .unwrap()
                .bytes()
        );
    }
    let pool = reg.pool;
    let offender_engine_index = native[..4]
        .iter()
        .position(|k| k.verifying_key().to_bytes() == reg.consensus)
        .unwrap();
    let rc = plan
        .registration_context(
            fixture.genesis.allocations(),
            fixture.trust.genesis.proof,
            fixture.trust.genesis.policy,
        )
        .unwrap();
    for (i, native) in native[..4].iter().enumerate() {
        let signed = plan
            .registrations
            .iter()
            .find(|r| r.registration.consensus == native.verifying_key().to_bytes())
            .unwrap();
        save(
            root.join(format!("genesis-pop-request-{i}.json")),
            &json!({
            "schema":"cec-dpos-b03-authority-continuity-genesis-pop-v1",
            "context_hex":hex::encode(rc),"registration":registration_json(&signed.registration)}),
        );
        save(
            root.join(format!("genesis-pop-expected-{i}.json")),
            &json!({
            "public_key_hex":hex::encode(signed.registration.consensus),"signature_hex":hex::encode(signed.consensus_pop)}),
        );
    }
    let mut rotate = ControlRequest {
        context: ledger.descriptor().retirement_context(staking),
        nam_context: ledger.descriptor().nam_context().identity(),
        pool,
        request_id: random(),
        sequence: 1,
        action: ControlAction::RotateConsensus {
            old_key: reg.consensus,
            new_key: native[4].verifying_key().to_bytes(),
            possession: [0; 64],
        },
    };
    put(
        root.join("rotation-possession-message.bin"),
        &rotate.possession_message().unwrap(),
    );
    save(
        root.join("rotation-intent.json"),
        &json!({"request_id_hex":hex::encode(rotate.request_id),"pool_hex":hex::encode(pool),
        "sequence":rotate.sequence,"old_key_hex":hex::encode(reg.consensus),"new_key_hex":hex::encode(native[4].verifying_key().to_bytes())}),
    );
    let pop = native[4]
        .sign(&rotate.possession_message().unwrap())
        .to_bytes();
    if let ControlAction::RotateConsensus { possession, .. } = &mut rotate.action {
        *possession = pop;
    }
    put(root.join("rotation-request.bin"), &rotate.encode().unwrap());
    let operator = operators
        .iter()
        .find(|k| k.verifying_key().to_bytes() == reg.operator)
        .unwrap();
    let mut candidate = fixture
        .prover
        .funded(
            ledger.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: rotate.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(ledger.root()).unwrap(),
        )
        .unwrap();
    candidate.signature = Some(
        operator
            .sign(&candidate.authorization_message().unwrap())
            .to_bytes(),
    );
    put(root.join("rotate.candidate"), &candidate.encode().unwrap());
    let mut successor = reg.clone();
    successor.consensus = native[4].verifying_key().to_bytes();
    let continuity = rotate.encode().unwrap();
    save(
        root.join("successor-pop-request.json"),
        &json!({"schema":"cec-dpos-b03-live-key-possession-v1",
        "context_hex":hex::encode(rotate.nam_context),"continuity_hex":hex::encode(&continuity[..continuity.len()-64]),
        "registration":registration_json(&successor)}),
    );
    save(
        root.join("successor-pop-expected.json"),
        &json!({"public_key_hex":hex::encode(successor.consensus),"signature_hex":hex::encode(pop)}),
    );
    let entitlement = fixture
        .genesis
        .partition()
        .entitlements()
        .iter()
        .find(|e| e.pool == pool)
        .unwrap()
        .identity;
    let adopt = Witness::adoption(
        staking.binding(),
        staking.checkpoint(),
        entitlement,
        secret.field(),
        staking.initial_metadata(entitlement).unwrap(),
        ledger.descriptor().nam_context().identity(),
        FieldBytes::new(ledger.root()).unwrap(),
    )
    .unwrap();
    let adopted = adopt.output_claims()[0].clone();
    put(root.join("adopted.claim"), &adopted.encode().unwrap());
    put(
        root.join("adopt.statement"),
        &adopt.statement.encode().unwrap(),
    );
    let raw = prove(&ledger, &adopt, artifacts.clone());
    put(root.join("adopt.candidate"), &raw);
    let verified = Verifier::new(ledger.descriptor().nam_context().clone(), artifacts.clone())
        .unwrap()
        .verify(&raw)
        .unwrap();
    let mut claim_fold = staking.clone();
    claim_fold
        .apply_checked(verified.dpos_claim().unwrap())
        .unwrap();
    let exit = continuation(&ledger, &claim_fold, secret, &adopted, Action::RequestExit);
    let reserved = exit.output_claims().last().unwrap();
    put(root.join("reserved.claim"), &reserved.encode().unwrap());
    for (i, claim) in exit.output_claims().iter().enumerate() {
        put(
            root.join(format!("exit-output-{i}.claim")),
            &claim.encode().unwrap(),
        );
    }
    put(
        root.join("exit.statement"),
        &exit.statement.encode().unwrap(),
    );
    put(
        root.join("exit.candidate"),
        &prove(&ledger, &exit, artifacts.clone()),
    );
    let powers = staking.authority_at(1).unwrap();
    let total = powers.iter().map(|p| u128::from(p.power)).sum::<u128>();
    let offender_power = powers.iter().find(|p| p.pool == pool).unwrap().power;
    assert!(3 * (total - u128::from(offender_power)) > 2 * total);
    let app = EngineAppState {
        network_descriptor: fixture.descriptor,
        nam_genesis: fixture.genesis_bytes,
        config_hash: ledger.context().config,
    };
    save(
        root.join("public.json"),
        &json!({"schema":SCHEMA,
        "profile":hex::encode(cec_ledger::staking::authority_continuity_profile()),
        "chain_id":ledger.chain_id(),"config_hash_hex":hex::encode(ledger.context().config),
        "app_hash_hex":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode().unwrap()).unwrap(),
        "trust":{"artifact":hex::encode(fixture.trust.genesis.artifact),"proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),"descriptor":hex::encode(fixture.trust.descriptor)},
        "pool_hex":hex::encode(pool),"predecessor_hex":hex::encode(reg.consensus),"successor_hex":hex::encode(successor.consensus),
        "offender_engine_index":offender_engine_index,"offender_financial_slot":0,
        "engine_writer_indices":native[..4].iter().map(|key|plan.registrations.iter().position(|r|
            r.registration.consensus==key.verifying_key().to_bytes()).unwrap()).collect::<Vec<_>>(),
        "successor_writer_index":0,
        "exit_request_hex":hex::encode(exit.statement.nullifiers[0].bytes()),
        "rotation_request_hex":hex::encode(rotate.identity().unwrap()),
        "survivors_strictly_over_two_thirds":true,"epoch_blocks":5,"block_interval_ms":12000,
        "powers":powers.iter().map(|p|json!({"pool_hex":hex::encode(p.pool),"consensus_hex":hex::encode(p.consensus),"power":p.power})).collect::<Vec<_>>()}),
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

fn history(root: &Path) -> PathBuf {
    let path = std::env::var_os("CEC_B05_HISTORY")
        .map(PathBuf::from)
        .unwrap_or_else(|| root.join("history"));
    assert_eq!(path, path.canonicalize().unwrap());
    assert!(path == root.join("history") || path.starts_with(root.join("captures")));
    assert!(path.is_dir());
    path
}
fn output(root: &Path) -> PathBuf {
    let Some(selected) = std::env::var_os("CEC_B05_OUTPUT") else {
        assert!(std::env::var_os("CEC_B05_ROLES").is_none());
        return root.to_path_buf();
    };
    let selected = PathBuf::from(selected);
    let checkout = root.parent().unwrap().parent().unwrap().parent().unwrap();
    assert_eq!(
        selected,
        checkout.join(".local/dpos-b05-f2/continuation-01")
    );
    private(&selected, true);
    let roles = PathBuf::from(std::env::var_os("CEC_B05_ROLES").unwrap());
    assert_eq!(roles, selected.join("bin"));
    private(&roles, true);
    assert_eq!(
        PathBuf::from(std::env::var_os("CEC_B05_HELPER").unwrap()),
        roles.join("helper")
    );
    selected
}
fn phase_output(root: &Path, name: &str) -> PathBuf {
    assert!(!name.contains('/'));
    output(root).join(name)
}
fn load(root: &Path, helper: &Path, stopped: bool) -> Arc<ApplicationGenesis> {
    let p = read(root.join("public.json"));
    assert_eq!(p["schema"], SCHEMA);
    let genesis = root.join("engine-genesis.json");
    let hash = Sha256::digest(fs::read(&genesis).unwrap()).into();
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    // Only stopped public replay uses the selected file-backed verifier. Effect
    // phases keep the ordinary live RPC context, deriving a bounded history
    // dependency only while opening the retained writer below.
    if std::env::var_os("CEC_B05_OUTPUT").is_some() && !stopped {
        let network = read(root.join("network.json"));
        return Arc::new(
            ApplicationGenesis::load_authority_continuity(
                helper,
                &genesis,
                network["nodes"][0]["rpc"].as_str().unwrap(),
                hash,
                id(&p["config_hash_hex"]),
                artifacts,
                &trust(&p),
            )
            .unwrap(),
        );
    }
    Arc::new(
        ApplicationGenesis::load_authority_continuity_component(
            helper,
            &genesis,
            &history(root),
            hash,
            id(&p["config_hash_hex"]),
            artifacts,
            &trust(&p),
        )
        .unwrap(),
    )
}
fn open(root: &Path, genesis: &ApplicationGenesis) -> Vec<DurableWriter> {
    let replay = if genesis.ledger().evidence_history_matches(&history(root)) {
        None
    } else {
        assert!(std::env::var_os("CEC_B05_OUTPUT").is_some());
        Some(
            genesis
                .ledger()
                .replay_history_verifier(&history(root))
                .unwrap(),
        )
    };
    (0..4)
        .map(|i| {
            if let Some(replay) = &replay {
                DurableWriter::open_nam_with_limits_and_replay_history(
                    config(root, i),
                    genesis.ledger().clone(),
                    limits(),
                    replay,
                )
                .unwrap()
            } else {
                DurableWriter::open_nam_with_limits(
                    config(root, i),
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap()
            }
        })
        .collect()
}
fn vote(outcome: cec_store::VoteOutcome) -> Vote {
    match outcome {
        cec_store::VoteOutcome::Vote(v) => v.vote,
        other => panic!("guarded vote: {other:?}"),
    }
}
fn certify(root: &Path, writers: &[DurableWriter], stem: &str) {
    let bytes = fs::read(root.join(format!("{stem}.candidate"))).unwrap();
    let ledger = writers[0].snapshot().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let active = writers
        .iter()
        .filter(|w| {
            roster
                .keys()
                .enumerate()
                .any(|(i, k)| k == w.public_key().unwrap() && roster.power(i as u32) > 0)
        })
        .collect::<Vec<_>>();
    let tx = Candidate::decode(&bytes).unwrap().identity().unwrap();
    let entry_path = root.join(format!("{stem}.entry"));
    if !entry_path.exists() {
        let reserve = Certificate::collect(
            &ledger.context(),
            &roster,
            Phase::Reserve,
            tx,
            &active
                .iter()
                .map(|w| vote(w.reserve(&bytes).unwrap()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let raw = reserve.encode().unwrap();
        let publish = Certificate::collect(
            &ledger.context(),
            &roster,
            Phase::Publish,
            tx,
            &active
                .iter()
                .map(|w| vote(w.publish(&bytes, &raw).unwrap()))
                .collect::<Vec<_>>(),
        )
        .unwrap();
        let receipt =
            Receipt::encode_selected(&bytes, &reserve, &publish, ReceiptProfile::Nam).unwrap();
        let mut entry = vec![];
        put_bytes(&mut entry, &receipt).unwrap();
        put(&entry_path, &entry);
    }
    let entry = fs::read(&entry_path).unwrap();
    let mut reader = cec_core::wire::Reader::new(&entry, 64 * 1024 * 1024).unwrap();
    let receipt = Receipt::decode_selected(
        reader.bytes(64 * 1024 * 1024).unwrap(),
        &ledger.context(),
        &roster,
        64 * 1024 * 1024,
        ReceiptProfile::Nam,
    )
    .unwrap();
    reader.finish().unwrap();
    assert_eq!(receipt.payment, bytes);
    retain(
        root.join(format!("{stem}-certification.json")),
        &serde_json::to_vec(&json!({"height":ledger.height(),
        "tx_hex":hex::encode(tx),"candidate_sha256":hex::encode(Sha256::digest(&bytes)),
        "entry_sha256":hex::encode(Sha256::digest(entry)),"reserve_publish_verified":true}))
        .unwrap(),
    );
}
fn cuts(root: &Path, writers: &[DurableWriter]) {
    let mut done = vec![];
    let mut previous = 0;
    for _ in 0..128 {
        let current = writers[1].snapshot().unwrap();
        let effective = current.cec_roster_at(current.height() + 1).unwrap();
        let serving = writers
            .iter()
            .filter(|w| {
                effective
                    .keys()
                    .enumerate()
                    .any(|(i, k)| k == w.public_key().unwrap() && effective.power(i as u32) > 0)
            })
            .collect::<Vec<_>>();
        if serving
            .iter()
            .all(|w| w.financial_handover_status().unwrap().ready)
        {
            save(
                phase_output(root, &format!("cuts-{}.json", current.height())),
                &json!({"status":"PASS","completed":done}),
            );
            return;
        }
        let transition = serving
            .iter()
            .find_map(|w| w.handover_transition().ok())
            .unwrap();
        let target_h = transition.target.tag.effective_height;
        assert!(target_h > previous, "financial cut must advance");
        let old = current
            .cec_roster_at(transition.old.tag.effective_height)
            .unwrap();
        let target = current.cec_roster_at(target_h).unwrap();
        let old_writers = writers
            .iter()
            .filter(|w| {
                old.keys()
                    .enumerate()
                    .any(|(i, k)| k == w.public_key().unwrap() && old.power(i as u32) > 0)
            })
            .collect::<Vec<_>>();
        let target_writers = writers
            .iter()
            .filter(|w| {
                target
                    .keys()
                    .enumerate()
                    .any(|(i, k)| k == w.public_key().unwrap() && target.power(i as u32) > 0)
            })
            .collect::<Vec<_>>();
        assert_eq!(old_writers.len(), transition.old.active_signers().count());
        assert_eq!(
            target_writers.len(),
            transition.target.active_signers().count()
        );
        let reports = old_writers
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect();
        let capacity = Capacity::DposB03Local;
        let manifest = Manifest::new_with_capacity(reports, &old, &target, capacity).unwrap();
        let prefix = format!("cut-{target_h}");
        retain(
            root.join(format!("{prefix}.manifest")),
            &manifest.encode_with_capacity(capacity).unwrap(),
        );
        let acks = target_writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        completion
            .verify_with_capacity(&old, &target, capacity)
            .unwrap();
        retain(
            root.join(format!("{prefix}.completion")),
            &completion.encode_with_capacity(capacity).unwrap(),
        );
        for writer in &target_writers {
            writer.release_financial(&completion).unwrap();
        }
        for writer in &old_writers {
            if !target_writers
                .iter()
                .any(|target| target.public_key().unwrap() == writer.public_key().unwrap())
            {
                writer.observe_financial_completion(&completion).unwrap();
            }
        }
        done.push(
            json!({"old_effective":transition.old.tag.effective_height,"target_effective":target_h,
            "all_old_reports":old_writers.len(),"all_target_acks":target_writers.len()}),
        );
        previous = target_h;
    }
    panic!("bounded financial cut count exhausted");
}
fn prepare_realize(root: &Path, ledger: &Ledger) {
    let public = read(root.join("public.json"));
    let pool = id(&public["pool_hex"]);
    let state = ledger.staking().unwrap();
    let event = state.serious_event(pool).unwrap();
    assert_eq!(event.historical_consensus, id(&public["predecessor_hex"]));
    assert_eq!(state.serious_events().len(), 1);
    assert!(
        state
            .evidence_verdicts()
            .iter()
            .any(|row| row.verdict.identity == event.evidence
                && row.verdict.disposition == EvidenceDisposition::VerifiedTimely)
    );
    let reserved = Claim::decode(&fs::read(root.join("reserved.claim")).unwrap()).unwrap();
    let request = id(&public["exit_request_hex"]);
    let result = state.result(request).unwrap();
    assert!(
        result.effective_height < event.finalized_height,
        "actual Exit E must precede evidence R"
    );
    assert!(state.closure_metadata(&result.metadata).is_err());
    assert!(state.redeemed_metadata(&result.metadata).is_err());
    let owned = state.owned_assets(&result.metadata).unwrap();
    assert!(
        u128::from(owned.get()) < result.metadata.units.get(),
        "Exit lineage must bear its historical liability"
    );
    let secret = FieldBytes::new(private_seed(&root.join("owner.secret"))).unwrap();
    if !root.join("realize.candidate").exists() {
        assert!(
            !root.join("realize-witness.json").exists()
                && !root.join("realized.claim").exists()
                && !root.join("realize.statement").exists(),
            "incomplete retained Realize intent must be reconciled, never regenerated"
        );
        let witness = continuation(ledger, state, secret, &reserved, Action::RealizeExit);
        crate::b05_terminal_tests::retain_witness(&root.join("realize-witness.json"), &witness);
        // Output rho and exact statement must survive a failed proof command;
        // a retry may not silently manufacture a replacement owner intent.
        put(
            root.join("realized.claim"),
            &witness.output_claims()[0].encode().unwrap(),
        );
        put(
            root.join("realize.statement"),
            &witness.statement.encode().unwrap(),
        );
        let bytes = prove(ledger, &witness, Arc::new(Artifacts::derive().unwrap()));
        put(root.join("realize.candidate"), &bytes);
        ledger
            .validate_retained_payment(&NativeCrypto::new(), &bytes)
            .unwrap();
    }
    let output = Claim::decode(&fs::read(root.join("realized.claim")).unwrap()).unwrap();
    assert!(state.closure_metadata(&output.metadata).is_err());
    assert!(state.redeemed_metadata(&output.metadata).is_err());
    retain(phase_output(root, "owner-boundary.json"),&serde_json::to_vec(&json!({"status":"PASS_PREMATURE_PAYOUT_REFUSAL",
        "height":ledger.height(),"event_R":event.finalized_height,"exit_E":result.effective_height,
        "exit_E_seconds":result.effective_seconds,"exit_E_nanos":result.effective_nanos,
        "liability_deadline":result.liability_deadline,"maturity_seconds":result.metadata.maturity_seconds.to_string(),
        "immutable_result_hex":hex::encode(result.identity().unwrap()),"locked_treasury_Q":state.locked_treasury().get().to_string(),
        "original_exit_Q":result.metadata.units.get().to_string(),"current_owned_exit_Q":owned.get().to_string(),
        "post_event_realize_uses_exact_result":true,"settle_refused":true,"redeem_refused":true})).unwrap());
}
fn accounting(ledger: &Ledger, initial: &Ledger) -> Value {
    let state = ledger.staking().unwrap();
    let now = state.diagnostics();
    let before = initial.staking().unwrap().diagnostics();
    let stock = u128::from(now.backing.get())
        + u128::from(now.commission_reserve.get())
        + u128::from(now.held_reserve.get())
        + u128::from(now.unbonded.get())
        + now.paid_native
        + u128::from(state.locked_treasury().get());
    let source = u128::from(before.backing.get())
        + u128::from(before.commission_reserve.get())
        + now.funded_deposits
        + (state.funded_subsidy_atoms() + state.funded_fee_atoms()) * u128::from(dpos::Q);
    assert_eq!(stock, source);
    assert_eq!(
        ledger.issued(),
        initial.issued() + state.funded_subsidy_atoms()
    );
    assert_eq!(
        state
            .penalty_outflows()
            .values()
            .map(|v| u128::from(v.get()))
            .sum::<u128>(),
        u128::from(state.locked_treasury().get())
    );
    json!({"issued":ledger.issued().to_string(),"fee_holding":ledger.collected_fees(),
        "funded_subsidy_atoms":state.funded_subsidy_atoms().to_string(),"funded_fee_atoms":state.funded_fee_atoms().to_string(),
        "backing_Q":now.backing.get().to_string(),"held_Q":now.held_reserve.get().to_string(),
        "reserve_Q":now.commission_reserve.get().to_string(),"unbonded_Q":now.unbonded.get().to_string(),
        "paid_Q":now.paid_native.to_string(),"locked_treasury_Q":state.locked_treasury().get().to_string(),"conservation":"PASS"})
}
fn handler_preflight(root: &Path, helper: &Path, writer: Arc<DurableWriter>) {
    use crate::{NativeApplication, application::CecApplication, native_messages::*};
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let engine = root.join("v0/engine/config/genesis.json");
    let rpc = network["nodes"][0]["rpc"].as_str().unwrap();
    // Pinning an endpoint does not contact it. These read-only callbacks never
    // ask it for finalized bytes; actual finalization still requires the source.
    let genesis = Arc::new(
        ApplicationGenesis::load_authority_continuity(
            helper,
            &engine,
            rpc,
            Sha256::digest(fs::read(&engine).unwrap()).into(),
            id(&public["config_hash_hex"]),
            Arc::new(Artifacts::derive().unwrap()),
            &trust(&public),
        )
        .unwrap(),
    );
    let head = writer.committed_head().unwrap();
    let sequence = writer.status().unwrap().durable_sequence;
    let count = writer.status().unwrap().reserve_count;
    let app = CecApplication::new_dpos_authority_continuity(
        writer.clone(),
        genesis.clone(),
        &engine,
        rpc,
    )
    .unwrap();
    let query = app.query(RequestQuery {
        path: "/cec/state".into(),
        ..Default::default()
    });
    assert_eq!(query.code, 0);
    let info = app.info(RequestInfo::default());
    assert_eq!(info.last_block_height, 0);
    let entry = fs::read(root.join("adopt.entry")).unwrap();
    assert_eq!(
        app.check_tx(RequestCheckTx {
            tx: entry.clone().into(),
            ..Default::default()
        })
        .code,
        0
    );
    let t = genesis.initial_time().unwrap();
    let time = tendermint_proto::google::protobuf::Timestamp {
        seconds: t.seconds,
        nanos: t.nanos as i32,
    };
    let proposal = app.prepare_proposal(RequestPrepareProposal {
        height: 1,
        time: Some(time.clone()),
        max_tx_bytes: 2_097_152,
        txs: vec![entry.clone().into()],
        ..Default::default()
    });
    assert_eq!(
        proposal.txs.iter().map(|x| x.to_vec()).collect::<Vec<_>>(),
        vec![entry.clone()]
    );
    assert_eq!(
        app.process_proposal(RequestProcessProposal {
            height: 1,
            time: Some(time.clone()),
            hash: Sha256::digest(&entry).to_vec().into(),
            txs: proposal.txs,
            ..Default::default()
        })
        .status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
    let mut bad = entry.clone();
    bad.push(0);
    assert_ne!(
        app.check_tx(RequestCheckTx {
            tx: bad.clone().into(),
            ..Default::default()
        })
        .code,
        0
    );
    assert_eq!(
        app.process_proposal(RequestProcessProposal {
            height: 1,
            time: Some(time),
            hash: Sha256::digest(&bad).to_vec().into(),
            txs: vec![bad.into()],
            ..Default::default()
        })
        .status,
        response_process_proposal::ProposalStatus::Reject as i32
    );
    assert_eq!(
        app.query(RequestQuery {
            path: "/cec/state".into(),
            ..Default::default()
        }),
        query
    );
    assert_eq!(app.info(RequestInfo::default()), info);
    assert_eq!(writer.committed_head().unwrap(), head);
    assert_eq!(writer.status().unwrap().durable_sequence, sequence);
    assert_eq!(writer.status().unwrap().reserve_count, count);
    save(
        root.join("handler-preflight.json"),
        &json!({"status":"PASS","ordinary_application_constructor":true,
        "check_tx":"PASS","prepare_proposal":"PASS","process_proposal":"PASS",
        "altered_framing_refused":true,"head_and_durable_sequence_unchanged":true,
        "entry_sha256":hex::encode(Sha256::digest(entry)),"no_rpc_contact_or_service":true}),
    );
}

// Stopped observation of the original failed native intent. No reserve,
// publish, signatures, proofs, FinalizeBlock or Commit are permitted here.
fn diagnose_exit(root: &Path, helper: &Path, component: &ApplicationGenesis, after_fix: bool) {
    use crate::{NativeApplication, application::CecApplication, native_messages::*};
    fn verdict<T>(result: Result<T, cec_ledger::LedgerError>) -> Value {
        match result {
            Ok(_) => json!({"status":"PASS"}),
            Err(error) => json!({"status":"REFUSED","error":format!("{error:?}")}),
        }
    }
    assert!(root.parent().unwrap().join("native-use.json").is_file());
    assert_eq!(read(root.join("result.json"))["status"], "FAIL");
    let output = root.join(if after_fix {
        "exit-diagnosis-after-fix.json"
    } else {
        "exit-diagnosis.json"
    });
    assert!(!output.exists());
    if after_fix {
        assert_eq!(
            read(root.join("exit-diagnosis.json"))["writers"][0]["ordered_proposal"]["error"],
            "Staking(Context)"
        );
    }
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let entry = private_bytes(&root.join("exit.entry"));
    let candidate = private_bytes(&root.join("exit.candidate"));
    let exit = Candidate::decode(&candidate).unwrap();
    let exit_tx = exit.identity().unwrap();
    let adopt = Candidate::decode(&private_bytes(&root.join("adopt.candidate"))).unwrap();
    let adopt_tx = adopt.identity().unwrap();
    let replay = VerifiedReplay::replay_until(
        component,
        helper,
        &root.join("engine-genesis.json"),
        &history(root),
        1,
        Instant::now() + Duration::from_secs(240),
    )
    .unwrap();
    let replayed = replay.ledger();
    assert_eq!(replayed.height(), 1);
    assert_eq!(replayed.applied().get(&adopt_tx).unwrap().0, 1);
    assert_eq!(
        replayed
            .committed_payments()
            .iter()
            .filter(|p| *p.payment().tx_id() == adopt_tx)
            .count(),
        1
    );
    assert!(!replayed.applied().contains_key(&exit_tx));
    assert!(
        exit.body
            .nullifiers
            .iter()
            .all(|nf| !replayed.spends().contains_key(&nf.bytes()))
    );
    let mut observations = Vec::new();
    for (slot, writer) in open(root, component).into_iter().enumerate() {
        let writer = Arc::new(writer);
        let before = writer.status().unwrap();
        let head = writer.committed_head().unwrap();
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(
            snapshot.height(),
            1,
            "only the authenticated original prefix is diagnosed"
        );
        assert_eq!(snapshot.state_hash(), replayed.state_hash());
        let pending_before = writer.pending_votes().unwrap();
        let pending_exit = pending_before
            .iter()
            .filter(|v| v.vote.tx == exit_tx)
            .collect::<Vec<_>>();
        assert_eq!(pending_exit.len(), 2);
        assert_eq!(
            pending_exit
                .iter()
                .filter(|v| v.vote.phase == Phase::Reserve)
                .count(),
            1
        );
        assert_eq!(
            pending_exit
                .iter()
                .filter(|v| v.vote.phase == Phase::Publish)
                .count(),
            1
        );
        let engine_index = public["engine_writer_indices"]
            .as_array()
            .unwrap()
            .iter()
            .position(|v| v.as_u64() == Some(slot as u64))
            .unwrap();
        let engine = root.join(format!("v{engine_index}/engine/config/genesis.json"));
        let rpc = network["nodes"][engine_index]["rpc"].as_str().unwrap();
        let live = Arc::new(
            ApplicationGenesis::load_authority_continuity(
                helper,
                &engine,
                rpc,
                Sha256::digest(fs::read(&engine).unwrap()).into(),
                id(&public["config_hash_hex"]),
                Arc::new(Artifacts::derive().unwrap()),
                &trust(&public),
            )
            .unwrap(),
        );
        let app = CecApplication::new_dpos_authority_continuity(writer.clone(), live, &engine, rpc)
            .unwrap();
        let info = app.info(RequestInfo::default());
        let query = app.query(RequestQuery {
            path: "/cec/state".into(),
            ..Default::default()
        });
        assert_eq!(info.last_block_height, 1);
        assert_eq!(query.code, 0);
        let time = snapshot.block_context().time.unwrap();
        let block = cec_ledger::BlockContext {
            height: 2,
            engine_hash: None,
            time: Some(time),
        };
        let crypto = NativeCrypto::new();
        let verify_payment = verdict(snapshot.verify_payment(&crypto, &candidate));
        let payment_admission = verdict(snapshot.verify_payment_admission(&crypto, &candidate));
        let checked_entry =
            verdict(snapshot.validate_checkpoint_entry_with_context(&crypto, block, &entry));
        let ordered_proposal = verdict(snapshot.validate_operational_native_controls(
            &crypto,
            block,
            &[entry.clone()],
        ));
        let unauthenticated_prepare =
            verdict(snapshot.prepare_with_context(&crypto, block, &[entry.clone()]));
        assert_eq!(
            unauthenticated_prepare["status"], "REFUSED",
            "advisory acceptance must not create a native checkpoint"
        );
        let proposed = tendermint_proto::google::protobuf::Timestamp {
            seconds: time.seconds,
            nanos: time.nanos as i32,
        };
        let check = app.check_tx(RequestCheckTx {
            tx: entry.clone().into(),
            ..Default::default()
        });
        let prepare = app.prepare_proposal(RequestPrepareProposal {
            height: 2,
            time: Some(proposed.clone()),
            max_tx_bytes: 2_097_152,
            txs: vec![entry.clone().into()],
            ..Default::default()
        });
        let process = app.process_proposal(RequestProcessProposal {
            height: 2,
            time: Some(proposed),
            hash: Sha256::digest(&entry).to_vec().into(),
            txs: vec![entry.clone().into()],
            ..Default::default()
        });
        let mut invalid = entry.clone();
        invalid.push(0);
        let malformed_check = app.check_tx(RequestCheckTx {
            tx: invalid.clone().into(),
            ..Default::default()
        });
        let malformed_prepare = app.prepare_proposal(RequestPrepareProposal {
            height: 2,
            time: Some(tendermint_proto::google::protobuf::Timestamp {
                seconds: time.seconds,
                nanos: time.nanos as i32,
            }),
            max_tx_bytes: 2_097_152,
            txs: vec![invalid.clone().into()],
            ..Default::default()
        });
        let malformed_process = app.process_proposal(RequestProcessProposal {
            height: 2,
            time: Some(tendermint_proto::google::protobuf::Timestamp {
                seconds: time.seconds,
                nanos: time.nanos as i32,
            }),
            hash: Sha256::digest(&invalid).to_vec().into(),
            txs: vec![invalid.into()],
            ..Default::default()
        });
        assert_ne!(malformed_check.code, 0);
        assert!(malformed_prepare.txs.is_empty());
        assert_eq!(
            malformed_process.status,
            response_process_proposal::ProposalStatus::Reject as i32
        );
        if after_fix {
            assert_eq!(ordered_proposal["status"], "PASS");
            assert_eq!(check.code, 0);
            assert_eq!(
                prepare.txs.iter().map(|v| v.as_ref()).collect::<Vec<_>>(),
                vec![entry.as_slice()]
            );
            assert_eq!(
                process.status,
                response_process_proposal::ProposalStatus::Accept as i32
            );
        }
        assert_eq!(writer.status().unwrap(), before);
        assert_eq!(writer.committed_head().unwrap(), head);
        assert_eq!(
            writer.snapshot().unwrap().state_hash(),
            snapshot.state_hash()
        );
        assert_eq!(writer.pending_votes().unwrap(), pending_before);
        assert_eq!(app.info(RequestInfo::default()), info);
        assert_eq!(
            app.query(RequestQuery {
                path: "/cec/state".into(),
                ..Default::default()
            }),
            query
        );
        observations.push(json!({"financial_slot":slot,"engine_index":engine_index,"height":1,"state_hash_hex":hex::encode(snapshot.state_hash()),
            "durable_sequence":before.durable_sequence,"reserve_count":before.reserve_count,"reserve_budget":before.reserve_budget,
            "pending_original_exit_reserve":1,"pending_original_exit_publish":1,"no_exit_effect":true,
            "verify_payment":verify_payment,"payment_admission":payment_admission,"checked_entry":checked_entry,"ordered_proposal":ordered_proposal,
            "unauthenticated_prepare":unauthenticated_prepare,
            "check_tx_code":check.code,"prepare_selected":prepare.txs.len(),"process_status":process.status,
            "malformed_framing_check_tx_code":malformed_check.code,"malformed_framing_prepare_selected":malformed_prepare.txs.len(),
            "malformed_framing_process_status":malformed_process.status,
            "proposed_height":2,"proposed_seconds":time.seconds,"proposed_nanos":time.nanos,
            "state_head_sequence_counters_and_pending_votes_unchanged":true}));
    }
    save(
        output,
        &json!({"schema":"cec-b05-stopped-exit-diagnosis-v1","status":if after_fix {"PASS_STOPPED_ORIGINAL_EXIT_ADMISSION_AFTER_FIX"} else {"OBSERVED_ORIGINAL_FAILED_PREFIX"},
        "original_negative_sha256":if after_fix {Some(hex::encode(Sha256::digest(fs::read(root.join("exit-diagnosis.json")).unwrap())))} else {None},
        "signed_prefix_height":1,"adopt_once":true,"exit_pending_not_applied":true,"history":history(root),
        "candidate_sha256":hex::encode(Sha256::digest(candidate)),"entry_sha256":hex::encode(Sha256::digest(entry)),
        "writers":observations,"no_rpc_contact_services_new_proof_signature_or_financial_action":true,
        "follow_on_authentication":"NOT_RUN_NO_SIGNED_H2_SELECTED","native_relaunch":"FORBIDDEN_ALLOWANCE_CONSUMED"}),
    );
}
// F2 is an observation of the retained original H1, not a repeated handler
// campaign. The F1 handler receipt owns proposal checks; this check owns actual
// current writer replay, certificates, pending duties and all four live-context
// non-serving constructors. No financial or native signing method is called.
fn retained_readiness(root: &Path, helper: &Path, component: &ApplicationGenesis) {
    use crate::{NativeApplication, application::CecApplication, native_messages::*};
    assert_ne!(output(root), root);
    assert!(root.parent().unwrap().join("native-use.json").is_file());
    assert_eq!(read(root.join("result.json"))["status"], "FAIL");
    let public = read(root.join("public.json"));
    let network = read(root.join("network.json"));
    let candidate = private_bytes(&root.join("exit.candidate"));
    let entry = private_bytes(&root.join("exit.entry"));
    let candidate_hash = hex::encode(Sha256::digest(&candidate));
    let entry_hash = hex::encode(Sha256::digest(&entry));
    assert_eq!(
        candidate_hash,
        "77d0522ecf14b40005154caa2e7ecffda3a7b3a67f4a111706c617551de713d5"
    );
    assert_eq!(
        entry_hash,
        "d7266cec554973e9c06adccc0faf6dad5553400aa7e372aca1cf5bea71eee40a"
    );
    let certification = read(root.join("exit-certification.json"));
    assert_eq!(certification["candidate_sha256"], candidate_hash);
    assert_eq!(certification["entry_sha256"], entry_hash);
    assert_eq!(certification["height"], 1);
    assert_eq!(certification["reserve_publish_verified"], true);
    let exit = Candidate::decode(&candidate).unwrap();
    let exit_tx = exit.identity().unwrap();
    assert_eq!(certification["tx_hex"], hex::encode(exit_tx));
    let adopt = Candidate::decode(&private_bytes(&root.join("adopt.candidate"))).unwrap();
    let adopt_tx = adopt.identity().unwrap();
    let replay = VerifiedReplay::replay_until(
        component,
        helper,
        &root.join("engine-genesis.json"),
        &history(root),
        1,
        Instant::now() + Duration::from_secs(240),
    )
    .unwrap();
    let replayed = replay.ledger();
    assert_eq!(
        hex::encode(replayed.state_hash()),
        "3e718cf9694d5cc0f03519be9881cd91899303e87301dc5cac7404b0d4e1de8c"
    );
    assert_eq!(
        replayed
            .committed_payments()
            .iter()
            .filter(|p| *p.payment().tx_id() == adopt_tx)
            .count(),
        1
    );
    assert!(!replayed.applied().contains_key(&exit_tx));
    assert!(
        exit.body
            .nullifiers
            .iter()
            .all(|nf| !replayed.spends().contains_key(&nf.bytes()))
    );
    let roster = replayed.cec_roster_at(2).unwrap();
    let mut reader = cec_core::wire::Reader::new(&entry, 64 * 1024 * 1024).unwrap();
    let receipt = Receipt::decode_selected(
        reader.bytes(64 * 1024 * 1024).unwrap(),
        &replayed.context(),
        &roster,
        64 * 1024 * 1024,
        ReceiptProfile::Nam,
    )
    .unwrap();
    reader.finish().unwrap();
    assert_eq!(receipt.payment, candidate);
    let capture = root.join("captures/f1-failure-final");
    let mut observations = vec![];
    for slot in 0..4 {
        let engine_index = public["engine_writer_indices"]
            .as_array()
            .unwrap()
            .iter()
            .position(|v| v.as_u64() == Some(slot as u64))
            .unwrap();
        let engine = root.join(format!("v{engine_index}/engine/config/genesis.json"));
        let engine_hash = Sha256::digest(fs::read(&engine).unwrap());
        assert_eq!(
            engine_hash,
            Sha256::digest(fs::read(root.join("engine-genesis.json")).unwrap())
        );
        let rpc = network["nodes"][engine_index]["rpc"].as_str().unwrap();
        let live = Arc::new(
            ApplicationGenesis::load_authority_continuity(
                helper,
                &engine,
                rpc,
                engine_hash.into(),
                id(&public["config_hash_hex"]),
                Arc::new(Artifacts::derive().unwrap()),
                &trust(&public),
            )
            .unwrap(),
        );
        let per_slot_history = capture.join(format!("v{engine_index}"));
        assert_eq!(per_slot_history.canonicalize().unwrap(), per_slot_history);
        assert!(!live.ledger().evidence_history_matches(&per_slot_history));
        let opening = live
            .ledger()
            .replay_history_verifier(&per_slot_history)
            .unwrap();
        let writer = Arc::new(
            DurableWriter::open_nam_with_limits_and_replay_history(
                config(root, slot),
                live.ledger().clone(),
                limits(),
                &opening,
            )
            .unwrap(),
        );
        let before = writer.status().unwrap();
        let head = writer.committed_head().unwrap();
        let snapshot = writer.snapshot().unwrap();
        assert_eq!(head.height, 1);
        assert_eq!(snapshot.state_hash(), replayed.state_hash());
        assert_eq!(before.durable_sequence, 11);
        assert_eq!(before.reserve_count, 2);
        assert!(!before.signing_halted);
        assert!(
            !snapshot.evidence_history_matches(&per_slot_history),
            "opening history must not replace the live operation source"
        );
        let pending = writer.pending_votes().unwrap();
        let exit_pending = pending
            .iter()
            .filter(|v| v.vote.tx == exit_tx)
            .collect::<Vec<_>>();
        assert_eq!(exit_pending.len(), 2);
        assert_eq!(
            exit_pending
                .iter()
                .filter(|v| v.vote.phase == Phase::Reserve)
                .count(),
            1
        );
        assert_eq!(
            exit_pending
                .iter()
                .filter(|v| v.vote.phase == Phase::Publish)
                .count(),
            1
        );
        let app = CecApplication::new_dpos_authority_continuity(writer.clone(), live, &engine, rpc)
            .unwrap();
        let info = app.info(RequestInfo::default());
        let query = app.query(RequestQuery {
            path: "/cec/state".into(),
            ..Default::default()
        });
        assert_eq!(info.last_block_height, 1);
        assert_eq!(
            info.last_block_app_hash.as_ref(),
            &snapshot.state_hash()[..]
        );
        assert_eq!(query.code, 0);
        assert_eq!(app.info(RequestInfo::default()), info);
        assert_eq!(writer.status().unwrap(), before);
        assert_eq!(writer.committed_head().unwrap(), head);
        assert_eq!(writer.pending_votes().unwrap(), pending);
        observations.push(json!({"financial_slot":slot,"engine_index":engine_index,"height":1,
            "state_hash_hex":hex::encode(snapshot.state_hash()),"durable_sequence":before.durable_sequence,
            "reserve_count":before.reserve_count,"pending_original_exit_reserve":1,"pending_original_exit_publish":1,
            "history":per_slot_history,"ordinary_constructor_info_query":"PASS",
            "live_rpc_with_bounded_opening_history":true,"state_and_duties_unchanged":true}));
    }
    save(
        phase_output(root, "retained-readiness.json"),
        &json!({
        "schema":"cec-b05-f2-retained-readiness-v1","status":"PASS_RETAINED_H1_READY",
        "root":root,"history":history(root),"candidate_sha256":candidate_hash,"entry_sha256":entry_hash,
        "adopt_once":true,"exit_absent_unspent":true,"reserve_publish_certificate_verified":true,
        "writers":observations,"no_services_proofs_signatures_or_financial_effects":true,
        "signed_H1_authenticates":"S0","local_replayed_S1_compared":true,
        "follow_on_S1_authentication":"NOT_RUN_NO_SIGNED_H2"}),
    );
}
#[test]
#[ignore = "authorized B05 native phase; exact retained root; never starts services"]
fn native_phase() {
    let checkout = Path::new(env!("CARGO_MANIFEST_DIR"))
        .parent()
        .unwrap()
        .parent()
        .unwrap();
    let root = PathBuf::from(std::env::var_os("CEC_B05_ROOT").unwrap());
    assert_eq!(
        root,
        checkout
            .join(".local/dpos-b05/native-01")
            .canonicalize()
            .unwrap()
    );
    let phase = std::env::var("CEC_B05_PHASE").unwrap();
    let out = output(&root);
    if out != root {
        assert!(
            matches!(
                phase.as_str(),
                "f2-readiness"
                    | "anchor"
                    | "replay"
                    | "cuts"
                    | "certify-rotate"
                    | "prepare-realize"
                    | "certify-realize"
            ),
            "F2 cannot repeat fresh preparation, Adopt or Exit certification"
        );
    }
    if phase == "init" {
        initialize(&root);
        return;
    }
    let helper = PathBuf::from(std::env::var_os("CEC_B05_HELPER").unwrap());
    let stopped = matches!(phase.as_str(), "anchor" | "replay" | "f2-readiness");
    let genesis = load(&root, &helper, stopped);
    if phase == "f2-readiness" {
        retained_readiness(&root, &helper, &genesis);
        return;
    }
    if phase == "diagnose-exit" || phase == "diagnose-exit-after-fix" {
        diagnose_exit(&root, &helper, &genesis, phase == "diagnose-exit-after-fix");
        return;
    }
    if phase == "anchor" || phase == "replay" {
        let selection = read(out.join(if phase == "anchor" {
            "anchor-request.json"
        } else {
            "selection.json"
        }));
        let height = selection[if phase == "anchor" {
            "height"
        } else {
            "final_height"
        }]
        .as_u64()
        .unwrap();
        let deadline = Instant::now() + Duration::from_secs(240);
        let replay = VerifiedReplay::replay_until(
            &genesis,
            &helper,
            &root.join("engine-genesis.json"),
            &history(&root),
            height,
            deadline,
        )
        .unwrap();
        let ledger = replay.ledger();
        let writers = open(&root, &genesis);
        let public = read(root.join("public.json"));
        let dormant_slot = public["offender_financial_slot"].as_u64().unwrap() as usize;
        let mut writer_observations = vec![];
        for (index, writer) in writers.iter().enumerate() {
            let sequence = writer.status().unwrap().durable_sequence;
            let snapshot = writer.snapshot().unwrap();
            let financial = writer.financial_handover_status().unwrap();
            if phase == "replay" && index == dormant_slot {
                let r = selection["evidence_R"].as_u64().unwrap();
                assert_eq!(
                    snapshot.height(),
                    r,
                    "excluded custody retains its original stopped head"
                );
                assert!(writer.checkpoint_record(height).unwrap().is_none());
            } else {
                let record = writer.checkpoint_record(height).unwrap().unwrap();
                assert!(record.committed);
                assert_eq!(record.state_hash, ledger.state_hash());
            }
            assert_eq!(sequence, writer.status().unwrap().durable_sequence);
            writer_observations.push(json!({"index":index,"actual_height":snapshot.height(),
                "actual_state_hash":hex::encode(snapshot.state_hash()),
                "named_F_checkpoint":phase!="replay"||index!=dormant_slot,
                "dormant_retained_custody":phase=="replay"&&index==dormant_slot,
                "financial_ready":financial.ready,"sealed":financial.sealed,
                "installed":financial.installed.map(hex::encode),
                "durable_sequence":sequence,"nonvoting":true,"no_sync_or_new_effect":true}));
        }
        if phase == "anchor" {
            save(
                out.join(format!("anchor-{height}.json")),
                &json!({"height":height,
                "state_hash_hex":hex::encode(ledger.state_hash()),"nonvoting":true}),
            );
            return;
        }
        let follow = replay
            .verify_follow_on_until(
                &genesis,
                &helper,
                &root.join("engine-genesis.json"),
                &history(&root),
                deadline,
            )
            .unwrap();
        assert_eq!(follow.height, height + 1);
        let pool = id(&public["pool_hex"]);
        let state = ledger.staking().unwrap();
        let event = state.serious_event(pool).unwrap();
        assert_eq!(state.serious_events().len(), 1);
        assert_eq!(
            event.finalized_height,
            selection["evidence_R"].as_u64().unwrap()
        );
        assert_eq!(event.historical_consensus, id(&public["predecessor_hex"]));
        assert!(state.consensus_key_tombstoned(id(&public["predecessor_hex"])));
        assert!(state.consensus_key_tombstoned(id(&public["successor_hex"])));
        assert!(state.is_tombstoned(pool));
        assert!(
            !state
                .authority_at(height)
                .unwrap()
                .iter()
                .any(|p| p.pool == pool)
        );
        let rotations = state.consensus_history(pool).unwrap();
        assert_eq!(rotations.len(), 1);
        assert_eq!(rotations[0].0, id(&public["predecessor_hex"]));
        assert_eq!(rotations[0].1, id(&public["successor_hex"]));
        assert!(rotations[0].4 < event.finalized_height);
        assert!(
            state
                .authority_at(event.finalized_height + 1)
                .unwrap()
                .iter()
                .any(|p| p.pool == pool && p.consensus == id(&public["successor_hex"]))
        );
        assert!(
            !state
                .authority_at(event.finalized_height + 2)
                .unwrap()
                .iter()
                .any(|p| p.pool == pool)
        );
        let verdict = state
            .evidence_verdicts()
            .iter()
            .find(|row| row.verdict.identity == event.evidence)
            .unwrap();
        assert_eq!(
            verdict.verdict.disposition,
            EvidenceDisposition::VerifiedTimely
        );
        assert_eq!(verdict.verdict.offenders.len(), 1);
        let offender = &verdict.verdict.offenders[0];
        let historical = state.authority_at(offender.attribution_height).unwrap();
        assert!(historical.iter().any(|p| p.pool == pool
            && p.consensus == offender.consensus
            && p.power == offender.power));
        let mut operations = vec![];
        for stem in ["adopt", "exit", "rotate", "realize"] {
            let candidate =
                Candidate::decode(&fs::read(root.join(format!("{stem}.candidate"))).unwrap())
                    .unwrap();
            let tx = candidate.identity().unwrap();
            let position = ledger.applied().get(&tx).unwrap();
            assert_eq!(
                ledger
                    .committed_payments()
                    .iter()
                    .filter(|p| *p.payment().tx_id() == tx)
                    .count(),
                1
            );
            for nf in &candidate.body.nullifiers {
                assert_eq!(ledger.spends().get(&nf.bytes()), Some(&tx));
            }
            operations.push(json!({"operation":stem,"height":position.0,"index":position.1,"fee":candidate.body.fee,"once":true}));
        }
        let result = state.result(id(&public["exit_request_hex"])).unwrap();
        let boundary = read(phase_output(&root, "owner-boundary.json"));
        assert_eq!(
            boundary["immutable_result_hex"],
            hex::encode(result.identity().unwrap())
        );
        assert_eq!(boundary["exit_E"], result.effective_height);
        assert_eq!(boundary["exit_E_seconds"], result.effective_seconds);
        assert_eq!(boundary["exit_E_nanos"], result.effective_nanos);
        assert_eq!(boundary["liability_deadline"], result.liability_deadline);
        assert_eq!(
            boundary["maturity_seconds"],
            result.metadata.maturity_seconds.to_string()
        );
        assert!(result.effective_height < event.finalized_height);
        assert_eq!(verdict.verdict.reference_height, 1);
        assert_eq!(offender.consensus, id(&public["predecessor_hex"]));
        for other in state.pool_ids().into_iter().filter(|other| *other != pool) {
            assert!(state.monetary_assessment(other).is_none());
            assert!(state.serious_event(other).is_none());
        }
        let realized = Claim::decode(&fs::read(root.join("realized.claim")).unwrap()).unwrap();
        assert!(state.closure_metadata(&realized.metadata).is_err());
        assert!(state.redeemed_metadata(&realized.metadata).is_err());
        assert!(state.locked_treasury() > dpos::Units::ZERO);
        let assessment = state.monetary_assessment(pool).unwrap();
        assert_eq!(
            assessment.collected.checked_add(assessment.debt).unwrap(),
            assessment.nominal
        );
        assert_eq!(assessment.collected, state.locked_treasury());
        let owned = state.owned_assets(&realized.metadata).unwrap();
        assert!(u128::from(owned.get()) < realized.metadata.units.get());
        for h in 1..=height {
            assert_eq!(state.funding_record(h).unwrap().fee_atoms, 0);
        }
        save(
            out.join("replay.json"),
            &json!({"status":"PASS_SIGNED_NATIVE_OWNER_REPLAY","F":height,"follow_height":follow.height,
            "state_hash_hex":hex::encode(ledger.state_hash()),"operations":operations,"first_event_count":1,
            "old_and_new_keys_tombstoned":true,"premature_payout_refused":true,
            "evidence_identity_hex":hex::encode(event.evidence),
            "evidence_R":event.finalized_height,"rotation_E":rotations[0].4,"removal_E":event.finalized_height+2,
            "exit_E":result.effective_height,"exit_E_seconds":result.effective_seconds,"exit_E_nanos":result.effective_nanos,
            "exit_result_hex":hex::encode(result.identity().unwrap()),"liability_deadline":result.liability_deadline,
            "maturity_seconds":result.metadata.maturity_seconds.to_string(),"unrelated_pools_uncharged":true,
            "offense_height":verdict.verdict.reference_height,"offense_seconds":verdict.verdict.reference_seconds,
            "offense_nanos":verdict.verdict.reference_nanos,"historical_offender_power":offender.power,
            "historical_attribution_height":offender.attribution_height,
            "assessment":{"basis_Q":assessment.basis.get().to_string(),"nominal_Q":assessment.nominal.get().to_string(),
                "collected_Q":assessment.collected.get().to_string(),"debt_Q":assessment.debt.get().to_string(),"debt_is_not_cash":true},
            "realized_owned_exit_Q":owned.get().to_string(),"writers":writer_observations,
            "accounting":accounting(ledger,genesis.ledger())}),
        );
        return;
    }
    let mut writers = if phase == "preflight" {
        for i in 0..4 {
            assert!(
                !config(&root, i).database.exists(),
                "preflight never resets an existing database"
            );
        }
        (0..4)
            .map(|i| {
                DurableWriter::create_nam_with_limits(
                    config(&root, i),
                    ProvisionedIdentity::open_unbound(&config(&root, i).identity).unwrap(),
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>()
    } else {
        open(&root, &genesis)
    };
    match phase.as_str() {
        "preflight" => {
            assert_eq!(writers[0].snapshot().unwrap().height(), 0);
            certify(&root, &writers, "adopt");
            handler_preflight(&root, &helper, Arc::new(writers.remove(0)));
            save(
                root.join("preflight.json"),
                &json!({"status":"PASS","epoch_blocks":5,"block_interval_ms":12000,
                "stopped_component_verifier":true,"reopen_history_bound":true,"adopt_certified":true}),
            );
        }
        "certify-adopt" => certify(&root, &writers, "adopt"),
        "certify-exit" => certify(&root, &writers, "exit"),
        "certify-rotate" => certify(&root, &writers, "rotate"),
        "certify-realize" => certify(&root, &writers, "realize"),
        "cuts" => cuts(&root, &writers),
        "prepare-realize" => prepare_realize(&root, &writers[1].snapshot().unwrap()),
        _ => panic!("unsupported B05 phase"),
    }
}
