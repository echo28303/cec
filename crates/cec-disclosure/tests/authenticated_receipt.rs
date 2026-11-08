//! One current monetary proof and three offline signed native blocks. No owner
//! wallet, network service or DPoS state is used. Run explicitly with the pinned
//! observer and the test-only Go fixture binary; see the maintained contract.
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_disclosure::{SelectedOutputDisclosureV1, check_candidate, verify_receipt};
use cec_ledger::{BlockContext, InitializationTrust, Ledger};
use cec_nam::{
    Id,
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis, Trust},
    note::{self, FieldBytes, NATIVE, Opening},
    operation::Candidate,
    proof::{Artifacts, NoteTree, Prover, SpendWitness, TransferKind},
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::Arc,
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};

fn field(n: u64) -> FieldBytes {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(b).unwrap()
}
fn owner(n: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(field(n).field()).unwrap())
}
fn signing_key() -> SigningKey {
    let mut seed = [0; 32];
    fs::File::open("/dev/urandom")
        .unwrap()
        .read_exact(&mut seed)
        .unwrap();
    let key = SigningKey::from_bytes(&seed);
    seed.fill(0);
    key
}
fn id(v: &str) -> Id {
    hex::decode(v).unwrap().try_into().unwrap()
}
fn sha(bytes: &[u8]) -> Id {
    Sha256::digest(bytes).into()
}
fn write(path: &Path, bytes: &[u8]) {
    let temporary = path.with_extension("pending");
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&temporary)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    fs::rename(temporary, path).unwrap();
}
struct Builder(Child);
impl Drop for Builder {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}
fn wait(path: &Path, builder: &mut Builder) -> Value {
    let deadline = Instant::now() + Duration::from_secs(60);
    loop {
        if path.exists() {
            return serde_json::from_slice(&fs::read(path).unwrap()).unwrap();
        }
        assert!(
            builder.0.try_wait().unwrap().is_none(),
            "fixture builder exited before handoff"
        );
        assert!(Instant::now() < deadline, "fixture handoff deadline");
        std::thread::sleep(Duration::from_millis(25));
    }
}
fn entry(ledger: &Ledger, candidate: &[u8], keys: &[SigningKey]) -> Vec<u8> {
    let tx = Candidate::decode(candidate).unwrap().identity().unwrap();
    let certificate = |phase| {
        let votes = keys
            .iter()
            .take(3)
            .enumerate()
            .map(|(i, key)| Vote {
                phase,
                tx,
                signer: u32::try_from(i).unwrap(),
                signature: key.sign(&ledger.context().statement(phase, tx)).to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    };
    let receipt = Receipt::encode_selected(
        candidate,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn load(
    helper: &Path,
    engine: &Path,
    artifacts: Arc<Artifacts>,
    ledger: &Ledger,
    trust: &InitializationTrust,
) -> ApplicationGenesis {
    ApplicationGenesis::load_nam(
        helper,
        engine,
        sha(&fs::read(engine).unwrap()),
        ledger.context().config,
        artifacts,
        trust,
    )
    .unwrap()
}
fn replay(
    expected: &ApplicationGenesis,
    helper: &Path,
    engine: &Path,
    blocks: &Path,
    height: u64,
) -> VerifiedReplay {
    VerifiedReplay::replay_until(
        expected,
        helper,
        engine,
        blocks,
        height,
        Instant::now() + Duration::from_secs(120),
    )
    .unwrap()
}

#[test]
#[ignore = "one genuine NAM proof and signed production replay; needs CEC_VIEW_NATIVE_FIXTURE and CEC_VIEW_OBSERVER"]
fn genuine_receipt_and_relevant_refusals() {
    let helper =
        PathBuf::from(std::env::var_os("CEC_VIEW_OBSERVER").expect("pinned observer path"));
    let native_fixture =
        PathBuf::from(std::env::var_os("CEC_VIEW_NATIVE_FIXTURE").expect("Go test fixture binary"));
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/view-s02");
    fs::create_dir_all(&root).unwrap();
    let root = root.canonicalize().unwrap();
    let directory = root.join(format!(
        "run-{}-{}",
        std::process::id(),
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .unwrap();
    println!("private fixture retained at {}", directory.display());

    // Finish all identity-bound dependency edits before deriving these artifacts.
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let policy = ResourcePolicy {
        weights: ResourceUsage::from_terms([1; 7]),
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let bootstrap = Bootstrap {
        network: [91; 32],
        native_precision: 0,
        admission_key: signing_key().verifying_key().to_bytes(),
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
    let allocations = supply::encode_allocations(&[
        Allocation {
            asset: NATIVE,
            ordinal: 0,
            amount: 1000,
            owner: owner(11),
        },
        Allocation {
            asset: NATIVE,
            ordinal: 1,
            amount: u64::try_from(supply::GENESIS_CEC).unwrap() - 1000,
            owner: owner(22),
        },
    ])
    .unwrap();
    let genesis_bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let genesis_trust = Trust {
        artifact: genesis::artifact_identity(&genesis_bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let genesis = Genesis::authenticate(&genesis_bytes, &genesis_trust).unwrap();
    let outputs = [
        Opening::new(NATIVE, 100, owner(33)).unwrap(),
        Opening::new(NATIVE, 893, owner(11)).unwrap(),
    ];
    let tree = NoteTree::new(genesis.commitments()).unwrap();
    let witness = SpendWitness::new(
        genesis.opening(0).unwrap(),
        field(11).field(),
        tree.membership(0).unwrap(),
    )
    .unwrap();
    let bytes = Prover::new(artifacts.clone())
        .unwrap()
        .build(
            genesis.context(),
            TransferKind::Payment,
            vec![witness],
            &outputs,
            7,
        )
        .unwrap();
    let tx = Candidate::decode(&bytes).unwrap().identity().unwrap();
    let disclosure = SelectedOutputDisclosureV1 {
        context: genesis.context().clone(),
        transaction: tx,
        output_index: 1,
        opening: outputs[1].clone(),
    };
    let record = disclosure.encode().unwrap();

    let log = fs::OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(directory.join("native-builder.log"))
        .unwrap();
    let mut builder = Builder(
        Command::new(native_fixture)
            .args([
                "-test.run",
                "^TestViewReceiptSignedFixture$",
                "-test.timeout",
                "600s",
            ])
            .env("CEC_VIEW_FIXTURE_DIRECTORY", &directory)
            .stdout(Stdio::from(log.try_clone().unwrap()))
            .stderr(Stdio::from(log))
            .spawn()
            .unwrap(),
    );
    let native_roster = wait(&directory.join("native-roster.json"), &mut builder);
    let keys = (0..4).map(|_| signing_key()).collect::<Vec<_>>();
    let roster = native_roster["public_keys_hex"].as_array().unwrap().iter().enumerate().map(|(i, native_key)| json!({
        "cec_public_key_hex": hex::encode(keys[i].verifying_key().to_bytes()), "comet_public_key_hex": native_key,
        "transport_peer_id": Keypair::generate_ed25519().public().to_peer_id().to_string(),
    })).collect::<Vec<_>>();
    let descriptor = cj::encode(&json!({
        "schema_version": "cec-network-nam-v1", "genesis_artifact": hex::encode(genesis_trust.artifact), "profile_id": hex::encode(artifacts.identity()), "roster": roster,
        "consensus_limits": {"max_transaction_bytes": cec_nam::operation::MAX_CANDIDATE, "max_frame_bytes": 131072, "max_checkpoint_bytes": 1048576, "max_checkpoint_transactions": 64},
        "resource_policy": {"weights": policy.weights.terms(), "max_public_bytes": policy.max_public_bytes, "max_work": policy.max_work.to_string()},
    })).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let crypto = NativeCrypto::new();
    let mut ledger = Ledger::initialize_nam(
        &crypto,
        artifacts.clone(),
        &descriptor,
        &genesis_bytes,
        &trust,
    )
    .unwrap();
    let initial = ledger.clone();
    let app = EngineAppState {
        network_descriptor: descriptor.clone(),
        nam_genesis: genesis_bytes.clone(),
        config_hash: ledger.context().config,
    };
    write(&directory.join("app-state.json"), &app.encode().unwrap());
    write(&directory.join("fixture.json"), &serde_json::to_vec(&json!({"chain_id": ledger.chain_id(), "genesis_app_hash_hex": hex::encode(ledger.state_hash())})).unwrap());
    let payment_entry = entry(&ledger, &bytes, &keys);
    let mut schedule = Vec::new();
    let mut states = Vec::new();
    let mut native_ids = Vec::new();
    for height in 1..=3u64 {
        let entries = if height == 2 {
            vec![payment_entry.clone()]
        } else {
            vec![]
        };
        schedule.push(json!({"schema": "cec-llwr-signed-schedule-row-v1", "height":height,
            "header_app_hash_hex":hex::encode(ledger.state_hash()), "post_app_hash_hex":hex::encode([0;32]), "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>()}));
        let mut rows = vec![];
        for row in &schedule {
            serde_json::to_writer(&mut rows, row).unwrap();
            rows.push(b'\n');
        }
        write(&directory.join(format!("schedule-{height}.jsonl")), &rows);
        let stage = wait(
            &directory.join(format!("stage-{height}.json")),
            &mut builder,
        );
        // Prefix rebuilding must preserve the exact signed predecessor bytes.
        for prior in 1..height {
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{prior}.json");
                let old = directory.join(format!("blocks-{}", height - 1)).join(&name);
                let new = directory.join(format!("blocks-{height}")).join(&name);
                assert!(
                    fs::read(old).unwrap() == fs::read(new).unwrap(),
                    "signed prefix changed"
                );
            }
        }
        let native_id = id(stage["final_block_hash_hex"].as_str().unwrap());
        let prepared = ledger
            .prepare_with_context(
                &crypto,
                BlockContext {
                    height,
                    time: None,
                    engine_hash: Some(native_id),
                },
                &entries,
            )
            .unwrap();
        ledger.activate(&prepared).unwrap();
        schedule.last_mut().unwrap()["post_app_hash_hex"] = json!(hex::encode(ledger.state_hash()));
        states.push(ledger.state_hash());
        native_ids.push(native_id);
    }
    // Publish the complete evaluator-derived schedule, including post-R state.
    // Staged prefixes used an unclaimed terminal placeholder until H was built.
    let mut completed_schedule = vec![];
    for row in &schedule {
        serde_json::to_writer(&mut completed_schedule, row).unwrap();
        completed_schedule.push(b'\n');
    }
    write(
        &directory.join("completed-schedule.jsonl"),
        &completed_schedule,
    );
    assert!(
        builder.0.wait().unwrap().success(),
        "signed fixture construction"
    );
    let engine = directory.join("engine-genesis.json");
    let blocks = directory.join("blocks-3");
    // Pins originate with this independent fixture builder, never the disclosure.
    let expected = load(&helper, &engine, artifacts.clone(), &initial, &trust);
    let full = replay(&expected, &helper, &engine, &blocks, 3);
    assert!(
        full.work().proof_checks > 0,
        "production replay checked the monetary proof"
    );
    assert_eq!(full.ledger().collected_fees(), 7);
    assert_eq!(full.ledger().spends().len(), 1);
    assert_eq!(full.ledger().tree_size(), 4);
    assert_eq!(full.ledger().applied().get(&tx), Some(&(2, 0)));
    assert_eq!(full.ledger().state_hash(), states[2]);
    let receipt = verify_receipt(&record, &full, &expected).unwrap();
    assert_eq!(receipt.disclosure().transaction, tx);
    assert_eq!(receipt.disclosure().output_index, 1);
    assert!(receipt.disclosure().opening == outputs[1]);
    assert_eq!(
        receipt.commitment(),
        outputs[1].commitment().unwrap().bytes()
    );
    assert_eq!(
        (
            receipt.committed_height(),
            receipt.transaction_index(),
            receipt.position()
        ),
        (2, 0, 3)
    );
    assert_eq!((receipt.cut_height(), receipt.anchor_height()), (2, 3));
    assert_eq!(receipt.cut_state_hash(), states[1]);
    assert_ne!(receipt.cut_state_hash(), full.ledger().state_hash());
    assert_eq!(receipt.included_block_hash(), native_ids[1]);
    assert_eq!(receipt.anchor_block_hash(), native_ids[2]);
    assert_eq!(receipt.engine_genesis_sha256(), expected.engine_sha256());
    assert_eq!(receipt.context(), initial.context());

    let short = replay(&expected, &helper, &engine, &blocks, 2);
    assert_eq!(
        verify_receipt(&record, &short, &expected).err(),
        Some(cec_disclosure::ReceiptError::SuccessorRequired)
    );
    let first = replay(&expected, &helper, &engine, &blocks, 1);
    assert_eq!(
        verify_receipt(&record, &first, &expected).err(),
        Some(cec_disclosure::ReceiptError::SuccessorRequired)
    );
    let mut changed = disclosure.clone();
    changed.output_index = 0;
    assert!(verify_receipt(&changed.encode().unwrap(), &full, &expected).is_err());
    changed = disclosure.clone();
    changed.opening.amount += 1;
    assert!(verify_receipt(&changed.encode().unwrap(), &full, &expected).is_err());
    // A fabricated but coherent pair still passes S01; it cannot appoint history.
    let mut fabricated = Candidate::decode(&bytes).unwrap();
    fabricated.proof = b"opaque fabricated S01 proof".to_vec();
    let mut fake_disclosure = disclosure.clone();
    fake_disclosure.transaction = fabricated.identity().unwrap();
    let fake_record = fake_disclosure.encode().unwrap();
    assert!(
        check_candidate(
            &fake_record,
            &fabricated.encode().unwrap(),
            genesis.context()
        )
        .is_ok()
    );
    assert_eq!(
        verify_receipt(&fake_record, &full, &expected).err(),
        Some(cec_disclosure::ReceiptError::MissingTransaction)
    );

    // A second production-loaded expectation selects a different descriptor.
    let mut altered_descriptor: Value = serde_json::from_slice(&descriptor).unwrap();
    altered_descriptor["consensus_limits"]["max_checkpoint_transactions"] = json!(63);
    let altered_descriptor = cj::encode(&altered_descriptor).unwrap();
    let altered_trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&altered_descriptor),
    };
    let alternate = Ledger::initialize_nam(
        &crypto,
        artifacts.clone(),
        &altered_descriptor,
        &genesis_bytes,
        &altered_trust,
    )
    .unwrap();
    let altered_app = EngineAppState {
        network_descriptor: altered_descriptor,
        nam_genesis: genesis_bytes,
        config_hash: alternate.context().config,
    };
    let mut engine_value: Value = serde_json::from_slice(&fs::read(&engine).unwrap()).unwrap();
    engine_value["chain_id"] = json!(alternate.chain_id());
    engine_value["app_state"] = serde_json::from_slice(&altered_app.encode().unwrap()).unwrap();
    engine_value["app_hash"] = json!(hex::encode(alternate.state_hash()));
    let alternate_engine = directory.join("alternate-engine-genesis.json");
    write(
        &alternate_engine,
        &serde_json::to_vec(&engine_value).unwrap(),
    );
    let alternate_expected = load(
        &helper,
        &alternate_engine,
        artifacts.clone(),
        &alternate,
        &altered_trust,
    );
    assert_eq!(
        verify_receipt(&record, &full, &alternate_expected).err(),
        Some(cec_disclosure::ReceiptError::HistoryMismatch)
    );

    // Preserve the good fixture. Corrupt a copied signed commit and require
    // production replay authentication to refuse before any receipt is possible.
    let tampered = directory.join("tampered-blocks");
    fs::DirBuilder::new().mode(0o700).create(&tampered).unwrap();
    for file in fs::read_dir(&blocks).unwrap() {
        let file = file.unwrap();
        fs::copy(file.path(), tampered.join(file.file_name())).unwrap();
    }
    let commit = tampered.join("commit-3.json");
    let mut value: Value = serde_json::from_slice(&fs::read(&commit).unwrap()).unwrap();
    let signature =
        value["result"]["signed_header"]["commit"]["signatures"][0]["signature"].as_str();
    // Native files are ResultCommit bodies, without a JSON-RPC envelope.
    let slot = if signature.is_some() {
        &mut value["result"]["signed_header"]["commit"]["signatures"][0]["signature"]
    } else {
        &mut value["signed_header"]["commit"]["signatures"][0]["signature"]
    };
    let mut signature = slot.as_str().unwrap().as_bytes().to_vec();
    signature[0] = if signature[0] == b'A' { b'B' } else { b'A' };
    *slot = json!(String::from_utf8(signature).unwrap());
    fs::write(&commit, serde_json::to_vec(&value).unwrap()).unwrap();
    assert!(
        VerifiedReplay::replay_until(
            &expected,
            &helper,
            &engine,
            &tampered,
            3,
            Instant::now() + Duration::from_secs(120)
        )
        .is_err()
    );
    let public = json!({"status":"PASS", "fixture":"fresh offline synthetic signed history", "h":2,"F":2,"R":3,"position":3,
        "proof_profile":hex::encode(artifacts.identity()),"proof_source":hex::encode(artifacts.source_identity()),
        "cargo_lock_sha256":hex::encode(sha(include_bytes!("../../../Cargo.lock"))), "engine_genesis_sha256":hex::encode(expected.engine_sha256()),
        "descriptor_sha256":hex::encode(trust.descriptor), "genesis_artifact":hex::encode(genesis_trust.artifact),
        "observer_sha256":hex::encode(sha(&fs::read(&helper).unwrap())), "cut_state_hash":hex::encode(states[1]), "anchor_hash":hex::encode(native_ids[2])});
    write(
        &directory.join("result.json"),
        &serde_json::to_vec_pretty(&public).unwrap(),
    );
    println!(
        "S02 genuine receipt/refusals PASS h=F=2 R=3 position=3 profile={} source={} lock={}",
        hex::encode(artifacts.identity()),
        hex::encode(artifacts.source_identity()),
        public["cargo_lock_sha256"].as_str().unwrap()
    );
}
