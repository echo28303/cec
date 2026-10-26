//! Actual genesis loader/ABCI reinitialization checks on fresh retained history.
//! No native consensus engine, historical private state, or unchecked constructor.
use cec_abci::{
    application::CecApplication,
    genesis::{ApplicationGenesis, BootstrapError, EngineAppState},
};
use cec_core::cj;
use cec_crypto::{NativeCrypto, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_store::{
    CheckpointRecord, CommittedHead, DurableWriter, PendingVote, ProvisionedIdentity, WriterConfig,
    WriterStatus,
};
use prost::Message;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::Command,
    sync::Arc,
};
use tendermint_abci::Application;
use tendermint_proto::v0_38::abci::{RequestFinalizeBlock, RequestInfo, RequestInitChain};

const TEST: &str = "genuine_init_chain_repeat_reopen_and_inconsistent_reinitialization";
const SCHEMA: &str = "cec-init-chain-reinitialization-test-v1";

fn root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn digest(path: &Path) -> [u8; 32] {
    let mut input = File::open(path).unwrap();
    let mut h = Sha256::new();
    let mut buffer = [0; 65536];
    loop {
        let n = input.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        h.update(&buffer[..n]);
    }
    h.finalize().into()
}

fn write_new(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .unwrap();
    file.write_all(bytes).unwrap();
    file.sync_all().unwrap();
    File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}

fn base64(raw: &[u8]) -> String {
    const ABC: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for bytes in raw.chunks(3) {
        let n = (u32::from(bytes[0]) << 16)
            | (u32::from(*bytes.get(1).unwrap_or(&0)) << 8)
            | u32::from(*bytes.get(2).unwrap_or(&0));
        for (i, shift) in [18, 12, 6, 0].into_iter().enumerate() {
            out.push(if i > bytes.len() {
                '='
            } else {
                ABC[((n >> shift) & 63) as usize] as char
            });
        }
    }
    out
}

fn config(work: &Path) -> WriterConfig {
    WriterConfig {
        database: work.join("database"),
        identity: work.join("identity"),
    }
}

fn checked_helper() -> PathBuf {
    let path =
        PathBuf::from(std::env::var_os("CEC_INIT_CHAIN_HELPER").expect("pinned helper path"));
    assert!(path.is_absolute());
    assert_eq!(path.canonicalize().unwrap(), path);
    let lock: Value = serde_json::from_slice(
        &fs::read(root().join("artifacts/abci-observer-lock.json")).unwrap(),
    )
    .unwrap();
    assert_eq!(hex::encode(digest(&path)), lock["binary_sha256"]);
    path
}

fn load(work: &Path, helper: &Path) -> Arc<ApplicationGenesis> {
    let contract: Value =
        serde_json::from_slice(&fs::read(work.join("public.json")).unwrap()).unwrap();
    assert_eq!(contract["schema"], SCHEMA);
    assert_eq!(contract["canonical_path"], work.to_str().unwrap());
    let expected: [u8; 32] = hex::decode(contract["config_hash_hex"].as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap();
    let engine = work.join("engine-genesis.json");
    assert_eq!(hex::encode(digest(&engine)), contract["engine_sha256"]);
    Arc::new(
        ApplicationGenesis::load(
            helper,
            &engine,
            digest(&engine),
            expected,
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    )
}

#[derive(PartialEq, Eq)]
struct DurableView {
    head: CommittedHead,
    status: WriterStatus,
    outbox: Vec<PendingVote>,
    checkpoint: Option<CheckpointRecord>,
    issued: u128,
    collected_fees: u128,
    journal: [u8; 32],
}

fn view(writer: &DurableWriter, work: &Path) -> DurableView {
    let ledger = writer.snapshot().unwrap();
    DurableView {
        head: writer.committed_head().unwrap(),
        status: writer.status().unwrap(),
        outbox: writer.pending_votes().unwrap(),
        checkpoint: writer.checkpoint_record(1).unwrap(),
        issued: ledger.issued(),
        collected_fees: ledger.collected_fees(),
        journal: digest(&work.join("identity/cec-continuity.bin")),
    }
}

fn repeat(app: &CecApplication, request: &RequestInitChain, initial_hash: &[u8]) {
    for _ in 0..2 {
        let response = app.init_chain(request.clone());
        assert_eq!(response.app_hash.as_ref(), initial_hash);
        assert!(response.validators.is_empty() && response.consensus_params.is_none());
    }
}

#[test]
#[ignore = "genuine public Ironwood verification, pinned helper and fresh CEC_INIT_CHAIN_WORKDIR"]
fn genuine_init_chain_repeat_reopen_and_inconsistent_reinitialization() {
    let helper = checked_helper();
    let work =
        PathBuf::from(std::env::var_os("CEC_INIT_CHAIN_WORKDIR").expect("fresh test directory"));
    assert!(work.is_absolute());
    assert_eq!(
        work.parent().unwrap().canonicalize().unwrap(),
        root().join(".local")
    );
    if std::env::var_os("CEC_INIT_CHAIN_CHILD").is_some() {
        assert_eq!(work.canonicalize().unwrap(), work);
        assert_eq!(fs::metadata(&work).unwrap().mode() & 0o077, 0);
        let genesis = load(&work, &helper);
        let writer = Arc::new(
            DurableWriter::open(
                config(&work),
                genesis.ledger().clone(),
                ProfileArtifacts::embedded(),
            )
            .unwrap(),
        );
        assert_eq!(writer.committed_head().unwrap().height, 1);
        let app = CecApplication::new(writer, genesis).unwrap();
        let mut request =
            RequestInitChain::decode(fs::read(work.join("request.pb")).unwrap().as_slice())
                .unwrap();
        request.chain_id = "cec0-other-initialization".to_owned();
        let _ = app.init_chain(request);
        panic!("inconsistent production InitChain returned a response");
    }

    assert!(
        !work.exists(),
        "never reuse an existing identity or history"
    );
    fs::DirBuilder::new().mode(0o700).create(&work).unwrap();
    assert_eq!(work.canonicalize().unwrap(), work);
    let crypto = NativeCrypto::checked_new().unwrap();
    // Verify the retained funded public corpus without accessing its wallets or keys.
    let vectors = root().join("artifacts/ledger-vectors");
    for (name, expected) in [
        (
            "network-descriptor.json",
            "837d2e6b62cb7b612f711879b93d395e7cbae0e771da181eb4b05628583c2203",
        ),
        (
            "genesis-metadata.json",
            "0aac40d794aacffd60aa0ba3f4abf1484557d57e16682034739fb71e931a24d5",
        ),
        (
            "genesis-bundles.bin",
            "32cd25757c52452eb9f01fc8e2fa990f619fe73a62e146e58870f9e4e32ccacf",
        ),
    ] {
        assert_eq!(hex::encode(digest(&vectors.join(name))), expected);
    }
    let funded = Ledger::initialize(
        &crypto,
        &fs::read(vectors.join("network-descriptor.json")).unwrap(),
        &fs::read(vectors.join("genesis-metadata.json")).unwrap(),
        &fs::read(vectors.join("genesis-bundles.bin")).unwrap(),
    )
    .unwrap();
    assert_eq!((funded.issued(), funded.tree_size()), (200, 2));
    let identity = ProvisionedIdentity::provision(&work.join("identity")).unwrap();
    let mut descriptor: Value = serde_json::from_slice(funded.descriptor().bytes()).unwrap();
    descriptor["network_nonce_hex"] = hex::encode(Sha256::digest(identity.public_key())).into();
    descriptor["roster"].as_array_mut().unwrap().truncate(1);
    descriptor["roster"][0]["cec_public_key_hex"] = hex::encode(identity.public_key()).into();
    let descriptor = NetworkDescriptor::parse(&cj::encode(&descriptor).unwrap()).unwrap();
    let artifacts = generate_genesis(&crypto, &descriptor, &[]).unwrap();
    assert_eq!(artifacts.bundles, [0, 0, 0, 0]);
    let ledger = Ledger::initialize(
        &crypto,
        descriptor.bytes(),
        &artifacts.metadata,
        &artifacts.bundles,
    )
    .unwrap();
    assert_eq!((ledger.issued(), ledger.tree_size()), (0, 0));
    let state = EngineAppState {
        network_descriptor: descriptor.bytes().to_vec(),
        crypto_profile_descriptor: fs::read(root().join("artifacts/crypto-profile.json")).unwrap(),
        genesis_metadata: artifacts.metadata,
        genesis_bundles: artifacts.bundles,
        config_hash: ledger.context().config,
    };
    let key = descriptor.members()[0].comet_public_key;
    let native = json!({
        "genesis_time":"2026-09-21T00:00:00Z", "chain_id":ledger.chain_id(), "initial_height":"1",
        "consensus_params":{
            "block":{"max_bytes":"2097152","max_gas":"-1"},
            "evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},
            "validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}
        },
        "validators":[{"address":hex::encode_upper(&Sha256::digest(key)[..20]),
            "pub_key":{"type":"tendermint/PubKeyEd25519","value":base64(&key)},"power":"1","name":"public-fixture-validator"}],
        "app_hash":"", "app_state":serde_json::from_slice::<Value>(&state.encode().unwrap()).unwrap()
    });
    let engine_path = work.join("engine-genesis.json");
    write_new(&engine_path, &serde_json::to_vec(&native).unwrap());
    write_new(&work.join("public.json"), &serde_json::to_vec(&json!({
        "schema":SCHEMA,"canonical_path":work.to_str().unwrap(),
        "engine_sha256":hex::encode(digest(&engine_path)),"config_hash_hex":hex::encode(ledger.context().config)
    })).unwrap());
    let genesis = load(&work, &helper);
    assert_eq!(genesis.ledger().state_hash(), ledger.state_hash());
    let output = Command::new(&helper)
        .args(["--inspect-genesis", "--genesis"])
        .arg(&engine_path)
        .arg("--genesis-sha256")
        .arg(hex::encode(digest(&engine_path)))
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "pinned public genesis inspection failed"
    );
    let inspected: Value = serde_json::from_slice(&output.stdout).unwrap();
    let raw = hex::decode(inspected["request_init_chain_proto_hex"].as_str().unwrap()).unwrap();
    let request = RequestInitChain::decode(raw.as_slice()).unwrap();
    genesis.validate_request(&request).unwrap();
    write_new(&work.join("request.pb"), &raw);
    let writer = Arc::new(
        DurableWriter::create(
            config(&work),
            identity,
            ledger,
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    let app = CecApplication::new(writer.clone(), genesis.clone()).unwrap();
    let initial = view(&writer, &work);
    repeat(&app, &request, &genesis.ledger().state_hash());
    assert!(view(&writer, &work) == initial);
    // Direct empty checkpoint is deliberately synthetic, not signed native finality.
    app.finalize_block(RequestFinalizeBlock {
        height: 1,
        hash: vec![0x51; 32].into(),
        ..Default::default()
    });
    app.commit();
    let committed = view(&writer, &work);
    assert_eq!(committed.head.height, 1);
    assert!(committed.checkpoint.as_ref().unwrap().committed);
    assert!(committed.status.durable_sequence > initial.status.durable_sequence);
    repeat(&app, &request, &genesis.ledger().state_hash());
    assert!(view(&writer, &work) == committed);

    let mut variants = Vec::new();
    let mut changed = request.clone();
    changed.chain_id = "cec0-other-initialization".into();
    variants.push(changed);
    let mut changed = request.clone();
    changed.initial_height = 2;
    variants.push(changed);
    let mut changed = request.clone();
    changed.time.as_mut().unwrap().seconds += 1;
    variants.push(changed);
    let mut changed = request.clone();
    changed
        .consensus_params
        .as_mut()
        .unwrap()
        .block
        .as_mut()
        .unwrap()
        .max_bytes += 1;
    variants.push(changed);
    let mut changed = request.clone();
    changed.validators[0].power += 1;
    variants.push(changed);
    // A second internally valid empty genesis differs in network/configuration.
    let mut alternate: Value = serde_json::from_slice(descriptor.bytes()).unwrap();
    alternate["mode"] = "bft-control".into();
    let alternate = NetworkDescriptor::parse(&cj::encode(&alternate).unwrap()).unwrap();
    let a = generate_genesis(&crypto, &alternate, &[]).unwrap();
    let l = Ledger::initialize(&crypto, alternate.bytes(), &a.metadata, &a.bundles).unwrap();
    let mut changed = request.clone();
    changed.app_state_bytes = EngineAppState {
        network_descriptor: alternate.bytes().to_vec(),
        crypto_profile_descriptor: state.crypto_profile_descriptor.clone(),
        genesis_metadata: a.metadata,
        genesis_bundles: a.bundles,
        config_hash: l.context().config,
    }
    .encode()
    .unwrap()
    .into();
    variants.push(changed);
    assert_eq!(variants.len(), 6);
    for changed in variants {
        assert!(matches!(
            genesis.validate_request(&changed),
            Err(BootstrapError::Contract)
        ));
        assert!(view(&writer, &work) == committed);
    }
    drop(app);
    drop(writer);
    let writer = Arc::new(
        DurableWriter::open(
            config(&work),
            genesis.ledger().clone(),
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    let app = CecApplication::new(writer.clone(), genesis.clone()).unwrap();
    assert!(view(&writer, &work) == committed);
    repeat(&app, &request, &genesis.ledger().state_hash());
    assert!(view(&writer, &work) == committed);
    assert_eq!(app.info(RequestInfo::default()).last_block_height, 1);
    drop(app);
    drop(writer);
    // The child inherits this test's RAM-only cgroup. No nested service or engine.
    let child = Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            TEST,
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_INIT_CHAIN_CHILD", "fail-stop")
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(78),
        "production fail-stop must be exact exit78"
    );
    assert!(
        String::from_utf8_lossy(&child.stderr)
            .contains("CEC ABCI stopped: ENGINE_GENESIS_CONTRACT_MISMATCH")
    );
    let writer = Arc::new(
        DurableWriter::open(
            config(&work),
            genesis.ledger().clone(),
            ProfileArtifacts::embedded(),
        )
        .unwrap(),
    );
    assert!(view(&writer, &work) == committed);
    let app = CecApplication::new(writer.clone(), genesis.clone()).unwrap();
    repeat(&app, &request, &genesis.ledger().state_hash());
    assert!(view(&writer, &work) == committed);
    write_new(&work.join("result-public.json"), &serde_json::to_vec(&json!({
        "schema":SCHEMA,"status":"PASS","funded_public_fixture_verified":true,
        "reinitialization_fixture":"fresh normative zero-entry genesis", "matching_callbacks":8,
        "inconsistent_contract_requests_rejected":6,"actual_callback_child_exit":78,
        "retained_committed_height":1,"native_engine_execution":false,"private_values_exported":false
    })).unwrap());
    println!(
        "INIT_CHAIN_REINITIALIZATION PASS: public funded verification; fresh zero-entry identity/store; 8 matching callbacks; 6 inconsistent contracts rejected; actual callback exit78; committed history unchanged after reopen"
    );
}
