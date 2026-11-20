//! Genuine low-free-space admission and retained-publication component test.
//!
//! The ignored test consumes one separate fresh current NAM n4/q3 lab run and
//! an explicitly retained genuine candidate. Synthetic checkpoint identities
//! are marked application-only. It does not construct an owner payment.
//! No native engine is started. A real fixed transport is opened on an
//! ephemeral loopback port and immediately shut down to obtain its closed
//! handle; all assertions then call the real node handlers in process.
use crate::{Node, engine::Engine, health, metrics::Metrics, peer, runtime};
use cec_abci::{
    NativeApplication, application::CecApplication, cli::NamProfileFiles,
    genesis::ApplicationGenesis, native_messages::*,
};
use cec_api::{Code, Request};
use cec_core::{
    Id,
    certificate::{Certificate, Receipt, Vote},
    wire::{Phase, Reader, put_bytes},
};
use cec_network::fixed;
use cec_store::{
    ArtifactKind, CheckpointRecord, CommittedHead, DurableWriter, PendingVote, VoteOutcome,
    WriterConfig, WriterResourceLimits, WriterStatus,
};
use libp2p::{Multiaddr, identity, multiaddr::Protocol};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeMap,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    sync::{Arc, Mutex, atomic::AtomicBool},
    time::Duration,
};
use tokio::sync::{Semaphore, mpsc};

#[path = "readiness_handoff_tests.rs"]
pub(crate) mod readiness_handoff_tests;

type TestResult<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

fn owner() -> TestResult<u32> {
    let status = fs::read_to_string("/proc/self/status")?;
    Ok(status
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(2))
        .ok_or("PROCESS_UID")?
        .parse()?)
}

fn private_file(path: &Path, limit: u64) -> TestResult<File> {
    assert_eq!(path.canonicalize()?, path);
    let before = fs::symlink_metadata(path)?;
    assert!(before.is_file() && !before.file_type().is_symlink());
    assert_eq!(before.mode() & 0o077, 0);
    assert_eq!(before.uid(), owner()?);
    assert_eq!(before.nlink(), 1);
    assert!(before.len() <= limit);
    let file = File::open(path)?;
    let after = file.metadata()?;
    assert_eq!((before.dev(), before.ino()), (after.dev(), after.ino()));
    Ok(file)
}

fn private_json(path: &Path, limit: u64) -> TestResult<Value> {
    let mut bytes = Vec::new();
    private_file(path, limit)?
        .take(limit.checked_add(1).ok_or("FILE_BOUND")?)
        .read_to_end(&mut bytes)?;
    assert!(bytes.len() as u64 <= limit);
    Ok(serde_json::from_slice(&bytes)?)
}

fn digest(path: &Path, limit: u64) -> TestResult<Id> {
    let mut file = private_file(path, limit)?;
    let mut hash = Sha256::new();
    let mut buffer = [0_u8; 65_536];
    let mut consumed = 0_u64;
    loop {
        let count = file.read(&mut buffer)?;
        if count == 0 {
            break;
        }
        consumed = consumed.checked_add(count as u64).ok_or("FILE_BOUND")?;
        assert!(consumed <= limit);
        hash.update(&buffer[..count]);
    }
    Ok(hash.finalize().into())
}

fn write_new(path: &Path, value: &Value) -> TestResult {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    serde_json::to_writer_pretty(&mut file, value)?;
    file.write_all(b"\n")?;
    file.sync_all()?;
    File::open(path.parent().ok_or("FILE_PARENT")?)?.sync_all()?;
    Ok(())
}

fn immutable(run: &Path, manifest: &Value, relative: &str, limit: u64) -> TestResult<PathBuf> {
    assert!(
        Path::new(relative)
            .components()
            .all(|c| matches!(c, Component::Normal(_)))
    );
    let path = run.join(relative);
    assert_eq!(path.canonicalize()?, path);
    assert_eq!(
        manifest["immutable_files_sha256"][relative],
        hex::encode(digest(&path, limit)?)
    );
    Ok(path)
}

fn native_zero(run: &Path, index: usize) -> TestResult<Id> {
    let path = run.join(format!(
        "validators/v{index:03}/comet-home/data/priv_validator_state.json"
    ));
    let state = private_json(&path, 16 * 1024)?;
    assert_eq!(state["height"], "0");
    assert_eq!(state["round"], 0);
    assert_eq!(state["step"], 0);
    assert!(state["signature"].is_null() && state["signbytes"].is_null());
    digest(&path, 16 * 1024)
}

// These are logical durable records and the independent continuity journal.
// RocksDB file hashes alone would also reflect harmless background maintenance.
#[derive(PartialEq, Eq)]
struct DurableView {
    head: CommittedHead,
    status: WriterStatus,
    outbox: Vec<PendingVote>,
    artifacts: Vec<Vec<Vec<u8>>>,
    history: Vec<Option<Vec<u8>>>,
    checkpoint_tx: Option<Vec<u8>>,
    checkpoint_spends: Vec<Option<Vec<u8>>>,
    checkpoint_record: Option<CheckpointRecord>,
    journal_hash: Id,
}

fn durable_view(
    writer: &DurableWriter,
    identity: &Path,
    tx: Id,
    nfs: &[Id],
) -> TestResult<DurableView> {
    Ok(DurableView {
        head: writer.committed_head()?,
        status: writer.status()?,
        outbox: writer.pending_votes()?,
        artifacts: [
            ArtifactKind::Payment,
            ArtifactKind::ReserveVote,
            ArtifactKind::ReservationCertificate,
            ArtifactKind::PublishVote,
            ArtifactKind::Receipt,
        ]
        .into_iter()
        .map(|kind| writer.artifacts(kind, tx, 8))
        .collect::<std::result::Result<_, _>>()?,
        history: nfs
            .iter()
            .map(|nf| writer.artifact("reserve_history", nf))
            .collect::<std::result::Result<_, _>>()?,
        checkpoint_tx: writer.artifact("checkpoint_tx", &tx)?,
        checkpoint_spends: nfs
            .iter()
            .map(|nf| writer.artifact("checkpoint_spends", nf))
            .collect::<std::result::Result<_, _>>()?,
        checkpoint_record: writer.checkpoint_record(1)?,
        journal_hash: digest(&identity.join("cec-continuity.bin"), 16 * 1024 * 1024)?,
    })
}

fn wire_request(node: &Node, kind: u8, body: &[u8]) -> TestResult<Vec<u8>> {
    Ok(fixed::encode(
        &node.context,
        kind,
        [kind; 16],
        body,
        node.descriptor.limits().max_frame_bytes,
    )?)
}

async fn peer_call(node: &Arc<Node>, kind: u8, body: &[u8]) -> cec_api::Result<(u8, Vec<u8>)> {
    let frame = wire_request(node, kind, body).expect("canonical test frame");
    let target = node.clone();
    // Match runtime's bounded blocking-worker boundary; no transport request.
    node.blocking(move || peer::handle(target, &frame)).await
}

fn response(bytes: &[u8], max: usize) -> TestResult<(u16, Vec<u8>)> {
    let mut reader = Reader::new(bytes, max)?;
    let status = reader.u16()?;
    let artifact = reader.bytes(max)?.to_vec();
    reader.finish()?;
    Ok((status, artifact))
}

fn durable_vote(writer: &DurableWriter, payment: &[u8], rc: Option<&[u8]>) -> TestResult<Vote> {
    let outcome = match rc {
        Some(rc) => writer.publish(payment, rc)?,
        None => writer.reserve(payment)?,
    };
    let VoteOutcome::Vote(pending) = outcome else {
        return Err("DURABLE_VOTE_REQUIRED".into());
    };
    // Do not assert delivery: these genuine durable outbox entries stay retained.
    Ok(pending.vote)
}

async fn dry_run(node: &Arc<Node>, payment: &[u8], tx: Id) -> TestResult {
    let data = crate::assert_json_response(
        node.clone()
            .api(
                Request::DryRun {
                    payment_b64: cec_api::encode(payment),
                },
                None,
            )
            .await,
    )
    .into_result()?;
    assert_eq!(data["status"], "VALID_NOT_RESERVED");
    assert_eq!(data["tx_id_hex"], hex::encode(tx));
    Ok(())
}

async fn retained_reads(
    node: &Arc<Node>,
    tx: Id,
    artifacts: [&[u8]; 4],
    checkpointed: bool,
) -> TestResult {
    let max = node.descriptor.limits().max_frame_bytes;
    for (index, (kind, expected)) in [
        cec_api::ArtifactKind::Payment,
        cec_api::ArtifactKind::ReservationCertificate,
        cec_api::ArtifactKind::PublishVote,
        cec_api::ArtifactKind::Receipt,
    ]
    .into_iter()
    .zip(artifacts)
    .enumerate()
    {
        let data = crate::assert_json_response(
            node.clone()
                .api(
                    Request::GetArtifact {
                        tx_id_hex: hex::encode(tx),
                        kind,
                    },
                    None,
                )
                .await,
        )
        .into_result()?;
        assert!(cec_api::decode(data["artifact_b64"].as_str().unwrap(), max)? == expected);
        let mut body = tx.to_vec();
        body.push(index as u8 + 1);
        let (kind, result) = peer_call(node, 6, &body).await?;
        assert_eq!(kind, 7);
        let (found, actual) = response(&result, max)?;
        assert_eq!(found, 1);
        assert!(actual == expected);
    }
    let data = crate::assert_json_response(
        node.clone()
            .api(
                Request::GetPaymentStatus {
                    tx_id_hex: hex::encode(tx),
                },
                None,
            )
            .await,
    )
    .into_result()?;
    assert_eq!(
        data["status"],
        if checkpointed {
            "CHECKPOINTED"
        } else {
            "FINAL_NOT_YET_SPENDABLE"
        }
    );
    assert_eq!(
        data["checkpoint_height"],
        if checkpointed { json!(1) } else { Value::Null }
    );
    assert!(cec_api::decode(data["receipt_b64"].as_str().unwrap(), max)? == artifacts[3]);
    let (kind, result) = peer_call(node, 8, &tx).await?;
    assert_eq!(kind, 9);
    let (status, receipt) = response(&result, max)?;
    assert_eq!(
        status,
        if checkpointed {
            peer::CHECKPOINTED
        } else {
            peer::FINAL
        }
    );
    assert!(receipt == artifacts[3]);
    Ok(())
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "requires separate fresh NAM n4 lab run and genuine CEC_NODE_LOW_DISK_PAYMENT; retains application-only histories"]
async fn genuine_low_free_space_preserves_publication_reads_and_checkpoint() -> TestResult {
    case(false, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "requires separate fresh NAM n4 lab run and current candidate; no native engines; retains histories"]
async fn genuine_collector_readiness_handoff() -> TestResult {
    case(true, false).await
}

#[tokio::test(flavor = "multi_thread", worker_threads = 1)]
#[ignore = "requires fresh NAM n4 lab run and two proved fee-bearing candidates; no native engines"]
async fn genuine_fee_ordered_collector_handoff() -> TestResult {
    case(true, true).await
}

async fn case(readiness_handoff: bool, fee_ordering: bool) -> TestResult {
    assert_eq!(
        rayon::current_num_threads(),
        1,
        "run this bounded fixture with RAYON_NUM_THREADS=1"
    );
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let supplied =
        PathBuf::from(std::env::var_os("CEC_NODE_LOW_DISK_RUN").expect("explicit fresh fixture"));
    let run = supplied.canonicalize()?;
    assert_eq!(supplied, run);
    assert!(run.starts_with(root.join(".local").canonicalize()?));
    let metadata = fs::symlink_metadata(&run)?;
    assert!(metadata.is_dir());
    assert_eq!(metadata.mode() & 0o077, 0);
    assert_eq!(metadata.uid(), owner()?);
    let operation_lock = private_file(&run.join("operation.lock"), 4096)?;
    operation_lock.try_lock()?;
    let sentinel = private_json(&run.join("RUN-SENTINEL.json"), 65_536)?;
    let manifest = private_json(&run.join("manifest.json"), 4 * 1024 * 1024)?;
    let manifest_hash = hex::encode(digest(&run.join("manifest.json"), 4 * 1024 * 1024)?);
    assert_eq!(
        fs::read_to_string(run.join("manifest.sha256"))?.trim(),
        manifest_hash
    );
    assert_eq!(sentinel["schema"], "cec-lab-run-v0");
    assert_eq!(sentinel["canonical_path"], run.to_str().unwrap());
    assert_eq!(manifest["schema"], "cec-lab-manifest-v0");
    assert_eq!(manifest["run_id"], sentinel["run_id"]);
    assert_eq!(
        manifest["sentinel_sha256"],
        hex::encode(digest(&run.join("RUN-SENTINEL.json"), 65_536)?)
    );
    let processes = private_json(&run.join("processes.json"), 65_536)?;
    assert_eq!(processes["run_id"], sentinel["run_id"]);
    assert_eq!(processes["manifest_sha256"], manifest_hash);
    assert!(processes["processes"].as_array().unwrap().is_empty());
    let members = manifest["validators"].as_array().unwrap();
    assert_eq!(members.len(), 4);
    let native_before = (0..4)
        .map(|i| native_zero(&run, i))
        .collect::<TestResult<Vec<_>>>()?;
    for relative in [
        "engine-genesis.json",
        "profile/Cargo.lock",
        "profile/initialization-trust.json",
        "profile/nam-parameters.bin",
        "profile/nam-verifier.bin",
        "pndr-local-authorization.json",
    ] {
        immutable(&run, &manifest, relative, 64 * 1024 * 1024)?;
    }
    let profile = NamProfileFiles::load(&run.join("profile"))?;
    #[cfg(feature = "pndr-local-network-candidate")]
    let genesis = Arc::new(ApplicationGenesis::load_nam_local(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap())?,
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap())?,
        profile.artifacts(),
        profile.trust(),
        &fs::read(run.join("pndr-local-authorization.json"))?,
    )?);
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let genesis = Arc::new(ApplicationGenesis::load_nam(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap())?,
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap())?,
        profile.artifacts(),
        profile.trust(),
    )?);
    assert_eq!(genesis.ledger().descriptor().roster().len(), 4);
    assert_eq!(genesis.ledger().descriptor().roster().quorum(), 3);
    write_new(
        &run.join("LOCAL-APP-TEST.json"),
        &json!({
            "schema":"cec-node-low-disk-component-v0", "run_id":sentinel["run_id"],
            "manifest_sha256":manifest_hash,
            "scope":"direct application calls with synthetic block identity; never start native engines",
            "private_histories_retained":true
        }),
    )?;
    let mut configs = Vec::new();
    let mut writers = Vec::new();
    for (index, member) in members.iter().enumerate() {
        let name = format!("v{index:03}");
        assert_eq!(member["operator_id"], name);
        let relative = format!("validators/{name}/node.json");
        assert_eq!(member["node_config"], relative);
        let config = runtime::read_config(&immutable(&run, &manifest, &relative, 1024 * 1024)?)?;
        assert_eq!(
            config.database,
            run.join(format!("validators/{name}/cec-data"))
        );
        assert_eq!(
            config.identity,
            run.join(format!("validators/{name}/identity"))
        );
        assert_eq!(
            config.transport_key,
            run.join(format!("validators/{name}/transport-key.bin"))
        );
        for path in [&config.database, &config.identity, &config.transport_key] {
            assert_eq!(path.canonicalize()?, *path);
        }
        assert_eq!(config.profile_dir, run.join("profile"));
        assert_eq!(config.native_observer, run.join("bin/cec-engine-observer"));
        assert_eq!(config.engine_genesis, run.join("engine-genesis.json"));
        assert_eq!(
            config.config_hash_hex,
            manifest["config_hash_hex"].as_str().unwrap()
        );
        assert_eq!(
            config.engine_genesis_sha256_hex,
            manifest["engine_genesis_sha256"].as_str().unwrap()
        );
        let writer = Arc::new(DurableWriter::open_nam_with_limits(
            WriterConfig {
                database: config.database.clone(),
                identity: config.identity.clone(),
            },
            genesis.ledger().clone(),
            WriterResourceLimits {
                proof_workers: 1,
                queued_verifications: 4,
                ..Default::default()
            },
        )?);
        assert_eq!(writer.signer_index()?, index as u32);
        assert_eq!(writer.committed_head()?.height, 0);
        assert_eq!(writer.status()?.reserve_count, 0);
        assert!(!writer.status()?.signing_halted && writer.pending_votes()?.is_empty());
        configs.push(config);
        writers.push(writer);
    }
    // This component consumes an explicitly retained genuine current candidate;
    // ordinary owner construction/protection/import is exercised by S06 itself.
    // No predecessor wallet adapter, copied witness or synthetic credit exists.
    let crypto = genesis.crypto();
    let payment_path = PathBuf::from(
        std::env::var_os("CEC_NODE_LOW_DISK_PAYMENT").ok_or("CURRENT_NAM_CANDIDATE_REQUIRED")?,
    );
    let mut payment = Vec::new();
    private_file(&payment_path, cec_nam::operation::MAX_CANDIDATE as u64)?
        .take(cec_nam::operation::MAX_CANDIDATE as u64 + 1)
        .read_to_end(&mut payment)?;
    assert!(payment.len() <= cec_nam::operation::MAX_CANDIDATE);
    let checked = genesis.ledger().verify_payment(&crypto, &payment)?;
    let tx = *checked.tx_id();
    let nfs = checked.nullifiers().to_vec();
    let config = &configs[0];
    let disk = rustix::fs::statvfs(&config.database)?;
    let available = disk
        .f_bavail
        .checked_mul(disk.f_frsize)
        .ok_or("STATVFS_OVERFLOW")?;
    let total = disk
        .f_blocks
        .checked_mul(disk.f_frsize)
        .ok_or("STATVFS_OVERFLOW")?;
    // Above the filesystem's entire capacity, so unrelated frees cannot make
    // this admission test race. No file is filled and no production hook exists.
    let minimum = total.checked_add(1).ok_or("THRESHOLD_OVERFLOW")?;
    assert!(available > 0 && available <= total && minimum > available);
    assert_eq!(health::reservation_space(&config.database, 1), Ok(()));
    assert_eq!(
        health::reservation_space(&config.database, minimum),
        Err(Code::Busy)
    );
    // Lab manifests do not publish transport-secret hashes. Validate the
    // retained private file and bind its derived public peer to the roster.
    let key_file = &config.transport_key;
    let mut key_bytes = Vec::new();
    private_file(key_file, 4096)?
        .take(4097)
        .read_to_end(&mut key_bytes)?;
    assert!(key_bytes.len() <= 4096);
    let key = identity::Keypair::from_protobuf_encoding(&key_bytes)?;
    key_bytes.fill(0);
    let own_peer = key.public().to_peer_id();
    assert_eq!(
        own_peer,
        genesis.ledger().descriptor().members()[0].transport_peer_id
    );
    let loopback: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse()?;
    let network = fixed::start(
        key,
        fixed::NetworkConfig {
            context: genesis.ledger().context(),
            peers: genesis
                .ledger()
                .descriptor()
                .members()
                .iter()
                .map(|m| (m.transport_peer_id, loopback.clone()))
                .collect(),
            max_frame: genesis.ledger().descriptor().limits().max_frame_bytes,
            max_inflight: 4,
            max_per_peer: 2,
            request_timeout: Duration::from_secs(1),
        },
    )
    .await?;
    let listen = network.listen_address.clone();
    let handle = network.handle.clone();
    network.shutdown().await;
    // shutdown() has no Result API. Observe closed commands and the released
    // exact listener as its concrete completion evidence, without dialling it.
    assert_eq!(
        handle.set_route(own_peer, loopback),
        Err(fixed::NetworkError::Busy)
    );
    let address = match listen.iter().collect::<Vec<_>>().as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if ip.is_loopback() && *port != 0 => {
            SocketAddr::from((*ip, *port))
        }
        _ => return Err("NON_LOOPBACK_TEST_LISTENER".into()),
    };
    drop(TcpListener::bind(address)?);
    let node = Arc::new(Node {
        writer: writers[0].clone(),
        genesis: genesis.clone(),
        descriptor: genesis.ledger().descriptor().clone(),
        context: genesis.ledger().context(),
        own_peer,
        network: handle,
        engine: Engine {
            address: "127.0.0.1:0".parse()?,
            max_response: 1024,
            expected_chain_id: genesis.ledger().chain_id(),
            expected_node_id: config.engine_node_id.clone(),
        },
        // This cfg(test) construction isolates admission; no native readiness
        // callback, consensus connection or transport authentication is claimed.
        ready: AtomicBool::new(true),
        b06_financial: None,
        awaiting_a8_financial_binding: AtomicBool::new(false),
        workers: Arc::new(Semaphore::new(1)),
        fee_collectors: Arc::new(Semaphore::new(1)),
        readers: Arc::new(Semaphore::new(1)),
        admission: crate::admission::Registry::new(genesis.ledger().descriptor(), 4, 1)?,
        failures: Mutex::new(BTreeMap::new()),
        metrics: Metrics::default(),
        metrics_authorization: "Bearer local-component-unused".to_owned(),
        run_id: config.anchor_sync.run_id.clone(),
        provenance: health::provenance()?,
        #[cfg(feature = "pndr-local-network-candidate")]
        operational_launch: None,
        database: config.database.clone(),
        minimum_free_disk_bytes: if readiness_handoff { 1 } else { minimum },
        anchor_sync: crate::anchor_sync::Shared::new()?,
        p5_stage: std::sync::Mutex::new(None),
    });
    if readiness_handoff {
        let contender = if fee_ordering {
            let path = PathBuf::from(
                std::env::var_os("CEC_NODE_ADMISSION_CONTENDER")
                    .ok_or("GENUINE_CONTENDER_REQUIRED")?,
            );
            let mut bytes = Vec::new();
            private_file(&path, cec_nam::operation::MAX_CANDIDATE as u64)?
                .take(cec_nam::operation::MAX_CANDIDATE as u64 + 1)
                .read_to_end(&mut bytes)?;
            assert!(bytes.len() <= cec_nam::operation::MAX_CANDIDATE);
            Some(bytes)
        } else {
            None
        };
        readiness_handoff_tests::run_case(
            &node,
            &writers,
            &configs,
            &payment,
            tx,
            &nfs,
            &config.identity,
            contender.as_deref(),
        )
        .await?;
        assert_eq!(
            (0..4)
                .map(|i| native_zero(&run, i))
                .collect::<TestResult<Vec<_>>>()?,
            native_before
        );
        assert!(
            private_json(&run.join("processes.json"), 65_536)?["processes"]
                .as_array()
                .unwrap()
                .is_empty()
        );
        return Ok(());
    }
    let untouched = durable_view(&node.writer, &config.identity, tx, &nfs)?;
    assert!(untouched.artifacts.iter().all(Vec::is_empty));
    assert!(untouched.history.iter().all(Option::is_none));
    let mut reserve_body = Vec::new();
    put_bytes(&mut reserve_body, &payment)?;
    assert_eq!(peer_call(&node, 1, &reserve_body).await, Err(Code::Busy));
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == untouched);
    dry_run(&node, &payment, tx).await?;
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == untouched);
    assert!(node.admission.is_empty());
    let health = crate::assert_json_response(node.clone().api(Request::GetHealth, None).await)
        .into_result()?;
    assert_eq!(health["disk"]["status"], "AVAILABLE");
    assert!(health["disk"]["available_bytes"].as_u64().unwrap() < minimum);
    assert_eq!(health["minimum_free_disk_bytes"], minimum);
    let context = node.context;
    let roster = node.descriptor.roster();
    let reserve_votes = writers[1..]
        .iter()
        .map(|writer| durable_vote(writer, &payment, None))
        .collect::<TestResult<Vec<_>>>()?;
    assert_eq!(
        reserve_votes.iter().map(|v| v.signer).collect::<Vec<_>>(),
        [1, 2, 3]
    );
    let rc = Certificate::collect(&context, roster, Phase::Reserve, tx, &reserve_votes)?;
    rc.verify(&context, roster)?;
    let rc_bytes = rc.encode()?;
    let mut publish_body = reserve_body.clone();
    put_bytes(&mut publish_body, &rc_bytes)?;
    let (kind, publish_bytes) = peer_call(&node, 3, &publish_body).await?;
    assert_eq!(kind, 4);
    let own_vote = Vote::decode(&publish_bytes)?;
    assert_eq!(
        (own_vote.phase, own_vote.tx, own_vote.signer),
        (Phase::Publish, tx, 0)
    );
    roster.verify_vote(&context, &own_vote)?;
    assert_eq!(node.writer.status()?.reserve_count, 0);
    assert!(
        node.writer
            .artifacts(ArtifactKind::ReserveVote, tx, 1)?
            .is_empty()
    );
    assert!(nfs.iter().all(|nf| {
        node.writer
            .artifact("reserve_history", nf)
            .is_ok_and(|v| v.is_none())
    }));
    assert!(
        node.writer
            .pending_votes()?
            .iter()
            .any(|v| v.vote == own_vote && !v.delivered)
    );
    let publish_votes = vec![
        own_vote,
        durable_vote(&writers[1], &payment, Some(&rc_bytes))?,
        durable_vote(&writers[2], &payment, Some(&rc_bytes))?,
    ];
    assert_eq!(
        publish_votes.iter().map(|v| v.signer).collect::<Vec<_>>(),
        [0, 1, 2]
    );
    let pc = Certificate::collect(&context, roster, Phase::Publish, tx, &publish_votes)?;
    pc.verify(&context, roster)?;
    let receipt = Receipt::encode_selected(&payment, &rc, &pc, node.descriptor.receipt_profile())?;
    Receipt::decode_selected(
        &receipt,
        &context,
        roster,
        node.descriptor.limits().max_transaction_bytes,
        node.descriptor.receipt_profile(),
    )?;
    let (kind, learned) = peer_call(&node, 5, &receipt).await?;
    assert_eq!(kind, 9);
    assert_eq!(
        response(&learned, node.descriptor.limits().max_frame_bytes)?,
        (peer::FINAL, receipt.clone())
    );
    let retained = durable_view(&node.writer, &config.identity, tx, &nfs)?;
    let artifacts = [
        payment.as_slice(),
        rc_bytes.as_slice(),
        publish_bytes.as_slice(),
        receipt.as_slice(),
    ];
    retained_reads(&node, tx, artifacts, false).await?;
    dry_run(&node, &payment, tx).await?;
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == retained);
    assert_eq!(peer_call(&node, 1, &reserve_body).await, Err(Code::Busy));
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == retained);
    let mut entry = Vec::new();
    put_bytes(&mut entry, &receipt)?;
    let expected = genesis
        .ledger()
        .prepare(&crypto, 1, std::slice::from_ref(&entry))?;
    let application = CecApplication::new(node.writer.clone(), genesis.clone())?;
    assert_eq!(
        application
            .check_tx(RequestCheckTx {
                tx: entry.clone().into(),
                ..Default::default()
            })
            .code,
        0
    );
    assert_eq!(
        application
            .process_proposal(RequestProcessProposal {
                height: 1,
                txs: vec![entry.clone().into()],
                ..Default::default()
            })
            .status,
        response_process_proposal::ProposalStatus::Accept as i32
    );
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == retained);
    // Explicit synthetic block ID: these calls cannot establish native finality.
    let synthetic_block = [0x4c; 32];
    let finalized = application.finalize_block(RequestFinalizeBlock {
        height: 1,
        hash: synthetic_block.to_vec().into(),
        txs: vec![entry.into()],
        ..Default::default()
    });
    assert_eq!(
        finalized.app_hash.as_ref(),
        expected.state_hash().as_slice()
    );
    assert!(finalized.validator_updates.is_empty() && finalized.consensus_param_updates.is_none());
    assert_eq!(node.writer.committed_head()?, retained.head);
    assert!(!node.writer.checkpoint_record(1)?.unwrap().committed);
    application.commit();
    let after = node.writer.committed_head()?;
    assert_eq!(after.height, 1);
    assert_eq!(after.state_hash, expected.state_hash());
    assert_eq!(after.root, expected.root());
    assert_eq!(after.tree_size, expected.tree_size());
    assert_eq!(after.history, expected.history());
    assert_eq!(node.writer.status()?.reserve_count, 0);
    assert_eq!(node.reservation_space(), Err(Code::Busy));
    let checkpointed = durable_view(&node.writer, &config.identity, tx, &nfs)?;
    assert!(checkpointed.history.iter().all(Option::is_none));
    assert!(
        checkpointed.checkpoint_tx.is_some()
            && checkpointed.checkpoint_spends.iter().all(Option::is_some)
    );
    retained_reads(&node, tx, artifacts, true).await?;
    assert_eq!(
        crate::assert_json_response(
            node.clone()
                .api(
                    Request::DryRun {
                        payment_b64: cec_api::encode(&payment)
                    },
                    None
                )
                .await
        )
        .code,
        Some(Code::AlreadyCheckpointed)
    );
    assert!(durable_view(&node.writer, &config.identity, tx, &nfs)? == checkpointed);
    assert!(node.admission.is_empty());
    let counters = node.network.counters();
    assert_eq!(
        (
            counters.bytes_sent,
            counters.bytes_received,
            counters.rejected
        ),
        (0, 0, 0)
    );
    drop(application);
    drop(node);
    drop(writers);
    let reopened = DurableWriter::open_nam_with_limits(
        WriterConfig {
            database: config.database.clone(),
            identity: config.identity.clone(),
        },
        genesis.ledger().clone(),
        checkpointed.status.resources,
    )?;
    assert!(durable_view(&reopened, &config.identity, tx, &nfs)? == checkpointed);
    assert_eq!(
        health::reservation_space(&config.database, minimum),
        Err(Code::Busy)
    );
    drop(reopened);
    assert_eq!(
        (0..4)
            .map(|i| native_zero(&run, i))
            .collect::<TestResult<Vec<_>>>()?,
        native_before
    );
    assert!(
        private_json(&run.join("processes.json"), 65_536)?["processes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    write_new(
        &run.join("evidence/node-low-disk.json"),
        &json!({
            "schema":"cec-node-low-disk-component-v0", "status":"PASS", "run_id":sentinel["run_id"],
            "manifest_sha256":manifest_hash, "config_hash_hex":hex::encode(context.config),
            "scope":"genuine native payment and WAL stores; direct node/application calls; no native engines",
            "threshold_source":"checked statvfs filesystem total bytes plus one; no disk filling",
            "observed_available_bytes":available, "observed_total_bytes":total, "minimum_free_disk_bytes":minimum,
            "fixed_transport":{"listen_address":listen.to_string(),"shutdown_future_completed":true,
                "command_receiver_closed":true,"exact_listener_rebound_and_released":true,"sent_frame_bytes":0,"received_frame_bytes":0},
            "checks":["LOW_SPACE_RESERVE_BUSY_NO_DURABLE_CHANGE","GENUINE_DRY_RUN_VALID_NOT_RESERVED_NO_DURABLE_CHANGE",
                "REMOTE_DURABLE_RC_PUBLICATION_WITHOUT_LOCAL_RESERVE","GENUINE_DIFFERENT_RC_PC_SIGNER_SETS",
                "RETAINED_PAYMENT_RC_PUBLISH_VOTE_RECEIPT_VIA_NODE_API_AND_PEER_HANDLERS",
                "RETAINED_READS_NO_DURABLE_CHANGE","LOW_SPACE_CHECKPOINT_STAGE_AND_COMMIT",
                "POST_CHECKPOINT_ARTIFACTS_RETAINED","REAL_STORE_REOPEN_EXACT_HISTORY","NO_NATIVE_PROCESS_OR_VOTE"],
            "application_height":after.height,"state_hash_hex":hex::encode(after.state_hash),
            "synthetic_engine_block_hash_hex":hex::encode(synthetic_block),"native_height":0,
            "out_of_disk_injection":"NOT_RUN","write_error_injection":"NOT_RUN","power_loss":"NOT_RUN",
            "native_network_acceptance":"NOT_RUN","collector_submit_path":"NOT_RUN"
        }),
    )?;
    Ok(())
}

/// Two bounded preparation phases for this component only. The intervening
/// maintained `cec-lab init` provisions its normal fresh n4/q3 genesis/writers;
/// no native engine or service is started. This is not an owner-wallet journey.
#[cfg(feature = "pndr-local-network-candidate")]
#[test]
#[ignore = "explicit fresh component root; owners -> maintained lab init -> payment; never starts engines"]
fn prepare_genuine_collector_fixture() -> TestResult {
    use cec_nam::{
        note::{NATIVE, Opening},
        proof::{Prover, SpendWitness, TransferKind},
    };
    let repository = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()?;
    let root = PathBuf::from(
        std::env::var_os("CEC_NODE_LOW_DISK_PREPARE_ROOT")
            .ok_or("FRESH_COMPONENT_ROOT_REQUIRED")?,
    );
    let parent = repository.join(".local").canonicalize()?;
    assert!(root.is_absolute() && root.parent() == Some(parent.as_path()));
    assert!(
        root.file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| name.starts_with("node-readiness-component-")),
        "DEDICATED_COMPONENT_ROOT_REQUIRED"
    );
    let phase = std::env::var("CEC_NODE_LOW_DISK_PREPARE_STAGE")?;
    if phase == "owners" {
        assert!(!root.try_exists()?, "FRESH_COMPONENT_ROOT_MUST_BE_ABSENT");
        fs::DirBuilder::new().mode(0o700).create(&root)?;
        let mut owners = serde_json::Map::new();
        for name in ["alice", "bob", "reserve"] {
            let mut seed = [0; 32];
            getrandom::fill(&mut seed).map_err(|_| "COMPONENT_ENTROPY")?;
            let public = cec_wallet::nam_owner_from_seed(&seed)?;
            let result = component_private_new(&root.join(format!("{name}.seed")), &seed);
            seed.fill(0);
            result?;
            owners.insert(name.into(), json!(hex::encode(public)));
        }
        write_new(
            &root.join("plan.json"),
            &json!({
                "schema":"cec-lab-plan-v0", "mode":"cec", "validator_count":4,
                "wallets":["alice","bob"], "nam_owners":owners, "pndr_local_authorization":true,
                "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,
                    "max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":16},
                "local":{"checkpoint_interval_ms":15000,"proof_workers":1,"initializer_proof_threads":8,
                    "verification_workers":1,"node_proof_threads":1,"collector_workers":1,
                    "max_pending":32,"max_per_peer":4,"request_timeout_ms":2000,"engine_workers":1}
            }),
        )?;
        println!(
            "COMPONENT_OWNERS_PREPARED plan={}",
            root.join("plan.json").display()
        );
        return Ok(());
    }
    assert_eq!(phase, "payment", "ONLY_OWNERS_OR_PAYMENT_PHASE");
    assert!(
        !root.join("payment.bin").try_exists()?,
        "ORIGINAL_CANDIDATE_ALREADY_RETAINED_NO_REPROOF"
    );
    assert_eq!(root.canonicalize()?, root);
    let meta = fs::symlink_metadata(&root)?;
    assert!(meta.is_dir() && !meta.file_type().is_symlink());
    assert_eq!(meta.mode() & 0o077, 0);
    assert_eq!(meta.uid(), owner()?);
    let run = root.join("run");
    assert_eq!(run.canonicalize()?, run);
    let manifest = private_json(&run.join("manifest.json"), 4 * 1024 * 1024)?;
    let sentinel = private_json(&run.join("RUN-SENTINEL.json"), 65536)?;
    assert_eq!(sentinel["canonical_path"], run.to_str().unwrap());
    assert_eq!(manifest["run_id"], sentinel["run_id"]);
    assert_eq!(manifest["validators"].as_array().unwrap().len(), 4);
    assert!(
        private_json(&run.join("processes.json"), 65536)?["processes"]
            .as_array()
            .unwrap()
            .is_empty()
    );
    assert!(
        !run.join("LOCAL-APP-TEST.json").try_exists()?,
        "UNUSED_COMPONENT_FIXTURE_REQUIRED"
    );
    for index in 0..4 {
        native_zero(&run, index)?;
    }
    let profile = NamProfileFiles::load(&run.join("profile"))?;
    let genesis = ApplicationGenesis::load_nam_local(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        cec_api::id(manifest["engine_genesis_sha256"].as_str().unwrap())?,
        cec_api::id(manifest["config_hash_hex"].as_str().unwrap())?,
        profile.artifacts(),
        profile.trust(),
        &fs::read(run.join("pndr-local-authorization.json"))?,
    )?;
    assert_eq!(genesis.ledger().descriptor().roster().len(), 4);
    assert_eq!(genesis.ledger().descriptor().roster().quorum(), 3);
    let plan = private_json(&root.join("plan.json"), 65536)?;
    // Two independently funded genuine transfers have the same proof/resource
    // shape. The second fee is higher, so dispatch order cannot be explained by
    // acceptance order or different candidate-local work.
    for (name, amount, fee, filename) in [
        ("alice", 1000, 1, "payment.bin"),
        ("reserve", 100, 9, "contender.bin"),
    ] {
        assert!(!root.join(filename).try_exists()?, "NO_CANDIDATE_REPROOF");
        let mut seed = [0; 32];
        private_file(&root.join(format!("{name}.seed")), 32)?.read_exact(&mut seed)?;
        let result = (|| -> TestResult<Vec<u8>> {
            let secret = cec_wallet::nam_spending_secret(&seed)?;
            let owner = cec_wallet::nam_owner_from_seed(&seed)?;
            assert_eq!(plan["nam_owners"][name], hex::encode(owner));
            let bob = cec_nam::note::FieldBytes::new(cec_api::id(
                plan["nam_owners"]["bob"].as_str().unwrap(),
            )?)?;
            let ledger = genesis.ledger();
            let current = ledger.descriptor().nam_genesis();
            let positions = (0..current.commitments().len())
                .filter(|i| {
                    current.opening(*i).is_ok_and(|note| {
                        note.asset == NATIVE && note.owner.bytes() == owner && note.amount == amount
                    })
                })
                .collect::<Vec<_>>();
            assert_eq!(positions.len(), 1, "ONE_ORIGINAL_CEC_ALLOCATION");
            let position = positions[0];
            let input = current.opening(position)?;
            let witness = SpendWitness::new(
                input.clone(),
                secret.field(),
                ledger.tree().nam_witness(position as u64)?,
            )?;
            let outputs = [
                Opening::new(NATIVE, 10, bob)?,
                Opening::new(NATIVE, input.amount - 10 - fee, input.owner)?,
            ];
            let candidate = Prover::new(profile.artifacts())?.build(
                current.context(),
                TransferKind::Payment,
                vec![witness],
                &outputs,
                fee,
            )?;
            let checked = ledger.verify_payment(&genesis.crypto(), &candidate)?;
            assert_eq!(checked.nullifiers().len(), 1);
            assert_eq!(checked.commitments().len(), 2);
            assert_eq!(checked.fee(), fee);
            println!(
                "COMPONENT_GENUINE_CANDIDATE tx={} sha256={} fee={} inputs=1 outputs=2 scope=offline_application_only_no_native_engines",
                hex::encode(checked.tx_id()),
                hex::encode(Sha256::digest(&candidate)),
                fee,
            );
            Ok(candidate)
        })();
        seed.fill(0);
        component_private_new(&root.join(filename), &result?)?;
    }
    // Preparation never opens/signs with validator writers; the consuming case
    // independently requires pristine height0, no reservations and no outbox.
    for index in 0..4 {
        native_zero(&run, index)?;
    }
    println!(
        "COMPONENT_FIXTURE_READY CEC_NODE_LOW_DISK_RUN={} CEC_NODE_LOW_DISK_PAYMENT={} CEC_NODE_ADMISSION_CONTENDER={}",
        run.display(),
        root.join("payment.bin").display(),
        root.join("contender.bin").display()
    );
    Ok(())
}

#[cfg(feature = "pndr-local-network-candidate")]
fn component_private_new(path: &Path, bytes: &[u8]) -> TestResult {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(0x20000)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("COMPONENT_PARENT")?)?.sync_all()?;
    Ok(())
}
