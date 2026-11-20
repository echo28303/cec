//! One retained fresh B10 integration: genuine proofs and guarded writers,
//! ordinary Node and ABCI interfaces, scripted signed-offline native history.
//! Test-only readiness and a broadcast queue never stand in for financial duty.
#![allow(dead_code, unused_imports)]
use super::*;
use cec_abci::{
    NativeApplication,
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    native_messages::*,
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    pndr_dpos_b10_binding as selected,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, LedgerError, NativePower};
use cec_nam::{
    dpos::admin::{ControlAction, ControlRequest},
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::{Artifacts, SpendWitness, TransferKind},
};
use cec_network::fixed;
use cec_store::{ProvisionedIdentity, StoreError, VoteOutcome, WriterConfig, WriterResourceLimits};
use ed25519_dalek::{Signer, SigningKey};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::AtomicBool,
    thread,
};
#[path = "../../cec-store/tests/nam/fixture.rs"]
mod base;
mod financial {
    use super::base::*;
    use cec_core::{certificate::Roster, handover::Capacity};
    use cec_store::VoteOutcome;
    include!("../../cec-store/tests/nam/financial_fixture.rs");
}
#[path = "../../cec-abci/src/s07_fixture.rs"]
mod signed;

fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
fn retain(path: &Path, bytes: &[u8]) {
    let mut file = OpenOptions::new()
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
}
fn retain_json(path: &Path, value: &Value) {
    retain(path, &serde_json::to_vec_pretty(value).unwrap());
}
fn fresh(root: &Path, name: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    retain(&root.join(name), &bytes);
    bytes
}
fn fresh_field(root: &Path, name: &str) -> FieldBytes {
    let mut bytes = [0; 32];
    getrandom::fill(&mut bytes).unwrap();
    bytes[30..].fill(0);
    bytes[0] |= 1;
    let field = FieldBytes::new(bytes).unwrap();
    assert!(note::owner(field.field()).is_ok());
    retain(&root.join(name), &bytes);
    bytes.fill(0);
    field
}
fn id(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
fn powers(ledger: &Ledger, height: u64) -> Vec<NativePower> {
    let mut rows = ledger
        .staking()
        .unwrap()
        .authority_at(height)
        .unwrap()
        .iter()
        .map(|p| NativePower {
            consensus: p.consensus,
            power: p.power,
        })
        .collect::<Vec<_>>();
    rows.sort_by_key(|p| p.consensus);
    rows
}
fn limits() -> WriterResourceLimits {
    // Retain the existing 16GiB journal envelope including B03 H01 headroom.
    WriterResourceLimits {
        proof_workers: 1,
        queued_verifications: 4,
        max_pending_votes: 64,
        ..Default::default()
    }
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-v{i}")),
        identity: root.join(format!("writer-v{i}")),
    }
}

/// Only broadcast acknowledgement is simulated: exact bytes are queued, with
/// no access to a ledger, signer, checkpoint commit, or financial permission.
struct SubmissionQueue {
    address: SocketAddr,
    entries: Arc<Mutex<Vec<Vec<u8>>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl SubmissionQueue {
    fn new() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let entries = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(AtomicBool::new(false));
        let captured = entries.clone();
        let stopping = stop.clone();
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("queue listener: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut raw = Vec::new();
                let (end, length) = loop {
                    let mut buffer = [0; 4096];
                    let n = stream.read(&mut buffer).unwrap();
                    assert!(n > 0 && raw.len() + n <= 2 * 1024 * 1024);
                    raw.extend_from_slice(&buffer[..n]);
                    if let Some(end) = raw.windows(4).position(|b| b == b"\r\n\r\n") {
                        let header = std::str::from_utf8(&raw[..end]).unwrap();
                        let length = header
                            .lines()
                            .find_map(|line| {
                                let (name, value) = line.split_once(':')?;
                                name.eq_ignore_ascii_case("content-length")
                                    .then(|| value.trim().parse::<usize>().unwrap())
                            })
                            .unwrap();
                        break (end + 4, length);
                    }
                };
                assert!(length <= 2 * 1024 * 1024);
                while raw.len() - end < length {
                    let mut buffer = [0; 4096];
                    let n = stream.read(&mut buffer).unwrap();
                    assert!(n > 0 && raw.len() + n <= 2 * 1024 * 1024);
                    raw.extend_from_slice(&buffer[..n]);
                }
                let request: Value = serde_json::from_slice(&raw[end..end + length]).unwrap();
                assert_eq!(request["method"], "broadcast_tx_sync");
                captured.lock().unwrap().push(
                    cec_api::decode(request["params"]["tx"].as_str().unwrap(), 2 * 1024 * 1024)
                        .unwrap(),
                );
                let body = br#"{"jsonrpc":"2.0","id":1,"result":{"code":0}}"#;
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n", body.len()).unwrap();
                stream.write_all(body).unwrap();
            }
        });
        Self {
            address,
            entries,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for SubmissionQueue {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}

async fn node(
    writer: Arc<DurableWriter>,
    genesis: Arc<ApplicationGenesis>,
    root: &Path,
    index: usize,
    queue: &SubmissionQueue,
) -> Arc<Node> {
    let mut transport =
        fs::read(root.join(format!("genesis-signing/transport-key-{index}.request"))).unwrap();
    let key = libp2p::identity::Keypair::from_protobuf_encoding(&transport).unwrap();
    transport.fill(0);
    let own_peer = key.public().to_peer_id();
    assert_eq!(
        own_peer,
        genesis.ledger().descriptor().members()[index].transport_peer_id
    );
    let loopback: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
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
    .await
    .unwrap();
    let handle = network.handle.clone();
    let address = network.listen_address.clone();
    network.shutdown().await;
    assert_eq!(
        handle.set_route(own_peer, loopback),
        Err(fixed::NetworkError::Busy)
    );
    let socket = match address.iter().collect::<Vec<_>>().as_slice() {
        [
            libp2p::multiaddr::Protocol::Ip4(ip),
            libp2p::multiaddr::Protocol::Tcp(port),
        ] => SocketAddr::from((*ip, *port)),
        _ => panic!("component listener is not loopback"),
    };
    assert!(socket.ip().is_loopback());
    drop(TcpListener::bind(socket).unwrap());
    Arc::new(Node {
        writer,
        genesis: genesis.clone(),
        descriptor: genesis.ledger().descriptor().clone(),
        context: genesis.ledger().context(),
        own_peer,
        network: handle,
        engine: engine::Engine {
            address: queue.address,
            max_response: 1024,
            expected_chain_id: genesis.ledger().chain_id(),
            expected_node_id: "component-broadcast-queue".into(),
        },
        // Honest test-only observation; durable writer authority remains real.
        ready: AtomicBool::new(true),
        b06_financial: None,
        awaiting_a8_financial_binding: AtomicBool::new(false),
        workers: Arc::new(Semaphore::new(2)),
        readers: Arc::new(Semaphore::new(1)),
        fee_collectors: Arc::new(Semaphore::new(1)),
        admission: admission::Registry::new(genesis.ledger().descriptor(), 4, 1).unwrap(),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: "Bearer b10-component-unused".into(),
        run_id: "admission-01".into(),
        provenance: health::provenance().unwrap(),
        #[cfg(feature = "pndr-local-network-candidate")]
        operational_launch: None,
        database: config(root, index).database,
        minimum_free_disk_bytes: 1,
        anchor_sync: anchor_sync::Shared::new().unwrap(),
        p5_stage: Mutex::new(None),
    })
}
async fn peer_vote(
    node: &Arc<Node>,
    payment: &[u8],
    reserve: Option<&[u8]>,
) -> cec_api::Result<Vote> {
    let kind = if reserve.is_some() { 3 } else { 1 };
    let mut body = vec![];
    put_bytes(&mut body, payment).unwrap();
    if let Some(reserve) = reserve {
        put_bytes(&mut body, reserve).unwrap();
    }
    let request = fixed::encode(
        &node.context,
        kind,
        [kind; 16],
        &body,
        node.descriptor.limits().max_frame_bytes,
    )
    .unwrap();
    let request_copy = request.clone();
    let target = node.clone();
    let (response_kind, response) = node
        .blocking(move || peer::handle(target, &request_copy))
        .await?;
    assert_eq!(response_kind, kind + 1);
    peer::validate_response_emission(
        &node.context,
        node.descriptor.limits().max_frame_bytes,
        &request,
        response_kind,
        &response,
        |vote| {
            node.writer
                .validate_signed_vote_emission(vote)
                .map_err(error::store)
        },
    )?;
    Vote::decode(&response).map_err(error::core)
}
fn certificate(ledger: &Ledger, phase: Phase, votes: &[Vote]) -> Certificate {
    Certificate::collect(
        &ledger.context(),
        &ledger.cec_roster_at(ledger.height() + 1).unwrap(),
        phase,
        votes[0].tx,
        votes,
    )
    .unwrap()
}
fn receipt(payment: &[u8], reserve: &Certificate, publish: &Certificate) -> (Vec<u8>, Vec<u8>) {
    let raw = Receipt::encode_selected(payment, reserve, publish, ReceiptProfile::Nam).unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &raw).unwrap();
    (raw, entry)
}

struct History {
    root: PathBuf,
    engine: PathBuf,
    helper: PathBuf,
    genesis: Arc<ApplicationGenesis>,
    rpc: signed::PublicRpc,
    driver: signed::Driver,
    writers: Vec<Arc<DurableWriter>>,
}
impl History {
    fn reopen(&mut self, index: usize) {
        let old = self.writers.remove(index);
        assert_eq!(
            Arc::strong_count(&old),
            1,
            "return Node/application ownership before reopen"
        );
        drop(old);
        let verifier = self
            .genesis
            .ledger()
            .replay_history_verifier(&self.root.join("public/blocks"))
            .unwrap();
        let writer = DurableWriter::open_nam_with_limits_and_replay_history(
            config(&self.root, index),
            self.genesis.ledger().clone(),
            limits(),
            &verifier,
        )
        .unwrap();
        self.writers.insert(index, Arc::new(writer));
    }
    fn advance(&mut self, offered: Vec<Vec<u8>>, reopen_stage: bool) {
        let before = self.writers[0].snapshot().unwrap();
        let height = before.height() + 1;
        assert!(height <= 10);
        println!("B10_CHECKPOINT_BEGIN H{height}");
        let app = CecApplication::new_dpos_authority_continuity(
            self.writers[0].clone(),
            self.genesis.clone(),
            &self.engine,
            &self.rpc.url(),
        )
        .unwrap();
        for entry in &offered {
            assert_eq!(
                app.check_tx(RequestCheckTx {
                    tx: entry.clone().into(),
                    ..Default::default()
                })
                .code,
                0
            );
        }
        let seconds = 100 + selected::BLOCK_INTERVAL_MS / 1000 * (height - 1);
        let time = tendermint_proto::google::protobuf::Timestamp {
            seconds: seconds as i64,
            nanos: 123,
        };
        let proposed = app.prepare_proposal(RequestPrepareProposal {
            height: height as i64,
            time: Some(time.clone()),
            max_tx_bytes: 2_097_152,
            txs: offered.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        let entries = proposed.txs.iter().map(|e| e.to_vec()).collect::<Vec<_>>();
        let mut actual = entries.clone();
        actual.sort();
        let mut expected = offered;
        expected.sort();
        assert_eq!(
            actual, expected,
            "ordinary proposal retains all eligible exact entries"
        );
        let previous = powers(&before, height.saturating_sub(1).max(1));
        let current = powers(&before, height);
        let next = powers(&before, height + 1);
        let mut block = signed::BlockRequest::new(height, before.state_hash(), &entries);
        block.previous_validators = Some(&previous);
        block.current_validators = Some(&current);
        block.next_validators = Some(&next);
        block.time = Some((seconds, 123));
        let signed = self.driver.block(block);
        let hash = id(&signed["block_hash_hex"]);
        assert_eq!(
            app.process_proposal(RequestProcessProposal {
                height: height as i64,
                time: Some(time.clone()),
                hash: hash.to_vec().into(),
                txs: proposed.txs,
                ..Default::default()
            })
            .status,
            response_process_proposal::ProposalStatus::Accept as i32
        );
        let finalized = app.finalize_block(RequestFinalizeBlock {
            height: height as i64,
            time: Some(time),
            hash: hash.to_vec().into(),
            txs: entries.iter().cloned().map(Into::into).collect(),
            ..Default::default()
        });
        assert_eq!(finalized.tx_results.len(), entries.len());
        assert!(finalized.tx_results.iter().all(|r| r.code == 0));
        assert_eq!(self.writers[0].snapshot().unwrap().height(), height - 1);
        let record = self.writers[0].checkpoint_record(height).unwrap().unwrap();
        assert!(!record.committed);
        println!("B10_CHECKPOINT_STAGED H{height} writer0");
        let context = cec_ledger::BlockContext {
            height,
            time: record.time,
            engine_hash: Some(hash),
        };
        let native = record.native_input.as_ref().unwrap();
        // Reuse the actual finalized input; each distinct signer still owns
        // its separate full guarded history and native-validation boundary.
        for writer in self.writers.iter().skip(1) {
            assert_eq!(
                writer
                    .prepare_checkpoint_with_native_context(context, &entries, hash, native)
                    .unwrap()
                    .input_hash,
                record.input_hash
            );
        }
        if reopen_stage {
            drop(app);
            self.reopen(0);
            assert!(
                !self.writers[0]
                    .checkpoint_record(height)
                    .unwrap()
                    .unwrap()
                    .committed
            );
            self.writers[0]
                .commit_checkpoint(height, record.input_hash)
                .unwrap();
        } else {
            app.commit();
        }
        for writer in self.writers.iter().skip(1) {
            writer.commit_checkpoint(height, record.input_hash).unwrap();
        }
        let after = self.writers[0].snapshot().unwrap();
        assert_eq!(after.height(), height);
        println!("B10_CHECKPOINT_COMMITTED H{height} writers4");
        for writer in &self.writers {
            assert_eq!(writer.snapshot().unwrap().state_hash(), after.state_hash());
        }
        retain_json(
            &self.root.join(format!("observed-H{height}.json")),
            &json!({"height":height,"block":hex::encode(hash),"state":hex::encode(after.state_hash()),
            "financial_ready":self.writers[0].financial_handover_status().unwrap().ready,"signed_offline":true}),
        );
    }
}

fn transfer(
    f: &base::Fixture,
    ledger: &Ledger,
    root: &Path,
    name: &str,
    asset: [u8; 32],
    ordinal: u32,
    secret: FieldBytes,
    fee: u64,
    policy: AdmissionPolicy,
    owner: FieldBytes,
) -> Vec<u8> {
    let position = f
        .genesis
        .partition()
        .liquid_allocations()
        .iter()
        .position(|a| a.asset == asset && a.ordinal == ordinal)
        .unwrap();
    let opening = f.genesis.opening(position).unwrap();
    assert!(opening.owner == FieldBytes::from_field(note::owner(secret.field()).unwrap()));
    assert_eq!(
        ledger.commitments()[position],
        opening.commitment().unwrap().bytes()
    );
    let output = Opening::new(asset, opening.amount.checked_sub(fee).unwrap(), owner).unwrap();
    retain_json(
        &root.join(format!("requests/{name}.json")),
        &json!({"kind":"Transfer","asset":hex::encode(asset),"ordinal":ordinal,
        "input_commitment":hex::encode(opening.commitment().unwrap().bytes()),"output_commitment":hex::encode(output.commitment().unwrap().bytes()),"fee":fee,
        "admission":match policy { AdmissionPolicy::NoExpiration => json!({"kind":"NoExpiration"}), AdmissionPolicy::ThroughHeight(h) => json!({"kind":"ThroughHeight","height":h}), _ => panic!("new intent must be explicit") },
        "root":hex::encode(ledger.root()),"context":hex::encode(ledger.descriptor().nam_context().identity())}),
    );
    // Exact private witness/outputs are retained before proof, for reconciliation.
    retain_json(
        &root.join(format!("requests/{name}.private-witness.json")),
        &json!({"position":position,"input_asset":hex::encode(opening.asset),"input_amount":opening.amount,"input_owner":hex::encode(opening.owner.bytes()),
        "input_rho":hex::encode(opening.rho.bytes()),"output_asset":hex::encode(output.asset),"output_amount":output.amount,"output_owner":hex::encode(output.owner.bytes()),"output_rho":hex::encode(output.rho.bytes())}),
    );
    let witness = SpendWitness::new(
        opening,
        secret.field(),
        ledger.tree().nam_witness(position as u64).unwrap(),
    )
    .unwrap();
    let bytes = f
        .prover
        .build_with_admission(
            ledger.descriptor().nam_context(),
            TransferKind::Payment,
            vec![witness],
            &[output],
            fee,
            policy,
        )
        .unwrap();
    retain(&root.join(format!("requests/{name}.candidate")), &bytes);
    bytes
}

fn refuse_missing_local_capability(
    history: &mut History,
    fixture: &base::Fixture,
    initial: &Ledger,
    finite: &[u8],
    noexp: &[u8],
) {
    // Use the same unused original v3 identity and complete guarded store.
    // Only the ephemeral ledger capability differs; no key/state is reset.
    let original = history.writers.remove(3);
    assert_eq!(Arc::strong_count(&original), 1);
    drop(original);
    let unpermitted = Ledger::initialize_nam(
        &NativeCrypto::new(),
        fixture.artifacts.clone(),
        &fixture.descriptor,
        &fixture.genesis_bytes,
        &fixture.trust,
    )
    .unwrap();
    assert_eq!(unpermitted.context(), initial.context());
    assert_eq!(unpermitted.genesis_hash(), initial.genesis_hash());
    assert!(!unpermitted.descriptor().network_admission_allowed());
    {
        let guarded =
            DurableWriter::open_nam_with_limits(config(&history.root, 3), unpermitted, limits())
                .unwrap();
        let before = guarded.status().unwrap();
        for candidate in [finite, noexp] {
            assert!(matches!(
                guarded.reserve(candidate),
                Err(StoreError::FastPathDisabled)
            ));
        }
        assert_eq!(guarded.status().unwrap(), before);
        assert!(guarded.pending_votes().unwrap().is_empty());
    }
    let verifier = history
        .genesis
        .ledger()
        .replay_history_verifier(&history.root.join("public/blocks"))
        .unwrap();
    let restored = DurableWriter::open_nam_with_limits_and_replay_history(
        config(&history.root, 3),
        history.genesis.ledger().clone(),
        limits(),
        &verifier,
    )
    .unwrap();
    assert_eq!(restored.snapshot().unwrap().height(), 0);
    history.writers.insert(3, Arc::new(restored));
    println!("B10_MISSING_LOCAL_CAPABILITY_REFUSAL_PASS finiteAndNoExpiration newDuty0");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one owner-reviewed fresh B10 fixture with pinned helper/producer and exact retained area"]
async fn genuine_deadline_queue_partial_continuity_and_signed_replay() {
    let started = Instant::now();
    let root = PathBuf::from(std::env::var_os("CEC_B10_AREA").expect("exact fresh primary area"));
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let metadata = fs::symlink_metadata(&root).unwrap();
    assert!(metadata.is_dir() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.mode() & 0o777, 0o700);
    let helper = PathBuf::from(std::env::var_os("CEC_B10_HELPER").expect("pinned normal helper"));
    let producer =
        PathBuf::from(std::env::var_os("CEC_B10_FIXTURE_BIN").expect("pinned signed producer"));
    assert!(helper.is_absolute() && producer.is_absolute());
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = max_candidate + 16;
    let max_receipt = max_candidate + 680;
    let max_h2_bytes = 2 * max_marker + max_receipt;
    assert_eq!(selected::MAX_ORIGINALS, 4);
    assert_eq!(selected::MAX_ADMISSION_MARKERS, 2);
    assert!(11 <= selected::MAX_NATIVE_HEIGHT && 2 * selected::EPOCH_BLOCKS == 10);
    retain_json(
        &root.join("EXECUTION-BOUNDS.json"),
        &json!({
            "native_blocks_signed":11,"native_blocks_committed":10,"maximum_native_height":selected::MAX_NATIVE_HEIGHT,
            "candidate_count":4,"maximum_candidate_bytes_each":max_candidate,"maximum_all_candidate_bytes":4 * max_candidate,
            "marker_count":2,"maximum_all_marker_bytes":2 * max_marker,"receipt_count":3,"maximum_receipt_bytes_each":max_receipt,
            "maximum_H2_block_bytes":max_h2_bytes,"maximum_H4_block_bytes":2 * max_receipt,
            "unique_financial_votes":18,"maximum_votes_per_writer":6,"new_handover_signatures":0,
            "paid_fee_atoms":2,"native_input_atoms":30u64 * cec_nam::genesis_partition::TRILLION,
            "native_output_atoms":30u64 * cec_nam::genesis_partition::TRILLION - 2,
            "token_A_unchanged_atoms":700,"estimated_journal_writes_upper_bytes":16 * 1024 * 1024,
            "journal_limit_bytes":limits().max_journal_bytes,
            "headroom_gate":"actual normal B03 reserved completion credit plus16MiB must fit before any Reserve; no inherited capacity override",
            "proof_before_H1_exception":"exact queued-before-D1 experiment needs its genuine candidate at H0; no live chain startup selected"
        }),
    );
    // create_new refuses any restart of an attempted fixture. Failures retain
    // all custody/requests; continuation requires original-state reconciliation.
    retain_json(
        &root.join("EXECUTION-STARTED.json"),
        &json!({"schema":"cec-b10-p1-fresh-execution-v1","scope":"signed-offline component",
        "runtime_seconds":600,"cleanup_reserve_seconds":60,"committed_heights":10,"signed_follow_on":11,"originals":4,"markers":2,
        "plan":["H0 queue D1 token; noexp original; finite broadcast without permission","H1 empty","H2 two markers at D2 and noexp receipt","H2 finite v0 partial Reserve",
            "H3 late v1/v2 join, expired queued fresh refusal, reopen original","H4 finite+admin Stage/reopen/Commit","H5-H10 no financial signing","H11 signed state authentication"],
        "helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
    );
    for name in [
        "custody",
        "genesis-signing",
        "requests",
        "controls",
        "public",
    ] {
        private_dir(&root.join(name));
    }
    let custody = root.join("custody");
    let identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&root, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public: [_; 4] = std::array::from_fn(|i| identities[i].public_key());
    let native: [_; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh(&custody, &format!("native-{i}.seed")))
    });
    let operators: [_; 4] = std::array::from_fn(|i| {
        SigningKey::from_bytes(&fresh(&custody, &format!("operator-{i}.seed")))
    });
    let finalizer = SigningKey::from_bytes(&fresh(&custody, "finalizer.seed"));
    let successor = SigningKey::from_bytes(&fresh(&custody, "unused-successor.seed"));
    let spend = fresh_field(&custody, "liquid-owner.field");
    let bond = fresh_field(&custody, "bond-owner.field");
    let recipient = FieldBytes::from_field(
        note::owner(fresh_field(&custody, "recipient.field").field()).unwrap(),
    );
    // Unused public synthetic allocation owners from the shared fixture are
    // selected prospectively here; no predecessor signing history is copied.
    retain(
        &custody.join("synthetic-native-ordinal1.field"),
        &base::field(77).bytes(),
    );
    retain(
        &custody.join("synthetic-token-A-ordinal0.field"),
        &base::field(11).bytes(),
    );
    let keys = financial::OperationalEntryFixtureKeys {
        operators: &operators,
        finalizer: &finalizer,
        bond_secret: bond,
        network: fresh(&custody, "network.id"),
    };
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let mut sink = |purpose: &str, public: [u8; 32], message: &[u8], signature: Option<&[u8]>| {
        let suffix = if signature.is_some() {
            "response"
        } else {
            "request"
        };
        if purpose.starts_with("transport-key-") && signature.is_none() {
            retain(
                &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                message,
            );
        } else {
            retain_json(
                &root.join(format!("genesis-signing/{purpose}.{suffix}")),
                &json!({"public":hex::encode(public),"message":hex::encode(message),"signature":signature.map(hex::encode)}),
            );
        }
    };
    let (mut fixture, plan) =
        financial::fixture_with_operational_entry_keys_liquid_owner_and_sign_sink(
            &public,
            artifacts.clone(),
            &native,
            &keys,
            FieldBytes::from_field(note::owner(spend.field()).unwrap()),
            &mut sink,
        );
    let mut descriptor: Value = serde_json::from_slice(&fixture.descriptor).unwrap();
    descriptor["schema_version"] = json!(selected::DESCRIPTOR_SCHEMA);
    descriptor["staking"]["local_profile_hex"] = json!(hex::encode(selected::profile()));
    descriptor["staking"]["trust_seconds"] = json!(5 * 86400);
    descriptor["staking"]["evidence_seconds"] = json!(6 * 86400);
    descriptor["staking"]["unbonding_seconds"] = json!(7 * 86400);
    fixture.descriptor = cec_core::cj::encode(&descriptor).unwrap();
    fixture.trust.descriptor = cec_ledger::descriptor_digest(&fixture.descriptor);
    retain(&root.join("descriptor.json"), &fixture.descriptor);
    retain(&root.join("nam-genesis.bin"), &fixture.genesis_bytes);
    retain(&root.join("partition-plan.bin"), &plan.encode().unwrap());
    retain_json(
        &root.join("initialization-trust.json"),
        &json!({
            "genesis_artifact":hex::encode(fixture.trust.genesis.artifact),
            "proof":hex::encode(fixture.trust.genesis.proof),
            "policy":hex::encode(fixture.trust.genesis.policy),
            "descriptor":hex::encode(fixture.trust.descriptor)
        }),
    );
    let initial = fixture.ledger(&NativeCrypto::new());
    assert_eq!(
        initial.staking().unwrap().config().epoch_blocks(),
        selected::EPOCH_BLOCKS
    );
    assert!(max_h2_bytes <= initial.descriptor().limits().max_checkpoint_bytes);
    assert!(max_candidate <= initial.descriptor().limits().max_transaction_bytes);
    assert!(max_marker <= initial.descriptor().limits().max_frame_bytes);
    let authorization = cec_core::cj::encode(&json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,"local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor)})).unwrap();
    retain(&root.join("authorization.json"), &authorization);
    let mut driver = signed::Driver::with_retained_timeout(
        &producer,
        &root.join("public"),
        Duration::from_secs(540),
    );
    let initial_powers = powers(&initial, 1);
    let validators = native.iter().map(|key| json!({"seed_hex":hex::encode(key.to_bytes()),"power":initial_powers.iter().find(|p| p.consensus == key.verifying_key().to_bytes()).unwrap().power})).collect::<Vec<_>>();
    let app_state = EngineAppState {
        network_descriptor: fixture.descriptor.clone(),
        nam_genesis: fixture.genesis_bytes.clone(),
        config_hash: initial.context().config,
    };
    let init = driver.call(json!({"op":"init","chain_id":initial.chain_id(),"app_state_hex":hex::encode(app_state.encode().unwrap()),"app_hash_hex":hex::encode(initial.state_hash()),
        "validators":validators,"successor_seed_hex":hex::encode(successor.to_bytes())}));
    private_dir(&root.join("engine"));
    private_dir(&root.join("engine/config"));
    let engine = root.join("engine/config/genesis.json");
    retain(
        &engine,
        &fs::read(root.join("public/engine-genesis.json")).unwrap(),
    );
    let rpc = signed::PublicRpc::new(root.join("public/blocks"));
    // The offline verifier remains separately selected for signed replay;
    // actual ABCI callbacks use only the pinned local signed-history RPC.
    let mut operational_genesis = ApplicationGenesis::load_b10_local(
        &helper,
        &engine,
        &root.join("public/blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts.clone(),
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    operational_genesis
        .bind_b10_local_rpc(&engine, id(&init["genesis_sha256"]), &rpc.url())
        .unwrap();
    let genesis = Arc::new(operational_genesis);
    let writers = identities
        .into_iter()
        .enumerate()
        .map(|(i, identity)| {
            Arc::new(
                DurableWriter::create_nam_with_limits(
                    config(&root, i),
                    identity,
                    genesis.ledger().clone(),
                    limits(),
                )
                .unwrap(),
            )
        })
        .collect();
    let mut history = History {
        root: root.clone(),
        engine,
        helper,
        genesis: genesis.clone(),
        rpc,
        driver,
        writers,
    };
    assert!(
        history
            .writers
            .iter()
            .all(|writer| writer.financial_handover_status().unwrap().ready)
    );
    for (i, writer) in history.writers.iter().enumerate() {
        let status = writer.financial_handover_status().unwrap();
        assert!(
            status
                .reserved_journal_bytes
                .checked_add(16 * 1024 * 1024)
                .unwrap()
                <= status.max_journal_bytes
        );
        retain_json(
            &root.join(format!("writer-v{i}-completion-headroom.json")),
            &json!({
                "reserved_completion_bytes":status.reserved_journal_bytes,"max_journal_bytes":status.max_journal_bytes,
                "anticipated_write_bound_bytes":16 * 1024 * 1024,"remaining_handovers":status.remaining_handovers
            }),
        );
    }
    let queue = SubmissionQueue::new();
    let finite = transfer(
        &fixture,
        &initial,
        &root,
        "finite",
        NATIVE,
        0,
        spend,
        1,
        AdmissionPolicy::ThroughHeight(2),
        recipient,
    );
    let noexp = transfer(
        &fixture,
        &initial,
        &root,
        "noexp",
        NATIVE,
        1,
        base::field(77),
        1,
        AdmissionPolicy::NoExpiration,
        recipient,
    );
    let expired = transfer(
        &fixture,
        &initial,
        &root,
        "expired",
        base::A,
        0,
        base::field(11),
        0,
        AdmissionPolicy::ThroughHeight(1),
        recipient,
    );
    let pool = plan
        .registrations
        .iter()
        .find(|p| p.registration.operator == operators[0].verifying_key().to_bytes())
        .unwrap()
        .registration
        .pool;
    let request = ControlRequest {
        context: initial
            .descriptor()
            .retirement_context(initial.staking().unwrap()),
        nam_context: initial.descriptor().nam_context().identity(),
        pool,
        request_id: fresh(&custody, "admin-request.id"),
        sequence: 1,
        action: ControlAction::Metadata {
            metadata: "B10 finite owner authorization".into(),
        },
    };
    retain(
        &root.join("requests/admin.request"),
        &request.encode().unwrap(),
    );
    let mut admin = fixture
        .prover
        .funded_with_admission(
            initial.descriptor().nam_context(),
            Kind::DposAdmin {
                statement: request.encode().unwrap(),
            },
            vec![],
            &[],
            0,
            FieldBytes::new(initial.root()).unwrap(),
            AdmissionPolicy::ThroughHeight(2),
        )
        .unwrap();
    retain(
        &root.join("requests/admin.body"),
        &admin.body.encode().unwrap(),
    );
    retain(&root.join("requests/admin.proof"), &admin.proof);
    let message = admin.authorization_message().unwrap();
    retain(&root.join("requests/admin.authorization"), &message);
    admin.signature = Some(operators[0].sign(&message).to_bytes());
    let admin = admin.encode().unwrap();
    retain(&root.join("requests/admin.candidate"), &admin);
    for bytes in [&finite, &noexp, &expired, &admin] {
        genesis
            .ledger()
            .verify_payment_admission(&history.writers[0].crypto(), bytes)
            .unwrap();
    }
    // Deadline changes preserve the real context and proof/signature, so these
    // refusals specifically establish owner binding rather than profile refusal.
    for (name, policy) in [
        ("extended", AdmissionPolicy::ThroughHeight(3)),
        ("removed", AdmissionPolicy::NoExpiration),
    ] {
        let mut changed = Candidate::decode(&finite).unwrap();
        changed.body.admission = policy;
        let changed = changed.encode().unwrap();
        retain(&root.join(format!("controls/{name}.candidate")), &changed);
        assert!(matches!(
            genesis
                .ledger()
                .verify_payment_admission(&history.writers[0].crypto(), &changed),
            Err(LedgerError::Crypto(cec_crypto::CryptoError::Nam(
                cec_nam::Reject::Proof
            ))) | Err(LedgerError::Nam(cec_nam::Reject::Proof))
        ));
        let mut changed = Candidate::decode(&admin).unwrap();
        changed.body.admission = policy;
        assert!(matches!(
            genesis
                .ledger()
                .verify_payment_admission(&history.writers[0].crypto(), &changed.encode().unwrap()),
            Err(LedgerError::Staking(cec_nam::dpos::Reject::Authorization))
                | Err(LedgerError::Crypto(cec_crypto::CryptoError::Nam(
                    cec_nam::Reject::Authorization
                )))
                | Err(LedgerError::Nam(cec_nam::Reject::Authorization))
        ));
    }
    let mut stripped = Candidate::decode(&finite).unwrap();
    stripped.body.admission = AdmissionPolicy::HistoricalNam2;
    assert!(
        genesis
            .ledger()
            .verify_payment_admission(&history.writers[0].crypto(), &stripped.encode().unwrap())
            .is_err()
    );
    let mut crossed = Candidate::decode(&finite).unwrap();
    crossed.body.context.policy[0] ^= 1;
    assert!(
        genesis
            .ledger()
            .verify_payment_admission(&history.writers[0].crypto(), &crossed.encode().unwrap())
            .is_err()
    );
    let marker = cec_ledger::admission::encode(&finite).unwrap();
    let admin_marker = cec_ledger::admission::encode(&admin).unwrap();
    retain(&root.join("requests/finite.admission"), &marker);
    retain(&root.join("requests/admin.admission"), &admin_marker);
    refuse_missing_local_capability(&mut history, &fixture, &initial, &finite, &noexp);
    let mut nodes = Vec::new();
    for i in 0..4 {
        nodes.push(
            node(
                history.writers[i].clone(),
                genesis.clone(),
                &root,
                i,
                &queue,
            )
            .await,
        );
    }
    let expired_id = Candidate::decode(&expired).unwrap().identity().unwrap();
    assert_eq!(
        nodes[0]
            .submit_payment(cec_api::encode(&expired))
            .await
            .unwrap()["status"],
        "PENDING_UNKNOWN"
    );
    let before = history.writers[0].status().unwrap();
    assert!(matches!(
        collector::phase(
            nodes[0].clone(),
            Arc::new(finite.clone()),
            None,
            Phase::Reserve,
            0,
            Arc::new(publish_reference::Preferences::default())
        )
        .await,
        Err(Code::NotReady)
    ));
    assert_eq!(queue.entries.lock().unwrap().as_slice(), &[marker.clone()]);
    assert_eq!(
        history.writers[0].status().unwrap(),
        before,
        "broadcast success creates no financial permission"
    );
    assert_eq!(
        peer_vote(&nodes[0], &finite, None).await,
        Err(Code::NotReady)
    );
    let mut reserve = vec![];
    let mut publish = vec![];
    for i in 0..3 {
        let n = &nodes[i];
        reserve.push(peer_vote(&n, &noexp, None).await.unwrap());
    }
    let noexp_rc = certificate(&initial, Phase::Reserve, &reserve);
    for i in 0..3 {
        let n = &nodes[i];
        publish.push(
            peer_vote(&n, &noexp, Some(&noexp_rc.encode().unwrap()))
                .await
                .unwrap(),
        );
    }
    let (noexp_receipt, noexp_entry) = receipt(
        &noexp,
        &noexp_rc,
        &certificate(&initial, Phase::Publish, &publish),
    );
    retain(&root.join("requests/noexp.receipt"), &noexp_receipt);
    history.advance(vec![], false);
    history.advance(vec![marker.clone(), admin_marker, noexp_entry], false);
    let native_outputs = original_native_outputs(&root, &finite, &noexp);
    for writer in &history.writers {
        assert!(writer.reservation_admitted(&finite).unwrap());
    }
    // Malformed permission heights cannot enter through canonical state decode.
    // This is a public byte copy, never an altered private writer directory.
    let permitted = history.writers[0].snapshot().unwrap();
    let finite_id = Candidate::decode(&finite).unwrap().identity().unwrap();
    let mut encoded = permitted.staking().unwrap().encode().unwrap();
    let mut row = finite_id.to_vec();
    row.extend(2u64.to_le_bytes());
    let offsets = encoded
        .windows(row.len())
        .enumerate()
        .filter_map(|(i, b)| (b == row.as_slice()).then_some(i))
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 1);
    encoded[offsets[0] + 32..offsets[0] + 40].fill(0);
    retain(
        &root.join("controls/corrupt-permission-height-zero.staking"),
        &encoded,
    );
    assert!(
        cec_ledger::staking::State::decode(
            &fixture.genesis,
            &fixture.trust.genesis,
            permitted.staking().unwrap().config(),
            &encoded
        )
        .is_err()
    );

    assert_eq!(
        collector::ensure_reservation_admission(&nodes[0], &finite).await,
        Ok(())
    );
    println!("B10_FINITE_PARTIAL_BEGIN H2 committedPermissionH2");
    let original_vote = peer_vote(&nodes[0], &finite, None).await.unwrap();
    retain(
        &root.join("requests/finite.partial-v0.vote"),
        &original_vote.encode(),
    );
    println!("B10_FINITE_PARTIAL_RETAINED H2 votes1");
    assert_eq!(
        peer::status(&nodes[0], original_vote.tx).unwrap().0,
        peer::PENDING
    );
    assert!(
        !history.writers[1]
            .historical_payment_duties(original_vote.tx)
            .unwrap()
            .local_reservation,
        "empty local state does not erase remote duty"
    );
    history.advance(vec![], false);
    println!("B10_EXPIRED_QUEUE_REFUSAL_BEGIN H3 exactOriginal");

    assert!(
        nodes[0].admission.contains(&expired_id).unwrap(),
        "same H0 queue survives beyond D1"
    );
    let lease = nodes[0].next_admitted().await.unwrap();
    assert_eq!(lease.checked().id, expired_id);
    assert_eq!(lease.checked().bytes.as_ref(), expired.as_slice());
    let before = history.writers[0].status().unwrap();
    let empty_duty = history.writers[0]
        .historical_payment_duties(expired_id)
        .unwrap();
    assert_eq!(
        peer_vote(&nodes[0], &expired, None).await,
        Err(Code::InvalidAuthorization)
    );
    assert!(matches!(
        collector::phase(
            nodes[0].clone(),
            Arc::new(lease.checked().bytes.to_vec()),
            None,
            Phase::Reserve,
            0,
            Arc::new(publish_reference::Preferences::default())
        )
        .await,
        Err(Code::NotReady)
    ));
    assert_eq!(history.writers[0].status().unwrap(), before);
    assert_eq!(
        history.writers[0]
            .historical_payment_duties(expired_id)
            .unwrap(),
        empty_duty
    );
    println!("B10_EXPIRED_QUEUE_REFUSAL_PASS H3 newDuty0");
    assert_eq!(
        peer::status(&nodes[0], expired_id).unwrap().0,
        peer::UNKNOWN
    );
    let expired_marker = cec_ledger::admission::encode(&expired).unwrap();
    let committed = history.writers[0].snapshot().unwrap();
    assert!(matches!(
        committed.validate_checkpoint_entry_with_context(
            &history.writers[0].crypto(),
            committed.block_context(),
            &expired_marker
        ),
        Err(LedgerError::AdmissionExpired)
    ));
    drop(lease);
    drop(nodes.remove(0));
    history.reopen(0);
    nodes.insert(
        0,
        node(
            history.writers[0].clone(),
            genesis.clone(),
            &root,
            0,
            &queue,
        )
        .await,
    );
    let before = history.writers[0].status().unwrap();
    assert_eq!(
        peer_vote(&nodes[0], &finite, None).await.unwrap().encode(),
        original_vote.encode()
    );
    assert_eq!(
        history.writers[0].status().unwrap(),
        before,
        "exact reopen retry adds no intent or fee"
    );
    let mut finite_reserve = vec![original_vote];
    println!("B10_DELAYED_ORIGINAL_CERTIFICATE_BEGIN H3");
    for i in 1..3 {
        let n = &nodes[i];
        finite_reserve.push(peer_vote(&n, &finite, None).await.unwrap());
    }
    let current = history.writers[0].snapshot().unwrap();
    let finite_rc = certificate(&current, Phase::Reserve, &finite_reserve);
    println!("B10_DELAYED_ORIGINAL_CERTIFICATE_PASS H3 votes3");
    retain(
        &root.join("requests/finite.reserve"),
        &finite_rc.encode().unwrap(),
    );
    let mut forged_rc = finite_rc.encode().unwrap();
    *forged_rc.last_mut().unwrap() ^= 1;
    let before = history.writers[0].status().unwrap();
    assert!(
        peer_vote(&nodes[0], &finite, Some(&forged_rc))
            .await
            .is_err()
    );
    assert!(
        peer_vote(&nodes[0], &admin, Some(&finite_rc.encode().unwrap()))
            .await
            .is_err()
    );
    assert_eq!(history.writers[0].status().unwrap(), before);
    let mut finite_publish = vec![];
    let mut admin_reserve = vec![];
    for i in 0..3 {
        let n = &nodes[i];
        finite_publish.push(
            peer_vote(&n, &finite, Some(&finite_rc.encode().unwrap()))
                .await
                .unwrap(),
        );
        admin_reserve.push(peer_vote(&n, &admin, None).await.unwrap());
    }
    let admin_rc = certificate(&current, Phase::Reserve, &admin_reserve);
    let mut admin_publish = vec![];
    for i in 0..3 {
        let n = &nodes[i];
        admin_publish.push(
            peer_vote(&n, &admin, Some(&admin_rc.encode().unwrap()))
                .await
                .unwrap(),
        );
    }
    let (finite_receipt, finite_entry) = receipt(
        &finite,
        &finite_rc,
        &certificate(&current, Phase::Publish, &finite_publish),
    );
    let (admin_receipt, admin_entry) = receipt(
        &admin,
        &admin_rc,
        &certificate(&current, Phase::Publish, &admin_publish),
    );
    retain(&root.join("requests/finite.receipt"), &finite_receipt);
    retain(&root.join("requests/admin.receipt"), &admin_receipt);
    println!("B10_ORIGINAL_RECEIPTS_RETAINED H3 finiteAndAdmin");
    for writer in &history.writers {
        writer.learn_receipt(&finite_receipt).unwrap();
        writer.learn_receipt(&admin_receipt).unwrap();
    }
    drop(nodes);
    drop(queue);
    assert!(
        started.elapsed() < Duration::from_secs(480),
        "reserve cleanup within the600-second bound"
    );
    history.advance(vec![finite_entry, admin_entry], true);
    let settled = history.writers[0].snapshot().unwrap();
    assert_original_accounting(
        &settled,
        &initial,
        &[(&finite, 4), (&noexp, 2), (&admin, 4)],
        &expired,
        &native_outputs,
    );
    retain_json(
        &root.join("SETTLED-ORIGINAL-ACCOUNTING.json"),
        &json!({"height":4,"committed_originals":3,"spent_inputs":2,"paid_fee_atoms":2,
        "native_transfer_output_atoms":(30 * cec_nam::genesis_partition::TRILLION as u128 - 2).to_string(),"native_reward_subsidy_atoms":settled.staking().unwrap().funded_subsidy_atoms().to_string(),
        "expired_original":"writer refused without new duty; exact original remains globally uncertain","missing_local_capability_refusal":"PASS finite and NoExpiration with no durable duty"}),
    );
    assert_eq!(settled.collected_fees(), 0);
    assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 2);
    assert!(
        settled
            .fee_holdings()
            .values()
            .all(|holding| holding.amount == 0)
    );
    assert_eq!(settled.spends().len(), 2);
    assert_eq!(settled.staking().unwrap().control_receipts().count(), 1);
    let finite_id = Candidate::decode(&finite).unwrap().identity().unwrap();
    assert_eq!(settled.applied().get(&finite_id).unwrap().0, 4);
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .admission_permission(&finite_id)
            .unwrap(),
        Some(2)
    );
    let sequence = history.writers[0].status().unwrap().durable_sequence;
    let committed = history.writers[0].checkpoint_record(4).unwrap().unwrap();
    history.writers[0]
        .commit_checkpoint(4, committed.input_hash)
        .unwrap();
    assert_eq!(
        history.writers[0].status().unwrap().durable_sequence,
        sequence
    );
    assert_eq!(
        history.writers[0]
            .snapshot()
            .unwrap()
            .staking()
            .unwrap()
            .funded_fee_atoms(),
        2
    );
    // No new Reserve/Publish effects after H3: the later epoch changes retain
    // whatever H01 readiness the genuine existing writer rules require.
    for _ in 5..=10 {
        history.advance(vec![], false);
    }
    let final_state = history.writers[0].snapshot().unwrap();
    let previous = powers(&final_state, 10);
    let current = powers(&final_state, 11);
    let next = powers(&final_state, 12);
    let mut follow = signed::BlockRequest::new(11, final_state.state_hash(), &[]);
    follow.previous_validators = Some(&previous);
    follow.current_validators = Some(&current);
    follow.next_validators = Some(&next);
    follow.time = Some((220, 123));
    history.driver.block(follow);
    let replay_genesis = ApplicationGenesis::load_b10_local(
        &history.helper,
        &history.engine,
        &root.join("public/blocks"),
        id(&init["genesis_sha256"]),
        initial.context().config,
        artifacts,
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    println!("B10_SIGNED_REPLAY_BEGIN F10 authenticatedByH11");
    let replay = VerifiedReplay::replay_until(
        &replay_genesis,
        &history.helper,
        &history.engine,
        &root.join("public/blocks"),
        10,
        Instant::now() + Duration::from_secs(90),
    )
    .unwrap();
    assert_eq!(replay.ledger().state_hash(), final_state.state_hash());
    assert_original_accounting(
        replay.ledger(),
        &initial,
        &[(&finite, 4), (&noexp, 2), (&admin, 4)],
        &expired,
        &native_outputs,
    );
    assert_eq!(replay.ledger().collected_fees(), 0);
    assert_eq!(replay.ledger().staking().unwrap().funded_fee_atoms(), 2);
    assert_eq!(replay.ledger().spends().len(), 2);
    assert_eq!(
        replay
            .verify_follow_on_until(
                &replay_genesis,
                &history.helper,
                &history.engine,
                &root.join("public/blocks"),
                Instant::now() + Duration::from_secs(30)
            )
            .unwrap()
            .height,
        11
    );
    // A sender can alter DATA, but cannot backdate/cross an admission entry in
    // a genuine signed H2 block. Only public files are copied for this control.
    let altered = root.join("controls/crossed-public-blocks");
    private_dir(&altered);
    let mut modified = false;
    for entry in fs::read_dir(root.join("public/blocks")).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        assert!(metadata.is_file() && metadata.len() <= 4 * 1024 * 1024);
        let mut raw = fs::read(entry.path()).unwrap();
        if entry.file_name() == "block-2.json" {
            let mut block: Value = serde_json::from_slice(&raw).unwrap();
            let txs = block["block"]["data"]["txs"].as_array_mut().unwrap();
            let original = cec_api::encode(&marker);
            let selected = txs
                .iter_mut()
                .find(|tx| tx.as_str() == Some(&original))
                .unwrap();
            *selected = json!(cec_api::encode(&expired_marker));
            raw = serde_json::to_vec(&block).unwrap();
            modified = true;
        }
        retain(&altered.join(entry.file_name()), &raw);
    }
    assert!(modified);
    // Bind this control to the altered public source, so rejection must reach
    // native authentication rather than merely a mismatched history pathname.
    let altered_genesis = ApplicationGenesis::load_b10_local(
        &history.helper,
        &history.engine,
        &altered,
        id(&init["genesis_sha256"]),
        initial.context().config,
        fixture.artifacts.clone(),
        &fixture.trust,
        &authorization,
    )
    .unwrap();
    let rejected = VerifiedReplay::replay_until(
        &altered_genesis,
        &history.helper,
        &history.engine,
        &altered,
        2,
        Instant::now() + Duration::from_secs(30),
    )
    .err()
    .expect("crossed signed entry must refuse");
    fn helper_rejected(error: &cec_abci::observer::ReplayError) -> bool {
        match error {
            cec_abci::observer::ReplayError::Observed { source, .. } => helper_rejected(source),
            cec_abci::observer::ReplayError::Native(
                cec_ledger::native_verifier::NativeError::Rejected
                | cec_ledger::native_verifier::NativeError::Incomplete,
            ) => true,
            _ => false,
        }
    }
    assert!(
        helper_rejected(&rejected),
        "expected native cryptographic rejection, got {rejected:?}"
    );
    let native_refusal = confirm_native_data_hash_refusal(
        &root,
        &history.helper,
        &history.engine,
        &replay_genesis,
        &history.writers[0],
    );
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    history.reopen(0);
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    history.driver.finish();
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P1_SIGNED_OFFLINE_COMPONENT","elapsed_seconds":started.elapsed().as_secs_f64(),"final_height":10,"signed_follow_on_height":11,
        "scope":"genuine proofs, four guarded writers, Node queue/collector/peer, ABCI proposal/Finalize/Stage/reopen/Commit and signed replay; no live consensus",
        "originals":4,"committed_markers":2,"settled_originals":3,"paid_fee_atoms":2,"spent_inputs":2,"native_tamper_refusal":native_refusal,"retained_financial_phase_votes":18,"no_financial_signing_after_height":3,"final_state":hex::encode(final_state.state_hash())}),
    );
    assert!(
        started.elapsed() < Duration::from_secs(600),
        "cleanup overrun must be retained and reported"
    );
}

fn read_saved(root: &Path, relative: &str, maximum: u64) -> Vec<u8> {
    let path = root.join(relative);
    assert_eq!(path.canonicalize().unwrap(), path);
    let metadata = fs::symlink_metadata(&path).unwrap();
    assert!(metadata.is_file() && !metadata.file_type().is_symlink());
    assert_eq!(metadata.uid(), fs::metadata(root).unwrap().uid());
    assert_eq!(metadata.mode() & 0o077, 0);
    assert_eq!(metadata.nlink(), 1);
    assert!(metadata.len() <= maximum);
    fs::read(path).unwrap()
}

fn original_native_outputs(root: &Path, finite: &[u8], noexp: &[u8]) -> Vec<Opening> {
    let mut outputs = Vec::new();
    for (name, candidate) in [("finite", finite), ("noexp", noexp)] {
        let witness: Value = serde_json::from_slice(&read_saved(
            root,
            &format!("requests/{name}.private-witness.json"),
            4096,
        ))
        .unwrap();
        let opening = Opening {
            asset: id(&witness["output_asset"]),
            amount: witness["output_amount"].as_u64().unwrap(),
            owner: FieldBytes::new(id(&witness["output_owner"])).unwrap(),
            rho: FieldBytes::new(id(&witness["output_rho"])).unwrap(),
        };
        assert_eq!(opening.asset, NATIVE);
        let parsed = Candidate::decode(candidate).unwrap();
        assert_eq!(parsed.body.outputs.len(), 1);
        assert!(parsed.body.outputs[0] == opening.commitment().unwrap());
        outputs.push(opening);
    }
    assert_eq!(
        outputs
            .iter()
            .map(|output| u128::from(output.amount))
            .sum::<u128>(),
        30 * cec_nam::genesis_partition::TRILLION as u128 - 2
    );
    outputs
}

fn assert_original_accounting(
    ledger: &Ledger,
    initial: &Ledger,
    originals: &[(&[u8], u64)],
    expired: &[u8],
    native_outputs: &[Opening],
) {
    assert_eq!(ledger.committed_payments().len(), 3);
    assert_eq!(ledger.applied().len(), 3);
    assert_eq!(ledger.spends().len(), 2);
    assert_eq!(ledger.tree_size(), initial.tree_size() + 2);
    for (raw, height) in originals {
        let parsed = Candidate::decode(raw).unwrap();
        let tx = parsed.identity().unwrap();
        let found = ledger
            .committed_payments()
            .iter()
            .filter(|row| *row.payment().tx_id() == tx)
            .collect::<Vec<_>>();
        assert_eq!(found.len(), 1);
        assert_eq!(found[0].height(), *height);
        assert_eq!(found[0].payment().bytes(), *raw);
        assert_eq!(ledger.applied().get(&tx).unwrap().0, *height);
        for (i, output) in parsed.body.outputs.iter().enumerate() {
            assert_eq!(
                ledger.commitments()[found[0].first_position() as usize + i],
                output.bytes()
            );
        }
        for nullifier in &parsed.body.nullifiers {
            assert_eq!(ledger.spends().get(&nullifier.bytes()), Some(&tx));
        }
    }
    let expired = Candidate::decode(expired).unwrap();
    assert!(!ledger.applied().contains_key(&expired.identity().unwrap()));
    for nullifier in &expired.body.nullifiers {
        assert!(!ledger.spends().contains_key(&nullifier.bytes()));
    }
    assert_eq!(
        native_outputs
            .iter()
            .map(|o| u128::from(o.amount))
            .sum::<u128>(),
        30 * cec_nam::genesis_partition::TRILLION as u128 - 2
    );
    let supply = ledger.registry().native();
    let prior = initial.registry().native();
    assert_eq!(supply.genesis_issued, prior.genesis_issued);
    assert_eq!(supply.burned, prior.burned);
    assert_eq!(supply.precision, prior.precision);
    assert_eq!(
        supply.eligible_rewards,
        prior.eligible_rewards + ledger.height()
    );
    let subsidy = ledger.staking().unwrap().funded_subsidy_atoms();
    assert_eq!(supply.future_issued, prior.future_issued + subsidy);
    assert_eq!(ledger.issued(), initial.issued() + subsidy);
    assert!(ledger.registry().tokens() == initial.registry().tokens());
    assert_eq!(ledger.collected_fees(), 0);
    assert_eq!(ledger.staking().unwrap().funded_fee_atoms(), 2);
}

/// Inspect the same altered H2 through the normal keyed helper. A missing
/// streaming frame counts as a tamper refusal only with this precise native
/// cryptographic diagnostic, never merely a crash, timeout or format refusal.
fn confirm_native_data_hash_refusal(
    root: &Path,
    helper: &Path,
    engine: &Path,
    genesis: &ApplicationGenesis,
    writer: &DurableWriter,
) -> Value {
    use std::{
        os::fd::AsRawFd,
        process::{Command, Stdio},
    };
    assert!(genesis.ledger().descriptor().dpos_b10_local());
    let h1 = writer.checkpoint_record(1).unwrap().unwrap();
    let h2 = writer.checkpoint_record(2).unwrap().unwrap();
    assert!(h1.committed && h2.committed);
    let native = h2.native_input.as_ref().unwrap();
    let wire = |rows: &[NativePower]| {
        rows.iter()
            .map(|row| json!({"consensus_key_hex":hex::encode(row.consensus),"power":row.power}))
            .collect::<Vec<_>>()
    };
    let input = serde_json::to_vec(&json!({"current_validators":wire(&native.current),"next_validators":wire(&native.next),
        "last_commit_validators":wire(&h1.native_input.as_ref().unwrap().current),"app_hash_hex":hex::encode(h2.previous_hash)})).unwrap();
    // The raw diagnostic intentionally does not change NativeProcess error
    // vocabulary. Pin its separate test-only execution to the compiled normal
    // lock and hold that exact inode across the bounded child invocation.
    let lock: Value = serde_json::from_slice(include_bytes!(
        "../../../artifacts/abci-observer-b10-lock.json"
    ))
    .unwrap();
    assert_eq!(lock["capability"], "cec-dpos-b10-admission-v1");
    let mut executable = fs::File::open(helper).unwrap();
    let mut digest = Sha256::new();
    loop {
        let mut buffer = [0; 64 * 1024];
        let n = executable.read(&mut buffer).unwrap();
        if n == 0 {
            break;
        }
        digest.update(&buffer[..n]);
    }
    let helper_sha = hex::encode(digest.finalize());
    assert_eq!(lock["binary_sha256"], helper_sha);
    let inode = format!("/proc/{}/fd/{}", std::process::id(), executable.as_raw_fd());
    let time = h2.time.unwrap();
    let mut child = Command::new("timeout")
        .args([
            "--signal=TERM",
            "--kill-after=1s",
            "10s",
            &inode,
            "--cec-dpos-b03-authority-continuity",
            "--inspect-finalized-block",
            "--genesis",
        ])
        .arg(engine)
        .args([
            "--genesis-sha256",
            &hex::encode(genesis.engine_sha256()),
            "--blocks",
        ])
        .arg(root.join("controls/crossed-public-blocks"))
        .args([
            "--expected-block-hash",
            &hex::encode(h2.engine_block_hash),
            "--height",
            "2",
            "--time-seconds",
            &time.seconds.to_string(),
            "--time-nanos",
            &time.nanos.to_string(),
        ])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(&input).unwrap();
    let output = child.wait_with_output().unwrap();
    assert!(!output.status.success());
    assert!(output.stdout.is_empty());
    assert!(output.stderr.len() <= 64 * 1024);
    let stderr = String::from_utf8(output.stderr).unwrap();
    assert!(
        stderr.contains("wrong Header.DataHash"),
        "native tamper diagnostic must identify Header.DataHash"
    );
    json!({"status":"PASS_NATIVE_DATAHASH_REFUSAL","height":2,
        "exit_code":output.status.code(),"stdout_bytes":output.stdout.len(),"stderr":stderr,"helper_sha256":helper_sha,
        "block_hash":hex::encode(h2.engine_block_hash),"previous_app_hash":hex::encode(h2.previous_hash),"genesis_sha256":hex::encode(genesis.engine_sha256())})
}
