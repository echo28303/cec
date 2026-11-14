//! One fresh signed-offline P2 owner/caller integration. All money, ownership,
//! admission and durable writer effects pass through maintained implementations.
#![allow(dead_code, unused_imports)]
use crate::{
    CurrentWallet, WalletAdmissionPolicy, dpos_owner::Command, runtime_ipc::TypedRuntimeCommand,
};
use cec_abci::{
    NativeApplication,
    application::CecApplication,
    genesis::{ApplicationGenesis, EngineAppState},
    native_messages::*,
    observer::VerifiedReplay,
};
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    pndr_dpos_b10_p2_binding as selected,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{Ledger, LedgerError, NativePower};
use cec_nam::{
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{AdmissionPolicy, Candidate, Kind},
    proof::Artifacts,
};
use cec_node::{
    Node,
    component_fixture::{self, ComponentNode},
};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig, WriterResourceLimits};
use ed25519_dalek::SigningKey;
use rand_core::RngCore;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    thread,
    time::{Duration, Instant},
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
    rand_core::OsRng.fill_bytes(&mut bytes);
    retain(&root.join(name), &bytes);
    bytes
}
fn fresh_field(root: &Path, name: &str) -> FieldBytes {
    let mut bytes = [0; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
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
        println!("B10_P2_CHECKPOINT_BEGIN H{height}");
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
        println!("B10_P2_CHECKPOINT_STAGED H{height} writer0");
        let context = cec_ledger::BlockContext {
            height,
            time: record.time,
            engine_hash: Some(hash),
        };
        for entry in &entries {
            if entry.len() > 4 && cec_ledger::admission::is_body(&entry[4..]) {
                let candidate = cec_ledger::admission::decode_body(&entry[4..]).unwrap();
                assert!(
                    !self.writers[0].reservation_admitted(candidate).unwrap(),
                    "Stage grants no private Reserve permission"
                );
            }
        }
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
        println!("B10_P2_CHECKPOINT_COMMITTED H{height} writers4");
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

/// An actual transport cut after the normal node API returns. All requests go
/// through the ordinary HTTP server; only one already returned Submit response
/// is discarded. No success result or financial authority is manufactured.
struct ReplyCut {
    address: SocketAddr,
    armed: Arc<AtomicBool>,
    lost: Arc<Mutex<Option<cec_api::Response>>>,
    stop: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}
impl ReplyCut {
    fn new(listener: TcpListener, upstream: SocketAddr) -> Self {
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let armed = Arc::new(AtomicBool::new(false));
        let lost = Arc::new(Mutex::new(None));
        let stop = Arc::new(AtomicBool::new(false));
        let (arm, observed, stopping) = (armed.clone(), lost.clone(), stop.clone());
        let thread = thread::spawn(move || {
            while !stopping.load(Ordering::Acquire) {
                let (mut stream, _) = match listener.accept() {
                    Ok(pair) => pair,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(5));
                        continue;
                    }
                    Err(e) => panic!("reply-cut listener: {e}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(5)))
                    .unwrap();
                let mut raw = Vec::new();
                let (end, length) = loop {
                    let mut b = [0; 4096];
                    let n = stream.read(&mut b).unwrap();
                    assert!(n > 0 && raw.len() + n <= 2 * 1024 * 1024);
                    raw.extend_from_slice(&b[..n]);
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
                    let mut b = [0; 4096];
                    let n = stream.read(&mut b).unwrap();
                    assert!(n > 0);
                    raw.extend_from_slice(&b[..n]);
                }
                let request: cec_api::Request =
                    serde_json::from_slice(&raw[end..end + length]).unwrap();
                let is_submit = matches!(&request, cec_api::Request::SubmitPayment { .. });
                let response = cec_api::http::post_blocking(
                    upstream,
                    &request,
                    2 * 1024 * 1024,
                    Duration::from_secs(10),
                )
                .unwrap();
                if is_submit && arm.swap(false, Ordering::AcqRel) {
                    assert!(observed.lock().unwrap().replace(response).is_none());
                    // The connection closes with zero HTTP response bytes.
                    continue;
                }
                let body = serde_json::to_vec(&response).unwrap();
                write!(stream,"HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
        });
        Self {
            address,
            armed,
            lost,
            stop,
            thread: Some(thread),
        }
    }
}
impl Drop for ReplyCut {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Release);
        self.thread.take().unwrap().join().unwrap();
    }
}
fn authority() -> (
    Arc<crate::interactive_authority::InteractiveAuthority>,
    crate::interactive_authority::Session,
) {
    let gate =
        crate::interactive_authority::InteractiveAuthority::new([91; 32], false, [92; 32]).unwrap();
    let stamp = gate.authentication_stamp().unwrap();
    let session = gate.open_session_if(&stamp).unwrap();
    (gate, session)
}
fn command(
    wallet: &mut CurrentWallet,
    gate: &crate::interactive_authority::InteractiveAuthority,
    session: &crate::interactive_authority::Session,
    operation: Command,
) -> Value {
    let typed = TypedRuntimeCommand::Staking {
        operation: operation.clone(),
    };
    let wire = match crate::interactive_authority::classify(&typed) {
        crate::interactive_authority::ActionClass::Read => gate.session_wire(session).unwrap(),
        crate::interactive_authority::ActionClass::Ordinary => {
            let preview = gate.preview_runtime(session, &typed).unwrap();
            gate.approve_ordinary(session, &preview).unwrap()
        }
        _ => panic!("unexpected selected owner action class"),
    };
    tokio::task::block_in_place(|| wallet.dpos_b10_authorized_command(operation, gate, &wire))
        .unwrap()
}
fn candidate(wallet: &mut CurrentWallet, plan: &str) -> Vec<u8> {
    let row = wallet
        .wallet
        .store
        .dpos_candidate(&hex::decode(plan).unwrap().try_into().unwrap())
        .unwrap()
        .unwrap();
    cec_api::decode(&row.bytes, cec_nam::operation::MAX_CANDIDATE).unwrap()
}
fn policy_refusals(ledger: &Ledger, writer: &DurableWriter, bytes: &[u8]) {
    ledger
        .verify_payment_admission(&writer.crypto(), bytes)
        .unwrap();
    let original = Candidate::decode(bytes).unwrap();
    let mut crossed = original.clone();
    crossed.body.context.policy[0] ^= 1;
    match crossed.encode() {
        Ok(bytes) => assert!(
            ledger
                .verify_payment_admission(&writer.crypto(), &bytes)
                .is_err()
        ),
        Err(cec_nam::Reject::Context) => {}
        Err(other) => panic!("unexpected crossed-context codec refusal: {other:?}"),
    }
    for policy in [
        AdmissionPolicy::ThroughHeight(4),
        AdmissionPolicy::ThroughHeight(5),
        AdmissionPolicy::NoExpiration,
        AdmissionPolicy::HistoricalNam2,
    ] {
        if policy == original.body.admission {
            continue;
        }
        let mut changed = original.clone();
        changed.body.admission = policy;
        match changed.encode() {
            Ok(bytes) => assert!(
                ledger
                    .verify_payment_admission(&writer.crypto(), &bytes)
                    .is_err(),
                "original genuine owner proof cannot authorize changed policy"
            ),
            Err(_) => assert_eq!(
                policy,
                AdmissionPolicy::HistoricalNam2,
                "supported unchanged-proof bound/mode controls must encode"
            ),
        }
    }
}
async fn nodes(history: &History, queue: &SubmissionQueue) -> Vec<Arc<Node>> {
    let mut nodes = Vec::new();
    for i in 0..4 {
        nodes.push(
            ComponentNode::new(
                history.writers[i].clone(),
                history.genesis.clone(),
                fs::read(
                    history
                        .root
                        .join(format!("genesis-signing/transport-key-{i}.request")),
                )
                .unwrap(),
                cec_node::engine::Engine {
                    address: queue.address,
                    max_response: 1024,
                    expected_chain_id: history.genesis.ledger().chain_id(),
                    expected_node_id: "component-broadcast-queue".into(),
                },
                config(&history.root, i).database,
            )
            .await,
        );
    }
    nodes
}
async fn certify(
    nodes: &[Arc<Node>],
    ledger: &Ledger,
    bytes: &[u8],
    first: Option<Vote>,
) -> (Vec<u8>, Vec<u8>) {
    let mut reserve = first.into_iter().collect::<Vec<_>>();
    for node in nodes.iter().take(3).skip(reserve.len()) {
        reserve.push(
            component_fixture::peer_vote(node, bytes, None)
                .await
                .unwrap(),
        );
    }
    let rc = certificate(ledger, Phase::Reserve, &reserve);
    let raw = rc.encode().unwrap();
    let mut publish = Vec::new();
    for node in nodes.iter().take(3) {
        publish.push(
            component_fixture::peer_vote(node, bytes, Some(&raw))
                .await
                .unwrap(),
        );
    }
    receipt(bytes, &rc, &certificate(ledger, Phase::Publish, &publish))
}
fn advance_owner(wallet: &mut CurrentWallet, height: u64) {
    wallet
        .advance_to_until(
            &NativeCrypto::new(),
            height,
            None,
            Instant::now() + Duration::from_secs(90),
        )
        .unwrap();
}
fn accounting(
    ledger: &Ledger,
    initial: &Ledger,
    noexp: &[u8],
    finite: &[u8],
    expired: &[u8],
    expired_entitlement: [u8; 32],
) {
    let noexp = Candidate::decode(noexp).unwrap();
    let finite = Candidate::decode(finite).unwrap();
    let expired = Candidate::decode(expired).unwrap();
    let state = ledger.staking().unwrap();
    assert_eq!(
        ledger.applied().get(&noexp.identity().unwrap()).unwrap().0,
        1
    );
    assert_eq!(
        ledger.applied().get(&finite.identity().unwrap()).unwrap().0,
        5
    );
    assert!(!ledger.applied().contains_key(&expired.identity().unwrap()));
    assert!(!state.source_consumed(expired_entitlement));
    assert_eq!(
        state
            .admission_permission(&finite.identity().unwrap())
            .unwrap(),
        Some(3)
    );
    assert_eq!(state.funded_fee_atoms(), 1);
    assert_eq!(ledger.collected_fees(), 0);
    assert!(ledger.fee_holdings().values().all(|h| h.amount == 0));
    assert_eq!(ledger.spends().len(), finite.body.nullifiers.len());
    for nf in &finite.body.nullifiers {
        assert_eq!(
            ledger.spends().get(&nf.bytes()),
            Some(&finite.identity().unwrap())
        );
    }
    let Kind::DposClaim { statement } = finite.body.kind else {
        panic!()
    };
    let statement = cec_nam::dpos::Statement::decode(&statement).unwrap();
    assert_eq!(statement.action, cec_nam::dpos::Action::RequestExit);
    for (cm, _) in &statement.outputs {
        assert!(state.commitments().contains(cm));
    }
    let result = state.result(statement.nullifiers[0].bytes()).unwrap();
    assert_eq!(result.effective_height, 7);
    assert_eq!(result.effective_seconds, 172);
    assert_eq!(result.effective_nanos, 123);
    assert_eq!(
        result.requested_units,
        statement.outputs.last().unwrap().1.units
    );
    assert_eq!(
        result.statement,
        cec_nam::digest(
            b"CEC/DPoS/owner-request/v1",
            &[&statement.encode().unwrap()]
        )
    );
    assert_eq!(result.metadata.maturity_seconds, 172u128 + 7 * 86400 + 1);
    assert_eq!(result.liability_deadline, 172 + 6 * 86400);
    for pool in state.pool_ids() {
        let before = initial.staking().unwrap().diagnostics_for(pool).unwrap();
        let after = state.diagnostics_for(pool).unwrap();
        let assets = |d: cec_ledger::staking::Diagnostics| {
            u128::from(d.backing.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native
        };
        assert_eq!(
            assets(after),
            assets(before) + after.funded_rewards - before.funded_rewards
        );
        assert_eq!(after.paid_native, 0);
        assert_eq!(after.transfer_in, 0);
        assert_eq!(after.transfer_out, 0);
        assert_eq!(
            after.held_reserve,
            if pool == statement.inputs[0].pool {
                result.metadata.units.units().unwrap()
            } else {
                cec_nam::dpos::Units::ZERO
            }
        );
    }
    assert_eq!(ledger.committed_payments().len(), 2);
    assert_eq!(ledger.applied().len(), 2);
    assert_eq!(ledger.tree_size(), initial.tree_size() + 1);
    let supply = ledger.registry().native();
    let prior = initial.registry().native();
    assert_eq!(supply.genesis_issued, prior.genesis_issued);
    assert_eq!(supply.burned, prior.burned);
    assert_eq!(supply.precision, prior.precision);
    assert_eq!(
        supply.eligible_rewards,
        prior.eligible_rewards + ledger.height()
    );
    let subsidy = state.funded_subsidy_atoms();
    assert_eq!(supply.future_issued, prior.future_issued + subsidy);
    assert_eq!(ledger.issued(), initial.issued() + subsidy);
    assert!(ledger.registry().tokens() == initial.registry().tokens());
    assert_eq!(state.commitments().len(), 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "one exact fresh owner-approved P2 area and pinned native helpers"]
async fn genuine_owner_deadline_caller_continuity_and_signed_replay() {
    let started = Instant::now();
    let root = PathBuf::from(std::env::var_os("CEC_B10_P2_AREA").expect("exact fresh P2 root"));
    assert_eq!(root, Path::new(selected::RUN_ROOT));
    assert_eq!(root.canonicalize().unwrap(), root);
    let m = fs::symlink_metadata(&root).unwrap();
    assert!(m.is_dir() && !m.file_type().is_symlink());
    assert_eq!(m.mode() & 0o777, 0o700);
    let helper =
        PathBuf::from(std::env::var_os("CEC_B10_P2_HELPER").expect("normal pinned helper"));
    let producer =
        PathBuf::from(std::env::var_os("CEC_B10_P2_FIXTURE_BIN").expect("signed native producer"));
    assert!(helper.is_absolute() && producer.is_absolute());
    assert_eq!(selected::MAX_ORIGINALS, 3);
    assert_eq!(selected::MAX_ADMISSION_MARKERS, 1);
    assert_eq!(selected::BLOCK_INTERVAL_MS, 12000);
    assert_eq!(selected::EPOCH_BLOCKS, 5);
    let max_candidate = cec_nam::operation::MAX_CANDIDATE;
    let max_marker = max_candidate + 16;
    // Select two exact loopback endpoints before the local permit is sealed.
    let api_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let api_address = api_listener.local_addr().unwrap();
    let proxy_listener = TcpListener::bind("127.0.0.1:0").unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    retain_json(
        &root.join("EXECUTION-STARTED.json"),
        &json!({"schema":"cec-b10-p2-fresh-execution-v1","scope":"signed-offline native component and actual encrypted owner caller","runtime_seconds":600,"cleanup_seconds":60,"helper_sha256":hex::encode(Sha256::digest(fs::read(&helper).unwrap())),"producer_sha256":hex::encode(Sha256::digest(fs::read(&producer).unwrap()))}),
    );
    for name in [
        "custody",
        "genesis-signing",
        "requests",
        "controls",
        "public",
        "owner",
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
    let seed = zeroize::Zeroizing::new(fresh(&custody, "owner.seed"));
    let spend = crate::nam_spending_secret(&seed).unwrap();
    let bond = spend;
    let owner = FieldBytes::from_field(note::owner(spend.field()).unwrap());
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
    let entitlement_count = fixture.genesis.partition().entitlements().len();
    let pool_count = fixture.genesis.partition().pools().len();
    let prepaid_claim_slots = 8 * entitlement_count + 16 * pool_count;
    assert_eq!(entitlement_count, 4);
    assert_eq!(pool_count, 4);
    assert_eq!(
        initial.staking().unwrap().native_completion_reserve(),
        prepaid_claim_slots
    );
    assert!(max_marker <= initial.descriptor().limits().max_checkpoint_bytes);
    retain_json(
        &root.join("EXECUTION-BOUNDS.json"),
        &json!({"committed_F":10,"signed_follow_on":11,"maximum_native_height":selected::MAX_NATIVE_HEIGHT,"originals":3,"markers":1,"maximum_candidate_bytes":max_candidate,"maximum_marker_bytes":max_marker,"maximum_receipt_bytes":max_candidate+680,"entitlement_count":entitlement_count,"pool_count":pool_count,"prepaid_claim_completion_slots":prepaid_claim_slots,"marker_storage_charge_bytes":44,"financial_votes":12,"maximum_votes_per_writer":4,"journal_write_bound_bytes":16*1024*1024,"chronology":["H0 noexp Adopt genuine prepare/prove","H1 noexp settles","H2 authenticates H1; owner syncH1 Request fee1 D3 and independent expired Adopt D3","H3 marker equality Commit and guarded partial v0","H4 distinct v1/v2 late original certificate and Publish","H5 receipt Stage/reopen/Commit","H6-H10 no financial signing","signed H11 authenticates F10"],"proof_before_basic_gates_exception":"H0 genuine noexp seed is selected signed-offline chronology, no live chain"}),
    );
    assert!(max_candidate <= initial.descriptor().limits().max_transaction_bytes);
    assert!(max_marker <= initial.descriptor().limits().max_frame_bytes);
    let authorization = cec_core::cj::encode(&json!({"schema_version":selected::AUTHORIZATION_SCHEMA,"run_root":selected::RUN_ROOT,"local_profile_hex":hex::encode(selected::profile()),
        "network_id_hex":hex::encode(initial.descriptor().network_id()),"config_hash_hex":hex::encode(initial.context().config),"genesis_hash_hex":hex::encode(initial.genesis_hash()),
        "proof_profile_id_hex":hex::encode(initial.descriptor().profile_id()),"genesis_artifact_hex":hex::encode(fixture.genesis.artifact_identity()),
        "resource_policy_id_hex":hex::encode(initial.descriptor().nam_context().policy),"descriptor_id_hex":hex::encode(fixture.trust.descriptor),"owner_root":root.join("owner").to_str().unwrap(),"owner_key_hex":hex::encode(owner.bytes()),"nodes":[{"api_address":api_address.to_string()},{"api_address":proxy_address.to_string()}]})).unwrap();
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
    let mut operational_genesis = ApplicationGenesis::load_b10_owner_local(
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
    run_owner_trace(
        history,
        fixture,
        initial,
        init,
        authorization,
        seed,
        api_listener,
        proxy_listener,
        started,
    )
    .await;
}

async fn run_owner_trace(
    mut history: History,
    fixture: base::Fixture,
    initial: Ledger,
    init: Value,
    authorization: Vec<u8>,
    seed: zeroize::Zeroizing<[u8; 32]>,
    api_listener: TcpListener,
    proxy_listener: TcpListener,
    started: Instant,
) {
    let root = history.root.clone();
    let genesis = history.genesis.clone();
    let artifacts = fixture.artifacts.clone();
    let owner = FieldBytes::from_field(
        note::owner(crate::nam_spending_secret(&seed).unwrap().field()).unwrap(),
    );
    let api_address = api_listener.local_addr().unwrap();
    let proxy_address = proxy_listener.local_addr().unwrap();
    let queue = SubmissionQueue::new();
    let nodes = nodes(&history, &queue).await;
    drop(api_listener);
    let target = nodes[0].clone();
    let server = cec_api::http::serve(
        api_address,
        2 * 1024 * 1024,
        4,
        move |request, authorization| {
            let target = target.clone();
            async move {
                let submitted = match &request {
                    cec_api::Request::SubmitPayment { payment_b64 } => Some(
                        cec_api::decode(payment_b64, cec_nam::operation::MAX_CANDIDATE).unwrap(),
                    ),
                    _ => None,
                };
                let response = target.clone().api(request, authorization).await;
                if let Some(bytes) = submitted {
                    if matches!(
                        Candidate::decode(&bytes).unwrap().body.admission,
                        AdmissionPolicy::ThroughHeight(_)
                    ) {
                        // Normal collector creates only the exact native admission
                        // proposal. Its NotReady response is not private permission.
                        assert_eq!(
                            component_fixture::ensure_reservation_admission(&target, &bytes).await,
                            Err(cec_api::Code::NotReady)
                        );
                    }
                }
                response
            }
        },
    )
    .await
    .unwrap();
    let cut = ReplyCut::new(proxy_listener, server.address);
    let pages = root.join("owner/pages");
    private_dir(&pages);
    let keyring = root.join("owner/keyring");
    let wallet_dir = root.join("owner/wallet");
    let paths = crate::pndr_import_history::HistoryPaths {
        helper: &history.helper,
        engine_genesis: &history.engine,
        blocks: &root.join("public/blocks"),
        pages: &pages,
    };
    let (wallet, view) =
        crate::pndr_import_history::create_fresh(&wallet_dir, &keyring, seed, &genesis, &paths, 0)
            .unwrap();
    let owner_helper = history.helper.clone();
    let owner_engine = history.engine.clone();
    let owner_api = cut.address;
    let owner_config = || crate::cli::Config {
        wallet_dir: wallet_dir.clone(),
        api_address: owner_api,
        native_observer: owner_helper.clone(),
        engine_genesis_file: owner_engine.clone(),
        history_cache: root.join("public/blocks"),
        public_pages_v2: Some(pages.clone()),
    };
    let mut owner_wallet = CurrentWallet {
        wallet,
        view,
        config: owner_config(),
        genesis: genesis.clone(),
    };
    assert!(
        owner_wallet.dpos_command(Command::Status).is_err(),
        "P2 requires actual native owner consent"
    );
    let (mut gate, mut session) = authority();
    let entitlements = fixture.genesis.partition().entitlements();
    assert!(entitlements.iter().all(|e| e.owner == owner));
    let adopted_entitlement = entitlements[0].identity;
    let expired_entitlement = entitlements[1].identity;
    let noexp_plan = {
        let chosen = Command::Adopt {
            admission: WalletAdmissionPolicy::NoExpiration,
            fee: 0,
            entitlement: hex::encode(adopted_entitlement),
        };
        let preview = gate
            .preview_runtime(
                &session,
                &TypedRuntimeCommand::Staking { operation: chosen },
            )
            .unwrap();
        let wire = gate.approve_ordinary(&session, &preview).unwrap();
        assert!(
            owner_wallet
                .dpos_b10_authorized_command(
                    Command::Adopt {
                        admission: WalletAdmissionPolicy::ThroughHeight(3),
                        fee: 0,
                        entitlement: hex::encode(adopted_entitlement)
                    },
                    &gate,
                    &wire
                )
                .is_err(),
            "transport/native consent cannot be crossed to another owner policy"
        );
        let noexp_plan = command(
            &mut owner_wallet,
            &gate,
            &session,
            Command::Adopt {
                admission: WalletAdmissionPolicy::NoExpiration,
                fee: 0,
                entitlement: hex::encode(adopted_entitlement),
            },
        );
        let noexp_plan = noexp_plan["plan"].as_str().unwrap().to_owned();
        command(
            &mut owner_wallet,
            &gate,
            &session,
            Command::Prove {
                plan: noexp_plan.clone(),
            },
        );
        noexp_plan
    };
    let noexp = candidate(&mut owner_wallet, &noexp_plan);
    policy_refusals(genesis.ledger(), &history.writers[0], &noexp);
    assert_eq!(
        Candidate::decode(&noexp).unwrap().body.admission,
        AdmissionPolicy::NoExpiration
    );
    let sent = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Submit {
            plan: noexp_plan.clone(),
        },
    );
    assert_eq!(sent["submission"]["status"], "PENDING_UNKNOWN");
    assert!(
        queue.entries.lock().unwrap().is_empty(),
        "NoExpiration routes directly without a marker"
    );
    let (noexp_receipt, noexp_entry) = certify(&nodes, &initial, &noexp, None).await;
    retain(&root.join("requests/noexp.candidate"), &noexp);
    retain(&root.join("requests/noexp.receipt"), &noexp_receipt);
    history.advance(vec![noexp_entry], false);
    history.advance(vec![], false);
    advance_owner(&mut owner_wallet, 1);
    let confirmed = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Confirm {
            plan: noexp_plan.clone(),
        },
    );
    assert_eq!(confirmed["height"], 1);
    assert_eq!(confirmed["payout_atoms"], 0);
    let adopted = owner_wallet
        .wallet
        .store
        .dpos_plan(&id(&json!(noexp_plan)))
        .unwrap();
    let claim = adopted.public().unwrap().outputs[0].0.bytes();
    let finite_terms = Command::Request {
        admission: WalletAdmissionPolicy::ThroughHeight(3),
        fee: 1,
        claim: hex::encode(claim),
        units: 1,
    };
    let finite_plan = command(&mut owner_wallet, &gate, &session, finite_terms.clone());
    assert_eq!(finite_plan["fee"], 1);
    assert!(
        !finite_plan["funding_inputs"].as_array().unwrap().is_empty(),
        "independent liquid CEC pays the fee"
    );
    let finite_plan = finite_plan["plan"].as_str().unwrap().to_owned();
    command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Prove {
            plan: finite_plan.clone(),
        },
    );
    let finite = candidate(&mut owner_wallet, &finite_plan);
    let expired_plan = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Adopt {
            admission: WalletAdmissionPolicy::ThroughHeight(3),
            fee: 0,
            entitlement: hex::encode(expired_entitlement),
        },
    );
    let expired_plan = expired_plan["plan"].as_str().unwrap().to_owned();
    command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Prove {
            plan: expired_plan.clone(),
        },
    );
    let expired = candidate(&mut owner_wallet, &expired_plan);

    let before_marker = history.writers[0].snapshot().unwrap();
    policy_refusals(&before_marker, &history.writers[0], &finite);
    let finite_candidate = Candidate::decode(&finite).unwrap();
    let finite_id = finite_candidate.identity().unwrap();
    let Kind::DposClaim { statement } = &finite_candidate.body.kind else {
        panic!()
    };
    let finite_statement = cec_nam::dpos::Statement::decode(statement).unwrap();
    assert_eq!(finite_statement.action, cec_nam::dpos::Action::RequestExit);
    assert_eq!(finite_candidate.body.fee, 1);
    assert_eq!(
        finite_candidate.body.admission,
        AdmissionPolicy::ThroughHeight(3)
    );
    retain(&root.join("requests/finite.candidate"), &finite);
    retain(&root.join("requests/expired.candidate"), &expired);
    let marker = cec_ledger::admission::encode(&finite).unwrap();
    retain(&root.join("requests/finite.admission"), &marker);
    // The transport command has its own genuine immutable retained request.
    let runtime_state = root.join("owner/runtime-client");
    private_dir(&runtime_state);
    let client = crate::runtime_client::RuntimeClient::open(
        &root.join("owner/component.sock"),
        &runtime_state,
    )
    .unwrap();
    let retained = client
        .retain(TypedRuntimeCommand::Staking {
            operation: Command::Submit {
                plan: finite_plan.clone(),
            },
        })
        .unwrap();
    let request_sha256 = retained.request_sha256_hex().to_owned();
    cut.armed.store(true, Ordering::Release);
    let unknown = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Submit {
            plan: finite_plan.clone(),
        },
    );
    assert_eq!(unknown["submission"]["status"], "UNKNOWN");
    assert!(
        cut.lost.lock().unwrap().is_some(),
        "successful underlying node API reply was actually omitted"
    );
    {
        let lost = cut.lost.lock().unwrap();
        let actual = lost.as_ref().unwrap();
        assert!(actual.ok && actual.code.is_none());
        assert_eq!(actual.data.as_ref().unwrap()["status"], "PENDING_UNKNOWN");
    }
    assert_eq!(queue.entries.lock().unwrap().as_slice(), &[marker.clone()]);
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        before_marker.state_hash()
    );
    assert_eq!(
        component_fixture::peer_vote(&nodes[0], &finite, None).await,
        Err(cec_api::Code::NotReady)
    );
    let original_plan = owner_wallet
        .wallet
        .store
        .dpos_plan(&id(&json!(finite_plan)))
        .unwrap();
    let mut funding_atoms = 0u64;
    for nf in &original_plan.funding {
        let note = owner_wallet.wallet.store.nam_note(nf).unwrap().unwrap();
        let opening = Opening::decode(&note.opening).unwrap();
        assert_eq!(opening.asset, NATIVE);
        funding_atoms = funding_atoms.checked_add(opening.amount).unwrap();
    }
    let fee_change = original_plan.fee_change_opening().unwrap().unwrap();
    assert_eq!(funding_atoms, fee_change.amount + 1);
    assert_eq!(fee_change.asset, NATIVE);
    assert_eq!(finite_candidate.body.outputs.len(), 1);
    assert!(finite_candidate.body.outputs[0] == fee_change.commitment().unwrap());
    assert!(original_plan.payout.is_none());
    let original_encoded = serde_json::to_vec(&original_plan).unwrap();
    drop(owner_wallet);
    drop(client);
    drop(retained);
    drop(gate);
    let (wallet, view) =
        crate::pndr_import_history::reopen(&wallet_dir, &keyring, &genesis, &pages).unwrap();
    owner_wallet = CurrentWallet {
        wallet,
        view,
        config: owner_config(),
        genesis: genesis.clone(),
    };
    (gate, session) = authority();
    assert_eq!(candidate(&mut owner_wallet, &finite_plan), finite);
    assert_eq!(
        serde_json::to_vec(
            &owner_wallet
                .wallet
                .store
                .dpos_plan(&id(&json!(finite_plan)))
                .unwrap()
        )
        .unwrap(),
        original_encoded
    );
    let looked = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::LookupPlan {
            plan: finite_plan.clone(),
        },
    );
    assert_eq!(
        looked["submission_reply"]["submission"]["status"],
        "UNKNOWN"
    );
    assert_eq!(looked["submission_storage"]["original"], "encrypted_local");
    let continuation = Command::ContinueSubmission {
        plan: finite_plan.clone(),
        original_request_sha256: request_sha256,
        transaction: hex::encode(finite_id),
        candidate_sha256: hex::encode(Sha256::digest(&finite)),
        correction_id: hex::encode(cec_nam::digest(
            b"CEC/B10-P2/original-marker-reply-loss/v1",
            &[&finite_id],
        )),
    };
    let continued = command(&mut owner_wallet, &gate, &session, continuation);
    retain_json(
        &root.join("requests/finite.original-continuation.json"),
        &continued,
    );
    assert_eq!(candidate(&mut owner_wallet, &finite_plan), finite);
    assert!(!history.writers[0].reservation_admitted(&finite).unwrap());
    history.advance(vec![marker.clone()], false);
    let after_marker = history.writers[0].snapshot().unwrap();
    assert_eq!(after_marker.height(), 3);
    assert!(
        after_marker.staking().unwrap().commitments()
            == before_marker.staking().unwrap().commitments()
    );
    assert_eq!(after_marker.spends(), before_marker.spends());
    assert_eq!(after_marker.staking().unwrap().funded_fee_atoms(), 0);
    assert_eq!(after_marker.applied().len(), before_marker.applied().len());
    assert!(
        finite_statement
            .nullifiers
            .iter()
            .all(|n| !after_marker.staking().unwrap().claim_spent(n.bytes()))
    );
    assert!(
        finite_statement.nullifiers.iter().all(|n| after_marker
            .staking()
            .unwrap()
            .result(n.bytes())
            .is_none())
    );
    let encoded = after_marker.staking().unwrap().encode().unwrap();
    let mut row = finite_id.to_vec();
    row.extend(3u64.to_le_bytes());
    let offsets = encoded
        .windows(row.len())
        .enumerate()
        .filter_map(|(i, b)| (b == row.as_slice()).then_some(i))
        .collect::<Vec<_>>();
    assert_eq!(offsets.len(), 1);
    for invalid in [0u64, 4] {
        let mut changed = encoded.clone();
        changed[offsets[0] + 32..offsets[0] + 40].copy_from_slice(&invalid.to_le_bytes());
        assert!(
            cec_ledger::staking::State::decode(
                &fixture.genesis,
                &fixture.trust.genesis,
                after_marker.staking().unwrap().config(),
                &changed
            )
            .is_err()
        );
    }
    for writer in &history.writers {
        assert!(writer.reservation_admitted(&finite).unwrap());
    }
    assert_eq!(
        component_fixture::ensure_reservation_admission(&nodes[0], &finite).await,
        Ok(())
    );
    let partial = component_fixture::peer_vote(&nodes[0], &finite, None)
        .await
        .unwrap();
    retain(
        &root.join("requests/finite.partial-v0.vote"),
        &partial.encode(),
    );
    assert!(
        !history.writers[1]
            .historical_payment_duties(finite_id)
            .unwrap()
            .local_reservation
    );
    history.advance(vec![], false);
    let late = history.writers[1].snapshot().unwrap();
    late.verify_payment_admission(&history.writers[1].crypto(), &expired)
        .unwrap();
    let expired_candidate = Candidate::decode(&expired).unwrap();
    let Kind::DposClaim {
        statement: expired_statement,
    } = &expired_candidate.body.kind
    else {
        panic!()
    };
    late.staking()
        .unwrap()
        .check(&cec_nam::dpos::Statement::decode(expired_statement).unwrap())
        .unwrap();
    let status = history.writers[1].status().unwrap();
    assert_eq!(
        component_fixture::peer_vote(&nodes[1], &expired, None).await,
        Err(cec_api::Code::InvalidAuthorization)
    );
    assert_eq!(history.writers[1].status().unwrap(), status);
    let current = history.writers[0].snapshot().unwrap();
    assert!(matches!(
        current.require_reservation_admission(&Candidate::decode(&expired).unwrap()),
        Err(LedgerError::AdmissionExpired)
    ));
    assert!(
        !current
            .staking()
            .unwrap()
            .source_consumed(expired_entitlement)
    );
    assert_eq!(
        component_fixture::peer_vote(&nodes[0], &finite, None)
            .await
            .unwrap()
            .encode(),
        partial.encode()
    );
    let (finite_receipt, finite_entry) = certify(&nodes, &current, &finite, Some(partial)).await;
    retain(&root.join("requests/finite.receipt"), &finite_receipt);
    for writer in &history.writers {
        writer.learn_receipt(&finite_receipt).unwrap();
    }
    // A complete retained receipt gives the ordinary collector its exact late
    // relay route; the collector itself must not rebuild/reprove the operation.
    component_fixture::collect(nodes[0].clone(), finite.clone())
        .await
        .unwrap();
    for node in &nodes {
        component_fixture::await_idle(node).await;
    }
    let proxy_address = cut.address;
    drop(owner_config);
    drop(cut);
    server.shutdown().await;
    drop(nodes);
    drop(queue);
    assert!(started.elapsed() < Duration::from_secs(480));
    history.advance(vec![finite_entry], true);
    let settled = history.writers[0].snapshot().unwrap();
    assert_eq!(settled.applied().get(&finite_id).unwrap().0, 5);
    assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 1);
    assert_eq!(
        settled
            .staking()
            .unwrap()
            .admission_permission(&finite_id)
            .unwrap(),
        Some(3)
    );
    let sequence = history.writers[0].status().unwrap().durable_sequence;
    let record = history.writers[0].checkpoint_record(5).unwrap().unwrap();
    history.writers[0]
        .commit_checkpoint(5, record.input_hash)
        .unwrap();
    assert_eq!(
        history.writers[0].status().unwrap().durable_sequence,
        sequence
    );
    for _ in 6..=10 {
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
    let replay_genesis = ApplicationGenesis::load_b10_owner_local(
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
    accounting(
        replay.ledger(),
        &initial,
        &noexp,
        &finite,
        &expired,
        expired_entitlement,
    );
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
    let altered = root.join("controls/crossed-public-blocks");
    private_dir(&altered);
    let expired_marker = cec_ledger::admission::encode(&expired).unwrap();
    let mut modified = false;
    for entry in fs::read_dir(root.join("public/blocks")).unwrap() {
        let entry = entry.unwrap();
        let metadata = entry.metadata().unwrap();
        assert!(metadata.is_file() && metadata.len() <= 4 * 1024 * 1024);
        let mut raw = fs::read(entry.path()).unwrap();
        if entry.file_name() == "block-3.json" {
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
    let altered_genesis = ApplicationGenesis::load_b10_owner_local(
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
        3,
        Instant::now() + Duration::from_secs(30),
    )
    .err()
    .expect("crossed signed H3 entry refuses");
    fn native_refused(error: &cec_abci::observer::ReplayError) -> bool {
        match error {
            cec_abci::observer::ReplayError::Observed { source, .. } => native_refused(source),
            cec_abci::observer::ReplayError::Native(
                cec_ledger::native_verifier::NativeError::Rejected
                | cec_ledger::native_verifier::NativeError::Incomplete,
            ) => true,
            _ => false,
        }
    }
    assert!(
        native_refused(&rejected),
        "expected native authentication refusal, got {rejected:?}"
    );
    let native_refusal = confirm_native_data_hash_refusal(
        &root,
        &history.helper,
        &history.engine,
        &replay_genesis,
        &history.writers[0],
    );
    retain_json(
        &root.join("controls/native-datahash-refusal.json"),
        &native_refusal,
    );
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    advance_owner(&mut owner_wallet, 10);
    let confirmed = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Confirm {
            plan: finite_plan.clone(),
        },
    );
    assert_eq!(confirmed["height"], 5);
    assert_eq!(confirmed["payout_atoms"], 0);
    let repeat = command(
        &mut owner_wallet,
        &gate,
        &session,
        Command::Confirm {
            plan: finite_plan.clone(),
        },
    );
    assert_eq!(repeat, confirmed);
    assert_eq!(candidate(&mut owner_wallet, &finite_plan), finite);
    assert_eq!(
        command(
            &mut owner_wallet,
            &gate,
            &session,
            Command::LookupPlan {
                plan: finite_plan.clone()
            }
        )["confirmed"][0],
        5
    );
    drop(owner_wallet);
    drop(gate);
    history.reopen(0);
    assert_eq!(
        history.writers[0].snapshot().unwrap().state_hash(),
        final_state.state_hash()
    );
    history.driver.finish();
    drop(history);
    drop(TcpListener::bind(api_address).unwrap());
    drop(TcpListener::bind(proxy_address).unwrap());
    retain_json(
        &root.join("RESULT.json"),
        &json!({"status":"PASS_B10_P2_OWNER_SIGNED_OFFLINE_COMPONENT","elapsed_seconds":started.elapsed().as_secs_f64(),"F":10,"signed_F_plus_1":11,"noexp_settlement_H":1,"finite_D":3,"marker_commit_H":3,"partial_reserve_H":3,"late_completion_signatures_H":4,"finite_settlement_H":5,"originals":3,"markers":1,"settled":2,"paid_fee_atoms":1,"scope":"genuine normal command consent/encrypted owner proof/candidate/unknown/reopen; actual Node API collector peer guarded writers ABCI Stage reopen Commit and signed replay; no live consensus or PNDR promise","final_state":hex::encode(final_state.state_hash())}),
    );
    assert!(started.elapsed() < Duration::from_secs(600));
}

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
    assert!(genesis.ledger().descriptor().dpos_b10_owner_local());
    let h1 = writer.checkpoint_record(2).unwrap().unwrap();
    let h2 = writer.checkpoint_record(3).unwrap().unwrap();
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
        "../../../artifacts/abci-observer-b10-p2-lock.json"
    ))
    .unwrap();
    assert_eq!(lock["capability"], "cec-dpos-b10-owner-admission-v1");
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
            "3",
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
    json!({"status":"PASS_NATIVE_DATAHASH_REFUSAL","height":3,
        "exit_code":output.status.code(),"stdout_bytes":output.stdout.len(),"stderr":stderr,"helper_sha256":helper_sha,
        "block_hash":hex::encode(h2.engine_block_hash),"previous_app_hash":hex::encode(h2.previous_hash),"genesis_sha256":hex::encode(genesis.engine_sha256())})
}
