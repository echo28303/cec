//! Shared signed-offline admission fixture; each parent selects its own immutable profile.
use super::*;
pub(super) fn private_dir(path: &Path) {
    fs::DirBuilder::new().mode(0o700).create(path).unwrap();
    fs::File::open(path.parent().unwrap())
        .unwrap()
        .sync_all()
        .unwrap();
}
pub(super) fn retain(path: &Path, bytes: &[u8]) {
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
pub(super) fn retain_json(path: &Path, value: &Value) {
    retain(path, &serde_json::to_vec_pretty(value).unwrap());
}
pub(super) fn fresh(root: &Path, name: &str) -> [u8; 32] {
    let mut bytes = [0; 32];
    rand_core::OsRng.fill_bytes(&mut bytes);
    retain(&root.join(name), &bytes);
    bytes
}
pub(super) fn fresh_field(root: &Path, name: &str) -> FieldBytes {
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
pub(super) fn id(value: &Value) -> [u8; 32] {
    hex::decode(value.as_str().unwrap())
        .unwrap()
        .try_into()
        .unwrap()
}
pub(super) fn powers(ledger: &Ledger, height: u64) -> Vec<NativePower> {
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
pub(super) fn limits() -> WriterResourceLimits {
    // Retain the existing 16GiB journal envelope including B03 H01 headroom.
    WriterResourceLimits {
        proof_workers: 1,
        queued_verifications: 4,
        max_pending_votes: 64,
        ..Default::default()
    }
}
pub(super) fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-v{i}")),
        identity: root.join(format!("writer-v{i}")),
    }
}

/// Only broadcast acknowledgement is simulated: exact bytes are queued, with
/// no access to a ledger, signer, checkpoint commit, or financial permission.
pub(super) struct SubmissionQueue {
    pub(super) address: SocketAddr,
    pub(super) entries: Arc<Mutex<Vec<Vec<u8>>>>,
    pub(super) stop: Arc<AtomicBool>,
    pub(super) thread: Option<thread::JoinHandle<()>>,
}
impl SubmissionQueue {
    pub(super) fn new() -> Self {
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

pub(super) fn certificate(ledger: &Ledger, phase: Phase, votes: &[Vote]) -> Certificate {
    Certificate::collect(
        &ledger.context(),
        &ledger.cec_roster_at(ledger.height() + 1).unwrap(),
        phase,
        votes[0].tx,
        votes,
    )
    .unwrap()
}
pub(super) fn receipt(
    payment: &[u8],
    reserve: &Certificate,
    publish: &Certificate,
) -> (Vec<u8>, Vec<u8>) {
    let raw = Receipt::encode_selected(payment, reserve, publish, ReceiptProfile::Nam).unwrap();
    let mut entry = vec![];
    put_bytes(&mut entry, &raw).unwrap();
    (raw, entry)
}

pub(super) struct History {
    pub(super) root: PathBuf,
    pub(super) engine: PathBuf,
    pub(super) helper: PathBuf,
    pub(super) genesis: Arc<ApplicationGenesis>,
    pub(super) rpc: signed::PublicRpc,
    pub(super) driver: signed::Driver,
    pub(super) writers: Vec<Arc<DurableWriter>>,
}
impl History {
    pub(super) fn reopen(&mut self, index: usize) {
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
    pub(super) fn advance(&mut self, offered: Vec<Vec<u8>>, reopen_stage: bool) {
        let before = self.writers[0].snapshot().unwrap();
        let height = before.height() + 1;
        assert!(height < selected::MAX_NATIVE_HEIGHT);
        println!("B10_CHECKPOINT_BEGIN H{height}");
        if before.descriptor().dpos_b10_conditional_local() && !offered.is_empty() {
            // Explicit bounded local proposal opportunity; restart stays closed.
            // This affects optional selection only, never native validity or duty.
            self.writers[0]
                .set_nam_s10_fee_window(Some(height))
                .unwrap();
        }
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
        if reopen_stage {
            let duplicate = self.writers[0]
                .prepare_checkpoint_with_native_context(context, &entries, hash, native)
                .unwrap();
            assert_eq!(duplicate.input_hash, record.input_hash);
            assert!(!duplicate.committed);
            assert_eq!(self.writers[0].snapshot().unwrap().height(), height - 1);
        }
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

pub(super) async fn nodes(history: &History, queue: &SubmissionQueue) -> Vec<Arc<Node>> {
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
pub(super) async fn certify(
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
