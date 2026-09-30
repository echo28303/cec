//! Real Node.api serialization, native payment and durable certificate fixture.
//! No engine/network finality is invented. Checkpoint calls exercise missing
//! data errors and empty streams; prior live HTTP evidence remains separate.
use super::*;
use cec_abci::genesis::{ApplicationGenesis, EngineAppState};
use cec_core::{
    certificate::{Certificate, Receipt},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::{
    FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts, Scope, SpendInput,
    generate_spending_key,
};
use cec_ledger::{Ledger, generate_genesis};
use cec_network::fixed;
use cec_store::{ProvisionedIdentity, VoteOutcome, WriterConfig};
use libp2p::{Multiaddr, identity, multiaddr::Protocol};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    net::{SocketAddr, TcpListener},
    ops::Deref,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::atomic::compiler_fence,
};

type Check<T = ()> = std::result::Result<T, &'static str>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Check<T> {
    result.map_err(|_| code)
}
fn need(value: bool, code: &'static str) -> Check {
    if value { Ok(()) } else { Err(code) }
}

// No manifest change: this cfg(test)-only buffer wipes matcher allocations with
// volatile writes. It is not a claim about every upstream key copy or process
// memory, and it has deliberately no Debug, Display, Clone or serialization.
struct PrivateBytes(Vec<u8>);
impl Deref for PrivateBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.0
    }
}
impl Drop for PrivateBytes {
    fn drop(&mut self) {
        for byte in &mut self.0 {
            // SAFETY: each exclusive reference names an initialized byte within
            // this owned allocation; no alias is read while it is being wiped.
            unsafe { std::ptr::write_volatile(byte, 0) };
        }
        compiler_fence(Ordering::SeqCst);
    }
}
struct Scan {
    patterns: Vec<PrivateBytes>,
    bytes: usize,
    responses: usize,
}
impl Scan {
    fn new() -> Self {
        Self {
            patterns: Vec::new(),
            bytes: 0,
            responses: 0,
        }
    }
    fn pattern(&mut self, bytes: Vec<u8>) -> Check {
        let bytes = PrivateBytes(bytes);
        if !self.patterns.iter().any(|p| p.0 == bytes.0) {
            need(
                self.patterns.len() < 2048
                    && self.patterns.iter().map(|p| p.len()).sum::<usize>() + bytes.len()
                        <= 2 * 1024 * 1024,
                "MATCHER_BOUND",
            )?;
            self.patterns.push(bytes);
        }
        Ok(())
    }
    fn b64(&mut self, raw: &[u8]) -> Check {
        let standard = PrivateBytes(cec_api::encode(raw).into_bytes());
        self.pattern(standard.to_vec())?;
        let end = standard
            .iter()
            .rposition(|b| *b != b'=')
            .map_or(0, |n| n + 1);
        self.pattern(standard[..end].to_vec())?;
        let mut url = PrivateBytes(standard.to_vec());
        for b in &mut url.0 {
            *b = match *b {
                b'+' => b'-',
                b'/' => b'_',
                x => x,
            };
        }
        self.pattern(url.to_vec())?;
        self.pattern(url[..end].to_vec())
    }
    fn add(&mut self, raw: &[u8]) -> Check {
        need((32..=2048).contains(&raw.len()), "CANARY_LENGTH")?;
        self.pattern(raw.to_vec())?;
        self.pattern(hex::encode(raw).into_bytes())?;
        self.pattern(hex::encode_upper(raw).into_bytes())?;
        self.b64(raw)?;
        for skip in 0..3 {
            self.b64(&raw[skip..skip + (raw.len() - skip) / 3 * 3])?;
        }
        self.pattern(checked(serde_json::to_vec(raw), "CANARY_JSON")?)
    }
    fn matches(&self, raw: &[u8]) -> bool {
        self.patterns
            .iter()
            .any(|p| raw.windows(p.len()).any(|w| w == p.deref()))
    }
    fn key(&mut self, key: &cec_crypto::SpendingKey) -> Check {
        self.add(key.to_bytes())?;
        let fvk = FullViewingKey::from(key);
        self.add(&fvk.to_bytes())?;
        for scope in [Scope::External, Scope::Internal] {
            self.add(&fvk.to_ivk(scope).to_bytes())?;
            self.add(fvk.to_ovk(scope).as_ref())?;
        }
        Ok(())
    }
    fn witness(&mut self, path: &cec_crypto::MerklePath) -> Check {
        let mut raw = PrivateBytes(Vec::with_capacity(1028));
        raw.0.extend(path.position().to_le_bytes());
        for sibling in path.auth_path() {
            raw.0.extend(sibling.to_bytes());
        }
        self.add(&raw)
    }
    fn raw(&mut self, raw: &[u8]) -> Check {
        need(raw.len() <= 1024 * 1024, "RESPONSE_BOUND")?;
        self.bytes = self.bytes.checked_add(raw.len()).ok_or("RESPONSE_BOUND")?;
        need(
            self.bytes <= 16 * 1024 * 1024 && !self.matches(raw),
            "PUBLIC_OUTPUT_CANARY",
        )
    }
    fn response(&mut self, response: &Response) -> Check {
        self.responses += 1;
        need(self.responses <= 48, "RESPONSE_COUNT")?;
        let raw = PrivateBytes(checked(
            serde_json::to_vec(response),
            "RESPONSE_SERIALIZATION",
        )?);
        // Scan the exact production serialization immediately, before keeping
        // any derived assertion result. Raw bodies never enter test evidence.
        self.raw(&raw)?;
        let decoded: Value = checked(serde_json::from_slice(&raw), "RESPONSE_JSON")?;
        shape(&decoded, &["ok", "code", "data"])?;
        need(
            if response.ok {
                response.code.is_none() && response.data.as_ref().is_some_and(Value::is_object)
            } else {
                response.code.is_some() && response.data.is_none()
            },
            "RESPONSE_ENVELOPE",
        )
    }
}
fn shape(value: &Value, fields: &[&str]) -> Check {
    let object = value.as_object().ok_or("OUTPUT_OBJECT")?;
    need(
        object.len() == fields.len() && fields.iter().all(|f| object.contains_key(*f)),
        "OUTPUT_FIELDS",
    )
}
const HEALTH_FIELDS: &[&str] = &[
    "ready",
    "height",
    "state_hash_hex",
    "config_hash_hex",
    "profile_id_hex",
    "signing_halted",
    "reserve_count",
    "reserve_budget",
    "durable_sequence",
    "backlog",
    "payment_backlog",
    "verification_active",
    "verification_queued",
    "version",
    "version_hashes",
    "disk",
    "minimum_free_disk_bytes",
];
fn payment_backlog(value: &Value) -> Check {
    shape(
        value,
        &[
            "schema",
            "scope",
            "state",
            "pending_total",
            "final_total",
            "pending_observed",
            "final_observed",
            "examined",
            "limit",
            "unavailable_reason",
        ],
    )?;
    need(
        value["schema"] == "cec-local-payment-backlog-v1"
            && value["scope"] == "local_retained_cec_payments"
            && value["limit"] == 64,
        "PAYMENT_BACKLOG_IDENTITY",
    )?;
    let count = |name: &str| value[name].as_u64();
    match value["state"].as_str() {
        Some("complete") => {
            let pending = count("pending_total").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let final_count = count("final_total").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let examined = count("examined").ok_or("PAYMENT_BACKLOG_COUNT")?;
            need(
                count("pending_observed") == Some(pending)
                    && count("final_observed") == Some(final_count)
                    && pending
                        .checked_add(final_count)
                        .is_some_and(|total| total <= examined)
                    && examined <= 64
                    && value["unavailable_reason"].is_null(),
                "PAYMENT_BACKLOG_COMPLETE",
            )
        }
        Some("truncated") => {
            let pending = count("pending_observed").ok_or("PAYMENT_BACKLOG_COUNT")?;
            let final_count = count("final_observed").ok_or("PAYMENT_BACKLOG_COUNT")?;
            need(
                value["pending_total"].is_null()
                    && value["final_total"].is_null()
                    && count("examined") == Some(64)
                    && pending
                        .checked_add(final_count)
                        .is_some_and(|total| total <= 64)
                    && value["unavailable_reason"].is_null(),
                "PAYMENT_BACKLOG_TRUNCATED",
            )
        }
        Some("unavailable") => need(
            value["pending_total"].is_null()
                && value["final_total"].is_null()
                && value["pending_observed"].is_null()
                && value["final_observed"].is_null()
                && value["examined"].is_null()
                && matches!(
                    value["unavailable_reason"].as_str(),
                    Some("SIGNING_HALTED" | "STORAGE_FAILURE" | "STORE_INTEGRITY_FAILURE")
                ),
            "PAYMENT_BACKLOG_UNAVAILABLE",
        ),
        Some("not_applicable") => need(
            value["pending_total"].is_null()
                && value["final_total"].is_null()
                && value["pending_observed"].is_null()
                && value["final_observed"].is_null()
                && count("examined") == Some(0)
                && value["unavailable_reason"] == "BFT_CONTROL_NO_CEC_FAST_PATH",
            "PAYMENT_BACKLOG_BFT_SCOPE",
        ),
        _ => Err("PAYMENT_BACKLOG_STATE"),
    }
}
fn complete_payment_backlog(value: &Value, pending: u64, final_count: u64, examined: u64) -> Check {
    payment_backlog(value)?;
    need(
        value["state"] == "complete"
            && value["pending_total"] == pending
            && value["final_total"] == final_count
            && value["pending_observed"] == pending
            && value["final_observed"] == final_count
            && value["examined"] == examined,
        "PAYMENT_BACKLOG_LIFECYCLE",
    )
}
async fn success(
    node: &Arc<Node>,
    scan: &mut Scan,
    request: Request,
    auth: Option<String>,
    fields: &[&str],
) -> Check<Value> {
    let response = node.clone().api(request, auth).await;
    scan.response(&response)?;
    need(response.ok, "EXPECTED_SUCCESS")?;
    let value = response.data.ok_or("EXPECTED_DATA")?;
    shape(&value, fields)?;
    Ok(value)
}
async fn get_health(node: &Arc<Node>, scan: &mut Scan) -> Check<Value> {
    success(node, scan, Request::GetHealth, None, HEALTH_FIELDS).await
}
async fn error_response(node: &Arc<Node>, scan: &mut Scan, request: Request, code: Code) -> Check {
    let response = node.clone().api(request, None).await;
    scan.response(&response)?;
    need(
        !response.ok && response.code == Some(code) && response.data.is_none(),
        "EXPECTED_ERROR",
    )
}
fn write_private(path: &Path, bytes: &[u8]) -> Check {
    let mut file = checked(
        OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .open(path),
        "PRIVATE_CREATE",
    )?;
    checked(file.write_all(bytes), "PRIVATE_WRITE")?;
    checked(file.sync_all(), "PRIVATE_SYNC")
}
fn scratch() -> Check<PathBuf> {
    let parent =
        Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/private-output-node-tests");
    checked(
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent),
        "PRIVATE_PARENT",
    )?;
    let parent = checked(parent.canonicalize(), "PRIVATE_PARENT")?;
    let meta = checked(fs::metadata(&parent), "PRIVATE_PARENT")?;
    need(
        meta.mode() & 0o077 == 0
            && meta.uid() == checked(fs::metadata("/proc/self"), "OWNER_UID")?.uid(),
        "PRIVATE_PARENT_MODE",
    )?;
    let mut nonce = [0; 16];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let root = parent.join(hex::encode(nonce));
    checked(
        fs::DirBuilder::new().mode(0o700).create(&root),
        "PRIVATE_ROOT",
    )?;
    Ok(root)
}
fn genesis(root: &Path, ledger: &Ledger, comet: Id) -> Check<ApplicationGenesis> {
    let profile = ProfileArtifacts::embedded();
    let wrapper = EngineAppState {
        network_descriptor: ledger.descriptor().bytes().to_vec(),
        crypto_profile_descriptor: profile.profile.ok_or("PROFILE_MISSING")?.to_vec(),
        genesis_metadata: ledger.genesis_artifacts().metadata.clone(),
        genesis_bundles: ledger.genesis_artifacts().bundles.clone(),
        config_hash: ledger.context().config,
    };
    let state: Value = checked(
        serde_json::from_slice(&checked(wrapper.encode(), "APP_STATE")?),
        "APP_STATE",
    )?;
    let value = json!({"genesis_time":"2026-09-16T00:00:00Z", "chain_id":ledger.chain_id(),"initial_height":"1","app_hash":"","app_state":state,
        "validators":[{"address":hex::encode_upper(&Sha256::digest(comet)[..20]),"pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&comet)},"power":"1","name":"component"}],
        "consensus_params":{"block":{"max_bytes":"262144","max_gas":"-1"},"evidence":{"max_age_num_blocks":"100000","max_age_duration":"172800000000000","max_bytes":"8192"},"validator":{"pub_key_types":["ed25519"]},"version":{"app":"0"},"abci":{"vote_extensions_enable_height":"0"}}});
    let bytes = checked(serde_json::to_vec(&value), "ENGINE_GENESIS")?;
    let file = root.join("engine-genesis.json");
    write_private(&file, &bytes)?;
    checked(
        ApplicationGenesis::load(
            &Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/bin/cec-engine-observer"),
            &file,
            Sha256::digest(&bytes).into(),
            ledger.context().config,
            profile,
        ),
        "NATIVE_GENESIS_CONTRACT",
    )
}
fn vote(outcome: VoteOutcome) -> Check<cec_core::certificate::Vote> {
    match outcome {
        VoteOutcome::Vote(pending) => Ok(pending.vote),
        _ => Err("DURABLE_VOTE"),
    }
}

async fn run_case() -> Check {
    let started = Instant::now();
    let root = scratch()?;
    let crypto = checked(NativeCrypto::checked_new(), "CRYPTO_PROFILE")?;
    let identity = checked(
        ProvisionedIdentity::provision(&root.join("identity")),
        "FRESH_SIGNER",
    )?;
    let transport = identity::Keypair::generate_ed25519();
    let own_peer = transport.public().to_peer_id();
    let comet = checked(
        identity::Keypair::generate_ed25519()
            .public()
            .try_into_ed25519(),
        "COMET_PUBLIC_KEY",
    )?
    .to_bytes();
    let mut nonce = [0; 32];
    checked(getrandom::fill(&mut nonce), "OS_RNG")?;
    let raw = checked(
        cj::encode(
            &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":[{"cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":hex::encode(comet),"transport_peer_id":own_peer.to_string()}],"fixed_fee_atomic":"1",
        "consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,"max_checkpoint_bytes":65536,"max_checkpoint_transactions":16}}),
        ),
        "DESCRIPTOR",
    )?;
    let descriptor = checked(NetworkDescriptor::parse(&raw), "DESCRIPTOR")?;
    let sender = generate_spending_key();
    let recipient = generate_spending_key();
    let sf = FullViewingKey::from(&sender);
    let rf = FullViewingKey::from(&recipient);
    let mut scan = Scan::new();
    scan.key(&sender)?;
    scan.key(&recipient)?;
    let mut random = PrivateBytes(vec![0; 64]);
    checked(getrandom::fill(&mut random.0), "OS_RNG")?;
    let amount = 1_000_000_000_u64
        + (u64::from_le_bytes(random[..8].try_into().map_err(|_| "AMOUNT")?) & ((1 << 40) - 1));
    let change = 1_000_000_u64
        + (u64::from_le_bytes(random[8..16].try_into().map_err(|_| "AMOUNT")?) & ((1 << 32) - 1));
    let funding = amount
        .checked_add(change)
        .and_then(|v| v.checked_add(1))
        .ok_or("AMOUNT")?;
    let canary = PrivateBytes(hex::encode(&random[16..64]).into_bytes());
    let mut memo = PrivateBytes(vec![b' '; 512]);
    memo.0[..96].copy_from_slice(&canary);
    scan.add(&memo)?;
    scan.add(&canary)?;
    need(scan.matches(&canary), "MATCHER_RAW_POSITIVE")?;
    for prefix in 0..3 {
        let mut enclosure = PrivateBytes(vec![0x81; prefix]);
        enclosure.0.extend_from_slice(&memo);
        enclosure.0.extend([0x82; 5]);
        let encoded = PrivateBytes(cec_api::encode(&enclosure).into_bytes());
        need(scan.matches(&encoded), "MATCHER_BASE64_POSITIVE")?;
    }
    let artifacts = checked(
        generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                sf.address_at(0_u32, Scope::External),
                funding,
            )],
        ),
        "GENESIS_PROOF",
    )?;
    let ledger = checked(
        Ledger::initialize(&crypto, &raw, &artifacts.metadata, &artifacts.bundles),
        "GENESIS_VERIFY",
    )?;
    let application_genesis = Arc::new(genesis(&root, &ledger, comet)?);
    let mut notes = ledger.genesis_entries()[0].trial_decrypt(&sf.to_ivk(Scope::External));
    need(notes.len() == 1, "GENESIS_DECRYPT_COUNT")?;
    let note = notes.pop().ok_or("GENESIS_DECRYPT")?;
    scan.add(note.note.rseed().as_bytes())?;
    let path = checked(
        ledger.tree().witness(note.action_index as u64),
        "ACTUAL_INPUT_PATH",
    )?;
    need(
        path.root(note.note.commitment().into()) == ledger.tree().root(),
        "ACTUAL_INPUT_ROOT",
    )?;
    scan.witness(&path)?;
    let payment = checked(
        crypto.build_payment(
            &ledger.payment_context(),
            &[SpendInput {
                spending_key: sender,
                note: note.note,
                path,
            }],
            &[
                PaymentOutput {
                    address: rf.address_at(0_u32, Scope::External),
                    value: amount,
                    memo: memo.deref().try_into().map_err(|_| "MEMO_LENGTH")?,
                },
                PaymentOutput::new(sf.address_at(1_u32, Scope::External), change),
            ],
            ledger.tree().root(),
        ),
        "PAYMENT_PROOF",
    )?;
    let verified = checked(
        crypto.verify_payment(&payment, &ledger.payment_context(), ledger.accepted_roots()),
        "PAYMENT_VERIFY",
    )?;
    let tx = *verified.tx_id();
    let received = verified.trial_decrypt(&rf.to_ivk(Scope::External));
    need(
        received.len() == 1
            && received[0].memo.as_slice() == memo.deref()
            && received[0].note.value().inner() == amount,
        "NONZERO_MEMO_DECRYPT",
    )?;
    scan.add(received[0].note.rseed().as_bytes())?;
    for scope in [Scope::External, Scope::Internal] {
        for change_note in verified.trial_decrypt(&sf.to_ivk(scope)) {
            scan.add(change_note.note.rseed().as_bytes())?;
        }
    }
    let writer = Arc::new(checked(
        DurableWriter::create(
            WriterConfig {
                database: root.join("database"),
                identity: root.join("identity"),
            },
            identity,
            ledger.clone(),
            ProfileArtifacts::embedded(),
        ),
        "DURABLE_WRITER",
    )?);
    let loopback: Multiaddr = checked("/ip4/127.0.0.1/tcp/0".parse(), "LOOPBACK")?;
    let network = checked(
        fixed::start(
            transport,
            fixed::NetworkConfig {
                context: ledger.context(),
                peers: BTreeMap::from([(own_peer, loopback.clone())]),
                max_frame: 65536,
                max_inflight: 2,
                max_per_peer: 1,
                request_timeout: Duration::from_secs(1),
            },
        )
        .await,
        "TRANSIENT_TRANSPORT",
    )?;
    let listen = network.listen_address.clone();
    let handle = network.handle.clone();
    network.shutdown().await;
    need(
        matches!(
            handle.set_route(own_peer, loopback),
            Err(fixed::NetworkError::Busy)
        ),
        "TRANSPORT_STOPPED",
    )?;
    let address = match listen.iter().collect::<Vec<_>>().as_slice() {
        [Protocol::Ip4(ip), Protocol::Tcp(port)] if ip.is_loopback() && *port != 0 => {
            SocketAddr::from((*ip, *port))
        }
        _ => return Err("LOOPBACK_LISTENER"),
    };
    drop(checked(TcpListener::bind(address), "LISTENER_RELEASED")?);
    let (queue, mut submitted) = mpsc::channel(2);
    let authorization = PrivateBytes(hex::encode(&random[..32]).into_bytes());
    scan.add(&authorization)?;
    let token = checked(std::str::from_utf8(&authorization), "AUTH_ENCODING")?;
    let node = Arc::new(Node {
        writer: writer.clone(),
        genesis: application_genesis,
        descriptor: descriptor.clone(),
        context: ledger.context(),
        own_peer,
        network: handle,
        engine: engine::Engine {
            address: SocketAddr::from(([127, 0, 0, 1], 0)),
            max_response: 1024 * 1024,
            expected_chain_id: ledger.chain_id(),
            expected_node_id: String::new(),
        },
        ready: AtomicBool::new(true),
        workers: Arc::new(Semaphore::new(1)),
        readers: Arc::new(Semaphore::new(1)),
        queue,
        collecting: Mutex::new(BTreeSet::new()),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: format!("Bearer {token}"),
        // Public fixture identifier only; no native run or live HTTP is claimed.
        run_id: "00000000000000000000000000000001".to_owned(),
        provenance: checked(health::provenance(), "PROVENANCE")?,
        database: root.join("database"),
        minimum_free_disk_bytes: 0,
        anchor_sync: checked(crate::anchor_sync::Shared::new(), "ANCHOR_SYNC_STATE")?,
    });
    checked(work::register(&node.workers, 1), "VERIFY_POOL_REGISTER")?;
    // Admission diagnostics are observed at actual API boundaries, with no
    // additional native proofs and no retained state changes on rejection.
    node.ready.store(false, Ordering::Release);
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::NotReady,
    )
    .await?;
    node.ready.store(true, Ordering::Release);
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: "?".into(),
        },
        Code::Malformed,
    )
    .await?;
    let held = checked(node.readers.clone().try_acquire_owned(), "DIAG_READ_HOLD")?;
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::Busy,
    )
    .await?;
    drop(held);
    let held = checked(node.workers.clone().try_acquire_owned(), "DIAG_VERIFY_HOLD")?;
    error_response(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        Code::Busy,
    )
    .await?;
    drop(held);
    let diagnostics = node.metrics.snapshot();
    let events = diagnostics["diagnostics"]["events"]
        .as_array()
        .ok_or("DIAG_EVENTS")?;
    need(events.len() == 4, "DIAG_COUNT")?;
    for (index, origin) in [
        "READINESS_FLAG",
        "DECODE",
        "STORAGE_READ_PERMIT",
        "VERIFICATION_PERMIT",
    ]
    .iter()
    .enumerate()
    {
        need(
            events[index]["origin"] == *origin
                && events[index]["stage"] == "ADMISSION"
                && events[index]["outcome"] == "ERROR",
            "DIAG_ORIGIN",
        )?;
        need(
            if index == 1 {
                events[index]["tx_id_hex"].is_null()
            } else {
                events[index]["tx_id_hex"] == hex::encode(tx)
            },
            "DIAG_ID",
        )?;
    }
    let network = success(
        &node,
        &mut scan,
        Request::GetNetwork,
        None,
        &[
            "network_descriptor_b64",
            "crypto_profile_b64",
            "network_id_hex",
            "config_hash_hex",
            "profile_id_hex",
            "genesis_hash_hex",
            "engine_genesis_sha256_hex",
            "mode",
        ],
    )
    .await?;
    need(
        checked(
            cec_api::decode(
                network["network_descriptor_b64"]
                    .as_str()
                    .ok_or("NETWORK_DESCRIPTOR")?,
                65536,
            ),
            "NETWORK_DESCRIPTOR",
        )? == raw,
        "NETWORK_DESCRIPTOR_BYTES",
    )?;
    let fields = &[
        "tx_id_hex",
        "status",
        "receipt_b64",
        "checkpoint_height",
        "last_error",
    ];
    let initial = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        initial["status"] == "UNKNOWN" && initial["receipt_b64"].is_null(),
        "INITIAL_STATUS",
    )?;
    let initial_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&initial_health["payment_backlog"], 0, 0, 0)?;
    // Operational hint regression on the real API and native parser. Mutating
    // an anchor does not create a valid proof: it must remain rejected, cause
    // no writer/queue change, and retain only one coalesced advisory root.
    let before_unknown = checked(writer.status(), "UNKNOWN_ANCHOR_BEFORE")?.durable_sequence;
    let unknown_root = cec_crypto::Anchor::empty_tree().to_bytes();
    need(
        !ledger.accepted_roots().contains(&unknown_root),
        "UNKNOWN_FIXTURE_ROOT",
    )?;
    let mut unknown_payment = payment.clone();
    unknown_payment[cec_crypto::HEADER_BYTES + 9..cec_crypto::HEADER_BYTES + 41]
        .copy_from_slice(&unknown_root);
    for request in [
        Request::DryRun {
            payment_b64: cec_api::encode(&unknown_payment),
        },
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&unknown_payment),
        },
    ] {
        error_response(&node, &mut scan, request, Code::UnknownAnchor).await?;
    }
    need(
        node.anchor_sync.queued_roots() == vec![unknown_root],
        "UNKNOWN_HINT_COALESCED",
    )?;
    need(
        checked(writer.status(), "UNKNOWN_ANCHOR_AFTER")?.durable_sequence == before_unknown
            && matches!(submitted.try_recv(), Err(mpsc::error::TryRecvError::Empty)),
        "UNKNOWN_NO_ADMISSION_OR_SIGNING",
    )?;
    let dry = success(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        &["tx_id_hex", "status"],
    )
    .await?;
    need(dry["status"] == "VALID_NOT_RESERVED", "DRY_STATUS")?;
    let queued = success(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        &["tx_id_hex", "status"],
    )
    .await?;
    need(
        queued["status"] == "PENDING_UNKNOWN"
            && checked(submitted.try_recv(), "QUEUED_BYTES")? == payment,
        "QUEUED_EXACT_BYTES",
    )?;
    let reserve = vote(checked(writer.reserve(&payment), "DURABLE_RESERVE")?)?;
    let pending_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&pending_health["payment_backlog"], 1, 0, 1)?;
    // The real one-member collector exercises reserve and publish diagnostics
    // with genuine checked votes. The fixture has no live transport or engine.
    checked(
        collector::collect(node.clone(), payment.clone()).await,
        "DIAG_COLLECTOR",
    )?;
    let collector_metrics = node.metrics.snapshot();
    let events = collector_metrics["diagnostics"]["events"]
        .as_array()
        .ok_or("DIAG_COLLECTOR_EVENTS")?;
    for stage in ["RESERVE", "PUBLISH"] {
        need(
            events.iter().any(|event| {
                event["tx_id_hex"] == hex::encode(tx)
                    && event["stage"] == stage
                    && event["origin"] == "COLLECTOR"
                    && event["outcome"] == "SUCCESS"
                    && event["verified_votes"] == 1
                    && event["quorum"] == 1
                    && event["attempt"] == 0
            }),
            "DIAG_QUORUM",
        )?;
    }
    need(
        collector_metrics["collector_completed"] == 1
            && events.iter().any(|event| {
                event["stage"] == "RECEIPT_RETENTION" && event["outcome"] == "SUCCESS"
            })
            && events
                .iter()
                .any(|event| event["stage"] == "ENGINE_SUBMIT" && event["outcome"] == "ERROR"),
        "DIAG_COLLECTOR_LIMITS",
    )?;
    let context = ledger.context();
    let roster = descriptor.roster();
    let rc = checked(
        Certificate::collect(&context, roster, Phase::Reserve, tx, &[reserve]),
        "RC_VERIFY",
    )?;
    let rc_bytes = checked(rc.encode(), "RC_ENCODE")?;
    let publish = vote(checked(
        writer.publish(&payment, &rc_bytes),
        "DURABLE_PUBLISH",
    )?)?;
    let publish_bytes = publish.encode();
    let pc = checked(
        Certificate::collect(&context, roster, Phase::Publish, tx, &[publish]),
        "PC_VERIFY",
    )?;
    let receipt = checked(Receipt::encode(&payment, &rc, &pc), "RECEIPT_ENCODE")?;
    checked(
        Receipt::decode(&receipt, &context, roster, 10000),
        "RECEIPT_VERIFY",
    )?;
    checked(writer.learn_receipt(&receipt), "DURABLE_RECEIPT")?;
    let final_status = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        final_status["status"] == "FINAL_NOT_YET_SPENDABLE"
            && checked(
                cec_api::decode(
                    final_status["receipt_b64"]
                        .as_str()
                        .ok_or("FINAL_RECEIPT")?,
                    65536,
                ),
                "FINAL_RECEIPT",
            )? == receipt,
        "FINAL_STATUS",
    )?;
    for (kind, expected) in [
        (cec_api::ArtifactKind::Payment, payment.as_slice()),
        (
            cec_api::ArtifactKind::ReservationCertificate,
            rc_bytes.as_slice(),
        ),
        (cec_api::ArtifactKind::PublishVote, publish_bytes.as_slice()),
        (cec_api::ArtifactKind::Receipt, receipt.as_slice()),
    ] {
        let value = success(
            &node,
            &mut scan,
            Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind,
            },
            None,
            &["tx_id_hex", "kind", "artifact_b64"],
        )
        .await?;
        need(
            value["tx_id_hex"] == hex::encode(tx)
                && checked(
                    cec_api::decode(value["artifact_b64"].as_str().ok_or("ARTIFACT")?, 65536),
                    "ARTIFACT",
                )? == expected,
            "ARTIFACT_EXACT_BYTES",
        )?;
    }
    let health = get_health(&node, &mut scan).await?;
    need(
        health["height"] == 0 && health["ready"] == true,
        "HEALTH_STATE",
    )?;
    complete_payment_backlog(&health["payment_backlog"], 0, 1, 1)?;
    let before_metrics_head = checked(writer.committed_head(), "METRICS_HEAD_BEFORE")?;
    let before_metrics_sequence =
        checked(writer.status(), "METRICS_STATUS_BEFORE")?.durable_sequence;
    let metric_fields = &[
        "diagnostics",
        "submitted",
        "rejected",
        "collector_completed",
        "collector_unresolved",
        "reserve",
        "publish",
        "collector",
        "verify",
        "timing_scope",
        "transport",
        "network_admission",
        "verification_work_pool",
        "storage",
    ];
    let metrics = success(
        &node,
        &mut scan,
        Request::GetMetrics,
        Some(format!("Bearer {token}")),
        metric_fields,
    )
    .await?;
    for field in ["reserve", "publish", "collector", "verify"] {
        shape(&metrics[field], &["samples", "p50_us", "p95_us", "p99_us"])?;
    }
    shape(
        &metrics["transport"],
        &[
            "logical_frame_bytes_sent",
            "logical_frame_bytes_received",
            "rejected",
            "scope",
        ],
    )?;
    let admission = &metrics["network_admission"];
    shape(
        admission,
        &[
            "schema",
            "scope",
            "queued_bytes",
            "queued_bytes_peak",
            "queued_bytes_limit",
            "byte_budget_refused",
            "active_read_streams",
            "read_streams_peak",
            "read_streams_limit",
            "admitted_requests",
            "admitted_requests_peak",
            "admitted_requests_limit",
            "per_peer_requests_peak",
            "per_peer_requests_limit",
        ],
    )?;
    need(
        admission["schema"] == "cec-network-admission-v1"
            && admission["scope"]
                == "aggregate CEC frame allocations and codec read streams since transport start; counters sampled independently; excludes kernel/Noise/Yamux buffers and caller-owned bytes"
            && admission["queued_bytes_limit"] == 32 * 1024 * 1024
            && admission["read_streams_limit"] == 2
            && admission["admitted_requests_limit"] == 2
            && admission["per_peer_requests_limit"] == 1,
        "NETWORK_ADMISSION_CONFIG",
    )?;
    for field in [
        "queued_bytes",
        "queued_bytes_peak",
        "byte_budget_refused",
        "active_read_streams",
        "read_streams_peak",
        "admitted_requests",
        "admitted_requests_peak",
        "per_peer_requests_peak",
    ] {
        need(admission[field] == 0, "NETWORK_ADMISSION_STOPPED_IDLE")?;
    }
    let work_pool = &metrics["verification_work_pool"];
    shape(
        work_pool,
        &[
            "schema",
            "scope",
            "active",
            "active_peak",
            "available",
            "limit",
            "admission_refused",
        ],
    )?;
    need(
        work_pool["schema"] == "cec-node-verification-work-pool-v1"
            && work_pool["scope"]
                == "bounded blocking proof and durable work submitted by this node; active, active_peak, and available are sampled independently; excludes the writer verification gate"
            && work_pool["active"] == 0
            && work_pool["active_peak"] == 1
            && work_pool["available"] == 1
            && work_pool["limit"] == 1
            && work_pool["admission_refused"] == 1,
        "VERIFICATION_WORK_POOL_OBSERVATION",
    )?;
    let diagnostics = &metrics["diagnostics"];
    need(
        diagnostics["schema_version"] == "cec-node-diagnostics-v1"
            && diagnostics["available"] == true
            && diagnostics["context"] == metrics["storage"]["context"]
            && diagnostics["db_open_epoch_hex"] == metrics["storage"]["db_open_epoch_hex"],
        "DIAG_CONTEXT",
    )?;
    let storage = &metrics["storage"];
    shape(
        storage,
        &[
            "schema_version",
            "scope",
            "context",
            "db_open_epoch_hex",
            "sample_started_ns",
            "sample_finished_ns",
            "clock_scope",
            "statistics_available",
            "configured_statistics_level",
            "collection_scope",
            "counter_scope",
            "counter_units",
            "counters",
            "db_gauge_scope",
            "db_gauges",
            "column_family_gauge_units",
            "column_families",
        ],
    )?;
    shape(
        &storage["context"],
        &[
            "run_id",
            "mode",
            "network_id_hex",
            "config_hash_hex",
            "profile_id_hex",
            "transport_peer_id",
            "native_engine_node_id",
        ],
    )?;
    need(
        storage["schema_version"] == cec_store::STORAGE_METRICS_SCHEMA
            && storage["statistics_available"] == true
            && storage["context"]["run_id"] == node.run_id
            && storage["context"]["mode"] == "cec"
            && storage["context"]["network_id_hex"] == hex::encode(node.descriptor.network_id())
            && storage["context"]["config_hash_hex"] == hex::encode(node.context.config)
            && storage["context"]["profile_id_hex"] == hex::encode(node.context.profile)
            && storage["context"]["transport_peer_id"] == node.own_peer.to_string()
            && storage["context"]["native_engine_node_id"] == node.engine.expected_node_id,
        "METRICS_CONTEXT",
    )?;
    let decimal = |value: &Value| -> Check<u64> {
        let text = value.as_str().ok_or("METRIC_DECIMAL_STRING")?;
        let value: u64 = checked(text.parse(), "METRIC_U64")?;
        need(value.to_string() == text, "METRIC_CANONICAL_DECIMAL")?;
        Ok(value)
    };
    let metric_value = |value: &Value| -> Check {
        shape(value, &["value", "unavailable_reason"])?;
        decimal(&value["value"])?;
        need(value["unavailable_reason"].is_null(), "METRIC_AVAILABLE")
    };
    let epoch = storage["db_open_epoch_hex"]
        .as_str()
        .ok_or("METRICS_EPOCH")?;
    need(
        epoch.len() == 32
            && epoch
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            && decimal(&storage["sample_started_ns"])? <= decimal(&storage["sample_finished_ns"])?,
        "METRICS_BRACKET",
    )?;
    let counters = storage["counters"].as_object().ok_or("METRICS_COUNTERS")?;
    need(counters.len() == 8, "METRICS_COUNTER_BOUND")?;
    for value in counters.values() {
        metric_value(value)?;
    }
    shape(
        &storage["db_gauges"],
        &["running_compactions", "running_flushes"],
    )?;
    for name in ["running_compactions", "running_flushes"] {
        metric_value(&storage["db_gauges"][name])?;
    }
    let families = storage["column_families"].as_array().ok_or("METRICS_CFS")?;
    need(families.len() == 17, "METRICS_CF_BOUND")?;
    for (family, name) in families
        .iter()
        .zip(std::iter::once("default").chain(cec_store::COLUMN_FAMILIES.iter().copied()))
    {
        shape(
            family,
            &[
                "name",
                "compaction_pending",
                "mem_table_flush_pending",
                "immutable_memtables",
                "estimated_pending_compaction_bytes",
                "background_errors",
            ],
        )?;
        need(family["name"] == name, "METRICS_CF_NAME")?;
        for field in [
            "compaction_pending",
            "mem_table_flush_pending",
            "immutable_memtables",
            "estimated_pending_compaction_bytes",
            "background_errors",
        ] {
            metric_value(&family[field])?;
        }
    }
    // Authentication must precede the bounded disk-read permit acquisition.
    let held_reader = checked(
        node.readers.clone().try_acquire_owned(),
        "METRICS_READER_HOLD",
    )?;
    for (authorization, code) in [
        (None, Code::LocalAuthRequired),
        (
            Some("Bearer deliberately-invalid".to_owned()),
            Code::LocalAuthRequired,
        ),
        (Some(format!("Bearer {token}")), Code::Busy),
    ] {
        let response = node.clone().api(Request::GetMetrics, authorization).await;
        scan.response(&response)?;
        need(
            !response.ok && response.code == Some(code) && response.data.is_none(),
            "METRICS_AUTH_OR_BOUND",
        )?;
    }
    drop(held_reader);
    let next_metrics = success(
        &node,
        &mut scan,
        Request::GetMetrics,
        Some(format!("Bearer {token}")),
        metric_fields,
    )
    .await?;
    need(
        next_metrics["storage"]["db_open_epoch_hex"] == storage["db_open_epoch_hex"]
            && next_metrics["storage"]["context"] == storage["context"]
            && decimal(&next_metrics["storage"]["sample_started_ns"])?
                >= decimal(&storage["sample_finished_ns"])?
            && checked(writer.committed_head(), "METRICS_HEAD_AFTER")? == before_metrics_head
            && checked(writer.status(), "METRICS_STATUS_AFTER")?.durable_sequence
                == before_metrics_sequence,
        "METRICS_READ_ONLY_EPOCH",
    )?;
    let stream = success(
        &node,
        &mut scan,
        Request::StreamCheckpoints {
            from_height: 1,
            limit: 1,
        },
        None,
        &["checkpoints", "next_height", "tip_height"],
    )
    .await?;
    need(
        stream["checkpoints"].as_array().is_some_and(Vec::is_empty) && stream["tip_height"] == 0,
        "EMPTY_STREAM",
    )?;
    error_response(
        &node,
        &mut scan,
        Request::GetCheckpoint { height: 1 },
        Code::NotFound,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetMetrics,
        Code::LocalAuthRequired,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: "invalid".into(),
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&memo),
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::StreamCheckpoints {
            from_height: 0,
            limit: 1,
        },
        Code::Malformed,
    )
    .await?;
    error_response(
        &node,
        &mut scan,
        Request::GetArtifact {
            tx_id_hex: hex::encode([0; 32]),
            kind: cec_api::ArtifactKind::Receipt,
        },
        Code::NotFound,
    )
    .await?;
    let mut entry = Vec::new();
    checked(put_bytes(&mut entry, &receipt), "APPLICATION_ENTRY")?;
    let checkpoint = checked(
        writer.prepare_checkpoint(1, &[entry], [0x71; 32]),
        "APPLICATION_PREPARE",
    )?;
    checked(
        writer.commit_checkpoint(1, checkpoint.input_hash),
        "APPLICATION_COMMIT",
    )?;
    let included = success(
        &node,
        &mut scan,
        Request::GetPaymentStatus {
            tx_id_hex: hex::encode(tx),
        },
        None,
        fields,
    )
    .await?;
    need(
        included["status"] == "CHECKPOINTED" && included["checkpoint_height"] == 1,
        "APPLICATION_INCLUDED",
    )?;
    let checkpointed_health = get_health(&node, &mut scan).await?;
    complete_payment_backlog(&checkpointed_health["payment_backlog"], 0, 0, 1)?;
    let retry = success(
        &node,
        &mut scan,
        Request::SubmitPayment {
            payment_b64: cec_api::encode(&payment),
        },
        None,
        fields,
    )
    .await?;
    need(retry["status"] == "CHECKPOINTED", "EXACT_RETRY")?;
    error_response(
        &node,
        &mut scan,
        Request::DryRun {
            payment_b64: cec_api::encode(&payment),
        },
        Code::AlreadyCheckpointed,
    )
    .await?;
    // No block RPC server is created. The application-only checkpoint cannot
    // be marketed as a native signed block or a successful checkpoint response.
    need(
        node.network.counters().bytes_sent == 0 && node.network.counters().bytes_received == 0,
        "NO_PEER_TRAFFIC",
    )?;
    need(
        scan.responses == 34 && started.elapsed().as_secs() < 180,
        "CASE_BOUND",
    )?;
    println!(
        "NODE_PRIVATE_OUTPUT_NATIVE_PASS proofs=2 response_bodies=34 admission_origin_cases=4 api_operations=9 unknown_anchor_rejections=2 coalesced_hint=1 unknown_anchor_admission=0 durable_receipt=1 actual_input_path=1 ovk_scopes=4 payment_backlog_snapshots=4 payment_backlog_pending=1 payment_backlog_final=1 payment_backlog_checkpointed=1 storage_samples=2 metrics_auth_rejections=2 metrics_reader_busy=1 metrics_durable_mutations=0 application_checkpoint=1 live_http=0 native_signed_blocks=0"
    );
    Ok(())
}

#[test]
fn payment_backlog_public_shape_contract() {
    let backlog = |state: &str,
                   pending_total: Value,
                   final_total: Value,
                   pending_observed: Value,
                   final_observed: Value,
                   examined: Value,
                   unavailable_reason: Value| {
        json!({
            "schema":"cec-local-payment-backlog-v1",
            "scope":"local_retained_cec_payments",
            "state":state,
            "pending_total":pending_total,
            "final_total":final_total,
            "pending_observed":pending_observed,
            "final_observed":final_observed,
            "examined":examined,
            "limit":64,
            "unavailable_reason":unavailable_reason,
        })
    };
    for value in [
        backlog(
            "complete",
            json!(2),
            json!(1),
            json!(2),
            json!(1),
            json!(7),
            Value::Null,
        ),
        backlog(
            "complete",
            json!(0),
            json!(0),
            json!(0),
            json!(0),
            json!(64),
            Value::Null,
        ),
        backlog(
            "truncated",
            Value::Null,
            Value::Null,
            json!(0),
            json!(0),
            json!(64),
            Value::Null,
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("SIGNING_HALTED"),
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("STORAGE_FAILURE"),
        ),
        backlog(
            "unavailable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!("STORE_INTEGRITY_FAILURE"),
        ),
        backlog(
            "not_applicable",
            Value::Null,
            Value::Null,
            Value::Null,
            Value::Null,
            json!(0),
            json!("BFT_CONTROL_NO_CEC_FAST_PATH"),
        ),
    ] {
        payment_backlog(&value).expect("approved aggregate shape");
    }
    let mut extra = backlog(
        "complete",
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        Value::Null,
    );
    extra["payments"] = json!([]);
    assert_eq!(payment_backlog(&extra), Err("OUTPUT_FIELDS"));
    let unknown = backlog(
        "unknown",
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
        Value::Null,
    );
    assert_eq!(payment_backlog(&unknown), Err("PAYMENT_BACKLOG_STATE"));
    let over_limit = backlog(
        "complete",
        json!(0),
        json!(0),
        json!(0),
        json!(0),
        json!(65),
        Value::Null,
    );
    assert_eq!(
        payment_backlog(&over_limit),
        Err("PAYMENT_BACKLOG_COMPLETE")
    );
}

#[test]
#[ignore = "explicit real native Node.api serialization fixture; release, Rayon2, one test thread, 180s bound"]
fn native_node_api_private_output_serialization() {
    let previous = std::panic::take_hook();
    std::panic::set_hook(Box::new(|_| {
        eprintln!("NODE_PRIVATE_OUTPUT_PANIC_REDACTED")
    }));
    let result = std::panic::catch_unwind(|| {
        let runtime = checked(
            tokio::runtime::Builder::new_current_thread()
                .max_blocking_threads(2)
                .enable_all()
                .build(),
            "TEST_RUNTIME",
        )?;
        runtime.block_on(run_case())
    });
    std::panic::set_hook(previous);
    match result {
        Ok(Ok(())) => (),
        Ok(Err(code)) => panic!("NODE_PRIVATE_OUTPUT_{code}"),
        Err(_) => panic!("NODE_PRIVATE_OUTPUT_NATIVE_PANIC"),
    }
}
