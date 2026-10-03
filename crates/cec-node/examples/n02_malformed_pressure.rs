//! Bounded, test-only N02 raw malformed-frame sender.
//!
//! This example deliberately bypasses only the sender's local frame decoder.
//! The remote endpoint remains the ordinary authenticated CEC Noise/TCP/Yamux
//! receiver. It has no validator-signing, wallet, or monetary authority.

use cec_core::wire::{Context, Frame, put_bytes};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, identity,
    multiaddr::Protocol,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    fs::File,
    future::Future,
    io::{self, Read, Write},
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    sync::atomic::{AtomicU64, Ordering},
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

const PLAN_SCHEMA: &str = "cec-n02-malformed-pressure-plan-v1";
const NSR_PLAN_SCHEMA: &str = "cec-nsr-peer-pressure-plan-v1";
const NSR_RESULT_SCHEMA: &str = "cec-nsr-peer-pressure-result-v1";
const W06_PLAN_SCHEMA: &str = "cec-w06-malformed-pressure-plan-v2";
const W06_MEASURED_PLAN_SCHEMA: &str = "cec-w06-malformed-pressure-plan-v3";
const RESULT_SCHEMA: &str = "cec-n02-malformed-pressure-result-v3";
const W06_RESULT_SCHEMA: &str = "cec-w06-malformed-pressure-result-v4";
const W06_MEASURED_RESULT_SCHEMA: &str = "cec-w06-malformed-pressure-result-v5";
const RESERVATION_SCHEMA: &str = "cec-n02-malformed-pressure-output-reservation-v1";
const ROLE: &str = "n02-test-only-raw-transport";
const PROTOCOL: &str = "/cec/v0/1";
const MAX_PLAN_BYTES: u64 = 64 * 1024;
const MAX_KEY_BYTES: u64 = 4096;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_PRESSURE_BYTES: usize = 32 * 1024 * 1024;
const MAX_INCOMPLETE: usize = 64;
static OUTPUT_COUNTER: AtomicU64 = AtomicU64::new(0);

const CASES: [&str; 10] = [
    "oversize_prefix",
    "short_declared_payload",
    "u32_max_prefix",
    "truncated_prefix",
    "truncated_payload",
    "trailing_byte",
    "unsupported_version",
    "unsupported_type",
    "wrong_network",
    "wrong_config",
];

#[derive(Debug)]
struct AppError(&'static str);

type AppResult<T> = Result<T, AppError>;

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_id: String,
    role: String,
    sender_peer_id: String,
    target_peer_id: String,
    target: Target,
    context: PlanContext,
    max_frame: usize,
    named_cases: Vec<String>,
    request_timeout_ms: u64,
    overall_deadline_ms: u64,
    drain_timeout_ms: u64,
    incomplete_prefix: IncompletePrefix,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invalid_proof: Option<InvalidProof>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    w06: Option<W06Profile>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    semantic_inputs: Option<SemanticInputs>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    direct_duplicate: Option<DirectDuplicate>,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(tag = "scope", rename_all = "snake_case", deny_unknown_fields)]
enum Target {
    LoopbackFixture {
        address: String,
    },
    IsolatedCecLabV1 {
        address: String,
        expected_netns_inode: u64,
        expected_userns_inode: u64,
        host_netns_inode: u64,
        host_userns_inode: u64,
    },
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PlanContext {
    network_hex: String,
    config_hex: String,
    profile_hex: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct IncompletePrefix {
    count: usize,
    hold_ms: u64,
    #[serde(default = "one_round")]
    rounds: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct InvalidProof {
    path: String,
    sha256: String,
    accepted_root_hex: String,
    fee_atomic: u64,
    attempts: usize,
    max_inflight: usize,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct PrivateInput {
    path: String,
    sha256: String,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct SemanticInputs {
    honest_payment: PrivateInput,
    // Optional input is a genuine receipt's independently qualified signature
    // mutation, supplied by the maintained private fixture. No keys are loaded.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    invalid_receipt: Option<PrivateInput>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    valid_duplicate: Option<ValidDuplicate>,
}

// Public roster is independently bound to the actual generated descriptor by
// the root producer. This role never imports validator signing keys.
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct ValidDuplicate {
    payment: PrivateInput,
    public_keys_hex: Vec<String>,
    target_signer_index: u32,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct W06Profile {
    mode: String,
    seed: u64,
    offered_duration_ms: u64,
    max_malformed_outstanding: usize,
    engine_rpc_address: String,
    engine_node_id: String,
    chain_id: String,
    categories: W06Categories,
}

#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct W06Categories {
    invalid_envelope: usize,
    over_bound_frame: usize,
    truncated_interrupted: usize,
    malformed_proof: usize,
}

fn one_round() -> usize {
    1
}

#[derive(Clone, Copy, Debug)]
struct NamespaceSnapshot {
    current_net: u64,
    current_user: u64,
    host_net: u64,
    host_user: u64,
}

#[derive(Debug)]
struct ValidatedPlan {
    source: Plan,
    sender: PeerId,
    target: PeerId,
    address: Multiaddr,
    context: Context,
    scope: &'static str,
    invalid_proof: Option<Vec<u8>>,
    semantic_packets: Vec<(&'static str, Vec<u8>)>,
}

#[derive(Debug)]
struct Cli {
    plan: PathBuf,
    expected_hash: String,
    transport_key: PathBuf,
    output: PathBuf,
}

#[derive(Clone, Debug)]
struct RawRequest {
    identity: String,
    bytes: Vec<u8>,
    hold: Duration,
}

#[derive(Clone)]
struct RawCodec {
    context: Context,
    max_frame: usize,
    written: mpsc::Sender<WrittenNotice>,
    origin: Instant,
}

#[derive(Debug)]
struct WrittenNotice {
    identity: String,
    local_flush_elapsed_ns: u64,
}

impl request_response::Codec for RawCodec {
    type Protocol = StreamProtocol;
    type Request = RawRequest;
    type Response = Vec<u8>;

    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
    ) -> io::Result<RawRequest> {
        Err(io::ErrorKind::Unsupported.into())
    }

    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<Vec<u8>> {
        let mut prefix = [0; 4];
        io.read_exact(&mut prefix).await?;
        let length = u32::from_le_bytes(prefix) as usize;
        if !(83..=self.max_frame).contains(&length) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; length + 4];
        bytes[..4].copy_from_slice(&prefix);
        io.read_exact(&mut bytes[4..]).await?;
        let mut tail = [0];
        if io.read(&mut tail).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Frame::decode(&bytes, &self.context, self.max_frame)
            .map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(bytes)
    }

    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: RawRequest,
    ) -> io::Result<()> {
        if request.bytes.len() > self.max_frame.saturating_add(5) {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        io.write_all(&request.bytes).await?;
        io.flush().await?;
        self.written
            .try_send(WrittenNotice {
                identity: request.identity,
                local_flush_elapsed_ns: elapsed_ns(self.origin),
            })
            .map_err(|_| io::ErrorKind::Other)?;
        tokio::time::sleep(request.hold).await;
        io.close().await
    }

    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        _: &mut T,
        _: Vec<u8>,
    ) -> io::Result<()> {
        Err(io::ErrorKind::Unsupported.into())
    }
}

type RawSwarm = Swarm<request_response::Behaviour<RawCodec>>;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Terminal {
    Completed,
    Refused,
    TimedOut,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum PollEnd {
    Terminal,
    Cancelled,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum SenderSettlement {
    Closed,
    TimedOut,
}

#[derive(Debug)]
struct Outcome {
    request_identity: String,
    case: String,
    offered: bool,
    written: bool,
    terminal: Option<Terminal>,
    code: Option<&'static str>,
    sender_offer_elapsed_ns: Option<u64>,
    local_write_flush_elapsed_ns: Option<u64>,
    sender_terminal_elapsed_ns: Option<u64>,
    response_request_id: Option<[u8; 16]>,
    response_observation: Option<ResponseObservation>,
    duplicate_observation: Option<DuplicateObservation>,
}

struct Accounting<'a> {
    written_rx: &'a mut mpsc::Receiver<WrittenNotice>,
    indexes: &'a HashMap<String, usize>,
    pending: &'a mut HashMap<request_response::OutboundRequestId, usize>,
    outcomes: &'a mut [Outcome],
}

#[derive(Debug, Serialize)]
struct PublicOutcome {
    request_identity: String,
    case: String,
    offered: bool,
    written: bool,
    terminal: Terminal,
    code: &'static str,
    sender_offer_elapsed_ns: Option<u64>,
    local_write_flush_elapsed_ns: Option<u64>,
    sender_terminal_elapsed_ns: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    response_observation: Option<ResponseObservation>,
    #[serde(skip_serializing_if = "Option::is_none")]
    duplicate_observation: Option<DuplicateObservation>,
}

#[derive(Debug, Serialize)]
struct DuplicateObservation {
    #[serde(skip_serializing_if = "Option::is_none")]
    raw_vote_hex: Option<String>,
    response_type: u8,
    tx_id_hex: String,
    signer_index: u32,
    vote_sha256: String,
    signature_strictly_verified: bool,
}

#[derive(Clone, Copy, Debug, Serialize)]
struct ResponseObservation {
    response_type: u8,
    error_code: u16,
    semantic_rejected: bool,
    admission_outcome: bool,
}

#[derive(Debug, Default, Serialize)]
struct SemanticCounts {
    planned: usize,
    offered: usize,
    flushed: usize,
    processed_decoded: usize,
    semantic_rejected: usize,
    admission_outcomes: usize,
    processing_unknown: usize,
}

#[derive(Debug, Serialize)]
struct SemanticCase {
    case: &'static str,
    #[serde(flatten)]
    counts: SemanticCounts,
}

#[derive(Debug, Serialize)]
struct Clock {
    kind: &'static str,
    unit: &'static str,
    origin: &'static str,
}

#[derive(Debug, Serialize)]
struct Counts {
    planned: usize,
    offered: usize,
    written: usize,
    completed: usize,
    refused: usize,
    timed_out: usize,
    cancelled: usize,
}

#[derive(Debug, Serialize)]
struct Report {
    schema: &'static str,
    plan_sha256: String,
    run_id: String,
    role: &'static str,
    target_scope: &'static str,
    sender_peer_id: String,
    target_peer_id: String,
    status: &'static str,
    error_code: Option<&'static str>,
    clock: Clock,
    counts: Counts,
    outcomes: Vec<PublicOutcome>,
    #[serde(skip_serializing_if = "Option::is_none")]
    w06: Option<W06Report>,
    #[serde(skip_serializing_if = "Option::is_none")]
    semantic_counts: Option<SemanticCounts>,
    #[serde(skip_serializing_if = "Option::is_none")]
    semantic_cases: Option<Vec<SemanticCase>>,
    #[serde(skip_serializing_if = "Option::is_none")]
    invalid_receipt_scope: Option<&'static str>,
}

#[derive(Debug, Serialize)]
struct W06Report {
    mode: String,
    seed: u64,
    offered_duration_ms: u64,
    max_malformed_outstanding: usize,
    proof_entrypoint: &'static str,
    proof_rejection: &'static str,
    framing_scope: &'static str,
    categories: W06CategoriesReport,
}

#[derive(Debug, Serialize)]
struct W06CategoriesReport {
    invalid_envelope: usize,
    over_bound_frame: usize,
    truncated_interrupted: usize,
    malformed_proof: usize,
}

#[derive(Debug)]
struct ReservedOutput {
    file: File,
    path: PathBuf,
    device: u64,
    inode: u64,
}

#[derive(Debug)]
struct UncommittedOutput {
    file: Option<File>,
    path: PathBuf,
    device: u64,
    inode: u64,
    cleanup: bool,
}

impl UncommittedOutput {
    fn file_mut(&mut self) -> &mut File {
        self.file.as_mut().expect("uncommitted output file")
    }

    fn preserve(mut self) -> ReservedOutput {
        self.cleanup = false;
        ReservedOutput {
            file: self.file.take().expect("uncommitted output file"),
            path: self.path.clone(),
            device: self.device,
            inode: self.inode,
        }
    }
}

impl Drop for UncommittedOutput {
    fn drop(&mut self) {
        if self.cleanup && same_file(&self.path, self.device, self.inode) {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn parse_cli() -> AppResult<Cli> {
    let mut values: HashMap<String, String> = HashMap::new();
    let mut args = env::args_os();
    let _program = args.next();
    while let Some(flag) = args.next() {
        let flag = flag.into_string().map_err(|_| AppError("CLI_ENCODING"))?;
        if !matches!(
            flag.as_str(),
            "--plan" | "--expected-plan-sha256" | "--transport-key-file" | "--output"
        ) || values.contains_key(&flag)
        {
            return Err(AppError("CLI_ARGUMENT"));
        }
        let value = args
            .next()
            .ok_or(AppError("CLI_ARGUMENT"))?
            .into_string()
            .map_err(|_| AppError("CLI_ENCODING"))?;
        if value.is_empty() {
            return Err(AppError("CLI_ARGUMENT"));
        }
        values.insert(flag, value);
    }
    if values.len() != 4 {
        return Err(AppError("CLI_ARGUMENT"));
    }
    Ok(Cli {
        plan: PathBuf::from(values.remove("--plan").ok_or(AppError("CLI_ARGUMENT"))?),
        expected_hash: values
            .remove("--expected-plan-sha256")
            .ok_or(AppError("CLI_ARGUMENT"))?,
        transport_key: PathBuf::from(
            values
                .remove("--transport-key-file")
                .ok_or(AppError("CLI_ARGUMENT"))?,
        ),
        output: PathBuf::from(values.remove("--output").ok_or(AppError("CLI_ARGUMENT"))?),
    })
}

fn elapsed_ns(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
}

fn open_bounded(path: &Path, maximum: u64, code: &'static str) -> AppResult<File> {
    let descriptor = open(
        path,
        OFlags::RDONLY | OFlags::NOFOLLOW | OFlags::NONBLOCK | OFlags::CLOEXEC,
        Mode::empty(),
    )
    .map_err(|_| AppError(code))?;
    let file = File::from(descriptor);
    let metadata = file.metadata().map_err(|_| AppError(code))?;
    if !metadata.is_file() || metadata.len() > maximum {
        return Err(AppError(code));
    }
    Ok(file)
}

fn read_opened_bounded(file: File, maximum: u64, code: &'static str) -> AppResult<Vec<u8>> {
    let limit = maximum.checked_add(1).ok_or(AppError(code))?;
    let capacity = usize::try_from(limit).map_err(|_| AppError(code))?;
    let mut bytes = Vec::with_capacity(capacity);
    if file.take(limit).read_to_end(&mut bytes).is_err() {
        bytes.fill(0);
        return Err(AppError(code));
    }
    if bytes.len() as u64 > maximum {
        bytes.fill(0);
        return Err(AppError(code));
    }
    Ok(bytes)
}

fn read_bounded(path: &Path, maximum: u64, code: &'static str) -> AppResult<Vec<u8>> {
    let file = open_bounded(path, maximum, code)?;
    read_opened_bounded(file, maximum, code)
}

fn load_plan(path: &Path, expected: &str) -> AppResult<(Plan, String)> {
    if !lower_hex(expected, 32) {
        return Err(AppError("PLAN_HASH_ENCODING"));
    }
    let bytes = read_bounded(path, MAX_PLAN_BYTES, "PLAN_READ")?;
    let actual = hex::encode(Sha256::digest(&bytes));
    if actual != expected {
        return Err(AppError("PLAN_HASH_MISMATCH"));
    }
    let plan = serde_json::from_slice(&bytes).map_err(|_| AppError("PLAN_JSON"))?;
    Ok((plan, actual))
}

fn effective_uid() -> AppResult<u32> {
    fs::metadata("/proc/self")
        .map(|metadata| metadata.uid())
        .map_err(|_| AppError("KEY_FILE_POLICY"))
}

fn open_transport_key(path: &Path, owner_uid: u32) -> AppResult<File> {
    let file = open_bounded(path, MAX_KEY_BYTES, "KEY_FILE_POLICY")?;
    let metadata = file.metadata().map_err(|_| AppError("KEY_FILE_POLICY"))?;
    if metadata.len() == 0
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("KEY_FILE_POLICY"));
    }
    Ok(file)
}

fn load_transport_key_for_owner(
    path: &Path,
    expected: PeerId,
    owner_uid: u32,
) -> AppResult<identity::Keypair> {
    let file = open_transport_key(path, owner_uid)?;
    let mut bytes = read_opened_bounded(file, MAX_KEY_BYTES, "KEY_READ")?;
    let decoded = identity::Keypair::from_protobuf_encoding(&bytes);
    bytes.fill(0);
    let key = decoded.map_err(|_| AppError("KEY_ENCODING"))?;
    if key.public().to_peer_id() != expected {
        return Err(AppError("KEY_IDENTITY_MISMATCH"));
    }
    Ok(key)
}

fn load_transport_key(path: &Path, expected: PeerId) -> AppResult<identity::Keypair> {
    load_transport_key_for_owner(path, expected, effective_uid()?)
}

fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

fn decode_id(value: &str) -> AppResult<[u8; 32]> {
    if !lower_hex(value, 32) {
        return Err(AppError("CONTEXT_ENCODING"));
    }
    let bytes = hex::decode(value).map_err(|_| AppError("CONTEXT_ENCODING"))?;
    bytes.try_into().map_err(|_| AppError("CONTEXT_ENCODING"))
}

fn load_invalid_proof(
    value: &InvalidProof,
    context: &Context,
    owner_uid: u32,
) -> AppResult<Vec<u8>> {
    let path = Path::new(&value.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        || !lower_hex(&value.sha256, 32)
        || !lower_hex(&value.accepted_root_hex, 32)
        || value.max_inflight != 4
    {
        return Err(AppError("INVALID_PROOF_PLAN"));
    }
    let file = open_bounded(
        path,
        cec_crypto::PAYMENT_BYTES as u64,
        "INVALID_PROOF_FILE_POLICY",
    )?;
    let metadata = file
        .metadata()
        .map_err(|_| AppError("INVALID_PROOF_FILE_POLICY"))?;
    if metadata.len() != cec_crypto::PAYMENT_BYTES as u64
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("INVALID_PROOF_FILE_POLICY"));
    }
    let bytes = read_opened_bounded(file, cec_crypto::PAYMENT_BYTES as u64, "INVALID_PROOF_READ")?;
    if hex::encode(Sha256::digest(&bytes)) != value.sha256 {
        return Err(AppError("INVALID_PROOF_HASH"));
    }
    let payment_context = cec_crypto::PaymentContext {
        network_id: context.network,
        config_hash: context.config,
        profile_id: context.profile,
        fee: value.fee_atomic,
    };
    let accepted_root = decode_id(&value.accepted_root_hex)?;
    if !payment_context
        .header_bytes()
        .is_ok_and(|header| bytes.get(..cec_crypto::HEADER_BYTES) == Some(header.as_slice()))
        || !cec_crypto::unverified_anchor_hint(&bytes, &payment_context)
            .is_ok_and(|hint| hint.root() == accepted_root)
    {
        return Err(AppError("INVALID_PROOF_CONTEXT"));
    }
    Ok(bytes)
}

fn semantic_input(value: &PrivateInput, maximum: usize, owner_uid: u32) -> AppResult<Vec<u8>> {
    let path = Path::new(&value.path);
    if !path.is_absolute()
        || path
            .components()
            .any(|part| part == std::path::Component::ParentDir)
        || !lower_hex(&value.sha256, 32)
    {
        return Err(AppError("NSR_SEMANTIC_INPUT"));
    }
    let file = open_bounded(path, maximum as u64, "NSR_SEMANTIC_FILE_POLICY")?;
    let metadata = file
        .metadata()
        .map_err(|_| AppError("NSR_SEMANTIC_FILE_POLICY"))?;
    if metadata.len() == 0
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("NSR_SEMANTIC_FILE_POLICY"));
    }
    let bytes = read_opened_bounded(file, maximum as u64, "NSR_SEMANTIC_READ")?;
    if hex::encode(Sha256::digest(&bytes)) != value.sha256 {
        return Err(AppError("NSR_SEMANTIC_HASH"));
    }
    Ok(bytes)
}

fn load_semantic_packets(
    plan: &Plan,
    context: &Context,
) -> AppResult<Vec<(&'static str, Vec<u8>)>> {
    let Some(inputs) = &plan.semantic_inputs else {
        return Ok(Vec::new());
    };
    let proof = plan
        .invalid_proof
        .as_ref()
        .ok_or(AppError("NSR_SEMANTIC_PLAN"))?;
    // Use the same canonical header/anchor parser as the maintained proof input.
    // This establishes input binding only, not genuine payment validity; the
    // root qualification and the real receiver establish that separately.
    let mut payment = load_invalid_proof(
        &InvalidProof {
            path: inputs.honest_payment.path.clone(),
            sha256: inputs.honest_payment.sha256.clone(),
            accepted_root_hex: proof.accepted_root_hex.clone(),
            fee_atomic: proof.fee_atomic,
            attempts: 1,
            max_inflight: 4,
        },
        context,
        effective_uid()?,
    )?;
    if payment.len() > 10_000 {
        return Err(AppError("NSR_SEMANTIC_INPUT"));
    }
    let honest = payment.clone();
    *payment.last_mut().ok_or(AppError("NSR_SEMANTIC_INPUT"))? ^= 1;
    let mut body = Vec::new();
    put_bytes(&mut body, &payment).map_err(|_| AppError("NSR_SEMANTIC_FRAME"))?;
    let auth = cec_network::fixed::encode(context, 1, *b"NSR-AUTH-0000000", &body, plan.max_frame)
        .map_err(|_| AppError("NSR_SEMANTIC_FRAME"))?;
    let mut packets = vec![("invalid_authorization", auth)];
    if let Some(input) = &inputs.invalid_receipt {
        let receipt = semantic_input(input, plan.max_frame - 83, effective_uid()?)?;
        let packet =
            cec_network::fixed::encode(context, 5, *b"NSR-RCPT-0000000", &receipt, plan.max_frame)
                .map_err(|_| AppError("NSR_SEMANTIC_FRAME"))?;
        packets.push(("invalid_receipt", packet));
    }
    if let Some(duplicate) = &inputs.valid_duplicate {
        duplicate_roster(duplicate)?;
        // Use a distinct fresh payment; the auth mutation source is already
        // offered during HTTP warmup. This duplicate is a peer signing probe;
        // the independent cold honest probe uses HTTP admission observations.
        let raw = load_invalid_proof(
            &InvalidProof {
                path: duplicate.payment.path.clone(),
                sha256: duplicate.payment.sha256.clone(),
                accepted_root_hex: proof.accepted_root_hex.clone(),
                fee_atomic: proof.fee_atomic,
                attempts: 1,
                max_inflight: 4,
            },
            context,
            effective_uid()?,
        )?;
        if raw.len() > 10_000 || raw == honest {
            return Err(AppError("NSR_DUPLICATE_INPUT"));
        }
        let mut body = Vec::new();
        put_bytes(&mut body, &raw).map_err(|_| AppError("NSR_SEMANTIC_FRAME"))?;
        for (case, correlation) in [
            ("valid_duplicate_first", *b"NSR-DUP1-0000000"),
            ("valid_duplicate_repeat", *b"NSR-DUP2-0000000"),
        ] {
            let frame = cec_network::fixed::encode(context, 1, correlation, &body, plan.max_frame)
                .map_err(|_| AppError("NSR_SEMANTIC_FRAME"))?;
            packets.push((case, frame));
        }
    }
    Ok(packets)
}

fn duplicate_roster(input: &ValidDuplicate) -> AppResult<cec_core::certificate::Roster> {
    if input.public_keys_hex.len() != 9 || input.target_signer_index >= 9 {
        return Err(AppError("NSR_DUPLICATE_ROSTER"));
    }
    let keys = input
        .public_keys_hex
        .iter()
        .map(|key| decode_id(key).map_err(|_| AppError("NSR_DUPLICATE_ROSTER")))
        .collect::<AppResult<Vec<_>>>()?;
    cec_core::certificate::Roster::from_keys(&keys).map_err(|_| AppError("NSR_DUPLICATE_ROSTER"))
}

fn valid_run_id(value: &str) -> bool {
    lower_hex(value, 16)
}

fn namespace_inode(path: &str) -> AppResult<u64> {
    use std::os::unix::fs::MetadataExt;
    let inode = fs::metadata(path)
        .map_err(|_| AppError("NAMESPACE_READ"))?
        .ino();
    if inode == 0 {
        return Err(AppError("NAMESPACE_READ"));
    }
    Ok(inode)
}

fn namespace_snapshot() -> AppResult<NamespaceSnapshot> {
    Ok(NamespaceSnapshot {
        current_net: namespace_inode("/proc/self/ns/net")?,
        current_user: namespace_inode("/proc/self/ns/user")?,
        host_net: namespace_inode("/proc/1/ns/net")?,
        host_user: namespace_inode("/proc/1/ns/user")?,
    })
}

fn validate_address(
    target: &Target,
    snapshot: NamespaceSnapshot,
) -> AppResult<(Multiaddr, &'static str)> {
    let address_text = match target {
        Target::LoopbackFixture { address } | Target::IsolatedCecLabV1 { address, .. } => address,
    };
    if address_text.len() > 128 {
        return Err(AppError("TARGET_ADDRESS"));
    }
    let address: Multiaddr = address_text
        .parse()
        .map_err(|_| AppError("TARGET_ADDRESS"))?;
    let parts = address.iter().collect::<Vec<_>>();
    let nonzero_port = matches!(parts.as_slice(), [Protocol::Ip4(_), Protocol::Tcp(port)] if *port != 0)
        || matches!(parts.as_slice(), [Protocol::Ip6(_), Protocol::Tcp(port)] if *port != 0);
    if !nonzero_port {
        return Err(AppError("TARGET_ADDRESS"));
    }
    match target {
        Target::LoopbackFixture { .. } => {
            let local = matches!(parts.as_slice(), [Protocol::Ip4(ip), Protocol::Tcp(_)] if ip.is_loopback())
                || matches!(parts.as_slice(), [Protocol::Ip6(ip), Protocol::Tcp(_)] if ip.is_loopback());
            if !local {
                return Err(AppError("TARGET_SCOPE"));
            }
            Ok((address, "loopback_fixture"))
        }
        Target::IsolatedCecLabV1 {
            expected_netns_inode,
            expected_userns_inode,
            host_netns_inode,
            host_userns_inode,
            ..
        } => {
            let allowed_ip = matches!(
                parts.as_slice(),
                [Protocol::Ip4(ip), Protocol::Tcp(_)]
                    if ip.octets()[..3] == [172, 28, 99] && (2..=5).contains(&ip.octets()[3])
            );
            let pins_nonzero = [
                *expected_netns_inode,
                *expected_userns_inode,
                *host_netns_inode,
                *host_userns_inode,
            ]
            .into_iter()
            .all(|inode| inode != 0);
            let pins_match = snapshot.current_net == *expected_netns_inode
                && snapshot.current_user == *expected_userns_inode
                && snapshot.host_net == *host_netns_inode
                && snapshot.host_user == *host_userns_inode;
            let isolated = snapshot.current_net != snapshot.host_net
                && snapshot.current_user != snapshot.host_user;
            if !allowed_ip || !pins_nonzero || !pins_match || !isolated {
                return Err(AppError("TARGET_NAMESPACE"));
            }
            Ok((address, "isolated_cec_lab_v1"))
        }
    }
}

const NSR_DUPLICATE_PLAN_SCHEMA: &str = "cec-nsr-peer-duplicate-single-plan-v1";
const NSR_DUPLICATE_RESULT_SCHEMA: &str = "cec-nsr-peer-duplicate-single-result-v1";
#[derive(Clone, Copy, Debug, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum DuplicatePhase {
    First,
    Repeat,
}
#[derive(Clone, Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct DirectDuplicate {
    phase: DuplicatePhase,
    input: ValidDuplicate,
    accepted_root_hex: String,
    fee_atomic: u64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    first_response: Option<PrivateInput>,
}
fn direct_first_vote(
    plan: &Plan,
    input: &DirectDuplicate,
    context: &Context,
    tx: [u8; 32],
) -> AppResult<Vec<u8>> {
    let reference = input
        .first_response
        .as_ref()
        .ok_or(AppError("NSR_DIRECT_FIRST_REFERENCE"))?;
    let bytes = semantic_input(reference, MAX_OUTPUT_BYTES, effective_uid()?)?;
    let result: serde_json::Value =
        serde_json::from_slice(&bytes).map_err(|_| AppError("NSR_DIRECT_FIRST_RESULT"))?;
    let rows = result["outcomes"]
        .as_array()
        .ok_or(AppError("NSR_DIRECT_FIRST_RESULT"))?;
    if result["schema"] != NSR_DUPLICATE_RESULT_SCHEMA
        || result["run_id"] != plan.run_id
        || result["sender_peer_id"] != plan.sender_peer_id
        || result["target_peer_id"] != plan.target_peer_id
        || result["status"] != "completed"
        || rows.len() != 1
        || result["counts"]["planned"] != 1
        || result["counts"]["offered"] != 1
        || result["counts"]["written"] != 1
        || result["counts"]["completed"] != 1
        || rows[0]["case"] != "valid_duplicate_first"
        || rows[0]["offered"] != true
        || rows[0]["written"] != true
        || rows[0]["terminal"] != "completed"
    {
        return Err(AppError("NSR_DIRECT_FIRST_RESULT"));
    }
    let observed = &rows[0]["duplicate_observation"];
    let encoded = observed["raw_vote_hex"]
        .as_str()
        .filter(|value| lower_hex(value, cec_core::certificate::Vote::SIZE))
        .ok_or(AppError("NSR_DIRECT_FIRST_VOTE"))?;
    let raw = hex::decode(encoded).map_err(|_| AppError("NSR_DIRECT_FIRST_VOTE"))?;
    let vote =
        cec_core::certificate::Vote::decode(&raw).map_err(|_| AppError("NSR_DIRECT_FIRST_VOTE"))?;
    if vote.phase != cec_core::wire::Phase::Reserve
        || vote.tx != tx
        || vote.signer != input.input.target_signer_index
        || observed["vote_sha256"] != hex::encode(Sha256::digest(&raw))
    {
        return Err(AppError("NSR_DIRECT_FIRST_VOTE"));
    }
    duplicate_roster(&input.input)?
        .verify_vote(context, &vote)
        .map_err(|_| AppError("NSR_DIRECT_FIRST_SIGNATURE"))?;
    Ok(raw)
}
fn validate_direct_duplicate(plan: Plan, snapshot: NamespaceSnapshot) -> AppResult<ValidatedPlan> {
    let input = plan
        .direct_duplicate
        .as_ref()
        .ok_or(AppError("NSR_DIRECT_PLAN"))?;
    if plan.role != ROLE
        || !valid_run_id(&plan.run_id)
        || plan.max_frame != 65536
        || plan.request_timeout_ms != 15000
        || plan.overall_deadline_ms != 30000
        || plan.drain_timeout_ms != 1000
        || !plan.named_cases.is_empty()
        || plan.incomplete_prefix.count != 0
        || plan.incomplete_prefix.hold_ms != 0
        || plan.incomplete_prefix.rounds != 0
        || plan.invalid_proof.is_some()
        || plan.w06.is_some()
        || plan.semantic_inputs.is_some()
        || (input.phase == DuplicatePhase::First) != input.first_response.is_none()
    {
        return Err(AppError("NSR_DIRECT_PLAN"));
    }
    let sender = plan
        .sender_peer_id
        .parse::<PeerId>()
        .map_err(|_| AppError("SENDER_PEER_ID"))?;
    let target = plan
        .target_peer_id
        .parse::<PeerId>()
        .map_err(|_| AppError("TARGET_PEER_ID"))?;
    if sender == target {
        return Err(AppError("PEER_ID_COLLISION"));
    }
    let (address, scope) = validate_address(&plan.target, snapshot)?;
    let context = Context {
        network: decode_id(&plan.context.network_hex)?,
        config: decode_id(&plan.context.config_hex)?,
        profile: decode_id(&plan.context.profile_hex)?,
    };
    duplicate_roster(&input.input)?;
    let payment = load_invalid_proof(
        &InvalidProof {
            path: input.input.payment.path.clone(),
            sha256: input.input.payment.sha256.clone(),
            accepted_root_hex: input.accepted_root_hex.clone(),
            fee_atomic: input.fee_atomic,
            attempts: 1,
            max_inflight: 4,
        },
        &context,
        effective_uid()?,
    )?;
    if payment.len() > 10000 {
        return Err(AppError("NSR_DIRECT_PAYMENT_BOUND"));
    }
    if input.phase == DuplicatePhase::Repeat {
        direct_first_vote(&plan, input, &context, cec_crypto::transaction_id(&payment))?;
    }
    let (case, correlation) = if input.phase == DuplicatePhase::First {
        ("valid_duplicate_first", *b"NSR-DUP1-0000000")
    } else {
        ("valid_duplicate_repeat", *b"NSR-DUP2-0000000")
    };
    let mut body = Vec::new();
    put_bytes(&mut body, &payment).map_err(|_| AppError("NSR_DIRECT_FRAME"))?;
    let frame = cec_network::fixed::encode(&context, 1, correlation, &body, 65536)
        .map_err(|_| AppError("NSR_DIRECT_FRAME"))?;
    Ok(ValidatedPlan {
        source: plan,
        sender,
        target,
        address,
        context,
        scope,
        invalid_proof: None,
        semantic_packets: vec![(case, frame)],
    })
}

fn validate_plan(plan: Plan, snapshot: NamespaceSnapshot) -> AppResult<ValidatedPlan> {
    if plan.schema == NSR_DUPLICATE_PLAN_SCHEMA {
        return validate_direct_duplicate(plan, snapshot);
    }
    if plan.direct_duplicate.is_some() {
        return Err(AppError("NSR_DIRECT_PLAN"));
    }
    let nsr = plan.schema == NSR_PLAN_SCHEMA;
    let w06 = matches!(
        plan.schema.as_str(),
        W06_PLAN_SCHEMA | W06_MEASURED_PLAN_SCHEMA
    );
    if !matches!(
        plan.schema.as_str(),
        PLAN_SCHEMA | NSR_PLAN_SCHEMA | W06_PLAN_SCHEMA | W06_MEASURED_PLAN_SCHEMA
    ) || plan.role != ROLE
        || !valid_run_id(&plan.run_id)
    {
        return Err(AppError("PLAN_IDENTITY"));
    }
    if nsr {
        if plan.max_frame != 65_536
            || plan.w06.is_some()
            || plan.semantic_inputs.is_none()
            || plan.incomplete_prefix.count > 2
            || plan.incomplete_prefix.rounds != 64
            || plan
                .invalid_proof
                .as_ref()
                .is_none_or(|proof| proof.attempts != 16 || proof.max_inflight != 4)
        {
            return Err(AppError("NSR_SEMANTIC_PLAN"));
        }
    } else if plan.semantic_inputs.is_some() {
        return Err(AppError("NSR_SEMANTIC_PLAN"));
    }
    if plan.named_cases != CASES.map(String::from) {
        return Err(AppError("PLAN_CASES"));
    }
    if !(83..=MAX_FRAME).contains(&plan.max_frame)
        || !(100..=120_000).contains(&plan.request_timeout_ms)
        || !(1..=10_000).contains(&plan.drain_timeout_ms)
        || plan.incomplete_prefix.count == 0
        || plan.incomplete_prefix.count > MAX_INCOMPLETE
        || !(1..=64).contains(&plan.incomplete_prefix.rounds)
        || plan.incomplete_prefix.count * plan.incomplete_prefix.rounds > 4096
        || plan.incomplete_prefix.hold_ms < plan.request_timeout_ms
        || plan.incomplete_prefix.hold_ms > 120_000
        || plan
            .invalid_proof
            .as_ref()
            .is_some_and(|proof| proof.max_inflight != 4)
        || plan
            .max_frame
            .checked_mul(plan.incomplete_prefix.count)
            .filter(|bytes| *bytes <= MAX_PRESSURE_BYTES)
            .is_none()
    {
        return Err(AppError("PLAN_BOUNDS"));
    }
    match (&plan.w06, w06) {
        (None, false)
            if plan
                .invalid_proof
                .as_ref()
                .is_none_or(|proof| proof.attempts == 16 && proof.max_inflight == 4) => {}
        (Some(profile), true)
            if w06_shape(&plan.schema, profile).is_some()
                && profile.seed == 20_260_930
                && profile.max_malformed_outstanding == 4
                && matches!(profile.mode.as_str(), "cec" | "bft-control")
                && profile.engine_node_id.len() == 40
                && profile
                    .engine_node_id
                    .bytes()
                    .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
                && lower_hex(&plan.context.config_hex, 32)
                && profile.chain_id == format!("cec0-{}", &plan.context.config_hex[..40])
                && profile
                    .engine_rpc_address
                    .parse::<std::net::SocketAddr>()
                    .is_ok_and(|address| address.ip().is_loopback() && address.port() != 0)
                && plan.incomplete_prefix.count == 4
                && plan.incomplete_prefix.rounds == 4
                && plan.request_timeout_ms <= 500
                && plan.invalid_proof.as_ref().is_some_and(|proof| {
                    w06_shape(&plan.schema, profile)
                        .is_some_and(|(count, _)| proof.attempts == count)
                }) => {}
        _ => return Err(AppError("W06_PROFILE")),
    }
    let proof_attempts = plan
        .invalid_proof
        .as_ref()
        .map_or(0, |proof| proof.attempts);
    let semantic_count = plan.semantic_inputs.as_ref().map_or(0, |inputs| {
        1 + usize::from(inputs.invalid_receipt.is_some())
            + 2 * usize::from(inputs.valid_duplicate.is_some())
    });
    let minimum_deadline = if w06 {
        plan.w06
            .as_ref()
            .ok_or(AppError("W06_PROFILE"))?
            .offered_duration_ms
            .checked_add(plan.request_timeout_ms)
            .and_then(|value| value.checked_add(plan.drain_timeout_ms))
            .ok_or(AppError("PLAN_BOUNDS"))?
    } else {
        plan.request_timeout_ms
            .checked_mul(
                u64::try_from(
                    CASES.len()
                        + plan.incomplete_prefix.rounds
                        + proof_attempts
                        + semantic_count
                        + 1,
                )
                .map_err(|_| AppError("PLAN_BOUNDS"))?,
            )
            .and_then(|value| value.checked_add(plan.drain_timeout_ms))
            .ok_or(AppError("PLAN_BOUNDS"))?
    };
    if plan.overall_deadline_ms < minimum_deadline || plan.overall_deadline_ms > 300_000 {
        return Err(AppError("PLAN_BOUNDS"));
    }
    let sender = plan
        .sender_peer_id
        .parse()
        .map_err(|_| AppError("SENDER_PEER_ID"))?;
    let target = plan
        .target_peer_id
        .parse()
        .map_err(|_| AppError("TARGET_PEER_ID"))?;
    if sender == target {
        return Err(AppError("PEER_ID_COLLISION"));
    }
    let (address, scope) = validate_address(&plan.target, snapshot)?;
    let context = Context {
        network: decode_id(&plan.context.network_hex)?,
        config: decode_id(&plan.context.config_hex)?,
        profile: decode_id(&plan.context.profile_hex)?,
    };
    let invalid_proof = match (&plan.target, &plan.invalid_proof) {
        (Target::LoopbackFixture { .. }, None) => None,
        (Target::LoopbackFixture { .. }, Some(value)) if nsr => {
            Some(load_invalid_proof(value, &context, effective_uid()?)?)
        }
        (Target::IsolatedCecLabV1 { .. }, Some(value)) => {
            Some(load_invalid_proof(value, &context, effective_uid()?)?)
        }
        _ => return Err(AppError("INVALID_PROOF_PLAN")),
    };
    let semantic_packets = load_semantic_packets(&plan, &context)?;
    Ok(ValidatedPlan {
        source: plan,
        sender,
        target,
        address,
        context,
        scope,
        invalid_proof,
        semantic_packets,
    })
}

fn w06_shape(schema: &str, profile: &W06Profile) -> Option<(usize, u64)> {
    let (count, duration) = match schema {
        W06_PLAN_SCHEMA => (16, 10_000),
        W06_MEASURED_PLAN_SCHEMA => (160, 100_000),
        _ => return None,
    };
    (profile.offered_duration_ms == duration
        && profile.categories.invalid_envelope == count
        && profile.categories.over_bound_frame == count
        && profile.categories.truncated_interrupted == count
        && profile.categories.malformed_proof == count)
        .then_some((count, duration))
}

fn w06_proof_entrypoint(mode: &str) -> AppResult<(&'static str, &'static str)> {
    match mode {
        "cec" => Ok((
            "production_cec_noise_tcp_yamux_fixed_request_type_1",
            "exact_fixed_response_type_10_invalid_proof",
        )),
        "bft-control" => Ok((
            "native_comet_broadcast_tx_sync_check_tx",
            "check_tx_code_1_and_generator_native_crypto_invalid_proof",
        )),
        _ => Err(AppError("W06_MODE")),
    }
}

fn valid_packet(context: &Context, max_frame: usize) -> AppResult<Vec<u8>> {
    cec_network::fixed::encode(
        context,
        8,
        [0x4e; 16],
        b"public n02 transport probe",
        max_frame,
    )
    .map_err(|_| AppError("CASE_GENERATION"))
}

fn named_cases(context: &Context, max_frame: usize) -> AppResult<Vec<(&'static str, Vec<u8>)>> {
    let valid = valid_packet(context, max_frame)?;
    let mut trailing = valid.clone();
    trailing.push(0);
    let mut version = valid.clone();
    version[4] = 1;
    let mut kind = valid.clone();
    kind[6] = 0;
    let mut network = valid.clone();
    network[7] ^= 1;
    let mut config = valid.clone();
    config[39] ^= 1;
    let cases = vec![
        (
            "oversize_prefix",
            u32::try_from(max_frame + 1)
                .map_err(|_| AppError("CASE_GENERATION"))?
                .to_le_bytes()
                .to_vec(),
        ),
        ("short_declared_payload", 82u32.to_le_bytes().to_vec()),
        ("u32_max_prefix", u32::MAX.to_le_bytes().to_vec()),
        ("truncated_prefix", vec![1, 0, 0]),
        ("truncated_payload", valid[..20].to_vec()),
        ("trailing_byte", trailing),
        ("unsupported_version", version),
        ("unsupported_type", kind),
        ("wrong_network", network),
        ("wrong_config", config),
    ];
    if cases.len() != CASES.len()
        || cases
            .iter()
            .any(|(_, bytes)| Frame::decode(bytes, context, max_frame).is_ok())
    {
        return Err(AppError("CASE_GENERATION"));
    }
    Ok(cases)
}

fn w06_raw_packet(
    category: usize,
    index: usize,
    cases: &[(&'static str, Vec<u8>)],
    seed: u64,
) -> AppResult<(Vec<u8>, Duration)> {
    let shift = usize::try_from(seed % 16).map_err(|_| AppError("W06_SCHEDULE"))?;
    let selected = (index + shift) % 16;
    match category {
        // Fully framed but invalid envelope/context variants.
        0 => {
            let variants = [5_usize, 6, 7, 8, 9];
            Ok((
                cases[variants[selected % variants.len()]].1.clone(),
                Duration::ZERO,
            ))
        }
        // Length declarations strictly exceed the configured receiver bound.
        1 => {
            let variants = [0_usize, 2];
            Ok((
                cases[variants[selected % variants.len()]].1.clone(),
                Duration::ZERO,
            ))
        }
        // Both short-input forms and an interrupted, held body are retained.
        2 if selected % 3 == 2 => Ok((cases[4].1.clone(), Duration::from_millis(500))),
        2 => {
            let variants = [3_usize, 4];
            Ok((
                cases[variants[selected % variants.len()]].1.clone(),
                Duration::ZERO,
            ))
        }
        _ => Err(AppError("W06_SCHEDULE")),
    }
}

async fn w06_invalid_proof(
    plan: &ValidatedPlan,
    index: usize,
    origin: Instant,
) -> AppResult<(u64, u64, u64)> {
    let payment = plan
        .invalid_proof
        .as_ref()
        .ok_or(AppError("INVALID_PROOF_PLAN"))?;
    let mut entry = Vec::with_capacity(payment.len() + 4);
    put_bytes(&mut entry, payment).map_err(|_| AppError("INVALID_PROOF_FRAME"))?;
    let offered = elapsed_ns(origin);
    let response = w06_rpc(
        plan,
        u64::try_from(index + 1).map_err(|_| AppError("W06_ENGINE_RPC"))?,
        "broadcast_tx_sync",
        json!({"tx":cec_api::encode(&entry)}),
    )
    .await?;
    let written = offered;
    let hash = response["hash"].as_str();
    if response["code"].as_u64() != Some(1)
        || !hash.is_some_and(|value| {
            value.len() == 64 && value.bytes().all(|byte| byte.is_ascii_hexdigit())
        })
    {
        return Err(AppError("W06_CHECK_TX_NOT_INVALID"));
    }
    Ok((offered, written, elapsed_ns(origin)))
}

async fn w06_rpc(
    plan: &ValidatedPlan,
    id: u64,
    method: &'static str,
    params: serde_json::Value,
) -> AppResult<serde_json::Value> {
    let profile = plan.source.w06.as_ref().ok_or(AppError("W06_PROFILE"))?;
    let request = serde_json::to_vec(&json!({
        "jsonrpc":"2.0", "id":id, "method":method, "params":params
    }))
    .map_err(|_| AppError("W06_ENGINE_RPC"))?;
    let address = profile
        .engine_rpc_address
        .parse()
        .map_err(|_| AppError("W06_ENGINE_RPC"))?;
    let response = cec_api::http::post_raw(
        address,
        "/",
        request,
        MAX_OUTPUT_BYTES,
        Duration::from_millis(plan.source.request_timeout_ms),
        None,
    )
    .await
    .map_err(|_| AppError("W06_ENGINE_RPC"))?;
    let value: serde_json::Value =
        serde_json::from_slice(&response).map_err(|_| AppError("W06_ENGINE_RESPONSE"))?;
    if value["jsonrpc"].as_str() != Some("2.0")
        || value["id"].as_u64() != Some(id)
        || !value["error"].is_null()
        || !value["result"].is_object()
    {
        return Err(AppError("W06_ENGINE_RESPONSE"));
    }
    Ok(value["result"].clone())
}

async fn w06_engine_context(plan: &ValidatedPlan) -> AppResult<()> {
    let profile = plan.source.w06.as_ref().ok_or(AppError("W06_PROFILE"))?;
    let status = w06_rpc(plan, 0, "status", json!({})).await?;
    if status["node_info"]["id"].as_str() != Some(profile.engine_node_id.as_str())
        || status["node_info"]["network"].as_str() != Some(profile.chain_id.as_str())
    {
        return Err(AppError("W06_ENGINE_CONTEXT"));
    }
    Ok(())
}

fn invalid_proof_packet(
    context: &Context,
    max_frame: usize,
    payment: &[u8],
    index: usize,
) -> AppResult<Vec<u8>> {
    let mut body = Vec::with_capacity(payment.len() + 4);
    put_bytes(&mut body, payment).map_err(|_| AppError("INVALID_PROOF_FRAME"))?;
    let mut request_id = [0u8; 16];
    request_id[..8].copy_from_slice(b"N02PROOF");
    request_id[8..].copy_from_slice(
        &u64::try_from(index)
            .map_err(|_| AppError("INVALID_PROOF_FRAME"))?
            .to_le_bytes(),
    );
    cec_network::fixed::encode(context, 1, request_id, &body, max_frame)
        .map_err(|_| AppError("INVALID_PROOF_FRAME"))
}

fn n02_proof_batch(round: usize) -> Option<usize> {
    [0_usize, 21, 42, 63]
        .into_iter()
        .position(|selected| round == selected)
}

fn build_swarm(
    key: &identity::Keypair,
    plan: &ValidatedPlan,
    written: mpsc::Sender<WrittenNotice>,
    origin: Instant,
) -> AppResult<RawSwarm> {
    let transport = cec_network::transport(key).map_err(|_| AppError("TRANSPORT_INIT"))?;
    let behaviour = request_response::Behaviour::with_codec(
        RawCodec {
            context: plan.context,
            max_frame: plan.source.max_frame,
            written,
            origin,
        },
        [(StreamProtocol::new(PROTOCOL), ProtocolSupport::Outbound)],
        request_response::Config::default()
            .with_request_timeout(Duration::from_millis(plan.source.request_timeout_ms))
            .with_max_concurrent_streams(
                plan.source
                    .w06
                    .as_ref()
                    .map_or(plan.source.incomplete_prefix.count.max(1), |profile| {
                        profile.max_malformed_outstanding
                    }),
            ),
    );
    Ok(Swarm::new(
        transport,
        behaviour,
        plan.sender,
        libp2p::swarm::Config::with_tokio_executor()
            .with_idle_connection_timeout(Duration::from_secs(60)),
    ))
}

fn planned_outcomes(plan: &ValidatedPlan) -> Vec<Outcome> {
    if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
        return plan
            .semantic_packets
            .iter()
            .map(|(case, _)| Outcome {
                request_identity: format!("semantic:{case}"),
                case: (*case).into(),
                offered: false,
                written: false,
                terminal: None,
                code: None,
                sender_offer_elapsed_ns: None,
                local_write_flush_elapsed_ns: None,
                sender_terminal_elapsed_ns: None,
                response_request_id: None,
                response_observation: None,
                duplicate_observation: None,
            })
            .collect();
    }
    if let Some(profile) = &plan.source.w06 {
        let count = w06_shape(&plan.source.schema, profile)
            .map(|(count, _)| count)
            .unwrap_or(0);
        return [
            ("invalid-envelope", "invalid_envelope"),
            ("over-bound-frame", "over_bound_frame"),
            ("truncated-interrupted", "truncated_interrupted"),
            ("malformed-proof", "malformed_proof"),
        ]
        .into_iter()
        .flat_map(|(identity, case)| {
            (0..count).map(move |index| Outcome {
                request_identity: format!("{identity}:{index:03}"),
                case: case.to_owned(),
                offered: false,
                written: false,
                terminal: None,
                code: None,
                sender_offer_elapsed_ns: None,
                local_write_flush_elapsed_ns: None,
                sender_terminal_elapsed_ns: None,
                response_request_id: None,
                response_observation: None,
                duplicate_observation: None,
            })
        })
        .collect();
    }
    let mut outcomes = CASES
        .iter()
        .map(|case| Outcome {
            request_identity: format!("named:{case}"),
            case: (*case).to_owned(),
            offered: false,
            written: false,
            terminal: None,
            code: None,
            sender_offer_elapsed_ns: None,
            local_write_flush_elapsed_ns: None,
            sender_terminal_elapsed_ns: None,
            response_request_id: None,
            response_observation: None,
            duplicate_observation: None,
        })
        .collect::<Vec<_>>();
    if let Some(proof) = plan.source.invalid_proof.as_ref() {
        outcomes.extend((0..proof.attempts).map(|index| Outcome {
            request_identity: format!("invalid-proof:{index:02}"),
            case: "invalid_proof".to_owned(),
            offered: false,
            written: false,
            terminal: None,
            code: None,
            sender_offer_elapsed_ns: None,
            local_write_flush_elapsed_ns: None,
            sender_terminal_elapsed_ns: None,
            response_request_id: None,
            response_observation: None,
            duplicate_observation: None,
        }));
    }
    outcomes.extend(plan.semantic_packets.iter().map(|(case, _)| Outcome {
        request_identity: format!("semantic:{case}"),
        case: (*case).to_owned(),
        offered: false,
        written: false,
        terminal: None,
        code: None,
        sender_offer_elapsed_ns: None,
        local_write_flush_elapsed_ns: None,
        sender_terminal_elapsed_ns: None,
        response_request_id: None,
        response_observation: None,
        duplicate_observation: None,
    }));
    outcomes.extend(
        (0..plan.source.incomplete_prefix.count * plan.source.incomplete_prefix.rounds).map(
            |index| Outcome {
                request_identity: format!("incomplete:{index:02}"),
                case: "incomplete_prefix".to_owned(),
                offered: false,
                written: false,
                terminal: None,
                code: None,
                sender_offer_elapsed_ns: None,
                local_write_flush_elapsed_ns: None,
                sender_terminal_elapsed_ns: None,
                response_request_id: None,
                response_observation: None,
                duplicate_observation: None,
            },
        ),
    );
    outcomes
}

fn record_written(
    notice: WrittenNotice,
    indexes: &HashMap<String, usize>,
    outcomes: &mut [Outcome],
) -> AppResult<()> {
    let index = *indexes
        .get(&notice.identity)
        .ok_or(AppError("INTERNAL_WRITTEN_ID"))?;
    if outcomes[index].written
        || outcomes[index]
            .sender_offer_elapsed_ns
            .is_none_or(|offered| offered > notice.local_flush_elapsed_ns)
    {
        return Err(AppError("INTERNAL_WRITTEN_DUPLICATE"));
    }
    outcomes[index].written = true;
    outcomes[index].local_write_flush_elapsed_ns = Some(notice.local_flush_elapsed_ns);
    if outcomes[index].case == "incomplete_prefix" {
        println!(
            "N02_PRESSURE_ACTIVE elapsed_ns={}",
            notice.local_flush_elapsed_ns
        );
        let _ = io::stdout().flush();
    }
    Ok(())
}

fn record_terminal(
    request_id: request_response::OutboundRequestId,
    terminal: Terminal,
    code: &'static str,
    terminal_elapsed_ns: u64,
    pending: &mut HashMap<request_response::OutboundRequestId, usize>,
    outcomes: &mut [Outcome],
) -> AppResult<()> {
    let index = pending
        .remove(&request_id)
        .ok_or(AppError("INTERNAL_TERMINAL_ID"))?;
    if outcomes[index].terminal.is_some() {
        return Err(AppError("INTERNAL_TERMINAL_DUPLICATE"));
    }
    outcomes[index].terminal = Some(terminal);
    outcomes[index].code = Some(code);
    outcomes[index].sender_terminal_elapsed_ns = Some(terminal_elapsed_ns);
    Ok(())
}

fn failure_class(error: request_response::OutboundFailure) -> (Terminal, &'static str) {
    match error {
        request_response::OutboundFailure::Timeout => (Terminal::TimedOut, "REQUEST_TIMEOUT"),
        request_response::OutboundFailure::DialFailure => (Terminal::Refused, "DIAL_REFUSED"),
        request_response::OutboundFailure::ConnectionClosed => {
            (Terminal::Refused, "CONNECTION_CLOSED")
        }
        request_response::OutboundFailure::UnsupportedProtocols => {
            (Terminal::Refused, "PROTOCOL_REFUSED")
        }
        request_response::OutboundFailure::Io(_) => (Terminal::Refused, "STREAM_IO_REFUSED"),
    }
}

fn duplicate_response(
    bytes: &[u8],
    context: &Context,
    maximum: usize,
    correlation: Option<[u8; 16]>,
    input: &ValidDuplicate,
    expected_tx: [u8; 32],
    first_hash: Option<&str>,
) -> AppResult<DuplicateObservation> {
    let frame =
        Frame::decode(bytes, context, maximum).map_err(|_| AppError("NSR_RESPONSE_FRAME"))?;
    if Some(frame.request_id) != correlation {
        return Err(AppError("NSR_RESPONSE_CORRELATION"));
    }
    // BUSY/AlreadyCheckpointed never satisfy finite duplicate idempotence.
    if frame.message_type != 2 {
        return Err(AppError("NSR_DUPLICATE_RESPONSE_TYPE"));
    }
    let vote = cec_core::certificate::Vote::decode(frame.body)
        .map_err(|_| AppError("NSR_DUPLICATE_VOTE"))?;
    if vote.tx != expected_tx
        || vote.phase != cec_core::wire::Phase::Reserve
        || vote.signer != input.target_signer_index
    {
        return Err(AppError("NSR_DUPLICATE_VOTE"));
    }
    duplicate_roster(input)?
        .verify_vote(context, &vote)
        .map_err(|_| AppError("NSR_DUPLICATE_SIGNATURE"))?;
    let pin = hex::encode(Sha256::digest(frame.body));
    if first_hash.is_some_and(|first| first != pin) {
        return Err(AppError("NSR_DUPLICATE_VOTE_CHANGED"));
    }
    Ok(DuplicateObservation {
        raw_vote_hex: None,
        response_type: 2,
        tx_id_hex: hex::encode(vote.tx),
        signer_index: vote.signer,
        vote_sha256: pin,
        signature_strictly_verified: true,
    })
}

fn semantic_expected(case: &str) -> Option<cec_api::Code> {
    match case {
        "invalid_proof" => Some(cec_api::Code::InvalidProof),
        "invalid_authorization" => Some(cec_api::Code::InvalidAuthorization),
        "invalid_receipt" => Some(cec_api::Code::InvalidCertificate),
        _ => None,
    }
}

fn semantic_response(
    bytes: &[u8],
    context: &Context,
    maximum: usize,
    correlation: Option<[u8; 16]>,
    case: &str,
) -> AppResult<(&'static str, ResponseObservation)> {
    let expected = semantic_expected(case).ok_or(AppError("NSR_UNEXPECTED_RESPONSE"))?;
    let frame =
        Frame::decode(bytes, context, maximum).map_err(|_| AppError("NSR_RESPONSE_FRAME"))?;
    if Some(frame.request_id) != correlation {
        return Err(AppError("NSR_RESPONSE_CORRELATION"));
    }
    if frame.message_type != 10 || frame.body.len() != 2 {
        return Err(AppError("NSR_RESPONSE_TYPE"));
    }
    let code = cec_api::Code::try_from(u16::from_le_bytes([frame.body[0], frame.body[1]]))
        .map_err(|_| AppError("NSR_RESPONSE_CODE"))?;
    let rejected = code == expected;
    let admission = matches!(
        code,
        cec_api::Code::Busy
            | cec_api::Code::NotReady
            | cec_api::Code::Unavailable
            | cec_api::Code::FastPathDisabled
    );
    let label = if rejected {
        match expected {
            cec_api::Code::InvalidProof => "INVALID_PROOF",
            cec_api::Code::InvalidAuthorization => "INVALID_AUTHORIZATION",
            _ => "INVALID_CERTIFICATE",
        }
    } else if admission {
        "ADMISSION_OUTCOME"
    } else {
        "DECODED_OTHER_ERROR"
    };
    Ok((
        label,
        ResponseObservation {
            response_type: 10,
            error_code: code as u16,
            semantic_rejected: rejected,
            admission_outcome: admission,
        },
    ))
}

fn semantic_census<'a>(rows: impl Iterator<Item = &'a PublicOutcome>) -> SemanticCounts {
    let mut counts = SemanticCounts::default();
    for row in rows {
        counts.planned += 1;
        counts.offered += usize::from(row.offered);
        counts.flushed += usize::from(row.written);
        if let Some(observed) = row.response_observation {
            counts.processed_decoded += 1;
            counts.semantic_rejected += usize::from(observed.semantic_rejected);
            counts.admission_outcomes += usize::from(observed.admission_outcome);
        } else {
            counts.processing_unknown += 1;
        }
    }
    counts
}

fn handle_swarm_event(
    event: SwarmEvent<request_response::Event<RawRequest, Vec<u8>>>,
    plan: &ValidatedPlan,
    origin: Instant,
    pending: &mut HashMap<request_response::OutboundRequestId, usize>,
    outcomes: &mut [Outcome],
) -> AppResult<()> {
    match event {
        SwarmEvent::Behaviour(request_response::Event::Message {
            peer,
            message:
                request_response::Message::Response {
                    request_id,
                    response,
                },
            ..
        }) => {
            if peer != plan.target {
                return Err(AppError("UNEXPECTED_PEER"));
            }
            let index = *pending
                .get(&request_id)
                .ok_or(AppError("INTERNAL_TERMINAL_ID"))?;
            if matches!(
                plan.source.schema.as_str(),
                NSR_PLAN_SCHEMA | NSR_DUPLICATE_PLAN_SCHEMA
            ) && outcomes[index].case.starts_with("valid_duplicate_")
            {
                let input = plan
                    .source
                    .semantic_inputs
                    .as_ref()
                    .and_then(|value| value.valid_duplicate.as_ref())
                    .or_else(|| {
                        plan.source
                            .direct_duplicate
                            .as_ref()
                            .map(|value| &value.input)
                    })
                    .ok_or(AppError("NSR_DUPLICATE_INPUT"))?;
                let tx = plan
                    .semantic_packets
                    .iter()
                    .find(|(case, _)| {
                        matches!(*case, "valid_duplicate_first" | "valid_duplicate_repeat")
                    })
                    .ok_or(AppError("NSR_DUPLICATE_INPUT"))?;
                let request = Frame::decode(&tx.1, &plan.context, plan.source.max_frame)
                    .map_err(|_| AppError("NSR_DUPLICATE_INPUT"))?;
                let mut reader = cec_core::wire::Reader::new(request.body, plan.source.max_frame)
                    .map_err(|_| AppError("NSR_DUPLICATE_INPUT"))?;
                let raw = reader
                    .bytes(10_000)
                    .map_err(|_| AppError("NSR_DUPLICATE_INPUT"))?;
                reader
                    .finish()
                    .map_err(|_| AppError("NSR_DUPLICATE_INPUT"))?;
                let direct_first = if let Some(direct) = &plan.source.direct_duplicate {
                    if direct.phase == DuplicatePhase::Repeat {
                        Some(hex::encode(Sha256::digest(direct_first_vote(
                            &plan.source,
                            direct,
                            &plan.context,
                            cec_crypto::transaction_id(raw),
                        )?)))
                    } else {
                        None
                    }
                } else {
                    None
                };
                let first_hash = if let Some(pin) = direct_first.as_deref() {
                    Some(pin)
                } else if outcomes[index].case == "valid_duplicate_repeat" {
                    Some(
                        outcomes
                            .iter()
                            .find(|row| row.case == "valid_duplicate_first")
                            .and_then(|row| row.duplicate_observation.as_ref())
                            .ok_or(AppError("NSR_DUPLICATE_VOTE_CHANGED"))?
                            .vote_sha256
                            .as_str(),
                    )
                } else {
                    None
                };
                let mut observation = duplicate_response(
                    &response,
                    &plan.context,
                    plan.source.max_frame,
                    outcomes[index].response_request_id,
                    input,
                    cec_crypto::transaction_id(raw),
                    first_hash,
                )?;
                if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
                    observation.raw_vote_hex = Some(hex::encode(
                        Frame::decode(&response, &plan.context, plan.source.max_frame)
                            .map_err(|_| AppError("NSR_RESPONSE_FRAME"))?
                            .body,
                    ));
                }
                outcomes[index].duplicate_observation = Some(observation);
                record_terminal(
                    request_id,
                    Terminal::Completed,
                    "VALID_DUPLICATE_VOTE",
                    elapsed_ns(origin),
                    pending,
                    outcomes,
                )?;
                return Ok(());
            }
            if plan.source.schema == NSR_PLAN_SCHEMA {
                let (code, observation) = semantic_response(
                    &response,
                    &plan.context,
                    plan.source.max_frame,
                    outcomes[index].response_request_id,
                    &outcomes[index].case,
                )?;
                outcomes[index].response_observation = Some(observation);
                record_terminal(
                    request_id,
                    Terminal::Completed,
                    code,
                    elapsed_ns(origin),
                    pending,
                    outcomes,
                )?;
                return Ok(());
            }
            let exact_invalid_proof = matches!(
                outcomes[index].case.as_str(),
                "invalid_proof" | "malformed_proof"
            ) && Frame::decode(
                &response,
                &plan.context,
                plan.source.max_frame,
            )
            .is_ok_and(|frame| {
                frame.message_type == 10
                    && frame.body.len() == 2
                    && cec_api::Code::try_from(u16::from_le_bytes([frame.body[0], frame.body[1]]))
                        == Ok(cec_api::Code::InvalidProof)
            });
            record_terminal(
                request_id,
                Terminal::Completed,
                if exact_invalid_proof {
                    "INVALID_PROOF"
                } else {
                    "UNEXPECTED_RESPONSE"
                },
                elapsed_ns(origin),
                pending,
                outcomes,
            )?;
        }
        SwarmEvent::Behaviour(request_response::Event::OutboundFailure {
            peer,
            request_id,
            error,
            ..
        }) => {
            if peer != plan.target {
                return Err(AppError("UNEXPECTED_PEER"));
            }
            let (terminal, code) = failure_class(error);
            record_terminal(
                request_id,
                terminal,
                code,
                elapsed_ns(origin),
                pending,
                outcomes,
            )?;
        }
        SwarmEvent::Behaviour(request_response::Event::Message {
            message: request_response::Message::Request { .. },
            ..
        })
        | SwarmEvent::Behaviour(request_response::Event::InboundFailure { .. })
        | SwarmEvent::Behaviour(request_response::Event::ResponseSent { .. }) => {
            return Err(AppError("UNEXPECTED_INBOUND"));
        }
        _ => {}
    }
    Ok(())
}

fn offer(
    swarm: &mut RawSwarm,
    plan: &ValidatedPlan,
    index: usize,
    bytes: Vec<u8>,
    hold: Duration,
    origin: Instant,
    accounting: &mut Accounting<'_>,
) -> AppResult<()> {
    if accounting.outcomes[index].offered || accounting.outcomes[index].terminal.is_some() {
        return Err(AppError("INTERNAL_OFFER_STATE"));
    }
    if matches!(
        plan.source.schema.as_str(),
        NSR_PLAN_SCHEMA | NSR_DUPLICATE_PLAN_SCHEMA
    ) {
        accounting.outcomes[index].response_request_id =
            Frame::decode(&bytes, &plan.context, plan.source.max_frame)
                .ok()
                .map(|frame| frame.request_id);
    }
    let identity = accounting.outcomes[index].request_identity.clone();
    let request_id = swarm.behaviour_mut().send_request_with_addresses(
        &plan.target,
        RawRequest {
            identity,
            bytes,
            hold,
        },
        vec![plan.address.clone()],
    );
    accounting.outcomes[index].offered = true;
    accounting.outcomes[index].sender_offer_elapsed_ns = Some(elapsed_ns(origin));
    if accounting.pending.insert(request_id, index).is_some() {
        return Err(AppError("INTERNAL_REQUEST_ID"));
    }
    Ok(())
}

async fn poll_pending(
    swarm: &mut RawSwarm,
    plan: &ValidatedPlan,
    accounting: &mut Accounting<'_>,
    deadline: Instant,
    origin: Instant,
    shutdown: &mut Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
) -> AppResult<PollEnd> {
    while !accounting.pending.is_empty() {
        tokio::select! {
            biased;
            value = accounting.written_rx.recv() => {
                record_written(value.ok_or(AppError("WRITTEN_CHANNEL_CLOSED"))?, accounting.indexes, accounting.outcomes)?;
            }
            event = swarm.select_next_some() => {
                handle_swarm_event(event, plan, origin, accounting.pending, accounting.outcomes)?;
            }
            _ = shutdown.as_mut() => return Ok(PollEnd::Cancelled),
            _ = tokio::time::sleep_until(deadline) => return Ok(PollEnd::Cancelled),
        }
    }
    while let Ok(identity) = accounting.written_rx.try_recv() {
        record_written(identity, accounting.indexes, accounting.outcomes)?;
    }
    Ok(PollEnd::Terminal)
}

async fn drain_after_cancellation(
    swarm: &mut RawSwarm,
    plan: &ValidatedPlan,
    accounting: &mut Accounting<'_>,
    origin: Instant,
) -> AppResult<()> {
    let drain = Instant::now() + Duration::from_millis(plan.source.drain_timeout_ms);
    while !accounting.pending.is_empty() && Instant::now() < drain {
        tokio::select! {
            biased;
            value = accounting.written_rx.recv() => {
                record_written(value.ok_or(AppError("WRITTEN_CHANNEL_CLOSED"))?, accounting.indexes, accounting.outcomes)?;
            }
            event = swarm.select_next_some() => {
                handle_swarm_event(event, plan, origin, accounting.pending, accounting.outcomes)?;
            }
            _ = tokio::time::sleep_until(drain) => break,
        }
    }
    while let Ok(identity) = accounting.written_rx.try_recv() {
        record_written(identity, accounting.indexes, accounting.outcomes)?;
    }
    Ok(())
}

fn mark_remaining(
    pending: &mut HashMap<request_response::OutboundRequestId, usize>,
    outcomes: &mut [Outcome],
    origin: Instant,
    offered_code: &'static str,
    unoffered_code: &'static str,
) {
    let terminal_elapsed_ns = elapsed_ns(origin);
    for (_, index) in pending.drain() {
        if outcomes[index].terminal.is_none() {
            outcomes[index].terminal = Some(Terminal::Cancelled);
            outcomes[index].code = Some(offered_code);
            outcomes[index].sender_terminal_elapsed_ns = Some(terminal_elapsed_ns);
        }
    }
    for outcome in outcomes.iter_mut().filter(|outcome| !outcome.offered) {
        outcome.terminal = Some(Terminal::Cancelled);
        outcome.code = Some(unoffered_code);
        outcome.sender_terminal_elapsed_ns = Some(terminal_elapsed_ns);
    }
}

async fn settle_written_notices(
    accounting: &mut Accounting<'_>,
    drain_timeout: Duration,
) -> AppResult<SenderSettlement> {
    let deadline = Instant::now() + drain_timeout;
    loop {
        let notice = match tokio::time::timeout_at(deadline, accounting.written_rx.recv()).await {
            Ok(Some(notice)) => notice,
            Ok(None) => return Ok(SenderSettlement::Closed),
            Err(_) => return Ok(SenderSettlement::TimedOut),
        };
        record_written(notice, accounting.indexes, accounting.outcomes)?;
    }
}

async fn shutdown_and_settle(
    swarm: RawSwarm,
    accounting: &mut Accounting<'_>,
    origin: Instant,
    drain_timeout: Duration,
    offered_code: &'static str,
    unoffered_code: &'static str,
) -> AppResult<SenderSettlement> {
    drop(swarm);
    let settlement = settle_written_notices(accounting, drain_timeout).await;
    mark_remaining(
        accounting.pending,
        accounting.outcomes,
        origin,
        offered_code,
        unoffered_code,
    );
    settlement
}

#[derive(Clone, Copy)]
enum Lifecycle {
    Finished,
    Cancelled,
    Incomplete(&'static str),
}

async fn execute_w06_schedule(
    swarm: &mut RawSwarm,
    plan: &ValidatedPlan,
    cases: &[(&'static str, Vec<u8>)],
    accounting: &mut Accounting<'_>,
    deadline: Instant,
    origin: Instant,
    shutdown: &mut Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
) -> AppResult<PollEnd> {
    let profile = plan.source.w06.as_ref().ok_or(AppError("W06_PROFILE"))?;
    let (count, _) = w06_shape(&plan.source.schema, profile).ok_or(AppError("W06_PROFILE"))?;
    let count_u64 = u64::try_from(count).map_err(|_| AppError("W06_SCHEDULE"))?;
    w06_engine_context(plan).await?;
    println!(
        "W06_PRESSURE_STARTED seed={} elapsed_ns={}",
        profile.seed,
        elapsed_ns(origin)
    );
    io::stdout().flush().map_err(|_| AppError("W06_MARKER"))?;
    for wave in 0..count {
        let offset_ms = profile
            .offered_duration_ms
            .checked_mul(u64::try_from(wave).map_err(|_| AppError("W06_SCHEDULE"))?)
            .and_then(|value| value.checked_div(count_u64))
            .ok_or(AppError("W06_SCHEDULE"))?;
        tokio::time::sleep_until(origin + Duration::from_millis(offset_ms)).await;
        if Instant::now() >= deadline {
            return Err(AppError("W06_DEADLINE"));
        }
        for category in 0..3 {
            let outcome_index = category * count + wave;
            let (packet, hold) = w06_raw_packet(category, wave, cases, profile.seed)?;
            offer(swarm, plan, outcome_index, packet, hold, origin, accounting)?;
        }
        let proof_index = 3 * count + wave;
        let transport = if profile.mode == "cec" {
            let packet = invalid_proof_packet(
                &plan.context,
                plan.source.max_frame,
                plan.invalid_proof
                    .as_deref()
                    .ok_or(AppError("INVALID_PROOF_PLAN"))?,
                wave,
            )?;
            offer(
                swarm,
                plan,
                proof_index,
                packet,
                Duration::ZERO,
                origin,
                accounting,
            )?;
            poll_pending(swarm, plan, accounting, deadline, origin, shutdown).await?
        } else {
            let (proof, transport) = tokio::join!(
                w06_invalid_proof(plan, wave, origin),
                poll_pending(swarm, plan, accounting, deadline, origin, shutdown),
            );
            let (offered, written, terminal) = proof?;
            let outcome = &mut accounting.outcomes[proof_index];
            outcome.offered = true;
            outcome.written = true;
            outcome.terminal = Some(Terminal::Completed);
            outcome.code = Some("INVALID_PROOF");
            outcome.sender_offer_elapsed_ns = Some(offered);
            outcome.local_write_flush_elapsed_ns = Some(written);
            outcome.sender_terminal_elapsed_ns = Some(terminal);
            transport?
        };
        match transport {
            PollEnd::Terminal => {}
            PollEnd::Cancelled => return Ok(PollEnd::Cancelled),
        }
    }
    println!(
        "W06_PRESSURE_OFFER_COMPLETE elapsed_ns={}",
        elapsed_ns(origin)
    );
    io::stdout().flush().map_err(|_| AppError("W06_MARKER"))?;
    Ok(PollEnd::Terminal)
}

fn finalize_report(
    plan: &ValidatedPlan,
    plan_hash: String,
    mut outcomes: Vec<Outcome>,
    mut lifecycle: Lifecycle,
    origin: Instant,
) -> Report {
    if outcomes
        .iter()
        .any(|outcome| outcome.terminal.is_none() || outcome.code.is_none())
    {
        let terminal_elapsed_ns = elapsed_ns(origin);
        for outcome in outcomes.iter_mut() {
            if outcome.terminal.is_none() || outcome.code.is_none() {
                outcome.terminal = Some(Terminal::Cancelled);
                outcome.code = Some("INTERNAL_UNACCOUNTED");
                outcome.sender_terminal_elapsed_ns = Some(terminal_elapsed_ns);
            }
        }
        lifecycle = Lifecycle::Incomplete("INTERNAL_UNACCOUNTED");
    }
    let outcomes = outcomes
        .into_iter()
        .map(|outcome| PublicOutcome {
            request_identity: outcome.request_identity,
            case: outcome.case,
            offered: outcome.offered,
            written: outcome.written,
            terminal: outcome.terminal.expect("accounted above"),
            code: outcome.code.expect("accounted above"),
            sender_offer_elapsed_ns: outcome.sender_offer_elapsed_ns,
            local_write_flush_elapsed_ns: outcome.local_write_flush_elapsed_ns,
            response_observation: outcome.response_observation,
            duplicate_observation: outcome.duplicate_observation,
            sender_terminal_elapsed_ns: outcome
                .sender_terminal_elapsed_ns
                .expect("accounted above"),
        })
        .collect::<Vec<_>>();
    let counts = Counts {
        planned: outcomes.len(),
        offered: outcomes.iter().filter(|outcome| outcome.offered).count(),
        written: outcomes.iter().filter(|outcome| outcome.written).count(),
        completed: outcomes
            .iter()
            .filter(|outcome| outcome.terminal == Terminal::Completed)
            .count(),
        refused: outcomes
            .iter()
            .filter(|outcome| outcome.terminal == Terminal::Refused)
            .count(),
        timed_out: outcomes
            .iter()
            .filter(|outcome| outcome.terminal == Terminal::TimedOut)
            .count(),
        cancelled: outcomes
            .iter()
            .filter(|outcome| outcome.terminal == Terminal::Cancelled)
            .count(),
    };
    let (named_written, proof_expected, pressure_written, expected_terminals) =
        if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
            let valid = outcomes.len() == 1
                && outcomes.iter().all(|row| {
                    row.offered
                        && row.written
                        && row.terminal == Terminal::Completed
                        && row.code == "VALID_DUPLICATE_VOTE"
                        && row
                            .duplicate_observation
                            .as_ref()
                            .is_some_and(|value| value.raw_vote_hex.is_some())
                });
            (valid, valid, valid, valid)
        } else if let Some(profile) = &plan.source.w06 {
            let count = w06_shape(&plan.source.schema, profile)
                .map(|(count, _)| count)
                .unwrap_or(0);
            let raw = &outcomes[..3 * count];
            let proof = &outcomes[3 * count..];
            (
                raw.iter().all(|outcome| outcome.written),
                proof.iter().all(|outcome| {
                    outcome.offered
                        && outcome.written
                        && outcome.terminal == Terminal::Completed
                        && outcome.code == "INVALID_PROOF"
                }),
                raw.iter().any(|outcome| outcome.written),
                raw.iter().all(|outcome| {
                    matches!(outcome.terminal, Terminal::Refused | Terminal::TimedOut)
                }),
            )
        } else {
            let proof_count = plan
                .source
                .invalid_proof
                .as_ref()
                .map_or(0, |proof| proof.attempts);
            let pressure_start = CASES.len() + proof_count + plan.semantic_packets.len();
            (
                outcomes[..CASES.len()]
                    .iter()
                    .all(|outcome| outcome.written),
                outcomes[CASES.len()..pressure_start].iter().all(|outcome| {
                    outcome.offered
                        && outcome.written
                        && outcome.terminal == Terminal::Completed
                        && outcome.code == "INVALID_PROOF"
                }),
                outcomes[pressure_start..]
                    .iter()
                    .any(|outcome| outcome.written),
                outcomes.iter().enumerate().all(|(index, outcome)| {
                    (CASES.len()..pressure_start).contains(&index)
                        || matches!(outcome.terminal, Terminal::Refused | Terminal::TimedOut)
                }),
            )
        };
    let nsr = plan.source.schema == NSR_PLAN_SCHEMA;
    let semantic_cases = nsr.then(|| {
        ["invalid_proof", "invalid_authorization", "invalid_receipt"]
            .into_iter()
            .filter(|case| outcomes.iter().any(|row| row.case == *case))
            .map(|case| SemanticCase {
                case,
                counts: semantic_census(outcomes.iter().filter(|row| row.case == case)),
            })
            .collect::<Vec<_>>()
    });
    let semantic_counts = nsr.then(|| {
        semantic_census(
            outcomes
                .iter()
                .filter(|row| semantic_expected(&row.case).is_some()),
        )
    });
    let proof_expected = if nsr {
        semantic_cases
            .as_ref()
            .is_some_and(|cases| cases.iter().all(|case| case.counts.semantic_rejected > 0))
            && outcomes.iter().all(|row| row.code != "DECODED_OTHER_ERROR")
            && outcomes
                .iter()
                .filter(|row| row.case.starts_with("valid_duplicate_"))
                .all(|row| {
                    row.offered
                        && row.written
                        && row.terminal == Terminal::Completed
                        && row.duplicate_observation.is_some()
                })
    } else {
        proof_expected
    };
    let (status, error_code) = match lifecycle {
        Lifecycle::Incomplete(code) => ("incomplete_error", Some(code)),
        Lifecycle::Cancelled => ("cancelled", None),
        Lifecycle::Finished
            if named_written && proof_expected && pressure_written && expected_terminals =>
        {
            ("completed", None)
        }
        Lifecycle::Finished => ("completed_with_failures", None),
    };
    Report {
        schema: if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
            NSR_DUPLICATE_RESULT_SCHEMA
        } else if nsr {
            NSR_RESULT_SCHEMA
        } else if plan.source.schema == W06_MEASURED_PLAN_SCHEMA {
            W06_MEASURED_RESULT_SCHEMA
        } else if plan.source.w06.is_some() {
            W06_RESULT_SCHEMA
        } else {
            RESULT_SCHEMA
        },
        plan_sha256: plan_hash,
        run_id: plan.source.run_id.clone(),
        role: ROLE,
        target_scope: plan.scope,
        sender_peer_id: plan.sender.to_string(),
        target_peer_id: plan.target.to_string(),
        status,
        error_code,
        clock: Clock {
            kind: "monotonic_elapsed",
            unit: "nanoseconds",
            origin: "helper_execution_start",
        },
        counts,
        semantic_counts,
        semantic_cases,
        invalid_receipt_scope: nsr.then_some(
            if plan
                .source
                .semantic_inputs
                .as_ref()
                .is_some_and(|inputs| inputs.invalid_receipt.is_some())
            {
                "PINNED_INPUT_REQUIRES_ROOT_AUTHENTICITY_ORACLE"
            } else {
                "NOT_RUN_NO_INPUT"
            },
        ),
        outcomes,
        w06: plan.source.w06.as_ref().map(|profile| {
            let (count, _) = w06_shape(&plan.source.schema, profile).unwrap_or((0, 0));
            let (proof_entrypoint, proof_rejection) =
                w06_proof_entrypoint(&profile.mode).unwrap_or(("invalid", "invalid"));
            W06Report {
                mode: profile.mode.clone(),
                seed: profile.seed,
                offered_duration_ms: profile.offered_duration_ms,
                max_malformed_outstanding: profile.max_malformed_outstanding,
                proof_entrypoint,
                proof_rejection,
                framing_scope: "production_cec_noise_tcp_yamux_fixed_request_transport",
                categories: W06CategoriesReport {
                    invalid_envelope: count,
                    over_bound_frame: count,
                    truncated_interrupted: count,
                    malformed_proof: count,
                },
            }
        }),
    }
}

async fn execute_inner(
    plan: ValidatedPlan,
    key: identity::Keypair,
    plan_hash: String,
    #[cfg(test)] fail_after_named: Option<usize>,
) -> Report {
    let origin = Instant::now();
    let mut outcomes = planned_outcomes(&plan);
    let indexes = outcomes
        .iter()
        .enumerate()
        .map(|(index, outcome)| (outcome.request_identity.clone(), index))
        .collect::<HashMap<_, _>>();
    if indexes.len() != outcomes.len() {
        return finalize_report(
            &plan,
            plan_hash,
            outcomes,
            Lifecycle::Incomplete("INTERNAL_IDENTITY_COLLISION"),
            origin,
        );
    }
    let cases = match if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
        Ok(Vec::new())
    } else {
        named_cases(&plan.context, plan.source.max_frame)
    } {
        Ok(cases) => cases,
        Err(error) => {
            let mut pending = HashMap::new();
            mark_remaining(
                &mut pending,
                &mut outcomes,
                origin,
                "PRE_START_ERROR_CANCELLED",
                "PRE_START_ERROR_BEFORE_OFFER",
            );
            return finalize_report(
                &plan,
                plan_hash,
                outcomes,
                Lifecycle::Incomplete(error.0),
                origin,
            );
        }
    };
    let (written_tx, mut written_rx) = mpsc::channel(outcomes.len() + 1);
    let mut swarm = match build_swarm(&key, &plan, written_tx, origin) {
        Ok(swarm) => swarm,
        Err(error) => {
            let mut pending = HashMap::new();
            mark_remaining(
                &mut pending,
                &mut outcomes,
                origin,
                "PRE_START_ERROR_CANCELLED",
                "PRE_START_ERROR_BEFORE_OFFER",
            );
            return finalize_report(
                &plan,
                plan_hash,
                outcomes,
                Lifecycle::Incomplete(error.0),
                origin,
            );
        }
    };
    let mut pending = HashMap::new();
    let mut accounting = Accounting {
        written_rx: &mut written_rx,
        indexes: &indexes,
        pending: &mut pending,
        outcomes: &mut outcomes,
    };
    let deadline = Instant::now() + Duration::from_millis(plan.source.overall_deadline_ms);
    let mut shutdown: Pin<Box<dyn Future<Output = io::Result<()>> + Send>> =
        Box::pin(tokio::signal::ctrl_c());
    let mut cancelled = false;
    let mut failure = None;

    if plan.source.schema == NSR_DUPLICATE_PLAN_SCHEMA {
        let packet = plan.semantic_packets[0].1.clone();
        match offer(
            &mut swarm,
            &plan,
            0,
            packet,
            Duration::ZERO,
            origin,
            &mut accounting,
        ) {
            Ok(()) => match poll_pending(
                &mut swarm,
                &plan,
                &mut accounting,
                deadline,
                origin,
                &mut shutdown,
            )
            .await
            {
                Ok(PollEnd::Terminal) => {}
                Ok(PollEnd::Cancelled) => cancelled = true,
                Err(error) => failure = Some(error.0),
            },
            Err(error) => failure = Some(error.0),
        }
    } else if plan.source.w06.is_some() {
        match execute_w06_schedule(
            &mut swarm,
            &plan,
            &cases,
            &mut accounting,
            deadline,
            origin,
            &mut shutdown,
        )
        .await
        {
            Ok(PollEnd::Terminal) => {}
            Ok(PollEnd::Cancelled) => cancelled = true,
            Err(error) => failure = Some(error.0),
        }
    } else {
        for (index, (_, bytes)) in cases.into_iter().enumerate() {
            if let Err(error) = offer(
                &mut swarm,
                &plan,
                index,
                bytes,
                Duration::ZERO,
                origin,
                &mut accounting,
            ) {
                failure = Some(error.0);
                break;
            }
            match poll_pending(
                &mut swarm,
                &plan,
                &mut accounting,
                deadline,
                origin,
                &mut shutdown,
            )
            .await
            {
                Ok(PollEnd::Cancelled) => {
                    cancelled = true;
                    break;
                }
                Ok(PollEnd::Terminal) => {}
                Err(error) => {
                    failure = Some(error.0);
                    break;
                }
            }
            #[cfg(test)]
            if fail_after_named == Some(index + 1) {
                failure = Some("INJECTED_POST_START");
                break;
            }
        }

        let proof_count = plan
            .source
            .invalid_proof
            .as_ref()
            .map_or(0, |proof| proof.attempts);
        let pressure_start = CASES.len() + proof_count + plan.semantic_packets.len();
        for round in 0..plan.source.incomplete_prefix.rounds {
            if cancelled || failure.is_some() {
                break;
            }
            match u32::try_from(plan.source.max_frame) {
                Ok(length) => {
                    let mut incomplete = length.to_le_bytes().to_vec();
                    incomplete.push(0);
                    for offset in 0..plan.source.incomplete_prefix.count {
                        if let Err(error) = offer(
                            &mut swarm,
                            &plan,
                            pressure_start + round * plan.source.incomplete_prefix.count + offset,
                            incomplete.clone(),
                            Duration::from_millis(plan.source.incomplete_prefix.hold_ms),
                            origin,
                            &mut accounting,
                        ) {
                            failure = Some(error.0);
                            break;
                        }
                    }
                }
                Err(_) => failure = Some("CASE_GENERATION"),
            }
            if failure.is_none() {
                match poll_pending(
                    &mut swarm,
                    &plan,
                    &mut accounting,
                    deadline,
                    origin,
                    &mut shutdown,
                )
                .await
                {
                    Ok(PollEnd::Cancelled) => cancelled = true,
                    Ok(PollEnd::Terminal) => {}
                    Err(error) => failure = Some(error.0),
                }
            }
            if round == 0 && !cancelled && failure.is_none() {
                for (offset, (_, packet)) in plan.semantic_packets.iter().enumerate() {
                    if let Err(error) = offer(
                        &mut swarm,
                        &plan,
                        CASES.len() + proof_count + offset,
                        packet.clone(),
                        Duration::ZERO,
                        origin,
                        &mut accounting,
                    ) {
                        failure = Some(error.0);
                        break;
                    }
                    match poll_pending(
                        &mut swarm,
                        &plan,
                        &mut accounting,
                        deadline,
                        origin,
                        &mut shutdown,
                    )
                    .await
                    {
                        Ok(PollEnd::Cancelled) => {
                            cancelled = true;
                            break;
                        }
                        Ok(PollEnd::Terminal) => {}
                        Err(error) => {
                            failure = Some(error.0);
                            break;
                        }
                    }
                }
            }
            // The first flushed slow-prefix wave releases the controller's honest
            // payment. Pace four proof batches across the full repeated-prefix
            // schedule so actual submit/recipient/respend events can be bracketed
            // inside proof load without exceeding four malformed requests in flight.
            if let Some(proof_batch) = n02_proof_batch(round)
                && !cancelled
                && failure.is_none()
                && let (Some(config), Some(payment)) = (
                    plan.source.invalid_proof.as_ref(),
                    plan.invalid_proof.as_ref(),
                )
            {
                let batch_start = proof_batch * config.max_inflight;
                if batch_start < config.attempts {
                    for offset in 0..config
                        .max_inflight
                        .min(config.attempts.saturating_sub(batch_start))
                    {
                        let proof_index = batch_start + offset;
                        match invalid_proof_packet(
                            &plan.context,
                            plan.source.max_frame,
                            payment,
                            proof_index,
                        ) {
                            Ok(packet) => {
                                if let Err(error) = offer(
                                    &mut swarm,
                                    &plan,
                                    CASES.len() + proof_index,
                                    packet,
                                    Duration::ZERO,
                                    origin,
                                    &mut accounting,
                                ) {
                                    failure = Some(error.0);
                                    break;
                                }
                                // The receiver deliberately has one bounded
                                // verification worker. Wait for this exact
                                // proof verdict before offering the next one,
                                // so permit pressure cannot turn a required
                                // InvalidProof classification into Busy.
                                match poll_pending(
                                    &mut swarm,
                                    &plan,
                                    &mut accounting,
                                    deadline,
                                    origin,
                                    &mut shutdown,
                                )
                                .await
                                {
                                    Ok(PollEnd::Cancelled) => {
                                        cancelled = true;
                                        break;
                                    }
                                    Ok(PollEnd::Terminal) => {}
                                    Err(error) => {
                                        failure = Some(error.0);
                                        break;
                                    }
                                }
                            }
                            Err(error) => {
                                failure = Some(error.0);
                                break;
                            }
                        }
                    }
                }
            }
        }
    }

    if let Some(code) = failure {
        let _ = shutdown_and_settle(
            swarm,
            &mut accounting,
            origin,
            Duration::from_millis(plan.source.drain_timeout_ms),
            "POST_START_ERROR_CANCELLED",
            "POST_START_ERROR_BEFORE_OFFER",
        )
        .await;
        return finalize_report(
            &plan,
            plan_hash,
            outcomes,
            Lifecycle::Incomplete(code),
            origin,
        );
    }
    if cancelled
        && let Err(error) =
            drain_after_cancellation(&mut swarm, &plan, &mut accounting, origin).await
    {
        let _ = shutdown_and_settle(
            swarm,
            &mut accounting,
            origin,
            Duration::from_millis(plan.source.drain_timeout_ms),
            "POST_START_ERROR_CANCELLED",
            "POST_START_ERROR_BEFORE_OFFER",
        )
        .await;
        return finalize_report(
            &plan,
            plan_hash,
            outcomes,
            Lifecycle::Incomplete(error.0),
            origin,
        );
    }
    let lifecycle = if cancelled {
        match shutdown_and_settle(
            swarm,
            &mut accounting,
            origin,
            Duration::from_millis(plan.source.drain_timeout_ms),
            "OUTSTANDING_CANCELLED",
            "CANCELLED_BEFORE_OFFER",
        )
        .await
        {
            Ok(SenderSettlement::Closed) => Lifecycle::Cancelled,
            Ok(SenderSettlement::TimedOut) => Lifecycle::Incomplete("SENDER_SHUTDOWN_UNCONFIRMED"),
            Err(error) => Lifecycle::Incomplete(error.0),
        }
    } else {
        drop(swarm);
        Lifecycle::Finished
    };
    finalize_report(&plan, plan_hash, outcomes, lifecycle, origin)
}

async fn execute(plan: ValidatedPlan, key: identity::Keypair, plan_hash: String) -> Report {
    execute_inner(
        plan,
        key,
        plan_hash,
        #[cfg(test)]
        None,
    )
    .await
}

fn same_file(path: &Path, device: u64, inode: u64) -> bool {
    fs::symlink_metadata(path).is_ok_and(|metadata| {
        metadata.is_file() && metadata.dev() == device && metadata.ino() == inode
    })
}

fn reserve_output_with<I, W>(
    path: &Path,
    plan: &ValidatedPlan,
    plan_hash: &str,
    inspect_created: I,
    write_marker: W,
) -> AppResult<ReservedOutput>
where
    I: FnOnce(&File, &Path) -> io::Result<fs::Metadata>,
    W: FnOnce(&mut File, &[u8]) -> io::Result<()>,
{
    let owner_uid = effective_uid()?;
    let mut marker = serde_json::to_vec_pretty(&serde_json::json!({
        "schema": RESERVATION_SCHEMA,
        "status": "reserved_before_traffic",
        "run_id": plan.source.run_id,
        "plan_sha256": plan_hash,
    }))
    .map_err(|_| AppError("OUTPUT_JSON"))?;
    marker.push(b'\n');
    let descriptor = open(
        path,
        OFlags::WRONLY
            | OFlags::CREATE
            | OFlags::EXCL
            | OFlags::NOFOLLOW
            | OFlags::NONBLOCK
            | OFlags::CLOEXEC,
        Mode::RUSR | Mode::WUSR,
    )
    .map_err(|_| AppError("OUTPUT_CREATE"))?;
    let file = File::from(descriptor);
    let metadata =
        inspect_created(&file, path).map_err(|_| AppError("OUTPUT_CREATE_IDENTITY_UNRESOLVED"))?;
    let mut output = UncommittedOutput {
        file: Some(file),
        path: path.to_path_buf(),
        device: metadata.dev(),
        inode: metadata.ino(),
        cleanup: true,
    };
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("OUTPUT_CREATE"));
    }
    write_marker(output.file_mut(), &marker)
        .and_then(|_| output.file_mut().sync_all())
        .map_err(|_| AppError("OUTPUT_WRITE"))?;
    Ok(output.preserve())
}

fn reserve_output(path: &Path, plan: &ValidatedPlan, plan_hash: &str) -> AppResult<ReservedOutput> {
    reserve_output_with(
        path,
        plan,
        plan_hash,
        |file, _| file.metadata(),
        |file, marker| file.write_all(marker),
    )
}

fn create_staged_output_with<I>(
    output: &ReservedOutput,
    mut inspect_created: I,
) -> AppResult<UncommittedOutput>
where
    I: FnMut(&File, &Path) -> io::Result<fs::Metadata>,
{
    let parent = output
        .path
        .parent()
        .filter(|path| !path.as_os_str().is_empty());
    let parent = parent.unwrap_or_else(|| Path::new("."));
    for _ in 0..16 {
        let suffix = OUTPUT_COUNTER.fetch_add(1, Ordering::Relaxed);
        let path = parent.join(format!(".cec-n02-report-{}-{suffix}", std::process::id()));
        let descriptor = match open(
            &path,
            OFlags::WRONLY
                | OFlags::CREATE
                | OFlags::EXCL
                | OFlags::NOFOLLOW
                | OFlags::NONBLOCK
                | OFlags::CLOEXEC,
            Mode::RUSR | Mode::WUSR,
        ) {
            Ok(descriptor) => descriptor,
            Err(_) if path.exists() => continue,
            Err(_) => return Err(AppError("OUTPUT_WRITE")),
        };
        let file = File::from(descriptor);
        let metadata = inspect_created(&file, &path)
            .map_err(|_| AppError("OUTPUT_STAGE_IDENTITY_UNRESOLVED"))?;
        return Ok(UncommittedOutput {
            file: Some(file),
            path,
            device: metadata.dev(),
            inode: metadata.ino(),
            cleanup: true,
        });
    }
    Err(AppError("OUTPUT_WRITE"))
}

fn create_staged_output(output: &ReservedOutput) -> AppResult<UncommittedOutput> {
    create_staged_output_with(output, |file, _| file.metadata())
}

fn write_report(output: &mut ReservedOutput, report: &Report) -> AppResult<()> {
    let mut bytes = serde_json::to_vec_pretty(report).map_err(|_| AppError("OUTPUT_JSON"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err(AppError("OUTPUT_BOUNDS"));
    }
    let owner_uid = effective_uid().map_err(|_| AppError("OUTPUT_WRITE"))?;
    let mut staged = create_staged_output(output)?;
    let metadata = staged
        .file_mut()
        .metadata()
        .map_err(|_| AppError("OUTPUT_WRITE"))?;
    if !metadata.is_file()
        || metadata.uid() != owner_uid
        || metadata.nlink() != 1
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("OUTPUT_WRITE"));
    }
    staged
        .file_mut()
        .write_all(&bytes)
        .and_then(|_| staged.file_mut().sync_all())
        .map_err(|_| AppError("OUTPUT_WRITE"))?;
    let held = output
        .file
        .metadata()
        .map_err(|_| AppError("OUTPUT_WRITE"))?;
    if held.dev() != output.device
        || held.ino() != output.inode
        || !same_file(&output.path, output.device, output.inode)
    {
        return Err(AppError("OUTPUT_REPLACED"));
    }
    fs::rename(&staged.path, &output.path).map_err(|_| AppError("OUTPUT_WRITE"))?;
    let parent = output
        .path
        .parent()
        .filter(|path| !path.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    File::open(parent)
        .and_then(|directory| directory.sync_all())
        .map_err(|_| AppError("OUTPUT_WRITE"))
}

fn write_result_line<W: Write>(writer: &mut W, report: &Report) -> AppResult<()> {
    writeln!(
        writer,
        "N02_RESULT status={} error_code={} planned={} offered={} written={} completed={} refused={} timed_out={} cancelled={}",
        report.status,
        report.error_code.unwrap_or("NONE"),
        report.counts.planned,
        report.counts.offered,
        report.counts.written,
        report.counts.completed,
        report.counts.refused,
        report.counts.timed_out,
        report.counts.cancelled
    )
    .and_then(|_| writer.flush())
    .map_err(|_| AppError("OUTPUT_STDOUT"))
}

fn publish_report_with<W, F>(
    output: &mut ReservedOutput,
    report: &Report,
    public_output: &mut W,
    persist: F,
) -> AppResult<()>
where
    W: Write,
    F: FnOnce(&mut ReservedOutput, &Report) -> AppResult<()>,
{
    let public_result = write_result_line(public_output, report);
    let persist_result = persist(output, report);
    match (public_result, persist_result) {
        (_, Err(error)) => Err(error),
        (Err(error), Ok(())) => Err(error),
        (Ok(()), Ok(())) => Ok(()),
    }
}

fn publish_report(output: &mut ReservedOutput, report: &Report) -> AppResult<()> {
    publish_report_with(output, report, &mut io::stdout().lock(), write_report)
}

async fn run_with_executor<F, Fut>(
    cli: Cli,
    snapshot: NamespaceSnapshot,
    executor: F,
) -> AppResult<i32>
where
    F: FnOnce(ValidatedPlan, identity::Keypair, String) -> Fut,
    Fut: Future<Output = Report>,
{
    let (plan, plan_hash) = load_plan(&cli.plan, &cli.expected_hash)?;
    let plan = validate_plan(plan, snapshot)?;
    let key = load_transport_key(&cli.transport_key, plan.sender)?;
    let mut output = reserve_output(&cli.output, &plan, &plan_hash)?;
    let report = executor(plan, key, plan_hash).await;
    let exit = match report.status {
        "completed" => 0,
        "completed_with_failures" => 3,
        "cancelled" => 124,
        "incomplete_error" => 2,
        _ => return Err(AppError("INTERNAL_STATUS")),
    };
    publish_report(&mut output, &report)?;
    Ok(exit)
}

async fn run() -> AppResult<i32> {
    let cli = parse_cli()?;
    run_with_executor(cli, namespace_snapshot()?, |plan, key, plan_hash| {
        execute(plan, key, plan_hash)
    })
    .await
}

#[tokio::main(flavor = "multi_thread", worker_threads = 2)]
async fn main() {
    match run().await {
        Ok(code) => std::process::exit(code),
        Err(error) => {
            eprintln!("N02_ERROR {}", error.0);
            std::process::exit(2);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_network::fixed::{self, NetworkConfig, RunningNetwork};
    use std::{
        collections::BTreeMap,
        fs::OpenOptions,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt, symlink},
        sync::{Arc, atomic::AtomicBool},
    };
    use tokio::time::timeout;

    static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

    struct TestDirectory(PathBuf);

    impl TestDirectory {
        fn new(label: &str) -> Self {
            let path = env::temp_dir().join(format!(
                "cec-n02-{label}-{}-{}",
                std::process::id(),
                TEMP_COUNTER.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
    }

    impl Drop for TestDirectory {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.0).unwrap();
        }
    }

    fn write_private(path: &Path, bytes: &[u8]) {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path)
            .unwrap();
        file.write_all(bytes).unwrap();
        file.sync_all().unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
    }

    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        }
    }

    fn loopback_snapshot() -> NamespaceSnapshot {
        NamespaceSnapshot {
            current_net: 10,
            current_user: 11,
            host_net: 10,
            host_user: 11,
        }
    }

    fn plan(sender: PeerId, target: PeerId, address: Multiaddr) -> Plan {
        Plan {
            schema: PLAN_SCHEMA.to_owned(),
            run_id: "11".repeat(16),
            role: ROLE.to_owned(),
            sender_peer_id: sender.to_string(),
            target_peer_id: target.to_string(),
            target: Target::LoopbackFixture {
                address: address.to_string(),
            },
            context: PlanContext {
                network_hex: hex::encode(context().network),
                config_hex: hex::encode(context().config),
                profile_hex: hex::encode(context().profile),
            },
            max_frame: 4096,
            named_cases: CASES.map(String::from).to_vec(),
            request_timeout_ms: 300,
            overall_deadline_ms: 5000,
            drain_timeout_ms: 500,
            incomplete_prefix: IncompletePrefix {
                count: 2,
                hold_ms: 450,
                rounds: 1,
            },
            invalid_proof: None,
            w06: None,
            semantic_inputs: None,
            direct_duplicate: None,
        }
    }

    #[test]
    fn nsr_direct_single_plan_cannot_smuggle_pressure_or_extra_offer() {
        let directory = TestDirectory::new("direct-one-off");
        let mut direct = nsr_bound_plan(&directory);
        let old = direct.invalid_proof.take().unwrap();
        let keys = (0..9)
            .map(|_| identity::ed25519::Keypair::generate())
            .collect::<Vec<_>>();
        direct.schema = NSR_DUPLICATE_PLAN_SCHEMA.into();
        direct.named_cases.clear();
        direct.request_timeout_ms = 15000;
        direct.overall_deadline_ms = 30000;
        direct.drain_timeout_ms = 1000;
        direct.incomplete_prefix = IncompletePrefix {
            count: 0,
            hold_ms: 0,
            rounds: 0,
        };
        direct.semantic_inputs = None;
        direct.direct_duplicate = Some(DirectDuplicate {
            phase: DuplicatePhase::First,
            input: ValidDuplicate {
                payment: PrivateInput {
                    path: old.path,
                    sha256: old.sha256,
                },
                public_keys_hex: keys
                    .iter()
                    .map(|k| hex::encode(k.public().to_bytes()))
                    .collect(),
                target_signer_index: 1,
            },
            accepted_root_hex: old.accepted_root_hex,
            fee_atomic: old.fee_atomic,
            first_response: None,
        });
        let validated = validate_plan(direct.clone(), loopback_snapshot()).unwrap();
        assert_eq!(planned_outcomes(&validated).len(), 1);
        assert_eq!(validated.semantic_packets.len(), 1);
        let frame = Frame::decode(&validated.semantic_packets[0].1, &context(), 65536).unwrap();
        assert_eq!(frame.message_type, 1);
        assert_eq!(frame.request_id, *b"NSR-DUP1-0000000");
        for variant in 0..5 {
            let mut wrong = direct.clone();
            match variant {
                0 => wrong.named_cases.push(CASES[0].into()),
                1 => wrong.incomplete_prefix.count = 1,
                2 => wrong.request_timeout_ms += 1,
                3 => wrong.direct_duplicate.as_mut().unwrap().phase = DuplicatePhase::Repeat,
                _ => wrong.schema = NSR_PLAN_SCHEMA.into(),
            };
            assert_eq!(
                validate_plan(wrong, loopback_snapshot()).unwrap_err().0,
                "NSR_DIRECT_PLAN"
            );
        }
    }

    fn network_config(peers: BTreeMap<PeerId, Multiaddr>) -> NetworkConfig {
        NetworkConfig {
            context: context(),
            peers,
            max_frame: 4096,
            max_inflight: 8,
            max_per_peer: 4,
            request_timeout: Duration::from_millis(800),
        }
    }

    async fn honest_exchange(sender: &RunningNetwork, receiver: &mut RunningNetwork, peer: PeerId) {
        let packet = fixed::encode(&context(), 8, [7; 16], b"public honest ping", 4096).unwrap();
        let request = sender.handle.request(peer, packet.clone());
        tokio::pin!(request);
        timeout(Duration::from_secs(3), async {
            let incoming = tokio::select! {
                incoming = receiver.incoming.recv() => incoming.unwrap(),
                result = &mut request => panic!("honest request ended early: {result:?}"),
            };
            assert_eq!(incoming.bytes, packet);
            incoming.respond(9, b"public honest response").unwrap();
            let response = request.await.unwrap();
            assert_eq!(
                response,
                fixed::encode(&context(), 9, [7; 16], b"public honest response", 4096).unwrap()
            );
        })
        .await
        .unwrap();
    }

    // Public replay bytes test private input policy and canonical mutation only.
    // They are not a fresh invalid-proof producer or native monetary evidence.
    fn nsr_bound_plan(directory: &TestDirectory) -> Plan {
        let payment = include_bytes!("../../../artifacts/native-vectors/payment.bin");
        let mut candidate = plan(
            identity::Keypair::generate_ed25519().public().to_peer_id(),
            identity::Keypair::generate_ed25519().public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        let proof = directory.0.join("proof.bin");
        let honest = directory.0.join("honest.bin");
        write_private(&proof, payment);
        write_private(&honest, payment);
        candidate.schema = NSR_PLAN_SCHEMA.into();
        candidate.max_frame = 65_536;
        candidate.incomplete_prefix.rounds = 64;
        candidate.overall_deadline_ms = 30_000;
        candidate.invalid_proof = Some(InvalidProof {
            path: proof.to_string_lossy().into_owned(),
            sha256: hex::encode(Sha256::digest(payment)),
            accepted_root_hex: hex::encode(&payment[124..156]),
            fee_atomic: 1,
            attempts: 16,
            max_inflight: 4,
        });
        candidate.semantic_inputs = Some(SemanticInputs {
            honest_payment: PrivateInput {
                path: honest.to_string_lossy().into_owned(),
                sha256: hex::encode(Sha256::digest(payment)),
            },
            invalid_receipt: None,
            valid_duplicate: None,
        });
        candidate
    }

    #[test]
    fn nsr_private_pins_mutate_only_authorization_and_declare_155_actions() {
        let directory = TestDirectory::new("nsr-pins");
        let validated = validate_plan(nsr_bound_plan(&directory), loopback_snapshot()).unwrap();
        let outcomes = planned_outcomes(&validated);
        assert_eq!(outcomes.len(), 155);
        assert_eq!(
            outcomes
                .iter()
                .filter(|row| row.case == "invalid_proof")
                .count(),
            16
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|row| row.case == "invalid_authorization")
                .count(),
            1
        );
        assert_eq!(
            outcomes
                .iter()
                .filter(|row| row.case == "incomplete_prefix")
                .count(),
            128
        );
        let packet = &validated.semantic_packets[0].1;
        let frame = Frame::decode(packet, &context(), 65_536).unwrap();
        assert_eq!(frame.message_type, 1);
        let mut reader = cec_core::wire::Reader::new(frame.body, 65_536).unwrap();
        let mutated = reader.bytes(10_000).unwrap();
        reader.finish().unwrap();
        let original = include_bytes!("../../../artifacts/native-vectors/payment.bin");
        assert_eq!(mutated.len(), original.len());
        assert_eq!(
            &mutated[..mutated.len() - 1],
            &original[..original.len() - 1]
        );
        assert_eq!(mutated[mutated.len() - 1], original[original.len() - 1] ^ 1);
    }

    #[test]
    fn nsr_inputs_fail_closed_on_wrong_hash_context_permissions_and_expanded_bounds() {
        let directory = TestDirectory::new("nsr-policy");
        let baseline = nsr_bound_plan(&directory);
        let mut candidate = baseline.clone();
        candidate
            .semantic_inputs
            .as_mut()
            .unwrap()
            .honest_payment
            .sha256 = "00".repeat(32);
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "INVALID_PROOF_HASH"
        );
        let mut candidate = baseline.clone();
        candidate.invalid_proof.as_mut().unwrap().fee_atomic = 2;
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "INVALID_PROOF_CONTEXT"
        );
        for variant in 0..3 {
            let mut candidate = baseline.clone();
            match variant {
                0 => candidate.max_frame += 1,
                1 => candidate.incomplete_prefix.count = 3,
                _ => candidate.incomplete_prefix.rounds = 63,
            }
            assert_eq!(
                validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
                "NSR_SEMANTIC_PLAN"
            );
        }
        let honest = &baseline
            .semantic_inputs
            .as_ref()
            .unwrap()
            .honest_payment
            .path;
        fs::set_permissions(honest, fs::Permissions::from_mode(0o644)).unwrap();
        assert_eq!(
            validate_plan(baseline, loopback_snapshot()).unwrap_err().0,
            "INVALID_PROOF_FILE_POLICY"
        );
    }

    #[test]
    fn nsr_duplicate_decoder_requires_strict_actual_vote_and_exact_identity() {
        use cec_core::{certificate::Vote, wire::Phase};
        let keys: Vec<_> = (0..9)
            .map(|_| identity::ed25519::Keypair::generate())
            .collect();
        let input = ValidDuplicate {
            payment: PrivateInput {
                path: "/unused-test-input".into(),
                sha256: "00".repeat(32),
            },
            public_keys_hex: keys
                .iter()
                .map(|key| hex::encode(key.public().to_bytes()))
                .collect(),
            target_signer_index: 1,
        };
        let tx = [7; 32];
        let correlation = [8; 16];
        let signature: [u8; 64] = keys[1]
            .sign(&context().statement(Phase::Reserve, tx))
            .try_into()
            .unwrap();
        let vote = Vote {
            phase: Phase::Reserve,
            tx,
            signer: 1,
            signature,
        };
        let encode =
            |vote: &Vote, id| fixed::encode(&context(), 2, id, &vote.encode(), 65_536).unwrap();
        let raw = encode(&vote, correlation);
        let observed = duplicate_response(
            &raw,
            &context(),
            65_536,
            Some(correlation),
            &input,
            tx,
            None,
        )
        .unwrap();
        assert!(observed.signature_strictly_verified);
        duplicate_response(
            &raw,
            &context(),
            65_536,
            Some(correlation),
            &input,
            tx,
            Some(&observed.vote_sha256),
        )
        .unwrap();
        assert_eq!(
            duplicate_response(&raw, &context(), 65_536, Some([9; 16]), &input, tx, None)
                .unwrap_err()
                .0,
            "NSR_RESPONSE_CORRELATION"
        );
        assert_eq!(
            duplicate_response(
                &raw,
                &context(),
                65_536,
                Some(correlation),
                &input,
                [9; 32],
                None
            )
            .unwrap_err()
            .0,
            "NSR_DUPLICATE_VOTE"
        );
        assert_eq!(
            duplicate_response(
                &raw,
                &context(),
                65_536,
                Some(correlation),
                &input,
                tx,
                Some(&"00".repeat(32))
            )
            .unwrap_err()
            .0,
            "NSR_DUPLICATE_VOTE_CHANGED"
        );
        let mut changed = vote.clone();
        changed.signer = 2;
        assert_eq!(
            duplicate_response(
                &encode(&changed, correlation),
                &context(),
                65_536,
                Some(correlation),
                &input,
                tx,
                None
            )
            .unwrap_err()
            .0,
            "NSR_DUPLICATE_VOTE"
        );
        let mut changed = vote.clone();
        changed.signature[63] ^= 1;
        assert_eq!(
            duplicate_response(
                &encode(&changed, correlation),
                &context(),
                65_536,
                Some(correlation),
                &input,
                tx,
                None
            )
            .unwrap_err()
            .0,
            "NSR_DUPLICATE_SIGNATURE"
        );
        let rejected = fixed::encode(
            &context(),
            10,
            correlation,
            &(cec_api::Code::Busy as u16).to_le_bytes(),
            65_536,
        )
        .unwrap();
        assert_eq!(
            duplicate_response(
                &rejected,
                &context(),
                65_536,
                Some(correlation),
                &input,
                tx,
                None
            )
            .unwrap_err()
            .0,
            "NSR_DUPLICATE_RESPONSE_TYPE"
        );
    }

    #[test]
    fn nsr_decoder_requires_exact_correlation_context_type_and_known_error() {
        let id = [7; 16];
        let response = |kind, code: u16, ctx: &Context| {
            fixed::encode(ctx, kind, id, &code.to_le_bytes(), 65_536).unwrap()
        };
        let (label, observed) = semantic_response(
            &response(10, 5, &context()),
            &context(),
            65_536,
            Some(id),
            "invalid_proof",
        )
        .unwrap();
        assert_eq!(label, "INVALID_PROOF");
        assert!(observed.semantic_rejected);
        assert!(!observed.admission_outcome);
        assert_eq!(
            semantic_response(
                &response(10, 5, &context()),
                &context(),
                65_536,
                Some([8; 16]),
                "invalid_proof"
            )
            .unwrap_err()
            .0,
            "NSR_RESPONSE_CORRELATION"
        );
        let mut other = context();
        other.config[0] ^= 1;
        assert_eq!(
            semantic_response(
                &response(10, 5, &other),
                &context(),
                65_536,
                Some(id),
                "invalid_proof"
            )
            .unwrap_err()
            .0,
            "NSR_RESPONSE_FRAME"
        );
        assert_eq!(
            semantic_response(
                &response(9, 5, &context()),
                &context(),
                65_536,
                Some(id),
                "invalid_proof"
            )
            .unwrap_err()
            .0,
            "NSR_RESPONSE_TYPE"
        );
        assert_eq!(
            semantic_response(
                &response(10, 0, &context()),
                &context(),
                65_536,
                Some(id),
                "invalid_proof"
            )
            .unwrap_err()
            .0,
            "NSR_RESPONSE_CODE"
        );
        let (_, busy) = semantic_response(
            &response(10, 13, &context()),
            &context(),
            65_536,
            Some(id),
            "invalid_proof",
        )
        .unwrap();
        assert!(busy.admission_outcome);
        assert!(!busy.semantic_rejected);
        let (label, wrong) = semantic_response(
            &response(10, 6, &context()),
            &context(),
            65_536,
            Some(id),
            "invalid_proof",
        )
        .unwrap();
        assert_eq!(label, "DECODED_OTHER_ERROR");
        assert!(!wrong.semantic_rejected);
    }

    #[test]
    fn nsr_census_keeps_busy_and_flushed_timeout_separate_from_semantic_rejection() {
        let make = |observation| PublicOutcome {
            request_identity: "public-test".into(),
            case: "invalid_proof".into(),
            offered: true,
            written: true,
            terminal: Terminal::Completed,
            code: "PUBLIC_TEST",
            sender_offer_elapsed_ns: Some(1),
            local_write_flush_elapsed_ns: Some(2),
            sender_terminal_elapsed_ns: 3,
            response_observation: observation,
            duplicate_observation: None,
        };
        let rows = [
            make(Some(ResponseObservation {
                response_type: 10,
                error_code: 5,
                semantic_rejected: true,
                admission_outcome: false,
            })),
            make(Some(ResponseObservation {
                response_type: 10,
                error_code: 13,
                semantic_rejected: false,
                admission_outcome: true,
            })),
            make(None),
        ];
        let counts = semantic_census(rows.iter());
        assert_eq!(counts.planned, 3);
        assert_eq!(counts.offered, 3);
        assert_eq!(counts.flushed, 3);
        assert_eq!(counts.processed_decoded, 2);
        assert_eq!(counts.semantic_rejected, 1);
        assert_eq!(counts.admission_outcomes, 1);
        assert_eq!(counts.processing_unknown, 1);
    }

    #[test]
    fn nsr_fields_do_not_change_legacy_result_shapes_or_enable_legacy_loopback_proofs() {
        let directory = TestDirectory::new("nsr-legacy");
        let mut candidate = nsr_bound_plan(&directory);
        candidate.schema = PLAN_SCHEMA.into();
        assert_eq!(
            validate_plan(candidate.clone(), loopback_snapshot())
                .unwrap_err()
                .0,
            "NSR_SEMANTIC_PLAN"
        );
        candidate.semantic_inputs = None;
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "INVALID_PROOF_PLAN"
        );
        let baseline = plan(
            identity::Keypair::generate_ed25519().public().to_peer_id(),
            identity::Keypair::generate_ed25519().public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        assert!(
            serde_json::to_value(&baseline)
                .unwrap()
                .get("semantic_inputs")
                .is_none()
        );
        let validated = validate_plan(baseline, loopback_snapshot()).unwrap();
        let report = finalize_report(
            &validated,
            "00".repeat(32),
            planned_outcomes(&validated),
            Lifecycle::Cancelled,
            Instant::now(),
        );
        let json = serde_json::to_value(report).unwrap();
        assert_eq!(json["schema"], RESULT_SCHEMA);
        for field in ["semantic_counts", "semantic_cases", "invalid_receipt_scope"] {
            assert!(json.get(field).is_none());
        }
        assert!(
            json["outcomes"]
                .as_array()
                .unwrap()
                .iter()
                .all(|row| row.get("response_observation").is_none())
        );
    }

    #[test]
    fn fixed_cases_are_exact_and_all_malformed() {
        let cases = named_cases(&context(), 4096).unwrap();
        assert_eq!(
            cases.iter().map(|(name, _)| *name).collect::<Vec<_>>(),
            CASES
        );
        assert!(
            cases
                .iter()
                .all(|(_, bytes)| Frame::decode(bytes, &context(), 4096).is_err())
        );
    }

    #[test]
    fn n02_proof_batches_span_the_full_fixed_pressure_schedule() {
        assert_eq!(
            (0..64)
                .filter_map(|round| n02_proof_batch(round).map(|batch| (round, batch)))
                .collect::<Vec<_>>(),
            [(0, 0), (21, 1), (42, 2), (63, 3)]
        );
    }

    #[test]
    fn n02_deadline_covers_each_sequential_proof_verdict() {
        let key_a = identity::Keypair::generate_ed25519();
        let key_b = identity::Keypair::generate_ed25519();
        let mut candidate = plan(
            key_a.public().to_peer_id(),
            key_b.public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        candidate.request_timeout_ms = 1_000;
        candidate.drain_timeout_ms = 1_000;
        candidate.incomplete_prefix.rounds = 64;
        candidate.invalid_proof = Some(InvalidProof {
            path: "/tmp/not-read.json".into(),
            sha256: "00".repeat(32),
            accepted_root_hex: "00".repeat(32),
            fee_atomic: 1,
            attempts: 16,
            max_inflight: 4,
        });
        candidate.overall_deadline_ms = 91_999;
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "PLAN_BOUNDS"
        );
    }

    #[test]
    fn w06_shapes_and_proof_frontends_are_closed_and_distinct() {
        let readiness = W06Profile {
            mode: "cec".into(),
            seed: 20_260_930,
            offered_duration_ms: 10_000,
            max_malformed_outstanding: 4,
            engine_rpc_address: "127.0.0.1:1".into(),
            engine_node_id: "0".repeat(40),
            chain_id: "cec0-test".into(),
            categories: W06Categories {
                invalid_envelope: 16,
                over_bound_frame: 16,
                truncated_interrupted: 16,
                malformed_proof: 16,
            },
        };
        let mut measured = readiness.clone();
        measured.offered_duration_ms = 100_000;
        measured.categories = W06Categories {
            invalid_envelope: 160,
            over_bound_frame: 160,
            truncated_interrupted: 160,
            malformed_proof: 160,
        };
        assert_eq!(w06_shape(W06_PLAN_SCHEMA, &readiness), Some((16, 10_000)));
        assert_eq!(
            w06_shape(W06_MEASURED_PLAN_SCHEMA, &measured),
            Some((160, 100_000))
        );
        assert_eq!(w06_shape(W06_PLAN_SCHEMA, &measured), None);
        assert_eq!(
            w06_proof_entrypoint("cec").unwrap(),
            (
                "production_cec_noise_tcp_yamux_fixed_request_type_1",
                "exact_fixed_response_type_10_invalid_proof"
            )
        );
        assert_eq!(
            w06_proof_entrypoint("bft-control").unwrap().0,
            "native_comet_broadcast_tx_sync_check_tx"
        );
        assert_eq!(w06_proof_entrypoint("other").unwrap_err().0, "W06_MODE");
    }

    #[test]
    fn stable_bounded_descriptor_survives_replacement_and_rejects_growth() {
        let directory = TestDirectory::new("stable-read");
        let path = directory.0.join("input");
        let moved = directory.0.join("opened-object");
        write_private(&path, b"original");
        let opened = open_bounded(&path, 16, "TEST_READ").unwrap();
        fs::rename(&path, &moved).unwrap();
        write_private(&path, b"replacement");
        assert_eq!(
            read_opened_bounded(opened, 16, "TEST_READ").unwrap(),
            b"original"
        );

        let growing = directory.0.join("growing");
        write_private(&growing, b"1234");
        let opened = open_bounded(&growing, 4, "TEST_READ").unwrap();
        let mut writer = OpenOptions::new().append(true).open(&growing).unwrap();
        writer.write_all(&[0x5a; 4096]).unwrap();
        assert_eq!(
            read_opened_bounded(opened, 4, "TEST_READ").unwrap_err().0,
            "TEST_READ"
        );
    }

    #[test]
    fn failed_reservation_marker_removes_created_output() {
        let directory = TestDirectory::new("reservation-cleanup");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let output = directory.0.join("result.json");
        let error = reserve_output_with(
            &output,
            &plan,
            &"00".repeat(32),
            |file, _| file.metadata(),
            |file, _| {
                file.write_all(b"{")?;
                Err(io::Error::other("injected marker failure"))
            },
        )
        .unwrap_err();
        assert_eq!(error.0, "OUTPUT_WRITE");
        assert!(!output.exists());
    }

    #[test]
    fn reservation_metadata_failure_preserves_unverified_replacement() {
        let directory = TestDirectory::new("reservation-metadata");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let output = directory.0.join("result.json");
        let retained = directory.0.join("created-object");
        let replacement = b"public replacement evidence\n";
        let error = reserve_output_with(
            &output,
            &plan,
            &"00".repeat(32),
            |_, created_path| {
                fs::rename(created_path, &retained).unwrap();
                write_private(created_path, replacement);
                Err(io::Error::other("injected metadata failure"))
            },
            |file, marker| file.write_all(marker),
        )
        .unwrap_err();
        assert_eq!(error.0, "OUTPUT_CREATE_IDENTITY_UNRESOLVED");
        assert_eq!(fs::read(output).unwrap(), replacement);
        assert!(retained.metadata().unwrap().is_file());
    }

    #[test]
    fn staging_metadata_failure_preserves_unverified_replacement() {
        let directory = TestDirectory::new("staging-metadata");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let output_path = directory.0.join("result.json");
        let output = reserve_output(&output_path, &plan, &"00".repeat(32)).unwrap();
        let marker = fs::read(&output_path).unwrap();
        let retained = directory.0.join("created-stage");
        let replacement = b"public stage replacement evidence\n";
        let mut replacement_path = None;
        let error = create_staged_output_with(&output, |_, created_path| {
            fs::rename(created_path, &retained).unwrap();
            write_private(created_path, replacement);
            replacement_path = Some(created_path.to_path_buf());
            Err(io::Error::other("injected metadata failure"))
        })
        .unwrap_err();
        assert_eq!(error.0, "OUTPUT_STAGE_IDENTITY_UNRESOLVED");
        assert_eq!(fs::read(output_path).unwrap(), marker);
        assert_eq!(fs::read(replacement_path.unwrap()).unwrap(), replacement);
        assert!(retained.metadata().unwrap().is_file());
    }

    #[test]
    fn final_output_failure_preserves_marker_and_public_census() {
        let directory = TestDirectory::new("report-failure");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let output_path = directory.0.join("result.json");
        let plan_hash = "00".repeat(32);
        let mut output = reserve_output(&output_path, &plan, &plan_hash).unwrap();
        let marker = fs::read(&output_path).unwrap();
        let origin = Instant::now();
        let mut outcomes = planned_outcomes(&plan);
        mark_remaining(
            &mut HashMap::new(),
            &mut outcomes,
            origin,
            "TEST_CANCELLED",
            "TEST_CANCELLED_BEFORE_OFFER",
        );
        let report = finalize_report(
            &plan,
            plan_hash,
            outcomes,
            Lifecycle::Incomplete("TEST_OUTPUT_FAILURE"),
            origin,
        );
        let mut public = Vec::new();
        let error = publish_report_with(&mut output, &report, &mut public, |_, _| {
            Err(AppError("OUTPUT_WRITE"))
        })
        .unwrap_err();
        assert_eq!(error.0, "OUTPUT_WRITE");
        assert_eq!(fs::read(output_path).unwrap(), marker);
        let public = String::from_utf8(public).unwrap();
        assert!(public.starts_with(
            "N02_RESULT status=incomplete_error error_code=TEST_OUTPUT_FAILURE planned=12 offered=0 written=0"
        ));
    }

    #[test]
    fn staged_report_atomically_replaces_reservation_marker() {
        let directory = TestDirectory::new("report-success");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let output_path = directory.0.join("result.json");
        let plan_hash = "00".repeat(32);
        let mut output = reserve_output(&output_path, &plan, &plan_hash).unwrap();
        let origin = Instant::now();
        let mut outcomes = planned_outcomes(&plan);
        mark_remaining(
            &mut HashMap::new(),
            &mut outcomes,
            origin,
            "TEST_CANCELLED",
            "TEST_CANCELLED_BEFORE_OFFER",
        );
        let report = finalize_report(&plan, plan_hash, outcomes, Lifecycle::Cancelled, origin);
        let mut public = Vec::new();
        publish_report_with(&mut output, &report, &mut public, write_report).unwrap();
        let written: serde_json::Value =
            serde_json::from_slice(&fs::read(&output_path).unwrap()).unwrap();
        assert_eq!(written["schema"], RESULT_SCHEMA);
        assert_eq!(written["status"], "cancelled");
        assert_eq!(fs::read_dir(&directory.0).unwrap().count(), 1);
    }

    #[tokio::test]
    async fn cancellation_shutdown_records_late_codec_notice_before_marking_pending() {
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let origin = Instant::now();
        let mut outcomes = planned_outcomes(&plan);
        let indexes = outcomes
            .iter()
            .enumerate()
            .map(|(index, outcome)| (outcome.request_identity.clone(), index))
            .collect::<HashMap<_, _>>();
        let identity = outcomes[0].request_identity.clone();
        let (written_tx, mut written_rx) = mpsc::channel(outcomes.len() + 1);
        let mut swarm = build_swarm(&sender, &plan, written_tx.clone(), origin).unwrap();
        let mut pending = HashMap::new();
        let mut accounting = Accounting {
            written_rx: &mut written_rx,
            indexes: &indexes,
            pending: &mut pending,
            outcomes: &mut outcomes,
        };
        offer(
            &mut swarm,
            &plan,
            0,
            Vec::new(),
            Duration::ZERO,
            origin,
            &mut accounting,
        )
        .unwrap();
        let context = plan.context;
        let max_frame = plan.source.max_frame;
        let writer = tokio::spawn(async move {
            tokio::task::yield_now().await;
            let mut codec = RawCodec {
                context,
                max_frame,
                written: written_tx,
                origin,
            };
            let mut sink = futures::io::Cursor::new(Vec::new());
            request_response::Codec::write_request(
                &mut codec,
                &StreamProtocol::new(PROTOCOL),
                &mut sink,
                RawRequest {
                    identity,
                    bytes: Vec::new(),
                    hold: Duration::ZERO,
                },
            )
            .await
            .unwrap();
        });
        let settlement = shutdown_and_settle(
            swarm,
            &mut accounting,
            origin,
            Duration::from_secs(1),
            "TEST_CANCELLED",
            "TEST_CANCELLED_BEFORE_OFFER",
        )
        .await
        .unwrap();
        writer.await.unwrap();
        assert_eq!(settlement, SenderSettlement::Closed);
        assert!(outcomes[0].written);
        assert_eq!(outcomes[0].terminal, Some(Terminal::Cancelled));
        assert_eq!(outcomes[0].code, Some("TEST_CANCELLED"));
        assert!(outcomes[0].local_write_flush_elapsed_ns <= outcomes[0].sender_terminal_elapsed_ns);
    }

    #[tokio::test]
    async fn cancellation_shutdown_timeout_is_explicitly_incomplete() {
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = validate_plan(
            plan(
                sender.public().to_peer_id(),
                target.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            ),
            loopback_snapshot(),
        )
        .unwrap();
        let origin = Instant::now();
        let mut outcomes = planned_outcomes(&plan);
        let indexes = outcomes
            .iter()
            .enumerate()
            .map(|(index, outcome)| (outcome.request_identity.clone(), index))
            .collect::<HashMap<_, _>>();
        let (written_tx, mut written_rx) = mpsc::channel(outcomes.len() + 1);
        let mut swarm = build_swarm(&sender, &plan, written_tx.clone(), origin).unwrap();
        let mut pending = HashMap::new();
        let mut accounting = Accounting {
            written_rx: &mut written_rx,
            indexes: &indexes,
            pending: &mut pending,
            outcomes: &mut outcomes,
        };
        offer(
            &mut swarm,
            &plan,
            0,
            Vec::new(),
            Duration::ZERO,
            origin,
            &mut accounting,
        )
        .unwrap();
        let settlement = shutdown_and_settle(
            swarm,
            &mut accounting,
            origin,
            Duration::from_millis(1),
            "TEST_CANCELLED",
            "TEST_CANCELLED_BEFORE_OFFER",
        )
        .await
        .unwrap();
        assert_eq!(settlement, SenderSettlement::TimedOut);
        drop(written_tx);
        let report = finalize_report(
            &plan,
            "00".repeat(32),
            outcomes,
            Lifecycle::Incomplete("SENDER_SHUTDOWN_UNCONFIRMED"),
            origin,
        );
        assert_eq!(report.status, "incomplete_error");
        assert_eq!(report.error_code, Some("SENDER_SHUTDOWN_UNCONFIRMED"));
        assert_eq!(report.counts.cancelled, report.counts.planned);
        assert!(!report.outcomes[0].written);
    }

    #[test]
    fn transport_key_rejects_symlink_hardlink_wrong_owner_and_replacement() {
        let directory = TestDirectory::new("key-policy");
        let key = identity::Keypair::generate_ed25519();
        let expected = key.public().to_peer_id();
        let encoded = key.to_protobuf_encoding().unwrap();
        let path = directory.0.join("key");
        write_private(&path, &encoded);

        let wrong_owner = effective_uid().unwrap().wrapping_add(1);
        assert_eq!(
            load_transport_key_for_owner(&path, expected, wrong_owner)
                .unwrap_err()
                .0,
            "KEY_FILE_POLICY"
        );

        let link = directory.0.join("key-link");
        fs::hard_link(&path, &link).unwrap();
        assert_eq!(
            load_transport_key(&path, expected).unwrap_err().0,
            "KEY_FILE_POLICY"
        );
        fs::remove_file(&link).unwrap();

        let symbolic = directory.0.join("key-symlink");
        symlink(&path, &symbolic).unwrap();
        assert_eq!(
            load_transport_key(&symbolic, expected).unwrap_err().0,
            "KEY_FILE_POLICY"
        );

        let opened = open_transport_key(&path, effective_uid().unwrap()).unwrap();
        let retained = directory.0.join("retained-key");
        fs::rename(&path, &retained).unwrap();
        let replacement = identity::Keypair::generate_ed25519()
            .to_protobuf_encoding()
            .unwrap();
        write_private(&path, &replacement);
        assert_eq!(
            read_opened_bounded(opened, MAX_KEY_BYTES, "KEY_READ").unwrap(),
            encoded
        );
    }

    #[test]
    fn real_run_identity_is_exact_lowercase_hex() {
        assert!(valid_run_id(&"01".repeat(16)));
        for invalid in [
            "public-fixture-01".to_owned(),
            "AA".repeat(16),
            "0".repeat(31),
            "0".repeat(33),
        ] {
            assert!(!valid_run_id(&invalid), "accepted {invalid}");
        }
    }

    #[test]
    fn isolated_scope_rejects_wrong_or_host_equal_namespaces() {
        let key_a = identity::Keypair::generate_ed25519();
        let key_b = identity::Keypair::generate_ed25519();
        let mut candidate = plan(
            key_a.public().to_peer_id(),
            key_b.public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        candidate.target = Target::IsolatedCecLabV1 {
            address: "/ip4/172.28.99.2/tcp/31002".to_owned(),
            expected_netns_inode: 20,
            expected_userns_inode: 21,
            host_netns_inode: 10,
            host_userns_inode: 11,
        };
        let wrong = NamespaceSnapshot {
            current_net: 22,
            current_user: 21,
            host_net: 10,
            host_user: 11,
        };
        assert_eq!(
            validate_address(&candidate.target, wrong).unwrap_err().0,
            "TARGET_NAMESPACE"
        );
        let equal_host = NamespaceSnapshot {
            current_net: 10,
            current_user: 11,
            host_net: 10,
            host_user: 11,
        };
        assert_eq!(
            validate_address(&candidate.target, equal_host)
                .unwrap_err()
                .0,
            "TARGET_NAMESPACE"
        );
        let isolated = NamespaceSnapshot {
            current_net: 20,
            current_user: 21,
            host_net: 10,
            host_user: 11,
        };
        assert_eq!(
            validate_address(&candidate.target, isolated).unwrap().1,
            "isolated_cec_lab_v1"
        );
    }

    #[test]
    fn isolated_scope_rejects_unlisted_lab_and_private_lan_addresses() {
        let key_a = identity::Keypair::generate_ed25519();
        let key_b = identity::Keypair::generate_ed25519();
        let snapshot = NamespaceSnapshot {
            current_net: 20,
            current_user: 21,
            host_net: 10,
            host_user: 11,
        };
        for address in [
            "/ip4/172.28.99.6/tcp/31002",
            "/ip4/192.168.1.2/tcp/31002",
            "/ip4/172.28.99.2/tcp/0",
        ] {
            let mut candidate = plan(
                key_a.public().to_peer_id(),
                key_b.public().to_peer_id(),
                "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
            );
            candidate.target = Target::IsolatedCecLabV1 {
                address: address.to_owned(),
                expected_netns_inode: 20,
                expected_userns_inode: 21,
                host_netns_inode: 10,
                host_userns_inode: 11,
            };
            assert!(
                validate_plan(candidate, snapshot).is_err(),
                "accepted {address}"
            );
        }
    }

    #[test]
    fn plan_rejects_case_and_pressure_expansion() {
        let key_a = identity::Keypair::generate_ed25519();
        let key_b = identity::Keypair::generate_ed25519();
        let mut candidate = plan(
            key_a.public().to_peer_id(),
            key_b.public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        candidate.named_cases.swap(0, 1);
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "PLAN_CASES"
        );
        let mut candidate = plan(
            key_a.public().to_peer_id(),
            key_b.public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        candidate.max_frame = MAX_FRAME;
        candidate.incomplete_prefix.count = 3;
        assert_eq!(
            validate_plan(candidate, loopback_snapshot()).unwrap_err().0,
            "PLAN_BOUNDS"
        );
    }

    #[tokio::test]
    async fn preexisting_output_prevents_executor_and_preserves_existing_bytes() {
        let directory = TestDirectory::new("output-reservation");
        let sender = identity::Keypair::generate_ed25519();
        let target = identity::Keypair::generate_ed25519();
        let plan = plan(
            sender.public().to_peer_id(),
            target.public().to_peer_id(),
            "/ip4/127.0.0.1/tcp/1".parse().unwrap(),
        );
        let plan_bytes = serde_json::to_vec(&plan).unwrap();
        let plan_path = directory.0.join("plan.json");
        write_private(&plan_path, &plan_bytes);
        let key_path = directory.0.join("transport.key");
        write_private(&key_path, &sender.to_protobuf_encoding().unwrap());
        let output_path = directory.0.join("result.json");
        write_private(&output_path, b"retained existing evidence\n");
        let called = Arc::new(AtomicBool::new(false));
        let called_by_executor = called.clone();
        let result = run_with_executor(
            Cli {
                plan: plan_path,
                expected_hash: hex::encode(Sha256::digest(&plan_bytes)),
                transport_key: key_path,
                output: output_path.clone(),
            },
            loopback_snapshot(),
            move |plan, _, plan_hash| {
                called_by_executor.store(true, Ordering::SeqCst);
                async move {
                    let origin = Instant::now();
                    let mut outcomes = planned_outcomes(&plan);
                    let mut pending = HashMap::new();
                    mark_remaining(
                        &mut pending,
                        &mut outcomes,
                        origin,
                        "TEST_CANCELLED",
                        "TEST_CANCELLED_BEFORE_OFFER",
                    );
                    finalize_report(
                        &plan,
                        plan_hash,
                        outcomes,
                        Lifecycle::Incomplete("TEST_EXECUTOR_CALLED"),
                        origin,
                    )
                }
            },
        )
        .await;
        assert_eq!(result.unwrap_err().0, "OUTPUT_CREATE");
        assert!(!called.load(Ordering::SeqCst));
        assert_eq!(
            fs::read(output_path).unwrap(),
            b"retained existing evidence\n"
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn forced_post_start_error_retains_incomplete_partial_census() {
        let receiver_key = identity::Keypair::generate_ed25519();
        let raw_key = identity::Keypair::generate_ed25519();
        let receiver_id = receiver_key.public().to_peer_id();
        let raw_id = raw_key.public().to_peer_id();
        let wildcard: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let mut receiver = fixed::start(
            receiver_key,
            network_config(BTreeMap::from([
                (receiver_id, wildcard.clone()),
                (raw_id, wildcard),
            ])),
        )
        .await
        .unwrap();
        let validated = validate_plan(
            plan(raw_id, receiver_id, receiver.listen_address.clone()),
            loopback_snapshot(),
        )
        .unwrap();
        let report = execute_inner(validated, raw_key, "00".repeat(32), Some(1)).await;
        assert_eq!(report.status, "incomplete_error");
        assert_eq!(report.error_code, Some("INJECTED_POST_START"));
        assert_eq!(report.counts.planned, 12);
        assert_eq!(report.counts.offered, 1);
        assert_eq!(report.counts.written, 1);
        assert_eq!(report.counts.cancelled, 11);
        assert!(matches!(
            report.outcomes[0].terminal,
            Terminal::Refused | Terminal::TimedOut
        ));
        assert!(report.outcomes[0].sender_offer_elapsed_ns.is_some());
        assert!(report.outcomes[0].local_write_flush_elapsed_ns.is_some());
        assert!(
            report.outcomes[0].sender_offer_elapsed_ns
                <= report.outcomes[0].local_write_flush_elapsed_ns
        );
        assert!(
            report.outcomes[0].local_write_flush_elapsed_ns
                <= Some(report.outcomes[0].sender_terminal_elapsed_ns)
        );
        assert!(report.outcomes[1..].iter().all(|outcome| {
            !outcome.offered
                && !outcome.written
                && outcome.terminal == Terminal::Cancelled
                && outcome.code == "POST_START_ERROR_BEFORE_OFFER"
        }));
        assert!(
            timeout(Duration::from_millis(100), receiver.incoming.recv())
                .await
                .is_err()
        );
        timeout(Duration::from_secs(3), receiver.shutdown())
            .await
            .unwrap();
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn public_fixture_hits_production_receiver_and_honest_before_after_succeeds() {
        let receiver_key = identity::Keypair::generate_ed25519();
        let honest_key = identity::Keypair::generate_ed25519();
        let raw_key = identity::Keypair::generate_ed25519();
        let receiver_id = receiver_key.public().to_peer_id();
        let honest_id = honest_key.public().to_peer_id();
        let raw_id = raw_key.public().to_peer_id();
        let wildcard: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let mut receiver = fixed::start(
            receiver_key,
            network_config(BTreeMap::from([
                (receiver_id, wildcard.clone()),
                (honest_id, wildcard.clone()),
                (raw_id, wildcard.clone()),
            ])),
        )
        .await
        .unwrap();
        let target_address = receiver.listen_address.clone();
        let honest = fixed::start(
            honest_key,
            network_config(BTreeMap::from([
                (receiver_id, target_address.clone()),
                (honest_id, wildcard),
            ])),
        )
        .await
        .unwrap();
        honest_exchange(&honest, &mut receiver, receiver_id).await;

        let validated = validate_plan(
            plan(raw_id, receiver_id, target_address),
            loopback_snapshot(),
        )
        .unwrap();
        let report = execute(validated, raw_key, "00".repeat(32)).await;
        assert_eq!(report.status, "completed");
        assert_eq!(report.counts.planned, 12);
        assert_eq!(report.counts.offered, 12);
        assert!(report.counts.written >= 11);
        assert!(
            report.outcomes[..CASES.len()]
                .iter()
                .all(|item| item.written)
        );
        assert!(
            report.outcomes[CASES.len()..]
                .iter()
                .any(|item| item.written)
        );
        assert_eq!(report.counts.completed, 0);
        assert_eq!(report.counts.cancelled, 0);
        assert_eq!(report.counts.refused + report.counts.timed_out, 12);
        for outcome in &report.outcomes {
            assert!(outcome.sender_offer_elapsed_ns.is_some());
            assert!(outcome.sender_offer_elapsed_ns <= Some(outcome.sender_terminal_elapsed_ns));
            if outcome.written {
                assert!(outcome.local_write_flush_elapsed_ns.is_some());
                assert!(outcome.sender_offer_elapsed_ns <= outcome.local_write_flush_elapsed_ns);
                assert!(
                    outcome.local_write_flush_elapsed_ns
                        <= Some(outcome.sender_terminal_elapsed_ns)
                );
            } else {
                assert!(outcome.local_write_flush_elapsed_ns.is_none());
            }
        }
        assert!(
            timeout(Duration::from_millis(100), receiver.incoming.recv())
                .await
                .is_err()
        );

        honest_exchange(&honest, &mut receiver, receiver_id).await;
        timeout(Duration::from_secs(3), honest.shutdown())
            .await
            .unwrap();
        timeout(Duration::from_secs(3), receiver.shutdown())
            .await
            .unwrap();
    }
}
