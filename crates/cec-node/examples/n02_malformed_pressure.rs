//! Bounded, test-only N02 raw malformed-frame sender.
//!
//! This example deliberately bypasses only the sender's local frame decoder.
//! The remote endpoint remains the ordinary authenticated CEC Noise/TCP/Yamux
//! receiver. It has no validator-signing, wallet, or monetary authority.

use cec_core::wire::{Context, Frame};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, identity,
    multiaddr::Protocol,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
};
use rustix::fs::{Mode, OFlags, open};
use serde::{Deserialize, Serialize};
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
const RESULT_SCHEMA: &str = "cec-n02-malformed-pressure-result-v2";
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

fn validate_plan(plan: Plan, snapshot: NamespaceSnapshot) -> AppResult<ValidatedPlan> {
    if plan.schema != PLAN_SCHEMA || plan.role != ROLE || !valid_run_id(&plan.run_id) {
        return Err(AppError("PLAN_IDENTITY"));
    }
    if plan.named_cases != CASES.map(String::from) {
        return Err(AppError("PLAN_CASES"));
    }
    if !(83..=MAX_FRAME).contains(&plan.max_frame)
        || !(100..=120_000).contains(&plan.request_timeout_ms)
        || !(1..=10_000).contains(&plan.drain_timeout_ms)
        || plan.incomplete_prefix.count == 0
        || plan.incomplete_prefix.count > MAX_INCOMPLETE
        || plan.incomplete_prefix.hold_ms < plan.request_timeout_ms
        || plan.incomplete_prefix.hold_ms > 120_000
        || plan
            .max_frame
            .checked_mul(plan.incomplete_prefix.count)
            .filter(|bytes| *bytes <= MAX_PRESSURE_BYTES)
            .is_none()
    {
        return Err(AppError("PLAN_BOUNDS"));
    }
    let minimum_deadline = plan
        .request_timeout_ms
        .checked_mul((CASES.len() + 2) as u64)
        .and_then(|value| value.checked_add(plan.drain_timeout_ms))
        .ok_or(AppError("PLAN_BOUNDS"))?;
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
    Ok(ValidatedPlan {
        source: plan,
        sender,
        target,
        address,
        context,
        scope,
    })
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
            .with_max_concurrent_streams(plan.source.incomplete_prefix.count.max(1)),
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
        })
        .collect::<Vec<_>>();
    outcomes.extend(
        (0..plan.source.incomplete_prefix.count).map(|index| Outcome {
            request_identity: format!("incomplete:{index:02}"),
            case: "incomplete_prefix".to_owned(),
            offered: false,
            written: false,
            terminal: None,
            code: None,
            sender_offer_elapsed_ns: None,
            local_write_flush_elapsed_ns: None,
            sender_terminal_elapsed_ns: None,
        }),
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

fn handle_swarm_event(
    event: SwarmEvent<request_response::Event<RawRequest, Vec<u8>>>,
    expected_target: PeerId,
    origin: Instant,
    pending: &mut HashMap<request_response::OutboundRequestId, usize>,
    outcomes: &mut [Outcome],
) -> AppResult<()> {
    match event {
        SwarmEvent::Behaviour(request_response::Event::Message {
            peer,
            message: request_response::Message::Response { request_id, .. },
            ..
        }) => {
            if peer != expected_target {
                return Err(AppError("UNEXPECTED_PEER"));
            }
            record_terminal(
                request_id,
                Terminal::Completed,
                "UNEXPECTED_RESPONSE",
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
            if peer != expected_target {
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
                handle_swarm_event(event, plan.target, origin, accounting.pending, accounting.outcomes)?;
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
                handle_swarm_event(event, plan.target, origin, accounting.pending, accounting.outcomes)?;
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
    let named_written = outcomes[..CASES.len()]
        .iter()
        .all(|outcome| outcome.written);
    let pressure_written = outcomes[CASES.len()..]
        .iter()
        .any(|outcome| outcome.written);
    let expected_terminals = outcomes
        .iter()
        .all(|outcome| matches!(outcome.terminal, Terminal::Refused | Terminal::TimedOut));
    let (status, error_code) = match lifecycle {
        Lifecycle::Incomplete(code) => ("incomplete_error", Some(code)),
        Lifecycle::Cancelled => ("cancelled", None),
        Lifecycle::Finished if named_written && pressure_written && expected_terminals => {
            ("completed", None)
        }
        Lifecycle::Finished => ("completed_with_failures", None),
    };
    Report {
        schema: RESULT_SCHEMA,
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
        outcomes,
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
    let cases = match named_cases(&plan.context, plan.source.max_frame) {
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

    if !cancelled && failure.is_none() {
        match u32::try_from(plan.source.max_frame) {
            Ok(length) => {
                let mut incomplete = length.to_le_bytes().to_vec();
                incomplete.push(0);
                for offset in 0..plan.source.incomplete_prefix.count {
                    if let Err(error) = offer(
                        &mut swarm,
                        &plan,
                        CASES.len() + offset,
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
            },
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
            validate_plan(candidate.clone(), wrong).unwrap_err().0,
            "TARGET_NAMESPACE"
        );
        let equal_host = NamespaceSnapshot {
            current_net: 10,
            current_user: 11,
            host_net: 10,
            host_user: 11,
        };
        assert_eq!(
            validate_plan(candidate.clone(), equal_host).unwrap_err().0,
            "TARGET_NAMESPACE"
        );
        let isolated = NamespaceSnapshot {
            current_net: 20,
            current_user: 21,
            host_net: 10,
            host_user: 11,
        };
        assert_eq!(
            validate_plan(candidate, isolated).unwrap().scope,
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
