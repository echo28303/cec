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
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    env, fs,
    fs::OpenOptions,
    future::Future,
    io::{self, Write},
    os::unix::{fs::OpenOptionsExt, fs::PermissionsExt},
    path::{Path, PathBuf},
    pin::Pin,
    time::Duration,
};
use tokio::{sync::mpsc, time::Instant};

const PLAN_SCHEMA: &str = "cec-n02-malformed-pressure-plan-v1";
const RESULT_SCHEMA: &str = "cec-n02-malformed-pressure-result-v1";
const ROLE: &str = "n02-test-only-raw-transport";
const PROTOCOL: &str = "/cec/v0/1";
const MAX_PLAN_BYTES: u64 = 64 * 1024;
const MAX_KEY_BYTES: u64 = 4096;
const MAX_OUTPUT_BYTES: usize = 1024 * 1024;
const MAX_FRAME: usize = 16 * 1024 * 1024;
const MAX_PRESSURE_BYTES: usize = 32 * 1024 * 1024;
const MAX_INCOMPLETE: usize = 64;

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

#[derive(Clone, Debug, Deserialize)]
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

#[derive(Clone, Debug, Deserialize)]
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

#[derive(Clone, Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PlanContext {
    network_hex: String,
    config_hex: String,
    profile_hex: String,
}

#[derive(Clone, Debug, Deserialize)]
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
    written: mpsc::Sender<String>,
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
            .try_send(request.identity)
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

#[derive(Debug)]
struct Outcome {
    request_identity: String,
    case: String,
    offered: bool,
    written: bool,
    terminal: Option<Terminal>,
    code: Option<&'static str>,
}

struct Accounting<'a> {
    written_rx: &'a mut mpsc::Receiver<String>,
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
    counts: Counts,
    outcomes: Vec<PublicOutcome>,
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

fn read_bounded(path: &Path, maximum: u64, code: &'static str) -> AppResult<Vec<u8>> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AppError(code))?;
    if !metadata.file_type().is_file() || metadata.len() > maximum {
        return Err(AppError(code));
    }
    let bytes = fs::read(path).map_err(|_| AppError(code))?;
    if bytes.len() as u64 != metadata.len() || bytes.len() as u64 > maximum {
        return Err(AppError(code));
    }
    Ok(bytes)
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

fn load_transport_key(path: &Path, expected: PeerId) -> AppResult<identity::Keypair> {
    let metadata = fs::symlink_metadata(path).map_err(|_| AppError("KEY_READ"))?;
    if !metadata.file_type().is_file()
        || metadata.len() == 0
        || metadata.len() > MAX_KEY_BYTES
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err(AppError("KEY_FILE_POLICY"));
    }
    let mut bytes = fs::read(path).map_err(|_| AppError("KEY_READ"))?;
    if bytes.len() as u64 != metadata.len() {
        bytes.fill(0);
        return Err(AppError("KEY_READ"));
    }
    let decoded = identity::Keypair::from_protobuf_encoding(&bytes);
    bytes.fill(0);
    let key = decoded.map_err(|_| AppError("KEY_ENCODING"))?;
    if key.public().to_peer_id() != expected {
        return Err(AppError("KEY_IDENTITY_MISMATCH"));
    }
    Ok(key)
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
    (1..=64).contains(&value.len())
        && value.as_bytes()[0].is_ascii_lowercase()
        && value
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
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
    written: mpsc::Sender<String>,
) -> AppResult<RawSwarm> {
    let transport = cec_network::transport(key).map_err(|_| AppError("TRANSPORT_INIT"))?;
    let behaviour = request_response::Behaviour::with_codec(
        RawCodec {
            context: plan.context,
            max_frame: plan.source.max_frame,
            written,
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
        }),
    );
    outcomes
}

fn record_written(
    identity: String,
    indexes: &HashMap<String, usize>,
    outcomes: &mut [Outcome],
) -> AppResult<()> {
    let index = *indexes
        .get(&identity)
        .ok_or(AppError("INTERNAL_WRITTEN_ID"))?;
    if outcomes[index].written {
        return Err(AppError("INTERNAL_WRITTEN_DUPLICATE"));
    }
    outcomes[index].written = true;
    Ok(())
}

fn record_terminal(
    request_id: request_response::OutboundRequestId,
    terminal: Terminal,
    code: &'static str,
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
            record_terminal(request_id, terminal, code, pending, outcomes)?;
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
    outcomes: &mut [Outcome],
    pending: &mut HashMap<request_response::OutboundRequestId, usize>,
) -> AppResult<()> {
    if outcomes[index].offered || outcomes[index].terminal.is_some() {
        return Err(AppError("INTERNAL_OFFER_STATE"));
    }
    let identity = outcomes[index].request_identity.clone();
    let request_id = swarm.behaviour_mut().send_request_with_addresses(
        &plan.target,
        RawRequest {
            identity,
            bytes,
            hold,
        },
        vec![plan.address.clone()],
    );
    outcomes[index].offered = true;
    if pending.insert(request_id, index).is_some() {
        return Err(AppError("INTERNAL_REQUEST_ID"));
    }
    Ok(())
}

async fn poll_pending(
    swarm: &mut RawSwarm,
    plan: &ValidatedPlan,
    accounting: &mut Accounting<'_>,
    deadline: Instant,
    shutdown: &mut Pin<Box<dyn Future<Output = io::Result<()>> + Send>>,
) -> AppResult<PollEnd> {
    while !accounting.pending.is_empty() {
        tokio::select! {
            biased;
            value = accounting.written_rx.recv() => {
                record_written(value.ok_or(AppError("WRITTEN_CHANNEL_CLOSED"))?, accounting.indexes, accounting.outcomes)?;
            }
            event = swarm.select_next_some() => {
                handle_swarm_event(event, plan.target, accounting.pending, accounting.outcomes)?;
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
) -> AppResult<()> {
    let drain = Instant::now() + Duration::from_millis(plan.source.drain_timeout_ms);
    while !accounting.pending.is_empty() && Instant::now() < drain {
        tokio::select! {
            biased;
            value = accounting.written_rx.recv() => {
                record_written(value.ok_or(AppError("WRITTEN_CHANNEL_CLOSED"))?, accounting.indexes, accounting.outcomes)?;
            }
            event = swarm.select_next_some() => {
                handle_swarm_event(event, plan.target, accounting.pending, accounting.outcomes)?;
            }
            _ = tokio::time::sleep_until(drain) => break,
        }
    }
    while let Ok(identity) = accounting.written_rx.try_recv() {
        record_written(identity, accounting.indexes, accounting.outcomes)?;
    }
    for (_, index) in accounting.pending.drain() {
        accounting.outcomes[index].terminal = Some(Terminal::Cancelled);
        accounting.outcomes[index].code = Some("OUTSTANDING_CANCELLED");
    }
    for outcome in accounting
        .outcomes
        .iter_mut()
        .filter(|outcome| !outcome.offered)
    {
        outcome.terminal = Some(Terminal::Cancelled);
        outcome.code = Some("CANCELLED_BEFORE_OFFER");
    }
    Ok(())
}

fn finalize_report(
    plan: &ValidatedPlan,
    plan_hash: String,
    outcomes: Vec<Outcome>,
    cancelled: bool,
) -> AppResult<Report> {
    let outcomes = outcomes
        .into_iter()
        .map(|outcome| {
            Ok(PublicOutcome {
                request_identity: outcome.request_identity,
                case: outcome.case,
                offered: outcome.offered,
                written: outcome.written,
                terminal: outcome.terminal.ok_or(AppError("INTERNAL_UNACCOUNTED"))?,
                code: outcome.code.ok_or(AppError("INTERNAL_UNACCOUNTED"))?,
            })
        })
        .collect::<AppResult<Vec<_>>>()?;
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
    let status = if cancelled {
        "cancelled"
    } else if named_written && pressure_written && expected_terminals {
        "completed"
    } else {
        "completed_with_failures"
    };
    Ok(Report {
        schema: RESULT_SCHEMA,
        plan_sha256: plan_hash,
        run_id: plan.source.run_id.clone(),
        role: ROLE,
        target_scope: plan.scope,
        sender_peer_id: plan.sender.to_string(),
        target_peer_id: plan.target.to_string(),
        status,
        counts,
        outcomes,
    })
}

async fn execute(
    plan: &ValidatedPlan,
    key: &identity::Keypair,
    plan_hash: String,
) -> AppResult<Report> {
    let mut outcomes = planned_outcomes(plan);
    let indexes = outcomes
        .iter()
        .enumerate()
        .map(|(index, outcome)| (outcome.request_identity.clone(), index))
        .collect::<HashMap<_, _>>();
    if indexes.len() != outcomes.len() {
        return Err(AppError("INTERNAL_IDENTITY_COLLISION"));
    }
    let (written_tx, mut written_rx) = mpsc::channel(outcomes.len() + 1);
    let mut swarm = build_swarm(key, plan, written_tx)?;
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

    for (index, (_, bytes)) in named_cases(&plan.context, plan.source.max_frame)?
        .into_iter()
        .enumerate()
    {
        offer(
            &mut swarm,
            plan,
            index,
            bytes,
            Duration::ZERO,
            accounting.outcomes,
            accounting.pending,
        )?;
        if poll_pending(&mut swarm, plan, &mut accounting, deadline, &mut shutdown).await?
            == PollEnd::Cancelled
        {
            cancelled = true;
            break;
        }
    }

    if !cancelled {
        let mut incomplete = u32::try_from(plan.source.max_frame)
            .map_err(|_| AppError("CASE_GENERATION"))?
            .to_le_bytes()
            .to_vec();
        incomplete.push(0);
        for offset in 0..plan.source.incomplete_prefix.count {
            offer(
                &mut swarm,
                plan,
                CASES.len() + offset,
                incomplete.clone(),
                Duration::from_millis(plan.source.incomplete_prefix.hold_ms),
                accounting.outcomes,
                accounting.pending,
            )?;
        }
        if poll_pending(&mut swarm, plan, &mut accounting, deadline, &mut shutdown).await?
            == PollEnd::Cancelled
        {
            cancelled = true;
        }
    }

    if cancelled {
        drain_after_cancellation(&mut swarm, plan, &mut accounting).await?;
    }
    drop(swarm);
    finalize_report(plan, plan_hash, outcomes, cancelled)
}

fn write_report(path: &Path, report: &Report) -> AppResult<()> {
    let mut bytes = serde_json::to_vec_pretty(report).map_err(|_| AppError("OUTPUT_JSON"))?;
    bytes.push(b'\n');
    if bytes.len() > MAX_OUTPUT_BYTES {
        return Err(AppError("OUTPUT_BOUNDS"));
    }
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| AppError("OUTPUT_CREATE"))?;
    output
        .write_all(&bytes)
        .and_then(|_| output.sync_all())
        .map_err(|_| AppError("OUTPUT_WRITE"))
}

async fn run() -> AppResult<i32> {
    let cli = parse_cli()?;
    let (plan, plan_hash) = load_plan(&cli.plan, &cli.expected_hash)?;
    let plan = validate_plan(plan, namespace_snapshot()?)?;
    let key = load_transport_key(&cli.transport_key, plan.sender)?;
    let report = execute(&plan, &key, plan_hash).await?;
    let exit = match report.status {
        "completed" => 0,
        "completed_with_failures" => 3,
        "cancelled" => 124,
        _ => return Err(AppError("INTERNAL_STATUS")),
    };
    write_report(&cli.output, &report)?;
    println!(
        "N02_RESULT status={} planned={} offered={} written={} completed={} refused={} timed_out={} cancelled={}",
        report.status,
        report.counts.planned,
        report.counts.offered,
        report.counts.written,
        report.counts.completed,
        report.counts.refused,
        report.counts.timed_out,
        report.counts.cancelled
    );
    Ok(exit)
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
    use std::collections::BTreeMap;
    use tokio::time::timeout;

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
            run_id: "public-fixture-01".to_owned(),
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
        let report = execute(&validated, &raw_key, "00".repeat(32))
            .await
            .unwrap();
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
