use cec_core::wire::{Context, Frame};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, Transport, allow_block_list, connection_limits,
    identity,
    multiaddr::Protocol,
    request_response::{self, ProtocolSupport, ResponseChannel},
    swarm::{NetworkBehaviour, SwarmEvent},
};
use std::{
    collections::{BTreeMap, HashMap},
    io,
    num::NonZeroUsize,
    ops::Deref,
    sync::{
        Arc,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::{
    sync::{mpsc, oneshot},
    task::JoinHandle,
};

const PROTOCOL: &str = "/cec/v0/1";
const PUBLISH_REFERENCE_PROTOCOL: &str = "/cec/v0/1/publish-reference/1";
// 1,024 finite requests with six independently charged frame pools at the
// unchanged 65,536-byte peer limit require about 384 MiB of headroom.
// Nine validators have an aggregate ceiling of 4.5 GiB; normal use is measured
// by queued_bytes_peak and pressure continues to refuse admission safely.
const MAX_QUEUED_BYTES: usize = 512 * 1024 * 1024;
// Reserve configuration headroom for concurrent request/response queues. The
// shared FrameBudget independently enforces the aggregate bound, including
// completed frames retained inside libp2p queues. Kernel/Noise/Yamux buffers
// and bytes moved out to the caller are outside this CEC frame budget.
const FRAME_BUFFER_POOLS: usize = 6;
const CONNECTIONS_PER_PEER: u32 = 2;

#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum NetworkError {
    #[error("INVALID_NETWORK_CONFIGURATION")]
    Configuration,
    #[error("MALFORMED_FRAME")]
    Frame,
    #[error("PEER_NOT_REGISTERED")]
    Peer,
    #[error("BUSY")]
    Busy,
    #[error("PEER_UNAVAILABLE")]
    Unavailable,
    #[error("REQUEST_TIMEOUT")]
    Timeout,
    #[error("UNSUPPORTED_PUBLISH_REFERENCE_FORMAT")]
    UnsupportedFormat,
}
pub type Result<T> = std::result::Result<T, NetworkError>;

#[derive(Default)]
struct FrameBudget {
    used: AtomicUsize,
    peak: AtomicUsize,
    refused: AtomicU64,
    readers: AtomicUsize,
    readers_peak: AtomicUsize,
}
impl FrameBudget {
    fn acquire(self: &Arc<Self>, bytes: usize) -> Result<FrameCharge> {
        let previous = self
            .used
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |used| {
                used.checked_add(bytes).filter(|n| *n <= MAX_QUEUED_BYTES)
            })
            .map_err(|_| {
                self.refused.fetch_add(1, Ordering::Relaxed);
                NetworkError::Busy
            })?;
        self.peak.fetch_max(previous + bytes, Ordering::Relaxed);
        Ok(FrameCharge {
            budget: self.clone(),
            bytes,
        })
    }
}
struct ReadCharge(Arc<FrameBudget>);
impl ReadCharge {
    fn new(budget: &Arc<FrameBudget>) -> Self {
        let active = budget.readers.fetch_add(1, Ordering::AcqRel) + 1;
        budget.readers_peak.fetch_max(active, Ordering::Relaxed);
        Self(budget.clone())
    }
}
impl Drop for ReadCharge {
    fn drop(&mut self) {
        self.0.readers.fetch_sub(1, Ordering::AcqRel);
    }
}
struct FrameCharge {
    budget: Arc<FrameBudget>,
    bytes: usize,
}
impl Drop for FrameCharge {
    fn drop(&mut self) {
        self.budget.used.fetch_sub(self.bytes, Ordering::AcqRel);
    }
}
// The charge moves with the single owned buffer through every private queue.
// Deliberately not Clone: copying a body requires another allocation/charge.
struct FrameBytes {
    bytes: Vec<u8>,
    charge: FrameCharge,
    publish_reference_v1: bool,
    require_publish_reference_v1: bool,
}
impl std::fmt::Debug for FrameBytes {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("FrameBytes")
            .field("len", &self.bytes.len())
            .finish_non_exhaustive()
    }
}
impl FrameBytes {
    fn new(bytes: Vec<u8>, budget: &Arc<FrameBudget>) -> Result<Self> {
        // Caller-provided capacity can exceed its length; charge the allocation.
        let charge = budget.acquire(bytes.capacity())?;
        Ok(Self {
            bytes,
            charge,
            publish_reference_v1: false,
            require_publish_reference_v1: false,
        })
    }
    fn into_bytes(self) -> Vec<u8> {
        self.bytes
    }
}
impl Deref for FrameBytes {
    type Target = [u8];
    fn deref(&self) -> &[u8] {
        &self.bytes
    }
}

#[derive(Clone)]
pub struct NetworkConfig {
    pub context: Context,
    /// Fixed roster identities with replaceable loopback routing information.
    pub peers: BTreeMap<PeerId, Multiaddr>,
    pub max_frame: usize,
    pub max_inflight: usize,
    pub max_per_peer: usize,
    pub request_timeout: Duration,
}

#[derive(Debug, Clone, Copy)]
struct ResourceBounds {
    connections: u32,
    streams_per_connection: usize,
}
fn resource_bounds(config: &NetworkConfig) -> Result<ResourceBounds> {
    let frame_bytes = config
        .max_frame
        .checked_add(4)
        .ok_or(NetworkError::Configuration)?;
    let buffered_bytes = config
        .max_inflight
        .checked_mul(FRAME_BUFFER_POOLS)
        .and_then(|slots| slots.checked_add(1))
        .and_then(|slots| slots.checked_mul(frame_bytes))
        .ok_or(NetworkError::Configuration)?;
    if config.max_inflight == 0
        || config.max_per_peer == 0
        || config.max_per_peer > config.max_inflight
        || config.peers.is_empty()
        || config.max_frame < 83
        || config.max_frame > 16 * 1024 * 1024
        || buffered_bytes > MAX_QUEUED_BYTES
        || config.request_timeout < Duration::from_millis(100)
        || config.request_timeout > Duration::from_secs(120)
        || config.peers.values().any(|a| !local_address(a))
    {
        return Err(NetworkError::Configuration);
    }
    let connections = config.max_inflight.min(
        config
            .peers
            .len()
            .checked_mul(CONNECTIONS_PER_PEER as usize)
            .ok_or(NetworkError::Configuration)?,
    );
    // libp2p-request-response 0.30 creates a separate Handler/FuturesMap for
    // every connection. Its stream setting is NOT a global semaphore. This
    // product bounds reads before Codec::read allocates any declared body.
    let streams_per_connection = (config.max_per_peer / CONNECTIONS_PER_PEER as usize)
        .max(1)
        .min(config.max_inflight / connections);
    Ok(ResourceBounds {
        connections: u32::try_from(connections).map_err(|_| NetworkError::Configuration)?,
        streams_per_connection,
    })
}

fn local_address(address: &Multiaddr) -> bool {
    let parts = address.iter().collect::<Vec<_>>();
    matches!(parts.as_slice(),[Protocol::Ip4(ip),Protocol::Tcp(_)] if ip.is_loopback())
        || matches!(parts.as_slice(),[Protocol::Ip6(ip),Protocol::Tcp(_)] if ip.is_loopback())
}
pub fn encode(
    context: &Context,
    message_type: u8,
    request_id: [u8; 16],
    body: &[u8],
    max_frame: usize,
) -> Result<Vec<u8>> {
    let n = 83usize
        .checked_add(body.len())
        .filter(|n| *n <= max_frame)
        .ok_or(NetworkError::Frame)?;
    let n32 = u32::try_from(n).map_err(|_| NetworkError::Frame)?;
    let mut b = Vec::with_capacity(n + 4);
    b.extend(n32.to_le_bytes());
    b.extend(0u16.to_le_bytes());
    b.push(message_type);
    b.extend(context.network);
    b.extend(context.config);
    b.extend(request_id);
    b.extend(body);
    Frame::decode(&b, context, max_frame).map_err(|_| NetworkError::Frame)?;
    Ok(b)
}

#[derive(Clone)]
struct Codec {
    context: Context,
    max: usize,
    budget: Arc<FrameBudget>,
}
impl Codec {
    async fn read<T: AsyncRead + Unpin + Send>(&self, io: &mut T) -> io::Result<FrameBytes> {
        let _reader = ReadCharge::new(&self.budget);
        let mut prefix = [0; 4];
        io.read_exact(&mut prefix).await?;
        let n = u32::from_le_bytes(prefix) as usize;
        if n < 83 || n > self.max {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let charge = self
            .budget
            .acquire(n + 4)
            .map_err(|_| io::Error::from(io::ErrorKind::WouldBlock))?;
        let mut b = vec![0; n + 4];
        b[..4].copy_from_slice(&prefix);
        io.read_exact(&mut b[4..]).await?;
        let mut tail = [0; 1];
        if io.read(&mut tail).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Frame::decode(&b, &self.context, self.max)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        Ok(FrameBytes {
            bytes: b,
            charge,
            publish_reference_v1: false,
            require_publish_reference_v1: false,
        })
    }
    async fn write<T: AsyncWrite + Unpin + Send>(
        &self,
        io: &mut T,
        b: FrameBytes,
    ) -> io::Result<()> {
        Frame::decode(&b, &self.context, self.max)
            .map_err(|_| io::Error::from(io::ErrorKind::InvalidData))?;
        io.write_all(&b).await?;
        io.close().await
    }
}
impl request_response::Codec for Codec {
    type Protocol = StreamProtocol;
    type Request = FrameBytes;
    type Response = FrameBytes;
    async fn read_request<T: AsyncRead + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<FrameBytes> {
        self.read(io).await
    }
    async fn read_response<T: AsyncRead + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
    ) -> io::Result<FrameBytes> {
        let mut response = self.read(io).await?;
        response.publish_reference_v1 = protocol.as_ref() == PUBLISH_REFERENCE_PROTOCOL;
        Ok(response)
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        protocol: &StreamProtocol,
        io: &mut T,
        b: FrameBytes,
    ) -> io::Result<()> {
        if b.require_publish_reference_v1 && protocol.as_ref() != PUBLISH_REFERENCE_PROTOCOL {
            return Err(io::ErrorKind::Unsupported.into());
        }
        self.write(io, b).await
    }
    async fn write_response<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        b: FrameBytes,
    ) -> io::Result<()> {
        self.write(io, b).await
    }
}

#[derive(NetworkBehaviour)]
struct Behaviour {
    messages: request_response::Behaviour<Codec>,
    allowed: allow_block_list::Behaviour<allow_block_list::AllowedPeers>,
    limits: connection_limits::Behaviour,
}

#[derive(Default)]
struct Counters {
    sent: AtomicU64,
    received: AtomicU64,
    rejected: AtomicU64,
    requests: AtomicUsize,
    requests_peak: AtomicUsize,
    per_peer_peak: AtomicUsize,
}
/// Logical complete CEC frame bytes accepted by this transport; excludes
/// TCP/Noise/Yamux overhead and the separate native engine peer network.
#[derive(Clone, Copy, Debug)]
pub struct NetworkCounters {
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub rejected: u64,
    pub queued_bytes: usize,
    pub queued_bytes_peak: usize,
    pub queued_bytes_limit: usize,
    pub byte_budget_refused: u64,
    pub active_read_streams: usize,
    pub read_streams_peak: usize,
    pub read_streams_limit: usize,
    pub admitted_requests: usize,
    pub admitted_requests_peak: usize,
    pub admitted_requests_limit: usize,
    pub per_peer_requests_peak: usize,
    pub per_peer_requests_limit: usize,
}

enum Command {
    Request {
        peer: PeerId,
        bytes: FrameBytes,
        result: oneshot::Sender<Result<AuthenticatedResponse>>,
    },
    Respond {
        id: request_response::InboundRequestId,
        channel: ResponseChannel<FrameBytes>,
        bytes: FrameBytes,
        confirmation: Option<oneshot::Sender<Result<()>>>,
    },
    Route {
        peer: PeerId,
        address: Multiaddr,
    },
    Stop,
}
#[derive(Debug, PartialEq, Eq)]
pub struct AuthenticatedResponse {
    pub bytes: Vec<u8>,
    pub publish_reference_v1: bool,
}

#[derive(Clone)]
pub struct NetworkHandle {
    commands: mpsc::Sender<Command>,
    config: Arc<NetworkConfig>,
    counters: Arc<Counters>,
    budget: Arc<FrameBudget>,
}
impl NetworkHandle {
    pub async fn request(&self, peer: PeerId, bytes: Vec<u8>) -> Result<Vec<u8>> {
        self.request_with_support(peer, bytes)
            .await
            .map(|response| response.bytes)
    }
    /// Capability belongs to this authenticated, correlated response stream.
    /// It is not a peer cache or evidence that any payment was retained.
    pub async fn request_with_support(
        &self,
        peer: PeerId,
        bytes: Vec<u8>,
    ) -> Result<AuthenticatedResponse> {
        self.request_with_requirement(peer, bytes, false).await
    }
    pub async fn request_with_requirement(
        &self,
        peer: PeerId,
        bytes: Vec<u8>,
        require_publish_reference_v1: bool,
    ) -> Result<AuthenticatedResponse> {
        if !self.config.peers.contains_key(&peer) {
            return Err(NetworkError::Peer);
        }
        Frame::decode(&bytes, &self.config.context, self.config.max_frame)
            .map_err(|_| NetworkError::Frame)?;
        let mut bytes = FrameBytes::new(bytes, &self.budget)?;
        bytes.require_publish_reference_v1 = require_publish_reference_v1;
        let (tx, rx) = oneshot::channel();
        self.commands
            .try_send(Command::Request {
                peer,
                bytes,
                result: tx,
            })
            .map_err(|_| NetworkError::Busy)?;
        tokio::time::timeout(self.config.request_timeout + Duration::from_secs(2), rx)
            .await
            .map_err(|_| NetworkError::Timeout)?
            .map_err(|_| NetworkError::Unavailable)?
    }
    pub fn set_route(&self, peer: PeerId, address: Multiaddr) -> Result<()> {
        if !self.config.peers.contains_key(&peer) || !local_address(&address) {
            return Err(NetworkError::Configuration);
        }
        self.commands
            .try_send(Command::Route { peer, address })
            .map_err(|_| NetworkError::Busy)
    }
    pub fn counters(&self) -> NetworkCounters {
        NetworkCounters {
            bytes_sent: self.counters.sent.load(Ordering::Relaxed),
            bytes_received: self.counters.received.load(Ordering::Relaxed),
            rejected: self.counters.rejected.load(Ordering::Relaxed),
            queued_bytes: self.budget.used.load(Ordering::Acquire),
            queued_bytes_peak: self.budget.peak.load(Ordering::Relaxed),
            queued_bytes_limit: MAX_QUEUED_BYTES,
            byte_budget_refused: self.budget.refused.load(Ordering::Relaxed),
            active_read_streams: self.budget.readers.load(Ordering::Acquire),
            read_streams_peak: self.budget.readers_peak.load(Ordering::Relaxed),
            read_streams_limit: resource_bounds(&self.config)
                .map_or(0, |b| b.connections as usize * b.streams_per_connection),
            admitted_requests: self.counters.requests.load(Ordering::Acquire),
            admitted_requests_peak: self.counters.requests_peak.load(Ordering::Relaxed),
            admitted_requests_limit: self.config.max_inflight,
            per_peer_requests_peak: self.counters.per_peer_peak.load(Ordering::Relaxed),
            per_peer_requests_limit: self.config.max_per_peer,
        }
    }
}
pub struct Incoming {
    id: request_response::InboundRequestId,
    pub peer: PeerId,
    pub bytes: Vec<u8>,
    // Retains the charge while Incoming is queued or handled by the node.
    _charge: FrameCharge,
    channel: ResponseChannel<FrameBytes>,
    handle: NetworkHandle,
}
impl Incoming {
    /// Response context/correlation comes from the already checked request.
    pub fn respond(self, message_type: u8, body: &[u8]) -> Result<()> {
        self.queue_response(message_type, body, None)
    }
    /// Resolves when libp2p confirms the complete response was flushed. This is
    /// a dispatch acknowledgment, not a remote application/finality assertion.
    pub async fn respond_confirmed(self, message_type: u8, body: &[u8]) -> Result<()> {
        let deadline = self.handle.config.request_timeout;
        let (tx, rx) = oneshot::channel();
        self.queue_response(message_type, body, Some(tx))?;
        tokio::time::timeout(deadline, rx)
            .await
            .map_err(|_| NetworkError::Timeout)?
            .map_err(|_| NetworkError::Unavailable)?
    }
    fn queue_response(
        self,
        message_type: u8,
        body: &[u8],
        confirmation: Option<oneshot::Sender<Result<()>>>,
    ) -> Result<()> {
        let frame = Frame::decode(
            &self.bytes,
            &self.handle.config.context,
            self.handle.config.max_frame,
        )
        .map_err(|_| NetworkError::Frame)?;
        let length = body.len().checked_add(87).ok_or(NetworkError::Frame)?;
        let charge = self.handle.budget.acquire(length)?;
        let bytes = encode(
            &self.handle.config.context,
            message_type,
            frame.request_id,
            body,
            self.handle.config.max_frame,
        )?;
        let bytes = FrameBytes {
            bytes,
            charge,
            publish_reference_v1: false,
            require_publish_reference_v1: false,
        };
        self.handle
            .commands
            .try_send(Command::Respond {
                id: self.id,
                channel: self.channel,
                bytes,
                confirmation,
            })
            .map_err(|_| NetworkError::Busy)
    }
}
pub struct RunningNetwork {
    pub handle: NetworkHandle,
    pub incoming: mpsc::Receiver<Incoming>,
    pub listen_address: Multiaddr,
    task: JoinHandle<()>,
}
impl RunningNetwork {
    pub async fn shutdown(self) {
        let _ = self.handle.commands.send(Command::Stop).await;
        let _ = self.task.await;
    }
}
// Kept at the response dispatch boundary: ACK payloads cannot bypass peer,
// per-attempt correlation, or authenticated network/config checks.
fn response_matches(
    config: &NetworkConfig,
    expected: PeerId,
    correlation: [u8; 16],
    actual: PeerId,
    response: &[u8],
) -> bool {
    expected == actual
        && Frame::decode(response, &config.context, config.max_frame)
            .is_ok_and(|frame| frame.request_id == correlation)
}

type Pending = HashMap<
    request_response::OutboundRequestId,
    (
        PeerId,
        [u8; 16],
        oneshot::Sender<Result<AuthenticatedResponse>>,
    ),
>;
type Inbound = HashMap<request_response::InboundRequestId, PeerId>;

fn outbound_failure_code(error: &request_response::OutboundFailure) -> NetworkError {
    match error {
        request_response::OutboundFailure::Io(error)
            if error.kind() == io::ErrorKind::Unsupported =>
        {
            NetworkError::UnsupportedFormat
        }
        request_response::OutboundFailure::Io(error)
            if error.kind() == io::ErrorKind::InvalidData =>
        {
            NetworkError::Frame
        }
        _ => NetworkError::Unavailable,
    }
}

fn has_request_capacity(
    config: &NetworkConfig,
    pending: &Pending,
    inbound: &Inbound,
    peer: PeerId,
) -> bool {
    pending.len().saturating_add(inbound.len()) < config.max_inflight
        && pending
            .values()
            .filter(|(p, _, _)| *p == peer)
            .count()
            .saturating_add(inbound.values().filter(|p| **p == peer).count())
            < config.max_per_peer
}

pub async fn start(key: identity::Keypair, config: NetworkConfig) -> Result<RunningNetwork> {
    start_protocols(key, config, false).await
}
/// Opt in only when the application implements Publish-reference v1 handling.
pub async fn start_with_publish_reference(
    key: identity::Keypair,
    config: NetworkConfig,
) -> Result<RunningNetwork> {
    start_protocols(key, config, true).await
}
async fn start_protocols(
    key: identity::Keypair,
    config: NetworkConfig,
    reference_protocol: bool,
) -> Result<RunningNetwork> {
    let own = key.public().to_peer_id();
    let listen = config
        .peers
        .get(&own)
        .ok_or(NetworkError::Configuration)?
        .clone();
    let bounds = resource_bounds(&config)?;
    let budget = Arc::new(FrameBudget::default());
    let mut allowed = allow_block_list::Behaviour::<allow_block_list::AllowedPeers>::default();
    for peer in config.peers.keys() {
        allowed.allow_peer(*peer);
    }
    let behaviour = Behaviour {
        messages: request_response::Behaviour::with_codec(
            Codec {
                context: config.context,
                max: config.max_frame,
                budget: budget.clone(),
            },
            if reference_protocol {
                vec![
                    (
                        StreamProtocol::new(PUBLISH_REFERENCE_PROTOCOL),
                        ProtocolSupport::Full,
                    ),
                    (StreamProtocol::new(PROTOCOL), ProtocolSupport::Full),
                ]
            } else {
                vec![(StreamProtocol::new(PROTOCOL), ProtocolSupport::Full)]
            },
            request_response::Config::default()
                .with_request_timeout(config.request_timeout)
                .with_max_concurrent_streams(bounds.streams_per_connection),
        ),
        allowed,
        limits: connection_limits::Behaviour::new(
            connection_limits::ConnectionLimits::default()
                .with_max_pending_incoming(Some(bounds.connections))
                .with_max_pending_outgoing(Some(bounds.connections))
                .with_max_established(Some(bounds.connections))
                .with_max_established_per_peer(Some(CONNECTIONS_PER_PEER)),
        ),
    };
    let transport = libp2p::core::transport::timeout::TransportTimeout::new(
        crate::transport(&key).map_err(|_| NetworkError::Configuration)?,
        config.request_timeout,
    )
    .boxed();
    let mut swarm = Swarm::new(
        transport,
        behaviour,
        own,
        libp2p::swarm::Config::with_tokio_executor()
            .with_notify_handler_buffer_size(NonZeroUsize::new(1).expect("one is nonzero"))
            // futures mpsc adds the one sender's guaranteed slot to this zero.
            .with_per_connection_event_buffer_size(0)
            .with_max_negotiating_inbound_streams(bounds.streams_per_connection)
            .with_idle_connection_timeout(Duration::from_secs(60)),
    );
    // Operator routes are authoritative, not libp2p's evictable address cache.
    // Keep exactly one address per roster entry and supply it on each new
    // application request. Do not populate the upstream cache: it would merge
    // obsolete addresses into later dials after an explicit route replacement.
    let mut routes = config.peers.clone();
    swarm
        .listen_on(listen)
        .map_err(|_| NetworkError::Configuration)?;
    let listen_address = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            match swarm.select_next_some().await {
                SwarmEvent::NewListenAddr { address, .. } => return Ok(address),
                SwarmEvent::ListenerError { .. } | SwarmEvent::ListenerClosed { .. } => {
                    return Err(NetworkError::Unavailable);
                }
                _ => {}
            }
        }
    })
    .await
    .map_err(|_| NetworkError::Timeout)??;
    let (commands, mut commands_rx) = mpsc::channel(config.max_inflight);
    let (incoming_tx, incoming) = mpsc::channel(config.max_inflight);
    let config = Arc::new(config);
    let counters = Arc::new(Counters::default());
    let handle = NetworkHandle {
        commands,
        config: config.clone(),
        counters: counters.clone(),
        budget,
    };
    let task_handle = handle.clone();
    let task = tokio::spawn(async move {
        let mut pending = Pending::new();
        // A received request remains charged through application handling and
        // response flushing. Dropping a response channel produces an inbound
        // failure, which releases the same charge. Limits combine directions.
        let mut inbound = Inbound::new();
        let mut sent =
            HashMap::<request_response::InboundRequestId, oneshot::Sender<Result<()>>>::new();
        loop {
            tokio::select! {
                command=commands_rx.recv()=>match command {
                    Some(Command::Request{peer,bytes,result})=>{
                        if peer==own || !has_request_capacity(&config,&pending,&inbound,peer) {
                            counters.rejected.fetch_add(1,Ordering::Relaxed);let _=result.send(Err(NetworkError::Busy));continue;
                        }
                        let Ok(frame)=Frame::decode(&bytes,&config.context,config.max_frame) else {let _=result.send(Err(NetworkError::Frame));continue;};let correlation=frame.request_id;
                        let Some(address)=routes.get(&peer) else {let _=result.send(Err(NetworkError::Peer));continue;};
                        counters.sent.fetch_add(bytes.len() as u64,Ordering::Relaxed);
                        let id=swarm.behaviour_mut().messages.send_request_with_addresses(&peer,bytes,vec![address.clone()]);pending.insert(id,(peer,correlation,result));
                    },
                    Some(Command::Respond{id,channel,bytes,confirmation})=>{
                        if !inbound.contains_key(&id) {if let Some(c)=confirmation{let _=c.send(Err(NetworkError::Unavailable));}continue;}
                        if sent.len()>=config.max_inflight {if let Some(c)=confirmation{let _=c.send(Err(NetworkError::Busy));}continue;}
                        counters.sent.fetch_add(bytes.len() as u64,Ordering::Relaxed);
                        if swarm.behaviour_mut().messages.send_response(channel,bytes).is_ok() {if let Some(c)=confirmation{sent.insert(id,c);}}
                        else {inbound.remove(&id);if let Some(c)=confirmation {let _=c.send(Err(NetworkError::Unavailable));}}
                    },
                    // Serialized with requests. Existing authenticated connections
                    // and already pending dials retain their normal lifecycle.
                    Some(Command::Route{peer,address})=>{if let Some(route)=routes.get_mut(&peer) {*route=address;}},
                    Some(Command::Stop)|None=>break,
                },
                event=swarm.select_next_some()=>match event {
                    SwarmEvent::Behaviour(BehaviourEvent::Messages(request_response::Event::Message{peer,message,..}))=>match message {
                        request_response::Message::Request{request_id,request,channel}=>{
                            counters.received.fetch_add(request.len() as u64,Ordering::Relaxed);
                            if peer==own || !config.peers.contains_key(&peer) || !has_request_capacity(&config,&pending,&inbound,peer) {counters.rejected.fetch_add(1,Ordering::Relaxed);continue;}
                            inbound.insert(request_id,peer);
                            let FrameBytes{bytes,charge,..}=request;
                            if incoming_tx.try_send(Incoming{id:request_id,peer,bytes,_charge:charge,channel,handle:task_handle.clone()}).is_err() {inbound.remove(&request_id);counters.rejected.fetch_add(1,Ordering::Relaxed);}
                        },
                        request_response::Message::Response{request_id,response}=>{
                            counters.received.fetch_add(response.len() as u64,Ordering::Relaxed);
                            if let Some((expected,correlation,result))=pending.remove(&request_id) {
                                let valid=response_matches(&config, expected, correlation, peer, &response);
                                let _=result.send(if valid {Ok(AuthenticatedResponse{publish_reference_v1:response.publish_reference_v1,bytes:response.into_bytes()})}else{Err(NetworkError::Frame)});
                            }
                        }
                    },
                    SwarmEvent::Behaviour(BehaviourEvent::Messages(request_response::Event::OutboundFailure{request_id,error,..}))=>if let Some((_,_,result))=pending.remove(&request_id) {
                        let code=outbound_failure_code(&error);
                        let _=result.send(Err(code));},
                    SwarmEvent::Behaviour(BehaviourEvent::Messages(request_response::Event::InboundFailure{request_id,..}))=>{inbound.remove(&request_id);counters.rejected.fetch_add(1,Ordering::Relaxed);if let Some(c)=sent.remove(&request_id){let _=c.send(Err(NetworkError::Unavailable));}},
                    SwarmEvent::Behaviour(BehaviourEvent::Messages(request_response::Event::ResponseSent{request_id,..}))=>{inbound.remove(&request_id);if let Some(c)=sent.remove(&request_id){let _=c.send(Ok(()));}},
                    _=>{},
                }
            }
            let admitted = pending.len() + inbound.len();
            counters.requests.store(admitted, Ordering::Release);
            counters
                .requests_peak
                .fetch_max(admitted, Ordering::Relaxed);
            let mut peers = HashMap::<PeerId, usize>::new();
            for (peer, _, _) in pending.values() {
                *peers.entry(*peer).or_default() += 1;
            }
            for peer in inbound.values() {
                *peers.entry(*peer).or_default() += 1;
            }
            counters.per_peer_peak.fetch_max(
                peers.values().copied().max().unwrap_or(0),
                Ordering::Relaxed,
            );
        }
        counters.requests.store(0, Ordering::Release);
        for (_, confirmation) in sent {
            let _ = confirmation.send(Err(NetworkError::Unavailable));
        }
        for (_, (_, _, result)) in pending {
            let _ = result.send(Err(NetworkError::Unavailable));
        }
    });
    Ok(RunningNetwork {
        handle,
        incoming,
        listen_address,
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use futures::io::Cursor;
    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        }
    }
    #[test]
    fn compact_ack_transport_correlation_rejects_wrong_peer_request_or_context() {
        let a = identity::Keypair::generate_ed25519().public().to_peer_id();
        let b = identity::Keypair::generate_ed25519().public().to_peer_id();
        let cfg = NetworkConfig {
            context: context(),
            peers: BTreeMap::new(),
            max_frame: 4096,
            max_inflight: 4,
            max_per_peer: 2,
            request_timeout: Duration::from_secs(1),
        };
        let response = encode(&context(), 13, [7; 16], &[1; 36], 4096).unwrap();
        assert!(response_matches(&cfg, a, [7; 16], a, &response));
        assert!(!response_matches(&cfg, a, [7; 16], b, &response));
        assert!(!response_matches(&cfg, a, [8; 16], a, &response));
        let mut wrong = context();
        wrong.network[0] ^= 1;
        assert!(!response_matches(
            &cfg,
            a,
            [7; 16],
            a,
            &encode(&wrong, 13, [7; 16], &[1; 36], 4096).unwrap()
        ));
        wrong = context();
        wrong.config[0] ^= 1;
        assert!(!response_matches(
            &cfg,
            a,
            [7; 16],
            a,
            &encode(&wrong, 13, [7; 16], &[1; 36], 4096).unwrap()
        ));
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn compact_ack_actual_response_dispatch_rejects_wrong_request_id() {
        let a = identity::Keypair::generate_ed25519();
        let b = identity::Keypair::generate_ed25519();
        let ai = a.public().to_peer_id();
        let bi = b.public().to_peer_id();
        let empty: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let cfg = NetworkConfig {
            context: context(),
            peers: BTreeMap::from([(ai, empty.clone()), (bi, empty)]),
            max_frame: 4096,
            max_inflight: 4,
            max_per_peer: 2,
            request_timeout: Duration::from_secs(1),
        };
        let left = start(a, cfg.clone()).await.unwrap();
        let mut right = start(b, cfg).await.unwrap();
        left.handle
            .set_route(bi, right.listen_address.clone())
            .unwrap();
        let handle = left.handle.clone();
        let pending = tokio::spawn(async move {
            handle
                .request(bi, encode(&context(), 5, [7; 16], &[1; 40], 4096).unwrap())
                .await
        });
        let mut request = tokio::time::timeout(Duration::from_secs(3), right.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        // Test-only adversary changes the response correlation, preserving a
        // valid frame and its authenticated Noise identity and response channel.
        request.bytes[71] ^= 1;
        request.respond_confirmed(13, &[1; 36]).await.unwrap();
        assert_eq!(pending.await.unwrap(), Err(NetworkError::Frame));
        right.shutdown().await;
        left.shutdown().await;
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn publish_reference_protocol_negotiation_and_current_stream_legacy_fallback() {
        for supports in [false, true] {
            let a = identity::Keypair::generate_ed25519();
            let b = identity::Keypair::generate_ed25519();
            let ai = a.public().to_peer_id();
            let bi = b.public().to_peer_id();
            let empty: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
            let cfg = NetworkConfig {
                context: context(),
                peers: BTreeMap::from([(ai, empty.clone()), (bi, empty)]),
                max_frame: 4096,
                max_inflight: 4,
                max_per_peer: 2,
                request_timeout: Duration::from_secs(1),
            };
            let left = start_with_publish_reference(a, cfg.clone()).await.unwrap();
            let mut right = start_protocols(b, cfg, supports).await.unwrap();
            left.handle
                .set_route(bi, right.listen_address.clone())
                .unwrap();
            let handle = left.handle.clone();
            let pending = tokio::spawn(async move {
                handle
                    .request_with_support(
                        bi,
                        encode(&context(), 1, [7; 16], b"unchanged reserve", 4096).unwrap(),
                    )
                    .await
            });
            let request = right.incoming.recv().await.unwrap();
            request
                .respond_confirmed(2, b"unchanged vote")
                .await
                .unwrap();
            let response = pending.await.unwrap().unwrap();
            assert_eq!(response.publish_reference_v1, supports);
            let handle = left.handle.clone();
            let required = tokio::spawn(async move {
                handle
                    .request_with_requirement(
                        bi,
                        encode(&context(), 3, [8; 16], b"reference body", 4096).unwrap(),
                        true,
                    )
                    .await
            });
            if supports {
                let request = right.incoming.recv().await.unwrap();
                request.respond_confirmed(4, b"publish vote").await.unwrap();
                assert!(required.await.unwrap().unwrap().publish_reference_v1);
            } else {
                assert_eq!(
                    required.await.unwrap(),
                    Err(NetworkError::UnsupportedFormat)
                );
                assert!(
                    tokio::time::timeout(Duration::from_millis(100), right.incoming.recv())
                        .await
                        .is_err()
                );
                // The next existing application attempt can send complete
                // Publish directly, without any implicit transport retry.
                let handle = left.handle.clone();
                let complete = tokio::spawn(async move {
                    handle
                        .request(
                            bi,
                            encode(
                                &context(),
                                3,
                                [9; 16],
                                b"full exact payment and same RC",
                                4096,
                            )
                            .unwrap(),
                        )
                        .await
                });
                let request = right.incoming.recv().await.unwrap();
                assert_eq!(
                    Frame::decode(&request.bytes, &context(), 4096)
                        .unwrap()
                        .body,
                    b"full exact payment and same RC"
                );
                request.respond_confirmed(4, b"publish vote").await.unwrap();
                complete.await.unwrap().unwrap();
            }
            right.shutdown().await;
            left.shutdown().await;
        }
    }

    #[tokio::test]
    async fn publish_reference_malformed_response_is_distinct_from_transient() {
        use request_response::Codec as _;
        let mut codec = Codec {
            context: context(),
            max: 4096,
            budget: Arc::new(FrameBudget::default()),
        };
        let mut wrong = context();
        wrong.config[0] ^= 1;
        let raw = encode(&wrong, 14, [7; 16], &[1, 0, 2, 18, 0], 4096).unwrap();
        let error = codec
            .read_response(
                &StreamProtocol::new(PUBLISH_REFERENCE_PROTOCOL),
                &mut Cursor::new(raw),
            )
            .await
            .unwrap_err();
        assert_eq!(error.kind(), io::ErrorKind::InvalidData);
        assert_eq!(
            outbound_failure_code(&request_response::OutboundFailure::Io(error)),
            NetworkError::Frame
        );
        assert_eq!(
            outbound_failure_code(&request_response::OutboundFailure::Io(
                io::ErrorKind::Unsupported.into()
            )),
            NetworkError::UnsupportedFormat
        );
        assert_eq!(
            outbound_failure_code(&request_response::OutboundFailure::Timeout),
            NetworkError::Unavailable
        );
    }

    #[test]
    fn recovery_frames_preserve_bound_context_and_type() {
        let context = context();
        for kind in [11, 12] {
            let body = [0u8; 17];
            let raw = encode(&context, kind, [4; 16], &body, 100).unwrap();
            let decoded = Frame::decode(&raw, &context, 100).unwrap();
            assert_eq!(decoded.message_type, kind);
            assert_eq!(decoded.body, body);
            assert!(encode(&context, kind, [4; 16], &body, 99).is_err());
            let mut wrong = context;
            wrong.config[0] ^= 1;
            assert!(Frame::decode(&raw, &wrong, 100).is_err());
        }
        assert!(encode(&context, 13, [4; 16], &[], 100).is_ok());
        assert!(encode(&context, 14, [4; 16], &[], 100).is_ok());
        assert!(encode(&context, 15, [4; 16], &[], 100).is_ok());
        assert!(encode(&context, 16, [4; 16], &[], 100).is_ok());
        assert!(encode(&context, 17, [4; 16], &[], 100).is_err());
        assert!(encode(&context, 0, [4; 16], &[], 100).is_err());
    }
    #[test]
    fn admission_budget_high_water_survives_release_and_refusal() {
        let budget = Arc::new(FrameBudget::default());
        let first = budget.acquire(MAX_QUEUED_BYTES).unwrap();
        assert_eq!(budget.used.load(Ordering::Acquire), MAX_QUEUED_BYTES);
        assert!(matches!(budget.acquire(1), Err(NetworkError::Busy)));
        assert_eq!(budget.refused.load(Ordering::Relaxed), 1);
        drop(first);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        assert_eq!(budget.peak.load(Ordering::Relaxed), MAX_QUEUED_BYTES);
        let second = budget.acquire(8).unwrap();
        drop(second);
        assert_eq!(budget.peak.load(Ordering::Relaxed), MAX_QUEUED_BYTES);
    }

    #[tokio::test]
    async fn truncated_codec_releases_reader_and_bytes_but_retains_peaks() {
        let budget = Arc::new(FrameBudget::default());
        let codec = Codec {
            context: context(),
            max: 65536,
            budget: budget.clone(),
        };
        let mut stream = Cursor::new(83u32.to_le_bytes().to_vec());
        assert!(codec.read(&mut stream).await.is_err());
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        assert_eq!(budget.readers.load(Ordering::Acquire), 0);
        assert_eq!(budget.peak.load(Ordering::Relaxed), 87);
        assert_eq!(budget.readers_peak.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn cancellation_releases_read_gauge_without_erasing_high_water() {
        let budget = Arc::new(FrameBudget::default());
        let first = ReadCharge::new(&budget);
        let second = ReadCharge::new(&budget);
        assert_eq!(budget.readers.load(Ordering::Acquire), 2);
        drop(first);
        drop(second);
        assert_eq!(budget.readers.load(Ordering::Acquire), 0);
        assert_eq!(budget.readers_peak.load(Ordering::Relaxed), 2);
    }

    #[test]
    fn resource_configuration_accounts_for_combined_frame_storage() {
        let peers = (0..4)
            .map(|_| {
                (
                    identity::Keypair::generate_ed25519().public().to_peer_id(),
                    "/ip4/127.0.0.1/tcp/0".parse().unwrap(),
                )
            })
            .collect();
        let mut config = NetworkConfig {
            context: context(),
            peers,
            max_frame: 65_536,
            max_inflight: 32,
            max_per_peer: 4,
            request_timeout: Duration::from_secs(2),
        };
        let bounds = resource_bounds(&config).unwrap();
        assert_eq!(bounds.connections, 8);
        assert_eq!(bounds.streams_per_connection, 2);
        for (global, per_peer) in [
            (1, 1),
            (4, 1),
            (16, 3),
            (32, 4),
            (64, 64),
            (256, 256),
            (1024, 1024),
        ] {
            config.max_inflight = global;
            config.max_per_peer = per_peer;
            let bounds = resource_bounds(&config).unwrap();
            assert!(bounds.connections as usize * bounds.streams_per_connection <= global);
        }
        // Previously accepted because only one M*F queue was checked, despite
        // retaining several such queues and per-connection codec workers.
        config.max_inflight = 1024;
        config.max_per_peer = 1024;
        config.max_frame = 256 * 1024;
        assert!(matches!(
            resource_bounds(&config),
            Err(NetworkError::Configuration)
        ));
        config.max_inflight = usize::MAX;
        assert!(matches!(
            resource_bounds(&config),
            Err(NetworkError::Configuration)
        ));
    }
    #[tokio::test]
    async fn frame_budget_follows_codec_and_allocation_ownership() {
        let budget = Arc::new(FrameBudget::default());
        let occupied = budget.acquire(MAX_QUEUED_BYTES - 128).unwrap();
        let codec = Codec {
            context: context(),
            max: 4096,
            budget: budget.clone(),
        };
        let packet = encode(&context(), 8, [7; 16], &[8; 32], 4096).unwrap();
        let retained = codec.read(&mut Cursor::new(&packet)).await.unwrap();
        assert_eq!(budget.used.load(Ordering::Acquire), MAX_QUEUED_BYTES - 9);
        // Capacity, not length, matters for caller-provided owned buffers.
        assert!(matches!(
            FrameBytes::new(Vec::with_capacity(10), &budget),
            Err(NetworkError::Busy)
        ));
        assert!(codec.read(&mut Cursor::new(&packet)).await.is_err());
        assert_eq!(budget.used.load(Ordering::Acquire), MAX_QUEUED_BYTES - 9);
        drop(retained);
        drop(occupied);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
        let returned = codec
            .read(&mut Cursor::new(&packet))
            .await
            .unwrap()
            .into_bytes();
        assert_eq!(returned, packet);
        assert_eq!(budget.used.load(Ordering::Acquire), 0);
    }
    #[tokio::test]
    async fn bounded_codec_rejects_prefix_trailing_context_and_truncation() {
        let c = Codec {
            context: context(),
            max: 4096,
            budget: Arc::new(FrameBudget::default()),
        };
        assert!(
            c.read(&mut Cursor::new(u32::MAX.to_le_bytes()))
                .await
                .is_err()
        );
        let packet = encode(&context(), 8, [7; 16], &[8; 32], 4096).unwrap();
        assert_eq!(
            c.read(&mut Cursor::new(packet.clone()))
                .await
                .unwrap()
                .into_bytes(),
            packet
        );
        for n in [0, 3, 4, 86, packet.len() - 1] {
            assert!(c.read(&mut Cursor::new(&packet[..n])).await.is_err());
        }
        let mut b = packet.clone();
        b.push(1);
        assert!(c.read(&mut Cursor::new(b)).await.is_err());
        let mut b = packet;
        b[7] ^= 1;
        assert!(c.read(&mut Cursor::new(b)).await.is_err());
        assert_eq!(c.budget.used.load(Ordering::Acquire), 0);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_fixed_peer_request_response_bounds_and_nonmember_rejection() {
        let a = identity::Keypair::generate_ed25519();
        let b = identity::Keypair::generate_ed25519();
        let c = identity::Keypair::generate_ed25519();
        let ai = a.public().to_peer_id();
        let bi = b.public().to_peer_id();
        let ci = c.public().to_peer_id();
        let empty: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let cfg = NetworkConfig {
            context: context(),
            peers: BTreeMap::from([(ai, empty.clone()), (bi, empty.clone())]),
            max_frame: 4096,
            max_inflight: 4,
            max_per_peer: 1,
            request_timeout: Duration::from_secs(2),
        };
        let mut left = start(a, cfg.clone()).await.unwrap();
        let mut right = start(b, cfg.clone()).await.unwrap();
        left.handle
            .set_route(bi, right.listen_address.clone())
            .unwrap();
        right
            .handle
            .set_route(ai, left.listen_address.clone())
            .unwrap();
        let handle = left.handle.clone();
        let packet = encode(&context(), 8, [4; 16], &[5; 32], 4096).unwrap();
        let first = tokio::spawn(async move { handle.request(bi, packet).await });
        let incoming = tokio::time::timeout(Duration::from_secs(3), right.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(incoming.peer, ai);
        assert_eq!(
            left.handle
                .request(bi, encode(&context(), 8, [6; 16], &[5; 32], 4096).unwrap())
                .await
                .unwrap_err(),
            NetworkError::Busy
        );
        // An inbound request also occupies the shared per-peer quota. A
        // simultaneous legitimate reverse request receives backpressure.
        assert_eq!(
            right
                .handle
                .request(ai, encode(&context(), 8, [6; 16], &[5; 32], 4096).unwrap())
                .await
                .unwrap_err(),
            NetworkError::Busy
        );
        incoming
            .respond_confirmed(9, &0u16.to_le_bytes())
            .await
            .unwrap();
        let response = first.await.unwrap().unwrap();
        assert_eq!(
            Frame::decode(&response, &context(), 4096)
                .unwrap()
                .request_id,
            [4; 16]
        );
        let handle = right.handle.clone();
        let packet = encode(&context(), 8, [9; 16], &[5; 32], 4096).unwrap();
        let reversed = tokio::spawn(async move { handle.request(ai, packet).await });
        let incoming = tokio::time::timeout(Duration::from_secs(3), left.incoming.recv())
            .await
            .unwrap()
            .unwrap();
        assert_eq!(incoming.peer, bi);
        incoming
            .respond_confirmed(9, &0u16.to_le_bytes())
            .await
            .unwrap();
        assert_eq!(
            Frame::decode(&reversed.await.unwrap().unwrap(), &context(), 4096)
                .unwrap()
                .request_id,
            [9; 16]
        );
        assert!(
            left.handle
                .request(ci, encode(&context(), 8, [4; 16], &[], 4096).unwrap())
                .await
                .is_err()
        );
        let mut outsider_cfg = cfg;
        outsider_cfg.peers = BTreeMap::from([(ai, left.listen_address.clone()), (ci, empty)]);
        let outsider = start(c, outsider_cfg).await.unwrap();
        assert!(
            outsider
                .handle
                .request(ai, encode(&context(), 8, [4; 16], &[], 4096).unwrap())
                .await
                .is_err()
        );
        assert!(
            tokio::time::timeout(Duration::from_millis(50), right.incoming.recv())
                .await
                .is_err()
        );
        assert!(left.handle.counters().bytes_sent > 0);
        outsider.shutdown().await;
        right.shutdown().await;
        left.shutdown().await;
    }
}
