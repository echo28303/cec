//! Fixed named malformed traffic through real authenticated transport.
//! This is the N02 transport seam, not a monetary payment or complete gate.
use cec_core::wire::{Context, Frame};
use cec_network::fixed::{self, NetworkConfig, RunningNetwork};
use futures::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, FutureExt, StreamExt};
use libp2p::{
    Multiaddr, PeerId, StreamProtocol, Swarm, identity,
    request_response::{self, ProtocolSupport},
    swarm::SwarmEvent,
};
use std::{
    collections::{BTreeMap, HashSet},
    io,
    panic::AssertUnwindSafe,
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::time::{sleep, timeout};

const MAX: usize = 4096;
const STEP: Duration = Duration::from_secs(5);
const QUIET: Duration = Duration::from_millis(100);
const OUTSTANDING: usize = 4;

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn address() -> Multiaddr {
    "/ip4/127.0.0.1/tcp/0".parse().unwrap()
}
fn packet(id: u8) -> Vec<u8> {
    fixed::encode(&context(), 8, [id; 16], b"public transport ping", MAX).unwrap()
}
fn config(peers: BTreeMap<PeerId, Multiaddr>) -> NetworkConfig {
    NetworkConfig {
        context: context(),
        peers,
        max_frame: MAX,
        max_inflight: OUTSTANDING,
        max_per_peer: OUTSTANDING,
        request_timeout: Duration::from_secs(1),
    }
}

#[derive(Clone)]
struct RawCodec {
    written: Arc<AtomicUsize>,
}
#[derive(Clone, Debug)]
struct RawRequest {
    bytes: Vec<u8>,
    hold: Duration,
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
        let n = u32::from_le_bytes(prefix) as usize;
        if !(83..=MAX).contains(&n) {
            return Err(io::ErrorKind::InvalidData.into());
        }
        let mut bytes = vec![0; n + 4];
        bytes[..4].copy_from_slice(&prefix);
        io.read_exact(&mut bytes[4..]).await?;
        let mut tail = [0];
        if io.read(&mut tail).await? != 0 {
            return Err(io::ErrorKind::InvalidData.into());
        }
        Frame::decode(&bytes, &context(), MAX).map_err(|_| io::ErrorKind::InvalidData)?;
        Ok(bytes)
    }
    async fn write_request<T: AsyncWrite + Unpin + Send>(
        &mut self,
        _: &StreamProtocol,
        io: &mut T,
        request: RawRequest,
    ) -> io::Result<()> {
        // Test-only sender deliberately bypasses local Frame::decode. The
        // addressed receiver and all of its limits are the production path.
        if request.bytes.len() > MAX + 5 {
            return Err(io::ErrorKind::InvalidInput.into());
        }
        io.write_all(&request.bytes).await?;
        io.flush().await?;
        self.written.fetch_add(1, Ordering::SeqCst);
        sleep(request.hold).await;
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

struct Fixture {
    raw: RawSwarm,
    written: Arc<AtomicUsize>,
    ids: [PeerId; 3],
    target: Multiaddr,
}
impl Fixture {
    async fn new(nodes: &mut Vec<RunningNetwork>) -> Self {
        let keys: Vec<_> = (0..3)
            .map(|_| identity::Keypair::generate_ed25519())
            .collect();
        let ids = std::array::from_fn(|i| keys[i].public().to_peer_id());
        assert_eq!(ids.into_iter().collect::<HashSet<_>>().len(), 3);
        nodes.push(
            fixed::start(
                keys[0].clone(),
                config(ids.into_iter().map(|id| (id, address())).collect()),
            )
            .await
            .unwrap(),
        );
        let target = nodes[0].listen_address.clone();
        nodes.push(
            fixed::start(
                keys[1].clone(),
                config(BTreeMap::from([
                    (ids[0], target.clone()),
                    (ids[1], address()),
                ])),
            )
            .await
            .unwrap(),
        );
        let written = Arc::new(AtomicUsize::new(0));
        let raw = Swarm::new(
            cec_network::transport(&keys[2]).unwrap(),
            request_response::Behaviour::with_codec(
                RawCodec {
                    written: written.clone(),
                },
                [(StreamProtocol::new("/cec/v0/1"), ProtocolSupport::Outbound)],
                request_response::Config::default()
                    .with_request_timeout(Duration::from_millis(1800))
                    .with_max_concurrent_streams(OUTSTANDING),
            ),
            ids[2],
            libp2p::swarm::Config::with_tokio_executor()
                .with_idle_connection_timeout(Duration::from_secs(60)),
        );
        Self {
            raw,
            written,
            ids,
            target,
        }
    }
    fn send(&mut self, bytes: Vec<u8>, hold: Duration) -> request_response::OutboundRequestId {
        self.raw.behaviour_mut().send_request_with_addresses(
            &self.ids[0],
            RawRequest { bytes, hold },
            vec![self.target.clone()],
        )
    }
    async fn raw_exchange(&mut self, receiver: &mut RunningNetwork, serial: u8) {
        let bytes = packet(serial);
        let id = self.send(bytes.clone(), Duration::ZERO);
        let mut delivered = false;
        timeout(STEP, async {
            loop {
                tokio::select! {
                    incoming = receiver.incoming.recv() => {
                        let incoming = incoming.unwrap();
                        assert!(!delivered);
                        assert_eq!(incoming.peer, self.ids[2]);
                        assert_eq!(incoming.bytes, bytes);
                        delivered = true;
                        incoming.respond(9, b"public response").unwrap();
                    }
                    event = self.raw.select_next_some() => match event {
                        SwarmEvent::Behaviour(request_response::Event::Message { peer, message: request_response::Message::Response { request_id, response }, .. }) => {
                            assert_eq!(peer, self.ids[0]); assert_eq!(request_id, id); assert!(delivered);
                            assert_eq!(response, fixed::encode(&context(), 9, [serial;16], b"public response", MAX).unwrap());
                            break;
                        }
                        SwarmEvent::Behaviour(request_response::Event::OutboundFailure { .. }) => panic!("valid raw sender exchange failed"),
                        _ => {}
                    }
                }
            }
        }).await.expect("bounded raw exchange");
    }
    async fn malformed(&mut self, receiver: &mut RunningNetwork, label: &str, bytes: Vec<u8>) {
        assert!(Frame::decode(&bytes, &context(), MAX).is_err());
        let before = receiver.handle.counters();
        let written = self.written.load(Ordering::SeqCst);
        let id = self.send(bytes, Duration::ZERO);
        timeout(STEP, async {
            loop {
                tokio::select! {
                    incoming = receiver.incoming.recv() => panic!("{label}: malformed frame delivered: {}", incoming.is_some()),
                    event = self.raw.select_next_some() => match event {
                        SwarmEvent::Behaviour(request_response::Event::OutboundFailure { request_id, .. }) => { assert_eq!(request_id, id); break; }
                        SwarmEvent::Behaviour(request_response::Event::Message { .. }) => panic!("{label}: malformed frame received a response"),
                        _ => {}
                    }
                }
            }
        }).await.expect("bounded malformed completion");
        assert_eq!(
            self.written.load(Ordering::SeqCst),
            written + 1,
            "{label}: sender must actually write to negotiated stream"
        );
        assert!(timeout(QUIET, receiver.incoming.recv()).await.is_err());
        assert_eq!(
            receiver.handle.counters().bytes_received,
            before.bytes_received
        );
        assert_eq!(receiver.handle.counters().bytes_sent, before.bytes_sent);
        // Upstream suppresses some failures before inbound registration. Do not
        // invent a rejected-counter increment or a physical byte/loss count.
        println!("N02 named-frame {label}: written=1 response=0 application_delivery=0");
    }
}

fn named_cases() -> Vec<(&'static str, Vec<u8>)> {
    let valid = packet(2);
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
    vec![
        ("oversize_prefix", ((MAX + 1) as u32).to_le_bytes().to_vec()),
        ("short_declared_payload", 82u32.to_le_bytes().to_vec()),
        ("u32_max_prefix", u32::MAX.to_le_bytes().to_vec()),
        ("truncated_prefix", vec![1, 0, 0]),
        ("truncated_payload", valid[..20].to_vec()),
        ("trailing_byte", trailing),
        ("unsupported_version", version),
        ("unsupported_type", kind),
        ("wrong_network", network),
        ("wrong_config", config),
    ]
}

async fn honest_exchange(nodes: &mut [RunningNetwork], ids: &[PeerId; 3], serial: u8) {
    let handle = nodes[1].handle.clone();
    let bytes = packet(serial);
    let request = handle.request(ids[0], bytes.clone());
    tokio::pin!(request);
    timeout(STEP, async {
        let incoming = tokio::select! {
            value = nodes[0].incoming.recv() => value.unwrap(),
            _ = &mut request => panic!("honest request ended before delivery"),
        };
        assert_eq!(incoming.peer, ids[1]);
        assert_eq!(incoming.bytes, bytes);
        incoming.respond(9, b"public response").unwrap();
        assert_eq!(
            request.await.unwrap(),
            fixed::encode(&context(), 9, [serial; 16], b"public response", MAX).unwrap()
        );
    })
    .await
    .expect("bounded honest exchange");
}

async fn exercise(nodes: &mut Vec<RunningNetwork>, pressure: bool) {
    let mut f = Fixture::new(nodes).await;
    f.raw_exchange(&mut nodes[0], 1).await;
    if !pressure {
        let cases = named_cases();
        assert_eq!(cases.len(), 10);
        for (label, bytes) in cases {
            f.malformed(&mut nodes[0], label, bytes).await;
        }
        f.raw_exchange(&mut nodes[0], 3).await;
        return;
    }
    honest_exchange(nodes, &f.ids, 4).await;
    let before = f.written.load(Ordering::SeqCst);
    let mut slow = (MAX as u32).to_le_bytes().to_vec();
    slow.push(0);
    let mut pending: HashSet<_> = (0..OUTSTANDING)
        .map(|_| f.send(slow.clone(), Duration::from_millis(2500)))
        .collect();
    assert_eq!(pending.len(), OUTSTANDING);
    timeout(STEP, async {
        while f.written.load(Ordering::SeqCst) == before {
            tokio::select! {
                event = f.raw.select_next_some() => if let SwarmEvent::Behaviour(request_response::Event::OutboundFailure { request_id, .. }) = event {
                    // Simultaneous offers may be refused at the receiver's
                    // stream bound before another offer begins its codec write.
                    // Retain every early terminal; never retry or drop offers.
                    assert!(pending.remove(&request_id));
                    assert!(!pending.is_empty(), "all offers ended before any held-prefix stream was observed");
                },
                _ = sleep(Duration::from_millis(10)) => {}
            }
        }
    }).await.expect("at least one live held-prefix stream");
    let good = nodes[1].handle.clone();
    let request = good.request(f.ids[0], packet(5));
    tokio::pin!(request);
    let mut honest_done = false;
    let mut delivered = false;
    timeout(STEP, async {
        while !pending.is_empty() || !honest_done {
            tokio::select! {
                value = &mut request, if !honest_done => {
                    assert!(delivered); assert!(!pending.is_empty(), "honest response must overlap retained hostile requests");
                    assert_eq!(value.unwrap(), fixed::encode(&context(), 9, [5;16], b"public response", MAX).unwrap());
                    honest_done = true;
                }
                incoming = nodes[0].incoming.recv() => {
                    let incoming = incoming.unwrap(); assert!(!delivered);
                    assert_eq!(incoming.peer, f.ids[1]); assert_eq!(incoming.bytes, packet(5));
                    delivered = true; incoming.respond(9, b"public response").unwrap();
                }
                event = f.raw.select_next_some() => match event {
                    SwarmEvent::Behaviour(request_response::Event::OutboundFailure { request_id, .. }) => assert!(pending.remove(&request_id)),
                    SwarmEvent::Behaviour(request_response::Event::Message { .. }) => panic!("partial frame received a response"),
                    _ => {}
                }
            }
        }
    }).await.expect("bounded honest completion and hostile drain");
    assert!(timeout(QUIET, nodes[0].incoming.recv()).await.is_err());
    honest_exchange(nodes, &f.ids, 6).await;
    println!(
        "N02 slow-prefix: offered=4 terminal=4 stream_writes={} honest_during=1 honest_after=1",
        f.written.load(Ordering::SeqCst) - before
    );
}

async fn run(pressure: bool) {
    let mut nodes = Vec::new();
    let outcome = AssertUnwindSafe(timeout(
        Duration::from_secs(40),
        exercise(&mut nodes, pressure),
    ))
    .catch_unwind()
    .await;
    let mut failed = 0;
    for node in nodes.into_iter().rev() {
        if timeout(STEP, node.shutdown()).await.is_err() {
            failed += 1;
        }
    }
    println!("N02 retained production handles: shutdown_failures={failed}");
    if let Err(panic) = outcome {
        std::panic::resume_unwind(panic);
    }
    assert!(outcome.unwrap().is_ok(), "bounded case deadline");
    assert_eq!(failed, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn named_malformed_frames_reach_real_authenticated_receiver_and_never_deliver() {
    run(false).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn finite_slow_prefix_pressure_allows_honest_transport_progress_and_drains() {
    run(true).await;
}
