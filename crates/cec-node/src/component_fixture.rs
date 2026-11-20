//! Feature-gated component composition for genuine caller/writer integration.
//! Readiness is a test observation; writer authority and all invoked handlers
//! remain real. Standalone nodes have stopped transports; the explicit cluster
//! owns four loopback transports until its asynchronous shutdown.
use super::*;
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{certificate::Vote, wire::put_bytes};
use cec_network::fixed;
use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
};

/// Run the production public launch preflight against an already admitted
/// genesis. This opens no writer, private key, service or listener.
pub fn validate_runtime_configuration(
    config: &crate::runtime::Config,
    genesis: &ApplicationGenesis,
) -> Result<()> {
    crate::local_authorization::validate_configuration(config, genesis)
}

/// Test-only construction namespace; it grants no operational launch authority.
pub struct ComponentNode;

impl ComponentNode {
    pub async fn new(
        writer: Arc<DurableWriter>,
        genesis: Arc<ApplicationGenesis>,
        mut transport: Vec<u8>,
        engine: engine::Engine,
        database: PathBuf,
    ) -> Arc<Node> {
        let key = libp2p::identity::Keypair::from_protobuf_encoding(&transport).unwrap();
        transport.fill(0);
        let own_peer = key.public().to_peer_id();
        assert!(
            genesis
                .ledger()
                .descriptor()
                .members()
                .iter()
                .any(|member| member.transport_peer_id == own_peer)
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
                    .map(|member| (member.transport_peer_id, loopback.clone()))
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
        compose_node(writer, genesis, own_peer, handle, engine, database)
    }
}

fn compose_node(
    writer: Arc<DurableWriter>,
    genesis: Arc<ApplicationGenesis>,
    own_peer: libp2p::PeerId,
    handle: fixed::NetworkHandle,
    engine: engine::Engine,
    database: PathBuf,
) -> Arc<Node> {
    Arc::new(Node {
        writer,
        genesis: genesis.clone(),
        descriptor: genesis.ledger().descriptor().clone(),
        context: genesis.ledger().context(),
        own_peer,
        network: handle,
        engine,
        ready: AtomicBool::new(true),
        b06_financial: None,
        awaiting_a8_financial_binding: AtomicBool::new(false),
        workers: Arc::new(Semaphore::new(2)),
        readers: Arc::new(Semaphore::new(1)),
        fee_collectors: Arc::new(Semaphore::new(1)),
        admission: admission::Registry::new(genesis.ledger().descriptor(), 4, 1).unwrap(),
        failures: Mutex::new(BTreeMap::new()),
        metrics: metrics::Metrics::default(),
        metrics_authorization: "Bearer component-unused".into(),
        run_id: "component-fixture".into(),
        provenance: health::provenance().unwrap(),
        #[cfg(feature = "pndr-local-network-candidate")]
        operational_launch: None,
        database,
        minimum_free_disk_bytes: 1,
        anchor_sync: anchor_sync::Shared::new().unwrap(),
        p5_stage: Mutex::new(None),
    })
}

/// Invoke the production serialized peer path and validate the emitted vote.
pub async fn peer_vote(node: &Arc<Node>, payment: &[u8], reserve: Option<&[u8]>) -> Result<Vote> {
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

pub async fn ensure_reservation_admission(node: &Arc<Node>, payment: &[u8]) -> Result<()> {
    collector::ensure_reservation_admission(node, payment).await
}

pub async fn ensure_conditional_admission(
    node: &Arc<Node>,
    target: &[u8],
    payment: &[u8],
    reserve: &[u8],
) -> Result<()> {
    collector::ensure_conditional_admission(node, target, payment, reserve).await
}

pub async fn collect(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    collector::collect(node, payment).await
}

/// Drain exactly one packet accepted by the normal API's bounded admission
/// registry. This mirrors runtime's lease scope; it cannot appoint candidate
/// bytes, permission, a receipt or financial readiness on the caller's behalf.
pub async fn collect_next_admitted(node: Arc<Node>) -> Result<(Id, Result<()>)> {
    let lease = tokio::time::timeout(Duration::from_secs(5), node.next_admitted())
        .await
        .map_err(|_| Code::NotReady)??;
    let tx = lease.checked().id;
    let payment = lease.checked().bytes.to_vec();
    let result = crate::admission::ACTIVE_LEASE
        .scope(lease.clone(), collector::collect(node, payment))
        .await;
    Ok((tx, result))
}

pub async fn await_idle(node: &Arc<Node>) {
    node.admission.idle().await;
}

/// Four genuine fixed-peer loopback transports for the normal conditional
/// collector. This owns no consensus/engine service and synthesizes no votes.
/// Call `shutdown` after joining the caller's API/collector operations.
pub struct ComponentCluster {
    pub nodes: Vec<Arc<Node>>,
    pub listen_addresses: Vec<libp2p::Multiaddr>,
    networks: Vec<fixed::RunningNetwork>,
    stops: Vec<tokio::sync::oneshot::Sender<()>>,
    handlers: Vec<tokio::task::JoinHandle<()>>,
}

impl ComponentCluster {
    pub async fn new(
        writers: Vec<Arc<DurableWriter>>,
        genesis: Arc<ApplicationGenesis>,
        transports: Vec<Vec<u8>>,
        engines: Vec<engine::Engine>,
        databases: Vec<PathBuf>,
    ) -> Self {
        assert_eq!(writers.len(), 4);
        assert_eq!(transports.len(), 4);
        assert_eq!(engines.len(), 4);
        assert_eq!(databases.len(), 4);
        let descriptor = genesis.ledger().descriptor();
        assert_eq!(descriptor.members().len(), 4);
        let keys = transports
            .into_iter()
            .enumerate()
            .map(|(index, mut bytes)| {
                let key = libp2p::identity::Keypair::from_protobuf_encoding(&bytes).unwrap();
                bytes.fill(0);
                assert_eq!(
                    key.public().to_peer_id(),
                    descriptor.members()[index].transport_peer_id
                );
                key
            })
            .collect::<Vec<_>>();
        let loopback: libp2p::Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let mut networks = Vec::new();
        for key in keys {
            networks.push(
                fixed::start(
                    key,
                    fixed::NetworkConfig {
                        context: genesis.ledger().context(),
                        peers: descriptor
                            .members()
                            .iter()
                            .map(|member| (member.transport_peer_id, loopback.clone()))
                            .collect(),
                        max_frame: descriptor.limits().max_frame_bytes,
                        max_inflight: 8,
                        max_per_peer: 4,
                        request_timeout: Duration::from_secs(10),
                    },
                )
                .await
                .unwrap(),
            );
        }
        for network in &networks {
            for (index, remote) in networks.iter().enumerate() {
                network
                    .handle
                    .set_route(
                        descriptor.members()[index].transport_peer_id,
                        remote.listen_address.clone(),
                    )
                    .unwrap();
            }
        }
        let listen_addresses = networks
            .iter()
            .map(|network| network.listen_address.clone())
            .collect();
        let nodes = writers
            .into_iter()
            .zip(engines)
            .zip(databases)
            .enumerate()
            .map(|(index, ((writer, engine), database))| {
                compose_node(
                    writer,
                    genesis.clone(),
                    descriptor.members()[index].transport_peer_id,
                    networks[index].handle.clone(),
                    engine,
                    database,
                )
            })
            .collect::<Vec<_>>();
        let mut stops = Vec::new();
        let mut handlers = Vec::new();
        for (node, network) in nodes.iter().zip(networks.iter_mut()) {
            let (_, empty) = tokio::sync::mpsc::channel(1);
            let mut incoming = std::mem::replace(&mut network.incoming, empty);
            let (stop, mut stopped) = tokio::sync::oneshot::channel();
            stops.push(stop);
            let node = node.clone();
            handlers.push(tokio::spawn(async move {
                loop {
                    let request = tokio::select! {
                        _ = &mut stopped => break,
                        request = incoming.recv() => match request { Some(request) => request, None => break },
                    };
                    let bytes = request.bytes.clone();
                    let worker = node.clone();
                    // Same normal handler, UnknownAnchor hint and final emission
                    // guard as runtime. Work remains bounded by the node pool.
                    let checked = node.blocking(move || {
                        let handled = peer::handle(worker.clone(), &bytes);
                        let hint = if matches!(&handled, Err(Code::UnknownAnchor)) {
                            peer::unknown_anchor_hint(&worker, &bytes)
                        } else { None };
                        Ok((handled, hint))
                    }).await;
                    let result = checked.and_then(|value| node.finish_validation(value));
                    let (mut kind, mut body) = result.unwrap_or_else(|code| (10, (code as u16).to_le_bytes().to_vec()));
                    let emission = peer::validate_response_emission(
                        &node.context, node.descriptor.limits().max_frame_bytes,
                        &request.bytes, kind, &body,
                        |vote| node.writer.validate_signed_vote_emission(vote).map_err(error::store),
                    );
                    if let Err(code) = if node.admission.service.closing() { Err(Code::NotReady) } else { emission } {
                        kind = 10;
                        body = (code as u16).to_le_bytes().to_vec();
                    }
                    // Ordinary Reserve/Publish peer handlers leave delivery to
                    // transport confirmation. Conditional peer15 owns its normal
                    // delivered bookkeeping inside fee_market::vote already.
                    let pending = if matches!(kind, 2 | 4) {
                        Vote::decode(&body).ok().and_then(|vote| node.writer.pending_votes().ok()?.into_iter().find(|pending| pending.vote == vote).map(|pending| pending.id))
                    } else { None };
                    if request.respond_confirmed(kind, &body).await.is_ok()
                        && let Some(id) = pending {
                        let writer = node.writer.clone();
                        let _ = node.blocking(move || writer.mark_delivered(id).map_err(error::store)).await;
                    }
                }
            }));
        }
        Self {
            nodes,
            listen_addresses,
            networks,
            stops,
            handlers,
        }
    }

    /// Stop handlers, join blocking work, and release every owned listener.
    /// The caller retains the original writers and custody for exact reopen.
    pub async fn shutdown(self) -> Result<()> {
        let mut failure = None;
        for node in &self.nodes {
            if let Err(code) = node.admission.close() {
                failure.get_or_insert(code);
            }
            if let Err(code) = node.set_ready(false) {
                failure.get_or_insert(code);
            }
        }
        for stop in self.stops {
            let _ = stop.send(());
        }
        for handler in self.handlers {
            if handler.await.is_err() {
                failure.get_or_insert(Code::SafetyHalt);
            }
        }
        for node in &self.nodes {
            if let Err(code) = crate::work::close_and_drain(&node.workers).await {
                failure.get_or_insert(code);
            }
            node.admission.idle().await;
            node.anchor_sync.close();
        }
        // Always stop all transports, even when an earlier drain reported an
        // error. No early `?` may abandon an owned listener.
        for network in self.networks {
            network.shutdown().await;
        }
        for address in self.listen_addresses {
            let socket = match address.iter().collect::<Vec<_>>().as_slice() {
                [
                    libp2p::multiaddr::Protocol::Ip4(ip),
                    libp2p::multiaddr::Protocol::Tcp(port),
                ] => SocketAddr::from((*ip, *port)),
                _ => {
                    failure.get_or_insert(Code::SafetyHalt);
                    continue;
                }
            };
            if TcpListener::bind(socket).is_err() {
                failure.get_or_insert(Code::SafetyHalt);
            }
        }
        failure.map_or(Ok(()), Err)
    }
}

/// Invoke actual peer15 parsing/serialized signing with its final emission guard.
pub async fn conditional_peer_vote(
    node: &Arc<Node>,
    target: &[u8],
    payment: &[u8],
    reserve: &[u8],
    binding: cec_core::conditional::ConditionalBinding,
) -> Result<Vote> {
    let mut body = Vec::new();
    put_bytes(&mut body, target).map_err(error::core)?;
    put_bytes(&mut body, payment).map_err(error::core)?;
    put_bytes(&mut body, reserve).map_err(error::core)?;
    body.extend(binding.encode().map_err(error::core)?);
    let request = fixed::encode(
        &node.context,
        15,
        [15; 16],
        &body,
        node.descriptor.limits().max_frame_bytes,
    )
    .map_err(error::network)?;
    let request_copy = request.clone();
    let worker = node.clone();
    let (kind, response) = node
        .blocking(move || peer::handle(worker, &request_copy))
        .await?;
    if kind != 16 {
        return Err(Code::Malformed);
    }
    peer::validate_response_emission(
        &node.context,
        node.descriptor.limits().max_frame_bytes,
        &request,
        kind,
        &response,
        |vote| {
            node.writer
                .validate_signed_vote_emission(vote)
                .map_err(error::store)
        },
    )?;
    Vote::decode(&response).map_err(error::core)
}
