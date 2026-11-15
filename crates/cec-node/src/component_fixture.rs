//! Feature-gated component composition for genuine caller/writer integration.
//! Readiness is a test observation; writer authority and all invoked handlers
//! remain real. The fixed transport starts and shuts down before handback.
use super::*;
use cec_abci::genesis::ApplicationGenesis;
use cec_core::{certificate::Vote, wire::put_bytes};
use cec_network::fixed;
use std::{
    net::{SocketAddr, TcpListener},
    path::PathBuf,
};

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

pub async fn collect(node: Arc<Node>, payment: Vec<u8>) -> Result<()> {
    collector::collect(node, payment).await
}

pub async fn await_idle(node: &Arc<Node>) {
    node.admission.idle().await;
}
