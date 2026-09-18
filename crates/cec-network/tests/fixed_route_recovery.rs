//! Bounded real TCP/Noise/Yamux route recovery, no monetary verifier or runtime secrets.
//! Public context/frame conventions follow namespace_peer_dial.rs at
//! 5dc23291531fd4a0c96456a29b6dcbfd4430dbcd; no collision/proxy fixture is copied.
use cec_core::wire::{Context, Frame};
use cec_network::fixed::{self, NetworkConfig, NetworkError, RunningNetwork};
use libp2p::{Multiaddr, PeerId, identity};
use std::{collections::BTreeMap, net::TcpListener, time::Duration};

const DEADLINE: Duration = Duration::from_secs(8);
const QUIET: Duration = Duration::from_millis(150);

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn address(port: u16) -> Multiaddr {
    format!("/ip4/127.0.0.1/tcp/{port}").parse().unwrap()
}
fn port(address: &Multiaddr) -> u16 {
    match address.iter().nth(1).unwrap() {
        libp2p::multiaddr::Protocol::Tcp(port) => port,
        _ => panic!("fixture TCP address required"),
    }
}
fn config(peers: BTreeMap<PeerId, Multiaddr>) -> NetworkConfig {
    NetworkConfig {
        context: context(),
        peers,
        max_frame: 4096,
        max_inflight: 4,
        max_per_peer: 1,
        request_timeout: Duration::from_millis(500),
    }
}
fn packet(id: u8) -> Vec<u8> {
    fixed::encode(&context(), 8, [id; 16], &[5; 32], 4096).unwrap()
}
struct Fixture {
    left: RunningNetwork,
    right_key: identity::Keypair,
    own: PeerId,
    peer: PeerId,
    route: Multiaddr,
}
impl Fixture {
    async fn new() -> Self {
        let left_key = identity::Keypair::generate_ed25519();
        let right_key = identity::Keypair::generate_ed25519();
        let own = left_key.public().to_peer_id();
        let peer = right_key.public().to_peer_id();
        // Reserve the future endpoint while choosing the sender's distinct port.
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let route = address(reserved.local_addr().unwrap().port());
        let left = fixed::start(
            left_key,
            config(BTreeMap::from([(own, address(0)), (peer, route.clone())])),
        )
        .await
        .unwrap();
        drop(reserved); // Real connection refusal until start_right below.
        Self {
            left,
            right_key,
            own,
            peer,
            route,
        }
    }
    async fn start_right(&self, route: Multiaddr) -> RunningNetwork {
        fixed::start(
            self.right_key.clone(),
            config(BTreeMap::from([
                (self.own, self.left.listen_address.clone()),
                (self.peer, route),
            ])),
        )
        .await
        .unwrap()
    }
    async fn unavailable(&self, id: u8) {
        let result =
            tokio::time::timeout(DEADLINE, self.left.handle.request(self.peer, packet(id)))
                .await
                .unwrap();
        assert_eq!(result, Err(NetworkError::Unavailable));
    }
    async fn exchange(&self, right: &mut RunningNetwork, id: u8) -> Result<Vec<u8>, NetworkError> {
        let request = self.left.handle.request(self.peer, packet(id));
        tokio::pin!(request);
        tokio::time::timeout(DEADLINE, async {
            tokio::select! {
                result = &mut request => result,
                received = right.incoming.recv() => {
                    let received = received.unwrap();
                    assert_eq!(received.peer, self.own);
                    assert_eq!(received.bytes, packet(id));
                    received.respond_confirmed(9, &0u16.to_le_bytes()).await.unwrap();
                    let result = request.await;
                    if let Ok(response) = &result {
                        let frame = Frame::decode(response, &context(), 4096).unwrap();
                        assert_eq!(frame.request_id, [id; 16]);
                        assert_eq!(response, &fixed::encode(&context(), 9, [id; 16], &0u16.to_le_bytes(), 4096).unwrap());
                    }
                    result
                }
            }
        }).await.unwrap()
    }
    async fn quiet(&self, right: &mut RunningNetwork) {
        let sent = self.left.handle.counters().bytes_sent;
        assert!(
            tokio::time::timeout(QUIET, right.incoming.recv())
                .await
                .is_err()
        );
        assert_eq!(self.left.handle.counters().bytes_sent, sent);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_then_original_endpoint_recovers_without_set_route() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::new().await;
        fixture.unavailable(1).await;
        tokio::time::sleep(QUIET).await;
        fixture.unavailable(2).await;
        let mut right = fixture.start_right(fixture.route.clone()).await;
        assert_eq!(right.listen_address, fixture.route);
        fixture.quiet(&mut right).await; // No automatic retransmission of failed requests.
        let result = fixture.exchange(&mut right, 3).await;
        println!(
            "original_endpoint: recovery_ok={} remote_received={}",
            result.is_ok(),
            right.handle.counters().bytes_received
        );
        if result.is_err() {
            // Pre-fix diagnostic only: prove that the exact endpoint and framed
            // exchange work once the evicted cache entry is explicitly restored.
            assert_eq!(result, Err(NetworkError::Unavailable));
            assert_eq!(right.handle.counters().bytes_received, 0);
            fixture
                .left
                .handle
                .set_route(fixture.peer, fixture.route.clone())
                .unwrap();
            assert!(fixture.exchange(&mut right, 4).await.is_ok());
            println!("explicit_reinsert_control: authenticated exchange PASS");
        }
        fixture.quiet(&mut right).await;
        right.shutdown().await;
        fixture.left.shutdown().await;
        assert!(
            result.is_ok(),
            "configured endpoint became reachable but application reattempt failed: {result:?}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_update_after_failure_uses_latest_route_and_retains_it() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::new().await;
        fixture.unavailable(1).await;
        // Update away from the failed old endpoint to a second absent endpoint.
        // Hold the old port while selecting the replacement so the OS cannot
        // legitimately reselect it and make this a same-address test.
        let original = TcpListener::bind(("127.0.0.1", port(&fixture.route))).unwrap();
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let replacement = address(reserved.local_addr().unwrap().port());
        assert_ne!(replacement, fixture.route);
        drop(reserved);
        drop(original);
        fixture
            .left
            .handle
            .set_route(fixture.peer, replacement.clone())
            .unwrap();
        fixture.unavailable(2).await;
        let mut right = fixture.start_right(replacement.clone()).await;
        assert_eq!(right.listen_address, replacement);
        // No second route update: failure must not discard the replacement.
        let result = fixture.exchange(&mut right, 3).await;
        println!("updated_endpoint: recovery_ok={}", result.is_ok());
        right.shutdown().await;
        fixture.left.shutdown().await;
        assert!(
            result.is_ok(),
            "latest configured route must survive its own transient failure: {result:?}"
        );
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn explicit_update_does_not_fall_back_to_stale_cached_endpoint() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::new().await;
        let mut right = fixture.start_right(fixture.route.clone()).await;
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let unavailable = address(reserved.local_addr().unwrap().port());
        drop(reserved);
        // No prior established connection. Old route remains reachable, but
        // operator replacement must not retain it as an alternate dial target.
        fixture
            .left
            .handle
            .set_route(fixture.peer, unavailable)
            .unwrap();
        let result = fixture.exchange(&mut right, 1).await;
        let received = right.handle.counters().bytes_received;
        println!(
            "stale_cached_endpoint: success_via_old={} remote_received={received}",
            result.is_ok()
        );
        right.shutdown().await;
        fixture.left.shutdown().await;
        assert_eq!(
            result,
            Err(NetworkError::Unavailable),
            "obsolete route defeated explicit replacement"
        );
        assert_eq!(received, 0);
    })
    .await
    .unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn unavailable_attempts_remain_bounded_and_route_validation_is_unchanged() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::new().await;
        let foreign = identity::Keypair::generate_ed25519().public().to_peer_id();
        assert_eq!(fixture.left.handle.set_route(foreign, address(1)), Err(NetworkError::Configuration));
        for invalid in ["/ip4/192.0.2.1/tcp/1", "/ip4/127.0.0.1/udp/1", "/ip6/::1/tcp/1/ws", "/memory/1"] {
            assert_eq!(fixture.left.handle.set_route(fixture.peer, invalid.parse().unwrap()), Err(NetworkError::Configuration));
        }
        assert_eq!(fixture.left.handle.request(foreign, packet(1)).await, Err(NetworkError::Peer));
        // Preserve the existing self-route acceptance; self requests stay Busy.
        fixture.left.handle.set_route(fixture.own, address(0)).unwrap();
        assert_eq!(fixture.left.handle.request(fixture.own, packet(1)).await, Err(NetworkError::Busy));
        for id in 1..=8 { fixture.unavailable(id).await; }
        assert_eq!(fixture.left.handle.counters().bytes_sent, 8 * packet(1).len() as u64);
        assert_eq!(fixture.left.handle.counters().bytes_received, 0);
        let sent = fixture.left.handle.counters().bytes_sent;
        tokio::time::sleep(QUIET).await;
        assert_eq!(fixture.left.handle.counters().bytes_sent, sent);
        println!("unavailable: 8 bounded application attempts, zero received; validation and self-request rejection PASS");
        fixture.left.shutdown().await;
    }).await.unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn route_updates_preserve_connected_sessions_and_same_endpoint_restart_recovers() {
    tokio::time::timeout(Duration::from_secs(20), async {
        let fixture = Fixture::new().await;
        let mut right = fixture.start_right(fixture.route.clone()).await;
        assert!(fixture.exchange(&mut right, 1).await.is_ok());
        let reserved = TcpListener::bind("127.0.0.1:0").unwrap();
        let unavailable = address(reserved.local_addr().unwrap().port());
        drop(reserved);
        fixture
            .left
            .handle
            .set_route(fixture.peer, unavailable)
            .unwrap();
        // Routing updates do not tear down existing authenticated sessions.
        assert!(fixture.exchange(&mut right, 2).await.is_ok());
        right.shutdown().await;
        fixture.unavailable(3).await;
        let mut right = fixture.start_right(fixture.route.clone()).await;
        // The now-closed old session must not supply an obsolete dial address.
        let result = fixture.exchange(&mut right, 4).await;
        assert_eq!(result, Err(NetworkError::Unavailable));
        fixture
            .left
            .handle
            .set_route(fixture.peer, fixture.route.clone())
            .unwrap();
        assert!(fixture.exchange(&mut right, 5).await.is_ok());
        right.shutdown().await;
        fixture.unavailable(6).await;
        let mut restarted = fixture.start_right(fixture.route.clone()).await;
        // Same ephemeral transport identity, no validator or signing history.
        assert!(fixture.exchange(&mut restarted, 7).await.is_ok());
        fixture.quiet(&mut restarted).await;
        println!(
            "connected route update, closed-session replacement, and same-endpoint restart PASS"
        );
        restarted.shutdown().await;
        fixture.left.shutdown().await;
    })
    .await
    .unwrap();
}
