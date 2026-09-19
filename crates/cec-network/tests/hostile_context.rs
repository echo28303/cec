//! N03 transport boundary: real production TCP/Noise/Yamux, fresh ephemeral keys.
//! No node, proof, wallet, engine, or application-profile acceptance is exercised.
use cec_core::wire::{Context, Frame};
use cec_network::fixed::{self, NetworkConfig, NetworkError, RunningNetwork};
use futures::FutureExt;
use libp2p::{Multiaddr, PeerId, identity};
use std::{collections::BTreeMap, panic::AssertUnwindSafe, time::Duration};
use tokio::time::{Instant, timeout};

const MAX_FRAME: usize = 4096;
const REQUEST: Duration = Duration::from_secs(2);
const STEP: Duration = Duration::from_secs(5);
const CASE: Duration = Duration::from_secs(30);
const QUIET: Duration = Duration::from_millis(150);

#[derive(Clone, Copy, Debug)]
enum Case {
    Network,
    Config,
    Nonmember,
    ProfileOnly,
}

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

fn config(context: Context, peers: BTreeMap<PeerId, Multiaddr>) -> NetworkConfig {
    NetworkConfig {
        context,
        peers,
        max_frame: MAX_FRAME,
        max_inflight: 8,
        max_per_peer: 2,
        request_timeout: REQUEST,
    }
}

fn packet(ctx: &Context, id: u8) -> Vec<u8> {
    fixed::encode(ctx, 8, [id; 16], &[5; 32], MAX_FRAME).unwrap()
}

async fn quiet(receiver: &mut RunningNetwork) {
    assert!(
        timeout(QUIET, receiver.incoming.recv()).await.is_err(),
        "addressed receiver delivered an extra frame or its queue closed"
    );
}

async fn exchange(
    sender: &fixed::NetworkHandle,
    sender_id: PeerId,
    receiver: &mut RunningNetwork,
    receiver_id: PeerId,
    ctx: &Context,
    id: u8,
) {
    let bytes = packet(ctx, id);
    let request = sender.request(receiver_id, bytes.clone());
    tokio::pin!(request);
    timeout(STEP, async {
        let incoming = tokio::select! {
            result = &mut request => panic!("request ended before application delivery: {result:?}"),
            incoming = receiver.incoming.recv() => incoming.expect("receiver stays live"),
        };
        assert_eq!(incoming.peer, sender_id);
        assert_eq!(incoming.bytes, bytes);
        assert_eq!(Frame::decode(&incoming.bytes, &context(), MAX_FRAME).unwrap().request_id, [id; 16]);
        incoming.respond_confirmed(9, &0u16.to_le_bytes()).await.unwrap();
        let response = request.await.unwrap();
        assert_eq!(response, fixed::encode(ctx, 9, [id; 16], &0u16.to_le_bytes(), MAX_FRAME).unwrap());
    }).await.expect("bounded valid exchange");
    quiet(receiver).await;
}

async fn exercise(case: Case, nodes: &mut Vec<RunningNetwork>) {
    let keys: Vec<_> = (0..3)
        .map(|_| identity::Keypair::generate_ed25519())
        .collect();
    let ids: Vec<_> = keys.iter().map(|k| k.public().to_peer_id()).collect();
    assert!(ids[0] != ids[1] && ids[1] != ids[2] && ids[0] != ids[2]);
    let mut receiver_peers = BTreeMap::from([(ids[0], address()), (ids[1], address())]);
    if !matches!(case, Case::Nonmember) {
        receiver_peers.insert(ids[2], address());
    }
    nodes.push(
        fixed::start(keys[0].clone(), config(context(), receiver_peers))
            .await
            .unwrap(),
    );
    let target = nodes[0].listen_address.clone();
    let mut hostile_context = context();
    match case {
        Case::Network => hostile_context.network[0] ^= 1,
        Case::Config => hostile_context.config[0] ^= 1,
        Case::ProfileOnly => hostile_context.profile[0] ^= 1,
        Case::Nonmember => {}
    }
    for (i, ctx) in [(1, context()), (2, hostile_context)] {
        nodes.push(
            fixed::start(
                keys[i].clone(),
                config(
                    ctx,
                    BTreeMap::from([(ids[0], target.clone()), (ids[i], address())]),
                ),
            )
            .await
            .unwrap(),
        );
    }
    let good = nodes[1].handle.clone();
    let hostile = nodes[2].handle.clone();
    let receiver = &mut nodes[0];
    // Same live target succeeds before and after every negative; no closed-port
    // or sender-local validation refusal is credited as a hostile-frame test.
    exchange(&good, ids[1], receiver, ids[0], &context(), 1).await;
    let before = receiver.handle.counters();
    let sender_before = hostile.counters();
    let bytes = packet(&hostile_context, 2);
    assert!(Frame::decode(&bytes, &hostile_context, MAX_FRAME).is_ok());
    if matches!(case, Case::ProfileOnly) {
        // The frame does not encode profile. Equal network/config is admitted
        // here; native/application artifact profile checks are a separate layer.
        assert_eq!(bytes, packet(&context(), 2));
        exchange(&hostile, ids[2], receiver, ids[0], &hostile_context, 2).await;
    } else {
        if !matches!(case, Case::Nonmember) {
            assert!(Frame::decode(&bytes, &context(), MAX_FRAME).is_err());
        }
        let request = hostile.request(ids[0], bytes.clone());
        tokio::pin!(request);
        let result = timeout(STEP, async {
            tokio::select! {
                result = &mut request => result,
                delivered = receiver.incoming.recv() => panic!("hostile frame reached addressed receiver: {}", delivered.is_some()),
            }
        }).await.expect("bounded hostile request completion");
        assert_eq!(result, Err(NetworkError::Unavailable));
        // This is a real queued network attempt, not PEER_NOT_REGISTERED or
        // MALFORMED_FRAME returned by the sender's local preflight.
        assert_eq!(
            hostile.counters().bytes_sent - sender_before.bytes_sent,
            bytes.len() as u64
        );
        assert_eq!(
            hostile.counters().bytes_received,
            sender_before.bytes_received
        );
        quiet(receiver).await;
        assert_eq!(
            receiver.handle.counters().bytes_received,
            before.bytes_received
        );
        assert_eq!(receiver.handle.counters().bytes_sent, before.bytes_sent);
        // libp2p-request-response 0.30.0 does not emit InboundFailure when
        // read_request fails before pending inbound registration. Neither this
        // codec failure nor connection-level allowlist denial is guaranteed to
        // increment rejected. Report the counter without inventing telemetry
        // that distinguishes the remote failure reason.
    }
    exchange(&good, ids[1], receiver, ids[0], &context(), 3).await;
    let after = receiver.handle.counters();
    println!(
        "N03 {case:?}: receiver logical_received={} logical_sent={} rejected_delta={}",
        after.bytes_received,
        after.bytes_sent,
        after.rejected - before.rejected
    );
}

async fn run(case: Case) {
    let started = Instant::now();
    let mut nodes = Vec::new();
    // Keep every successfully started production handle through failures, too.
    // No request task is detached: request futures are borrowed and bounded.
    let outcome = AssertUnwindSafe(timeout(CASE, exercise(case, &mut nodes)))
        .catch_unwind()
        .await;
    let mut shutdown_failures = 0;
    for node in nodes.into_iter().rev() {
        if timeout(STEP, node.shutdown()).await.is_err() {
            shutdown_failures += 1;
        }
    }
    if let Err(panic) = outcome {
        eprintln!("N03 cleanup shutdown_failures={shutdown_failures}");
        std::panic::resume_unwind(panic);
    }
    assert!(outcome.unwrap().is_ok(), "case deadline exceeded");
    assert_eq!(
        shutdown_failures, 0,
        "every retained network task must stop"
    );
    assert!(started.elapsed() <= CASE + STEP * 3);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlisted_wrong_network_is_rejected_before_delivery() {
    run(Case::Network).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn allowlisted_wrong_config_is_rejected_before_delivery() {
    run(Case::Config).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn authenticated_nonmember_cannot_deliver_to_the_addressed_receiver() {
    run(Case::Nonmember).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn profile_only_difference_is_not_a_frame_enforcement_field() {
    run(Case::ProfileOnly).await;
}
