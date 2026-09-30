//! Controlled real Noise/Yamux fixed-peer transport faults.
//!
//! The receiver below is a test responder, not a node signer or checkpoint
//! coordinator. Artifact/certificate validation remains separately required.
use cec_core::wire::{Context, Frame};
use cec_network::fixed::{self, NetworkConfig, NetworkError};
use futures::FutureExt;
use libp2p::{Multiaddr, identity};
use std::{collections::BTreeMap, time::Duration};

fn context() -> Context {
    Context {
        network: [0x41; 32],
        config: [0x42; 32],
        profile: [0x43; 32],
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn interrupted_fetch_nonvalidator_refusal_and_exact_request_retry() {
    let a = identity::Keypair::generate_ed25519();
    let b = identity::Keypair::generate_ed25519();
    let outsider = identity::Keypair::generate_ed25519();
    let ai = a.public().to_peer_id();
    let bi = b.public().to_peer_id();
    let ci = outsider.public().to_peer_id();
    let empty: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
    let cfg = NetworkConfig {
        context: context(),
        peers: BTreeMap::from([(ai, empty.clone()), (bi, empty.clone())]),
        max_frame: 4096,
        max_inflight: 4,
        max_per_peer: 1,
        request_timeout: Duration::from_millis(750),
    };
    let (mut left_net, mut right_net, mut recovered_net, mut intruder_net) =
        (None, None, None, None);
    let (mut first_task, mut retry_task) = (None, None);
    let outcome = std::panic::AssertUnwindSafe(async {
        left_net = Some(fixed::start(a, cfg.clone()).await.expect("LEFT_TRANSPORT"));
        right_net = Some(
            fixed::start(b.clone(), cfg.clone())
                .await
                .expect("RIGHT_TRANSPORT"),
        );
        let left = left_net.as_mut().unwrap();
        let right = right_net.as_mut().unwrap();
        left.handle
            .set_route(bi, right.listen_address.clone())
            .expect("LEFT_ROUTE");
        right
            .handle
            .set_route(ai, left.listen_address.clone())
            .expect("RIGHT_ROUTE");
        // Type6 is the ordinary artifact-fetch message. Its exact opaque identifier
        // stays constant across interruption and retry; a partial response cannot
        // escape request() as a successful authenticated frame.
        let mut body = vec![0x44; 32];
        body.push(4);
        let packet = fixed::encode(&context(), 6, [0x45; 16], &body, 4096).expect("FETCH_FRAME");
        let first_handle = left.handle.clone();
        let first_packet = packet.clone();
        first_task = Some(tokio::spawn(async move {
            first_handle.request(bi, first_packet).await
        }));
        let incoming = tokio::time::timeout(Duration::from_secs(3), right.incoming.recv())
            .await
            .expect("FETCH_ARRIVAL")
            .expect("FETCH_PRESENT");
        assert_eq!(incoming.peer, ai);
        let request =
            Frame::decode(&incoming.bytes, &context(), 4096).expect("AUTHENTICATED_FETCH");
        assert_eq!(request.message_type, 6);
        assert_eq!(request.body, body);
        // Disappear while holding the response channel, exactly before response.
        right_net.take().unwrap().shutdown().await;
        drop(incoming);
        let result = tokio::time::timeout(Duration::from_secs(3), first_task.as_mut().unwrap())
            .await
            .expect("FETCH_INTERRUPTION_DEADLINE")
            .expect("FETCH_TASK");
        first_task.take();
        assert!(matches!(
            result,
            Err(NetworkError::Unavailable | NetworkError::Timeout)
        ));
        recovered_net = Some(
            fixed::start(b, cfg.clone())
                .await
                .expect("RECOVERED_TRANSPORT"),
        );
        let recovered = recovered_net.as_mut().unwrap();
        left.handle
            .set_route(bi, recovered.listen_address.clone())
            .expect("UPDATED_ROUTE");
        recovered
            .handle
            .set_route(ai, left.listen_address.clone())
            .expect("RECOVERED_ROUTE");
        // A complete fresh request succeeds after reconnection; no earlier response
        // is accepted as a cached artifact or changes request identity.
        let retry_handle = left.handle.clone();
        let retry_packet = packet.clone();
        retry_task = Some(tokio::spawn(async move {
            retry_handle.request(bi, retry_packet).await
        }));
        let incoming = tokio::time::timeout(Duration::from_secs(3), recovered.incoming.recv())
            .await
            .expect("RETRY_ARRIVAL")
            .expect("RETRY_PRESENT");
        assert_eq!(incoming.bytes.as_slice(), packet.as_slice());
        incoming
            .respond_confirmed(7, &[0, 0, 0, 0, 0, 0])
            .await
            .expect("COMPLETE_RESPONSE");
        let response = tokio::time::timeout(Duration::from_secs(3), retry_task.as_mut().unwrap())
            .await
            .expect("RETRY_DEADLINE")
            .expect("RETRY_TASK")
            .expect("RETRY_SUCCESS");
        retry_task.take();
        let decoded = Frame::decode(&response, &context(), 4096).expect("COMPLETE_RESPONSE_FRAME");
        assert_eq!(decoded.request_id, [0x45; 16]);
        assert_eq!(decoded.message_type, 7);
        let mut outsider_cfg = cfg;
        outsider_cfg.peers = BTreeMap::from([(ai, left.listen_address.clone()), (ci, empty)]);
        intruder_net = Some(
            fixed::start(outsider, outsider_cfg)
                .await
                .expect("OUTSIDER_TRANSPORT"),
        );
        let intruder = intruder_net.as_ref().unwrap();
        let result = tokio::time::timeout(
            Duration::from_secs(3),
            intruder.handle.request(
                ai,
                fixed::encode(&context(), 6, [0x46; 16], &body, 4096).expect("OUTSIDER_FETCH"),
            ),
        )
        .await
        .expect("OUTSIDER_DEADLINE");
        assert!(result.is_err());
        assert!(
            tokio::time::timeout(Duration::from_millis(150), left.incoming.recv())
                .await
                .is_err()
        );
    })
    .catch_unwind()
    .await;
    // Reap all test-owned request tasks and terminate every swarm even when
    // an assertion fails. The original assertion is propagated after cleanup.
    for task in [first_task, retry_task].into_iter().flatten() {
        task.abort();
        let _ = task.await;
    }
    for network in [intruder_net, recovered_net, right_net, left_net]
        .into_iter()
        .flatten()
    {
        network.shutdown().await;
    }
    if let Err(error) = outcome {
        std::panic::resume_unwind(error);
    }
    println!(
        "A4_CONTROLLED_TRANSPORT_PASS interrupted_fetch=1 identical_retry=1 authenticated_nonvalidator_refused=1 native_engine=NOT_RUN receipt_validation=SEPARATE_EVIDENCE_REQUIRED"
    );
}
