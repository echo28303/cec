use super::*;
use cec_network::fixed;

fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
    }
}
fn frame(kind: u8, body: &[u8]) -> Vec<u8> {
    fixed::encode(&context(), kind, [4; 16], body, 65_536).unwrap()
}

#[test]
fn exact_receipt_identity_version_status_and_message_type_are_required() {
    let receipt = b"exact full receipt bytes";
    let valid = frame(ACK_KIND, &ack(receipt));
    assert_eq!(
        verify(&context(), 65_536, &valid, receipt, true),
        Ok(Acknowledgement::Retained)
    );
    assert_eq!(
        verify(&context(), 65_536, &valid, b"another receipt", true),
        Err(Code::Malformed)
    );
    assert_eq!(
        verify(&context(), 65_536, &valid, receipt, false),
        Err(Code::Malformed)
    );
    for index in [0, 2, 4, 35] {
        let mut body = ack(receipt);
        body[index] ^= 0xff;
        assert_eq!(
            verify(&context(), 65_536, &frame(ACK_KIND, &body), receipt, true),
            Err(Code::Malformed)
        );
    }
    let mut body = ack(receipt);
    body.push(0);
    assert_eq!(
        verify(&context(), 65_536, &frame(ACK_KIND, &body), receipt, true),
        Err(Code::Malformed)
    );
    assert_eq!(
        verify(&context(), 65_536, &frame(9, &ack(receipt)), receipt, true),
        Err(Code::Malformed)
    );
    let legacy = frame(9, &peer::response_body(peer::FINAL, receipt).unwrap());
    assert_eq!(
        verify(&context(), 65_536, &legacy, receipt, false),
        Ok(Acknowledgement::Retained)
    );
    assert_eq!(
        verify(&context(), 65_536, &legacy, receipt, true),
        Err(Code::Malformed)
    );
}

#[test]
fn only_explicit_authenticated_rejection_selects_legacy_fallback() {
    let error = frame(10, &(Code::Malformed as u16).to_le_bytes());
    assert_eq!(
        verify(&context(), 65_536, &error, b"receipt", true),
        Ok(Acknowledgement::Unsupported)
    );
    assert_eq!(
        verify(&context(), 65_536, &error, b"receipt", false),
        Err(Code::Malformed)
    );
    let storage = frame(10, &(Code::StorageFailure as u16).to_le_bytes());
    assert_eq!(
        verify(&context(), 65_536, &storage, b"receipt", true),
        Err(Code::StorageFailure)
    );
    assert_eq!(
        verify(&context(), 65_536, &frame(ACK_KIND, &[]), b"receipt", true),
        Err(Code::Malformed)
    );
    let mut wrong = context();
    wrong.config[0] ^= 1;
    assert!(verify(&wrong, 65_536, &error, b"receipt", true).is_err());
}

#[test]
fn versioned_request_and_failed_storage_never_emit_success() {
    let receipt_bytes = b"full receipt";
    assert_eq!(
        receipt(&request(receipt_bytes)).unwrap(),
        Some(receipt_bytes.as_slice())
    );
    assert_eq!(receipt(receipt_bytes).unwrap(), None);
    let mut unsupported = request(receipt_bytes);
    unsupported[MAGIC.len()] = 2;
    assert_eq!(receipt(&unsupported), Err(Code::Malformed));
    assert_eq!(receipt(MAGIC), Err(Code::Malformed));
    for compact in [false, true] {
        assert_eq!(
            retain_then_ack(receipt_bytes, compact, |_| Err(Code::StorageFailure)),
            Err(Code::StorageFailure)
        );
        assert_eq!(
            retain_then_ack(receipt_bytes, compact, |_| Err(Code::NotReady)),
            Err(Code::NotReady)
        );
    }
    // A lost reply does not undo retained bytes. Exact retry returns the same
    // identity and leaves full retrieval available from the retention boundary.
    let mut retained = Vec::new();
    let lost = retain_then_ack(receipt_bytes, true, |r| {
        retained = r.to_vec();
        Ok(())
    })
    .unwrap();
    drop(lost);
    assert_eq!(retained, receipt_bytes);
    let retry = retain_then_ack(receipt_bytes, true, |r| {
        assert_eq!(retained, r);
        Ok(())
    })
    .unwrap();
    assert_eq!(retry, (ACK_KIND, ack(receipt_bytes)));
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn production_relay_transport_negotiation_retries_are_bounded() {
    use libp2p::{Multiaddr, identity};
    use std::{
        collections::{BTreeMap, BTreeSet},
        time::Duration,
    };
    // Fake receiver behavior is confined to this transport component test.
    // Genuine validation/storage is separately exercised by genuine_handler.
    for scenario in [
        "compact",
        "legacy",
        "legacy_busy",
        "lost_reply",
        "busy",
        "wrong_digest",
        "legacy_boundary",
        "compact_boundary",
    ] {
        let a = identity::Keypair::generate_ed25519();
        let b = identity::Keypair::generate_ed25519();
        let ai = a.public().to_peer_id();
        let bi = b.public().to_peer_id();
        let address: Multiaddr = "/ip4/127.0.0.1/tcp/0".parse().unwrap();
        let cfg = fixed::NetworkConfig {
            context: context(),
            peers: BTreeMap::from([(ai, address.clone()), (bi, address)]),
            max_frame: 4096,
            max_inflight: 4,
            max_per_peer: 2,
            request_timeout: Duration::from_millis(200),
        };
        let left = fixed::start(a, cfg.clone()).await.unwrap();
        let mut right = fixed::start(b, cfg).await.unwrap();
        left.handle
            .set_route(bi, right.listen_address.clone())
            .unwrap();
        right
            .handle
            .set_route(ai, left.listen_address.clone())
            .unwrap();
        let count = match scenario {
            "legacy" | "lost_reply" => 2,
            "legacy_busy" | "busy" => 3,
            _ => 1,
        };
        let r = b"transport receipt identity".to_vec();
        let expected = r.clone();
        let (_, empty) = tokio::sync::mpsc::channel(1);
        let mut incoming = std::mem::replace(&mut right.incoming, empty);
        let receiver = tokio::spawn(async move {
            let mut ids = BTreeSet::new();
            for index in 0..count {
                let request = tokio::time::timeout(Duration::from_secs(3), incoming.recv())
                    .await
                    .unwrap()
                    .unwrap();
                assert_eq!(request.peer, ai);
                let frame = Frame::decode(&request.bytes, &context(), 4096).unwrap();
                assert!(ids.insert(frame.request_id));
                assert_eq!(frame.message_type, 5);
                let compact = receipt(frame.body).unwrap();
                assert_eq!(compact.unwrap_or(frame.body), expected);
                if matches!(scenario, "legacy" | "legacy_busy") && index == 0 {
                    assert!(compact.is_some());
                    request
                        .respond_confirmed(10, &(Code::Malformed as u16).to_le_bytes())
                        .await
                        .unwrap();
                } else if scenario == "busy" || (scenario == "legacy_busy" && index == 1) {
                    request
                        .respond_confirmed(10, &(Code::Busy as u16).to_le_bytes())
                        .await
                        .unwrap();
                } else if scenario == "lost_reply" && index == 0 {
                    drop(request);
                } else if scenario == "wrong_digest" {
                    request
                        .respond_confirmed(ACK_KIND, &ack(b"different receipt"))
                        .await
                        .unwrap();
                } else if scenario.starts_with("legacy") {
                    assert!(compact.is_none());
                    request
                        .respond_confirmed(9, &peer::response_body(peer::FINAL, &expected).unwrap())
                        .await
                        .unwrap();
                } else {
                    assert!(compact.is_some());
                    request
                        .respond_confirmed(ACK_KIND, &ack(&expected))
                        .await
                        .unwrap();
                }
            }
        });
        let mut attempts = Vec::new();
        let max = match scenario {
            "legacy_boundary" => 89 + r.len(),
            "compact_boundary" => 94 + r.len(),
            _ => 4096,
        };
        let result = relay(
            &left.handle,
            &context(),
            max,
            bi,
            &r,
            |attempt, _, result| attempts.push((attempt, *result)),
        )
        .await;
        receiver.await.unwrap();
        assert_eq!(attempts.len(), count);
        assert_eq!(
            result,
            match scenario {
                "busy" => Err(Code::Busy),
                "wrong_digest" => Err(Code::Malformed),
                _ => Ok(()),
            }
        );
        assert_eq!(
            attempts.iter().map(|(a, _)| *a).collect::<Vec<_>>(),
            (0..count as u8).collect::<Vec<_>>()
        );
        println!(
            "EFFICIENCY04_RELAY_TRANSPORT scenario={scenario} requests={count} bytes_sent={} bytes_received={} result={result:?}",
            left.handle.counters().bytes_sent,
            left.handle.counters().bytes_received
        );
        right.shutdown().await;
        left.shutdown().await;
    }
}

#[test]
fn exact_encoder_baseline_compact_retry_and_reference_publish_costs() {
    // Encoded-size measurement only: payload lengths are explicitly synthetic.
    // No payment/proof validity or native traffic claim follows from this test.
    for (payment, rc, vote, receipt_len) in [(1000, 348, 212, 1724), (4000, 1000, 212, 6028)] {
        let r = vec![0; receipt_len];
        let old_req = frame(5, &r).len();
        let old_ack = frame(9, &peer::response_body(peer::FINAL, &r).unwrap()).len();
        let new_req = frame(5, &request(&r)).len();
        let new_ack = frame(ACK_KIND, &ack(&r)).len();
        assert_eq!(
            (old_req, old_ack, new_req, new_ack),
            (87 + receipt_len, 93 + receipt_len, 98 + receipt_len, 123)
        );
        let mut publish = Vec::new();
        cec_core::wire::put_bytes(&mut publish, &vec![0; payment]).unwrap();
        cec_core::wire::put_bytes(&mut publish, &vec![0; rc]).unwrap();
        let full_publish = frame(3, &publish).len() + frame(4, &vec![0; vote]).len();
        // Hypothetical reference hit: two 32-byte digests; response unchanged.
        // Missing fallback: explicit error then unchanged full Publish exchange.
        let ref_hit = 87 + 64 + 87 + vote;
        let ref_missing = 87 + 64 + 89 + full_publish;
        println!(
            "EFFICIENCY04_FRAME_BYTES synthetic_payment={payment} synthetic_rc={rc} synthetic_receipt={receipt_len} legacy_request={old_req} legacy_ack={old_ack} compact_request={new_req} compact_ack={new_ack} first_attempt_legacy={} first_attempt_compact={} lost_reply_one_legacy_retry={} lost_reply_one_compact_retry={} full_publish={full_publish} hypothetical_reference_hit={ref_hit} hypothetical_reference_missing_fallback={ref_missing}",
            old_req + old_ack,
            new_req + new_ack,
            2 * (old_req + old_ack),
            2 * (new_req + new_ack)
        );
    }
}

#[test]
#[ignore = "exact hash-bound public E02 fixture directory required; frame sizes only"]
fn exact_encoder_public_legacy_and_pndr_receipt_frames() {
    use cec_core::wire::put_bytes;
    use std::{fs, path::PathBuf};
    let root = PathBuf::from(
        std::env::var_os("CEC_EFFICIENCY_02_FIXTURE_ROOT").expect("public fixture root"),
    );
    assert!(root.is_absolute());
    for profile in ["legacy", "pndr-public"] {
        let directory = root.join(profile);
        let manifest_bytes = fs::read(directory.join("manifest.json")).unwrap();
        let manifest: serde_json::Value = serde_json::from_slice(&manifest_bytes).unwrap();
        assert_eq!(manifest["schema"], "cec-efficiency-02-public-fixture-v1");
        let read = |name: &str| {
            let bytes = fs::read(directory.join(name)).unwrap();
            assert_eq!(
                hex::encode(Sha256::digest(&bytes)),
                manifest["files_sha256"][name]
            );
            bytes
        };
        let entry = read("checkpoint-entry-0.bin");
        let mut reader = Reader::new(&entry, 65_536).unwrap();
        let r = reader.bytes(65_536).unwrap();
        reader.finish().unwrap();
        let mut reader = Reader::new(r, 65_536).unwrap();
        let payment = reader.bytes(65_536).unwrap();
        let rc = reader.bytes(65_536).unwrap();
        let pc = reader.bytes(65_536).unwrap();
        reader.finish().unwrap();
        let mut reserve = Vec::new();
        put_bytes(&mut reserve, payment).unwrap();
        let mut publish = reserve.clone();
        put_bytes(&mut publish, rc).unwrap();
        let vote = vec![0; 101]; // phase1 + tx32 + signer4 + signature64.
        let reserve_req = frame(1, &reserve).len();
        let vote_resp = frame(2, &vote).len();
        let publish_req = frame(3, &publish).len();
        let publish_resp = frame(4, &vote).len();
        let legacy_req = frame(5, r).len();
        let legacy_resp = frame(9, &peer::response_body(peer::FINAL, r).unwrap()).len();
        let compact_req = frame(5, &request(r)).len();
        let compact_resp = frame(ACK_KIND, &ack(r)).len();
        let reference_request = frame(3, &[0; 64]).len();
        let missing_response = frame(10, &(Code::NotFound as u16).to_le_bytes()).len();
        println!(
            "EFFICIENCY04_PUBLIC_FRAME_MEASUREMENT {}",
            serde_json::json!({"profile":profile,"fixture_manifest_sha256":hex::encode(Sha256::digest(manifest_bytes)),"payment":payment.len(),"rc":rc.len(),"pc":pc.len(),"receipt":r.len(),"reserve_request":reserve_req,"reserve_response":vote_resp,"publish_request":publish_req,"publish_response":publish_resp,"legacy_relay_request":legacy_req,"legacy_relay_response":legacy_resp,"compact_relay_request":compact_req,"compact_relay_response":compact_resp,"successful_relay_bytes_saved_per_target":legacy_req+legacy_resp-compact_req-compact_resp,"one_retry_legacy":2*(legacy_req+legacy_resp),"one_retry_compact":2*(compact_req+compact_resp),"hypothetical_reference_hit":reference_request+publish_resp,"hypothetical_reference_missing_fallback":reference_request+missing_response+publish_req+publish_resp,"native_traffic":false})
        );
    }
}

/// Reuses only the fresh native fixture *constructor*. No prior fixture's
/// identities, keys, wallet, receipt or signing history enter this case.
pub(crate) async fn genuine_handler(
    node: std::sync::Arc<crate::Node>,
    payment: &[u8],
) -> std::result::Result<(), &'static str> {
    use cec_core::{
        certificate::{Certificate, Receipt},
        wire::{Phase, put_bytes},
    };
    use cec_store::{ArtifactKind, VoteOutcome};
    let tx = node.payment_id(payment).map_err(|_| "RELAY_TX")?;
    let roster = node.descriptor.roster();
    let take_vote = |outcome| match outcome {
        VoteOutcome::Vote(pending) => pending.vote,
        _ => panic!("RELAY_DURABLE_VOTE_REQUIRED"),
    };
    let reserve = take_vote(node.writer.reserve(payment).map_err(|_| "RELAY_RESERVE")?);
    let rc = Certificate::collect(&node.context, roster, Phase::Reserve, tx, &[reserve])
        .map_err(|_| "RELAY_RC")?;
    let rc_bytes = rc.encode().map_err(|_| "RELAY_RC_BYTES")?;
    let publish = take_vote(
        node.writer
            .publish(payment, &rc_bytes)
            .map_err(|_| "RELAY_PUBLISH")?,
    );
    let vote_bytes = publish.encode();
    let pc = Certificate::collect(&node.context, roster, Phase::Publish, tx, &[publish])
        .map_err(|_| "RELAY_PC")?;
    let r = Receipt::encode(payment, &rc, &pc).map_err(|_| "RELAY_RECEIPT")?;
    assert!(
        node.writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .map_err(|_| "RELAY_BEFORE")?
            .is_empty()
    );
    let call = |kind, body: &[u8]| {
        let raw = fixed::encode(
            &node.context,
            kind,
            [6; 16],
            body,
            node.descriptor.limits().max_frame_bytes,
        )
        .unwrap();
        let target = node.clone();
        async move { peer::handle(target, &raw) }
    };
    // Malformed certificates cannot earn an ACK or create retained state.
    let mut invalid = r.clone();
    *invalid.last_mut().unwrap() ^= 1;
    assert!(call(5, &request(&invalid)).await.is_err());
    assert!(
        node.writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .map_err(|_| "RELAY_INVALID")?
            .is_empty()
    );
    node.ready
        .store(false, std::sync::atomic::Ordering::Release);
    assert_eq!(call(5, &request(&r)).await, Err(Code::NotReady));
    node.ready.store(true, std::sync::atomic::Ordering::Release);
    // Drop the successful response, modeling loss after durable acceptance.
    let lost = call(5, &request(&r)).await.map_err(|_| "RELAY_LEARN")?;
    assert_eq!(lost, (ACK_KIND, ack(&r)));
    drop(lost);
    assert_eq!(
        node.writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .map_err(|_| "RELAY_RETAINED")?
            .pop()
            .unwrap(),
        r
    );
    let retry = call(5, &request(&r)).await.map_err(|_| "RELAY_RETRY")?;
    assert_eq!(retry, (ACK_KIND, ack(&r)));
    // Status and explicit receipt fetch still return the complete exact bytes.
    let (kind, status) = call(8, &tx).await.map_err(|_| "RELAY_STATUS")?;
    assert_eq!(kind, 9);
    assert_eq!(status, peer::response_body(peer::FINAL, &r).unwrap());
    let mut fetch = tx.to_vec();
    fetch.push(4);
    let (kind, found) = call(6, &fetch).await.map_err(|_| "RELAY_FETCH")?;
    assert_eq!(kind, 7);
    assert_eq!(found, peer::response_body(1, &r).unwrap());
    let (kind, legacy) = call(5, &r).await.map_err(|_| "RELAY_LEGACY")?;
    assert_eq!(
        (kind, legacy),
        (9, peer::response_body(peer::FINAL, &r).unwrap())
    );
    let old_req = fixed::encode(&node.context, 5, [6; 16], &r, 65_536)
        .unwrap()
        .len();
    let old_ack = fixed::encode(
        &node.context,
        9,
        [6; 16],
        &peer::response_body(peer::FINAL, &r).unwrap(),
        65_536,
    )
    .unwrap()
    .len();
    let new_req = fixed::encode(&node.context, 5, [6; 16], &request(&r), 65_536)
        .unwrap()
        .len();
    let new_ack = fixed::encode(&node.context, ACK_KIND, [6; 16], &ack(&r), 65_536)
        .unwrap()
        .len();
    let mut publish_body = Vec::new();
    put_bytes(&mut publish_body, payment).unwrap();
    put_bytes(&mut publish_body, &rc_bytes).unwrap();
    let publish_request = fixed::encode(&node.context, 3, [6; 16], &publish_body, 65_536)
        .unwrap()
        .len();
    let publish_response = fixed::encode(&node.context, 4, [6; 16], &vote_bytes, 65_536)
        .unwrap()
        .len();
    println!(
        "EFFICIENCY04_GENUINE_ACK_PASS validators=1 quorum=1 payment_bytes={} rc_bytes={} receipt_bytes={} publish_request_bytes={publish_request} publish_response_bytes={publish_response} legacy_relay_request_bytes={old_req} legacy_relay_response_bytes={old_ack} compact_relay_request_bytes={new_req} compact_relay_response_bytes={new_ack} compact_requests=2 lost_reply=1 durable_retained=1 full_status=1 full_fetch=1 legacy_response=1 invalid_receipt_rejected=1 notready_rejected=1 native_engines=0",
        payment.len(),
        rc_bytes.len(),
        r.len()
    );
    Ok(())
}
