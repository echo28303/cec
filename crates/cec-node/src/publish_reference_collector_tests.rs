//! Connected production collector qualification with genuine durable writers.
//! The injected Missing is an authenticated correlated response; it does not
//! claim that private signing history can be removed or reset.
use super::*;
use std::{collections::BTreeMap, sync::Mutex};

#[derive(Default)]
struct Observed {
    reserves: usize,
    publishes: Vec<(usize, bool, Vec<u8>)>,
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "fresh genuine n4/quorum3 proof plus connected loopback collector; no engine"]
async fn publish_reference_connected_collector_missing_uses_next_existing_round() {
    let mut fixture = crate::private_output_tests::publish_reference_fixture()
        .await
        .expect("E05_FIXTURE");
    let tx = fixture.nodes[0].payment_id(&fixture.payment).unwrap();
    let peers = fixture
        .nodes
        .iter()
        .map(|node| (node.own_peer, "/ip4/127.0.0.1/tcp/0".parse().unwrap()))
        .collect::<BTreeMap<_, _>>();
    let mut networks = Vec::new();
    for (index, key) in std::mem::take(&mut fixture.transport_keys)
        .into_iter()
        .enumerate()
    {
        let config = fixed::NetworkConfig {
            context: fixture.ledger.context(),
            peers: peers.clone(),
            max_frame: 1048576,
            max_inflight: 16,
            max_per_peer: 4,
            request_timeout: Duration::from_secs(10),
        };
        let network = if index == 3 {
            fixed::start(key, config).await
        } else {
            fixed::start_with_publish_reference(key, config).await
        }
        .expect("E05_LIVE_NETWORK");
        Arc::get_mut(&mut fixture.nodes[index])
            .expect("E05_UNSHARED_NODE")
            .network = network.handle.clone();
        networks.push(network);
    }
    for network in &networks {
        for (index, target) in networks.iter().enumerate() {
            network
                .handle
                .set_route(fixture.nodes[index].own_peer, target.listen_address.clone())
                .unwrap();
        }
    }
    let observations = Arc::new(Mutex::new(
        (0..4).map(|_| Observed::default()).collect::<Vec<_>>(),
    ));
    // Ensure the legacy peer's Reserve response is not required for quorum.
    // It receives the original complete Publish directly with no probe.
    let legacy_reserve_release = Arc::new(tokio::sync::Semaphore::new(0));
    let operation = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let mut handlers = Vec::new();
    for index in 1..4 {
        let (_, dummy) = tokio::sync::mpsc::channel(1);
        let mut incoming = std::mem::replace(&mut networks[index].incoming, dummy);
        let node = fixture.nodes[index].clone();
        let payment = fixture.payment.clone();
        let observations = observations.clone();
        let release = legacy_reserve_release.clone();
        let operation = operation.clone();
        handlers.push(tokio::spawn(async move {
            while let Some(request) = incoming.recv().await {
                let frame = Frame::decode(
                    &request.bytes,
                    &node.context,
                    node.descriptor.limits().max_frame_bytes,
                )
                .unwrap();
                if frame.message_type == 1 {
                    observations.lock().unwrap()[index].reserves += 1;
                    if index == 3 {
                        let _permit = release.acquire().await.unwrap();
                    }
                }
                let mut injected = None;
                if frame.message_type == 3 {
                    release.add_permits(1);
                    let reference = frame.body.starts_with(publish_reference::MAGIC);
                    let rc = if reference {
                        let mut reader = Reader::new(
                            frame.body.strip_prefix(publish_reference::MAGIC).unwrap(),
                            1048576,
                        )
                        .unwrap();
                        assert_eq!(reader.u16().unwrap(), publish_reference::VERSION);
                        assert_eq!(reader.fixed::<32>().unwrap(), tx);
                        assert_eq!(reader.u32().unwrap() as usize, payment.len());
                        assert_eq!(
                            reader.fixed::<32>().unwrap(),
                            publish_reference::digest(&payment)
                        );
                        let rc = reader.bytes(65536).unwrap().to_vec();
                        reader.finish().unwrap();
                        rc
                    } else {
                        let mut reader = Reader::new(frame.body, 1048576).unwrap();
                        assert!(reader.bytes(10000).unwrap() == payment);
                        let rc = reader.bytes(65536).unwrap().to_vec();
                        reader.finish().unwrap();
                        rc
                    };
                    let current = operation.load(std::sync::atomic::Ordering::Acquire);
                    let previous = {
                        let mut observed = observations.lock().unwrap();
                        let previous = observed[index]
                            .publishes
                            .iter()
                            .filter(|publish| publish.0 == current)
                            .count();
                        observed[index].publishes.push((current, reference, rc));
                        previous
                    };
                    if current == 0 {
                        match index {
                            1 if previous == 0 => {
                                assert!(
                                    reference,
                                    "verified supported Reserve must select reference"
                                );
                                injected = Some(publish_reference::failure(Code::NotFound));
                            }
                            1 => assert!(
                                !reference,
                                "Missing selects full only in next existing round"
                            ),
                            2 => {
                                assert!(reference, "integrity/malformed/transient never downgrade");
                                injected = Some(match previous {
                                    0 => publish_reference::failure(Code::InvalidProof),
                                    1 => publish_reference::failure(Code::Malformed),
                                    2 => (10, (Code::Busy as u16).to_le_bytes().to_vec()),
                                    _ => panic!("E05_EXTRA_PUBLISH_ROUND"),
                                });
                            }
                            3 => {
                                assert!(
                                    !reference,
                                    "legacy peer receives complete Publish directly"
                                );
                                injected = Some((10, (Code::Busy as u16).to_le_bytes().to_vec()));
                            }
                            _ => unreachable!(),
                        }
                    } else {
                        assert!(
                            !reference,
                            "new collector with retained RC has no possession preference"
                        );
                    }
                }
                let response = if let Some(response) = injected {
                    response
                } else {
                    let bytes = request.bytes.clone();
                    let admission = node.clone();
                    match node.blocking(move || peer::handle(admission, &bytes)).await {
                        Ok(response) => response,
                        Err(code) => (10, (code as u16).to_le_bytes().to_vec()),
                    }
                };
                request
                    .respond_confirmed(response.0, &response.1)
                    .await
                    .expect("E05_RESPONSE");
            }
        }));
    }
    let first_started = Instant::now();
    let first_transport_before = fixture.nodes[0].network.counters();
    let exhausted = tokio::time::timeout(
        Duration::from_secs(120),
        collect(fixture.nodes[0].clone(), fixture.payment.clone()),
    )
    .await
    .expect("E05_COLLECTOR_DEADLINE");
    let first_elapsed_ns = first_started.elapsed().as_nanos();
    let first_transport_after = fixture.nodes[0].network.counters();
    assert_eq!(exhausted, Err(Code::Unavailable));
    let failed_metrics = fixture.nodes[0].metrics.snapshot();
    // The local ordinary publication retained the exact RC despite the failed
    // quorum. A new collector has no preference cache and sends complete bodies.
    assert!(
        !fixture.nodes[0]
            .writer
            .artifacts(ArtifactKind::ReservationCertificate, tx, 1)
            .unwrap()
            .is_empty()
    );
    operation.store(1, std::sync::atomic::Ordering::Release);
    let second_started = Instant::now();
    let result = tokio::time::timeout(
        Duration::from_secs(120),
        collect(fixture.nodes[0].clone(), fixture.payment.clone()),
    )
    .await
    .expect("E05_SECOND_COLLECTOR_DEADLINE");
    let second_elapsed_ns = second_started.elapsed().as_nanos();
    let second_transport_after = fixture.nodes[0].network.counters();
    for handler in &handlers {
        handler.abort();
    }
    for handler in handlers {
        let _ = handler.await;
    }
    for network in networks {
        network.shutdown().await;
    }
    assert_eq!(result, Ok(()));
    let observed = observations.lock().unwrap();
    for index in 1..4 {
        assert_eq!(
            observed[index].reserves, 1,
            "no extra Reserve; next collector reuses retained RC"
        );
        let initial = observed[index]
            .publishes
            .iter()
            .filter(|publish| publish.0 == 0)
            .collect::<Vec<_>>();
        assert_eq!(
            initial.len(),
            3,
            "exact original three Publish rounds, no additional request"
        );
        assert!(
            initial.iter().all(|publish| publish.2 == initial[0].2),
            "exact complete RC retained in every request"
        );
        assert!(
            observed[index]
                .publishes
                .iter()
                .filter(|publish| publish.0 == 1)
                .all(|publish| !publish.1)
        );
    }
    let first = observed[1]
        .publishes
        .iter()
        .filter(|publish| publish.0 == 0)
        .map(|publish| publish.1)
        .collect::<Vec<_>>();
    assert_eq!(first, vec![true, false, false]);
    assert!(
        observed[2]
            .publishes
            .iter()
            .filter(|publish| publish.0 == 0)
            .all(|publish| publish.1)
    );
    assert!(observed[3].publishes.iter().all(|publish| !publish.1));
    let events = failed_metrics["diagnostics"]["events"].as_array().unwrap();
    assert!(events.iter().any(|event| event["stage"] == "PUBLISH"
        && event["attempt"] == 0
        && event["peer_index"] == 1
        && event["code"] == "NOT_FOUND"));
    for (attempt, code) in [(0, "INVALID_PROOF"), (1, "MALFORMED"), (2, "BUSY")] {
        assert!(events.iter().any(|event| event["stage"] == "PUBLISH"
            && event["attempt"] == attempt
            && event["peer_index"] == 2
            && event["code"] == code));
    }
    assert!(!events.iter().any(|event| event["stage"] == "PUBLISH"
        && event["attempt"].as_u64().is_some_and(|attempt| attempt > 2)));
    assert!(
        !fixture.nodes[0]
            .writer
            .artifacts(ArtifactKind::Receipt, tx, 1)
            .unwrap()
            .is_empty()
    );
    println!(
        "EFFICIENCY05_CONNECTED_ACCOUNTING {}",
        serde_json::json!({
            "first_operation":"UNAVAILABLE", "first_completion_ns":first_elapsed_ns.to_string(),
            "first_sent_bytes":first_transport_after.bytes_sent-first_transport_before.bytes_sent,
            "first_received_bytes":first_transport_after.bytes_received-first_transport_before.bytes_received,
            "first_reference_requests":4,"first_full_publish_requests":5,"deliberate_missing_responses":1,
            "missing_selected_full_next_round":1,"reference_attempts_denominator":4,
            "second_operation":"SUCCESS","second_completion_ns":second_elapsed_ns.to_string(),
            "second_sent_bytes":second_transport_after.bytes_sent-first_transport_after.bytes_sent,
            "second_received_bytes":second_transport_after.bytes_received-first_transport_after.bytes_received,
            "second_reference_requests":0,
            "second_full_publish_requests": observed.iter().flat_map(|target| &target.publishes).filter(|publish| publish.0 == 1).count(),
            "scope":"actual collector completion and fixed transport counters; first deliberately exhausts three rounds; setup excluded; no engine/payment finality"
        })
    );
    println!(
        "EFFICIENCY05_CONNECTED_COLLECTOR_PASS validators=4 quorum=3 remote_reserve_requests=3 first_operation=UNAVAILABLE first_publish_rounds=3 missing_then_full=1 integrity_malformed_busy_stay_reference=1 legacy_direct_full=1 next_collector_complete_success=1 extra_reserve=0 max_existing_rounds=3 native_engine=0"
    );
}
