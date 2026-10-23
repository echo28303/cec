//! Public frozen vectors exercise genuine native verification. Service-only
//! failure tests below inject errors/panics, never a synthetic positive token.
use super::*;
use crate::{
    NativeCrypto,
    pndr_public::{self as pndr, Reject},
};
use std::{sync::mpsc, thread};

struct Vector {
    bytes: Vec<u8>,
    context: PaymentContext,
    genesis: [u8; 32],
    root: [u8; 32],
}
fn vector() -> Vector {
    vector_bytes(include_bytes!(
        "../../../artifacts/pndr-public-v1/vector-1.json"
    ))
}
fn vector_bytes(raw: &[u8]) -> Vector {
    let v: serde_json::Value = serde_json::from_slice(raw).unwrap();
    let field = |name: &str| -> [u8; 32] {
        hex::decode(v[name].as_str().unwrap())
            .unwrap()
            .try_into()
            .unwrap()
    };
    Vector {
        bytes: hex::decode(v["public_candidate_hex"].as_str().unwrap()).unwrap(),
        context: PaymentContext {
            network_id: field("network_hex"),
            config_hash: field("config_hex"),
            profile_id: field("profile_hex"),
            fee: v["fee"].as_u64().unwrap(),
        },
        genesis: field("genesis_hex"),
        root: field("trusted_root_hex"),
    }
}
fn until(mut predicate: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !predicate() {
        assert!(Instant::now() < deadline, "bounded scheduling deadline");
        thread::yield_now();
    }
}
fn verify(native: &NativeCrypto, v: &Vector) -> pndr::Verified {
    pndr::verify_lane(
        native,
        &v.context,
        &v.genesis,
        &v.bytes,
        &[v.root],
        Lane::Consensus,
    )
    .unwrap()
}
fn clean(service: &VerificationService) {
    let stats = service.stats();
    assert_eq!(
        (
            stats.active,
            stats.queued,
            stats.consensus_waiting,
            stats.inflight,
            stats.waiters
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        (
            stats.inflight_bytes,
            stats.fallback_bytes,
            stats.waiter_bytes
        ),
        (0, 0, 0)
    );
    assert!(stats.retained_bytes <= stats.retained_limit);
}

#[test]
fn pndr_exact_identity_isolates_legacy_genesis_descriptor_and_verifier_even_on_collision() {
    let v = vector();
    let binding = EvidenceBinding::PndrPublic {
        genesis: v.genesis,
        profile: pndr::descriptor_id(),
        verifier: crate::reference_profile_id(),
    };
    let (index, context) = Key::identity(&v.bytes, &v.context, binding).unwrap();
    let key = Key {
        index,
        context,
        binding,
        bytes: Arc::from(v.bytes.as_slice()),
    };
    assert!(key.matches(&index, &context, binding, &v.bytes));
    let mut changed = v.bytes.clone();
    changed[480] ^= 1;
    assert!(!key.matches(&index, &context, binding, &changed));
    for other in [
        EvidenceBinding::Legacy,
        EvidenceBinding::PndrPublic {
            genesis: [9; 32],
            profile: pndr::descriptor_id(),
            verifier: crate::reference_profile_id(),
        },
        EvidenceBinding::PndrPublic {
            genesis: v.genesis,
            profile: [9; 32],
            verifier: crate::reference_profile_id(),
        },
        EvidenceBinding::PndrPublic {
            genesis: v.genesis,
            profile: pndr::descriptor_id(),
            verifier: [9; 32],
        },
    ] {
        let (other_index, _) = Key::identity(&v.bytes, &v.context, other).unwrap();
        assert_ne!(index, other_index);
        assert!(!key.matches(&index, &context, other, &v.bytes));
    }
}

#[test]
#[ignore = "genuine PNDR public vectors and checked native startup"]
fn genuine_pndr_warm_cold_invalid_context_roots_and_eviction() {
    let v = vector();
    let mut native = NativeCrypto::checked_new().unwrap();
    native.configure_verification(2, 4).unwrap();
    let first = verify(&native, &v);
    let before = native.verification_stats();
    assert_eq!(
        (
            before.requests,
            before.parses,
            before.state_rechecks,
            before.proof_checks,
            before.authorization_checks,
            before.misses
        ),
        (1, 1, 1, 1, 3, 1)
    );
    let warm = verify(&native, &v);
    assert_eq!((first.tid(), first.eid()), (warm.tid(), warm.eid()));
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.requests,
            stats.parses,
            stats.state_rechecks,
            stats.proof_checks,
            stats.authorization_checks,
            stats.hits
        ),
        (2, 2, 2, 1, 3, 1)
    );
    assert_eq!(
        (stats.proof_ns, stats.authorization_ns),
        (before.proof_ns, before.authorization_ns)
    );
    assert_eq!(stats.input_copies, 1);
    println!("PNDR_WARM_COUNTERS {}", stats.as_json());
    let cold = pndr::verify_lane_cold(
        &native,
        &v.context,
        &v.genesis,
        &v.bytes,
        &[v.root],
        Lane::Consensus,
    )
    .unwrap();
    assert_eq!((cold.tid(), cold.eid()), (first.tid(), first.eid()));
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.proof_checks,
            stats.authorization_checks,
            stats.hits,
            stats.cache_items
        ),
        (2, 6, 1, 1)
    );
    // Current roots are evaluated before reuse and before native authorization.
    let roots_before = native.verification_stats();
    assert_eq!(
        pndr::verify_lane(
            &native,
            &v.context,
            &v.genesis,
            &v.bytes,
            &[],
            Lane::Consensus
        )
        .err(),
        Some(Reject::Anchor)
    );
    let roots_after = native.verification_stats();
    assert_eq!(roots_after.state_rechecks, roots_before.state_rechecks + 1);
    assert_eq!(
        (
            roots_after.hits,
            roots_after.proof_checks,
            roots_after.authorization_checks
        ),
        (
            roots_before.hits,
            roots_before.proof_checks,
            roots_before.authorization_checks
        )
    );
    for field in 0..5 {
        let mut context = v.context.clone();
        let mut genesis = v.genesis;
        let expected = match field {
            0 => {
                context.network_id[0] ^= 1;
                Reject::Network
            }
            1 => {
                context.config_hash[0] ^= 1;
                Reject::ConfigGenesis
            }
            2 => {
                context.profile_id[0] ^= 1;
                Reject::Profile
            }
            3 => {
                context.fee += 1;
                Reject::Fee
            }
            _ => {
                genesis[0] ^= 1;
                Reject::ConfigGenesis
            }
        };
        let before = native.verification_stats();
        assert_eq!(
            pndr::verify_lane(
                &native,
                &context,
                &genesis,
                &v.bytes,
                &[v.root],
                Lane::Consensus
            )
            .err(),
            Some(expected)
        );
        let after = native.verification_stats();
        assert_eq!(
            (after.hits, after.proof_checks, after.authorization_checks),
            (
                before.hits,
                before.proof_checks,
                before.authorization_checks
            )
        );
    }
    for (offset, expected) in [
        (0, Reject::Format),
        (30, Reject::Version),
        (31, Reject::Context),
        (145, Reject::Kind),
        (178, Reject::Flags),
        (179, Reject::ActionCount),
    ] {
        let mut changed = v.bytes.clone();
        changed[offset] ^= 1;
        let before = native.verification_stats();
        assert_eq!(
            pndr::verify_lane(
                &native,
                &v.context,
                &v.genesis,
                &changed,
                &[v.root],
                Lane::Consensus
            )
            .err(),
            Some(expected)
        );
        let after = native.verification_stats();
        assert_eq!(
            (
                after.hits,
                after.state_rechecks,
                after.proof_checks,
                after.authorization_checks
            ),
            (
                before.hits,
                before.state_rechecks,
                before.proof_checks,
                before.authorization_checks
            )
        );
    }
    // Exact bytes cover proof and each authorization. Failures are never retained.
    for (offset, expected) in [
        (480, Reject::ActionSignature(0)),
        (7744, Reject::ActionSignature(0)),
        (7808, Reject::ActionSignature(1)),
        (7872, Reject::BindingSignature),
    ] {
        let mut changed = v.bytes.clone();
        changed[offset] ^= 1;
        for _ in 0..2 {
            let before = native.verification_stats();
            assert_eq!(
                pndr::verify_lane(
                    &native,
                    &v.context,
                    &v.genesis,
                    &changed,
                    &[v.root],
                    Lane::Consensus
                )
                .err(),
                Some(expected)
            );
            let after = native.verification_stats();
            assert_eq!(
                (after.hits, after.proof_checks),
                (before.hits, before.proof_checks)
            );
            assert!(after.authorization_checks > before.authorization_checks);
            assert_eq!(after.cache_items, 1);
            clean(&native.verification);
        }
    }
    // A matching changed trusted context still cannot reuse prior proof/signatures.
    let mut changed = v.bytes.clone();
    let mut context = v.context.clone();
    context.network_id[0] ^= 1;
    changed[33] ^= 1;
    assert_eq!(
        pndr::verify_lane(
            &native,
            &context,
            &v.genesis,
            &changed,
            &[v.root],
            Lane::Consensus
        )
        .err(),
        Some(Reject::ActionSignature(0))
    );
    // Both formats occupy one resource budget; a legacy payment evicts PNDR.
    native.verification.bounds.items = 1;
    let legacy = include_bytes!("../../../artifacts/native-vectors/payment.bin");
    let context = PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    };
    let root = crate::unverified_anchor_hint(legacy, &context)
        .unwrap()
        .root();
    native.verify_payment(legacy, &context, &[root]).unwrap();
    let before = native.verification_stats();
    assert_eq!((before.cache_items, before.evictions), (1, 1));
    let eviction_started = Instant::now();
    let evicted = verify(&native, &v);
    let eviction_ns = eviction_started.elapsed().as_nanos() as u64;
    let stats = native.verification_stats();
    assert_eq!(
        (stats.cache_items, stats.evictions, stats.proof_checks),
        (1, 2, before.proof_checks + 1)
    );
    assert_eq!(stats.authorization_checks, before.authorization_checks + 3);
    println!("PNDR_ITEM_EVICTION_COUNTERS {}", stats.as_json());
    let cold_started = Instant::now();
    let cold = pndr::verify_lane_cold(
        &native,
        &v.context,
        &v.genesis,
        &v.bytes,
        &[v.root],
        Lane::Consensus,
    )
    .unwrap();
    let cold_ns = cold_started.elapsed().as_nanos() as u64;
    assert_eq!((evicted.tid(), evicted.eid()), (cold.tid(), cold.eid()));
    let after_cold = native.verification_stats();
    assert_eq!(
        (
            after_cold.proof_checks,
            after_cold.authorization_checks,
            after_cold.evictions
        ),
        (
            stats.proof_checks + 1,
            stats.authorization_checks + 3,
            stats.evictions
        )
    );
    println!(
        "PNDR_EVICTION_LATENCY {}",
        serde_json::json!({
            "scope":"component_verifier_call_not_abci", "case":"item_eviction", "vector":1,
            "clock":"monotonic_wall_ns", "samples_per_path":1, "workers":2, "queue_limit":4,
            "cache_item_limit":1, "cache_byte_limit":native.verification.bounds.bytes,
            "eviction_verifier_call_ns":eviction_ns, "independent_cold_verifier_call_ns":cold_ns,
            "eviction_call_proof_checks":stats.proof_checks-before.proof_checks,
            "independent_cold_proof_checks":after_cold.proof_checks-stats.proof_checks,
            "eviction_call_authorization_checks":stats.authorization_checks-before.authorization_checks,
            "independent_cold_authorization_checks":after_cold.authorization_checks-stats.authorization_checks
        })
    );
    // Byte capacity independently evicts equal-size PNDR evidence, then the
    // original vector must perform complete native verification again.
    let other = vector_bytes(include_bytes!(
        "../../../artifacts/pndr-public-v1/vector-2.json"
    ));
    native.configure_verification(1, 0).unwrap();
    let charge = v.bytes.len() * 2 + 1024;
    native.verification.bounds.bytes = charge;
    verify(&native, &v);
    verify(&native, &other);
    let before = native.verification_stats();
    let eviction_started = Instant::now();
    let evicted = verify(&native, &v);
    let eviction_ns = eviction_started.elapsed().as_nanos() as u64;
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.proof_checks,
            stats.authorization_checks,
            stats.evictions,
            stats.cache_items,
            stats.cache_bytes
        ),
        (3, 9, 2, 1, charge)
    );
    clean(&native.verification);
    println!("PNDR_BYTE_EVICTION_COUNTERS {}", stats.as_json());
    let cold_started = Instant::now();
    let cold = pndr::verify_lane_cold(
        &native,
        &v.context,
        &v.genesis,
        &v.bytes,
        &[v.root],
        Lane::Consensus,
    )
    .unwrap();
    let cold_ns = cold_started.elapsed().as_nanos() as u64;
    assert_eq!((evicted.tid(), evicted.eid()), (cold.tid(), cold.eid()));
    let after_cold = native.verification_stats();
    assert_eq!(
        (
            after_cold.proof_checks,
            after_cold.authorization_checks,
            after_cold.evictions
        ),
        (
            stats.proof_checks + 1,
            stats.authorization_checks + 3,
            stats.evictions
        )
    );
    println!(
        "PNDR_EVICTION_LATENCY {}",
        serde_json::json!({
            "scope":"component_verifier_call_not_abci", "case":"byte_eviction", "vector":1,
            "clock":"monotonic_wall_ns", "samples_per_path":1, "workers":1, "queue_limit":0,
            "cache_item_limit":native.verification.bounds.items, "cache_byte_limit":charge,
            "eviction_verifier_call_ns":eviction_ns, "independent_cold_verifier_call_ns":cold_ns,
            "eviction_call_proof_checks":stats.proof_checks-before.proof_checks,
            "independent_cold_proof_checks":after_cold.proof_checks-stats.proof_checks,
            "eviction_call_authorization_checks":stats.authorization_checks-before.authorization_checks,
            "independent_cold_authorization_checks":after_cold.authorization_checks-stats.authorization_checks
        })
    );
    native.configure_verification(1, 0).unwrap();
    native.verification.bounds.items = 0;
    verify(&native, &v);
    verify(&native, &v);
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.cache_items,
            stats.proof_checks,
            stats.authorization_checks
        ),
        (0, 2, 6)
    );
    clean(&native.verification);
    println!("PNDR_REUSE_COUNTERS {}", stats.as_json());
}

#[test]
#[ignore = "genuine concurrent PNDR and legacy native public vectors"]
fn genuine_pndr_singleflight_and_distinct_mixed_format_jobs_overlap() {
    let v = vector();
    let mut native = NativeCrypto::checked_new().unwrap();
    native.configure_verification(2, 8).unwrap();
    let barrier = std::sync::Barrier::new(8);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    verify(&native, &v)
                })
            })
            .collect();
        let outputs: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        assert!(
            outputs
                .iter()
                .all(|out| out.tid() == outputs[0].tid() && out.eid() == outputs[0].eid())
        );
    });
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.proof_checks,
            stats.authorization_checks,
            stats.misses,
            stats.parses,
            stats.state_rechecks
        ),
        (1, 3, 1, 8, 8)
    );
    assert_eq!(stats.hits + stats.joins, 7);
    clean(&native.verification);
    println!("PNDR_SINGLEFLIGHT_COUNTERS {}", stats.as_json());
    native.configure_verification(2, 4).unwrap();
    let barrier = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        let pndr = scope.spawn(|| {
            barrier.wait();
            verify(&native, &v)
        });
        let legacy = scope.spawn(|| {
            let bytes = include_bytes!("../../../artifacts/native-vectors/payment.bin");
            let context = PaymentContext {
                network_id: [1; 32],
                config_hash: [2; 32],
                profile_id: [3; 32],
                fee: 1,
            };
            let root = crate::unverified_anchor_hint(bytes, &context)
                .unwrap()
                .root();
            barrier.wait();
            native.verify_payment(bytes, &context, &[root]).unwrap()
        });
        pndr.join().unwrap();
        legacy.join().unwrap();
    });
    let stats = native.verification_stats();
    assert_eq!(
        (
            stats.proof_checks,
            stats.authorization_checks,
            stats.cache_items,
            stats.max_concurrency
        ),
        (2, 6, 2, 2)
    );
    clean(&native.verification);
    println!("PNDR_MIXED_FORMAT_COUNTERS {}", stats.as_json());
}

#[test]
fn pndr_failure_and_panic_wake_followers_release_all_charges_and_retry() {
    for panic in [false, true] {
        let v = vector();
        let service = VerificationService::new(1, 1);
        thread::scope(|scope| {
            let (tx, rx) = mpsc::channel();
            let service_ref = &service;
            let vector_ref = &v;
            let leader = scope.spawn(move || {
                std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                    service_ref.verify_pndr(
                        &vector_ref.bytes,
                        &vector_ref.context,
                        vector_ref.genesis,
                        Lane::Admission,
                        |_| {
                            rx.recv().unwrap();
                            assert!(!panic, "injected PNDR verifier panic");
                            Err(Reject::Proof)
                        },
                    )
                }))
            });
            until(|| service.stats().active == 1);
            let follower = scope.spawn(|| {
                service.verify_pndr(&v.bytes, &v.context, v.genesis, Lane::Consensus, |_| {
                    panic!("follower unexpectedly ran")
                })
            });
            until(|| service.stats().joins == 1);
            tx.send(()).unwrap();
            if panic {
                assert!(leader.join().unwrap().is_err());
            } else {
                assert_eq!(leader.join().unwrap().unwrap().err(), Some(Reject::Proof));
            }
            assert_eq!(
                follower.join().unwrap().err(),
                Some(if panic {
                    Reject::Execution
                } else {
                    Reject::Proof
                })
            );
        });
        clean(&service);
        assert_eq!(service.stats().cache_items, 0);
        let before = service.stats();
        assert_eq!(
            service
                .verify_pndr(&v.bytes, &v.context, v.genesis, Lane::Consensus, |_| Err(
                    Reject::BindingSignature
                ))
                .err(),
            Some(Reject::BindingSignature)
        );
        assert_eq!(service.stats().misses, before.misses + 1);
        clean(&service);
    }
}

#[test]
fn pndr_consensus_queued_admission_fallback_keeps_priority_and_releases_charges() {
    let v = vector();
    let service = VerificationService::new(1, 1);
    thread::scope(|scope| {
        let service = &service;
        let v = &v;
        let held = service.permit(Lane::Admission).unwrap();
        let (tx, rx) = mpsc::channel();
        let admission_tx = tx.clone();
        let admission = scope.spawn(move || {
            service.verify_pndr(&v.bytes, &v.context, v.genesis, Lane::Admission, |_| {
                admission_tx.send("admission").unwrap();
                Err(Reject::Proof)
            })
        });
        until(|| service.stats().queued == 1);
        let consensus = scope.spawn(move || {
            service.verify_pndr(&v.bytes, &v.context, v.genesis, Lane::Consensus, |_| {
                tx.send("consensus").unwrap();
                Err(Reject::Proof)
            })
        });
        until(|| service.stats().consensus_waiting == 1);
        drop(held);
        assert_eq!(rx.recv().unwrap(), "consensus");
        assert_eq!(rx.recv().unwrap(), "admission");
        assert_eq!(consensus.join().unwrap().err(), Some(Reject::Proof));
        assert_eq!(admission.join().unwrap().err(), Some(Reject::Proof));
    });
    let stats = service.stats();
    assert_eq!(
        (
            stats.priority_fallbacks,
            stats.misses,
            stats.input_copies,
            stats.cache_items
        ),
        (1, 2, 2, 0)
    );
    clean(&service);
}
