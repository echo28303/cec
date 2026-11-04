use super::*;
use crate::NativeCrypto;
use std::{sync::mpsc, thread, time::Duration};
// Synthetic component DATA only. These bytes and test-only evidence establish
// cache accounting/scheduling; they do not claim proof or monetary validity.
const PAYMENT: &[u8] = &[1; 8192];
const RESPEND: &[u8] = &[2; 8192];
fn context() -> PaymentContext {
    PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
    }
}
fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "scheduler deadline");
        thread::yield_now();
    }
}

fn accounting_fixture() -> AccountingEvidence {
    AccountingEvidence {
        tx_id: [1; 32],
        bytes: Arc::from(PAYMENT),
    }
}
fn accounting_input(index: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
    bytes
}
fn accounting_verify(
    service: &VerificationService,
    fixture: &AccountingEvidence,
    bytes: &[u8],
) -> AccountingEvidence {
    service
        .verify(bytes, &context(), Lane::Consensus, |owned| {
            let stats = service.stats();
            assert!(stats.retained_bytes <= stats.retained_limit);
            assert!(stats.cache_bytes + stats.inflight_bytes <= service.bounds.bytes);
            let mut payment = fixture.clone();
            payment.tx_id = Sha256::digest(&owned).into();
            payment.bytes = owned;
            Ok(payment)
        })
        .unwrap()
}
#[test]
fn default_capacity_preserves_independent_resource_bounds() {
    let service = VerificationService::default();
    assert_eq!(service.bounds.items, 2048);
    assert_eq!(service.bounds.bytes, 64 * 1024 * 1024);
    assert_eq!(service.bounds.entry, 2 * 67_000 + ENTRY_OVERHEAD_BYTES);
    assert_eq!(service.bounds.flights, 64);
    assert_eq!(service.bounds.waiters, 128);
    assert_eq!(service.bounds.waiters_per_flight, 32);
    assert_eq!(service.workers, 2);
    assert_eq!(service.queued, 64);
    // 64MiB cache +2 active (2*67000+4096) +128 waiter reservations
    // (the same complete current candidate charge plus128 bookkeeping bytes).
    assert_eq!(service.stats().retained_limit, 85_077_728);
}
#[test]
fn default_item_capacity_retains_checkpoint_and_warmup_then_evicts_lru() {
    let service = VerificationService::default();
    let fixture = accounting_fixture();
    let charge = PAYMENT.len() * 2 + ENTRY_OVERHEAD_BYTES;
    for index in 0..2048 {
        let bytes = accounting_input(index, PAYMENT.len());
        assert_eq!(accounting_verify(&service, &fixture, &bytes).bytes(), bytes);
        let stats = service.stats();
        assert_eq!(stats.cache_items, index + 1);
        assert_eq!(stats.cache_bytes, (index + 1) * charge);
        assert_eq!(stats.evictions, 0);
        assert_eq!(stats.inflight_bytes, 0);
    }
    // Refresh the oldest entry; the next insertion must evict entry 1 instead.
    let oldest = accounting_input(0, PAYMENT.len());
    accounting_verify(&service, &fixture, &oldest);
    assert_eq!(service.stats().hits, 1);
    accounting_verify(&service, &fixture, &accounting_input(2048, PAYMENT.len()));
    assert_eq!(service.stats().cache_items, 2048);
    assert_eq!(service.stats().evictions, 1);
    accounting_verify(&service, &fixture, &oldest);
    assert_eq!(service.stats().hits, 2);
    let before = service.stats().misses;
    accounting_verify(&service, &fixture, &accounting_input(1, PAYMENT.len()));
    assert_eq!(service.stats().misses, before + 1);
    assert_eq!(service.stats().evictions, 2);
    // Repeated over-capacity insertions keep both item and byte accounting finite.
    for index in 2049..4097 {
        accounting_verify(&service, &fixture, &accounting_input(index, PAYMENT.len()));
        let stats = service.stats();
        assert_eq!(stats.cache_items, 2048);
        assert_eq!(stats.cache_bytes, 2048 * charge);
        assert_eq!(stats.retained_bytes, stats.cache_bytes);
        assert_eq!(stats.inflight, 0);
        assert_eq!(stats.active, 0);
    }
    assert_eq!(service.stats().evictions, 2050);
}
#[test]
fn default_byte_capacity_accepts_exact_limit_and_evicts_one_over() {
    let service = VerificationService::default();
    let fixture = accounting_fixture();
    // A 64 KiB charge admits 1024 entries, exactly filling the
    // default 64 MiB byte budget while remaining below the 2048-item budget.
    let len = (64 * 1024 - ENTRY_OVERHEAD_BYTES) / 2;
    for index in 0..1024 {
        accounting_verify(&service, &fixture, &accounting_input(index, len));
        let stats = service.stats();
        assert_eq!(stats.cache_items, index + 1);
        assert_eq!(stats.cache_bytes, (index + 1) * 64 * 1024);
        assert_eq!(stats.evictions, 0);
    }
    assert_eq!(service.stats().cache_bytes, 64 * 1024 * 1024);
    let oldest = accounting_input(0, len);
    accounting_verify(&service, &fixture, &oldest);
    accounting_verify(&service, &fixture, &accounting_input(1024, len));
    let stats = service.stats();
    assert_eq!(stats.cache_items, 1024);
    assert_eq!(stats.cache_bytes, 64 * 1024 * 1024);
    assert_eq!(stats.evictions, 1);
    assert_eq!(stats.inflight_bytes, 0);
    accounting_verify(&service, &fixture, &oldest);
    assert_eq!(service.stats().hits, 2);
    let before = service.stats().misses;
    accounting_verify(&service, &fixture, &accounting_input(1, len));
    assert_eq!(service.stats().misses, before + 1);
    assert_eq!(service.stats().evictions, 2);
    assert_eq!(service.stats().retained_bytes, 64 * 1024 * 1024);
    // One input byte above the maximum active-entry size is a local execution
    // error, before ownership or the mock verifier job, and cannot grow cache.
    let before = service.stats();
    assert!(matches!(
        service.verify(
            &vec![0; cec_nam::operation::MAX_CANDIDATE + 1],
            &context(),
            Lane::Consensus,
            |_| { panic!("oversized accounting input reached verifier job") }
        ),
        Err(CryptoError::VerificationExecution)
    ));
    let after = service.stats();
    assert_eq!(after.input_copies, before.input_copies);
    assert_eq!(after.cache_bytes, before.cache_bytes);
    assert_eq!(after.cache_items, before.cache_items);
    assert_eq!(after.retained_bytes, before.retained_bytes);
}
#[test]
fn pinned_native_types_are_send_and_sync() {
    fn assert_send_sync<T: Send + Sync>() {}
    assert_send_sync::<NativeCrypto>();
    assert_send_sync::<AccountingEvidence>();
    assert_send_sync::<cec_nam::proof::VerifiedOperation>();
}
#[test]
fn exact_keys_bind_entire_context_and_bytes_even_on_index_collision() {
    let c = context();
    let key = Key::new(PAYMENT, &c).unwrap();
    assert!(key == Key::new(PAYMENT, &c).unwrap());
    let mut mutated = PAYMENT.to_vec();
    mutated[100] ^= 1;
    let mut collision = Key::new(&mutated, &c).unwrap();
    collision.index = key.index;
    assert!(key != collision);
    for field in 0..3 {
        let mut other = c.clone();
        match field {
            0 => other.network_id[0] ^= 1,
            1 => other.config_hash[0] ^= 1,
            _ => other.profile_id[0] ^= 1,
        }
        assert!(key != Key::new(PAYMENT, &other).unwrap());
    }
}
#[test]
fn shared_gate_overlaps_distinct_jobs_and_bounds_admission() {
    let service = VerificationService::new(2, 0);
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let service_ref = &service;
        let first = scope.spawn(move || {
            let _p = service_ref.permit(Lane::Admission).unwrap();
            release_rx.recv().unwrap();
        });
        until(|| service.stats().active == 1);
        let second = service.permit(Lane::Admission).unwrap();
        assert!(matches!(
            service.permit(Lane::Admission),
            Err(CryptoError::VerificationBusy)
        ));
        assert_eq!(service.stats().max_concurrency, 2);
        drop(second);
        release_tx.send(()).unwrap();
        first.join().unwrap();
    });
    assert_eq!(service.stats().active, 0);
}
#[test]
fn waiting_consensus_precedes_saturated_admission_queue() {
    let service = VerificationService::new(1, 1);
    thread::scope(|scope| {
        let held = service.permit(Lane::Admission).unwrap();
        let (order_tx, order_rx) = mpsc::channel();
        let admission_tx = order_tx.clone();
        let service_ref = &service;
        scope.spawn(move || {
            let _p = service_ref.permit(Lane::Admission).unwrap();
            admission_tx.send("admission").unwrap();
        });
        until(|| service.stats().queued == 1);
        assert!(matches!(
            service.permit(Lane::Admission),
            Err(CryptoError::VerificationBusy)
        ));
        scope.spawn(move || {
            let _p = service_ref.permit(Lane::Consensus).unwrap();
            order_tx.send("consensus").unwrap();
        });
        until(|| service.stats().consensus_waiting == 1);
        drop(held);
        assert_eq!(
            order_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "consensus"
        );
        assert_eq!(
            order_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "admission"
        );
    });
    assert_eq!(service.stats().queued, 0);
    assert_eq!(service.stats().active, 0);
}
#[test]
fn consensus_follower_of_queued_admission_uses_consensus_fifo_priority() {
    let service = VerificationService::new(1, 2);
    let c = context();
    thread::scope(|scope| {
        let held = service.permit(Lane::Admission).unwrap();
        let (order_tx, order_rx) = mpsc::channel();
        let service_ref = &service;
        let context_ref = &c;
        let admission_tx = order_tx.clone();
        let admission = scope.spawn(move || {
            service_ref.verify(PAYMENT, context_ref, Lane::Admission, |_| {
                admission_tx.send("admission P").unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| service.stats().queued == 1 && service.stats().inflight == 1);
        let leader_flight = {
            let cache = lock(&service.cache);
            Arc::downgrade(cache.flights.values().next().unwrap())
        };
        let owned_flight_refs = leader_flight.strong_count();
        let follower_tx = order_tx.clone();
        let follower = scope.spawn(move || {
            service_ref.verify(PAYMENT, context_ref, Lane::Consensus, |_| {
                follower_tx.send("consensus P").unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| service.stats().consensus_waiting == 1);
        assert_eq!(service.stats().priority_fallbacks, 1);
        assert_eq!(service.stats().waiters, 0);
        // Queued uncached work must not retain an uncharged old result Arc.
        assert_eq!(leader_flight.strong_count(), owned_flight_refs);
        let distinct = scope.spawn(move || {
            service_ref.verify(RESPEND, context_ref, Lane::Consensus, |_| {
                order_tx.send("consensus Q").unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| service.stats().consensus_waiting == 2);
        drop(held);
        assert_eq!(
            order_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "consensus P"
        );
        assert_eq!(
            order_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "consensus Q"
        );
        assert_eq!(
            order_rx.recv_timeout(Duration::from_secs(10)).unwrap(),
            "admission P"
        );
        assert_eq!(
            follower.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        assert_eq!(
            distinct.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        assert_eq!(
            admission.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
    });
    let stats = service.stats();
    assert_eq!(stats.active, 0);
    assert_eq!(stats.queued, 0);
    assert_eq!(stats.consensus_waiting, 0);
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.max_concurrency, 1);
}
#[test]
fn singleflight_failure_releases_waiters_and_is_not_negative_cached() {
    let mut service = VerificationService::new(1, 1);
    service.bounds.waiters = 1;
    let c = context();
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let service_ref = &service;
        let context_ref = &c;
        let leader = scope.spawn(move || {
            service_ref.verify(PAYMENT, context_ref, Lane::Admission, |_| {
                release_rx.recv().unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| {
            service.stats().inflight == 1
                && service.stats().active == 1
                && lock(&service.cache)
                    .flights
                    .values()
                    .all(|flight| flight.started.load(Ordering::Acquire))
        });
        let joined = scope
            .spawn(|| service.verify(PAYMENT, &c, Lane::Admission, |_| panic!("duplicate work")));
        until(|| service.stats().waiters == 1);
        assert_eq!(
            service
                .verify(PAYMENT, &c, Lane::Admission, |_| panic!("waiter overflow"))
                .err(),
            Some(CryptoError::VerificationBusy)
        );
        release_tx.send(()).unwrap();
        assert_eq!(
            leader.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        assert_eq!(
            joined.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
    });
    assert_eq!(service.stats().inflight, 0);
    assert_eq!(service.stats().waiters, 0);
    assert_eq!(service.stats().cache_items, 0);
    assert_eq!(
        service
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(CryptoError::Nam(
                cec_nam::Reject::Authorization
            )))
            .err(),
        Some(CryptoError::Nam(cec_nam::Reject::Authorization))
    );
    assert_eq!(service.stats().misses, 2);
}
#[test]
fn leader_panic_releases_permit_and_waiter_then_retry_runs() {
    let service = VerificationService::new(1, 1);
    let c = context();
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let service_ref = &service;
        let context_ref = &c;
        let leader = scope.spawn(move || {
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
                service_ref.verify(PAYMENT, context_ref, Lane::Admission, |_| {
                    release_rx.recv().unwrap();
                    panic!("test CPU failure")
                })
            }))
        });
        until(|| {
            service.stats().inflight == 1
                && service.stats().active == 1
                && lock(&service.cache)
                    .flights
                    .values()
                    .all(|flight| flight.started.load(Ordering::Acquire))
        });
        let follower = scope
            .spawn(|| service.verify(PAYMENT, &c, Lane::Consensus, |_| panic!("duplicate work")));
        until(|| service.stats().waiters == 1);
        release_tx.send(()).unwrap();
        assert!(leader.join().unwrap().is_err());
        assert_eq!(
            follower.join().unwrap().err(),
            Some(CryptoError::VerificationExecution)
        );
    });
    assert_eq!(service.stats().inflight, 0);
    assert_eq!(service.stats().active, 0);
    assert_eq!(service.stats().waiters, 0);
    assert_eq!(
        service
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(CryptoError::Nam(
                cec_nam::Reject::Proof
            )))
            .err(),
        Some(CryptoError::Nam(cec_nam::Reject::Proof))
    );
}
#[test]
fn consensus_recomputes_with_full_flight_capacity() {
    let mut service = VerificationService::new(2, 0);
    service.bounds.flights = 1;
    let c = context();
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let service_ref = &service;
        let context_ref = &c;
        let leader = scope.spawn(move || {
            service_ref.verify(PAYMENT, context_ref, Lane::Admission, |_| {
                release_rx.recv().unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| {
            service.stats().inflight == 1
                && service.stats().active == 1
                && lock(&service.cache)
                    .flights
                    .values()
                    .all(|flight| flight.started.load(Ordering::Acquire))
        });
        assert_eq!(
            service
                .verify(RESPEND, &c, Lane::Admission, |_| panic!("flight overflow"))
                .err(),
            Some(CryptoError::VerificationBusy)
        );
        assert_eq!(
            service
                .verify(RESPEND, &c, Lane::Consensus, |_| Err(CryptoError::Nam(
                    cec_nam::Reject::Authorization
                )))
                .err(),
            Some(CryptoError::Nam(cec_nam::Reject::Authorization))
        );
        assert_eq!(service.stats().max_concurrency, 2);
        release_tx.send(()).unwrap();
        leader.join().unwrap().err().unwrap();
    });
    assert_eq!(service.stats().inflight, 0);
}
#[test]
fn aggregate_byte_pressure_bounds_flights_and_recovers_without_protocol_rejection() {
    let c = context();
    let retained = Key::new(PAYMENT, &c).unwrap().retained_bytes();
    let mut service = VerificationService::new(2, 0);
    service.bounds.bytes = retained;
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let service_ref = &service;
        let context_ref = &c;
        let leader = scope.spawn(move || {
            service_ref.verify(PAYMENT, context_ref, Lane::Admission, |_| {
                release_rx.recv().unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| service.stats().active == 1 && service.stats().inflight == 1);
        let stats = service.stats();
        assert_eq!(stats.inflight_bytes, retained);
        assert_eq!(stats.retained_bytes, service.bounds.bytes);
        assert_eq!(
            service
                .verify(RESPEND, &c, Lane::Admission, |_| panic!(
                    "byte-budget overflow"
                ))
                .err(),
            Some(CryptoError::VerificationBusy)
        );
        assert_eq!(service.stats().retained_bytes, retained);
        // A full disposable evidence budget cannot fabricate a consensus rejection.
        assert_eq!(
            service
                .verify(RESPEND, &c, Lane::Consensus, |_| Err(CryptoError::Nam(
                    cec_nam::Reject::Authorization
                )))
                .err(),
            Some(CryptoError::Nam(cec_nam::Reject::Authorization))
        );
        assert_eq!(service.stats().max_concurrency, 2);
        assert_eq!(service.stats().retained_bytes, retained);
        release_tx.send(()).unwrap();
        assert_eq!(
            leader.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
    });
    assert_eq!(service.stats().retained_bytes, 0);
    assert_eq!(service.stats().inflight, 0);
    assert_eq!(
        service
            .verify(RESPEND, &c, Lane::Admission, |_| Err(CryptoError::Nam(
                cec_nam::Reject::Proof
            )))
            .err(),
        Some(CryptoError::Nam(cec_nam::Reject::Proof))
    );
    assert_eq!(service.stats().active, 0);
    assert_eq!(service.stats().retained_bytes, 0);
}
#[test]
fn single_entry_larger_than_retention_cap_uses_uncached_complete_job() {
    let c = context();
    let retained = Key::new(PAYMENT, &c).unwrap().retained_bytes();
    let mut service = VerificationService::new(1, 0);
    service.bounds.entry = retained - 1;
    for lane in [Lane::Admission, Lane::Consensus] {
        assert_eq!(
            service
                .verify(PAYMENT, &c, lane, |_| {
                    let stats = service.stats();
                    assert_eq!(stats.active, 1);
                    assert_eq!(stats.inflight, 0);
                    assert_eq!(stats.fallback_bytes, retained);
                    assert_eq!(stats.retained_bytes, retained);
                    assert!(stats.retained_bytes <= stats.retained_limit);
                    Err(CryptoError::Nam(cec_nam::Reject::Proof))
                })
                .err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
    }
    let stats = service.stats();
    assert_eq!(stats.misses, 2);
    assert_eq!(stats.busy, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.retained_bytes, 0);
}
#[test]
fn queued_uncached_work_borrows_input_then_charges_and_releases_on_panic() {
    let mut service = VerificationService::new(1, 0);
    service.bounds.flights = 0;
    let c = context();
    let retained = Key::new(PAYMENT, &c).unwrap().retained_bytes();
    thread::scope(|scope| {
        let held = service.permit(Lane::Consensus).unwrap();
        let service_ref = &service;
        let context_ref = &c;
        let worker = scope.spawn(move || {
            std::panic::catch_unwind(|| {
                service_ref.verify(PAYMENT, context_ref, Lane::Consensus, |_| {
                    let stats = service_ref.stats();
                    assert_eq!(stats.fallback_bytes, retained);
                    assert_eq!(stats.input_copies, 1);
                    assert!(stats.retained_bytes <= stats.retained_limit);
                    panic!("injected uncached verifier failure");
                })
            })
        });
        until(|| service.stats().consensus_waiting == 1);
        let stats = service.stats();
        assert_eq!(stats.input_copies, 0);
        assert_eq!(stats.fallback_bytes, 0);
        assert_eq!(stats.retained_bytes, 0);
        drop(held);
        assert!(worker.join().unwrap().is_err());
    });
    let stats = service.stats();
    assert_eq!(stats.active, 0);
    assert_eq!(stats.retained_bytes, 0);
    assert_eq!(
        service
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(CryptoError::Nam(
                cec_nam::Reject::Proof
            )))
            .err(),
        Some(CryptoError::Nam(cec_nam::Reject::Proof))
    );
    assert_eq!(service.stats().fallback_bytes, 0);
}

#[test]
fn hot_key_waiter_cap_preserves_other_flights_and_consensus_cold_progress() {
    let mut service = VerificationService::new(3, 0);
    service.bounds.waiters_per_flight = 1;
    let c = context();
    thread::scope(|scope| {
        let (release_tx, release_rx) = mpsc::channel();
        let sr = &service;
        let cr = &c;
        let leader = scope.spawn(move || {
            sr.verify(PAYMENT, cr, Lane::Admission, |_| {
                release_rx.recv().unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Proof))
            })
        });
        until(|| service.stats().active == 1);
        let follower = scope
            .spawn(|| service.verify(PAYMENT, &c, Lane::Admission, |_| panic!("duplicate work")));
        until(|| service.stats().waiters == 1);
        assert_eq!(service.stats().input_copies, 1);
        assert_eq!(
            service
                .verify(PAYMENT, &c, Lane::Admission, |_| panic!(
                    "hot waiter overflow"
                ))
                .err(),
            Some(CryptoError::VerificationBusy)
        );
        assert_eq!(service.stats().input_copies, 1);
        // A capped hot key does not spend the global follower budget.
        let (other_tx, other_rx) = mpsc::channel();
        let other = scope.spawn(move || {
            sr.verify(RESPEND, cr, Lane::Admission, |_| {
                other_rx.recv().unwrap();
                Err(CryptoError::Nam(cec_nam::Reject::Authorization))
            })
        });
        until(|| service.stats().active == 2);
        let other_follower = scope.spawn(|| {
            service.verify(RESPEND, &c, Lane::Admission, |_| {
                panic!("other duplicate work")
            })
        });
        until(|| service.stats().waiters == 2);
        assert_eq!(service.stats().input_copies, 2);
        assert_eq!(
            service
                .verify(PAYMENT, &c, Lane::Consensus, |_| {
                    let stats = service.stats();
                    assert!(stats.fallback_bytes > 0);
                    assert!(stats.retained_bytes <= stats.retained_limit);
                    Err(CryptoError::Nam(cec_nam::Reject::Proof))
                })
                .err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        release_tx.send(()).unwrap();
        other_tx.send(()).unwrap();
        assert_eq!(
            leader.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        assert_eq!(
            follower.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Proof))
        );
        assert_eq!(
            other.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Authorization))
        );
        assert_eq!(
            other_follower.join().unwrap().err(),
            Some(CryptoError::Nam(cec_nam::Reject::Authorization))
        );
    });
    let stats = service.stats();
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.retained_bytes, 0);
}

#[test]
fn nam_cache_identity_binds_selected_context_artifacts_and_profile() {
    let context = context();
    let binding = EvidenceBinding::Nam {
        policy: [4; 32],
        artifacts: [5; 32],
    };
    let (index, encoded_context) = Key::identity(PAYMENT, &context, binding).unwrap();
    let key = Key {
        index,
        binding,
        context: encoded_context,
        bytes: Arc::from(PAYMENT),
    };
    assert!(key.matches(&index, &encoded_context, binding, PAYMENT));
    for other in [
        EvidenceBinding::Nam {
            policy: [6; 32],
            artifacts: [5; 32],
        },
        EvidenceBinding::Nam {
            policy: [4; 32],
            artifacts: [6; 32],
        },
    ] {
        assert!(!key.matches(&index, &encoded_context, other, PAYMENT));
        assert_ne!(Key::identity(PAYMENT, &context, other).unwrap().0, index);
    }
    for field in 0..3 {
        let mut other = context.clone();
        match field {
            0 => other.network_id[0] ^= 1,
            1 => other.config_hash[0] ^= 1,
            _ => other.profile_id[0] ^= 1,
        }
        let (other_index, other_context) = Key::identity(PAYMENT, &other, binding).unwrap();
        assert_ne!(other_index, index);
        assert!(!key.matches(&index, &other_context, binding, PAYMENT));
    }
}
