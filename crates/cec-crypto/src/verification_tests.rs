use super::*;
use crate::{
    ACTION_BYTES, BODY_BYTES, HEADER_BYTES, NativeCrypto, PROOF_BYTES, PaymentContext,
    VerifiedPayment, unverified_anchor_hint,
};
use std::{sync::mpsc, thread, time::Duration};
const PAYMENT: &[u8] = include_bytes!("../../../artifacts/native-vectors/payment.bin");
const RESPEND: &[u8] = include_bytes!("../../../artifacts/native-vectors/respend.bin");
fn context() -> PaymentContext {
    PaymentContext {
        network_id: [1; 32],
        config_hash: [2; 32],
        profile_id: [3; 32],
        fee: 1,
    }
}
fn until(mut condition: impl FnMut() -> bool) {
    let deadline = Instant::now() + Duration::from_secs(10);
    while !condition() {
        assert!(Instant::now() < deadline, "scheduler deadline");
        thread::yield_now();
    }
}

// Mock only the trusted verifier job in this private test module. The native
// public fixture supplies a real parsed bundle, but these synthetic identities
// do not assert proof/authentication validity. All retention, admission, byte
// accounting and eviction operations below use the production service.
fn accounting_fixture() -> VerifiedPayment {
    let c = context();
    let bundle = super::super::anchor_hint::parse_payment(PAYMENT, &c).unwrap();
    let (nullifiers, commitments) = super::super::effects(&bundle);
    VerifiedPayment {
        tx_id: super::super::transaction_id(PAYMENT),
        nullifiers,
        commitments,
        anchor: bundle.anchor().to_bytes(),
        fee: c.fee,
        kind: crate::PaymentKind::Ordinary,
        bytes: Arc::from(PAYMENT),
        bundle: Arc::new(bundle),
    }
}
fn accounting_input(index: usize, len: usize) -> Vec<u8> {
    let mut bytes = vec![0; len];
    bytes[..8].copy_from_slice(&(index as u64).to_le_bytes());
    bytes
}
fn accounting_verify(
    service: &VerificationService,
    fixture: &VerifiedPayment,
    bytes: &[u8],
) -> VerifiedPayment {
    service
        .verify(bytes, &context(), Lane::Consensus, |owned| {
            let stats = service.stats();
            assert!(stats.retained_bytes <= stats.retained_limit);
            assert!(stats.cache_bytes + stats.inflight_bytes <= service.bounds.bytes);
            let mut payment = fixture.clone();
            payment.tx_id = super::super::transaction_id(&owned);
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
    assert_eq!(service.stats().retained_limit, 84_678_368);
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
    assert_send_sync::<VerifiedPayment>();
    assert_send_sync::<super::super::ProvingKey>();
    assert_send_sync::<super::super::VerifyingKey>();
    assert_send_sync::<super::super::Bundle<super::super::Authorized, i64>>();
}
#[test]
fn exact_keys_bind_entire_context_and_bytes_even_on_index_collision() {
    let c = context();
    let key = Key::new(PAYMENT, &c).unwrap();
    assert!(key == Key::new(PAYMENT, &c).unwrap());
    let mut mutated = PAYMENT.to_vec();
    mutated[HEADER_BYTES + BODY_BYTES] ^= 1;
    let mut collision = Key::new(&mutated, &c).unwrap();
    collision.index = key.index;
    assert!(key != collision);
    for field in 0..4 {
        let mut other = c.clone();
        match field {
            0 => other.network_id[0] ^= 1,
            1 => other.config_hash[0] ^= 1,
            2 => other.profile_id[0] ^= 1,
            _ => other.fee += 1,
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
                Err(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidProof)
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
            Some(CryptoError::InvalidProof)
        );
        assert_eq!(
            distinct.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
        );
        assert_eq!(
            admission.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidProof)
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
            Some(CryptoError::InvalidProof)
        );
        assert_eq!(
            joined.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
        );
    });
    assert_eq!(service.stats().inflight, 0);
    assert_eq!(service.stats().waiters, 0);
    assert_eq!(service.stats().cache_items, 0);
    assert_eq!(
        service
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(
                CryptoError::InvalidAuthorization
            ))
            .err(),
        Some(CryptoError::InvalidAuthorization)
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
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(
                CryptoError::InvalidProof
            ))
            .err(),
        Some(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidProof)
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
                .verify(RESPEND, &c, Lane::Consensus, |_| Err(
                    CryptoError::InvalidAuthorization
                ))
                .err(),
            Some(CryptoError::InvalidAuthorization)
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
                Err(CryptoError::InvalidProof)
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
                .verify(RESPEND, &c, Lane::Consensus, |_| Err(
                    CryptoError::InvalidAuthorization
                ))
                .err(),
            Some(CryptoError::InvalidAuthorization)
        );
        assert_eq!(service.stats().max_concurrency, 2);
        assert_eq!(service.stats().retained_bytes, retained);
        release_tx.send(()).unwrap();
        assert_eq!(
            leader.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
        );
    });
    assert_eq!(service.stats().retained_bytes, 0);
    assert_eq!(service.stats().inflight, 0);
    assert_eq!(
        service
            .verify(RESPEND, &c, Lane::Admission, |_| Err(
                CryptoError::InvalidProof
            ))
            .err(),
        Some(CryptoError::InvalidProof)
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
                    Err(CryptoError::InvalidProof)
                })
                .err(),
            Some(CryptoError::InvalidProof)
        );
    }
    let stats = service.stats();
    assert_eq!(stats.misses, 2);
    assert_eq!(stats.busy, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.retained_bytes, 0);
}
#[test]
#[ignore = "genuine native public vectors, positive reuse and warm mutation attacks"]
fn genuine_warm_cache_preserves_complete_native_checks_and_state_rechecks() {
    let c = context();
    let mut crypto = NativeCrypto::checked_new().unwrap();
    assert!(crypto.proving_key.get().is_none());
    crypto.configure_verification(2, 4).unwrap();
    let root = unverified_anchor_hint(PAYMENT, &c).unwrap().root();
    let payment = crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    let cold = crypto.verification_stats();
    assert_eq!(cold.proof_checks, 1);
    assert_eq!(cold.authorization_checks, 3);
    assert!(cold.proof_ns > 0);
    assert!(cold.authorization_ns > 0);
    assert_eq!(cold.misses, 1);
    let warm = crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert!(Arc::ptr_eq(&payment.bytes, &warm.bytes));
    assert!(Arc::ptr_eq(&payment.bundle, &warm.bundle));
    let stats = crypto.verification_stats();
    assert_eq!(stats.hits, 1);
    assert_eq!(stats.proof_checks, 1);
    assert_eq!(stats.proof_ns, cold.proof_ns);
    assert_eq!(stats.authorization_ns, cold.authorization_ns);
    assert_eq!(stats.state_rechecks, 2);
    assert_eq!(
        crypto.verify_payment(PAYMENT, &c, &[]).err(),
        Some(CryptoError::UnknownAnchor)
    );
    assert_eq!(
        crypto.verify_payment(PAYMENT, &c, &[root]).unwrap().tx_id(),
        payment.tx_id()
    );
    // Every proof/auth region and the ciphertext of each native action binds exact bytes.
    for offset in [
        HEADER_BYTES + BODY_BYTES - PROOF_BYTES,
        HEADER_BYTES + BODY_BYTES,
        HEADER_BYTES + BODY_BYTES + 64,
        HEADER_BYTES + BODY_BYTES + 128,
        HEADER_BYTES + 42 + 160,
        HEADER_BYTES + 42 + ACTION_BYTES + 160,
    ] {
        let mut changed = PAYMENT.to_vec();
        changed[offset] ^= 1;
        let before = crypto.verification_stats();
        assert_eq!(
            crypto.verify_payment(&changed, &c, &[root]).err(),
            Some(CryptoError::InvalidAuthorization)
        );
        let after = crypto.verification_stats();
        assert_eq!(after.hits, before.hits);
        assert!(after.authorization_ns > before.authorization_ns);
        assert_eq!(after.proof_ns, before.proof_ns);
    }
    for offset in [0, 98, 114] {
        let mut changed = PAYMENT.to_vec();
        changed[offset] ^= 1;
        assert_eq!(
            crypto.verify_payment(&changed, &c, &[root]).err(),
            Some(CryptoError::WrongContext)
        );
    }
    for field in 0..4 {
        let mut other = c.clone();
        match field {
            0 => other.network_id[0] ^= 1,
            1 => other.config_hash[0] ^= 1,
            2 => other.profile_id[0] ^= 1,
            _ => other.fee += 1,
        };
        assert_eq!(
            crypto.verify_payment(PAYMENT, &other, &[root]).err(),
            Some(CryptoError::WrongContext)
        );
    }
    // Change both canonical network header and caller context: parsing succeeds,
    // but the genuine authorization digest changes and no warm entry can accept it.
    let mut changed = PAYMENT.to_vec();
    let mut other = c.clone();
    other.network_id[0] ^= 1;
    changed[2] ^= 1;
    assert_eq!(
        crypto.verify_payment(&changed, &other, &[root]).err(),
        Some(CryptoError::InvalidAuthorization)
    );
    // Force bounded LRU eviction, then prove the original cold path actually reruns.
    crypto.verification.bounds.items = 1;
    let respend_root = unverified_anchor_hint(RESPEND, &c).unwrap().root();
    crypto.verify_payment(RESPEND, &c, &[respend_root]).unwrap();
    let before = crypto.verification_stats();
    assert!(before.evictions >= 1);
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert_eq!(
        crypto.verification_stats().proof_checks,
        before.proof_checks + 1
    );
    crypto.configure_verification(1, 0).unwrap();
    crypto.verification.bounds.items = 0;
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert_eq!(crypto.verification_stats().proof_checks, 2);
    assert_eq!(crypto.verification_stats().cache_items, 0);
    // A genuine valid entry above the cache retention cap still completes both
    // calls; the cap never becomes a transaction-size or consensus rule.
    crypto.configure_verification(1, 0).unwrap();
    let retained = Key::new(PAYMENT, &c).unwrap().retained_bytes();
    crypto.verification.bounds.entry = retained - 1;
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert_eq!(crypto.verification_stats().proof_checks, 2);
    assert_eq!(crypto.verification_stats().cache_items, 0);
    assert_eq!(crypto.verification_stats().retained_bytes, 0);
    // Exercise aggregate bytes independently of the item cap, with exact
    // eviction counts and a genuine cold recomputation after eviction.
    crypto.configure_verification(1, 0).unwrap();
    crypto.verification.bounds.bytes = retained;
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert_eq!(crypto.verification_stats().cache_bytes, retained);
    crypto.verify_payment(RESPEND, &c, &[respend_root]).unwrap();
    assert_eq!(crypto.verification_stats().evictions, 1);
    assert_eq!(crypto.verification_stats().retained_bytes, retained);
    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap();
    assert_eq!(crypto.verification_stats().evictions, 2);
    assert_eq!(crypto.verification_stats().proof_checks, 3);
    assert_eq!(crypto.verification_stats().retained_bytes, retained);
    assert_eq!(crypto.verification_stats().inflight, 0);
    assert!(crypto.proving_key.get().is_none());
}
#[test]
#[ignore = "genuine native public vectors with simultaneous single-flight positive verification"]
fn genuine_simultaneous_positive_jobs_share_complete_native_evidence() {
    let c = context();
    let mut crypto = NativeCrypto::new();
    crypto.configure_verification(2, 4).unwrap();
    let root = unverified_anchor_hint(PAYMENT, &c).unwrap().root();
    let barrier = std::sync::Barrier::new(8);
    thread::scope(|scope| {
        let handles: Vec<_> = (0..8)
            .map(|_| {
                scope.spawn(|| {
                    barrier.wait();
                    crypto.verify_payment(PAYMENT, &c, &[root]).unwrap()
                })
            })
            .collect();
        let results: Vec<_> = handles.into_iter().map(|h| h.join().unwrap()).collect();
        for result in &results {
            assert_eq!(result.tx_id(), results[0].tx_id());
            assert!(Arc::ptr_eq(&result.bytes, &results[0].bytes));
        }
    });
    let stats = crypto.verification_stats();
    assert_eq!(stats.proof_checks, 1);
    assert_eq!(stats.authorization_checks, 3);
    assert_eq!(stats.misses, 1);
    assert_eq!(stats.hits + stats.joins, 7);
    assert_eq!(stats.state_rechecks, 8);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.inflight, 0);
    crypto.configure_verification(2, 4).unwrap();
    let respend_root = unverified_anchor_hint(RESPEND, &c).unwrap().root();
    let barrier = std::sync::Barrier::new(2);
    thread::scope(|scope| {
        let payment = scope.spawn(|| {
            barrier.wait();
            crypto.verify_payment(PAYMENT, &c, &[root]).unwrap()
        });
        let respend = scope.spawn(|| {
            barrier.wait();
            crypto.verify_payment(RESPEND, &c, &[respend_root]).unwrap()
        });
        payment.join().unwrap();
        respend.join().unwrap();
    });
    let stats = crypto.verification_stats();
    assert_eq!(stats.proof_checks, 2);
    assert_eq!(stats.max_concurrency, 2);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.inflight, 0);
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
            .verify(PAYMENT, &c, Lane::Consensus, |_| Err(
                CryptoError::InvalidProof
            ))
            .err(),
        Some(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidProof)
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
                Err(CryptoError::InvalidAuthorization)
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
                    Err(CryptoError::InvalidProof)
                })
                .err(),
            Some(CryptoError::InvalidProof)
        );
        release_tx.send(()).unwrap();
        other_tx.send(()).unwrap();
        assert_eq!(
            leader.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
        );
        assert_eq!(
            follower.join().unwrap().err(),
            Some(CryptoError::InvalidProof)
        );
        assert_eq!(
            other.join().unwrap().err(),
            Some(CryptoError::InvalidAuthorization)
        );
        assert_eq!(
            other_follower.join().unwrap().err(),
            Some(CryptoError::InvalidAuthorization)
        );
    });
    let stats = service.stats();
    assert_eq!(stats.waiters, 0);
    assert_eq!(stats.inflight, 0);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.retained_bytes, 0);
}

#[test]
fn spending_key_entropy_failure_panics_once_without_key_or_fallback() {
    struct FailedEntropy;
    impl rand_core::RngCore for FailedEntropy {
        fn next_u32(&mut self) -> u32 {
            panic!("unexpected entropy method")
        }
        fn next_u64(&mut self) -> u64 {
            panic!("unexpected entropy method")
        }
        fn fill_bytes(&mut self, destination: &mut [u8]) {
            destination.fill(0xa5);
            panic!("injected operating-system entropy failure");
        }
        fn try_fill_bytes(&mut self, _: &mut [u8]) -> std::result::Result<(), rand_core::Error> {
            panic!("unexpected entropy fallback")
        }
    }
    assert!(
        std::panic::catch_unwind(|| super::super::generate_spending_key_with(&mut FailedEntropy))
            .is_err()
    );
}

#[test]
#[ignore = "genuine receiver cold observation, warm reuse, error and root refusal"]
fn genuine_admission_cold_observer_is_exact_and_never_marks_warm_success() {
    let c = context();
    let mut crypto = NativeCrypto::checked_new().unwrap();
    crypto.configure_verification(2, 4).unwrap();
    let root = unverified_anchor_hint(PAYMENT, &c).unwrap().root();
    let mut observed = Vec::new();
    crypto
        .verify_payment_admission_observed(PAYMENT, &c, &[root], |start, success| {
            observed.push((start, success));
        })
        .unwrap();
    assert_eq!(observed, [(true, false), (false, true)]);
    let cold = crypto.verification_stats();
    observed.clear();
    crypto
        .verify_payment_admission_observed(PAYMENT, &c, &[root], |start, success| {
            observed.push((start, success));
        })
        .unwrap();
    assert!(observed.is_empty());
    assert_eq!(crypto.verification_stats().proof_checks, cold.proof_checks);
    assert_eq!(
        crypto
            .verify_payment_admission_observed(PAYMENT, &c, &[], |start, success| {
                observed.push((start, success));
            })
            .err(),
        Some(CryptoError::UnknownAnchor)
    );
    assert!(observed.is_empty());
    let mut invalid = PAYMENT.to_vec();
    *invalid.last_mut().unwrap() ^= 1;
    assert_eq!(
        crypto
            .verify_payment_admission_observed(&invalid, &c, &[root], |start, success| {
                observed.push((start, success));
            })
            .err(),
        Some(CryptoError::InvalidAuthorization)
    );
    assert_eq!(observed, [(true, false), (false, false)]);
}

#[test]
#[ignore = "genuine simultaneous receiver cold observation and warm followers"]
fn genuine_admission_followers_do_not_claim_own_cold_job() {
    let c = context();
    let mut crypto = NativeCrypto::checked_new().unwrap();
    crypto.configure_verification(2, 16).unwrap();
    let root = unverified_anchor_hint(PAYMENT, &c).unwrap().root();
    let barrier = std::sync::Barrier::new(8);
    let observations = std::sync::Mutex::new(Vec::new());
    thread::scope(|scope| {
        let jobs: Vec<_> = (0..8)
            .map(|index| {
                let crypto = &crypto;
                let c = &c;
                let barrier = &barrier;
                let observations = &observations;
                scope.spawn(move || {
                    barrier.wait();
                    crypto
                        .verify_payment_admission_observed(
                            PAYMENT,
                            &c,
                            &[root],
                            |start, success| {
                                observations.lock().unwrap().push((index, start, success));
                            },
                        )
                        .unwrap();
                })
            })
            .collect();
        for job in jobs {
            job.join().unwrap();
        }
    });
    let observations = observations.into_inner().unwrap();
    assert_eq!(observations.len(), 2);
    assert_eq!(observations[0].0, observations[1].0);
    assert_eq!((observations[0].1, observations[0].2), (true, false));
    assert_eq!((observations[1].1, observations[1].2), (false, true));
    let stats = crypto.verification_stats();
    assert_eq!(stats.proof_checks, 1);
    assert_eq!(stats.hits + stats.joins, 7);
    assert_eq!(stats.active, 0);
    assert_eq!(stats.inflight, 0);
}

#[test]
fn nam_cache_identity_binds_selected_context_artifacts_and_profile() {
    let mut context = context();
    context.fee = 0;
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
        EvidenceBinding::Legacy,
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
