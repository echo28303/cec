//! Matched callbacks over retained public PNDR fixtures. Build/setup, fixture
//! loading and strict state oracles are outside the timed callback interval.
use super::efficiency_02_tests::{
    Fixture, application, assert_ledger, assert_prepared, cached, request,
};
use super::*;
use cec_crypto::{NativeCrypto, VerificationStats};
use serde_json::{Value, json};
use std::time::Instant;

fn delta(before: &Value, after: &Value, name: &str) -> u64 {
    after[name].as_u64().unwrap() - before[name].as_u64().unwrap()
}

fn work_delta(before: &VerificationStats, after: &VerificationStats) -> Value {
    let (before, after) = (before.as_json(), after.as_json());
    let mut result = serde_json::Map::new();
    for name in [
        "requests",
        "parses",
        "cold_reparses",
        "input_copies",
        "state_rechecks",
        "proof_checks",
        "authorization_checks",
        "proof_ns",
        "authorization_ns",
        "hits",
        "misses",
        "joins",
        "priority_fallbacks",
        "evictions",
        "queue_waits",
        "queue_wait_ns",
        "busy",
    ] {
        result.insert(name.into(), json!(delta(&before, &after, name)));
    }
    result.insert("retention_before".into(), before);
    result.insert("retention_after".into(), after);
    Value::Object(result)
}

fn callbacks(app: &CecApplication, entry: &[u8], height: u64) -> (Vec<Vec<u8>>, [u128; 3]) {
    let mut times = [0; 3];
    for (index, kind) in [CheckTxType::New, CheckTxType::Recheck]
        .into_iter()
        .enumerate()
    {
        let start = Instant::now();
        let response = app.check_tx(RequestCheckTx {
            tx: entry.to_vec().into(),
            r#type: kind as i32,
            ..Default::default()
        });
        times[index] = start.elapsed().as_nanos();
        assert_eq!(response.code, 0);
    }
    let mut req = request(&[entry.to_vec()], 1024 * 1024);
    req.height = height as i64;
    let start = Instant::now();
    let result = app.prepare_proposal(req);
    times[2] = start.elapsed().as_nanos();
    let result = result
        .txs
        .into_iter()
        .map(|x| x.to_vec())
        .collect::<Vec<_>>();
    assert_eq!(result, vec![entry.to_vec()]);
    (result, times)
}

#[test]
#[ignore = "requires exact retained public PNDR fixture; offline callbacks, no native network"]
fn efficiency_03_genuine_pndr_matched_callbacks() {
    let arm = std::env::var("CEC_EFFICIENCY_03_ARM").expect("baseline or candidate arm");
    assert!(arm == "baseline" || arm == "candidate");
    assert_eq!(
        crate::callback_metrics::snapshot()["enabled"],
        true,
        "CEC_P1_METRICS=1 required"
    );
    let fixture = Fixture::load(true);
    for workers in [1, 2] {
        for warm in [false, true] {
            for sample in 0..6 {
                let mut native = NativeCrypto::checked_new().unwrap();
                native.configure_verification(workers, 64).unwrap();
                let crypto = Arc::new(native);
                let parent = fixture.ledger(&crypto);
                let app = application(&parent, crypto.clone());
                let entry = &fixture.entries[0];
                if warm {
                    callbacks(&app, entry, 1);
                }
                let before = crypto.verification_stats();
                let cert_before = parent.descriptor().roster().verification_metrics();
                let callbacks_before = crate::callback_metrics::snapshot();
                let (entries, times) = callbacks(&app, entry, 1);
                let after = crypto.verification_stats();
                let cert_after = parent.descriptor().roster().verification_metrics();
                let callbacks_after = crate::callback_metrics::snapshot();
                assert_eq!(after.requests - before.requests, 3);
                assert_eq!(after.state_rechecks - before.state_rechecks, 3);
                assert_eq!(
                    delta(&callbacks_before, &callbacks_after, "state_rechecks"),
                    2
                );
                let expected_proofs = if arm == "baseline" {
                    3
                } else if warm {
                    0
                } else {
                    1
                };
                assert_eq!(after.proof_checks - before.proof_checks, expected_proofs);
                assert_eq!(
                    after.authorization_checks - before.authorization_checks,
                    expected_proofs * 3
                );
                // A fresh checked instance cannot reuse the producer's evidence.
                let mut oracle = NativeCrypto::checked_new().unwrap();
                oracle.configure_verification(workers, 64).unwrap();
                let oracle_before = oracle.verification_stats();
                let strict = parent.prepare(&oracle, 1, &entries).unwrap();
                assert_eq!(
                    oracle.verification_stats().proof_checks - oracle_before.proof_checks,
                    1
                );
                assert_prepared(&cached(&app, &parent, &entries), &strict, &parent);
                assert_ledger(&app.snapshot(), &parent);
                eprintln!(
                    "EFFICIENCY03_SAMPLE {}",
                    json!({
                    "arm":arm,"workers":workers,"regime":if warm {"warm"} else {"cold"},"sample":sample,
                    "scenario":"one PNDR CheckTx New -> CheckTx Recheck -> PrepareProposal",
                    "offered":1,"selected":1,"raw_entry_bytes":entry.len(),
                    "check_tx_new_ns":times[0].to_string(),"check_tx_recheck_ns":times[1].to_string(),
                    "prepare_proposal_ns":times[2].to_string(),"callback_sum_ns":times.iter().sum::<u128>().to_string(),
                    "work":work_delta(&before,&after),
                    "certificate_signature_calls":delta(&cert_before,&cert_after,"strict_signature_calls"),
                    "certificate_hits":delta(&cert_before,&cert_after,"positive_hits"),
                    "certificate_misses":delta(&cert_before,&cert_after,"misses"),
                    "check_tx_state_checks":2,"crypto_state_checks":3,
                    "oracle":"fresh-instance genuine native verification and all prepared fields/delta/activated state equal",
                    "measurement_scope":"offline actual CEC callbacks; no engine/native queue, network or TPS claim"})
                );
            }
        }
    }
}

#[test]
#[ignore = "requires exact retained public PNDR fixture; offline stale-state rejection"]
fn efficiency_03_genuine_stale_parent_rechecks_state() {
    let fixture = Fixture::load(true);
    let crypto = Arc::new(NativeCrypto::checked_new().unwrap());
    let parent = fixture.ledger(&crypto);
    let mut app = application(&parent, crypto.clone());
    let (entries, _) = callbacks(&app, &fixture.entries[0], 1);
    let prepared = cached(&app, &parent, &entries);
    let mut changed = parent.clone();
    changed.activate(&prepared).unwrap();
    assert!(
        app.candidates
            .lock()
            .unwrap()
            .get(&changed, 2, &entries)
            .is_none()
    );
    app.writer = TestApplicationWriter::PublicSnapshot(changed.clone(),0);
    for kind in [CheckTxType::New, CheckTxType::Recheck] {
        assert_ne!(
            app.check_tx(RequestCheckTx {
                tx: entries[0].clone().into(),
                r#type: kind as i32,
                ..Default::default()
            })
            .code,
            0
        );
    }
    let mut req = request(&entries, 1024 * 1024);
    req.height = 2;
    assert!(app.prepare_proposal(req).txs.is_empty());
    assert!(changed.prepare(&crypto, 2, &entries).is_err());
    assert_ledger(&app.snapshot(), &changed);
    eprintln!(
        "EFFICIENCY03_STALE {}",
        json!({"already_applied_payment":"REJECT", "new_and_recheck":"REJECT", "prepare_proposal_selected":0,"parent_candidate":"MISS", "state":"unchanged"})
    );
}

#[test]
#[ignore = "requires exact retained public PNDR fixture; four concurrent actual CheckTx calls"]
fn efficiency_03_genuine_concurrent_callbacks() {
    use std::sync::Barrier;
    let arm = std::env::var("CEC_EFFICIENCY_03_ARM").expect("baseline or candidate arm");
    assert!(arm == "baseline" || arm == "candidate");
    let fixture = Fixture::load(true);
    for workers in [1, 2] {
        for warm in [false, true] {
            let mut native = NativeCrypto::checked_new().unwrap();
            native.configure_verification(workers, 64).unwrap();
            let crypto = Arc::new(native);
            let parent = fixture.ledger(&crypto);
            let app = application(&parent, crypto.clone());
            let entry = &fixture.entries[0];
            if warm {
                assert_eq!(
                    app.check_tx(RequestCheckTx {
                        tx: entry.clone().into(),
                        ..Default::default()
                    })
                    .code,
                    0
                );
            }
            let before = crypto.verification_stats();
            let cert_before = parent.descriptor().roster().verification_metrics();
            let barrier = Arc::new(Barrier::new(5));
            let times = std::thread::scope(|scope| {
                let handles = (0..4)
                    .map(|_| {
                        let barrier = barrier.clone();
                        let app = &app;
                        scope.spawn(move || {
                            barrier.wait();
                            let start = Instant::now();
                            let response = app.check_tx(RequestCheckTx {
                                tx: entry.clone().into(),
                                ..Default::default()
                            });
                            let elapsed = start.elapsed().as_nanos();
                            assert_eq!(response.code, 0);
                            elapsed
                        })
                    })
                    .collect::<Vec<_>>();
                barrier.wait();
                handles
                    .into_iter()
                    .map(|h| h.join().unwrap())
                    .collect::<Vec<_>>()
            });
            let after = crypto.verification_stats();
            let cert_after = parent.descriptor().roster().verification_metrics();
            let proofs = if arm == "baseline" {
                4
            } else if warm {
                0
            } else {
                1
            };
            assert_eq!(after.requests - before.requests, 4);
            assert_eq!(after.state_rechecks - before.state_rechecks, 4);
            assert_eq!(after.proof_checks - before.proof_checks, proofs);
            assert_eq!(
                after.authorization_checks - before.authorization_checks,
                proofs * 3
            );
            if arm == "candidate" {
                assert_eq!(
                    after.hits - before.hits + after.joins - before.joins,
                    4 - proofs
                );
            }
            assert_eq!(after.active, 0);
            assert_eq!(after.queued, 0);
            assert_eq!(after.inflight, 0);
            assert_eq!(after.waiters, 0);
            assert_ledger(&app.snapshot(), &parent);
            eprintln!(
                "EFFICIENCY03_CONCURRENT {}",
                json!({"arm":arm,"workers":workers,
                "regime":if warm {"warm"} else {"cold"},"concurrent_calls":4,"actual_callback":"CheckTx New",
                "call_wall_ns":times.iter().map(u128::to_string).collect::<Vec<_>>(),
                "max_call_wall_ns":times.iter().max().unwrap().to_string(),
                "work":work_delta(&before,&after),
                "certificate_signature_calls":delta(&cert_before,&cert_after,"strict_signature_calls"),
                "postcondition":"all accepted, parent unchanged, active/queued/flights/waiters zero",
                "measurement_scope":"four caller threads barrier-started; host background active; not engine or throughput"})
            );
        }
    }
}
