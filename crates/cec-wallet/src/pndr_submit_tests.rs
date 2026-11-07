use super::*;

#[test]
fn funding_cutoff_rechecks_fresh_clock_after_protection_and_before_writes() {
    use std::cell::Cell;
    let now = Cell::new(99u64);
    let clock = || Ok(now.get());
    // The proof/protection can finish within the initial admission interval.
    check_funding_release_time(Some(100), &clock).unwrap();
    // A blocking provider/readiness step can cross the exclusive cutoff. Each
    // later socket-write gate reads the same actual clock again and refuses.
    now.set(100);
    assert!(matches!(
        check_funding_release_time(Some(100), &clock),
        Err(WalletError::RecoveryGuarded)
    ));
    now.set(101);
    assert!(check_funding_release_time(Some(100), &clock).is_err());
    // Existing protective claim/refund candidates have no new-funding cutoff.
    check_funding_release_time(None, &clock).unwrap();
    assert!(check_funding_release_time(Some(100), &|| Err(WalletError::History)).is_err());
}
use cec_api::{Code, Response};

#[test]
fn prequeue_notready_retries_same_closure_with_one_io_allowance() {
    let mut calls = 0;
    let mut total = Duration::ZERO;
    let response = submit_with_prequeue_notready(true, Duration::from_secs(30), None, |io| {
        calls += 1;
        total += io;
        Ok(if calls == 3 {
            Response::success(serde_json::json!({"status": "ACCEPTED"}))
        } else {
            Response::error(Code::NotReady)
        })
    })
    .unwrap();
    assert!(response.ok);
    assert_eq!(calls, 3);
    assert_eq!(total, Duration::from_secs(30));
}

#[test]
fn prequeue_notready_never_retries_errors_or_other_response_shapes() {
    for (enabled, result) in [
        (true, Err(Code::NotReady)),
        (true, Err(Code::Unavailable)),
        (true, Ok(Response::error(Code::Busy))),
        (false, Ok(Response::error(Code::NotReady))),
        (
            true,
            Ok(Response {
                ok: false,
                code: None,
                data: None,
            }),
        ),
        (
            true,
            Ok(Response {
                ok: false,
                code: Some(Code::NotReady),
                data: Some(serde_json::json!({})),
            }),
        ),
    ] {
        let mut calls = 0;
        let actual = submit_with_prequeue_notready(enabled, Duration::from_secs(30), None, |io| {
            calls += 1;
            assert_eq!(io, Duration::from_secs(if enabled { 10 } else { 30 }));
            result.clone()
        });
        assert_eq!(calls, 1);
        assert_eq!(actual.is_ok(), result.is_ok());
    }
}

#[test]
fn prequeue_notready_preserves_expired_parent_and_final_refusal() {
    let mut calls = 0;
    let expired = Some(std::time::Instant::now());
    assert!(
        submit_with_prequeue_notready(true, Duration::from_secs(30), expired, |_| {
            calls += 1;
            Ok(Response::error(Code::NotReady))
        })
        .is_err()
    );
    assert_eq!(calls, 0);
    let response = submit_with_prequeue_notready(true, Duration::from_secs(30), None, |_| {
        calls += 1;
        Ok(Response::error(Code::NotReady))
    })
    .unwrap();
    assert_eq!(calls, 3);
    assert_eq!(response.code, Some(Code::NotReady));
}
