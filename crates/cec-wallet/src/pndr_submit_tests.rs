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
fn submission_acknowledgment_requires_the_exact_admission_reply() {
    let transaction = [1; 32];
    let admitted = serde_json::json!({
        "tx_id_hex": hex::encode(transaction),
        "status": "PENDING_UNKNOWN",
    });
    assert!(payment_admission_reply(
        &Response::success(admitted.clone()),
        transaction
    ));
    let mut readback = admitted.clone();
    readback["checkpoint_height"] = serde_json::json!(9);
    readback["receipt_b64"] = serde_json::Value::Null;
    readback["last_error"] = serde_json::Value::Null;
    assert!(!payment_admission_reply(
        &Response::success(readback),
        transaction
    ));
    assert!(!payment_admission_reply(
        &Response::success(admitted.clone()),
        [2; 32]
    ));
    assert!(!payment_admission_reply(
        &Response {
            ok: true,
            code: Some(Code::NotReady),
            data: Some(admitted),
        },
        transaction
    ));
    for status in ["ACCEPTED", "CHECKPOINTED", "RESERVED_NOT_PUBLISHED"] {
        assert!(!payment_admission_reply(
            &Response::success(serde_json::json!({
                "tx_id_hex": hex::encode(transaction),
                "status": status,
            })),
            transaction
        ));
    }
}

#[test]
fn submission_acknowledgment_distinguishes_contribution_replies() {
    use cec_core::conditional::{ConditionalBinding, ConditionalEntry, FeeGroup};
    let binding = ConditionalBinding {
        context: [1; 32],
        target: [2; 32],
        contribution: [3; 32],
        exclusion: [4; 32],
        slot: 0,
    };
    let transaction = binding.contribution;
    let certificate = vec![5; 32];
    let group_b64 = cec_api::encode(b"previously validated group");
    let submitted = serde_json::json!({
        "tx_id_hex": hex::encode(transaction),
        "target_id_hex": hex::encode(binding.target),
        "status": "ACCEPTED",
        "binding_b64": cec_api::encode(&binding.encode().unwrap()),
        "certificate_b64": cec_api::encode(&certificate),
        "group_b64": group_b64,
    });
    // This tests reply association after the existing verified-group gate.
    let group = FeeGroup {
        target: Vec::new(),
        reserve: Vec::new(),
        publish: None,
        additions: vec![ConditionalEntry {
            payment: Vec::new(),
            binding,
            certificate,
        }],
    };
    let matches = |data| {
        contribution_submission_reply(&Response::success(data), transaction, &group_b64, &group)
            .unwrap()
    };
    assert!(matches(submitted.clone()));
    for (field, value) in [
        ("status", "CERTIFIED_NOT_SUBMITTED"),
        ("status", "CHECKPOINTED"),
        ("status", "RETIRED_UNCOLLECTED"),
        ("target_id_hex", "wrong target"),
        ("binding_b64", "wrong binding"),
        ("certificate_b64", "wrong certificate"),
        ("group_b64", "wrong group"),
    ] {
        let mut changed = submitted.clone();
        changed[field] = serde_json::json!(value);
        assert!(!matches(changed));
    }
}

#[test]
fn prequeue_notready_retries_same_closure_with_one_io_allowance() {
    let mut calls = 0;
    let mut allowances = Vec::new();
    let response = submit_with_prequeue_notready(true, Duration::from_secs(30), None, |io| {
        calls += 1;
        allowances.push(io);
        let response = if calls == 3 {
            Response::success(serde_json::json!({"status": "ACCEPTED"}))
        } else {
            Response::error(Code::NotReady)
        };
        // Transport accounting, not allocated grants: each completed
        // exchange consumed seven seconds of the original thirty seconds.
        Ok((response, io - Duration::from_secs(7)))
    })
    .unwrap();
    assert!(response.ok);
    assert_eq!(calls, 3);
    assert_eq!(allowances, [30, 23, 16].map(Duration::from_secs));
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
            assert_eq!(io, Duration::from_secs(30));
            result.clone().map(|response| (response, io))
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
        submit_with_prequeue_notready(true, Duration::from_secs(30), expired, |io| {
            calls += 1;
            Ok((Response::error(Code::NotReady), io))
        })
        .is_err()
    );
    assert_eq!(calls, 0);
    let response = submit_with_prequeue_notready(true, Duration::from_secs(30), None, |io| {
        calls += 1;
        Ok((Response::error(Code::NotReady), io))
    })
    .unwrap();
    assert_eq!(calls, 3);
    assert_eq!(response.code, Some(Code::NotReady));
}

#[test]
fn prequeue_notready_never_renews_or_dispatches_an_exhausted_allowance() {
    let mut calls = 0;
    let result = submit_with_prequeue_notready(true, Duration::from_secs(30), None, |io| {
        calls += 1;
        assert_eq!(io, Duration::from_secs(30));
        // Even an overstated transport remainder cannot expand the grant.
        Ok((
            Response::error(Code::NotReady),
            if calls == 1 {
                Duration::from_secs(60)
            } else {
                Duration::ZERO
            },
        ))
    });
    assert_eq!(result.unwrap_err(), Code::Unavailable);
    assert_eq!(calls, 2, "no third dispatch after I/O exhaustion");
}

#[test]
fn prequeue_notready_real_tcp_shares_remaining_io_and_stops_on_timeout() {
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    };
    use std::time::Instant;
    // Transport scheduling only: no native candidate, wallet or financial
    // dispatch. The production client parses delayed headers on two actual
    // exchanges. The fixture reads bounded requests and owns its one thread.
    let listener = TcpListener::bind("127.0.0.1:0").unwrap();
    listener.set_nonblocking(true).unwrap();
    let address = listener.local_addr().unwrap();
    let entries = Arc::new(AtomicUsize::new(0));
    let entered = entries.clone();
    let server = std::thread::spawn(move || {
        let end = Instant::now() + Duration::from_secs(4);
        while entered.load(Ordering::SeqCst) < 2 && Instant::now() < end {
            let (mut stream, _) = match listener.accept() {
                Ok(stream) => stream,
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                    std::thread::sleep(Duration::from_millis(5));
                    continue;
                }
                Err(error) => panic!("fixture accept: {error}"),
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            stream
                .set_write_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut received = Vec::new();
            loop {
                let mut bytes = [0; 1024];
                let n = stream.read(&mut bytes).unwrap();
                assert!(n > 0);
                received.extend_from_slice(&bytes[..n]);
                assert!(received.len() <= 4096);
                if let Some(end) = received.windows(4).position(|w| w == b"\r\n\r\n") {
                    let headers = std::str::from_utf8(&received[..end]).unwrap();
                    let size: usize = headers
                        .lines()
                        .find_map(|line| {
                            line.to_ascii_lowercase()
                                .strip_prefix("content-length:")
                                .map(|size| size.trim().parse().unwrap())
                        })
                        .unwrap();
                    if received.len() >= end + 4 + size {
                        break;
                    }
                }
            }
            let attempt = entered.fetch_add(1, Ordering::SeqCst);
            std::thread::sleep(Duration::from_millis(if attempt == 0 { 450 } else { 900 }));
            let raw = serde_json::to_vec(&if attempt == 0 {
                Response::error(Code::NotReady)
            } else {
                Response::success(serde_json::json!({"unexpected_late_reply":true}))
            })
            .unwrap();
            // The second response deliberately arrives after client timeout.
            let _ = write!(
                stream,
                "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                raw.len()
            );
            let _ = stream.write_all(&raw);
        }
    });
    let parent = Instant::now() + Duration::from_secs(5);
    let mut allowances = Vec::new();
    let result =
        submit_with_prequeue_notready(true, Duration::from_millis(900), Some(parent), |io| {
            allowances.push(io);
            cec_api::http::post_blocking_guarded_local_accounted(
                address,
                &cec_api::Request::GetHealth,
                1024,
                io,
                Some(parent),
                || {
                    std::thread::sleep(Duration::from_millis(100));
                    Ok(())
                },
                None::<fn() -> cec_api::Result<()>>,
            )
        });
    server.join().unwrap();
    assert_eq!(result.unwrap_err(), Code::Unavailable);
    assert_eq!(
        allowances.len(),
        2,
        "uncertain timeout cannot authorize a third request"
    );
    assert_eq!(entries.load(Ordering::SeqCst), 2);
    assert_eq!(allowances[0], Duration::from_millis(900));
    assert!(allowances[1] <= Duration::from_millis(450));
    assert!(
        allowances[1] > Duration::from_millis(250),
        "guards are excluded from spent I/O"
    );
}
