use super::*;
const S: u64 = 1_000_000_000;
fn bytes(i: usize, mode: Mode) -> Operation {
    Operation {
        tx: [i as u8; 32],
        payment: vec![i as u8, 17],
        reserve: (mode == Mode::Cec).then(|| vec![19, i as u8]),
        publication: (mode == Mode::Cec).then(|| vec![23, i as u8]),
    }
}
fn offered(mode: Mode) -> Release {
    let mut r = Release::new(mode, 0).unwrap();
    for i in 1..=6 {
        r.offer(i, (i as u64 - 1) * 10 * S).unwrap();
    }
    r.admit(50 * S).unwrap();
    r
}
fn ready_hold(r: &mut Release, i: usize, now: u64, mode: Mode) {
    r.ready(i, now, bytes(i, mode)).unwrap();
    r.enter_hold(i, now).unwrap();
}
#[test]
fn exact_schedule_and_checked_overflow() {
    assert!(valid_schedule(6, 10000, Some(60000), 120));
    for args in [
        (5, 10000, Some(60000), 120),
        (6, 5000, Some(60000), 120),
        (6, 10000, None, 120),
        (6, 10000, Some(60000), 121),
    ] {
        assert!(!valid_schedule(args.0, args.1, args.2, args.3));
    }
    assert!(Release::new(Mode::Cec, u64::MAX - 180 * S).is_ok());
    assert!(Release::new(Mode::Cec, u64::MAX - 180 * S + 1).is_err());
    let r = Release::new(Mode::Cec, 1).unwrap();
    assert_eq!(r.stop_ns(), 180 * S + 1);
    for (i, a) in r.actions().iter().enumerate() {
        assert_eq!(a.scheduled_ns, 1 + i as u64 * 10 * S);
        assert_eq!(a.deadline_ns, 1 + (120 + i as u64 * 10) * S);
    }
}
#[test]
fn six_offers_capacity_before_acquisition_and_separate_states() {
    let mut r = offered(Mode::Cec);
    assert_eq!(r.occupancy(), 3);
    assert_eq!(r.held(), 0);
    assert_eq!(r.actions()[3].phase, Phase::Queued);
    assert_eq!(r.actions()[3].scheduled_ns, 30 * S);
    r.ready(2, 51 * S, bytes(2, Mode::Cec)).unwrap();
    assert_eq!(r.ready_waiting(), 1);
    assert_eq!(r.held(), 0);
    r.enter_hold(2, 52 * S).unwrap();
    assert_eq!(r.held(), 1);
    assert_eq!(r.actions()[1].target_ns, Some(82 * S));
    assert!(r.admit(52 * S).unwrap().is_empty());
    assert_eq!(r.actions().len(), 6);
}
#[test]
fn actual_release_required_before_later_index() {
    let mut r = offered(Mode::BftControl);
    ready_hold(&mut r, 1, 50 * S, Mode::BftControl);
    ready_hold(&mut r, 2, 50 * S, Mode::BftControl);
    assert_eq!(
        r.begin_dispatch(1, 80 * S - 1, &bytes(1, Mode::BftControl)),
        Err("W08_RELEASE_EARLY")
    );
    r.begin_dispatch(1, 80 * S, &bytes(1, Mode::BftControl))
        .unwrap();
    assert_eq!(
        r.begin_dispatch(2, 80 * S, &bytes(2, Mode::BftControl)),
        Err("W08_RELEASE_ORDER")
    );
    r.finish_attempt(1, 81 * S, Some(80 * S), None).unwrap();
    r.begin_dispatch(2, 81 * S, &bytes(2, Mode::BftControl))
        .unwrap();
    assert_eq!(r.actions()[0].released_ns, Some(80 * S));
}
#[test]
fn failed_and_successful_retries_keep_target_bytes_and_bounded_census() {
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 1, 50 * S, Mode::Cec);
    r.begin_dispatch(1, 80 * S, &bytes(1, Mode::Cec)).unwrap();
    r.finish_attempt(1, 81 * S, None, Some("NOT_READY"))
        .unwrap();
    assert_eq!(r.actions()[0].phase, Phase::Held);
    let mut changed = bytes(1, Mode::Cec);
    changed.publication.as_mut().unwrap().push(3);
    assert_eq!(
        r.begin_dispatch(1, 81 * S, &changed),
        Err("W08_EXACT_BYTES_CHANGED")
    );
    r.begin_dispatch(1, 82 * S, &bytes(1, Mode::Cec)).unwrap();
    r.finish_attempt(1, 83 * S, Some(82 * S), Some("RESPONSE_UNAVAILABLE"))
        .unwrap();
    r.admit(83 * S).unwrap();
    assert_eq!(r.occupancy(), 3);
    r.begin_dispatch(1, 84 * S, &bytes(1, Mode::Cec)).unwrap();
    assert_eq!(r.occupancy(), 3);
    r.finish_attempt(1, 85 * S, Some(84 * S), None).unwrap();
    assert_eq!(
        r.begin_dispatch(1, 86 * S, &bytes(1, Mode::Cec)),
        Err("W08_ATTEMPT_BOUND")
    );
    let a = &r.actions()[0];
    assert_eq!(a.target_ns, Some(80 * S));
    assert_eq!(a.attempts.len(), 3);
    assert_eq!(a.attempts[0].error, Some("NOT_READY"));
}
#[test]
fn expiry_of_missing_gate_advances_order_without_releasing_old_bytes() {
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 2, 50 * S, Mode::Cec);
    assert_eq!(
        r.begin_dispatch(2, 80 * S, &bytes(2, Mode::Cec)),
        Err("W08_RELEASE_ORDER")
    );
    r.begin_dispatch(2, 120 * S, &bytes(2, Mode::Cec)).unwrap();
    assert_eq!(r.actions()[0].phase, Phase::Expired);
    assert!(r.actions()[0].attempts.is_empty());
    assert_eq!(r.actions()[1].deadline_ns, 130 * S);
    assert_eq!(r.actions()[1].target_ns, Some(80 * S));
    assert_eq!(r.admit(120 * S).unwrap(), vec![4]);
    assert_eq!(r.actions()[3].deadline_ns, 150 * S);
}
#[test]
fn cancelled_index_advances_but_global_cleanup_preserves_primary_error() {
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 2, 50 * S, Mode::Cec);
    r.cancel(1, 80 * S, "ACQUISITION_CANCELLED").unwrap();
    r.begin_dispatch(2, 80 * S, &bytes(2, Mode::Cec)).unwrap();
    r.cancel_all(81 * S, "PRIMARY").unwrap();
    r.cancel_all(82 * S, "SECONDARY").unwrap();
    assert_eq!(r.primary_error(), Some("PRIMARY"));
    assert_eq!(r.occupancy(), 0);
    assert!(r.actions()[1].operation.is_some());
    assert_eq!(r.actions()[1].attempts.len(), 1);
    r.finish_attempt(2, 83 * S, Some(80 * S), Some("RESPONSE_LOST"))
        .unwrap();
    assert_eq!(r.actions()[1].phase, Phase::Cancelled);
    assert_eq!(r.actions()[1].released_ns, Some(80 * S));
    assert!(r.admit(84 * S).unwrap().is_empty());
}
#[test]
fn deadline_is_exclusive_and_hold_does_not_extend_it() {
    let mut r = offered(Mode::BftControl);
    ready_hold(&mut r, 1, 110 * S, Mode::BftControl);
    assert_eq!(r.actions()[0].target_ns, Some(140 * S));
    assert_eq!(
        r.begin_dispatch(1, 120 * S, &bytes(1, Mode::BftControl)),
        Err("W08_DISPATCH_STATE")
    );
    assert_eq!(r.actions()[0].phase, Phase::Expired);
    assert!(r.actions()[0].operation.is_some());
    r.advance(180 * S).unwrap();
    assert_eq!(r.stop_ns(), 180 * S);
    assert!(r.actions().iter().all(|a| a.phase == Phase::Expired));
}
#[test]
fn late_observation_and_late_dispatch_remain_censored() {
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 1, 50 * S, Mode::Cec);
    r.begin_dispatch(1, 119 * S, &bytes(1, Mode::Cec)).unwrap();
    r.finish_attempt(1, 121 * S, Some(119 * S), None).unwrap();
    assert_eq!(r.actions()[0].phase, Phase::Expired);
    assert_eq!(r.actions()[0].released_ns, Some(119 * S));
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 1, 50 * S, Mode::Cec);
    r.begin_dispatch(1, 119 * S, &bytes(1, Mode::Cec)).unwrap();
    assert_eq!(
        r.finish_attempt(1, 121 * S, Some(120 * S), None),
        Err("W08_LATE_DISPATCH_RETAINED")
    );
    assert_eq!(r.actions()[0].attempts[0].dispatched_ns, Some(120 * S));
    assert_eq!(r.actions()[0].released_ns, None);
}
#[test]
fn mode_stage_and_duplicate_identity_refused_before_hold() {
    let mut r = offered(Mode::BftControl);
    assert_eq!(
        r.ready(1, 50 * S, bytes(1, Mode::Cec)),
        Err("W08_MODE_STAGE")
    );
    r.ready(1, 50 * S, bytes(1, Mode::BftControl)).unwrap();
    assert_eq!(
        r.ready(2, 50 * S, bytes(1, Mode::BftControl)),
        Err("W08_DUPLICATE_TRANSACTION")
    );
    assert_eq!(r.enter_hold(2, 50 * S), Err("W08_READY_REQUIRED"));
    let mut r = offered(Mode::Cec);
    assert_eq!(
        r.ready(1, 50 * S, bytes(1, Mode::BftControl)),
        Err("W08_MODE_STAGE")
    );
    let mut b = bytes(1, Mode::Cec);
    b.payment = vec![0; MAX_BYTES + 1];
    assert_eq!(r.ready(1, 50 * S, b), Err("W08_PAYMENT_BOUND"));
}
#[test]
fn monotonic_order_duplicates_and_unknown_attempt_preserved() {
    let mut r = Release::new(Mode::Cec, 0).unwrap();
    assert!(r.offer(2, 10 * S).is_err());
    r.offer(1, 0).unwrap();
    assert!(r.offer(1, 0).is_err());
    assert!(r.offer(2, 9 * S).is_err());
    r.offer(2, 10 * S).unwrap();
    assert_eq!(r.advance(9 * S), Err("W08_CLOCK_REVERSED"));
    let mut r = offered(Mode::Cec);
    ready_hold(&mut r, 1, 50 * S, Mode::Cec);
    r.begin_dispatch(1, 80 * S, &bytes(1, Mode::Cec)).unwrap();
    assert!(r.begin_dispatch(1, 81 * S, &bytes(1, Mode::Cec)).is_err());
    r.advance(120 * S).unwrap();
    assert_eq!(r.actions()[0].attempts[0].finished_ns, None);
    assert_eq!(r.actions()[0].phase, Phase::Expired);
}

#[test]
fn observed_post_cancel_send_is_retained_as_failure_and_warmup_not_a_slot() {
    let mut r = offered(Mode::BftControl);
    assert_eq!(
        r.ready(0, 50 * S, bytes(0, Mode::BftControl)),
        Err("W08_ACTION_INDEX")
    );
    ready_hold(&mut r, 1, 50 * S, Mode::BftControl);
    r.begin_dispatch(1, 80 * S, &bytes(1, Mode::BftControl))
        .unwrap();
    r.cancel_all(81 * S, "CLEANUP").unwrap();
    assert_eq!(
        r.finish_attempt(1, 83 * S, Some(82 * S), None),
        Err("W08_CANCELLED_DISPATCH_RETAINED")
    );
    assert_eq!(r.actions()[0].phase, Phase::Cancelled);
    assert_eq!(r.actions()[0].released_ns, None);
    assert_eq!(r.actions()[0].attempts[0].dispatched_ns, Some(82 * S));
    assert_eq!(r.primary_error(), Some("CLEANUP"));
}

#[test]
fn cancellation_covers_retry_of_already_released_action() {
    for global in [false, true] {
        let mut r = offered(Mode::Cec);
        ready_hold(&mut r, 1, 50 * S, Mode::Cec);
        r.begin_dispatch(1, 80 * S, &bytes(1, Mode::Cec)).unwrap();
        r.finish_attempt(1, 81 * S, Some(80 * S), None).unwrap();
        r.begin_dispatch(1, 82 * S, &bytes(1, Mode::Cec)).unwrap();
        if global {
            r.cancel_all(83 * S, "STOP").unwrap();
        } else {
            r.cancel(1, 83 * S, "STOP").unwrap();
        }
        assert_eq!(
            r.finish_attempt(1, 85 * S, Some(84 * S), None),
            Err("W08_CANCELLED_DISPATCH_RETAINED")
        );
        assert_eq!(r.actions()[0].released_ns, Some(80 * S));
        assert_eq!(r.actions()[0].attempts[1].dispatched_ns, Some(84 * S));
        assert_eq!(r.actions()[0].phase, Phase::Released);
        assert_eq!(
            r.begin_dispatch(1, 86 * S, &bytes(1, Mode::Cec)),
            Err("W08_CANCELLED")
        );
    }
}
