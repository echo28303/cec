//! Fixed event/scheduling tests only. No monetary or native verification stub.
use super::*;
use std::sync::atomic::AtomicU64;

fn okay<T>(result: Result<T>) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("CONCURRENT_TEST_UNEXPECTED_FAILURE"),
    }
}

fn rejected<T>(result: Result<T>, wanted: &'static str) {
    assert!(
        matches!(result, Err(Failure(code)) if code == wanted),
        "CONCURRENT_TEST_REJECTION"
    );
}

fn window() -> Window {
    okay(Window::new(100))
}

fn record(role: Role, sequence: u64, at: u64, event: Event) -> Record {
    Record {
        role,
        sequence,
        recorded_ns: at,
        event,
    }
}

fn prepared_event() -> Event {
    Event::Prepared {
        index: 1,
        tx: "11".repeat(32),
        bytes: cec_crypto::PAYMENT_BYTES,
        sha256: "22".repeat(32),
    }
}

fn http_event(attempt: u8, admitted: bool) -> HttpObservation {
    HttpObservation {
        attempt,
        started_ns: 120,
        finished_ns: Some(130),
        admitted,
        code: if admitted { None } else { Some("BUSY".into()) },
        invalid_evidence: false,
    }
}

fn admitted_reducer() -> Reducer {
    let mut reducer = okay(Reducer::base(window(), Kind::ConsensusOnly));
    okay(reducer.apply(record(Role::Issuer, 1, 110, prepared_event())));
    okay(reducer.apply(record(
        Role::Issuer,
        2,
        115,
        Event::HttpIntent {
            index: 1,
            attempt: 0,
        },
    )));
    okay(reducer.apply(record(
        Role::Issuer,
        3,
        140,
        Event::HttpFinished {
            index: 1,
            observation: http_event(0, true),
        },
    )));
    reducer
}

fn finish_roles(reducer: &mut Reducer, at: u64) {
    let view = serde_json::to_value(&*reducer).expect("SYNTHETIC_ENCODING");
    for (role, name) in [
        (Role::Scheduler, "scheduler"),
        (Role::Issuer, "issuer"),
        (Role::History, "history"),
        (Role::Recipient, "recipient"),
    ] {
        let sequence = view["role_sequences"][name].as_u64().unwrap_or(0) + 1;
        okay(reducer.apply(record(role, sequence, at, Event::Complete)));
    }
    okay(reducer.finish(at, None));
}

fn apply_next(reducer: &mut Reducer, role: Role, at: u64, event: Event) {
    let view = serde_json::to_value(&*reducer).expect("SYNTHETIC_ENCODING");
    let name = match role {
        Role::Scheduler => "scheduler",
        Role::Issuer => "issuer",
        Role::History => "history",
        Role::Recipient => "recipient",
    };
    let sequence = view["role_sequences"][name].as_u64().unwrap_or(0) + 1;
    okay(reducer.apply(record(role, sequence, at, event)));
}

fn plan_json() -> Value {
    json!({"schema":"cec-concurrent-load-plan-v1","reference_plan_file":"/synthetic/private-plan.json",
        "kind":"real_wallet","measured_actions":12,"arrival_interval_ms":5000,"drain_seconds":120,
        "artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,"observer_roles":2,"retry_rounds":2})
}

#[test]
fn strict_plan_rejects_unknown_fields_and_changed_calibration() {
    let value = plan_json();
    let plan: ConcurrentPlan = serde_json::from_value(value.clone()).expect("SYNTHETIC_PLAN");
    okay(plan.shape());
    for key in [
        "measured_actions",
        "arrival_interval_ms",
        "drain_seconds",
        "artifact_poll_interval_ms",
        "history_poll_interval_ms",
        "observer_roles",
        "retry_rounds",
    ] {
        let mut changed = value.clone();
        changed[key] = json!(0);
        let plan: ConcurrentPlan = serde_json::from_value(changed).expect("SYNTHETIC_PLAN");
        rejected(plan.shape(), "CONCURRENT_CALIBRATION_PLAN");
    }
    let mut changed = value;
    changed["accept_unverified_history"] = json!(true);
    assert!(
        serde_json::from_value::<ConcurrentPlan>(changed).is_err(),
        "STRICT_UNKNOWN_FIELD"
    );
    let mut changed = plan_json();
    changed["kind"] = json!("mock");
    assert!(
        serde_json::from_value::<ConcurrentPlan>(changed).is_err(),
        "STRICT_KIND"
    );
    let mut changed = plan_json();
    changed["offered_interval_ms"] = Value::Null;
    assert!(
        serde_json::from_value::<ConcurrentPlan>(changed).is_err(),
        "LEGACY_EXPLICIT_NULL_FIELD"
    );
}

fn experiment_plan(count: usize, spacing_ms: u64, drain_seconds: u64) -> ConcurrentPlan {
    let mut value = plan_json();
    value["schema"] = json!("cec-concurrent-load-plan-v2");
    value["measured_actions"] = json!(count);
    value["arrival_interval_ms"] = json!(spacing_ms);
    value["drain_seconds"] = json!(drain_seconds);
    serde_json::from_value(value).expect("SYNTHETIC_EXPERIMENT_PLAN")
}

fn sustained_plan(count: usize, spacing_ms: u64, drain_seconds: u64) -> ConcurrentPlan {
    let mut value = plan_json();
    value["schema"] = json!("cec-concurrent-load-plan-v3");
    value["measured_actions"] = json!(count);
    value["arrival_interval_ms"] = json!(spacing_ms);
    value["offered_interval_ms"] = json!(
        u64::try_from(count)
            .ok()
            .and_then(|count| count.checked_mul(spacing_ms))
            .unwrap_or(u64::MAX)
    );
    value["drain_seconds"] = json!(drain_seconds);
    serde_json::from_value(value).expect("SYNTHETIC_SUSTAINED_PLAN")
}

#[test]
fn v3_plan_uses_authenticated_count_and_checked_offered_interval() {
    for count in [1, 59, 60, 61] {
        let plan = sustained_plan(count, 500, 120);
        okay(plan.shape());
        let window = okay(Window::from_plan(100, &plan));
        assert_eq!(window.version, 3);
        assert_eq!(window.count, count);
        assert_eq!(window.end - window.start, count as u64 * 500_000_000);
    }
    rejected(
        sustained_plan(62, 500, 120).shape(),
        "CONCURRENT_SUSTAINED_PLAN",
    );
    let mut mismatch = sustained_plan(60, 500, 120);
    mismatch.offered_interval_ms = Some(29_999);
    rejected(mismatch.shape(), "CONCURRENT_SUSTAINED_PLAN");
    let mut legacy = experiment_plan(2, 500, 120);
    legacy.offered_interval_ms = Some(1000);
    rejected(legacy.shape(), "CONCURRENT_EXPERIMENT_PLAN");
}

#[test]
fn v3_reference_plan_has_its_own_bound_without_widening_v1_v2() {
    let actions = |count: usize| {
        (0..count)
            .map(|index| {
                json!({"sample":if index == 0 {"warmup"} else {"measured"},
                    "sender_config":format!("/public-synthetic/sender-{index}.json"),
                    "recipient_config":if index == 0 {"/public-synthetic/r00.json".to_owned()} else {"/public-synthetic/r-measured.json".to_owned()},
                    "request_file":format!("/public-synthetic/request-{index}.json"),
                    "deadline_seconds":120,"depends_on":null})
            })
            .collect::<Vec<_>>()
    };
    for (schema, count, drain, accepted) in [
        ("cec-wallet-end-to-end-plan-v1", 17, Value::Null, false),
        ("cec-wallet-end-to-end-plan-v2", 17, json!(120), false),
        ("cec-wallet-end-to-end-plan-v3", 62, json!(120), true),
        ("cec-wallet-end-to-end-plan-v3", 63, json!(120), false),
    ] {
        let mut value = json!({"schema":schema,"run_directory":"/public-synthetic/run",
            "run_id":"a".repeat(32),"run_manifest_sha256":"b".repeat(64),
            "output_directory":"/public-synthetic/run/trace","poll_interval_ms":1000,
            "max_polls_per_action":120,"artifact_timeout_ms":2000,"max_exact_retries":2,
            "actions":actions(count)});
        if !drain.is_null() {
            value["drain_seconds"] = drain;
        }
        let plan: Plan = serde_json::from_value(value).expect("SYNTHETIC_REFERENCE_PLAN");
        assert_eq!(plan.shape().is_ok(), accepted);
    }
}

#[test]
fn clock_bridge_is_a_checked_monotonic_bracket() {
    let bridge = okay(ClockBridge::capture(Instant::now()));
    okay(bridge.validate());
    assert_eq!(bridge.clock_name, "CLOCK_MONOTONIC");
    assert_eq!(
        bridge.bracket_width_ns,
        bridge.monotonic_after_ns - bridge.monotonic_before_ns
    );
    assert!(bridge.monotonic_before_ns >= bridge.rust_relative_marker_ns);
}

#[test]
fn concurrent_adapter_rejects_valid_sequential_v2_reference_plan() {
    // Exercise the same first validation stage as validate(&Run), without
    // inventing a genesis, wallet, lock or native verification token.
    for mut adapter in [
        serde_json::from_value::<ConcurrentPlan>(plan_json()).expect("SYNTHETIC_PLAN"),
        experiment_plan(2, 100, 30),
    ] {
        for kind in [Kind::RealWallet, Kind::ConsensusOnly] {
            adapter.kind = kind;
            let actions: Vec<_> = (0..=adapter.measured_actions)
                .map(|index| {
                    json!({"sample":if index == 0 {"warmup"} else {"measured"},
                        "sender_config":format!("/public-synthetic/sender-{index}.json"),
                        "recipient_config":format!("/public-synthetic/recipient-{index}.json"),
                        "request_file":format!("/public-synthetic/request-{index}.json"),
                        "deadline_seconds":120,"depends_on":null})
                })
                .collect();
            let mut plan: Plan = serde_json::from_value(json!({
                "schema":"cec-wallet-end-to-end-plan-v1",
                "run_directory":"/public-synthetic/run","run_id":"a".repeat(32),
                "run_manifest_sha256":"b".repeat(64),
                "output_directory":"/public-synthetic/run/trace","poll_interval_ms":1000,
                "max_polls_per_action":120,"artifact_timeout_ms":2000,
                "max_exact_retries":2,"actions":actions
            }))
            .expect("SYNTHETIC_REFERENCE_PLAN");
            okay(plan.shape());
            okay(adapter.validate_reference_plan(&plan));
            plan.schema = "cec-wallet-end-to-end-plan-v2".into();
            plan.drain_seconds = Some(30);
            okay(plan.shape());
            rejected(
                adapter.validate_reference_plan(&plan),
                "CONCURRENT_POPULATION",
            );
        }
    }
}

#[test]
fn bounded_experiment_inputs_preserve_the_legacy_contract() {
    for plan in [experiment_plan(1, 1, 1), experiment_plan(15, 5000, 120)] {
        okay(plan.shape());
    }
    for plan in [
        experiment_plan(0, 1, 1),
        experiment_plan(16, 1, 1),
        experiment_plan(1, 0, 1),
        experiment_plan(1, 5001, 1),
        experiment_plan(1, 1, 0),
        experiment_plan(1, 1, 121),
    ] {
        rejected(plan.shape(), "CONCURRENT_EXPERIMENT_PLAN");
    }
    let mut changed = experiment_plan(3, 100, 2);
    changed.schema = "cec-concurrent-load-plan-v1".into();
    rejected(changed.shape(), "CONCURRENT_CALIBRATION_PLAN");
    changed.schema = "cec-concurrent-load-plan-v2".into();
    changed.retry_rounds = 3;
    rejected(changed.shape(), "CONCURRENT_EXPERIMENT_PLAN");
}

#[test]
fn shortened_drain_censors_at_the_declared_stop_without_extending_actions() {
    let plan = experiment_plan(3, 100, 2);
    let w = okay(Window::from_plan(100, &plan));
    assert_eq!(okay(w.scheduled(3)), 200_000_100);
    assert_eq!(w.end, 300_000_100);
    assert_eq!(w.stop, 2_300_000_100);
    for index in 1..=3 {
        assert_eq!(okay(w.deadline(index)), 2_300_000_100);
    }
    rejected(w.scheduled(4), "ACTION_INDEX");
    rejected(Window::from_plan(u64::MAX, &plan), "CLOCK_BOUND");
}

#[test]
fn largest_bounded_population_retains_individual_deadlines() {
    let plan = experiment_plan(15, 5000, 120);
    let w = okay(Window::from_plan(100, &plan));
    assert_eq!(okay(w.scheduled(15)), 70_000_000_100);
    assert_eq!(okay(w.deadline(1)), 120_000_000_100);
    assert_eq!(okay(w.deadline(15)), 190_000_000_100);
    assert_eq!(w.end, 75_000_000_100);
    assert_eq!(w.stop, 195_000_000_100);
}

#[test]
fn bounded_population_census_counts_unsubmitted_work_without_successes() {
    let plan = experiment_plan(3, 1, 1);
    let w = okay(Window::from_plan(100, &plan));
    let mut reducer = okay(Reducer::base(w, Kind::ConsensusOnly));
    let mut invalid = okay(Reducer::base(w, Kind::ConsensusOnly));
    rejected(
        invalid.apply(record(
            Role::Scheduler,
            1,
            w.start,
            Event::Offered {
                index: 4,
                scheduled_ns: w.start,
            },
        )),
        "ACTION_INDEX",
    );
    for index in 1..=3 {
        let at = okay(w.scheduled(index));
        okay(reducer.apply(record(
            Role::Scheduler,
            (index * 2 - 1) as u64,
            at,
            Event::Offered {
                index,
                scheduled_ns: at,
            },
        )));
        okay(reducer.apply(record(
            Role::Scheduler,
            (index * 2) as u64,
            at + 3,
            Event::Enqueued {
                index,
                started_ns: at + 1,
                finished_ns: at + 2,
                accepted: false,
            },
        )));
    }
    finish_roles(&mut reducer, w.stop + 1);
    let summary = reducer.summary();
    assert_eq!(summary["schema"], "cec-concurrent-load-summary-v2");
    assert_eq!(summary["planned"], 3);
    assert_eq!(summary["offers_recorded"], 3);
    assert_eq!(summary["client_queue_full"], 3);
    assert_eq!(summary["submission_event_census_complete"], true);
    assert_eq!(summary["actual_not_submitted"], 3);
    assert_eq!(summary["known_logical_submissions"], 0);
    assert_eq!(summary["final"], 0);
    let trace = serde_json::to_value(reducer).expect("SYNTHETIC_TRACE");
    assert_eq!(trace["schema"], "cec-concurrent-load-trace-v2");
    assert_eq!(trace["bounds"]["calibration_only"], false);
    assert_eq!(trace["bounds"]["arrival_queue"], 3);
    assert_eq!(trace["bounds"]["observation_queue"], 4);
    assert_eq!(trace["bounds"]["capacity_or_steady_state_claim"], false);
}

#[test]
fn deadlines_follow_scheduled_arrival_without_common_extension() {
    let w = window();
    assert!(
        okay(w.scheduled(1)) == 100 && okay(w.scheduled(12)) == 55_000_000_100,
        "ARRIVAL_SCHEDULE"
    );
    assert!(
        okay(w.deadline(1)) == 120_000_000_100 && okay(w.deadline(12)) == 175_000_000_100,
        "ACTION_CUTOFF"
    );
    assert!(
        w.end == 60_000_000_100 && w.stop == 180_000_000_100,
        "DRAIN_CUTOFF"
    );
    rejected(w.deadline(0), "ACTION_INDEX");
    rejected(w.deadline(13), "ACTION_INDEX");
    rejected(Window::new(u64::MAX), "CLOCK_BOUND");
}

#[test]
fn reducer_rejects_role_sequence_and_clock_misuse() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    rejected(
        reducer.apply(record(Role::History, 1, 100, prepared_event())),
        "ROLE_EVENT_AUTHORITY",
    );
    rejected(
        reducer.apply(record(Role::Issuer, 2, 100, prepared_event())),
        "EVENT_SEQUENCE_GAP_OR_REPEAT",
    );
    okay(reducer.apply(record(Role::Issuer, 1, 110, prepared_event())));
    rejected(
        reducer.apply(record(Role::Issuer, 1, 120, Event::Complete)),
        "EVENT_SEQUENCE_GAP_OR_REPEAT",
    );
    rejected(
        reducer.apply(record(Role::Issuer, 2, 109, Event::Complete)),
        "ROLE_CLOCK_REVERSAL",
    );
    okay(reducer.apply(record(Role::Issuer, 2, 120, Event::Complete)));
    rejected(
        reducer.apply(record(Role::Issuer, 3, 130, Event::Complete)),
        "ROLE_EVENT_AUTHORITY",
    );
}

#[test]
fn reducer_accepts_cross_role_queue_confirmation_interleaving() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    okay(reducer.apply(record(
        Role::Scheduler,
        1,
        100,
        Event::Offered {
            index: 1,
            scheduled_ns: 100,
        },
    )));
    okay(reducer.apply(record(Role::Issuer, 1, 115, Event::Dequeued { index: 1 })));
    okay(reducer.apply(record(
        Role::Scheduler,
        2,
        120,
        Event::Enqueued {
            index: 1,
            started_ns: 110,
            finished_ns: 118,
            accepted: true,
        },
    )));
    let view = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        view["actions"][0]["dequeued_ns"] == 115 && view["actions"][0]["enqueue_bracket"][1] == 118,
        "QUEUE_ORDER"
    );
}

#[test]
fn full_arrival_queue_does_not_invent_http() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    okay(reducer.apply(record(
        Role::Scheduler,
        1,
        100,
        Event::Offered {
            index: 1,
            scheduled_ns: 100,
        },
    )));
    okay(reducer.apply(record(
        Role::Scheduler,
        2,
        120,
        Event::Enqueued {
            index: 1,
            started_ns: 110,
            finished_ns: 118,
            accepted: false,
        },
    )));
    rejected(
        reducer.apply(record(Role::Issuer, 1, 130, Event::Dequeued { index: 1 })),
        "CLIENT_DEQUEUE",
    );
    finish_roles(&mut reducer, 200);
    let summary = reducer.summary();
    assert!(
        summary["client_queue_full"] == 1 && summary["known_http_attempts"] == 0,
        "QUEUE_CENSUS"
    );
}

#[test]
fn interrupted_http_intent_keeps_effective_population_unknown() {
    let mut reducer = okay(Reducer::base(window(), Kind::ConsensusOnly));
    okay(reducer.apply(record(Role::Issuer, 1, 110, prepared_event())));
    okay(reducer.apply(record(
        Role::Issuer,
        2,
        115,
        Event::HttpIntent {
            index: 1,
            attempt: 0,
        },
    )));
    okay(reducer.finish(200, Some("TEST_INTERRUPTION")));
    let summary = reducer.summary();
    assert!(
        summary["known_http_attempts"] == 0 && summary["submission_event_census_complete"] == false,
        "INCOMPLETE_CENSUS"
    );
    assert!(
        summary["actual_not_submitted"].is_null()
            && summary["effective_unresolved_submitted"].is_null()
            && summary["observed_drain_ns"].is_null(),
        "UNKNOWN_POPULATION"
    );
}

#[test]
fn expired_before_dispatch_clears_intent_without_request() {
    let mut reducer = okay(Reducer::base(window(), Kind::ConsensusOnly));
    okay(reducer.apply(record(Role::Issuer, 1, 110, prepared_event())));
    okay(reducer.apply(record(
        Role::Issuer,
        2,
        115,
        Event::HttpIntent {
            index: 1,
            attempt: 0,
        },
    )));
    okay(reducer.apply(record(
        Role::Issuer,
        3,
        120,
        Event::HttpNotDispatched {
            index: 1,
            attempt: 0,
        },
    )));
    finish_roles(&mut reducer, 200);
    let summary = reducer.summary();
    assert!(summary["known_http_attempts"] == 0, "INTENT_NOT_HTTP");
}

#[test]
fn complete_arrival_and_dispatch_census_can_report_empty_submitted_population() {
    let w = window();
    let mut reducer = okay(Reducer::base(w, Kind::RealWallet));
    for index in 1..=COUNT {
        let at = okay(w.scheduled(index));
        let sequence = (index as u64 - 1) * 2;
        okay(reducer.apply(record(
            Role::Scheduler,
            sequence + 1,
            at,
            Event::Offered {
                index,
                scheduled_ns: at,
            },
        )));
        okay(reducer.apply(record(
            Role::Scheduler,
            sequence + 2,
            at + 2,
            Event::Enqueued {
                index,
                started_ns: at,
                finished_ns: at + 1,
                accepted: true,
            },
        )));
    }
    for index in 1..=COUNT {
        let sequence = (index as u64 - 1) * 2;
        let at = w.stop + sequence;
        okay(reducer.apply(record(
            Role::Issuer,
            sequence + 1,
            at + 3,
            Event::Dequeued { index },
        )));
        okay(reducer.apply(record(
            Role::Issuer,
            sequence + 2,
            at + 4,
            Event::Outcome {
                index,
                outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
                code: None,
            },
        )));
    }
    finish_roles(&mut reducer, w.stop + COUNT as u64 * 2 + 4);
    let summary = reducer.summary();
    assert!(
        summary["submission_event_census_complete"] == true
            && summary["actual_not_submitted"] == COUNT
            && summary["known_http_attempts"] == 0,
        "COMPLETE_EMPTY_CENSUS"
    );
}

#[test]
fn invalid_submit_evidence_is_distinct_from_retryable_busy() {
    okay(http_event(0, false).validate());
    let mut invalid = http_event(0, true);
    invalid.invalid_evidence = true;
    rejected(invalid.validate(), "INVALID_SUBMIT_EVIDENCE");
    let mut rejected_payment = http_event(0, false);
    rejected_payment.code = Some("WRONG_CONTEXT".into());
    rejected(
        rejected_payment.validate(),
        "UNEXPECTED_VALID_PAYMENT_REJECTION",
    );
}

#[test]
fn successful_cli_return_still_retains_remote_submit_rejection_code() {
    let timings = json!({"error_code":null,"offsets_ns":{"submit_request_started":120,"submit_request_complete":130}});
    for (code, expected) in [
        ("BUSY", None),
        ("INVALID_REMOTE_EVIDENCE", Some("INVALID_SUBMIT_EVIDENCE")),
        ("WRONG_CONTEXT", Some("UNEXPECTED_VALID_PAYMENT_REJECTION")),
    ] {
        let outcome = cli::Outcome {
            value: json!({"admission_reported":false,"code":code}),
            exit_code: 1,
        };
        let observation =
            http_from_command(&timings, Some(&outcome)).expect("HTTP_BOUNDARY_PRESENT");
        assert!(
            observation.code.as_deref() == Some(code),
            "CLI_REMOTE_CODE_RETAINED"
        );
        match expected {
            Some(code) => rejected(observation.validate(), code),
            None => okay(observation.validate()),
        }
    }
}

#[test]
fn real_command_http_survives_later_pending_readback_failure() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    okay(reducer.apply(record(
        Role::Issuer,
        1,
        110,
        Event::CommandStarted { index: 1 },
    )));
    okay(reducer.apply(record(
        Role::Issuer,
        2,
        140,
        Event::CommandFinished {
            index: 1,
            timings: json!({"offsets_ns":{"wallet_journal_sync_complete":115}}),
            http: Some(http_event(0, true)),
            tx: Some("11".repeat(32)),
        },
    )));
    okay(reducer.apply(record(
        Role::Issuer,
        3,
        150,
        Event::Failed {
            index: Some(1),
            code: "EXACT_JOURNAL_BYTES_UNAVAILABLE",
        },
    )));
    okay(reducer.finish(160, Some("EXACT_JOURNAL_BYTES_UNAVAILABLE")));
    let summary = reducer.summary();
    assert!(
        summary["known_logical_submissions"] == 1
            && summary["known_http_attempts"] == 1
            && summary["known_unresolved_submitted"] == 1,
        "PRESERVED_HTTP_CENSUS"
    );
    assert!(
        summary["observed_drain_ns"].is_null(),
        "FAILED_READBACK_NOT_DRAINED"
    );
}

#[test]
fn command_interruption_stays_null_without_fictitious_completion() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    okay(reducer.apply(record(
        Role::Issuer,
        1,
        110,
        Event::CommandStarted { index: 1 },
    )));
    okay(reducer.finish(150, Some("TEST_INTERRUPTION")));
    let view = serde_json::to_value(&reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        view["actions"][0]["command_in_flight"] == true
            && view["actions"][0]["finished_ns"].is_null(),
        "INTERRUPTED_NULL"
    );
    assert!(
        reducer.summary()["submission_event_census_complete"] == false,
        "INTERRUPTED_CENSUS"
    );
}

#[test]
fn exact_deadline_is_eligible_and_late_observation_stays_censored() {
    for late in [false, true] {
        let mut reducer = admitted_reducer();
        let deadline = okay(window().deadline(1));
        for (sequence, kind) in [
            "final_verified",
            "checkpoint_inclusion_verified",
            "target_notes_spendable",
        ]
        .into_iter()
        .enumerate()
        {
            let at = deadline + u64::from(late);
            okay(reducer.apply(record(
                Role::Recipient,
                sequence as u64 + 1,
                at,
                Event::Mark {
                    index: 1,
                    kind,
                    at_ns: at,
                },
            )));
        }
        let pass = reducer.apply(record(
            Role::Recipient,
            4,
            deadline + 2,
            Event::Outcome {
                index: 1,
                outcome: "PASS",
                code: None,
            },
        ));
        if late {
            rejected(pass, "FALSE_ACTION_PASS");
        } else {
            okay(pass);
        }
        let summary = reducer.summary();
        assert!(
            summary["spendable"] == usize::from(!late),
            "DEADLINE_CENSORING"
        );
        let view = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
        assert!(
            view["actions"][0]["marks"]["target_notes_spendable"] == deadline + u64::from(late),
            "LATE_MARK_RETAINED"
        );
    }
}

#[test]
fn invalid_identity_or_unsubmitted_milestone_cannot_pass() {
    let mut empty = okay(Reducer::base(window(), Kind::RealWallet));
    rejected(
        empty.apply(record(
            Role::Recipient,
            1,
            100,
            Event::Mark {
                index: 1,
                kind: "final_verified",
                at_ns: 100,
            },
        )),
        "UNSUBMITTED_MILESTONE",
    );
    let mut reducer = admitted_reducer();
    rejected(
        reducer.apply(record(
            Role::Issuer,
            4,
            150,
            Event::Prepared {
                index: 1,
                tx: "33".repeat(32),
                bytes: cec_crypto::PAYMENT_BYTES,
                sha256: "22".repeat(32),
            },
        )),
        "ACTION_TX_CHANGED",
    );
    rejected(
        reducer.apply(record(
            Role::Recipient,
            1,
            160,
            Event::Mark {
                index: 1,
                kind: "final_verified",
                at_ns: 100,
            },
        )),
        "MILESTONE_BEFORE_SUBMISSION",
    );
    let evidence = Event::Artifact {
        index: 1,
        kind: "receipt",
        bytes: 200,
        sha256: "33".repeat(32),
    };
    okay(reducer.apply(record(Role::Recipient, 1, 160, evidence)));
    rejected(
        reducer.apply(record(
            Role::Recipient,
            2,
            170,
            Event::Artifact {
                index: 1,
                kind: "receipt",
                bytes: 200,
                sha256: "44".repeat(32),
            },
        )),
        "ARTIFACT_CHANGED",
    );
}

#[test]
fn standalone_and_receipt_rc_digests_are_separate_authenticated_observations() {
    let mut reducer = admitted_reducer();
    okay(reducer.apply(record(
        Role::Recipient,
        1,
        160,
        Event::Artifact {
            index: 1,
            kind: "reserve_certificate",
            bytes: 200,
            sha256: "33".repeat(32),
        },
    )));
    okay(reducer.apply(record(
        Role::Recipient,
        2,
        170,
        Event::Artifact {
            index: 1,
            kind: "receipt_reserve_certificate",
            bytes: 200,
            sha256: "44".repeat(32),
        },
    )));
    let view = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        view["actions"][0]["artifacts"]
            .as_object()
            .is_some_and(|v| v.len() == 2),
        "DISTINCT_RC_RECORDS"
    );
}

#[test]
fn slow_observer_retains_due_lag_and_late_work_without_stopping_arrival_records() {
    let mut reducer = admitted_reducer();
    okay(reducer.apply(record(
        Role::Recipient,
        1,
        150,
        Event::ObservationDequeued {
            index: 1,
            tx_id_hex: None,
        },
    )));
    let second = okay(window().scheduled(2));
    okay(reducer.apply(record(
        Role::Scheduler,
        1,
        second,
        Event::Offered {
            index: 2,
            scheduled_ns: second,
        },
    )));
    okay(reducer.apply(record(
        Role::Scheduler,
        2,
        second + 2,
        Event::Enqueued {
            index: 2,
            started_ns: second,
            finished_ns: second + 1,
            accepted: true,
        },
    )));
    let deadline = okay(window().deadline(1));
    okay(reducer.apply(record(
        Role::Recipient,
        2,
        deadline + 1,
        Event::ObserverTurn {
            index: 1,
            poll: 1,
            due_ns: 200,
            started_ns: deadline + 1,
            active_actions: 1,
            shared_height: 1,
        },
    )));
    okay(reducer.apply(record(
        Role::Recipient,
        3,
        deadline + 2,
        Event::Mark {
            index: 1,
            kind: "final_verified",
            at_ns: deadline + 2,
        },
    )));
    let view = serde_json::to_value(&reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        view["actions"][1]["offered_ns"] == second
            && view["actions"][0]["observer_turns"][0]["due_lag_ns"] == deadline + 1 - 200,
        "OBSERVER_LAG_RECORDED"
    );
    assert!(reducer.summary()["final"] == 0, "LATE_NOT_ELIGIBLE");
}

#[test]
fn control_inclusion_and_recipient_readiness_remain_distinct_clocks() {
    let mut reducer = admitted_reducer();
    for (sequence, kind, at) in [
        (1, "checkpoint_inclusion_verified", 150),
        (2, "final_verified", 150),
        (3, "native_recipient_verified", 190),
        (4, "target_notes_spendable", 190),
    ] {
        okay(reducer.apply(record(
            Role::Recipient,
            sequence,
            at,
            Event::Mark {
                index: 1,
                kind,
                at_ns: at,
            },
        )));
    }
    let summary = reducer.summary();
    assert!(
        summary["latencies_submit_to_authenticated_observation"]["final_verified"]["median_ns"]
            == 30
            && summary["latencies_submit_to_authenticated_observation"]["native_recipient_verified"]
                ["median_ns"]
                == 70,
        "CONTROL_CLOCK_DISTINCTION"
    );
}

#[test]
fn delivery_requires_durable_before_reducer_clock() {
    let mut reducer = okay(Reducer::base(window(), Kind::RealWallet));
    rejected(
        reducer.delivered(
            Delivery {
                record: record(Role::Issuer, 1, 100, prepared_event()),
                persisted_ns: 99,
            },
            120,
        ),
        "DELIVERY_CLOCK",
    );
    rejected(
        reducer.delivered(
            Delivery {
                record: record(Role::Issuer, 1, 100, prepared_event()),
                persisted_ns: 130,
            },
            120,
        ),
        "DELIVERY_CLOCK",
    );
    okay(reducer.delivered(
        Delivery {
            record: record(Role::Issuer, 1, 100, prepared_event()),
            persisted_ns: 110,
        },
        120,
    ));
    let view = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        view["journal_deliveries"][0]["persisted_ns"] == 110
            && view["journal_deliveries"][0]["reducer_received_ns"] == 120,
        "DELIVERY_CLOCKS"
    );
}

struct Scratch(PathBuf);
impl Scratch {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let project = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .expect("TEST_PROJECT");
        let local = project.join(".local");
        assert!(local.is_dir(), "TEST_LOCAL_REQUIRED");
        let path = local.join(format!(
            "concurrent-source-test-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("TEST_DIRECTORY");
        Self(path)
    }
    fn records(&self, role: &str) -> Vec<Value> {
        let raw = fs::read(self.0.join(format!("{role}.jsonl"))).expect("TEST_JOURNAL_READ");
        raw.split(|b| *b == b'\n')
            .filter(|line| !line.is_empty())
            .map(|line| serde_json::from_slice(line).expect("TEST_JOURNAL_ENCODING"))
            .collect()
    }
}
impl Drop for Scratch {
    fn drop(&mut self) {
        // Positively identified fixed synthetic files only; preserve unexpected files.
        for role in ["scheduler", "issuer", "history", "recipient"] {
            let _ = fs::remove_file(self.0.join(format!("{role}.jsonl")));
        }
        let _ = fs::remove_dir(&self.0);
    }
}

#[test]
fn full_reducer_queue_preserves_durable_failed_delivery() {
    let scratch = Scratch::new();
    let cancelled = AtomicBool::new(false);
    let (tx, _rx) = mpsc::sync_channel(1);
    let mut journal = okay(Journal::new(
        &scratch.0,
        Role::History,
        Instant::now(),
        tx,
        &cancelled,
    ));
    okay(journal.emit(Event::Phase {
        index: None,
        kind: "test_phase",
        started_ns: 0,
        finished_ns: 0,
        code: "TEST",
    }));
    rejected(journal.emit(Event::Complete), "REDUCER_QUEUE_UNAVAILABLE");
    assert!(cancelled.load(Ordering::SeqCst), "QUEUE_FAILURE_CANCELS");
    let records = scratch.records("history");
    assert!(
        records.len() == 2 && records[1]["event"]["event"] == "complete",
        "DURABLE_EVENT_NOT_DROPPED"
    );
}

#[test]
fn observer_journal_progresses_while_sender_is_blocked() {
    let scratch = Scratch::new();
    let origin = Instant::now();
    let cancelled = AtomicBool::new(false);
    let (events_tx, events_rx) = mpsc::sync_channel(8);
    let issuer = okay(Journal::new(
        &scratch.0,
        Role::Issuer,
        origin,
        events_tx.clone(),
        &cancelled,
    ));
    let observer = okay(Journal::new(
        &scratch.0,
        Role::History,
        origin,
        events_tx,
        &cancelled,
    ));
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    thread::scope(|scope| {
        let sender = scope.spawn(move || {
            role_run(issuer, |journal| {
                journal.emit(Event::CommandStarted { index: 1 })?;
                checked(
                    release_rx.recv_timeout(Duration::from_secs(2)),
                    "TEST_SENDER_TIMEOUT",
                )?;
                journal.emit(Event::CommandFinished {
                    index: 1,
                    timings: json!({}),
                    http: None,
                    tx: None,
                })
            })
        });
        let first = events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TEST_FIRST_EVENT");
        assert!(
            matches!(first.record.event, Event::CommandStarted { index: 1 }),
            "SENDER_STARTED"
        );
        let history = scope.spawn(move || {
            role_run(observer, |journal| {
                let at = ns(origin);
                journal.emit(Event::Phase {
                    index: None,
                    kind: "test_observer_progress",
                    started_ns: at,
                    finished_ns: at,
                    code: "TEST",
                })
            })
        });
        let second = events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TEST_OBSERVER_EVENT");
        assert!(
            matches!(
                second.record.event,
                Event::Phase {
                    kind: "test_observer_progress",
                    ..
                }
            ),
            "OBSERVER_PRECEDES_SENDER_COMPLETION"
        );
        assert!(
            scratch.records("issuer").len() == 1 && !scratch.records("history").is_empty(),
            "DURABLE_CONCURRENT_PROGRESS"
        );
        release_tx.send(()).expect("TEST_RELEASE");
        okay(sender.join().expect("TEST_SENDER_JOIN"));
        okay(history.join().expect("TEST_OBSERVER_JOIN"));
    });
}

#[test]
fn versioned_census_grace_is_bounded_and_does_not_extend_observation_deadlines() {
    let window = okay(Window::bounded(0, 3, 100_000_000, 2_000_000_000, false));
    assert_eq!(okay(window.deadline(1)), 2_300_000_000);
    assert_eq!(okay(window.census_deadline()), 122_300_000_000);
    okay(window.check_issuer_wait(window.stop, false));
    rejected(
        window.check_issuer_wait(okay(window.census_deadline()), false),
        "ISSUER_CENSUS_LIMIT",
    );
    okay(window.check_issuer_wait(okay(window.census_deadline()), true));
    let legacy = okay(Window::new(0));
    assert_eq!(okay(legacy.census_deadline()), legacy.stop);
    rejected(
        legacy.check_issuer_wait(legacy.stop, false),
        "ISSUER_NOT_COMPLETE_AT_CUTOFF",
    );
    rejected(
        Window::bounded(u64::MAX - ISSUER_CENSUS_NS, 1, 1, 1, false),
        "CLOCK_BOUND",
    );
}

#[test]
fn delayed_issuer_handoff_records_late_http_and_censors_without_recipient_work() {
    // Real bounded threads/channels/fsynced journals, but public structural
    // command/payment bytes only: no native payment or verifier is substituted.
    let scratch = Scratch::new();
    let origin = Instant::now();
    let window = okay(Window::bounded(0, 1, 1_000_000, 1_000_000_000, false));
    let cancelled = AtomicBool::new(false);
    let (events_tx, events_rx) = mpsc::sync_channel(16);
    let issuer = okay(Journal::new(
        &scratch.0,
        Role::Issuer,
        origin,
        events_tx.clone(),
        &cancelled,
    ));
    let recipient = okay(Journal::new(
        &scratch.0,
        Role::Recipient,
        origin,
        events_tx,
        &cancelled,
    ));
    let (release_tx, release_rx) = mpsc::sync_channel(1);
    let (pending_tx, pending_rx) = mpsc::sync_channel(2);
    thread::scope(|scope| {
        let sender = scope.spawn(move || {
            role_run(issuer, |journal| {
                journal.emit(Event::CommandStarted { index: 1 })?;
                checked(
                    release_rx.recv_timeout(Duration::from_secs(3)),
                    "TEST_SENDER_TIMEOUT",
                )?;
                let bytes = vec![0; cec_crypto::PAYMENT_BYTES];
                let tx = cec_crypto::transaction_id(&bytes);
                let started_ns = ns(origin);
                journal.emit(Event::CommandFinished {
                    index: 1,
                    timings: json!({"offsets_ns":{"submit_request_started":started_ns,
                    "submit_request_complete":started_ns}}),
                    http: Some(HttpObservation {
                        attempt: 0,
                        started_ns,
                        finished_ns: Some(started_ns),
                        admitted: true,
                        code: None,
                        invalid_evidence: false,
                    }),
                    tx: Some(hex::encode(tx)),
                })?;
                journal.emit(Event::Prepared {
                    index: 1,
                    tx: hex::encode(tx),
                    bytes: bytes.len(),
                    sha256: sha(&bytes),
                })?;
                journal.emit(Event::ObservationQueueIntent {
                    index: 1,
                    tx_id_hex: None,
                })?;
                let started_ns = ns(origin);
                checked(
                    pending_tx.try_send(PendingMessage::Payment(Pending {
                        index: 1,
                        tx,
                        bytes,
                    })),
                    "TEST_PENDING_QUEUE",
                )?;
                journal.emit(Event::ObservationEnqueued {
                    index: 1,
                    tx_id_hex: None,
                    started_ns,
                    finished_ns: ns(origin),
                    accepted: true,
                })?;
                checked(
                    pending_tx.try_send(PendingMessage::IssuerComplete),
                    "TEST_PENDING_QUEUE",
                )
            })
        });
        let first = events_rx
            .recv_timeout(Duration::from_secs(2))
            .expect("TEST_FIRST_COMMAND");
        assert!(matches!(
            first.record.event,
            Event::CommandStarted { index: 1 }
        ));
        assert!(first.record.recorded_ns < window.stop);
        assert!(pause_until(origin, window.stop, &cancelled));
        okay(window.check_issuer_wait(ns(origin), false));
        release_tx.send(()).expect("TEST_RELEASE");
        okay(role_run(recipient, |journal| {
            let mut census = PendingCensus::new();
            for _ in 0..2 {
                let message = checked(
                    pending_rx.recv_timeout(Duration::from_secs(3)),
                    "TEST_PENDING_TIMEOUT",
                )?;
                require(
                    census.receive(message, journal, window, origin)?.is_none(),
                    "LATE_RECIPIENT_WORK_STARTED",
                )?;
            }
            require(census.issuer_done, "TEST_CENSUS_INCOMPLETE")?;
            window.check_issuer_wait(ns(origin), census.issuer_done)
        }));
        okay(sender.join().expect("TEST_SENDER_PANIC"));
    });
    assert!(!cancelled.load(Ordering::SeqCst));
    let issuer = scratch.records("issuer");
    let command = &issuer[1]["event"];
    assert!(
        command["http"]["started_ns"]
            .as_u64()
            .is_some_and(|at| at >= window.stop)
    );
    assert_eq!(
        issuer.last().expect("TEST_ISSUER_COMPLETE")["event"]["event"],
        "complete"
    );
    let recipient = scratch.records("recipient");
    assert_eq!(recipient.len(), 3);
    assert_eq!(recipient[0]["event"]["event"], "observation_dequeued");
    assert_eq!(recipient[1]["event"]["outcome"], "TIMED_OUT");
    assert_eq!(recipient[2]["event"]["event"], "complete");
}

fn assert_primary_failure(reducer: &Reducer, code: &str, outcome: &str) {
    let value = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
    assert!(
        value["actions"][0]["failure_code"] == code && value["actions"][0]["outcome"] == outcome,
        "PRIMARY_FAILURE_MUST_SURVIVE"
    );
}

#[test]
fn primary_invalid_failure_survives_later_cancellation() {
    let mut reducer = admitted_reducer();
    okay(reducer.apply(record(
        Role::Recipient,
        1,
        150,
        Event::Failed {
            index: Some(1),
            code: "INVALID_RECEIPT_CERTIFICATES",
        },
    )));
    okay(reducer.apply(record(
        Role::Issuer,
        4,
        160,
        Event::Failed {
            index: Some(1),
            code: "ROLE_CANCELLED",
        },
    )));
    assert_primary_failure(&reducer, "INVALID_RECEIPT_CERTIFICATES", "INVALID_EVIDENCE");
    assert!(
        reducer.summary()["invalid_evidence"] == 1,
        "INVALID_CENSUS_RETAINED"
    );
}

#[test]
fn primary_invalid_failure_supersedes_earlier_cancellation() {
    let mut reducer = admitted_reducer();
    okay(reducer.apply(record(
        Role::Issuer,
        4,
        150,
        Event::Failed {
            index: Some(1),
            code: "ROLE_CANCELLED",
        },
    )));
    okay(reducer.apply(record(
        Role::Recipient,
        1,
        160,
        Event::Failed {
            index: Some(1),
            code: "INVALID_RECEIPT_CERTIFICATES",
        },
    )));
    assert_primary_failure(&reducer, "INVALID_RECEIPT_CERTIFICATES", "INVALID_EVIDENCE");
    assert!(
        reducer.summary()["invalid_evidence"] == 1,
        "INVALID_CENSUS_RETAINED"
    );
}

#[test]
fn primary_failure_survives_later_real_completion_observations() {
    for (code, outcome) in [
        ("INVALID_SUBMIT_EVIDENCE", "INVALID_EVIDENCE"),
        ("EXACT_JOURNAL_BYTES_UNAVAILABLE", "ACTION_FAILED"),
    ] {
        let mut reducer = admitted_reducer();
        okay(reducer.apply(record(
            Role::Issuer,
            4,
            150,
            Event::Failed {
                index: Some(1),
                code,
            },
        )));
        for (sequence, kind) in [
            "final_verified",
            "checkpoint_inclusion_verified",
            "target_notes_spendable",
        ]
        .into_iter()
        .enumerate()
        {
            okay(reducer.apply(record(
                Role::Recipient,
                sequence as u64 + 1,
                160 + sequence as u64,
                Event::Mark {
                    index: 1,
                    kind,
                    at_ns: 160 + sequence as u64,
                },
            )));
        }
        okay(reducer.apply(record(
            Role::Recipient,
            4,
            180,
            Event::Outcome {
                index: 1,
                outcome: "PASS",
                code: None,
            },
        )));
        assert_primary_failure(&reducer, code, outcome);
        let value = serde_json::to_value(reducer).expect("SYNTHETIC_ENCODING");
        assert!(
            value["actions"][0]["marks"]["target_notes_spendable"] == 162,
            "LATER_VERIFICATION_RETAINED"
        );
    }
}

fn v3_offer(reducer: &mut Reducer, window: Window, index: usize, accepted: bool) {
    let at = okay(window.scheduled(index));
    apply_next(
        reducer,
        Role::Scheduler,
        at,
        Event::Offered {
            index,
            scheduled_ns: at,
        },
    );
    apply_next(
        reducer,
        Role::Scheduler,
        at + 1,
        Event::Enqueued {
            index,
            started_ns: at,
            finished_ns: at + 1,
            accepted,
        },
    );
}

fn v3_prepared_task(reducer: &mut Reducer, index: usize, at: u64) {
    let tx_id_hex = format!("{index:064x}");
    apply_next(reducer, Role::Issuer, at, Event::Dequeued { index });
    apply_next(
        reducer,
        Role::Issuer,
        at + 1,
        Event::Prepared {
            index,
            tx: tx_id_hex.clone(),
            bytes: cec_crypto::PAYMENT_BYTES,
            sha256: "22".repeat(32),
        },
    );
    apply_next(
        reducer,
        Role::Issuer,
        at + 2,
        Event::ObservationQueueIntent {
            index,
            tx_id_hex: Some(tx_id_hex.clone()),
        },
    );
    apply_next(
        reducer,
        Role::Issuer,
        at + 3,
        Event::ObservationEnqueued {
            index,
            tx_id_hex: Some(tx_id_hex),
            started_ns: at + 2,
            finished_ns: at + 3,
            accepted: true,
        },
    );
}

fn v3_receipt_evidence(reducer: &mut Reducer, index: usize, at: u64) {
    for (offset, kind) in [
        "receipt_reserve_certificate",
        "receipt_publish_certificate",
        "receipt",
    ]
    .into_iter()
    .enumerate()
    {
        apply_next(
            reducer,
            Role::Recipient,
            at + offset as u64,
            Event::Artifact {
                index,
                kind,
                bytes: 200 + offset,
                sha256: format!("{:064x}", index * 10 + offset),
            },
        );
    }
    for (offset, kind) in [
        "strict_receipt_certificates_and_exact_bytes",
        "native_receipt_verify_and_encrypted_sync",
    ]
    .into_iter()
    .enumerate()
    {
        let recorded_ns = at + 3 + offset as u64;
        apply_next(
            reducer,
            Role::Recipient,
            recorded_ns,
            Event::Phase {
                index: Some(index),
                kind,
                started_ns: recorded_ns - 1,
                finished_ns: recorded_ns,
                code: "VERIFIED",
            },
        );
    }
}

#[test]
fn v3_observation_handoff_rejects_every_mismatched_transaction_identity() {
    let window = okay(Window::bounded_v3(100, 1, 10, 10_000));
    let mut reducer = okay(Reducer::base(window, Kind::ConsensusOnly));
    v3_offer(&mut reducer, window, 1, true);
    apply_next(
        &mut reducer,
        Role::Issuer,
        200,
        Event::Dequeued { index: 1 },
    );
    apply_next(&mut reducer, Role::Issuer, 201, prepared_event());
    let expected = "11".repeat(32);
    let wrong = "22".repeat(32);

    let mut sequence = 3;
    rejected(
        reducer.apply(record(
            Role::Issuer,
            sequence,
            202,
            Event::ObservationQueueIntent {
                index: 1,
                tx_id_hex: Some(wrong.clone()),
            },
        )),
        "OBSERVATION_QUEUE_IDENTITY",
    );
    apply_next(
        &mut reducer,
        Role::Issuer,
        202,
        Event::ObservationQueueIntent {
            index: 1,
            tx_id_hex: Some(expected.clone()),
        },
    );
    sequence += 1;
    rejected(
        reducer.apply(record(
            Role::Issuer,
            sequence,
            203,
            Event::ObservationEnqueued {
                index: 1,
                tx_id_hex: Some(wrong.clone()),
                started_ns: 202,
                finished_ns: 203,
                accepted: true,
            },
        )),
        "OBSERVATION_ENQUEUE_BRACKET",
    );
    apply_next(
        &mut reducer,
        Role::Issuer,
        203,
        Event::ObservationEnqueued {
            index: 1,
            tx_id_hex: Some(expected.clone()),
            started_ns: 202,
            finished_ns: 203,
            accepted: true,
        },
    );
    rejected(
        reducer.apply(record(
            Role::Recipient,
            1,
            204,
            Event::ObservationDequeued {
                index: 1,
                tx_id_hex: Some(wrong),
            },
        )),
        "OBSERVATION_DEQUEUE",
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        204,
        Event::ObservationDequeued {
            index: 1,
            tx_id_hex: Some(expected),
        },
    );

    let legacy = serde_json::to_value(Event::ObservationQueueIntent {
        index: 1,
        tx_id_hex: None,
    })
    .expect("LEGACY_EVENT_ENCODING");
    assert_eq!(
        legacy,
        json!({"event":"observation_queue_intent","index":1})
    );
}

#[test]
fn v3_cec_native_recipient_mark_requires_durable_exact_receipt_evidence() {
    let window = okay(Window::bounded_v3(100, 1, 10, 10_000));
    let mut reducer = okay(Reducer::base(window, Kind::ConsensusOnly));
    v3_offer(&mut reducer, window, 1, true);
    v3_prepared_task(&mut reducer, 1, 200);
    apply_next(
        &mut reducer,
        Role::Issuer,
        210,
        Event::HttpIntent {
            index: 1,
            attempt: 0,
        },
    );
    apply_next(
        &mut reducer,
        Role::Issuer,
        212,
        Event::HttpFinished {
            index: 1,
            observation: HttpObservation {
                attempt: 0,
                started_ns: 211,
                finished_ns: Some(212),
                admitted: true,
                code: None,
                invalid_evidence: false,
            },
        },
    );
    rejected(
        reducer.apply(record(
            Role::Recipient,
            1,
            300,
            Event::Mark {
                index: 1,
                kind: "native_recipient_verified",
                at_ns: 300,
            },
        )),
        "V3_RECIPIENT_RECEIPT_JOIN",
    );
    v3_receipt_evidence(&mut reducer, 1, 301);
    apply_next(
        &mut reducer,
        Role::Recipient,
        306,
        Event::Mark {
            index: 1,
            kind: "native_recipient_verified",
            at_ns: 306,
        },
    );
}

#[test]
fn v3_bft_control_rejects_receipt_specific_artifacts() {
    let window = okay(Window::bounded_v3(100, 1, 10, 10_000));
    let mut reducer = okay(Reducer::base(window, Kind::ConsensusOnly));
    reducer.set_mode_for_test("bft");
    v3_offer(&mut reducer, window, 1, true);
    v3_prepared_task(&mut reducer, 1, 200);
    apply_next(
        &mut reducer,
        Role::Issuer,
        210,
        Event::HttpIntent {
            index: 1,
            attempt: 0,
        },
    );
    apply_next(
        &mut reducer,
        Role::Issuer,
        212,
        Event::HttpFinished {
            index: 1,
            observation: HttpObservation {
                attempt: 0,
                started_ns: 211,
                finished_ns: Some(212),
                admitted: false,
                code: Some("BUSY".into()),
                invalid_evidence: false,
            },
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        300,
        Event::RecipientOwnerOpened {
            owner: 0,
            representative_index: 1,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        301,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 1,
            verified_ns: 300,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        302,
        Event::ObservationDequeued {
            index: 1,
            tx_id_hex: Some(format!("{:064x}", 1)),
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        303,
        Event::Artifact {
            index: 1,
            kind: "receipt",
            bytes: 200,
            sha256: "33".repeat(32),
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        304,
        Event::Outcome {
            index: 1,
            outcome: "TIMED_OUT",
            code: None,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        305,
        Event::RecipientOwnerClosed {
            owner: 0,
            activated_indices: vec![1],
            receipts_retained: vec![],
        },
    );
    finish_roles(&mut reducer, 306);
    assert!(!reducer.passed());
    let trace = serde_json::to_value(reducer).expect("SYNTHETIC_TRACE");
    assert_eq!(trace["failures"][0]["code"], "V3_CONTROL_RECEIPT_CENSUS");
}

#[test]
fn v3_reducer_preserves_the_four_disjoint_producer_recipient_leaves() {
    let window = okay(Window::bounded_v3(100, 4, 10, 10_000));
    let mut reducer = okay(Reducer::base(window, Kind::ConsensusOnly));
    for index in 1..=4 {
        v3_offer(&mut reducer, window, index, index != 1);
    }
    apply_next(
        &mut reducer,
        Role::Issuer,
        200,
        Event::Dequeued { index: 2 },
    );
    apply_next(
        &mut reducer,
        Role::Issuer,
        201,
        Event::Outcome {
            index: 2,
            outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
            code: None,
        },
    );
    v3_prepared_task(&mut reducer, 3, 300);
    v3_prepared_task(&mut reducer, 4, 400);

    apply_next(
        &mut reducer,
        Role::Recipient,
        500,
        Event::RecipientOwnerOpened {
            owner: 0,
            representative_index: 3,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        501,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 1,
            verified_ns: 500,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        600,
        Event::ObservationDequeued {
            index: 4,
            tx_id_hex: Some(format!("{:064x}", 4)),
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        601,
        Event::Outcome {
            index: 4,
            outcome: "TIMED_OUT",
            code: None,
        },
    );
    let late = okay(window.deadline(3));
    apply_next(
        &mut reducer,
        Role::Recipient,
        late,
        Event::ObservationDequeued {
            index: 3,
            tx_id_hex: Some(format!("{:064x}", 3)),
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        late + 1,
        Event::Outcome {
            index: 3,
            outcome: "TIMED_OUT",
            code: None,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        late + 2,
        Event::RecipientOwnerClosed {
            owner: 0,
            activated_indices: vec![4],
            receipts_retained: vec![],
        },
    );
    finish_roles(&mut reducer, late + 3);
    assert!(reducer.passed());
    let trace = serde_json::to_value(&reducer).expect("SYNTHETIC_TRACE");
    assert_eq!(trace["schema"], "cec-concurrent-load-trace-v3");
    assert_eq!(
        trace["producer_recipient_census"]["assigned_indices"],
        json!([1, 2, 3, 4])
    );
    assert_eq!(
        trace["producer_recipient_census"]["scheduler_rejected"],
        json!([1])
    );
    assert_eq!(
        trace["producer_recipient_census"]["issuer_terminal_without_task"],
        json!([2])
    );
    assert_eq!(
        trace["producer_recipient_census"]["task_received_late_nonactivated"],
        json!([3])
    );
    assert_eq!(
        trace["producer_recipient_census"]["activated_indices"],
        json!([4])
    );
    assert_eq!(
        reducer.summary()["producer_recipient_census"],
        trace["producer_recipient_census"]
    );
}

#[test]
fn v3_zero_task_closeout_and_observation_queue_failure_remain_distinct() {
    let window = okay(Window::bounded_v3(100, 2, 10, 10_000));
    let mut zero = okay(Reducer::base(window, Kind::RealWallet));
    for index in 1..=2 {
        v3_offer(&mut zero, window, index, false);
    }
    apply_next(
        &mut zero,
        Role::Recipient,
        200,
        Event::RecipientOwnerOpened {
            owner: 0,
            representative_index: 1,
        },
    );
    apply_next(
        &mut zero,
        Role::Recipient,
        201,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 1,
            verified_ns: 200,
        },
    );
    apply_next(
        &mut zero,
        Role::Recipient,
        202,
        Event::RecipientOwnerClosed {
            owner: 0,
            activated_indices: vec![],
            receipts_retained: vec![],
        },
    );
    finish_roles(&mut zero, 203);
    assert!(zero.passed());

    let one = okay(Window::bounded_v3(100, 1, 10, 10_000));
    let mut failed = okay(Reducer::base(one, Kind::ConsensusOnly));
    v3_offer(&mut failed, one, 1, true);
    apply_next(&mut failed, Role::Issuer, 200, Event::Dequeued { index: 1 });
    apply_next(&mut failed, Role::Issuer, 201, prepared_event());
    apply_next(
        &mut failed,
        Role::Issuer,
        202,
        Event::ObservationQueueIntent {
            index: 1,
            tx_id_hex: Some("11".repeat(32)),
        },
    );
    apply_next(
        &mut failed,
        Role::Issuer,
        203,
        Event::ObservationEnqueued {
            index: 1,
            tx_id_hex: Some("11".repeat(32)),
            started_ns: 202,
            finished_ns: 203,
            accepted: false,
        },
    );
    apply_next(
        &mut failed,
        Role::Recipient,
        204,
        Event::RecipientOwnerOpened {
            owner: 0,
            representative_index: 1,
        },
    );
    apply_next(
        &mut failed,
        Role::Recipient,
        205,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 1,
            verified_ns: 204,
        },
    );
    apply_next(
        &mut failed,
        Role::Recipient,
        206,
        Event::RecipientOwnerClosed {
            owner: 0,
            activated_indices: vec![],
            receipts_retained: vec![],
        },
    );
    finish_roles(&mut failed, 207);
    assert!(!failed.passed());
    let trace = serde_json::to_value(failed).expect("SYNTHETIC_TRACE");
    assert_eq!(trace["failures"][0]["code"], "V3_OBSERVATION_QUEUE_FAILURE");
}

#[test]
fn v3_shared_owner_overlaps_two_actions_and_retains_distinct_receipts() {
    let window = okay(Window::bounded_v3(100, 2, 10, 10_000));
    let mut reducer = okay(Reducer::base(window, Kind::ConsensusOnly));
    for index in 1..=2 {
        v3_offer(&mut reducer, window, index, true);
        v3_prepared_task(&mut reducer, index, 200 + index as u64 * 20);
        apply_next(
            &mut reducer,
            Role::Issuer,
            205 + index as u64 * 20,
            Event::HttpIntent { index, attempt: 0 },
        );
        apply_next(
            &mut reducer,
            Role::Issuer,
            207 + index as u64 * 20,
            Event::HttpFinished {
                index,
                observation: HttpObservation {
                    attempt: 0,
                    started_ns: 206 + index as u64 * 20,
                    finished_ns: Some(207 + index as u64 * 20),
                    admitted: false,
                    code: Some("BUSY".into()),
                    invalid_evidence: false,
                },
            },
        );
    }
    apply_next(
        &mut reducer,
        Role::Recipient,
        300,
        Event::RecipientOwnerOpened {
            owner: 0,
            representative_index: 1,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        301,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 1,
            verified_ns: 300,
        },
    );
    apply_next(
        &mut reducer,
        Role::Recipient,
        302,
        Event::RecipientSnapshotApplied {
            owner: 0,
            height: 2,
            verified_ns: 301,
        },
    );
    let next =
        serde_json::to_value(&reducer).expect("SYNTHETIC_TRACE")["role_sequences"]["recipient"]
            .as_u64()
            .expect("RECIPIENT_SEQUENCE")
            + 1;
    rejected(
        reducer.apply(record(
            Role::Recipient,
            next,
            303,
            Event::RecipientSnapshotApplied {
                owner: 0,
                height: 2,
                verified_ns: 302,
            },
        )),
        "RECIPIENT_OWNER_SNAPSHOT_ORDER",
    );
    for index in 1..=2 {
        let at = 310 + index as u64 * 10;
        apply_next(
            &mut reducer,
            Role::Recipient,
            at,
            Event::ObservationDequeued {
                index,
                tx_id_hex: Some(format!("{index:064x}")),
            },
        );
        apply_next(
            &mut reducer,
            Role::Recipient,
            at + 1,
            Event::ObserverTurn {
                index,
                poll: 1,
                due_ns: at,
                started_ns: at,
                active_actions: 2,
                shared_height: 2,
            },
        );
        v3_receipt_evidence(&mut reducer, index, at + 2);
        apply_next(
            &mut reducer,
            Role::Recipient,
            at + 7,
            Event::Mark {
                index,
                kind: "native_recipient_verified",
                at_ns: at + 7,
            },
        );
        apply_next(
            &mut reducer,
            Role::Recipient,
            at + 8,
            Event::Outcome {
                index,
                outcome: "TIMED_OUT",
                code: None,
            },
        );
    }
    apply_next(
        &mut reducer,
        Role::Recipient,
        400,
        Event::RecipientOwnerClosed {
            owner: 0,
            activated_indices: vec![1, 2],
            receipts_retained: vec![1, 2],
        },
    );
    finish_roles(&mut reducer, 401);
    assert!(reducer.passed());
    let trace = serde_json::to_value(reducer).expect("SYNTHETIC_TRACE");
    assert_eq!(
        trace["producer_recipient_census"]["task_received_indices"],
        json!([1, 2])
    );
    assert_eq!(
        trace["producer_recipient_census"]["activated_indices"],
        json!([1, 2])
    );
}

#[test]
fn v1_v2_trace_shapes_do_not_gain_v3_fields() {
    for reducer in [
        okay(Reducer::base(window(), Kind::RealWallet)),
        okay(Reducer::base(
            okay(Window::from_plan(100, &experiment_plan(2, 100, 2))),
            Kind::RealWallet,
        )),
    ] {
        let value = serde_json::to_value(reducer).expect("SYNTHETIC_TRACE");
        assert!(value.get("clock_bridge").is_none());
        assert!(value.get("producer_recipient_census").is_none());
    }
}

#[test]
fn setup_v2_serialization_replaces_only_the_legacy_recipient_census_field() {
    let action = Action {
        sample: Sample::Warmup,
        sender_config: "/public-synthetic/sender.json".into(),
        recipient_config: "/public-synthetic/recipient.json".into(),
        request_file: "/public-synthetic/request.json".into(),
        deadline_seconds: 120,
        depends_on: None,
    };
    let check = |phase, representative_index| RecipientEmptyCheck {
        phase,
        representative_index,
    };
    let encode = |schema, checks: Vec<RecipientEmptyCheck>| {
        serde_json::to_value(Trace {
            schema,
            state: "SETUP",
            clock: "single-process-Instant-origin-nanoseconds",
            run_id: "a".repeat(32),
            run_manifest_sha256: "b".repeat(64),
            mode: "cec",
            provenance: json!({}),
            bounds: json!({}),
            setup_commands: vec![],
            initial_empty_wallet_checks: checks,
            actions: vec![Observation::new(&action)],
            summary: None,
        })
        .expect("SYNTHETIC_SETUP")
    };
    let legacy = encode(
        "cec-concurrent-load-setup-v1",
        vec![check(RecipientEmptyCheckPhase::Legacy, 0)],
    );
    assert_eq!(legacy["initial_empty_wallet_checks"], json!([0]));
    assert!(legacy.get("recipient_empty_checks").is_none());

    let v3 = encode(
        "cec-concurrent-load-setup-v2",
        vec![
            check(RecipientEmptyCheckPhase::BeforeWarmup, 0),
            check(RecipientEmptyCheckPhase::BeforeWarmup, 1),
            check(RecipientEmptyCheckPhase::AfterWarmup, 1),
        ],
    );
    assert!(v3.get("initial_empty_wallet_checks").is_none());
    assert_eq!(
        v3["recipient_empty_checks"],
        json!([
            {"phase":"before_warmup","representative_index":0},
            {"phase":"before_warmup","representative_index":1},
            {"phase":"after_warmup","representative_index":1},
        ])
    );
}

#[test]
fn w07_setup_serializer_preserves_recorded_recipient_phases_for_consumer_handoff() {
    let action = Action {
        sample: Sample::Warmup,
        sender_config: "/public-synthetic/sender.json".into(),
        recipient_config: "/public-synthetic/recipient.json".into(),
        request_file: "/public-synthetic/request.json".into(),
        deadline_seconds: 120,
        depends_on: None,
    };
    let checks = (0..=6)
        .map(|index| RecipientEmptyCheck {
            phase: RecipientEmptyCheckPhase::BeforeWarmup,
            representative_index: index,
        })
        .chain((1..=6).map(|index| RecipientEmptyCheck {
            phase: RecipientEmptyCheckPhase::AfterWarmup,
            representative_index: index,
        }))
        .collect();
    let setup = serde_json::to_value(Trace {
        schema: "cec-concurrent-load-setup-v2",
        state: "PASS",
        clock: "single-process-Instant-origin-nanoseconds",
        run_id: "a".repeat(32),
        run_manifest_sha256: "b".repeat(64),
        mode: "cec",
        provenance: json!({}),
        bounds: json!({"warmup":1,"measured":6,"setup_is_measured":false}),
        setup_commands: vec![],
        initial_empty_wallet_checks: checks,
        actions: vec![Observation::new(&action)],
        summary: None,
    })
    .expect("W07_SETUP_SERIALIZATION");
    let checks = setup["recipient_empty_checks"]
        .as_array()
        .expect("W07_PHASES");
    assert_eq!(checks.len(), 13);
    assert_eq!(
        checks[0],
        json!({"phase":"before_warmup","representative_index":0})
    );
    assert_eq!(
        checks[6],
        json!({"phase":"before_warmup","representative_index":6})
    );
    assert_eq!(
        checks[7],
        json!({"phase":"after_warmup","representative_index":1})
    );
    assert_eq!(
        checks[12],
        json!({"phase":"after_warmup","representative_index":6})
    );

    if let Some(path) = std::env::var_os("CEC_W07_HANDOFF_FIXTURE") {
        std::fs::write(
            path,
            serde_json::to_vec(&setup).expect("W07_FIXTURE_ENCODING"),
        )
        .expect("W07_FIXTURE_WRITE");
    }
}

#[test]
fn primary_artifact_validation_failure_is_invalid_evidence() {
    let mut reducer = admitted_reducer();
    okay(reducer.apply(record(
        Role::Recipient,
        1,
        150,
        Event::Failed {
            index: Some(1),
            code: "INVALID_ARTIFACT_EVIDENCE",
        },
    )));
    assert_primary_failure(&reducer, "INVALID_ARTIFACT_EVIDENCE", "INVALID_EVIDENCE");
}
