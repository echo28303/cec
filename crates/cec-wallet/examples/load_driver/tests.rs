//! Fixed public synthetic accounting fixtures only. These tests generate no
//! keys, proofs, money, network traffic, filesystem state or acceptance evidence.
use super::*;

fn observation(sample: Sample) -> Observation {
    let action = Action {
        sample,
        sender_config: PathBuf::from("/public-synthetic/sender.json"),
        recipient_config: PathBuf::from("/public-synthetic/recipient.json"),
        request_file: PathBuf::from("/public-synthetic/request.json"),
        deadline_seconds: 120,
        depends_on: None,
    };
    let mut value = Observation::new(&action);
    value.started_ns = Some(0);
    value.deadline_ns = Some(100);
    value.outcome = "RUNNING";
    value
}

fn warmup() -> Observation {
    observation(Sample::Warmup)
}

fn prepared() -> Observation {
    let mut value = observation(Sample::Measured);
    value.tx_id_hex = Some("11".repeat(32));
    value.artifact_sha256.insert("payment", "22".repeat(32));
    value.artifact_bytes.payment = Some(123);
    value
}

fn event(index: usize, started: Option<u64>, code: Option<&str>) -> Value {
    json!({"index":index,"started_ns":started,"finished_ns":started.map(|v|v+1),
        "admission_reported":started.is_some() && code.is_none(),
        "invalid_evidence":false,"code":code})
}

fn load(submissions: Vec<Value>, retries: Vec<Value>) -> Value {
    json!({"submissions":submissions,"retry_submissions":retries})
}

fn success<T>(value: Result<T>) -> T {
    match value {
        Ok(result) => result,
        Err(error) => panic!("unexpected fixed accounting failure: {}", error.0),
    }
}

fn failure<T>(value: Result<T>, expected: &str) {
    match value {
        Err(error) => assert_eq!(error.0, expected),
        Ok(_) => panic!("expected fixed accounting failure: {expected}"),
    }
}

#[test]
fn finite_arrival_adapter_rejects_valid_sequential_v2_reference_plan() {
    for kind in [Kind::RealWallet, Kind::ConsensusOnly] {
        let adapter = Schedule {
            schema: "cec-finite-arrival-plan-v1".into(),
            kind,
            measured_actions: 1,
            arrival_interval_ms: 100,
            drain_seconds: 30,
            retry_rounds: 2,
        };
        let actions: Vec<_> = (0..=1)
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
        success(plan.shape());
        success(adapter.validate(&plan));
        plan.schema = "cec-wallet-end-to-end-plan-v2".into();
        plan.drain_seconds = Some(30);
        success(plan.shape());
        failure(adapter.validate(&plan), "ARRIVAL_PLAN_BOUND");
    }
}

#[test]
fn rejected_and_never_submitted_preparation_are_not_network_backlog() {
    let mut rejected = observation(Sample::Measured);
    rejected.attempted = true;
    rejected.outcome = "LOCAL_REJECTED";
    let mut unsubmitted = prepared();
    unsubmitted.outcome = "PREPARED_NOT_SUBMITTED";
    let actions = vec![warmup(), rejected, unsubmitted];
    let events = load(vec![event(1, None, None)], vec![]);
    let submitted = success(submitted_indices(&events));
    assert!(submitted.is_empty());
    let drain = success(drain_census(&actions, &submitted, 50));
    assert_eq!(drain["actually_submitted"], 0);
    assert_eq!(drain["unresolved_submitted"], 0);
    assert_eq!(drain["prepared_not_submitted"], 1);
    assert_eq!(drain["observed_drain_ns"], 0);
    assert_eq!(drain["drain_is_censored"], false);
    let count = success(counts(&actions, &events));
    assert_eq!(count["planned"], 2);
    assert_eq!(count["locally_rejected"], 1);
    assert_eq!(count["payment_prepared"], 1);
    assert_eq!(count["http_submit_attempts"], 0);
    assert_eq!(count["not_actually_submitted"], 2);
}

#[test]
fn submitted_without_verified_checkpoint_is_censored_even_without_admission() {
    let mut action = prepared();
    action.attempted = true;
    action.outcome = "TIMED_OUT";
    let actions = vec![warmup(), action];
    let events = load(vec![event(1, Some(10), Some("UNAVAILABLE"))], vec![]);
    let submitted = success(submitted_indices(&events));
    let drain = success(drain_census(&actions, &submitted, 50));
    assert_eq!(drain["actually_submitted"], 1);
    assert_eq!(drain["unresolved_submitted"], 1);
    assert_eq!(drain["prepared_not_submitted"], 0);
    assert!(drain["observed_drain_ns"].is_null());
    assert_eq!(drain["drain_is_censored"], true);
    let count = success(counts(&actions, &events));
    assert_eq!(count["admission_reported"], 0);
    assert_eq!(count["logical_payments_actually_submitted"], 1);
    assert_eq!(count["uncompleted_prepared"], 1);
    assert_eq!(count["timed_out"], 1);
}

#[test]
fn exact_cutoff_checkpoint_counts_and_late_checkpoint_remains_censored() {
    let events = load(vec![event(1, Some(10), None)], vec![]);
    let submitted = success(submitted_indices(&events));

    let mut exact = prepared();
    exact.mark("checkpoint_inclusion_verified", 100);
    let exact_actions = vec![warmup(), exact];
    let exact_count = success(counts(&exact_actions, &events));
    assert_eq!(exact_count["checkpointed"], 1);
    let exact_drain = success(drain_census(&exact_actions, &submitted, 50));
    assert_eq!(exact_drain["observed_drain_ns"], 50);
    assert_eq!(exact_drain["drain_is_censored"], false);

    let mut late = prepared();
    late.mark("checkpoint_inclusion_verified", 101);
    let late_actions = vec![warmup(), late];
    let late_count = success(counts(&late_actions, &events));
    assert_eq!(late_count["checkpointed"], 0);
    let late_drain = success(drain_census(&late_actions, &submitted, 50));
    assert_eq!(late_drain["unresolved_submitted"], 1);
    assert!(late_drain["observed_drain_ns"].is_null());
    assert_eq!(late_drain["drain_is_censored"], true);
    assert_eq!(
        late_actions[1].at("checkpoint_inclusion_verified"),
        Some(101)
    );
}

#[test]
fn retry_attempts_do_not_multiply_logical_payments_or_wallet_commands() {
    let mut first = prepared();
    first.attempted = true;
    first.commands.push(json!({"command":"send"}));
    let mut second = prepared();
    second.attempted = true;
    let actions = vec![warmup(), first, second];
    let events = load(
        vec![event(1, Some(10), Some("BUSY")), event(2, Some(20), None)],
        vec![
            json!({"round":0,"submission":event(1,Some(30),Some("BUSY"))}),
            json!({"round":1,"submission":event(1,Some(40),None)}),
            json!({"round":1,"submission":event(2,None,Some("OBSERVATION_DEADLINE"))}),
        ],
    );
    assert_eq!(success(submitted_indices(&events)), BTreeSet::from([1, 2]));
    let count = success(counts(&actions, &events));
    assert_eq!(count["logical_client_actions_attempted"], 2);
    assert_eq!(count["wallet_send_commands"], 1);
    assert_eq!(count["logical_payments_actually_submitted"], 2);
    assert_eq!(count["http_submit_attempts"], 4);
    assert_eq!(count["http_retry_attempts"], 2);
    assert_eq!(count["submission_response_codes"]["BUSY"], 2);
    assert_eq!(count["not_actually_submitted"], 0);
}

#[test]
fn indexed_invalid_evidence_retains_prior_milestones_and_other_failure_causes() {
    let mut first = prepared();
    first.mark("rc_strictly_verified", 30);
    let mut actions = vec![warmup(), first, prepared()];
    indexed_failure(&mut actions[1], Failure("INVALID_RECEIPT_CERTIFICATES"), 70);
    assert_eq!(actions[1].outcome, "INVALID_EVIDENCE");
    assert_eq!(
        actions[1].failure_code,
        Some("INVALID_RECEIPT_CERTIFICATES")
    );
    assert_eq!(actions[1].finished_ns, Some(70));
    assert_eq!(actions[1].at("rc_strictly_verified"), Some(30));
    assert_eq!(actions[2].outcome, "RUNNING");
    assert_eq!(actions[2].failure_code, None);

    indexed_failure(&mut actions[2], Failure("LOAD_TRACE_IO"), 80);
    assert_eq!(actions[2].outcome, "ACTION_FAILED");
    assert_eq!(actions[2].failure_code, Some("LOAD_TRACE_IO"));
    let events = load(
        vec![event(1, Some(10), None), event(2, Some(20), None)],
        vec![],
    );
    let count = success(counts(&actions, &events));
    assert_eq!(count["strict_rc"], 1);
    assert_eq!(count["invalid_evidence"], 1);
    assert_eq!(count["other_action_failures"], 1);
    assert_eq!(count["final"], 0);
    assert_eq!(count["payment_prepared"], 2);
}

#[test]
fn invalid_direct_evidence_and_native_rejections_are_not_allowable_overload() {
    for code in ["BUSY", "UNAVAILABLE", "NOT_READY"] {
        success(validate_submission(&event(1, Some(10), Some(code))));
    }
    success(validate_submission(&event(1, Some(10), None)));
    let mut invalid = event(1, Some(10), None);
    invalid["admission_reported"] = json!(false);
    invalid["invalid_evidence"] = json!(true);
    failure(validate_submission(&invalid), "INVALID_SUBMIT_EVIDENCE");
    for code in [
        "INVALID_PROOF",
        "WRONG_NETWORK",
        "SAFETY_HALT",
        "STORAGE_FAILURE",
    ] {
        failure(
            validate_submission(&event(1, Some(10), Some(code))),
            "UNEXPECTED_VALID_PAYMENT_REJECTION",
        );
    }
}

#[test]
fn dispatch_cutoff_does_not_invent_a_request_or_remove_prepared_identity() {
    let mut action = prepared();
    action.in_flight_command = Some("submit_prepared");
    let cutoff = dispatch_cutoff(&mut action, 1, 100);
    assert_eq!(action.outcome, "NOT_DISPATCHED_BEFORE_DEADLINE");
    assert_eq!(action.finished_ns, Some(100));
    assert!(!action.attempted);
    assert_eq!(action.in_flight_command, None);
    assert_eq!(action.tx_id_hex, Some("11".repeat(32)));
    assert_eq!(
        action.artifact_sha256.get("payment"),
        Some(&"22".repeat(32))
    );
    assert!(cutoff["started_ns"].is_null());
    assert!(cutoff["finished_ns"].is_null());
    success(validate_submission(&cutoff));
    let events = load(vec![cutoff], vec![]);
    assert!(success(submitted_indices(&events)).is_empty());
    let count = success(counts(&[warmup(), action], &events));
    assert_eq!(count["payment_prepared"], 1);
    assert_eq!(count["http_submit_attempts"], 0);
    assert_eq!(count["no_client_attempt"], 1);
}

#[test]
fn a_cutoff_retry_keeps_the_previous_attempt_unresolved() {
    let mut action = prepared();
    action.attempted = true;
    action.in_flight_command = Some("submit_prepared");
    let retry = dispatch_cutoff(&mut action, 1, 100);
    assert!(action.attempted);
    assert_eq!(action.outcome, "RUNNING");
    assert_eq!(action.finished_ns, None);
    let events = load(
        vec![event(1, Some(10), Some("UNAVAILABLE"))],
        vec![json!({"round":0,"submission":retry})],
    );
    let submitted = success(submitted_indices(&events));
    let actions = vec![warmup(), action];
    let count = success(counts(&actions, &events));
    assert_eq!(count["http_submit_attempts"], 1);
    assert_eq!(count["http_retry_attempts"], 0);
    assert_eq!(count["logical_payments_actually_submitted"], 1);
    assert_eq!(
        success(drain_census(&actions, &submitted, 50))["drain_is_censored"],
        true
    );
}

#[test]
fn native_id_without_durable_readback_is_not_counted_prepared() {
    let mut action = observation(Sample::Measured);
    action.tx_id_hex = Some("33".repeat(32));
    action.attempted = true;
    indexed_failure(&mut action, Failure("EXACT_JOURNAL_BYTES_UNAVAILABLE"), 30);
    let count = success(counts(&[warmup(), action], &load(vec![], vec![])));
    assert_eq!(count["native_id_without_durable_readback"], 1);
    assert_eq!(count["payment_prepared"], 0);
    assert_eq!(count["logical_payments_actually_submitted"], 0);
}

#[test]
fn recorded_http_send_survives_a_later_failed_durable_readback() {
    let mut action = observation(Sample::Measured);
    action.tx_id_hex = Some("33".repeat(32));
    action.attempted = true;
    indexed_failure(&mut action, Failure("EXACT_JOURNAL_BYTES_UNAVAILABLE"), 30);
    let actions = [warmup(), action];
    let events = load(vec![event(1, Some(10), None)], vec![]);
    let count = success(counts(&actions, &events));
    assert_eq!(count["payment_prepared"], 0);
    assert_eq!(count["native_id_without_durable_readback"], 1);
    assert_eq!(count["logical_payments_actually_submitted"], 1);
    assert_eq!(count["http_submit_attempts"], 1);
    assert_eq!(count["other_action_failures"], 1);
    let submitted = success(submitted_indices(&events));
    let drain = success(drain_census(&actions, &submitted, 50));
    assert_eq!(drain["unresolved_submitted"], 1);
    assert_eq!(drain["drain_is_censored"], true);
    assert!(drain["observed_drain_ns"].is_null());
}

#[test]
fn aggregate_counts_do_not_copy_unselected_private_shaped_fields() {
    // These are intentionally public test canaries, never actual wallet data.
    let canary = "PUBLIC_SYNTHETIC_REQUEST_CANARY";
    let path = "/public-synthetic/private-shaped/request.json";
    let mut action = prepared();
    action
        .commands
        .push(json!({"command":"send","request_file":path,
        "request":{"amount":987654321_u64,"address":canary}}));
    let mut submitted = event(1, Some(10), None);
    submitted["unselected_diagnostic"] =
        json!({"path":path,"amount":987654321_u64,"address":canary});
    let mut events = load(vec![submitted], vec![]);
    events["unselected_private_request"] =
        json!({"path":path,"amount":987654321_u64,"address":canary});
    let count = success(counts(&[warmup(), action], &events));
    let encoded = count.to_string();
    assert_eq!(count["wallet_send_commands"], 1);
    for excluded in [
        canary,
        path,
        "987654321",
        "request_file",
        "unselected_diagnostic",
    ] {
        assert!(!encoded.contains(excluded));
    }
}

#[test]
fn submitted_indices_reject_reserved_and_out_of_range_action_numbers() {
    for index in [0, 16] {
        failure(
            submitted_indices(&load(vec![event(index, Some(10), None)], vec![])),
            "SUBMISSION_INDEX",
        );
    }
}

#[test]
fn counts_reject_an_index_outside_the_actual_run_population() {
    let actions = vec![warmup(), prepared()];
    let events = load(vec![event(2, Some(10), None)], vec![]);
    failure(counts(&actions, &events), "SUBMISSION_INDEX");
    failure(
        drain_census(&actions, &BTreeSet::from([2]), 50),
        "SUBMISSION_INDEX",
    );
}

fn arrival_log(records: &[Value]) -> Vec<u8> {
    let mut raw = Vec::new();
    for record in records {
        raw.extend(serde_json::to_vec(record).expect("public synthetic JSON fixture"));
        raw.push(b'\n');
    }
    raw
}

#[test]
fn arrival_census_distinguishes_late_offers_from_straddling_enqueue_brackets() {
    let raw = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":100,"offered_ns":100}}),
        json!({"event":"ENQUEUED","index":1,"enqueue_started_ns":128,"enqueue_finished_ns":130}),
        json!({"event":"OFFERED","arrival":{"index":2,"scheduled_ns":110,"offered_ns":130}}),
        json!({"event":"ENQUEUED","index":2,"enqueue_started_ns":130,"enqueue_finished_ns":131}),
        json!({"event":"OFFERED","arrival":{"index":3,"scheduled_ns":120,"offered_ns":135}}),
        json!({"event":"ENQUEUED","index":3,"enqueue_started_ns":136,"enqueue_finished_ns":137}),
        json!({"event":"ARRIVALS_ENDED","observed_ns":138}),
    ]);
    let count = success(arrival_census(&raw, 3, 100, 10));
    assert_eq!(count["complete"], true);
    assert_eq!(count["scheduled"], 3);
    assert_eq!(count["actually_offered"], 3);
    assert_eq!(count["enqueued"], 3);
    assert_eq!(count["offered_within_scheduled_window"], 1);
    assert_eq!(count["offered_at_or_after_window_end"], 2);
    assert_eq!(count["enqueue_bracket_started_at_or_after_window_end"], 2);
    assert_eq!(count["enqueue_bracket_straddled_window_end"], 1);
    assert_eq!(count["actual_offer_span_ns"], 35);
    assert_eq!(count["max_offer_lateness_ns"], 20);
    assert_eq!(count["arrivals_ended_ns"], 138);
}

#[test]
fn an_offered_intent_without_result_keeps_enqueue_disposition_unknown() {
    let raw = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":100,"offered_ns":100}}),
        json!({"event":"ENQUEUED","index":1,"enqueue_started_ns":101,"enqueue_finished_ns":102}),
        json!({"event":"OFFERED","arrival":{"index":2,"scheduled_ns":110,"offered_ns":112}}),
    ]);
    let count = success(arrival_census(&raw, 3, 100, 10));
    assert_eq!(count["scheduled"], 3);
    assert_eq!(count["actually_offered"], 2);
    assert_eq!(count["enqueued"], 1);
    assert_eq!(count["enqueue_disposition_unknown"], 1);
    assert_eq!(count["client_queue_full"], 0);
    assert_eq!(count["client_stopped"], 0);
    assert_eq!(count["complete"], false);
    assert!(count["arrivals_ended_ns"].is_null());
}

#[test]
fn arrival_census_rejects_wrong_schedule_and_a_disposition_without_an_offer() {
    let wrong_schedule = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":101,"offered_ns":101}}),
    ]);
    failure(arrival_census(&wrong_schedule, 2, 100, 10), "ARRIVAL_ORDER");
    let no_offer = arrival_log(&[
        json!({"event":"ENQUEUED","index":1,"enqueue_started_ns":101,"enqueue_finished_ns":102}),
    ]);
    failure(arrival_census(&no_offer, 2, 100, 10), "ARRIVAL_ORDER");
    let ended_early = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":100,"offered_ns":100}}),
        json!({"event":"ARRIVALS_ENDED","observed_ns":101}),
    ]);
    failure(
        arrival_census(&ended_early, 2, 100, 10),
        "ARRIVAL_END_INCOMPLETE",
    );
}

#[test]
fn arrival_census_rejects_clock_reversal_and_a_second_unfinished_intent() {
    let reversed = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":100,"offered_ns":100}}),
        json!({"event":"ENQUEUED","index":1,"enqueue_started_ns":129,"enqueue_finished_ns":130}),
        json!({"event":"OFFERED","arrival":{"index":2,"scheduled_ns":110,"offered_ns":110}}),
    ]);
    failure(arrival_census(&reversed, 2, 100, 10), "ARRIVAL_ORDER");
    let skipped_disposition = arrival_log(&[
        json!({"event":"OFFERED","arrival":{"index":1,"scheduled_ns":100,"offered_ns":100}}),
        json!({"event":"OFFERED","arrival":{"index":2,"scheduled_ns":110,"offered_ns":110}}),
    ]);
    failure(
        arrival_census(&skipped_disposition, 2, 100, 10),
        "ARRIVAL_ORDER",
    );
}
