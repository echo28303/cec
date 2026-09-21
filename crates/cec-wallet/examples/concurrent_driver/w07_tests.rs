//! Public layout and terminal-accounting fixtures, not native payment evidence.
use super::*;

fn okay<T>(result: Result<T>) -> T {
    result.unwrap_or_else(|Failure(code)| panic!("{code}"))
}

fn concurrent(w07: bool) -> ConcurrentPlan {
    let mut value = json!({"schema":"cec-concurrent-load-plan-v3",
        "reference_plan_file":"/public-synthetic/plan.json","kind":"real_wallet",
        "measured_actions":6,"arrival_interval_ms":5000,"offered_interval_ms":30000,
        "drain_seconds":120,"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,
        "observer_roles":2,"retry_rounds":2});
    if w07 {
        value["w07_barrier"] = json!({"schema":"cec-w07-driver-barrier-v1",
            "socket_path":"/public-synthetic/w07.sock","supervisor_pid":1,
            "supervisor_start_ticks":1,"supervisor_executable_sha256":"a".repeat(64),
            "hold_timeout_seconds":30});
    }
    serde_json::from_value(value).expect("PUBLIC_PLAN")
}

fn reference(shared: bool) -> Plan {
    let actions = (0..=6)
        .map(|index| {
            json!({
        "sample":if index == 0 {"warmup"} else {"measured"},
        "sender_config":format!("/public-synthetic/s{index:02}.json"),
        // Reverse lexical order deliberately: owner ordinal is not action index.
        "recipient_config":format!("/public-synthetic/r{:02}.json",
            if shared && index > 0 {0} else {6-index}),
        "request_file":format!("/public-synthetic/request{index:02}.json"),
        "deadline_seconds":120,"depends_on":null})
        })
        .collect::<Vec<_>>();
    serde_json::from_value(json!({"schema":"cec-wallet-end-to-end-plan-v3",
        "run_directory":"/public-synthetic/run","run_id":"a".repeat(32),
        "run_manifest_sha256":"b".repeat(64),"output_directory":"/public-synthetic/trace",
        "poll_interval_ms":1000,"max_polls_per_action":120,"artifact_timeout_ms":2000,
        "max_exact_retries":2,"drain_seconds":120,"actions":actions}))
    .expect("PUBLIC_REFERENCE")
}

fn config_paths(plan: &Plan) -> BTreeSet<PathBuf> {
    plan.actions
        .iter()
        .flat_map(|a| [a.sender_config.clone(), a.recipient_config.clone()])
        .collect()
}

#[test]
fn w07_independent_pairs_are_selected_without_changing_w05_shared_layout() {
    for kind in [Kind::RealWallet, Kind::ConsensusOnly] {
        let mut selected = concurrent(true);
        selected.kind = kind;
        let independent = reference(false);
        okay(independent.shape());
        okay(selected.validate_wallet_layout(&independent, &config_paths(&independent)));
        assert_eq!(config_paths(&independent).len(), 14);
        let shared = reference(true);
        assert!(matches!(
            selected.validate_wallet_layout(&shared, &config_paths(&shared)),
            Err(Failure("W07_INDEPENDENT_RECIPIENT_LAYOUT"))
        ));
        let mut w05 = concurrent(false);
        w05.kind = kind;
        okay(w05.validate_wallet_layout(&shared, &config_paths(&shared)));
        assert_eq!(config_paths(&shared).len(), 9);
        assert!(matches!(
            w05.validate_wallet_layout(&independent, &config_paths(&independent)),
            Err(Failure("CONCURRENT_SHARED_RECIPIENT_LAYOUT"))
        ));
        let window = okay(Window::from_plan(100, &selected));
        assert_eq!((window.version, window.count), (3, 6));
        assert_eq!(
            (window.end - window.start, window.stop - window.end),
            (30_000_000_000, 120_000_000_000)
        );
        for index in 1..=6 {
            assert_eq!(
                okay(window.scheduled(index)),
                100 + (index as u64 - 1) * 5_000_000_000
            );
        }
    }
}

#[test]
fn w07_setup_checks_every_independent_recipient_before_and_after_warmup() {
    let selected = concurrent(true);
    assert_eq!(
        selected.recipient_check_indices(false),
        (0..=6).collect::<Vec<_>>()
    );
    assert_eq!(
        selected.recipient_check_indices(true),
        (1..=6).collect::<Vec<_>>()
    );
    let w05 = concurrent(false);
    assert_eq!(w05.recipient_check_indices(false), vec![0, 1]);
    assert_eq!(w05.recipient_check_indices(true), vec![1]);
    let mut legacy = concurrent(false);
    legacy.schema = "cec-concurrent-load-plan-v2".into();
    legacy.offered_interval_ms = None;
    assert_eq!(
        legacy.recipient_check_indices(false),
        (0..=6).collect::<Vec<_>>()
    );
    assert!(legacy.recipient_check_indices(true).is_empty());
}

#[test]
fn w07_owner_ordinals_follow_paths_and_keep_two_observer_roles() {
    let plan = reference(false);
    let owners = okay(recipient_representatives(&plan.actions, 6));
    assert_eq!(
        owners.into_values().collect::<Vec<_>>(),
        vec![6, 5, 4, 3, 2, 1]
    );
    assert_eq!(
        okay(recipient_representatives(&reference(true).actions, 6)).len(),
        1
    );
    let reducer = okay(Reducer::base(
        okay(Window::from_plan(100, &concurrent(true))),
        Kind::RealWallet,
    ));
    assert_eq!(reducer.bounds["observer_roles"], 2);
    assert_eq!(reducer.bounds["observation_queue"], 7);
}

fn emit(reducer: &mut Reducer, role: Role, at: u64, event: Event) {
    let sequence = reducer.role_sequences.get(&role).copied().unwrap_or(0) + 1;
    okay(reducer.apply(Record {
        role,
        sequence,
        recorded_ns: at,
        event,
    }));
}

// Every payment is honestly NOT_DISPATCHED; only the bookkeeping run completes.
// No signatures, monetary acceptance, or successful payment events are invented.
fn terminal_without_tasks() -> Reducer {
    let window = okay(Window::from_plan(100, &concurrent(true)));
    let mut reducer = okay(Reducer::base(window, Kind::RealWallet));
    okay(reducer.configure_w07_owners(&reference(false)));
    reducer.w07_release = Some(json!({"public_accounting_fixture":true}));
    for index in 1..=6 {
        let at = okay(window.scheduled(index));
        emit(
            &mut reducer,
            Role::Scheduler,
            at,
            Event::Offered {
                index,
                scheduled_ns: at,
            },
        );
        emit(
            &mut reducer,
            Role::Scheduler,
            at + 1,
            Event::Enqueued {
                index,
                started_ns: at,
                finished_ns: at + 1,
                accepted: true,
            },
        );
        emit(
            &mut reducer,
            Role::Issuer,
            window.stop + index as u64 * 10,
            Event::Dequeued { index },
        );
        emit(
            &mut reducer,
            Role::Issuer,
            window.stop + index as u64 * 10 + 1,
            Event::Outcome {
                index,
                outcome: "NOT_DISPATCHED_BEFORE_DEADLINE",
                code: None,
            },
        );
    }
    for owner in 0..6 {
        emit(
            &mut reducer,
            Role::Recipient,
            window.stop,
            Event::RecipientOwnerOpened {
                owner,
                representative_index: 6 - usize::from(owner),
            },
        );
        emit(
            &mut reducer,
            Role::Recipient,
            window.stop,
            Event::RecipientSnapshotApplied {
                owner,
                height: 1,
                verified_ns: window.start,
            },
        );
        emit(
            &mut reducer,
            Role::Recipient,
            window.stop,
            Event::RecipientOwnerClosed {
                owner,
                activated_indices: vec![],
                receipts_retained: vec![],
            },
        );
    }
    for role in Role::ALL {
        emit(&mut reducer, role, window.stop + 1000, Event::Complete);
    }
    reducer
}

#[test]
fn w07_zero_task_census_requires_all_six_actual_owner_close_records() {
    for mode in ["cec", "bft"] {
        let mut reducer = terminal_without_tasks();
        reducer.set_mode_for_test(mode);
        okay(reducer.finish(150_000_002_000, None));
        assert!(reducer.passed());
        let census = reducer.producer_recipient_census.as_ref().unwrap();
        assert_eq!(
            census["issuer_terminal_without_task"],
            json!([1, 2, 3, 4, 5, 6])
        );
        assert_eq!(census["task_received_indices"], json!([]));
        assert!(
            reducer
                .actions
                .iter()
                .all(|a| a.outcome == "NOT_DISPATCHED_BEFORE_DEADLINE")
        );
        assert_eq!(reducer.summary()["producer_recipient_census"], *census);
        let mut incomplete = terminal_without_tasks();
        incomplete.recipient_owners.remove(&5);
        okay(incomplete.finish(150_000_002_000, None));
        assert!(!incomplete.passed());
        assert_eq!(incomplete.failures[0]["code"], "W07_RECIPIENT_OWNER_LAYOUT");
    }
}

#[test]
fn w07_owner_mapping_and_singleton_activations_match_the_selected_plan() {
    let mut swapped = terminal_without_tasks();
    swapped
        .recipient_owners
        .get_mut(&0)
        .unwrap()
        .representative_index = 5;
    swapped
        .recipient_owners
        .get_mut(&1)
        .unwrap()
        .representative_index = 6;
    okay(swapped.finish(150_000_002_000, None));
    assert!(!swapped.passed());
    assert_eq!(swapped.failures[0]["code"], "W07_RECIPIENT_OWNER_LAYOUT");
    let mut cross_owner = terminal_without_tasks();
    cross_owner
        .recipient_owners
        .get_mut(&0)
        .unwrap()
        .activated_indices
        .insert(1);
    okay(cross_owner.finish(150_000_002_000, None));
    assert!(!cross_owner.passed());
    assert_eq!(
        cross_owner.failures[0]["code"],
        "W07_RECIPIENT_OWNER_LAYOUT"
    );
}
