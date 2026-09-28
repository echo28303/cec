//! Public component boundaries only: no wallet, proof, service or native verdict.
use super::*;
use std::os::unix::fs::{PermissionsExt, symlink};
use std::sync::atomic::AtomicU64;

fn okay<T>(value: Result<T>) -> T {
    match value {
        Ok(value) => value,
        Err(error) => panic!("{}", error.0),
    }
}
fn rejects<T>(value: Result<T>, code: &'static str) {
    assert!(matches!(value, Err(Failure(actual)) if actual == code));
}

#[test]
fn manifest_network_identity_matches_bootstrapped_network_in_both_modes() {
    let network = [0xab; 32];
    for mode in ["cec", "bft-control"] {
        okay(manifest_network_identity(
            &json!({"mode": mode, "network_id_hex": hex::encode(network)}),
            &network,
        ));
        for identity in [
            json!("00".repeat(32)),
            json!("AB".repeat(32)),
            json!("ab"),
            json!(null),
        ] {
            assert!(
                manifest_network_identity(
                    &json!({"mode": mode, "network_id_hex": identity}),
                    &network
                )
                .is_err()
            );
        }
        assert!(manifest_network_identity(&json!({"mode": mode}), &network).is_err());
    }
}
fn plan() -> ConcurrentPlan {
    serde_json::from_value(json!({"schema":"cec-concurrent-load-plan-v4",
        "reference_plan_file":"/public-fixture-absent/reference.json","kind":"real_wallet",
        "measured_actions":6,"arrival_interval_ms":10000,"offered_interval_ms":60000,
        "drain_seconds":120,"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,
        "observer_roles":2,"retry_rounds":2}))
    .expect("public plan")
}
fn event(sequence: usize, kind: &str) -> NodeEvent {
    serde_json::from_value(
        json!({"schema":"cec-w08-node-event-v1","context_sha256":"11".repeat(32),
        "sequence":sequence,"action":1,"tx_id_hex":"22".repeat(32),"kind":kind,
        "monotonic_ns":100+sequence as u64,"invocation_mono_ns":null,
        "phase_attempt":null,"peer_index":null,"local":null,"code":null,"action_phase":null,
        "reference_sha256":null,"slot_occupancy":null,"ready_waiting":null,"held":null}),
    )
    .expect("public event")
}
fn publication(sequence: usize, kind: &str, invocation: Option<u64>) -> NodeEvent {
    let mut value = event(sequence, kind);
    value.phase_attempt = Some(0);
    value.peer_index = Some(0);
    value.local = Some(true);
    value.invocation_mono_ns = invocation;
    value
}
fn accept(state: &mut Events, value: &NodeEvent) {
    okay(state.accept(value, &"11".repeat(32), 1000));
}

#[test]
fn boxed_node_event_preserves_journal_representation() {
    let node = event(0, "ADMITTED");
    let expected = json!({
        "event": "w08",
        "observation": {
            "kind": "node",
            "sha256": "33".repeat(32),
            "event": serde_json::to_value(&node).expect("public node event"),
        },
    });
    let journal = Event::W08 {
        observation: Observation::Node {
            sha256: "33".repeat(32),
            event: Box::new(node),
        },
    };
    assert_eq!(
        serde_json::to_value(journal).expect("public journal event"),
        expected
    );
}

#[test]
fn closed_event_requires_null_fields_and_rejects_unknown_duplicate_fields() {
    let value = serde_json::to_value(event(0, "ADMITTED")).expect("encoding");
    let mut missing = value.clone();
    missing
        .as_object_mut()
        .unwrap()
        .remove("invocation_mono_ns");
    assert!(serde_json::from_value::<NodeEvent>(missing).is_err());
    let mut extra = value.clone();
    extra["caller_deadline"] = json!(1);
    assert!(serde_json::from_value::<NodeEvent>(extra).is_err());
    let raw = serde_json::to_string(&value).unwrap();
    let duplicate = raw.replacen('{', "{\"sequence\":0,", 1);
    assert!(serde_json::from_str::<NodeEvent>(&duplicate).is_err());
    let mut bad = event(0, "PUBLISH_INTENT");
    bad.invocation_mono_ns = Some(90);
    rejects(bad.validate(), "W08_NODE_EVENT");
}

#[test]
fn intent_is_unresolved_and_does_not_advance_release_order() {
    let mut state = Events::new();
    accept(&mut state, &event(0, "COLLECTOR_START"));
    accept(&mut state, &publication(1, "PUBLISH_INTENT", None));
    assert_eq!(state.calls.len(), 1);
    assert!(state.observed_calls.is_empty());
    assert!(!state.ordered(2));
    accept(&mut state, &publication(2, "PUBLISH_CALL", Some(101)));
    assert_eq!(state.calls.len(), 1);
    assert!(!state.ordered(2));
    accept(&mut state, &publication(3, "PUBLISH_RESULT", Some(101)));
    assert!(state.calls.is_empty());
    assert!(!state.ordered(2));
    let mut phase = event(4, "PHASE_RESULT");
    phase.action_phase = Some("released".into());
    accept(&mut state, &phase);
    assert!(state.ordered(2));
    assert_eq!(state.collectors.len(), 1);
    accept(&mut state, &event(5, "COLLECTOR_RESULT"));
    assert!(state.collectors.is_empty());
}

#[test]
fn refused_intent_is_not_an_actual_call_and_mismatched_completion_fails() {
    let mut state = Events::new();
    accept(&mut state, &publication(0, "PUBLISH_INTENT", None));
    accept(&mut state, &publication(1, "PUBLISH_RESULT", None));
    assert!(state.calls.is_empty() && state.observed_calls.is_empty());
    let mut state = Events::new();
    accept(&mut state, &publication(0, "PUBLISH_INTENT", None));
    rejects(
        state.accept(
            &publication(1, "PUBLISH_RESULT", Some(99)),
            &"11".repeat(32),
            1000,
        ),
        "W08_CALL_CENSUS",
    );
    let mut state = Events::new();
    rejects(
        state.accept(
            &publication(0, "PUBLISH_CALL", Some(99)),
            &"11".repeat(32),
            1000,
        ),
        "W08_CALL_CENSUS",
    );
}

#[test]
fn expiry_is_not_collector_completion_and_mismatched_pair_fails() {
    let mut state = Events::new();
    accept(&mut state, &event(0, "COLLECTOR_START"));
    let mut expiry = event(1, "EXPIRED");
    expiry.action_phase = Some("expired".into());
    accept(&mut state, &expiry);
    assert!(state.ordered(2));
    assert_eq!(state.collectors.len(), 1);
    let mut wrong = event(2, "COLLECTOR_RESULT");
    wrong.tx_id_hex = Some("33".repeat(32));
    rejects(
        state.accept(&wrong, &"11".repeat(32), 1000),
        "W08_COLLECTOR_CENSUS",
    );
    let mut state = Events::new();
    accept(&mut state, &event(0, "COLLECTOR_START"));
    rejects(
        state.accept(&event(1, "COLLECTOR_START"), &"11".repeat(32), 1000),
        "W08_COLLECTOR_CENSUS",
    );
}

#[test]
fn context_sequence_future_and_missing_identity_are_refused() {
    rejects(
        Events::new().accept(&event(1, "ADMITTED"), &"11".repeat(32), 1000),
        "W08_EVENT_ORDER",
    );
    rejects(
        Events::new().accept(&event(0, "ADMITTED"), &"33".repeat(32), 1000),
        "W08_EVENT_ORDER",
    );
    rejects(
        Events::new().accept(&event(0, "ADMITTED"), &"11".repeat(32), 99),
        "W08_EVENT_ORDER",
    );
    let mut missing = event(0, "COLLECTOR_START");
    missing.action = None;
    rejects(
        Events::new().accept(&missing, &"11".repeat(32), 1000),
        "W08_CALL_ID",
    );
}

#[test]
fn shared_clock_bracket_never_shortens_hold_or_extends_cutoff() {
    let bridge = ClockBridge {
        clock_name: "CLOCK_MONOTONIC",
        boot_id: "public fixture".into(),
        time_namespace_inode: 1,
        rust_relative_marker_ns: 20,
        monotonic_before_ns: 100,
        monotonic_after_ns: 104,
        bracket_width_ns: 4,
    };
    let session = Session {
        gate: Gate {
            node: None,
            context_hash: None,
            bridge,
            node_ready: None,
        },
        epoch: 1000,
        started: None,
    };
    let window = okay(session.window(&plan()));
    assert_eq!(window.start, 920);
    assert_eq!(window.end, 916 + release::OFFERED_NS);
    assert_eq!(window.stop, 916 + release::OFFERED_NS + release::DRAIN_NS);
    for i in 1..=6 {
        let schedule = 1000 + (i as u64 - 1) * release::SPACING_NS;
        assert_eq!(
            okay(window.scheduled(i)),
            okay(upper(&session.gate.bridge, schedule))
        );
        assert_eq!(
            okay(window.deadline(i)),
            okay(lower(&session.gate.bridge, schedule + release::ACTION_NS))
        );
    }
    rejects(lower(&session.gate.bridge, 103), "W08_CLOCK_RANGE");
}

#[test]
fn independent_recipient_closeout_requires_disjoint_complete_partition() {
    let complete = Observation::RecipientCloseout {
        received: BTreeSet::from([1, 2]),
        late_nonactivated: BTreeSet::from([1]),
        activated: BTreeSet::from([2]),
        terminal: BTreeSet::from([2]),
    };
    okay(complete.validate());
    assert!(complete.permitted(Role::Recipient));
    assert!(!complete.permitted(Role::Issuer));
    let incomplete = Observation::RecipientCloseout {
        received: BTreeSet::from([1, 2]),
        late_nonactivated: BTreeSet::from([1]),
        activated: BTreeSet::from([2]),
        terminal: BTreeSet::new(),
    };
    rejects(incomplete.validate(), "W08_RECIPIENT_PARTITION");
    let overlap = Observation::RecipientCloseout {
        received: BTreeSet::from([1]),
        late_nonactivated: BTreeSet::from([1]),
        activated: BTreeSet::from([1]),
        terminal: BTreeSet::from([1]),
    };
    rejects(overlap.validate(), "W08_RECIPIENT_PARTITION");
}

fn record(sequence: u64, observation: Observation) -> Record {
    Record {
        role: Role::Issuer,
        sequence,
        recorded_ns: sequence,
        event: Event::W08 { observation },
    }
}
fn reducer() -> Reducer {
    let window = okay(Window::from_plan(100, &plan()));
    let mut reducer = okay(Reducer::base(window, Kind::RealWallet));
    okay(reducer.set_w08_context(json!({"public_component_fixture":true})));
    reducer
}

#[test]
fn actual_work_capacity_and_closeout_do_not_follow_logical_expiry() {
    let mut reducer = reducer();
    for i in 1..=3 {
        okay(reducer.apply(record(
            i as u64,
            Observation::Work {
                action: i,
                started: true,
                monotonic_ns: i as u64,
            },
        )));
    }
    rejects(
        reducer.apply(record(
            4,
            Observation::Work {
                action: 4,
                started: true,
                monotonic_ns: 4,
            },
        )),
        "W08_ACTUAL_WORK_CENSUS",
    );
    rejects(
        reducer.apply(record(
            4,
            Observation::Closeout {
                actual_local_work_inflight: false,
                node_process_closeout_required: true,
                unresolved_node_calls: 0,
            },
        )),
        "W08_ACTUAL_WORK_NOT_JOINED",
    );
    for i in 1..=3 {
        okay(reducer.apply(record(
            (i + 3) as u64,
            Observation::Work {
                action: i,
                started: false,
                monotonic_ns: (i + 3) as u64,
            },
        )));
    }
    okay(reducer.apply(record(
        7,
        Observation::Closeout {
            actual_local_work_inflight: false,
            node_process_closeout_required: true,
            unresolved_node_calls: 1,
        },
    )));
    okay(reducer.finish(20, None));
    assert!(!reducer.passed());
}

#[test]
fn empty_role_completions_never_invent_six_action_census() {
    let mut reducer = reducer();
    okay(reducer.apply(record(
        1,
        Observation::Closeout {
            actual_local_work_inflight: false,
            node_process_closeout_required: false,
            unresolved_node_calls: 0,
        },
    )));
    for role in Role::ALL {
        okay(reducer.apply(Record {
            role,
            sequence: if role == Role::Issuer { 2 } else { 1 },
            recorded_ns: 10,
            event: Event::Complete,
        }));
    }
    okay(reducer.finish(20, None));
    assert!(!reducer.passed());
    assert_eq!(reducer.summary()["state"], "FAIL");
}

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cec-w08-public-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::SeqCst)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .expect("public fixture directory");
        Self(path)
    }
    fn directory(&self) -> Directory {
        let path = self.0.join("gate");
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        okay(Directory::open(path, &self.0))
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

#[test]
fn private_create_only_and_held_directory_identity_preserve_first_bytes() {
    let fixture = Fixture::new();
    let directory = fixture.directory();
    okay(directory.create("public.json", b"{\"fixture\":true}"));
    rejects(
        directory.create("public.json", b"replacement"),
        "W08_CREATE_ONLY",
    );
    assert_eq!(
        okay(directory.read("public.json")).unwrap(),
        b"{\"fixture\":true}"
    );
    symlink("public.json", directory.path.join("alias.json")).unwrap();
    rejects(directory.read("alias.json"), "W08_READ");
    fs::hard_link(
        directory.path.join("public.json"),
        directory.path.join("hard.json"),
    )
    .unwrap();
    rejects(directory.read("hard.json"), "W08_PRIVATE_FILE");
    fs::rename(&directory.path, fixture.0.join("retained")).unwrap();
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory.path)
        .unwrap();
    rejects(directory.stable(), "W08_DIRECTORY_CHANGED");
    rejects(Directory::name(".."), "W08_FILENAME");
}

#[test]
fn w08_reference_validation_precedes_runtime_outputs() {
    let fixture = Fixture::new();
    let path = fixture.0.join("plan.json");
    let reference = fixture.0.join("reference.json");
    let raw = serde_json::to_vec(&json!({"schema":"cec-concurrent-load-plan-v4",
        "reference_plan_file":reference,"kind":"consensus_only",
        "measured_actions":6,"arrival_interval_ms":10000,"offered_interval_ms":60000,
        "drain_seconds":120,"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,
        "observer_roles":2,"retry_rounds":2}))
    .unwrap();
    fs::write(&path, raw).unwrap();
    fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
    rejects(execute(&path, Instant::now()), "PRIVATE_PATH_IO");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 1);
    fs::write(&reference, b"{}").unwrap();
    fs::set_permissions(&reference, fs::Permissions::from_mode(0o600)).unwrap();
    rejects(execute(&path, Instant::now()), "PLAN_ENCODING");
    assert_eq!(fs::read_dir(&fixture.0).unwrap().count(), 2);
}
