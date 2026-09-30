//! Public lifecycle/IPC tests. These do not fabricate native warmup acceptance.
use super::*;
use std::net::Shutdown;

fn okay<T>(result: Result<T>) -> T {
    result.unwrap_or_else(|Failure(code)| panic!("{code}"))
}
fn rejected<T>(result: Result<T>, wanted: &str) {
    assert!(matches!(result, Err(Failure(code)) if code == wanted));
}
fn plan_value(kind: &str) -> Value {
    json!({"schema":"cec-concurrent-load-plan-v3","reference_plan_file":"/synthetic/plan",
        "kind":kind,"measured_actions":6,"arrival_interval_ms":5000,"offered_interval_ms":30000,
        "drain_seconds":120,"artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,
        "observer_roles":2,"retry_rounds":2,"w07_barrier":{"schema":SCHEMA,
        "socket_path":"/synthetic/w07.sock","supervisor_pid":1,"supervisor_start_ticks":1,
        "supervisor_executable_sha256":"a".repeat(64),"hold_timeout_seconds":30}})
}
fn plan() -> ConcurrentPlan {
    serde_json::from_value(plan_value("real_wallet")).expect("PUBLIC_PLAN")
}
fn bridge() -> ClockBridge {
    ClockBridge {
        clock_name: "CLOCK_MONOTONIC",
        boot_id: "synthetic".into(),
        time_namespace_inode: 1,
        rust_relative_marker_ns: 1000,
        monotonic_before_ns: 10000,
        monotonic_after_ns: 10010,
        bracket_width_ns: 10,
    }
}
fn command(name: &str) -> Vec<u8> {
    let mut value = json!({"schema":SCHEMA,"command":name,"ready_sha256":"a".repeat(64)});
    if name == "release" {
        value["start_monotonic_ns"] = json!(20_000);
    }
    serde_json::to_vec(&value).expect("PUBLIC_FRAME")
}
fn decide_w07(
    raw: &[u8],
    ready_sha256: &str,
    bridge: &ClockBridge,
    received_monotonic_ns: u64,
    received_relative_ns: u64,
) -> Result<Release> {
    let plan = plan();
    let barrier = plan.w07_barrier.as_ref().expect("BARRIER");
    decide(
        raw,
        ready_sha256,
        bridge,
        received_monotonic_ns,
        received_relative_ns,
        barrier,
        &plan,
    )
}

#[test]
fn explicit_w07_contract_preserves_old_plans_and_both_kinds() {
    for kind in ["real_wallet", "consensus_only"] {
        let original = plan_value(kind);
        let plan: ConcurrentPlan = serde_json::from_value(original.clone()).expect("PUBLIC_PLAN");
        okay(plan.shape());
        let mut absent = original.clone();
        absent
            .as_object_mut()
            .expect("OBJECT")
            .remove("w07_barrier");
        let legacy: ConcurrentPlan = serde_json::from_value(absent.clone()).expect("OLD_V3");
        okay(legacy.shape());
        let old = okay(Window::from_plan(50, &legacy));
        assert_eq!(
            (old.start, old.end, old.stop),
            (50, 30_000_000_050, 150_000_000_050)
        );
        absent["w07_barrier"] = Value::Null;
        assert!(serde_json::from_value::<ConcurrentPlan>(absent).is_err());
        for schema in ["cec-concurrent-load-plan-v1", "cec-concurrent-load-plan-v2"] {
            let mut changed = original.clone();
            changed["schema"] = json!(schema);
            rejected(
                serde_json::from_value::<ConcurrentPlan>(changed)
                    .expect("PUBLIC_PLAN")
                    .shape(),
                "W07_BARRIER_PLAN",
            );
        }
        for (field, value) in [
            ("measured_actions", json!(30)),
            ("arrival_interval_ms", json!(1000)),
            ("offered_interval_ms", json!(60000)),
            ("drain_seconds", json!(119)),
        ] {
            let mut changed = original.clone();
            changed[field] = value;
            rejected(
                serde_json::from_value::<ConcurrentPlan>(changed)
                    .expect("PUBLIC_PLAN")
                    .shape(),
                "W07_BARRIER_PLAN",
            );
        }
        for (field, value) in [
            ("schema", json!("unknown")),
            ("supervisor_pid", json!(0)),
            ("supervisor_start_ticks", json!(0)),
            ("supervisor_executable_sha256", json!("bad")),
            ("hold_timeout_seconds", json!(301)),
            ("socket_path", json!(format!("/{}", "x".repeat(107)))),
        ] {
            let mut changed = original.clone();
            changed["w07_barrier"][field] = value;
            rejected(
                serde_json::from_value::<ConcurrentPlan>(changed)
                    .expect("PUBLIC_PLAN")
                    .shape(),
                "W07_BARRIER_PLAN",
            );
        }
        let mut changed = original.clone();
        changed["w07_barrier"]["bypass"] = json!(true);
        assert!(serde_json::from_value::<ConcurrentPlan>(changed).is_err());
    }
}

#[test]
fn w06_barrier_accepts_only_readiness_and_future_measured_shapes() {
    for (count, interval, offered, hold) in [(2, 5000, 10_000, 180), (60, 2000, 120_000, 300)] {
        let mut value = plan_value("consensus_only");
        value["measured_actions"] = json!(count);
        value["arrival_interval_ms"] = json!(interval);
        value["offered_interval_ms"] = json!(offered);
        value["w07_barrier"]["schema"] = json!(W06_SCHEMA);
        value["w07_barrier"]["hold_timeout_seconds"] = json!(hold);
        let plan: ConcurrentPlan = serde_json::from_value(value.clone()).expect("W06_PLAN");
        okay(plan.shape());
        assert!(plan.is_w06());
        value["measured_actions"] = json!(count + 1);
        rejected(
            serde_json::from_value::<ConcurrentPlan>(value)
                .expect("W06_PLAN")
                .shape(),
            "W07_BARRIER_PLAN",
        );
    }
}

#[test]
fn terminal_setup_requires_warmup_and_complete_mode_specific_preparation() {
    for kind in ["real_wallet", "consensus_only"] {
        let plan: ConcurrentPlan = serde_json::from_value(plan_value(kind)).expect("PUBLIC_PLAN");
        let count = if kind == "consensus_only" { 6 } else { 0 };
        for mode in ["cec", "bft-control"] {
            let mut actions = vec![json!({"outcome":"PASS"})];
            actions.extend((0..6).map(|_| json!({"outcome":"NOT_STARTED","attempted":false})));
            let setup = json!({"schema":"cec-concurrent-load-setup-v2","mode":mode,"state":"PASS","actions":actions});
            okay(terminal_setup(&setup, &plan, count, mode));
            rejected(
                terminal_setup(&setup, &plan, count + 1, mode),
                "W07_SETUP_TERMINAL",
            );
            rejected(
                terminal_setup(
                    &setup,
                    &plan,
                    count,
                    if mode == "cec" { "bft-control" } else { "cec" },
                ),
                "W07_SETUP_TERMINAL",
            );
            let mut changed = setup.clone();
            changed["actions"][0]["outcome"] = json!("RUNNING");
            rejected(
                terminal_setup(&changed, &plan, count, mode),
                "W07_SETUP_TERMINAL",
            );
            let mut changed = setup.clone();
            changed["actions"][1]["attempted"] = json!(true);
            rejected(
                terminal_setup(&changed, &plan, count, mode),
                "W07_SETUP_TERMINAL",
            );
        }
    }
}

#[test]
fn release_preserves_arm_boundary_cutoff_uncertainty_and_late_censoring() {
    let clock = bridge();
    for received in [20_000, 25_000, 200_000_000_000] {
        let release = okay(decide_w07(
            &command("release"),
            &"a".repeat(64),
            &clock,
            received,
            received - 9000,
        ));
        assert_eq!(release.cutoff_monotonic_ns, 150_000_020_000);
        assert_eq!(release.release_lag_ns, received - 20_000);
        assert_eq!(release.mapped_start_earliest_ns, 10_990);
        assert_eq!(release.mapped_start_latest_ns, 11_000);
        let window = okay(release.window(&plan()));
        assert_eq!(window.start, 11_000);
        assert_eq!(window.end, 30_000_010_990);
        assert_eq!(window.stop, 150_000_010_990);
        assert_eq!(okay(window.deadline(6)), 145_000_011_000);
        let selected = plan();
        let full_window_ns = selected.offered_interval_ms.unwrap() * 1_000_000
            + selected.drain_seconds * 1_000_000_000;
        assert!(window.stop < window.start + full_window_ns);
    }
}

#[test]
fn cancel_wrong_identity_or_clock_never_produces_a_measured_window() {
    let clock = bridge();
    rejected(
        decide_w07(&command("cancel"), &"a".repeat(64), &clock, 25_000, 16_000),
        "W07_CANCELLED",
    );
    rejected(
        decide_w07(&command("release"), &"b".repeat(64), &clock, 25_000, 16_000),
        "W07_RELEASE_BINDING",
    );
    let mut value: Value = serde_json::from_slice(&command("release")).expect("FRAME");
    for (field, replacement, expected) in [
        ("schema", json!("future"), "W07_RELEASE_BINDING"),
        ("start_monotonic_ns", json!(1), "W07_RELEASE_TIME"),
        ("start_monotonic_ns", json!(u64::MAX), "W07_RELEASE_TIME"),
        ("extra", json!(true), "W07_COMMAND_ENCODING"),
    ] {
        let original = value.clone();
        value[field] = replacement;
        rejected(
            decide_w07(
                &serde_json::to_vec(&value).expect("FRAME"),
                &"a".repeat(64),
                &clock,
                25_000,
                16_000,
            ),
            expected,
        );
        value = original;
    }
    rejected(
        decide_w07(
            &vec![b'x'; MAX_FRAME + 1],
            &"a".repeat(64),
            &clock,
            25_000,
            16_000,
        ),
        "W07_FRAME_BOUND",
    );
}

#[test]
fn connected_exchange_holds_until_exact_single_frame_half_close() {
    let (mut driver, mut supervisor) = UnixStream::pair().expect("PUBLIC_SOCKET_PAIR");
    let origin = Instant::now();
    thread::scope(|scope| {
        let (done_tx, done_rx) = mpsc::channel();
        let child = scope.spawn(move || {
            let result = exchange(&mut driver, b"ready\n", origin, 2_000_000_000);
            done_tx.send(()).expect("DONE");
            result
        });
        let mut notice = [0u8; 6];
        supervisor.read_exact(&mut notice).expect("NOTICE");
        assert_eq!(&notice, b"ready\n");
        assert!(done_rx.recv_timeout(Duration::from_millis(40)).is_err());
        supervisor.write_all(&command("release")).expect("FRAME");
        supervisor.write_all(b"\n").expect("FRAME");
        // A newline alone cannot smuggle a later second frame.
        assert!(done_rx.recv_timeout(Duration::from_millis(40)).is_err());
        supervisor.shutdown(Shutdown::Write).expect("HALF_CLOSE");
        assert_eq!(okay(child.join().expect("JOIN")), command("release"));
    });
}

#[test]
fn connected_exchange_times_out_and_rejects_disconnect_extra_frames_and_overflow() {
    let (mut driver, _supervisor) = UnixStream::pair().expect("PAIR");
    rejected(
        exchange(&mut driver, b"", Instant::now(), 20_000_000),
        "W07_HOLD_TIMEOUT",
    );
    for (frame, expected) in [
        (b"".to_vec(), "W07_FRAME_ENCODING"),
        (b"{}\n{}\n".to_vec(), "W07_FRAME_ENCODING"),
        (vec![b'x'; MAX_FRAME + 1], "W07_FRAME_BOUND"),
    ] {
        let (mut driver, mut supervisor) = UnixStream::pair().expect("PAIR");
        supervisor.write_all(&frame).expect("FRAME");
        supervisor.shutdown(Shutdown::Write).expect("HALF_CLOSE");
        rejected(
            exchange(&mut driver, b"", Instant::now(), 1_000_000_000),
            expected,
        );
    }
}

#[test]
fn actual_local_peer_credentials_require_exact_pid_start_and_executable() {
    let (driver_socket, _peer) = UnixStream::pair().expect("PAIR");
    // SAFETY: reads current effective UID without mutation.
    let driver = okay(process_identity(std::process::id(), unsafe {
        libc::geteuid()
    }));
    let mut plan = plan().w07_barrier.expect("BARRIER");
    plan.supervisor_pid = driver.pid;
    plan.supervisor_start_ticks = driver.start_ticks;
    plan.supervisor_executable_sha256 = driver.executable_sha256.clone();
    okay(authenticate(&driver_socket, &plan, &driver));
    plan.supervisor_start_ticks += 1;
    rejected(
        authenticate(&driver_socket, &plan, &driver),
        "W07_SUPERVISOR_IDENTITY",
    );
    plan.supervisor_start_ticks = driver.start_ticks;
    plan.supervisor_executable_sha256 = "0".repeat(64);
    rejected(
        authenticate(&driver_socket, &plan, &driver),
        "W07_SUPERVISOR_IDENTITY",
    );
    plan.supervisor_pid = if driver.pid == 1 { 2 } else { 1 };
    rejected(
        authenticate(&driver_socket, &plan, &driver),
        "W07_SUPERVISOR_CREDENTIALS",
    );
}

#[test]
fn ready_publication_is_bounded_and_never_replaces_prior_terminal_evidence() {
    let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local");
    let directory = root.join(format!("w07-ready-test-{}", std::process::id()));
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&directory)
        .expect("NEW_SCRATCH");
    let value = json!({"public":"synthetic"});
    let hash = okay(create_ready(&directory, &value));
    let first = fs::read(directory.join("warmup-terminal.json")).expect("READY");
    assert_eq!(hash, sha(&first));
    rejected(
        create_ready(&directory, &json!({"replace":true})),
        "W07_READY_IO",
    );
    assert_eq!(
        fs::read(directory.join("warmup-terminal.json")).expect("READY"),
        first
    );
    rejected(
        create_ready(&directory, &json!({"oversized":"x".repeat(MAX_READY)})),
        "W07_READY_BOUND",
    );
    // Only the three exact synthetic artifacts owned by this test are removed.
    fs::remove_file(directory.join("warmup-terminal.json.next")).expect("TEMP");
    fs::remove_file(directory.join("warmup-terminal.json")).expect("READY");
    fs::remove_dir(directory).expect("EMPTY_SCRATCH");
}

#[test]
fn legacy_traces_and_summaries_omit_barrier_and_w07_retains_exact_release() {
    for window in [
        okay(Window::new(100)),
        okay(Window::bounded(100, 2, 100_000_000, DRAIN_NS, false)),
        okay(Window::bounded_v3(100, 6, SPACING_NS, DRAIN_NS)),
    ] {
        for kind in [Kind::RealWallet, Kind::ConsensusOnly] {
            let reducer = okay(Reducer::base(window, kind));
            let trace = serde_json::to_value(&reducer).expect("PUBLIC_TRACE");
            assert!(trace.get("w07_release").is_none());
            assert!(reducer.summary().get("w07_release").is_none());
        }
    }
    let release = okay(decide_w07(
        &command("release"),
        &"a".repeat(64),
        &bridge(),
        25_000,
        16_000,
    ));
    let expected = serde_json::to_value(&release).expect("PUBLIC_RELEASE");
    let mut reducer = okay(Reducer::base(
        okay(release.window(&plan())),
        Kind::RealWallet,
    ));
    okay(reducer.set_w07_release(release));
    let trace = serde_json::to_value(&reducer).expect("PUBLIC_TRACE");
    assert_eq!(trace["w07_release"], expected);
    assert_eq!(reducer.summary()["w07_release"], expected);
    assert_eq!(
        trace["global_drain_deadline_ns"],
        expected["mapped_cutoff_earliest_ns"]
    );
    assert_eq!(
        trace["provenance"]["concurrent_barrier_sha256"],
        sha(include_bytes!("barrier.rs"))
    );
}
