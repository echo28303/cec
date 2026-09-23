//! Public metadata/state fixtures only. No native verifier, wallet, key or node
//! launch. The ignored native_entry is deliberately never called by these tests.
use super::*;
use std::{
    fs,
    os::unix::fs::{PermissionsExt, symlink},
    sync::atomic::{AtomicU64, Ordering},
};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture {
    root: PathBuf,
    gate: Gate,
}
impl Fixture {
    fn new() -> Self {
        let root = std::env::temp_dir().join(format!(
            "cec-w08-public-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let directory = root.join("gate");
        fs::create_dir(&directory).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let run = Directory::open(&root).unwrap();
        let manifest = run.put("manifest.json", b"public fixture\n").unwrap();
        let dir = Directory::open(&directory).unwrap();
        let context_pin = dir
            .put("context.json", b"public fixture context\n")
            .unwrap();
        let context = Context {
            schema: "cec-w08-node-gate-context-v1".into(),
            run_directory: root.clone(),
            run_id: "01".repeat(16),
            manifest_sha256: manifest,
            node_config: root.join("node.json"),
            node_config_sha256: "02".repeat(32),
            node_image_sha256: "03".repeat(32),
            network_id_hex: "04".repeat(32),
            config_hash_hex: "05".repeat(32),
            profile_id_hex: "06".repeat(32),
            engine_genesis_sha256_hex: "07".repeat(32),
            transport_peer_id: "public fixture".into(),
            kind: "real_wallet".into(),
            mode: "cec".into(),
            operator_id: "v000".into(),
            signer_index: 0,
        };
        Self {
            root,
            gate: Gate {
                context,
                context_pin,
                dir,
                run,
                inner: Mutex::new(Inner::new()),
            },
        }
    }
    fn input(&self, name: &str, value: serde_json::Value) {
        self.gate.dir.json(name, &value).unwrap();
    }
    fn cancel(&self, i: usize) {
        self.input(&format!("cancel-{i:02}.json"),json!({"schema":"cec-w08-node-cancel-v1","context_sha256":self.gate.context_pin,"action":i,"reason":"driver_cancelled"}));
    }
    fn settle(&self, i: usize) {
        self.input(&format!("settled-{i:02}.json"),json!({"schema":"cec-w08-node-settled-v1","context_sha256":self.gate.context_pin,"action":i,"reason":"acquisition_joined"}));
    }
    fn full_slots(&self) {
        let now = monotonic_ns().unwrap();
        let start = now.checked_sub(55_000_000_000).unwrap();
        let mut p = policy::Release::new(policy::Mode::Cec, start).unwrap();
        for i in 1..=6 {
            p.offer(i, now).unwrap();
        }
        assert_eq!(p.admit(now).unwrap(), vec![1, 2, 3]);
        self.gate.inner.lock().unwrap().policy = Some(p);
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.root).unwrap();
    }
}
#[test]
fn closed_inputs_reject_unknown_duplicate_and_caller_clock() {
    let pin = "00".repeat(32);
    for raw in [
        format!(
            r#"{{"schema":"cec-w08-node-offer-v1","context_sha256":"{pin}","action":1,"now":0}}"#
        ),
        format!(
            r#"{{"schema":"cec-w08-node-offer-v1","context_sha256":"{pin}","action":1,"action":2}}"#
        ),
    ] {
        assert!(serde_json::from_str::<Offer>(&raw).is_err());
    }
    assert!(serde_json::from_str::<ReleaseRequest>(&format!(r#"{{"schema":"cec-w08-node-release-v1","context_sha256":"{pin}","action":1,"ready_sha256":"{pin}","target_mono_ns":0}}"#)).is_err());
}
#[test]
fn warmup_slot_precedes_enrollment_and_owns_original_cutoff() {
    let f = Fixture::new();
    f.input(
        "offer-00.json",
        json!({"schema":"cec-w08-node-offer-v1","context_sha256":f.gate.context_pin,"action":0}),
    );
    f.gate.poll().unwrap();
    let raw = f.gate.dir.read("slot-00.json", 16384).unwrap().unwrap();
    let slot: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(
        slot["deadline_mono_ns"].as_u64().unwrap() - slot["admitted_mono_ns"].as_u64().unwrap(),
        policy::ACTION_NS
    );
    assert!(f.gate.dir.read("ready-00.json", 16384).unwrap().is_none());
    assert!(f.gate.inner.lock().unwrap().policy.is_none());
    f.gate.poll().unwrap();
    assert_eq!(
        f.gate.dir.read("slot-00.json", 16384).unwrap().unwrap(),
        raw
    );
}
#[test]
fn arm_requires_actual_completed_warmup_and_cannot_renew_epoch() {
    let f = Fixture::new();
    f.input("arm.json",json!({"schema":"cec-w08-node-arm-v1","context_sha256":f.gate.context_pin,"warmup_complete_sha256":"00".repeat(32),"setup_sha256":"01".repeat(32)}));
    assert_eq!(f.gate.poll(), Err(Code::NotReady));
    assert!(f.gate.dir.read("started.json", 16384).unwrap().is_none());
}
#[test]
fn cancelled_slot_needs_terminal_settlement_and_collector_join() {
    let f = Fixture::new();
    f.full_slots();
    f.gate.inner.lock().unwrap().active[1] = true;
    f.cancel(1);
    f.gate.poll().unwrap();
    assert!(
        f.gate
            .inner
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .unwrap()
            .actions()[3]
            .slot_ns
            .is_none()
    );
    f.settle(1);
    f.gate.poll().unwrap();
    assert!(
        f.gate
            .inner
            .lock()
            .unwrap()
            .policy
            .as_ref()
            .unwrap()
            .actions()[3]
            .slot_ns
            .is_none()
    );
    f.gate.inner.lock().unwrap().active[1] = false;
    f.gate.poll().unwrap();
    let s = f.gate.inner.lock().unwrap();
    let p = s.policy.as_ref().unwrap();
    assert!(p.actions()[3].slot_ns.is_some());
    assert_eq!(p.occupancy(), 3);
    assert_eq!(p.actions()[0].phase, policy::Phase::Cancelled);
}
#[test]
fn premature_settlement_is_refused_without_replacement() {
    let f = Fixture::new();
    f.full_slots();
    f.settle(1);
    assert_eq!(f.gate.poll(), Err(Code::NotReady));
    let s = f.gate.inner.lock().unwrap();
    assert!(!s.settled[1]);
    assert!(s.policy.as_ref().unwrap().actions()[3].slot_ns.is_none());
}
#[test]
fn cancellation_preserves_first_error_and_original_schedule() {
    let f = Fixture::new();
    f.full_slots();
    let deadlines = f
        .gate
        .inner
        .lock()
        .unwrap()
        .policy
        .as_ref()
        .unwrap()
        .actions()
        .iter()
        .map(|a| a.deadline_ns)
        .collect::<Vec<_>>();
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"driver_cleanup"}));
    assert_eq!(f.gate.poll(), Ok(PollState::Stopped));
    // Normal cancellation does not invent a primary fault. Later real failures
    // still retain the first actual error, even after expected stop.
    f.gate.fail(Code::StorageFailure);
    f.gate.fail(Code::SafetyHalt);
    let s = f.gate.inner.lock().unwrap();
    assert_eq!(s.primary, Some(Code::StorageFailure));
    assert_eq!(
        s.policy
            .as_ref()
            .unwrap()
            .actions()
            .iter()
            .map(|a| a.deadline_ns)
            .collect::<Vec<_>>(),
        deadlines
    );
}
#[test]
fn create_only_immutable_and_symlink_refusing_public_files() {
    let f = Fixture::new();
    f.gate.dir.put("one.json", b"one").unwrap();
    assert!(f.gate.dir.put("one.json", b"two").is_err());
    assert_eq!(f.gate.dir.read("one.json", 16384).unwrap().unwrap(), b"one");
    fs::write(f.root.join("gate/one.json"), b"two").unwrap();
    assert_eq!(f.gate.dir.read("one.json", 16384), Err(Code::SafetyHalt));
    symlink("one.json", f.root.join("gate/link.json")).unwrap();
    assert!(f.gate.dir.read("link.json", 16384).is_err());
    assert!(f.gate.dir.put("../escape", b"no").is_err());
}
#[test]
fn replaced_held_directory_is_refused() {
    let f = Fixture::new();
    fs::rename(f.root.join("gate"), f.root.join("original")).unwrap();
    fs::create_dir(f.root.join("gate")).unwrap();
    fs::set_permissions(f.root.join("gate"), fs::Permissions::from_mode(0o700)).unwrap();
    assert_eq!(f.gate.dir.stable(), Err(Code::LocalAuthRequired));
}
#[test]
fn observed_unknown_phase_is_not_finished_as_unsent_or_retried() {
    let f = Fixture::new();
    f.full_slots();
    let now = monotonic_ns().unwrap();
    let tx = [9; 32];
    let operation = policy::Operation {
        tx,
        payment: vec![1],
        reserve: Some(vec![2]),
        publication: Some(vec![3]),
    };
    {
        let mut s = f.gate.inner.lock().unwrap();
        // Public synthetic state, never passed to a native collector/verifier.
        let start = now - policy::HOLD_NS - 1;
        let mut p = policy::Release::new(policy::Mode::Cec, start).unwrap();
        p.offer(1, start).unwrap();
        p.admit(start).unwrap();
        p.ready(1, start, operation.clone()).unwrap();
        p.enter_hold(1, start).unwrap();
        p.begin_dispatch(1, now, &operation).unwrap();
        s.policy = Some(p);
        s.first_call[1] = Some(now);
        s.bindings[1] = Some(Bound {
            value: Enrollment {
                schema: "cec-w08-node-action-v1".into(),
                context_sha256: f.gate.context_pin.clone(),
                action: 1,
                tx_id_hex: hex::encode(tx),
                payment_sha256: sha(&[1]),
            },
            pin: "00".repeat(32),
        });
    }
    assert_eq!(
        f.gate.phase_result(&tx, &Err(Code::Unavailable)),
        Err(Code::Unavailable)
    );
    let mut s = f.gate.inner.lock().unwrap();
    let p = s.policy.as_mut().unwrap();
    assert!(p.actions()[0].attempts[0].finished_ns.is_none());
    assert!(
        p.begin_dispatch(1, monotonic_ns().unwrap(), &operation)
            .is_err()
    );
}
#[test]
fn missing_previously_observed_input_is_not_a_fresh_absence() {
    let f = Fixture::new();
    f.gate.dir.put("seen.json", b"public").unwrap();
    f.gate.dir.read("seen.json", 32).unwrap();
    fs::remove_file(f.root.join("gate/seen.json")).unwrap();
    assert_eq!(f.gate.dir.verify_seen(), Err(Code::SafetyHalt));
}
#[test]
fn event_observation_and_api_invocation_clocks_are_distinct() {
    let f = Fixture::new();
    let tx = [8; 32];
    let invocation = monotonic_ns().unwrap();
    {
        let mut s = f.gate.inner.lock().unwrap();
        s.warmup_attempts = 1;
        s.bindings[0] = Some(Bound {
            value: Enrollment {
                schema: "cec-w08-node-action-v1".into(),
                context_sha256: f.gate.context_pin.clone(),
                action: 0,
                tx_id_hex: hex::encode(tx),
                payment_sha256: sha(&[1]),
            },
            pin: "00".repeat(32),
        });
        s.calls[0].insert(0, Some(invocation));
    }
    f.gate
        .result(&tx, "PUBLISH_RESULT", None, Some(0), Some(true))
        .unwrap();
    let mut kinds = Vec::new();
    for n in 0..2 {
        let b = f
            .gate
            .dir
            .read(&format!("event-{n:04}.json"), 16384)
            .unwrap()
            .unwrap();
        let e: serde_json::Value = serde_json::from_slice(&b).unwrap();
        kinds.push(e["kind"].as_str().unwrap().to_owned());
        assert_eq!(e["invocation_mono_ns"], invocation);
        assert!(e["monotonic_ns"].as_u64().unwrap() >= invocation);
        assert_eq!(e["phase_attempt"], 0);
        assert_eq!(e["peer_index"], 0);
        assert_eq!(e["local"], true);
    }
    // Non-publication observations retain their independently optional fields.
    for (n, peer, local) in [(2, Some(3), Some(false)), (3, None, None)] {
        f.gate
            .result(&tx, "RESERVE_RESULT", None, peer, local)
            .unwrap();
        let raw = f
            .gate
            .dir
            .read(&format!("event-{n:04}.json"), 16384)
            .unwrap()
            .unwrap();
        let event: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(event["phase_attempt"], serde_json::Value::Null);
        assert_eq!(event["peer_index"], serde_json::json!(peer));
        assert_eq!(event["local"], serde_json::json!(local));
        assert_eq!(event["invocation_mono_ns"], serde_json::Value::Null);
    }
    assert_eq!(kinds, vec!["PUBLISH_CALL", "PUBLISH_RESULT"]);
    assert!(f.gate.inner.lock().unwrap().calls[0].is_empty());
}
#[test]
fn refused_publication_intent_has_no_observed_call() {
    let f = Fixture::new();
    let tx = [7; 32];
    {
        let mut s = f.gate.inner.lock().unwrap();
        s.warmup_attempts = 1;
        s.bindings[0] = Some(Bound {
            value: Enrollment {
                schema: "cec-w08-node-action-v1".into(),
                context_sha256: f.gate.context_pin.clone(),
                action: 0,
                tx_id_hex: hex::encode(tx),
                payment_sha256: sha(&[1]),
            },
            pin: "00".repeat(32),
        });
        s.calls[0].insert(0, None);
    }
    f.gate
        .result(
            &tx,
            "PUBLISH_RESULT",
            Some(Code::Unavailable),
            Some(0),
            Some(true),
        )
        .unwrap();
    let b = f.gate.dir.read("event-0000.json", 16384).unwrap().unwrap();
    let e: serde_json::Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(e["kind"], "PUBLISH_RESULT");
    assert!(e["invocation_mono_ns"].is_null());
    assert!(f.gate.dir.read("event-0001.json", 16384).unwrap().is_none());
}

fn released_retry_fixture() -> (Fixture, policy::Operation, u64) {
    let f = Fixture::new();
    let now = monotonic_ns().unwrap();
    let start = now - 40_000_000_000;
    let operation = policy::Operation {
        tx: [6; 32],
        payment: vec![1, 2],
        reserve: Some(vec![3]),
        publication: Some(vec![4, 5]),
    };
    let mut p = policy::Release::new(policy::Mode::Cec, start).unwrap();
    p.offer(1, start).unwrap();
    p.admit(start).unwrap();
    p.ready(1, start, operation.clone()).unwrap();
    p.enter_hold(1, start).unwrap();
    p.begin_dispatch(1, now - 4, &operation).unwrap();
    p.finish_attempt(1, now - 3, Some(now - 4), None).unwrap();
    p.begin_dispatch(1, now - 2, &operation).unwrap();
    assert_eq!(p.actions()[0].phase, policy::Phase::Released);
    let held = Held {
        operation: operation.clone(),
        ready_pin: "01".repeat(32),
        target: p.actions()[0].target_ns.unwrap(),
        deadline: p.actions()[0].deadline_ns,
    };
    {
        let mut s = f.gate.inner.lock().unwrap();
        s.policy = Some(p);
        s.held[1] = Some(held);
        s.active[1] = true;
    }
    (f, operation, now)
}
#[test]
fn regression_normal_cancel_all_is_control_success_without_primary_fault() {
    let f = Fixture::new();
    f.full_slots();
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"driver_cleanup"}));
    assert!(
        f.gate.poll().is_ok(),
        "expected cleanup must not become monitor error/FAULT"
    );
    let s = f.gate.inner.lock().unwrap();
    assert_eq!(s.primary, None);
}
#[test]
fn regression_released_exact_inflight_retry_preserves_original_authority() {
    let (f, operation, now) = released_retry_fixture();
    let s = f.gate.inner.lock().unwrap();
    let before = s.policy.as_ref().unwrap().actions()[0].clone();
    assert_eq!(
        Gate::dispatch_attempt(
            &s,
            1,
            now,
            &operation.payment,
            operation.reserve.as_deref().unwrap()
        ),
        Ok(2)
    );
    assert_eq!(s.policy.as_ref().unwrap().actions()[0], before);
    assert_eq!(s.policy.as_ref().unwrap().occupancy(), 0);
}
#[test]
fn normal_monitor_stop_has_cancelled_projection_without_fault_or_new_work() {
    let f = Fixture::new();
    f.full_slots();
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"driver_cleanup"}));
    assert!(!f.gate.monitor_poll());
    let sequence = {
        let s = f.gate.inner.lock().unwrap();
        assert!(s.stop_requested);
        assert_eq!(s.primary, None);
        assert_eq!(Gate::check_live(&s), Err(Code::Unavailable));
        s.sequence
    };
    assert_eq!(sequence, LIMIT as u32);
    for n in 0..sequence {
        let raw = f
            .gate
            .dir
            .read(&format!("event-{n:04}.json"), 16384)
            .unwrap()
            .unwrap();
        let e: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        // These are the same terminal events accepted by the driver's v4
        // projection; the rejected FAULT kind must never arise from normal stop.
        assert_eq!(e["kind"], "CANCELLED");
        assert_eq!(e["action"], n);
        if n > 0 {
            assert_eq!(e["action_phase"], "cancelled");
        }
    }
    assert!(!f.gate.monitor_poll());
    assert_eq!(f.gate.inner.lock().unwrap().sequence, sequence);
}
#[test]
fn expected_stop_keeps_outstanding_callback_until_actual_observation() {
    let f = Fixture::new();
    f.full_slots();
    let tx = [5; 32];
    {
        let mut s = f.gate.inner.lock().unwrap();
        s.active[1] = true;
        s.bindings[1] = Some(Bound {
            value: Enrollment {
                schema: "cec-w08-node-action-v1".into(),
                context_sha256: f.gate.context_pin.clone(),
                action: 1,
                tx_id_hex: hex::encode(tx),
                payment_sha256: sha(&[1]),
            },
            pin: "00".repeat(32),
        });
        f.gate
            .event(
                &mut s,
                "COLLECTOR_START",
                Some(1),
                None,
                None,
                PublicationObservation::default(),
            )
            .unwrap();
    }
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"driver_cleanup"}));
    assert!(!f.gate.monitor_poll());
    assert!(f.gate.inner.lock().unwrap().active[1]);
    f.gate.after_collect(&tx, &Err(Code::Unavailable)).unwrap();
    let s = f.gate.inner.lock().unwrap();
    assert!(!s.active[1]);
    assert_eq!(s.primary, None);
    let raw = f
        .gate
        .dir
        .read(&format!("event-{:04}.json", s.sequence - 1), 16384)
        .unwrap()
        .unwrap();
    let e: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(e["kind"], "COLLECTOR_RESULT");
    assert_eq!(e["tx_id_hex"], hex::encode(tx));
}
#[test]
fn malformed_cleanup_remains_real_fault_not_expected_stop() {
    let f = Fixture::new();
    f.full_slots();
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"other"}));
    assert!(!f.gate.monitor_poll());
    let s = f.gate.inner.lock().unwrap();
    assert_eq!(s.primary, Some(Code::Malformed));
    assert!(!s.stop_requested);
    let raw = f.gate.dir.read("event-0000.json", 16384).unwrap().unwrap();
    let e: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(e["kind"], "FAULT");
}
#[test]
fn released_retry_still_requires_exact_bytes_target_cutoff_and_uncancelled_attempt() {
    let (f, op, now) = released_retry_fixture();
    let mut s = f.gate.inner.lock().unwrap();
    let h = s.held[1].clone().unwrap();
    let rc = op.reserve.as_deref().unwrap();
    assert!(Gate::dispatch_attempt(&s, 1, now, &[9], rc).is_err());
    assert!(Gate::dispatch_attempt(&s, 1, now, &op.payment, &[9]).is_err());
    assert!(Gate::dispatch_attempt(&s, 1, h.target - 1, &op.payment, rc).is_err());
    assert!(Gate::dispatch_attempt(&s, 1, h.deadline, &op.payment, rc).is_err());
    assert_eq!(Gate::dispatch_attempt(&s, 1, now, &op.payment, rc), Ok(2));
    s.policy
        .as_mut()
        .unwrap()
        .cancel(1, now, "PUBLIC_CANCEL")
        .unwrap();
    assert_eq!(
        s.policy.as_ref().unwrap().actions()[0].phase,
        policy::Phase::Released
    );
    assert!(Gate::dispatch_attempt(&s, 1, now, &op.payment, rc).is_err());
    assert_eq!(s.held[1].as_ref().unwrap().target, h.target);
    assert_eq!(s.held[1].as_ref().unwrap().deadline, h.deadline);
}
#[test]
fn released_without_current_unfinished_policy_attempt_cannot_invoke() {
    let (f, op, now) = released_retry_fixture();
    let mut s = f.gate.inner.lock().unwrap();
    s.policy
        .as_mut()
        .unwrap()
        .finish_attempt(1, now, Some(now - 2), None)
        .unwrap();
    assert_eq!(
        s.policy.as_ref().unwrap().actions()[0].phase,
        policy::Phase::Released
    );
    assert_eq!(
        Gate::dispatch_attempt(&s, 1, now, &op.payment, op.reserve.as_deref().unwrap()),
        Err(Code::NotReady)
    );
}

#[test]
fn regression_direct_poll_cancellation_write_failure_survives_monitor_and_close() {
    let f = Fixture::new();
    f.full_slots();
    // Ordinary create-only filesystem failure: a retained public pending file
    // prevents this cancellation event from being created. No native state.
    f.gate
        .dir
        .put("pending-event-0000.json", b"retained public pending write")
        .unwrap();
    f.input("cancel-all.json", json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"driver_cleanup"}));
    // before_collect/acquire_call/hold/call all use this direct poll boundary.
    let callback_error = f.gate.poll();
    assert_eq!(callback_error, Err(Code::StorageFailure));
    assert!(!f.gate.monitor_poll());
    // Runtime shutdown can itself succeed after a collector callback failed.
    f.gate.close(&Ok(())).unwrap();
    let raw = f.gate.dir.read("closed.json", 16384).unwrap().unwrap();
    let closed: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(closed["primary_error"], Code::StorageFailure.to_string());
    assert_eq!(
        f.gate.inner.lock().unwrap().primary,
        Some(Code::StorageFailure)
    );
    assert_eq!(
        f.gate
            .dir
            .read("pending-event-0000.json", 16384)
            .unwrap()
            .unwrap(),
        b"retained public pending write"
    );
}
#[test]
fn direct_poll_latches_first_error_once_without_duplicate_monitor_fault() {
    let f = Fixture::new();
    f.full_slots();
    f.input("cancel-all.json",json!({"schema":"cec-w08-node-cancel-all-v1","context_sha256":f.gate.context_pin,"reason":"invalid"}));
    assert_eq!(f.gate.poll(), Err(Code::Malformed));
    assert!(!f.gate.monitor_poll());
    assert!(!f.gate.monitor_poll());
    assert_eq!(f.gate.fail(Code::StorageFailure), Code::Malformed);
    assert_eq!(f.gate.poll(), Err(Code::Malformed));
    {
        let s = f.gate.inner.lock().unwrap();
        assert_eq!(s.primary, Some(Code::Malformed));
        assert_eq!(s.sequence, 1);
    }
    let raw = f.gate.dir.read("event-0000.json", 16384).unwrap().unwrap();
    let e: serde_json::Value = serde_json::from_slice(&raw).unwrap();
    assert_eq!(e["kind"], "FAULT");
    assert_eq!(e["code"], Code::Malformed.to_string());
    assert!(f.gate.dir.read("event-0001.json", 16384).unwrap().is_none());
}
