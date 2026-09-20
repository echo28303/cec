use super::*;
use cec_store::{ColumnFamilyStorageMetrics, StorageCounters, StorageMetricUnavailable};

fn snapshot() -> StorageMetricsSnapshot {
    let zero = StorageMetric::Available(0);
    StorageMetricsSnapshot {
        db_open_epoch: [0x12; 16],
        sample_started_ns: u64::MAX - 1,
        sample_finished_ns: u64::MAX,
        statistics_available: true,
        counters: StorageCounters {
            compact_file_read_bytes: StorageMetric::Available(u64::MAX),
            compact_file_write_bytes: zero,
            flush_file_write_bytes: zero,
            compaction_cpu_us: zero,
            timed_compaction_runs: zero,
            compaction_run_us: zero,
            timed_flush_runs: zero,
            flush_run_us: zero,
        },
        running_compactions: zero,
        running_flushes: StorageMetric::Unavailable(StorageMetricUnavailable::UnsupportedProperty),
        column_families: std::array::from_fn(|index| ColumnFamilyStorageMetrics {
            name: if index == 0 {
                "default"
            } else {
                cec_store::COLUMN_FAMILIES[index - 1]
            },
            compaction_pending: zero,
            mem_table_flush_pending: zero,
            immutable_memtables: zero,
            estimated_pending_compaction_bytes: zero,
            background_errors: zero,
        }),
    }
}

#[test]
fn storage_json_preserves_full_precision_and_unknown_is_not_zero() {
    let value = storage(snapshot()).unwrap();
    let encoded = serde_json::to_vec(&value).unwrap();
    assert!(encoded.len() < 16 * 1024);
    let decoded: Value = serde_json::from_slice(&encoded).unwrap();
    assert_eq!(decoded["sample_started_ns"], "18446744073709551614");
    assert_eq!(decoded["sample_finished_ns"], "18446744073709551615");
    assert_eq!(
        decoded["counters"]["compact_file_read_bytes"],
        json!({"value":"18446744073709551615","unavailable_reason":null})
    );
    assert_eq!(
        decoded["db_gauges"]["running_compactions"],
        json!({"value":"0","unavailable_reason":null})
    );
    assert_eq!(
        decoded["db_gauges"]["running_flushes"],
        json!({"value":null,"unavailable_reason":"UNSUPPORTED_PROPERTY"})
    );
    assert_eq!(decoded["db_gauges"].as_object().unwrap().len(), 2);
    let families = decoded["column_families"].as_array().unwrap();
    assert_eq!(families.len(), 17);
    assert!(
        families
            .iter()
            .all(|cf| cf.get("running_compactions").is_none())
    );
    assert_eq!(
        decoded["counter_units"]["compaction_cpu_us"],
        "microseconds"
    );
    assert_eq!(
        decoded["counter_units"]["timed_compaction_runs"],
        "recorded_runs"
    );
}

#[test]
fn storage_json_refuses_untrusted_or_misordered_cf_names_and_reverse_clocks() {
    let mut invalid = snapshot();
    invalid.column_families[0].name = "runtime-path-must-not-escape";
    assert_eq!(storage(invalid), Err(cec_api::Code::StorageFailure));
    let mut misordered = snapshot();
    misordered.column_families.swap(1, 2);
    assert_eq!(storage(misordered), Err(cec_api::Code::StorageFailure));
    let mut reverse = snapshot();
    reverse.sample_finished_ns = reverse.sample_started_ns - 1;
    assert_eq!(storage(reverse), Err(cec_api::Code::StorageFailure));
}

#[test]
fn disabled_statistics_remain_explicitly_unavailable_with_configured_level() {
    let mut disabled = snapshot();
    disabled.statistics_available = false;
    let unavailable = StorageMetric::Unavailable(StorageMetricUnavailable::StatisticsDisabled);
    disabled.counters = StorageCounters {
        compact_file_read_bytes: unavailable,
        compact_file_write_bytes: unavailable,
        flush_file_write_bytes: unavailable,
        compaction_cpu_us: unavailable,
        timed_compaction_runs: unavailable,
        compaction_run_us: unavailable,
        timed_flush_runs: unavailable,
        flush_run_us: unavailable,
    };
    let value = storage(disabled).unwrap();
    assert_eq!(value["statistics_available"], false);
    assert_eq!(
        value["configured_statistics_level"],
        "except_detailed_timers"
    );
    assert!(
        value["counters"]
            .as_object()
            .unwrap()
            .values()
            .all(|counter| {
                counter == &json!({"value":null,"unavailable_reason":"STATISTICS_DISABLED"})
            })
    );
}

#[test]
fn diagnostics_are_bounded_ordered_non_draining_and_explicit_about_eviction() {
    let metrics = Metrics::default();
    for i in 0..DIAGNOSTIC_CAPACITY + 7 {
        metrics.diagnostic(
            Diagnostic::new(
                Some([i as u8; 32]),
                Stage::Admission,
                Origin::PaymentQueue,
                Outcome::Started,
            )
            .result(&Err::<(), _>(Code::Busy)),
        );
    }
    let value = metrics.diagnostic_snapshot();
    assert_eq!(value, metrics.diagnostic_snapshot());
    assert_eq!(value["evicted"], "7");
    assert_eq!(
        value["last_sequence"],
        (DIAGNOSTIC_CAPACITY + 7).to_string()
    );
    let events = value["events"].as_array().unwrap();
    assert_eq!(events.len(), DIAGNOSTIC_CAPACITY);
    assert_eq!(events[0]["sequence"], "8");
    for pair in events.windows(2) {
        assert!(
            pair[0]["elapsed_ns"]
                .as_str()
                .unwrap()
                .parse::<u64>()
                .unwrap()
                <= pair[1]["elapsed_ns"]
                    .as_str()
                    .unwrap()
                    .parse::<u64>()
                    .unwrap()
        );
    }
    // Full fixed envelope remains far below the existing 32MiB HTTP response cap.
    assert!(serde_json::to_vec(&value).unwrap().len() < 256 * 1024);
    assert_eq!(events[0].as_object().unwrap().len(), 11);
    assert_eq!(events[0]["code"], "BUSY");
    assert_eq!(events[0]["origin"], "PAYMENT_QUEUE");
    assert!(events[0]["quorum"].is_null());
}

#[test]
fn diagnostics_keep_transaction_phase_failure_and_quorum_distinct() {
    let metrics = Metrics::default();
    let mut event = Diagnostic::new(
        Some([0x19; 32]),
        Stage::Publish,
        Origin::Remote,
        Outcome::Started,
    );
    event.attempt = Some(2);
    event.peer_index = Some(3);
    event.verified_votes = Some(2);
    event.quorum = Some(3);
    metrics.diagnostic(event.result(&Err::<(), _>(Code::NotReady)));
    event.origin = Origin::Collector;
    event.peer_index = None;
    event.outcome = Outcome::Exhausted;
    event.code = Some(Code::Unavailable);
    metrics.diagnostic(event);
    let value = metrics.diagnostic_snapshot();
    let first = &value["events"][0];
    assert_eq!(first["tx_id_hex"], hex::encode([0x19; 32]));
    assert_eq!(first["stage"], "PUBLISH");
    assert_eq!(first["code"], "NOT_READY");
    assert_eq!(first["verified_votes"], 2);
    assert_eq!(first["quorum"], 3);
    assert_eq!(first["attempt"], 2);
    assert_eq!(value["events"][1]["outcome"], "EXHAUSTED");
    assert_eq!(value["events"][1]["verified_votes"], 2);
    let empty = Metrics::default().diagnostic_snapshot();
    assert_eq!(empty["last_sequence"], "0");
    assert_eq!(empty["events"], json!([]));
}

#[test]
fn diagnostics_expose_sequence_exhaustion_and_lock_failure_without_affecting_results() {
    let metrics = Metrics::default();
    metrics.diagnostics.lock().unwrap().sequence = u64::MAX;
    metrics.diagnostic(Diagnostic::new(
        None,
        Stage::Admission,
        Origin::Decode,
        Outcome::Error,
    ));
    let value = metrics.diagnostic_snapshot();
    assert_eq!(value["last_sequence"], u64::MAX.to_string());
    assert_eq!(value["sequence_exhausted"], true);
    assert_eq!(value["events"], json!([]));
    let _ = std::panic::catch_unwind(|| {
        let _guard = metrics.diagnostics.lock().unwrap();
        panic!("public synthetic lock poison");
    });
    metrics.diagnostic(Diagnostic::new(
        None,
        Stage::Admission,
        Origin::Decode,
        Outcome::Error,
    ));
    assert_eq!(metrics.diagnostic_lock_losses.load(Ordering::Relaxed), 1);
    assert_eq!(
        metrics.diagnostic_snapshot()["unavailable_reason"],
        "LOCK_POISONED"
    );
}

#[test]
fn admission_readiness_preserves_branch_priority_and_lazy_pause_read() {
    assert_eq!(
        readiness(false, || panic!("must remain lazy")),
        Err(Origin::ReadinessFlag)
    );
    assert_eq!(readiness(true, || true), Err(Origin::AnchorSyncPaused));
    assert_eq!(readiness(true, || false), Ok(()));
}

#[test]
fn full_diagnostics_metrics_envelope_fits_existing_64k_sampler_bound() {
    let metrics = Metrics::default();
    let mut event = Diagnostic::new(
        Some([0xff; 32]),
        Stage::RetainedReservation,
        Origin::VerificationPermit,
        Outcome::InvalidArtifact,
    );
    event.code = Some(Code::InvalidAuthorization);
    event.attempt = Some(u8::MAX); // conservative even beyond the production 0..2
    event.peer_index = Some(u32::MAX);
    event.verified_votes = Some(u32::MAX);
    event.quorum = Some(u32::MAX);
    for _ in 0..DIAGNOSTIC_CAPACITY {
        metrics.diagnostic(event);
    }
    {
        let mut state = metrics.diagnostics.lock().unwrap();
        state.sequence = u64::MAX;
        state.evicted = u64::MAX;
        for entry in &mut state.events {
            entry.sequence = u64::MAX;
            entry.elapsed_ns = u64::MAX;
        }
    }
    for counter in [
        &metrics.submitted,
        &metrics.rejected,
        &metrics.complete,
        &metrics.unresolved,
        &metrics.diagnostic_lock_losses,
    ] {
        counter.store(u64::MAX, Ordering::Relaxed);
    }
    metrics.phase(Phase::Reserve, Duration::MAX);
    metrics.phase(Phase::Publish, Duration::MAX);
    metrics.verify(Duration::MAX);
    let mut value = metrics.snapshot();
    let context = json!({"run_id":"f".repeat(32), "mode":"bft-control",
        "network_id_hex":"f".repeat(64), "config_hash_hex":"f".repeat(64),
        "profile_id_hex":"f".repeat(64), "transport_peer_id":"z".repeat(64),
        "native_engine_node_id":"f".repeat(40)});
    value["storage"] = storage(snapshot()).unwrap();
    value["storage"]["context"] = context.clone();
    value["diagnostics"]["context"] = context;
    value["diagnostics"]["db_open_epoch_hex"] = json!("f".repeat(32));
    value["transport"] = json!({"logical_frame_bytes_sent":u64::MAX,
        "logical_frame_bytes_received":u64::MAX, "rejected":u64::MAX,
        "scope":"CEC frame attempts; excludes native engine,TCP,Noise,Yamux"});
    let encoded = serde_json::to_vec(&cec_api::Response::success(value)).unwrap();
    assert!(
        encoded.len() < 60 * 1024,
        "reserve headroom below sampler MAX_BODY=65536"
    );
}
