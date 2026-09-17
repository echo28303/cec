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
