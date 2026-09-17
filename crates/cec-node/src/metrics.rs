//! Aggregate bounded metrics; never label by transaction, peer, or wallet.
use cec_core::wire::Phase;
use cec_store::{StorageMetric, StorageMetricsSnapshot};
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::Duration,
};
#[derive(Default)]
pub struct Metrics {
    pub submitted: AtomicU64,
    pub rejected: AtomicU64,
    pub complete: AtomicU64,
    pub unresolved: AtomicU64,
    reserve_us: Mutex<VecDeque<u64>>,
    publish_us: Mutex<VecDeque<u64>>,
    collect_us: Mutex<VecDeque<u64>>,
    verify_us: Mutex<VecDeque<u64>>,
}
fn record(target: &Mutex<VecDeque<u64>>, duration: Duration) {
    if let Ok(mut q) = target.lock() {
        if q.len() == 1024 {
            q.pop_front();
        }
        q.push_back(duration.as_micros().min(u128::from(u64::MAX)) as u64);
    }
}
fn summary(target: &Mutex<VecDeque<u64>>) -> Value {
    let Ok(q) = target.lock() else {
        return Value::Null;
    };
    let mut values = q.iter().copied().collect::<Vec<_>>();
    values.sort_unstable();
    if values.is_empty() {
        return json!({"samples":0,"p50_us":null,"p95_us":null,"p99_us":null});
    }
    let p = |percent: usize| {
        values[(values.len() * percent)
            .div_ceil(100)
            .saturating_sub(1)
            .min(values.len() - 1)]
    };
    json!({"samples":values.len(),"p50_us":p(50),"p95_us":p(95),"p99_us":p(99)})
}
impl Metrics {
    pub fn phase(&self, phase: Phase, d: Duration) {
        record(
            if phase == Phase::Reserve {
                &self.reserve_us
            } else {
                &self.publish_us
            },
            d,
        );
    }
    pub fn verify(&self, d: Duration) {
        record(&self.verify_us, d);
    }
    pub fn collect(&self, d: Duration, success: bool) {
        record(&self.collect_us, d);
        if success {
            self.complete.fetch_add(1, Ordering::Relaxed);
        } else {
            self.unresolved.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub fn snapshot(&self) -> Value {
        json!({"submitted":self.submitted.load(Ordering::Relaxed),"rejected":self.rejected.load(Ordering::Relaxed),"collector_completed":self.complete.load(Ordering::Relaxed),"collector_unresolved":self.unresolved.load(Ordering::Relaxed),"reserve":summary(&self.reserve_us),"publish":summary(&self.publish_us),"collector":summary(&self.collect_us),"verify":summary(&self.verify_us),"timing_scope":"monotonic within this node; bounded last1024 samples; collector completion is not wallet finality"})
    }
}

/// Public, fixed-schema accounting only. Decimal strings preserve the entire
/// u64 range in consumers that otherwise parse JSON numbers as doubles.
fn storage_metric(metric: StorageMetric) -> Value {
    json!({
        "value":metric.value().map(|value| value.to_string()),
        "unavailable_reason":metric.reason_code(),
    })
}

pub(crate) fn storage(snapshot: StorageMetricsSnapshot) -> cec_api::Result<Value> {
    if snapshot.sample_finished_ns < snapshot.sample_started_ns {
        return Err(cec_api::Code::StorageFailure);
    }
    let mut column_families = Vec::with_capacity(cec_store::STORAGE_METRICS_COLUMN_FAMILY_COUNT);
    let names = std::iter::once("default").chain(cec_store::COLUMN_FAMILIES.iter().copied());
    for (cf, name) in snapshot.column_families.iter().zip(names) {
        // Do not emit a runtime name or silently relabel a misordered snapshot.
        if cf.name != name {
            return Err(cec_api::Code::StorageFailure);
        }
        column_families.push(json!({
            "name":name,
            "compaction_pending":storage_metric(cf.compaction_pending),
            "mem_table_flush_pending":storage_metric(cf.mem_table_flush_pending),
            "immutable_memtables":storage_metric(cf.immutable_memtables),
            "estimated_pending_compaction_bytes":storage_metric(cf.estimated_pending_compaction_bytes),
            "background_errors":storage_metric(cf.background_errors),
        }));
    }
    let counters = snapshot.counters;
    Ok(json!({
        "schema_version":cec_store::STORAGE_METRICS_SCHEMA,
        "scope":"CEC RocksDB only; excludes native engine database, signing journals and physical device I/O",
        "db_open_epoch_hex":hex::encode(snapshot.db_open_epoch),
        "sample_started_ns":snapshot.sample_started_ns.to_string(),
        "sample_finished_ns":snapshot.sample_finished_ns.to_string(),
        "clock_scope":"node monotonic nanoseconds from before this DB open; compare only within this epoch",
        "statistics_available":snapshot.statistics_available,
        "configured_statistics_level":"except_detailed_timers",
        "collection_scope":"individually read cumulative counters and gauges, not one atomic snapshot; includes open recovery, excludes future work and DB close; no statistics reset",
        "counter_scope":"RocksDB accounting postings; timed Run phases may straddle sample boundaries and precede manifest success; excludes metadata-only trivial moves and FIFO-only deletion jobs",
        "counter_units":{
            "compact_file_read_bytes":"bytes", "compact_file_write_bytes":"bytes",
            "flush_file_write_bytes":"bytes", "compaction_cpu_us":"microseconds",
            "timed_compaction_runs":"recorded_runs", "compaction_run_us":"microseconds",
            "timed_flush_runs":"recorded_runs", "flush_run_us":"microseconds",
        },
        "counters":{
            "compact_file_read_bytes":storage_metric(counters.compact_file_read_bytes),
            "compact_file_write_bytes":storage_metric(counters.compact_file_write_bytes),
            "flush_file_write_bytes":storage_metric(counters.flush_file_write_bytes),
            "compaction_cpu_us":storage_metric(counters.compaction_cpu_us),
            "timed_compaction_runs":storage_metric(counters.timed_compaction_runs),
            "compaction_run_us":storage_metric(counters.compaction_run_us),
            "timed_flush_runs":storage_metric(counters.timed_flush_runs),
            "flush_run_us":storage_metric(counters.flush_run_us),
        },
        "db_gauge_scope":"DB-global counts, observed once per snapshot; not per-column-family totals",
        "db_gauges":{
            "running_compactions":storage_metric(snapshot.running_compactions),
            "running_flushes":storage_metric(snapshot.running_flushes),
        },
        "column_family_gauge_units":{
            "compaction_pending":"boolean_0_or_1",
            "mem_table_flush_pending":"boolean_0_or_1",
            "immutable_memtables":"count",
            "estimated_pending_compaction_bytes":"bytes_level_compaction_estimate",
            "background_errors":"count",
        },
        "column_families":column_families,
    }))
}

#[cfg(test)]
#[path = "metrics_tests.rs"]
mod tests;
