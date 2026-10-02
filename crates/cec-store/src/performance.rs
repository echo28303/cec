//! Opt-in, secret-free first-party writer counters and synchronous call brackets.
//! These spans do not claim to measure individual kernel fsync operations.
use serde_json::{Value, json};
use std::{
    sync::atomic::{AtomicU64, Ordering},
    time::Instant,
};

#[derive(Clone, Copy)]
pub(crate) enum Counter {
    SnapshotCalls,
    PersistStateCloneCalls,
    LedgerKeysVisited,
    LedgerRecordsEmitted,
    DurableRecordsEmitted,
    StageCalls,
    CommitCalls,
}
#[derive(Clone, Copy)]
pub(crate) enum Timing {
    LockWait,
    LockHold,
    RecordGeneration,
    GuardPrepare,
    DatabaseWrite,
    GuardCommit,
}
const COUNTERS: [&str; 7] = [
    "snapshot_calls",
    "persist_state_clone_calls",
    "ledger_keys_visited",
    "ledger_records_emitted",
    "durable_records_emitted",
    "stage_calls",
    "commit_calls",
];
const TIMINGS: [&str; 6] = [
    "writer_lock_wait",
    "writer_lock_hold",
    "record_generation",
    "guard_prepare",
    "database_write",
    "guard_commit",
];
pub(crate) struct PerformanceMetrics {
    enabled: bool,
    counters: [AtomicU64; 7],
    timing_calls: [AtomicU64; 6],
    timing_ns: [AtomicU64; 6],
}
impl PerformanceMetrics {
    pub fn from_env() -> Self {
        Self::new(std::env::var_os("CEC_P1_METRICS").is_some_and(|value| value == "1"))
    }
    #[cfg(test)]
    pub(crate) fn enabled_for_test() -> Self {
        Self::new(true)
    }
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            counters: std::array::from_fn(|_| AtomicU64::new(0)),
            timing_calls: std::array::from_fn(|_| AtomicU64::new(0)),
            timing_ns: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
    pub fn increment(&self, counter: Counter) {
        self.add(counter, 1);
    }
    pub fn add(&self, counter: Counter, value: u64) {
        if self.enabled {
            self.counters[counter as usize].fetch_add(value, Ordering::Relaxed);
        }
    }
    pub fn span(&self, timing: Timing) -> Span<'_> {
        Span {
            metrics: self,
            timing,
            started: self.enabled.then(Instant::now),
        }
    }
    pub fn as_json(&self) -> Value {
        let counters = COUNTERS
            .iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    (*name).to_owned(),
                    json!(self.counters[index].load(Ordering::Relaxed)),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        let timings = TIMINGS
            .iter()
            .enumerate()
            .map(|(index, name)| {
                (
                    (*name).to_owned(),
                    json!({
                        "calls": self.timing_calls[index].load(Ordering::Relaxed),
                        "total_ns": self.timing_ns[index].load(Ordering::Relaxed),
                    }),
                )
            })
            .collect::<serde_json::Map<_, _>>();
        json!({
            "schema": "cec-p1-writer-metrics-v1", "enabled": self.enabled,
            "counters": counters, "timings": timings,
            "scope": "first-party writer calls and synchronous persistence brackets",
            "record_generation_scope": "State::apply current-state checks, transition planning, event encoding and logical record generation",
            "snapshot_consistency": "individual atomic observations, not one transactional census",
            "durability_measurement": "method elapsed time; not isolated physical fsync or power-loss proof",
        })
    }
}
pub(crate) struct Span<'a> {
    metrics: &'a PerformanceMetrics,
    timing: Timing,
    started: Option<Instant>,
}
impl Drop for Span<'_> {
    fn drop(&mut self) {
        if let Some(started) = self.started {
            let index = self.timing as usize;
            self.metrics.timing_calls[index].fetch_add(1, Ordering::Relaxed);
            self.metrics.timing_ns[index].fetch_add(
                started.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64,
                Ordering::Relaxed,
            );
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn disabled_writer_metrics_do_not_count_or_time() {
        let metrics = PerformanceMetrics::new(false);
        metrics.increment(Counter::SnapshotCalls);
        drop(metrics.span(Timing::DatabaseWrite));
        let snapshot = metrics.as_json();
        assert_eq!(snapshot["enabled"], false);
        assert_eq!(snapshot["counters"]["snapshot_calls"], 0);
        assert_eq!(snapshot["timings"]["database_write"]["calls"], 0);
    }
    #[test]
    fn writer_metrics_count_scoped_work_without_payloads() {
        let metrics = PerformanceMetrics::new(true);
        metrics.add(Counter::LedgerKeysVisited, 7);
        drop(metrics.span(Timing::GuardPrepare));
        let snapshot = metrics.as_json();
        assert_eq!(snapshot["counters"]["ledger_keys_visited"], 7);
        assert_eq!(snapshot["timings"]["guard_prepare"]["calls"], 1);
        assert!(!snapshot.to_string().contains("signature"));
    }
}
