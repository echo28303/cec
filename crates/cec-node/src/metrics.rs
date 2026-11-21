//! Aggregate metrics plus a bounded authenticated public-identity diagnostic ring.
use cec_api::Code;
use cec_core::{Id, wire::Phase};
use cec_store::{StorageMetric, StorageMetricsSnapshot};
use serde::Serialize;
use serde_json::{Value, json};
use std::{
    collections::VecDeque,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
#[derive(Default)]
pub struct Metrics {
    bench_events: crate::bench_events::BenchEvents,
    diagnostics: Mutex<Diagnostics>,
    diagnostic_lock_losses: AtomicU64,
    pub submitted: AtomicU64,
    pub rejected: AtomicU64,
    pub complete: AtomicU64,
    pub unresolved: AtomicU64,
    pub(crate) fee_reserve_requests: AtomicU64,
    pub(crate) fee_certify_requests: AtomicU64,
    pub(crate) fee_contribution_submissions: AtomicU64,
    pub(crate) fee_group_submissions: AtomicU64,
    pub(crate) conditional_vote_requests: AtomicU64,
    reserve_us: Mutex<VecDeque<u64>>,
    publish_us: Mutex<VecDeque<u64>>,
    collect_us: Mutex<VecDeque<u64>>,
    verify_us: Mutex<VecDeque<u64>>,
}
/// Fixed-size rolling evidence, never a transaction-indexed cache or protocol state.
const DIAGNOSTIC_CAPACITY: usize = 128;
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Stage {
    AdmissionRequest,
    PaymentQueue,
    Verification,
    ColdVerification,
    ValidationWorker,
    Admission,
    RetainedReservation,
    RetainedReceipt,
    Reserve,
    Publish,
    ConditionalPublish,
    ReceiptRetention,
    ReceiptRelay,
    EngineSubmit,
    Collector,
    PublicationRelay,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Origin {
    ReadinessFlag,
    AnchorSyncPaused,
    Decode,
    StorageReadPermit,
    StorageRead,
    VerificationPermit,
    Validation,
    PaymentQueue,
    PendingLock,
    Local,
    Remote,
    Transport,
    Collector,
    OtherFixed,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum Outcome {
    Started,
    Success,
    Error,
    Candidate,
    InvalidArtifact,
    Exhausted,
    Deadline,
}
#[derive(Clone, Copy, Debug)]
pub(crate) struct Diagnostic {
    pub tx: Option<Id>,
    pub stage: Stage,
    pub origin: Origin,
    pub outcome: Outcome,
    pub code: Option<Code>,
    pub attempt: Option<u8>,
    pub peer_index: Option<u32>,
    pub verified_votes: Option<u32>,
    pub quorum: Option<u32>,
    pub tx_bytes: Option<usize>,
    pub receipt_bytes: Option<usize>,
}
impl Diagnostic {
    pub fn new(tx: Option<Id>, stage: Stage, origin: Origin, outcome: Outcome) -> Self {
        Self {
            tx,
            stage,
            origin,
            outcome,
            code: None,
            attempt: None,
            peer_index: None,
            verified_votes: None,
            quorum: None,
            tx_bytes: None,
            receipt_bytes: None,
        }
    }
    pub fn result<T>(mut self, result: &cec_api::Result<T>) -> Self {
        self.outcome = if result.is_ok() {
            Outcome::Success
        } else {
            Outcome::Error
        };
        self.code = result.as_ref().err().copied();
        self
    }
}
#[derive(Clone, Copy)]
struct Observation {
    sequence: u64,
    elapsed_ns: u64,
    diagnostic: Diagnostic,
}
struct Diagnostics {
    epoch: Instant,
    sequence: u64,
    evicted: u64,
    sequence_exhausted: bool,
    events: VecDeque<Observation>,
}
impl Default for Diagnostics {
    fn default() -> Self {
        Self {
            epoch: Instant::now(),
            sequence: 0,
            evicted: 0,
            sequence_exhausted: false,
            events: VecDeque::new(),
        }
    }
}
/// Exact readiness branch order; the second flag is lazily read as before.
pub(crate) fn readiness(ready: bool, paused: impl FnOnce() -> bool) -> Result<(), Origin> {
    if !ready {
        Err(Origin::ReadinessFlag)
    } else if paused() {
        Err(Origin::AnchorSyncPaused)
    } else {
        Ok(())
    }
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
    pub(crate) fn bench_enabled(&self) -> bool {
        self.bench_events.enabled()
    }
    pub(crate) fn bench_timestamp(&self) -> Option<u64> {
        self.bench_events.timestamp()
    }
    pub(crate) fn bench_event(&self, diagnostic: Diagnostic) {
        self.bench_events.record(diagnostic, None);
    }
    pub(crate) fn bench_event_at(&self, diagnostic: Diagnostic, timestamp: Option<u64>) {
        self.bench_events.record(diagnostic, timestamp);
    }
    pub(crate) fn diagnostic(&self, diagnostic: Diagnostic) {
        // Preserve every benchmark observation before bounded-ring eviction or
        // ring lock failure. The mirror cannot change the protocol result.
        self.bench_event(diagnostic);
        let Ok(mut state) = self.diagnostics.lock() else {
            self.diagnostic_lock_losses.fetch_add(1, Ordering::Relaxed);
            return;
        };
        let Some(sequence) = state.sequence.checked_add(1) else {
            state.sequence_exhausted = true;
            return;
        };
        state.sequence = sequence;
        if state.events.len() == DIAGNOSTIC_CAPACITY {
            state.events.pop_front();
            state.evicted = state.evicted.saturating_add(1);
        }
        let elapsed_ns = state.epoch.elapsed().as_nanos().min(u128::from(u64::MAX)) as u64;
        state.events.push_back(Observation {
            sequence,
            elapsed_ns,
            diagnostic,
        });
    }
    fn diagnostic_snapshot(&self) -> Value {
        let Ok(state) = self.diagnostics.lock() else {
            return json!({"schema_version":"cec-node-diagnostics-v1", "available":false,
                "unavailable_reason":"LOCK_POISONED"});
        };
        let (events, sequence, evicted, exhausted) = (
            state.events.clone(),
            state.sequence,
            state.evicted,
            state.sequence_exhausted,
        );
        drop(state);
        let events = events.into_iter().map(|entry| {
            let d = entry.diagnostic;
            json!({"sequence":entry.sequence.to_string(), "elapsed_ns":entry.elapsed_ns.to_string(),
                "tx_id_hex":d.tx.map(hex::encode), "stage":d.stage, "origin":d.origin,
                "outcome":d.outcome, "code":d.code, "attempt":d.attempt, "peer_index":d.peer_index,
                "verified_votes":d.verified_votes, "quorum":d.quorum})
        }).collect::<Vec<_>>();
        json!({"schema_version":"cec-node-diagnostics-v1", "available":true,
            "capacity":DIAGNOSTIC_CAPACITY, "last_sequence":sequence.to_string(),
            "evicted":evicted.to_string(), "sequence_exhausted":exhausted,
            "lock_losses":self.diagnostic_lock_losses.load(Ordering::Relaxed).to_string(),
            "scope":"rolling local observations since node metrics creation; snapshot does not drain; missing/cancelled/evicted observations are unknown; no wallet finality or cross-node clock inference",
            "admission_scope":"Node SubmitPayment; pre-handler HTTP capacity rejection unavailable; null tx when bounded decoding unavailable; attempted hash is not proof of validity",
            "outcome_scope":"SUCCESS is method success, not wallet finality; publication relay SUCCESS completes a scan, not a quorum",
            "vote_scope":"reserve/publish counts unique checked phase votes; publication relay counts remote checked replies within one scan only; no accumulation across attempts",
            "attempt_scope":"collector and receipt retries are zero-based 0..2; publication scans have no per-transaction attempt counter",
            "events":events})
    }

    pub fn phase(&self, phase: Phase, d: Duration) {
        record(
            match phase {
                Phase::Reserve => &self.reserve_us,
                Phase::Publish => &self.publish_us,
                Phase::ConditionalPublish => return,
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
        let mut value = json!({"diagnostics":self.diagnostic_snapshot(),"submitted":self.submitted.load(Ordering::Relaxed),"rejected":self.rejected.load(Ordering::Relaxed),"collector_completed":self.complete.load(Ordering::Relaxed),"collector_unresolved":self.unresolved.load(Ordering::Relaxed),"reserve":summary(&self.reserve_us),"publish":summary(&self.publish_us),"collector":summary(&self.collect_us),"verify":summary(&self.verify_us),"timing_scope":"monotonic within this node; bounded last1024 samples; collector completion is not wallet finality"});
        // Preserve the ordinary authenticated metrics contract when disabled.
        if self.bench_enabled() {
            value["bench_events"] = self.bench_events.snapshot();
        }
        value["fee_market_requests"] = json!({
            "reserve": self.fee_reserve_requests.load(Ordering::Relaxed),
            "certify": self.fee_certify_requests.load(Ordering::Relaxed),
            "submit_contribution": self.fee_contribution_submissions.load(Ordering::Relaxed),
            "submit_group": self.fee_group_submissions.load(Ordering::Relaxed),
            "conditional_votes": self.conditional_vote_requests.load(Ordering::Relaxed),
        });
        value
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

#[cfg(test)]
mod bench_tests {
    use super::*;
    #[test]
    fn benchmark_mirror_retains_all_100_transactions_before_ring_eviction() {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "cec-node-bench-mirror-{}.jsonl",
            hex::encode(nonce)
        ));
        let metrics = Metrics {
            bench_events: crate::bench_events::BenchEvents::from_path(Some(path.as_os_str())),
            ..Metrics::default()
        };
        for index in 0..100u8 {
            for stage in [
                Stage::Admission,
                Stage::Reserve,
                Stage::Publish,
                Stage::ReceiptRetention,
            ] {
                metrics.diagnostic(Diagnostic::new(
                    Some([index; 32]),
                    stage,
                    Origin::Local,
                    Outcome::Success,
                ));
            }
        }
        assert_eq!(
            metrics.diagnostic_snapshot()["events"]
                .as_array()
                .unwrap()
                .len(),
            DIAGNOSTIC_CAPACITY
        );
        assert_eq!(metrics.bench_events.snapshot()["events_written"], 400);
        let raw = std::fs::read_to_string(&path).unwrap();
        let events = raw
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(events.len(), 400);
        for index in 0..100u8 {
            let tx = hex::encode([index; 32]);
            assert_eq!(
                events
                    .iter()
                    .filter(|event| event["tx_id_hex"] == tx)
                    .count(),
                4
            );
        }
        for (index, event) in events.iter().enumerate() {
            assert_eq!(event["sequence"].as_u64(), Some(index as u64 + 1));
            assert!(event["monotonic_ns"].as_u64().is_some());
        }
        drop(metrics);
        std::fs::remove_file(path).unwrap();
    }
}
