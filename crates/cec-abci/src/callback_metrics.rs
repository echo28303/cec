//! Opt-in CEC service spans. These do not measure the engine's mempool lock.
use std::{
    sync::{
        OnceLock,
        atomic::{AtomicU64, Ordering},
    },
    time::Instant,
};

const NAMES: [&str; 8] = [
    "check_tx_new",
    "check_tx_recheck",
    "prepare_proposal",
    "process_proposal",
    "finalize_block",
    "commit",
    "snapshot",
    "query",
];
#[derive(Default)]
struct Metric {
    count: AtomicU64,
    total_ns: AtomicU64,
    max_ns: AtomicU64,
}
struct Metrics {
    enabled: bool,
    calls: [Metric; 8],
    candidate_hits: AtomicU64,
    candidate_misses: AtomicU64,
    state_rechecks: AtomicU64,
    prepare_limits: NativePrepareLimits,
    candidates: CandidateRetentionMetrics,
}
/// Accounting across live caches in this process. Each cache retains its own
/// existing limits; independently sampled atomic fields are not an atomic cut.
#[derive(Default)]
struct CandidateRetentionMetrics {
    live_caches: AtomicU64,
    retained_count: AtomicU64,
    charged_bytes: AtomicU64,
    count_peak: AtomicU64,
    charged_bytes_peak: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    capacity_evictions: AtomicU64,
    obsolete_parent_removals: AtomicU64,
    clear_removals: AtomicU64,
    drop_removals: AtomicU64,
    overcharge_refusals: AtomicU64,
    charge_overflow_refusals: AtomicU64,
}
pub(crate) enum CandidateRemoval {
    Capacity,
    ObsoleteParent,
    Clear,
    Drop,
}
impl CandidateRetentionMetrics {
    fn inserted(&self, bytes: usize) {
        let count = self.retained_count.fetch_add(1, Ordering::Relaxed) + 1;
        let bytes = self
            .charged_bytes
            .fetch_add(bytes as u64, Ordering::Relaxed)
            + bytes as u64;
        self.count_peak.fetch_max(count, Ordering::Relaxed);
        self.charged_bytes_peak.fetch_max(bytes, Ordering::Relaxed);
    }
    fn removed(&self, count: usize, bytes: usize, reason: CandidateRemoval) {
        self.retained_count
            .fetch_sub(count as u64, Ordering::Relaxed);
        self.charged_bytes
            .fetch_sub(bytes as u64, Ordering::Relaxed);
        match reason {
            CandidateRemoval::Capacity => &self.capacity_evictions,
            CandidateRemoval::ObsoleteParent => &self.obsolete_parent_removals,
            CandidateRemoval::Clear => &self.clear_removals,
            CandidateRemoval::Drop => &self.drop_removals,
        }
        .fetch_add(count as u64, Ordering::Relaxed);
    }
    fn lookup(&self, hit: bool) {
        if hit { &self.hits } else { &self.misses }.fetch_add(1, Ordering::Relaxed);
    }
    fn refused(&self, overflow: bool) {
        if overflow {
            &self.charge_overflow_refusals
        } else {
            &self.overcharge_refusals
        }
        .fetch_add(1, Ordering::Relaxed);
    }
    fn snapshot(&self) -> serde_json::Value {
        use crate::candidate_cache::{MAX_BYTES, MAX_CANDIDATES};
        serde_json::json!({
            "scope":"process aggregate across live candidate caches; limits are per cache; atomic fields sampled independently; charged bytes are conservative accounting, not RSS",
            "live_caches":self.live_caches.load(Ordering::Relaxed),
            "retained_count":self.retained_count.load(Ordering::Relaxed),
            "charged_bytes":self.charged_bytes.load(Ordering::Relaxed),
            "count_peak":self.count_peak.load(Ordering::Relaxed),
            "charged_bytes_peak":self.charged_bytes_peak.load(Ordering::Relaxed),
            "count_limit_per_cache":MAX_CANDIDATES,"byte_limit_per_cache":MAX_BYTES,
            "hits":self.hits.load(Ordering::Relaxed),"misses":self.misses.load(Ordering::Relaxed),
            "capacity_evictions":self.capacity_evictions.load(Ordering::Relaxed),
            "obsolete_parent_removals":self.obsolete_parent_removals.load(Ordering::Relaxed),
            "clear_removals":self.clear_removals.load(Ordering::Relaxed),
            "drop_removals":self.drop_removals.load(Ordering::Relaxed),
            "overcharge_refusals":self.overcharge_refusals.load(Ordering::Relaxed),
            "charge_overflow_refusals":self.charge_overflow_refusals.load(Ordering::Relaxed),
        })
    }
}
fn candidate_retention() -> Option<&'static CandidateRetentionMetrics> {
    metrics().enabled.then_some(&metrics().candidates)
}
pub(crate) fn candidate_cache_created() {
    if let Some(m) = candidate_retention() {
        m.live_caches.fetch_add(1, Ordering::Relaxed);
    }
}
pub(crate) fn candidate_cache_dropped(count: usize, bytes: usize) {
    if let Some(m) = candidate_retention() {
        m.removed(count, bytes, CandidateRemoval::Drop);
        m.live_caches.fetch_sub(1, Ordering::Relaxed);
    }
}
pub(crate) fn candidate_inserted(bytes: usize) {
    if let Some(m) = candidate_retention() {
        m.inserted(bytes);
    }
}
pub(crate) fn candidate_removed(count: usize, bytes: usize, reason: CandidateRemoval) {
    if let Some(m) = candidate_retention() {
        m.removed(count, bytes, reason);
    }
}
pub(crate) fn candidate_lookup(hit: bool) {
    if let Some(m) = candidate_retention() {
        m.lookup(hit);
    }
}
pub(crate) fn candidate_retention_refused(overflow: bool) {
    if let Some(m) = candidate_retention() {
        m.refused(overflow);
    }
}
struct NativePrepareLimits {
    observations: AtomicU64,
    min_bytes: AtomicU64,
    max_bytes: AtomicU64,
}
impl Default for NativePrepareLimits {
    fn default() -> Self {
        Self {
            observations: AtomicU64::new(0),
            min_bytes: AtomicU64::new(u64::MAX),
            max_bytes: AtomicU64::new(0),
        }
    }
}
impl NativePrepareLimits {
    fn observe(&self, bytes: u64) {
        self.min_bytes.fetch_min(bytes, Ordering::Relaxed);
        self.max_bytes.fetch_max(bytes, Ordering::Relaxed);
        self.observations.fetch_add(1, Ordering::Release);
    }
    fn snapshot(&self) -> serde_json::Value {
        let count = self.observations.load(Ordering::Acquire);
        serde_json::json!({
            "observations": count,
            "min_bytes": (count > 0).then(|| self.min_bytes.load(Ordering::Relaxed)),
            "max_bytes": (count > 0).then(|| self.max_bytes.load(Ordering::Relaxed)),
        })
    }
}
fn metrics() -> &'static Metrics {
    static METRICS: OnceLock<Metrics> = OnceLock::new();
    METRICS.get_or_init(|| Metrics {
        enabled: std::env::var_os("CEC_P1_METRICS").is_some_and(|v| v == "1"),
        calls: std::array::from_fn(|_| Metric::default()),
        candidate_hits: AtomicU64::new(0),
        candidate_misses: AtomicU64::new(0),
        state_rechecks: AtomicU64::new(0),
        prepare_limits: NativePrepareLimits::default(),
        candidates: CandidateRetentionMetrics::default(),
    })
}
pub(crate) struct Span {
    index: usize,
    start: Option<Instant>,
}
impl Span {
    pub(crate) fn new(index: usize) -> Self {
        Self {
            index,
            start: metrics().enabled.then(Instant::now),
        }
    }
}
impl Drop for Span {
    fn drop(&mut self) {
        if let Some(start) = self.start {
            let ns = u64::try_from(start.elapsed().as_nanos()).unwrap_or(u64::MAX);
            let metric = &metrics().calls[self.index];
            metric.count.fetch_add(1, Ordering::Relaxed);
            metric.total_ns.fetch_add(ns, Ordering::Relaxed);
            metric.max_ns.fetch_max(ns, Ordering::Relaxed);
        }
    }
}
pub(crate) fn candidate(hit: bool) {
    if metrics().enabled {
        if hit {
            &metrics().candidate_hits
        } else {
            &metrics().candidate_misses
        }
        .fetch_add(1, Ordering::Relaxed);
    }
}
pub(crate) fn state_recheck() {
    if metrics().enabled {
        metrics().state_rechecks.fetch_add(1, Ordering::Relaxed);
    }
}
/// Observe the actual native callback allowance without changing selection.
/// Offline injected requests share these counters; reports identify their origin.
pub(crate) fn native_prepare_limit(bytes: i64) {
    if metrics().enabled {
        if let Ok(bytes) = u64::try_from(bytes) {
            metrics().prepare_limits.observe(bytes);
        }
    }
}
pub fn snapshot() -> serde_json::Value {
    let m = metrics();
    let mut calls = serde_json::Map::new();
    for (name, metric) in NAMES.iter().zip(&m.calls) {
        calls.insert((*name).into(), serde_json::json!({"count":metric.count.load(Ordering::Relaxed),"total_ns":metric.total_ns.load(Ordering::Relaxed),"max_ns":metric.max_ns.load(Ordering::Relaxed)}));
    }
    serde_json::json!({"schema":"cec-p1-abci-metrics-v1","enabled":m.enabled,
        "scope":"process CEC callback service spans; excludes native queue and mempool lock; snapshot overlaps caller spans",
        "calls":calls,"candidate_hits":m.candidate_hits.load(Ordering::Relaxed),"candidate_misses":m.candidate_misses.load(Ordering::Relaxed),"state_rechecks":m.state_rechecks.load(Ordering::Relaxed),
        "prepare_proposal_native_limit":m.prepare_limits.snapshot(),
        "candidate_cache":m.candidates.snapshot()})
}

#[cfg(test)]
mod candidate_retention_tests {
    use super::*;
    #[test]
    fn aggregate_retention_tracks_pressure_parent_clear_drop_and_cold_refusals() {
        let m = CandidateRetentionMetrics::default();
        m.inserted(100);
        m.inserted(200);
        m.lookup(true);
        m.lookup(false);
        m.removed(1, 100, CandidateRemoval::Capacity);
        m.inserted(400);
        m.removed(1, 200, CandidateRemoval::ObsoleteParent);
        m.removed(1, 400, CandidateRemoval::Clear);
        m.inserted(50);
        m.removed(1, 50, CandidateRemoval::Drop);
        m.refused(false);
        m.refused(true);
        let s = m.snapshot();
        assert_eq!(s["retained_count"], 0);
        assert_eq!(s["charged_bytes"], 0);
        assert_eq!(s["count_peak"], 2);
        assert_eq!(s["charged_bytes_peak"], 600);
        for name in [
            "hits",
            "misses",
            "capacity_evictions",
            "obsolete_parent_removals",
            "clear_removals",
            "drop_removals",
            "overcharge_refusals",
            "charge_overflow_refusals",
        ] {
            assert_eq!(s[name], 1);
        }
    }
}
