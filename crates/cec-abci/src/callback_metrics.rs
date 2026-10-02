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
        "prepare_proposal_native_limit":m.prepare_limits.snapshot()})
}
