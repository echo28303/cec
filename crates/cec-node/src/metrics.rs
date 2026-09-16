//! Aggregate bounded metrics; never label by transaction, peer, or wallet.
use cec_core::wire::Phase;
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
