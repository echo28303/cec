//! Process-local numeric measurements for bounded local fixture work only.
//! Coordinator bytes are actual framed owner socket I/O. Discovery figures
//! count spawned workers and input/output artifact sizes, not provider internals.
use std::sync::atomic::{AtomicU64, Ordering};

static COORDINATOR_CALLS: AtomicU64 = AtomicU64::new(0);
static COORDINATOR_REQUEST: AtomicU64 = AtomicU64::new(0);
static COORDINATOR_RESPONSE: AtomicU64 = AtomicU64::new(0);
static DISCOVERY_CALLS: AtomicU64 = AtomicU64::new(0);
static DISCOVERY_REQUEST: AtomicU64 = AtomicU64::new(0);
static DISCOVERY_OUTPUT: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Copy, serde::Serialize)]
pub struct Snapshot {
    pub coordinator_calls: u64,
    pub coordinator_request_bytes: u64,
    pub coordinator_response_bytes: u64,
    pub discovery_worker_calls: u64,
    pub discovery_request_artifact_bytes: u64,
    pub discovery_output_artifact_bytes: u64,
}
impl Snapshot {
    /// Snapshot only at the selected fixture boundaries. No reset can interfere
    /// with an in-flight worker, and unrelated concurrent work is not excluded.
    pub fn delta_since(self, before: Self) -> Self {
        Self {
            coordinator_calls: self
                .coordinator_calls
                .saturating_sub(before.coordinator_calls),
            coordinator_request_bytes: self
                .coordinator_request_bytes
                .saturating_sub(before.coordinator_request_bytes),
            coordinator_response_bytes: self
                .coordinator_response_bytes
                .saturating_sub(before.coordinator_response_bytes),
            discovery_worker_calls: self
                .discovery_worker_calls
                .saturating_sub(before.discovery_worker_calls),
            discovery_request_artifact_bytes: self
                .discovery_request_artifact_bytes
                .saturating_sub(before.discovery_request_artifact_bytes),
            discovery_output_artifact_bytes: self
                .discovery_output_artifact_bytes
                .saturating_sub(before.discovery_output_artifact_bytes),
        }
    }
}
pub fn snapshot() -> Snapshot {
    Snapshot {
        coordinator_calls: COORDINATOR_CALLS.load(Ordering::Relaxed),
        coordinator_request_bytes: COORDINATOR_REQUEST.load(Ordering::Relaxed),
        coordinator_response_bytes: COORDINATOR_RESPONSE.load(Ordering::Relaxed),
        discovery_worker_calls: DISCOVERY_CALLS.load(Ordering::Relaxed),
        discovery_request_artifact_bytes: DISCOVERY_REQUEST.load(Ordering::Relaxed),
        discovery_output_artifact_bytes: DISCOVERY_OUTPUT.load(Ordering::Relaxed),
    }
}
pub fn coordinator_started() {
    COORDINATOR_CALLS.fetch_add(1, Ordering::Relaxed);
}
pub fn coordinator_written(bytes: usize) {
    COORDINATOR_REQUEST.fetch_add(bytes as u64, Ordering::Relaxed);
}
pub fn coordinator_read(bytes: usize) {
    COORDINATOR_RESPONSE.fetch_add(bytes as u64, Ordering::Relaxed);
}
pub fn discovery_started(request_bytes: u64) {
    DISCOVERY_CALLS.fetch_add(1, Ordering::Relaxed);
    DISCOVERY_REQUEST.fetch_add(request_bytes, Ordering::Relaxed);
}
pub fn discovery_output(bytes: u64) {
    DISCOVERY_OUTPUT.fetch_add(bytes, Ordering::Relaxed);
}
