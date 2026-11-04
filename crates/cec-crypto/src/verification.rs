//! Disposable process-local immutable payment evidence and one shared CPU budget.
//! No cache entry asserts current root membership or any private signing authority.
//! All calls are synchronous: this service creates no threads, detached tasks, or
//! receiver futures. Caller-owned workers finish/join their calls during shutdown;
//! unwinding drops CPU permits and completes any owned flight with a local error.
use super::{CryptoError, PaymentContext, Result};
use sha2::{Digest, Sha256};
use std::{
    collections::HashMap,
    hash::{Hash, Hasher},
    sync::{
        Arc, Condvar, Mutex, MutexGuard,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

pub trait RootMembership {
    fn contains_root(&self, root: &[u8; 32]) -> bool;
}
impl RootMembership for [[u8; 32]] {
    fn contains_root(&self, root: &[u8; 32]) -> bool {
        self.contains(root)
    }
}
impl RootMembership for Vec<[u8; 32]> {
    fn contains_root(&self, root: &[u8; 32]) -> bool {
        self.contains(root)
    }
}
impl<const N: usize> RootMembership for [[u8; 32]; N] {
    fn contains_root(&self, root: &[u8; 32]) -> bool {
        self.contains(root)
    }
}

/// Observations count actual calls separately from cached evidence reuse.
// Includes canonical claim statement storage in both Body and opaque checked
// evidence, bounded metadata/exposure vectors and existing key bookkeeping.
const ENTRY_OVERHEAD_BYTES: usize = 4096;
const ACTIVE_ENTRY_BYTES: usize = 2 * cec_nam::operation::MAX_CANDIDATE + ENTRY_OVERHEAD_BYTES;
// A conservative reservation includes a completed shared flight result even
// if its cache entry is evicted before the follower wakes. It is a charge, not
// a claim that every waiter owns a separate payment allocation.
const WAITER_BYTES: usize = ACTIVE_ENTRY_BYTES + 128;

#[derive(Clone, Debug, Default)]
pub struct VerificationStats {
    pub requests: u64,
    pub parses: u64,
    pub cold_reparses: u64,
    pub input_copies: u64,
    pub state_rechecks: u64,
    pub proof_checks: u64,
    pub authorization_checks: u64,
    /// Aggregate monotonic wall nanoseconds inside actual upstream verifier calls.
    /// Concurrent calls can overlap; these values are not CPU-time measurements.
    pub proof_ns: u64,
    pub authorization_ns: u64,
    pub hits: u64,
    pub misses: u64,
    pub joins: u64,
    pub priority_fallbacks: u64,
    pub evictions: u64,
    pub queue_waits: u64,
    pub queue_wait_ns: u64,
    pub busy: u64,
    pub active: usize,
    pub queued: usize,
    pub consensus_waiting: usize,
    pub max_concurrency: usize,
    pub cache_items: usize,
    pub cache_bytes: usize,
    pub inflight_bytes: usize,
    pub retained_bytes: usize,
    pub fallback_bytes: usize,
    pub waiter_bytes: usize,
    pub retained_limit: usize,
    pub inflight: usize,
    pub waiters: usize,
}
impl VerificationStats {
    pub fn as_json(&self) -> serde_json::Value {
        serde_json::json!({
            "requests":self.requests,"parses":self.parses,"cold_reparses":self.cold_reparses,"input_copies":self.input_copies,"state_rechecks":self.state_rechecks,
            "proof_checks":self.proof_checks,"authorization_checks":self.authorization_checks,
            "proof_ns":self.proof_ns,"authorization_ns":self.authorization_ns,
            "verifier_duration_clock":"monotonic_wall_ns",
            "hits":self.hits,"misses":self.misses,"joins":self.joins,
            "priority_fallbacks":self.priority_fallbacks,"evictions":self.evictions,
            "queue_waits":self.queue_waits,"queue_wait_ns":self.queue_wait_ns,"busy":self.busy,
            "active":self.active,"queued":self.queued,"consensus_waiting":self.consensus_waiting,
            "max_concurrency":self.max_concurrency,"cache_items":self.cache_items,
            "cache_bytes":self.cache_bytes,"inflight_bytes":self.inflight_bytes,
            "retained_bytes":self.retained_bytes,"fallback_bytes":self.fallback_bytes,
            "waiter_bytes":self.waiter_bytes,"retained_limit":self.retained_limit,
            "retention_scope":"conservative charges for positive/flight buffers, active uncached buffers and waiter-retained shared results; caller-owned inputs and pre-admission temporary parsing excluded; waiter result reservations may overlap shared backing",
            "inflight":self.inflight,"waiters":self.waiters,
        })
    }
}
#[derive(Default)]
struct Counters {
    requests: AtomicU64,
    parses: AtomicU64,
    cold_reparses: AtomicU64,
    input_copies: AtomicU64,
    state_rechecks: AtomicU64,
    proof_checks: AtomicU64,
    authorization_checks: AtomicU64,
    proof_ns: AtomicU64,
    authorization_ns: AtomicU64,
    hits: AtomicU64,
    misses: AtomicU64,
    joins: AtomicU64,
    priority_fallbacks: AtomicU64,
    evictions: AtomicU64,
    queue_waits: AtomicU64,
    queue_wait_ns: AtomicU64,
    busy: AtomicU64,
    max_concurrency: AtomicU64,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(super) enum Lane {
    Admission,
    Consensus,
}

// Poison never becomes an acceptance decision. All mutations under these locks are
// tiny bookkeeping operations; the native verifier runs after unlocking them.
fn lock<T>(m: &Mutex<T>) -> MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|e| e.into_inner())
}
fn wait<'a, T>(cv: &Condvar, g: MutexGuard<'a, T>) -> MutexGuard<'a, T> {
    cv.wait(g).unwrap_or_else(|e| e.into_inner())
}
// Immutable NAM evidence binds all context IDs, artifacts and exact bytes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum EvidenceBinding {
    Nam {
        policy: [u8; 32],
        artifacts: [u8; 32],
    },
}
#[derive(Clone)]
enum Evidence {
    Nam(cec_nam::proof::VerifiedOperation),
    // Component cache/accounting fixtures never construct a checked monetary effect.
    #[cfg(test)]
    Accounting(AccountingEvidence),
}
#[cfg(test)]
#[derive(Clone)]
struct AccountingEvidence {
    tx_id: [u8; 32],
    bytes: Arc<[u8]>,
}
#[cfg(test)]
impl AccountingEvidence {
    fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}
#[derive(Clone)]
enum EvidenceError {
    Local(CryptoError),
}
impl From<CryptoError> for EvidenceError {
    fn from(error: CryptoError) -> Self {
        Self::Local(error)
    }
}
type EvidenceResult = std::result::Result<Evidence, EvidenceError>;

#[derive(Clone)]
struct Key {
    index: [u8; 32],
    binding: EvidenceBinding,
    context: [u8; 96],
    bytes: Arc<[u8]>,
}
impl Key {
    fn identity(
        bytes: &[u8],
        context: &PaymentContext,
        binding: EvidenceBinding,
    ) -> Result<([u8; 32], [u8; 96])> {
        let mut encoded = [0; 96];
        encoded[..32].copy_from_slice(&context.network_id);
        encoded[32..64].copy_from_slice(&context.config_hash);
        encoded[64..96].copy_from_slice(&context.profile_id);
        let context = encoded;
        let mut hash = Sha256::new();
        hash.update(b"CEC-process-payment-evidence-v1\0");
        match binding {
            EvidenceBinding::Nam { policy, artifacts } => {
                hash.update(b"nam-current");
                hash.update(policy);
                hash.update(artifacts);
            }
        }
        hash.update((context.len() as u64).to_le_bytes());
        hash.update(context);
        hash.update((bytes.len() as u64).to_le_bytes());
        hash.update(bytes);
        Ok((hash.finalize().into(), context))
    }
    #[cfg(test)]
    fn new(bytes: &[u8], context: &PaymentContext) -> Result<Self> {
        let (index, context) = Self::identity(
            bytes,
            context,
            EvidenceBinding::Nam {
                policy: [0; 32],
                artifacts: [0; 32],
            },
        )?;
        Ok(Self {
            index,
            binding: EvidenceBinding::Nam {
                policy: [0; 32],
                artifacts: [0; 32],
            },
            context,
            bytes: Arc::from(bytes),
        })
    }
    fn matches(
        &self,
        index: &[u8; 32],
        context: &[u8; 96],
        binding: EvidenceBinding,
        bytes: &[u8],
    ) -> bool {
        self.index == *index
            && self.binding == binding
            && self.context == *context
            && self.bytes.as_ref() == bytes
    }
    // Account for retained encoded bytes, checked evidence, key and bookkeeping.
    fn retained_bytes(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(2)
            .saturating_add(ENTRY_OVERHEAD_BYTES)
    }
}
impl PartialEq for Key {
    fn eq(&self, other: &Self) -> bool {
        self.index == other.index
            && self.binding == other.binding
            && self.context == other.context
            && self.bytes == other.bytes
    }
}
impl Eq for Key {}
impl Hash for Key {
    fn hash<H: Hasher>(&self, h: &mut H) {
        self.index.hash(h);
    }
}
struct Entry {
    payment: Evidence,
    used: u64,
    bytes: usize,
}
#[derive(Default)]
struct Cache {
    entries: HashMap<Key, Entry>,
    flights: HashMap<Key, Arc<Flight>>,
    bytes: usize,
    inflight_bytes: usize,
    waiters: usize,
    fallback_bytes: usize,
    clock: u64,
}
struct Flight {
    lane: Lane,
    started: AtomicBool,
    waiters: AtomicUsize,
    result: Mutex<Option<EvidenceResult>>,
    ready: Condvar,
}
impl Flight {
    fn new(lane: Lane) -> Self {
        Self {
            lane,
            started: AtomicBool::new(false),
            waiters: AtomicUsize::new(0),
            result: Mutex::new(None),
            ready: Condvar::new(),
        }
    }
}
#[derive(Default)]
struct Gate {
    active: usize,
    admission_queued: usize,
    consensus_waiting: usize,
    admission_issued: u64,
    admission_next: u64,
    consensus_issued: u64,
    consensus_next: u64,
}
#[derive(Clone, Copy)]
struct Bounds {
    items: usize,
    bytes: usize,
    entry: usize,
    flights: usize,
    waiters: usize,
    waiters_per_flight: usize,
}
impl Default for Bounds {
    fn default() -> Self {
        Self {
            // Retain a full 1024-payment checkpoint plus warmup and concurrent
            // contexts. Completed entries and flights share this finite budget.
            items: 2048,
            bytes: 64 * 1024 * 1024,
            entry: ACTIVE_ENTRY_BYTES,
            flights: 64,
            waiters: 128,
            waiters_per_flight: 32,
        }
    }
}
pub(super) struct VerificationService {
    workers: usize,
    queued: usize,
    bounds: Bounds,
    gate: Mutex<Gate>,
    gate_ready: Condvar,
    cache: Mutex<Cache>,
    counters: Counters,
}
impl Default for VerificationService {
    fn default() -> Self {
        Self::new(2, 64)
    }
}
impl VerificationService {
    pub(super) fn new(workers: usize, queued: usize) -> Self {
        Self {
            workers,
            queued,
            bounds: Bounds::default(),
            gate: Mutex::default(),
            gate_ready: Condvar::new(),
            cache: Mutex::default(),
            counters: Counters::default(),
        }
    }
    pub(super) fn workers(&self) -> usize {
        self.workers
    }
    pub(super) fn request(&self) {
        self.counters.requests.fetch_add(1, Ordering::Relaxed);
        self.counters.parses.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn cold_reparse(&self) {
        self.counters.cold_reparses.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn state_recheck(&self) {
        self.counters.state_rechecks.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn proof_check(&self) {
        self.counters.proof_checks.fetch_add(1, Ordering::Relaxed);
    }
    pub(super) fn proof_elapsed(&self, elapsed: Duration) {
        self.counters.proof_ns.fetch_add(
            elapsed.as_nanos().min(u64::MAX as u128) as u64,
            Ordering::Relaxed,
        );
    }
    fn busy(&self) -> CryptoError {
        self.counters.busy.fetch_add(1, Ordering::Relaxed);
        CryptoError::VerificationBusy
    }
    /// Only admission has a locally bounded queue. Consensus waits synchronously
    /// without retaining a queue job/buffer and takes the next released CPU slot.
    /// New admission cannot repeatedly race past waiting consensus.
    pub(super) fn permit(&self, lane: Lane) -> Result<Permit<'_>> {
        let mut gate = lock(&self.gate);
        if gate.active < self.workers
            && gate.consensus_waiting == 0
            && (lane == Lane::Consensus || gate.admission_queued == 0)
        {
            gate.active += 1;
        } else {
            if lane == Lane::Admission && gate.admission_queued >= self.queued {
                return Err(self.busy());
            }
            let start = Instant::now();
            self.counters.queue_waits.fetch_add(1, Ordering::Relaxed);
            let ticket = match lane {
                Lane::Admission => {
                    gate.admission_queued += 1;
                    let ticket = gate.admission_issued;
                    gate.admission_issued = gate.admission_issued.wrapping_add(1);
                    ticket
                }
                Lane::Consensus => {
                    gate.consensus_waiting += 1;
                    let ticket = gate.consensus_issued;
                    gate.consensus_issued = gate.consensus_issued.wrapping_add(1);
                    ticket
                }
            };
            while gate.active >= self.workers
                || match lane {
                    Lane::Admission => gate.consensus_waiting > 0 || ticket != gate.admission_next,
                    Lane::Consensus => ticket != gate.consensus_next,
                }
            {
                gate = wait(&self.gate_ready, gate);
            }
            match lane {
                Lane::Admission => {
                    gate.admission_queued -= 1;
                    gate.admission_next = gate.admission_next.wrapping_add(1)
                }
                Lane::Consensus => {
                    gate.consensus_waiting -= 1;
                    gate.consensus_next = gate.consensus_next.wrapping_add(1)
                }
            }
            self.gate_ready.notify_all();
            gate.active += 1;
            self.counters.queue_wait_ns.fetch_add(
                start.elapsed().as_nanos().min(u64::MAX as u128) as u64,
                Ordering::Relaxed,
            );
        }
        self.counters
            .max_concurrency
            .fetch_max(gate.active as u64, Ordering::Relaxed);
        Ok(Permit { service: self })
    }
    #[cfg(test)]
    fn verify(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        lane: Lane,
        job: impl FnOnce(Arc<[u8]>) -> Result<AccountingEvidence>,
    ) -> Result<AccountingEvidence> {
        let binding = EvidenceBinding::Nam {
            policy: [0; 32],
            artifacts: [0; 32],
        };
        match self.verify_evidence(bytes, context, binding, lane, |owned| {
            job(owned).map(Evidence::Accounting).map_err(Into::into)
        }) {
            Ok(Evidence::Accounting(value)) => Ok(value),
            Err(EvidenceError::Local(error)) => Err(error),
            _ => Err(CryptoError::VerificationExecution),
        }
    }
    pub(super) fn verify_nam(
        &self,
        bytes: &[u8],
        context: &cec_nam::operation::Context,
        artifacts: [u8; 32],
        lane: Lane,
        job: impl FnOnce(Arc<[u8]>) -> Result<cec_nam::proof::VerifiedOperation>,
    ) -> Result<cec_nam::proof::VerifiedOperation> {
        // The association context stores three IDs; the binding owns the fourth
        // plus the trusted artifact identity. Both are exact keys.
        let cache_context = PaymentContext {
            network_id: context.bootstrap,
            config_hash: context.genesis,
            profile_id: context.proof,
        };
        let binding = EvidenceBinding::Nam {
            policy: context.policy,
            artifacts,
        };
        match self.verify_evidence(bytes, &cache_context, binding, lane, |owned| {
            job(owned).map(Evidence::Nam).map_err(Into::into)
        }) {
            Ok(Evidence::Nam(verified)) => Ok(verified),
            Err(EvidenceError::Local(error)) => Err(error),
            #[cfg(test)]
            _ => Err(CryptoError::VerificationExecution),
        }
    }
    fn verify_evidence(
        &self,
        bytes: &[u8],
        context: &PaymentContext,
        binding: EvidenceBinding,
        lane: Lane,
        job: impl FnOnce(Arc<[u8]>) -> EvidenceResult,
    ) -> EvidenceResult {
        let (index, encoded_context) = Key::identity(bytes, context, binding)?;
        let retained = bytes
            .len()
            .saturating_mul(2)
            .saturating_add(ENTRY_OVERHEAD_BYTES);
        // Production payment parsing fixes the input length. Keep even internal
        // callers from allocating an oversized uncached buffer.
        if retained > ACTIVE_ENTRY_BYTES {
            return Err(CryptoError::VerificationExecution.into());
        }
        let mut cache = lock(&self.cache);
        cache.clock = cache.clock.wrapping_add(1);
        let clock = cache.clock;
        if let Some((_, entry)) = cache
            .entries
            .iter_mut()
            .find(|(key, _)| key.matches(&index, &encoded_context, binding, bytes))
        {
            entry.used = clock;
            self.counters.hits.fetch_add(1, Ordering::Relaxed);
            return Ok(entry.payment.clone());
        }
        let matching_flight = cache
            .flights
            .iter()
            .find(|(key, _)| key.matches(&index, &encoded_context, binding, bytes))
            .map(|(_, flight)| Arc::clone(flight));
        let has_existing = matching_flight.is_some();
        if let Some(flight) = matching_flight {
            // A consensus follower cannot inherit a queued admission leader's
            // lower priority. Run its own cold check on the consensus FIFO lane.
            // Once the leader owns a CPU slot, joining its finite work is safe.
            if lane == Lane::Consensus
                && flight.lane == Lane::Admission
                && !flight.started.load(Ordering::Acquire)
            {
                self.counters.misses.fetch_add(1, Ordering::Relaxed);
                self.counters
                    .priority_fallbacks
                    .fetch_add(1, Ordering::Relaxed);
                drop(cache);
                drop(flight);
                return self.uncached(bytes, lane, job);
            }
            if cache.waiters < self.bounds.waiters
                && flight.waiters.load(Ordering::Relaxed) < self.bounds.waiters_per_flight
            {
                cache.waiters += 1;
                flight.waiters.fetch_add(1, Ordering::Relaxed);
                self.counters.joins.fetch_add(1, Ordering::Relaxed);
                drop(cache);
                let waiter = Waiter {
                    service: self,
                    flight: Arc::clone(&flight),
                };
                let mut guard = lock(&flight.result);
                while guard.is_none() {
                    guard = wait(&flight.ready, guard);
                }
                let result = guard.as_ref().unwrap().clone();
                drop(guard);
                drop(waiter);
                drop(flight);
                // An admission leader may lose a queue race. Consensus must
                // obtain a correct independent cold path rather than report BUSY.
                if lane == Lane::Consensus
                    && matches!(
                        result,
                        Err(EvidenceError::Local(CryptoError::VerificationBusy))
                    )
                {
                    return self.uncached(bytes, lane, job);
                }
                return result;
            }
            if lane == Lane::Admission {
                return Err(self.busy().into());
            }
        }
        self.counters.misses.fetch_add(1, Ordering::Relaxed);
        let eligible = retained <= self.bounds.entry && retained <= self.bounds.bytes;
        if !eligible
            || cache.flights.len() >= self.bounds.flights
            || cache.inflight_bytes.saturating_add(retained) > self.bounds.bytes
            || has_existing
        {
            drop(cache);
            if lane == Lane::Admission && eligible {
                return Err(self.busy().into());
            }
            return self.uncached(bytes, lane, job);
        }
        // Completed evidence is disposable. Reserve one combined byte budget
        // for positive entries and unique in-flight inputs before admitting work.
        while cache
            .bytes
            .saturating_add(cache.inflight_bytes)
            .saturating_add(retained)
            > self.bounds.bytes
        {
            self.evict_oldest(&mut cache);
        }
        // Only accepted unique retained work acquires an owned input buffer.
        let key = Key {
            index,
            binding,
            context: encoded_context,
            bytes: Arc::from(bytes),
        };
        self.counters.input_copies.fetch_add(1, Ordering::Relaxed);
        let flight = Arc::new(Flight::new(lane));
        cache.inflight_bytes += retained;
        cache.flights.insert(key.clone(), flight.clone());
        drop(cache);
        let mut leader = Leader {
            service: self,
            key: key.clone(),
            flight,
            finished: false,
        };
        let result = match self.permit(lane) {
            Ok(_permit) => {
                leader.flight.started.store(true, Ordering::Release);
                job(key.bytes.clone())
            }
            Err(error) => Err(error.into()),
        };
        leader.complete(result.clone());
        result
    }
    fn uncached(
        &self,
        bytes: &[u8],
        lane: Lane,
        job: impl FnOnce(Arc<[u8]>) -> EvidenceResult,
    ) -> EvidenceResult {
        // Queueing retains only the caller-owned borrowed input. Every owned
        // fallback buffer is covered by one active CPU permit and byte charge.
        let _permit = self.permit(lane)?;
        let charge = bytes
            .len()
            .saturating_mul(2)
            .saturating_add(ENTRY_OVERHEAD_BYTES);
        lock(&self.cache).fallback_bytes += charge;
        let _buffer = FallbackBuffer {
            service: self,
            bytes: charge,
        };
        self.counters.input_copies.fetch_add(1, Ordering::Relaxed);
        job(Arc::from(bytes))
    }
    fn evict_oldest(&self, cache: &mut Cache) {
        let oldest = cache
            .entries
            .iter()
            .min_by_key(|(_, entry)| entry.used)
            .map(|(key, _)| key.clone());
        if let Some(oldest) = oldest {
            let removed = cache.entries.remove(&oldest).unwrap();
            cache.bytes -= removed.bytes;
            self.counters.evictions.fetch_add(1, Ordering::Relaxed);
        }
    }
    pub(super) fn stats(&self) -> VerificationStats {
        let c = &self.counters;
        let cache = lock(&self.cache);
        let gate = lock(&self.gate);
        VerificationStats {
            requests: c.requests.load(Ordering::Relaxed),
            parses: c.parses.load(Ordering::Relaxed),
            cold_reparses: c.cold_reparses.load(Ordering::Relaxed),
            input_copies: c.input_copies.load(Ordering::Relaxed),
            state_rechecks: c.state_rechecks.load(Ordering::Relaxed),
            proof_checks: c.proof_checks.load(Ordering::Relaxed),
            authorization_checks: c.authorization_checks.load(Ordering::Relaxed),
            proof_ns: c.proof_ns.load(Ordering::Relaxed),
            authorization_ns: c.authorization_ns.load(Ordering::Relaxed),
            hits: c.hits.load(Ordering::Relaxed),
            misses: c.misses.load(Ordering::Relaxed),
            joins: c.joins.load(Ordering::Relaxed),
            priority_fallbacks: c.priority_fallbacks.load(Ordering::Relaxed),
            evictions: c.evictions.load(Ordering::Relaxed),
            queue_waits: c.queue_waits.load(Ordering::Relaxed),
            queue_wait_ns: c.queue_wait_ns.load(Ordering::Relaxed),
            busy: c.busy.load(Ordering::Relaxed),
            active: gate.active,
            queued: gate.admission_queued,
            consensus_waiting: gate.consensus_waiting,
            max_concurrency: c.max_concurrency.load(Ordering::Relaxed) as usize,
            cache_items: cache.entries.len(),
            cache_bytes: cache.bytes,
            inflight_bytes: cache.inflight_bytes,
            retained_bytes: cache
                .bytes
                .saturating_add(cache.inflight_bytes)
                .saturating_add(cache.fallback_bytes)
                .saturating_add(cache.waiters * WAITER_BYTES),
            fallback_bytes: cache.fallback_bytes,
            waiter_bytes: cache.waiters * WAITER_BYTES,
            retained_limit: self
                .bounds
                .bytes
                .saturating_add(self.workers.saturating_mul(ACTIVE_ENTRY_BYTES))
                .saturating_add(self.bounds.waiters.saturating_mul(WAITER_BYTES)),
            inflight: cache.flights.len(),
            waiters: cache.waiters,
        }
    }
}
pub(super) struct Permit<'a> {
    service: &'a VerificationService,
}
impl Drop for Permit<'_> {
    fn drop(&mut self) {
        let mut gate = lock(&self.service.gate);
        gate.active -= 1;
        self.service.gate_ready.notify_all();
    }
}
struct FallbackBuffer<'a> {
    service: &'a VerificationService,
    bytes: usize,
}
impl Drop for FallbackBuffer<'_> {
    fn drop(&mut self) {
        lock(&self.service.cache).fallback_bytes -= self.bytes;
    }
}
struct Waiter<'a> {
    service: &'a VerificationService,
    flight: Arc<Flight>,
}
impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        let mut cache = lock(&self.service.cache);
        cache.waiters -= 1;
        self.flight.waiters.fetch_sub(1, Ordering::Relaxed);
    }
}
struct Leader<'a> {
    service: &'a VerificationService,
    key: Key,
    flight: Arc<Flight>,
    finished: bool,
}
impl Leader<'_> {
    fn complete(&mut self, result: EvidenceResult) {
        let mut cache = lock(&self.service.cache);
        cache.flights.remove(&self.key);
        cache.inflight_bytes -= self.key.retained_bytes();
        if let Ok(payment) = &result {
            let bytes = self.key.retained_bytes();
            while cache.entries.len() >= self.service.bounds.items
                || cache
                    .bytes
                    .saturating_add(cache.inflight_bytes)
                    .saturating_add(bytes)
                    > self.service.bounds.bytes
            {
                let oldest = cache
                    .entries
                    .iter()
                    .min_by_key(|(_, entry)| entry.used)
                    .map(|(key, _)| key.clone());
                let Some(oldest) = oldest else { break };
                let removed = cache.entries.remove(&oldest).unwrap();
                cache.bytes -= removed.bytes;
                self.service
                    .counters
                    .evictions
                    .fetch_add(1, Ordering::Relaxed);
            }
            if self.service.bounds.items > 0 && bytes <= self.service.bounds.bytes {
                cache.clock = cache.clock.wrapping_add(1);
                let used = cache.clock;
                cache.entries.insert(
                    self.key.clone(),
                    Entry {
                        payment: payment.clone(),
                        used,
                        bytes,
                    },
                );
                cache.bytes += bytes;
            }
        }
        *lock(&self.flight.result) = Some(result);
        self.finished = true;
        self.flight.ready.notify_all();
    }
}
impl Drop for Leader<'_> {
    fn drop(&mut self) {
        if !self.finished {
            self.complete(Err(CryptoError::VerificationExecution.into()));
        }
    }
}

#[cfg(test)]
#[path = "verification_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "verification_dpos_tests.rs"]
mod dpos_tests;
