//! Ephemeral ordinary admission ownership. Durable obligations remain writer-owned.
use cec_api::{Code, Result};
use cec_core::{Id, wire::Context};
use cec_ledger::NetworkDescriptor;
use cec_nam::{fee_selection::compare_rates, fees::candidate_resources};
use serde_json::{Value, json};
use std::{
    cmp::Ordering,
    collections::BTreeMap,
    sync::{Arc, Mutex},
};
use tokio::sync::Notify;

#[derive(Clone)]
pub(crate) struct Checked {
    pub id: Id,
    pub bytes: Arc<[u8]>,
    pub fee: u64,
    pub work: u128,
    context: Context,
    policy: Id,
}
impl Checked {
    pub fn verified(
        payment: &cec_crypto::CheckedPayment,
        descriptor: &NetworkDescriptor,
        context: Context,
    ) -> Result<Self> {
        let candidate = payment.nam_candidate().ok_or(Code::Malformed)?;
        if candidate.encode().map_err(|_| Code::Malformed)?.as_slice() != payment.bytes()
            || candidate.body.context != *descriptor.nam_context()
            || descriptor
                .payment_id(payment.bytes())
                .map_err(crate::error::ledger)?
                != *payment.tx_id()
        {
            return Err(Code::Malformed);
        }
        let policy = descriptor.resource_policy();
        let resources = candidate_resources(candidate).map_err(|_| Code::Malformed)?;
        policy.check_capacity(resources).map_err(|_| Code::Busy)?;
        let work = policy.work(resources).map_err(|_| Code::Busy)?;
        if work == 0 {
            return Err(Code::Busy);
        }
        Ok(Self {
            id: *payment.tx_id(),
            bytes: Arc::from(payment.bytes()),
            fee: payment.fee(),
            work,
            context,
            policy: policy.id().map_err(|_| Code::Malformed)?,
        })
    }
    fn matches(&self, bytes: &[u8], context: &Context, policy: Id) -> bool {
        self.bytes.as_ref() == bytes && self.context == *context && self.policy == policy
    }
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct Charge {
    pub count: usize,
    pub bytes: usize,
    pub work: u128,
}
impl Charge {
    fn add(self, checked: &Checked) -> Result<Self> {
        Ok(Self {
            count: self.count.checked_add(1).ok_or(Code::Busy)?,
            bytes: self
                .bytes
                .checked_add(checked.bytes.len())
                .ok_or(Code::Busy)?,
            work: self.work.checked_add(checked.work).ok_or(Code::Busy)?,
        })
    }
    fn sub(self, checked: &Checked) -> Result<Self> {
        Ok(Self {
            count: self.count.checked_sub(1).ok_or(Code::SafetyHalt)?,
            bytes: self
                .bytes
                .checked_sub(checked.bytes.len())
                .ok_or(Code::SafetyHalt)?,
            work: self
                .work
                .checked_sub(checked.work)
                .ok_or(Code::SafetyHalt)?,
        })
    }
    fn as_json(self) -> Value {
        json!({"count": self.count, "bytes": self.bytes, "work": self.work.to_string()})
    }
    fn fits(self, cap: Self) -> bool {
        self.count <= cap.count && self.bytes <= cap.bytes && self.work <= cap.work
    }
}
struct Entry {
    checked: Arc<Checked>,
    ordinal: u64,
    active: bool,
}
#[derive(Clone, Copy)]
struct CapacityRefusal {
    tx: Id,
    generation: u64,
    queued: Charge,
    active: Charge,
    attempted_queue: Charge,
}

pub(crate) struct State {
    entries: BTreeMap<Id, Entry>,
    pub generation: u64,
    next: u64,
    queued: Charge,
    active: Charge,
    queued_cap: Charge,
    active_cap: Charge,
    last_capacity_refusal: Option<CapacityRefusal>,
    capacity_refusals: u64,
    per_bytes: usize,
    per_work: u128,
    pub ready: bool,
    pub closed: bool,
}
pub(crate) struct Registry {
    pub state: Mutex<State>,
    pub changed: Notify,
    pub service: crate::service::Service,
    #[cfg(test)]
    snapshot_latch: Mutex<Option<Arc<std::sync::Barrier>>>,
}
impl Registry {
    pub fn new(
        descriptor: &NetworkDescriptor,
        pending: usize,
        collectors: usize,
    ) -> Result<Arc<Self>> {
        let policy = descriptor.resource_policy();
        let bytes = descriptor
            .limits()
            .max_transaction_bytes
            .min(usize::try_from(policy.max_public_bytes).map_err(|_| Code::Malformed)?);
        Self::bounded(pending, collectors, bytes, policy.max_work)
    }
    fn bounded(pending: usize, collectors: usize, bytes: usize, work: u128) -> Result<Arc<Self>> {
        if pending == 0 || collectors == 0 || bytes == 0 || work == 0 {
            return Err(Code::Malformed);
        }
        let cap = |n: usize| -> Result<Charge> {
            Ok(Charge {
                count: n,
                bytes: n.checked_mul(bytes).ok_or(Code::Malformed)?,
                work: u128::try_from(n)
                    .map_err(|_| Code::Malformed)?
                    .checked_mul(work)
                    .ok_or(Code::Malformed)?,
            })
        };
        Ok(Arc::new(Self {
            state: Mutex::new(State {
                entries: BTreeMap::new(),
                generation: 0,
                next: 0,
                queued: Charge::default(),
                active: Charge::default(),
                queued_cap: cap(pending)?,
                active_cap: cap(collectors)?,
                last_capacity_refusal: None,
                capacity_refusals: 0,
                per_bytes: bytes,
                per_work: work,
                ready: true,
                closed: false,
            }),
            changed: Notify::new(),
            service: crate::service::Service::default(),
            #[cfg(test)]
            snapshot_latch: Mutex::new(None),
        }))
    }
    pub fn close(&self) -> Result<()> {
        let mut state = self.state.lock().map_err(|_| Code::SafetyHalt)?;
        state.closed = true;
        state.ready = false;
        state.generation = state.generation.checked_add(1).ok_or(Code::SafetyHalt)?;
        self.service.quiesce()?;
        drop(state);
        self.changed.notify_waiters();
        Ok(())
    }
    pub fn counts(&self) -> Result<(usize, usize)> {
        let state = self.state.lock().map_err(|_| Code::SafetyHalt)?;
        Ok((state.queued.count, state.active.count))
    }
    pub fn observation(&self, include_refusal: bool) -> Result<(Charge, Charge, Value)> {
        let (queued, active, queued_cap, active_cap, refusals, last_refusal) = {
            let state = self.state.lock().map_err(|_| Code::SafetyHalt)?;
            (
                state.queued,
                state.active,
                state.queued_cap,
                state.active_cap,
                state.capacity_refusals,
                state.last_capacity_refusal,
            )
        };
        let mut value = json!({
            "schema": "cec-node-ordinary-admission-v1",
            "scope": "verified ordinary admission registry; separate from HTTP, verifier, fee collector and writer",
            "queued": queued.as_json(),
            "active": active.as_json(),
            "queued_limit": queued_cap.as_json(),
            "active_limit": active_cap.as_json(),
        });
        if include_refusal {
            value["capacity_refusals"] = json!(refusals.to_string());
            value["last_capacity_refusal"] = json!(last_refusal.map(|refused| json!({
                "tx_id_hex": hex::encode(refused.tx),
                "generation": refused.generation.to_string(),
                "code": Code::Busy,
                "source": "ORDINARY_QUEUED_CAPACITY",
                "queued": refused.queued.as_json(),
                "active": refused.active.as_json(),
                "attempted_queue": refused.attempted_queue.as_json(),
                "binding": {
                    "count": refused.attempted_queue.count > queued_cap.count,
                    "bytes": refused.attempted_queue.bytes > queued_cap.bytes,
                    "work": refused.attempted_queue.work > queued_cap.work,
                },
            })));
        }
        Ok((queued, active, value))
    }
    pub fn contains(&self, id: &Id) -> Result<bool> {
        Ok(self
            .state
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .entries
            .contains_key(id))
    }
    pub fn len(&self) -> Result<usize> {
        Ok(self
            .state
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .entries
            .len())
    }
    pub fn is_empty(&self) -> bool {
        self.len() == Ok(0)
    }
    pub fn duplicate(
        &self,
        id: Id,
        bytes: &[u8],
        context: &Context,
        policy: Id,
    ) -> Result<Option<Arc<Checked>>> {
        self.state
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .duplicate(id, bytes, context, policy)
    }
    #[cfg(test)]
    pub fn acceptance_ordinal(&self, id: &Id) -> Result<Option<u64>> {
        Ok(self
            .state
            .lock()
            .map_err(|_| Code::SafetyHalt)?
            .entries
            .get(id)
            .map(|e| e.ordinal))
    }
    pub fn snapshot(&self) -> Result<(u64, Vec<Arc<Checked>>)> {
        let result = {
            let state = self.state.lock().map_err(|_| Code::SafetyHalt)?;
            (
                state.generation,
                state
                    .entries
                    .values()
                    .filter(|e| !e.active)
                    .map(|e| e.checked.clone())
                    .collect(),
            )
        };
        #[cfg(test)]
        {
            let latch = self
                .snapshot_latch
                .lock()
                .map_err(|_| Code::SafetyHalt)?
                .take();
            if let Some(latch) = latch {
                latch.wait();
                latch.wait();
            }
        }
        Ok(result)
    }
    #[cfg(test)]
    pub fn latch_snapshot(&self, latch: Arc<std::sync::Barrier>) {
        *self.snapshot_latch.lock().unwrap() = Some(latch);
    }
    pub async fn idle(&self) {
        loop {
            let notified = self.changed.notified();
            if self.state.lock().is_ok_and(|s| s.active.count == 0) {
                return;
            }
            notified.await;
        }
    }
}
impl State {
    pub fn contains(&self, id: &Id) -> bool {
        self.entries.contains_key(id)
    }
    fn duplicate(
        &self,
        id: Id,
        bytes: &[u8],
        context: &Context,
        policy: Id,
    ) -> Result<Option<Arc<Checked>>> {
        match self.entries.get(&id) {
            Some(e) if e.checked.matches(bytes, context, policy) => Ok(Some(e.checked.clone())),
            Some(_) => Err(Code::Malformed),
            None => Ok(None),
        }
    }
    pub fn insert(&mut self, checked: Arc<Checked>) -> Result<bool> {
        if self.closed {
            return Err(Code::NotReady);
        }
        if self
            .duplicate(checked.id, &checked.bytes, &checked.context, checked.policy)?
            .is_some()
        {
            return Ok(false);
        }
        if checked.bytes.len() > self.per_bytes || checked.work == 0 || checked.work > self.per_work
        {
            return Err(Code::Busy);
        }
        let queued = self.queued.add(&checked)?;
        if !queued.fits(self.queued_cap) {
            self.capacity_refusals = self.capacity_refusals.saturating_add(1);
            self.last_capacity_refusal = Some(CapacityRefusal {
                tx: checked.id,
                generation: self.generation,
                queued: self.queued,
                active: self.active,
                attempted_queue: queued,
            });
            return Err(Code::Busy);
        }
        let next = self.next.checked_add(1).ok_or(Code::Busy)?;
        let generation = self.generation.checked_add(1).ok_or(Code::Busy)?;
        self.entries.insert(
            checked.id,
            Entry {
                checked,
                ordinal: self.next,
                active: false,
            },
        );
        self.next = next;
        self.generation = generation;
        self.queued = queued;
        Ok(true)
    }
    /// Lower tier is preferred; None is ineligible (financial pause).
    pub fn take(
        self_: &Arc<Registry>,
        state: &mut Self,
        tiers: &BTreeMap<Id, Option<u8>>,
    ) -> Result<Option<Lease>> {
        if state.closed || state.active.count >= state.active_cap.count {
            return Ok(None);
        }
        let mut best: Option<(&Id, &Entry, u8)> = None;
        for (id, e) in state.entries.iter().filter(|(_, e)| !e.active) {
            let tier = tiers.get(id).ok_or(Code::SafetyHalt)?;
            let Some(tier) = *tier else {
                continue;
            };
            let better = if let Some((old_id, old, old_tier)) = best {
                let rank = tier.cmp(&old_tier);
                let rate = if tier == 2 && rank == Ordering::Equal {
                    compare_rates(
                        u128::from(e.checked.fee),
                        e.checked.work,
                        u128::from(old.checked.fee),
                        old.checked.work,
                    )
                    .map_err(|_| Code::SafetyHalt)?
                    .reverse()
                } else {
                    Ordering::Equal
                };
                rank.then(rate)
                    .then(e.ordinal.cmp(&old.ordinal))
                    .then(id.cmp(old_id))
                    == Ordering::Less
            } else {
                true
            };
            if better {
                best = Some((id, e, tier));
            }
        }
        let Some((id, e, _)) = best else {
            return Ok(None);
        };
        let id = *id;
        let checked = e.checked.clone();
        let queued = state.queued.sub(&checked)?;
        let active = state.active.add(&checked)?;
        if !active.fits(state.active_cap) {
            return Err(Code::SafetyHalt);
        }
        let generation = state.generation.checked_add(1).ok_or(Code::SafetyHalt)?;
        state.entries.get_mut(&id).ok_or(Code::SafetyHalt)?.active = true;
        state.queued = queued;
        state.active = active;
        state.generation = generation;
        Ok(Some(Lease(Arc::new(LeaseInner {
            registry: self_.clone(),
            checked,
        }))))
    }
}
#[derive(Clone)]
pub(crate) struct Lease(Arc<LeaseInner>);
struct LeaseInner {
    registry: Arc<Registry>,
    checked: Arc<Checked>,
}
impl Lease {
    pub fn checked(&self) -> &Checked {
        &self.0.checked
    }
}
impl Drop for LeaseInner {
    fn drop(&mut self) {
        {
            let registry = &self.registry;
            if let Ok(mut state) = registry.state.lock() {
                // No mutation on accounting failure: poison admission closed.
                match state.active.sub(&self.checked) {
                    Ok(charge) => {
                        state.entries.remove(&self.checked.id);
                        state.active = charge;
                    }
                    Err(_) => state.ready = false,
                }
            }
            registry.changed.notify_one();
        }
    }
}
tokio::task_local! {pub(crate) static ACTIVE_LEASE: Lease;}
pub(crate) fn current_lease() -> Option<Lease> {
    ACTIVE_LEASE.try_with(Clone::clone).ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    // DATA metadata tests exercise scheduler arithmetic only; genuine verified
    // construction is exercised by the handler/collector fixture.
    fn checked(id: u8, fee: u64, work: u128, bytes: usize) -> Arc<Checked> {
        Arc::new(Checked {
            id: [id; 32],
            bytes: vec![id; bytes].into(),
            fee,
            work,
            context: Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            policy: [4; 32],
        })
    }
    fn take(registry: &Arc<Registry>, tiers: &[(u8, Option<u8>)]) -> Option<Lease> {
        State::take(
            registry,
            &mut registry.state.lock().unwrap(),
            &tiers.iter().map(|(id, t)| ([*id; 32], *t)).collect(),
        )
        .unwrap()
    }
    #[test]
    fn permanent_close_refuses_admission_and_queued_starts_but_retains_active_lease() {
        let registry = Registry::bounded(2, 1, 10, 10).unwrap();
        registry
            .state
            .lock()
            .unwrap()
            .insert(checked(1, 0, 1, 1))
            .unwrap();
        let lease = take(&registry, &[(1, Some(2))]).unwrap();
        registry
            .state
            .lock()
            .unwrap()
            .insert(checked(2, 0, 1, 1))
            .unwrap();
        registry.close().unwrap();
        assert!(registry.state.lock().unwrap().closed);
        assert_eq!(
            registry.state.lock().unwrap().insert(checked(3, 0, 1, 1)),
            Err(Code::NotReady)
        );
        assert!(take(&registry, &[(2, Some(2))]).is_none());
        assert_eq!(registry.counts().unwrap(), (1, 1));
        drop(lease);
        assert_eq!(registry.counts().unwrap(), (1, 0));
    }
    #[test]
    fn rates_ties_zero_duties_and_full_id_fallback() {
        let r = Registry::bounded(8, 1, 100, 100).unwrap();
        for c in [
            checked(9, 0, 1, 1),
            checked(8, 7, 3, 1),
            checked(7, 14, 6, 1),
            checked(6, 99, 1, 1),
        ] {
            r.state.lock().unwrap().insert(c).unwrap();
        }
        let tiers = [(9, Some(0)), (8, Some(2)), (7, Some(2)), (6, Some(1))];
        for id in [9, 6, 8, 7] {
            let lease = take(&r, &tiers).unwrap();
            assert_eq!(lease.checked().id, [id; 32]);
            drop(lease);
        }
        // Total-order fallback with equal ordinal deliberately supplied as DATA.
        for id in [4, 3] {
            r.state
                .lock()
                .unwrap()
                .insert(checked(id, 0, 1, 1))
                .unwrap();
        }
        r.state
            .lock()
            .unwrap()
            .entries
            .get_mut(&[3; 32])
            .unwrap()
            .ordinal = 4;
        r.state
            .lock()
            .unwrap()
            .entries
            .get_mut(&[4; 32])
            .unwrap()
            .ordinal = 4;
        assert_eq!(
            take(&r, &[(3, Some(2)), (4, Some(2))])
                .unwrap()
                .checked()
                .id,
            [3; 32]
        );
    }
    #[test]
    fn caps_duplicates_and_overflow_are_atomic() {
        let r = Registry::bounded(1, 1, 10, 10).unwrap();
        let c = checked(1, 0, 10, 10);
        r.state.lock().unwrap().insert(c.clone()).unwrap();
        let before = r.snapshot().unwrap().0;
        assert!(!r.state.lock().unwrap().insert(c.clone()).unwrap());
        assert_eq!(r.snapshot().unwrap().0, before);
        assert_eq!(
            r.state.lock().unwrap().insert(checked(2, 9, 1, 1)),
            Err(Code::Busy)
        );
        assert!(matches!(
            r.duplicate(c.id, b"changed", &c.context, c.policy),
            Err(Code::Malformed)
        ));
        let mut foreign = c.context;
        foreign.config = [9; 32];
        assert!(matches!(
            r.duplicate(c.id, &c.bytes, &foreign, c.policy),
            Err(Code::Malformed)
        ));
        assert!(matches!(
            r.duplicate(c.id, &c.bytes, &c.context, [9; 32]),
            Err(Code::Malformed)
        ));
        for dimension in 0..3 {
            let r = Registry::bounded(2, 1, 10, 10).unwrap();
            {
                let mut s = r.state.lock().unwrap();
                match dimension {
                    0 => s.queued_cap.count = 1,
                    1 => s.queued_cap.bytes = 1,
                    _ => s.queued_cap.work = 1,
                };
                s.insert(checked(1, 0, 1, 1)).unwrap();
                let before = s.queued;
                assert_eq!(s.insert(checked(2, 0, 1, 1)), Err(Code::Busy));
                assert_eq!(s.queued, before);
                assert_eq!(s.next, 1);
            }
            let (_, _, observation) = r.observation(true).unwrap();
            assert_eq!(observation["capacity_refusals"], "1");
            let refused = &observation["last_capacity_refusal"];
            assert_eq!(refused["tx_id_hex"], hex::encode([2; 32]));
            assert_eq!(refused["queued"]["count"], 1);
            assert_eq!(refused["attempted_queue"]["count"], 2);
            assert_eq!(refused["binding"]["count"], dimension == 0);
            assert_eq!(refused["binding"]["bytes"], dimension == 1);
            assert_eq!(refused["binding"]["work"], dimension == 2);
            assert!(r.observation(false).unwrap().2["last_capacity_refusal"].is_null());
        }
        for dimension in 0..2 {
            let r = Registry::bounded(2, 1, 10, 10).unwrap();
            let mut s = r.state.lock().unwrap();
            if dimension == 0 {
                s.next = u64::MAX
            } else {
                s.generation = u64::MAX
            };
            assert_eq!(s.insert(checked(1, 0, 1, 1)), Err(Code::Busy));
            assert_eq!(s.queued, Charge::default());
            assert!(s.entries.is_empty());
        }
        assert!(Registry::bounded(usize::MAX, 1, 2, 1).is_err());
        assert!(Registry::bounded(2, 1, 1, u128::MAX).is_err());
        assert!(
            Charge {
                count: usize::MAX,
                bytes: 0,
                work: 0
            }
            .add(&c)
            .is_err()
        );
        assert!(
            Charge {
                count: 0,
                bytes: usize::MAX,
                work: 0
            }
            .add(&c)
            .is_err()
        );
        assert!(
            Charge {
                count: 0,
                bytes: 0,
                work: u128::MAX
            }
            .add(&c)
            .is_err()
        );
        assert!(Charge::default().sub(&c).is_err());
        let r = Registry::bounded(2, 1, 10, 10).unwrap();
        assert_eq!(
            r.state.lock().unwrap().insert(checked(1, 0, 11, 1)),
            Err(Code::Busy)
        );
        assert_eq!(
            r.state.lock().unwrap().insert(checked(1, 0, 1, 11)),
            Err(Code::Busy)
        );
    }
    #[test]
    fn concurrent_admissions_and_active_transfer_keep_separate_budgets() {
        let r = Registry::bounded(1, 1, 10, 10).unwrap();
        let barrier = Arc::new(std::sync::Barrier::new(3));
        let jobs: Vec<_> = (1..=2)
            .map(|id| {
                let r = r.clone();
                let b = barrier.clone();
                std::thread::spawn(move || {
                    b.wait();
                    r.state.lock().unwrap().insert(checked(id, 0, 10, 10))
                })
            })
            .collect();
        barrier.wait();
        let results: Vec<_> = jobs.into_iter().map(|j| j.join().unwrap()).collect();
        assert_eq!(results.iter().filter(|r| **r == Ok(true)).count(), 1);
        let id = r.snapshot().unwrap().1[0].id;
        let lease = take(&r, &[(id[0], Some(2))]).unwrap();
        {
            let s = r.state.lock().unwrap();
            assert_eq!(s.queued, Charge::default());
            assert_eq!(
                s.active,
                Charge {
                    count: 1,
                    bytes: 10,
                    work: 10
                }
            );
        }
        let clone = lease.clone();
        drop(lease);
        assert!(r.contains(&id).unwrap());
        r.state.lock().unwrap().insert(checked(3, 0, 1, 1)).unwrap();
        assert!(take(&r, &[(3, Some(2))]).is_none());
        drop(clone);
        assert!(!r.contains(&id).unwrap());
        assert!(take(&r, &[(3, Some(2))]).is_some());
    }
    #[tokio::test]
    async fn worker_error_and_panic_release_lease_once() {
        for panic in [false, true] {
            let registry = Registry::bounded(1, 1, 10, 10).unwrap();
            registry
                .state
                .lock()
                .unwrap()
                .insert(checked(1, 0, 1, 1))
                .unwrap();
            let lease = take(&registry, &[(1, Some(2))]).unwrap();
            let result = ACTIVE_LEASE
                .scope(
                    lease,
                    crate::work::try_run(
                        Arc::new(tokio::sync::Semaphore::new(1)),
                        move || -> Result<()> {
                            if panic {
                                panic!("selected worker panic");
                            }
                            Err(Code::StorageFailure)
                        },
                    ),
                )
                .await;
            assert_eq!(
                result,
                Err(if panic {
                    Code::SafetyHalt
                } else {
                    Code::StorageFailure
                })
            );
            assert!(registry.is_empty());
            assert_eq!(registry.state.lock().unwrap().active, Charge::default());
        }
    }
    #[tokio::test]
    async fn cancellation_keeps_id_charge_and_collector_capacity_until_actual_worker_end() {
        let r = Registry::bounded(2, 1, 10, 10).unwrap();
        let c = checked(1, 0, 10, 10);
        r.state.lock().unwrap().insert(c.clone()).unwrap();
        let lease = take(&r, &[(1, Some(2))]).unwrap();
        let workers = Arc::new(tokio::sync::Semaphore::new(1));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        let task = tokio::spawn(ACTIVE_LEASE.scope(
            lease,
            crate::work::try_run(workers.clone(), move || {
                started.send(()).unwrap();
                blocked
                    .recv_timeout(std::time::Duration::from_secs(5))
                    .map_err(|_| Code::StorageFailure)?;
                Ok(())
            }),
        ));
        observed.await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        assert!(r.contains(&c.id).unwrap());
        assert!(!r.state.lock().unwrap().insert(c).unwrap());
        r.state.lock().unwrap().insert(checked(2, 9, 1, 1)).unwrap();
        assert!(take(&r, &[(2, Some(2))]).is_none());
        assert_eq!(
            r.state.lock().unwrap().active,
            Charge {
                count: 1,
                bytes: 10,
                work: 10
            }
        );
        release.send(()).unwrap();
        tokio::time::timeout(std::time::Duration::from_secs(2), r.idle())
            .await
            .unwrap();
        assert!(!r.contains(&[1; 32]).unwrap());
        assert!(take(&r, &[(2, Some(2))]).is_some());
    }
}
