//! Bounded, advisory unknown-anchor synchronization. Only ordinary native
//! block execution and durable ABCI Commit can activate a requested root.
pub(crate) mod admission;
pub(crate) mod control;
pub(crate) mod peer_hint;
pub(crate) mod schedule;

use cec_api::{Code, Result};
use cec_core::Id;
use cec_store::{CommittedHead, DurableWriter};
use schedule::{Enqueue, Limits, Poll, Restart, Schedule, Stop};
use serde::{Deserialize, Serialize};
use std::{
    path::PathBuf,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::{Notify, Semaphore};

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Config {
    pub run_id: String,
    pub guard_directory: PathBuf,
    pub sources: Vec<peer_hint::Source>,
}

pub(crate) struct Shared {
    schedule: Mutex<Schedule>,
    wake: Notify,
    closed: AtomicBool,
    pub admission: Arc<admission::Admission>,
}

impl Shared {
    pub fn new() -> Result<Arc<Self>> {
        Ok(Arc::new(Self {
            // At most121 coordinator membership reads: two preflight reads
            // plus119 scheduled polls. The ordinary readiness monitor has
            // its separate bounded reads and is not included in this quota.
            schedule: Mutex::new(
                Schedule::new(Limits {
                    observations: 119,
                    ..Limits::default()
                })
                .map_err(|_| Code::SafetyHalt)?,
            ),
            wake: Notify::new(),
            closed: AtomicBool::new(false),
            admission: Arc::new(admission::Admission::default()),
        }))
    }

    /// Called only after typed UnknownAnchor and canonical parsing, after the
    /// proof/durable worker returns. Retains no T, RC, witness or remote URL.
    pub fn hint(&self, root: Id) {
        if self.closed.load(Ordering::Acquire) {
            return;
        }
        if let Ok(mut schedule) = self.schedule.lock()
            && schedule.enqueue(root) != Enqueue::Full
        {
            // Notify retains at most one permit; it is not an unbounded queue.
            self.wake.notify_one();
        }
    }

    pub fn close(&self) {
        self.closed.store(true, Ordering::Release);
        self.wake.notify_one();
    }

    #[cfg(test)]
    pub(crate) fn queued_roots(&self) -> Vec<Id> {
        self.with(|schedule| Ok(schedule.roots().copied().collect()))
            .unwrap()
    }

    fn with<T>(
        &self,
        f: impl FnOnce(&mut Schedule) -> std::result::Result<T, schedule::Error>,
    ) -> Result<T> {
        f(&mut *self.schedule.lock().map_err(|_| Code::SafetyHalt)?).map_err(|_| Code::SafetyHalt)
    }
}

pub(crate) struct Coordinator {
    pub shared: Arc<Shared>,
    pub control: control::Client,
    writer: Arc<DurableWriter>,
    readers: Arc<Semaphore>,
    sources: Vec<peer_hint::Source>,
    chain: String,
    origin: Instant,
}

impl Coordinator {
    pub fn new(
        shared: Arc<Shared>,
        control: control::Client,
        writer: Arc<DurableWriter>,
        readers: Arc<Semaphore>,
        sources: Vec<peer_hint::Source>,
        chain: String,
    ) -> Self {
        Self {
            shared,
            control,
            writer,
            readers,
            sources,
            chain,
            origin: Instant::now(),
        }
    }

    fn remaining(&self) -> Result<Duration> {
        self.shared
            .with(|schedule| schedule.remaining(self.origin.elapsed()))
    }

    async fn view(&self, remaining: Duration) -> Result<CommittedHead> {
        let roots = self
            .shared
            .with(|schedule| Ok(schedule.roots().copied().collect::<Vec<_>>()))?;
        let writer = self.writer.clone();
        let requested = roots.clone();
        let (head, membership) = tokio::time::timeout(
            remaining.min(Duration::from_secs(2)),
            crate::runtime::storage_read(self.readers.clone(), move || {
                writer
                    .committed_anchor_membership(&requested)
                    .map_err(crate::error::store)
            }),
        )
        .await
        .map_err(|_| Code::Unavailable)??;
        self.shared.with(|schedule| {
            schedule.remove_committed(|root| {
                roots
                    .iter()
                    .zip(&membership)
                    .any(|(candidate, accepted)| candidate == root && *accepted)
            });
            Ok(())
        })?;
        Ok(head)
    }

    fn empty(&self) -> Result<bool> {
        self.shared
            .with(|schedule| Ok(schedule.roots().next().is_none()))
    }

    async fn attempt(&self, local: &CommittedHead) -> Result<bool> {
        let initial = match self.control.status(None, self.remaining()?).await {
            Ok(status) => status,
            Err(_) => return Ok(false),
        };
        if initial.block_sync || initial.transition_pending {
            return Ok(true);
        }
        let Some(height) = initial.usable_height() else {
            return Ok(false);
        };
        if height != local.height || initial.app_hash != hex::encode(local.state_hash) {
            return Ok(true); // ordinary handshake/commit may be in progress
        }
        while let Some(index) = self
            .shared
            .with(|schedule| schedule.next_source(self.origin.elapsed()))?
        {
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(false);
            }
            let source = &self.sources[index];
            if !self
                .shared
                .with(|schedule| schedule.claim_http(self.origin.elapsed()))?
            {
                return Ok(false);
            }
            if peer_hint::is_ahead(source, &self.chain, height, self.remaining()?).await != Ok(true)
            {
                continue;
            }
            if !self
                .shared
                .with(|schedule| schedule.claim_http(self.origin.elapsed()))?
            {
                return Ok(false);
            }
            let Ok(commit) = peer_hint::next_commit(source, height, self.remaining()?).await else {
                continue;
            };
            let fresh = self.view(self.remaining()?).await?;
            if self.empty()? || fresh.height != height {
                return Ok(true);
            }
            if self
                .shared
                .with(|schedule| schedule.claim_restart(self.origin.elapsed()))?
                != Restart::Claimed
            {
                return Ok(false);
            }
            // The cooldown is consumed before even an uncertain send. A
            // cancelled future leaves admission paused for a fresh STATUS
            // epoch barrier and complete coherent readiness checks.
            let _request = self.shared.admission.begin()?;
            let Ok(status) = self.control.status(None, self.remaining()?).await else {
                return Ok(true);
            };
            if status.usable_height() != Some(height)
                || status.app_hash != hex::encode(fresh.state_hash)
            {
                return Ok(true);
            }
            let result = self
                .control
                .catch_up_once(&status, &commit, self.remaining()?)
                .await;
            // Only finite operational labels are logged, never hinted roots,
            // payment bodies, peer-controlled text, or secret values.
            let outcome = result
                .as_ref()
                .map_or("UNCERTAIN", |reply| match reply.outcome {
                    control::Outcome::Accepted => "QUEUED",
                    control::Outcome::AlreadyAdvanced => "ALREADY_ADVANCED",
                    control::Outcome::AlreadySyncing => "ALREADY_SYNCING",
                    control::Outcome::Busy => "BUSY",
                    _ => "REFUSED",
                });
            eprintln!(
                "{}",
                serde_json::json!({"event":"ANCHOR_SYNC_CONTROL","outcome":outcome,
                "request_id":result.as_ref().ok().map(|reply| &reply.request_id),
                "expected_height":height.to_string(),"expected_control_epoch":status.control_epoch})
            );
            return Ok(
                !matches!(result, Ok(reply) if matches!(reply.outcome, control::Outcome::Refused | control::Outcome::Busy | control::Outcome::Status)),
            );
        }
        Ok(false)
    }

    async fn cycle(&self) -> Result<Option<Stop>> {
        let started = self.origin.elapsed();
        if !self
            .shared
            .with(|schedule| schedule.can_begin(started, self.sources.len()))?
        {
            return Ok(None);
        }
        let mut head = self.view(Duration::from_secs(2)).await?;
        if !self.shared.with(|schedule| {
            // Charge the preflight read to the same60-second cycle. Enqueue
            // never modifies the monotonic scheduler clock while we await it.
            schedule.begin(started, head.height, self.sources.len())
        })? {
            return Ok(None); // no timer/retry is created by a cooldown refusal
        }
        if !self.attempt(&head).await? {
            return Ok(Some(Stop::SourcesUnavailable));
        }
        loop {
            if self.shared.closed.load(Ordering::Acquire) {
                return Ok(Some(Stop::Shutdown));
            }
            match self
                .shared
                .with(|schedule| schedule.poll(self.origin.elapsed(), head.height))?
            {
                Poll::Stop(reason) => return Ok(Some(reason)),
                Poll::Wait(delay) => tokio::time::sleep(delay).await,
                Poll::ReadCommittedRoots => {
                    head = self.view(self.remaining()?).await?;
                }
            }
        }
    }

    pub async fn run(self) {
        loop {
            self.shared.wake.notified().await;
            if self.shared.closed.load(Ordering::Acquire) {
                break;
            }
            let reason = self.cycle().await.unwrap_or(Some(Stop::ControlRefused));
            let _ = self.shared.with(|schedule| {
                schedule.finish(reason.unwrap_or(Stop::SourcesUnavailable));
                Ok(())
            });
            if let Some(reason) = reason {
                eprintln!("ANCHOR_SYNC_CYCLE_END {reason:?}");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn production_membership_budget_includes_both_preflight_views() {
        for preflight_elapsed in [Duration::ZERO, Duration::from_secs(2)] {
            let shared = Shared::new().unwrap();
            shared.hint([1; 32]);
            shared
                .with(|schedule| {
                    assert!(schedule.can_begin(Duration::ZERO, 3)?);
                    assert!(schedule.begin(Duration::ZERO, 7, 3)?);
                    // The production coordinator can read once before begin
                    // and once immediately before the catch-up request. Use
                    // the real Shared scheduler for the remaining allowance.
                    let mut reads = 2;
                    let mut now = preflight_elapsed;
                    let reason = loop {
                        match schedule.poll(now, 7)? {
                            Poll::ReadCommittedRoots => reads += 1,
                            Poll::Wait(delay) => now += delay,
                            Poll::Stop(reason) => break reason,
                        }
                    };
                    assert!(reads <= 121);
                    assert!(now <= Duration::from_secs(60));
                    if preflight_elapsed.is_zero() {
                        assert_eq!(reads, 121);
                        assert_eq!(reason, Stop::ObservationLimit);
                    } else {
                        assert_eq!(reason, Stop::Deadline);
                    }
                    Ok(())
                })
                .unwrap();
        }
    }

    #[test]
    fn hints_coalesce_under_one_shared_bound_without_retaining_payment_bodies() {
        let shared = Shared::new().unwrap();
        for value in 0..100 {
            shared.hint([value; 32]);
            shared.hint([value; 32]);
        }
        assert_eq!(
            shared
                .with(|schedule| Ok(schedule.roots().count()))
                .unwrap(),
            32
        );
        shared.close();
        shared
            .with(|schedule| {
                schedule.finish(Stop::Shutdown);
                Ok(())
            })
            .unwrap();
        shared.hint([101; 32]);
        assert_eq!(
            shared
                .with(|schedule| Ok(schedule.roots().count()))
                .unwrap(),
            0
        );
    }
}
