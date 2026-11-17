//! Proof/durable work admission. External requests fail fast; the bounded
//! collector set may wait for work already admitted by an earlier phase.
use cec_api::{Code, Result};
use std::{
    sync::{
        Arc, Mutex, OnceLock, Weak,
        atomic::{AtomicU64, AtomicUsize, Ordering},
    },
    time::Duration,
};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

struct PoolStats {
    limit: usize,
    idle: tokio::sync::Notify,
    active: AtomicUsize,
    active_peak: AtomicUsize,
    admission_refused: AtomicU64,
}
struct PoolEntry {
    workers: Weak<Semaphore>,
    stats: Arc<PoolStats>,
}
struct Active(Arc<PoolStats>);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) struct PoolSnapshot {
    pub active: usize,
    pub active_peak: usize,
    pub available: usize,
    pub limit: usize,
    pub admission_refused: u64,
}

fn registry() -> &'static Mutex<Vec<PoolEntry>> {
    static REGISTRY: OnceLock<Mutex<Vec<PoolEntry>>> = OnceLock::new();
    REGISTRY.get_or_init(|| Mutex::new(Vec::new()))
}

fn stats(workers: &Arc<Semaphore>) -> Result<Arc<PoolStats>> {
    let mut pools = registry().lock().map_err(|_| Code::SafetyHalt)?;
    pools.retain(|entry| entry.workers.strong_count() != 0);
    if let Some(entry) = pools.iter().find(|entry| {
        entry
            .workers
            .upgrade()
            .is_some_and(|candidate| Arc::ptr_eq(&candidate, workers))
    }) {
        return Ok(entry.stats.clone());
    }
    // Every production call registers before acquiring a permit, so the first
    // available count is the configured capacity. Tests that hold the raw
    // semaphore first must call register with their explicit fixed capacity.
    let limit = workers.available_permits();
    if limit == 0 {
        return Err(Code::SafetyHalt);
    }
    let value = Arc::new(PoolStats {
        limit,
        idle: tokio::sync::Notify::new(),
        active: AtomicUsize::new(0),
        active_peak: AtomicUsize::new(0),
        admission_refused: AtomicU64::new(0),
    });
    pools.push(PoolEntry {
        workers: Arc::downgrade(workers),
        stats: value.clone(),
    });
    Ok(value)
}

#[cfg(test)]
pub(crate) fn register(workers: &Arc<Semaphore>, limit: usize) -> Result<()> {
    if limit == 0 || workers.available_permits() > limit {
        return Err(Code::SafetyHalt);
    }
    let value = stats(workers)?;
    if value.limit != limit {
        return Err(Code::SafetyHalt);
    }
    Ok(())
}

pub(crate) fn snapshot(workers: &Arc<Semaphore>) -> Result<PoolSnapshot> {
    let value = stats(workers)?;
    Ok(PoolSnapshot {
        active: value.active.load(Ordering::Acquire),
        active_peak: value.active_peak.load(Ordering::Acquire),
        available: workers.available_permits(),
        limit: value.limit,
        admission_refused: value.admission_refused.load(Ordering::Acquire),
    })
}

impl PoolStats {
    fn refused(&self) {
        let _ = self
            .admission_refused
            .fetch_update(Ordering::AcqRel, Ordering::Acquire, |value| {
                Some(value.saturating_add(1))
            });
    }
}
impl Active {
    fn new(stats: Arc<PoolStats>) -> Result<Self> {
        let active = stats.active.fetch_add(1, Ordering::AcqRel) + 1;
        if active > stats.limit {
            stats.active.fetch_sub(1, Ordering::AcqRel);
            return Err(Code::SafetyHalt);
        }
        stats.active_peak.fetch_max(active, Ordering::AcqRel);
        Ok(Self(stats))
    }
}
impl Drop for Active {
    fn drop(&mut self) {
        let previous = self.0.active.fetch_sub(1, Ordering::AcqRel);
        debug_assert!(previous > 0);
        self.0.idle.notify_waiters();
    }
}

async fn run<T, F>(permit: OwnedSemaphorePermit, active: Active, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    // A cancelled caller cannot stop spawn_blocking. Capacity must remain
    // owned by that closure until the actual work, including fsync, ends. The
    // aggregate active charge follows exactly the same lifetime.
    let lease = crate::admission::current_lease();
    // Existing verification admission bounds both the owned task and its
    // blocking driver. Permits/Active/Lease stay with the ACTUAL work, including
    // signatures/fsync, even if the async request future is cancelled.
    let executor = cec_ledger::history_work::Executor::new(1).map_err(|_| Code::SafetyHalt)?;
    let mut pending = executor
        .start(move || {
            let _lease = lease;
            let _permit = permit;
            let _active = active;
            f()
        })
        .map_err(|_| Code::SafetyHalt)?;
    struct CancelOnDrop(Option<cec_ledger::history_work::Cancellation>);
    impl Drop for CancelOnDrop {
        fn drop(&mut self) {
            if let Some(cancel) = self.0.take() {
                cancel.cancel();
            }
        }
    }
    let mut cancellation = CancelOnDrop(Some(pending.cancellation()));
    let result = tokio::task::spawn_blocking(move || {
        loop {
            match pending.poll() {
                cec_ledger::history_work::Poll::Pending => {
                    pending.wait_for_progress(Duration::from_millis(20))
                }
                cec_ledger::history_work::Poll::Ready(value) => break value,
                cec_ledger::history_work::Poll::CancelledBeforeEffects => break Err(Code::Busy),
                cec_ledger::history_work::Poll::Failed => break Err(Code::SafetyHalt),
            }
        }
    })
    .await
    .map_err(|_| Code::SafetyHalt)?;
    cancellation.0 = None;
    result
}

pub(crate) async fn try_run<T, F>(workers: Arc<Semaphore>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let stats = stats(&workers)?;
    let permit = workers.try_acquire_owned().map_err(|_| {
        stats.refused();
        Code::Busy
    })?;
    let active = Active::new(stats)?;
    run(permit, active, f).await
}

pub(crate) async fn wait_and_run<T, F>(
    workers: Arc<Semaphore>,
    deadline: Duration,
    f: F,
) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let stats = stats(&workers)?;
    let permit = tokio::time::timeout(deadline, workers.acquire_owned())
        .await
        .map_err(|_| {
            stats.refused();
            Code::Busy
        })?
        .map_err(|_| Code::SafetyHalt)?;
    let active = Active::new(stats)?;
    run(permit, active, f).await
}

/// Closing rejects every new proof/writer closure. Cancelled async callers do
/// not count as drained until their real blocking closures release Active.
pub(crate) fn close(workers: &Arc<Semaphore>) -> Result<()> {
    let _ = stats(workers)?;
    workers.close();
    Ok(())
}
pub(crate) async fn close_and_drain(workers: &Arc<Semaphore>) -> Result<()> {
    let value = stats(workers)?;
    workers.close();
    loop {
        let notified = value.idle.notified();
        tokio::pin!(notified);
        notified.as_mut().enable();
        if value.active.load(Ordering::Acquire) == 0 {
            return Ok(());
        }
        notified.await;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

    #[tokio::test]
    async fn cancelled_pending_history_keeps_admission_and_refuses_durable_effect() {
        let workers = Arc::new(Semaphore::new(1));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        let effects = Arc::new(AtomicBool::new(false));
        let effect = effects.clone();
        let owned = workers.clone();
        let request = tokio::spawn(async move {
            try_run(owned, move || {
                cec_ledger::history_work::checkpoint().map_err(|_| Code::Busy)?;
                let _ = started.send(());
                blocked
                    .recv_timeout(Duration::from_secs(3))
                    .map_err(|_| Code::StorageFailure)?;
                // Ignore the interrupted history result deliberately: the
                // final owner fence must independently refuse effects.
                assert!(cec_ledger::history_work::checkpoint().is_err());
                if cec_ledger::history_work::before_effect().is_ok() {
                    effect.store(true, Ordering::Release);
                }
                Ok(())
            })
            .await
        });
        observed.await.unwrap();
        request.abort();
        assert!(request.await.unwrap_err().is_cancelled());
        assert_eq!(workers.available_permits(), 0);
        assert_eq!(snapshot(&workers).unwrap().active, 1);
        assert_eq!(try_run(workers.clone(), || Ok(())).await, Err(Code::Busy));
        release.send(()).unwrap();
        tokio::time::timeout(Duration::from_secs(3), close_and_drain(&workers))
            .await
            .unwrap()
            .unwrap();
        assert!(!effects.load(Ordering::Acquire));
        assert_eq!(snapshot(&workers).unwrap().active, 0);
    }

    #[tokio::test]
    async fn quorum_cancellation_keeps_capacity_until_worker_finishes_then_retention_runs() {
        let workers = Arc::new(Semaphore::new(1));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        let first_workers = workers.clone();
        let phase = tokio::spawn(async move {
            try_run(first_workers, move || {
                let _ = started.send(());
                blocked
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| Code::StorageFailure)?;
                Ok(())
            })
            .await
        });
        observed.await.unwrap();
        // A remote quorum cancels its remaining local vote future while the
        // local durable write is still running on the single worker.
        phase.abort();
        assert!(phase.await.unwrap_err().is_cancelled());
        assert_eq!(workers.available_permits(), 0);
        assert_eq!(snapshot(&workers).unwrap().active, 1);
        assert_eq!(try_run(workers.clone(), || Ok(())).await, Err(Code::Busy));
        assert_eq!(snapshot(&workers).unwrap().admission_refused, 1);
        let retained = Arc::new(AtomicBool::new(false));
        let flag = retained.clone();
        let next_workers = workers.clone();
        let retention = tokio::spawn(async move {
            wait_and_run(next_workers, Duration::from_secs(2), move || {
                flag.store(true, Ordering::Release);
                Ok(())
            })
            .await
        });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!retention.is_finished());
        assert!(!retained.load(Ordering::Acquire));
        assert_eq!(workers.available_permits(), 0);
        release.send(()).unwrap();
        assert_eq!(retention.await.unwrap(), Ok(()));
        assert!(retained.load(Ordering::Acquire));
        assert_eq!(workers.available_permits(), 1);
        assert_eq!(
            snapshot(&workers).unwrap(),
            PoolSnapshot {
                active: 0,
                active_peak: 1,
                available: 1,
                limit: 1,
                admission_refused: 1,
            }
        );
    }

    #[tokio::test]
    async fn drain_waits_for_cancelled_callers_actual_blocking_closure() {
        let workers = Arc::new(Semaphore::new(1));
        let (started, observed) = tokio::sync::oneshot::channel();
        let (release, blocked) = std::sync::mpsc::sync_channel(1);
        let owned = workers.clone();
        let waiter = tokio::spawn(async move {
            try_run(owned, move || {
                let _ = started.send(());
                blocked
                    .recv_timeout(Duration::from_secs(5))
                    .map_err(|_| Code::StorageFailure)?;
                Ok(())
            })
            .await
        });
        observed.await.unwrap();
        waiter.abort();
        let _ = waiter.await;
        let owned = workers.clone();
        let drain = tokio::spawn(async move { close_and_drain(&owned).await });
        tokio::time::sleep(Duration::from_millis(10)).await;
        assert!(!drain.is_finished());
        assert_eq!(snapshot(&workers).unwrap().active, 1);
        assert!(try_run(workers.clone(), || Ok(())).await.is_err());
        release.send(()).unwrap();
        assert_eq!(drain.await.unwrap(), Ok(()));
        assert_eq!(snapshot(&workers).unwrap().active, 0);
    }

    #[tokio::test]
    async fn admission_timeout_never_runs_or_releases_another_workers_permit() {
        let workers = Arc::new(Semaphore::new(1));
        register(&workers, 1).unwrap();
        let held = workers.clone().acquire_owned().await.unwrap();
        let result = wait_and_run(workers.clone(), Duration::from_millis(5), || {
            panic!("work must not run without admission")
        })
        .await;
        assert_eq!(result, Err::<(), _>(Code::Busy));
        assert_eq!(workers.available_permits(), 0);
        assert_eq!(snapshot(&workers).unwrap().admission_refused, 1);
        drop(held);
        assert_eq!(workers.available_permits(), 1);
    }

    #[tokio::test]
    async fn error_and_panic_release_the_exact_active_charge() {
        let workers = Arc::new(Semaphore::new(1));
        assert_eq!(
            try_run(workers.clone(), || Err::<(), _>(Code::InvalidProof)).await,
            Err(Code::InvalidProof)
        );
        assert_eq!(snapshot(&workers).unwrap().active, 0);
        assert_eq!(snapshot(&workers).unwrap().available, 1);
        assert_eq!(
            try_run(workers.clone(), || -> Result<()> { panic!("test panic") }).await,
            Err(Code::SafetyHalt)
        );
        assert_eq!(snapshot(&workers).unwrap().active, 0);
        assert_eq!(snapshot(&workers).unwrap().active_peak, 1);
        assert_eq!(snapshot(&workers).unwrap().available, 1);
    }
}
