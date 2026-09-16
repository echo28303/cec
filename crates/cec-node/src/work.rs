//! Proof/durable work admission. External requests fail fast; the bounded
//! collector set may wait for work already admitted by an earlier phase.
use cec_api::{Code, Result};
use std::{sync::Arc, time::Duration};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};

async fn run<T, F>(permit: OwnedSemaphorePermit, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    // A cancelled caller cannot stop spawn_blocking. Capacity must remain
    // owned by that closure until the actual work, including fsync, ends.
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        f()
    })
    .await
    .map_err(|_| Code::SafetyHalt)?
}

pub(crate) async fn try_run<T, F>(workers: Arc<Semaphore>, f: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let permit = workers.try_acquire_owned().map_err(|_| Code::Busy)?;
    run(permit, f).await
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
    let permit = tokio::time::timeout(deadline, workers.acquire_owned())
        .await
        .map_err(|_| Code::Busy)?
        .map_err(|_| Code::SafetyHalt)?;
    run(permit, f).await
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicBool, Ordering};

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
        assert_eq!(try_run(workers.clone(), || Ok(())).await, Err(Code::Busy));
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
    }

    #[tokio::test]
    async fn admission_timeout_never_runs_or_releases_another_workers_permit() {
        let workers = Arc::new(Semaphore::new(1));
        let held = workers.clone().acquire_owned().await.unwrap();
        let result = wait_and_run(workers.clone(), Duration::from_millis(5), || {
            panic!("work must not run without admission")
        })
        .await;
        assert_eq!(result, Err::<(), _>(Code::Busy));
        assert_eq!(workers.available_permits(), 0);
        drop(held);
        assert_eq!(workers.available_permits(), 1);
    }
}
