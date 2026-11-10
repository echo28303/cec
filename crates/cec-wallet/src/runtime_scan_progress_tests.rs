//! Scheduler behavior only; no wallet, cryptography, or throughput claim.
use super::*;
use crate::runtime_ipc::{ActorMessage, ResponseStatus};
use std::sync::mpsc;
use std::time::{Instant, SystemTime, UNIX_EPOCH};

struct Steps {
    remaining: usize,
    signal: bool,
    suppress: bool,
    completed: Arc<AtomicU64>,
    cancelled: Arc<AtomicBool>,
    fail: bool,
}
impl Backend for Steps {
    type ProofJob = ();
    type NetworkJob = ();
    type ProofResult = ();
    type NetworkResult = ();
    fn execute(&mut self, _: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        Ok(RuntimeResponse::new(ResponseStatus::Observed))
    }
    fn select_work(&mut self, _: Pool) -> Result<Option<WorkJob<(), ()>>, ActorError> {
        if self.fail {
            return Err(ActorError::Backend);
        }
        if self.remaining > 0 {
            self.remaining -= 1;
            self.signal = true;
            self.completed.fetch_add(1, Ordering::Release);
        }
        Ok(None)
    }
    fn take_background_progress(&mut self) -> bool {
        let progress = std::mem::take(&mut self.signal);
        progress && !self.suppress
    }
    fn prove(_: ()) -> Result<(), WorkerError> {
        Ok(())
    }
    fn network(_: ()) -> Result<(), WorkerError> {
        Ok(())
    }
    fn apply_result(&mut self, _: JobTicket, _: WorkerResult<(), ()>) -> Result<Apply, ActorError> {
        Ok(Apply::DeferredRetained)
    }
    fn defer(&mut self, _: JobTicket, _: DeferReason) -> Result<(), ActorError> {
        Ok(())
    }
    fn cancel_all_durable(&mut self, _: DeferReason) -> Result<(), ActorError> {
        self.cancelled.store(true, Ordering::Release);
        Ok(())
    }
}
fn steps(n: usize, suppress: bool, fail: bool) -> Steps {
    Steps {
        remaining: n,
        signal: false,
        suppress,
        completed: Arc::new(AtomicU64::new(0)),
        cancelled: Arc::new(AtomicBool::new(false)),
        fail,
    }
}
fn socket() -> std::path::PathBuf {
    use std::os::unix::fs::DirBuilderExt;
    let nonce = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap()
        .as_nanos();
    let d = std::env::temp_dir().join(format!("cec-scan-progress-{}-{nonce}", std::process::id()));
    std::fs::DirBuilder::new().mode(0o700).create(&d).unwrap();
    d.join("actor.sock")
}
#[test]
fn background_signal_is_consumed_once_and_empty_work_does_not_spin() {
    let mut b = steps(1, false, false);
    assert!(!b.take_background_progress());
    assert!(b.select_work(Pool::Proof).unwrap().is_none());
    assert!(b.take_background_progress());
    assert!(!b.take_background_progress());
    assert!(b.select_work(Pool::Network).unwrap().is_none());
    assert!(!b.take_background_progress());
}
#[test]
fn actual_actor_counts_progress_and_returns_to_idle_with_command_fairness() {
    for suppress in [true, false] {
        let b = steps(24, suppress, false);
        let done = b.completed.clone();
        let cancelled = b.cancelled.clone();
        let actor = RuntimeActor::start(&socket(), b).unwrap();
        let (tx, rx) = mpsc::sync_channel(1);
        actor
            .channels()
            .control
            .send(ActorMessage {
                command: TypedRuntimeCommand::Status,
                authorization: None,
                reply: tx,
            })
            .unwrap();
        assert!(
            rx.recv_timeout(Duration::from_secs(5)).unwrap().status == ResponseStatus::Observed
        );
        let end = Instant::now() + Duration::from_secs(5);
        while done.load(Ordering::Acquire) != 24 {
            assert!(Instant::now() < end);
            thread::yield_now();
        }
        thread::sleep(POLL * 3);
        let r = actor.shutdown().unwrap();
        assert!(r.result.is_ok());
        assert!(cancelled.load(Ordering::Acquire));
        assert_eq!(
            r.stats.background_progress_turns,
            if suppress { 0 } else { 24 }
        );
        assert!(r.stats.idle_sleep_turns >= if suppress { 23 } else { 1 });
        assert_eq!(r.stats.control_commands, 1);
        assert_eq!(
            r.stats.network_jobs_dispatched + r.stats.proof_jobs_dispatched,
            0
        );
    }
}
#[test]
fn selection_error_still_cancels_and_never_reports_background_success() {
    let b = steps(1, false, true);
    let cancelled = b.cancelled.clone();
    let r = RuntimeActor::start(&socket(), b).unwrap().join().unwrap();
    assert!(matches!(r.result, Err(ActorError::Backend)));
    assert!(cancelled.load(Ordering::Acquire));
    assert_eq!(r.stats.background_progress_turns, 0);
}

// An existing backend that does not implement the new optional method retains
// the former idle behavior even if its own internal work has a signal.
struct DefaultBackend(Steps);
impl Backend for DefaultBackend {
    type ProofJob = ();
    type NetworkJob = ();
    type ProofResult = ();
    type NetworkResult = ();
    fn execute(&mut self, r: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        self.0.execute(r)
    }
    fn select_work(&mut self, p: Pool) -> Result<Option<WorkJob<(), ()>>, ActorError> {
        self.0.select_work(p)
    }
    fn prove(j: ()) -> Result<(), WorkerError> {
        Steps::prove(j)
    }
    fn network(j: ()) -> Result<(), WorkerError> {
        Steps::network(j)
    }
    fn apply_result(&mut self, t: JobTicket, r: WorkerResult<(), ()>) -> Result<Apply, ActorError> {
        self.0.apply_result(t, r)
    }
    fn defer(&mut self, t: JobTicket, r: DeferReason) -> Result<(), ActorError> {
        self.0.defer(t, r)
    }
    fn cancel_all_durable(&mut self, r: DeferReason) -> Result<(), ActorError> {
        self.0.cancel_all_durable(r)
    }
}
#[test]
fn unchanged_backend_default_is_false_and_cancellation_preserves_idle_contract() {
    let mut b = DefaultBackend(steps(1, false, false));
    assert!(b.select_work(Pool::Proof).unwrap().is_none());
    assert!(!b.take_background_progress());
    let cancelled = b.0.cancelled.clone();
    b.cancel_all_durable(DeferReason::Stopping).unwrap();
    assert!(cancelled.load(Ordering::Acquire));
    assert!(!b.take_background_progress());
}
