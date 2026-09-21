//! Scheduling oracles for the actual admission gate. These ordinary closures
//! deliberately do not stand in for native proof or monetary validation.
use super::*;
use std::{
    sync::{Arc, mpsc},
    thread,
    time::{Duration, Instant},
};

const DEADLINE: Duration = Duration::from_secs(5);

struct Job {
    finish: mpsc::Sender<Result<(), &'static str>>,
    started: mpsc::Receiver<()>,
    handle: thread::JoinHandle<Result<(), &'static str>>,
}

impl Job {
    fn spawn(gate: &Arc<VerificationGate>) -> Self {
        let gate = Arc::clone(gate);
        let (finish, command) = mpsc::channel();
        let (notify, started) = mpsc::channel();
        let handle = thread::spawn(move || {
            let _permit = gate.acquire().expect("ordinary job admission");
            notify.send(()).expect("observe admitted job");
            // Sender disconnect represents cancellation after admission. A
            // finite timeout also ensures failed assertions release workers.
            command.recv_timeout(DEADLINE).unwrap_or(Err("cancelled"))
        });
        Self {
            finish,
            started,
            handle,
        }
    }

    fn assert_started(&self) {
        self.started
            .recv_timeout(DEADLINE)
            .expect("job starts after a worker is available");
    }

    fn complete(self) {
        self.finish.send(Ok(())).unwrap();
        assert_eq!(self.handle.join().unwrap(), Ok(()));
    }
}

fn gate(workers: usize, queued: usize) -> Arc<VerificationGate> {
    Arc::new(
        VerificationGate::new(WriterResourceLimits {
            proof_workers: workers,
            queued_verifications: queued,
            ..WriterResourceLimits::default()
        })
        .unwrap(),
    )
}

fn await_counts(gate: &VerificationGate, expected: (usize, usize)) {
    let deadline = Instant::now() + DEADLINE;
    loop {
        let observed = gate.stats().unwrap();
        assert!(observed.0 <= gate.limits.proof_workers);
        assert!(observed.1 <= gate.limits.queued_verifications);
        if observed == expected {
            return;
        }
        assert!(
            Instant::now() < deadline,
            "expected worker/queue occupancy {expected:?}, observed {observed:?}"
        );
        thread::yield_now();
    }
}

#[test]
fn verification_gate_bounds_workers_and_queue_then_drains() {
    let gate = gate(2, 2);
    let first = Job::spawn(&gate);
    let second = Job::spawn(&gate);
    first.assert_started();
    second.assert_started();
    await_counts(&gate, (2, 0));

    let third = Job::spawn(&gate);
    let fourth = Job::spawn(&gate);
    await_counts(&gate, (2, 2));
    for job in [&third, &fourth] {
        assert_eq!(job.started.try_recv(), Err(mpsc::TryRecvError::Empty));
    }
    assert!(matches!(gate.acquire(), Err(StoreError::Busy)));
    assert_eq!(gate.stats().unwrap(), (2, 2));

    // Finish the second submitted job first. No FIFO ordering is assumed.
    second.complete();
    await_counts(&gate, (2, 1));
    let deadline = Instant::now() + DEADLINE;
    let (promoted, waiting) = loop {
        if third.started.try_recv().is_ok() {
            break (third, fourth);
        }
        if fourth.started.try_recv().is_ok() {
            break (fourth, third);
        }
        assert!(Instant::now() < deadline, "one queued job must start");
        thread::yield_now();
    };
    assert_eq!(waiting.started.try_recv(), Err(mpsc::TryRecvError::Empty));

    // The freed queue slot can accept another job while both workers remain
    // occupied; rejecting overflow must not consume a worker or queue slot.
    let fifth = Job::spawn(&gate);
    await_counts(&gate, (2, 2));
    assert!(matches!(gate.acquire(), Err(StoreError::Busy)));
    first.complete();
    promoted.complete();
    waiting.assert_started();
    fifth.assert_started();
    await_counts(&gate, (2, 0));
    waiting.complete();
    fifth.complete();
    assert_eq!(gate.stats().unwrap(), (0, 0));

    let retry = Job::spawn(&gate);
    retry.assert_started();
    await_counts(&gate, (1, 0));
    retry.complete();
    assert_eq!(gate.stats().unwrap(), (0, 0));
}

#[test]
fn verification_gate_zero_queue_returns_busy_and_recovers() {
    let gate = gate(1, 0);
    let job = Job::spawn(&gate);
    job.assert_started();
    assert_eq!(gate.stats().unwrap(), (1, 0));
    assert!(matches!(gate.acquire(), Err(StoreError::Busy)));
    assert_eq!(gate.stats().unwrap(), (1, 0));
    job.complete();
    assert_eq!(gate.stats().unwrap(), (0, 0));
    let retry = Job::spawn(&gate);
    retry.assert_started();
    retry.complete();
    assert_eq!(gate.stats().unwrap(), (0, 0));
}

#[test]
fn verification_gate_releases_on_ordinary_error_and_admitted_cancellation() {
    let gate = gate(1, 1);
    let failed = Job::spawn(&gate);
    failed.assert_started();
    let cancelled = Job::spawn(&gate);
    await_counts(&gate, (1, 1));
    failed.finish.send(Err("ordinary job error")).unwrap();
    assert_eq!(failed.handle.join().unwrap(), Err("ordinary job error"));
    cancelled.assert_started();
    await_counts(&gate, (1, 0));

    let retry = Job::spawn(&gate);
    await_counts(&gate, (1, 1));
    drop(cancelled.finish);
    assert_eq!(cancelled.handle.join().unwrap(), Err("cancelled"));
    retry.assert_started();
    await_counts(&gate, (1, 0));
    retry.complete();
    assert_eq!(gate.stats().unwrap(), (0, 0));
}
