//! Serialized persistent-wallet actor foundation. This module grants no signing,
//! spending, or replay authority. Its crate-private backend owns the real wallet
//! lease, persisted scheduling cursor/backoff and selected public verification.
//! Workers receive opaque bounded jobs, never the backend or a writable wallet.
use crate::runtime_ipc::{
    self, ActorMessage, CONTROL_CAPACITY, EMERGENCY_CAPACITY, NORMAL_CAPACITY, ResponseCode,
    ResponseStatus, RuntimeChannels, RuntimeRequest, RuntimeResponse, TypedRuntimeCommand,
    UnixServer,
};
use std::{
    panic::{AssertUnwindSafe, catch_unwind},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering},
        mpsc::{self, Receiver, SyncSender, TryRecvError, TrySendError},
    },
    thread::{self, JoinHandle},
    time::Duration,
};

const POOL_THREADS: usize = 2;
const WORK_QUEUE: usize = 2;
const COMPLETION_CAPACITY: usize = 16;
const PER_POOL_OUTSTANDING: usize = POOL_THREADS + WORK_QUEUE;
const POLL: Duration = Duration::from_millis(5);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActorError {
    Ipc,
    Thread,
    Backend,
    Worker,
    Panic,
    Counter,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Pool {
    Proof,
    Network,
}
/// A ticket is correlation DATA; it cannot authorize a payment, root or proof.
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct JobTicket {
    pub id: [u8; 32],
    pub generation: u64,
}
pub(crate) enum WorkJob<P, N> {
    Proof { ticket: JobTicket, job: P },
    Network { ticket: JobTicket, job: N },
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum WorkerError {
    Failed,
    Panicked,
}
pub(crate) enum WorkerResult<P, N> {
    Proof(std::result::Result<P, WorkerError>),
    Network(std::result::Result<N, WorkerError>),
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum Apply {
    Applied,
    StaleRetained,
    DeferredRetained,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum DeferReason {
    QueueFull,
    PoolMismatch,
    Paused,
    Stopping,
    WorkerFailure,
}
/// Only the production WalletV2 binding in this crate may implement authority.
/// Every method receiving `&mut self` runs on the actor thread. Worker functions
/// are static and see no backend. Selected jobs must have durable intent first;
/// network jobs may contain only exact previously selected durable outbox bytes.
/// `select_work` must use bounded indexed pages, a durably fair cursor/backoff,
/// disabled-policy/budget checks and finite jobs. No full historical scan here.
/// `apply_result` MUST recheck context/generation/ownership and commit durably;
/// stale/error results MUST retain intent, reservations and output/fee counters.
/// Cancellation defers durable work; it never releases a monetary lock.
/// execute must only perform bounded durable intent/queries, never proving or
/// network waits. Backend operations and native jobs must terminate in finite time.
/// Persisted pause/policy must also gate select_work after every process restart.
/// Rust proof threads cannot be forcibly killed by this actor. Panic payloads
/// must be secret-safe under the caller's existing process panic-hook policy.
pub(crate) trait Backend: Send + 'static {
    #[cfg(test)]
    fn before_actor_turn(&mut self) -> std::result::Result<(), ActorError> {
        Ok(())
    }
    #[cfg(test)]
    fn proof_delivery_observer(_job: &Self::ProofJob) -> Option<Arc<AtomicBool>> {
        None
    }
    type ProofJob: Send + 'static;
    type NetworkJob: Send + 'static;
    type ProofResult: Send + 'static;
    type NetworkResult: Send + 'static;
    fn execute(
        &mut self,
        request: RuntimeRequest,
    ) -> std::result::Result<RuntimeResponse, ActorError>;
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError>;
    /// Consume completed bounded background work since the preceding actor turn.
    /// No job was dispatched, but that turn must not be treated as idle.
    fn take_background_progress(&mut self) -> bool {
        false
    }
    fn prove(job: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError>;
    fn network(job: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError>;
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError>;
    fn defer(
        &mut self,
        ticket: JobTicket,
        reason: DeferReason,
    ) -> std::result::Result<(), ActorError>;
    fn cancel_all_durable(&mut self, reason: DeferReason) -> std::result::Result<(), ActorError>;
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(crate) struct ActorStats {
    pub background_progress_turns: u64,
    pub idle_sleep_turns: u64,
    pub normal_commands: u64,
    pub control_commands: u64,
    pub emergency_commands: u64,
    pub proof_jobs_dispatched: u64,
    pub network_jobs_dispatched: u64,
    pub completions: u64,
    pub results_applied: u64,
    pub stale_results_retained: u64,
    pub deferred_results_retained: u64,
    pub worker_failures: u64,
    pub queue_deferrals: u64,
    pub completion_delivery_failures: u64,
    pub proof_jobs_started: u64,
    pub network_jobs_started: u64,
    pub proof_max_concurrency: usize,
    pub network_max_concurrency: usize,
    pub max_outstanding_proof: usize,
    pub max_outstanding_network: usize,
}
pub(crate) struct ActorReport {
    pub stats: ActorStats,
    pub result: std::result::Result<(), ActorError>,
}
#[derive(Default)]
struct PoolStats {
    active: AtomicUsize,
    maximum: AtomicUsize,
    started: AtomicU64,
}
fn increment(counter: &mut u64) -> std::result::Result<(), ActorError> {
    *counter = counter.checked_add(1).ok_or(ActorError::Counter)?;
    Ok(())
}
fn atomic_increment(counter: &AtomicU64) {
    let _ = counter.fetch_update(Ordering::AcqRel, Ordering::Acquire, |n| n.checked_add(1));
}
struct Active<'a>(&'a PoolStats);
impl Drop for Active<'_> {
    fn drop(&mut self) {
        self.0.active.fetch_sub(1, Ordering::AcqRel);
    }
}
fn enter(stats: &PoolStats) -> Active<'_> {
    atomic_increment(&stats.started);
    let n = stats.active.fetch_add(1, Ordering::AcqRel) + 1;
    stats.maximum.fetch_max(n, Ordering::AcqRel);
    Active(stats)
}
struct Job<J> {
    ticket: JobTicket,
    payload: J,
}
struct Completion<P, N> {
    ticket: JobTicket,
    pool: Pool,
    result: WorkerResult<P, N>,
}
struct Workers<B: Backend> {
    proof: Option<SyncSender<Job<B::ProofJob>>>,
    network: Option<SyncSender<Job<B::NetworkJob>>>,
    threads: Vec<JoinHandle<()>>,
    stopping: Arc<AtomicBool>,
    proof_stats: Arc<PoolStats>,
    network_stats: Arc<PoolStats>,
    delivery_failures: Arc<AtomicU64>,
}
impl<B: Backend> Workers<B> {
    fn spawn(
        completed: SyncSender<Completion<B::ProofResult, B::NetworkResult>>,
        stopping: Arc<AtomicBool>,
        #[cfg(test)] probe: Option<Arc<ShutdownProbe>>,
    ) -> std::result::Result<Self, ActorError> {
        let (proof, proof_rx) = mpsc::sync_channel(WORK_QUEUE);
        let (network, network_rx) = mpsc::sync_channel(WORK_QUEUE);
        let mut workers = Self {
            proof: Some(proof),
            network: Some(network),
            threads: Vec::with_capacity(4),
            stopping,
            proof_stats: Arc::new(PoolStats::default()),
            network_stats: Arc::new(PoolStats::default()),
            delivery_failures: Arc::new(AtomicU64::new(0)),
        };
        let proof_rx = Arc::new(Mutex::new(proof_rx));
        let network_rx = Arc::new(Mutex::new(network_rx));
        for _ in 0..POOL_THREADS {
            let rx = proof_rx.clone();
            let stop = workers.stopping.clone();
            let tx = completed.clone();
            let stats = workers.proof_stats.clone();
            let delivery = workers.delivery_failures.clone();
            #[cfg(test)]
            let test_probe = probe.clone();
            let thread = thread::Builder::new()
                .name("cec-runtime-proof".into())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        #[cfg(test)]
                        if test_probe
                            .as_ref()
                            .is_some_and(|p| p.idle_panic.load(Ordering::Acquire))
                        {
                            panic!("ACTOR_SHUTDOWN_FIXTURE_UNCAUGHT_WORKER_PANIC");
                        }
                        let job = match rx.lock() {
                            Ok(rx) => rx.recv_timeout(POLL),
                            Err(_) => break,
                        };
                        let job: Job<B::ProofJob> = match job {
                            Ok(job) => job,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        };
                        // A job dequeued during shutdown stays durably reserved and
                        // is recovered by cancel_all; do not start new proof work.
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let guard = enter(&stats);
                        #[cfg(test)]
                        let delivered = B::proof_delivery_observer(&job.payload);
                        let result = catch_unwind(AssertUnwindSafe(|| B::prove(job.payload)))
                            .unwrap_or(Err(WorkerError::Panicked));
                        drop(guard);
                        #[cfg(test)]
                        if let Some(probe) = &test_probe {
                            if probe.fault == ShutdownFault::AfterJobPanic {
                                panic!("ACTOR_SHUTDOWN_FIXTURE_UNCAUGHT_WORKER_PANIC");
                            }
                            if probe.fault == ShutdownFault::DeliveryLoss {
                                // Fill the real reserved queue while its consumer
                                // is deterministically held. Actual try_send below
                                // then records a real delivery failure.
                                for _ in 0..COMPLETION_CAPACITY {
                                    tx.try_send(Completion {
                                        ticket: job.ticket,
                                        pool: Pool::Proof,
                                        result: WorkerResult::Proof(Err(WorkerError::Failed)),
                                    })
                                    .unwrap_or_else(|_| {
                                        panic!("ACTOR_SHUTDOWN_FIXTURE_QUEUE_FILL")
                                    });
                                }
                            }
                        }
                        if tx
                            .try_send(Completion {
                                ticket: job.ticket,
                                pool: Pool::Proof,
                                result: WorkerResult::Proof(result),
                            })
                            .is_err()
                        {
                            atomic_increment(&delivery);
                            stop.store(true, Ordering::Release);
                            break;
                        }
                        #[cfg(test)]
                        if let Some(delivered) = delivered {
                            delivered.store(true, Ordering::Release);
                        }
                    }
                })
                .map_err(|_| ActorError::Thread)?;
            workers.threads.push(thread);
            let rx = network_rx.clone();
            let stop = workers.stopping.clone();
            let tx = completed.clone();
            let stats = workers.network_stats.clone();
            let delivery = workers.delivery_failures.clone();
            #[cfg(test)]
            let test_probe = probe.clone();
            let thread = thread::Builder::new()
                .name("cec-runtime-network".into())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        #[cfg(test)]
                        if test_probe
                            .as_ref()
                            .is_some_and(|p| p.idle_panic.load(Ordering::Acquire))
                        {
                            panic!("ACTOR_SHUTDOWN_FIXTURE_UNCAUGHT_WORKER_PANIC");
                        }
                        let job = match rx.lock() {
                            Ok(rx) => rx.recv_timeout(POLL),
                            Err(_) => break,
                        };
                        let job: Job<B::NetworkJob> = match job {
                            Ok(job) => job,
                            Err(mpsc::RecvTimeoutError::Timeout) => continue,
                            Err(mpsc::RecvTimeoutError::Disconnected) => break,
                        };
                        if stop.load(Ordering::Acquire) {
                            break;
                        }
                        let guard = enter(&stats);
                        let result = catch_unwind(AssertUnwindSafe(|| B::network(job.payload)))
                            .unwrap_or(Err(WorkerError::Panicked));
                        drop(guard);
                        #[cfg(test)]
                        if let Some(probe) = &test_probe {
                            if probe.fault == ShutdownFault::AfterJobPanic {
                                panic!("ACTOR_SHUTDOWN_FIXTURE_UNCAUGHT_WORKER_PANIC");
                            }
                            if probe.fault == ShutdownFault::DeliveryLoss {
                                // Fill the real reserved queue while its consumer
                                // is deterministically held. Actual try_send below
                                // then records a real delivery failure.
                                for _ in 0..COMPLETION_CAPACITY {
                                    tx.try_send(Completion {
                                        ticket: job.ticket,
                                        pool: Pool::Network,
                                        result: WorkerResult::Network(Err(WorkerError::Failed)),
                                    })
                                    .unwrap_or_else(|_| {
                                        panic!("ACTOR_SHUTDOWN_FIXTURE_QUEUE_FILL")
                                    });
                                }
                            }
                        }
                        if tx
                            .try_send(Completion {
                                ticket: job.ticket,
                                pool: Pool::Network,
                                result: WorkerResult::Network(result),
                            })
                            .is_err()
                        {
                            atomic_increment(&delivery);
                            stop.store(true, Ordering::Release);
                            break;
                        }
                    }
                })
                .map_err(|_| ActorError::Thread)?;
            workers.threads.push(thread);
        }
        Ok(workers)
    }
    fn stop_join(&mut self) -> std::result::Result<(), ActorError> {
        self.stopping.store(true, Ordering::Release);
        self.proof.take();
        self.network.take();
        let mut result = Ok(());
        for thread in self.threads.drain(..) {
            if thread.join().is_err() {
                result = Err(ActorError::Panic);
            }
        }
        result
    }
    fn stats(&self, out: &mut ActorStats) {
        out.proof_jobs_started = self.proof_stats.started.load(Ordering::Acquire);
        out.network_jobs_started = self.network_stats.started.load(Ordering::Acquire);
        out.proof_max_concurrency = self.proof_stats.maximum.load(Ordering::Acquire);
        out.network_max_concurrency = self.network_stats.maximum.load(Ordering::Acquire);
        out.completion_delivery_failures = self.delivery_failures.load(Ordering::Acquire);
    }
}
impl<B: Backend> Drop for Workers<B> {
    fn drop(&mut self) {
        let _ = self.stop_join();
    }
}

struct StartupBackend<B: Backend>(Option<B>);
impl<B: Backend> Drop for StartupBackend<B> {
    fn drop(&mut self) {
        if let Some(backend) = self.0.as_mut() {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                backend.cancel_all_durable(DeferReason::Stopping)
            }));
        }
    }
}

/// Crate-private owner; no public API can attach an arbitrary authority backend.
/// Drop requests orderly durable cancellation and joins all owned threads. A
/// caller that needs the final fixed result and counters uses shutdown/join.
pub(crate) struct RuntimeActor {
    channels: RuntimeChannels,
    stopping: Arc<AtomicBool>,
    thread: Option<JoinHandle<ActorReport>>,
}
impl RuntimeActor {
    pub(crate) fn start<B: Backend>(
        path: &Path,
        backend: B,
    ) -> std::result::Result<Self, ActorError> {
        Self::start_inner(
            path,
            backend,
            #[cfg(test)]
            None,
        )
    }
    fn start_inner<B: Backend>(
        path: &Path,
        backend: B,
        #[cfg(test)] probe: Option<Arc<ShutdownProbe>>,
    ) -> std::result::Result<Self, ActorError> {
        // On bind/spawn failure the still-owned backend durably defers work.
        let mut backend = StartupBackend(Some(backend));
        let (normal, nrx) = mpsc::sync_channel(NORMAL_CAPACITY);
        let (control, crx) = mpsc::sync_channel(CONTROL_CAPACITY);
        let (emergency, erx) = mpsc::sync_channel(EMERGENCY_CAPACITY);
        let channels = RuntimeChannels {
            normal,
            control,
            emergency,
        };
        let server = UnixServer::bind(path, channels.clone()).map_err(|_| ActorError::Ipc)?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        let thread = thread::Builder::new()
            .name("cec-wallet-actor".into())
            .spawn(move || {
                run(
                    backend.0.take().expect("OWNED_BACKEND"),
                    server,
                    nrx,
                    crx,
                    erx,
                    stop,
                    #[cfg(test)]
                    probe,
                )
            })
            .map_err(|_| ActorError::Thread)?;
        Ok(Self {
            channels,
            stopping,
            thread: Some(thread),
        })
    }
    pub(crate) fn channels(&self) -> RuntimeChannels {
        self.channels.clone()
    }
    pub(crate) fn join(mut self) -> std::result::Result<ActorReport, ActorError> {
        self.thread
            .take()
            .ok_or(ActorError::Thread)?
            .join()
            .map_err(|_| ActorError::Panic)
    }
    pub(crate) fn shutdown(mut self) -> std::result::Result<ActorReport, ActorError> {
        self.stopping.store(true, Ordering::Release);
        self.thread
            .take()
            .ok_or(ActorError::Thread)?
            .join()
            .map_err(|_| ActorError::Panic)
    }
}
impl Drop for RuntimeActor {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
fn safe_execute<B: Backend>(
    backend: &mut B,
    command: TypedRuntimeCommand,
) -> std::result::Result<RuntimeResponse, ActorError> {
    let request = RuntimeRequest {
        schema: runtime_ipc::SCHEMA.into(),
        command,
    };
    // Actor channels are local plumbing but still cannot bypass typed bounds.
    let raw =
        zeroize::Zeroizing::new(serde_json::to_vec(&request).map_err(|_| ActorError::Backend)?);
    let request = match runtime_ipc::decode_request(&raw) {
        Ok(request) => request,
        Err(_) => return Ok(RuntimeResponse::refused(ResponseCode::InvalidFrame)),
    };
    backend.execute(request)
}
fn reply(message: ActorMessage, response: RuntimeResponse) {
    let _ = message.reply.try_send(response);
}
fn refuse_queue(queue: &Receiver<ActorMessage>) {
    while let Ok(message) = queue.try_recv() {
        reply(
            message,
            RuntimeResponse::refused(ResponseCode::ActorUnavailable),
        );
    }
}
fn run<B: Backend>(
    mut backend: B,
    server: UnixServer,
    normal: Receiver<ActorMessage>,
    control: Receiver<ActorMessage>,
    emergency: Receiver<ActorMessage>,
    stopping: Arc<AtomicBool>,
    #[cfg(test)] probe: Option<Arc<ShutdownProbe>>,
) -> ActorReport {
    let (completed, completion_rx) = mpsc::sync_channel(COMPLETION_CAPACITY);
    let mut stats = ActorStats::default();
    let mut workers = match Workers::<B>::spawn(
        completed,
        stopping.clone(),
        #[cfg(test)]
        probe.clone(),
    ) {
        Ok(w) => w,
        Err(error) => {
            let _ = catch_unwind(AssertUnwindSafe(|| {
                backend.cancel_all_durable(DeferReason::Stopping)
            }));
            refuse_queue(&normal);
            refuse_queue(&control);
            refuse_queue(&emergency);
            drop(server);
            return ActorReport {
                stats,
                result: Err(error),
            };
        }
    };
    let mut paused = false;
    let mut proof_outstanding = 0usize;
    let mut network_outstanding = 0usize;
    let mut turn = Pool::Proof;
    let mut cancellation_done = false;
    let result = catch_unwind(AssertUnwindSafe(
        || -> std::result::Result<(), ActorError> {
            'actor: while !stopping.load(Ordering::Acquire) {
                #[cfg(test)]
                backend.before_actor_turn()?;
                #[cfg(test)]
                if let Some(probe) = &probe {
                    probe.checkpoint(ShutdownWindow::Health, false, &workers)?;
                }
                if workers.threads.iter().any(JoinHandle::is_finished) {
                    if stopping.load(Ordering::Acquire) {
                        break 'actor;
                    }
                    return Err(ActorError::Worker);
                }
                // One per lane and one completion each turn prevents a continuous
                // control stream from starving already completed durable work.
                let mut progressed = false;
                for (queue, lane) in [(&emergency, 2u8), (&control, 1), (&normal, 0)] {
                    if let Ok(message) = queue.try_recv() {
                        progressed = true;
                        match lane {
                            2 => increment(&mut stats.emergency_commands)?,
                            1 => increment(&mut stats.control_commands)?,
                            _ => increment(&mut stats.normal_commands)?,
                        }
                        let command = message.command.clone();
                        let valid_lane = match &command {
                            TypedRuntimeCommand::Stop => lane == 2,
                            TypedRuntimeCommand::Status
                            | TypedRuntimeCommand::Sync
                            | TypedRuntimeCommand::Pause
                            | TypedRuntimeCommand::Resume
                            | TypedRuntimeCommand::Policy { .. } => lane == 1,
                            _ => lane == 0,
                        };
                        if !valid_lane {
                            reply(message, RuntimeResponse::refused(ResponseCode::WrongLane));
                            continue;
                        }
                        if matches!(&command, TypedRuntimeCommand::Stop) {
                            // A stopped acknowledgment is emitted only after the
                            // real backend has durably deferred its pending work.
                            match backend.cancel_all_durable(DeferReason::Stopping) {
                                Ok(()) => {
                                    cancellation_done = true;
                                    reply(message, RuntimeResponse::new(ResponseStatus::Stopped));
                                    stopping.store(true, Ordering::Release);
                                }
                                Err(error) => {
                                    reply(
                                        message,
                                        RuntimeResponse::refused(ResponseCode::RuntimeRefused),
                                    );
                                    return Err(error);
                                }
                            }
                            break;
                        }
                        let pause = matches!(&command, TypedRuntimeCommand::Pause);
                        let resume = matches!(&command, TypedRuntimeCommand::Resume);
                        match safe_execute(&mut backend, command) {
                            Ok(response) => {
                                if matches!(
                                    response.status,
                                    ResponseStatus::Accepted | ResponseStatus::Observed
                                ) {
                                    if pause {
                                        paused = true;
                                    }
                                    if resume {
                                        paused = false;
                                    }
                                }
                                reply(message, response);
                            }
                            Err(error) => {
                                reply(
                                    message,
                                    RuntimeResponse::refused(ResponseCode::RuntimeRefused),
                                );
                                return Err(error);
                            }
                        }
                    }
                }
                if stopping.load(Ordering::Acquire) {
                    break;
                }
                #[cfg(test)]
                if let Some(probe) = &probe {
                    probe.checkpoint(
                        ShutdownWindow::Completion,
                        proof_outstanding + network_outstanding > 0,
                        &workers,
                    )?;
                }
                match completion_rx.try_recv() {
                    Ok(completion) => {
                        progressed = true;
                        match completion.pool {
                            Pool::Proof => {
                                proof_outstanding =
                                    proof_outstanding.checked_sub(1).ok_or(ActorError::Worker)?
                            }
                            Pool::Network => {
                                network_outstanding = network_outstanding
                                    .checked_sub(1)
                                    .ok_or(ActorError::Worker)?
                            }
                        }
                        increment(&mut stats.completions)?;
                        let failed = match &completion.result {
                            WorkerResult::Proof(r) => r.is_err(),
                            WorkerResult::Network(r) => r.is_err(),
                        };
                        if failed {
                            increment(&mut stats.worker_failures)?;
                        }
                        match backend.apply_result(completion.ticket, completion.result)? {
                            Apply::Applied => increment(&mut stats.results_applied)?,
                            Apply::StaleRetained => increment(&mut stats.stale_results_retained)?,
                            Apply::DeferredRetained => {
                                increment(&mut stats.deferred_results_retained)?
                            }
                        }
                    }
                    Err(TryRecvError::Empty) => {}
                    Err(TryRecvError::Disconnected) => {
                        if stopping.load(Ordering::Acquire) {
                            break 'actor;
                        }
                        return Err(ActorError::Worker);
                    }
                }
                if !stopping.load(Ordering::Acquire) {
                    let pool = turn;
                    turn = match turn {
                        Pool::Proof => Pool::Network,
                        Pool::Network => Pool::Proof,
                    };
                    let count = match pool {
                        Pool::Proof => proof_outstanding,
                        Pool::Network => network_outstanding,
                    };
                    if (!paused || pool == Pool::Network) && count < PER_POOL_OUTSTANDING {
                        if let Some(job) = backend.select_work(pool)? {
                            #[cfg(test)]
                            if let Some(probe) = &probe {
                                probe.checkpoint(
                                    match pool {
                                        Pool::Proof => ShutdownWindow::ProofSend,
                                        Pool::Network => ShutdownWindow::NetworkSend,
                                    },
                                    true,
                                    &workers,
                                )?;
                            }
                            progressed = true;
                            let (ticket, accepted) = match job {
                                WorkJob::Proof { ticket, job } if pool == Pool::Proof => {
                                    let result =
                                        workers.proof.as_ref().ok_or(ActorError::Worker)?.try_send(
                                            Job {
                                                ticket,
                                                payload: job,
                                            },
                                        );
                                    match result {
                                        Ok(()) => {
                                            proof_outstanding += 1;
                                            increment(&mut stats.proof_jobs_dispatched)?;
                                            (ticket, true)
                                        }
                                        Err(TrySendError::Full(_)) => (ticket, false),
                                        Err(TrySendError::Disconnected(_)) => {
                                            if stopping.load(Ordering::Acquire) {
                                                break 'actor;
                                            }
                                            return Err(ActorError::Worker);
                                        }
                                    }
                                }
                                WorkJob::Network { ticket, job } if pool == Pool::Network => {
                                    let result = workers
                                        .network
                                        .as_ref()
                                        .ok_or(ActorError::Worker)?
                                        .try_send(Job {
                                            ticket,
                                            payload: job,
                                        });
                                    match result {
                                        Ok(()) => {
                                            network_outstanding += 1;
                                            increment(&mut stats.network_jobs_dispatched)?;
                                            (ticket, true)
                                        }
                                        Err(TrySendError::Full(_)) => (ticket, false),
                                        Err(TrySendError::Disconnected(_)) => {
                                            if stopping.load(Ordering::Acquire) {
                                                break 'actor;
                                            }
                                            return Err(ActorError::Worker);
                                        }
                                    }
                                }
                                WorkJob::Proof { ticket, .. } | WorkJob::Network { ticket, .. } => {
                                    backend.defer(ticket, DeferReason::PoolMismatch)?;
                                    return Err(ActorError::Backend);
                                }
                            };
                            if !accepted {
                                backend.defer(ticket, DeferReason::QueueFull)?;
                                increment(&mut stats.queue_deferrals)?;
                            }
                            stats.max_outstanding_proof =
                                stats.max_outstanding_proof.max(proof_outstanding);
                            stats.max_outstanding_network =
                                stats.max_outstanding_network.max(network_outstanding);
                        }
                    }
                }
                if backend.take_background_progress() {
                    progressed = true;
                    increment(&mut stats.background_progress_turns)?;
                }
                if !progressed {
                    increment(&mut stats.idle_sleep_turns)?;
                    thread::sleep(POLL);
                }
            }
            Ok(())
        },
    ))
    .unwrap_or(Err(ActorError::Panic));
    // Completion sends never block. At most eight selected jobs can exist, so
    // the separately reserved 16-slot queue cannot deadlock worker joining when
    // the actor stops consuming results. Unapplied work stays durably deferred.
    stopping.store(true, Ordering::Release);
    let cancelled = if cancellation_done {
        Ok(())
    } else {
        catch_unwind(AssertUnwindSafe(|| {
            backend.cancel_all_durable(DeferReason::Stopping)
        }))
        .unwrap_or(Err(ActorError::Panic))
    };
    refuse_queue(&normal);
    refuse_queue(&control);
    refuse_queue(&emergency);
    let joined = workers.stop_join();
    workers.stats(&mut stats);
    drop(server);
    let result =
        result
            .and(cancelled)
            .and(joined)
            .and(if stats.completion_delivery_failures == 0 {
                Ok(())
            } else {
                Err(ActorError::Worker)
            });
    ActorReport { stats, result }
}

// Test-only observer/fault plumbing. No process-global hooks, wallet capability,
// or authority constructor. Every actor instance owns its finite rendezvous.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownWindow {
    Health,
    Completion,
    ProofSend,
    NetworkSend,
}
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownFault {
    None,
    IdlePanic,
    AfterJobPanic,
    DeliveryLoss,
}
#[cfg(test)]
struct ShutdownProbe {
    window: ShutdownWindow,
    need_job: bool,
    fault: ShutdownFault,
    armed: AtomicBool,
    idle_panic: AtomicBool,
    entered: SyncSender<()>,
    release: Mutex<Receiver<()>>,
}
#[cfg(test)]
const SHUTDOWN_TEST_WAIT: Duration = Duration::from_secs(5);
#[cfg(test)]
impl ShutdownProbe {
    fn checkpoint<B: Backend>(
        &self,
        window: ShutdownWindow,
        has_job: bool,
        workers: &Workers<B>,
    ) -> Result<(), ActorError> {
        if self.window != window
            || (self.need_job && !has_job)
            || !self.armed.swap(false, Ordering::AcqRel)
        {
            return Ok(());
        }
        self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
        self.release
            .lock()
            .map_err(|_| ActorError::Backend)?
            .recv_timeout(SHUTDOWN_TEST_WAIT)
            .map_err(|_| ActorError::Backend)?;
        // Predicate-based finite waiting, not a probability/stress retry loop.
        // The observation itself always occurs AFTER every real worker handle
        // reports finished, not merely after a pre-return notification.
        let deadline = std::time::Instant::now() + SHUTDOWN_TEST_WAIT;
        while !workers.threads.iter().all(JoinHandle::is_finished) {
            if std::time::Instant::now() >= deadline {
                return Err(ActorError::Backend);
            }
            thread::sleep(Duration::from_millis(1));
        }
        Ok(())
    }
}
#[cfg(test)]
mod shutdown_race_tests {
    use super::*;
    use std::{
        fs::{self, File, OpenOptions},
        io::Write,
        os::unix::fs::{DirBuilderExt, OpenOptionsExt},
        sync::Condvar,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };
    static NEXT_DIRECTORY: AtomicU64 = AtomicU64::new(0);
    struct Directory {
        path: std::path::PathBuf,
    }
    impl Directory {
        fn fresh() -> Self {
            let n = NEXT_DIRECTORY.fetch_add(1, Ordering::Relaxed);
            let nonce = SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos();
            let path = std::env::temp_dir().join(format!(
                "cec-actor-shutdown-{}-{nonce}-{n}",
                std::process::id()
            ));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self { path }
        }
        fn socket(&self) -> std::path::PathBuf {
            self.path.join("actor.sock")
        }
        fn record(&self) -> std::path::PathBuf {
            self.path.join("synthetic.state")
        }
        fn check_closed(&self) {
            assert!(!self.socket().exists());
            assert!(!self.path.join("actor.sock.control").exists());
        }
        // Retain the tiny synthetic durable fixture on both success/failure;
        // it contains no genuine wallet/private keys or monetary capability.
    }
    #[derive(Default)]
    struct JobState {
        entered: bool,
        release: bool,
    }
    #[derive(Default)]
    struct JobSignals {
        state: Mutex<JobState>,
        changed: Condvar,
    }
    impl JobSignals {
        fn wait_entered(&self) {
            let (state, timed) = self
                .changed
                .wait_timeout_while(self.state.lock().unwrap(), SHUTDOWN_TEST_WAIT, |s| {
                    !s.entered
                })
                .unwrap();
            assert!(
                state.entered && !timed.timed_out(),
                "ACTOR_FIXTURE_JOB_NOT_ENTERED"
            );
        }
        fn release(&self) {
            self.state.lock().unwrap().release = true;
            self.changed.notify_all();
        }
        fn work(&self) -> Result<u8, WorkerError> {
            let mut state = self.state.lock().unwrap();
            state.entered = true;
            self.changed.notify_all();
            let (state, _) = self
                .changed
                .wait_timeout_while(state, SHUTDOWN_TEST_WAIT, |s| !s.release)
                .map_err(|_| WorkerError::Failed)?;
            if state.release {
                Ok(1)
            } else {
                Err(WorkerError::Failed)
            }
        }
    }
    struct Cleanup {
        release: SyncSender<()>,
        jobs: Arc<JobSignals>,
    }
    impl Drop for Cleanup {
        fn drop(&mut self) {
            self.jobs.release();
            let _ = self.release.try_send(());
        }
    }
    struct Model {
        record: std::path::PathBuf,
        pool: Option<Pool>,
        selected: bool,
        cancelled: u8,
        cancel_failure: u8,
        jobs: Arc<JobSignals>,
        writer: Option<thread::ThreadId>,
    }
    impl Model {
        fn persist(&mut self) -> Result<(), ActorError> {
            let writer = thread::current().id();
            assert!(
                self.writer.is_none_or(|old| old == writer),
                "ACTOR_FIXTURE_MULTIPLE_WRITERS"
            );
            self.writer = Some(writer);
            let next = self.record.with_extension("next");
            let mut f = OpenOptions::new()
                .write(true)
                .create(true)
                .truncate(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&next)
                .map_err(|_| ActorError::Backend)?;
            f.write_all(&[u8::from(self.selected), self.cancelled])
                .map_err(|_| ActorError::Backend)?;
            f.sync_all().map_err(|_| ActorError::Backend)?;
            drop(f);
            fs::rename(&next, &self.record).map_err(|_| ActorError::Backend)?;
            File::open(self.record.parent().unwrap())
                .and_then(|d| d.sync_all())
                .map_err(|_| ActorError::Backend)
        }
    }
    impl Backend for Model {
        type ProofJob = Arc<JobSignals>;
        type NetworkJob = Arc<JobSignals>;
        type ProofResult = u8;
        type NetworkResult = u8;
        fn execute(&mut self, _: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
            Ok(RuntimeResponse::new(ResponseStatus::Observed))
        }
        fn select_work(
            &mut self,
            pool: Pool,
        ) -> Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError> {
            if self.selected || self.pool != Some(pool) {
                return Ok(None);
            }
            self.selected = true;
            self.persist()?;
            let ticket = JobTicket {
                id: [7; 32],
                generation: 1,
            };
            Ok(Some(match pool {
                Pool::Proof => WorkJob::Proof {
                    ticket,
                    job: self.jobs.clone(),
                },
                Pool::Network => WorkJob::Network {
                    ticket,
                    job: self.jobs.clone(),
                },
            }))
        }
        fn prove(job: Self::ProofJob) -> Result<u8, WorkerError> {
            job.work()
        }
        fn network(job: Self::NetworkJob) -> Result<u8, WorkerError> {
            job.work()
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<u8, u8>,
        ) -> Result<Apply, ActorError> {
            Ok(Apply::DeferredRetained)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> Result<(), ActorError> {
            self.persist()
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> Result<(), ActorError> {
            self.cancelled = self.cancelled.checked_add(1).ok_or(ActorError::Counter)?;
            self.persist()?;
            match self.cancel_failure {
                0 => Ok(()),
                1 => Err(ActorError::Backend),
                _ => panic!("ACTOR_FIXTURE_CANCEL_PANIC"),
            }
        }
    }
    fn start(
        window: ShutdownWindow,
        fault: ShutdownFault,
        need_job: bool,
        pool: Option<Pool>,
        cancel_failure: u8,
    ) -> (
        Directory,
        RuntimeActor,
        Arc<ShutdownProbe>,
        Receiver<()>,
        Cleanup,
    ) {
        let d = Directory::fresh();
        let (entered, rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let jobs = Arc::new(JobSignals::default());
        let probe = Arc::new(ShutdownProbe {
            window,
            need_job,
            fault,
            armed: AtomicBool::new(true),
            idle_panic: AtomicBool::new(false),
            entered,
            release: Mutex::new(release_rx),
        });
        let model = Model {
            record: d.record(),
            pool,
            selected: false,
            cancelled: 0,
            cancel_failure,
            jobs: jobs.clone(),
            writer: None,
        };
        let actor = RuntimeActor::start_inner(&d.socket(), model, Some(probe.clone())).unwrap();
        (d, actor, probe, rx, Cleanup { release, jobs })
    }
    fn owner_stop(
        window: ShutdownWindow,
        fault: ShutdownFault,
        need_job: bool,
        pool: Option<Pool>,
        cancel_failure: u8,
    ) -> ActorReport {
        let (d, actor, _probe, entered, cleanup) =
            start(window, fault, need_job, pool, cancel_failure);
        entered
            .recv_timeout(SHUTDOWN_TEST_WAIT)
            .expect("ACTOR_FIXTURE_WINDOW_NOT_REACHED");
        if need_job {
            cleanup.jobs.wait_entered();
        }
        let stopping = actor.stopping.clone();
        let report = thread::scope(|scope| {
            let shutdown = scope.spawn(move || actor.shutdown());
            let end = Instant::now() + SHUTDOWN_TEST_WAIT;
            while !stopping.load(Ordering::Acquire) {
                assert!(Instant::now() < end, "ACTOR_FIXTURE_OWNER_STOP_NOT_SET");
                thread::yield_now();
            }
            cleanup.jobs.release();
            cleanup.release.try_send(()).expect("ACTOR_FIXTURE_RELEASE");
            shutdown.join().unwrap().unwrap()
        });
        d.check_closed();
        assert_eq!(
            fs::read(d.record()).unwrap(),
            vec![u8::from(pool.is_some()), 1]
        );
        assert_eq!(
            report.stats.proof_jobs_started + report.stats.network_jobs_started,
            u64::from(need_job)
        );
        report
    }
    #[test]
    fn shutdown_between_false_sample_and_real_worker_health_is_orderly() {
        assert_eq!(
            owner_stop(ShutdownWindow::Health, ShutdownFault::None, false, None, 0).result,
            Ok(())
        );
    }
    #[test]
    fn shutdown_between_false_sample_and_completion_disconnect_is_orderly() {
        assert_eq!(
            owner_stop(
                ShutdownWindow::Completion,
                ShutdownFault::None,
                false,
                None,
                0
            )
            .result,
            Ok(())
        );
    }
    #[test]
    fn shutdown_between_false_sample_and_both_real_queue_disconnects_preserves_intent() {
        for (window, pool) in [
            (ShutdownWindow::ProofSend, Pool::Proof),
            (ShutdownWindow::NetworkSend, Pool::Network),
        ] {
            let report = owner_stop(window, ShutdownFault::None, false, Some(pool), 0);
            assert_eq!(report.result, Ok(()));
            assert_eq!(
                report.stats.proof_jobs_dispatched + report.stats.network_jobs_dispatched,
                0
            );
        }
    }
    #[test]
    fn shutdown_does_not_hide_real_uncaught_worker_panic() {
        let report = owner_stop(
            ShutdownWindow::Completion,
            ShutdownFault::AfterJobPanic,
            true,
            Some(Pool::Proof),
            0,
        );
        assert_eq!(report.result, Err(ActorError::Panic));
    }
    #[test]
    fn shutdown_does_not_hide_actual_completion_delivery_failure() {
        let report = owner_stop(
            ShutdownWindow::Completion,
            ShutdownFault::DeliveryLoss,
            true,
            Some(Pool::Proof),
            0,
        );
        assert_eq!(report.stats.completion_delivery_failures, 1);
        assert_eq!(report.result, Err(ActorError::Worker));
    }
    #[test]
    fn shutdown_does_not_hide_durable_cancel_error_or_panic() {
        for (fault, error) in [(1, ActorError::Backend), (2, ActorError::Panic)] {
            assert_eq!(
                owner_stop(
                    ShutdownWindow::Health,
                    ShutdownFault::None,
                    false,
                    None,
                    fault
                )
                .result,
                Err(error)
            );
        }
    }
    #[test]
    fn false_stop_flag_keeps_finished_and_all_disconnect_errors() {
        for (window, pool) in [
            (ShutdownWindow::Health, None),
            (ShutdownWindow::Completion, None),
            (ShutdownWindow::ProofSend, Some(Pool::Proof)),
            (ShutdownWindow::NetworkSend, Some(Pool::Network)),
        ] {
            let (d, actor, probe, entered, cleanup) =
                start(window, ShutdownFault::IdlePanic, false, pool, 0);
            entered.recv_timeout(SHUTDOWN_TEST_WAIT).unwrap();
            assert!(!actor.stopping.load(Ordering::Acquire));
            probe.idle_panic.store(true, Ordering::Release);
            cleanup.release.try_send(()).unwrap();
            let report = actor.join().unwrap();
            assert_eq!(report.result, Err(ActorError::Worker));
            d.check_closed();
            assert_eq!(
                fs::read(d.record()).unwrap(),
                vec![u8::from(pool.is_some()), 1]
            );
        }
    }
}

#[cfg(test)]
#[path = "runtime_scan_progress_tests.rs"]
mod scan_progress_tests;

#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_send_actor.rs"]
pub(crate) mod pndr_send_actor;
