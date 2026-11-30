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
    time::{Duration, Instant},
};

const POOL_THREADS: usize = 2;
const WORK_QUEUE: usize = 2;
const COMPLETION_CAPACITY: usize = 16;
const PER_POOL_OUTSTANDING: usize = POOL_THREADS + WORK_QUEUE;
const POLL: Duration = Duration::from_millis(5);
// Stop never waits out a proof's (potentially 1800-second) execution allowance.
// This is only a grace period for workers to deliver already completed work;
// retaining an available result is not timed out by this grace period.
const STOP_WORKER_GRACE: Duration = Duration::from_millis(100);

#[cfg(test)]
fn contact_trace_kind(command: &TypedRuntimeCommand) -> Option<&'static str> {
    if std::env::var_os("CEC_NAM_PAYMENTS_CONTACT_TRACE").as_deref()
        != Some(std::ffi::OsStr::new("1"))
    {
        return None;
    }
    #[cfg(feature = "pndr-send-candidate")]
    match command {
        TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Contact { .. },
        } => return Some("contact"),
        TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::VerifyContact { .. },
        } => return Some("verify_contact"),
        TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Discover { .. },
        } => return Some("discovery"),
        _ => (),
    }
    let _ = command;
    None
}

#[cfg(test)]
fn contact_trace_status(status: ResponseStatus) -> &'static str {
    match status {
        ResponseStatus::Accepted => "accepted",
        ResponseStatus::Observed => "observed",
        ResponseStatus::Deferred => "deferred",
        ResponseStatus::Unknown => "unknown",
        ResponseStatus::Refused => "refused",
        ResponseStatus::Stopped => "stopped",
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum ActorError {
    Ipc,
    Thread,
    Backend,
    BackendAt {
        stage: &'static str,
        class: &'static str,
    },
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
pub(crate) enum TicketScope {
    Durable,
    Disclosure,
    Snapshot,
    #[cfg(feature = "pndr-send-candidate")]
    Protection,
}
#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) struct JobTicket {
    pub scope: TicketScope,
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
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
static B06_DISPATCH_HOLD: std::sync::Mutex<
    Option<(
        String,
        std::sync::mpsc::SyncSender<()>,
        std::sync::mpsc::Receiver<()>,
    )>,
> = std::sync::Mutex::new(None);
/// Private exact-original queue barrier, after real IPC/client admission and
/// before the production actor's use-time checks. A lost harness fails closed.
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn test_hold_b06_actor_dispatch(
    plan: &str,
) -> (
    std::sync::mpsc::Receiver<()>,
    std::sync::mpsc::SyncSender<()>,
) {
    let (entered_tx, entered_rx) = std::sync::mpsc::sync_channel(1);
    let (release_tx, release_rx) = std::sync::mpsc::sync_channel(1);
    let mut slot = B06_DISPATCH_HOLD.lock().unwrap();
    assert!(slot.is_none());
    *slot = Some((plan.to_owned(), entered_tx, release_rx));
    (entered_rx, release_tx)
}
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
fn test_b06_dispatch_ready(command: &TypedRuntimeCommand) -> bool {
    let plan = match command {
        TypedRuntimeCommand::Staking {
            operation:
                crate::dpos_owner::Command::Prove { plan }
                | crate::dpos_owner::Command::Submit { plan }
                | crate::dpos_owner::Command::ContinueSubmission { plan, .. },
        } => plan,
        _ => return true,
    };
    let selected = {
        let mut slot = B06_DISPATCH_HOLD.lock().unwrap();
        if slot
            .as_ref()
            .is_some_and(|(expected, _, _)| expected == plan)
        {
            slot.take()
        } else {
            None
        }
    };
    selected.is_none_or(|(_, entered, release)| {
        entered.send(()).is_ok() && release.recv_timeout(Duration::from_secs(30)).is_ok()
    })
}

/// Persisted pause/policy must also gate select_work after every process restart.
/// Rust proof threads cannot be forcibly killed by this actor. Panic payloads
/// must be secret-safe under the caller's existing process panic-hook policy.
pub(crate) trait Backend: Send + 'static {
    fn authorization_gate(
        &self,
    ) -> Option<Arc<crate::interactive_authority::InteractiveAuthority>> {
        None
    }
    fn set_authorization(
        &mut self,
        _wire: Option<crate::interactive_authority::WireAuthorization>,
    ) {
    }
    #[cfg(test)]
    fn before_actor_turn(&mut self) -> std::result::Result<(), ActorError> {
        Ok(())
    }
    #[cfg(test)]
    fn proof_delivery_observer(_job: &Self::ProofJob) -> Option<Arc<AtomicBool>> {
        None
    }
    #[cfg(test)]
    fn network_delivery_observer(_job: &Self::NetworkJob) -> Option<Arc<AtomicBool>> {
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
    /// Immutable delivery scope from independently selected owner configuration.
    /// No IPC field can create or extend this original absolute parent.
    fn informational_abort_reply_parent(&self) -> Option<runtime_ipc::AbortReplyParent> {
        None
    }
    fn undelivered_private(&mut self, _command: &TypedRuntimeCommand) {}
    /// Managed actors return consumed informational DATA to its owning backend
    /// after a lost reply. A later request still passes current authorization.
    fn retain_undelivered_response(
        &mut self,
        _command: &TypedRuntimeCommand,
        _response: &RuntimeResponse,
    ) {
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError>;
    /// Consume completed bounded background work since the preceding actor turn.
    /// No job was dispatched, but that turn must not be treated as idle.
    fn take_background_progress(&mut self) -> bool {
        false
    }
    /// Only quiescent backends may retain/replay an informational late read.
    /// While true, select_work(None) must not mutate any observed state. This
    /// never permits cached information to pass a native writer/release gate.
    fn retain_late_observations(&self) -> bool {
        false
    }
    fn prove(job: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError>;
    fn network(job: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError>;
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError>;
    /// Retain authenticated completed DATA only. Called before Stop invalidates
    /// the exact selected ticket; it must never adopt, sign, publish or send.
    fn retain_stopped_result(
        &mut self,
        _ticket: JobTicket,
        _result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError> {
        Ok(Apply::DeferredRetained)
    }
    fn defer(
        &mut self,
        ticket: JobTicket,
        reason: DeferReason,
    ) -> std::result::Result<(), ActorError>;
    fn cancel_all_durable(&mut self, reason: DeferReason) -> std::result::Result<(), ActorError>;
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    fn shared_writer_lane_idle(&mut self) -> bool {
        false
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    fn shared_writer_source(
        &mut self,
    ) -> crate::Result<crate::native_session::shared_writer::Source> {
        Err(crate::WalletError::RecoveryGuarded)
    }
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
    pub unfinished_workers: u64,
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
    unfinished: u64,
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
            unfinished: 0,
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
                        #[cfg(test)]
                        let delivered = B::network_delivery_observer(&job.payload);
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
                        #[cfg(test)]
                        if let Some(delivered) = delivered {
                            delivered.store(true, Ordering::Release);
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
        let until = Instant::now() + STOP_WORKER_GRACE;
        while self.threads.iter().any(|thread| !thread.is_finished()) && Instant::now() < until {
            thread::sleep(POLL);
        }
        let mut result = Ok(());
        for thread in self.threads.drain(..) {
            if !thread.is_finished() {
                // Workers have no wallet writer. Dropping this handle cannot
                // authorize another job or recover an uncertain result. The
                // service owner still owns process cleanup; report the work
                // left running rather than delaying that cleanup indefinitely.
                self.unfinished += 1;
            } else if thread.join().is_err() {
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
        out.unfinished_workers = self.unfinished;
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

#[cfg(all(
    feature = "wallet-accounts-candidate",
    feature = "pndr-local-network-candidate",
    target_os = "linux"
))]
type WriterHandoff =
    Box<dyn FnOnce(crate::Result<crate::native_session::shared_writer::Source>) + Send>;

/// Crate-private owner; no public API can attach an arbitrary authority backend.
/// Drop stops dispatch and retains available results before durable cancellation.
/// Finished workers are joined; unfinished detached workers remain uncertain
/// and are reported for the service owner's bounded process cleanup.
pub(crate) struct RuntimeActor {
    authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
    channels: RuntimeChannels,
    stopping: Arc<AtomicBool>,
    #[cfg(feature = "pndr-local-network-candidate")]
    retiring_native_swap: Arc<AtomicBool>,
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    writer_handoff: Arc<Mutex<Option<WriterHandoff>>>,
    thread: Option<JoinHandle<ActorReport>>,
}
impl RuntimeActor {
    pub(crate) fn start<B: Backend>(
        path: &Path,
        backend: B,
    ) -> std::result::Result<Self, ActorError> {
        Self::start_with_preparation(path, backend, |_| Ok(()))
    }
    /// Own both actual IPC endpoints before irreversible backend preparation.
    /// The wallet actor and job workers start only after preparation succeeds.
    pub(crate) fn start_with_preparation<B: Backend>(
        path: &Path,
        backend: B,
        prepare: impl FnOnce(&mut B) -> std::result::Result<(), ActorError>,
    ) -> std::result::Result<Self, ActorError> {
        Self::start_inner(
            path,
            backend,
            prepare,
            #[cfg(test)]
            None,
        )
    }
    fn start_inner<B: Backend>(
        path: &Path,
        backend: B,
        prepare: impl FnOnce(&mut B) -> std::result::Result<(), ActorError>,
        #[cfg(test)] probe: Option<Arc<ShutdownProbe>>,
    ) -> std::result::Result<Self, ActorError> {
        // On bind/spawn failure the still-owned backend durably defers work.
        let authority = backend.authorization_gate();
        let abort_reply_parent = backend.informational_abort_reply_parent();
        let mut backend = StartupBackend(Some(backend));
        let (normal, nrx) = mpsc::sync_channel(NORMAL_CAPACITY);
        let (control, crx) = mpsc::sync_channel(CONTROL_CAPACITY);
        let (emergency, erx) = mpsc::sync_channel(EMERGENCY_CAPACITY);
        let channels = RuntimeChannels {
            normal,
            control,
            emergency,
        };
        let server = UnixServer::bind_authorized_with_abort_reply_parent(
            path,
            channels.clone(),
            authority.clone(),
            abort_reply_parent,
        )
        .map_err(|_| ActorError::Ipc)?;
        prepare(backend.0.as_mut().expect("OWNED_BACKEND"))?;
        let stopping = Arc::new(AtomicBool::new(false));
        let stop = stopping.clone();
        #[cfg(feature = "pndr-local-network-candidate")]
        let retiring_native_swap = Arc::new(AtomicBool::new(false));
        #[cfg(feature = "pndr-local-network-candidate")]
        let actor_retiring_native_swap = retiring_native_swap.clone();
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        let writer_handoff = Arc::new(Mutex::new(None));
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        let actor_handoff = writer_handoff.clone();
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
                    #[cfg(feature = "pndr-local-network-candidate")]
                    actor_retiring_native_swap,
                    #[cfg(all(
                        feature = "wallet-accounts-candidate",
                        feature = "pndr-local-network-candidate",
                        target_os = "linux"
                    ))]
                    actor_handoff,
                    #[cfg(test)]
                    probe,
                )
            })
            .map_err(|_| ActorError::Thread)?;
        Ok(Self {
            authority,
            channels,
            stopping,
            #[cfg(feature = "pndr-local-network-candidate")]
            retiring_native_swap,
            #[cfg(all(
                feature = "wallet-accounts-candidate",
                feature = "pndr-local-network-candidate",
                target_os = "linux"
            ))]
            writer_handoff,
            thread: Some(thread),
        })
    }
    pub(crate) fn channels(&self) -> RuntimeChannels {
        self.channels.clone()
    }
    pub(crate) fn is_finished(&self) -> bool {
        self.thread.as_ref().is_none_or(JoinHandle::is_finished)
    }
    pub(crate) fn join(mut self) -> std::result::Result<ActorReport, ActorError> {
        if let Some(gate) = &self.authority {
            gate.revoke();
        }
        self.thread
            .take()
            .ok_or(ActorError::Thread)?
            .join()
            .map_err(|_| ActorError::Panic)
    }
    pub(crate) fn request_stop(&self) {
        if let Some(gate) = &self.authority {
            gate.revoke();
        }
        self.stopping.store(true, Ordering::Release);
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    pub(crate) fn shutdown_for_writer_handoff<T: Send + 'static>(
        mut self,
        handoff: impl FnOnce(crate::native_session::shared_writer::Source) -> crate::Result<T>
        + Send
        + 'static,
    ) -> crate::Result<T> {
        let (reply, result) = mpsc::sync_channel(1);
        {
            let mut slot = self
                .writer_handoff
                .lock()
                .map_err(|_| crate::WalletError::RecoveryGuarded)?;
            if slot.is_some() || self.is_finished() {
                return Err(crate::WalletError::RecoveryGuarded);
            }
            *slot = Some(Box::new(move |source| {
                let _ = reply.send(source.and_then(handoff));
            }));
            // Stop admission immediately. Only the orderly handoff retains its
            // source lifecycle session until the bounded callback has checked
            // it; external Lock/configuration revocation remains immediate.
            self.stopping.store(true, Ordering::Release);
        }
        let report = self
            .thread
            .take()
            .ok_or(crate::WalletError::RecoveryGuarded)?
            .join()
            .map_err(|_| crate::WalletError::RecoveryGuarded)?;
        report
            .result
            .map_err(|_| crate::WalletError::RecoveryGuarded)?;
        result
            .recv()
            .map_err(|_| crate::WalletError::RecoveryGuarded)?
    }

    pub(crate) fn shutdown(mut self) -> std::result::Result<ActorReport, ActorError> {
        self.request_stop();
        self.thread
            .take()
            .ok_or(ActorError::Thread)?
            .join()
            .map_err(|_| ActorError::Panic)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn shutdown_for_retired_native_swap(
        mut self,
        retirement: crate::interactive_authority::RetiredNativeSwap,
    ) -> std::result::Result<ActorReport, ActorError> {
        self.authority
            .as_ref()
            .ok_or(ActorError::Backend)?
            .admit_retired_native_swap_shutdown(retirement)
            .map_err(|_| ActorError::Backend)?;
        self.retiring_native_swap.store(true, Ordering::Release);
        self.stopping.store(true, Ordering::Release);
        let report = self
            .thread
            .take()
            .ok_or(ActorError::Thread)?
            .join()
            .map_err(|_| ActorError::Panic)?;
        if report.result.is_ok() && report.stats.unfinished_workers == 0 {
            // The stopped actor no longer owns its parent's authority. Drop
            // still revokes it on every incomplete or panicked join.
            self.authority = None;
        }
        Ok(report)
    }
}
impl Drop for RuntimeActor {
    fn drop(&mut self) {
        self.request_stop();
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
#[cfg(all(test, feature = "pndr-send-candidate"))]
#[test]
fn reply1_external_abort_is_never_late_cached_or_redispatched() {
    let command = TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::External {
            trade_id_hex: "11".repeat(32),
            operation: crate::swap_owner::ExternalCommand::Abort,
        },
    };
    assert!(LateReadKey::command(&command).is_none());
}

#[derive(PartialEq, Eq)]
enum LateReadKey {
    Status,
    #[cfg(feature = "pndr-local-network-candidate")]
    StakingStatus,
    #[cfg(feature = "pndr-local-network-candidate")]
    StakingConfirmation(String),
    #[cfg(feature = "pndr-local-network-candidate")]
    StakingPreparation(Vec<u8>),
    #[cfg(feature = "pndr-send-candidate")]
    Contact(String),
    #[cfg(feature = "pndr-send-candidate")]
    Quote(crate::pndr_api::Command),
    #[cfg(feature = "pndr-send-candidate")]
    OutgoingQuery(String),
    #[cfg(feature = "pndr-send-candidate")]
    Discover(u16),
}
impl LateReadKey {
    fn command(command: &TypedRuntimeCommand) -> Option<Self> {
        match command {
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::DisclosurePreview { .. }
            | TypedRuntimeCommand::DisclosureExport { .. }
            | TypedRuntimeCommand::ControlPreview { .. }
            | TypedRuntimeCommand::ControlStart { .. }
            | TypedRuntimeCommand::ControlCollect { .. }
            | TypedRuntimeCommand::ControlCancel { .. }
            | TypedRuntimeCommand::SnapshotPreview { .. }
            | TypedRuntimeCommand::SnapshotStart { .. }
            | TypedRuntimeCommand::SnapshotCollect { .. }
            | TypedRuntimeCommand::SnapshotCancel { .. } => None,
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::ContactPayment {
                operation:
                    crate::pndr_api::Command::ObserveOriginal { .. }
                    | crate::pndr_api::Command::Protection { .. },
            } => None,
            TypedRuntimeCommand::Status => Some(Self::Status),
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Status,
            } => Some(Self::StakingStatus),
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommand::Staking {
                operation: operation @ crate::dpos_owner::Command::LookupConfirmation { plan },
            } if operation.valid() => Some(Self::StakingConfirmation(plan.clone())),
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupPreparation { original },
            } => crate::dpos_owner::preparation_observation_key(original)
                .map(Self::StakingPreparation),
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Contact { root_hex },
            } if crate::pndr_api::hex_id(root_hex, 64) => Some(Self::Contact(root_hex.clone())),
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::ContactPayment {
                operation: operation @ crate::pndr_api::Command::Quote { .. },
            } if operation.valid() => Some(Self::Quote(operation.clone())),
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::CommandStatus { command_id }
            | TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { command_id },
            } if crate::pndr_api::hex_id(command_id, 32) => {
                Some(Self::OutgoingQuery(command_id.clone()))
            }
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Discover { limit },
            } if *limit > 0 && *limit <= crate::pndr_api::MAX_ACTIVITY => {
                Some(Self::Discover(*limit))
            }
            _ => None,
        }
    }
}
/// One process-local completed observation, not a command journal or authority.
/// Only a lost reply creates it, and successful delivery consumes it once.
struct LateObservation {
    key: LateReadKey,
    response: RuntimeResponse,
}
impl LateObservation {
    fn capture(key: LateReadKey, response: RuntimeResponse) -> Option<Self> {
        #[cfg(feature = "pndr-send-candidate")]
        if response.disclosure_preview.is_some()
            || response.disclosure_export.is_some()
            || response.control_preview.is_some()
            || response.control_job.is_some()
            || response.snapshot_preview.is_some()
            || response.snapshot_job.is_some()
        {
            return None;
        }
        if response.status != ResponseStatus::Observed || response.error_code.is_some() {
            return None;
        }
        let mut expected = RuntimeResponse::new(ResponseStatus::Observed);
        match &key {
            LateReadKey::Status => {
                let payload = response.payload.as_ref()?;
                if !payload.valid() {
                    return None;
                }
                expected.payload = Some(payload.clone());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            LateReadKey::StakingStatus => {
                let status = response.staking.as_ref()?;
                if !crate::dpos_owner::current_status_observation(status) {
                    return None;
                }
                expected.staking = Some(status.clone());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            LateReadKey::StakingConfirmation(plan) => {
                let value = response.staking.as_ref()?;
                if !crate::dpos_owner::confirmation_observation(value, plan, true) {
                    return None;
                }
                expected.staking = Some(value.clone());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            LateReadKey::StakingPreparation(original) => {
                let value = response.staking.as_ref()?;
                if !crate::dpos_owner::current_preparation_observation(value, original) {
                    return None;
                }
                expected.staking = Some(value.clone());
            }
            #[cfg(feature = "pndr-send-candidate")]
            LateReadKey::Contact(root) => {
                use crate::pndr_api::{Command, Response};
                let contact = response.contact_payment.as_ref()?;
                if !matches!(contact, Response::Contact { .. })
                    || !contact.valid_for(&Command::Contact {
                        root_hex: root.clone(),
                    })
                {
                    return None;
                }
                // This completed contact view is informational. Quote/Confirm
                // still authenticate current policy at their own boundaries.
                expected.contact_payment = Some(contact.clone());
            }
            #[cfg(feature = "pndr-send-candidate")]
            LateReadKey::Quote(command) => {
                use crate::pndr_api::{Command, Response};
                let quote = response.contact_payment.as_ref()?;
                if !matches!(command, Command::Quote { .. })
                    || !matches!(quote, Response::Quote { .. })
                    || !quote.valid_for(command)
                {
                    return None;
                }
                // Retain the exact informational quote, including its expiry.
                // Confirmation independently rechecks current policy and time.
                expected.contact_payment = Some(quote.clone());
            }
            #[cfg(feature = "pndr-send-candidate")]
            LateReadKey::Discover(limit) => {
                use crate::pndr_api::{Command, Response};
                let discovery = response.contact_payment.as_ref()?;
                if !matches!(discovery, Response::Discovery { .. })
                    || !discovery.valid_for(&Command::Discover { limit: *limit })
                {
                    return None;
                }
                // Completed counts are informational only. No current head,
                // command identity or authority-bearing response is retained.
                expected.contact_payment = Some(discovery.clone());
            }
            #[cfg(feature = "pndr-send-candidate")]
            LateReadKey::OutgoingQuery(command) => {
                use crate::pndr_api::{ActivityDirection, Command, Response};
                let Response::Operation { operation } = response.contact_payment.as_ref()? else {
                    return None;
                };
                if operation.direction != ActivityDirection::Outgoing
                    || response.command_id.as_ref() != Some(command)
                    || !response
                        .contact_payment
                        .as_ref()?
                        .valid_for(&Command::Query {
                            command_id: command.clone(),
                        })
                {
                    return None;
                }
                expected.command_id = response.command_id.clone();
                expected.contact_payment = response.contact_payment.clone();
            }
        }
        // Exact DTO shape and existing wire bound; do not cache unexpected
        // payload kinds or silently discard fields from a backend response.
        let raw = serde_json::to_vec(&response).ok()?;
        if raw.len() > runtime_ipc::MAX_RESPONSE || raw != serde_json::to_vec(&expected).ok()? {
            return None;
        }
        if let Some(payload) = expected.payload.as_mut() {
            if payload.sync_phase != runtime_ipc::SyncPhase::Guarded {
                payload.sync_phase = runtime_ipc::SyncPhase::Cached;
            }
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let Some(crate::pndr_api::Response::Operation { operation }) =
            expected.contact_payment.as_mut()
        {
            if operation.freshness != crate::pndr_api::Freshness::Guarded {
                operation.freshness = crate::pndr_api::Freshness::Cached;
            }
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if matches!(
            &key,
            LateReadKey::StakingStatus
                | LateReadKey::StakingConfirmation(_)
                | LateReadKey::StakingPreparation(_)
        ) {
            // Only this informational DTO crosses the lost-read handoff.
            // Later commands still execute their own current authority checks.
            expected.staking.as_mut()?["freshness"] = serde_json::json!("cached");
        }
        Some(Self {
            key,
            response: expected,
        })
    }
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
    #[cfg(feature = "pndr-local-network-candidate")] retiring_native_swap: Arc<AtomicBool>,
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    writer_handoff: Arc<Mutex<Option<WriterHandoff>>>,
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
            if let Some(gate) = backend.authorization_gate() {
                gate.revoke();
            }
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
    let mut stop_reply = None;
    let mut cancellation_done = false;
    let mut late_observation: Option<LateObservation> = None;
    let authority = backend.authorization_gate();
    let authorization_epoch = authority.as_ref().and_then(|gate| gate.epoch());
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    let snapshot_handoff_lane = |backend: &mut B, proof_jobs: usize, network_jobs: usize| {
        writer_handoff.lock().is_ok_and(|request| {
            request.is_some()
                && proof_jobs == 0
                && network_jobs == 0
                && backend.shared_writer_lane_idle()
        })
    };
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    let mut writer_idle = None;
    let result = catch_unwind(AssertUnwindSafe(
        || -> std::result::Result<(), ActorError> {
            'actor: while !stopping.load(Ordering::Acquire) {
                #[cfg(test)]
                backend.before_actor_turn()?;
                #[cfg(test)]
                if let Some(probe) = &probe {
                    probe.checkpoint(ShutdownWindow::Health,
                        proof_outstanding + network_outstanding > 0, &workers)?;
                    probe.checkpoint(ShutdownWindow::Emergency,
                        proof_outstanding + network_outstanding > 0, &workers)?;
                }
                if workers.threads.iter().any(JoinHandle::is_finished) {
                    if stopping.load(Ordering::Acquire) {
                        break 'actor;
                    }
                    return Err(ActorError::Worker);
                }
                #[cfg(test)]
                if let Some(probe) = &probe {
                    probe.checkpoint(ShutdownWindow::Authorization, false, &workers)?;
                }
                let current_epoch = authority.as_ref().and_then(|gate| gate.epoch());
                if authority.as_ref().is_some_and(|gate| {
                    current_epoch != authorization_epoch || !gate.active()
                }) {
                    // A managed actor never survives its interactive generation.
                    // Defer exact originals, then join workers and release the
                    // backend's selected keys instead of waiting for a new unlock.
                    #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
                    {
                        writer_idle = Some(snapshot_handoff_lane(&mut backend, proof_outstanding, network_outstanding));
                    }
                    backend.cancel_all_durable(DeferReason::Stopping)?;
                    cancellation_done = true;
                    late_observation = None;
                    stopping.store(true, Ordering::Release);
                    break 'actor;
                }
                if authority.is_some() || !backend.retain_late_observations() {
                    late_observation = None;
                }
                // One per lane and one completion each turn prevents a continuous
                // control stream from starving already completed durable work.
                let mut progressed = false;
                for (queue, lane) in [(&emergency, 2u8), (&control, 1), (&normal, 0)] {
                    if let Ok(message) = queue.try_recv() {
                        if stopping.load(Ordering::Acquire) {
                            reply(message, RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                            break 'actor;
                        }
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
                            => lane == 1,
                            _ => lane == 0,
                        };
                        if !valid_lane {
                            reply(message, RuntimeResponse::refused(ResponseCode::WrongLane));
                            continue;
                        }
                        if matches!(&command, TypedRuntimeCommand::Stop) {
                            if let Some(gate) = &authority {
                                gate.revoke();
                            }
                            drop(late_observation.take());
                            #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
                            {
                                writer_idle = Some(snapshot_handoff_lane(&mut backend, proof_outstanding, network_outstanding));
                            }
                            // Preserve the ticket until the completed-result
                            // drain below has run. Acknowledgment follows DATA
                            // retention and durable deferral, never adoption.
                            stop_reply = Some(message);
                            stopping.store(true, Ordering::Release);
                            break;
                        }
                        #[cfg(all(test,feature="pndr-local-network-candidate"))]
                        if !test_b06_dispatch_ready(&command) {
                            reply(message,RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
                            continue;
                        }
                        if authority.as_ref().is_some_and(|gate| gate.check_chain(&command).is_err()) {
                            late_observation = None;
                            reply(message, RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
                            continue;
                        }
                        if command.requires_managed_protection() && authority.is_none() {
                            reply(message, RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                            continue;
                        }
                        if authority.as_ref().is_some_and(|gate| {
                            message.authorization.as_ref().is_none_or(|wire| {
                                gate.check_runtime_grant(wire, &command).is_err()
                            })
                        }) {
                            late_observation = None;
                            reply(message, RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                            continue;
                        }
                        let pause = matches!(&command, TypedRuntimeCommand::Pause);
                        let resume = matches!(&command, TypedRuntimeCommand::Resume);
                        let read_key = LateReadKey::command(&command);
                        #[cfg(test)]
                        let contact_trace = contact_trace_kind(&command);
                        if authority.is_none() && backend.retain_late_observations()
                            && proof_outstanding == 0
                            && network_outstanding == 0
                            && late_observation
                                .as_ref()
                                .is_some_and(|cached| Some(&cached.key) == read_key.as_ref())
                        {
                            let cached = late_observation.as_ref().expect("LATE_READ_PRESENT");
                            let delivered = message.reply.try_send(cached.response.clone()).is_ok();
                            #[cfg(test)]
                            if let Some(kind) = contact_trace {
                                eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=cache_delivery kind={kind} delivered={delivered} normal_commands={}", stats.normal_commands);
                            }
                            if delivered {
                                late_observation = None;
                            }
                            // A disconnected next receiver does not destroy the
                            // actual completed observation or trigger new work.
                            continue;
                        }
                        late_observation = None;
                        #[cfg(test)]
                        let contact_started = contact_trace.map(|kind| {
                            eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=execute_begin kind={kind} normal_commands={}", stats.normal_commands);
                            std::time::Instant::now()
                        });
                        let reply_started = runtime_ipc::is_informational_abort(&command).then(Instant::now);
                        if let Some(started) = reply_started {
                            runtime_ipc::reply_diagnostic("actor_execute", "entered", started, 0);
                        }
                        if stopping.load(Ordering::Acquire) {
                            reply(message, RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                            break 'actor;
                        }
                        backend.set_authorization(message.authorization.clone());
                        match safe_execute(&mut backend, command.clone()) {
                            Ok(mut response) => {
                                if let Some(started) = reply_started {
                                    runtime_ipc::reply_response_diagnostic("actor_response", &response, started);
                                }
                                if crate::interactive_authority::classify(&command) == crate::interactive_authority::ActionClass::Read
                                    && authority.as_ref().is_some_and(|gate| gate.check_chain(&command).is_err()) {
                                    response = RuntimeResponse::refused(ResponseCode::ChainTrustGuarded);
                                }
                                if stopping.load(Ordering::Acquire) || (response.error_code != Some(ResponseCode::ChainTrustGuarded) && authority.as_ref().is_some_and(|gate| {
                                    gate.check_wire(message.authorization.as_ref()).is_err()
                                })) {
                                    backend.undelivered_private(&command);
                                    response = RuntimeResponse::refused(ResponseCode::AuthorityGuarded);
                                }
                                #[cfg(test)]
                                if let (Some(kind), Some(started)) = (contact_trace, contact_started) {
                                    eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=execute_end kind={kind} elapsed_ms={} status={} normal_commands={}", started.elapsed().as_millis(), contact_trace_status(response.status), stats.normal_commands);
                                }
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
                                if let Some(gate) = &authority {
                                    gate.complete_runtime(message.authorization.as_ref(), &command, &response);
                                }
                                // A primary trust refusal contains no private projection
                                // and must survive retirement of its expired approval.
                                let delivery = if response.error_code == Some(ResponseCode::ChainTrustGuarded) {
                                    message.reply.try_send(response)
                                } else if let Some(gate) = &authority {
                                    match message.authorization.as_ref() {
                                        Some(wire) => match gate.publish_wire(wire, || message.reply.try_send(response)) {
                                            Ok(delivery) => delivery,
                                            Err(_) => {
                                                backend.undelivered_private(&command);
                                                message.reply.try_send(RuntimeResponse::refused(ResponseCode::AuthorityGuarded))
                                            }
                                        },
                                        None => message.reply.try_send(RuntimeResponse::refused(ResponseCode::AuthorityGuarded)),
                                    }
                                } else {
                                    message.reply.try_send(response)
                                };
                                if let Some(started) = reply_started {
                                    runtime_ipc::reply_diagnostic("actor_reply", match &delivery {
                                        Ok(()) => "delivered",
                                        Err(TrySendError::Disconnected(_)) => "disconnected",
                                        Err(TrySendError::Full(_)) => "full",
                                    }, started, 0);
                                }
                                #[cfg(test)]
                                if let Some(kind) = contact_trace {
                                    eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=reply kind={kind} delivered={} normal_commands={}", delivery.is_ok(), stats.normal_commands);
                                }
                                if let Err(TrySendError::Disconnected(response)) = delivery {
                                    // Unmanaged actors already own this result
                                    // in the generic late-observation slot below.
                                    if authority.is_some() && !command.requires_managed_protection() {
                                        backend.retain_undelivered_response(&command, &response);
                                    }
                                    backend.undelivered_private(&command);
                                    if let Some(gate) = &authority {
                                        gate.complete_runtime(message.authorization.as_ref(), &command, &RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                                    }
                                    if authority.is_none() && backend.retain_late_observations()
                                        && proof_outstanding == 0
                                        && network_outstanding == 0
                                    {
                                        late_observation = read_key.and_then(|key| {
                                            LateObservation::capture(key, response)
                                        });
                                    }
                                    #[cfg(test)]
                                    if let Some(kind) = contact_trace {
                                        eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=late_capture kind={kind} captured={} normal_commands={}", late_observation.is_some(), stats.normal_commands);
                                    }
                                }
                            }
                            Err(error) => {
                                if let Some(started) = reply_started {
                                    runtime_ipc::reply_diagnostic("actor_execute", "failed", started, 0);
                                }
                                #[cfg(test)]
                                if let (Some(kind), Some(started)) = (contact_trace, contact_started) {
                                    eprintln!("NAM_PAYMENTS_CONTACT_TRACE stage=execute_end kind={kind} elapsed_ms={} status=actor_error normal_commands={}", started.elapsed().as_millis(), stats.normal_commands);
                                }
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
                if stopping.load(Ordering::Acquire) {
                    break 'actor;
                }
                match completion_rx.try_recv() {
                    Ok(completion) => {
                        late_observation = None;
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
                        let applied = if stopping.load(Ordering::Acquire) {
                            backend.retain_stopped_result(completion.ticket, completion.result)?
                        } else {
                            backend.apply_result(completion.ticket, completion.result)?
                        };
                        match applied {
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
                            late_observation = None;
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
                            // Selection may already have durably marked proof
                            // dispatch or consumed a recovery grant. Stop keeps
                            // that uncertainty; it never restores permission or
                            // hands a newly selected job to a worker afterward.
                            if stopping.load(Ordering::Acquire) {
                                let ticket = match job {
                                    WorkJob::Proof { ticket, .. } | WorkJob::Network { ticket, .. } => ticket,
                                };
                                backend.defer(ticket, DeferReason::Stopping)?;
                                break 'actor;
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
                        if !backend.retain_late_observations() {
                            late_observation = None;
                        }
                    }
                }
                if backend.take_background_progress() {
                    late_observation = None;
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
    // Completion sends never block. Stop dispatch, allow only a bounded worker
    // grace, then retain every available completion before invalidating tickets.
    // This is DATA preservation only: normal apply_result is never called here.
    stopping.store(true, Ordering::Release);
    let orderly_handoff = {
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        {
            writer_handoff.lock().is_ok_and(|request| request.is_some())
        }
        #[cfg(not(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        )))]
        {
            false
        }
    };
    #[cfg(feature = "pndr-local-network-candidate")]
    let preserving_native_parent = retiring_native_swap.load(Ordering::Acquire);
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    let preserving_native_parent = false;
    if !orderly_handoff && !preserving_native_parent {
        if let Some(gate) = &authority {
            gate.revoke();
        }
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    let writer_idle = writer_idle.unwrap_or_else(|| {
        snapshot_handoff_lane(&mut backend, proof_outstanding, network_outstanding)
    });
    let joined = workers.stop_join();
    let retained = catch_unwind(AssertUnwindSafe(|| {
        let mut retained = Ok(());
        while let Ok(completion) = completion_rx.try_recv() {
            increment(&mut stats.completions)?;
            let applied = backend.retain_stopped_result(completion.ticket, completion.result);
            match applied {
                Ok(Apply::StaleRetained) => increment(&mut stats.stale_results_retained)?,
                Ok(Apply::DeferredRetained) => increment(&mut stats.deferred_results_retained)?,
                // Stop retention cannot select financial state.
                Ok(Apply::Applied) => retained = Err(ActorError::Backend),
                Err(error) => retained = Err(error),
            }
        }
        retained
    }))
    .unwrap_or(Err(ActorError::Panic));
    let cancelled = if cancellation_done {
        Ok(())
    } else {
        catch_unwind(AssertUnwindSafe(|| {
            backend.cancel_all_durable(DeferReason::Stopping)
        }))
        .unwrap_or(Err(ActorError::Panic))
    };
    if let Some(message) = stop_reply {
        reply(
            message,
            if retained.is_ok() && cancelled.is_ok() {
                RuntimeResponse::new(ResponseStatus::Stopped)
            } else {
                RuntimeResponse::refused(ResponseCode::RuntimeRefused)
            },
        );
    }
    refuse_queue(&normal);
    refuse_queue(&control);
    refuse_queue(&emergency);
    workers.stats(&mut stats);
    #[cfg(test)]
    if std::env::var_os("CEC_NAM_PAYMENTS_CONTACT_TRACE").as_deref()
        == Some(std::ffi::OsStr::new("1"))
    {
        eprintln!(
            "NAM_PAYMENTS_CONTACT_TRACE stage=stop normal_commands={}",
            stats.normal_commands
        );
    }
    drop(server);
    let result = result.and(retained).and(cancelled).and(joined).and(
        if stats.completion_delivery_failures == 0 {
            Ok(())
        } else {
            Err(ActorError::Worker)
        },
    );
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    let result = if result.is_ok() {
        catch_unwind(AssertUnwindSafe(|| {
            let request = writer_handoff
                .lock()
                .map_err(|_| ActorError::Backend)?
                .take();
            if let Some(handoff) = request {
                let source = if writer_idle && stats.unfinished_workers == 0 {
                    backend.shared_writer_source().inspect_err(|_| {
                        eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_FINAL_CENSUS")
                    })
                } else {
                    eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_NOT_QUIESCENT");
                    Err(crate::WalletError::RecoveryGuarded)
                };
                handoff(source);
            }
            Ok(())
        }))
        .unwrap_or(Err(ActorError::Panic))
    } else {
        result
    };
    // Queues/server are closed before the callback. Only joined workers
    // permit source handoff; unfinished workers produce a guarded refusal.
    // No source grant survives a writer handoff. An incomplete retired
    // native swap stop likewise revokes its parent session.
    if orderly_handoff
        || (preserving_native_parent && (result.is_err() || stats.unfinished_workers != 0))
    {
        if let Some(gate) = &authority {
            gate.revoke();
        }
    }
    #[cfg(test)]
    if std::env::var_os("CEC_W04_W05_S08").is_some() {
        if let Err(error) = &result {
            eprintln!("S08_ACTOR_STOP class={error:?}");
        }
    }
    ActorReport { stats, result }
}

// Test-only observer/fault plumbing. No process-global hooks, wallet capability,
// or authority constructor. Every actor instance owns its finite rendezvous.
#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
enum ShutdownWindow {
    Health,
    Authorization,
    Emergency,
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
        if self.window == ShutdownWindow::Emergency {
            return Ok(());
        }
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
        os::unix::{
            fs::{DirBuilderExt, FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::UnixListener,
        },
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
        delivered: Arc<AtomicBool>,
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
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    struct HandoffState {
        pending: AtomicBool,
        source_calls: AtomicUsize,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
    }
    struct Model {
        record: std::path::PathBuf,
        pool: Option<Pool>,
        selected: bool,
        cancelled: u8,
        cancel_failure: u8,
        jobs: Arc<JobSignals>,
        writer: Option<thread::ThreadId>,
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        handoff: Option<Arc<HandoffState>>,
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
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        fn authorization_gate(
            &self,
        ) -> Option<Arc<crate::interactive_authority::InteractiveAuthority>> {
            self.handoff
                .as_ref()
                .map(|handoff| handoff.authority.clone())
        }
        fn proof_delivery_observer(job: &Self::ProofJob) -> Option<Arc<AtomicBool>> {
            Some(job.delivered.clone())
        }
        fn network_delivery_observer(job: &Self::NetworkJob) -> Option<Arc<AtomicBool>> {
            Some(job.delivered.clone())
        }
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
                scope: TicketScope::Durable,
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
        fn retain_stopped_result(
            &mut self,
            ticket: JobTicket,
            result: WorkerResult<u8, u8>,
        ) -> Result<Apply, ActorError> {
            if !self.selected
                || self.cancelled != 0
                || ticket.scope != TicketScope::Durable
                || ticket.id != [7; 32]
                || ticket.generation != 1
            {
                return Ok(Apply::StaleRetained);
            }
            if matches!(
                result,
                WorkerResult::Proof(Ok(1)) | WorkerResult::Network(Ok(1))
            ) {
                let mut retained = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .open(self.record.with_extension("completed"))
                    .map_err(|_| ActorError::Backend)?;
                retained.write_all(&[1]).map_err(|_| ActorError::Backend)?;
                retained.sync_all().map_err(|_| ActorError::Backend)?;
            }
            Ok(Apply::DeferredRetained)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> Result<(), ActorError> {
            self.persist()
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> Result<(), ActorError> {
            self.cancelled = self.cancelled.checked_add(1).ok_or(ActorError::Counter)?;
            #[cfg(all(
                feature = "wallet-accounts-candidate",
                feature = "pndr-local-network-candidate",
                target_os = "linux"
            ))]
            if let Some(handoff) = &self.handoff {
                // Clear only the synthetic process-local pending flag.
                handoff.pending.store(false, Ordering::SeqCst);
            }
            self.persist()?;
            match self.cancel_failure {
                0 => Ok(()),
                1 => Err(ActorError::Backend),
                _ => panic!("ACTOR_FIXTURE_CANCEL_PANIC"),
            }
        }
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        fn shared_writer_lane_idle(&mut self) -> bool {
            self.handoff
                .as_ref()
                .is_some_and(|handoff| !handoff.pending.load(Ordering::SeqCst))
        }
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        fn shared_writer_source(
            &mut self,
        ) -> crate::Result<crate::native_session::shared_writer::Source> {
            self.handoff
                .as_ref()
                .unwrap()
                .source_calls
                .fetch_add(1, Ordering::SeqCst);
            // Orderly shutdown must not revoke this source before its real
            // callback rechecks lifecycle/CURRENT. No financial Source is
            // constructed by this component backend.
            if !self.handoff.as_ref().unwrap().authority.active() {
                return Err(crate::WalletError::RecoveryGuarded);
            }
            Err(crate::WalletError::Crypto)
        }
    }
    fn unprepared_model(directory: &Directory) -> Model {
        Model {
            record: directory.record(),
            pool: None,
            selected: false,
            cancelled: 0,
            cancel_failure: 0,
            jobs: Arc::new(JobSignals::default()),
            writer: None,
            #[cfg(all(
                feature = "wallet-accounts-candidate",
                feature = "pndr-local-network-candidate",
                target_os = "linux"
            ))]
            handoff: None,
        }
    }

    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    #[test]
    fn retired_native_swap_stop_preserves_session_only_after_healthy_join() {
        use crate::interactive_authority::{
            InteractiveAuthority, NativeSwapLeaseCheck, NativeSwapSelectionLease,
        };

        for (cancel_failure, ordinary_stop) in [(0, false), (1, false), (2, false), (0, true)] {
            let directory = Directory::fresh();
            let authority = InteractiveAuthority::new([43; 32], true, [44; 32]).unwrap();
            let session = authority
                .open_session_if(&authority.authentication_stamp().unwrap())
                .unwrap();
            let lease: NativeSwapLeaseCheck = Arc::new(|| {
                let open = || fs::File::open("/dev/null").map_err(|_| crate::WalletError::Io);
                Ok(NativeSwapSelectionLease::new(open()?, open()?))
            });
            authority
                .bind_native_swap_selection(&session, lease.clone())
                .unwrap();
            let mut model = unprepared_model(&directory);
            model.cancel_failure = cancel_failure;
            model.handoff = Some(Arc::new(HandoffState {
                pending: AtomicBool::new(false),
                source_calls: AtomicUsize::new(0),
                authority: authority.clone(),
            }));
            let actor = RuntimeActor::start(&directory.socket(), model).unwrap();
            let retirement = authority
                .retire_native_swap_selection(&session, &lease)
                .unwrap();
            let report = if ordinary_stop {
                actor.shutdown()
            } else {
                actor.shutdown_for_retired_native_swap(retirement)
            }
            .unwrap();
            assert_eq!(report.result.is_ok(), cancel_failure == 0);
            assert_eq!(
                authority.check_session(&session).is_ok(),
                cancel_failure == 0 && !ordinary_stop
            );
            assert!(authority.lease_selected_native_swap().is_err());
            assert_eq!(fs::read(directory.record()).unwrap(), vec![0, 1]);
            directory.check_closed();
        }
    }

    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    #[test]
    fn writer_handoff_refuses_pre_cleanup_pending_work_even_when_cleanup_clears_it() {
        for (pending, external_lock) in [(true, false), (false, false), (false, true)] {
            let directory = Directory::fresh();
            let authority =
                crate::interactive_authority::InteractiveAuthority::new([41; 32], true, [42; 32])
                    .unwrap();
            let session = authority
                .open_session_if(&authority.authentication_stamp().unwrap())
                .unwrap();
            let wire = authority.session_wire(&session).unwrap();
            let state = Arc::new(HandoffState {
                pending: AtomicBool::new(pending),
                source_calls: AtomicUsize::new(0),
                authority,
            });
            let mut model = unprepared_model(&directory);
            model.handoff = Some(state.clone());
            let (entered, entering) = mpsc::sync_channel(1);
            let (release, released) = mpsc::sync_channel(1);
            let probe = Arc::new(ShutdownProbe {
                window: ShutdownWindow::Authorization,
                need_job: false,
                fault: ShutdownFault::None,
                armed: AtomicBool::new(true),
                idle_panic: AtomicBool::new(false),
                entered,
                release: Mutex::new(released),
            });
            let cleanup = Cleanup {
                release,
                jobs: model.jobs.clone(),
            };
            let actor =
                RuntimeActor::start_inner(&directory.socket(), model, |_| Ok(()), Some(probe))
                    .unwrap();
            entering.recv_timeout(SHUTDOWN_TEST_WAIT).unwrap();
            let (queued_reply, queued_result) = mpsc::sync_channel(1);
            actor
                .channels
                .control
                .send(ActorMessage {
                    command: TypedRuntimeCommand::Status,
                    reply: queued_reply,
                    authorization: Some(wire),
                })
                .unwrap();
            let transferred = Arc::new(AtomicBool::new(false));
            let callback = transferred.clone();
            let stopping = actor.stopping.clone();
            let result = thread::scope(|scope| {
                let shutdown = scope.spawn(move || {
                    actor.shutdown_for_writer_handoff(move |_| {
                        callback.store(true, Ordering::SeqCst);
                        Ok(())
                    })
                });
                let deadline = Instant::now() + SHUTDOWN_TEST_WAIT;
                while !stopping.load(Ordering::Acquire) {
                    assert!(Instant::now() < deadline, "HANDOFF_STOP_NOT_SET");
                    thread::yield_now();
                }
                assert!(state.authority.check_session(&session).is_ok());
                if external_lock {
                    state.authority.revoke();
                    assert!(state.authority.check_session(&session).is_err());
                }
                cleanup.release.try_send(()).unwrap();
                shutdown.join().unwrap()
            });
            match (pending, external_lock, result) {
                (true, _, Err(crate::WalletError::RecoveryGuarded))
                | (false, true, Err(crate::WalletError::RecoveryGuarded))
                | (false, false, Err(crate::WalletError::Crypto)) => (),
                (_, _, result) => panic!("UNEXPECTED_HANDOFF_ADMISSION {result:?}"),
            }
            assert_eq!(
                state.source_calls.load(Ordering::SeqCst),
                usize::from(!pending)
            );
            assert!(!state.pending.load(Ordering::SeqCst));
            assert!(!state.authority.active());
            assert!(
                queued_result
                    .recv_timeout(SHUTDOWN_TEST_WAIT)
                    .unwrap()
                    .status
                    == ResponseStatus::Refused
            );
            assert!(!transferred.load(Ordering::SeqCst));
            assert!(!cleanup.jobs.state.lock().unwrap().entered);
            assert_eq!(fs::read(directory.record()).unwrap(), vec![0, 1]);
            directory.check_closed();
        }
    }
    #[test]
    fn startup_stale_normal_socket_prevents_preparation() {
        let d = Directory::fresh();
        drop(UnixListener::bind(d.socket()).unwrap());
        fs::set_permissions(d.socket(), fs::Permissions::from_mode(0o600)).unwrap();
        let original = fs::symlink_metadata(d.socket()).unwrap();
        let calls = AtomicUsize::new(0);
        let result =
            RuntimeActor::start_with_preparation(&d.socket(), unprepared_model(&d), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
        assert!(matches!(result, Err(ActorError::Ipc)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let retained = fs::symlink_metadata(d.socket()).unwrap();
        assert!(retained.file_type().is_socket());
        assert_eq!(
            (retained.dev(), retained.ino()),
            (original.dev(), original.ino())
        );
        assert!(!d.path.join("actor.sock.control").exists());
        assert_eq!(fs::read(d.record()).unwrap(), vec![0, 1]);
    }
    #[test]
    fn startup_stale_control_socket_prevents_preparation_and_removes_only_owned_normal() {
        let d = Directory::fresh();
        let control = d.path.join("actor.sock.control");
        drop(UnixListener::bind(&control).unwrap());
        fs::set_permissions(&control, fs::Permissions::from_mode(0o600)).unwrap();
        let original = fs::symlink_metadata(&control).unwrap();
        let calls = AtomicUsize::new(0);
        let result =
            RuntimeActor::start_with_preparation(&d.socket(), unprepared_model(&d), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Ok(())
            });
        assert!(matches!(result, Err(ActorError::Ipc)));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        assert!(!d.socket().exists());
        let retained = fs::symlink_metadata(&control).unwrap();
        assert!(retained.file_type().is_socket());
        assert_eq!(
            (retained.dev(), retained.ino()),
            (original.dev(), original.ino())
        );
        assert_eq!(fs::read(d.record()).unwrap(), vec![0, 1]);
    }
    #[test]
    fn startup_preparation_runs_once_after_both_sockets_bind_before_actor() {
        let d = Directory::fresh();
        let calls = AtomicUsize::new(0);
        let actor =
            RuntimeActor::start_with_preparation(&d.socket(), unprepared_model(&d), |model| {
                assert!(
                    fs::symlink_metadata(d.socket())
                        .unwrap()
                        .file_type()
                        .is_socket()
                );
                assert!(
                    fs::symlink_metadata(d.path.join("actor.sock.control"))
                        .unwrap()
                        .file_type()
                        .is_socket()
                );
                assert_eq!(calls.fetch_add(1, Ordering::SeqCst), 0);
                model.selected = true;
                Ok(())
            })
            .unwrap();
        let report = actor.shutdown().unwrap();
        assert_eq!(report.result, Ok(()));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(
            report.stats.proof_jobs_started + report.stats.network_jobs_started,
            0
        );
        assert_eq!(fs::read(d.record()).unwrap(), vec![1, 1]);
        d.check_closed();
    }
    #[test]
    fn startup_preparation_failure_cancels_backend_and_removes_owned_sockets() {
        let d = Directory::fresh();
        let calls = AtomicUsize::new(0);
        let result =
            RuntimeActor::start_with_preparation(&d.socket(), unprepared_model(&d), |_| {
                calls.fetch_add(1, Ordering::SeqCst);
                Err(ActorError::Backend)
            });
        assert!(matches!(result, Err(ActorError::Backend)));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(fs::read(d.record()).unwrap(), vec![0, 1]);
        d.check_closed();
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
            #[cfg(all(
                feature = "wallet-accounts-candidate",
                feature = "pndr-local-network-candidate",
                target_os = "linux"
            ))]
            handoff: None,
        };
        let actor =
            RuntimeActor::start_inner(&d.socket(), model, |_| Ok(()), Some(probe.clone())).unwrap();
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
    #[ignore = "disposable S08 supervisor/PID namespace rehearsal only; no wallet or chain"]
    fn namespace_stop_rehearsal() {
        let root = std::path::PathBuf::from(std::env::var_os("CEC_SWAPS_S08_ROOT").unwrap());
        assert!(root.starts_with(std::env::temp_dir()));
        assert_eq!(fs::canonicalize(&root).unwrap(), root);
        assert_eq!(
            fs::read(root.join("nonfinancial-fixture")).unwrap(),
            b"S08_STOP_DISPOSABLE"
        );
        let context = runtime_ipc::OwnerStopContext::from_env()
            .unwrap()
            .expect("guest session");
        assert_eq!(context.phase, "snapshot");
        assert_eq!(context.owner, 0);
        let socket = root.join("owner-0.sock");
        if std::env::var("CEC_SWAPS_S08_PHASE").unwrap() == "owner-stop" {
            let reply = context.stop(&root).unwrap();
            assert!(reply.status == ResponseStatus::Stopped);
        } else {
            let record = root.join("synthetic.state");
            let jobs = Arc::new(JobSignals::default());
            let (entered, entered_rx) = mpsc::sync_channel(1);
            let (release, release_rx) = mpsc::sync_channel(1);
            let probe = Arc::new(ShutdownProbe {
                window: ShutdownWindow::Emergency,
                need_job: true,
                fault: ShutdownFault::None,
                armed: AtomicBool::new(true),
                idle_panic: AtomicBool::new(false),
                entered,
                release: Mutex::new(release_rx),
            });
            let model = Model {
                record: record.clone(),
                pool: Some(Pool::Network),
                selected: false,
                cancelled: 0,
                cancel_failure: 0,
                jobs: jobs.clone(),
                writer: None,
                #[cfg(all(
                    feature = "wallet-accounts-candidate",
                    feature = "pndr-local-network-candidate",
                    target_os = "linux"
                ))]
                handoff: None,
            };
            let actor = RuntimeActor::start_inner(&socket, model, |_| Ok(()), Some(probe)).unwrap();
            entered_rx.recv_timeout(SHUTDOWN_TEST_WAIT).unwrap();
            jobs.wait_entered();
            context.bind(&root).unwrap();
            // Owner/session confusion cannot select another serving actor.
            let mut wrong = context.clone();
            wrong.owner = 1;
            assert!(wrong.stop(&root).is_err());
            wrong = context.clone();
            wrong.session = "00".repeat(16);
            assert!(wrong.stop(&root).is_err());
            // Intake is genuinely in progress at cutoff: the nonfinancial
            // receive worker cannot finish until the real Stop is admitted.
            assert!(!jobs.delivered.load(Ordering::Acquire));
            let mut ready = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join("actor-ready"))
                .unwrap();
            ready.write_all(b"READY").unwrap();
            ready.sync_all().unwrap();
            let (admitted, changed) = &runtime_ipc::TEST_STOP_ADMISSIONS;
            let (admitted, timeout) = changed
                .wait_timeout_while(admitted.lock().unwrap(), SHUTDOWN_TEST_WAIT, |count| {
                    *count == 0
                })
                .unwrap();
            assert!(*admitted == 1 && !timeout.timed_out());
            drop(admitted);
            jobs.release();
            let until = Instant::now() + SHUTDOWN_TEST_WAIT;
            while !jobs.delivered.load(Ordering::Acquire) {
                assert!(Instant::now() < until);
                thread::yield_now();
            }
            release.send(()).unwrap();
            let report = actor.join().unwrap();
            let value = serde_json::json!({"schema":"cec-s08-nonfinancial-stop-rehearsal-v1",
                "healthy":report.result.is_ok(),"owner":context.owner,"active_intake_at_cutoff":true,
                "wrong_owner_refused":true,"stale_session_refused":true,
                "proof_jobs_started":report.stats.proof_jobs_started,
                "network_jobs_started":report.stats.network_jobs_started,"unfinished_workers":report.stats.unfinished_workers,
                "worker_failures":report.stats.worker_failures,"emergency_commands":report.stats.emergency_commands,
                "deferred_results_retained":report.stats.deferred_results_retained});
            let mut output = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .open(root.join("actor-report.json"))
                .unwrap();
            output
                .write_all(&serde_json::to_vec(&value).unwrap())
                .unwrap();
            output.sync_all().unwrap();
            assert!(report.result.is_ok());
            assert_eq!(
                fs::read(record.with_extension("completed")).unwrap(),
                vec![1]
            );
            assert_eq!(fs::read(record).unwrap(), vec![1, 1]);
            assert_eq!(report.stats.deferred_results_retained, 1);
            assert!(!socket.exists());
        }
        println!("SWAPS_S08_PHASE_PASS");
    }
    #[test]
    fn shutdown_between_false_sample_and_real_worker_health_is_orderly() {
        assert_eq!(
            owner_stop(ShutdownWindow::Health, ShutdownFault::None, false, None, 0).result,
            Ok(())
        );
    }
    #[test]
    fn shutdown_retains_available_selected_result_before_cancelling_ticket() {
        let (d, actor, _, entered, cleanup) = start(
            ShutdownWindow::Completion,
            ShutdownFault::None,
            true,
            Some(Pool::Proof),
            0,
        );
        entered.recv_timeout(SHUTDOWN_TEST_WAIT).unwrap();
        cleanup.jobs.wait_entered();
        cleanup.jobs.release();
        let until = Instant::now() + SHUTDOWN_TEST_WAIT;
        while !cleanup.jobs.delivered.load(Ordering::Acquire) {
            assert!(Instant::now() < until);
            thread::yield_now();
        }
        // The actual completion is already in the reserved queue. Shutdown
        // must preserve it before cancellation removes the selected ticket.
        actor.stopping.store(true, Ordering::Release);
        cleanup.release.try_send(()).unwrap();
        let report = actor.join().unwrap();
        assert_eq!(report.result, Ok(()));
        assert_eq!(report.stats.results_applied, 0);
        assert_eq!(report.stats.deferred_results_retained, 1);
        assert_eq!(
            fs::read(d.record().with_extension("completed")).unwrap(),
            vec![1]
        );
        assert_eq!(fs::read(d.record()).unwrap(), vec![1, 1]);
        d.check_closed();
    }
    #[test]
    fn shutdown_after_durable_selection_before_handoff_never_starts_the_worker() {
        for (window, pool) in [
            (ShutdownWindow::ProofSend, Pool::Proof),
            (ShutdownWindow::NetworkSend, Pool::Network),
        ] {
            // owner_stop also asserts the actual durable selected/intent byte
            // remains set and cancellation occurs exactly once.
            let report = owner_stop(window, ShutdownFault::None, false, Some(pool), 0);
            assert_eq!(report.result, Ok(()));
            assert_eq!(report.stats.proof_jobs_dispatched, 0);
            assert_eq!(report.stats.network_jobs_dispatched, 0);
            assert_eq!(report.stats.proof_jobs_started, 0);
            assert_eq!(report.stats.network_jobs_started, 0);
        }
    }
    #[test]
    fn shutdown_does_not_wait_for_an_unfinished_proof_or_release_its_intent() {
        let d = Directory::fresh();
        let jobs = Arc::new(JobSignals::default());
        let mut model = unprepared_model(&d);
        model.pool = Some(Pool::Proof);
        model.jobs = jobs.clone();
        let actor = RuntimeActor::start(&d.socket(), model).unwrap();
        jobs.wait_entered();
        let started = Instant::now();
        let report = actor.shutdown().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        assert_eq!(report.result, Ok(()));
        assert_eq!(report.stats.unfinished_workers, 1);
        assert_eq!(report.stats.results_applied, 0);
        assert_eq!(fs::read(d.record()).unwrap(), vec![1, 1]);
        assert!(!d.record().with_extension("completed").exists());
        jobs.release();
        d.check_closed();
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

#[cfg(test)]
mod late_read_tests {
    use super::*;
    use crate::runtime_ipc::{StatusPayload, SyncPhase};
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        time::{Instant, SystemTime, UNIX_EPOCH},
    };

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn ordinary_balance_reads_require_new_owner_acquisition() {
        let command = TypedRuntimeCommand::OrdinaryBalances;
        assert!(LateReadKey::command(&command).is_none());
        assert!(crate::native_chain_trust::requires_current(&command));
        assert!(
            crate::interactive_authority::classify(&command)
                == crate::interactive_authority::ActionClass::Read
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn disclosure_reads_never_enter_late_observation_cache() {
        let selector = crate::pndr_disclosure::DisclosureSelector::Outgoing {
            workflow_id: [1; 16],
            output_index: 0,
            include_change: false,
        };
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::DisclosurePreview {
                selector: selector.clone()
            })
            .is_none()
        );
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::DisclosureExport {
                selector: selector.clone(),
                preview_digest: [2; 32]
            })
            .is_none()
        );
        let request = crate::pndr_control::ControlRequest {
            selector: selector.clone(),
            mode: crate::pndr_control::ControlMode::ControlOnly,
            challenge: [4; 32],
        };
        for command in [
            TypedRuntimeCommand::ControlPreview {
                request: request.clone(),
            },
            TypedRuntimeCommand::ControlStart {
                request,
                preview_digest: [5; 32],
                token: [6; 32],
            },
            TypedRuntimeCommand::ControlCollect { token: [6; 32] },
            TypedRuntimeCommand::ControlCancel { token: [6; 32] },
        ] {
            assert!(LateReadKey::command(&command).is_none());
        }
        let snapshot = crate::pndr_snapshot::SnapshotRequest {
            selectors: vec![selector.clone()],
            assets: vec![[7; 32]],
            creation_start: 1,
            creation_end: 1,
            cut_height: 1,
            mode: crate::pndr_snapshot::SnapshotMode::ReceiptOnly,
            challenge: None,
            owner_asserted: false,
        };
        for command in [
            TypedRuntimeCommand::SnapshotPreview {
                request: snapshot.clone(),
            },
            TypedRuntimeCommand::SnapshotStart {
                request: snapshot,
                preview_digest: [5; 32],
                token: [6; 32],
            },
            TypedRuntimeCommand::SnapshotCollect { token: [6; 32] },
            TypedRuntimeCommand::SnapshotCancel { token: [6; 32] },
        ] {
            assert!(LateReadKey::command(&command).is_none());
        }
        let mut snapshot_response = RuntimeResponse::new(ResponseStatus::Observed);
        snapshot_response.snapshot_job = Some(crate::pndr_snapshot::SnapshotJobResponse {
            token: [6; 32],
            preview_digest: [5; 32],
            state: crate::pndr_snapshot::SnapshotJobState::Pending,
            bundle: vec![],
        });
        assert!(LateObservation::capture(LateReadKey::Status, snapshot_response).is_none());
        let mut private_response = RuntimeResponse::new(ResponseStatus::Observed);
        private_response.control_job = Some(crate::pndr_control::ControlJobResponse {
            token: [6; 32],
            preview_digest: [5; 32],
            state: crate::pndr_control::ControlJobState::Pending,
            attachment: vec![],
        });
        assert!(LateObservation::capture(LateReadKey::Status, private_response).is_none());
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.disclosure_export = Some(crate::pndr_disclosure::DisclosureExport {
            selector,
            preview_digest: [2; 32],
            record: vec![3; 274],
        });
        assert!(LateObservation::capture(LateReadKey::Status, response).is_none());
    }

    struct Model {
        calls: Arc<AtomicUsize>,
        slow: Arc<AtomicBool>,
        turns: Arc<AtomicUsize>,
        job: Arc<AtomicBool>,
        busy: bool,
        generation: u64,
        entered: SyncSender<()>,
        release: Receiver<()>,
        applied: SyncSender<()>,
        #[cfg(feature = "pndr-send-candidate")]
        completed_discovery: Option<(u16, u16)>,
        #[cfg(feature = "pndr-send-candidate")]
        discovery_passes: Arc<AtomicUsize>,
    }
    fn status(generation: u64) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.payload = Some(StatusPayload {
            generation,
            verified_height: 7,
            private_scan_height: 7,
            pending_commands: 0,
            paused: false,
            sync_phase: SyncPhase::VerifiedTarget,
            seed_only_guard: false,
            contradiction_guard: false,
            requested_target_height: Some(7),
            untrusted_target_height: None,
        });
        response
    }
    #[cfg(feature = "pndr-send-candidate")]
    fn contact(root: &str, generation: u64) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(crate::pndr_api::Response::Contact {
            contact: crate::pndr_api::ContactView {
                root_hex: root.into(),
                label: format!("generation-{generation}"),
                bundle_id_hex: "22".repeat(32),
                policy_commitment_hex: "33".repeat(32),
                bundle_generation: 1,
                valid_until: 100,
            },
        });
        response
    }
    #[cfg(feature = "pndr-send-candidate")]
    fn outgoing(command: &str) -> RuntimeResponse {
        use crate::pndr_api::*;
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(command.into());
        response.contact_payment = Some(Response::Operation {
            operation: ActivityItem {
                activity_id: format!("outgoing:{command}"),
                direction: ActivityDirection::Outgoing,
                command_id: Some(command.into()),
                original_request_sha256_hex: None,
                sender_identity: SenderIdentity::Unverified,
                transaction_id_hex: Some("22".repeat(32)),
                supply: None,
                contribution: None,
                reserve_only: false,
                legs: vec![PaymentLeg {
                    root_hex: "33".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 1,
                }],
                fee: Some(7),
                request_id: None,
                financial: FinancialState::VerifiedFinal,
                delivery: DeliveryState::Protected,
                protection: ProtectionState::Protected,
                initial_protection: InitialProtection::Established,
                display: DisplayState::Sent,
                freshness: Freshness::Current,
                verified_height: 7,
            },
        });
        response
    }
    #[cfg(feature = "pndr-send-candidate")]
    fn quote(command: &crate::pndr_api::Command, generation: u64) -> RuntimeResponse {
        use crate::pndr_api::{Command, Quote, QuoteLeg, Response, ServiceAllowance};
        let Command::Quote {
            legs,
            fee,
            memo,
            request_id,
        } = command
        else {
            panic!("LATE_QUOTE_FIXTURE_COMMAND");
        };
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(Response::Quote {
            quote: Quote {
                admission: None,
                quote_id: "55".repeat(32),
                legs: legs
                    .iter()
                    .cloned()
                    .map(|payment| QuoteLeg {
                        payment,
                        bundle_id_hex: "22".repeat(32),
                        policy_commitment_hex: "33".repeat(32),
                        bundle_generation: 1,
                    })
                    .collect(),
                reviewed_changes: None,
                sender_bundle_id_hex: "44".repeat(32),
                sender_policy_commitment_hex: "aa".repeat(32),
                sender_bundle_generation: 1,
                network_hex: "66".repeat(32),
                config_hex: "77".repeat(32),
                profile_hex: "88".repeat(32),
                genesis_hex: "99".repeat(32),
                fee: *fee,
                memo: memo.clone(),
                request_id: request_id.clone(),
                valid_until: 100 + generation,
                service_allowance: ServiceAllowance::Covered,
            },
        });
        response
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn staking_status(generation: u64) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(serde_json::json!({
            "schema":"cec-dpos-owner-status-v1", "freshness":"current", "height":7 + generation,
            "claims":[{"claim":"11".repeat(32), "class":cec_nam::dpos::Class::Active as u8,
                "units":crate::dpos_owner::lifetime_value(cec_nam::dpos::MAX_CLAIM_SHARES), "pool":"22".repeat(32),
                "effective_height":7, "locked":false,
                "exposures":[{"history":"33".repeat(32),
                    "basis":crate::dpos_owner::lifetime_value(u128::from(u64::MAX) + 1),
                    "accounted":0, "paid":0, "debt":0}]}],
            "plans":[{"plan":"44".repeat(32), "tx":"55".repeat(32), "confirmed":null,
                "proof_started":true, "action":9, "source":"66".repeat(32),
                "inputs":["11".repeat(32)], "nullifiers":["77".repeat(32)], "outputs":["88".repeat(32)],
                "submission_reply":{"plan":"44".repeat(32), "transaction":"55".repeat(32),
                    "candidate_sha256":"99".repeat(32),
                    "submission":{"status":"PENDING_UNKNOWN", "tx_id_hex":"55".repeat(32)}}}],
            "reserve_results":[{"plan":"aa".repeat(32), "transaction":"bb".repeat(32), "index":0,
                "binding":"cc".repeat(32), "profile":"dd".repeat(32), "nam_context":"ee".repeat(32),
                "identity":"ff".repeat(32), "source":"11".repeat(32), "statement":"22".repeat(32),
                "pool":"33".repeat(32), "predecessor":0, "applied_height":5, "applied_seconds":100,
                "applied_nanos":0, "block":"44".repeat(32), "origin":"55".repeat(32), "origin_height":4,
                "amount":10, "units":10, "outcome":"POSITIVE", "realized_height":null}]
        }));
        response
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn staking_confirmation(plan: &str, generation: u64) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(serde_json::json!({
            "schema":"cec-dpos-confirmation-observation-v1", "freshness":"current",
            "completed":true, "plan":plan, "transaction":"55".repeat(32),
            "height":7 + generation, "action":9, "outputs":1, "payout_atoms":0,
            "payout_nullifier":null, "reserve_result":null
        }));
        response
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn original_close() -> crate::dpos_owner::Command {
        crate::dpos_owner::Command::Close {
            fee: 1,
            claim: "11".repeat(32),
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        }
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn staking_preparation(
        original: &crate::dpos_owner::Command,
        generation: u64,
    ) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(serde_json::json!({
            "schema":"cec-dpos-retained-preparation-v1", "freshness":"current", "audited":true, "retained":true,
            "plan":"44".repeat(32), "action":7, "original":original,
            "inputs":["22".repeat(32)], "input_claims":["11".repeat(32)], "outputs":["33".repeat(32)],
            "fee":1, "payout_atoms":0, "funding_inputs":["bb".repeat(32)],
            "owner":"55".repeat(32), "binding":"66".repeat(32), "profile":"77".repeat(32),
            "nam_context":"88".repeat(32), "policy":"99".repeat(32), "transaction":"aa".repeat(32),
            "proof_started":true, "confirmed":null, "included":[7 + generation,0], "original_advice_available":false
        }));
        response
    }
    fn assert_status_observation(response: RuntimeResponse, generation: u64, cached: bool) {
        assert!(response.status == ResponseStatus::Observed);
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(staking) = response.staking {
            let mut expected = if staking["schema"] == "cec-dpos-confirmation-observation-v1" {
                staking_confirmation(&"44".repeat(32), generation)
                    .staking
                    .unwrap()
            } else if staking["schema"] == "cec-dpos-retained-preparation-v1" {
                staking_preparation(&original_close(), generation)
                    .staking
                    .unwrap()
            } else {
                staking_status(generation).staking.unwrap()
            };
            expected["freshness"] = serde_json::json!(if cached { "cached" } else { "current" });
            assert_eq!(staking, expected);
            return;
        }
        let payload = response.payload.unwrap();
        assert_eq!(payload.generation, generation);
        assert!(
            payload.sync_phase
                == if cached {
                    SyncPhase::Cached
                } else {
                    SyncPhase::VerifiedTarget
                }
        );
    }

    impl Backend for Model {
        type ProofJob = ();
        type NetworkJob = ();
        type ProofResult = ();
        type NetworkResult = ();
        fn before_actor_turn(&mut self) -> Result<(), ActorError> {
            self.turns.fetch_add(1, Ordering::SeqCst);
            Ok(())
        }
        fn retain_late_observations(&self) -> bool {
            !self.busy && !self.job.load(Ordering::SeqCst)
        }
        fn execute(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
            #[cfg(feature = "pndr-send-candidate")]
            if let TypedRuntimeCommand::CommandStatus { command_id }
            | TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { command_id },
            } = &request.command
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(outgoing(command_id));
            }
            #[cfg(feature = "pndr-send-candidate")]
            if let TypedRuntimeCommand::ContactPayment {
                operation: operation @ crate::pndr_api::Command::Quote { .. },
            } = &request.command
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(quote(operation, self.generation));
            }
            #[cfg(feature = "pndr-send-candidate")]
            if let TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Contact { root_hex },
            } = &request.command
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(contact(root_hex, self.generation));
            }
            #[cfg(feature = "pndr-send-candidate")]
            if matches!(
                &request.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Discover { .. }
                }
            ) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                // Match the production one-shot completed-result consumption:
                // take it before blocking long enough to lose the real reply.
                if let Some((new_requests, new_payments)) = self.completed_discovery.take() {
                    if self.slow.swap(false, Ordering::SeqCst) {
                        self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                        self.release
                            .recv_timeout(Duration::from_secs(5))
                            .map_err(|_| ActorError::Backend)?;
                    }
                    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                    response.contact_payment = Some(crate::pndr_api::Response::Discovery {
                        new_requests,
                        new_payments,
                    });
                    return Ok(response);
                }
                self.discovery_passes.fetch_add(1, Ordering::SeqCst);
                return Ok(RuntimeResponse::new(ResponseStatus::Accepted));
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if let TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupPreparation { original },
            } = &request.command
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(staking_preparation(original, self.generation));
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if let TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan },
            } = &request.command
            {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(staking_confirmation(plan, self.generation));
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if matches!(
                &request.command,
                TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Status
                }
            ) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                return Ok(staking_status(self.generation));
            }
            if matches!(request.command, TypedRuntimeCommand::Status) {
                self.calls.fetch_add(1, Ordering::SeqCst);
                if self.slow.swap(false, Ordering::SeqCst) {
                    self.entered.try_send(()).map_err(|_| ActorError::Backend)?;
                    self.release
                        .recv_timeout(Duration::from_secs(5))
                        .map_err(|_| ActorError::Backend)?;
                }
                Ok(status(self.generation))
            } else {
                self.generation += 1;
                #[cfg(feature = "pndr-send-candidate")]
                if matches!(request.command, TypedRuntimeCommand::Resume) {
                    self.completed_discovery = Some((0, 1));
                }
                Ok(RuntimeResponse::new(ResponseStatus::Observed))
            }
        }
        fn select_work(&mut self, pool: Pool) -> Result<Option<WorkJob<(), ()>>, ActorError> {
            if pool == Pool::Network && self.job.swap(false, Ordering::SeqCst) {
                self.busy = true;
                return Ok(Some(WorkJob::Network {
                    ticket: JobTicket {
                        scope: TicketScope::Durable,
                        id: [1; 32],
                        generation: 1,
                    },
                    job: (),
                }));
            }
            Ok(None)
        }
        fn prove(_: ()) -> Result<(), WorkerError> {
            Ok(())
        }
        fn network(_: ()) -> Result<(), WorkerError> {
            Ok(())
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<(), ()>,
        ) -> Result<Apply, ActorError> {
            self.generation += 1;
            self.busy = false;
            self.applied.try_send(()).map_err(|_| ActorError::Backend)?;
            Ok(Apply::Applied)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> Result<(), ActorError> {
            self.busy = false;
            Ok(())
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> Result<(), ActorError> {
            Ok(())
        }
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn passive_original_has_read_authority_and_cannot_enter_the_late_cache() {
        let command = TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::ObserveOriginal {
                command_id: "11".repeat(16),
                original_request_sha256_hex: "22".repeat(32),
            },
        };
        assert!(
            crate::interactive_authority::classify(&command)
                == crate::interactive_authority::ActionClass::Read
        );
        assert!(!crate::native_chain_trust::requires_current(&command));
        assert!(LateReadKey::command(&command).is_none());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn slow_uncacheable_status_and_discovery_complete_through_real_ipc() {
        let commands = [
            TypedRuntimeCommand::Status,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Discover { limit: 1 },
            },
            TypedRuntimeCommand::CommandStatus {
                command_id: "11".repeat(16),
            },
        ];
        for (index, command) in commands.into_iter().enumerate() {
            let root = std::env::temp_dir().join(format!(
                "cec-slow-read-{}-{index}-{}",
                std::process::id(),
                SystemTime::now()
                    .duration_since(UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let socket = root.join("a.sock");
            let calls = Arc::new(AtomicUsize::new(0));
            let (entered, entered_rx) = mpsc::sync_channel(1);
            let (release, release_rx) = mpsc::sync_channel(1);
            let (applied, _) = mpsc::sync_channel(1);
            let actor = RuntimeActor::start(
                &socket,
                Model {
                    calls: calls.clone(),
                    slow: Arc::new(AtomicBool::new(true)),
                    turns: Arc::new(AtomicUsize::new(0)),
                    job: Arc::new(AtomicBool::new(false)),
                    busy: true, // Production cache retention is unavailable during work.
                    generation: 0,
                    entered,
                    release: release_rx,
                    applied,
                    completed_discovery: Some((0, 1)),
                    discovery_passes: Arc::new(AtomicUsize::new(0)),
                },
            )
            .unwrap();
            let call = thread::spawn(move || runtime_ipc::call(&socket, command).unwrap());
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Exceed both former actor800ms and client1800ms waits with the
            // backend gated; success cannot come from a completed/cached reply.
            thread::sleep(Duration::from_millis(2200));
            assert!(!call.is_finished());
            release.try_send(()).unwrap();
            let response = call.join().unwrap();
            assert!(response.status == ResponseStatus::Observed);
            assert!(response.error_code.is_none());
            if index == 0 {
                assert!(response.payload.unwrap().valid());
            } else if index == 1 {
                assert!(matches!(
                    response.contact_payment,
                    Some(crate::pndr_api::Response::Discovery {
                        new_requests: 0,
                        new_payments: 1
                    })
                ));
            } else {
                assert!(response.contact_payment.unwrap().valid_for(
                    &crate::pndr_api::Command::Query {
                        command_id: "11".repeat(16),
                    }
                ));
            }
            assert_eq!(calls.load(Ordering::SeqCst), 1);
            assert!(actor.shutdown().unwrap().result.is_ok());
            fs::remove_dir_all(root).unwrap();
        }
    }

    #[test]
    fn actual_late_status_is_cached_once_and_invalidated_by_command_and_worker() {
        late_status_actor(TypedRuntimeCommand::Status);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn actual_late_staking_status_is_cached_once_and_invalidated_by_command_and_worker() {
        late_status_actor(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Status,
        });
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn actual_late_confirmation_lookup_is_once_and_invalidated_by_command_and_worker() {
        late_status_actor(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupConfirmation {
                plan: "44".repeat(32),
            },
        });
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn actual_late_preparation_lookup_is_once_and_invalidated_by_command_and_worker() {
        late_status_actor(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::LookupPreparation {
                original: Box::new(original_close()),
            },
        });
    }
    fn late_status_actor(command: TypedRuntimeCommand) {
        let root = std::env::temp_dir().join(format!(
            "cec-late-read-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicBool::new(true));
        let turns = Arc::new(AtomicUsize::new(0));
        let job = Arc::new(AtomicBool::new(false));
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let (applied, applied_rx) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Model {
                calls: calls.clone(),
                slow: slow.clone(),
                turns: turns.clone(),
                job: job.clone(),
                busy: false,
                generation: 0,
                entered,
                release: release_rx,
                applied,
                #[cfg(feature = "pndr-send-candidate")]
                completed_discovery: None,
                #[cfg(feature = "pndr-send-candidate")]
                discovery_passes: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap();
        let channels = actor.channels();
        let lane = if matches!(&command, TypedRuntimeCommand::Status) {
            &channels.control
        } else {
            &channels.normal
        };
        let late = || {
            slow.store(true, Ordering::SeqCst);
            let (reply, receiver) = mpsc::sync_channel(1);
            drop(receiver);
            lane.try_send(ActorMessage {
                authorization: None,
                command: command.clone(),
                reply,
            })
            .unwrap_or_else(|_| panic!("LATE_STATUS_DELIVERY"));
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Model a lost receiver directly; the real Status reply budget is
            // longer than this test-owned gate. Cache retrieval still uses IPC.
            let turn = turns.load(Ordering::SeqCst);
            release.try_send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while turns.load(Ordering::SeqCst) <= turn {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
        };
        late();
        let (gone, receiver) = mpsc::sync_channel(1);
        drop(receiver);
        assert!(
            lane.try_send(ActorMessage {
                authorization: None,
                command: command.clone(),
                reply: gone,
            })
            .is_ok()
        );
        let cached = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert_status_observation(cached, 0, true);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let fresh = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert_status_observation(fresh, 0, false);
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        late();
        runtime_ipc::call(&socket, TypedRuntimeCommand::Resume).unwrap();
        let fresh = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert_status_observation(fresh, 1, false);
        assert_eq!(calls.load(Ordering::SeqCst), 4);

        late();
        job.store(true, Ordering::SeqCst);
        applied_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let fresh = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert_status_observation(fresh, 2, false);
        assert_eq!(calls.load(Ordering::SeqCst), 6);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_preparation_lookup_binds_exact_original_and_refuses_mutations_and_absence() {
        use crate::dpos_owner::{Command, preparation_observation_key};
        let original = original_close();
        let key =
            || LateReadKey::StakingPreparation(preparation_observation_key(&original).unwrap());
        let response = staking_preparation(&original, 0);
        assert_eq!(
            LateObservation::capture(key(), response.clone())
                .unwrap()
                .response
                .staking
                .unwrap()["freshness"],
            "cached"
        );
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::Staking {
                operation: original.clone()
            })
            .is_none()
        );
        for changed in [
            Command::Close {
                fee: 2,
                claim: "11".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Close {
                fee: 1,
                claim: "cc".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Redeem {
                fee: 1,
                claim: "11".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        ] {
            let changed_key = LateReadKey::command(&TypedRuntimeCommand::Staking {
                operation: Command::LookupPreparation {
                    original: Box::new(changed),
                },
            })
            .unwrap();
            assert!(changed_key != key());
            assert!(LateObservation::capture(changed_key, response.clone()).is_none());
        }
        for unsupported in [
            Command::Status,
            Command::Prove {
                plan: "44".repeat(32),
            },
            Command::Submit {
                plan: "44".repeat(32),
            },
            Command::Confirm {
                plan: "44".repeat(32),
            },
            Command::LookupAdopt {
                fee: 1,
                entitlement: "11".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        ] {
            assert!(preparation_observation_key(&unsupported).is_none());
            assert!(
                LateReadKey::command(&TypedRuntimeCommand::Staking {
                    operation: Command::LookupPreparation {
                        original: Box::new(unsupported)
                    },
                })
                .is_none()
            );
        }
        for status in [
            ResponseStatus::Unknown,
            ResponseStatus::Refused,
            ResponseStatus::Accepted,
            ResponseStatus::Deferred,
            ResponseStatus::Stopped,
        ] {
            let mut changed = response.clone();
            changed.status = status;
            assert!(LateObservation::capture(key(), changed).is_none());
        }
        let mut absent = response.clone();
        absent.staking = Some(
            serde_json::json!({"schema":"cec-dpos-retained-preparation-v1",
            "audited":true, "retained":false, "original":original}),
        );
        assert!(LateObservation::capture(key(), absent).is_none());
        let mut extra = response;
        extra.command_id = Some("12".repeat(16));
        assert!(LateObservation::capture(key(), extra).is_none());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_preparation_lookup_requires_closed_typed_current_result() {
        use crate::dpos_owner::preparation_observation_key;
        let original = original_close();
        let key =
            || LateReadKey::StakingPreparation(preparation_observation_key(&original).unwrap());
        let response = staking_preparation(&original, 0);
        for (pointer, value) in [
            ("/schema", serde_json::json!("wrong")),
            ("/freshness", serde_json::json!("cached")),
            ("/audited", serde_json::json!(false)),
            ("/retained", serde_json::json!(false)),
            ("/action", serde_json::json!(5)),
            ("/fee", serde_json::json!(2)),
            ("/original/fee", serde_json::json!(2)),
            ("/original/claim", serde_json::json!("cc".repeat(32))),
            ("/plan", serde_json::json!("bad")),
            ("/owner", serde_json::json!("bad")),
            ("/inputs", serde_json::json!([])),
            ("/input_claims", serde_json::json!(["cc".repeat(32)])),
            (
                "/outputs",
                serde_json::json!(["33".repeat(32), "34".repeat(32)]),
            ),
            (
                "/funding_inputs",
                serde_json::json!([
                    "01".repeat(32),
                    "02".repeat(32),
                    "03".repeat(32),
                    "04".repeat(32)
                ]),
            ),
            ("/payout_atoms", serde_json::json!(-1)),
            ("/proof_started", serde_json::json!(false)),
            ("/proof_started", serde_json::json!("true")),
            ("/transaction", serde_json::json!(null)),
            ("/confirmed", serde_json::json!([8, 0])),
            ("/included", serde_json::json!([0, 0])),
            ("/original_advice_available", serde_json::json!(true)),
        ] {
            let mut changed = response.clone();
            *changed
                .staking
                .as_mut()
                .unwrap()
                .pointer_mut(pointer)
                .unwrap() = value;
            assert!(
                LateObservation::capture(key(), changed).is_none(),
                "{pointer}"
            );
        }
        for pointer in ["", "/original"] {
            let mut changed = response.clone();
            changed
                .staking
                .as_mut()
                .unwrap()
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("authority".into(), serde_json::json!(true));
            assert!(LateObservation::capture(key(), changed).is_none());
        }
        let mut missing = response.clone();
        missing
            .staking
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("proof_started");
        assert!(LateObservation::capture(key(), missing).is_none());
        let mut confirmed = response.clone();
        confirmed.staking.as_mut().unwrap()["confirmed"] = serde_json::json!([7, 0]);
        assert!(LateObservation::capture(key(), confirmed).is_some());
        let mut pending = response;
        let value = pending.staking.as_mut().unwrap();
        value["transaction"] = serde_json::Value::Null;
        value["included"] = serde_json::Value::Null;
        assert!(LateObservation::capture(key(), pending.clone()).is_some());
        pending.staking.as_mut().unwrap()["proof_started"] = serde_json::json!(false);
        assert!(LateObservation::capture(key(), pending).is_some());
        for (original, action) in [
            (
                crate::dpos_owner::Command::Request {
                    fee: 1,
                    claim: "11".repeat(32),
                    units: 1,
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
                8,
            ),
            (
                crate::dpos_owner::Command::RealizeMove {
                    fee: 1,
                    claim: "11".repeat(32),
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
                17,
            ),
        ] {
            let key =
                LateReadKey::StakingPreparation(preparation_observation_key(&original).unwrap());
            let mut response = staking_preparation(&original, 0);
            response.staking.as_mut().unwrap()["action"] = serde_json::json!(action);
            response.staking.as_mut().unwrap()["outputs"] =
                serde_json::json!(["33".repeat(32), "34".repeat(32)]);
            assert!(LateObservation::capture(key, response).is_some());
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_confirmation_lookup_requires_exact_plan_and_closed_informational_result() {
        use crate::dpos_owner::Command;
        let plan = "44".repeat(32);
        let key = || LateReadKey::StakingConfirmation(plan.clone());
        let original = staking_confirmation(&plan, 0);
        let cached = LateObservation::capture(key(), original.clone()).unwrap();
        assert_eq!(cached.response.staking.unwrap()["freshness"], "cached");
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::Staking {
                operation: Command::Confirm { plan: plan.clone() }
            })
            .is_none()
        );
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::Staking {
                operation: Command::LookupConfirmation { plan: "bad".into() }
            })
            .is_none()
        );
        assert!(
            LateObservation::capture(
                LateReadKey::StakingConfirmation("aa".repeat(32)),
                original.clone()
            )
            .is_none()
        );
        for (field, value) in [
            ("schema", serde_json::json!("wrong")),
            ("freshness", serde_json::json!("cached")),
            ("completed", serde_json::json!(false)),
            ("plan", serde_json::json!("aa".repeat(32))),
            ("transaction", serde_json::json!("bad")),
            ("height", serde_json::json!(0)),
            ("action", serde_json::json!(21)),
            ("outputs", serde_json::json!("1")),
            ("payout_atoms", serde_json::json!(-1)),
            ("payout_nullifier", serde_json::json!("bad")),
            ("reserve_result", serde_json::json!({"authority":true})),
            ("authority", serde_json::json!(true)),
        ] {
            let mut changed = original.clone();
            changed.staking.as_mut().unwrap()[field] = value;
            assert!(
                LateObservation::capture(key(), changed).is_none(),
                "{field}"
            );
        }
        let mut unexpected = original.clone();
        unexpected.command_id = Some("aa".repeat(16));
        assert!(LateObservation::capture(key(), unexpected).is_none());
        let mut unknown = original.clone();
        unknown.status = ResponseStatus::Unknown;
        assert!(LateObservation::capture(key(), unknown).is_none());
        let mut absent = original;
        absent.staking = Some(
            serde_json::json!({"schema":"cec-dpos-confirmation-observation-v1",
            "freshness":"current", "plan":plan, "completed":false}),
        );
        assert!(LateObservation::capture(key(), absent).is_some());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_staking_status_requires_closed_current_informational_shape() {
        use crate::dpos_owner::Command;
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::Staking {
                operation: Command::Status,
            })
            .is_some()
        );
        for operation in [
            Command::Prove {
                plan: "44".repeat(32),
            },
            Command::Check {
                plan: "44".repeat(32),
            },
            Command::Submit {
                plan: "44".repeat(32),
            },
            Command::Confirm {
                plan: "44".repeat(32),
            },
            Command::Realize {
                fee: 1,
                claim: "11".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            Command::Sync { height: 8 },
        ] {
            assert!(LateReadKey::command(&TypedRuntimeCommand::Staking { operation }).is_none());
        }
        let original = staking_status(0);
        let cached =
            LateObservation::capture(LateReadKey::StakingStatus, original.clone()).unwrap();
        assert_status_observation(cached.response, 0, true);
        for (pointer, changed) in [
            ("/schema", serde_json::json!("different")),
            ("/freshness", serde_json::json!("cached")),
            ("/height", serde_json::json!(-1)),
            ("/claims/0/claim", serde_json::json!("bad")),
            ("/claims/0/exposures/0/debt", serde_json::json!("0")),
            ("/plans/0/action", serde_json::json!(255)),
            ("/plans/0/confirmed", serde_json::json!([1])),
            (
                "/plans/0/submission_reply/transaction",
                serde_json::json!("aa".repeat(32)),
            ),
            (
                "/plans/0/submission_reply/submission/status",
                serde_json::json!("AUTHORIZED"),
            ),
            (
                "/reserve_results/0/outcome",
                serde_json::json!("AUTHORIZED"),
            ),
        ] {
            let mut response = original.clone();
            *response
                .staking
                .as_mut()
                .unwrap()
                .pointer_mut(pointer)
                .unwrap() = changed;
            assert!(
                LateObservation::capture(LateReadKey::StakingStatus, response).is_none(),
                "{pointer}"
            );
        }
        for pointer in [
            "",
            "/claims/0",
            "/claims/0/exposures/0",
            "/plans/0",
            "/plans/0/submission_reply",
            "/plans/0/submission_reply/submission",
            "/reserve_results/0",
        ] {
            let mut response = original.clone();
            response
                .staking
                .as_mut()
                .unwrap()
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("authority".into(), serde_json::json!(true));
            assert!(
                LateObservation::capture(LateReadKey::StakingStatus, response).is_none(),
                "{pointer}"
            );
        }
        let mut missing = original.clone();
        missing
            .staking
            .as_mut()
            .unwrap()
            .as_object_mut()
            .unwrap()
            .remove("freshness");
        assert!(LateObservation::capture(LateReadKey::StakingStatus, missing).is_none());
        for field in 0..5 {
            let mut response = original.clone();
            match field {
                0 => response.status = ResponseStatus::Accepted,
                1 => response.error_code = Some(ResponseCode::QueryCommand),
                2 => response.command_id = Some("11".repeat(16)),
                3 => response.payload = status(0).payload,
                _ => {
                    response.staking =
                        Some(serde_json::json!({"plan":"44".repeat(32), "submission":"QUEUED"}))
                }
            }
            assert!(LateObservation::capture(LateReadKey::StakingStatus, response).is_none());
        }
        let mut oversized = original;
        let value = oversized.staking.as_mut().unwrap();
        value["plans"] = serde_json::Value::Array(vec![value["plans"][0].clone(); 512]);
        assert!(serde_json::to_vec(&oversized).unwrap().len() > runtime_ipc::MAX_RESPONSE);
        // The wide response is otherwise shape-admissible: this refusal owns
        // the complete serialized-response bound, not an earlier shape error.
        assert!(crate::dpos_owner::current_status_observation(
            oversized.staking.as_ref().unwrap()
        ));
        assert!(LateObservation::capture(LateReadKey::StakingStatus, oversized).is_none());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_staking_status_preserves_production_wide_quantities_and_refuses_invalid_data() {
        use crate::dpos_owner::lifetime_value;
        use serde_json::{Value, json};
        let maximum = cec_nam::dpos::MAX_CLAIM_SHARES;
        let edge = u128::from(u64::MAX);
        // Production encoder -> serialized RuntimeResponse -> real consumer.
        // Active is a wide-capable share class; these remain unauthenticated DATA.
        let round_trip = |response: RuntimeResponse| {
            serde_json::from_slice::<RuntimeResponse>(&serde_json::to_vec(&response).unwrap())
                .unwrap()
        };
        for (units, basis) in [
            (0, 0),
            (10, 10),
            (edge, edge),
            (edge + 1, edge + 1),
            (maximum, maximum),
            (10, maximum),
            (maximum, 10),
        ] {
            let mut original = staking_status(0);
            let claim = &mut original.staking.as_mut().unwrap()["claims"][0];
            claim["units"] = lifetime_value(units);
            claim["exposures"][0]["basis"] = lifetime_value(basis);
            let original = round_trip(original);
            let mut expected = original.clone();
            expected.staking.as_mut().unwrap()["freshness"] = json!("cached");
            let captured = LateObservation::capture(LateReadKey::StakingStatus, original)
                .expect("canonical encoded quantities must survive capture");
            assert_eq!(
                serde_json::to_vec(&captured.response).unwrap(),
                serde_json::to_vec(&expected).unwrap()
            );
        }
        let invalid = [
            json!("0"),
            json!("1"),
            json!(u64::MAX.to_string()),
            json!(""),
            json!(format!("0{}", edge + 1)),
            json!(format!("+{}", edge + 1)),
            json!(format!("-{}", edge + 1)),
            json!(format!(" {}", edge + 1)),
            json!(format!("{} ", edge + 1)),
            json!(format!("{}.0", edge + 1)),
            json!("1e20"),
            json!("nondigit"),
            json!((maximum + 1).to_string()),
            json!(u128::MAX.to_string()),
            json!(format!("{}0", u128::MAX)),
            json!(-1),
            json!(1.5),
            json!(true),
            Value::Null,
            json!([]),
            json!({}),
        ];
        for pointer in ["/claims/0/units", "/claims/0/exposures/0/basis"] {
            for invalid in &invalid {
                let mut response = staking_status(0);
                *response
                    .staking
                    .as_mut()
                    .unwrap()
                    .pointer_mut(pointer)
                    .unwrap() = invalid.clone();
                assert!(
                    LateObservation::capture(LateReadKey::StakingStatus, round_trip(response))
                        .is_none(),
                    "{pointer}: {invalid}"
                );
            }
        }
        // Neighboring numeric fields retain their existing representation.
        for pointer in [
            "/height",
            "/claims/0/effective_height",
            "/claims/0/exposures/0/accounted",
            "/claims/0/exposures/0/paid",
            "/claims/0/exposures/0/debt",
        ] {
            let mut response = staking_status(0);
            let field = response
                .staking
                .as_mut()
                .unwrap()
                .pointer_mut(pointer)
                .unwrap();
            *field = json!(field.as_u64().unwrap().to_string());
            assert!(
                LateObservation::capture(LateReadKey::StakingStatus, round_trip(response))
                    .is_none(),
                "{pointer}"
            );
        }
        let mut response = staking_status(0);
        // Preserve amount == units so the refusal specifically retains numeric
        // validation rather than merely detecting mismatched representations.
        response.staking.as_mut().unwrap()["reserve_results"][0]["amount"] = json!("10");
        response.staking.as_mut().unwrap()["reserve_results"][0]["units"] = json!("10");
        assert!(
            LateObservation::capture(LateReadKey::StakingStatus, round_trip(response)).is_none()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn late_staking_status_accepts_exact_node_status_data_and_refuses_changed_fields() {
        use serde_json::json;
        let full = json!({
            "tx_id_hex":"55".repeat(32), "status":"CHECKPOINTED",
            "receipt_b64":cec_api::encode(b"retained receipt DATA"),
            "checkpoint_height":7, "last_error":null,
        });
        let response = |submission: serde_json::Value| {
            let mut response = staking_status(0);
            response.staking.as_mut().unwrap()["plans"][0]["submission_reply"]["submission"] =
                submission;
            response
        };
        let check = |submission: serde_json::Value| {
            LateObservation::capture(LateReadKey::StakingStatus, response(submission))
        };
        // These are the exact shapes emitted by local_status, including an
        // optional retained receipt and a known previous failure. They remain
        // informational bytes; this test makes no receipt/finality claim.
        for receipt in [full["receipt_b64"].clone(), json!(null)] {
            for error in [json!(null), json!("NOT_READY")] {
                let mut submission = full.clone();
                submission["receipt_b64"] = receipt.clone();
                submission["last_error"] = error;
                let mut expected = response(submission.clone());
                expected.staking.as_mut().unwrap()["freshness"] = json!("cached");
                assert_eq!(
                    serde_json::to_vec(&check(submission).unwrap().response).unwrap(),
                    serde_json::to_vec(&expected).unwrap(),
                );
            }
        }
        let mut pending = full.clone();
        pending["status"] = json!("PENDING_UNKNOWN");
        pending["checkpoint_height"] = json!(null);
        pending["receipt_b64"] = json!(null);
        assert!(check(pending.clone()).is_some());
        pending["checkpoint_height"] = json!(7);
        assert!(check(pending.clone()).is_none());
        pending["checkpoint_height"] = json!(null);
        pending["receipt_b64"] = full["receipt_b64"].clone();
        assert!(check(pending).is_none());
        assert!(check(json!({"tx_id_hex":"55".repeat(32),"status":"CHECKPOINTED"})).is_none());
        for (field, value) in [
            ("tx_id_hex", json!("66".repeat(32))),
            ("status", json!("FINAL_NOT_YET_SPENDABLE")),
            ("checkpoint_height", json!(null)),
            ("checkpoint_height", json!(0)),
            ("checkpoint_height", json!(-1)),
            ("checkpoint_height", json!("7")),
            ("receipt_b64", json!(true)),
            ("receipt_b64", json!("")),
            ("receipt_b64", json!("AA")),
            (
                "receipt_b64",
                json!(cec_api::encode(&vec![1; 64 * 1024 + 1])),
            ),
            ("last_error", json!("UNRECOGNIZED_ERROR")),
            ("last_error", json!(20)),
            ("last_error", json!({"authority":true})),
        ] {
            let mut changed = full.clone();
            changed[field] = value;
            assert!(check(changed).is_none(), "{field}");
        }
        for field in [
            "tx_id_hex",
            "status",
            "receipt_b64",
            "checkpoint_height",
            "last_error",
        ] {
            let mut changed = full.clone();
            changed.as_object_mut().unwrap().remove(field);
            assert!(check(changed).is_none(), "{field}");
        }
        let mut extra = full;
        extra["authority"] = json!(true);
        assert!(check(extra).is_none());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn actual_late_quote_preserves_exact_bytes_once_and_rejects_changed_request() {
        use crate::pndr_api::Command;
        let root = std::env::temp_dir().join(format!(
            "cec-late-quote-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicBool::new(true));
        let turns = Arc::new(AtomicUsize::new(0));
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let (applied, _) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Model {
                calls: calls.clone(),
                slow: slow.clone(),
                turns: turns.clone(),
                job: Arc::new(AtomicBool::new(false)),
                busy: false,
                generation: 0,
                entered,
                release: release_rx,
                applied,
                completed_discovery: None,
                discovery_passes: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap();
        let request = Command::Quote {
            legs: vec![
                crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 7,
                },
                crate::pndr_api::PaymentLeg {
                    root_hex: "22".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 9,
                },
            ],
            fee: 1,
            memo: "exact quote request".into(),
            request_id: None,
        };
        let command = |operation| TypedRuntimeCommand::ContactPayment { operation };
        let late = || {
            slow.store(true, Ordering::SeqCst);
            let (reply, receiver) = mpsc::sync_channel(1);
            drop(receiver);
            actor
                .channels()
                .normal
                .try_send(ActorMessage {
                    authorization: None,
                    command: command(request.clone()),
                    reply,
                })
                .unwrap_or_else(|_| panic!("LATE_QUOTE_DELIVERY"));
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Model the lost receiver directly, as the Status case does. The
            // production observational budget exceeds this test-owned gate;
            // exact one-shot cache retrieval below still crosses real IPC.
            let turn = turns.load(Ordering::SeqCst);
            release.try_send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while turns.load(Ordering::SeqCst) <= turn {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
        };
        late();
        let observed = runtime_ipc::call(&socket, command(request.clone())).unwrap();
        assert!(
            serde_json::to_vec(&observed).unwrap()
                == serde_json::to_vec(&quote(&request, 0)).unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        runtime_ipc::call(&socket, command(request.clone())).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        late();
        let mut changed = request.clone();
        if let Command::Quote { memo, .. } = &mut changed {
            *memo = "different quote request".into();
        }
        let observed = runtime_ipc::call(&socket, command(changed.clone())).unwrap();
        assert!(observed.contact_payment.unwrap().valid_for(&changed));
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        runtime_ipc::call(&socket, command(request)).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn late_quote_requires_full_request_and_exact_payload_and_never_confirm() {
        use crate::pndr_api::{Command, Response};
        let request = Command::Quote {
            legs: vec![
                crate::pndr_api::PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 7,
                },
                crate::pndr_api::PaymentLeg {
                    root_hex: "22".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 9,
                },
            ],
            fee: 1,
            memo: "exact quote request".into(),
            request_id: None,
        };
        let key =
            |operation| LateReadKey::command(&TypedRuntimeCommand::ContactPayment { operation });
        for field in 0..6 {
            let mut changed = request.clone();
            if let Command::Quote {
                legs,
                fee,
                memo,
                request_id,
            } = &mut changed
            {
                match field {
                    0 => legs[1].root_hex = "44".repeat(32),
                    1 => legs[1].amount += 1,
                    2 => *memo = "different quote request".into(),
                    3 => *request_id = Some("aa".repeat(32)),
                    4 => legs[1].asset_hex = "bb".repeat(32),
                    5 => *fee += 1,
                    _ => unreachable!(),
                }
            }
            assert!(key(request.clone()) != key(changed.clone()));
            assert!(
                LateObservation::capture(LateReadKey::Quote(changed), quote(&request, 0)).is_none()
            );
        }
        let mut response = quote(&request, 0);
        response.payload = status(0).payload;
        assert!(LateObservation::capture(LateReadKey::Quote(request.clone()), response).is_none());
        let mut response = quote(&request, 0);
        response.status = ResponseStatus::Accepted;
        assert!(LateObservation::capture(LateReadKey::Quote(request.clone()), response).is_none());
        let Some(Response::Quote { quote: data }) = quote(&request, 0).contact_payment else {
            panic!("LATE_QUOTE_FIXTURE_PAYLOAD");
        };
        let confirm = Command::Confirm {
            command_id: "bb".repeat(16),
            quote: data,
        };
        assert!(key(confirm.clone()).is_none());
        assert!(
            LateObservation::capture(LateReadKey::Quote(confirm), quote(&request, 0)).is_none()
        );
        assert!(
            key(Command::VerifyContact {
                root_hex: "11".repeat(32),
                label: "contact".into(),
                history_b64: vec!["AQ==".into()]
            })
            .is_none()
        );
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn actual_late_contact_is_exact_root_once_and_invalidated_by_command_and_worker() {
        let root = std::env::temp_dir().join(format!(
            "cec-late-contact-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicBool::new(true));
        let turns = Arc::new(AtomicUsize::new(0));
        let job = Arc::new(AtomicBool::new(false));
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let (applied, applied_rx) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Model {
                calls: calls.clone(),
                slow: slow.clone(),
                turns: turns.clone(),
                job: job.clone(),
                busy: false,
                generation: 0,
                entered,
                release: release_rx,
                applied,
                completed_discovery: None,
                discovery_passes: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap();
        let command = |root_hex: String| TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Contact { root_hex },
        };
        let first = "11".repeat(32);
        let other = "44".repeat(32);
        let late = || {
            slow.store(true, Ordering::SeqCst);
            let socket = socket.clone();
            let request = command(first.clone());
            let call = thread::spawn(move || runtime_ipc::call(&socket, request).unwrap());
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            // Lose the real finite IPC reply before releasing actual execution.
            assert!(call.join().unwrap().status == ResponseStatus::Unknown);
            let turn = turns.load(Ordering::SeqCst);
            release.try_send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while turns.load(Ordering::SeqCst) <= turn {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
        };
        late();
        let observed = runtime_ipc::call(&socket, command(first.clone())).unwrap();
        assert!(
            serde_json::to_vec(&observed).unwrap()
                == serde_json::to_vec(&contact(&first, 0)).unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        runtime_ipc::call(&socket, command(first.clone())).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 2);

        late();
        let observed = runtime_ipc::call(&socket, command(other.clone())).unwrap();
        assert!(
            observed
                .contact_payment
                .unwrap()
                .valid_for(&crate::pndr_api::Command::Contact { root_hex: other })
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        runtime_ipc::call(&socket, command(first.clone())).unwrap();
        assert_eq!(calls.load(Ordering::SeqCst), 5);

        late();
        runtime_ipc::call(&socket, TypedRuntimeCommand::Resume).unwrap();
        let observed = runtime_ipc::call(&socket, command(first.clone())).unwrap();
        assert!(
            serde_json::to_vec(&observed).unwrap()
                == serde_json::to_vec(&contact(&first, 1)).unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 7);

        late();
        job.store(true, Ordering::SeqCst);
        applied_rx.recv_timeout(Duration::from_secs(5)).unwrap();
        let observed = runtime_ipc::call(&socket, command(first.clone())).unwrap();
        assert!(
            serde_json::to_vec(&observed).unwrap()
                == serde_json::to_vec(&contact(&first, 2)).unwrap()
        );
        assert_eq!(calls.load(Ordering::SeqCst), 9);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn late_contact_rejects_wrong_root_status_payload_and_mutating_verification() {
        use crate::pndr_api::Command;
        let root = "11".repeat(32);
        assert!(
            LateObservation::capture(
                LateReadKey::Contact(root.clone()),
                contact(&"44".repeat(32), 0)
            )
            .is_none()
        );
        let mut response = contact(&root, 0);
        response.status = ResponseStatus::Accepted;
        assert!(LateObservation::capture(LateReadKey::Contact(root.clone()), response).is_none());
        let mut response = contact(&root, 0);
        response.payload = status(0).payload;
        assert!(LateObservation::capture(LateReadKey::Contact(root.clone()), response).is_none());
        let mut response = contact(&root, 0);
        response.contact_payment = Some(crate::pndr_api::Response::Dismissed);
        assert!(LateObservation::capture(LateReadKey::Contact(root.clone()), response).is_none());
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::ContactPayment {
                operation: Command::VerifyContact {
                    root_hex: root,
                    label: "contact".into(),
                    history_b64: vec!["AQ==".into()]
                },
            })
            .is_none()
        );
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn dropped_completed_discovery_replays_exact_limit_once_without_another_pass() {
        let root = std::env::temp_dir().join(format!(
            "cec-late-discovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicBool::new(true));
        let turns = Arc::new(AtomicUsize::new(0));
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let (applied, _) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Model {
                calls: calls.clone(),
                slow: slow.clone(),
                turns: turns.clone(),
                job: Arc::new(AtomicBool::new(false)),
                busy: false,
                generation: 0,
                entered,
                release: release_rx,
                applied,
                completed_discovery: Some((0, 1)),
                discovery_passes: passes.clone(),
            },
        )
        .unwrap();
        let discover = |limit| TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Discover { limit },
        };
        let late = || {
            slow.store(true, Ordering::SeqCst);
            let (reply, receiver) = mpsc::sync_channel(1);
            drop(receiver);
            actor
                .channels()
                .normal
                .try_send(ActorMessage {
                    authorization: None,
                    command: discover(1),
                    reply,
                })
                .unwrap_or_else(|_| panic!("LATE_DISCOVERY_DELIVERY"));
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let turn = turns.load(Ordering::SeqCst);
            release.try_send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while turns.load(Ordering::SeqCst) <= turn {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
        };
        late();
        let (gone, receiver) = mpsc::sync_channel(1);
        drop(receiver);
        assert!(
            actor
                .channels()
                .normal
                .try_send(ActorMessage {
                    authorization: None,
                    command: discover(1),
                    reply: gone
                })
                .is_ok()
        );
        let response = runtime_ipc::call(&socket, discover(1)).unwrap();
        assert!(response.status == ResponseStatus::Observed);
        assert!(matches!(
            response.contact_payment,
            Some(crate::pndr_api::Response::Discovery {
                new_requests: 0,
                new_payments: 1
            })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(passes.load(Ordering::SeqCst), 0);
        // Acknowledgment consumes the one cache slot. This is a normal new
        // command now, and the backend has already consumed its prior result.
        assert!(
            runtime_ipc::call(&socket, discover(1)).unwrap().status == ResponseStatus::Accepted
        );
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(passes.load(Ordering::SeqCst), 1);
        runtime_ipc::call(&socket, TypedRuntimeCommand::Resume).unwrap();
        late();
        assert!(
            runtime_ipc::call(&socket, discover(2)).unwrap().status == ResponseStatus::Accepted
        );
        assert_eq!(calls.load(Ordering::SeqCst), 4);
        assert_eq!(passes.load(Ordering::SeqCst), 2);
        assert!(
            runtime_ipc::call(&socket, discover(1)).unwrap().status == ResponseStatus::Accepted
        );
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        runtime_ipc::call(&socket, TypedRuntimeCommand::Resume).unwrap();
        late();
        runtime_ipc::call(&socket, TypedRuntimeCommand::Pause).unwrap();
        assert!(
            runtime_ipc::call(&socket, discover(1)).unwrap().status == ResponseStatus::Accepted
        );
        assert_eq!(calls.load(Ordering::SeqCst), 7);
        assert_eq!(passes.load(Ordering::SeqCst), 4);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn late_discovery_rejects_wrong_limit_status_and_unexpected_shape() {
        use crate::pndr_api::{Command, MAX_ACTIVITY, Response};
        let command = |limit| TypedRuntimeCommand::ContactPayment {
            operation: Command::Discover { limit },
        };
        assert!(LateReadKey::command(&command(0)).is_none());
        assert!(LateReadKey::command(&command(MAX_ACTIVITY + 1)).is_none());
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(Response::Discovery {
            new_requests: 0,
            new_payments: 2,
        });
        assert!(LateObservation::capture(LateReadKey::Discover(1), response.clone()).is_none());
        assert!(LateObservation::capture(LateReadKey::Discover(2), response.clone()).is_some());
        response.status = ResponseStatus::Accepted;
        assert!(LateObservation::capture(LateReadKey::Discover(2), response.clone()).is_none());
        response.status = ResponseStatus::Observed;
        response.payload = status(1).payload;
        assert!(LateObservation::capture(LateReadKey::Discover(2), response.clone()).is_none());
        response.payload = None;
        response.error_code = Some(ResponseCode::RuntimeRefused);
        assert!(LateObservation::capture(LateReadKey::Discover(2), response.clone()).is_none());
        response.error_code = None;
        response.contact_payment = Some(Response::Dismissed);
        assert!(LateObservation::capture(LateReadKey::Discover(2), response).is_none());
    }
    #[test]
    fn cache_rejects_other_payloads_and_preserves_guarded_provenance() {
        assert!(LateReadKey::command(&TypedRuntimeCommand::Resume).is_none());
        let mut guarded = status(1);
        guarded.payload.as_mut().unwrap().seed_only_guard = true;
        guarded.payload.as_mut().unwrap().sync_phase = SyncPhase::Guarded;
        let cached = LateObservation::capture(LateReadKey::Status, guarded).unwrap();
        assert!(cached.response.payload.unwrap().sync_phase == SyncPhase::Guarded);
        let mut malformed = status(1);
        malformed.received_spendability = Some(crate::runtime_ipc::ReceivedSpendabilityPayload {
            included: true,
            owned_output_count: 1,
            witness_verified_output_count: 1,
            verified_height: 1,
            private_scan_height: 1,
        });
        assert!(LateObservation::capture(LateReadKey::Status, malformed).is_none());
    }
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn late_command_status_replays_original_id_once_and_rejects_other_id() {
        use crate::pndr_api::{Command, Freshness, Response};
        let root = std::env::temp_dir().join(format!(
            "cec-late-command-status-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let calls = Arc::new(AtomicUsize::new(0));
        let slow = Arc::new(AtomicBool::new(true));
        let turns = Arc::new(AtomicUsize::new(0));
        let (entered, entered_rx) = mpsc::sync_channel(1);
        let (release, release_rx) = mpsc::sync_channel(1);
        let (applied, _) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            Model {
                calls: calls.clone(),
                slow: slow.clone(),
                turns: turns.clone(),
                job: Arc::new(AtomicBool::new(false)),
                busy: false,
                generation: 0,
                entered,
                release: release_rx,
                applied,
                completed_discovery: None,
                discovery_passes: Arc::new(AtomicUsize::new(0)),
            },
        )
        .unwrap();
        let original = "11".repeat(16);
        let command = |id: &str| TypedRuntimeCommand::CommandStatus {
            command_id: id.into(),
        };
        let late = || {
            slow.store(true, Ordering::SeqCst);
            let (reply, receiver) = mpsc::sync_channel(1);
            drop(receiver);
            actor
                .channels()
                .normal
                .try_send(ActorMessage {
                    authorization: None,
                    command: command(&original),
                    reply,
                })
                .unwrap_or_else(|_| panic!("LATE_COMMAND_STATUS_DELIVERY"));
            entered_rx.recv_timeout(Duration::from_secs(5)).unwrap();
            let turn = turns.load(Ordering::SeqCst);
            release.try_send(()).unwrap();
            let end = Instant::now() + Duration::from_secs(5);
            while turns.load(Ordering::SeqCst) <= turn {
                assert!(Instant::now() < end);
                thread::yield_now();
            }
        };
        let observe = |id: &str, freshness| {
            let observed = runtime_ipc::call(&socket, command(id)).unwrap();
            assert!(observed.status == ResponseStatus::Observed);
            assert_eq!(observed.command_id.as_deref(), Some(id));
            let payload = observed.contact_payment.unwrap();
            assert!(payload.valid_for(&Command::Query {
                command_id: id.into()
            }));
            let Response::Operation { operation } = payload else {
                panic!("OUTGOING_QUERY_PAYLOAD")
            };
            assert!(operation.freshness == freshness);
        };
        late();
        observe(&original, Freshness::Cached);
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        observe(&original, Freshness::Current);
        assert_eq!(calls.load(Ordering::SeqCst), 2, "cache consumed once");
        late();
        observe(&"44".repeat(16), Freshness::Current);
        assert_eq!(
            calls.load(Ordering::SeqCst),
            4,
            "another ID cannot replay original observation"
        );
        observe(&original, Freshness::Current);
        assert_eq!(calls.load(Ordering::SeqCst), 5);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn cached_outgoing_sent_preserves_verified_evidence_and_exact_query() {
        use crate::pndr_api::*;
        let command = "11".repeat(16);
        assert!(
            matches!(LateReadKey::command(&TypedRuntimeCommand::CommandStatus {
            command_id:command.clone(),
        }), Some(LateReadKey::OutgoingQuery(id)) if id == command)
        );
        assert!(
            LateReadKey::command(&TypedRuntimeCommand::CommandStatus {
                command_id: "not-an-id".into(),
            })
            .is_none()
        );
        let mut response = outgoing(&command);
        assert!(
            LateObservation::capture(
                LateReadKey::OutgoingQuery("44".repeat(16)),
                response.clone()
            )
            .is_none()
        );
        let cached = LateObservation::capture(
            LateReadKey::OutgoingQuery(command.clone()),
            response.clone(),
        )
        .unwrap();
        assert!(
            cached
                .response
                .contact_payment
                .as_ref()
                .unwrap()
                .valid_for(&Command::Query {
                    command_id: command.clone()
                })
        );
        let Some(Response::Operation { operation }) = cached.response.contact_payment else {
            panic!("CACHE_FIXTURE_OPERATION")
        };
        assert!(
            operation.freshness == Freshness::Cached
                && operation.financial == FinancialState::VerifiedFinal
                && operation.display == DisplayState::Sent
        );
        let Some(Response::Operation { operation }) = response.contact_payment.as_mut() else {
            panic!("CACHE_FIXTURE_OPERATION")
        };
        operation.financial = FinancialState::Available;
        operation.display = DisplayState::Available;
        assert!(
            LateObservation::capture(
                LateReadKey::OutgoingQuery(command.clone()),
                response.clone()
            )
            .is_none()
        );
        let Some(Response::Operation { operation }) = response.contact_payment.as_mut() else {
            panic!("CACHE_FIXTURE_OPERATION")
        };
        operation.direction = ActivityDirection::Incoming;
        assert!(LateObservation::capture(LateReadKey::OutgoingQuery(command), response).is_none());
    }
}
