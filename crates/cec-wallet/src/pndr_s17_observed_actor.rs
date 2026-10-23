//! Test-only observation of actual backend completion, never send authority.
//! Common IPC timing and the real backend/gate are unchanged. A serialized
//! caller sends once, retains the exact IPC result, and correlates one NEW
//! actual completion by sequence and complete typed request. No query, sink
//! length or remembered Refused value manufactures a completion.
use crate::pndr_s17_fixture::{new_dir, private_dir, write_private_new, Check};
use crate::pndr_send_protection::{self as protection, ProtectionSource};
use crate::runtime_actor::{
    pndr_send_actor::PndrSendBackend, ActorError, Apply, Backend, DeferReason, JobTicket, Pool,
    WorkJob, WorkerError, WorkerResult,
};
use crate::runtime_ipc::{
    self, ResponseStatus, RuntimeRequest, RuntimeResponse, TypedRuntimeCommand,
};
use serde::Serialize;
use std::{
    os::unix::fs::MetadataExt,
    path::{Path, PathBuf},
    sync::{Arc, Condvar, Mutex},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_ATTEMPTS: u64 = 256;
const OBSERVATION_WAIT: Duration = Duration::from_secs(120);
const MAX_RECORD: usize = runtime_ipc::MAX_FRAME + runtime_ipc::MAX_RESPONSE + 4096;

struct Completion {
    sequence: u64,
    request: Zeroizing<Vec<u8>>,
    result: std::result::Result<RuntimeResponse, ActorError>,
    refresh: Option<RefreshCompletion>,
    refresh_floor: u64,
    resume: bool,
}
#[derive(Clone)]
struct Active {
    sequence: u64,
    request: Zeroizing<Vec<u8>>,
    refresh_floor: u64,
    automatic: bool,
}
#[derive(Clone, Copy)]
struct RefreshCompletion {
    ordinal: u64,
    sequence: u64,
    automatic: bool,
    error: Option<protection::Error>,
}
#[derive(Default)]
struct State {
    next: u64,
    consumed: u64,
    completion: Option<Completion>,
    poisoned: bool,
    active: Option<Active>,
    refresh_next: u64,
    refresh_last: Option<RefreshCompletion>,
    automatic_consumed: u64,
    resume_trigger: Option<Active>,
    automatic_done: Option<(u64, bool)>,
}
struct Shared {
    root: PathBuf,
    state: Mutex<State>,
    changed: Condvar,
    caller: Mutex<()>,
}
#[derive(Clone)]
pub(crate) struct Observer(Arc<Shared>);
pub(crate) struct ObservedReply {
    pub(crate) sequence: u64,
    pub(crate) ipc: RuntimeResponse,
    pub(crate) backend: RuntimeResponse,
    refresh: Option<RefreshCompletion>,
    refresh_floor: u64,
    resume: bool,
}
impl ObservedReply {
    pub(crate) fn protection_error(&self, expected: protection::Error) -> Check {
        if self.backend.status != ResponseStatus::Refused
            || self.backend.error_code != Some(runtime_ipc::ResponseCode::AuthorityGuarded)
            || !self.refresh.is_some_and(|r| {
                r.sequence == self.sequence
                    && !r.automatic
                    && r.ordinal > self.refresh_floor
                    && r.error == Some(expected)
            })
        {
            return Err("S17_OBS_EXACT_PROTECTION_ERROR_REQUIRED");
        }
        Ok(())
    }
}
pub(crate) struct Observed<B: Backend> {
    inner: B,
    observer: Observer,
}

fn encode(value: &impl Serialize) -> Check<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| "S17_OBS_ENCODE")?);
    if raw.len() > MAX_RECORD {
        return Err("S17_OBS_RECORD_BOUND");
    }
    Ok(raw)
}
fn capture(path: &Path, bytes: &[u8]) -> Check {
    if bytes.len() > MAX_RECORD {
        return Err("S17_OBS_RECORD_BOUND");
    }
    write_private_new(path, bytes).map_err(|_| "S17_OBS_CAPTURE")?;
    let m = std::fs::symlink_metadata(path).map_err(|_| "S17_OBS_CAPTURE_METADATA")?;
    if !m.is_file()
        || m.file_type().is_symlink()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
        || m.nlink() != 1
        || m.len() != bytes.len() as u64
    {
        return Err("S17_OBS_CAPTURE_METADATA");
    }
    Ok(())
}
fn actor_error(error: ActorError) -> &'static str {
    match error {
        ActorError::Ipc => "IPC",
        ActorError::Thread => "THREAD",
        ActorError::Backend | ActorError::BackendAt { .. } => "BACKEND",
        ActorError::Worker => "WORKER",
        ActorError::Panic => "PANIC",
        ActorError::Counter => "COUNTER",
    }
}
fn ipc_error(error: runtime_ipc::IpcError) -> &'static str {
    match error {
        runtime_ipc::IpcError::InvalidPath => "INVALID_PATH",
        runtime_ipc::IpcError::Permissions => "PERMISSIONS",
        runtime_ipc::IpcError::AlreadyBound => "ALREADY_BOUND",
        runtime_ipc::IpcError::Io => "IO",
        runtime_ipc::IpcError::InvalidFrame => "INVALID_FRAME",
        runtime_ipc::IpcError::Peer => "PEER",
        runtime_ipc::IpcError::Thread => "THREAD",
    }
}
fn protection_class(error: Option<protection::Error>) -> &'static str {
    match error {
        None => "OK",
        Some(protection::Error::Incomplete) => "INCOMPLETE",
        Some(protection::Error::Receipt) => "RECEIPT",
        Some(protection::Error::Readback) => "READBACK",
        Some(protection::Error::Catalog) => "CATALOG",
        Some(protection::Error::Retention) => "RETENTION",
        Some(protection::Error::Domain) => "DOMAIN",
        Some(protection::Error::Changed) => "CHANGED",
        Some(protection::Error::Authority) => "AUTHORITY",
    }
}
struct ObservedSource {
    inner: Box<dyn ProtectionSource>,
    observer: Observer,
}
impl ProtectionSource for ObservedSource {
    fn refresh(&mut self) -> protection::Result<protection::CheckedProtection> {
        let active = self
            .observer
            .0
            .state
            .lock()
            .ok()
            .and_then(|s| s.active.clone());
        let result = self.inner.refresh();
        if self
            .observer
            .refresh_completed(active, result.as_ref().err().copied())
            .is_err()
        {
            self.observer.poison();
        }
        result
    }
}
impl Observer {
    fn new(root: &Path) -> Check<Self> {
        private_dir(root.parent().ok_or("S17_OBS_ROOT")?)?;
        new_dir(root)?;
        private_dir(root)?;
        Ok(Self(Arc::new(Shared {
            root: root.into(),
            state: Mutex::new(State::default()),
            changed: Condvar::new(),
            caller: Mutex::new(()),
        })))
    }
    fn record(&self, sequence: u64, stage: &'static str, value: &impl Serialize) -> Check {
        if sequence == 0 || sequence > MAX_ATTEMPTS {
            return Err("S17_OBS_SEQUENCE_BOUND");
        }
        private_dir(&self.0.root)?;
        capture(
            &self
                .0
                .root
                .join(format!("attempt-{sequence:03}-{stage}.json")),
            &encode(value)?,
        )
    }
    fn poison(&self) {
        if let Ok(mut state) = self.0.state.lock() {
            state.poisoned = true;
        }
        self.0.changed.notify_all();
    }
    fn begin(&self, request: &RuntimeRequest) -> Check<u64> {
        let sequence = {
            let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
            if state.poisoned || state.completion.is_some() || state.next >= MAX_ATTEMPTS {
                return Err("S17_OBS_UNCONSUMED_OR_BOUND");
            }
            state.next += 1;
            state.active = Some(Active {
                sequence: state.next,
                request: encode(request)?,
                refresh_floor: state.refresh_next,
                automatic: false,
            });
            state.next
        };
        #[derive(Serialize)]
        struct Start<'a> {
            sequence: u64,
            request: &'a RuntimeRequest,
        }
        self.record(sequence, "backend-start", &Start { sequence, request })?;
        Ok(sequence)
    }
    fn finish(
        &self,
        sequence: u64,
        request: &RuntimeRequest,
        result: &std::result::Result<RuntimeResponse, ActorError>,
    ) -> Check {
        #[derive(Serialize)]
        struct Finish<'a> {
            sequence: u64,
            request: &'a RuntimeRequest,
            response: Option<&'a RuntimeResponse>,
            error: Option<&'static str>,
        }
        self.record(
            sequence,
            "backend-complete",
            &Finish {
                sequence,
                request,
                response: result.as_ref().ok(),
                error: result.as_ref().err().map(|e| actor_error(*e)),
            },
        )?;
        let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
        if state.poisoned || state.next != sequence || state.completion.is_some() {
            return Err("S17_OBS_COMPLETION_ORDER");
        }
        let active = state.active.take().ok_or("S17_OBS_ACTIVE_MISSING")?;
        if active.sequence != sequence
            || active.automatic
            || active.request.as_slice() != encode(request)?.as_slice()
        {
            return Err("S17_OBS_ACTIVE_MISMATCH");
        }
        let resume = matches!(&request.command, TypedRuntimeCommand::Resume)
            && result
                .as_ref()
                .is_ok_and(|r| r.status == ResponseStatus::Accepted);
        if resume {
            state.resume_trigger = Some(active.clone());
        }
        let refresh = state
            .refresh_last
            .filter(|r| r.sequence == sequence && !r.automatic && r.ordinal > active.refresh_floor);
        state.completion = Some(Completion {
            sequence,
            request: encode(request)?,
            result: result.clone(),
            refresh,
            refresh_floor: active.refresh_floor,
            resume,
        });
        self.0.changed.notify_all();
        Ok(())
    }
    fn await_completion(
        &self,
        sequence: u64,
        request: &[u8],
        ipc: RuntimeResponse,
        wait: Duration,
    ) -> Check<ObservedReply> {
        let deadline = Instant::now() + wait;
        let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
        loop {
            if state.poisoned {
                return Err("S17_OBS_CAPTURE_FAILED");
            }
            if sequence <= state.consumed {
                return Err("S17_OBS_STALE_OR_REUSED");
            }
            if let Some(done) = &state.completion {
                if done.sequence != sequence || done.request.as_slice() != request {
                    return Err("S17_OBS_REQUEST_OR_SEQUENCE_MISMATCH");
                }
                let backend = done
                    .result
                    .clone()
                    .map_err(|_| "S17_OBS_ACTUAL_BACKEND_ERROR")?;
                if backend.status == ResponseStatus::Refused
                    && backend.error_code != Some(runtime_ipc::ResponseCode::AuthorityGuarded)
                {
                    return Err("S17_OBS_EXACT_BACKEND_REFUSAL_REQUIRED");
                }
                if ipc.status == ResponseStatus::Unknown
                    && ipc.error_code != Some(runtime_ipc::ResponseCode::QueryCommand)
                {
                    return Err("S17_OBS_UNKNOWN_CODE_MISMATCH");
                }
                if ipc.status != ResponseStatus::Unknown
                    && (ipc.status != backend.status || ipc.error_code != backend.error_code)
                {
                    return Err("S17_OBS_IPC_BACKEND_MISMATCH");
                }
                let refresh = done.refresh;
                let refresh_floor = done.refresh_floor;
                let resume = done.resume;
                state.completion = None;
                state.consumed = sequence;
                return Ok(ObservedReply {
                    sequence,
                    ipc,
                    backend,
                    refresh,
                    refresh_floor,
                    resume,
                });
            }
            if state.next > sequence {
                return Err("S17_OBS_SEQUENCE_MISMATCH");
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("S17_OBS_COMPLETION_MISSING");
            }
            state = self
                .0
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| "S17_OBS_LOCK")?
                .0;
        }
    }
    /// Sends exactly once. Returned backend is an actual correlated result;
    /// ipc remains the unchanged transport result, including Unknown.
    pub(crate) fn call(
        &self,
        endpoint: &Path,
        command: TypedRuntimeCommand,
    ) -> Check<ObservedReply> {
        let _serialized = self.0.caller.lock().map_err(|_| "S17_OBS_CALLER_LOCK")?;
        let request = RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: command.clone(),
        };
        let raw = encode(&request)?;
        let sequence = {
            let state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
            if state.poisoned
                || state.next != state.consumed
                || state.completion.is_some()
                || state.next >= MAX_ATTEMPTS
            {
                return Err("S17_OBS_STALE_OR_UNCONSUMED");
            }
            state.next + 1
        };
        #[derive(Serialize)]
        struct Client<'a> {
            sequence: u64,
            request: &'a RuntimeRequest,
        }
        self.record(
            sequence,
            "client-request",
            &Client {
                sequence,
                request: &request,
            },
        )?;
        let result = runtime_ipc::call(endpoint, command);
        #[derive(Serialize)]
        struct Ipc<'a> {
            sequence: u64,
            response: Option<&'a RuntimeResponse>,
            error: Option<&'static str>,
        }
        self.record(
            sequence,
            "ipc",
            &Ipc {
                sequence,
                response: result.as_ref().ok(),
                error: result.as_ref().err().map(|e| ipc_error(*e)),
            },
        )?;
        let ipc = result.map_err(|_| "S17_OBS_ACTUAL_IPC_ERROR")?;
        self.await_completion(sequence, &raw, ipc, OBSERVATION_WAIT)
    }
    pub(crate) fn source(&self, inner: Box<dyn ProtectionSource>) -> Box<dyn ProtectionSource> {
        Box::new(ObservedSource {
            inner,
            observer: self.clone(),
        })
    }
    fn refresh_completed(&self, active: Option<Active>, error: Option<protection::Error>) -> Check {
        let active = active.ok_or("S17_OBS_REFRESH_WITHOUT_ROUTE")?;
        let ordinal = {
            let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
            let current = state
                .active
                .as_ref()
                .ok_or("S17_OBS_REFRESH_WITHOUT_ROUTE")?;
            if state.poisoned
                || state.refresh_next >= MAX_ATTEMPTS
                || current.sequence != active.sequence
                || current.automatic != active.automatic
                || current.request.as_slice() != active.request.as_slice()
            {
                return Err("S17_OBS_REFRESH_ROUTE_MISMATCH");
            }
            state.refresh_next += 1;
            state.refresh_next
        };
        #[derive(Serialize)]
        struct Refresh<'a> {
            ordinal: u64,
            sequence: u64,
            automatic: bool,
            request: &'a RuntimeRequest,
            result: &'static str,
        }
        let request: RuntimeRequest =
            serde_json::from_slice(&active.request).map_err(|_| "S17_OBS_REQUEST_DECODE")?;
        private_dir(&self.0.root)?;
        capture(
            &self
                .0
                .root
                .join(format!("refresh-{ordinal:03}-complete.json")),
            &encode(&Refresh {
                ordinal,
                sequence: active.sequence,
                automatic: active.automatic,
                request: &request,
                result: protection_class(error),
            })?,
        )?;
        let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
        state.refresh_last = Some(RefreshCompletion {
            ordinal,
            sequence: active.sequence,
            automatic: active.automatic,
            error,
        });
        self.0.changed.notify_all();
        Ok(())
    }
    /// Observes the one real refresh performed by the automatic network turn
    /// triggered by this exact completed Resume, never a started callback.
    pub(crate) fn automatic_error(
        &self,
        resume: &ObservedReply,
        expected: protection::Error,
    ) -> Check {
        if !resume.resume || resume.backend.status != ResponseStatus::Accepted {
            return Err("S17_OBS_ACTUAL_RESUME_REQUIRED");
        }
        let deadline = Instant::now() + OBSERVATION_WAIT;
        let mut state = self.0.state.lock().map_err(|_| "S17_OBS_LOCK")?;
        loop {
            if state.poisoned {
                return Err("S17_OBS_CAPTURE_FAILED");
            }
            if let Some(refresh) = state.refresh_last {
                if refresh.ordinal > resume.refresh_floor
                    && refresh.automatic
                    && refresh.sequence == resume.sequence
                {
                    if refresh.ordinal <= state.automatic_consumed {
                        return Err("S17_OBS_AUTOMATIC_REUSED");
                    }
                    if refresh.error != Some(expected) {
                        return Err("S17_OBS_AUTOMATIC_ERROR_MISMATCH");
                    }
                    if let Some((sequence, successful_turn)) = state.automatic_done {
                        if sequence == resume.sequence {
                            if !successful_turn {
                                return Err("S17_OBS_AUTOMATIC_BACKEND_ERROR");
                            }
                            state.automatic_consumed = refresh.ordinal;
                            return Ok(());
                        }
                    }
                }
            }
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err("S17_OBS_AUTOMATIC_COMPLETION_MISSING");
            }
            state = self
                .0
                .changed
                .wait_timeout(state, remaining)
                .map_err(|_| "S17_OBS_LOCK")?
                .0;
        }
    }
}

pub(crate) fn wrap(
    inner: PndrSendBackend,
    root: &Path,
) -> Check<(Observed<PndrSendBackend>, Observer)> {
    let observer = Observer::new(root)?;
    Ok((
        Observed {
            inner,
            observer: observer.clone(),
        },
        observer,
    ))
}
impl<B: Backend> Backend for Observed<B> {
    type ProofJob = B::ProofJob;
    type NetworkJob = B::NetworkJob;
    type ProofResult = B::ProofResult;
    type NetworkResult = B::NetworkResult;
    fn before_actor_turn(&mut self) -> std::result::Result<(), ActorError> {
        self.inner.before_actor_turn()
    }
    fn proof_delivery_observer(job: &Self::ProofJob) -> Option<Arc<std::sync::atomic::AtomicBool>> {
        B::proof_delivery_observer(job)
    }
    fn execute(
        &mut self,
        request: RuntimeRequest,
    ) -> std::result::Result<RuntimeResponse, ActorError> {
        let sequence = self.observer.begin(&request);
        if sequence.is_err() {
            self.observer.poison();
        }
        // Always delegate the real operation and preserve its result unchanged,
        // including when observation failed. The test caller then fails closed.
        let result = self.inner.execute(request.clone());
        if let Ok(sequence) = sequence {
            if self.observer.finish(sequence, &request, &result).is_err() {
                self.observer.poison();
            }
        }
        result
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError> {
        let mut trigger = None;
        if pool == Pool::Network {
            if let Ok(mut state) = self.observer.0.state.lock() {
                state.active = state.resume_trigger.take().map(|mut active| {
                    active.automatic = true;
                    active
                });
                trigger = state.active.as_ref().map(|active| active.sequence);
            } else {
                self.observer.0.changed.notify_all();
            }
        }
        let result = self.inner.select_work(pool);
        if pool == Pool::Network {
            if let Some(sequence) = trigger {
                #[derive(Serialize)]
                struct Automatic {
                    sequence: u64,
                    error: Option<&'static str>,
                    work_scheduled: bool,
                }
                if self
                    .observer
                    .record(
                        sequence,
                        "automatic-complete",
                        &Automatic {
                            sequence,
                            error: result.as_ref().err().map(|e| actor_error(*e)),
                            work_scheduled: result.as_ref().is_ok_and(|job| job.is_some()),
                        },
                    )
                    .is_err()
                {
                    self.observer.poison();
                }
            }
            if let Ok(mut state) = self.observer.0.state.lock() {
                if let Some(sequence) = trigger {
                    state.automatic_done =
                        Some((sequence, result.as_ref().is_ok_and(|job| job.is_none())));
                }
                state.active = None;
                self.observer.0.changed.notify_all();
            } else {
                self.observer.0.changed.notify_all();
            }
        }
        result
    }
    fn take_background_progress(&mut self) -> bool {
        self.inner.take_background_progress()
    }
    fn prove(job: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError> {
        B::prove(job)
    }
    fn network(job: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError> {
        B::network(job)
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError> {
        self.inner.apply_result(ticket, result)
    }
    fn defer(
        &mut self,
        ticket: JobTicket,
        reason: DeferReason,
    ) -> std::result::Result<(), ActorError> {
        self.inner.defer(ticket, reason)
    }
    fn cancel_all_durable(&mut self, reason: DeferReason) -> std::result::Result<(), ActorError> {
        let result = self.inner.cancel_all_durable(reason);
        if let Ok(mut state) = self.observer.0.state.lock() {
            state.resume_trigger = None;
        } else {
            self.observer.0.changed.notify_all();
        }
        result
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_actor::RuntimeActor;
    use crate::runtime_ipc::ResponseCode;
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, AtomicUsize, Ordering},
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Root(PathBuf);
    impl Root {
        fn new() -> Self {
            let n = NEXT.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!("s17-observe-{}-{n}", std::process::id()));
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&path)
                .expect("synthetic root");
            Self(path)
        }
        fn observer(&self) -> Observer {
            Observer::new(&self.0.join("observations")).expect("synthetic observer")
        }
    }
    impl Drop for Root {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    struct Delayed {
        calls: Arc<AtomicUsize>,
        error: bool,
    }
    impl Backend for Delayed {
        type ProofJob = ();
        type NetworkJob = ();
        type ProofResult = ();
        type NetworkResult = ();
        fn execute(
            &mut self,
            _: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            self.calls.fetch_add(1, Ordering::Relaxed);
            std::thread::sleep(Duration::from_millis(950));
            if self.error {
                Err(ActorError::Backend)
            } else {
                Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded))
            }
        }
        fn select_work(
            &mut self,
            _: Pool,
        ) -> std::result::Result<Option<WorkJob<(), ()>>, ActorError> {
            Ok(None)
        }
        fn prove(_: ()) -> std::result::Result<(), WorkerError> {
            Err(WorkerError::Failed)
        }
        fn network(_: ()) -> std::result::Result<(), WorkerError> {
            Err(WorkerError::Failed)
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<(), ()>,
        ) -> std::result::Result<Apply, ActorError> {
            Ok(Apply::DeferredRetained)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
    }
    fn release() -> TypedRuntimeCommand {
        TypedRuntimeCommand::Release {
            command_id: "a1".repeat(16),
        }
    }
    fn request(command: TypedRuntimeCommand) -> RuntimeRequest {
        RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command,
        }
    }
    fn unknown() -> RuntimeResponse {
        let mut r = RuntimeResponse::new(ResponseStatus::Unknown);
        r.error_code = Some(ResponseCode::QueryCommand);
        r
    }

    #[test]
    fn unknown_ipc_observes_one_new_delayed_actual_backend_completion() {
        let root = Root::new();
        let observer = root.observer();
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = Observed {
            inner: Delayed {
                calls: calls.clone(),
                error: false,
            },
            observer: observer.clone(),
        };
        let actor = RuntimeActor::start(&root.0.join("a.sock"), backend).expect("synthetic actor");
        let reply = observer
            .call(&root.0.join("a.sock"), release())
            .expect("actual delayed completion");
        assert!(reply.ipc.status == ResponseStatus::Unknown);
        assert!(reply.ipc.error_code == Some(ResponseCode::QueryCommand));
        assert!(reply.backend.status == ResponseStatus::Refused);
        assert!(reply.backend.error_code == Some(ResponseCode::AuthorityGuarded));
        assert!(calls.load(Ordering::Relaxed) == 1, "no resend");
        assert!(observer
            .await_completion(
                reply.sequence,
                &encode(&request(release())).unwrap(),
                unknown(),
                Duration::ZERO
            )
            .is_err());
        let report = actor.shutdown().expect("synthetic shutdown");
        assert!(report.result.is_ok());
    }
    #[test]
    fn actual_backend_error_is_preserved_as_error_after_unknown_ipc() {
        let root = Root::new();
        let observer = root.observer();
        let calls = Arc::new(AtomicUsize::new(0));
        let backend = Observed {
            inner: Delayed {
                calls: calls.clone(),
                error: true,
            },
            observer: observer.clone(),
        };
        let actor = RuntimeActor::start(&root.0.join("a.sock"), backend).expect("synthetic actor");
        assert!(
            observer.call(&root.0.join("a.sock"), release()).err()
                == Some("S17_OBS_ACTUAL_BACKEND_ERROR")
        );
        assert!(calls.load(Ordering::Relaxed) == 1);
        let report = actor.shutdown().expect("synthetic shutdown");
        assert!(report.result.is_err());
    }
    #[test]
    fn stale_wrong_route_missing_and_backend_error_never_become_success() {
        let root = Root::new();
        let observer = root.observer();
        let actual = request(release());
        let sequence = observer.begin(&actual).unwrap();
        observer
            .finish(
                sequence,
                &actual,
                &Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded)),
            )
            .unwrap();
        let wrong = request(TypedRuntimeCommand::Export {
            command_id: "a1".repeat(16),
            path: "/synthetic/owned-export".into(),
        });
        assert!(observer
            .await_completion(
                sequence,
                &encode(&wrong).unwrap(),
                unknown(),
                Duration::ZERO
            )
            .is_err());
        assert!(observer
            .await_completion(
                sequence + 1,
                &encode(&actual).unwrap(),
                unknown(),
                Duration::ZERO
            )
            .is_err());
        let reply = observer
            .await_completion(
                sequence,
                &encode(&actual).unwrap(),
                unknown(),
                Duration::ZERO,
            )
            .unwrap();
        assert!(
            reply
                .protection_error(protection::Error::Incomplete)
                .is_err(),
            "no refresh is no proof"
        );
        assert!(observer
            .await_completion(
                sequence,
                &encode(&actual).unwrap(),
                unknown(),
                Duration::ZERO
            )
            .is_err());
        assert!(observer
            .await_completion(
                sequence + 1,
                &encode(&actual).unwrap(),
                unknown(),
                Duration::ZERO
            )
            .is_err());
        let next = observer.begin(&actual).unwrap();
        observer
            .finish(next, &actual, &Err(ActorError::Backend))
            .unwrap();
        assert!(observer
            .await_completion(next, &encode(&actual).unwrap(), unknown(), Duration::ZERO)
            .is_err());
    }
    struct Incomplete;
    impl ProtectionSource for Incomplete {
        fn refresh(&mut self) -> protection::Result<protection::CheckedProtection> {
            Err(protection::Error::Incomplete)
        }
    }
    #[test]
    fn new_refresh_completion_is_bound_to_route_and_exact_error() {
        let root = Root::new();
        let observer = root.observer();
        let actual = request(release());
        let sequence = observer.begin(&actual).unwrap();
        let mut source = observer.source(Box::new(Incomplete));
        assert!(matches!(
            source.refresh(),
            Err(protection::Error::Incomplete)
        ));
        observer
            .finish(
                sequence,
                &actual,
                &Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded)),
            )
            .unwrap();
        let reply = observer
            .await_completion(
                sequence,
                &encode(&actual).unwrap(),
                unknown(),
                Duration::ZERO,
            )
            .unwrap();
        assert!(reply
            .protection_error(protection::Error::Incomplete)
            .is_ok());
        assert!(reply.protection_error(protection::Error::Readback).is_err());
        // A prior completed Incomplete cannot prove a new Export's error.
        let export = request(TypedRuntimeCommand::Export {
            command_id: "a1".repeat(16),
            path: "/synthetic/owned-export".into(),
        });
        let next = observer.begin(&export).unwrap();
        observer
            .finish(
                next,
                &export,
                &Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded)),
            )
            .unwrap();
        let later = observer
            .await_completion(next, &encode(&export).unwrap(), unknown(), Duration::ZERO)
            .unwrap();
        assert!(later
            .protection_error(protection::Error::Incomplete)
            .is_err());
    }
    struct Automatic {
        armed: bool,
        source: Box<dyn ProtectionSource>,
    }
    impl Backend for Automatic {
        type ProofJob = ();
        type NetworkJob = ();
        type ProofResult = ();
        type NetworkResult = ();
        fn execute(
            &mut self,
            request: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            if matches!(request.command, TypedRuntimeCommand::Resume) {
                self.armed = true;
            }
            Ok(RuntimeResponse::new(ResponseStatus::Accepted))
        }
        fn select_work(
            &mut self,
            pool: Pool,
        ) -> std::result::Result<Option<WorkJob<(), ()>>, ActorError> {
            if pool == Pool::Network && self.armed {
                self.armed = false;
                let _actual = self.source.refresh();
            }
            Ok(None)
        }
        fn prove(_: ()) -> std::result::Result<(), WorkerError> {
            Err(WorkerError::Failed)
        }
        fn network(_: ()) -> std::result::Result<(), WorkerError> {
            Err(WorkerError::Failed)
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<(), ()>,
        ) -> std::result::Result<Apply, ActorError> {
            Ok(Apply::DeferredRetained)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
    }
    #[test]
    fn automatic_error_requires_new_completion_from_exact_resume() {
        let root = Root::new();
        let observer = root.observer();
        let mut backend = Observed {
            inner: Automatic {
                armed: false,
                source: observer.source(Box::new(Incomplete)),
            },
            observer: observer.clone(),
        };
        let req = request(TypedRuntimeCommand::Resume);
        assert!(backend.execute(req.clone()).is_ok());
        let reply = observer
            .await_completion(1, &encode(&req).unwrap(), unknown(), Duration::ZERO)
            .unwrap();
        assert!(backend.select_work(Pool::Network).is_ok());
        assert!(observer
            .automatic_error(&reply, protection::Error::Readback)
            .is_err());
        assert!(observer
            .automatic_error(&reply, protection::Error::Incomplete)
            .is_ok());
        assert!(observer
            .automatic_error(&reply, protection::Error::Incomplete)
            .is_err());
    }
}
