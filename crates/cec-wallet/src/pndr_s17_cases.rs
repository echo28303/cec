//! Fixed S17 observations against the real common actor. None of these helpers
//! mints protection or treats an attempted operation as a successful release.
//! The parent fixture owns provisioning, source installation and case counting.
use super::*;
use crate::runtime_actor::pndr_send_actor::Coordinator;
use crate::runtime_ipc::{self, ResponseCode, ResponseStatus, TypedRuntimeCommand};
use std::os::unix::fs::FileExt;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Copy)]
pub(super) enum EscapePause {
    BeforeDecision,
    AfterDecision,
}

struct PausingEscape {
    native: Arc<cec_abci::pndr_publication::Authority>,
    phase: EscapePause,
    arrived: std::sync::mpsc::SyncSender<()>,
    resume: std::sync::mpsc::Receiver<()>,
}
impl crate::pndr_send_protection::EscapeAuthority for PausingEscape {
    fn commit_escape(
        &mut self,
        protection: &crate::pndr_send_protection::CheckedProtection,
        intent: &crate::pndr_send_protection::EscapeIntent,
    ) -> crate::pndr_send_protection::Result<crate::pndr_send_protection::EscapeDecision> {
        use crate::pndr_send_protection::{Error, EscapeAuthority, NativeEscapeAuthority};
        let pause = |this: &Self| -> crate::pndr_send_protection::Result<()> {
            this.arrived.send(()).map_err(|_| Error::Authority)?;
            this.resume
                .recv_timeout(Duration::from_secs(120))
                .map_err(|_| Error::Authority)
        };
        if matches!(self.phase, EscapePause::BeforeDecision) {
            pause(self)?;
        }
        let decision = NativeEscapeAuthority {
            authority: &self.native,
        }
        .commit_escape(protection, intent)?;
        if matches!(self.phase, EscapePause::AfterDecision) {
            pause(self)?;
        }
        Ok(decision)
    }
}

/// A real native release paused on one side of the actual shared authority
/// commit. The wrapper cannot construct or approve a decision itself.
pub(super) struct PausedRelease {
    arrived: std::sync::mpsc::Receiver<()>,
    resume: Option<std::sync::mpsc::SyncSender<()>>,
    worker: Option<std::thread::JoinHandle<Check<crate::pndr_s17_observed_actor::ObservedReply>>>,
}
impl PausedRelease {
    pub(super) fn wait_boundary(&self) -> Check {
        self.arrived
            .recv_timeout(Duration::from_secs(120))
            .map_err(|_| "FENCE_REAL_ESCAPE_BOUNDARY")
    }
    pub(super) fn finish(mut self) -> Check<crate::pndr_s17_observed_actor::ObservedReply> {
        self.resume
            .take()
            .ok_or("FENCE_RESUME_ONCE")?
            .send(())
            .map_err(|_| "FENCE_RESUME")?;
        self.worker
            .take()
            .ok_or("FENCE_WORKER_ONCE")?
            .join()
            .map_err(|_| "FENCE_RELEASE_THREAD")?
    }
}
impl Drop for PausedRelease {
    fn drop(&mut self) {
        // Failed orchestration releases its owned waiter before joining it.
        // A disconnected/expired boundary never creates release permission.
        if let Some(resume) = self.resume.take() {
            let _ = resume.send(());
        }
        if let Some(worker) = self.worker.take() {
            let _ = worker.join();
        }
    }
}

/// Private comparisons deliberately have no Debug implementation.
pub(crate) struct NativeSnapshot {
    generation: u64,
    state: crate::Id,
    locks: Zeroizing<Vec<u8>>,
    bytes: Zeroizing<Vec<u8>>,
    local_command: String,
}
impl NativeSnapshot {
    pub(crate) fn take(wallet: &mut WalletV2, command: crate::Id) -> Check<Self> {
        let intent = wallet
            .store
            .intent_data(&command)
            .map_err(|_| "CASE_INTENT")?;
        let mut locks = Vec::with_capacity(intent.inputs.len());
        for nf in &intent.inputs {
            let lock = wallet
                .store
                .lock_data(nf)
                .map_err(|_| "CASE_LOCK")?
                .ok_or("CASE_LOCK_REQUIRED")?;
            locks.push((*nf, lock));
        }
        let outbox = wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "CASE_OUTBOX")?
            .ok_or("CASE_OUTBOX_REQUIRED")?;
        let request = wallet
            .store
            .pndr_send_request(&command)
            .map_err(|_| "CASE_REQUEST")?
            .ok_or("CASE_REQUEST_REQUIRED")?;
        let frames = wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "CASE_FRAMES")?;
        let mut individual_frames = Vec::with_capacity(outbox.packages.len());
        for output in 0..outbox.packages.len() {
            individual_frames.push((
                wallet
                    .store
                    .pndr_frame(&command, output, Purpose::Note)
                    .map_err(|_| "CASE_FRAME")?,
                wallet
                    .store
                    .pndr_frame(&command, output, Purpose::LaterReference)
                    .map_err(|_| "CASE_FRAME")?,
            ));
        }
        let financial = wallet
            .store
            .financial_metadata_bytes()
            .map_err(|_| "CASE_FINANCIAL")?;
        // Unlike the release-state identifier this comparison also covers the
        // signed-private boundary before sealing has installed every frame.
        let records = encode_private(&(
            &request,
            &intent,
            &outbox,
            &frames,
            &individual_frames,
            financial.as_slice(),
        ))?;
        let state = Sha256::digest(records.as_slice()).into();
        Ok(Self {
            generation: wallet.store.generation(),
            state,
            locks: encode_private(&locks)?,
            bytes: Zeroizing::new(outbox.bytes.clone()),
            local_command: wallet
                .pndr_local_command_id(command)
                .map_err(|_| "CASE_LOCAL_COMMAND")?,
        })
    }
    pub(crate) fn matches(&self, wallet: &mut WalletV2, command: crate::Id) -> Check {
        let after = Self::take(wallet, command)?;
        need(
            self.generation == after.generation
                && self.state == after.state
                && self.locks == after.locks
                && self.bytes == after.bytes
                && self.local_command == after.local_command,
            "CASE_EXACT_NATIVE_STATE_RETAINED",
        )
    }
}

struct ActorSnapshot {
    native: NativeSnapshot,
    dispatch: Zeroizing<Vec<u8>>,
    export: Zeroizing<Vec<u8>>,
    successes: u64,
}

/// Reads only an already-owned sink descriptor and does not move its append
/// position. Bounds include all fixed retry observations; no arbitrary path is
/// accepted here.
pub(super) fn sink_bytes(file: &Arc<Mutex<fs::File>>) -> Check<Zeroizing<Vec<u8>>> {
    let file = file.lock().map_err(|_| "CASE_SINK_LOCK")?;
    let m = file.metadata().map_err(|_| "CASE_SINK_METADATA")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o7777 == 0o600
            && m.len() <= (16 * cec_crypto::pndr_public::T_LEN) as u64,
        "CASE_OWNED_SINK_BOUND",
    )?;
    let mut bytes = Zeroizing::new(vec![0; m.len() as usize]);
    let mut at = 0;
    while at < bytes.len() {
        let n = file
            .read_at(&mut bytes[at..], at as u64)
            .map_err(|_| "CASE_SINK_READ")?;
        need(n != 0, "CASE_SINK_READ_COMPLETE")?;
        at += n;
    }
    Ok(bytes)
}

pub(super) struct ActorCases<'a> {
    endpoint: &'a Path,
    coordinator: &'a Arc<Mutex<Coordinator>>,
    local_command: &'a str,
    observations: &'a crate::pndr_s17_observed_actor::Observer,
}
impl<'a> ActorCases<'a> {
    pub(super) fn new(
        endpoint: &'a Path,
        coordinator: &'a Arc<Mutex<Coordinator>>,
        local_command: &'a str,
        observations: &'a crate::pndr_s17_observed_actor::Observer,
    ) -> Self {
        Self {
            endpoint,
            coordinator,
            local_command,
            observations,
        }
    }
    pub(super) fn start_paused_release(&self, phase: EscapePause) -> Check<PausedRelease> {
        let (arrived_tx, arrived) = std::sync::mpsc::sync_channel(1);
        let (resume_tx, resume_rx) = std::sync::mpsc::sync_channel(1);
        {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            c.escape = Box::new(PausingEscape {
                native: c.native.clone(),
                phase,
                arrived: arrived_tx,
                resume: resume_rx,
            });
        }
        let observations = self.observations.clone();
        let endpoint = self.endpoint.to_path_buf();
        let command = self.local_command.to_owned();
        let worker = std::thread::spawn(move || {
            observations.call(
                &endpoint,
                TypedRuntimeCommand::Release {
                    command_id: command,
                },
            )
        });
        Ok(PausedRelease {
            arrived,
            resume: Some(resume_tx),
            worker: Some(worker),
        })
    }
    fn snapshot(&self) -> Check<ActorSnapshot> {
        let mut c = self
            .coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?;
        let command = c.command;
        Ok(ActorSnapshot {
            native: NativeSnapshot::take(&mut c.wallet, command)?,
            dispatch: sink_bytes(&c.dispatch)?,
            export: sink_bytes(&c.export)?,
            successes: c.successful_sinks,
        })
    }
    fn observed(
        &self,
        command: TypedRuntimeCommand,
    ) -> Check<crate::pndr_s17_observed_actor::ObservedReply> {
        self.observations.call(self.endpoint, command)
    }
    fn request(&self, command: TypedRuntimeCommand) -> Check<crate::runtime_ipc::RuntimeResponse> {
        self.observed(command).map(|reply| reply.backend)
    }
    fn release(&self) -> TypedRuntimeCommand {
        TypedRuntimeCommand::Release {
            command_id: self.local_command.into(),
        }
    }
    fn export(&self) -> Check<TypedRuntimeCommand> {
        let c = self
            .coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?;
        Ok(TypedRuntimeCommand::Export {
            command_id: self.local_command.into(),
            path: c.export_path.clone(),
        })
    }
    fn unchanged(&self, before: &ActorSnapshot) -> Check {
        let after = self.snapshot()?;
        let mut c = self
            .coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?;
        let command = c.command;
        before.native.matches(&mut c.wallet, command)?;
        need(
            before.dispatch == after.dispatch
                && before.export == after.export
                && before.successes == after.successes,
            "CASE_ZERO_EGRESS_AND_MUTATION",
        )
    }
    fn accepted_append(&self, before: &ActorSnapshot, export: bool) -> Check {
        let after = self.snapshot()?;
        let mut c = self
            .coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?;
        let command = c.command;
        before.native.matches(&mut c.wallet, command)?;
        let (old, new, untouched) = if export {
            (
                &before.export,
                &after.export,
                before.dispatch == after.dispatch,
            )
        } else {
            (
                &before.dispatch,
                &after.dispatch,
                before.export == after.export,
            )
        };
        need(
            untouched
                && after.successes == before.successes + 1
                && new.len() == old.len() + before.native.bytes.len()
                && new.starts_with(old.as_slice())
                && new[old.len()..] == before.native.bytes[..],
            "CASE_EXACT_RETAINED_BYTES_APPENDED",
        )
    }
    /// A manual retry and an explicit one-shot automatic retry both consume the
    /// installed actual fresh provider source and the same checked native gate.
    pub(super) fn manual_and_automatic_retry(&self) -> Check {
        let before = self.snapshot()?;
        need(
            self.request(self.release())?.status == ResponseStatus::Accepted,
            "CASE_MANUAL_RETRY_ACCEPTED",
        )?;
        self.accepted_append(&before, false)?;
        let before = self.snapshot()?;
        need(
            self.request(TypedRuntimeCommand::Resume)?.status == ResponseStatus::Accepted,
            "CASE_RESUME_ACCEPTED",
        )?;
        let deadline = Instant::now() + Duration::from_secs(120);
        loop {
            let n = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?
                .successful_sinks;
            if n != before.successes {
                break;
            }
            need(Instant::now() < deadline, "CASE_AUTOMATIC_RETRY_TIMEOUT")?;
            std::thread::sleep(Duration::from_millis(5));
        }
        self.accepted_append(&before, false)
    }
    pub(super) fn owner_signed_export(&self) -> Check {
        let before = self.snapshot()?;
        need(
            self.request(self.export()?)?.status == ResponseStatus::Accepted,
            "CASE_OWNER_EXPORT_ACCEPTED",
        )?;
        self.accepted_append(&before, true)
    }
    /// The caller installs a real incomplete/expired/uncertain source. Refusal
    /// must originate at the real actor with its fixed guarded error class.
    pub(super) fn guarded_manual_and_export(
        &self,
        expected: Option<crate::pndr_send_protection::Error>,
    ) -> Check {
        let before = self.snapshot()?;
        for command in [self.release(), self.export()?] {
            let reply = self.observed(command)?;
            need(
                reply.backend.status == ResponseStatus::Refused
                    && reply.backend.error_code == Some(ResponseCode::AuthorityGuarded),
                "CASE_EXACT_GUARDED_REFUSAL",
            )?;
            if let Some(expected) = expected {
                reply.protection_error(expected)?;
            }
        }
        self.unchanged(&before)
    }
    pub(super) fn guarded_automatic_retry(
        &self,
        expected: crate::pndr_send_protection::Error,
    ) -> Check {
        let before = self.snapshot()?;
        let reply = self.observed(TypedRuntimeCommand::Resume)?;
        need(
            reply.backend.status == ResponseStatus::Accepted,
            "CASE_RESUME_ACCEPTED",
        )?;
        self.observations.automatic_error(&reply, expected)?;
        self.unchanged(&before)
    }
    /// No encrypted-native read occurs through the now-fenced live lease.
    /// Native records are compared only after the caller's cold guarded reopen.
    fn unchanged_sinks(&self, before: &ActorSnapshot) -> Check {
        let c = self
            .coordinator
            .lock()
            .map_err(|_| "FENCE_COORDINATOR_LOCK")?;
        need(
            c.successful_sinks == before.successes
                && sink_bytes(&c.dispatch)? == before.dispatch
                && sink_bytes(&c.export)? == before.export,
            "FENCE_ZERO_NEW_EXACT_SINK_BYTES",
        )
    }
    pub(super) fn unsupported_routes(&self, request: &crate::PaymentRequest) -> Check {
        let before = self.snapshot()?;
        let address = crate::address::encode_address(&request.network, &request.receiver)
            .map_err(|_| "CASE_VALID_NATIVE_ADDRESS")?;
        let commands = [
            TypedRuntimeCommand::Send {
                command_id: self.local_command.into(),
                address: address.clone(),
                amount: request.amount,
            },
            TypedRuntimeCommand::Prepare {
                command_id: self.local_command.into(),
                address,
                amount: request.amount,
            },
            TypedRuntimeCommand::Recover {
                command_id: self.local_command.into(),
                original_tx_id_hex: "17".repeat(32),
            },
            TypedRuntimeCommand::SwapPrepared {
                command_id: self.local_command.into(),
            },
            TypedRuntimeCommand::Pause,
            TypedRuntimeCommand::Policy {
                policy: runtime_ipc::RuntimePolicy {
                    version: 1,
                    enabled: false,
                    max_candidates_per_root: 1,
                    max_fee_per_root: 1,
                    aggregate_fee_limit: 1,
                    max_active_roots: 1,
                    scope: None,
                },
            },
        ];
        for command in commands {
            let reply = self.request(command)?;
            need(
                reply.status == ResponseStatus::Refused
                    && reply.error_code == Some(ResponseCode::AuthorityGuarded),
                "CASE_UNSUPPORTED_EXACT_REFUSAL",
            )?;
        }
        {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            let Coordinator {
                wallet,
                view,
                crypto,
                command,
                ..
            } = &mut *c;
            crate::pndr_s17_sender_controls::legacy_and_unsupported_controls(
                wallet, view, crypto, *command, request,
            )
            .map_err(|_| "CASE_REAL_LEGACY_HELPERS_REFUSED")?;
        }
        self.unchanged(&before)
    }
    pub(super) fn helper_serialization_and_cancel(&self) -> Check {
        use crate::runtime_actor::{Backend, DeferReason};
        let before = self.snapshot()?;
        for field in ["protected", "allow", "protection", "checked"] {
            let mut command =
                serde_json::json!({"command":"release","command_id":self.local_command});
            command
                .as_object_mut()
                .ok_or("CASE_INJECTION_OBJECT")?
                .insert(field.into(), serde_json::Value::Bool(true));
            let injected = serde_json::json!({"schema":runtime_ipc::SCHEMA,"command":command});
            let encoded = encode_private(&injected)?;
            need(
                runtime_ipc::decode_request(&encoded).is_err(),
                "CASE_CALLER_AUTHORITY_FIELD_REJECTED",
            )?;
        }
        let mut backend =
            crate::runtime_actor::pndr_send_actor::PndrSendBackend::new(self.coordinator.clone());
        backend
            .cancel_all_durable(DeferReason::Stopping)
            .map_err(|_| "CASE_ACTUAL_CANCEL")?;
        self.unchanged(&before)
    }
    pub(super) fn authenticated_possible_exposure(&self) -> Check {
        use crate::wallet_store::pndr_send_store::ExposureObservation;
        let before = self.snapshot()?;
        {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            let command = c.command;
            let native = c.native.clone();
            match c
                .wallet
                .store
                .pndr_recovered_exposure(&command, &native)
                .map_err(|_| "CASE_AUTHENTIC_ESCAPE_LOOKUP")?
            {
                ExposureObservation::AuthenticatedPossible { decisions } => {
                    need((1..=16).contains(&decisions), "CASE_AUTHENTIC_ESCAPE_COUNT")?
                }
                ExposureObservation::Unknown => return Err("CASE_AUTHENTIC_ESCAPE_REQUIRED"),
            }
        }
        self.unchanged(&before)
    }
    /// A genuine authenticated replay with no inclusion is an unknown outcome,
    /// never an excuse to recreate the payment, release locks or refund credit.
    pub(super) fn genuine_not_found_retains(&self) -> Check {
        let before = self.snapshot()?;
        {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            let Coordinator {
                wallet,
                view,
                crypto,
                command,
                ..
            } = &mut *c;
            need(
                matches!(
                    wallet.pndr_inspect_inclusion(view, crypto, *command),
                    Err(crate::WalletError::NotSynchronized)
                ),
                "CASE_ACTUAL_REPLAY_NOT_FOUND",
            )?;
        }
        self.unchanged(&before)
    }
    /// Injects a real OS write failure using a read-only descriptor for the
    /// *same owned sink inode*. The remote decision can already be durable; the
    /// resulting uncertainty must preserve every private obligation.
    pub(super) fn actual_sink_failure_retains(&self, read_only: fs::File) -> Check {
        use std::os::fd::AsRawFd;
        let before = self.snapshot()?;
        let replacement = Arc::new(Mutex::new(read_only));
        let original = {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            {
                let original = c.dispatch.lock().map_err(|_| "CASE_SINK_LOCK")?;
                let supplied = replacement.lock().map_err(|_| "CASE_SINK_LOCK")?;
                let a = original.metadata().map_err(|_| "CASE_SINK_METADATA")?;
                let b = supplied.metadata().map_err(|_| "CASE_SINK_METADATA")?;
                let flags = unsafe { libc::fcntl(supplied.as_raw_fd(), libc::F_GETFL) };
                need(
                    a.dev() == b.dev()
                        && a.ino() == b.ino()
                        && flags >= 0
                        && flags & libc::O_ACCMODE == libc::O_RDONLY,
                    "CASE_SAME_SINK_READ_ONLY_DESCRIPTOR",
                )?;
            }
            std::mem::replace(&mut c.dispatch, replacement)
        };
        let response = self.request(self.release());
        // Acquiring the actual actor-owned coordinator also joins a request
        // whose local response timed out; cancellation never abandons its sink.
        self.coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?
            .dispatch = original;
        let response = response?;
        need(
            response.status == ResponseStatus::Refused
                && response.error_code == Some(ResponseCode::AuthorityGuarded),
            "CASE_ACTUAL_SINK_FAILURE_REFUSED",
        )?;
        self.unchanged(&before)?;
        self.authenticated_possible_exposure()
    }
    pub(super) fn repeated_confirm(
        &self,
        request: &crate::PaymentRequest,
        recipient: &crate::pndr_send_contact::CheckedReceivingPolicy,
        sender: &crate::pndr_send_contact::CheckedReceivingPolicy,
    ) -> Check {
        let before = self.snapshot()?;
        {
            let mut c = self
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            let Coordinator {
                wallet,
                view,
                command,
                ..
            } = &mut *c;
            for _ in 0..2 {
                need(
                    matches!(
                        wallet.pndr_begin_send(
                            view,
                            *command,
                            request,
                            recipient,
                            sender,
                            recipient.trusted_now().max(sender.trusted_now())
                        ),
                        Ok(crate::wallet_v2::pndr_send::PndrBegin::Retained)
                    ),
                    "CASE_REPEATED_CONFIRM_RETAINED",
                )?;
            }
        }
        self.unchanged(&before)
    }
}

/// Runs only after the parent installs the independently signed monetary
/// receipt and checkpoint history. No ACK, timeout or supplied txid constructs
/// the checked inclusion accepted here.
pub(super) fn authentic_terminal_reconciliation(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    crypto: &cec_crypto::NativeCrypto,
    command: crate::Id,
) -> Check {
    let outbox = wallet
        .store
        .pndr_outbox(&command)
        .map_err(|_| "CASE_TERMINAL_OUTBOX")?
        .ok_or("CASE_TERMINAL_OUTBOX")?;
    let original_bytes = Zeroizing::new(outbox.bytes.clone());
    let frames = encode_private(
        &wallet
            .store
            .pndr_frames(&command)
            .map_err(|_| "CASE_TERMINAL_FRAMES")?,
    )?;
    let intent = wallet
        .store
        .intent_data(&command)
        .map_err(|_| "CASE_TERMINAL_INTENT")?;
    let before = wallet
        .store
        .metadata()
        .map_err(|_| "CASE_TERMINAL_METADATA")?
        .active_ordinary;
    let inclusion = wallet
        .pndr_inspect_inclusion(view, crypto, command)
        .map_err(|_| "CASE_AUTHENTIC_HISTORY_INCLUSION_REQUIRED")?;
    need(
        wallet
            .apply_inclusion(inclusion)
            .map_err(|_| "CASE_ACTUAL_TERMINAL_COMMIT")?,
        "CASE_FIRST_TERMINAL_RETIREMENT",
    )?;
    need(
        wallet
            .store
            .state_data(&outbox.tx)
            .map_err(|_| "CASE_TERMINAL_STATE")?
            .ok_or("CASE_TERMINAL_STATE")?
            .state
            == crate::wallet_store::CurrentState::Checkpointed,
        "CASE_CHECKPOINTED_NATIVE_STATE",
    )?;
    for nf in &intent.inputs {
        need(
            wallet
                .store
                .lock_data(nf)
                .map_err(|_| "CASE_TERMINAL_LOCK")?
                .is_none(),
            "CASE_AUTHENTIC_CONSUMED_LOCK_RETIRED",
        )?;
    }
    need(
        wallet
            .store
            .metadata()
            .map_err(|_| "CASE_TERMINAL_METADATA")?
            .active_ordinary
            .checked_add(1)
            == Some(before),
        "CASE_ORDINARY_SLOT_RETIRED_ONCE",
    )?;
    need(
        wallet
            .store
            .pndr_outbox(&command)
            .map_err(|_| "CASE_TERMINAL_OUTBOX")?
            .ok_or("CASE_TERMINAL_OUTBOX")?
            .bytes
            .as_slice()
            == original_bytes.as_slice()
            && encode_private(
                &wallet
                    .store
                    .pndr_frames(&command)
                    .map_err(|_| "CASE_TERMINAL_FRAMES")?,
            )? == frames,
        "CASE_TERMINAL_HISTORY_PRESERVES_EXACT_CANDIDATE_AND_FRAMES",
    )
}

/// Each PASS follows actual signal9 plus the parent's genuine same-operation
/// reopen audit. The callback finishes protection after stage1 and reconstructs
/// the original outbox source between the later crashes; no initializer runs.
pub(super) fn run_three_crashes(
    context: &Path,
    captures: &Path,
    mut after_kill: impl FnMut(crate::pndr_s17_kill_tests::Boundary) -> Check,
) -> Check {
    use crate::pndr_s17_kill_tests::{Boundary, kill_at_native_boundary};
    for (name, boundary, component) in [
        (
            "T07.kill_signed_private",
            Boundary::SignedPrivate,
            "signed-private",
        ),
        (
            "T07.kill_protected_before_escape",
            Boundary::Protected,
            "protected",
        ),
        (
            "T07.kill_after_sink_before_reply",
            Boundary::SinkReceived,
            "sink-received",
        ),
    ] {
        case(name, || {
            kill_at_native_boundary(boundary, &captures.join(component), context)?;
            after_kill(boundary)
        })?;
    }
    Ok(())
}

/// Controls change only the laboratory coordinator's *evidence delivery*.
/// Independently saved expected bodies, enrolled roots and the production gate
/// remain unchanged. Every fault is cleared before returning, including FAIL.
pub(super) struct ProtectionCases<'a> {
    pub(super) endpoint: &'a Path,
    pub(super) enrollment: &'a [u8],
    pub(super) obligation: &'a crate::pndr_send_protection::Obligation,
    pub(super) archive: &'a crate::wallet_store::pndr_recovery::CheckedSenderArchive,
    pub(super) clock: &'a Path,
    pub(super) until: u64,
    pub(super) actor: ActorCases<'a>,
}
impl ProtectionCases<'_> {
    fn source(
        &self,
        enrollment: &[u8],
        until: u64,
    ) -> crate::pndr_send_protection::Result<crate::pndr_send_protection::SocketProtectionSource>
    {
        crate::pndr_send_protection::SocketProtectionSource::enrolled(
            self.endpoint.into(),
            enrollment,
            self.obligation.clone(),
            self.archive.clone(),
            self.clock.into(),
            until,
        )
    }
    fn control(&self, body: &[u8]) -> Check {
        crate::pndr_send_protection::coordinator_request(self.endpoint, 25, body)
            .map(|_| ())
            .map_err(|_| "CASE_PROVIDER_FAULT_CONTROL")
    }
    fn install(&self, source: crate::pndr_send_protection::SocketProtectionSource) -> Check {
        self.actor
            .coordinator
            .lock()
            .map_err(|_| "CASE_COORDINATOR_LOCK")?
            .protection_source = Some(self.actor.observations.source(Box::new(source)));
        Ok(())
    }
    fn exact_source_error(
        &self,
        source: &mut crate::pndr_send_protection::SocketProtectionSource,
        expected: crate::pndr_send_protection::Error,
    ) -> Check {
        use crate::pndr_send_protection::ProtectionSource;
        match source.refresh() {
            Err(actual) if actual == expected => Ok(()),
            _ => Err("CASE_PRODUCTION_PROTECTION_ERROR_CLASS"),
        }
    }
    fn fault(&self, body: &[u8], expected: crate::pndr_send_protection::Error) -> Check {
        self.fault_with_actor(body, expected, true)
    }
    fn fault_with_actor(
        &self,
        body: &[u8],
        expected: crate::pndr_send_protection::Error,
        check_actor: bool,
    ) -> Check {
        let result = (|| {
            self.control(body)?;
            let mut source = self
                .source(self.enrollment, self.until)
                .map_err(|_| "CASE_ORIGINAL_SOURCE_CONSTRUCTION")?;
            self.exact_source_error(&mut source, expected)?;
            if !check_actor {
                return Ok(());
            }
            self.install(
                self.source(self.enrollment, self.until)
                    .map_err(|_| "CASE_ORIGINAL_SOURCE_CONSTRUCTION")?,
            )?;
            self.actor.guarded_manual_and_export(Some(expected))
        })();
        let cleared = self.control(&[0]);
        // Restoring a genuine source does not authorize any release by itself.
        let restored = self
            .source(self.enrollment, self.until)
            .map_err(|_| "CASE_ORIGINAL_SOURCE_CONSTRUCTION")
            .and_then(|source| self.install(source));
        result?;
        cleared?;
        restored
    }
    fn omit(&self, node: &crate::pndr_send_protection::Dependency) -> Check {
        let scope = match node.scope {
            crate::pndr_send_protection::Scope::Recipient => 0,
            crate::pndr_send_protection::Scope::Sender => 1,
        };
        let mut body = vec![5, scope];
        body.extend(node.digest);
        self.fault(&body, crate::pndr_send_protection::Error::Incomplete)
    }
    pub(super) fn one_copy_and_same_domain(&self) -> Check {
        use crate::pndr_send_protection::{self as protect, ProtectionSource};
        self.fault(&[1], protect::Error::Incomplete)?;
        self.fault(&[2], protect::Error::Receipt)?;
        let enrollment = protect::coordinator_request(self.endpoint, 26, &[1])
            .map_err(|_| "CASE_SAME_DOMAIN_ORIGINAL_DECLARATION")?;
        let result = match self.source(&enrollment, self.until) {
            Err(protect::Error::Domain) => Ok(()),
            Ok(mut source) => match source.refresh() {
                Err(protect::Error::Domain) => Ok(()),
                _ => Err("CASE_SAME_DOMAIN_REFUSAL_REQUIRED"),
            },
            _ => Err("CASE_SAME_DOMAIN_REFUSAL_REQUIRED"),
        };
        let cleared = self.control(&[0]);
        let restored = self
            .source(self.enrollment, self.until)
            .map_err(|_| "CASE_ORIGINAL_SOURCE_CONSTRUCTION")
            .and_then(|source| self.install(source));
        result?;
        cleared?;
        restored
    }
    pub(super) fn exact_receipt_intent(&self) -> Check {
        for field in 0..=6 {
            // Every mismatched field reaches the real source verifier. One
            // representative also observes both actual guarded actor routes.
            self.fault_with_actor(
                &[4, field],
                crate::pndr_send_protection::Error::Receipt,
                field == 0,
            )?;
        }
        Ok(())
    }
    pub(super) fn missing_change_and_financial(&self) -> Check {
        use crate::pndr_send_protection::{Role, Scope};
        let mut change = 0;
        let mut financial = 0;
        for node in &self.obligation.nodes {
            if node.scope == Scope::Sender && matches!(node.role, Role::Note | Role::FinalReference)
            {
                self.omit(node)?;
                change += 1;
            }
            if matches!(
                node.role,
                Role::FinancialArchive | Role::OwnerCapsule | Role::OwnerControl
            ) {
                self.omit(node)?;
                financial += 1;
            }
        }
        need(
            change == 2 && financial >= 2,
            "CASE_REAL_CHANGE_AND_FINANCIAL_OBJECTS_REQUIRED",
        )
    }
    pub(super) fn catalog_and_key_completeness(&self) -> Check {
        use crate::pndr_send_protection::{Error, Role};
        self.fault(&[9], Error::Catalog)?;
        let mut keys = 0;
        for node in &self.obligation.nodes {
            if node.role == Role::RecoveryKey {
                self.omit(node)?;
                keys += 1;
            }
        }
        need(keys == 2, "CASE_BOTH_ORIGINAL_RECOVERY_KEYS_REQUIRED")
    }
    pub(super) fn readback_and_lost_ack(&self) -> Check {
        self.fault(&[11], crate::pndr_send_protection::Error::Readback)?;
        let before = self.actor.snapshot()?;
        self.control(&[14])?;
        let result = (|| {
            let reply = self.actor.request(self.actor.release())?;
            need(
                reply.status == ResponseStatus::Refused
                    && reply.error_code == Some(ResponseCode::AuthorityGuarded),
                "CASE_LOST_ACK_GUARDED",
            )?;
            self.actor.unchanged(&before)?;
            // The provider committed before dropping its reply. Only its
            // authenticated original command/candidate lookup proves exposure.
            self.actor.authenticated_possible_exposure()
        })();
        let cleared = self.control(&[0]);
        result?;
        cleared
    }
    pub(super) fn retention_refused(&self) -> Check {
        let mut source = self
            .source(self.enrollment, u64::MAX)
            .map_err(|_| "CASE_RETENTION_SOURCE_CONSTRUCTION")?;
        self.exact_source_error(&mut source, crate::pndr_send_protection::Error::Retention)?;
        self.install(source)?;
        let result = self
            .actor
            .guarded_manual_and_export(Some(crate::pndr_send_protection::Error::Retention));
        let restored = self
            .source(self.enrollment, self.until)
            .map_err(|_| "CASE_ORIGINAL_SOURCE_CONSTRUCTION")
            .and_then(|source| self.install(source));
        result?;
        restored
    }
    /// Must be invoked after a prior real positive protection/release so the
    /// coordinator actually retains a previously checked protection object.
    pub(super) fn changed_dependency_requires_recheck(&self) -> Check {
        need(
            self.actor
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?
                .protection
                .is_some(),
            "CASE_PRIOR_CHECKED_PROTECTION_REQUIRED",
        )?;
        let node = self
            .obligation
            .nodes
            .iter()
            .find(|n| {
                n.scope == crate::pndr_send_protection::Scope::Recipient
                    && n.role == crate::pndr_send_protection::Role::Note
            })
            .ok_or("CASE_REAL_RECIPIENT_NOTE_REQUIRED")?;
        self.omit(node)?;
        // A held positive check cannot satisfy a newly required retention
        // horizon. Reuse the real source's retention gate and compare the
        // original candidate, frames, locks and financial counters across
        // both actor refusals before restoring its original exact coverage.
        self.retention_refused()
    }
    /// Invoked on a separately selected writer epoch for each required order.
    /// The parent supplies the actual competing ordered operation; this helper
    /// verifies genuine terminal FENCE bytes and subsequent gate refusal.
    fn actual_fence_certificate(&self) -> Check {
        use cec_core::pndr_publication::{Committed, FENCE, Statement};
        let terminal = crate::pndr_send_protection::coordinator_request(self.endpoint, 27, &[])
            .map_err(|_| "CASE_ACTUAL_PUBLICATION_FENCE")?;
        let pair = crate::pndr_send_protection::enrollment_context(self.enrollment)
            .map_err(|_| "CASE_ORIGINAL_FENCE_PAIR")?
            .0;
        let mut wire = PrivateCursor::new(&terminal);
        let statement =
            Statement::parse(wire.blob(65536)?).map_err(|_| "CASE_FENCE_STATEMENT_PARSE")?;
        need(
            statement.kind == FENCE && wire.byte()? == 5,
            "CASE_FENCE_TERMINAL_KIND",
        )?;
        let mut records = Vec::with_capacity(5);
        for _ in 0..5 {
            records.push(wire.blob(4096)?);
        }
        wire.end()?;
        Committed::verify(
            &pair,
            statement,
            records.try_into().map_err(|_| "CASE_FENCE_RECORD_COUNT")?,
        )
        .map_err(|_| "CASE_AUTHENTIC_FENCE_CERTIFICATE")?;
        Ok(())
    }
    pub(super) fn fence_then_refuse(&self) -> Check {
        let before = self.actor.snapshot()?;
        self.actual_fence_certificate()?;
        self.actor.guarded_manual_and_export(None)?;
        self.actor.unchanged(&before)
    }
    pub(super) fn ordered_fence(&self, phase: EscapePause) -> Check<NativeSnapshot> {
        let before = self.actor.snapshot()?;
        let (native, command) = {
            let c = self
                .actor
                .coordinator
                .lock()
                .map_err(|_| "CASE_COORDINATOR_LOCK")?;
            (c.native.clone(), c.command)
        };
        let count = native
            .lookup_escapes(command, self.obligation.candidate)
            .map_err(|_| "FENCE_ORIGINAL_LOOKUP")?
            .len();
        need(
            count == 0
                && before.successes == 0
                && before.dispatch.is_empty()
                && before.export.is_empty(),
            "FENCE_FIRST_ESCAPE_REQUIRED",
        )?;
        let pending = self.actor.start_paused_release(phase)?;
        pending.wait_boundary()?;
        if matches!(phase, EscapePause::BeforeDecision) {
            // The actual runtime IPC actor wait is 800ms. Keep the real gate
            // in flight beyond that deadline without changing its operation.
            std::thread::sleep(Duration::from_millis(1100));
        }
        self.actual_fence_certificate()?;
        let reply = pending.finish()?;
        match phase {
            EscapePause::BeforeDecision => {
                need(
                    reply.ipc.status == ResponseStatus::Unknown
                        && reply.ipc.error_code == Some(ResponseCode::QueryCommand),
                    "FENCE_ACTUAL_IPC_TIMEOUT_UNKNOWN",
                )?;
                need(
                    reply.backend.status == ResponseStatus::Refused
                        && reply.backend.error_code == Some(ResponseCode::AuthorityGuarded),
                    "FENCE_PRECEDES_REAL_ESCAPE_REFUSAL",
                )?;
                self.actor.unchanged_sinks(&before)?;
                need(
                    native
                        .lookup_escapes(command, self.obligation.candidate)
                        .map_err(|_| "FENCE_ORIGINAL_LOOKUP")?
                        .len()
                        == count,
                    "FENCE_REFUSED_ESCAPE_HAS_NO_DECISION",
                )?;
            }
            EscapePause::AfterDecision => {
                // The genuine decision survives FENCE. This implementation
                // additionally rechecks the native selected head before the
                // sink, so a fence in this exact pause window conservatively
                // refuses delivery while retaining possible exposure.
                need(
                    reply.backend.status == ResponseStatus::Refused
                        && reply.backend.error_code == Some(ResponseCode::AuthorityGuarded),
                    "REAL_ESCAPE_PRECEDES_FENCE_RETAINED_GUARDED",
                )?;
                self.actor.unchanged_sinks(&before)?;
                need(
                    native
                        .lookup_escapes(command, self.obligation.candidate)
                        .map_err(|_| "FENCE_ORIGINAL_LOOKUP")?
                        .len()
                        == count + 1,
                    "FENCE_PRESERVES_PRIOR_REAL_ESCAPE",
                )?;
            }
        }
        // Observe each new real completion for this exact typed route. The
        // fenced native identity guard precedes refresh, so do not invent a
        // protection-error attestation for this native authority refusal.
        for command in [self.actor.release(), self.actor.export()?] {
            let response = self.actor.observed(command)?;
            need(
                response.backend.status == ResponseStatus::Refused
                    && response.backend.error_code == Some(ResponseCode::AuthorityGuarded),
                "FENCE_STALE_ROUTE_EXACT_GUARDED",
            )?;
        }
        self.actor.unchanged_sinks(&before)?;
        let expected_count = count + usize::from(matches!(phase, EscapePause::AfterDecision));
        need(
            native
                .lookup_escapes(command, self.obligation.candidate)
                .map_err(|_| "FENCE_FINAL_ORIGINAL_LOOKUP")?
                .len()
                == expected_count,
            "FENCE_NO_SECOND_STALE_DECISION",
        )?;
        Ok(before.native)
    }
}
