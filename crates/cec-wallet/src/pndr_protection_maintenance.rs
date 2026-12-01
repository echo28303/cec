//! Protection-only work on the original PNDR owner's serial worker. No
//! diagnostic result can enter the financial upload or release pipeline.

use super::protection_history::{ProtectionHistory, RecordedHealth, RepairIdentity};
use super::*;
use crate::{
    interactive_authority::InteractiveAuthority,
    native_protection::{
        CURRENT_PROTECTION_OBSERVATION_AGE as CURRENT_OBSERVATION_AGE, ProtectionAction,
        ProtectionCheck, ProtectionCopyState, ProtectionNotice, ProtectionObservation,
        ProtectionPhase, ProtectionReason, ProtectionRepair, ProtectionRepairOutcome,
        ProtectionRequest, ProtectionResponse, ProtectionState, ProtectionStatus,
    },
    pndr_owner_services::{ProtectionDiagnostics, ProtectionSnapshot},
    pndr_send_protection::{CheckedCopy, Error as EvidenceError},
};
use cec_abci::client_trust::{ClientClock, SystemClock};
use zeroize::Zeroizing;

pub(super) struct Slot {
    request: ProtectionRequest,
    phase: ProtectionPhase,
    gate: Arc<InteractiveAuthority>,
    epoch: u64,
    chain: Option<ChainDispatch>,
    initial: bool,
    height: u64,
    deadline: Instant,
    history: ProtectionHistory,
    state: WorkState,
}

enum WorkState {
    Ready(Box<Work>),
    InFlight(JobTicket),
    RetentionElapsed {
        observation: Box<ProtectionObservation>,
        snapshot: ProtectionSnapshot,
        command: Id,
        assurance_until: u64,
        checked: Instant,
    },
    Complete {
        observation: Box<ProtectionObservation>,
        cut: Option<ProtectionDiagnostics>,
        checked: Instant,
        target: Option<RepairIdentity>,
    },
}

pub(crate) struct Work {
    request: ProtectionRequest,
    gate: Arc<InteractiveAuthority>,
    epoch: u64,
    chain: Option<ChainDispatch>,
    deadline: Instant,
    services: Arc<PndrOwnerServices>,
    cut: ProtectionDiagnostics,
    repair: Option<(CheckedCopy, Zeroizing<Vec<u8>>, Id)>,
    reconcile: Option<RepairIdentity>,
    dispatch_before: Option<Instant>,
}

pub(crate) struct Done {
    cut: ProtectionDiagnostics,
    outcome: Outcome,
    repair: Option<RepairIdentity>,
    sampled: Instant,
}

enum Outcome {
    Protected {
        checked_at: u64,
        restored: Option<RepairIdentity>,
    },
    Degraded(CheckedCopy),
    Unavailable,
}

impl RepairIdentity {
    fn for_copy(copy: &CheckedCopy) -> Self {
        Self {
            obligation: copy.obligation,
            allocation: copy.allocation,
        }
    }
}

fn retention_time() -> Result<u64> {
    SystemClock
        .now()
        .ok()
        .and_then(|time| u64::try_from(time.seconds).ok())
        .filter(|&now| now > 0)
        .ok_or(WalletError::RecoveryGuarded)
}

fn guard(
    gate: &InteractiveAuthority,
    request: &ProtectionRequest,
    epoch: u64,
    chain: Option<&ChainDispatch>,
    deadline: Instant,
) -> Result<std::fs::File> {
    if Instant::now() >= deadline || gate.epoch() != Some(epoch) {
        return Err(WalletError::RecoveryGuarded);
    }
    if let Some(chain) = chain {
        chain.check()?;
    }
    gate.lease_protection_selection(request)
        .map_err(|_| WalletError::RecoveryGuarded)
}

impl Work {
    pub(super) fn run(mut self) -> std::result::Result<Done, WorkerError> {
        let _budget = crate::pndr_send_protection::coordinator_request_scope(self.deadline);
        let check = |cut: &ProtectionDiagnostics| {
            let lease = guard(
                &self.gate,
                &self.request,
                self.epoch,
                self.chain.as_ref(),
                self.deadline,
            )?;
            cut.check_writer()?;
            // The live writer read can wait on providers. Recheck the actual
            // session again before a possible dispatch.
            if self.gate.epoch() != Some(self.epoch) {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(lease)
        };
        let repair = if let Some((target, ciphertext, repair_id)) = self.repair.take() {
            let lease = check(&self.cut).map_err(|_| WorkerError::Failed)?;
            let identity = RepairIdentity::for_copy(&target);
            // The intent survived before worker handoff. A missing or negative
            // reply does not select another target or prove no effect.
            let dispatch = |send: &mut dyn FnMut() -> crate::pndr_send_protection::Result<()>| {
                self.gate
                    .dispatch_protection_selection(
                        &self.request,
                        self.epoch,
                        self.chain.as_ref().map(|chain| chain.epoch),
                        || {
                            if self.dispatch_before.is_none_or(|end| Instant::now() >= end) {
                                return Err(EvidenceError::Authority);
                            }
                            send()
                        },
                    )
                    .map_err(|_| EvidenceError::Authority)?
            };
            let _ = self.cut.restore(&target, &ciphertext, repair_id, &dispatch);
            drop(lease);
            Some(identity)
        } else {
            None
        };
        let lease = check(&self.cut).map_err(|_| WorkerError::Failed)?;
        let read_dispatch = |send: &mut dyn FnMut() -> crate::pndr_send_protection::Result<()>| {
            self.gate
                .with_current_protection(
                    &self.request,
                    self.epoch,
                    self.chain.as_ref().map(|chain| chain.epoch),
                    || {
                        if Instant::now() >= self.deadline {
                            return Err(EvidenceError::Authority);
                        }
                        send()
                    },
                )
                .map_err(|_| EvidenceError::Authority)?
        };
        let sampled = Instant::now();
        let reconcile = repair.or(self.reconcile);
        let restored = reconcile.and_then(|expected| {
            let copy = self.cut.inspect_copy(&read_dispatch).ok()?;
            (copy.available && RepairIdentity::for_copy(&copy) == expected).then_some(expected)
        });
        if self.gate.epoch() != Some(self.epoch) {
            return Err(WorkerError::Failed);
        }
        // Even a signed exact-copy reply cannot prove all scopes. After a
        // repair verify the same allocation and independently challenge the
        // complete original again using the ordinary protection reader.
        let outcome = if repair.is_some() && restored != repair {
            Outcome::Unavailable
        } else {
            match self.cut.refresh(&read_dispatch) {
                Ok(_) => match self.services.trusted_now() {
                    Ok(now) if now < self.cut.required_until => Outcome::Protected {
                        checked_at: now,
                        restored,
                    },
                    _ => Outcome::Unavailable,
                },
                Err(EvidenceError::Retention) => Outcome::Unavailable,
                Err(_) if repair.is_none() => {
                    if self.gate.epoch() != Some(self.epoch) {
                        return Err(WorkerError::Failed);
                    }
                    match self.cut.inspect_copy(&read_dispatch) {
                        Ok(copy) if !copy.available => Outcome::Degraded(copy),
                        _ => Outcome::Unavailable,
                    }
                }
                Err(_) => Outcome::Unavailable,
            }
        };
        drop(lease);
        Ok(Done {
            cut: self.cut,
            outcome,
            repair,
            sampled,
        })
    }
}

impl Slot {
    fn matches(&self, request: &ProtectionRequest) -> bool {
        self.request.ticket == request.ticket
            && self.request.original_command_id == request.original_command_id
            && self.request.original_request_sha256_hex == request.original_request_sha256_hex
    }

    fn lease(&self) -> Result<std::fs::File> {
        guard(
            &self.gate,
            &self.request,
            self.epoch,
            self.chain.as_ref(),
            self.deadline,
        )
    }

    fn commit_history<T>(
        &mut self,
        sampled: Instant,
        commit: impl FnOnce(&mut ProtectionHistory) -> Result<T>,
    ) -> Result<T> {
        self.gate
            .with_current_protection(
                &self.request,
                self.epoch,
                self.chain.as_ref().map(|chain| chain.epoch),
                || {
                    if sampled.elapsed() >= CURRENT_OBSERVATION_AGE
                        || Instant::now() >= self.deadline
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    commit(&mut self.history)
                },
            )
            .map_err(|_| WalletError::RecoveryGuarded)?
    }

    fn work(
        &self,
        services: Arc<PndrOwnerServices>,
        cut: ProtectionDiagnostics,
        repair: Option<(CheckedCopy, Zeroizing<Vec<u8>>, Id)>,
        dispatch_before: Option<Instant>,
    ) -> WorkState {
        WorkState::Ready(Box::new(Work {
            request: self.request.clone(),
            gate: self.gate.clone(),
            epoch: self.epoch,
            chain: self.chain.clone(),
            deadline: self.deadline,
            services,
            cut,
            repair,
            reconcile: self.history.unresolved(),
            dispatch_before,
        }))
    }

    fn unavailable(&self, reason: ProtectionReason) -> ProtectionObservation {
        ProtectionObservation {
            status: ProtectionStatus::VerificationUnavailable,
            reason,
            checked_at_unix: None,
            last_verified_at_unix: self.history.last_verified(),
            initial_protection_verified: self.initial,
            checked_native_generation: None,
            checked_public_height: None,
            required_copies: 2,
            verified_copies: 0,
            copy_states: [ProtectionCopyState::Unverified; 2],
            native_cut: ProtectionCheck::Unverified,
            recovery: ProtectionCheck::Unverified,
            retention: ProtectionCheck::Unverified,
            assurance_until_unix: None,
            capacity: ProtectionCheck::Unverified,
            repair: ProtectionRepair::Ineligible,
            notice: None,
            last_repair: self.history.attempt(0),
            previous_repair: self.history.attempt(1),
        }
    }

    fn complete(
        &mut self,
        observation: ProtectionObservation,
        cut: Option<ProtectionDiagnostics>,
        target: Option<RepairIdentity>,
    ) {
        self.state = WorkState::Complete {
            observation: Box::new(observation),
            cut,
            checked: Instant::now(),
            target,
        };
    }

    fn with_cut(&self, cut: &ProtectionDiagnostics, at: u64) -> ProtectionObservation {
        let mut result = self.unavailable(ProtectionReason::Unverified);
        result.checked_at_unix = Some(at);
        result.checked_native_generation = Some(cut.generation());
        result.checked_public_height = Some(self.height);
        result.native_cut = ProtectionCheck::Verified;
        result.recovery = ProtectionCheck::Verified;
        result.retention = ProtectionCheck::Verified;
        result.capacity = ProtectionCheck::Verified;
        result
    }

    fn reply(
        &self,
        request: ProtectionRequest,
        wallet: &mut WalletV2,
        services: &PndrOwnerServices,
    ) -> Result<RuntimeResponse> {
        let _lease = self.lease()?;
        let state = match &self.state {
            WorkState::Ready(_) | WorkState::InFlight(_) => ProtectionState::Pending,
            WorkState::RetentionElapsed {
                observation,
                snapshot,
                command,
                assurance_until,
                checked,
            } => {
                let fresh = checked.elapsed() < CURRENT_OBSERVATION_AGE
                    && snapshot.check_current(wallet, *command).is_ok()
                    && retention_time().is_ok_and(|now| {
                        now >= *assurance_until
                            && observation.checked_at_unix.is_some_and(|at| now >= at)
                    });
                ProtectionState::Complete(if fresh {
                    observation.clone()
                } else {
                    Box::new(self.unavailable(ProtectionReason::NativeContinuityUnavailable))
                })
            }
            WorkState::Complete {
                observation,
                cut,
                checked,
                ..
            } => {
                let observation = if let Some(cut) = cut
                    && (cut.check_wallet(wallet).is_err()
                        || !services
                            .trusted_now()
                            .is_ok_and(|now| now < cut.required_until)
                        || checked.elapsed() >= CURRENT_OBSERVATION_AGE)
                {
                    Box::new(self.unavailable(ProtectionReason::NativeContinuityUnavailable))
                } else {
                    observation.clone()
                };
                ProtectionState::Complete(observation)
            }
        };
        let payload = Response::Protection {
            observation: Box::new(ProtectionResponse {
                request,
                phase: self.phase,
                state,
            }),
        };
        if self.gate.epoch() != Some(self.epoch) || !payload.valid() {
            return Err(WalletError::RecoveryGuarded);
        }
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(payload);
        Ok(response)
    }

    pub(super) fn active(&self) -> bool {
        !matches!(
            self.state,
            WorkState::Complete { .. } | WorkState::RetentionElapsed { .. }
        )
    }

    fn take_work(&mut self) -> Option<(JobTicket, Box<Work>)> {
        let WorkState::Ready(work) = &self.state else {
            return None;
        };
        let ticket = JobTicket {
            id: self.request.ticket,
            scope: TicketScope::Protection,
            generation: match (self.phase, work.repair.is_some()) {
                (ProtectionPhase::Observe, _) => 1,
                (ProtectionPhase::Repair, false) => 2,
                (ProtectionPhase::Repair, true) => 3,
            },
        };
        let WorkState::Ready(work) =
            std::mem::replace(&mut self.state, WorkState::InFlight(ticket))
        else {
            unreachable!("ready worker was checked above");
        };
        Some((ticket, work))
    }
}

impl PndrOwnerBackend {
    pub(super) fn protection_command(
        &mut self,
        command: TypedRuntimeCommand,
    ) -> Result<RuntimeResponse> {
        let TypedRuntimeCommand::ContactPayment {
            operation: Command::Protection { request },
        } = &command
        else {
            return Err(WalletError::Request);
        };
        if self.config.receive_only
            || self.recovered_observation
            || self.policy.paused
            || self.config.swap_original_continuation.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let gate = self.authority.clone().ok_or(WalletError::RecoveryGuarded)?;
        let chain = if self.config.installed_chain {
            let selected = self.chain_dispatch()?.ok_or(WalletError::RecoveryGuarded)?;
            gate.admit_runtime_at_epoch(
                self.authorization.as_ref(),
                &command,
                Some(selected.epoch()),
            )
            .map_err(|_| WalletError::RecoveryGuarded)?;
            self.check_installed_admission(&selected)?;
            Some(selected)
        } else {
            gate.admit_runtime(self.authorization.as_ref(), &command)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            self.chain_dispatch()?
        };
        let request = request.clone();
        if request.action == ProtectionAction::StartObserve
            && self
                .protection_slot
                .as_ref()
                .is_none_or(|slot| !slot.matches(&request))
        {
            self.start_protection_observation(request.clone(), gate, chain)?;
        }
        let slot = self
            .protection_slot
            .as_mut()
            .filter(|slot| slot.matches(&request))
            .ok_or(WalletError::RecoveryGuarded)?;
        if request.action == ProtectionAction::StartRepair && slot.phase == ProtectionPhase::Observe
        {
            let _lease = slot.lease()?;
            let WorkState::Complete {
                cut,
                checked,
                observation,
                target,
                ..
            } = &mut slot.state
            else {
                return Err(WalletError::RecoveryGuarded);
            };
            if observation.repair != ProtectionRepair::Eligible
                || target.is_none()
                || checked.elapsed() >= CURRENT_OBSERVATION_AGE
                || self.inflight.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let cut = cut.take().ok_or(WalletError::RecoveryGuarded)?;
            cut.check_wallet(&mut self.wallet)?;
            if checked.elapsed() >= CURRENT_OBSERVATION_AGE {
                return Err(WalletError::RecoveryGuarded);
            }
            let expected = *target;
            slot.phase = ProtectionPhase::Repair;
            slot.request = request.clone();
            // Fresh checked loss must still match this exact earlier target
            // before a repair intent can be saved.
            slot.state = slot.work(self.services.clone(), cut, None, None);
            self.protection_target = expected;
        }
        slot.reply(request, &mut self.wallet, &self.services)
    }

    fn start_protection_observation(
        &mut self,
        request: ProtectionRequest,
        gate: Arc<InteractiveAuthority>,
        chain: Option<ChainDispatch>,
    ) -> Result<()> {
        if self.inflight.is_some() || self.protection_slot.as_ref().is_some_and(Slot::active) {
            return Err(WalletError::Busy);
        }
        let epoch = gate.epoch().ok_or(WalletError::RecoveryGuarded)?;
        let end = Instant::now() + Duration::from_secs(600);
        let deadline = self
            .config
            .observation_deadline
            .map_or(end, |parent| end.min(parent));
        let _lease = guard(&gate, &request, epoch, chain.as_ref(), deadline)?;
        let record_key = self
            .services
            .record_key()
            .ok_or(WalletError::RecoveryGuarded)?;
        let operation = self.contact.retained_original(
            &mut self.wallet,
            &self.view,
            &request.original_command_id,
        )?;
        if !recovered_payment_supported(&operation)
            || operation.fee_original_hash()? != request.original_request_sha256_hex
        {
            return Err(WalletError::UnknownOperation);
        }
        let original = full_id(&request.original_request_sha256_hex)?;
        let command = operation.native_command;
        let history = ProtectionHistory::open(record_key, command, original)?;
        let initial = self
            .wallet
            .store
            .pndr_workflow_initial_protection(&command)?;
        let mut slot = Slot {
            request,
            phase: ProtectionPhase::Observe,
            gate,
            epoch,
            chain,
            initial,
            height: self.view.height(),
            deadline,
            history,
            state: WorkState::InFlight(JobTicket {
                scope: TicketScope::Protection,
                id: [0; 32],
                generation: 0,
            }),
        };
        let sampled = Instant::now();
        let has_outbox = self.wallet.store.pndr_outbox(&command)?.is_some();
        let elapsed = if has_outbox && slot.initial && slot.chain.is_some() {
            self.services
                .original_protection_assurance_until()
                .ok()
                .zip(retention_time().ok())
                .filter(|(assurance_until, at)| at >= assurance_until)
        } else {
            None
        };
        if !has_outbox {
            let mut observation = slot.unavailable(ProtectionReason::NoObligation);
            observation.status = ProtectionStatus::NotApplicable;
            observation.required_copies = 0;
            slot.complete(observation, None, None);
        } else if let Some((assurance_until, at)) = elapsed {
            // The selected original assurance has elapsed at the checked
            // native cut. No current provider copy or term was challenged.
            let snapshot = ProtectionSnapshot::capture(&mut self.wallet, command)?;
            let mut observation = slot.unavailable(ProtectionReason::SelectedAssuranceTermElapsed);
            observation.status = ProtectionStatus::NeedsAttention;
            observation.assurance_until_unix = Some(assurance_until);
            observation.native_cut = ProtectionCheck::Verified;
            observation.checked_at_unix = Some(at);
            observation.checked_native_generation = Some(snapshot.generation());
            observation.checked_public_height = Some(slot.height);
            slot.state = WorkState::RetentionElapsed {
                observation: Box::new(observation),
                snapshot,
                command,
                assurance_until,
                checked: sampled,
            };
        } else if let Ok(cut) = self
            .services
            .prepare_protection_diagnostics(&mut self.wallet, command)
        {
            slot.state = slot.work(self.services.clone(), cut, None, None);
        } else {
            let observation = slot.unavailable(ProtectionReason::RecoveryUnavailable);
            slot.complete(observation, None, None);
        }
        self.protection_slot = Some(slot);
        self.protection_target = None;
        Ok(())
    }

    pub(super) fn protection_work(&mut self) -> Option<(JobTicket, Box<Work>)> {
        let slot = self.protection_slot.as_mut()?;
        if slot.lease().is_err() {
            self.protection_slot = None;
            self.protection_target = None;
            return None;
        }
        slot.take_work()
    }

    pub(super) fn protection_result(
        &mut self,
        ticket: JobTicket,
        output: Option<Done>,
    ) -> Result<()> {
        if self.inflight != Some((ticket, Pool::Network)) {
            return Ok(());
        }
        self.inflight = None;
        let Some(slot) = self.protection_slot.as_mut() else {
            return Ok(());
        };
        if !matches!(slot.state, WorkState::InFlight(current) if current == ticket) {
            return Ok(());
        }
        let _lease = slot.lease()?;
        let Some(done) = output else {
            let mut observation = slot.unavailable(ProtectionReason::Unverified);
            if slot.phase == ProtectionPhase::Repair && slot.history.unresolved().is_some() {
                observation.reason = ProtectionReason::RepairUncertain;
                observation.repair = ProtectionRepair::Uncertain;
            }
            slot.complete(observation, None, None);
            return Ok(());
        };
        let Done {
            cut,
            outcome,
            repair,
            sampled,
        } = done;
        cut.check_wallet(&mut self.wallet)?;
        if sampled.elapsed() >= CURRENT_OBSERVATION_AGE {
            let observation = slot.unavailable(ProtectionReason::Unverified);
            slot.complete(observation, None, None);
            return Ok(());
        }
        match outcome {
            Outcome::Protected {
                checked_at: at,
                restored,
            } => {
                let mut observation = slot.with_cut(&cut, at);
                slot.commit_history(sampled, |history| {
                    if let Some(identity) = restored {
                        history.finish_attempt(
                            identity,
                            at,
                            ProtectionRepairOutcome::VerifiedRestored,
                        )?;
                    }
                    history.note_health(RecordedHealth::Protected, at)
                })?;
                if restored.is_some() {
                    observation.notice = Some(ProtectionNotice::Restored);
                }
                observation.status = ProtectionStatus::Protected;
                observation.reason = ProtectionReason::Verified;
                observation.verified_copies = 2;
                observation.copy_states = [ProtectionCopyState::Verified; 2];
                observation.repair = ProtectionRepair::NotNeeded;
                observation.last_verified_at_unix = Some(at);
                observation.last_repair = slot.history.attempt(0);
                observation.previous_repair = slot.history.attempt(1);
                slot.complete(observation, Some(cut), None);
            }
            Outcome::Degraded(copy) => {
                let identity = RepairIdentity::for_copy(&copy);
                let mut observation = slot.with_cut(&cut, copy.checked_at);
                observation.status = ProtectionStatus::ReducedRedundancy;
                observation.reason = ProtectionReason::CopyMissing;
                observation.verified_copies = 1;
                observation.copy_states = [ProtectionCopyState::Verified; 2];
                observation.copy_states[copy.domain] = ProtectionCopyState::Missing;
                if slot.history.last_health() != Some(RecordedHealth::Degraded) {
                    observation.notice = Some(ProtectionNotice::Degraded);
                }
                slot.commit_history(sampled, |history| {
                    history.note_health(RecordedHealth::Degraded, copy.checked_at)
                })?;
                if slot
                    .history
                    .unresolved()
                    .is_none_or(|original| original == identity)
                    && copy.retained_until >= cut.required_until
                {
                    observation.repair = ProtectionRepair::Eligible;
                    if slot.phase == ProtectionPhase::Repair
                        && self.protection_target == Some(identity)
                    {
                        let ciphertext = cut.exact_ciphertext(&mut self.wallet, &copy)?;
                        let dispatch_before = sampled + CURRENT_OBSERVATION_AGE;
                        if slot.gate.epoch() != Some(slot.epoch)
                            || Instant::now() >= dispatch_before
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let ticket_id = slot.request.ticket;
                        let repair_id = slot.commit_history(sampled, |history| {
                            history.retain_intent(identity, ticket_id, copy.checked_at)
                        })?;
                        slot.state = slot.work(
                            self.services.clone(),
                            cut,
                            Some((copy, ciphertext, repair_id)),
                            Some(dispatch_before),
                        );
                        return Ok(());
                    }
                }
                slot.complete(observation, Some(cut), Some(identity));
            }
            Outcome::Unavailable => {
                let mut observation = slot.unavailable(ProtectionReason::Unverified);
                if let Some(identity) = repair {
                    let now = self.services.trusted_now()?;
                    slot.commit_history(sampled, |history| {
                        history.finish_attempt(identity, now, ProtectionRepairOutcome::Uncertain)
                    })?;
                    observation.repair = ProtectionRepair::Uncertain;
                    observation.reason = ProtectionReason::RepairUncertain;
                    observation.last_repair = slot.history.attempt(0);
                    observation.previous_repair = slot.history.attempt(1);
                }
                slot.complete(observation, None, None);
            }
        }
        if let WorkState::Complete { checked, .. } = &mut slot.state {
            *checked = sampled;
        }
        Ok(())
    }
}
