//! Thin S25 binding to the existing sole-owner runtime actor. Workers own only
//! detached proof inputs or exact encryption inputs; the wallet stays here.
use crate::pndr_control::{
    ControlJobs, ControlPlan, ControlProofJob, ControlProofOutput, ControlRequest,
};
use crate::pndr_disclosure::{
    DISCLOSED_FIELDS, DisclosureExport, DisclosurePreview, DisclosureRole, DisclosureSelector,
    selection_digest,
};
use crate::pndr_snapshot::{
    SnapshotJobs, SnapshotMode, SnapshotPlan, SnapshotProofJob, SnapshotProofOutput,
    SnapshotRequest,
};
use crate::{
    Id, Result, WalletError,
    pndr_api::{self as api, Command, Response},
    pndr_contact_runtime::ContactRuntime,
    pndr_owner_runtime::wallet_escrow_worker_required,
    pndr_owner_services::{
        DiscoveredDeliveries, PndrOwnerServices, ProtectionJob, ProtectionNext, ProtectionResult,
    },
    pndr_request_runtime::{RequestJob, RequestResult, RequestRuntime},
    pndr_seal::{self, PinnedSealWorker},
    runtime_actor::{
        ActorError, Apply, Backend, DeferReason, JobTicket, Pool, TicketScope, WorkJob,
        WorkerError, WorkerResult,
    },
    runtime_ipc::{
        ReceivedSpendabilityPayload, ResponseCode, ResponseStatus, RuntimeRequest, RuntimeResponse,
        StatusPayload, SyncPhase, TypedRuntimeCommand,
    },
    wallet_store::pndr_workflow_store::{
        ContactTransferRecoveryRequest, OwnerProofRecoveryRequest, OwnerRecoveryPermit,
        WorkflowOperation,
    },
    wallet_v2::{
        WalletV2,
        pndr_send::{
            ContactProofResultTicket, ContactRetainedProof, PndrBegin, PndrProofIntent,
            PndrProofResult,
        },
    },
};
use cec_abci::incremental::VerifiedIncremental;
use cec_abci::pndr_publication::{
    Authority, DiagnosticPosition, Error as PublicationError, FailureStage,
};
use cec_crypto::{
    NativeCrypto,
    pndr_nd1::{self as nd1, Context, EnvelopePolicy, Purpose},
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    fs::OpenOptions,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::PathBuf,
    sync::{
        Arc,
        mpsc::{Receiver, SyncSender, sync_channel},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroize;

#[path = "pndr_disclosure_selection.rs"]
pub(crate) mod disclosure_selection;

#[path = "swap_owner_bitcoin.rs"]
pub(crate) mod bitcoin;
#[path = "swap_claim_continuation.rs"]
pub(crate) mod claim_continuation;

#[path = "pndr_protection_history.rs"]
mod protection_history;
#[path = "pndr_protection_maintenance.rs"]
mod protection_maintenance;

// S06 reviews only ordinary contact payments. A request-linked Payment owns
// additional request duties and must not acquire this bounded effect scope.
fn recovered_payment_supported(operation: &WorkflowOperation) -> bool {
    matches!(&operation.intent,
        crate::wallet_store::pndr_workflow_store::WorkflowIntent::Payment(quote)
        if quote.request_id.is_none())
}

fn recovered_fee_observation_supported(operation: &WorkflowOperation) -> bool {
    use crate::wallet_store::pndr_workflow_store::WorkflowIntent;
    match &operation.intent {
        WorkflowIntent::ReservedPayment(quote) => quote.request_id.is_none(),
        WorkflowIntent::Contribution(approval) => approval.request.review.is_some(),
        _ => false,
    }
}

fn history_observation_deadline(parent: Option<Instant>, now: Instant) -> Result<Instant> {
    let deadline = match parent {
        Some(deadline) => deadline,
        None => now
            .checked_add(Duration::from_secs(120))
            .ok_or(WalletError::Limit)?,
    };
    if deadline <= now {
        return Err(WalletError::History);
    }
    Ok(deadline)
}

fn owner_history_deadline_at(
    parent: Option<Instant>,
    bounded_turn: bool,
    now: Instant,
) -> Result<Instant> {
    if !bounded_turn {
        return history_observation_deadline(parent, now);
    }
    let service_end = parent.ok_or(WalletError::RecoveryGuarded)?;
    let turn_end = history_observation_deadline(None, now)?;
    history_observation_deadline(Some(service_end.min(turn_end)), now)
}

#[cfg(test)]
#[test]
fn gui_swap_history_turn_respects_separate_resident_expiry() {
    let start = Instant::now();
    let startup_end = start + Duration::from_secs(600);
    let resident_end = start + Duration::from_secs(3600);
    let after_startup = startup_end + Duration::from_secs(30);
    assert_eq!(
        owner_history_deadline_at(Some(resident_end), true, after_startup).unwrap(),
        after_startup + Duration::from_secs(120)
    );
    assert_eq!(
        owner_history_deadline_at(
            Some(resident_end),
            true,
            resident_end - Duration::from_secs(10),
        )
        .unwrap(),
        resident_end
    );
    assert!(owner_history_deadline_at(Some(resident_end), true, resident_end).is_err());
    assert!(owner_history_deadline_at(None, true, after_startup).is_err());
    assert!(owner_history_deadline_at(Some(startup_end), false, after_startup).is_err());
    assert_eq!(
        owner_history_deadline_at(Some(resident_end), false, after_startup).unwrap(),
        resident_end
    );
}

fn checked_proof_deadline(
    deadline: Instant,
    parent: Option<Instant>,
    now: Instant,
) -> Result<Instant> {
    let deadline = parent.map_or(deadline, |parent| deadline.min(parent));
    if deadline <= now {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(deadline)
}

#[cfg(test)]
#[test]
fn recovered_s25_proof_and_history_use_the_resident_parent_after_startup() {
    let start = Instant::now();
    let startup_end = start + Duration::from_secs(300);
    let resident_end = start + Duration::from_secs(1700);
    let now = start + Duration::from_secs(301);
    let proof_end = now + Duration::from_secs(400);
    assert!(checked_proof_deadline(proof_end, Some(startup_end), now).is_err());
    assert_eq!(
        checked_proof_deadline(proof_end, Some(resident_end), now).unwrap(),
        proof_end,
    );
    let late_proof_end = resident_end + Duration::from_secs(30);
    assert_eq!(
        checked_proof_deadline(late_proof_end, Some(resident_end), now).unwrap(),
        resident_end,
    );
    assert_eq!(
        owner_history_deadline_at(Some(resident_end), true, now).unwrap(),
        now + Duration::from_secs(120),
    );
    assert_eq!(
        owner_history_deadline_at(Some(resident_end), true, resident_end - Duration::from_secs(5))
            .unwrap(),
        resident_end,
    );
    assert!(owner_history_deadline_at(Some(resident_end), true, resident_end).is_err());
    assert!(checked_proof_deadline(late_proof_end, Some(resident_end), resident_end).is_err());
}

fn seal_part_timeout(
    timeout: Duration,
    parent: Option<Instant>,
    now: Instant,
) -> std::result::Result<Duration, WorkerError> {
    if timeout.is_zero() || timeout > Duration::from_secs(120) {
        return Err(WorkerError::Failed);
    }
    match parent {
        Some(end) => end
            .checked_duration_since(now)
            .filter(|left| !left.is_zero())
            .map(|left| left.min(timeout))
            .ok_or(WorkerError::Failed),
        None => Ok(timeout),
    }
}

fn selected_result_ticket(
    inflight: Option<(JobTicket, Pool)>,
    ticket: JobTicket,
    pool: Pool,
) -> std::result::Result<(), Apply> {
    if inflight == Some((ticket, pool)) {
        Ok(())
    } else {
        Err(Apply::StaleRetained)
    }
}

#[cfg(test)]
#[test]
fn late_original_result_cannot_cross_the_selected_backend_ticket() {
    let original = JobTicket {
        scope: TicketScope::Durable,
        id: [7; 32],
        generation: 1,
    };
    let selected = JobTicket {
        generation: 2,
        ..original
    };
    let inflight = Some((selected, Pool::Proof));
    assert_eq!(
        selected_result_ticket(inflight, selected, Pool::Proof),
        Ok(())
    );

    // The shared entry guard runs before retention or adoption in both normal
    // completion and Stop. These sentinels cover only that backend boundary;
    // the encrypted result selector has its own persisted binding checks.
    let candidate = [9; 32];
    let mut current_candidate = candidate;
    let mut authority_consumed = true;
    let mut retained = false;
    let mut applied = false;
    let mut published = false;
    let refused = selected_result_ticket(inflight, original, Pool::Proof).map(|()| {
        retained = true;
        applied = true;
        published = true;
        authority_consumed = false;
        current_candidate = [8; 32];
    });
    assert_eq!(refused, Err(Apply::StaleRetained));
    assert!(!retained && !applied && !published);
    assert!(authority_consumed);
    assert_eq!(current_candidate, candidate);
    assert!(inflight == Some((selected, Pool::Proof)));
}

#[cfg(test)]
#[test]
fn seal_parts_keep_the_same_absolute_parent_and_refuse_at_cutoff() {
    let start = Instant::now();
    let parent = start + Duration::from_secs(5);
    assert_eq!(
        seal_part_timeout(Duration::from_secs(60), Some(parent), start),
        Ok(Duration::from_secs(5))
    );
    assert_eq!(
        seal_part_timeout(
            Duration::from_secs(60),
            Some(parent),
            start + Duration::from_secs(4)
        ),
        Ok(Duration::from_secs(1))
    );
    assert_eq!(
        seal_part_timeout(Duration::from_secs(60), Some(parent), parent),
        Err(WorkerError::Failed)
    );
    assert_eq!(
        seal_part_timeout(Duration::from_secs(60), None, parent),
        Ok(Duration::from_secs(60))
    );
}

#[cfg(test)]
#[test]
fn proof_deadline_preserves_original_cap_parent_and_expiry() {
    let start = Instant::now();
    let configured = start + Duration::from_secs(1800);
    let parent = start + Duration::from_secs(120);
    let effective = checked_proof_deadline(configured, Some(parent), start).unwrap();
    assert_eq!(effective, parent);
    assert_eq!(
        checked_proof_deadline(parent, Some(configured), start).unwrap(),
        parent
    );
    assert_eq!(
        checked_proof_deadline(configured, None, start).unwrap(),
        configured
    );
    assert_eq!(
        checked_proof_deadline(effective, None, start + Duration::from_secs(119)).unwrap(),
        parent
    );
    for now in [parent, parent + Duration::from_secs(1)] {
        assert!(matches!(
            checked_proof_deadline(effective, None, now),
            Err(WalletError::RecoveryGuarded)
        ));
        assert!(matches!(
            checked_proof_deadline(configured, Some(parent), now),
            Err(WalletError::RecoveryGuarded)
        ));
    }
}

#[cfg(test)]
#[test]
fn history_turn_keeps_original_parent_instead_of_resetting_allowance() {
    let start = Instant::now();
    let parent = start + Duration::from_secs(6900);
    assert_eq!(
        history_observation_deadline(Some(parent), start + Duration::from_secs(121)).unwrap(),
        parent
    );
    let short = start + Duration::from_secs(90);
    assert_eq!(
        history_observation_deadline(Some(short), start).unwrap(),
        short
    );
    assert!(matches!(
        history_observation_deadline(Some(parent), parent),
        Err(WalletError::History)
    ));
    assert_eq!(
        history_observation_deadline(None, start).unwrap(),
        start + Duration::from_secs(120)
    );
}

fn external_boundary_error(error: cec_swap_core::Error) -> WalletError {
    eprintln!("PNDR_OWNER_SWAP_EXTERNAL class={error}");
    WalletError::RecoveryGuarded
}

pub(crate) enum ReleaseTarget {
    /// Explicit finite offline fixture: release once into a fresh private file.
    Offline { path: PathBuf },
    Private {
        selection: Arc<crate::private_network::CheckedSelection>,
        maximum: usize,
        timeout: Duration,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    Local {
        selection: Arc<crate::pndr_owner_runtime::CheckedLocalSelection>,
        maximum: usize,
        timeout: Duration,
    },
}
pub(crate) fn requires_staking_config(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> bool {
    descriptor.swaps_s18_local()
        || descriptor.dpos_s06_local()
        || descriptor.dpos_b06_local()
        || descriptor.dpos_b04_local()
        || descriptor.dpos_b10_unified_local()
}

pub(crate) fn check_staking_configuration(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
    present: bool,
) -> Result<()> {
    if present != requires_staking_config(descriptor) {
        return Err(WalletError::Network);
    }
    Ok(())
}

pub(crate) struct PndrOwnerBackendConfig {
    pub(crate) receive_only: bool,
    pub(crate) s18_peer_intake: bool,
    pub(crate) receive_only_external_abort_trade: Option<Id>,
    pub(crate) crypto: Arc<NativeCrypto>,
    pub(crate) staking_config: Option<crate::cli::Config>,
    pub(crate) staking_genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    pub(crate) seal_worker: Arc<PinnedSealWorker>,
    pub(crate) escrow_worker: Option<Arc<crate::pndr_request_worker::PinnedRequestWorker>>,
    pub(crate) swap_external: Option<crate::pndr_owner_runtime::PinnedFile>,
    pub(crate) swap_original_continuation: Option<claim_continuation::OriginalContinuation>,
    pub(crate) owner_directory: PathBuf,
    pub(crate) seal_timeout: Duration,
    pub(crate) proof_timeout: Duration,
    pub(crate) release: ReleaseTarget,
    /// A replay bound, never an assertion of finality or a supplied receipt.
    pub(crate) history_target: Option<u64>,
    /// The original caller allowance or the checked resident service term.
    pub(crate) observation_deadline: Option<Instant>,
    pub(crate) managed_gui_swap: bool,
    pub(crate) recovered_s25_payment: bool,
    pub(crate) installed_chain: bool,
    pub(crate) requests: Option<RequestRuntime>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    schema: String,
    paused: bool,
    generation: u64,
}
fn owner_policy_id(network: Id, genesis: Id, owner: Id) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-OWNER-POLICY\x01");
    hash.update(network);
    hash.update(genesis);
    hash.update(owner);
    hash.finalize().into()
}
fn load_owner_policy(store: &mut crate::wallet_store::WalletStore, id: Id) -> Result<Policy> {
    let policy = match store.runtime_job_record(id)? {
        Some(raw) => serde_json::from_slice::<Policy>(&raw).map_err(|_| WalletError::Artifact)?,
        None => Policy {
            schema: "cec-pndr-s25-owner-policy-v1".into(),
            paused: false,
            generation: 0,
        },
    };
    if policy.schema != "cec-pndr-s25-owner-policy-v1" {
        return Err(WalletError::Artifact);
    }
    Ok(policy)
}
pub(crate) fn read_owner_policy(
    store: &mut crate::wallet_store::WalletStore,
    network: Id,
    genesis: Id,
    owner: Id,
) -> Result<(bool, u64)> {
    let p = load_owner_policy(store, owner_policy_id(network, genesis, owner))?;
    Ok((p.paused, p.generation))
}
pub(crate) fn set_owner_paused(
    store: &mut crate::wallet_store::WalletStore,
    network: Id,
    genesis: Id,
    owner: Id,
    expected_generation: u64,
    paused: bool,
) -> Result<()> {
    let id = owner_policy_id(network, genesis, owner);
    let mut p = load_owner_policy(store, id)?;
    if p.generation != expected_generation {
        return Err(WalletError::RecoveryGuarded);
    }
    p.paused = paused;
    p.generation = p.generation.checked_add(1).ok_or(WalletError::Limit)?;
    let bytes = serde_json::to_vec(&p).map_err(|_| WalletError::Artifact)?;
    store.runtime_job_write(id, &bytes, false)
}
#[cfg(test)]
static CONFIRMED_RESERVATION_HOLD: std::sync::Mutex<
    Option<([u8; 16], Arc<std::sync::atomic::AtomicBool>)>,
> = std::sync::Mutex::new(None);
/// A single exact test request can stop after genuine durable reservation,
/// without dispatching a proof or changing any production admission rule.
#[cfg(test)]
pub(crate) fn test_hold_confirmed(command: [u8; 16]) -> Arc<std::sync::atomic::AtomicBool> {
    let signal = Arc::new(std::sync::atomic::AtomicBool::new(false));
    *CONFIRMED_RESERVATION_HOLD.lock().unwrap() = Some((command, signal.clone()));
    signal
}
#[cfg(test)]
fn test_confirmed_held(command: [u8; 16]) -> bool {
    let held = CONFIRMED_RESERVATION_HOLD.lock().unwrap();
    if let Some((id, signal)) = held.as_ref() {
        if *id == command {
            signal.store(true, std::sync::atomic::Ordering::Release);
            return true;
        }
    }
    false
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum Phase {
    Begin,
    ProofReady,
    ProofFlight,
    SealReady,
    SealFlight,
    RetainedReady,
    ProtectionReady,
    ProtectionFlight,
    ReleaseReady,
    ReleaseFlight,
    Deferred,
}
fn protection_inflight(phase: Phase, command: Id, inflight: Option<(JobTicket, Pool)>) -> bool {
    matches!(phase, Phase::ProtectionFlight | Phase::ReleaseFlight)
        && inflight.is_some_and(|(ticket, pool)| pool == Pool::Network && ticket.id == command)
}
fn protection_query_deferral(
    request: &TypedRuntimeCommand,
    command: [u8; 16],
    native_command: Id,
    phase: Phase,
    inflight: Option<(JobTicket, Pool)>,
) -> Option<RuntimeResponse> {
    let command_id = match request {
        TypedRuntimeCommand::CommandStatus { command_id }
        | TypedRuntimeCommand::ContactPayment {
            operation: Command::Query { command_id } | Command::ObserveOriginal { command_id, .. },
        } => command_id,
        _ => return None,
    };
    if local(command_id).ok() != Some(command)
        || !protection_inflight(phase, native_command, inflight)
        || !inflight.is_some_and(|(ticket, _)| ticket.scope == TicketScope::Durable)
    {
        return None;
    }
    // This is only a busy observation of the exact owned job. No cached
    // wallet state, financial result, or current authority is asserted.
    let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
    response.error_code = Some(ResponseCode::TransportBusy);
    response.command_id = Some(command_id.clone());
    Some(response)
}
#[cfg(feature = "pndr-local-network-candidate")]
fn staking_status_deferral(
    request: &TypedRuntimeCommand,
    staking: Option<Id>,
    inflight: Option<(JobTicket, Pool)>,
) -> Option<RuntimeResponse> {
    if !matches!(
        request,
        TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Status
        }
    ) || !staking.is_some_and(|plan| {
        inflight
            .is_some_and(|(ticket, _)| ticket.scope == TicketScope::Durable && ticket.id == plan)
    }) {
        return None;
    }
    // This says only that the owner's exact detached job is still in flight.
    // Do not queue provider reads behind its submission or delay applying a
    // proof result just to poll it. No state, proof or authority is asserted.
    let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
    response.error_code = Some(ResponseCode::TransportBusy);
    Some(response)
}
fn unavailable_current_refresh(
    authority: &Authority,
    before: DiagnosticPosition<'_>,
    selection: Id,
    error: &WalletError,
) -> bool {
    let failure = authority.diagnostic_failure_since(before).ok().flatten();
    let unavailable = matches!(error, WalletError::History)
        && failure.as_ref().is_some_and(|failure| {
            failure.stage() == FailureStage::Current
                && failure.error() == PublicationError::Unavailable
                && failure.head() == selection
                && failure.candidate().is_none()
        });
    // Closed classifications only: no head, command, note or signing bytes.
    #[cfg(test)]
    eprintln!(
        "PNDR_OWNER_REFRESH unavailable_deferral={unavailable} attributed={} current={} error={:?} head_matches={} candidate_present={}",
        failure.is_some(),
        failure
            .as_ref()
            .is_some_and(|f| f.stage() == FailureStage::Current),
        failure.as_ref().map(|f| f.error()),
        failure.as_ref().is_some_and(|f| f.head() == selection),
        failure.as_ref().is_some_and(|f| f.candidate().is_some())
    );
    unavailable
}
struct Pending {
    operation: WorkflowOperation,
    phase: Phase,
    intent: Option<PndrProofIntent>,
    error: Option<ResponseCode>,
    remote_started: bool,
    native: Option<Arc<Authority>>,
    protection: Option<ProtectionJob>,
    initial_observed: bool,
    reported_confirm_blocks: u8,
}

#[derive(Clone, Copy, Debug)]
enum ConfirmWorkBlock {
    ProtectionLane,
    CurrentChain,
    ChainEpoch,
    InactiveSession,
    Paused,
    BusyLane,
    Stopping,
}
#[cfg(test)]
struct B06ProofCompletionHold {
    plan: Id,
    entered: std::sync::mpsc::SyncSender<(Id, Id)>,
    release: std::sync::mpsc::Receiver<()>,
}
#[cfg(test)]
static B06_PROOF_COMPLETION_HOLD: std::sync::Mutex<Option<B06ProofCompletionHold>> =
    std::sync::Mutex::new(None);

/// Private, exact-plan synchronization for the actual production actor path.
#[cfg(test)]
pub(crate) fn test_hold_b06_proof_completion(
    plan: Id,
) -> Result<(
    std::sync::mpsc::Receiver<(Id, Id)>,
    std::sync::mpsc::SyncSender<()>,
)> {
    if plan == [0; 32] {
        return Err(WalletError::Request);
    }
    let (entered, observe) = std::sync::mpsc::sync_channel(1);
    let (release, released) = std::sync::mpsc::sync_channel(1);
    let mut slot = B06_PROOF_COMPLETION_HOLD
        .lock()
        .map_err(|_| WalletError::RecoveryGuarded)?;
    if slot.is_some() {
        return Err(WalletError::RecoveryGuarded);
    }
    *slot = Some(B06ProofCompletionHold {
        plan,
        entered,
        release: released,
    });
    Ok((observe, release))
}
#[cfg(test)]
fn test_wait_b06_proof_completion(plan: Id, candidate: Id) -> Result<()> {
    let hold = {
        let mut slot = B06_PROOF_COMPLETION_HOLD
            .lock()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if slot.as_ref().is_some_and(|hold| hold.plan == plan) {
            slot.take()
        } else {
            None
        }
    };
    if let Some(hold) = hold {
        // No trust or service writer mutex is held while the harness advances
        // only its private clock. The exact real proof is already retained.
        hold.entered
            .try_send((plan, candidate))
            .map_err(|_| WalletError::RecoveryGuarded)?;
        hold.release
            .recv_timeout(Duration::from_secs(30))
            .map_err(|_| WalletError::RecoveryGuarded)?;
    }
    Ok(())
}

/// Exact selected chain generation captured by the owning actor. This is not
/// serializable and never originates in an IPC authorization or observation DTO.
#[derive(Clone)]
pub(crate) struct ChainDispatch {
    gate: Arc<crate::interactive_authority::InteractiveAuthority>,
    genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    height: u64,
    state_hash: Id,
    root: Id,
    epoch: u64,
    installed_sync_block: Option<Id>,
}
impl ChainDispatch {
    pub(crate) fn capture_startup(
        gate: Arc<crate::interactive_authority::InteractiveAuthority>,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    ) -> Result<Self> {
        let epoch = gate
            .chain_epoch()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        gate.check_chain_epoch(epoch)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (height, state_hash, root) = gate
            .chain_trust()
            .map_err(|_| WalletError::RecoveryGuarded)?
            .ok_or(WalletError::RecoveryGuarded)?
            .startup_snapshot(&genesis)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let chain = Self {
            gate,
            genesis,
            height,
            state_hash,
            root,
            epoch,
            installed_sync_block: None,
        };
        chain.check()?;
        Ok(chain)
    }
    pub(crate) fn capture_installed_sync(
        gate: Arc<crate::interactive_authority::InteractiveAuthority>,
        genesis: Arc<cec_abci::genesis::ApplicationGenesis>,
    ) -> Result<Self> {
        let epoch = gate
            .chain_epoch()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (height, state_hash, root, block) = gate
            .chain_trust()
            .map_err(|_| WalletError::RecoveryGuarded)?
            .ok_or(WalletError::RecoveryGuarded)?
            .startup_cut_block(&genesis)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let captured = Self {
            gate,
            genesis,
            height,
            state_hash,
            root,
            epoch,
            installed_sync_block: Some(block),
        };
        captured.check()?;
        Ok(captured)
    }
    pub(crate) fn check_installed_sync_base(&self, view: &mut VerifiedIncremental) -> Result<()> {
        self.check()?;
        let block = self
            .installed_sync_block
            .ok_or(WalletError::RecoveryGuarded)?;
        let (state, actual_block, _) = view
            .native_block_anchor_at(self.height)
            .map_err(|_| WalletError::History)?;
        if state != self.state_hash || actual_block != block {
            return Err(WalletError::History);
        }
        if view.height() == self.height {
            self.check_selected_view(view)
        } else {
            self.check()
        }
    }
    pub(crate) fn height(&self) -> u64 {
        self.height
    }
    pub(crate) fn epoch(&self) -> u64 {
        self.epoch
    }
    pub(crate) fn check_selected_view(&self, view: &VerifiedIncremental) -> Result<()> {
        self.check()?;
        if (view.height(), view.state_hash(), view.root())
            != (self.height, self.state_hash, self.root)
        {
            return Err(WalletError::History);
        }
        self.check()
    }
    pub(crate) fn check_completed(
        &self,
        completed: &cec_abci::incremental::CompletedReplay,
    ) -> Result<()> {
        self.check()?;
        if completed.height() != self.height
            || completed.app_hash() != self.state_hash
            || completed.root() != self.root
            || completed.context() != self.genesis.ledger().context()
            || completed.genesis_hash() != self.genesis.ledger().genesis_hash()
            || self
                .installed_sync_block
                .is_some_and(|block| completed.native_tip().ok() != Some(block))
        {
            return Err(WalletError::History);
        }
        self.check()
    }
    pub(crate) fn check(&self) -> Result<()> {
        self.gate
            .check_chain_epoch(self.epoch)
            .and_then(|()| {
                self.gate.check_chain_snapshot(
                    &self.genesis,
                    self.height,
                    self.state_hash,
                    self.root,
                )
            })
            .and_then(|()| self.gate.check_chain_epoch(self.epoch))
            .map_err(|_| WalletError::RecoveryGuarded)
    }
}

pub(crate) enum OwnerProofJob {
    NativeSwapSelected {
        gate: Arc<crate::interactive_authority::InteractiveAuthority>,
        job: Box<OwnerProofJob>,
    },
    Guarded {
        chain: ChainDispatch,
        job: Box<OwnerProofJob>,
    },
    Control(ControlProofJob),
    Snapshot(SnapshotProofJob),
    Payment {
        intent: PndrProofIntent,
        crypto: Arc<NativeCrypto>,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    Staking(crate::dpos_owner::DposProofJob),
}
pub(crate) enum OwnerProofResult {
    Control(ControlProofOutput),
    Snapshot(SnapshotProofOutput),
    Payment(PndrProofResult),
    #[cfg(feature = "pndr-local-network-candidate")]
    Staking(crate::dpos_owner::DposProofResult),
}
pub(crate) struct SealPart {
    output: usize,
    purpose: Purpose,
    context: Context,
    public_key: Vec<u8>,
    payload: Vec<u8>,
    escrow: Option<EscrowSeal>,
}
struct EscrowSeal {
    worker: Arc<crate::pndr_request_worker::PinnedRequestWorker>,
    authority: cec_crypto::pndr_contacts::OwnerRecoveryMaterial,
    context: crate::pndr_request_worker::RequestEnvelopeContext,
    intent: cec_nam::swap::NativeIntent,
    commitment: cec_nam::note::FieldBytes,
    consumption: cec_nam::note::FieldBytes,
    candidate: Id,
    association: cec_nam::private::Association,
}
impl Drop for SealPart {
    fn drop(&mut self) {
        self.public_key.zeroize();
        self.payload.zeroize();
    }
}
pub(crate) enum OwnerNetworkJob {
    NativeSwapSelected {
        gate: Arc<crate::interactive_authority::InteractiveAuthority>,
        job: Box<OwnerNetworkJob>,
    },
    SelectedS18Deadline {
        deadline: Instant,
        job: Box<OwnerNetworkJob>,
    },
    Guarded {
        chain: ChainDispatch,
        job: Box<OwnerNetworkJob>,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    StakingSubmit(crate::dpos_owner::DposSubmitJob),
    Protection(ProtectionJob),
    ProtectionMaintenance(Box<protection_maintenance::Work>),
    Request {
        command: Option<[u8; 16]>,
        job: RequestJob,
    },
    Seal {
        worker: Arc<PinnedSealWorker>,
        timeout: Duration,
        deadline: Option<Instant>,
        parts: Vec<SealPart>,
    },
    Discover {
        services: Arc<PndrOwnerServices>,
        deadline: Option<Instant>,
    },
}
pub(crate) enum OwnerNetworkResult {
    #[cfg(feature = "pndr-local-network-candidate")]
    StakingSubmitted(crate::dpos_owner::DposSubmitResult),
    Protection(ProtectionResult),
    ProtectionMaintenance(Box<protection_maintenance::Done>),
    Request {
        command: Option<[u8; 16]>,
        result: RequestResult,
    },
    Sealed(Vec<(usize, Purpose, Vec<u8>)>),
    Discovered(DiscoveredDeliveries),
}

fn selected_s18_network_deadline<T>(
    deadline: Instant,
    execute: impl FnOnce() -> std::result::Result<T, WorkerError>,
) -> std::result::Result<T, WorkerError> {
    let _parent = cec_abci::pndr_transport::request_deadline_scope(deadline);
    if Instant::now() >= deadline {
        return Err(WorkerError::Failed);
    }
    let result = execute();
    if Instant::now() >= deadline {
        return Err(WorkerError::Failed);
    }
    result
}

#[test]
fn selected_s18_network_deadline_keeps_original_cut_and_refuses_expired_work() {
    let deadline = Instant::now() + Duration::from_secs(2);
    let before = cec_abci::pndr_transport::current_request_deadline();
    assert_eq!(
        selected_s18_network_deadline(deadline, || {
            assert_eq!(
                cec_abci::pndr_transport::current_request_deadline(),
                Some(before.map_or(deadline, |old| old.min(deadline)))
            );
            Ok(7)
        })
        .unwrap(),
        7
    );
    assert_eq!(cec_abci::pndr_transport::current_request_deadline(), before);
    let mut executed = false;
    assert!(
        selected_s18_network_deadline(Instant::now(), || {
            executed = true;
            Ok(())
        })
        .is_err()
    );
    assert!(!executed);
    assert!(
        selected_s18_network_deadline(Instant::now() + Duration::from_millis(1), || {
            std::thread::sleep(Duration::from_millis(5));
            Ok(())
        })
        .is_err()
    );
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RequestWork {
    Outgoing([u8; 16]),
    Discovery,
}
pub(crate) struct PndrOwnerBackend {
    authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
    // The budget is owned only by actual protected custody with one enrolled
    // provider writer. A standalone or offline runtime cannot opt in.
    contribution_custody: bool,
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    selected_bitcoin: Option<crate::pndr_owner_runtime::SelectedBitcoinRuntime>,
    // Process-local generation of admitted queued effects. Fresh chain trust
    // cannot revive their old approval; restart retains original durable duties.
    chain_work_epoch: Option<u64>,
    #[cfg(feature = "pndr-local-network-candidate")]
    staking_reconciled: Option<(Id, u64)>,
    // Selected before actor construction; cannot be cleared by IPC or Resume.
    recovered_observation: bool,
    recovered_original: Option<[u8; 16]>,
    recovered_tail: Option<(Instant, Instant)>,
    authorization: Option<crate::interactive_authority::WireAuthorization>,
    admitted_native_swap_review: Option<Id>,
    wallet: WalletV2,
    view: VerifiedIncremental,
    contact: ContactRuntime,
    services: Arc<PndrOwnerServices>,
    config: PndrOwnerBackendConfig,
    policy: Policy,
    policy_id: Id,
    pending: Option<Pending>,
    #[cfg(feature = "pndr-local-network-candidate")]
    staking_proof: Option<(Id, crate::dpos_owner::DposProofJob)>,
    staking_inflight: Option<Id>,
    #[cfg(feature = "pndr-local-network-candidate")]
    staking_submit: Option<(Id, crate::dpos_owner::DposSubmitJob)>,
    inflight: Option<(JobTicket, Pool)>,
    owner_recovery: Option<OwnerRecoveryPermit>,
    contact_recovery: Option<Receiver<ContactTransferRecoveryRequest>>,
    queried_contact: Option<[u8; 16]>,
    contact_result_owner: Option<Vec<u8>>,
    contact_result_ticket: Option<(JobTicket, ContactProofResultTicket, Instant)>,
    pending_request: Option<[u8; 16]>,
    request_deferred: bool,
    request_work: Option<RequestWork>,
    discover_requested: bool,
    request_discover_requested: bool,
    request_discover_deferred: bool,
    payment_discover_deferred: bool,
    discovery_counts: Option<(u16, u16)>,
    discovery_limit: u16,
    last_discovery: Option<(u16, u16)>,
    control_jobs: ControlJobs,
    snapshot_jobs: SnapshotJobs,
    protection_slot: Option<protection_maintenance::Slot>,
    protection_target: Option<protection_history::RepairIdentity>,
}
// Closed scalar diagnostics only: no identifiers, paths or private payloads.
fn backend_error_class(error: &WalletError) -> &'static str {
    match error {
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        WalletError::Hardware(_) => "hardware",
        #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
        WalletError::Passkey(_) => "passkey",
        WalletError::Address => "address",
        WalletError::Network => "network",
        WalletError::ServiceTransportRequired => "service_transport_required",
        WalletError::Artifact => "artifact",
        WalletError::NotSynchronized => "not_synchronized",
        WalletError::History => "history",
        WalletError::Receipt => "receipt",
        WalletError::VerifiableReceiptUnavailable(_) => "verifiable_receipt_unavailable",
        WalletError::Request => "request",
        WalletError::Crypto => "crypto",
        WalletError::Note => "note",
        WalletError::Insufficient => "insufficient",
        WalletError::Consolidation => "consolidation",
        WalletError::Arithmetic => "arithmetic",
        WalletError::Limit => "limit",
        WalletError::Io => "io",
        WalletError::Permissions => "permissions",
        WalletError::Busy => "busy",
        WalletError::Encryption => "encryption",
        WalletError::JournalRollback => "journal_rollback",
        WalletError::PersistenceUncertain => "persistence_uncertain",
        WalletError::Entropy => "entropy",
        WalletError::UnknownOperation => "unknown_operation",
        WalletError::RecoveryGuarded => "recovery_guarded",
        WalletError::ContactConflicted => "contact_conflicted",
        WalletError::ContactExpired => "contact_expired",
        WalletError::ContactUnavailable => "contact_unavailable",
        WalletError::FeeAccelerationUnavailable => "fee_acceleration_unavailable",
        WalletError::ContributionLimitsRequired => "contribution_limits_required",
        WalletError::ContributionLimitExceeded => "contribution_limit_exceeded",
        WalletError::PersonalConflict => "personal_record_conflict",
        WalletError::PersonalDependency => "personal_dependency",
        WalletError::TerminalOperation => "terminal_operation",
    }
}
fn terminal_backend_error(stage: &'static str, error: &WalletError) -> ActorError {
    ActorError::BackendAt {
        stage,
        class: backend_error_class(error),
    }
}

fn confirm_stage<T>(stage: &'static str, result: Result<T>) -> Result<T> {
    let (status, class) = match &result {
        Ok(_) => ("PASS", "none"),
        Err(error) => ("FAIL", backend_error_class(error)),
    };
    eprintln!("PNDR_CONFIRM stage={stage} status={status} class={class}");
    result
}
// Fixed internal labels only. These diagnostics never establish durable
// consumption and never change the public refusal or retry semantics.
#[derive(Clone, Copy, Debug)]
pub(crate) enum ContactRecoveryStage {
    Lookup,
    QueryAssociation,
    Admission,
    RequestBinding,
    RetainedResult,
    SavedPolicy,
    PreparationRefresh,
    Context,
    Inputs,
    RecoveredAuthority,
    PreparationBinding,
    GrantBinding,
    GrantLive,
    BeforeConsumeDeadline,
    ConsumptionCurrentPrecheck,
    ConsumptionOriginalPair,
    ConsumptionImmutableBinding,
    ConsumptionUnused,
    ConsumptionResult,
    ConsumptionCurrentPrecommit,
    ConsumptionAtomicCommit,
    ConsumptionPersistedReadback,
    Consume,
    PermitBinding,
    AfterConsumeRefresh,
    AfterConsumeDeadline,
    Queue,
    Activity,
    Response,
}
pub(crate) fn contact_recovery_stage<T>(
    stage: ContactRecoveryStage,
    action: impl FnOnce() -> Result<T>,
) -> Result<T> {
    let result = action();
    let (status, class) = match &result {
        Ok(_) => ("PASS", "none"),
        Err(error) => ("FAIL", backend_error_class(error)),
    };
    eprintln!("PNDR_CONTACT_RECOVERY stage={stage:?} status={status} class={class}");
    result
}
fn proof_stage<T>(stage: &'static str, action: impl FnOnce() -> Result<T>) -> Result<T> {
    let started = Instant::now();
    eprintln!("PNDR_OWNER_PROOF stage={stage} event=START");
    let result = action();
    let (status, class) = match &result {
        Ok(_) => ("PASS", "none"),
        Err(error) => ("FAIL", backend_error_class(error)),
    };
    eprintln!(
        "PNDR_OWNER_PROOF stage={stage} event=END status={status} class={class} elapsed_ms={}",
        started.elapsed().as_millis()
    );
    result
}
fn code(error: &WalletError) -> ResponseCode {
    match error {
        WalletError::ContactConflicted => ResponseCode::ContactConflicted,
        WalletError::ContactExpired => ResponseCode::ContactExpired,
        WalletError::ContactUnavailable => ResponseCode::ContactUnavailable,
        WalletError::FeeAccelerationUnavailable => ResponseCode::FeeAccelerationUnavailable,
        WalletError::ContributionLimitsRequired => ResponseCode::ContributionLimitsRequired,
        WalletError::ContributionLimitExceeded => ResponseCode::ContributionLimitExceeded,
        WalletError::Insufficient => ResponseCode::InsufficientValue,
        WalletError::Consolidation => ResponseCode::ConsolidationRequired,
        WalletError::Limit => ResponseCode::CapacityDeferred,
        WalletError::NotSynchronized | WalletError::History => ResponseCode::HistoryNotReady,
        WalletError::RecoveryGuarded | WalletError::PersistenceUncertain => {
            ResponseCode::AuthorityGuarded
        }
        _ => ResponseCode::RuntimeRefused,
    }
}
fn local(value: &str) -> Result<[u8; 16]> {
    if !api::hex_id(value, 32) {
        return Err(WalletError::Request);
    }
    hex::decode(value)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}
fn request_ticket(command: &[u8; 16]) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-WORK\x01");
    hash.update(command);
    hash.finalize().into()
}
struct DisclosureLocation {
    context: cec_core::wire::Context,
    genesis: Id,
    tx: Id,
    output_index: u16,
    position: u64,
    commitment: Id,
    height: u64,
    state: Id,
}
impl DisclosureLocation {
    /// Historical association only. Locks, current spends and pending intents
    /// are deliberately absent; they are neither needed nor changed by a read.
    fn check_import(
        &self,
        nf: Id,
        note: &crate::wallet_store::NamNoteData,
        association: Option<&crate::wallet_store::pndr_import::ImportAssociation>,
        include_change: bool,
    ) -> Result<()> {
        let association = association.ok_or(WalletError::Note)?;
        if association.network != self.context.network
            || association.genesis != self.genesis
            || association.profile != self.context.profile
            || association.tid != self.tx
            || association.output_index != self.output_index
            || association.position != self.position
            || association.commitment != self.commitment
            || association.nullifier != nf
            || association.accepted_height != self.height
            || association.accepted_state != self.state
            || note.origin != self.tx
            || note.output_index != self.output_index
            || note.position != self.position
            || note.commitment != self.commitment
            || note.nullifier != nf
            || note.internal != include_change
        {
            return Err(WalletError::Note);
        }
        Ok(())
    }
}
/// Fact projection shared by the managed actor and the stopped protected owner.
pub(crate) fn passive_original_at_cut(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    operation: &WorkflowOperation,
    observed_at: u64,
) -> Result<api::PassiveOriginalObservation> {
    use crate::pndr_fee_projection::fee_cut_with_time;

    let selection = view.selection_hash();
    wallet.store.check_joint_selection(selection)?;
    let native = operation.native_command;
    let outbox = wallet.store.pndr_outbox(&native)?;
    let retirement = wallet.store.conditional_retirement(native)?;
    let height = view.height();
    let (observation, observation_time) = fee_cut_with_time(view, height)?;
    let included_height = if let Some(row) = &outbox {
        wallet.pndr_retained_inclusion_height(view, row)?
    } else {
        wallet.pndr_context(view)?;
        None
    };
    if included_height.is_some() && retirement.is_some() {
        return Err(WalletError::History);
    }
    let (inclusion, authenticated_settlement_time) = match included_height {
        Some(included_height) if included_height == height => {
            (Some(observation.clone()), observation_time)
        }
        Some(included_height) => {
            let (cut, time) = fee_cut_with_time(view, included_height)?;
            (Some(cut), time)
        }
        None => (None, None),
    };
    let activity = ContactRuntime::retained_activity_at_cut(
        wallet,
        height,
        operation,
        outbox.as_ref().map(|row| row.tx),
        retirement.is_some(),
        inclusion.is_some(),
    )?;
    let fees = match wallet.pndr_fee_facts_at_cut(
        view,
        operation,
        outbox.as_ref(),
        retirement.as_ref(),
        observation.clone(),
        inclusion.clone(),
    ) {
        Ok(facts) => Some(facts),
        Err(WalletError::NotSynchronized) => {
            if let Some(retired) = &retirement {
                let state = view.state_hash_at(retired.observed_height)
                    .map_err(|_| WalletError::History)?;
                if state != retired.observed_state {
                    return Err(WalletError::History);
                }
            }
            None
        }
        Err(error) => return Err(error),
    };
    let selected = view.context();
    let nam = view.network_descriptor().nam_context();
    let context = api::PassiveOriginalContext {
        wallet_id: if let Some(facts) = &fees {
            facts.context.wallet_id
        } else {
            wallet.store.joint_head()?.wallet_identity()
                .map_err(|_| WalletError::History)?
        },
        selection: cec_abci::joint_head::Context {
            network: selected.network,
            config: selected.config,
            profile: selected.profile,
            genesis: view.genesis_hash(),
        },
        nam_context_hex: hex::encode(nam.identity()),
        proof_hex: hex::encode(nam.proof),
        policy_hex: hex::encode(nam.policy),
    };
    let proof_dispatched = wallet.pndr_owner_proof_dispatched(native)?;
    let submitted = wallet.store.pndr_submission_acknowledgment(&native, outbox.as_ref())?
        .is_some();
    wallet.store.check_joint_selection(selection)?;
    Ok(api::PassiveOriginalObservation {
        activity,
        context,
        observation,
        private_selection: Some(selection),
        inclusion,
        authenticated_settlement_time,
        fees,
        proof_dispatched,
        submitted,
        observed_at,
    })
}
fn project_remote_error(
    item: &mut api::ActivityItem,
    remote_started: bool,
    error: Option<ResponseCode>,
) {
    if remote_started && error.is_some() {
        item.protection = api::ProtectionState::NeedsAttention;
        item.freshness = api::Freshness::Guarded;
    }
}
#[cfg(test)]
mod projection_tests {
    use super::*;
    #[test]
    fn unavailable_fee_acceleration_is_a_typed_refusal() {
        let response = RuntimeResponse::refused(code(&WalletError::FeeAccelerationUnavailable));
        let wire = serde_json::to_value(&response).unwrap();
        assert_eq!(wire["status"], "refused");
        assert_eq!(wire["error_code"], "FEE_ACCELERATION_UNAVAILABLE");
        let decoded: RuntimeResponse = serde_json::from_value(wire).unwrap();
        assert!(decoded.error_code == Some(ResponseCode::FeeAccelerationUnavailable));
        assert!(decoded.contact_payment.is_none());
    }

    #[test]
    fn guarded_remote_failure_preserves_financial_and_initial_evidence() {
        let mut item = api::ActivityItem {
            original_request_sha256_hex: None,
            activity_id: format!("outgoing:{}", "11".repeat(16)),
            direction: api::ActivityDirection::Outgoing,
            supply: None,
            contribution: None,
            reserve_only: false,
            command_id: Some("11".repeat(16)),
            sender_identity: api::SenderIdentity::Unverified,
            transaction_id_hex: Some("22".repeat(32)),
            legs: vec![api::PaymentLeg {
                root_hex: "33".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 5,
            }],
            fee: Some(7),
            request_id: None,
            financial: api::FinancialState::VerifiedFinal,
            delivery: api::DeliveryState::Protected,
            protection: api::ProtectionState::Protected,
            initial_protection: api::InitialProtection::Established,
            display: api::DisplayState::Sent,
            freshness: api::Freshness::Cached,
            verified_height: 4,
        };
        project_remote_error(&mut item, false, Some(ResponseCode::AuthorityGuarded));
        assert!(item.protection == api::ProtectionState::Protected);
        assert!(item.freshness == api::Freshness::Cached);
        project_remote_error(&mut item, true, None);
        assert!(item.protection == api::ProtectionState::Protected);
        project_remote_error(&mut item, true, Some(ResponseCode::AuthorityGuarded));
        assert!(item.protection == api::ProtectionState::NeedsAttention);
        assert!(item.freshness == api::Freshness::Guarded);
        assert!(item.financial == api::FinancialState::VerifiedFinal);
        assert!(item.initial_protection == api::InitialProtection::Established);
        assert!(item.delivery == api::DeliveryState::Protected);
        assert!(item.display == api::DisplayState::Sent);
        assert!(item.valid());
    }
}

#[cfg(test)]
mod disclosure_binding_tests {
    use super::*;
    #[test]
    fn disclosure_import_requires_exact_original_association_and_explicit_change() {
        // Component association predicate only; the real caller first verifies
        // monetary proof, authenticated row, opening and owner/nullifier binding.
        let location = DisclosureLocation {
            context: cec_core::wire::Context {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
            },
            genesis: [4; 32],
            tx: [5; 32],
            output_index: 2,
            position: 9,
            commitment: [6; 32],
            height: 3,
            state: [7; 32],
        };
        let nf = [8; 32];
        let note = crate::wallet_store::NamNoteData {
            origin: location.tx,
            output_index: 2,
            position: 9,
            commitment: location.commitment,
            nullifier: nf,
            internal: false,
            opening: vec![],
        };
        let association = crate::wallet_store::pndr_import::ImportAssociation {
            request: None,
            network: location.context.network,
            genesis: location.genesis,
            profile: location.context.profile,
            tid: location.tx,
            output_index: 2,
            position: 9,
            commitment: location.commitment,
            nullifier: nf,
            accepted_height: 3,
            accepted_state: location.state,
        };
        assert!(
            location
                .check_import(nf, &note, Some(&association), false)
                .is_ok()
        );
        assert!(location.check_import(nf, &note, None, false).is_err());
        for field in 0..10 {
            let mut bad = association.clone();
            match field {
                0 => bad.network[0] ^= 1,
                1 => bad.genesis[0] ^= 1,
                2 => bad.profile[0] ^= 1,
                3 => bad.tid[0] ^= 1,
                4 => bad.output_index += 1,
                5 => bad.position += 1,
                6 => bad.commitment[0] ^= 1,
                7 => bad.nullifier[0] ^= 1,
                8 => bad.accepted_height += 1,
                _ => bad.accepted_state[0] ^= 1,
            }
            assert!(location.check_import(nf, &note, Some(&bad), false).is_err());
        }
        let mut change = note.clone();
        change.internal = true;
        assert!(
            location
                .check_import(nf, &change, Some(&association), false)
                .is_err()
        );
        assert!(
            location
                .check_import(nf, &change, Some(&association), true)
                .is_ok()
        );
        let before = serde_json::to_vec(&note).unwrap();
        // No spend/reservation eligibility appears in the historical predicate.
        // It has only borrowed private association inputs and cannot mutate them.
        location
            .check_import(nf, &note, Some(&association), false)
            .unwrap();
        assert_eq!(before, serde_json::to_vec(&note).unwrap());
    }
}

#[cfg(test)]
mod protection_responsiveness_tests {
    use super::*;
    use crate::runtime_actor::RuntimeActor;
    use crate::runtime_ipc::ActorMessage;
    use cec_abci::pndr_publication::{
        Floor, Observation, Publication, Result as PublicationResult, Transport,
    };
    use cec_core::pndr_publication::{
        self as publication_wire, Capacity, Domain, NativeBinding, Pair, SnapshotFields,
    };
    use ed25519_dalek::Signer;
    use std::{
        fs,
        os::unix::fs::{DirBuilderExt, PermissionsExt},
        sync::mpsc,
    };

    struct Model {
        job: Option<ProtectionJob>,
    }
    impl Backend for Model {
        type ProofJob = OwnerProofJob;
        type NetworkJob = OwnerNetworkJob;
        type ProofResult = OwnerProofResult;
        type NetworkResult = OwnerNetworkResult;
        fn execute(
            &mut self,
            _: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            Ok(RuntimeResponse::new(ResponseStatus::Observed))
        }
        fn select_work(
            &mut self,
            pool: Pool,
        ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError>
        {
            if pool != Pool::Network {
                return Ok(None);
            }
            Ok(self.job.take().map(|job| WorkJob::Network {
                ticket: JobTicket {
                    scope: TicketScope::Durable,
                    id: [7; 32],
                    generation: 1,
                },
                job: OwnerNetworkJob::Protection(job),
            }))
        }
        fn prove(_: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError> {
            Err(WorkerError::Failed)
        }
        fn network(job: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError> {
            PndrOwnerBackend::network(job)
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<Self::ProofResult, Self::NetworkResult>,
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
    struct Release(mpsc::SyncSender<()>);
    impl Drop for Release {
        fn drop(&mut self) {
            let _ = self.0.try_send(());
        }
    }
    struct Directory(PathBuf);
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }

    struct RefusingTransport(PublicationError);
    impl Transport for RefusingTransport {
        fn observe(&self, _: Id, _: [Floor; 2]) -> [PublicationResult<Observation>; 2] {
            [Err(self.0), Err(self.0)]
        }
        fn current_publication(&self) -> PublicationResult<Publication> {
            Err(self.0)
        }
        fn publish(&self, _: &NativeBinding, _: &[u8], _: &[u8]) -> PublicationResult<Publication> {
            Err(self.0)
        }
    }
    fn test_authority(
        transport: impl FnOnce(&Pair) -> Arc<dyn Transport>,
    ) -> (Directory, Authority) {
        use rand_core::RngCore;
        let mut name = [0u8; 8];
        rand_core::OsRng.fill_bytes(&mut name);
        let directory = Directory(
            std::env::temp_dir().join(format!("cec-owner-current-{}", hex::encode(name))),
        );
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory.0)
            .unwrap();
        // Only Authority's actual diagnostic receipt path is exercised. The
        // pinned archive helper is never run; no archive or publication is made.
        let executable = directory.0.join("unused-verifier");
        let bytes = b"not an archive verifier";
        fs::write(&executable, bytes).unwrap();
        fs::set_permissions(&executable, fs::Permissions::from_mode(0o500)).unwrap();
        let verifier = cec_abci::pndr_archive::Verifier::pin(
            &executable,
            Sha256::digest(bytes).into(),
            &directory.0,
            1,
        )
        .unwrap();
        let pair = Pair {
            capacity: Capacity::S28LocalV1,
            original: [4; 160],
            domains: [0u8, 1].map(|domain| Domain {
                service: [domain + 1; 32],
                key: ed25519_dalek::SigningKey::from_bytes(&[domain + 11; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [domain + 21; 32],
            }),
        };
        let floor = Floor::genesis(&pair).unwrap();
        let transport = transport(&pair);
        let authority =
            Authority::connect(pair, 1, [7; 32], [floor; 2], transport, Arc::new(verifier))
                .unwrap();
        (directory, authority)
    }
    fn refusing_authority(error: PublicationError) -> (Directory, Authority) {
        test_authority(|_| Arc::new(RefusingTransport(error)))
    }

    #[derive(Clone, Copy)]
    enum SnapshotCase {
        Current,
        Stale,
        Guarded,
        Fork,
        Malformed,
    }
    struct SignedPeerTransport {
        pair: Pair,
        unavailable: usize,
        case: SnapshotCase,
    }
    impl Transport for SignedPeerTransport {
        fn observe(&self, challenge: Id, _: [Floor; 2]) -> [PublicationResult<Observation>; 2] {
            [0usize, 1].map(|domain| {
                if domain == self.unavailable {
                    return Err(PublicationError::Unavailable);
                }
                let mut fields = SnapshotFields {
                    pair: self.pair.identity().unwrap(),
                    challenge,
                    generation: 1,
                    session: [7; 32],
                    head: [17; 32],
                    publication: [31; 32],
                    revision: 0,
                    cut: self.pair.identity().unwrap(),
                    pending: [0; 32],
                    ready: true,
                    domain: domain as u8,
                };
                match self.case {
                    SnapshotCase::Current | SnapshotCase::Malformed => (),
                    SnapshotCase::Stale => fields.head = [18; 32],
                    SnapshotCase::Guarded => fields.ready = false,
                    SnapshotCase::Fork => fields.cut = [19; 32],
                }
                let mut snapshot = fields.body().unwrap();
                let signature = ed25519_dalek::SigningKey::from_bytes(&[domain as u8 + 11; 32])
                    .sign(&publication_wire::signature_message(&snapshot));
                snapshot.extend(signature.to_bytes());
                if matches!(self.case, SnapshotCase::Malformed) {
                    *snapshot.last_mut().unwrap() ^= 1;
                }
                Ok(Observation {
                    snapshot,
                    suffix: Vec::new(),
                })
            })
        }
        fn current_publication(&self) -> PublicationResult<Publication> {
            Err(PublicationError::Unavailable)
        }
        fn publish(&self, _: &NativeBinding, _: &[u8], _: &[u8]) -> PublicationResult<Publication> {
            Err(PublicationError::Unavailable)
        }
    }

    #[test]
    fn protection_refresh_requires_the_matching_network_flight() {
        let command = [17; 32];
        let ticket = JobTicket {
            scope: TicketScope::Durable,
            id: command,
            generation: 9,
        };
        for phase in [Phase::ProtectionFlight, Phase::ReleaseFlight] {
            assert!(protection_inflight(
                phase,
                command,
                Some((ticket, Pool::Network))
            ));
            assert!(!protection_inflight(
                phase,
                [18; 32],
                Some((ticket, Pool::Network))
            ));
            assert!(!protection_inflight(
                phase,
                command,
                Some((ticket, Pool::Proof))
            ));
            assert!(!protection_inflight(phase, command, None));
        }
        for phase in [
            Phase::Begin,
            Phase::ProofReady,
            Phase::ProofFlight,
            Phase::SealReady,
            Phase::SealFlight,
            Phase::RetainedReady,
            Phase::ProtectionReady,
            Phase::ReleaseReady,
            Phase::Deferred,
        ] {
            assert!(!protection_inflight(
                phase,
                command,
                Some((ticket, Pool::Network))
            ));
        }
    }

    #[test]
    fn protection_query_defers_only_the_matching_inflight_operation() {
        let command = [17; 16];
        let native_command = [18; 32];
        let queries = [
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Query {
                    command_id: hex::encode(command),
                },
            },
            TypedRuntimeCommand::CommandStatus {
                command_id: hex::encode(command),
            },
        ];
        let ticket = JobTicket {
            scope: TicketScope::Durable,
            id: native_command,
            generation: 9,
        };
        for phase in [Phase::ProtectionFlight, Phase::ReleaseFlight] {
            for query in &queries {
                let response = protection_query_deferral(
                    query,
                    command,
                    native_command,
                    phase,
                    Some((ticket, Pool::Network)),
                )
                .unwrap();
                assert!(response.status == ResponseStatus::Deferred);
                assert!(response.error_code == Some(ResponseCode::TransportBusy));
                assert_eq!(response.command_id, Some(hex::encode(command)));
                assert!(response.contact_payment.is_none());
                assert!(response.payload.is_none());
                assert!(response.received_spendability.is_none());
            }
        }
        for (phase, inflight) in [
            (Phase::ProtectionReady, Some((ticket, Pool::Network))),
            (Phase::ReleaseReady, Some((ticket, Pool::Network))),
            (Phase::Deferred, Some((ticket, Pool::Network))),
            (Phase::ProtectionFlight, None),
            (Phase::ReleaseFlight, None),
            (Phase::ProtectionFlight, Some((ticket, Pool::Proof))),
            (
                Phase::ProtectionFlight,
                Some((
                    JobTicket {
                        scope: TicketScope::Snapshot,
                        ..ticket
                    },
                    Pool::Network,
                )),
            ),
            (
                Phase::ProtectionFlight,
                Some((
                    JobTicket {
                        scope: TicketScope::Disclosure,
                        ..ticket
                    },
                    Pool::Network,
                )),
            ),
            (
                Phase::ProtectionFlight,
                Some((
                    JobTicket {
                        id: [19; 32],
                        ..ticket
                    },
                    Pool::Network,
                )),
            ),
        ] {
            for query in &queries {
                assert!(
                    protection_query_deferral(query, command, native_command, phase, inflight)
                        .is_none()
                );
            }
        }
    }

    #[test]
    fn protection_query_keeps_other_commands_on_the_refresh_path() {
        let command = [17; 16];
        let native_command = [18; 32];
        let inflight = Some((
            JobTicket {
                scope: TicketScope::Durable,
                id: native_command,
                generation: 9,
            },
            Pool::Network,
        ));
        for request in [
            TypedRuntimeCommand::Status,
            TypedRuntimeCommand::Sync,
            TypedRuntimeCommand::CommandStatus {
                command_id: hex::encode([19; 16]),
            },
            TypedRuntimeCommand::CommandStatus {
                command_id: "invalid".into(),
            },
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Continue {
                    command_id: hex::encode(command),
                },
            },
            TypedRuntimeCommand::ContactPayment {
                operation: Command::FeeEvidence {
                    command_id: hex::encode(command),
                },
            },
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Query {
                    command_id: hex::encode([19; 16]),
                },
            },
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Query {
                    command_id: "invalid".into(),
                },
            },
        ] {
            assert!(
                protection_query_deferral(
                    &request,
                    command,
                    native_command,
                    Phase::ProtectionFlight,
                    inflight,
                )
                .is_none()
            );
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_status_defers_only_an_actual_owned_flight_without_state() {
        use crate::dpos_owner::Command as Staking;
        let plan = [41; 32];
        let status = TypedRuntimeCommand::Staking {
            operation: Staking::Status,
        };
        let ticket = JobTicket {
            scope: TicketScope::Durable,
            id: plan,
            generation: 9,
        };
        for pool in [Pool::Proof, Pool::Network] {
            let response = staking_status_deferral(&status, Some(plan), Some((ticket, pool)))
                .expect("exact owned worker can report only busy");
            assert!(response.status == ResponseStatus::Deferred);
            assert!(response.error_code == Some(ResponseCode::TransportBusy));
            assert!(response.command_id.is_none());
            assert!(response.staking.is_none());
            assert!(response.payload.is_none());
            assert!(response.contact_payment.is_none());
            assert!(response.received_spendability.is_none());
        }
        // A queued, completed, missing or differently bound job must use the
        // full current-state path. A ticket alone is never staking authority.
        for (staking, inflight) in [
            (None, None),
            (Some(plan), None),
            (None, Some((ticket, Pool::Proof))),
            (Some([42; 32]), Some((ticket, Pool::Network))),
            (
                Some(plan),
                Some((
                    JobTicket {
                        scope: TicketScope::Snapshot,
                        ..ticket
                    },
                    Pool::Network,
                )),
            ),
            (
                Some(plan),
                Some((
                    JobTicket {
                        scope: TicketScope::Disclosure,
                        ..ticket
                    },
                    Pool::Network,
                )),
            ),
        ] {
            assert!(staking_status_deferral(&status, staking, inflight).is_none());
        }
        for operation in [
            Staking::Prove {
                plan: hex::encode(plan),
            },
            Staking::Submit {
                plan: hex::encode(plan),
            },
            Staking::Confirm {
                plan: hex::encode(plan),
            },
            Staking::Check {
                plan: hex::encode(plan),
            },
            Staking::LookupConfirmation {
                plan: hex::encode(plan),
            },
            Staking::Sync { height: 12 },
        ] {
            assert!(
                staking_status_deferral(
                    &TypedRuntimeCommand::Staking { operation },
                    Some(plan),
                    Some((ticket, Pool::Network)),
                )
                .is_none()
            );
        }
        for request in [TypedRuntimeCommand::Status, TypedRuntimeCommand::Sync] {
            assert!(
                staking_status_deferral(&request, Some(plan), Some((ticket, Pool::Proof)))
                    .is_none()
            );
        }
    }

    #[test]
    fn protection_refresh_requires_one_same_authority_current_failure() {
        let (_directory, authority) = refusing_authority(PublicationError::Unavailable);
        let selection = [17; 32];
        let before = authority.diagnostic_position().unwrap();
        assert_eq!(
            authority.check_current(selection),
            Err(PublicationError::Unavailable)
        );
        assert!(unavailable_current_refresh(
            &authority,
            before,
            selection,
            &WalletError::History,
        ));

        let before = authority.diagnostic_position().unwrap();
        assert!(!unavailable_current_refresh(
            &authority,
            before,
            selection,
            &WalletError::History,
        ));
        let before = authority.diagnostic_position().unwrap();
        assert!(authority.check_current(selection).is_err());
        assert!(authority.check_current(selection).is_err());
        assert!(!unavailable_current_refresh(
            &authority,
            before,
            selection,
            &WalletError::History,
        ));
        let before = authority.diagnostic_position().unwrap();
        assert!(authority.check_current([18; 32]).is_err());
        assert!(!unavailable_current_refresh(
            &authority,
            before,
            selection,
            &WalletError::History,
        ));
        let (_other_directory, other) = refusing_authority(PublicationError::Unavailable);
        let before = other.diagnostic_position().unwrap();
        assert!(authority.check_current(selection).is_err());
        assert!(!unavailable_current_refresh(
            &authority,
            before,
            selection,
            &WalletError::History,
        ));
    }

    #[test]
    fn protection_refresh_preserves_hard_authority_and_local_refusals() {
        let selection = [17; 32];
        for error in [
            PublicationError::Guarded,
            PublicationError::Stale,
            PublicationError::Fork,
            PublicationError::Protocol,
            PublicationError::Permissions,
            PublicationError::Io,
            PublicationError::UnknownDecision,
            PublicationError::Historical,
        ] {
            let (_directory, authority) = refusing_authority(error);
            let before = authority.diagnostic_position().unwrap();
            assert_eq!(authority.check_current(selection), Err(error));
            assert!(!unavailable_current_refresh(
                &authority,
                before,
                selection,
                &WalletError::History,
            ));
        }
        let (_directory, authority) = refusing_authority(PublicationError::Unavailable);
        for error in [
            WalletError::Io,
            WalletError::JournalRollback,
            WalletError::PersistenceUncertain,
            WalletError::RecoveryGuarded,
        ] {
            let before = authority.diagnostic_position().unwrap();
            assert!(authority.check_current(selection).is_err());
            assert!(!unavailable_current_refresh(
                &authority, before, selection, &error
            ));
        }
    }

    #[test]
    fn protection_refresh_signed_peer_refusals_dominate_unavailable() {
        for unavailable in [0, 1] {
            for (case, expected) in [
                (SnapshotCase::Current, PublicationError::Unavailable),
                (SnapshotCase::Stale, PublicationError::Stale),
                (SnapshotCase::Guarded, PublicationError::Guarded),
                (SnapshotCase::Fork, PublicationError::Fork),
                (SnapshotCase::Malformed, PublicationError::Protocol),
            ] {
                let (_directory, authority) = test_authority(|pair| {
                    Arc::new(SignedPeerTransport {
                        pair: pair.clone(),
                        unavailable,
                        case,
                    })
                });
                let selection = [17; 32];
                let before = authority.diagnostic_position().unwrap();
                assert_eq!(authority.check_current(selection), Err(expected));
                assert_eq!(
                    unavailable_current_refresh(
                        &authority,
                        before,
                        selection,
                        &WalletError::History,
                    ),
                    matches!(case, SnapshotCase::Current),
                );
            }
        }
    }

    #[test]
    fn blocked_protection_network_job_keeps_control_query_and_stop_responsive() {
        // C: fake remote latency on the actual new OwnerNetworkJob seam and
        // common actor pools. No wallet, provider verdict or monetary result.
        let mut name = [0u8; 8];
        use rand_core::RngCore;
        rand_core::OsRng.fill_bytes(&mut name);
        let directory =
            Directory(std::env::temp_dir().join(format!("cec-s25-protect-{}", hex::encode(name))));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory.0)
            .unwrap();
        let (entered_tx, entered) = mpsc::sync_channel(1);
        let (release_tx, release_rx) = mpsc::sync_channel(1);
        let release = Release(release_tx);
        let actor = RuntimeActor::start(
            &directory.0.join("owner.sock"),
            Model {
                job: Some(ProtectionJob::BlockedRemote {
                    entered: entered_tx,
                    release: release_rx,
                }),
            },
        )
        .unwrap();
        entered.recv_timeout(Duration::from_secs(2)).unwrap();
        let channels = actor.channels();
        for (lane, command, expected) in [
            (
                &channels.control,
                TypedRuntimeCommand::Status,
                ResponseStatus::Observed,
            ),
            (
                &channels.normal,
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query {
                        command_id: "11".repeat(16),
                    },
                },
                ResponseStatus::Observed,
            ),
            (
                &channels.emergency,
                TypedRuntimeCommand::Stop,
                ResponseStatus::Stopped,
            ),
        ] {
            let (reply, observed) = mpsc::sync_channel(1);
            lane.send(ActorMessage {
                command,
                reply,
                authorization: None,
            })
            .unwrap();
            assert!(
                observed
                    .recv_timeout(Duration::from_secs(1))
                    .unwrap()
                    .status
                    == expected
            );
        }
        // All replies above arrived while the real worker job was blocked.
        release.0.send(()).unwrap();
        let report = actor.join().unwrap();
        assert!(report.result.is_ok());
        assert_eq!(report.stats.network_jobs_dispatched, 1);
        assert_eq!(report.stats.proof_jobs_dispatched, 0);
    }
}
/// Current recovered Start admission. The result is opaque native evidence,
/// derived from the actual selected encrypted store and authenticated history;
/// no renderer flag or pause policy can supply it.
fn recovered_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
    observation_only: bool,
) -> Result<Id> {
    store.check_joint_selection(view.selection_hash())?;
    let head = store.joint_head()?;
    let context = head.expected_context();
    if context.network != view.context().network
        || context.config != view.context().config
        || context.profile != view.context().profile
        || context.genesis != view.genesis_hash()
        || head.replay_height().map_err(|_| WalletError::History)? != view.height()
    {
        return Err(WalletError::History);
    }
    let policy = owner_policy_id(context.network, context.genesis, contact);
    if (view.network_descriptor().dpos_b06_local() || view.network_descriptor().dpos_b04_local()) {
        if view.network_descriptor().dpos_b04_local() {
            crate::dpos_owner::audit_b04_submission_recovery(store)?;
        } else {
            crate::dpos_owner::audit_b06_submission_recovery(store)?;
        }
    }
    read_owner_policy(store, view.context().network, view.genesis_hash(), contact)?;
    // Enumerate before auditing: unknown/nonempty domains are guarded, never
    // interpreted by a fallback or allowed to enqueue during startup.
    let census = store.recovered_operation_inventory()?;
    let runtime = store.recovered_start_runtime_inventory(policy)?;
    store.audit()?;
    crate::wallet_store::pndr_recovery::audit_joint_keys(store)?;
    crate::wallet_store::pndr_recovery::audit_joint_deliveries(store)?;
    store.audit_pndr_send()?;
    store.audit_pndr_contacts()?;
    store.audit_pndr_workflow()?;
    store.audit_dpos_owner()?;
    store.audit_swap_owner()?;
    store.check_joint_selection(view.selection_hash())?;
    if store.recovered_operation_inventory()?.digest != census.digest
        || store.recovered_start_runtime_inventory(policy)? != runtime
    {
        return Err(WalletError::JournalRollback);
    }
    if !observation_only {
        for operation in &census.operations {
            if !recovered_operation_terminal(store, view, operation)? {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let metadata = store.metadata()?;
        if metadata.active_ordinary != 0
            || metadata.completion.ordinary_open != 0
            || metadata.completion.object_remaining != 0
            || metadata.completion.head_remaining != 0
        {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    let mut digest = Sha256::new();
    digest.update(b"CEC-RECOVERED-START-CHECKPOINT-v1\0");
    digest.update([u8::from(observation_only)]);
    digest.update(view.selection_hash());
    digest.update(view.height().to_le_bytes());
    digest.update(census.digest);
    digest.update(runtime);
    Ok(digest.finalize().into())
}

pub(crate) fn recovered_start_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
) -> Result<Id> {
    recovered_checkpoint(store, view, contact, false)
}

/// Normal recovered B04 Start keeps the same complete mixed inventory as
/// restoration. Retained uncertainty stays locked; it creates no process-local
/// queue or permission to continue an original operation. Historical Start and
/// shared-writer admission keep their stricter payment-only checkpoint.
pub(crate) fn recovered_native_start_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<Id> {
    if view.network_descriptor().swaps_s18_local() {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            return recovered_s18_start_checkpoint(store, view, contact, genesis);
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            return Err(WalletError::Network);
        }
    }
    if !view.network_descriptor().dpos_b04_local() {
        return recovered_start_checkpoint(store, view, contact);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    {
        audit_b04_start_checkpoint(store, view, contact, genesis).map(|audit| audit.checkpoint())
    }
    #[cfg(not(feature = "pndr-local-network-candidate"))]
    {
        let _ = genesis;
        Err(WalletError::Network)
    }
}

/// An exact local permit is required. Recognizing the public descriptor alone
/// grants no owning Start admission; the normal genesis loader authenticates it.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn s18_start_descriptor_admitted(
    descriptor: &cec_ledger::descriptor::NetworkDescriptor,
) -> bool {
    descriptor.swaps_s18_local()
        && descriptor.network_admission_allowed()
        && descriptor.local_pndr_authorization().is_some()
}

#[cfg(feature = "pndr-local-network-candidate")]
fn s18_start_keyring_matches(
    route: cec_core::pndr_swaps_s18_binding::Route,
    keyring: &std::path::Path,
) -> bool {
    keyring.as_os_str()
        == std::path::Path::new(route.restored)
            .join("reconstruction/restored/keyring")
            .as_os_str()
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
#[test]
fn s18_start_keyring_keeps_selected_route() {
    use cec_core::pndr_swaps_s18_binding::ROUTES;
    for route in ROUTES {
        let root = std::path::Path::new(route.restored);
        assert!(s18_start_keyring_matches(
            route,
            &root.join("reconstruction/restored/keyring")
        ));
        assert!(!s18_start_keyring_matches(
            route,
            &root.join("reconstruction/./restored/keyring")
        ));
        for other in ROUTES.into_iter().filter(|other| *other != route) {
            assert!(!s18_start_keyring_matches(
                route,
                &std::path::Path::new(other.restored).join("reconstruction/restored/keyring")
            ));
        }
    }
}

/// Fresh owning S18 audit, with no prepared token or original-operation queue.
/// Retained Swap/DPoS uncertainty remains DATA protected by its normal locks.
#[cfg(feature = "pndr-local-network-candidate")]
fn s18_start_selection(
    store: &mut crate::wallet_store::WalletStore,
    view: &VerifiedIncremental,
    contact: Id,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<Id> {
    let ledger = genesis.ledger();
    let descriptor = ledger.descriptor();
    if !s18_start_descriptor_admitted(descriptor)
        || descriptor.bytes() != view.network_descriptor().bytes()
        || ledger.context() != view.context()
        || ledger.genesis_hash() != view.genesis_hash()
        || contact == [0; 32]
    {
        return Err(WalletError::Network);
    }
    let route = cec_core::pndr_swaps_s18_binding::route_for_binding(
        &descriptor
            .local_pndr_authorization()
            .ok_or(WalletError::Network)?
            .manifest()["pndr_binding"],
    )
    .map_err(|_| WalletError::Network)?;
    store.check_joint_selection(view.selection_hash())?;
    let head = store.joint_head()?;
    let context = head.expected_context();
    if !s18_start_keyring_matches(route, head.keyring_directory())
        || context.network != view.context().network
        || context.config != view.context().config
        || context.profile != view.context().profile
        || context.genesis != view.genesis_hash()
        || head.replay_height().map_err(|_| WalletError::History)? != view.height()
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut digest = Sha256::new();
    digest.update(b"CEC-S18-RECOVERED-START-SELECTION-v1\0");
    digest.update(view.selection_hash());
    digest.update(
        head.private_manifest_hash()
            .map_err(|_| WalletError::History)?,
    );
    digest.update(
        head.generation()
            .map_err(|_| WalletError::History)?
            .to_le_bytes(),
    );
    digest.update(view.height().to_le_bytes());
    digest.update(view.state_hash());
    digest.update(view.root());
    for id in [
        context.network,
        context.config,
        context.profile,
        context.genesis,
    ] {
        digest.update(id);
    }
    digest.update(cec_ledger::descriptor_digest(descriptor.bytes()));
    digest.update(genesis.engine_sha256());
    digest.update(contact);
    digest.update(owner_policy_id(context.network, context.genesis, contact));
    read_owner_policy(store, view.context().network, view.genesis_hash(), contact)?;
    Ok(digest.finalize().into())
}

#[cfg(feature = "pndr-local-network-candidate")]
fn recovered_s18_start_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<Id> {
    use crate::wallet_store::pndr_recovery::{InventoryCompletion, audit_commission_inventory};
    let selected = s18_start_selection(store, view, contact, genesis)?;
    let policy = owner_policy_id(view.context().network, view.genesis_hash(), contact);
    let census = store.recovered_s18_native_census()?;
    let runtime = store.recovered_start_runtime_inventory(policy)?;
    audit_commission_inventory(
        store,
        view,
        genesis.ledger(),
        InventoryCompletion::PreserveOriginals,
    )?;
    if s18_start_selection(store, view, contact, genesis)? != selected
        || store.recovered_s18_native_census()? != census
        || store.recovered_start_runtime_inventory(policy)? != runtime
    {
        return Err(WalletError::JournalRollback);
    }
    let mut digest = Sha256::new();
    digest.update(b"CEC-S18-RECOVERED-START-CHECKPOINT-v1\0");
    digest.update(selected);
    digest.update(census);
    digest.update(runtime);
    Ok(digest.finalize().into())
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(PartialEq, Eq)]
struct B04StartSelection {
    selection: Id,
    private: Id,
    generation: u64,
    height: u64,
    state: Id,
    root: Id,
    context: [Id; 4],
    descriptor: Id,
    engine: Id,
    contact: Id,
    policy: Id,
}
#[cfg(feature = "pndr-local-network-candidate")]
impl B04StartSelection {
    fn current(
        store: &mut crate::wallet_store::WalletStore,
        view: &VerifiedIncremental,
        contact: Id,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        if !descriptor.dpos_b04_local()
            || !descriptor.network_admission_allowed()
            || descriptor.bytes() != view.network_descriptor().bytes()
            || ledger.context() != view.context()
            || ledger.genesis_hash() != view.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        store.check_joint_selection(view.selection_hash())?;
        let head = store.joint_head()?;
        let context = head.expected_context();
        if head.keyring_directory().as_os_str()
            != std::path::Path::new(cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT)
                .join("reconstruction/restored/keyring")
                .as_os_str()
            || context.network != view.context().network
            || context.config != view.context().config
            || context.profile != view.context().profile
            || context.genesis != view.genesis_hash()
            || head.replay_height().map_err(|_| WalletError::History)? != view.height()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let selected = Self {
            selection: view.selection_hash(),
            private: head
                .private_manifest_hash()
                .map_err(|_| WalletError::History)?,
            generation: head.generation().map_err(|_| WalletError::History)?,
            height: view.height(),
            state: view.state_hash(),
            root: view.root(),
            context: [
                context.network,
                context.config,
                context.profile,
                context.genesis,
            ],
            descriptor: cec_ledger::descriptor_digest(descriptor.bytes()),
            engine: genesis.engine_sha256(),
            contact,
            policy: owner_policy_id(context.network, context.genesis, contact),
        };
        read_owner_policy(store, view.context().network, view.genesis_hash(), contact)?;
        Ok(selected)
    }
    fn checkpoint(&self, runtime: Id) -> Id {
        let mut digest = Sha256::new();
        digest.update(b"CEC-B04-RECOVERED-START-CHECKPOINT-v1\0");
        digest.update(self.policy);
        digest.update(self.selection);
        digest.update(self.height.to_le_bytes());
        digest.update(self.private);
        digest.update(self.generation.to_le_bytes());
        digest.update(runtime);
        digest.finalize().into()
    }
}

/// A completed immutable audit, retained only beside the SAME locked CurrentWallet
/// and read-only native guard in one opaque B04 Start action. It cannot be cloned,
/// serialized, supplied by a caller or reused after the writer is dropped.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) struct AuditedB04StartCheckpoint {
    selected: B04StartSelection,
    runtime: Id,
    expected_runtime: crate::dpos_owner::B04InactiveRuntimeCensus,
}
#[cfg(feature = "pndr-local-network-candidate")]
impl AuditedB04StartCheckpoint {
    pub(crate) fn checkpoint(&self) -> Id {
        self.selected.checkpoint(self.runtime)
    }
    /// This is distinct from the full checkpoint contract. Fresh current-pair,
    /// custody and live-chain checks also remain required by the owning Start.
    /// Normal private mutations change the authenticated selected closure; local
    /// runtime annotations have their own complete, freshly decrypted census.
    pub(crate) fn revalidate_held_start(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        view: &VerifiedIncremental,
        contact: Id,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<Id> {
        self.check_held_selection(store, view, contact, genesis)?;
        // Reuse immutable monetary/proof semantics, but physically hash/decrypt
        // EVERY current index/record before consumption. Retained ancestry is
        // still verified by real publication and the later full audit paths.
        store.audit_b04_current_records()?;
        self.check_held_selection(store, view, contact, genesis)?;
        Ok(self.checkpoint())
    }
    fn check_held_selection(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        view: &VerifiedIncremental,
        contact: Id,
        genesis: &cec_abci::genesis::ApplicationGenesis,
    ) -> Result<()> {
        if B04StartSelection::current(store, view, contact, genesis)? != self.selected
            || store.recovered_b04_start_runtime_inventory(
                self.selected.policy,
                &self.expected_runtime,
            )? != self.runtime
        {
            return Err(WalletError::JournalRollback);
        }
        store.check_joint_selection(self.selected.selection)?;
        Ok(())
    }
}

/// The full owning checkpoint ALWAYS audits between two complete stable censuses.
/// Only successful completion can mint evidence for the same held Start action.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn audit_b04_start_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<AuditedB04StartCheckpoint> {
    use crate::wallet_store::pndr_recovery::{InventoryCompletion, audit_commission_inventory};
    let selected = B04StartSelection::current(store, view, contact, genesis)?;
    let expected_runtime = crate::dpos_owner::b04_inactive_runtime_census(store)?;
    let runtime =
        store.recovered_b04_start_runtime_inventory(selected.policy, &expected_runtime)?;
    audit_commission_inventory(
        store,
        view,
        genesis.ledger(),
        InventoryCompletion::PreserveOriginals,
    )?;
    if B04StartSelection::current(store, view, contact, genesis)? != selected
        || store.recovered_b04_start_runtime_inventory(selected.policy, &expected_runtime)?
            != runtime
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(AuditedB04StartCheckpoint {
        selected,
        runtime,
        expected_runtime,
    })
}

pub(crate) fn recovered_observation_checkpoint(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    contact: Id,
) -> Result<Id> {
    recovered_checkpoint(store, view, contact, true)
}

#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn gui_s25_local_original(binding: Id) -> [u8; 16] {
    let mut digest = Sha256::new();
    digest.update(b"CEC-PEERLYNC-S25-RECOVERED-PAYMENT-ORIGINAL-v1\0");
    digest.update(binding);
    let mut original = [0; 16];
    original.copy_from_slice(&digest.finalize()[..16]);
    original
}

/// Only the exact acknowledged original is eligible for signed-inclusion
/// reconciliation before S25 Start. Missing or ambiguous evidence stays guarded.
#[cfg(feature = "pndr-local-network-candidate")]
pub(crate) fn gui_s25_acknowledged_original(
    store: &mut crate::wallet_store::WalletStore,
    original: [u8; 16],
) -> Result<Option<(Id, Id)>> {
    let census = store.recovered_operation_inventory()?;
    let [operation] = census.operations.as_slice() else {
        return Ok(None);
    };
    let command = operation.native_command;
    if operation.command != original
        || !recovered_payment_supported(operation)
        || store.recovered_original_finalized(command)?
    {
        return Ok(None);
    }
    let Some(outbox) = store.pndr_outbox(&command)? else {
        return Ok(None);
    };
    if !store.pndr_workflow_proof_dispatched(&command)?
        || !store.pndr_workflow_initial_protection(&command)?
        || store.pndr_submission_acknowledgment(&command, Some(&outbox))?.is_none()
    {
        return Ok(None);
    }
    Ok(Some((command, outbox.tx)))
}

fn recovered_operation_terminal(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    operation: &WorkflowOperation,
) -> Result<bool> {
    let Some(outbox) = store.pndr_outbox(&operation.native_command)? else {
        return Ok(false);
    };
    if view
        .applied(&outbox.tx)
        .map_err(|_| WalletError::History)?
        .is_none()
        || !store.pndr_workflow_initial_protection(&operation.native_command)?
        || !store.recovered_original_finalized(operation.native_command)?
        || store
            .state_data(&outbox.tx)?
            .is_none_or(|state| state.state != crate::wallet_store::CurrentState::Checkpointed)
    {
        return Ok(false);
    }
    let retained = store.operation(&outbox.tx)?.ok_or(WalletError::Artifact)?;
    for input in &retained.owned_real_inputs {
        if view.spend(input).map_err(|_| WalletError::History)? != Some(outbox.tx)
            || store.lock_data(input)?.is_some()
        {
            return Ok(false);
        }
    }
    Ok(true)
}

impl PndrOwnerBackend {
    /// Owning entrypoint used for every protected opening. Recovery custody
    /// checks again while holding this exact wallet, before scheduler startup.
    pub(crate) fn new_protected(
        mut wallet: WalletV2,
        mut view: VerifiedIncremental,
        contact: ContactRuntime,
        services: Arc<PndrOwnerServices>,
        config: PndrOwnerBackendConfig,
        custody: Option<&dyn crate::pndr_owner_runtime::ProtectedRuntimeCustody>,
        bitcoin: Option<crate::pndr_owner_runtime::SelectedBitcoinRuntime>,
    ) -> Result<Self> {
        if bitcoin.is_some() && custody.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(custody) = custody {
            custody.check_effect_capable_start_with_genesis(
                &mut wallet.store,
                &mut view,
                contact.own_root,
                &config.staking_genesis,
            )?;
            if (config
                .staking_genesis
                .ledger()
                .descriptor()
                .dpos_b06_local()
                || config
                    .staking_genesis
                    .ledger()
                    .descriptor()
                    .dpos_b04_local())
                && wallet.store.joint_head()?.keyring_directory().starts_with(
                    if config
                        .staking_genesis
                        .ledger()
                        .descriptor()
                        .dpos_b04_local()
                    {
                        cec_core::pndr_dpos_b04_binding::RESTORED_OWNER_ROOT
                    } else {
                        cec_core::pndr_dpos_b06_binding::RESTORED_OWNER_ROOT
                    },
                )
            {
                if config
                    .staking_genesis
                    .ledger()
                    .descriptor()
                    .dpos_b04_local()
                {
                    crate::dpos_owner::audit_b04_submission_recovery(&mut wallet.store)?;
                } else {
                    crate::dpos_owner::audit_b06_submission_recovery(&mut wallet.store)?;
                }
            }
        }
        let observation_only =
            custody.is_some_and(|selected| selected.recovered_observation_only());
        let mut backend = Self::new(wallet, view, contact, services, config)?;
        backend.recovered_observation = observation_only;
        backend.contribution_custody = custody.is_some();
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        {
            backend.selected_bitcoin = bitcoin;
        }
        Ok(backend)
    }

    pub(crate) fn require_authority(
        &mut self,
        gate: Arc<crate::interactive_authority::InteractiveAuthority>,
    ) {
        self.authority = Some(gate);
    }
    pub(crate) fn new(
        mut wallet: WalletV2,
        mut view: VerifiedIncremental,
        contact: ContactRuntime,
        services: Arc<PndrOwnerServices>,
        config: PndrOwnerBackendConfig,
    ) -> Result<Self> {
        let descriptor = view.network_descriptor();
        let escrow_required = wallet_escrow_worker_required(descriptor);
        if escrow_required && descriptor.native_swap_admission() {
            crate::swap_owner::check_native_owner(&mut wallet, &view)?;
        }
        if view.network_descriptor().swaps_enabled() {
            wallet
                .store
                .audit_swap_native_context(&crate::swap_owner::native_context(&view)?)?;
            crate::wallet_store::pndr_recovery::audit_swap_native_history(
                &mut wallet.store,
                &mut view,
                services.genesis().ledger().descriptor(),
            )?;
        }
        check_staking_configuration(
            services.genesis().ledger().descriptor(),
            config.staking_config.is_some(),
        )?;
        if config.seal_timeout.is_zero()
            || config.seal_timeout > Duration::from_secs(120)
            || config.escrow_worker.is_some() != escrow_required
            || config.proof_timeout.is_zero()
            || config.proof_timeout > Duration::from_secs(1800)
            || view.context().network != contact.context.network
            || view.context().config != contact.context.config
            || view.context().profile != contact.context.profile
            || view.genesis_hash() != contact.context.genesis
            || services.genesis().ledger().context() != view.context()
            || config.staking_genesis.ledger().context() != view.context()
            || config.staking_genesis.ledger().genesis_hash() != view.genesis_hash()
            || config.staking_genesis.ledger().descriptor().bytes()
                != services.genesis().ledger().descriptor().bytes()
            || config.requests.as_ref().is_some_and(|requests| {
                requests.config.mailbox.as_ref().is_some_and(|mailbox| {
                    mailbox.incoming_floor.network != contact.context.network
                })
            })
        {
            return Err(WalletError::Network);
        }
        let private = match &config.release {
            #[cfg(feature = "pndr-local-network-candidate")]
            ReleaseTarget::Local {
                selection,
                maximum,
                timeout,
            } => {
                if !selection.matches_genesis(services.genesis())
                    || *maximum == 0
                    || *maximum > 64 * 1024 * 1024
                    || timeout.is_zero()
                    || *timeout > Duration::from_secs(30)
                {
                    return Err(WalletError::Network);
                }
                Some(selection.durable_pin())
            }
            ReleaseTarget::Private {
                selection,
                maximum,
                timeout,
            } => {
                if !selection.matches_genesis(services.genesis())
                    || *maximum == 0
                    || *maximum > 64 * 1024 * 1024
                    || timeout.is_zero()
                    || *timeout > Duration::from_secs(30)
                {
                    return Err(WalletError::Network);
                }
                Some(selection.durable_pin())
            }
            ReleaseTarget::Offline { path } => {
                if !path.is_absolute()
                    || path.components().any(|p| {
                        matches!(
                            p,
                            std::path::Component::ParentDir | std::path::Component::CurDir
                        )
                    })
                {
                    return Err(WalletError::Request);
                }
                let parent = path.parent().ok_or(WalletError::Permissions)?;
                let directory = std::fs::symlink_metadata(parent).map_err(|_| WalletError::Io)?;
                if !directory.is_dir()
                    || directory.uid() != unsafe { libc::geteuid() }
                    || directory.mode() & 0o077 != 0
                {
                    return Err(WalletError::Permissions);
                }
                if let Ok(file) = std::fs::symlink_metadata(path) {
                    if !file.is_file()
                        || file.uid() != unsafe { libc::geteuid() }
                        || file.mode() & 0o077 != 0
                    {
                        return Err(WalletError::Permissions);
                    }
                }
                None
            }
        };
        wallet.store.check_joint_selection(view.selection_hash())?;
        wallet.store.audit_contribution_budget_scope(
            view.network_descriptor(),
            view.genesis_hash(),
        )?;
        wallet.store.private_transport_pin(private)?;
        wallet.refresh_view(&mut view)?;
        let policy_id = owner_policy_id(
            contact.context.network,
            contact.context.genesis,
            contact.own_root,
        );
        let policy = load_owner_policy(&mut wallet.store, policy_id)?;
        // Reopen never infers permission to sign or release from a retained row.
        Ok(Self {
            authority: None,
            contribution_custody: false,
            #[cfg(all(
                feature = "wallet-accounts-candidate",
                feature = "pndr-local-network-candidate",
                target_os = "linux"
            ))]
            selected_bitcoin: None,
            chain_work_epoch: None,
            #[cfg(feature = "pndr-local-network-candidate")]
            staking_reconciled: None,
            recovered_observation: false,
            recovered_original: None,
            recovered_tail: None,
            authorization: None,
            admitted_native_swap_review: None,
            wallet,
            view,
            contact,
            services,
            config,
            policy,
            policy_id,
            pending: None,
            #[cfg(feature = "pndr-local-network-candidate")]
            staking_proof: None,
            staking_inflight: None,
            #[cfg(feature = "pndr-local-network-candidate")]
            staking_submit: None,
            inflight: None,
            owner_recovery: None,
            contact_recovery: None,
            queried_contact: None,
            contact_result_owner: None,
            contact_result_ticket: None,
            pending_request: None,
            request_deferred: false,
            request_work: None,
            discover_requested: false,
            request_discover_requested: false,
            request_discover_deferred: false,
            payment_discover_deferred: false,
            discovery_counts: None,
            discovery_limit: api::MAX_ACTIVITY,
            last_discovery: None,
            control_jobs: ControlJobs::default(),
            snapshot_jobs: SnapshotJobs::default(),
            protection_slot: None,
            protection_target: None,
        })
    }
    /// The new Contact disposition is unconsumed DATA until an exact Continue
    /// follows the owner's successful original Query on the running actor.
    pub(crate) fn contact_recovery_channel(
        &mut self,
    ) -> Result<SyncSender<ContactTransferRecoveryRequest>> {
        if self.config.receive_only || self.contact_recovery.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        let (sender, receiver) = sync_channel(1);
        self.contact_recovery = Some(receiver);
        Ok(sender)
    }
    fn consume_contact_transfer_recovery(
        &mut self,
        request: ContactTransferRecoveryRequest,
        operation: &WorkflowOperation,
        now: u64,
    ) -> Result<()> {
        use ContactRecoveryStage as Stage;
        let deadline = contact_recovery_stage(Stage::Admission, || {
            let deadline = self
                .config
                .observation_deadline
                .ok_or(WalletError::RecoveryGuarded)?;
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(WalletError::RecoveryGuarded)?;
            if remaining.is_zero()
                || remaining > Duration::from_secs(7200)
                || self.policy.paused
                || self.pending.is_some()
                || self.inflight.is_some()
                || self.owner_recovery.is_some()
                || self.staking_busy()
                || self.pending_request.is_some()
                || self.request_work.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(deadline)
        })?;
        contact_recovery_stage(Stage::RequestBinding, || {
            if !request.matches(operation)? {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        })?;
        // A late result is DATA, not permission to rebuild. Prefer the exact
        // retained candidate and re-run its current adoption checks; partial or
        // crossed records remain UNKNOWN and cannot consume a new proof grant.
        match contact_recovery_stage(Stage::RetainedResult, || {
            self.wallet
                .pndr_retained_contact_proof(operation, &request.owner_amendment)
        })? {
            ContactRetainedProof::Complete(result) => {
                self.contact.revalidate_current_policy(
                    &mut self.wallet,
                    &self.view,
                    operation.payment_quote()?,
                    now,
                )?;
                self.wallet.refresh_view(&mut self.view)?;
                self.wallet.pndr_commit_signed_until(
                    &mut self.view,
                    &self.config.crypto,
                    result,
                    deadline,
                )?;
                return Ok(());
            }
            ContactRetainedProof::Incomplete => return Err(WalletError::RecoveryGuarded),
            ContactRetainedProof::Absent => (),
        }
        // This method owns the already-open actor writer. Recheck current
        // original inputs and derive the exact selected head after policy
        // updates; no offline binding or second wallet open can substitute.
        let grant =
            self.wallet
                .pndr_prepare_contact_recovery(&mut self.view, operation, &request, now)?;
        contact_recovery_stage(Stage::BeforeConsumeDeadline, || {
            checked_proof_deadline(deadline, None, Instant::now())
        })?;
        let permit = contact_recovery_stage(Stage::Consume, || {
            self.wallet.store.pndr_consume_contact_recovery(grant)
        })?;
        contact_recovery_stage(Stage::PermitBinding, || {
            if !permit.is_contact_transfer() || !permit.matches(operation) {
                return Err(WalletError::RecoveryGuarded);
            }
            Ok(())
        })?;
        contact_recovery_stage(Stage::AfterConsumeRefresh, || {
            self.wallet.refresh_view(&mut self.view)
        })?;
        contact_recovery_stage(Stage::AfterConsumeDeadline, || {
            checked_proof_deadline(deadline, None, Instant::now())
        })?;
        self.contact_result_owner = Some(request.owner_amendment);
        self.owner_recovery = Some(permit);
        Ok(())
    }
    fn retain_selected_contact_result(
        &mut self,
        ticket: JobTicket,
        result: &PndrProofResult,
    ) -> Result<bool> {
        let Some((selected, retained, _)) = &self.contact_result_ticket else {
            return Ok(false);
        };
        if *selected != ticket
            || self.inflight != Some((ticket, Pool::Proof))
            || self.pending.as_ref().is_none_or(|pending| {
                pending.phase != Phase::ProofFlight || pending.operation.native_command != ticket.id
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet
            .pndr_retain_contact_proof_result(retained, result)?;
        Ok(true)
    }
    /// Only explicit fixture startup supplies this reviewed owner disposition.
    /// Consumption does not queue work; the same authenticated Continue is still
    /// required. Neither ordinary reopen nor a retained row reconstructs a permit.
    pub(crate) fn consume_owner_authorized_proof_recovery(
        &mut self,
        recovery: OwnerProofRecoveryRequest,
    ) -> Result<()> {
        let recovery = match recovery {
            claim @ (OwnerProofRecoveryRequest::SwapClaim(_)
            | OwnerProofRecoveryRequest::SwapClaimStartupReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnknownReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnit4Reissue { .. }) => {
                return self.consume_swap_claim_proof_recovery(claim);
            }
            other => other,
        };
        let remaining = self
            .config
            .observation_deadline
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .ok_or(WalletError::RecoveryGuarded)?;
        if remaining.is_zero()
            || remaining > Duration::from_secs(7200)
            || self.config.proof_timeout != Duration::from_secs(1800)
            || self.policy.paused
            || self.pending.is_some()
            || self.inflight.is_some()
            || self.owner_recovery.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        #[cfg(test)]
        let (consumed_grant, predecessor) = match &recovery {
            OwnerProofRecoveryRequest::SwapClaim(_)
            | OwnerProofRecoveryRequest::SwapClaimStartupReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnknownReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnit4Reissue { .. } => {
                return Err(WalletError::Request);
            }
            OwnerProofRecoveryRequest::Initial(grant) => {
                self.wallet
                    .store
                    .pndr_owner_recovery_check_rejected_bindings(grant)?;
                (grant.clone(), None)
            }
            OwnerProofRecoveryRequest::StartupReissue { predecessor, grant } => {
                self.wallet
                    .store
                    .pndr_owner_recovery_check_reissue_refusals(predecessor, grant)?;
                (grant.clone(), Some(predecessor.clone()))
            }
        };
        #[cfg(test)]
        eprintln!("PNDR_OWNER_RECOVERY phase=BEFORE_CONSUME_BINDING_REFUSALS status=PASS");
        let permit = match recovery {
            OwnerProofRecoveryRequest::SwapClaim(_)
            | OwnerProofRecoveryRequest::SwapClaimStartupReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnknownReissue { .. }
            | OwnerProofRecoveryRequest::SwapClaimUnit4Reissue { .. } => {
                return Err(WalletError::Request);
            }
            OwnerProofRecoveryRequest::Initial(grant) => {
                self.wallet.store.pndr_consume_owner_recovery(grant)?
            }
            OwnerProofRecoveryRequest::StartupReissue { predecessor, grant } => {
                self.wallet
                    .store
                    .pndr_reissue_owner_recovery(&predecessor, grant)?
            }
        };
        #[cfg(test)]
        if let Some(predecessor) = predecessor {
            self.wallet
                .store
                .pndr_owner_recovery_check_reissued(&predecessor, &consumed_grant)?;
            eprintln!("PNDR_OWNER_RECOVERY phase=AFTER_REISSUE_PREDECESSOR_RETAINED status=PASS");
        } else {
            self.wallet
                .store
                .pndr_owner_recovery_check_consumed(&consumed_grant)?;
        }
        #[cfg(test)]
        eprintln!("PNDR_OWNER_RECOVERY phase=AFTER_CONSUME_DUPLICATE_REFUSAL status=PASS");
        // Any failure after the selected consumption drops the only permit.
        self.wallet.refresh_view(&mut self.view)?;
        checked_proof_deadline(
            self.config
                .observation_deadline
                .ok_or(WalletError::RecoveryGuarded)?,
            None,
            Instant::now(),
        )?;
        self.owner_recovery = Some(permit);
        Ok(())
    }
    fn consume_swap_claim_proof_recovery(
        &mut self,
        recovery: OwnerProofRecoveryRequest,
    ) -> Result<()> {
        let grant = match &recovery {
            OwnerProofRecoveryRequest::SwapClaim(grant)
            | OwnerProofRecoveryRequest::SwapClaimStartupReissue { grant, .. }
            | OwnerProofRecoveryRequest::SwapClaimUnknownReissue { grant, .. }
            | OwnerProofRecoveryRequest::SwapClaimUnit4Reissue { grant, .. } => grant,
            _ => return Err(WalletError::RecoveryGuarded),
        };
        let remaining = self
            .config
            .observation_deadline
            .and_then(|end| end.checked_duration_since(Instant::now()))
            .ok_or(WalletError::RecoveryGuarded)?;
        if remaining.is_zero()
            || remaining > Duration::from_secs(7200)
            || self.config.proof_timeout != Duration::from_secs(1800)
            || self.policy.paused
            || self.pending.is_some()
            || self.inflight.is_some()
            || self.owner_recovery.is_some()
            || !self.view.network_descriptor().swaps_s08_local()
            || self
                .config
                .history_target
                .is_none_or(|target| self.view.height() < target)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let row = self.wallet.store.swap_claim_recovery_projection(
            grant.trade,
            grant.prior_completion_digest,
            &grant.completion,
        )?;
        self.check_monitor_completion(&row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let creation = self
            .wallet
            .store
            .pndr_send_request(&row.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet
            .pndr_check_saved_creation(&creation, self.services.trusted_now()?)?;
        self.check_original_recovery_reservation(&row)?;
        self.wallet
            .store
            .pndr_swap_claim_recovery_binding(row.policy.command, row.native_command)?;
        let capacity = self.services.preflight_full_workflow(
            &mut self.wallet,
            row.native_command,
            self.services.send_publication_bound(),
        )?;
        if !capacity.service_credit_authorization_verified {
            return Err(WalletError::RecoveryGuarded);
        }
        // Service auditing can be slow. Recheck the actual saved signatures,
        // policy floors and original native obligations before spending the
        // one-use capability; a stale preflight must leave it unconsumed.
        self.wallet
            .pndr_check_saved_creation(&creation, self.services.trusted_now()?)?;
        self.check_original_recovery_reservation(&row)?;
        self.check_monitor_completion(&row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        // Only this selected commit can mint the nonclone process-local permit.
        // Failed startup after consumption cannot reconstruct it on reopen.
        let permit = match recovery {
            OwnerProofRecoveryRequest::SwapClaimUnit4Reissue {
                predecessor,
                grant,
                query_report_sha256,
            } => self.wallet.store.pndr_reissue_swap_claim_unit4(
                &predecessor,
                grant,
                query_report_sha256,
            )?,
            OwnerProofRecoveryRequest::SwapClaimUnknownReissue {
                predecessor,
                grant,
                query_report_sha256,
            } => self.wallet.store.pndr_reissue_swap_claim_unknown(
                &predecessor,
                grant,
                query_report_sha256,
            )?,
            OwnerProofRecoveryRequest::SwapClaimStartupReissue { predecessor, grant } => self
                .wallet
                .store
                .pndr_reissue_swap_claim_recovery(&predecessor, grant)?,
            OwnerProofRecoveryRequest::SwapClaim(grant) => {
                self.wallet.store.pndr_consume_swap_claim_recovery(grant)?
            }
            _ => return Err(WalletError::RecoveryGuarded),
        };
        self.wallet.refresh_view(&mut self.view)?;
        self.check_monitor_completion(&row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.owner_recovery = Some(permit);
        Ok(())
    }
    fn persist_policy(&mut self) -> Result<()> {
        let bytes = serde_json::to_vec(&self.policy).map_err(|_| WalletError::Artifact)?;
        self.wallet
            .store
            .runtime_job_write(self.policy_id, &bytes, false)
    }
    fn ticket(&mut self, id: Id, pool: Pool) -> Result<JobTicket> {
        self.policy.generation = self
            .policy
            .generation
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        self.persist_policy()?;
        let ticket = JobTicket {
            scope: TicketScope::Durable,
            id,
            generation: self.policy.generation,
        };
        self.inflight = Some((ticket, pool));
        Ok(ticket)
    }
    fn response(
        &mut self,
        status: ResponseStatus,
        payload: Response,
        command: Option<String>,
    ) -> Result<RuntimeResponse> {
        if !payload.valid() {
            return Err(WalletError::Artifact);
        }
        let mut response = RuntimeResponse::new(status);
        response.command_id = command;
        response.contact_payment = Some(payload);
        Ok(response)
    }
    fn activity(&mut self, operation: &WorkflowOperation) -> Result<api::ActivityItem> {
        if self.pending.as_ref().is_some_and(|p| {
            p.phase == Phase::ProofFlight && p.operation.command != operation.command
        }) {
            return Err(WalletError::Busy);
        }
        let mut item = if self.recovered_observation {
            self.contact.retained_activity(
                &mut self.wallet, &mut self.view, &self.config.crypto, operation,
            )?
        } else {
            self.contact.activity(
                &mut self.wallet, &mut self.view, &self.config.crypto, operation,
            )?
        };
        if item.financial == api::FinancialState::RetiredUncollected
            && self
                .pending
                .as_ref()
                .is_some_and(|p| p.operation.command == operation.command)
        {
            self.pending = None;
        }
        if let Some(pending) = self
            .pending
            .as_ref()
            .filter(|pending| pending.operation.command == operation.command)
        {
            project_remote_error(&mut item, pending.remote_started, pending.error);
        }
        Ok(item)
    }
    fn passive_original(
        &mut self,
        command_id: &str,
        original_request_sha256_hex: &str,
        observed_at: u64,
    ) -> Result<api::PassiveOriginalObservation> {
        if self.authority.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self.contact.retained_original(&mut self.wallet, &self.view, command_id)?;
        if operation.fee_original_hash()? != original_request_sha256_hex
            || (self.recovered_observation
                && !recovered_payment_supported(&operation)
                && !recovered_fee_observation_supported(&operation))
        {
            return Err(WalletError::UnknownOperation);
        }
        if self.pending.as_ref().is_some_and(|pending| {
            pending.phase == Phase::ProofFlight && pending.operation.command != operation.command
        }) {
            return Err(WalletError::Busy);
        }
        let mut observation =
            passive_original_at_cut(&mut self.wallet, &mut self.view, &operation, observed_at)?;
        if let Some(pending) = self
            .pending
            .as_ref()
            .filter(|p| p.operation.command == operation.command)
        {
            project_remote_error(&mut observation.activity, pending.remote_started, pending.error);
        }
        Ok(observation)
    }
    fn incoming_activity_facts(&mut self, tx_id_hex: &str) -> Result<api::IncomingActivityFacts> {
        let service_valid_until = self.services.config.required_until;
        let current_service = !self.frozen()
            && !self.policy.paused
            && incoming_activity_allows_availability(
                self.config.receive_only,
                self.config.s18_peer_intake,
            )
            && !self.recovered_observation
            && self.authority.is_some()
            && self.config.observation_deadline.is_some_and(|end| Instant::now() < end)
            && self.services.trusted_now().is_ok_and(|now| now < service_valid_until);
        self.wallet.pndr_incoming_activity(
            &mut self.view,
            full_id(tx_id_hex)?,
            current_service.then_some(service_valid_until),
        )
    }

    fn incoming_activity(&mut self, nf: Id) -> Result<Option<api::ActivityItem>> {
        let timed = self
            .config
            .staking_genesis
            .ledger()
            .descriptor()
            .dpos_b04_local();
        let started = timed.then(Instant::now);
        if started.is_some() {
            eprintln!("PNDR_OWNER_ACTIVITY stage=INCOMING phase=BEGIN");
        }
        let result = (|| {
            let note = self.wallet.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
            if note.internal {
                return Ok(None);
            }
            let opening = note.opening()?;
            let association = self
                .wallet
                .store
                .pndr_association(&nf)?
                .ok_or(WalletError::Note)?;
            if association.tid != note.origin
                || association.nullifier != nf
                || association.commitment != note.commitment
                || association.output_index != note.output_index
                || note.position != association.position
                || association.network != self.contact.context.network
                || association.genesis != self.contact.context.genesis
                || association.profile != self.contact.context.profile
            {
                return Err(WalletError::Note);
            }
            let spent = self
                .view
                .spend(&nf)
                .map_err(|_| WalletError::History)?
                .is_some();
            let reserved = self.wallet.store.lock_data(&nf)?.is_some();
            let financial = if spent {
                api::FinancialState::ReceivedSpent
            } else if reserved {
                api::FinancialState::OwnedReserved
            } else {
                let eligibility_started = timed.then(Instant::now);
                if eligibility_started.is_some() {
                    eprintln!("PNDR_OWNER_ACTIVITY stage=ELIGIBILITY phase=BEGIN");
                }
                let eligibility = self.wallet.pndr_nam_eligible_data(&mut self.view, nf);
                if let Some(started) = eligibility_started {
                    eprintln!(
                        "PNDR_OWNER_ACTIVITY stage=ELIGIBILITY phase=COMPLETE elapsed_ms={} outcome={}",
                        started.elapsed().as_millis(),
                        if eligibility.is_ok() { "OK" } else { "ERR" }
                    );
                }
                match eligibility {
                    Ok(_) => api::FinancialState::Available,
                    Err(WalletError::NotSynchronized | WalletError::RecoveryGuarded) => {
                        api::FinancialState::OwnedAwaitingEligibility
                    }
                    Err(error) => return Err(error),
                }
            };
            let initial = api::InitialProtection::NotEstablished;
            let item = api::ActivityItem {
                original_request_sha256_hex: None,
                activity_id: format!("incoming:{}", hex::encode(nf)),
                direction: api::ActivityDirection::Incoming,
                supply: None,
                contribution: None,
                reserve_only: false,
                command_id: None,
                sender_identity: api::SenderIdentity::Unverified,
                transaction_id_hex: Some(hex::encode(note.origin)),
                legs: vec![api::PaymentLeg {
                    root_hex: hex::encode(self.contact.own_root),
                    asset_hex: hex::encode(opening.asset),
                    amount: opening.amount,
                }],
                fee: None,
                // The selected final NAM payload contains no request reference.
                // Equal value/asset never manufactures a paid-request association.
                request_id: None,
                financial,
                delivery: api::DeliveryState::Retrieved,
                protection: api::ProtectionState::NotEstablished,
                initial_protection: initial,
                display: api::project_display(financial, initial),
                freshness: if financial == api::FinancialState::OwnedAwaitingEligibility {
                    api::Freshness::Guarded
                } else {
                    api::Freshness::Current
                },
                verified_height: self.view.height(),
            };
            if !item.valid() {
                return Err(WalletError::Artifact);
            }
            Ok(Some(item))
        })();
        if let Some(started) = started {
            eprintln!(
                "PNDR_OWNER_ACTIVITY stage=INCOMING phase=COMPLETE elapsed_ms={} outcome={}",
                started.elapsed().as_millis(),
                if result.is_ok() { "OK" } else { "ERR" }
            );
        }
        result
    }
    /// Outgoing command IDs and canonical imported nullifiers occupy distinct
    /// cursor domains. Each call examines at most `limit` indexed rows, so a
    /// page of internal change notes may be empty with a continuation.
    fn activity_page(&mut self, after: Option<&str>, limit: u16) -> Result<Response> {
        if self.recovered_observation {
            if limit == 0 || limit > api::MAX_ACTIVITY {
                return Err(WalletError::Limit);
            }
            // One complete audit owns this fresh locked display request. Each
            // admitted row is an ordinary Payment, whose activity reader only
            // authenticates inclusion and projects retained facts.
            recovered_observation_checkpoint(
                &mut self.wallet.store,
                &mut self.view,
                self.contact.own_root,
            )?;
            let census = self.wallet.store.recovered_operation_inventory()?;
            let lower = after
                .map(|value| match api::activity_cursor(value) {
                    Some(api::ActivityCursor::Outgoing(id)) => Ok(id),
                    _ => Err(WalletError::Request),
                })
                .transpose()?;
            let mut items = Vec::new();
            let mut next_after = None;
            for operation in census
                .operations
                .into_iter()
                .filter(|op| lower.is_none_or(|id| op.command > id))
            {
                if items.len() >= usize::from(limit) {
                    next_after = items
                        .last()
                        .map(|item: &api::ActivityItem| item.activity_id.clone());
                    break;
                }
                items.push(self.contact.activity(
                    &mut self.wallet,
                    &mut self.view,
                    &self.config.crypto,
                    &operation,
                )?);
            }
            // Current authority remains a separate publication boundary; no
            // cached display or completed page supplies later dispatch consent.
            self.wallet
                .store
                .check_joint_selection(self.view.selection_hash())?;
            return Ok(Response::Activity { items, next_after });
        }
        if limit == 0 || limit > api::MAX_ACTIVITY {
            return Err(WalletError::Limit);
        }
        if self
            .pending
            .as_ref()
            .is_some_and(|p| p.phase == Phase::ProofFlight)
        {
            return Err(WalletError::Busy);
        }
        let cursor = after
            .map(|value| api::activity_cursor(value).ok_or(WalletError::Request))
            .transpose()?;
        let mut items = Vec::new();
        let incoming_after = match cursor {
            Some(api::ActivityCursor::Incoming(nf)) => Some(nf),
            cursor => {
                let after = match cursor {
                    Some(api::ActivityCursor::Outgoing(id)) => Some(id),
                    _ => None,
                };
                let operations = self.wallet.store.pndr_workflow_operations(after, limit)?;
                for operation in operations {
                    items.push(self.activity(&operation)?);
                }
                if items.len() == usize::from(limit) {
                    let next_after = items.last().map(|item| item.activity_id.clone());
                    return Ok(Response::Activity { items, next_after });
                }
                None
            }
        };
        let remaining = limit - u16::try_from(items.len()).map_err(|_| WalletError::Limit)?;
        let nullifiers = self
            .wallet
            .store
            .pndr_imported_nullifiers(incoming_after, remaining)?;
        let next_after = if nullifiers.len() == usize::from(remaining) {
            nullifiers
                .last()
                .map(|nf| format!("incoming:{}", hex::encode(nf)))
        } else {
            None
        };
        for nf in nullifiers {
            if let Some(item) = self.incoming_activity(nf)? {
                items.push(item);
            }
        }
        Ok(Response::Activity { items, next_after })
    }
    fn staking_busy(&self) -> bool {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            self.staking_proof.is_some()
                || self.staking_inflight.is_some()
                || self.staking_submit.is_some()
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            false
        }
    }
    fn frozen(&self) -> bool {
        self.pending.is_some()
            || self.staking_busy()
            || self.pending_request.is_some() && !self.request_deferred
            || self.inflight.is_some()
    }
    fn discovery_allowed(&self) -> bool {
        self.pending
            .as_ref()
            .is_none_or(|pending| pending.phase == Phase::Deferred)
    }

    pub(super) fn owner_history_deadline(&self) -> Result<Instant> {
        owner_history_deadline_at(
            self.config.observation_deadline,
            self.bounded_resident_history_turn(),
            Instant::now(),
        )
    }
    fn bounded_resident_history_turn(&self) -> bool {
        self.config.managed_gui_swap || self.config.recovered_s25_payment
    }
    fn queue_discovery(&mut self) {
        if self.discovery_counts.is_none() {
            self.discovery_counts = Some((0, 0));
            self.discover_requested = true;
            // A receiving-only snapshot collects native payments, not request
            // creation/delivery work. Do not leave an unserviceable request
            // lane keeping the paired discovery completion pending.
            self.request_discover_requested = !self.config.receive_only
                && self
                    .config
                    .requests
                    .as_ref()
                    .is_some_and(|requests| requests.config.mailbox.is_some());
        }
        // Explicit repeated discovery may retry the same retained nonfinancial
        // stage. Worker failures alone never select an automatic retry.
        self.request_discover_deferred = false;
        self.payment_discover_deferred = false;
    }
    fn finish_discovery(&mut self) {
        if !self.discover_requested && !self.request_discover_requested && self.inflight.is_none() {
            if let Some(counts) = self.discovery_counts.take() {
                self.last_discovery = Some(counts);
            }
        }
    }
    fn defer_request_work(&mut self, work: Option<RequestWork>) {
        match work {
            Some(RequestWork::Outgoing(_)) => self.request_deferred = true,
            Some(RequestWork::Discovery) => {
                self.request_discover_requested = true;
                self.request_discover_deferred = true;
            }
            None => (),
        }
    }
    fn reviewed_contribution_profile(&self) -> bool {
        let descriptor = self.view.network_descriptor();
        descriptor.dpos_s06_local()
            && descriptor.local_pndr_authorization().is_some_and(|permit| {
                permit.manifest()["pndr_binding"]["schema_version"]
                    == cec_core::pndr_dpos_s06_binding::FINANCIAL_BINDING_SCHEMA
            })
    }

    fn checked_contribution_terms(
        &mut self,
        request: &api::ContributionRequest,
        now: u64,
    ) -> Result<(crate::pndr_fee_projection::ContributionTerms, bool)> {
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = (request, now);
            Err(WalletError::Network)
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            if self.frozen() || self.policy.paused || self.config.receive_only
                || self.owner_recovery.is_some() || self.request_work.is_some()
                || self.pending_request.is_some() {
                return Err(WalletError::Busy);
            }
            if !self.reviewed_contribution_profile()
                || request.admission != crate::WalletAdmissionPolicy::NoExpiration {
                return Err(WalletError::Network);
            }
            let ReleaseTarget::Local { selection, timeout, .. } = &self.config.release else {
                return Err(WalletError::Network);
            };
            if !selection.matches_genesis(&self.config.staking_genesis) {
                return Err(WalletError::Network);
            }
            self.wallet.pndr_context(&mut self.view)?;
            let target = request.target()?;
            let target_id = target.identity().map_err(|_| WalletError::Request)?;
            let target_id_hex = hex::encode(target_id);
            let observed = selection.read_fee_group(target_id_hex.clone(), *timeout)
                .map_err(|_| WalletError::NotSynchronized)?;
            let encoded = observed["group_b64"].as_str().ok_or(WalletError::Artifact)?;
            let raw = cec_api::decode(encoded, cec_core::conditional::MAX_GROUP_BYTES)
                .map_err(|_| WalletError::Artifact)?;
            let group = cec_core::conditional::FeeGroup::decode(&raw).map_err(|_| WalletError::Artifact)?;
            if observed["target_id_hex"] != target_id_hex || observed["tx_id_hex"] != target_id_hex
                || cec_api::encode(&raw) != encoded
                || group.target != target.encode().map_err(|_| WalletError::Request)?
                || group.reserve != request.reserve()?
                || !group.additions.is_empty() {
                // The selected route qualifies the first visible addition.
                // Existing additions require full prospective resource and
                // conflict accounting across all their exact candidate inputs.
                return Err(WalletError::RecoveryGuarded);
            }
            let (checked_target, target_usage) = self.view.current_fee_group_resources(&raw, request.fee)
                .map_err(|_| WalletError::History)?;
            if checked_target != target_id {
                return Err(WalletError::Artifact);
            }
            let staking = self.view.staking().map_err(|_| WalletError::History)?;
            let descriptor = self.view.network_descriptor();
            let next_height = self.view.height().checked_add(1).ok_or(WalletError::Arithmetic)?;
            let current = cec_ledger::cec_roster(descriptor, staking.as_ref(), next_height)
                .map_err(|_| WalletError::History)?;
            let reserve_authority = cec_core::certificate::Certificate::authority_tag_from_bytes(&group.reserve)
                .map_err(|_| WalletError::History)?
                .ok_or(WalletError::History)?;
            let reserve_roster = cec_ledger::cec_roster(descriptor, staking.as_ref(), reserve_authority.effective_height)
                .map_err(|_| WalletError::History)?;
            if current.authority_tag().is_none()
                || reserve_roster.authority_tag() != Some(reserve_authority)
                || !current.keys().eq(reserve_roster.keys())
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let usage = cec_ledger::fee_market::conservative_contribution_resources(descriptor, &target, &group.reserve, request.fee)
                .map_err(|_| WalletError::Limit)?;
            let policy = descriptor.resource_policy();
            let target_work = policy.work(target_usage).map_err(|_| WalletError::Limit)?;
            let group_work = policy.work(usage).map_err(|_| WalletError::Limit)?;
            let fee_sum = target.body.fee.checked_add(request.fee).ok_or(WalletError::Arithmetic)?;
            // Restrict proactive advice to the owner's still-guarded
            // operation, while an explicit manual check may use public evidence.
            let mut own_locked = self.wallet.store.pndr_exact_reserve_original(
                &target_id, &group.target, &request.reserve_b64,
            )?;
            for input in &target.body.nullifiers {
                own_locked &= self.wallet.store.lock_data(&input.bytes())?
                    .is_some_and(|lock| lock.original == target_id);
            }
            let useful = own_locked && group.publish.is_none()
                && cec_nam::fee_selection::compare_rates(
                    u128::from(fee_sum), group_work, u128::from(target.body.fee), target_work,
                ).map_err(|_| WalletError::Limit)? == std::cmp::Ordering::Greater;
            let now = self.services.trusted_now()?.max(now);
            let terms = self.contact.contribution_terms_for_target(
                &mut self.wallet, &mut self.view, request, checked_target, now,
            )?;
            Ok((terms, useful))
        }
    }

    fn check_payment_lane(&self, id: [u8; 16]) -> Result<()> {
        if self
            .owner_recovery
            .as_ref()
            .is_some_and(|permit| permit.owner_command() != id)
            || self.pending_request.is_some() && !self.request_deferred
            || self.request_work.is_some()
            || self.inflight.is_some()
                && self
                    .pending
                    .as_ref()
                    .is_none_or(|pending| pending.phase == Phase::Deferred)
            || self
                .pending
                .as_ref()
                .is_some_and(|pending| pending.operation.command != id)
        {
            return Err(WalletError::Busy);
        }
        Ok(())
    }

    fn check_reviewed_change_quote(&self, quote: &api::Quote) -> Result<()> {
        if quote.reviewed_changes.is_some() && !self.services.reviewed_change() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }

    fn check_s02_contribution_authority(&mut self) -> Result<()> {
        if !self.contribution_custody || self.authority.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet.store.check_contribution_writer(&self.view)
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    fn observe_s02_contribution(
        &mut self,
        operation: &WorkflowOperation,
    ) -> Result<api::FeeReleaseEvidence> {
        self.check_s02_contribution_authority()?;
        let contribution = operation.contribution().ok_or(WalletError::Request)?;
        self.wallet.store.pndr_require_budgeted_original(operation)?;
        let command = operation.native_command;
        let outbox = self
            .wallet
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::NotSynchronized)?;
        let ReleaseTarget::Local {
            selection,
            maximum,
            timeout,
        } = &self.config.release
        else {
            return Err(WalletError::RecoveryGuarded);
        };
        self.wallet
            .store
            .require_private_transport_pin(selection.durable_pin())?;
        let chain = self.chain_dispatch()?.ok_or(WalletError::RecoveryGuarded)?;
        let transaction_id_hex = hex::encode(outbox.tx);
        let reply = selection
            .read_fee_contribution(&transaction_id_hex, *maximum, *timeout, || {
                chain
                    .check_selected_view(&self.view)
                    .map_err(|_| cec_api::Code::RecoveryGuarded)
            })
            .map_err(|_| WalletError::Io)?;
        if !reply.ok {
            return Err(WalletError::NotSynchronized);
        }
        let data = reply.data.as_ref().ok_or(WalletError::Receipt)?;
        let target_id = contribution.request.target_id_hex()?;
        if data.get("tx_id_hex").and_then(serde_json::Value::as_str) != Some(&transaction_id_hex)
            || data.get("target_id_hex").and_then(serde_json::Value::as_str) != Some(&target_id)
        {
            return Err(WalletError::Receipt);
        }
        let group = data
            .get("group_b64")
            .and_then(serde_json::Value::as_str)
            .ok_or(WalletError::Receipt)?;
        let raw = cec_api::decode(group, cec_core::conditional::MAX_GROUP_BYTES)
            .map_err(|_| WalletError::Receipt)?;
        let evidence = api::FeeReleaseEvidence {
            transaction_id_hex,
            reserve_b64: None,
            group_b64: Some(group.into()),
        };
        self.wallet
            .store
            .pndr_check_fee_release_evidence(&command, &evidence)?;
        self.wallet
            .pndr_verify_contribution_evidence(&mut self.view, &raw)?;
        chain.check_selected_view(&self.view)?;
        #[cfg(test)]
        eprintln!("S02_CONTRIBUTION_EVIDENCE stage=verified_lookup floor={}", self.view.height());
        Ok(evidence)
    }

    fn queue_accepted_operation(
        &mut self,
        operation: &WorkflowOperation,
    ) -> Result<ResponseStatus> {
        if operation.contribution().is_some() {
            // Confirmation can just have committed a private workflow head.
            // Rebind the existing authenticated view before reconciliation
            // checks that exact selection, on admission and continuation alike.
            self.wallet.refresh_view(&mut self.view)?;
            if self.view.network_descriptor().dpos_s02_candidate() {
                self.check_s02_contribution_authority()?;
            }
            self.wallet
                .pndr_reconcile_contribution(&mut self.view, operation.native_command)?;
            if self
                .wallet
                .store
                .conditional_retirement(operation.native_command)?
                .is_some()
            {
                if self
                    .pending
                    .as_ref()
                    .is_some_and(|p| p.operation.command == operation.command)
                {
                    self.pending = None;
                }
                return Ok(ResponseStatus::Observed);
            }
        }
        let outbox = self.wallet.store.pndr_outbox(&operation.native_command)?;
        let has_outbox = outbox.is_some();
        let proof_dispatched = self
            .wallet
            .pndr_owner_proof_dispatched(operation.native_command)?;
        if let Some(outbox) = &outbox {
            if operation.reserve_only()
                && self.services.is_w16_w20_s06_history()
                && self.wallet.store.pndr_workflow_initial_protection(&operation.native_command)?
            {
                // A duplicate financial request may observe known evidence.
                // It cannot reroute an ambiguously released protected original
                // into another native collector. Explicit Continue owns the
                // query-first, read-only rejoin for that original.
                if self.wallet.store.pndr_fee_release_evidence(&operation.native_command)?.is_some() {
                    if self.pending.as_ref().is_some_and(|pending| pending.operation.command == operation.command) {
                        self.pending = None;
                    }
                    return Ok(ResponseStatus::Observed);
                }
                return Err(WalletError::RecoveryGuarded);
            }
            if self
                .view
                .applied(&outbox.tx)
                .map_err(|_| WalletError::History)?
                .is_some()
            {
                return Ok(ResponseStatus::Observed);
            }
            if self
                .wallet
                .store
                .state_data(&outbox.tx)?
                .ok_or(WalletError::Artifact)?
                .state
                != crate::wallet_store::CurrentState::Pending
            {
                return Err(WalletError::TerminalOperation);
            }
        }
        if proof_dispatched
            && !has_outbox
            && self
                .owner_recovery
                .as_ref()
                .is_none_or(|permit| !permit.matches(operation))
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(pending) = &mut self.pending {
            if pending.phase == Phase::Deferred {
                if has_outbox {
                    pending.phase = Phase::RetainedReady;
                    pending.remote_started = true;
                } else if pending.intent.is_some() {
                    pending.phase = Phase::ProofReady;
                } else {
                    pending.phase = Phase::Begin;
                }
                pending.error = None;
                pending.reported_confirm_blocks = 0;
            }
        } else if has_outbox {
            // Reconcile only the exact retained candidate and its protection
            // stage. Preparation cannot create another proof or candidate.
            self.pending = Some(Pending {
                operation: operation.clone(),
                phase: Phase::RetainedReady,
                intent: None,
                error: None,
                remote_started: true,
                native: None,
                protection: None,
                initial_observed: false,
                reported_confirm_blocks: 0,
            });
        } else {
            self.pending = Some(Pending {
                operation: operation.clone(),
                phase: Phase::Begin,
                intent: None,
                error: None,
                remote_started: false,
                native: None,
                protection: None,
                initial_observed: false,
                reported_confirm_blocks: 0,
            });
        }
        Ok(ResponseStatus::Accepted)
    }

    fn note_confirm_work_block(&mut self, reason: ConfirmWorkBlock) {
        let Some(pending) = self.pending.as_mut().filter(|pending| {
            pending.phase == Phase::Begin
                && pending.operation.payment_quote().is_ok()
                && !pending.operation.reserve_only()
        }) else {
            return;
        };
        let flag = 1 << reason as u8;
        if pending.reported_confirm_blocks & flag == 0 {
            pending.reported_confirm_blocks |= flag;
            eprintln!("PNDR_CONFIRM stage=select_work status=WAIT class={reason:?}");
        }
    }
    /// Historical owner reads share one guarded resolver with no financial jobs.
    fn selected_disclosure(
        &mut self,
        selector: &DisclosureSelector,
    ) -> Result<(DisclosurePreview, zeroize::Zeroizing<Vec<u8>>)> {
        disclosure_selection::select(
            &mut self.wallet,
            &mut self.view,
            selector,
            self.contact.own_root,
        )
    }
    fn prepare_control(&mut self, request: ControlRequest) -> Result<ControlPlan> {
        let (r, _) = self
            .view
            .selected_native_anchor()
            .map_err(|_| WalletError::History)?;
        self.prepare_control_at(request, r.checked_sub(1).ok_or(WalletError::History)?, true)
    }
    fn prepare_control_at(
        &mut self,
        request: ControlRequest,
        cut_height: u64,
        require_owner: bool,
    ) -> Result<ControlPlan> {
        let (selection, bytes) = self.selected_disclosure(&request.selector)?;
        selection
            .origin
            .require_transfer()
            .map_err(|_| WalletError::Request)?;
        let record = cec_disclosure::SelectedOutputDisclosureV1::decode(&bytes)
            .map_err(|_| WalletError::Note)?;
        // Role labels and knowledge of a recipient opening grant no control.
        if require_owner {
            let secret = zeroize::Zeroizing::new(self.wallet.nam_secret()?);
            if secret.is_zero()
                || cec_nam::note::owner(secret.field()).map_err(|_| WalletError::Note)?
                    != record.opening.owner.field()
            {
                return Err(WalletError::Note);
            }
        }
        let context = self.view.context();
        let expected = self.services.genesis();
        if expected.ledger().context() != context
            || expected.ledger().genesis_hash() != self.view.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        let engine_genesis_sha256 = expected.engine_sha256();
        let anchor_height = cut_height.checked_add(1).ok_or(WalletError::Arithmetic)?;
        let anchor_block_hash = self
            .view
            .native_block_hash_at(anchor_height)
            .map_err(|_| WalletError::History)?;
        let (committed_height, transaction_index) = self
            .view
            .applied(&record.transaction)
            .map_err(|_| WalletError::History)?
            .ok_or(WalletError::History)?;
        if committed_height == 0 || committed_height > cut_height {
            return Err(WalletError::NotSynchronized);
        }
        let location = self
            .wallet
            .store
            .payment_position(&record.transaction)?
            .ok_or(WalletError::History)?;
        let position = location
            .first_position
            .checked_add(u64::from(record.output_index))
            .ok_or(WalletError::Arithmetic)?;
        let cut_state_hash = self
            .view
            .state_hash_at(cut_height)
            .map_err(|_| WalletError::History)?;
        let binding = cec_disclosure::control::ControlBinding {
            context,
            engine_genesis_sha256,
            committed_height,
            transaction_index,
            position,
            cut_height,
            cut_state_hash,
            anchor_height,
            anchor_block_hash,
        };
        ControlPlan::new(request, selection, record, binding)
    }
    /// Revalidate the selected note and immutable authenticated prefix, allowing
    /// unrelated later blocks without silently selecting a new requested cut.
    fn recheck_control(
        &mut self,
        plan: &ControlPlan,
    ) -> Result<zeroize::Zeroizing<cec_nam::note::FieldBytes>> {
        self.recheck_control_record(plan)?;
        plan.authorize(self.wallet.nam_secret()?)
    }
    fn recheck_control_record(&mut self, plan: &ControlPlan) -> Result<()> {
        let (selection, bytes) = self.selected_disclosure(&plan.request.selector)?;
        let location = self
            .wallet
            .store
            .payment_position(&plan.record.transaction)?
            .ok_or(WalletError::History)?;
        let position = location
            .first_position
            .checked_add(u64::from(plan.record.output_index))
            .ok_or(WalletError::Arithmetic)?;
        crate::pndr_snapshot::check_frozen_row(
            plan,
            crate::pndr_snapshot::SnapshotObservation {
                record: bytes,
                selection_digest: selection.preview_digest,
                applied: self
                    .view
                    .applied(&plan.record.transaction)
                    .map_err(|_| WalletError::History)?,
                position,
                context: self.view.context(),
                engine_genesis_sha256: self.services.genesis().engine_sha256(),
                cut_state_hash: self
                    .view
                    .state_hash_at(plan.binding.cut_height)
                    .map_err(|_| WalletError::History)?,
                anchor_block_hash: self
                    .view
                    .native_block_hash_at(plan.binding.anchor_height)
                    .map_err(|_| WalletError::History)?,
            },
        )?;
        Ok(())
    }
    fn prepare_snapshot(&mut self, request: SnapshotRequest) -> Result<SnapshotPlan> {
        if !request.valid() {
            return Err(WalletError::Request);
        }
        let mut rows = Vec::with_capacity(request.selectors.len());
        for selector in &request.selectors {
            rows.push(self.prepare_control_at(
                ControlRequest {
                    selector: selector.clone(),
                    mode: request.mode.control(),
                    challenge: request.challenge.unwrap_or([0; 32]),
                },
                request.cut_height,
                request.mode != SnapshotMode::ReceiptOnly,
            )?);
        }
        SnapshotPlan::new(request, rows)
    }
    fn recheck_snapshot(
        &mut self,
        plan: &SnapshotPlan,
    ) -> Result<Vec<zeroize::Zeroizing<cec_nam::note::FieldBytes>>> {
        let mut secrets = Vec::new();
        for row in &plan.rows {
            self.recheck_control_record(row)?;
            if plan.request.mode != SnapshotMode::ReceiptOnly {
                secrets.push(row.authorize(self.wallet.nam_secret()?)?);
            }
        }
        Ok(secrets)
    }
    fn queue_recovered_tail(&mut self) -> Result<()> {
        let now = Instant::now();
        let end = now
            .checked_add(Duration::from_secs(120))
            .ok_or(WalletError::Limit)?;
        let end = self
            .config
            .observation_deadline
            .map_or(end, |parent| parent.min(end));
        if end <= now {
            return Err(WalletError::History);
        }
        self.recovered_tail = Some((now, end));
        self.queue_discovery();
        self.request_discover_requested = false;
        Ok(())
    }
    fn recovered_review(
        &mut self,
        command_id: &str,
    ) -> Result<crate::native_session_operation_review::RecoveredOperationEvidence> {
        use crate::native_session_operation_review::{
            RecoveredOperationEffect as Effect, RecoveredOperationEvidence,
            RecoveredOperationSelection, original_request_sha256,
        };
        if !self.recovered_observation {
            return Err(WalletError::RecoveryGuarded);
        }
        let checkpoint = recovered_observation_checkpoint(
            &mut self.wallet.store,
            &mut self.view,
            self.contact.own_root,
        )?;
        let census = self.wallet.store.recovered_operation_inventory()?;
        let command = local(command_id)?;
        let operation = census
            .operations
            .iter()
            .find(|op| op.command == command)
            .ok_or(WalletError::UnknownOperation)?;
        let fee_observation_only = recovered_fee_observation_supported(operation);
        if !recovered_payment_supported(operation) && !fee_observation_only {
            return Err(WalletError::RecoveryGuarded);
        }
        let original = operation.fee_original()?;
        let observation = self.contact.retained_activity(
            &mut self.wallet,
            &mut self.view,
            &self.config.crypto,
            operation,
        )?;
        if observation.financial == api::FinancialState::VerifiedFinal
            && observation.initial_protection != api::InitialProtection::Established
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let next_effect = if fee_observation_only {
            if matches!(observation.financial,
                api::FinancialState::VerifiedFinal | api::FinancialState::RetiredUncollected)
            {
                Effect::Terminal
            } else {
                Effect::ObserveOriginal
            }
        } else if recovered_operation_terminal(&mut self.wallet.store, &mut self.view, operation)? {
            Effect::Terminal
        } else if self.wallet.store.pndr_outbox(&operation.native_command)?.is_some() {
            if observation.financial == api::FinancialState::VerifiedFinal {
                Effect::FinishOriginal
            } else {
                Effect::SubmitCandidate
            }
        } else if self.wallet.pndr_owner_proof_dispatched(operation.native_command)? {
            // Lost proof ownership is not authority to recreate a proof.
            return Err(WalletError::RecoveryGuarded);
        } else {
            Effect::FirstProof
        };
        let mut pending_siblings = 0u32;
        for sibling in &census.operations {
            if sibling.command != command
                && !recovered_operation_terminal(&mut self.wallet.store, &mut self.view, sibling)?
            {
                pending_siblings = pending_siblings.checked_add(1).ok_or(WalletError::Limit)?;
            }
        }
        let request_sha256 = original_request_sha256(&original)?;
        let mut h = Sha256::new();
        h.update(b"CEC-RECOVERED-OPERATION-REVIEW-v1\0");
        h.update(checkpoint);
        h.update(request_sha256);
        h.update(pending_siblings.to_le_bytes());
        h.update(serde_json::to_vec(&original).map_err(|_| WalletError::Artifact)?);
        h.update(serde_json::to_vec(&observation).map_err(|_| WalletError::Artifact)?);
        h.update(serde_json::to_vec(&next_effect).map_err(|_| WalletError::Artifact)?);
        let fee_context = fee_observation_only.then(|| {
            let quote = operation.delivery();
            crate::native_session_operation_review::RecoveredFeeContext {
                network: quote.network_hex.clone(),
                configuration: quote.config_hex.clone(),
                profile: quote.profile_hex.clone(),
                genesis: quote.genesis_hex.clone(),
            }
        });
        let evidence = RecoveredOperationEvidence {
            selection: RecoveredOperationSelection {
                command_id: command_id.into(),
                evidence: h.finalize().into(),
                request_sha256,
            },
            original,
            fee_context,
            observation,
            next_effect,
            pending_siblings,
            paused: self.policy.paused,
        };
        if !evidence.valid() {
            return Err(WalletError::Artifact);
        }
        Ok(evidence)
    }
    fn recovered_observation_command(&mut self, command: &TypedRuntimeCommand) -> Result<bool> {
        use TypedRuntimeCommand as T;
        Ok(match command {
            T::Stop
            | T::Status
            | T::RecoveredOperationReview { .. }
            | T::RecoveredOperationContinue { .. } => true,
            T::CommandStatus { command_id }
            | T::ContactPayment {
                operation: Command::Query { command_id } | Command::FeeFacts { command_id },
            } => self
                .wallet
                .store
                .pndr_workflow_operation(&local(command_id)?)?
                .is_some_and(|op| {
                    recovered_payment_supported(&op) || recovered_fee_observation_supported(&op)
                }),
            T::ContactPayment {
                operation: Command::Activity { .. } | Command::ObserveOriginal { .. } | Command::IncomingActivity { .. },
            } => true,
            T::Sync => false,
            T::ReceivedSpendability { tx_id_hex } => {
                if let Some(command) = self.recovered_original {
                    let op = self
                        .wallet
                        .store
                        .pndr_workflow_operation(&command)?
                        .ok_or(WalletError::Artifact)?;
                    recovered_payment_supported(&op)
                        && self
                            .wallet
                            .store
                            .pndr_outbox(&op.native_command)?
                            .is_some_and(|outbox| hex::encode(outbox.tx) == *tx_id_hex)
                } else {
                    false
                }
            }
            _ => false,
        })
    }
    fn commands(
        &mut self,
        command: TypedRuntimeCommand,
        installed_admission: Option<&ChainDispatch>,
    ) -> Result<RuntimeResponse> {
        if !matches!(
            &command,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Query { .. }
                    | Command::Continue { .. }
                    | Command::RepeatRecipient { .. }
                    | Command::ObserveOriginal { .. }
                    | Command::IncomingActivity { .. }
                    | Command::PassiveActivity { .. }
            } | TypedRuntimeCommand::CommandStatus { .. }
                | TypedRuntimeCommand::Assets { .. }
                | TypedRuntimeCommand::OrdinaryBalances
                | TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::ReviewNativeAction { .. },
                }
        ) {
            self.queried_contact = None;
        }
        if matches!(
            &command,
            TypedRuntimeCommand::SnapshotPreview { .. }
                | TypedRuntimeCommand::SnapshotStart { .. }
                | TypedRuntimeCommand::SnapshotCollect { .. }
                | TypedRuntimeCommand::SnapshotCancel { .. }
        ) {
            let mut jobs = std::mem::take(&mut self.snapshot_jobs);
            let response = jobs.execute(command, self);
            self.snapshot_jobs = jobs;
            return response;
        }
        match command {
            TypedRuntimeCommand::RecoveredOperationReview { command_id } => {
                let evidence = self.recovered_review(&command_id)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = Some(command_id);
                response.recovered_operation = Some(evidence);
                Ok(response)
            }
            TypedRuntimeCommand::RecoveredOperationContinue { selection } => {
                if self.authority.is_none() || !self.recovered_observation || !selection.valid() {
                    return Err(WalletError::RecoveryGuarded);
                }
                let evidence = self.recovered_review(&selection.command_id)?;
                if !matches!(&evidence.original, Command::Confirm { .. }) {
                    return Err(WalletError::RecoveryGuarded);
                }
                // A newer authenticated terminal outcome is a read, not a replay.
                if evidence.next_effect
                    == crate::native_session_operation_review::RecoveredOperationEffect::Terminal
                {
                    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                    response.command_id = Some(selection.command_id);
                    response.contact_payment = Some(Response::Operation {
                        operation: evidence.observation,
                    });
                    return Ok(response);
                }
                if self.policy.paused
                    || self
                        .recovered_original
                        .is_some_and(|id| local(&selection.command_id).ok() != Some(id))
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let command = local(&selection.command_id)?;
                self.check_payment_lane(command)?;
                let operation = self.contact.continue_operation(
                    &mut self.wallet,
                    &self.view,
                    &selection.command_id,
                )?;
                // Persist admission before queueing any proof or network effect.
                self.wallet.store.admit_recovered_review(
                    &operation,
                    &evidence.selection,
                    &selection,
                )?;
                self.wallet.refresh_view(&mut self.view)?;
                self.recovered_original = Some(command);
                let status = self.queue_accepted_operation(&operation)?;
                if status == ResponseStatus::Observed {
                    self.queue_recovered_tail()?;
                }
                let item = self.activity(&operation)?;
                self.response(
                    status,
                    Response::Operation { operation: item },
                    Some(selection.command_id),
                )
            }
            TypedRuntimeCommand::ControlPreview { request } => {
                let plan = self.prepare_control(request)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.control_preview = Some(self.control_jobs.preview(plan));
                Ok(response)
            }
            TypedRuntimeCommand::ControlStart {
                request,
                preview_digest,
                token,
            } => {
                let plan = self.control_jobs.prepared(&request, &preview_digest)?;
                let secret = self.recheck_control(&plan)?;
                let job = self.control_jobs.start(plan, secret, token)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.control_job = Some(job);
                response.private_control_delivery = self.control_jobs.delivery_guard(&token);
                Ok(response)
            }
            TypedRuntimeCommand::ControlCollect { token } => {
                if let Some(plan) = self.control_jobs.collect_plan(&token)? {
                    if let Err(error) = self.recheck_control(&plan) {
                        let _ = self.control_jobs.cancel(&token);
                        return Err(error);
                    }
                }
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.private_control_delivery = self.control_jobs.delivery_guard(&token);
                response.control_job = Some(self.control_jobs.collect(&token)?);
                Ok(response)
            }
            TypedRuntimeCommand::ControlCancel { token } => {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.control_job = Some(self.control_jobs.cancel(&token)?);
                Ok(response)
            }
            TypedRuntimeCommand::DisclosurePreview { selector } => {
                let (preview, _) = self.selected_disclosure(&selector)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.disclosure_preview = Some(preview);
                Ok(response)
            }
            TypedRuntimeCommand::DisclosureExport {
                selector,
                preview_digest,
            } => {
                let export = disclosure_selection::export(
                    &mut self.wallet,
                    &mut self.view,
                    &selector,
                    self.contact.own_root,
                    preview_digest,
                )?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.disclosure_export = Some(export);
                Ok(response)
            }
            TypedRuntimeCommand::Pause | TypedRuntimeCommand::Resume => {
                self.policy.paused = matches!(command, TypedRuntimeCommand::Pause);
                self.persist_policy()?;
                Ok(RuntimeResponse::new(ResponseStatus::Observed))
            }
            TypedRuntimeCommand::Status => {
                let (observed, _, _) = self.wallet.runtime_status()?;
                let guarded = observed.seed_only_guard || observed.contradiction_guard;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.payload = Some(StatusPayload {
                    generation: self.policy.generation,
                    verified_height: self.view.height(),
                    private_scan_height: observed
                        .private_floor
                        .as_ref()
                        .map_or(0, |floor| floor.height),
                    pending_commands: u32::from(observed.active_ordinary)
                        + u32::from(self.pending_request.is_some())
                        + u32::from(
                            self.pending
                                .as_ref()
                                .is_some_and(|p| p.phase == Phase::Begin),
                        ),
                    paused: self.policy.paused,
                    sync_phase: if guarded {
                        SyncPhase::Guarded
                    } else {
                        SyncPhase::Cached
                    },
                    seed_only_guard: observed.seed_only_guard,
                    contradiction_guard: observed.contradiction_guard,
                    requested_target_height: self.config.history_target,
                    untrusted_target_height: None,
                });
                Ok(response)
            }
            TypedRuntimeCommand::Assets { selection } => {
                if self.policy.paused {
                    return Err(WalletError::RecoveryGuarded);
                }
                #[cfg(feature = "pndr-local-network-candidate")]
                let genesis = Some(self.config.staking_genesis.ledger());
                #[cfg(not(feature = "pndr-local-network-candidate"))]
                let genesis = None;
                let snapshot = self.wallet.assets(&mut self.view, genesis, &selection)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.assets = Some(snapshot);
                Ok(response)
            }
            TypedRuntimeCommand::OrdinaryBalances => {
                #[cfg(feature = "pndr-local-network-candidate")]
                let balances = self.wallet.balances_with_restrictions(
                    &mut self.view,
                    self.config.staking_genesis.ledger(),
                )?;
                #[cfg(not(feature = "pndr-local-network-candidate"))]
                let balances = self.wallet.ordinary_balances(&mut self.view)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.ordinary_balances = Some(balances);
                Ok(response)
            }
            TypedRuntimeCommand::ReceivedSpendability { tx_id_hex } => {
                if self.frozen() {
                    return Err(WalletError::Busy);
                }
                if !api::hex_id(&tx_id_hex, 64) {
                    return Err(WalletError::Request);
                }
                let tx: Id = hex::decode(&tx_id_hex)
                    .map_err(|_| WalletError::Request)?
                    .try_into()
                    .map_err(|_| WalletError::Request)?;
                let observed =
                    self.wallet
                        .received_spendability(&mut self.view, &self.config.crypto, tx)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.received_spendability = Some(ReceivedSpendabilityPayload {
                    included: observed.included,
                    owned_output_count: observed.owned_output_count,
                    witness_verified_output_count: observed.witness_verified_output_count,
                    verified_height: observed.verified_height,
                    private_scan_height: observed.private_scan_height,
                });
                Ok(response)
            }
            TypedRuntimeCommand::Sync if self.config.installed_chain => {
                if self.inflight.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::TransportBusy));
                }
                let chain = installed_admission.ok_or(WalletError::RecoveryGuarded)?;
                let deadline = self.owner_history_deadline()?;
                self.services.advance_installed_history(
                    &mut self.wallet,
                    &mut self.view,
                    chain,
                    deadline,
                )?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Sync
                if self.config.history_target.is_none() && self.services.is_w16_w20_s05_history() =>
            {
                if self.config.receive_only || self.recovered_observation {
                    return Err(WalletError::RecoveryGuarded);
                }
                if self.inflight.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::TransportBusy));
                }
                let deadline =
                    self.owner_history_deadline()?;
                self.services.advance_w16_w20_s05_history(
                    &mut self.wallet,
                    &mut self.view,
                    deadline,
                )?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommand::Sync
                if self.config.receive_only
                    && self.config.history_target.is_none()
                    && self.services.is_gui_receive_history() =>
            {
                if self.recovered_observation
                    || self.policy.paused
                    || !self.authority.as_ref().is_some_and(|gate| gate.active())
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                if self.inflight.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::TransportBusy));
                }
                let deadline =
                    self.owner_history_deadline()?;
                self.services.advance_gui_receive_history(
                    &mut self.wallet,
                    &mut self.view,
                    deadline,
                )?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Sync
                if self.config.history_target.is_none()
                    && (self.services.is_w16_w20_s06_history() || self.services.is_w16_w20_s07_history()) =>
            {
                if self.config.receive_only || self.recovered_observation {
                    return Err(WalletError::RecoveryGuarded);
                }
                if self.inflight.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::TransportBusy));
                }
                let deadline =
                    self.owner_history_deadline()?;
                self.services.advance_w16_w20_local_history(
                    &mut self.wallet,
                    &mut self.view,
                    deadline,
                )?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Sync => {
                if self.config.managed_gui_swap {
                    self.owner_history_deadline()?;
                }
                self.queue_discovery();
                if self.recovered_observation {
                    self.request_discover_requested = false;
                }
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommand::Staking { operation } => {
                let descriptor = self.services.genesis().ledger().descriptor();
                if !operation.valid() || !requires_staking_config(descriptor) {
                    return Err(WalletError::Network);
                }
                let same_queued = match &operation {
                    crate::dpos_owner::Command::Prove { plan } => self
                        .staking_proof
                        .as_ref()
                        .is_some_and(|(id, _)| full_id(plan).ok() == Some(*id)),
                    crate::dpos_owner::Command::Submit { plan } => self
                        .staking_submit
                        .as_ref()
                        .is_some_and(|(id, _)| full_id(plan).ok() == Some(*id)),
                    _ => false,
                };
                if same_queued && !self.policy.paused {
                    let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
                    response.staking = Some(serde_json::json!({"original_queued":true}));
                    return Ok(response);
                }
                let lookup = matches!(
                    &operation,
                    crate::dpos_owner::Command::LookupAdopt { .. }
                        | crate::dpos_owner::Command::LookupDeposit { .. }
                        | crate::dpos_owner::Command::LookupPreparation { .. }
                        | crate::dpos_owner::Command::LookupConfirmation { .. }
                        | crate::dpos_owner::Command::LookupPlan { .. }
                );
                if !matches!(&operation, crate::dpos_owner::Command::Status)
                    && !lookup
                    && (self.frozen() || self.policy.paused)
                {
                    return Err(WalletError::Busy);
                }
                let chain = if lookup { None } else { self.chain_dispatch()? };
                let config = self
                    .config
                    .staking_config
                    .as_ref()
                    .ok_or(WalletError::Network)?;
                let mut owner = crate::dpos_owner::DposOwnerContext {
                    retained_lookup: lookup,
                    chain,
                    wallet: &mut self.wallet,
                    view: &mut self.view,
                    config,
                    genesis: &self.config.staking_genesis,
                };
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.staking = Some(match operation {
                    crate::dpos_owner::Command::Prove { plan } => {
                        let identity = full_id(&plan)?;
                        if let Some(job) = owner.prepare_proof(
                            identity,
                            checked_proof_deadline(
                                Instant::now() + self.config.proof_timeout,
                                self.config.observation_deadline,
                                Instant::now(),
                            )?,
                            Some(&self.services),
                        )? {
                            self.staking_proof = Some((identity, job));
                            response.status = ResponseStatus::Accepted;
                            serde_json::json!({"plan":plan,"proof":"QUEUED"})
                        } else {
                            owner.command(
                                crate::dpos_owner::Command::Check { plan },
                                &self.services,
                            )?
                        }
                    }
                    crate::dpos_owner::Command::Submit { plan } => {
                        let identity = full_id(&plan)?;
                        let job = owner.prepare_submit(
                            identity,
                            &self.services,
                            self.config.observation_deadline,
                            match &self.config.release {
                                ReleaseTarget::Local { selection, .. } => selection.native_ready(),
                                _ => None,
                            },
                        )?;
                        self.staking_submit = Some((identity, job));
                        response.status = ResponseStatus::Accepted;
                        serde_json::json!({"plan":plan,"submission":"QUEUED"})
                    }
                    operation @ crate::dpos_owner::Command::ContinueSubmission { .. } => {
                        let crate::dpos_owner::Command::ContinueSubmission { plan, .. } =
                            &operation
                        else {
                            unreachable!()
                        };
                        let identity = full_id(plan)?;
                        if let Some(job) = owner.prepare_submission_continuation(
                            &operation,
                            &self.services,
                            self.config.observation_deadline,
                            match &self.config.release {
                                ReleaseTarget::Local { selection, .. } => selection.native_ready(),
                                _ => None,
                            },
                        )? {
                            self.staking_submit = Some((identity, job));
                            response.status = ResponseStatus::Accepted;
                            serde_json::json!({"plan":plan,"submission":"QUEUED"})
                        } else {
                            owner.command(
                                crate::dpos_owner::Command::LookupPlan { plan: plan.clone() },
                                &self.services,
                            )?
                        }
                    }
                    operation => owner.command(operation, &self.services)?,
                });
                if lookup {
                    self.staking_reconciled = None;
                    if let (Ok(Some(chain)), Some(value)) =
                        (self.chain_dispatch(), &response.staking)
                    {
                        if value["audited"] == true
                            && (value["retained"] == true
                                || (value["schema"] == "cec-dpos-retained-plan-v2"
                                    && value["freshness"] == "retained"))
                        {
                            if let Some(plan) =
                                value["plan"].as_str().and_then(|plan| full_id(plan).ok())
                            {
                                self.staking_reconciled = Some((plan, chain.epoch));
                            }
                        }
                    }
                }
                Ok(response)
            }
            TypedRuntimeCommand::CommandStatus { command_id } => self.commands(
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query { command_id },
                },
                None,
            ),
            TypedRuntimeCommand::Swap { operation } => self.swap_command(operation),
            TypedRuntimeCommand::ContactPayment { operation } => {
                if !operation.valid() {
                    return Err(WalletError::Request);
                }
                // Historical recipient import stays readable if service time
                // cannot independently qualify fresh eligibility.
                let now = if matches!(
                    &operation,
                    Command::IncomingActivity { .. }
                        | Command::PassiveActivity { .. }
                        | Command::LookupContactAcceptance { .. }
                ) {
                    0
                } else {
                    self.services.trusted_now()?
                };
                match operation {
                    Command::PreviewContact {
                        root_hex,
                        label,
                        history_b64,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let (review, acceptance) = self.contact.preview_contact(
                            &mut self.wallet,
                            &root_hex,
                            &label,
                            &history_b64,
                            now,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContactPreview { review, acceptance },
                            None,
                        )
                    }
                    Command::AcceptContact {
                        acceptance_id_hex,
                        review,
                        label,
                        history_b64,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        // Exact acceptance is native-only. An unmanaged command
                        // structure cannot stand in for an actual review grant.
                        let gate = self.authority.clone().ok_or(WalletError::RecoveryGuarded)?;
                        let wire = self
                            .authorization
                            .clone()
                            .ok_or(WalletError::RecoveryGuarded)?;
                        let services = self.services.clone();
                        let valid_until = review.valid_until;
                        let review = self.contact.accept_contact_guarded(
                            &mut self.wallet,
                            &acceptance_id_hex,
                            &review,
                            &label,
                            &history_b64,
                            now,
                            |commit| {
                                let actual_now = services.trusted_now()?;
                                if actual_now < now {
                                    return Err(WalletError::RecoveryGuarded);
                                }
                                if actual_now >= valid_until {
                                    return Err(WalletError::ContactExpired);
                                }
                                gate.publish_wire(&wire, commit)
                                    .map_err(|_| WalletError::RecoveryGuarded)?
                            },
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContactAccepted {
                                acceptance_id_hex,
                                review,
                            },
                            None,
                        )
                    }
                    Command::LookupContactAcceptance {
                        acceptance_id_hex,
                        request_digest_hex,
                    } => {
                        let review = self.contact.lookup_contact_acceptance(
                            &mut self.wallet,
                            &acceptance_id_hex,
                            &request_digest_hex,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContactAcceptanceLookup {
                                acceptance_id_hex,
                                request_digest_hex,
                                review,
                            },
                            None,
                        )
                    }
                    Command::VerifyContact {
                        root_hex,
                        label,
                        history_b64,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let gate = self.authority.clone();
                        let wire = self.authorization.clone();
                        let services = self.services.clone();
                        let contact = self.contact.verify_contact_guarded(
                            &mut self.wallet,
                            &root_hex,
                            &label,
                            &history_b64,
                            now,
                            |until, commit| {
                                let actual_now = services.trusted_now()?;
                                if actual_now < now {
                                    return Err(WalletError::RecoveryGuarded);
                                }
                                if actual_now >= until {
                                    return Err(WalletError::ContactExpired);
                                }
                                match gate {
                                    Some(gate) => gate
                                        .publish_wire(
                                            wire.as_ref().ok_or(WalletError::RecoveryGuarded)?,
                                            commit,
                                        )
                                        .map_err(|_| WalletError::RecoveryGuarded)?,
                                    None => commit(),
                                }
                            },
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::Contact { contact },
                            None,
                        )
                    }
                    Command::Contact { root_hex } => {
                        // Current contact selection can advance retained floors.
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let observed =
                            match self
                                .contact
                                .lookup_contact(&mut self.wallet, &root_hex, now)?
                            {
                                Some(contact) => Response::Contact { contact },
                                None => Response::ContactAbsent { root_hex },
                            };
                        self.response(ResponseStatus::Observed, observed, None)
                    }
                    Command::RepeatRecipient { leg } => {
                        if self.authority.is_none() || self.recovered_observation {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let recipient = self.wallet.pndr_repeat_recipient(
                            &mut self.view,
                            self.contact.own_root,
                            &leg,
                            now,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::RepeatRecipient { recipient },
                            None,
                        )
                    }
                    Command::PlanSend { request } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        let allow_local =
                            matches!(self.config.release, ReleaseTarget::Local { .. });
                        #[cfg(not(feature = "pndr-local-network-candidate"))]
                        let allow_local = false;
                        let plan = crate::send_planning::plan_send(
                            &mut self.wallet,
                            &mut self.view,
                            &self.contact,
                            &self.services,
                            &request,
                            now,
                            allow_local,
                            self.config.observation_deadline,
                        )?;
                        self.response(ResponseStatus::Observed, Response::SendPlan { plan }, None)
                    }
                    Command::PlanBatchSend { request } => {
                        if self.frozen() || self.policy.paused {
                            return Err(WalletError::Busy);
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        let allow_local =
                            matches!(self.config.release, ReleaseTarget::Local { .. });
                        #[cfg(not(feature = "pndr-local-network-candidate"))]
                        let allow_local = false;
                        let plan = crate::send_planning::plan_batch_send(
                            &mut self.wallet,
                            &mut self.view,
                            &self.contact,
                            &self.services,
                            &request,
                            now,
                            allow_local,
                            self.config.observation_deadline,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::BatchSendPlan { plan },
                            None,
                        )
                    }
                    Command::Estimate {
                        legs,
                        max_age_seconds,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        let allow_local =
                            matches!(self.config.release, ReleaseTarget::Local { .. });
                        #[cfg(not(feature = "pndr-local-network-candidate"))]
                        let allow_local = false;
                        let estimate = self.services.fee_estimate(
                            &mut self.view,
                            &legs,
                            max_age_seconds,
                            allow_local,
                            self.config.observation_deadline,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::Estimate { estimate },
                            None,
                        )
                    }
                    Command::EstimateSupply {
                        request,
                        max_age_seconds,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        let allow_local =
                            matches!(self.config.release, ReleaseTarget::Local { .. });
                        #[cfg(not(feature = "pndr-local-network-candidate"))]
                        let allow_local = false;
                        let estimate = self.services.fee_supply_estimate(
                            &mut self.view,
                            &request,
                            max_age_seconds,
                            allow_local,
                            self.config.observation_deadline,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::SupplyEstimate { request, estimate },
                            None,
                        )
                    }
                    Command::EstimateContribution {
                        request,
                        max_age_seconds,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        let allow_local =
                            matches!(self.config.release, ReleaseTarget::Local { .. });
                        #[cfg(not(feature = "pndr-local-network-candidate"))]
                        let allow_local = false;
                        let estimate = self.services.fee_contribution_estimate(
                            &mut self.view,
                            &request,
                            max_age_seconds,
                            allow_local,
                            self.config.observation_deadline,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContributionEstimate { request, estimate },
                            None,
                        )
                    }
                    Command::PreviewBudgetedContribution {
                        command_id,
                        request,
                    } => {
                        if request.review.is_some() || self.reviewed_contribution_profile() {
                            return Err(WalletError::Request);
                        }
                        if self.view.network_descriptor().dpos_s02_candidate() {
                            self.check_s02_contribution_authority()?;
                        }
                        let target_id_hex = if let Some(original) = self
                            .wallet
                            .store
                            .pndr_workflow_operation(&local(&command_id)?)?
                        {
                            let approval = original.contribution().ok_or(WalletError::Request)?;
                            if approval.request != request {
                                return Err(WalletError::Request);
                            }
                            if self.view.network_descriptor().dpos_s02_candidate() {
                                self.wallet.store.pndr_require_budgeted_original(&original)?;
                            }
                            approval.request.target_id_hex()?
                        } else {
                            hex::encode(WalletV2::pndr_check_contribution_target(
                                &mut self.view,
                                &request,
                            )?)
                        };
                        let terms = api::ContributionTerms {
                            target_id_hex,
                            added_fee_atoms: request.fee,
                            profile_hex: hex::encode(self.view.context().profile),
                        };
                        self.response(
                            ResponseStatus::Observed,
                            Response::BudgetedContributionPreview {
                                command_id: command_id.clone(),
                                terms,
                            },
                            Some(command_id),
                        )
                    }
                    Command::ContributionLimits => {
                        self.check_s02_contribution_authority()?;
                        let selection = self.wallet.store.pndr_contribution_limits()?;
                        #[cfg(all(
                            test,
                            feature = "pndr-local-network-candidate",
                            feature = "wallet-accounts-candidate",
                            feature = "local-fault-tests",
                            target_os = "linux"
                        ))]
                        crate::dpos_s02_fee_fixture::protected::observe_exposure(
                            &mut self.wallet.store,
                            &mut self.view,
                            selection,
                        )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContributionLimits { selection },
                            None,
                        )
                    }
                    Command::SetContributionLimits {
                        expected_generation,
                        limits,
                    } => {
                        self.check_s02_contribution_authority()?;
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let gate = self.authority.clone().ok_or(WalletError::RecoveryGuarded)?;
                        let wire = self.authorization.clone().ok_or(WalletError::RecoveryGuarded)?;
                        let selected = gate
                            .publish_wire(&wire, || {
                                self.wallet.store.pndr_set_contribution_limits(
                                    &self.view,
                                    expected_generation,
                                    limits,
                                )
                            })
                            .map_err(|_| WalletError::RecoveryGuarded)??;
                        self.response(
                            ResponseStatus::Observed,
                            Response::ContributionLimits {
                                selection: Some(selected),
                            },
                            None,
                        )
                    }
                    Command::Quote {
                        legs,
                        fee,
                        memo,
                        request_id,
                    } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let quote = self.contact.quote(
                            &mut self.wallet,
                            &self.view,
                            &legs,
                            fee,
                            &memo,
                            request_id,
                            now,
                        )?;
                        self.response(ResponseStatus::Observed, Response::Quote { quote }, None)
                    }
                    Command::Supply {
                        command_id,
                        request,
                    } => {
                        let id = local(&command_id)?;
                        self.check_payment_lane(id)?;
                        if self.wallet.store.pndr_workflow_operation(&id)?.is_none() {
                            let (signer, _) =
                                self.contact.supply_authority(&self.view, &request)?;
                            let purpose = if matches!(request, api::SupplyRequest::Register { .. })
                            {
                                crate::NamAuthorityPurpose::Admission
                            } else {
                                crate::NamAuthorityPurpose::Issuer
                            };
                            drop(
                                self.wallet
                                    .store
                                    .nam_authority_seed(purpose, full_id(&signer)?)?,
                            );
                            self.wallet
                                .pndr_preflight_supply_funding(&mut self.view, &request)?;
                        }
                        let (operation, _) = self.contact.confirm_supply(
                            &mut self.wallet,
                            &self.view,
                            &command_id,
                            &request,
                            now,
                        )?;
                        let approval = operation.supply().ok_or(WalletError::Artifact)?;
                        let signer = full_id(&approval.signer_hex)?;
                        let purpose = if matches!(request, api::SupplyRequest::Register { .. }) {
                            crate::NamAuthorityPurpose::Admission
                        } else {
                            crate::NamAuthorityPurpose::Issuer
                        };
                        drop(self.wallet.store.nam_authority_seed(purpose, signer)?);
                        let status = self.queue_accepted_operation(&operation)?;
                        let item = self.activity(&operation)?;
                        self.response(
                            status,
                            Response::Operation { operation: item },
                            Some(command_id),
                        )
                    }
                    Command::PreviewContribution { request } => {
                        let (terms, useful) = self.checked_contribution_terms(&request, now)?;
                        let review = self.contact.contribution_review_projection(
                            &mut self.wallet, &mut self.view, request, terms, useful,
                        )?;
                        self.response(ResponseStatus::Observed, Response::ContributionPreview { review }, None)
                    }
                    Command::ObserveOriginal {
                        command_id,
                        original_request_sha256_hex,
                    } => {
                        let observation =
                            self.passive_original(&command_id, &original_request_sha256_hex, now)?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::PassiveOriginal { observation: Box::new(observation) },
                            Some(command_id),
                        )
                    }
                    Command::Protection { .. } => Err(WalletError::RecoveryGuarded),
                    Command::FeeFacts { command_id } => {
                        let command = local(&command_id)?;
                        if self.pending.as_ref().is_some_and(|pending| {
                            pending.phase == Phase::ProofFlight && pending.operation.command != command
                        }) {
                            return Err(WalletError::Busy);
                        }
                        let operation = self.wallet.store.pndr_workflow_operation(&command)?
                            .ok_or(WalletError::UnknownOperation)?;
                        if !self.recovered_observation && operation.contribution().is_some() {
                            self.wallet.pndr_reconcile_contribution(&mut self.view, operation.native_command)?;
                        }
                        let facts = self.wallet.pndr_fee_facts(&mut self.view, &self.config.crypto, &operation)?;
                        if facts.released_uncollected.is_some()
                            && self.pending.as_ref().is_some_and(|pending| pending.operation.command == command)
                        {
                            self.pending = None;
                        }
                        self.response(ResponseStatus::Observed, Response::FeeFacts { facts }, Some(command_id))
                    }
                    Command::FeeEvidence { command_id } => {
                        let operation = self
                            .wallet
                            .store
                            .pndr_workflow_operation(&local(&command_id)?)?
                            .ok_or(WalletError::UnknownOperation)?;
                        let evidence = match self
                            .wallet
                            .store
                            .pndr_fee_release_evidence(&operation.native_command)?
                        {
                            Some(evidence) => evidence,
                            #[cfg(feature = "pndr-local-network-candidate")]
                            None if operation.contribution().is_some()
                                && self.view.network_descriptor().dpos_s02_candidate() =>
                            {
                                self.observe_s02_contribution(&operation)?
                            }
                            None => return Err(WalletError::NotSynchronized),
                        };
                        self.response(
                            ResponseStatus::Observed,
                            Response::FeeEvidence {
                                command_id: command_id.clone(),
                                evidence,
                            },
                            Some(command_id),
                        )
                    }
                    Command::Contribute {
                        command_id,
                        request,
                    } => {
                        let id = local(&command_id)?;
                        self.check_payment_lane(id)?;
                        let reviewed = if self.reviewed_contribution_profile()
                            && self.wallet.store.pndr_workflow_operation(&id)?.is_none()
                        {
                            if request.review.is_none() {
                                return Err(WalletError::Request);
                            }
                            Some(self.checked_contribution_terms(&request, now)?.0.delivery)
                        } else {
                            None
                        };
                        let authorization = if self.view.network_descriptor().dpos_s02_candidate() {
                            self.check_s02_contribution_authority()?;
                            Some((
                                self.authority.as_deref().ok_or(WalletError::RecoveryGuarded)?,
                                self.authorization.as_ref().ok_or(WalletError::RecoveryGuarded)?,
                                self.services.as_ref(),
                            ))
                        } else {
                            None
                        };
                        let (operation, _) = self.contact.confirm_contribution(
                            &mut self.wallet,
                            &mut self.view,
                            &command_id,
                            &request,
                            now,
                            authorization,
                            reviewed,
                        )?;
                        let status = self.queue_accepted_operation(&operation)?;
                        let item = self.activity(&operation)?;
                        self.response(
                            status,
                            Response::Operation { operation: item },
                            Some(command_id),
                        )
                    }
                    Command::Reserve { command_id, quote } => {
                        let id = local(&command_id)?;
                        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
                        if self.services.has_s22_funding()
                            && self.wallet.store.pndr_workflow_operation(&id)?.is_none()
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        self.check_payment_lane(id)?;
                        self.check_reviewed_change_quote(&quote)?;
                        let (operation, _) = self.contact.confirm_payment(
                            &mut self.wallet,
                            &self.view,
                            &command_id,
                            &quote,
                            now,
                            true,
                        )?;
                        let status = self.queue_accepted_operation(&operation)?;
                        let item = self.activity(&operation)?;
                        self.response(
                            status,
                            Response::Operation { operation: item },
                            Some(command_id),
                        )
                    }
                    Command::Confirm { command_id, quote } => {
                        let id = local(&command_id)?;
                        #[cfg(all(feature = "wallet-accounts-candidate", feature = "pndr-local-network-candidate", target_os = "linux"))]
                        if self.services.has_s22_funding()
                            && self.wallet.store.pndr_workflow_operation(&id)?.is_none()
                        {
                            self.services.check_s22_funding_confirm(&command_id, &quote, now)?;
                        }
                        confirm_stage("payment_lane", self.check_payment_lane(id))?;
                        confirm_stage("reviewed_change", self.check_reviewed_change_quote(&quote))?;
                        let (operation, _) = confirm_stage(
                            "workflow",
                            self.contact.confirm(
                                &mut self.wallet,
                                &self.view,
                                &command_id,
                                &quote,
                                now,
                            ),
                        )?;
                        let status = confirm_stage("queue", self.queue_accepted_operation(&operation))?;
                        let item = confirm_stage("project_reply", self.activity(&operation))?;
                        self.response(
                            status,
                            Response::Operation { operation: item },
                            Some(command_id),
                        )
                    }
                    Command::Continue { command_id } => {
                        if self.policy.paused {
                            return Err(WalletError::Busy);
                        }
                        self.check_payment_lane(local(&command_id)?)?;
                        use ContactRecoveryStage as Stage;
                        let operation = contact_recovery_stage(Stage::Lookup, || {
                            self.contact.continue_operation(
                                &mut self.wallet,
                                &self.view,
                                &command_id,
                            )
                        })?;
                        if operation.swap().is_some() {
                            return Err(WalletError::Request);
                        }
                        if let Some(request) = self
                            .contact_recovery
                            .as_ref()
                            .and_then(|rx| rx.try_recv().ok())
                        {
                            contact_recovery_stage(Stage::QueryAssociation, || {
                                if self.queried_contact.take() != Some(operation.command) {
                                    return Err(WalletError::RecoveryGuarded);
                                }
                                Ok(())
                            })?;
                            self.consume_contact_transfer_recovery(request, &operation, now)?;
                        }
                        #[cfg(feature = "pndr-local-network-candidate")]
                        if operation.reserve_only()
                            && self.services.is_w16_w20_s06_history()
                            && self.wallet.store.pndr_outbox(&operation.native_command)?.is_some()
                            && self.wallet.store.pndr_workflow_initial_protection(&operation.native_command)?
                        {
                            if self.inflight.is_some() || self.queried_contact.take() != Some(operation.command) {
                                return Err(WalletError::RecoveryGuarded);
                            }
                            let ReleaseTarget::Local { selection, timeout, .. } = &self.config.release else {
                                return Err(WalletError::Network);
                            };
                            let deadline = self.owner_history_deadline()?;
                            self.services.recover_w16_w20_s06_reserve(
                                &mut self.wallet, &mut self.view, &operation, selection, *timeout, deadline,
                            )?;
                            if self.pending.as_ref().is_some_and(|old| old.operation.command == operation.command) {
                                self.pending = None;
                            }
                            let item = self.activity(&operation)?;
                            return self.response(
                                ResponseStatus::Observed,
                                Response::Operation { operation: item },
                                Some(command_id),
                            );
                        }
                        let status = contact_recovery_stage(Stage::Queue, || {
                            self.queue_accepted_operation(&operation)
                        })?;
                        let item =
                            contact_recovery_stage(Stage::Activity, || self.activity(&operation))?;
                        contact_recovery_stage(Stage::Response, || {
                            self.response(
                                status,
                                Response::Operation { operation: item },
                                Some(command_id),
                            )
                        })
                    }
                    Command::Query { command_id } => {
                        if self.recovered_observation {
                            let evidence = self.recovered_review(&command_id)?;
                            return self.response(
                                ResponseStatus::Observed,
                                Response::Operation {
                                    operation: evidence.observation,
                                },
                                Some(command_id),
                            );
                        }
                        self.queried_contact = None;
                        if let Some(operation) = self
                            .wallet
                            .store
                            .pndr_workflow_operation(&local(&command_id)?)?
                        {
                            let item = self.activity(&operation)?;
                            let response = self.response(
                                ResponseStatus::Observed,
                                Response::Operation { operation: item },
                                Some(command_id),
                            )?;
                            self.queried_contact = Some(operation.command);
                            Ok(response)
                        } else {
                            if self
                                .wallet
                                .store
                                .pndr_workflow_fixed_request_draft(&local(&command_id)?)?
                                .is_some()
                            {
                                let request = self
                                    .config
                                    .requests
                                    .as_ref()
                                    .ok_or(WalletError::Request)?
                                    .query_fixed(&mut self.wallet, &command_id)?;
                                return self.response(
                                    ResponseStatus::Observed,
                                    Response::FixedRequest { request },
                                    Some(command_id),
                                );
                            }
                            let request = self
                                .config
                                .requests
                                .as_ref()
                                .ok_or(WalletError::Request)?
                                .query(
                                    &mut self.wallet,
                                    &mut self.view,
                                    &self.contact,
                                    &self.config.crypto,
                                    &command_id,
                                )?;
                            self.response(
                                ResponseStatus::Observed,
                                Response::Request { request },
                                Some(command_id),
                            )
                        }
                    }
                    Command::Activity { after, limit } => {
                        let page = self.activity_page(after.as_deref(), limit)?;
                        self.response(ResponseStatus::Observed, page, None)
                    }
                    Command::PassiveActivity { after, limit } => {
                        if self.authority.is_none() || self.recovered_observation {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let page = passive_activity_page(
                            &mut self.wallet, &mut self.view, after.as_deref(), limit,
                        )?;
                        self.response(ResponseStatus::Observed, Response::PassiveActivity { page }, None)
                    }
                    Command::IncomingActivity { tx_id_hex } => {
                        let facts = self.incoming_activity_facts(&tx_id_hex)?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::IncomingActivity { facts },
                            None,
                        )
                    }
                    Command::Discover { limit } => {
                        // The existing original-kit delivery worker returns a
                        // complete bounded batch. Smaller pagination is not an
                        // advertised capability of this S25 composition.
                        if limit != api::MAX_ACTIVITY {
                            return Err(WalletError::Request);
                        }
                        self.discovery_limit = limit;
                        if let Some((new_requests, new_payments)) = self.last_discovery.take() {
                            self.response(
                                ResponseStatus::Observed,
                                Response::Discovery {
                                    new_requests,
                                    new_payments,
                                },
                                None,
                            )
                        } else {
                            self.queue_discovery();
                            Ok(RuntimeResponse::new(ResponseStatus::Accepted))
                        }
                    }
                    Command::ImportFixedRequest { signed_request_b64 } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let raw = cec_api::decode(
                            &signed_request_b64,
                            cec_crypto::pndr_contacts::FIXED_REQUEST_LEN,
                        )
                        .map_err(|_| WalletError::Request)?;
                        let (request_id, command) =
                            self.contact
                                .import_fixed_request(&mut self.wallet, &raw, now)?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::RequestOriginal {
                                request_id: hex::encode(request_id),
                                original_command_id: command.map(hex::encode),
                            },
                            None,
                        )
                    }
                    Command::RequestOriginal { request_id } => {
                        let original = self
                            .wallet
                            .store
                            .pndr_workflow_request_original(&full_id(&request_id)?)?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::RequestOriginal {
                                request_id,
                                original_command_id: original.map(|o| hex::encode(o.command)),
                            },
                            None,
                        )
                    }
                    Command::IssuerRequestOriginal { request_id, issuer_root_hex } => {
                        let store = &mut self.wallet.store;
                        let request = store.pndr_workflow_payment_request_from(
                            &full_id(&request_id)?,
                            Some(full_id(&issuer_root_hex)?),
                        )?;
                        let (content_id_hex, original_command_id) = if let Some(request) = request {
                            let (format, content, _) = request.association_terms()?;
                            if format != 3 {
                                return Err(WalletError::RecoveryGuarded);
                            }
                            let original = store.pndr_workflow_payment_original(&request)?;
                            (Some(hex::encode(content)), original.map(|o| hex::encode(o.command)))
                        } else {
                            (None, None)
                        };
                        self.response(
                            ResponseStatus::Observed,
                            Response::IssuerRequestOriginal {
                                request_id,
                                issuer_root_hex,
                                content_id_hex,
                                original_command_id,
                            },
                            None,
                        )
                    }
                    Command::CreateFixedRequest {
                        command_id,
                        payer_rule,
                        asset_hex,
                        amount,
                        memo,
                        valid_until,
                        receiving_bundle_id_hex,
                    } => {
                        let asset = full_id(&asset_hex)?;
                        let id = local(&command_id)?;
                        let retained = self
                            .wallet
                            .store
                            .pndr_workflow_fixed_request_draft(&id)?
                            .is_some();
                        if !retained
                            && asset != cec_nam::note::NATIVE
                            && !self
                                .view
                                .nam_registry()
                                .map_err(|_| WalletError::History)?
                                .tokens()
                                .contains_key(&asset)
                        {
                            return Err(WalletError::Request);
                        }
                        if self.pending_request.is_some_and(|p| p != id) && !self.request_deferred
                            || !retained && self.frozen()
                        {
                            return Err(WalletError::Busy);
                        }
                        let requests = self.config.requests.as_ref().ok_or_else(|| {
                            eprintln!("PNDR_FIXED_REQUEST_DEFER stage=CONFIGURATION");
                            WalletError::Request
                        })?;
                        let request = requests
                            .create_fixed(
                                &mut self.wallet,
                                &self.contact,
                                &self.services,
                                &command_id,
                                &payer_rule,
                                asset,
                                amount,
                                &memo,
                                valid_until,
                                receiving_bundle_id_hex.as_deref().map(full_id).transpose()?,
                                now,
                            )
                            .map_err(|error| {
                                eprintln!(
                                    "PNDR_FIXED_REQUEST_DEFER stage=CREATE class={}",
                                    backend_error_class(&error)
                                );
                                error
                            })?;
                        if self
                            .wallet
                            .store
                            .pndr_workflow_created_fixed_request(&id)?
                            .is_none()
                        {
                            self.pending_request = Some(id);
                            self.request_deferred = false;
                        }
                        self.response(
                            ResponseStatus::Accepted,
                            Response::FixedRequest { request },
                            Some(command_id),
                        )
                    }
                    Command::InspectFixedRequest { request_id } => {
                        let request = self
                            .config
                            .requests
                            .as_ref()
                            .ok_or(WalletError::Request)?
                            .inspect_fixed(&mut self.wallet, &request_id)?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::FixedRequest { request },
                            None,
                        )
                    }
                    Command::ExportFixedRequest { command_id } => {
                        let exported = self
                            .config
                            .requests
                            .as_ref()
                            .ok_or(WalletError::Request)?
                            .export_fixed(&mut self.wallet, &command_id)?;
                        self.response(ResponseStatus::Observed, exported, Some(command_id))
                    }
                    Command::FixedRequestHistory { after, limit } => {
                        let history = self
                            .config
                            .requests
                            .as_ref()
                            .ok_or(WalletError::Request)?
                            .fixed_history(&mut self.wallet, after.as_deref(), limit)?;
                        self.response(ResponseStatus::Observed, history, None)
                    }
                    Command::CreateRequest {
                        command_id,
                        root_hex,
                        asset_hex,
                        amount,
                        memo,
                        valid_until,
                    } => {
                        let asset = full_id(&asset_hex)?;
                        if asset != cec_nam::note::NATIVE
                            && !self
                                .view
                                .nam_registry()
                                .map_err(|_| WalletError::History)?
                                .tokens()
                                .contains_key(&asset)
                        {
                            return Err(WalletError::Request);
                        }
                        let id = local(&command_id)?;
                        let retained = self
                            .wallet
                            .store
                            .pndr_workflow_request_draft(&id)?
                            .is_some();
                        if self.pending_request.is_some_and(|p| p != id) && !self.request_deferred
                            || !retained && self.frozen()
                        {
                            return Err(WalletError::Busy);
                        }
                        let requests = self.config.requests.as_ref().ok_or(WalletError::Request)?;
                        requests.create(
                            &mut self.wallet,
                            &self.contact,
                            &command_id,
                            &root_hex,
                            asset,
                            amount,
                            &memo,
                            valid_until,
                            now,
                        )?;
                        let request = requests.query(
                            &mut self.wallet,
                            &mut self.view,
                            &self.contact,
                            &self.config.crypto,
                            &command_id,
                        )?;
                        if self.wallet.store.pndr_workflow_receipt(&id)?.is_none() {
                            self.pending_request = Some(id);
                            self.request_deferred = false;
                        }
                        self.response(
                            ResponseStatus::Accepted,
                            Response::Request { request },
                            Some(command_id),
                        )
                    }
                    Command::InspectRequest { request_id } => {
                        if self
                            .pending
                            .as_ref()
                            .is_some_and(|p| p.phase == Phase::ProofFlight)
                        {
                            return Err(WalletError::Busy);
                        }
                        let request = self
                            .config
                            .requests
                            .as_ref()
                            .ok_or(WalletError::Request)?
                            .inspect(
                                &mut self.wallet,
                                &mut self.view,
                                &self.contact,
                                &self.config.crypto,
                                &request_id,
                            )?;
                        self.response(
                            ResponseStatus::Observed,
                            Response::Request { request },
                            None,
                        )
                    }
                    Command::DismissRequest { request_id } => {
                        if self.frozen() {
                            return Err(WalletError::Busy);
                        }
                        let id: Id = hex::decode(request_id)
                            .map_err(|_| WalletError::Request)?
                            .try_into()
                            .map_err(|_| WalletError::Request)?;
                        self.wallet.store.pndr_workflow_dismiss_request(&id)?;
                        self.response(ResponseStatus::Observed, Response::Dismissed, None)
                    }
                }
            }
            _ => Err(WalletError::Request),
        }
    }

    fn import_swap_escrow(
        &mut self,
        approval_id: &str,
        funder_root: &str,
        funding_tx: &str,
        frame_b64: &str,
    ) -> Result<RuntimeResponse> {
        if self.frozen() || self.policy.paused {
            return Err(WalletError::Busy);
        }
        let approval = self.wallet.store.swap_approval(&full_id(approval_id)?)?;
        let actual = crate::swap_owner::native_context(&self.view)?;
        let checked = approval.restore(&actual, self.wallet.nam_owner()?.bytes())?;
        if approval.role != cec_swap_core::nam_terms::Role::ExternalContributor {
            return Err(WalletError::Request);
        }
        let sender = full_id(funder_root)?;
        // Require the independently verified original contact, beyond an HPKE
        // recipient match or a sender key claimed by the private frame.
        self.contact
            .selected(&mut self.wallet, sender, 1, self.services.trusted_now()?)?;
        let (grant, frames) = self
            .services
            .discover_escrows(self.config.observation_deadline)?;
        let explicit = cec_api::decode(frame_b64, cec_crypto::pndr_escrow::ENVELOPE_LEN)
            .map_err(|_| WalletError::Request)?;
        if !explicit.is_empty() && !frames.iter().any(|f| f == &explicit) {
            return Err(WalletError::RecoveryGuarded);
        }
        let worker = self
            .config
            .escrow_worker
            .as_ref()
            .ok_or(WalletError::Network)?;
        let context = crate::pndr_request_worker::RequestEnvelopeContext {
            context: self.contact.context.clone(),
            requester: cec_crypto::pndr_contacts::ContactPublicKey::parse(sender)
                .map_err(|_| WalletError::Artifact)?,
            payer: cec_crypto::pndr_contacts::ContactPublicKey::parse(self.contact.own_root)
                .map_err(|_| WalletError::Artifact)?,
            delivery_generation: grant.context().generation(),
        };
        let seed = grant.seed_copy();
        let tx = full_id(funding_tx)?;
        let mut original = None;
        for frame in frames
            .iter()
            .filter(|f| explicit.is_empty() || **f == explicit)
        {
            let Ok(authenticated) = crate::pndr_escrow::open_authenticated_for_approved_participant(
                worker,
                &seed,
                frame,
                checked.intent(),
                grant.association(),
                &context,
                self.config.seal_timeout,
            ) else {
                continue;
            };
            if authenticated.package().candidate() != tx {
                continue;
            }
            if original.is_some() {
                return Err(WalletError::Artifact);
            }
            original = Some((authenticated, frame.clone()));
        }
        let (authenticated, frame) = original.ok_or(WalletError::RecoveryGuarded)?;
        let package = authenticated.package();
        let mut funding = None;
        for index in 0..self.view.payment_count() {
            let row = self.view.payment(index).map_err(|_| WalletError::History)?;
            if row.tx != tx {
                continue;
            }
            let candidate = crate::wallet_v2::native_verifier(self.view.network_descriptor())?
                .verify(&row.payment)
                .map_err(|_| WalletError::History)?;
            let parsed = cec_nam::operation::Candidate::decode(&row.payment)
                .map_err(|_| WalletError::History)?;
            let cec_nam::operation::Kind::Swap { statement } = &parsed.body.kind else {
                return Err(WalletError::History);
            };
            let s =
                cec_nam::swap::Statement::decode(statement).map_err(|_| WalletError::History)?;
            if s.branch != cec_nam::swap::Branch::Funding
                || package.output_index() != 0
                || s.escrow != package.commitment()
                || s.consumption != package.consumption()
                || s.intent
                    != checked
                        .intent()
                        .commitment()
                        .map_err(|_| WalletError::Artifact)?
                || parsed.identity().map_err(|_| WalletError::History)? != row.tx
                || parsed.body.outputs.first() != Some(&package.commitment())
                || row.output_positions.first() != Some(&row.first_position)
                || self
                    .view
                    .commitment(row.first_position)
                    .map_err(|_| WalletError::History)?
                    != package.commitment().bytes()
                || self
                    .view
                    .applied(&row.tx)
                    .map_err(|_| WalletError::History)?
                    != Some((row.height, row.index))
                || funding.is_some()
            {
                return Err(WalletError::History);
            }
            drop(candidate);
            funding = Some(row);
        }
        let funding = funding.ok_or(WalletError::NotSynchronized)?;
        let trade = crate::wallet_store::swap_owner_store::TradeData::from_approval(
            &approval,
            package.opening(),
            &actual,
            self.wallet.nam_owner()?.bytes(),
        )?;
        self.wallet.pndr_enroll_delivery(&mut self.view, &grant)?;
        self.wallet.store.retain_swap_handoff(
            &trade,
            &frame,
            &funding,
            package,
            authenticated.signature(),
            sender,
        )?;
        self.wallet.refresh_view(&mut self.view)?;
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.swap = Some(
            serde_json::json!({"trade_id_hex":hex::encode(trade.id),"transaction_id_hex":hex::encode(tx),"imported":true}),
        );
        Ok(response)
    }

    fn swap_response(
        &mut self,
        status: ResponseStatus,
        operation: &WorkflowOperation,
    ) -> Result<RuntimeResponse> {
        let approval = operation.swap().ok_or(WalletError::Request)?;
        let outbox = self.wallet.store.pndr_outbox(&operation.native_command)?;
        let mut response = RuntimeResponse::new(status);
        response.command_id = Some(hex::encode(operation.command));
        response.swap = Some(serde_json::json!({
            "trade_id_hex":hex::encode(approval.trade),
            "native_command_hex":hex::encode(operation.native_command),
            "transaction_id_hex":outbox.as_ref().map(|o|hex::encode(o.tx)),
            "proof_dispatched":self.wallet.pndr_owner_proof_dispatched(operation.native_command)?,
            "possibly_exposed":if approval.branch==2 {self.wallet.store.swap_exposed(&operation.native_command)?}else{false},
            "branch":approval.branch,
            "included":match outbox.as_ref(){Some(o)=>self.view.applied(&o.tx).map_err(|_|WalletError::History)?.is_some(),None=>false},
        }));
        Ok(response)
    }
    fn swap_native_command(&self, command: &[u8; 16]) -> Id {
        cec_nam::digest(
            b"CEC/SWAP/owner-command/v1",
            &[
                &self.contact.context.network,
                &self.contact.context.genesis,
                &self.contact.own_root,
                command,
            ],
        )
    }
    fn accept_swap(
        &mut self,
        command_id: String,
        trade: Id,
        branch: u8,
        fee: u64,
        preimage: Option<Id>,
        recipient_root: Id,
        admission: Option<crate::WalletAdmissionPolicy>,
        reviewed_inputs: Option<Id>,
        funding: Option<&crate::wallet_store::swap_owner_store::PreparedSwapFunding>,
    ) -> Result<RuntimeResponse> {
        let command = local(&command_id)?;
        if branch == 2 {
            if let Some(monitor) = self.wallet.store.swap_monitor(&trade)? {
                if monitor.policy.command != command
                    || monitor.policy.fee != fee
                    || monitor.native_command != self.swap_native_command(&command)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        self.check_payment_lane(command)?;
        if self.policy.paused {
            return Err(WalletError::Busy);
        }
        let previously_accepted = self
            .wallet
            .store
            .pndr_workflow_operation(&command)?
            .is_some();
        let operation = crate::swap_owner::confirm_swap(
            &mut self.wallet,
            &self.view,
            &self.contact,
            &command_id,
            trade,
            branch,
            fee,
            preimage,
            recipient_root,
            admission,
            reviewed_inputs,
            funding,
            self.services.trusted_now()?,
        )?;
        if funding.is_some() {
            self.wallet.refresh_view(&mut self.view)?;
        }
        if previously_accepted
            && self
                .wallet
                .store
                .pndr_outbox(&operation.native_command)?
                .is_some()
        {
            return self.swap_response(ResponseStatus::Observed, &operation);
        }
        let status = self.queue_accepted_operation(&operation)?;
        self.swap_response(status, &operation)
    }
    /// The external signer is opened only under this sole owner, with the
    /// independently pinned deployment selection and the original approval.
    fn external_adapter(
        &mut self,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        signing: bool,
    ) -> Result<(
        cec_swap_base::nam::LocalNamAdapter,
        Option<zeroize::Zeroizing<[u8; 32]>>,
        cec_swap_core::nam_intent::ApprovedNativeIntent,
    )> {
        if !(self.view.network_descriptor().swaps_s05_local()
            || self.view.network_descriptor().swaps_s06_local()
            || self.view.network_descriptor().swaps_s08_local())
        {
            return Err(WalletError::Network);
        }
        let inputs = self.external_owner_inputs(trade)?;
        let crate::swap_owner::ExternalSelection::Evm(selected) = inputs.selection else {
            return Err(WalletError::Network);
        };
        if !selected.rpc.ip().is_loopback() || selected.rpc.port() == 0 {
            return Err(WalletError::Network);
        }
        let secret = if signing {
            Some(
                self.external_signing_key(&selected.signer_key, true)?
                    .ok_or(WalletError::RecoveryGuarded)?,
            )
        } else {
            None
        };
        let beneficiary = match trade.role {
            cec_swap_core::nam_terms::Role::NativeContributor => {
                &inputs.signed.offer.terms.beneficiaries.external_claim
            }
            cec_swap_core::nam_terms::Role::ExternalContributor => {
                &inputs.signed.offer.terms.beneficiaries.external_refund
            }
        };
        let cec_swap_core::nam_terms::ExternalDestination::EvmAddress(signer) = beneficiary else {
            return Err(WalletError::History);
        };
        let signer = *signer;
        if secret.as_ref().is_some_and(|key| {
            cec_swap_base::transaction::address_for_key(key).ok() != Some(signer)
        }) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (directory, keyring, dependency, registered) =
            self.external_history(trade, &selected.signer_key, &inputs.selection_pin)?;
        let signed = inputs.signed;
        let expected = inputs.expected;
        let actual = inputs.actual;
        let approved = inputs.approved;
        let rpc = cec_swap_base::local_rpc::LocalRpc::retained(selected.rpc)
            .map_err(|_| WalletError::Network)?;
        // An incomplete retained journal refuses; it is never reset/replaced.
        let adapter = if registered || directory.exists() || keyring.exists() {
            cec_swap_base::nam::LocalNamAdapter::open_retained(
                rpc,
                &signed,
                &expected,
                &actual,
                selected.policy,
                signer,
                selected.emergency_reserve,
                &directory,
                &keyring,
            )
        } else if signing {
            cec_swap_base::nam::LocalNamAdapter::create(
                rpc,
                &signed,
                &expected,
                &actual,
                selected.policy,
                signer,
                selected.emergency_reserve,
                &directory,
                &keyring,
            )
        } else {
            return Err(WalletError::RecoveryGuarded);
        }
        .map_err(external_boundary_error)?;
        if let Some(relocation) = self.wallet.store.swap_external_recovery(&trade.id)? {
            adapter
                .require_recovery_checkpoint(&relocation.external_checkpoint)
                .map_err(external_boundary_error)?;
        }
        // Construction has no financial/signing effects. Commit the original
        // history dependency before returning any externally usable adapter.
        if self
            .wallet
            .store
            .retain_swap_external_history(&dependency)?
        {
            self.wallet.refresh_view(&mut self.view)?;
        }
        Ok((adapter, secret, approved))
    }
    fn original_swap_funding(
        &mut self,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
    ) -> Result<Id> {
        if let Some(handoff) = self.wallet.store.swap_handoff(&trade.id)? {
            return Ok(handoff.tx);
        }
        if trade.role != cec_swap_core::nam_terms::Role::NativeContributor {
            return Err(WalletError::History);
        }
        let mut original = None;
        for command in self.wallet.store.pndr_send_commands(256)? {
            let request = self
                .wallet
                .store
                .pndr_send_request(&command)?
                .ok_or(WalletError::Artifact)?;
            if request
                .swap
                .as_ref()
                .is_some_and(|plan| plan.trade == trade.id && plan.branch == 1)
            {
                let outbox = self
                    .wallet
                    .store
                    .pndr_outbox(&command)?
                    .ok_or(WalletError::NotSynchronized)?;
                if original.replace(outbox.tx).is_some() {
                    return Err(WalletError::History);
                }
            }
        }
        original.ok_or(WalletError::NotSynchronized)
    }
    fn external_swap_command(
        &mut self,
        trade_id: Id,
        operation: crate::swap_owner::ExternalCommand,
    ) -> Result<RuntimeResponse> {
        use crate::swap_owner::ExternalCommand as External;
        if self.frozen() || self.policy.paused || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        self.wallet.store.check_native_writable()?;
        let trade = self.wallet.store.swap_trade(&trade_id)?;
        if Self::bitcoin_trade(&trade)? {
            return self.bitcoin_swap_command(&trade, operation);
        }
        let signing = matches!(
            &operation,
            External::Prepare { .. }
                | External::Sign { .. }
                | External::Submit { .. }
                | External::ContinueOriginal { .. }
        );
        let (mut adapter, key, approved) = self.external_adapter(&trade, signing)?;
        if !matches!(operation, External::Observe | External::Abort) {
            adapter.reconcile().map_err(external_boundary_error)?;
        }
        let mut response = serde_json::json!({"trade_id_hex": hex::encode(trade.id)});
        let needs_native = match &operation {
            External::Abort => true,
            External::Prepare { action, .. } => matches!(
                action,
                cec_swap_base::nam::ExternalAction::ResetAllowance
                    | cec_swap_base::nam::ExternalAction::Approve
                    | cec_swap_base::nam::ExternalAction::Fund
            ),
            External::Sign { attempt_id_hex }
            | External::Submit { attempt_id_hex }
            | External::ContinueOriginal { attempt_id_hex } => adapter
                .requires_native(full_id(attempt_id_hex)?)
                .map_err(|_| WalletError::Request)?,
            _ => false,
        };
        if needs_native && !matches!(&operation, External::Abort) {
            self.wallet
                .store
                .require_s09_funding(&trade.approval_data())?;
        }
        if needs_native {
            // Opening an owner or supplying history_target does not advance its
            // authenticated public cut. Refresh the original verified history
            // before issuing native observation/funding authority; actor startup
            // and earlier operations may have consumed the signed clock lag.
            // This reuses the original parent and never renews signed terms.
            let deadline =
                self.owner_history_deadline()?;
            self.services
                .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        }
        let funding_tx = if needs_native {
            Some(self.original_swap_funding(&trade)?)
        } else {
            None
        };
        let native_height = self.view.height();
        let native = if let Some(tx) = funding_tx {
            Some(
                cec_swap_base::nam::NativeFunding::verify(
                    &mut self.view,
                    &approved,
                    tx,
                    cec_nam::note::FieldBytes::new(trade.escrow)
                        .map_err(|_| WalletError::History)?,
                    cec_nam::note::FieldBytes::new(trade.consumption)
                        .map_err(|_| WalletError::History)?,
                )
                .map_err(external_boundary_error)?,
            )
        } else {
            None
        };
        match operation {
            External::PrepareBitcoin { .. }
            | External::SignBitcoin { .. }
            | External::ReplaceBitcoin { .. } => return Err(WalletError::Request),
            External::Prepare {
                action,
                gas_limit,
                max_fee_per_gas,
                max_priority_fee_per_gas,
                preimage_hex,
            } => {
                let secret = preimage_hex
                    .as_deref()
                    .map(full_id)
                    .transpose()?
                    .map(zeroize::Zeroizing::new);
                if action == cec_swap_base::nam::ExternalAction::Claim {
                    adapter
                        .discover_funding()
                        .map_err(external_boundary_error)?;
                }
                let id = adapter
                    .prepare(
                        action,
                        gas_limit,
                        max_fee_per_gas,
                        max_priority_fee_per_gas,
                        native.as_ref(),
                        secret.as_deref(),
                    )
                    .map_err(external_boundary_error)?;
                response["attempt_id_hex"] = hex::encode(id).into();
            }
            External::Sign { attempt_id_hex } => {
                let tx = adapter
                    .sign_original(
                        full_id(&attempt_id_hex)?,
                        key.as_deref().ok_or(WalletError::RecoveryGuarded)?,
                        native.as_ref(),
                    )
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(tx).into();
            }
            External::Submit { attempt_id_hex } => {
                let tx = adapter
                    .submit_original(full_id(&attempt_id_hex)?, native.as_ref())
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(tx).into();
            }
            External::Query { attempt_id_hex } => {
                response["canonical_charge"] = serde_json::to_value(
                    adapter
                        .query_original(full_id(&attempt_id_hex)?)
                        .map_err(external_boundary_error)?,
                )
                .map_err(|_| WalletError::Artifact)?;
            }
            External::ContinueOriginal { attempt_id_hex } => {
                let tx = adapter
                    .continue_original(full_id(&attempt_id_hex)?, native.as_ref())
                    .map_err(external_boundary_error)?;
                response["transaction_id_hex"] = hex::encode(tx).into();
            }
            External::VerifyDelivery {
                transaction_id_hex,
                action,
            } => {
                response["checked_delivery"] = serde_json::to_value(
                    adapter
                        .verify_delivery(full_id(&transaction_id_hex)?, action)
                        .map_err(external_boundary_error)?,
                )
                .map_err(|_| WalletError::Artifact)?;
            }
            External::TrackFunding { transaction_id_hex } => {
                adapter
                    .track_funding(full_id(&transaction_id_hex)?)
                    .map_err(external_boundary_error)?;
                response["external_funding_checked"] = true.into();
            }
            External::Observe => {
                if let Some(observed) = adapter.scan_preimages().map_err(external_boundary_error)? {
                    response["observed_preimage_transaction_id_hex"] =
                        hex::encode(observed.transaction).into();
                }
            }
            External::Abort => {
                use crate::swap_owner::AbortDecision;
                use cec_swap_base::nam::ExternalAbortState;
                let native = native.as_ref().ok_or(WalletError::History)?;
                let external = adapter.observe_abort().map_err(external_boundary_error)?;
                native
                    .check_observation(approved.intent().terms)
                    .map_err(external_boundary_error)?;
                let consumed = native
                    .current_consumption()
                    .map_err(external_boundary_error)?;
                let decision = if consumed.is_some() {
                    AbortDecision::NativeResolved
                } else if external.locally_known_exposure
                    || matches!(
                        &external.state,
                        ExternalAbortState::ExposedRequiresProtectiveResolution
                            | ExternalAbortState::Claimed
                            | ExternalAbortState::ClaimCredit
                    )
                {
                    AbortDecision::ProtectiveResolutionRequired
                } else {
                    match &external.state {
                        ExternalAbortState::Absent => AbortDecision::NativeOnlyFunded,
                        ExternalAbortState::FundedWithoutLocallyKnownExposure => {
                            AbortDecision::BothFundedWithoutLocallyKnownExposure
                        }
                        ExternalAbortState::Refunded | ExternalAbortState::RefundCredit => {
                            AbortDecision::ExternalRefundedNativeRefundPending
                        }
                        ExternalAbortState::ExposedRequiresProtectiveResolution
                        | ExternalAbortState::Claimed
                        | ExternalAbortState::ClaimCredit => {
                            AbortDecision::ProtectiveResolutionRequired
                        }
                    }
                };
                response["abort_observation"] = serde_json::json!({
                    "decision": decision,
                    "native_funding_transaction_id_hex": hex::encode(native.transaction()),
                    "native_escrow_commitment_hex": hex::encode(trade.escrow),
                    "native_consumption_hex": hex::encode(trade.consumption),
                    "native_verified_height": native_height,
                    "native_consensus_time": native.native_time(),
                    "native_refund_after": approved.intent().refund_after,
                    "native_refund_mature": native.native_time() >= approved.intent().refund_after,
                    "native_consumed_by_transaction_id_hex": consumed.map(hex::encode),
                    "external": external,
                    "financial_effects": false
                });
            }
            External::Status => {
                response["residual_allowance"] = adapter
                    .residual_allowance()
                    .map_err(external_boundary_error)?
                    .to_string()
                    .into();
                if adapter.is_native_eth() {
                    response["eth_credit"] = serde_json::to_value(
                        adapter
                            .observe_eth_credit()
                            .map_err(external_boundary_error)?,
                    )
                    .map_err(|_| WalletError::Artifact)?;
                }
            }
        }
        response["attempt_ids_hex"] = serde_json::to_value(
            adapter
                .attempt_ids()
                .into_iter()
                .map(hex::encode)
                .collect::<Vec<_>>(),
        )
        .map_err(|_| WalletError::Artifact)?;
        response["possibly_exposed"] = adapter.possibly_exposed().into();
        response["accounting"] = serde_json::to_value(
            [
                adapter.accounting(cec_swap_base::nam::FeeClass::Funding),
                adapter.accounting(cec_swap_base::nam::FeeClass::Claim),
                adapter.accounting(cec_swap_base::nam::FeeClass::Refund),
                adapter.accounting(cec_swap_base::nam::FeeClass::Withdrawal),
            ]
            .into_iter()
            .collect::<cec_swap_core::Result<Vec<_>>>()
            .map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        let mut result = RuntimeResponse::new(ResponseStatus::Observed);
        result.swap = Some(response);
        Ok(result)
    }
    fn recovered_monitor_authority(&mut self) -> Result<crate::swap_monitor::RecoveredAuthority> {
        self.wallet.store.check_native_writable()?;
        let head = self.wallet.store.joint_head()?;
        let authority = head
            .publication_authority()
            .ok_or(WalletError::RecoveryGuarded)?;
        authority
            .check_retained_epoch(head.keyring_directory())
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if authority.generation() <= 1 {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(crate::swap_monitor::RecoveredAuthority {
            wallet: head
                .wallet_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            pair: authority
                .pair_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            generation: authority.generation(),
            session: authority.session(),
        })
    }
    fn check_monitor_successor(&mut self, row: &crate::swap_monitor::MonitorData) -> Result<()> {
        if row.retained_completion.is_some()
            || row.completion.is_some()
            || row.recovery_completion.is_some()
        {
            return self.check_monitor_completion(row);
        }
        let Some(grant) = &row.successor else {
            return Ok(());
        };
        if grant.authority != self.recovered_monitor_authority()?
            || grant.local_remaining().is_none()
            || self
                .config
                .observation_deadline
                .is_none_or(|deadline| deadline <= Instant::now())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let path =
            std::env::var_os("CEC_SWAPS_S08_C1_SUPPLEMENT").ok_or(WalletError::RecoveryGuarded)?;
        let metadata = std::fs::metadata(&path).map_err(|_| WalletError::RecoveryGuarded)?;
        if !metadata.is_file() || metadata.len() > 65536 {
            return Err(WalletError::RecoveryGuarded);
        }
        let raw = std::fs::read(path).map_err(|_| WalletError::RecoveryGuarded)?;
        let value: serde_json::Value =
            serde_json::from_slice(&raw).map_err(|_| WalletError::RecoveryGuarded)?;
        let digest: Id = Sha256::digest(&raw).into();
        let expected = &value["expected"];
        let trade = self.wallet.store.swap_trade(&row.trade)?;
        if expected["trade_id_hex"].as_str() != Some(hex::encode(row.trade).as_str())
            || expected["command_id_hex"].as_str() != Some(hex::encode(row.policy.command).as_str())
            || expected["native_command_hex"].as_str()
                != Some(hex::encode(row.native_command).as_str())
            || expected["original_policy_digest_hex"].as_str()
                != Some(hex::encode(row.policy_digest).as_str())
            || expected["approval_id_hex"].as_str()
                != Some(hex::encode(row.policy.approval).as_str())
            || expected["owner_hex"].as_str() != Some(hex::encode(row.policy.owner).as_str())
            || expected["escrow_hex"].as_str() != Some(hex::encode(trade.escrow).as_str())
            || expected["consumption_hex"].as_str() != Some(hex::encode(trade.consumption).as_str())
            || expected["original_bob_fee_nullifier_hex"].as_str()
                != Some(hex::encode(grant.fee_nullifier).as_str())
            || digest != grant.supplement
            || value["schema"] != "cec-swaps-s08-c1-local-supplement-v1"
            || value["start_unix"].as_u64() != Some(grant.bounds.start_unix)
            || value["action_deadline_unix"].as_u64() != Some(grant.bounds.deadline_unix)
            || value["started_monotonic_ns"].as_u64() != Some(grant.started_monotonic_ns)
            || value["action_deadline_monotonic_ns"].as_u64()
                != Some(grant.action_deadline_monotonic_ns)
            || value["boot_id"].as_str() != Some(grant.boot_id.as_str())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn check_monitor_completion(&mut self, row: &crate::swap_monitor::MonitorData) -> Result<()> {
        let mut protected = None;
        let retained = if row.retained_completion.is_some() {
            let retained = self
                .wallet
                .store
                .pndr_swap_retained_candidate_completion(&row.native_command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            protected = self
                .wallet
                .store
                .pndr_swap_protected_candidate_completion(&row.native_command)?;
            let prior = protected
                .as_ref()
                .map_or(&retained.completion, |row| &row.completion);
            let readiness =
                if protected.is_some() && row.retained_completion.as_ref() != Some(prior) {
                    self.wallet
                        .store
                        .pndr_swap_protected_readiness_completion(&row.native_command)?
                } else {
                    None
                };
            let prior = readiness.as_ref().map_or(prior, |row| &row.completion);
            let release = if readiness.is_some() && row.retained_completion.as_ref() != Some(prior)
            {
                self.wallet
                    .store
                    .pndr_swap_protected_release_completion(&row.native_command)?
            } else {
                None
            };
            let prior = release.as_ref().map_or(prior, |row| &row.completion);
            let handover = if release.is_some() && row.retained_completion.as_ref() != Some(prior) {
                self.wallet
                    .store
                    .pndr_swap_protected_handover_completion(&row.native_command)?
            } else {
                None
            };
            let effective = handover.as_ref().map_or(prior, |row| &row.completion);
            if row.retained_completion.as_ref() != Some(effective)
                || retained.trade != row.trade
                || retained.command != row.policy.command
                || retained.native_command != row.native_command
                || self.owner_recovery.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let outbox = self
                .wallet
                .store
                .pndr_outbox(&row.native_command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if outbox.tx != retained.transaction
                || self
                    .view
                    .applied(&outbox.tx)
                    .map_err(|_| WalletError::History)?
                    .is_some()
                || self
                    .wallet
                    .store
                    .state_data(&outbox.tx)?
                    .ok_or(WalletError::Artifact)?
                    .state
                    != crate::wallet_store::CurrentState::Pending
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let intent = self.wallet.store.intent_data(&row.native_command)?;
            let trade = self.wallet.store.swap_trade(&row.trade)?;
            if self
                .view
                .spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_some()
                || intent.inputs.iter().any(|nf| {
                    self.view.spend(nf).map_or(true, |spent| spent.is_some())
                        || self.wallet.store.lock_data(nf).map_or(true, |lock| {
                            lock.is_none_or(|lock| lock.original != outbox.tx)
                        })
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            Some(retained)
        } else {
            if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").is_some()
                || std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT").is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            None
        };
        if let Some(operational) = &row.operational_completion {
            // The original outbox/C/N/locks and complete predecessor lineage
            // above remain mandatory. Only the new contained time is selected.
            if retained.is_none() || protected.is_none() {
                return Err(WalletError::RecoveryGuarded);
            }
            let selected = claim_continuation::load_selected_operational_runtime()?
                .ok_or(WalletError::RecoveryGuarded)?;
            let (current, lease, run3, run4, run5, further) = self
                .wallet
                .store
                .pndr_swap_operational_effect_data(&row.native_command)?;
            let current = current.ok_or(WalletError::RecoveryGuarded)?;
            if &current != operational {
                return Err(WalletError::RecoveryGuarded);
            }
            if lease != row.operational_effect_lease
                || run3 != row.operational_effect_lease_run3
                || run4 != row.operational_effect_lease_run4
                || run5 != row.operational_effect_lease_run5
                || further != row.operational_further_leases
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let current_lease = further
                .last()
                .or(run5.as_ref())
                .or(run4.as_ref())
                .or(run3.as_ref())
                .or(lease.as_ref());
            let grant = current_lease.map_or(&current.completion, |lease| &lease.completion);
            self.wallet.store.check_operational_completion_with_grant(
                &current,
                grant,
                &mut self.view,
                &selected.permit,
            )?;
            let claim = selected.permit.original_claim();
            let trade = self.wallet.store.swap_trade(&row.trade)?;
            let previous = row.successor.as_ref().ok_or(WalletError::RecoveryGuarded)?;
            if grant.authority != self.recovered_monitor_authority()?
                || grant.local_remaining().is_none()
                || self
                    .config
                    .observation_deadline
                    .is_none_or(|d| d <= Instant::now())
                || row.native_command != claim.native_command
                || row.policy.command != claim.command
                || row.trade != claim.trade
                || trade.escrow != claim.escrow
                || trade.consumption != claim.consumption
                || previous.fee_nullifier != claim.fee_nullifier
            {
                return Err(WalletError::RecoveryGuarded);
            }
            self.config
                .swap_original_continuation
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .operational_s08_clock(&current, current_lease)?;
            return Ok(());
        }
        let grant = row
            .retained_completion
            .as_ref()
            .or(row.recovery_completion.as_ref())
            .or(row.completion.as_ref())
            .ok_or(WalletError::RecoveryGuarded)?;
        let (supplement_env, schema) = if protected.is_some() {
            ("", claim_continuation::S08_PROTECTED_CLOCK_SCHEMA)
        } else if retained.is_some() {
            if std::env::vars_os().any(|(name, _)| {
                let name = name.to_string_lossy();
                [
                    "CEC_SWAPS_S08_C1_",
                    "CEC_SWAPS_S08_C2_",
                    "CEC_SWAPS_S08_C2R_",
                    "CEC_SWAPS_S08_STARTUP_REISSUE_",
                    "CEC_SWAPS_S08_UNIT2_",
                    "CEC_SWAPS_S08_UNIT3_",
                    "CEC_SWAPS_S08_UNIT4_",
                ]
                .iter()
                .any(|prefix| name.starts_with(prefix))
            }) {
                return Err(WalletError::RecoveryGuarded);
            }
            (
                "CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT",
                "cec-swaps-s08-retained-completion-local-supplement-v1",
            )
        } else if row.recovery_completion.is_some()
            && std::env::var_os("CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT").is_some()
        {
            (
                "CEC_SWAPS_S08_UNIT4_COMPLETION_SUPPLEMENT",
                "cec-swaps-s08-unit4-completion-allowance-local-supplement-v1",
            )
        } else if row.recovery_completion.is_some()
            && std::env::var_os("CEC_SWAPS_S08_UNIT4_SUPPLEMENT").is_some()
        {
            (
                "CEC_SWAPS_S08_UNIT4_SUPPLEMENT",
                "cec-swaps-s08-unit4-local-supplement-v1",
            )
        } else if row.recovery_completion.is_some()
            && std::env::var_os("CEC_SWAPS_S08_UNIT3_SUPPLEMENT").is_some()
        {
            (
                "CEC_SWAPS_S08_UNIT3_SUPPLEMENT",
                "cec-swaps-s08-unit3-local-supplement-v1",
            )
        } else if row.recovery_completion.is_some()
            && std::env::var_os("CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT").is_some()
        {
            (
                "CEC_SWAPS_S08_STARTUP_REISSUE_SUPPLEMENT",
                "cec-swaps-s08-c2r-startup-reissue-local-supplement-v1",
            )
        } else if row.recovery_completion.is_some() {
            (
                "CEC_SWAPS_S08_C2R_SUPPLEMENT",
                "cec-swaps-s08-c2r-local-supplement-v1",
            )
        } else {
            (
                "CEC_SWAPS_S08_C2_SUPPLEMENT",
                "cec-swaps-s08-c2-local-supplement-v1",
            )
        };
        if grant.authority != self.recovered_monitor_authority()?
            || grant.local_remaining().is_none()
            || self
                .config
                .observation_deadline
                .is_none_or(|deadline| deadline <= Instant::now())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let (value, digest) = if protected.is_some() {
            // The authenticated time row cannot itself authorize resubmission.
            // Only this actor's consumed exact-original capability can use it.
            let value = self
                .config
                .swap_original_continuation
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?
                .protected_s08_clock(grant)?;
            (value, grant.supplement)
        } else {
            let path = std::env::var_os(supplement_env).ok_or(WalletError::RecoveryGuarded)?;
            let metadata = std::fs::metadata(&path).map_err(|_| WalletError::RecoveryGuarded)?;
            if !metadata.is_file() || metadata.len() > 65536 {
                return Err(WalletError::RecoveryGuarded);
            }
            let raw = std::fs::read(path).map_err(|_| WalletError::RecoveryGuarded)?;
            let value = serde_json::from_slice(&raw).map_err(|_| WalletError::RecoveryGuarded)?;
            (value, Sha256::digest(&raw).into())
        };
        if let Some(retained) = retained.as_ref().filter(|_| protected.is_none()) {
            let root = std::path::Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
            let selection_path = root.join("s08-retained-completion-selection.json");
            if std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SELECTION").as_deref()
                != Some(selection_path.as_os_str())
                || std::env::var_os("CEC_SWAPS_S08_RETAINED_COMPLETION_SUPPLEMENT").as_deref()
                    != Some(
                        root.join("s08-retained-completion-started.json")
                            .as_os_str(),
                    )
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let selected_meta =
                std::fs::metadata(&selection_path).map_err(|_| WalletError::RecoveryGuarded)?;
            if !selected_meta.is_file() || selected_meta.len() > 1 << 20 {
                return Err(WalletError::RecoveryGuarded);
            }
            let selected_raw =
                std::fs::read(selection_path).map_err(|_| WalletError::RecoveryGuarded)?;
            let selected: serde_json::Value =
                serde_json::from_slice(&selected_raw).map_err(|_| WalletError::RecoveryGuarded)?;
            if selected["schema"] != "cec-swaps-s08-retained-completion-selection-v1"
                || selected["mode"] != "ORDINARY_RETAINED_OUTBOX_ONLY"
                || selected["scope"] != "RETAINED_PROVED_ORIGINAL_TIME_ONLY"
                || selected["offline_complete"] != true
                || selected["root"] != root.to_string_lossy().as_ref()
                || value["scope"] != selected["scope"]
                || value["selection_sha256"] != hex::encode(Sha256::digest(&selected_raw))
                || value["expected_consumed_grant_digest_hex"]
                    != hex::encode(retained.consumed_unit4_grant_digest)
                || value["expected"] != selected["context"]["expected"]
            {
                return Err(WalletError::RecoveryGuarded);
            }
            for key in [
                "owner_decision_sha256",
                "time_owner_decision_sha256",
                "original_selection_sha256",
                "prior_supplement_sha256",
                "financial_owner_decision_sha256",
                "prior_time_owner_decision_sha256",
                "expected_consumed_grant_digest_hex",
                "stopped_state_sha256",
            ] {
                if value[key] != selected[key] {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        let expected = &value["expected"];
        let previous = row.successor.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let trade = self.wallet.store.swap_trade(&row.trade)?;
        if digest != grant.supplement
            || value["schema"] != schema
            || !claim_continuation::completion_clock_interval_matches(
                &value,
                grant,
                protected.is_some() && value["handover_time_amendment"] == true,
            )
            || expected["trade_id_hex"].as_str() != Some(hex::encode(row.trade).as_str())
            || expected["command_id_hex"].as_str() != Some(hex::encode(row.policy.command).as_str())
            || expected["native_command_hex"].as_str()
                != Some(hex::encode(row.native_command).as_str())
            || expected["original_policy_digest_hex"].as_str()
                != Some(hex::encode(row.policy_digest).as_str())
            || expected["approval_id_hex"].as_str() != Some(hex::encode(trade.approval).as_str())
            || expected["owner_hex"].as_str() != Some(hex::encode(trade.owner).as_str())
            || expected["escrow_hex"].as_str() != Some(hex::encode(trade.escrow).as_str())
            || expected["consumption_hex"].as_str() != Some(hex::encode(trade.consumption).as_str())
            || expected["original_bob_fee_nullifier_hex"].as_str()
                != Some(hex::encode(previous.fee_nullifier).as_str())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    fn check_original_preproof_reservation(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<()> {
        self.check_original_reservation(row, false)
    }
    fn check_original_recovery_reservation(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<()> {
        self.check_original_reservation(row, true)
    }
    fn check_original_reservation(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
        recovery: bool,
    ) -> Result<()> {
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&row.policy.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        row.check_original_operation(&operation, self.contact.own_root)?;
        if !row.issued
            || self
                .wallet
                .pndr_owner_proof_dispatched(row.native_command)?
                != recovery
            || self
                .wallet
                .store
                .pndr_outbox(&row.native_command)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if recovery {
            if !self.wallet.store.swap_exposed(&row.native_command)? {
                return Err(WalletError::RecoveryGuarded);
            }
            self.wallet
                .store
                .pndr_swap_claim_recovery_binding(row.policy.command, row.native_command)?;
        }
        let request = self
            .wallet
            .store
            .pndr_send_request(&row.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let plan = request.swap.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        let intent = self.wallet.store.intent_data(&row.native_command)?;
        let trade = self.wallet.store.check_swap_reservation(&intent, plan)?;
        let previous = row.successor.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        if intent.inputs != vec![previous.fee_nullifier]
            || self
                .view
                .spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let note = self
            .wallet
            .store
            .nam_note(&previous.fee_nullifier)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if note.commitment != previous.fee_note {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &intent.inputs {
            if self
                .view
                .spend(nf)
                .map_err(|_| WalletError::History)?
                .is_some()
                || self
                    .wallet
                    .store
                    .lock_data(nf)?
                    .is_none_or(|lock| lock.original != row.native_command)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        // Rebuild only the original saved witnesses. This does not select new
        // inputs or dispatch a proof; it refuses a stale root or crossed lock.
        drop(
            self.wallet
                .pndr_rebuild_nam_inputs(&mut self.view, &intent)?,
        );
        Ok(())
    }
    fn associate_monitor_public_knowledge(&mut self, trade: Id) -> Result<RuntimeResponse> {
        if self.frozen() || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        self.wallet.store.check_native_writable()?;
        let retained = self.wallet.store.swap_trade(&trade)?;
        self.observed_external_preimage(&retained)?;
        let row = self
            .wallet
            .store
            .swap_monitor(&trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet
            .store
            .swap_public_preimage(&row.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.monitor_response(&row)
    }
    fn complete_swap_monitor(
        &mut self,
        trade: Id,
        grant: crate::swap_monitor::CompletionGrant,
    ) -> Result<RuntimeResponse> {
        if self.frozen() || self.policy.paused || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        let c1 = self
            .wallet
            .store
            .swap_monitor_successor(&trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        grant.check_c1(&c1)?;
        let row = if let Some(row) = self.wallet.store.swap_monitor_completion(&trade)? {
            if row.completion.as_ref() != Some(&grant) {
                return Err(WalletError::RecoveryGuarded);
            }
            row
        } else {
            c1.complete_request(grant)?
        };
        self.check_monitor_completion(&row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline =
            self.owner_history_deadline()?;
        self.services
            .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        if !self.reconcile_monitor_original(&row)? {
            return Err(WalletError::RecoveryGuarded);
        }
        let now = self.services.trusted_now()?;
        let creation = self
            .wallet
            .store
            .pndr_send_request(&row.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet.pndr_validate_saved_creation(&creation, now)?;
        self.wallet.refresh_view(&mut self.view)?;
        self.check_original_preproof_reservation(&row)?;
        if self
            .wallet
            .store
            .swap_public_preimage(&row.native_command)?
            .is_none()
            || self
                .wallet
                .pndr_claim_reveal_deadline(&self.view, row.native_command, now)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let capacity = self.services.preflight_full_workflow(
            &mut self.wallet,
            row.native_command,
            self.services.send_publication_bound(),
        )?;
        if !capacity.service_credit_authorization_verified {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_monitor_completion(&row)?;
        self.persist_swap_monitor(&row)?;
        let mut response = self.monitor_response(&row)?;
        response.swap.as_mut().ok_or(WalletError::Artifact)?["monitor"]["service_authority"] = serde_json::json!({
            "required_until_unix":self.services.config.required_until,"verified_at_unix":self.services.trusted_now()?,
            "service_credit_authorization_verified":true,"native_publications_observed":capacity.native_publications_observed,
            "native_publications_planned":capacity.native_publications_planned});
        Ok(response)
    }
    fn monitor_swap_claim_recovery_check(
        &mut self,
        trade: Id,
        completion: crate::swap_monitor::CompletionGrant,
        prior: Id,
    ) -> Result<RuntimeResponse> {
        if self.frozen()
            || self.policy.paused
            || self.owner_recovery.is_some()
            || !self.view.network_descriptor().swaps_s08_local()
        {
            return Err(WalletError::Busy);
        }
        let row = proof_stage("RECOVERY_CHECK_PROJECTION", || {
            self.wallet
                .store
                .swap_claim_recovery_projection(trade, prior, &completion)
        })?;
        self.check_monitor_completion(&row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline =
            self.owner_history_deadline()?;
        proof_stage("RECOVERY_CHECK_HISTORY", || {
            self.services
                .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)
        })?;
        if !proof_stage("RECOVERY_CHECK_RECONCILE", || {
            self.reconcile_monitor_original(&row)
        })? {
            return Err(WalletError::RecoveryGuarded);
        }
        let creation = self
            .wallet
            .store
            .pndr_send_request(&row.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet
            .pndr_check_saved_creation(&creation, self.services.trusted_now()?)?;
        proof_stage("RECOVERY_CHECK_RESERVATION", || {
            self.check_original_recovery_reservation(&row)
        })?;
        let capacity = proof_stage("RECOVERY_CHECK_SERVICE", || {
            self.services.preflight_full_workflow(
                &mut self.wallet,
                row.native_command,
                self.services.send_publication_bound(),
            )
        })?;
        if !capacity.service_credit_authorization_verified {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_monitor_completion(&row)?;
        let mut response = proof_stage("RECOVERY_CHECK_RESPONSE", || self.monitor_response(&row))?;
        let binding = proof_stage("RECOVERY_CHECK_BINDING", || {
            self.wallet
                .store
                .pndr_swap_claim_recovery_binding(row.policy.command, row.native_command)
        })?;
        let monitor = &mut response.swap.as_mut().ok_or(WalletError::Artifact)?["monitor"];
        monitor["recovery_completion"] =
            serde_json::to_value(&completion).map_err(|_| WalletError::Artifact)?;
        monitor["prior_completion_digest_hex"] = hex::encode(prior).into();
        monitor["proof_recovery_binding"] =
            serde_json::to_value(binding).map_err(|_| WalletError::Artifact)?;
        monitor["recovery_reservations_valid"] = true.into();
        monitor["service_authority"] = serde_json::json!({"required_until_unix":self.services.config.required_until,
            "verified_at_unix":self.services.trusted_now()?,"service_credit_authorization_verified":true,
            "native_publications_observed":capacity.native_publications_observed,"native_publications_planned":capacity.native_publications_planned});
        Ok(response)
    }
    fn reconcile_monitor_original(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<bool> {
        proof_stage("RECONCILE_SWAP_AUDIT", || {
            self.wallet.store.audit_swap_owner()
        })?;
        let mut cursor = None;
        let mut examined = 0usize;
        loop {
            let operations = self.wallet.store.pndr_workflow_operations(cursor, 32)?;
            let count = operations.len();
            examined += count;
            if examined > 4096 {
                return Err(WalletError::Limit);
            }
            for operation in operations {
                cursor = Some(operation.command);
                if operation.command == row.policy.command {
                    row.check_original_operation(&operation, self.contact.own_root)?;
                }
                if operation
                    .swap()
                    .is_some_and(|plan| plan.trade == row.trade && plan.branch == 2)
                    && operation.command != row.policy.command
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            if count < 32 {
                break;
            }
        }
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&row.policy.command)?;
        let request = self.wallet.store.pndr_send_request(&row.native_command)?;
        let outbox = self.wallet.store.pndr_outbox(&row.native_command)?;
        if (request.is_some() || outbox.is_some()) && operation.is_none() {
            return Err(WalletError::History);
        }
        if let Some(operation) = operation {
            // Exact original query authenticates inclusion but never queues work.
            self.swap_response(ResponseStatus::Observed, &operation)?;
            return Ok(true);
        }
        let trade = self.wallet.store.swap_trade(&row.trade)?;
        let winner = self
            .view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?;
        row.may_issue_original(false, winner)?;
        Ok(false)
    }
    fn check_monitor_fee(&mut self, row: &crate::swap_monitor::MonitorData) -> Result<()> {
        if let Some(grant) = &row.successor {
            let note = self
                .wallet
                .store
                .nam_note(&grant.fee_nullifier)?
                .ok_or(WalletError::RecoveryGuarded)?;
            let opening = note.opening()?;
            if note.commitment != grant.fee_note
                || opening.asset != cec_nam::note::NATIVE
                || opening.amount < row.policy.fee
                || self.wallet.store.lock_data(&grant.fee_nullifier)?.is_some()
                || self
                    .view
                    .spend(&grant.fee_nullifier)
                    .map_err(|_| WalletError::History)?
                    .is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            drop(
                self.wallet
                    .pndr_nam_eligible_data(&mut self.view, grant.fee_nullifier)?,
            );
        }
        Ok(())
    }
    fn succeed_swap_monitor(
        &mut self,
        trade: Id,
        grant: crate::swap_monitor::SuccessorGrant,
    ) -> Result<RuntimeResponse> {
        if self.frozen() || self.policy.paused || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        let original = self
            .wallet
            .store
            .swap_monitor_original(&trade)?
            .ok_or(WalletError::RecoveryGuarded)?;
        grant.check_original(&original)?;
        if let Some(current) = self.wallet.store.swap_monitor_successor(&trade)? {
            if current.successor.as_ref() != Some(&grant) {
                return Err(WalletError::RecoveryGuarded);
            }
            self.check_monitor_successor(&current)?;
            return self.monitor_response(&current);
        }
        let row = original.succeed(grant)?;
        row.check(&self.wallet.store.swap_trade(&trade)?)?;
        self.check_monitor_successor(&row)?;
        let now = self.services.trusted_now()?;
        if !row.permits_action(now, self.view.height())
            || self
                .config
                .observation_deadline
                .is_none_or(|deadline| deadline <= Instant::now())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let deadline =
            self.owner_history_deadline()?;
        self.services
            .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        let existing = self.reconcile_monitor_original(&row)?;
        let retained = self.wallet.store.swap_trade(&trade)?;
        let winner = self
            .view
            .spend(&retained.consumption)
            .map_err(|_| WalletError::History)?;
        if winner.is_none() && !existing {
            self.check_monitor_fee(&row)?;
        }
        self.check_monitor_successor(&row)?;
        self.persist_swap_monitor(&row)?;
        self.monitor_response(&row)
    }
    /// A scheduler admission cannot outlive its independent policy bounds.
    /// Existing uncertain operations remain retained and queryable on refusal.
    fn monitor_operation_deadline(
        &mut self,
        operation: &WorkflowOperation,
    ) -> Result<Option<Instant>> {
        if let Some(deadline) = self
            .config
            .swap_original_continuation
            .as_ref()
            .and_then(|selected| selected.s18_effect_deadline())
        {
            if Instant::now() >= deadline {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(Some(
                self.config
                    .observation_deadline
                    .map_or(deadline, |old| old.min(deadline)),
            ));
        }
        let Some(plan) = operation.swap().filter(|plan| plan.branch == 2) else {
            return Ok(None);
        };
        let Some(row) = self.wallet.store.swap_monitor(&plan.trade)? else {
            return Ok(None);
        };
        self.check_monitor_successor(&row)?;
        // Every enrolled original Claim stays bound, including a recovered
        // operation whose older monitor row predates its issued marker. Missing
        // successor history must fall back to refusal under the expired original.
        if operation.command != row.policy.command
            || operation.native_command != row.native_command
            || row.native_command != self.swap_native_command(&row.policy.command)
            || plan.fee != row.policy.fee
            || !row.permits_action(self.services.trusted_now()?, self.view.height())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let remaining = row
            .action_bounds()
            .deadline_unix
            .checked_sub(self.services.trusted_now()?)
            .filter(|seconds| *seconds > 0)
            .ok_or(WalletError::RecoveryGuarded)?;
        let remaining = row
            .local_action_remaining()
            .ok_or(WalletError::RecoveryGuarded)?
            .min(Duration::from_secs(remaining));
        let deadline = Instant::now()
            .checked_add(remaining)
            .ok_or(WalletError::Limit)?;
        Ok(Some(
            self.config
                .observation_deadline
                .map_or(deadline, |parent| parent.min(deadline)),
        ))
    }
    fn persist_swap_monitor(&mut self, row: &crate::swap_monitor::MonitorData) -> Result<()> {
        if self.wallet.store.retain_swap_monitor(row)? {
            self.wallet.refresh_view(&mut self.view)?;
        }
        Ok(())
    }
    fn monitor_response(
        &mut self,
        row: &crate::swap_monitor::MonitorData,
    ) -> Result<RuntimeResponse> {
        if row.native_command != self.swap_native_command(&row.policy.command) {
            return Err(WalletError::RecoveryGuarded);
        }
        let operation = self
            .wallet
            .store
            .pndr_workflow_operation(&row.policy.command)?;
        let mut response = if let Some(operation) = operation {
            row.check_original_operation(&operation, self.contact.own_root)?;
            self.swap_response(ResponseStatus::Observed, &operation)?
        } else {
            RuntimeResponse::new(ResponseStatus::Observed)
        };
        let original = self
            .wallet
            .store
            .swap_monitor_original(&row.trade)?
            .ok_or(WalletError::History)?;
        let trade = self.wallet.store.swap_trade(&row.trade)?;
        let (approval, _) = trade.restore(
            &crate::swap_owner::native_context(&self.view)?,
            self.wallet.nam_owner()?.bytes(),
        )?;
        let first_reveal_before_unix = approval
            .reveal_before()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let successor_authority = self.recovered_monitor_authority().ok();
        let mut successor_fee_notes = Vec::new();
        let mut after = None;
        let mut examined = 0usize;
        while successor_authority.is_some() {
            let notes = self.wallet.store.nam_notes(after, 128)?;
            examined += notes.len();
            if examined > 4096 {
                return Err(WalletError::Limit);
            }
            for note in &notes {
                let opening = note.opening()?;
                if opening.asset == cec_nam::note::NATIVE
                    && opening.amount >= row.policy.fee
                    && self.wallet.store.lock_data(&note.nullifier)?.is_none()
                    && self
                        .view
                        .spend(&note.nullifier)
                        .map_err(|_| WalletError::History)?
                        .is_none()
                {
                    drop(
                        self.wallet
                            .pndr_nam_eligible_data(&mut self.view, note.nullifier)?,
                    );
                    successor_fee_notes.push(
                        serde_json::json!({"commitment_hex":hex::encode(note.commitment),
                        "nullifier_hex":hex::encode(note.nullifier),"amount":opening.amount}),
                    );
                }
            }
            if notes.len() < 128 {
                break;
            }
            after = notes.last().map(|note| note.nullifier);
        }
        let escrow_winner = self
            .view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?;
        let original_outbox = self.wallet.store.pndr_outbox(&row.native_command)?;
        let c1 = self.wallet.store.swap_monitor_successor(&row.trade)?;
        let binding_digests = self
            .wallet
            .store
            .swap_claim_binding_digests(&row.native_command)?;
        let fact = self
            .wallet
            .store
            .swap_public_preimage(&row.native_command)?;
        let exposed = self.wallet.store.swap_exposed(&row.native_command)?;
        let proof_dispatched = self
            .wallet
            .pndr_owner_proof_dispatched(row.native_command)?;
        let now = self.services.trusted_now()?;
        let public_preimage_eligibility = serde_json::json!({
            "classification":if fact.is_some(){"verified_public"}else if exposed{"native_dispatch_recorded"}else{"new_disclosure"},
            "fact_digest_hex":fact.as_ref().map(|fact|fact.digest().map(hex::encode)).transpose()?,
            "trade_id_hex":hex::encode(row.trade),"native_command_hex":hex::encode(row.native_command),
            "condition_hex":hex::encode(approval.intent().condition),"escrow_hex":hex::encode(trade.escrow),
            "consumption_hex":hex::encode(trade.consumption),"first_reveal_before_unix":first_reveal_before_unix,
            "new_disclosure":fact.is_none()&&!exposed,"proof_dispatched":proof_dispatched,
            "reveal_boundary_permits":fact.is_some()||exposed||now<first_reveal_before_unix});
        let creation = self.wallet.store.pndr_send_request(&row.native_command)?;
        let saved_policy_lifetimes = if let Some(creation) = creation.as_ref() {
            let valid = self.wallet.pndr_check_saved_creation(creation, now).is_ok();
            Some(
                serde_json::json!({"sender_until_unix":creation.sender_until,
                "recipient_until_unix":creation.legs.iter().map(|leg|leg.recipient.until).collect::<Vec<_>>(),
                "verified_at_unix":now,"valid":valid}),
            )
        } else {
            None
        };
        let reservations_valid = if creation.is_some() {
            Some(self.check_original_preproof_reservation(row).is_ok())
        } else {
            None
        };

        let (claim_recovery_consumed, claim_recovery_reissued) = self
            .wallet
            .store
            .pndr_swap_claim_recovery_presence(&row.native_command)?;
        let mut monitor = serde_json::json!({
            "policy_digest_hex":hex::encode(row.policy_digest),
            "original_progress_digest_hex":hex::encode(original.progress_digest()?),
            "original_ticks":original.ticks,
            "original_deadline_unix":original.policy.bounds.deadline_unix,
            "first_reveal_before_unix":first_reveal_before_unix,
            "successor":row.successor,
            "completion":row.completion,
            "recovery_completion":row.recovery_completion,
            "prior_completion_digest_hex":row.completion.as_ref().map(|grant|grant.digest().map(hex::encode)).transpose()?,
            "claim_recovery_consumed":claim_recovery_consumed,

            "c1_progress_digest_hex":c1.as_ref().map(|row|row.progress_digest().map(hex::encode)).transpose()?,
            "c1_grant_digest_hex":c1.as_ref().and_then(|row|row.successor.as_ref()).map(|grant|grant.digest().map(hex::encode)).transpose()?,
            "request_digest_hex":binding_digests.as_ref().map(|(request,_)|hex::encode(request)),
            "intent_digest_hex":binding_digests.as_ref().map(|(_,intent)|hex::encode(intent)),
            "public_preimage_eligibility":public_preimage_eligibility,
            "saved_policy_lifetimes":saved_policy_lifetimes,
            "reservations_valid":reservations_valid,
            // Only MonitorRecoveryCheck performs the full recovery preflight.
            "recovery_reservations_valid":null,
            "proof_dispatched":proof_dispatched,
            "service_authority":{"required_until_unix":self.services.config.required_until,"verification":"not_run"},

            "successor_authority":successor_authority,
            "successor_fee_notes":successor_fee_notes,
            "escrow_hex":hex::encode(trade.escrow),
            "consumption_hex":hex::encode(trade.consumption),
            "escrow_winner_hex":escrow_winner.map(hex::encode),
            "original_workflow_exists":self.wallet.store.pndr_workflow_operation(&row.policy.command)?.is_some(),
            "original_request_exists":self.wallet.store.pndr_send_request(&row.native_command)?.is_some(),
            "original_outbox_tx_hex":original_outbox.as_ref().map(|outbox|hex::encode(outbox.tx)),
            "mode":row.mode,"ticks":row.ticks,
            "max_ticks":row.policy.bounds.max_ticks,
            "next_due_unix":row.next_due_unix,
            "deadline_unix":row.action_bounds().deadline_unix,
            "max_height":row.action_bounds().max_height,
            "last_check_unix":row.last_check_unix,
            "last_verified_height":row.last_verified_height,
            "observation":row.observation,"issued":row.issued,
            "command_id":hex::encode(row.policy.command),
            "native_command_hex":hex::encode(row.native_command),
            "new_monetary_commands_allowed":1,
        });
        monitor["claim_recovery_reissued"] = serde_json::Value::Bool(claim_recovery_reissued);
        let value = response.swap.get_or_insert_with(|| {
            serde_json::json!({
                "trade_id_hex":hex::encode(row.trade),
            })
        });
        value["monitor"] = monitor;
        Ok(response)
    }
    fn swap_monitor_status(&mut self, trade: Id) -> Result<RuntimeResponse> {
        let row = self
            .wallet
            .store
            .swap_monitor(&trade)?
            .ok_or(WalletError::Request)?;
        let retained = self.wallet.store.swap_trade(&trade)?;
        row.check(&retained)?;
        self.monitor_response(&row)
    }
    fn enroll_swap_monitor(
        &mut self,
        policy: crate::swap_monitor::Policy,
    ) -> Result<RuntimeResponse> {
        if self.frozen() || self.policy.paused || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        self.wallet.store.check_native_writable()?;
        let trade = self.wallet.store.swap_trade(&policy.trade)?;
        policy.check(&trade)?;
        trade.restore(
            &crate::swap_owner::native_context(&self.view)?,
            self.wallet.nam_owner()?.bytes(),
        )?;
        // The original approval authenticates the independently pinned backend.
        // Enrollment never creates a financial journal or signing key.
        self.external_owner_inputs(&trade)?;
        let native_command = self.swap_native_command(&policy.command);
        let proposed = crate::swap_monitor::MonitorData::new(policy, native_command)?;
        if let Some(old) = self.wallet.store.swap_monitor_original(&trade.id)? {
            old.check(&trade)?;
            if !old.same_enrollment(&proposed) {
                return Err(WalletError::RecoveryGuarded);
            }
            return self.monitor_response(&old);
        }
        let now = self.services.trusted_now()?;
        if now >= proposed.policy.bounds.deadline_unix
            || self.view.height() > proposed.policy.bounds.max_height
            || self.config.observation_deadline.is_some_and(|deadline| {
                proposed.policy.bounds.deadline_unix.saturating_sub(now)
                    > deadline.saturating_duration_since(Instant::now()).as_secs()
            })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Reject competing pre-existing native Claim IDs before enrolling one.
        // The owner store remains the only operation/reservation authority.
        let mut cursor = None;
        let mut examined = 0usize;
        loop {
            let operations = self.wallet.store.pndr_workflow_operations(cursor, 32)?;
            let count = operations.len();
            examined += count;
            if examined > 4096 {
                return Err(WalletError::Limit);
            }
            for operation in operations {
                cursor = Some(operation.command);
                if operation.command == proposed.policy.command {
                    let plan = operation.swap().ok_or(WalletError::RecoveryGuarded)?;
                    if plan.trade != trade.id || plan.branch != 2 || plan.fee != proposed.policy.fee
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                }
                if operation
                    .swap()
                    .is_some_and(|p| p.trade == trade.id && p.branch == 2)
                    && operation.command != proposed.policy.command
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            if count < 32 {
                break;
            }
        }
        self.persist_swap_monitor(&proposed)?;
        self.monitor_response(&proposed)
    }
    fn set_swap_monitor(
        &mut self,
        trade: Id,
        mode: crate::swap_monitor::Mode,
    ) -> Result<RuntimeResponse> {
        if self.frozen() || self.owner_recovery.is_some() {
            return Err(WalletError::Busy);
        }
        self.wallet.store.check_native_writable()?;
        let mut row = self
            .wallet
            .store
            .swap_monitor(&trade)?
            .ok_or(WalletError::Request)?;
        row.check(&self.wallet.store.swap_trade(&trade)?)?;
        row.set_mode(mode)?;
        self.persist_swap_monitor(&row)?;
        self.monitor_response(&row)
    }
    fn tick_swap_monitor(&mut self, trade_id: Id) -> Result<RuntimeResponse> {
        use crate::swap_monitor::Observation;
        let mut row = self
            .wallet
            .store
            .swap_monitor(&trade_id)?
            .ok_or(WalletError::Request)?;
        let trade = self.wallet.store.swap_trade(&trade_id)?;
        row.check(&trade)?;
        if row.native_command != self.swap_native_command(&row.policy.command) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_monitor_successor(&row)?;
        let now = self.services.trusted_now()?;
        if self.frozen()
            || self.policy.paused
            || self.owner_recovery.is_some()
            || !row.due(now, self.view.height())
        {
            return self.monitor_response(&row);
        }
        self.wallet.store.check_native_writable()?;
        trade.restore(
            &crate::swap_owner::native_context(&self.view)?,
            self.wallet.nam_owner()?.bytes(),
        )?;
        row.begin_tick(now, self.view.height())?;
        self.persist_swap_monitor(&row)?;
        let result = self.run_swap_monitor_tick(&trade, &mut row);
        if result.is_err() {
            // UNKNOWN preserves prior financial state and exact reservations.
            row.observation = Observation::Unknown;
        }
        self.persist_swap_monitor(&row)?;
        let mut response = self.monitor_response(&row)?;
        if let Err(error) = result {
            response.status = ResponseStatus::Deferred;
            response.error_code = Some(code(&error));
        }
        Ok(response)
    }
    fn run_swap_monitor_tick(
        &mut self,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        row: &mut crate::swap_monitor::MonitorData,
    ) -> Result<()> {
        use crate::swap_monitor::Observation;
        let deadline =
            self.owner_history_deadline()?;
        self.services
            .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        row.last_verified_height = Some(self.view.height());
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_monitor_successor(row)?;
        if self.reconcile_monitor_original(row)? {
            row.complete(Observation::OriginalOperation);
            return Ok(());
        }
        if self
            .view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            row.complete(Observation::NativeResolved);
            return Ok(());
        }
        // One authenticated adapter observes and reconciles originals. Public
        // knowledge survives a later RPC failure without returning a secret.
        let observed = self.monitor_external_observation(trade)?;
        if !observed {
            row.complete(Observation::Waiting);
            return Ok(());
        }
        let preimage = self.observed_external_preimage(trade)?;
        // External discovery can take time. Reconcile current native winners
        // and the original command again immediately before durable issuance.
        let deadline =
            self.owner_history_deadline()?;
        self.services
            .refresh_swaps_history(&mut self.wallet, &mut self.view, deadline)?;
        row.last_verified_height = Some(self.view.height());
        if self.reconcile_monitor_original(row)? {
            row.complete(Observation::OriginalOperation);
            return Ok(());
        }
        if self
            .view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?
            .is_some()
        {
            row.complete(Observation::NativeResolved);
            return Ok(());
        }
        // Refresh/observation can consume the enrolled bounds. Recheck before
        // the only new monetary action; enrollment never extends the parent.
        self.check_monitor_successor(row)?;
        self.check_monitor_fee(row)?;
        if !row.permits_action(self.services.trusted_now()?, self.view.height()) {
            return Err(WalletError::RecoveryGuarded);
        }
        row.issued = true;
        self.persist_swap_monitor(row)?;
        self.accept_swap(
            hex::encode(row.policy.command),
            trade.id,
            2,
            row.policy.fee,
            Some(preimage),
            self.contact.own_root,
            None,
            None,
            None,
        )?;
        row.complete(Observation::OriginalOperation);
        Ok(())
    }
    /// One serialized owner-held DATA read. No adapter, reconciliation,
    /// discovery, scheduling or financial dispatcher is reachable from here.
    fn read_swap_financial_projection(
        &mut self,
        review: &mut crate::swap_presentation::Review,
    ) -> Result<()> {
        use crate::swap_presentation::{NativeCommand, NativeObservation, Receiving};
        let selection = self.view.selection_hash();
        self.wallet.store.check_joint_selection(selection)?;
        let guarded = self.frozen() || self.policy.paused;
        let mut observed = NativeObservation {
            height: self.view.height(),
            state_hash: self.view.state_hash(),
            guarded,
            resolution_transaction: None,
            commands_complete: true,
            commands: Vec::new(),
        };
        if let Some(id) = review.trade {
            let trade = self.wallet.store.swap_trade(&id)?;
            trade.restore(
                &crate::swap_owner::native_context(&self.view)?,
                self.wallet.nam_owner()?.bytes(),
            )?;
            if review.approval != Some(trade.approval)
                || trade.s09_origin.as_ref().is_none_or(|origin| {
                    origin.offer != review.offer
                        || review
                            .private
                            .as_ref()
                            .is_none_or(|p| p.terms != origin.terms)
                })
            {
                return Err(WalletError::History);
            }
            observed.resolution_transaction = self
                .view
                .spend(&trade.consumption)
                .map_err(|_| WalletError::History)?;
            // A single bounded page; truncation is explicit, never absence.
            let operations = self.wallet.store.pndr_workflow_operations(None, 32)?;
            observed.commands_complete = operations.len() < 32;
            for operation in operations {
                let Some(swap) = operation.swap().filter(|s| s.trade == id) else {
                    continue;
                };
                let outbox = self.wallet.store.pndr_outbox(&operation.native_command)?;
                let transaction = outbox.as_ref().map(|o| o.tx);
                let included_height = transaction
                    .map(|tx| {
                        self.view
                            .applied(&tx)
                            .map(|p| p.map(|(h, _)| h))
                            .map_err(|_| WalletError::History)
                    })
                    .transpose()?
                    .flatten();
                let receiving = if !guarded
                    && included_height.is_some()
                    && matches!(swap.branch, 2 | 3)
                {
                    match self.wallet.received_spendability(
                        &mut self.view,
                        &self.config.crypto,
                        transaction.ok_or(WalletError::History)?,
                    ) {
                        Ok(r) if r.included => Some(Receiving {
                            height: r.verified_height,
                            owned: u32::from(r.owned_output_count),
                            eligible_unlocked: u32::from(r.witness_verified_output_count),
                        }),
                        Ok(_)
                        | Err(WalletError::NotSynchronized | WalletError::RecoveryGuarded) => None,
                        Err(error) => return Err(error),
                    }
                } else {
                    None
                };
                observed.commands.push(NativeCommand {
                    command: operation.command,
                    native_command: operation.native_command,
                    branch: swap.branch,
                    selected_fee_atoms: swap.fee.to_string(),
                    transaction,
                    included_height,
                    historical_protection: outbox.is_some()
                        && self
                            .wallet
                            .store
                            .pndr_workflow_initial_protection(&operation.native_command)?,
                    receiving,
                });
            }
        }
        self.wallet.store.check_joint_selection(selection)?;
        review.native = Some(observed);
        Ok(())
    }

    fn swap_timeline_cut(&mut self, height: u64) -> Result<crate::native_swap_timeline::CecCut> {
        let (state_hash, block_hash, consensus_seconds) = if height == 0 {
            (
                self.view
                    .state_hash_at(0)
                    .map_err(|_| WalletError::History)?,
                None,
                None,
            )
        } else {
            let (state, block, time) = self
                .view
                .native_block_anchor_at(height)
                .map_err(|_| WalletError::History)?;
            (state, Some(block), time.and_then(|time| u64::try_from(time.seconds).ok()))
        };
        Ok(crate::native_swap_timeline::CecCut {
            height,
            state_hash,
            block_hash,
            consensus_seconds,
        })
    }

    fn swap_timeline_inclusion(
        &mut self,
        transaction: Id,
        height: u64,
    ) -> Result<crate::native_swap_timeline::CecInclusion> {
        let cut = self.swap_timeline_cut(height)?;
        let successor = if height < self.view.height() {
            Some(
                self.view
                    .native_block_hash_at(height + 1)
                    .map_err(|_| WalletError::History)?,
            )
        } else {
            None
        };
        Ok(crate::native_swap_timeline::CecInclusion {
            transaction,
            cut,
            successor,
        })
    }

    fn project_swap_original(
        &mut self,
        operation: &WorkflowOperation,
        guarded: bool,
    ) -> Result<crate::native_swap_timeline::CecOriginal> {
        use crate::native_swap_timeline::{CecOriginal, CecSwapAction, Receiving};
        let swap = operation.swap().ok_or(WalletError::History)?;
        let command = operation.native_command;
        let action = match swap.branch {
            1 => CecSwapAction::Fund,
            2 => CecSwapAction::Claim,
            3 => CecSwapAction::Refund,
            _ => return Err(WalletError::History),
        };
        let outbox = self.wallet.store.pndr_outbox(&command)?;
        let (inclusion, receiving) = if let Some(outbox) = &outbox {
            if let Some(height) = self
                .wallet
                .pndr_retained_inclusion_height(&mut self.view, outbox)?
            {
                let inclusion = self.swap_timeline_inclusion(outbox.tx, height)?;
                let receiving = if guarded || action == CecSwapAction::Fund {
                    None
                } else {
                    match self.wallet.received_spendability(
                        &mut self.view,
                        &self.config.crypto,
                        outbox.tx,
                    ) {
                        Ok(data) if data.included => Some(Receiving {
                            height: data.verified_height,
                            owned_outputs: data.owned_output_count,
                            unlocked_witness_verified_outputs: data.witness_verified_output_count,
                        }),
                        Ok(_)
                        | Err(WalletError::NotSynchronized | WalletError::RecoveryGuarded) => None,
                        Err(error) => return Err(error),
                    }
                };
                (Some(inclusion), receiving)
            } else {
                (None, None)
            }
        } else {
            (None, None)
        };
        Ok(CecOriginal {
            command: operation.command,
            native_command: command,
            action,
            fee_atoms: swap.fee.to_string(),
            prepared: self.wallet.store.pndr_send_request(&command)?.is_some(),
            proof_dispatched: self.wallet.pndr_owner_proof_dispatched(command)?,
            transaction: outbox.as_ref().map(|outbox| outbox.tx),
            acknowledged: self
                .wallet
                .store
                .pndr_submission_acknowledgment(&command, outbox.as_ref())?
                .is_some(),
            historical_protection: self
                .wallet
                .store
                .pndr_workflow_initial_protection(&command)?,
            possibly_exposed: action == CecSwapAction::Claim
                && self.wallet.store.swap_exposed(&command)?,
            inclusion,
            receiving,
        })
    }

    fn read_native_swap_original(
        &mut self,
        command_id: String,
        request_sha256_hex: String,
    ) -> Result<RuntimeResponse> {
        use crate::{native_swap_timeline::NativeOriginalObservation, swap_owner::Command as Swap};

        if !self.has_native_swap_selection() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selection = self.view.selection_hash();
        self.wallet.store.check_joint_selection(selection)?;
        let operation =
            match self
                .contact
                .retained_original(&mut self.wallet, &self.view, &command_id)
            {
                Ok(operation) => operation,
                Err(WalletError::UnknownOperation) => {
                    self.wallet.store.check_joint_selection(selection)?;
                    let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
                    response.command_id = Some(command_id);
                    response.error_code = Some(ResponseCode::QueryCommand);
                    return Ok(response);
                }
                Err(error) => return Err(error),
            };
        let swap = operation.swap().ok_or(WalletError::Request)?;
        // This host only admits reviewed originals. Historical plain Claim rows
        // do not establish that a ProtectiveClaim request was retained.
        if swap.reviewed_inputs.is_none()
            || operation.native_command != self.swap_native_command(&operation.command)
        {
            return Err(WalletError::Request);
        }
        let trade = self.wallet.store.swap_trade(&swap.trade)?;
        let context = crate::swap_owner::native_context(&self.view)?;
        trade.restore(&context, self.wallet.nam_owner()?.bytes())?;
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        {
            use cec_swap_core::nam_terms::SignedTerms;

            let selected = self
                .selected_bitcoin
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let (role, external) = selected.roster_scope()?;
            let terms = SignedTerms::from_canonical(
                &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
            )
            .map_err(|_| WalletError::History)?;
            if trade.role != role || terms.offer.terms.external != external {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let trade_id_hex = hex::encode(trade.id);
        let exact = match swap.branch {
            1 => Swap::Fund {
                admission: swap.admission,
                command_id: command_id.clone(),
                approval_id_hex: hex::encode(trade.approval),
                claimant_root_hex: swap
                    .delivery
                    .legs
                    .first()
                    .ok_or(WalletError::History)?
                    .payment
                    .root_hex
                    .clone(),
                fee: swap.fee,
            },
            2 => Swap::ProtectiveClaim {
                admission: swap.admission,
                command_id: command_id.clone(),
                trade_id_hex: trade_id_hex.clone(),
                fee: swap.fee,
            },
            3 => Swap::Refund {
                admission: swap.admission,
                command_id: command_id.clone(),
                trade_id_hex: trade_id_hex.clone(),
                fee: swap.fee,
            },
            _ => return Err(WalletError::History),
        };
        let request = RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Swap { operation: exact },
        };
        let raw = serde_json::to_vec(&request).map_err(|_| WalletError::Artifact)?;
        if hex::encode(Sha256::digest(&raw)) != request_sha256_hex {
            return Err(WalletError::Request);
        }
        let original =
            self.project_swap_original(&operation, self.frozen() || self.policy.paused)?;
        let observation = NativeOriginalObservation {
            retained: true,
            trade_id_hex,
            native_command_hex: hex::encode(operation.native_command),
            transaction_id_hex: original.transaction.map(hex::encode),
            original_stage: original.stage(),
            cut: self.swap_timeline_cut(self.view.height())?,
            original,
            request_sha256_hex,
        };
        self.wallet.store.check_joint_selection(selection)?;
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(command_id);
        response.swap = Some(serde_json::to_value(observation).map_err(|_| WalletError::Artifact)?);
        Ok(response)
    }

    fn read_native_swap_roster(&mut self) -> Result<RuntimeResponse> {
        #[cfg(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        ))]
        {
            use crate::native_swap_timeline::{OwnerSwapRoster, SwapTradeHandle};
            use cec_swap_core::nam_terms::SignedTerms;

            if !self.has_native_swap_selection() {
                return Err(WalletError::RecoveryGuarded);
            }
            let selection = self.view.selection_hash();
            self.wallet.store.check_joint_selection(selection)?;
            let selected = self
                .selected_bitcoin
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let (role, external) = selected.roster_scope()?;
            let native = crate::swap_owner::native_context(&self.view)?;
            let owner = self.wallet.nam_owner()?.bytes();
            let mut trades = Vec::new();
            for id in self.wallet.store.swap_trade_ids()? {
                let trade = self.wallet.store.swap_trade(&id)?;
                if trade.role != role {
                    continue;
                }
                let agreement = SignedTerms::from_canonical(
                    &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
                )
                .map_err(|_| WalletError::History)?;
                let terms = &agreement.offer.terms;
                if terms.external != external {
                    continue;
                }
                let (approved, _) = trade.restore(&native, owner)?;
                trades.push(SwapTradeHandle {
                    trade: id,
                    approval: trade.approval,
                    offer: trade.s09_origin.as_ref().map(|origin| origin.offer),
                    terms: approved.intent().terms,
                });
            }
            // Incomplete ancillary negotiation data may disable new exposure.
            // Authenticated monetary trade handles still carry the obligation.
            let (offers, offers_complete) = match self
                .wallet
                .store
                .swap_offer_roster(&native, role, &external)
            {
                Ok(offers) => (offers, true),
                Err(
                    WalletError::History
                    | WalletError::Limit
                    | WalletError::Artifact
                    | WalletError::Request,
                ) => (Vec::new(), false),
                Err(error) => return Err(error),
            };
            let roster = OwnerSwapRoster {
                native,
                role,
                offers,
                offers_complete,
                trades,
            };
            self.wallet.store.check_joint_selection(selection)?;
            if !roster.valid() {
                return Err(WalletError::History);
            }
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.swap = Some(serde_json::to_value(roster).map_err(|_| WalletError::Artifact)?);
            Ok(response)
        }
        #[cfg(not(all(
            feature = "wallet-accounts-candidate",
            feature = "pndr-local-network-candidate",
            target_os = "linux"
        )))]
        Err(WalletError::RecoveryGuarded)
    }

    fn read_swap_timeline(&mut self, id: Id) -> Result<RuntimeResponse> {
        use crate::native_swap_timeline::*;
        use cec_swap_core::nam_terms::{External, SignedTerms};

        if self.authority.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        let selection = self.view.selection_hash();
        self.wallet.store.check_joint_selection(selection)?;
        let trade = self.wallet.store.swap_trade(&id)?;
        let context = crate::swap_owner::native_context(&self.view)?;
        let (approved, _) = trade.restore(&context, self.wallet.nam_owner()?.bytes())?;
        let agreement = SignedTerms::from_canonical(
            &cec_api::decode(&trade.agreement, 32768).map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        let terms = &agreement.offer.terms;
        let External::Bitcoin {
            genesis,
            script_template,
        } = &terms.external
        else {
            return Err(WalletError::Network);
        };
        let guarded = self.frozen() || self.policy.paused;
        let signed_cut = self.swap_timeline_cut(self.view.height())?;
        let mut originals = Vec::new();
        let mut after = None;
        let mut originals_complete = false;
        'pages: for _ in 0..32 {
            let (operations, more) = self.wallet.store.pndr_workflow_operation_page(after, 32)?;
            after = operations.last().map(|operation| operation.command);
            for operation in operations {
                if !operation.swap().is_some_and(|swap| swap.trade == id) {
                    continue;
                }
                if originals.len() == 32 {
                    break 'pages;
                }
                originals.push(self.project_swap_original(&operation, guarded)?);
            }
            if !more {
                originals_complete = true;
                break;
            }
            if after.is_none() {
                return Err(WalletError::History);
            }
        }
        let participant_fund = if let Some(handoff) = self.wallet.store.swap_handoff(&id)? {
            let applied = self
                .view
                .applied(&handoff.tx)
                .map_err(|_| WalletError::History)?;
            if applied != Some((handoff.height, handoff.index)) {
                return Err(WalletError::History);
            }
            Some(self.swap_timeline_inclusion(handoff.tx, handoff.height)?)
        } else {
            None
        };
        let resolution_transaction = self
            .view
            .spend(&trade.consumption)
            .map_err(|_| WalletError::History)?;
        let refund_time_reached = self
            .view
            .consensus_time()
            .map(|time| !time.before_second(approved.intent().refund_after));
        let bitcoin = match self.read_bitcoin_swap_status(&trade, !guarded) {
            Ok(Some(status)) if &status.genesis == genesis => BitcoinTimeline::Retained(status),
            _ => BitcoinTimeline::Unknown,
        };
        let cec = CecTimeline {
            context,
            cut: signed_cut,
            observed_at: self.services.trusted_now().ok(),
            action_guarded: guarded,
            originals_complete,
            originals,
            participant_fund,
            resolution_transaction,
            refund_time_reached,
        };
        let timeline = SwapTimeline {
            trade: id,
            approval: trade.approval,
            offer: trade.s09_origin.as_ref().map(|origin| origin.offer),
            terms: approved.intent().terms,
            role: trade.role,
            native_asset: terms.native_asset,
            native_atoms: terms.native_atoms.to_string(),
            bitcoin_genesis: *genesis,
            bitcoin_script_template: *script_template,
            bitcoin_sats: terms.external_atoms.to_string(),
            fees: terms.fees.clone(),
            deadlines: SwapDeadlines {
                quote_expiry: terms.timing.quote_expiry,
                last_new_exposure: terms.timing.last_new_exposure,
                reveal_before: terms
                    .timing
                    .reveal_before(&terms.external)
                    .map_err(|_| WalletError::History)?,
                cec_refund_at: terms.timing.native_refund,
                bitcoin_refund_after_mtp: terms.timing.external_refund,
            },
            scope: ObservationScope::LocalOnlyCooperativeAvailability,
            cec,
            bitcoin,
        };
        self.wallet.store.check_joint_selection(selection)?;
        if !timeline.valid_for(id) {
            return Err(WalletError::History);
        }
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.swap = Some(serde_json::to_value(timeline).map_err(|_| WalletError::Artifact)?);
        Ok(response)
    }

    fn has_native_swap_selection(&self) -> bool {
        self.authority
            .as_ref()
            .is_some_and(|gate| gate.has_native_swap_selection())
    }

    fn check_fresh_swap_resolution(&mut self, trade: Id) -> Result<()> {
        let mut after = None;
        loop {
            let (operations, more) = self.wallet.store.pndr_workflow_operation_page(after, 32)?;
            if operations.iter().any(|operation| {
                operation
                    .swap()
                    .is_some_and(|swap| swap.trade == trade && matches!(swap.branch, 2 | 3))
            }) {
                return Err(WalletError::RecoveryGuarded);
            }
            if !more {
                return Ok(());
            }
            after = Some(operations.last().ok_or(WalletError::History)?.command);
        }
    }

    fn check_native_swap_action(
        &mut self,
        request: crate::native_swap_action_review::Request,
        command: Option<[u8; 16]>,
    ) -> Result<(
        crate::native_swap_action_review::Review,
        Option<zeroize::Zeroizing<Id>>,
    )> {
        use crate::native_swap_action_review::*;
        use cec_nam::{
            note::{FieldBytes, NATIVE},
            swap::Branch,
        };
        use cec_swap_core::nam_terms::{External, Role, SignedTerms};

        if !request.valid()
            || !self.view.network_descriptor().swaps_s09_local()
            || !self.has_native_swap_selection()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.check_payment_lane(command.unwrap_or([0; 16]))?;
        if self.policy.paused || self.frozen() || self.recovered_observation {
            return Err(WalletError::Busy);
        }
        self.wallet.store.check_native_writable()?;
        let native_command = command.map(|command| self.swap_native_command(&command));
        let selection = self.view.selection_hash();
        self.wallet.store.check_joint_selection(selection)?;
        let native = crate::swap_owner::native_context(&self.view)?;
        let height = self.view.height();
        let (state, block, time) = self
            .view
            .native_block_anchor_at(height)
            .map_err(|_| WalletError::History)?;
        let time = time.ok_or(WalletError::History)?;
        if state != self.view.state_hash() || self.view.consensus_time() != Some(time) {
            return Err(WalletError::History);
        }
        let cut = NativeCut {
            height,
            state,
            block,
            time,
        };
        self.wallet.pndr_context(&mut self.view)?;
        let now = self.services.trusted_now()?;
        let fee = request.fee();

        let (approval, trade, branch, recipient_root) = match &request {
            Request::Fund {
                approval,
                claimant_root,
                ..
            } => (
                self.wallet.store.swap_approval(approval)?,
                None,
                Branch::Funding,
                *claimant_root,
            ),
            Request::Claim { trade, .. } | Request::Refund { trade, .. } => {
                let trade = self.wallet.store.swap_trade(trade)?;
                let branch = if matches!(&request, Request::Claim { .. }) {
                    Branch::Claim
                } else {
                    Branch::Refund
                };
                (
                    trade.approval_data(),
                    Some(trade),
                    branch,
                    self.contact.own_root,
                )
            }
        };
        let origin = approval
            .s09_origin
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?;
        let checked = approval.restore(&native, self.wallet.nam_owner()?.bytes())?;
        let intent = checked.intent();
        let signed = SignedTerms::from_canonical(
            &cec_api::decode(&approval.agreement, 32768).map_err(|_| WalletError::History)?,
        )
        .map_err(|_| WalletError::History)?;
        let terms = &signed.offer.terms;
        let External::Bitcoin {
            genesis,
            script_template,
        } = &terms.external
        else {
            return Err(WalletError::Network);
        };
        if intent.asset != NATIVE {
            return Err(WalletError::Network);
        }
        let (payer, signed_fee) = match branch {
            Branch::Funding => (Role::NativeContributor, &terms.fees.native_funding),
            Branch::Claim => (Role::ExternalContributor, &terms.fees.native_claim),
            Branch::Refund => (Role::NativeContributor, &terms.fees.native_refund),
        };
        if approval.role != payer || signed_fee.payer != payer || fee > signed_fee.ceiling {
            return Err(WalletError::RecoveryGuarded);
        }
        let (btc_selection, scopes) = self
            .check_bitcoin_approval(&signed, approval.role)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet
            .store
            .require_bitcoin_approval(&approval, btc_selection, &scopes)?;
        if branch == Branch::Funding {
            self.wallet.store.require_s09_funding(&approval)?;
            self.wallet.store.check_fresh_swap_funding(approval.id)?;
            checked
                .check_new_funding(intent, now)
                .map_err(external_boundary_error)?;
            self.check_bitcoin_new_exposure(&signed, approval.role)?;
        }
        if branch == Branch::Claim {
            // This stock command still obeys the first-disclosure deadline at
            // proof and release. A monitor-bound recovery stays on its original.
            checked
                .check_new_reveal(intent, now)
                .map_err(external_boundary_error)?;
        }
        if branch == Branch::Refund && cut.time.before_second(intent.refund_after) {
            return Err(WalletError::RecoveryGuarded);
        }
        let (delivery, recipient) = crate::swap_owner::checked_swap_delivery(
            &mut self.wallet,
            &self.view,
            &self.contact,
            intent,
            branch == Branch::Refund,
            fee,
            recipient_root,
            now,
        )?;
        let wallet = self
            .wallet
            .store
            .joint_head()?
            .wallet_identity()
            .map_err(|_| WalletError::History)?;
        let inputs = self
            .wallet
            .pndr_swap_inputs(
                &mut self.view,
                native_command,
                trade.as_ref(),
                branch,
                intent,
                fee,
            )?
            .facts(wallet, intent);

        let mut preimage = None;
        let mut bitcoin_refund = None;
        let mut native_escrow = None;
        if let Some(trade) = trade {
            self.check_fresh_swap_resolution(trade.id)?;
            if self
                .view
                .spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            if branch == Branch::Claim {
                preimage = Some(
                    self.read_bitcoin_swap_preimage(&trade)?
                        .ok_or(WalletError::RecoveryGuarded)?,
                );
            } else {
                use cec_swap_btc::nam::ExternalAbortState;
                let btc = self
                    .read_bitcoin_native_refund(&trade)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                if btc.terms != intent.terms
                    || btc.possibly_exposed
                    || !matches!(
                        btc.state,
                        ExternalAbortState::NoFunding | ExternalAbortState::Refunded
                    )
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                bitcoin_refund = Some(btc);
            }
            let funding_transaction = self.original_swap_funding(&trade)?;
            let verified = cec_swap_base::nam::NativeFunding::verify(
                &mut self.view,
                &checked,
                funding_transaction,
                FieldBytes::new(trade.escrow).map_err(|_| WalletError::History)?,
                FieldBytes::new(trade.consumption).map_err(|_| WalletError::History)?,
            )
            .map_err(external_boundary_error)?;
            let (latest, consumed) = verified
                .current_consumption_with_latest()
                .map_err(external_boundary_error)?;
            if consumed.is_some()
                || bitcoin_refund.as_ref().is_some_and(|btc| {
                    latest.saturating_sub(btc.observed_at) >= checked.timing().max_observation_age
                        || latest.saturating_sub(btc.checked_head_time)
                            > checked
                                .timing()
                                .external_clock_lag
                                .saturating_add(checked.timing().clock_uncertainty)
                })
            {
                return Err(WalletError::RecoveryGuarded);
            }
            native_escrow = Some(NativeEscrow {
                funding_transaction,
                commitment: trade.escrow,
            });
        }
        self.wallet.store.check_joint_selection(selection)?;
        let finished = self.services.trusted_now()?;
        if finished >= delivery.valid_until
            || (branch == Branch::Funding && checked.check_new_funding(intent, finished).is_err())
            || (branch == Branch::Claim && checked.check_new_reveal(intent, finished).is_err())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let review = Review {
            request,
            approval: approval.id,
            offer: origin.offer,
            advertisement: origin.ad_digest,
            negotiation_request: origin.request,
            terms: origin.terms,
            role: approval.role,
            native,
            bitcoin: BitcoinAsset {
                genesis: *genesis,
                script_template: *script_template,
                principal_sats: terms
                    .external_atoms
                    .try_into()
                    .map_err(|_| WalletError::Request)?,
            },
            native_asset: intent.asset,
            principal_atoms: intent.principal,
            fee_atoms: fee,
            fee_ceiling_atoms: signed_fee.ceiling,
            fee_payer: payer,
            deadlines: checked.timing().clone(),
            funding_before: checked.funding_before(),
            reveal_before: checked.reveal_before().map_err(external_boundary_error)?,
            cut,
            destination: recipient.destination(),
            recipient_root,
            receiving_bundle: recipient.bundle_id(),
            receiving_policy: recipient.policy_commitment(),
            receiving_generation: recipient.generation(),
            delivery_valid_until: delivery.valid_until,
            native_escrow,
            inputs,
        };
        if command.is_some() && self.admitted_native_swap_review != Some(review.consent_digest()?) {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok((review, preimage))
    }

    fn selected_w21_protected_claim(&self, operation: &WorkflowOperation) -> bool {
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            let ReleaseTarget::Local { selection, .. } = &self.config.release else {
                return false;
            };
            self.has_native_swap_selection()
                && !self.recovered_observation
                && self.view.network_descriptor().swaps_s09_local()
                && cec_core::pndr_swaps_s09_binding::native_wallet_owner_root(
                    &self.config.owner_directory,
                ).is_some()
                && selection.matches_genesis(self.services.genesis())
                && operation
                    .swap()
                    .is_some_and(|swap| swap.branch == 2 && swap.reviewed_inputs.is_some())
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            let _ = operation;
            false
        }
    }

    /// Join the original Claim's retained plan and consumption lock to the
    /// authenticated cut just selected by Continue. The RetainedReady stage
    /// still owns the outbox, sealed-frame, archive and ESCAPE checks.
    fn check_w21_protected_claim_at_cut(&mut self, operation: &WorkflowOperation) -> Result<()> {
        let height = self.view.height();
        let (state, block, time) = self
            .view
            .native_block_anchor_at(height)
            .map_err(|_| WalletError::History)?;
        if state != self.view.state_hash()
            || block == [0; 32]
            || time.is_none()
            || time != self.view.consensus_time()
            || operation.native_command != self.swap_native_command(&operation.command)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet.pndr_context(&mut self.view)?;
        let request = self
            .wallet
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        self.wallet.store.pndr_check_swap_workflow(&request)?;
        let plan = request.swap.as_ref().ok_or(WalletError::History)?;
        let intent = self.wallet.store.intent_data(&operation.native_command)?;
        let trade = self.wallet.store.check_swap_reservation(&intent, plan)?;
        let (approved, _) = trade.restore(
            &crate::swap_owner::native_context(&self.view)?,
            self.wallet.nam_owner()?.bytes(),
        )?;
        if trade.s09_origin.is_none()
            || trade.role != cec_swap_core::nam_terms::Role::ExternalContributor
            || approved.intent().asset != cec_nam::note::NATIVE
            || !Self::bitcoin_trade(&trade)?
            || self
                .view
                .spend(&trade.consumption)
                .map_err(|_| WalletError::History)?
                .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet.store.check_joint_selection(self.view.selection_hash())
    }

    fn swap_command(&mut self, operation: crate::swap_owner::Command) -> Result<RuntimeResponse> {
        use crate::swap_owner::Command as Swap;
        if !operation.valid()
            || !(self.view.network_descriptor().swaps_local()
                || self.view.network_descriptor().native_swap_admission())
            || (self.view.network_descriptor().dpos_s02_candidate()
                && !matches!(&operation, Swap::Status { .. }))
        {
            return Err(WalletError::Network);
        }
        let selected = self.has_native_swap_selection();
        if cec_core::pndr_swaps_s09_binding::native_wallet_owner_root(
            &self.config.owner_directory,
        ).is_some()
            && !selected
            && !matches!(&operation, Swap::Offer { .. } | Swap::Status { .. })
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let _selection_lease = if selected && matches!(&operation,
            Swap::Approve { .. } | Swap::Fund { .. } | Swap::ProtectiveClaim { .. }
                | Swap::Refund { .. } | Swap::ImportEscrow { .. } | Swap::Continue { .. })
        {
            Some(self.lease_bitcoin_selection()?.ok_or(WalletError::RecoveryGuarded)?)
        } else {
            None
        };
        if self.view.network_descriptor().native_swap_admission()
            && matches!(
                &operation,
                Swap::Fund { .. }
                    | Swap::Claim { .. }
                    | Swap::Refund { .. }
                    | Swap::Continue { .. }
            )
        {
            let command = operation.command_id().ok_or(WalletError::Request)?;
            self.check_payment_lane(local(command)?)?;
            if self.policy.paused || self.frozen() {
                return Err(WalletError::Busy);
            }
            let gate = self
                .authority
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let retained = crate::swap_owner::dispatch_native(
                &mut self.wallet,
                &mut self.view,
                &self.contact,
                gate,
                self.authorization.as_ref(),
                &operation,
                self.services.trusted_now()?,
            )?;
            if !matches!(&operation, Swap::Continue { .. }) {
                if self
                    .wallet
                    .store
                    .pndr_outbox(&retained.native_command)?
                    .is_some()
                {
                    return self.swap_response(ResponseStatus::Observed, &retained);
                }
                let status = self.queue_accepted_operation(&retained)?;
                return self.swap_response(status, &retained);
            }
            // Continue keeps the established current-history query and
            // RetainedReady path below; the exact consent was consumed once.
        }
        if self.view.network_descriptor().native_swap_admission()
            && !matches!(
                &operation,
                Swap::Approve { .. }
                    | Swap::ImportEscrow { .. }
                    | Swap::Status { .. }
                    | Swap::Timeline { .. }
                    | Swap::Roster
                    | Swap::NativeOriginal { .. }
                    | Swap::Continue { .. }
            )
        {
            return Err(WalletError::Network);
        }
        if self.view.network_descriptor().swaps_s18_local()
            && matches!(
                &operation,
                Swap::MonitorEnroll { .. }
                    | Swap::MonitorSucceed { .. }
                    | Swap::MonitorPublicKnowledge { .. }
                    | Swap::MonitorComplete { .. }
                    | Swap::MonitorRecoveryCheck { .. }
                    | Swap::MonitorSet { .. }
                    | Swap::MonitorTick { .. }
                    | Swap::MonitorStatus { .. }
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        match operation {
            Swap::Offer { operation } => {
                let actual = crate::swap_owner::native_context(&self.view)?;
                // A retained-result lookup is historical DATA. It requires no
                // live negotiation clock and cannot resume a signing intent.
                let now = if matches!(&operation, crate::swap_offer::Command::Query { .. }) {
                    0
                } else if operation.read_only() {
                    // Clock unavailability cannot erase retained obligations.
                    // The readable projection labels expiry UNKNOWN at zero.
                    self.services.trusted_now().unwrap_or(0)
                } else {
                    self.services.trusted_now()?
                };
                let allowed = !self.frozen() && !self.policy.paused;
                let mut value = crate::swap_offer::dispatch(
                    &mut self.wallet.store,
                    &operation,
                    &actual,
                    now,
                    allowed,
                )?;
                if matches!(
                    &operation,
                    crate::swap_offer::Command::Status {
                        offer_id_hex: Some(_)
                    }
                ) && let Some(projection) = value.get_mut("review")
                {
                    let mut review: crate::swap_presentation::Review = serde_json::from_slice(
                        &serde_json::to_vec(projection).map_err(|_| WalletError::Artifact)?,
                    )
                    .map_err(|_| WalletError::Artifact)?;
                    self.read_swap_financial_projection(&mut review)?;
                    *projection =
                        serde_json::to_value(review).map_err(|_| WalletError::Artifact)?;
                }
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = operation.command_id().map(str::to_owned);
                response.swap = Some(value);
                Ok(response)
            }
            Swap::MonitorEnroll { policy } => self.enroll_swap_monitor(policy),
            Swap::MonitorSucceed {
                grant,
                trade_id_hex,
            } => self.succeed_swap_monitor(full_id(&trade_id_hex)?, grant),
            Swap::MonitorRecoveryCheck {
                trade_id_hex,
                completion,
                prior_completion_digest,
            } => self.monitor_swap_claim_recovery_check(
                full_id(&trade_id_hex)?,
                completion,
                prior_completion_digest,
            ),
            Swap::MonitorPublicKnowledge { trade_id_hex } => {
                self.associate_monitor_public_knowledge(full_id(&trade_id_hex)?)
            }
            Swap::MonitorComplete {
                trade_id_hex,
                grant,
            } => self.complete_swap_monitor(full_id(&trade_id_hex)?, grant),
            Swap::MonitorSet { trade_id_hex, mode } => {
                self.set_swap_monitor(full_id(&trade_id_hex)?, mode)
            }
            Swap::MonitorTick { trade_id_hex } => self.tick_swap_monitor(full_id(&trade_id_hex)?),
            Swap::MonitorStatus { trade_id_hex } => {
                self.swap_monitor_status(full_id(&trade_id_hex)?)
            }
            Swap::External {
                trade_id_hex,
                operation,
            } => self.external_swap_command(full_id(&trade_id_hex)?, operation),
            Swap::Timeline { trade_id_hex } => self.read_swap_timeline(full_id(&trade_id_hex)?),
            Swap::Roster => self.read_native_swap_roster(),
            Swap::NativeOriginal { command_id, request_sha256_hex } => {
                self.read_native_swap_original(command_id, request_sha256_hex)
            }
            Swap::ReviewNativeAction { request } => {
                let (review, _) = self.check_native_swap_action(request, None)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.swap = Some(serde_json::to_value(review).map_err(|_| WalletError::Artifact)?);
                Ok(response)
            }
            Swap::Status { trade_id_hex } => {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                if let Some(id) = trade_id_hex {
                    let trade = self.wallet.store.swap_trade(&full_id(&id)?)?;
                    let (approved, _) = trade.restore(
                        &crate::swap_owner::native_context(&self.view)?,
                        self.wallet.nam_owner()?.bytes(),
                    )?;
                    let consumed = self
                        .view
                        .spend(&trade.consumption)
                        .map_err(|_| WalletError::History)?;
                    response.swap = Some(
                        serde_json::json!({"trade_id_hex":hex::encode(trade.id),"approval_id_hex":hex::encode(trade.approval),"retained":true,
                            "verified_height":self.view.height(),"consumed_by_transaction_id_hex":consumed.map(hex::encode),
                            "refund_time_reached":self.view.consensus_time().map(|t|!t.before_second(approved.intent().refund_after))}),
                    );
                } else {
                    response.swap = Some(
                        serde_json::json!({"verified_height":self.view.height(),"paused":self.policy.paused}),
                    );
                }
                Ok(response)
            }
            Swap::Approve {
                agreement_b64,
                expected_b64,
                role,
                identity_hex,
            } => {
                if self.frozen() || self.policy.paused {
                    return Err(WalletError::Busy);
                }
                let signed = cec_swap_core::nam_terms::SignedTerms::from_canonical(
                    &cec_api::decode(&agreement_b64, 32768).map_err(|_| WalletError::Request)?,
                )
                .map_err(|_| WalletError::Request)?;
                let expected = cec_swap_core::nam_terms::ExpectedTerms::decode_private(
                    &cec_api::decode(&expected_b64, 256).map_err(|_| WalletError::Request)?,
                    role,
                    full_id(&identity_hex)?,
                )
                .map_err(|_| WalletError::Request)?;
                let bitcoin = self.check_bitcoin_approval(&signed, role)?;
                let actual = crate::swap_owner::native_context(&self.view)?;
                let mut approval = crate::wallet_store::swap_owner_store::ApprovalData::approved(
                    &signed,
                    &expected,
                    &actual,
                    self.wallet.nam_owner()?.bytes(),
                    self.services.trusted_now()?,
                )?;
                self.wallet.store.bind_s09_approval(&mut approval)?;
                if selected && (approval.s09_origin.is_none() || bitcoin.is_none()) {
                    return Err(WalletError::RecoveryGuarded);
                }
                if let Some((selection, scopes)) = bitcoin {
                    self.wallet
                        .store
                        .retain_bitcoin_approval(&approval, selection, scopes)?;
                } else {
                    self.wallet.store.retain_swap_approval(&approval)?;
                }
                self.wallet.refresh_view(&mut self.view)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.swap = Some(
                    serde_json::json!({"approval_id_hex":hex::encode(approval.id),"approved":true}),
                );
                Ok(response)
            }
            Swap::Fund {
                admission,
                command_id,
                approval_id_hex,
                claimant_root_hex,
                fee,
            } => {
                let command = local(&command_id)?;
                self.check_payment_lane(command)?;
                let native_command = self.swap_native_command(&command);
                let claimant_root = full_id(&claimant_root_hex)?;
                let approval = self.wallet.store.swap_approval(&full_id(&approval_id_hex)?)?;
                let fresh = self.wallet.store.pndr_workflow_operation(&command)?.is_none();
                let native_selection = self.has_native_swap_selection();
                if native_selection && approval.s09_origin.is_none() {
                    return Err(WalletError::RecoveryGuarded);
                }
                let reviewed_inputs = if native_selection && fresh {
                    crate::check_wallet_admission(
                        admission,
                        self.view.network_descriptor(),
                        &cec_nam::operation::Kind::Swap { statement: Vec::new() },
                    )?;
                    let (review, _) = self.check_native_swap_action(
                        crate::native_swap_action_review::Request::Fund {
                            approval: approval.id,
                            claimant_root,
                            fee,
                        },
                        Some(command),
                    )?;
                    Some(review.inputs.commitment)
                } else {
                    let signed = cec_swap_core::nam_terms::SignedTerms::from_canonical(
                        &cec_api::decode(&approval.agreement, 32768)
                            .map_err(|_| WalletError::History)?,
                    )
                    .map_err(|_| WalletError::History)?;
                    if let Some((selection, scopes)) =
                        self.check_bitcoin_approval(&signed, approval.role)?
                    {
                        self.wallet.store.require_bitcoin_approval(&approval, selection, &scopes)?;
                    }
                    if fresh {
                        let actual = crate::swap_owner::native_context(&self.view)?;
                        let checked = approval.restore(&actual, self.wallet.nam_owner()?.bytes())?;
                        checked.check_new_funding(checked.intent(), self.services.trusted_now()?)
                            .map_err(external_boundary_error)?;
                    }
                    None
                };
                let (trade, funding) = if reviewed_inputs.is_some() {
                    let funding = self.wallet.store.prepare_new_swap_funding(native_command, &approval)?;
                    (funding.trade().id, Some(funding))
                } else {
                    let trade = self.wallet.store.funding_swap_trade(native_command, &approval)?;
                    self.wallet.refresh_view(&mut self.view)?;
                    (trade.id, None)
                };
                self.accept_swap(
                    command_id,
                    trade,
                    1,
                    fee,
                    None,
                    claimant_root,
                    admission,
                    reviewed_inputs,
                    funding.as_ref(),
                )
            }
            Swap::Claim {
                admission,
                command_id,
                trade_id_hex,
                fee,
                preimage_hex,
                native_only_test,
            } => {
                if self.has_native_swap_selection() {
                    return Err(WalletError::RecoveryGuarded);
                }
                let trade_id = full_id(&trade_id_hex)?;
                let preimage = full_id(&preimage_hex)?;
                if self.view.network_descriptor().swaps_s05_local()
                    || self.view.network_descriptor().swaps_s06_local()
                    || self.view.network_descriptor().swaps_s07_local()
                    || self.view.network_descriptor().swaps_s08_local()
                    || self.view.network_descriptor().swaps_s09_local()
                    || self.view.network_descriptor().swaps_s18_local()
                {
                    if native_only_test {
                        return Err(WalletError::Request);
                    }
                    let trade = self.wallet.store.swap_trade(&trade_id)?;
                    if self.observed_external_preimage(&trade)? != preimage {
                        return Err(WalletError::RecoveryGuarded);
                    }
                } else if !native_only_test {
                    return Err(WalletError::Request);
                }
                self.accept_swap(
                    command_id,
                    trade_id,
                    2,
                    fee,
                    Some(preimage),
                    self.contact.own_root,
                    admission,
                    None,
                    None,
                )
            }
            Swap::ProtectiveClaim {
                admission,
                command_id,
                trade_id_hex,
                fee,
            } => {
                if !(self.view.network_descriptor().swaps_s05_local()
                    || self.view.network_descriptor().swaps_s06_local()
                    || self.view.network_descriptor().swaps_s07_local()
                    || self.view.network_descriptor().swaps_s08_local()
                    || self.view.network_descriptor().swaps_s09_local()
                    || self.view.network_descriptor().swaps_s18_local())
                {
                    return Err(WalletError::Network);
                }
                let trade_id = full_id(&trade_id_hex)?;
                let (preimage, reviewed_inputs) = if self.has_native_swap_selection() {
                    let command = local(&command_id)?;
                    if let Some(original) = self.wallet.store.pndr_workflow_operation(&command)? {
                        let swap = original.swap().ok_or(WalletError::RecoveryGuarded)?;
                        (swap.preimage.ok_or(WalletError::RecoveryGuarded)?, swap.reviewed_inputs)
                    } else {
                        let (review, preimage) = self.check_native_swap_action(
                            crate::native_swap_action_review::Request::Claim { trade: trade_id, fee },
                            Some(command),
                        )?;
                        (*preimage.ok_or(WalletError::RecoveryGuarded)?, Some(review.inputs.commitment))
                    }
                } else {
                    let trade = self.wallet.store.swap_trade(&trade_id)?;
                    (self.observed_external_preimage(&trade)?, None)
                };
                self.accept_swap(
                    command_id,
                    trade_id,
                    2,
                    fee,
                    Some(preimage),
                    self.contact.own_root,
                    admission,
                    reviewed_inputs,
                    None,
                )
            }
            Swap::Refund {
                admission,
                command_id,
                trade_id_hex,
                fee,
            } => {
                let trade = full_id(&trade_id_hex)?;
                let mut reviewed_inputs = None;
                if self.has_native_swap_selection() {
                    let command = local(&command_id)?;
                    if self.wallet.store.pndr_workflow_operation(&command)?.is_none() {
                        let (review, _) = self.check_native_swap_action(
                            crate::native_swap_action_review::Request::Refund { trade, fee },
                            Some(command),
                        )?;
                        reviewed_inputs = Some(review.inputs.commitment);
                    }
                }
                self.accept_swap(command_id, trade, 3, fee, None, self.contact.own_root, admission, reviewed_inputs, None)
            }
            Swap::Continue { command_id } => {
                if self.policy.paused {
                    return Err(WalletError::Busy);
                }
                self.check_payment_lane(local(&command_id)?)?;
                let operation =
                    self.contact
                        .continue_operation(&mut self.wallet, &self.view, &command_id)?;
                let swap = operation.swap().ok_or(WalletError::Request)?;
                let command = operation.native_command;
                let now = self.services.trusted_now()?;
                if selected && self.wallet.store.pndr_send_request(&command)?.is_none() {
                    // A lost Accepted reply can precede proof preparation.
                    // Only the exact retained workflow can resume this stage.
                    if self.wallet.pndr_owner_proof_dispatched(command)?
                        || self.wallet.store.pndr_outbox(&command)?.is_some()
                        || swap.reviewed_inputs.is_none()
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    let trade = self.wallet.store.swap_trade(&swap.trade)?;
                    let (approved, _) = trade.restore(
                        &crate::swap_owner::native_context(&self.view)?,
                        self.wallet.nam_owner()?.bytes(),
                    )?;
                    match swap.branch {
                        1 => approved.check_new_funding(approved.intent(), now)
                            .map_err(external_boundary_error)?,
                        2 => approved.check_new_reveal(approved.intent(), now)
                            .map_err(external_boundary_error)?,
                        3 => (),
                        _ => return Err(WalletError::History),
                    }
                } else {
                    self.wallet.pndr_claim_reveal_deadline(&self.view, command, now)?;
                }
                let has_outbox = self
                    .wallet
                    .store
                    .pndr_outbox(&operation.native_command)?
                    .is_some();
                if self.config.swap_original_continuation.is_some() && !has_outbox {
                    return Err(WalletError::RecoveryGuarded);
                }
                if has_outbox {
                    let deadline = self.owner_history_deadline()?;
                    self.services.refresh_swaps_history(
                        &mut self.wallet,
                        &mut self.view,
                        deadline,
                    )?;
                    let outbox = self
                        .wallet
                        .store
                        .pndr_outbox(&operation.native_command)?
                        .ok_or(WalletError::Artifact)?;
                    if self
                        .view
                        .applied(&outbox.tx)
                        .map_err(|_| WalletError::History)?
                        .is_some()
                    {
                        if self
                            .pending
                            .as_ref()
                            .is_some_and(|p| p.operation.command == operation.command)
                        {
                            self.pending = None;
                        }
                        return self.swap_response(ResponseStatus::Observed, &operation);
                    }
                    // Native release is reachable only after this monotonic,
                    // durable observation. An interrupted pre-protection stage
                    // may prepare the exact retained outbox; RetainedReady
                    // checks its proof, frames, locks and current publication
                    // before obtaining fresh protection and ordinary ESCAPE.
                    // Absence from history alone never authorizes a resend.
                    if let Some(selected) = self.config.swap_original_continuation.as_mut() {
                        // A selected original release never falls back to Begin
                        // or an unprotected stage. consume requires the exact
                        // proved, initially protected outbox before its one use.
                        selected.consume(
                            &mut self.wallet,
                            &mut self.view,
                            &operation,
                            self.services.trusted_now()?,
                        )?;
                        if let Some(deadline) = selected.s18_effect_deadline() {
                            self.config.observation_deadline = Some(
                                self.config
                                    .observation_deadline
                                    .map_or(deadline, |old| old.min(deadline)),
                            );
                        }
                    } else if self
                        .wallet
                        .store
                        .pndr_workflow_initial_protection(&operation.native_command)?
                    {
                        if !self.selected_w21_protected_claim(&operation) {
                            let mut response =
                                self.swap_response(ResponseStatus::Deferred, &operation)?;
                            response.error_code = Some(ResponseCode::AuthorityGuarded);
                            return Ok(response);
                        }
                        if self
                            .wallet
                            .store
                            .pndr_submission_acknowledgment(&command, Some(&outbox))?
                            .is_some()
                        {
                            // The independently fresh cut did not contain the
                            // candidate. Its exact admission ACK still makes
                            // another node offer unnecessary.
                            if self
                                .pending
                                .as_ref()
                                .is_some_and(|p| p.operation.command == operation.command)
                            {
                                self.pending = None;
                            }
                            return self.swap_response(ResponseStatus::Observed, &operation);
                        }
                        self.check_w21_protected_claim_at_cut(&operation)?;
                        // No ACK still leaves exposure unknown. The exact
                        // retained candidate is the only selected work here.
                        // RetainedReady performs a fresh protection/ESCAPE
                        // join before the normal guarded write.
                        #[cfg(test)]
                        eprintln!("W21_S09_PROTECTED_CLAIM_CONTINUE stage=EXACT_SIGNED_ORIGINAL");
                    }
                    let plan = operation.swap().ok_or(WalletError::Artifact)?;
                    if plan.branch == 1 {
                        let trade = self.wallet.store.swap_trade(&plan.trade)?;
                        let (approved, _) = trade.restore(
                            &crate::swap_owner::native_context(&self.view)?,
                            self.wallet.nam_owner()?.bytes(),
                        )?;
                        approved
                            .check_new_funding(approved.intent(), self.services.trusted_now()?)
                            .map_err(|_| WalletError::RecoveryGuarded)?;
                    }
                }
                let status = self.queue_accepted_operation(&operation)?;
                self.swap_response(status, &operation)
            }
            Swap::ImportEscrow {
                approval_id_hex,
                funder_root_hex,
                funding_tx_hex,
                frame_b64,
            } => self.import_swap_escrow(
                &approval_id_hex,
                &funder_root_hex,
                &funding_tx_hex,
                &frame_b64,
            ),
        }
    }

    fn seal_parts(&mut self, command: &Id) -> Result<Vec<SealPart>> {
        let outbox = self
            .wallet
            .store
            .pndr_outbox(command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .wallet
            .store
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        self.wallet
            .pndr_validate_saved_creation(&request, self.services.trusted_now()?)?;
        self.wallet.refresh_view(&mut self.view)?;
        let mut parts = Vec::new();
        for (output, retained) in outbox.outputs.iter().enumerate() {
            let (selected, key) = match retained.role {
                1 | 3 => {
                    let leg = retained
                        .leg
                        .and_then(|index| request.legs.get(index))
                        .ok_or(WalletError::Artifact)?;
                    (&leg.recipient.context, &leg.recipient.key)
                }
                2 => (&request.change_context, &request.sender_key),
                _ => return Err(WalletError::Artifact),
            };
            let context = Context::decode(selected).map_err(|_| WalletError::Artifact)?;
            if retained.role == 3 {
                let plan = request.swap.as_ref().ok_or(WalletError::Artifact)?;
                let intent = self.wallet.store.intent_data(command)?;
                let trade = self.wallet.store.check_swap_reservation(&intent, plan)?;
                let actual = crate::swap_owner::native_context(&self.view)?;
                let (_, opening) = trade.restore(&actual, self.wallet.nam_owner()?.bytes())?;
                let package =
                    cec_crypto::pndr_escrow::ParticipantPackage::decode(&retained.payload)
                        .map_err(|_| WalletError::Artifact)?;
                if let Some(frame) =
                    self.wallet
                        .store
                        .pndr_frame(command, output, Purpose::Delivery)?
                {
                    if !cec_crypto::pndr_escrow::valid_envelope(&frame) {
                        return Err(WalletError::Artifact);
                    }
                    continue;
                }
                let leg = retained
                    .leg
                    .and_then(|i| request.legs.get(i))
                    .ok_or(WalletError::Artifact)?;
                let worker = self
                    .config
                    .escrow_worker
                    .as_ref()
                    .ok_or(WalletError::Network)?;
                let authority = self
                    .services
                    .escrow_contact_authority(&mut self.wallet, self.contact.own_root)?;
                let recipient: Id = leg
                    .recipient
                    .policy
                    .get(11..43)
                    .ok_or(WalletError::Artifact)?
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                parts.push(SealPart {
                    output,
                    purpose: Purpose::Delivery,
                    context,
                    public_key: key.clone(),
                    payload: retained.payload.clone(),
                    escrow: Some(EscrowSeal {
                        worker: worker.clone(),
                        authority,
                        context: crate::pndr_request_worker::RequestEnvelopeContext {
                            context: self.contact.context.clone(),
                            requester: cec_crypto::pndr_contacts::ContactPublicKey::parse(
                                self.contact.own_root,
                            )
                            .map_err(|_| WalletError::Artifact)?,
                            payer: cec_crypto::pndr_contacts::ContactPublicKey::parse(recipient)
                                .map_err(|_| WalletError::Artifact)?,
                            delivery_generation: package.association().generation,
                        },
                        intent: opening.intent().clone(),
                        commitment: opening.commitment().map_err(|_| WalletError::Artifact)?,
                        consumption: opening.consumption().map_err(|_| WalletError::Artifact)?,
                        candidate: outbox.tx,
                        association: package.association().clone(),
                    }),
                });
                continue;
            }
            let payload = cec_nam::private::Payload::decode(&retained.payload)
                .map_err(|_| WalletError::Artifact)?;
            if payload.transaction != outbox.tx
                || usize::from(payload.output_index) != output
                || payload.association.purpose != cec_nam::private::KeyPurpose::Delivery
                || context.purpose() != Purpose::Delivery
                || context.role() != retained.role
            {
                return Err(WalletError::Artifact);
            }
            if let Some(retained) =
                self.wallet
                    .store
                    .pndr_frame(command, output, Purpose::Delivery)?
            {
                nd1::parse_frame(&retained, Purpose::Delivery)
                    .map_err(|_| WalletError::Artifact)?;
                continue;
            }
            parts.push(SealPart {
                output,
                purpose: Purpose::Delivery,
                context,
                public_key: key.clone(),
                payload: retained.payload.clone(),
                escrow: None,
            });
        }
        Ok(parts)
    }
    fn defer_pending(&mut self, error: &WalletError) {
        if let Some(pending) = &mut self.pending {
            pending.phase = Phase::Deferred;
            pending.error = Some(code(error));
        }
    }
    fn finish_frames(
        &mut self,
        command: Id,
        frames: Vec<(usize, Purpose, Vec<u8>)>,
    ) -> Result<Phase> {
        // Commit each exact returned frame before any bootstrap/provider action.
        let request = self
            .wallet
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        self.wallet
            .pndr_validate_saved_creation(&request, self.services.trusted_now()?)?;
        self.wallet.refresh_view(&mut self.view)?;
        for (output, purpose, frame) in frames {
            self.wallet
                .store
                .pndr_check_frame_shape(&command, output, purpose, &frame)?;
            if !cec_crypto::pndr_escrow::valid_envelope(&frame)
                && nd1::parse_frame(&frame, purpose)
                    .map_err(|_| WalletError::Artifact)?
                    .policy
                    != EnvelopePolicy::Current
            {
                return Err(WalletError::Artifact);
            }
            self.wallet
                .store
                .check_joint_selection(self.view.selection_hash())?;
            self.wallet
                .store
                .pndr_retain_frame(command, output, purpose, &frame)?;
            self.wallet.refresh_view(&mut self.view)?;
        }
        self.wallet
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::Artifact)?;
        if self.policy.paused {
            return Ok(Phase::SealReady);
        }
        // Once publication/provider work may have begun, an error requires
        // effects-based reconciliation of this exact operation, never a blind
        // automatic second bootstrap or release after another confirmation.
        self.pending
            .as_mut()
            .ok_or(WalletError::Artifact)?
            .remote_started = true;
        let native = self
            .services
            .operation_authority(&mut self.wallet, &mut self.view)?;
        let protection = self
            .services
            .prepare_protection(&mut self.wallet, command)?;
        let pending = self.pending.as_mut().ok_or(WalletError::Artifact)?;
        pending.native = Some(native);
        pending.protection = Some(protection);
        Ok(Phase::ProtectionReady)
    }
    fn finish_release(&mut self, refreshed: ProtectionResult) -> Result<()> {
        let _s18_parent = self
            .config
            .swap_original_continuation
            .as_ref()
            .and_then(|selected| selected.s18_effect_deadline())
            .map(cec_abci::pndr_transport::request_deadline_scope);
        // Only a completed release-refresh job reaches this point. It cannot
        // carry a wallet or replace the native current-writer/ESCAPE fences.
        self.services
            .check_protection_result(&mut self.wallet, &refreshed)?;
        let operation = self
            .pending
            .as_ref()
            .ok_or(WalletError::Artifact)?
            .operation
            .clone();
        self.monitor_operation_deadline(&operation)?;
        let pending = self.pending.as_ref().ok_or(WalletError::Artifact)?;
        if pending.operation.native_command != refreshed.command() {
            return Err(WalletError::RecoveryGuarded);
        }
        // The refresh worker released its selection lease before returning.
        // Hold the current managed selection across ESCAPE and submission.
        let _native_swap_selection = self
            .native_swap_work_authority(operation.native_command)
            .map(|gate| gate.lease_selected_native_swap())
            .transpose()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let native = pending.native.clone().ok_or(WalletError::RecoveryGuarded)?;
        match &self.config.release {
            #[cfg(feature = "pndr-local-network-candidate")]
            ReleaseTarget::Local {
                selection,
                maximum,
                timeout,
            } => {
                let authority = self.authority.as_ref();
                self.services.submit_local(
                    &mut self.wallet,
                    &mut self.view,
                    &native,
                    refreshed,
                    selection,
                    *maximum,
                    *timeout,
                    self.config.observation_deadline,
                    &|| authority.is_none_or(|gate| gate.active()),
                )?;
            }
            ReleaseTarget::Offline { path } => {
                let mut file = OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o600)
                    .custom_flags(libc::O_NOFOLLOW)
                    .open(path)
                    .map_err(|_| WalletError::Io)?;
                let metadata = file.metadata().map_err(|_| WalletError::Io)?;
                if !metadata.is_file()
                    || metadata.uid() != unsafe { libc::geteuid() }
                    || metadata.mode() & 0o077 != 0
                {
                    return Err(WalletError::Permissions);
                }
                let result = self.services.release_to(
                    &mut self.wallet,
                    &mut self.view,
                    &native,
                    refreshed,
                    &mut file,
                );
                file.sync_all().map_err(|_| WalletError::Io)?;
                result?;
            }
            ReleaseTarget::Private {
                selection,
                maximum,
                timeout,
            } => {
                self.services.submit_private(
                    &mut self.wallet,
                    &mut self.view,
                    &native,
                    refreshed,
                    selection,
                    *maximum,
                    *timeout,
                )?;
            }
        }
        Ok(())
    }
}
impl PndrOwnerBackend {
    fn current_chain_selected(&self) -> bool {
        let ledger = self.config.staking_genesis.ledger();
        let descriptor = ledger.descriptor();
        if self.config.installed_chain || descriptor.dpos_authority_continuity() {
            return true;
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        {
            // Protected native NAM uses the same live snapshot, epoch and
            // asynchronous worker boundaries as the existing current owner.
            // Select this requirement from checked configuration, never from
            // availability of trust: a missing/stale chain must refuse below.
            self.authority.is_some()
                && ledger.staking().is_none()
                && !descriptor.nam_genesis().partition().is_dpos()
                && descriptor.network_admission_allowed()
                && descriptor.local_pndr_authorization().is_some_and(|permit| {
                    permit.manifest()["schema_version"]
                        == "cec-nam-local-network-authorization-v1"
                })
        }
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        {
            false
        }
    }
    fn chain_dispatch(&self) -> Result<Option<ChainDispatch>> {
        self.chain_dispatch_for_acquisition(false)
    }
    fn chain_dispatch_for_acquisition(&self, acquisition: bool) -> Result<Option<ChainDispatch>> {
        if !self.current_chain_selected() {
            return Ok(None);
        }
        let gate = self
            .authority
            .as_ref()
            .ok_or(WalletError::RecoveryGuarded)?
            .clone();
        if self.config.installed_chain && acquisition {
            return ChainDispatch::capture_installed_sync(
                gate,
                self.config.staking_genesis.clone(),
            )
            .map(Some);
        }
        let chain = ChainDispatch {
            epoch: gate
                .chain_epoch()
                .map_err(|_| WalletError::RecoveryGuarded)?,
            gate,
            genesis: self.config.staking_genesis.clone(),
            height: self.view.height(),
            state_hash: self.view.state_hash(),
            root: self.view.root(),
            installed_sync_block: None,
        };
        chain.check()?;
        Ok(Some(chain))
    }
    pub(crate) fn check_chain_start(&self) -> Result<()> {
        if self.config.installed_chain {
            ChainDispatch::capture_startup(
                self.authority
                    .as_ref()
                    .ok_or(WalletError::RecoveryGuarded)?
                    .clone(),
                self.config.staking_genesis.clone(),
            )?;
            return Ok(());
        }
        let descriptor = self.config.staking_genesis.ledger().descriptor();
        if descriptor.dpos_b06_local()
            || descriptor.dpos_b04_local()
            || descriptor.dpos_s02_candidate()
        {
            if self
                .config
                .observation_deadline
                .is_none_or(|end| Instant::now() >= end)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            self.services
                .read_record(&self.services.config.writer_context, 40)?;
        }
        self.chain_dispatch().map(|_| ())
    }
    fn chain_work_pending(&mut self) -> bool {
        self.pending.is_some()
            || self.staking_busy()
            || self.inflight.is_some()
            || self.pending_request.is_some()
            || self.request_work.is_some()
            || self.discover_requested
            || self.request_discover_requested
            || self.control_jobs.active_plan().is_some()
            || self.snapshot_jobs.active_plan().is_some()
    }
    fn check_installed_admission(&self, chain: &ChainDispatch) -> Result<()> {
        if chain.installed_sync_block.is_some() {
            chain.check()
        } else {
            chain.check_selected_view(&self.view)
        }
    }
    fn stage_chain_work(
        &mut self,
        command: &TypedRuntimeCommand,
        installed_admission: Option<&ChainDispatch>,
    ) -> Result<()> {
        let chain = if self.config.installed_chain {
            let admitted = installed_admission.ok_or(WalletError::RecoveryGuarded)?;
            self.check_installed_admission(admitted)?;
            // No fresh lookup is allowed to rebase a held, already consumed
            // grant onto a later chain epoch.
            admitted.clone()
        } else {
            let Some(chain) = self.chain_dispatch()? else {
                return Ok(());
            };
            chain
        };
        // Renewal alone cannot revive queued work. Exact fresh user consent
        // may reselect only a previously audited original in this new epoch.
        if self.chain_work_epoch != Some(chain.epoch) {
            if self.config.installed_chain {
                if self.inflight.is_some() {
                    return Err(WalletError::Busy);
                }
                // Retire process-local grants and scan turns. An old financial
                // original stays deferred for its existing reconciliation path.
                self.control_jobs.clear();
                self.snapshot_jobs.clear();
                self.protection_slot = None;
                self.protection_target = None;
                self.discover_requested = false;
                self.request_discover_requested = false;
                self.discovery_counts = None;
                self.last_discovery = None;
                let request = self.request_work.take();
                self.defer_request_work(request);
                self.request_discover_requested = false;
                self.request_deferred = true;
                self.defer_pending(&WalletError::RecoveryGuarded);
                #[cfg(feature = "pndr-local-network-candidate")]
                {
                    self.staking_proof = None;
                    self.staking_submit = None;
                }
                self.staking_inflight = None;
                self.chain_work_epoch = Some(chain.epoch);
                return Ok(());
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            if let TypedRuntimeCommand::Staking { operation } = command {
                let continuation = match operation {
                    crate::dpos_owner::Command::Prove { plan }
                    | crate::dpos_owner::Command::Submit { plan }
                    | crate::dpos_owner::Command::ContinueSubmission { plan, .. } => {
                        Some(full_id(plan)?)
                    }
                    _ => None,
                };
                if let Some(plan) = continuation.filter(|_| self.chain_work_epoch.is_some()) {
                    if self.staking_reconciled != Some((plan, chain.epoch))
                        || self.pending.is_some()
                        || self.inflight.is_some()
                        || self.pending_request.is_some()
                        || self.request_work.is_some()
                        || self.staking_inflight.is_some()
                        || self.control_jobs.active_plan().is_some()
                        || self.snapshot_jobs.active_plan().is_some()
                        || self.staking_proof.as_ref().is_some_and(|(id, _)| {
                            *id != plan
                                || !matches!(operation, crate::dpos_owner::Command::Prove { .. })
                        })
                        || self.staking_submit.as_ref().is_some_and(|(id, _)| {
                            *id != plan
                                || !matches!(
                                    operation,
                                    crate::dpos_owner::Command::Submit { .. }
                                        | crate::dpos_owner::Command::ContinueSubmission { .. }
                                )
                        })
                    {
                        return Err(WalletError::RecoveryGuarded);
                    }
                    self.staking_reconciled = None;
                    // Retire old scan requests; no unrelated lane inherits the
                    // new command's consent or the freshly selected epoch.
                    self.discover_requested = false;
                    self.request_discover_requested = false;
                    self.discovery_counts = None;
                    self.chain_work_epoch = Some(chain.epoch);
                    return Ok(());
                }
            }
            if self.chain_work_pending() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let _ = command;
        self.chain_work_epoch = Some(chain.epoch);
        Ok(())
    }
    fn native_swap_work_authority(&self, id: Id) -> Option<Arc<crate::interactive_authority::InteractiveAuthority>> {
        self.authority.as_ref().filter(|gate| {
            gate.has_native_swap_selection() && self.pending.as_ref().is_some_and(|pending| {
                pending.operation.native_command == id && pending.operation.swap().is_some()
            })
        }).cloned()
    }

    fn guard_selected_work(
        &mut self,
        job: WorkJob<OwnerProofJob, OwnerNetworkJob>,
        chain: Option<ChainDispatch>,
    ) -> std::result::Result<Option<WorkJob<OwnerProofJob, OwnerNetworkJob>>, ActorError> {
        let job = if let Some(deadline) = self
            .config
            .swap_original_continuation
            .as_ref()
            .and_then(|selected| selected.s18_effect_deadline())
        {
            match job {
                WorkJob::Network { ticket, job } => WorkJob::Network {
                    ticket,
                    job: OwnerNetworkJob::SelectedS18Deadline {
                        deadline,
                        job: Box::new(job),
                    },
                },
                WorkJob::Proof { .. } => return Err(ActorError::Backend),
            }
        } else {
            job
        };
        let job_id = match &job {
            WorkJob::Proof { ticket, .. } | WorkJob::Network { ticket, .. } => ticket.id,
        };
        let job = match self.native_swap_work_authority(job_id) {
            Some(gate) => match job {
                WorkJob::Proof { ticket, job } => WorkJob::Proof {
                    ticket,
                    job: OwnerProofJob::NativeSwapSelected { gate, job: Box::new(job) },
                },
                WorkJob::Network { ticket, job } => WorkJob::Network {
                    ticket,
                    job: OwnerNetworkJob::NativeSwapSelected { gate, job: Box::new(job) },
                },
            },
            None => job,
        };
        let Some(chain) = chain else {
            return Ok(Some(job));
        };
        if chain.check().is_err() {
            let ticket = match &job {
                WorkJob::Proof { ticket, .. } | WorkJob::Network { ticket, .. } => *ticket,
            };
            self.defer(ticket, DeferReason::Paused)?;
            return Ok(None);
        }
        Ok(Some(match job {
            WorkJob::Proof { ticket, job } => WorkJob::Proof {
                ticket,
                job: OwnerProofJob::Guarded {
                    chain,
                    job: Box::new(job),
                },
            },
            WorkJob::Network { ticket, job } => {
                #[cfg(feature = "pndr-local-network-candidate")]
                let job = match job {
                    OwnerNetworkJob::StakingSubmit(job) => {
                        OwnerNetworkJob::StakingSubmit(job.with_chain_dispatch(chain.clone()))
                    }
                    other => other,
                };
                WorkJob::Network {
                    ticket,
                    job: OwnerNetworkJob::Guarded {
                        chain,
                        job: Box::new(job),
                    },
                }
            }
        }))
    }
}
fn acquisition_command(command: &TypedRuntimeCommand) -> bool {
    matches!(command, TypedRuntimeCommand::Sync)
}

// A complete 60-second helper audit plus the existing 15-second Stop reserve.
// This prevents new intake at the tail; it does not interrupt an active audit.
fn receive_discovery_has_headroom(deadline: Option<Instant>, now: Instant) -> bool {
    deadline.is_some_and(|end| {
        end.checked_duration_since(now)
            .is_some_and(|remaining| remaining > Duration::from_secs(75))
    })
}

/// Reuse the protected workflow and imported-output indexes without invoking
/// the generic Activity path's contribution reconciliation or pending-state updates.
pub(crate) fn passive_activity_page(
    wallet: &mut WalletV2,
    view: &mut VerifiedIncremental,
    after: Option<&str>,
    limit: u16,
) -> Result<api::PassiveActivityPage> {
    use crate::wallet_store::pndr_workflow_store::WorkflowIntent;
    use api::{ActivityCursor, PassiveActivityItem, PassiveActivityKind};

    if limit == 0 || limit > api::MAX_ACTIVITY {
        return Err(WalletError::Limit);
    }
    let cursor = after
        .map(|value| api::activity_cursor(value).ok_or(WalletError::Request))
        .transpose()?;
    let selected = wallet.pndr_context(view)?;
    let nam = view.network_descriptor().nam_context();
    let selection = view.selection_hash();
    let context = api::PassiveOriginalContext {
        wallet_id: wallet.store.joint_head()?.wallet_identity()
            .map_err(|_| WalletError::History)?,
        selection: cec_abci::joint_head::Context {
            network: selected.network_id,
            config: selected.config_hash,
            profile: selected.profile_id,
            genesis: view.genesis_hash(),
        },
        nam_context_hex: hex::encode(nam.identity()),
        proof_hex: hex::encode(nam.proof),
        policy_hex: hex::encode(nam.policy),
    };
    let height = view.height();
    let observation = crate::pndr_fee_projection::fee_cut(view, height)?;
    let mut items = Vec::with_capacity(usize::from(limit));
    let mut remaining = limit;
    let mut next_after = None;
    let incoming_after = match cursor {
        Some(ActivityCursor::Incoming(nf)) => Some(nf),
        previous => {
            let after = match previous {
                Some(ActivityCursor::Outgoing(id)) => Some(id),
                _ => None,
            };
            let (operations, more) = wallet.store.pndr_workflow_operation_page(after, limit)?;
            for operation in operations {
                let kind = match &operation.intent {
                    WorkflowIntent::Payment(_) => PassiveActivityKind::Payment,
                    WorkflowIntent::ReservedPayment(_) => PassiveActivityKind::ReserveOnly,
                    WorkflowIntent::Contribution(approval) if approval.request.certify_only => {
                        PassiveActivityKind::CertifyOnlyContribution
                    }
                    WorkflowIntent::Contribution(_) => PassiveActivityKind::FeeContribution,
                    WorkflowIntent::Supply(_) => PassiveActivityKind::Supply,
                    WorkflowIntent::Swap(_) => PassiveActivityKind::Swap,
                };
                let request_hash = match kind {
                    PassiveActivityKind::Supply | PassiveActivityKind::Swap => None,
                    _ => Some(crate::native_session_operation_review::original_request_sha256(
                        &operation.fee_original()?,
                    )?),
                };
                let command_id = hex::encode(operation.command);
                remaining -= 1;
                items.push(PassiveActivityItem::Outgoing { command_id, request_hash, kind });
            }
            if more || remaining == 0 {
                let Some(PassiveActivityItem::Outgoing { command_id, .. }) = items.last() else {
                    return Err(WalletError::Artifact);
                };
                next_after = Some(format!("outgoing:{command_id}"));
                remaining = 0;
            }
            None
        }
    };
    if remaining > 0 {
        let (associations, more) = wallet.store.pndr_imported_associations(incoming_after, remaining)?;
        if more {
            let last = associations.last().ok_or(WalletError::Artifact)?;
            next_after = Some(format!("incoming:{}", hex::encode(last.nullifier)));
        }
        for association in associations {
            let nf = association.nullifier;
            let note = wallet.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
            if note.internal {
                continue;
            }
            let genesis_allocation = note.origin == context.selection.genesis;
            if association.tid != note.origin
                || note.nullifier != nf
                || association.commitment != note.commitment
                || association.output_index != note.output_index
                || association.position != note.position
                || association.network != context.selection.network
                || association.profile != context.selection.profile
                || association.genesis != context.selection.genesis
                || (association.accepted_height == 0) != genesis_allocation
            {
                return Err(WalletError::Note);
            }
            // The protected import index also contains H0 allocations used
            // by ordinary balances. They have no committed payment to hydrate.
            if genesis_allocation {
                continue;
            }
            items.push(PassiveActivityItem::Incoming { tx_id_hex: hex::encode(note.origin) });
        }
    }
    wallet.store.check_joint_selection(selection)?;
    Ok(api::PassiveActivityPage {
        context,
        observation,
        private_selection: selection,
        items,
        next_after,
    })
}

fn incoming_activity_allows_availability(receive_only: bool, s18_peer_intake: bool) -> bool {
    // Renewed S18 peer intake can observe its same-cut eligible receipt while
    // the receive-only command and work gates continue to own side effects.
    !receive_only || s18_peer_intake
}

#[cfg(test)]
#[test]
fn renewed_s18_peer_intake_can_observe_availability_with_receive_only_gates() {
    assert!(incoming_activity_allows_availability(false, false));
    assert!(!incoming_activity_allows_availability(true, false));
    assert!(incoming_activity_allows_availability(true, true));

    let observation = TypedRuntimeCommand::ContactPayment {
        operation: Command::IncomingActivity {
            tx_id_hex: "11".repeat(32),
        },
    };
    assert!(receive_only_command(&observation, None));
    assert!(!receive_only_command(
        &TypedRuntimeCommand::OrdinaryBalances,
        None
    ));
    let continuation = TypedRuntimeCommand::ContactPayment {
        operation: Command::Continue {
            command_id: "11".repeat(16),
        },
    };
    assert!(!receive_only_command(&continuation, None));
}

pub(crate) fn receive_only_command(command: &TypedRuntimeCommand, abort_trade: Option<Id>) -> bool {
    if let TypedRuntimeCommand::Swap {
        operation:
            crate::swap_owner::Command::External {
                trade_id_hex,
                operation: crate::swap_owner::ExternalCommand::Abort,
            },
    } = command
    {
        return abort_trade.is_some_and(|expected| full_id(trade_id_hex).ok() == Some(expected));
    }
    matches!(
        command,
        TypedRuntimeCommand::Status
            | TypedRuntimeCommand::Sync
            | TypedRuntimeCommand::Stop
            | TypedRuntimeCommand::ReceivedSpendability { .. }
            | TypedRuntimeCommand::ContactPayment {
                operation: Command::Discover { .. } | Command::IncomingActivity { .. }
            }
    )
}
// This is the same independently selected parent consumed by the real Abort
// backend. Missing scope/parent never creates a fresh transport allowance.
pub(crate) fn selected_abort_reply_parent(
    receive_only: bool,
    trade: Option<Id>,
    parent: Option<Instant>,
) -> Option<crate::runtime_ipc::AbortReplyParent> {
    if !receive_only {
        return None;
    }
    Some((hex::encode(trade?), parent?))
}

#[cfg(test)]
#[test]
fn reply1_owner_parent_binding_preserves_scope_and_expiry() {
    let parent = Instant::now() + Duration::from_secs(1);
    let selected = selected_abort_reply_parent(true, Some([0x11; 32]), Some(parent)).unwrap();
    assert_eq!(selected.0, "11".repeat(32));
    assert_eq!(selected.1, parent);
    assert!(selected_abort_reply_parent(false, Some([0x11; 32]), Some(parent)).is_none());
    assert!(selected_abort_reply_parent(true, None, Some(parent)).is_none());
    assert!(selected_abort_reply_parent(true, Some([0x11; 32]), None).is_none());
    let expired = Instant::now() - Duration::from_secs(1);
    let selected = selected_abort_reply_parent(true, Some([0x11; 32]), Some(expired)).unwrap();
    assert_eq!(selected.1, expired);
    assert!(history_observation_deadline(Some(selected.1), Instant::now()).is_err());
}

fn receive_only_refusal() -> RuntimeResponse {
    let mut response = RuntimeResponse::new(ResponseStatus::Refused);
    response.error_code = Some(ResponseCode::AuthorityGuarded);
    response
}

#[cfg(test)]
#[test]
fn receiving_actor_refuses_original_continuation_and_financial_commands() {
    let abort = |trade: &str| TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::External {
            trade_id_hex: trade.into(),
            operation: crate::swap_owner::ExternalCommand::Abort,
        },
    };
    assert!(!receive_only_command(&abort(&"11".repeat(32)), None));
    assert!(receive_only_command(
        &abort(&"11".repeat(32)),
        Some([0x11; 32])
    ));
    assert!(!receive_only_command(
        &abort(&"22".repeat(32)),
        Some([0x11; 32])
    ));
    let status = TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::External {
            trade_id_hex: "11".repeat(32),
            operation: crate::swap_owner::ExternalCommand::Status,
        },
    };
    assert!(!receive_only_command(&status, Some([0x11; 32])));
    let now = Instant::now();
    assert!(!receive_discovery_has_headroom(None, now));
    assert!(!receive_discovery_has_headroom(
        Some(now + Duration::from_secs(75)),
        now
    ));
    assert!(receive_discovery_has_headroom(
        Some(now + Duration::from_secs(76)),
        now
    ));
    for command in [
        TypedRuntimeCommand::Status,
        TypedRuntimeCommand::Sync,
        TypedRuntimeCommand::Stop,
        TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: "11".repeat(32),
        },
        TypedRuntimeCommand::ContactPayment {
            operation: Command::IncomingActivity { tx_id_hex: "11".repeat(32) },
        },
        TypedRuntimeCommand::ContactPayment {
            operation: Command::Discover { limit: 1 },
        },
    ] {
        assert!(receive_only_command(&command, None));
    }
    for command in [
        TypedRuntimeCommand::ContactPayment {
            operation: Command::Continue {
                command_id: "11".repeat(16),
            },
        },
        TypedRuntimeCommand::ContactPayment {
            operation: Command::Supply {
                command_id: "11".repeat(16),
                request: api::SupplyRequest::Burn {
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                    asset_hex: "11".repeat(32),
                    amount: 1,
                    fee: 1,
                },
            },
        },
        TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::MonitorTick {
                trade_id_hex: "11".repeat(32),
            },
        },
        TypedRuntimeCommand::Resume,
    ] {
        assert!(!receive_only_command(&command, Some([0x11; 32])));
        let refusal = receive_only_refusal();
        assert!(refusal.status == ResponseStatus::Refused);
        assert!(refusal.error_code == Some(ResponseCode::AuthorityGuarded));
    }
}

/// Restore only the exact bounded completed Discovery DATA consumed by execute.
/// No private view, current head, grant, or command identity is retained here.
fn retain_discovery_response(
    last_discovery: &mut Option<(u16, u16)>,
    quiescent: bool,
    command: &TypedRuntimeCommand,
    response: &RuntimeResponse,
) -> bool {
    if !quiescent || last_discovery.is_some() {
        return false;
    }
    let TypedRuntimeCommand::ContactPayment {
        operation: operation @ Command::Discover {
            limit: api::MAX_ACTIVITY,
        },
    } = command
    else {
        return false;
    };
    let Some(
        discovery @ Response::Discovery {
            new_requests,
            new_payments,
        },
    ) = response.contact_payment.as_ref()
    else {
        return false;
    };
    if !discovery.valid_for(operation) || response.private_control_delivery.is_some() {
        return false;
    }
    // Follow the existing exact-response check: unrelated optional projections
    // and refusals cannot silently become a successful Discovery completion.
    let mut expected = RuntimeResponse::new(ResponseStatus::Observed);
    expected.contact_payment = Some(discovery.clone());
    let Ok(actual) = serde_json::to_vec(response) else {
        return false;
    };
    if Some(actual) != serde_json::to_vec(&expected).ok() {
        return false;
    }
    *last_discovery = Some((*new_requests, *new_payments));
    true
}

#[cfg(test)]
mod discovery_reply_tests {
    use super::*;
    use crate::{
        interactive_authority::{InteractiveAuthority, WireAuthorization},
        runtime_actor::RuntimeActor,
        runtime_ipc::{self, UnixServer},
    };
    use std::{
        fs,
        os::unix::fs::DirBuilderExt,
        sync::{
            atomic::{AtomicUsize, Ordering},
            mpsc::{self, Receiver, SyncSender},
        },
        thread,
        time::{Duration, SystemTime, UNIX_EPOCH},
    };

    fn discover(limit: u16) -> TypedRuntimeCommand {
        TypedRuntimeCommand::ContactPayment {
            operation: Command::Discover { limit },
        }
    }
    fn completed() -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(Response::Discovery {
            new_requests: 1,
            new_payments: 2,
        });
        response
    }

    #[test]
    fn undelivered_discovery_requires_exact_completion_and_quiescent_empty_slot() {
        let command = discover(api::MAX_ACTIVITY);
        let response = completed();
        let mut slot = None;
        assert!(!retain_discovery_response(
            &mut slot, false, &command, &response
        ));
        assert!(!retain_discovery_response(
            &mut slot,
            true,
            &discover(1),
            &response
        ));
        assert!(!retain_discovery_response(
            &mut slot,
            true,
            &TypedRuntimeCommand::Status,
            &response
        ));
        for status in [
            ResponseStatus::Accepted,
            ResponseStatus::Refused,
            ResponseStatus::Unknown,
        ] {
            let mut changed = response.clone();
            changed.status = status;
            assert!(!retain_discovery_response(
                &mut slot, true, &command, &changed
            ));
        }
        let mut changed = response.clone();
        changed.error_code = Some(ResponseCode::AuthorityGuarded);
        assert!(!retain_discovery_response(
            &mut slot, true, &command, &changed
        ));
        changed = response.clone();
        changed.command_id = Some("11".repeat(16));
        assert!(!retain_discovery_response(
            &mut slot, true, &command, &changed
        ));
        changed = response.clone();
        changed.swap = Some(serde_json::json!({}));
        assert!(!retain_discovery_response(
            &mut slot, true, &command, &changed
        ));
        changed = response.clone();
        changed.contact_payment = Some(Response::Discovery {
            new_requests: api::MAX_ACTIVITY + 1,
            new_payments: 0,
        });
        assert!(!retain_discovery_response(
            &mut slot, true, &command, &changed
        ));
        assert!(slot.is_none());
        assert!(retain_discovery_response(
            &mut slot, true, &command, &response
        ));
        assert_eq!(slot, Some((1, 2)));
        assert!(!retain_discovery_response(
            &mut slot, true, &command, &response
        ));
        assert_eq!(slot, Some((1, 2)));
    }

    struct ManagedDiscovery {
        gate: Option<Arc<InteractiveAuthority>>,
        retain_generic: bool,
        wire: Option<WireAuthorization>,
        completed: Option<(u16, u16)>,
        hold: Option<(SyncSender<()>, Receiver<()>)>,
        restored: SyncSender<()>,
        calls: Arc<AtomicUsize>,
        passes: Arc<AtomicUsize>,
    }
    impl Backend for ManagedDiscovery {
        type ProofJob = ();
        type NetworkJob = ();
        type ProofResult = ();
        type NetworkResult = ();
        fn authorization_gate(&self) -> Option<Arc<InteractiveAuthority>> {
            self.gate.clone()
        }
        fn retain_late_observations(&self) -> bool {
            self.retain_generic
        }
        fn set_authorization(&mut self, wire: Option<WireAuthorization>) {
            self.wire = wire;
        }
        fn execute(
            &mut self,
            request: RuntimeRequest,
        ) -> std::result::Result<RuntimeResponse, ActorError> {
            if self.gate.as_ref().is_some_and(|gate| {
                gate.admit_runtime(self.wire.as_ref(), &request.command)
                    .is_err()
            }) {
                return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
            }
            assert!(matches!(
                request.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Discover {
                        limit: api::MAX_ACTIVITY
                    }
                }
            ));
            self.calls.fetch_add(1, Ordering::SeqCst);
            if let Some((new_requests, new_payments)) = self.completed.take() {
                if let Some((entered, release)) = self.hold.take() {
                    entered.send(()).unwrap();
                    release.recv_timeout(Duration::from_secs(5)).unwrap();
                }
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.contact_payment = Some(Response::Discovery {
                    new_requests,
                    new_payments,
                });
                Ok(response)
            } else {
                self.passes.fetch_add(1, Ordering::SeqCst);
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
        }
        fn retain_undelivered_response(
            &mut self,
            command: &TypedRuntimeCommand,
            response: &RuntimeResponse,
        ) {
            // Exercise the production exact-DTO restoration. The actor's
            // generic late-observation cache stays disabled for this backend.
            if retain_discovery_response(&mut self.completed, true, command, response) {
                self.restored.send(()).unwrap();
            }
        }
        fn select_work(
            &mut self,
            _: Pool,
        ) -> std::result::Result<Option<WorkJob<(), ()>>, ActorError> {
            Ok(None)
        }
        fn prove(_: ()) -> std::result::Result<(), WorkerError> {
            Ok(())
        }
        fn network(_: ()) -> std::result::Result<(), WorkerError> {
            Ok(())
        }
        fn apply_result(
            &mut self,
            _: JobTicket,
            _: WorkerResult<(), ()>,
        ) -> std::result::Result<Apply, ActorError> {
            Ok(Apply::Applied)
        }
        fn defer(&mut self, _: JobTicket, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
        fn cancel_all_durable(&mut self, _: DeferReason) -> std::result::Result<(), ActorError> {
            Ok(())
        }
    }

    #[test]
    fn managed_discovery_timeout_retains_completion_for_fresh_grant_once_through_real_ipc() {
        let root = std::env::temp_dir().join(format!(
            "cec-managed-discovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let delayed_socket = root.join("b.sock");
        let gate = InteractiveAuthority::new([31; 32], true, [32; 32]).unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let command = discover(api::MAX_ACTIVITY);
        let approve = || {
            gate.approve_ordinary(&session, &gate.preview_runtime(&session, &command).unwrap())
                .unwrap()
        };
        let calls = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let (entered, entering) = mpsc::sync_channel(1);
        let (release, held) = mpsc::sync_channel(1);
        let (restored, retained) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            ManagedDiscovery {
                gate: Some(gate.clone()),
                retain_generic: false,
                wire: None,
                completed: Some((1, 2)),
                hold: Some((entered, held)),
                restored,
                calls: calls.clone(),
                passes: passes.clone(),
            },
        )
        .unwrap();
        let proxy = UnixServer::bind_authorized_reply_test(
            &delayed_socket,
            actor.channels(),
            gate.clone(),
            Duration::from_millis(40),
        )
        .unwrap();
        let refused = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert!(refused.error_code == Some(ResponseCode::AuthorityGuarded));
        assert_eq!(calls.load(Ordering::SeqCst), 0);
        let original_wire = approve();
        let delayed_wire = original_wire.clone();
        let delayed_command = command.clone();
        let caller = thread::spawn(move || {
            runtime_ipc::call_authorized_guarded(
                &delayed_socket,
                delayed_command,
                &delayed_wire,
                || Ok(()),
            )
            .unwrap()
        });
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
        let unknown = caller.join().unwrap();
        assert!(unknown.status == ResponseStatus::Unknown);
        assert!(unknown.error_code == Some(ResponseCode::QueryCommand));
        // Join the proxy workers before releasing execute, so the timed-out
        // actor receiver is certainly gone rather than racing socket teardown.
        drop(proxy);
        release.send(()).unwrap();
        retained.recv_timeout(Duration::from_secs(5)).unwrap();
        assert_eq!(passes.load(Ordering::SeqCst), 0);
        // A lost reply does not renew the original consumed ordinary grant.
        let reused =
            runtime_ipc::call_authorized_guarded(&socket, command.clone(), &original_wire, || {
                Ok(())
            })
            .unwrap();
        assert!(reused.error_code == Some(ResponseCode::AuthorityGuarded));
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        let observed =
            runtime_ipc::call_authorized_guarded(&socket, command.clone(), &approve(), || Ok(()))
                .unwrap();
        assert!(observed.status == ResponseStatus::Observed);
        assert!(matches!(
            observed.contact_payment,
            Some(Response::Discovery {
                new_requests: 1,
                new_payments: 2
            })
        ));
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(passes.load(Ordering::SeqCst), 0);
        let next =
            runtime_ipc::call_authorized_guarded(&socket, command.clone(), &approve(), || Ok(()))
                .unwrap();
        assert!(next.status == ResponseStatus::Accepted);
        assert_eq!(passes.load(Ordering::SeqCst), 1);
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn unmanaged_discovery_timeout_has_one_generic_completion_without_backend_duplicate() {
        let root = std::env::temp_dir().join(format!(
            "cec-unmanaged-discovery-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let socket = root.join("a.sock");
        let delayed_socket = root.join("b.sock");
        let command = discover(api::MAX_ACTIVITY);
        let calls = Arc::new(AtomicUsize::new(0));
        let passes = Arc::new(AtomicUsize::new(0));
        let (entered, entering) = mpsc::sync_channel(1);
        let (release, held) = mpsc::sync_channel(1);
        let (restored, retained) = mpsc::sync_channel(1);
        let actor = RuntimeActor::start(
            &socket,
            ManagedDiscovery {
                gate: None,
                retain_generic: true,
                wire: None,
                completed: Some((1, 2)),
                hold: Some((entered, held)),
                restored,
                calls: calls.clone(),
                passes: passes.clone(),
            },
        )
        .unwrap();
        let proxy = UnixServer::bind_reply_test(
            &delayed_socket,
            actor.channels(),
            Duration::from_millis(40),
        )
        .unwrap();
        let delayed_command = command.clone();
        let caller =
            thread::spawn(move || runtime_ipc::call(&delayed_socket, delayed_command).unwrap());
        entering.recv_timeout(Duration::from_secs(5)).unwrap();
        let unknown = caller.join().unwrap();
        assert!(unknown.status == ResponseStatus::Unknown);
        assert!(unknown.error_code == Some(ResponseCode::QueryCommand));
        drop(proxy);
        release.send(()).unwrap();
        let observed = runtime_ipc::call(&socket, command.clone()).unwrap();
        assert!(observed.status == ResponseStatus::Observed);
        assert!(matches!(
            observed.contact_payment,
            Some(Response::Discovery {
                new_requests: 1,
                new_payments: 2,
            })
        ));
        // Generic delivery skips execute and consumes the sole completed result.
        assert_eq!(calls.load(Ordering::SeqCst), 1);
        assert_eq!(passes.load(Ordering::SeqCst), 0);
        assert!(matches!(
            retained.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        let next = runtime_ipc::call(&socket, command).unwrap();
        assert!(next.status == ResponseStatus::Accepted);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        assert_eq!(passes.load(Ordering::SeqCst), 1);
        assert!(matches!(
            retained.try_recv(),
            Err(mpsc::TryRecvError::Empty)
        ));
        assert!(actor.shutdown().unwrap().result.is_ok());
        fs::remove_dir_all(root).unwrap();
    }
}

impl Backend for PndrOwnerBackend {
    fn informational_abort_reply_parent(&self) -> Option<crate::runtime_ipc::AbortReplyParent> {
        selected_abort_reply_parent(
            self.config.receive_only,
            self.config.receive_only_external_abort_trade,
            self.config.observation_deadline,
        )
    }
    type ProofJob = OwnerProofJob;
    type NetworkJob = OwnerNetworkJob;
    type ProofResult = OwnerProofResult;
    type NetworkResult = OwnerNetworkResult;
    fn retain_late_observations(&self) -> bool {
        // A completed late read is reusable only while neither selection lane
        // can advance or defer work, including select_work(None) mutations.
        // Completed last_discovery DATA alone schedules no background work.
        self.pending.is_none()
            && !self.staking_busy()
            && self.inflight.is_none()
            && self.pending_request.is_none()
            && self.request_work.is_none()
            && !self.discover_requested
            && !self.request_discover_requested
            && self.discovery_counts.is_none()
    }
    fn authorization_gate(
        &self,
    ) -> Option<Arc<crate::interactive_authority::InteractiveAuthority>> {
        self.authority.clone()
    }
    fn set_authorization(&mut self, wire: Option<crate::interactive_authority::WireAuthorization>) {
        self.authorization = wire;
    }
    fn execute(
        &mut self,
        request: RuntimeRequest,
    ) -> std::result::Result<RuntimeResponse, ActorError> {
        let confirming = matches!(
            &request.command,
            TypedRuntimeCommand::ContactPayment { operation: Command::Confirm { .. } }
        );
        let acquisition = acquisition_command(&request.command);
        let requires_current = crate::native_chain_trust::requires_current(&request.command);
        if !self.config.s18_peer_intake
            && matches!(
                request.command,
                TypedRuntimeCommand::ContactPayment { operation: Command::Protection { .. } }
            )
        {
            return Ok(self.protection_command(request.command)
                .unwrap_or_else(|error| RuntimeResponse::refused(code(&error))));
        }
        if self.protection_slot.as_ref().is_some_and(protection_maintenance::Slot::active)
            && !matches!(request.command, TypedRuntimeCommand::Status | TypedRuntimeCommand::Stop)
        {
            let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
            response.error_code = Some(ResponseCode::TransportBusy);
            response.command_id = request.command.command_id().map(str::to_owned);
            return Ok(response);
        }
        let installed_admission = if self.current_chain_selected() && requires_current {
            match self.chain_dispatch_for_acquisition(acquisition) {
                Ok(chain) => chain.filter(|_| self.config.installed_chain),
                Err(_) => {
                    if confirming {
                        eprintln!(
                            "PNDR_CONFIRM stage=execute_chain status=FAIL class=current_chain"
                        );
                    }
                    return Ok(RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
                }
            }
        } else {
            None
        };
        if self.recovered_observation
            && !self
                .recovered_observation_command(&request.command)
                .map_err(|error| terminal_backend_error("recovered_command_gate", &error))?
        {
            return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
        }
        if self.config.receive_only {
            let peer_balance_read = self.config.s18_peer_intake
                && matches!(request.command, TypedRuntimeCommand::OrdinaryBalances);
            if !(peer_balance_read
                || receive_only_command(
                    &request.command,
                    self.config.receive_only_external_abort_trade,
                )) || (matches!(
                &request.command,
                TypedRuntimeCommand::Sync
                    | TypedRuntimeCommand::ContactPayment {
                        operation: Command::Discover { .. }
                    }
            ) && !receive_discovery_has_headroom(
                self.config.observation_deadline,
                Instant::now(),
            )) {
                return Ok(receive_only_refusal());
            }
        }
        if self
            .config
            .swap_original_continuation
            .as_ref()
            .is_some_and(|selected| !selected.allows(&request.command))
        {
            let mut response = RuntimeResponse::new(ResponseStatus::Refused);
            response.error_code = Some(ResponseCode::AuthorityGuarded);
            return Ok(response);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(response) =
            staking_status_deferral(&request.command, self.staking_inflight, self.inflight)
        {
            return Ok(response);
        }
        if matches!(
            &request.command,
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::MonitorTick { .. }
                    | crate::swap_owner::Command::MonitorStatus { .. }
            }
        ) && self.pending.as_ref().is_some_and(|pending| {
            protection_inflight(
                pending.phase,
                pending.operation.native_command,
                self.inflight,
            )
        }) {
            let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
            response.error_code = Some(ResponseCode::TransportBusy);
            return Ok(response);
        }
        // A query of the detached protection job must not queue Current behind
        // that job on the same serial coordinator just to report it is busy.
        // Every other request, and this query after the flight ends, retains
        // the ordinary fresh view checks below.
        if let Some(response) = self
            .pending
            .as_ref()
            .filter(|p| p.native.is_some())
            .and_then(|pending| {
                protection_query_deferral(
                    &request.command,
                    pending.operation.command,
                    pending.operation.native_command,
                    pending.phase,
                    self.inflight,
                )
            })
        {
            return Ok(response);
        }
        let recovery_targeted = match &request.command {
            TypedRuntimeCommand::ContactPayment {
                operation:
                    Command::Supply { command_id, .. }
                    | Command::Confirm { command_id, .. }
                    | Command::Continue { command_id },
            } => self
                .owner_recovery
                .as_ref()
                .is_some_and(|permit| local(command_id).ok() == Some(permit.owner_command())),
            _ => false,
        };
        #[cfg(test)]
        let financial_kind = match &request.command {
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Contribute { .. },
            } => Some("CONTRIBUTE"),
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Supply { .. },
            } => Some("SUPPLY"),
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm { .. },
            } => Some("CONFIRM"),
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Continue { .. },
            } => Some("CONTINUE"),
            _ => None,
        };
        // The detached protection job can occupy the same serial coordinator
        // needed by this read. Attribute the failure to the head's actual read
        // authority: a resumed pending operation can hold a distinct connected
        // release authority. No command executes on an unchecked view.
        let protection_authority = self
            .pending
            .as_ref()
            .filter(|pending| {
                protection_inflight(
                    pending.phase,
                    pending.operation.native_command,
                    self.inflight,
                )
            })
            .filter(|pending| pending.native.is_some())
            .and_then(|_| self.wallet.store.joint_head().ok()?.publication_authority());
        let before = protection_authority
            .as_ref()
            .and_then(|authority| authority.diagnostic_position().ok());
        let selection = self.view.selection_hash();
        #[cfg(test)]
        let refresh_started = Instant::now();
        let refreshed = self.wallet.refresh_view(&mut self.view);
        #[cfg(test)]
        eprintln!(
            "PNDR_OWNER_REFRESH stage=EXECUTE_BEFORE elapsed_ms={} ok={}",
            refresh_started.elapsed().as_millis(),
            refreshed.is_ok()
        );
        if let Err(error) = refreshed {
            if let (Some(authority), Some(before)) = (protection_authority.as_ref(), before) {
                if unavailable_current_refresh(authority, before, selection, &error) {
                    let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
                    response.error_code = Some(ResponseCode::TransportBusy);
                    response.command_id = request.command.command_id().map(str::to_owned);
                    return Ok(response);
                }
            }
            return Err(terminal_backend_error("execute_before_refresh", &error));
        }
        // A wire grant is exact consent, never chain authority. Current-profile
        // commands must match the selected sealed F snapshot after any wait.
        let refreshed_chain = match installed_admission.as_ref() {
            Some(chain) => self.check_installed_admission(chain),
            None if self.current_chain_selected() && requires_current => {
                self.chain_dispatch().map(|_| ())
            }
            None => Ok(()),
        };
        if refreshed_chain.is_err() {
            if confirming {
                eprintln!("PNDR_CONFIRM stage=refreshed_chain status=FAIL class=current_chain");
            }
            return Ok(RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
        }
        // Refresh above may wait on the selected CURRENT service. Consume exact
        // authority only after it returns, immediately before real admission.
        let native_dispatch_admits = self.view.network_descriptor().native_swap_admission()
            && matches!(
                &request.command,
                TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::Fund { .. }
                        | crate::swap_owner::Command::Claim { .. }
                        | crate::swap_owner::Command::Refund { .. }
                        | crate::swap_owner::Command::Continue { .. }
                }
            );
        let admitted_native_swap_review = match self.authority.as_ref() {
            Some(gate) if !native_dispatch_admits => match gate.admit_runtime_at_epoch(
                self.authorization.as_ref(),
                &request.command,
                installed_admission.as_ref().map(ChainDispatch::epoch),
            ) {
                Ok(review) => review,
                Err(_) => {
                    if confirming {
                        eprintln!("PNDR_CONFIRM stage=execute_authority status=FAIL class=authority_guarded");
                    }
                    return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
                }
            },
            _ => None,
        };
        if self.current_chain_selected()
            && (!self.config.installed_chain || requires_current)
            && matches!(
                crate::interactive_authority::classify(&request.command),
                crate::interactive_authority::ActionClass::Ordinary
                    | crate::interactive_authority::ActionClass::Sensitive
            )
        {
            if let Err(error) =
                self.stage_chain_work(&request.command, installed_admission.as_ref())
            {
                if confirming {
                    eprintln!("PNDR_CONFIRM stage=effect_epoch status=FAIL class=current_chain");
                }
                let code = if matches!(error, WalletError::Busy) {
                    ResponseCode::TransportBusy
                } else {
                    ResponseCode::ChainTrustGuarded
                };
                return Ok(RuntimeResponse::refused(code));
            }
        }
        if installed_admission
            .as_ref()
            .is_some_and(|chain| self.check_installed_admission(chain).is_err())
        {
            return Ok(RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
        }
        let fixed_create = matches!(
            &request.command,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::CreateFixedRequest { .. }
            }
        );
        self.admitted_native_swap_review = admitted_native_swap_review;
        let result = self.commands(request.command, installed_admission.as_ref());
        self.admitted_native_swap_review = None;
        if recovery_targeted && result.is_err() {
            // A refused attempt on the authorized command also exhausts the
            // process-local permit. Queries and unrelated refusals do not run it.
            self.owner_recovery = None;
        }
        // Workflow/contact commits advance the same encrypted joint selection.
        // Keep the genuine native view bound to that selected head before a
        // later signing/import job; this creates no new financial observation.
        #[cfg(test)]
        let refresh_started = Instant::now();
        let refreshed = self.wallet.refresh_view(&mut self.view);
        #[cfg(test)]
        eprintln!(
            "PNDR_OWNER_REFRESH stage=EXECUTE_AFTER elapsed_ms={} ok={}",
            refresh_started.elapsed().as_millis(),
            refreshed.is_ok()
        );
        refreshed.map_err(|error| terminal_backend_error("execute_after_refresh", &error))?;
        let current_after_effect = match installed_admission.as_ref() {
            Some(chain) => self.check_installed_admission(chain),
            None if self.current_chain_selected() && requires_current => {
                self.chain_dispatch().map(|_| ())
            }
            None => Ok(()),
        };
        if current_after_effect.is_err() {
            if confirming {
                eprintln!("PNDR_CONFIRM stage=reply_chain status=FAIL class=current_chain");
            }
            return Ok(RuntimeResponse::refused(ResponseCode::ChainTrustGuarded));
        }
        match result {
            Ok(response) => Ok(response),
            Err(error) => {
                if fixed_create {
                    eprintln!(
                        "PNDR_FIXED_REQUEST_DEFER stage=ADMISSION class={}",
                        backend_error_class(&error)
                    );
                }
                let mut response = RuntimeResponse::refused(code(&error));
                if matches!(error, WalletError::ContactUnavailable) {
                    response.status = ResponseStatus::Deferred;
                }
                #[cfg(test)]
                if let Some(kind) = financial_kind {
                    eprintln!(
                        "PNDR_OWNER_FINANCIAL kind={kind} response={}",
                        serde_json::json!({"status":response.status,"code":response.error_code})
                    );
                }
                Ok(response)
            }
        }
    }
    fn undelivered_private(&mut self, command: &TypedRuntimeCommand) {
        match command.private_control_cancellation() {
            Some(TypedRuntimeCommand::ControlCancel { token }) => {
                let _ = self.control_jobs.cancel(&token);
            }
            Some(TypedRuntimeCommand::SnapshotCancel { token }) => {
                let _ = self.snapshot_jobs.cancel(&token);
            }
            _ => {}
        }
    }
    fn retain_undelivered_response(
        &mut self,
        command: &TypedRuntimeCommand,
        response: &RuntimeResponse,
    ) {
        let quiescent = self.retain_late_observations();
        retain_discovery_response(&mut self.last_discovery, quiescent, command, response);
    }
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> std::result::Result<Option<WorkJob<Self::ProofJob, Self::NetworkJob>>, ActorError> {
        let _s18_parent = self
            .config
            .swap_original_continuation
            .as_ref()
            .and_then(|selected| selected.s18_effect_deadline())
            .map(cec_abci::pndr_transport::request_deadline_scope);
        if self.protection_slot.as_ref().is_some_and(protection_maintenance::Slot::active) {
            if pool == Pool::Network && self.inflight.is_none() && !self.policy.paused
                && let Some((ticket, work)) = self.protection_work()
            {
                self.inflight = Some((ticket, pool));
                return Ok(Some(WorkJob::Network { ticket, job: OwnerNetworkJob::ProtectionMaintenance(work) }));
            }
            self.note_confirm_work_block(ConfirmWorkBlock::ProtectionLane);
            return Ok(None);
        }
        // A quiescent installed owner has no chain-bound work to sample.
        if self.config.installed_chain && !self.chain_work_pending() {
            return Ok(None);
        }
        // No current permission survives an expiry or selected trust change.
        // Refusal leaves original operations and their input locks intact.
        let chain = match self.chain_dispatch() {
            Ok(chain) => chain,
            Err(_) => {
                self.note_confirm_work_block(ConfirmWorkBlock::CurrentChain);
                return Ok(None);
            }
        };
        if chain
            .as_ref()
            .is_some_and(|chain| self.chain_work_epoch != Some(chain.epoch))
        {
            self.note_confirm_work_block(ConfirmWorkBlock::ChainEpoch);
            return Ok(None);
        }
        if self.authority.as_ref().is_some_and(|gate| !gate.active()) {
            self.note_confirm_work_block(ConfirmWorkBlock::InactiveSession);
            return Ok(None);
        }
        let _native_swap_selection = match self.pending.as_ref().and_then(|pending| {
            self.native_swap_work_authority(pending.operation.native_command)
        }) {
            Some(gate) => match gate.lease_selected_native_swap() {
                Ok(lease) => Some(lease),
                Err(_) => return Ok(None),
            },
            None => None,
        };
        if self.recovered_observation {
            let Some(original) = self.recovered_original else {
                return Ok(None);
            };
            if self
                .pending
                .as_ref()
                .is_some_and(|pending| pending.operation.command != original)
                || self.staking_busy()
                || self.pending_request.is_some()
                || self.request_work.is_some()
                || self.request_discover_requested
            {
                return Err(ActorError::Backend);
            }
            if self.pending.is_none() && !self.discover_requested {
                match self.recovered_tail {
                    Some((next, end))
                        if Instant::now() >= next
                            && Instant::now() < end
                            && !self.payment_discover_deferred =>
                    {
                        self.queue_discovery();
                        self.request_discover_requested = false;
                    }
                    _ => return Ok(None),
                }
            }
        }
        if self.config.receive_only {
            // Keep the normal receive worker and its guarded import/protection
            // path. No outgoing, proof, seal, release, request or staking
            // selection is reachable, even if retained outgoing DATA exists.
            if pool != Pool::Network
                || self.policy.paused
                || self.inflight.is_some()
                || !self.discover_requested
                || self.payment_discover_deferred
                || !receive_discovery_has_headroom(self.config.observation_deadline, Instant::now())
            {
                return Ok(None);
            }
            self.discover_requested = false;
            let ticket = self
                .ticket(self.policy_id, pool)
                .map_err(|_| ActorError::Backend)?;
            return self.guard_selected_work(
                WorkJob::Network {
                    ticket,
                    job: OwnerNetworkJob::Discover {
                        services: self.services.clone(),
                        deadline: self.config.observation_deadline,
                    },
                },
                chain,
            );
        }
        // Expiry clears queued witnesses even while ordinary proof work is paused.
        self.control_jobs.expire();
        self.snapshot_jobs.expire();
        // Off-chain jobs use the same bounded workers, with no durable ticket,
        // policy-generation write, reservation or financial continuation.
        if pool == Pool::Proof && !self.policy.paused {
            if let Some((ticket, job)) = self.snapshot_jobs.take_work() {
                return self.guard_selected_work(
                    WorkJob::Proof {
                        ticket,
                        job: OwnerProofJob::Snapshot(job),
                    },
                    chain,
                );
            }
            if let Some((ticket, job)) = self.control_jobs.take_work() {
                return self.guard_selected_work(
                    WorkJob::Proof {
                        ticket,
                        job: OwnerProofJob::Control(job),
                    },
                    chain,
                );
            }
        }
        if self.policy.paused || self.inflight.is_some() {
            let reason = if self.policy.paused {
                ConfirmWorkBlock::Paused
            } else {
                ConfirmWorkBlock::BusyLane
            };
            self.note_confirm_work_block(reason);
            return Ok(None);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        let staking_proof_waiting = self.staking_proof.is_some();
        #[cfg(not(feature = "pndr-local-network-candidate"))]
        let staking_proof_waiting = false;
        // These phases can only prepare or dispatch a network job. A proof
        // turn cannot change them, and the network turn independently checks
        // the current monitor before preparation, handoff and release.
        if pool == Pool::Proof
            && !staking_proof_waiting
            && self.pending.as_ref().is_some_and(|pending| {
                matches!(
                    pending.phase,
                    Phase::RetainedReady | Phase::ProtectionReady | Phase::ReleaseReady
                )
            })
        {
            return Ok(None);
        }
        if let Some(operation) = self
            .pending
            .as_ref()
            .map(|pending| pending.operation.clone())
        {
            if let Err(error) = proof_stage("SELECT_WORK_MONITOR_DEADLINE", || {
                self.monitor_operation_deadline(&operation)
            }) {
                self.defer_pending(&error);
                return Ok(None);
            }
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if pool == Pool::Network {
            if let Some((plan, job)) = self.staking_submit.take() {
                let ticket = self.ticket(plan, pool).map_err(|_| ActorError::Backend)?;
                self.staking_inflight = Some(plan);
                return self.guard_selected_work(
                    WorkJob::Network {
                        ticket,
                        job: OwnerNetworkJob::StakingSubmit(job),
                    },
                    chain,
                );
            }
        }
        if pool == Pool::Proof {
            #[cfg(feature = "pndr-local-network-candidate")]
            if let Some((plan, job)) = self.staking_proof.take() {
                let ticket = self.ticket(plan, pool).map_err(|_| ActorError::Backend)?;
                self.staking_inflight = Some(plan);
                return self.guard_selected_work(
                    WorkJob::Proof {
                        ticket,
                        job: OwnerProofJob::Staking(job),
                    },
                    chain,
                );
            }
            let Some(mut pending) = self.pending.take() else {
                return Ok(None);
            };
            // Taking consumes the process-local continuation even if any later
            // preparation/preflight fails. The durable disposition stays spent.
            let mut owner_recovery = if pending.phase == Phase::Begin {
                self.owner_recovery.take()
            } else {
                None
            };
            let recovering = owner_recovery.is_some()
                || pending
                    .intent
                    .as_ref()
                    .is_some_and(|intent| intent.recovery_matches(&pending.operation));
            let result = (|| -> Result<Option<(PndrProofIntent, Instant)>> {
                proof_stage("PREPROOF_MONITOR_DEADLINE", || {
                    self.monitor_operation_deadline(&pending.operation)
                })?;
                if matches!(pending.phase, Phase::Begin | Phase::ProofReady)
                    && self
                        .wallet
                        .pndr_owner_proof_dispatched(pending.operation.native_command)?
                    && owner_recovery
                        .as_ref()
                        .is_none_or(|permit| !permit.matches(&pending.operation))
                    && pending
                        .intent
                        .as_ref()
                        .is_none_or(|intent| !intent.recovery_matches(&pending.operation))
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                if pending.phase == Phase::Begin {
                    let now = self.services.trusted_now()?;
                    let begun = if let Some(approval) = pending.operation.swap() {
                        let (recipients, sender) = self.contact.revalidate_swap_policy(
                            &mut self.wallet,
                            &self.view,
                            &approval.delivery,
                            now,
                        )?;
                        if let Some(permit) = owner_recovery.take() {
                            self.wallet.pndr_resume_owner_authorized_swap(
                                &mut self.view,
                                &pending.operation,
                                &recipients,
                                &sender,
                                now,
                                permit,
                            )?
                        } else {
                            self.wallet.pndr_begin_swap(
                                &mut self.view,
                                &pending.operation,
                                &recipients,
                                &sender,
                                now,
                            )?
                        }
                    } else if let Some(approval) = pending.operation.supply() {
                        let (recipients, sender) = self.contact.supply_policies(
                            &mut self.wallet,
                            &self.view,
                            approval,
                            now,
                        )?;
                        if let Some(permit) = owner_recovery.take() {
                            self.wallet.pndr_resume_owner_authorized_supply(
                                &mut self.view,
                                &pending.operation,
                                &recipients,
                                &sender,
                                now,
                                permit,
                            )?
                        } else {
                            self.wallet.pndr_begin_supply(
                                &mut self.view,
                                &pending.operation,
                                &recipients,
                                &sender,
                                now,
                            )?
                        }
                    } else if let Some(approval) = pending.operation.contribution() {
                        if owner_recovery.is_some() {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let sender = self.contact.contribution_policy(
                            &mut self.wallet,
                            &mut self.view,
                            approval,
                            now,
                            Some(&self.services),
                        )?;
                        self.wallet.pndr_begin_contribution(
                            &mut self.view,
                            &pending.operation,
                            &sender,
                            now,
                        )?
                    } else {
                        proof_stage("BEGIN_CONFIRMED", || {
                            if let Some(permit) = owner_recovery.take() {
                                self.contact.resume_owner_authorized_contact(
                                    &mut self.wallet,
                                    &mut self.view,
                                    &pending.operation,
                                    now,
                                    permit,
                                )
                            } else {
                                self.contact.begin_confirmed(
                                    &mut self.wallet,
                                    &mut self.view,
                                    &pending.operation,
                                    now,
                                )
                            }
                        })?
                    };
                    match begun {
                        PndrBegin::Proof(intent) => {
                            pending.intent = Some(intent);
                            pending.phase = Phase::ProofReady;
                            // Reservation advances the durable joint selection.
                            // Bind proof preparation to that genuine selected head.
                            proof_stage("VIEW_REFRESH", || {
                                self.wallet.refresh_view(&mut self.view)
                            })?;
                        }
                        PndrBegin::Retained => {
                            pending.phase = Phase::Deferred;
                            return Ok(None);
                        }
                    }
                }
                if pending.phase != Phase::ProofReady {
                    return Ok(None);
                }
                #[cfg(test)]
                if test_confirmed_held(pending.operation.command) {
                    return Ok(None);
                }
                let capacity = proof_stage("PREFLIGHT_BEFORE_DISPATCH", || {
                    self.services.preflight_full_workflow(
                        &mut self.wallet,
                        pending.operation.native_command,
                        self.services.send_publication_bound(),
                    )
                })?;
                if !capacity.service_credit_authorization_verified {
                    return Err(WalletError::Limit);
                }
                let trusted_now = self.services.trusted_now()?;
                let checked_at = Instant::now();
                let creation = self
                    .wallet
                    .store
                    .pndr_send_request(&pending.operation.native_command)?
                    .ok_or(WalletError::Artifact)?;
                let mut valid_until = creation
                    .legs
                    .iter()
                    .map(|l| l.recipient.until)
                    .fold(creation.sender_until, u64::min);
                if pending.operation.delivery().request_id.is_some() {
                    valid_until = valid_until.min(self.contact.accepted_request_expiry(
                        &mut self.wallet,
                        &pending.operation,
                        trusted_now,
                    )?);
                }
                let creation_remaining = valid_until
                    .checked_sub(trusted_now)
                    .filter(|seconds| *seconds > 0)
                    .ok_or(WalletError::RecoveryGuarded)?;
                // Admission's exact quote remains immutable. Signing retains
                // the configured proof cap, actual policy/request horizons and
                // original caller's absolute parent. No boundary restarts it.
                let deadline = checked_at
                    .checked_add(
                        self.config
                            .proof_timeout
                            .min(Duration::from_secs(creation_remaining)),
                    )
                    .ok_or(WalletError::Limit)?;
                let deadline = checked_proof_deadline(
                    deadline,
                    self.config.observation_deadline,
                    Instant::now(),
                )?;
                let deadline = self
                    .monitor_operation_deadline(&pending.operation)?
                    .map_or(deadline, |monitor| deadline.min(monitor));
                let intent = pending.intent.as_mut().ok_or(WalletError::Artifact)?;
                proof_stage("PREPARE_CURRENT_PROOF", || {
                    self.wallet.pndr_prepare_current_proof(
                        &mut self.view,
                        intent,
                        trusted_now,
                        deadline,
                    )
                })?;
                // Persist before handing spending material to any worker. A
                // lost result or crash after this boundary remains guarded.
                checked_proof_deadline(deadline, None, Instant::now())?;
                if !recovering {
                    proof_stage("MARK_DISPATCH", || {
                        self.wallet.pndr_mark_owner_proof_dispatch(
                            pending.operation.command,
                            pending.operation.native_command,
                        )
                    })?;
                } else if !self
                    .wallet
                    .pndr_owner_proof_dispatched(pending.operation.native_command)?
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                // The dispatch history is part of the selected financial
                // archive; bind the observer to that commit before dispatch.
                proof_stage("POST_DISPATCH_REFRESH", || {
                    self.wallet.refresh_view(&mut self.view)
                })?;
                {
                    // Contact floors and dispatch history can select new bytes.
                    // Rebind actual usage/funding/workload to the final head
                    // before any proof worker receives spending material.
                    let admitted = proof_stage("POST_DISPATCH_PREFLIGHT", || {
                        self.services.preflight_full_workflow(
                            &mut self.wallet,
                            pending.operation.native_command,
                            self.services.send_publication_bound(),
                        )
                    })?;
                    proof_stage("POST_DISPATCH_HEAD", || {
                        if admitted.admitted_head
                            != Some(
                                self.wallet
                                    .store
                                    .joint_head()?
                                    .selection_hash()
                                    .map_err(|_| WalletError::History)?,
                            )
                            || admitted.admission_commitment.is_none()
                        {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        Ok(())
                    })?;
                }
                Ok(pending.intent.take().map(|intent| (intent, deadline)))
            })();
            match result {
                Ok(Some((intent, deadline))) => {
                    pending.phase = Phase::ProofFlight;
                    let id = pending.operation.native_command;
                    self.pending = Some(pending);
                    let ticket = self.ticket(id, pool).map_err(|_| ActorError::Backend)?;
                    // Ticket persistence and final provider admission can be
                    // slow. Recheck the unchanged deadline at the last owner
                    // boundary; refusal keeps the durable dispatch history.
                    proof_stage("WORKER_HANDOFF_DEADLINE", || {
                        checked_proof_deadline(deadline, None, Instant::now())
                    })
                    .map_err(|error| terminal_backend_error("proof_handoff_deadline", &error))?;
                    let operation = self
                        .pending
                        .as_ref()
                        .ok_or(ActorError::Backend)?
                        .operation
                        .clone();
                    if let Err(error) = self.monitor_operation_deadline(&operation) {
                        self.inflight = None;
                        self.defer_pending(&error);
                        return Ok(None);
                    }
                    if let Some(owner) = self.contact_result_owner.as_ref() {
                        let retained = self
                            .wallet
                            .pndr_select_contact_result_ticket(&operation, owner, &intent, ticket)
                            .map_err(|error| {
                                terminal_backend_error("proof_result_ticket", &error)
                            })?;
                        self.contact_result_ticket = Some((ticket, retained, deadline));
                        self.contact_result_owner = None;
                        checked_proof_deadline(deadline, None, Instant::now()).map_err(
                            |error| terminal_backend_error("proof_handoff_deadline", &error),
                        )?;
                    }
                    self.guard_selected_work(
                        WorkJob::Proof {
                            ticket,
                            job: OwnerProofJob::Payment {
                                intent,
                                crypto: self.config.crypto.clone(),
                            },
                        },
                        chain,
                    )
                }
                Ok(None) => {
                    self.pending = Some(pending);
                    Ok(None)
                }
                Err(error) => {
                    pending.phase = Phase::Deferred;
                    pending.error = Some(code(&error));
                    self.pending = Some(pending);
                    { Err(terminal_backend_error("capacity_funding_preproof", &error)) }
                }
            }
        } else if let Some(pending) = self
            .pending
            .as_ref()
            .filter(|pending| pending.phase != Phase::Deferred)
        {
            if pending.phase == Phase::RetainedReady {
                let operation = pending.operation.clone();
                let prepared = (|| -> Result<_> {
                    if let ReleaseTarget::Offline { path } = &self.config.release {
                        match std::fs::symlink_metadata(path) {
                            Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                            Ok(_) => return Err(WalletError::RecoveryGuarded),
                            Err(_) => return Err(WalletError::Io),
                        }
                    }
                    if self
                        .wallet
                        .store
                        .pndr_frames(&operation.native_command)?
                        .is_none()
                    {
                        self.services.check_partial_seal_resume(
                            &mut self.wallet,
                            &mut self.view,
                            &operation,
                        )?;
                        return Ok(None);
                    }
                    self.services
                        .prepare_retained_protection(&mut self.wallet, &mut self.view, &operation)
                        .map(Some)
                })();
                match prepared {
                    Ok(Some((native, protection, initial_observed))) => {
                        let pending = self.pending.as_mut().ok_or(ActorError::Backend)?;
                        pending.native = Some(native);
                        pending.initial_observed = initial_observed;
                        pending.protection = Some(protection);
                        pending.phase = Phase::ProtectionReady;
                    }
                    Ok(None) => {
                        let pending = self.pending.as_mut().ok_or(ActorError::Backend)?;
                        pending.phase = Phase::SealReady;
                        pending.remote_started = false;
                    }
                    Err(error) => {
                        if let ActorError::BackendAt { class, .. } =
                            terminal_backend_error("retained_prepare", &error)
                        {
                            eprintln!("PNDR_OWNER_DEFER stage=RETAINED_PREPARE class={class}");
                        }
                        self.defer_pending(&error);
                    }
                }
                return Ok(None);
            }
            if matches!(pending.phase, Phase::ProtectionReady | Phase::ReleaseReady) {
                let id = pending.operation.native_command;
                let phase = if pending.phase == Phase::ProtectionReady {
                    Phase::ProtectionFlight
                } else {
                    Phase::ReleaseFlight
                };
                let job = self
                    .pending
                    .as_mut()
                    .ok_or(ActorError::BackendAt {
                        stage: "protection_selection",
                        class: "missing_pending_or_job",
                    })?
                    .protection
                    .take()
                    .ok_or(ActorError::BackendAt {
                        stage: "protection_selection",
                        class: "missing_pending_or_job",
                    })?;
                let ticket = self
                    .ticket(id, pool)
                    .map_err(|error| terminal_backend_error("protection_ticket", &error))?;
                let operation = self
                    .pending
                    .as_ref()
                    .ok_or(ActorError::Backend)?
                    .operation
                    .clone();
                if let Err(error) = self.monitor_operation_deadline(&operation) {
                    self.inflight = None;
                    self.defer_pending(&error);
                    return Ok(None);
                }
                self.pending
                    .as_mut()
                    .ok_or(ActorError::BackendAt {
                        stage: "protection_selection",
                        class: "missing_pending_or_job",
                    })?
                    .phase = phase;
                return self.guard_selected_work(
                    WorkJob::Network {
                        ticket,
                        job: OwnerNetworkJob::Protection(job),
                    },
                    chain,
                );
            }
            if pending.phase != Phase::SealReady {
                return Ok(None);
            }
            let id = pending.operation.native_command;
            let deadline = match (
                self.config.observation_deadline,
                cec_abci::pndr_transport::current_request_deadline(),
            ) {
                (Some(owner), Some(parent)) => Some(owner.min(parent)),
                (owner, parent) => owner.or(parent),
            };
            match self.seal_parts(&id) {
                Ok(parts) => {
                    let ticket = self.ticket(id, pool).map_err(|_| ActorError::Backend)?;
                    if seal_part_timeout(self.config.seal_timeout, deadline, Instant::now())
                        .is_err()
                    {
                        self.inflight = None;
                        self.defer_pending(&WalletError::RecoveryGuarded);
                        return Ok(None);
                    }
                    self.pending.as_mut().ok_or(ActorError::Backend)?.phase = Phase::SealFlight;
                    self.guard_selected_work(
                        WorkJob::Network {
                            ticket,
                            job: OwnerNetworkJob::Seal {
                                worker: self.config.seal_worker.clone(),
                                timeout: self.config.seal_timeout,
                                deadline,
                                parts,
                            },
                        },
                        chain,
                    )
                }
                Err(error) => {
                    self.defer_pending(&error);
                    Ok(None)
                }
            }
        } else if let Some(command) = self
            .pending_request
            .filter(|_| self.pending.is_none() && !self.request_deferred)
        {
            let selected = (|| -> Result<Option<RequestJob>> {
                self.config
                    .requests
                    .as_ref()
                    .ok_or(WalletError::Request)?
                    .outgoing(
                        &mut self.wallet,
                        &self.contact,
                        &self.services,
                        command,
                        self.services.trusted_now()?,
                    )
            })();
            match selected {
                Ok(Some(job)) => {
                    let ticket = self
                        .ticket(request_ticket(&command), pool)
                        .map_err(|_| ActorError::Backend)?;
                    self.request_work = Some(RequestWork::Outgoing(command));
                    self.guard_selected_work(
                        WorkJob::Network {
                            ticket,
                            job: OwnerNetworkJob::Request {
                                command: Some(command),
                                job,
                            },
                        },
                        chain,
                    )
                }
                Ok(None) => {
                    self.pending_request = None;
                    Ok(None)
                }
                Err(error) => {
                    eprintln!(
                        "PNDR_REQUEST_DEFER stage=SELECT class={}",
                        backend_error_class(&error)
                    );
                    self.request_deferred = true;
                    Ok(None)
                }
            }
        } else if self.request_discover_requested && !self.request_discover_deferred {
            let selected = (|| -> Result<RequestJob> {
                self.config
                    .requests
                    .as_ref()
                    .ok_or(WalletError::Request)?
                    .discovery(
                        &mut self.wallet,
                        &self.contact,
                        self.services.trusted_now()?,
                    )
            })();
            match selected {
                Ok(job) => {
                    let ticket = self
                        .ticket(self.policy_id, pool)
                        .map_err(|_| ActorError::Backend)?;
                    self.request_discover_requested = false;
                    self.request_work = Some(RequestWork::Discovery);
                    self.guard_selected_work(
                        WorkJob::Network {
                            ticket,
                            job: OwnerNetworkJob::Request { command: None, job },
                        },
                        chain,
                    )
                }
                Err(_) => {
                    #[cfg(test)]
                    eprintln!("S25_REQUEST_DISCOVERY SELECT_FAILED");
                    self.request_discover_deferred = true;
                    Ok(None)
                }
            }
        } else if self.discover_requested && !self.payment_discover_deferred {
            self.discover_requested = false;
            let ticket = self
                .ticket(self.policy_id, pool)
                .map_err(|_| ActorError::Backend)?;
            let deadline = if self.bounded_resident_history_turn() {
                let stage = if self.config.managed_gui_swap {
                    "gui_swap_discovery_deadline"
                } else {
                    "gui_s25_recovered_discovery_deadline"
                };
                Some(self.owner_history_deadline().map_err(|error| {
                    terminal_backend_error(stage, &error)
                })?)
            } else {
                self.config.observation_deadline
            };
            self.guard_selected_work(
                WorkJob::Network {
                    ticket,
                    job: OwnerNetworkJob::Discover {
                        services: self.services.clone(),
                        deadline,
                    },
                },
                chain,
            )
        } else {
            Ok(None)
        }
    }
    fn prove(job: Self::ProofJob) -> std::result::Result<Self::ProofResult, WorkerError> {
        match job {
            OwnerProofJob::NativeSwapSelected { gate, job } => {
                let _selection = gate.lease_selected_native_swap().map_err(|_| WorkerError::Failed)?;
                Self::prove(*job)
            }
            OwnerProofJob::Guarded { chain, job } => {
                chain.check().map_err(|_| WorkerError::Failed)?;
                Self::prove(*job)
            }
            OwnerProofJob::Control(job) => job.run().map(OwnerProofResult::Control),
            OwnerProofJob::Snapshot(job) => job.run().map(OwnerProofResult::Snapshot),
            OwnerProofJob::Payment { intent, crypto } => {
                proof_stage("WORKER", || intent.prove_current(&crypto))
                    .map(OwnerProofResult::Payment)
                    .map_err(|_| WorkerError::Failed)
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            OwnerProofJob::Staking(job) => job
                .run()
                .map(OwnerProofResult::Staking)
                .map_err(|_| WorkerError::Failed),
        }
    }
    fn network(job: Self::NetworkJob) -> std::result::Result<Self::NetworkResult, WorkerError> {
        match job {
            OwnerNetworkJob::SelectedS18Deadline { deadline, job } => {
                selected_s18_network_deadline(deadline, || Self::network(*job))
            }
            OwnerNetworkJob::NativeSwapSelected { gate, job } => {
                let _selection = gate.lease_selected_native_swap().map_err(|_| WorkerError::Failed)?;
                Self::network(*job)
            }
            OwnerNetworkJob::Guarded { chain, job } => {
                chain.check().map_err(|_| WorkerError::Failed)?;
                Self::network(*job)
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            OwnerNetworkJob::StakingSubmit(job) => job
                .run()
                .map(OwnerNetworkResult::StakingSubmitted)
                .map_err(|_| WorkerError::Failed),
            OwnerNetworkJob::Protection(job) => job
                .run()
                .map(OwnerNetworkResult::Protection)
                .map_err(|_| WorkerError::Failed),
            OwnerNetworkJob::ProtectionMaintenance(job) => job.run()
                .map(Box::new)
                .map(OwnerNetworkResult::ProtectionMaintenance),
            OwnerNetworkJob::Request { command, job } => RequestRuntime::run(job)
                .map(|result| OwnerNetworkResult::Request { command, result })
                .map_err(|_| WorkerError::Failed),
            OwnerNetworkJob::Seal {
                worker,
                timeout,
                deadline,
                parts,
            } => {
                // Thread-local parent scopes do not cross worker handoff. Own
                // the captured absolute parent on the actual worker thread;
                // both plain and escrow exchanges share its final spawn gate.
                let _parent = deadline.map(cec_abci::pndr_transport::request_deadline_scope);
                let mut frames = Vec::with_capacity(parts.len());
                for part in parts {
                    let timeout = seal_part_timeout(timeout, deadline, Instant::now())?;
                    if let Some(escrow) = &part.escrow {
                        let package =
                            cec_crypto::pndr_escrow::ParticipantPackage::decode(&part.payload)
                                .map_err(|_| WorkerError::Failed)?;
                        let expected = crate::pndr_escrow::ParticipantExpectation {
                            intent: &escrow.intent,
                            commitment: escrow.commitment,
                            consumption: escrow.consumption,
                            candidate: escrow.candidate,
                            output_index: part.output as u16,
                            association: &escrow.association,
                        };
                        let public: &[u8; 1216] = part
                            .public_key
                            .as_slice()
                            .try_into()
                            .map_err(|_| WorkerError::Failed)?;
                        let frame = crate::pndr_escrow::seal(
                            &escrow.worker,
                            &escrow.authority,
                            &package,
                            &expected,
                            public,
                            &escrow.context,
                            timeout,
                        )
                        .map_err(|_| WorkerError::Failed)?;
                        frames.push((part.output, part.purpose, frame.to_vec()));
                        continue;
                    }
                    let envelope = pndr_seal::seal_with_policy(
                        &worker,
                        &part.public_key,
                        &part.payload,
                        &part.context,
                        timeout,
                        EnvelopePolicy::Current,
                    )
                    .map_err(|_| WorkerError::Failed)?;
                    if nd1::parse_frame(envelope.frame(), part.purpose)
                        .map_err(|_| WorkerError::Failed)?
                        .policy
                        != EnvelopePolicy::Current
                    {
                        return Err(WorkerError::Failed);
                    }
                    frames.push((part.output, part.purpose, envelope.frame().to_vec()));
                }
                Ok(OwnerNetworkResult::Sealed(frames))
            }
            OwnerNetworkJob::Discover { services, deadline } => services
                .discover(deadline)
                .map(OwnerNetworkResult::Discovered)
                .map_err(|error| {
                    if let ActorError::BackendAt { class, .. } =
                        terminal_backend_error("payment_discovery", &error)
                    {
                        eprintln!("PNDR_OWNER_DEFER stage=PAYMENT_DISCOVERY class={class}");
                    }
                    WorkerError::Failed
                }),
        }
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError> {
        if ticket.scope == TicketScope::Protection {
            let output = match result {
                WorkerResult::Network(Ok(OwnerNetworkResult::ProtectionMaintenance(output))) => Some(*output),
                _ => None,
            };
            return Ok(if self.protection_result(ticket, output).is_ok() {
                Apply::Applied
            } else {
                self.protection_slot = None;
                self.protection_target = None;
                Apply::StaleRetained
            });
        }
        // Detached results are facts about the original, not new authority.
        // Retain receipts/UNKNOWN and completed proof bytes even if chain trust
        // or lifecycle permission expired while a worker was waiting.
        #[cfg(feature = "pndr-local-network-candidate")]
        let result = match result {
            WorkerResult::Network(Ok(OwnerNetworkResult::StakingSubmitted(result))) => {
                if ticket.scope != TicketScope::Durable || result.plan != ticket.id {
                    return Ok(Apply::StaleRetained);
                }
                let config = self
                    .config
                    .staking_config
                    .as_ref()
                    .ok_or(ActorError::Backend)?;
                crate::dpos_owner::DposOwnerContext {
                    retained_lookup: false,
                    chain: None,
                    wallet: &mut self.wallet,
                    view: &mut self.view,
                    config,
                    genesis: &self.config.staking_genesis,
                }
                .record_submission_observation(result)
                .map_err(|error| {
                    terminal_backend_error("staking_submission_observation", &error)
                })?;
                if self
                    .inflight
                    .is_some_and(|(expected, _)| expected == ticket)
                {
                    self.inflight = None;
                    self.staking_inflight = None;
                }
                return Ok(Apply::Applied);
            }
            WorkerResult::Proof(Ok(OwnerProofResult::Staking(result))) => {
                if ticket.scope != TicketScope::Durable || result.plan != ticket.id {
                    return Ok(Apply::StaleRetained);
                }
                let config = self
                    .config
                    .staking_config
                    .as_ref()
                    .ok_or(ActorError::Backend)?;
                crate::dpos_owner::DposOwnerContext {
                    retained_lookup: false,
                    chain: None,
                    wallet: &mut self.wallet,
                    view: &mut self.view,
                    config,
                    genesis: &self.config.staking_genesis,
                }
                .retain_proof_observation(&result)
                .map_err(|error| terminal_backend_error("staking_proof_observation", &error))?;
                #[cfg(test)]
                if (self
                    .config
                    .staking_genesis
                    .ledger()
                    .descriptor()
                    .dpos_b06_local()
                    || self
                        .config
                        .staking_genesis
                        .ledger()
                        .descriptor()
                        .dpos_b04_local())
                    && self.inflight == Some((ticket, Pool::Proof))
                    && self.staking_inflight == Some(ticket.id)
                {
                    let candidate = result.candidate_sha256().map_err(|error| {
                        terminal_backend_error("staking_proof_identity", &error)
                    })?;
                    test_wait_b06_proof_completion(result.plan, candidate).map_err(|error| {
                        terminal_backend_error("staking_proof_completion_hold", &error)
                    })?;
                }
                WorkerResult::Proof(Ok(OwnerProofResult::Staking(result)))
            }
            other => other,
        };
        if self.authority.as_ref().is_some_and(|gate| !gate.active()) {
            self.cancel_all_durable(DeferReason::Stopping)?;
            return Ok(Apply::StaleRetained);
        }
        if ticket.scope == TicketScope::Snapshot {
            let mut jobs = std::mem::take(&mut self.snapshot_jobs);
            jobs.apply_worker(ticket, result, self);
            self.snapshot_jobs = jobs;
            return Ok(Apply::Applied);
        }
        if ticket.scope == TicketScope::Disclosure {
            let checked = self
                .control_jobs
                .active_plan()
                .is_some_and(|plan| self.recheck_control(&plan).is_ok());
            let output = match result {
                WorkerResult::Proof(Ok(OwnerProofResult::Control(output))) if checked => {
                    Some(output)
                }
                _ => None,
            };
            self.control_jobs.complete(ticket, output);
            return Ok(Apply::Applied);
        }
        // A control result may never reach monetary apply, even on mismatch.
        if matches!(
            &result,
            WorkerResult::Proof(Ok(
                OwnerProofResult::Control(_) | OwnerProofResult::Snapshot(_)
            ))
        ) {
            return Ok(Apply::StaleRetained);
        }
        let expected_pool = match &result {
            WorkerResult::Proof(_) => Pool::Proof,
            WorkerResult::Network(_) => Pool::Network,
        };
        if let Err(refused) = selected_result_ticket(self.inflight, ticket, expected_pool) {
            return Ok(refused);
        }
        let contact_deadline =
            if let WorkerResult::Proof(Ok(OwnerProofResult::Payment(proof))) = &result {
                if self
                    .retain_selected_contact_result(ticket, proof)
                    .map_err(|error| terminal_backend_error("proof_result_retention", &error))?
                {
                    self.contact_result_ticket
                        .as_ref()
                        .map(|(_, _, deadline)| *deadline)
                } else {
                    None
                }
            } else {
                None
            };
        if contact_deadline.is_some() {
            // The completed immutable bytes now survive independently. This
            // RAM ticket must not apply to a later operation in the same actor.
            self.contact_result_ticket = None;
            self.contact_result_owner = None;
        }
        self.inflight = None;
        if matches!(
            &result,
            WorkerResult::Proof(Err(_)) | WorkerResult::Network(Err(_))
        ) && self.staking_inflight == Some(ticket.id)
        {
            self.staking_inflight = None;
            return Ok(Apply::DeferredRetained);
        }
        if self.current_chain_selected()
            && !matches!(self.chain_dispatch(), Ok(Some(chain)) if self.chain_work_epoch == Some(chain.epoch))
        {
            self.staking_inflight = None;
            return Ok(Apply::DeferredRetained);
        }
        let request_work = self.request_work.take();
        let applied = match result {
            WorkerResult::Network(Ok(OwnerNetworkResult::ProtectionMaintenance(_))) => {
                return Ok(Apply::StaleRetained);
            }
            WorkerResult::Proof(Ok(
                OwnerProofResult::Control(_) | OwnerProofResult::Snapshot(_),
            )) => {
                return Ok(Apply::StaleRetained);
            }
            WorkerResult::Network(Ok(OwnerNetworkResult::Request { command, result })) => {
                let matches = match (request_work, command) {
                    (Some(RequestWork::Outgoing(expected)), Some(command)) => {
                        expected == command
                            && self.pending_request == Some(command)
                            && ticket.id == request_ticket(&command)
                    }
                    (Some(RequestWork::Discovery), None) => {
                        ticket.id == self.policy_id && self.discovery_allowed()
                    }
                    _ => false,
                };
                if !matches {
                    return Ok(Apply::StaleRetained);
                }
                let stored = matches!(
                    &result,
                    RequestResult::Stored(_) | RequestResult::FixedSigned(_)
                );
                (|| -> Result<()> {
                    let count = self
                        .config
                        .requests
                        .as_ref()
                        .ok_or(WalletError::Request)?
                        .apply(
                            &mut self.wallet,
                            &self.contact,
                            command,
                            result,
                            self.services.trusted_now()?,
                        )?;
                    if command.is_some() {
                        self.request_deferred = false;
                        if stored {
                            self.pending_request = None;
                        }
                    } else {
                        let counts = self
                            .discovery_counts
                            .as_mut()
                            .ok_or(WalletError::Artifact)?;
                        counts.0 = counts.0.checked_add(count).ok_or(WalletError::Limit)?;
                        if u32::from(counts.0) + u32::from(counts.1)
                            > u32::from(self.discovery_limit)
                        {
                            return Err(WalletError::Limit);
                        }
                        self.request_discover_deferred = false;
                        self.finish_discovery();
                    }
                    Ok(())
                })()
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            WorkerResult::Proof(Ok(OwnerProofResult::Staking(result))) => {
                if self.staking_inflight != Some(ticket.id) || result.plan != ticket.id {
                    return Ok(Apply::StaleRetained);
                }
                self.staking_inflight = None;
                (|| -> Result<()> {
                    let chain = self.chain_dispatch()?;
                    let config = self
                        .config
                        .staking_config
                        .as_ref()
                        .ok_or(WalletError::Network)?;
                    crate::dpos_owner::DposOwnerContext {
                        retained_lookup: false,
                        chain,
                        wallet: &mut self.wallet,
                        view: &mut self.view,
                        config,
                        genesis: &self.config.staking_genesis,
                    }
                    .commit_proof(result)
                })()
            }
            WorkerResult::Proof(Ok(OwnerProofResult::Payment(result))) => {
                let matches = self.pending.as_ref().is_some_and(|p| {
                    p.operation.native_command == ticket.id && p.phase == Phase::ProofFlight
                });
                if !matches {
                    return Ok(Apply::StaleRetained);
                }
                let operation = self
                    .pending
                    .as_ref()
                    .ok_or(ActorError::Backend)?
                    .operation
                    .clone();
                if contact_deadline.is_some_and(|deadline| Instant::now() >= deadline)
                    || self
                        .config
                        .observation_deadline
                        .is_some_and(|deadline| Instant::now() >= deadline)
                {
                    self.defer_pending(&WalletError::RecoveryGuarded);
                    return Ok(Apply::DeferredRetained);
                }
                if let Err(error) = self.monitor_operation_deadline(&operation) {
                    self.defer_pending(&error);
                    return Ok(Apply::DeferredRetained);
                }
                let committed = if let Some(deadline) = contact_deadline {
                    self.wallet.pndr_commit_signed_until(
                        &mut self.view,
                        &self.config.crypto,
                        result,
                        deadline,
                    )
                } else {
                    self.wallet
                        .pndr_commit_signed(&mut self.view, &self.config.crypto, result)
                };
                match committed {
                    Ok(_) => {
                        self.pending.as_mut().ok_or(ActorError::Backend)?.phase = Phase::SealReady;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            WorkerResult::Network(Ok(OwnerNetworkResult::Sealed(frames))) => {
                if !self.pending.as_ref().is_some_and(|p| {
                    p.operation.native_command == ticket.id && p.phase == Phase::SealFlight
                }) {
                    return Ok(Apply::StaleRetained);
                }
                match self.finish_frames(ticket.id, frames) {
                    Ok(phase) => {
                        self.pending.as_mut().ok_or(ActorError::Backend)?.phase = phase;
                        Ok(())
                    }
                    Err(error) => Err(error),
                }
            }
            WorkerResult::Network(Ok(OwnerNetworkResult::Protection(result))) => {
                let Some(pending) = self.pending.as_ref() else {
                    return Ok(Apply::StaleRetained);
                };
                if pending.operation.native_command != ticket.id
                    || result.command() != ticket.id
                    || !matches!(
                        pending.phase,
                        Phase::ProtectionFlight | Phase::ReleaseFlight
                    )
                {
                    return Ok(Apply::StaleRetained);
                }
                let release = pending.phase == Phase::ReleaseFlight;
                let record_initial = !pending.initial_observed;
                (|| -> Result<()> {
                    self.services
                        .check_protection_result(&mut self.wallet, &result)?;
                    let operation = self
                        .pending
                        .as_ref()
                        .ok_or(WalletError::Artifact)?
                        .operation
                        .clone();
                    let monitor_allowed = self.monitor_operation_deadline(&operation).is_ok()
                        && self.chain_dispatch().is_ok();
                    if self.policy.paused || !monitor_allowed {
                        // Keep DATA without selecting or escaping while paused.
                        // Resume must perform another genuine fresh challenge.
                        let pending = self.pending.as_mut().ok_or(WalletError::Artifact)?;
                        pending.protection = Some(result.into_refresh());
                        pending.phase = if release {
                            Phase::ReleaseReady
                        } else {
                            Phase::ProtectionReady
                        };
                    } else if release {
                        self.finish_release(result)?;
                        self.pending = None;
                        if self.recovered_observation {
                            // The single approved scope includes exact-original
                            // history/finalization and private output intake.
                            self.queue_recovered_tail()?;
                        }
                    } else {
                        let next = self.services.observe_protection(
                            &mut self.wallet,
                            &mut self.view,
                            result,
                            record_initial,
                        )?;
                        let pending = self.pending.as_mut().ok_or(WalletError::Artifact)?;
                        pending.initial_observed = true;
                        let (phase, job) = match next {
                            ProtectionNext::Reprotect(job) => (Phase::ProtectionReady, job),
                            ProtectionNext::ReleaseRefresh(job) => (Phase::ReleaseReady, job),
                        };
                        pending.phase = phase;
                        pending.protection = Some(job);
                    }
                    Ok(())
                })()
            }
            WorkerResult::Network(Ok(OwnerNetworkResult::Discovered(deliveries))) => {
                if ticket.id != self.policy_id || !self.discovery_allowed() {
                    return Ok(Apply::StaleRetained);
                }
                (|| -> Result<()> {
                    let deliveries = if self.recovered_observation {
                        let command = self
                            .recovered_original
                            .ok_or(WalletError::RecoveryGuarded)?;
                        let operation = self
                            .wallet
                            .store
                            .pndr_workflow_operation(&command)?
                            .ok_or(WalletError::Artifact)?;
                        let outbox = self
                            .wallet
                            .store
                            .pndr_outbox(&operation.native_command)?
                            .ok_or(WalletError::Artifact)?;
                        deliveries.retain_original(outbox.tx)
                    } else {
                        deliveries
                    };
                    let requests = self
                        .discovery_counts
                        .as_ref()
                        .ok_or(WalletError::Artifact)?
                        .0;
                    if deliveries
                        .len()
                        .checked_add(usize::from(requests))
                        .is_none_or(|n| n > usize::from(self.discovery_limit))
                    {
                        return Err(WalletError::Limit);
                    }
                    // Sync owns queued discovery even when another lane was
                    // busy at admission. Refresh here, after that worker completes,
                    // so the same turn imports against authenticated live history.
                    let shared_history = self
                        .services
                        .genesis()
                        .ledger()
                        .descriptor()
                        .local_pndr_authorization()
                        .is_some_and(|permit| {
                            matches!(permit.manifest()["schema_version"].as_str(), Some(
                                cec_core::pndr_wallet_s08_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_binding::AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R3_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_PRIMARY_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_REPLACEMENT_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R5_FINAL_AUTHORIZATION_SCHEMA
                                | cec_core::pndr_wallet_w06_s06_r2_binding::R4_FINAL_AUTHORIZATION_SCHEMA))
                        });
                    if shared_history {
                        let deadline = self.owner_history_deadline()?;
                        if self.recovered_observation {
                            let command = self
                                .recovered_original
                                .ok_or(WalletError::RecoveryGuarded)?;
                            let original = self
                                .wallet
                                .store
                                .pndr_workflow_operation(&command)?
                                .ok_or(WalletError::RecoveryGuarded)?
                                .native_command;
                            self.services.refresh_recovered_original_history(
                                &mut self.wallet,
                                &mut self.view,
                                deadline,
                                original,
                            )?;
                        } else {
                            self.services.refresh_shared_account_history(
                                &mut self.wallet,
                                &mut self.view,
                                deadline,
                            )?;
                        }
                    } else if self.config.history_target.is_none() && {
                        let descriptor = self.services.genesis().ledger().descriptor();
                        descriptor.swaps_s09_local() || descriptor.swaps_s18_local()
                    } {
                        // Resident S09/S18 owners have no fixed final cut. Resolve
                        // this discovery against their authenticated original
                        // source before importing its protected monetary notes.
                        // Finite observations retain the explicit target below.
                        if self.recovered_observation {
                            return Err(WalletError::RecoveryGuarded);
                        }
                        let deadline = self.owner_history_deadline()?;
                        self.services.refresh_swaps_history(
                            &mut self.wallet,
                            &mut self.view,
                            deadline,
                        )?;
                    } else if let Some(height) = self.config.history_target {
                        let deadline = self.owner_history_deadline()?;
                        if self.recovered_observation {
                            let command = self
                                .recovered_original
                                .ok_or(WalletError::RecoveryGuarded)?;
                            let original = self
                                .wallet
                                .store
                                .pndr_workflow_operation(&command)?
                                .ok_or(WalletError::RecoveryGuarded)?
                                .native_command;
                            self.services.advance_recovered_original_history(
                                &mut self.wallet,
                                &mut self.view,
                                height,
                                deadline,
                                original,
                            )?;
                        } else {
                            self.services.advance_history(
                                &mut self.wallet,
                                &mut self.view,
                                height,
                                deadline,
                            )?;
                        }
                    }
                    // A completed history turn may have no sender work left.
                    // Its local replay allowance does not renew or supersede
                    // the actor's original absolute parent before import.
                    if let Some(parent) = self.config.observation_deadline {
                        history_observation_deadline(Some(parent), Instant::now()).inspect_err(
                            |_| eprintln!("PNDR_OWNER_HISTORY stage=BEFORE_IMPORT class=DEADLINE"),
                        )?;
                    }
                    if self.config.installed_chain {
                        let chain = self.chain_dispatch()?.ok_or(WalletError::RecoveryGuarded)?;
                        if self.chain_work_epoch != Some(chain.epoch) {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                    let imported = self.services.import_discovered(
                        &mut self.wallet,
                        &mut self.view,
                        deliveries,
                    )?;
                    // Discovery authenticates monetary notes only. The current
                    // payload has no request reference, so it cannot mark a
                    // matching local request paid merely from its amount.
                    let count =
                        u16::try_from(imported.iter().filter(|delivery| delivery.new_note).count())
                            .map_err(|_| WalletError::Limit)?;
                    if count > api::MAX_ACTIVITY {
                        return Err(WalletError::Limit);
                    }
                    let counts = self
                        .discovery_counts
                        .as_mut()
                        .ok_or(WalletError::Artifact)?;
                    counts.1 = counts.1.checked_add(count).ok_or(WalletError::Limit)?;
                    if u32::from(counts.0) + u32::from(counts.1) > u32::from(self.discovery_limit) {
                        return Err(WalletError::Limit);
                    }
                    self.payment_discover_deferred = false;
                    if self.recovered_observation {
                        let command = self
                            .recovered_original
                            .ok_or(WalletError::RecoveryGuarded)?;
                        let original = self
                            .wallet
                            .store
                            .pndr_workflow_operation(&command)?
                            .ok_or(WalletError::Artifact)?;
                        if recovered_operation_terminal(
                            &mut self.wallet.store,
                            &mut self.view,
                            &original,
                        )? {
                            self.recovered_tail = None;
                        } else if let Some((_, end)) = self.recovered_tail {
                            self.recovered_tail =
                                Some((Instant::now() + Duration::from_secs(2), end));
                        }
                    }
                    self.finish_discovery();
                    Ok(())
                })()
            }
            _ => Err(WalletError::RecoveryGuarded),
        };
        #[cfg(test)]
        let refresh_started = Instant::now();
        let refreshed = self.wallet.refresh_view(&mut self.view);
        #[cfg(test)]
        eprintln!(
            "PNDR_OWNER_REFRESH stage=APPLY_RESULT elapsed_ms={} ok={}",
            refresh_started.elapsed().as_millis(),
            refreshed.is_ok()
        );
        refreshed.map_err(|_| ActorError::Backend)?;
        if self.current_chain_selected()
            && !matches!(self.chain_dispatch(), Ok(Some(chain)) if self.chain_work_epoch == Some(chain.epoch))
        {
            return Ok(Apply::DeferredRetained);
        }
        match applied {
            Ok(()) => Ok(Apply::Applied),
            Err(error) => {
                if matches!(request_work, Some(RequestWork::Outgoing(_))) {
                    eprintln!(
                        "PNDR_REQUEST_DEFER stage=APPLY class={}",
                        backend_error_class(&error)
                    );
                }
                #[cfg(test)]
                if matches!(request_work, Some(RequestWork::Discovery)) {
                    eprintln!("S25_REQUEST_DISCOVERY RESULT_FAILED");
                }
                self.defer_request_work(request_work);
                if request_work.is_none() && ticket.id == self.policy_id && self.discovery_allowed()
                {
                    if let ActorError::BackendAt { class, .. } =
                        terminal_backend_error("payment_discovery_apply", &error)
                    {
                        eprintln!("PNDR_OWNER_DEFER stage=PAYMENT_DISCOVERY_APPLY class={class}");
                    }
                    self.discover_requested = true;
                    self.payment_discover_deferred = true;
                }
                if ticket.id != self.policy_id {
                    self.defer_pending(&error);
                }
                {
                    Err(terminal_backend_error(
                        "capacity_funding_or_protection",
                        &error,
                    ))
                }
            }
        }
    }
    fn retain_stopped_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<Self::ProofResult, Self::NetworkResult>,
    ) -> std::result::Result<Apply, ActorError> {
        if ticket.scope == TicketScope::Protection {
            self.protection_slot = None;
            self.protection_target = None;
            return Ok(Apply::StaleRetained);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        let result = match result {
            WorkerResult::Network(Ok(OwnerNetworkResult::StakingSubmitted(result))) => {
                if ticket.scope != TicketScope::Durable || result.plan != ticket.id {
                    return Ok(Apply::StaleRetained);
                }
                let config = self
                    .config
                    .staking_config
                    .as_ref()
                    .ok_or(ActorError::Backend)?;
                crate::dpos_owner::DposOwnerContext {
                    retained_lookup: false,
                    chain: None,
                    wallet: &mut self.wallet,
                    view: &mut self.view,
                    config,
                    genesis: &self.config.staking_genesis,
                }
                .record_submission_observation(result)
                .map_err(|error| {
                    terminal_backend_error("stop_staking_submission_observation", &error)
                })?;
                return Ok(Apply::DeferredRetained);
            }
            WorkerResult::Proof(Ok(OwnerProofResult::Staking(result))) => {
                if ticket.scope != TicketScope::Durable || result.plan != ticket.id {
                    return Ok(Apply::StaleRetained);
                }
                let config = self
                    .config
                    .staking_config
                    .as_ref()
                    .ok_or(ActorError::Backend)?;
                crate::dpos_owner::DposOwnerContext {
                    retained_lookup: false,
                    chain: None,
                    wallet: &mut self.wallet,
                    view: &mut self.view,
                    config,
                    genesis: &self.config.staking_genesis,
                }
                .retain_proof_observation(&result)
                .map_err(|error| {
                    terminal_backend_error("stop_staking_proof_observation", &error)
                })?;
                return Ok(Apply::DeferredRetained);
            }
            other => other,
        };
        if let Err(refused) = selected_result_ticket(self.inflight, ticket, Pool::Proof) {
            return Ok(refused);
        }
        match result {
            WorkerResult::Proof(Ok(OwnerProofResult::Payment(result))) => {
                if self
                    .retain_selected_contact_result(ticket, &result)
                    .map_err(|error| {
                        terminal_backend_error("stop_proof_result_retention", &error)
                    })?
                {
                    Ok(Apply::DeferredRetained)
                } else {
                    Ok(Apply::StaleRetained)
                }
            }
            _ => Ok(Apply::DeferredRetained),
        }
    }
    fn defer(
        &mut self,
        ticket: JobTicket,
        _reason: DeferReason,
    ) -> std::result::Result<(), ActorError> {
        if ticket.scope == TicketScope::Protection {
            if self.protection_result(ticket, None).is_err() {
                self.protection_slot = None;
                self.protection_target = None;
            }
            return Ok(());
        }
        if ticket.scope == TicketScope::Snapshot {
            self.snapshot_jobs.complete(ticket, None);
            return Ok(());
        }
        if ticket.scope == TicketScope::Disclosure {
            self.control_jobs.complete(ticket, None);
            return Ok(());
        }
        if self
            .inflight
            .is_some_and(|(expected, _)| expected == ticket)
        {
            self.inflight = None;
            if self.staking_inflight == Some(ticket.id) {
                self.staking_inflight = None;
            }
            let work = self.request_work.take();
            self.defer_request_work(work);
            if work.is_none() && ticket.id == self.policy_id && self.discovery_allowed() {
                self.discover_requested = true;
                self.payment_discover_deferred = true;
            }
            if ticket.id != self.policy_id {
                self.defer_pending(&WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    fn shared_writer_lane_idle(&mut self) -> bool {
        // Snapshot before cancellation, while the actual writer still owns
        // the encrypted originals. Shutdown cannot turn pending work into
        // handoff permission by tidying an in-memory queue.
        let eligible = !self.frozen()
            && !self.policy.paused
            && self.pending_request.is_none()
            && self.request_work.is_none();
        if !eligible {
            eprintln!(
                "PNDR_SHARED_WRITER_REFUSED stage=SOURCE_PRE_CLEANUP paused={} frozen={} pending_request={} request_work={}",
                self.policy.paused,
                self.frozen(),
                self.pending_request.is_some(),
                self.request_work.is_some()
            );
            return false;
        }
        recovered_start_checkpoint(
            &mut self.wallet.store,
            &mut self.view,
            self.contact.own_root,
        )
        .inspect_err(|_| eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_PRE_CLEANUP_CENSUS"))
        .is_ok()
    }

    #[cfg(all(
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate",
        target_os = "linux"
    ))]
    fn shared_writer_source(&mut self) -> Result<crate::native_session::shared_writer::Source> {
        let (status, _, _) = self.wallet.runtime_status()?;
        if self.services.record_key().is_none()
            || self.frozen()
            || self.policy.paused
            || self.pending_request.is_some()
            || status.active_ordinary != 0
            || status.synchronizing
            || status.seed_only_guard
            || status.contradiction_guard
            || !self.wallet.store.inspection_locks()?.is_empty()
            || !self.wallet.store.runtime_job_active(None, 1)?.is_empty()
        {
            eprintln!(
                "PNDR_SHARED_WRITER_REFUSED stage=SOURCE_FINAL_FLAGS records={} frozen={} paused={} pending_request={} active_ordinary={} synchronizing={} seed_only={} contradiction={}",
                self.services.record_key().is_some(),
                self.frozen(),
                self.policy.paused,
                self.pending_request.is_some(),
                status.active_ordinary,
                status.synchronizing,
                status.seed_only_guard,
                status.contradiction_guard
            );
            return Err(WalletError::RecoveryGuarded);
        }
        self.wallet
            .store
            .check_native_writable()
            .inspect_err(|_| eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_WRITABLE"))?;
        self.wallet
            .refresh_view(&mut self.view)
            .inspect_err(|_| eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_REFRESH"))?;
        // Handoff consumes the same complete owning inventory as recovered
        // Start. Empty visible queues or zero counters cannot hide an unknown
        // domain or incomplete original; terminal history remains eligible.
        recovered_start_checkpoint(
            &mut self.wallet.store,
            &mut self.view,
            self.contact.own_root,
        )
        .inspect_err(|_| eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_INVENTORY"))?;
        let owner = crate::nam_owner_from_seed(
            self.wallet
                .store
                .seed_copy()?
                .as_slice()
                .try_into()
                .map_err(|_| WalletError::Artifact)?,
        )?;
        let head = self.wallet.store.joint_head()?;
        head.check_successor_handoff_source()
            .inspect_err(|_| eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_JOINT_HEAD"))
            .map_err(|_| WalletError::RecoveryGuarded)?;
        let (authority, pair, predecessor) = self
            .services
            .checked_retained_writer(self.view.selection_hash())
            .inspect_err(|_| {
                eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_RETAINED_WRITER")
            })?;
        if predecessor.statement().native.public_record != self.view.public_record_hash() {
            eprintln!("PNDR_SHARED_WRITER_REFUSED stage=SOURCE_PUBLIC_RECORD");
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(crate::native_session::shared_writer::Source::from_quiesced(
            self.services.clone(),
            authority,
            pair,
            predecessor,
            head.keyring_directory().to_owned(),
            owner,
        ))
    }

    fn cancel_all_durable(&mut self, reason: DeferReason) -> std::result::Result<(), ActorError> {
        self.control_jobs.clear();
        self.snapshot_jobs.clear();
        self.protection_slot = None;
        self.protection_target = None;
        // Process shutdown invalidates work tickets, not the owner's retained
        // pause preference. Reopening still never resumes a monetary operation
        // from a stored row, but explicit discovery remains usable.
        if reason == DeferReason::Paused {
            self.policy.paused = true;
            self.persist_policy().map_err(|_| ActorError::Backend)?;
        }
        // Results arriving during pause remain bound and may be retained by the
        // actor. Stop invalidates tickets, preserving all durable locks/bytes.
        if reason == DeferReason::Stopping {
            self.note_confirm_work_block(ConfirmWorkBlock::Stopping);
            #[cfg(test)]
            if let Some(pending) = &self.pending {
                let mut held = CONFIRMED_RESERVATION_HOLD.lock().unwrap();
                if held
                    .as_ref()
                    .is_some_and(|(id, _)| *id == pending.operation.command)
                {
                    held.take();
                }
            }
            // Lock uses the same safe deferral without persisting Pause. Retire
            // process-local scan requests so unlock cannot restart old scans.
            self.discover_requested = false;
            self.request_discover_requested = false;
            self.discovery_counts = None;
            self.last_discovery = None;
            self.owner_recovery = None;
            self.recovered_tail = None;
            self.recovered_original = None;
            self.contact_recovery = None;
            self.contact_result_ticket = None;
            self.contact_result_owner = None;
            self.queried_contact = None;
            self.inflight = None;
            #[cfg(feature = "pndr-local-network-candidate")]
            {
                self.staking_proof = None;
                self.staking_submit = None;
            }
            self.staking_inflight = None;
            let work = self.request_work.take();
            self.defer_request_work(work);
            self.discover_requested = false;
            self.request_discover_requested = false;
            self.defer_pending(&WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}

fn full_id(value: &str) -> Result<Id> {
    if !api::hex_id(value, 64) {
        return Err(WalletError::Request);
    }
    hex::decode(value)
        .map_err(|_| WalletError::Request)?
        .try_into()
        .map_err(|_| WalletError::Request)
}

impl crate::pndr_snapshot::SnapshotSource for PndrOwnerBackend {
    fn prepare(&mut self, request: SnapshotRequest) -> Result<SnapshotPlan> {
        self.prepare_snapshot(request)
    }
    fn recheck(
        &mut self,
        plan: &SnapshotPlan,
    ) -> Result<Vec<zeroize::Zeroizing<cec_nam::note::FieldBytes>>> {
        self.recheck_snapshot(plan)
    }
}

#[cfg(test)]
mod recovered_payment_scope_tests {
    use super::*;
    use crate::wallet_store::pndr_workflow_store::WorkflowIntent;
    #[test]
    fn recovered_contact_scope_refuses_valid_request_linked_and_reserved_payments() {
        let mut quote = api::Quote {
            admission: None,
            reviewed_changes: None,
            quote_id: hex::encode([8; 32]),
            legs: vec![api::QuoteLeg {
                payment: api::PaymentLeg {
                    root_hex: hex::encode([11; 32]),
                    asset_hex: hex::encode([0; 32]),
                    amount: 10,
                },
                bundle_id_hex: hex::encode([12; 32]),
                policy_commitment_hex: hex::encode([13; 32]),
                bundle_generation: 1,
            }],
            sender_bundle_id_hex: hex::encode([14; 32]),
            sender_policy_commitment_hex: hex::encode([15; 32]),
            sender_bundle_generation: 1,
            network_hex: hex::encode([1; 32]),
            config_hex: hex::encode([3; 32]),
            profile_hex: hex::encode([2; 32]),
            genesis_hex: hex::encode([4; 32]),
            fee: 1,
            memo: String::new(),
            request_id: None,
            valid_until: 1000,
            service_allowance: api::ServiceAllowance::Covered,
        };
        let mut operation = WorkflowOperation {
            request_association: None,
            command: [1; 16],
            native_command: [2; 32],
            intent: WorkflowIntent::Payment(quote.clone()),
        };
        assert!(operation.valid() && recovered_payment_supported(&operation));
        quote.request_id = Some(hex::encode([16; 32]));
        operation.intent = WorkflowIntent::Payment(quote.clone());
        assert!(
            operation.valid(),
            "request-linked payment is valid in its owning protocol"
        );
        assert!(
            !recovered_payment_supported(&operation),
            "request duties do not fit S06 ordinary-contact scope"
        );
        quote.request_id = None;
        operation.intent = WorkflowIntent::ReservedPayment(quote);
        assert!(operation.valid());
        assert!(!recovered_payment_supported(&operation));
    }
}

/// Reuse the same owning checkpoint and eligible-input observation for original
/// recovered and already selected shared owners. No actor or grant is created.
#[cfg(feature = "wallet-accounts-candidate")]
pub(crate) fn recovery_readiness_observation(
    wallet: &mut crate::wallet_v2::WalletV2,
    view: &mut cec_abci::incremental::VerifiedIncremental,
    contact: Id,
    writer_generation: u64,
    deadline: Instant,
) -> Result<crate::native_catalog::RecoveryReadiness> {
    crate::pndr_owner_backend::recovered_start_checkpoint(&mut wallet.store, view, contact)?;
    let mut after = None;
    let mut eligible_native_notes = 0u64;
    let mut eligible_native_amount = 0u128;
    loop {
        if Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        let notes = wallet.store.nam_notes(after, 32)?;
        if notes.is_empty() {
            break;
        }
        after = notes.last().map(|n| n.nullifier);
        for note in notes {
            let opening = note.opening()?;
            if opening.asset == cec_nam::note::NATIVE {
                if view
                    .spend(&note.nullifier)
                    .map_err(|_| WalletError::History)?
                    .is_some()
                {
                    continue;
                }
                wallet.pndr_eligible(view, note.nullifier)?;
                eligible_native_notes = eligible_native_notes
                    .checked_add(1)
                    .ok_or(WalletError::Limit)?;
                eligible_native_amount = eligible_native_amount
                    .checked_add(u128::from(opening.amount))
                    .ok_or(WalletError::Limit)?;
            }
        }
    }
    Ok(crate::native_catalog::RecoveryReadiness {
        verified_height: view.height(),
        writer_generation,
        eligible_native_notes,
        eligible_native_amount,
        obligations_complete_and_empty: true,
    })
}
