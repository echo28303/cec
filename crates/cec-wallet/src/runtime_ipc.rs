//! Owner-local transport of typed data to a persistent wallet actor.
//! This module grants no wallet, verifier, signing, or recovery authority.
//! A delivered request whose reply expires has an unknown outcome: query its
//! durable command ID instead of sending a replacement payment.

use serde::{Deserialize, Serialize};
use std::fs::{self, Permissions};
use std::io::{Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::os::unix::net::{UnixListener, UnixStream};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::mpsc::{self, Receiver, SyncSender, TrySendError};
use std::sync::{Arc, Mutex};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};
use zeroize::Zeroizing;

pub const SCHEMA: &str = "cec-wallet-runtime-ipc-v1";
// A typed seal effect contains the exact frozen lock as JSON byte arrays
// alongside its Base64 context. 128 KiB bounds the resulting native IPC frame.
pub const MAX_FRAME: usize = 128 * 1024;
pub const MAX_RESPONSE: usize = 128 * 1024;
pub const NORMAL_CAPACITY: usize = 256;
pub const CONTROL_CAPACITY: usize = 8;
pub const EMERGENCY_CAPACITY: usize = 8;
const FRAME_WAIT: Duration = Duration::from_millis(800);
const ACTOR_WAIT: Duration = Duration::from_millis(800);
const RESPONSE_WAIT: Duration = Duration::from_millis(200);
// Test-only observation after real peer/frame/lane admission; it supplies no
// dispatch, wallet or shutdown authority and is absent from production builds.
#[cfg(test)]
pub(crate) static TEST_STOP_ADMISSIONS: (Mutex<u64>, std::sync::Condvar) =
    (Mutex::new(0), std::sync::Condvar::new());

pub(crate) fn command_reply_waits(command: &TypedRuntimeCommand) -> (Duration, Duration) {
    if matches!(command, TypedRuntimeCommand::Stop) {
        // One nonrenewable outer 15-second cleanup grace owns the helper and
        // terminal report too. This finite drain wait grants no action time.
        return (Duration::from_secs(12), Duration::from_secs(13));
    }
    if matches!(command, TypedRuntimeCommand::Resume) {
        // Resume durably writes policy and refreshes the checked wallet before
        // returning its actual ACK. Observed completion exceeded the old 800ms
        // actor wait. Bound this control reply and one preceding queue wave;
        // action/service deadlines and approval checks remain unchanged.
        return (Duration::from_secs(5), Duration::from_secs(12));
    }
    #[cfg(feature = "pndr-send-candidate")]
    if matches!(
        command,
        TypedRuntimeCommand::RecoveredOperationReview { .. }
            | TypedRuntimeCommand::RecoveredOperationContinue { .. }
            | TypedRuntimeCommand::CommandStatus { .. }
            | TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { .. }
            }
    ) {
        // A genuine H4 recovered review took 35.592s, beyond the old 30s actor reply.
        // Exact-ID Query/CommandStatus use this same delivery window in both
        // ordinary and restricted sessions; they never authorize continuation.
        // This bounds response delivery and one queue wave only. Current grants,
        // action/service/proof deadlines and all admission checks are unchanged.
        return (Duration::from_secs(180), Duration::from_secs(362));
    }
    #[cfg(feature = "pndr-send-candidate")]
    if matches!(
        command,
        TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::MonitorRecoveryCheck { .. }
        }
    ) {
        // A retained full recovery check exceeded its 300s reply at exactly
        // 300.006s, then finished about 55s later. Cover that measured metadata
        // work and one queue wave; current completion/action bounds still own
        // every permission check, and this command cannot issue a proof.
        return (Duration::from_secs(420), Duration::from_secs(842));
    }
    #[cfg(feature = "pndr-send-candidate")]
    if matches!(
        command,
        TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::MonitorComplete { .. }
        }
    ) {
        // Exact completion authorization measured 197s across synchronous
        // history, policy, funded-service and durable-publication guards. Allow
        // that metadata reply and one queue wave; C2/action deadlines and all
        // financial, protection and release bounds remain independently checked.
        return (Duration::from_secs(300), Duration::from_secs(602));
    }
    #[cfg(feature = "pndr-send-candidate")]
    if matches!(command, TypedRuntimeCommand::Swap { .. }) {
        return (Duration::from_secs(180), Duration::from_secs(362));
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if matches!(command, TypedRuntimeCommand::Staking { .. }) {
        // Staking preparation and confirmation protect private state
        // synchronously; observed history/protection exceeded 30s. Include
        // that work and one earlier queue wave within a finite reply window.
        // The caller's original operation deadline and service horizon apply.
        return (Duration::from_secs(180), Duration::from_secs(362));
    }
    let extended = matches!(
        command,
        TypedRuntimeCommand::Status
            | TypedRuntimeCommand::CommandStatus { .. }
            | TypedRuntimeCommand::ReceivedSpendability { .. }
    );
    #[cfg(feature = "pndr-send-candidate")]
    let extended = extended
        || matches!(
            command,
            TypedRuntimeCommand::OrdinaryBalances
                | TypedRuntimeCommand::Assets { .. }
                | TypedRuntimeCommand::RecoveredOperationReview { .. }
                | TypedRuntimeCommand::RecoveredOperationContinue { .. }
                | TypedRuntimeCommand::DisclosurePreview { .. }
                | TypedRuntimeCommand::DisclosureExport { .. }
                | TypedRuntimeCommand::ControlPreview { .. }
                | TypedRuntimeCommand::ControlStart { .. }
                | TypedRuntimeCommand::ControlCollect { .. }
                | TypedRuntimeCommand::ControlCancel { .. }
                | TypedRuntimeCommand::SnapshotPreview { .. }
                | TypedRuntimeCommand::SnapshotStart { .. }
                | TypedRuntimeCommand::SnapshotCollect { .. }
                | TypedRuntimeCommand::SnapshotCancel { .. }
        )
        || matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::PreviewContact { .. }
                    | crate::pndr_api::Command::AcceptContact { .. }
                    | crate::pndr_api::Command::LookupContactAcceptance { .. }
                    | crate::pndr_api::Command::VerifyContact { .. }
                    | crate::pndr_api::Command::Contact { .. }
                    | crate::pndr_api::Command::RepeatRecipient { .. }
                    | crate::pndr_api::Command::Discover { .. }
                    | crate::pndr_api::Command::Quote { .. }
                    | crate::pndr_api::Command::PlanSend { .. }
                    | crate::pndr_api::Command::PlanBatchSend { .. }
                    | crate::pndr_api::Command::Estimate { .. }
                    | crate::pndr_api::Command::EstimateSupply { .. }
                    | crate::pndr_api::Command::EstimateContribution { .. }
                    | crate::pndr_api::Command::PreviewContribution { .. }
                    | crate::pndr_api::Command::PreviewBudgetedContribution { .. }
                    | crate::pndr_api::Command::Contribute { .. }
                    | crate::pndr_api::Command::ContributionLimits
                    | crate::pndr_api::Command::SetContributionLimits { .. }
                    | crate::pndr_api::Command::Query { .. }
                    | crate::pndr_api::Command::FeeEvidence { .. }
                    | crate::pndr_api::Command::FeeFacts { .. }
                    | crate::pndr_api::Command::ObserveOriginal { .. }
                    | crate::pndr_api::Command::Protection { .. }
                    | crate::pndr_api::Command::Activity { .. }
                    | crate::pndr_api::Command::PassiveActivity { .. }
                    | crate::pndr_api::Command::IncomingActivity { .. }
                    | crate::pndr_api::Command::CreateFixedRequest { .. }
                    | crate::pndr_api::Command::InspectFixedRequest { .. }
                    | crate::pndr_api::Command::FixedRequestHistory { .. }
                    | crate::pndr_api::Command::ImportFixedRequest { .. }
                    | crate::pndr_api::Command::RequestOriginal { .. }
                    | crate::pndr_api::Command::IssuerRequestOriginal { .. }
                    | crate::pndr_api::Command::ExportFixedRequest { .. }
            }
        )
        || matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm { quote, .. }
            } if quote.request_id.is_none()
        );
    // Contact history/review and exact acceptance perform current authenticated
    // provider checks and can synchronously publish protected private state.
    // Observations perform current authenticated provider and policy checks.
    // Portable request admission also commits its original through the actual
    // protected publisher; its reply must cover that durable operation. An S02
    // contribution also publishes its exact approval and budget before reply.
    // Ordinary Confirm synchronously retains the exact workflow. In R2 the
    // protected publication alone took about 840ms, beyond ACTOR_WAIT.
    // Reply delivery and original-ID reads grant no financial authority.
    // Framing and admission queues retain their existing finite bounds.
    if extended {
        // One existing worker-queue wave can precede this connection: each
        // wave has 800ms framing, 30s actor work and 200ms reply writing.
        (Duration::from_secs(30), Duration::from_secs(62))
    } else {
        (ACTOR_WAIT, Duration::from_millis(1800))
    }
}

// This scope is selected by the actor's independent owner configuration, never
// decoded from a request. It changes reply delivery only, not backend authority.
pub(crate) type AbortReplyParent = (String, Instant);

pub(crate) fn is_informational_abort(command: &TypedRuntimeCommand) -> bool {
    #[cfg(feature = "pndr-send-candidate")]
    if matches!(
        command,
        TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::External {
                operation: crate::swap_owner::ExternalCommand::Abort,
                ..
            }
        }
    ) {
        return true;
    }
    let _ = command;
    false
}

fn selected_abort_reply_deadline(
    command: &TypedRuntimeCommand,
    selected: &Option<AbortReplyParent>,
) -> Option<Instant> {
    #[cfg(feature = "pndr-send-candidate")]
    if let TypedRuntimeCommand::Swap {
        operation:
            crate::swap_owner::Command::External {
                trade_id_hex,
                operation: crate::swap_owner::ExternalCommand::Abort,
            },
    } = command
    {
        return selected
            .as_ref()
            .filter(|(trade, _)| trade == trade_id_hex)
            .map(|(_, deadline)| *deadline);
    }
    let _ = (command, selected);
    None
}

pub(crate) fn reply_status(status: ResponseStatus) -> &'static str {
    match status {
        ResponseStatus::Accepted => "accepted",
        ResponseStatus::Observed => "observed",
        ResponseStatus::Deferred => "deferred",
        ResponseStatus::Unknown => "unknown",
        ResponseStatus::Refused => "refused",
        ResponseStatus::Stopped => "stopped",
    }
}

pub(crate) fn reply_response_diagnostic(
    stage: &'static str,
    response: &RuntimeResponse,
    started: Instant,
) {
    let code = match response.error_code {
        None => "none",
        Some(ResponseCode::InvalidFrame) => "invalid_frame",
        Some(ResponseCode::UnauthorizedPeer) => "unauthorized_peer",
        Some(ResponseCode::WrongLane) => "wrong_lane",
        Some(ResponseCode::TransportBusy) => "transport_busy",
        Some(ResponseCode::ActorUnavailable) => "actor_unavailable",
        Some(ResponseCode::QueryCommand) => "query_command",
        Some(ResponseCode::RuntimeRefused) => "runtime_refused",
        Some(ResponseCode::ResponseBound) => "response_bound",
        Some(ResponseCode::TransportFailure) => "transport_failure",
        Some(ResponseCode::CapacityDeferred) => "capacity_deferred",
        Some(ResponseCode::InsufficientValue) => "insufficient_value",
        Some(ResponseCode::ConsolidationRequired) => "consolidation_required",
        Some(ResponseCode::AuthorityGuarded) => "authority_guarded",
        Some(ResponseCode::ChainTrustGuarded) => "chain_trust_guarded",
        Some(ResponseCode::HistoryNotReady) => "history_not_ready",
        Some(ResponseCode::ContactConflicted) => "contact_conflicted",
        Some(ResponseCode::ContactExpired) => "contact_expired",
        Some(ResponseCode::ContactUnavailable) => "contact_unavailable",
        Some(ResponseCode::FeeAccelerationUnavailable) => "fee_acceleration_unavailable",
        Some(ResponseCode::ContributionLimitsRequired) => "contribution_limits_required",
        Some(ResponseCode::ContributionLimitExceeded) => "contribution_limit_exceeded",
    };
    eprintln!(
        "S08_REPLY1 stage={stage} status={} error_code={code} elapsed_ms={}",
        reply_status(response.status),
        started.elapsed().as_millis()
    );
}

// Closed stages/outcomes only: no request, trade, owner, socket, errors or
// wallet payloads are logged. Attempt association is owned by the caller's log.
pub(crate) fn reply_diagnostic(
    stage: &'static str,
    outcome: &'static str,
    started: Instant,
    encoded_length: usize,
) {
    eprintln!(
        "S08_REPLY1 stage={stage} outcome={outcome} elapsed_ms={} encoded_length={encoded_length}",
        started.elapsed().as_millis()
    );
}

#[derive(Clone, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedRuntimeCommand {
    Status,
    #[cfg(feature = "pndr-send-candidate")]
    OrdinaryBalances,
    #[cfg(feature = "pndr-send-candidate")]
    Assets {
        selection: crate::assets::AssetReadSelection,
    },
    Sync,
    ReceivedSpendability {
        tx_id_hex: String,
    },
    Stop,
    Pause,
    Resume,
    #[cfg(feature = "pndr-send-candidate")]
    ContactPayment {
        operation: crate::pndr_api::Command,
    },
    #[cfg(feature = "pndr-send-candidate")]
    RecoveredOperationReview {
        command_id: String,
    },
    #[cfg(feature = "pndr-send-candidate")]
    RecoveredOperationContinue {
        selection: crate::native_session_operation_review::RecoveredOperationSelection,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    Staking {
        operation: crate::dpos_owner::Command,
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotPreview {
        request: crate::pndr_snapshot::SnapshotRequest,
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotStart {
        request: crate::pndr_snapshot::SnapshotRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotCollect {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotCancel {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlPreview {
        request: crate::pndr_control::ControlRequest,
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlStart {
        request: crate::pndr_control::ControlRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlCollect {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlCancel {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    DisclosurePreview {
        selector: crate::pndr_disclosure::DisclosureSelector,
    },
    #[cfg(feature = "pndr-send-candidate")]
    DisclosureExport {
        selector: crate::pndr_disclosure::DisclosureSelector,
        preview_digest: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    Swap {
        operation: crate::swap_owner::Command,
    },
    CommandStatus {
        command_id: String,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeRequest {
    pub schema: String,
    pub command: TypedRuntimeCommand,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResponseStatus {
    Accepted,
    Observed,
    Deferred,
    Unknown,
    Refused,
    Stopped,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ResponseCode {
    InvalidFrame,
    UnauthorizedPeer,
    WrongLane,
    TransportBusy,
    ActorUnavailable,
    QueryCommand,
    RuntimeRefused,
    ResponseBound,
    TransportFailure,
    CapacityDeferred,
    InsufficientValue,
    ConsolidationRequired,
    AuthorityGuarded,
    ChainTrustGuarded,
    HistoryNotReady,
    ContactConflicted,
    ContactExpired,
    ContactUnavailable,
    FeeAccelerationUnavailable,
    ContributionLimitsRequired,
    ContributionLimitExceeded,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusPayload {
    pub generation: u64,
    pub verified_height: u64,
    pub private_scan_height: u64,
    pub pending_commands: u32,
    pub paused: bool,
    pub sync_phase: SyncPhase,
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    /// Captured local request target. This number alone is not verified state.
    pub requested_target_height: Option<u64>,
    /// An unsigned remote hint. Never note eligibility or verified-tip authority.
    pub untrusted_target_height: Option<u64>,
}

/// Informational data only. WalletV2 still requires its current protected
/// capability and coherent private scan; no phase string bypasses those checks.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SyncPhase {
    /// The selected verified cache is available; no latest-network assertion.
    Cached,
    CatchingUp,
    /// Only the captured requested target was genuinely verified and scanned.
    /// A later unsigned hint can exceed it without becoming verified history.
    VerifiedTarget,
    Guarded,
}

impl StatusPayload {
    pub fn valid(&self) -> bool {
        if self.private_scan_height > self.verified_height {
            return false;
        }
        let guarded = self.seed_only_guard || self.contradiction_guard;
        if guarded && !matches!(self.sync_phase, SyncPhase::Guarded) {
            return false;
        }
        if matches!(self.sync_phase, SyncPhase::VerifiedTarget) {
            return !guarded
                && self.private_scan_height == self.verified_height
                && self
                    .requested_target_height
                    .is_some_and(|target| target <= self.verified_height);
        }
        true
    }
}

/// An explicit owner-private observation from the actual selected wallet. This
/// projection carries no payment bytes, amounts, keys, or witness material.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ReceivedSpendabilityPayload {
    pub included: bool,
    pub owned_output_count: u16,
    pub witness_verified_output_count: u16,
    pub verified_height: u64,
    pub private_scan_height: u64,
}

impl ReceivedSpendabilityPayload {
    pub fn valid(&self) -> bool {
        usize::from(self.owned_output_count) <= cec_nam::note::OUTPUTS
            && self.witness_verified_output_count <= self.owned_output_count
            && self.private_scan_height == self.verified_height
            && (self.included
                || self.owned_output_count == 0 && self.witness_verified_output_count == 0)
    }
    pub fn spendable(&self) -> bool {
        self.valid()
            && self.included
            && self.owned_output_count > 0
            && self.witness_verified_output_count == self.owned_output_count
    }
}

fn response_valid_context(
    response: &RuntimeResponse,
    id: Option<&str>,
    spendability: bool,
) -> bool {
    response.schema == SCHEMA
        && response.payload.as_ref().is_none_or(StatusPayload::valid)
        && response
            .command_id
            .as_ref()
            .is_none_or(|seen| hex_id(seen, 32) && id.is_none_or(|wanted| wanted == seen))
        && response
            .received_spendability
            .as_ref()
            .is_none_or(|observation| {
                spendability
                    && matches!(response.status, ResponseStatus::Observed)
                    && observation.valid()
                    && response.payload.is_none()
            })
}

/// Offer results bind the exact retained mutation, including reads of a
/// pending signature. This does not interpret a Query as authority to resume.
#[cfg(feature = "pndr-send-candidate")]
fn offer_response_valid(response: &RuntimeResponse, command: &TypedRuntimeCommand) -> bool {
    let TypedRuntimeCommand::Swap {
        operation: crate::swap_owner::Command::Offer { operation },
    } = command
    else {
        return true;
    };
    use crate::swap_offer::Command as C;
    let expected = match operation {
        C::Query {
            command_id,
            request_digest_hex,
        }
        | C::Resume {
            command_id,
            request_digest_hex,
        } => Some((command_id.as_str(), request_digest_hex.clone())),
        _ => operation.retained_mutation_id().and_then(|id| {
            operation
                .request_digest_hex()
                .ok()
                .map(|digest| (id, digest))
        }),
    };
    // Refusals and transport uncertainty carry no invented successful result.
    if !matches!(
        response.status,
        ResponseStatus::Accepted | ResponseStatus::Observed
    ) {
        return response.swap.is_none();
    }
    let Some((id, digest)) = expected else {
        return response.error_code.is_none()
            && response.command_id.is_none()
            && response
                .swap
                .as_ref()
                .is_some_and(serde_json::Value::is_object);
    };
    response.error_code.is_none()
        && response.command_id.as_deref() == Some(id)
        && response.swap.as_ref().is_some_and(|value| {
            value.as_object().is_some_and(|object| object.len() == 4)
                && value["command_id"].as_str() == Some(id)
                && value["request_digest_hex"].as_str() == Some(digest.as_str())
                && matches!(
                    value["state"].as_str(),
                    Some("COMPLETED" | "PENDING" | "NOT_FOUND")
                )
                && value["result"].is_object()
        })
}

#[cfg(feature = "pndr-send-candidate")]
fn recovered_operation_response_valid(
    response: &RuntimeResponse,
    command: &TypedRuntimeCommand,
) -> bool {
    let TypedRuntimeCommand::RecoveredOperationReview { command_id } = command else {
        return response.recovered_operation.is_none();
    };
    if response.status != ResponseStatus::Observed {
        return response.recovered_operation.is_none();
    }
    response.error_code.is_none()
        && response.payload.is_none()
        && response.received_spendability.is_none()
        && response.contact_payment.is_none()
        && response.staking.is_none()
        && response.swap.is_none()
        && response
            .recovered_operation
            .as_ref()
            .is_some_and(|evidence| {
                evidence.valid() && &evidence.selection.command_id == command_id
            })
}

/// A disclosure is a direct private read, never a generic command observation.
/// Refusals contain no partial selection or opening; successes carry one exact
/// payload associated with the request that crossed this authenticated socket.
#[cfg(feature = "pndr-send-candidate")]
fn disclosure_response_valid(response: &RuntimeResponse, command: &TypedRuntimeCommand) -> bool {
    if !control_response_valid(response, command) || !snapshot_response_valid(response, command) {
        return false;
    }
    let requested = matches!(
        command,
        TypedRuntimeCommand::DisclosurePreview { .. }
            | TypedRuntimeCommand::DisclosureExport { .. }
    );
    if !requested {
        return response.disclosure_preview.is_none() && response.disclosure_export.is_none();
    }
    if response.command_id.is_some()
        || response.payload.is_some()
        || response.assets.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.staking.is_some()
        || response.swap.is_some()
    {
        return false;
    }
    if response.status != ResponseStatus::Observed {
        return response.disclosure_preview.is_none() && response.disclosure_export.is_none();
    }
    if response.error_code.is_some() {
        return false;
    }
    match command {
        TypedRuntimeCommand::DisclosurePreview { selector } => {
            response.disclosure_export.is_none()
                && response
                    .disclosure_preview
                    .as_ref()
                    .is_some_and(|preview| preview.valid() && preview.matches_selector(selector))
        }
        TypedRuntimeCommand::DisclosureExport {
            selector,
            preview_digest,
        } => {
            response.disclosure_preview.is_none()
                && response
                    .disclosure_export
                    .as_ref()
                    .is_some_and(|export| export.valid_for(selector, preview_digest))
        }
        _ => false,
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn control_response_valid(response: &RuntimeResponse, command: &TypedRuntimeCommand) -> bool {
    use crate::pndr_control::ControlJobState;
    let requested = matches!(
        command,
        TypedRuntimeCommand::ControlPreview { .. }
            | TypedRuntimeCommand::ControlStart { .. }
            | TypedRuntimeCommand::ControlCollect { .. }
            | TypedRuntimeCommand::ControlCancel { .. }
    );
    if !requested {
        return response.control_preview.is_none() && response.control_job.is_none();
    }
    if response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.staking.is_some()
        || response.swap.is_some()
        || response.disclosure_preview.is_some()
        || response.disclosure_export.is_some()
    {
        return false;
    }
    if response.status != ResponseStatus::Observed {
        return response.control_preview.is_none() && response.control_job.is_none();
    }
    if response.error_code.is_some() {
        return false;
    }
    match command {
        TypedRuntimeCommand::ControlPreview { request } => {
            response.control_job.is_none()
                && response
                    .control_preview
                    .as_ref()
                    .is_some_and(|p| p.valid_for(request))
        }
        TypedRuntimeCommand::ControlStart {
            token,
            preview_digest,
            ..
        } => {
            response.control_preview.is_none()
                && response.control_job.as_ref().is_some_and(|j| {
                    j.valid_for(token)
                        && j.preview_digest == *preview_digest
                        && j.state == ControlJobState::Pending
                })
        }
        TypedRuntimeCommand::ControlCollect { token } => {
            response.control_preview.is_none()
                && response.control_job.as_ref().is_some_and(|j| {
                    j.valid_for(token)
                        && matches!(j.state, ControlJobState::Pending | ControlJobState::Ready)
                })
        }
        TypedRuntimeCommand::ControlCancel { token } => {
            response.control_preview.is_none()
                && response
                    .control_job
                    .as_ref()
                    .is_some_and(|j| j.valid_for(token) && j.state == ControlJobState::Cancelled)
        }
        _ => false,
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn snapshot_response_valid(response: &RuntimeResponse, command: &TypedRuntimeCommand) -> bool {
    use crate::pndr_snapshot::SnapshotJobState;
    let requested = matches!(
        command,
        TypedRuntimeCommand::SnapshotPreview { .. }
            | TypedRuntimeCommand::SnapshotStart { .. }
            | TypedRuntimeCommand::SnapshotCollect { .. }
            | TypedRuntimeCommand::SnapshotCancel { .. }
    );
    if !requested {
        return response.snapshot_preview.is_none() && response.snapshot_job.is_none();
    }
    if response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.staking.is_some()
        || response.swap.is_some()
        || response.control_preview.is_some()
        || response.control_job.is_some()
        || response.disclosure_preview.is_some()
        || response.disclosure_export.is_some()
    {
        return false;
    }
    if response.status != ResponseStatus::Observed {
        return response.snapshot_preview.is_none() && response.snapshot_job.is_none();
    }
    if response.error_code.is_some() {
        return false;
    }
    match command {
        TypedRuntimeCommand::SnapshotPreview { request } => {
            response.snapshot_job.is_none()
                && response
                    .snapshot_preview
                    .as_ref()
                    .is_some_and(|p| p.valid_for(request))
        }
        TypedRuntimeCommand::SnapshotStart {
            token,
            preview_digest,
            ..
        } => {
            response.snapshot_preview.is_none()
                && response.snapshot_job.as_ref().is_some_and(|j| {
                    j.valid_for(token)
                        && j.preview_digest == *preview_digest
                        && j.state == SnapshotJobState::Pending
                })
        }
        TypedRuntimeCommand::SnapshotCollect { token } => {
            response.snapshot_preview.is_none()
                && response.snapshot_job.as_ref().is_some_and(|j| {
                    j.valid_for(token)
                        && matches!(j.state, SnapshotJobState::Pending | SnapshotJobState::Ready)
                })
        }
        TypedRuntimeCommand::SnapshotCancel { token } => {
            response.snapshot_preview.is_none()
                && response
                    .snapshot_job
                    .as_ref()
                    .is_some_and(|j| j.valid_for(token) && j.state == SnapshotJobState::Cancelled)
        }
        _ => false,
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn ordinary_balances_response_valid(
    response: &RuntimeResponse,
    command: &TypedRuntimeCommand,
) -> bool {
    if !matches!(command, TypedRuntimeCommand::OrdinaryBalances) {
        return response.ordinary_balances.is_none();
    }
    if response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.recovered_operation.is_some()
        || response.staking.is_some()
        || response.swap.is_some()
        || response.disclosure_preview.is_some()
        || response.disclosure_export.is_some()
        || response.control_preview.is_some()
        || response.control_job.is_some()
        || response.snapshot_preview.is_some()
        || response.snapshot_job.is_some()
    {
        return false;
    }
    if response.status == ResponseStatus::Observed {
        response.error_code.is_none()
            && response
                .ordinary_balances
                .as_ref()
                .is_some_and(crate::ordinary_balances::OrdinaryBalances::valid)
    } else {
        response.ordinary_balances.is_none()
            && !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Stopped
            )
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn assets_response_valid(response: &RuntimeResponse, command: &TypedRuntimeCommand) -> bool {
    let TypedRuntimeCommand::Assets { selection } = command else {
        return response.assets.is_none();
    };
    if response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.ordinary_balances.is_some()
        || response.recovered_operation.is_some()
        || response.staking.is_some()
        || response.swap.is_some()
        || response.disclosure_preview.is_some()
        || response.disclosure_export.is_some()
        || response.control_preview.is_some()
        || response.control_job.is_some()
        || response.snapshot_preview.is_some()
        || response.snapshot_job.is_some()
    {
        return false;
    }
    if response.status == ResponseStatus::Observed {
        response.error_code.is_none()
            && response
                .assets
                .as_ref()
                .is_some_and(|v| v.valid_for(selection))
    } else {
        response.assets.is_none()
            && !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Stopped
            )
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeResponse {
    pub schema: String,
    pub status: ResponseStatus,
    pub error_code: Option<ResponseCode>,
    pub command_id: Option<String>,
    pub payload: Option<StatusPayload>,
    #[serde(default)]
    pub received_spendability: Option<ReceivedSpendabilityPayload>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub contact_payment: Option<crate::pndr_api::Response>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub ordinary_balances: Option<crate::ordinary_balances::OrdinaryBalances>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub assets: Option<crate::assets::AssetSnapshot>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub recovered_operation:
        Option<crate::native_session_operation_review::RecoveredOperationEvidence>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub staking: Option<serde_json::Value>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub disclosure_preview: Option<crate::pndr_disclosure::DisclosurePreview>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub disclosure_export: Option<crate::pndr_disclosure::DisclosureExport>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub control_preview: Option<crate::pndr_control::ControlPreview>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub control_job: Option<crate::pndr_control::ControlJobResponse>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub snapshot_preview: Option<crate::pndr_snapshot::SnapshotPreview>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub snapshot_job: Option<crate::pndr_snapshot::SnapshotJobResponse>,
    /// Process-local socket delivery liveness, never serialized or client data.
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(skip)]
    pub(crate) private_control_delivery: Option<Arc<AtomicBool>>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub swap: Option<serde_json::Value>,
}

/// These contact replies carry exactly one payload binding the exact
/// operation. A refusal carries no partial plan or public signed object.
#[cfg(feature = "pndr-send-candidate")]
fn exclusive_contact_response_valid(
    response: &RuntimeResponse,
    command: &TypedRuntimeCommand,
) -> bool {
    use crate::pndr_api::{Command as C, Response as R};
    let read = matches!(
        command,
        TypedRuntimeCommand::ContactPayment {
            operation: C::PlanBatchSend { .. }
                | C::RepeatRecipient { .. }
                | C::PreviewContribution { .. }
                | C::PreviewBudgetedContribution { .. }
                | C::FeeFacts { .. }
                | C::ObserveOriginal { .. }
                | C::Protection { .. }
                | C::PassiveActivity { .. }
                | C::FixedRequestHistory { .. }
                | C::IncomingActivity { .. },
        }
    );
    let selected = read
        || matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: C::CreateFixedRequest { .. }
                    | C::InspectFixedRequest { .. }
                    | C::ImportFixedRequest { .. }
                    | C::RequestOriginal { .. }
                    | C::IssuerRequestOriginal { .. }
                    | C::ExportFixedRequest { .. }
            }
        );
    let payload = matches!(
        response.contact_payment,
        Some(
            R::FixedRequest { .. }
                | R::RepeatRecipient { .. }
                | R::FixedRequestExport { .. }
                | R::FixedRequestHistory { .. }
                | R::RequestOriginal { .. }
                | R::IssuerRequestOriginal { .. }
                | R::BatchSendPlan { .. }
                | R::ContributionPreview { .. }
                | R::BudgetedContributionPreview { .. }
                | R::FeeFacts { .. }
                | R::PassiveOriginal { .. }
                | R::Protection { .. }
                | R::PassiveActivity { .. }
                | R::IncomingActivity { .. }
        )
    );
    if !selected && !payload {
        return true;
    }
    let exclusive = response.payload.is_none()
        && response.received_spendability.is_none()
        && response.ordinary_balances.is_none()
        && response.assets.is_none()
        && response.recovered_operation.is_none()
        && response.staking.is_none()
        && response.swap.is_none()
        && response.disclosure_preview.is_none()
        && response.disclosure_export.is_none()
        && response.control_preview.is_none()
        && response.control_job.is_none()
        && response.snapshot_preview.is_none()
        && response.snapshot_job.is_none()
        && response.private_control_delivery.is_none();
    if read
        && matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Stopped
        )
    {
        return false;
    }
    if !matches!(
        response.status,
        ResponseStatus::Accepted | ResponseStatus::Observed
    ) {
        return exclusive
            && response.contact_payment.is_none()
            && (!read
                || response
                    .command_id
                    .as_deref()
                    .is_none_or(|id| Some(id) == command.command_id()));
    }
    exclusive
        && response.error_code.is_none()
        && payload
        && response.command_id.as_deref() == command.command_id()
        && match command {
            TypedRuntimeCommand::ContactPayment { operation } => response
                .contact_payment
                .as_ref()
                .is_some_and(|data| data.valid_for(operation)),
            TypedRuntimeCommand::CommandStatus { command_id } => {
                response.contact_payment.as_ref().is_some_and(|data| {
                    data.valid_for(&C::Query {
                        command_id: command_id.clone(),
                    })
                })
            }
            _ => false,
        }
}

impl RuntimeResponse {
    /// Validate DATA against its delivered read/operation. This grants no current
    /// wallet authority; the native owner still binds session, account and cut.
    pub fn valid_for(&self, command: &TypedRuntimeCommand) -> bool {
        if command.validate().is_err()
            || !response_valid_context(
                self,
                command.command_id(),
                matches!(command, TypedRuntimeCommand::ReceivedSpendability { .. }),
            )
        {
            return false;
        }
        #[cfg(feature = "pndr-send-candidate")]
        {
            #[cfg(feature = "pndr-local-network-candidate")]
            let staking_query = matches!(command, TypedRuntimeCommand::Staking { .. });
            #[cfg(not(feature = "pndr-local-network-candidate"))]
            let staking_query = false;
            let contact_operation = match command {
                TypedRuntimeCommand::ContactPayment { operation } => Some(operation.clone()),
                TypedRuntimeCommand::RecoveredOperationContinue { selection } => {
                    Some(crate::pndr_api::Command::Continue {
                        command_id: selection.command_id.clone(),
                    })
                }
                TypedRuntimeCommand::CommandStatus { command_id } => {
                    Some(crate::pndr_api::Command::Query {
                        command_id: command_id.clone(),
                    })
                }
                _ => None,
            };
            if !exclusive_contact_response_valid(self, command)
                || !assets_response_valid(self, command)
                || !ordinary_balances_response_valid(self, command)
                || !offer_response_valid(self, command)
                || !recovered_operation_response_valid(self, command)
                || !disclosure_response_valid(self, command)
                || self.swap.as_ref().is_some_and(|data| {
                    !matches!(command, TypedRuntimeCommand::Swap { .. }) || !data.is_object()
                })
                || self
                    .staking
                    .as_ref()
                    .is_some_and(|data| !staking_query || !data.is_object())
                || self.contact_payment.as_ref().is_some_and(|payment| {
                    !contact_operation
                        .as_ref()
                        .is_some_and(|operation| payment.valid_for(operation))
                })
            {
                return false;
            }
        }
        true
    }
    pub fn new(status: ResponseStatus) -> Self {
        Self {
            schema: SCHEMA.into(),
            status,
            error_code: None,
            command_id: None,
            payload: None,
            received_spendability: None,
            #[cfg(feature = "pndr-send-candidate")]
            contact_payment: None,
            #[cfg(feature = "pndr-send-candidate")]
            ordinary_balances: None,
            #[cfg(feature = "pndr-send-candidate")]
            assets: None,
            #[cfg(feature = "pndr-send-candidate")]
            recovered_operation: None,
            #[cfg(feature = "pndr-send-candidate")]
            staking: None,
            #[cfg(feature = "pndr-send-candidate")]
            disclosure_preview: None,
            #[cfg(feature = "pndr-send-candidate")]
            disclosure_export: None,
            #[cfg(feature = "pndr-send-candidate")]
            control_preview: None,
            #[cfg(feature = "pndr-send-candidate")]
            control_job: None,
            #[cfg(feature = "pndr-send-candidate")]
            snapshot_preview: None,
            #[cfg(feature = "pndr-send-candidate")]
            snapshot_job: None,
            #[cfg(feature = "pndr-send-candidate")]
            private_control_delivery: None,
            #[cfg(feature = "pndr-send-candidate")]
            swap: None,
        }
    }
    pub fn refused(code: ResponseCode) -> Self {
        let mut response = Self::new(ResponseStatus::Refused);
        response.error_code = Some(code);
        response
    }
    fn unknown(id: Option<String>) -> Self {
        let mut response = Self::new(ResponseStatus::Unknown);
        response.error_code = Some(ResponseCode::QueryCommand);
        response.command_id = id;
        response
    }
}

pub struct ActorMessage {
    pub authorization: Option<crate::interactive_authority::WireAuthorization>,
    pub command: TypedRuntimeCommand,
    pub reply: SyncSender<RuntimeResponse>,
}

#[derive(Clone)]
pub struct RuntimeChannels {
    pub normal: SyncSender<ActorMessage>,
    pub control: SyncSender<ActorMessage>,
    pub emergency: SyncSender<ActorMessage>,
}

pub struct RuntimeReceivers {
    pub normal: Receiver<ActorMessage>,
    pub control: Receiver<ActorMessage>,
    pub emergency: Receiver<ActorMessage>,
}

/// The maintained actor should use these fixed-capacity inboxes.
pub fn bounded_actor_channels() -> (RuntimeChannels, RuntimeReceivers) {
    let (normal, normal_rx) = mpsc::sync_channel(NORMAL_CAPACITY);
    let (control, control_rx) = mpsc::sync_channel(CONTROL_CAPACITY);
    let (emergency, emergency_rx) = mpsc::sync_channel(EMERGENCY_CAPACITY);
    (
        RuntimeChannels {
            normal,
            control,
            emergency,
        },
        RuntimeReceivers {
            normal: normal_rx,
            control: control_rx,
            emergency: emergency_rx,
        },
    )
}

#[derive(Clone, Copy)]
pub enum IpcError {
    InvalidPath,
    Permissions,
    AlreadyBound,
    Io,
    InvalidFrame,
    Peer,
    Thread,
}
impl std::fmt::Display for IpcError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::InvalidPath => "RUNTIME_IPC_INVALID_PATH",
            Self::Permissions => "RUNTIME_IPC_OWNER_PERMISSIONS",
            Self::AlreadyBound => "RUNTIME_IPC_ALREADY_BOUND",
            Self::Io => "RUNTIME_IPC_IO",
            Self::InvalidFrame => "RUNTIME_IPC_INVALID_FRAME",
            Self::Peer => "RUNTIME_IPC_PEER",
            Self::Thread => "RUNTIME_IPC_THREAD",
        })
    }
}
impl std::fmt::Debug for IpcError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, out)
    }
}
impl std::error::Error for IpcError {}
pub type Result<T> = std::result::Result<T, IpcError>;

fn uid() -> u32 {
    unsafe { libc::geteuid() }
}
fn hex_id(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}

impl TypedRuntimeCommand {
    pub(crate) fn requires_managed_protection(&self) -> bool {
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            self,
            Self::ContactPayment {
                operation: crate::pndr_api::Command::Protection { .. }
            }
        ) {
            return true;
        }
        false
    }

    fn control_lane(&self) -> bool {
        matches!(
            self,
            Self::Status | Self::Sync | Self::Stop | Self::Pause | Self::Resume
        )
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn private_control_cancellation(&self) -> Option<Self> {
        match self {
            Self::ControlStart { token, .. } | Self::ControlCollect { token } => {
                Some(Self::ControlCancel { token: *token })
            }
            Self::SnapshotStart { token, .. } | Self::SnapshotCollect { token } => {
                Some(Self::SnapshotCancel { token: *token })
            }
            _ => None,
        }
    }
    fn id(&self) -> Option<String> {
        self.command_id().map(str::to_owned)
    }
    pub fn command_id(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "pndr-send-candidate")]
            Self::ContactPayment { operation } => operation.command_id(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::RecoveredOperationReview { command_id } => Some(command_id),
            #[cfg(feature = "pndr-send-candidate")]
            Self::RecoveredOperationContinue { selection } => Some(&selection.command_id),
            #[cfg(feature = "pndr-send-candidate")]
            Self::Swap { operation } => match operation {
                crate::swap_owner::Command::Fund { command_id, .. }
                | crate::swap_owner::Command::Claim { command_id, .. }
                | crate::swap_owner::Command::ProtectiveClaim { command_id, .. }
                | crate::swap_owner::Command::Refund { command_id, .. }
                | crate::swap_owner::Command::NativeOriginal { command_id, .. }
                | crate::swap_owner::Command::Continue { command_id } => Some(command_id),
                crate::swap_owner::Command::Offer { operation } => operation.command_id(),
                _ => None,
            },
            Self::CommandStatus { command_id } => Some(command_id),
            _ => None,
        }
    }
    fn validate(&self) -> Result<()> {
        let valid = match self {
            #[cfg(feature = "pndr-send-candidate")]
            Self::Assets { selection } => selection.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::ContactPayment { operation } => operation.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::RecoveredOperationReview { command_id } => hex_id(command_id, 32),
            #[cfg(feature = "pndr-send-candidate")]
            Self::RecoveredOperationContinue { selection } => selection.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::Swap { operation } => operation.valid(),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Staking { operation } => operation.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::DisclosurePreview { selector } | Self::DisclosureExport { selector, .. } => {
                selector.valid()
            }
            #[cfg(feature = "pndr-send-candidate")]
            Self::ControlPreview { request } => request.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::SnapshotPreview { request } => request.valid(),
            #[cfg(feature = "pndr-send-candidate")]
            Self::SnapshotStart { request, token, .. } => request.valid() && *token != [0; 32],
            #[cfg(feature = "pndr-send-candidate")]
            Self::SnapshotCollect { token } | Self::SnapshotCancel { token } => *token != [0; 32],
            #[cfg(feature = "pndr-send-candidate")]
            Self::ControlStart { request, token, .. } => request.valid() && *token != [0; 32],
            #[cfg(feature = "pndr-send-candidate")]
            Self::ControlCollect { token } | Self::ControlCancel { token } => *token != [0; 32],
            Self::CommandStatus { command_id } => hex_id(command_id, 32),
            Self::ReceivedSpendability { tx_id_hex } => hex_id(tx_id_hex, 64),
            _ => true,
        };
        if valid {
            Ok(())
        } else {
            Err(IpcError::InvalidFrame)
        }
    }
}

pub fn decode_request(bytes: &[u8]) -> Result<RuntimeRequest> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    let request: RuntimeRequest =
        serde_json::from_slice(bytes).map_err(|_| IpcError::InvalidFrame)?;
    if request.schema != SCHEMA {
        return Err(IpcError::InvalidFrame);
    }
    request.command.validate()?;
    Ok(request)
}

fn control_path(path: &Path) -> PathBuf {
    let mut name = path.as_os_str().to_os_string();
    name.push(".control");
    PathBuf::from(name)
}

fn checked_parent(path: &Path) -> Result<()> {
    if !path.is_absolute()
        || path
            .components()
            .any(|part| matches!(part, Component::CurDir | Component::ParentDir))
    {
        return Err(IpcError::InvalidPath);
    }
    let parent = path.parent().ok_or(IpcError::InvalidPath)?;
    let leaf = path.file_name().ok_or(IpcError::InvalidPath)?;
    if parent.join(leaf).as_os_str() != path.as_os_str() {
        return Err(IpcError::InvalidPath);
    }
    let mut current = PathBuf::new();
    for part in parent.components() {
        current.push(part.as_os_str());
        let metadata = fs::symlink_metadata(&current).map_err(|_| IpcError::InvalidPath)?;
        if metadata.file_type().is_symlink() || !metadata.is_dir() {
            return Err(IpcError::InvalidPath);
        }
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| IpcError::InvalidPath)?;
    if fs::canonicalize(parent)
        .map_err(|_| IpcError::InvalidPath)?
        .as_os_str()
        != parent.as_os_str()
    {
        return Err(IpcError::InvalidPath);
    }
    if metadata.uid() != uid() || metadata.mode() & 0o777 != 0o700 {
        return Err(IpcError::Permissions);
    }
    cec_core::local_socket::PinnedSocketPath::new(path).map_err(|_| IpcError::InvalidPath)?;
    Ok(())
}

pub(crate) fn authenticate(stream: &UnixStream) -> Result<()> {
    authenticate_owner(stream, uid())
}

fn authenticate_owner(stream: &UnixStream, owner: u32) -> Result<()> {
    authenticate_peer(stream, owner, None)
}

fn authenticate_peer(stream: &UnixStream, owner: u32, expected_pid: Option<u32>) -> Result<()> {
    let mut credentials = libc::ucred {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: the socket is live and both sized output objects remain borrowed.
    let status = unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut size,
        )
    };
    if status == 0
        && size as usize == std::mem::size_of::<libc::ucred>()
        && credentials.pid > 0
        && credentials.uid == owner
        && expected_pid.is_none_or(|pid| credentials.pid as u32 == pid)
    {
        Ok(())
    } else {
        Err(IpcError::Peer)
    }
}

struct OwnedSocket {
    address: cec_core::local_socket::PinnedSocketPath,
    path: PathBuf,
    dev: u64,
    ino: u64,
}
impl OwnedSocket {
    fn bind(path: &Path) -> Result<(Self, UnixListener)> {
        checked_parent(path)?;
        match fs::symlink_metadata(path) {
            Ok(_) => return Err(IpcError::AlreadyBound),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(IpcError::Io),
        }
        let address = cec_core::local_socket::PinnedSocketPath::new(path)
            .map_err(|_| IpcError::InvalidPath)?;
        address.check_current().map_err(|_| IpcError::InvalidPath)?;
        let listener =
            UnixListener::bind(address.kernel_path()).map_err(|_| IpcError::AlreadyBound)?;
        address.check_current().map_err(|_| IpcError::InvalidPath)?;
        let metadata = fs::symlink_metadata(path).map_err(|_| IpcError::Io)?;
        let owned = Self {
            address,
            path: path.into(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        fs::set_permissions(path, Permissions::from_mode(0o600))
            .map_err(|_| IpcError::Permissions)?;
        listener.set_nonblocking(true).map_err(|_| IpcError::Io)?;
        owned
            .address
            .check_current()
            .map_err(|_| IpcError::InvalidPath)?;
        Ok((owned, listener))
    }
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if self.address.check_current().is_err() {
            return;
        }
        if let Ok(metadata) = fs::symlink_metadata(&self.path) {
            if metadata.file_type().is_socket()
                && metadata.uid() == uid()
                && metadata.dev() == self.dev
                && metadata.ino() == self.ino
            {
                let _ = fs::remove_file(&self.path);
            }
        }
    }
}

fn read_exact_before(stream: &mut UnixStream, bytes: &mut [u8], deadline: Instant) -> Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(IpcError::InvalidFrame)?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| IpcError::Io)?;
        let count = stream
            .read(&mut bytes[offset..])
            .map_err(|_| IpcError::InvalidFrame)?;
        if count == 0 {
            return Err(IpcError::InvalidFrame);
        }
        offset += count;
    }
    Ok(())
}

fn read_frame_with_wait(
    stream: &mut UnixStream,
    maximum: usize,
    require_eof: bool,
    wait: Duration,
) -> Result<Zeroizing<Vec<u8>>> {
    read_frame_before(stream, maximum, require_eof, Instant::now() + wait)
}

pub(crate) fn read_frame_before(
    stream: &mut UnixStream,
    maximum: usize,
    require_eof: bool,
    deadline: Instant,
) -> Result<Zeroizing<Vec<u8>>> {
    let mut prefix = [0; 4];
    read_exact_before(stream, &mut prefix, deadline)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size == 0 || size > maximum {
        return Err(IpcError::InvalidFrame);
    }
    let mut bytes = Zeroizing::new(vec![0; size]);
    read_exact_before(stream, &mut bytes, deadline)?;
    if require_eof {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(IpcError::InvalidFrame)?;
        stream
            .set_read_timeout(Some(remaining))
            .map_err(|_| IpcError::Io)?;
        let mut extra = [0; 1];
        if stream
            .read(&mut extra)
            .map_err(|_| IpcError::InvalidFrame)?
            != 0
        {
            return Err(IpcError::InvalidFrame);
        }
    }
    Ok(bytes)
}

fn read_frame(
    stream: &mut UnixStream,
    maximum: usize,
    require_eof: bool,
) -> Result<Zeroizing<Vec<u8>>> {
    read_frame_with_wait(stream, maximum, require_eof, FRAME_WAIT)
}

fn write_before(stream: &mut UnixStream, bytes: &[u8], deadline: Instant) -> Result<()> {
    let mut offset = 0;
    while offset < bytes.len() {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(IpcError::Io)?;
        stream
            .set_write_timeout(Some(remaining))
            .map_err(|_| IpcError::Io)?;
        let count = stream.write(&bytes[offset..]).map_err(|_| IpcError::Io)?;
        if count == 0 {
            return Err(IpcError::Io);
        }
        offset += count;
    }
    Ok(())
}

fn write_frame_before(
    stream: &mut UnixStream,
    bytes: &[u8],
    parent: Option<Instant>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE {
        return Err(IpcError::InvalidFrame);
    }
    let local = Instant::now() + RESPONSE_WAIT;
    let deadline = parent.map_or(local, |parent| parent.min(local));
    write_before(stream, &(bytes.len() as u32).to_be_bytes(), deadline)?;
    write_before(stream, bytes, deadline)
}
#[cfg(test)]
fn write_frame_guarded(
    stream: &mut UnixStream,
    bytes: &[u8],
    guard: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    write_frame_guarded_before(stream, bytes, guard, None)
}

pub(crate) fn write_frame_guarded_before(
    stream: &mut UnixStream,
    bytes: &[u8],
    guard: &mut impl FnMut() -> Result<()>,
    parent: Option<Instant>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    stream.set_nonblocking(true).map_err(|_| IpcError::Io)?;
    let local = Instant::now() + RESPONSE_WAIT;
    let deadline = parent.map_or(local, |parent| parent.min(local));
    for part in [&(bytes.len() as u32).to_be_bytes()[..], bytes] {
        let mut offset = 0;
        while offset < part.len() {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(IpcError::Io)?;
            let mut fd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let timeout = i32::try_from(remaining.as_millis().max(1)).map_err(|_| IpcError::Io)?;
            // SAFETY: poll receives one initialized descriptor for this stream.
            let ready = unsafe { libc::poll(&mut fd, 1, timeout) };
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if ready != 1 {
                return Err(IpcError::Io);
            }
            guard()?;
            match stream.write(&part[offset..]) {
                Ok(0) => return Err(IpcError::Io),
                Ok(count) => offset += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(IpcError::Io),
            }
        }
    }
    stream.set_nonblocking(false).map_err(|_| IpcError::Io)
}

pub(crate) fn connect_before(
    path: &Path,
    parent: Option<Instant>,
) -> Result<(UnixStream, cec_core::local_socket::PinnedSocketPath)> {
    let selected =
        cec_core::local_socket::PinnedSocketPath::new(path).map_err(|_| IpcError::InvalidPath)?;
    selected
        .check_current()
        .map_err(|_| IpcError::InvalidPath)?;
    let bytes = selected.kernel_path().as_os_str().as_bytes();
    // SAFETY: the returned descriptor is immediately owned by UnixStream; all
    // sockaddr/output pointers below refer to initialized, correctly sized data.
    let fd = unsafe {
        libc::socket(
            libc::AF_UNIX,
            libc::SOCK_STREAM | libc::SOCK_NONBLOCK | libc::SOCK_CLOEXEC,
            0,
        )
    };
    if fd < 0 {
        return Err(IpcError::Io);
    }
    let stream = unsafe { UnixStream::from_raw_fd(fd) };
    let mut address = libc::sockaddr_un {
        sun_family: libc::AF_UNIX as libc::sa_family_t,
        sun_path: [0; 108],
    };
    for (target, byte) in address.sun_path.iter_mut().zip(bytes) {
        *target = *byte as libc::c_char;
    }
    let connected = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            (std::mem::offset_of!(libc::sockaddr_un, sun_path) + bytes.len() + 1)
                as libc::socklen_t,
        )
    };
    if connected != 0 {
        if std::io::Error::last_os_error().raw_os_error() != Some(libc::EINPROGRESS) {
            return Err(IpcError::Io);
        }
        let mut poll = libc::pollfd {
            fd,
            events: libc::POLLOUT,
            revents: 0,
        };
        let wait_ms = parent.map_or(800, |deadline| {
            deadline
                .saturating_duration_since(Instant::now())
                .as_millis()
                .min(800) as i32
        });
        if wait_ms == 0 || unsafe { libc::poll(&mut poll, 1, wait_ms) } != 1 {
            return Err(IpcError::Io);
        }
        let mut error = 0 as libc::c_int;
        let mut size = std::mem::size_of::<libc::c_int>() as libc::socklen_t;
        if unsafe {
            libc::getsockopt(
                fd,
                libc::SOL_SOCKET,
                libc::SO_ERROR,
                (&mut error as *mut libc::c_int).cast(),
                &mut size,
            )
        } != 0
            || error != 0
        {
            return Err(IpcError::Io);
        }
    }
    stream.set_nonblocking(false).map_err(|_| IpcError::Io)?;
    selected
        .check_current()
        .map_err(|_| IpcError::InvalidPath)?;
    Ok((stream, selected))
}

#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn mark_private_control_undelivered(delivery: &Option<Arc<AtomicBool>>) {
    if let Some(guard) = delivery {
        guard.store(false, Ordering::Release);
    }
}

fn write_response(stream: &mut UnixStream, response: RuntimeResponse) -> bool {
    write_response_bounded(stream, response, None, false, Instant::now())
}

fn write_response_bounded(
    stream: &mut UnixStream,
    response: RuntimeResponse,
    parent: Option<Instant>,
    trace: bool,
    started: Instant,
) -> bool {
    let bytes = match serde_json::to_vec(&response) {
        Ok(bytes) if bytes.len() <= MAX_RESPONSE => {
            if trace {
                reply_diagnostic("server_encode", "encoded", started, bytes.len());
            }
            Some(Zeroizing::new(bytes))
        }
        result => {
            if trace {
                reply_diagnostic(
                    "server_encode",
                    if result.is_ok() {
                        "response_bound"
                    } else {
                        "failed"
                    },
                    started,
                    result.as_ref().map_or(0, Vec::len),
                );
            }
            serde_json::to_vec(&RuntimeResponse::refused(ResponseCode::ResponseBound))
                .ok()
                .map(Zeroizing::new)
        }
    };
    let delivered = bytes.is_some_and(|bytes| write_frame_before(stream, &bytes, parent).is_ok());
    if trace {
        reply_diagnostic(
            "server_write",
            if delivered { "delivered" } else { "failed" },
            started,
            0,
        );
    }
    delivered
}

fn write_private_response_bounded(
    stream: &mut UnixStream,
    response: RuntimeResponse,
    authority: Option<&crate::interactive_authority::InteractiveAuthority>,
    authorization: Option<&crate::interactive_authority::WireAuthorization>,
    parent: Option<Instant>,
    trace: bool,
    started: Instant,
) -> bool {
    let Some(gate) = authority else {
        return write_response_bounded(stream, response, parent, trace, started);
    };
    if gate.check_wire(authorization).is_err() {
        return write_response_bounded(
            stream,
            RuntimeResponse::refused(ResponseCode::AuthorityGuarded),
            parent,
            trace,
            started,
        );
    }
    let Ok(bytes) = serde_json::to_vec(&response).map(Zeroizing::new) else {
        return false;
    };
    if bytes.len() > MAX_RESPONSE {
        return write_response_bounded(
            stream,
            RuntimeResponse::refused(ResponseCode::ResponseBound),
            parent,
            trace,
            started,
        );
    }
    let Some(wire) = authorization else {
        return false;
    };
    write_authorized_frame(stream, &bytes, gate, wire, parent).is_ok()
}

/// Poll outside the authority lock. Each nonblocking write quantum is the
/// private publication point ordered atomically with native revoke.
fn write_authorized_frame(
    stream: &mut UnixStream,
    bytes: &[u8],
    gate: &crate::interactive_authority::InteractiveAuthority,
    wire: &crate::interactive_authority::WireAuthorization,
    parent: Option<Instant>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE {
        return Err(IpcError::InvalidFrame);
    }
    stream.set_nonblocking(true).map_err(|_| IpcError::Io)?;
    let deadline = parent.map_or(Instant::now() + RESPONSE_WAIT, |end| {
        end.min(Instant::now() + RESPONSE_WAIT)
    });
    for part in [&(bytes.len() as u32).to_be_bytes()[..], bytes] {
        let mut offset = 0;
        while offset < part.len() {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(IpcError::Io)?;
            let mut fd = libc::pollfd {
                fd: stream.as_raw_fd(),
                events: libc::POLLOUT,
                revents: 0,
            };
            let timeout = i32::try_from(remaining.as_millis().max(1)).map_err(|_| IpcError::Io)?;
            let ready = unsafe { libc::poll(&mut fd, 1, timeout) };
            if ready < 0
                && std::io::Error::last_os_error().kind() == std::io::ErrorKind::Interrupted
            {
                continue;
            }
            if ready != 1 {
                return Err(IpcError::Io);
            }
            let end = part.len().min(offset + 8192);
            let written = gate
                .publish_wire(wire, || stream.write(&part[offset..end]))
                .map_err(|_| IpcError::Peer)?;
            match written {
                Ok(0) => return Err(IpcError::Io),
                Ok(count) => offset += count,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                    ) => {}
                Err(_) => return Err(IpcError::Io),
            }
        }
    }
    stream.set_nonblocking(false).map_err(|_| IpcError::Io)
}

// Closing a Unix socket with unread second-frame bytes may reset a refusal
// reply. Discard a finite quantum without decoding or dispatching it.
fn discard_rejected_input(stream: &mut UnixStream) {
    let deadline = Instant::now() + Duration::from_millis(50);
    let mut left = MAX_FRAME + 4;
    let mut buffer = [0u8; 4096];
    while left != 0 {
        let Some(wait) = deadline.checked_duration_since(Instant::now()) else {
            break;
        };
        if stream.set_read_timeout(Some(wait)).is_err() {
            break;
        }
        let length = left.min(buffer.len());
        match stream.read(&mut buffer[..length]) {
            Ok(0) | Err(_) => break,
            Ok(count) => left -= count,
        }
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct AuthorizedEnvelope {
    authorization: crate::interactive_authority::WireAuthorizationData,
    request: RuntimeRequest,
}
fn decode_envelope(
    bytes: &[u8],
) -> Result<(
    RuntimeRequest,
    Option<crate::interactive_authority::WireAuthorization>,
)> {
    if let Ok(envelope) = serde_json::from_slice::<AuthorizedEnvelope>(bytes) {
        let canonical = Zeroizing::new(
            serde_json::to_vec(&envelope.request).map_err(|_| IpcError::InvalidFrame)?,
        );
        return Ok((
            decode_request(&canonical)?,
            Some(
                crate::interactive_authority::WireAuthorization::from_transport(
                    envelope.authorization,
                ),
            ),
        ));
    }
    decode_request(bytes).map(|request| (request, None))
}

fn serve_connection(
    mut stream: UnixStream,
    control: bool,
    channels: &RuntimeChannels,
    authority: Option<&crate::interactive_authority::InteractiveAuthority>,
    abort_parent: &Option<AbortReplyParent>,
    #[cfg(test)] reply_test_wait: Option<Duration>,
) {
    if authenticate(&stream).is_err() {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::UnauthorizedPeer),
        );
        return;
    }
    let request =
        read_frame(&mut stream, MAX_FRAME, true).and_then(|bytes| decode_envelope(&bytes));
    let Ok((request, authorization)) = request else {
        discard_rejected_input(&mut stream);
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::InvalidFrame),
        );
        return;
    };
    let cleanup = matches!(&request.command, TypedRuntimeCommand::Stop);
    if (request.command.requires_managed_protection() && authority.is_none())
        || (!cleanup
            && authority.is_some_and(|gate| gate.check_wire(authorization.as_ref()).is_err()))
    {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::AuthorityGuarded),
        );
        return;
    }
    if !cleanup && authority.is_some_and(|gate| gate.check_chain(&request.command).is_err()) {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::ChainTrustGuarded),
        );
        return;
    }
    if request.command.control_lane() != control {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::WrongLane),
        );
        return;
    }
    #[cfg(feature = "pndr-send-candidate")]
    let disclosure_context = request.command.clone();
    let id = request.command.id();
    let spendability = matches!(
        &request.command,
        TypedRuntimeCommand::ReceivedSpendability { .. }
    );
    let sender = if matches!(request.command, TypedRuntimeCommand::Stop) {
        &channels.emergency
    } else if control {
        &channels.control
    } else {
        &channels.normal
    };
    let started = Instant::now();
    let trace = is_informational_abort(&request.command);
    let parent = selected_abort_reply_deadline(&request.command, abort_parent);
    let (reply, response) = mpsc::sync_channel(1);
    let (actor_wait, _) = command_reply_waits(&request.command);
    #[cfg(test)]
    let actor_wait = reply_test_wait.unwrap_or(actor_wait);
    #[cfg(test)]
    let is_stop = matches!(request.command, TypedRuntimeCommand::Stop);
    let actor_wait = parent.map_or(actor_wait, |deadline| {
        deadline.saturating_duration_since(Instant::now())
    });
    if parent.is_some_and(|deadline| deadline <= Instant::now()) {
        if trace {
            reply_diagnostic("server_admission", "parent_expired", started, 0);
        }
        return;
    }
    let message = ActorMessage {
        command: request.command,
        authorization: authorization.clone(),
        reply,
    };
    let result = match sender.try_send(message) {
        Ok(()) => {
            #[cfg(test)]
            if is_stop {
                let (admitted, changed) = &TEST_STOP_ADMISSIONS;
                *admitted.lock().unwrap() += 1;
                changed.notify_all();
            }
            if trace {
                reply_diagnostic("server_admission", "admitted", started, 0);
            }
            let wait = parent.map_or(actor_wait, |deadline| {
                deadline.saturating_duration_since(Instant::now())
            });
            match response.recv_timeout(wait) {
                Ok(response) => {
                    if trace {
                        reply_diagnostic(
                            "server_actor_receive",
                            reply_status(response.status),
                            started,
                            0,
                        );
                    }
                    response
                }
                Err(error) => {
                    if trace {
                        reply_diagnostic(
                            "server_actor_receive",
                            match error {
                                mpsc::RecvTimeoutError::Timeout => "timeout",
                                mpsc::RecvTimeoutError::Disconnected => "disconnected",
                            },
                            started,
                            0,
                        );
                    }
                    RuntimeResponse::unknown(id.clone())
                }
            }
        }
        Err(TrySendError::Full(_)) => {
            let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
            response.error_code = Some(ResponseCode::TransportBusy);
            response.command_id = id.clone();
            response
        }
        Err(TrySendError::Disconnected(_)) => {
            RuntimeResponse::refused(ResponseCode::ActorUnavailable)
        }
    };
    let mut result = result;
    #[cfg(feature = "pndr-send-candidate")]
    let private_delivery = result.private_control_delivery.clone();
    #[cfg(feature = "pndr-send-candidate")]
    let passive_activity = matches!(
        &disclosure_context,
        TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::ObserveOriginal { .. }
                | crate::pndr_api::Command::RepeatRecipient { .. }
                | crate::pndr_api::Command::Protection { .. }
                | crate::pndr_api::Command::PassiveActivity { .. }
        }
    ) || matches!(
        &result.contact_payment,
        Some(
            crate::pndr_api::Response::PassiveOriginal { .. }
                | crate::pndr_api::Response::RepeatRecipient { .. }
                | crate::pndr_api::Response::Protection { .. }
                | crate::pndr_api::Response::PassiveActivity { .. }
        )
    );
    #[cfg(feature = "pndr-send-candidate")]
    let disclosure_valid = disclosure_response_valid(&result, &disclosure_context)
        && ordinary_balances_response_valid(&result, &disclosure_context)
        && assets_response_valid(&result, &disclosure_context)
        && (!passive_activity || exclusive_contact_response_valid(&result, &disclosure_context));
    #[cfg(not(feature = "pndr-send-candidate"))]
    let disclosure_valid = true;
    if !spendability {
        result.received_spendability = None;
    }
    let valid = disclosure_valid && response_valid_context(&result, id.as_deref(), spendability);
    if trace {
        reply_response_diagnostic("server_response", &result, started);
        reply_diagnostic(
            "server_validate",
            if valid { "valid" } else { "invalid" },
            started,
            0,
        );
    }
    if !valid || parent.is_some_and(|deadline| Instant::now() >= deadline) {
        result = RuntimeResponse::unknown(id.clone());
    }
    if result.command_id.is_none() {
        result.command_id = id;
    }
    #[cfg(feature = "pndr-send-candidate")]
    let invalid_private = !disclosure_valid
        || result.status != ResponseStatus::Observed
        || result.error_code.is_some();
    if crate::interactive_authority::classify(&disclosure_context)
        == crate::interactive_authority::ActionClass::Read
        && authority.is_some_and(|gate| gate.check_chain(&disclosure_context).is_err())
    {
        result = RuntimeResponse::refused(ResponseCode::ChainTrustGuarded);
    } else if !cleanup
        && result.error_code != Some(ResponseCode::ChainTrustGuarded)
        && authority.is_some_and(|gate| gate.check_wire(authorization.as_ref()).is_err())
    {
        result = RuntimeResponse::refused(ResponseCode::AuthorityGuarded);
    }
    let delivered = if cleanup || result.error_code == Some(ResponseCode::ChainTrustGuarded) {
        // No private state is carried by the typed trust refusal. Preserve its
        // primary reason even after stale approvals have been retired.
        write_response_bounded(&mut stream, result, parent, trace, started)
    } else {
        write_private_response_bounded(
            &mut stream,
            result,
            authority,
            authorization.as_ref(),
            parent,
            trace,
            started,
        )
    };
    #[cfg(feature = "pndr-send-candidate")]
    if invalid_private || !delivered {
        if let Some(gate) = authority {
            gate.complete_runtime(
                authorization.as_ref(),
                &disclosure_context,
                &RuntimeResponse::refused(ResponseCode::AuthorityGuarded),
            );
        }
        // This signal cannot be dropped by a full command queue. The actor's
        // next expiry/completion/collection discards the unreachable result.
        mark_private_control_undelivered(&private_delivery);
        if let Some(command) = disclosure_context.private_control_cancellation() {
            let (reply, _) = mpsc::sync_channel(1);
            let _ = channels.normal.try_send(ActorMessage {
                command,
                reply,
                authorization: None,
            });
        }
    }
    #[cfg(not(feature = "pndr-send-candidate"))]
    let _ = delivered;
}

pub struct UnixServer {
    stopping: Arc<AtomicBool>,
    threads: Vec<JoinHandle<()>>,
    sockets: Vec<OwnedSocket>,
}

impl UnixServer {
    /// Eight permanent connection workers and eight queued connections in total.
    /// Separate listeners reserve two workers and two queue slots for controls.
    pub fn bind(path: &Path, channels: RuntimeChannels) -> Result<Self> {
        Self::bind_authorized_with_abort_reply_parent(path, channels, None, None)
    }
    pub(crate) fn bind_authorized(
        path: &Path,
        channels: RuntimeChannels,
        authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
    ) -> Result<Self> {
        Self::bind_authorized_with_abort_reply_parent(path, channels, authority, None)
    }
    pub(crate) fn bind_with_abort_reply_parent(
        path: &Path,
        channels: RuntimeChannels,
        abort_parent: Option<AbortReplyParent>,
    ) -> Result<Self> {
        Self::bind_authorized_with_abort_reply_parent(path, channels, None, abort_parent)
    }
    pub(crate) fn bind_authorized_with_abort_reply_parent(
        path: &Path,
        channels: RuntimeChannels,
        authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
        abort_parent: Option<AbortReplyParent>,
    ) -> Result<Self> {
        Self::bind_inner(
            path,
            channels,
            authority,
            abort_parent,
            #[cfg(test)]
            None,
        )
    }
    #[cfg(test)]
    pub(crate) fn bind_reply_test(
        path: &Path,
        channels: RuntimeChannels,
        actor_wait: Duration,
    ) -> Result<Self> {
        Self::bind_inner(path, channels, None, None, Some(actor_wait))
    }
    #[cfg(test)]
    pub(crate) fn bind_authorized_reply_test(
        path: &Path,
        channels: RuntimeChannels,
        authority: Arc<crate::interactive_authority::InteractiveAuthority>,
        actor_wait: Duration,
    ) -> Result<Self> {
        Self::bind_inner(path, channels, Some(authority), None, Some(actor_wait))
    }
    fn bind_inner(
        path: &Path,
        channels: RuntimeChannels,
        authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
        abort_parent: Option<AbortReplyParent>,
        #[cfg(test)] reply_test_wait: Option<Duration>,
    ) -> Result<Self> {
        let (normal_socket, normal_listener) = OwnedSocket::bind(path)?;
        let (control_socket, control_listener) = OwnedSocket::bind(&control_path(path))?;
        let mut server = Self {
            stopping: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            sockets: vec![normal_socket, control_socket],
        };
        server.start_lane(
            normal_listener,
            channels.clone(),
            false,
            6,
            authority.clone(),
            abort_parent.clone(),
            #[cfg(test)]
            reply_test_wait,
        )?;
        server.start_lane(
            control_listener,
            channels,
            true,
            2,
            authority,
            abort_parent,
            #[cfg(test)]
            reply_test_wait,
        )?;
        Ok(server)
    }

    fn start_lane(
        &mut self,
        listener: UnixListener,
        channels: RuntimeChannels,
        control: bool,
        count: usize,
        authority: Option<Arc<crate::interactive_authority::InteractiveAuthority>>,
        abort_parent: Option<AbortReplyParent>,
        #[cfg(test)] reply_test_wait: Option<Duration>,
    ) -> Result<()> {
        let (queue, receive): (SyncSender<UnixStream>, Receiver<UnixStream>) =
            mpsc::sync_channel(count);
        let receive = Arc::new(Mutex::new(receive));
        for _ in 0..count {
            let receive = receive.clone();
            let channels = channels.clone();
            let authority = authority.clone();
            let stop = self.stopping.clone();
            let abort_parent = abort_parent.clone();
            let worker = thread::Builder::new()
                .name("cec-ipc-worker".into())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let next = match receive.lock() {
                            Ok(receive) => receive.recv_timeout(Duration::from_millis(20)),
                            Err(_) => break,
                        };
                        match next {
                            Ok(stream) => serve_connection(
                                stream,
                                control,
                                &channels,
                                authority.as_deref(),
                                &abort_parent,
                                #[cfg(test)]
                                reply_test_wait,
                            ),
                            Err(mpsc::RecvTimeoutError::Timeout) => {}
                            Err(_) => break,
                        }
                    }
                })
                .map_err(|_| IpcError::Thread)?;
            self.threads.push(worker);
        }
        let stop = self.stopping.clone();
        let acceptor = thread::Builder::new()
            .name("cec-ipc-accept".into())
            .spawn(move || {
                while !stop.load(Ordering::Acquire) {
                    match listener.accept() {
                        Ok((stream, _)) => {
                            if let Err(TrySendError::Full(mut stream)) = queue.try_send(stream) {
                                write_response(
                                    &mut stream,
                                    RuntimeResponse::refused(ResponseCode::TransportBusy),
                                );
                            }
                        }
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(5))
                        }
                        Err(_) => break,
                    }
                }
            })
            .map_err(|_| IpcError::Thread)?;
        self.threads.push(acceptor);
        Ok(())
    }
}
impl Drop for UnixServer {
    fn drop(&mut self) {
        self.stopping.store(true, Ordering::Release);
        for thread in self.threads.drain(..) {
            let _ = thread.join();
        }
        self.sockets.clear();
    }
}

/// Controls, including Status, always select the reserved control endpoint.
pub fn call(path: &Path, command: TypedRuntimeCommand) -> Result<RuntimeResponse> {
    call_guarded(path, command, || Ok(()))
}
/// Recheck a short-lived engine permit after connect/authentication and frame
/// encoding, immediately before private bytes cross the owner-local socket.
pub fn call_guarded(
    path: &Path,
    command: TypedRuntimeCommand,
    guard: impl FnMut() -> Result<()>,
) -> Result<RuntimeResponse> {
    call_guarded_peer_until(path, command, None, guard, None, None, || {})
}
#[cfg(test)]
pub(crate) fn call_authorized_guarded(
    path: &Path,
    command: TypedRuntimeCommand,
    authorization: &crate::interactive_authority::WireAuthorization,
    guard: impl FnMut() -> Result<()>,
) -> Result<RuntimeResponse> {
    call_managed_guarded(path, command, authorization, guard, || {})
}

pub(crate) fn call_managed_guarded(
    path: &Path,
    command: TypedRuntimeCommand,
    authorization: &crate::interactive_authority::WireAuthorization,
    guard: impl FnMut() -> Result<()>,
    frame_written: impl FnOnce(),
) -> Result<RuntimeResponse> {
    call_guarded_peer_until(
        path,
        command,
        None,
        guard,
        None,
        Some(authorization),
        frame_written,
    )
}
/// Informational External Abort only. The local caller supplies its already
/// selected absolute parent, never a new duration or a wire authority field.
/// The independently configured actor scope is still required at the server.
pub(crate) fn call_until(
    path: &Path,
    command: TypedRuntimeCommand,
    deadline: Instant,
) -> Result<RuntimeResponse> {
    if !is_informational_abort(&command) {
        return Err(IpcError::InvalidFrame);
    }
    call_guarded_peer_until(path, command, None, || Ok(()), Some(deadline), None, || {})
}

fn call_guarded_peer(
    path: &Path,
    command: TypedRuntimeCommand,
    expected_pid: Option<u32>,
    guard: impl FnMut() -> Result<()>,
) -> Result<RuntimeResponse> {
    call_guarded_peer_until(path, command, expected_pid, guard, None, None, || {})
}

fn call_guarded_peer_until(
    path: &Path,
    command: TypedRuntimeCommand,
    expected_pid: Option<u32>,
    mut guard: impl FnMut() -> Result<()>,
    parent: Option<Instant>,
    authorization: Option<&crate::interactive_authority::WireAuthorization>,
    frame_written: impl FnOnce(),
) -> Result<RuntimeResponse> {
    command.validate()?;
    let started = Instant::now();
    let trace = is_informational_abort(&command);
    let id = command.id();
    if parent.is_some_and(|deadline| Instant::now() >= deadline) {
        if trace {
            reply_diagnostic("client_admission", "parent_expired", started, 0);
        }
        return Ok(RuntimeResponse::unknown(id));
    }
    let endpoint = if command.control_lane() {
        control_path(path)
    } else {
        path.into()
    };
    checked_parent(&endpoint)?;
    let metadata = fs::symlink_metadata(&endpoint).map_err(|_| IpcError::Io)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != uid()
        || metadata.mode() & 0o777 != 0o600
    {
        return Err(IpcError::Permissions);
    }
    let (mut stream, selected) = connect_before(&endpoint, parent)?;
    authenticate_peer(&stream, uid(), expected_pid)?;
    let mut endpoint_guard = || -> Result<()> {
        if parent.is_some_and(|deadline| Instant::now() >= deadline) {
            return Err(IpcError::Io);
        }
        selected
            .check_current()
            .map_err(|_| IpcError::InvalidPath)?;
        let current = fs::symlink_metadata(&endpoint).map_err(|_| IpcError::Io)?;
        if !current.file_type().is_socket()
            || current.uid() != metadata.uid()
            || current.mode() & 0o777 != 0o600
            || current.dev() != metadata.dev()
            || current.ino() != metadata.ino()
        {
            return Err(IpcError::Permissions);
        }
        guard()
    };
    let response_command = command.clone();
    let id = command.id();
    let (_, response_wait) = command_reply_waits(&command);
    let request = RuntimeRequest {
        schema: SCHEMA.into(),
        command,
    };
    let bytes = Zeroizing::new(
        match authorization {
            Some(authorization) => serde_json::to_vec(&AuthorizedEnvelope {
                authorization: authorization.to_transport(),
                request,
            }),
            None => serde_json::to_vec(&request),
        }
        .map_err(|_| IpcError::InvalidFrame)?,
    );
    if bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    endpoint_guard()?;
    let write = write_frame_guarded_before(&mut stream, &bytes, &mut endpoint_guard, parent);
    if write.is_ok() {
        frame_written();
    }
    if write.is_err() || stream.shutdown(std::net::Shutdown::Write).is_err() {
        if trace {
            reply_diagnostic("client_write", "failed", started, bytes.len());
        }
        return Ok(RuntimeResponse::unknown(id));
    }
    // Keep the finite whole-response allowance matched to the selected read.
    // Other commands retain their original sub-two-second response deadline.
    let response_deadline = parent.unwrap_or_else(|| Instant::now() + response_wait);
    let raw = read_frame_before(&mut stream, MAX_RESPONSE, true, response_deadline);
    if trace && raw.is_err() {
        reply_diagnostic("client_receive", "frame_failed", started, 0);
    }
    let response = raw.and_then(|bytes| {
        if trace {
            reply_diagnostic("client_receive", "received", started, bytes.len());
        }
        let response =
            serde_json::from_slice::<RuntimeResponse>(&bytes).map_err(|_| IpcError::InvalidFrame);
        if trace && response.is_err() {
            reply_diagnostic("client_decode", "failed", started, bytes.len());
        }
        response
    });
    if let (true, Ok(response)) = (trace, &response) {
        reply_response_diagnostic("client_response", response, started);
    }
    match response {
        Ok(response)
            if response.valid_for(&response_command)
                && parent.is_none_or(|deadline| Instant::now() < deadline) =>
        {
            if trace {
                reply_diagnostic("client_validate", reply_status(response.status), started, 0);
            }
            Ok(response)
        }
        _ => {
            if trace {
                reply_diagnostic("client_validate", "unknown", started, 0);
            }
            Ok(RuntimeResponse::unknown(id))
        }
    }
}

#[cfg(test)]
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct OwnerStopContext {
    pub(crate) session: String,
    pub(crate) phase: String,
    pub(crate) owner: usize,
}
#[cfg(test)]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct OwnerStopBinding {
    schema: String,
    context: OwnerStopContext,
    pid: u32,
    dev: u64,
    ino: u64,
}
#[cfg(test)]
impl OwnerStopContext {
    pub(crate) fn from_env() -> Result<Option<Self>> {
        let session = std::env::var("CEC_SWAPS_S08_ACTOR_SESSION");
        let phase = std::env::var("CEC_SWAPS_S08_ACTOR_PHASE");
        let owner = std::env::var("CEC_SWAPS_S08_ACTOR_OWNER");
        if session.is_err() && phase.is_err() && owner.is_err() {
            return Ok(None);
        }
        let context = Self {
            session: session.map_err(|_| IpcError::InvalidFrame)?,
            phase: phase.map_err(|_| IpcError::InvalidFrame)?,
            owner: owner
                .map_err(|_| IpcError::InvalidFrame)?
                .parse()
                .map_err(|_| IpcError::InvalidFrame)?,
        };
        if context.session.len() != 32
            || !context
                .session
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
        {
            return Err(IpcError::InvalidFrame);
        }
        let allowed = if context.phase == "snapshot" {
            context.owner < 3
        } else {
            context.owner == 1
                && matches!(
                    context.phase.as_str(),
                    "command"
                        | "transfer"
                        | "monitor-tick"
                        | "monitor-idle"
                        | "monitor-successor-activate"
                        | "monitor-successor-reconcile"
                        | "completion-authorize"
                        | "completion-continue"
                        | "c2r-recovery-preflight"
                        | "c2r-recovery-continue"
                        | "c2r-consumption-reconcile"
                        | "startup-reissue-preflight"
                        | "startup-reissue-continue"
                        | "startup-reissue-unit2-consumption-reconcile"
                        | "unit3-recovery-preflight"
                        | "unit3-recovery-continue"
                        | "unit4-recovery-preflight"
                        | "unit4-recovery-continue"
                        | "retained-completion-continue"
                        | "protected-claim-continue"
                        | "operational-extension-continue"
                        | "recovery-restore-to-fence"
                        | "recovery-resume-to-fence"
                        | "recovery-guard-refusal"
                        | "recovery-resume"
                )
        };
        if !allowed {
            return Err(IpcError::InvalidFrame);
        }
        Ok(Some(context))
    }
    fn binding_path(&self, root: &Path) -> PathBuf {
        root.join(format!("owner-stop-{}.json", self.session))
    }
    fn socket(&self, root: &Path) -> PathBuf {
        root.join(format!("owner-{}.sock", self.owner))
    }
    pub(crate) fn bind(&self, root: &Path) -> Result<()> {
        use std::os::unix::fs::OpenOptionsExt;
        let endpoint = control_path(&self.socket(root));
        checked_parent(&endpoint)?;
        let metadata = fs::symlink_metadata(&endpoint).map_err(|_| IpcError::Io)?;
        if !metadata.file_type().is_socket()
            || metadata.uid() != uid()
            || metadata.mode() & 0o777 != 0o600
        {
            return Err(IpcError::Permissions);
        }
        let binding = OwnerStopBinding {
            schema: "cec-swaps-s08-owner-stop-binding-v1".into(),
            context: self.clone(),
            pid: std::process::id(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        let bytes = serde_json::to_vec(&binding).map_err(|_| IpcError::InvalidFrame)?;
        let mut file = fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(self.binding_path(root))
            .map_err(|_| IpcError::Io)?;
        file.write_all(&bytes)
            .and_then(|_| file.sync_all())
            .map_err(|_| IpcError::Io)
    }
    pub(crate) fn stop(&self, root: &Path) -> Result<RuntimeResponse> {
        let path = self.binding_path(root);
        let raw =
            crate::secret_store::read_private(&path, 4096).map_err(|_| IpcError::Permissions)?;
        let binding: OwnerStopBinding =
            serde_json::from_slice(&raw).map_err(|_| IpcError::InvalidFrame)?;
        if binding.schema != "cec-swaps-s08-owner-stop-binding-v1"
            || binding.context != *self
            || binding.pid == 0
        {
            return Err(IpcError::Peer);
        }
        let endpoint = control_path(&self.socket(root));
        call_guarded_peer(
            &self.socket(root),
            TypedRuntimeCommand::Stop,
            Some(binding.pid),
            || {
                let current = fs::symlink_metadata(&endpoint).map_err(|_| IpcError::Io)?;
                if current.dev() != binding.dev || current.ino() != binding.ino {
                    return Err(IpcError::InvalidPath);
                }
                Ok(())
            },
        )
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    use std::sync::atomic::AtomicU64;

    static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
    #[test]
    fn guarded_request_refusal_after_authenticated_connect_sends_no_bytes() {
        let directory = TestDirectory::new();
        let listener = UnixListener::bind(directory.socket()).expect("guard listener");
        fs::set_permissions(directory.socket(), Permissions::from_mode(0o600))
            .expect("guard socket mode");
        let receiver = thread::spawn(move || {
            let (mut stream, _) = listener.accept().expect("guard accepted");
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .expect("guard timeout");
            let mut bytes = [0u8; 1];
            stream.read(&mut bytes).expect("guard read")
        });
        let mut checked = false;
        let result = call_guarded(&directory.socket(), send(), || {
            checked = true;
            Err(IpcError::InvalidFrame)
        });
        assert!(result.is_err());
        assert!(checked);
        assert_eq!(receiver.join().expect("guard receiver"), 0);
    }
    #[test]
    fn guarded_frame_checks_again_between_header_and_private_body() {
        let (mut sender, mut receiver) = UnixStream::pair().expect("guard pair");
        let mut checks = 0;
        assert!(
            write_frame_guarded(&mut sender, b"private-body", &mut || {
                checks += 1;
                if checks > 1 {
                    Err(IpcError::InvalidFrame)
                } else {
                    Ok(())
                }
            })
            .is_err()
        );
        drop(sender);
        let mut received = Vec::new();
        receiver.read_to_end(&mut received).expect("guard drain");
        assert_eq!(received, (12u32).to_be_bytes());
        assert_eq!(checks, 2);
    }
    struct TestDirectory {
        path: PathBuf,
        dev: u64,
        ino: u64,
    }
    impl TestDirectory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-ipc-{}-{}",
                std::process::id(),
                DIRECTORY_SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            assert!(fs::create_dir(&path).is_ok());
            assert!(fs::set_permissions(&path, Permissions::from_mode(0o700)).is_ok());
            let metadata = fs::symlink_metadata(&path).expect("fixture metadata");
            Self {
                path,
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        fn socket(&self) -> PathBuf {
            self.path.join("runtime.sock")
        }
    }
    impl Drop for TestDirectory {
        fn drop(&mut self) {
            if let Ok(metadata) = fs::symlink_metadata(&self.path) {
                if metadata.is_dir()
                    && metadata.uid() == uid()
                    && metadata.dev() == self.dev
                    && metadata.ino() == self.ino
                {
                    let _ = fs::remove_dir_all(&self.path);
                }
            }
        }
    }
    fn channels() -> (
        RuntimeChannels,
        Receiver<ActorMessage>,
        Receiver<ActorMessage>,
        Receiver<ActorMessage>,
    ) {
        let (normal, normal_rx) = mpsc::sync_channel(NORMAL_CAPACITY);
        let (control, control_rx) = mpsc::sync_channel(CONTROL_CAPACITY);
        let (emergency, emergency_rx) = mpsc::sync_channel(EMERGENCY_CAPACITY);
        (
            RuntimeChannels {
                normal,
                control,
                emergency,
            },
            normal_rx,
            control_rx,
            emergency_rx,
        )
    }

    #[test]
    fn managed_resume_delivers_delayed_actual_ack_without_reissue() {
        use crate::{interactive_authority::InteractiveAuthority, runtime_client::RuntimeClient};
        let directory = TestDirectory::new();
        let (channels, _normal, control, _emergency) = channels();
        let gate = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let server =
            UnixServer::bind_authorized(&directory.socket(), channels, Some(gate.clone())).unwrap();
        let key = crate::protected_records::SelectedRecordKey::from_persisted(
            [71; 32],
            [72; 32],
            [73; 32],
            [74; 32],
            &directory.path,
        )
        .unwrap();
        let state = directory.path.join("client");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let client = RuntimeClient::open_protected_managed(
            &directory.socket(),
            &state,
            key,
            gate.clone(),
            session.clone(),
        )
        .unwrap();
        // The exact selected managed API refuses missing approval before IPC.
        assert!(
            client
                .managed_call(TypedRuntimeCommand::Resume, None)
                .is_err()
        );
        let preview = gate
            .preview_runtime(&session, &TypedRuntimeCommand::Resume)
            .unwrap();
        let approval = gate.approve_ordinary(&session, &preview).unwrap();
        let actor_gate = gate.clone();
        let actor = thread::spawn(move || {
            let message = control.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(message.command, TypedRuntimeCommand::Resume));
            actor_gate
                .admit_runtime(message.authorization.as_ref(), &message.command)
                .unwrap();
            // Model only the synchronous control completion: policy has applied,
            // but its checked refresh/ACK finishes after both former deadlines.
            // No financial backend, signing engine or continuation is mocked.
            thread::sleep(Duration::from_millis(2200));
            let response = RuntimeResponse::new(ResponseStatus::Observed);
            actor_gate.complete_runtime(
                message.authorization.as_ref(),
                &message.command,
                &response,
            );
            message.reply.try_send(response).unwrap();
            let status = control.recv_timeout(Duration::from_secs(5)).unwrap();
            assert!(matches!(status.command, TypedRuntimeCommand::Status));
            actor_gate
                .admit_runtime(status.authorization.as_ref(), &status.command)
                .unwrap();
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.payload = Some(StatusPayload {
                generation: 1,
                verified_height: 1,
                private_scan_height: 1,
                pending_commands: 0,
                paused: false,
                sync_phase: SyncPhase::Cached,
                seed_only_guard: false,
                contradiction_guard: false,
                requested_target_height: None,
                untrusted_target_height: None,
            });
            status.reply.try_send(response).unwrap();
            assert!(control.try_recv().is_err());
        });
        let started = Instant::now();
        let response = client
            .managed_call(TypedRuntimeCommand::Resume, Some(&approval))
            .unwrap();
        assert!(started.elapsed() >= Duration::from_millis(2200));
        assert!(response.status == ResponseStatus::Observed && response.error_code.is_none());
        assert!(response.command_id.is_none());
        let status = client.status().unwrap();
        assert!(status.status == ResponseStatus::Observed && status.error_code.is_none());
        assert!(!status.payload.unwrap().paused);
        // The same native grant cannot authorize another Resume.
        assert!(
            client
                .managed_call(TypedRuntimeCommand::Resume, Some(&approval))
                .is_err()
        );
        actor.join().unwrap();
        drop(server);
    }
    fn send() -> TypedRuntimeCommand {
        TypedRuntimeCommand::CommandStatus {
            command_id: "0123456789abcdef0123456789abcdef".into(),
        }
    }
    #[test]
    fn reply_waits_preserve_observations_and_bound_resume_separately() {
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Status),
            (Duration::from_secs(30), Duration::from_secs(62))
        );
        assert_eq!(
            command_reply_waits(&send()),
            if cfg!(feature = "pndr-send-candidate") {
                (Duration::from_secs(180), Duration::from_secs(362))
            } else {
                (Duration::from_secs(30), Duration::from_secs(62))
            }
        );
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::ReceivedSpendability {
                tx_id_hex: "aa".repeat(32),
            }),
            (Duration::from_secs(30), Duration::from_secs(62))
        );
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Stop),
            (Duration::from_secs(12), Duration::from_secs(13))
        );
        for command in [TypedRuntimeCommand::Sync, TypedRuntimeCommand::Pause] {
            assert_eq!(
                command_reply_waits(&command),
                (ACTOR_WAIT, Duration::from_millis(1800))
            );
        }
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Resume),
            (Duration::from_secs(5), Duration::from_secs(12))
        );
        #[cfg(feature = "pndr-send-candidate")]
        {
            use crate::pndr_api::{
                Command, ContactReview, PaymentLeg, Quote, QuoteLeg, ServiceAllowance,
                SupplyRequest,
            };
            for command in [
                TypedRuntimeCommand::RecoveredOperationReview {
                    command_id: "01".repeat(16),
                },
                TypedRuntimeCommand::RecoveredOperationContinue {
                    selection:
                        crate::native_session_operation_review::RecoveredOperationSelection {
                            command_id: "01".repeat(16),
                            evidence: [2; 32],
                            request_sha256: [3; 32],
                        },
                },
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query {
                        command_id: "01".repeat(16),
                    },
                },
            ] {
                command.validate().unwrap();
                assert_eq!(
                    command_reply_waits(&command),
                    (Duration::from_secs(180), Duration::from_secs(362))
                );
            }
            let payment = PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 1,
            };
            let review = ContactReview {
                accepting_owner_root_hex: "11".repeat(32),
                root_hex: "11".repeat(32),
                network_hex: "11".repeat(32),
                config_hex: "11".repeat(32),
                profile_hex: "11".repeat(32),
                genesis_hex: "11".repeat(32),
                destination_hex: "11".repeat(32),
                bundle_id_hex: "11".repeat(32),
                parent_hex: "11".repeat(32),
                policy_commitment_hex: "11".repeat(32),
                directory_hex: "11".repeat(32),
                arrangement_hex: "11".repeat(32),
                locator_hex: "11".repeat(32),
                delivery_key_digest_hex: "11".repeat(32),
                recovery_key_digest_hex: "11".repeat(32),
                history_id_hex: "11".repeat(32),
                bundle_generation: 1,
                delivery_generation: 1,
                recovery_generation: 1,
                issued_at: 1,
                valid_until: 100,
            };
            let contact_history = vec![cec_api::encode(&vec![
                0;
                cec_crypto::pndr_contacts::BUNDLE_BODY_LEN
                    + 64
            ])];
            for operation in [
                Command::PreviewContact {
                    root_hex: "11".repeat(32),
                    label: "contact".into(),
                    history_b64: contact_history.clone(),
                },
                Command::AcceptContact {
                    acceptance_id_hex: "22".repeat(32),
                    review,
                    label: "contact".into(),
                    history_b64: contact_history.clone(),
                },
                Command::VerifyContact {
                    root_hex: "11".repeat(32),
                    label: "contact".into(),
                    history_b64: contact_history.clone(),
                },
                Command::Contact {
                    root_hex: "11".repeat(32),
                },
                Command::Discover { limit: 1 },
                Command::FeeEvidence {
                    command_id: "01".repeat(16),
                },
                Command::Quote {
                    legs: vec![payment.clone()],
                    memo: String::new(),
                    request_id: None,
                    fee: 1,
                },
            ] {
                assert!(operation.valid());
                assert_eq!(
                    command_reply_waits(&TypedRuntimeCommand::ContactPayment { operation }),
                    (Duration::from_secs(30), Duration::from_secs(62))
                );
            }
            let quote = Quote {
                admission: None,
                quote_id: "22".repeat(32),
                legs: vec![QuoteLeg {
                    payment,
                    bundle_id_hex: "33".repeat(32),
                    policy_commitment_hex: "44".repeat(32),
                    bundle_generation: 1,
                }],
                reviewed_changes: None,
                sender_bundle_id_hex: "55".repeat(32),
                sender_policy_commitment_hex: "66".repeat(32),
                sender_bundle_generation: 1,
                network_hex: "77".repeat(32),
                config_hex: "88".repeat(32),
                profile_hex: "99".repeat(32),
                genesis_hex: "bb".repeat(32),
                fee: 1,
                memo: String::new(),
                request_id: None,
                valid_until: 100,
                service_allowance: ServiceAllowance::Covered,
            };
            let confirm = TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm {
                    command_id: "01".repeat(16),
                    quote: quote.clone(),
                },
            };
            confirm.validate().unwrap();
            assert_eq!(
                command_reply_waits(&confirm),
                (Duration::from_secs(30), Duration::from_secs(62))
            );
            let mut request_quote = quote.clone();
            request_quote.request_id = Some("99".repeat(32));
            for operation in [
                Command::Confirm {
                    command_id: "01".repeat(16),
                    quote: request_quote,
                },
                Command::Reserve {
                    command_id: "01".repeat(16),
                    quote,
                },
                Command::Supply {
                    command_id: "02".repeat(16),
                    request: SupplyRequest::Burn {
                        admission: crate::WalletAdmissionPolicy::NoExpiration,
                        asset_hex: "aa".repeat(32),
                        amount: 1,
                        fee: 1,
                    },
                },
                Command::Continue {
                    command_id: "03".repeat(16),
                },
                Command::CreateRequest {
                    command_id: "04".repeat(16),
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 1,
                    memo: String::new(),
                    valid_until: 100,
                },
            ] {
                assert!(operation.valid());
                assert_eq!(
                    command_reply_waits(&TypedRuntimeCommand::ContactPayment { operation }),
                    (ACTOR_WAIT, Duration::from_millis(1800))
                );
            }
        }
        #[cfg(feature = "pndr-send-candidate")]
        {
            use crate::swap_monitor::{Bounds, CompletionGrant, RecoveredAuthority};
            use crate::swap_owner::Command as Swap;
            let grant = CompletionGrant {
                c1_progress_digest: [1; 32],
                c1_grant_digest: [2; 32],
                request_digest: [3; 32],
                intent_digest: [4; 32],
                public_preimage_digest: [5; 32],
                authority: RecoveredAuthority {
                    wallet: [6; 32],
                    pair: [7; 32],
                    generation: 2,
                    session: [8; 32],
                },
                supplement: [9; 32],
                boot_id: "reply-wait-fixture".into(),
                started_monotonic_ns: 1,
                action_deadline_monotonic_ns: 2,
                bounds: Bounds {
                    start_unix: 1,
                    deadline_unix: 100,
                    max_height: 4095,
                    max_ticks: 64,
                    poll_seconds: 2,
                    max_backoff_seconds: 10,
                },
            };
            assert_eq!(
                command_reply_waits(&TypedRuntimeCommand::Swap {
                    operation: Swap::MonitorComplete {
                        trade_id_hex: "11".repeat(32),
                        grant: grant.clone()
                    }
                }),
                (Duration::from_secs(300), Duration::from_secs(602))
            );
            assert_eq!(
                command_reply_waits(&TypedRuntimeCommand::Swap {
                    operation: Swap::MonitorRecoveryCheck {
                        trade_id_hex: "11".repeat(32),
                        completion: grant,
                        prior_completion_digest: [10; 32]
                    }
                }),
                (Duration::from_secs(420), Duration::from_secs(842))
            );
            for operation in [
                Swap::MonitorPublicKnowledge {
                    trade_id_hex: "11".repeat(32),
                },
                Swap::MonitorStatus {
                    trade_id_hex: "11".repeat(32),
                },
                Swap::MonitorTick {
                    trade_id_hex: "11".repeat(32),
                },
                Swap::ProtectiveClaim {
                    admission: None,
                    command_id: "22".repeat(16),
                    trade_id_hex: "11".repeat(32),
                    fee: 1,
                },
                Swap::Continue {
                    command_id: "22".repeat(16),
                },
            ] {
                assert_eq!(
                    command_reply_waits(&TypedRuntimeCommand::Swap { operation }),
                    (Duration::from_secs(180), Duration::from_secs(362))
                );
            }
        }
        assert_eq!(FRAME_WAIT, Duration::from_millis(800));
        assert_eq!(ACTOR_WAIT, Duration::from_millis(800));
        assert_eq!(RESPONSE_WAIT, Duration::from_millis(200));
        assert_eq!(NORMAL_CAPACITY, 256);
        assert_eq!(CONTROL_CAPACITY, 8);
        assert_eq!(EMERGENCY_CAPACITY, 8);
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn delayed_activity_reply_preserves_incoming_data_and_default_waits() {
        use crate::pndr_api::{self as api, Command, Response};
        let operation = Command::Activity {
            after: None,
            limit: 32,
        };
        let command = TypedRuntimeCommand::ContactPayment {
            operation: operation.clone(),
        };
        assert_eq!(
            command_reply_waits(&command),
            (Duration::from_secs(30), Duration::from_secs(62))
        );
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Sync),
            (Duration::from_millis(800), Duration::from_millis(1800))
        );
        assert_eq!(FRAME_WAIT, Duration::from_millis(800));
        assert_eq!(RESPONSE_WAIT, Duration::from_millis(200));
        // Valid transport DTO only; no note, inclusion, protection or monetary
        // authority is manufactured by this framed-IPC regression.
        let payload = Response::Activity {
            items: vec![api::ActivityItem {
                activity_id: format!("incoming:{}", "11".repeat(32)),
                direction: api::ActivityDirection::Incoming,
                command_id: None,
                original_request_sha256_hex: None,
                sender_identity: api::SenderIdentity::Unverified,
                transaction_id_hex: Some("22".repeat(32)),
                legs: vec![api::PaymentLeg {
                    root_hex: "33".repeat(32),
                    asset_hex: hex::encode(cec_nam::note::NATIVE),
                    amount: 17,
                }],
                supply: None,
                contribution: None,
                reserve_only: false,
                fee: None,
                request_id: None,
                financial: api::FinancialState::Available,
                delivery: api::DeliveryState::Retrieved,
                protection: api::ProtectionState::NotEstablished,
                initial_protection: api::InitialProtection::NotEstablished,
                display: api::DisplayState::Available,
                freshness: api::Freshness::Current,
                verified_height: 45,
            }],
            next_after: None,
        };
        assert!(payload.valid() && payload.valid_for(&operation));
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        let _server = UnixServer::bind(&directory.socket(), channels).unwrap();
        thread::scope(|scope| {
            let expected = operation.clone();
            let reply = payload.clone();
            let actor = scope.spawn(move || {
                let message = normal.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(matches!(&message.command, TypedRuntimeCommand::ContactPayment {operation} if operation==&expected));
                // Exceeds both former 800ms actor and 1800ms client waits.
                thread::sleep(Duration::from_millis(2200));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.contact_payment = Some(reply);
                assert!(message.reply.try_send(response).is_ok());
            });
            let response = call(&directory.socket(), command).unwrap();
            assert!(response.status == ResponseStatus::Observed && response.error_code.is_none());
            assert!(response.command_id.is_none());
            assert!(response.contact_payment == Some(payload));
            actor.join().unwrap();
        });
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn repeat_recipient_ipc_requires_exact_leg_and_owner_selection() {
        use crate::pndr_api::{Command, PaymentLeg, RepeatRecipient, RepeatReceiving, Response};

        let leg = PaymentLeg {
            root_hex: "11".repeat(32),
            asset_hex: "22".repeat(32),
            amount: 7,
        };
        let command = TypedRuntimeCommand::ContactPayment {
            operation: Command::RepeatRecipient { leg: leg.clone() },
        };
        let request = serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command: command.clone(),
        })
        .unwrap();
        assert!(decode_request(&request).is_ok());
        assert!(command.command_id().is_none());

        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        let mut recipient = RepeatRecipient {
            leg,
            private_selection: [3; 32],
            receiving: RepeatReceiving::NeedsCurrentRecipient,
        };
        response.contact_payment = Some(Response::RepeatRecipient {
            recipient: recipient.clone(),
        });
        assert!(response.valid_for(&command));
        response.status = ResponseStatus::Accepted;
        assert!(!response.valid_for(&command));

        response.status = ResponseStatus::Observed;
        recipient.leg.amount += 1;
        response.contact_payment = Some(Response::RepeatRecipient {
            recipient: recipient.clone(),
        });
        assert!(!response.valid_for(&command));

        recipient.leg.amount -= 1;
        recipient.private_selection = [0; 32];
        response.contact_payment = Some(Response::RepeatRecipient { recipient });
        assert!(!response.valid_for(&command));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn passive_activity_ipc_checks_cursor_and_response_union() {
        use crate::pndr_api::{self as api, Command, Response};

        let after = format!("outgoing:{}", "11".repeat(16));
        let command = TypedRuntimeCommand::ContactPayment {
            operation: Command::PassiveActivity {
                after: Some(after.clone()),
                limit: 2,
            },
        };
        let raw = serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command: command.clone(),
        })
        .unwrap();
        assert!(decode_request(&raw).is_ok());

        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        let mut page = api::PassiveActivityPage {
            context: api::PassiveOriginalContext {
                wallet_id: [5; 32],
                selection: cec_abci::joint_head::Context {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                },
                nam_context_hex: "55".repeat(32),
                proof_hex: "03".repeat(32),
                policy_hex: "66".repeat(32),
            },
            observation: api::FeeCut {
                height: 1,
                state_hash_hex: "77".repeat(32),
                block_hash_hex: Some("88".repeat(32)),
            },
            private_selection: [9; 32],
            items: vec![api::PassiveActivityItem::Outgoing {
                command_id: "22".repeat(16),
                request_hash: Some([6; 32]),
                kind: api::PassiveActivityKind::Payment,
            }],
            next_after: Some(format!("outgoing:{}", "22".repeat(16))),
        };
        response.contact_payment = Some(Response::PassiveActivity { page: page.clone() });
        assert!(response.valid_for(&command));
        assert!(!response.valid_for(&TypedRuntimeCommand::ContactPayment {
            operation: Command::Activity { after: None, limit: 2 },
        }));

        page.next_after = Some(after);
        response.contact_payment = Some(Response::PassiveActivity { page: page.clone() });
        assert!(!response.valid_for(&command));

        // A short page of skipped imported change can still advance.
        page.items.clear();
        page.next_after = Some(format!("incoming:{}", "33".repeat(32)));
        response.contact_payment = Some(Response::PassiveActivity { page });
        assert!(response.valid_for(&command));

        response.status = ResponseStatus::Accepted;
        assert!(!response.valid_for(&command));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn passive_original_ipc_requires_exact_request_and_keeps_its_independent_public_cut() {
        use crate::pndr_api::{self as api, Command, Response};

        let command_id = "11".repeat(16);
        let hash = "22".repeat(32);
        let command = TypedRuntimeCommand::ContactPayment {
            operation: Command::ObserveOriginal {
                command_id: command_id.clone(),
                original_request_sha256_hex: hash.clone(),
            },
        };
        let original = RuntimeRequest {
            schema: SCHEMA.into(),
            command: command.clone(),
        };
        let value = serde_json::to_value(&original).unwrap();
        assert!(decode_request(&serde_json::to_vec(&value).unwrap()).is_ok());
        for invalid_hash in [serde_json::Value::Null, serde_json::json!("22")] {
            let mut invalid = value.clone();
            invalid["command"]["operation"]["original_request_sha256_hex"] = invalid_hash;
            assert!(decode_request(&serde_json::to_vec(&invalid).unwrap()).is_err());
        }

        let cut = |height, byte: &str| api::FeeCut {
            height,
            state_hash_hex: byte.repeat(32),
            block_hash_hex: Some("99".repeat(32)),
        };
        let observation = api::PassiveOriginalObservation {
            activity: api::ActivityItem {
                activity_id: format!("outgoing:{command_id}"),
                direction: api::ActivityDirection::Outgoing,
                command_id: Some(command_id.clone()),
                original_request_sha256_hex: Some(hash),
                sender_identity: api::SenderIdentity::Unverified,
                transaction_id_hex: Some("33".repeat(32)),
                legs: vec![api::PaymentLeg {
                    root_hex: "44".repeat(32),
                    asset_hex: "00".repeat(32),
                    amount: 10,
                }],
                supply: None,
                contribution: None,
                reserve_only: false,
                fee: Some(1),
                request_id: None,
                financial: api::FinancialState::VerifiedFinal,
                delivery: api::DeliveryState::NotDispatched,
                protection: api::ProtectionState::NotEstablished,
                initial_protection: api::InitialProtection::NotEstablished,
                display: api::DisplayState::CheckingPayment,
                freshness: api::Freshness::Cached,
                verified_height: 6,
            },
            context: api::PassiveOriginalContext {
                wallet_id: [0x55; 32],
                selection: cec_abci::joint_head::Context {
                    network: [1; 32],
                    config: [2; 32],
                    profile: [3; 32],
                    genesis: [4; 32],
                },
                nam_context_hex: "55".repeat(32),
                proof_hex: "03".repeat(32),
                policy_hex: "66".repeat(32),
            },
            observation: cut(6, "66"),
            private_selection: None,
            inclusion: Some(cut(5, "55")),
            authenticated_settlement_time: Some(cec_core::block_context::ConsensusTime {
                seconds: 5,
                nanos: 200,
            }),
            fees: None,
            proof_dispatched: true,
            submitted: false,
            observed_at: 7,
        };
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(command_id.clone());
        response.contact_payment = Some(Response::PassiveOriginal {
            observation: Box::new(observation),
        });
        assert!(response.valid_for(&command));
        assert!(!response.valid_for(&TypedRuntimeCommand::ContactPayment {
            operation: Command::Query { command_id },
        }));
        let valid_response = serde_json::to_value(&response).unwrap();
        for (field, value) in [
            (
                "/contact_payment/observation/activity/original_request_sha256_hex",
                serde_json::json!("77".repeat(32)),
            ),
            (
                "/contact_payment/observation/inclusion",
                serde_json::Value::Null,
            ),
            (
                "/contact_payment/observation/inclusion/height",
                serde_json::json!(8),
            ),
            (
                "/contact_payment/observation/authenticated_settlement_time/nanos",
                serde_json::json!(1_000_000_000),
            ),
            ("/status", serde_json::json!("accepted")),
        ] {
            let mut modified = valid_response.clone();
            *modified.pointer_mut(field).unwrap() = value;
            let wrong = serde_json::from_value::<RuntimeResponse>(modified).unwrap();
            assert!(
                !wrong.valid_for(&command),
                "accepted replacement at {field}"
            );
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn delayed_original_queries_and_fee_evidence_keep_exact_binding_and_unknown_semantics() {
        use crate::pndr_api::{self as api, Command, Response};
        let original = "01".repeat(16);
        let foreign = "02".repeat(16);
        for (evidence, command_status) in [(false, false), (true, false), (false, true)] {
            let directory = TestDirectory::new();
            let (channels, normal, _control, _emergency) = channels();
            let _server = UnixServer::bind(&directory.socket(), channels).unwrap();
            let operation = if evidence {
                Command::FeeEvidence {
                    command_id: original.clone(),
                }
            } else {
                Command::Query {
                    command_id: original.clone(),
                }
            };
            let payload = if evidence {
                Response::FeeEvidence {
                    command_id: original.clone(),
                    evidence: api::FeeReleaseEvidence {
                        transaction_id_hex: "11".repeat(32),
                        // Transport DTO DATA only; this test grants no Reserve
                        // certificate, monetary or release authority.
                        reserve_b64: Some(cec_api::encode(b"transport-only DATA")),
                        group_b64: None,
                    },
                }
            } else {
                Response::Operation {
                    operation: api::ActivityItem {
                        activity_id: format!("outgoing:{original}"),
                        direction: api::ActivityDirection::Outgoing,
                        command_id: Some(original.clone()),
                        original_request_sha256_hex: None,
                        sender_identity: api::SenderIdentity::Unverified,
                        transaction_id_hex: Some("11".repeat(32)),
                        legs: vec![api::PaymentLeg {
                            root_hex: "22".repeat(32),
                            asset_hex: "00".repeat(32),
                            amount: 10,
                        }],
                        supply: None,
                        contribution: None,
                        reserve_only: true,
                        fee: Some(1),
                        request_id: None,
                        financial: api::FinancialState::OutcomeUncertain,
                        delivery: api::DeliveryState::Protected,
                        protection: api::ProtectionState::Protected,
                        initial_protection: api::InitialProtection::Established,
                        display: api::DisplayState::CheckingPayment,
                        freshness: api::Freshness::Current,
                        verified_height: 1,
                    },
                }
            };
            assert!(payload.valid_for(&operation));
            let mut wrong = payload.clone();
            match &mut wrong {
                Response::Operation { operation } => {
                    operation.activity_id = format!("outgoing:{foreign}");
                    operation.command_id = Some(foreign.clone());
                }
                Response::FeeEvidence { command_id, .. } => *command_id = foreign.clone(),
                _ => unreachable!(),
            }
            assert!(wrong.valid());
            let actor = thread::scope(|scope| {
                let expected_operation = operation.clone();
                let expected_id = original.clone();
                let actor = scope.spawn(move || {
                    for (index, payload) in [Some(payload), Some(wrong), None].into_iter().enumerate() {
                        let message = normal.recv_timeout(Duration::from_secs(3)).unwrap();
                        if command_status {
                            assert!(matches!(&message.command, TypedRuntimeCommand::CommandStatus { command_id } if command_id == &expected_id));
                        } else {
                            assert!(matches!(&message.command, TypedRuntimeCommand::ContactPayment { operation: selected } if selected == &expected_operation));
                        }
                        if index == 0 {
                            // Exceeds both former 800ms server and 1800ms client
                            // waits on the actual framed Unix IPC path.
                            thread::sleep(Duration::from_millis(2200));
                        }
                        if let Some(payload) = payload {
                            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                            response.command_id = Some(expected_id.clone());
                            response.contact_payment = Some(payload);
                            assert!(message.reply.try_send(response).is_ok());
                        }
                        // Dropping the final reply preserves Unknown for this
                        // same original ID; it never creates another command.
                    }
                });
                let command = || {
                    if command_status {
                        TypedRuntimeCommand::CommandStatus {
                            command_id: original.clone(),
                        }
                    } else {
                        TypedRuntimeCommand::ContactPayment {
                            operation: operation.clone(),
                        }
                    }
                };
                let response = call(&directory.socket(), command()).unwrap();
                assert!(matches!(response.status, ResponseStatus::Observed));
                assert_eq!(response.command_id.as_deref(), Some(original.as_str()));
                assert!(response.contact_payment.unwrap().valid_for(&operation));
                for _ in 0..2 {
                    let response = call(&directory.socket(), command()).unwrap();
                    assert!(matches!(response.status, ResponseStatus::Unknown));
                    assert!(matches!(
                        response.error_code,
                        Some(ResponseCode::QueryCommand)
                    ));
                    assert_eq!(response.command_id.as_deref(), Some(original.as_str()));
                    assert!(response.contact_payment.is_none());
                }
                actor.join()
            });
            actor.unwrap();
        }
    }
    #[cfg(feature = "pndr-send-candidate")]
    fn reply1_abort(trade: &str) -> TypedRuntimeCommand {
        TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::External {
                trade_id_hex: trade.into(),
                operation: crate::swap_owner::ExternalCommand::Abort,
            },
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reply1_production_policy_exact_scope_and_nonrenewing_parent() {
        use crate::swap_owner::{Command, ExternalCommand};
        let trade = "11".repeat(32);
        let parent = Instant::now() + Duration::from_secs(420);
        let selected = Some((trade.clone(), parent));
        assert_eq!(
            command_reply_waits(&reply1_abort(&trade)),
            (Duration::from_secs(180), Duration::from_secs(362))
        );
        assert_eq!(
            selected_abort_reply_deadline(&reply1_abort(&trade), &selected),
            Some(parent)
        );
        assert_eq!(
            selected_abort_reply_deadline(&reply1_abort(&trade), &selected),
            Some(parent)
        );
        for command in [
            reply1_abort(&"22".repeat(32)),
            TypedRuntimeCommand::Stop,
            TypedRuntimeCommand::Swap {
                operation: Command::External {
                    trade_id_hex: trade.clone(),
                    operation: ExternalCommand::Status,
                },
            },
            TypedRuntimeCommand::Swap {
                operation: Command::MonitorTick {
                    trade_id_hex: trade.clone(),
                },
            },
        ] {
            assert!(selected_abort_reply_deadline(&command, &selected).is_none());
        }
        assert!(selected_abort_reply_deadline(&reply1_abort(&trade), &None).is_none());
        assert!(
            call_until(
                Path::new("/never-connect"),
                TypedRuntimeCommand::Stop,
                parent
            )
            .is_err()
        );
        let expired = Instant::now() - Duration::from_secs(1);
        assert_eq!(
            selected_abort_reply_deadline(&reply1_abort(&trade), &Some((trade.clone(), expired))),
            Some(expired)
        );
        assert!(
            call_until(Path::new("/never-connect"), reply1_abort(&trade), expired)
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Stop),
            (Duration::from_secs(12), Duration::from_secs(13))
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reply1_selected_parent_delivers_same_reply_and_wrong_trade_cannot_extend() {
        for matched in [true, false] {
            let directory = TestDirectory::new();
            let (channels, normal, _control, _emergency) = channels();
            let parent = Instant::now() + Duration::from_secs(2);
            let server = UnixServer::bind_inner(
                &directory.socket(),
                channels,
                None,
                Some(("11".repeat(32), parent)),
                Some(Duration::from_millis(40)),
            )
            .unwrap();
            let actor = thread::spawn(move || {
                let message = normal.recv_timeout(Duration::from_secs(2)).unwrap();
                thread::sleep(Duration::from_millis(100));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.swap = Some(serde_json::json!({"fixture": "same_exact_reply"}));
                let delivery = message.reply.try_send(response);
                if matched {
                    assert!(delivery.is_ok());
                } else {
                    assert!(matches!(delivery, Err(TrySendError::Disconnected(_))));
                }
                assert!(normal.try_recv().is_err());
            });
            let trade = if matched {
                "11".repeat(32)
            } else {
                "22".repeat(32)
            };
            let response = call_until(&directory.socket(), reply1_abort(&trade), parent).unwrap();
            assert!(
                response.status
                    == if matched {
                        ResponseStatus::Observed
                    } else {
                        ResponseStatus::Unknown
                    }
            );
            if matched {
                assert_eq!(response.swap.unwrap()["fixture"], "same_exact_reply");
            }
            actor.join().unwrap();
            drop(server);
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reply1_parent_expiry_channel_close_and_invalid_response_preserve_uncertainty() {
        // An expired independently selected server parent blocks admission even
        // if the local caller offers a longer outer receive budget.
        let directory = TestDirectory::new();
        let (expired_channels, normal, _control, _emergency) = channels();
        let server = UnixServer::bind_with_abort_reply_parent(
            &directory.socket(),
            expired_channels,
            Some(("11".repeat(32), Instant::now() - Duration::from_secs(1))),
        )
        .unwrap();
        let response = call_until(
            &directory.socket(),
            reply1_abort(&"11".repeat(32)),
            Instant::now() + Duration::from_secs(1),
        )
        .unwrap();
        assert!(response.status == ResponseStatus::Unknown);
        assert!(normal.try_recv().is_err());
        drop(server);
        for invalid in [false, true] {
            let directory = TestDirectory::new();
            let (channels, normal, _control, _emergency) = channels();
            let parent = Instant::now() + Duration::from_secs(1);
            let server = UnixServer::bind_with_abort_reply_parent(
                &directory.socket(),
                channels,
                Some(("11".repeat(32), parent)),
            )
            .unwrap();
            let actor = thread::spawn(move || {
                let message = normal.recv_timeout(Duration::from_secs(2)).unwrap();
                if invalid {
                    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                    response.schema = "wrong-schema".into();
                    message
                        .reply
                        .try_send(response)
                        .unwrap_or_else(|_| panic!("fixture delivery"));
                } // Dropped sender exercises disconnected, distinct from timeout.
                assert!(normal.try_recv().is_err());
            });
            let response =
                call_until(&directory.socket(), reply1_abort(&"11".repeat(32)), parent).unwrap();
            assert!(response.status == ResponseStatus::Unknown);
            actor.join().unwrap();
            drop(server);
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reply1_oversize_and_lost_client_never_create_second_execution() {
        for lost in [false, true] {
            let directory = TestDirectory::new();
            let (channels, normal, _control, _emergency) = channels();
            let parent = Instant::now() + Duration::from_secs(2);
            let server = UnixServer::bind_with_abort_reply_parent(
                &directory.socket(),
                channels,
                Some(("11".repeat(32), parent)),
            )
            .unwrap();
            let (release, held) = mpsc::sync_channel(1);
            let actor = thread::spawn(move || {
                let message = normal.recv_timeout(Duration::from_secs(2)).unwrap();
                if lost {
                    held.recv_timeout(Duration::from_secs(2)).unwrap();
                }
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.swap = Some(
                    serde_json::json!({"bounded_fixture": "x".repeat(if lost { 1 } else { MAX_RESPONSE })}),
                );
                // A lost client may disappear at either delivery boundary.
                let _ = message.reply.try_send(response);
                assert!(normal.try_recv().is_err());
            });
            if lost {
                let mut stream = UnixStream::connect(directory.socket()).unwrap();
                stream
                    .write_all(&encoded(reply1_abort(&"11".repeat(32))))
                    .unwrap();
                stream.shutdown(std::net::Shutdown::Write).unwrap();
                drop(stream);
                release.send(()).unwrap();
            } else {
                let response =
                    call_until(&directory.socket(), reply1_abort(&"11".repeat(32)), parent)
                        .unwrap();
                assert!(response.status == ResponseStatus::Refused);
                assert!(response.error_code == Some(ResponseCode::ResponseBound));
                assert!(response.swap.is_none());
            }
            actor.join().unwrap();
            drop(server);
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn reply1_baseline_actor_timeout_loses_exact_later_abort_reply() {
        use crate::swap_owner::{Command, ExternalCommand};
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        // 180 seconds compressed to 40ms; the very same production receive,
        // Unknown construction, framing and socket code remain in use.
        let server =
            UnixServer::bind_reply_test(&directory.socket(), channels, Duration::from_millis(40))
                .unwrap();
        let (release, held) = mpsc::sync_channel(1);
        let (finished, completion) = mpsc::sync_channel(1);
        let actor = thread::spawn(move || {
            let message = normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                message.command,
                TypedRuntimeCommand::Swap {
                    operation: Command::External {
                        operation: ExternalCommand::Abort,
                        ..
                    }
                }
            ));
            held.recv_timeout(Duration::from_secs(2)).unwrap();
            // Same invocation completes only after the caller saw Unknown.
            let delivery = message
                .reply
                .try_send(RuntimeResponse::new(ResponseStatus::Observed));
            assert!(matches!(delivery, Err(TrySendError::Disconnected(_))));
            assert!(normal.try_recv().is_err());
            finished.send(()).unwrap();
        });
        let started = Instant::now();
        let response = call(
            &directory.socket(),
            TypedRuntimeCommand::Swap {
                operation: Command::External {
                    trade_id_hex: "11".repeat(32),
                    operation: ExternalCommand::Abort,
                },
            },
        )
        .unwrap();
        assert!(response.status == ResponseStatus::Unknown);
        release.send(()).unwrap();
        completion.recv_timeout(Duration::from_secs(2)).unwrap();
        actor.join().unwrap();
        assert!(started.elapsed() < Duration::from_secs(2));
        eprintln!(
            "S08_REPLY1_COMPONENT mechanism=actor_receive_timeout simulated_old_wait_seconds=180 compressed_wait_ms=40 elapsed_ms={} admissions=1 backend_executions=1 financial_backend=absent",
            started.elapsed().as_millis()
        );
        drop(server);
    }

    fn raw_call(path: &Path, bytes: &[u8]) -> RuntimeResponse {
        let mut stream = UnixStream::connect(path).expect("fixture connect");
        assert!(stream.write_all(bytes).is_ok());
        assert!(stream.shutdown(std::net::Shutdown::Write).is_ok());
        let raw =
            read_frame_with_wait(&mut stream, MAX_RESPONSE, true, Duration::from_millis(1800))
                .expect("fixture response");
        serde_json::from_slice(&raw).expect("fixed response schema")
    }
    fn encoded(command: TypedRuntimeCommand) -> Vec<u8> {
        let raw = serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command,
        })
        .expect("fixture encode");
        let mut frame = (raw.len() as u32).to_be_bytes().to_vec();
        frame.extend(raw);
        frame
    }

    #[test]
    fn actual_unix_status_and_emergency_stop_use_reserved_lane() {
        let directory = TestDirectory::new();
        let (channels, _normal, control, emergency) = channels();
        let server = UnixServer::bind(&directory.socket(), channels).expect("transport bind");
        let actor = thread::spawn(move || {
            let status = control
                .recv_timeout(Duration::from_secs(2))
                .expect("control delivery");
            assert!(matches!(status.command, TypedRuntimeCommand::Status));
            assert!(
                status
                    .reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                    .is_ok()
            );
            let stop = emergency
                .recv_timeout(Duration::from_secs(2))
                .expect("emergency delivery");
            assert!(matches!(stop.command, TypedRuntimeCommand::Stop));
            assert!(
                stop.reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Stopped))
                    .is_ok()
            );
        });
        assert!(matches!(
            call(&directory.socket(), TypedRuntimeCommand::Status)
                .expect("status call")
                .status,
            ResponseStatus::Observed
        ));
        assert!(matches!(
            call(&directory.socket(), TypedRuntimeCommand::Stop)
                .expect("stop call")
                .status,
            ResponseStatus::Stopped
        ));
        assert!(actor.join().is_ok());
        drop(server);
        assert!(!directory.socket().exists());
        assert!(!control_path(&directory.socket()).exists());
    }

    #[test]
    fn long_logical_owner_socket_keeps_normal_and_control_lanes() {
        let directory = TestDirectory::new();
        let parent = directory
            .path
            .join(format!("long-parent-{}", "x".repeat(100)));
        fs::DirBuilder::new().mode(0o700).create(&parent).unwrap();
        let endpoint = parent.join("runtime.sock");
        assert!(endpoint.as_os_str().as_bytes().len() > 108);
        let (channels, normal, control, emergency) = channels();
        let server = UnixServer::bind(&endpoint, channels).unwrap();
        let actor = thread::spawn(move || {
            let message = normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                message.command,
                TypedRuntimeCommand::CommandStatus { .. }
            ));
            message
                .reply
                .send(RuntimeResponse::unknown(Some(
                    "0123456789abcdef0123456789abcdef".into(),
                )))
                .unwrap();
            let message = control.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(message.command, TypedRuntimeCommand::Status));
            message
                .reply
                .send(RuntimeResponse::new(ResponseStatus::Observed))
                .unwrap();
            let message = emergency.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(message.command, TypedRuntimeCommand::Stop));
            message
                .reply
                .send(RuntimeResponse::new(ResponseStatus::Stopped))
                .unwrap();
        });
        assert!(matches!(
            call(&endpoint, send()).unwrap().status,
            ResponseStatus::Unknown
        ));
        assert!(matches!(
            call(&endpoint, TypedRuntimeCommand::Status).unwrap().status,
            ResponseStatus::Observed
        ));
        assert!(matches!(
            call(&endpoint, TypedRuntimeCommand::Stop).unwrap().status,
            ResponseStatus::Stopped
        ));
        actor.join().unwrap();
        drop(server);
        assert!(!endpoint.exists());
        assert!(!control_path(&endpoint).exists());
    }

    #[test]
    fn actual_peer_credentials_are_checked() {
        let (left, right) = UnixStream::pair().expect("actual Unix credentials");
        assert!(authenticate(&left).is_ok());
        assert!(authenticate(&right).is_ok());
        assert!(matches!(
            authenticate_owner(&right, uid().wrapping_add(1)),
            Err(IpcError::Peer)
        ));
        // A non-socket descriptor cannot supply SO_PEERCRED; the transport never
        // accepts an asserted JSON uid as a substitute for kernel credentials.
        let secret =
            br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"status"},"uid":0}"#;
        assert!(decode_request(secret).is_err());
    }

    #[test]
    fn permission_symlink_and_second_bind_fail_without_removal() {
        let directory = TestDirectory::new();
        let (channels, _normal, _control, _emergency) = channels();
        assert!(fs::set_permissions(&directory.path, Permissions::from_mode(0o755)).is_ok());
        assert!(matches!(
            UnixServer::bind(&directory.socket(), channels.clone()),
            Err(IpcError::Permissions)
        ));
        assert!(fs::set_permissions(&directory.path, Permissions::from_mode(0o700)).is_ok());
        let alias = directory.path.join("alias");
        assert!(std::os::unix::fs::symlink(&directory.path, &alias).is_ok());
        assert!(matches!(
            UnixServer::bind(&alias.join("socket"), channels.clone()),
            Err(IpcError::InvalidPath)
        ));
        let endpoint = directory.socket();
        assert!(std::os::unix::fs::symlink("retained-target", &endpoint).is_ok());
        assert!(matches!(
            UnixServer::bind(&endpoint, channels.clone()),
            Err(IpcError::AlreadyBound)
        ));
        assert!(
            fs::symlink_metadata(&endpoint)
                .expect("retained symlink")
                .file_type()
                .is_symlink()
        );
        assert!(fs::remove_file(&endpoint).is_ok());
        let server = UnixServer::bind(&endpoint, channels.clone()).expect("first bind");
        let inode = fs::symlink_metadata(&endpoint).expect("bound socket").ino();
        assert!(matches!(
            UnixServer::bind(&endpoint, channels),
            Err(IpcError::AlreadyBound)
        ));
        assert_eq!(
            fs::symlink_metadata(&endpoint)
                .expect("retained socket")
                .ino(),
            inode
        );
        assert!(fs::set_permissions(&endpoint, Permissions::from_mode(0o644)).is_ok());
        assert!(matches!(
            call(&endpoint, send()),
            Err(IpcError::Permissions)
        ));
        drop(server);
    }

    #[test]
    fn cleanup_preserves_replacement_inode() {
        let directory = TestDirectory::new();
        let (channels, _normal, _control, _emergency) = channels();
        let server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        assert!(fs::remove_file(directory.socket()).is_ok());
        let replacement = UnixListener::bind(directory.socket()).expect("replacement fixture");
        let inode = fs::symlink_metadata(directory.socket())
            .expect("replacement metadata")
            .ino();
        drop(server);
        assert_eq!(
            fs::symlink_metadata(directory.socket())
                .expect("replacement retained")
                .ino(),
            inode
        );
        drop(replacement);
    }

    #[test]
    fn frames_are_bounded_single_and_secret_safe() {
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        let mut doubled = encoded(send());
        doubled.extend(encoded(send()));
        let malformed = vec![
            (MAX_FRAME as u32 + 1).to_be_bytes().to_vec(),
            vec![0, 0, 0],
            [10u32.to_be_bytes().to_vec(), b"private!".to_vec()].concat(),
            doubled,
        ];
        for frame in malformed {
            let response = raw_call(&directory.socket(), &frame);
            assert!(matches!(
                response.error_code,
                Some(ResponseCode::InvalidFrame)
            ));
            assert!(response.command_id.is_none());
            assert!(response.payload.is_none());
        }
        assert!(normal.try_recv().is_err());
        let error = decode_request(b"secret-address-and-parser-details")
            .err()
            .expect("invalid request");
        assert_eq!(error.to_string(), "RUNTIME_IPC_INVALID_FRAME");
        assert_eq!(format!("{error:?}"), "RUNTIME_IPC_INVALID_FRAME");
    }

    #[test]
    fn full_actor_queue_is_deferred_and_controls_still_work() {
        let directory = TestDirectory::new();
        let (channels, _normal, control, _emergency) = channels();
        for _ in 0..NORMAL_CAPACITY {
            let (reply, _response) = mpsc::sync_channel(1);
            assert!(
                channels
                    .normal
                    .try_send(ActorMessage {
                        authorization: None,
                        command: send(),
                        reply
                    })
                    .is_ok()
            );
        }
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        let response = call(&directory.socket(), send()).expect("bounded normal call");
        assert!(matches!(response.status, ResponseStatus::Deferred));
        let actor = thread::spawn(move || {
            let status = control
                .recv_timeout(Duration::from_secs(2))
                .expect("reserved status");
            assert!(
                status
                    .reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                    .is_ok()
            );
        });
        assert!(matches!(
            call(&directory.socket(), TypedRuntimeCommand::Status)
                .expect("responsive status")
                .status,
            ResponseStatus::Observed
        ));
        assert!(actor.join().is_ok());
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    #[test]
    fn batch_original_refusal_is_retained_from_actual_preforward_ipc() {
        use crate::{
            interactive_authority::InteractiveAuthority,
            native_network::{BatchOriginalState, classify_batch_child},
            native_session_operation_review::observed_confirm_operation,
            pndr_api::{Command, PaymentLeg, Quote, QuoteLeg, ServiceAllowance},
            pndr_contact_runtime::digest_quote,
            runtime_client::{ClientError, RuntimeClient},
        };
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        drop(normal);
        let gate = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = gate
            .open_session_if(&gate.authentication_stamp().unwrap())
            .unwrap();
        let _server =
            UnixServer::bind_authorized(&directory.socket(), channels, Some(gate.clone())).unwrap();
        let key = crate::protected_records::SelectedRecordKey::from_persisted(
            [71; 32],
            [72; 32],
            [73; 32],
            [74; 32],
            &directory.path,
        )
        .unwrap();
        let state = directory.path.join("client");
        fs::DirBuilder::new().mode(0o700).create(&state).unwrap();
        let open = || {
            RuntimeClient::open_protected_managed(
                &directory.socket(),
                &state,
                key.clone(),
                gate.clone(),
                session.clone(),
            )
            .unwrap()
        };
        let id = hex::encode([10; 16]);
        let mut quote = Quote {
            admission: None,
            quote_id: String::new(),
            legs: vec![
                QuoteLeg {
                    payment: PaymentLeg {
                        root_hex: hex::encode([3; 32]),
                        asset_hex: hex::encode([0; 32]),
                        amount: 4,
                    },
                    bundle_id_hex: hex::encode([11; 32]),
                    policy_commitment_hex: hex::encode([12; 32]),
                    bundle_generation: 1,
                },
                QuoteLeg {
                    payment: PaymentLeg {
                        root_hex: hex::encode([4; 32]),
                        asset_hex: hex::encode([1; 32]),
                        amount: 6,
                    },
                    bundle_id_hex: hex::encode([21; 32]),
                    policy_commitment_hex: hex::encode([22; 32]),
                    bundle_generation: 1,
                },
            ],
            reviewed_changes: None,
            sender_bundle_id_hex: hex::encode([31; 32]),
            sender_policy_commitment_hex: hex::encode([32; 32]),
            sender_bundle_generation: 1,
            network_hex: hex::encode([41; 32]),
            config_hex: hex::encode([42; 32]),
            profile_hex: hex::encode([43; 32]),
            genesis_hex: hex::encode([44; 32]),
            fee: 1,
            memo: "shared message".into(),
            request_id: None,
            valid_until: 200,
            service_allowance: ServiceAllowance::Covered,
        };
        quote.quote_id = digest_quote(&quote).unwrap();
        let client = open();
        let original = client
            .retain_contact_confirmation(id.clone(), quote.clone())
            .unwrap();
        let preview = gate.preview_runtime(&session, original.command()).unwrap();
        let approval = gate.approve_ordinary(&session, &preview).unwrap();
        let response = client
            .deliver_once_authorized(&original, &approval)
            .unwrap();
        assert!(response.status == ResponseStatus::Refused);
        assert!(response.error_code == Some(ResponseCode::ActorUnavailable));
        assert_eq!(response.command_id.as_deref(), Some(id.as_str()));
        let expected_hash = original.request_sha256_hex().to_owned();
        drop(client);

        let client = open();
        let exact = client.load(&id).unwrap();
        assert_eq!(exact.request_sha256_hex(), expected_hash);
        let TypedRuntimeCommand::ContactPayment { operation } = exact.command() else {
            panic!("original Confirm required");
        };
        assert!(matches!(
            operation, Command::Confirm { command_id, quote: actual }
                if command_id == &id && actual == &quote
        ));
        let receipt = client.recorded_response(&exact).unwrap().unwrap();
        assert!(receipt.status == ResponseStatus::Refused);
        assert!(receipt.error_code == Some(ResponseCode::ActorUnavailable));
        let observation = client.query_original(&exact).unwrap();
        let observed = observed_confirm_operation(operation, &observation).unwrap();
        assert!(observed.is_none());
        assert_eq!(
            classify_batch_child(observed, Some(&receipt)),
            BatchOriginalState::Refused
        );
        assert_eq!(
            classify_batch_child(observed, None),
            BatchOriginalState::Unknown
        );
        let repeat = gate
            .approve_ordinary(
                &session,
                &gate.preview_runtime(&session, exact.command()).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            client.deliver_once_authorized(&exact, &repeat),
            Err(ClientError::AlreadyAttempted)
        ));
    }

    #[test]
    fn occupied_normal_workers_do_not_block_status() {
        let directory = TestDirectory::new();
        let (channels, normal, control, _emergency) = channels();
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        let mut clients = Vec::new();
        for _ in 0..6 {
            let socket = directory.socket();
            clients.push(thread::spawn(move || call(&socket, send())));
        }
        let mut pending = Vec::new();
        for _ in 0..6 {
            pending.push(
                normal
                    .recv_timeout(Duration::from_secs(2))
                    .expect("normal worker occupied"),
            );
        }
        let actor = thread::spawn(move || {
            let status = control
                .recv_timeout(Duration::from_secs(2))
                .expect("reserved status worker");
            assert!(
                status
                    .reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                    .is_ok()
            );
        });
        let started = Instant::now();
        assert!(matches!(
            call(&directory.socket(), TypedRuntimeCommand::Status)
                .expect("status under load")
                .status,
            ResponseStatus::Observed
        ));
        assert!(started.elapsed() < Duration::from_secs(2));
        assert!(actor.join().is_ok());
        // The contention assertion is complete. Dropping the fake actor's
        // pending replies releases the observation workers without waiting
        // through their deliberately longer production allowance.
        drop(pending);
        for client in clients {
            assert!(matches!(
                client
                    .join()
                    .expect("client join")
                    .expect("unknown response")
                    .status,
                ResponseStatus::Unknown
            ));
        }
    }

    #[test]
    fn delivered_command_timeout_is_unknown_and_same_id_can_be_queried() {
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        #[cfg(feature = "pndr-send-candidate")]
        let original = TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Continue {
                command_id: "0123456789abcdef0123456789abcdef".into(),
            },
        };
        #[cfg(not(feature = "pndr-send-candidate"))]
        let original = send();
        let actor_allowance = command_reply_waits(&original).0;
        let started = Instant::now();
        let response = call(&directory.socket(), original).expect("timed outcome");
        assert!(started.elapsed() < actor_allowance + Duration::from_secs(1));
        assert!(matches!(response.status, ResponseStatus::Unknown));
        assert!(matches!(
            response.error_code,
            Some(ResponseCode::QueryCommand)
        ));
        let delivered = normal
            .recv_timeout(Duration::from_millis(20))
            .expect("request actually delivered");
        let original_id = delivered.command.id().expect("original id");
        assert_eq!(response.command_id.as_deref(), Some(original_id.as_str()));
        let actor = thread::spawn(move || {
            let query = normal
                .recv_timeout(Duration::from_secs(2))
                .expect("same id query");
            assert!(
                matches!(&query.command, TypedRuntimeCommand::CommandStatus { command_id } if *command_id == original_id)
            );
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.command_id = Some(original_id);
            assert!(query.reply.try_send(response).is_ok());
        });
        assert!(matches!(
            call(
                &directory.socket(),
                TypedRuntimeCommand::CommandStatus {
                    command_id: response.command_id.expect("unknown id")
                }
            )
            .expect("query")
            .status,
            ResponseStatus::Observed
        ));
        assert!(actor.join().is_ok());
    }

    fn status_fixture() -> StatusPayload {
        StatusPayload {
            generation: 7,
            verified_height: 8192,
            private_scan_height: 8192,
            pending_commands: 0,
            paused: false,
            sync_phase: SyncPhase::Cached,
            seed_only_guard: false,
            contradiction_guard: false,
            requested_target_height: None,
            untrusted_target_height: Some(9000),
        }
    }

    #[test]
    fn sync_status_distinguishes_cached_guarded_and_captured_target() {
        let mut status = status_fixture();
        assert!(status.valid());
        let bytes = serde_json::to_vec(&status).expect("fixed private status DTO");
        assert!(bytes.len() < MAX_RESPONSE);
        let decoded: StatusPayload = serde_json::from_slice(&bytes).expect("strict status shape");
        assert!(matches!(decoded.sync_phase, SyncPhase::Cached));
        assert_eq!(decoded.verified_height, 8192);
        assert_eq!(decoded.untrusted_target_height, Some(9000));
        assert!(decoded.requested_target_height.is_none());
        status.sync_phase = SyncPhase::VerifiedTarget;
        assert!(!status.valid()); // No captured request means no completion claim.
        status.requested_target_height = Some(8192);
        assert!(status.valid()); // Captured target, not the later unsigned hint.
        status.requested_target_height = Some(9000);
        assert!(!status.valid());
        status.requested_target_height = Some(8192);
        status.private_scan_height = 8191;
        assert!(!status.valid());
        status.sync_phase = SyncPhase::CatchingUp;
        assert!(status.valid());
        status.seed_only_guard = true;
        assert!(!status.valid());
        status.sync_phase = SyncPhase::Guarded;
        assert!(status.valid());
        status.seed_only_guard = false;
        status.contradiction_guard = true;
        assert!(status.valid());
        status.private_scan_height = 8193;
        assert!(!status.valid());
    }

    #[test]
    fn received_spendability_requires_actual_coherent_complete_witness_counts() {
        let mut observation = ReceivedSpendabilityPayload {
            included: false,
            owned_output_count: 0,
            witness_verified_output_count: 0,
            verified_height: 10,
            private_scan_height: 10,
        };
        assert!(observation.valid());
        assert!(!observation.spendable());
        observation.owned_output_count = 1;
        assert!(!observation.valid());
        observation.included = true;
        assert!(observation.valid());
        assert!(!observation.spendable());
        observation.witness_verified_output_count = 1;
        assert!(observation.spendable());
        observation.private_scan_height = 9;
        assert!(!observation.valid());
        observation.private_scan_height = 10;
        observation.witness_verified_output_count = 2;
        assert!(!observation.valid());
        observation.owned_output_count = cec_nam::note::OUTPUTS as u16 + 1;
        assert!(!observation.valid());
    }
}

// Serde's internally tagged Content buffer cannot deserialize u128. Preserve
// the public wire exactly while dispatching bounded raw JSON into ordinary
// externally tagged derives, so integers are never narrowed through Value/f64.
// Raw pieces borrow the already bounded zeroizing frame; only the reconstructed
// bounded JSON is copied, also into a zeroizing buffer. No parser detail leaves
// the IPC boundary. All duplicate fields/tags and unknown variants refuse.
pub(crate) fn lossless_tagged_json<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
    tag: &'static str,
) -> std::result::Result<Zeroizing<String>, D::Error> {
    use serde::de::{MapAccess, Visitor};
    let raw = <&serde_json::value::RawValue>::deserialize(deserializer)?;
    if raw.get().is_empty() || raw.get().len() > MAX_FRAME {
        return Err(serde::de::Error::custom("RUNTIME_IPC_INVALID_FRAME"));
    }
    struct Tagged<'a> {
        tag: &'a str,
    }
    impl<'de> Visitor<'de> for Tagged<'_> {
        type Value = Zeroizing<String>;
        fn expecting(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            f.write_str("bounded typed runtime object")
        }
        fn visit_map<M: MapAccess<'de>>(
            self,
            mut map: M,
        ) -> std::result::Result<Self::Value, M::Error> {
            let mut seen = std::collections::BTreeSet::new();
            let mut kind: Option<String> = None;
            let mut fields = Zeroizing::new(String::new());
            while let Some(key) = map.next_key::<String>()? {
                if seen.len() >= 64 || !seen.insert(key.clone()) {
                    return Err(serde::de::Error::custom("RUNTIME_IPC_INVALID_FRAME"));
                }
                let value = map.next_value::<&'de serde_json::value::RawValue>()?;
                if key == self.tag {
                    kind = Some(
                        serde_json::from_str::<String>(value.get())
                            .map_err(serde::de::Error::custom)?,
                    );
                } else {
                    if !fields.is_empty() {
                        fields.push(',');
                    }
                    fields
                        .push_str(&serde_json::to_string(&key).map_err(serde::de::Error::custom)?);
                    fields.push(':');
                    fields.push_str(value.get());
                }
            }
            let kind = kind.ok_or_else(|| serde::de::Error::custom("RUNTIME_IPC_INVALID_FRAME"))?;
            let kind = serde_json::to_string(&kind).map_err(serde::de::Error::custom)?;
            let output = if fields.is_empty() {
                Zeroizing::new(kind)
            } else {
                Zeroizing::new(format!("{{{kind}:{{{}}}}}", fields.as_str()))
            };
            if output.len() > MAX_FRAME + 128 {
                return Err(serde::de::Error::custom("RUNTIME_IPC_INVALID_FRAME"));
            }
            Ok(output)
        }
    }
    let mut parser = serde_json::Deserializer::from_str(raw.get());
    let result = serde::Deserializer::deserialize_map(&mut parser, Tagged { tag })
        .map_err(serde::de::Error::custom)?;
    parser.end().map_err(serde::de::Error::custom)?;
    Ok(result)
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum TypedRuntimeCommandWire {
    Status,
    #[cfg(feature = "pndr-send-candidate")]
    OrdinaryBalances,
    #[cfg(feature = "pndr-send-candidate")]
    Assets {
        selection: crate::assets::AssetReadSelection,
    },
    Sync,
    ReceivedSpendability {
        tx_id_hex: String,
    },
    Stop,
    Pause,
    Resume,
    #[cfg(feature = "pndr-send-candidate")]
    ContactPayment {
        operation: crate::pndr_api::Command,
    },
    #[cfg(feature = "pndr-send-candidate")]
    RecoveredOperationReview {
        command_id: String,
    },
    #[cfg(feature = "pndr-send-candidate")]
    RecoveredOperationContinue {
        selection: crate::native_session_operation_review::RecoveredOperationSelection,
    },
    #[cfg(feature = "pndr-local-network-candidate")]
    Staking {
        operation: crate::dpos_owner::Command,
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotPreview {
        request: crate::pndr_snapshot::SnapshotRequest,
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotStart {
        request: crate::pndr_snapshot::SnapshotRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotCollect {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    SnapshotCancel {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlPreview {
        request: crate::pndr_control::ControlRequest,
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlStart {
        request: crate::pndr_control::ControlRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlCollect {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    ControlCancel {
        token: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    DisclosurePreview {
        selector: crate::pndr_disclosure::DisclosureSelector,
    },
    #[cfg(feature = "pndr-send-candidate")]
    DisclosureExport {
        selector: crate::pndr_disclosure::DisclosureSelector,
        preview_digest: [u8; 32],
    },
    #[cfg(feature = "pndr-send-candidate")]
    Swap {
        operation: crate::swap_owner::Command,
    },
    CommandStatus {
        command_id: String,
    },
}
impl<'de> Deserialize<'de> for TypedRuntimeCommand {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let external = lossless_tagged_json(deserializer, "command")?;
        let wire: TypedRuntimeCommandWire =
            serde_json::from_str(&external).map_err(serde::de::Error::custom)?;
        Ok(match wire {
            TypedRuntimeCommandWire::Status => Self::Status,
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::OrdinaryBalances => Self::OrdinaryBalances,
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::Assets { selection } => Self::Assets { selection },
            TypedRuntimeCommandWire::Sync => Self::Sync,
            TypedRuntimeCommandWire::ReceivedSpendability { tx_id_hex } => {
                Self::ReceivedSpendability { tx_id_hex }
            }
            TypedRuntimeCommandWire::Stop => Self::Stop,
            TypedRuntimeCommandWire::Pause => Self::Pause,
            TypedRuntimeCommandWire::Resume => Self::Resume,
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ContactPayment { operation } => {
                Self::ContactPayment { operation }
            }
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::RecoveredOperationReview { command_id } => {
                Self::RecoveredOperationReview { command_id }
            }
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::RecoveredOperationContinue { selection } => {
                Self::RecoveredOperationContinue { selection }
            }
            #[cfg(feature = "pndr-local-network-candidate")]
            TypedRuntimeCommandWire::Staking { operation } => Self::Staking { operation },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ControlPreview { request } => Self::ControlPreview { request },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::SnapshotPreview { request } => {
                Self::SnapshotPreview { request }
            }
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::SnapshotStart {
                request,
                preview_digest,
                token,
            } => Self::SnapshotStart {
                request,
                preview_digest,
                token,
            },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::SnapshotCollect { token } => Self::SnapshotCollect { token },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::SnapshotCancel { token } => Self::SnapshotCancel { token },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ControlStart {
                request,
                preview_digest,
                token,
            } => Self::ControlStart {
                request,
                preview_digest,
                token,
            },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ControlCollect { token } => Self::ControlCollect { token },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ControlCancel { token } => Self::ControlCancel { token },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::DisclosurePreview { selector } => {
                Self::DisclosurePreview { selector }
            }
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::DisclosureExport {
                selector,
                preview_digest,
            } => Self::DisclosureExport {
                selector,
                preview_digest,
            },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::Swap { operation } => Self::Swap { operation },
            TypedRuntimeCommandWire::CommandStatus { command_id } => {
                Self::CommandStatus { command_id }
            }
        })
    }
}

#[cfg(test)]
mod current_output_count_tests {
    use super::*;
    #[test]
    fn every_current_owned_output_is_observable_but_excess_refuses() {
        for count in 0..=cec_nam::note::OUTPUTS as u16 {
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.received_spendability = Some(ReceivedSpendabilityPayload {
                included: true,
                owned_output_count: count,
                witness_verified_output_count: count,
                verified_height: 7,
                private_scan_height: 7,
            });
            assert!(response_valid_context(&response, None, true));
            response
                .received_spendability
                .as_mut()
                .unwrap()
                .owned_output_count = cec_nam::note::OUTPUTS as u16 + 1;
            assert!(!response_valid_context(&response, None, true));
        }
    }
    #[test]
    fn retired_monetary_commands_refuse_without_conversion() {
        for command in [
            "recover",
            "receive",
            "swap_prepare",
            "swap_prepared",
            "swap_native",
            "policy",
            "export",
            "history",
        ] {
            let request = serde_json::json!({"schema": SCHEMA, "command":{"command":command}});
            assert!(decode_request(&serde_json::to_vec(&request).unwrap()).is_err());
        }
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod s06_staking_ipc_tests {
    use super::*;
    #[test]
    fn staking_reply_wait_is_bounded_without_changing_other_mutations() {
        for operation in [
            crate::dpos_owner::Command::Status,
            crate::dpos_owner::Command::Deposit {
                fee: 1,
                pool: hex::encode([1; 32]),
                role: crate::dpos_owner::DepositRole::SelfBond,
                principal_atoms: 5,
                source: hex::encode([2; 32]),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
            crate::dpos_owner::Command::Confirm {
                plan: hex::encode([3; 32]),
            },
        ] {
            assert_eq!(
                command_reply_waits(&TypedRuntimeCommand::Staking { operation }),
                (Duration::from_secs(180), Duration::from_secs(362))
            );
        }
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Pause),
            (Duration::from_millis(800), Duration::from_millis(1800))
        );
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Resume),
            (Duration::from_secs(5), Duration::from_secs(12))
        );
    }
    #[test]
    fn staking_actor_request_is_explicit_and_strict() {
        let request = RuntimeRequest {
            schema: SCHEMA.into(),
            command: TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Move {
                    fee: 3,
                    claim: hex::encode([1; 32]),
                    units: 10,
                    destination: hex::encode([2; 32]),
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
            },
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        let decoded = decode_request(&bytes).unwrap();
        assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["command"]["operation"]["units"] = serde_json::json!(0);
        assert!(decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
        value["command"]["operation"]["units"] = serde_json::json!(10);
        value["command"]["operation"]["native_authorized"] = serde_json::json!(true);
        assert!(decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod selected_disclosure_ipc_tests {
    use super::*;
    use crate::pndr_disclosure::{
        DISCLOSED_FIELDS, DisclosurePreview, DisclosureRole, DisclosureSelector,
    };
    fn selector() -> DisclosureSelector {
        DisclosureSelector::Incoming {
            transaction_id: [5; 32],
            output_index: 1,
            include_change: false,
        }
    }
    fn preview() -> DisclosurePreview {
        DisclosurePreview {
            selector: selector(),
            transaction_id: [5; 32],
            output_index: 1,
            role: DisclosureRole::IncomingOutput,
            origin: cec_disclosure::ReceiptOrigin::Transfer,
            cut_height: None,
            anchor_height: None,
            asset_id: [0; 32],
            atomic_amount: "7".into(),
            commitment: [6; 32],
            owner_field: [7; 32],
            network: [8; 32],
            config: [9; 32],
            profile: [10; 32],
            genesis: [11; 32],
            disclosed_fields: DISCLOSED_FIELDS.iter().map(|s| (*s).into()).collect(),
            complete_opening_disclosed: true,
            preview_digest: [12; 32],
        }
    }
    #[test]
    fn selected_disclosure_commands_are_strict_and_response_context_is_exact() {
        let command = TypedRuntimeCommand::DisclosurePreview {
            selector: selector(),
        };
        let request = RuntimeRequest {
            schema: SCHEMA.into(),
            command: command.clone(),
        };
        let bytes = serde_json::to_vec(&request).unwrap();
        assert_eq!(
            serde_json::to_vec(&decode_request(&bytes).unwrap()).unwrap(),
            bytes
        );
        let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
        value["command"]["selector"]["output_index"] = serde_json::json!(cec_nam::note::OUTPUTS);
        assert!(decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
        value["command"]["selector"]["output_index"] = serde_json::json!(1);
        value["command"]["path"] = serde_json::json!("/tmp/forbidden");
        assert!(decode_request(&serde_json::to_vec(&value).unwrap()).is_err());
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.disclosure_preview = Some(preview());
        assert!(disclosure_response_valid(&response, &command));
        response.swap = Some(serde_json::json!({"status":"observed"}));
        assert!(!disclosure_response_valid(&response, &command));
        response.swap = None;
        assert!(!disclosure_response_valid(
            &response,
            &TypedRuntimeCommand::Status
        ));
        assert!(!disclosure_response_valid(
            &response,
            &TypedRuntimeCommand::DisclosureExport {
                selector: selector(),
                preview_digest: [12; 32]
            }
        ));
        response.disclosure_preview.as_mut().unwrap().output_index = 2;
        assert!(!disclosure_response_valid(&response, &command));
        response.disclosure_preview = Some(preview());
        response.command_id = Some("ab".repeat(16));
        assert!(!disclosure_response_valid(&response, &command));
        response.command_id = None;
        response.status = ResponseStatus::Refused;
        assert!(!disclosure_response_valid(&response, &command));
        response.disclosure_preview = None;
        assert!(disclosure_response_valid(&response, &command));
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod swap_external_fee_tests {
    use super::*;
    use serde_json::{Value, json};
    fn request(fee: Value, priority: Value) -> Vec<u8> {
        serde_json::to_vec(&json!({
            "schema": SCHEMA,
            "command": {"command": "swap", "operation": {
                "op": "external", "trade_id_hex": "11".repeat(32),
                "operation": {"operation": "prepare", "action": "Approve",
                    "gas_limit": 100000, "max_fee_per_gas": fee,
                    "max_priority_fee_per_gas": priority, "preimage_hex": null}
            }}
        }))
        .unwrap()
    }
    #[test]
    fn nested_swap_external_fees_preserve_exact_u128_and_refuse_aliases() {
        use crate::swap_owner::{Command, ExternalCommand};
        for (fee, priority, expected) in [
            (
                json!(2_000_000_000u64),
                json!(1_000_000_000u64),
                (2_000_000_000u128, 1_000_000_000u128),
            ),
            (
                json!((u64::MAX as u128 + 1).to_string()),
                json!("1"),
                (u64::MAX as u128 + 1, 1),
            ),
            (
                json!(u128::MAX.to_string()),
                json!(u128::MAX.to_string()),
                (u128::MAX, u128::MAX),
            ),
        ] {
            let decoded = decode_request(&request(fee, priority)).unwrap();
            let TypedRuntimeCommand::Swap {
                operation:
                    Command::External {
                        operation:
                            ExternalCommand::Prepare {
                                max_fee_per_gas,
                                max_priority_fee_per_gas,
                                ..
                            },
                        ..
                    },
            } = &decoded.command
            else {
                panic!("exact external prepare")
            };
            assert_eq!((*max_fee_per_gas, *max_priority_fee_per_gas), expected);
            let canonical: Value = serde_json::to_value(&decoded).unwrap();
            assert_eq!(
                canonical["command"]["operation"]["operation"]["max_fee_per_gas"],
                json!(expected.0.to_string())
            );
            assert_eq!(
                canonical["command"]["operation"]["operation"]["max_priority_fee_per_gas"],
                json!(expected.1.to_string())
            );
            assert!(decode_request(&serde_json::to_vec(&canonical).unwrap()).is_ok());
        }
        for invalid in [
            json!(2.0),
            json!(-1),
            json!("01"),
            json!("+1"),
            json!("1e3"),
            json!(" 1"),
            json!("0x1"),
            json!(""),
            json!("340282366920938463463374607431768211456"),
        ] {
            assert!(decode_request(&request(invalid.clone(), json!(0))).is_err());
            assert!(decode_request(&request(json!(u128::MAX.to_string()), invalid)).is_err());
        }
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod s08_fixed_response_tests {
    use super::*;
    use crate::pndr_api::{Command, FixedPayerRule, FixedRequestState, FixedRequestView, Response};
    #[test]
    fn s08_normal_request_reply_is_exclusive_and_command_bound() {
        let issuer = cec_crypto::pndr_contacts::ContactIssuer::generate().unwrap();
        let body = cec_crypto::pndr_contacts::FixedRequestBody {
            context: cec_crypto::pndr_contacts::RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            payer_rule: cec_crypto::pndr_contacts::PayerRule::AnyPayer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [8; 32],
            amount: 42,
            memo: Vec::new(),
            request_id: [9; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let command_id = hex::encode([10; 16]);
        let operation = Command::CreateFixedRequest {
            command_id: command_id.clone(),
            payer_rule: FixedPayerRule::AnyPayer,
            asset_hex: hex::encode(body.asset),
            amount: 42,
            memo: String::new(),
            valid_until: 200,
            receiving_bundle_id_hex: None,
        };
        let command = TypedRuntimeCommand::ContactPayment {
            operation: operation.clone(),
        };
        assert_eq!(
            command_reply_waits(&command),
            (Duration::from_secs(30), Duration::from_secs(62))
        );
        let mut reply = RuntimeResponse::new(ResponseStatus::Accepted);
        reply.command_id = Some(command_id.clone());
        reply.contact_payment = Some(Response::FixedRequest {
            request: FixedRequestView::from_body(
                &body,
                command_id.clone(),
                FixedRequestState::Pending,
            ),
        });
        assert!(reply.valid_for(&command));
        let mut changed = reply.clone();
        changed.command_id = None;
        assert!(!changed.valid_for(&command));
        let mut changed = reply.clone();
        changed.swap = Some(serde_json::json!({}));
        assert!(!changed.valid_for(&command));
        let mut changed = reply.clone();
        changed.error_code = Some(ResponseCode::AuthorityGuarded);
        assert!(!changed.valid_for(&command));
        let mut changed = reply.clone();
        changed.status = ResponseStatus::Refused;
        assert!(!changed.valid_for(&command));
        let mut changed = operation.clone();
        if let Command::CreateFixedRequest { amount, .. } = &mut changed {
            *amount += 1;
        }
        assert!(!reply.valid_for(&TypedRuntimeCommand::ContactPayment { operation: changed }));
        assert!(!reply.valid_for(&TypedRuntimeCommand::ContactPayment {
            operation: Command::CreateRequest {
                command_id,
                root_hex: hex::encode(issuer.public_key().contact_exchange_bytes()),
                asset_hex: hex::encode(body.asset),
                amount: 42,
                memo: String::new(),
                valid_until: 200,
            }
        }));
    }
}
