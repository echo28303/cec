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

fn command_reply_waits(command: &TypedRuntimeCommand) -> (Duration, Duration) {
    let extended = matches!(command, TypedRuntimeCommand::Status);
    #[cfg(feature = "pndr-send-candidate")]
    let extended = extended
        || matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Discover { .. }
                    | crate::pndr_api::Command::Quote { .. }
                    | crate::pndr_api::Command::Estimate { .. }
                    | crate::pndr_api::Command::EstimateSupply { .. }
                    | crate::pndr_api::Command::EstimateContribution { .. }
                    | crate::pndr_api::Command::Query { .. }
                    | crate::pndr_api::Command::FeeEvidence { .. }
            }
        );
    // Observations perform current authenticated provider and policy checks
    // without authorizing a financial command, including original-ID reads.
    // Framing, admission queues and every mutating command keep their bounds.
    if extended {
        // One existing worker-queue wave can precede this connection: each
        // wave has 800ms framing, 30s actor work and 200ms reply writing.
        (Duration::from_secs(30), Duration::from_secs(62))
    } else {
        (ACTOR_WAIT, Duration::from_millis(1800))
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(
    tag = "scope",
    content = "original_ids",
    rename_all = "snake_case",
    deny_unknown_fields
)]
pub enum RecoveryScope {
    CurrentAndFutureOwnedOriginals,
    SelectedOriginals(Vec<String>),
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimePolicy {
    pub version: u32,
    #[serde(default)]
    pub enabled: bool,
    pub max_candidates_per_root: u32,
    pub max_fee_per_root: u64,
    pub aggregate_fee_limit: u64,
    pub max_active_roots: u16,
    #[serde(default)]
    pub scope: Option<RecoveryScope>,
}

#[derive(Clone, Serialize)]
#[serde(tag = "command", rename_all = "snake_case", deny_unknown_fields)]
pub enum TypedRuntimeCommand {
    Status,
    Sync,
    Receive {
        command_id: String,
    },
    ReceivedSpendability {
        tx_id_hex: String,
    },
    Stop,
    Pause,
    Resume,
    /// Public escrow terms and destinations only; secrets remain in the shared
    /// encrypted swap engine. This command authorizes preparation, never funding.
    SwapPrepare {
        command_id: String,
        terms_hex: String,
        claim_address: String,
        refund_address: String,
        amount: u64,
    },
    SwapPrepared {
        command_id: String,
    },
    SwapNative {
        operation: SwapNativeCommand,
    },
    #[cfg(feature = "pndr-send-candidate")]
    ContactPayment {
        operation: crate::pndr_api::Command,
    },
    Recover {
        command_id: String,
        original_tx_id_hex: String,
    },
    History {
        kind: HistoryKind,
        cursor: Option<String>,
        limit: u16,
    },
    CommandStatus {
        command_id: String,
    },
    Policy {
        policy: RuntimePolicy,
    },
    Export {
        command_id: String,
        path: String,
    },
}

/// Owner-local private data. No Debug: salt and a prepared claim may be secret.
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeSwapContext {
    pub agreement: cec_swap_core::terms::Agreement,
    pub quote: cec_swap_core::terms::SignedAgreement,
    pub role: cec_swap_core::terms::Role,
    pub lock_b64: String,
    pub salt_b64: String,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum NativeBranch {
    Claim,
    Refund,
}
#[derive(Clone, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum SwapNativeCommand {
    ReceivedSpent {
        context: NativeSwapContext,
        branch: NativeBranch,
        ordinary_txid: [u8; 32],
    },
    Observe {
        context: NativeSwapContext,
    },
    Prepare {
        context: NativeSwapContext,
        action: cec_swap_core::adapter::Action,
        intent: [u8; 32],
        signer: cec_swap_core::adapter::SignerRef,
        secret_b64: Option<String>,
        #[serde(default)]
        funding_valid_until: Option<u64>,
        #[serde(default)]
        disclosure_valid_until: Option<u64>,
    },
    Validate {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
    },
    Submit {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
        #[serde(default)]
        funding_valid_until: Option<u64>,
        #[serde(default)]
        disclosure_valid_until: Option<u64>,
    },
    /// Explicit owner-local authorization of the original native funding effect.
    /// A timestamp only tightens the independently checked signed safety policy.
    AuthorizeFunding {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
        intent: [u8; 32],
        funding_valid_until: u64,
    },
    /// Versioned authenticated evidence; the historical seconds-only response is unchanged.
    ObservePublic {
        context: NativeSwapContext,
    },
}
#[derive(Clone, Serialize)]
#[serde(tag = "result", rename_all = "snake_case", deny_unknown_fields)]
pub enum SwapNativeResponse {
    ReceivedSpent {
        lock_id: [u8; 32],
        branch: NativeBranch,
        ordinary_txid: [u8; 32],
        owned_outputs: u8,
        spendable_outputs: u8,
        consumed_by_ordinary_tx: u8,
        ordinary_included: bool,
        release_height: u64,
        release_index: u32,
        release_first_position: u64,
        checkpoint: cec_swap_core::adapter::Cursor,
    },
    Observation {
        state: cec_swap_core::adapter::LegState,
        cursor: cec_swap_core::adapter::Cursor,
        common_now_latest: u64,
        common_now_earliest: u64,
    },
    Prepared {
        effect: cec_swap_core::adapter::PreparedEffect,
    },
    Validated,
    Queued {
        receipt: cec_swap_core::adapter::Receipt,
    },
    ObservationPublic {
        version: u32,
        evidence: cec_swap_core::public_policy::CecVerifiedEvidence,
        common_now_latest: u64,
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
    RecoveryPolicyDisabled,
    RecoveryScopeExcluded,
    RecoveryBudgetExhausted,
    InsufficientValue,
    ConsolidationRequired,
    AuthorityGuarded,
    HistoryNotReady,
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StatusPayload {
    pub generation: u64,
    pub verified_height: u64,
    pub private_scan_height: u64,
    pub pending_commands: u32,
    pub active_recovery_roots: u16,
    pub policy_enabled: bool,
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
        self.owned_output_count <= 2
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

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CommandProgress {
    Unknown,
    /// Durable admitted request only; no native financial intent is asserted.
    Queued,
    IntentReserved,
    ProvedHeld,
    Released,
    AuthenticatedFinal,
    CheckpointIncluded,
    Spendable,
    SwapReserved,
    SwapFrozen,
}

/// Archive-job observation only. Accepted means queued, never a completed
/// backup. Only the backend may report Complete after archive verification,
/// file/directory sync and final publication of its captured immutable snapshot.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ExportProgress {
    Queued,
    Running,
    Complete,
    Cancelled,
    FailedUnknown,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryKind {
    Operations,
    Receipts,
    Events,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryCurrentState {
    Pending,
    Final,
    Conflicted,
    Guarded,
    Checkpointed,
    Recovered,
    ConditionalRetired,
}

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HistoryEventType {
    Operation,
    Receipt,
    Counter,
    State,
    Note,
    Contradiction,
    Intent,
    IntentProved,
    Invalidation,
}

/// Explicit owner-private history projection. No notes, nullifiers, addresses,
/// raw payment/receipt bytes, keys, or witnesses cross this transport boundary.
#[derive(Clone, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum HistoryEntry {
    Operation {
        tx_id_hex: String,
        sequence: u64,
        original_tx_id_hex: Option<String>,
        owned_input_count: u16,
        current_state: Option<HistoryCurrentState>,
    },
    Receipt {
        tx_id_hex: String,
        sequence: u64,
        length: u64,
        digest_hex: String,
    },
    Event {
        sequence: u64,
        event_type: HistoryEventType,
    },
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct HistoryPagePayload {
    pub kind: HistoryKind,
    pub generation: u64,
    pub items: Vec<HistoryEntry>,
    /// Random opaque token for an actor-owned guarded Cursor. Not authority;
    /// unknown/stale/foreign tokens fail and every daemon restart invalidates it.
    pub next_cursor: Option<String>,
}

impl HistoryPagePayload {
    fn valid_for(&self, kind: HistoryKind, limit: u16) -> bool {
        if self.kind != kind
            || self.items.len() > usize::from(limit)
            || self.items.len() > 32
            || self
                .next_cursor
                .as_ref()
                .is_some_and(|cursor| !hex_id(cursor, 64))
        {
            return false;
        }
        let mut previous = 0;
        for item in &self.items {
            let (sequence, valid) = match item {
                HistoryEntry::Operation {
                    tx_id_hex,
                    sequence,
                    original_tx_id_hex,
                    owned_input_count,
                    ..
                } => (
                    *sequence,
                    kind == HistoryKind::Operations
                        && hex_id(tx_id_hex, 64)
                        && *owned_input_count <= 2
                        && original_tx_id_hex.as_ref().is_none_or(|id| hex_id(id, 64)),
                ),
                HistoryEntry::Receipt {
                    tx_id_hex,
                    sequence,
                    digest_hex,
                    ..
                } => (
                    *sequence,
                    kind == HistoryKind::Receipts
                        && hex_id(tx_id_hex, 64)
                        && hex_id(digest_hex, 64),
                ),
                HistoryEntry::Event { sequence, .. } => (*sequence, kind == HistoryKind::Events),
            };
            if !valid || sequence <= previous {
                return false;
            }
            previous = sequence;
        }
        true
    }
}

// Reason codes project unallocated scheduling DATA, never positive progress.
fn recovery_reason_response_valid(response: &RuntimeResponse) -> bool {
    if !matches!(
        response.error_code,
        Some(
            ResponseCode::RecoveryPolicyDisabled
                | ResponseCode::RecoveryScopeExcluded
                | ResponseCode::RecoveryBudgetExhausted
                | ResponseCode::InsufficientValue
                | ResponseCode::ConsolidationRequired
                | ResponseCode::AuthorityGuarded
                | ResponseCode::HistoryNotReady
        )
    ) {
        return true;
    }
    matches!(
        response.status,
        ResponseStatus::Deferred | ResponseStatus::Refused
    ) && (response.status != ResponseStatus::Deferred || response.command_id.is_some())
        && response.command_progress.is_none()
        && response.transaction_id_hex.is_none()
        && response.payload.is_none()
        && response.history_page.is_none()
        && response.export_progress.is_none()
        && response.captured_generation.is_none()
        && response.receive_address.is_none()
        && response.received_spendability.is_none()
}

fn response_valid_context(
    response: &RuntimeResponse,
    id: Option<&str>,
    query: bool,
    history: Option<(HistoryKind, u16)>,
    receive: bool,
    spendability: bool,
) -> bool {
    response.schema == SCHEMA
        && response
            .swap_lock_id_hex
            .as_ref()
            .is_none_or(|lock| query && hex_id(lock, 64))
        && response.swap_lock_b64.as_ref().is_none_or(|lock| {
            query
                && response.command_progress == Some(CommandProgress::SwapFrozen)
                && response.swap_lock_id_hex.is_some()
                && cec_api::decode(lock, cec_crypto::swap::SWAP_LOCK_BYTES).is_ok_and(|raw| {
                    raw.len() == cec_crypto::swap::SWAP_LOCK_BYTES && cec_api::encode(&raw) == *lock
                })
        })
        && recovery_reason_response_valid(response)
        && response.payload.as_ref().is_none_or(StatusPayload::valid)
        && response
            .command_id
            .as_ref()
            .is_none_or(|seen| hex_id(seen, 32) && id.is_none_or(|wanted| wanted == seen))
        && response
            .transaction_id_hex
            .as_ref()
            .is_none_or(|tx| query && hex_id(tx, 64))
        && response
            .history_page
            .as_ref()
            .is_none_or(|page| history.is_some_and(|(kind, limit)| page.valid_for(kind, limit)))
        && response.export_progress.is_none_or(|progress| {
            query
                && matches!(response.status, ResponseStatus::Observed)
                && response.command_progress.is_none()
                && response.transaction_id_hex.is_none()
                && response.history_page.is_none()
                && (!matches!(progress, ExportProgress::Running | ExportProgress::Complete)
                    || response.captured_generation.is_some())
        })
        && (response.captured_generation.is_none() || query && response.export_progress.is_some())
        && response.receive_address.as_ref().is_none_or(|address| {
            (receive || query)
                && id.is_some()
                && matches!(response.status, ResponseStatus::Observed)
                && !address.is_empty()
                && address.len() <= 512
                && !address.chars().any(char::is_control)
                && response.command_progress.is_none()
                && response.transaction_id_hex.is_none()
                && response.history_page.is_none()
                && response.export_progress.is_none()
                && response.payload.is_none()
                && response.received_spendability.is_none()
        })
        && response
            .received_spendability
            .as_ref()
            .is_none_or(|observation| {
                spendability
                    && matches!(response.status, ResponseStatus::Observed)
                    && observation.valid()
                    && response.receive_address.is_none()
                    && response.command_progress.is_none()
                    && response.transaction_id_hex.is_none()
                    && response.history_page.is_none()
                    && response.export_progress.is_none()
                    && response.payload.is_none()
            })
}

#[cfg(test)]
fn response_valid(
    response: &RuntimeResponse,
    id: Option<&str>,
    query: bool,
    history: Option<(HistoryKind, u16)>,
) -> bool {
    response_valid_context(response, id, query, history, false, false)
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuntimeResponse {
    pub schema: String,
    pub status: ResponseStatus,
    pub error_code: Option<ResponseCode>,
    pub command_id: Option<String>,
    pub payload: Option<StatusPayload>,
    /// Only an explicit local CommandStatus query may return this public ID.
    pub transaction_id_hex: Option<String>,
    #[serde(default)]
    pub command_progress: Option<CommandProgress>,
    #[serde(default)]
    pub history_page: Option<HistoryPagePayload>,
    /// Owner-private observation from an explicit original-ID query only.
    #[serde(default)]
    pub export_progress: Option<ExportProgress>,
    #[serde(default)]
    pub captured_generation: Option<u64>,
    /// Only Receive and an explicit query of its exact original local ID.
    /// Never a routine Status field or log message.
    #[serde(default)]
    pub receive_address: Option<String>,
    #[serde(default)]
    pub received_spendability: Option<ReceivedSpendabilityPayload>,
    #[serde(default)]
    pub swap_lock_id_hex: Option<String>,
    /// Exact frozen encrypted branches, returned only by SwapPrepared.
    #[serde(default)]
    pub swap_lock_b64: Option<String>,
    #[serde(default)]
    pub swap_native: Option<SwapNativeResponse>,
    #[cfg(feature = "pndr-send-candidate")]
    #[serde(default)]
    pub contact_payment: Option<crate::pndr_api::Response>,
}

impl RuntimeResponse {
    pub fn new(status: ResponseStatus) -> Self {
        Self {
            schema: SCHEMA.into(),
            status,
            error_code: None,
            command_id: None,
            payload: None,
            transaction_id_hex: None,
            command_progress: None,
            history_page: None,
            export_progress: None,
            captured_generation: None,
            receive_address: None,
            received_spendability: None,
            swap_lock_id_hex: None,
            swap_lock_b64: None,
            swap_native: None,
            #[cfg(feature = "pndr-send-candidate")]
            contact_payment: None,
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
    fn control_lane(&self) -> bool {
        matches!(
            self,
            Self::Status
                | Self::Sync
                | Self::Stop
                | Self::Pause
                | Self::Resume
                | Self::Policy { .. }
        )
    }
    fn id(&self) -> Option<String> {
        self.command_id().map(str::to_owned)
    }
    pub fn command_id(&self) -> Option<&str> {
        match self {
            #[cfg(feature = "pndr-send-candidate")]
            Self::ContactPayment { operation } => operation.command_id(),
            Self::SwapPrepare { command_id, .. }
            | Self::SwapPrepared { command_id }
            | Self::Recover { command_id, .. }
            | Self::Export { command_id, .. }
            | Self::Receive { command_id }
            | Self::CommandStatus { command_id } => Some(command_id),
            _ => None,
        }
    }
    fn history_request(&self) -> Option<(HistoryKind, u16)> {
        match self {
            Self::History { kind, limit, .. } => Some((*kind, *limit)),
            _ => None,
        }
    }
    fn validate(&self) -> Result<()> {
        let valid = match self {
            #[cfg(feature = "pndr-send-candidate")]
            Self::ContactPayment { operation } => operation.valid(),
            Self::SwapNative { operation } => {
                let context = match operation {
                    SwapNativeCommand::ReceivedSpent { context, .. }
                    | SwapNativeCommand::Observe { context }
                    | SwapNativeCommand::ObservePublic { context }
                    | SwapNativeCommand::Prepare { context, .. }
                    | SwapNativeCommand::Validate { context, .. }
                    | SwapNativeCommand::Submit { context, .. }
                    | SwapNativeCommand::AuthorizeFunding { context, .. } => context,
                };
                context.lock_b64.len() <= cec_crypto::swap::SWAP_LOCK_BYTES.div_ceil(3) * 4
                    && context.salt_b64.len() == 44
                    && context.agreement.validate().is_ok()
                    && context.quote.verify().is_ok()
                    && context.quote.terms.digest().ok() == context.agreement.digest().ok()
            }
            Self::SwapPrepare {
                command_id,
                terms_hex,
                claim_address,
                refund_address,
                amount,
            } => {
                hex_id(command_id, 32)
                    && hex_id(terms_hex, 2 * cec_crypto::swap::SWAP_TERMS_BYTES)
                    && *amount > 0
                    && [claim_address, refund_address].iter().all(|a| {
                        !a.is_empty() && a.len() <= 512 && !a.chars().any(char::is_control)
                    })
            }
            Self::SwapPrepared { command_id } => hex_id(command_id, 32),
            Self::CommandStatus { command_id } | Self::Receive { command_id } => {
                hex_id(command_id, 32)
            }
            Self::ReceivedSpendability { tx_id_hex } => hex_id(tx_id_hex, 64),
            Self::Recover {
                command_id,
                original_tx_id_hex,
            } => hex_id(command_id, 32) && hex_id(original_tx_id_hex, 64),
            Self::History { cursor, limit, .. } => {
                *limit >= 1
                    && *limit <= 32
                    && cursor.as_ref().is_none_or(|cursor| hex_id(cursor, 64))
            }
            Self::Policy { policy } => match &policy.scope {
                Some(RecoveryScope::SelectedOriginals(ids)) => {
                    !ids.is_empty() && ids.len() <= 128 && ids.iter().all(|id| hex_id(id, 64))
                }
                _ => true,
            },
            Self::Export { command_id, path } => {
                hex_id(command_id, 32)
                    && !path.is_empty()
                    && path.len() <= 4096
                    && !path.chars().any(char::is_control)
                    && Path::new(path).is_absolute()
            }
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

fn authenticate(stream: &UnixStream) -> Result<()> {
    authenticate_owner(stream, uid())
}

fn authenticate_owner(stream: &UnixStream, owner: u32) -> Result<()> {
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
) -> Result<Vec<u8>> {
    let deadline = Instant::now() + wait;
    let mut prefix = [0; 4];
    read_exact_before(stream, &mut prefix, deadline)?;
    let size = u32::from_be_bytes(prefix) as usize;
    if size == 0 || size > maximum {
        return Err(IpcError::InvalidFrame);
    }
    let mut bytes = vec![0; size];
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

fn read_frame(stream: &mut UnixStream, maximum: usize, require_eof: bool) -> Result<Vec<u8>> {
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

fn write_frame(stream: &mut UnixStream, bytes: &[u8]) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_RESPONSE {
        return Err(IpcError::InvalidFrame);
    }
    let deadline = Instant::now() + RESPONSE_WAIT;
    write_before(stream, &(bytes.len() as u32).to_be_bytes(), deadline)?;
    write_before(stream, bytes, deadline)
}
fn write_frame_guarded(
    stream: &mut UnixStream,
    bytes: &[u8],
    guard: &mut impl FnMut() -> Result<()>,
) -> Result<()> {
    if bytes.is_empty() || bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    stream.set_nonblocking(true).map_err(|_| IpcError::Io)?;
    let deadline = Instant::now() + RESPONSE_WAIT;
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

fn connect_before(path: &Path) -> Result<(UnixStream, cec_core::local_socket::PinnedSocketPath)> {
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
        if unsafe { libc::poll(&mut poll, 1, 800) } != 1 {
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

fn write_response(stream: &mut UnixStream, response: RuntimeResponse) {
    let bytes = serde_json::to_vec(&response)
        .ok()
        .filter(|bytes| bytes.len() <= MAX_RESPONSE)
        .or_else(|| {
            serde_json::to_vec(&RuntimeResponse::refused(ResponseCode::ResponseBound)).ok()
        });
    if let Some(bytes) = bytes {
        let _ = write_frame(stream, &bytes);
    }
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

fn serve_connection(mut stream: UnixStream, control: bool, channels: &RuntimeChannels) {
    if authenticate(&stream).is_err() {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::UnauthorizedPeer),
        );
        return;
    }
    let request = read_frame(&mut stream, MAX_FRAME, true).and_then(|bytes| decode_request(&bytes));
    let Ok(request) = request else {
        discard_rejected_input(&mut stream);
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::InvalidFrame),
        );
        return;
    };
    if request.command.control_lane() != control {
        write_response(
            &mut stream,
            RuntimeResponse::refused(ResponseCode::WrongLane),
        );
        return;
    }
    let id = request.command.id();
    let history = request.command.history_request();
    let explicit_query = matches!(
        request.command,
        TypedRuntimeCommand::CommandStatus { .. } | TypedRuntimeCommand::SwapPrepared { .. }
    );
    let receive = matches!(request.command, TypedRuntimeCommand::Receive { .. });
    let spendability = matches!(
        request.command,
        TypedRuntimeCommand::ReceivedSpendability { .. }
    );
    let native = matches!(request.command, TypedRuntimeCommand::SwapNative { .. });
    let swap_query = matches!(request.command, TypedRuntimeCommand::SwapPrepared { .. });
    let sender = if matches!(request.command, TypedRuntimeCommand::Stop) {
        &channels.emergency
    } else if control {
        &channels.control
    } else {
        &channels.normal
    };
    let (reply, response) = mpsc::sync_channel(1);
    let (actor_wait, _) = command_reply_waits(&request.command);
    let message = ActorMessage {
        command: request.command,
        reply,
    };
    let result = match sender.try_send(message) {
        Ok(()) => response
            .recv_timeout(actor_wait)
            .unwrap_or_else(|_| RuntimeResponse::unknown(id.clone())),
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
    if !native {
        result.swap_native = None;
    }
    if !swap_query {
        result.swap_lock_id_hex = None;
        result.swap_lock_b64 = None;
    }
    if !explicit_query {
        result.transaction_id_hex = None;
        result.export_progress = None;
        result.captured_generation = None;
    }
    if history.is_none() {
        result.history_page = None;
    }
    if !receive && !explicit_query {
        result.receive_address = None;
    }
    if !spendability {
        result.received_spendability = None;
    }
    if !response_valid_context(
        &result,
        id.as_deref(),
        explicit_query,
        history,
        receive,
        spendability,
    ) {
        result = RuntimeResponse::unknown(id.clone());
    }
    if result.command_id.is_none() {
        result.command_id = id;
    }
    write_response(&mut stream, result);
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
        let (normal_socket, normal_listener) = OwnedSocket::bind(path)?;
        let (control_socket, control_listener) = OwnedSocket::bind(&control_path(path))?;
        let mut server = Self {
            stopping: Arc::new(AtomicBool::new(false)),
            threads: Vec::new(),
            sockets: vec![normal_socket, control_socket],
        };
        server.start_lane(normal_listener, channels.clone(), false, 6)?;
        server.start_lane(control_listener, channels, true, 2)?;
        Ok(server)
    }

    fn start_lane(
        &mut self,
        listener: UnixListener,
        channels: RuntimeChannels,
        control: bool,
        count: usize,
    ) -> Result<()> {
        let (queue, receive): (SyncSender<UnixStream>, Receiver<UnixStream>) =
            mpsc::sync_channel(count);
        let receive = Arc::new(Mutex::new(receive));
        for _ in 0..count {
            let receive = receive.clone();
            let channels = channels.clone();
            let stop = self.stopping.clone();
            let worker = thread::Builder::new()
                .name("cec-ipc-worker".into())
                .spawn(move || {
                    while !stop.load(Ordering::Acquire) {
                        let next = match receive.lock() {
                            Ok(receive) => receive.recv_timeout(Duration::from_millis(20)),
                            Err(_) => break,
                        };
                        match next {
                            Ok(stream) => serve_connection(stream, control, &channels),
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
    mut guard: impl FnMut() -> Result<()>,
) -> Result<RuntimeResponse> {
    command.validate()?;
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
    let (mut stream, selected) = connect_before(&endpoint)?;
    authenticate(&stream)?;
    let mut endpoint_guard = || -> Result<()> {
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
    let id = command.id();
    let (_, response_wait) = command_reply_waits(&command);
    let history = command.history_request();
    let explicit_query = matches!(
        command,
        TypedRuntimeCommand::CommandStatus { .. } | TypedRuntimeCommand::SwapPrepared { .. }
    );
    #[cfg(feature = "pndr-send-candidate")]
    let contact_operation = match &command {
        TypedRuntimeCommand::ContactPayment { operation } => Some(operation.clone()),
        _ => None,
    };
    #[cfg(feature = "pndr-send-candidate")]
    let command_query = matches!(&command, TypedRuntimeCommand::CommandStatus { .. });
    #[cfg(feature = "pndr-send-candidate")]
    let explicit_query = explicit_query
        || matches!(
            &command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { .. }
            }
        );
    let receive = matches!(command, TypedRuntimeCommand::Receive { .. });
    let spendability = matches!(command, TypedRuntimeCommand::ReceivedSpendability { .. });
    let native = matches!(command, TypedRuntimeCommand::SwapNative { .. });
    let swap_query = matches!(command, TypedRuntimeCommand::SwapPrepared { .. });
    let bytes = zeroize::Zeroizing::new(
        serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command,
        })
        .map_err(|_| IpcError::InvalidFrame)?,
    );
    if bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    endpoint_guard()?;
    if write_frame_guarded(&mut stream, &bytes, &mut endpoint_guard).is_err()
        || stream.shutdown(std::net::Shutdown::Write).is_err()
    {
        return Ok(RuntimeResponse::unknown(id));
    }
    // Keep the finite whole-response allowance matched to the selected read.
    // Other commands retain their original sub-two-second response deadline.
    let response =
        read_frame_with_wait(&mut stream, MAX_RESPONSE, true, response_wait).and_then(|bytes| {
            serde_json::from_slice::<RuntimeResponse>(&bytes).map_err(|_| IpcError::InvalidFrame)
        });
    #[cfg(feature = "pndr-send-candidate")]
    let contact_valid = response.as_ref().is_ok_and(|r| {
        r.contact_payment.as_ref().is_none_or(|p| {
            contact_operation
                .as_ref()
                .map_or(command_query && p.valid(), |operation| {
                    p.valid_for(operation)
                })
        })
    });
    #[cfg(not(feature = "pndr-send-candidate"))]
    let contact_valid = true;
    match response {
        Ok(response)
            if contact_valid
                && response_valid_context(
                    &response,
                    id.as_deref(),
                    explicit_query,
                    history,
                    receive,
                    spendability,
                )
                && (native || response.swap_native.is_none())
                && (swap_query
                    || response.swap_lock_b64.is_none() && response.swap_lock_id_hex.is_none()) =>
        {
            Ok(response)
        }
        _ => Ok(RuntimeResponse::unknown(id)),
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
    fn send() -> TypedRuntimeCommand {
        TypedRuntimeCommand::Recover {
            command_id: "0123456789abcdef0123456789abcdef".into(),
            original_tx_id_hex: "11".repeat(32),
        }
    }
    #[test]
    fn only_observational_commands_have_extended_reply_waits() {
        assert_eq!(
            command_reply_waits(&TypedRuntimeCommand::Status),
            (Duration::from_secs(30), Duration::from_secs(62))
        );
        for command in [
            send(),
            TypedRuntimeCommand::Stop,
            TypedRuntimeCommand::Sync,
            TypedRuntimeCommand::Pause,
            TypedRuntimeCommand::Resume,
        ] {
            assert_eq!(
                command_reply_waits(&command),
                (ACTOR_WAIT, Duration::from_millis(1800))
            );
        }
        #[cfg(feature = "pndr-send-candidate")]
        {
            use crate::pndr_api::{
                Command, PaymentLeg, Quote, QuoteLeg, ServiceAllowance, SupplyRequest,
            };
            let payment = PaymentLeg {
                root_hex: "11".repeat(32),
                asset_hex: "aa".repeat(32),
                amount: 1,
            };
            for operation in [
                Command::Discover { limit: 1 },
                Command::Query {
                    command_id: "01".repeat(16),
                },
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
                quote_id: "22".repeat(32),
                legs: vec![QuoteLeg {
                    payment,
                    bundle_id_hex: "33".repeat(32),
                    policy_commitment_hex: "44".repeat(32),
                    bundle_generation: 1,
                }],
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
            for operation in [
                Command::Contact {
                    root_hex: "11".repeat(32),
                },
                Command::Confirm {
                    command_id: "01".repeat(16),
                    quote: quote.clone(),
                },
                Command::Reserve {
                    command_id: "01".repeat(16),
                    quote,
                },
                Command::Supply {
                    command_id: "02".repeat(16),
                    request: SupplyRequest::Burn {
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
        assert_eq!(FRAME_WAIT, Duration::from_millis(800));
        assert_eq!(ACTOR_WAIT, Duration::from_millis(800));
        assert_eq!(RESPONSE_WAIT, Duration::from_millis(200));
        assert_eq!(NORMAL_CAPACITY, 256);
        assert_eq!(CONTROL_CAPACITY, 8);
        assert_eq!(EMERGENCY_CAPACITY, 8);
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn delayed_original_queries_and_fee_evidence_keep_exact_binding_and_unknown_semantics() {
        use crate::pndr_api::{self as api, Command, Response};
        let original = "01".repeat(16);
        let foreign = "02".repeat(16);
        for evidence in [false, true] {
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
                        assert!(matches!(&message.command, TypedRuntimeCommand::ContactPayment { operation: selected } if selected == &expected_operation));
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
                let command = || TypedRuntimeCommand::ContactPayment {
                    operation: operation.clone(),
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
                TypedRuntimeCommand::Recover { .. }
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
        drop(pending);
    }

    #[test]
    fn delivered_command_timeout_is_unknown_and_same_id_can_be_queried() {
        let directory = TestDirectory::new();
        let (channels, normal, _control, _emergency) = channels();
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        let started = Instant::now();
        let response = call(&directory.socket(), send()).expect("timed outcome");
        assert!(started.elapsed() < Duration::from_secs(2));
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

    #[test]
    fn policy_codec_keeps_limits_integral_and_scope_explicit() {
        let good = br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"policy","policy":{"version":1,"enabled":false,"max_candidates_per_root":4,"max_fee_per_root":10,"aggregate_fee_limit":100,"max_active_roots":2}}}"#;
        assert!(decode_request(good).is_ok());
        assert!(
            decode_request(
                &String::from_utf8_lossy(good)
                    .replace("\"max_fee_per_root\":10", "\"max_fee_per_root\":1.5")
                    .into_bytes()
            )
            .is_err()
        );
        assert!(
            decode_request(
                &String::from_utf8_lossy(good)
                    .replace("\"version\":1", "\"version\":1,\"version\":2")
                    .into_bytes()
            )
            .is_err()
        );
        let policy = RuntimePolicy {
            version: 1,
            enabled: true,
            max_candidates_per_root: 4,
            max_fee_per_root: 10,
            aggregate_fee_limit: 100,
            max_active_roots: 2,
            scope: Some(RecoveryScope::SelectedOriginals(vec!["00".repeat(16); 129])),
        };
        assert!(TypedRuntimeCommand::Policy { policy }.validate().is_err());
    }

    #[test]
    fn recovery_and_history_codec_is_strict() {
        let local = "01".repeat(16);
        let original = "02".repeat(32);
        let commands = vec![
            TypedRuntimeCommand::Recover {
                command_id: local.clone(),
                original_tx_id_hex: original.clone(),
            },
            TypedRuntimeCommand::History {
                kind: HistoryKind::Operations,
                cursor: Some("03".repeat(32)),
                limit: 32,
            },
        ];
        for command in commands {
            let bytes = serde_json::to_vec(&RuntimeRequest {
                schema: SCHEMA.into(),
                command,
            })
            .expect("fixed schema");
            assert!(decode_request(&bytes).is_ok());
        }
        assert!(
            TypedRuntimeCommand::Recover {
                command_id: local,
                original_tx_id_hex: "02".repeat(16)
            }
            .validate()
            .is_err()
        );
        assert!(
            TypedRuntimeCommand::History {
                kind: HistoryKind::Events,
                cursor: None,
                limit: 33
            }
            .validate()
            .is_err()
        );
        assert!(
            TypedRuntimeCommand::History {
                kind: HistoryKind::Events,
                cursor: Some("00".repeat(16)),
                limit: 1
            }
            .validate()
            .is_err()
        );
        let policy = RuntimePolicy {
            version: 1,
            enabled: true,
            max_candidates_per_root: 1,
            max_fee_per_root: 1,
            aggregate_fee_limit: 1,
            max_active_roots: 1,
            scope: Some(RecoveryScope::SelectedOriginals(vec![original])),
        };
        assert!(TypedRuntimeCommand::Policy { policy }.validate().is_ok());
    }

    #[test]
    fn history_response_has_bounded_typed_private_projection() {
        let mut page = HistoryPagePayload {
            kind: HistoryKind::Events,
            generation: 1,
            items: vec![HistoryEntry::Event {
                sequence: 1,
                event_type: HistoryEventType::Intent,
            }],
            next_cursor: Some("00".repeat(32)),
        };
        assert!(page.valid_for(HistoryKind::Events, 1));
        assert!(!page.valid_for(HistoryKind::Operations, 1));
        page.items.push(HistoryEntry::Event {
            sequence: 1,
            event_type: HistoryEventType::Note,
        });
        assert!(!page.valid_for(HistoryKind::Events, 2));
        page.items.pop();
        page.next_cursor = Some("secret-not-a-cursor".into());
        assert!(!page.valid_for(HistoryKind::Events, 1));
    }

    #[test]
    fn asynchronous_export_has_original_id_and_separate_query_progress() {
        let command = TypedRuntimeCommand::Export {
            command_id: "01".repeat(16),
            path: "/owner-private/archive.age".into(),
        };
        assert!(command.validate().is_ok());
        assert_eq!(
            command.command_id(),
            Some("01010101010101010101010101010101")
        );
        let missing_id = br#"{"schema":"cec-wallet-runtime-ipc-v1","command":{"command":"export","path":"/owner-private/archive.age"}}"#;
        assert!(decode_request(missing_id).is_err());
        assert!(
            TypedRuntimeCommand::Export {
                command_id: "bad".into(),
                path: "/owner-private/archive.age".into()
            }
            .validate()
            .is_err()
        );
        let mut query = RuntimeResponse::new(ResponseStatus::Observed);
        query.command_id = Some("01".repeat(16));
        query.export_progress = Some(ExportProgress::Queued);
        assert!(response_valid(&query, command.command_id(), true, None));
        assert!(!response_valid(&query, command.command_id(), false, None));
        query.export_progress = Some(ExportProgress::Complete);
        assert!(!response_valid(&query, command.command_id(), true, None));
        query.captured_generation = Some(7);
        assert!(response_valid(&query, command.command_id(), true, None));
        query.status = ResponseStatus::Accepted;
        assert!(!response_valid(&query, command.command_id(), true, None));
        query.status = ResponseStatus::Observed;
        query.command_progress = Some(CommandProgress::Spendable);
        assert!(!response_valid(&query, command.command_id(), true, None));
    }

    fn status_fixture() -> StatusPayload {
        StatusPayload {
            generation: 7,
            verified_height: 8192,
            private_scan_height: 8192,
            pending_commands: 0,
            active_recovery_roots: 0,
            policy_enabled: false,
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
    fn status_shape_rejects_missing_guards_and_private_note_fields() {
        let status = status_fixture();
        let mut shape = serde_json::to_value(&status).expect("fixed status shape");
        shape
            .as_object_mut()
            .expect("typed object")
            .remove("seed_only_guard");
        assert!(serde_json::from_value::<StatusPayload>(shape).is_err());
        let mut shape = serde_json::to_value(&status).expect("fixed status shape");
        shape
            .as_object_mut()
            .expect("typed object")
            .insert("amount".into(), serde_json::json!(1));
        assert!(serde_json::from_value::<StatusPayload>(shape).is_err());
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        let mut incoherent = status;
        incoherent.contradiction_guard = true;
        response.payload = Some(incoherent);
        assert!(!response_valid(&response, None, false, None));
    }

    #[test]
    fn immutable_invalidation_event_is_an_explicit_private_history_tag() {
        let entry = HistoryEntry::Event {
            sequence: 1,
            event_type: HistoryEventType::Invalidation,
        };
        let encoded = serde_json::to_vec(&entry).expect("fixed event projection");
        let decoded: HistoryEntry =
            serde_json::from_slice(&encoded).expect("strict event projection");
        assert!(matches!(
            decoded,
            HistoryEntry::Event {
                event_type: HistoryEventType::Invalidation,
                ..
            }
        ));
    }

    #[test]
    fn receive_sync_and_spendability_requests_are_strict_and_bounded() {
        let receive = TypedRuntimeCommand::Receive {
            command_id: "01".repeat(16),
        };
        assert!(receive.validate().is_ok());
        assert!(!receive.control_lane());
        assert!(TypedRuntimeCommand::Sync.control_lane());
        assert!(
            TypedRuntimeCommand::Receive {
                command_id: "01".repeat(32)
            }
            .validate()
            .is_err()
        );
        assert!(
            TypedRuntimeCommand::ReceivedSpendability {
                tx_id_hex: "02".repeat(32)
            }
            .validate()
            .is_ok()
        );
        assert!(
            TypedRuntimeCommand::ReceivedSpendability {
                tx_id_hex: "02".repeat(16)
            }
            .validate()
            .is_err()
        );
        let bytes = serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command: receive,
        })
        .expect("fixed request");
        assert!(decode_request(&bytes).is_ok());
        let text = String::from_utf8(bytes).expect("fixed JSON");
        assert!(
            decode_request(
                text.replace("\"command_id\":", "\"amount\":1,\"command_id\":")
                    .as_bytes()
            )
            .is_err()
        );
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
        observation.owned_output_count = 3;
        assert!(!observation.valid());
    }

    #[test]
    fn receive_address_and_witness_projection_never_become_routine_status() {
        let id = "01".repeat(16);
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(id.clone());
        response.receive_address = Some("transport-only-test-address".into());
        assert!(!response_valid_context(
            &response, None, false, None, false, false
        ));
        assert!(response_valid_context(
            &response,
            Some(&id),
            false,
            None,
            true,
            false
        ));
        assert!(response_valid_context(
            &response,
            Some(&id),
            true,
            None,
            false,
            false
        ));
        response.status = ResponseStatus::Accepted;
        assert!(!response_valid_context(
            &response,
            Some(&id),
            false,
            None,
            true,
            false
        ));
        response.status = ResponseStatus::Observed;
        response.receive_address = None;
        response.received_spendability = Some(ReceivedSpendabilityPayload {
            included: true,
            owned_output_count: 1,
            witness_verified_output_count: 1,
            verified_height: 10,
            private_scan_height: 10,
        });
        assert!(!response_valid_context(
            &response, None, false, None, false, false
        ));
        assert!(response_valid_context(
            &response, None, false, None, false, true
        ));
        response.status = ResponseStatus::Deferred;
        assert!(!response_valid_context(
            &response, None, false, None, false, true
        ));
    }
    #[test]
    fn queued_recovery_reason_codes_are_closed_and_cannot_claim_financial_progress() {
        let id = "01".repeat(16);
        for (code, wire) in [
            (
                ResponseCode::RecoveryPolicyDisabled,
                "RECOVERY_POLICY_DISABLED",
            ),
            (
                ResponseCode::RecoveryScopeExcluded,
                "RECOVERY_SCOPE_EXCLUDED",
            ),
            (
                ResponseCode::RecoveryBudgetExhausted,
                "RECOVERY_BUDGET_EXHAUSTED",
            ),
            (ResponseCode::InsufficientValue, "INSUFFICIENT_VALUE"),
            (
                ResponseCode::ConsolidationRequired,
                "CONSOLIDATION_REQUIRED",
            ),
            (ResponseCode::AuthorityGuarded, "AUTHORITY_GUARDED"),
            (ResponseCode::HistoryNotReady, "HISTORY_NOT_READY"),
        ] {
            assert_eq!(serde_json::to_string(&code).unwrap(), format!("\"{wire}\""));
            let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
            response.error_code = Some(code);
            response.command_id = Some(id.clone());
            let roundtrip: RuntimeResponse =
                serde_json::from_slice(&serde_json::to_vec(&response).unwrap()).unwrap();
            assert!(response_valid(&roundtrip, Some(&id), true, None));
            response.command_id = None;
            assert!(!response_valid(&response, Some(&id), true, None));
            response.command_id = Some(id.clone());
            for progress in [
                CommandProgress::Unknown,
                CommandProgress::Queued,
                CommandProgress::IntentReserved,
                CommandProgress::CheckpointIncluded,
            ] {
                response.command_progress = Some(progress);
                assert!(!response_valid(&response, Some(&id), true, None));
            }
            response.command_progress = None;
            response.transaction_id_hex = Some("01".repeat(32));
            assert!(!response_valid(&response, Some(&id), true, None));
            response.transaction_id_hex = None;
            response.status = ResponseStatus::Observed;
            assert!(!response_valid(&response, Some(&id), true, None));
            // A denied fresh admission has no persisted command association.
            let refused = RuntimeResponse::refused(code);
            assert!(response_valid(&refused, Some(&id), false, None));
        }
        assert!(serde_json::from_str::<ResponseCode>("\"RECOVERY_TIMEOUT_REFUND\"").is_err());
        let old = RuntimeResponse::new(ResponseStatus::Unknown);
        let bytes = serde_json::to_vec(&old).unwrap();
        let decoded: RuntimeResponse = serde_json::from_slice(&bytes).unwrap();
        assert_eq!(bytes, serde_json::to_vec(&decoded).unwrap());
        assert!(decoded.error_code.is_none());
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
    Sync,
    Receive {
        command_id: String,
    },
    ReceivedSpendability {
        tx_id_hex: String,
    },
    Stop,
    Pause,
    Resume,
    /// Public escrow terms and destinations only; secrets remain in the shared
    /// encrypted swap engine. This command authorizes preparation, never funding.
    SwapPrepare {
        command_id: String,
        terms_hex: String,
        claim_address: String,
        refund_address: String,
        amount: u64,
    },
    SwapPrepared {
        command_id: String,
    },
    SwapNative {
        operation: SwapNativeCommand,
    },
    #[cfg(feature = "pndr-send-candidate")]
    ContactPayment {
        operation: crate::pndr_api::Command,
    },
    Recover {
        command_id: String,
        original_tx_id_hex: String,
    },
    History {
        kind: HistoryKind,
        cursor: Option<String>,
        limit: u16,
    },
    CommandStatus {
        command_id: String,
    },
    Policy {
        policy: RuntimePolicy,
    },
    Export {
        command_id: String,
        path: String,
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
            TypedRuntimeCommandWire::Sync => Self::Sync,
            TypedRuntimeCommandWire::Receive { command_id } => Self::Receive { command_id },
            TypedRuntimeCommandWire::ReceivedSpendability { tx_id_hex } => {
                Self::ReceivedSpendability { tx_id_hex }
            }
            TypedRuntimeCommandWire::Stop => Self::Stop,
            TypedRuntimeCommandWire::Pause => Self::Pause,
            TypedRuntimeCommandWire::Resume => Self::Resume,
            TypedRuntimeCommandWire::SwapPrepare {
                command_id,
                terms_hex,
                claim_address,
                refund_address,
                amount,
            } => Self::SwapPrepare {
                command_id,
                terms_hex,
                claim_address,
                refund_address,
                amount,
            },
            TypedRuntimeCommandWire::SwapPrepared { command_id } => {
                Self::SwapPrepared { command_id }
            }
            TypedRuntimeCommandWire::SwapNative { operation } => Self::SwapNative { operation },
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommandWire::ContactPayment { operation } => {
                Self::ContactPayment { operation }
            }
            TypedRuntimeCommandWire::Recover {
                command_id,
                original_tx_id_hex,
            } => Self::Recover {
                command_id,
                original_tx_id_hex,
            },
            TypedRuntimeCommandWire::History {
                kind,
                cursor,
                limit,
            } => Self::History {
                kind,
                cursor,
                limit,
            },
            TypedRuntimeCommandWire::CommandStatus { command_id } => {
                Self::CommandStatus { command_id }
            }
            TypedRuntimeCommandWire::Policy { policy } => Self::Policy { policy },
            TypedRuntimeCommandWire::Export { command_id, path } => {
                Self::Export { command_id, path }
            }
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SwapNativeCommandWire {
    ReceivedSpent {
        context: NativeSwapContext,
        branch: NativeBranch,
        ordinary_txid: [u8; 32],
    },
    Observe {
        context: NativeSwapContext,
    },
    Prepare {
        context: NativeSwapContext,
        action: cec_swap_core::adapter::Action,
        intent: [u8; 32],
        signer: cec_swap_core::adapter::SignerRef,
        secret_b64: Option<String>,
        #[serde(default)]
        funding_valid_until: Option<u64>,
        #[serde(default)]
        disclosure_valid_until: Option<u64>,
    },
    Validate {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
    },
    Submit {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
        #[serde(default)]
        funding_valid_until: Option<u64>,
        #[serde(default)]
        disclosure_valid_until: Option<u64>,
    },
    /// Explicit owner-local authorization of the original native funding effect.
    /// A timestamp only tightens the independently checked signed safety policy.
    AuthorizeFunding {
        context: NativeSwapContext,
        effect: cec_swap_core::adapter::PreparedEffect,
        intent: [u8; 32],
        funding_valid_until: u64,
    },
    /// Versioned authenticated evidence; the historical seconds-only response is unchanged.
    ObservePublic {
        context: NativeSwapContext,
    },
}
impl<'de> Deserialize<'de> for SwapNativeCommand {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let external = lossless_tagged_json(deserializer, "operation")?;
        let wire: SwapNativeCommandWire =
            serde_json::from_str(&external).map_err(serde::de::Error::custom)?;
        Ok(match wire {
            SwapNativeCommandWire::ReceivedSpent {
                context,
                branch,
                ordinary_txid,
            } => Self::ReceivedSpent {
                context,
                branch,
                ordinary_txid,
            },
            SwapNativeCommandWire::Observe { context } => Self::Observe { context },
            SwapNativeCommandWire::ObservePublic { context } => Self::ObservePublic { context },
            SwapNativeCommandWire::Prepare {
                context,
                action,
                intent,
                signer,
                secret_b64,
                funding_valid_until,
                disclosure_valid_until,
            } => Self::Prepare {
                context,
                action,
                intent,
                signer,
                secret_b64,
                funding_valid_until,
                disclosure_valid_until,
            },
            SwapNativeCommandWire::Validate { context, effect } => {
                Self::Validate { context, effect }
            }
            SwapNativeCommandWire::Submit {
                context,
                effect,
                funding_valid_until,
                disclosure_valid_until,
            } => Self::Submit {
                context,
                effect,
                funding_valid_until,
                disclosure_valid_until,
            },
            SwapNativeCommandWire::AuthorizeFunding {
                context,
                effect,
                intent,
                funding_valid_until,
            } => Self::AuthorizeFunding {
                context,
                effect,
                intent,
                funding_valid_until,
            },
        })
    }
}

#[derive(Deserialize)]
#[serde(rename_all = "snake_case", deny_unknown_fields)]
enum SwapNativeResponseWire {
    ReceivedSpent {
        lock_id: [u8; 32],
        branch: NativeBranch,
        ordinary_txid: [u8; 32],
        owned_outputs: u8,
        spendable_outputs: u8,
        consumed_by_ordinary_tx: u8,
        ordinary_included: bool,
        release_height: u64,
        release_index: u32,
        release_first_position: u64,
        checkpoint: cec_swap_core::adapter::Cursor,
    },
    Observation {
        state: cec_swap_core::adapter::LegState,
        cursor: cec_swap_core::adapter::Cursor,
        common_now_latest: u64,
        common_now_earliest: u64,
    },
    Prepared {
        effect: cec_swap_core::adapter::PreparedEffect,
    },
    Validated,
    Queued {
        receipt: cec_swap_core::adapter::Receipt,
    },
    ObservationPublic {
        version: u32,
        evidence: cec_swap_core::public_policy::CecVerifiedEvidence,
        common_now_latest: u64,
    },
}
impl<'de> Deserialize<'de> for SwapNativeResponse {
    fn deserialize<D: serde::Deserializer<'de>>(
        deserializer: D,
    ) -> std::result::Result<Self, D::Error> {
        let external = lossless_tagged_json(deserializer, "result")?;
        let wire: SwapNativeResponseWire =
            serde_json::from_str(&external).map_err(serde::de::Error::custom)?;
        Ok(match wire {
            SwapNativeResponseWire::ReceivedSpent {
                lock_id,
                branch,
                ordinary_txid,
                owned_outputs,
                spendable_outputs,
                consumed_by_ordinary_tx,
                ordinary_included,
                release_height,
                release_index,
                release_first_position,
                checkpoint,
            } => Self::ReceivedSpent {
                lock_id,
                branch,
                ordinary_txid,
                owned_outputs,
                spendable_outputs,
                consumed_by_ordinary_tx,
                ordinary_included,
                release_height,
                release_index,
                release_first_position,
                checkpoint,
            },
            SwapNativeResponseWire::Observation {
                state,
                cursor,
                common_now_latest,
                common_now_earliest,
            } => Self::Observation {
                state,
                cursor,
                common_now_latest,
                common_now_earliest,
            },
            SwapNativeResponseWire::ObservationPublic {
                version,
                evidence,
                common_now_latest,
            } => Self::ObservationPublic {
                version,
                evidence,
                common_now_latest,
            },
            SwapNativeResponseWire::Prepared { effect } => Self::Prepared { effect },
            SwapNativeResponseWire::Validated => Self::Validated,
            SwapNativeResponseWire::Queued { receipt } => Self::Queued { receipt },
        })
    }
}

#[cfg(test)]
mod lossless_native_codec_tests {
    use super::*;
    use cec_swap_core::adapter::{Action, PreparedEffect, SignerRef, SignerScheme};

    use cec_swap_core::terms::{
        Agreement, DeadlinePolicy, ExternalNetwork, FeePolicy, Role, SignedAgreement,
    };
    fn codec_agreement() -> Agreement {
        let epoch = 1_800_000_000;
        Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [1; 32],
            cec_network: [2; 32],
            cec_configuration: [3; 32],
            native_suite: 1,
            native_profile: [4; 32],
            external: ExternalNetwork::Bitcoin {
                genesis: hex::decode(
                    "06226e46111a0b59caaf126043eb5bbf28c34f3a5e332a1fc7b2b73cf188910f",
                )
                .unwrap()
                .try_into()
                .unwrap(),
                script_template: [4; 32],
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: u128::MAX,
            external_min_receive: u128::MAX - 1,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: u128::MAX,
                external_claim_max: u128::MAX,
                external_refund_max: u128::MAX,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![1; 43],
            cec_refund_destination: vec![2; 43],
            external_claim_destination: vec![3; 22],
            external_refund_destination: vec![4; 22],
            hashlock: [7; 32],
            cec_expiry: epoch + 500,
            cec_activation_cutoff: epoch + 100,
            cec_minimum_remaining: 200,
            cec_fee_policy: [5; 32],
            external_expiry: epoch + 200,
            quote_expiry: epoch + 100,
            confirmation_policy: [5; 32],
            deadlines: DeadlinePolicy {
                cec_refund_earliest: epoch + 498,
                external_refund_earliest: epoch + 199,
                external_refund_latest: epoch + 231,
                external_resolution_budget: 30,
                secret_observation_budget: 10,
                cec_claim_budget: 20,
                cec_recovery_budget: 20,
                external_claim_budget: 10,
                safety_margin: 5,
                max_observation_age: 10,
                cec_clock_lag_max: 60,
                external_clock_lag_max: 30,
                clock_uncertainty: 1,
                latest_new_exposure: epoch + 180,
            },
            nonce: [6; 32],
            cec_identity: [8; 32],
            external_identity: [9; 32],
            adapter_version: 1,
        }
    }
    #[test]
    fn native_signed_context_full_u128_request_is_lossless_and_closed() {
        let mut agreement = codec_agreement();
        let cec = ed25519_dalek::SigningKey::from_bytes(&[41; 32]);
        let external = ed25519_dalek::SigningKey::from_bytes(&[42; 32]);
        agreement.cec_identity = cec.verifying_key().to_bytes();
        agreement.external_identity = external.verifying_key().to_bytes();
        let quote = SignedAgreement::sign(agreement.clone(), &cec, &external).unwrap();
        let request = RuntimeRequest {
            schema: SCHEMA.into(),
            command: TypedRuntimeCommand::SwapNative {
                operation: SwapNativeCommand::Observe {
                    context: NativeSwapContext {
                        agreement,
                        quote,
                        role: Role::ExternalContributor,
                        lock_b64: cec_api::encode(&vec![0; cec_crypto::swap::SWAP_LOCK_BYTES]),
                        salt_b64: cec_api::encode(&[1; 32]),
                    },
                },
            },
        };
        let raw = Zeroizing::new(serde_json::to_vec(&request).unwrap());
        // decode_request validates whole signed agreement/context before data
        // reaches actor; the zero lock is codec-only and grants no native proof.
        let decoded = decode_request(&raw).unwrap();
        let TypedRuntimeCommand::SwapNative {
            operation: SwapNativeCommand::Observe { context },
        } = &decoded.command
        else {
            panic!("CODEC_NATIVE_VARIANT");
        };
        assert_eq!(context.agreement.external_gross, u128::MAX);
        assert_eq!(context.agreement.fees.external_funding_max, u128::MAX);
        assert_eq!(
            context.quote.verify().unwrap(),
            context.agreement.digest().unwrap()
        );
        assert_eq!(
            serde_json::to_vec(&decoded).unwrap().as_slice(),
            raw.as_slice()
        );
        let text = Zeroizing::new(String::from_utf8(raw.to_vec()).unwrap());
        assert!(
            decode_request(
                text.replace("\"operation\":", "\"operation\":\"observe\",\"operation\":")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            decode_request(
                text.replace(
                    "\"external_gross\":",
                    "\"external_gross\":1,\"external_gross\":"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(
            decode_request(
                text.replace("\"external_gross\":", "\"unknown\":1,\"external_gross\":")
                    .as_bytes()
            )
            .is_err()
        );
        assert!(
            decode_request(
                text.replace(
                    &u128::MAX.to_string(),
                    "340282366920938463463374607431768211456"
                )
                .as_bytes()
            )
            .is_err()
        );
        assert!(decode_request(text.replace(&u128::MAX.to_string(), "1e38").as_bytes()).is_err());
        assert!(decode_request(text.replace(&u128::MAX.to_string(), "-1").as_bytes()).is_err());
    }
    #[test]
    fn native_effect_u128_round_trip_rejects_duplicate_unknown_and_malformed() {
        // Codec-only data, deliberately no native lock or monetary authority.
        let effect = PreparedEffect {
            action: Action::ClaimCec,
            agreement_digest: [1; 32],
            adapter_version: 1,
            payload: vec![2; 32],
            payload_digest: [3; 32],
            signer: SignerRef {
                provider: "test-codec".into(),
                key_reference: "codec".into(),
                scheme: SignerScheme::CecNative,
            },
            fee: u128::MAX,
            replacement_of: None,
        };
        let response = SwapNativeResponse::Prepared { effect };
        let bytes = serde_json::to_vec(&response).unwrap();
        let decoded: SwapNativeResponse = serde_json::from_slice(&bytes).unwrap();
        let SwapNativeResponse::Prepared { effect } = decoded else {
            panic!("CODEC_VARIANT");
        };
        assert_eq!(effect.fee, u128::MAX);
        assert_eq!(
            serde_json::to_vec(&SwapNativeResponse::Prepared { effect }).unwrap(),
            bytes
        );
        let text = String::from_utf8(bytes).unwrap();
        assert!(
            serde_json::from_str::<SwapNativeResponse>(
                &text.replace("\"result\":", "\"result\":\"prepared\",\"result\":")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(
                &text.replace("\"effect\":", "\"unknown\":1,\"effect\":")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(
                &text.replace("\"fee\":", "\"fee\":1,\"fee\":")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(&text.replace(
                &u128::MAX.to_string(),
                "340282366920938463463374607431768211456"
            ))
            .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(
                &text.replace(&u128::MAX.to_string(), "1.5")
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(&text.replace(&u128::MAX.to_string(), "-1"))
                .is_err()
        );
        assert!(
            serde_json::from_str::<SwapNativeResponse>(
                &text.replace(&u128::MAX.to_string(), "\"1\"")
            )
            .is_err()
        );
    }

    #[test]
    fn obsolete_raw_address_payment_commands_are_unsupported() {
        for command in ["send", "prepare", "release"] {
            let mut raw = serde_json::json!({"schema": SCHEMA, "command": {
                "command":command, "command_id":"11".repeat(16),
            }});
            if command != "release" {
                raw["command"]["address"] = serde_json::json!("removed-predecessor-address");
                raw["command"]["amount"] = serde_json::json!(1);
            }
            assert!(decode_request(&serde_json::to_vec(&raw).unwrap()).is_err());
        }
    }
    #[test]
    fn typed_request_raw_dispatch_preserves_closed_wire_and_bounds() {
        for command in [
            TypedRuntimeCommand::Status,
            TypedRuntimeCommand::Recover {
                command_id: "01".repeat(16),
                original_tx_id_hex: "11".repeat(32),
            },
        ] {
            let request = RuntimeRequest {
                schema: SCHEMA.into(),
                command,
            };
            let bytes = serde_json::to_vec(&request).unwrap();
            let decoded: RuntimeRequest = serde_json::from_slice(&bytes).unwrap();
            assert_eq!(serde_json::to_vec(&decoded).unwrap(), bytes);
        }
        for raw in [
            r#"{"command":"status","command":"stop"}"#,
            r#"{"command":"status","unknown":1}"#,
            r#"{"command":"send","command_id":"a","command_id":"b","address":"c","amount":1}"#,
            r#"{"command":"not_a_command"}"#,
            r#"{"command":1}"#,
        ] {
            assert!(serde_json::from_str::<TypedRuntimeCommand>(raw).is_err());
        }
        let huge = format!(
            "{{\"command\":\"status\",\"unknown\":\"{}\"}}",
            "x".repeat(MAX_FRAME)
        );
        assert!(serde_json::from_str::<TypedRuntimeCommand>(&huge).is_err());
    }
}

#[cfg(test)]
mod public_native_codec_tests {
    use super::*;
    use cec_swap_core::adapter::{Cursor, LegState};
    #[test]
    fn public_native_response_is_versioned_and_never_upgrades_legacy_seconds() {
        let cursor = Cursor {
            height: 2,
            block_hash: [1; 32],
            parent_hash: [2; 32],
            native_time: 100,
            undo_digest: [3; 32],
        };
        let historical = SwapNativeResponse::Observation {
            state: LegState::Unfunded,
            cursor: cursor.clone(),
            common_now_latest: 101,
            common_now_earliest: 100,
        };
        let raw = serde_json::to_vec(&historical).unwrap();
        assert!(matches!(
            serde_json::from_slice::<SwapNativeResponse>(&raw).unwrap(),
            SwapNativeResponse::Observation { .. }
        ));
        let evidence = crate::swap_native::native_public_evidence(
            LegState::Unfunded,
            cursor,
            cec_core::block_context::ConsensusTime {
                seconds: 100,
                nanos: 19,
            },
            [[4; 32], [5; 32]],
            false,
            101,
        )
        .unwrap();
        let response = SwapNativeResponse::ObservationPublic {
            version: 2,
            evidence,
            common_now_latest: 101,
        };
        let raw = serde_json::to_vec(&response).unwrap();
        let decoded = serde_json::from_slice::<SwapNativeResponse>(&raw).unwrap();
        assert!(
            matches!(decoded, SwapNativeResponse::ObservationPublic { version: 2, ref evidence, .. }
            if evidence.time.nanoseconds == 19 && !evidence.recipient_spendable)
        );
        let mut omitted: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        omitted["evidence"]["time"]
            .as_object_mut()
            .unwrap()
            .remove("nanoseconds");
        assert!(serde_json::from_value::<SwapNativeResponse>(omitted).is_err());
        let mut wrong: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        wrong["result"] = serde_json::json!("observation");
        assert!(serde_json::from_value::<SwapNativeResponse>(wrong).is_err());
    }
}
