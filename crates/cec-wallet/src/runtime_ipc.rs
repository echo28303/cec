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

pub const SCHEMA: &str = "cec-wallet-runtime-ipc-v1";
pub const MAX_FRAME: usize = 64 * 1024;
pub const MAX_RESPONSE: usize = 64 * 1024;
pub const NORMAL_CAPACITY: usize = 256;
pub const CONTROL_CAPACITY: usize = 8;
pub const EMERGENCY_CAPACITY: usize = 8;
const FRAME_WAIT: Duration = Duration::from_millis(800);
const ACTOR_WAIT: Duration = Duration::from_millis(800);
const RESPONSE_WAIT: Duration = Duration::from_millis(200);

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

#[derive(Clone, Serialize, Deserialize)]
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
    Send {
        command_id: String,
        address: String,
        amount: u64,
    },
    Prepare {
        command_id: String,
        address: String,
        amount: u64,
    },
    Release {
        command_id: String,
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
            Self::Send { command_id, .. }
            | Self::Prepare { command_id, .. }
            | Self::Release { command_id }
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
            Self::Send {
                command_id,
                address,
                amount,
            }
            | Self::Prepare {
                command_id,
                address,
                amount,
            } => {
                hex_id(command_id, 32)
                    && !address.is_empty()
                    && address.len() <= 512
                    && !address.chars().any(char::is_control)
                    && *amount > 0
            }
            Self::CommandStatus { command_id }
            | Self::Release { command_id }
            | Self::Receive { command_id } => hex_id(command_id, 32),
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
        || path.as_os_str().as_bytes().len() > 100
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
        let listener = UnixListener::bind(path).map_err(|_| IpcError::AlreadyBound)?;
        let metadata = fs::symlink_metadata(path).map_err(|_| IpcError::Io)?;
        let owned = Self {
            path: path.into(),
            dev: metadata.dev(),
            ino: metadata.ino(),
        };
        fs::set_permissions(path, Permissions::from_mode(0o600))
            .map_err(|_| IpcError::Permissions)?;
        listener.set_nonblocking(true).map_err(|_| IpcError::Io)?;
        Ok((owned, listener))
    }
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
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

fn connect_before(path: &Path) -> Result<UnixStream> {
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
    for (target, byte) in address.sun_path.iter_mut().zip(path.as_os_str().as_bytes()) {
        *target = *byte as libc::c_char;
    }
    let connected = unsafe {
        libc::connect(
            fd,
            (&address as *const libc::sockaddr_un).cast(),
            std::mem::size_of::<libc::sockaddr_un>() as libc::socklen_t,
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
    Ok(stream)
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
    let explicit_query = matches!(request.command, TypedRuntimeCommand::CommandStatus { .. });
    let receive = matches!(request.command, TypedRuntimeCommand::Receive { .. });
    let spendability = matches!(
        request.command,
        TypedRuntimeCommand::ReceivedSpendability { .. }
    );
    let sender = if matches!(request.command, TypedRuntimeCommand::Stop) {
        &channels.emergency
    } else if control {
        &channels.control
    } else {
        &channels.normal
    };
    let (reply, response) = mpsc::sync_channel(1);
    let message = ActorMessage {
        command: request.command,
        reply,
    };
    let result = match sender.try_send(message) {
        Ok(()) => response
            .recv_timeout(ACTOR_WAIT)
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
    let mut stream = connect_before(&endpoint)?;
    authenticate(&stream)?;
    let id = command.id();
    let history = command.history_request();
    let explicit_query = matches!(command, TypedRuntimeCommand::CommandStatus { .. });
    let receive = matches!(command, TypedRuntimeCommand::Receive { .. });
    let spendability = matches!(command, TypedRuntimeCommand::ReceivedSpendability { .. });
    let bytes = serde_json::to_vec(&RuntimeRequest {
        schema: SCHEMA.into(),
        command,
    })
    .map_err(|_| IpcError::InvalidFrame)?;
    if bytes.len() > MAX_FRAME {
        return Err(IpcError::InvalidFrame);
    }
    if write_frame(&mut stream, &bytes).is_err()
        || stream.shutdown(std::net::Shutdown::Write).is_err()
    {
        return Ok(RuntimeResponse::unknown(id));
    }
    // Server frame+actor waits can each consume 800ms. This response read still
    // has a fixed whole-frame deadline below two seconds, including queue delay.
    let response =
        read_frame_with_wait(&mut stream, MAX_RESPONSE, true, Duration::from_millis(1800))
            .and_then(|bytes| {
                serde_json::from_slice::<RuntimeResponse>(&bytes)
                    .map_err(|_| IpcError::InvalidFrame)
            });
    match response {
        Ok(response)
            if response_valid_context(
                &response,
                id.as_deref(),
                explicit_query,
                history,
                receive,
                spendability,
            ) =>
        {
            Ok(response)
        }
        _ => Ok(RuntimeResponse::unknown(id)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::AtomicU64;

    static DIRECTORY_SEQUENCE: AtomicU64 = AtomicU64::new(0);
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
        TypedRuntimeCommand::Send {
            command_id: "0123456789abcdef0123456789abcdef".into(),
            address: "transport-only-test-data".into(),
            amount: 1,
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
            assert!(status
                .reply
                .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                .is_ok());
            let stop = emergency
                .recv_timeout(Duration::from_secs(2))
                .expect("emergency delivery");
            assert!(matches!(stop.command, TypedRuntimeCommand::Stop));
            assert!(stop
                .reply
                .try_send(RuntimeResponse::new(ResponseStatus::Stopped))
                .is_ok());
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
        assert!(fs::symlink_metadata(&endpoint)
            .expect("retained symlink")
            .file_type()
            .is_symlink());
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
            assert!(channels
                .normal
                .try_send(ActorMessage {
                    command: send(),
                    reply
                })
                .is_ok());
        }
        let _server = UnixServer::bind(&directory.socket(), channels).expect("bind");
        let response = call(&directory.socket(), send()).expect("bounded normal call");
        assert!(matches!(response.status, ResponseStatus::Deferred));
        let actor = thread::spawn(move || {
            let status = control
                .recv_timeout(Duration::from_secs(2))
                .expect("reserved status");
            assert!(status
                .reply
                .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                .is_ok());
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
            assert!(status
                .reply
                .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                .is_ok());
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
        assert!(decode_request(
            &String::from_utf8_lossy(good)
                .replace("\"max_fee_per_root\":10", "\"max_fee_per_root\":1.5")
                .into_bytes()
        )
        .is_err());
        assert!(decode_request(
            &String::from_utf8_lossy(good)
                .replace("\"version\":1", "\"version\":1,\"version\":2")
                .into_bytes()
        )
        .is_err());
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
    fn prepared_release_recovery_and_history_codec_is_strict() {
        let local = "01".repeat(16);
        let original = "02".repeat(32);
        let commands = vec![
            TypedRuntimeCommand::Prepare {
                command_id: local.clone(),
                address: "transport-only-test-data".into(),
                amount: 1,
            },
            TypedRuntimeCommand::Release {
                command_id: local.clone(),
            },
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
        assert!(TypedRuntimeCommand::Recover {
            command_id: local,
            original_tx_id_hex: "02".repeat(16)
        }
        .validate()
        .is_err());
        assert!(TypedRuntimeCommand::History {
            kind: HistoryKind::Events,
            cursor: None,
            limit: 33
        }
        .validate()
        .is_err());
        assert!(TypedRuntimeCommand::History {
            kind: HistoryKind::Events,
            cursor: Some("00".repeat(16)),
            limit: 1
        }
        .validate()
        .is_err());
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
        assert!(TypedRuntimeCommand::Export {
            command_id: "bad".into(),
            path: "/owner-private/archive.age".into()
        }
        .validate()
        .is_err());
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
        assert!(TypedRuntimeCommand::Receive {
            command_id: "01".repeat(32)
        }
        .validate()
        .is_err());
        assert!(TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: "02".repeat(32)
        }
        .validate()
        .is_ok());
        assert!(TypedRuntimeCommand::ReceivedSpendability {
            tx_id_hex: "02".repeat(16)
        }
        .validate()
        .is_err());
        let bytes = serde_json::to_vec(&RuntimeRequest {
            schema: SCHEMA.into(),
            command: receive,
        })
        .expect("fixed request");
        assert!(decode_request(&bytes).is_ok());
        let text = String::from_utf8(bytes).expect("fixed JSON");
        assert!(decode_request(
            text.replace("\"command_id\":", "\"amount\":1,\"command_id\":")
                .as_bytes()
        )
        .is_err());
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
