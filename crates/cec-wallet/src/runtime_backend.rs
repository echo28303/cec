//! Production native binding of the serialized actor to the rooted WalletV2.
//! No mock evaluator, remote status assertion or caller-provided root grants
//! monetary authority. Only native wallet checks and CompletedReplay do so.
#[cfg(test)]
#[path = "runtime_backend_fairness_tests.rs"]
mod runtime_backend_fairness_tests;
#[path = "swap_runtime_actor.rs"]
mod swap_runtime_actor;
use swap_runtime_actor::native_latest_time;
pub(crate) use swap_runtime_actor::{
    mark_restored_native_funding_uncertain, mark_restored_swap_role_uncertain,
};

use crate::{
    PaymentRequest, WalletError,
    indexed_store::{Cursor, ExportReport, FrozenExport},
    runtime_actor::{
        ActorError, Apply, Backend, DeferReason, JobTicket, Pool, WorkJob, WorkerError,
        WorkerResult,
    },
    runtime_history::{self, HistoryConfig, HistoryWork},
    runtime_ipc::{
        CommandProgress, ExportProgress, HistoryCurrentState, HistoryEntry, HistoryEventType,
        HistoryKind, HistoryPagePayload, ReceivedSpendabilityPayload, RecoveryScope, ResponseCode,
        ResponseStatus, RuntimePolicy, RuntimeRequest, RuntimeResponse, StatusPayload, SyncPhase,
        TypedRuntimeCommand,
    },
    wallet_store::{self, EventData, HistoryItem},
    wallet_v2::{
        CommandStatus, ProofIntent, ProofResult, ReservedSend, RuntimeReplayScan, SwapProofIntent,
        SwapProofResult, WalletV2,
    },
};
use cec_abci::{
    genesis::ApplicationGenesis,
    incremental::{CompletedReplay, ReplayStart, VerifiedIncremental},
};
use cec_api::{
    ArtifactKind, Request,
    http::{post_blocking, post_blocking_guarded},
};
use cec_core::Id;
use cec_crypto::NativeCrypto;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, VecDeque},
    net::SocketAddr,
    path::{Path, PathBuf},
    sync::{
        Arc, Mutex,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const SCHEMA: &str = "cec-wallet-runtime-backend-v1";
const META_KEY: &[u8] = b"meta";
const ACTIVE_PREFIX: &[u8] = b"active/";
const COMMAND_PREFIX: &[u8] = b"command/";
const BUDGET_PREFIX: &[u8] = b"budget/";
// Separate encrypted DATA preserves the strict legacy CommandRow shape.
const RECOVERY_REASON_PREFIX: &[u8] = b"recovery-reason/";
const RECOVERY_REASON_SCHEMA: &str = "cec-wallet-queued-recovery-reason-v1";
const MAX_ACTIVE: u32 = 256;
const MAX_INFLIGHT: usize = 8;
const MAX_TOKENS: usize = 32;
const MAX_RECORD: usize = 16384;
const PAGE: usize = 32;
const MAX_SYNC_BLOCKS: u64 = 2048;
const SYNC_INTERVAL_MS: u64 = 1000;
const MAX_REOPEN_BACKOFF_MS: u64 = 30_000;

/// Paths are pinned public inputs. Native HTTP uses an explicit development
/// endpoint or an enrolled private selection; recovery scheduling policy still
/// requires its existing explicit durable command.
pub(crate) struct RuntimeBackendConfig {
    pub endpoints: Vec<SocketAddr>,
    pub private_network: Option<Arc<crate::private_network::CheckedSelection>>,
    pub rpc_timeout: Duration,
    pub job_timeout: Duration,
    pub max_response: usize,
    pub max_sync_blocks: u64,
    pub genesis: Arc<ApplicationGenesis>,
    pub observer: PathBuf,
    pub engine_genesis: PathBuf,
    pub block_cache: PathBuf,
    pub public_pages: PathBuf,
}
impl RuntimeBackendConfig {
    fn validate(&self) -> Result<(), ActorError> {
        if self.endpoints.is_empty()
            || self
                .private_network
                .as_ref()
                .is_some_and(|selection| !selection.matches_genesis(&self.genesis))
            || self.endpoints.len() > 32
            || self
                .endpoints
                .iter()
                .any(|e| !e.ip().is_loopback() || e.port() == 0)
            || self.rpc_timeout.is_zero()
            || self.rpc_timeout > Duration::from_secs(30)
            || self.job_timeout < self.rpc_timeout
            || self.job_timeout > Duration::from_secs(1800)
            || self.max_response < cec_crypto::PAYMENT_BYTES
            || self.max_response > 64 * 1024 * 1024
            || !(1..=MAX_SYNC_BLOCKS).contains(&self.max_sync_blocks)
            || [
                &self.observer,
                &self.engine_genesis,
                &self.block_cache,
                &self.public_pages,
            ]
            .iter()
            .any(|p| !p.is_absolute())
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
    fn post(
        &self,
        address: SocketAddr,
        request: &Request,
        max_response: usize,
        timeout: Duration,
    ) -> cec_api::Result<cec_api::Response> {
        match &self.private_network {
            Some(selection) => selection.post(request, max_response, timeout),
            None => post_blocking(address, request, max_response, timeout),
        }
    }
    fn post_guarded<F: FnMut() -> cec_api::Result<()>>(
        &self,
        address: SocketAddr,
        request: &Request,
        max_response: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<cec_api::Response> {
        match &self.private_network {
            Some(selection) => selection.post_guarded(request, max_response, timeout, guard),
            None => post_blocking_guarded(address, request, max_response, timeout, guard),
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Scheduler {
    schema: String,
    network: Id,
    profile: Id,
    wallet: Id,
    paused: bool,
    policy: RuntimePolicy,
    cursor: Option<Vec<u8>>,
    endpoint_cursor: u16,
    next_generation: u64,
    active: u32,
    active_recovery_roots: u16,
    reserved_recovery_fee: u64,
    sync_after_ms: u64,
    discovery_cursor: Option<Id>,
    discovery_after_ms: u64,
    control_cursor: Option<Id>,
    control_after_ms: u64,
    #[serde(default)]
    swap_cursor: Option<Id>,
    #[serde(default)]
    swap_after_ms: u64,
    #[serde(default)]
    swap_network_active: u16,
    #[serde(default)]
    native_queue_cursor: Option<Id>,
}
impl Scheduler {
    fn fresh(network: Id, profile: Id, wallet: Id) -> Self {
        Self {
            schema: SCHEMA.into(),
            network,
            profile,
            wallet,
            paused: false,
            policy: RuntimePolicy {
                version: 1,
                enabled: false,
                max_candidates_per_root: 0,
                max_fee_per_root: 0,
                aggregate_fee_limit: 0,
                max_active_roots: 0,
                scope: None,
            },
            cursor: None,
            endpoint_cursor: 0,
            next_generation: 0,
            active: 0,
            active_recovery_roots: 0,
            reserved_recovery_fee: 0,
            sync_after_ms: 0,
            discovery_cursor: None,
            discovery_after_ms: 0,
            control_cursor: None,
            control_after_ms: 0,
            swap_cursor: None,
            swap_after_ms: 0,
            swap_network_active: 0,
            native_queue_cursor: None,
        }
    }
    fn check(&self, network: Id, profile: Id, wallet: Id) -> Result<(), ActorError> {
        if self.schema != SCHEMA
            || self.network != network
            || self.profile != profile
            || self.wallet != wallet
            || self.active > MAX_ACTIVE
            || self.swap_network_active > 128
            || self
                .cursor
                .as_ref()
                .is_some_and(|v| v.len() != ACTIVE_PREFIX.len() + 32)
        {
            return Err(ActorError::Backend);
        }
        check_policy(&self.policy)?;
        Ok(())
    }
    fn rebase_boot(&mut self, boot: u64) -> Result<(), ActorError> {
        self.sync_after_ms = rebase_deadline(self.sync_after_ms, boot, SYNC_INTERVAL_MS)?;
        self.discovery_after_ms = rebase_deadline(self.discovery_after_ms, boot, 250)?;
        self.control_after_ms = rebase_deadline(self.control_after_ms, boot, 1000)?;
        self.swap_after_ms = rebase_deadline(self.swap_after_ms, boot, 1000)?;
        Ok(())
    }
    fn generation(&mut self) -> Result<u64, ActorError> {
        self.next_generation = self
            .next_generation
            .checked_add(1)
            .ok_or(ActorError::Counter)?;
        Ok(self.next_generation)
    }
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum AssociationKind {
    Send,
    Prepare,
    Recover,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Association {
    schema: String,
    local_id: [u8; 16],
    kind: AssociationKind,
    address: Option<String>,
    amount: Option<u64>,
    original: Option<Id>,
}
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum Stage {
    Queued,
    Reserved,
    Outbox,
    AuthenticatedFinal,
    CheckpointIncluded,
    Spendable,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct CommandRow {
    association: Association,
    payload_hash: Id,
    intent: Id,
    stage: Stage,
    released: bool,
    tx: Option<Id>,
    generation: u64,
    failures: u8,
    retry_after_ms: u64,
    #[serde(default)]
    retry_epoch: Id,
    fee_reserved: u64,
    charged: bool,
    /// A retained request awaiting backing, never an authorized proof intent.
    #[serde(default)]
    capacity_deferred: bool,
}
impl CommandRow {
    fn check(&self, meta: &Scheduler) -> Result<(), ActorError> {
        if self.association.schema != SCHEMA
            || self.intent
                != expand_command(
                    &meta.network,
                    &meta.profile,
                    &meta.wallet,
                    &self.association.local_id,
                )
            || self.payload_hash != association_hash(&self.association)?
            || self
                .association
                .address
                .as_ref()
                .is_some_and(|a| a.is_empty() || a.len() > 512)
            || (self.association.kind == AssociationKind::Recover)
                != (self.association.original.is_some())
            || match self.association.kind {
                AssociationKind::Recover => {
                    self.association.address.is_some() || self.association.amount.is_some()
                }
                AssociationKind::Send | AssociationKind::Prepare => {
                    self.association.address.is_none()
                        || self.association.amount.is_none()
                        || self.association.amount == Some(0)
                }
            }
            || (matches!(
                self.stage,
                Stage::Outbox
                    | Stage::AuthenticatedFinal
                    | Stage::CheckpointIncluded
                    | Stage::Spendable
            ) && self.tx.is_none())
            || (self.capacity_deferred
                && (self.association.kind != AssociationKind::Recover
                    || self.stage != Stage::Queued
                    || self.tx.is_some()
                    || self.charged
                    || self.fee_reserved != 0))
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
    fn defer_capacity(&mut self) -> Result<(), ActorError> {
        if self.association.kind != AssociationKind::Recover
            || self.stage != Stage::Queued
            || self.tx.is_some()
            || self.charged
            || self.fee_reserved != 0
        {
            return Err(ActorError::Backend);
        }
        self.capacity_deferred = true;
        Ok(())
    }
    fn rebase_retry(&mut self, boot: u64, epoch: Id) -> Result<(), ActorError> {
        if self.retry_epoch != epoch {
            self.retry_after_ms =
                rebase_deadline(self.retry_after_ms, boot, MAX_REOPEN_BACKOFF_MS)?;
            self.retry_epoch = epoch;
        }
        Ok(())
    }
    fn observe_authenticated_final(&mut self) {
        if !matches!(self.stage, Stage::CheckpointIncluded | Stage::Spendable) {
            self.stage = Stage::AuthenticatedFinal;
        }
    }
    fn progress(&self) -> CommandProgress {
        match self.stage {
            Stage::Queued => CommandProgress::Queued,
            Stage::Reserved => CommandProgress::IntentReserved,
            Stage::Outbox if self.released => CommandProgress::Released,
            Stage::Outbox => CommandProgress::ProvedHeld,
            Stage::AuthenticatedFinal => CommandProgress::AuthenticatedFinal,
            Stage::CheckpointIncluded => CommandProgress::CheckpointIncluded,
            Stage::Spendable => CommandProgress::Spendable,
        }
    }
}
/// Scheduling observation only; never an intent, refund or monetary outcome.
#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum RecoveryReason {
    Clear,
    PolicyDisabled,
    ScopeExcluded,
    BudgetExhausted,
    InsufficientValue,
    ConsolidationRequired,
    AuthorityGuarded,
    HistoryNotReady,
}
impl RecoveryReason {
    fn code(self) -> Option<ResponseCode> {
        match self {
            Self::Clear => None,
            Self::PolicyDisabled => Some(ResponseCode::RecoveryPolicyDisabled),
            Self::ScopeExcluded => Some(ResponseCode::RecoveryScopeExcluded),
            Self::BudgetExhausted => Some(ResponseCode::RecoveryBudgetExhausted),
            Self::InsufficientValue => Some(ResponseCode::InsufficientValue),
            Self::ConsolidationRequired => Some(ResponseCode::ConsolidationRequired),
            Self::AuthorityGuarded => Some(ResponseCode::AuthorityGuarded),
            Self::HistoryNotReady => Some(ResponseCode::HistoryNotReady),
        }
    }
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct QueuedRecoveryReason {
    schema: String,
    intent: Id,
    payload_hash: Id,
    // Required closed enum: omission is corruption, not an implicit Clear.
    reason: RecoveryReason,
}
impl QueuedRecoveryReason {
    fn new(row: &CommandRow, reason: RecoveryReason) -> Result<Self, ActorError> {
        if !queued_reason_shape(row) || !reason_matches_association(row, reason) {
            return Err(ActorError::Backend);
        }
        Ok(Self {
            schema: RECOVERY_REASON_SCHEMA.into(),
            intent: row.intent,
            payload_hash: row.payload_hash,
            reason,
        })
    }
    fn check(&self, row: &CommandRow) -> Result<(), ActorError> {
        if self.schema != RECOVERY_REASON_SCHEMA
            || self.intent != row.intent
            || self.payload_hash != row.payload_hash
            || !reason_matches_association(row, self.reason)
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
}
fn reason_matches_association(row: &CommandRow, reason: RecoveryReason) -> bool {
    !matches!(
        reason,
        RecoveryReason::PolicyDisabled
            | RecoveryReason::ScopeExcluded
            | RecoveryReason::BudgetExhausted
    ) || (row.association.kind == AssociationKind::Recover && row.association.original.is_some())
}
// Existing retryability and authority checks are unchanged. This maps only
// bounded public-safe scheduling DATA; it cannot confer monetary authority.
fn scheduling_error_reason(error: &WalletError) -> Option<RecoveryReason> {
    match error {
        WalletError::Insufficient => Some(RecoveryReason::InsufficientValue),
        WalletError::Consolidation => Some(RecoveryReason::ConsolidationRequired),
        WalletError::RecoveryGuarded
        | WalletError::UnknownOperation
        | WalletError::TerminalOperation => Some(RecoveryReason::AuthorityGuarded),
        WalletError::NotSynchronized => Some(RecoveryReason::HistoryNotReady),
        _ => None,
    }
}
fn queued_reason_shape(row: &CommandRow) -> bool {
    row.stage == Stage::Queued && row.tx.is_none() && !row.charged && row.fee_reserved == 0
}
// Exactly the former `permitted` budget expression. A reason adds no authority.
fn recovery_budget_reason(
    policy: &RuntimePolicy,
    budget: &RootBudget,
    reserved_recovery_fee: u64,
    active_recovery_roots: u16,
    fee: u64,
) -> RecoveryReason {
    if !budget.closed
        && budget.candidates < policy.max_candidates_per_root
        && budget
            .reserved_fee
            .checked_add(fee)
            .is_some_and(|v| v <= policy.max_fee_per_root)
        && reserved_recovery_fee
            .checked_add(fee)
            .is_some_and(|v| v <= policy.aggregate_fee_limit)
        && (budget.candidates > 0 || active_recovery_roots < policy.max_active_roots)
    {
        RecoveryReason::Clear
    } else {
        RecoveryReason::BudgetExhausted
    }
}
#[derive(Clone, Serialize, Deserialize, Default)]
#[serde(deny_unknown_fields)]
struct RootBudget {
    candidates: u32,
    reserved_fee: u64,
    closed: bool,
}
// Exact source ordering: financial reservation -> recovery budget charge ->
// persisted Reserved row/generation -> native flight. These DATA flags alone
// never establish retirement; callers additionally require the genuine root.
fn queued_precharge_shape(row: &CommandRow, has_flight: bool) -> bool {
    row.association.kind == AssociationKind::Recover
        && row.association.original.is_some()
        && row.stage == Stage::Queued
        && row.tx.is_none()
        && !row.charged
        && row.fee_reserved == 0
        && row.generation == 0
        && !has_flight
}
#[derive(Clone, Copy, PartialEq, Eq)]
enum RecoveryBacking {
    Ready,
    CapacityDeferred,
    Unavailable,
    DeferredReason(RecoveryReason),
}
fn next_recovery_backing(budget: &RootBudget, policy_max: u32) -> Result<Option<u32>, ActorError> {
    if policy_max > 256 || budget.candidates > 256 {
        return Err(ActorError::Backend);
    }
    if budget.closed || budget.candidates >= policy_max {
        return Ok(None);
    }
    Ok(Some(
        budget
            .candidates
            .checked_add(1)
            .ok_or(ActorError::Counter)?,
    ))
}
#[derive(Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
enum ActiveReference {
    Payment { id: Id },
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ExportRow {
    schema: String,
    network: Id,
    profile: Id,
    wallet: Id,
    local_id: [u8; 16],
    intent: Id,
    path: String,
    payload_hash: Id,
    captured_generation: u64,
    captured_selection: Id,
    generation: u64,
    stage: ExportProgress,
}
impl ExportRow {
    fn check(&self, meta: &Scheduler) -> Result<(), ActorError> {
        if self.schema != SCHEMA
            || self.network != meta.network
            || self.profile != meta.profile
            || self.wallet != meta.wallet
            || self.intent
                != expand_command(&meta.network, &meta.profile, &meta.wallet, &self.local_id)
            || self.path.len() > 4096
            || !Path::new(&self.path).is_absolute()
            || self.payload_hash != export_hash(&self.local_id, &self.path)
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
}
fn export_hash(local: &[u8; 16], path: &str) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-EXPORT-v1\0");
    hash.update(local);
    hash.update((path.len() as u64).to_be_bytes());
    hash.update(path.as_bytes());
    hash.finalize().into()
}
struct HistoryToken {
    kind: HistoryKind,
    cursor: Cursor,
}
struct Flight {
    ticket: JobTicket,
    pool: Pool,
    clock: Arc<JobClock>,
}
pub(crate) struct NativeProofJob {
    #[cfg(test)]
    gate: Option<Arc<runtime_backend_fairness_tests::correctness_tests::WorkerGate>>,
    pool: Arc<rayon::ThreadPool>,
    intent: NativeProofIntent,
    crypto: Arc<NativeCrypto>,
    clock: Arc<JobClock>,
}
pub(crate) enum NativeProofIntent {
    Payment(ProofIntent),
    Swap(SwapProofIntent),
}
pub(crate) enum NativeProofResult {
    Payment(ProofResult),
    Swap(SwapProofResult),
}
pub(crate) enum NativeNetworkJob {
    Swap {
        clock: Arc<JobClock>,
        request: Request,
        address: SocketAddr,
        config: Arc<RuntimeBackendConfig>,
        deadline_unix: Option<u64>,
        uncertainty: u64,
        public_guard: Option<swap_runtime_actor::ActorPublicBodyGuard>,
        funding: Option<(
            cec_swap_core::terms::Agreement,
            cec_core::block_context::BlockContext,
        )>,
    },
    Export {
        #[cfg(test)]
        gate: Option<Arc<runtime_backend_fairness_tests::correctness_tests::WorkerGate>>,
        clock: Arc<JobClock>,
        snapshot: FrozenExport,
        path: PathBuf,
        cancel: Arc<AtomicBool>,
        timeout: Duration,
    },
    Outbox {
        clock: Arc<JobClock>,
        delivery_scope: Option<ReleasedDeliveryScope>,
        submit: bool,
        ticket: JobTicket,
        tx: Id,
        bytes: Zeroizing<Vec<u8>>,
        recovery: bool,
        address: SocketAddr,
        config: Arc<RuntimeBackendConfig>,
    },
    Resolve {
        clock: Arc<JobClock>,
        seal: Id,
        address: SocketAddr,
        config: Arc<RuntimeBackendConfig>,
    },
    Sync {
        clock: Arc<JobClock>,
        start: ReplayStart,
        start_height: u64,
        address: SocketAddr,
        config: Arc<RuntimeBackendConfig>,
        cancel: Arc<AtomicBool>,
    },
}
pub(crate) enum NativeNetworkResult {
    Swap {
        reported: bool,
    },
    Resolve {
        seal: Id,
        dispatch_ns: Option<u64>,
        reported: bool,
    },
    Export(ExportReport),
    Outbox {
        tx: Id,
        submission_class: &'static str,
        admission_reported: bool,
        submit_invoked_ns: Option<u64>,
        admission_reported_ns: Option<u64>,
        receipt: Option<Zeroizing<Vec<u8>>>,
    },
    Sync {
        completed: CompletedReplay,
        target: u64,
        hint: u64,
        history_work: HistoryWork,
    },
    SyncNoChange {
        target: u64,
        hint: u64,
        history_work: HistoryWork,
    },
    SyncFailed {
        history_work: HistoryWork,
        native_work_unknown: bool,
    },
}
#[derive(Clone, Copy, Default)]
pub(crate) struct BackendWork {
    pub scan_chunks_completed: u64,
    pub scan_elapsed_ns: u64,
    pub history: HistoryWork,
    pub control_failed_jobs: u64,
    pub history_failed_jobs: u64,
    pub replay_failed_jobs: u64,
    pub native_work_unknown_jobs: u64,
    pub failed_sync_worker_work_unknown_jobs: u64,
    pub cancelled_worker_work_unknown_jobs: u64,
}
fn add_history(total: &mut HistoryWork, next: HistoryWork) -> Result<(), ActorError> {
    total.requests_attempted = total
        .requests_attempted
        .checked_add(next.requests_attempted)
        .ok_or(ActorError::Counter)?;
    total.response_json_bytes = total
        .response_json_bytes
        .checked_add(next.response_json_bytes)
        .ok_or(ActorError::Counter)?;
    total.binary_response_body_bytes=total.binary_response_body_bytes.checked_add(next.binary_response_body_bytes).ok_or(ActorError::Counter)?;
    total.binary_responses=total.binary_responses.checked_add(next.binary_responses).ok_or(ActorError::Counter)?;
    total.legacy_json_responses=total.legacy_json_responses.checked_add(next.legacy_json_responses).ok_or(ActorError::Counter)?;
    total.block_bytes_downloaded = total
        .block_bytes_downloaded
        .checked_add(next.block_bytes_downloaded)
        .ok_or(ActorError::Counter)?;
    total.commit_bytes_downloaded = total
        .commit_bytes_downloaded
        .checked_add(next.commit_bytes_downloaded)
        .ok_or(ActorError::Counter)?;
    total.files_written = total
        .files_written
        .checked_add(next.files_written)
        .ok_or(ActorError::Counter)?;
    total.bytes_written = total
        .bytes_written
        .checked_add(next.bytes_written)
        .ok_or(ActorError::Counter)?;
    total.file_sync_attempts = total
        .file_sync_attempts
        .checked_add(next.file_sync_attempts)
        .ok_or(ActorError::Counter)?;
    total.directory_sync_attempts = total
        .directory_sync_attempts
        .checked_add(next.directory_sync_attempts)
        .ok_or(ActorError::Counter)?;
    Ok(())
}
/// Crate-private real backend. Only the daemon's pinned-genesis/rooted-store
/// adapter constructs it; no raw bytes/head/boolean verification constructor.
#[derive(Clone, Copy)]
pub(crate) struct ObservationScope {
    pub local_command: Option<[u8; 16]>,
    pub tx: Id,
}
impl ObservationScope {
    fn permits(&self, command: &TypedRuntimeCommand) -> bool {
        match command {
            TypedRuntimeCommand::Status
            | TypedRuntimeCommand::Sync
            | TypedRuntimeCommand::Stop
            | TypedRuntimeCommand::History { .. } => true,
            TypedRuntimeCommand::CommandStatus { command_id } => self
                .local_command
                .is_some_and(|local| local_id(command_id).is_ok_and(|id| id == local)),
            TypedRuntimeCommand::ReceivedSpendability { tx_id_hex } => {
                transaction_id(tx_id_hex).is_ok_and(|tx| tx == self.tx)
            }
            _ => false,
        }
    }
}
/// Exact owner-selected scope for retrying one already released ordinary
/// outbox. Identifiers and digest are bindings, never monetary validity proof.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct ReleasedDeliveryScope {
    pub network_id: Id,
    pub profile_id: Id,
    pub wallet_id: Id,
    pub local_command: [u8; 16],
    pub transaction_id: Id,
    pub outbox_sha256: Id,
    pub required_verified_height: u64,
}
impl ReleasedDeliveryScope {
    fn observation(self) -> ObservationScope {
        ObservationScope {
            local_command: Some(self.local_command),
            tx: self.transaction_id,
        }
    }
    fn intent(self) -> Id {
        expand_command(
            &self.network_id,
            &self.profile_id,
            &self.wallet_id,
            &self.local_command,
        )
    }
    fn permits_bytes(self, tx: Id, bytes: &[u8]) -> bool {
        tx == self.transaction_id
            && cec_crypto::transaction_id(bytes) == self.transaction_id
            && bytes.len() == cec_crypto::PAYMENT_BYTES
            && <Id>::from(Sha256::digest(bytes)) == self.outbox_sha256
    }
}
/// One original proved Prepare, selected by its exact retained request and bytes.
/// This permits only releasing that original command; it never permits proving,
/// preparing, changing recipients, allocating addresses, or enabling recovery.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct SelectedOriginalReleaseScope {
    pub delivery: ReleasedDeliveryScope,
    pub prepare_request_sha256: Id,
}
/// Owner-local persisted DATA read before scheduler boot/backoff rebasing.
#[derive(Serialize)]
pub struct ReleasedDeliveryInspection {
    pub schema: &'static str,
    pub network_id_hex: String,
    pub profile_id_hex: String,
    pub wallet_id_hex: String,
    pub command_id: String,
    pub transaction_id_hex: String,
    pub payload_sha256: String,
    pub outbox_sha256: String,
    pub stage: String,
    pub released: bool,
    pub command_generation: u64,
    pub next_generation: u64,
    pub failures: u8,
    pub retry_after_ms: u64,
    pub retry_epoch_hex: String,
    pub paused: bool,
    pub active_commands: u32,
    pub process_flights: &'static str,
    pub seed_only_guard: bool,
    pub contradiction_guard: bool,
    pub verified_height: u64,
    pub private_scan_height: Option<u64>,
    pub original_anchor_accepted: bool,
    pub checkpoint_included: bool,
    pub authenticated_candidate_spent_count: u16,
    pub authenticated_candidate_sealed_count: u16,
    pub retry_blocker: Option<&'static str>,
}
pub(crate) fn inspect_released_delivery_state(
    store: &mut crate::wallet_store::WalletStore,
    view: &mut VerifiedIncremental,
    wallet: Id,
    local: [u8; 16],
) -> Result<ReleasedDeliveryInspection, ActorError> {
    let metadata = store.metadata().map_err(wallet_error)?.clone();
    let meta: Scheduler = decode(
        &store
            .runtime_record(META_KEY)
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?,
    )?;
    meta.check(metadata.network, metadata.profile, wallet)?;
    let intent = expand_command(&meta.network, &meta.profile, &wallet, &local);
    let row: CommandRow = decode(
        &store
            .runtime_record(&key(COMMAND_PREFIX, &intent))
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?,
    )?;
    row.check(&meta)?;
    let tx = row.tx.ok_or(ActorError::Backend)?;
    if row.association.original.is_some()
        || row.association.kind != AssociationKind::Prepare
        || !matches!(store.intent_state(&intent).map_err(wallet_error)?, Some(crate::wallet_store::IntentState::Proved { tx: actual }) if actual == tx)
    {
        return Err(ActorError::Backend);
    }
    let operation = store
        .operation(&tx)
        .map_err(wallet_error)?
        .ok_or(ActorError::Backend)?;
    let binding = metadata.binding.as_ref().ok_or(ActorError::Backend)?;
    let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
    store
        .stream_blob(&operation.bytes, &mut *bytes)
        .map_err(wallet_error)?;
    let anchor = cec_crypto::unverified_anchor_hint(
        &bytes,
        &cec_crypto::PaymentContext {
            network_id: metadata.network,
            config_hash: binding.config,
            profile_id: metadata.profile,
            fee: binding.fee,
        },
    )
    .map_err(|_| ActorError::Backend)?
    .root();
    let accepted = view
        .accepted_root(&anchor)
        .map_err(|_| ActorError::Backend)?;
    let included = view
        .applied(&tx)
        .map_err(|_| ActorError::Backend)?
        .is_some();
    let mut spent = 0u16;
    let mut sealed = 0u16;
    for nf in &operation.candidate_scope {
        if view.spend(nf).map_err(|_| ActorError::Backend)?.is_some() {
            spent = spent.checked_add(1).ok_or(ActorError::Counter)?;
        }
        if view
            .sealed_by(nf)
            .map_err(|_| ActorError::Backend)?
            .is_some()
        {
            sealed = sealed.checked_add(1).ok_or(ActorError::Counter)?;
        }
    }
    let durable_retry = store.outbox_retry_data(&tx);
    let retry_blocker = if !row.released {
        Some("NOT_RELEASED")
    } else if metadata.seed_only_guard || metadata.contradiction_guard {
        Some("WALLET_GUARDED")
    } else if included {
        Some("CHECKPOINT_INCLUDED")
    } else if matches!(
        row.stage,
        Stage::AuthenticatedFinal | Stage::CheckpointIncluded | Stage::Spendable
    ) {
        Some("OBSERVATION_ONLY_STAGE")
    } else if spent > 0 || sealed > 0 {
        Some("INPUT_CONFLICT")
    } else if !accepted {
        Some("ANCHOR_NOT_ACCEPTED")
    } else if durable_retry.is_err() {
        Some("DURABLE_RETRY_GUARDED")
    } else if meta.paused {
        Some("SCHEDULER_PAUSED")
    } else {
        None
    };
    Ok(ReleasedDeliveryInspection {
        schema: "cec-wallet-released-delivery-inspection-v1",
        network_id_hex: hex::encode(meta.network),
        profile_id_hex: hex::encode(meta.profile),
        wallet_id_hex: hex::encode(wallet),
        command_id: hex::encode(local),
        transaction_id_hex: hex::encode(tx),
        payload_sha256: hex::encode(row.payload_hash),
        outbox_sha256: hex::encode(Sha256::digest(&bytes)),
        stage: serde_json::to_value(row.stage)
            .map_err(|_| ActorError::Backend)?
            .as_str()
            .ok_or(ActorError::Backend)?
            .to_string(),
        released: row.released,
        command_generation: row.generation,
        next_generation: meta.next_generation,
        failures: row.failures,
        retry_after_ms: row.retry_after_ms,
        retry_epoch_hex: hex::encode(row.retry_epoch),
        paused: meta.paused,
        active_commands: meta.active,
        process_flights: "NOT_PERSISTED_STOPPED_WRITER_REQUIRED",
        seed_only_guard: metadata.seed_only_guard,
        contradiction_guard: metadata.contradiction_guard,
        verified_height: view.height(),
        private_scan_height: metadata.private_floor.as_ref().map(|floor| floor.height),
        original_anchor_accepted: accepted,
        checkpoint_included: included,
        authenticated_candidate_spent_count: spent,
        authenticated_candidate_sealed_count: sealed,
        retry_blocker,
    })
}
pub(crate) struct RuntimeBackend {
    swap_clock_uncertainty: Option<u64>,
    selected_release_scope: Option<SelectedOriginalReleaseScope>,
    selected_recipient_transactions: Option<Vec<Id>>,
    observation_scope: Option<ObservationScope>,
    delivery_scope: Option<ReleasedDeliveryScope>,
    delivery_refusals: u64,
    delivery_stop_reason: Option<&'static str>,
    delivery_transport: Arc<Mutex<VecDeque<DeliveryTransportObservation>>>,
    delivery_retryable_results: u64,
    delivery_last_submission_class: Option<&'static str>,
    observation_refusals: u64,
    financial_commands_started: u64,
    address_allocation_invocations: u64,
    financial_submissions: Arc<AtomicU64>,
    #[cfg(test)]
    turn_gate: Option<Arc<runtime_backend_fairness_tests::correctness_tests::WorkerGate>>,
    #[cfg(test)]
    proof_gate: Option<Arc<runtime_backend_fairness_tests::correctness_tests::WorkerGate>>,
    #[cfg(test)]
    export_gate: Option<Arc<runtime_backend_fairness_tests::correctness_tests::WorkerGate>>,
    wallet: WalletV2,
    view: VerifiedIncremental,
    crypto: Arc<NativeCrypto>,
    proof_pool: Arc<rayon::ThreadPool>,
    config: Arc<RuntimeBackendConfig>,
    meta: Scheduler,
    flights: BTreeMap<Id, Flight>,
    control_flights: BTreeMap<Id, Id>,
    control_turn: bool,
    tokens: BTreeMap<Id, HistoryToken>,
    sync_cancel: Arc<AtomicBool>,
    sync_ticket: Id,
    sync_inflight: bool,
    sync_requested: bool,
    sync_generation: u64,
    requested_target: Option<u64>,
    untrusted_target: Option<u64>,
    verified_target: Option<u64>,
    scan: Option<RuntimeReplayScan>,
    background_progress: bool,
    pending_selection: Option<Id>,
    exports: BTreeMap<Id, FrozenExport>,
    export_cancel: Arc<AtomicBool>,
    export_inflight: bool,
    export_cursor: Option<Id>,
    pending_export_result: Option<(JobTicket, Result<ExportReport, WorkerError>)>,
    clock_floor_ms: u64,
    boot_clock_ms: u64,
    boot_epoch: Id,
    work: BackendWork,
    report_sink: Option<Arc<Mutex<Option<BackendReport>>>>,
    report_origin: Instant,
    stages: VecDeque<serde_json::Value>,
    stage_evictions: u64,
    replay_turns: VecDeque<serde_json::Value>,
    replay_evictions: u64,
    crypto_base: cec_crypto::VerificationStats,
}

/// Bounded owner-private DATA. Reading this cannot construct or refresh a
/// wallet/replay capability, and contains no seed, address, amount or proof.
#[derive(Clone)]
pub(crate) struct BackendReport {
    data: serde_json::Value,
    financial_submissions: Arc<AtomicU64>,
    delivery_transport: Arc<Mutex<VecDeque<DeliveryTransportObservation>>>,
}
impl BackendReport {
    pub(crate) fn as_json(&self) -> serde_json::Value {
        let mut data = self.data.clone();
        if data["released_delivery_only"] == true {
            match self.delivery_transport.lock() {
                Ok(records) => {
                    let attempts = self.financial_submissions.load(Ordering::Acquire);
                    data["financial_network_submissions"] = attempts.into();
                    data["released_delivery_attempts"] = attempts.into();
                    data["released_delivery_submission_overflow"] = (attempts > 64).into();
                    data["released_delivery_submissions"] =
                        serde_json::to_value(&*records).unwrap_or(serde_json::Value::Null);
                    data["released_delivery_retryable_results"] = records
                        .iter()
                        .filter(|record| {
                            matches!(
                                record.response_class,
                                "TRANSPORT_UNKNOWN" | "NODE_RETRYABLE"
                            )
                        })
                        .count()
                        .into();
                    if let Some(record) = records.back() {
                        data["released_delivery_last_submission_class"] =
                            record.response_class.into();
                    }
                }
                Err(_) => {
                    data["financial_network_submissions"] = serde_json::Value::Null;
                    data["released_delivery_attempts"] = serde_json::Value::Null;
                    data["released_delivery_submissions"] = serde_json::Value::Null;
                }
            }
        } else {
            data["financial_network_submissions"] =
                self.financial_submissions.load(Ordering::Acquire).into();
        }
        data
    }
}
pub(crate) struct JobClock {
    financial_submissions: Arc<AtomicU64>,
    delivery_scope: Option<ReleasedDeliveryScope>,
    delivery_transport: Option<Arc<Mutex<VecDeque<DeliveryTransportObservation>>>>,
    origin: Instant,
    started: AtomicU64,
    finished: AtomicU64,
    #[cfg(test)]
    sync_download_ns: AtomicU64,
    #[cfg(test)]
    sync_replay_ns: AtomicU64,
}
#[derive(Clone, Serialize)]
struct DeliveryTransportObservation {
    attempt: u64,
    offset_ns: u64,
    transaction_id_hex: String,
    outbox_sha256: String,
    response_class: &'static str,
}
impl JobClock {
    fn new(origin: Instant) -> Self {
        Self {
            financial_submissions: Arc::new(AtomicU64::new(0)),
            delivery_scope: None,
            delivery_transport: None,
            origin,
            started: AtomicU64::new(0),
            finished: AtomicU64::new(0),
            #[cfg(test)]
            sync_download_ns: AtomicU64::new(0),
            #[cfg(test)]
            sync_replay_ns: AtomicU64::new(0),
        }
    }
    fn offset(&self) -> u64 {
        u64::try_from(self.origin.elapsed().as_nanos()).unwrap_or(0)
    }
    fn with_submission_counter(mut self, counter: Arc<AtomicU64>) -> Self {
        self.financial_submissions = counter;
        self
    }
    fn with_delivery(
        mut self,
        scope: Option<ReleasedDeliveryScope>,
        observations: Arc<Mutex<VecDeque<DeliveryTransportObservation>>>,
    ) -> Self {
        self.delivery_scope = scope;
        self.delivery_transport = scope.map(|_| observations);
        self
    }
}
struct JobClockGuard(Arc<JobClock>);
impl JobClockGuard {
    fn start(clock: Arc<JobClock>) -> Self {
        clock.started.store(clock.offset(), Ordering::Release);
        Self(clock)
    }
}
impl Drop for JobClockGuard {
    fn drop(&mut self) {
        self.0.finished.store(self.0.offset(), Ordering::Release);
    }
}
macro_rules! fields_json {($value:expr;$($field:ident),*$(,)?)=>{{let value=$value;serde_json::json!({$(stringify!($field):value.$field),*})}};}
fn crypto_delta_json(
    now: &cec_crypto::VerificationStats,
    base: &cec_crypto::VerificationStats,
) -> serde_json::Value {
    macro_rules! delta {($($name:ident),*)=> {serde_json::json!({$(stringify!($name):now.$name.checked_sub(base.$name)),*})};}
    serde_json::json!({"scope":"shared_instance_interval; concurrent actors and nested replay turns may contribute; do not sum overlapping scopes",
        "deltas":delta!(requests,parses,cold_reparses,input_copies,state_rechecks,proof_checks,authorization_checks,
            proof_ns,authorization_ns,hits,misses,joins,priority_fallbacks,evictions,queue_waits,queue_wait_ns,busy),
        "gauges":fields_json!(now;active,queued,consensus_waiting,max_concurrency,cache_items)})
}
fn private_work_json(work: crate::indexed_store::Work) -> serde_json::Value {
    fields_json!(work;objects_read,objects_written,ciphertext_read,ciphertext_written,syncs,index_pages_decoded,
        records_decoded,manifests_decoded,plaintext_decrypted,plaintext_encrypted,encryption_calls,head_reads,head_bytes_read,
        job_files_read,job_read_bytes,job_files_written,job_written_bytes,job_file_sync_attempts,job_directory_sync_attempts)
}
fn tree_json(work: cec_crypto::tree_pages::TreePageWork) -> serde_json::Value {
    fields_json!(work;pages_read,bytes_read,pages_written,bytes_written,object_hash_calls,orchard_hash_calls,
        cache_hits,cache_misses,cache_evictions,synchronous_flushes,directory_flush_attempts,directory_flushes,witnesses)
}
fn index_json(work: cec_ledger::page_store::Work) -> serde_json::Value {
    fields_json!(work;object_reads,object_writes,temporary_files_created,objects_published,publication_reuses,
        bytes_read,bytes_written,serialized_bytes,pages_decoded,cache_hits,cache_evictions,
        cache_encoded_bytes,maximum_cache_encoded_bytes,syncs)
}
impl RuntimeBackend {
    #[cfg(test)]
    pub(crate) fn protected_fixture_command_intent(&self, local: &str) -> Result<Id, ActorError> {
        self.id(local)
    }
    /// Installed once, before actor startup or any work dispatch. Never changes
    /// retained scheduler policy, outboxes, reservations or signing history.
    pub(crate) fn set_observation_only(
        &mut self,
        scope: ObservationScope,
    ) -> Result<(), ActorError> {
        if self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || !self.flights.is_empty()
            || self.scan.is_some()
        {
            return Err(ActorError::Backend);
        }
        if let Some(local) = scope.local_command {
            let intent = self.id(&hex::encode(local))?;
            let row = self.row(&intent)?.ok_or(ActorError::Backend)?;
            if !row.released
                || row.tx != Some(scope.tx)
                || row.association.original.is_some()
                || row.association.kind != AssociationKind::Prepare
            {
                return Err(ActorError::Backend);
            }
            if !matches!(self.wallet.command_status(&intent).map_err(wallet_error)?, CommandStatus::Outbox { tx } if tx == scope.tx)
            {
                return Err(ActorError::Backend);
            }
        }
        self.observation_scope = Some(scope);
        Ok(())
    }
    /// Installed before actor startup. Validate retained association and exact
    /// bytes without creating an intent, releasing it, or changing policy.
    pub(crate) fn set_released_delivery(
        &mut self,
        scope: ReleasedDeliveryScope,
    ) -> Result<(), ActorError> {
        if self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || !self.flights.is_empty()
            || self.scan.is_some()
            || (scope.network_id, scope.profile_id, scope.wallet_id)
                != (self.meta.network, self.meta.profile, self.meta.wallet)
        {
            return Err(ActorError::Backend);
        }
        let row = self.row(&scope.intent())?.ok_or(ActorError::Backend)?;
        if !row.released
            || row.tx != Some(scope.transaction_id)
            || row.association.kind != AssociationKind::Prepare
            || row.association.original.is_some()
            || !matches!(
                row.stage,
                Stage::Outbox
                    | Stage::AuthenticatedFinal
                    | Stage::CheckpointIncluded
                    | Stage::Spendable
            )
            || !matches!(self.wallet.command_status(&row.intent).map_err(wallet_error)?, CommandStatus::Outbox { tx } if tx == scope.transaction_id)
        {
            return Err(ActorError::Backend);
        }
        let operation = self
            .wallet
            .store
            .operation(&scope.transaction_id)
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)
            .map_err(wallet_error)?;
        if !scope.permits_bytes(scope.transaction_id, &bytes) {
            return Err(ActorError::Backend);
        }
        self.delivery_scope = Some(scope);
        Ok(())
    }
    pub(crate) fn set_selected_original_release(
        &mut self,
        scope: SelectedOriginalReleaseScope,
    ) -> Result<(), ActorError> {
        if self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || !self.flights.is_empty()
            || self.scan.is_some()
            || (
                scope.delivery.network_id,
                scope.delivery.profile_id,
                scope.delivery.wallet_id,
            ) != (self.meta.network, self.meta.profile, self.meta.wallet)
        {
            return Err(ActorError::Backend);
        }
        self.validate_selected_original(scope)?;
        self.delivery_scope = Some(scope.delivery);
        self.selected_release_scope = Some(scope);
        Ok(())
    }
    fn validate_selected_original(
        &mut self,
        scope: SelectedOriginalReleaseScope,
    ) -> Result<(), ActorError> {
        let row = self
            .row(&scope.delivery.intent())?
            .ok_or(ActorError::Backend)?;
        if row.association.kind != AssociationKind::Prepare
            || row.association.original.is_some()
            || row.tx != Some(scope.delivery.transaction_id)
            || !matches!(
                row.stage,
                Stage::Outbox
                    | Stage::AuthenticatedFinal
                    | Stage::CheckpointIncluded
                    | Stage::Spendable
            )
            || !matches!(self.wallet.command_status(&row.intent).map_err(wallet_error)?, CommandStatus::Outbox { tx } if tx == scope.delivery.transaction_id)
        {
            return Err(ActorError::Backend);
        }
        let request = crate::runtime_ipc::RuntimeRequest {
            schema: crate::runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::Prepare {
                command_id: hex::encode(scope.delivery.local_command),
                address: row.association.address.ok_or(ActorError::Backend)?,
                amount: row.association.amount.ok_or(ActorError::Backend)?,
            },
        };
        if <Id>::from(Sha256::digest(&*encode(&request)?)) != scope.prepare_request_sha256 {
            return Err(ActorError::Backend);
        }
        let operation = self
            .wallet
            .store
            .operation(&scope.delivery.transaction_id)
            .map_err(wallet_error)?
            .ok_or(ActorError::Backend)?;
        let mut bytes = Zeroizing::new(Vec::with_capacity(cec_crypto::PAYMENT_BYTES));
        self.wallet
            .store
            .stream_blob(&operation.bytes, &mut *bytes)
            .map_err(wallet_error)?;
        if !scope
            .delivery
            .permits_bytes(scope.delivery.transaction_id, &bytes)
        {
            return Err(ActorError::Backend);
        }
        Ok(())
    }
    pub(crate) fn set_selected_recipient_observation(
        &mut self,
        transactions: Vec<Id>,
    ) -> Result<(), ActorError> {
        if transactions.is_empty()
            || transactions.len() > 99
            || transactions
                .iter()
                .collect::<std::collections::BTreeSet<_>>()
                .len()
                != transactions.len()
            || self.observation_scope.is_some()
            || self.delivery_scope.is_some()
            || !self.flights.is_empty()
            || self.scan.is_some()
        {
            return Err(ActorError::Backend);
        }
        self.observation_scope = Some(ObservationScope {
            local_command: None,
            tx: transactions[0],
        });
        self.selected_recipient_transactions = Some(transactions);
        Ok(())
    }
    fn restricted_observation(&self) -> Option<ObservationScope> {
        self.observation_scope
            .or_else(|| self.delivery_scope.map(ReleasedDeliveryScope::observation))
    }
    pub(crate) fn set_proof_pool(&mut self, pool: Arc<rayon::ThreadPool>) {
        self.proof_pool = pool;
        self.publish_report();
    }
    pub(crate) fn set_report_sink(&mut self, sink: Arc<Mutex<Option<BackendReport>>>) {
        let stats = self.crypto.verification_stats();
        self.crypto_base = stats;
        self.report_sink = Some(sink);
        self.publish_report();
    }
    fn phase(&mut self, id: Id, name: &'static str) {
        let offset = u64::try_from(self.report_origin.elapsed().as_nanos()).ok();
        self.record_stage(
            serde_json::json!({"id_hex":hex::encode(id),"phase":name,"offset_ns":offset}),
        );
    }
    fn record_stage(&mut self, value: serde_json::Value) {
        if self.stages.len() == 256 {
            self.stages.pop_front();
            self.stage_evictions = self.stage_evictions.saturating_add(1);
        }
        self.stages.push_back(value);
    }
    fn duration_stage(&mut self, id: Id, phase: &'static str, start: Instant) {
        let started = start
            .checked_duration_since(self.report_origin)
            .and_then(|d| u64::try_from(d.as_nanos()).ok());
        let finished = u64::try_from(self.report_origin.elapsed().as_nanos()).ok();
        let duration = started.zip(finished).and_then(|(a, b)| b.checked_sub(a));
        self.record_stage(serde_json::json!({"id_hex":hex::encode(id),"phase":phase,"started_ns":started,"finished_ns":finished,"duration_ns":duration}));
    }
    fn worker_observation(&mut self, ticket: JobTicket, pool: Pool, clock: &JobClock) {
        let start = clock.started.load(Ordering::Acquire);
        let end = clock.finished.load(Ordering::Acquire);
        let started = (start != 0).then_some(start);
        let finished = (end != 0).then_some(end);
        let duration = started
            .zip(finished)
            .and_then(|(start, end)| end.checked_sub(start));
        self.record_stage(serde_json::json!({"id_hex":hex::encode(ticket.id),"generation":ticket.generation,
            "phase":match pool {Pool::Proof=>"actual_proof_worker",Pool::Network=>"actual_network_worker"},
            "started_ns":started,"finished_ns":finished,"duration_ns":duration,
            "duration_ns_reason":duration.is_none().then_some("worker did not start/finish or clock offset unavailable"),
            "crypto_proofs_created":null,"crypto_proofs_created_reason":"native builder internal circuit count is not exposed"}));
    }
    fn replay_observation(&mut self, completed: &CompletedReplay) {
        let work = completed.work();
        let candidate = completed.candidate_tree_work();
        let ledger = completed.ledger_work();
        let value = serde_json::json!({"height":completed.height(),"source_height":completed.source_height(),
            "native":fields_json!(work;verifier_pin_files,verifier_pin_bytes,verifier_pin_ns,native_files,native_bytes,
                native_commits,checkpoints,entry_bytes,history_counters_complete,proof_checks,authorization_checks),
            "crypto_counter_scope":"shared_instance_interval",
            "index_namespaces":["spends","applied","sealed","seals","controls","root_membership","commitments","root_history","payments","seal_payments","unresolved_seals_by_nf","unresolved_seals"],
            "index_work":completed.index_work().into_iter().map(index_json).collect::<Vec<_>>(),
            "block_evidence":index_json(completed.evidence_work()),
            "recovery":fields_json!(ledger;recovery_rows_loaded,recovery_encoded_bytes_loaded,recovery_digest_bytes,touched_seals_loaded),
            "candidate_tree":{"known":tree_json(candidate.known),"attempts":candidate.attempts,"unknown_attempts":candidate.unknown_attempts},
            "selected_tree":completed.tree_work().ok().map(tree_json),
            "selected_tree_unknown_attempts":completed.selected_tree_work_unknown_attempts()});
        if self.replay_turns.len() == 16 {
            self.replay_turns.pop_front();
            self.replay_evictions = self.replay_evictions.saturating_add(1);
        }
        self.replay_turns.push_back(value);
    }
    fn publish_report(&mut self) {
        let Some(sink) = self.report_sink.as_ref().cloned() else {
            return;
        };
        // A stalled report reader must never stall financial state mutation.
        let Ok(mut slot) = sink.try_lock() else {
            return;
        };
        let private = self.wallet.runtime_work();
        let stats = self.crypto.verification_stats();
        let history = self.work.history;
        let selected_native_anchor =
            self.view
                .selected_native_anchor()
                .ok()
                .map(|(height, hash)| {
                    serde_json::json!({"height":height,"block_hash_hex":hex::encode(hash),
                "genesis_hash_hex":hex::encode(self.view.genesis_hash()),
                "public_record_hash_hex":hex::encode(self.view.public_record_hash()),
                "scope":"selected protected public view; observational DATA, not replay authority"})
                });
        *slot = Some(BackendReport {
            financial_submissions: self.financial_submissions.clone(),
            delivery_transport: self.delivery_transport.clone(),
            data: {
                let mut data = serde_json::json!({"schema":"cec-wallet-runtime-report-v1",
            "observation_only":self.observation_scope.is_some(),
            "observation_authority_refusals":self.observation_refusals,
            "financial_command_dispatches":self.financial_commands_started,
            "address_allocation_invocations":self.address_allocation_invocations,
            "financial_network_submissions":self.financial_submissions.load(Ordering::Acquire),
            "clock_origin_id_hex":hex::encode(self.boot_epoch),
            "clock_scope":"one retained backend monotonic origin; different actor origins require driver observation offsets",
            "elapsed_ns":u64::try_from(self.report_origin.elapsed().as_nanos()).ok(),
            "scope":"current process; component counters include selected and unselected operations within their actual lifetimes",
            "physical_disk_bytes":null,"physical_disk_bytes_reason":"application reads and writes do not expose physical device IO",
            "history":fields_json!(history;requests_attempted,response_json_bytes,binary_response_body_bytes,binary_responses,legacy_json_responses,block_bytes_downloaded,commit_bytes_downloaded,
                files_written,bytes_written,file_sync_attempts,directory_sync_attempts),
            "control_failed_jobs":self.work.control_failed_jobs,
            "scan_chunks_completed":self.work.scan_chunks_completed,"scan_elapsed_ns":self.work.scan_elapsed_ns,
            "history_failed_jobs":self.work.history_failed_jobs,"native_replay_failed_jobs":self.work.replay_failed_jobs,
            "failed_native_work_unknown_jobs":self.work.native_work_unknown_jobs,
            "failed_sync_worker_work_unknown_jobs":self.work.failed_sync_worker_work_unknown_jobs,
            "cancelled_worker_work_unknown_jobs":self.work.cancelled_worker_work_unknown_jobs,
            "private_store":private_work_json(private),
            "selected_public_height":self.view.height(),
            "selected_native_anchor":selected_native_anchor,
            "selected_public_index":self.view.index_work().into_iter().map(index_json).collect::<Vec<_>>(),
            "selected_public_evidence":index_json(self.view.evidence_work()),
            "selected_public_tree":self.view.tree_work().ok().map(tree_json),
            "selected_public_tree_unknown_attempts":self.view.selected_tree_work_unknown_attempts(),
            "proof_pool_width":self.proof_pool.current_num_threads(),
            "proof_worker_concurrency_limit":2,"network_worker_concurrency_limit":2,
            "shared_crypto":crypto_delta_json(&stats,&self.crypto_base),
            "stages":self.stages,"stage_evictions":self.stage_evictions,
            "completed_native_turns":self.replay_turns,"completed_native_turn_evictions":self.replay_evictions,
            "receipt_authentication_only_ns":null,"receipt_authentication_only_ns_reason":"WalletV2 combines genuine authentication and coherent private receipt commit; combined duration is traced",
            "open_bootstrap_ns":null,"open_bootstrap_ns_reason":"startup occurs before this retained backend owns the selected wallet"});
                let delivery = serde_json::json!({"selected_original_release_only":self.selected_release_scope.is_some(),"released_delivery_only":self.delivery_scope.is_some(),
                "selected_original_scope":self.selected_release_scope.map(|scope| serde_json::json!({
                    "network_id_hex":hex::encode(scope.delivery.network_id),"profile_id_hex":hex::encode(scope.delivery.profile_id),
                    "wallet_id_hex":hex::encode(scope.delivery.wallet_id),"command_id":hex::encode(scope.delivery.local_command),
                    "transaction_id_hex":hex::encode(scope.delivery.transaction_id),"outbox_sha256":hex::encode(scope.delivery.outbox_sha256),
                    "prepare_request_sha256":hex::encode(scope.prepare_request_sha256),"required_verified_height":scope.delivery.required_verified_height})),
                "selected_recipient_observation_only":self.selected_recipient_transactions.is_some(),
                "selected_recipient_transaction_count":self.selected_recipient_transactions.as_ref().map(Vec::len),
                "released_delivery_authority_refusals":self.delivery_refusals,
                "released_delivery_stop_reason":self.delivery_stop_reason,
                "released_delivery_attempts":self.financial_submissions.load(Ordering::Acquire),
                "released_delivery_retryable_results":self.delivery_retryable_results,
                "released_delivery_last_submission_class":self.delivery_last_submission_class,
                "released_delivery_submissions":self.delivery_transport.lock().ok().map(|records| records.clone()),
                "released_delivery_submission_bound":64,
                "released_delivery_submission_overflow":self.financial_submissions.load(Ordering::Acquire)>64});
                data.as_object_mut()
                    .unwrap()
                    .extend(delivery.as_object().unwrap().clone());
                data
            },
        });
    }
}
fn wallet_error(error: WalletError) -> ActorError {
    match error {
        WalletError::Arithmetic => ActorError::Counter,
        _ => ActorError::Backend,
    }
}
fn encode<T: Serialize>(value: &T) -> Result<Zeroizing<Vec<u8>>, ActorError> {
    let raw = Zeroizing::new(serde_json::to_vec(value).map_err(|_| ActorError::Backend)?);
    if raw.len() > MAX_RECORD {
        return Err(ActorError::Backend);
    }
    Ok(raw)
}
fn decode<T: serde::de::DeserializeOwned>(raw: &[u8]) -> Result<T, ActorError> {
    if raw.len() > MAX_RECORD {
        return Err(ActorError::Backend);
    }
    serde_json::from_slice(raw).map_err(|_| ActorError::Backend)
}
fn key(prefix: &[u8], id: &Id) -> Vec<u8> {
    let mut result = Vec::with_capacity(prefix.len() + 32);
    result.extend_from_slice(prefix);
    result.extend_from_slice(id);
    result
}
fn local_id(text: &str) -> Result<[u8; 16], ActorError> {
    if text.len() != 32
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ActorError::Backend);
    }
    hex::decode(text)
        .map_err(|_| ActorError::Backend)?
        .try_into()
        .map_err(|_| ActorError::Backend)
}
fn transaction_id(text: &str) -> Result<Id, ActorError> {
    if text.len() != 64
        || !text
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(ActorError::Backend);
    }
    hex::decode(text)
        .map_err(|_| ActorError::Backend)?
        .try_into()
        .map_err(|_| ActorError::Backend)
}
fn expand_command(network: &Id, profile: &Id, wallet: &Id, local: &[u8; 16]) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-COMMAND-v1\0");
    hash.update(network);
    hash.update(profile);
    hash.update(wallet);
    hash.update(local);
    hash.finalize().into()
}
fn association_hash(value: &Association) -> Result<Id, ActorError> {
    let raw = encode(value)?;
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-RUNTIME-ASSOCIATION-v1\0");
    hash.update(&*raw);
    Ok(hash.finalize().into())
}
fn automatic_local_id(meta: &Scheduler, original: &Id, candidate: u32) -> [u8; 16] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-WALLET-AUTOMATIC-RECOVERY-v1\0");
    hash.update(meta.network);
    hash.update(meta.profile);
    hash.update(meta.wallet);
    hash.update(original);
    hash.update(candidate.to_be_bytes());
    let digest = hash.finalize();
    let mut local = [0; 16];
    local.copy_from_slice(&digest[..16]);
    local
}
fn rebase_deadline(saved: u64, boot: u64, max_delay: u64) -> Result<u64, ActorError> {
    boot.checked_add(saved.saturating_sub(boot).min(max_delay))
        .ok_or(ActorError::Counter)
}
fn now_ms() -> Result<u64, ActorError> {
    u64::try_from(
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map_err(|_| ActorError::Backend)?
            .as_millis(),
    )
    .map_err(|_| ActorError::Counter)
}
fn check_policy(policy: &RuntimePolicy) -> Result<(), ActorError> {
    if policy.version != 1
        || policy.max_candidates_per_root > 256
        || policy.max_active_roots > 256
        || (policy.enabled
            && (policy.max_candidates_per_root == 0
                || policy.max_active_roots == 0
                || policy.scope.is_none()))
    {
        return Err(ActorError::Backend);
    }
    if let Some(RecoveryScope::SelectedOriginals(ids)) = &policy.scope {
        if ids.is_empty() || ids.len() > 128 {
            return Err(ActorError::Backend);
        }
        for id in ids {
            transaction_id(id)?;
        }
    }
    Ok(())
}
fn deferred() -> RuntimeResponse {
    let mut r = RuntimeResponse::new(ResponseStatus::Deferred);
    r.error_code = Some(ResponseCode::TransportBusy);
    r
}
impl RuntimeBackend {
    pub(crate) fn new(
        mut wallet: WalletV2,
        mut view: VerifiedIncremental,
        config: RuntimeBackendConfig,
        crypto: Arc<NativeCrypto>,
    ) -> Result<Self, ActorError> {
        // The default-off S17 coordinator has its own explicitly offline
        // factory. The legacy runtime must refuse a candidate profile before
        // installing scheduler rows, queueing work or selecting any outbox.
        crate::require_active_profile(&config.genesis.ledger().context().profile)
            .map_err(wallet_error)?;
        config.validate()?;
        wallet
            .store
            .private_transport_pin(
                config
                    .private_network
                    .as_ref()
                    .map(|selection| selection.durable_pin()),
            )
            .map_err(wallet_error)?;
        wallet.refresh_view(&mut view).map_err(wallet_error)?;
        let (status, wallet_id, _) = wallet.runtime_status().map_err(wallet_error)?;
        let context = view.context();
        if status.network != context.network
            || status.profile != context.profile
            || context != config.genesis.ledger().context()
            || view.genesis_hash() != config.genesis.ledger().genesis_hash()
        {
            return Err(ActorError::Backend);
        }
        let stored = wallet.runtime_record(META_KEY).map_err(wallet_error)?;
        let new_store = stored.is_none();
        let mut meta = match stored {
            Some(raw) => decode(&raw)?,
            None => Scheduler::fresh(context.network, context.profile, wallet_id),
        };
        meta.check(context.network, context.profile, wallet_id)?;
        let boot_clock_ms = now_ms()?;
        meta.rebase_boot(boot_clock_ms)?;
        let mut boot_epoch = [0; 32];
        OsRng
            .try_fill_bytes(&mut boot_epoch)
            .map_err(|_| ActorError::Backend)?;
        let mut hash = Sha256::new();
        hash.update(b"CEC-WALLET-RUNTIME-SYNC-v1\0");
        hash.update(wallet_id);
        hash.update(context.network);
        hash.update(context.profile);
        let sync_ticket = hash.finalize().into();
        let mut backend = Self {
            swap_clock_uncertainty: None,
            selected_release_scope: None,
            selected_recipient_transactions: None,
            observation_scope: None,
            delivery_scope: None,
            delivery_refusals: 0,
            delivery_stop_reason: None,
            delivery_transport: Arc::new(Mutex::new(VecDeque::new())),
            delivery_retryable_results: 0,
            delivery_last_submission_class: None,
            observation_refusals: 0,
            financial_commands_started: 0,
            address_allocation_invocations: 0,
            financial_submissions: Arc::new(AtomicU64::new(0)),
            wallet,
            view,
            crypto,
            #[cfg(test)]
            turn_gate: None,
            #[cfg(test)]
            proof_gate: None,
            #[cfg(test)]
            export_gate: None,
            proof_pool: Arc::new(
                rayon::ThreadPoolBuilder::new()
                    .num_threads(2)
                    .thread_name(|i| format!("cec-runtime-proof-rayon-{i}"))
                    .build()
                    .map_err(|_| ActorError::Thread)?,
            ),
            config: Arc::new(config),
            meta,
            flights: BTreeMap::new(),
            control_flights: BTreeMap::new(),
            control_turn: true,
            tokens: BTreeMap::new(),
            sync_cancel: Arc::new(AtomicBool::new(false)),
            sync_ticket,
            sync_inflight: false,
            sync_requested: false,
            sync_generation: 0,
            requested_target: None,
            untrusted_target: None,
            verified_target: None,
            scan: None,
            background_progress: false,
            pending_selection: None,
            exports: BTreeMap::new(),
            export_cancel: Arc::new(AtomicBool::new(false)),
            export_inflight: false,
            export_cursor: None,
            pending_export_result: None,
            clock_floor_ms: boot_clock_ms,
            boot_clock_ms,
            boot_epoch,
            work: BackendWork::default(),
            report_sink: None,
            report_origin: Instant::now(),
            stages: VecDeque::with_capacity(256),
            stage_evictions: 0,
            replay_turns: VecDeque::with_capacity(16),
            replay_evictions: 0,
            crypto_base: cec_crypto::VerificationStats::default(),
        };
        if new_store {
            backend.persist(None, false, false)?;
        }
        Ok(backend)
    }
    pub(crate) fn work(&self) -> BackendWork {
        self.work
    }
    fn clock(&mut self) -> Result<u64, ActorError> {
        let elapsed = u64::try_from(self.report_origin.elapsed().as_millis())
            .map_err(|_| ActorError::Counter)?;
        self.clock_floor_ms = self.clock_floor_ms.max(
            self.boot_clock_ms
                .checked_add(elapsed)
                .ok_or(ActorError::Counter)?,
        );
        Ok(self.clock_floor_ms)
    }
    fn persist(
        &mut self,
        row: Option<&CommandRow>,
        activate: bool,
        retire: bool,
    ) -> Result<(), ActorError> {
        self.persist_with_reason(row, activate, retire, None)
    }
    fn persist_with_reason(
        &mut self,
        row: Option<&CommandRow>,
        activate: bool,
        retire: bool,
        reason: Option<&QueuedRecoveryReason>,
    ) -> Result<(), ActorError> {
        let mut changes = Vec::with_capacity(4);
        changes.push((META_KEY.to_vec(), Some(encode(&self.meta)?)));
        if let Some(reason) = reason {
            let row = row.ok_or(ActorError::Backend)?;
            row.check(&self.meta)?;
            reason.check(row)?;
            changes.push((
                key(RECOVERY_REASON_PREFIX, &row.intent),
                Some(encode(reason)?),
            ));
        }
        if let Some(row) = row {
            row.check(&self.meta)?;
            changes.push((key(COMMAND_PREFIX, &row.intent), Some(encode(row)?)));
            if activate {
                changes.push((
                    key(ACTIVE_PREFIX, &row.intent),
                    Some(encode(&ActiveReference::Payment { id: row.intent })?),
                ));
            }
            if retire {
                changes.push((key(ACTIVE_PREFIX, &row.intent), None));
            }
        }
        self.wallet.runtime_commit(&changes).map_err(wallet_error)?;
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)
    }
    fn row(&mut self, intent: &Id) -> Result<Option<CommandRow>, ActorError> {
        let value = self
            .wallet
            .runtime_record(&key(COMMAND_PREFIX, intent))
            .map_err(wallet_error)?;
        let mut row: Option<CommandRow> = value.as_ref().map(|r| decode(r)).transpose()?;
        if let Some(row) = &mut row {
            row.check(&self.meta)?;
            if row.intent != *intent {
                return Err(ActorError::Backend);
            }
            row.rebase_retry(self.boot_clock_ms, self.boot_epoch)?;
        }
        Ok(row)
    }
    fn id(&self, text: &str) -> Result<Id, ActorError> {
        Ok(expand_command(
            &self.meta.network,
            &self.meta.profile,
            &self.meta.wallet,
            &local_id(text)?,
        ))
    }
    fn response(row: &CommandRow, query: bool) -> RuntimeResponse {
        if row.capacity_deferred {
            let mut response = RuntimeResponse::new(ResponseStatus::Deferred);
            response.error_code = Some(ResponseCode::CapacityDeferred);
            response.command_id = Some(hex::encode(row.association.local_id));
            return response;
        }
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(hex::encode(row.association.local_id));
        response.command_progress = Some(row.progress());
        if query {
            response.transaction_id_hex = row.tx.map(hex::encode);
        }
        response
    }
    fn recovery_reason(
        &mut self,
        row: &CommandRow,
    ) -> Result<Option<QueuedRecoveryReason>, ActorError> {
        let raw = self
            .wallet
            .runtime_record(&key(RECOVERY_REASON_PREFIX, &row.intent))
            .map_err(wallet_error)?;
        let record: Option<QueuedRecoveryReason> = raw.as_ref().map(|r| decode(r)).transpose()?;
        if let Some(record) = &record {
            record.check(row)?;
        }
        Ok(record)
    }
    fn response_for_row(
        &mut self,
        row: &CommandRow,
        query: bool,
    ) -> Result<RuntimeResponse, ActorError> {
        if let Some(record) = self.recovery_reason(row)? {
            // Reserved/Outbox duties cannot be relabelled as unallocated.
            // Stored reason is the last selected scheduling observation;
            // successful native reservation clears it before worker dispatch.
            if let Some(code) = record.reason.code() {
                if queued_reason_shape(row)
                    && matches!(
                        self.wallet
                            .command_status(&row.intent)
                            .map_err(wallet_error)?,
                        CommandStatus::Unknown
                    )
                {
                    let mut response = deferred();
                    response.error_code = Some(code);
                    response.command_id = Some(hex::encode(row.association.local_id));
                    return Ok(response);
                }
            }
        }
        Ok(Self::response(row, query))
    }
    fn clear_recovery_reason(&mut self, row: &CommandRow) -> Result<(), ActorError> {
        if self
            .recovery_reason(row)?
            .is_some_and(|r| r.reason != RecoveryReason::Clear)
        {
            let record = QueuedRecoveryReason::new(row, RecoveryReason::Clear)?;
            self.persist_with_reason(Some(row), false, false, Some(&record))?;
        }
        Ok(())
    }
    fn admit(&mut self, association: Association) -> Result<RuntimeResponse, ActorError> {
        let intent = expand_command(
            &self.meta.network,
            &self.meta.profile,
            &self.meta.wallet,
            &association.local_id,
        );
        let payload_hash = association_hash(&association)?;
        if self
            .wallet
            .receiver_status(intent)
            .map_err(wallet_error)?
            .is_some()
            || self.export_row(&intent)?.is_some()
        {
            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
        }
        if let Some(existing) = self.row(&intent)? {
            if existing.payload_hash != payload_hash
                || encode(&existing.association)?.as_slice() != encode(&association)?.as_slice()
            {
                return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
            }
            return self.response_for_row(&existing, false);
        }
        if self.meta.active >= MAX_ACTIVE || self.scan.is_some() {
            return Ok(deferred());
        }
        if association.kind == AssociationKind::Recover {
            let reason = self
                .recovery_block_reason(association.original.as_ref().ok_or(ActorError::Backend)?)?;
            if let Some(code) = reason.code() {
                // Still refused before admission; no request/intent is invented.
                return Ok(RuntimeResponse::refused(code));
            }
        }
        let mut row = CommandRow {
            released: association.kind != AssociationKind::Prepare,
            association,
            payload_hash,
            intent,
            stage: Stage::Queued,
            tx: None,
            generation: 0,
            failures: 0,
            retry_after_ms: 0,
            retry_epoch: self.boot_epoch,
            fee_reserved: 0,
            charged: false,
            capacity_deferred: false,
        };
        let backing = match row.association.original {
            Some(original) => self.ensure_new_recovery_backing(row.intent, original)?,
            None => RecoveryBacking::Ready,
        };
        if backing == RecoveryBacking::CapacityDeferred {
            row.defer_capacity()?;
        }
        row.check(&self.meta)?;
        self.meta.active = self.meta.active.checked_add(1).ok_or(ActorError::Counter)?;
        self.persist(Some(&row), true, false)?;
        if backing == RecoveryBacking::CapacityDeferred {
            self.phase(row.intent, "recovery_capacity_deferred");
            return self.response_for_row(&row, false);
        }
        if let RecoveryBacking::DeferredReason(reason) = backing {
            self.backoff_with_reason(&mut row, reason)?;
            return self.response_for_row(&row, false);
        }
        if backing == RecoveryBacking::Unavailable {
            self.backoff(&mut row)?;
            let mut response = deferred();
            response.command_id = Some(hex::encode(row.association.local_id));
            return Ok(response);
        }
        let mut response = self.response_for_row(&row, false)?;
        response.status = ResponseStatus::Accepted;
        Ok(response)
    }
    /// Every new specific child rechecks actual ownership and monotonically
    /// backs its ordinal before native intent reservation or scheduler fees.
    /// Existing reserved intents/outboxes bypass this fresh-admission path.
    fn ensure_new_recovery_backing(
        &mut self,
        command: Id,
        original: Id,
    ) -> Result<RecoveryBacking, ActorError> {
        let raw = self
            .wallet
            .runtime_record(&key(BUDGET_PREFIX, &original))
            .map_err(wallet_error)?;
        let budget: RootBudget = raw
            .as_ref()
            .map(|r| decode(r))
            .transpose()?
            .unwrap_or_default();
        let Some(total) = next_recovery_backing(&budget, self.meta.policy.max_candidates_per_root)?
        else {
            return Ok(RecoveryBacking::DeferredReason(
                RecoveryReason::BudgetExhausted,
            ));
        };
        let started = Instant::now();
        let result =
            self.wallet
                .ensure_recovery_budget(&self.crypto, &mut self.view, original, total);
        self.duration_stage(command, "recovery_backing_checked", started);
        match result {
            Ok(()) => {
                // A real expansion changes the private selection; the
                // idempotent already-backed case leaves it unchanged.
                self.wallet
                    .refresh_view(&mut self.view)
                    .map_err(wallet_error)?;
                Ok(RecoveryBacking::Ready)
            }
            Err(WalletError::Limit) => Ok(RecoveryBacking::CapacityDeferred),
            Err(error) if retryable(&error) => Ok(scheduling_error_reason(&error)
                .map(RecoveryBacking::DeferredReason)
                .unwrap_or(RecoveryBacking::Unavailable)),
            Err(error) => Err(wallet_error(error)),
        }
    }
    fn permitted(&mut self, original: &Id) -> Result<bool, ActorError> {
        Ok(self.recovery_block_reason(original)? == RecoveryReason::Clear)
    }
    fn recovery_block_reason(&mut self, original: &Id) -> Result<RecoveryReason, ActorError> {
        let policy = &self.meta.policy;
        if !policy.enabled {
            return Ok(RecoveryReason::PolicyDisabled);
        }
        let in_scope = match &policy.scope {
            Some(RecoveryScope::CurrentAndFutureOwnedOriginals) => true,
            Some(RecoveryScope::SelectedOriginals(ids)) => ids
                .iter()
                .any(|id| transaction_id(id).is_ok_and(|id| id == *original)),
            None => false,
        };
        if !in_scope {
            return Ok(RecoveryReason::ScopeExcluded);
        }
        let budget = self
            .wallet
            .runtime_record(&key(BUDGET_PREFIX, original))
            .map_err(wallet_error)?;
        let budget: RootBudget = budget
            .as_ref()
            .map(|r| decode(r))
            .transpose()?
            .unwrap_or_default();
        let fee = self.view.network_descriptor().fee();
        Ok(recovery_budget_reason(
            policy,
            &budget,
            self.meta.reserved_recovery_fee,
            self.meta.active_recovery_roots,
            fee,
        ))
    }
    fn charge_recovery(&mut self, row: &mut CommandRow) -> Result<(), ActorError> {
        if row.charged {
            return Ok(());
        }
        let original = row.association.original.ok_or(ActorError::Backend)?;
        if !self.permitted(&original)? {
            return Err(ActorError::Backend);
        }
        let raw = self
            .wallet
            .runtime_record(&key(BUDGET_PREFIX, &original))
            .map_err(wallet_error)?;
        let mut budget: RootBudget = raw
            .as_ref()
            .map(|r| decode(r))
            .transpose()?
            .unwrap_or_default();
        let fee = self.view.network_descriptor().fee();
        if budget.candidates == 0 {
            self.meta.active_recovery_roots = self
                .meta
                .active_recovery_roots
                .checked_add(1)
                .ok_or(ActorError::Counter)?;
        }
        budget.candidates = budget
            .candidates
            .checked_add(1)
            .ok_or(ActorError::Counter)?;
        budget.reserved_fee = budget
            .reserved_fee
            .checked_add(fee)
            .ok_or(ActorError::Counter)?;
        self.meta.reserved_recovery_fee = self
            .meta
            .reserved_recovery_fee
            .checked_add(fee)
            .ok_or(ActorError::Counter)?;
        row.fee_reserved = fee;
        row.charged = true;
        self.wallet
            .runtime_commit(&[
                (META_KEY.to_vec(), Some(encode(&self.meta)?)),
                (key(COMMAND_PREFIX, &row.intent), Some(encode(row)?)),
                (key(BUDGET_PREFIX, &original), Some(encode(&budget)?)),
            ])
            .map_err(wallet_error)?;
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)
    }
    // One indexed original per bounded actor turn; the logical cursor includes
    // attempted ineligible rows, and is durably retained independently of the
    // active command scheduling cursor. No terminal-history enumeration.
    fn discover_recovery(&mut self) -> Result<(), ActorError> {
        if self.pending_selection.is_some()
            || self.meta.paused
            || !self.meta.policy.enabled
            || self.meta.active >= MAX_ACTIVE
            || self.clock()? < self.meta.discovery_after_ms
        {
            return Ok(());
        }
        let page = self
            .wallet
            .recovery_originals(&self.crypto, &mut self.view, self.meta.discovery_cursor, 1)
            .map_err(wallet_error)?;
        if page.originals.len() > 1 {
            return Err(ActorError::Backend);
        }
        let cursor_changed = self.meta.discovery_cursor != page.next;
        self.meta.discovery_cursor = page.next;
        self.meta.discovery_after_ms = self.clock()?.checked_add(250).ok_or(ActorError::Counter)?;
        for original in page.originals {
            if !self.permitted(&original)? {
                continue;
            }
            let raw = self
                .wallet
                .runtime_record(&key(BUDGET_PREFIX, &original))
                .map_err(wallet_error)?;
            let budget: RootBudget = raw
                .as_ref()
                .map(|r| decode(r))
                .transpose()?
                .unwrap_or_default();
            let local = automatic_local_id(&self.meta, &original, budget.candidates);
            let response = self.admit(Association {
                schema: SCHEMA.into(),
                local_id: local,
                kind: AssociationKind::Recover,
                address: None,
                amount: None,
                original: Some(original),
            })?;
            if response.status == ResponseStatus::Refused {
                return Err(ActorError::Backend);
            }
        }
        if cursor_changed {
            self.persist(None, false, false)
        } else {
            Ok(())
        }
    }
    fn backoff(&mut self, row: &mut CommandRow) -> Result<(), ActorError> {
        self.update_backoff(row)?;
        self.persist(Some(row), false, false)
    }
    fn backoff_selection_error(
        &mut self,
        row: &mut CommandRow,
        error: &WalletError,
    ) -> Result<(), ActorError> {
        if queued_reason_shape(row)
            && matches!(
                self.wallet
                    .command_status(&row.intent)
                    .map_err(wallet_error)?,
                CommandStatus::Unknown
            )
        {
            if let Some(reason) = scheduling_error_reason(error) {
                return self.backoff_with_reason(row, reason);
            }
        }
        self.backoff(row)
    }
    fn backoff_with_reason(
        &mut self,
        row: &mut CommandRow,
        reason: RecoveryReason,
    ) -> Result<(), ActorError> {
        if reason == RecoveryReason::Clear {
            return Err(ActorError::Backend);
        }
        let record = QueuedRecoveryReason::new(row, reason)?;
        self.update_backoff(row)?;
        // Reason, retry deadline and scheduler cursor share one private ACK.
        self.persist_with_reason(Some(row), false, false, Some(&record))
    }
    fn update_backoff(&mut self, row: &mut CommandRow) -> Result<(), ActorError> {
        row.retry_epoch = self.boot_epoch;
        row.failures = row.failures.saturating_add(1);
        let delay = 250u64
            .checked_shl(u32::from(row.failures.min(7)))
            .ok_or(ActorError::Counter)?
            .min(30_000);
        row.retry_after_ms = self
            .clock()?
            .checked_add(delay)
            .ok_or(ActorError::Counter)?;
        Ok(())
    }
    fn retire_unallocated_terminal_recovery(
        &mut self,
        row: &CommandRow,
    ) -> Result<bool, ActorError> {
        if row.association.kind != AssociationKind::Recover
            || row.stage != Stage::Queued
            || !matches!(
                self.wallet
                    .command_status(&row.intent)
                    .map_err(wallet_error)?,
                CommandStatus::Unknown
            )
        {
            return Ok(false);
        }
        if !queued_precharge_shape(row, self.flights.contains_key(&row.intent))
            || !self
                .wallet
                .runtime_intent_unallocated(row.intent)
                .map_err(wallet_error)?
        {
            return Err(ActorError::Backend);
        }
        let original = row.association.original.ok_or(ActorError::Backend)?;
        if !self
            .wallet
            .runtime_original_retired(&self.crypto, &mut self.view, original)
            .map_err(wallet_error)?
        {
            return Ok(false);
        }
        self.retire_runtime(row)?;
        Ok(true)
    }
    fn next_row(&mut self, pool: Pool) -> Result<Option<CommandRow>, ActorError> {
        let after = self.meta.cursor.as_deref().unwrap_or(ACTIVE_PREFIX);
        let rows = self
            .wallet
            .runtime_page(Some(after), PAGE)
            .map_err(wallet_error)?;
        let now = self.clock()?;
        let mut last = None;
        for (logical, raw) in rows {
            if !logical.starts_with(ACTIVE_PREFIX) {
                self.meta.cursor = None;
                break;
            }
            let reference: ActiveReference = decode(&raw)?;
            let intent = match reference {
                ActiveReference::Payment { id } => id,
            };
            if logical != key(ACTIVE_PREFIX, &intent) {
                return Err(ActorError::Backend);
            }
            last = Some(logical);
            let mut row = self.row(&intent)?.ok_or(ActorError::Backend)?;
            if self.retire_unallocated_terminal_recovery(&row)? {
                continue;
            }
            // PAGE-bounded ACTIVE reconciliation also covers warm/no-suffix
            // conflicts and ordinary Prepared intents with an inflight proof.
            self.wallet
                .reconcile_runtime_command(&self.crypto, &mut self.view, intent)
                .map_err(wallet_error)?;
            if self
                .wallet
                .runtime_command_retired(&self.crypto, &mut self.view, intent)
                .map_err(wallet_error)?
            {
                self.retire_runtime(&row)?;
                continue;
            }
            if self.flights.contains_key(&intent) || row.retry_after_ms > now {
                continue;
            }
            if let Some(tx) = row.tx {
                // Replay inclusion is checked through native WalletV2; endpoint
                // status and authentic receipt alone never release real locks.
                if self
                    .view
                    .applied(&tx)
                    .map_err(|_| ActorError::Backend)?
                    .is_some()
                {
                    let checked = self
                        .wallet
                        .inspect_inclusion(&self.crypto, &mut self.view, tx)
                        .map_err(wallet_error)?;
                    self.wallet.apply_inclusion(checked).map_err(wallet_error)?;
                    self.wallet
                        .refresh_view(&mut self.view)
                        .map_err(wallet_error)?;
                    row.stage = Stage::CheckpointIncluded;
                    self.retire_runtime(&row)?;
                    self.phase(row.intent, "checkpoint_included_durable");
                    continue;
                }
            }
            let runnable = match pool {
                Pool::Proof => matches!(row.stage, Stage::Queued | Stage::Reserved),
                Pool::Network => row.stage == Stage::Outbox && row.released,
            };
            if runnable {
                self.meta.cursor = last;
                return Ok(Some(row));
            }
        }
        if last.is_some() {
            self.meta.cursor = last;
        } else {
            self.meta.cursor = None;
        }
        Ok(None)
    }
    fn retire_runtime(&mut self, row: &CommandRow) -> Result<(), ActorError> {
        // Persist a fresh generation with active removal. An already running
        // worker keeps its owned flight until joined, but can never publish or
        // reactivate this terminal reservation after returning.
        let mut retired = row.clone();
        // Classify against the original retained generation BEFORE advancing it.
        // No valid uncharged Queued source can have allocated a native flight.
        let mut changes = Vec::with_capacity(4);
        let original = match row.association.original {
            Some(original) => Some(original),
            None => match self
                .wallet
                .command_status(&row.intent)
                .map_err(wallet_error)?
            {
                CommandStatus::Outbox { tx } => Some(tx),
                _ => row.tx,
            },
        };
        if let Some(original) = original {
            let raw = self
                .wallet
                .runtime_record(&key(BUDGET_PREFIX, &original))
                .map_err(wallet_error)?;
            // Preserve the existing mandatory candidate-budget association.
            // Ordinary originals need not have admitted any recovery candidate.
            if row.association.original.is_some() && raw.is_none() {
                if !queued_precharge_shape(row, self.flights.contains_key(&row.intent))
                    || !self
                        .wallet
                        .runtime_budgetless_child_retired(
                            &self.crypto,
                            &mut self.view,
                            row.intent,
                            original,
                        )
                        .map_err(wallet_error)?
                {
                    return Err(ActorError::Backend);
                }
            }
            if let Some(raw) = raw {
                let mut budget: RootBudget = decode(&raw)?;
                if !budget.closed && budget.candidates == 0 {
                    return Err(ActorError::Backend);
                }
                if !budget.closed
                    && self
                        .wallet
                        .runtime_original_retired(&self.crypto, &mut self.view, original)
                        .map_err(wallet_error)?
                {
                    // Closing a natively terminal root releases scheduling
                    // capacity only; fee/candidate highwaters never refund.
                    budget.closed = true;
                    if budget.candidates != 0 {
                        self.meta.active_recovery_roots = self
                            .meta
                            .active_recovery_roots
                            .checked_sub(1)
                            .ok_or(ActorError::Counter)?;
                    }
                    changes.push((key(BUDGET_PREFIX, &original), Some(encode(&budget)?)));
                }
            }
        }
        retired.generation = self.meta.generation()?;
        self.meta.active = self.meta.active.checked_sub(1).ok_or(ActorError::Counter)?;
        changes.push((META_KEY.to_vec(), Some(encode(&self.meta)?)));
        changes.push((key(COMMAND_PREFIX, &row.intent), Some(encode(&retired)?)));
        changes.push((key(ACTIVE_PREFIX, &row.intent), None));
        self.wallet.runtime_commit(&changes).map_err(wallet_error)?;
        self.wallet
            .refresh_view(&mut self.view)
            .map_err(wallet_error)
    }
    fn flight(&mut self, row: &mut CommandRow, pool: Pool) -> Result<JobTicket, ActorError> {
        if self.flights.len() >= MAX_INFLIGHT || self.flights.contains_key(&row.intent) {
            return Err(ActorError::Backend);
        }
        row.generation = self.meta.generation()?;
        self.persist(Some(row), false, false)?;
        let ticket = JobTicket {
            id: row.intent,
            generation: row.generation,
        };
        self.flights.insert(
            row.intent,
            Flight {
                ticket,
                pool,
                clock: Arc::new(
                    JobClock::new(self.report_origin)
                        .with_submission_counter(self.financial_submissions.clone())
                        .with_delivery(self.delivery_scope, self.delivery_transport.clone()),
                ),
            },
        );
        Ok(ticket)
    }
    fn endpoint(&mut self) -> SocketAddr {
        let index = usize::from(self.meta.endpoint_cursor) % self.config.endpoints.len();
        self.meta.endpoint_cursor = ((index + 1) % self.config.endpoints.len()) as u16;
        self.config.endpoints[index]
    }
    fn advance_scan(&mut self) -> Result<(), ActorError> {
        let Some(mut scan) = self.scan.take() else {
            return Ok(());
        };
        let started = Instant::now();
        let finished = match self.wallet.scan_runtime_chunk(&self.crypto, &mut scan, 1) {
            Ok(finished) => finished,
            Err(error) => {
                self.wallet
                    .cancel_runtime_scan(scan)
                    .map_err(wallet_error)?;
                self.wallet
                    .refresh_view(&mut self.view)
                    .map_err(wallet_error)?;
                return Err(wallet_error(error));
            }
        };
        if finished {
            self.pending_selection = None;
            self.view = self
                .wallet
                .commit_runtime_replay(scan, &self.config.genesis, &self.config.public_pages)
                .map_err(wallet_error)?;
            self.phase(self.sync_ticket, "private_replay_committed");
            self.verified_target = self.requested_target;
            self.meta.sync_after_ms = self
                .clock()?
                .checked_add(SYNC_INTERVAL_MS)
                .ok_or(ActorError::Counter)?;
            self.persist(None, false, false)?;
            if let Some((ticket, result)) = self.pending_export_result.take() {
                self.apply_export(
                    ticket,
                    WorkerResult::Network(result.map(NativeNetworkResult::Export)),
                )?;
            }
        } else {
            self.scan = Some(scan);
        }
        self.work.scan_chunks_completed = self
            .work
            .scan_chunks_completed
            .checked_add(1)
            .ok_or(ActorError::Counter)?;
        self.work.scan_elapsed_ns = self
            .work
            .scan_elapsed_ns
            .checked_add(
                u64::try_from(started.elapsed().as_nanos()).map_err(|_| ActorError::Counter)?,
            )
            .ok_or(ActorError::Counter)?;
        self.background_progress = true;
        Ok(())
    }
    fn history(
        &mut self,
        kind: HistoryKind,
        token: Option<String>,
        limit: u16,
    ) -> Result<RuntimeResponse, ActorError> {
        if !(1..=32).contains(&limit) {
            return Ok(RuntimeResponse::refused(ResponseCode::InvalidFrame));
        }
        // Coherent scan chunks are deliberately unselected. Defer before
        // consuming the actor's cursor; no provisional history is observable.
        if self.scan.is_some() {
            return Ok(deferred());
        }
        let previous = match token {
            Some(token) => {
                let id = transaction_id(&token)?;
                let Some(token) = self.tokens.remove(&id) else {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                };
                if token.kind != kind {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                Some(token.cursor)
            }
            None => None,
        };
        let family = match kind {
            HistoryKind::Operations => wallet_store::HistoryKind::Operations,
            HistoryKind::Receipts => wallet_store::HistoryKind::Receipts,
            HistoryKind::Events => wallet_store::HistoryKind::Events,
        };
        let page = match self
            .wallet
            .history(family, previous.as_ref(), usize::from(limit))
        {
            Ok(page) => page,
            Err(_) => return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused)),
        };
        let mut items = Vec::with_capacity(page.items.len());
        for item in page.items {
            items.push(match item {
                HistoryItem::Operation(op) => HistoryEntry::Operation {
                    tx_id_hex: hex::encode(op.tx),
                    sequence: op.sequence,
                    original_tx_id_hex: op.original.map(hex::encode),
                    owned_input_count: u16::try_from(op.owned_real_inputs.len())
                        .map_err(|_| ActorError::Backend)?,
                    current_state: self
                        .wallet
                        .runtime_operation_state(&mut self.view, op.tx)
                        .map_err(wallet_error)?
                        .map(|state| match state {
                            wallet_store::CurrentState::Pending => HistoryCurrentState::Pending,
                            wallet_store::CurrentState::Final => HistoryCurrentState::Final,
                            wallet_store::CurrentState::Conflicted => {
                                HistoryCurrentState::Conflicted
                            }
                            wallet_store::CurrentState::Guarded => HistoryCurrentState::Guarded,
                            wallet_store::CurrentState::Checkpointed => {
                                HistoryCurrentState::Checkpointed
                            }
                            wallet_store::CurrentState::Recovered => HistoryCurrentState::Recovered,
                        }),
                },
                HistoryItem::Receipt(receipt) => HistoryEntry::Receipt {
                    tx_id_hex: hex::encode(receipt.tx),
                    sequence: receipt.sequence,
                    length: receipt.bytes.length,
                    digest_hex: hex::encode(receipt.bytes.digest),
                },
                HistoryItem::Event(event) => HistoryEntry::Event {
                    sequence: event.sequence,
                    event_type: match event.data {
                        EventData::Operation { .. } => HistoryEventType::Operation,
                        EventData::Receipt { .. } => HistoryEventType::Receipt,
                        EventData::Counter { .. } => HistoryEventType::Counter,
                        EventData::State { .. } => HistoryEventType::State,
                        EventData::Note { .. } => HistoryEventType::Note,
                        EventData::Contradiction { .. } => HistoryEventType::Contradiction,
                        EventData::Intent { .. } => HistoryEventType::Intent,
                        EventData::IntentProved { .. } => HistoryEventType::IntentProved,
                        EventData::Invalidation { .. } => HistoryEventType::Invalidation,
                    },
                },
            });
        }
        let next_cursor = if let Some(cursor) = page.next {
            if self.tokens.len() == MAX_TOKENS {
                return Ok(deferred());
            }
            let mut token = [0u8; 32];
            for _ in 0..4 {
                OsRng.fill_bytes(&mut token);
                if !self.tokens.contains_key(&token) {
                    break;
                }
            }
            if self.tokens.contains_key(&token) {
                return Err(ActorError::Backend);
            }
            self.tokens.insert(token, HistoryToken { kind, cursor });
            Some(hex::encode(token))
        } else {
            None
        };
        let (_, _, generation) = self.wallet.runtime_status().map_err(wallet_error)?;
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.history_page = Some(HistoryPagePayload {
            kind,
            generation,
            items,
            next_cursor,
        });
        Ok(response)
    }
    fn commands(&mut self, command: TypedRuntimeCommand) -> Result<RuntimeResponse, ActorError> {
        let selected_recipient_query =
            self.selected_recipient_transactions
                .as_ref()
                .is_some_and(|txs| {
                    matches!(&command, TypedRuntimeCommand::ReceivedSpendability { tx_id_hex }
                if transaction_id(tx_id_hex).is_ok_and(|tx| txs.contains(&tx)))
                });
        // Selected-100 scopes expose only exact command/receipt observations.
        // General History paging can include foreign commands and is refused.
        let foreign_history = (self.selected_release_scope.is_some()
            || self.selected_recipient_transactions.is_some())
            && matches!(&command, TypedRuntimeCommand::History { .. });
        let foreign_recipient = self
            .selected_recipient_transactions
            .as_ref()
            .is_some_and(|txs| {
                matches!(&command, TypedRuntimeCommand::ReceivedSpendability { tx_id_hex }
                if !transaction_id(tx_id_hex).is_ok_and(|tx| txs.contains(&tx)))
            });
        let selected_release = self.selected_release_scope.is_some_and(|scope| {
            matches!(&command, TypedRuntimeCommand::Release { command_id }
                if local_id(command_id).is_ok_and(|id| id == scope.delivery.local_command))
        });
        if self
            .restricted_observation()
            .is_some_and(|scope| !scope.permits(&command))
            && !selected_release
            && !selected_recipient_query
            || foreign_history
            || foreign_recipient
        {
            let refusals = if self.delivery_scope.is_some() {
                &mut self.delivery_refusals
            } else {
                &mut self.observation_refusals
            };
            *refusals = refusals.checked_add(1).ok_or(ActorError::Counter)?;
            return Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded));
        }
        if matches!(
            &command,
            TypedRuntimeCommand::Prepare { .. }
                | TypedRuntimeCommand::SwapPrepare { .. }
                | TypedRuntimeCommand::Send { .. }
                | TypedRuntimeCommand::Recover { .. }
                | TypedRuntimeCommand::Release { .. }
        ) {
            self.financial_commands_started = self
                .financial_commands_started
                .checked_add(1)
                .ok_or(ActorError::Counter)?;
        }
        match command {
            #[cfg(feature = "pndr-send-candidate")]
            TypedRuntimeCommand::ContactPayment { .. } => {
                // Only the explicitly enrolled PNDR owner backend may accept
                // contact commands; the legacy raw-address backend fails closed.
                Ok(RuntimeResponse::refused(ResponseCode::AuthorityGuarded))
            }
            TypedRuntimeCommand::SwapNative { operation } => self.swap_native_command(operation),
            TypedRuntimeCommand::SwapPrepare {
                command_id,
                terms_hex,
                claim_address,
                refund_address,
                amount,
            } => {
                if self.scan.is_some() || self.meta.paused {
                    return Ok(deferred());
                }
                let id = self.id(&command_id)?;
                if self.row(&id)?.is_some() || self.export_row(&id)?.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                let raw = hex::decode(terms_hex).map_err(|_| ActorError::Backend)?;
                let terms = cec_crypto::swap::SwapPublicTerms::decode(&raw)
                    .map_err(|_| ActorError::Backend)?;
                let claim =
                    PaymentRequest::from_address(&claim_address, &self.meta.network, amount)
                        .map_err(wallet_error)?;
                let refund =
                    PaymentRequest::from_address(&refund_address, &self.meta.network, amount)
                        .map_err(wallet_error)?;
                let digest =
                    WalletV2::swap_request_digest(&terms, &claim, &refund).map_err(wallet_error)?;
                if let Some(old) = self.wallet.swap_outbox(id).map_err(wallet_error)? {
                    if old.request_digest != digest {
                        return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                    }
                } else {
                    match self.wallet.reserve_swap_proof(
                        &mut self.view,
                        id,
                        &terms,
                        &claim,
                        &refund,
                    ) {
                        Ok(_) => {}
                        Err(WalletError::Consolidation) => {
                            return Ok(RuntimeResponse::refused(
                                ResponseCode::ConsolidationRequired,
                            ));
                        }
                        Err(WalletError::NotSynchronized) => {
                            return Ok(RuntimeResponse::refused(ResponseCode::HistoryNotReady));
                        }
                        Err(WalletError::Limit) => {
                            return Ok(RuntimeResponse::refused(ResponseCode::CapacityDeferred));
                        }
                        Err(_) => {
                            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                        }
                    }
                    self.meta.swap_after_ms = self.clock()?;
                }
                let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
                response.command_id = Some(command_id);
                Ok(response)
            }
            TypedRuntimeCommand::SwapPrepared { command_id } => {
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                let id = self.id(&command_id)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = Some(command_id);
                if let Some(outbox) = self.wallet.swap_outbox(id).map_err(wallet_error)? {
                    response.command_progress = Some(CommandProgress::SwapFrozen);
                    response.swap_lock_id_hex = Some(hex::encode(outbox.lock_id));
                    response.swap_lock_b64 = Some(cec_api::encode(&outbox.bytes));
                } else if self
                    .wallet
                    .store
                    .swap_intent(&id)
                    .map_err(wallet_error)?
                    .is_some()
                {
                    response.command_progress = Some(CommandProgress::SwapReserved);
                } else {
                    response.command_progress = Some(CommandProgress::Unknown);
                }
                Ok(response)
            }
            TypedRuntimeCommand::Status => {
                let (status, _, generation) = self.wallet.runtime_status().map_err(wallet_error)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.payload = Some(StatusPayload {
                    generation,
                    verified_height: self.view.height(),
                    private_scan_height: status
                        .private_floor
                        .as_ref()
                        .map(|f| f.height)
                        .unwrap_or(0),
                    pending_commands: self.meta.active,
                    active_recovery_roots: self.meta.active_recovery_roots,
                    policy_enabled: self.meta.policy.enabled,
                    paused: self.meta.paused,
                    sync_phase: if status.seed_only_guard || status.contradiction_guard {
                        SyncPhase::Guarded
                    } else if self.scan.is_some()
                        || self.sync_inflight
                        || self.sync_requested
                        || status.synchronizing
                    {
                        SyncPhase::CatchingUp
                    } else if self.verified_target == self.requested_target
                        && self.verified_target.is_some()
                        && status.private_floor.as_ref().map(|f| f.height)
                            == Some(self.view.height())
                    {
                        SyncPhase::VerifiedTarget
                    } else {
                        SyncPhase::Cached
                    },
                    seed_only_guard: status.seed_only_guard,
                    contradiction_guard: status.contradiction_guard,
                    requested_target_height: self.requested_target,
                    untrusted_target_height: self.untrusted_target,
                });
                Ok(response)
            }
            TypedRuntimeCommand::Receive { command_id } => {
                let id = self.id(&command_id)?;
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                if self.row(&id)?.is_some() || self.export_row(&id)?.is_some() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                self.address_allocation_invocations = self
                    .address_allocation_invocations
                    .checked_add(1)
                    .ok_or(ActorError::Counter)?;
                let address = self.wallet.receive_for_command(id).map_err(wallet_error)?;
                self.wallet
                    .refresh_view(&mut self.view)
                    .map_err(wallet_error)?;
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = Some(command_id);
                response.receive_address = Some(address);
                Ok(response)
            }
            TypedRuntimeCommand::Sync => {
                if self.scan.is_some() || self.sync_inflight || self.sync_requested {
                    return Ok(deferred());
                }
                self.sync_requested = true;
                self.meta.sync_after_ms = self.clock()?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::ReceivedSpendability { tx_id_hex } => {
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                let tx = transaction_id(&tx_id_hex)?;
                let observed =
                    match self
                        .wallet
                        .received_spendability(&mut self.view, &self.crypto, tx)
                    {
                        Ok(observed) => observed,
                        Err(error) if retryable(&error) => return Ok(deferred()),
                        Err(_) => {
                            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                        }
                    };
                self.phase(tx, "recipient_witness_eligibility_checked");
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
            TypedRuntimeCommand::CommandStatus { command_id } => {
                let id = self.id(&command_id)?;
                // Coherent private replay excludes committed-only queries just
                // like Receive and ReceivedSpendability. Busy is a temporary
                // observation gap, not a fatal backend or changed command.
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                if let Some(export) = self.export_row(&id)? {
                    return Ok(Self::export_response(&export, true));
                }
                if let Some(address) = self.wallet.receiver_status(id).map_err(wallet_error)? {
                    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                    response.command_id = Some(command_id);
                    response.receive_address = Some(address);
                    return Ok(response);
                }
                let row = self.row(&id)?;
                match row {
                    Some(row) => self.response_for_row(&row, true),
                    None => {
                        let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
                        response.command_id = Some(command_id);
                        response.command_progress = Some(CommandProgress::Unknown);
                        Ok(response)
                    }
                }
            }
            TypedRuntimeCommand::History {
                kind,
                cursor,
                limit,
            } => self.history(kind, cursor, limit),
            TypedRuntimeCommand::Pause | TypedRuntimeCommand::Resume => {
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                self.meta.paused = matches!(command, TypedRuntimeCommand::Pause);
                self.persist(None, false, false)?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Policy { policy } => {
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                if check_policy(&policy).is_err() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                self.meta.policy = policy;
                self.persist(None, false, false)?;
                Ok(RuntimeResponse::new(ResponseStatus::Accepted))
            }
            TypedRuntimeCommand::Export { command_id, path } => self.admit_export(command_id, path),
            TypedRuntimeCommand::Send {
                command_id,
                address,
                amount,
            } => {
                if PaymentRequest::from_address(&address, &self.meta.network, amount).is_err() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                self.admit(Association {
                    schema: SCHEMA.into(),
                    local_id: local_id(&command_id)?,
                    kind: AssociationKind::Send,
                    address: Some(address),
                    amount: Some(amount),
                    original: None,
                })
            }
            TypedRuntimeCommand::Prepare {
                command_id,
                address,
                amount,
            } => {
                if PaymentRequest::from_address(&address, &self.meta.network, amount).is_err() {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                }
                self.admit(Association {
                    schema: SCHEMA.into(),
                    local_id: local_id(&command_id)?,
                    kind: AssociationKind::Prepare,
                    address: Some(address),
                    amount: Some(amount),
                    original: None,
                })
            }
            TypedRuntimeCommand::Recover {
                command_id,
                original_tx_id_hex,
            } => self.admit(Association {
                schema: SCHEMA.into(),
                local_id: local_id(&command_id)?,
                kind: AssociationKind::Recover,
                address: None,
                amount: None,
                original: Some(transaction_id(&original_tx_id_hex)?),
            }),
            TypedRuntimeCommand::Release { command_id } => {
                if self.scan.is_some() {
                    return Ok(deferred());
                }
                if let Some(scope) = self.selected_release_scope {
                    self.validate_selected_original(scope)?;
                }
                let id = self.id(&command_id)?;
                let Some(mut row) = self.row(&id)? else {
                    return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
                };
                row.released = true;
                self.persist(Some(&row), false, false)?;
                self.response_for_row(&row, false)
            }
            TypedRuntimeCommand::Stop => Ok(RuntimeResponse::refused(ResponseCode::WrongLane)),
        }
    }
}
impl Backend for RuntimeBackend {
    fn take_background_progress(&mut self) -> bool {
        std::mem::take(&mut self.background_progress)
    }
    #[cfg(test)]
    fn before_actor_turn(&mut self) -> Result<(), ActorError> {
        if let Some(gate) = &self.turn_gate {
            if gate.turn_armed.swap(false, Ordering::AcqRel) {
                gate.block(1).map_err(|_| ActorError::Backend)?;
            }
        }
        Ok(())
    }
    #[cfg(test)]
    fn proof_delivery_observer(job: &NativeProofJob) -> Option<Arc<AtomicBool>> {
        job.gate.as_ref().map(|g| g.delivered.clone())
    }
    type ProofJob = NativeProofJob;
    type NetworkJob = NativeNetworkJob;
    type ProofResult = NativeProofResult;
    type NetworkResult = NativeNetworkResult;
    fn select_work(
        &mut self,
        pool: Pool,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        self.wallet
            .store
            .check_native_writable()
            .map_err(wallet_error)?;
        let authority = self.actor_public_authority();
        let _public_storage = authority
            .as_ref()
            .map(|a| a.storage_lock())
            .transpose()
            .map_err(|_| ActorError::Backend)?;
        self.attach_native_publication_budget(None)?;
        let result = self.select_native_work(pool);
        self.publish_report();
        result
    }
    fn apply_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<NativeProofResult, NativeNetworkResult>,
    ) -> Result<Apply, ActorError> {
        self.wallet
            .store
            .check_native_writable()
            .map_err(wallet_error)?;
        let authority = self.actor_public_authority();
        let _public_storage = authority
            .as_ref()
            .map(|a| a.storage_lock())
            .transpose()
            .map_err(|_| ActorError::Backend)?;
        self.attach_native_publication_budget(None)?;
        let result = self.apply_native_result(ticket, result);
        self.publish_report();
        result
    }
    fn cancel_all_durable(&mut self, reason: DeferReason) -> Result<(), ActorError> {
        self.wallet
            .store
            .check_native_writable()
            .map_err(wallet_error)?;
        let authority = self.actor_public_authority();
        let _public_storage = authority
            .as_ref()
            .map(|a| a.storage_lock())
            .transpose()
            .map_err(|_| ActorError::Backend)?;
        self.attach_native_publication_budget(None)?;
        let result = self.cancel_native_durable(reason);
        self.publish_report();
        result
    }
    fn execute(&mut self, request: RuntimeRequest) -> Result<RuntimeResponse, ActorError> {
        self.wallet
            .store
            .check_native_writable()
            .map_err(wallet_error)?;
        let authority = self.actor_public_authority();
        let _public_storage = authority
            .as_ref()
            .map(|a| a.storage_lock())
            .transpose()
            .map_err(|_| ActorError::Backend)?;
        self.attach_native_publication_budget(None)?;
        let result = self.commands(request.command);
        self.publish_report();
        result
    }

    fn prove(job: NativeProofJob) -> Result<NativeProofResult, WorkerError> {
        let _clock = JobClockGuard::start(job.clock.clone());
        #[cfg(test)]
        if let Some(gate) = &job.gate {
            gate.block(1)?;
        }
        let result = job
            .pool
            .install(|| match job.intent {
                NativeProofIntent::Payment(p) => {
                    p.prove(&job.crypto).map(NativeProofResult::Payment)
                }
                NativeProofIntent::Swap(p) => p.prove(&job.crypto).map(NativeProofResult::Swap),
            })
            .map_err(|_| WorkerError::Failed);
        #[cfg(test)]
        if let Some(gate) = &job.gate {
            gate.block(2)?;
        }
        result
    }
    fn network(job: NativeNetworkJob) -> Result<NativeNetworkResult, WorkerError> {
        let clock = match &job {
            NativeNetworkJob::Export { clock, .. }
            | NativeNetworkJob::Outbox { clock, .. }
            | NativeNetworkJob::Sync { clock, .. }
            | NativeNetworkJob::Resolve { clock, .. } => clock.clone(),
            NativeNetworkJob::Swap { clock, .. } => clock.clone(),
        };
        let _clock = JobClockGuard::start(clock.clone());
        // The same mutex excludes actor turns and cache-writing Sync workers
        // throughout public request guards and response handling.
        let public_authority = match &job {
            NativeNetworkJob::Swap {
                public_guard: Some(guard),
                ..
            } => Some(guard.authority.clone()),
            NativeNetworkJob::Sync { config, .. } => {
                crate::swap_actor_client::actor_public_authority_for_pages(&config.public_pages)
            }
            _ => None,
        };
        let _public_storage = public_authority
            .as_ref()
            .map(|a| a.storage_lock())
            .transpose()
            .map_err(|_| WorkerError::Failed)?;
        match job {
            NativeNetworkJob::Swap {
                request,
                address,
                config,
                deadline_unix,
                uncertainty,
                funding,
                public_guard,
                ..
            } => {
                let _public_cache = public_guard
                    .as_ref()
                    .map(|_| runtime_history::acquire_public_body_guard(&config.block_cache))
                    .transpose()
                    .map_err(|_| WorkerError::Failed)?;
                let issued = Instant::now();
                let sample_latest = || -> cec_api::Result<u64> {
                    if let Some(public) = &public_guard {
                        if let Some(latest) = public
                            .authority
                            .qualification_latest(&config.endpoints, uncertainty)
                            .map_err(|_| cec_api::Code::Unavailable)?
                        {
                            return Ok(latest);
                        }
                    }
                    native_latest_time(uncertainty).map_err(|_| cec_api::Code::Unavailable)
                };
                let anchor = sample_latest().map_err(|_| WorkerError::Failed)?;
                let mut guard = || -> cec_api::Result<()> {
                    if let Some(public) = &public_guard {
                        public.check().map_err(|_| cec_api::Code::Unavailable)?;
                    }
                    let latest = sample_latest()?;
                    let elapsed = issued.elapsed();
                    let latest = latest.max(
                        anchor
                            .saturating_add(elapsed.as_secs())
                            .saturating_add(u64::from(elapsed.subsec_nanos() > 0)),
                    );
                    if deadline_unix.is_some_and(|deadline| latest >= deadline) {
                        return Err(cec_api::Code::Unavailable);
                    }
                    if let Some((agreement, context)) = &funding {
                        crate::swap_native::validate_native_funding_time(
                            agreement, *context, latest,
                        )
                        .map_err(|_| cec_api::Code::Unavailable)?;
                    }
                    Ok(())
                };
                clock.financial_submissions.fetch_add(1, Ordering::AcqRel);
                let reported = config
                    .post_guarded(
                        address,
                        &request,
                        config.max_response,
                        config.rpc_timeout,
                        &mut guard,
                    )
                    .and_then(|r| r.into_result())
                    .is_ok();
                Ok(NativeNetworkResult::Swap { reported })
            }
            NativeNetworkJob::Resolve {
                seal,
                address,
                config,
                ..
            } => {
                let dispatch_ns = Some(clock.offset()).filter(|v| *v != 0);
                clock.financial_submissions.fetch_add(1, Ordering::AcqRel);
                let reported = config
                    .post(
                        address,
                        &Request::ResolveRecovery {
                            seal_id_hex: hex::encode(seal),
                        },
                        config.max_response,
                        config.rpc_timeout,
                    )
                    .and_then(|response| response.into_result())
                    .is_ok();
                Ok(NativeNetworkResult::Resolve {
                    seal,
                    dispatch_ns,
                    reported,
                })
            }

            NativeNetworkJob::Export {
                #[cfg(test)]
                gate,
                snapshot,
                path,
                cancel,
                timeout,
                ..
            } => {
                #[cfg(test)]
                let mut snapshot = snapshot;
                #[cfg(test)]
                if let Some(gate) = gate {
                    *gate.census.lock().map_err(|_| WorkerError::Failed)? = Some(
                        snapshot
                            .runtime_fixture_census()
                            .map_err(|_| WorkerError::Failed)?,
                    );
                    snapshot.runtime_fixture_stream_hook(Arc::new(move |path, written| {
                        *gate.partial.lock().map_err(|_| WalletError::Busy)? =
                            Some((path.to_path_buf(), written));
                        gate.block(1).map_err(|_| WalletError::Busy)
                    }));
                }
                let deadline = Instant::now()
                    .checked_add(timeout)
                    .ok_or(WorkerError::Failed)?;
                snapshot
                    .write_to(&path, cancel, deadline)
                    .map(NativeNetworkResult::Export)
                    .map_err(|_| WorkerError::Failed)
            }
            NativeNetworkJob::Outbox {
                delivery_scope,
                ticket,
                submit,
                tx,
                bytes,
                recovery,
                address,
                config,
                ..
            } => {
                if delivery_scope != clock.delivery_scope {
                    return Err(WorkerError::Failed);
                }
                if let Some(scope) = clock.delivery_scope {
                    let context = config.genesis.ledger().context();
                    if recovery
                        || ticket.id != scope.intent()
                        || (context.network, context.profile)
                            != (scope.network_id, scope.profile_id)
                        || tx != scope.transaction_id
                        || if submit {
                            !scope.permits_bytes(tx, &bytes)
                        } else {
                            !bytes.is_empty()
                        }
                    {
                        return Err(WorkerError::Failed);
                    }
                }
                let deadline = Instant::now()
                    .checked_add(config.job_timeout)
                    .ok_or(WorkerError::Failed)?;
                let submit_invoked_ns = submit.then(|| clock.offset()).filter(|n| *n != 0);
                let mut attempt = None;
                let response = if submit {
                    if let Some(records) = &clock.delivery_transport {
                        let mut records = records.lock().map_err(|_| WorkerError::Failed)?;
                        let sequence = clock
                            .financial_submissions
                            .fetch_add(1, Ordering::AcqRel)
                            .checked_add(1)
                            .ok_or(WorkerError::Failed)?;
                        if records.len() == 64 {
                            records.pop_front();
                        }
                        records.push_back(DeliveryTransportObservation {
                            attempt: sequence,
                            offset_ns: clock.offset(),
                            transaction_id_hex: hex::encode(tx),
                            outbox_sha256: hex::encode(Sha256::digest(&bytes)),
                            response_class: "TRANSPORT_PENDING",
                        });
                        attempt = Some(sequence);
                    } else {
                        clock.financial_submissions.fetch_add(1, Ordering::AcqRel);
                    }
                    let request = if recovery {
                        Request::SubmitRecovery {
                            payment_b64: cec_api::encode(&bytes),
                        }
                    } else {
                        Request::SubmitPayment {
                            payment_b64: cec_api::encode(&bytes),
                        }
                    };
                    config.post(
                        address,
                        &request,
                        config.max_response,
                        config
                            .rpc_timeout
                            .min(deadline.saturating_duration_since(Instant::now())),
                    )
                } else {
                    Err(cec_api::Code::NotFound)
                };
                let mut submission_class = match &response {
                    _ if !submit => "NOT_SUBMITTED",
                    Err(_) => "TRANSPORT_UNKNOWN",
                    Ok(response) if response.ok => "ADMISSION_RESPONSE",
                    Ok(response) => match response.code {
                        Some(
                            cec_api::Code::Busy
                            | cec_api::Code::CapacityExhausted
                            | cec_api::Code::Unavailable
                            | cec_api::Code::NotReady
                            | cec_api::Code::StorageFailure,
                        ) => "NODE_RETRYABLE",
                        Some(cec_api::Code::AlreadyCheckpointed) => "NODE_ALREADY_CHECKPOINTED",
                        _ => "NODE_REFUSED",
                    },
                };
                let response = response.and_then(|r| r.into_result());
                let admission_reported = response.as_ref().is_ok_and(|v| {
                    v["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str())
                        && matches!(
                            v["status"].as_str(),
                            Some("PENDING_UNKNOWN" | "CHECKPOINTED" | "SEALED")
                        )
                });
                if submission_class == "ADMISSION_RESPONSE" && !admission_reported {
                    submission_class = "NODE_RESPONSE_MISMATCH";
                }
                if let (Some(records), Some(sequence)) = (&clock.delivery_transport, attempt) {
                    let mut records = records.lock().map_err(|_| WorkerError::Failed)?;
                    let record = records
                        .iter_mut()
                        .find(|record| record.attempt == sequence)
                        .ok_or(WorkerError::Failed)?;
                    record.response_class = submission_class;
                }
                if delivery_scope.is_some()
                    && matches!(
                        submission_class,
                        "NODE_REFUSED" | "NODE_ALREADY_CHECKPOINTED" | "NODE_RESPONSE_MISMATCH"
                    )
                {
                    return Ok(NativeNetworkResult::Outbox {
                        tx,
                        submission_class,
                        admission_reported,
                        submit_invoked_ns,
                        admission_reported_ns: None,
                        receipt: None,
                    });
                }
                if Instant::now() >= deadline {
                    return Err(WorkerError::Failed);
                }
                let admission_reported_ns = admission_reported
                    .then(|| clock.offset())
                    .filter(|n| *n != 0);
                let receipt = match config
                    .post(
                        address,
                        &Request::GetArtifact {
                            tx_id_hex: hex::encode(tx),
                            kind: ArtifactKind::Receipt,
                        },
                        config.max_response,
                        config
                            .rpc_timeout
                            .min(deadline.saturating_duration_since(Instant::now())),
                    )
                    .and_then(|r| r.into_result())
                {
                    Ok(value) => {
                        if value["tx_id_hex"].as_str() != Some(hex::encode(tx).as_str())
                            || value["kind"].as_str() != Some("receipt")
                        {
                            return Err(WorkerError::Failed);
                        }
                        let raw = cec_api::decode(
                            value["artifact_b64"].as_str().ok_or(WorkerError::Failed)?,
                            config.max_response,
                        )
                        .map_err(|_| WorkerError::Failed)?;
                        Some(Zeroizing::new(raw))
                    }
                    Err(cec_api::Code::NotFound) => None,
                    Err(_) => return Err(WorkerError::Failed),
                };
                Ok(NativeNetworkResult::Outbox {
                    tx,
                    submission_class,
                    admission_reported,
                    submit_invoked_ns,
                    admission_reported_ns,
                    receipt,
                })
            }
            NativeNetworkJob::Sync {
                start,
                start_height,
                address,
                config,
                cancel,
                ..
            } => {
                let deadline = Instant::now()
                    .checked_add(config.job_timeout)
                    .ok_or(WorkerError::Failed)?;
                #[cfg(test)]
                let download_started = Instant::now();
                let downloaded = match runtime_history::download_suffix_budgeted(
                    &HistoryConfig {
                        address,
                        private_network: config.private_network.clone(),
                        cache: config.block_cache.clone(),
                        request_timeout: config.rpc_timeout,
                    },
                    start_height,
                    config.max_sync_blocks,
                    cancel.clone(),
                    deadline,
                    start.publication_budget(),
                ) {
                    Ok(downloaded) => downloaded,
                    Err(failure) => {
                        return Ok(NativeNetworkResult::SyncFailed {
                            history_work: failure.work,
                            native_work_unknown: false,
                        });
                    }
                };
                #[cfg(test)]
                clock.sync_download_ns.store(
                    download_started.elapsed().as_nanos() as u64,
                    Ordering::Release,
                );
                let target = downloaded.target_height;
                let hint = downloaded.observed_tip;
                let history_work = downloaded.work;
                if target == start_height {
                    return Ok(NativeNetworkResult::SyncNoChange {
                        target,
                        hint,
                        history_work,
                    });
                }
                if cancel.load(Ordering::Acquire) || Instant::now() >= deadline {
                    return Ok(NativeNetworkResult::SyncFailed {
                        history_work,
                        native_work_unknown: false,
                    });
                }
                #[cfg(test)]
                let replay_started = Instant::now();
                let complete = start.replay_with_cancel(
                    &config.genesis,
                    &config.public_pages,
                    &config.observer,
                    &config.engine_genesis,
                    &config.block_cache,
                    target,
                    cancel,
                    deadline,
                );
                #[cfg(test)]
                clock.sync_replay_ns.store(
                    replay_started.elapsed().as_nanos() as u64,
                    Ordering::Release,
                );
                drop(downloaded); // retain the actual cache lease through verifier EOF/exit
                match complete {
                    Ok(completed) => Ok(NativeNetworkResult::Sync {
                        completed,
                        target,
                        hint,
                        history_work,
                    }),
                    Err(_) => Ok(NativeNetworkResult::SyncFailed {
                        history_work,
                        native_work_unknown: true,
                    }),
                }
            }
        }
    }

    fn defer(&mut self, ticket: JobTicket, _reason: DeferReason) -> Result<(), ActorError> {
        self.flights.remove(&ticket.id);
        if self.control_flights.remove(&ticket.id).is_some() {
            self.meta.control_after_ms =
                self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
            return Ok(());
        }
        if let Some(mut row) = self.export_row(&ticket.id)? {
            self.export_inflight = false;
            row.stage = ExportProgress::Queued;
            return self.persist_export(&row, false, false);
        }
        if self
            .wallet
            .store
            .swap_intent(&ticket.id)
            .map_err(wallet_error)?
            .is_some()
        {
            self.meta.swap_after_ms = self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
            return Ok(());
        }
        if self.native_queue_row(ticket.id)? {
            self.apply_swap_network(ticket, false)?;
            return Ok(());
        }
        if ticket.id == self.sync_ticket {
            self.sync_inflight = false;
            self.sync_cancel.store(true, Ordering::Release);
            self.meta.sync_after_ms = self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
            Ok(())
        } else {
            let mut row = self.row(&ticket.id)?.ok_or(ActorError::Backend)?;
            self.backoff(&mut row)
        }
    }
}
fn retryable(error: &WalletError) -> bool {
    matches!(
        error,
        WalletError::Busy
            | WalletError::Insufficient
            | WalletError::Consolidation
            | WalletError::NotSynchronized
            | WalletError::RecoveryGuarded
            | WalletError::UnknownOperation
            | WalletError::TerminalOperation
    )
}
impl RuntimeBackend {
    fn export_row(&mut self, id: &Id) -> Result<Option<ExportRow>, ActorError> {
        let raw = self.wallet.runtime_job_record(*id).map_err(wallet_error)?;
        let row: Option<ExportRow> = raw.as_ref().map(|r| decode(r)).transpose()?;
        if let Some(row) = &row {
            row.check(&self.meta)?;
            if row.intent != *id {
                return Err(ActorError::Backend);
            }
        }
        Ok(row)
    }
    fn export_response(row: &ExportRow, query: bool) -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(hex::encode(row.local_id));
        if query {
            response.export_progress = Some(row.stage);
            response.captured_generation = Some(row.captured_generation);
        }
        response
    }
    fn persist_export(
        &mut self,
        row: &ExportRow,
        activate: bool,
        retire: bool,
    ) -> Result<(), ActorError> {
        row.check(&self.meta)?;
        let _ = activate; // active selection follows the journal phase, not a financial index.
        self.wallet
            .runtime_job_write(row.intent, &encode(row)?, !retire)
            .map_err(wallet_error)
    }

    fn admit_export(
        &mut self,
        command_id: String,
        path: String,
    ) -> Result<RuntimeResponse, ActorError> {
        if path.is_empty()
            || path.len() > 4096
            || !Path::new(&path).is_absolute()
            || path.as_bytes().contains(&0)
        {
            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
        }
        let local = local_id(&command_id)?;
        let id = self.id(&command_id)?;
        if self
            .wallet
            .receiver_status(id)
            .map_err(wallet_error)?
            .is_some()
            || self.row(&id)?.is_some()
        {
            return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
        }
        if let Some(row) = self.export_row(&id)? {
            if row.payload_hash != export_hash(&local, &path) || row.path != path {
                return Ok(RuntimeResponse::refused(ResponseCode::RuntimeRefused));
            }
            if matches!(row.stage, ExportProgress::Queued | ExportProgress::Running) {
                // An uncertain earlier write may have persisted the exact row
                // before its active marker; resend re-establishes that marker,
                // retaining the original captured source and request.
                self.persist_export(&row, true, false)?;
            }
            return Ok(Self::export_response(&row, false));
        }
        let active = self
            .wallet
            .runtime_job_active(None, 4)
            .map_err(wallet_error)?;
        if self.scan.is_some() || active.len() >= 3 || self.exports.len() >= 2 {
            return Ok(deferred());
        }
        let snapshot = self.wallet.prepare_export().map_err(wallet_error)?;
        let row = ExportRow {
            schema: SCHEMA.into(),
            network: self.meta.network,
            profile: self.meta.profile,
            wallet: self.meta.wallet,
            local_id: local,
            intent: id,
            payload_hash: export_hash(&local, &path),
            path,
            captured_generation: snapshot.generation(),
            captured_selection: snapshot.selection_hash(),
            generation: 0,
            stage: ExportProgress::Queued,
        };
        self.persist_export(&row, true, false)?;
        self.phase(id, "export_queued_durable");
        self.exports.insert(id, snapshot);
        let mut response = Self::export_response(&row, false);
        response.status = ResponseStatus::Accepted;
        Ok(response)
    }
    fn select_export(
        &mut self,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        let rows = self
            .wallet
            .runtime_job_active(self.export_cursor, PAGE)
            .map_err(wallet_error)?;
        if rows.is_empty() {
            self.export_cursor = None;
            return Ok(None);
        }
        for (id, raw) in rows {
            self.export_cursor = Some(id);
            let stored: ExportRow = decode(&raw)?;
            stored.check(&self.meta)?;
            if stored.intent != id {
                return Err(ActorError::Backend);
            }
            if self.flights.contains_key(&id) {
                continue;
            }
            let mut row = self.export_row(&id)?.ok_or(ActorError::Backend)?;
            if !matches!(row.stage, ExportProgress::Queued | ExportProgress::Running) {
                // A terminal row can precede an uncertain marker removal.
                // Re-establish the same durable terminal marker state.
                self.persist_export(&row, false, true)?;
                continue;
            }
            let snapshot = match self.exports.remove(&id) {
                Some(snapshot) => snapshot,
                None => match self
                    .wallet
                    .resume_export(row.captured_selection, row.captured_generation)
                {
                    Ok(snapshot) => snapshot,
                    Err(_) => {
                        row.stage = ExportProgress::FailedUnknown;
                        self.persist_export(&row, false, true)?;
                        continue;
                    }
                },
            };
            if snapshot.generation() != row.captured_generation
                || snapshot.selection_hash() != row.captured_selection
            {
                return Err(ActorError::Backend);
            }
            row.generation = row.generation.checked_add(1).ok_or(ActorError::Counter)?;
            row.stage = ExportProgress::Running;
            self.persist_export(&row, false, false)?;
            let ticket = JobTicket {
                id,
                generation: row.generation,
            };
            if self.flights.len() >= MAX_INFLIGHT {
                return Err(ActorError::Backend);
            }
            self.flights.insert(
                id,
                Flight {
                    ticket,
                    pool: Pool::Network,
                    clock: Arc::new(
                        JobClock::new(self.report_origin)
                            .with_submission_counter(self.financial_submissions.clone()),
                    ),
                },
            );
            self.export_inflight = true;
            return Ok(Some(WorkJob::Network {
                ticket,
                job: NativeNetworkJob::Export {
                    #[cfg(test)]
                    gate: self.export_gate.clone(),
                    clock: self
                        .flights
                        .get(&id)
                        .ok_or(ActorError::Backend)?
                        .clock
                        .clone(),
                    snapshot,
                    path: PathBuf::from(row.path),
                    cancel: self.export_cancel.clone(),
                    timeout: self.config.job_timeout,
                },
            }));
        }
        Ok(None)
    }
    fn apply_export(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<NativeProofResult, NativeNetworkResult>,
    ) -> Result<Apply, ActorError> {
        self.export_inflight = false;
        let mut row = self.export_row(&ticket.id)?.ok_or(ActorError::Backend)?;
        if row.generation != ticket.generation {
            return Ok(Apply::StaleRetained);
        }
        if self.scan.is_some() {
            let result = match result {
                WorkerResult::Network(Ok(NativeNetworkResult::Export(report))) => Ok(report),
                WorkerResult::Network(Err(error)) => Err(error),
                _ => return Err(ActorError::Backend),
            };
            if self.pending_export_result.is_some() {
                return Err(ActorError::Backend);
            }
            self.pending_export_result = Some((ticket, result));
            return Ok(Apply::DeferredRetained);
        }
        match result {
            WorkerResult::Network(Ok(NativeNetworkResult::Export(report))) => {
                if report.generation != row.captured_generation
                    || report.selection_hash != row.captured_selection
                {
                    return Err(ActorError::Backend);
                }
                self.record_stage(serde_json::json!({"id_hex":hex::encode(row.intent),"phase":"archive_worker_verified_and_published",
                    "captured_generation":report.generation,"work":private_work_json(report.work)}));
                row.stage = ExportProgress::Complete;
                self.persist_export(&row, false, true)?;
                self.phase(row.intent, "export_complete_durable");
                Ok(Apply::Applied)
            }
            WorkerResult::Network(Err(_)) => {
                row.stage = ExportProgress::FailedUnknown;
                self.persist_export(&row, false, true)?;
                Ok(Apply::DeferredRetained)
            }
            _ => Err(ActorError::Backend),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn meta() -> Scheduler {
        Scheduler::fresh([1; 32], [2; 32], [3; 32])
    }
    fn association() -> Association {
        Association {
            schema: SCHEMA.into(),
            local_id: [4; 16],
            kind: AssociationKind::Prepare,
            address: Some("fixture-address".into()),
            amount: Some(100),
            original: None,
        }
    }
    fn command() -> CommandRow {
        let a = association();
        let m = meta();
        CommandRow {
            payload_hash: association_hash(&a).unwrap(),
            intent: expand_command(&m.network, &m.profile, &m.wallet, &a.local_id),
            association: a,
            stage: Stage::Queued,
            released: false,
            tx: None,
            generation: 0,
            failures: 0,
            retry_after_ms: 0,
            retry_epoch: [0; 32],
            fee_reserved: 0,
            charged: false,
            capacity_deferred: false,
        }
    }
    #[test]
    fn budgetless_retirement_refuses_allocated_or_proved_scheduler_shapes() {
        let mut row = command();
        row.association.kind = AssociationKind::Recover;
        row.association.original = Some([9; 32]);
        row.association.address = None;
        row.association.amount = None;
        row.payload_hash = association_hash(&row.association).unwrap();
        assert!(row.check(&meta()).is_ok());
        assert!(queued_precharge_shape(&row, false));
        row.capacity_deferred = true;
        assert!(queued_precharge_shape(&row, false));
        assert!(!queued_precharge_shape(&row, true));
        row.generation = 1;
        assert!(!queued_precharge_shape(&row, false));
        row.generation = 0;
        row.stage = Stage::Reserved;
        assert!(!queued_precharge_shape(&row, false));
        row.stage = Stage::Queued;
        row.charged = true;
        assert!(!queued_precharge_shape(&row, false));
        row.charged = false;
        row.fee_reserved = 1;
        assert!(!queued_precharge_shape(&row, false));
        row.fee_reserved = 0;
        row.tx = Some([8; 32]);
        assert!(!queued_precharge_shape(&row, false));
    }
    #[test]
    fn local_ids_and_transaction_ids_are_distinct_canonical_domains() {
        assert!(local_id(&"01".repeat(16)).is_ok());
        assert!(local_id(&"01".repeat(32)).is_err());
        assert!(transaction_id(&"01".repeat(16)).is_err());
        assert!(transaction_id(&"01".repeat(32)).is_ok());
        assert!(local_id(&"AB".repeat(16)).is_err());
        let m = meta();
        let local = [4; 16];
        let original = expand_command(&m.network, &m.profile, &m.wallet, &local);
        assert_ne!(
            original,
            expand_command(&[9; 32], &m.profile, &m.wallet, &local)
        );
        assert_ne!(
            original,
            expand_command(&m.network, &[9; 32], &m.wallet, &local)
        );
        assert_ne!(
            original,
            expand_command(&m.network, &m.profile, &[9; 32], &local)
        );
    }
    #[test]
    fn retained_payload_cannot_change_amount_or_kind_under_same_id() {
        let m = meta();
        let mut row = command();
        assert!(row.check(&m).is_ok());
        row.association.amount = Some(101);
        assert!(row.check(&m).is_err());
        row = command();
        row.association.kind = AssociationKind::Send;
        assert!(row.check(&m).is_err());
    }
    #[test]
    fn durable_record_rejects_unknown_duplicate_and_malformed_fields() {
        let raw = encode(&command()).unwrap();
        let mut json: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        json["caller_verified"] = serde_json::Value::Bool(true);
        assert!(decode::<CommandRow>(&serde_json::to_vec(&json).unwrap()).is_err());
        let raw = String::from_utf8(raw.to_vec()).unwrap();
        let duplicate = raw.replacen("{", "{\"generation\":0,", 1);
        assert!(decode::<CommandRow>(duplicate.as_bytes()).is_err());
        let mut row = command();
        row.association.amount = Some(0);
        row.payload_hash = association_hash(&row.association).unwrap();
        assert!(row.check(&meta()).is_err());
    }
    #[test]
    fn outbox_progress_requires_transaction_and_retains_hold_distinction() {
        let m = meta();
        let mut row = command();
        row.stage = Stage::Outbox;
        assert!(row.check(&m).is_err());
        row.tx = Some([5; 32]);
        assert!(row.check(&m).is_ok());
        assert!(matches!(row.progress(), CommandProgress::ProvedHeld));
        row.released = true;
        assert!(matches!(row.progress(), CommandProgress::Released));
        row.stage = Stage::CheckpointIncluded;
        assert!(matches!(
            row.progress(),
            CommandProgress::CheckpointIncluded
        ));
    }
    #[test]
    fn late_authenticated_receipt_preserves_checkpoint_terminal_progress() {
        let mut row = command();
        row.stage = Stage::CheckpointIncluded;
        row.tx = Some([5; 32]);
        row.observe_authenticated_final();
        assert!(matches!(
            row.progress(),
            CommandProgress::CheckpointIncluded
        ));
        row.stage = Stage::Spendable;
        row.observe_authenticated_final();
        assert!(matches!(row.progress(), CommandProgress::Spendable));
        row.stage = Stage::Outbox;
        row.observe_authenticated_final();
        assert!(matches!(
            row.progress(),
            CommandProgress::AuthenticatedFinal
        ));
    }
    #[test]
    fn export_journal_context_and_exact_path_are_bound_to_retained_source() {
        let m = meta();
        let local = [4; 16];
        let path = "/private/fixture.archive".to_string();
        let mut row = ExportRow {
            schema: SCHEMA.into(),
            network: m.network,
            profile: m.profile,
            wallet: m.wallet,
            local_id: local,
            intent: expand_command(&m.network, &m.profile, &m.wallet, &local),
            payload_hash: export_hash(&local, &path),
            path,
            captured_generation: 9,
            captured_selection: [7; 32],
            generation: 0,
            stage: ExportProgress::Queued,
        };
        assert!(row.check(&m).is_ok());
        row.path.push_str(".other");
        assert!(row.check(&m).is_err());
        row.payload_hash = export_hash(&local, &row.path);
        row.wallet = [8; 32];
        assert!(row.check(&m).is_err());
    }
    #[test]
    fn exhausted_generation_and_work_counters_fail_without_wrapping() {
        let mut m = meta();
        m.next_generation = u64::MAX;
        assert!(m.generation().is_err());
        assert_eq!(m.next_generation, u64::MAX);
        let mut total = HistoryWork::default();
        total.requests_attempted = u64::MAX;
        let mut next = HistoryWork::default();
        next.requests_attempted = 1;
        assert!(add_history(&mut total, next).is_err());
        assert_eq!(total.requests_attempted, u64::MAX);
    }
    #[test]
    fn checkpoint_representation_counters_aggregate_and_refuse_overflow() {
        let mut total=HistoryWork::default();
        let next=HistoryWork {binary_response_body_bytes:100,binary_responses:2,legacy_json_responses:3,..Default::default()};
        add_history(&mut total,next).unwrap();
        assert_eq!((total.binary_response_body_bytes,total.binary_responses,total.legacy_json_responses),(100,2,3));
        for field in 0..3 {
            let mut total=HistoryWork::default();
            match field {0=>total.binary_response_body_bytes=u64::MAX,1=>total.binary_responses=u64::MAX,_=>total.legacy_json_responses=u64::MAX};
            assert!(add_history(&mut total,next).is_err());
        }
    }
    #[test]
    fn backwards_and_forwards_boot_clock_rebase_preserves_bounded_retries() {
        let boot = 10_000;
        let old_future = 9_999_999_999_999;
        assert_eq!(
            rebase_deadline(old_future, boot, MAX_REOPEN_BACKOFF_MS).unwrap(),
            40_000
        );
        assert_eq!(
            rebase_deadline(9_000, boot, MAX_REOPEN_BACKOFF_MS).unwrap(),
            boot
        );
        // Loading a prior-process row later never moves its deadline forward.
        let late_load = boot + 60_000;
        assert!(rebase_deadline(old_future, boot, MAX_REOPEN_BACKOFF_MS).unwrap() < late_load);
        let mut row = command();
        row.retry_after_ms = old_future;
        row.retry_epoch = [5; 32];
        let mut scheduler = meta();
        scheduler.sync_after_ms = old_future;
        scheduler.discovery_after_ms = old_future;
        scheduler.control_after_ms = old_future;
        scheduler.next_generation = 91;
        scheduler.rebase_boot(boot).unwrap();
        assert_eq!(scheduler.sync_after_ms, boot + 1000);
        assert_eq!(scheduler.discovery_after_ms, boot + 250);
        assert_eq!(scheduler.control_after_ms, boot + 1000);
        assert_eq!(scheduler.next_generation, 91);
        let prior_intent = row.intent;
        let prior_hash = row.payload_hash;
        row.rebase_retry(boot, [6; 32]).unwrap();
        row.rebase_retry(boot, [6; 32]).unwrap();
        assert_eq!(row.intent, prior_intent);
        assert_eq!(row.payload_hash, prior_hash);
        assert_eq!(row.retry_after_ms, 40_000);
    }
    #[test]
    fn automatic_candidate_is_stable_across_retry_and_changes_only_with_retained_budget() {
        let m = meta();
        let original = [9; 32];
        let id = automatic_local_id(&m, &original, 0);
        assert_eq!(id, automatic_local_id(&m, &original, 0));
        assert_ne!(id, automatic_local_id(&m, &original, 1));
        assert_ne!(id, automatic_local_id(&m, &[8; 32], 0));
        let mut other = m.clone();
        other.wallet = [8; 32];
        assert_ne!(id, automatic_local_id(&other, &original, 0));
    }
    #[test]
    fn policy_requires_real_original_ids_and_explicit_finite_authorization() {
        let mut p = meta().policy;
        p.enabled = true;
        assert!(check_policy(&p).is_err());
        p.max_candidates_per_root = 1;
        p.max_active_roots = 1;
        p.scope = Some(RecoveryScope::SelectedOriginals(vec!["01".repeat(16)]));
        assert!(check_policy(&p).is_err());
        p.scope = Some(RecoveryScope::SelectedOriginals(vec!["01".repeat(32)]));
        assert!(check_policy(&p).is_ok());
        p.max_candidates_per_root = 257;
        assert!(check_policy(&p).is_err());
    }
    fn recovery_command() -> CommandRow {
        let mut row = command();
        row.association.kind = AssociationKind::Recover;
        row.association.address = None;
        row.association.amount = None;
        row.association.original = Some([9; 32]);
        row.released = true;
        row.payload_hash = association_hash(&row.association).unwrap();
        row
    }
    #[test]
    fn queued_reason_codec_is_closed_bound_and_preserves_legacy_command_bytes() {
        let row = recovery_command();
        row.check(&meta()).unwrap();
        let prior = encode(&row).unwrap();
        for reason in [
            RecoveryReason::Clear,
            RecoveryReason::PolicyDisabled,
            RecoveryReason::ScopeExcluded,
            RecoveryReason::BudgetExhausted,
            RecoveryReason::InsufficientValue,
            RecoveryReason::ConsolidationRequired,
            RecoveryReason::AuthorityGuarded,
            RecoveryReason::HistoryNotReady,
        ] {
            let record = QueuedRecoveryReason::new(&row, reason).unwrap();
            let bytes = encode(&record).unwrap();
            let reopened: QueuedRecoveryReason = decode(&bytes).unwrap();
            reopened.check(&row).unwrap();
            assert!(reopened.reason == reason);
            for field in ["schema", "intent", "payload_hash", "reason"] {
                let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
                value.as_object_mut().unwrap().remove(field);
                assert!(
                    decode::<QueuedRecoveryReason>(&serde_json::to_vec(&value).unwrap()).is_err()
                );
            }
            let mut value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            value["unexpected"] = serde_json::json!(1);
            assert!(decode::<QueuedRecoveryReason>(&serde_json::to_vec(&value).unwrap()).is_err());
            value.as_object_mut().unwrap().remove("unexpected");
            value["reason"] = serde_json::json!("timeout_refund");
            assert!(decode::<QueuedRecoveryReason>(&serde_json::to_vec(&value).unwrap()).is_err());
            let duplicate = format!(
                "{{\"reason\":\"clear\",{}",
                &std::str::from_utf8(&bytes).unwrap()[1..]
            );
            assert!(decode::<QueuedRecoveryReason>(duplicate.as_bytes()).is_err());
            for truncated in [0, 1, bytes.len() - 1] {
                assert!(decode::<QueuedRecoveryReason>(&bytes[..truncated]).is_err());
            }
            let mut foreign = recovery_command();
            foreign.intent[0] ^= 1;
            assert!(reopened.check(&foreign).is_err());
            foreign = recovery_command();
            foreign.payload_hash[0] ^= 1;
            assert!(reopened.check(&foreign).is_err());
        }
        assert!(decode::<QueuedRecoveryReason>(&vec![b' '; MAX_RECORD + 1]).is_err());
        assert_eq!(encode(&row).unwrap().as_slice(), prior.as_slice());
        // Old persisted rows have no new field and no migration rewrite.
        let old: CommandRow = decode(&prior).unwrap();
        old.check(&meta()).unwrap();
        assert!(old.progress() == CommandProgress::Queued && !old.charged && old.fee_reserved == 0);
    }
    #[test]
    fn queued_reason_never_relabels_reserved_outbox_or_ordinary_authority() {
        let mut row = recovery_command();
        for stage in [
            Stage::Reserved,
            Stage::Outbox,
            Stage::AuthenticatedFinal,
            Stage::CheckpointIncluded,
            Stage::Spendable,
        ] {
            row.stage = stage;
            assert!(QueuedRecoveryReason::new(&row, RecoveryReason::PolicyDisabled).is_err());
        }
        row = recovery_command();
        row.charged = true;
        assert!(QueuedRecoveryReason::new(&row, RecoveryReason::ScopeExcluded).is_err());
        row = recovery_command();
        row.fee_reserved = 1;
        assert!(QueuedRecoveryReason::new(&row, RecoveryReason::BudgetExhausted).is_err());
        row = recovery_command();
        row.tx = Some([7; 32]);
        assert!(QueuedRecoveryReason::new(&row, RecoveryReason::PolicyDisabled).is_err());
        assert!(QueuedRecoveryReason::new(&command(), RecoveryReason::PolicyDisabled).is_err());
    }
    #[test]
    fn scheduling_failure_reasons_are_closed_bound_and_preserve_ordinary_authority() {
        let row = command();
        let prior = encode(&row).unwrap();
        for (error, reason) in [
            (WalletError::Insufficient, RecoveryReason::InsufficientValue),
            (
                WalletError::Consolidation,
                RecoveryReason::ConsolidationRequired,
            ),
            (
                WalletError::RecoveryGuarded,
                RecoveryReason::AuthorityGuarded,
            ),
            (
                WalletError::UnknownOperation,
                RecoveryReason::AuthorityGuarded,
            ),
            (
                WalletError::TerminalOperation,
                RecoveryReason::AuthorityGuarded,
            ),
            (
                WalletError::NotSynchronized,
                RecoveryReason::HistoryNotReady,
            ),
        ] {
            assert!(retryable(&error));
            assert!(scheduling_error_reason(&error) == Some(reason));
            let record = QueuedRecoveryReason::new(&row, reason).unwrap();
            let raw = encode(&record).unwrap();
            let decoded: QueuedRecoveryReason = decode(&raw).unwrap();
            decoded.check(&row).unwrap();
            assert!(decoded.reason == reason);
            let mut foreign = row.clone();
            foreign.payload_hash[0] ^= 1;
            assert!(decoded.check(&foreign).is_err());
            for stage in [
                Stage::Reserved,
                Stage::Outbox,
                Stage::AuthenticatedFinal,
                Stage::CheckpointIncluded,
                Stage::Spendable,
            ] {
                let mut authorized = row.clone();
                authorized.stage = stage;
                assert!(QueuedRecoveryReason::new(&authorized, reason).is_err());
            }
        }
        for error in [
            WalletError::Busy,
            WalletError::History,
            WalletError::Artifact,
            WalletError::Receipt,
            WalletError::JournalRollback,
            WalletError::PersistenceUncertain,
            WalletError::Limit,
        ] {
            assert!(scheduling_error_reason(&error).is_none());
        }
        for reason in [
            RecoveryReason::PolicyDisabled,
            RecoveryReason::ScopeExcluded,
            RecoveryReason::BudgetExhausted,
        ] {
            assert!(QueuedRecoveryReason::new(&row, reason).is_err());
            let mut wrong =
                QueuedRecoveryReason::new(&row, RecoveryReason::InsufficientValue).unwrap();
            wrong.reason = reason;
            assert!(wrong.check(&row).is_err());
        }
        assert!(prior.as_slice() == encode(&row).unwrap().as_slice());
        assert!(!row.charged && row.fee_reserved == 0 && row.tx.is_none());
    }
    #[test]
    fn recovery_budget_reason_preserves_each_exact_finite_permission_gate() {
        let p = RuntimePolicy {
            version: 1,
            enabled: true,
            max_candidates_per_root: 2,
            max_fee_per_root: 10,
            aggregate_fee_limit: 20,
            max_active_roots: 2,
            scope: Some(RecoveryScope::CurrentAndFutureOwnedOriginals),
        };
        let fresh = RootBudget::default();
        assert!(recovery_budget_reason(&p, &fresh, 0, 0, 1) == RecoveryReason::Clear);
        let mut closed = fresh.clone();
        closed.closed = true;
        let mut candidates = fresh.clone();
        candidates.candidates = 2;
        let mut fee_full = fresh.clone();
        fee_full.reserved_fee = 10;
        let mut fee_overflow = fresh.clone();
        fee_overflow.reserved_fee = u64::MAX;
        for budget in [closed, candidates, fee_full, fee_overflow] {
            assert!(
                recovery_budget_reason(&p, &budget, 0, 0, 1) == RecoveryReason::BudgetExhausted
            );
        }
        for aggregate in [20, u64::MAX] {
            assert!(
                recovery_budget_reason(&p, &fresh, aggregate, 0, 1)
                    == RecoveryReason::BudgetExhausted
            );
        }
        assert!(recovery_budget_reason(&p, &fresh, 0, 2, 1) == RecoveryReason::BudgetExhausted);
        let existing = RootBudget {
            candidates: 1,
            reserved_fee: 1,
            closed: false,
        };
        assert!(recovery_budget_reason(&p, &existing, 1, 2, 1) == RecoveryReason::Clear);
        // Neither budget observation nor reason projection changes highwaters.
        let reopened: RootBudget = decode(&encode(&existing).unwrap()).unwrap();
        assert_eq!(reopened.candidates, 1);
        assert_eq!(reopened.reserved_fee, 1);
        assert!(!reopened.closed);
    }
    #[test]
    fn capacity_deferral_survives_reopen_without_authorizing_or_rebinding_request() {
        let mut row = recovery_command();
        let association = encode(&row.association).unwrap();
        let intent = row.intent;
        let payload_hash = row.payload_hash;
        row.defer_capacity().unwrap();
        row.retry_after_ms = u64::MAX;
        row.failures = 7;
        let mut reopened: CommandRow = decode(&encode(&row).unwrap()).unwrap();
        reopened.rebase_retry(10_000, [8; 32]).unwrap();
        reopened.check(&meta()).unwrap();
        assert_eq!(reopened.intent, intent);
        assert_eq!(reopened.payload_hash, payload_hash);
        assert_eq!(
            encode(&reopened.association).unwrap().as_slice(),
            association.as_slice()
        );
        assert!(reopened.capacity_deferred);
        assert!(!reopened.charged);
        assert_eq!(reopened.fee_reserved, 0);
        assert!(reopened.tx.is_none());
        assert!(reopened.stage == Stage::Queued);
        for query in [false, true] {
            let response = RuntimeBackend::response(&reopened, query);
            assert!(response.status == ResponseStatus::Deferred);
            assert!(matches!(
                response.error_code,
                Some(ResponseCode::CapacityDeferred)
            ));
            assert!(response.command_progress.is_none());
            assert!(response.transaction_id_hex.is_none());
            assert_eq!(
                response.command_id,
                Some(hex::encode(row.association.local_id))
            );
        }
        // The same expanded local ID cannot change its requested original.
        reopened.association.original = Some([10; 32]);
        assert!(reopened.check(&meta()).is_err());
    }
    #[test]
    fn reserved_or_outbox_completion_cannot_be_relabelled_capacity_deferred() {
        let mut row = recovery_command();
        row.stage = Stage::Reserved;
        row.charged = true;
        row.fee_reserved = 1;
        assert!(row.defer_capacity().is_err());
        assert!(!row.capacity_deferred);
        assert!(matches!(
            RuntimeBackend::response(&row, true).command_progress,
            Some(CommandProgress::IntentReserved)
        ));
        row.stage = Stage::Outbox;
        row.tx = Some([5; 32]);
        assert!(row.defer_capacity().is_err());
        assert!(matches!(
            RuntimeBackend::response(&row, true).command_progress,
            Some(CommandProgress::Released)
        ));
        row.capacity_deferred = true;
        assert!(row.check(&meta()).is_err());
        let mut ordinary = command();
        assert!(ordinary.defer_capacity().is_err());
        // Prior-schema retained rows default to no fresh-admission deferral.
        let mut old: serde_json::Value =
            serde_json::from_slice(&encode(&command()).unwrap()).unwrap();
        old.as_object_mut().unwrap().remove("capacity_deferred");
        let prior: CommandRow = decode(&serde_json::to_vec(&old).unwrap()).unwrap();
        assert!(!prior.capacity_deferred);
        prior.check(&meta()).unwrap();
    }
    #[test]
    fn recovery_backing_ordinal_is_monotone_and_bounded_by_durable_policy() {
        let mut budget = RootBudget::default();
        assert_eq!(next_recovery_backing(&budget, 256).unwrap(), Some(1));
        budget.candidates = 1;
        budget.reserved_fee = 1;
        assert_eq!(next_recovery_backing(&budget, 256).unwrap(), Some(2));
        assert_eq!(next_recovery_backing(&budget, 1).unwrap(), None);
        // Failure/reopen/backoff do not refund consumed ordinals or fees.
        let retained: RootBudget = decode(&encode(&budget).unwrap()).unwrap();
        assert_eq!(next_recovery_backing(&retained, 256).unwrap(), Some(2));
        assert_eq!(retained.reserved_fee, 1);
        budget.candidates = 255;
        assert_eq!(next_recovery_backing(&budget, 256).unwrap(), Some(256));
        budget.candidates = 256;
        assert_eq!(next_recovery_backing(&budget, 256).unwrap(), None);
        budget.closed = true;
        assert_eq!(next_recovery_backing(&budget, 256).unwrap(), None);
        assert!(next_recovery_backing(&budget, 257).is_err());
        budget.candidates = u32::MAX;
        assert!(next_recovery_backing(&budget, 256).is_err());
    }
}

impl RuntimeBackend {
    fn select_control(
        &mut self,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        if self.clock()? < self.meta.control_after_ms || self.control_flights.len() >= 2 {
            return Ok(None);
        }
        let prior = self
            .meta
            .control_cursor
            .as_ref()
            .map(|c| encode(c))
            .transpose()?;
        let page = self
            .wallet
            .recovery_control_work(&self.crypto, &mut self.view, self.meta.control_cursor, 1)
            .map_err(wallet_error)?;
        if page.work_ids.len() > 1 {
            return Err(ActorError::Backend);
        }
        self.meta.control_cursor = page.next;
        self.meta.control_after_ms = self.clock()?.checked_add(250).ok_or(ActorError::Counter)?;
        let next = self
            .meta
            .control_cursor
            .as_ref()
            .map(|c| encode(c))
            .transpose()?;
        if prior.as_deref() != next.as_deref() {
            self.persist(None, false, false)?;
        }
        let Some(seal) = page.work_ids.into_iter().next() else {
            return Ok(None);
        };
        let record = self
            .view
            .seal(&seal)
            .map_err(|_| ActorError::Backend)?
            .ok_or(ActorError::Backend)?;
        self.record_stage(serde_json::json!({"id_hex":hex::encode(seal),"phase":"committed_recovery_seal_selected",
            "offset_ns":u64::try_from(self.report_origin.elapsed().as_nanos()).ok(),"seal_id_hex":hex::encode(seal),
            "recovery_tx_id_hex":hex::encode(record.recovery_id)}));
        let mut hash = Sha256::new();
        hash.update(b"CEC-WALLET-RUNTIME-RESOLVE-v1\0");
        hash.update(self.meta.wallet);
        hash.update(seal);
        let id: Id = hash.finalize().into();
        if self.flights.contains_key(&id) {
            return Ok(None);
        }
        if self.flights.len() >= MAX_INFLIGHT {
            return Err(ActorError::Backend);
        }
        let ticket = JobTicket {
            id,
            generation: self.meta.generation()?,
        };
        self.persist(None, false, false)?;
        let address = self.endpoint();
        let clock = Arc::new(
            JobClock::new(self.report_origin)
                .with_submission_counter(self.financial_submissions.clone()),
        );
        self.flights.insert(
            id,
            Flight {
                ticket,
                pool: Pool::Network,
                clock: clock.clone(),
            },
        );
        self.control_flights.insert(id, seal);
        Ok(Some(WorkJob::Network {
            ticket,
            job: NativeNetworkJob::Resolve {
                clock,
                seal,
                address,
                config: self.config.clone(),
            },
        }))
    }
    pub(crate) fn attach_native_publication_budget(
        &mut self,
        loan: Option<cec_swap_core::public_policy::NativePublicStoragePermit>,
    ) -> Result<(), ActorError> {
        if let Some(authority) = self.actor_public_authority() {
            if authority
                .budget()
                .policy_version()
                .map_err(|_| ActorError::Backend)?
                != cec_swap_core::public_policy::PolicyVersion::V1_1
            {
                return Ok(());
            }
            let paths = authority.paths();
            for (actual, expected) in [
                (&self.config.block_cache, &paths.history_cache),
                (
                    &self.config.public_pages,
                    paths.public_pages.as_ref().ok_or(ActorError::Backend)?,
                ),
            ] {
                if actual.canonicalize().map_err(|_| ActorError::Backend)?
                    != expected.canonicalize().map_err(|_| ActorError::Backend)?
                {
                    return Err(ActorError::Backend);
                }
            }
            let budget = authority
                .native_publication_budget(
                    self.wallet.store.joint_head().map_err(wallet_error)?,
                    loan,
                )
                .map_err(|_| ActorError::Backend)?;
            self.wallet
                .store
                .set_native_publication_budget(budget)
                .map_err(wallet_error)?;
        }
        Ok(())
    }
    fn select_native_work(
        &mut self,
        pool: Pool,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        if self.restricted_observation().is_some() && pool == Pool::Proof {
            return Ok(None);
        }
        if self.scan.is_some() {
            self.advance_scan()?;
            return Ok(None);
        }
        // Public suffix work receives every other available network selection,
        // independent of endpoint admission/finality or ordinary queue load.
        if pool == Pool::Network && !self.sync_inflight && self.clock()? >= self.meta.sync_after_ms
        {
            let start = self
                .wallet
                .begin_runtime_suffix(&self.config.genesis, &self.config.public_pages)
                .map_err(wallet_error)?;
            self.sync_generation = self
                .sync_generation
                .checked_add(1)
                .ok_or(ActorError::Counter)?;
            let ticket = JobTicket {
                id: self.sync_ticket,
                generation: self.sync_generation,
            };
            let address = self.endpoint();
            self.sync_cancel = Arc::new(AtomicBool::new(false));
            self.sync_inflight = true;
            self.sync_requested = false;
            self.meta.sync_after_ms = self
                .clock()?
                .checked_add(SYNC_INTERVAL_MS)
                .ok_or(ActorError::Counter)?;
            if self.flights.len() >= MAX_INFLIGHT {
                return Err(ActorError::Backend);
            }
            self.flights.insert(
                ticket.id,
                Flight {
                    ticket,
                    pool,
                    clock: Arc::new(
                        JobClock::new(self.report_origin)
                            .with_submission_counter(self.financial_submissions.clone()),
                    ),
                },
            );
            return Ok(Some(WorkJob::Network {
                ticket,
                job: NativeNetworkJob::Sync {
                    clock: self
                        .flights
                        .get(&ticket.id)
                        .ok_or(ActorError::Backend)?
                        .clock
                        .clone(),
                    start,
                    start_height: self.view.height(),
                    address,
                    config: self.config.clone(),
                    cancel: self.sync_cancel.clone(),
                },
            }));
        }
        if let Some(scope) = self.restricted_observation() {
            return self.select_observation(scope);
        }
        if pool == Pool::Network {
            self.control_turn = !self.control_turn;
            if self.control_turn {
                if let Some(job) = self.select_control()? {
                    return Ok(Some(job));
                }
            }
        }
        if pool == Pool::Network && !self.export_inflight && self.pending_export_result.is_none() {
            if let Some(job) = self.select_export()? {
                return Ok(Some(job));
            }
        }
        if pool == Pool::Network {
            if let Some(job) = self.select_swap_network()? {
                return Ok(Some(job));
            }
        }
        if pool == Pool::Proof && self.meta.paused {
            return Ok(None);
        }
        if pool == Pool::Proof && self.clock()? >= self.meta.swap_after_ms {
            if let Some(job) = self.select_swap_proof()? {
                return Ok(Some(job));
            }
        }
        if pool == Pool::Proof {
            self.discover_recovery()?;
        }
        let candidate = if pool == Pool::Proof {
            match self.pending_selection.take() {
                Some(id) => self.row(&id)?,
                None => self.next_row(pool)?,
            }
        } else {
            self.next_row(pool)?
        };
        let Some(mut row) = candidate else {
            return Ok(None);
        };
        if pool == Pool::Proof {
            if row.association.original.is_some() && !self.meta.policy.enabled {
                if queued_reason_shape(&row)
                    && matches!(
                        self.wallet
                            .command_status(&row.intent)
                            .map_err(wallet_error)?,
                        CommandStatus::Unknown
                    )
                {
                    self.backoff_with_reason(&mut row, RecoveryReason::PolicyDisabled)?;
                } else {
                    // Original disabled-proof dispatch behavior is unchanged.
                    self.backoff(&mut row)?;
                }
                return Ok(None);
            }
            let native = match self
                .wallet
                .command_status(&row.intent)
                .map_err(wallet_error)?
            {
                CommandStatus::Unknown => {
                    let selected = if let Some(original) = row.association.original {
                        let reason = self.recovery_block_reason(&original)?;
                        if reason != RecoveryReason::Clear {
                            self.backoff_with_reason(&mut row, reason)?;
                            return Ok(None);
                        }
                        row.capacity_deferred = false;
                        match self.ensure_new_recovery_backing(row.intent, original)? {
                            RecoveryBacking::Ready => {}
                            RecoveryBacking::CapacityDeferred => {
                                row.defer_capacity()?;
                                self.backoff(&mut row)?;
                                self.phase(row.intent, "recovery_capacity_deferred");
                                return Ok(None);
                            }
                            RecoveryBacking::Unavailable => {
                                self.backoff(&mut row)?;
                                return Ok(None);
                            }
                            RecoveryBacking::DeferredReason(reason) => {
                                self.backoff_with_reason(&mut row, reason)?;
                                return Ok(None);
                            }
                        }
                        self.wallet.select_recovery(
                            &self.crypto,
                            &mut self.view,
                            row.intent,
                            original,
                        )
                    } else {
                        let request = PaymentRequest::from_address(
                            row.association
                                .address
                                .as_deref()
                                .ok_or(ActorError::Backend)?,
                            &self.meta.network,
                            row.association.amount.ok_or(ActorError::Backend)?,
                        )
                        .map_err(wallet_error)?;
                        self.wallet
                            .select_payment(&mut self.view, row.intent, &request)
                    };
                    let selected = match selected {
                        Ok(selected) => selected,
                        Err(WalletError::NotSynchronized)
                            if self.wallet.selection_pending(&row.intent) =>
                        {
                            self.pending_selection = Some(row.intent);
                            return Ok(None);
                        }
                        Err(error) if retryable(&error) => {
                            self.backoff_selection_error(&mut row, &error)?;
                            return Ok(None);
                        }
                        Err(error) => return Err(wallet_error(error)),
                    };
                    match self.wallet.reserve_selected(selected) {
                        Ok(ReservedSend::Proof(proof)) => proof,
                        Ok(ReservedSend::Existing(_)) => {
                            self.backoff(&mut row)?;
                            return Ok(None);
                        }
                        Err(WalletError::Limit) if row.association.original.is_some() => {
                            // Limit normally precedes authorization. Recheck
                            // the genuine retained intent before classifying it;
                            // a reserved child must retain its completion path.
                            match self
                                .wallet
                                .command_status(&row.intent)
                                .map_err(wallet_error)?
                            {
                                CommandStatus::Unknown => row.defer_capacity()?,
                                CommandStatus::Reserved => {
                                    row.stage = Stage::Reserved;
                                    row.capacity_deferred = false;
                                }
                                CommandStatus::Outbox { tx } => {
                                    row.stage = Stage::Outbox;
                                    row.capacity_deferred = false;
                                    row.tx = Some(tx);
                                }
                            }
                            self.wallet
                                .refresh_view(&mut self.view)
                                .map_err(wallet_error)?;
                            self.backoff(&mut row)?;
                            if row.capacity_deferred {
                                self.phase(row.intent, "recovery_capacity_deferred");
                            }
                            return Ok(None);
                        }
                        Err(error) if retryable(&error) => {
                            self.backoff_selection_error(&mut row, &error)?;
                            return Ok(None);
                        }
                        Err(error) => return Err(wallet_error(error)),
                    }
                }
                CommandStatus::Reserved => {
                    row.capacity_deferred = false;
                    match self.wallet.retry_reserved(&mut self.view, row.intent) {
                        Ok(proof) => proof,
                        Err(error) if retryable(&error) => {
                            self.backoff_selection_error(&mut row, &error)?;
                            return Ok(None);
                        }
                        Err(error) => return Err(wallet_error(error)),
                    }
                }
                CommandStatus::Outbox { tx } => {
                    row.capacity_deferred = false;
                    row.stage = Stage::Outbox;
                    row.tx = Some(tx);
                    self.persist(Some(&row), false, false)?;
                    return Ok(None);
                }
            };
            self.wallet
                .refresh_view(&mut self.view)
                .map_err(wallet_error)?;
            // A successful real reservation clears earlier unallocated DATA;
            // it does not clear locks or authorization when a retry fails.
            if queued_reason_shape(&row) {
                self.clear_recovery_reason(&row)?;
            }
            row.stage = Stage::Reserved;
            row.capacity_deferred = false;
            // Budget is selected durably before any worker can prove/dispatch.
            // A crash between intent reservation and budget selection leaves a
            // locked prepared intent; restart charges it before dispatching.
            if row.association.original.is_some() {
                self.charge_recovery(&mut row)?;
            }
            self.phase(row.intent, "proof_intent_durable");
            let ticket = self.flight(&mut row, pool)?;
            self.phase(row.intent, "proof_worker_selected");
            Ok(Some(WorkJob::Proof {
                ticket,
                job: NativeProofJob {
                    #[cfg(test)]
                    gate: self.proof_gate.clone(),
                    pool: self.proof_pool.clone(),
                    clock: self
                        .flights
                        .get(&ticket.id)
                        .ok_or(ActorError::Backend)?
                        .clock
                        .clone(),
                    intent: NativeProofIntent::Payment(native),
                    crypto: self.crypto.clone(),
                },
            }))
        } else {
            let submission =
                match self
                    .wallet
                    .selected_outbox(&self.crypto, &mut self.view, row.intent)
                {
                    Ok(submission) => submission,
                    Err(error) if retryable(&error) => {
                        self.backoff(&mut row)?;
                        return Ok(None);
                    }
                    Err(error) => return Err(wallet_error(error)),
                };
            if Some(*submission.tx_id()) != row.tx {
                return Err(ActorError::Backend);
            }
            let address = self.endpoint();
            let ticket = self.flight(&mut row, pool)?;
            self.phase(row.intent, "durable_outbox_selected");
            Ok(Some(WorkJob::Network {
                ticket,
                job: NativeNetworkJob::Outbox {
                    delivery_scope: None,
                    clock: self
                        .flights
                        .get(&ticket.id)
                        .ok_or(ActorError::Backend)?
                        .clock
                        .clone(),
                    submit: !self.meta.paused,
                    ticket,
                    tx: *submission.tx_id(),
                    bytes: Zeroizing::new(submission.bytes().to_vec()),
                    recovery: row.association.original.is_some(),
                    address,
                    config: self.config.clone(),
                },
            }))
        }
    }

    fn select_observation(
        &mut self,
        scope: ObservationScope,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        let Some(local) = scope.local_command else {
            return Ok(None);
        };
        let intent = self.id(&hex::encode(local))?;
        let mut row = self.row(&intent)?.ok_or(ActorError::Backend)?;
        if row.tx != Some(scope.tx) || row.association.original.is_some() {
            return Err(ActorError::Backend);
        }
        if !row.released {
            if self.selected_release_scope.is_some() {
                return Ok(None);
            }
            return Err(ActorError::Backend);
        }
        if let Some(selected) = self.selected_release_scope {
            self.validate_selected_original(selected)?;
        }
        if matches!(row.stage, Stage::CheckpointIncluded | Stage::Spendable)
            || self.flights.contains_key(&intent)
            || row.retry_after_ms > self.clock()?
        {
            return Ok(None);
        }
        // Genuine checkpoint inclusion is an observation commit. It is never a
        // local timeout/ACK shortcut or permission to reserve another payment.
        if self
            .view
            .applied(&scope.tx)
            .map_err(|_| ActorError::Backend)?
            .is_some()
        {
            let checked = self
                .wallet
                .inspect_inclusion(&self.crypto, &mut self.view, scope.tx)
                .map_err(wallet_error)?;
            self.wallet.apply_inclusion(checked).map_err(wallet_error)?;
            self.wallet
                .refresh_view(&mut self.view)
                .map_err(wallet_error)?;
            row.stage = Stage::CheckpointIncluded;
            self.retire_runtime(&row)?;
            self.phase(row.intent, "checkpoint_included_durable");
            return Ok(None);
        }
        if row.stage == Stage::AuthenticatedFinal {
            // Receipt authentication is durable, but checkpoint visibility can
            // arrive in a later genuinely verified suffix. Retain the exact
            // intent and wait for sync without another receipt or submission.
            return Ok(None);
        }
        if row.stage != Stage::Outbox {
            return Err(ActorError::Backend);
        }
        let bytes = if let Some(delivery) = self.delivery_scope {
            if self.financial_submissions.load(Ordering::Acquire) >= 64 {
                self.delivery_stop_reason = Some("SUBMISSION_BOUND_REACHED");
            }
            if self.meta.paused {
                self.delivery_stop_reason = Some("SCHEDULER_PAUSED");
            }
            let (status, _, _) = self.wallet.runtime_status().map_err(wallet_error)?;
            if status.seed_only_guard || status.contradiction_guard {
                self.delivery_stop_reason = Some("WALLET_GUARDED");
            }
            if self.view.height() < delivery.required_verified_height
                || status.private_floor.as_ref().map(|floor| floor.height)
                    != Some(self.view.height())
                || status.synchronizing
                || self.sync_inflight
                || self.sync_requested
            {
                return Ok(None);
            }
            if self.delivery_stop_reason.is_some() {
                Zeroizing::new(Vec::new())
            } else {
                // Preserve native guard, accepted-root, input/lock, retry and proof
                // validation on every attempt; no replacement or reproof path.
                let submission =
                    match self
                        .wallet
                        .selected_outbox(&self.crypto, &mut self.view, intent)
                    {
                        Ok(submission) => submission,
                        Err(error) if retryable(&error) => {
                            if matches!(
                                error,
                                WalletError::RecoveryGuarded
                                    | WalletError::TerminalOperation
                                    | WalletError::UnknownOperation
                            ) {
                                self.delivery_stop_reason = Some("OUTBOX_RETRY_GUARDED");
                            } else {
                                self.backoff(&mut row)?;
                            }
                            return Ok(None);
                        }
                        Err(error) => return Err(wallet_error(error)),
                    };
                if !delivery.permits_bytes(*submission.tx_id(), submission.bytes()) {
                    return Err(ActorError::Backend);
                }
                Zeroizing::new(submission.bytes().to_vec())
            }
        } else {
            Zeroizing::new(Vec::new())
        };
        let ticket = self.flight(&mut row, Pool::Network)?;
        let address = self.endpoint();
        self.phase(
            row.intent,
            if self.delivery_scope.is_some() {
                "released_delivery_outbox_selected"
            } else {
                "observation_receipt_query_selected"
            },
        );
        Ok(Some(WorkJob::Network {
            ticket,
            job: NativeNetworkJob::Outbox {
                delivery_scope: self.delivery_scope,
                clock: self
                    .flights
                    .get(&intent)
                    .ok_or(ActorError::Backend)?
                    .clock
                    .clone(),
                submit: self.delivery_scope.is_some() && !bytes.is_empty(),
                ticket,
                tx: scope.tx,
                bytes,
                recovery: false,
                address,
                config: self.config.clone(),
            },
        }))
    }
}

impl RuntimeBackend {
    fn apply_native_result(
        &mut self,
        ticket: JobTicket,
        result: WorkerResult<NativeProofResult, NativeNetworkResult>,
    ) -> Result<Apply, ActorError> {
        if let Some(scope) = self.restricted_observation() {
            let permitted = ticket.id == self.sync_ticket
                && matches!(
                    &result,
                    WorkerResult::Network(Ok(NativeNetworkResult::Sync { .. }
                        | NativeNetworkResult::SyncNoChange { .. }
                        | NativeNetworkResult::SyncFailed { .. }))
                        | WorkerResult::Network(Err(_))
                )
                || scope.local_command.is_some_and(|local| {
                    self.id(&hex::encode(local)).is_ok_and(|id| id == ticket.id)
                }) && matches!(&result, WorkerResult::Network(Ok(NativeNetworkResult::Outbox { tx, submit_invoked_ns, admission_reported, .. })) if *tx == scope.tx && (self.delivery_scope.is_some() || (submit_invoked_ns.is_none() && !admission_reported)))
                || scope.local_command.is_some_and(|local| {
                    self.id(&hex::encode(local)).is_ok_and(|id| id == ticket.id)
                }) && matches!(&result, WorkerResult::Network(Err(_)));
            if !permitted {
                return Err(ActorError::Backend);
            }
        }
        let Some(flight) = self.flights.remove(&ticket.id) else {
            return Ok(Apply::StaleRetained);
        };
        self.worker_observation(ticket, flight.pool, &flight.clock);
        if flight.ticket != ticket
            || !matches!(
                (flight.pool, &result),
                (Pool::Proof, WorkerResult::Proof(_)) | (Pool::Network, WorkerResult::Network(_))
            )
        {
            return Err(ActorError::Backend);
        }
        if let Some(seal) = self.control_flights.remove(&ticket.id) {
            match result {
                WorkerResult::Network(Ok(NativeNetworkResult::Resolve {
                    seal: actual,
                    dispatch_ns,
                    reported,
                })) if actual == seal => {
                    self.record_stage(serde_json::json!({"id_hex":hex::encode(seal),"phase":"resolve_recovery_rpc_invoked","offset_ns":dispatch_ns,
                        "api_reported":reported,"monetary_authority":false}));
                    if !reported {
                        self.work.control_failed_jobs = self
                            .work
                            .control_failed_jobs
                            .checked_add(1)
                            .ok_or(ActorError::Counter)?;
                    }
                    return Ok(if reported {
                        Apply::Applied
                    } else {
                        Apply::DeferredRetained
                    });
                }
                WorkerResult::Network(Err(_)) => {
                    self.work.control_failed_jobs = self
                        .work
                        .control_failed_jobs
                        .checked_add(1)
                        .ok_or(ActorError::Counter)?;
                    return Ok(Apply::DeferredRetained);
                }
                _ => return Err(ActorError::Backend),
            }
        }
        if self.export_row(&ticket.id)?.is_some() {
            return self.apply_export(ticket, result);
        }
        if self.native_queue_row(ticket.id)? {
            if self.scan.is_some() {
                return Ok(Apply::DeferredRetained);
            }
            return match result {
                WorkerResult::Network(Ok(NativeNetworkResult::Swap { reported })) => {
                    self.apply_swap_network(ticket, reported)
                }
                WorkerResult::Network(Err(_)) => self.apply_swap_network(ticket, false),
                _ => Err(ActorError::Backend),
            };
        }
        if self
            .wallet
            .store
            .swap_intent(&ticket.id)
            .map_err(wallet_error)?
            .is_some()
        {
            if self.scan.is_some() {
                return Ok(Apply::DeferredRetained);
            }
            return match result {
                WorkerResult::Proof(Ok(NativeProofResult::Swap(proof)))
                    if proof.id() == ticket.id =>
                {
                    let checked =
                        match self
                            .wallet
                            .check_swap_proof(&self.crypto, &mut self.view, proof)
                        {
                            Ok(checked) => checked,
                            Err(error) if retryable(&error) => return Ok(Apply::StaleRetained),
                            Err(error) => return Err(wallet_error(error)),
                        };
                    self.wallet
                        .publish_swap_proof(checked)
                        .map_err(wallet_error)?;
                    self.wallet
                        .refresh_view(&mut self.view)
                        .map_err(wallet_error)?;
                    Ok(Apply::Applied)
                }
                WorkerResult::Proof(Err(_)) => Ok(Apply::DeferredRetained),
                _ => Err(ActorError::Backend),
            };
        }
        if ticket.id == self.sync_ticket {
            self.sync_inflight = false;
            match result {
                WorkerResult::Network(Ok(NativeNetworkResult::Sync {
                    mut completed,
                    target,
                    hint,
                    history_work,
                })) => {
                    add_history(&mut self.work.history, history_work)?;
                    if self.scan.is_some() {
                        return Ok(Apply::StaleRetained);
                    }
                    self.replay_observation(&completed);
                    if completed.height() != target || target <= self.view.height() {
                        return Err(ActorError::Backend);
                    }
                    self.requested_target = Some(target);
                    self.untrusted_target = Some(hint);
                    let (seal, fund) = self.completed_native_transitions(&mut completed)?;
                    let mut scan = self
                        .wallet
                        .begin_runtime_scan(completed)
                        .map_err(wallet_error)?;
                    scan.native_transitions(seal, fund);
                    self.scan = Some(scan);
                    Ok(Apply::Applied)
                }
                WorkerResult::Network(Ok(NativeNetworkResult::SyncNoChange {
                    target,
                    hint,
                    history_work,
                })) => {
                    if target != self.view.height() {
                        return Err(ActorError::Backend);
                    }
                    self.requested_target = Some(target);
                    self.untrusted_target = Some(hint);
                    self.verified_target = Some(target);
                    add_history(&mut self.work.history, history_work)?;
                    self.meta.sync_after_ms = self
                        .clock()?
                        .checked_add(SYNC_INTERVAL_MS)
                        .ok_or(ActorError::Counter)?;
                    Ok(Apply::Applied)
                }
                WorkerResult::Network(Ok(NativeNetworkResult::SyncFailed {
                    history_work,
                    native_work_unknown,
                })) => {
                    add_history(&mut self.work.history, history_work)?;
                    if native_work_unknown {
                        self.work.replay_failed_jobs = self
                            .work
                            .replay_failed_jobs
                            .checked_add(1)
                            .ok_or(ActorError::Counter)?;
                        self.work.native_work_unknown_jobs = self
                            .work
                            .native_work_unknown_jobs
                            .checked_add(1)
                            .ok_or(ActorError::Counter)?;
                    } else {
                        self.work.history_failed_jobs = self
                            .work
                            .history_failed_jobs
                            .checked_add(1)
                            .ok_or(ActorError::Counter)?;
                    }
                    self.meta.sync_after_ms = self
                        .clock()?
                        .checked_add(SYNC_INTERVAL_MS)
                        .ok_or(ActorError::Counter)?;
                    Ok(Apply::DeferredRetained)
                }
                WorkerResult::Network(Err(_)) => {
                    self.work.failed_sync_worker_work_unknown_jobs = self
                        .work
                        .failed_sync_worker_work_unknown_jobs
                        .checked_add(1)
                        .ok_or(ActorError::Counter)?;
                    self.meta.sync_after_ms =
                        self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
                    Ok(Apply::DeferredRetained)
                }
                _ => Err(ActorError::Backend),
            }
        } else {
            let mut row = self.row(&ticket.id)?.ok_or(ActorError::Backend)?;
            if row.generation != ticket.generation {
                return Ok(Apply::StaleRetained);
            }
            // A private scan stages one coherent next joint selection. Losing a
            // worker result during this short stage never loses its old intent
            // or outbox; it is reconstructed/retried after the atomic commit.
            if self.scan.is_some() {
                return Ok(Apply::DeferredRetained);
            }
            if self.retire_unallocated_terminal_recovery(&row)? {
                return Ok(Apply::StaleRetained);
            }
            // A native worker can return before the next scheduling sweep.
            // Reconcile on the current protected head before accepting its
            // proof/receipt; terminality never comes from this worker result.
            self.wallet
                .reconcile_runtime_command(&self.crypto, &mut self.view, row.intent)
                .map_err(wallet_error)?;
            if self
                .wallet
                .runtime_command_retired(&self.crypto, &mut self.view, row.intent)
                .map_err(wallet_error)?
            {
                self.retire_runtime(&row)?;
                return Ok(Apply::StaleRetained);
            }
            match result {
                WorkerResult::Proof(Ok(NativeProofResult::Payment(proof))) => {
                    let started = Instant::now();
                    let checked = self.wallet.check_proof(&self.crypto, &mut self.view, proof);
                    self.duration_stage(row.intent, "proof_context_recheck", started);
                    let checked = match checked {
                        Ok(checked) => checked,
                        Err(error) if retryable(&error) => {
                            self.backoff(&mut row)?;
                            return Ok(Apply::StaleRetained);
                        }
                        Err(error) => return Err(wallet_error(error)),
                    };
                    let started = Instant::now();
                    let submission = self.wallet.publish_checked(checked).map_err(wallet_error)?;
                    self.duration_stage(row.intent, "private_outbox_publication", started);
                    self.wallet
                        .refresh_view(&mut self.view)
                        .map_err(wallet_error)?;
                    self.record_stage(serde_json::json!({"id_hex":hex::encode(row.intent),
                        "local_command_id_hex":hex::encode(row.association.local_id),"phase":"outbox_durable",
                        "offset_ns":u64::try_from(self.report_origin.elapsed().as_nanos()).ok(),
                        "tx_id_hex":hex::encode(submission.tx_id()),
                        "original_tx_id_hex":row.association.original.map(hex::encode)}));
                    row.tx = Some(*submission.tx_id());
                    row.stage = Stage::Outbox;
                    row.failures = 0;
                    row.retry_after_ms = 0;
                    self.persist(Some(&row), false, false)?;
                    Ok(Apply::Applied)
                }
                WorkerResult::Network(Ok(NativeNetworkResult::Outbox {
                    tx,
                    submission_class,
                    admission_reported,
                    submit_invoked_ns,
                    admission_reported_ns,
                    receipt,
                })) => {
                    if self.delivery_scope.is_some() {
                        if submission_class != "NOT_SUBMITTED" {
                            self.delivery_last_submission_class = Some(submission_class);
                        }
                        if matches!(
                            submission_class,
                            "NODE_REFUSED" | "NODE_ALREADY_CHECKPOINTED" | "NODE_RESPONSE_MISMATCH"
                        ) {
                            self.delivery_stop_reason = Some(submission_class);
                        } else if matches!(submission_class, "TRANSPORT_UNKNOWN" | "NODE_RETRYABLE")
                        {
                            self.delivery_retryable_results = self
                                .delivery_retryable_results
                                .checked_add(1)
                                .ok_or(ActorError::Counter)?;
                        }
                    }
                    if let Some(offset_ns) = submit_invoked_ns {
                        self.record_stage(serde_json::json!({"id_hex":hex::encode(row.intent),"phase":"network_submit_invoked","local_command_id_hex":hex::encode(row.association.local_id),"offset_ns":offset_ns}));
                    }
                    if admission_reported {
                        self.record_stage(serde_json::json!({"id_hex":hex::encode(row.intent),"phase":"validator_reported_admission","local_command_id_hex":hex::encode(row.association.local_id),"offset_ns":admission_reported_ns,
                            "monetary_authority":false}));
                    }
                    if row.tx != Some(tx) {
                        return Err(ActorError::Backend);
                    }
                    if let Some(receipt) = receipt {
                        let started = Instant::now();
                        let received =
                            self.wallet
                                .learn_receipt(&self.crypto, &mut self.view, tx, &receipt);
                        self.wallet
                            .refresh_view(&mut self.view)
                            .map_err(wallet_error)?;
                        self.duration_stage(
                            row.intent,
                            "receipt_authentication_and_private_commit",
                            started,
                        );
                        let received = match received {
                            Ok(tx) => tx,
                            Err(error) if retryable(&error) => {
                                self.backoff(&mut row)?;
                                return Ok(Apply::DeferredRetained);
                            }
                            Err(error) => return Err(wallet_error(error)),
                        };
                        if received != tx {
                            return Err(ActorError::Backend);
                        }
                        self.wallet
                            .refresh_view(&mut self.view)
                            .map_err(wallet_error)?;
                        row.observe_authenticated_final();
                        self.persist(Some(&row), false, false)?;
                        self.phase(row.intent, "authenticated_final_durable");
                        Ok(Apply::Applied)
                    } else {
                        self.backoff(&mut row)?;
                        Ok(Apply::DeferredRetained)
                    }
                }
                WorkerResult::Proof(Err(_)) | WorkerResult::Network(Err(_)) => {
                    self.backoff(&mut row)?;
                    Ok(Apply::DeferredRetained)
                }
                _ => Err(ActorError::Backend),
            }
        }
    }
}

impl RuntimeBackend {
    fn select_swap_proof(
        &mut self,
    ) -> Result<Option<WorkJob<NativeProofJob, NativeNetworkJob>>, ActorError> {
        let ids = self
            .wallet
            .swap_pending(self.meta.swap_cursor.as_ref())
            .map_err(wallet_error)?;
        if ids.is_empty() {
            self.meta.swap_cursor = None;
            self.meta.swap_after_ms = self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
            return Ok(None);
        }
        let id = ids[0];
        self.meta.swap_cursor = Some(id);
        self.meta.swap_after_ms = self.clock()?.checked_add(1000).ok_or(ActorError::Counter)?;
        if self.flights.contains_key(&id) {
            return Ok(None);
        }
        let intent = match self.wallet.retry_swap_proof(&mut self.view, id) {
            Ok(intent) => intent,
            Err(error) if retryable(&error) => return Ok(None),
            Err(error) => return Err(wallet_error(error)),
        };
        let ticket = JobTicket {
            id,
            generation: self.meta.generation()?,
        };
        self.persist(None, false, false)?;
        let clock = Arc::new(JobClock::new(self.report_origin));
        self.flights.insert(
            id,
            Flight {
                ticket,
                pool: Pool::Proof,
                clock: clock.clone(),
            },
        );
        Ok(Some(WorkJob::Proof {
            ticket,
            job: NativeProofJob {
                #[cfg(test)]
                gate: self.proof_gate.clone(),
                pool: self.proof_pool.clone(),
                intent: NativeProofIntent::Swap(intent),
                crypto: self.crypto.clone(),
                clock,
            },
        }))
    }
    fn cancel_native_durable(&mut self, _reason: DeferReason) -> Result<(), ActorError> {
        self.sync_cancel.store(true, Ordering::Release);
        self.export_cancel.store(true, Ordering::Release);
        if let Some(scan) = self.scan.take() {
            self.wallet
                .cancel_runtime_scan(scan)
                .map_err(wallet_error)?;
            self.wallet
                .refresh_view(&mut self.view)
                .map_err(wallet_error)?;
        }
        self.sync_inflight = false;
        if let Some((ticket, result)) = self.pending_export_result.take() {
            self.apply_export(
                ticket,
                WorkerResult::Network(result.map(NativeNetworkResult::Export)),
            )?;
        }
        self.exports.clear();
        // The finite journal active set includes queued jobs recovered after
        // restart that have not yet been materialized into a worker snapshot.
        let active = self
            .wallet
            .runtime_job_active(None, 4)
            .map_err(wallet_error)?;
        if active.len() > 3 {
            return Err(ActorError::Backend);
        }
        for (id, raw) in active {
            let mut row: ExportRow = decode(&raw)?;
            row.check(&self.meta)?;
            if row.intent != id {
                return Err(ActorError::Backend);
            }
            row.stage = ExportProgress::Cancelled;
            self.persist_export(&row, false, true)?;
        }
        // Rows remain durable active reservations. Cancel has no input-unlock,
        // fee refund, counter rewind, history deletion or receipt-erasure path.
        let flights = std::mem::take(&mut self.flights);
        self.work.cancelled_worker_work_unknown_jobs = self
            .work
            .cancelled_worker_work_unknown_jobs
            .checked_add(u64::try_from(flights.len()).map_err(|_| ActorError::Counter)?)
            .ok_or(ActorError::Counter)?;
        for (id, _) in flights {
            if self.control_flights.remove(&id).is_some() {
                continue;
            }
            if let Some(mut row) = self.export_row(&id)? {
                row.stage = ExportProgress::Cancelled;
                self.persist_export(&row, false, true)?;
                continue;
            }
            if id != self.sync_ticket {
                let mut row = self.row(&id)?.ok_or(ActorError::Backend)?;
                self.backoff(&mut row)?;
            }
        }
        Ok(())
    }
}

#[cfg(test)]
impl RuntimeBackend {
    /// Borrow the backend's existing coherent capabilities under its sole
    /// writer lease for genuine fixture inspection. Constructs no authority.
    pub(crate) fn protected_fixture_wallet_view(
        &mut self,
    ) -> (&mut WalletV2, &mut VerifiedIncremental) {
        (&mut self.wallet, &mut self.view)
    }
    /// Actual worker dispatch counter; unavailable reports cannot invent zero.
    pub(crate) fn protected_fixture_submission_count(&self) -> u64 {
        self.financial_submissions.load(Ordering::Acquire)
    }
    pub(crate) fn protected_fixture_retained_command_intent(
        store: &mut crate::wallet_store::WalletStore,
        local: &str,
    ) -> crate::Result<Id> {
        let raw = store
            .runtime_record(META_KEY)?
            .ok_or(WalletError::Artifact)?;
        let meta: Scheduler = decode(&raw).map_err(|_| WalletError::Artifact)?;
        let local = local_id(local).map_err(|_| WalletError::Artifact)?;
        Ok(expand_command(
            &meta.network,
            &meta.profile,
            &meta.wallet,
            &local,
        ))
    }
    /// Historical command DATA read through an owned store, including guarded
    /// forensic opens. It does not refresh the backend or authorize dispatch.
    pub(crate) fn protected_fixture_command_data(
        store: &mut crate::wallet_store::WalletStore,
        intent: Id,
    ) -> crate::Result<(u8, Option<bool>)> {
        let Some(raw) = store.runtime_record(&key(COMMAND_PREFIX, &intent))? else {
            return Ok((0, None));
        };
        let row: CommandRow = decode(&raw).map_err(|_| WalletError::Artifact)?;
        let meta: Scheduler = decode(
            &store
                .runtime_record(META_KEY)?
                .ok_or(WalletError::Artifact)?,
        )
        .map_err(|_| WalletError::Artifact)?;
        row.check(&meta).map_err(|_| WalletError::Artifact)?;
        if row.intent != intent {
            return Err(WalletError::Artifact);
        }
        let stage = match row.stage {
            Stage::Queued => 1,
            Stage::Reserved => 2,
            Stage::Outbox => 3,
            Stage::AuthenticatedFinal => 4,
            Stage::CheckpointIncluded => 5,
            Stage::Spendable => 6,
        };
        Ok((stage, Some(row.released)))
    }

    /// Inspect only the actor-owned token table in explicit genuine fixtures.
    /// This neither constructs a cursor nor changes selected wallet authority.
    pub(crate) fn protected_fixture_history_cursor_retained(&self, token: &str) -> bool {
        transaction_id(token).is_ok_and(|id| self.tokens.contains_key(&id))
    }

    /// Exercise retirement refusal using the actual retained command row.
    /// Test callers cannot supply a replacement row or a terminality assertion.
    #[cfg(test)]
    pub(crate) fn retire_retained_fixture_command(&mut self, intent: Id) -> Result<(), ActorError> {
        let row = self.row(&intent)?.ok_or(ActorError::Backend)?;
        self.retire_runtime(&row)
    }
}

/// Read-only payment-runtime closure audit for the inactive joint recovery
/// profile. Reuses real DTO validators without starting an actor, rebasing its
/// scheduler, allocating commands or treating an endpoint as native evidence.
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn audit_pndr_recovered_runtime(
    store: &mut wallet_store::WalletStore,
) -> Result<(), WalletError> {
    let wallet = store
        .joint_head()?
        .wallet_identity()
        .map_err(|_| WalletError::Artifact)?;
    audit_pndr_runtime_data(store, wallet)
}
#[cfg(feature = "pndr-recovery-candidate")]
pub(crate) fn audit_pndr_runtime_data(
    store: &mut wallet_store::WalletStore,
    wallet: Id,
) -> Result<(), WalletError> {
    let fail = |_| WalletError::Artifact;
    let Some(raw) = store.runtime_record(META_KEY)? else {
        if !store.runtime_page(None, 1)?.is_empty() {
            return Err(WalletError::Artifact);
        }
        return Ok(());
    };
    let meta: Scheduler = decode(&raw).map_err(fail)?;
    let m = store.metadata()?.clone();
    meta.check(m.network, m.profile, wallet).map_err(fail)?;
    if meta
        .cursor
        .as_ref()
        .is_some_and(|cursor| !cursor.starts_with(ACTIVE_PREFIX))
    {
        return Err(WalletError::Artifact);
    }
    // S12's versioned profile is payment-only. Unsupported namespaces refuse
    // rather than silently dropping future obligations from a restored archive.
    if m.swap_count != 0 || m.native_control_count != 0 || meta.swap_network_active != 0 {
        return Err(WalletError::RecoveryGuarded);
    }
    let mut after = None;
    let mut active = 0u32;
    let mut roots = 0u16;
    let mut reserved = 0u64;
    loop {
        let rows = store.runtime_page(after.as_deref(), PAGE)?;
        if rows.is_empty() {
            break;
        }
        for (logical, raw) in &rows {
            if logical.as_slice() == META_KEY {
                continue;
            }
            if logical.starts_with(COMMAND_PREFIX) {
                let row: CommandRow = decode(raw).map_err(fail)?;
                row.check(&meta).map_err(fail)?;
                if *logical != key(COMMAND_PREFIX, &row.intent)
                    || row.generation > meta.next_generation
                    || (!row.charged && row.fee_reserved != 0)
                {
                    return Err(WalletError::Artifact);
                }
                if row.stage == Stage::Reserved {
                    let intent = store.intent_data(&row.intent)?;
                    if intent.original != row.association.original {
                        return Err(WalletError::Artifact);
                    }
                }
                if let Some(tx) = row.tx {
                    let operation = store.operation(&tx)?.ok_or(WalletError::Artifact)?;
                    if operation.original != row.association.original {
                        return Err(WalletError::Artifact);
                    }
                }
                if row.charged {
                    let root = row.association.original.ok_or(WalletError::Artifact)?;
                    let raw = store
                        .runtime_record(&key(BUDGET_PREFIX, &root))?
                        .ok_or(WalletError::Artifact)?;
                    let budget: RootBudget = decode(&raw).map_err(fail)?;
                    if budget.candidates == 0
                        || row.fee_reserved == 0
                        || budget.reserved_fee < row.fee_reserved
                    {
                        return Err(WalletError::Artifact);
                    }
                }
            } else if logical.starts_with(ACTIVE_PREFIX) {
                let ActiveReference::Payment { id } = decode(raw).map_err(fail)?;
                if *logical != key(ACTIVE_PREFIX, &id) {
                    return Err(WalletError::Artifact);
                }
                let raw = store
                    .runtime_record(&key(COMMAND_PREFIX, &id))?
                    .ok_or(WalletError::Artifact)?;
                let row: CommandRow = decode(&raw).map_err(fail)?;
                row.check(&meta).map_err(fail)?;
                active = active.checked_add(1).ok_or(WalletError::Limit)?;
            } else if logical.starts_with(BUDGET_PREFIX) {
                let root: Id = logical[BUDGET_PREFIX.len()..]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?;
                let budget: RootBudget = decode(raw).map_err(fail)?;
                if budget.candidates > 256
                    || budget.candidates == 0
                    || store.operation(&root)?.is_none()
                {
                    return Err(WalletError::Artifact);
                }
                reserved = reserved
                    .checked_add(budget.reserved_fee)
                    .ok_or(WalletError::Limit)?;
                if !budget.closed {
                    roots = roots.checked_add(1).ok_or(WalletError::Limit)?;
                }
            } else if logical.starts_with(RECOVERY_REASON_PREFIX) {
                let reason: QueuedRecoveryReason = decode(raw).map_err(fail)?;
                if *logical != key(RECOVERY_REASON_PREFIX, &reason.intent) {
                    return Err(WalletError::Artifact);
                }
                let raw = store
                    .runtime_record(&key(COMMAND_PREFIX, &reason.intent))?
                    .ok_or(WalletError::Artifact)?;
                let row: CommandRow = decode(&raw).map_err(fail)?;
                row.check(&meta).map_err(fail)?;
                reason.check(&row).map_err(fail)?;
            } else {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        after = rows.last().map(|(logical, _)| logical.clone());
    }
    if active != meta.active
        || roots != meta.active_recovery_roots
        || reserved != meta.reserved_recovery_fee
    {
        return Err(WalletError::Artifact);
    }
    Ok(())
}
