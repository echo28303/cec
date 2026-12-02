//! Bounded owner-local operators for an already admitted persistent Rust daemon.
//! Start/admission belongs to the actual daemon/backend. Responses and private
//! history DTOs remain data, never verifier, note, recovery, or signing authority.
//! Request IDs and exact requests are retained before delivery; a second local
//! delivery attempt is refused. Uncertainty is queried using the original ID.
//! Each immutable request has direct opaque-file-ID lookup. There is no global
//! record scan, all-history memory cache, or lifetime command-count limit.

use crate::interactive_authority::{ActionClass, InteractiveAuthority, Session, WireAuthorization};
use crate::runtime_ipc::{
    self, ReceivedSpendabilityPayload, ResponseCode, ResponseStatus, RuntimeRequest,
    RuntimeResponse, StatusPayload, TypedRuntimeCommand,
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, File, Metadata, OpenOptions, Permissions};
use std::io::{Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant};

pub(crate) const RECORD_BYTES: usize = 128 * 1024;
const REQUEST_SCHEMA: &str = "cec-wallet-runtime-client-request-v1";
const RECEIPT_SCHEMA: &str = "cec-wallet-runtime-client-receipt-v1";
const CONTEXT_SCHEMA: &str = "cec-wallet-runtime-client-context-v1";

#[cfg(all(test, feature = "pndr-send-candidate"))]
thread_local! {
    static INTERRUPT_ORIGINAL_ROUTE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    static DROP_CONTACT_REPLY_AFTER_WORKFLOW: std::cell::RefCell<Option<(String, Arc<std::sync::Mutex<Option<RuntimeResponse>>>)>> = const { std::cell::RefCell::new(None) };
    static DROP_CONTACT_REPLY_AFTER_RESERVATION: std::cell::RefCell<Option<(String, Arc<std::sync::atomic::AtomicBool>)>> = const { std::cell::RefCell::new(None) };
}
#[cfg(all(test, feature = "pndr-local-network-candidate"))]
thread_local! {
    static DROP_NATIVE_SWAP_REPLY: std::cell::Cell<Option<[u8; 16]>> = const { std::cell::Cell::new(None) };
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
pub(crate) fn test_drop_native_swap_reply(original: [u8; 16]) -> Result<()> {
    DROP_NATIVE_SWAP_REPLY.with(|slot| {
        if slot.get().is_some() {
            return Err(ClientError::Busy);
        }
        slot.set(Some(original));
        Ok(())
    })
}

/// R3 loses only an acknowledged, durably retained original workflow reply.
/// This does not claim an input reservation: a separate approved recovered
/// Continue must acquire and demonstrate that stage before cold observation.
#[cfg(all(test, feature = "pndr-send-candidate"))]
pub(crate) fn test_drop_contact_reply_after_workflow(
    command_id: String,
) -> Result<Arc<std::sync::Mutex<Option<RuntimeResponse>>>> {
    if !crate::pndr_api::hex_id(&command_id, 32) {
        return Err(ClientError::Invalid);
    }
    let actual = Arc::new(std::sync::Mutex::new(None));
    DROP_CONTACT_REPLY_AFTER_WORKFLOW.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_some() {
            return Err(ClientError::Busy);
        }
        *slot = Some((command_id, actual.clone()));
        Ok(actual)
    })
}
/// Deterministic reply loss at a real boundary: retain the original unknown
/// receipt after actual owner admission and durable input reservation. This
/// never supplies admission, changes the original, or manufactures success.
#[cfg(all(test, feature = "pndr-send-candidate"))]
pub(crate) fn test_drop_contact_reply_after_reservation(
    command_id: String,
    ready: Arc<std::sync::atomic::AtomicBool>,
) -> Result<()> {
    if !crate::pndr_api::hex_id(&command_id, 32) {
        return Err(ClientError::Invalid);
    }
    DROP_CONTACT_REPLY_AFTER_RESERVATION.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot.is_some() {
            return Err(ClientError::Busy);
        }
        *slot = Some((command_id, ready));
        Ok(())
    })
}
#[cfg(all(test, feature = "pndr-send-candidate"))]
fn test_discard_contact_reply(
    retained: &RetainedCommand,
    response: &RuntimeResponse,
) -> Result<bool> {
    use crate::pndr_api::Command;
    let TypedRuntimeCommand::ContactPayment { operation } = retained.command() else {
        return Ok(false);
    };
    let command_id = match operation {
        Command::Confirm { command_id, .. } | Command::Contribute { command_id, .. } => command_id,
        _ => return Ok(false),
    };
    let workflow = DROP_CONTACT_REPLY_AFTER_WORKFLOW.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(expected, _)| expected == command_id)
        {
            slot.take().map(|(_, actual)| actual)
        } else {
            None
        }
    });
    if let Some(actual) = workflow {
        *actual.lock().map_err(|_| ClientError::Io)? = Some(response.clone());
        return Ok(matches!(response.status, ResponseStatus::Accepted)
            && response.command_id.as_deref() == Some(command_id)
            && matches!(&response.contact_payment,
                Some(crate::pndr_api::Response::Operation { operation })
                if operation.command_id.as_deref() == Some(command_id)
                    && operation.transaction_id_hex.is_none()
                    && matches!(operation.financial,
                        crate::pndr_api::FinancialState::IntentRetained
                        | crate::pndr_api::FinancialState::Preparing))
            && response
                .contact_payment
                .as_ref()
                .is_some_and(|payment| payment.valid_for(operation)));
    }
    if !matches!(operation, Command::Confirm { .. }) {
        return Ok(false);
    }
    let ready = DROP_CONTACT_REPLY_AFTER_RESERVATION.with(|slot| {
        let mut slot = slot.borrow_mut();
        if slot
            .as_ref()
            .is_some_and(|(expected, _)| expected == command_id)
        {
            slot.take().map(|(_, ready)| ready)
        } else {
            None
        }
    });
    let Some(ready) = ready else {
        return Ok(false);
    };
    if !matches!(
        response.status,
        ResponseStatus::Accepted | ResponseStatus::Deferred | ResponseStatus::Unknown
    ) {
        // A real refusal/terminal observation remains that exact response.
        // Only the owning reservation signal below can select reply loss.
        return Ok(false);
    }
    let deadline = Instant::now() + Duration::from_secs(60);
    while !ready.load(std::sync::atomic::Ordering::Acquire) {
        if Instant::now() >= deadline {
            return Err(ClientError::UnknownQueryOriginal);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    Ok(true)
}

#[derive(Clone, Copy)]
pub enum ClientError {
    PrivatePath,
    PrivateFile,
    Io,
    Invalid,
    Context,
    Entropy,
    Busy,
    AlreadyAttempted,
    UnknownQueryOriginal,
    Deferred,
    RuntimeRefused,
    ContactConflicted,
    ContactExpired,
    ContactUnavailable,
    FeeAccelerationUnavailable,
    PublicLimit,
    PublicBudget,
    Authorization,
}
impl std::fmt::Display for ClientError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        out.write_str(match self {
            Self::PrivatePath => "RUNTIME_CLIENT_PRIVATE_PATH",
            Self::PrivateFile => "RUNTIME_CLIENT_PRIVATE_FILE",
            Self::Io => "RUNTIME_CLIENT_IO",
            Self::Invalid => "RUNTIME_CLIENT_INVALID_DATA",
            Self::Context => "RUNTIME_CLIENT_CONTEXT_MISMATCH",
            Self::Entropy => "RUNTIME_CLIENT_ENTROPY",
            Self::Busy => "RUNTIME_CLIENT_BUSY",
            Self::AlreadyAttempted => "RUNTIME_CLIENT_ALREADY_ATTEMPTED_QUERY_ORIGINAL",
            Self::UnknownQueryOriginal => "RUNTIME_CLIENT_UNKNOWN_QUERY_ORIGINAL_COMMAND",
            Self::Deferred => "RUNTIME_CLIENT_DEFERRED",
            Self::RuntimeRefused => "RUNTIME_CLIENT_RUNTIME_REFUSED",
            Self::ContactConflicted => "RUNTIME_CLIENT_CONTACT_CONFLICTED",
            Self::ContactExpired => "RUNTIME_CLIENT_CONTACT_EXPIRED",
            Self::ContactUnavailable => "RUNTIME_CLIENT_CONTACT_UNAVAILABLE",
            Self::FeeAccelerationUnavailable => "RUNTIME_CLIENT_FEE_ACCELERATION_UNAVAILABLE",
            Self::PublicLimit => "RUNTIME_CLIENT_PUBLIC_STORAGE_LIMIT",
            Self::PublicBudget => "RUNTIME_CLIENT_PUBLIC_STORAGE_AUTHORITY",
            Self::Authorization => "RUNTIME_CLIENT_INTERACTIVE_AUTHORIZATION",
        })
    }
}
impl std::fmt::Debug for ClientError {
    fn fmt(&self, out: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        std::fmt::Display::fmt(self, out)
    }
}
impl std::error::Error for ClientError {}
pub type Result<T> = std::result::Result<T, ClientError>;

#[cfg(feature = "pndr-send-candidate")]
fn original_contact_reply_matches(
    response: &RuntimeResponse,
    original: &crate::pndr_api::Command,
    request_hash: &str,
    require_owner_hash: bool,
) -> bool {
    use crate::pndr_api::Response;
    if response.payload.is_some() {
        return false;
    }
    match &response.contact_payment {
        Some(data @ Response::Operation { operation }) => {
            data.valid_for(original)
                && match operation.original_request_sha256_hex.as_deref() {
                    Some(observed) => observed == request_hash,
                    None => !require_owner_hash,
                }
        }
        None => !matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ),
        _ => false,
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContextRecord {
    schema: String,
    socket_path_sha256_hex: String,
    owner_uid: u32,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestRecord {
    schema: String,
    local_request_id: String,
    socket_path_sha256_hex: String,
    request_sha256_hex: String,
    request: RuntimeRequest,
}

#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum ReceiptPhase {
    DeliveryAttemptedUnknown,
    ReplyObserved,
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ReceiptRecord {
    schema: String,
    local_request_id: String,
    request_sha256_hex: String,
    phase: ReceiptPhase,
    response: RuntimeResponse,
}

#[cfg(feature = "pndr-local-network-candidate")]
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct StakingSubmissionCorrection {
    schema: String,
    correction_id: String,
    local_request_id: String,
    socket_path_sha256_hex: String,
    request_sha256_hex: String,
    request_record_sha256_hex: String,
    receipt_sha256_hex: String,
    plan: String,
    transaction: String,
    candidate_sha256: String,
}

#[cfg(feature = "pndr-local-network-candidate")]
fn staking_identity(value: &str) -> bool {
    cec_api::id(value).is_ok_and(|id| id != [0; 32] && hex::encode(id) == value)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn staking_submission_row<'a>(
    response: &'a RuntimeResponse,
    plan: &str,
) -> Result<&'a serde_json::Value> {
    if response.status != ResponseStatus::Observed
        || response.error_code.is_some()
        || response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
    {
        return Err(ClientError::Context);
    }
    let rows = response
        .staking
        .as_ref()
        .and_then(|v| v["plans"].as_array())
        .ok_or(ClientError::Context)?;
    let mut matching = rows.iter().filter(|row| row["plan"].as_str() == Some(plan));
    let row = matching.next().ok_or(ClientError::Context)?;
    if matching.next().is_some() {
        return Err(ClientError::Context);
    }
    Ok(row)
}

#[cfg(feature = "pndr-local-network-candidate")]
fn staking_submission_observation(
    response: &RuntimeResponse,
    plan: &str,
) -> Result<(String, String, bool)> {
    let value = response.staking.as_ref().ok_or(ClientError::Context)?;
    if response.schema != runtime_ipc::SCHEMA
        || response.command_id.is_some()
        || response.payload.is_some()
        || response.received_spendability.is_some()
        || response.contact_payment.is_some()
        || response.status != ResponseStatus::Observed
        || response.error_code.is_some()
        || !crate::dpos_owner::retained_plan_observation(value, plan)
    {
        return Err(ClientError::Context);
    }
    let transaction = value["transaction"]
        .as_str()
        .filter(|s| staking_identity(s))
        .ok_or(ClientError::Context)?;
    let candidate = value["candidate_sha256"]
        .as_str()
        .filter(|s| staking_identity(s))
        .ok_or(ClientError::Context)?;
    let reply = &value["submission_reply"];
    if reply["plan"] != plan
        || reply["transaction"] != transaction
        || reply["candidate_sha256"] != candidate
    {
        return Err(ClientError::Context);
    }
    let status = reply["submission"]["status"]
        .as_str()
        .ok_or(ClientError::Context)?;
    let admission_pending = status == "DEFERRED"
        && reply["submission"]["observation"] == "NATIVE_ERROR_REPLY"
        && reply["submission"]["api_code"]
            == serde_json::to_value(cec_api::Code::NotReady).map_err(|_| ClientError::Context)?;
    if !admission_pending
        && !matches!(
            status,
            "UNKNOWN" | "PENDING_UNKNOWN" | "CHECKPOINTED" | "FINAL_NOT_YET_SPENDABLE"
        )
    {
        return Err(ClientError::Context);
    }
    Ok((
        transaction.into(),
        candidate.into(),
        !value["confirmed"].is_null()
            || (status != "UNKNOWN" && !admission_pending)
            || !value["submission_continuation"].is_null(),
    ))
}

#[cfg(feature = "pndr-local-network-candidate")]
fn legacy_staking_submission_observation(
    response: &RuntimeResponse,
    plan: &str,
) -> Result<(String, String, bool)> {
    let row = staking_submission_row(response, plan)?;
    let transaction = row["tx"]
        .as_str()
        .filter(|s| staking_identity(s))
        .ok_or(ClientError::Context)?;
    let reply = &row["submission_reply"];
    let candidate = reply["candidate_sha256"]
        .as_str()
        .filter(|s| staking_identity(s))
        .ok_or(ClientError::Context)?;
    let status = reply["submission"]["status"]
        .as_str()
        .ok_or(ClientError::Context)?;
    if reply["plan"].as_str() != Some(plan)
        || reply["transaction"].as_str() != Some(transaction)
        || reply["submission"]["tx_id_hex"].as_str() != Some(transaction)
        || !matches!(status, "PENDING_UNKNOWN" | "CHECKPOINTED")
    {
        return Err(ClientError::Context);
    }
    let confirmed = if row["confirmed"].is_null() {
        false
    } else {
        let at = row["confirmed"].as_array().ok_or(ClientError::Context)?;
        if at.len() != 2
            || !at[0].as_u64().is_some_and(|h| h > 0)
            || !at[1].as_u64().is_some_and(|i| u32::try_from(i).is_ok())
        {
            return Err(ClientError::Context);
        }
        true
    };
    Ok((
        transaction.into(),
        candidate.into(),
        confirmed || status == "CHECKPOINTED",
    ))
}

/// Retained command DATA; its constructor grants no backend authority.
pub struct RetainedCommand {
    record: RequestRecord,
}
impl RetainedCommand {
    #[cfg(all(test, target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn for_activity_test(operation: crate::pndr_api::Command) -> Self {
        let local_request_id = operation.command_id().unwrap().to_owned();
        let request = RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: TypedRuntimeCommand::ContactPayment { operation },
        };
        let bytes = encode(&request).unwrap();
        let request = runtime_ipc::decode_request(&bytes).unwrap();
        Self {
            record: RequestRecord {
                schema: REQUEST_SCHEMA.into(),
                local_request_id,
                socket_path_sha256_hex: "99".repeat(32),
                request_sha256_hex: hash(&bytes),
                request,
            },
        }
    }

    pub fn local_request_id(&self) -> &str {
        &self.record.local_request_id
    }
    /// Exact retained bytes expressed as the checked native command, for a
    /// trusted host's preview/approval. This is private intent, not a renderer
    /// projection or dispatch authority; never serialize it wholesale to a UI.
    pub fn command(&self) -> &TypedRuntimeCommand {
        &self.record.request.command
    }
    pub fn command_id(&self) -> Option<&str> {
        self.record.request.command.command_id()
    }
    pub fn request_sha256_hex(&self) -> &str {
        &self.record.request_sha256_hex
    }
}

/// Immutable native association to an existing protected RuntimeClient original.
/// The original request/receipt remains the financial source of truth. This
/// handle is neither a renderer DTO nor consent and has no serialization API.
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
pub struct OriginalCommandRoute {
    client: Arc<RuntimeClient>,
    record: OriginalRouteRecord,
    observation: Option<(Arc<InteractiveAuthority>, Session)>,
}

#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
#[derive(Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
struct OriginalRouteRecord {
    schema: String,
    account: [u8; 32],
    backend: cec_wallet_catalog::BackendReference,
    network: [u8; 32],
    configuration: [u8; 32],
    profile: [u8; 32],
    genesis: [u8; 32],
    socket_path_sha256_hex: String,
    local_request_id: String,
    request_sha256_hex: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    state_path_sha256_hex: Option<String>,
    /// Canonical typed request saved with the route's first durable write.
    /// Historical hash-only routes keep their separate request requirement.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    request_json: Option<String>,
    /// Local recording time for a newly retained original. Historical
    /// requests have no trusted local timestamp and remain undated.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    retained_at_unix: Option<u64>,
}
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
impl OriginalRouteRecord {
    fn context(&self) -> crate::wallet_accounts::AccountContext {
        crate::wallet_accounts::AccountContext {
            network: self.network,
            configuration: self.configuration,
            profile: self.profile,
            genesis: self.genesis,
        }
    }
    fn verify_owner(
        &self,
        binding: &crate::wallet_accounts::AccountBinding,
        account: [u8; 32],
    ) -> Result<()> {
        if account == [0; 32]
            || self.account != account
            || self.backend != binding.backend
            || binding.backend.version == 0
            || binding.backend.genesis != binding.context.genesis
            || binding.backend.configuration != binding.context.configuration
            || binding.backend.profile != binding.context.profile
            || self.context() != binding.context
        {
            return Err(ClientError::Context);
        }
        Ok(())
    }
    fn verify_request(&self, retained: &RetainedCommand) -> Result<()> {
        if retained.request_sha256_hex() != self.request_sha256_hex
            || bound_original_command_id(retained.command(), self.context())?
                != self.local_request_id
        {
            return Err(ClientError::Context);
        }
        Ok(())
    }
}
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
impl OriginalCommandRoute {
    /// Installation observation gate only. This never turns offline custody
    /// into a managed actor client or grants command/financial authorization.
    pub(crate) fn guard_observation(
        mut self,
        authority: Arc<InteractiveAuthority>,
        session: Session,
    ) -> Result<Self> {
        authority
            .check_session(&session)
            .map_err(|_| ClientError::Authorization)?;
        self.observation = Some((authority, session));
        Ok(self)
    }
    fn check_observation(&self) -> Result<()> {
        if let Some((authority, session)) = &self.observation {
            authority
                .check_session(session)
                .map_err(|_| ClientError::Authorization)?;
        }
        Ok(())
    }
    pub fn context(&self) -> crate::wallet_accounts::AccountContext {
        self.record.context()
    }
    pub fn account_binding(&self) -> crate::wallet_accounts::AccountBinding {
        crate::wallet_accounts::AccountBinding {
            backend: self.record.backend.clone(),
            context: self.context(),
        }
    }
    pub fn account_identity(&self) -> [u8; 32] {
        self.record.account
    }
    pub fn local_request_id(&self) -> &str {
        &self.record.local_request_id
    }
    pub fn request_sha256_hex(&self) -> &str {
        &self.record.request_sha256_hex
    }

    pub(crate) fn retained_at_unix(&self) -> Option<u64> {
        self.record.retained_at_unix
    }

    /// Check a proposed client before any IPC, delivery lock, or receipt write.
    /// Path equality alone is insufficient: the protected custody scope and the
    /// immutable encrypted route adjunct must also match the original owner.
    pub fn resolve(&self, client: &RuntimeClient) -> Result<RetainedCommand> {
        self.check_route_client(client)?;
        let stored = client.read_original_route(self.local_request_id())?;
        if stored != self.record {
            return Err(ClientError::Context);
        }
        let retained = client.load_route_request(&stored)?;
        self.publish_observation(client, retained)
    }

    pub(crate) fn check_route_client(&self, client: &RuntimeClient) -> Result<()> {
        self.check_observation()?;
        self.client.check_live()?;
        client.check_live()?;
        if client.socket_hash != self.record.socket_path_sha256_hex
            || client.state != self.client.state
            || !client
                .protection
                .as_ref()
                .zip(self.client.protection.as_ref())
                .is_some_and(|(a, b)| a.same_account_scope(b))
        {
            return Err(ClientError::Context);
        }
        Ok(())
    }

    fn publish_observation<T>(&self, client: &RuntimeClient, value: T) -> Result<T> {
        // Publish private DATA while every owning lifecycle gate is held. An
        // observation/client gate can be the same authority; deduplicate it and
        // order distinct authorities to avoid recursive or reversed lock order.
        let mut gates = Vec::new();
        if let Some((authority, session)) = &self.observation {
            gates.push((authority, session));
        }
        for managed in [&self.client.managed, &client.managed]
            .into_iter()
            .flatten()
        {
            gates.push((&managed.authority, &managed.session));
        }
        gates.sort_by_key(|(authority, _)| Arc::as_ptr(authority));
        gates.dedup_by(|left, right| Arc::ptr_eq(left.0, right.0));
        fn publish<T>(gates: &[(&Arc<InteractiveAuthority>, &Session)], value: T) -> Result<T> {
            match gates.split_first() {
                Some(((authority, session), rest)) => authority
                    .publish_session(session, || publish(rest, value))
                    .map_err(|_| ClientError::Authorization)?,
                None => Ok(value),
            }
        }
        publish(&gates, value)
    }
    /// Exact original discovery uses its captured client, never visible state.
    pub fn load_original(&self) -> Result<RetainedCommand> {
        self.resolve(&self.client)
    }
    /// Data-only offline custody does not mint dispatch authority. A managed
    /// route must be opened through the existing authenticated coordinator.
    pub fn query_original(&self) -> Result<RuntimeResponse> {
        self.query_with_client(&self.client)
    }
    pub fn query_with_client(&self, client: &RuntimeClient) -> Result<RuntimeResponse> {
        let retained = self.resolve(client)?;
        client.managed_identity()?;
        client.query_resolved_original(&retained, true)
    }

    /// Reuse the already authenticated request from this captured route.
    pub(crate) fn observe_resolved_original(
        &self,
        client: &RuntimeClient,
        retained: &RetainedCommand,
    ) -> Result<RuntimeResponse> {
        use crate::pndr_api::{Command, Response};
        self.check_route_client(client)?;
        self.record.verify_request(retained)?;
        client.managed_identity()?;
        let TypedRuntimeCommand::ContactPayment {
            operation: original,
        } = retained.command()
        else {
            return Err(ClientError::Context);
        };
        let command = TypedRuntimeCommand::ContactPayment {
            operation: Command::ObserveOriginal {
                command_id: self.local_request_id().into(),
                original_request_sha256_hex: self.request_sha256_hex().into(),
            },
        };
        let response = client.call_runtime(command)?;
        if response.status == ResponseStatus::Observed {
            let context = self.context();
            if !matches!(&response.contact_payment,
                Some(Response::PassiveOriginal { observation })
                if observation.valid_for_original(original)
                    && observation.context.selection.network == context.network
                    && observation.context.selection.config == context.configuration
                    && observation.context.selection.profile == context.profile
                    && observation.context.selection.genesis == context.genesis)
            {
                return Err(ClientError::Context);
            }
        }
        self.publish_observation(client, response)
    }

    pub(crate) fn recorded_response_for_resolved_original(
        &self,
        client: &RuntimeClient,
        retained: &RetainedCommand,
    ) -> Result<Option<RuntimeResponse>> {
        self.check_route_client(client)?;
        self.record.verify_request(retained)?;
        let response = client.read_recorded_response(retained)?;
        self.publish_observation(client, response)
    }
    /// Read the historical transport receipt from this authenticated route.
    pub fn recorded_response_with_client(
        &self,
        client: &RuntimeClient,
    ) -> Result<Option<RuntimeResponse>> {
        let retained = self.resolve(client)?;
        self.recorded_response_for_resolved_original(client, &retained)
    }

    /// Local attempt evidence is independent of settlement and actor status.
    /// An attempt lock alone can survive a failure before the receipt or IPC.
    pub fn delivery_evidence(&self) -> Result<OriginalDeliveryEvidence> {
        let client = &self.client;
        let retained = self.resolve(client)?;
        let locked = client.has_original_delivery_lock(retained.local_request_id())?;
        let evidence = match client.read_recorded_response(&retained) {
            Ok(None) if !locked => OriginalDeliveryEvidence::RetainedUnattempted,
            Err(ClientError::UnknownQueryOriginal) if locked => {
                OriginalDeliveryEvidence::AttemptLockOnly
            }
            Ok(Some(_)) if locked => OriginalDeliveryEvidence::AttemptReceipt,
            Ok(_) | Err(ClientError::UnknownQueryOriginal) => return Err(ClientError::Context),
            Err(error) => return Err(error),
        };
        self.publish_observation(client, evidence)
    }
    pub fn deliver_once_authorized(
        &self,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        self.deliver_with_client(&self.client, authorization)
    }
    pub fn deliver_with_client(
        &self,
        client: &RuntimeClient,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        let retained = self.resolve(client)?;
        client.managed_identity()?;
        client.deliver_once_authorized(&retained, authorization)
    }
}

#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum OriginalDeliveryEvidence {
    RetainedUnattempted,
    AttemptLockOnly,
    AttemptReceipt,
}

/// Authenticated data about one exact retained contact acceptance.
#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
#[derive(Serialize)]
pub struct RecipientAcceptanceEvidence {
    pub acceptance_id: String,
    pub request_digest: String,
    pub policy_commitment: String,
}

#[derive(Clone)]
struct ManagedSession {
    authority: Arc<InteractiveAuthority>,
    session: Session,
    identity: [u8; 32],
}
impl ManagedSession {
    fn check(&self) -> Result<()> {
        self.authority
            .check_session(&self.session)
            .map_err(|_| ClientError::Authorization)
    }
}

pub struct RuntimeClient {
    socket: PathBuf,
    state: PathBuf,
    socket_hash: String,
    public_budget: Option<cec_swap_core::public_store::SharedRoleBudget>,
    protection: Option<crate::protected_records::SelectedRecordKey>,
    managed: Option<ManagedSession>,
    financial_dispatch_attempts: AtomicU64,
    financial_dispatch_writes: AtomicU64,
}

fn is_pndr_financial_dispatch(command: &TypedRuntimeCommand) -> bool {
    #[cfg(feature = "pndr-send-candidate")]
    {
        use crate::pndr_api::Command;
        matches!(
            command,
            TypedRuntimeCommand::ContactPayment {
                operation: Command::Confirm { .. }
                    | Command::Supply { .. }
                    | Command::Reserve { .. }
                    | Command::Contribute { .. }
                    | Command::Continue { .. },
            } | TypedRuntimeCommand::RecoveredOperationContinue { .. }
        )
    }
    #[cfg(not(feature = "pndr-send-candidate"))]
    {
        let _ = command;
        false
    }
}

#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct OperatorResult {
    pub schema: String,
    pub local_request_id: String,
    pub retained_request_file: String,
    pub original_command_id: Option<String>,
    pub response: RuntimeResponse,
}

impl OperatorResult {
    pub fn before_delivery(client: &RuntimeClient, retained: &RetainedCommand) -> Result<Self> {
        Ok(Self {
            schema: "cec-wallet-runtime-client-output-v1".into(),
            local_request_id: retained.local_request_id().into(),
            retained_request_file: client
                .request_file(retained)?
                .to_str()
                .ok_or(ClientError::PrivatePath)?
                .into(),
            original_command_id: retained.command_id().map(str::to_owned),
            response: unknown(retained.command_id()),
        })
    }
}

/// Explicit private-to-public projection. Decode and verify the dedicated
/// public schema; no private terms or operator fields enter the output bytes.
#[cfg(feature = "pndr-send-candidate")]
pub fn export_swap_advertisement(input: &Path, output: &Path) -> Result<()> {
    let result: OperatorResult = serde_json::from_slice(&read_private_file(input, RECORD_BYTES)?)
        .map_err(|_| ClientError::Invalid)?;
    if result.schema != "cec-wallet-runtime-client-output-v1"
        || result.response.schema != runtime_ipc::SCHEMA
        || result.response.error_code.is_some()
        || !matches!(
            result.response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        )
    {
        return Err(ClientError::Invalid);
    }
    let wrapper = result.response.swap.as_ref().ok_or(ClientError::Invalid)?;
    if wrapper["state"] != "COMPLETED"
        || wrapper["command_id"].as_str() != result.original_command_id.as_deref()
        || result.original_command_id.is_none()
    {
        return Err(ClientError::Invalid);
    }
    let encoded = wrapper["result"]["advertisement_b64"]
        .as_str()
        .ok_or(ClientError::Invalid)?;
    let bytes = cec_api::decode(encoded, cec_swap_core::nam_offer::MAX_PUBLIC_ENVELOPE)
        .map_err(|_| ClientError::Invalid)?;
    if cec_api::encode(&bytes) != encoded {
        return Err(ClientError::Invalid);
    }
    let ad = cec_swap_core::nam_offer::SignedAdvertisement::from_json(&bytes)
        .map_err(|_| ClientError::Invalid)?;
    let public = ad.to_json().map_err(|_| ClientError::Invalid)?;
    let parent = output.parent().ok_or(ClientError::PrivatePath)?;
    if !output.is_absolute()
        || fs::canonicalize(parent)
            .map_err(|_| ClientError::PrivatePath)?
            .as_os_str()
            != parent.as_os_str()
        || output.file_name().is_none()
    {
        return Err(ClientError::PrivatePath);
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| ClientError::PrivatePath)?;
    if !metadata.is_dir() || metadata.uid() != owner() {
        return Err(ClientError::PrivatePath);
    }
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o644)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(output)
        .map_err(|_| ClientError::PrivateFile)?;
    file.write_all(&public).map_err(|_| ClientError::Io)?;
    file.sync_all().map_err(|_| ClientError::Io)?;
    sync_directory(parent)
}

/// Exclusive owner-private output, reserved and synced before an operation.
/// Failed final publication keeps the original-ID unknown receipt intact.
pub struct PrivateOutput {
    path: PathBuf,
    original: Metadata,
    // Keep the created inode alive until publication, including after unlink.
    _original_file: File,
    protection: Option<crate::protected_records::SelectedRecordKey>,
    managed: Option<ManagedSession>,
}
impl PrivateOutput {
    pub fn reserve(path: &Path, result: &OperatorResult) -> Result<Self> {
        cec_abci::local_custody::refuse_legacy(path).map_err(|_| ClientError::PrivatePath)?;
        let parent = path.parent().ok_or(ClientError::PrivatePath)?;
        private_directory(parent)?;
        let leaf = path.file_name().ok_or(ClientError::PrivatePath)?;
        if !path.is_absolute() || parent.join(leaf).as_os_str() != path.as_os_str() {
            return Err(ClientError::PrivatePath);
        }
        let (original_file, original) = new_file_owned(path, &encode(result)?)?;
        Ok(Self {
            path: path.into(),
            original,
            _original_file: original_file,
            protection: None,
            managed: None,
        })
    }
    pub(crate) fn reserve_protected(
        path: &Path,
        result: &OperatorResult,
        protection: crate::protected_records::SelectedRecordKey,
    ) -> Result<Self> {
        private_directory(path.parent().ok_or(ClientError::PrivatePath)?)?;
        let bytes = protection
            .seal(
                path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &encode(result)?,
                RECORD_BYTES,
            )
            .map_err(|_| ClientError::Context)?;
        let (original_file, original) = new_file_owned_inner(path, &bytes, true)?;
        Ok(Self {
            path: path.into(),
            original,
            _original_file: original_file,
            protection: Some(protection),
            managed: None,
        })
    }
    pub fn finish(self, result: &OperatorResult) -> Result<()> {
        if let Some(managed) = &self.managed {
            managed.check()?;
        }
        let inner = encode(result).map_err(|_| ClientError::UnknownQueryOriginal)?;
        let bytes = match &self.protection {
            Some(p) => p
                .seal(
                    &self.path,
                    crate::protected_records::RecordPurpose::OperatorResult,
                    &inner,
                    RECORD_BYTES,
                )
                .map_err(|_| ClientError::UnknownQueryOriginal)?,
            None => inner,
        };
        if let Some(managed) = &self.managed {
            managed.check()?;
        }
        replace_file_inner(
            &self.path,
            &self.original,
            &bytes,
            self.protection.is_some(),
        )
        .map_err(|_| ClientError::UnknownQueryOriginal)
    }
}

/// A single explicit private read. It creates no retained financial request or
/// response file and does not reopen the wallet beside its sole owner actor.
#[cfg(feature = "pndr-send-candidate")]
pub fn disclosure_preview(
    socket: &Path,
    selector: crate::pndr_disclosure::DisclosureSelector,
) -> Result<crate::pndr_disclosure::DisclosurePreview> {
    let mut response =
        runtime_ipc::call(socket, TypedRuntimeCommand::DisclosurePreview { selector })
            .map_err(|_| ClientError::Io)?;
    direct_disclosure_status(&response)?;
    response
        .disclosure_preview
        .take()
        .ok_or(ClientError::Context)
}

#[cfg(feature = "pndr-send-candidate")]
fn direct_disclosure_status(response: &RuntimeResponse) -> Result<()> {
    match response.status {
        ResponseStatus::Observed if response.error_code.is_none() => Ok(()),
        ResponseStatus::Deferred => Err(ClientError::Deferred),
        ResponseStatus::Unknown => Err(ClientError::Io),
        _ => Err(ClientError::RuntimeRefused),
    }
}

/// Export exactly one selected record, publishing only after canonical decoding
/// and synchronized exclusive creation. The daemon never receives this path.
#[cfg(feature = "pndr-send-candidate")]
pub fn disclosure_export(
    socket: &Path,
    selector: crate::pndr_disclosure::DisclosureSelector,
    preview_digest: [u8; 32],
    destination: &Path,
) -> Result<()> {
    cec_abci::local_custody::refuse_legacy(destination).map_err(|_| ClientError::PrivatePath)?;
    new_private_binary_path(destination)?;
    let mut response = runtime_ipc::call(
        socket,
        TypedRuntimeCommand::DisclosureExport {
            selector,
            preview_digest,
        },
    )
    .map_err(|_| ClientError::Io)?;
    direct_disclosure_status(&response)?;
    let export = response
        .disclosure_export
        .take()
        .ok_or(ClientError::Context)?;
    PrivateBinaryOutput::write(destination, &export.record)
}

/// Selected local custody; deliberate interoperable exports use the explicit
/// plaintext export API instead.
#[cfg(feature = "pndr-send-candidate")]
pub fn disclosure_export_protected(
    socket: &Path,
    selector: crate::pndr_disclosure::DisclosureSelector,
    preview_digest: [u8; 32],
    destination: &Path,
    protection: crate::protected_records::SelectedRecordKey,
) -> Result<()> {
    let output = ProtectedBinaryOutput::reserve(destination, protection)?;
    let mut response = runtime_ipc::call(
        socket,
        TypedRuntimeCommand::DisclosureExport {
            selector,
            preview_digest,
        },
    )
    .map_err(|_| ClientError::Io)?;
    direct_disclosure_status(&response)?;
    let export = response
        .disclosure_export
        .take()
        .ok_or(ClientError::Context)?;
    let record = cec_disclosure::SelectedOutputDisclosureV1::decode(&export.record)
        .map_err(|_| ClientError::Invalid)?;
    if usize::from(record.output_index) >= cec_nam::note::OUTPUTS
        || record
            .encode()
            .map_err(|_| ClientError::Invalid)?
            .as_slice()
            != export.record
    {
        return Err(ClientError::Invalid);
    }
    output.finish(&export.record)
}

/// Preview is a public consent description. It contains no opening, nullifier
/// or reusable secret, and never enters RuntimeClient's financial persistence.
#[cfg(feature = "pndr-send-candidate")]
pub fn control_preview(
    socket: &Path,
    request: crate::pndr_control::ControlRequest,
) -> Result<crate::pndr_control::ControlPreview> {
    let mut response = runtime_ipc::call(socket, TypedRuntimeCommand::ControlPreview { request })
        .map_err(|_| ClientError::Io)?;
    direct_disclosure_status(&response)?;
    response.control_preview.take().ok_or(ClientError::Context)
}

#[cfg(feature = "pndr-send-candidate")]
struct ControlCancellation<'a> {
    socket: &'a Path,
    token: [u8; 32],
    armed: bool,
    managed: Option<&'a RuntimeClient>,
}
#[cfg(feature = "pndr-send-candidate")]
impl Drop for ControlCancellation<'_> {
    fn drop(&mut self) {
        if self.armed {
            let command = TypedRuntimeCommand::ControlCancel { token: self.token };
            match self.managed {
                Some(client) => {
                    let _ = client.managed_call(command, None);
                }
                None => {
                    let _ = runtime_ipc::call(self.socket, command);
                }
            }
        }
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Explicitly authorize the previewed mode/challenge/cut, then collect through
/// finite private calls while the sole-owner actor remains responsive. No path
/// is sent to the daemon. Failures cancel only this process-local disclosure.
/// A lost reply permits only collection of this original token within its
/// original lifetime. The token is not persisted: a crash/process exit cannot
/// resume approval and must conservatively block rather than start it again.
#[cfg(feature = "pndr-send-candidate")]
pub fn control_generate(
    socket: &Path,
    request: crate::pndr_control::ControlRequest,
    preview_digest: [u8; 32],
    destination: &Path,
) -> Result<()> {
    cec_abci::local_custody::refuse_legacy(destination).map_err(|_| ClientError::PrivatePath)?;
    new_private_binary_path(destination)?;
    control_generate_inner(socket, request, preview_digest, destination, None)
}
#[cfg(feature = "pndr-send-candidate")]
pub fn control_generate_protected(
    socket: &Path,
    request: crate::pndr_control::ControlRequest,
    preview_digest: [u8; 32],
    destination: &Path,
    protection: crate::protected_records::SelectedRecordKey,
) -> Result<()> {
    let output = ProtectedBinaryOutput::reserve(destination, protection)?;
    control_generate_inner(socket, request, preview_digest, destination, Some(output))
}
#[cfg(feature = "pndr-send-candidate")]
fn control_generate_inner(
    socket: &Path,
    request: crate::pndr_control::ControlRequest,
    preview_digest: [u8; 32],
    destination: &Path,
    output: Option<ProtectedBinaryOutput>,
) -> Result<()> {
    use rand_core::RngCore;
    let mut token = [0; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut token)
        .map_err(|_| ClientError::Io)?;
    if token == [0; 32] {
        return Err(ClientError::Io);
    }
    let mut cancel = ControlCancellation {
        socket,
        token,
        armed: true,
        managed: None,
    };
    let bytes = collect_control_inner(request, preview_digest, token, |command, deadline| {
        runtime_ipc::call_guarded(socket, command, || {
            (std::time::Instant::now() < deadline)
                .then_some(())
                .ok_or(runtime_ipc::IpcError::Io)
        })
        .map_err(|error| match error {
            runtime_ipc::IpcError::Io => ClientError::Io,
            _ => ClientError::Invalid,
        })
    })?;
    match output {
        Some(output) => output.finish(&bytes)?,
        None => PrivateControlOutput::write(destination, &bytes)?,
    }
    cancel.armed = false;
    Ok(())
}

#[cfg(feature = "pndr-send-candidate")]
fn collect_control_inner(
    request: crate::pndr_control::ControlRequest,
    preview_digest: [u8; 32],
    token: [u8; 32],
    mut call: impl FnMut(TypedRuntimeCommand, Instant) -> Result<RuntimeResponse>,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use crate::pndr_control::{CONTROL_LIFETIME, ControlJobState};
    let deadline = std::time::Instant::now() + CONTROL_LIFETIME;
    let started = call(
        TypedRuntimeCommand::ControlStart {
            request: request.clone(),
            preview_digest,
            token,
        },
        deadline,
    );
    match started {
        // Delivery/reply loss cannot authorize another Start. Reconcile only
        // the exact original token; a retained refusal is still a refusal.
        Ok(response) if response.status == ResponseStatus::Unknown => (),
        Err(ClientError::Io | ClientError::UnknownQueryOriginal) => (),
        Err(_) => return Err(ClientError::Io),
        Ok(mut response) => {
            direct_disclosure_status(&response)?;
            let job = response.control_job.take().ok_or(ClientError::Context)?;
            if !job.valid_for(&token)
                || job.preview_digest != preview_digest
                || job.state != ControlJobState::Pending
            {
                return Err(ClientError::Context);
            }
        }
    }
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(ClientError::Deferred);
        }
        let collected = call(TypedRuntimeCommand::ControlCollect { token }, deadline);
        if std::time::Instant::now() >= deadline {
            return Err(ClientError::Deferred);
        }
        let mut response = match collected {
            Ok(response) if response.status == ResponseStatus::Unknown => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            Err(ClientError::Io | ClientError::UnknownQueryOriginal) => {
                std::thread::sleep(std::time::Duration::from_millis(50));
                continue;
            }
            Err(_) => return Err(ClientError::Io),
            Ok(response) => response,
        };
        direct_disclosure_status(&response)?;
        let mut job = response.control_job.take().ok_or(ClientError::Context)?;
        if !job.valid_for(&token) || job.preview_digest != preview_digest {
            return Err(ClientError::Context);
        }
        match job.state {
            ControlJobState::Ready => {
                let attachment = cec_disclosure::control::Attachment::decode(&job.attachment)
                    .map_err(|_| ClientError::Invalid)?;
                if attachment.mode() != request.mode.proof_mode()
                    || attachment.profile_identity()
                        != cec_disclosure::control::profile_identity()
                            .map_err(|_| ClientError::Invalid)?
                {
                    return Err(ClientError::Context);
                }
                return Ok(zeroize::Zeroizing::new(std::mem::take(&mut job.attachment)));
            }
            ControlJobState::Pending => std::thread::sleep(std::time::Duration::from_millis(50)),
            ControlJobState::Cancelled => return Err(ClientError::RuntimeRefused),
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
pub struct PrivateControlOutput;
#[cfg(feature = "pndr-send-candidate")]
impl PrivateControlOutput {
    pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
        Self::write_inner(path, bytes, None)
    }
    pub fn write_protected(
        path: &Path,
        bytes: &[u8],
        protection: &crate::protected_records::SelectedRecordKey,
    ) -> Result<()> {
        Self::write_inner(path, bytes, Some(protection))
    }
    fn write_inner(
        path: &Path,
        bytes: &[u8],
        protection: Option<&crate::protected_records::SelectedRecordKey>,
    ) -> Result<()> {
        let attachment =
            cec_disclosure::control::Attachment::decode(bytes).map_err(|_| ClientError::Invalid)?;
        let canonical = attachment.encode().map_err(|_| ClientError::Invalid)?;
        if canonical.as_slice() != bytes {
            return Err(ClientError::Invalid);
        }
        match protection {
            Some(p) => {
                let output = ProtectedBinaryOutput::reserve(path, p.clone())?;
                output.finish(bytes)
            }
            None => write_private_binary(path, bytes),
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
pub fn snapshot_preview(
    socket: &Path,
    request: crate::pndr_snapshot::SnapshotRequest,
) -> Result<crate::pndr_snapshot::SnapshotPreview> {
    let mut response = runtime_ipc::call(socket, TypedRuntimeCommand::SnapshotPreview { request })
        .map_err(|_| ClientError::Io)?;
    direct_disclosure_status(&response)?;
    response.snapshot_preview.take().ok_or(ClientError::Context)
}

#[cfg(feature = "pndr-send-candidate")]
struct SnapshotCancellation<'a> {
    socket: &'a Path,
    token: [u8; 32],
    armed: bool,
    managed: Option<&'a RuntimeClient>,
}
#[cfg(feature = "pndr-send-candidate")]
impl Drop for SnapshotCancellation<'_> {
    fn drop(&mut self) {
        if self.armed {
            let command = TypedRuntimeCommand::SnapshotCancel { token: self.token };
            match self.managed {
                Some(client) => {
                    let _ = client.managed_call(command, None);
                }
                None => {
                    let _ = runtime_ipc::call(self.socket, command);
                }
            }
        }
        zeroize::Zeroize::zeroize(&mut self.token);
    }
}

/// Explicitly authorize the previewed mode/challenge/cut, then collect through
/// finite private calls while the sole-owner actor remains responsive. No path
/// is sent to the daemon. Failures cancel only this process-local disclosure.
#[cfg(feature = "pndr-send-candidate")]
pub fn snapshot_generate(
    socket: &Path,
    request: crate::pndr_snapshot::SnapshotRequest,
    preview_digest: [u8; 32],
    destination: &Path,
) -> Result<()> {
    cec_abci::local_custody::refuse_legacy(destination).map_err(|_| ClientError::PrivatePath)?;
    new_private_binary_path(destination)?;
    let bytes = collect_snapshot(socket, request, preview_digest)?;
    PrivateSnapshotOutput::write(destination, &bytes)
}

#[cfg(feature = "pndr-send-candidate")]
pub fn snapshot_generate_protected(
    socket: &Path,
    request: crate::pndr_snapshot::SnapshotRequest,
    preview_digest: [u8; 32],
    destination: &Path,
    protection: crate::protected_records::SelectedRecordKey,
) -> Result<()> {
    let output = ProtectedBinaryOutput::reserve(destination, protection)?;
    let bytes = collect_snapshot(socket, request, preview_digest)?;
    output.finish(&bytes)
}

/// Collect the approved snapshot privately, then encrypt and publish with a
/// freshly generated disclosure-only key. Paths and key bytes stay client-local.
/// The two durable private files cannot be published atomically across parents.
#[cfg(feature = "pndr-send-candidate")]
pub fn snapshot_generate_encrypted(
    socket: &Path,
    request: crate::pndr_snapshot::SnapshotRequest,
    preview_digest: [u8; 32],
    destination: &Path,
    audit_key_destination: &Path,
) -> Result<()> {
    cec_abci::local_custody::refuse_legacy(destination).map_err(|_| ClientError::PrivatePath)?;
    cec_abci::local_custody::refuse_legacy(audit_key_destination)
        .map_err(|_| ClientError::PrivatePath)?;
    let outputs = PrivateGrantOutputs::preflight(destination, audit_key_destination)?;
    let bytes = collect_snapshot(socket, request, preview_digest)?;
    let grant =
        cec_disclosure::grant::encrypt_snapshot(&bytes).map_err(|_| ClientError::Invalid)?;
    outputs.publish(&grant.ciphertext, &grant.audit_key)
}

/// Shared collection owns no publication path and never persists plaintext.
#[cfg(feature = "pndr-send-candidate")]
fn collect_snapshot(
    socket: &Path,
    request: crate::pndr_snapshot::SnapshotRequest,
    preview_digest: [u8; 32],
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use rand_core::RngCore;
    let mut token = [0; 32];
    rand_core::OsRng
        .try_fill_bytes(&mut token)
        .map_err(|_| ClientError::Io)?;
    if token == [0; 32] {
        return Err(ClientError::Io);
    }
    let mut cancel = SnapshotCancellation {
        socket,
        token,
        armed: true,
        managed: None,
    };
    let result = collect_snapshot_inner(request, preview_digest, token, |command| {
        runtime_ipc::call(socket, command).map_err(|_| ClientError::Io)
    });
    if result.is_ok() {
        cancel.armed = false;
    }
    result
}

#[cfg(feature = "pndr-send-candidate")]
fn collect_snapshot_inner(
    request: crate::pndr_snapshot::SnapshotRequest,
    preview_digest: [u8; 32],
    token: [u8; 32],
    mut call: impl FnMut(TypedRuntimeCommand) -> Result<RuntimeResponse>,
) -> Result<zeroize::Zeroizing<Vec<u8>>> {
    use crate::pndr_control::{CONTROL_LIFETIME, ControlJobState};
    let deadline = std::time::Instant::now() + CONTROL_LIFETIME;
    let mut response = call(TypedRuntimeCommand::SnapshotStart {
        request: request.clone(),
        preview_digest,
        token,
    })?;
    direct_disclosure_status(&response)?;
    let job = response.snapshot_job.take().ok_or(ClientError::Context)?;
    if !job.valid_for(&token)
        || job.preview_digest != preview_digest
        || job.state != ControlJobState::Pending
    {
        return Err(ClientError::Context);
    }
    loop {
        if std::time::Instant::now() >= deadline {
            return Err(ClientError::Deferred);
        }
        let mut response = call(TypedRuntimeCommand::SnapshotCollect { token })?;
        direct_disclosure_status(&response)?;
        let mut job = response.snapshot_job.take().ok_or(ClientError::Context)?;
        if !job.valid_for(&token) || job.preview_digest != preview_digest {
            return Err(ClientError::Context);
        }
        match job.state {
            ControlJobState::Ready => {
                let bundle = cec_disclosure::snapshot::Bundle::decode(&job.bundle)
                    .map_err(|_| ClientError::Invalid)?;
                let manifest = &bundle.manifest;
                let m = manifest.digest().map_err(|_| ClientError::Invalid)?;
                if crate::pndr_snapshot::consent(m, &request) != preview_digest
                    || manifest.mode != request.mode.mode()
                    || manifest.cut_height != request.cut_height
                    || manifest.assets != request.assets
                    || manifest.creation_start != request.creation_start
                    || manifest.creation_end != request.creation_end
                {
                    return Err(ClientError::Context);
                }
                return Ok(zeroize::Zeroizing::new(std::mem::take(&mut job.bundle)));
            }
            ControlJobState::Pending => std::thread::sleep(std::time::Duration::from_millis(50)),
            ControlJobState::Cancelled => return Err(ClientError::RuntimeRefused),
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
struct PrivateGrantOutputs {
    grant: PathBuf,
    key: PathBuf,
    grant_parent: Metadata,
    key_parent: Metadata,
}
#[cfg(feature = "pndr-send-candidate")]
impl PrivateGrantOutputs {
    fn preflight(grant: &Path, key: &Path) -> Result<Self> {
        let grant_parent = new_private_binary_path(grant)?;
        let key_parent = new_private_binary_path(key)?;
        // Match the independent audit-key reader's exact private-parent
        // contract, including refusal of sticky/setgid/setuid permission bits.
        if grant_parent.mode() & 0o7777 != 0o700 || key_parent.mode() & 0o7777 != 0o700 {
            return Err(ClientError::PrivatePath);
        }
        let grant_directory = grant.parent().ok_or(ClientError::PrivatePath)?;
        let key_directory = key.parent().ok_or(ClientError::PrivatePath)?;
        if grant_directory.starts_with(key_directory) || key_directory.starts_with(grant_directory)
        {
            return Err(ClientError::PrivatePath);
        }
        Ok(Self {
            grant: grant.to_path_buf(),
            key: key.to_path_buf(),
            grant_parent,
            key_parent,
        })
    }
    fn validate_parents(&self) -> Result<()> {
        for (path, expected) in [
            (&self.grant, &self.grant_parent),
            (&self.key, &self.key_parent),
        ] {
            let current = private_directory(path.parent().ok_or(ClientError::PrivatePath)?)?;
            if current.mode() & 0o7777 != 0o700
                || current.dev() != expected.dev()
                || current.ino() != expected.ino()
            {
                return Err(ClientError::PrivatePath);
            }
        }
        Ok(())
    }
    fn publish(&self, ciphertext: &[u8], key: &[u8]) -> Result<()> {
        let result = (|| {
            self.validate_parents()?;
            let mut grant = OwnedPrivateBinary::write(&self.grant, ciphertext, &self.grant_parent)?;
            let mut key = OwnedPrivateBinary::write(&self.key, key, &self.key_parent)?;
            // Retain both descriptors until both destinations are checked and
            // durable. A failure drops only still-identical owned creations.
            grant.validate()?;
            key.validate()?;
            self.validate_parents()?;
            grant.keep = true;
            key.keep = true;
            Ok(())
        })();
        if result.is_err()
            && (fs::symlink_metadata(&self.grant).is_ok()
                || fs::symlink_metadata(&self.key).is_ok())
        {
            eprintln!(
                "RUNTIME_CLIENT_EXPORT_FAILED_INSPECT_PRIVATE_PATHS grant={} audit_key={}; no completed export or automatic retry",
                self.grant.display(),
                self.key.display()
            );
        }
        result
    }
}

#[cfg(feature = "pndr-send-candidate")]
pub struct PrivateSnapshotOutput;
#[cfg(feature = "pndr-send-candidate")]
impl PrivateSnapshotOutput {
    pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
        Self::write_inner(path, bytes, None)
    }
    pub fn write_protected(
        path: &Path,
        bytes: &[u8],
        protection: &crate::protected_records::SelectedRecordKey,
    ) -> Result<()> {
        Self::write_inner(path, bytes, Some(protection))
    }
    fn write_inner(
        path: &Path,
        bytes: &[u8],
        protection: Option<&crate::protected_records::SelectedRecordKey>,
    ) -> Result<()> {
        let bundle =
            cec_disclosure::snapshot::Bundle::decode(bytes).map_err(|_| ClientError::Invalid)?;
        let canonical = bundle.encode().map_err(|_| ClientError::Invalid)?;
        if canonical.as_slice() != bytes {
            return Err(ClientError::Invalid);
        }
        match protection {
            Some(p) => {
                let output = ProtectedBinaryOutput::reserve(path, p.clone())?;
                output.finish(bytes)
            }
            None => write_private_binary(path, bytes),
        }
    }
}

/// Binary counterpart of PrivateOutput. This path never uses rename/replace.
#[cfg(feature = "pndr-send-candidate")]
pub struct PrivateBinaryOutput;
#[cfg(feature = "pndr-send-candidate")]
impl PrivateBinaryOutput {
    pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
        Self::write_inner(path, bytes, None, None)
    }
    pub fn write_protected(
        path: &Path,
        bytes: &[u8],
        protection: &crate::protected_records::SelectedRecordKey,
    ) -> Result<()> {
        Self::write_inner(path, bytes, Some(protection), None)
    }
    /// Preserve the native preview's exact parent directory identity through
    /// the existing exclusive-write and post-write inode validation.
    pub(crate) fn write_captured(path: &Path, bytes: &[u8], parent: (u64, u64)) -> Result<()> {
        Self::write_inner(path, bytes, None, Some(parent))
    }
    fn write_inner(
        path: &Path,
        bytes: &[u8],
        protection: Option<&crate::protected_records::SelectedRecordKey>,
        parent: Option<(u64, u64)>,
    ) -> Result<()> {
        use cec_disclosure::SelectedOutputDisclosureV1;
        let record = SelectedOutputDisclosureV1::decode(bytes).map_err(|_| ClientError::Invalid)?;
        if usize::from(record.output_index) >= cec_nam::note::OUTPUTS {
            return Err(ClientError::Invalid);
        }
        let canonical = record.encode().map_err(|_| ClientError::Invalid)?;
        if canonical.as_slice() != bytes {
            return Err(ClientError::Invalid);
        }
        match protection {
            Some(p) => {
                let output = ProtectedBinaryOutput::reserve(path, p.clone())?;
                output.finish(bytes)
            }
            None => write_private_binary_at(path, bytes, parent),
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn new_private_binary_path(path: &Path) -> Result<Metadata> {
    let parent = path.parent().ok_or(ClientError::PrivatePath)?;
    let parent_identity = private_directory(parent)?;
    let leaf = path.file_name().ok_or(ClientError::PrivatePath)?;
    if !path.is_absolute() || parent.join(leaf).as_os_str() != path.as_os_str() {
        return Err(ClientError::PrivatePath);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(parent_identity),
        _ => Err(ClientError::PrivateFile),
    }
}

/// A descriptor remains open through validation and any owned-file cleanup.
#[cfg(feature = "pndr-send-candidate")]
struct OwnedPrivateBinary {
    path: PathBuf,
    parent: Metadata,
    original: Metadata,
    file: File,
    length: u64,
    keep: bool,
}
#[cfg(feature = "pndr-send-candidate")]
impl OwnedPrivateBinary {
    fn write(path: &Path, bytes: &[u8], parent: &Metadata) -> Result<Self> {
        cec_abci::local_custody::refuse_legacy(path).map_err(|_| ClientError::PrivatePath)?;
        let current_parent = private_directory(path.parent().ok_or(ClientError::PrivatePath)?)?;
        if current_parent.dev() != parent.dev() || current_parent.ino() != parent.ino() {
            return Err(ClientError::Context);
        }
        let file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path)
            .map_err(|_| ClientError::PrivateFile)?;
        let original = file.metadata().map_err(|_| ClientError::Io)?;
        let mut owned = Self {
            path: path.to_path_buf(),
            parent: parent.clone(),
            original,
            file,
            length: bytes.len() as u64,
            keep: false,
        };
        owned
            .file
            .set_permissions(Permissions::from_mode(0o600))
            .map_err(|_| ClientError::Io)?;
        let current = owned.file.metadata().map_err(|_| ClientError::Io)?;
        if !current.is_file() || current.uid() != owner() || current.mode() & 0o777 != 0o600 {
            return Err(ClientError::PrivateFile);
        }
        owned
            .file
            .write_all(bytes)
            .and_then(|_| owned.file.sync_all())
            .map_err(|_| ClientError::Io)?;
        owned.validate()?;
        sync_directory(path.parent().ok_or(ClientError::PrivatePath)?)?;
        Ok(owned)
    }
    fn validate(&self) -> Result<()> {
        let parent = private_directory(self.path.parent().ok_or(ClientError::PrivatePath)?)?;
        let current = fs::symlink_metadata(&self.path).map_err(|_| ClientError::Io)?;
        let descriptor = self.file.metadata().map_err(|_| ClientError::Io)?;
        if parent.dev() != self.parent.dev()
            || parent.ino() != self.parent.ino()
            || !current.is_file()
            || current.uid() != owner()
            || current.mode() & 0o777 != 0o600
            || current.dev() != self.original.dev()
            || current.ino() != self.original.ino()
            || current.len() != self.length
            || descriptor.dev() != self.original.dev()
            || descriptor.ino() != self.original.ino()
            || descriptor.len() != self.length
        {
            return Err(ClientError::Context);
        }
        Ok(())
    }
}
#[cfg(feature = "pndr-send-candidate")]
impl Drop for OwnedPrivateBinary {
    fn drop(&mut self) {
        if self.keep {
            return;
        }
        let Some(parent_path) = self.path.parent() else {
            return;
        };
        // Never unlink an existing/substituted path or a file in a changed
        // parent. Uncertain private artifacts remain for explicit inspection.
        if let (Ok(parent), Ok(current)) = (
            private_directory(parent_path),
            fs::symlink_metadata(&self.path),
        ) {
            if parent.dev() == self.parent.dev()
                && parent.ino() == self.parent.ino()
                && current.is_file()
                && current.uid() == owner()
                && current.dev() == self.original.dev()
                && current.ino() == self.original.ino()
            {
                let _ = fs::remove_file(&self.path);
                let _ = sync_directory(parent_path);
            }
        }
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn write_private_binary(path: &Path, bytes: &[u8]) -> Result<()> {
    write_private_binary_at(path, bytes, None)
}
#[cfg(feature = "pndr-send-candidate")]
fn write_private_binary_at(path: &Path, bytes: &[u8], expected: Option<(u64, u64)>) -> Result<()> {
    let parent = new_private_binary_path(path)?;
    if expected.is_some_and(|identity| identity != (parent.dev(), parent.ino())) {
        return Err(ClientError::Context);
    }
    let mut owned = OwnedPrivateBinary::write(path, bytes, &parent)?;
    owned.keep = true;
    Ok(())
}

/// Narrow native export sink for the already encrypted fixed-snapshot envelope.
/// The coordinator binds its destination and rechecks interaction before calling.
#[cfg(feature = "pndr-send-candidate")]
pub(crate) fn write_native_encrypted_snapshot(path: &Path, ciphertext: &[u8]) -> Result<()> {
    if ciphertext.len() <= 8
        || ciphertext.len() > cec_disclosure::grant::MAX_GRANT_BYTES
        || !ciphertext.starts_with(b"CECVAG01")
    {
        return Err(ClientError::Invalid);
    }
    write_private_binary(path, ciphertext)
}

/// A protected local binary result has an authenticated UNKNOWN reservation
/// before owner work and replaces only that still-open inode.
#[cfg(feature = "pndr-send-candidate")]
pub struct ProtectedBinaryOutput {
    path: PathBuf,
    original: Metadata,
    _file: File,
    protection: crate::protected_records::SelectedRecordKey,
}
#[cfg(feature = "pndr-send-candidate")]
impl ProtectedBinaryOutput {
    pub fn reserve(
        path: &Path,
        protection: crate::protected_records::SelectedRecordKey,
    ) -> Result<Self> {
        new_private_binary_path(path)?;
        let sealed = protection
            .seal(
                path,
                crate::protected_records::RecordPurpose::BinaryOutput,
                b"CEC_BINARY_RESULT_UNKNOWN_V1",
                RECORD_BYTES,
            )
            .map_err(|_| ClientError::Context)?;
        let (file, original) = new_file_owned_inner(path, &sealed, true)?;
        Ok(Self {
            path: path.into(),
            original,
            _file: file,
            protection,
        })
    }
    fn finish(self, bytes: &[u8]) -> Result<()> {
        let sealed = self
            .protection
            .seal(
                &self.path,
                crate::protected_records::RecordPurpose::BinaryOutput,
                bytes,
                RECORD_BYTES,
            )
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        replace_file_inner(&self.path, &self.original, &sealed, true)
            .map_err(|_| ClientError::UnknownQueryOriginal)
    }
}

fn owner() -> u32 {
    unsafe { libc::geteuid() }
}
fn identifier(value: &str) -> bool {
    value.len() == 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
}
fn hash(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

#[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
fn recipient_acceptance_local_id(operation: &crate::pndr_api::Command) -> Result<String> {
    let crate::pndr_api::Command::AcceptContact { acceptance_id_hex, .. } = operation else {
        return Err(ClientError::Invalid);
    };
    if !operation.valid() {
        return Err(ClientError::Invalid);
    }
    let mut bytes = b"CEC-RECIPIENT-ACCEPTANCE-LOCAL-ID-v1\0".to_vec();
    bytes.extend_from_slice(acceptance_id_hex.as_bytes());
    Ok(hex::encode(&Sha256::digest(bytes)[..16]))
}
fn random_id() -> Result<String> {
    let mut bytes = [0; 16];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| ClientError::Entropy)?;
    Ok(hex::encode(bytes))
}

fn private_directory(path: &Path) -> Result<Metadata> {
    if !path.is_absolute()
        || fs::canonicalize(path)
            .map_err(|_| ClientError::PrivatePath)?
            .as_os_str()
            != path.as_os_str()
    {
        return Err(ClientError::PrivatePath);
    }
    let metadata = fs::symlink_metadata(path).map_err(|_| ClientError::PrivatePath)?;
    if !metadata.is_dir() || metadata.uid() != owner() || metadata.mode() & 0o777 != 0o700 {
        return Err(ClientError::PrivatePath);
    }
    Ok(metadata)
}

pub fn read_private_file(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    read_file_inner(path, maximum, false)
}
fn read_file_inner(path: &Path, maximum: usize, protected: bool) -> Result<Vec<u8>> {
    if !protected {
        cec_abci::local_custody::refuse_legacy(path).map_err(|_| ClientError::PrivatePath)?;
    }
    if !path.is_absolute()
        || maximum == 0
        || maximum
            > RECORD_BYTES
                + if protected {
                    crate::protected_records::OVERHEAD
                } else {
                    0
                }
    {
        return Err(ClientError::PrivateFile);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ClientError::PrivateFile)?;
    let metadata = file.metadata().map_err(|_| ClientError::PrivateFile)?;
    if !metadata.is_file()
        || metadata.uid() != owner()
        || metadata.mode() & 0o777 != 0o600
        || metadata.len() > maximum as u64
    {
        return Err(ClientError::PrivateFile);
    }
    let mut bytes = Vec::new();
    Read::by_ref(&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| ClientError::PrivateFile)?;
    if bytes.len() > maximum {
        return Err(ClientError::PrivateFile);
    }
    Ok(bytes)
}

fn encode<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let bytes = serde_json::to_vec(value).map_err(|_| ClientError::Invalid)?;
    if bytes.len() > RECORD_BYTES {
        Err(ClientError::Invalid)
    } else {
        Ok(bytes)
    }
}
fn sync_directory(path: &Path) -> Result<()> {
    File::open(path)
        .and_then(|file| file.sync_all())
        .map_err(|_| ClientError::Io)
}
fn new_file(path: &Path, bytes: &[u8]) -> Result<Metadata> {
    new_file_owned(path, bytes).map(|(_, metadata)| metadata)
}

#[cfg(feature = "local-fault-tests")]
pub use cec_swap_core::store::retention_measurement;

fn new_file_owned(path: &Path, bytes: &[u8]) -> Result<(File, Metadata)> {
    new_file_owned_inner(path, bytes, false)
}
fn new_file_owned_inner(path: &Path, bytes: &[u8], protected: bool) -> Result<(File, Metadata)> {
    if !protected {
        cec_abci::local_custody::refuse_legacy(path).map_err(|_| ClientError::PrivatePath)?;
    }
    if bytes.len()
        > RECORD_BYTES
            + if protected {
                crate::protected_records::OVERHEAD
            } else {
                0
            }
    {
        return Err(ClientError::Invalid);
    }
    #[cfg(feature = "local-fault-tests")]
    let _measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])
        .map_err(|_| ClientError::Io)?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| ClientError::Io)?;
    file.set_permissions(Permissions::from_mode(0o600))
        .map_err(|_| ClientError::Io)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| ClientError::Io)?;
    sync_directory(path.parent().ok_or(ClientError::PrivatePath)?)?;
    let metadata = file.metadata().map_err(|_| ClientError::Io)?;
    Ok((file, metadata))
}
fn replace_own_file(path: &Path, expected: &Metadata, bytes: &[u8]) -> Result<()> {
    replace_file_inner(path, expected, bytes, false)
}
fn replace_file_inner(
    path: &Path,
    expected: &Metadata,
    bytes: &[u8],
    protected: bool,
) -> Result<()> {
    if !protected {
        cec_abci::local_custody::refuse_legacy(path).map_err(|_| ClientError::PrivatePath)?;
    }
    let mut temporary = path.as_os_str().to_os_string();
    temporary.push(format!(".reply-{}", random_id()?));
    let temporary = PathBuf::from(temporary);
    new_file_owned_inner(&temporary, bytes, protected)?;
    let current = fs::symlink_metadata(path).map_err(|_| ClientError::Io)?;
    if !current.is_file()
        || current.uid() != owner()
        || current.dev() != expected.dev()
        || current.ino() != expected.ino()
        || current.mode() & 0o777 != 0o600
    {
        return Err(ClientError::Context);
    }
    #[cfg(feature = "local-fault-tests")]
    let _measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[&temporary, path])
            .map_err(|_| ClientError::Io)?;
    fs::rename(&temporary, path).map_err(|_| ClientError::Io)?;
    sync_directory(path.parent().ok_or(ClientError::PrivatePath)?)
}

fn unknown(command_id: Option<&str>) -> RuntimeResponse {
    let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
    response.error_code = Some(ResponseCode::QueryCommand);
    response.command_id = command_id.map(str::to_owned);
    response
}

#[cfg(feature = "pndr-local-network-candidate")]
fn validate_confirmation_observation_response(
    plan: &str,
    response: &RuntimeResponse,
) -> Result<()> {
    match response.status {
        ResponseStatus::Unknown | ResponseStatus::Refused | ResponseStatus::Deferred => {
            return Ok(());
        }
        ResponseStatus::Accepted | ResponseStatus::Stopped => return Err(ClientError::Context),
        ResponseStatus::Observed => (),
    }
    let value = response.staking.as_ref().ok_or(ClientError::Context)?;
    if !crate::dpos_owner::confirmation_observation(value, plan, false) {
        return Err(ClientError::Context);
    }
    let mut expected = RuntimeResponse::new(ResponseStatus::Observed);
    expected.staking = Some(value.clone());
    if serde_json::to_vec(response).map_err(|_| ClientError::Context)?
        != serde_json::to_vec(&expected).map_err(|_| ClientError::Context)?
    {
        return Err(ClientError::Context);
    }
    Ok(())
}

/// Command-specific validation of the DATA belonging to a protected route.
/// The enclosing record binds the complete selected account, backend
/// generation and configuration independently of candidate context.
#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
fn bound_original_command_id(
    command: &TypedRuntimeCommand,
    context: crate::wallet_accounts::AccountContext,
) -> Result<&str> {
    use crate::pndr_api::Command;
    let TypedRuntimeCommand::ContactPayment { operation } = command else {
        return Err(ClientError::Invalid);
    };
    match operation {
        Command::Confirm { command_id, quote } | Command::Reserve { command_id, quote } => {
            if quote.network_hex != hex::encode(context.network)
                || quote.config_hex != hex::encode(context.configuration)
                || quote.profile_hex != hex::encode(context.profile)
                || quote.genesis_hex != hex::encode(context.genesis)
            {
                return Err(ClientError::Context);
            }
            Ok(command_id)
        }
        Command::Contribute {
            command_id,
            request,
        } => {
            let target = request.target().map_err(|_| ClientError::Invalid)?;
            if request.review.is_none()
                || target.body.context.genesis != context.genesis
                || target.body.context.proof != context.profile
            {
                return Err(ClientError::Context);
            }
            Ok(command_id)
        }
        _ => Err(ClientError::Invalid),
    }
}

#[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
impl RuntimeClient {
    fn local_original_route_path(&self, id: &str) -> Result<PathBuf> {
        if !identifier(id) {
            return Err(ClientError::Invalid);
        }
        Ok(self.state.join(format!("{id}.route.json")))
    }
    pub(crate) fn managed_original_path(root: &Path, id: &str) -> Result<PathBuf> {
        if !identifier(id) {
            return Err(ClientError::Invalid);
        }
        Ok(root.join(format!("native-original-{id}.route.json")))
    }
    pub(crate) fn original_route_path(&self, id: &str) -> Result<PathBuf> {
        let local = self.local_original_route_path(id)?;
        if self.managed.is_none() {
            return Ok(local);
        }
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        Self::managed_original_path(key.root(), id)
    }
    pub(crate) fn managed_original_uses_state(&self, state: &Path) -> bool {
        self.managed.is_some() && self.state == state
    }
    fn state_path_hash(&self) -> String {
        use std::os::unix::ffi::OsStrExt;
        hash(self.state.as_os_str().as_bytes())
    }
    fn original_route_location(&self, id: &str) -> Result<(PathBuf, bool)> {
        let path = self.original_route_path(id)?;
        match fs::symlink_metadata(&path) {
            Ok(_) => Ok((path, self.managed.is_some())),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                Ok((self.local_original_route_path(id)?, false))
            }
            Err(_) => Err(ClientError::Io),
        }
    }
    fn read_original_route(&self, id: &str) -> Result<OriginalRouteRecord> {
        let (record, account_owned) = self.read_original_route_data(id)?;
        if !self.matches_original_client(&record, account_owned) {
            return Err(ClientError::Context);
        }
        Ok(record)
    }

    fn read_original_route_data(&self, id: &str) -> Result<(OriginalRouteRecord, bool)> {
        if self.protection.is_none() {
            return Err(ClientError::Authorization);
        }
        let (path, account_owned) = self.original_route_location(id)?;
        let record: OriginalRouteRecord =
            serde_json::from_slice(&self.read_record(&path, RECORD_BYTES)?)
                .map_err(|_| ClientError::Invalid)?;
        if record.schema != "cec-wallet-original-route-v1"
            || record.local_request_id != id
            || !crate::pndr_api::hex_id(&record.socket_path_sha256_hex, 64)
            || !crate::pndr_api::hex_id(&record.request_sha256_hex, 64)
            || record.retained_at_unix == Some(0)
            || (account_owned
                && (record.state_path_sha256_hex.as_ref().is_none_or(|hash| !crate::pndr_api::hex_id(hash, 64))
                    || record.request_json.is_none()))
            || record
                .request_json
                .as_ref()
                .is_some_and(|request| hash(request.as_bytes()) != record.request_sha256_hex)
        {
            return Err(ClientError::Context);
        }
        Ok((record, account_owned))
    }

    fn matches_original_client(&self, record: &OriginalRouteRecord, account_owned: bool) -> bool {
        record.socket_path_sha256_hex == self.socket_hash
            && (!account_owned || record.state_path_sha256_hex.as_ref() == Some(&self.state_path_hash()))
    }

    fn load_route_request(&self, route: &OriginalRouteRecord) -> Result<RetainedCommand> {
        let id = &route.local_request_id;
        let retained = match fs::symlink_metadata(self.request_path(id)?) {
            Ok(_) => self.load(id)?,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                let raw = route
                    .request_json
                    .as_ref()
                    .ok_or(ClientError::UnknownQueryOriginal)?;
                let request = runtime_ipc::decode_request(raw.as_bytes())
                    .map_err(|_| ClientError::Invalid)?;
                if encode(&request)?.as_slice() != raw.as_bytes() {
                    return Err(ClientError::Context);
                }
                RetainedCommand {
                    record: RequestRecord {
                        schema: REQUEST_SCHEMA.into(),
                        local_request_id: id.clone(),
                        socket_path_sha256_hex: self.socket_hash.clone(),
                        request_sha256_hex: route.request_sha256_hex.clone(),
                        request,
                    },
                }
            }
            Err(_) => return Err(ClientError::Io),
        };
        route.verify_request(&retained)?;
        self.check_live()?;
        Ok(retained)
    }
    pub(crate) fn has_original_route(&self, id: &str) -> Result<bool> {
        self.check_live()?;
        let (path, _) = self.original_route_location(id)?;
        match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(ClientError::Io),
        }
    }

    fn has_original_delivery_lock(&self, id: &str) -> Result<bool> {
        if !identifier(id) {
            return Err(ClientError::Invalid);
        }
        match fs::symlink_metadata(self.state.join(format!("{id}.delivery.lock"))) {
            Ok(metadata)
                if metadata.is_file()
                    && metadata.uid() == owner()
                    && metadata.mode() & 0o777 == 0o600
                    && metadata.len() == 0 =>
            {
                Ok(true)
            }
            Ok(_) => Err(ClientError::PrivateFile),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(ClientError::Io),
        }
    }

    fn has_original_delivery_records(&self, id: &str) -> Result<bool> {
        self.managed_identity()?;
        private_directory(&self.state)?;
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        private_directory(key.root())?;
        for path in [self.request_path(id)?, self.receipt_path(id)?] {
            match fs::symlink_metadata(path) {
                Ok(_) => return Ok(true),
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                Err(_) => return Err(ClientError::Io),
            }
        }
        self.has_original_delivery_lock(id)
    }

    /// Native handoff admission checks this specific ID in the owning stores.
    /// A request, receipt, or lock without a valid route stays unavailable.
    pub(crate) fn check_original_route_exists(&self, id: &str) -> Result<bool> {
        if self.has_original_route(id)? {
            return Ok(true);
        }
        if self.has_original_delivery_records(id)? {
            return Err(ClientError::Context);
        }
        self.check_live()?;
        Ok(false)
    }
    /// Contact payment DATA retention. Publish its immutable owning
    /// route first, so interruption can resume only these exact bytes. Existing
    /// historical originals with no full-context adjunct are never backfilled.
    pub(crate) fn retain_bound(
        self: &Arc<Self>,
        binding: &crate::wallet_accounts::AccountBinding,
        account: [u8; 32],
        command: TypedRuntimeCommand,
    ) -> Result<OriginalCommandRoute> {
        self.check_live()?;
        let command_id = bound_original_command_id(&command, binding.context)?;
        if self.protection.is_none()
            || account == [0; 32]
            || binding.backend.version == 0
            || binding.backend.genesis != binding.context.genesis
            || binding.backend.configuration != binding.context.configuration
            || binding.backend.profile != binding.context.profile
        {
            return Err(ClientError::Context);
        }
        let request = RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command: command.clone(),
        };
        let bytes = encode(&request)?;
        runtime_ipc::decode_request(&bytes).map_err(|_| ClientError::Invalid)?;
        let mut candidate = OriginalRouteRecord {
            schema: "cec-wallet-original-route-v1".into(),
            account,
            backend: binding.backend.clone(),
            network: binding.context.network,
            configuration: binding.context.configuration,
            profile: binding.context.profile,
            genesis: binding.context.genesis,
            socket_path_sha256_hex: self.socket_hash.clone(),
            local_request_id: command_id.into(),
            request_sha256_hex: hash(&bytes),
            state_path_sha256_hex: self.managed.as_ref().map(|_| self.state_path_hash()),
            request_json: Some(String::from_utf8(bytes).map_err(|_| ClientError::Invalid)?),
            retained_at_unix: None,
        };
        let expected_request = candidate.request_sha256_hex.clone();
        let read_existing = || {
            let existing = self.read_original_route(command_id)?;
            existing.verify_owner(binding, account)?;
            if existing.request_sha256_hex != expected_request {
                return Err(ClientError::Context);
            }
            Ok(existing)
        };
        let path = self.original_route_path(command_id)?;
        let existing = if self.has_original_route(command_id)? {
            Some(read_existing()?)
        } else {
            match fs::symlink_metadata(self.request_path(command_id)?) {
                Ok(_) => return Err(ClientError::Context),
                Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
                Err(_) => return Err(ClientError::Io),
            }
        };
        candidate.retained_at_unix = match &existing {
            Some(route) => route.retained_at_unix,
            None => std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .ok()
                .map(|time| time.as_secs())
                .filter(|&seconds| seconds != 0),
        };
        let record = if let Some(route) =
            existing.filter(|route| self.managed.is_none() || route.state_path_sha256_hex.is_some())
        {
            route
        } else {
            // Existing local full-context adjuncts can only claim the shared
            // assignment with their identical request and original account.
            match self.new_record(&path, &encode(&candidate)?) {
                Ok(_) => candidate,
                Err(error) => read_existing().or(Err(error))?,
            }
        };
        #[cfg(test)]
        if INTERRUPT_ORIGINAL_ROUTE.with(|fault| fault.replace(false)) {
            return Err(ClientError::Io);
        }
        let retained = self.retain(command)?;
        record.verify_request(&retained)?;
        self.check_live()?;
        Ok(OriginalCommandRoute {
            client: self.clone(),
            record,
            observation: None,
        })
    }
    fn verify_managed_original_assignment(&self, retained: &RetainedCommand) -> Result<bool> {
        if self.managed.is_none() {
            return Ok(false);
        }
        let id = retained.local_request_id();
        match fs::symlink_metadata(self.original_route_path(id)?) {
            Ok(_) => {
                self.read_original_route(id)?.verify_request(retained)?;
                Ok(true)
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(ClientError::Io),
        }
    }
    fn fee_recovery_context(
        &self,
        retained: &RetainedCommand,
    ) -> Result<crate::native_session_operation_review::RecoveredFeeContext> {
        let route = self.read_original_route(retained.local_request_id())?;
        route.verify_request(retained)?;
        let context = route.context();
        Ok(
            crate::native_session_operation_review::RecoveredFeeContext {
                network: hex::encode(context.network),
                configuration: hex::encode(context.configuration),
                profile: hex::encode(context.profile),
                genesis: hex::encode(context.genesis),
            },
        )
    }
    /// Check the interruption boundary of a protected batch association.
    /// A missing original is conservative uncertainty. A present route must
    /// agree with the hash already fixed by the protected organizational CAS.
    pub(crate) fn batch_original_incomplete(&self, id: &str, expected: crate::Id) -> Result<bool> {
        self.check_live()?;
        let exists = |path: PathBuf| match fs::symlink_metadata(path) {
            Ok(_) => Ok(true),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
            Err(_) => Err(ClientError::Io),
        };
        let route = self.has_original_route(id)?;
        let request = exists(self.request_path(id)?)?;
        if request && !route {
            return Err(ClientError::Context);
        }
        if route
            && !request
            && self.read_original_route(id)?.request_sha256_hex != hex::encode(expected)
        {
            return Err(ClientError::Context);
        }
        self.check_live()?;
        Ok(!request)
    }

    /// Cold opening only loads an existing authenticated full-context adjunct;
    /// legacy originals lacking one remain guarded instead of being backfilled.
    pub(crate) fn load_original_route(
        self: &Arc<Self>,
        binding: &crate::wallet_accounts::AccountBinding,
        account: [u8; 32],
        id: &str,
    ) -> Result<OriginalCommandRoute> {
        self.load_original_route_with_request(binding, account, id)
            .map(|(route, _)| route)
    }

    fn load_original_route_with_request(
        self: &Arc<Self>,
        binding: &crate::wallet_accounts::AccountBinding,
        account: [u8; 32],
        id: &str,
    ) -> Result<(OriginalCommandRoute, RetainedCommand)> {
        self.check_live()?;
        let record = self.read_original_route(id)?;
        record.verify_owner(binding, account)?;
        self.checked_route_and_request(record)
    }

    /// A roster may include an older, authenticated route bound to a different
    /// client endpoint. Keep its detail unavailable without discarding other
    /// originals, while continuing to refuse malformed or unauthenticated data.
    pub(crate) fn load_activity_original_route(
        self: &Arc<Self>,
        binding: &crate::wallet_accounts::AccountBinding,
        account: [u8; 32],
        id: &str,
    ) -> Result<Option<(OriginalCommandRoute, RetainedCommand)>> {
        if !self.has_original_route(id)? {
            return Ok(None);
        }
        let (record, account_owned) = self.read_original_route_data(id)?;
        record.verify_owner(binding, account)?;
        if !self.matches_original_client(&record, account_owned) {
            return Ok(None);
        }
        self.checked_route_and_request(record).map(Some)
    }

    fn checked_route_and_request(
        self: &Arc<Self>,
        record: OriginalRouteRecord,
    ) -> Result<(OriginalCommandRoute, RetainedCommand)> {
        let retained = self.load_route_request(&record)?;
        let route = OriginalCommandRoute {
            client: self.clone(),
            record,
            observation: None,
        };
        let retained = route.publish_observation(self, retained)?;
        Ok((route, retained))
    }

    /// One bounded directory sample supplies candidate IDs for local originals
    /// that did not reach owner admission. Neither filenames nor a truncated
    /// sample establish an original or complete local history.
    pub(crate) fn activity_local_original_ids(&self) -> Result<(Vec<String>, bool)> {
        self.managed_identity()?;
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        const MAX_ENTRIES: usize = 256;
        let mut ids = std::collections::BTreeSet::new();
        let mut complete = true;
        for (root, prefix) in [(key.root(), "native-original-"), (self.state.as_path(), "")] {
            for (index, entry) in fs::read_dir(root).map_err(|_| ClientError::Io)?.enumerate() {
                if index == MAX_ENTRIES {
                    complete = false;
                    break;
                }
                let entry = entry.map_err(|_| ClientError::Io)?;
                let name = entry.file_name();
                let id = name
                    .to_str()
                    .and_then(|name| name.strip_prefix(prefix))
                    .and_then(|name| name.strip_suffix(".route.json"));
                if let Some(id) = id.filter(|id| crate::pndr_api::hex_id(id, 32)) {
                    ids.insert(id.to_owned());
                }
            }
        }
        self.check_live()?;
        Ok((ids.into_iter().collect(), complete))
    }
}

impl RuntimeClient {
    fn load_original_data(&self, id: &str) -> Result<RetainedCommand> {
        #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
        if self.protection.is_some() && self.has_original_route(id)? {
            let route = self.read_original_route(id)?;
            return self.load_route_request(&route);
        }
        self.load(id)
    }
    /// Mandatory native session authority; only the coordinator can supply it.
    pub(crate) fn open_protected_managed(
        socket: &Path,
        state: &Path,
        protection: crate::protected_records::SelectedRecordKey,
        authority: Arc<InteractiveAuthority>,
        session: Session,
    ) -> Result<Self> {
        authority
            .check_session(&session)
            .map_err(|_| ClientError::Authorization)?;
        let mut identity = [0; 32];
        OsRng
            .try_fill_bytes(&mut identity)
            .map_err(|_| ClientError::Entropy)?;
        Self::open_inner(
            socket,
            state,
            None,
            Some(protection),
            Some(ManagedSession {
                authority,
                session,
                identity,
            }),
        )
    }

    /// Process-local client binding; never persisted or accepted as authority.
    pub(crate) fn managed_identity(&self) -> Result<[u8; 32]> {
        self.check_live()?;
        self.managed
            .as_ref()
            .map(|m| m.identity)
            .ok_or(ClientError::Authorization)
    }

    pub(crate) fn check_managed_session(
        &self,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
    ) -> Result<()> {
        self.check_live()?;
        let managed = self.managed.as_ref().ok_or(ClientError::Authorization)?;
        if !Arc::ptr_eq(&managed.authority, authority) {
            return Err(ClientError::Authorization);
        }
        managed
            .authority
            .check_session(session)
            .map_err(|_| ClientError::Authorization)
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(crate) fn check_managed_account(
        &self,
        authority: &Arc<InteractiveAuthority>,
        session: &Session,
        key: &crate::protected_records::SelectedRecordKey,
    ) -> Result<()> {
        self.check_managed_session(authority, session)?;
        if !self
            .protection
            .as_ref()
            .is_some_and(|selected| selected.same_account_scope(key))
        {
            return Err(ClientError::Context);
        }
        Ok(())
    }

    pub(crate) fn check_live(&self) -> Result<()> {
        if let Some(managed) = &self.managed {
            managed.check()?;
        }
        Ok(())
    }

    fn check_delivery_authorization(
        &self,
        command: &TypedRuntimeCommand,
        authorization: Option<&WireAuthorization>,
    ) -> Result<()> {
        let Some(managed) = &self.managed else {
            return Ok(());
        };
        if crate::interactive_authority::classify(command) == ActionClass::Cleanup {
            return Ok(());
        }
        managed.check()?;
        managed
            .authority
            .check_chain(command)
            .map_err(|_| ClientError::Authorization)?;
        match crate::interactive_authority::classify(command) {
            ActionClass::Read => Ok(()),
            ActionClass::Ordinary | ActionClass::Sensitive => {
                let wire = authorization.ok_or(ClientError::Authorization)?;
                managed
                    .authority
                    .check_runtime_grant(wire, command)
                    .map_err(|_| ClientError::Authorization)
            }
            ActionClass::Cleanup => Ok(()),
            ActionClass::Denied => Err(ClientError::Authorization),
        }
    }

    fn call_runtime(&self, command: TypedRuntimeCommand) -> Result<RuntimeResponse> {
        self.managed_call(command, None)
    }

    /// Native selected output adapters use this after binding their owned sink.
    /// Mutations never mint approval here; the caller supplies the exact grant.
    pub(crate) fn managed_call(
        &self,
        command: TypedRuntimeCommand,
        authorization: Option<&WireAuthorization>,
    ) -> Result<RuntimeResponse> {
        self.managed_call_guarded(command, authorization, || Ok(()))
    }

    fn managed_call_guarded(
        &self,
        command: TypedRuntimeCommand,
        authorization: Option<&WireAuthorization>,
        mut guard: impl FnMut() -> runtime_ipc::Result<()>,
    ) -> Result<RuntimeResponse> {
        let Some(managed) = &self.managed else {
            return runtime_ipc::call_guarded(&self.socket, command, guard)
                .map_err(|_| ClientError::UnknownQueryOriginal);
        };
        let financial = is_pndr_financial_dispatch(&command);
        if financial {
            self.financial_dispatch_attempts
                .fetch_add(1, Ordering::Relaxed);
        }
        let cleanup = crate::interactive_authority::classify(&command) == ActionClass::Cleanup;
        if cleanup {
            return runtime_ipc::call(&self.socket, command)
                .map_err(|_| ClientError::UnknownQueryOriginal);
        }
        self.check_delivery_authorization(&command, authorization)?;
        let read_wire;
        let wire = match authorization {
            Some(wire) => wire,
            None => {
                read_wire = managed
                    .authority
                    .session_wire(&managed.session)
                    .map_err(|_| ClientError::Authorization)?;
                &read_wire
            }
        };
        let chain_command = command.clone();
        let response = runtime_ipc::call_managed_guarded(
            &self.socket,
            command,
            wire,
            || {
                guard()?;
                managed
                    .authority
                    .check_chain(&chain_command)
                    .map_err(|_| runtime_ipc::IpcError::Permissions)?;
                managed
                    .check()
                    .map_err(|_| runtime_ipc::IpcError::Permissions)
            },
            || {
                if financial {
                    self.financial_dispatch_writes
                        .fetch_add(1, Ordering::Relaxed);
                }
            },
        )
        .map_err(|_| ClientError::UnknownQueryOriginal)?;
        managed
            .authority
            .publish_session(&managed.session, || response)
            .map_err(|_| ClientError::Authorization)
    }

    /// Process-local diagnostics for this managed client's PNDR payment
    /// commands, including explicit recovery aliases. Returns calls reaching
    /// IPC dispatch and complete request frames written to the socket.
    /// Take comparisons outside in-flight calls. A write alone proves neither
    /// actor acceptance nor a monetary effect. Local approval and durable
    /// attempt gates precede this dispatch boundary.
    pub fn financial_dispatch_counts(&self) -> (u64, u64) {
        (
            self.financial_dispatch_attempts.load(Ordering::Relaxed),
            self.financial_dispatch_writes.load(Ordering::Relaxed),
        )
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn collect_control_authorized(
        &self,
        request: crate::pndr_control::ControlRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
        authorization: &WireAuthorization,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.managed_identity()?;
        let mut cancel = ControlCancellation {
            socket: &self.socket,
            token,
            armed: true,
            managed: Some(self),
        };
        let mut start = true;
        let result = collect_control_inner(request, preview_digest, token, |command, deadline| {
            let wire = if start {
                start = false;
                Some(authorization)
            } else {
                None
            };
            self.managed_call_guarded(command, wire, || {
                (Instant::now() < deadline)
                    .then_some(())
                    .ok_or(runtime_ipc::IpcError::Io)
            })
        });
        self.check_live()?;
        if result.is_ok() {
            cancel.armed = false;
        }
        result
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn collect_snapshot_authorized(
        &self,
        request: crate::pndr_snapshot::SnapshotRequest,
        preview_digest: [u8; 32],
        token: [u8; 32],
        authorization: &WireAuthorization,
    ) -> Result<zeroize::Zeroizing<Vec<u8>>> {
        self.managed_identity()?;
        let mut cancel = SnapshotCancellation {
            socket: &self.socket,
            token,
            armed: true,
            managed: Some(self),
        };
        let mut start = true;
        let result = collect_snapshot_inner(request, preview_digest, token, |command| {
            let wire = if start {
                start = false;
                Some(authorization)
            } else {
                None
            };
            self.managed_call(command, wire)
        });
        self.check_live()?;
        if result.is_ok() {
            cancel.armed = false;
        }
        result
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn write_native_control(&self, path: &Path, attachment: &[u8]) -> Result<()> {
        self.managed_identity()?;
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        self.check_live()?;
        PrivateControlOutput::write_protected(path, attachment, key)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn write_native_disclosure(&self, path: &Path, record: &[u8]) -> Result<()> {
        self.managed_identity()?;
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        self.check_live()?;
        PrivateBinaryOutput::write_protected(path, record, key)
    }

    /// Reserve the final operator result with this same revocable projection.
    pub fn reserve_output(&self, path: &Path, result: &OperatorResult) -> Result<PrivateOutput> {
        self.check_live()?;
        let mut output = match &self.protection {
            Some(key) => PrivateOutput::reserve_protected(path, result, key.clone())?,
            None => PrivateOutput::reserve(path, result)?,
        };
        output.managed = self.managed.clone();
        self.check_live()?;
        Ok(output)
    }

    /// The daemon is admitted separately. This opens only client-private data.
    pub fn open(socket: &Path, state: &Path) -> Result<Self> {
        Self::open_inner(socket, state, None, None, None)
    }

    /// Scoped custody supplied only after selected-account authentication.
    pub(crate) fn open_protected(
        socket: &Path,
        state: &Path,
        protection: crate::protected_records::SelectedRecordKey,
    ) -> Result<Self> {
        Self::open_inner(socket, state, None, Some(protection), None)
    }
    fn read_record(&self, path: &Path, maximum: usize) -> Result<Vec<u8>> {
        self.check_live()?;
        let bytes = match &self.protection {
            Some(p) => p
                .open(
                    path,
                    crate::protected_records::RecordPurpose::RuntimeRecord,
                    &read_file_inner(path, maximum + crate::protected_records::OVERHEAD, true)?,
                    maximum,
                )
                .map(|v| v.to_vec())
                .map_err(|_| ClientError::Context),
            None => read_private_file(path, maximum),
        }?;
        self.check_live()?;
        Ok(bytes)
    }
    fn new_record(&self, path: &Path, bytes: &[u8]) -> Result<Metadata> {
        self.check_live()?;
        match &self.protection {
            Some(p) => {
                let sealed = p
                    .seal(
                        path,
                        crate::protected_records::RecordPurpose::RuntimeRecord,
                        bytes,
                        RECORD_BYTES,
                    )
                    .map_err(|_| ClientError::Context)?;
                self.check_live()?;
                new_file_owned_inner(path, &sealed, true).map(|(_, m)| m)
            }
            None => new_file(path, bytes),
        }
    }
    fn replace_record(&self, path: &Path, original: &Metadata, bytes: &[u8]) -> Result<()> {
        self.check_live()?;
        match &self.protection {
            Some(p) => {
                let sealed = p
                    .seal(
                        path,
                        crate::protected_records::RecordPurpose::RuntimeRecord,
                        bytes,
                        RECORD_BYTES,
                    )
                    .map_err(|_| ClientError::Context)?;
                self.check_live()?;
                replace_file_inner(path, original, &sealed, true)
            }
            None => replace_own_file(path, original, bytes),
        }
    }
    /// Retain ordinary client DATA under the original role's public allowance.
    /// This constructor grants no native or financial execution authority and
    /// can only spend Routine capacity, including the complete receipt sequence.
    pub fn open_public(
        socket: &Path,
        state: &Path,
        budget: cec_swap_core::public_store::SharedRoleBudget,
    ) -> Result<Self> {
        Self::open_inner(socket, state, Some(budget), None, None)
    }

    fn open_inner(
        socket: &Path,
        state: &Path,
        public_budget: Option<cec_swap_core::public_store::SharedRoleBudget>,
        protection: Option<crate::protected_records::SelectedRecordKey>,
        managed: Option<ManagedSession>,
    ) -> Result<Self> {
        if let Some(gate) = &managed {
            gate.check()?;
        }
        let encoded = Self::encoded_context_inner(socket, state, protection.is_some())?;
        use std::os::unix::ffi::OsStrExt;
        let socket_hash = hash(socket.as_os_str().as_bytes());
        let context_path = state.join("context.json");
        if let Some(budget) = &public_budget {
            Self::reserve_metadata(budget, &context_path, encoded.len() as u64, 1)?;
        }
        if !context_path.exists() {
            if protection.is_some()
                && fs::read_dir(state)
                    .map_err(|_| ClientError::Io)?
                    .next()
                    .is_some()
            {
                return Err(ClientError::Context);
            }
            let bytes = protection
                .as_ref()
                .map(|p| {
                    p.seal(
                        &context_path,
                        crate::protected_records::RecordPurpose::RuntimeRecord,
                        &encoded,
                        4096,
                    )
                })
                .transpose()
                .map_err(|_| ClientError::Context)?;
            new_file_owned_inner(
                &context_path,
                bytes.as_deref().unwrap_or(&encoded),
                protection.is_some(),
            )?;
        }
        let actual: ContextRecord = serde_json::from_slice(&match &protection {
            Some(p) => p
                .open(
                    &context_path,
                    crate::protected_records::RecordPurpose::RuntimeRecord,
                    &read_file_inner(
                        &context_path,
                        4096 + crate::protected_records::OVERHEAD,
                        true,
                    )?,
                    4096,
                )
                .map_err(|_| ClientError::Context)?
                .to_vec(),
            None => read_private_file(&context_path, 4096)?,
        })
        .map_err(|_| ClientError::Context)?;
        if actual.schema != CONTEXT_SCHEMA
            || actual.socket_path_sha256_hex != socket_hash
            || actual.owner_uid != owner()
        {
            return Err(ClientError::Context);
        }
        if let Some(gate) = &managed {
            gate.check()?;
        }
        Ok(Self {
            socket: socket.into(),
            state: state.into(),
            socket_hash,
            public_budget,
            protection,
            managed,
            financial_dispatch_attempts: AtomicU64::new(0),
            financial_dispatch_writes: AtomicU64::new(0),
        })
    }

    /// Exact maintained context bytes after path validation, with zero writes.
    /// A verifier-owned recovery wrapper may precharge and publish these bytes
    /// after authenticating its separate portable-recovery capability. These
    /// bytes alone grant no recovery or reserve authority.
    pub fn encoded_query_context(socket: &Path, state: &Path) -> Result<Vec<u8>> {
        Self::encoded_context_inner(socket, state, false)
    }
    fn encoded_context_inner(socket: &Path, state: &Path, protected: bool) -> Result<Vec<u8>> {
        if !protected {
            for path in [socket, state] {
                cec_abci::local_custody::refuse_legacy(path)
                    .map_err(|_| ClientError::PrivatePath)?;
            }
        }
        private_directory(state)?;
        let parent = socket.parent().ok_or(ClientError::PrivatePath)?;
        private_directory(parent)?;
        let leaf = socket.file_name().ok_or(ClientError::PrivatePath)?;
        if !socket.is_absolute() || parent.join(leaf).as_os_str() != socket.as_os_str() {
            return Err(ClientError::PrivatePath);
        }
        use std::os::unix::ffi::OsStrExt;
        let socket_hash = hash(socket.as_os_str().as_bytes());
        let context = ContextRecord {
            schema: CONTEXT_SCHEMA.into(),
            socket_path_sha256_hex: socket_hash.clone(),
            owner_uid: owner(),
        };
        encode(&context)
    }

    fn reserve_metadata(
        budget: &cec_swap_core::public_store::SharedRoleBudget,
        path: &Path,
        bytes: u64,
        files: u64,
    ) -> Result<()> {
        budget
            .reserve_external_metadata(
                path,
                bytes,
                files,
                cec_swap_core::public_store::WriteClass::Routine,
            )
            .map_err(|error| match error {
                cec_swap_core::Error::Limit => ClientError::PublicLimit,
                _ => ClientError::PublicBudget,
            })
    }

    fn reserve_public_metadata(&self, path: &Path, bytes: u64, files: u64) -> Result<()> {
        if let Some(budget) = &self.public_budget {
            if path.parent() != Some(self.state.as_path()) {
                return Err(ClientError::PublicBudget);
            }
            let overhead = if self.protection.is_some() {
                files.saturating_mul(crate::protected_records::OVERHEAD as u64)
            } else {
                0
            };
            Self::reserve_metadata(
                budget,
                path,
                bytes
                    .checked_add(overhead)
                    .ok_or(ClientError::PublicLimit)?,
                files,
            )?;
        }
        Ok(())
    }

    fn request_path(&self, id: &str) -> Result<PathBuf> {
        if !identifier(id) {
            return Err(ClientError::Invalid);
        }
        Ok(self.state.join(format!("{id}.request.json")))
    }
    fn receipt_path(&self, id: &str) -> Result<PathBuf> {
        if !identifier(id) {
            return Err(ClientError::Invalid);
        }
        Ok(self.state.join(format!("{id}.receipt.json")))
    }
    pub fn request_file(&self, retained: &RetainedCommand) -> Result<PathBuf> {
        self.check_live()?;
        self.request_path(retained.local_request_id())
    }
    pub fn receipt_file(&self, retained: &RetainedCommand) -> Result<PathBuf> {
        self.check_live()?;
        self.receipt_path(retained.local_request_id())
    }

    pub fn retain(&self, command: TypedRuntimeCommand) -> Result<RetainedCommand> {
        self.retain_with_id(command, None)
    }

    /// Retain an exact contact acceptance with a stable reconnect identity.
    /// Earlier callers using `retain` keep their original local ID grammar.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub fn retain_recipient_acceptance(
        &self,
        operation: crate::pndr_api::Command,
    ) -> Result<RetainedCommand> {
        self.managed_identity()?;
        let local_id = recipient_acceptance_local_id(&operation)?;
        self.retain_with_id(TypedRuntimeCommand::ContactPayment { operation }, Some(local_id))
    }

    fn retain_with_id(
        &self,
        command: TypedRuntimeCommand,
        explicit_id: Option<String>,
    ) -> Result<RetainedCommand> {
        self.check_live()?;
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            &command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::PreviewContribution { .. }
                    | crate::pndr_api::Command::LookupContactAcceptance { .. }
                    | crate::pndr_api::Command::RepeatRecipient { .. }
                    | crate::pndr_api::Command::PreviewBudgetedContribution { .. }
                    | crate::pndr_api::Command::FeeFacts { .. }
                    | crate::pndr_api::Command::ObserveOriginal { .. }
                    | crate::pndr_api::Command::Protection { .. }
                    | crate::pndr_api::Command::FixedRequestHistory { .. }
                    | crate::pndr_api::Command::PassiveActivity { .. },
            } | TypedRuntimeCommand::OrdinaryBalances
                | TypedRuntimeCommand::Swap { operation: crate::swap_owner::Command::Timeline { .. }
                    | crate::swap_owner::Command::Roster
                    | crate::swap_owner::Command::NativeOriginal { .. }
                    | crate::swap_owner::Command::ReviewNativeAction { .. } }
                | TypedRuntimeCommand::Assets { .. }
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
        ) {
            // Private direct reads must never enter retained financial replies.
            return Err(ClientError::Invalid);
        }
        private_directory(&self.state)?;
        let request = RuntimeRequest {
            schema: runtime_ipc::SCHEMA.into(),
            command,
        };
        let request_raw = encode(&request)?;
        runtime_ipc::decode_request(&request_raw).map_err(|_| ClientError::Invalid)?;
        // Financial approvals/request creations use the stable actor ID as their
        // opaque retained-file ID. Repeated taps and reopening therefore find
        // exactly the same request before any delivery attempt. This file is
        // reconnect data; the actor's encrypted journal remains authoritative.
        #[cfg(feature = "pndr-send-candidate")]
        let stable_id = explicit_id.or_else(|| match &request.command {
            TypedRuntimeCommand::ContactPayment {
                operation:
                    operation @ (crate::pndr_api::Command::Confirm { .. }
                    | crate::pndr_api::Command::Supply { .. }
                    | crate::pndr_api::Command::Contribute { .. }
                    | crate::pndr_api::Command::Reserve { .. }
                    | crate::pndr_api::Command::CreateRequest { .. }
                    | crate::pndr_api::Command::CreateFixedRequest { .. }),
            } => operation.command_id(),
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Offer { operation },
            } => operation.retained_mutation_id(),
            TypedRuntimeCommand::Swap {
                operation:
                    crate::swap_owner::Command::Fund { command_id, .. }
                    | crate::swap_owner::Command::Claim { command_id, .. }
                    | crate::swap_owner::Command::ProtectiveClaim { command_id, .. }
                    | crate::swap_owner::Command::Refund { command_id, .. },
            } => Some(command_id.as_str()),
            _ => None,
        }.map(str::to_owned));
        #[cfg(not(feature = "pndr-send-candidate"))]
        let stable_id = explicit_id;
        let local_request_id = stable_id.clone().map(Ok).unwrap_or_else(random_id)?;
        if stable_id.is_some() {
            match fs::symlink_metadata(self.request_path(&local_request_id)?) {
                Ok(_) => {
                    let retained = self.load(&local_request_id)?;
                    return if retained.request_sha256_hex() == hash(&request_raw) {
                        Ok(retained)
                    } else {
                        Err(ClientError::Context)
                    };
                }
                Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
                Err(_) => return Err(ClientError::Io),
            }
        }
        let record = RequestRecord {
            schema: REQUEST_SCHEMA.into(),
            local_request_id,
            socket_path_sha256_hex: self.socket_hash.clone(),
            request_sha256_hex: hash(&request_raw),
            request,
        };
        let path = self.request_path(&record.local_request_id)?;
        let bytes = encode(&record)?;
        self.reserve_public_metadata(&path, bytes.len() as u64, 1)?;
        if let Err(error) = self.new_record(&path, &bytes) {
            // An identical simultaneous tap can win create_new. Never replace
            // its bytes; compare the retained exact request instead.
            if stable_id.is_some() {
                if let Ok(retained) = self.load(&record.local_request_id) {
                    if retained.request_sha256_hex() == record.request_sha256_hex {
                        return Ok(retained);
                    }
                }
            }
            return Err(error);
        }
        self.check_live()?;
        Ok(RetainedCommand { record })
    }

    pub fn retain_private_request(&self, path: &Path) -> Result<RetainedCommand> {
        let request = runtime_ipc::decode_request(&self.read_record(path, runtime_ipc::MAX_FRAME)?)
            .map_err(|_| ClientError::Invalid)?;
        self.retain(request.command)
    }

    /// Decode once and reject effects before retaining anything for a display.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn retain_swap_review_request(&self, path: &Path) -> Result<RetainedCommand> {
        let request = runtime_ipc::decode_request(&self.read_record(path, runtime_ipc::MAX_FRAME)?)
            .map_err(|_| ClientError::Invalid)?;
        if !crate::swap_presentation::supports(&request.command) {
            return Err(ClientError::Invalid);
        }
        self.retain(request.command)
    }

    pub fn load(&self, local_request_id: &str) -> Result<RetainedCommand> {
        self.check_live()?;
        private_directory(&self.state)?;
        let raw = self.read_record(&self.request_path(local_request_id)?, RECORD_BYTES)?;
        let record: RequestRecord =
            serde_json::from_slice(&raw).map_err(|_| ClientError::Invalid)?;
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            &record.request.command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::PreviewContribution { .. }
                    | crate::pndr_api::Command::RepeatRecipient { .. }
                    | crate::pndr_api::Command::PreviewBudgetedContribution { .. }
                    | crate::pndr_api::Command::FeeFacts { .. }
                    | crate::pndr_api::Command::ObserveOriginal { .. }
                    | crate::pndr_api::Command::Protection { .. }
                    | crate::pndr_api::Command::FixedRequestHistory { .. }
                    | crate::pndr_api::Command::PassiveActivity { .. },
            } | TypedRuntimeCommand::OrdinaryBalances
                | TypedRuntimeCommand::Swap { operation: crate::swap_owner::Command::Timeline { .. }
                    | crate::swap_owner::Command::Roster
                    | crate::swap_owner::Command::NativeOriginal { .. }
                    | crate::swap_owner::Command::ReviewNativeAction { .. } }
                | TypedRuntimeCommand::Assets { .. }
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
        ) {
            return Err(ClientError::Invalid);
        }
        let bytes = encode(&record.request)?;
        if record.schema != REQUEST_SCHEMA
            || record.local_request_id != local_request_id
            || record.socket_path_sha256_hex != self.socket_hash
            || record.request_sha256_hex != hash(&bytes)
            || runtime_ipc::decode_request(&bytes).is_err()
        {
            return Err(ClientError::Context);
        }
        self.check_live()?;
        Ok(RetainedCommand { record })
    }

    pub fn load_retained_file(&self, path: &Path) -> Result<RetainedCommand> {
        let record: RequestRecord = serde_json::from_slice(&self.read_record(path, RECORD_BYTES)?)
            .map_err(|_| ClientError::Invalid)?;
        if self.request_path(&record.local_request_id)?.as_os_str() != path.as_os_str() {
            return Err(ClientError::Context);
        }
        self.load(&record.local_request_id)
    }

    /// One delivery attempt per retained local action; no automatic retransmit.
    pub fn deliver_once(&self, retained: &RetainedCommand) -> Result<RuntimeResponse> {
        self.deliver_once_inner(retained, None, || Ok(()))
    }

    /// An explicit exact approval is ephemeral and never changes retained bytes.
    pub fn deliver_once_authorized(
        &self,
        retained: &RetainedCommand,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        self.deliver_once_inner(retained, Some(authorization), || Ok(()))
    }

    /// A recovered payment also checks the initiating native workspace at
    /// the existing protected write fence. Retirement keeps any durable
    /// original/attempt so a later opening can only reconcile it.
    #[cfg(all(
        feature = "pndr-local-network-candidate",
        feature = "wallet-accounts-candidate",
        target_os = "linux"
    ))]
    pub fn deliver_recovered_contact_authorized(
        &self,
        retained: &RetainedCommand,
        authorization: &WireAuthorization,
        still_current: impl Fn() -> bool,
    ) -> Result<RuntimeResponse> {
        self.managed_identity()?;
        if !matches!(
            retained.command(),
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm { .. }
            }
        ) {
            return Err(ClientError::Invalid);
        }
        self.deliver_once_inner(retained, Some(authorization), || {
            if still_current() {
                Ok(())
            } else {
                Err(runtime_ipc::IpcError::Permissions)
            }
        })
    }

    fn deliver_once_inner(
        &self,
        retained: &RetainedCommand,
        authorization: Option<&WireAuthorization>,
        guard: impl FnMut() -> runtime_ipc::Result<()>,
    ) -> Result<RuntimeResponse> {
        self.check_delivery_authorization(retained.command(), authorization)?;
        let current = self.load(retained.local_request_id())?;
        if current.record.request_sha256_hex != retained.record.request_sha256_hex {
            return Err(ClientError::Context);
        }
        #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
        let require_owner_hash = self.verify_managed_original_assignment(&current)?;
        #[cfg(all(
            feature = "pndr-send-candidate",
            not(all(target_os = "linux", feature = "wallet-accounts-candidate"))
        ))]
        let require_owner_hash = false;
        #[cfg(feature = "pndr-send-candidate")]
        let contact_original = match retained.command() {
            TypedRuntimeCommand::ContactPayment {
                operation:
                    operation @ (crate::pndr_api::Command::Confirm { .. }
                    | crate::pndr_api::Command::Reserve { .. }
                    | crate::pndr_api::Command::Contribute { .. }),
            } => Some(operation),
            _ => None,
        };
        let lock_path = self
            .state
            .join(format!("{}.delivery.lock", retained.local_request_id()));
        if self.protection.is_some() && fs::symlink_metadata(&lock_path).is_ok() {
            return Err(ClientError::AlreadyAttempted);
        }
        self.reserve_public_metadata(&lock_path, 0, 1)?;
        #[cfg(feature = "local-fault-tests")]
        let measurement =
            cec_swap_core::store::retention_measurement::PathMutation::begin(&[&lock_path])
                .map_err(|_| ClientError::Io)?;
        let lock = OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NONBLOCK | libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(lock_path)
            .map_err(|_| ClientError::PrivateFile)?;
        #[cfg(feature = "local-fault-tests")]
        drop(measurement);
        let metadata = lock.metadata().map_err(|_| ClientError::PrivateFile)?;
        if !metadata.is_file() || metadata.uid() != owner() || metadata.mode() & 0o777 != 0o600 {
            return Err(ClientError::PrivateFile);
        }
        // SAFETY: flock borrows a live owner-private regular-file descriptor.
        if unsafe { libc::flock(lock.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
            return Err(ClientError::Busy);
        }
        if self.protection.is_some() {
            lock.sync_all().map_err(|_| ClientError::Io)?;
            sync_directory(&self.state)?;
        }
        let receipt_path = self.receipt_path(retained.local_request_id())?;
        match fs::symlink_metadata(&receipt_path) {
            Ok(_) => return Err(ClientError::AlreadyAttempted),
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err(ClientError::Io),
        }
        let mut receipt = ReceiptRecord {
            schema: RECEIPT_SCHEMA.into(),
            local_request_id: retained.local_request_id().into(),
            request_sha256_hex: retained.request_sha256_hex().into(),
            phase: ReceiptPhase::DeliveryAttemptedUnknown,
            response: unknown(retained.command_id()),
        };
        let original_bytes = encode(&receipt)?;
        // Reserve the attempted receipt plus the largest permitted reply
        // temporary BEFORE any dispatch. Failed replacement retains the
        // original-ID uncertainty and its durable reservation after restart.
        self.reserve_public_metadata(
            &receipt_path,
            (original_bytes.len() as u64)
                .checked_add(RECORD_BYTES as u64)
                .ok_or(ClientError::PublicLimit)?,
            2,
        )?;
        let original = self.new_record(&receipt_path, &original_bytes)?;
        #[cfg(feature = "pndr-local-network-candidate")]
        let confirmation_lookup = match &current.record.request.command {
            TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan },
            } => Some(plan.clone()),
            _ => None,
        };
        let response = self
            .managed_call_guarded(current.record.request.command, authorization, guard)
            .unwrap_or_else(|_| unknown(retained.command_id()));
        #[cfg(feature = "pndr-send-candidate")]
        let response = if contact_original.is_some_and(|operation| {
            !original_contact_reply_matches(
                &response,
                operation,
                retained.request_sha256_hex(),
                require_owner_hash,
            )
        }) {
            unknown(retained.command_id())
        } else {
            response
        };
        #[cfg(all(test, feature = "pndr-send-candidate"))]
        if test_discard_contact_reply(retained, &response)? {
            // The synchronized DeliveryAttemptedUnknown receipt deliberately
            // remains byte-for-byte unchanged; no observed reply is persisted.
            self.check_live()?;
            return Ok(unknown(retained.command_id()));
        }
        #[cfg(all(test, feature = "pndr-local-network-candidate"))]
        {
            let selected = DROP_NATIVE_SWAP_REPLY.with(|slot| slot.take());
            if selected.is_some_and(|original| retained.command_id() == Some(hex::encode(original).as_str()))
                && matches!(retained.command(), TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::Fund { .. }
                        | crate::swap_owner::Command::ProtectiveClaim { .. },
                })
                && response.command_id.as_deref() == retained.command_id()
                && matches!(response.status, ResponseStatus::Accepted | ResponseStatus::Observed)
                && response.swap.as_ref().is_some_and(|value| value["native_command_hex"].is_string())
            {
                // The exact owner acknowledged its committed original. Discard
                // only the authentic reply, preserving the synced UNKNOWN.
                self.check_live()?;
                return Ok(unknown(retained.command_id()));
            }
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if let Some(plan) = confirmation_lookup {
            validate_confirmation_observation_response(&plan, &response)?;
        }
        if !matches!(response.status, ResponseStatus::Unknown) {
            receipt.phase = ReceiptPhase::ReplyObserved;
        }
        receipt.response = response.clone();
        let bytes = encode(&receipt).map_err(|_| ClientError::UnknownQueryOriginal)?;
        self.replace_record(&receipt_path, &original, &bytes)
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        match &self.managed {
            Some(managed) => managed
                .authority
                .publish_session(&managed.session, || response)
                .map_err(|_| ClientError::Authorization),
            None => Ok(response),
        }
    }

    #[cfg(all(test, feature = "pndr-send-candidate"))]
    pub(crate) fn test_original_receipt_is_unknown(
        &self,
        retained: &RetainedCommand,
    ) -> Result<bool> {
        self.validate_original_contact_attempt(retained)?;
        let receipt: ReceiptRecord = serde_json::from_slice(&self.read_record(
            &self.receipt_path(retained.local_request_id())?,
            RECORD_BYTES,
        )?)
        .map_err(|_| ClientError::Invalid)?;
        Ok(
            matches!(receipt.phase, ReceiptPhase::DeliveryAttemptedUnknown)
                && receipt.response.status == ResponseStatus::Unknown,
        )
    }

    /// Historical transport DATA only. This does not contact the actor, renew
    /// a quote, authorize continuation or establish the current money outcome.
    pub fn recorded_response(&self, retained: &RetainedCommand) -> Result<Option<RuntimeResponse>> {
        let current = self.load_original_data(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        self.read_recorded_response(&current)
    }

    fn read_recorded_response(
        &self,
        retained: &RetainedCommand,
    ) -> Result<Option<RuntimeResponse>> {
        let path = self.receipt_path(retained.local_request_id())?;
        match fs::symlink_metadata(&path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                if fs::symlink_metadata(
                    self.state
                        .join(format!("{}.delivery.lock", retained.local_request_id())),
                )
                .is_ok()
                {
                    return Err(ClientError::UnknownQueryOriginal);
                }
                self.check_live()?;
                return Ok(None);
            }
            Err(_) => return Err(ClientError::Io),
            Ok(_) => (),
        }
        let receipt: ReceiptRecord =
            serde_json::from_slice(&self.read_record(&path, RECORD_BYTES)?)
                .map_err(|_| ClientError::Invalid)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != retained.local_request_id()
            || receipt.request_sha256_hex != retained.request_sha256_hex()
            || matches!(receipt.phase, ReceiptPhase::DeliveryAttemptedUnknown)
                != matches!(receipt.response.status, ResponseStatus::Unknown)
            || !receipt.response.valid_for(retained.command())
        {
            return Err(ClientError::Context);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::ContactPayment {
            operation:
                original @ (crate::pndr_api::Command::Confirm { .. }
                | crate::pndr_api::Command::Reserve { .. }
                | crate::pndr_api::Command::Contribute { .. }),
        } = retained.command()
            && !original_contact_reply_matches(
                &receipt.response,
                original,
                retained.request_sha256_hex(),
                false,
            )
        {
            return Err(ClientError::Context);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let Some(crate::pndr_api::Response::Operation { operation }) =
            &receipt.response.contact_payment
            && operation
                .original_request_sha256_hex
                .as_deref()
                .is_some_and(|hash| hash != retained.request_sha256_hex())
        {
            return Err(ClientError::Context);
        }
        self.check_live()?;
        Ok(Some(receipt.response))
    }

    pub fn query_original(&self, retained: &RetainedCommand) -> Result<RuntimeResponse> {
        let current = self.load_original_data(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
        let require_owner_hash = self.verify_managed_original_assignment(&current)?;
        #[cfg(not(all(target_os = "linux", feature = "wallet-accounts-candidate")))]
        let require_owner_hash = false;
        self.query_resolved_original(&current, require_owner_hash)
    }

    fn query_resolved_original(
        &self,
        current: &RetainedCommand,
        #[allow(unused_variables)] require_owner_hash: bool,
    ) -> Result<RuntimeResponse> {
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::ContactPayment {
            operation: original @ crate::pndr_api::Command::Quote { .. },
        } = &current.record.request.command
        {
            // Historical DATA only: never issue another Quote or renew its
            // expiry. Confirm independently owns current policy/time/consent.
            self.check_live()?;
            let receipt: ReceiptRecord = serde_json::from_slice(&self.read_record(
                &self.receipt_path(current.local_request_id())?,
                RECORD_BYTES,
            )?)
            .map_err(|_| ClientError::Invalid)?;
            let response = &receipt.response;
            if receipt.schema != RECEIPT_SCHEMA
                || receipt.local_request_id != current.local_request_id()
                || receipt.request_sha256_hex != current.request_sha256_hex()
                || !matches!(receipt.phase, ReceiptPhase::ReplyObserved)
                || response.schema != runtime_ipc::SCHEMA
                || response.status != ResponseStatus::Observed
                || response.error_code.is_some()
                || response.command_id.is_some()
                || response.payload.is_some()
                || response.received_spendability.is_some()
                || response.recovered_operation.is_some()
                || response.staking.is_some()
                || response.swap.is_some()
                || response.disclosure_preview.is_some()
                || response.disclosure_export.is_some()
                || response.control_preview.is_some()
                || response.control_job.is_some()
                || response.snapshot_preview.is_some()
                || response.snapshot_job.is_some()
                || response.private_control_delivery.is_some()
                || !matches!(response.contact_payment.as_ref(),
                    Some(payment @ crate::pndr_api::Response::Quote { .. })
                    if payment.valid() && payment.valid_for(original))
            {
                return Err(ClientError::Context);
            }
            self.check_live()?;
            return Ok(receipt.response);
        }
        #[cfg(feature = "pndr-local-network-candidate")]
        if let TypedRuntimeCommand::Staking { operation } = &current.record.request.command {
            if let crate::dpos_owner::Command::LookupConfirmation { plan } = operation {
                // Repeat this exact informational read after a lost response.
                // Never substitute Status or execute private Confirm effects.
                let response = self
                    .call_runtime(TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::LookupConfirmation {
                            plan: plan.clone(),
                        },
                    })
                    .map_err(|_| ClientError::UnknownQueryOriginal)?;
                validate_confirmation_observation_response(plan, &response)?;
                return Ok(response);
            }
            if let crate::dpos_owner::Command::Prove { plan }
            | crate::dpos_owner::Command::Submit { plan }
            | crate::dpos_owner::Command::LookupPlan { plan } = operation
            {
                let response = self
                    .call_runtime(TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::LookupPlan { plan: plan.clone() },
                    })
                    .map_err(|_| ClientError::UnknownQueryOriginal)?;
                if response.status == ResponseStatus::Observed
                    && !response.staking.as_ref().is_some_and(|value| {
                        crate::dpos_owner::retained_plan_observation(value, plan)
                    })
                {
                    return Err(ClientError::Invalid);
                }
                return Ok(response);
            }
            // The encrypted owner's retained plans/candidates answer uncertainty.
            // Query never repeats preparation, proof dispatch or submission.
            return self
                .call_runtime(TypedRuntimeCommand::Staking {
                    operation: if operation.prepares_plan() {
                        operation.preparation_lookup().ok_or(ClientError::Invalid)?
                    } else {
                        crate::dpos_owner::Command::Status
                    },
                })
                .map_err(|_| ClientError::UnknownQueryOriginal);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Offer { operation },
        } = &current.record.request.command
        {
            // Offer lookup owns its original immutable digest. Generic financial
            // CommandStatus and Continue cannot reconcile a negotiation signer.
            let command_id = operation
                .retained_mutation_id()
                .ok_or(ClientError::Invalid)?;
            let request_digest_hex = operation
                .request_digest_hex()
                .map_err(|_| ClientError::Invalid)?;
            return self
                .call_runtime(TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::Offer {
                        operation: crate::swap_offer::Command::Query {
                            command_id: command_id.into(),
                            request_digest_hex,
                        },
                    },
                })
                .map_err(|_| ClientError::UnknownQueryOriginal);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::ContactPayment {
            operation: original @ crate::pndr_api::Command::CreateFixedRequest { command_id, .. },
        } = &current.record.request.command
        {
            let response = self
                .call_runtime(TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Query {
                        command_id: command_id.clone(),
                    },
                })
                .map_err(|_| ClientError::UnknownQueryOriginal)?;
            if matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            ) && !response
                .contact_payment
                .as_ref()
                .is_some_and(|data| data.valid_for(original))
            {
                return Err(ClientError::Context);
            }
            return Ok(response);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if let TypedRuntimeCommand::ContactPayment {
            operation:
                original @ (crate::pndr_api::Command::Confirm { command_id, .. }
                | crate::pndr_api::Command::Reserve { command_id, .. }
                | crate::pndr_api::Command::Contribute { command_id, .. }),
        } = current.command()
        {
            use crate::pndr_api::{Command, Response};
            let response = self
                .call_runtime(TypedRuntimeCommand::ContactPayment {
                    operation: Command::Query {
                        command_id: command_id.clone(),
                    },
                })
                .map_err(|_| ClientError::UnknownQueryOriginal)?;
            if response.payload.is_some() {
                return Err(ClientError::Context);
            }
            match &response.contact_payment {
                Some(data @ Response::Operation { operation })
                    if response.status == ResponseStatus::Observed
                        && response.error_code.is_none()
                        && response.command_id.as_ref() == Some(command_id)
                        && data.valid_for(original)
                        && match operation.original_request_sha256_hex.as_deref() {
                            Some(observed) => observed == current.request_sha256_hex(),
                            None => !require_owner_hash,
                        } => {}
                None if matches!(
                    response.status,
                    ResponseStatus::Refused | ResponseStatus::Deferred | ResponseStatus::Unknown
                ) => {}
                _ => return Err(ClientError::Context),
            }
            return Ok(response);
        }
        let id = current.command_id().ok_or(ClientError::Invalid)?;
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            &current.record.request.command,
            TypedRuntimeCommand::Swap { .. }
        ) {
            return self.command_status(id);
        }
        #[cfg(feature = "pndr-send-candidate")]
        if matches!(
            &current.record.request.command,
            TypedRuntimeCommand::ContactPayment { .. }
        ) {
            return self
                .call_runtime(TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Query {
                        command_id: id.into(),
                    },
                })
                .map_err(|_| ClientError::UnknownQueryOriginal);
        }
        self.command_status(id)
    }
    /// Validate only a previously attempted staking Confirm. The saved request
    /// and receipt remain immutable; they are DATA binding this continuation.
    #[cfg(feature = "pndr-local-network-candidate")]
    fn validate_original_staking_confirmation(&self, retained: &RetainedCommand) -> Result<String> {
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Confirm { plan },
        } = &current.record.request.command
        else {
            return Err(ClientError::Invalid);
        };
        let receipt: ReceiptRecord = serde_json::from_slice(&self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?)
        .map_err(|_| ClientError::Invalid)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
        {
            return Err(ClientError::Context);
        }
        Ok(plan.clone())
    }

    /// Read-only fixture validation of one exact observed Deposit history
    /// refusal. This returns original command DATA, never dispatch authority;
    /// uncertainty and all other receipt outcomes remain closed.
    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    pub(crate) fn validate_original_staking_deposit_history_refusal(
        &self,
        retained: &RetainedCommand,
    ) -> Result<crate::dpos_owner::Command> {
        self.validate_original_staking_prepare_history_refusal(retained, false)
            .map(|(command, _)| command)
    }

    /// Exact original Adopt DATA only. This cannot authorize its delivery.
    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    pub(crate) fn validate_original_staking_adopt_history_refusal(
        &self,
        retained: &RetainedCommand,
    ) -> Result<crate::dpos_owner::Command> {
        self.validate_original_staking_adopt_history_refusal_with_digest(retained)
            .map(|(command, _)| command)
    }

    /// Original DATA and SHA256 of the exact authenticated logical receipt
    /// bytes, derived in one owning read. This is not the sealed envelope or a
    /// filesystem-file identity, and it grants no delivery authority.
    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    pub(crate) fn validate_original_staking_adopt_history_refusal_with_digest(
        &self,
        retained: &RetainedCommand,
    ) -> Result<(crate::dpos_owner::Command, String)> {
        self.validate_original_staking_prepare_history_refusal(retained, true)
    }

    #[cfg(all(test, feature = "pndr-local-network-candidate"))]
    fn validate_original_staking_prepare_history_refusal(
        &self,
        retained: &RetainedCommand,
        adopt: bool,
    ) -> Result<(crate::dpos_owner::Command, String)> {
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let original = match &current.record.request.command {
            TypedRuntimeCommand::Staking {
                operation: original @ crate::dpos_owner::Command::Deposit { .. },
            } if !adopt => original,
            TypedRuntimeCommand::Staking {
                operation: original @ crate::dpos_owner::Command::Adopt { .. },
            } if adopt => original,
            _ => return Err(ClientError::Invalid),
        };
        let receipt_raw = self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?;
        let receipt: ReceiptRecord =
            serde_json::from_slice(&receipt_raw).map_err(|_| ClientError::Invalid)?;
        let response = &receipt.response;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
            || !matches!(receipt.phase, ReceiptPhase::ReplyObserved)
            || response.schema != runtime_ipc::SCHEMA
            || response.status != ResponseStatus::Refused
            || response.error_code != Some(ResponseCode::HistoryNotReady)
            || response.command_id.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.contact_payment.is_some()
            || response.staking.is_some()
        {
            return Err(ClientError::Context);
        }
        Ok((original.clone(), hash(&receipt_raw)))
    }

    /// Observe completion before explicitly continuing the original Confirm.
    /// Only a validated incomplete observation permits the original private
    /// effects, after rechecking the caller's unchanged parent and live owner.
    /// No preparation, proof or submission is repeated; the receipt is immutable.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn continue_original_staking_confirmation(
        &self,
        retained: &RetainedCommand,
        continuation_allowed: impl Fn() -> bool,
    ) -> Result<RuntimeResponse> {
        self.continue_original_staking_confirmation_with(
            retained,
            &continuation_allowed,
            |command| self.call_runtime(command),
        )
    }

    /// The owning managed caller approves only after the original's current
    /// lookup proves incomplete. This neither retains a new request nor changes
    /// the original receipt, plan, parent or confirmation effect.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub(crate) fn continue_original_staking_confirmation_authorized(
        &self,
        retained: &RetainedCommand,
        continuation_allowed: impl Fn() -> bool,
        authorize: impl FnOnce(&TypedRuntimeCommand) -> Result<WireAuthorization>,
    ) -> Result<RuntimeResponse> {
        if self.managed.is_none() {
            return Err(ClientError::Authorization);
        }
        self.continue_original_staking_confirmation_with(
            retained,
            &continuation_allowed,
            |command| {
                let approval = authorize(&command)?;
                self.managed_call_guarded(command, Some(&approval), || {
                    if continuation_allowed() {
                        Ok(())
                    } else {
                        Err(runtime_ipc::IpcError::Permissions)
                    }
                })
            },
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn continue_original_staking_confirmation_with(
        &self,
        retained: &RetainedCommand,
        continuation_allowed: &impl Fn() -> bool,
        dispatch: impl FnOnce(TypedRuntimeCommand) -> Result<RuntimeResponse>,
    ) -> Result<RuntimeResponse> {
        let plan = self.validate_original_staking_confirmation(retained)?;
        if !continuation_allowed() {
            return Err(ClientError::UnknownQueryOriginal);
        }
        let observation = self
            .call_runtime(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan: plan.clone() },
            })
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        validate_confirmation_observation_response(&plan, &observation)?;
        if observation.status != ResponseStatus::Observed
            || observation.staking.as_ref().unwrap()["completed"] == true
        {
            return Ok(observation);
        }
        // Lookup may consume the remaining original parent. It grants no new
        // allowance to dispatch private effects, even when its data is cached.
        if !continuation_allowed() {
            return Err(ClientError::UnknownQueryOriginal);
        }
        let response = dispatch(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Confirm { plan: plan.clone() },
        })
        .map_err(|_| ClientError::UnknownQueryOriginal)?;
        if response
            .staking
            .as_ref()
            .is_some_and(|value| value["plan"].as_str() != Some(plan.as_str()))
        {
            return Err(ClientError::Context);
        }
        if matches!(
            response.status,
            ResponseStatus::Observed | ResponseStatus::Accepted
        ) {
            let value = response.staking.as_ref().ok_or(ClientError::Context)?;
            if value["plan"].as_str() != Some(plan.as_str())
                || !value["transaction"]
                    .as_str()
                    .is_some_and(|tx| cec_api::id(tx).is_ok())
                || !value["height"].as_u64().is_some_and(|height| height > 0)
                || value["action"].as_u64().is_none()
                || value["outputs"].as_u64().is_none()
                || value["payout_atoms"].as_u64().is_none()
            {
                return Err(ClientError::Context);
            }
        }
        Ok(response)
    }

    /// One explicitly selected correction may queue the original immutable
    /// candidate again. The caller validates the native correction build ID;
    /// the backend retains all current protection and admission checks. A
    /// durable marker consumes this attempt before IPC, including lost replies.
    /// Reopening this method thereafter only queries the original plan.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn continue_original_staking_submission(
        &self,
        retained: &RetainedCommand,
        correction_id: &str,
        expected_plan: &str,
        expected_transaction: &str,
        expected_candidate_sha256: &str,
    ) -> Result<RuntimeResponse> {
        if ![
            correction_id,
            expected_plan,
            expected_transaction,
            expected_candidate_sha256,
        ]
        .into_iter()
        .all(staking_identity)
        {
            return Err(ClientError::Invalid);
        }
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan },
        } = &current.record.request.command
        else {
            return Err(ClientError::Invalid);
        };
        // The caller's independently bound candidate selection must agree with
        // the original request, not merely with a self-consistent retained pair.
        if plan != expected_plan {
            return Err(ClientError::Context);
        }
        let request_raw = self.read_record(
            &self.request_path(current.local_request_id())?,
            RECORD_BYTES,
        )?;
        if request_raw != encode(&current.record)? {
            return Err(ClientError::Context);
        }
        let receipt_raw = self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?;
        let receipt: ReceiptRecord =
            serde_json::from_slice(&receipt_raw).map_err(|_| ClientError::Invalid)?;
        let response = &receipt.response;
        let ack = response
            .staking
            .as_ref()
            .and_then(|v| v.as_object())
            .ok_or(ClientError::Context)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
            || !matches!(receipt.phase, ReceiptPhase::ReplyObserved)
            || response.schema != runtime_ipc::SCHEMA
            || !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            )
            || response.error_code.is_some()
            || response.command_id.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.contact_payment.is_some()
            || ack.len() != 2
            || ack.get("plan").and_then(|v| v.as_str()) != Some(plan.as_str())
            || ack.get("submission").and_then(|v| v.as_str()) != Some("QUEUED")
        {
            return Err(ClientError::Context);
        }
        let path = self.state.join(format!(
            "{}.staking-submission-correction.json",
            current.local_request_id()
        ));
        let marker = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let saved: StakingSubmissionCorrection =
                    serde_json::from_slice(&self.read_record(&path, RECORD_BYTES)?)
                        .map_err(|_| ClientError::Invalid)?;
                if saved.schema != "cec-wallet-staking-submission-correction-v1"
                    || saved.correction_id != correction_id
                    || saved.local_request_id != current.local_request_id()
                    || saved.socket_path_sha256_hex != self.socket_hash
                    || saved.request_sha256_hex != current.request_sha256_hex()
                    || saved.request_record_sha256_hex != hash(&request_raw)
                    || saved.receipt_sha256_hex != hash(&receipt_raw)
                    || saved.plan != *plan
                    || saved.transaction != expected_transaction
                    || saved.candidate_sha256 != expected_candidate_sha256
                {
                    return Err(ClientError::Context);
                }
                Some(saved)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(ClientError::Io),
        };
        let observed = self.staking_status()?;
        if observed.status == ResponseStatus::Unknown {
            return Ok(observed);
        }
        let (transaction, candidate_sha256, terminal) =
            legacy_staking_submission_observation(&observed, expected_plan)?;
        if transaction != expected_transaction || candidate_sha256 != expected_candidate_sha256 {
            return Err(ClientError::Context);
        }
        if let Some(saved) = &marker {
            if saved.transaction != transaction || saved.candidate_sha256 != candidate_sha256 {
                return Err(ClientError::Context);
            }
            return Ok(observed);
        }
        if terminal {
            return Ok(observed);
        }
        let checked = self
            .call_runtime(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Check { plan: plan.clone() },
            })
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        let candidate = checked.staking.as_ref().ok_or(ClientError::Context)?;
        if checked.status != ResponseStatus::Observed
            || checked.error_code.is_some()
            || checked.command_id.is_some()
            || checked.payload.is_some()
            || checked.received_spendability.is_some()
            || checked.contact_payment.is_some()
            || candidate["plan"].as_str() != Some(plan.as_str())
            || candidate["transaction"].as_str() != Some(expected_transaction)
            || candidate["candidate_sha256"].as_str() != Some(expected_candidate_sha256)
        {
            return Err(ClientError::Context);
        }
        if self.read_record(
            &self.request_path(current.local_request_id())?,
            RECORD_BYTES,
        )? != request_raw
            || self.read_record(
                &self.receipt_path(current.local_request_id())?,
                RECORD_BYTES,
            )? != receipt_raw
        {
            return Err(ClientError::Context);
        }
        let binding = StakingSubmissionCorrection {
            schema: "cec-wallet-staking-submission-correction-v1".into(),
            correction_id: correction_id.into(),
            local_request_id: current.local_request_id().into(),
            socket_path_sha256_hex: self.socket_hash.clone(),
            request_sha256_hex: current.request_sha256_hex().into(),
            request_record_sha256_hex: hash(&request_raw),
            receipt_sha256_hex: hash(&receipt_raw),
            plan: plan.clone(),
            transaction,
            candidate_sha256,
        };
        let bytes = encode(&binding)?;
        self.reserve_public_metadata(&path, bytes.len() as u64, 1)?;
        if let Err(error) = self.new_record(&path, &bytes) {
            // Another caller may have consumed the same single attempt. It may
            // only be observed; never turn a create-new collision into dispatch.
            if let Ok(existing) = self.read_record(&path, RECORD_BYTES) {
                if existing == bytes {
                    let observed = self.staking_status()?;
                    if observed.status == ResponseStatus::Unknown {
                        return Ok(observed);
                    }
                    let (tx, candidate, _) =
                        legacy_staking_submission_observation(&observed, expected_plan)?;
                    return if tx == binding.transaction && candidate == binding.candidate_sha256 {
                        Ok(observed)
                    } else {
                        Err(ClientError::Context)
                    };
                }
                return Err(ClientError::Context);
            }
            return Err(error);
        }
        let response = self
            .call_runtime(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit { plan: plan.clone() },
            })
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        if matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ) && (response.error_code.is_some()
            || response.command_id.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.contact_payment.is_some()
            || response.staking.as_ref().is_none_or(|v| {
                v.as_object().is_none_or(|fields| fields.len() != 2)
                    || v["plan"].as_str() != Some(plan.as_str())
                    || v["submission"] != "QUEUED"
            }))
        {
            return Err(ClientError::Context);
        }
        Ok(response)
    }

    /// Build the exact command for native preview and fresh owner approval.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn original_staking_submission_continuation_command(
        &self,
        retained: &RetainedCommand,
        correction_id: &str,
        expected_plan: &str,
        expected_transaction: &str,
        expected_candidate_sha256: &str,
    ) -> Result<TypedRuntimeCommand> {
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex()
            || !matches!(current.command(), TypedRuntimeCommand::Staking { operation: crate::dpos_owner::Command::Submit { plan } } if plan == expected_plan)
            || ![
                correction_id,
                expected_plan,
                expected_transaction,
                expected_candidate_sha256,
            ]
            .into_iter()
            .all(staking_identity)
        {
            return Err(ClientError::Context);
        }
        Ok(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::ContinueSubmission {
                plan: expected_plan.into(),
                original_request_sha256: current.request_sha256_hex().into(),
                transaction: expected_transaction.into(),
                candidate_sha256: expected_candidate_sha256.into(),
                correction_id: correction_id.into(),
            },
        })
    }

    /// Exact fresh consent is mandatory for the managed native route.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn continue_original_staking_submission_authorized(
        &self,
        retained: &RetainedCommand,
        correction_id: &str,
        expected_plan: &str,
        expected_transaction: &str,
        expected_candidate_sha256: &str,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        self.continue_original_staking_submission_inner(
            retained,
            correction_id,
            expected_plan,
            expected_transaction,
            expected_candidate_sha256,
            Some(authorization),
        )
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn continue_original_staking_submission_inner(
        &self,
        retained: &RetainedCommand,
        correction_id: &str,
        expected_plan: &str,
        expected_transaction: &str,
        expected_candidate_sha256: &str,
        authorization: Option<&WireAuthorization>,
    ) -> Result<RuntimeResponse> {
        if ![
            correction_id,
            expected_plan,
            expected_transaction,
            expected_candidate_sha256,
        ]
        .into_iter()
        .all(staking_identity)
        {
            return Err(ClientError::Invalid);
        }
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan },
        } = &current.record.request.command
        else {
            return Err(ClientError::Invalid);
        };
        // The caller's independently bound candidate selection must agree with
        // the original request, not merely with a self-consistent retained pair.
        if plan != expected_plan {
            return Err(ClientError::Context);
        }
        let request_raw = self.read_record(
            &self.request_path(current.local_request_id())?,
            RECORD_BYTES,
        )?;
        if request_raw != encode(&current.record)? {
            return Err(ClientError::Context);
        }
        let receipt_raw = self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?;
        let receipt: ReceiptRecord =
            serde_json::from_slice(&receipt_raw).map_err(|_| ClientError::Invalid)?;
        let response = &receipt.response;
        let ack = response
            .staking
            .as_ref()
            .and_then(|v| v.as_object())
            .ok_or(ClientError::Context)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
            || !matches!(receipt.phase, ReceiptPhase::ReplyObserved)
            || response.schema != runtime_ipc::SCHEMA
            || !matches!(
                response.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            )
            || response.error_code.is_some()
            || response.command_id.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.contact_payment.is_some()
            || ack.len() != 2
            || ack.get("plan").and_then(|v| v.as_str()) != Some(plan.as_str())
            || ack.get("submission").and_then(|v| v.as_str()) != Some("QUEUED")
        {
            return Err(ClientError::Context);
        }
        let path = self.state.join(format!(
            "{}.staking-submission-correction.json",
            current.local_request_id()
        ));
        let marker = match fs::symlink_metadata(&path) {
            Ok(_) => {
                let saved: StakingSubmissionCorrection =
                    serde_json::from_slice(&self.read_record(&path, RECORD_BYTES)?)
                        .map_err(|_| ClientError::Invalid)?;
                if saved.schema != "cec-wallet-staking-submission-correction-v1"
                    || !staking_identity(&saved.correction_id)
                    || saved.local_request_id != current.local_request_id()
                    || saved.socket_path_sha256_hex != self.socket_hash
                    || saved.request_sha256_hex != current.request_sha256_hex()
                    || saved.request_record_sha256_hex != hash(&request_raw)
                    || saved.receipt_sha256_hex != hash(&receipt_raw)
                    || saved.plan != *plan
                    || saved.transaction != expected_transaction
                    || saved.candidate_sha256 != expected_candidate_sha256
                {
                    return Err(ClientError::Context);
                }
                Some(saved)
            }
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(_) => return Err(ClientError::Io),
        };
        let observed = self.query_original(&current)?;
        if observed.status == ResponseStatus::Unknown {
            return Ok(observed);
        }
        let (transaction, candidate_sha256, terminal) =
            staking_submission_observation(&observed, expected_plan)?;
        if transaction != expected_transaction || candidate_sha256 != expected_candidate_sha256 {
            return Err(ClientError::Context);
        }
        if let Some(saved) = &marker {
            if saved.transaction != transaction || saved.candidate_sha256 != candidate_sha256 {
                return Err(ClientError::Context);
            }
            return Ok(observed);
        }
        if terminal {
            return Ok(observed);
        }
        let command = self.original_staking_submission_continuation_command(
            &current,
            correction_id,
            expected_plan,
            expected_transaction,
            expected_candidate_sha256,
        )?;
        self.check_delivery_authorization(&command, authorization)?;
        if self.read_record(
            &self.request_path(current.local_request_id())?,
            RECORD_BYTES,
        )? != request_raw
            || self.read_record(
                &self.receipt_path(current.local_request_id())?,
                RECORD_BYTES,
            )? != receipt_raw
        {
            return Err(ClientError::Context);
        }
        let binding = StakingSubmissionCorrection {
            schema: "cec-wallet-staking-submission-correction-v1".into(),
            correction_id: correction_id.into(),
            local_request_id: current.local_request_id().into(),
            socket_path_sha256_hex: self.socket_hash.clone(),
            request_sha256_hex: current.request_sha256_hex().into(),
            request_record_sha256_hex: hash(&request_raw),
            receipt_sha256_hex: hash(&receipt_raw),
            plan: plan.clone(),
            transaction,
            candidate_sha256,
        };
        let bytes = encode(&binding)?;
        self.reserve_public_metadata(&path, bytes.len() as u64, 1)?;
        if let Err(error) = self.new_record(&path, &bytes) {
            // Another caller may have consumed the same single attempt. It may
            // only be observed; never turn a create-new collision into dispatch.
            if let Ok(existing) = self.read_record(&path, RECORD_BYTES) {
                if existing == bytes {
                    let observed = self.query_original(&current)?;
                    if observed.status == ResponseStatus::Unknown {
                        return Ok(observed);
                    }
                    let (tx, candidate, _) =
                        staking_submission_observation(&observed, expected_plan)?;
                    return if tx == binding.transaction && candidate == binding.candidate_sha256 {
                        Ok(observed)
                    } else {
                        Err(ClientError::Context)
                    };
                }
                return Err(ClientError::Context);
            }
            return Err(error);
        }
        let response = self
            .managed_call(command, authorization)
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        if matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ) && (response.error_code.is_some()
            || response.command_id.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.contact_payment.is_some()
            || response.staking.as_ref().is_none_or(|v| {
                !crate::dpos_owner::retained_plan_observation(v, plan)
                    && (v.as_object().is_none_or(|fields| fields.len() != 2)
                        || v["plan"].as_str() != Some(plan.as_str())
                        || v["submission"] != "QUEUED")
            }))
        {
            return Err(ClientError::Context);
        }
        Ok(response)
    }

    pub fn command_status(&self, command_id: &str) -> Result<RuntimeResponse> {
        self.call_runtime(TypedRuntimeCommand::CommandStatus {
            command_id: command_id.into(),
        })
        .map_err(|_| ClientError::UnknownQueryOriginal)
    }
    pub fn status(&self) -> Result<RuntimeResponse> {
        self.call_runtime(TypedRuntimeCommand::Status)
            .map_err(|_| ClientError::UnknownQueryOriginal)
    }
    /// Informational polling has no financial intent to retain. A lost reply
    /// leaves only this same read unresolved; callers must not infer completion.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn staking_status(&self) -> Result<RuntimeResponse> {
        self.call_runtime(TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Status,
        })
        .map_err(|_| ClientError::UnknownQueryOriginal)
    }
    /// A real backend status DTO, never a default "synced" interpretation of
    /// missing fields or an unsigned target. Still data, not wallet authority.
    pub fn status_details(&self) -> Result<StatusPayload> {
        let response = self.status()?;
        match response.status {
            ResponseStatus::Observed => response
                .payload
                .filter(StatusPayload::valid)
                .ok_or(ClientError::Invalid),
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    /// Acquire ordinary balances from the sole resident owner at one checked
    /// cut. No financial request, discovery or retained receipt is created.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn ordinary_balances(&self) -> Result<crate::ordinary_balances::OrdinaryBalances> {
        let response = self.call_runtime(TypedRuntimeCommand::OrdinaryBalances)?;
        self.check_live()?;
        // The transport has already validated the exact response union for
        // this read; reuse that checked DATA without another scan or decode.
        match response.status {
            ResponseStatus::Observed => response.ordinary_balances.ok_or(ClientError::Invalid),
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    /// A bounded direct read with no retained financial original or action.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn assets(
        &self,
        selection: crate::assets::AssetReadSelection,
    ) -> Result<crate::assets::AssetSnapshot> {
        let response = self.call_runtime(TypedRuntimeCommand::Assets { selection })?;
        self.check_live()?;
        match response.status {
            ResponseStatus::Observed => response.assets.ok_or(ClientError::Invalid),
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    /// One bounded owner census, with no financial command or local retention.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn passive_activity_page(
        &self,
        after: Option<String>,
        limit: u16,
    ) -> Result<crate::pndr_api::PassiveActivityPage> {
        use crate::pndr_api::{Command, Response};
        self.managed_identity()?;
        let response = self.contact_payment(Command::PassiveActivity { after, limit })?;
        self.check_live()?;
        match response {
            Response::PassiveActivity { page } => Ok(page),
            _ => Err(ClientError::Invalid),
        }
    }

    /// Read owner-bound receiving bytes for the native Activity adapter.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn repeat_recipient(
        &self,
        leg: &crate::pndr_api::PaymentLeg,
    ) -> Result<crate::pndr_api::RepeatRecipient> {
        use crate::pndr_api::{Command, Response};
        self.managed_identity()?;
        let response = self.contact_payment_observation(Command::RepeatRecipient {
            leg: leg.clone(),
        })?;
        self.check_live()?;
        match response {
            Response::RepeatRecipient { recipient } => Ok(recipient),
            _ => Err(ClientError::Invalid),
        }
    }

    /// Filter one existing bounded owner Activity page; never scan to fill it.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn asset_activity(
        &self,
        asset: cec_core::Id,
        after: Option<String>,
        limit: u16,
    ) -> Result<crate::asset_activity::AssetActivityPage> {
        let command = crate::pndr_api::Command::Activity { after, limit };
        let response = self.contact_payment(command.clone())?;
        self.check_live()?;
        crate::asset_activity::filter_asset_activity(asset, &command, response)
            .map_err(|_| ClientError::Invalid)
    }

    /// Read/verify/quote owner-private data. Spending confirmations and request
    /// creation first use the durable retention methods below. Discovery is
    /// asynchronous: use discover_contact_payments to observe its real admission
    /// status instead of expecting a completed data payload from this method.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn contact_payment(
        &self,
        operation: crate::pndr_api::Command,
    ) -> Result<crate::pndr_api::Response> {
        if matches!(
            operation,
            crate::pndr_api::Command::AcceptContact { .. }
                | crate::pndr_api::Command::RepeatRecipient { .. }
                | crate::pndr_api::Command::Confirm { .. }
                | crate::pndr_api::Command::Supply { .. }
                | crate::pndr_api::Command::Contribute { .. }
                | crate::pndr_api::Command::SetContributionLimits { .. }
                | crate::pndr_api::Command::Reserve { .. }
                | crate::pndr_api::Command::Continue { .. }
                | crate::pndr_api::Command::CreateRequest { .. }
                | crate::pndr_api::Command::CreateFixedRequest { .. }
                | crate::pndr_api::Command::ObserveOriginal { .. }
                | crate::pndr_api::Command::Protection { .. }
                | crate::pndr_api::Command::Discover { .. }
        ) {
            return Err(ClientError::Invalid);
        }
        self.contact_payment_observation(operation)
    }

    /// Import only the fixed signed proposal approved by this live managed
    /// owner. This touches the protected request index, with no financial
    /// approval, original retention, reservation or dispatch.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub fn import_fixed_request_authorized(
        &self,
        signed_request_b64: String,
        authorization: &WireAuthorization,
        guard: impl FnMut() -> runtime_ipc::Result<()>,
    ) -> Result<Option<String>> {
        use crate::pndr_api::{Command, Response};
        self.managed_identity()?;
        let operation = Command::ImportFixedRequest { signed_request_b64 };
        let response = self.managed_call_guarded(
            TypedRuntimeCommand::ContactPayment {
                operation: operation.clone(),
            },
            Some(authorization),
            guard,
        )?;
        match (response.status, response.contact_payment) {
            (ResponseStatus::Observed, Some(reply)) if reply.valid_for(&operation) => {
                match reply {
                    Response::RequestOriginal { original_command_id, .. } => Ok(original_command_id),
                    _ => Err(ClientError::Invalid),
                }
            }
            (ResponseStatus::Refused, _) => Err(ClientError::RuntimeRefused),
            _ => Err(ClientError::UnknownQueryOriginal),
        }
    }

    /// Reopen the exact contact acceptance from the managed owner. Absence
    /// does not grant a new attempt if the local original has crossed the
    /// attempt boundary or its protected record is unavailable.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub fn recipient_acceptance_status(
        &self,
        acceptance: &crate::pndr_api::Command,
    ) -> Result<Option<RecipientAcceptanceEvidence>> {
        use crate::pndr_api::{Command, Response};
        let Command::AcceptContact {
            acceptance_id_hex,
            review: expected,
            ..
        } = acceptance
        else {
            return Err(ClientError::Invalid);
        };
        let digest = acceptance.contact_acceptance_digest().map_err(|_| ClientError::Invalid)?;
        self.managed_identity()?;
        let operation = Command::LookupContactAcceptance {
            acceptance_id_hex: acceptance_id_hex.clone(),
            request_digest_hex: hex::encode(digest),
        };
        let Response::ContactAcceptanceLookup {
            acceptance_id_hex,
            request_digest_hex,
            review,
        } = self.contact_payment(operation)? else {
            return Err(ClientError::Invalid);
        };
        if let Some(review) = review {
            return if &review == expected {
                Ok(Some(RecipientAcceptanceEvidence {
                    acceptance_id: acceptance_id_hex,
                    request_digest: request_digest_hex,
                    policy_commitment: review.policy_commitment_hex,
                }))
            } else {
                Err(ClientError::Context)
            };
        }
        let local_id = recipient_acceptance_local_id(acceptance)?;
        private_directory(&self.state)?;
        let key = self.protection.as_ref().ok_or(ClientError::Authorization)?;
        private_directory(key.root())?;
        if self.has_original_delivery_lock(&local_id)? {
            return Err(ClientError::UnknownQueryOriginal);
        }
        match fs::symlink_metadata(self.request_path(&local_id)?) {
            Ok(_) => {
                let retained = self.load(&local_id)?;
                if !matches!(retained.command(), TypedRuntimeCommand::ContactPayment { operation }
                    if operation.contact_acceptance_digest().is_ok_and(|prior| prior == digest))
                {
                    return Err(ClientError::Context);
                }
                if self.recorded_response(&retained)?.is_some() {
                    return Err(ClientError::UnknownQueryOriginal);
                }
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                match fs::symlink_metadata(self.receipt_path(&local_id)?) {
                    Err(error) if error.kind() == std::io::ErrorKind::NotFound => (),
                    _ => return Err(ClientError::UnknownQueryOriginal),
                }
            }
            Err(_) => return Err(ClientError::Io),
        }
        self.check_live()?;
        Ok(None)
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn contact_payment_observation(
        &self,
        operation: crate::pndr_api::Command,
    ) -> Result<crate::pndr_api::Response> {
        let expected = operation.clone();
        let response = self
            .call_runtime(TypedRuntimeCommand::ContactPayment { operation })
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        match response.error_code {
            Some(runtime_ipc::ResponseCode::ContactConflicted) => {
                return Err(ClientError::ContactConflicted);
            }
            Some(runtime_ipc::ResponseCode::ContactExpired) => {
                return Err(ClientError::ContactExpired);
            }
            Some(runtime_ipc::ResponseCode::ContactUnavailable) => {
                return Err(ClientError::ContactUnavailable);
            }
            Some(runtime_ipc::ResponseCode::FeeAccelerationUnavailable) => {
                return Err(ClientError::FeeAccelerationUnavailable);
            }
            _ => (),
        }
        match response.status {
            ResponseStatus::Observed => response
                .contact_payment
                .filter(|response| response.valid_for(&expected))
                .ok_or(ClientError::Invalid),
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    /// Native protected work only. The ticket and repair grant never enter
    /// the retained financial request or receipt codecs.
    #[cfg(all(feature = "wallet-accounts-candidate", target_os = "linux"))]
    pub(crate) fn request_protection(
        &self,
        request: crate::native_protection::ProtectionRequest,
        authorization: Option<&WireAuthorization>,
        guard: impl FnMut() -> runtime_ipc::Result<()>,
    ) -> Result<Box<crate::native_protection::ProtectionResponse>> {
        use crate::pndr_api::{Command, Response};
        self.managed_identity()?;
        let command = TypedRuntimeCommand::ContactPayment {
            operation: Command::Protection { request },
        };
        let response = self.managed_call_guarded(command.clone(), authorization, guard)?;
        if !response.valid_for(&command) {
            return Err(ClientError::Invalid);
        }
        match (response.status, response.contact_payment) {
            (ResponseStatus::Observed, Some(Response::Protection { observation })) => {
                Ok(observation)
            }
            (ResponseStatus::Deferred, _) => Err(ClientError::Deferred),
            (ResponseStatus::Unknown, _) => Err(ClientError::UnknownQueryOriginal),
            (ResponseStatus::Refused, _) => Err(ClientError::RuntimeRefused),
            _ => Err(ClientError::Invalid),
        }
    }

    /// Save the exact owner-confirmed limits through the managed current writer.
    /// Query ContributionLimits to recover an uncertain response.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn set_contribution_limits_authorized(
        &self,
        expected_generation: u64,
        limits: crate::pndr_api::ContributionLimits,
        authorization: &WireAuthorization,
    ) -> Result<crate::pndr_api::ContributionLimitsSelection> {
        use crate::pndr_api::{Command, Response};
        if self.managed.is_none() {
            return Err(ClientError::Authorization);
        }
        let operation = Command::SetContributionLimits {
            expected_generation,
            limits,
        };
        let response = self.managed_call(
            TypedRuntimeCommand::ContactPayment {
                operation: operation.clone(),
            },
            Some(authorization),
        )?;
        if response.status != ResponseStatus::Observed {
            return Err(ClientError::RuntimeRefused);
        }
        match response.contact_payment.filter(|reply| reply.valid_for(&operation)) {
            Some(Response::ContributionLimits { selection: Some(selected) }) => Ok(selected),
            _ => Err(ClientError::Invalid),
        }
    }

    /// Queue or observe a bounded authenticated catalog-discovery pass. Accepted
    /// means admitted background work, not a completed discovery or payment.
    /// Repeat this nonfinancial command to observe the completed Discovery data,
    /// or inspect Activity; all actual daemon statuses remain visible here.
    /// Uses the existing finite IPC wait without synchronous completion polling.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn discover_contact_payments(&self, limit: u16) -> Result<RuntimeResponse> {
        let operation = crate::pndr_api::Command::Discover { limit };
        if !operation.valid() {
            return Err(ClientError::Invalid);
        }
        self.call_runtime(TypedRuntimeCommand::ContactPayment { operation })
            .map_err(|_| ClientError::UnknownQueryOriginal)
    }

    /// Retain the exact quote under a caller-stable ID before delivery. Obtain
    /// the ID once with new_contact_command_id and retain/reuse it on reopen.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn retain_contact_confirmation(
        &self,
        command_id: String,
        quote: crate::pndr_api::Quote,
    ) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Confirm { command_id, quote },
        })
    }

    /// Reopen the fixed native recovered-payment original. Partial request,
    /// receipt or lock evidence is guarded instead of reporting an empty slot.
    /// This read cannot retain or dispatch a command.
    #[cfg(all(
        feature = "pndr-local-network-candidate",
        feature = "wallet-accounts-candidate",
        target_os = "linux"
    ))]
    pub fn recovered_contact_confirmation(&self, original: &str) -> Result<Option<RetainedCommand>> {
        self.managed_identity()?;
        let retained = match self.load_original_data(original) {
            Ok(retained) => retained,
            Err(error) => {
                if self.has_original_route(original)?
                    || self.has_original_delivery_records(original)?
                {
                    return Err(error);
                }
                return Ok(None);
            }
        };
        if !matches!(retained.command(),
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm { command_id, .. }
            } if command_id == original)
        {
            return Err(ClientError::Context);
        }
        Ok(Some(retained))
    }

    /// Read the original approval and attempted receipt without delivering IPC.
    /// The returned command is retained DATA, not fresh release authority.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn validate_original_contact_attempt(
        &self,
        retained: &RetainedCommand,
    ) -> Result<crate::pndr_api::Command> {
        let current = self.load_original_data(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let approval = &current.record.request.command;
        let TypedRuntimeCommand::ContactPayment {
            operation:
                original @ (crate::pndr_api::Command::Confirm { command_id, .. }
                | crate::pndr_api::Command::Supply { command_id, .. }
                | crate::pndr_api::Command::Contribute { command_id, .. }
                | crate::pndr_api::Command::Reserve { command_id, .. }),
        } = approval
        else {
            return Err(ClientError::Invalid);
        };
        if command_id != current.local_request_id() {
            return Err(ClientError::Context);
        }
        let receipt = self
            .read_recorded_response(&current)?
            .ok_or(ClientError::UnknownQueryOriginal)?;
        if receipt
            .command_id
            .as_deref()
            .is_some_and(|seen| seen != command_id)
            || matches!(
                receipt.status,
                ResponseStatus::Accepted | ResponseStatus::Observed
            ) && receipt.contact_payment.is_none()
        {
            return Err(ClientError::Context);
        }
        Ok(original.clone())
    }

    /// One explicit continuation of the original attempted approval. This does
    /// not redeliver Confirm, renew its quote, or create another local action.
    /// After any missing reply, query_original observes this same operation.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn continue_original_contact_payment(
        &self,
        retained: &RetainedCommand,
    ) -> Result<RuntimeResponse> {
        self.continue_original_contact_payment_inner(retained, None)
    }

    /// Narrow managed join: the native review's exact owning evidence is part
    /// of the one-use runtime grant. No new Confirm or replacement quote exists.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn continue_original_contact_payment_authorized(
        &self,
        retained: &RetainedCommand,
        selection: &crate::native_session_operation_review::RecoveredOperationSelection,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        self.managed_identity()?;
        self.continue_original_contact_payment_inner(retained, Some((selection, authorization)))
    }

    /// Obtain typed private owning evidence without changing the original or
    /// authorizing its continuation. Only the native facade publishes a view.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn review_original_contact_payment(
        &self,
        retained: &RetainedCommand,
    ) -> Result<crate::native_session_operation_review::RecoveredOperationEvidence> {
        self.managed_identity()?;
        let original = self.validate_original_contact_attempt(retained)?;
        use crate::pndr_api::Command;
        let fee_context = match &original {
            Command::Confirm { .. } => None,
            #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
            Command::Reserve { .. } | Command::Contribute { .. } => {
                Some(self.fee_recovery_context(retained)?)
            }
            _ => return Err(ClientError::Invalid),
        };
        let response = self.call_runtime(TypedRuntimeCommand::RecoveredOperationReview {
            command_id: original.command_id().ok_or(ClientError::Invalid)?.into(),
        })?;
        if response.status != ResponseStatus::Observed || response.error_code.is_some() {
            return Err(ClientError::RuntimeRefused);
        }
        let evidence = response.recovered_operation.ok_or(ClientError::Context)?;
        if !evidence.valid()
            || evidence.original != original
            || evidence.fee_context != fee_context
            || hex::encode(evidence.selection.request_sha256) != retained.request_sha256_hex()
        {
            return Err(ClientError::Context);
        }
        Ok(evidence)
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn continue_original_contact_payment_inner(
        &self,
        retained: &RetainedCommand,
        approved: Option<(
            &crate::native_session_operation_review::RecoveredOperationSelection,
            &WireAuthorization,
        )>,
    ) -> Result<RuntimeResponse> {
        let original = self.validate_original_contact_attempt(retained)?;
        let command_id = original.command_id().ok_or(ClientError::Invalid)?;
        #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
        let require_owner_hash = self.verify_managed_original_assignment(retained)?;
        #[cfg(not(all(target_os = "linux", feature = "wallet-accounts-candidate")))]
        let require_owner_hash = false;
        let (command, authorization) = match approved {
            Some((selection, wire)) => {
                if !selection.valid()
                    || selection.command_id != command_id
                    || hex::encode(selection.request_sha256) != retained.request_sha256_hex()
                    || !matches!(&original, crate::pndr_api::Command::Confirm { .. })
                {
                    return Err(ClientError::Context);
                }
                (
                    TypedRuntimeCommand::RecoveredOperationContinue {
                        selection: selection.clone(),
                    },
                    Some(wire),
                )
            }
            None => (
                TypedRuntimeCommand::ContactPayment {
                    operation: crate::pndr_api::Command::Continue {
                        command_id: command_id.into(),
                    },
                },
                None,
            ),
        };
        let response = self.managed_call(command, authorization)?;
        match &original {
            crate::pndr_api::Command::Confirm { .. }
            | crate::pndr_api::Command::Reserve { .. }
            | crate::pndr_api::Command::Contribute { .. } => {
                if !original_contact_reply_matches(
                    &response,
                    &original,
                    retained.request_sha256_hex(),
                    require_owner_hash,
                ) {
                    return Ok(unknown(Some(command_id)));
                }
            }
            _ if response
                .contact_payment
                .as_ref()
                .is_some_and(|data| !data.valid_for(&original))
                || matches!(
                    response.status,
                    ResponseStatus::Accepted | ResponseStatus::Observed
                ) && response.contact_payment.is_none() =>
            {
                return Err(ClientError::Context);
            }
            _ => {}
        }
        Ok(response)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn swap_roster(&self) -> Result<crate::native_swap_timeline::OwnerSwapRoster> {
        self.managed_identity()?;
        let response = self.call_runtime(TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Roster,
        })?;
        direct_disclosure_status(&response)?;
        let roster: crate::native_swap_timeline::OwnerSwapRoster =
            serde_json::from_value(response.swap.ok_or(ClientError::Context)?)
                .map_err(|_| ClientError::Context)?;
        if response.command_id.is_some() || !roster.valid() {
            return Err(ClientError::Context);
        }
        Ok(roster)
    }

    /// One page of authenticated client originals, including originals that
    /// were durably retained before their first possible owner dispatch.
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-send-candidate"
    ))]
    pub(crate) fn swap_original_roster(
        &self,
        after: Option<&str>,
    ) -> Result<(Vec<crate::native_swap_timeline::SwapOriginalHandle>, Option<String>)> {
        use crate::native_swap_timeline::{
            CecSwapAction, SwapOriginalHandle, SwapOriginalScope, SwapOriginalTransport,
        };
        use crate::swap_owner::Command as Swap;

        let (ids, next) = self.retained_request_page(after, 128)?;
        let mut originals = Vec::new();
        let decode_id = |hex: &str| cec_api::id(hex).map_err(|_| ClientError::Context);
        for id in ids {
            let retained = self.load(&id)?;
            let TypedRuntimeCommand::Swap { operation } = retained.command() else {
                continue;
            };
            let (command, action, scope) = match operation {
                Swap::Fund {
                    command_id,
                    approval_id_hex,
                    ..
                } => (
                    command_id,
                    CecSwapAction::Fund,
                    SwapOriginalScope::Approval {
                        approval: decode_id(approval_id_hex)?,
                    },
                ),
                Swap::ProtectiveClaim {
                    command_id,
                    trade_id_hex,
                    ..
                }
                | Swap::Refund {
                    command_id,
                    trade_id_hex,
                    ..
                } => (
                    command_id,
                    if matches!(operation, Swap::ProtectiveClaim { .. }) {
                        CecSwapAction::Claim
                    } else {
                        CecSwapAction::Refund
                    },
                    SwapOriginalScope::Trade {
                        trade: decode_id(trade_id_hex)?,
                    },
                ),
                _ => continue,
            };
            if command != &id {
                return Err(ClientError::Context);
            }
            let command = hex::decode(command)
                .ok()
                .and_then(|bytes| bytes.try_into().ok())
                .ok_or(ClientError::Context)?;
            let transport = match self.read_recorded_response(&retained) {
                Ok(None) => SwapOriginalTransport::Undispatched,
                Ok(Some(reply)) if reply.status == ResponseStatus::Unknown => {
                    SwapOriginalTransport::AttemptedUnknown
                }
                Ok(Some(reply)) => SwapOriginalTransport::ReplyObserved { status: reply.status },
                Err(ClientError::UnknownQueryOriginal) => SwapOriginalTransport::DispatchUncertain,
                Err(error) => return Err(error),
            };
            originals.push(SwapOriginalHandle {
                command,
                request_sha256: decode_id(retained.request_sha256_hex())?,
                action,
                scope,
                transport,
            });
        }
        self.check_live()?;
        Ok((originals, next))
    }

    /// Read exact retained swap facts through the selected protected host.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn swap_timeline(
        &self,
        trade: crate::Id,
    ) -> Result<crate::native_swap_timeline::SwapTimeline> {
        if self.managed.is_none() || trade == [0; 32] {
            return Err(ClientError::Authorization);
        }
        let response = self.call_runtime(TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Timeline {
                trade_id_hex: hex::encode(trade),
            },
        })?;
        match response.status {
            ResponseStatus::Observed => {
                let timeline: crate::native_swap_timeline::SwapTimeline =
                    serde_json::from_value(response.swap.ok_or(ClientError::Invalid)?)
                        .map_err(|_| ClientError::Invalid)?;
                if response.command_id.is_some() || !timeline.valid_for(trade) {
                    return Err(ClientError::Invalid);
                }
                Ok(timeline)
            }
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    /// Match the original canonical request in the protected owner. This read
    /// does not consult a cached delivery reply or reconcile private state.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn query_native_swap_original(
        &self,
        retained: &RetainedCommand,
    ) -> Result<RuntimeResponse> {
        use crate::native_swap_timeline::{CecSwapAction, NativeOriginalObservation};
        use crate::swap_owner::Command as Swap;

        if self.managed.is_none() {
            return Err(ClientError::Authorization);
        }
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let (command_id, action) = match current.command() {
            TypedRuntimeCommand::Swap {
                operation: Swap::Fund { command_id, .. },
            } => (command_id, CecSwapAction::Fund),
            TypedRuntimeCommand::Swap {
                operation: Swap::ProtectiveClaim { command_id, .. },
            } => (command_id, CecSwapAction::Claim),
            TypedRuntimeCommand::Swap {
                operation: Swap::Refund { command_id, .. },
            } => (command_id, CecSwapAction::Refund),
            _ => return Err(ClientError::Invalid),
        };
        let request_sha256_hex = current.request_sha256_hex();
        let response = self.call_runtime(TypedRuntimeCommand::Swap {
            operation: Swap::NativeOriginal {
                command_id: command_id.clone(),
                request_sha256_hex: request_sha256_hex.into(),
            },
        })?;
        if response.status == ResponseStatus::Observed {
            let observation: NativeOriginalObservation =
                serde_json::from_value(response.swap.clone().ok_or(ClientError::Invalid)?)
                    .map_err(|_| ClientError::Invalid)?;
            if response.command_id.as_deref() != Some(command_id.as_str())
                || response.error_code.is_some()
                || observation.original.action != action
                || !observation.valid_for(command_id, request_sha256_hex)
            {
                return Err(ClientError::Invalid);
            }
        } else if response.swap.is_some() || response.status == ResponseStatus::Accepted {
            return Err(ClientError::Invalid);
        }
        Ok(response)
    }

    /// Ask the selected resident owner to check an exact prospective action.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn review_native_swap_action(
        &self,
        request: crate::native_swap_action_review::Request,
    ) -> Result<crate::native_swap_action_review::Review> {
        if self.managed.is_none() || !request.valid() {
            return Err(ClientError::Authorization);
        }
        let response = self.call_runtime(TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::ReviewNativeAction { request: request.clone() },
        })?;
        direct_disclosure_status(&response)?;
        let review: crate::native_swap_action_review::Review =
            serde_json::from_value(response.swap.ok_or(ClientError::Context)?)
                .map_err(|_| ClientError::Context)?;
        if response.command_id.is_some()
            || review.request != request
            || review.fee_atoms != request.fee()
            || review.fee_atoms > review.fee_ceiling_atoms
            || review.role != review.fee_payer
        {
            return Err(ClientError::Context);
        }
        Ok(review)
    }

    /// Retain the complete owner-private swap request before its first delivery.
    /// Financial approvals use their stable command ID; an altered fee, trade,
    /// branch or preimage cannot replace the original retained bytes on reopen.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn retain_swap(&self, operation: crate::swap_owner::Command) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::Swap { operation })
    }

    /// Repeated financial taps observe the original ID. They never dispatch a
    /// replacement proof or automatically repeat an uncertain native release.
    /// Nonfinancial swap requests use deliver_once and cannot be auto-reissued.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn deliver_or_query_swap(&self, retained: &RetainedCommand) -> Result<RuntimeResponse> {
        if !matches!(
            &retained.record.request.command,
            TypedRuntimeCommand::Swap {
                operation: crate::swap_owner::Command::Fund { .. }
                    | crate::swap_owner::Command::Claim { .. }
                    | crate::swap_owner::Command::ProtectiveClaim { .. }
                    | crate::swap_owner::Command::Refund { .. }
            }
        ) {
            return Err(ClientError::Invalid);
        }
        match self.deliver_once(retained) {
            Err(ClientError::AlreadyAttempted) => self.query_original(retained),
            result => result,
        }
    }

    /// Retry a retained initial offer mutation by reading its exact original
    /// identity and digest. An UNKNOWN never authorizes replacement signing.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn deliver_or_query_offer(&self, retained: &RetainedCommand) -> Result<RuntimeResponse> {
        if !matches!(retained.command(), TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Offer { operation },
        } if operation.retained_mutation_id().is_some())
        {
            return Err(ClientError::Invalid);
        }
        match self.deliver_once(retained) {
            Err(ClientError::AlreadyAttempted) => self.query_original(retained),
            result => result,
        }
    }

    /// Explicitly repeat only the informational Abort read represented by an
    /// already attempted immutable request. This is a current observation, not
    /// recovery of a lost reply. The original UNKNOWN receipt stays unchanged.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn reobserve_retained_swap_abort(
        &self,
        retained: &RetainedCommand,
        expected_trade: &str,
    ) -> Result<RuntimeResponse> {
        self.reobserve_retained_swap_abort_inner(retained, expected_trade, None, &mut |_| {})
    }

    /// Same explicit observation, with the caller's already selected absolute
    /// parent. The callback captures only diagnostic DATA before validation can
    /// reject a reply; it grants no permission and never updates the old receipt.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn reobserve_retained_swap_abort_until(
        &self,
        retained: &RetainedCommand,
        expected_trade: &str,
        deadline: Instant,
        mut received: impl FnMut(&RuntimeResponse),
    ) -> Result<RuntimeResponse> {
        self.reobserve_retained_swap_abort_inner(
            retained,
            expected_trade,
            Some(deadline),
            &mut received,
        )
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn reobserve_retained_swap_abort_inner(
        &self,
        retained: &RetainedCommand,
        expected_trade: &str,
        deadline: Option<Instant>,
        received: &mut dyn FnMut(&RuntimeResponse),
    ) -> Result<RuntimeResponse> {
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::Swap {
            operation:
                crate::swap_owner::Command::External {
                    trade_id_hex,
                    operation: crate::swap_owner::ExternalCommand::Abort,
                },
        } = &current.record.request.command
        else {
            return Err(ClientError::Invalid);
        };
        if trade_id_hex != expected_trade
            || !cec_api::id(expected_trade).is_ok_and(|id| id != [0; 32])
        {
            return Err(ClientError::Context);
        }
        let receipt: ReceiptRecord = serde_json::from_slice(&read_private_file(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?)
        .map_err(|_| ClientError::Invalid)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
            || !matches!(receipt.phase, ReceiptPhase::DeliveryAttemptedUnknown)
            || receipt.response.status != ResponseStatus::Unknown
        {
            return Err(ClientError::Context);
        }
        let response = match deadline {
            Some(end) => runtime_ipc::call_until(&self.socket, current.record.request.command, end),
            None => runtime_ipc::call(&self.socket, current.record.request.command),
        }
        .map_err(|_| ClientError::UnknownQueryOriginal)?;
        received(&response);
        if response.command_id.is_some()
            || response.contact_payment.is_some()
            || response.payload.is_some()
            || response.received_spendability.is_some()
            || response.staking.is_some()
            || matches!(response.status, ResponseStatus::Accepted)
        {
            return Err(ClientError::Context);
        }
        if response.status == ResponseStatus::Observed
            && (response.error_code.is_some()
                || response.swap.as_ref().is_none_or(|swap| {
                    swap["trade_id_hex"].as_str() != Some(expected_trade)
                        || swap["abort_observation"]["financial_effects"] != false
                }))
        {
            return Err(ClientError::Context);
        }
        Ok(response)
    }

    /// Explicit continuation of an original attempted financial swap command.
    /// The durable request/receipt authenticate local continuity as DATA; only
    /// the owner actor can authenticate native outcome and authorize release.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn continue_original_swap(&self, retained: &RetainedCommand) -> Result<RuntimeResponse> {
        self.continue_original_swap_inner(retained, None)
    }

    /// The exact original request and attempted receipt remain DATA; this fresh
    /// native grant authorizes only its named Continue through the same checks.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn continue_original_swap_authorized(
        &self,
        retained: &RetainedCommand,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        self.managed_identity()?;
        self.continue_original_swap_inner(retained, Some(authorization))
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn continue_original_swap_inner(
        &self,
        retained: &RetainedCommand,
        authorization: Option<&WireAuthorization>,
    ) -> Result<RuntimeResponse> {
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::Swap {
            operation:
                crate::swap_owner::Command::Fund { command_id, .. }
                | crate::swap_owner::Command::Claim { command_id, .. }
                | crate::swap_owner::Command::ProtectiveClaim { command_id, .. }
                | crate::swap_owner::Command::Refund { command_id, .. },
        } = &current.record.request.command
        else {
            return Err(ClientError::Invalid);
        };
        if command_id != current.local_request_id() {
            return Err(ClientError::Context);
        }
        let receipt: ReceiptRecord = serde_json::from_slice(&self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?)
        .map_err(|_| ClientError::Invalid)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
        {
            return Err(ClientError::Context);
        }
        let response = self
            .managed_call(
                TypedRuntimeCommand::Swap {
                    operation: crate::swap_owner::Command::Continue {
                        command_id: command_id.clone(),
                    },
                },
                authorization,
            )
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        if matches!(
            response.status,
            ResponseStatus::Accepted | ResponseStatus::Observed
        ) && (response.swap.is_none() || response.command_id.as_deref() != Some(command_id))
        {
            return Err(ClientError::Context);
        }
        Ok(response)
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub fn new_contact_command_id(&self) -> Result<String> {
        self.check_live()?;
        random_id()
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub fn retain_payment_request(
        &self,
        command_id: String,
        root_hex: String,
        asset_hex: String,
        amount: u64,
        memo: String,
        valid_until: u64,
    ) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::CreateRequest {
                command_id,
                root_hex,
                asset_hex,
                amount,
                memo,
                valid_until,
            },
        })
    }

    /// Retain a portable fixed request before its first owner admission. Sharing
    /// later requires explicit ExportFixedRequest; creation sends no mailbox job.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn retain_fixed_payment_request(
        &self,
        command_id: String,
        payer_rule: crate::pndr_api::FixedPayerRule,
        asset_hex: String,
        amount: u64,
        memo: String,
        valid_until: u64,
    ) -> Result<RetainedCommand> {
        self.retain_fixed_request_with_policy(
            command_id, payer_rule, asset_hex, amount, memo, valid_until, None,
        )
    }

    /// The exact native receiving bundle reviewed by the issuer must still
    /// own this request when the actor admits it.
    #[cfg(feature = "pndr-send-candidate")]
    #[allow(clippy::too_many_arguments)]
    pub fn retain_fixed_request_with_policy(
        &self,
        command_id: String,
        payer_rule: crate::pndr_api::FixedPayerRule,
        asset_hex: String,
        amount: u64,
        memo: String,
        valid_until: u64,
        receiving_bundle_id_hex: Option<String>,
    ) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::CreateFixedRequest {
                command_id,
                payer_rule,
                asset_hex,
                amount,
                memo,
                valid_until,
                receiving_bundle_id_hex,
            },
        })
    }

    /// One bounded page of authenticated reconnect originals. File names only
    /// select candidates. The protected record supplies the exact intent.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub fn fixed_request_reconnect_page(
        &self,
        after: Option<&str>,
        limit: u16,
    ) -> Result<(Vec<RetainedCommand>, Option<String>)> {
        use crate::pndr_api::{Command, FIXED_REQUEST_PAGE_LIMIT};
        if !(1..=FIXED_REQUEST_PAGE_LIMIT).contains(&limit) {
            return Err(ClientError::Invalid);
        }
        let (ids, next) = self.retained_request_page(after, usize::from(limit))?;
        let mut originals = Vec::new();
        for id in ids {
            let retained = self.load(&id)?;
            if matches!(retained.command(), TypedRuntimeCommand::ContactPayment {
                operation: Command::CreateFixedRequest { command_id, .. },
            } if command_id == &id)
            {
                originals.push(retained);
            }
        }
        self.check_live()?;
        Ok((originals, next))
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn retained_request_page(
        &self,
        after: Option<&str>,
        limit: usize,
    ) -> Result<(std::collections::BTreeSet<String>, Option<String>)> {
        use crate::pndr_api::hex_id;
        self.managed_identity()?;
        private_directory(&self.state)?;
        if !after.is_none_or(|after| hex_id(after, 32)) {
            return Err(ClientError::Invalid);
        }
        let mut ids = std::collections::BTreeSet::new();
        let mut more = false;
        for entry in fs::read_dir(&self.state).map_err(|_| ClientError::Io)? {
            let name = entry.map_err(|_| ClientError::Io)?.file_name();
            let Some(id) = name.to_str().and_then(|name| name.strip_suffix(".request.json"))
                .filter(|id| hex_id(id, 32) && after.is_none_or(|after| *id > after))
            else {
                continue;
            };
            ids.insert(id.to_owned());
            if ids.len() > limit {
                ids.pop_last();
                more = true;
            }
        }
        let next = ids.last().filter(|_| more).cloned();
        Ok((ids, next))
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub fn fixed_request_reconnect(&self, id: &str) -> Result<Option<RetainedCommand>> {
        use crate::pndr_api::{Command, hex_id};
        self.managed_identity()?;
        private_directory(&self.state)?;
        if !hex_id(id, 32) {
            return Err(ClientError::Invalid);
        }
        match fs::symlink_metadata(self.request_path(id)?) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
            Err(_) => return Err(ClientError::Io),
            Ok(_) => (),
        }
        let retained = self.load(id)?;
        if !matches!(retained.command(), TypedRuntimeCommand::ContactPayment {
            operation: Command::CreateFixedRequest { command_id, .. },
        } if command_id == id)
        {
            return Err(ClientError::Context);
        }
        Ok(Some(retained))
    }

    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub fn fixed_request_delivery_evidence(
        &self,
        retained: &RetainedCommand,
    ) -> Result<OriginalDeliveryEvidence> {
        let current = self
            .fixed_request_reconnect(retained.local_request_id())?
            .ok_or(ClientError::Context)?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let locked = self.has_original_delivery_lock(retained.local_request_id())?;
        let evidence = match self.read_recorded_response(&current) {
            Ok(None) if !locked => OriginalDeliveryEvidence::RetainedUnattempted,
            Err(ClientError::UnknownQueryOriginal) if locked => OriginalDeliveryEvidence::AttemptLockOnly,
            Ok(Some(_)) if locked => OriginalDeliveryEvidence::AttemptReceipt,
            Ok(_) | Err(ClientError::UnknownQueryOriginal) => return Err(ClientError::Context),
            Err(error) => return Err(error),
        };
        self.check_live()?;
        Ok(evidence)
    }

    /// Explicitly reselect the same unsigned request original with fresh native
    /// consent. A durable signer dispatch remains UNKNOWN until its signed
    /// result exists and can never authorize another signature. The original
    /// client request, attempt and receipt stay unchanged by this continuation.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn retry_original_fixed_request_authorized(
        &self,
        retained: &RetainedCommand,
        authorization: &WireAuthorization,
    ) -> Result<RuntimeResponse> {
        use crate::pndr_api::{Command, FixedRequestState, Response};
        self.managed_identity()?;
        let current = self.load(retained.local_request_id())?;
        if current.request_sha256_hex() != retained.request_sha256_hex() {
            return Err(ClientError::Context);
        }
        let TypedRuntimeCommand::ContactPayment {
            operation: original @ Command::CreateFixedRequest { command_id, .. },
        } = current.command()
        else {
            return Err(ClientError::Invalid);
        };
        if command_id != current.local_request_id() {
            return Err(ClientError::Context);
        }
        // A caller cannot use this method as another initial-delivery path.
        // The initial durable attempted receipt must already own this command.
        let receipt: ReceiptRecord = serde_json::from_slice(&self.read_record(
            &self.receipt_path(current.local_request_id())?,
            RECORD_BYTES,
        )?)
        .map_err(|_| ClientError::Invalid)?;
        if receipt.schema != RECEIPT_SCHEMA
            || receipt.local_request_id != current.local_request_id()
            || receipt.request_sha256_hex != current.request_sha256_hex()
            || !receipt.response.valid_for(current.command())
            || matches!(receipt.phase, ReceiptPhase::DeliveryAttemptedUnknown)
                != (receipt.response.status == ResponseStatus::Unknown)
        {
            return Err(ClientError::Context);
        }
        let observation = self.query_original(&current)?;
        if observation.status != ResponseStatus::Observed
            || observation.error_code.is_some()
            || observation.command_id.as_deref() != Some(command_id)
        {
            return Err(ClientError::UnknownQueryOriginal);
        }
        let Some(Response::FixedRequest { request }) = observation.contact_payment.as_ref() else {
            return Err(ClientError::Context);
        };
        match request.state {
            FixedRequestState::Retained => return Ok(observation),
            FixedRequestState::SigningUnknown => return Err(ClientError::UnknownQueryOriginal),
            FixedRequestState::Pending => (),
        }
        if !observation
            .contact_payment
            .as_ref()
            .is_some_and(|data| data.valid_for(original))
        {
            return Err(ClientError::Context);
        }
        // managed_call checks the live native session, exact one-use command
        // grant and current chain context immediately before IPC dispatch.
        let response = self.managed_call(current.command().clone(), Some(authorization))?;
        if !response.valid_for(current.command()) {
            return Err(ClientError::Context);
        }
        Ok(response)
    }

    /// Ordinary repeated taps query the original operation. A discarded or
    /// missing reply never manufactures another ID or a replacement send.
    /// The current query protocol has no distinct authenticated "never admitted"
    /// result: Unknown may still describe an incomplete or unobserved original.
    /// Consequently this helper does not resend an attempted command after an
    /// unknown query, even when the first delivery might not have reached it.
    #[cfg(feature = "pndr-send-candidate")]
    pub fn deliver_or_query_contact_payment(
        &self,
        retained: &RetainedCommand,
    ) -> Result<RuntimeResponse> {
        if !matches!(
            &retained.record.request.command,
            TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Confirm { .. }
                    | crate::pndr_api::Command::Supply { .. }
                    | crate::pndr_api::Command::Contribute { .. }
                    | crate::pndr_api::Command::Reserve { .. }
                    | crate::pndr_api::Command::CreateRequest { .. }
                    | crate::pndr_api::Command::CreateFixedRequest { .. }
            }
        ) {
            return Err(ClientError::Invalid);
        }
        match self.deliver_once(retained) {
            Err(ClientError::AlreadyAttempted) => self.query_original(retained),
            result => result,
        }
    }

    /// The daemon queues genuine bounded download/verification/scan work.
    /// Acceptance never means the requested target is verified or spendable.
    pub fn sync(&self) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::Sync)
    }
    pub fn received_spendability(&self, tx_id_hex: &str) -> Result<ReceivedSpendabilityPayload> {
        let response = self
            .call_runtime(TypedRuntimeCommand::ReceivedSpendability {
                tx_id_hex: tx_id_hex.into(),
            })
            .map_err(|_| ClientError::UnknownQueryOriginal)?;
        match response.status {
            ResponseStatus::Observed => response
                .received_spendability
                .filter(ReceivedSpendabilityPayload::valid)
                .ok_or(ClientError::Invalid),
            ResponseStatus::Deferred => Err(ClientError::Deferred),
            ResponseStatus::Unknown => Err(ClientError::UnknownQueryOriginal),
            _ => Err(ClientError::RuntimeRefused),
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    pub fn disclosure_preview(
        &self,
        selector: crate::pndr_disclosure::DisclosureSelector,
    ) -> Result<crate::pndr_disclosure::DisclosurePreview> {
        let mut response =
            self.call_runtime(TypedRuntimeCommand::DisclosurePreview { selector })?;
        direct_disclosure_status(&response)?;
        response
            .disclosure_preview
            .take()
            .ok_or(ClientError::Context)
    }
    #[cfg(feature = "pndr-send-candidate")]
    pub fn disclosure_export(
        &self,
        selector: crate::pndr_disclosure::DisclosureSelector,
        preview_digest: [u8; 32],
        destination: &Path,
    ) -> Result<()> {
        self.check_live()?;
        if self.managed.is_some() {
            return Err(ClientError::Authorization);
        }
        match &self.protection {
            Some(p) => disclosure_export_protected(
                &self.socket,
                selector,
                preview_digest,
                destination,
                p.clone(),
            ),
            None => disclosure_export(&self.socket, selector, preview_digest, destination),
        }
    }
    pub fn pause(&self) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::Pause)
    }
    pub fn resume(&self) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::Resume)
    }
    pub fn stop(&self) -> Result<RetainedCommand> {
        self.retain(TypedRuntimeCommand::Stop)
    }

    /// Cleanup remains available after revocation, with no private disk reads.
    pub fn emergency_stop(&self) -> Result<RuntimeResponse> {
        self.call_runtime(TypedRuntimeCommand::Stop)
    }
}

#[cfg(all(test, target_os = "linux", feature = "wallet-accounts-candidate"))]
pub(crate) fn test_network_route_grants(switch: impl FnOnce()) {
    tests::network_route_grant_harness(switch)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::runtime_ipc::UnixServer;
    use std::os::unix::ffi::OsStrExt;
    use std::sync::Arc;
    use std::sync::atomic::{AtomicU64, Ordering};

    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Fixture {
        directory: PathBuf,
        dev: u64,
        ino: u64,
    }
    impl Fixture {
        fn new() -> Self {
            let directory = std::env::temp_dir().join(format!(
                "cec-runtime-client-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            assert!(fs::create_dir(&directory).is_ok());
            assert!(fs::set_permissions(&directory, Permissions::from_mode(0o700)).is_ok());
            let state = directory.join("state");
            assert!(fs::create_dir(&state).is_ok());
            assert!(fs::set_permissions(state, Permissions::from_mode(0o700)).is_ok());
            let metadata = fs::symlink_metadata(&directory).expect("fixture metadata");
            Self {
                directory,
                dev: metadata.dev(),
                ino: metadata.ino(),
            }
        }
        fn socket(&self) -> PathBuf {
            self.directory.join("runtime.sock")
        }
        fn client(&self) -> RuntimeClient {
            RuntimeClient::open(&self.socket(), &self.directory.join("state"))
                .expect("private client")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            if std::thread::panicking() {
                return;
            }
            if let Ok(metadata) = fs::symlink_metadata(&self.directory) {
                if metadata.uid() == owner()
                    && metadata.is_dir()
                    && metadata.dev() == self.dev
                    && metadata.ino() == self.ino
                {
                    let _ = fs::remove_dir_all(&self.directory);
                }
            }
        }
    }
    fn protected_key(fixture: &Fixture) -> crate::protected_records::SelectedRecordKey {
        crate::protected_records::SelectedRecordKey::from_persisted(
            [71; 32],
            [72; 32],
            [73; 32],
            [74; 32],
            &fixture.directory,
        )
        .unwrap()
    }
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn route_binding(tag: u8) -> crate::wallet_accounts::AccountBinding {
        let context = crate::wallet_accounts::AccountContext {
            network: [tag; 32],
            configuration: [tag + 1; 32],
            profile: [tag + 2; 32],
            genesis: [tag + 3; 32],
        };
        crate::wallet_accounts::AccountBinding {
            backend: cec_wallet_catalog::BackendReference {
                opaque_id: [tag + 4; 32],
                version: 1,
                genesis: context.genesis,
                configuration: context.configuration,
                profile: context.profile,
            },
            context,
        }
    }
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn route_confirmation(binding: &crate::wallet_accounts::AccountBinding) -> TypedRuntimeCommand {
        use crate::pndr_api::{Command, PaymentLeg, Quote, QuoteLeg, ServiceAllowance};
        let quote = Quote {
            admission: None,
            quote_id: "22".repeat(32),
            legs: vec![QuoteLeg {
                payment: PaymentLeg {
                    root_hex: "11".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 7,
                },
                bundle_id_hex: "33".repeat(32),
                policy_commitment_hex: "44".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            network_hex: hex::encode(binding.context.network),
            config_hex: hex::encode(binding.context.configuration),
            profile_hex: hex::encode(binding.context.profile),
            genesis_hex: hex::encode(binding.context.genesis),
            fee: 1,
            memo: "S11 NOT_DISPATCHED private intent".into(),
            request_id: None,
            valid_until: 100,
            service_allowance: ServiceAllowance::Covered,
        };
        assert!(quote.valid());
        TypedRuntimeCommand::ContactPayment {
            operation: Command::Confirm {
                command_id: "55".repeat(16),
                quote,
            },
        }
    }

    #[test]
    #[cfg(all(
        target_os = "linux",
        feature = "wallet-accounts-candidate",
        feature = "pndr-local-network-candidate"
    ))]
    fn recovered_confirmation_reopens_original_and_guards_incomplete_request() {
        let fixture = Fixture::new();
        let open = || {
            let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
            let session = authority
                .open_session_if(&authority.authentication_stamp().unwrap())
                .unwrap();
            let client = RuntimeClient::open_protected_managed(
                &fixture.socket(),
                &fixture.directory.join("state"),
                protected_key(&fixture),
                authority.clone(),
                session.clone(),
            )
            .unwrap();
            (client, authority, session)
        };
        let command = route_confirmation(&route_binding(10));
        let original = command.command_id().unwrap().to_owned();
        let (client, authority, session) = open();
        assert!(
            client.recovered_contact_confirmation(&original).unwrap().is_none()
        );
        let preview = authority.preview_runtime(&session, &command).unwrap();
        let grant = authority.approve_ordinary(&session, &preview).unwrap();
        let retained = client.retain(command).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let request_path = client.request_file(&retained).unwrap();
        let listener = std::os::unix::net::UnixListener::bind(fixture.socket()).unwrap();
        fs::set_permissions(fixture.socket(), Permissions::from_mode(0o600)).unwrap();
        let response = client
            .deliver_recovered_contact_authorized(&retained, &grant, || false)
            .unwrap();
        assert!(response.status == ResponseStatus::Unknown);
        assert_eq!(client.financial_dispatch_counts(), (1, 0));
        listener.set_nonblocking(true).unwrap();
        let (mut connection, _) = listener.accept().unwrap();
        assert_eq!(connection.read(&mut [0u8]).unwrap(), 0);
        let receipt = fs::read(&receipt_path).unwrap();
        drop(client);
        authority.revoke();

        let (cold, _, _) = open();
        let reloaded = cold
            .recovered_contact_confirmation(&original)
            .unwrap()
            .unwrap();
        assert_eq!(reloaded.request_sha256_hex(), retained.request_sha256_hex());
        assert!(cold.recorded_response(&reloaded).unwrap().unwrap().status == ResponseStatus::Unknown);
        assert_eq!(fs::read(receipt_path).unwrap(), receipt);
        assert_eq!(cold.financial_dispatch_counts(), (0, 0));

        fs::rename(&request_path, request_path.with_extension("held")).unwrap();
        assert!(cold.recovered_contact_confirmation(&original).is_err());
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn s02_retained_payment_cold_check_preserves_exact_attempt_boundary() {
        const CHILD_ROOT: &str = "CEC_S02_TEST_COLD_HANDOFF_ROOT";
        const ACCOUNT: crate::Id = [91; 32];
        let binding = route_binding(10);
        let draft = [92; 32];
        let revision = [93; 32];
        let id = crate::native_send_planning::draft_original_id(ACCOUNT, draft, revision);
        let successor =
            crate::native_send_planning::draft_original_id(ACCOUNT, draft, [94; 32]);
        let TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Confirm { quote, .. },
        } = route_confirmation(&binding)
        else {
            unreachable!("the fixture has a Confirm command");
        };
        let command = |command_id: &str| TypedRuntimeCommand::ContactPayment {
            operation: crate::pndr_api::Command::Confirm {
                command_id: command_id.to_owned(),
                quote: quote.clone(),
            },
        };
        let open = |root: &Path| {
            let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
            let session = authority
                .open_session_if(&authority.authentication_stamp().unwrap())
                .unwrap();
            let key =
                crate::protected_records::SelectedRecordKey::from_persisted(
                    [71; 32], [72; 32], [73; 32], [74; 32], root,
                )
                .unwrap();
            Arc::new(
                RuntimeClient::open_protected_managed(
                    &root.join("runtime.sock"),
                    &root.join("state"),
                    key,
                    authority,
                    session,
                )
                .unwrap(),
            )
        };
        let verify = |client: Arc<RuntimeClient>| {
            assert!(client.check_original_route_exists(&id).unwrap());
            assert!(!client.check_original_route_exists(&successor).unwrap());
            let exact = client.load_original_route(&binding, ACCOUNT, &id).unwrap();
            let retained = exact.load_original().unwrap();
            assert_eq!(exact.local_request_id(), id);
            assert_eq!(retained.request_sha256_hex(), exact.request_sha256_hex());
            assert_eq!(encode(retained.command()).unwrap(), encode(&command(&id)).unwrap());
            assert_eq!(
                exact.delivery_evidence().unwrap(),
                OriginalDeliveryEvidence::RetainedUnattempted
            );
            assert!(exact.recorded_response_with_client(&client).unwrap().is_none());
            assert!(matches!(
                client.deliver_once(&retained),
                Err(ClientError::Authorization)
            ));
            assert!(!client.receipt_path(&id).unwrap().exists());
            assert!(!client.has_original_delivery_lock(&id).unwrap());
        };
        if let Some(path) = std::env::var_os(CHILD_ROOT) {
            let client = open(Path::new(&path));
            let (ids, complete) = client.activity_local_original_ids().unwrap();
            assert!(complete && ids.contains(&id));
            verify(client);
            return;
        }
        let fixture = Fixture::new();
        let client = open(&fixture.directory);
        assert!(!client.check_original_route_exists(&id).unwrap());

        // A known exact request with no owning route cannot prove absence.
        client.retain(command(&successor)).unwrap();
        assert!(matches!(
            client.check_original_route_exists(&successor),
            Err(ClientError::Context)
        ));
        fs::remove_file(client.request_path(&successor).unwrap()).unwrap();

        INTERRUPT_ORIGINAL_ROUTE.with(|fault| fault.set(true));
        assert!(matches!(
            client.retain_bound(&binding, ACCOUNT, command(&id)),
            Err(ClientError::Io)
        ));
        assert!(!client.request_path(&id).unwrap().exists());
        let path = client.original_route_path(&id).unwrap();
        let original = fs::read(&path).unwrap();
        drop(client);
        let output = std::process::Command::new(std::env::current_exe().unwrap())
            .args([
                "--exact",
                "runtime_client::tests::s02_retained_payment_cold_check_preserves_exact_attempt_boundary",
            ])
            .env(CHILD_ROOT, &fixture.directory)
            .output()
            .unwrap();
        assert!(output.status.success() && String::from_utf8_lossy(&output.stdout).contains("1 passed"));
        assert_eq!(fs::read(&path).unwrap(), original);
        assert!(!fixture.directory.join("runtime.sock").exists());
        verify(open(&fixture.directory));
    }

    /// Focused existing managed-authority harness, also called around the real
    /// NativeNetwork selector by its owning test. No Confirm crosses IPC.
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    pub(super) fn network_route_grant_harness(switch: impl FnOnce()) {
        use std::os::unix::net::UnixListener;
        let a = Fixture::new();
        let b = Fixture::new();
        let authority_a = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session_a = authority_a
            .open_session_if(&authority_a.authentication_stamp().unwrap())
            .unwrap();
        let authority_b = InteractiveAuthority::new([83; 32], true, [84; 32]).unwrap();
        let session_b = authority_b
            .open_session_if(&authority_b.authentication_stamp().unwrap())
            .unwrap();
        let client_a = Arc::new(
            RuntimeClient::open_protected_managed(
                &a.socket(),
                &a.directory.join("state"),
                protected_key(&a),
                authority_a.clone(),
                session_a.clone(),
            )
            .unwrap(),
        );
        let client_b = Arc::new(
            RuntimeClient::open_protected_managed(
                &b.socket(),
                &b.directory.join("state"),
                protected_key(&b),
                authority_b.clone(),
                session_b.clone(),
            )
            .unwrap(),
        );
        let binding_a = route_binding(10);
        let command = route_confirmation(&binding_a);
        let route = client_a
            .retain_bound(&binding_a, [91; 32], command.clone())
            .unwrap();
        let retained = route.load_original().unwrap();
        let request_path = client_a.request_file(&retained).unwrap();
        let receipt_path = client_a.receipt_file(&retained).unwrap();
        let original = fs::read(&request_path).unwrap();
        let adjunct = fs::read(
            client_a
                .original_route_path(route.local_request_id())
                .unwrap(),
        )
        .unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&original).is_err());
        assert!(serde_json::from_slice::<serde_json::Value>(&adjunct).is_err());
        let preview = authority_a.preview_runtime(&session_a, &command).unwrap();
        let grant_a = authority_a.approve_ordinary(&session_a, &preview).unwrap();
        switch();
        // Display changes preserve exact owning authority, expiry and identity.
        authority_a.check_runtime_grant(&grant_a, &command).unwrap();
        assert!(authority_b.check_runtime_grant(&grant_a, &command).is_err());
        let grant_b = authority_b
            .approve_ordinary(
                &session_b,
                &authority_b.preview_runtime(&session_b, &command).unwrap(),
            )
            .unwrap();
        assert!(matches!(
            route.deliver_with_client(&client_a, &grant_b),
            Err(ClientError::Authorization)
        ));
        let wrong_sink = UnixListener::bind(b.socket()).unwrap();
        fs::set_permissions(b.socket(), Permissions::from_mode(0o600)).unwrap();
        wrong_sink.set_nonblocking(true).unwrap();
        assert!(matches!(
            route.deliver_with_client(&client_b, &grant_a),
            Err(ClientError::Context)
        ));
        assert!(matches!(
            route.query_with_client(&client_b),
            Err(ClientError::Context)
        ));
        assert!(
            matches!(wrong_sink.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock)
        );
        assert!(!receipt_path.exists());
        assert!(
            !client_a
                .state
                .join(format!("{}.delivery.lock", route.local_request_id()))
                .exists()
        );
        // Bounded byte sink observes production route dispatch of Query only.
        let sink = UnixListener::bind(a.socket()).unwrap();
        fs::set_permissions(a.socket(), Permissions::from_mode(0o600)).unwrap();
        let expected = route.local_request_id().to_owned();
        let observed = std::thread::spawn(move || {
            let (mut stream, _) = sink.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let length = u32::from_be_bytes(length) as usize;
            assert!(length <= runtime_ipc::MAX_FRAME);
            let mut bytes = vec![0; length];
            stream.read_exact(&mut bytes).unwrap();
            let value: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
            let request =
                runtime_ipc::decode_request(&serde_json::to_vec(&value["request"]).unwrap())
                    .unwrap();
            assert!(
                matches!(request.command, TypedRuntimeCommand::ContactPayment {
                operation: crate::pndr_api::Command::Query { command_id }
            } if command_id == expected)
            );
        });
        let _routing_only = route.query_original();
        observed.join().unwrap();
        assert_eq!(fs::read(&request_path).unwrap(), original);
        assert_eq!(
            fs::read(
                client_a
                    .original_route_path(route.local_request_id())
                    .unwrap()
            )
            .unwrap(),
            adjunct
        );
        assert!(!receipt_path.exists()); // NOT_DISPATCHED Confirm, no live UNKNOWN.
        authority_a.check_runtime_grant(&grant_a, &command).unwrap();
        authority_a.revoke(); // Genuine Lock revocation wins.
        assert!(authority_a.check_runtime_grant(&grant_a, &command).is_err());
        assert!(route.load_original().is_err());
        assert!(route.deliver_once_authorized(&grant_a).is_err());
    }
    #[test]
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn original_route_refuses_wrong_client_and_preserves_managed_grants() {
        network_route_grant_harness(|| {});
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn original_reserve_route_keeps_its_disposition_and_full_owner_hash() {
        use crate::pndr_api::*;

        let fixture = Fixture::new();
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let open = || {
            Arc::new(
                RuntimeClient::open_protected_managed(
                    &fixture.socket(),
                    &fixture.directory.join("state"),
                    protected_key(&fixture),
                    authority.clone(),
                    session.clone(),
                )
                .unwrap(),
            )
        };
        let binding = route_binding(10);
        let confirm = route_confirmation(&binding);
        let TypedRuntimeCommand::ContactPayment {
            operation: Command::Confirm { command_id, quote },
        } = &confirm
        else {
            panic!("expected Confirm");
        };
        let reserve = TypedRuntimeCommand::ContactPayment {
            operation: Command::Reserve {
                command_id: command_id.clone(),
                quote: quote.clone(),
            },
        };
        let client = open();
        let original = client
            .retain_bound(&binding, [91; 32], reserve.clone())
            .unwrap();
        let expected_hash = original.request_sha256_hex().to_owned();
        assert!(matches!(
            client.retain_bound(&binding, [91; 32], confirm.clone()),
            Err(ClientError::Context)
        ));
        let alternate_state = fixture.directory.join("alternate-state");
        fs::create_dir(&alternate_state).unwrap();
        fs::set_permissions(&alternate_state, Permissions::from_mode(0o700)).unwrap();
        let alternate = Arc::new(
            RuntimeClient::open_protected_managed(
                &fixture.socket(),
                &alternate_state,
                protected_key(&fixture),
                authority.clone(),
                session.clone(),
            )
            .unwrap(),
        );
        assert!(matches!(
            alternate.retain_bound(&binding, [91; 32], confirm.clone()),
            Err(ClientError::Context)
        ));
        assert!(
            alternate
                .load_original_route(&binding, [91; 32], command_id)
                .is_err()
        );
        drop(original);
        drop(client);

        let client = open();
        let reopened = client
            .load_original_route(&binding, [91; 32], command_id)
            .unwrap();
        assert_eq!(
            encode(reopened.load_original().unwrap().command()).unwrap(),
            encode(&reserve).unwrap()
        );
        assert!(
            reopened
                .recorded_response_with_client(&client)
                .unwrap()
                .is_none()
        );

        let wrong_hash = hash(
            &encode(&RuntimeRequest {
                schema: runtime_ipc::SCHEMA.into(),
                command: confirm.clone(),
            })
            .unwrap(),
        );
        assert_ne!(wrong_hash, expected_hash);
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server =
            UnixServer::bind_authorized(&fixture.socket(), channels, Some(authority.clone()))
                .unwrap();
        let (command_id, quote) = (command_id.clone(), quote.clone());
        let actor = std::thread::spawn(move || {
            let first = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(
                first.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Reserve { command_id: seen, .. },
                } if seen == command_id
            ));
            let mut incomplete_ack = RuntimeResponse::new(ResponseStatus::Accepted);
            incomplete_ack.command_id = Some(command_id.clone());
            first.reply.send(incomplete_ack).unwrap();
            for hash in [Some(wrong_hash), None, Some(expected_hash)] {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(
                    message.command,
                    TypedRuntimeCommand::ContactPayment {
                        operation: Command::Query { command_id: queried },
                    } if queried == command_id
                ));
                // Transport DATA at the actual request/response boundary.
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = Some(command_id.clone());
                response.contact_payment = Some(Response::Operation {
                    operation: ActivityItem {
                        activity_id: format!("outgoing:{command_id}"),
                        direction: ActivityDirection::Outgoing,
                        command_id: Some(command_id.clone()),
                        original_request_sha256_hex: hash,
                        sender_identity: SenderIdentity::Unverified,
                        transaction_id_hex: None,
                        legs: quote.payments(),
                        supply: None,
                        contribution: None,
                        reserve_only: true,
                        fee: Some(quote.fee),
                        request_id: quote.request_id.clone(),
                        financial: FinancialState::IntentRetained,
                        delivery: DeliveryState::NotDispatched,
                        protection: ProtectionState::NotEstablished,
                        initial_protection: InitialProtection::NotEstablished,
                        display: DisplayState::WaitingToConnect,
                        freshness: Freshness::Current,
                        verified_height: 1,
                    },
                });
                message.reply.send(response).unwrap();
            }
        });
        let approval = authority
            .approve_ordinary(
                &session,
                &authority.preview_runtime(&session, &reserve).unwrap(),
            )
            .unwrap();
        assert!(
            reopened.deliver_once_authorized(&approval).unwrap().status == ResponseStatus::Unknown
        );
        for _ in 0..2 {
            assert!(matches!(
                reopened.query_original(),
                Err(ClientError::Context)
            ));
        }
        assert!(reopened.query_original().unwrap().status == ResponseStatus::Observed);
        actor.join().unwrap();
        assert!(
            reopened
                .recorded_response_with_client(&client)
                .unwrap()
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
    }

    #[test]
    #[cfg(all(target_os = "linux", feature = "wallet-accounts-candidate"))]
    fn original_route_cold_reopen_refuses_rebinding_and_legacy_backfill() {
        let fixture = Fixture::new();
        let key = protected_key(&fixture);
        let state = fixture.directory.join("state");
        let client = Arc::new(
            RuntimeClient::open_protected(&fixture.socket(), &state, key.clone()).unwrap(),
        );
        let binding = route_binding(10);
        let command = route_confirmation(&binding);
        let id = command.command_id().unwrap().to_owned();
        // Interrupt at the real cut: immutable route published, request not yet
        // retained. Reopening can finish only this exact original command.
        INTERRUPT_ORIGINAL_ROUTE.with(|fault| fault.set(true));
        assert!(matches!(
            client.retain_bound(&binding, [91; 32], command.clone()),
            Err(ClientError::Io)
        ));
        assert!(client.original_route_path(&id).unwrap().exists());
        assert!(!client.request_path(&id).unwrap().exists());
        drop(client);
        let reopened =
            Arc::new(RuntimeClient::open_protected(&fixture.socket(), &state, key).unwrap());
        let pending = reopened
            .load_original_route(&binding, [91; 32], &id)
            .unwrap();
        assert_eq!(
            encode(pending.load_original().unwrap().command()).unwrap(),
            encode(&command).unwrap()
        );
        assert!(!reopened.request_path(&id).unwrap().exists());
        let reconciled = reopened.retain_bound(&binding, [91; 32], command).unwrap();
        assert!(reconciled.context() == binding.context);
        let restored = reconciled.load_original().unwrap();
        assert_eq!(restored.local_request_id(), id);
        assert!(
            reopened
                .load_original_route(&route_binding(20), [91; 32], &id)
                .is_err()
        );
        assert!(
            reopened
                .load_original_route(&binding, [92; 32], &id)
                .is_err()
        );
        assert!(reconciled.query_original().is_err()); // Offline data grants no IPC.
        let route_path = reopened.original_route_path(&id).unwrap();
        fs::remove_file(&route_path).unwrap();
        assert!(
            reopened
                .load_original_route(&binding, [91; 32], &id)
                .is_err()
        );
        assert!(
            reopened
                .retain_bound(&binding, [91; 32], route_confirmation(&binding))
                .is_err()
        );
        assert!(!route_path.exists());
    }
    #[test]
    fn managed_client_requires_exact_approval_and_revokes_private_boundaries() {
        let fixture = Fixture::new();
        let key = protected_key(&fixture);
        let state = fixture.directory.join("state");
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let stamp = authority.authentication_stamp().unwrap();
        let session = authority.open_session_if(&stamp).unwrap();
        let client = RuntimeClient::open_protected_managed(
            &fixture.socket(),
            &state,
            key.clone(),
            authority.clone(),
            session.clone(),
        )
        .unwrap();
        let retained = client.pause().unwrap();
        let canonical = encode(&retained.record.request).unwrap();
        let request_path = client.request_file(&retained).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let original = fs::read(&request_path).unwrap();
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::Authorization)
        ));
        assert!(!receipt_path.exists());
        assert!(
            !state
                .join(format!("{}.delivery.lock", retained.local_request_id()))
                .exists()
        );
        let wrong_preview = authority
            .preview_runtime(&session, &TypedRuntimeCommand::Resume)
            .unwrap();
        let wrong = authority
            .approve_ordinary(&session, &wrong_preview)
            .unwrap();
        assert!(matches!(
            client.deliver_once_authorized(&retained, &wrong),
            Err(ClientError::Authorization)
        ));
        assert!(!receipt_path.exists());
        let preview = authority
            .preview_runtime(&session, retained.command())
            .unwrap();
        let wire = authority.approve_ordinary(&session, &preview).unwrap();
        let result = OperatorResult::before_delivery(&client, &retained).unwrap();
        let output_path = fixture.directory.join("managed-result");
        let output = client.reserve_output(&output_path, &result).unwrap();
        let output_before = fs::read(&output_path).unwrap();
        // Missing IPC still retains the original exact UNKNOWN before dispatch.
        assert!(matches!(
            client
                .deliver_once_authorized(&retained, &wire)
                .unwrap()
                .status,
            ResponseStatus::Unknown
        ));
        assert_eq!(fs::read(&request_path).unwrap(), original);
        assert_eq!(encode(&retained.record.request).unwrap(), canonical);
        let receipt_before = fs::read(&receipt_path).unwrap();
        authority.revoke();
        assert!(matches!(client.pause(), Err(ClientError::Authorization)));
        assert!(matches!(
            client.load(retained.local_request_id()),
            Err(ClientError::Authorization)
        ));
        assert!(client.status().is_err());
        assert!(client.query_original(&retained).is_err());
        assert!(matches!(
            output.finish(&result),
            Err(ClientError::Authorization)
        ));
        assert_eq!(fs::read(&output_path).unwrap(), output_before);
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
        assert_eq!(fs::read(&request_path).unwrap(), original);
        let stamp = authority.authentication_stamp().unwrap();
        let fresh = authority.open_session_if(&stamp).unwrap();
        let reopened =
            RuntimeClient::open_protected_managed(&fixture.socket(), &state, key, authority, fresh)
                .unwrap();
        assert_eq!(
            reopened
                .load(retained.local_request_id())
                .unwrap()
                .request_sha256_hex(),
            retained.request_sha256_hex()
        );
        assert!(client.load(retained.local_request_id()).is_err());
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
    }

    #[test]
    fn protected_client_unknown_reopen_retains_inner_original_and_refuses_missing_receipt_redelivery()
     {
        let fixture = Fixture::new();
        let key = protected_key(&fixture);
        let state = fixture.directory.join("state");
        let client = RuntimeClient::open_protected(&fixture.socket(), &state, key.clone()).unwrap();
        #[cfg(feature = "pndr-send-candidate")]
        let action = TypedRuntimeCommand::Swap {
            operation: crate::swap_owner::Command::Refund {
                admission: None,
                command_id: "ab".repeat(16),
                trade_id_hex: "11".repeat(32),
                fee: 7,
            },
        };
        #[cfg(not(feature = "pndr-send-candidate"))]
        let action = command();
        let retained = client.retain(action).unwrap();
        let raw = fs::read(client.request_file(&retained).unwrap()).unwrap();
        assert!(serde_json::from_slice::<serde_json::Value>(&raw).is_err());
        assert!(client.recorded_response(&retained).unwrap().is_none());
        let response = client.deliver_once(&retained).unwrap();
        assert!(matches!(response.status, ResponseStatus::Unknown));
        let receipt_path = client.receipt_file(&retained).unwrap();
        let receipt_bytes = fs::read(&receipt_path).unwrap();
        let reopened = RuntimeClient::open_protected(&fixture.socket(), &state, key).unwrap();
        let original = reopened.load(retained.local_request_id()).unwrap();
        assert_eq!(original.request_sha256_hex(), retained.request_sha256_hex());
        assert!(matches!(
            reopened
                .recorded_response(&original)
                .unwrap()
                .unwrap()
                .status,
            ResponseStatus::Unknown
        ));
        assert!(matches!(
            reopened.deliver_once(&original),
            Err(ClientError::AlreadyAttempted)
        ));
        // Actual IPC lookup asks only the saved original ID and doesn't mutate UNKNOWN.
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let expected = retained.command_id().unwrap().to_owned();
        let peer = std::thread::spawn(move || {
            let request = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(&request.command, TypedRuntimeCommand::CommandStatus { command_id } if command_id==&expected)
            );
            request.reply.send(unknown(Some(&expected))).unwrap();
        });
        assert!(matches!(
            reopened.query_original(&original).unwrap().status,
            ResponseStatus::Unknown
        ));
        peer.join().unwrap();
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
        fs::remove_file(&receipt_path).unwrap();
        assert!(matches!(
            reopened.recorded_response(&original),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert!(matches!(
            reopened.deliver_once(&original),
            Err(ClientError::AlreadyAttempted)
        ));
        let wrong = crate::protected_records::SelectedRecordKey::from_persisted(
            [75; 32],
            [72; 32],
            [73; 32],
            [74; 32],
            &fixture.directory,
        )
        .unwrap();
        assert!(RuntimeClient::open_protected(&fixture.socket(), &state, wrong).is_err());
    }
    #[test]
    fn protected_operator_reservation_retains_unknown_and_owns_original_inode() {
        let fixture = Fixture::new();
        let key = protected_key(&fixture);
        let client = RuntimeClient::open_protected(
            &fixture.socket(),
            &fixture.directory.join("state"),
            key.clone(),
        )
        .unwrap();
        let retained = client.retain(command()).unwrap();
        let result = OperatorResult::before_delivery(&client, &retained).unwrap();
        let success_path = fixture.directory.join("completed-operator");
        PrivateOutput::reserve_protected(&success_path, &result, key.clone())
            .unwrap()
            .finish(&result)
            .unwrap();
        let completed = key
            .open(
                &success_path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &fs::read(&success_path).unwrap(),
                RECORD_BYTES,
            )
            .unwrap();
        assert_eq!(
            serde_json::from_slice::<OperatorResult>(&completed)
                .unwrap()
                .local_request_id,
            retained.local_request_id()
        );
        let path = fixture.directory.join("operator");
        let output = PrivateOutput::reserve_protected(&path, &result, key.clone()).unwrap();
        let raw = fs::read(&path).unwrap();
        let inner = key
            .open(
                &path,
                crate::protected_records::RecordPurpose::OperatorResult,
                &raw,
                RECORD_BYTES,
            )
            .unwrap();
        assert!(matches!(
            serde_json::from_slice::<OperatorResult>(&inner)
                .unwrap()
                .response
                .status,
            ResponseStatus::Unknown
        ));
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"unrelated retained evidence").unwrap();
        fs::set_permissions(&path, Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(
            output.finish(&result),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert_eq!(fs::read(&path).unwrap(), b"unrelated retained evidence");
    }
    fn command() -> TypedRuntimeCommand {
        TypedRuntimeCommand::CommandStatus {
            command_id: "01".repeat(16),
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn control_reply_loss(lost_collect: bool, wrong_preview: bool) {
        use crate::pndr_control::{
            ControlJobResponse, ControlJobState, ControlMode, ControlRequest,
        };
        use crate::pndr_disclosure::DisclosureSelector;
        use std::os::unix::net::{UnixListener, UnixStream};

        fn receive(listener: &UnixListener) -> (UnixStream, TypedRuntimeCommand) {
            let (mut stream, _) = listener.accept().unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut length = [0; 4];
            stream.read_exact(&mut length).unwrap();
            let mut bytes = vec![0; u32::from_be_bytes(length) as usize];
            assert!(bytes.len() <= runtime_ipc::MAX_FRAME);
            stream.read_exact(&mut bytes).unwrap();
            (stream, runtime_ipc::decode_request(&bytes).unwrap().command)
        }
        fn reply(mut stream: UnixStream, response: RuntimeResponse) {
            let bytes = serde_json::to_vec(&response).unwrap();
            stream
                .write_all(&(bytes.len() as u32).to_be_bytes())
                .unwrap();
            stream.write_all(&bytes).unwrap();
        }
        let fixture = Fixture::new();
        let socket = fixture.socket();
        let listener = UnixListener::bind(&socket).unwrap();
        fs::set_permissions(&socket, Permissions::from_mode(0o600)).unwrap();
        let request = ControlRequest {
            selector: DisclosureSelector::Incoming {
                transaction_id: [1; 32],
                output_index: 0,
                include_change: false,
            },
            mode: ControlMode::Nullifier,
            challenge: [2; 32],
        };
        let expected = request.clone();
        let preview_digest = [3; 32];
        let actor = std::thread::spawn(move || {
            let (stream, command) = receive(&listener);
            let TypedRuntimeCommand::ControlStart {
                request,
                preview_digest: preview,
                token,
            } = command
            else {
                panic!("expected one original Start");
            };
            assert!(request == expected);
            assert_eq!(preview, preview_digest);
            assert_ne!(token, [0; 32]);
            if lost_collect {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.control_job = Some(ControlJobResponse {
                    token,
                    preview_digest,
                    state: ControlJobState::Pending,
                    attachment: Vec::new(),
                });
                reply(stream, response);
                let (stream, command) = receive(&listener);
                assert!(
                    matches!(command, TypedRuntimeCommand::ControlCollect { token: selected } if selected == token)
                );
                drop(stream); // The exact Collect reply is lost.
            } else {
                drop(stream); // The original Start reply is lost.
            }
            let (stream, command) = receive(&listener);
            assert!(
                matches!(command, TypedRuntimeCommand::ControlCollect { token: selected } if selected == token)
            );
            if wrong_preview {
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.control_job = Some(ControlJobResponse {
                    token,
                    preview_digest: [4; 32],
                    state: ControlJobState::Pending,
                    attachment: Vec::new(),
                });
                reply(stream, response);
            } else {
                // No synthetic proof success: an explicit refusal stops this
                // original approval without ever issuing a second Start.
                reply(
                    stream,
                    RuntimeResponse::refused(ResponseCode::ActorUnavailable),
                );
            }
            let (stream, command) = receive(&listener);
            assert!(
                matches!(command, TypedRuntimeCommand::ControlCancel { token: selected } if selected == token)
            );
            reply(
                stream,
                RuntimeResponse::refused(ResponseCode::ActorUnavailable),
            );
        });
        let destination = fixture.directory.join("control.cecvsp");
        let result = control_generate(&socket, request, preview_digest, &destination);
        assert!(if wrong_preview {
            matches!(result, Err(ClientError::Context))
        } else {
            matches!(result, Err(ClientError::RuntimeRefused))
        });
        actor.join().unwrap();
        assert!(!destination.exists());
        assert_eq!(
            fs::read_dir(fixture.directory.join("state"))
                .unwrap()
                .count(),
            0
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn control_lost_start_reply_collects_only_the_original_token() {
        control_reply_loss(false, false);
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn control_lost_collect_reply_collects_only_the_original_token() {
        control_reply_loss(true, false);
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn control_reconciled_reply_requires_the_original_preview() {
        control_reply_loss(false, true);
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn selected_disclosure_binary_is_exact_private_exclusive_and_canonical() {
        use cec_disclosure::SelectedOutputDisclosureV1;
        use cec_nam::{
            note::{FieldBytes, Opening},
            operation::Context,
        };
        let fixture = Fixture::new();
        let mut field = [0u8; 32];
        field[0] = 1;
        let record = SelectedOutputDisclosureV1 {
            context: Context {
                bootstrap: [1; 32],
                genesis: [2; 32],
                proof: [3; 32],
                policy: [4; 32],
            },
            transaction: [5; 32],
            output_index: 0,
            opening: Opening {
                asset: [0; 32],
                amount: 7,
                owner: FieldBytes::new(field).unwrap(),
                rho: FieldBytes::new(field).unwrap(),
            },
        };
        let bytes = record.encode().unwrap();
        let key = protected_key(&fixture);
        let protected = fixture.directory.join("protected-selected.cecvsp");
        PrivateBinaryOutput::write_protected(&protected, &bytes, &key).unwrap();
        let sealed = fs::read(&protected).unwrap();
        assert_ne!(sealed, bytes.as_slice());
        assert_eq!(
            key.open(
                &protected,
                crate::protected_records::RecordPurpose::BinaryOutput,
                &sealed,
                RECORD_BYTES
            )
            .unwrap()
            .as_slice(),
            bytes.as_slice()
        );
        assert!(PrivateBinaryOutput::write_protected(&protected, &bytes, &key).is_err());
        let pending = fixture.directory.join("pending-selected.cecvsp");
        let output = ProtectedBinaryOutput::reserve(&pending, key.clone()).unwrap();
        fs::remove_file(&pending).unwrap();
        fs::write(&pending, b"unrelated").unwrap();
        fs::set_permissions(&pending, Permissions::from_mode(0o600)).unwrap();
        assert!(output.finish(&bytes).is_err());
        assert_eq!(fs::read(&pending).unwrap(), b"unrelated");
        let destination = fixture.directory.join("selected.cecvsp");
        PrivateBinaryOutput::write(&destination, &bytes).unwrap();
        assert_eq!(fs::read(&destination).unwrap(), bytes.as_slice());
        let metadata = fs::symlink_metadata(&destination).unwrap();
        assert_eq!(metadata.uid(), owner());
        assert_eq!(metadata.mode() & 0o777, 0o600);
        assert_eq!(metadata.len(), 274);
        assert!(PrivateBinaryOutput::write(&destination, &bytes).is_err());
        assert_eq!(fs::read(&destination).unwrap(), bytes.as_slice());
        let symlink = fixture.directory.join("symlink.cecvsp");
        std::os::unix::fs::symlink(&destination, &symlink).unwrap();
        assert!(PrivateBinaryOutput::write(&symlink, &bytes).is_err());
        assert_eq!(fs::read(&destination).unwrap(), bytes.as_slice());
        for invalid in [
            bytes[..273].to_vec(),
            [bytes.to_vec(), vec![0]].concat(),
            vec![0; 274],
        ] {
            let refused = fixture.directory.join("invalid.cecvsp");
            assert!(PrivateBinaryOutput::write(&refused, &invalid).is_err());
            assert!(!refused.exists());
        }
        let public_parent = fixture.directory.join("public");
        fs::create_dir(&public_parent).unwrap();
        fs::set_permissions(&public_parent, Permissions::from_mode(0o755)).unwrap();
        assert!(
            PrivateBinaryOutput::write(&public_parent.join("selected.cecvsp"), &bytes).is_err()
        );
        let selector = crate::pndr_disclosure::DisclosureSelector::Incoming {
            transaction_id: [5; 32],
            output_index: 0,
            include_change: false,
        };
        let client = fixture.client();
        assert!(
            client
                .retain(TypedRuntimeCommand::DisclosurePreview {
                    selector: selector.clone()
                })
                .is_err()
        );
        assert!(
            client
                .retain(TypedRuntimeCommand::DisclosureExport {
                    selector,
                    preview_digest: [6; 32]
                })
                .is_err()
        );
        assert_eq!(
            fs::read_dir(fixture.directory.join("state"))
                .unwrap()
                .count(),
            1
        ); // context only
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn protected_quote_query_reads_exact_historical_receipt_without_ipc_or_mutation() {
        use crate::pndr_api::{self as api, Quote, ServiceAllowance};
        let fixture = Fixture::new();
        let state = fixture.directory.join("state");
        let key = protected_key(&fixture);
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let client = RuntimeClient::open_protected_managed(
            &fixture.socket(),
            &state,
            key.clone(),
            authority.clone(),
            session,
        )
        .unwrap();
        // Historical transport DATA, not a payment or current quote authority.
        // Its old expiry must remain exactly 100 after every saved-reply read.
        let quote = Quote {
            admission: None,
            quote_id: "11".repeat(32),
            legs: vec![api::QuoteLeg {
                payment: api::PaymentLeg {
                    root_hex: "22".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 10,
                },
                bundle_id_hex: "33".repeat(32),
                policy_commitment_hex: "44".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            network_hex: "55".repeat(32),
            config_hex: "66".repeat(32),
            profile_hex: "77".repeat(32),
            genesis_hex: "88".repeat(32),
            fee: 1,
            memo: "private".into(),
            request_id: Some("99".repeat(32)),
            valid_until: 100,
            service_allowance: ServiceAllowance::Covered,
        };
        let operation = api::Command::Quote {
            legs: quote.payments(),
            fee: quote.fee,
            memo: quote.memo.clone(),
            request_id: quote.request_id.clone(),
        };
        let retained = client
            .retain(TypedRuntimeCommand::ContactPayment {
                operation: operation.clone(),
            })
            .unwrap();
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.contact_payment = Some(api::Response::Quote { quote });
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        std::thread::scope(|scope| {
            let expected = operation.clone();
            let reply = response.clone();
            let peer=scope.spawn(move || {
                let message=inbox.normal.recv_timeout(Duration::from_secs(3)).unwrap();
                assert!(matches!(&message.command,TypedRuntimeCommand::ContactPayment {operation} if operation==&expected));
                message.reply.send(reply).unwrap();
            });
            assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Observed);
            peer.join().unwrap();
        });
        drop(server);
        assert!(!fixture.socket().exists());
        let request_path = client.request_file(&retained).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let request_before = fs::read(&request_path).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        let context_before = fs::read(state.join("context.json")).unwrap();
        for _ in 0..2 {
            assert_eq!(
                encode(&client.query_original(&retained).unwrap()).unwrap(),
                encode(&response).unwrap()
            );
            assert_eq!(fs::read(&request_path).unwrap(), request_before);
            assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
            assert_eq!(
                fs::read(state.join("context.json")).unwrap(),
                context_before
            );
        }
        let original = client.read_record(&receipt_path, RECORD_BYTES).unwrap();
        for mutation in 0..13 {
            let mut receipt: ReceiptRecord = serde_json::from_slice(&original).unwrap();
            match mutation {
                0 => receipt.schema = "other".into(),
                1 => receipt.local_request_id = "00".repeat(16),
                2 => receipt.request_sha256_hex = "00".repeat(32),
                3 => receipt.phase = ReceiptPhase::DeliveryAttemptedUnknown,
                4 => receipt.response = unknown(None),
                5 => receipt.response.error_code = Some(ResponseCode::QueryCommand),
                6 => receipt.response.command_id = Some("00".repeat(16)),
                7 => receipt.response.staking = Some(serde_json::json!({})),
                8 => receipt.response.swap = Some(serde_json::json!({})),
                index => {
                    let Some(api::Response::Quote { quote }) =
                        receipt.response.contact_payment.as_mut()
                    else {
                        unreachable!()
                    };
                    match index {
                        9 => quote.legs[0].payment.amount += 1,
                        10 => quote.fee += 1,
                        11 => quote.memo.push('!'),
                        12 => quote.request_id = None,
                        _ => unreachable!(),
                    }
                }
            }
            let changed = key
                .seal(
                    &receipt_path,
                    crate::protected_records::RecordPurpose::RuntimeRecord,
                    &encode(&receipt).unwrap(),
                    RECORD_BYTES,
                )
                .unwrap();
            fs::write(&receipt_path, &changed).unwrap();
            assert!(client.query_original(&retained).is_err());
            assert_eq!(fs::read(&receipt_path).unwrap(), changed);
            assert_eq!(fs::read(&request_path).unwrap(), request_before);
        }
        fs::write(&receipt_path, &receipt_before).unwrap();
        let mut changed = receipt_before.clone();
        changed[0] ^= 1;
        fs::write(&receipt_path, &changed).unwrap();
        assert!(client.query_original(&retained).is_err());
        assert_eq!(fs::read(&receipt_path).unwrap(), changed);
        fs::write(&receipt_path, &receipt_before).unwrap();
        let mut request: RequestRecord =
            serde_json::from_slice(&client.read_record(&request_path, RECORD_BYTES).unwrap())
                .unwrap();
        request.socket_path_sha256_hex = "00".repeat(32);
        let changed = key
            .seal(
                &request_path,
                crate::protected_records::RecordPurpose::RuntimeRecord,
                &encode(&request).unwrap(),
                RECORD_BYTES,
            )
            .unwrap();
        fs::write(&request_path, &changed).unwrap();
        assert!(client.query_original(&retained).is_err());
        assert_eq!(fs::read(&request_path).unwrap(), changed);
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
        fs::write(&request_path, &request_before).unwrap();
        fs::remove_file(&receipt_path).unwrap();
        assert!(client.query_original(&retained).is_err());
        assert!(!receipt_path.exists());
        client.new_record(&receipt_path, &original).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        authority.revoke();
        assert!(client.query_original(&retained).is_err());
        assert_eq!(fs::read(&request_path).unwrap(), request_before);
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
        assert_eq!(
            fs::read(state.join("context.json")).unwrap(),
            context_before
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn contact_confirmation_reopen_keeps_exact_id_and_quote() {
        use crate::pndr_api::{Quote, ServiceAllowance};
        let fixture = Fixture::new();
        let client = fixture.client();
        let quote = Quote {
            admission: None,
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: "22".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 10,
                },
                bundle_id_hex: "33".repeat(32),
                policy_commitment_hex: "44".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            quote_id: "11".repeat(32),

            network_hex: "55".repeat(32),
            config_hex: "66".repeat(32),
            profile_hex: "77".repeat(32),
            genesis_hex: "88".repeat(32),

            fee: 1,
            memo: "private".into(),
            request_id: Some("99".repeat(32)),
            valid_until: 100,
            service_allowance: ServiceAllowance::Covered,
        };
        let id = "ab".repeat(16);
        let first = client
            .retain_contact_confirmation(id.clone(), quote.clone())
            .unwrap();
        // Test-hook DATA regression: a lost/late IPC acknowledgement is not a
        // native refusal. Each uncertain class still waits for its owning
        // reservation signal; no response status supplies that signal itself.
        for status in [
            ResponseStatus::Accepted,
            ResponseStatus::Deferred,
            ResponseStatus::Unknown,
        ] {
            let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
            test_drop_contact_reply_after_reservation(id.clone(), ready.clone()).unwrap();
            let producer = ready.clone();
            let producer = std::thread::spawn(move || {
                std::thread::sleep(Duration::from_millis(25));
                producer.store(true, std::sync::atomic::Ordering::Release);
            });
            let response = RuntimeResponse::new(status);
            assert!(test_discard_contact_reply(&first, &response).unwrap());
            assert!(ready.load(std::sync::atomic::Ordering::Acquire));
            producer.join().unwrap();
        }
        let ready = Arc::new(std::sync::atomic::AtomicBool::new(false));
        test_drop_contact_reply_after_reservation(id.clone(), ready.clone()).unwrap();
        let mut refusal = RuntimeResponse::new(ResponseStatus::Refused);
        refusal.error_code = Some(ResponseCode::RuntimeRefused);
        assert!(!test_discard_contact_reply(&first, &refusal).unwrap());
        assert!(refusal.status == ResponseStatus::Refused);
        assert!(!ready.load(std::sync::atomic::Ordering::Acquire));
        // R3's earlier cut requires an actual matching durable workflow
        // response. A refusal, bare ACK or crossed original is never masked.
        let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
        response.command_id = Some(id.clone());
        response.contact_payment = Some(crate::pndr_api::Response::Operation {
            operation: crate::pndr_api::ActivityItem {
                activity_id: format!("outgoing:{id}"),
                direction: crate::pndr_api::ActivityDirection::Outgoing,
                command_id: Some(id.clone()),
                original_request_sha256_hex: None,
                sender_identity: crate::pndr_api::SenderIdentity::Unverified,
                transaction_id_hex: None,
                legs: quote.payments(),
                supply: None,
                contribution: None,
                reserve_only: false,
                fee: Some(quote.fee),
                request_id: quote.request_id.clone(),
                financial: crate::pndr_api::FinancialState::IntentRetained,
                delivery: crate::pndr_api::DeliveryState::NotDispatched,
                protection: crate::pndr_api::ProtectionState::NotEstablished,
                initial_protection: crate::pndr_api::InitialProtection::NotEstablished,
                display: crate::pndr_api::DisplayState::WaitingToConnect,
                freshness: crate::pndr_api::Freshness::Current,
                verified_height: 2,
            },
        });
        let actual = test_drop_contact_reply_after_workflow(id.clone()).unwrap();
        assert!(test_discard_contact_reply(&first, &response).unwrap());
        assert!(matches!(
            actual.lock().unwrap().as_ref().unwrap().status,
            ResponseStatus::Accepted
        ));
        for rejected in [
            RuntimeResponse::refused(runtime_ipc::ResponseCode::RuntimeRefused),
            RuntimeResponse::new(ResponseStatus::Accepted),
            {
                let mut changed = response.clone();
                changed.command_id = Some("cd".repeat(16));
                changed
            },
        ] {
            let actual = test_drop_contact_reply_after_workflow(id.clone()).unwrap();
            assert!(!test_discard_contact_reply(&first, &rejected).unwrap());
            assert!(actual.lock().unwrap().is_some());
        }
        assert_eq!(first.command_id(), Some(id.as_str()));
        assert_eq!(first.local_request_id(), id);
        drop(client);
        let reopened = fixture.client();
        let same = reopened
            .retain_contact_confirmation(id.clone(), quote.clone())
            .unwrap();
        assert_eq!(same.local_request_id(), first.local_request_id());
        assert_eq!(same.request_sha256_hex(), first.request_sha256_hex());
        let mut changed = quote;
        changed.memo = "changed".into();
        assert!(matches!(
            reopened.retain_contact_confirmation(id.clone(), changed),
            Err(ClientError::Context)
        ));
        assert_eq!(
            reopened.load(&id).unwrap().request_sha256_hex(),
            first.request_sha256_hex()
        );
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn s08_fixed_retry_queries_unknown_and_reuses_exact_authorized_original() {
        use crate::pndr_api::{FixedPayerRule, FixedRequestState, FixedRequestView, Response};
        use cec_crypto::pndr_contacts::{
            ContactIssuer, FixedRequestBody, PayerRule, RequestContext,
        };
        let fixture = Fixture::new();
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let client = RuntimeClient::open_protected_managed(
            &fixture.socket(),
            &fixture.directory.join("state"),
            protected_key(&fixture),
            authority.clone(),
            session.clone(),
        )
        .unwrap();
        let command_id = "ab".repeat(16);
        let retained = client
            .retain_fixed_payment_request(
                command_id.clone(),
                FixedPayerRule::AnyPayer,
                hex::encode([8; 32]),
                42,
                "original terms".into(),
                200,
            )
            .unwrap();
        let approve = |command: &TypedRuntimeCommand| {
            authority
                .approve_ordinary(
                    &session,
                    &authority.preview_runtime(&session, command).unwrap(),
                )
                .unwrap()
        };
        let initial = approve(retained.command());
        assert!(
            client
                .retry_original_fixed_request_authorized(&retained, &initial)
                .is_err(),
            "an unattempted original must use initial delivery"
        );
        assert!(
            client
                .deliver_once_authorized(&retained, &initial)
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let issuer = ContactIssuer::generate().unwrap();
        let body = FixedRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [2; 32],
                profile: [3; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            payer_rule: PayerRule::AnyPayer,
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: crate::nam_owner_from_seed(&[7; 32]).unwrap(),
            asset: [8; 32],
            amount: 42,
            memo: b"original terms".to_vec(),
            request_id: [9; 32],
            issued_at: 100,
            expires_at: 200,
        };
        let original = retained.command().clone();
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.command_id = Some(command_id.clone());
        response.contact_payment = Some(Response::FixedRequest {
            request: FixedRequestView::from_body(
                &body,
                command_id.clone(),
                FixedRequestState::Pending,
            ),
        });
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor_authority = authority.clone();
        let actor = std::thread::spawn(move || {
            // This peer is a transport guard fixture. It does not assert an
            // actual encrypted owner's request state or worker execution.
            for state in [
                FixedRequestState::SigningUnknown,
                FixedRequestState::Retained,
                FixedRequestState::Pending,
                FixedRequestState::Pending,
            ] {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(&message.command, TypedRuntimeCommand::ContactPayment {
                    operation:crate::pndr_api::Command::Query { command_id:seen }
                } if seen == &command_id)
                );
                actor_authority
                    .admit_runtime(message.authorization.as_ref(), &message.command)
                    .unwrap();
                let mut observed = response.clone();
                if let Some(Response::FixedRequest { request }) = &mut observed.contact_payment {
                    request.state = state;
                }
                message.reply.send(observed).unwrap();
            }
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                serde_json::to_vec(&message.command).unwrap()
                    == serde_json::to_vec(&original).unwrap(),
                "only the complete unchanged create may dispatch"
            );
            actor_authority
                .admit_runtime(message.authorization.as_ref(), &message.command)
                .unwrap();
            response.status = ResponseStatus::Accepted;
            message.reply.send(response).unwrap();
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let wire = approve(retained.command());
        assert!(
            matches!(
                client.retry_original_fixed_request_authorized(&retained, &wire),
                Err(ClientError::UnknownQueryOriginal)
            ),
            "SigningUnknown must never repeat signing"
        );
        let observed = client
            .retry_original_fixed_request_authorized(&retained, &wire)
            .unwrap();
        assert!(
            matches!(observed.contact_payment, Some(Response::FixedRequest { request })
            if request.state == FixedRequestState::Retained)
        );
        let wrong = approve(&TypedRuntimeCommand::Pause);
        assert!(
            matches!(
                client.retry_original_fixed_request_authorized(&retained, &wrong),
                Err(ClientError::Authorization)
            ),
            "pending does not bypass exact current consent"
        );
        let wire = approve(retained.command());
        assert!(
            client
                .retry_original_fixed_request_authorized(&retained, &wire)
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            receipt_before
        );
        authority.revoke();
        assert!(matches!(
            client.retry_original_fixed_request_authorized(&retained, &wire),
            Err(ClientError::Authorization)
        ));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn continuation_requires_original_attempt_and_sends_only_original_id_once() {
        use crate::pndr_api::{Command, Quote, ServiceAllowance};
        let fixture = Fixture::new();
        let client = fixture.client();
        let mut quote = Quote {
            admission: None,
            legs: vec![crate::pndr_api::QuoteLeg {
                payment: crate::pndr_api::PaymentLeg {
                    root_hex: "22".repeat(32),
                    asset_hex: "aa".repeat(32),
                    amount: 200,
                },
                bundle_id_hex: "33".repeat(32),
                policy_commitment_hex: "44".repeat(32),
                bundle_generation: 1,
            }],
            reviewed_changes: None,
            sender_bundle_id_hex: "33".repeat(32),
            sender_policy_commitment_hex: "44".repeat(32),
            sender_bundle_generation: 1,
            quote_id: "11".repeat(32),

            network_hex: "55".repeat(32),
            config_hex: "66".repeat(32),
            profile_hex: "77".repeat(32),
            genesis_hex: "88".repeat(32),

            fee: 7,
            memo: "original approval".into(),
            request_id: None,
            valid_until: 1,
            service_allowance: ServiceAllowance::Covered,
        };
        let mut later = quote.legs[0].clone();
        later.payment.asset_hex = "bb".repeat(32);
        later.payment.amount = 100;
        quote.legs.push(later);
        let id = "ab".repeat(16);
        let retained = client
            .retain_contact_confirmation(id.clone(), quote.clone())
            .unwrap();
        let mut altered = quote;
        altered.legs[1].payment.amount += 1;
        assert!(matches!(
            client.retain_contact_confirmation(id.clone(), altered),
            Err(ClientError::Context)
        ));
        assert!(client.validate_original_contact_attempt(&retained).is_err());
        assert!(client.continue_original_contact_payment(&retained).is_err());
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor_id = id.clone();
        let actor = std::thread::spawn(move || {
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(message.command,
                TypedRuntimeCommand::ContactPayment {
                    operation: Command::Continue { command_id },
                } if command_id == actor_id));
            let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
            response.command_id = Some(actor_id);
            message.reply.send(response).unwrap();
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let reopened = fixture.client();
        let same = reopened.load(&id).unwrap();
        assert_eq!(
            reopened
                .validate_original_contact_attempt(&same)
                .unwrap()
                .command_id(),
            Some(id.as_str())
        );
        assert!(
            reopened
                .continue_original_contact_payment(&same)
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        actor.join().unwrap();
        assert!(matches!(
            reopened.deliver_once(&same),
            Err(ClientError::AlreadyAttempted)
        ));
        assert_eq!(
            fs::read(reopened.request_file(&same).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(reopened.receipt_file(&same).unwrap()).unwrap(),
            receipt_before
        );
        let receipt_path = reopened.receipt_file(&same).unwrap();
        let mut changed_receipt: ReceiptRecord = serde_json::from_slice(&receipt_before).unwrap();
        changed_receipt.request_sha256_hex = "ff".repeat(32);
        fs::write(&receipt_path, encode(&changed_receipt).unwrap()).unwrap();
        assert!(matches!(
            reopened.validate_original_contact_attempt(&same),
            Err(ClientError::Context)
        ));
        fs::write(&receipt_path, &receipt_before).unwrap();
        changed_receipt.request_sha256_hex = same.request_sha256_hex().into();
        changed_receipt.response.command_id = Some("cd".repeat(16));
        fs::write(&receipt_path, encode(&changed_receipt).unwrap()).unwrap();
        assert!(matches!(
            reopened.validate_original_contact_attempt(&same),
            Err(ClientError::Context)
        ));
        fs::write(&receipt_path, &receipt_before).unwrap();
        let unrelated = reopened.retain(command()).unwrap();
        assert!(matches!(
            reopened.continue_original_contact_payment(&unrelated),
            Err(ClientError::Invalid)
        ));
        let mut changed = same;
        changed.record.request_sha256_hex = "ff".repeat(32);
        assert!(matches!(
            reopened.continue_original_contact_payment(&changed),
            Err(ClientError::Context)
        ));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn recovered_authorized_contact_join_binds_attempt_selection_and_live_session() {
        use crate::native_session_operation_review::{
            RecoveredOperationSelection, original_request_sha256,
        };
        use crate::pndr_api::{PaymentLeg, Quote, QuoteLeg, ServiceAllowance};
        let fixture = Fixture::new();
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        let key = protected_key(&fixture);
        let client = RuntimeClient::open_protected_managed(
            &fixture.socket(),
            &fixture.directory.join("state"),
            key.clone(),
            authority.clone(),
            session.clone(),
        )
        .unwrap();
        let id = "ab".repeat(16);
        let retained = client
            .retain_contact_confirmation(
                id.clone(),
                Quote {
                    admission: None,
                    quote_id: "11".repeat(32),
                    legs: vec![QuoteLeg {
                        payment: PaymentLeg {
                            root_hex: "22".repeat(32),
                            asset_hex: "aa".repeat(32),
                            amount: 200,
                        },
                        bundle_id_hex: "33".repeat(32),
                        policy_commitment_hex: "44".repeat(32),
                        bundle_generation: 1,
                    }],
                    reviewed_changes: None,
                    sender_bundle_id_hex: "33".repeat(32),
                    sender_policy_commitment_hex: "44".repeat(32),
                    sender_bundle_generation: 1,
                    network_hex: "55".repeat(32),
                    config_hex: "66".repeat(32),
                    profile_hex: "77".repeat(32),
                    genesis_hex: "88".repeat(32),
                    fee: 7,
                    memo: "retained original".into(),
                    request_id: None,
                    valid_until: 1,
                    service_allowance: ServiceAllowance::Covered,
                },
            )
            .unwrap();
        let TypedRuntimeCommand::ContactPayment {
            operation: original,
        } = retained.command()
        else {
            panic!("contact original");
        };
        let selection = RecoveredOperationSelection {
            command_id: id.clone(),
            evidence: [91; 32],
            request_sha256: original_request_sha256(original).unwrap(),
        };
        let continuation = TypedRuntimeCommand::RecoveredOperationContinue {
            selection: selection.clone(),
        };
        let wire = authority
            .approve_ordinary(
                &session,
                &authority.preview_runtime(&session, &continuation).unwrap(),
            )
            .unwrap();
        assert!(
            client
                .continue_original_contact_payment_authorized(&retained, &selection, &wire)
                .is_err(),
            "unattempted original cannot continue"
        );
        let initial = authority
            .approve_ordinary(
                &session,
                &authority
                    .preview_runtime(&session, retained.command())
                    .unwrap(),
            )
            .unwrap();
        assert!(
            client
                .deliver_once_authorized(&retained, &initial)
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        let original_bytes = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_bytes = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        assert!(
            !receipt_bytes
                .windows(17)
                .any(|bytes| bytes == b"retained original")
        );
        drop(client);
        let client = RuntimeClient::open_protected_managed(
            &fixture.socket(),
            &fixture.directory.join("state"),
            key,
            authority.clone(),
            session.clone(),
        )
        .unwrap();
        let retained = client.load(&id).unwrap();
        assert!(matches!(
            client.continue_original_contact_payment(&retained),
            Err(ClientError::Authorization)
        ));
        let mut wrong = selection.clone();
        wrong.request_sha256 = [92; 32];
        assert!(matches!(
            client.continue_original_contact_payment_authorized(&retained, &wrong, &wire),
            Err(ClientError::Context)
        ));
        let foreign = InteractiveAuthority::new([83; 32], true, [84; 32]).unwrap();
        let foreign_session = foreign
            .open_session_if(&foreign.authentication_stamp().unwrap())
            .unwrap();
        assert!(
            client
                .check_managed_session(&foreign, &foreign_session)
                .is_err()
        );
        assert!(
            client
                .check_managed_session(&authority, &foreign_session)
                .is_err()
        );
        let wrong_action = authority
            .approve_ordinary(
                &session,
                &authority
                    .preview_runtime(&session, &TypedRuntimeCommand::Pause)
                    .unwrap(),
            )
            .unwrap();
        assert!(matches!(
            client.continue_original_contact_payment_authorized(
                &retained,
                &selection,
                &wrong_action
            ),
            Err(ClientError::Authorization)
        ));
        let receipt_path = client.receipt_file(&retained).unwrap();
        let held_receipt = receipt_path.with_extension("held");
        let before_missing_records = client.financial_dispatch_counts();
        fs::rename(&receipt_path, &held_receipt).unwrap();
        assert!(matches!(
            client.continue_original_contact_payment_authorized(&retained, &selection, &wire),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            original_bytes
        );
        assert!(
            !fixture.socket().exists(),
            "missing-record refusal occurs before any transport exists"
        );
        fs::rename(&held_receipt, &receipt_path).unwrap();
        let request_path = client.request_file(&retained).unwrap();
        let held_request = request_path.with_extension("held");
        fs::rename(&request_path, &held_request).unwrap();
        assert!(matches!(
            client.continue_original_contact_payment_authorized(&retained, &selection, &wire),
            Err(ClientError::PrivateFile)
        ));
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_bytes);
        fs::rename(&held_request, &request_path).unwrap();
        assert_eq!(client.financial_dispatch_counts(), before_missing_records);
        let mut changed_cut = selection.clone();
        changed_cut.evidence = [93; 32];
        assert!(matches!(
            client.continue_original_contact_payment_authorized(&retained, &changed_cut, &wire),
            Err(ClientError::Authorization)
        ));
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor_authority = authority.clone();
        let expected_selection = selection.clone();
        let actor = std::thread::spawn(move || {
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(&message.command, TypedRuntimeCommand::RecoveredOperationContinue { selection: seen } if seen == &expected_selection)
            );
            actor_authority
                .admit_runtime(message.authorization.as_ref(), &message.command)
                .unwrap();
            let mut response = RuntimeResponse::new(ResponseStatus::Unknown);
            response.command_id = Some(id);
            message.reply.send(response).unwrap();
        });
        let (attempts, writes) = client.financial_dispatch_counts();
        assert!(
            client
                .continue_original_contact_payment_authorized(&retained, &selection, &wire)
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        actor.join().unwrap();
        assert_eq!(
            client.financial_dispatch_counts(),
            (attempts + 1, writes + 1)
        );
        assert!(matches!(
            client.continue_original_contact_payment_authorized(&retained, &selection, &wire),
            Err(ClientError::Authorization)
        ));
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            original_bytes
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            receipt_bytes
        );
        authority.revoke();
        assert!(client.validate_original_contact_attempt(&retained).is_err());
    }

    // Real Unix transport and retained-client/CLI fixture. The peer below is a
    // transport fixture, not an encrypted owner-store persistence assertion.
    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn offer_lost_reply_reopen_queries_exact_digest_through_client_and_cli() {
        use crate::swap_offer::Command as O;
        use crate::swap_owner::Command as C;
        let fixture = Fixture::new();
        let client = fixture.client();
        let id = "ab".repeat(16);
        let operation = O::Identity {
            command_id: id.clone(),
        };
        let digest = operation.request_digest_hex().unwrap();
        let retained = client
            .retain_swap(C::Offer {
                operation: operation.clone(),
            })
            .unwrap();
        assert_eq!(retained.local_request_id(), id);
        assert!(matches!(
            client.retain_swap(C::Offer {
                operation: O::Cancel {
                    command_id: id.clone(),
                    offer_id_hex: "11".repeat(32)
                },
            }),
            Err(ClientError::Context)
        ));
        assert!(client.continue_original_swap(&retained).is_err());
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let peer_id = id.clone();
        let peer_digest = digest.clone();
        let peer = std::thread::spawn(move || {
            for phase in 0..4 {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                if phase == 0 {
                    assert!(matches!(&message.command, TypedRuntimeCommand::Swap {
                        operation: C::Offer { operation: O::Identity { command_id } },
                    } if command_id == &peer_id));
                    drop(message.reply); // committed result's response was lost
                    continue;
                }
                assert!(matches!(&message.command, TypedRuntimeCommand::Swap {
                    operation: C::Offer { operation: O::Query { command_id, request_digest_hex } },
                } if command_id == &peer_id && request_digest_hex == &peer_digest));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.command_id = Some(peer_id.clone());
                response.swap = Some(serde_json::json!({
                    "command_id": peer_id,
                    "request_digest_hex": if phase == 3 { "ff".repeat(32) } else { peer_digest.clone() },
                    "state": if phase == 1 { "PENDING" } else { "COMPLETED" },
                    "result": if phase == 1 { serde_json::json!({"reservation":"RESERVED"}) }
                              else { serde_json::json!({"identity_hex":"22".repeat(32)}) },
                }));
                message.reply.send(response).unwrap();
            }
            assert!(inbox.normal.try_recv().is_err());
        });
        assert!(
            client.deliver_or_query_offer(&retained).unwrap().status == ResponseStatus::Unknown
        );
        let request = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        drop(client);
        let reopened = fixture.client();
        let same = reopened.retain_swap(C::Offer { operation }).unwrap();
        let pending = reopened.deliver_or_query_offer(&same).unwrap();
        assert_eq!(pending.swap.unwrap()["state"], "PENDING");
        let output = fixture.directory.join("offer-query.json");
        let args = vec![
            "runtime-command".into(),
            "--socket".into(),
            fixture.socket().to_str().unwrap().into(),
            "--state".into(),
            reopened.state.to_str().unwrap().into(),
            "--query-retained".into(),
            reopened
                .request_file(&same)
                .unwrap()
                .to_str()
                .unwrap()
                .into(),
            "--out".into(),
            output.to_str().unwrap().into(),
        ];
        let outcome = crate::cli::run(&args).unwrap();
        assert_eq!(
            outcome.value,
            serde_json::json!({"state":"PRIVATE_RUNTIME_RESPONSE_WRITTEN"})
        );
        let result: OperatorResult =
            serde_json::from_slice(&read_private_file(&output, RECORD_BYTES).unwrap()).unwrap();
        assert_eq!(result.response.swap.unwrap()["state"], "COMPLETED");
        // A crossed digest never becomes a completed observation.
        assert!(reopened.query_original(&same).unwrap().status == ResponseStatus::Unknown);
        assert!(matches!(
            reopened.deliver_once(&same),
            Err(ClientError::AlreadyAttempted)
        ));
        assert!(reopened.continue_original_swap(&same).is_err());
        assert_eq!(
            fs::read(reopened.request_file(&same).unwrap()).unwrap(),
            request
        );
        assert_eq!(
            fs::read(reopened.receipt_file(&same).unwrap()).unwrap(),
            receipt
        );
        peer.join().unwrap();
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn explicit_public_offer_export_verifies_allowlist_and_never_overwrites() {
        use cec_swap_core::{nam_offer::*, nam_terms::*};
        let fixture = Fixture::new();
        let key = ed25519_dalek::SigningKey::from_bytes(&[71; 32]);
        let ad = SignedAdvertisement::create(
            Advertisement {
                format: AdvertisementFormat::V2,
                offer_id: [30; 32],
                issuer: key.verifying_key().to_bytes(),
                context: NativeContext {
                    nam: NamContext {
                        bootstrap: [1; 32],
                        genesis: [2; 32],
                        proof: [3; 32],
                        policy: [4; 32],
                    },
                    network: [5; 32],
                    configuration: [6; 32],
                    suite: 1,
                    profile: [7; 32],
                    engine_genesis: [8; 32],
                },
                native_asset: [0; 32],
                native_atoms: 123_456,
                external: PublicExternal::Bitcoin {
                    genesis: [9; 32],
                    protocol: BitcoinFamily::P2wshSha256TimestampCltvV1,
                },
                external_atoms: 100_000,
                issuer_role: Role::NativeContributor,
                expires_at: 1_700_000_100,
            },
            &key,
            1_700_000_000,
        )
        .unwrap();
        let client = fixture.client();
        let retained = client
            .retain_swap(crate::swap_owner::Command::Offer {
                operation: crate::swap_offer::Command::Identity {
                    command_id: "ac".repeat(16),
                },
            })
            .unwrap();
        let mut result = OperatorResult::before_delivery(&client, &retained).unwrap();
        result.response = RuntimeResponse::new(ResponseStatus::Observed);
        result.response.command_id = result.original_command_id.clone();
        result.response.swap = Some(serde_json::json!({
            "command_id": result.original_command_id,
            "request_digest_hex": "11".repeat(32), "state":"COMPLETED",
            "result":{"advertisement_b64":cec_api::encode(&ad.to_json().unwrap()),
                      "private_terms":"MUST_NOT_EXPORT", "key":"MUST_NOT_EXPORT"},
        }));
        let input = fixture.directory.join("private-publish.json");
        PrivateOutput::reserve(&input, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        let output = fixture.directory.join("public-ad.json");
        let args = vec![
            "swap-public-export".into(),
            "--input".into(),
            input.to_str().unwrap().into(),
            "--out".into(),
            output.to_str().unwrap().into(),
        ];
        assert_eq!(
            crate::cli::run(&args).unwrap().value,
            serde_json::json!({"state":"SIGNED_PUBLIC_ADVERTISEMENT_WRITTEN"})
        );
        assert_eq!(fs::read(&output).unwrap(), ad.to_json().unwrap());
        assert!(crate::cli::run(&args).is_err());
        assert_eq!(fs::read(&output).unwrap(), ad.to_json().unwrap());
        let mut damaged = ad;
        damaged.signature[0] ^= 1;
        result.response.swap.as_mut().unwrap()["result"]["advertisement_b64"] =
            cec_api::encode(&serde_json::to_vec(&damaged).unwrap()).into();
        let bad_input = fixture.directory.join("private-damaged.json");
        PrivateOutput::reserve(&bad_input, &result)
            .unwrap()
            .finish(&result)
            .unwrap();
        let bad_output = fixture.directory.join("bad-public.json");
        assert!(export_swap_advertisement(&bad_input, &bad_output).is_err());
        assert!(!bad_output.exists());
        fs::set_permissions(&input, Permissions::from_mode(0o644)).unwrap();
        assert!(export_swap_advertisement(&input, &bad_output).is_err());
        assert!(!bad_output.exists());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn swap_exact_reopen_queries_and_continues_only_original_attempt() {
        use crate::swap_owner::Command;
        let fixture = Fixture::new();
        let client = fixture.client();
        let id = "ab".repeat(16);
        let command = Command::Claim {
            admission: None,
            command_id: id.clone(),
            trade_id_hex: "11".repeat(32),
            fee: 7,
            preimage_hex: "22".repeat(32),
            native_only_test: true,
        };
        let retained = client.retain_swap(command.clone()).unwrap();
        assert_eq!(retained.local_request_id(), id);
        let mut changed = command.clone();
        let Command::Claim { fee, .. } = &mut changed else {
            unreachable!()
        };
        *fee += 1;
        assert!(matches!(
            client.retain_swap(changed),
            Err(ClientError::Context)
        ));
        assert!(client.continue_original_swap(&retained).is_err());
        assert!(client.deliver_or_query_swap(&retained).unwrap().status == ResponseStatus::Unknown);
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        drop(client);
        let reopened = fixture.client();
        let same = reopened.retain_swap(command).unwrap();
        assert_eq!(same.request_sha256_hex(), retained.request_sha256_hex());
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor_id = id.clone();
        let actor = std::thread::spawn(move || {
            let query = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(query.command, TypedRuntimeCommand::CommandStatus { command_id }
                if command_id == actor_id)
            );
            let mut observed = RuntimeResponse::new(ResponseStatus::Observed);
            observed.command_id = Some(actor_id.clone());
            query.reply.send(observed).unwrap();
            let continuation = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(continuation.command, TypedRuntimeCommand::Swap {
                operation: Command::Continue { command_id }
            } if command_id == actor_id));
            let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
            response.command_id = Some(actor_id);
            response.swap = Some(serde_json::json!({"state":"QUEUED"}));
            continuation.reply.send(response).unwrap();
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(reopened.deliver_or_query_swap(&same).unwrap().status == ResponseStatus::Observed);
        assert!(reopened.continue_original_swap(&same).unwrap().status == ResponseStatus::Accepted);
        actor.join().unwrap();
        assert!(matches!(
            reopened.deliver_once(&same),
            Err(ClientError::AlreadyAttempted)
        ));
        assert_eq!(
            fs::read(reopened.request_file(&same).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(reopened.receipt_file(&same).unwrap()).unwrap(),
            receipt_before
        );
        let mut changed_receipt: ReceiptRecord = serde_json::from_slice(&receipt_before).unwrap();
        changed_receipt.request_sha256_hex = "ff".repeat(32);
        fs::write(
            reopened.receipt_file(&same).unwrap(),
            encode(&changed_receipt).unwrap(),
        )
        .unwrap();
        assert!(matches!(
            reopened.continue_original_swap(&same),
            Err(ClientError::Context)
        ));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn retained_abort_current_observation_preserves_original_unknown_and_request() {
        use crate::swap_owner::{Command, ExternalCommand};
        for reopen in [false, true] {
            let fixture = Fixture::new();
            let client = fixture.client();
            let trade = "33".repeat(32);
            let retained = client
                .retain_swap(Command::External {
                    trade_id_hex: trade.clone(),
                    operation: ExternalCommand::Abort,
                })
                .unwrap();
            assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
            let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
            let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
            let id = retained.local_request_id().to_owned();
            let client = if reopen { fixture.client() } else { client };
            let same = client.load(&id).unwrap();
            assert!(matches!(
                client.query_original(&same),
                Err(ClientError::Invalid)
            ));
            let (channels, inbox) = runtime_ipc::bounded_actor_channels();
            let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
            let expected = trade.clone();
            let actor = std::thread::spawn(move || {
                let read = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(read.command, TypedRuntimeCommand::Swap {
                    operation: Command::External {trade_id_hex, operation: ExternalCommand::Abort}
                } if trade_id_hex == expected));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.swap = Some(serde_json::json!({"trade_id_hex":expected,
                    "abort_observation":{"financial_effects":false,"decision":"native_resolved"}}));
                read.reply.send(response).unwrap();
                assert!(
                    inbox
                        .normal
                        .recv_timeout(Duration::from_millis(100))
                        .is_err()
                );
            });
            assert!(
                client
                    .reobserve_retained_swap_abort(&same, &trade)
                    .unwrap()
                    .status
                    == ResponseStatus::Observed
            );
            actor.join().unwrap();
            assert_eq!(same.local_request_id(), id);
            assert_eq!(
                fs::read(client.request_file(&same).unwrap()).unwrap(),
                request_before
            );
            assert_eq!(
                fs::read(client.receipt_file(&same).unwrap()).unwrap(),
                receipt_before
            );
            assert!(matches!(
                client.deliver_once(&same),
                Err(ClientError::AlreadyAttempted)
            ));
        }
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn retained_abort_explicit_read_on_same_live_actor_preserves_unknown() {
        use crate::swap_owner::{Command, ExternalCommand};
        let fixture = Fixture::new();
        let client = fixture.client();
        let trade = "33".repeat(32);
        let retained = client
            .retain_swap(Command::External {
                trade_id_hex: trade.clone(),
                operation: ExternalCommand::Abort,
            })
            .unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let expected = trade.clone();
        let actor = std::thread::spawn(move || {
            for initial in [true, false] {
                let read = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(read.command,TypedRuntimeCommand::Swap {
                    operation:Command::External {trade_id_hex,operation:ExternalCommand::Abort}
                } if trade_id_hex==expected));
                let mut response = RuntimeResponse::new(if initial {
                    ResponseStatus::Unknown
                } else {
                    ResponseStatus::Observed
                });
                if !initial {
                    response.swap = Some(serde_json::json!({"trade_id_hex":expected,
                    "abort_observation":{"financial_effects":false}}));
                }
                read.reply.send(response).unwrap();
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        let before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        assert!(
            client
                .reobserve_retained_swap_abort(&retained, &trade)
                .unwrap()
                .status
                == ResponseStatus::Observed
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            before
        );
        actor.join().unwrap();
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn retained_abort_reobservation_refuses_other_commands_trade_and_receipt() {
        use crate::swap_owner::{Command, ExternalCommand};
        let fixture = Fixture::new();
        let client = fixture.client();
        let trade = "33".repeat(32);
        for operation in [
            Command::Fund {
                admission: None,
                command_id: "01".repeat(16),
                approval_id_hex: "11".repeat(32),
                claimant_root_hex: "22".repeat(32),
                fee: 1,
            },
            Command::Continue {
                command_id: "02".repeat(16),
            },
            Command::External {
                trade_id_hex: trade.clone(),
                operation: ExternalCommand::Status,
            },
            Command::External {
                trade_id_hex: trade.clone(),
                operation: ExternalCommand::Observe,
            },
        ] {
            let retained = client.retain_swap(operation).unwrap();
            assert!(matches!(
                client.reobserve_retained_swap_abort(&retained, &trade),
                Err(ClientError::Invalid)
            ));
            assert!(!client.receipt_file(&retained).unwrap().exists());
        }
        let retained = client
            .retain_swap(Command::External {
                trade_id_hex: trade.clone(),
                operation: ExternalCommand::Abort,
            })
            .unwrap();
        assert!(
            client
                .reobserve_retained_swap_abort(&retained, &trade)
                .is_err()
        );
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        assert!(matches!(
            client.reobserve_retained_swap_abort(&retained, &"44".repeat(32)),
            Err(ClientError::Context)
        ));
        let path = client.receipt_file(&retained).unwrap();
        let mut receipt: ReceiptRecord = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        receipt.request_sha256_hex = "ff".repeat(32);
        fs::write(&path, encode(&receipt).unwrap()).unwrap();
        assert!(matches!(
            client.reobserve_retained_swap_abort(&retained, &trade),
            Err(ClientError::Context)
        ));
        assert!(matches!(
            client.query_original(&retained),
            Err(ClientError::Invalid)
        ));
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn swap_only_financial_requests_have_stable_ids_or_automatic_queries() {
        use crate::swap_owner::Command;
        let fixture = Fixture::new();
        let client = fixture.client();
        for command in [
            Command::Fund {
                admission: None,
                command_id: "01".repeat(16),
                approval_id_hex: "11".repeat(32),
                claimant_root_hex: "22".repeat(32),
                fee: 1,
            },
            Command::ProtectiveClaim {
                admission: None,
                command_id: "03".repeat(16),
                trade_id_hex: "33".repeat(32),
                fee: 1,
            },
            Command::Refund {
                admission: None,
                command_id: "02".repeat(16),
                trade_id_hex: "33".repeat(32),
                fee: 1,
            },
        ] {
            let retained = client.retain_swap(command.clone()).unwrap();
            assert_eq!(retained.local_request_id(), retained.command_id().unwrap());
            assert_eq!(
                client.retain_swap(command).unwrap().request_sha256_hex(),
                retained.request_sha256_hex()
            );
        }
        for command in [
            Command::Approve {
                agreement_b64: cec_api::encode(&[1]),
                expected_b64: cec_api::encode(&[2]),
                role: cec_swap_core::nam_terms::Role::NativeContributor,
                identity_hex: "44".repeat(32),
            },
            Command::ImportEscrow {
                approval_id_hex: "55".repeat(32),
                funder_root_hex: "66".repeat(32),
                funding_tx_hex: "77".repeat(32),
                frame_b64: cec_api::encode(&[3]),
            },
            Command::External {
                trade_id_hex: "33".repeat(32),
                operation: crate::swap_owner::ExternalCommand::Status,
            },
            Command::Status { trade_id_hex: None },
        ] {
            let retained = client.retain_swap(command).unwrap();
            assert!(retained.command_id().is_none());
            assert!(matches!(
                client.query_original(&retained),
                Err(ClientError::Invalid)
            ));
            assert!(matches!(
                client.deliver_or_query_swap(&retained),
                Err(ClientError::Invalid)
            ));
            assert!(matches!(
                client.continue_original_swap(&retained),
                Err(ClientError::Invalid)
            ));
            assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
            assert!(matches!(
                client.deliver_once(&retained),
                Err(ClientError::AlreadyAttempted)
            ));
        }
        let continuation = client
            .retain_swap(Command::Continue {
                command_id: "03".repeat(16),
            })
            .unwrap();
        assert!(matches!(
            client.continue_original_swap(&continuation),
            Err(ClientError::Invalid)
        ));
        assert!(matches!(
            client.deliver_or_query_swap(&continuation),
            Err(ClientError::Invalid)
        ));
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn deposit_command() -> TypedRuntimeCommand {
        TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Deposit {
                fee: 7,
                pool: "a1".repeat(32),
                role: crate::dpos_owner::DepositRole::Delegation,
                principal_atoms: 123,
                source: "b2".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn deposit_refusal_receipt(retained: &RetainedCommand) -> ReceiptRecord {
        ReceiptRecord {
            schema: RECEIPT_SCHEMA.into(),
            local_request_id: retained.local_request_id().into(),
            request_sha256_hex: retained.request_sha256_hex().into(),
            phase: ReceiptPhase::ReplyObserved,
            response: RuntimeResponse::refused(ResponseCode::HistoryNotReady),
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn adopt_command() -> TypedRuntimeCommand {
        TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Adopt {
                fee: 7,
                entitlement: "c3".repeat(32),
                admission: crate::WalletAdmissionPolicy::NoExpiration,
            },
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_adopt_history_refusal_returns_exact_original_without_ipc_or_writes() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(adopt_command()).unwrap();
        assert!(
            client
                .validate_original_staking_adopt_history_refusal(&retained)
                .is_err()
        );
        let receipt_path = client.receipt_file(&retained).unwrap();
        new_file(
            &receipt_path,
            &encode(&deposit_refusal_receipt(&retained)).unwrap(),
        )
        .unwrap();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        let names_before: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let original = client
            .validate_original_staking_adopt_history_refusal(&retained)
            .unwrap();
        let TypedRuntimeCommand::Staking {
            operation: expected,
        } = adopt_command()
        else {
            unreachable!()
        };
        assert_eq!(
            serde_json::to_value(original).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert!(matches!(
            client.validate_original_staking_deposit_history_refusal(&retained),
            Err(ClientError::Invalid)
        ));
        assert!(!fixture.socket().exists());
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
        let names_after: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names_before, names_after);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn protected_staking_adopt_refusal_digest_binds_exact_authenticated_logical_receipt() {
        let fixture = Fixture::new();
        let client = RuntimeClient::open_protected(
            &fixture.socket(),
            &fixture.directory.join("state"),
            protected_key(&fixture),
        )
        .unwrap();
        let retained = client.retain(adopt_command()).unwrap();
        let receipt_path = client.receipt_path(retained.local_request_id()).unwrap();
        let mut logical = encode(&deposit_refusal_receipt(&retained)).unwrap();
        // Hash the exact authenticated record, including valid JSON whitespace,
        // rather than a re-encoding or the randomized encrypted envelope.
        logical.extend_from_slice(b"\n ");
        client.new_record(&receipt_path, &logical).unwrap();
        let request_path = client.request_path(retained.local_request_id()).unwrap();
        let request_before = fs::read(&request_path).unwrap();
        let envelope = fs::read(&receipt_path).unwrap();
        assert_ne!(envelope, logical);
        let names_before: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        let (original, digest) = client
            .validate_original_staking_adopt_history_refusal_with_digest(&retained)
            .unwrap();
        assert_eq!(digest, hash(&logical));
        assert_ne!(digest, hash(&envelope));
        let TypedRuntimeCommand::Staking {
            operation: expected,
        } = adopt_command()
        else {
            unreachable!()
        };
        assert_eq!(
            serde_json::to_value(original).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert_eq!(fs::read(&request_path).unwrap(), request_before);
        assert_eq!(fs::read(&receipt_path).unwrap(), envelope);
        assert!(!fixture.socket().exists());
        let names_after: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|entry| entry.unwrap().file_name())
            .collect();
        assert_eq!(names_before, names_after);
        let mut corrupt = envelope;
        let last = corrupt.len() - 1;
        corrupt[last] ^= 1;
        fs::write(&receipt_path, corrupt).unwrap();
        assert!(
            client
                .validate_original_staking_adopt_history_refusal_with_digest(&retained)
                .is_err()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_adopt_history_refusal_rejects_uncertainty_payloads_and_changed_context() {
        use serde_json::json;
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(adopt_command()).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let good = serde_json::to_value(deposit_refusal_receipt(&retained)).unwrap();
        new_file(&receipt_path, &serde_json::to_vec(&good).unwrap()).unwrap();
        for (pointer, replacement) in [
            ("/schema", json!("unsupported-receipt")),
            ("/local_request_id", json!("00".repeat(16))),
            ("/request_sha256_hex", json!("ff".repeat(32))),
            ("/phase", json!("delivery_attempted_unknown")),
            ("/response/schema", json!("unsupported-response")),
            ("/response/status", json!("unknown")),
            ("/response/status", json!("deferred")),
            ("/response/status", json!("accepted")),
            ("/response/status", json!("observed")),
            ("/response/error_code", json!("RUNTIME_REFUSED")),
            ("/response/error_code", json!(null)),
            ("/response/command_id", json!("01".repeat(16))),
            ("/response/payload", json!({})),
            ("/response/received_spendability", json!({})),
            ("/response/contact_payment", json!({"result":"dismissed"})),
            ("/response/staking", json!({})),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            fs::write(&receipt_path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(
                client
                    .validate_original_staking_adopt_history_refusal(&retained)
                    .is_err(),
                "{pointer}"
            );
        }
        fs::write(&receipt_path, serde_json::to_vec(&good).unwrap()).unwrap();
        for command in [
            deposit_command(),
            TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Status,
            },
        ] {
            let wrong = client.retain(command).unwrap();
            assert!(matches!(
                client.validate_original_staking_adopt_history_refusal(&wrong),
                Err(ClientError::Invalid)
            ));
        }
        let mut altered = client.load(retained.local_request_id()).unwrap();
        altered.record.request_sha256_hex = "ff".repeat(32);
        assert!(matches!(
            client.validate_original_staking_adopt_history_refusal(&altered),
            Err(ClientError::Context)
        ));
        let request_path = client.request_file(&retained).unwrap();
        let before = fs::read(&request_path).unwrap();
        for change_fee in [false, true] {
            let mut changed: RequestRecord = serde_json::from_slice(&before).unwrap();
            let TypedRuntimeCommand::Staking {
                operation:
                    crate::dpos_owner::Command::Adopt {
                        fee,
                        entitlement,
                        admission: crate::WalletAdmissionPolicy::NoExpiration,
                    },
            } = &mut changed.request.command
            else {
                unreachable!()
            };
            if change_fee {
                *fee += 1;
            } else {
                *entitlement = "d4".repeat(32);
            }
            fs::write(&request_path, encode(&changed).unwrap()).unwrap();
            assert!(
                client
                    .validate_original_staking_adopt_history_refusal(&retained)
                    .is_err()
            );
            changed.request_sha256_hex = hash(&encode(&changed.request).unwrap());
            fs::write(&request_path, encode(&changed).unwrap()).unwrap();
            assert!(
                client
                    .validate_original_staking_adopt_history_refusal(&retained)
                    .is_err()
            );
        }
        fs::write(&request_path, &before).unwrap();
        assert!(
            client
                .validate_original_staking_adopt_history_refusal(&retained)
                .is_ok()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_adopt_query_original_only_requests_exact_readonly_lookup() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(adopt_command()).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        new_file(
            &receipt_path,
            &encode(&deposit_refusal_receipt(&retained)).unwrap(),
        )
        .unwrap();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            for _ in 0..2 {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(message.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupAdopt { fee: 7, entitlement , admission: crate::WalletAdmissionPolicy::NoExpiration,}
                } if entitlement == "c3".repeat(32)));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.staking = Some(serde_json::json!({"audited":true,"retained":false}));
                message.reply.send(response).unwrap();
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(client.query_original(&retained).unwrap().status == ResponseStatus::Observed);
        let reopened = fixture.client();
        let same = reopened.load(retained.local_request_id()).unwrap();
        assert!(reopened.query_original(&same).unwrap().status == ResponseStatus::Observed);
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(fs::read(receipt_path).unwrap(), receipt_before);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_unknown_preparation_queries_exact_lookup_without_receipt_or_request_mutation() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let original = crate::dpos_owner::Command::RealizeEntry {
            fee: 7,
            claim: "c3".repeat(32),
            admission: crate::WalletAdmissionPolicy::NoExpiration,
        };
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: original.clone(),
            })
            .unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let mut receipt = deposit_refusal_receipt(&retained);
        receipt.phase = ReceiptPhase::DeliveryAttemptedUnknown;
        receipt.response = unknown(None);
        new_file(&receipt_path, &encode(&receipt).unwrap()).unwrap();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            for _ in 0..2 {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                let TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupPreparation { original: selected },
                } = message.command
                else {
                    panic!("query must not dispatch preparation or generic status")
                };
                assert_eq!(
                    serde_json::to_value(selected).unwrap(),
                    serde_json::to_value(&original).unwrap()
                );
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.staking = Some(
                    serde_json::json!({"plan":"a1".repeat(32),"retained":true,"audited":true}),
                );
                message.reply.send(response).unwrap();
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let response = client.query_original(&retained).unwrap();
        assert_eq!(response.staking.unwrap()["plan"], "a1".repeat(32));
        let reopened = fixture.client();
        let same = reopened.load(retained.local_request_id()).unwrap();
        assert!(reopened.query_original(&same).unwrap().status == ResponseStatus::Observed);
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(fs::read(receipt_path).unwrap(), receipt_before);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_changed_request_fails_before_ipc() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let mut changed = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::RealizeEntry {
                    fee: 7,
                    claim: "c3".repeat(32),
                    admission: crate::WalletAdmissionPolicy::NoExpiration,
                },
            })
            .unwrap();
        changed.record.request_sha256_hex = "ff".repeat(32);
        assert!(matches!(
            client.query_original(&changed),
            Err(ClientError::Context)
        ));
        assert!(
            RuntimeClient::open(&fixture.directory.join("another.sock"), &client.state).is_err()
        );
        assert!(!fixture.socket().exists());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_deposit_history_refusal_validation_returns_exact_original_without_ipc_or_writes() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(deposit_command()).unwrap();
        assert!(
            client
                .validate_original_staking_deposit_history_refusal(&retained)
                .is_err()
        );
        let receipt_path = client.receipt_file(&retained).unwrap();
        new_file(
            &receipt_path,
            &encode(&deposit_refusal_receipt(&retained)).unwrap(),
        )
        .unwrap();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        let names_before: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        let original = client
            .validate_original_staking_deposit_history_refusal(&retained)
            .unwrap();
        let TypedRuntimeCommand::Staking {
            operation: expected,
        } = deposit_command()
        else {
            unreachable!()
        };
        assert_eq!(
            serde_json::to_value(original).unwrap(),
            serde_json::to_value(expected).unwrap()
        );
        assert!(!fixture.socket().exists());
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
        let names_after: Vec<_> = fs::read_dir(&client.state)
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(names_after, names_before);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_deposit_history_refusal_validation_refuses_uncertainty_extra_payloads_and_mutations()
    {
        use serde_json::json;
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(deposit_command()).unwrap();
        let receipt_path = client.receipt_file(&retained).unwrap();
        let good = serde_json::to_value(deposit_refusal_receipt(&retained)).unwrap();
        new_file(&receipt_path, &serde_json::to_vec(&good).unwrap()).unwrap();
        for (pointer, replacement) in [
            ("/schema", json!("unsupported-receipt")),
            ("/local_request_id", json!("00".repeat(16))),
            ("/request_sha256_hex", json!("ff".repeat(32))),
            ("/phase", json!("delivery_attempted_unknown")),
            ("/response/schema", json!("unsupported-response")),
            ("/response/status", json!("unknown")),
            ("/response/status", json!("deferred")),
            ("/response/status", json!("accepted")),
            ("/response/status", json!("observed")),
            ("/response/error_code", json!("RUNTIME_REFUSED")),
            ("/response/error_code", json!(null)),
            ("/response/command_id", json!("01".repeat(16))),
            (
                "/response/payload",
                json!({"generation":1,"verified_height":2,"private_scan_height":2,
                "pending_commands":0,"paused":false,"sync_phase":"cached","seed_only_guard":false,
                "contradiction_guard":false,"requested_target_height":null,"untrusted_target_height":null}),
            ),
            (
                "/response/received_spendability",
                json!({"included":false,"owned_output_count":0,
                "witness_verified_output_count":0,"verified_height":2,"private_scan_height":2}),
            ),
            ("/response/contact_payment", json!({"result":"dismissed"})),
            ("/response/staking", json!({})),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            fs::write(&receipt_path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(
                client
                    .validate_original_staking_deposit_history_refusal(&retained)
                    .is_err(),
                "{pointer}"
            );
        }
        fs::write(&receipt_path, serde_json::to_vec(&good).unwrap()).unwrap();
        let wrong = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Status,
            })
            .unwrap();
        assert!(matches!(
            client.validate_original_staking_deposit_history_refusal(&wrong),
            Err(ClientError::Invalid)
        ));
        let mut altered = client.load(retained.local_request_id()).unwrap();
        altered.record.request_sha256_hex = "ff".repeat(32);
        assert!(matches!(
            client.validate_original_staking_deposit_history_refusal(&altered),
            Err(ClientError::Context)
        ));
        let request_path = client.request_file(&retained).unwrap();
        let before = fs::read(&request_path).unwrap();
        let mut changed: RequestRecord = serde_json::from_slice(&before).unwrap();
        let TypedRuntimeCommand::Staking {
            operation:
                crate::dpos_owner::Command::Deposit {
                    principal_atoms, ..
                },
        } = &mut changed.request.command
        else {
            unreachable!()
        };
        *principal_atoms += 1;
        fs::write(&request_path, encode(&changed).unwrap()).unwrap();
        assert!(
            client
                .validate_original_staking_deposit_history_refusal(&retained)
                .is_err()
        );
        changed.request_sha256_hex = hash(&encode(&changed.request).unwrap());
        fs::write(&request_path, encode(&changed).unwrap()).unwrap();
        assert!(
            client
                .validate_original_staking_deposit_history_refusal(&retained)
                .is_err()
        );
        fs::write(&request_path, &before).unwrap();
        assert!(
            client
                .validate_original_staking_deposit_history_refusal(&retained)
                .is_ok()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn original_submission_fixture() -> (Fixture, RuntimeClient, RetainedCommand) {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit {
                    plan: "a1".repeat(32),
                },
            })
            .unwrap();
        let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
        response.staking = Some(serde_json::json!({"plan":"a1".repeat(32),"submission":"QUEUED"}));
        let receipt = ReceiptRecord {
            schema: RECEIPT_SCHEMA.into(),
            local_request_id: retained.local_request_id().into(),
            request_sha256_hex: retained.request_sha256_hex().into(),
            phase: ReceiptPhase::ReplyObserved,
            response,
        };
        new_file(
            &client.receipt_file(&retained).unwrap(),
            &encode(&receipt).unwrap(),
        )
        .unwrap();
        (fixture, client, retained)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn b06_submission_observation() -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(serde_json::json!({
            "schema":"cec-dpos-retained-plan-v2","admission":{"policy":"no_expiration"},"freshness":"retained","audited":true,
            "plan":"a1".repeat(32),"proof_started":true,"transaction":"b2".repeat(32),
            "candidate_sha256":"c3".repeat(32),"confirmed":null,"submission_continuation":null,
            "submission_storage":{"original":"archived","continuation_result":"absent"},
            "submission_reply":{"plan":"a1".repeat(32),"transaction":"b2".repeat(32),
                "candidate_sha256":"c3".repeat(32),"submission":{"status":"UNKNOWN",
                    "observation":"TRANSPORT_UNCERTAIN","api_code":"UNAVAILABLE"}}
        }));
        response
    }

    // This is a client/IPC contract regression, not evidence of native payment.
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn b06_original_submission_uses_current_lookup_and_consumes_only_one_client_attempt() {
        let (fixture, client, retained) = original_submission_fixture();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let request_hash = retained.request_sha256_hex().to_owned();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let peer = std::thread::spawn(move || {
            for first in [true, false] {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(&message.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupPlan { plan }
                } if plan == &"a1".repeat(32)));
                message.reply.send(b06_submission_observation()).unwrap();
                if first {
                    let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                    assert!(matches!(&message.command, TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::ContinueSubmission {
                            plan, original_request_sha256, transaction, candidate_sha256, correction_id,
                        }
                    } if plan == &"a1".repeat(32) && original_request_sha256 == &request_hash
                        && transaction == &"b2".repeat(32) && candidate_sha256 == &"c3".repeat(32)
                        && correction_id == &"d4".repeat(32)));
                    message.reply.send(unknown(None)).unwrap();
                }
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(
            client
                .continue_original_staking_submission_inner(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32),
                    None
                )
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        let reopened = fixture.client();
        assert!(
            reopened
                .continue_original_staking_submission_inner(
                    &retained,
                    &"e5".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32),
                    None
                )
                .unwrap()
                .status
                == ResponseStatus::Observed
        );
        peer.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            receipt_before
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn b06_submission_continuation_requires_its_exact_fresh_native_grant() {
        let (_fixture, mut client, retained) = original_submission_fixture();
        let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
        let session = authority
            .open_session_if(&authority.authentication_stamp().unwrap())
            .unwrap();
        client.managed = Some(ManagedSession {
            authority: authority.clone(),
            session: session.clone(),
            identity: [83; 32],
        });
        let command = client
            .original_staking_submission_continuation_command(
                &retained,
                &"d4".repeat(32),
                &"a1".repeat(32),
                &"b2".repeat(32),
                &"c3".repeat(32),
            )
            .unwrap();
        assert!(crate::native_chain_trust::requires_current(&command));
        assert!(matches!(
            client.check_delivery_authorization(&command, None),
            Err(ClientError::Authorization)
        ));
        let original_preview = authority
            .preview_runtime(&session, retained.command())
            .unwrap();
        let original_grant = authority
            .approve_ordinary(&session, &original_preview)
            .unwrap();
        assert!(matches!(
            client.check_delivery_authorization(&command, Some(&original_grant)),
            Err(ClientError::Authorization)
        ));
        let preview = authority.preview_runtime(&session, &command).unwrap();
        let grant = authority.approve_ordinary(&session, &preview).unwrap();
        assert!(
            client
                .check_delivery_authorization(&command, Some(&grant))
                .is_ok()
        );
        let changed = client
            .original_staking_submission_continuation_command(
                &retained,
                &"e5".repeat(32),
                &"a1".repeat(32),
                &"b2".repeat(32),
                &"c3".repeat(32),
            )
            .unwrap();
        assert!(matches!(
            client.check_delivery_authorization(&changed, Some(&grant)),
            Err(ClientError::Authorization)
        ));
        authority.revoke();
        assert!(
            client
                .check_delivery_authorization(&command, Some(&grant))
                .is_err()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn b06_submission_pending_or_consumed_original_is_observation_only() {
        let plan = "a1".repeat(32);
        let original = b06_submission_observation();
        assert!(!staking_submission_observation(&original, &plan).unwrap().2);
        for status in ["PENDING_UNKNOWN", "CHECKPOINTED", "FINAL_NOT_YET_SPENDABLE"] {
            let mut observed = original.clone();
            observed.staking.as_mut().unwrap()["submission_reply"]["submission"]["status"] =
                serde_json::json!(status);
            assert!(staking_submission_observation(&observed, &plan).unwrap().2);
        }
        let mut consumed = original.clone();
        consumed.staking.as_mut().unwrap()["submission_continuation"] = serde_json::json!({
            "binding":{"plan":plan,"transaction":"b2".repeat(32),"candidate_sha256":"c3".repeat(32),
                "original_request_sha256":"d4".repeat(32),"correction_id":"e5".repeat(32),"original_intent_sha256":"f6".repeat(32)},
            "result":null
        });
        consumed.staking.as_mut().unwrap()["submission_storage"]["continuation_result"] =
            serde_json::json!("pending");
        assert!(staking_submission_observation(&consumed, &plan).unwrap().2);
        assert_eq!(
            consumed.staking.as_ref().unwrap()["submission_reply"],
            original.staking.as_ref().unwrap()["submission_reply"]
        );
        let mut wrong = original.clone();
        wrong.staking.as_mut().unwrap()["submission_reply"]["candidate_sha256"] =
            serde_json::json!("e5".repeat(32));
        assert!(staking_submission_observation(&wrong, &plan).is_err());
        // Legacy Status shape is not current single-original audit DATA.
        assert!(staking_submission_observation(&submission_status(), &plan).is_err());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn submission_status() -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(
            serde_json::json!({"plans":[{"plan":"a1".repeat(32),"tx":"b2".repeat(32),
            "confirmed":null,"submission_reply":{"plan":"a1".repeat(32),"transaction":"b2".repeat(32),
                "candidate_sha256":"c3".repeat(32),"submission":{"tx_id_hex":"b2".repeat(32),"status":"PENDING_UNKNOWN"}}}]}),
        );
        response
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn submission_check() -> RuntimeResponse {
        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
        response.staking = Some(
            serde_json::json!({"plan":"a1".repeat(32),"transaction":"b2".repeat(32),
            "candidate_sha256":"c3".repeat(32),"eligible":true}),
        );
        response
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    fn expect_submission_command(
        inbox: &runtime_ipc::RuntimeReceivers,
        kind: &str,
        response: RuntimeResponse,
    ) {
        let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
        match (&message.command, kind) {
            (
                TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Status,
                },
                "status",
            ) => (),
            (
                TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Check { plan },
                },
                "check",
            )
            | (
                TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Submit { plan },
                },
                "submit",
            ) if plan == &"a1".repeat(32) => (),
            _ => panic!("unexpected submission continuation command"),
        }
        message.reply.send(response).unwrap();
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_submission_correction_refuses_missing_native_reply_without_dispatch() {
        let (fixture, client, retained) = original_submission_fixture();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            let mut missing = submission_status();
            missing.staking.as_mut().unwrap()["plans"][0]["submission_reply"] =
                serde_json::Value::Null;
            expect_submission_command(&inbox, "status", missing);
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32),
                )
                .is_err()
        );
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            receipt_before
        );
        assert!(
            !client
                .state
                .join(format!(
                    "{}.staking-submission-correction.json",
                    retained.local_request_id()
                ))
                .exists()
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_submission_correction_dispatches_once_and_unknown_reopen_only_queries() {
        let (fixture, client, retained) = original_submission_fixture();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            expect_submission_command(&inbox, "status", submission_status());
            expect_submission_command(&inbox, "check", submission_check());
            expect_submission_command(&inbox, "submit", unknown(None));
            expect_submission_command(&inbox, "status", submission_status());
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .unwrap()
                .status
                == ResponseStatus::Unknown
        );
        let reopened = fixture.client();
        let same = reopened.load(retained.local_request_id()).unwrap();
        assert!(
            reopened
                .continue_original_staking_submission(
                    &same,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .unwrap()
                .status
                == ResponseStatus::Observed
        );
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            receipt_before
        );
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::AlreadyAttempted)
        ));
        assert_eq!(
            fs::read_dir(&client.state)
                .unwrap()
                .filter(|p| p
                    .as_ref()
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .ends_with(".staking-submission-correction.json"))
                .count(),
            1
        );
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_submission_correction_rejects_original_or_candidate_binding_changes() {
        use serde_json::json;
        let (fixture, client, retained) = original_submission_fixture();
        for correction in ["", "xyz", &"00".repeat(32), &"D4".repeat(32)] {
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        correction,
                        &"a1".repeat(32),
                        &"b2".repeat(32),
                        &"c3".repeat(32)
                    )
                    .is_err()
            );
        }
        let receipt_path = client.receipt_file(&retained).unwrap();
        let before = fs::read(&receipt_path).unwrap();
        let good: serde_json::Value = serde_json::from_slice(&before).unwrap();
        for (pointer, replacement) in [
            ("/schema", json!("other")),
            ("/local_request_id", json!("00".repeat(16))),
            ("/request_sha256_hex", json!("ff".repeat(32))),
            ("/phase", json!("delivery_attempted_unknown")),
            ("/response/status", json!("unknown")),
            ("/response/status", json!("refused")),
            ("/response/status", json!("deferred")),
            ("/response/error_code", json!("HISTORY_NOT_READY")),
            ("/response/staking/plan", json!("e5".repeat(32))),
            ("/response/staking/submission", json!("PENDING_UNKNOWN")),
            ("/response/contact_payment", json!({"result":"dismissed"})),
        ] {
            let mut changed = good.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            fs::write(&receipt_path, serde_json::to_vec(&changed).unwrap()).unwrap();
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        &"d4".repeat(32),
                        &"a1".repeat(32),
                        &"b2".repeat(32),
                        &"c3".repeat(32)
                    )
                    .is_err(),
                "{pointer}"
            );
        }
        fs::write(&receipt_path, &before).unwrap();
        let mut changed = client.load(retained.local_request_id()).unwrap();
        changed.record.request_sha256_hex = "ff".repeat(32);
        assert!(
            client
                .continue_original_staking_submission(
                    &changed,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        let request_path = client.request_file(&retained).unwrap();
        let request_before = fs::read(&request_path).unwrap();
        let mut changed_request: RequestRecord = serde_json::from_slice(&request_before).unwrap();
        let TypedRuntimeCommand::Staking {
            operation: crate::dpos_owner::Command::Submit { plan },
        } = &mut changed_request.request.command
        else {
            unreachable!()
        };
        *plan = "e5".repeat(32);
        changed_request.request_sha256_hex = hash(&encode(&changed_request.request).unwrap());
        fs::write(&request_path, encode(&changed_request).unwrap()).unwrap();
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        fs::write(&request_path, &request_before).unwrap();
        let other = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Confirm {
                    plan: "a1".repeat(32),
                },
            })
            .unwrap();
        assert!(matches!(
            client.continue_original_staking_submission(
                &other,
                &"d4".repeat(32),
                &"a1".repeat(32),
                &"b2".repeat(32),
                &"c3".repeat(32)
            ),
            Err(ClientError::Invalid)
        ));
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            expect_submission_command(&inbox, "status", submission_status());
            let mut wrong = submission_check();
            wrong.staking.as_mut().unwrap()["candidate_sha256"] = json!("e5".repeat(32));
            expect_submission_command(&inbox, "check", wrong);
            expect_submission_command(&inbox, "status", submission_status());
            expect_submission_command(&inbox, "check", submission_check());
            let mut queued = RuntimeResponse::new(ResponseStatus::Accepted);
            queued.staking = Some(json!({"plan":"a1".repeat(32),"submission":"QUEUED"}));
            expect_submission_command(&inbox, "submit", queued);
            for (pointer, replacement) in [
                ("/plans/0/plan", json!("e5".repeat(32))),
                ("/plans/0/tx", json!("e5".repeat(32))),
                (
                    "/plans/0/submission_reply/candidate_sha256",
                    json!("e5".repeat(32)),
                ),
            ] {
                let mut status = submission_status();
                *status
                    .staking
                    .as_mut()
                    .unwrap()
                    .pointer_mut(pointer)
                    .unwrap() = replacement;
                expect_submission_command(&inbox, "status", status);
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .unwrap()
                .status
                == ResponseStatus::Accepted
        );
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"e5".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        let mut changed = good;
        changed["response"]["status"] = json!("observed");
        fs::write(&receipt_path, serde_json::to_vec(&changed).unwrap()).unwrap();
        assert!(
            client
                .continue_original_staking_submission(
                    &retained,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        fs::write(&receipt_path, &before).unwrap();
        for _ in 0..3 {
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        &"d4".repeat(32),
                        &"a1".repeat(32),
                        &"b2".repeat(32),
                        &"c3".repeat(32)
                    )
                    .is_err()
            );
        }
        actor.join().unwrap();
        assert_eq!(fs::read(&receipt_path).unwrap(), before);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_submission_correction_requires_externally_selected_plan_transaction_and_candidate() {
        let (fixture, client, retained) = original_submission_fixture();
        let other = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit {
                    plan: "e5".repeat(32),
                },
            })
            .unwrap();
        let mut response = RuntimeResponse::new(ResponseStatus::Accepted);
        response.staking = Some(serde_json::json!({"plan":"e5".repeat(32),"submission":"QUEUED"}));
        let receipt = ReceiptRecord {
            schema: RECEIPT_SCHEMA.into(),
            local_request_id: other.local_request_id().into(),
            request_sha256_hex: other.request_sha256_hex().into(),
            phase: ReceiptPhase::ReplyObserved,
            response,
        };
        new_file(
            &client.receipt_file(&other).unwrap(),
            &encode(&receipt).unwrap(),
        )
        .unwrap();
        assert!(
            client
                .continue_original_staking_submission(
                    &other,
                    &"d4".repeat(32),
                    &"a1".repeat(32),
                    &"b2".repeat(32),
                    &"c3".repeat(32)
                )
                .is_err()
        );
        assert!(!fixture.socket().exists());
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            for terminal in [false, false, true, true] {
                let mut response = submission_status();
                if terminal {
                    response.staking.as_mut().unwrap()["plans"][0]["submission_reply"]["submission"]
                        ["status"] = serde_json::json!("CHECKPOINTED");
                }
                expect_submission_command(&inbox, "status", response);
            }
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        for _ in 0..2 {
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        &"d4".repeat(32),
                        &"a1".repeat(32),
                        &"e5".repeat(32),
                        &"c3".repeat(32)
                    )
                    .is_err()
            );
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        &"d4".repeat(32),
                        &"a1".repeat(32),
                        &"b2".repeat(32),
                        &"e5".repeat(32)
                    )
                    .is_err()
            );
        }
        actor.join().unwrap();
        assert!(!fs::read_dir(&client.state).unwrap().any(|p| {
            p.unwrap()
                .file_name()
                .to_string_lossy()
                .ends_with(".staking-submission-correction.json")
        }));
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_submission_correction_observes_terminal_original_without_dispatch() {
        for confirmed in [false, true] {
            let (fixture, client, retained) = original_submission_fixture();
            let (channels, inbox) = runtime_ipc::bounded_actor_channels();
            let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
            let actor = std::thread::spawn(move || {
                let mut status = submission_status();
                if confirmed {
                    status.staking.as_mut().unwrap()["plans"][0]["confirmed"] =
                        serde_json::json!([717, 0]);
                } else {
                    status.staking.as_mut().unwrap()["plans"][0]["submission_reply"]["submission"]
                        ["status"] = serde_json::json!("CHECKPOINTED");
                }
                expect_submission_command(&inbox, "status", status);
                assert!(
                    inbox
                        .normal
                        .recv_timeout(Duration::from_millis(100))
                        .is_err()
                );
            });
            assert!(
                client
                    .continue_original_staking_submission(
                        &retained,
                        &"d4".repeat(32),
                        &"a1".repeat(32),
                        &"b2".repeat(32),
                        &"c3".repeat(32)
                    )
                    .unwrap()
                    .status
                    == ResponseStatus::Observed
            );
            actor.join().unwrap();
            assert!(
                !client
                    .state
                    .join(format!(
                        "{}.staking-submission-correction.json",
                        retained.local_request_id()
                    ))
                    .exists()
            );
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn confirmation_lookup_query_repeats_exact_read_and_preserves_original_receipt() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let plan = "a1".repeat(32);
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan: plan.clone() },
            })
            .unwrap();
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        let before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            let lookup = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(&lookup.command, TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan: requested }
            } if requested == &plan));
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.staking = Some(
                serde_json::json!({"schema":"cec-dpos-confirmation-observation-v1",
                "freshness":"cached", "completed":true, "plan":plan, "transaction":"b2".repeat(32),
                "height":717, "action":18, "outputs":1, "payout_atoms":0,
                "payout_nullifier":null, "reserve_result":null}),
            );
            lookup.reply.send(response).unwrap();
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let response = client.query_original(&retained).unwrap();
        assert!(response.status == ResponseStatus::Observed);
        assert_eq!(response.staking.unwrap()["completed"], true);
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            before
        );
        assert!(matches!(
            client.continue_original_staking_confirmation(&retained, || true),
            Err(ClientError::Invalid)
        ));
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn confirmation_lookup_delivery_refuses_unvalidated_success() {
        for status in [
            ResponseStatus::Observed,
            ResponseStatus::Accepted,
            ResponseStatus::Stopped,
        ] {
            let fixture = Fixture::new();
            let client = fixture.client();
            let plan = "a1".repeat(32);
            let retained = client
                .retain(TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupConfirmation { plan },
                })
                .unwrap();
            let (channels, inbox) = runtime_ipc::bounded_actor_channels();
            let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
            let actor = std::thread::spawn(move || {
                let lookup = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                let mut response = RuntimeResponse::new(status);
                response.staking = Some(
                    serde_json::json!({"schema":"cec-dpos-confirmation-observation-v1",
                    "freshness":"current", "completed":false, "plan":"c3".repeat(32)}),
                );
                lookup.reply.send(response).unwrap();
                assert!(
                    inbox
                        .normal
                        .recv_timeout(Duration::from_millis(100))
                        .is_err()
                );
            });
            assert!(matches!(
                client.deliver_once(&retained),
                Err(ClientError::Context)
            ));
            actor.join().unwrap();
            let receipt: ReceiptRecord =
                serde_json::from_slice(&fs::read(client.receipt_file(&retained).unwrap()).unwrap())
                    .unwrap();
            assert!(receipt.response.status == ResponseStatus::Unknown);
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn managed_staking_confirmation_continuation_approves_after_lookup_and_preserves_original() {
        use std::sync::atomic::{AtomicBool, Ordering};
        for case in [
            "valid",
            "completed",
            "lookup-parent",
            "approval-parent",
            "wrong-grant",
        ] {
            let fixture = Fixture::new();
            let authority = InteractiveAuthority::new([81; 32], true, [82; 32]).unwrap();
            let session = authority
                .open_session_if(&authority.authentication_stamp().unwrap())
                .unwrap();
            let client = RuntimeClient::open_protected_managed(
                &fixture.socket(),
                &fixture.directory.join("state"),
                protected_key(&fixture),
                authority.clone(),
                session.clone(),
            )
            .unwrap();
            let plan = "a1".repeat(32);
            let retained = client
                .retain(TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Confirm { plan: plan.clone() },
                })
                .unwrap();
            let original_grant = authority
                .approve_ordinary(
                    &session,
                    &authority
                        .preview_runtime(&session, retained.command())
                        .unwrap(),
                )
                .unwrap();
            let allowed = Arc::new(AtomicBool::new(true));
            let looked_up = Arc::new(AtomicBool::new(false));
            let actor_allowed = allowed.clone();
            let actor_lookup = looked_up.clone();
            let actor_authority = authority.clone();
            let expected = plan.clone();
            let (channels, inbox) = runtime_ipc::bounded_actor_channels();
            let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
            let actor = std::thread::spawn(move || {
                let original = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(&original.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Confirm { plan }
                } if plan == &expected));
                actor_authority
                    .admit_runtime(original.authorization.as_ref(), &original.command)
                    .unwrap();
                original
                    .reply
                    .send(RuntimeResponse::refused(ResponseCode::HistoryNotReady))
                    .unwrap();
                let lookup = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(&lookup.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupConfirmation { plan }
                } if plan == &expected));
                actor_authority
                    .admit_runtime(lookup.authorization.as_ref(), &lookup.command)
                    .unwrap();
                actor_lookup.store(true, Ordering::SeqCst);
                if case == "lookup-parent" {
                    actor_allowed.store(false, Ordering::SeqCst);
                }
                let mut observation = RuntimeResponse::new(ResponseStatus::Observed);
                observation.staking = Some(serde_json::json!({
                    "schema":"cec-dpos-confirmation-observation-v1", "freshness":"current",
                    "plan":expected, "completed":false
                }));
                let effect = serde_json::json!({"plan":expected,"transaction":"b2".repeat(32),
                    "height":717,"action":18,"outputs":1,"payout_atoms":0,
                    "payout_nullifier":null,"reserve_result":null});
                if case == "completed" {
                    let value = observation.staking.as_mut().unwrap();
                    value["completed"] = serde_json::json!(true);
                    value
                        .as_object_mut()
                        .unwrap()
                        .extend(effect.as_object().unwrap().clone());
                }
                lookup.reply.send(observation).unwrap();
                if case == "valid" {
                    let confirm = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                    assert!(matches!(&confirm.command, TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::Confirm { plan }
                    } if plan == &expected));
                    actor_authority
                        .admit_runtime(confirm.authorization.as_ref(), &confirm.command)
                        .unwrap();
                    // Real owning admission consumed the exact new one-use grant.
                    assert!(
                        actor_authority
                            .admit_runtime(confirm.authorization.as_ref(), &confirm.command)
                            .is_err()
                    );
                    let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                    response.staking = Some(effect);
                    confirm.reply.send(response).unwrap();
                }
                assert!(
                    inbox
                        .normal
                        .recv_timeout(Duration::from_millis(100))
                        .is_err(),
                    "{case} dispatched extra effect"
                );
            });
            assert!(
                client
                    .deliver_once_authorized(&retained, &original_grant)
                    .unwrap()
                    .status
                    == ResponseStatus::Refused
            );
            let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
            let receipt_path = client.receipt_file(&retained).unwrap();
            let receipt_before = fs::read(&receipt_path).unwrap();
            // Authenticated lineage must exist before lookup or approval.
            let held = receipt_path.with_extension("held");
            fs::rename(&receipt_path, &held).unwrap();
            assert!(
                client
                    .continue_original_staking_confirmation_authorized(
                        &retained,
                        || true,
                        |_| panic!("missing receipt approved")
                    )
                    .is_err()
            );
            fs::rename(&held, &receipt_path).unwrap();
            let mut crossed = client.load(retained.local_request_id()).unwrap();
            crossed.record.request_sha256_hex = "ff".repeat(32);
            assert!(matches!(
                client.continue_original_staking_confirmation_authorized(
                    &crossed,
                    || true,
                    |_| panic!("crossed original approved")
                ),
                Err(ClientError::Context)
            ));
            let approved = AtomicBool::new(false);
            let result = client.continue_original_staking_confirmation_authorized(
                &retained,
                || allowed.load(Ordering::SeqCst),
                |command| {
                    assert!(looked_up.load(Ordering::SeqCst));
                    assert!(!matches!(case, "completed" | "lookup-parent"));
                    approved.store(true, Ordering::SeqCst);
                    let command = if case == "wrong-grant" {
                        &TypedRuntimeCommand::Pause
                    } else {
                        command
                    };
                    let wire = authority
                        .approve_ordinary(
                            &session,
                            &authority.preview_runtime(&session, command).unwrap(),
                        )
                        .unwrap();
                    if case == "approval-parent" {
                        allowed.store(false, Ordering::SeqCst);
                    }
                    Ok(wire)
                },
            );
            if matches!(case, "valid" | "completed") {
                assert!(result.unwrap().status == ResponseStatus::Observed);
            } else {
                assert!(result.is_err());
            }
            assert_eq!(
                approved.load(Ordering::SeqCst),
                !matches!(case, "completed" | "lookup-parent")
            );
            actor.join().unwrap();
            assert_eq!(
                fs::read(client.request_file(&retained).unwrap()).unwrap(),
                request_before
            );
            assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
            assert!(matches!(
                client.deliver_once_authorized(&retained, &original_grant),
                Err(ClientError::Authorization)
            ));
            let retry_grant = authority
                .approve_ordinary(
                    &session,
                    &authority
                        .preview_runtime(&session, retained.command())
                        .unwrap(),
                )
                .unwrap();
            assert!(matches!(
                client.deliver_once_authorized(&retained, &retry_grant),
                Err(ClientError::AlreadyAttempted)
            ));
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_confirmation_continuation_binds_original_attempt_and_preserves_receipt() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let plan = "a1".repeat(32);
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Confirm { plan: plan.clone() },
            })
            .unwrap();
        assert!(
            client
                .validate_original_staking_confirmation(&retained)
                .is_err()
        );
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        let receipt_path = client.receipt_file(&retained).unwrap();
        // The actual continuation case is an observed local-history refusal.
        let mut receipt: ReceiptRecord =
            serde_json::from_slice(&fs::read(&receipt_path).unwrap()).unwrap();
        receipt.phase = ReceiptPhase::ReplyObserved;
        receipt.response = RuntimeResponse::refused(ResponseCode::HistoryNotReady);
        fs::write(&receipt_path, encode(&receipt).unwrap()).unwrap();
        let request_before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let receipt_before = fs::read(&receipt_path).unwrap();
        assert_eq!(
            client
                .validate_original_staking_confirmation(&retained)
                .unwrap(),
            plan
        );
        let mut changed = client.load(retained.local_request_id()).unwrap();
        changed.record.request_sha256_hex = "ff".repeat(32);
        assert!(matches!(
            client.continue_original_staking_confirmation(&changed, || true),
            Err(ClientError::Context)
        ));
        receipt.request_sha256_hex = "ff".repeat(32);
        fs::write(&receipt_path, encode(&receipt).unwrap()).unwrap();
        assert!(matches!(
            client.continue_original_staking_confirmation(&retained, || true),
            Err(ClientError::Context)
        ));
        fs::write(&receipt_path, &receipt_before).unwrap();
        let wrong = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit { plan: plan.clone() },
            })
            .unwrap();
        assert!(matches!(
            client.continue_original_staking_confirmation(&wrong, || true),
            Err(ClientError::Invalid)
        ));
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let expected = plan.clone();
        let actor = std::thread::spawn(move || {
            let lookup = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(&lookup.command, TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::LookupConfirmation { plan }
            } if plan == &expected));
            let mut incomplete = RuntimeResponse::new(ResponseStatus::Observed);
            incomplete.staking = Some(serde_json::json!({
                "schema":"cec-dpos-confirmation-observation-v1", "freshness":"cached",
                "plan":expected, "completed":false
            }));
            lookup.reply.send(incomplete).unwrap();
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(matches!(&message.command,TypedRuntimeCommand::Staking {
                operation:crate::dpos_owner::Command::Confirm {plan}
            } if plan == &expected));
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.staking = Some(
                serde_json::json!({"plan":expected,"transaction":"b2".repeat(32),"height":717,"action":18,"outputs":1,"payout_atoms":0,"payout_nullifier":null,"reserve_result":null}),
            );
            message.reply.send(response).unwrap();
            assert!(
                inbox
                    .normal
                    .recv_timeout(Duration::from_millis(100))
                    .is_err()
            );
        });
        let response = client
            .continue_original_staking_confirmation(&retained, || true)
            .unwrap();
        assert!(response.status == ResponseStatus::Observed);
        actor.join().unwrap();
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::AlreadyAttempted)
        ));
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            request_before
        );
        assert_eq!(fs::read(&receipt_path).unwrap(), receipt_before);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_confirmation_continuation_observes_completion_and_guards_fallback_parent() {
        use std::sync::{
            Arc,
            atomic::{AtomicBool, Ordering},
        };
        for case in [
            "completed",
            "unknown",
            "refused",
            "malformed",
            "expires-during-lookup",
            "already-expired",
        ] {
            let fixture = Fixture::new();
            let client = fixture.client();
            let plan = "a1".repeat(32);
            let retained = client
                .retain(TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::Confirm { plan: plan.clone() },
                })
                .unwrap();
            assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
            let before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
            let allowed = Arc::new(AtomicBool::new(case != "already-expired"));
            let owner_allowed = allowed.clone();
            let (channels, inbox) = runtime_ipc::bounded_actor_channels();
            let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
            let actor = std::thread::spawn(move || {
                if case == "already-expired" {
                    assert!(
                        inbox
                            .normal
                            .recv_timeout(Duration::from_millis(100))
                            .is_err()
                    );
                    return;
                }
                let lookup = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(&lookup.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupConfirmation { plan: requested }
                } if requested == &plan));
                let response = match case {
                    "unknown" => RuntimeResponse::new(ResponseStatus::Unknown),
                    "refused" => RuntimeResponse::refused(ResponseCode::HistoryNotReady),
                    _ => {
                        let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                        response.staking = Some(serde_json::json!({
                            "schema":"cec-dpos-confirmation-observation-v1", "freshness":"cached",
                            "plan":plan, "completed":false
                        }));
                        let value = response.staking.as_mut().unwrap();
                        if case == "completed" {
                            value["completed"] = serde_json::json!(true);
                            value.as_object_mut().unwrap().extend(serde_json::json!({
                                "transaction":"b2".repeat(32), "height":717, "action":18,
                                "outputs":1, "payout_atoms":0, "payout_nullifier":null, "reserve_result":null
                            }).as_object().unwrap().clone());
                        } else if case == "malformed" {
                            value["authority"] = serde_json::json!(true);
                        } else {
                            owner_allowed.store(false, Ordering::SeqCst);
                        }
                        response
                    }
                };
                lookup.reply.send(response).unwrap();
                assert!(
                    inbox
                        .normal
                        .recv_timeout(Duration::from_millis(100))
                        .is_err(),
                    "{case} dispatched Confirm"
                );
            });
            let result = client.continue_original_staking_confirmation(&retained, || {
                allowed.load(Ordering::SeqCst)
            });
            match case {
                "completed" => assert_eq!(result.unwrap().staking.unwrap()["completed"], true),
                "unknown" => assert!(result.unwrap().status == ResponseStatus::Unknown),
                "refused" => assert!(result.unwrap().status == ResponseStatus::Refused),
                "malformed" => assert!(matches!(result, Err(ClientError::Context))),
                _ => assert!(matches!(result, Err(ClientError::UnknownQueryOriginal))),
            }
            actor.join().unwrap();
            assert_eq!(
                fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
                before
            );
        }
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_confirmation_continuation_refuses_a_different_plan_reply() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Confirm {
                    plan: "a1".repeat(32),
                },
            })
            .unwrap();
        assert!(client.deliver_once(&retained).unwrap().status == ResponseStatus::Unknown);
        let before = fs::read(client.receipt_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let actor = std::thread::spawn(move || {
            let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
            let mut response = RuntimeResponse::new(ResponseStatus::Observed);
            response.staking = Some(
                serde_json::json!({"plan":"c3".repeat(32),"transaction":"b2".repeat(32),"height":717,"action":18,"outputs":1,"payout_atoms":0}),
            );
            message.reply.send(response).unwrap();
        });
        assert!(matches!(
            client.continue_original_staking_confirmation(&retained, || true),
            Err(ClientError::Context)
        ));
        actor.join().unwrap();
        assert_eq!(
            fs::read(client.receipt_file(&retained).unwrap()).unwrap(),
            before
        );
    }

    fn public_budget(
        fixture: &Fixture,
    ) -> (cec_swap_core::public_store::SharedRoleBudget, [u8; 20]) {
        use cec_swap_core::public_policy::PolicyVersion;
        use cec_swap_core::public_store::{RoleLease, SharedRoleBudget, Usage};
        let digest = Sha256::digest(fixture.directory.as_os_str().as_bytes());
        let address: [u8; 20] = digest[..20].try_into().unwrap();
        let role = RoleLease::acquire(11155111, address).unwrap();
        let budget = SharedRoleBudget::create(
            &fixture.directory,
            &fixture.directory.join("budget"),
            &fixture.directory.join("budget-keyring"),
            PolicyVersion::V1_1.digest(),
            Usage::default(),
            role,
            [0x55; 32],
        )
        .unwrap();
        (budget, address)
    }

    fn fill_routine_files(
        fixture: &Fixture,
        budget: &cec_swap_core::public_store::SharedRoleBudget,
    ) {
        use cec_swap_core::public_policy::PolicyVersion;
        use cec_swap_core::public_store::WriteClass;
        let ceiling = PolicyVersion::V1_1.routine_files();
        let used = budget.usage().unwrap().files;
        // An authenticated conservative reservation, not a physical census.
        // The reservation retains one ciphertext and temporarily publishes one
        // journal head. Its actual peak reaches the routine ceiling; after the
        // head rename the retained usage is one below that ceiling.
        budget
            .reserve_external_metadata(
                &fixture.directory.join("test-only-conservative-pressure"),
                0,
                ceiling - used - 2,
                WriteClass::Routine,
            )
            .unwrap();
        assert_eq!(budget.usage().unwrap().files, ceiling - 1);
    }

    #[test]
    fn public_client_context_precharge_refuses_before_publication_at_routine_limit() {
        use cec_swap_core::public_store::WriteClass;
        let fixture = Fixture::new();
        let (budget, _) = public_budget(&fixture);
        fill_routine_files(&fixture, &budget);
        let prior = budget.head().unwrap();
        assert!(matches!(
            RuntimeClient::open_public(
                &fixture.socket(),
                &fixture.directory.join("state"),
                budget.clone()
            ),
            Err(ClientError::PublicLimit)
        ));
        assert!(!fixture.directory.join("state/context.json").exists());
        assert_eq!(budget.head().unwrap(), prior);
        // Ordinary client refusal leaves the independent recovery partition.
        budget
            .reserve_external_metadata(
                &fixture.directory.join("test-only-recovery-reservation"),
                1,
                1,
                WriteClass::EssentialRecovery,
            )
            .unwrap();
    }

    #[test]
    fn public_client_delivery_limit_refuses_before_lock_receipt_or_ipc() {
        let fixture = Fixture::new();
        let (budget, _) = public_budget(&fixture);
        let client = RuntimeClient::open_public(
            &fixture.socket(),
            &fixture.directory.join("state"),
            budget.clone(),
        )
        .unwrap();
        let retained = client.retain(command()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        fill_routine_files(&fixture, &budget);
        let prior = budget.head().unwrap();
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::PublicLimit)
        ));
        assert_eq!(budget.head().unwrap(), prior);
        assert!(!client.receipt_file(&retained).unwrap().exists());
        assert!(
            !fixture
                .directory
                .join("state")
                .join(format!("{}.delivery.lock", retained.local_request_id()))
                .exists()
        );
        assert!(inbox.normal.try_recv().is_err());
    }

    #[test]
    fn public_client_receipt_sequence_reservation_and_unknown_survive_reopen() {
        use cec_swap_core::public_policy::PolicyVersion;
        use cec_swap_core::public_store::{RoleLease, SharedRoleBudget};
        let fixture = Fixture::new();
        let (budget, address) = public_budget(&fixture);
        let client = RuntimeClient::open_public(
            &fixture.socket(),
            &fixture.directory.join("state"),
            budget.clone(),
        )
        .unwrap();
        let retained = client.retain(command()).unwrap();
        let original_id = retained.local_request_id().to_owned();
        let before = budget.usage().unwrap();
        let reply = client.deliver_once(&retained).unwrap();
        assert!(matches!(reply.status, ResponseStatus::Unknown));
        let usage = budget.usage().unwrap();
        assert!(usage.metadata_bytes >= before.metadata_bytes + RECORD_BYTES as u64);
        assert!(usage.files >= before.files + 5); // lock + receipt/temp + two journal records
        let head = budget.head().unwrap();
        drop(client);
        drop(budget);
        let reopened = SharedRoleBudget::open(
            &fixture.directory,
            &fixture.directory.join("budget"),
            &fixture.directory.join("budget-keyring"),
            PolicyVersion::V1_1.digest(),
            RoleLease::acquire(11155111, address).unwrap(),
            [0x55; 32],
        )
        .unwrap();
        assert_eq!(reopened.usage().unwrap(), usage);
        assert_eq!(reopened.head().unwrap(), head);
        let client = RuntimeClient::open_public(
            &fixture.socket(),
            &fixture.directory.join("state"),
            reopened.clone(),
        )
        .unwrap();
        let retained = client.load(&original_id).unwrap();
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::AlreadyAttempted)
        ));
        assert_eq!(reopened.usage().unwrap(), usage);
        assert_eq!(reopened.head().unwrap(), head);
    }

    #[test]
    fn public_client_context_encoding_is_read_only_and_foreign_root_refuses() {
        let fixture = Fixture::new();
        let state = fixture.directory.join("state");
        let expected = RuntimeClient::encoded_query_context(&fixture.socket(), &state).unwrap();
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
        let foreign = Fixture::new();
        let (budget, _) = public_budget(&foreign);
        let prior = budget.head().unwrap();
        assert!(matches!(
            RuntimeClient::open_public(&fixture.socket(), &state, budget.clone()),
            Err(ClientError::PublicBudget)
        ));
        assert_eq!(budget.head().unwrap(), prior);
        assert_eq!(fs::read_dir(&state).unwrap().count(), 0);
        let _client = fixture.client();
        assert_eq!(fs::read(state.join("context.json")).unwrap(), expected);
    }

    #[test]
    fn request_and_original_id_are_retained_before_delivery_and_reopen() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(command()).expect("retain data only");
        let path = client.request_file(&retained).expect("opaque lookup");
        assert_eq!(
            fs::metadata(&path).expect("private request").mode() & 0o777,
            0o600
        );
        assert!(
            !client
                .receipt_file(&retained)
                .expect("receipt path")
                .exists()
        );
        let reopened = fixture
            .client()
            .load(retained.local_request_id())
            .expect("retained reopen");
        assert_eq!(reopened.command_id(), retained.command_id());
        assert_eq!(reopened.request_sha256_hex(), retained.request_sha256_hex());
    }

    #[test]
    fn missing_daemon_retains_unknown_and_prevents_blind_replacement_delivery() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(command()).expect("retain original data");
        let response = client.deliver_once(&retained).expect("unknown outcome");
        assert!(matches!(response.status, ResponseStatus::Unknown));
        assert_eq!(response.command_id.as_deref(), retained.command_id());
        assert!(matches!(
            client.deliver_once(&retained),
            Err(ClientError::AlreadyAttempted)
        ));
        let receipt: ReceiptRecord = serde_json::from_slice(
            &read_private_file(
                &client.receipt_file(&retained).expect("receipt"),
                RECORD_BYTES,
            )
            .expect("private receipt"),
        )
        .expect("receipt schema");
        assert!(matches!(receipt.response.status, ResponseStatus::Unknown));
        assert_eq!(
            receipt.response.command_id.as_deref(),
            retained.command_id()
        );
    }

    #[test]
    fn concurrent_same_retained_action_offers_at_most_once() {
        let fixture = Fixture::new();
        let client = Arc::new(fixture.client());
        let retained = Arc::new(client.retain(command()).expect("retain"));
        let mut threads = Vec::new();
        for _ in 0..2 {
            let client = client.clone();
            let retained = retained.clone();
            threads.push(std::thread::spawn(move || client.deliver_once(&retained)));
        }
        let mut completed = 0;
        for thread in threads {
            match thread.join().expect("bounded client thread") {
                Ok(response) => {
                    assert!(matches!(response.status, ResponseStatus::Unknown));
                    completed += 1;
                }
                Err(ClientError::Busy | ClientError::AlreadyAttempted) => {}
                _ => panic!("unexpected fixed transport outcome"),
            }
        }
        assert_eq!(completed, 1);
    }

    #[test]
    fn private_fifo_and_symlink_inputs_are_rejected_without_hang() {
        let fixture = Fixture::new();
        let fifo = fixture.directory.join("fifo");
        let c_path = std::ffi::CString::new(fifo.as_os_str().as_bytes()).expect("fixture path");
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let started = Instant::now();
        assert!(matches!(
            read_private_file(&fifo, runtime_ipc::MAX_FRAME),
            Err(ClientError::PrivateFile)
        ));
        assert!(started.elapsed() < Duration::from_secs(1));
        let alias = fixture.directory.join("alias");
        assert!(std::os::unix::fs::symlink(&fifo, &alias).is_ok());
        assert!(read_private_file(&alias, runtime_ipc::MAX_FRAME).is_err());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn encrypted_snapshot_paths_are_preflighted_before_owner_work() {
        let fixture = Fixture::new();
        let grants = fixture.directory.join("grants");
        let keys = fixture.directory.join("keys");
        let nested = grants.join("nested");
        for directory in [&grants, &keys, &nested] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, Permissions::from_mode(0o700)).unwrap();
        }
        let grant = grants.join("new.grant");
        let key = keys.join("new.key");
        assert!(PrivateGrantOutputs::preflight(&grant, &key).is_ok());
        for directory in [&grants, &keys] {
            fs::set_permissions(directory, Permissions::from_mode(0o1700)).unwrap();
            assert!(PrivateGrantOutputs::preflight(&grant, &key).is_err());
            fs::set_permissions(directory, Permissions::from_mode(0o700)).unwrap();
        }
        assert!(PrivateGrantOutputs::preflight(&grant, &grants.join("same-parent.key")).is_err());
        assert!(PrivateGrantOutputs::preflight(&grant, &nested.join("nested.key")).is_err());
        assert!(PrivateGrantOutputs::preflight(&key, &key).is_err());
        assert!(PrivateGrantOutputs::preflight(Path::new("relative.grant"), &key).is_err());
        fs::write(&key, b"retained").unwrap();
        assert!(PrivateGrantOutputs::preflight(&grant, &key).is_err());
        fs::remove_file(&key).unwrap();
        let alias = fixture.directory.join("grant-alias");
        std::os::unix::fs::symlink(&grants, &alias).unwrap();
        assert!(PrivateGrantOutputs::preflight(&alias.join("aliased.grant"), &key).is_err());
        std::os::unix::fs::symlink(&key, &grant).unwrap();
        assert!(PrivateGrantOutputs::preflight(&grant, &key).is_err());
        fs::remove_file(&grant).unwrap();
        let c_path = std::ffi::CString::new(grant.as_os_str().as_bytes()).unwrap();
        assert_eq!(unsafe { libc::mkfifo(c_path.as_ptr(), 0o600) }, 0);
        let start = Instant::now();
        assert!(PrivateGrantOutputs::preflight(&grant, &key).is_err());
        assert!(start.elapsed() < Duration::from_secs(1));
        fs::remove_file(&grant).unwrap();
        fs::set_permissions(&keys, Permissions::from_mode(0o755)).unwrap();
        assert!(PrivateGrantOutputs::preflight(&grant, &key).is_err());
        assert!(!grant.exists() && !key.exists());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn encrypted_snapshot_publication_cleans_only_owned_files() {
        let fixture = Fixture::new();
        let grants = fixture.directory.join("grants");
        let keys = fixture.directory.join("keys");
        for directory in [&grants, &keys] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, Permissions::from_mode(0o700)).unwrap();
        }
        let grant = grants.join("new.grant");
        let key = keys.join("new.key");
        let outputs = PrivateGrantOutputs::preflight(&grant, &key).unwrap();
        fs::set_permissions(&keys, Permissions::from_mode(0o1700)).unwrap();
        assert!(outputs.publish(b"ciphertext", b"private-key").is_err());
        assert!(!grant.exists() && !key.exists());
        fs::set_permissions(&keys, Permissions::from_mode(0o700)).unwrap();
        // This occupant appeared after the two-path preflight.
        fs::write(&key, b"unrelated").unwrap();
        assert!(outputs.publish(b"ciphertext", b"private-key").is_err());
        assert!(!grant.exists());
        assert_eq!(fs::read(&key).unwrap(), b"unrelated");
        let parent = new_private_binary_path(&grant).unwrap();
        let owned = OwnedPrivateBinary::write(&grant, b"owned", &parent).unwrap();
        fs::remove_file(&grant).unwrap();
        fs::write(&grant, b"substituted").unwrap();
        assert!(owned.validate().is_err());
        drop(owned);
        assert_eq!(fs::read(&grant).unwrap(), b"substituted");
    }

    #[test]
    fn failed_operator_publication_retains_original_unknown_receipt() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.retain(command()).expect("retained data");
        let result =
            OperatorResult::before_delivery(&client, &retained).expect("original unknown result");
        let path = fixture.directory.join("operator.json");
        let output = PrivateOutput::reserve(&path, &result).expect("preflight receipt");
        assert!(PrivateOutput::reserve(&path, &result).is_err());
        assert!(fs::remove_file(&path).is_ok());
        assert!(fs::write(&path, b"replacement-owner-evidence").is_ok());
        assert!(fs::set_permissions(&path, Permissions::from_mode(0o600)).is_ok());
        assert!(matches!(
            output.finish(&result),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert_eq!(
            fs::read(path).expect("replacement retained"),
            b"replacement-owner-evidence"
        );
    }

    #[test]
    fn missing_status_explanation_is_not_defaulted_to_synced() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).expect("real transport");
        let peer = std::thread::spawn(move || {
            let request = inbox
                .control
                .recv_timeout(Duration::from_secs(2))
                .expect("reserved status query");
            assert!(matches!(request.command, TypedRuntimeCommand::Status));
            assert!(
                request
                    .reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Observed))
                    .is_ok()
            );
        });
        assert!(matches!(client.status_details(), Err(ClientError::Invalid)));
        assert!(peer.join().is_ok());
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_query_original_observes_only_exact_retained_plan() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let plan = "a1".repeat(32);
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit { plan: plan.clone() },
            })
            .unwrap();
        let before = fs::read(client.request_file(&retained).unwrap()).unwrap();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let server = UnixServer::bind(&client.socket, channels).unwrap();
        let peer = std::thread::spawn(move || {
            for crossed in [false, true] {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(&message.command, TypedRuntimeCommand::Staking {
                    operation: crate::dpos_owner::Command::LookupPlan { plan },
                } if plan == &"a1".repeat(32)));
                let mut response = RuntimeResponse::new(ResponseStatus::Observed);
                response.staking = Some(serde_json::json!({
                    "schema":"cec-dpos-retained-plan-v2","admission":{"policy":"no_expiration"}, "freshness":"retained", "audited":true,
                    "plan":if crossed { "b2".repeat(32) } else { "a1".repeat(32) },
                    "proof_started":true, "transaction":null, "candidate_sha256":null,
                    "submission_reply":null, "submission_continuation":null, "confirmed":null,
                }));
                message.reply.try_send(response).unwrap();
            }
            assert!(inbox.normal.try_recv().is_err());
        });
        assert!(client.query_original(&retained).unwrap().status == ResponseStatus::Observed);
        assert!(matches!(
            client.query_original(&retained),
            Err(ClientError::Invalid)
        ));
        assert_eq!(
            fs::read(client.request_file(&retained).unwrap()).unwrap(),
            before
        );
        assert!(!client.receipt_file(&retained).unwrap().exists());
        peer.join().unwrap();
        drop(server);
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn staking_status_polls_only_the_same_read_without_retaining_actions() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client
            .retain(TypedRuntimeCommand::Staking {
                operation: crate::dpos_owner::Command::Submit {
                    plan: "a1".repeat(32),
                },
            })
            .unwrap();
        let files = || {
            fs::read_dir(&client.state)
                .unwrap()
                .map(|entry| {
                    let entry = entry.unwrap();
                    (entry.file_name(), fs::read(entry.path()).unwrap())
                })
                .collect::<std::collections::BTreeMap<_, _>>()
        };
        let original_id = retained.local_request_id().to_owned();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let server = UnixServer::bind(&client.socket, channels).unwrap();
        let peer = std::thread::spawn(move || {
            // The original admission loses its reply. All later messages are
            // reads; busy and another lost poll never repeat that admission.
            for phase in 0..4 {
                let message = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                if phase == 0 {
                    assert!(matches!(message.command, TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::Submit { ref plan },
                    } if plan == &"a1".repeat(32)));
                } else if phase == 1 {
                    assert!(matches!(message.command, TypedRuntimeCommand::Staking {
                        operation: crate::dpos_owner::Command::LookupPlan { ref plan },
                    } if plan == &"a1".repeat(32)));
                } else {
                    assert!(matches!(
                        message.command,
                        TypedRuntimeCommand::Staking {
                            operation: crate::dpos_owner::Command::Status,
                        }
                    ));
                }
                if phase == 0 || phase == 2 {
                    drop(message.reply);
                } else {
                    let mut response = RuntimeResponse::new(if phase == 1 {
                        ResponseStatus::Deferred
                    } else {
                        ResponseStatus::Observed
                    });
                    if phase == 1 {
                        response.error_code = Some(ResponseCode::TransportBusy);
                    } else {
                        response = submission_status();
                    }
                    assert!(message.reply.try_send(response).is_ok());
                }
            }
            assert!(inbox.normal.try_recv().is_err());
        });
        let original = client.deliver_once(&retained).unwrap();
        assert!(original.status == ResponseStatus::Unknown);
        let before = files();
        let busy = client.query_original(&retained).unwrap();
        assert!(busy.status == ResponseStatus::Deferred && busy.staking.is_none());
        let unknown = client.staking_status().unwrap();
        assert!(unknown.status == ResponseStatus::Unknown && unknown.staking.is_none());
        let observed = client.staking_status().unwrap();
        assert!(observed.status == ResponseStatus::Observed);
        assert_eq!(
            observed.staking.unwrap()["plans"][0]["plan"],
            "a1".repeat(32)
        );
        peer.join().unwrap();
        drop(server);
        assert!(matches!(
            client.staking_status(),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert_eq!(files(), before);
        assert_eq!(
            client.load(&original_id).unwrap().request_sha256_hex(),
            retained.request_sha256_hex()
        );
    }

    #[test]
    fn sync_is_only_bounded_reserved_lane_admission() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let retained = client.sync().expect("retained sync request");
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).expect("real transport");
        let peer = std::thread::spawn(move || {
            let query = inbox
                .control
                .recv_timeout(Duration::from_secs(2))
                .expect("reserved sync lane");
            assert!(matches!(query.command, TypedRuntimeCommand::Sync));
            assert!(
                query
                    .reply
                    .try_send(RuntimeResponse::new(ResponseStatus::Accepted))
                    .is_ok()
            );
        });
        let response = client.deliver_once(&retained).expect("bounded admission");
        assert!(matches!(response.status, ResponseStatus::Accepted));
        assert!(response.payload.is_none());
        assert!(response.received_spendability.is_none());
        assert!(peer.join().is_ok());
    }

    #[cfg(feature = "pndr-send-candidate")]
    #[test]
    fn ordinary_balances_are_direct_reads_with_no_retained_financial_original() {
        let fixture = Fixture::new();
        let client = fixture.client();
        assert!(matches!(
            client.retain(TypedRuntimeCommand::OrdinaryBalances),
            Err(ClientError::Invalid)
        ));
        let before = fs::read_dir(&client.state).unwrap().count();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).unwrap();
        let peer = std::thread::spawn(move || {
            for status in [
                ResponseStatus::Observed,
                ResponseStatus::Deferred,
                ResponseStatus::Refused,
            ] {
                let query = inbox.normal.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(matches!(
                    query.command,
                    TypedRuntimeCommand::OrdinaryBalances
                ));
                assert!(query.reply.try_send(RuntimeResponse::new(status)).is_ok());
            }
        });
        // A successful status without the owner projection is malformed DATA.
        assert!(matches!(
            client.ordinary_balances(),
            Err(ClientError::UnknownQueryOriginal)
        ));
        assert!(matches!(
            client.ordinary_balances(),
            Err(ClientError::Deferred)
        ));
        assert!(matches!(
            client.ordinary_balances(),
            Err(ClientError::RuntimeRefused)
        ));
        assert!(peer.join().is_ok());
        assert_eq!(fs::read_dir(&client.state).unwrap().count(), before);
    }

    #[test]
    fn missing_or_deferred_spendability_is_not_synthetic_wallet_completion() {
        let fixture = Fixture::new();
        let client = fixture.client();
        let (channels, inbox) = runtime_ipc::bounded_actor_channels();
        let _server = UnixServer::bind(&fixture.socket(), channels).expect("real transport");
        let peer = std::thread::spawn(move || {
            for status in [ResponseStatus::Observed, ResponseStatus::Deferred] {
                let query = inbox
                    .normal
                    .recv_timeout(Duration::from_secs(2))
                    .expect("explicit owner query");
                assert!(matches!(
                    query.command,
                    TypedRuntimeCommand::ReceivedSpendability { .. }
                ));
                assert!(query.reply.try_send(RuntimeResponse::new(status)).is_ok());
            }
        });
        assert!(matches!(
            client.received_spendability(&"01".repeat(32)),
            Err(ClientError::Invalid)
        ));
        assert!(matches!(
            client.received_spendability(&"01".repeat(32)),
            Err(ClientError::Deferred)
        ));
        assert!(peer.join().is_ok());
    }
}
