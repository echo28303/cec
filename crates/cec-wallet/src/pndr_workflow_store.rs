//! S25 owner-private workflow DATA in the ordinary encrypted wallet index.
//! These rows retain trust events, exact confirmations and replay associations;
//! they never establish monetary finality, recipient retrieval or spendability.
use super::*;
use crate::pndr_api::Quote;
use cec_crypto::pndr_contacts::{PaymentRequestBody, RequestContext, SignedPaymentRequest};

const CONTACT: &[u8] = b"s25-contact/";
const OPERATION: &[u8] = b"s25-operation/";
const REQUEST: &[u8] = b"s25-request/";
const REQUEST_IDS: &[u8] = b"s25-request-id/";
const NATIVE: &[u8] = b"s25-native/";
const CREATION: &[u8] = b"s25-creation/";
const ENVELOPE: &[u8] = b"s25-request-envelope/";
const PROTECTED: &[u8] = b"s25-initial-protection/";
const UPLOAD: &[u8] = b"s25-request-upload/";
const STORED_RECEIPT: &[u8] = b"s25-request-stored/";
const DISCOVERY: &[u8] = b"s25-request-discovery/";
const REQUEST_PAYMENT: &[u8] = b"s25-request-payment/";
const PROOF_DISPATCH: &[u8] = b"s25-proof-dispatch/";
const PROOF_DISPATCH_DOMAIN: &str = "CEC-PNDR-S25-OWNER-PROOF-DISPATCH-v1";
const UPLOAD_PREFIX: usize = 209 + 2048;
const RETAINED: &[u8] = b"p/s25-workflow/";
const PAGE: usize = 32;

#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct TrustedContact {
    pub root: Id,
    pub label: String,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowOperation {
    pub command: [u8; 16],
    pub quote: Quote,
    pub native_command: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ProofDispatch {
    domain: String,
    command: [u8; 16],
    native_command: Id,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) enum RequestDisposition {
    Pending,
    Dismissed,
    Approved { command: [u8; 16] },
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct WorkflowRequest {
    pub identity: Id,
    pub signed: Vec<u8>,
    pub creation_command: Option<[u8; 16]>,
    pub disposition: RequestDisposition,
}
impl WorkflowRequest {
    pub(crate) fn parsed(&self) -> Result<SignedPaymentRequest> {
        let request =
            SignedPaymentRequest::parse(&self.signed).map_err(|_| WalletError::Artifact)?;
        request
            .body()
            .requester
            .verify_payment_request(&request)
            .map_err(|_| WalletError::Artifact)?;
        if request_identity(&request) != self.identity {
            return Err(WalletError::Artifact);
        }
        Ok(request)
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestIndex {
    request_id: Id,
    identities: Vec<Id>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestCreation {
    command: [u8; 16],
    body: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestEnvelope {
    command: [u8; 16],
    bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct RequestTransportData {
    command: [u8; 16],
    bytes: Vec<u8>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct RequestDiscoveryData {
    pub network: Id,
    pub service: Id,
    pub namespace: Id,
    pub catalog: Id,
    pub config: Id,
    pub count: u64,
    pub tail: Id,
    pub known: Vec<Id>,
}
impl RequestDiscoveryData {
    pub(crate) fn floor(&self) -> crate::pndr_request_mailbox::RequestCatalogFloor {
        crate::pndr_request_mailbox::RequestCatalogFloor {
            network: self.network,
            service: self.service,
            namespace: self.namespace,
            catalog: self.catalog,
            config: self.config,
            count: self.count,
            tail: self.tail,
        }
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct IncomingRequestPayment {
    pub request_id: Id,
    pub transaction: Id,
    pub nullifier: Id,
    pub delivery_sequence: u64,
}
fn discovery_id(floor: &crate::pndr_request_mailbox::RequestCatalogFloor) -> Id {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-CATALOG\x01");
    for id in [
        floor.network,
        floor.service,
        floor.namespace,
        floor.catalog,
        floor.config,
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}
/// Historical checked protection provenance, not current coverage or finality.
/// local_state includes financial metadata at the time of the genuine refresh;
/// immutable_state separately binds the unchanged request/outbox/frame data.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct InitialProtection {
    command: Id,
    candidate: Id,
    local_state: Id,
    protection: Id,
    immutable_state: Id,
}
fn command_key(prefix: &[u8], command: &[u8; 16]) -> Result<CurrentIndexKey> {
    let mut suffix = prefix.to_vec();
    suffix.extend(command);
    CurrentIndexKey::new(&suffix)
}
fn retained_key<T: Serialize>(value: &T) -> Result<Vec<u8>> {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-WORKFLOW-OBSERVATION\x01");
    hash.update(&*encode(value)?);
    Ok(key(RETAINED, &hash.finalize().into()))
}
fn put<T: Serialize>(batch: &mut Batch, current: CurrentIndexKey, value: &T) -> Result<()> {
    batch.retained(retained_key(value)?, value)?;
    batch.current(current, value)
}
fn request_identity(request: &SignedPaymentRequest) -> Id {
    let b = request.body();
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-S25-REQUEST-IDENTITY\x01");
    hash.update(b.requester.contact_exchange_bytes());
    for id in [
        b.context.network,
        b.context.config,
        b.context.profile,
        b.context.genesis,
        b.request_id,
    ] {
        hash.update(id);
    }
    hash.finalize().into()
}
fn request_matches_quote(request: &WorkflowRequest, quote: &Quote) -> Result<()> {
    let request = request.parsed()?;
    let b = request.body();
    if quote.request_id.as_deref() != Some(hex::encode(b.request_id).as_str())
        || quote.root_hex != hex::encode(b.requester.contact_exchange_bytes())
        || quote.bundle_id_hex != hex::encode(b.receiving_bundle_id)
        || quote.policy_commitment_hex != hex::encode(b.receiving_policy_commitment)
        || quote.network_hex != hex::encode(b.context.network)
        || quote.config_hex != hex::encode(b.context.config)
        || quote.profile_hex != hex::encode(b.context.profile)
        || quote.genesis_hex != hex::encode(b.context.genesis)
        || quote.amount != b.amount
        || quote.memo.as_bytes() != b.memo
        || quote.valid_until > b.expires_at
    {
        return Err(WalletError::Request);
    }
    Ok(())
}
impl WalletStore {
    fn workflow_context(&self) -> Result<RequestContext> {
        let binding = self
            .metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        Ok(RequestContext {
            network: self.metadata.network,
            config: binding.config,
            profile: self.metadata.profile,
            genesis: binding.genesis,
        })
    }
    fn check_workflow_request(&self, value: &WorkflowRequest) -> Result<SignedPaymentRequest> {
        let request = value.parsed()?;
        if request.body().context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        Ok(request)
    }
    fn check_workflow_operation(&self, operation: &WorkflowOperation) -> Result<()> {
        if !operation.quote.valid() || operation.native_command == [0; 32] {
            return Err(WalletError::Artifact);
        }
        let context = self.workflow_context()?;
        let q = &operation.quote;
        if q.network_hex != hex::encode(context.network)
            || q.config_hex != hex::encode(context.config)
            || q.profile_hex != hex::encode(context.profile)
            || q.genesis_hex != hex::encode(context.genesis)
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    fn check_workflow_retained<T: Serialize>(&mut self, value: &T) -> Result<()> {
        let raw = self
            .engine
            .read(&retained_key(value)?)?
            .ok_or(WalletError::Artifact)?;
        if raw.as_slice() != encode(value)?.as_slice() {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_contact(&mut self, root: &Id) -> Result<Option<TrustedContact>> {
        self.ensure_committed()?;
        let value: Option<TrustedContact> =
            self.optional(current_key(CONTACT, root)?.as_bytes())?;
        if let Some(value) = &value {
            if value.root != *root
                || value.label.is_empty()
                || value.label.len() > 128
                || value.label.chars().any(char::is_control)
            {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
            if self.pndr_contact(root)?.is_none() {
                return Err(WalletError::Artifact);
            }
        }
        Ok(value)
    }
    /// Explicit owner-confirmed full-root trust event, separate from directory data.
    pub(crate) fn pndr_workflow_trust(
        &mut self,
        root: Id,
        label: String,
    ) -> Result<TrustedContact> {
        self.ensure_committed()?;
        if label.is_empty() || label.len() > 128 || label.chars().any(char::is_control) {
            return Err(WalletError::Request);
        }
        if self.pndr_contact(&root)?.is_none() {
            return Err(WalletError::Request);
        }
        let value = TrustedContact { root, label };
        if self.pndr_workflow_contact(&root)?.as_ref() == Some(&value) {
            return Ok(value);
        }
        let mut batch = self.batch();
        put(&mut batch, current_key(CONTACT, &root)?, &value)?;
        self.commit(batch)?;
        Ok(value)
    }
    pub(crate) fn pndr_workflow_operation(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<WorkflowOperation>> {
        self.ensure_committed()?;
        let value: Option<WorkflowOperation> =
            self.optional(command_key(OPERATION, command)?.as_bytes())?;
        if let Some(value) = &value {
            if value.command != *command {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_operation(value)?;
            self.check_workflow_retained(value)?;
            let selected: [u8; 16] =
                self.required(current_key(NATIVE, &value.native_command)?.as_bytes())?;
            if selected != *command {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(&selected)?;
            if value.quote.request_id.is_some() {
                let request = self.workflow_request_for_quote(&value.quote)?;
                if request.disposition != (RequestDisposition::Approved { command: *command }) {
                    return Err(WalletError::Artifact);
                }
            }
        }
        Ok(value)
    }
    /// Selected, retained signing history, included in the ordinary financial
    /// archive. Existence is conservative even if worker delivery was lost.
    pub(crate) fn pndr_workflow_proof_dispatched(&mut self, native: &Id) -> Result<bool> {
        self.ensure_committed()?;
        let value: Option<ProofDispatch> =
            self.optional(current_key(PROOF_DISPATCH, native)?.as_bytes())?;
        let Some(value) = value else { return Ok(false) };
        self.check_workflow_retained(&value)?;
        let operation = self
            .pndr_workflow_operation(&value.command)?
            .ok_or(WalletError::Artifact)?;
        if value.domain != PROOF_DISPATCH_DOMAIN
            || value.native_command != *native
            || operation.native_command != *native
        {
            return Err(WalletError::Artifact);
        }
        Ok(true)
    }
    pub(crate) fn pndr_workflow_mark_proof_dispatch(
        &mut self,
        command: [u8; 16],
        native_command: Id,
    ) -> Result<()> {
        self.ensure_committed()?;
        let operation = self
            .pndr_workflow_operation(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        if operation.native_command != native_command
            || self.pndr_workflow_proof_dispatched(&native_command)?
            || self.pndr_send_request(&native_command)?.is_none()
            || self.pndr_outbox(&native_command)?.is_some()
            || self.intent_data(&native_command)?.original.is_some()
            || !matches!(
                self.intent_state(&native_command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let value = ProofDispatch {
            domain: PROOF_DISPATCH_DOMAIN.into(),
            command,
            native_command,
        };
        let mut batch = self.batch();
        put(
            &mut batch,
            current_key(PROOF_DISPATCH, &native_command)?,
            &value,
        )?;
        self.commit(batch)
    }
    /// This commit precedes native begin-send. It reserves no inputs and grants
    /// no release authority. The actor must validate the quote and native gates.
    pub(crate) fn pndr_workflow_confirm(
        &mut self,
        command: [u8; 16],
        quote: &Quote,
        native_command: Id,
    ) -> Result<(WorkflowOperation, bool)> {
        self.ensure_committed()?;
        let value = WorkflowOperation {
            command,
            quote: quote.clone(),
            native_command,
        };
        self.check_workflow_operation(&value)?;
        if let Some(old) = self.pndr_workflow_operation(&command)? {
            if old != value {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        if self
            .engine
            .read(command_key(CREATION, &command)?.as_bytes())?
            .is_some()
            || self
                .engine
                .read(current_key(NATIVE, &native_command)?.as_bytes())?
                .is_some()
        {
            return Err(WalletError::Request);
        }
        let root: Id = hex::decode(&quote.root_hex)
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        if self.pndr_workflow_contact(&root)?.is_none() {
            return Err(WalletError::Request);
        }
        let mut batch = self.batch();
        if quote.request_id.is_some() {
            let mut request = self.workflow_request_for_quote(quote)?;
            if request.disposition != RequestDisposition::Pending {
                return Err(WalletError::Request);
            }
            request.disposition = RequestDisposition::Approved { command };
            put(
                &mut batch,
                current_key(REQUEST, &request.identity)?,
                &request,
            )?;
        }
        put(&mut batch, command_key(OPERATION, &command)?, &value)?;
        put(&mut batch, current_key(NATIVE, &native_command)?, &command)?;
        self.commit(batch)?;
        Ok((value, true))
    }
    fn workflow_request_identity(&mut self, identity: &Id) -> Result<Option<WorkflowRequest>> {
        let value: Option<WorkflowRequest> =
            self.optional(current_key(REQUEST, identity)?.as_bytes())?;
        if let Some(value) = &value {
            if value.identity != *identity {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_request(value)?;
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    fn workflow_request_index(&mut self, request_id: &Id) -> Result<Option<RequestIndex>> {
        let value: Option<RequestIndex> =
            self.optional(current_key(REQUEST_IDS, request_id)?.as_bytes())?;
        if let Some(value) = &value {
            if value.request_id != *request_id
                || value.identities.is_empty()
                || value.identities.len() > 128
                || value.identities.windows(2).any(|w| w[0] >= w[1])
            {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    pub(crate) fn pndr_workflow_request(
        &mut self,
        request_id: &Id,
    ) -> Result<Option<WorkflowRequest>> {
        self.ensure_committed()?;
        let Some(index) = self.workflow_request_index(request_id)? else {
            return Ok(None);
        };
        if index.identities.len() != 1 {
            return Err(WalletError::Request);
        }
        let value = self
            .workflow_request_identity(&index.identities[0])?
            .ok_or(WalletError::Artifact)?;
        if value.parsed()?.body().request_id != *request_id {
            return Err(WalletError::Artifact);
        }
        Ok(Some(value))
    }
    fn workflow_request_for_quote(&mut self, quote: &Quote) -> Result<WorkflowRequest> {
        let id: Id = hex::decode(quote.request_id.as_ref().ok_or(WalletError::Request)?)
            .map_err(|_| WalletError::Request)?
            .try_into()
            .map_err(|_| WalletError::Request)?;
        let index = self
            .workflow_request_index(&id)?
            .ok_or(WalletError::Request)?;
        let mut found = None;
        for identity in index.identities {
            let value = self
                .workflow_request_identity(&identity)?
                .ok_or(WalletError::Artifact)?;
            let parsed = value.parsed()?;
            if parsed.body().request_id != id {
                return Err(WalletError::Artifact);
            }
            if hex::encode(parsed.body().requester.contact_exchange_bytes()) == quote.root_hex {
                if found.is_some() {
                    return Err(WalletError::Request);
                }
                request_matches_quote(&value, quote)?;
                found = Some(value);
            }
        }
        found.ok_or(WalletError::Request)
    }
    fn workflow_plan_request(
        &mut self,
        request: &SignedPaymentRequest,
        batch: &mut Batch,
        creation_command: Option<[u8; 16]>,
    ) -> Result<(WorkflowRequest, bool)> {
        let value = WorkflowRequest {
            identity: request_identity(request),
            creation_command,
            signed: request.encode().map_err(|_| WalletError::Request)?.to_vec(),
            disposition: RequestDisposition::Pending,
        };
        self.check_workflow_request(&value)?;
        if let Some(mut old) = self.workflow_request_identity(&value.identity)? {
            if !request
                .check_duplicate(&old.parsed()?)
                .map_err(|_| WalletError::Request)?
            {
                return Err(WalletError::Request);
            }
            if let Some(command) = creation_command {
                match old.creation_command {
                    Some(existing) if existing != command => return Err(WalletError::Request),
                    None => {
                        old.creation_command = Some(command);
                        put(batch, current_key(REQUEST, &old.identity)?, &old)?;
                        return Ok((old, true));
                    }
                    _ => (),
                }
            }
            return Ok((old, false));
        }
        let request_id = request.body().request_id;
        let mut index = self
            .workflow_request_index(&request_id)?
            .unwrap_or(RequestIndex {
                request_id,
                identities: Vec::new(),
            });
        if index.identities.len() >= 128 {
            return Err(WalletError::Limit);
        }
        index.identities.push(value.identity);
        index.identities.sort_unstable();
        put(batch, current_key(REQUEST, &value.identity)?, &value)?;
        put(batch, current_key(REQUEST_IDS, &request_id)?, &index)?;
        Ok((value, true))
    }
    /// Call only after actor-side intended-payer and current-validity checks.
    /// Import itself cannot reserve inputs or approve the request.
    pub(crate) fn pndr_workflow_receive_request(
        &mut self,
        request: &SignedPaymentRequest,
    ) -> Result<(WorkflowRequest, bool)> {
        self.ensure_committed()?;
        let mut batch = self.batch();
        let (value, fresh) = self.workflow_plan_request(request, &mut batch, None)?;
        if fresh {
            self.commit(batch)?;
        }
        Ok((value, fresh))
    }
    fn workflow_creation(&mut self, command: &[u8; 16]) -> Result<Option<RequestCreation>> {
        let value: Option<RequestCreation> =
            self.optional(command_key(CREATION, command)?.as_bytes())?;
        if let Some(value) = &value {
            if value.command != *command {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
            let body = PaymentRequestBody::parse(&value.body).map_err(|_| WalletError::Artifact)?;
            if body.context != self.workflow_context()? {
                return Err(WalletError::Network);
            }
        }
        Ok(value)
    }
    /// Persist the unsigned random-ID body before invoking any request signer.
    /// On reconnect only the original user payload is compared; the first random
    /// ID, issuance time and selected receiving bundle remain unchanged.
    pub(crate) fn pndr_workflow_begin_request(
        &mut self,
        command: [u8; 16],
        body: &PaymentRequestBody,
    ) -> Result<(PaymentRequestBody, bool)> {
        self.ensure_committed()?;
        let encoded = body.encode().map_err(|_| WalletError::Request)?;
        if body.context != self.workflow_context()? {
            return Err(WalletError::Network);
        }
        if self.pndr_workflow_operation(&command)?.is_some() {
            return Err(WalletError::Request);
        }
        if let Some(old) = self.workflow_creation(&command)? {
            let old = PaymentRequestBody::parse(&old.body).map_err(|_| WalletError::Artifact)?;
            if old.intended_payer != body.intended_payer
                || old.amount != body.amount
                || old.memo != body.memo
                || old.expires_at != body.expires_at
                || old.requester != body.requester
                || old.context != body.context
            {
                return Err(WalletError::Request);
            }
            return Ok((old, false));
        }
        let value = RequestCreation {
            command,
            body: encoded.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(CREATION, &command)?, &value)?;
        self.commit(batch)?;
        Ok((body.clone(), true))
    }
    pub(crate) fn pndr_workflow_request_draft(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<PaymentRequestBody>> {
        self.ensure_committed()?;
        self.workflow_creation(command)?
            .map(|value| PaymentRequestBody::parse(&value.body).map_err(|_| WalletError::Artifact))
            .transpose()
    }
    /// Pins the first signed bytes, requiring the already committed draft.
    pub(crate) fn pndr_workflow_create_request(
        &mut self,
        command: [u8; 16],
        request: &SignedPaymentRequest,
    ) -> Result<(WorkflowRequest, bool)> {
        self.ensure_committed()?;
        let draft = self
            .workflow_creation(&command)?
            .ok_or(WalletError::Request)?;
        if request
            .body()
            .encode()
            .map_err(|_| WalletError::Request)?
            .as_slice()
            != draft.body
        {
            return Err(WalletError::Request);
        }
        let mut batch = self.batch();
        let (value, fresh) = self.workflow_plan_request(request, &mut batch, Some(command))?;
        if fresh {
            self.commit(batch)?;
        }
        Ok((value, fresh))
    }
    pub(crate) fn pndr_workflow_created_request(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<WorkflowRequest>> {
        self.ensure_committed()?;
        let Some(value) = self.workflow_creation(command)? else {
            return Ok(None);
        };
        // Canonical body parsing does not authenticate a signer. It is sufficient
        // only to locate a signed row which independently verifies its signature.
        let mut bytes = value.body.clone();
        bytes.extend_from_slice(&[0; 64]);
        let unsigned = SignedPaymentRequest::parse(&bytes).map_err(|_| WalletError::Artifact)?;
        let request = self.workflow_request_identity(&request_identity(&unsigned))?;
        if let Some(request) = &request {
            if request.creation_command != Some(*command) {
                return Err(WalletError::Artifact);
            }
            if request
                .parsed()?
                .body()
                .encode()
                .map_err(|_| WalletError::Artifact)?
                .as_slice()
                != value.body
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(request)
    }
    pub(crate) fn pndr_workflow_request_envelope(
        &mut self,
        command: [u8; 16],
        bytes: &[u8],
    ) -> Result<Vec<u8>> {
        self.ensure_committed()?;
        if bytes.is_empty()
            || bytes.len() > 8192
            || self.pndr_workflow_created_request(&command)?.is_none()
        {
            return Err(WalletError::Request);
        }
        if let Some(old) = self.pndr_workflow_retained_request_envelope(&command)? {
            if old != bytes {
                return Err(WalletError::Request);
            }
            return Ok(old);
        }
        let value = RequestEnvelope {
            command,
            bytes: bytes.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(ENVELOPE, &command)?, &value)?;
        self.commit(batch)?;
        Ok(value.bytes)
    }
    pub(crate) fn pndr_workflow_retained_request_envelope(
        &mut self,
        command: &[u8; 16],
    ) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestEnvelope> =
            self.optional(command_key(ENVELOPE, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command || value.bytes.is_empty() || value.bytes.len() > 8192 {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        if self.pndr_workflow_created_request(command)?.is_none() {
            return Err(WalletError::Artifact);
        }
        Ok(Some(value.bytes))
    }
    pub(crate) fn pndr_workflow_dismiss_request(&mut self, request_id: &Id) -> Result<()> {
        self.ensure_committed()?;
        let mut value = self
            .pndr_workflow_request(request_id)?
            .ok_or(WalletError::Request)?;
        match value.disposition {
            RequestDisposition::Approved { .. } => return Err(WalletError::Request),
            RequestDisposition::Dismissed => return Ok(()),
            RequestDisposition::Pending => (),
        }
        value.disposition = RequestDisposition::Dismissed;
        let mut batch = self.batch();
        put(&mut batch, current_key(REQUEST, &value.identity)?, &value)?;
        self.commit(batch)
    }
    pub(crate) fn pndr_workflow_operations(
        &mut self,
        after: Option<[u8; 16]>,
        limit: u16,
    ) -> Result<Vec<WorkflowOperation>> {
        self.ensure_committed()?;
        if limit == 0 || usize::from(limit) > PAGE {
            return Err(WalletError::Limit);
        }
        let prefix = CurrentIndexKey::new(OPERATION)?;
        let mut lower = match after {
            Some(id) => command_key(OPERATION, &id)?.as_bytes().to_vec(),
            None => prefix.as_bytes().to_vec(),
        };
        if after.is_some() {
            lower.push(0);
        }
        let mut upper = prefix.as_bytes().to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            usize::from(limit),
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let mut values = Vec::with_capacity(page.rows.len());
        for (k, raw) in page.rows {
            let value: WorkflowOperation = decode(&raw)?;
            if k != command_key(OPERATION, &value.command)?.as_bytes() {
                return Err(WalletError::Artifact);
            }
            values.push(
                self.pndr_workflow_operation(&value.command)?
                    .ok_or(WalletError::Artifact)?,
            );
        }
        Ok(values)
    }
    fn workflow_protection_binding(&mut self, command: &Id) -> Result<(Id, Id)> {
        let outbox = self
            .pndr_outbox(command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let frames = self.pndr_frames(command)?.ok_or(WalletError::Artifact)?;
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S25-IMMUTABLE-PROTECTION-BINDING\x01");
        h.update(command);
        for bytes in [encode(&request)?, encode(&outbox)?, encode(&frames)?] {
            h.update((bytes.len() as u64).to_be_bytes());
            h.update(bytes.as_slice());
        }
        Ok((Sha256::digest(&outbox.bytes).into(), h.finalize().into()))
    }
    /// Called only with the unforgeable result of genuine protection refresh.
    /// Records the first verified two-copy observation, never a paid/final flag.
    pub(crate) fn pndr_workflow_protected(
        &mut self,
        native_command: &Id,
        evidence: &crate::pndr_send_protection::CheckedProtection,
    ) -> Result<()> {
        self.ensure_committed()?;
        let obligation = evidence.obligation();
        let (candidate, immutable_state) = self.workflow_protection_binding(native_command)?;
        if obligation.command != *native_command
            || obligation.candidate != candidate
            || obligation.local_state != self.pndr_send_local_state(native_command)?
            || evidence.identity() == [0; 32]
            || evidence.identity()
                != obligation
                    .identity_for_capacity(evidence.pair().capacity)
                    .map_err(|_| WalletError::RecoveryGuarded)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = self
            .pndr_send_request(native_command)?
            .ok_or(WalletError::Artifact)?;
        use crate::pndr_send_protection::{Role, Scope};
        for (scope, directory, arrangement, policy) in [
            (
                Scope::Recipient,
                request.recipient_directory,
                request.recipient_arrangement,
                request.recipient_receiving_policy,
            ),
            (
                Scope::Sender,
                request.sender_directory,
                request.sender_arrangement,
                request.sender_receiving_policy,
            ),
        ] {
            let enrolled = evidence.contact_references(scope);
            if enrolled.directory != directory
                || enrolled.arrangement != arrangement
                || enrolled.policy != policy
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let frames = self
            .pndr_frames(native_command)?
            .ok_or(WalletError::Artifact)?;
        if obligation
            .nodes
            .iter()
            .filter(|n| matches!(n.role, Role::Note | Role::FinalReference))
            .count()
            != frames.len() * 2
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for (index, frame) in frames.iter().enumerate() {
            let (scope, raw_context) = if index == 0 {
                (Scope::Recipient, &request.recipient_context)
            } else {
                (Scope::Sender, &request.change_context)
            };
            let context = cec_crypto::pndr_nd1::Context::decode(raw_context)
                .map_err(|_| WalletError::Artifact)?;
            for (role, bytes) in [
                (Role::Note, &frame.note),
                (Role::FinalReference, &frame.reference),
            ] {
                let digest: Id = Sha256::digest(bytes).into();
                if obligation
                    .nodes
                    .iter()
                    .filter(|n| {
                        n.scope == scope
                            && n.role == role
                            && n.digest == digest
                            && n.length as usize == bytes.len()
                            && n.generation == context.generation()
                    })
                    .count()
                    != 1
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        if self.pndr_workflow_initial_protection(native_command)? {
            return Ok(());
        }
        let value = InitialProtection {
            command: *native_command,
            candidate,
            local_state: obligation.local_state,
            protection: evidence.identity(),
            immutable_state,
        };
        let mut batch = self.batch();
        put(&mut batch, current_key(PROTECTED, native_command)?, &value)?;
        self.commit(batch)
    }
    /// Current provider degradation does not erase this historical observation.
    /// Financial finality must still be independently verified by the actor.
    pub(crate) fn pndr_workflow_initial_protection(&mut self, native_command: &Id) -> Result<bool> {
        self.ensure_committed()?;
        let value: Option<InitialProtection> =
            self.optional(current_key(PROTECTED, native_command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(false);
        };
        if value.command != *native_command
            || value.local_state == [0; 32]
            || value.protection == [0; 32]
        {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        let (candidate, immutable_state) = self.workflow_protection_binding(native_command)?;
        if value.candidate != candidate || value.immutable_state != immutable_state {
            return Err(WalletError::Artifact);
        }
        Ok(true)
    }
    fn check_workflow_upload(
        &mut self,
        command: &[u8; 16],
        raw: &[u8],
    ) -> Result<crate::pndr_request_mailbox::RetainedRequestUpload> {
        let upload = crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(raw)
            .map_err(|_| WalletError::Artifact)?;
        let envelope = self
            .pndr_workflow_retained_request_envelope(command)?
            .ok_or(WalletError::Artifact)?;
        let request = self
            .pndr_workflow_created_request(command)?
            .ok_or(WalletError::Artifact)?
            .parsed()?;
        if upload.envelope() != envelope
            || raw[201..209] != request.body().expires_at.to_be_bytes()
            || (upload.has_ticket()
                && raw[UPLOAD_PREFIX + 1 + 10..UPLOAD_PREFIX + 1 + 42] != self.metadata.network)
        {
            return Err(WalletError::Artifact);
        }
        Ok(upload)
    }
    pub(crate) fn pndr_workflow_upload(&mut self, command: &[u8; 16]) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestTransportData> =
            self.optional(command_key(UPLOAD, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        self.check_workflow_upload(command, &value.bytes)?;
        Ok(Some(value.bytes))
    }
    /// Only absent -> prepared -> exact ticket-bearing bytes is permitted.
    /// Neither retry nor reopen changes the original operation/object/envelope.
    pub(crate) fn pndr_workflow_save_upload(
        &mut self,
        command: [u8; 16],
        raw: &[u8],
    ) -> Result<()> {
        self.ensure_committed()?;
        let upload = self.check_workflow_upload(&command, raw)?;
        if let Some(old) = self.pndr_workflow_upload(&command)? {
            if old == raw {
                return Ok(());
            }
            let old_upload =
                crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(&old)
                    .map_err(|_| WalletError::Artifact)?;
            if old_upload.has_ticket()
                || !upload.has_ticket()
                || old[..UPLOAD_PREFIX] != raw[..UPLOAD_PREFIX]
            {
                return Err(WalletError::Request);
            }
        } else if upload.has_ticket() {
            return Err(WalletError::Request);
        }
        let value = RequestTransportData {
            command,
            bytes: raw.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(UPLOAD, &command)?, &value)?;
        self.commit(batch)
    }
    fn check_workflow_receipt(&mut self, command: &[u8; 16], raw: &[u8]) -> Result<()> {
        let upload = self
            .pndr_workflow_upload(command)?
            .ok_or(WalletError::Artifact)?;
        let parsed = crate::pndr_request_mailbox::RetainedRequestUpload::from_retained(&upload)
            .map_err(|_| WalletError::Artifact)?;
        if !parsed.has_ticket()
            || raw.len() != 318
            || &raw[..10] != b"PNDRS09A\x01\x01"
            || raw[10..42] != self.metadata.network
            || raw[42..74] != upload[41..73]
            || raw[74..106] != upload[9..41]
            || raw[138..170] != upload[105..137]
            || raw[106..138] != upload[UPLOAD_PREFIX + 1 + 170..UPLOAD_PREFIX + 1 + 202]
            || raw[170..202] != upload[137..169]
            || raw[202..206] != 2048u32.to_be_bytes()
            || raw[206..238] != upload[169..201]
            || raw[246..254] != upload[UPLOAD_PREFIX + 1 + 298..UPLOAD_PREFIX + 1 + 306]
            || u64::from_be_bytes(
                raw[238..246]
                    .try_into()
                    .map_err(|_| WalletError::Artifact)?,
            ) == 0
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_receipt(&mut self, command: &[u8; 16]) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let value: Option<RequestTransportData> =
            self.optional(command_key(STORED_RECEIPT, command)?.as_bytes())?;
        let Some(value) = value else {
            return Ok(None);
        };
        if value.command != *command {
            return Err(WalletError::Artifact);
        }
        self.check_workflow_retained(&value)?;
        self.check_workflow_receipt(command, &value.bytes)?;
        Ok(Some(value.bytes))
    }
    /// New receipt bytes require the genuine mailbox wrapper's typed result.
    /// The persisted receipt proves only request storage, never payment/finality.
    pub(crate) fn pndr_workflow_save_receipt(
        &mut self,
        command: [u8; 16],
        receipt: &crate::pndr_request_mailbox::RequestStoredReceipt,
    ) -> Result<()> {
        self.ensure_committed()?;
        let raw = receipt.encoded();
        self.check_workflow_receipt(&command, raw)?;
        if let Some(old) = self.pndr_workflow_receipt(&command)? {
            return if old == raw {
                Ok(())
            } else {
                Err(WalletError::Request)
            };
        }
        let value = RequestTransportData {
            command,
            bytes: raw.to_vec(),
        };
        let mut batch = self.batch();
        put(&mut batch, command_key(STORED_RECEIPT, &command)?, &value)?;
        self.commit(batch)
    }
    fn check_workflow_discovery(&self, value: &RequestDiscoveryData) -> Result<()> {
        if value.network != self.metadata.network
            || value.count > 8
            || value.known.len() > 8
            || value.known.len() as u64 > value.count
            || value.known.windows(2).any(|w| w[0] >= w[1])
            || value.known.contains(&[0; 32])
            || value.tail == [0; 32]
            || [value.service, value.namespace, value.catalog, value.config].contains(&[0; 32])
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_discovery(
        &mut self,
        binding: &crate::pndr_request_mailbox::RequestCatalogFloor,
    ) -> Result<Option<RequestDiscoveryData>> {
        self.ensure_committed()?;
        let id = discovery_id(binding);
        let value: Option<RequestDiscoveryData> =
            self.optional(current_key(DISCOVERY, &id)?.as_bytes())?;
        if let Some(value) = &value {
            self.check_workflow_discovery(value)?;
            if discovery_id(&value.floor()) != id {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
        }
        Ok(value)
    }
    /// First commit every authenticated request; only then select the new
    /// catalog floor/known set. An interrupted intake repeats canonical dedup and
    /// can never skip a request due to a cursor committed ahead of its data.
    pub(crate) fn pndr_workflow_save_discovery(
        &mut self,
        floor: &crate::pndr_request_mailbox::RequestCatalogFloor,
        known: &[Id],
        requests: &[SignedPaymentRequest],
    ) -> Result<()> {
        self.ensure_committed()?;
        if requests.len() > 8 {
            return Err(WalletError::Limit);
        }
        let mut value = RequestDiscoveryData {
            network: floor.network,
            service: floor.service,
            namespace: floor.namespace,
            catalog: floor.catalog,
            config: floor.config,
            count: floor.count,
            tail: floor.tail,
            known: known.to_vec(),
        };
        value.known.sort_unstable();
        self.check_workflow_discovery(&value)?;
        let old = self.pndr_workflow_discovery(floor)?;
        let prior_known = old.as_ref().map_or(&[][..], |old| old.known.as_slice());
        let newly_known = value
            .known
            .iter()
            .filter(|id| !prior_known.contains(id))
            .count();
        if newly_known < requests.len() {
            return Err(WalletError::Request);
        }
        if let Some(old) = &old {
            if old.count > value.count
                || old.count == value.count && old.tail != value.tail
                || old.known.iter().any(|id| !value.known.contains(id))
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        for request in requests {
            self.pndr_workflow_receive_request(request)?;
        }
        if old.as_ref() == Some(&value) {
            return Ok(());
        }
        let mut batch = self.batch();
        put(
            &mut batch,
            current_key(DISCOVERY, &discovery_id(floor))?,
            &value,
        )?;
        self.commit(batch)
    }
    fn check_workflow_request_payment(&mut self, value: &IncomingRequestPayment) -> Result<()> {
        let request = self
            .pndr_workflow_request(&value.request_id)?
            .ok_or(WalletError::Artifact)?;
        if request.creation_command.is_none() {
            return Err(WalletError::Request);
        }
        let signed = request.parsed()?;
        let body = signed.body();
        let note = self.note_data(&value.nullifier)?.ok_or(WalletError::Note)?;
        let association = self
            .pndr_association(&value.nullifier)?
            .ok_or(WalletError::Note)?;
        let state = self.pndr_delivery_state(value.delivery_sequence)?;
        self.pndr_delivery(value.delivery_sequence)?;
        let memo: &[u8; 512] = association
            .memo
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let (request_id, content) =
            crate::pndr_contact_runtime::request_association(memo)?.ok_or(WalletError::Request)?;
        if request_id != value.request_id
            || content.as_bytes() != body.memo
            || note.internal
            || note.origin != value.transaction
            || note.nullifier != value.nullifier
            || note.recipient.as_slice() != body.destination
            || note.value != body.amount
            || note.position != Some(association.position)
            || note.commitment != association.commitment
            || note.action != association.action
            || association.tid != value.transaction
            || association.nullifier != value.nullifier
            || association.network != body.context.network
            || association.genesis != body.context.genesis
            || association.profile != body.context.profile
            || state.disposition != pndr_import::ImportDisposition::Imported
            || state.nullifier != Some(value.nullifier)
        {
            return Err(WalletError::Request);
        }
        Ok(())
    }
    pub(crate) fn pndr_workflow_request_payment(
        &mut self,
        request_id: &Id,
    ) -> Result<Option<IncomingRequestPayment>> {
        self.ensure_committed()?;
        let value: Option<IncomingRequestPayment> =
            self.optional(current_key(REQUEST_PAYMENT, request_id)?.as_bytes())?;
        if let Some(value) = &value {
            if value.request_id != *request_id {
                return Err(WalletError::Artifact);
            }
            self.check_workflow_retained(value)?;
            self.check_workflow_request_payment(value)?;
        }
        Ok(value)
    }
    /// Bind actual imported owned-note evidence; no paid/finality Boolean exists.
    pub(crate) fn pndr_workflow_associate_request_payment(
        &mut self,
        value: &IncomingRequestPayment,
    ) -> Result<()> {
        self.ensure_committed()?;
        self.check_workflow_request_payment(value)?;
        if let Some(old) = self.pndr_workflow_request_payment(&value.request_id)? {
            return if &old == value {
                Ok(())
            } else {
                Err(WalletError::Request)
            };
        }
        let mut batch = self.batch();
        put(
            &mut batch,
            current_key(REQUEST_PAYMENT, &value.request_id)?,
            value,
        )?;
        self.commit(batch)
    }
    /// Paged full audit at the existing wallet audit boundary, never a sidecar.
    pub(crate) fn audit_pndr_workflow(&mut self) -> Result<()> {
        self.ensure_committed()?;
        for kind in [
            CONTACT,
            OPERATION,
            REQUEST,
            REQUEST_IDS,
            NATIVE,
            CREATION,
            ENVELOPE,
            PROTECTED,
            UPLOAD,
            STORED_RECEIPT,
            DISCOVERY,
            REQUEST_PAYMENT,
            PROOF_DISPATCH,
        ] {
            let prefix = CurrentIndexKey::new(kind)?;
            let mut cursor = None;
            loop {
                let page = self.engine.prefix(
                    prefix.as_bytes(),
                    cursor.as_ref(),
                    PAGE,
                    indexed_store::MAX_PAGE_BYTES,
                )?;
                for (k, raw) in page.rows {
                    if kind == CONTACT {
                        let value: TrustedContact = decode(&raw)?;
                        if k != current_key(CONTACT, &value.root)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_contact(&value.root)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == OPERATION {
                        let value: WorkflowOperation = decode(&raw)?;
                        if k != command_key(OPERATION, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_operation(&value.command)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == REQUEST {
                        let value: WorkflowRequest = decode(&raw)?;
                        if k != current_key(REQUEST, &value.identity)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        let request = self.check_workflow_request(&value)?;
                        self.check_workflow_retained(&value)?;
                        let index = self
                            .workflow_request_index(&request.body().request_id)?
                            .ok_or(WalletError::Artifact)?;
                        if !index.identities.contains(&value.identity) {
                            return Err(WalletError::Artifact);
                        }
                        if let Some(command) = value.creation_command {
                            let created = self
                                .pndr_workflow_created_request(&command)?
                                .ok_or(WalletError::Artifact)?;
                            if created.identity != value.identity {
                                return Err(WalletError::Artifact);
                            }
                        }
                        if let RequestDisposition::Approved { command } = value.disposition {
                            let operation = self
                                .pndr_workflow_operation(&command)?
                                .ok_or(WalletError::Artifact)?;
                            request_matches_quote(&value, &operation.quote)?;
                        }
                    } else if kind == REQUEST_IDS {
                        let value: RequestIndex = decode(&raw)?;
                        if k != current_key(REQUEST_IDS, &value.request_id)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.workflow_request_index(&value.request_id)?
                            .ok_or(WalletError::Artifact)?;
                        for id in value.identities {
                            let request = self
                                .workflow_request_identity(&id)?
                                .ok_or(WalletError::Artifact)?;
                            if request.parsed()?.body().request_id != value.request_id {
                                return Err(WalletError::Artifact);
                            }
                        }
                    } else if kind == NATIVE {
                        let command: [u8; 16] = decode(&raw)?;
                        self.check_workflow_retained(&command)?;
                        let operation = self
                            .pndr_workflow_operation(&command)?
                            .ok_or(WalletError::Artifact)?;
                        if k != current_key(NATIVE, &operation.native_command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == CREATION {
                        let value: RequestCreation = decode(&raw)?;
                        if k != command_key(CREATION, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.workflow_creation(&value.command)?
                            .ok_or(WalletError::Artifact)?;
                        self.pndr_workflow_created_request(&value.command)?;
                        if self.pndr_workflow_operation(&value.command)?.is_some() {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == UPLOAD || kind == STORED_RECEIPT {
                        let value: RequestTransportData = decode(&raw)?;
                        if k != command_key(kind, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        if kind == UPLOAD {
                            self.pndr_workflow_upload(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                        } else {
                            self.pndr_workflow_receipt(&value.command)?
                                .ok_or(WalletError::Artifact)?;
                        }
                    } else if kind == DISCOVERY {
                        let value: RequestDiscoveryData = decode(&raw)?;
                        if k != current_key(DISCOVERY, &discovery_id(&value.floor()))?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_discovery(&value.floor())?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == REQUEST_PAYMENT {
                        let value: IncomingRequestPayment = decode(&raw)?;
                        if k != current_key(REQUEST_PAYMENT, &value.request_id)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_request_payment(&value.request_id)?
                            .ok_or(WalletError::Artifact)?;
                    } else if kind == PROOF_DISPATCH {
                        let value: ProofDispatch = decode(&raw)?;
                        if k != current_key(PROOF_DISPATCH, &value.native_command)?.as_bytes()
                            || !self.pndr_workflow_proof_dispatched(&value.native_command)?
                        {
                            return Err(WalletError::Artifact);
                        }
                    } else if kind == PROTECTED {
                        let value: InitialProtection = decode(&raw)?;
                        if k != current_key(PROTECTED, &value.command)?.as_bytes()
                            || !self.pndr_workflow_initial_protection(&value.command)?
                        {
                            return Err(WalletError::Artifact);
                        }
                    } else {
                        let value: RequestEnvelope = decode(&raw)?;
                        if k != command_key(ENVELOPE, &value.command)?.as_bytes() {
                            return Err(WalletError::Artifact);
                        }
                        self.pndr_workflow_retained_request_envelope(&value.command)?
                            .ok_or(WalletError::Artifact)?;
                    }
                }
                cursor = page.next;
                if cursor.is_none() {
                    break;
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use cec_crypto::pndr_contacts::{ContactIssuer, PaymentRequestBody};
    fn fixture() -> crate::pndr_s17_fixture::Fixture {
        crate::pndr_current_state_tests::load().expect("WORKFLOW_CURRENT_FIXTURE")
    }
    fn create(fixture: &crate::pndr_s17_fixture::Fixture) -> WalletStore {
        let receiver = fixture
            .fresh("workflow", 2, 3)
            .expect("WORKFLOW_CURRENT_JOINT");
        drop(receiver.view);
        receiver.wallet.store
    }
    fn reopen(fixture: &crate::pndr_s17_fixture::Fixture, root: &Path) -> WalletStore {
        let (wallet, view) = crate::pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &fixture.genesis,
            &root.join("public-pages"),
        )
        .expect("WORKFLOW_CURRENT_REOPEN");
        drop(view);
        wallet.store
    }
    fn request(issuer: &ContactIssuer, payer: &ContactIssuer) -> PaymentRequestBody {
        let spending =
            Option::<cec_crypto::SpendingKey>::from(cec_crypto::SpendingKey::from_bytes([7; 32]))
                .unwrap();
        PaymentRequestBody {
            context: RequestContext {
                network: [1; 32],
                config: [3; 32],
                profile: [2; 32],
                genesis: [4; 32],
            },
            requester: issuer.public_key(),
            intended_payer: payer.public_key(),
            receiving_bundle_id: [5; 32],
            receiving_bundle_generation: 1,
            receiving_policy_commitment: [6; 32],
            destination: cec_crypto::FullViewingKey::from(&spending)
                .address_at(0u32, cec_crypto::Scope::External)
                .to_raw_address_bytes(),
            amount: 23,
            memo: b"private request".to_vec(),
            request_id: [8; 32],
            issued_at: 100,
            expires_at: 200,
        }
    }
    #[test]
    #[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
    fn proof_dispatch_is_selected_retained_and_survives_reopen() {
        // Structural persistence check only. Insert the ordinary put() rows
        // directly so this test needs no native reservation, signing or service.
        let fixture = fixture();
        let root = fixture.cases.join("workflow");
        let mut store = create(&fixture);
        let command = [9; 16];
        let native = [10; 32];
        let context = store.workflow_context().unwrap();
        let fee = store.metadata.binding.as_ref().unwrap().fee;
        let operation = WorkflowOperation {
            command,
            native_command: native,
            quote: Quote {
                quote_id: hex::encode([11; 32]),
                root_hex: hex::encode([12; 32]),
                bundle_id_hex: hex::encode([13; 32]),
                policy_commitment_hex: hex::encode([14; 32]),
                network_hex: hex::encode(context.network),
                config_hex: hex::encode(context.config),
                profile_hex: hex::encode(context.profile),
                genesis_hex: hex::encode(context.genesis),
                amount: 23,
                fee,
                total_debit: 23 + fee,
                memo: String::new(),
                request_id: None,
                valid_until: 200,
                service_allowance: crate::pndr_api::ServiceAllowance::Covered,
            },
        };
        let marker = ProofDispatch {
            domain: PROOF_DISPATCH_DOMAIN.into(),
            command,
            native_command: native,
        };
        let before = store.generation();
        let mut batch = store.batch();
        put(
            &mut batch,
            command_key(OPERATION, &command).unwrap(),
            &operation,
        )
        .unwrap();
        put(&mut batch, current_key(NATIVE, &native).unwrap(), &command).unwrap();
        put(
            &mut batch,
            current_key(PROOF_DISPATCH, &native).unwrap(),
            &marker,
        )
        .unwrap();
        store.commit(batch).unwrap();
        assert!(store.generation() > before);
        let expected = encode(&marker).unwrap();
        assert!(
            store
                .engine
                .read(current_key(PROOF_DISPATCH, &native).unwrap().as_bytes())
                .unwrap()
                .unwrap()
                .as_slice()
                == expected.as_slice()
        );
        assert!(
            store
                .engine
                .read(&retained_key(&marker).unwrap())
                .unwrap()
                .unwrap()
                .as_slice()
                == expected.as_slice()
        );
        assert!(store.pndr_workflow_proof_dispatched(&native).unwrap());
        store.audit_pndr_workflow().unwrap();
        drop(store);
        let mut store = reopen(&fixture, &root);
        assert!(store.pndr_workflow_proof_dispatched(&native).unwrap());
        assert!(!store.pndr_workflow_proof_dispatched(&[15; 32]).unwrap());
        let selected = store.generation();
        assert!(
            store
                .pndr_workflow_mark_proof_dispatch(command, native)
                .is_err()
        );
        assert_eq!(store.generation(), selected);
        store.audit_pndr_workflow().unwrap();
        drop(store);
    }
    #[test]
    #[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
    fn discovery_retains_nonzero_empty_anchor_and_rejected_objects() {
        // Component persistence check; no catalog authenticity is asserted here.
        let fixture = fixture();
        let root = fixture.cases.join("workflow");
        let mut store = create(&fixture);
        let mut floor = crate::pndr_request_mailbox::RequestCatalogFloor {
            network: store.metadata.network,
            service: [9; 32],
            namespace: [10; 32],
            catalog: [11; 32],
            config: [12; 32],
            count: 0,
            tail: [13; 32],
        };
        store
            .pndr_workflow_save_discovery(&floor, &[], &[])
            .unwrap();
        assert_eq!(
            store
                .pndr_workflow_discovery(&floor)
                .unwrap()
                .unwrap()
                .count,
            0
        );
        floor.count = 1;
        floor.tail = [14; 32];
        store
            .pndr_workflow_save_discovery(&floor, &[[15; 32]], &[])
            .unwrap();
        let retained = store.pndr_workflow_discovery(&floor).unwrap().unwrap();
        assert_eq!(retained.known, vec![[15; 32]]);
        floor.count = 0;
        floor.tail = [13; 32];
        assert!(
            store
                .pndr_workflow_save_discovery(&floor, &[], &[])
                .is_err()
        );
        drop(store);
    }
    #[test]
    #[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
    fn request_creation_dedup_and_exact_reopen() {
        // Structural encrypted-index evidence only: no financial state is made.
        let fixture = fixture();
        let root = fixture.cases.join("workflow");
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let mut body = request(&issuer, &payer);
        let command = [9; 16];
        let mut store = create(&fixture);
        body.context = store.workflow_context().unwrap();
        assert!(store.pndr_workflow_begin_request(command, &body).unwrap().1);
        assert!(
            store
                .pndr_workflow_created_request(&command)
                .unwrap()
                .is_none()
        );
        let mut retry = body.clone();
        retry.request_id = [10; 32];
        retry.issued_at = 101;
        let (original, fresh) = store.pndr_workflow_begin_request(command, &retry).unwrap();
        assert!(!fresh && original == body);
        retry.amount += 1;
        assert!(store.pndr_workflow_begin_request(command, &retry).is_err());
        let signed = issuer.sign_payment_request(body.clone()).unwrap();
        let (first, fresh) = store
            .pndr_workflow_create_request(command, &signed)
            .unwrap();
        assert!(fresh);
        let randomized = issuer.sign_payment_request(body.clone()).unwrap();
        let (duplicate, fresh) = store.pndr_workflow_receive_request(&randomized).unwrap();
        assert!(!fresh && duplicate.signed == first.signed);
        let mut conflicting = body.clone();
        conflicting.amount += 1;
        assert!(
            store
                .pndr_workflow_receive_request(&issuer.sign_payment_request(conflicting).unwrap())
                .is_err()
        );
        let mut tampered = signed.encode().unwrap();
        *tampered.last_mut().unwrap() ^= 1;
        let tampered = SignedPaymentRequest::parse(&tampered).unwrap();
        assert!(store.pndr_workflow_receive_request(&tampered).is_err());
        let mut foreign = body.clone();
        foreign.context.network = [99; 32];
        assert!(
            store
                .pndr_workflow_receive_request(&issuer.sign_payment_request(foreign).unwrap())
                .is_err()
        );
        let frame = b"structural-owner-private-encrypted-envelope";
        assert_eq!(
            store
                .pndr_workflow_request_envelope(command, frame)
                .unwrap(),
            frame
        );
        assert!(
            store
                .pndr_workflow_request_envelope(command, b"changed")
                .is_err()
        );
        store.audit_pndr_workflow().unwrap();
        drop(store);
        let mut store = reopen(&fixture, &root);
        assert!(
            store
                .pndr_workflow_request_draft(&command)
                .unwrap()
                .unwrap()
                == body
        );
        assert!(
            store
                .pndr_workflow_created_request(&command)
                .unwrap()
                .unwrap()
                .signed
                == first.signed
        );
        assert_eq!(
            store
                .pndr_workflow_retained_request_envelope(&command)
                .unwrap()
                .unwrap(),
            frame
        );
        assert!(
            store
                .pndr_workflow_request(&body.request_id)
                .unwrap()
                .unwrap()
                .disposition
                == RequestDisposition::Pending
        );
        store
            .pndr_workflow_dismiss_request(&body.request_id)
            .unwrap();
        assert!(
            store
                .pndr_workflow_receive_request(&randomized)
                .unwrap()
                .0
                .disposition
                == RequestDisposition::Dismissed
        );
        store.audit_pndr_workflow().unwrap();
        drop(store);
    }
    #[test]
    fn request_quote_binding_rejects_material_changes() {
        let issuer = ContactIssuer::generate().unwrap();
        let payer = ContactIssuer::generate().unwrap();
        let body = request(&issuer, &payer);
        let signed = issuer.sign_payment_request(body.clone()).unwrap();
        let row = WorkflowRequest {
            identity: request_identity(&signed),
            signed: signed.encode().unwrap().to_vec(),
            creation_command: None,
            disposition: RequestDisposition::Pending,
        };
        let quote = Quote {
            quote_id: "aa".repeat(32),
            root_hex: hex::encode(body.requester.contact_exchange_bytes()),
            bundle_id_hex: hex::encode(body.receiving_bundle_id),
            policy_commitment_hex: hex::encode(body.receiving_policy_commitment),
            network_hex: hex::encode(body.context.network),
            config_hex: hex::encode(body.context.config),
            profile_hex: hex::encode(body.context.profile),
            genesis_hex: hex::encode(body.context.genesis),
            amount: body.amount,
            fee: 7,
            total_debit: body.amount + 7,
            memo: String::from_utf8(body.memo.clone()).unwrap(),
            request_id: Some(hex::encode(body.request_id)),
            valid_until: body.expires_at,
            service_allowance: crate::pndr_api::ServiceAllowance::Covered,
        };
        request_matches_quote(&row, &quote).unwrap();
        let mut altered = quote.clone();
        altered.amount += 1;
        altered.total_debit += 1;
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote.clone();
        altered.memo.push('!');
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote.clone();
        altered.bundle_id_hex = "bb".repeat(32);
        assert!(request_matches_quote(&row, &altered).is_err());
        altered = quote;
        altered.valid_until += 1;
        assert!(request_matches_quote(&row, &altered).is_err());
    }
}
