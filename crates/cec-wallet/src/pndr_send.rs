//! Default-off genuine sender. Signed-private results have no Submission or raw
//! byte conversion; only the fenced coordinator may expose retained bytes.
use super::*;
use crate::pndr_send_contact::CheckedReceivingPolicy;
use crate::wallet_store::pndr_send_store::{
    RecipientData, RetainedOutput, SendLegData, SendRequestData, SignedOutboxData,
    SubmissionAcknowledgment, SubmissionDisposition,
};
use cec_crypto::pndr_nd1 as nd1;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{collections::BTreeMap, time::Duration};
use zeroize::Zeroizing;

/// Both explicitly checked transports enter the same durable release and
/// write-time authorization gates. A Tor selection never selects loopback.
pub(crate) enum SubmissionTransport<'a> {
    Private(&'a crate::private_network::CheckedSelection),
    #[cfg(feature = "pndr-local-network-candidate")]
    Local(
        &'a crate::pndr_owner_runtime::CheckedLocalSelection,
        &'a dyn Fn() -> bool,
    ),
}
impl SubmissionTransport<'_> {
    fn retry_prequeue_notready(
        &self,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        request: &cec_api::Request,
    ) -> bool {
        match self {
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(..) => {
                (genesis.ledger().descriptor().dpos_s06_local()
                    || genesis.ledger().descriptor().swaps_local())
                    && matches!(request, cec_api::Request::SubmitPayment { .. })
            }
            _ => false,
        }
    }
    fn request_deadline(&self) -> Option<std::time::Instant> {
        match self {
            Self::Private(_) => cec_abci::pndr_transport::current_request_deadline(),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection, _) => selection.request_deadline(),
        }
    }
    fn durable_pin(&self) -> &[u8] {
        match self {
            Self::Private(selection) => selection.durable_pin(),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection, _) => selection.durable_pin(),
        }
    }
    fn matches_genesis(&self, genesis: &cec_abci::genesis::ApplicationGenesis) -> bool {
        match self {
            Self::Private(selection) => selection.matches_genesis(genesis),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection, _) => selection.matches_genesis(genesis),
        }
    }
    fn post_guarded<F: FnMut() -> cec_api::Result<()>>(
        &self,
        request: &cec_api::Request,
        maximum: usize,
        timeout: Duration,
        guard: F,
    ) -> cec_api::Result<cec_api::Response> {
        match self {
            Self::Private(selection) => selection.post_guarded(request, maximum, timeout, guard),
            #[cfg(feature = "pndr-local-network-candidate")]
            Self::Local(selection, _) => selection.post_guarded(request, maximum, timeout, guard),
        }
    }
}

/// Only the exact decoded prequeue refusal permits another local attempt.
/// Each call reruns the checked transport's readiness and write authorization.
/// Carry only the original I/O allowance left after each decoded response;
/// synchronous guards remain bounded by the same absolute caller parent.
fn submit_with_prequeue_notready(
    retry: bool,
    timeout: Duration,
    deadline: Option<std::time::Instant>,
    mut post: impl FnMut(Duration) -> cec_api::Result<(cec_api::Response, Duration)>,
) -> cec_api::Result<cec_api::Response> {
    let attempts = if retry { 3 } else { 1 };
    let mut remaining = timeout;
    if remaining.is_zero() {
        return Err(cec_api::Code::Unavailable);
    }
    for attempt in 1..=attempts {
        if remaining.is_zero() || deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(cec_api::Code::Unavailable);
        }
        // Err includes uncertain transport, guard and response-hook failures.
        // None of those authorize another HTTP request.
        let (response, unspent) = post(remaining)?;
        remaining = remaining.min(unspent);
        if !response.ok {
            eprintln!(
                "PNDR_SUBMIT stage=NATIVE_RESPONSE attempt={attempt} api_code={}",
                response.code.map_or(0, |code| code as u16)
            );
        }
        if attempt == attempts
            || response.ok
            || response.code != Some(cec_api::Code::NotReady)
            || response.data.is_some()
        {
            return Ok(response);
        }
    }
    unreachable!("nonzero bounded attempt count")
}

fn payment_admission_reply(response: &cec_api::Response, transaction: Id) -> bool {
    response.ok
        && response.code.is_none()
        && response.data.as_ref()
            == Some(&serde_json::json!({
                "tx_id_hex": hex::encode(transaction),
                "status": "PENDING_UNKNOWN",
            }))
}

fn contribution_submission_reply(
    response: &cec_api::Response,
    transaction: Id,
    group_b64: &str,
    group: &cec_core::conditional::FeeGroup,
) -> Result<bool> {
    let Some(data) = response
        .data
        .as_ref()
        .and_then(serde_json::Value::as_object)
    else {
        return Ok(false);
    };
    let Some(entry) = group
        .additions
        .iter()
        .find(|entry| entry.binding.contribution == transaction)
    else {
        return Ok(false);
    };
    let binding = entry.binding.encode().map_err(|_| WalletError::Receipt)?;
    let field = |name: &str| data.get(name).and_then(serde_json::Value::as_str);
    Ok(response.ok
        && response.code.is_none()
        && data.len() == 6
        && field("tx_id_hex") == Some(hex::encode(transaction).as_str())
        && field("target_id_hex") == Some(hex::encode(entry.binding.target).as_str())
        && field("status") == Some("ACCEPTED")
        && field("binding_b64") == Some(cec_api::encode(&binding).as_str())
        && field("certificate_b64") == Some(cec_api::encode(&entry.certificate).as_str())
        && field("group_b64") == Some(group_b64))
}

/// A previously obtained Reserve is immutable owner evidence. Validate its
/// original bytes against the current view before returning that result;
/// failure never authorizes another collector attempt.
fn retained_reserve_result(
    payment: &[u8],
    evidence: &crate::pndr_api::FeeReleaseEvidence,
    validate: impl FnOnce(&[u8], &[u8]) -> Result<Id>,
) -> Result<cec_api::Response> {
    let candidate =
        cec_nam::operation::Candidate::decode(payment).map_err(|_| WalletError::Artifact)?;
    let tx = candidate.identity().map_err(|_| WalletError::Artifact)?;
    if !evidence.valid()
        || evidence.transaction_id_hex != hex::encode(tx)
        || evidence.group_b64.is_some()
    {
        return Err(WalletError::History);
    }
    let reserve = evidence.reserve_b64.as_ref().ok_or(WalletError::History)?;
    let raw = cec_api::decode(reserve, cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES)
        .map_err(|_| WalletError::History)?;
    if validate(payment, &raw)? != tx {
        return Err(WalletError::History);
    }
    Ok(cec_api::Response::success(serde_json::json!({
        "tx_id_hex": evidence.transaction_id_hex,
        "status": "RESERVED_NOT_PUBLISHED",
        "reserve_b64": reserve,
    })))
}

/// Parse only bounded canonical data before selecting an authenticated history
/// target. A supplied authority tag is a replay hint until the QC verifies.
pub(crate) fn fee_release_authority_height(
    evidence: &crate::pndr_api::FeeReleaseEvidence,
) -> Result<u64> {
    if !evidence.valid() {
        return Err(WalletError::Receipt);
    }
    let height = |raw: &[u8]| {
        cec_core::certificate::Certificate::authority_tag_from_bytes(raw)
            .map(|tag| tag.map_or(0, |tag| tag.effective_height))
            .map_err(|_| WalletError::Receipt)
    };
    if let Some(encoded) = &evidence.reserve_b64 {
        let raw = cec_api::decode(encoded, cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES)
            .map_err(|_| WalletError::Receipt)?;
        return height(&raw);
    }
    let encoded = evidence.group_b64.as_ref().ok_or(WalletError::Receipt)?;
    let raw = cec_api::decode(encoded, cec_core::conditional::MAX_GROUP_BYTES)
        .map_err(|_| WalletError::Receipt)?;
    let group = cec_core::conditional::FeeGroup::decode(&raw).map_err(|_| WalletError::Receipt)?;
    if group.encode().map_err(|_| WalletError::Receipt)? != raw {
        return Err(WalletError::Receipt);
    }
    std::iter::once(group.reserve.as_slice())
        .chain(group.publish.as_deref())
        .chain(
            group
                .additions
                .iter()
                .map(|entry| entry.certificate.as_slice()),
        )
        .try_fold(0, |max, raw| Ok(max.max(height(raw)?)))
}

pub(crate) type FeeReleaseHistory<'a> =
    dyn Fn(&mut WalletV2, &mut VerifiedIncremental, u64) -> Result<()> + 'a;

pub(crate) enum PndrBegin {
    Proof(PndrProofIntent),
    Retained,
}
enum PlannedOpening {
    Ordinary(cec_nam::note::Opening),
    Escrow(cec_nam::swap::EscrowOpening),
}
struct PlannedOutput {
    request_association: Option<cec_nam::private::RequestAssociation>,
    opening: PlannedOpening,
    role: u8,
    leg: Option<usize>,
    association: cec_nam::private::Association,
}
pub(crate) struct PndrProofIntent {
    request: IntentData,
    inputs: Vec<cec_nam::proof::SpendWitness>,
    outputs: Vec<PlannedOutput>,
    context: cec_nam::operation::Context,
    artifacts: std::sync::Arc<cec_nam::proof::Artifacts>,
    fee: u64,
    admission: Option<crate::WalletAdmissionPolicy>,
    genesis: Id,
    signing_deadline: Option<std::time::Instant>,
    supply: Option<crate::pndr_api::SupplyApproval>,
    contribution: Option<crate::pndr_api::ContributionApproval>,
    authority_seed: Option<Zeroizing<[u8; 32]>>,
    swap: Option<SwapProof>,
    swap_recovery: Option<crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit>,
}
struct SwapProof {
    plan: crate::wallet_store::swap_owner_store::SwapPlanData,
    escrow: cec_nam::swap::EscrowOpening,
    native_bindings: Id,
}
pub(crate) struct PndrProofResult {
    row: SignedOutboxData,
    context: cec_nam::operation::Context,
    genesis: Id,
    inputs: Vec<Id>,
    snapshot: CursorData,
}
// These inactive encrypted DATA records never select a financial head. A
// selector is durable before worker handoff; a manifest is written last. A
// partial set is uncertainty, never permission for another reconstruction.
const CONTACT_RESULT_CHUNK: usize = 24 * 1024;
const CONTACT_RESULT_PARTS: usize = 16;
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactResultSelection {
    version: u8,
    command: [u8; 16],
    native: Id,
    local: [u8; 16],
    preparation: Id,
    generation: u64,
    context: [Id; 4],
    genesis: Id,
    inputs: Vec<Id>,
    snapshot: CursorData,
    anchor: Id,
    fee: u64,
    outputs: Vec<Id>,
    owner_amendment_sha256: Id,
}
impl ContactResultSelection {
    fn digest(&self) -> Result<Id> {
        Ok(cec_nam::digest(
            b"CEC/Contact/result-selection/v1",
            &[&serde_json::to_vec(self).map_err(|_| WalletError::Artifact)?],
        ))
    }
    fn check(&self) -> Result<()> {
        if self.version != 1
            || self.generation == 0
            || self.command == [0; 16]
            || self.local == [0; 16]
            || self.native == [0; 32]
            || self.preparation == [0; 32]
            || self.inputs.len() != 1
            || self.outputs.len() != 1
            || self.fee != 1
            || hex::encode(self.owner_amendment_sha256)
                != crate::wallet_store::pndr_workflow_store::CONTACT_TRANSFER_OWNER_DECISION
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
}
/// Non-clone RAM association selected before this exact worker handoff.
pub(crate) struct ContactProofResultTicket {
    selected: ContactResultSelection,
}
pub(crate) enum ContactRetainedProof {
    Absent,
    Incomplete,
    Complete(PndrProofResult),
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactResultData {
    row: SignedOutboxData,
    context: [Id; 4],
    genesis: Id,
    inputs: Vec<Id>,
    snapshot: CursorData,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ContactResultManifest {
    version: u8,
    selection: Id,
    bytes: u64,
    sha256: Id,
    chunks: Vec<Id>,
}
fn contact_result_key(native: Id, selected: Id, part: u64) -> Id {
    cec_nam::digest(
        b"CEC/Contact/retained-result-key/v1",
        &[&native, &selected, &part.to_le_bytes()],
    )
}
fn contact_result_context(context: &cec_nam::operation::Context) -> [Id; 4] {
    [
        context.bootstrap,
        context.genesis,
        context.proof,
        context.policy,
    ]
}
fn contact_result_output(
    payload: &cec_nam::private::Payload,
    role: u8,
    leg: Option<usize>,
) -> Result<Id> {
    let mut payload = payload.clone();
    payload.transaction = [0; 32];
    Ok(cec_nam::digest(
        b"CEC/Contact/retained-output/v1",
        &[
            &payload.encode().map_err(|_| WalletError::Artifact)?,
            &[role],
            &(leg.map(|v| v as u64).unwrap_or(u64::MAX)).to_le_bytes(),
        ],
    ))
}
fn check_contact_result(selected: &ContactResultSelection, result: &PndrProofResult) -> Result<()> {
    selected.check()?;
    let candidate = cec_nam::operation::Candidate::decode(&result.row.bytes)
        .map_err(|_| WalletError::Artifact)?;
    if result.row.command != selected.native
        || result.row.tx != candidate.identity().map_err(|_| WalletError::Artifact)?
        || contact_result_context(&result.context) != selected.context
        || candidate.body.context != result.context
        || result.genesis != selected.genesis
        || result.inputs != selected.inputs
        || result.snapshot != selected.snapshot
        || candidate.body.kind != cec_nam::operation::Kind::Transfer
        || candidate.body.fee != selected.fee
        || candidate.body.root.bytes() != selected.anchor
        || candidate
            .body
            .nullifiers
            .iter()
            .map(|n| n.bytes())
            .collect::<Vec<_>>()
            != selected.inputs
        || result.row.outputs.len() != selected.outputs.len()
        || candidate.body.outputs.len() != selected.outputs.len()
        || result.row.exposure
            != crate::wallet_store::pndr_send_store::ExposurePresumption::PotentialExternalExposure
    {
        return Err(WalletError::Artifact);
    }
    for (index, (output, expected)) in result.row.outputs.iter().zip(&selected.outputs).enumerate()
    {
        let payload = cec_nam::private::Payload::decode(&output.payload)
            .map_err(|_| WalletError::Artifact)?;
        if payload.context != result.context.identity()
            || payload.transaction != result.row.tx
            || usize::from(payload.output_index) != index
            || payload
                .opening
                .commitment()
                .map_err(|_| WalletError::Artifact)?
                != candidate.body.outputs[index]
            || contact_result_output(&payload, output.role, output.leg)? != *expected
        {
            return Err(WalletError::Artifact);
        }
    }
    Ok(())
}
fn contact_result_encode(result: &PndrProofResult) -> Result<Zeroizing<Vec<u8>>> {
    let raw = Zeroizing::new(
        serde_json::to_vec(&ContactResultData {
            row: result.row.clone(),
            context: contact_result_context(&result.context),
            genesis: result.genesis,
            inputs: result.inputs.clone(),
            snapshot: result.snapshot.clone(),
        })
        .map_err(|_| WalletError::Artifact)?,
    );
    if raw.is_empty() || raw.len() > CONTACT_RESULT_CHUNK * CONTACT_RESULT_PARTS {
        return Err(WalletError::Limit);
    }
    Ok(raw)
}
fn contact_result_decode(raw: &[u8]) -> Result<PndrProofResult> {
    if raw.is_empty() || raw.len() > CONTACT_RESULT_CHUNK * CONTACT_RESULT_PARTS {
        return Err(WalletError::Limit);
    }
    let data: ContactResultData = serde_json::from_slice(raw).map_err(|_| WalletError::Artifact)?;
    Ok(PndrProofResult {
        row: data.row,
        context: cec_nam::operation::Context {
            bootstrap: data.context[0],
            genesis: data.context[1],
            proof: data.context[2],
            policy: data.context[3],
        },
        genesis: data.genesis,
        inputs: data.inputs,
        snapshot: data.snapshot,
    })
}
fn retained_write_exact(store: &mut WalletStore, id: Id, raw: &[u8]) -> Result<()> {
    if let Some(prior) = store.runtime_retained_job_record(id)? {
        if prior.as_slice() != raw {
            return Err(WalletError::RecoveryGuarded);
        }
        return Ok(());
    }
    store.runtime_retained_job_write(id, raw)?;
    if store
        .runtime_retained_job_record(id)?
        .is_none_or(|saved| saved.as_slice() != raw)
    {
        return Err(WalletError::PersistenceUncertain);
    }
    Ok(())
}

/// Sanitized local DATA only: no current provider freshness or spend authority.
#[derive(Serialize)]
#[serde(tag = "state", rename_all = "snake_case")]
pub(crate) enum ContactRetainedProofStatus {
    Absent,
    Incomplete,
    Complete {
        transaction: Id,
        candidate_sha256: Id,
    },
}
impl WalletStore {
    pub(crate) fn pndr_retained_contact_proof_status(
        &mut self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        owner_amendment: &[u8],
    ) -> Result<ContactRetainedProofStatus> {
        Ok(
            match read_contact_result(self, operation, owner_amendment)? {
                ContactRetainedProof::Absent => ContactRetainedProofStatus::Absent,
                ContactRetainedProof::Incomplete => ContactRetainedProofStatus::Incomplete,
                ContactRetainedProof::Complete(result) => ContactRetainedProofStatus::Complete {
                    transaction: result.row.tx,
                    candidate_sha256: Sha256::digest(&result.row.bytes).into(),
                },
            },
        )
    }
}
fn check_contact_result_selected_ticket(
    selected: &ContactResultSelection,
    retained: &[u8],
) -> Result<()> {
    if retained != serde_json::to_vec(selected).map_err(|_| WalletError::Artifact)? {
        return Err(WalletError::RecoveryGuarded);
    }
    Ok(())
}
fn retain_contact_result(
    store: &mut WalletStore,
    ticket: &ContactProofResultTicket,
    result: &PndrProofResult,
) -> Result<()> {
    // Only DATA-local APIs below: no current provider authority, ordinary
    // wallet lookup, signing, selection or financial adoption after cutoff.
    let selected = &ticket.selected;
    check_contact_result(selected, result)?;
    let prior = store
        .runtime_retained_job_record(contact_result_key(selected.native, [0; 32], 0))?
        .ok_or(WalletError::RecoveryGuarded)?;
    check_contact_result_selected_ticket(selected, &prior)?;
    let digest = selected.digest()?;
    let raw = contact_result_encode(result)?;
    let mut chunks = Vec::new();
    for (index, part) in raw.chunks(CONTACT_RESULT_CHUNK).enumerate() {
        retained_write_exact(
            store,
            contact_result_key(selected.native, digest, index as u64 + 2),
            part,
        )?;
        chunks.push(Sha256::digest(part).into());
    }
    let manifest = ContactResultManifest {
        version: 1,
        selection: digest,
        bytes: raw.len() as u64,
        sha256: Sha256::digest(&raw).into(),
        chunks,
    };
    retained_write_exact(
        store,
        contact_result_key(selected.native, [0; 32], 1),
        &serde_json::to_vec(&manifest).map_err(|_| WalletError::Artifact)?,
    )
}
fn read_contact_result(
    store: &mut WalletStore,
    operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    owner_amendment: &[u8],
) -> Result<ContactRetainedProof> {
    let target =
        crate::wallet_store::pndr_workflow_store::contact_recovery_target(owner_amendment)?;
    if target.command != operation.command || target.native != operation.native_command {
        return Err(WalletError::RecoveryGuarded);
    }
    let Some(raw) =
        store.runtime_retained_job_record(contact_result_key(target.native, [0; 32], 0))?
    else {
        if store
            .runtime_retained_job_record(contact_result_key(target.native, [0; 32], 1))?
            .is_some()
        {
            return Err(WalletError::Artifact);
        }
        return Ok(ContactRetainedProof::Absent);
    };
    let selected: ContactResultSelection =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    selected.check()?;
    if selected.command != operation.command
        || selected.native != target.native
        || selected.local != target.local
        || (selected.inputs.len() != 1 || selected.inputs.first() != Some(&target.input))
        || selected.preparation
            != store.pndr_contact_recovery_preparation(
                operation.command,
                target.native,
                owner_amendment,
            )?
    {
        return Err(WalletError::RecoveryGuarded);
    }
    let digest = selected.digest()?;
    let Some(raw) =
        store.runtime_retained_job_record(contact_result_key(target.native, [0; 32], 1))?
    else {
        return Ok(ContactRetainedProof::Incomplete);
    };
    let manifest: ContactResultManifest =
        serde_json::from_slice(&raw).map_err(|_| WalletError::Artifact)?;
    decode_contact_result_parts(&selected, &manifest, |index| {
        store.runtime_retained_job_record(contact_result_key(
            target.native,
            digest,
            index as u64 + 2,
        ))
    })
}
fn decode_contact_result_parts(
    selected: &ContactResultSelection,
    manifest: &ContactResultManifest,
    mut read_part: impl FnMut(usize) -> Result<Option<Zeroizing<Vec<u8>>>>,
) -> Result<ContactRetainedProof> {
    let digest = selected.digest()?;
    let bytes = usize::try_from(manifest.bytes).map_err(|_| WalletError::Limit)?;
    if manifest.version != 1
        || manifest.selection != digest
        || bytes == 0
        || bytes > CONTACT_RESULT_CHUNK * CONTACT_RESULT_PARTS
        || manifest.chunks.len() != bytes.div_ceil(CONTACT_RESULT_CHUNK)
    {
        return Err(WalletError::Artifact);
    }
    let mut assembled = Zeroizing::new(Vec::with_capacity(bytes));
    for (index, hash) in manifest.chunks.iter().enumerate() {
        let Some(part) = read_part(index)? else {
            return Ok(ContactRetainedProof::Incomplete);
        };
        if part.len() != CONTACT_RESULT_CHUNK.min(bytes - index * CONTACT_RESULT_CHUNK)
            || <Id>::from(Sha256::digest(&part)) != *hash
        {
            return Err(WalletError::Artifact);
        }
        assembled.extend_from_slice(&part);
    }
    if <Id>::from(Sha256::digest(&assembled)) != manifest.sha256 {
        return Err(WalletError::Artifact);
    }
    let result = contact_result_decode(&assembled)?;
    check_contact_result(selected, &result)?;
    Ok(ContactRetainedProof::Complete(result))
}

/// An ephemeral result of the complete common release gate. It cannot be
/// constructed or serialized by a caller, and never supplies a reusable allow
/// flag: the private HTTP path rechecks its exact ESCAPE at every socket write.
struct CheckedRelease {
    bytes: Zeroizing<Vec<u8>>,
    transaction: Id,
    native_head: Id,
    native_generation: u64,
    escape: cec_core::pndr_send_protection::EscapeIntent,
    decision: Vec<u8>,
    checked_at: u64,
    recipient_until: u64,
    sender_until: u64,
    funding_before: Option<u64>,
}
fn check_funding_release_time(
    before: Option<u64>,
    trusted_now: &dyn Fn() -> Result<u64>,
) -> Result<()> {
    if let Some(before) = before {
        if trusted_now()? >= before {
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}
impl PndrProofIntent {
    /// Preparation-only fixture. It uses the actual saved creation and view;
    /// no worker or monetary proof can be inferred from this test constructor.
    #[cfg(test)]
    pub(crate) fn component_from_request(
        view: &VerifiedIncremental,
        request: &IntentData,
        saved: &SendRequestData,
    ) -> Self {
        Self {
            request: request.clone(),
            inputs: Vec::new(),
            outputs: Vec::new(),
            context: view.network_descriptor().nam_context().clone(),
            artifacts: view.network_descriptor().nam_artifacts(),
            fee: saved.fee,
            admission: saved.admission,
            genesis: view.genesis_hash(),
            signing_deadline: None,
            supply: saved.supply.clone(),
            contribution: saved.contribution.clone(),
            authority_seed: None,
            swap: None,
            swap_recovery: None,
        }
    }

    pub(crate) fn recovery_matches(
        &self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
    ) -> bool {
        self.swap_recovery.as_ref().is_some_and(|permit| {
            (permit.is_swap_claim() || permit.is_contact_transfer()) && permit.matches(operation)
        })
    }
    #[cfg(test)]
    pub(crate) fn component_from_request_with_swap_recovery(
        view: &VerifiedIncremental,
        request: &IntentData,
        saved: &SendRequestData,
        permit: crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit,
    ) -> Self {
        let mut intent = Self::component_from_request(view, request, saved);
        intent.swap_recovery = Some(permit);
        intent
    }
    pub(crate) fn prove_current(self, crypto: &NativeCrypto) -> Result<PndrProofResult> {
        if self.signing_deadline.is_none() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.prove(crypto)
    }

    fn prove(self, _crypto: &NativeCrypto) -> Result<PndrProofResult> {
        let retain_completed_contact = self
            .swap_recovery
            .as_ref()
            .is_some_and(|permit| permit.is_contact_transfer())
            && self.swap.is_none()
            && self.supply.is_none()
            && self.contribution.is_none();
        if (self.outputs.is_empty() && self.supply.is_none() && self.contribution.is_none())
            || self.outputs.len() > cec_nam::note::OUTPUTS
            || self.inputs.len() != self.request.inputs.len()
            || self
                .signing_deadline
                .is_some_and(|d| std::time::Instant::now() >= d)
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let fee = self.fee;
        let admission = crate::wallet_admission(self.admission);
        if self.supply.as_ref().is_some_and(|a| {
            !a.valid() || a.request.fee() != fee || a.delivery.admission != self.admission
        }) || self.contribution.as_ref().is_some_and(|a| {
            !a.valid() || a.request.fee != fee || a.delivery.admission != self.admission
        }) || (self.supply.is_some() && self.contribution.is_some())
        {
            return Err(WalletError::Request);
        }
        let openings = self
            .outputs
            .iter()
            .filter_map(|o| match &o.opening {
                PlannedOpening::Ordinary(opening) => Some(opening.clone()),
                PlannedOpening::Escrow(_) => None,
            })
            .collect::<Vec<_>>();
        let swap_bindings = self.swap.as_ref().map(|s| s.native_bindings);
        let bytes = if let Some(swap) = self.swap {
            let artifacts = cec_nam::swap::Artifacts::shared(self.artifacts.clone())
                .map_err(|_| WalletError::Crypto)?;
            let prover = cec_nam::swap::Prover::new(artifacts).map_err(|_| WalletError::Crypto)?;
            let mut inputs = self.inputs;
            let branch = swap.plan.branch()?;
            let candidate = if branch == cec_nam::swap::Branch::Funding {
                let index = usize::from(swap.plan.principal_input.ok_or(WalletError::Artifact)?);
                if index >= inputs.len() {
                    return Err(WalletError::Artifact);
                }
                let principal = inputs.remove(index);
                prover.fund(
                    admission,
                    &swap.escrow,
                    principal,
                    inputs,
                    swap.plan.principal_change_opening()?,
                    &swap.plan.fee_change_openings()?,
                    fee,
                )
            } else {
                prover.resolve(
                    admission,
                    &swap.escrow,
                    branch,
                    swap.plan.membership()?,
                    inputs,
                    &swap.plan.payout_opening()?.ok_or(WalletError::Artifact)?,
                    &swap.plan.fee_change_openings()?,
                    fee,
                    swap.plan.preimage,
                )
            }
            .map_err(|_| WalletError::Crypto)?;
            if candidate.body.kind != swap.plan.kind()? {
                return Err(WalletError::Artifact);
            }
            candidate.encode().map_err(|_| WalletError::Crypto)?
        } else if let Some(supply) = &self.supply {
            use ed25519_dalek::Signer;
            let kind = supply.request.kind(supply.nonce)?;
            let prover = cec_nam::proof::Prover::new(self.artifacts.clone())
                .map_err(|_| WalletError::Crypto)?;
            let mut candidate = prover
                .funded_with_admission(
                    &self.context,
                    kind,
                    self.inputs,
                    &openings,
                    fee,
                    cec_nam::note::FieldBytes::new(self.request.anchor)
                        .map_err(|_| WalletError::History)?,
                    admission,
                )
                .map_err(|_| WalletError::Crypto)?;
            if self
                .signing_deadline
                .is_some_and(|deadline| std::time::Instant::now() >= deadline)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let seed = self
                .authority_seed
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let key = ed25519_dalek::SigningKey::from_bytes(seed);
            if hex::encode(key.verifying_key().to_bytes()) != supply.signer_hex {
                return Err(WalletError::RecoveryGuarded);
            }
            candidate.signature = Some(
                key.sign(
                    &candidate
                        .authorization_message()
                        .map_err(|_| WalletError::Crypto)?,
                )
                .to_bytes(),
            );
            candidate.encode().map_err(|_| WalletError::Crypto)?
        } else {
            let prover = cec_nam::proof::Prover::new(self.artifacts.clone())
                .map_err(|_| WalletError::Crypto)?;
            prover
                .build_with_admission(
                    &self.context,
                    match &self.contribution {
                        Some(approval) => match approval.request.kind()? {
                            cec_nam::operation::Kind::FeeContribution { target, exclusion } => {
                                cec_nam::proof::TransferKind::Contribution { target, exclusion }
                            }
                            _ => return Err(WalletError::Request),
                        },
                        None => cec_nam::proof::TransferKind::Payment,
                    },
                    self.inputs,
                    &openings,
                    fee,
                    admission,
                )
                .map_err(|_| WalletError::Crypto)?
        };
        if self
            .signing_deadline
            .is_some_and(|deadline| std::time::Instant::now() >= deadline)
            && !retain_completed_contact
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Monetary proofs and issuer signatures bind the completed canonical operation.
        // Every final private payload can now bind its real transaction locator.
        let candidate =
            cec_nam::operation::Candidate::decode(&bytes).map_err(|_| WalletError::Crypto)?;
        if candidate.body.needs_proof() {
            let verifier = cec_nam::proof::Verifier::new(self.context.clone(), self.artifacts)
                .map_err(|_| WalletError::Crypto)?;
            let verifier = if let Some(bindings) = swap_bindings {
                verifier.with_swap_bindings(bindings)
            } else {
                verifier
            };
            verifier.verify(&bytes).map_err(|_| WalletError::Crypto)?;
        }
        let tx = candidate.identity().map_err(|_| WalletError::Crypto)?;
        let outputs = self
            .outputs
            .iter()
            .enumerate()
            .map(|(index, output)| {
                let payload = match &output.opening {
                    PlannedOpening::Ordinary(opening) => cec_nam::private::Payload {
                        context: self.context.identity(),
                        transaction: tx,
                        output_index: index as u16,
                        opening: opening.clone(),
                        association: output.association.clone(),
                        request: output.request_association.clone(),
                    }
                    .encode()
                    .map_err(|_| WalletError::Artifact)?
                    .to_vec(),
                    PlannedOpening::Escrow(escrow) => {
                        cec_crypto::pndr_escrow::ParticipantPackage::new(
                            tx,
                            index as u16,
                            output.association.clone(),
                            escrow.clone(),
                        )
                        .and_then(|p| p.encode())
                        .map_err(|_| WalletError::Artifact)?
                        .to_vec()
                    }
                };
                Ok(RetainedOutput {
                    payload,
                    role: output.role,
                    leg: output.leg,
                })
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(PndrProofResult { row:SignedOutboxData { command:self.request.id,tx,bytes,outputs,
            exposure:crate::wallet_store::pndr_send_store::ExposurePresumption::PotentialExternalExposure },
            context:self.context,genesis:self.genesis,inputs:self.request.inputs,snapshot:self.request.snapshot })
    }
}

/// Selection policy only; every entry has already passed the live note/owner/
/// witness/conflict checks. Administrative fee funding retains largest-first;
/// ordinary payments may avoid excess change with one smallest sufficient note.
fn choose_asset_funding(
    needed: u128,
    largest: Vec<(u64, Id)>,
    smallest: Option<(u64, Id)>,
    ordinary: bool,
    exact: bool,
) -> Result<(Vec<(u64, Id)>, u128)> {
    let candidates = if ordinary && !exact {
        smallest.map(|n| vec![n]).unwrap_or(largest)
    } else {
        largest
    };
    let mut total = 0u128;
    let mut selected = Vec::new();
    for (amount, nf) in candidates {
        if total >= needed && !exact {
            break;
        }
        total = total
            .checked_add(u128::from(amount))
            .ok_or(WalletError::Arithmetic)?;
        selected.push((amount, nf));
    }
    if total < needed {
        return Err(WalletError::Insufficient);
    }
    Ok((selected, total))
}

/// Call-local owning selection facts. Private candidates never become a DTO or
/// a durable reservation, and the owning caller checks its cut before use.
pub(crate) struct CheckedFunding {
    largest: std::collections::BTreeMap<Id, Vec<(u64, Id)>>,
    smallest: std::collections::BTreeMap<Id, (u64, Id)>,
    pub(crate) eligible_cec: u128,
}
impl CheckedFunding {
    pub(crate) fn select(
        &self,
        required: std::collections::BTreeMap<Id, u128>,
        ordinary: bool,
        exact: bool,
    ) -> Result<(Vec<Id>, Vec<(Id, u64)>)> {
        let mut selected = Vec::new();
        let mut changes = Vec::new();
        for (asset, needed) in required {
            let largest = self.largest.get(&asset).cloned().unwrap_or_default();
            let smallest = self
                .smallest
                .get(&asset)
                .copied()
                .into_iter()
                .chain(largest.iter().copied())
                .filter(|(amount, _)| u128::from(*amount) >= needed)
                .min();
            let (asset_selected, total) =
                choose_asset_funding(needed, largest, smallest, ordinary, exact)?;
            selected.extend(asset_selected.into_iter().map(|(_, nf)| nf));
            if total > needed {
                changes.push((
                    asset,
                    u64::try_from(total - needed).map_err(|_| WalletError::Arithmetic)?,
                ));
            }
        }
        Ok((selected, changes))
    }

    /// Highest single-output amount supported by the shared three-input
    /// selector. A token uses the actual separate CEC fee selection first.
    pub(crate) fn maximum(&self, asset: Id, fee: u64) -> Result<u64> {
        use cec_nam::note::{INPUTS, NATIVE};
        let fee_inputs = if asset != NATIVE && fee > 0 {
            self.select(
                std::collections::BTreeMap::from([(NATIVE, u128::from(fee))]),
                true,
                false,
            )?
            .0
            .len()
        } else {
            0
        };
        let slots = INPUTS
            .checked_sub(fee_inputs)
            .ok_or(WalletError::Consolidation)?;
        let mut total = 0u128;
        for (amount, _) in self.largest.get(&asset).into_iter().flatten().take(slots) {
            total = total
                .checked_add(u128::from(*amount))
                .ok_or(WalletError::Arithmetic)?;
        }
        if asset == NATIVE {
            total = total
                .checked_sub(u128::from(fee))
                .ok_or(WalletError::Insufficient)?;
        }
        let amount = total.min(u128::from(u64::MAX)) as u64;
        if amount == 0 {
            return Err(WalletError::Insufficient);
        }
        Ok(amount)
    }
}

/// One bounded authenticated input scan for all partition thresholds. Notes
/// and assignments stay in the owner. Only aggregate and shape leave this call.
#[derive(Default)]
pub(crate) struct CheckedBatchFunding {
    by_asset: BTreeMap<Id, BTreeMap<u64, Vec<Id>>>,
    totals: BTreeMap<Id, u128>,
}

#[derive(Clone, Copy)]
pub(crate) struct BatchFundingNote {
    pub(crate) asset: Id,
    pub(crate) amount: u64,
    pub(crate) nullifier: Id,
}

impl CheckedBatchFunding {
    pub(crate) fn observe(&mut self, asset: Id, amount: u64, nullifier: Id) -> Result<()> {
        let total = self.totals.entry(asset).or_default();
        *total = total
            .checked_add(u128::from(amount))
            .ok_or(WalletError::Arithmetic)?;
        // The owning scan visits nullifiers in strictly ascending order.
        self.by_asset
            .entry(asset)
            .or_default()
            .entry(amount)
            .or_default()
            .push(nullifier);
        Ok(())
    }

    pub(crate) fn available(&self, asset: Id, excluded: &BTreeMap<Id, BatchFundingNote>) -> u128 {
        // Exclusions are distinct notes selected from this authenticated
        // index. Their sum is bounded by the checked original total.
        let used = excluded
            .values()
            .filter(|note| note.asset == asset)
            .map(|note| u128::from(note.amount))
            .sum::<u128>();
        self.totals.get(&asset).copied().unwrap_or_default() - used
    }

    pub(crate) fn select(
        &self,
        required: &BTreeMap<Id, u128>,
        excluded: &BTreeMap<Id, BatchFundingNote>,
    ) -> Result<(Vec<BatchFundingNote>, Vec<(Id, u64)>)> {
        let mut inputs = Vec::new();
        let mut changes = Vec::new();
        for (&asset, &needed) in required {
            let amounts = self.by_asset.get(&asset).ok_or(WalletError::Insufficient)?;
            // The ordinary owner first takes the smallest sufficient eligible
            // note, then falls back to largest first with the same tie break.
            let smallest = u64::try_from(needed).ok().and_then(|threshold| {
                amounts.range(threshold..).find_map(|(&amount, notes)| {
                    notes
                        .iter()
                        .copied()
                        .find(|nf| !excluded.contains_key(nf))
                        .map(|nf| (amount, nf))
                })
            });
            let largest = if smallest.is_some() {
                Vec::new()
            } else {
                amounts
                    .iter()
                    .rev()
                    .flat_map(|(&amount, notes)| notes.iter().map(move |nf| (amount, *nf)))
                    .filter(|(_, nf)| !excluded.contains_key(nf))
                    .take(cec_nam::note::INPUTS)
                    .collect()
            };
            let (selected, total) = choose_asset_funding(needed, largest, smallest, true, false)?;
            inputs.extend(
                selected
                    .into_iter()
                    .map(|(amount, nullifier)| BatchFundingNote {
                        asset,
                        amount,
                        nullifier,
                    }),
            );
            if total > needed {
                changes.push((
                    asset,
                    u64::try_from(total - needed).map_err(|_| WalletError::Arithmetic)?,
                ));
            }
        }
        Ok((inputs, changes))
    }
}

#[cfg(test)]
mod send_input_selection_tests {
    use super::*;
    use std::collections::BTreeMap;

    fn funding(native: &[u64], token: &[u64], fee: u64) -> CheckedFunding {
        let mut result = CheckedFunding {
            largest: BTreeMap::new(),
            smallest: BTreeMap::new(),
            eligible_cec: native.iter().map(|n| u128::from(*n)).sum(),
        };
        for (asset, amounts) in [(cec_nam::note::NATIVE, native), ([1; 32], token)] {
            let mut rows: Vec<_> = amounts
                .iter()
                .enumerate()
                .map(|(i, amount)| {
                    (
                        *amount,
                        [i as u8 + if asset == [0; 32] { 2 } else { 32 }; 32],
                    )
                })
                .collect();
            let needed = if asset == [0; 32] { fee } else { 1 };
            if let Some(smallest) = rows.iter().copied().filter(|(n, _)| *n >= needed).min() {
                result.smallest.insert(asset, smallest);
            }
            rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
            rows.truncate(cec_nam::note::INPUTS);
            result.largest.insert(asset, rows);
        }
        result
    }

    #[test]
    fn batch_and_scalar_select_the_same_threshold_and_nullifier_ties() {
        let asset = cec_nam::note::NATIVE;
        let amounts = [100, 100, 90, 7, 7, 1];
        let mut batch = CheckedBatchFunding::default();
        for (index, amount) in amounts.into_iter().enumerate() {
            batch
                .observe(asset, amount, [u8::try_from(index + 2).unwrap(); 32])
                .unwrap();
        }
        let mut excluded = BTreeMap::new();
        for threshold in [7, 8, 100, 101, 195, 289] {
            let required = BTreeMap::from([(asset, u128::from(threshold))]);
            let (original, original_changes) = funding(&amounts, &[], threshold)
                .select(required.clone(), true, false)
                .unwrap();
            let (planned, changes) = batch.select(&required, &excluded).unwrap();
            assert_eq!(
                planned
                    .iter()
                    .map(|note| note.nullifier)
                    .collect::<Vec<_>>(),
                original
            );
            assert_eq!(changes, original_changes);
        }
        let required = BTreeMap::from([(asset, 7)]);
        let first = batch.select(&required, &excluded).unwrap().0[0];
        assert_eq!(first.nullifier, [5; 32]);
        excluded.insert(first.nullifier, first);
        assert_eq!(
            batch.select(&required, &excluded).unwrap().0[0].nullifier,
            [6; 32]
        );
    }

    #[test]
    fn fixed_max_uses_shared_input_budget_and_exact_separate_fee_funding() {
        let native = cec_nam::note::NATIVE;
        let token = [1; 32];
        let selected = funding(&[100, 10, 7, 1], &[], 3);
        assert_eq!(selected.maximum(native, 3).unwrap(), 114);
        let (inputs, changes) = selected
            .select(BTreeMap::from([(native, 117)]), true, false)
            .unwrap();
        assert_eq!(inputs.len(), 3);
        assert!(changes.is_empty());

        let selected = funding(&[6, 4], &[100, 70, 30], 7);
        assert_eq!(selected.maximum(token, 7).unwrap(), 100);
        let (inputs, changes) = selected
            .select(BTreeMap::from([(native, 7), (token, 100)]), true, false)
            .unwrap();
        assert_eq!(inputs.len(), 3);
        assert_eq!(changes, vec![(native, 3)]);
        assert!(funding(&[6], &[100], 7).maximum(token, 7).is_err());
        assert!(funding(&[6], &[], 6).maximum(native, 6).is_err());

        // A smaller sufficient fee note outside the three largest avoids
        // unnecessarily consuming the token's three-input budget.
        let selected = funding(&[100, 90, 80, 7], &[100, 70, 30], 7);
        assert_eq!(selected.maximum(token, 7).unwrap(), 170);
        let selected = funding(&[u64::MAX, u64::MAX, u64::MAX], &[], 0);
        assert_eq!(selected.maximum(native, 0).unwrap(), u64::MAX);
        let (inputs, changes) = selected
            .select(
                BTreeMap::from([(native, u128::from(u64::MAX))]),
                true,
                false,
            )
            .unwrap();
        assert_eq!(inputs.len(), 1);
        assert!(changes.is_empty());
    }
}

impl WalletV2 {
    /// Authenticate every candidate once within this immutable owner cut.
    /// `required` supplies the same smallest-sufficient threshold as the sender;
    /// Max may later raise its principal threshold to the top-input sum.
    pub(crate) fn pndr_checked_funding(
        &mut self,
        view: &mut VerifiedIncremental,
        required: &std::collections::BTreeMap<Id, u128>,
        selected_funding: Option<&[Id]>,
        maximum_notes: Option<u64>,
    ) -> Result<CheckedFunding> {
        let mut result = CheckedFunding {
            largest: BTreeMap::new(),
            smallest: BTreeMap::new(),
            eligible_cec: 0,
        };
        self.pndr_scan_funding(
            view,
            required,
            selected_funding,
            maximum_notes,
            |asset, amount, nullifier| {
                // Only the bounded planner consumes this advisory pool total.
                if maximum_notes.is_some() && asset == cec_nam::note::NATIVE {
                    result.eligible_cec = result
                        .eligible_cec
                        .checked_add(u128::from(amount))
                        .ok_or(WalletError::Arithmetic)?;
                }
                let candidate = (amount, nullifier);
                if selected_funding.is_none()
                    && u128::from(amount) >= required[&asset]
                    && result
                        .smallest
                        .get(&asset)
                        .is_none_or(|old| candidate < *old)
                {
                    result.smallest.insert(asset, candidate);
                }
                let rows = result.largest.entry(asset).or_default();
                rows.push(candidate);
                rows.sort_by(|a, b| b.0.cmp(&a.0).then(a.1.cmp(&b.1)));
                rows.truncate(cec_nam::note::INPUTS);
                Ok(())
            },
        )?;
        Ok(result)
    }

    pub(crate) fn pndr_checked_batch_funding(
        &mut self,
        view: &mut VerifiedIncremental,
        required: &BTreeMap<Id, u128>,
    ) -> Result<CheckedBatchFunding> {
        let mut result = CheckedBatchFunding::default();
        self.pndr_scan_funding(
            view,
            required,
            None,
            Some(crate::ordinary_balances::MAX_ORDINARY_BALANCE_NOTES),
            |asset, amount, nullifier| result.observe(asset, amount, nullifier),
        )?;
        Ok(result)
    }

    fn pndr_scan_funding(
        &mut self,
        view: &mut VerifiedIncremental,
        required: &BTreeMap<Id, u128>,
        selected_funding: Option<&[Id]>,
        maximum_notes: Option<u64>,
        mut observe: impl FnMut(Id, u64, Id) -> Result<()>,
    ) -> Result<()> {
        let mut checked = self.pndr_ordinary_validation(view)?;
        let mut count = 0u64;
        let mut after = None;
        loop {
            let notes = self.store.nam_notes(after, 128)?;
            if notes.is_empty() {
                break;
            }
            for note in &notes {
                if after.is_some_and(|cursor| cursor >= note.nullifier) {
                    return Err(WalletError::Note);
                }
                after = Some(note.nullifier);
                count = count.checked_add(1).ok_or(WalletError::Arithmetic)?;
                if maximum_notes.is_some_and(|maximum| count > maximum) {
                    return Err(WalletError::Limit);
                }
                let opening = note.opening()?;
                if !required.contains_key(&opening.asset)
                    || selected_funding.is_some_and(|selected| !selected.contains(&note.nullifier))
                    || self.store.lock_data(&note.nullifier)?.is_some()
                    || view.spend(&note.nullifier).map_err(history)?.is_some()
                {
                    continue;
                }
                let association = self
                    .store
                    .pndr_association(&note.nullifier)?
                    .ok_or(WalletError::Note)?;
                drop(self.pndr_eligible_note_at_cut(view, note, &association, &mut checked)?);
                observe(opening.asset, opening.amount, note.nullifier)?;
            }
        }
        self.pndr_context(view)?;
        Ok(())
    }
    /// Derive the immutable disposition only after fresh policies, accepted
    /// root, witness, input/unspent and original reservation checks. No proof is
    /// constructed here and the original dispatch history remains untouched.
    pub(crate) fn pndr_prepare_contact_recovery(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        request: &crate::wallet_store::pndr_workflow_store::ContactTransferRecoveryRequest,
        now: u64,
    ) -> Result<crate::wallet_store::pndr_workflow_store::ContactTransferRecoveryGrant> {
        use crate::pndr_owner_backend::{
            ContactRecoveryStage as Stage, contact_recovery_stage as stage,
        };
        if !request.matches(operation)? {
            return Err(WalletError::RecoveryGuarded);
        }
        if !matches!(
            self.pndr_retained_contact_proof(operation, &request.owner_amendment)?,
            ContactRetainedProof::Absent
        ) {
            return Err(WalletError::RecoveryGuarded);
        }
        let saved = self
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        stage(Stage::SavedPolicy, || {
            self.store.pndr_check_admission_workflow(&saved)?;
            self.pndr_validate_saved_creation(&saved, now)
        })?;
        stage(Stage::PreparationRefresh, || self.refresh_view(view))?;
        stage(Stage::Context, || self.pndr_context(view))?;
        let intent = self.store.intent_data(&operation.native_command)?;
        stage(Stage::Inputs, || {
            self.pndr_rebuild_nam_inputs(view, &intent)
        })?;
        let authority = stage(Stage::RecoveredAuthority, || {
            self.store.pndr_contact_recovered_authority()
        })?;
        let binding = stage(Stage::PreparationBinding, || {
            self.store.pndr_contact_recovery_binding(
                operation.command,
                operation.native_command,
                &request.owner_amendment,
            )
        })?;
        let grant = stage(Stage::GrantBinding, || request.bind(binding, authority))?;
        stage(Stage::GrantLive, || grant.check_live())?;
        Ok(grant)
    }
    pub(crate) fn pndr_select_contact_result_ticket(
        &mut self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        owner_amendment: &[u8],
        intent: &PndrProofIntent,
        job: crate::runtime_actor::JobTicket,
    ) -> Result<ContactProofResultTicket> {
        let target =
            crate::wallet_store::pndr_workflow_store::contact_recovery_target(owner_amendment)?;
        let permit = intent
            .swap_recovery
            .as_ref()
            .filter(|p| p.is_contact_transfer())
            .ok_or(WalletError::RecoveryGuarded)?;
        self.store
            .pndr_check_owner_recovery_permit(permit, operation)?;
        if job.scope != crate::runtime_actor::TicketScope::Durable
            || job.id != operation.native_command
            || job.generation == 0
            || target.command != operation.command
            || target.native != job.id
            || intent.request.id != job.id
            || intent.swap.is_some()
            || intent.supply.is_some()
            || intent.contribution.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let outputs = intent
            .outputs
            .iter()
            .enumerate()
            .map(|(i, output)| {
                let PlannedOpening::Ordinary(opening) = &output.opening else {
                    return Err(WalletError::RecoveryGuarded);
                };
                contact_result_output(
                    &cec_nam::private::Payload {
                        context: intent.context.identity(),
                        transaction: [0; 32],
                        output_index: i as u16,
                        opening: opening.clone(),
                        association: output.association.clone(),
                        request: output.request_association.clone(),
                    },
                    output.role,
                    output.leg,
                )
            })
            .collect::<Result<Vec<_>>>()?;
        let selected = ContactResultSelection {
            version: 1,
            command: operation.command,
            native: job.id,
            local: target.local,
            preparation: self.store.pndr_contact_recovery_preparation(
                operation.command,
                job.id,
                owner_amendment,
            )?,
            generation: job.generation,
            context: contact_result_context(&intent.context),
            genesis: intent.genesis,
            inputs: intent.request.inputs.clone(),
            snapshot: intent.request.snapshot.clone(),
            anchor: intent.request.anchor,
            fee: intent.fee,
            outputs,
            owner_amendment_sha256: Sha256::digest(owner_amendment).into(),
        };
        selected.check()?;
        let key = contact_result_key(job.id, [0; 32], 0);
        // A selected ticket is one-use. Even an identical second invocation
        // cannot authorize another handoff after an uncertain first attempt.
        if self.store.runtime_retained_job_record(key)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        retained_write_exact(
            &mut self.store,
            key,
            &serde_json::to_vec(&selected).map_err(|_| WalletError::Artifact)?,
        )?;
        Ok(ContactProofResultTicket { selected })
    }
    pub(crate) fn pndr_retain_contact_proof_result(
        &mut self,
        ticket: &ContactProofResultTicket,
        result: &PndrProofResult,
    ) -> Result<()> {
        retain_contact_result(&mut self.store, ticket, result)
    }
    pub(crate) fn pndr_retained_contact_proof(
        &mut self,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        owner_amendment: &[u8],
    ) -> Result<ContactRetainedProof> {
        read_contact_result(&mut self.store, operation, owner_amendment)
    }

    /// A durable owner-runtime dispatch record is conservative: even a crash
    /// between this record and worker delivery forbids reconstruction/reproof.
    /// This history is selected and retained in the encrypted financial archive.
    pub(crate) fn pndr_owner_proof_dispatched(&mut self, command: Id) -> Result<bool> {
        self.store.pndr_workflow_proof_dispatched(&command)
    }
    pub(crate) fn pndr_mark_owner_proof_dispatch(
        &mut self,
        owner_command: [u8; 16],
        command: Id,
    ) -> Result<()> {
        let operation = self
            .store
            .pndr_workflow_operation(&owner_command)?
            .ok_or(WalletError::UnknownOperation)?;
        if operation.native_command != command
            || self.pndr_owner_proof_dispatched(command)?
            || self.store.pndr_send_request(&command)?.is_none()
            || self.store.pndr_outbox(&command)?.is_some()
            || !matches!(
                self.store.intent_state(&command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        if request.swap.as_ref().is_some_and(|s| s.branch == 2) {
            self.store.mark_swap_exposed(command)?;
        }
        self.store
            .pndr_workflow_mark_proof_dispatch(owner_command, command)
    }
    /// Only an existing exact S25 confirmation may recover an undispatched
    /// unsigned reservation. Native-only commands are never adopted here.
    pub(crate) fn pndr_resume_owner_contact_send(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        request: &crate::NamPaymentRequest,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
    ) -> Result<PndrProofIntent> {
        self.pndr_resume_owner_contact_send_inner(
            view,
            operation,
            request,
            recipients,
            sender,
            trusted_now,
            memo,
            None,
        )
    }
    pub(crate) fn pndr_resume_owner_authorized_contact_send(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        request: &crate::NamPaymentRequest,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
        permit: crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit,
    ) -> Result<PndrProofIntent> {
        if !permit.is_contact_transfer() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.store
            .pndr_check_owner_recovery_permit(&permit, operation)?;
        self.pndr_resume_owner_contact_send_inner(
            view,
            operation,
            request,
            recipients,
            sender,
            trusted_now,
            memo,
            Some(permit),
        )
    }
    fn pndr_resume_owner_contact_send_inner(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        request: &crate::NamPaymentRequest,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
        recovery: Option<crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit>,
    ) -> Result<PndrProofIntent> {
        let command = operation.native_command;
        if self
            .store
            .pndr_workflow_operation(&operation.command)?
            .as_ref()
            != Some(operation)
            || (self.pndr_owner_proof_dispatched(command)? && recovery.is_none())
            || self.store.pndr_send_request(&command)?.is_none()
            || self.store.pndr_outbox(&command)?.is_some()
            || !matches!(
                self.store.intent_state(&command)?,
                Some(IntentState::Prepared)
            )
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // This existing retained branch compares every signed policy, key,
        // context, amount, fee and memo byte; it cannot reserve a second intent.
        if !matches!(
            self.pndr_begin_contact_send(
                view,
                command,
                request,
                recipients,
                sender,
                trusted_now,
                memo,
            )?,
            PndrBegin::Retained
        ) {
            return Err(WalletError::Artifact);
        }
        let saved = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        self.pndr_validate_saved_creation(&saved, trusted_now)?;
        self.refresh_view(view)?;
        self.pndr_context(view)?;
        let intent = self.store.intent_data(&command)?;
        let inputs = self.pndr_rebuild_nam_inputs(view, &intent)?;
        let mut intent =
            self.pndr_nam_proof_intent(view, intent, inputs, &saved, recipients, sender)?;
        intent.swap_recovery = recovery;
        Ok(intent)
    }

    /// The local IPC identifier is independently generated and durably joined
    /// to the full native command in the pre-signing reservation. Reopen reads
    /// this same mapping; no native hash prefix can select a different command.

    pub(crate) fn pndr_creation_data(
        command: Id,
        local_command: [u8; 16],
        request: &crate::NamPaymentRequest,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
    ) -> SendRequestData {
        SendRequestData {
            admission: request.admission,
            swap: None,
            command,
            local_command,
            supply: None,
            contribution: None,
            reserve_only: false,
            legs: request
                .legs
                .iter()
                .zip(recipients)
                .map(|(leg, recipient)| SendLegData {
                    asset: leg.asset,
                    amount: leg.amount,
                    recipient: RecipientData {
                        policy: recipient.signed_bundle().to_vec(),
                        key: recipient.delivery_key().to_vec(),
                        recovery_key: recipient.recovery_key().to_vec(),
                        context: recipient.context().encode().to_vec(),
                        until: recipient.valid_until(),
                        directory: recipient.directory_root(),
                        arrangement: recipient.arrangement_root(),
                        receiving_policy: recipient.policy_commitment(),
                        recovery_locator: recipient.locator(),
                    },
                })
                .collect(),
            sender_policy: sender.signed_bundle().to_vec(),
            sender_key: sender.delivery_key().to_vec(),
            sender_recovery_key: sender.recovery_key().to_vec(),
            change_context: sender.context().encode().to_vec(),
            changes: Vec::new(),
            memo: memo.to_vec(),
            fee: request.fee,
            checked_at: trusted_now,
            sender_until: sender.valid_until(),
            sender_directory: sender.directory_root(),
            sender_arrangement: sender.arrangement_root(),
            sender_receiving_policy: sender.policy_commitment(),
            sender_recovery_locator: sender.locator(),
            completion_reserve: 32768,
        }
    }
    /// Private setup only. The caller retains the selected input securely before
    /// genesis; only this encrypted retained record supplies later signing keys.
    pub(crate) fn provision_nam_authority(
        &mut self,
        purpose: crate::NamAuthorityPurpose,
        seed: [u8; 32],
    ) -> Result<Id> {
        self.store.nam_provision_authority(purpose, seed)
    }
    /// Refuse unfunded or oversized effects before accepting an issuer sequence.
    /// This runs the genuine eligible-note selector without reserving or signing;
    /// reservation later repeats its freshness checks at the durable boundary.
    pub(crate) fn pndr_preflight_supply_funding(
        &mut self,
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::SupplyRequest,
    ) -> Result<()> {
        let burn = if let crate::pndr_api::SupplyRequest::Burn {
            asset_hex, amount, ..
        } = request
        {
            Some((
                hex::decode(asset_hex)
                    .map_err(|_| WalletError::Request)?
                    .try_into()
                    .map_err(|_| WalletError::Request)?,
                *amount,
            ))
        } else {
            None
        };
        if burn.is_some() || request.fee() > 0 {
            let mut command = [0; 32];
            OsRng
                .try_fill_bytes(&mut command)
                .map_err(|_| WalletError::Entropy)?;
            let funding = crate::NamPaymentRequest {
                admission: None,
                network: view.context().network,
                legs: vec![],
                fee: request.fee(),
            };
            let (_, _, changes) = self.pndr_select_nam_debit(view, command, &funding, burn)?;
            if request
                .payments()
                .len()
                .checked_add(changes.len())
                .is_none_or(|n| n > cec_nam::note::OUTPUTS)
            {
                return Err(WalletError::Consolidation);
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_check_contribution_target(
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::ContributionRequest,
    ) -> Result<Id> {
        request.selected_admission(view.network_descriptor())?;
        let target = cec_api::decode(&request.target_b64, cec_nam::operation::MAX_CANDIDATE)
            .map_err(|_| WalletError::Request)?;
        view.validate_fee_target(&target, &request.reserve()?)
            .map_err(history)
    }
    fn pndr_check_contribution_deadline(
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::ContributionRequest,
        retained_tx: Option<Id>,
    ) -> Result<()> {
        if view.network_descriptor().dpos_s02_candidate()
            && let crate::WalletAdmissionPolicy::ThroughHeight(deadline) = request.admission
            && view.height() >= deadline
        {
            // The next marker would be beyond the owner's inclusive cutoff.
            // Previously admitted originals keep their exact authority.
            let tx = retained_tx.ok_or(WalletError::RecoveryGuarded)?;
            let permission = view
                .staking()
                .map_err(history)?
                .ok_or(WalletError::Network)?
                .admission_permission(&tx)
                .map_err(|_| WalletError::History)?;
            if permission.is_none_or(|height| height == 0 || height > deadline) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_preflight_contribution_funding(
        &mut self,
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::ContributionRequest,
    ) -> Result<()> {
        Self::pndr_check_contribution_deadline(view, request, None)?;
        Self::pndr_check_contribution_target(view, request)?;
        self.pndr_contribution_inputs(view, request).map(|_| ())
    }
    pub(crate) fn pndr_contribution_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        request: &crate::pndr_api::ContributionRequest,
    ) -> Result<(Vec<crate::pndr_api::FeeFundingInput>, u128, u64)> {
        use cec_nam::note::NATIVE;
        let target = request.target()?;
        let mut checked = self.pndr_ordinary_validation(view)?;
        let mut rows = Vec::with_capacity(request.funding.len());
        let mut total = 0u128;
        for item in &request.funding {
            let nf: Id = hex::decode(item)
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            if target
                .body
                .nullifiers
                .iter()
                .any(|input| input.bytes() == nf)
                || self.store.lock_data(&nf)?.is_some()
                || view.spend(&nf).map_err(history)?.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let input = self.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
            let association = self.store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
            let opening = self
                .pndr_eligible_note_at_cut(view, &input, &association, &mut checked)?
                .opening;
            if opening.asset != NATIVE {
                return Err(WalletError::Request);
            }
            total = total
                .checked_add(u128::from(opening.amount))
                .ok_or(WalletError::Arithmetic)?;
            rows.push(crate::pndr_api::FeeFundingInput {
                nullifier_hex: item.clone(),
                asset_hex: hex::encode(opening.asset),
                amount: opening.amount,
            });
        }
        let change = total
            .checked_sub(u128::from(request.fee))
            .ok_or(WalletError::Insufficient)?;
        let change = u64::try_from(change).map_err(|_| WalletError::Arithmetic)?;
        Ok((rows, total, change))
    }
    pub(crate) fn pndr_begin_contribution(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
    ) -> Result<PndrBegin> {
        self.pndr_begin_supply_inner(view, operation, &[], sender, trusted_now, None)
    }

    /// Preparation, proof adoption and release each own independent selected
    /// state checks. At those boundaries join the exact S02 request to its
    /// durable protected approval before using any contribution outbox.
    fn pndr_check_contribution_budget(
        &mut self,
        view: &VerifiedIncremental,
        request: &SendRequestData,
    ) -> Result<()> {
        if let Some(approval) = &request.contribution
            && view.network_descriptor().dpos_s02_candidate()
        {
            self.store.check_contribution_writer(view)?;
            let operation = self
                .store
                .pndr_workflow_native_operation(request.command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if operation.contribution() != Some(approval) {
                return Err(WalletError::History);
            }
            self.store.pndr_require_budgeted_original(&operation)?;
        }
        Ok(())
    }

    /// Resolve only from this wallet's authenticated selected native history.
    /// Missing replies, mempool absence and local refusal never enter this path.
    pub(crate) fn pndr_reconcile_contribution(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
    ) -> Result<bool> {
        self.pndr_context(view)?;
        let operation = self
            .store
            .pndr_workflow_native_operation(command)?
            .ok_or(WalletError::UnknownOperation)?;
        let Some(approval) = operation.contribution() else {
            return Ok(false);
        };
        if view.network_descriptor().dpos_s02_candidate() {
            self.store.pndr_require_budgeted_original(&operation)?;
        }
        let row = self.store.pndr_outbox(&command)?;
        if let Some(row) = &row {
            if view.applied(&row.tx).map_err(history)?.is_some() {
                return Ok(false);
            }
        }
        let target_bytes = cec_api::decode(
            &approval.request.target_b64,
            cec_nam::operation::MAX_CANDIDATE,
        )
        .map_err(|_| WalletError::Artifact)?;
        let target = approval
            .request
            .target()?
            .identity()
            .map_err(|_| WalletError::Artifact)?;
        let (included_height, invalidating_winner) =
            match view.fee_target_state(&target_bytes).map_err(history)? {
                cec_ledger::fee_market::TargetState::Pending => return Ok(false),
                cec_ledger::fee_market::TargetState::Included { height } => (Some(height), None),
                cec_ledger::fee_market::TargetState::Invalidated { winner } => (None, Some(winner)),
            };
        let data = crate::wallet_store::ConditionalRetirementData {
            target,
            included_height,
            invalidating_winner,
            observed_height: view.height(),
            observed_state: view.state_hash(),
        };
        if view.network_descriptor().dpos_s02_candidate() {
            self.store.check_contribution_writer(view)?;
        }
        if self.store.conditional_retirement(command)?.is_none()
            && self.store.intent_state(&command)?.is_some()
        {
            for nf in &self.store.intent_data(&command)?.inputs {
                // Neither partial proof history nor a candidate identifies a
                // still-unspent input. Check the authenticated cut before release.
                if view.spend(nf).map_err(history)?.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        let changed = if row.is_some() {
            self.store.retire_conditional(command, &data)?
        } else {
            self.store.retire_prepared_conditional(command, &data)?
        };
        self.refresh_view(view)?;
        Ok(changed)
    }
    pub(crate) fn pndr_begin_supply(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
    ) -> Result<PndrBegin> {
        self.pndr_begin_supply_inner(view, operation, recipients, sender, trusted_now, None)
    }
    /// One first candidate from the retained obligations. Original ephemeral
    /// output randomness was never retained; no existing candidate is replaced.
    pub(crate) fn pndr_resume_owner_authorized_supply(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        permit: crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit,
    ) -> Result<PndrBegin> {
        self.store
            .pndr_check_owner_recovery_permit(&permit, operation)?;
        self.pndr_begin_supply_inner(
            view,
            operation,
            recipients,
            sender,
            trusted_now,
            Some(&permit),
        )
    }
    fn pndr_begin_supply_inner(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        recovery: Option<&crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit>,
    ) -> Result<PndrBegin> {
        self.pndr_context(view)?;
        let supply = operation.supply().cloned();
        if supply.as_ref().is_some_and(|s| !s.valid()) {
            return Err(WalletError::Artifact);
        }
        let contribution = operation.contribution().cloned();
        let command = operation.native_command;
        if contribution.is_some() && view.network_descriptor().dpos_s02_candidate() {
            self.store.check_contribution_writer(view)?;
            if self.store.pndr_workflow_native_operation(command)?.as_ref() != Some(operation)
                || self.store.conditional_retirement(command)?.is_some()
            {
                return Err(WalletError::RecoveryGuarded);
            }
            self.store.pndr_require_budgeted_original(operation)?;
        }
        let kind = match (&supply, &contribution) {
            (Some(s), None) => s.request.kind(s.nonce)?,
            (None, Some(c)) => {
                Self::pndr_check_contribution_target(view, &c.request)?;
                c.request.kind()?
            }
            _ => return Err(WalletError::Request),
        };
        let delivery = operation.delivery();
        crate::check_wallet_admission(delivery.admission, view.network_descriptor(), &kind)?;
        if self.store.pndr_outbox(&command)?.is_some() {
            return Ok(PndrBegin::Retained);
        }
        if let Some(approval) = &contribution {
            Self::pndr_check_contribution_deadline(view, &approval.request, None)?;
        }
        let request = crate::NamPaymentRequest {
            admission: delivery.admission,
            network: view.context().network,
            legs: delivery
                .legs
                .iter()
                .zip(recipients)
                .map(|(leg, policy)| {
                    Ok(crate::NamPaymentLeg {
                        asset: hex::decode(&leg.payment.asset_hex)
                            .map_err(|_| WalletError::Request)?
                            .try_into()
                            .map_err(|_| WalletError::Request)?,
                        amount: leg.payment.amount,
                        receiver: cec_nam::note::FieldBytes::new(policy.destination())
                            .map_err(|_| WalletError::Request)?,
                    })
                })
                .collect::<Result<Vec<_>>>()?,
            fee: delivery.fee,
        };
        if request.legs.len() != recipients.len() || delivery.legs.len() != recipients.len() {
            return Err(WalletError::Request);
        }
        let mut data = Self::pndr_creation_data(
            command,
            operation.command,
            &request,
            recipients,
            sender,
            trusted_now,
            &[],
        );
        data.supply = supply;
        data.contribution = contribution;
        if let Some(old) = self.store.pndr_send_request(&command)? {
            data.checked_at = old.checked_at;
            data.changes = old.changes.clone();
            if old != data || (recovery.is_none() && self.pndr_owner_proof_dispatched(command)?) {
                return Err(WalletError::RecoveryGuarded);
            }
            self.pndr_validate_saved_creation(&old, trusted_now)?;
            self.refresh_view(view)?;
            let intent = self.store.intent_data(&command)?;
            let inputs = self.pndr_rebuild_nam_inputs(view, &intent)?;
            return self
                .pndr_nam_proof_intent(view, intent, inputs, &old, recipients, sender)
                .map(PndrBegin::Proof);
        }
        if recovery.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.pndr_validate_current_set(recipients, sender, trusted_now)?;
        self.refresh_view(view)?;
        let (mut draft, inputs, changes) = match kind {
            cec_nam::operation::Kind::FeeContribution { .. } => {
                let funding = crate::NamPaymentRequest {
                    admission: request.admission,
                    network: request.network,
                    legs: vec![],
                    fee: request.fee,
                };
                let selected = operation
                    .contribution()
                    .ok_or(WalletError::Request)?
                    .request
                    .funding
                    .iter()
                    .map(|v| {
                        hex::decode(v)
                            .map_err(|_| WalletError::Request)?
                            .try_into()
                            .map_err(|_| WalletError::Request)
                    })
                    .collect::<Result<Vec<Id>>>()?;
                self.pndr_select_nam_debit_selected(view, command, &funding, None, Some(&selected))?
            }
            cec_nam::operation::Kind::Burn { asset, amount, .. } => {
                let funding = crate::NamPaymentRequest {
                    admission: None,
                    network: request.network,
                    legs: vec![],
                    fee: request.fee,
                };
                self.pndr_select_nam_debit(view, command, &funding, Some((asset, amount)))?
            }
            cec_nam::operation::Kind::Register { .. }
            | cec_nam::operation::Kind::Rotate { .. }
            | cec_nam::operation::Kind::Mint { .. }
                if request.fee > 0 =>
            {
                let funding = crate::NamPaymentRequest {
                    admission: None,
                    network: request.network,
                    legs: vec![],
                    fee: request.fee,
                };
                self.pndr_select_nam_debit(view, command, &funding, None)?
            }
            cec_nam::operation::Kind::Register { .. }
            | cec_nam::operation::Kind::Rotate { .. }
            | cec_nam::operation::Kind::Mint { .. } => (
                IntentData {
                    id: command,
                    snapshot: CursorData {
                        height: view.height(),
                        state_hash: view.state_hash(),
                    },
                    anchor: view.root(),
                    inputs: vec![],
                    receiver: vec![],
                    sequence: 0,
                    witnesses: vec![],
                    selection_hash: view.selection_hash(),
                },
                vec![],
                vec![],
            ),
            _ => return Err(WalletError::Request),
        };
        data.changes = changes;
        if !data.needs_proof()? {
            draft.anchor = [0; 32];
        }
        draft.receiver = data.intent_commitment()?.to_vec();
        if self.nam_owner()?.bytes() != sender.destination() {
            return Err(WalletError::Request);
        }
        self.store.check_joint_selection(draft.selection_hash)?;
        let receipt_limit =
            crate::wallet_store::receipt_parser_max(view.network_descriptor().roster())?;
        let intent = self
            .store
            .pndr_reserve_send(draft, &data, receipt_limit as u64)?;
        self.pndr_nam_proof_intent(view, intent, inputs, &data, recipients, sender)
            .map(PndrBegin::Proof)
    }
    pub(crate) fn pndr_begin_contact_send(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        trusted_now: u64,
        memo: &[u8],
    ) -> Result<PndrBegin> {
        let context = self.pndr_context(view)?;
        crate::check_wallet_admission(
            request.admission,
            view.network_descriptor(),
            &cec_nam::operation::Kind::Transfer,
        )?;
        if request.legs.is_empty()
            || request.legs.len() > cec_nam::note::OUTPUTS
            || request.legs.len() != recipients.len()
            || memo.len() > 512
            || request.network != context.network_id
            || request.legs.iter().zip(recipients).any(|(leg, recipient)| {
                leg.amount == 0
                    || leg.receiver.bytes() != recipient.destination()
                    || recipient.context().role() != 1
            })
            || sender.context().role() != 2
        {
            return Err(WalletError::Request);
        }
        for policy in recipients.iter().chain(std::iter::once(sender)) {
            let c = policy.context();
            if c.network() != context.network_id
                || c.config() != context.config_hash
                || c.profile() != context.profile_id
                || c.genesis() != view.genesis_hash()
                || c.purpose() != nd1::Purpose::Delivery
            {
                return Err(WalletError::Network);
            }
        }
        let mut associations = std::collections::BTreeSet::new();
        if request
            .legs
            .iter()
            .zip(recipients)
            .any(|(leg, recipient)| !associations.insert((recipient.root(), leg.asset)))
        {
            return Err(WalletError::Request);
        }
        let retained = self.store.pndr_send_request(&command)?;
        let local_command = if let Some(old) = &retained {
            old.local_command
        } else {
            let mut local = [0u8; 16];
            OsRng
                .try_fill_bytes(&mut local)
                .map_err(|_| WalletError::Entropy)?;
            if local == [0; 16] {
                return Err(WalletError::Entropy);
            }
            local
        };
        let mut data = Self::pndr_creation_data(
            command,
            local_command,
            request,
            recipients,
            sender,
            trusted_now,
            memo,
        );
        data.reserve_only = self
            .store
            .pndr_workflow_native_operation(command)?
            .is_some_and(|o| o.reserve_only());
        if let Some(old) = retained {
            // Fresh authentication time is an observation, not a new command.
            // Keep the original durable observation while comparing all exact
            // semantic command, signed-policy and native-context bytes.
            data.checked_at = old.checked_at;
            data.changes = old.changes.clone();
            if old != data {
                return Err(WalletError::Request);
            }
            self.store.pndr_check_admission_workflow(&old)?;
            return Ok(PndrBegin::Retained);
        }
        // Exact retained retries above preserve their original signed policy and
        // frames. Fresh creation must re-read current protected floors and time.
        self.pndr_validate_current_set(recipients, sender, trusted_now)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=CONTACT_FLOORS class={error}");
            })?;
        self.refresh_view(view).inspect_err(|error| {
            eprintln!("PNDR_PREPARE stage=FLOOR_VIEW class={error}");
        })?;
        let (mut draft, inputs, changes) = self
            .pndr_select_nam(view, command, request)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=SELECT_ALL_ASSETS class={error}");
            })?;
        data.changes = changes;
        draft.receiver = data.intent_commitment()?.to_vec();
        if self.nam_owner()?.bytes() != sender.destination() {
            return Err(WalletError::Request);
        }
        self.store
            .check_joint_selection(draft.selection_hash)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=PRE_RESERVE_HEAD class={error}");
            })?;
        let receipt_limit =
            crate::wallet_store::receipt_parser_max(view.network_descriptor().roster())
                .inspect_err(|error| {
                    eprintln!("PNDR_PREPARE stage=RECEIPT_BOUND class={error}");
                })?;
        let intent = self
            .store
            .pndr_reserve_send(draft, &data, receipt_limit as u64)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=RESERVE_ALL_INPUTS class={error}");
            })?;
        self.pndr_nam_proof_intent(view, intent, inputs, &data, recipients, sender)
            .inspect_err(|error| {
                eprintln!("PNDR_PREPARE stage=BUILD_PROOF_INTENT class={error}");
            })
            .map(PndrBegin::Proof)
    }

    #[cfg(test)]
    pub(crate) fn pndr_test_select_nam(
        &mut self,
        view: &mut VerifiedIncremental,
        request: &crate::NamPaymentRequest,
    ) -> Result<(Vec<Id>, Vec<(Id, u64)>)> {
        let mut command = [0; 32];
        OsRng
            .try_fill_bytes(&mut command)
            .map_err(|_| WalletError::Entropy)?;
        let (intent, _witnesses, changes) = self.pndr_select_nam(view, command, request)?;
        Ok((intent.inputs, changes))
    }
    fn pndr_select_nam(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        Vec<(Id, u64)>,
    )> {
        self.pndr_select_nam_debit(view, command, request, None)
    }
    pub(crate) fn pndr_select_nam_debit(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
        burn: Option<(Id, u128)>,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        Vec<(Id, u64)>,
    )> {
        self.pndr_select_nam_debit_selected(view, command, request, burn, None)
    }
    fn pndr_select_nam_debit_selected(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
        burn: Option<(Id, u128)>,
        selected_funding: Option<&[Id]>,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        Vec<(Id, u64)>,
    )> {
        self.pndr_select_nam_debit_requirements(
            view,
            command,
            request,
            burn,
            selected_funding,
            None,
        )
    }
    /// Select liquid CEC for an authenticated staking principal and its exact
    /// offered fee. This selector grants no debit, burn or staking authority.
    pub(crate) fn pndr_select_nam_stake(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
        principal_atoms: u64,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        Vec<(Id, u64)>,
    )> {
        if principal_atoms == 0 || !request.legs.is_empty() {
            return Err(WalletError::Request);
        }
        self.pndr_select_nam_debit_requirements(
            view,
            command,
            request,
            None,
            None,
            Some(principal_atoms),
        )
    }
    fn pndr_select_nam_debit_requirements(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        request: &crate::NamPaymentRequest,
        burn: Option<(Id, u128)>,
        selected_funding: Option<&[Id]>,
        stake_principal: Option<u64>,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        Vec<(Id, u64)>,
    )> {
        use cec_nam::note::{INPUTS, NATIVE};
        self.pndr_context(view)?;
        if (request.legs.is_empty()
            && burn.is_none()
            && stake_principal.is_none()
            && request.fee == 0)
            || request.legs.len() > cec_nam::note::OUTPUTS
            || request
                .legs
                .iter()
                .any(|l| l.amount == 0 || l.receiver.is_zero())
            || request.network != view.context().network
            || self.store.intent_state(&command)?.is_some()
        {
            return Err(WalletError::Request);
        }
        let mut required = std::collections::BTreeMap::<Id, u128>::new();
        for leg in &request.legs {
            if leg.asset != NATIVE
                && !view
                    .nam_registry()
                    .map_err(history)?
                    .tokens()
                    .contains_key(&leg.asset)
            {
                return Err(WalletError::Request);
            }
            let value = required.entry(leg.asset).or_default();
            *value = value
                .checked_add(u128::from(leg.amount))
                .ok_or(WalletError::Arithmetic)?;
        }
        if let Some((asset, amount)) = burn {
            if asset == NATIVE
                || amount == 0
                || !view
                    .nam_registry()
                    .map_err(history)?
                    .tokens()
                    .contains_key(&asset)
            {
                return Err(WalletError::Request);
            }
            required.insert(asset, amount);
        }
        if let Some(principal) = stake_principal {
            if principal == 0 || burn.is_some() || !request.legs.is_empty() {
                return Err(WalletError::Request);
            }
            required.insert(NATIVE, u128::from(principal));
        }
        if request.fee > 0 {
            let value = required.entry(NATIVE).or_default();
            *value = value
                .checked_add(u128::from(request.fee))
                .ok_or(WalletError::Arithmetic)?;
        }
        let funding = self.pndr_checked_funding(view, &required, selected_funding, None)?;
        let (mut selected, changes) = funding.select(
            required,
            !request.legs.is_empty() || stake_principal.is_some(),
            selected_funding.is_some(),
        )?;
        if selected.len() > INPUTS || request.legs.len() + changes.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Consolidation);
        }
        selected.sort();
        if selected_funding.is_some_and(|expected| expected != selected.as_slice()) {
            return Err(WalletError::Request);
        }
        let mut inputs = Vec::new();
        let mut witnesses = Vec::new();
        for nf in &selected {
            let (data, witness) = self.pndr_nam_eligible_data(view, *nf)?;
            let membership = view.nam_witness(data.position).map_err(history)?;
            witnesses.push(WitnessData {
                position: membership.position,
                siblings: membership.siblings.iter().map(|s| s.bytes()).collect(),
            });
            inputs.push(witness);
        }
        Ok((
            IntentData {
                id: command,
                snapshot: CursorData {
                    height: view.height(),
                    state_hash: view.state_hash(),
                },
                anchor: view.root(),
                inputs: selected,
                // Reservation metadata commits every leg; no scalar monetary path.
                receiver: crate::nam_payment_intent_commitment(
                    request
                        .legs
                        .iter()
                        .map(|l| (l.asset, l.amount, l.receiver.bytes())),
                    request.fee,
                )
                .to_vec(),
                sequence: 0,
                witnesses,
                selection_hash: view.selection_hash(),
            },
            inputs,
            changes,
        ))
    }
    pub(crate) fn pndr_rebuild_nam_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &IntentData,
    ) -> Result<Vec<cec_nam::proof::SpendWitness>> {
        let request = self
            .store
            .pndr_send_request(&intent.id)?
            .ok_or(WalletError::Artifact)?;
        if request.needs_proof()? && !view.accepted_root(&intent.anchor).map_err(history)? {
            return Err(WalletError::History);
        }
        let secret = self.nam_secret()?;
        let mut inputs = Vec::new();
        for (nf, path) in intent.inputs.iter().zip(&intent.witnesses) {
            if view.spend(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != intent.id)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            let data = self.store.nam_note(nf)?.ok_or(WalletError::Note)?;
            let siblings = path
                .siblings
                .iter()
                .map(|s| cec_nam::note::FieldBytes::new(*s).map_err(|_| WalletError::Note))
                .collect::<Result<Vec<_>>>()?
                .try_into()
                .map_err(|_| WalletError::Note)?;
            let membership = cec_nam::proof::Membership {
                position: path.position,
                siblings,
            };
            if data.position != u64::from(path.position)
                || view.commitment(data.position).map_err(history)? != data.commitment
                || membership
                    .root(
                        cec_nam::note::FieldBytes::new(data.commitment)
                            .map_err(|_| WalletError::Note)?,
                    )
                    .bytes()
                    != intent.anchor
            {
                return Err(WalletError::Note);
            }
            inputs.push(
                cec_nam::proof::SpendWitness::new(data.opening()?, secret.field(), membership)
                    .map_err(|_| WalletError::Note)?,
            );
        }
        Ok(inputs)
    }
    fn pndr_nam_proof_intent(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: IntentData,
        inputs: Vec<cec_nam::proof::SpendWitness>,
        saved: &SendRequestData,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
    ) -> Result<PndrProofIntent> {
        let mut outputs = Vec::new();
        let sender_owner = self.nam_owner()?;
        crate::check_wallet_admission(saved.admission, view.network_descriptor(), &saved.kind()?)?;
        self.store.pndr_check_admission_workflow(saved)?;
        if saved.legs.len() != recipients.len() || !saved.matches_intent(&intent)? {
            return Err(WalletError::Artifact);
        }
        let binding = self.store.pndr_request_binding(saved.command)?;
        if binding.is_some()
            && (saved.legs.len() != 1
                || saved.supply.is_some()
                || saved.contribution.is_some()
                || saved.swap.is_some())
        {
            return Err(WalletError::Artifact);
        }
        for output in saved
            .legs
            .iter()
            .zip(recipients)
            .enumerate()
            .map(|(index, (leg, recipient))| {
                Ok::<_, WalletError>((
                    leg.asset,
                    leg.amount,
                    cec_nam::note::FieldBytes::new(recipient.destination())
                        .map_err(|_| WalletError::Request)?,
                    recipient,
                    1u8,
                    Some(index),
                ))
            })
            .chain(
                saved
                    .changes
                    .iter()
                    .map(|(asset, amount)| Ok((*asset, *amount, sender_owner, sender, 2, None))),
            )
        {
            let (asset, amount, owner, policy, role, leg) = output?;
            let request_association = if role == 1 {
                binding
                    .as_ref()
                    .map(|(association, terms)| {
                        if outputs.len() != 0
                            || terms.asset != asset
                            || terms.amount != amount
                            || terms.destination != owner.bytes()
                        {
                            return Err(WalletError::Artifact);
                        }
                        Ok(association.clone())
                    })
                    .transpose()?
            } else {
                None
            };
            let opening = match &request_association {
                Some(association) => association.opening(
                    &view.network_descriptor().nam_context().identity(),
                    outputs.len() as u16,
                    asset,
                    amount,
                    owner,
                ),
                None => cec_nam::note::Opening::new(asset, amount, owner),
            }
            .map_err(|_| WalletError::Note)?;
            outputs.push(PlannedOutput {
                request_association,
                opening: PlannedOpening::Ordinary(opening),
                role,
                leg,
                association: cec_nam::private::Association {
                    recipient: owner.bytes(),
                    delivery_key: nd1::key_id(policy.delivery_key())
                        .map_err(|_| WalletError::Request)?,
                    recovery_key: nd1::key_id(policy.recovery_key())
                        .map_err(|_| WalletError::Request)?,
                    generation: policy.context().generation(),
                    purpose: cec_nam::private::KeyPurpose::Delivery,
                },
            });
        }
        Ok(PndrProofIntent {
            request: intent,
            inputs,
            outputs,
            context: view.network_descriptor().nam_context().clone(),
            artifacts: view.network_descriptor().nam_artifacts(),
            fee: saved.fee,
            admission: saved.admission,
            genesis: view.genesis_hash(),
            signing_deadline: None,
            supply: saved.supply.clone(),
            contribution: saved.contribution.clone(),
            authority_seed: None,
            swap: None,
            swap_recovery: None,
        })
    }

    /// Only a monitor-issued original Claim receives this additional gate.
    /// Queries and unrelated explicit owner commands keep their existing rules.
    pub(crate) fn pndr_swap_monitor_deadline(
        &mut self,
        view: &VerifiedIncremental,
        command: Id,
        trusted_now: &dyn Fn() -> Result<u64>,
    ) -> Result<Option<u64>> {
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let Some(plan) = request.swap.as_ref().filter(|plan| plan.branch == 2) else {
            return Ok(None);
        };
        let Some(row) = self.store.swap_monitor(&plan.trade)? else {
            return Ok(None);
        };
        if !row.issued {
            return Ok(None);
        }
        let operation = self
            .store
            .pndr_workflow_operation(&row.policy.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if row.native_command != command
            || operation.native_command != command
            || operation.swap().is_none_or(|original| {
                original.trade != plan.trade
                    || original.branch != 2
                    || original.fee != row.policy.fee
            })
            || plan.fee != row.policy.fee
            || row.policy.native != crate::swap_owner::native_context(view)?
            || !row.permits_action(trusted_now()?, view.height())
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Some(row.action_bounds().deadline_unix))
    }

    /// Public knowledge and actual native dispatch are distinct facts. Only
    /// the exact durable association from an authenticated external adapter
    /// removes the first-disclosure deadline; all other guards stay independent.
    pub(crate) fn pndr_claim_reveal_deadline(
        &mut self,
        view: &VerifiedIncremental,
        command: Id,
        trusted_now: u64,
    ) -> Result<Option<u64>> {
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let Some(plan) = request.swap.as_ref().filter(|plan| plan.branch == 2) else {
            return Ok(None);
        };
        let trade = self.store.swap_trade(&plan.trade)?;
        let (approval, _) = trade.restore(
            &crate::swap_owner::native_context(view)?,
            self.nam_owner()?.bytes(),
        )?;
        // Reading an existing crossed/malformed association is always a hard
        // refusal; it cannot degrade to the still-private fallback.
        if self.store.swap_public_preimage(&command)?.is_some() {
            return Ok(None);
        }
        if self.store.swap_exposed(&command)? {
            return Ok(None);
        }
        approval
            .check_new_reveal(approval.intent(), trusted_now)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        Ok(Some(
            approval
                .reveal_before()
                .map_err(|_| WalletError::RecoveryGuarded)?,
        ))
    }
    /// Before dispatching a proof worker, re-read the durable policy/floors and
    /// restrict its signing deadline to the remaining authenticated lifetime.
    /// The owner must prevent contact mutations until the result is reconciled.
    pub(crate) fn pndr_prepare_current_proof(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &mut PndrProofIntent,
        trusted_now: u64,
        deadline: std::time::Instant,
    ) -> Result<()> {
        // Validation may publish contact floors or await currentness. Keep
        // every absolute lifetime anchored before that work, never after it.
        let checked_at = std::time::Instant::now();
        self.pndr_check_proof_intent(view, intent, trusted_now)?;
        let request = self
            .store
            .pndr_send_request(&intent.request.id)?
            .ok_or(WalletError::Artifact)?;
        let remaining = request
            .recipient_until()?
            .min(request.sender_until)
            .checked_sub(trusted_now)
            .filter(|n| *n > 0)
            .ok_or(WalletError::RecoveryGuarded)?;
        let mut policy_deadline = checked_at
            .checked_add(Duration::from_secs(remaining))
            .ok_or(WalletError::Limit)?;
        if let Some(monitor_until) =
            self.pndr_swap_monitor_deadline(view, intent.request.id, &|| Ok(trusted_now))?
        {
            let remaining = monitor_until
                .checked_sub(trusted_now)
                .filter(|seconds| *seconds > 0)
                .ok_or(WalletError::RecoveryGuarded)?;
            policy_deadline = policy_deadline.min(
                checked_at
                    .checked_add(Duration::from_secs(remaining))
                    .ok_or(WalletError::Limit)?,
            );
        }
        if std::time::Instant::now() >= deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(reveal_before) =
            self.pndr_claim_reveal_deadline(view, intent.request.id, trusted_now)?
        {
            let remaining = reveal_before
                .checked_sub(trusted_now)
                .filter(|n| *n > 0)
                .ok_or(WalletError::RecoveryGuarded)?;
            policy_deadline = policy_deadline.min(
                checked_at
                    .checked_add(Duration::from_secs(remaining))
                    .ok_or(WalletError::Limit)?,
            );
        }
        if let Some(grant) = intent
            .swap_recovery
            .as_ref()
            .and_then(|p| p.contact_grant())
        {
            grant.check_live()?;
            let clock = cec_core::cj::parse_unique(&grant.clock, 65536)
                .map_err(|_| WalletError::RecoveryGuarded)?;
            let until = clock["action_deadline_unix"]
                .as_u64()
                .ok_or(WalletError::RecoveryGuarded)?;
            let left = until
                .checked_sub(trusted_now)
                .filter(|n| *n > 0)
                .ok_or(WalletError::RecoveryGuarded)?;
            policy_deadline = policy_deadline.min(
                checked_at
                    .checked_add(Duration::from_secs(left))
                    .ok_or(WalletError::Limit)?,
            );
            // Sample Instant first, so monotonic conversion cannot extend the
            // action cutoff through unix rounding or time spent checking it.
            let sampled_at = std::time::Instant::now();
            let mut mono: libc::timespec = unsafe { std::mem::zeroed() };
            if unsafe { libc::clock_gettime(libc::CLOCK_MONOTONIC, &mut mono) } != 0 {
                return Err(WalletError::RecoveryGuarded);
            }
            let now_ns = u64::try_from(mono.tv_sec)
                .ok()
                .and_then(|s| s.checked_mul(1_000_000_000))
                .and_then(|s| {
                    u64::try_from(mono.tv_nsec)
                        .ok()
                        .and_then(|ns| s.checked_add(ns))
                })
                .ok_or(WalletError::RecoveryGuarded)?;
            let left_ns = clock["action_deadline_monotonic_ns"]
                .as_u64()
                .and_then(|end| end.checked_sub(now_ns))
                .filter(|ns| *ns > 0)
                .ok_or(WalletError::RecoveryGuarded)?;
            policy_deadline = policy_deadline.min(
                sampled_at
                    .checked_add(Duration::from_nanos(left_ns))
                    .ok_or(WalletError::Limit)?,
            );
        }
        if let Some(supply) = &intent.supply {
            let signer: Id = hex::decode(&supply.signer_hex)
                .map_err(|_| WalletError::Request)?
                .try_into()
                .map_err(|_| WalletError::Request)?;
            let registry = view.nam_registry().map_err(history)?;
            let purpose = if matches!(
                supply.request,
                crate::pndr_api::SupplyRequest::Register { .. }
            ) {
                if registry.admission_key() != signer {
                    return Err(WalletError::RecoveryGuarded);
                }
                crate::NamAuthorityPurpose::Admission
            } else {
                let asset: Id = hex::decode(supply.request.asset_hex())
                    .map_err(|_| WalletError::Request)?
                    .try_into()
                    .map_err(|_| WalletError::Request)?;
                let record = registry.tokens().get(&asset).ok_or(WalletError::Request)?;
                if record.issuer != signer
                    || record.authority_nonce.checked_add(1) != Some(supply.nonce)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                crate::NamAuthorityPurpose::Issuer
            };
            intent.authority_seed = Some(self.store.nam_authority_seed(purpose, signer)?);
        }
        let signing_deadline = deadline.min(policy_deadline);
        if std::time::Instant::now() >= signing_deadline {
            return Err(WalletError::RecoveryGuarded);
        }
        intent.signing_deadline = Some(signing_deadline);
        Ok(())
    }
    #[cfg(test)]
    pub(crate) fn pndr_test_check_proof_intent(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &PndrProofIntent,
        trusted_now: u64,
    ) -> Result<()> {
        self.pndr_check_proof_intent(view, intent, trusted_now)
    }
    fn pndr_check_proof_intent(
        &mut self,
        view: &mut VerifiedIncremental,
        intent: &PndrProofIntent,
        trusted_now: u64,
    ) -> Result<()> {
        self.pndr_context(view)?;
        if self
            .store
            .conditional_retirement(intent.request.id)?
            .is_some()
        {
            return Err(WalletError::TerminalOperation);
        }
        let request = self
            .store
            .pndr_send_request(&intent.request.id)?
            .ok_or(WalletError::Artifact)?;
        crate::check_wallet_admission(
            request.admission,
            view.network_descriptor(),
            &request.kind()?,
        )?;
        self.store.pndr_check_admission_workflow(&request)?;
        self.pndr_check_contribution_budget(view, &request)?;
        if let Some(approval) = &request.contribution {
            Self::pndr_check_contribution_deadline(view, &approval.request, None)?;
        }
        if request.admission != intent.admission
            || *view.network_descriptor().nam_context() != intent.context
            || intent.genesis != view.genesis_hash()
            || !request.matches_intent(&intent.request)?
            || self.store.pndr_outbox(&intent.request.id)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        // Protective knowledge never supplies reproof authority. A dispatched
        // Claim without its result keeps the existing uncertainty/refusal path.
        if intent
            .swap_recovery
            .as_ref()
            .is_some_and(|permit| permit.is_contact_transfer())
        {
            let permit = intent
                .swap_recovery
                .as_ref()
                .ok_or(WalletError::RecoveryGuarded)?;
            let operation = self
                .store
                .pndr_workflow_operation(&permit.owner_command())?
                .ok_or(WalletError::RecoveryGuarded)?;
            if request.kind()? != cec_nam::operation::Kind::Transfer || request.swap.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            self.store
                .pndr_check_owner_recovery_permit(permit, &operation)?;
            self.pndr_rebuild_nam_inputs(view, &intent.request)?;
        } else if request.swap.as_ref().is_some_and(|plan| plan.branch == 2)
            && self.pndr_owner_proof_dispatched(intent.request.id)?
        {
            let permit = intent
                .swap_recovery
                .as_ref()
                .filter(|permit| permit.is_swap_claim())
                .ok_or(WalletError::RecoveryGuarded)?;
            let operation = self
                .store
                .pndr_workflow_operation(&request.local_command)?
                .ok_or(WalletError::RecoveryGuarded)?;
            self.store
                .pndr_check_owner_recovery_permit(permit, &operation)?;
        } else if intent.swap_recovery.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }

        let retained = self.store.intent_data(&intent.request.id)?;
        if retained.inputs != intent.request.inputs
            || retained.anchor != intent.request.anchor
            || retained.snapshot != intent.request.snapshot
            || retained.receiver != intent.request.receiver
            || retained.sequence != intent.request.sequence
            || retained.selection_hash != intent.request.selection_hash
            || retained.witnesses.len() != intent.request.witnesses.len()
            || retained
                .witnesses
                .iter()
                .zip(&intent.request.witnesses)
                .any(|(a, b)| a.position != b.position || a.siblings != b.siblings)
        {
            return Err(WalletError::Artifact);
        }
        self.pndr_validate_saved_creation(&request, trusted_now)?;
        self.refresh_view(view)?;
        if let Some(plan) = &request.swap {
            let trade = self.store.check_swap_reservation(&retained, plan)?;
            let (approval, _) = trade.restore(
                &crate::swap_owner::native_context(view)?,
                self.nam_owner()?.bytes(),
            )?;
            if plan.branch()? == cec_nam::swap::Branch::Funding {
                approval
                    .check_new_funding(approval.intent(), trusted_now)
                    .map_err(|_| WalletError::RecoveryGuarded)?;
            } else if view.spend(&trade.consumption).map_err(history)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.pndr_claim_reveal_deadline(view, intent.request.id, trusted_now)?;
        self.pndr_swap_monitor_deadline(view, intent.request.id, &|| Ok(trusted_now))?;
        if let Some(c) = &request.contribution {
            Self::pndr_check_contribution_target(view, &c.request)?;
        }
        Ok(())
    }
    pub(crate) fn pndr_commit_signed(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        result: PndrProofResult,
    ) -> Result<Id> {
        self.pndr_commit_signed_inner(view, crypto, result, None)
    }
    pub(crate) fn pndr_commit_signed_until(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        result: PndrProofResult,
        deadline: std::time::Instant,
    ) -> Result<Id> {
        self.pndr_commit_signed_inner(view, crypto, result, Some(deadline))
    }
    fn pndr_commit_signed_inner(
        &mut self,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        result: PndrProofResult,
        deadline: Option<std::time::Instant>,
    ) -> Result<Id> {
        self.pndr_context(view)?;
        if self
            .store
            .conditional_retirement(result.row.command)?
            .is_some()
        {
            return Err(WalletError::TerminalOperation);
        }
        let intent = self.store.intent_data(&result.row.command)?;
        if result.context != *view.network_descriptor().nam_context()
            || result.genesis != view.genesis_hash()
            || result.inputs != intent.inputs
            || result.snapshot != intent.snapshot
        {
            return Err(WalletError::Artifact);
        }
        let checked = verify_nam(view, &result.row.bytes)?;
        view.nam_registry()
            .map_err(history)?
            .check(&checked.candidate)
            .map_err(|_| WalletError::Request)?;
        let root = checked.body().root.bytes();
        let request = self
            .store
            .pndr_send_request(&result.row.command)?
            .ok_or(WalletError::Artifact)?;
        self.pndr_check_contribution_budget(view, &request)?;
        let selected = request.candidate_scope(&intent)?;
        if root != intent.anchor
            || (checked.body().needs_proof() && !view.accepted_root(&root).map_err(history)?)
            || checked.identity() != result.row.tx
            || checked.body().kind != request.kind()?
            || checked.body().admission != crate::wallet_admission(request.admission)
            || checked.body().fee != request.fee
            || checked
                .body()
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect::<Vec<_>>()
                != selected
            || view
                .applied(&checked.identity())
                .map_err(history)?
                .is_some()
        {
            return Err(WalletError::Artifact);
        }
        for nf in &selected {
            if view.spend(nf).map_err(history)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.store.check_joint_selection(view.selection_hash())?;
        if deadline.is_some_and(|deadline| std::time::Instant::now() >= deadline) {
            return Err(WalletError::RecoveryGuarded);
        }
        self.store.pndr_finish_send(
            &result.row,
            checked
                .body()
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect(),
        )?;
        Ok(result.row.tx)
    }
}

impl WalletV2 {
    /// Shared signed-byte boundary. A checked protection token alone is not
    /// sufficient: this joins it to the selected exact native candidate, actual
    /// frames and authenticated owner-archive recovery before writer commit.
    pub(crate) fn pndr_release_to(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
        sink: &mut dyn std::io::Write,
        trusted_now: &dyn Fn() -> Result<u64>,
    ) -> Result<()> {
        if view.network_descriptor().dpos_s02_candidate() {
            return Err(WalletError::Network);
        }
        let released = self.pndr_prepare_release(
            view,
            crypto,
            command,
            protection,
            archive,
            native,
            authority,
            trusted_now,
        )?;
        // Any sink error stays possibly exposed. The complete original gate
        // and this legacy sink contract are shared with the private path below.
        check_funding_release_time(released.funding_before, trusted_now)?;
        sink.write_all(&released.bytes)
            .map_err(|_| WalletError::Io)?;
        sink.flush().map_err(|_| WalletError::Io)?;
        Ok(())
    }

    /// Submit the exact retained private outbox at the real guarded HTTP write
    /// boundary. A matching admission acknowledgment is historical evidence.
    /// Authenticated native history owns inclusion and final accounting.
    pub(crate) fn pndr_submit_private(
        &mut self,
        view: &mut VerifiedIncremental,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        selection: &crate::private_network::CheckedSelection,
        max_response: usize,
        timeout: Duration,
        trusted_now: &dyn Fn() -> Result<u64>,
    ) -> Result<cec_api::Response> {
        self.pndr_submit_transport(
            view,
            genesis,
            command,
            protection,
            archive,
            native,
            SubmissionTransport::Private(selection),
            max_response,
            timeout,
            trusted_now,
            None,
        )
    }

    pub(crate) fn pndr_submit_transport(
        &mut self,
        view: &mut VerifiedIncremental,
        genesis: &cec_abci::genesis::ApplicationGenesis,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        selection: SubmissionTransport<'_>,
        max_response: usize,
        timeout: Duration,
        trusted_now: &dyn Fn() -> Result<u64>,
        fee_history: Option<&FeeReleaseHistory<'_>>,
    ) -> Result<cec_api::Response> {
        let descriptor = view.network_descriptor();
        if descriptor.native_swap_admission() || descriptor.dpos_s02_candidate() {
            // Historical native Swap permits keep their native-only release.
            // S02 appoints a separate, checked local protected fee transport.
            match &selection {
                #[cfg(feature = "pndr-local-network-candidate")]
                SubmissionTransport::Local(..) if descriptor.dpos_s02_candidate() => (),
                _ => return Err(WalletError::Network),
            }
        }
        // The actor's original parent crosses the thread boundary explicitly.
        // Its scope also bounds preparation and every nested provider guard;
        // no stage creates a new caller allowance.
        let deadline = selection.request_deadline();
        if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
            return Err(WalletError::RecoveryGuarded);
        }
        let transport_deadline = deadline.map(cec_abci::pndr_transport::request_deadline_scope);
        if max_response == 0
            || max_response > 64 * 1024 * 1024
            || timeout.is_zero()
            || timeout > Duration::from_secs(120)
        {
            return Err(WalletError::Request);
        }
        if !selection.matches_genesis(genesis)
            || view.context() != genesis.ledger().context()
            || view.genesis_hash() != genesis.ledger().genesis_hash()
        {
            return Err(WalletError::Network);
        }
        let installed_owner_current: Option<&dyn Fn() -> bool> = match &selection {
            #[cfg(feature = "pndr-local-network-candidate")]
            SubmissionTransport::Local(_, current)
                if descriptor.local_pndr_authorization().is_some_and(|permit| {
                    permit.manifest()["schema_version"]
                        == cec_core::pndr_dpos_s06_binding::GUI_S18_AUTHORIZATION_SCHEMA
                }) => Some(*current),
            _ => None,
        };
        let check_installed_owner = || {
            if installed_owner_current.is_none_or(|current| current()) {
                Ok(())
            } else {
                Err(cec_api::Code::RecoveryGuarded)
            }
        };
        check_installed_owner().map_err(|_| WalletError::RecoveryGuarded)?;
        // This idempotent check refuses an absent or changed retained pin. Its
        // prospective first-install rules forbid rerouting an existing intent.
        self.store
            .private_transport_pin(Some(selection.durable_pin()))
            .inspect_err(|error| {
                eprintln!("PNDR_SUBMIT stage=TRANSPORT_PIN class={error}");
            })?;
        let mut authority =
            crate::pndr_send_protection::NativeEscapeAuthority { authority: native };
        eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE begin");
        let released = self
            .pndr_prepare_release(
                view,
                &genesis.crypto(),
                command,
                protection,
                archive,
                native,
                &mut authority,
                trusted_now,
            )
            .inspect_err(|error| {
                eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE class={error}");
            })?;
        eprintln!("PNDR_SUBMIT stage=PREPARE_RELEASE done");
        let saved = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        if saved.reserve_only
            && let Some(evidence) = self.store.pndr_fee_release_evidence(&command)?
        {
            let response = retained_reserve_result(&released.bytes, &evidence, |payment, rc| {
                view.validate_fee_target(payment, rc).map_err(history)
            })?;
            // Keep the same fresh selection, protection and escape-authority
            // fence used at every actual HTTP write, even though this path
            // reuses evidence and makes no financial HTTP/collector request.
            self.pndr_recheck_release(view, &released, protection, &mut authority, trusted_now)?;
            eprintln!("PNDR_SUBMIT stage=RETAINED_RESERVE returned");
            return Ok(response);
        }
        let request = if let Some(c) = &saved.contribution {
            Self::pndr_check_contribution_target(view, &c.request)?;
            if c.request.certify_only {
                cec_api::Request::CertifyFeeContribution {
                    target_b64: c.request.target_b64.clone(),
                    reserve_b64: c.request.reserve_b64.clone(),
                    payment_b64: cec_api::encode(&released.bytes),
                    slot: c.request.slot,
                }
            } else {
                cec_api::Request::SubmitFeeContribution {
                    target_b64: c.request.target_b64.clone(),
                    reserve_b64: c.request.reserve_b64.clone(),
                    payment_b64: cec_api::encode(&released.bytes),
                    slot: c.request.slot,
                }
            }
        } else if saved.reserve_only {
            cec_api::Request::ReservePayment {
                payment_b64: cec_api::encode(&released.bytes),
            }
        } else {
            cec_api::Request::SubmitPayment {
                payment_b64: cec_api::encode(&released.bytes),
            }
        };
        let mut guard_failure = None;
        eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP begin");
        let response = {
            let mut guard = || -> cec_api::Result<()> {
                check_installed_owner()?;
                self.pndr_recheck_release(view, &released, protection, &mut authority, trusted_now)
                    .map_err(|error| {
                        guard_failure = Some(error);
                        cec_api::Code::RecoveryGuarded
                    })?;
                check_installed_owner()
            };
            // Checked transport never changes policy or endpoint on failure.
            // Both HTTP implementations invoke this gate again on every actual
            // write, including later writes after backpressure or reply loss.
            let retry = selection.retry_prequeue_notready(genesis, &request);
            submit_with_prequeue_notready(retry, timeout, deadline, |allowance| {
                #[cfg(feature = "pndr-local-network-candidate")]
                if retry && let SubmissionTransport::Local(local, _) = &selection {
                    let allowance = if installed_owner_current.is_some() {
                        local.wait_for_gui_s18_submission_readiness(
                            allowance,
                            check_installed_owner,
                        )?
                    } else {
                        allowance
                    };
                    return local.post_guarded_accounted(
                        &request,
                        max_response,
                        allowance,
                        &mut guard,
                    );
                }
                // Private and nonretry operations retain their existing
                // single-call transport and have no subsequent allowance.
                selection
                    .post_guarded(&request, max_response, allowance, &mut guard)
                    .map(|response| (response, Duration::ZERO))
            })
        };
        eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP returned");
        if let Some(error) = guard_failure {
            eprintln!("PNDR_SUBMIT stage=WRITE_AUTHORIZATION class={error}");
            return Err(error);
        }
        // A transport failure cannot prove non-delivery, even when this local
        // attempt failed during connect. The original conservative exposure,
        // locks, candidate, frames, fees and counters remain unchanged.
        let response = response.map_err(|code| {
            eprintln!("PNDR_SUBMIT stage=GUARDED_HTTP api_code={}", code as u16);
            WalletError::Io
        })?;
        if !response.ok {
            return Err(WalletError::Io);
        }
        let mut fee_evidence = None;
        let mut disposition = None;
        if saved.reserve_only || saved.contribution.is_some() {
            let data = response.data.as_ref().ok_or(WalletError::Receipt)?;
            let evidence = crate::pndr_api::FeeReleaseEvidence {
                transaction_id_hex: hex::encode(released.transaction),
                reserve_b64: data
                    .get("reserve_b64")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
                group_b64: data
                    .get("group_b64")
                    .and_then(serde_json::Value::as_str)
                    .map(str::to_owned),
            };
            if let Some(join) = fee_history {
                if deadline.is_some_and(|end| std::time::Instant::now() >= end) {
                    return Err(WalletError::RecoveryGuarded);
                }
                // The selected release's HTTP budget ends with the response.
                // Protected receipt observation retains any real enclosing
                // parent and independently checks the original deadline.
                drop(transport_deadline);
                if data.get("tx_id_hex").and_then(serde_json::Value::as_str)
                    != Some(evidence.transaction_id_hex.as_str())
                    || evidence.reserve_b64.is_some() != saved.reserve_only
                    || evidence.group_b64.is_some() != saved.contribution.is_some()
                {
                    return Err(WalletError::Receipt);
                }
                join(self, view, fee_release_authority_height(&evidence)?)?;
            }
            if saved.reserve_only {
                view.validate_fee_target(
                    &released.bytes,
                    &cec_api::decode(
                        evidence
                            .reserve_b64
                            .as_deref()
                            .ok_or(WalletError::Receipt)?,
                        cec_nam::fees::MAX_EXCLUSION_CERTIFICATE_BYTES,
                    )
                    .map_err(|_| WalletError::Receipt)?,
                )
                .map_err(history)?;
            }
            if let Some(group_b64) = &evidence.group_b64 {
                let raw = cec_api::decode(group_b64, cec_core::conditional::MAX_GROUP_BYTES)
                    .map_err(|_| WalletError::Receipt)?;
                if saved.contribution.is_some() && view.network_descriptor().dpos_s02_candidate() {
                    match self.pndr_verify_contribution_evidence(view, &raw) {
                        Ok(()) => (),
                        // The node may certify under a roster beyond this
                        // selected history. Keep the wallet original uncertain.
                        // A later owning read can verify the retained artifact
                        // at a newer authenticated cut without another offer.
                        Err(WalletError::NotSynchronized) => {
                            self.store
                                .pndr_check_fee_release_evidence(&command, &evidence)?;
                            return Ok(response);
                        }
                        Err(error) => return Err(error),
                    }
                } else {
                    view.verify_fee_group_evidence(&raw).map_err(history)?;
                }
                if matches!(request, cec_api::Request::SubmitFeeContribution { .. })
                    && data.get("status").and_then(serde_json::Value::as_str) == Some("ACCEPTED")
                {
                    let group = cec_core::conditional::FeeGroup::decode(&raw)
                        .map_err(|_| WalletError::Receipt)?;
                    if contribution_submission_reply(
                        &response,
                        released.transaction,
                        group_b64,
                        &group,
                    )? {
                        disposition = Some(SubmissionDisposition::FeeContributionSubmitted);
                    }
                }
            }
            if fee_history.is_some() && deadline.is_some_and(|end| std::time::Instant::now() >= end)
            {
                return Err(WalletError::RecoveryGuarded);
            }
            fee_evidence = Some(evidence);
        } else if matches!(request, cec_api::Request::SubmitPayment { .. })
            && payment_admission_reply(&response, released.transaction)
        {
            disposition = Some(SubmissionDisposition::PaymentAdmitted);
        }
        let acknowledgment = disposition.map(|disposition| {
            let context = view.context();
            SubmissionAcknowledgment {
                command,
                transaction: released.transaction,
                candidate_sha256: released.escape.candidate,
                context: cec_abci::joint_head::Context {
                    network: context.network,
                    config: context.config,
                    genesis: view.genesis_hash(),
                    profile: context.profile,
                },
                transport_pin_sha256: Sha256::digest(selection.durable_pin()).into(),
                disposition,
            }
        });
        if fee_evidence.is_some() || acknowledgment.is_some() {
            self.store.check_joint_selection(view.selection_hash())?;
            self.store.pndr_retain_release_result(
                command,
                fee_evidence.as_ref(),
                acknowledgment.as_ref(),
            )?;
            self.refresh_view(view)?;
        }
        Ok(response)
    }

    pub(crate) fn pndr_verify_contribution_evidence(
        &self,
        view: &mut VerifiedIncremental,
        raw: &[u8],
    ) -> Result<()> {
        let Err(error) = view.verify_fee_group_evidence(raw) else {
            return Ok(());
        };
        let group =
            cec_core::conditional::FeeGroup::decode(raw).map_err(|_| WalletError::Receipt)?;
        let mut required = 0;
        for certificate in std::iter::once(group.reserve.as_slice())
            .chain(group.publish.as_deref())
            .chain(
                group
                    .additions
                    .iter()
                    .map(|entry| entry.certificate.as_slice()),
            )
        {
            if let Some(tag) =
                cec_core::certificate::Certificate::authority_tag_from_bytes(certificate)
                    .map_err(|_| WalletError::Receipt)?
            {
                required = required.max(tag.effective_height);
            }
        }
        if required > view.height().saturating_add(1) {
            eprintln!(
                "S02_CONTRIBUTION_EVIDENCE stage=await_history floor={} required_authority={required}",
                view.height()
            );
            return Err(WalletError::NotSynchronized);
        }
        Err(history(error))
    }

    fn pndr_recheck_release(
        &mut self,
        view: &VerifiedIncremental,
        released: &CheckedRelease,
        protection: &crate::pndr_send_protection::CheckedProtection,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
        trusted_now: &dyn Fn() -> Result<u64>,
    ) -> Result<()> {
        // Closed stages only: no candidate, wallet, endpoint or error payload.
        // Keep every fresh check at its original boundary and in its order.
        macro_rules! recheck_stage {
            ($stage:literal, $check:expr) => {{
                use std::io::Write as _;
                let began = std::time::Instant::now();
                let result = $check;
                let _ = writeln!(
                    std::io::stderr().lock(),
                    concat!(
                        "PNDR_RELEASE_RECHECK stage=",
                        $stage,
                        " elapsed_ms={} ok={}"
                    ),
                    began.elapsed().as_millis(),
                    result.is_ok(),
                );
                result
            }};
        }
        check_funding_release_time(released.funding_before, trusted_now)?;
        recheck_stage!("WRITABLE", self.store.check_native_writable())?;
        if self.store.generation() != released.native_generation
            || view.selection_hash() != released.native_head
        {
            return Err(WalletError::JournalRollback);
        }
        recheck_stage!(
            "CURRENT_SELECTION",
            self.store.check_joint_selection(released.native_head)
        )?;
        if released.escape.native_head != released.native_head {
            return Err(WalletError::RecoveryGuarded);
        }
        // This is the same exact intent, not a new permission. The real shared
        // authority checks the full current context/certificate and both fresh
        // provider observations; the provider checks writer/head/epoch, funded closure and current
        // expiry before returning an existing record; its idempotent readback
        // does not debit another ESCAPE transaction. A status precheck alone is
        // deliberately not substituted for this genuine authority operation.
        let decision = recheck_stage!(
            "ESCAPE",
            authority
                .commit_escape(protection, &released.escape)
                .map_err(|_| WalletError::RecoveryGuarded)
        )?;
        check_funding_release_time(released.funding_before, trusted_now)?;
        if decision.intent() != &released.escape
            || decision.bytes() != released.decision.as_slice()
            || decision.recorded_at() < released.checked_at
            || decision.recorded_at() >= released.recipient_until
            || decision.recorded_at() >= released.sender_until
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if self.store.generation() != released.native_generation {
            return Err(WalletError::JournalRollback);
        }
        recheck_stage!(
            "FINAL_SELECTION",
            self.store.check_joint_selection(released.native_head)
        )
    }

    fn pndr_prepare_release(
        &mut self,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        command: Id,
        protection: &crate::pndr_send_protection::CheckedProtection,
        archive: &crate::wallet_store::pndr_recovery::CheckedSenderArchive,
        native: &cec_abci::pndr_publication::Authority,
        authority: &mut dyn crate::pndr_send_protection::EscapeAuthority,
        trusted_now: &dyn Fn() -> Result<u64>,
    ) -> Result<CheckedRelease> {
        use crate::pndr_send_protection::{Role, Scope as ProtectedScope};
        use sha2::{Digest, Sha256};
        macro_rules! release_stage {
            ($stage:literal, $result:expr) => {
                $result.inspect_err(|_error| {
                    #[cfg(test)]
                    eprintln!(concat!("PNDR_RELEASE_REFUSAL stage=", $stage));
                })?
            };
        }
        macro_rules! release_refuse {
            ($stage:literal) => {{
                #[cfg(test)]
                eprintln!(concat!("PNDR_RELEASE_REFUSAL stage=", $stage));
                return Err(WalletError::RecoveryGuarded);
            }};
        }
        release_stage!("WALLET_CONTEXT", self.pndr_context(view));
        release_stage!("WRITER", self.store.check_native_writable());
        release_stage!("SEND_AUDIT", self.store.audit_pndr_send());
        let row = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        let kind = request.kind()?;
        if view.network_descriptor().dpos_s02_candidate()
            && !matches!(
                kind,
                cec_nam::operation::Kind::Transfer
                    | cec_nam::operation::Kind::FeeContribution { .. }
            )
        {
            return Err(WalletError::Network);
        }
        if let Some(c) = &request.contribution {
            self.pndr_check_contribution_budget(view, &request)?;
            Self::pndr_check_contribution_deadline(view, &c.request, Some(row.tx))?;
            Self::pndr_check_contribution_target(view, &c.request)?;
        }
        let frames =
            release_stage!("FRAMES", self.store.pndr_frames(&command)).ok_or_else(|| {
                #[cfg(test)]
                eprintln!("PNDR_RELEASE_REFUSAL stage=FRAMES_MISSING");
                WalletError::RecoveryGuarded
            })?;
        let intent = self.store.intent_data(&command)?;
        if view.applied(&row.tx).map_err(history)?.is_some() {
            return Err(WalletError::TerminalOperation);
        }
        let payment = verify_nam(view, &row.bytes)?;
        view.nam_registry()
            .map_err(history)?
            .check(&payment.candidate)
            .map_err(|_| WalletError::Request)?;
        let root = payment.body().root.bytes();
        if payment.body().needs_proof() && !view.accepted_root(&root).map_err(history)?
            || payment.identity() != row.tx
            || payment.body().kind != kind
            || payment.body().admission != crate::wallet_admission(request.admission)
        {
            return Err(WalletError::History);
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != row.tx)
            {
                release_refuse!("INPUT_RESERVATION");
            }
        }
        // A monitor's independent bound also crosses the existing final
        // ESCAPE/socket-write clock guards. This never renews signed terms.
        let mut funding_before = self.pndr_swap_monitor_deadline(view, command, trusted_now)?;
        if let Some(reveal_before) =
            self.pndr_claim_reveal_deadline(view, command, trusted_now()?)?
        {
            funding_before =
                Some(funding_before.map_or(reveal_before, |bound| bound.min(reveal_before)));
            check_funding_release_time(funding_before, trusted_now)?;
        }
        if let Some(plan) = &request.swap {
            let trade = self.store.check_swap_reservation(&intent, plan)?;
            let (approval, _) = trade.restore(
                &crate::swap_owner::native_context(view)?,
                self.nam_owner()?.bytes(),
            )?;
            if plan.branch()? == cec_nam::swap::Branch::Funding {
                funding_before = Some(approval.funding_before());
                check_funding_release_time(funding_before, trusted_now)?;
            }
            if plan.branch()? != cec_nam::swap::Branch::Funding
                && view.spend(&trade.consumption).map_err(history)?.is_some()
            {
                release_refuse!("ESCROW_RESERVATION");
            }
        }
        let candidate: Id = Sha256::digest(&row.bytes).into();
        let local_state = self.store.pndr_send_local_state(&command)?;
        if protection
            .pair()
            .identity()
            .map_err(|_| WalletError::RecoveryGuarded)?
            != native
                .pair_identity()
                .map_err(|_| WalletError::RecoveryGuarded)?
        {
            release_refuse!("PAIR");
        }
        for (scope, directory, arrangement, policy) in request
            .legs
            .iter()
            .map(|leg| {
                (
                    ProtectedScope::Recipient(leg.recipient.recovery_locator),
                    leg.recipient.directory,
                    leg.recipient.arrangement,
                    leg.recipient.receiving_policy,
                )
            })
            .chain(std::iter::once((
                ProtectedScope::Sender,
                request.sender_directory,
                request.sender_arrangement,
                request.sender_receiving_policy,
            )))
        {
            let enrolled = release_stage!(
                "CONTACT_REFERENCES",
                protection
                    .authorized_contact_references(scope)
                    .map_err(|_| WalletError::RecoveryGuarded)
            );
            if enrolled.directory != directory
                || enrolled.arrangement != arrangement
                || enrolled.policy != policy
            {
                release_refuse!("CONTACT_BINDING");
            }
        }
        let obligation = protection.obligation();
        if obligation.command != command
            || obligation.candidate != candidate
            || obligation.local_state != local_state
            || archive.command() != command
            || archive.candidate() != candidate
            || archive.local_state() != local_state
        {
            release_refuse!("OBLIGATION_ARCHIVE_BINDING");
        }
        let mut expected_frames = Vec::new();
        for (i, frame) in frames.iter().enumerate() {
            let (raw, scope) = match row.outputs[i].leg {
                Some(leg) if matches!(row.outputs[i].role, 1 | 3) => {
                    let recipient = &request
                        .legs
                        .get(leg)
                        .ok_or(WalletError::Artifact)?
                        .recipient;
                    (
                        &recipient.context,
                        ProtectedScope::Recipient(recipient.recovery_locator),
                    )
                }
                None if row.outputs[i].role == 2 => {
                    (&request.change_context, ProtectedScope::Sender)
                }
                _ => return Err(WalletError::Artifact),
            };
            let c = nd1::Context::decode(raw).map_err(|_| WalletError::Artifact)?;
            let bytes = &frame.note;
            let digest: Id = Sha256::digest(bytes).into();
            expected_frames.push((
                scope,
                if row.outputs[i].role == 3 {
                    Role::Escrow
                } else {
                    Role::Note
                },
                digest,
                bytes.len() as u32,
                c.generation(),
            ));
        }
        if obligation.outputs.len() != expected_frames.len()
            || obligation
                .outputs
                .iter()
                .zip(&expected_frames)
                .enumerate()
                .any(|(index, (binding, expected))| {
                    usize::from(binding.index) != index
                        || binding.scope != expected.0
                        || binding.digest != expected.2
                })
        {
            release_refuse!("OUTPUT_BINDING");
        }
        for (scope, role, digest, length, generation) in &expected_frames {
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == *scope
                        && n.role == *role
                        && n.digest == *digest
                        && n.length == *length
                        && n.generation == *generation
                })
                .count()
                != 1
            {
                release_refuse!("NOTE_MEMBERSHIP");
            }
        }
        for node in obligation
            .nodes
            .iter()
            .filter(|n| matches!(n.role, Role::Note | Role::Escrow))
        {
            if !expected_frames.contains(&(
                node.scope,
                node.role,
                node.digest,
                node.length,
                node.generation,
            )) {
                release_refuse!("EXTRA_NOTE");
            }
        }
        for (index, (digest, object)) in archive
            .archive_digests()
            .iter()
            .zip(archive.objects())
            .enumerate()
        {
            let role = if index == 0 {
                Role::OwnerCapsule
            } else {
                Role::FinancialArchive
            };
            let matches = obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == ProtectedScope::Sender
                        && n.role == role
                        && n.digest == *digest
                        && n.length == object.len() as u32
                })
                .count();
            if matches != 1 {
                #[cfg(test)]
                eprintln!("PNDR_RELEASE_REFUSAL archive_index={index} matches={matches}");
                release_refuse!("ARCHIVE_MEMBER_COUNT");
            }
        }
        for (scope, locator, raw) in request
            .legs
            .iter()
            .map(|leg| {
                (
                    ProtectedScope::Recipient(leg.recipient.recovery_locator),
                    leg.recipient.recovery_locator,
                    &leg.recipient.context,
                )
            })
            .chain(std::iter::once((
                ProtectedScope::Sender,
                request.sender_recovery_locator,
                &request.change_context,
            )))
        {
            let c = nd1::Context::decode(raw).map_err(|_| WalletError::Artifact)?;
            if obligation
                .nodes
                .iter()
                .filter(|n| {
                    n.scope == scope
                        && n.role == Role::RecoveryKey
                        && n.digest == locator
                        && n.generation == c.generation()
                })
                .count()
                != 1
            {
                release_refuse!("RECOVERY_KEY_MEMBERSHIP");
            }
        }
        // No serialized preparation or remembered allow flag can substitute for
        // freshly challenged current shared writer/publication context.
        release_stage!(
            "SELECTION",
            self.store.check_joint_selection(view.selection_hash())
        );
        let native_selection = view.selection_hash();
        let native_generation = self.store.generation();
        let (publication, generation, session) =
            native.escape_context(native_selection).map_err(|_error| {
                #[cfg(test)]
                eprintln!("PNDR_RELEASE_REFUSAL stage=NATIVE_CONTEXT error={_error:?}");
                WalletError::RecoveryGuarded
            })?;
        let escape = release_stage!(
            "ESCAPE_INTENT",
            protection
                .escape_intent(native_selection, publication, generation, session)
                .map_err(|_| WalletError::RecoveryGuarded)
        );
        check_funding_release_time(funding_before, trusted_now)?;
        let decision = release_stage!(
            "COMMIT_ESCAPE",
            authority
                .commit_escape(protection, &escape)
                .map_err(|_| WalletError::RecoveryGuarded)
        );
        if decision.intent() != &escape
            || decision.recorded_at() < request.checked_at
            || decision.recorded_at() >= request.recipient_until()?
            || decision.recorded_at() >= request.sender_until
        {
            release_refuse!("DECISION_BINDING_OR_TIME");
        }
        check_funding_release_time(funding_before, trusted_now)?;
        if self.store.generation() != native_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(native_selection)?;
        // The actual shared provider ESCAPE record is the authoritative durable
        // decision under the same native writer fence. Immutable native C was
        // already durably PotentialExternalExposure and supplies the original
        // command/candidate recovery lookup. No recursive local acknowledgement
        // publication is required. Any sink error stays possibly exposed and
        // never changes locks, fees, counters, candidate or retained frames.
        Ok(CheckedRelease {
            bytes: Zeroizing::new(row.bytes.clone()),
            transaction: row.tx,
            native_head: native_selection,
            native_generation,
            escape,
            decision: decision.bytes().to_vec(),
            checked_at: request.checked_at,
            recipient_until: request.recipient_until()?,
            sender_until: request.sender_until,
            funding_before,
        })
    }
    pub(crate) fn pndr_inspect_inclusion(
        &mut self,
        view: &mut VerifiedIncremental,
        _crypto: &NativeCrypto,
        command: Id,
    ) -> Result<CheckedInclusion> {
        self.pndr_context(view)?;
        let row = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::UnknownOperation)?;
        self.pndr_check_outbox_inclusion(view, &row)
    }

    /// Reuse a retained outbox already loaded at this checked owner cut.
    pub(crate) fn pndr_retained_inclusion_height(
        &mut self,
        view: &mut VerifiedIncremental,
        row: &SignedOutboxData,
    ) -> Result<Option<u64>> {
        self.pndr_context(view)?;
        match self.pndr_check_outbox_inclusion(view, row) {
            Ok(inclusion) => Ok(Some(inclusion.height)),
            Err(WalletError::NotSynchronized) => Ok(None),
            Err(error) => Err(error),
        }
    }

    fn pndr_check_outbox_inclusion(
        &mut self,
        view: &mut VerifiedIncremental,
        row: &SignedOutboxData,
    ) -> Result<CheckedInclusion> {
        let operation = self
            .store
            .operation(&row.tx)?
            .ok_or(WalletError::Artifact)?;
        let (height, _) = view
            .applied(&row.tx)
            .map_err(history)?
            .ok_or(WalletError::NotSynchronized)?;
        let payment = verify_nam(view, &row.bytes)?;
        if (payment.body().needs_proof()
            && !view
                .accepted_root(&payment.body().root.bytes())
                .map_err(history)?)
            || payment.identity() != row.tx
            || payment
                .body()
                .nullifiers
                .iter()
                .map(|n| n.bytes())
                .collect::<Vec<_>>()
                != operation.candidate_scope
        {
            return Err(WalletError::Artifact);
        }
        for nf in &operation.candidate_scope {
            if view.spend(nf).map_err(history)? != Some(row.tx) {
                return Err(WalletError::History);
            }
        }
        Ok(CheckedInclusion {
            tx: row.tx,
            height,
            consumed: operation.owned_real_inputs,
            selection_hash: view.selection_hash(),
            expected_private_generation: self.store.generation(),
        })
    }
}

struct CheckedOwnerOperation {
    candidate: cec_nam::operation::Candidate,
    identity: Id,
}
impl CheckedOwnerOperation {
    fn body(&self) -> &cec_nam::operation::Body {
        &self.candidate.body
    }
    fn identity(&self) -> Id {
        self.identity
    }
}

pub(crate) struct SwapInputSelection {
    principal: Option<(u64, Id, Id)>,
    selected: Vec<Id>,
    commitments: Vec<Id>,
    fee_total: u64,
}

impl SwapInputSelection {
    fn commitment(&self, wallet: Id, native: &cec_nam::swap::NativeIntent) -> Id {
        let inputs = self.selected.iter().zip(&self.commitments)
            .flat_map(|(nullifier, commitment)| [nullifier.as_slice(), commitment.as_slice()])
            .collect::<Vec<_>>();
        cec_nam::digest(
            b"CEC/NATIVE-SWAP/input-selection/v1",
            &[
                &wallet,
                &native.native_bindings,
                &native.terms,
                self.principal.as_ref().map(|(_, id, _)| id.as_slice()).unwrap_or_default(),
                &cec_nam::digest(b"CEC/NATIVE-SWAP/inputs/v1", &inputs),
            ],
        )
    }

    pub(crate) fn facts(
        &self,
        wallet: Id,
        native: &cec_nam::swap::NativeIntent,
    ) -> crate::native_swap_action_review::InputFacts {
        crate::native_swap_action_review::InputFacts {
            principal_input_atoms: self.principal.map(|(amount, _, _)| amount),
            fee_input_count: (self.selected.len() - usize::from(self.principal.is_some())) as u8,
            fee_input_atoms: self.fee_total,
            commitment: self.commitment(wallet, native),
        }
    }
}

impl WalletV2 {
    /// Select and authenticate candidate inputs without creating an opening,
    /// allocating a delivery sequence, or reserving any note.
    pub(crate) fn pndr_swap_inputs(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Option<Id>,
        trade: Option<&crate::wallet_store::swap_owner_store::TradeData>,
        branch: cec_nam::swap::Branch,
        native: &cec_nam::swap::NativeIntent,
        fee: u64,
    ) -> Result<SwapInputSelection> {
        use cec_nam::{note::NATIVE, swap::Branch};
        let mut available = Vec::new();
        let mut after = None;
        loop {
            let rows = self.store.nam_notes(after, 128)?;
            for row in &rows {
                if self.store.lock_data(&row.nullifier)?.is_some()
                    || view.spend(&row.nullifier).map_err(history)?.is_some()
                {
                    continue;
                }
                let opening = row.opening()?;
                if opening.asset != NATIVE
                    && (branch != Branch::Funding || opening.asset != native.asset)
                {
                    continue;
                }
                drop(self.pndr_nam_eligible_data(view, row.nullifier)?);
                available.push((opening.amount, row.nullifier, opening.asset, row.commitment));
            }
            if rows.len() < 128 {
                break;
            }
            after = rows.last().map(|r| r.nullifier);
        }
        // A selected successor authorizes only the original Claim fee note.
        // Keep normal eligibility, current-spend and lock checks above.
        if branch == Branch::Claim {
            let trade = trade.ok_or(WalletError::History)?;
            if let Some(grant) = self.store.swap_monitor(&trade.id)?.and_then(|row| row.successor)
            {
                if Some(grant.native_command) != command
                    || grant.escrow != trade.escrow
                    || grant.consumption != trade.consumption
                {
                    return Err(WalletError::RecoveryGuarded);
                }
                let note = self
                    .store
                    .nam_note(&grant.fee_nullifier)?
                    .ok_or(WalletError::RecoveryGuarded)?;
                if note.commitment != grant.fee_note {
                    return Err(WalletError::RecoveryGuarded);
                }
                available.retain(|(_, nf, _, _)| *nf == grant.fee_nullifier);
            }
        }
        available.sort();
        let principal = if branch == Branch::Funding {
            Some(
                *available
                    .iter()
                    .find(|(amount, _, asset, _)| *asset == native.asset && *amount >= native.principal)
                    .ok_or(WalletError::Consolidation)?,
            )
        } else {
            None
        };
        let mut selected = principal.map(|p| vec![p.1]).unwrap_or_default();
        let mut fee_inputs = available
            .iter()
            .filter(|(_, nf, asset, _)| *asset == NATIVE && !selected.contains(nf))
            .copied()
            .collect::<Vec<_>>();
        let mut fee_total = 0u64;
        if fee > 0 {
            if let Some(input) = fee_inputs
                .iter()
                .find(|(amount, _, _, _)| *amount >= fee)
                .copied()
            {
                selected.push(input.1);
                fee_total = input.0;
            } else {
                fee_inputs.sort_by(|a, b| b.cmp(a));
                for input in fee_inputs.into_iter().take(2) {
                    selected.push(input.1);
                    fee_total = fee_total
                        .checked_add(input.0)
                        .ok_or(WalletError::Arithmetic)?;
                    if fee_total >= fee {
                        break;
                    }
                }
                if fee_total < fee {
                    return Err(WalletError::Insufficient);
                }
            }
        }
        selected.sort();
        let commitments = selected.iter().map(|selected| {
            available.iter().find(|(_, nullifier, _, _)| nullifier == selected)
                .map(|(_, _, _, commitment)| *commitment)
                .ok_or(WalletError::History)
        }).collect::<Result<_>>()?;
        Ok(SwapInputSelection {
            principal: principal.map(|(amount, nullifier, asset, _)| (amount, nullifier, asset)),
            selected,
            commitments,
            fee_total,
        })
    }
}

impl WalletV2 {
    /// Select one principal and separate CEC fee notes, including for CEC
    /// principal. A refusal never creates a consolidation payment.
    fn pndr_select_swap(
        &mut self,
        view: &mut VerifiedIncremental,
        command: Id,
        trade: &crate::wallet_store::swap_owner_store::TradeData,
        branch: cec_nam::swap::Branch,
        admission: Option<crate::WalletAdmissionPolicy>,
        fee: u64,
        preimage: Option<Id>,
        reviewed_inputs: Option<Id>,
    ) -> Result<(
        IntentData,
        Vec<cec_nam::proof::SpendWitness>,
        crate::wallet_store::swap_owner_store::SwapPlanData,
    )> {
        use crate::wallet_store::swap_owner_store::{PathData, SwapPlanData};
        use cec_nam::{
            note::{NATIVE, Opening},
            swap::Branch,
        };
        let actual = crate::swap_owner::native_context(view)?;
        let (approval, escrow) = trade.restore(&actual, self.nam_owner()?.bytes())?;
        let native = approval.intent();
        let owner = self.nam_owner()?;
        let selection = self.pndr_swap_inputs(view, Some(command), Some(trade), branch, native, fee)?;
        if let Some(reviewed) = reviewed_inputs {
            let wallet = self.store.joint_head()?.wallet_identity().map_err(|_| WalletError::History)?;
            if selection.commitment(wallet, native) != reviewed {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        let SwapInputSelection {
            principal,
            selected,
            fee_total,
            ..
        } = selection;
        let mut witnesses = Vec::new();
        let mut inputs = Vec::new();
        for nf in &selected {
            let (data, witness) = self.pndr_nam_eligible_data(view, *nf)?;
            let path = view.nam_witness(data.position).map_err(history)?;
            witnesses.push(WitnessData {
                position: path.position,
                siblings: path.siblings.iter().map(|s| s.bytes()).collect(),
            });
            inputs.push(witness);
        }
        let encoded_opening = |amount: u64,
                               asset: Id,
                               beneficiary: cec_nam::note::FieldBytes|
         -> Result<Option<String>> {
            if amount == 0 {
                return Ok(None);
            }
            Opening::new(asset, amount, beneficiary)
                .and_then(|o| o.encode())
                .map(|b| Some(cec_api::encode(&b)))
                .map_err(|_| WalletError::Note)
        };
        let escrow_membership = if branch == Branch::Funding {
            None
        } else {
            if view.spend(&trade.consumption).map_err(history)?.is_some() {
                return Err(WalletError::RecoveryGuarded);
            }
            let mut position = None;
            for index in 0..view.payment_count() {
                let row = view.payment(index).map_err(history)?;
                let c = verify_nam(view, &row.payment)?;
                let cec_nam::operation::Kind::Swap { statement } = &c.body().kind else {
                    continue;
                };
                let s = cec_nam::swap::Statement::decode(statement)
                    .map_err(|_| WalletError::History)?;
                if s.branch == Branch::Funding && s.escrow.bytes() == trade.escrow {
                    if s.consumption.bytes() != trade.consumption
                        || s.intent != native.commitment().map_err(|_| WalletError::Artifact)?
                        || c.body().outputs.first().map(|c| c.bytes()) != Some(trade.escrow)
                        || row.output_positions.first().copied() != Some(row.first_position)
                        || position.replace(row.first_position).is_some()
                    {
                        return Err(WalletError::History);
                    }
                }
            }
            let path = view
                .nam_witness(position.ok_or(WalletError::NotSynchronized)?)
                .map_err(history)?;
            if path
                .root(escrow.commitment().map_err(|_| WalletError::Artifact)?)
                .bytes()
                != view.root()
            {
                return Err(WalletError::History);
            }
            if branch == Branch::Refund {
                let time = view.consensus_time().ok_or(WalletError::History)?;
                if time.before_second(native.refund_after) {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            Some(PathData {
                position: path.position,
                siblings: path.siblings.iter().map(|s| s.bytes()).collect(),
            })
        };
        let draft = IntentData {
            id: command,
            snapshot: CursorData {
                height: view.height(),
                state_hash: view.state_hash(),
            },
            anchor: view.root(),
            inputs: selected.clone(),
            receiver: vec![0; 32],
            sequence: 0,
            witnesses,
            selection_hash: view.selection_hash(),
        };
        let mut plan = SwapPlanData {
            admission,
            schema: "cec-swap-owner-plan-v1".into(),
            trade: trade.id,
            branch: branch as u8,
            fee,
            swap_profile: cec_nam::swap::Artifacts::shared(
                view.network_descriptor().nam_artifacts(),
            )
            .map_err(|_| WalletError::Crypto)?
            .identity(),
            statement: String::new(),
            principal_input: principal
                .map(|p| selected.iter().position(|nf| *nf == p.1).unwrap() as u8),
            payout: if branch == Branch::Funding {
                None
            } else {
                encoded_opening(
                    native.principal,
                    native.asset,
                    if branch == Branch::Claim {
                        native.claim_owner
                    } else {
                        native.refund_owner
                    },
                )?
            },
            principal_change: principal
                .map(|p| encoded_opening(p.0 - native.principal, native.asset, owner))
                .transpose()?
                .flatten(),
            fee_change: encoded_opening(fee_total - fee, NATIVE, owner)?,
            escrow_membership,
            preimage,
        };
        plan.statement = cec_api::encode(
            &plan
                .build_statement(trade, &draft)?
                .encode()
                .map_err(|_| WalletError::Artifact)?,
        );
        Ok((draft, inputs, plan))
    }

    /// Dispatch the exact ordinary financial API request through the native
    /// release boundary. Outbox retention is already conservative UNKNOWN;
    /// transport errors cannot unlock, reprove or replace its candidate.
    pub(crate) fn pndr_submit_native_swap(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        trusted_now: u64,
        submit: impl FnOnce(cec_api::Request) -> Result<cec_api::Response>,
    ) -> Result<cec_api::Response> {
        self.pndr_release_native_swap_admission(view, operation, trusted_now, |bytes| {
            submit(cec_api::Request::SubmitPayment {
                payment_b64: cec_api::encode(bytes),
            })
        })
    }

    /// First outward candidate release for the selected native-only route. This
    /// stops at locally retained real ciphertexts; it never certifies a provider
    /// publication. Every outward admission attempt passes this boundary, even
    /// when the recipient returns NotReady or loses its reply.
    pub(crate) fn pndr_release_native_swap_admission<T>(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        trusted_now: u64,
        emit: impl FnOnce(&[u8]) -> Result<T>,
    ) -> Result<T> {
        crate::swap_owner::check_native_owner(self, view)?;
        self.pndr_context(view)?;
        let retained = self
            .store
            .pndr_workflow_operation(&operation.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if retained != *operation {
            return Err(WalletError::RecoveryGuarded);
        }
        let approval = retained.swap().ok_or(WalletError::Request)?;
        let request = self
            .store
            .pndr_send_request(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        let plan = request.swap.as_ref().ok_or(WalletError::Request)?;
        crate::check_wallet_admission(
            request.admission,
            view.network_descriptor(),
            &request.kind()?,
        )?;
        self.store.pndr_check_swap_workflow(&request)?;
        if approval.admission != request.admission
            || plan.admission != request.admission
            || !self.pndr_owner_proof_dispatched(operation.native_command)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.pndr_validate_saved_creation(&request, trusted_now)?;
        self.refresh_view(view)?;
        let intent = self.store.intent_data(&operation.native_command)?;
        let trade = self.store.check_swap_reservation(&intent, plan)?;
        let (approved, _) = trade.restore(
            &crate::swap_owner::native_context(view)?,
            self.nam_owner()?.bytes(),
        )?;
        let row = self
            .store
            .pndr_outbox(&operation.native_command)?
            .ok_or(WalletError::Artifact)?;
        let checked = verify_nam(view, &row.bytes)?;
        let candidate =
            cec_nam::operation::Candidate::decode(&row.bytes).map_err(|_| WalletError::Crypto)?;
        plan.check_candidate(&trade, &intent, &candidate)?;
        if let Some(crate::WalletAdmissionPolicy::ThroughHeight(deadline)) = request.admission {
            let permission = view
                .staking()
                .map_err(history)?
                .ok_or(WalletError::Network)?
                .admission_permission(&row.tx)
                .map_err(|_| WalletError::History)?;
            if permission.is_none()
                && view
                    .height()
                    .checked_add(1)
                    .ok_or(WalletError::Arithmetic)?
                    > deadline
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        if view
            .validate_retained_payment(&row.bytes)
            .map_err(history)?
            != row.tx
        {
            return Err(WalletError::History);
        }
        view.nam_registry()
            .map_err(history)?
            .check(&checked.candidate)
            .map_err(|_| WalletError::Request)?;
        if row.tx != checked.identity()
            || view.applied(&row.tx).map_err(history)?.is_some()
            || !view
                .accepted_root(&checked.body().root.bytes())
                .map_err(history)?
        {
            return Err(WalletError::RecoveryGuarded);
        }
        for nf in &intent.inputs {
            if view.spend(nf).map_err(history)?.is_some()
                || self
                    .store
                    .lock_data(nf)?
                    .is_none_or(|l| l.original != row.tx)
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        match plan.branch()? {
            cec_nam::swap::Branch::Funding => approved
                .check_new_funding(approved.intent(), trusted_now)
                .map_err(|_| WalletError::RecoveryGuarded)?,
            branch => {
                if view.spend(&trade.consumption).map_err(history)?.is_some() {
                    return Err(WalletError::RecoveryGuarded);
                }
                if branch == cec_nam::swap::Branch::Refund
                    && view
                        .consensus_time()
                        .ok_or(WalletError::History)?
                        .before_second(approved.intent().refund_after)
                {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
        }
        if plan.branch()? == cec_nam::swap::Branch::Claim
            && !self
                .store
                .swap_admission_exposed(operation.native_command)?
        {
            approved
                .check_new_reveal(approved.intent(), trusted_now)
                .map_err(|_| WalletError::RecoveryGuarded)?;
        }
        self.pndr_claim_reveal_deadline(view, operation.native_command, trusted_now)?;
        self.pndr_swap_monitor_deadline(view, operation.native_command, &|| Ok(trusted_now))?;
        let frames = self
            .store
            .pndr_frames(&operation.native_command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        if frames.len() != row.outputs.len() {
            return Err(WalletError::RecoveryGuarded);
        }
        // The record is conservative and durable, and joins exact immutable
        // approval, policy, native context, plan and outbox candidate by command.
        if plan.branch()? == cec_nam::swap::Branch::Claim {
            self.store
                .mark_swap_admission_exposed(operation.native_command)?;
        }
        emit(&row.bytes)
    }

    pub(crate) fn pndr_begin_swap(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        now: u64,
    ) -> Result<PndrBegin> {
        self.pndr_begin_swap_inner(view, operation, recipients, sender, now, None)
    }
    pub(crate) fn pndr_resume_owner_authorized_swap(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        now: u64,
        permit: crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit,
    ) -> Result<PndrBegin> {
        if !permit.is_swap_claim() {
            return Err(WalletError::RecoveryGuarded);
        }
        self.store
            .pndr_check_owner_recovery_permit(&permit, operation)?;
        self.pndr_begin_swap_inner(view, operation, recipients, sender, now, Some(permit))
    }
    fn pndr_begin_swap_inner(
        &mut self,
        view: &mut VerifiedIncremental,
        operation: &crate::wallet_store::pndr_workflow_store::WorkflowOperation,
        recipients: &[CheckedReceivingPolicy],
        sender: &CheckedReceivingPolicy,
        now: u64,
        recovery: Option<crate::wallet_store::pndr_workflow_store::OwnerRecoveryPermit>,
    ) -> Result<PndrBegin> {
        use cec_nam::swap::Branch;
        let approval = operation.swap().ok_or(WalletError::Request)?;
        if !approval.valid() || recipients.len() != 1 {
            return Err(WalletError::Request);
        }
        self.pndr_context(view)?;
        crate::check_wallet_admission(
            approval.admission,
            view.network_descriptor(),
            &cec_nam::operation::Kind::Swap {
                statement: Vec::new(),
            },
        )?;
        let trade = self.store.swap_trade(&approval.trade)?;
        let actual = crate::swap_owner::native_context(view)?;
        let (retained, escrow) = trade.restore(&actual, self.nam_owner()?.bytes())?;
        let native = retained.intent();
        let branch = match approval.branch {
            1 => Branch::Funding,
            2 => Branch::Claim,
            3 => Branch::Refund,
            _ => return Err(WalletError::Request),
        };
        if recipients[0].destination()
            != if branch == Branch::Refund {
                native.refund_owner.bytes()
            } else {
                native.claim_owner.bytes()
            }
            || sender.destination() != trade.owner
        {
            return Err(WalletError::Request);
        }
        if self.store.pndr_outbox(&operation.native_command)?.is_some() {
            return Ok(PndrBegin::Retained);
        }
        if branch == Branch::Claim
            && self.pndr_owner_proof_dispatched(operation.native_command)?
            && recovery.is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        if recovery.is_some()
            && self
                .store
                .pndr_send_request(&operation.native_command)?
                .is_none()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        self.pndr_validate_current_set(recipients, sender, now)?;
        self.refresh_view(view)?;
        let (intent, inputs, saved) =
            if let Some(saved) = self.store.pndr_send_request(&operation.native_command)? {
                let intent = self.store.intent_data(&operation.native_command)?;
                let inputs = self.pndr_rebuild_nam_inputs(view, &intent)?;
                (intent, inputs, saved)
            } else {
                if branch == Branch::Funding {
                    retained
                        .check_new_funding(native, now)
                        .map_err(|_| WalletError::RecoveryGuarded)?;
                }
                let (mut draft, inputs, plan) = self.pndr_select_swap(
                    view,
                    operation.native_command,
                    &trade,
                    branch,
                    approval.admission,
                    approval.fee,
                    approval.preimage,
                    approval.reviewed_inputs,
                )?;
                let request = crate::NamPaymentRequest {
                    admission: approval.admission,
                    network: view.context().network,
                    fee: approval.fee,
                    legs: vec![crate::NamPaymentLeg {
                        asset: native.asset,
                        amount: native.principal,
                        receiver: cec_nam::note::FieldBytes::new(recipients[0].destination())
                            .map_err(|_| WalletError::Request)?,
                    }],
                };
                let mut data = Self::pndr_creation_data(
                    operation.native_command,
                    operation.command,
                    &request,
                    recipients,
                    sender,
                    now,
                    &[],
                );
                data.changes = plan
                    .ordinary_outputs()?
                    .into_iter()
                    .filter(|(i, _)| branch == Branch::Funding || *i > 0)
                    .map(|(_, o)| (o.asset, o.amount))
                    .collect();
                data.swap = Some(plan);
                draft.receiver = data.intent_commitment()?.to_vec();
                self.store.check_joint_selection(draft.selection_hash)?;
                let bound =
                    crate::wallet_store::receipt_parser_max(view.network_descriptor().roster())?;
                let intent = self.store.pndr_reserve_send(draft, &data, bound as u64)?;
                self.refresh_view(view)?;
                (intent, inputs, data)
            };
        let plan = saved.swap.clone().ok_or(WalletError::Artifact)?;
        self.store.check_swap_plan(&intent, &plan)?;
        if plan.trade != approval.trade
            || plan.branch != approval.branch
            || plan.fee != approval.fee
            || plan.preimage != approval.preimage
            || plan.admission != approval.admission
            || saved.admission != approval.admission
        {
            return Err(WalletError::Artifact);
        }
        let association = |policy: &CheckedReceivingPolicy,
                           beneficiary: Id|
         -> Result<cec_nam::private::Association> {
            Ok(cec_nam::private::Association {
                recipient: beneficiary,
                delivery_key: nd1::key_id(policy.delivery_key())
                    .map_err(|_| WalletError::Request)?,
                recovery_key: nd1::key_id(policy.recovery_key())
                    .map_err(|_| WalletError::Request)?,
                generation: policy.context().generation(),
                purpose: cec_nam::private::KeyPurpose::Delivery,
            })
        };
        let mut outputs = Vec::new();
        if branch == Branch::Funding {
            outputs.push(PlannedOutput {
                request_association: None,
                opening: PlannedOpening::Escrow(escrow.clone()),
                role: 3,
                leg: Some(0),
                association: association(&recipients[0], native.claim_owner.bytes())?,
            });
        }
        for (index, opening) in plan.ordinary_outputs()? {
            let payout = branch != Branch::Funding && index == 0;
            outputs.push(PlannedOutput {
                request_association: None,
                association: association(
                    if payout { &recipients[0] } else { sender },
                    opening.owner.bytes(),
                )?,
                opening: PlannedOpening::Ordinary(opening),
                role: if payout { 1 } else { 2 },
                leg: payout.then_some(0),
            });
        }
        Ok(PndrBegin::Proof(PndrProofIntent {
            request: intent,
            inputs,
            outputs,
            context: native.context.clone(),
            artifacts: view.network_descriptor().nam_artifacts(),
            fee: plan.fee,
            admission: saved.admission,
            genesis: view.genesis_hash(),
            signing_deadline: None,
            supply: None,
            contribution: None,
            authority_seed: None,
            swap: Some(SwapProof {
                plan,
                escrow,
                native_bindings: native.native_bindings,
            }),
            swap_recovery: recovery,
        }))
    }
}

fn verify_nam(view: &VerifiedIncremental, bytes: &[u8]) -> Result<CheckedOwnerOperation> {
    let candidate =
        cec_nam::operation::Candidate::decode(bytes).map_err(|_| WalletError::Crypto)?;
    let policy = match candidate.body.admission {
        cec_nam::operation::AdmissionPolicy::HistoricalNam2 => None,
        cec_nam::operation::AdmissionPolicy::NoExpiration => {
            Some(crate::WalletAdmissionPolicy::NoExpiration)
        }
        cec_nam::operation::AdmissionPolicy::ThroughHeight(height) => {
            Some(crate::WalletAdmissionPolicy::ThroughHeight(height))
        }
    };
    crate::check_wallet_admission(policy, view.network_descriptor(), &candidate.body.kind)?;
    if candidate.body.context != *view.network_descriptor().nam_context() {
        return Err(WalletError::Network);
    }
    if candidate.body.needs_proof() {
        super::native_verifier(view.network_descriptor())?
            .verify(bytes)
            .map_err(|_| WalletError::Crypto)?;
    } else if !matches!(
        candidate.body.kind,
        cec_nam::operation::Kind::Register { .. } | cec_nam::operation::Kind::Rotate { .. }
    ) {
        return Err(WalletError::Request);
    }
    let identity = candidate.identity().map_err(|_| WalletError::Crypto)?;
    Ok(CheckedOwnerOperation {
        candidate,
        identity,
    })
}

#[cfg(test)]
#[path = "pndr_fee_tests.rs"]
mod fee_tests;

#[cfg(test)]
#[path = "pndr_submit_tests.rs"]
mod submit_tests;
