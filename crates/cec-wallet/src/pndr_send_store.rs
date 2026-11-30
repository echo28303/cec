//! Explicit S17 private DATA. Decoding these rows grants no release authority.
use super::*;
use cec_crypto::pndr_nd1 as nd1;

// These are the one current JSON representation of opaque native bytes. Numeric
// byte arrays would be expanded a second time by the encrypted index record's
// JSON envelope and can exceed a single selected generation's unchanged budget.
// Strings use the existing canonical base64 codec; numeric-array predecessors
// refuse rather than selecting a compatibility reader or converting history.
mod native_bytes {
    use serde::{Deserialize, Deserializer, Serializer};
    pub(super) fn serialize<S: Serializer>(bytes: &[u8], serializer: S) -> Result<S::Ok, S::Error> {
        let encoded = zeroize::Zeroizing::new(cec_api::encode(bytes));
        serializer.serialize_str(&encoded)
    }
    pub(super) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Vec<u8>, D::Error> {
        let encoded = zeroize::Zeroizing::new(String::deserialize(deserializer)?);
        cec_api::decode(&encoded, crate::indexed_store::MAX_VALUE)
            .map_err(|_| serde::de::Error::custom("current native byte encoding"))
    }
}

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RecipientData {
    #[serde(with = "native_bytes")]
    pub policy: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub context: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub key: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub recovery_key: Vec<u8>,
    pub until: u64,
    pub directory: Id,
    pub arrangement: Id,
    pub receiving_policy: Id,
    pub recovery_locator: Id,
}
impl RecipientData {
    pub(crate) fn owner(&self) -> Result<[u8; 32]> {
        let end = cec_crypto::pndr_contacts::BUNDLE_DELIVERY_GENERATION_OFFSET;
        self.policy
            .get(end - 32..end)
            .ok_or(WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendLegData {
    pub asset: Id,
    pub amount: u64,
    pub recipient: RecipientData,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendRequestData {
    // Absence preserves supported NAM2 rows, never current NoExpiration.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admission: Option<crate::WalletAdmissionPolicy>,
    pub command: Id,
    pub local_command: [u8; 16],
    pub legs: Vec<SendLegData>,
    pub supply: Option<crate::pndr_api::SupplyApproval>,
    pub contribution: Option<crate::pndr_api::ContributionApproval>,
    pub swap: Option<super::swap_owner_store::SwapPlanData>,
    pub reserve_only: bool,
    #[serde(with = "native_bytes")]
    pub sender_policy: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub change_context: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub sender_key: Vec<u8>,
    #[serde(with = "native_bytes")]
    pub sender_recovery_key: Vec<u8>,
    pub changes: Vec<(Id, u64)>,
    #[serde(with = "native_bytes")]
    pub memo: Vec<u8>,
    pub fee: u64,
    pub checked_at: u64,
    pub sender_until: u64,
    pub sender_directory: Id,
    pub sender_arrangement: Id,
    pub sender_receiving_policy: Id,
    pub sender_recovery_locator: Id,
    pub completion_reserve: u64,
}
impl SendRequestData {
    pub(crate) fn recipient_until(&self) -> Result<u64> {
        self.legs
            .iter()
            .map(|l| l.recipient.until)
            .min()
            .or_else(|| {
                (self.supply.is_some() || self.contribution.is_some()).then_some(self.sender_until)
            })
            .ok_or(WalletError::Artifact)
    }
    /// Generic reservation fields bind the ordered intent; they are never a
    /// monetary amount or a single receiver in the current NAM payment path.
    pub(crate) fn intent_commitment(&self) -> Result<Id> {
        let legs = self
            .legs
            .iter()
            .map(|leg| Ok((leg.asset, leg.amount, leg.recipient.owner()?)))
            .collect::<Result<Vec<_>>>()?;
        let payment = crate::nam_payment_intent_commitment(legs, self.fee);
        let payment = if let Some(policy) = self.admission {
            if !policy.valid() {
                return Err(WalletError::Artifact);
            }
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-ADMISSION-OWNER-INTENT-v1");
            h.update(payment);
            h.update(serde_json::to_vec(&policy).map_err(|_| WalletError::Artifact)?);
            h.finalize().into()
        } else {
            payment
        };
        if let Some(swap) = &self.swap {
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-SWAP-OWNER-INTENT-v1");
            h.update(payment);
            h.update(serde_json::to_vec(swap).map_err(|_| WalletError::Artifact)?);
            Ok(h.finalize().into())
        } else if let Some(supply) = &self.supply {
            let mut h = Sha256::new();
            if !supply.valid() || supply.delivery.admission != self.admission {
                return Err(WalletError::Artifact);
            }
            h.update(b"CEC-NAM-SUPPLY-INTENT-v2");
            h.update(payment);
            h.update(serde_json::to_vec(supply).map_err(|_| WalletError::Artifact)?);
            Ok(h.finalize().into())
        } else if let Some(contribution) = &self.contribution {
            if !contribution.valid() || contribution.delivery.admission != self.admission {
                return Err(WalletError::Artifact);
            }
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-CONTRIBUTION-INTENT-v1");
            h.update(payment);
            h.update(serde_json::to_vec(contribution).map_err(|_| WalletError::Artifact)?);
            Ok(h.finalize().into())
        } else if self.reserve_only {
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-RESERVED-PAYMENT-INTENT-v1");
            h.update(payment);
            Ok(h.finalize().into())
        } else {
            Ok(payment)
        }
    }
    pub(crate) fn allows_no_inputs(&self) -> bool {
        self.fee == 0
            && (self.swap.as_ref().is_some_and(|s| s.allows_no_inputs())
                || matches!(
                    self.kind(),
                    Ok(cec_nam::operation::Kind::Register { .. }
                        | cec_nam::operation::Kind::Mint { .. }
                        | cec_nam::operation::Kind::Rotate { .. })
                ))
    }
    pub(crate) fn needs_proof(&self) -> Result<bool> {
        Ok(self.fee > 0
            || !matches!(
                self.kind()?,
                cec_nam::operation::Kind::Register { .. } | cec_nam::operation::Kind::Rotate { .. }
            ))
    }
    pub(crate) fn kind(&self) -> Result<cec_nam::operation::Kind> {
        if let Some(swap) = &self.swap {
            return swap.kind();
        }
        match &self.supply {
            Some(supply) => supply.request.kind(supply.nonce),
            None => match &self.contribution {
                Some(c) => c.request.kind(),
                None => Ok(cec_nam::operation::Kind::Transfer),
            },
        }
    }
    pub(crate) fn matches_intent(&self, intent: &IntentData) -> Result<bool> {
        Ok(intent.receiver.as_slice() == self.intent_commitment()?.as_slice())
    }
    pub(crate) fn candidate_scope(&self, intent: &IntentData) -> Result<Vec<Id>> {
        let mut inputs = intent.inputs.clone();
        if let Some(swap) = &self.swap {
            if swap.branch()? != cec_nam::swap::Branch::Funding {
                inputs.push(swap.public()?.consumption.bytes());
            }
        }
        inputs.sort();
        if inputs.windows(2).any(|w| w[0] == w[1]) {
            return Err(WalletError::Artifact);
        }
        Ok(inputs)
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedOutput {
    #[serde(with = "native_bytes")]
    pub payload: Vec<u8>,
    pub role: u8,
    pub leg: Option<usize>,
}
impl Drop for RetainedOutput {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.payload.zeroize();
        self.role.zeroize();
    }
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedOutboxData {
    pub command: Id,
    pub tx: Id,
    #[serde(with = "native_bytes")]
    pub bytes: Vec<u8>,
    pub outputs: Vec<RetainedOutput>,
    // An archive recovered without a later decision record still keeps this
    // exact candidate locked as a conservative possible external obligation.
    pub exposure: ExposurePresumption,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum ExposurePresumption {
    PotentialExternalExposure,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeliveryFrames {
    #[serde(with = "native_bytes")]
    pub note: Vec<u8>,
}
/// Historical observation only. Neither variant unlocks, refunds, replaces,
/// dispatches or creates a current writer; an empty/failed lookup stays unknown.
pub(crate) enum ExposureObservation {
    Unknown,
    AuthenticatedPossible { decisions: usize },
}
const REQUEST: &[u8] = b"p/nam-send-request/";
const OUTBOX: &[u8] = b"p/nam-send-outbox/";
const FRAMES: &[u8] = b"p/nam-send-frames/";
pub(super) const SUBMISSION_ACKNOWLEDGMENT: &[u8] = b"p/nam-send-submission/";

#[derive(Clone, Copy, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum SubmissionDisposition {
    PaymentAdmitted,
    FeeContributionSubmitted,
}

/// A bounded observation from the actual guarded submission call. The
/// authenticated journal binds the route and result to the exact outbox.
/// This row grants no authority for finality, retries or spending.
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SubmissionAcknowledgment {
    pub command: Id,
    pub transaction: Id,
    pub candidate_sha256: Id,
    pub context: cec_abci::joint_head::Context,
    pub transport_pin_sha256: Id,
    pub disposition: SubmissionDisposition,
}

pub(crate) fn frame_key(command: &Id, output: usize, purpose: nd1::Purpose) -> Result<Vec<u8>> {
    if output >= cec_nam::note::OUTPUTS {
        return Err(WalletError::Artifact);
    }
    let mut k = key(FRAMES, command);
    k.extend([output as u8, purpose as u8]);
    Ok(k)
}

fn check_frame_shape(role: u8, purpose: nd1::Purpose, frame: &[u8]) -> Result<()> {
    if role == 3 {
        if purpose != nd1::Purpose::Delivery || !cec_crypto::pndr_escrow::valid_envelope(frame) {
            return Err(WalletError::Artifact);
        }
    } else {
        nd1::parse_frame(frame, purpose).map_err(|_| WalletError::Artifact)?;
    }
    Ok(())
}

fn send_local_state(records: [Zeroizing<Vec<u8>>; 5]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S17-NATIVE-STATE-v1\0");
    for raw in records {
        h.update((raw.len() as u64).to_be_bytes());
        h.update(raw.as_slice());
    }
    h.finalize().into()
}

impl WalletStore {
    /// Current-format preparations keep their exact owner consent joined to
    /// the retained plan. Native callers without workflow rows still bind
    /// policy through the same immutable intent commitment and outbox bytes.
    pub(crate) fn pndr_check_admission_workflow(
        &mut self,
        request: &SendRequestData,
    ) -> Result<()> {
        if request.admission.is_some_and(|policy| !policy.valid()) {
            return Err(WalletError::Artifact);
        }
        let operation = self.pndr_workflow_native_operation(request.command)?;
        if operation.is_none() && request.contribution.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        if let Some(operation) = operation {
            let quote = operation.delivery();
            // Normal Transfer has an independent native IPC local_command.
            // The retained owner reverse mapping joins the full native ID;
            // these two local command identifiers need not be equal.
            if operation.native_command != request.command
                || quote.admission != request.admission
                || operation.contribution() != request.contribution.as_ref()
            {
                return Err(WalletError::History);
            }
            // Supported historical approvals retain their existing checks;
            // new exact terms require the canonical consent commitment.
            if (request.admission.is_some() || quote.reviewed_changes.is_some())
                && crate::pndr_contact_runtime::digest_quote(quote)? != quote.quote_id
            {
                return Err(WalletError::History);
            }
            if let Some(reviewed) = &quote.reviewed_changes {
                operation.payment_quote()?;
                // Selection emits positive change in asset order. Compare the
                // actual prepared outputs before reserving or using this request.
                if reviewed.len() != request.changes.len()
                    || reviewed
                        .iter()
                        .zip(&request.changes)
                        .any(|(change, (asset, amount))| {
                            change.asset_hex != hex::encode(asset)
                                || change.amount != amount.to_string()
                        })
                {
                    return Err(WalletError::Request);
                }
            }
        }
        Ok(())
    }
    pub(crate) fn pndr_check_swap_workflow(&mut self, request: &SendRequestData) -> Result<()> {
        self.pndr_check_admission_workflow(request)?;
        use crate::pndr_send_contact::CheckedReceivingPolicy;
        let Some(plan) = &request.swap else {
            return Ok(());
        };
        let operation = self
            .pndr_workflow_native_operation(request.command)?
            .ok_or(WalletError::RecoveryGuarded)?;
        let original = operation.swap().ok_or(WalletError::History)?;
        let quote = &original.delivery;
        if operation.command != request.local_command
            || original.admission != plan.admission
            || plan.admission != request.admission
            || original.trade != plan.trade
            || original.branch != plan.branch
            || original.fee != request.fee
            || plan.fee != request.fee
            || original.preimage != plan.preimage
            || request.legs.len() != 1
            || quote.legs.len() != 1
            || quote.request_id.is_some()
            || !quote.memo.is_empty()
            || crate::pndr_contact_runtime::digest_quote(quote)? != quote.quote_id
        {
            return Err(WalletError::History);
        }
        let leg = &request.legs[0];
        let quoted = &quote.legs[0];
        let recipient_context =
            nd1::Context::decode(&leg.recipient.context).map_err(|_| WalletError::Artifact)?;
        let sender_context =
            nd1::Context::decode(&request.change_context).map_err(|_| WalletError::Artifact)?;
        for (context, role) in [(&recipient_context, 1), (&sender_context, 2)] {
            if context.role() != role
                || context.purpose() != nd1::Purpose::Delivery
                || quote.network_hex != hex::encode(context.network())
                || quote.config_hex != hex::encode(context.config())
                || quote.profile_hex != hex::encode(context.profile())
                || quote.genesis_hex != hex::encode(context.genesis())
            {
                return Err(WalletError::Network);
            }
        }
        let root: Id = hex::decode(&quoted.payment.root_hex)
            .map_err(|_| WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        let sender_root: Id = request
            .sender_policy
            .get(11..43)
            .ok_or(WalletError::Artifact)?
            .try_into()
            .map_err(|_| WalletError::Artifact)?;
        // The existing full signed-policy parser owns canonical fields and key
        // generations. Archive checks retain original validity; current service
        // time, directory floors and writer authority remain separate gates.
        let recipient = CheckedReceivingPolicy::verify_inner(
            &leg.recipient.policy,
            root,
            &recipient_context,
            request.checked_at,
            false,
            false,
        )?;
        let sender = CheckedReceivingPolicy::verify_inner(
            &request.sender_policy,
            sender_root,
            &sender_context,
            request.checked_at,
            false,
            false,
        )?;
        if quoted.payment.asset_hex != hex::encode(leg.asset)
            || quoted.payment.amount != leg.amount
            || quoted.policy_commitment_hex != hex::encode(recipient.policy_commitment())
            || quoted.bundle_generation != recipient.generation()
            || quote.sender_bundle_generation != sender.generation()
            || quoted.bundle_id_hex != hex::encode(recipient.bundle_id())
            || quote.sender_bundle_id_hex != hex::encode(sender.bundle_id())
            || quote.sender_policy_commitment_hex != hex::encode(sender.policy_commitment())
            || leg.recipient.key.as_slice() != recipient.delivery_key().as_slice()
            || leg.recipient.recovery_key.as_slice() != recipient.recovery_key().as_slice()
            || leg.recipient.until != recipient.valid_until()
            || leg.recipient.directory != recipient.directory_root()
            || leg.recipient.arrangement != recipient.arrangement_root()
            || leg.recipient.receiving_policy != recipient.policy_commitment()
            || leg.recipient.recovery_locator != recipient.locator()
            || request.sender_key.as_slice() != sender.delivery_key().as_slice()
            || request.sender_recovery_key.as_slice() != sender.recovery_key().as_slice()
            || request.sender_until != sender.valid_until()
            || request.sender_directory != sender.directory_root()
            || request.sender_arrangement != sender.arrangement_root()
            || request.sender_receiving_policy != sender.policy_commitment()
            || request.sender_recovery_locator != sender.locator()
        {
            return Err(WalletError::History);
        }
        Ok(())
    }
    /// Use the retained transaction-to-intent join already written with the
    /// candidate. A pending Confirm can never supply Reserve-only intent.
    pub(crate) fn pndr_exact_reserve_original(
        &mut self,
        target: &Id,
        target_bytes: &[u8],
        reserve_b64: &str,
    ) -> Result<bool> {
        let Some(native_command) = self.optional::<Id>(&key(b"p/credit-owner/", target))? else {
            return Ok(false);
        };
        let Some(operation) = self.pndr_workflow_native_operation(native_command)? else {
            return Ok(false);
        };
        if !operation.reserve_only() {
            return Ok(false);
        }
        let outbox = self.pndr_outbox(&native_command)?.ok_or(WalletError::History)?;
        if outbox.tx != *target || outbox.bytes != target_bytes {
            return Err(WalletError::History);
        }
        let evidence = self.pndr_fee_release_evidence(&native_command)?;
        Ok(evidence.as_ref().and_then(|row| row.reserve_b64.as_deref()) == Some(reserve_b64)
            && self.pndr_workflow_initial_protection(&native_command)?)
    }
    pub(crate) fn pndr_fee_release_evidence(
        &mut self,
        command: &Id,
    ) -> Result<Option<crate::pndr_api::FeeReleaseEvidence>> {
        let evidence: Option<crate::pndr_api::FeeReleaseEvidence> =
            self.optional(&key(b"p/nam-send-evidence/", command))?;
        if let Some(e) = &evidence {
            self.pndr_check_fee_release_evidence(command, e)?;
        }
        Ok(evidence)
    }
    pub(crate) fn pndr_check_fee_release_evidence(
        &mut self,
        command: &Id,
        e: &crate::pndr_api::FeeReleaseEvidence,
    ) -> Result<()> {
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        if !e.valid() || e.transaction_id_hex != hex::encode(outbox.tx) {
            return Err(WalletError::Artifact);
        }
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        if let Some(approval) = &request.contribution {
            let raw = cec_api::decode(
                e.group_b64.as_deref().ok_or(WalletError::Artifact)?,
                cec_core::conditional::MAX_GROUP_BYTES,
            )
            .map_err(|_| WalletError::Artifact)?;
            let group =
                cec_core::conditional::FeeGroup::decode(&raw).map_err(|_| WalletError::Artifact)?;
            let target = cec_api::decode(
                &approval.request.target_b64,
                cec_nam::operation::MAX_CANDIDATE,
            )
            .map_err(|_| WalletError::Artifact)?;
            let entry = group
                .additions
                .iter()
                .find(|a| a.binding.contribution == outbox.tx)
                .ok_or(WalletError::Artifact)?;
            let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
                .map_err(|_| WalletError::Artifact)?;
            let cec_nam::operation::Kind::FeeContribution {
                target: target_id,
                exclusion,
            } = candidate.body.kind
            else {
                return Err(WalletError::Artifact);
            };
            if group.target != target
                || group.reserve != approval.request.reserve()?
                || entry.payment != outbox.bytes
                || entry.binding.context != candidate.body.context.identity()
                || entry.binding.target != target_id
                || entry.binding.exclusion != exclusion
                || entry.binding.slot != approval.request.slot
            {
                return Err(WalletError::Artifact);
            }
        } else if request.reserve_only {
            if e.reserve_b64.is_none() || e.group_b64.is_some() {
                return Err(WalletError::Artifact);
            }
        } else {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_retain_fee_release_evidence(
        &mut self,
        command: Id,
        evidence: &crate::pndr_api::FeeReleaseEvidence,
    ) -> Result<()> {
        self.pndr_retain_release_result(command, Some(evidence), None)
    }
    pub(crate) fn pndr_submission_acknowledgment(
        &mut self,
        command: &Id,
        outbox: Option<&SignedOutboxData>,
    ) -> Result<Option<SubmissionAcknowledgment>> {
        let row = self.optional(&key(SUBMISSION_ACKNOWLEDGMENT, command))?;
        if let Some(row) = &row {
            self.pndr_check_submission_acknowledgment(
                command,
                row,
                outbox.ok_or(WalletError::Artifact)?,
            )?;
        }
        Ok(row)
    }
    fn pndr_check_submission_acknowledgment(
        &mut self,
        command: &Id,
        row: &SubmissionAcknowledgment,
        outbox: &SignedOutboxData,
    ) -> Result<()> {
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let pin: Vec<u8> = self.required(PRIVATE_TRANSPORT_PIN)?;
        let metadata = self.metadata()?;
        let binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
        let correct_disposition = match row.disposition {
            SubmissionDisposition::PaymentAdmitted => {
                !request.reserve_only && request.contribution.is_none()
            }
            SubmissionDisposition::FeeContributionSubmitted => request
                .contribution
                .as_ref()
                .is_some_and(|approval| !approval.request.certify_only),
        };
        if row.command != *command
            || outbox.command != *command
            || row.transaction != outbox.tx
            || row.candidate_sha256 != <Id>::from(Sha256::digest(&outbox.bytes))
            || row.context.network != metadata.network
            || row.context.config != binding.config
            || row.context.genesis != binding.genesis
            || row.context.profile != metadata.profile
            || pin.is_empty()
            || pin.len() > 64 * 1024
            || row.transport_pin_sha256 != <Id>::from(Sha256::digest(&pin))
            || !correct_disposition
        {
            return Err(WalletError::Artifact);
        }
        Ok(())
    }
    pub(crate) fn pndr_retain_release_result(
        &mut self,
        command: Id,
        evidence: Option<&crate::pndr_api::FeeReleaseEvidence>,
        acknowledgment: Option<&SubmissionAcknowledgment>,
    ) -> Result<()> {
        self.check_native_writable()?;
        let mut batch = self.batch();
        if let Some(evidence) = evidence {
            self.pndr_check_fee_release_evidence(&command, evidence)?;
            let key = key(b"p/nam-send-evidence/", &command);
            match self.optional::<crate::pndr_api::FeeReleaseEvidence>(&key)? {
                Some(old) if old != *evidence => return Err(WalletError::History),
                Some(_) => (),
                None => batch.retained(key, evidence)?,
            }
        }
        if let Some(row) = acknowledgment {
            if (row.disposition == SubmissionDisposition::FeeContributionSubmitted)
                != evidence.is_some()
            {
                return Err(WalletError::Artifact);
            }
            let outbox = self.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
            self.pndr_check_submission_acknowledgment(&command, row, &outbox)?;
            let key = key(SUBMISSION_ACKNOWLEDGMENT, &command);
            match self.optional::<SubmissionAcknowledgment>(&key)? {
                Some(old) if old != *row => return Err(WalletError::History),
                Some(_) => (),
                None => batch.retained(key, row)?,
            }
        }
        if batch.retained.is_empty() {
            return Ok(());
        }
        self.commit(batch)
    }
    /// Enumerate the recovered journal itself. A restorer is not supplied the
    /// lost device's command identifiers as an out-of-band recovery input.
    pub(crate) fn pndr_send_commands(&mut self, limit: usize) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        if limit == 0 || limit > 256 {
            return Err(WalletError::Limit);
        }
        let mut cursor = None;
        let mut commands = Vec::new();
        loop {
            let page =
                self.engine
                    .prefix(REQUEST, cursor.as_ref(), 32, indexed_store::MAX_PAGE_BYTES)?;
            for (k, raw) in page.rows {
                let request: SendRequestData = decode(&raw)?;
                if k != key(REQUEST, &request.command) {
                    return Err(WalletError::Artifact);
                }
                commands.push(request.command);
                if commands.len() > limit {
                    return Err(WalletError::Limit);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(commands);
            }
        }
    }
    pub(crate) fn pndr_send_request(&mut self, command: &Id) -> Result<Option<SendRequestData>> {
        self.ensure_committed()?;
        self.optional(&key(REQUEST, command))
    }
    pub(crate) fn pndr_reserve_send(
        &mut self,
        intent: IntentData,
        request: &SendRequestData,
        receipt_limit: u64,
    ) -> Result<IntentData> {
        self.pndr_check_swap_workflow(request)?;
        if request
            .supply
            .as_ref()
            .is_some_and(|s| !s.valid() || s.delivery.admission != request.admission)
            || request
                .contribution
                .as_ref()
                .is_some_and(|s| !s.valid() || s.delivery.admission != request.admission)
            || (request.supply.is_some() && request.contribution.is_some())
            || (request.swap.is_some()
                && (request.supply.is_some()
                    || request.contribution.is_some()
                    || request.reserve_only))
            || (request.reserve_only
                && (request.supply.is_some() || request.contribution.is_some()))
            || request.command != intent.id
            || request.local_command == [0; 16]
            || !request.matches_intent(&intent)?
            || (request.legs.is_empty()
                && request.supply.is_none()
                && request.contribution.is_none())
            || intent.receiver.len() != 32
            || request.changes.len() + request.legs.len() > cec_nam::note::OUTPUTS
            || request.changes.iter().any(|(_, amount)| *amount == 0)
            || request.sender_policy.len() != cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
            || request.change_context.len() != nd1::INFO_LEN
            || request.sender_key.len() != 1216
            || request.sender_recovery_key.len() != 1216
            || request.legs.iter().any(|l| {
                l.amount == 0
                    || l.recipient.policy.len() != cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
                    || l.recipient.context.len() != nd1::INFO_LEN
                    || l.recipient.key.len() != 1216
                    || l.recipient.recovery_key.len() != 1216
            })
            || request.memo.len() > 512
            || request.completion_reserve < 32768
        {
            return Err(WalletError::Artifact);
        }
        let encoded = encode(request).inspect_err(|error| {
            eprintln!("PNDR_PREPARE stage=ENCODE_SEND_REQUEST class={error}");
        })?;
        self.reserve_intent_with_extra(
            intent,
            receipt_limit,
            Some((key(REQUEST, &request.command), encoded)),
        )
    }
    pub(crate) fn pndr_outbox(&mut self, command: &Id) -> Result<Option<SignedOutboxData>> {
        self.ensure_committed()?;
        let row: Option<SignedOutboxData> = self.optional(&key(OUTBOX, command))?;
        if let Some(row) = &row {
            self.pndr_validate_outbox_row(command, row)?;
        }
        Ok(row)
    }
    #[cfg(test)]
    pub(crate) fn pndr_test_validate_outbox_row(
        &mut self,
        command: &Id,
        row: &SignedOutboxData,
    ) -> Result<()> {
        self.pndr_validate_outbox_row(command, row)
    }
    fn pndr_validate_outbox_row(&mut self, command: &Id, row: &SignedOutboxData) -> Result<()> {
        let parsed =
            cec_nam::operation::Candidate::decode(&row.bytes).map_err(|_| WalletError::Artifact)?;
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(command)?;
        self.pndr_check_swap_workflow(&request)?;
        if !request.matches_intent(&intent)?
            || row.command != *command
            || parsed.identity().map_err(|_| WalletError::Artifact)? != row.tx
            || parsed.body.kind != request.kind()?
            || parsed.body.admission != crate::wallet_admission(request.admission)
            || parsed.body.context.proof != self.metadata.profile
            || parsed.body.fee != request.fee
            || row.outputs.len() != request.changes.len() + request.legs.len()
            || parsed.body.outputs.len() != row.outputs.len()
        {
            return Err(WalletError::Artifact);
        }
        if let Some(supply) = &request.supply {
            let signer: Id = hex::decode(&supply.signer_hex)
                .map_err(|_| WalletError::Artifact)?
                .try_into()
                .map_err(|_| WalletError::Artifact)?;
            parsed
                .check_signature(&parsed.body.context, signer)
                .map_err(|_| WalletError::Artifact)?;
        }
        let selected = request.candidate_scope(&intent)?;
        if parsed
            .body
            .nullifiers
            .iter()
            .map(|n| n.bytes())
            .collect::<Vec<_>>()
            != selected
        {
            return Err(WalletError::Artifact);
        }
        let sender = crate::nam_owner_from_seed(&self.metadata.seed)?;
        let swap_trade = request
            .swap
            .as_ref()
            .map(|plan| self.check_swap_reservation(&intent, plan))
            .transpose()?;
        if let (Some(plan), Some(trade)) = (&request.swap, &swap_trade) {
            plan.check_candidate(trade, &intent, &parsed)?;
        }
        let request_binding = self.pndr_request_binding(*command)?;
        for (index, output) in row.outputs.iter().enumerate() {
            if index == 0 && request.swap.as_ref().is_some_and(|s| s.branch == 1) {
                let trade = swap_trade.as_ref().ok_or(WalletError::Artifact)?;
                let (_, escrow) = trade.restore(&trade.native, sender)?;
                let leg = request.legs.first().ok_or(WalletError::Artifact)?;
                let c = nd1::Context::decode(&leg.recipient.context)
                    .map_err(|_| WalletError::Artifact)?;
                let association = cec_nam::private::Association {
                    recipient: leg.recipient.owner()?,
                    delivery_key: nd1::key_id(&leg.recipient.key)
                        .map_err(|_| WalletError::Artifact)?,
                    recovery_key: nd1::key_id(&leg.recipient.recovery_key)
                        .map_err(|_| WalletError::Artifact)?,
                    generation: c.generation(),
                    purpose: cec_nam::private::KeyPurpose::Delivery,
                };
                cec_crypto::pndr_escrow::ParticipantPackage::decode_checked(
                    &output.payload,
                    escrow.intent(),
                    escrow.commitment().map_err(|_| WalletError::Artifact)?,
                    escrow.consumption().map_err(|_| WalletError::Artifact)?,
                    row.tx,
                    0,
                    &association,
                )
                .map_err(|_| WalletError::Artifact)?;
                if output.role != 3
                    || output.leg != Some(0)
                    || parsed.body.outputs[0].bytes() != trade.escrow
                {
                    return Err(WalletError::Artifact);
                }
                continue;
            }
            let p = cec_nam::private::Payload::decode(&output.payload)
                .map_err(|_| WalletError::Artifact)?;
            if let Some(plan) = &request.swap {
                let original = plan
                    .ordinary_outputs()?
                    .into_iter()
                    .find(|(i, _)| usize::from(*i) == index)
                    .ok_or(WalletError::Artifact)?
                    .1;
                if original != p.opening {
                    return Err(WalletError::Artifact);
                }
            }
            let (asset, amount, owner, role, context_raw, delivery_key, recovery_key, expected_leg) =
                if index < request.legs.len() {
                    let leg = &request.legs[index];
                    let owner = leg.recipient.owner()?;
                    (
                        leg.asset,
                        leg.amount,
                        owner,
                        1,
                        &leg.recipient.context,
                        &leg.recipient.key,
                        &leg.recipient.recovery_key,
                        Some(index),
                    )
                } else {
                    let (asset, amount) = request.changes[index - request.legs.len()];
                    (
                        asset,
                        amount,
                        sender,
                        2,
                        &request.change_context,
                        &request.sender_key,
                        &request.sender_recovery_key,
                        None,
                    )
                };
            let c = nd1::Context::decode(context_raw).map_err(|_| WalletError::Artifact)?;
            let expected_delivery = nd1::key_id(delivery_key).map_err(|_| WalletError::Artifact)?;
            let expected_recovery = nd1::key_id(recovery_key).map_err(|_| WalletError::Artifact)?;
            let expected_request = if index == 0 {
                request_binding.as_ref().map(|(association, _)| association)
            } else {
                None
            };
            if p.request.as_ref() != expected_request {
                return Err(WalletError::Artifact);
            }
            if let Some((_, terms)) = request_binding.as_ref().filter(|_| index == 0) {
                if terms.asset != asset || terms.amount != amount || terms.destination != owner {
                    return Err(WalletError::Artifact);
                }
            }
            if p.transaction != row.tx
                || p.output_index as usize != index
                || p.context != parsed.body.context.identity()
                || p.opening.asset != asset
                || p.opening.amount != amount
                || p.opening.owner.bytes() != owner
                || p.opening.commitment().map_err(|_| WalletError::Artifact)?
                    != parsed.body.outputs[index]
                || output.role != role
                || output.leg != expected_leg
                || c.role() != role
                || p.association.delivery_key != expected_delivery
                || p.association.recovery_key != expected_recovery
                || p.association.recipient != p.opening.owner.bytes()
                || p.association.generation != c.generation()
                || p.association.purpose != cec_nam::private::KeyPurpose::Delivery
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(())
    }

    /// Called only with native checked construction. One selected batch installs
    /// native operation/locks and the complete private capture together.
    pub(crate) fn pndr_finish_send(
        &mut self,
        row: &SignedOutboxData,
        scope: Vec<Id>,
    ) -> Result<()> {
        self.pndr_validate_outbox_row(&row.command, row)?;
        let request = self
            .pndr_send_request(&row.command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(&row.command)?;
        if !request.matches_intent(&intent)? {
            return Err(WalletError::Artifact);
        }
        if let Some(old) = self.pndr_outbox(&row.command)? {
            return if encode(&old)?.as_slice() == encode(row)?.as_slice() {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
        for nf in &intent.inputs {
            if self.lock_data(nf)?.is_none_or(|l| l.original != intent.id) {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.retain_operation_with_extra(
            row.tx,
            &row.bytes,
            &intent.inputs,
            scope,
            row.command,
            Some((key(OUTBOX, &row.command), encode(row)?)),
        )?;
        Ok(())
    }
    pub(crate) fn pndr_frame(
        &mut self,
        command: &Id,
        output: usize,
        purpose: nd1::Purpose,
    ) -> Result<Option<Vec<u8>>> {
        self.ensure_committed()?;
        let k = frame_key(command, output, purpose)?;
        let frame: Option<Vec<u8>> = self.optional(&k)?;
        if let Some(frame) = &frame {
            self.pndr_check_frame_shape(command, output, purpose, frame)?;
        }
        Ok(frame)
    }
    pub(crate) fn pndr_check_frame_shape(
        &mut self,
        command: &Id,
        output: usize,
        purpose: nd1::Purpose,
        frame: &[u8],
    ) -> Result<()> {
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        let retained = outbox.outputs.get(output).ok_or(WalletError::Artifact)?;
        check_frame_shape(retained.role, purpose, frame)
    }
    pub(crate) fn pndr_frames(&mut self, command: &Id) -> Result<Option<Vec<DeliveryFrames>>> {
        let Some(outbox) = self.pndr_outbox(command)? else {
            return Ok(None);
        };
        let mut rows = Vec::with_capacity(outbox.outputs.len());
        for i in 0..outbox.outputs.len() {
            let Some(note) = self.pndr_frame(command, i, nd1::Purpose::Delivery)? else {
                return Ok(None);
            };
            rows.push(DeliveryFrames { note });
        }
        Ok(Some(rows))
    }
    pub(crate) fn pndr_retain_frame(
        &mut self,
        command: Id,
        output: usize,
        purpose: nd1::Purpose,
        frame: &[u8],
    ) -> Result<()> {
        let outbox = self.pndr_outbox(&command)?.ok_or(WalletError::Artifact)?;
        if output >= outbox.outputs.len() {
            return Err(WalletError::Artifact);
        }
        self.pndr_check_frame_shape(&command, output, purpose, frame)?;
        if let Some(old) = self.pndr_frame(&command, output, purpose)? {
            return if old == frame {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
        let k = frame_key(&command, output, purpose)?;
        let mut batch = self.batch();
        batch.retained(k, &frame)?;
        self.commit(batch)
    }
    pub(crate) fn pndr_recovered_exposure(
        &mut self,
        command: &Id,
        native: &cec_abci::pndr_publication::Authority,
    ) -> Result<ExposureObservation> {
        let row = self
            .pndr_outbox(command)?
            .ok_or(WalletError::UnknownOperation)?;
        let candidate: Id = Sha256::digest(&row.bytes).into();
        let local_state = self.pndr_send_local_state(command)?;
        let decisions = native
            .lookup_escapes(*command, candidate)
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if decisions.len() > 16 {
            return Err(WalletError::Limit);
        }
        for decision in &decisions {
            if decision.intent().command != *command
                || decision.intent().candidate != candidate
                || decision.intent().local_state != local_state
            {
                return Err(WalletError::Artifact);
            }
        }
        Ok(if decisions.is_empty() {
            ExposureObservation::Unknown
        } else {
            ExposureObservation::AuthenticatedPossible {
                decisions: decisions.len(),
            }
        })
    }
    pub(crate) fn pndr_send_local_state(&mut self, command: &Id) -> Result<Id> {
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(command)?;
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        let frames = self.pndr_frames(command)?.ok_or(WalletError::Artifact)?;
        let records = [
            encode(&request)?,
            encode(&intent)?,
            encode(&outbox)?,
            encode(&frames)?,
            self.financial_metadata_bytes()?,
        ];
        Ok(send_local_state(records))
    }
    /// Capture one immutable protection binding, with fresh live selection
    /// checks at both edges. Nothing is retained across captures or jobs.
    pub(crate) fn pndr_send_protection_snapshot(
        &mut self,
        command: &Id,
    ) -> Result<(Id, Id, Id, u64)> {
        self.ensure_committed()?;
        if let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()? {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            let result = frozen.pndr_send_protection_data(&context, wallet, command);
            self.engine
                .check_selected_send_audit(selected, generation, &context, wallet)?;
            let (candidate, local_state) = result?;
            return Ok((candidate, local_state, selected, generation));
        }
        // Historical/component and unselected readers keep the original path;
        // only a genuine selected reader may consolidate live observations.
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        let local_state = self.pndr_send_local_state(command)?;
        let selected = self
            .joint_head()?
            .selection_hash()
            .map_err(|_| WalletError::History)?;
        Ok((
            Sha256::digest(&outbox.bytes).into(),
            local_state,
            selected,
            self.generation(),
        ))
    }
    // Called only on the immutable DATA reader below. Validate the full outbox
    // once and reuse its checked output roles for each required delivery frame.
    fn pndr_send_protection_rows(&mut self, command: &Id) -> Result<(Id, Id)> {
        let request = self
            .pndr_send_request(command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.intent_data(command)?;
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        let mut frames = Vec::with_capacity(outbox.outputs.len());
        for (index, output) in outbox.outputs.iter().enumerate() {
            let frame_key = frame_key(command, index, nd1::Purpose::Delivery)?;
            let note: Vec<u8> = self.required(&frame_key)?;
            check_frame_shape(output.role, nd1::Purpose::Delivery, &note)?;
            frames.push(DeliveryFrames { note });
        }
        let local_state = send_local_state([
            encode(&request)?,
            encode(&intent)?,
            encode(&outbox)?,
            encode(&frames)?,
            self.financial_metadata_bytes()?,
        ]);
        Ok((Sha256::digest(&outbox.bytes).into(), local_state))
    }
    pub(crate) fn audit_pndr_send(&mut self) -> Result<()> {
        if !self.synchronizing()
            && let Some((frozen, context, wallet)) = self.engine.prepare_selected_send_audit()?
        {
            let selected = frozen.selection_hash();
            let generation = frozen.generation();
            frozen.audit_pndr_send(&context, wallet)?;
            return self
                .engine
                .check_selected_send_audit(selected, generation, &context, wallet);
        }
        self.audit_pndr_send_rows()
    }
    // Keep every original row validation on the same immutable reader. In
    // particular, outbox/operation/frame helpers still validate their nested
    // bindings; only repeated live provider observations are removed.
    fn audit_pndr_send_rows(&mut self) -> Result<()> {
        self.audit_nam_authorities()?;
        let mut cursor = None;
        loop {
            let page =
                self.engine
                    .prefix(REQUEST, cursor.as_ref(), 32, indexed_store::MAX_PAGE_BYTES)?;
            for (k, raw) in page.rows {
                let request: SendRequestData = decode(&raw)?;
                if k != key(REQUEST, &request.command) {
                    return Err(WalletError::Artifact);
                }
                let intent = self.intent_data(&request.command)?;
                self.pndr_check_swap_workflow(&request)?;
                if !request.matches_intent(&intent)? || request.memo.len() > 512 {
                    return Err(WalletError::Artifact);
                }
                if let Some(row) = self.pndr_outbox(&request.command)? {
                    let op = self.operation(&row.tx)?.ok_or(WalletError::Artifact)?;
                    if op.owned_real_inputs != intent.inputs
                        || !self.blob_equals(&op.bytes, &row.bytes)?
                    {
                        return Err(WalletError::Artifact);
                    }
                    let state = self.state_data(&row.tx)?.ok_or(WalletError::Artifact)?;
                    if !matches!(
                        state.state,
                        CurrentState::Checkpointed | CurrentState::ConditionalRetired
                    ) {
                        for nf in &intent.inputs {
                            if self.lock_data(nf)?.is_none_or(|l| l.original != row.tx) {
                                return Err(WalletError::RecoveryGuarded);
                            }
                        }
                    }
                    if state.state == CurrentState::ConditionalRetired {
                        let terminal = self
                            .conditional_retirement(request.command)?
                            .ok_or(WalletError::History)?;
                        let approval = request.contribution.as_ref().ok_or(WalletError::History)?;
                        if approval
                            .request
                            .target()?
                            .identity()
                            .map_err(|_| WalletError::History)?
                            != terminal.target
                        {
                            return Err(WalletError::History);
                        }
                    }
                    self.pndr_frames(&request.command)?;
                    self.pndr_fee_release_evidence(&request.command)?;
                } else {
                    if self.prepared_conditional_retired_binding(request.command)? {
                        continue;
                    }
                    for nf in &intent.inputs {
                        if self.lock_data(nf)?.is_none_or(|l| l.original != intent.id) {
                            return Err(WalletError::RecoveryGuarded);
                        }
                    }
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let mut cursor = None;
        loop {
            let page = self.engine.prefix(
                SUBMISSION_ACKNOWLEDGMENT,
                cursor.as_ref(),
                32,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (key, raw) in page.rows {
                let command = key
                    .strip_prefix(SUBMISSION_ACKNOWLEDGMENT)
                    .and_then(|suffix| <&Id>::try_from(suffix).ok())
                    .ok_or(WalletError::Artifact)?;
                let row: SubmissionAcknowledgment = decode(&raw)?;
                let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
                self.pndr_check_submission_acknowledgment(command, &row, &outbox)?;
                if row.disposition == SubmissionDisposition::FeeContributionSubmitted
                    && self.pndr_fee_release_evidence(command)?.is_none()
                {
                    return Err(WalletError::Artifact);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(());
            }
        }
    }
}

// This is the send audit only, not the full publication-candidate audit (which
// itself calls audit_pndr_send). The existing constructor refuses writer DATA.
pub(crate) fn audit_pndr_send_data(
    reader: IndexedStore,
    expected: &cec_abci::joint_head::Context,
) -> Result<()> {
    let mut data = pndr_recovery::retained_projection_store(reader)?;
    let metadata = &data.metadata;
    let binding = metadata.binding.as_ref().ok_or(WalletError::Network)?;
    if metadata.network != expected.network
        || metadata.profile != expected.profile
        || binding.config != expected.config
        || binding.genesis != expected.genesis
    {
        return Err(WalletError::Network);
    }
    data.audit_pndr_send_rows()
}

pub(crate) fn pndr_send_protection_data(
    reader: IndexedStore,
    expected: &cec_abci::joint_head::Context,
    command: &Id,
) -> Result<(Id, Id)> {
    let mut data = pndr_recovery::retained_projection_store(reader)?;
    data.check_workflow_audit_context(expected)?;
    data.pndr_send_protection_rows(command)
}

impl Drop for SignedOutboxData {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.bytes.zeroize();
        self.outputs.clear();
    }
}
impl Drop for DeliveryFrames {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.note.zeroize();
    }
}

#[cfg(test)]
mod audit_tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    type Rows = Vec<(Vec<u8>, Vec<u8>)>;

    // Reuse the existing encrypted workflow DATA fixture. Add a real signature
    // for an inputless rotation, plus a second unsigned retained command. This
    // grants no replay, monetary acceptance, writer or publication authority.
    fn signed_rotation_data() -> (Metadata, cec_abci::joint_head::Context, Id, Rows, Id, Id) {
        let (directory, mut data, context, wallet) =
            pndr_workflow_store::tests::recovery_audit_snapshot(true);
        let command = data.pndr_send_commands(1).unwrap()[0];
        let old_command = [77; 32];
        let mut request = data.pndr_send_request(&command).unwrap().unwrap();
        let mut intent = data.intent_data(&command).unwrap();
        let signing = SigningKey::from_bytes(&[44; 32]);
        let signer = signing.verifying_key().to_bytes();
        request.supply.as_mut().unwrap().signer_hex = hex::encode(signer);
        intent.receiver = request.intent_commitment().unwrap().to_vec();
        let mut candidate = cec_nam::operation::Candidate {
            body: cec_nam::operation::Body {
                context: cec_nam::operation::Context {
                    bootstrap: context.network,
                    genesis: context.genesis,
                    proof: context.profile,
                    policy: context.config,
                },
                root: cec_nam::note::FieldBytes::new([0; 32]).unwrap(),
                nullifiers: Vec::new(),
                outputs: Vec::new(),
                fee: 0,
                admission: cec_nam::operation::AdmissionPolicy::HistoricalNam2,
                kind: request.kind().unwrap(),
            },
            proof: Vec::new(),
            signature: None,
        };
        candidate.signature = Some(
            signing
                .sign(&candidate.authorization_message().unwrap())
                .to_bytes(),
        );
        candidate
            .check_signature(&candidate.body.context, signer)
            .unwrap();
        let outbox = SignedOutboxData {
            command,
            tx: candidate.identity().unwrap(),
            bytes: candidate.encode().unwrap(),
            outputs: Vec::new(),
            exposure: ExposurePresumption::PotentialExternalExposure,
        };
        let blob = BlobRef {
            id: [78; 32],
            length: outbox.bytes.len() as u64,
            chunks: 1,
            digest: Sha256::digest(&outbox.bytes).into(),
        };
        let operation = OperationRecord {
            tx: outbox.tx,
            bytes: blob.clone(),
            owned_real_inputs: Vec::new(),
            candidate_scope: Vec::new(),
            sequence: 1,
        };
        let mut rows = vec![
            (key(REQUEST, &command), encode(&request).unwrap().to_vec()),
            (
                key(b"p/intent/", &command),
                encode(&intent).unwrap().to_vec(),
            ),
            (key(OUTBOX, &command), encode(&outbox).unwrap().to_vec()),
            (
                key(b"p/op/", &outbox.tx),
                encode(&operation).unwrap().to_vec(),
            ),
            (key(b"p/blob/", &blob.id), encode(&blob).unwrap().to_vec()),
            (chunk_key(&blob.id, 0), outbox.bytes.clone()),
            (
                state_key(&outbox.tx).unwrap().as_bytes().to_vec(),
                encode(&StateData {
                    state: CurrentState::Pending,
                    latest_event: 0,
                })
                .unwrap()
                .to_vec(),
            ),
        ];
        request.command = old_command;
        intent.id = old_command;
        intent.sequence = 2;
        rows.push((
            key(REQUEST, &old_command),
            encode(&request).unwrap().to_vec(),
        ));
        rows.push((
            key(b"p/intent/", &old_command),
            encode(&intent).unwrap().to_vec(),
        ));
        let mut metadata = data.metadata.clone();
        metadata.intent_count = 2;
        metadata.operation_count = 1;
        drop(data);
        std::fs::remove_dir_all(directory).unwrap();
        (metadata, context, wallet, rows, command, old_command)
    }

    fn audit_rows(
        metadata: &Metadata,
        context: &cec_abci::joint_head::Context,
        wallet: Id,
        rows: Rows,
    ) -> Result<()> {
        let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
            encode(metadata).unwrap().to_vec(),
            wallet,
            Sha256::digest(serde_json::to_vec(context).unwrap()).into(),
            rows,
        );
        let mut data = pndr_recovery::retained_projection_store(engine).unwrap();
        let original = data.audit_pndr_send_rows();
        let result = indexed_store::tests::send_audit_frozen_snapshot(data.engine)
            .audit_pndr_send(context, wallet);
        match (&original, &result) {
            (Ok(()), Ok(())) => (),
            (Err(a), Err(b)) => {
                assert_eq!(std::mem::discriminant(a), std::mem::discriminant(b));
            }
            _ => panic!("immutable and original send row audits disagree"),
        }
        std::fs::remove_dir_all(directory).unwrap();
        result
    }

    #[test]
    fn submission_acknowledgment_is_bound_to_exact_original_and_transport() {
        let (metadata, context, wallet, mut rows, command, older_command) = signed_rotation_data();
        let outbox: SignedOutboxData = decode(
            &rows
                .iter()
                .find(|(k, _)| *k == key(OUTBOX, &command))
                .unwrap()
                .1,
        )
        .unwrap();
        let pin = b"test transport selection".to_vec();
        rows.push((
            PRIVATE_TRANSPORT_PIN.to_vec(),
            encode(&pin).unwrap().to_vec(),
        ));
        audit_rows(&metadata, &context, wallet, rows.clone()).unwrap();
        let acknowledgment = SubmissionAcknowledgment {
            command,
            transaction: outbox.tx,
            candidate_sha256: Sha256::digest(&outbox.bytes).into(),
            context: context.clone(),
            transport_pin_sha256: Sha256::digest(&pin).into(),
            disposition: SubmissionDisposition::PaymentAdmitted,
        };
        let with_acknowledgment = |key_command, acknowledgment: &SubmissionAcknowledgment| {
            let mut data = rows.clone();
            data.push((
                key(SUBMISSION_ACKNOWLEDGMENT, &key_command),
                encode(acknowledgment).unwrap().to_vec(),
            ));
            data
        };
        audit_rows(
            &metadata,
            &context,
            wallet,
            with_acknowledgment(command, &acknowledgment),
        )
        .unwrap();
        assert!(
            audit_rows(
                &metadata,
                &context,
                wallet,
                with_acknowledgment(older_command, &acknowledgment),
            )
            .is_err()
        );
        for changed in [
            SubmissionAcknowledgment {
                transaction: [0; 32],
                ..acknowledgment.clone()
            },
            SubmissionAcknowledgment {
                candidate_sha256: [0; 32],
                ..acknowledgment.clone()
            },
            SubmissionAcknowledgment {
                transport_pin_sha256: [0; 32],
                ..acknowledgment.clone()
            },
            SubmissionAcknowledgment {
                context: cec_abci::joint_head::Context {
                    genesis: [0; 32],
                    ..context.clone()
                },
                ..acknowledgment.clone()
            },
            SubmissionAcknowledgment {
                disposition: SubmissionDisposition::FeeContributionSubmitted,
                ..acknowledgment.clone()
            },
        ] {
            assert!(
                audit_rows(
                    &metadata,
                    &context,
                    wallet,
                    with_acknowledgment(command, &changed),
                )
                .is_err()
            );
        }
    }

    #[test]
    fn reconciliation_page_preserves_signed_rows_and_snapshot_refusals() {
        let (metadata, context, wallet, mut rows, command, _) = signed_rotation_data();
        let request: SendRequestData = decode(
            &rows
                .iter()
                .find(|(key, _)| *key == super::key(REQUEST, &command))
                .unwrap()
                .1,
        )
        .unwrap();
        rows.extend(pndr_workflow_store::tests::reconciliation_operation_rows(
            &request,
        ));
        let snapshot = |rows| {
            let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
                encode(&metadata).unwrap().to_vec(),
                wallet,
                Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
                rows,
            );
            (
                directory,
                pndr_recovery::retained_projection_store(engine).unwrap(),
            )
        };
        let (directory, mut data) = snapshot(rows.clone());
        let operations = data.pndr_workflow_operations(None, 32).unwrap();
        assert_eq!(operations.len(), 1);
        let expected_operation = operations[0].clone();
        let expected_tx = data.pndr_outbox(&command).unwrap().unwrap().tx;
        let grouped = data.pndr_workflow_reconciliation_page(None, 32).unwrap();
        assert_eq!(grouped.len(), 1);
        assert!(grouped[0].operation == expected_operation);
        assert_eq!(grouped[0].pending_tx, Some(expected_tx));
        assert!(data.work().ciphertext_read < 1_000_000);
        let frozen = indexed_store::tests::send_audit_frozen_snapshot(data.engine);
        let grouped = frozen
            .workflow_reconciliation_page(&context, wallet, None, 32)
            .unwrap();
        assert_eq!(grouped.len(), 1);
        assert!(grouped[0].operation == expected_operation);
        assert_eq!(grouped[0].pending_tx, Some(expected_tx));
        std::fs::remove_dir_all(directory).unwrap();

        let mut checkpointed = rows.clone();
        let raw = &mut checkpointed
            .iter_mut()
            .find(|(key, _)| *key == state_key(&expected_tx).unwrap().as_bytes())
            .unwrap()
            .1;
        *raw = encode(&StateData {
            state: CurrentState::Checkpointed,
            latest_event: 0,
        })
        .unwrap()
        .to_vec();
        let (directory, mut data) = snapshot(checkpointed);
        assert_eq!(
            data.pndr_workflow_reconciliation_page(None, 32).unwrap()[0].pending_tx,
            None
        );
        assert!(
            data.pndr_workflow_reconciliation_page(Some(expected_operation.command), 32)
                .unwrap()
                .is_empty()
        );
        assert!(matches!(
            data.pndr_workflow_reconciliation_page(None, 33),
            Err(WalletError::Limit)
        ));
        drop(data);
        std::fs::remove_dir_all(directory).unwrap();

        let mut changed = rows.clone();
        let raw = &mut changed
            .iter_mut()
            .find(|(key, _)| *key == super::key(OUTBOX, &command))
            .unwrap()
            .1;
        let mut outbox: SignedOutboxData = decode(raw).unwrap();
        let mut candidate = cec_nam::operation::Candidate::decode(&outbox.bytes).unwrap();
        candidate.signature.as_mut().unwrap()[0] ^= 1;
        outbox.bytes = candidate.encode().unwrap();
        outbox.tx = candidate.identity().unwrap();
        *raw = encode(&outbox).unwrap().to_vec();
        let (directory, data) = snapshot(changed);
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .workflow_reconciliation_page(&context, wallet, None, 32),
            Err(WalletError::Artifact)
        ));
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, data) = snapshot(rows.clone());
        let mut crossed = context.clone();
        crossed.genesis[0] ^= 1;
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .workflow_reconciliation_page(&crossed, wallet, None, 32),
            Err(WalletError::Network)
        ));
        std::fs::remove_dir_all(directory).unwrap();
        let (directory, data) = snapshot(rows);
        for entry in std::fs::read_dir(directory.join("objects")).unwrap() {
            let path = entry.unwrap().path();
            let mut bytes = std::fs::read(&path).unwrap();
            bytes[0] ^= 1;
            std::fs::write(path, bytes).unwrap();
        }
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .workflow_reconciliation_page(&context, wallet, None, 32),
            Err(WalletError::Artifact)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn protection_snapshot_matches_scalar_state_and_preserves_signed_data_refusals() {
        let (metadata, context, wallet, rows, command, _) = signed_rotation_data();
        let snapshot = |rows| {
            let (directory, engine) = indexed_store::tests::workflow_audit_snapshot(
                encode(&metadata).unwrap().to_vec(),
                wallet,
                Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
                rows,
            );
            (
                directory,
                pndr_recovery::retained_projection_store(engine).unwrap(),
            )
        };
        let (directory, mut data) = snapshot(rows.clone());
        let before = data.work().ciphertext_read;
        let outbox = data.pndr_outbox(&command).unwrap().unwrap();
        let expected = (
            <Id>::from(Sha256::digest(&outbox.bytes)),
            data.pndr_send_local_state(&command).unwrap(),
        );
        let scalar_bytes = data.work().ciphertext_read - before;
        let before = data.work().ciphertext_read;
        assert_eq!(data.pndr_send_protection_rows(&command).unwrap(), expected);
        let grouped_bytes = data.work().ciphertext_read - before;
        assert!(grouped_bytes < scalar_bytes);
        eprintln!(
            "PNDR_PROTECTION_SNAPSHOT_DATA scalar_ciphertext_bytes={scalar_bytes} grouped_ciphertext_bytes={grouped_bytes}"
        );
        assert_eq!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .pndr_send_protection_data(&context, wallet, &command)
                .unwrap(),
            expected
        );
        std::fs::remove_dir_all(directory).unwrap();

        // Rebind the candidate identity after changing its real signature so
        // the ordinary cryptographic outbox validation must catch the change.
        let mut changed = rows.clone();
        let raw = &mut changed
            .iter_mut()
            .find(|(row, _)| *row == key(OUTBOX, &command))
            .unwrap()
            .1;
        let mut outbox: SignedOutboxData = decode(raw).unwrap();
        let mut candidate = cec_nam::operation::Candidate::decode(&outbox.bytes).unwrap();
        candidate.signature.as_mut().unwrap()[0] ^= 1;
        outbox.bytes = candidate.encode().unwrap();
        outbox.tx = candidate.identity().unwrap();
        *raw = encode(&outbox).unwrap().to_vec();
        let (directory, data) = snapshot(changed);
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .pndr_send_protection_data(&context, wallet, &command),
            Err(WalletError::Artifact)
        ));
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, data) = snapshot(rows.clone());
        let mut crossed = context.clone();
        crossed.genesis[0] ^= 1;
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .pndr_send_protection_data(&crossed, wallet, &command),
            Err(WalletError::Network)
        ));
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, data) = snapshot(rows);
        for entry in std::fs::read_dir(directory.join("objects")).unwrap() {
            let path = entry.unwrap().path();
            let mut ciphertext = std::fs::read(&path).unwrap();
            ciphertext[0] ^= 1;
            std::fs::write(path, ciphertext).unwrap();
        }
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .pndr_send_protection_data(&context, wallet, &command),
            Err(WalletError::Artifact)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_supply_workflow_requires_nonce_claim_and_proof_dispatch_history() {
        let (directory, mut source, context, wallet) =
            pndr_workflow_store::tests::recovery_audit_snapshot(true);
        let metadata = source.engine.metadata().unwrap().to_vec();
        source.audit_pndr_workflow_data(&context, wallet).unwrap();
        let mut rows = Vec::new();
        let mut cursor = None;
        loop {
            let page = source.engine.page(cursor.as_ref(), 32).unwrap();
            rows.extend(page.rows.into_iter().map(|(key, raw)| (key, raw.to_vec())));
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        drop(source);
        for prefix in [
            b"p/nam-authority-sequence/".to_vec(),
            CurrentIndexKey::new(b"s25-proof-dispatch/")
                .unwrap()
                .as_bytes()
                .to_vec(),
        ] {
            let mut changed = rows.clone();
            let before = changed.len();
            changed.retain(|(key, _)| !key.starts_with(&prefix));
            assert!(changed.len() < before);
            let (fixture, engine) = indexed_store::tests::workflow_audit_snapshot(
                metadata.clone(),
                wallet,
                Sha256::digest(serde_json::to_vec(&context).unwrap()).into(),
                changed,
            );
            let mut restored = pndr_recovery::retained_projection_store(engine).unwrap();
            assert!(restored.audit_pndr_workflow_data(&context, wallet).is_err());
            drop(restored);
            std::fs::remove_dir_all(fixture).unwrap();
        }
        std::fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn recovered_supply_approval_keeps_nonce_signer_and_authority_secret() {
        let (metadata, context, wallet, mut rows, command, _) = signed_rotation_data();
        let row = NamAuthorityData {
            purpose: crate::NamAuthorityPurpose::Issuer,
            public: SigningKey::from_bytes(&[44; 32]).verifying_key().to_bytes(),
            secret: [44; 32],
        };
        rows.push((
            authority_key(row.purpose, &row.public),
            encode(&row).unwrap().to_vec(),
        ));
        audit_rows(&metadata, &context, wallet, rows.clone()).unwrap();

        let mut changed = rows.clone();
        let (_, raw) = changed
            .iter_mut()
            .find(|(key, _)| key.starts_with(b"p/nam-authority/"))
            .unwrap();
        let mut authority: NamAuthorityData = decode(raw).unwrap();
        authority.secret[0] ^= 1;
        *raw = encode(&authority).unwrap().to_vec();
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::RecoveryGuarded)
        ));

        // Complete current framing with a changed nonce must fail the retained
        // candidate join even when its generic intent commitment is rebound.
        let mut changed = rows;
        let (_, raw) = changed
            .iter_mut()
            .find(|(row, _)| *row == key(REQUEST, &command))
            .unwrap();
        let mut request: SendRequestData = decode(raw).unwrap();
        request.supply.as_mut().unwrap().nonce += 1;
        *raw = encode(&request).unwrap().to_vec();
        let (_, raw) = changed
            .iter_mut()
            .find(|(row, _)| *row == key(b"p/intent/", &command))
            .unwrap();
        let mut intent: IntentData = decode(raw).unwrap();
        intent.receiver = request.intent_commitment().unwrap().to_vec();
        *raw = encode(&intent).unwrap().to_vec();
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::Artifact)
        ));
    }

    #[test]
    fn immutable_send_audit_preserves_signed_and_all_command_validation() {
        let (metadata, context, wallet, rows, command, old_command) = signed_rotation_data();
        audit_rows(&metadata, &context, wallet, rows.clone()).unwrap();

        let mut changed = rows.clone();
        let raw = &mut changed
            .iter_mut()
            .find(|(k, _)| *k == key(OUTBOX, &command))
            .unwrap()
            .1;
        let mut outbox: SignedOutboxData = decode(raw).unwrap();
        let mut candidate = cec_nam::operation::Candidate::decode(&outbox.bytes).unwrap();
        candidate.signature.as_mut().unwrap()[0] ^= 1;
        outbox.bytes = candidate.encode().unwrap();
        // Rebind the syntactic transaction ID so only the genuine signature
        // check, rather than an earlier identity mismatch, rejects this row.
        outbox.tx = candidate.identity().unwrap();
        *raw = encode(&outbox).unwrap().to_vec();
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::Artifact)
        ));

        let mut changed = rows;
        let raw = &mut changed
            .iter_mut()
            .find(|(k, _)| *k == key(REQUEST, &old_command))
            .unwrap()
            .1;
        let mut request: SendRequestData = decode(raw).unwrap();
        request.memo = vec![0; 513];
        *raw = encode(&request).unwrap().to_vec();
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::Artifact)
        ));
    }

    #[test]
    fn immutable_send_audit_preserves_blob_and_input_lock_refusals() {
        let (metadata, context, wallet, rows, _, old_command) = signed_rotation_data();
        let mut changed = rows.clone();
        changed
            .iter_mut()
            .find(|(k, _)| k.starts_with(b"p/chunk/"))
            .unwrap()
            .1[0] ^= 1;
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::Artifact)
        ));

        let mut changed = rows;
        let raw = &mut changed
            .iter_mut()
            .find(|(k, _)| *k == key(b"p/intent/", &old_command))
            .unwrap()
            .1;
        let mut intent: IntentData = decode(raw).unwrap();
        intent.inputs = vec![[79; 32]];
        intent.witnesses = vec![WitnessData {
            position: 0,
            siblings: vec![[0; 32]; 32],
        }];
        *raw = encode(&intent).unwrap().to_vec();
        assert!(matches!(
            audit_rows(&metadata, &context, wallet, changed),
            Err(WalletError::RecoveryGuarded)
        ));
    }

    #[test]
    fn send_audit_snapshot_refuses_cross_context_and_ciphertext_corruption() {
        let (directory, mut data, mut context, wallet) =
            pndr_workflow_store::tests::recovery_audit_snapshot(true);
        // Immutable DATA cannot be mistaken for the live selected writer,
        // even when its send rows are otherwise valid.
        assert!(data.engine.prepare_selected_send_audit().unwrap().is_none());
        assert!(
            data.engine
                .check_selected_send_audit([1; 32], 0, &context, wallet)
                .is_err()
        );
        context.profile[0] ^= 1;
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .audit_pndr_send(&context, wallet),
            Err(WalletError::Network)
        ));
        std::fs::remove_dir_all(directory).unwrap();

        let (directory, data, context, wallet) =
            pndr_workflow_store::tests::recovery_audit_snapshot(true);
        for entry in std::fs::read_dir(directory.join("objects")).unwrap() {
            let path = entry.unwrap().path();
            let mut ciphertext = std::fs::read(&path).unwrap();
            ciphertext[0] ^= 1;
            std::fs::write(path, ciphertext).unwrap();
        }
        assert!(matches!(
            indexed_store::tests::send_audit_frozen_snapshot(data.engine)
                .audit_pndr_send(&context, wallet),
            Err(WalletError::Artifact)
        ));
        std::fs::remove_dir_all(directory).unwrap();
    }
}

#[cfg(test)]
mod current_codec_tests {
    use super::*;

    #[test]
    fn opaque_native_bytes_roundtrip_and_numeric_array_predecessors_refuse() {
        let recipient = RecipientData {
            policy: (0..cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64)
                .map(|n| (n.wrapping_mul(37) % 256) as u8)
                .collect(),
            context: vec![1; nd1::INFO_LEN],
            key: vec![2; 1216],
            recovery_key: vec![3; 1216],
            until: 100,
            directory: [4; 32],
            arrangement: [5; 32],
            receiving_policy: [6; 32],
            recovery_locator: [7; 32],
        };
        let encoded = serde_json::to_value(&recipient).unwrap();
        assert!(encoded["policy"].is_string());
        let decoded: RecipientData = serde_json::from_value(encoded.clone()).unwrap();
        assert!(decoded == recipient);
        for field in ["policy", "context", "key", "recovery_key"] {
            let mut old = encoded.clone();
            old[field] = serde_json::json!([1, 2, 3]);
            assert!(serde_json::from_value::<RecipientData>(old).is_err());
            let mut malformed = encoded.clone();
            malformed[field] = serde_json::json!("A===");
            assert!(serde_json::from_value::<RecipientData>(malformed).is_err());
        }
        let output = RetainedOutput {
            payload: vec![8; cec_nam::private::PAYLOAD_LEN],
            role: 1,
            leg: Some(3),
        };
        let encoded = serde_json::to_value(&output).unwrap();
        assert!(encoded["payload"].is_string());
        let decoded: RetainedOutput = serde_json::from_value(encoded.clone()).unwrap();
        assert!(decoded == output);
        let mut old = encoded;
        old["payload"] = serde_json::json!([1, 2, 3]);
        assert!(serde_json::from_value::<RetainedOutput>(old).is_err());
    }
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct NamAuthorityData {
    purpose: crate::NamAuthorityPurpose,
    public: Id,
    secret: [u8; 32],
}
impl Drop for NamAuthorityData {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.secret.zeroize();
    }
}
impl NamAuthorityData {
    fn validate_for(&self, purpose: crate::NamAuthorityPurpose, public: &Id) -> Result<()> {
        if self.public != *public
            || self.purpose != purpose
            || ed25519_dalek::SigningKey::from_bytes(&self.secret)
                .verifying_key()
                .to_bytes()
                != *public
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
}
fn authority_key(purpose: crate::NamAuthorityPurpose, public: &Id) -> Vec<u8> {
    let mut prefix = b"p/nam-authority/".to_vec();
    prefix.push(match purpose {
        crate::NamAuthorityPurpose::Admission => 1,
        crate::NamAuthorityPurpose::Issuer => 2,
    });
    key(&prefix, public)
}
impl WalletStore {
    // Imported authority DATA retains its exact purpose and key association.
    // Absence stays unsupported; this audit never manufactures a capability.
    fn audit_nam_authorities(&mut self) -> Result<()> {
        let mut cursor = None;
        let mut keys = std::collections::BTreeSet::new();
        loop {
            let page = self.engine.prefix(
                b"p/nam-authority/",
                cursor.as_ref(),
                32,
                indexed_store::MAX_PAGE_BYTES,
            )?;
            for (key, raw) in page.rows {
                let row: NamAuthorityData = decode(&raw)?;
                row.validate_for(row.purpose, &row.public)?;
                if key != authority_key(row.purpose, &row.public) || !keys.insert(row.public) {
                    return Err(WalletError::RecoveryGuarded);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(());
            }
        }
    }
    pub(crate) fn nam_authority_state_present(&mut self) -> Result<bool> {
        self.ensure_committed()?;
        for prefix in [
            b"p/nam-authority/".as_slice(),
            b"p/nam-authority-sequence/".as_slice(),
        ] {
            if !self
                .engine
                .prefix(prefix, None, 1, indexed_store::MAX_PAGE_BYTES)?
                .rows
                .is_empty()
            {
                return Ok(true);
            }
        }
        Ok(false)
    }
    pub(crate) fn nam_provision_authority(
        &mut self,
        purpose: crate::NamAuthorityPurpose,
        seed: [u8; 32],
    ) -> Result<Id> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let public = signing.verifying_key().to_bytes();
        let opposite = match purpose {
            crate::NamAuthorityPurpose::Admission => crate::NamAuthorityPurpose::Issuer,
            crate::NamAuthorityPurpose::Issuer => crate::NamAuthorityPurpose::Admission,
        };
        if self
            .engine
            .read(&authority_key(opposite, &public))?
            .is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        let row = NamAuthorityData {
            purpose,
            public,
            secret: seed,
        };
        let key = authority_key(purpose, &public);
        if let Some(old) = self.optional::<NamAuthorityData>(&key)? {
            if old.purpose != purpose || old.public != public || old.secret != row.secret {
                return Err(WalletError::RecoveryGuarded);
            }
            return Ok(public);
        }
        let mut batch = self.batch();
        batch.retained(key, &row)?;
        self.commit(batch)?;
        Ok(public)
    }
    pub(crate) fn nam_authority_seed(
        &mut self,
        purpose: crate::NamAuthorityPurpose,
        public: Id,
    ) -> Result<Zeroizing<[u8; 32]>> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        let row: NamAuthorityData = self
            .optional(&authority_key(purpose, &public))?
            .ok_or(WalletError::RecoveryGuarded)?;
        row.validate_for(purpose, &public)?;
        Ok(Zeroizing::new(row.secret))
    }
    /// Inspect the exact protected purpose/key row without returning secret
    /// material, signing, or creating any financial intent. The same current
    /// native custody gate as key use refuses view-only and lost authority.
    pub(crate) fn nam_authority_present(
        &mut self,
        purpose: crate::NamAuthorityPurpose,
        public: Id,
    ) -> Result<bool> {
        self.ensure_committed()?;
        self.check_native_writable()?;
        let Some(row) = self.optional::<NamAuthorityData>(&authority_key(purpose, &public))? else {
            return Ok(false);
        };
        row.validate_for(purpose, &public)?;
        Ok(true)
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod asset_issuer_presence_tests {
    use super::*;

    #[test]
    fn protected_purpose_bound_presence_never_returns_a_seed_or_changes_generation() {
        use crate::NamAuthorityPurpose::{Admission, Issuer};
        use std::os::unix::fs::DirBuilderExt;
        let base =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/w11-w15/s04");
        std::fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&base)
            .unwrap();
        let mut nonce = [0u8; 16];
        OsRng.fill_bytes(&mut nonce);
        let directory = base.join(format!("issuer-presence-{}", hex::encode(nonce)));
        // Real encrypted component owner and normal purpose-bound provisioning;
        // this is DATA-owner evidence, not an authenticated native writer.
        let metadata: Metadata = serde_json::from_value(serde_json::json!({
            "schema": DOMAIN, "seed": vec![0u8; 32],
            "network": vec![1u8; 32], "profile": vec![2u8; 32],
            "binding": BindingData { config: [3; 32], genesis: [4; 32] },
            "seed_only_guard": false, "contradiction_guard": false,
            "contradiction": null, "observed_floor": null, "private_floor": null,
            "operation_count": 0, "receipt_count": 0, "event_count": 0,
            "intent_count": 0, "public_scan_count": 0, "active_ordinary": 0,
            "admission": crate::wallet_store::Admission { ordinary_active: 4 },
            "completion": CompletionBudget::default()
        }))
        .unwrap();
        let context = cec_abci::joint_head::Context {
            network: [1; 32],
            config: [3; 32],
            profile: [2; 32],
            genesis: [4; 32],
        };
        let engine = IndexedStore::component_create(
            &directory,
            encode(&metadata).unwrap().to_vec(),
            [12; 32],
            context,
        )
        .unwrap();
        let mut store = WalletStore {
            committed_generation: engine.generation(),
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            final_operation_failure: None,
            intent_reservation_failure: None,
        };
        let issuer = store.nam_provision_authority(Issuer, [41; 32]).unwrap();
        let admission = store.nam_provision_authority(Admission, [42; 32]).unwrap();
        let replacement = ed25519_dalek::SigningKey::from_bytes(&[43; 32])
            .verifying_key()
            .to_bytes();
        let generation = store.generation();
        assert!(store.nam_authority_present(Issuer, issuer).unwrap());
        assert!(!store.nam_authority_present(Admission, issuer).unwrap());
        assert!(!store.nam_authority_present(Issuer, admission).unwrap());
        assert!(!store.nam_authority_present(Issuer, replacement).unwrap());
        assert_eq!(store.generation(), generation);
        // A rotated current issuer is absent until its distinct genuine row is
        // provisioned; retaining the old key does not satisfy the new key.
        assert_eq!(
            store.nam_provision_authority(Issuer, [43; 32]).unwrap(),
            replacement
        );
        assert!(store.nam_authority_present(Issuer, replacement).unwrap());
        let generation = store.generation();
        let mut row = NamAuthorityData {
            purpose: Issuer,
            public: issuer,
            secret: [41; 32],
        };
        assert!(row.validate_for(Issuer, &issuer).is_ok());
        assert!(row.validate_for(Admission, &issuer).is_err());
        assert!(row.validate_for(Issuer, &replacement).is_err());
        row.secret[0] ^= 1;
        assert!(row.validate_for(Issuer, &issuer).is_err());
        assert_eq!(store.generation(), generation);
        // Invalidate the actual protected CURRENT selector. Presence inspection
        // must run the native gate rather than trusting an in-memory key row.
        std::fs::write(
            directory.join("keyring/component-private-data.json"),
            b"lost-current",
        )
        .unwrap();
        assert!(store.nam_authority_present(Issuer, issuer).is_err());
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
