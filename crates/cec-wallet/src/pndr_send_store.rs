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
    pub command: Id,
    pub local_command: [u8; 16],
    pub legs: Vec<SendLegData>,
    pub supply: Option<crate::pndr_api::SupplyApproval>,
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
            .or_else(|| self.supply.as_ref().map(|_| self.sender_until))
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
        if let Some(supply) = &self.supply {
            let mut h = Sha256::new();
            h.update(b"CEC-NAM-SUPPLY-INTENT-v1");
            h.update(payment);
            h.update(serde_json::to_vec(supply).map_err(|_| WalletError::Artifact)?);
            Ok(h.finalize().into())
        } else {
            Ok(payment)
        }
    }
    pub(crate) fn allows_no_inputs(&self) -> bool {
        matches!(
            self.kind(),
            Ok(cec_nam::operation::Kind::Register { .. }
                | cec_nam::operation::Kind::Mint { .. }
                | cec_nam::operation::Kind::Rotate { .. })
        )
    }
    pub(crate) fn kind(&self) -> Result<cec_nam::operation::Kind> {
        match &self.supply {
            Some(supply) => supply.request.kind(supply.nonce),
            None => Ok(cec_nam::operation::Kind::Transfer),
        }
    }
    pub(crate) fn matches_intent(&self, intent: &IntentData) -> Result<bool> {
        Ok(
            intent.amount == (self.legs.len() as u64).max(u64::from(self.supply.is_some()))
                && intent.receiver.as_slice() == self.intent_commitment()?.as_slice(),
        )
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

impl WalletStore {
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
        if request.supply.as_ref().is_some_and(|s| !s.valid())
            || intent.original.is_some()
            || request.command != intent.id
            || request.local_command == [0; 16]
            || !request.matches_intent(&intent)?
            || (request.legs.is_empty() && request.supply.is_none())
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
        if !request.matches_intent(&intent)?
            || row.command != *command
            || parsed.identity().map_err(|_| WalletError::Artifact)? != row.tx
            || parsed.body.kind != request.kind()?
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
        let mut selected = intent.inputs.clone();
        selected.sort();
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
        for (index, output) in row.outputs.iter().enumerate() {
            let p = cec_nam::private::Payload::decode(&output.payload)
                .map_err(|_| WalletError::Artifact)?;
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
        if intent.original.is_some() || !request.matches_intent(&intent)? {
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
            if self
                .lock_data(nf)?
                .is_none_or(|l| l.original != intent.id || l.current_child.is_some())
            {
                return Err(WalletError::RecoveryGuarded);
            }
        }
        self.retain_operation_with_extra(
            row.tx,
            &row.bytes,
            &intent.inputs,
            scope,
            None,
            true,
            Some(row.command),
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
        if output >= cec_nam::note::OUTPUTS {
            return Err(WalletError::Artifact);
        }
        let mut k = key(FRAMES, command);
        k.push(output as u8);
        k.push(if purpose == nd1::Purpose::Delivery {
            1
        } else {
            2
        });
        let frame: Option<Vec<u8>> = self.optional(&k)?;
        if let Some(frame) = &frame {
            nd1::parse_frame(frame, purpose).map_err(|_| WalletError::Artifact)?;
        }
        Ok(frame)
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
        nd1::parse_frame(frame, purpose).map_err(|_| WalletError::Artifact)?;
        if let Some(old) = self.pndr_frame(&command, output, purpose)? {
            return if old == frame {
                Ok(())
            } else {
                Err(WalletError::Artifact)
            };
        }
        let mut k = key(FRAMES, &command);
        k.push(output as u8);
        k.push(if purpose == nd1::Purpose::Delivery {
            1
        } else {
            2
        });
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
        let mut h = Sha256::new();
        h.update(b"CEC-PNDR-S17-NATIVE-STATE-v1\0");
        for raw in records {
            h.update((raw.len() as u64).to_be_bytes());
            h.update(raw.as_slice());
        }
        Ok(h.finalize().into())
    }
    pub(crate) fn audit_pndr_send(&mut self) -> Result<()> {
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
                if !request.matches_intent(&intent)?
                    || intent.original.is_some()
                    || request.memo.len() > 512
                {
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
                    if state.state != CurrentState::Checkpointed {
                        for nf in &intent.inputs {
                            if self
                                .lock_data(nf)?
                                .is_none_or(|l| l.original != row.tx || l.current_child.is_some())
                            {
                                return Err(WalletError::RecoveryGuarded);
                            }
                        }
                    }
                    self.pndr_frames(&request.command)?;
                } else {
                    for nf in &intent.inputs {
                        if self
                            .lock_data(nf)?
                            .is_none_or(|l| l.original != intent.id || l.current_child.is_some())
                        {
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
        Ok(())
    }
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
fn authority_key(purpose: crate::NamAuthorityPurpose, public: &Id) -> Vec<u8> {
    let mut prefix = b"p/nam-authority/".to_vec();
    prefix.push(match purpose {
        crate::NamAuthorityPurpose::Admission => 1,
        crate::NamAuthorityPurpose::Issuer => 2,
    });
    key(&prefix, public)
}
impl WalletStore {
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
        if row.public != public
            || row.purpose != purpose
            || ed25519_dalek::SigningKey::from_bytes(&row.secret)
                .verifying_key()
                .to_bytes()
                != public
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(Zeroizing::new(row.secret))
    }
}
