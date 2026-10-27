//! Explicit S17 private DATA. Decoding these rows grants no release authority.
use super::*;
use cec_crypto::pndr_nd1 as nd1;

#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct SendRequestData {
    pub command: Id,
    pub local_command: [u8; 16],
    pub recipient_policy: Vec<u8>,
    pub sender_policy: Vec<u8>,
    pub recipient_context: Vec<u8>,
    pub change_context: Vec<u8>,
    pub recipient_key: Vec<u8>,
    pub sender_key: Vec<u8>,
    pub recipient_recovery_key: Vec<u8>,
    pub sender_recovery_key: Vec<u8>,
    pub asset: Id,
    pub amount: u64,
    pub changes: Vec<(Id, u64)>,
    #[serde(default)]
    pub memo: Vec<u8>,
    pub fee: u64,
    pub checked_at: u64,
    pub recipient_until: u64,
    pub sender_until: u64,
    pub recipient_directory: Id,
    pub recipient_arrangement: Id,
    pub recipient_receiving_policy: Id,
    pub sender_directory: Id,
    pub sender_arrangement: Id,
    pub sender_receiving_policy: Id,
    pub recipient_recovery_locator: Id,
    pub sender_recovery_locator: Id,
    pub completion_reserve: u64,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct RetainedOutput {
    pub payload: Vec<u8>,
    pub role: u8,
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
        if intent.original.is_some()
            || request.command != intent.id
            || request.local_command == [0; 16]
            || request.amount != intent.amount
            || request.amount == 0
            || intent.receiver.len() != 32
            || request.changes.len() + 1 > cec_nam::note::OUTPUTS
            || request.changes.iter().any(|(_, amount)| *amount == 0)
            || request.recipient_policy.len() != cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
            || request.sender_policy.len() != cec_crypto::pndr_contacts::BUNDLE_BODY_LEN + 64
            || request.recipient_context.len() != nd1::INFO_LEN
            || request.change_context.len() != nd1::INFO_LEN
            || request.recipient_key.len() != 1216
            || request.sender_key.len() != 1216
            || request.recipient_recovery_key.len() != 1216
            || request.sender_recovery_key.len() != 1216
            || request.memo.len() > 512
            || request.completion_reserve < 32768
        {
            return Err(WalletError::Artifact);
        }
        self.reserve_intent_with_extra(
            intent,
            receipt_limit,
            Some((key(REQUEST, &request.command), encode(request)?)),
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
        if row.command != *command
            || parsed.identity().map_err(|_| WalletError::Artifact)? != row.tx
            || !matches!(parsed.body.kind, cec_nam::operation::Kind::Transfer)
            || parsed.body.context.proof != self.metadata.profile
            || parsed.body.fee != request.fee
            || row.outputs.len() != request.changes.len() + 1
            || parsed.body.outputs.len() != row.outputs.len()
        {
            return Err(WalletError::Artifact);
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
            let (asset, amount, owner, role, context_raw) = if index == 0 {
                (
                    request.asset,
                    request.amount,
                    intent.receiver.as_slice(),
                    1,
                    &request.recipient_context,
                )
            } else {
                let (asset, amount) = request.changes[index - 1];
                (asset, amount, sender.as_slice(), 2, &request.change_context)
            };
            let c = nd1::Context::decode(context_raw).map_err(|_| WalletError::Artifact)?;
            let (delivery_key, recovery_key) = if role == 1 {
                (&request.recipient_key, &request.recipient_recovery_key)
            } else {
                (&request.sender_key, &request.sender_recovery_key)
            };
            let expected_delivery = nd1::key_id(delivery_key).map_err(|_| WalletError::Artifact)?;
            let expected_recovery = nd1::key_id(recovery_key).map_err(|_| WalletError::Artifact)?;
            if p.transaction != row.tx
                || p.output_index as usize != index
                || p.context != parsed.body.context.identity()
                || p.opening.asset != asset
                || p.opening.amount != amount
                || p.opening.owner.bytes().as_slice() != owner
                || p.opening.commitment().map_err(|_| WalletError::Artifact)?
                    != parsed.body.outputs[index]
                || output.role != role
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
        if intent.original.is_some() || request.amount != intent.amount {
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
                if request.amount != intent.amount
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
