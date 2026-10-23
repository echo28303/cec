//! Explicit S17 private DATA. Decoding these rows grants no release authority.
use super::*;
use cec_crypto::{pndr_nd1 as nd1, pndr_public as public};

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
    pub amount: u64,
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
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct SignedOutboxData {
    pub command: Id,
    pub tx: Id,
    pub eid: Id,
    pub bytes: Vec<u8>,
    pub packages: Vec<Vec<u8>>,
    pub references: Vec<Vec<u8>>,
    // An archive recovered without a later decision record still keeps this
    // exact candidate locked as a conservative possible external obligation.
    pub exposure: ExposurePresumption,
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
pub(crate) enum ExposurePresumption {
    PotentialExternalExposure,
}
/// Exact retained change, minted only after the outbox's public-payment and
/// internal-ownership checks. This is DATA binding, not release authority.
pub(crate) struct RetainedSenderChange {
    package: nd1::Package,
    reference: nd1::Reference,
}
impl RetainedSenderChange {
    pub(crate) fn check(
        &self,
        tx: Id,
        note: &NoteData,
        association: &pndr_import::ImportAssociation,
    ) -> Result<()> {
        let p = &self.package;
        let r = &self.reference;
        if p.role != 2
            || p.slot > 1
            || r.slot != p.slot
            || r.eid != p.eid
            || r.tid != tx
            || !note.internal
            || note.origin != tx
            || note.action != p.slot
            || association.action != p.slot
            || association.tid != tx
            || association.eid != p.eid
            || note.commitment != p.opening.cmx
            || note.rho != p.opening.rho
            || note.rseed != p.opening.rseed
            || note.value != p.opening.value
            || note.recipient.as_slice() != p.opening.address
            || note.note_version != p.opening.version
            || association.commitment != note.commitment
            || association.nullifier != note.nullifier
            || note.position != Some(association.position)
        {
            return Err(WalletError::Note);
        }
        Ok(())
    }
    // Structural storage tests do not claim envelope or native authentication.
    #[cfg(test)]
    pub(crate) fn fixture(note: &NoteData, association: &pndr_import::ImportAssociation) -> Self {
        Self {
            package: nd1::Package {
                role: 2,
                eid: association.eid,
                slot: note.action,
                generation: 1,
                opening: cec_crypto::pndr_private::Opening {
                    version: note.note_version,
                    cmx: note.commitment,
                    address: note.recipient.as_slice().try_into().unwrap(),
                    value: note.value,
                    rho: note.rho,
                    rseed: note.rseed,
                    memo: [0; 512],
                },
            },
            reference: nd1::Reference {
                eid: association.eid,
                tid: note.origin,
                slot: note.action,
            },
        }
    }
}
#[derive(Clone, Serialize, Deserialize, PartialEq, Eq)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeliveryFrames {
    pub note: Vec<u8>,
    pub reference: Vec<u8>,
}
/// Historical observation only. Neither variant unlocks, refunds, replaces,
/// dispatches or creates a current writer; an empty/failed lookup stays unknown.
pub(crate) enum ExposureObservation {
    Unknown,
    AuthenticatedPossible { decisions: usize },
}
const REQUEST: &[u8] = b"p/nd1-send-request/";
const OUTBOX: &[u8] = b"p/nd1-send-outbox/";
const FRAMES: &[u8] = b"p/nd1-send-frames/";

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
        if self.metadata()?.profile != public::descriptor_id()
            || intent.original.is_some()
            || request.command != intent.id
            || request.local_command == [0; 16]
            || request.amount != intent.amount
            || request.recipient_policy.len() != 2919
            || request.sender_policy.len() != 2919
            || request.recipient_context.len() != nd1::INFO_LEN
            || request.change_context.len() != nd1::INFO_LEN
            || request.recipient_key.len() != 1216
            || request.sender_key.len() != 1216
            || request.memo.len() > 512
            || request.completion_reserve < 32768
        {
            return Err(WalletError::Artifact);
        }
        let binding = self
            .metadata
            .binding
            .as_ref()
            .ok_or(WalletError::NotSynchronized)?;
        if request.fee != binding.fee {
            return Err(WalletError::Network);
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
            if row.command != *command
                || row.bytes.len() != public::T_LEN
                || !(1..=2).contains(&row.packages.len())
                || row.references.len() != row.packages.len()
                || public::transaction_id(&row.bytes) != row.tx
            {
                return Err(WalletError::Artifact);
            }
            let parsed = public::parse(&row.bytes).map_err(|_| WalletError::Artifact)?;
            if parsed.effects.id() != row.eid {
                return Err(WalletError::Artifact);
            }
            let intent = self.intent_data(command)?;
            let request = self
                .pndr_send_request(command)?
                .ok_or(WalletError::Artifact)?;
            if request.memo.len() > 512 {
                return Err(WalletError::Artifact);
            }
            if row.packages.len() != if intent.change > 0 { 2 } else { 1 } {
                return Err(WalletError::Artifact);
            }
            for (index, (package, reference)) in
                row.packages.iter().zip(&row.references).enumerate()
            {
                let p = nd1::Package::decode(package).map_err(|_| WalletError::Artifact)?;
                let r = nd1::Reference::decode(reference).map_err(|_| WalletError::Artifact)?;
                let c = nd1::Context::decode(if index == 0 {
                    &request.recipient_context
                } else {
                    &request.change_context
                })
                .map_err(|_| WalletError::Artifact)?;
                let mut expected_memo = [0u8; 512];
                if index == 0 {
                    expected_memo[..request.memo.len()].copy_from_slice(&request.memo);
                }
                let expected_address = if index == 0 {
                    intent.receiver.clone()
                } else {
                    let sk = cec_crypto::SpendingKey::from_zip32_seed(
                        &self.metadata.seed,
                        1,
                        zip32::AccountId::ZERO,
                    )
                    .map_err(|_| WalletError::Artifact)?;
                    let fvk = crate::retained_viewing_key(&sk);
                    fvk.address_at(
                        zip32::DiversifierIndex::from(
                            intent.change_index.ok_or(WalletError::Artifact)?,
                        ),
                        cec_crypto::Scope::Internal,
                    )
                    .to_raw_address_bytes()
                    .to_vec()
                };
                if p.role != (index + 1) as u8
                    || p.opening.memo != expected_memo
                    || p.role != c.role()
                    || p.generation != c.generation()
                    || p.opening.address.as_slice() != expected_address
                    || p.opening.value
                        != if index == 0 {
                            intent.amount
                        } else {
                            intent.change
                        }
                {
                    return Err(WalletError::Artifact);
                }
                let address = Option::<cec_crypto::Address>::from(
                    cec_crypto::Address::from_raw_address_bytes(&p.opening.address),
                )
                .ok_or(WalletError::Artifact)?;
                let rho = Option::<orchard::note::Rho>::from(orchard::note::Rho::from_bytes(
                    &p.opening.rho,
                ))
                .ok_or(WalletError::Artifact)?;
                let seed = Option::<orchard::note::RandomSeed>::from(
                    orchard::note::RandomSeed::from_bytes(p.opening.rseed, &rho),
                )
                .ok_or(WalletError::Artifact)?;
                let note = Option::<cec_crypto::Note>::from(cec_crypto::Note::from_parts(
                    address,
                    orchard::value::NoteValue::from_raw(p.opening.value),
                    rho,
                    seed,
                    orchard::note::NoteVersion::V3,
                ))
                .ok_or(WalletError::Artifact)?;
                if orchard::note::ExtractedNoteCommitment::from(note.commitment()).to_bytes()
                    != p.opening.cmx
                {
                    return Err(WalletError::Artifact);
                }
                if p.eid != row.eid
                    || r.eid != row.eid
                    || r.tid != row.tx
                    || p.slot != r.slot
                    || p.opening.cmx != parsed.effects.actions[p.slot as usize].cmx
                    || p.opening.rho != parsed.effects.actions[p.slot as usize].nf
                {
                    return Err(WalletError::Artifact);
                }
            }
        }
        Ok(row)
    }
    pub(crate) fn pndr_outbox_with_change(
        &mut self,
        command: &Id,
    ) -> Result<(SignedOutboxData, RetainedSenderChange)> {
        let outbox = self.pndr_outbox(command)?.ok_or(WalletError::Artifact)?;
        if outbox.packages.len() != 2 || outbox.references.len() != 2 {
            return Err(WalletError::Artifact);
        }
        let change = RetainedSenderChange {
            package: nd1::Package::decode(&outbox.packages[1])
                .map_err(|_| WalletError::Artifact)?,
            reference: nd1::Reference::decode(&outbox.references[1])
                .map_err(|_| WalletError::Artifact)?,
        };
        Ok((outbox, change))
    }
    /// Called only with native checked construction. One selected batch installs
    /// native operation/locks and the complete private capture together.
    pub(crate) fn pndr_finish_send(
        &mut self,
        row: &SignedOutboxData,
        scope: [Id; 2],
    ) -> Result<()> {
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
        if output > 1 {
            return Err(WalletError::Artifact);
        }
        let mut k = key(FRAMES, command);
        k.push(output as u8);
        k.push(if purpose == nd1::Purpose::Note { 1 } else { 2 });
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
        let mut rows = Vec::with_capacity(outbox.packages.len());
        for i in 0..outbox.packages.len() {
            let Some(note) = self.pndr_frame(command, i, nd1::Purpose::Note)? else {
                return Ok(None);
            };
            let Some(reference) = self.pndr_frame(command, i, nd1::Purpose::LaterReference)? else {
                return Ok(None);
            };
            rows.push(DeliveryFrames { note, reference });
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
        if output >= outbox.packages.len() {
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
        k.push(if purpose == nd1::Purpose::Note { 1 } else { 2 });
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
        self.packages.zeroize();
        self.references.zeroize();
    }
}
impl Drop for DeliveryFrames {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.note.zeroize();
        self.reference.zeroize();
    }
}
