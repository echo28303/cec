//! Current NAM private delivery joins. Decryption, authenticated native output
//! association and current spending eligibility are independently checked.
use super::*;
#[cfg(feature = "pndr-send-candidate")]
#[path = "pndr_request_association.rs"]
mod request_association;
use crate::pndr_envelope::{self, DeliveryGrant, ErrorKind, PinnedWorker};
use crate::wallet_store::{
    NamNoteData,
    pndr_import::{DeliveryData, DeliveryState, GrantData, ImportAssociation, ImportDisposition},
};
use cec_crypto::pndr_nd1::{self as nd1, Context, Purpose};
use cec_nam::{
    note::FieldBytes,
    private::{Association, KeyPurpose, Payload},
    proof::SpendWitness,
};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Only the native join below constructs this token. Publication rechecks both
/// the protected public selection and the private generation.
pub(crate) struct PreparedImport {
    selection: Id,
    generation: u64,
    sequence: u64,
    state: DeliveryState,
    note: Option<NamNoteData>,
    association: Option<ImportAssociation>,
    spend: Option<OwnedSpendData>,
}
impl PreparedImport {
    pub(crate) fn disposition(&self) -> ImportDisposition {
        self.state.disposition
    }
    pub(crate) fn nullifier(&self) -> Option<Id> {
        self.state.nullifier
    }
}
/// Call-local reuse of immutable checked history facts. Only the owning wallet
/// constructs this context after validating its complete retained scan floors.
/// It cannot be serialized or retained across a private generation/selection.
pub(crate) struct OrdinaryNoteValidation {
    selection: Id,
    generation: u64,
    height: u64,
    state: Id,
    root: Id,
    secret: Zeroizing<FieldBytes>,
    owner: FieldBytes,
    state_hashes: std::collections::BTreeMap<u64, Id>,
    payments: std::collections::BTreeMap<Id, OrdinaryPayment>,
}
impl OrdinaryNoteValidation {
    pub(crate) fn state_hash(&mut self, view: &mut VerifiedIncremental, height: u64) -> Result<Id> {
        if self.selection != view.selection_hash()
            || self.height != view.height()
            || self.state != view.state_hash()
            || self.root != view.root()
        {
            return Err(WalletError::History);
        }
        if let Some(hash) = self.state_hashes.get(&height) {
            return Ok(*hash);
        }
        let hash = view.state_hash_at(height).map_err(history)?;
        self.state_hashes.insert(height, hash);
        Ok(hash)
    }
}
struct OrdinaryPayment {
    height: u64,
    first_position: u64,
    body: cec_nam::operation::Body,
}
/// Private checked note facts for the current acquisition; not a ledger grant.
pub(crate) struct CheckedOrdinaryNote {
    pub(crate) opening: cec_nam::note::Opening,
    pub(crate) witness: SpendWitness,
}

pub(crate) struct OpenedDelivery {
    pub(crate) payload: Payload,
    pub(crate) internal: bool,
}

impl WalletV2 {
    /// Read-only fault input through the actual authenticated frame opener.
    /// This returns no payload, import association or success capability.
    #[cfg(test)]
    pub(crate) fn pndr_test_authenticates_frame(
        &mut self,
        view: &mut VerifiedIncremental,
        frame: &[u8],
        worker: &PinnedWorker,
    ) -> Result<bool> {
        Ok(self.pndr_open(view, frame, worker)?.is_some())
    }

    /// Confirm a retained ordinary candidate, then intake its own recipient
    /// outputs through the same authenticated delivery path as an external
    /// recipient. Each commit refreshes the private selection. An interruption
    /// resumes this exact command; it creates no payment or replacement frame.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_complete_with_self_recipients(
        &mut self,
        view: &mut VerifiedIncremental,
        crypto: &NativeCrypto,
        command: Id,
        worker: &PinnedWorker,
    ) -> Result<Vec<Id>> {
        let inclusion = self.pndr_inspect_inclusion(view, crypto, command)?;
        let mut notes = self.pndr_complete_nam_changes(view, inclusion, command, worker)?;
        let outbox = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::Artifact)?;
        let frames = self
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::Artifact)?;
        let owner = self.nam_owner()?;
        for (index, output) in outbox.outputs.iter().enumerate() {
            if output.role != 1 {
                continue;
            }
            let expected = Payload::decode(&output.payload).map_err(|_| WalletError::Artifact)?;
            if expected.opening.owner != owner {
                continue;
            }
            let frame = &frames.get(index).ok_or(WalletError::Artifact)?.note;
            // Reusing an exact retained delivery is DATA lookup only. Prepare
            // below opens the real frame and verifies inclusion again.
            let sequence = if let Some(sequence) = self.store.pndr_find_delivery(frame)? {
                sequence
            } else {
                let mut cursor = b"CEC-NAM-SELF-INTAKE\x01".to_vec();
                cursor.extend(command);
                cursor.extend((index as u16).to_be_bytes());
                self.pndr_intake(view, &cursor, frame, worker)?
            };
            let prepared = self.pndr_prepare(view, sequence, worker, crypto)?;
            let note = prepared.note.as_ref().ok_or(WalletError::NotSynchronized)?;
            if prepared.state.disposition != ImportDisposition::Imported
                || note.internal
                || note.origin != outbox.tx
                || usize::from(note.output_index) != index
                || note.opening()? != expected.opening
            {
                return Err(WalletError::Note);
            }
            let nullifier = note.nullifier;
            self.pndr_commit(prepared)?;
            self.refresh_view(view)?;
            notes.push(nullifier);
        }
        Ok(notes)
    }

    pub(crate) fn pndr_context(
        &mut self,
        view: &mut VerifiedIncremental,
    ) -> Result<PaymentContext> {
        self.store.check_joint_selection(view.selection_hash())?;
        let meta = self.store.metadata()?;
        let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
        let context = view.context();
        let descriptor = view.network_descriptor();
        if context.profile != descriptor.nam_context().proof
            || meta.network != context.network
            || meta.profile != context.profile
            || binding.config != context.config
            || binding.genesis != view.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        if meta.seed_only_guard || meta.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        let height = view.height();
        let floors = [meta.observed_floor.as_ref(), meta.private_floor.as_ref()];
        if floors
            .into_iter()
            .flatten()
            .any(|floor| floor.height > height)
        {
            return Err(WalletError::History);
        }
        let hashes = view
            .state_hashes_at([
                floors[0].map_or(height, |floor| floor.height),
                floors[1].map_or(height, |floor| floor.height),
                height,
            ])
            .map_err(history)?;
        // Compare both retained floors even when they share one history height.
        for (floor, hash) in floors.into_iter().zip(hashes) {
            if floor.is_some_and(|floor| floor.state_hash != hash) {
                return Err(WalletError::History);
            }
        }
        Ok(PaymentContext {
            network_id: context.network,
            config_hash: context.config,
            profile_id: context.profile,
        })
    }
    fn pndr_grant_context(
        &mut self,
        view: &mut VerifiedIncremental,
        context: &Context,
    ) -> Result<()> {
        let expected = self.pndr_context(view)?;
        if context.network() != expected.network_id
            || context.config() != expected.config_hash
            || context.profile() != expected.profile_id
            || context.genesis() != view.genesis_hash()
        {
            return Err(WalletError::Network);
        }
        Ok(())
    }
    /// Enrollment retains the exact authenticated selected delivery/recovery key
    /// association. A packet cannot select or manufacture one of these records.
    pub(crate) fn pndr_enroll_delivery(
        &mut self,
        view: &mut VerifiedIncremental,
        grant: &DeliveryGrant,
    ) -> Result<()> {
        self.pndr_grant_context(view, grant.context())?;
        let association = grant.association();
        let expected_purpose = match grant.context().purpose() {
            Purpose::Delivery => KeyPurpose::Delivery,
            Purpose::Recovery => KeyPurpose::Recovery,
        };
        if association.recipient != self.nam_owner()?.bytes()
            || association.generation != grant.context().generation()
            || association.purpose != expected_purpose
            || association.delivery_key == [0; 32]
            || association.recovery_key == [0; 32]
        {
            return Err(WalletError::Note);
        }
        let encoded = grant.context().encode();
        let seed = grant.seed_copy();
        let mut hash = Sha256::new();
        hash.update(b"CEC-NAM-LOCAL-GRANT-v1");
        hash.update(seed.as_slice());
        hash.update(encoded.as_slice());
        let commitment: Id = hash.finalize().into();
        let mut ring = self.store.pndr_ring()?;
        if let Some(old) = ring.iter_mut().find(|row| row.context == *encoded) {
            if old.seed_commitment != commitment
                || old.recipient != association.recipient
                || old.delivery_key != association.delivery_key
                || old.recovery_key != association.recovery_key
            {
                return Err(WalletError::Note);
            }
            match old.seed.as_ref() {
                Some(retained) if *retained == *seed => return Ok(()),
                Some(_) => return Err(WalletError::Note),
                None => old.seed = Some(*seed),
            }
        } else {
            ring.push(GrantData {
                context: encoded.to_vec(),
                seed_commitment: commitment,
                seed: Some(*seed),
                recipient: association.recipient,
                delivery_key: association.delivery_key,
                recovery_key: association.recovery_key,
            });
        }
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.pndr_write_ring(&ring)?;
        self.refresh_view(view)
    }
    pub(crate) fn pndr_open(
        &mut self,
        view: &mut VerifiedIncremental,
        frame: &[u8],
        worker: &PinnedWorker,
    ) -> Result<Option<OpenedDelivery>> {
        nd1::parse_frame(frame, Purpose::Delivery).map_err(|_| WalletError::Artifact)?;
        let owner = self.nam_owner()?;
        for row in self.store.pndr_ring()? {
            let context = Context::decode(&row.context).map_err(|_| WalletError::Artifact)?;
            self.pndr_grant_context(view, &context)?;
            if context.purpose() != Purpose::Delivery {
                continue;
            }
            let Some(seed) = row.seed else {
                continue;
            };
            let association = Association {
                recipient: row.recipient,
                delivery_key: row.delivery_key,
                recovery_key: row.recovery_key,
                generation: context.generation(),
                purpose: KeyPurpose::Delivery,
            };
            let grant = DeliveryGrant::new(seed, context.clone(), association.clone());
            let opened = match pndr_envelope::open(worker, &grant, frame, Duration::from_secs(10)) {
                Ok(opened) => opened,
                Err(error) if error.kind() == ErrorKind::Authentication => continue,
                Err(_) => return Err(WalletError::Artifact),
            };
            let payload = opened.payload().map_err(|_| WalletError::Note)?;
            if payload.context != view.network_descriptor().nam_context().identity()
                || payload.association != association
                || payload.opening.owner != owner
                || payload.association.recipient != owner.bytes()
            {
                return Err(WalletError::Note);
            }
            payload
                .opening
                .nullifier(self.nam_secret()?.field())
                .map_err(|_| WalletError::Note)?;
            return Ok(Some(OpenedDelivery {
                payload,
                internal: context.role() == 2,
            }));
        }
        Ok(None)
    }
    pub(crate) fn pndr_intake(
        &mut self,
        view: &mut VerifiedIncremental,
        cursor: &[u8],
        frame: &[u8],
        worker: &PinnedWorker,
    ) -> Result<u64> {
        self.pndr_context(view)?;
        if cursor.len() > 512 {
            return Err(WalletError::Limit);
        }
        let disposition = if self.pndr_open(view, frame, worker)?.is_some() {
            ImportDisposition::Pending
        } else {
            ImportDisposition::WaitingKey
        };
        self.store.check_joint_selection(view.selection_hash())?;
        let sequence = self
            .store
            .pndr_retain_delivery(cursor, frame, disposition)?;
        self.refresh_view(view)?;
        Ok(sequence)
    }
    pub(crate) fn pndr_prepare(
        &mut self,
        view: &mut VerifiedIncremental,
        sequence: u64,
        worker: &PinnedWorker,
        _crypto: &NativeCrypto,
    ) -> Result<PreparedImport> {
        self.pndr_context(view)?;
        let delivery = self.store.pndr_delivery(sequence)?;
        let state = self.store.pndr_delivery_state(sequence)?;
        self.pndr_prepare_delivery(view, &delivery, state, worker)
    }
    fn pndr_prepare_delivery(
        &mut self,
        view: &mut VerifiedIncremental,
        delivery: &DeliveryData,
        mut state: DeliveryState,
        worker: &PinnedWorker,
    ) -> Result<PreparedImport> {
        let context = self.pndr_context(view)?;
        let mut plan = PreparedImport {
            selection: view.selection_hash(),
            generation: self.store.generation(),
            sequence: delivery.sequence,
            state: state.clone(),
            note: None,
            association: None,
            spend: None,
        };
        if state.disposition == ImportDisposition::Refused {
            return Ok(plan);
        }
        let Some(opened) = self.pndr_open(view, &delivery.frame, worker)? else {
            if state.disposition != ImportDisposition::Imported {
                plan.state.disposition = ImportDisposition::WaitingKey;
            }
            return Ok(plan);
        };
        let payload = opened.payload;
        let nf = payload
            .opening
            .nullifier(self.nam_secret()?.field())
            .map_err(|_| WalletError::Note)?
            .bytes();
        let end = state
            .next_payment
            .saturating_add(128)
            .min(view.payment_count());
        for index in state.next_payment..end {
            let row = view.payment(index).map_err(history)?;
            if row.tx != payload.transaction {
                state.next_payment = index + 1;
                continue;
            }
            let verified = native_verifier(view.network_descriptor())?
                .verify(&row.payment)
                .map_err(|_| WalletError::Crypto)?;
            if verified.identity() != row.tx
                || view.applied(&row.tx).map_err(history)? != Some((row.height, row.index))
                || !view
                    .accepted_root(&verified.body().root.bytes())
                    .map_err(history)?
            {
                return Err(WalletError::History);
            }
            let slot = usize::from(payload.output_index);
            let position = row
                .first_position
                .checked_add(slot as u64)
                .ok_or(WalletError::Arithmetic)?;
            let owner = self.nam_owner()?;
            if require_ordinary_native_output(verified.body(), slot).is_err()
                || payload
                    .check_association(
                        &verified.body().outputs,
                        &verified.body().context.identity(),
                        &row.tx,
                        owner,
                        &payload.association,
                    )
                    .is_err()
                || view.commitment(position).map_err(history)?
                    != payload
                        .opening
                        .commitment()
                        .map_err(|_| WalletError::Note)?
                        .bytes()
            {
                plan.state.disposition = ImportDisposition::Refused;
                return Ok(plan);
            }
            let path = view.nam_witness(position).map_err(history)?;
            let commitment = payload
                .opening
                .commitment()
                .map_err(|_| WalletError::Note)?;
            if u64::from(path.position) != position || path.root(commitment).bytes() != view.root()
            {
                return Err(WalletError::Note);
            }
            let spend = if let Some(tx) = view.spend(&nf).map_err(history)? {
                let (height, _) = view
                    .applied(&tx)
                    .map_err(history)?
                    .ok_or(WalletError::History)?;
                Some(OwnedSpendData {
                    nullifier: nf,
                    spending_tx: tx,
                    height,
                    state_hash: view.state_hash_at(height).map_err(history)?,
                })
            } else {
                None
            };
            let note = NamNoteData {
                origin: row.tx,
                output_index: payload.output_index,
                nullifier: nf,
                commitment: commitment.bytes(),
                opening: payload
                    .opening
                    .encode()
                    .map_err(|_| WalletError::Note)?
                    .to_vec(),
                internal: opened.internal,
                position,
            };
            let association = ImportAssociation {
                network: context.network_id,
                genesis: view.genesis_hash(),
                profile: context.profile_id,
                tid: row.tx,
                output_index: payload.output_index,
                commitment: commitment.bytes(),
                nullifier: nf,
                position,
                accepted_height: row.height,
                accepted_state: view.state_hash_at(row.height).map_err(history)?,
                request: payload
                    .request
                    .as_ref()
                    .map(|claim| claim.encode().map(|bytes| bytes.to_vec()))
                    .transpose()
                    .map_err(|_| WalletError::Note)?,
            };
            if self
                .store
                .pndr_association(&nf)?
                .as_ref()
                .is_some_and(|old| *old != association)
            {
                plan.state.disposition = ImportDisposition::Refused;
                return Ok(plan);
            }
            plan.state = DeliveryState {
                disposition: ImportDisposition::Imported,
                next_payment: index,
                nullifier: Some(nf),
            };
            plan.note = Some(note);
            plan.association = Some(association);
            plan.spend = spend;
            self.store.check_joint_selection(view.selection_hash())?;
            return Ok(plan);
        }
        state.disposition = ImportDisposition::Pending;
        plan.state = state;
        Ok(plan)
    }
    pub(crate) fn pndr_commit(&mut self, plan: PreparedImport) -> Result<ImportDisposition> {
        if self.store.generation() != plan.generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(plan.selection)?;
        self.store.pndr_publish_import(
            plan.sequence,
            plan.state,
            plan.note,
            plan.association,
            plan.spend,
        )
    }
    fn pndr_eligibility_context(&mut self, view: &mut VerifiedIncremental, nf: Id) -> Result<()> {
        self.pndr_context(view)?;
        if self.store.lock_data(&nf)?.is_some() || view.spend(&nf).map_err(history)?.is_some() {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    pub(crate) fn pndr_eligible(
        &mut self,
        view: &mut VerifiedIncremental,
        nf: Id,
    ) -> Result<SpendWitness> {
        self.pndr_nam_eligible_data(view, nf)
            .map(|(_, witness)| witness)
    }
    pub(crate) fn pndr_nam_eligible_data(
        &mut self,
        view: &mut VerifiedIncremental,
        nf: Id,
    ) -> Result<(NamNoteData, SpendWitness)> {
        self.pndr_eligibility_context(view, nf)?;
        let association = self.store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
        let note = self.store.nam_note(&nf)?.ok_or(WalletError::Note)?;
        let witness = self.pndr_eligible_note(view, &note, &association)?;
        Ok((note, witness))
    }
    pub(super) fn pndr_eligible_note(
        &mut self,
        view: &mut VerifiedIncremental,
        data: &NamNoteData,
        association: &ImportAssociation,
    ) -> Result<SpendWitness> {
        let mut checked = self.pndr_ordinary_validation(view)?;
        self.pndr_eligible_note_at_cut(view, data, association, &mut checked)
            .map(|note| note.witness)
    }

    pub(crate) fn pndr_ordinary_validation(
        &mut self,
        view: &mut VerifiedIncremental,
    ) -> Result<OrdinaryNoteValidation> {
        self.pndr_context(view)?;
        if !view.accepted_root(&view.root()).map_err(history)? {
            return Err(WalletError::Note);
        }
        let secret = Zeroizing::new(self.nam_secret()?);
        let owner = cec_nam::note::owner(secret.field())
            .map(FieldBytes::from_field)
            .map_err(|_| WalletError::Crypto)?;
        Ok(OrdinaryNoteValidation {
            selection: view.selection_hash(),
            generation: self.store.generation(),
            height: view.height(),
            state: view.state_hash(),
            root: view.root(),
            secret,
            owner,
            state_hashes: std::collections::BTreeMap::from([(view.height(), view.state_hash())]),
            payments: std::collections::BTreeMap::new(),
        })
    }

    /// Identical owning-note checks, sharing only immutable history/secret facts
    /// within one selected generation. Fresh selection checks remain per note.
    pub(crate) fn pndr_eligible_note_at_cut(
        &mut self,
        view: &mut VerifiedIncremental,
        data: &NamNoteData,
        association: &ImportAssociation,
        checked: &mut OrdinaryNoteValidation,
    ) -> Result<CheckedOrdinaryNote> {
        if checked.selection != view.selection_hash()
            || checked.generation != self.store.generation()
            || checked.height != view.height()
            || checked.state != view.state_hash()
            || checked.root != view.root()
        {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(checked.selection)?;
        let context = view.context();
        if data.position != association.position
            || data.output_index != association.output_index
            || data.commitment != association.commitment
            || data.origin != association.tid
            || data.nullifier != association.nullifier
            || association.network != context.network
            || association.profile != context.profile
            || association.genesis != view.genesis_hash()
            || association.accepted_height > view.height()
            || (association.accepted_height == 0 && association.tid != view.genesis_hash())
        {
            return Err(WalletError::Note);
        }
        let accepted_state = checked.state_hash(view, association.accepted_height)?;
        if accepted_state != association.accepted_state {
            return Err(WalletError::Note);
        }
        // Rejoin the exact authenticated allocation or payment/output locator.
        // A retained row never supplies its own append association.
        let opening = data.opening()?;
        if association.accepted_height == 0 {
            let position = usize::try_from(data.position).map_err(|_| WalletError::Note)?;
            let expected = view
                .network_descriptor()
                .nam_genesis()
                .opening(position)
                .map_err(|_| WalletError::Note)?;
            if u64::from(data.output_index) != data.position || expected != opening {
                return Err(WalletError::Note);
            }
        } else {
            if !checked.payments.contains_key(&association.tid) {
                let selected = self
                    .store
                    .payment_position(&association.tid)?
                    .ok_or(WalletError::History)?;
                let row = view.payment(selected.global_index).map_err(history)?;
                let candidate = cec_nam::operation::Candidate::decode(&row.payment)
                    .map_err(|_| WalletError::History)?;
                if selected.global_index >= view.payment_count()
                    || row.tx != association.tid
                    || selected.height != row.height
                    || selected.index != row.index
                    || selected.first_position != row.first_position
                    || view.applied(&association.tid).map_err(history)?
                        != Some((row.height, row.index))
                    || candidate.identity().map_err(|_| WalletError::History)? != association.tid
                    || candidate.body.context != *view.network_descriptor().nam_context()
                {
                    return Err(WalletError::Note);
                }
                checked.payments.insert(
                    association.tid,
                    OrdinaryPayment {
                        height: row.height,
                        first_position: row.first_position,
                        body: candidate.body,
                    },
                );
            }
            let payment = checked
                .payments
                .get(&association.tid)
                .ok_or(WalletError::History)?;
            require_ordinary_native_output(&payment.body, usize::from(data.output_index))?;
            if payment.height != association.accepted_height
                || payment
                    .first_position
                    .checked_add(u64::from(data.output_index))
                    != Some(data.position)
                || payment
                    .body
                    .outputs
                    .get(usize::from(data.output_index))
                    .map(|cm| cm.bytes())
                    != Some(data.commitment)
            {
                return Err(WalletError::Note);
            }
        }
        if opening.owner != checked.owner
            || opening
                .nullifier(checked.secret.field())
                .map_err(|_| WalletError::Note)?
                .bytes()
                != data.nullifier
            || view.commitment(data.position).map_err(history)? != data.commitment
        {
            return Err(WalletError::Note);
        }
        let membership = view.nam_witness(data.position).map_err(history)?;
        if u64::from(membership.position) != data.position
            || membership
                .root(FieldBytes::new(data.commitment).map_err(|_| WalletError::Note)?)
                .bytes()
                != checked.root
        {
            return Err(WalletError::Note);
        }
        self.store.check_joint_selection(checked.selection)?;
        let witness = SpendWitness::new(opening.clone(), checked.secret.field(), membership)
            .map_err(|_| WalletError::Note)?;
        Ok(CheckedOrdinaryNote { opening, witness })
    }

    /// Validate every expected current sender change before one existing wallet
    /// commit retires inputs and installs the complete change collection.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_complete_nam_changes(
        &mut self,
        view: &mut VerifiedIncremental,
        inclusion: CheckedInclusion,
        command: Id,
        worker: &PinnedWorker,
    ) -> Result<Vec<Id>> {
        let frames = self
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::Artifact)?;
        self.pndr_complete_nam_changes_frames(view, inclusion, command, &frames, worker)
    }

    /// Fault input only: route an incomplete/corrupt frame collection through
    /// the identical production validator. No note or finality token is minted.
    #[cfg(all(test, feature = "pndr-send-candidate"))]
    pub(crate) fn pndr_test_complete_with_frames(
        &mut self,
        view: &mut VerifiedIncremental,
        inclusion: CheckedInclusion,
        command: Id,
        frames: &[crate::wallet_store::pndr_send_store::DeliveryFrames],
        worker: &PinnedWorker,
    ) -> Result<Vec<Id>> {
        self.pndr_complete_nam_changes_frames(view, inclusion, command, frames, worker)
    }

    #[cfg(feature = "pndr-send-candidate")]
    fn pndr_complete_nam_changes_frames(
        &mut self,
        view: &mut VerifiedIncremental,
        inclusion: CheckedInclusion,
        command: Id,
        frames: &[crate::wallet_store::pndr_send_store::DeliveryFrames],
        worker: &PinnedWorker,
    ) -> Result<Vec<Id>> {
        self.pndr_context(view)?;
        if inclusion.selection_hash != view.selection_hash()
            || inclusion.expected_private_generation != self.store.generation()
        {
            return Err(WalletError::JournalRollback);
        }
        let outbox = self
            .store
            .pndr_outbox(&command)?
            .ok_or(WalletError::Artifact)?;
        let intent = self.store.intent_data(&command)?;
        let request = self
            .store
            .pndr_send_request(&command)?
            .ok_or(WalletError::Artifact)?;
        if outbox.tx != inclusion.tx
            || intent.inputs != inclusion.consumed
            || frames.len() != outbox.outputs.len()
        {
            return Err(WalletError::Artifact);
        }
        let owner = self.nam_owner()?;
        let position = self
            .store
            .payment_position(&outbox.tx)?
            .ok_or(WalletError::History)?;
        let candidate = cec_nam::operation::Candidate::decode(&outbox.bytes)
            .map_err(|_| WalletError::Artifact)?;
        if candidate.identity().map_err(|_| WalletError::Artifact)? != outbox.tx
            || candidate.body.context != *view.network_descriptor().nam_context()
            || candidate.body.outputs.len() != outbox.outputs.len()
        {
            return Err(WalletError::Artifact);
        }
        let mut changes = Vec::new();
        for (index, output) in outbox.outputs.iter().enumerate() {
            if output.role == 3 {
                // Protected C is retained participant DATA, never an ordinary
                // note or sender change. Inclusion already authenticated the
                // candidate; independently approved trade/contact closure is
                // owned by the swap store audit, not by this packet.
                let package = cec_crypto::pndr_escrow::ParticipantPackage::decode(&output.payload)
                    .map_err(|_| WalletError::Artifact)?;
                let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
                    return Err(WalletError::Artifact);
                };
                let statement = cec_nam::swap::Statement::decode(statement)
                    .map_err(|_| WalletError::Artifact)?;
                if statement.branch != cec_nam::swap::Branch::Funding
                    || index != 0
                    || usize::from(package.output_index()) != index
                    || package.candidate() != outbox.tx
                    || package.commitment() != candidate.body.outputs[index]
                    || package.commitment() != statement.escrow
                    || package.consumption() != statement.consumption
                    || package
                        .opening()
                        .intent()
                        .commitment()
                        .map_err(|_| WalletError::Artifact)?
                        != statement.intent
                    || package.opening().intent().context != candidate.body.context
                    || package.opening().intent().native_bindings
                        != view
                            .network_descriptor()
                            .swap_native_bindings()
                            .map_err(|_| WalletError::Network)?
                {
                    return Err(WalletError::Artifact);
                }
                continue;
            }
            let expected = Payload::decode(&output.payload).map_err(|_| WalletError::Artifact)?;
            if output.role != 2 {
                continue;
            }
            if expected.opening.owner != owner {
                return Err(WalletError::Note);
            }
            if expected.output_index as usize != index || expected.transaction != outbox.tx {
                return Err(WalletError::Note);
            }
            let delivery = DeliveryData {
                sequence: 0,
                cursor: Vec::new(),
                frame: frames[index].note.clone(),
            };
            let state = DeliveryState {
                disposition: ImportDisposition::Pending,
                next_payment: position.global_index,
                nullifier: None,
            };
            let opened = self
                .pndr_open(view, &delivery.frame, worker)?
                .ok_or(WalletError::RecoveryGuarded)?;
            if !opened.internal || opened.payload != expected {
                return Err(WalletError::Note);
            }
            let plan = self.pndr_prepare_delivery(view, &delivery, state, worker)?;
            if plan.selection != inclusion.selection_hash
                || plan.generation != inclusion.expected_private_generation
                || plan.state.disposition != ImportDisposition::Imported
                || plan.spend.is_some()
            {
                return Err(WalletError::Note);
            }
            let note = plan.note.ok_or(WalletError::RecoveryGuarded)?;
            let association = plan.association.ok_or(WalletError::RecoveryGuarded)?;
            self.pndr_eligibility_context(view, note.nullifier)?;
            drop(self.pndr_eligible_note(view, &note, &association)?);
            changes.push((note, association));
        }
        if changes.len() != request.changes.len() {
            return Err(WalletError::Note);
        }
        for ((note, _), (asset, amount)) in changes.iter().zip(&request.changes) {
            let opening = note.opening()?;
            if opening.asset != *asset || opening.amount != *amount || opening.owner != owner {
                return Err(WalletError::Note);
            }
        }
        self.store.check_joint_selection(inclusion.selection_hash)?;
        if self.store.generation() != inclusion.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        let ids = changes.iter().map(|(note, _)| note.nullifier).collect();
        self.store
            .pndr_complete_nam_imports(outbox.tx, &inclusion.consumed, &changes)?;
        self.refresh_view(view)?;
        Ok(ids)
    }
}
