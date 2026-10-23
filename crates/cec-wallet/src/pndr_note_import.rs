//! Default-off receive-only ND1 actor. Envelope integrity, native ownership and
//! authentic accepted history are separate checked boundaries.
use super::*;
use crate::pndr_envelope::{self, DeliveryGrant, ErrorKind, PinnedWorker};
use crate::wallet_store::pndr_import::{
    DeliveryData, DeliveryState, GrantData, ImportAssociation, ImportDisposition,
};
use cec_crypto::pndr_nd1::{self as nd1, Context, Package, Purpose, Reference};
use sha2::{Digest, Sha256};
use std::time::Duration;

/// Opaque prepared import. Only native validation below constructs it. Both
/// public selection and private generation are rechecked at publication.
pub(crate) struct PreparedImport {
    selection: Id,
    generation: u64,
    sequence: u64,
    state: DeliveryState,
    note: Option<NoteData>,
    association: Option<ImportAssociation>,
    spend: Option<OwnedSpendData>,
}
impl PreparedImport {
    pub(crate) fn disposition(&self) -> ImportDisposition {
        self.state.disposition
    }
}
struct OpenedDelivery {
    package: Package,
    reference: Option<Reference>,
}

#[cfg(feature = "pndr-send-candidate")]
fn atomic_sender_selection(
    inclusion: &CheckedInclusion,
    selection: Id,
    generation: u64,
) -> Result<()> {
    if inclusion.original.is_some()
        || inclusion.late_child.is_some()
        || inclusion.selection_hash != selection
        || inclusion.expected_private_generation != generation
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}
#[cfg(feature = "pndr-send-candidate")]
fn atomic_sender_change(
    note: &NoteData,
    association: &ImportAssociation,
    tx: Id,
    value: u64,
    expected: &crate::wallet_store::pndr_send_store::RetainedSenderChange,
) -> Result<()> {
    expected.check(tx, note, association)?;
    if !note.internal || note.origin != tx || note.value != value || association.tid != tx {
        return Err(WalletError::Note);
    }
    Ok(())
}

impl WalletV2 {
    pub(super) fn pndr_context(
        &mut self,
        view: &mut VerifiedIncremental,
    ) -> Result<PaymentContext> {
        self.store.check_joint_selection(view.selection_hash())?;
        let meta = self.store.metadata()?;
        let binding = meta.binding.as_ref().ok_or(WalletError::NotSynchronized)?;
        let context = view.context();
        if !view.network_descriptor().is_pndr_public_candidate()
            || context.profile != cec_crypto::pndr_public::descriptor_id()
            || meta.network != context.network
            || meta.profile != context.profile
            || binding.config != context.config
            || binding.genesis != view.genesis_hash()
            || binding.fee != view.network_descriptor().fee()
            || meta.recovery_v2
        {
            return Err(WalletError::Network);
        }
        if meta.seed_only_guard || meta.contradiction_guard {
            return Err(WalletError::RecoveryGuarded);
        }
        for floor in [&meta.observed_floor, &meta.private_floor]
            .into_iter()
            .flatten()
        {
            if floor.height > view.height()
                || view.state_hash_at(floor.height).map_err(history)? != floor.state_hash
            {
                return Err(WalletError::History);
            }
        }
        // This read also checks the protected lease even for genesis/empty rows.
        view.state_hash_at(view.height()).map_err(history)?;
        Ok(PaymentContext {
            network_id: context.network,
            config_hash: context.config,
            profile_id: context.profile,
            fee: binding.fee,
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
    /// Explicit local enrollment. Packet metadata never selects or creates a
    /// generation; restored keys must match their original encrypted enrollment.
    pub(crate) fn pndr_enroll_delivery(
        &mut self,
        view: &mut VerifiedIncremental,
        grant: &DeliveryGrant,
    ) -> Result<()> {
        self.pndr_grant_context(view, grant.context())?;
        let encoded = grant.context().encode();
        let seed = grant.seed_copy();
        let mut hash = Sha256::new();
        hash.update(b"CEC-ND1-LOCAL-GRANT-v1");
        hash.update(seed.as_slice());
        hash.update(encoded.as_slice());
        let commitment: Id = hash.finalize().into();
        let mut ring = self.store.pndr_ring()?;
        if let Some(old) = ring.iter_mut().find(|r| r.context == *encoded) {
            if old.seed_commitment != commitment {
                return Err(WalletError::Note);
            }
            match old.seed.as_ref() {
                // The original grant is already selected and available. The
                // authority check above remains mandatory for this read-only
                // result; no new private head or provider publication is needed.
                Some(retained) if *retained == *seed => return Ok(()),
                Some(_) => return Err(WalletError::Note),
                None => old.seed = Some(*seed),
            }
        } else {
            ring.push(GrantData {
                context: encoded.to_vec(),
                seed_commitment: commitment,
                seed: Some(*seed),
            });
        }
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.pndr_write_ring(&ring)?;
        self.refresh_view(view)
    }
    /// Fault injection only: simulate a missing required key without exposing
    /// key retirement through the normal wallet API. Rotation retains old keys.
    #[cfg(test)]
    pub(crate) fn pndr_test_remove_delivery_key(
        &mut self,
        view: &mut VerifiedIncremental,
        role: u8,
        generation: u64,
    ) -> Result<()> {
        self.pndr_context(view)?;
        let mut ring = self.store.pndr_ring()?;
        let mut found = false;
        for row in &mut ring {
            let context = Context::decode(&row.context).map_err(|_| WalletError::Artifact)?;
            if context.role() == role && context.generation() == generation {
                row.seed = None;
                found = true;
            }
        }
        if !found {
            return Err(WalletError::Artifact);
        }
        self.store.pndr_write_ring(&ring)?;
        self.refresh_view(view)
    }
    fn pndr_open(
        &mut self,
        view: &mut VerifiedIncremental,
        frame: &[u8],
        reference: Option<&[u8]>,
        worker: &PinnedWorker,
    ) -> Result<Option<OpenedDelivery>> {
        nd1::parse_frame(frame, Purpose::Note).map_err(|_| WalletError::Artifact)?;
        if let Some(reference) = reference {
            nd1::parse_frame(reference, Purpose::LaterReference)
                .map_err(|_| WalletError::Artifact)?;
        }
        let ring = self.store.pndr_ring()?;
        for row in &ring {
            let context = Context::decode(&row.context).map_err(|_| WalletError::Artifact)?;
            self.pndr_grant_context(view, &context)?;
            if context.purpose() != Purpose::Note {
                continue;
            }
            let Some(seed) = row.seed else {
                continue;
            };
            let grant = DeliveryGrant::new(seed, context.clone());
            let opened = match pndr_envelope::open(worker, &grant, frame, Duration::from_secs(10)) {
                Ok(opened) => opened,
                Err(error) if error.kind() == ErrorKind::Authentication => continue,
                Err(_) => return Err(WalletError::Artifact),
            };
            let package = opened.package().map_err(|_| WalletError::Note)?;
            if package.role != context.role() || package.generation != context.generation() {
                return Err(WalletError::Note);
            }
            self.pndr_note(&package)?;
            let reference = if let Some(frame) = reference {
                let mut result = None;
                for row in &ring {
                    let expected =
                        Context::decode(&row.context).map_err(|_| WalletError::Artifact)?;
                    if expected.purpose() != Purpose::LaterReference
                        || expected.role() != context.role()
                        || expected.generation() != context.generation()
                    {
                        continue;
                    }
                    let Some(seed) = row.seed else {
                        continue;
                    };
                    self.pndr_grant_context(view, &expected)?;
                    match pndr_envelope::open(
                        worker,
                        &DeliveryGrant::new(seed, expected),
                        frame,
                        Duration::from_secs(10),
                    ) {
                        Ok(opened) => {
                            result = Some(opened.reference().map_err(|_| WalletError::Note)?);
                            break;
                        }
                        Err(error) if error.kind() == ErrorKind::Authentication => (),
                        Err(_) => return Err(WalletError::Artifact),
                    }
                }
                if result
                    .as_ref()
                    .is_some_and(|r| r.eid != package.eid || r.slot != package.slot)
                {
                    return Err(WalletError::Note);
                }
                // A missing optional reference key is not missing note
                // authority. Authentic local EID/slot history can join it.
                result
            } else {
                None
            };
            return Ok(Some(OpenedDelivery { package, reference }));
        }
        Ok(None)
    }
    fn pndr_note(&mut self, package: &Package) -> Result<Note> {
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let raw = &package.opening;
        let address = Option::<cec_crypto::Address>::from(
            cec_crypto::Address::from_raw_address_bytes(&raw.address),
        )
        .ok_or(WalletError::Note)?;
        let scope = fvk.scope_for_address(&address).ok_or(WalletError::Note)?;
        if (package.role == 2) != (scope == Scope::Internal)
            || !matches!(package.role, 1 | 2)
            || raw.version != 3
        {
            return Err(WalletError::Note);
        }
        let rho = Option::<Rho>::from(Rho::from_bytes(&raw.rho)).ok_or(WalletError::Note)?;
        let seed = Option::<RandomSeed>::from(RandomSeed::from_bytes(raw.rseed, &rho))
            .ok_or(WalletError::Note)?;
        let note = Option::<Note>::from(Note::from_parts(
            address,
            NoteValue::from_raw(raw.value),
            rho,
            seed,
            NoteVersion::V3,
        ))
        .ok_or(WalletError::Note)?;
        if ExtractedNoteCommitment::from(note.commitment()).to_bytes() != raw.cmx {
            return Err(WalletError::Note);
        }
        Ok(note)
    }
    pub(crate) fn pndr_intake(
        &mut self,
        view: &mut VerifiedIncremental,
        cursor: &[u8],
        frame: &[u8],
        reference: Option<&[u8]>,
        worker: &PinnedWorker,
    ) -> Result<u64> {
        self.pndr_context(view).map_err(|error| {
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            eprintln!("S18_INTAKE_STAGE CONTEXT {error}");
            error
        })?;
        if cursor.len() > 512 {
            return Err(WalletError::Limit);
        }
        let disposition = if self
            .pndr_open(view, frame, reference, worker)
            .map_err(|error| {
                #[cfg(all(test, feature = "pndr-local-network-candidate"))]
                eprintln!("S18_INTAKE_STAGE OPEN {error}");
                error
            })?
            .is_some()
        {
            ImportDisposition::Pending
        } else {
            ImportDisposition::WaitingKey
        };
        self.store
            .check_joint_selection(view.selection_hash())
            .map_err(|error| {
                #[cfg(all(test, feature = "pndr-local-network-candidate"))]
                eprintln!("S18_INTAKE_STAGE SELECTION {error}");
                error
            })?;
        let sequence = self
            .store
            .pndr_retain_delivery(cursor, frame, reference, disposition)
            .map_err(|error| {
                #[cfg(all(test, feature = "pndr-local-network-candidate"))]
                eprintln!("S18_INTAKE_STAGE RETAIN {error}");
                error
            })?;
        self.refresh_view(view).map_err(|error| {
            #[cfg(all(test, feature = "pndr-local-network-candidate"))]
            eprintln!("S18_INTAKE_STAGE REFRESH {error}");
            error
        })?;
        Ok(sequence)
    }
    pub(crate) fn pndr_prepare(
        &mut self,
        view: &mut VerifiedIncremental,
        sequence: u64,
        worker: &PinnedWorker,
        crypto: &NativeCrypto,
    ) -> Result<PreparedImport> {
        self.pndr_context(view)?;
        let delivery = self.store.pndr_delivery(sequence)?;
        let state = self.store.pndr_delivery_state(sequence)?;
        self.pndr_prepare_delivery(view, &delivery, state, worker, crypto)
    }
    fn pndr_prepare_delivery(
        &mut self,
        view: &mut VerifiedIncremental,
        delivery: &DeliveryData,
        mut state: DeliveryState,
        worker: &PinnedWorker,
        crypto: &NativeCrypto,
    ) -> Result<PreparedImport> {
        let context = self.pndr_context(view)?;
        let sequence = delivery.sequence;
        let mut plan = PreparedImport {
            selection: view.selection_hash(),
            generation: self.store.generation(),
            sequence,
            state: state.clone(),
            note: None,
            association: None,
            spend: None,
        };
        if state.disposition == ImportDisposition::Refused {
            return Ok(plan);
        }
        let Some(opened) =
            self.pndr_open(view, &delivery.frame, delivery.reference.as_deref(), worker)?
        else {
            // A previously imported note remains installed when a delivery key
            // is unavailable; no status label can erase its identity or locks.
            if state.disposition == ImportDisposition::Imported {
                return Ok(plan);
            }
            plan.state.disposition = ImportDisposition::WaitingKey;
            return Ok(plan);
        };
        let package = opened.package;
        let note = self.pndr_note(&package)?;
        let fvk = crate::retained_viewing_key(&self.spending_key()?);
        let nf = note.nullifier(&fvk).to_bytes();
        let end = state
            .next_payment
            .saturating_add(128)
            .min(view.payment_count());
        for index in state.next_payment..end {
            let row = view.payment(index).map_err(history)?;
            let candidate =
                cec_crypto::pndr_public::parse(&row.payment).map_err(|_| WalletError::History)?;
            if candidate.effects.id() != package.eid {
                state.next_payment = index + 1;
                continue;
            }
            if opened.reference.as_ref().is_some_and(|r| r.tid != row.tx) {
                state.next_payment = index + 1;
                continue;
            }
            if cec_crypto::pndr_public::transaction_id(&row.payment) != row.tx
                || view.applied(&row.tx).map_err(history)? != Some((row.height, row.index))
            {
                return Err(WalletError::History);
            }
            let anchor = candidate.effects.anchor;
            if !view.accepted_root(&anchor).map_err(history)? {
                return Err(WalletError::History);
            }
            struct Root(Id);
            impl RootMembership for Root {
                fn contains_root(&self, id: &Id) -> bool {
                    self.0 == *id
                }
            }
            let checked = crypto
                .verify_checked_payment(
                    &row.payment,
                    &context,
                    &view.genesis_hash(),
                    &Root(anchor),
                    view.network_descriptor().payment_profile(),
                )
                .map_err(|_| WalletError::Crypto)?;
            let slot = usize::from(package.slot);
            let position = row
                .first_position
                .checked_add(slot as u64)
                .ok_or(WalletError::Arithmetic)?;
            if slot > 1
                || checked.tx_id() != &row.tx
                || checked.commitments()[slot] != package.opening.cmx
                || candidate.effects.actions[slot].nf != package.opening.rho
                || view.commitment(position).map_err(history)? != package.opening.cmx
            {
                plan.state.disposition = ImportDisposition::Refused;
                return Ok(plan);
            }
            let path = view.witness(position).map_err(history)?;
            if u64::from(path.position()) != position
                || path
                    .root(ExtractedNoteCommitment::from(note.commitment()))
                    .to_bytes()
                    != view.root()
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
            let data = NoteData {
                origin: row.tx,
                action: package.slot,
                nullifier: nf,
                commitment: package.opening.cmx,
                recipient: package.opening.address.to_vec(),
                value: package.opening.value,
                rho: package.opening.rho,
                rseed: package.opening.rseed,
                note_version: 3,
                internal: package.role == 2,
                position: Some(position),
            };
            let association = ImportAssociation {
                network: context.network_id,
                genesis: view.genesis_hash(),
                profile: context.profile_id,
                eid: package.eid,
                tid: row.tx,
                action: package.slot,
                commitment: package.opening.cmx,
                nullifier: nf,
                position,
                accepted_height: row.height,
                accepted_state: view.state_hash_at(row.height).map_err(history)?,
                memo: package.opening.memo.to_vec(),
            };
            if let Some(old) = self.store.pndr_association(&nf)? {
                let mut same = association.clone();
                same.memo = old.memo.clone();
                if old != same {
                    plan.state.disposition = ImportDisposition::Refused;
                    return Ok(plan);
                }
            }
            state = DeliveryState {
                disposition: ImportDisposition::Imported,
                next_payment: index,
                nullifier: Some(nf),
            };
            self.store.check_joint_selection(view.selection_hash())?;
            plan.state = state;
            plan.note = Some(data);
            plan.association = Some(association);
            plan.spend = spend;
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
    /// Finish the exact ordinary sender after authenticated inclusion. All
    /// native/envelope/eligibility checks precede one private selection; no
    /// replacement payment, new grant or reconstructed signing state is used.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_complete_sender_change_atomic(
        &mut self,
        view: &mut VerifiedIncremental,
        inclusion: CheckedInclusion,
        command: Id,
        cursor: &[u8],
        predecessor_count: u64,
        worker: &PinnedWorker,
        crypto: &NativeCrypto,
    ) -> Result<(u64, Id)> {
        self.pndr_context(view)?;
        atomic_sender_selection(&inclusion, view.selection_hash(), self.store.generation())?;
        self.store.check_joint_selection(inclusion.selection_hash)?;
        let (outbox, expected_change) = self.store.pndr_outbox_with_change(&command)?;
        let intent = self.store.intent_data(&command)?;
        let frames = self
            .store
            .pndr_frames(&command)?
            .ok_or(WalletError::Artifact)?;
        if outbox.tx != inclusion.tx
            || intent.original.is_some()
            || frames.len() != 2
            || intent.inputs != inclusion.consumed
        {
            return Err(WalletError::Artifact);
        }
        let progress = self.store.pndr_progress()?;
        let sequence = predecessor_count.checked_add(1).ok_or(WalletError::Limit)?;
        if progress.delivered < predecessor_count || progress.delivered > sequence {
            return Err(WalletError::Artifact);
        }
        let planned = self.store.pndr_plan_delivery(
            cursor,
            &frames[1].note,
            Some(&frames[1].reference),
            ImportDisposition::Pending,
        )?;
        if planned.data().sequence != sequence
            || !matches!(
                planned.state().disposition,
                ImportDisposition::Pending | ImportDisposition::Imported
            )
        {
            return Err(WalletError::Artifact);
        }
        // This index was installed only by the same genuine selected history.
        // It is merely a bounded lookup hint: the shared native validator below
        // rechecks the payment, inclusion, exact opening and witness itself.
        let position = self
            .store
            .payment_position(&outbox.tx)?
            .ok_or(WalletError::History)?;
        let mut state = planned.state();
        state.next_payment = position.global_index;
        let plan = self.pndr_prepare_delivery(view, planned.data(), state, worker, crypto)?;
        let note = plan.note.ok_or(WalletError::RecoveryGuarded)?;
        let association = plan.association.ok_or(WalletError::RecoveryGuarded)?;
        if plan.selection != inclusion.selection_hash
            || plan.generation != inclusion.expected_private_generation
            || plan.state.disposition != ImportDisposition::Imported
            || plan.spend.is_some()
        {
            return Err(WalletError::Note);
        }
        atomic_sender_change(
            &note,
            &association,
            outbox.tx,
            intent.change,
            &expected_change,
        )?;
        let nf = note.nullifier;
        self.pndr_eligibility_context(view, nf)?;
        // Use exactly the ordinary eligibility proof before anything is retired.
        // The private spending key is call-local and is dropped before commit.
        drop(self.pndr_eligible_note(view, &note, &association)?);
        if self.store.generation() != inclusion.expected_private_generation {
            return Err(WalletError::JournalRollback);
        }
        self.store.check_joint_selection(inclusion.selection_hash)?;
        self.store.pndr_complete_sender_import(
            outbox.tx,
            &expected_change,
            &inclusion.consumed,
            planned,
            plan.state,
            note,
            association,
        )?;
        self.refresh_view(view)?;
        Ok((sequence, nf))
    }

    pub(crate) fn pndr_reconcile(
        &mut self,
        view: &mut VerifiedIncremental,
        worker: &PinnedWorker,
        crypto: &NativeCrypto,
    ) -> Result<(u64, u64)> {
        self.pndr_context(view)?;
        let progress = self.store.pndr_progress()?;
        if progress.delivered == 0 {
            return Ok((0, 0));
        }
        let start = if progress.reconciled >= progress.delivered {
            1
        } else {
            progress.reconciled + 1
        };
        let end = start.saturating_add(127).min(progress.delivered);
        let mut imported = 0;
        for sequence in start..=end {
            let plan = self.pndr_prepare(view, sequence, worker, crypto)?;
            if self.pndr_commit(plan)? == ImportDisposition::Imported {
                imported += 1;
            }
            self.refresh_view(view)?;
        }
        Ok((end - start + 1, imported))
    }
    /// Read-only native eligibility route. No outbox or release is constructed.
    pub(crate) fn pndr_eligible(
        &mut self,
        view: &mut VerifiedIncremental,
        nf: Id,
    ) -> Result<SpendInput> {
        self.pndr_eligibility_context(view, nf)?;
        let association = self.store.pndr_association(&nf)?.ok_or(WalletError::Note)?;
        let data = self.store.note_data(&nf)?.ok_or(WalletError::Note)?;
        self.pndr_eligible_note(view, &data, &association)
    }
    fn pndr_eligibility_context(&mut self, view: &mut VerifiedIncremental, nf: Id) -> Result<()> {
        self.pndr_context(view)?;
        if self.store.lock_data(&nf)?.is_some()
            || view.spend(&nf).map_err(history)?.is_some()
            || view.sealed_by(&nf).map_err(history)?.is_some()
        {
            return Err(WalletError::RecoveryGuarded);
        }
        Ok(())
    }
    // Also used by status to recheck ownership/witnesses before separately
    // applying fresh spend, seal and lock eligibility checks.
    pub(super) fn pndr_eligible_note(
        &mut self,
        view: &mut VerifiedIncremental,
        data: &NoteData,
        association: &ImportAssociation,
    ) -> Result<SpendInput> {
        if data.position != Some(association.position)
            || data.commitment != association.commitment
            || data.origin != association.tid
            || view.applied(&association.tid).map_err(history)?.is_none()
        {
            return Err(WalletError::Note);
        }
        let sk = self.spending_key()?;
        let fvk = crate::retained_viewing_key(&sk);
        let note = reconstruct(data, &fvk)?;
        if note.value().inner() == 0
            || view.commitment(association.position).map_err(history)? != data.commitment
        {
            return Err(WalletError::Note);
        }
        let path = view.witness(association.position).map_err(history)?;
        if u64::from(path.position()) != association.position
            || path
                .root(ExtractedNoteCommitment::from(note.commitment()))
                .to_bytes()
                != view.root()
            || !view.accepted_root(&view.root()).map_err(history)?
        {
            return Err(WalletError::Note);
        }
        self.store.check_joint_selection(view.selection_hash())?;
        Ok(SpendInput {
            spending_key: sk,
            note,
            path,
        })
    }
    /// Test-only reservation uses the same native durable intent/lock machinery.
    /// It intentionally exposes no proof, cancellation, outbox or submission.
    #[cfg(test)]
    pub(crate) fn pndr_reserve_for_test(
        &mut self,
        view: &mut VerifiedIncremental,
        nf: Id,
        command: Id,
    ) -> Result<()> {
        let input = self.pndr_eligible(view, nf)?;
        let context = self.pndr_context(view)?;
        let amount = input
            .note
            .value()
            .inner()
            .checked_sub(context.fee)
            .filter(|v| *v > 0)
            .ok_or(WalletError::Insufficient)?;
        let fvk = crate::retained_viewing_key(&input.spending_key);
        let request = IntentData {
            id: command,
            original: None,
            snapshot: CursorData {
                height: view.height(),
                state_hash: view.state_hash(),
            },
            anchor: view.root(),
            inputs: vec![nf],
            receiver: fvk
                .address_at(0u32, Scope::External)
                .to_raw_address_bytes()
                .to_vec(),
            amount,
            change: 0,
            change_index: None,
            sequence: 0,
            witnesses: vec![WitnessData {
                position: input.path.position(),
                siblings: input
                    .path
                    .auth_path()
                    .iter()
                    .map(|v| v.to_bytes())
                    .collect(),
            }],
            selection_hash: view.selection_hash(),
        };
        let limit =
            crate::wallet_store::receipt_parser_max(view.network_descriptor().roster())? as u64;
        self.store.check_joint_selection(view.selection_hash())?;
        self.store.reserve_intent_budget(request, limit)?;
        self.refresh_view(view)
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod atomic_sender_completion_tests {
    use super::*;

    #[test]
    fn atomic_sender_completion_rejects_foreign_or_outdated_selection_and_generation() {
        let inclusion = CheckedInclusion {
            tx: [1; 32],
            original: None,
            consumed: vec![[2; 32]],
            late_child: None,
            selection_hash: [3; 32],
            expected_private_generation: 4,
        };
        atomic_sender_selection(&inclusion, [3; 32], 4).unwrap();
        assert!(atomic_sender_selection(&inclusion, [9; 32], 4).is_err());
        assert!(atomic_sender_selection(&inclusion, [3; 32], 5).is_err());
        let foreign = CheckedInclusion {
            original: Some([8; 32]),
            ..inclusion
        };
        assert!(atomic_sender_selection(&foreign, [3; 32], 4).is_err());
    }
    #[test]
    fn atomic_sender_completion_checks_exact_native_change_shape_before_retirement() {
        for slot in 0..=1 {
            let tx = [1; 32];
            let note = NoteData {
                origin: tx,
                action: slot,
                nullifier: [2; 32],
                commitment: [3; 32],
                recipient: vec![4; 43],
                value: 5,
                rho: [6; 32],
                rseed: [7; 32],
                note_version: 3,
                internal: true,
                position: Some(1),
            };
            let association = ImportAssociation {
                network: [8; 32],
                genesis: [9; 32],
                profile: [10; 32],
                eid: [11; 32],
                tid: tx,
                action: slot,
                commitment: note.commitment,
                nullifier: note.nullifier,
                position: 1,
                accepted_height: 1,
                accepted_state: [12; 32],
                memo: vec![],
            };
            let expected = crate::wallet_store::pndr_send_store::RetainedSenderChange::fixture(
                &note,
                &association,
            );
            atomic_sender_change(&note, &association, tx, 5, &expected).unwrap();
            for field in 0..8 {
                let mut wrong = note.clone();
                match field {
                    0 => wrong.origin = [99; 32],
                    1 => wrong.value = 6,
                    2 => wrong.internal = false,
                    3 => wrong.action = 1 - slot,
                    4 => wrong.commitment = [99; 32],
                    5 => wrong.rho = [99; 32],
                    6 => wrong.rseed = [99; 32],
                    _ => wrong.recipient[0] ^= 1,
                }
                assert!(atomic_sender_change(&wrong, &association, tx, 5, &expected).is_err());
            }
            for field in 0..4 {
                let mut wrong = association.clone();
                match field {
                    0 => wrong.tid = [99; 32],
                    1 => wrong.action = 1 - slot,
                    2 => wrong.eid = [99; 32],
                    _ => wrong.position += 1,
                }
                assert!(atomic_sender_change(&note, &wrong, tx, 5, &expected).is_err());
            }
        }
    }
}
