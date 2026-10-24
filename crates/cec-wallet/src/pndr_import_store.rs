//! ND1 delivery DATA in the existing encrypted native index. These records
//! cannot authenticate an envelope, an accepted output, or a spendable balance.
use super::*;

const PROGRESS: &[u8] = b"nd1-progress/";
const DELIVERY: &[u8] = b"p/nd1-delivery/";
const STATE: &[u8] = b"nd1-delivery-state/";
const RING: &[u8] = b"nd1-ring/";

#[derive(Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) enum ImportDisposition {
    WaitingKey,
    Pending,
    Imported,
    Refused,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeliveryData {
    pub sequence: u64,
    pub cursor: Vec<u8>,
    pub frame: Vec<u8>,
    pub reference: Option<Vec<u8>>,
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct DeliveryState {
    pub disposition: ImportDisposition,
    pub next_payment: u64,
    pub nullifier: Option<Id>,
}
#[derive(Clone, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportProgress {
    pub delivered: u64,
    pub reconciled: u64,
    pub completed: u64,
    pub cursor: Vec<u8>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct GrantData {
    pub context: Vec<u8>,
    pub seed_commitment: Id,
    pub seed: Option<[u8; 32]>,
}
impl Drop for GrantData {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        self.seed.zeroize();
    }
}
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct ImportAssociation {
    pub network: Id,
    pub genesis: Id,
    pub profile: Id,
    pub eid: Id,
    pub tid: Id,
    pub action: u8,
    pub commitment: Id,
    pub nullifier: Id,
    pub position: u64,
    pub accepted_height: u64,
    pub accepted_state: Id,
    pub memo: Vec<u8>,
}
fn state_key(sequence: u64) -> Result<CurrentIndexKey> {
    CurrentIndexKey::new(&sequence_key(STATE, sequence))
}

/// Call-local intake DATA. Construction rechecks the current retained cursor;
/// no value here authenticates an envelope, native output or spending authority.
pub(crate) struct PlannedDelivery {
    data: DeliveryData,
    state: DeliveryState,
    progress: ImportProgress,
    generation: u64,
    fresh: bool,
}
impl PlannedDelivery {
    pub(crate) fn data(&self) -> &DeliveryData {
        &self.data
    }
    pub(crate) fn state(&self) -> DeliveryState {
        self.state.clone()
    }
}

impl WalletStore {
    /// Negative guard fixture only. This does not install a note or mint public
    /// authority, and no corresponding production mutation API exists.
    #[cfg(test)]
    pub(crate) fn pndr_test_guard(
        &mut self,
        seed_only: bool,
        floor: Option<CursorData>,
    ) -> Result<()> {
        self.ensure_committed()?;
        let mut batch = self.batch();
        batch.metadata.seed_only_guard = seed_only;
        if let Some(floor) = floor {
            batch.metadata.observed_floor = Some(floor.clone());
            batch.metadata.private_floor = Some(floor);
        }
        self.commit(batch)
    }
    pub(crate) fn pndr_progress(&mut self) -> Result<ImportProgress> {
        self.ensure_committed()?;
        Ok(self
            .optional(CurrentIndexKey::new(PROGRESS)?.as_bytes())?
            .unwrap_or_default())
    }
    pub(crate) fn pndr_ring(&mut self) -> Result<Vec<GrantData>> {
        self.ensure_committed()?;
        Ok(self
            .optional(CurrentIndexKey::new(RING)?.as_bytes())?
            .unwrap_or_default())
    }
    pub(crate) fn pndr_write_ring(&mut self, ring: &[GrantData]) -> Result<()> {
        self.ensure_committed()?;
        if ring.len() > 128 {
            return Err(WalletError::Limit);
        }
        let mut batch = self.batch();
        batch.current(CurrentIndexKey::new(RING)?, &ring)?;
        self.commit(batch)
    }
    pub(crate) fn pndr_delivery(&mut self, sequence: u64) -> Result<DeliveryData> {
        self.ensure_committed()?;
        let data: DeliveryData = self.required(&sequence_key(DELIVERY, sequence))?;
        if data.sequence != sequence {
            return Err(WalletError::Artifact);
        }
        Ok(data)
    }
    /// Read-only replay lookup over authenticated retained DATA, in bounded
    /// pages. Return the earliest exact pair if historical callers retained it
    /// more than once. A match does not authenticate an envelope or a payment;
    /// the wallet must still prepare and commit the ordinary checked import.
    pub(crate) fn pndr_find_delivery(
        &mut self,
        frame: &[u8],
        reference: Option<&[u8]>,
    ) -> Result<Option<u64>> {
        self.ensure_committed()?;
        let delivered = self.pndr_progress()?.delivered;
        let mut cursor = None;
        loop {
            let page =
                self.engine
                    .prefix(DELIVERY, cursor.as_ref(), 32, indexed_store::MAX_PAGE_BYTES)?;
            for (row, raw) in page.rows {
                let delivery: DeliveryData = decode(&raw)?;
                if delivery.sequence == 0
                    || delivery.sequence > delivered
                    || row != sequence_key(DELIVERY, delivery.sequence)
                {
                    return Err(WalletError::Artifact);
                }
                if delivery.frame == frame && delivery.reference.as_deref() == reference {
                    return Ok(Some(delivery.sequence));
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                return Ok(None);
            }
        }
    }

    pub(crate) fn pndr_delivery_state(&mut self, sequence: u64) -> Result<DeliveryState> {
        self.ensure_committed()?;
        self.required(state_key(sequence)?.as_bytes())
    }
    pub(crate) fn pndr_plan_delivery(
        &mut self,
        cursor: &[u8],
        frame: &[u8],
        reference: Option<&[u8]>,
        disposition: ImportDisposition,
    ) -> Result<PlannedDelivery> {
        self.ensure_committed()?;
        if cursor.len() > 512 {
            return Err(WalletError::Limit);
        }
        use cec_crypto::pndr_nd1::{self as nd1, Purpose};
        let policy = nd1::parse_frame(frame, Purpose::Note)
            .map_err(|_| WalletError::Artifact)?
            .policy;
        if let Some(reference) = reference {
            let reference_policy = nd1::parse_frame(reference, Purpose::LaterReference)
                .map_err(|_| WalletError::Artifact)?
                .policy;
            if reference_policy != policy {
                return Err(WalletError::Artifact);
            }
        }
        let mut progress = self.pndr_progress()?;
        if progress.delivered != 0 && progress.cursor == cursor {
            let data = self.pndr_delivery(progress.delivered)?;
            if data.cursor != cursor
                || data.frame != frame
                || data.reference.as_deref() != reference
            {
                return Err(WalletError::Artifact);
            }
            let state = self.pndr_delivery_state(progress.delivered)?;
            return Ok(PlannedDelivery {
                data,
                state,
                progress,
                generation: self.generation(),
                fresh: false,
            });
        }
        let sequence = progress
            .delivered
            .checked_add(1)
            .ok_or(WalletError::Limit)?;
        let data = DeliveryData {
            sequence,
            cursor: cursor.to_vec(),
            frame: frame.to_vec(),
            reference: reference.map(<[u8]>::to_vec),
        };
        let state = DeliveryState {
            disposition,
            next_payment: 0,
            nullifier: None,
        };
        progress.delivered = sequence;
        progress.cursor = cursor.to_vec();
        Ok(PlannedDelivery {
            data,
            state,
            progress,
            generation: self.generation(),
            fresh: true,
        })
    }
    pub(crate) fn pndr_retain_delivery(
        &mut self,
        cursor: &[u8],
        frame: &[u8],
        reference: Option<&[u8]>,
        disposition: ImportDisposition,
    ) -> Result<u64> {
        let planned = self.pndr_plan_delivery(cursor, frame, reference, disposition)?;
        let sequence = planned.data.sequence;
        if !planned.fresh {
            return Ok(sequence);
        }
        let mut batch = self.batch();
        Self::append_delivery_data(&mut batch, &planned)?;
        batch.current(state_key(sequence)?, &planned.state)?;
        batch.current(CurrentIndexKey::new(PROGRESS)?, &planned.progress)?;
        self.commit(batch)?;
        Ok(sequence)
    }
    fn append_delivery_data(batch: &mut Batch, planned: &PlannedDelivery) -> Result<()> {
        if planned.fresh {
            batch.retained(sequence_key(DELIVERY, planned.data.sequence), &planned.data)?;
        }
        Ok(())
    }
    pub(crate) fn pndr_association(&mut self, nf: &Id) -> Result<Option<ImportAssociation>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/nd1-native/", nf))
    }
    /// Exact imported-output DATA index; ownership and current eligibility are
    /// still verified by the wallet against its checked native payment/history.
    pub(crate) fn pndr_imported_nullifier_at_position(
        &mut self,
        position: u64,
    ) -> Result<Option<Id>> {
        self.ensure_committed()?;
        self.optional(&sequence_key(b"p/nd1-position/", position))
    }
    pub(crate) fn pndr_imported_nullifiers(
        &mut self,
        after: Option<Id>,
        limit: u16,
    ) -> Result<Vec<Id>> {
        self.ensure_committed()?;
        if limit == 0 || limit > 32 {
            return Err(WalletError::Limit);
        }
        let prefix = b"p/nd1-native/";
        let mut lower = after.map_or_else(|| prefix.to_vec(), |nf| key(prefix, &nf));
        if after.is_some() {
            lower.push(0);
        }
        let mut upper = prefix.to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            usize::from(limit),
            indexed_store::MAX_PAGE_BYTES,
        )?;
        let mut ids = Vec::with_capacity(page.rows.len());
        for (row, raw) in page.rows {
            let association: ImportAssociation = decode(&raw)?;
            if row != key(prefix, &association.nullifier) {
                return Err(WalletError::Artifact);
            }
            ids.push(association.nullifier);
        }
        Ok(ids)
    }
    #[cfg(test)]
    pub(crate) fn pndr_spent_association(&mut self, nf: &Id) -> Result<Option<OwnedSpendData>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/nd1-spent/", nf))
    }
    /// Invoked only after actor validation and exact current-generation/selection
    /// checks. Native note, association and local progress share ONE batch/head.
    pub(crate) fn pndr_publish_import(
        &mut self,
        sequence: u64,
        state: DeliveryState,
        note: Option<NoteData>,
        association: Option<ImportAssociation>,
        spend: Option<OwnedSpendData>,
    ) -> Result<ImportDisposition> {
        self.ensure_committed()?;
        let old = self.pndr_delivery_state(sequence)?;
        let progress = self.pndr_progress()?;
        let disposition = state.disposition;
        let mut batch = self.batch();
        if self.append_import(
            &mut batch,
            sequence,
            &old,
            progress,
            state,
            note,
            association,
            spend,
        )? {
            self.commit(batch)?;
        }
        Ok(disposition)
    }
    fn append_import(
        &mut self,
        batch: &mut Batch,
        sequence: u64,
        old: &DeliveryState,
        mut progress: ImportProgress,
        state: DeliveryState,
        note: Option<NoteData>,
        association: Option<ImportAssociation>,
        spend: Option<OwnedSpendData>,
    ) -> Result<bool> {
        if sequence == 0 || sequence > progress.delivered {
            return Err(WalletError::Artifact);
        }
        if let (Some(note), Some(mut association)) = (note, association) {
            if note.nullifier != association.nullifier
                || note.commitment != association.commitment
                || note.position != Some(association.position)
            {
                return Err(WalletError::Note);
            }
            // Native identity is nullifier-keyed, independent of wrapping, memo,
            // profile provenance and accepted transaction labels.
            if let Some(original) = self.pndr_association(&note.nullifier)? {
                association.memo = original.memo.clone();
                if original != association {
                    return Err(WalletError::Note);
                }
                let current = self.note_data(&note.nullifier)?.ok_or(WalletError::Note)?;
                if encode(&current)?.as_slice() != encode(&note)?.as_slice() {
                    return Err(WalletError::Note);
                }
            } else {
                let output = sequence_key(b"p/nd1-position/", association.position);
                if self
                    .optional::<Id>(&output)?
                    .is_some_and(|nf| nf != note.nullifier)
                {
                    return Err(WalletError::Note);
                }
                self.stage_note(batch, &note)?;
                batch.retained(key(b"p/nd1-native/", &note.nullifier), &association)?;
                batch.retained(output, &note.nullifier)?;
            }
            // A spent late note is never selected with an available-value row.
            // Locks are checked by stage_note and remain immutable on redelivery.
            if let Some(spent) = spend {
                if spent.nullifier != note.nullifier {
                    return Err(WalletError::Note);
                }
                batch.retained(key(b"p/nd1-spent/", &note.nullifier), &spent)?;
                batch
                    .removed
                    .push(note_value_key(note.value, &note.nullifier)?);
            }
        } else if state.disposition == ImportDisposition::Imported {
            // Cursor-only revisit of an already selected import whose old
            // delivery key is currently unavailable. No financial write occurs.
            let nf = state.nullifier.ok_or(WalletError::Artifact)?;
            if *old != state
                || self.pndr_association(&nf)?.is_none()
                || self.note_data(&nf)?.is_none()
            {
                return Err(WalletError::Artifact);
            }
        }
        // Native ownership, note identity and association were revalidated
        // above. An identical unspent import needs no new private head or remote
        // publication; changed spent/history/progress data still commits below.
        if state.disposition == ImportDisposition::Imported
            && *old == state
            && progress.reconciled == sequence
            && batch.retained.is_empty()
            && batch.current.is_empty()
            && batch.removed.is_empty()
        {
            return Ok(false);
        }
        if old.disposition != ImportDisposition::Imported
            && state.disposition == ImportDisposition::Imported
        {
            progress.completed = progress
                .completed
                .checked_add(1)
                .ok_or(WalletError::Limit)?;
        }
        progress.reconciled = sequence;
        batch.current(state_key(sequence)?, &state)?;
        batch.current(CurrentIndexKey::new(PROGRESS)?, &progress)?;
        Ok(true)
    }

    /// Actor-validated ordinary sender completion, selected in one private
    /// transaction. Pending intake is not separately selected: its exact source
    /// frames already exist in the durable outbox, and DeliveryData is retained
    /// together with the final native imported note and retirement history.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_complete_sender_import(
        &mut self,
        tx: Id,
        expected: &pndr_send_store::RetainedSenderChange,
        consumed: &[Id],
        planned: PlannedDelivery,
        state: DeliveryState,
        note: NoteData,
        association: ImportAssociation,
    ) -> Result<()> {
        self.ensure_committed()?;
        if self.generation() != planned.generation {
            return Err(WalletError::JournalRollback);
        }
        expected.check(tx, &note, &association)?;
        if state.disposition != ImportDisposition::Imported
            || state.nullifier != Some(note.nullifier)
            || !note.internal
            || note.origin != tx
            || association.tid != tx
            || consumed.contains(&note.nullifier)
        {
            return Err(WalletError::Note);
        }
        let mut batch = self.batch();
        let retired = self.append_included(&mut batch, tx, None, consumed, None)?;
        Self::append_delivery_data(&mut batch, &planned)?;
        let imported = self.append_import(
            &mut batch,
            planned.data.sequence,
            &planned.state,
            planned.progress,
            state,
            Some(note),
            Some(association),
            None,
        )?;
        if retired || imported {
            self.commit(batch)?;
        }
        Ok(())
    }
}

// Structural DATA fixture only. No HPKE/native validation or financial token.
#[cfg(test)]
pub(super) fn fixture_frame(
    policy: cec_crypto::pndr_nd1::EnvelopePolicy,
    purpose: cec_crypto::pndr_nd1::Purpose,
    fill: u8,
) -> Vec<u8> {
    use cec_crypto::pndr_nd1::{self as nd1, EnvelopePolicy};
    let mut bytes = vec![fill; policy.frame_len(purpose)];
    let prefix: &[u8] = match policy {
        EnvelopePolicy::Legacy => nd1::FRAME_PREFIX,
        EnvelopePolicy::PaddedV2 => b"PNDRND1E\x02\x00\x64\x7a\x00\x01\x00\x03",
    };
    bytes[..16].copy_from_slice(prefix);
    bytes[16..18].copy_from_slice(&1120u16.to_be_bytes());
    let ciphertext = (bytes.len() - nd1::HEADER_LEN) as u32;
    bytes[18..22].copy_from_slice(&ciphertext.to_be_bytes());
    bytes
}
#[cfg(all(test, feature = "pndr-send-candidate"))]
mod retention_policy_tests {
    use super::*;
    use cec_crypto::pndr_nd1::{EnvelopePolicy, Purpose};
    #[test]
    #[ignore = "S27b fresh scratch and existing genuine offline signed fixture required; DATA retention only"]
    fn catalog_identity_reuses_legacy_and_nonconsecutive_exact_deliveries() {
        let fixture = crate::pndr_current_state_tests::load().expect("CATALOG_CURRENT_FIXTURE");
        let receiver = fixture
            .fresh("catalog-cursor-replay", 2, 3)
            .expect("CATALOG_CURRENT_JOINT");
        let root = receiver.root;
        let mut store = receiver.wallet.store;
        drop(receiver.view);
        let note = fixture_frame(EnvelopePolicy::PaddedV2, Purpose::Note, 1);
        let reference = fixture_frame(EnvelopePolicy::PaddedV2, Purpose::LaterReference, 2);
        let second_note = fixture_frame(EnvelopePolicy::PaddedV2, Purpose::Note, 3);
        let second_reference = fixture_frame(EnvelopePolicy::PaddedV2, Purpose::LaterReference, 4);
        let legacy = b"pndr-owner-catalog-v1";
        let first = store
            .pndr_retain_delivery(legacy, &note, Some(&reference), ImportDisposition::Pending)
            .unwrap();
        let first_data = store.pndr_delivery(first).unwrap();
        // The original defect remains rejected by the strict storage contract.
        assert!(matches!(
            store.pndr_retain_delivery(
                legacy,
                &second_note,
                Some(&second_reference),
                ImportDisposition::Pending,
            ),
            Err(WalletError::Artifact)
        ));
        let retain_catalog = |store: &mut WalletStore, tx, note: &[u8], reference: &[u8]| {
            if let Some(sequence) = store.pndr_find_delivery(note, Some(reference))? {
                return Ok(sequence);
            }
            let cursor = crate::pndr_owner_services::catalog_delivery_cursor(tx, note, reference);
            store.pndr_retain_delivery(&cursor, note, Some(reference), ImportDisposition::Pending)
        };
        let second = retain_catalog(&mut store, [2; 32], &second_note, &second_reference).unwrap();
        assert_eq!((first, second), (1, 2));
        let generation = store.generation();
        // Both the old constant-cursor pair and the new stable pair are reused,
        // even when the legacy pair is no longer the most recent delivery.
        assert_eq!(
            retain_catalog(&mut store, [1; 32], &note, &reference).unwrap(),
            first
        );
        assert_eq!(
            retain_catalog(&mut store, [2; 32], &second_note, &second_reference).unwrap(),
            second
        );
        assert_eq!(store.generation(), generation);
        assert_eq!(store.pndr_progress().unwrap().delivered, 2);
        let retained = store.pndr_delivery(first).unwrap();
        assert_eq!(retained.cursor, first_data.cursor);
        assert_eq!(retained.frame, first_data.frame);
        assert_eq!(retained.reference, first_data.reference);
        assert!(
            store
                .pndr_find_delivery(&note, Some(&second_reference))
                .unwrap()
                .is_none()
        );
        assert!(
            store
                .pndr_find_delivery(&second_note, Some(&reference))
                .unwrap()
                .is_none()
        );
        let original_cursor =
            crate::pndr_owner_services::catalog_delivery_cursor([1; 32], &note, &reference);
        for cursor in [
            crate::pndr_owner_services::catalog_delivery_cursor([1; 32], &second_note, &reference),
            crate::pndr_owner_services::catalog_delivery_cursor([1; 32], &note, &second_reference),
            crate::pndr_owner_services::catalog_delivery_cursor([2; 32], &note, &reference),
        ] {
            assert_ne!(cursor, original_cursor);
        }
        let third = retain_catalog(&mut store, [1; 32], &note, &second_reference).unwrap();
        assert_eq!(third, 3);
        assert_eq!(
            retain_catalog(&mut store, [1; 32], &note, &reference).unwrap(),
            first
        );
        assert_eq!(store.pndr_progress().unwrap().delivered, 3);
        drop(store);
        let (wallet, view) = crate::pndr_import_history::reopen(
            &root.join("wallet"),
            &root.join("keyring"),
            &fixture.genesis,
            &root.join("public-pages"),
        )
        .expect("CATALOG_CURRENT_REOPEN");
        let mut store = wallet.store;
        drop(view);
        let generation = store.generation();
        assert_eq!(
            retain_catalog(&mut store, [1; 32], &note, &reference).unwrap(),
            first
        );
        assert_eq!(
            retain_catalog(&mut store, [2; 32], &second_note, &second_reference).unwrap(),
            second
        );
        assert_eq!(store.pndr_progress().unwrap().delivered, 3);
        assert_eq!(store.generation(), generation);
        assert_eq!(store.pndr_delivery(first).unwrap().cursor, legacy);
    }

    #[test]
    #[ignore = "S27b fresh scratch and existing genuine offline signed fixture required"]
    fn actual_retention_accepts_matched_legacy_and_padded_pairs_and_reopens() {
        let fixture = crate::pndr_current_state_tests::load().expect("RETENTION_CURRENT_FIXTURE");
        for (name, policy) in [
            ("original-policy", EnvelopePolicy::Legacy),
            ("padded-policy", EnvelopePolicy::PaddedV2),
        ] {
            let receiver = fixture.fresh(name, 2, 3).expect("RETENTION_CURRENT_JOINT");
            let root = receiver.root;
            let mut store = receiver.wallet.store;
            drop(receiver.view);
            let frame = fixture_frame(policy, Purpose::Note, 1);
            let reference = fixture_frame(policy, Purpose::LaterReference, 2);
            let sequence = store
                .pndr_retain_delivery(b"one", &frame, Some(&reference), ImportDisposition::Pending)
                .unwrap();
            let generation = store.generation();
            assert_eq!(sequence, 1);
            assert_eq!(
                store
                    .pndr_retain_delivery(
                        b"one",
                        &frame,
                        Some(&reference),
                        ImportDisposition::Pending
                    )
                    .unwrap(),
                sequence
            );
            assert_eq!(store.generation(), generation);
            let other = fixture_frame(
                if policy == EnvelopePolicy::Legacy {
                    EnvelopePolicy::PaddedV2
                } else {
                    EnvelopePolicy::Legacy
                },
                Purpose::LaterReference,
                3,
            );
            assert!(matches!(
                store.pndr_retain_delivery(
                    b"two",
                    &frame,
                    Some(&other),
                    ImportDisposition::Pending
                ),
                Err(WalletError::Artifact)
            ));
            let mut malformed = frame.clone();
            malformed[8] = 0xff;
            assert!(matches!(
                store.pndr_retain_delivery(
                    b"two",
                    &malformed,
                    Some(&reference),
                    ImportDisposition::Pending
                ),
                Err(WalletError::Artifact)
            ));
            assert!(matches!(
                store.pndr_retain_delivery(
                    &[0; 513],
                    &frame,
                    Some(&reference),
                    ImportDisposition::Pending
                ),
                Err(WalletError::Limit)
            ));
            assert_eq!(store.generation(), generation);
            assert_eq!(store.pndr_progress().unwrap().delivered, 1);
            drop(store);
            let (wallet, view) = crate::pndr_import_history::reopen(
                &root.join("wallet"),
                &root.join("keyring"),
                &fixture.genesis,
                &root.join("public-pages"),
            )
            .expect("RETENTION_CURRENT_REOPEN");
            let mut reopened = wallet.store;
            drop(view);
            let retained = reopened.pndr_delivery(sequence).unwrap();
            assert_eq!(retained.frame, frame);
            assert_eq!(retained.reference.as_deref(), Some(reference.as_slice()));
            assert_eq!(reopened.pndr_progress().unwrap().delivered, 1);
            assert!(
                reopened.pndr_delivery_state(sequence).unwrap().disposition
                    == ImportDisposition::Pending
            );
            drop(reopened);
        }
    }
}
