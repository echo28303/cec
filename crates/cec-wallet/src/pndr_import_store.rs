//! Current NAM delivery DATA in the existing encrypted native index. These records
//! cannot authenticate an envelope, an accepted output, or a spendable balance.
use super::*;

const PROGRESS: &[u8] = b"nam-delivery-progress/";
const DELIVERY: &[u8] = b"p/nam-delivery/";
const STATE: &[u8] = b"nam-delivery-state/";
const RING: &[u8] = b"nam-delivery-ring/";

// Test-only byte boundary over the real encrypted-index range reader. No note,
// context or validation fact is synthesized by this seam.
#[cfg(test)]
thread_local! {
    static TEST_NAM_NOTE_PAGE_BYTES: std::cell::Cell<Option<usize>> = const { std::cell::Cell::new(None) };
}
#[cfg(test)]
pub(crate) fn with_test_note_page_bytes<T>(bytes: usize, run: impl FnOnce() -> T) -> T {
    assert!(bytes > 0 && bytes <= indexed_store::MAX_PAGE_BYTES);
    struct Restore(Option<usize>);
    impl Drop for Restore {
        fn drop(&mut self) {
            TEST_NAM_NOTE_PAGE_BYTES.with(|value| value.set(self.0));
        }
    }
    let _restore = Restore(TEST_NAM_NOTE_PAGE_BYTES.with(|value| value.replace(Some(bytes))));
    run()
}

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
    pub recipient: Id,
    pub delivery_key: Id,
    pub recovery_key: Id,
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
    pub tid: Id,
    pub output_index: u16,
    pub commitment: Id,
    pub nullifier: Id,
    pub position: u64,
    pub accepted_height: u64,
    pub accepted_state: Id,
    // Private claims retained in the same encrypted batch as the actual note.
    // Historical rows omit this field and remain unassociated byte-for-byte.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub request: Option<Vec<u8>>,
}
impl Drop for ImportAssociation {
    fn drop(&mut self) {
        use zeroize::Zeroize;
        if let Some(request) = self.request.as_mut() {
            request.zeroize();
        }
    }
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
    pub(crate) fn pndr_find_delivery(&mut self, frame: &[u8]) -> Result<Option<u64>> {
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
                if delivery.frame == frame {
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
        disposition: ImportDisposition,
    ) -> Result<PlannedDelivery> {
        self.ensure_committed()?;
        if cursor.len() > 512 {
            return Err(WalletError::Limit);
        }
        use cec_crypto::pndr_nd1::{self as nd1, Purpose};
        nd1::parse_frame(frame, Purpose::Delivery).map_err(|_| WalletError::Artifact)?;
        let mut progress = self.pndr_progress()?;
        if progress.delivered != 0 && progress.cursor == cursor {
            let data = self.pndr_delivery(progress.delivered)?;
            if data.cursor != cursor || data.frame != frame {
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
        disposition: ImportDisposition,
    ) -> Result<u64> {
        let planned = self.pndr_plan_delivery(cursor, frame, disposition)?;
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
        self.optional(&key(b"p/nam-note-association/", nf))
    }
    pub(crate) fn pndr_imported_nullifier_for_commitment(
        &mut self,
        commitment: &Id,
    ) -> Result<Option<Id>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/nam-commitment/", commitment))
    }
    /// Exact imported-output DATA index; ownership and current eligibility are
    /// still verified by the wallet against its checked native payment/history.
    pub(crate) fn pndr_imported_nullifier_at_position(
        &mut self,
        position: u64,
    ) -> Result<Option<Id>> {
        self.ensure_committed()?;
        self.optional(&sequence_key(b"p/nam-note-position/", position))
    }
    pub(crate) fn pndr_imported_nullifiers(
        &mut self,
        after: Option<Id>,
        limit: u16,
    ) -> Result<Vec<Id>> {
        self.pndr_imported_associations(after, limit)
            .map(|(rows, _)| rows.into_iter().map(|row| row.nullifier).collect())
    }
    pub(crate) fn pndr_imported_associations(
        &mut self,
        after: Option<Id>,
        limit: u16,
    ) -> Result<(Vec<ImportAssociation>, bool)> {
        self.ensure_committed()?;
        if limit == 0 || limit > 32 {
            return Err(WalletError::Limit);
        }
        let prefix = b"p/nam-note-association/";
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
        let mut associations = Vec::with_capacity(page.rows.len());
        for (row, raw) in page.rows {
            let association: ImportAssociation = decode(&raw)?;
            if row != key(prefix, &association.nullifier) {
                return Err(WalletError::Artifact);
            }
            associations.push(association);
        }
        Ok((associations, page.next.is_some()))
    }
    pub(crate) fn pndr_spent_association(&mut self, nf: &Id) -> Result<Option<OwnedSpendData>> {
        self.ensure_committed()?;
        self.optional(&key(b"p/nam-note-spent/", nf))
    }
    /// Invoked only after actor validation and exact current-generation/selection
    /// checks. Native note, association and local progress share ONE batch/head.
    pub(crate) fn pndr_publish_import(
        &mut self,
        sequence: u64,
        state: DeliveryState,
        note: Option<NamNoteData>,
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
        note: Option<NamNoteData>,
        association: Option<ImportAssociation>,
        spend: Option<OwnedSpendData>,
    ) -> Result<bool> {
        if sequence == 0 || sequence > progress.delivered {
            return Err(WalletError::Artifact);
        }
        if let (Some(note), Some(association)) = (note, association) {
            if note.nullifier != association.nullifier
                || note.commitment != association.commitment
                || note.position != association.position
            {
                return Err(WalletError::Note);
            }
            // Native identity is nullifier-keyed, independent of wrapping, memo,
            // profile provenance and accepted transaction labels.
            if let Some(original) = self.pndr_association(&note.nullifier)? {
                if original != association {
                    return Err(WalletError::Note);
                }
                let current = self.nam_note(&note.nullifier)?.ok_or(WalletError::Note)?;
                if encode(&current)?.as_slice() != encode(&note)?.as_slice() {
                    return Err(WalletError::Note);
                }
            } else {
                let output = sequence_key(b"p/nam-note-position/", association.position);
                if self
                    .optional::<Id>(&output)?
                    .is_some_and(|nf| nf != note.nullifier)
                {
                    return Err(WalletError::Note);
                }
                self.nam_stage_note(batch, &note)?;
                batch.retained(
                    key(b"p/nam-note-association/", &note.nullifier),
                    &association,
                )?;
                batch.retained(output, &note.nullifier)?;
            }
            // A spent late note is never selected with an available-value row.
            // Locks are checked by stage_note and remain immutable on redelivery.
            if let Some(spent) = spend {
                if spent.nullifier != note.nullifier {
                    return Err(WalletError::Note);
                }
                let row = key(b"p/nam-note-spent/", &note.nullifier);
                match self.optional::<OwnedSpendData>(&row)? {
                    Some(old) if old == spent => (),
                    Some(_) => return Err(WalletError::Artifact),
                    None => batch.retained(row, &spent)?,
                }
            }
        } else if state.disposition == ImportDisposition::Imported {
            // Cursor-only revisit of an already selected import whose old
            // delivery key is currently unavailable. No financial write occurs.
            let nf = state.nullifier.ok_or(WalletError::Artifact)?;
            if *old != state
                || self.pndr_association(&nf)?.is_none()
                || self.nam_note(&nf)?.is_none()
            {
                return Err(WalletError::Artifact);
            }
        }
        // Native ownership, note identity and association were revalidated
        // above. An identical import needs no new private head or remote
        // publication. Revisiting a completed prefix or a fully imported set
        // must not move its cursor. A new/unfinished delivery still needs cursor
        // advancement; changed spent/history data still commit.
        if state.disposition == ImportDisposition::Imported
            && *old == state
            && (sequence <= progress.reconciled || progress.completed == progress.delivered)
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

    /// Regression over actual already-imported native notes. No note, delivery,
    /// association or financial authority is created for this check.
    #[cfg(test)]
    pub(crate) fn pndr_test_revisit_completed_imports(&mut self) -> Result<usize> {
        let mut stage = "COMMITTED";
        let (mut delivered, mut reconciled, mut completed) = (0, 0, 0);
        let (mut scanned, mut distinct, mut revisited) = (0u64, 0usize, 0usize);
        let mut loaded = false;
        let result = (|| {
            self.ensure_committed()?;
            stage = "PROGRESS";
            let before_progress = encode(&self.pndr_progress()?)?;
            let progress = self.pndr_progress()?;
            delivered = progress.delivered;
            reconciled = progress.reconciled;
            completed = progress.completed;
            loaded = true;
            eprintln!(
                "PNDR_COMPLETED_IMPORT_REVISIT stage=START class=none delivered={delivered} reconciled={reconciled} completed={completed} scanned={scanned} distinct={distinct}"
            );
            // 128 bounds a reconciliation page, not retained delivery history.
            stage = "PROGRESS_BOUND";
            if progress.reconciled > progress.delivered {
                return Err(WalletError::Artifact);
            }
            stage = "BASELINE_HEAD";
            let before_generation = self.generation();
            let before_head = self
                .joint_head()?
                .selection_hash()
                .map_err(|_| WalletError::History)?;
            let mut imports = Vec::new();
            let mut notes = std::collections::BTreeSet::new();
            // Reconciliation records the last visited sequence, not a completed
            // prefix. A later retained delivery can already be imported.
            for sequence in 1..=progress.delivered {
                scanned += 1;
                stage = "DELIVERY_STATE";
                let state = self.pndr_delivery_state(sequence)?;
                if state.disposition != ImportDisposition::Imported {
                    continue;
                }
                stage = "NULLIFIER";
                let nf = state.nullifier.ok_or(WalletError::Artifact)?;
                stage = "NOTE";
                let note = self.nam_note(&nf)?.ok_or(WalletError::Artifact)?;
                stage = "ASSOCIATION";
                let association = self.pndr_association(&nf)?.ok_or(WalletError::Artifact)?;
                stage = "SPENT_ASSOCIATION";
                if self.pndr_spent_association(&nf)?.is_some() {
                    continue;
                }
                notes.insert(nf);
                distinct = notes.len();
                imports.push((sequence, state, note, association));
            }
            stage = "DISTINCT_COMPLETED_IMPORTS";
            if notes.len() < 2 || imports.len() < 2 {
                return Err(WalletError::Request);
            }
            // Ordered earlier and later entries expose a cursor oscillation that
            // a single-note rediscovery cannot detect. This is the actual guarded
            // store commit boundary used after ordinary authenticated preparation.
            for (sequence, state, note, association) in &imports {
                stage = "PUBLISH_REVISIT";
                self.pndr_publish_import(
                    *sequence,
                    state.clone(),
                    Some(note.clone()),
                    Some(association.clone()),
                    None,
                )?;
                stage = "VERIFY_UNCHANGED";
                if self.generation() != before_generation
                    || self
                        .joint_head()?
                        .selection_hash()
                        .map_err(|_| WalletError::History)?
                        != before_head
                    || encode(&self.pndr_progress()?)?.as_slice() != before_progress.as_slice()
                    || self.pndr_delivery_state(*sequence)? != *state
                    || self.nam_note(&note.nullifier)?.as_ref() != Some(note)
                    || self.pndr_association(&note.nullifier)?.as_ref() != Some(association)
                {
                    return Err(WalletError::Artifact);
                }
                revisited += 1;
            }
            // Probe the actual retained association boundary with a changed
            // clone only. The ordinary validator refuses before any commit.
            let (sequence, state, note, association) =
                imports.first().ok_or(WalletError::Request)?;
            let mut wrong = association.clone();
            wrong.tid[0] ^= 1;
            stage = "WRONG_ASSOCIATION_REFUSAL";
            if !matches!(
                self.pndr_publish_import(
                    *sequence,
                    state.clone(),
                    Some(note.clone()),
                    Some(wrong),
                    None
                ),
                Err(WalletError::Note)
            ) {
                return Err(WalletError::Artifact);
            }
            stage = "VERIFY_REFUSAL_UNCHANGED";
            if self.generation() != before_generation
                || self
                    .joint_head()?
                    .selection_hash()
                    .map_err(|_| WalletError::History)?
                    != before_head
                || encode(&self.pndr_progress()?)?.as_slice() != before_progress.as_slice()
                || self.pndr_delivery_state(*sequence)? != *state
                || self.nam_note(&note.nullifier)?.as_ref() != Some(note)
                || self.pndr_association(&note.nullifier)?.as_ref() != Some(association)
            {
                return Err(WalletError::Artifact);
            }
            eprintln!(
                "PNDR_COMPLETED_IMPORT_REVISIT stage=PASS class=none delivered={delivered} reconciled={reconciled} completed={completed} scanned={scanned} distinct={distinct} revisited={revisited} wrong_association_refused=true"
            );
            Ok(imports.len())
        })();
        if let Err(error) = &result {
            // WalletError's display and these stages are closed enum labels.
            // No note, nullifier, association or retained payload is printed.
            eprintln!(
                "PNDR_COMPLETED_IMPORT_REVISIT stage={stage} class={error} progress_loaded={loaded} delivered={delivered} reconciled={reconciled} completed={completed} scanned={scanned} distinct={distinct} revisited={revisited}"
            );
        }
        result
    }

    /// The entire authenticated sender change set and consumed input retirement
    /// are selected together through the existing wallet batch. No intermediate
    /// private head can expose only the first change as complete.
    #[cfg(feature = "pndr-send-candidate")]
    pub(crate) fn pndr_complete_nam_imports(
        &mut self,
        tx: Id,
        consumed: &[Id],
        changes: &[(NamNoteData, ImportAssociation)],
    ) -> Result<()> {
        self.ensure_committed()?;
        if changes.len() > cec_nam::note::OUTPUTS {
            return Err(WalletError::Limit);
        }
        let mut seen = std::collections::BTreeSet::new();
        let mut batch = self.batch();
        for (note, association) in changes {
            if !note.internal
                || note.origin != tx
                || association.tid != tx
                || note.nullifier != association.nullifier
                || note.commitment != association.commitment
                || note.output_index != association.output_index
                || note.position != association.position
                || consumed.contains(&note.nullifier)
                || !seen.insert(note.commitment)
            {
                return Err(WalletError::Note);
            }
            self.nam_append_owned_note(&mut batch, note, association)?;
        }
        let retired = self.append_included(&mut batch, tx, consumed)?;
        if retired || !batch.retained.is_empty() || !batch.current.is_empty() {
            self.commit(batch)?;
        }
        Ok(())
    }

    pub(crate) fn nam_note(&mut self, nf: &Id) -> Result<Option<NamNoteData>> {
        self.ensure_committed()?;
        let note: Option<NamNoteData> = self.optional(&key(b"p/nam-note/", nf))?;
        if note.as_ref().is_some_and(|n| n.nullifier != *nf) {
            return Err(WalletError::Note);
        }
        Ok(note)
    }

    pub(crate) fn nam_notes(&mut self, after: Option<Id>, limit: u16) -> Result<Vec<NamNoteData>> {
        self.ensure_committed()?;
        if limit == 0 || limit > 128 {
            return Err(WalletError::Limit);
        }
        let prefix = b"p/nam-note/";
        let mut lower = after.map_or_else(|| prefix.to_vec(), |nf| key(prefix, &nf));
        if after.is_some() {
            lower.push(0);
        }
        let mut upper = prefix.to_vec();
        *upper.last_mut().ok_or(WalletError::Artifact)? += 1;
        #[cfg(not(test))]
        let page_bytes = indexed_store::MAX_PAGE_BYTES;
        #[cfg(test)]
        let page_bytes = TEST_NAM_NOTE_PAGE_BYTES
            .with(|value| value.get())
            .unwrap_or(indexed_store::MAX_PAGE_BYTES);
        let page = self.engine.range(
            Some(&lower),
            Some(&upper),
            None,
            usize::from(limit),
            page_bytes,
        )?;
        let mut notes = Vec::with_capacity(page.rows.len());
        for (row, raw) in page.rows {
            let note: NamNoteData = decode(&raw)?;
            if row != key(prefix, &note.nullifier) {
                return Err(WalletError::Note);
            }
            note.opening()?;
            notes.push(note);
        }
        Ok(notes)
    }

    pub(super) fn nam_stage_note(&mut self, batch: &mut Batch, note: &NamNoteData) -> Result<bool> {
        note.opening()?;
        if note.origin
            != self
                .metadata()?
                .binding
                .as_ref()
                .ok_or(WalletError::Network)?
                .genesis
            && usize::from(note.output_index) >= cec_nam::note::OUTPUTS
        {
            return Err(WalletError::Note);
        }
        if let Some(old) = self.optional::<NamNoteData>(&key(b"p/nam-note/", &note.nullifier))? {
            if old != *note {
                return Err(WalletError::Note);
            }
            return Ok(false);
        }
        // A canonical monetary note has one identity even when delivered again
        // under another encrypted instance or through another provider copy.
        if self
            .optional::<Id>(&key(b"p/nam-commitment/", &note.commitment))?
            .is_some_and(|nf| nf != note.nullifier)
        {
            return Err(WalletError::Note);
        }
        batch.retained(key(b"p/nam-note/", &note.nullifier), note)?;
        batch.retained(key(b"p/nam-commitment/", &note.commitment), &note.nullifier)?;
        batch.event(EventData::Note {
            nullifier: note.nullifier,
        })?;
        Ok(true)
    }

    pub(super) fn nam_append_owned_note(
        &mut self,
        batch: &mut Batch,
        note: &NamNoteData,
        association: &ImportAssociation,
    ) -> Result<()> {
        if let Some(old) =
            self.optional::<ImportAssociation>(&key(b"p/nam-note-association/", &note.nullifier))?
        {
            if old != *association
                || self
                    .optional::<NamNoteData>(&key(b"p/nam-note/", &note.nullifier))?
                    .as_ref()
                    != Some(note)
            {
                return Err(WalletError::Note);
            }
            return Ok(());
        }
        if self
            .optional::<Id>(&sequence_key(b"p/nam-note-position/", association.position))?
            .is_some_and(|nf| nf != note.nullifier)
        {
            return Err(WalletError::Note);
        }
        self.nam_stage_note(batch, note)?;
        batch.retained(
            key(b"p/nam-note-association/", &note.nullifier),
            association,
        )?;
        batch.retained(
            sequence_key(b"p/nam-note-position/", association.position),
            &note.nullifier,
        )?;
        Ok(())
    }

    /// Initialization takes only an opening from the independently authenticated
    /// complete genesis and a caller-checked native witness, never a balance.
    pub(crate) fn nam_stage_genesis_note(
        &mut self,
        note: &NamNoteData,
        association: &ImportAssociation,
    ) -> Result<()> {
        if !self.synchronizing() {
            return Err(WalletError::Busy);
        }
        if association.accepted_height != 0
            || association.tid
                != self
                    .metadata()?
                    .binding
                    .as_ref()
                    .ok_or(WalletError::Network)?
                    .genesis
            || note.origin != association.tid
        {
            return Err(WalletError::Note);
        }
        let mut batch = self.batch();
        self.nam_append_owned_note(&mut batch, note, association)?;
        if !batch.retained.is_empty() {
            self.commit(batch)?;
        }
        Ok(())
    }
}

#[cfg(all(test, feature = "pndr-local-network-candidate"))]
mod spent_import_tests {
    use super::*;

    #[test]
    fn historical_import_encoding_omits_absent_request_claim() {
        let historical = serde_json::json!({
            "network": ([1u8; 32]), "genesis": ([2u8; 32]), "profile": ([3u8; 32]),
            "tid": ([4u8; 32]), "output_index": 0, "commitment": ([5u8; 32]),
            "nullifier": ([6u8; 32]), "position": 7, "accepted_height": 8,
            "accepted_state": ([9u8; 32]),
        });
        let row: ImportAssociation = serde_json::from_value(historical.clone()).unwrap();
        assert!(row.request.is_none());
        assert!(serde_json::to_value(&row).unwrap() == historical);
    }

    #[test]
    fn repeated_spent_import_keeps_encrypted_head_progress_and_spend_evidence() {
        // Reuse the current encrypted component writer and maintained metadata
        // fixture. Native authentication happens upstream; this regression owns
        // only the selected import batch and durable no-op/refusal boundary.
        let (directory, source, context, wallet) =
            pndr_workflow_store::tests::recovery_audit_snapshot(true);
        let metadata = source.metadata.clone();
        drop(source);
        let data = directory.join("spent-import");
        let engine = IndexedStore::component_create(
            &data,
            encode(&metadata).unwrap().to_vec(),
            wallet,
            context,
        )
        .unwrap();
        let mut store = WalletStore {
            engine,
            metadata,
            committed_metadata: None,
            #[cfg(feature = "pndr-send-candidate")]
            dpos_owner_checked_generation: None,
            committed_generation: 0,
            final_operation_failure: None,
            intent_reservation_failure: None,
        };
        let secret = crate::nam_spending_secret(&store.metadata.seed).unwrap();
        let owner =
            cec_nam::note::FieldBytes::from_field(cec_nam::note::owner(secret.field()).unwrap());
        let mut imports = Vec::new();
        let mut batch = store.batch();
        let progress = ImportProgress {
            delivered: 2,
            reconciled: 2,
            completed: 2,
            cursor: vec![2],
        };
        batch
            .current(CurrentIndexKey::new(PROGRESS).unwrap(), &progress)
            .unwrap();
        for sequence in 1..=2 {
            // COMPONENT retained DATA only: no native accepted output is
            // synthesized by this encrypted-storage fixture.
            let request = (sequence == 1).then(|| cec_nam::private::RequestAssociation {
                request_format: 3,
                digest: [101; 32],
                salt: [102; 32],
            });
            let opening = match request.as_ref() {
                Some(claim) => claim
                    .opening(&[103; 32], 0, [9; 32], sequence, owner)
                    .unwrap(),
                None => cec_nam::note::Opening::new([9; 32], sequence, owner).unwrap(),
            };
            let note = NamNoteData {
                origin: [50 + sequence as u8; 32],
                output_index: 0,
                nullifier: opening.nullifier(secret.field()).unwrap().bytes(),
                commitment: opening.commitment().unwrap().bytes(),
                opening: opening.encode().unwrap().to_vec(),
                internal: false,
                position: sequence,
            };
            let association = ImportAssociation {
                network: store.metadata.network,
                genesis: store.metadata.binding.as_ref().unwrap().genesis,
                profile: store.metadata.profile,
                tid: note.origin,
                output_index: 0,
                commitment: note.commitment,
                nullifier: note.nullifier,
                position: note.position,
                accepted_height: 5,
                accepted_state: [70; 32],
                request: request.map(|claim| claim.encode().unwrap().to_vec()),
            };
            let state = DeliveryState {
                disposition: ImportDisposition::Imported,
                next_payment: sequence,
                nullifier: Some(note.nullifier),
            };
            batch
                .retained(key(b"p/nam-note/", &note.nullifier), &note)
                .unwrap();
            batch
                .retained(
                    key(b"p/nam-note-association/", &note.nullifier),
                    &association,
                )
                .unwrap();
            batch.current(state_key(sequence).unwrap(), &state).unwrap();
            let spent = OwnedSpendData {
                nullifier: note.nullifier,
                spending_tx: [80; 32],
                height: 6,
                state_hash: [90; 32],
            };
            imports.push((sequence, state, note, association, spent));
        }
        store.commit(batch).unwrap();
        // A newly authenticated native spend must still become durable.
        for (sequence, state, note, association, spent) in &imports {
            let generation = store.generation();
            store
                .pndr_publish_import(
                    *sequence,
                    state.clone(),
                    Some(note.clone()),
                    Some(association.clone()),
                    Some(spent.clone()),
                )
                .unwrap();
            assert_eq!(store.generation(), generation + 1);
            assert!(
                store
                    .pndr_spent_association(&note.nullifier)
                    .unwrap()
                    .as_ref()
                    == Some(spent)
            );
        }
        let generation = store.generation();
        let head = std::fs::read(data.join("keyring/component-private-data.json")).unwrap();
        let progress = encode(&store.pndr_progress().unwrap()).unwrap();
        let count = store.engine.count();
        // Earlier and later completed sequences expose cursor oscillation; the
        // second whole pass matches ordinary duplicate discovery of spent notes.
        for _ in 0..2 {
            for (sequence, state, note, association, spent) in &imports {
                store
                    .pndr_publish_import(
                        *sequence,
                        state.clone(),
                        Some(note.clone()),
                        Some(association.clone()),
                        Some(spent.clone()),
                    )
                    .unwrap();
            }
        }
        for (sequence, state, note, association, spent) in &imports {
            if association.request.is_some() {
                for remove in [false, true] {
                    let mut wrong = association.clone();
                    if remove {
                        wrong.request = None;
                    } else {
                        *wrong.request.as_mut().unwrap().last_mut().unwrap() ^= 1;
                    }
                    assert!(matches!(
                        store.pndr_publish_import(
                            *sequence,
                            state.clone(),
                            Some(note.clone()),
                            Some(wrong),
                            Some(spent.clone()),
                        ),
                        Err(WalletError::Note)
                    ));
                }
            }
            for field in 0..4 {
                let mut wrong = spent.clone();
                match field {
                    0 => wrong.nullifier[0] ^= 1,
                    1 => wrong.spending_tx[0] ^= 1,
                    2 => wrong.height += 1,
                    _ => wrong.state_hash[0] ^= 1,
                }
                assert!(matches!(
                    store.pndr_publish_import(
                        *sequence,
                        state.clone(),
                        Some(note.clone()),
                        Some(association.clone()),
                        Some(wrong)
                    ),
                    Err(WalletError::Note | WalletError::Artifact)
                ));
            }
            assert!(
                store
                    .pndr_spent_association(&note.nullifier)
                    .unwrap()
                    .as_ref()
                    == Some(spent)
            );
        }
        assert_eq!(store.generation(), generation);
        assert_eq!(store.engine.count(), count);
        assert_eq!(
            std::fs::read(data.join("keyring/component-private-data.json")).unwrap(),
            head
        );
        assert_eq!(
            encode(&store.pndr_progress().unwrap()).unwrap().as_slice(),
            progress.as_slice()
        );
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
