//! Native retained state uses the same authenticated public pages as replay.
//! Only a genuine genesis and subsequent ordinary evaluated transitions select
//! these roots. A path or a decoded descriptor cannot mint this ownership.
use super::*;
use crate::state_view::{StateSummary, StateView};
use std::path::{Path, PathBuf};

pub(crate) struct CheckedAnchor {
    root: Id,
    present: bool,
}
impl RootMembership for CheckedAnchor {
    fn contains_root(&self, root: &Id) -> bool {
        self.present && self.root == *root
    }
}
impl Ledger {
    pub fn enable_native_history(
        &mut self,
        directory: &Path,
        publication: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        if self.height() != 0
            || self.state.native_history.is_some()
            || !self.descriptor().dpos_b10_retained_frontier_local()
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let mut pages =
            paged_state::PagedLedger::import_genesis_reusing_objects_observed_budgeted_with_access(
                directory,
                self,
                None,
                publication.clone(),
                page_store::ReadAccess::OwnerReadOnly,
            )?;
        if let Some(verifier) = &self.evidence_verifier {
            pages.bind_evidence_verifier(verifier.clone())?;
        }
        let summary = StateView::summary(&pages);
        if summary.state_hash != self.state_hash()
            || summary.root != self.root()
            || summary.tree_size != self.tree_size()
        {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let index =
            super::native_history_index::NativeHistoryIndex::open(self, directory, publication)?;
        self.state.native_index = Some(index);
        self.state.native_summary = Some(summary);
        self.state.native_directory = Some(Arc::new(directory.to_path_buf()));
        self.state.native_history = Some(Arc::new(std::sync::Mutex::new(pages)));
        // Complete history is retained in immutable pages, never a second
        // resident representation carried through every native block.
        self.state.tree = CommitmentTree::default();
        self.state.commitments.clear();
        self.state.commitment_membership.clear();
        self.state.spends.clear();
        self.state.applied.clear();
        self.state.roots = RootHistory::default();
        self.state.fee_holdings.clear();
        self.state.payments.clear();
        Ok(())
    }
    pub fn native_history_directory(&self) -> Option<PathBuf> {
        self.state.native_directory.as_deref().cloned()
    }
    pub fn set_native_history_publication_budget(
        &self,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        if let Some(p) = &self.state.native_history {
            p.lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .set_publication_budget(budget.clone());
        }
        if let Some(index) = &self.state.native_index {
            index.set_budget(budget)?;
        }
        Ok(())
    }
    pub(crate) fn native_summary(&self) -> Option<StateSummary> {
        self.state.native_summary
    }
    /// Resident historical rows, excluding bounded PageStore/tree caches. A
    /// native paged owner must keep no second lifetime-sized representation.
    pub fn resident_history_entries(&self) -> usize {
        [
            self.state.commitments.len(),
            self.state.commitment_membership.len(),
            self.state.spends.len(),
            self.state.applied.len(),
            self.state.roots.len(),
            self.state.fee_holdings.len(),
            self.state.payments.len(),
            usize::try_from(self.state.tree.len()).unwrap_or(usize::MAX),
        ]
        .into_iter()
        .fold(0usize, usize::saturating_add)
    }
    /// Guard/DB reconciliation DATA only. Restart independently replays from
    /// genesis and recomputes these exact selected-root commitments.
    pub fn native_history_binding(&self) -> Result<Option<Vec<u8>>> {
        use sha2::{Digest, Sha256};
        let Some(pages) = &self.state.native_history else {
            return Ok(None);
        };
        let index = self
            .state
            .native_index
            .as_ref()
            .ok_or(LedgerError::PublicStateCorrupt)?;
        index.check_head(self.height(), self.state_hash())?;
        let descriptor = pages
            .lock()
            .map_err(|_| LedgerError::PublicStateCorrupt)?
            .descriptor();
        if descriptor.height() != self.height() || descriptor.state_hash() != self.state_hash() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let mut bytes = b"CEC-NATIVE-HISTORY-SELECTION-v2\0".to_vec();
        bytes.extend(Sha256::digest(descriptor.encode()?));
        bytes.extend(index.binding());
        bytes.extend(self.height().to_le_bytes());
        bytes.extend(self.state_hash());
        Ok(Some(bytes))
    }
    pub fn native_checkpoint_checked(
        &self,
        height: u64,
    ) -> Result<(Id, Option<ConsensusTime>, Id)> {
        let index = self
            .state
            .native_index
            .as_ref()
            .ok_or(LedgerError::UnsupportedKind)?;
        index.check_head(self.height(), self.state_hash())?;
        index.checkpoint(height)
    }
    pub fn authority_owner_checked(
        &self,
        claim: cec_core::protocol::AuthorityClaim,
    ) -> Result<Option<Id>> {
        if let Some(index) = &self.state.native_index {
            index.check_head(self.height(), self.state_hash())?;
            return index.authority(claim);
        }
        Ok(self
            .state
            .payments
            .iter()
            .find(|p| crate::authority_claim(&p.payment) == Some(claim))
            .map(|p| *p.payment.tx_id()))
    }
    pub fn swap_funding_pair(&self, escrow: Id, consumption: Id) -> Result<Option<Id>> {
        let index = self
            .state
            .native_index
            .as_ref()
            .ok_or(LedgerError::UnsupportedKind)?;
        index.check_head(self.height(), self.state_hash())?;
        index.funding_pair(escrow, consumption)
    }
    pub fn visit_unresolved_swap_funding(
        &self,
        visitor: &mut dyn FnMut(Id, Id) -> Result<()>,
    ) -> Result<()> {
        let index = self
            .state
            .native_index
            .as_ref()
            .ok_or(LedgerError::UnsupportedKind)?;
        index.check_head(self.height(), self.state_hash())?;
        index.visit_unresolved(&mut |escrow, consumption| {
            if self.spend_checked(&consumption)?.is_some() {
                return Err(LedgerError::PublicStateCorrupt);
            }
            visitor(escrow, consumption)
        })
    }
    pub fn payment_count(&self) -> u64 {
        self.state
            .native_summary
            .map_or(self.state.payments.len() as u64, |s| s.applied_count)
    }
    pub fn spent_count(&self) -> u64 {
        self.state
            .native_summary
            .map_or(self.state.spends.len() as u64, |s| s.spent_count)
    }
    pub fn root_count(&self) -> u64 {
        self.state
            .native_summary
            .map_or(self.state.roots.len() as u64, |s| s.root_count)
    }
    pub fn applied_checked(&self, id: &Id) -> Result<Option<(u64, u32)>> {
        match &self.state.native_history {
            Some(p) => StateView::applied(
                &mut *p.lock().map_err(|_| LedgerError::PublicStateCorrupt)?,
                id,
            ),
            None => Ok(self.state.applied.get(id).copied()),
        }
    }
    pub fn spend_checked(&self, nf: &Id) -> Result<Option<Id>> {
        match &self.state.native_history {
            Some(p) => StateView::spend(
                &mut *p.lock().map_err(|_| LedgerError::PublicStateCorrupt)?,
                nf,
            ),
            None => Ok(self.state.spends.get(nf).copied()),
        }
    }
    pub fn accepted_root_checked(&self, root: &Id) -> Result<bool> {
        match &self.state.native_history {
            Some(p) => StateView::accepted_root(
                &mut *p.lock().map_err(|_| LedgerError::PublicStateCorrupt)?,
                root,
            ),
            None => Ok(self.state.roots.contains(root)),
        }
    }
    pub fn commitment_exists_checked(&self, cm: &Id) -> Result<bool> {
        match &self.state.native_history {
            Some(p) => StateView::commitment_exists(
                &mut *p.lock().map_err(|_| LedgerError::PublicStateCorrupt)?,
                cm,
            ),
            None => Ok(self.state.commitment_membership.contains(cm)),
        }
    }
    pub fn fee_holding_checked(&self, block: &Id) -> Result<Option<FeeHolding>> {
        match &self.state.native_history {
            Some(p) => p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .fee_holding(block),
            None => Ok(self.state.fee_holdings.get(block).copied()),
        }
    }
    pub fn commitment_checked(&self, position: u64) -> Result<Id> {
        match &self.state.native_history {
            Some(p) => p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .commitment(position),
            None => self
                .state
                .commitments
                .get(usize::try_from(position).map_err(|_| LedgerError::Arithmetic)?)
                .copied()
                .ok_or(LedgerError::Height),
        }
    }
    pub fn root_at_checked(&self, index: u64) -> Result<Id> {
        match &self.state.native_history {
            Some(p) => p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .root_at(index),
            None => self
                .state
                .roots
                .get(usize::try_from(index).map_err(|_| LedgerError::Arithmetic)?)
                .copied()
                .ok_or(LedgerError::Height),
        }
    }
    pub fn public_payment(&self, index: u64) -> Result<paged_state::PublicPaymentRow> {
        if let Some(p) = &self.state.native_history {
            return p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .payment(index);
        }
        let p = self
            .state
            .payments
            .get(usize::try_from(index).map_err(|_| LedgerError::Arithmetic)?)
            .ok_or(LedgerError::Height)?;
        Ok(paged_state::PublicPaymentRow {
            height: p.height,
            index: p.index,
            first_position: p.first_position,
            tx: *p.payment.tx_id(),
            nullifiers: p.payment.nullifiers().to_vec(),
            output_positions: (p.first_position
                ..p.first_position + p.payment.commitments().len() as u64)
                .collect(),
            payment: p.payment.bytes().to_vec(),
        })
    }
    pub fn nam_witness_checked(&self, position: u64) -> Result<cec_nam::proof::Membership> {
        match &self.state.native_history {
            Some(p) => p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .nam_witness(position),
            None => self
                .state
                .tree
                .nam_witness(position)
                .map_err(LedgerError::Crypto),
        }
    }
    pub fn accepted_roots_export(&self) -> Result<Vec<Id>> {
        (0..self.root_count())
            .map(|i| self.root_at_checked(i))
            .collect()
    }
    pub(crate) fn proof_root(
        &self,
        candidate: &cec_nam::operation::Candidate,
    ) -> Result<CheckedAnchor> {
        let root = candidate.body.root.bytes();
        Ok(CheckedAnchor {
            root,
            present: self.accepted_root_checked(&root)?,
        })
    }
}

/// Streaming DATA export from the exact selected native history. The visitor
/// owns its output policy; ordinary point verification does not call this API.
pub enum PublicHistoryRecord {
    Fee(FeeHolding),
    Commitment(u64, Id),
    Spend(Id, Id),
    Applied(Id, u64, u32),
    Root(u64, Id),
}
impl Ledger {
    pub fn visit_public_history(
        &self,
        visitor: &mut dyn FnMut(PublicHistoryRecord) -> Result<()>,
    ) -> Result<()> {
        if let Some(p) = &self.state.native_history {
            // Borrow the immutable selected head, then release the owning
            // cache lock before callbacks may perform another checked lookup.
            let mut selected = p
                .lock()
                .map_err(|_| LedgerError::PublicStateCorrupt)?
                .fork_native()?;
            return selected.visit_native_records(visitor);
        }
        for holding in self.state.fee_holdings.values() {
            visitor(PublicHistoryRecord::Fee(*holding))?;
        }
        for (i, cm) in self.state.commitments.iter().enumerate() {
            visitor(PublicHistoryRecord::Commitment(i as u64, *cm))?;
        }
        for (nf, tx) in &self.state.spends {
            visitor(PublicHistoryRecord::Spend(*nf, *tx))?;
        }
        for (tx, (height, index)) in &self.state.applied {
            visitor(PublicHistoryRecord::Applied(*tx, *height, *index))?;
        }
        for (i, root) in self.state.roots.iter().enumerate() {
            visitor(PublicHistoryRecord::Root(i as u64, *root))?;
        }
        Ok(())
    }
}
