//! One append-only B04 local-origin supplement over intact original history.
use super::*;
use cec_core::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity;

fn selected(ledger: &Ledger, raw: &[u8]) -> Result<VerifiedB04LocalCapacity, StoreError> {
    if !ledger.descriptor().dpos_b04_local() || !ledger.descriptor().network_admission_allowed() {
        return Err(StoreError::Configuration);
    }
    let expected = ledger
        .descriptor()
        .b04_local_capacity_extension_pin()
        .ok_or(StoreError::Configuration)?;
    let extension = VerifiedB04LocalCapacity::verify(raw, expected)?;
    if extension.context() != ledger.context()
        || extension.genesis() != ledger.genesis_hash()
        || extension.descriptor() != cec_ledger::descriptor_digest(ledger.descriptor().bytes())
    {
        return Err(StoreError::Integrity);
    }
    Ok(extension)
}
impl State {
    pub(super) fn apply_b04_local_capacity(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
        candidate: &[u8],
    ) -> Result<(), StoreError> {
        let extension = selected(&self.ledger, raw)?;
        extension.check_candidate(candidate)?;
        let height = extension.anchor_height();
        let row = self
            .checkpoints
            .get(&height)
            .ok_or(StoreError::HistoryUnavailable)?;
        let tx = extension.original_move();
        if self.local.b04_local_capacity().is_some()
            || self.integrity_halt
            || self.terminal_fenced()
            || self.ledger.height() != height
            || self.ledger.state_hash() != extension.anchor_state()
            || self.ledger.block_context().engine_hash != Some(extension.anchor_block())
            || !row.committed
            || row.state_hash != extension.anchor_state()
            || row.engine_block_hash != extension.anchor_block()
            || !self.staged.is_empty()
            || self.local.pending_handover_transition().is_some()
            || self.financial.has_original_candidate_history(tx)
            || self.ledger.applied_checked(&tx)?.is_some()
            || self.intents.iter().any(|(_, id)| *id == tx)
            || self.votes.keys().any(|(_, id)| *id == tx)
            || self
                .local
                .handover_projection()?
                .facts
                .iter()
                .any(|facts| facts.tx == tx)
        {
            return Err(StoreError::Integrity);
        }
        // Same genuine retained candidate, not a new intent or signing request.
        self.ledger.verify_payment_admission(crypto, candidate)?;
        self.local
            .install_b04_local_capacity(extension, self.ledger.genesis_hash())?;
        Ok(())
    }
}
impl DurableWriter {
    /// Live installation has the same independently checked current-snapshot
    /// authority as B04 financial work. The WAL event itself grants no freshness.
    pub fn install_b04_local_capacity(
        &self,
        raw: &[u8],
        candidate: &[u8],
    ) -> Result<(), StoreError> {
        let mut g = self.lock()?;
        g.check_b06_financial_authority()?;
        if g.failed || g.state.integrity_halt || g.state.local.halted() || g.state.terminal_fenced()
        {
            return Err(StoreError::SigningHalted);
        }
        let extension = selected(&g.state.ledger, raw)?;
        extension.check_candidate(candidate)?;
        if let Some(old) = g.state.local.b04_local_capacity() {
            return if old == &extension {
                Ok(())
            } else {
                Err(StoreError::Integrity)
            };
        }
        g.persist(
            &self.crypto,
            Event::B04LocalCapacity {
                supplement: raw.to_vec(),
                candidate: candidate.to_vec(),
            },
            None,
        )?;
        g.check_b06_financial_authority()?;
        Ok(())
    }
    pub fn b04_local_capacity_identity(&self) -> Result<Option<Id>, StoreError> {
        let g = self.lock()?;
        Ok(g.state
            .local
            .b04_local_capacity()
            .map(|extension| extension.identity()))
    }
}
