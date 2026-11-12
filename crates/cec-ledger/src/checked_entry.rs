//! Current checked checkpoint entry metadata. Only the common evaluator constructs it.
use super::*;
#[derive(Clone)]
pub struct ValidatedEntry {
    entry_id: Id,
    payments: Vec<VerifiedPayment>,
}
impl ValidatedEntry {
    pub(crate) fn from_checked(c: state_view::CheckedEntry) -> Self {
        Self {
            entry_id: c.id,
            payments: c.payments,
        }
    }
    pub fn entry_id(&self) -> Id {
        self.entry_id
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
}
impl Ledger {
    pub fn checkpoint_capacity(&self, output_count: usize) -> Result<()> {
        ensure_capacity_with_reserve(
            self.tree_size(),
            output_count,
            self.staking().map_or(0, |s| s.native_completion_reserve()),
        )
    }
    pub fn validate_checkpoint_entry(
        &self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<ValidatedEntry> {
        let mut view = state_view::MemoryView { ledger: self };
        let checked = state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .validate_checkpoint_entry(crypto, raw)?;
        Ok(ValidatedEntry::from_checked(checked))
    }
    pub fn validate_checkpoint_entry_with_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        raw: &[u8],
    ) -> Result<ValidatedEntry> {
        let mut view = state_view::MemoryView { ledger: self };
        let checked = state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .with_block_context(block)
            .validate_checkpoint_entry(crypto, raw)?;
        Ok(ValidatedEntry::from_checked(checked))
    }
    /// Check the single operational-entry Rotate for this prospective block.
    /// The existing hypothetical fold applies prior promises to a private
    /// clone. This returns no checkpoint, native evidence or authority. The
    /// finalized path independently checks eligibility after native evidence.
    pub fn validate_operational_entry_rotation(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        raw: &[u8],
    ) -> Result<()> {
        if !self.descriptor().dpos_operational_entry() {
            return Err(LedgerError::UnsupportedKind);
        }
        self.validate_operational_native_controls(crypto, block, &[raw.to_vec()])
    }

    /// Advisory closed-control fold. Authentication uses the common entry
    /// checker; canonical eligibility/order uses the same reducers as finalization.
    /// It returns no native evidence, checkpoint or signing authority.
    pub fn validate_operational_native_controls(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
    ) -> Result<()> {
        if !self.descriptor().dpos_operational_native() {
            return Err(LedgerError::UnsupportedKind);
        }
        let mut view = state_view::MemoryView { ledger: self };
        let mut evaluator =
            state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
                .with_block_context(block);
        if self.descriptor().dpos_authority_continuity() {
            return evaluator.validate_continuity_proposal(crypto, block.height, entries);
        }
        evaluator.preflight(block.height, entries)?;
        let mut staking = self
            .staking()
            .cloned()
            .ok_or(LedgerError::UnsupportedKind)?;
        staking
            .begin_commission_proposal(block.height)
            .map_err(LedgerError::Staking)?;
        let mut previous = None;
        for (operation, raw) in entries.iter().enumerate() {
            let checked = evaluator.validate_checkpoint_entry(crypto, raw)?;
            let id = checked.entry_id();
            if previous.is_some_and(|previous| previous >= id) {
                return Err(LedgerError::Order);
            }
            previous = Some(id);
            let operation = u32::try_from(operation).map_err(|_| LedgerError::Arithmetic)?;
            match checked.admin.ok_or(LedgerError::UnsupportedKind)? {
                state_view::CheckedAdmin::Retire(request) => {
                    staking.accept_retirement(&request, operation)
                }
                state_view::CheckedAdmin::Rotate(request) => {
                    staking.accept_rotation(&request, operation)
                }
                state_view::CheckedAdmin::EmergencyRemove(request) => {
                    staking.accept_emergency_removal(&request, operation)
                }
                state_view::CheckedAdmin::RemoveAfterRotation(request) => {
                    staking.accept_remove_after_rotation(&request, operation)
                }
            }
            .map_err(LedgerError::Staking)?;
        }
        Ok(())
    }
    pub fn validate_checkpoint_candidates_with_context(
        &self,
        crypto: &NativeCrypto,
        block: BlockContext,
        entries: &[Vec<u8>],
    ) -> Vec<Result<ValidatedEntry>> {
        if entries.len()
            > self
                .descriptor
                .limits()
                .max_checkpoint_transactions
                .saturating_mul(4)
        {
            return entries
                .iter()
                .map(|_| Err(cec_core::Error::LimitExceeded.into()))
                .collect();
        }
        parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            self.validate_checkpoint_entry_with_context(crypto, block, &entries[i])
        })
    }
    pub fn validate_checkpoint_entries(
        &self,
        crypto: &NativeCrypto,
        entries: &[Vec<u8>],
    ) -> Vec<Result<ValidatedEntry>> {
        if self.check_entry_bounds(entries).is_err() {
            return (0..entries.len())
                .map(|_| Err(cec_core::Error::LimitExceeded.into()))
                .collect();
        }
        parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            self.validate_checkpoint_entry(crypto, &entries[i])
        })
    }
    pub fn validate_checkpoint_candidates(
        &self,
        crypto: &NativeCrypto,
        entries: &[Vec<u8>],
    ) -> Vec<Result<ValidatedEntry>> {
        if entries.len()
            > self
                .descriptor
                .limits()
                .max_checkpoint_transactions
                .saturating_mul(4)
        {
            return (0..entries.len())
                .map(|_| Err(cec_core::Error::LimitExceeded.into()))
                .collect();
        }
        parallel_indexed(entries.len(), crypto.verification_workers(), |i| {
            self.validate_checkpoint_entry(crypto, &entries[i])
        })
    }
}
