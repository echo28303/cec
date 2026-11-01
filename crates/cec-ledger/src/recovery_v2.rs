//! Committed-state-only convergence v2 controls and deterministic monetary selection.
use super::*;
use cec_core::{
    protocol::reserve_budget,
    recovery_v2::{Candidate, Control, Disposition, Report, Resolve},
};

/// Public retained work. Native proof bytes remain immutable; invalidation is
/// derived from public spends and does not apply the first Resolve decision.
#[derive(Clone)]
pub struct SealRecord {
    pub seal_id: Id,
    pub payment: Vec<u8>,
    pub recovery_id: Id,
    pub scope: Vec<Id>,
    pub first_height: u64,
    pub resolve_applied: bool,
    pub disposition: Option<Disposition>,
    pub selected: Vec<Id>,
    pub(crate) verified: VerifiedPayment,
}
impl SealRecord {
    pub fn seal_id(&self) -> Id {
        self.seal_id
    }
    pub fn payment(&self) -> &[u8] {
        &self.payment
    }
    pub fn recovery_id(&self) -> Id {
        self.recovery_id
    }
    pub fn scope(&self) -> &[Id] {
        &self.scope
    }
    pub fn first_height(&self) -> u64 {
        self.first_height
    }
    pub fn resolve_applied(&self) -> bool {
        self.resolve_applied
    }
    pub fn disposition(&self) -> Option<Disposition> {
        self.disposition
    }
    pub fn selected(&self) -> &[Id] {
        &self.selected
    }
}

#[derive(Clone, Default)]
pub(crate) struct RecoveryState {
    pub sealed: OrdMap<Id, Id>,
    pub seals: OrdMap<Id, SealRecord>,
    pub controls: OrdMap<Id, (u64, u32)>,
    pub ordinary_outcomes: u64,
}

/// A verified control may have zero, one, or two native monetary effects.
/// Only ledger verification constructs this token.
#[derive(Clone)]
pub struct ValidatedEntry {
    entry_id: Id,
    payments: Vec<VerifiedPayment>,
    control: Option<Control>,
    swap_control: Option<cec_core::swap::Control>,
    swap_work_id: Option<Id>,
}
impl ValidatedEntry {
    pub(crate) fn from_checked(c: state_view::CheckedEntry) -> Self {
        Self {
            entry_id: c.id,
            payments: c.payments,
            control: c.control,
            swap_control: c.swap_control,
            swap_work_id: c.swap_work_id,
        }
    }
    pub fn swap_control(&self) -> Option<&cec_core::swap::Control> {
        self.swap_control.as_ref()
    }
    pub fn entry_id(&self) -> Id {
        self.entry_id
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
    pub fn control(&self) -> Option<&Control> {
        self.control.as_ref()
    }
    /// Permanent exactly-once work key, used by proposal selection as well as
    /// the final block fold. Every swap transition uses the stored seal ID;
    /// ordinary payments have no work key.
    pub fn seal_id(&self) -> Option<Id> {
        if self.swap_control.is_some() {
            return self.swap_work_id;
        }
        self.control.as_ref().map(|c| match c {
            Control::Seal(_) => self.entry_id,
            Control::Resolve(r) => r.seal_id,
        })
    }
}

pub(crate) fn state_digest(state: &RecoveryState) -> Id {
    let mut out = Sha256::new();
    out.update(b"CEC-RCV2-STATE-v1\0");
    out.update(state.ordinary_outcomes.to_le_bytes());
    out.update((state.sealed.len() as u64).to_le_bytes());
    for (nf, id) in &state.sealed {
        out.update(nf);
        out.update(id);
    }
    out.update((state.seals.len() as u64).to_le_bytes());
    for (id, seal) in &state.seals {
        out.update(id);
        out.update(seal.recovery_id);
        for nf in &seal.scope {
            out.update(nf);
        }
        out.update(seal.first_height.to_le_bytes());
        out.update([u8::from(seal.resolve_applied)]);
        out.update([seal.disposition.map_or(0, |d| d as u8)]);
        out.update((seal.selected.len() as u32).to_le_bytes());
        for id in &seal.selected {
            out.update(id);
        }
    }
    out.update((state.controls.len() as u64).to_le_bytes());
    for (id, (height, index)) in &state.controls {
        out.update(id);
        out.update(height.to_le_bytes());
        out.update(index.to_le_bytes());
    }
    out.finalize().into()
}

pub(crate) fn ordinary_limit(
    genesis_leaves: u64,
    roster: &cec_core::certificate::Roster,
) -> Result<u64> {
    // This formula assumes count quorums and equal-power intersection. A weighted
    // financial roster needs a separately qualified recovery resource contract.
    if roster.authority_tag().is_some() {
        return Err(LedgerError::UnsupportedKind);
    }
    let b = reserve_budget(genesis_leaves, roster.len())?;
    let n = u64::try_from(roster.len()).map_err(|_| LedgerError::Arithmetic)?;
    let f = u64::try_from(roster.faults()).map_err(|_| LedgerError::Arithmetic)?;
    let q = u64::try_from(roster.quorum()).map_err(|_| LedgerError::Arithmetic)?;
    n.checked_sub(f)
        .and_then(|n| n.checked_mul(b))
        .and_then(|n| q.checked_sub(f).filter(|d| *d != 0).map(|d| n / d))
        .ok_or(LedgerError::Arithmetic)
}

pub(crate) fn ensure_headroom(
    next_tree_size: u64,
    ordinary_outcomes: u64,
    limit: u64,
) -> Result<()> {
    let remaining = limit
        .checked_sub(ordinary_outcomes)
        .ok_or(LedgerError::Arithmetic)?;
    let final_size = remaining
        .checked_add(next_tree_size)
        .ok_or(LedgerError::Arithmetic)?;
    if final_size > TREE_CAPACITY {
        return Err(LedgerError::Capacity);
    }
    Ok(())
}

impl Ledger {
    pub fn recovery_seal(&self, id: &Id) -> Option<&SealRecord> {
        self.state.recovery.seals.get(id)
    }
    pub fn recovery_seals(&self) -> &OrdMap<Id, SealRecord> {
        &self.state.recovery.seals
    }
    pub fn is_sealed(&self, nf: &Id) -> bool {
        self.state.recovery.sealed.contains_key(nf)
    }
    pub fn sealed_nullifiers(&self) -> &OrdMap<Id, Id> {
        &self.state.recovery.sealed
    }
    pub fn recovery_controls(&self) -> &OrdMap<Id, (u64, u32)> {
        &self.state.recovery.controls
    }
    pub fn ordinary_outcome_count(&self) -> u64 {
        self.state.recovery.ordinary_outcomes
    }
    pub fn recovery_state_digest(&self) -> Id {
        state_digest(&self.state.recovery)
    }
    /// Candidate invalidity never prevents report/first-Resolve access.
    pub fn recovery_candidate_live(&self, seal: &SealRecord) -> bool {
        self.payment_unspent(&seal.verified)
    }
    /// Aggregate final-block capacity, also used by local proposal selection.
    /// Counts are additional flattened monetary outcomes, never entry counts.
    pub fn checkpoint_capacity(
        &self,
        monetary_count: usize,
        ordinary_count: u64,
        includes_recovery: bool,
    ) -> Result<()> {
        self.checkpoint_capacity_with_swap_locks(
            monetary_count,
            ordinary_count,
            includes_recovery,
            0,
        )
    }
    pub fn checkpoint_capacity_with_swap_locks(
        &self,
        monetary_count: usize,
        ordinary_count: u64,
        includes_recovery: bool,
        new_lock_count: usize,
    ) -> Result<()> {
        if new_lock_count > 0 && !self.descriptor.swaps_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        let future_slots = self
            .reserved_swap_leaves()
            .checked_add(
                u64::try_from(new_lock_count)
                    .ok()
                    .and_then(|n| n.checked_mul(2))
                    .ok_or(LedgerError::Arithmetic)?,
            )
            .ok_or(LedgerError::Arithmetic)?;
        ensure_capacity(
            self.tree_size()
                .checked_add(future_slots)
                .ok_or(LedgerError::Arithmetic)?,
            monetary_count,
        )?;
        if self.descriptor.recovery_v2_enabled() {
            let genesis_leaves = (self.genesis.len() as u64)
                .checked_mul(2)
                .ok_or(LedgerError::Arithmetic)?;
            let limit = ordinary_limit(genesis_leaves, self.descriptor.roster())?;
            let count = self
                .ordinary_outcome_count()
                .checked_add(ordinary_count)
                .ok_or(LedgerError::Arithmetic)?;
            if count > limit {
                return Err(LedgerError::Arithmetic);
            }
            // Ordinary outputs consume their protected budget; Active funding
            // does not. Terminals exchange reserved leaves for actual leaves
            // and are deliberately absent from monetary_count/new_lock_count.
            if includes_recovery || self.descriptor.swap_capacity_protected() {
                let size = u64::try_from(monetary_count)
                    .ok()
                    .and_then(|n| n.checked_mul(2))
                    .and_then(|n| self.tree_size().checked_add(n))
                    .and_then(|n| n.checked_add(future_slots))
                    .ok_or(LedgerError::Arithmetic)?;
                ensure_headroom(size, count, limit)?;
            }
        }
        Ok(())
    }
    fn payment_unspent(&self, payment: &VerifiedPayment) -> bool {
        !self.state.applied.contains_key(payment.tx_id())
            && payment
                .nullifiers()
                .iter()
                .all(|nf| !self.state.spends.contains_key(nf))
    }
    fn control(&self, raw: &[u8]) -> Result<Option<Control>> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context()).control(raw)
    }
    pub fn validate_checkpoint_entry(
        &self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<ValidatedEntry> {
        let mut view = state_view::MemoryView { ledger: self };
        let checked = state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .validate_checkpoint_entry(crypto, raw)?;
        Ok(ValidatedEntry {
            entry_id: checked.id,
            payments: checked.payments,
            control: checked.control,
            swap_control: checked.swap_control,
            swap_work_id: checked.swap_work_id,
        })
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
    /// Verify one complete authenticated response before it counts toward q.
    /// The supplied table must contain exactly this report's references.
    pub fn validate_recovery_report(
        &self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        report: &Report,
        candidates: &[Candidate],
    ) -> Result<()> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .validate_report(crypto, seal_id, report, candidates)
    }
    /// Construct exactly the deterministic prior-state outcome. Full encoded
    /// validation also authenticates q distinct reports and exact table use.
    pub fn build_recovery_resolve(
        &self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        reports: Vec<Report>,
        candidates: Vec<Candidate>,
    ) -> Result<Resolve> {
        let mut view = state_view::MemoryView { ledger: self };
        state_view::Evaluator::new(&mut view, self.descriptor(), self.context())
            .build_resolve(crypto, seal_id, reports, candidates)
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
    pub(crate) fn control_entry_id(&self, raw: &[u8]) -> Result<Option<Id>> {
        let mut outer = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let body = outer.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        outer.finish()?;
        if body.starts_with(cec_core::swap::ENTRY_PREFIX) {
            if !self.descriptor.swaps_enabled() {
                return Err(cec_core::Error::InvalidState.into());
            }
            return Ok(Some(
                cec_core::swap::Control::decode_entry(
                    raw,
                    &self.context(),
                    self.descriptor().roster(),
                    self.descriptor.limits().max_transaction_bytes,
                    self.descriptor.limits().max_checkpoint_bytes,
                    cec_crypto::swap::SWAP_LOCK_BYTES,
                )?
                .id()?,
            ));
        }

        self.control(raw)?
            .map(|c| match c {
                Control::Seal(s) => s.id(),
                Control::Resolve(r) => r.id(),
            })
            .transpose()
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headroom_uses_checked_outcome_count_and_final_block_size() {
        assert!(ensure_headroom(TREE_CAPACITY - 10, 10, 20).is_ok());
        assert!(matches!(
            ensure_headroom(TREE_CAPACITY - 9, 10, 20),
            Err(LedgerError::Capacity)
        ));
        assert!(matches!(
            ensure_headroom(0, 21, 20),
            Err(LedgerError::Arithmetic)
        ));
        assert!(matches!(
            ensure_headroom(u64::MAX, 0, 1),
            Err(LedgerError::Arithmetic)
        ));
        assert!(matches!(
            ensure_headroom(1, 0, u64::MAX),
            Err(LedgerError::Arithmetic)
        ));
    }
    #[test]
    fn digest_binds_sorted_controls_and_unbounded_terminal_history() {
        let mut a = RecoveryState::default();
        let initial = state_digest(&a);
        for i in 0u32..2050 {
            let mut id = [0; 32];
            id[..4].copy_from_slice(&i.to_le_bytes());
            a.controls.insert(id, (u64::from(i) + 1, 0));
        }
        assert_eq!(a.controls.len(), 2050);
        assert_ne!(state_digest(&a), initial);
        let mut b = a.clone();
        b.ordinary_outcomes = 1;
        assert_ne!(state_digest(&a), state_digest(&b));
        b = a.clone();
        b.sealed.insert([3; 32], [4; 32]);
        assert_ne!(state_digest(&a), state_digest(&b));
        b = a.clone();
        b.controls.insert([255; 32], (99, 1));
        assert_ne!(state_digest(&a), state_digest(&b));
    }
}
