//! Committed-state-only convergence v2 controls and deterministic monetary selection.
use super::*;
use cec_core::{
    protocol::reserve_budget,
    recovery_v2::{Candidate, Control, Disposition, ENTRY_PREFIX, Report, Resolve},
};
use cec_crypto::PaymentKind;

/// Public retained work. Native proof bytes remain immutable; invalidation is
/// derived from public spends and does not apply the first Resolve decision.
#[derive(Clone)]
pub struct SealRecord {
    pub seal_id: Id,
    pub payment: Vec<u8>,
    pub recovery_id: Id,
    pub scope: [Id; 2],
    pub first_height: u64,
    pub resolve_applied: bool,
    pub disposition: Option<Disposition>,
    pub selected: Vec<Id>,
    verified: VerifiedPayment,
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
    pub fn scope(&self) -> &[Id; 2] {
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
    seal_payment: Option<VerifiedPayment>,
}
impl ValidatedEntry {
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
    /// the final block fold. An ordinary payment has no recovery work key.
    pub fn seal_id(&self) -> Option<Id> {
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
        for nf in seal.scope {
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
        .checked_mul(2)
        .and_then(|n| next_tree_size.checked_add(n))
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
        ensure_capacity(self.tree_size(), monetary_count)?;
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
            if includes_recovery {
                let size = u64::try_from(monetary_count)
                    .ok()
                    .and_then(|n| n.checked_mul(2))
                    .and_then(|n| self.tree_size().checked_add(n))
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
        if !self.descriptor.recovery_v2_enabled() {
            return Ok(None);
        }
        let mut r = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let body = r.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        r.finish()?;
        if !body.starts_with(ENTRY_PREFIX) {
            return Ok(None);
        }
        Ok(Some(Control::decode_entry(
            raw,
            &self.context,
            self.descriptor.roster(),
            self.descriptor.limits().max_transaction_bytes,
            self.descriptor.limits().max_checkpoint_bytes,
        )?))
    }
    pub fn validate_checkpoint_entry(
        &self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<ValidatedEntry> {
        let Some(control) = self.control(raw)? else {
            let payment = self.validate_entry(crypto, raw)?;
            return Ok(ValidatedEntry {
                entry_id: *payment.tx_id(),
                payments: vec![payment],
                control: None,
                seal_payment: None,
            });
        };
        let (id, payments, seal_payment) = match &control {
            Control::Seal(seal) => {
                let id = seal.id()?;
                if self.state.recovery.seals.contains_key(&id) {
                    return Err(LedgerError::Spent);
                }
                let payment = crypto.verify_payment(
                    &seal.payment,
                    &self.payment_context(),
                    self.accepted_roots(),
                )?;
                if payment.kind() != PaymentKind::Recovery {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if !self.payment_unspent(&payment) {
                    return Err(LedgerError::Spent);
                }
                (id, vec![], Some(payment))
            }
            Control::Resolve(resolve) => {
                let seal = self
                    .recovery_seal(&resolve.seal_id)
                    .ok_or(cec_core::Error::InvalidState)?;
                if seal.resolve_applied {
                    return Err(LedgerError::Spent);
                }
                for report in &resolve.reports {
                    if report.seal_height != seal.first_height || report.scope != seal.scope {
                        return Err(cec_core::Error::InvalidCertificate.into());
                    }
                }
                let (disposition, payments) =
                    self.select_recovery(crypto, seal, &resolve.candidates)?;
                let selected = payments.iter().map(|p| *p.tx_id()).collect::<Vec<_>>();
                if resolve.disposition != disposition || resolve.selected != selected {
                    return Err(cec_core::Error::InvalidCertificate.into());
                }
                (resolve.id()?, payments, None)
            }
        };
        if self.state.recovery.controls.contains_key(&id) || self.state.applied.contains_key(&id) {
            return Err(LedgerError::Spent);
        }
        Ok(ValidatedEntry {
            entry_id: id,
            payments,
            control: Some(control),
            seal_payment,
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
        if !self.descriptor.recovery_v2_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        let seal = self
            .recovery_seal(seal_id)
            .ok_or(cec_core::Error::InvalidState)?;
        if seal.resolve_applied {
            return Err(LedgerError::Spent);
        }
        report.verify(&self.context, self.descriptor.roster())?;
        if report.seal_id != *seal_id
            || report.seal_height != seal.first_height
            || report.scope != seal.scope
            || report.candidates.len() != candidates.len()
        {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        for (id, candidate) in report.candidates.iter().zip(candidates) {
            if *id != candidate.id {
                return Err(cec_core::Error::InvalidCertificate.into());
            }
            self.verify_recovery_candidate(crypto, seal, candidate)?;
        }
        Ok(())
    }
    fn verify_recovery_candidate(
        &self,
        crypto: &NativeCrypto,
        seal: &SealRecord,
        candidate: &Candidate,
    ) -> Result<VerifiedPayment> {
        candidate
            .reserve
            .verify(&self.context, self.descriptor.roster())?;
        if candidate.reserve.phase() != cec_core::wire::Phase::Reserve
            || candidate.reserve.tx_id() != candidate.id
        {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        let payment = crypto.verify_payment(
            &candidate.payment,
            &self.payment_context(),
            self.accepted_roots(),
        )?;
        if payment.kind() != PaymentKind::Ordinary
            || *payment.tx_id() != candidate.id
            || !payment
                .nullifiers()
                .iter()
                .any(|nf| seal.scope.contains(nf))
        {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        Ok(payment)
    }
    fn select_recovery(
        &self,
        crypto: &NativeCrypto,
        seal: &SealRecord,
        candidates: &[Candidate],
    ) -> Result<(Disposition, Vec<VerifiedPayment>)> {
        let mut payments = Vec::new();
        let mut seen = BTreeSet::new();
        for candidate in candidates {
            // Whole-candidate consumption filters history only after genuine
            // native/RC verification; no private real-input label is involved.
            let payment = self.verify_recovery_candidate(crypto, seal, candidate)?;
            if self.payment_unspent(&payment) {
                for nf in payment.nullifiers() {
                    if !seen.insert(*nf) {
                        return Err(LedgerError::Spent);
                    }
                }
                payments.push(payment);
            }
        }
        if payments.len() > 2 {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        let disposition = if !payments.is_empty() {
            Disposition::OrdinarySelected
        } else if self.payment_unspent(&seal.verified) {
            payments.push(seal.verified.clone());
            Disposition::RecoverySelected
        } else if seal
            .scope
            .iter()
            .all(|nf| self.state.spends.contains_key(nf))
        {
            Disposition::AlreadyConsumed
        } else {
            Disposition::Superseded
        };
        Ok((disposition, payments))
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
        if !self.descriptor.recovery_v2_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        let seal = self
            .recovery_seal(seal_id)
            .ok_or(cec_core::Error::InvalidState)?;
        let (disposition, payments) = self.select_recovery(crypto, seal, &candidates)?;
        let resolve = Resolve {
            context: self.context,
            seal_id: *seal_id,
            reports,
            candidates,
            selected: payments.iter().map(|p| *p.tx_id()).collect(),
            disposition,
        };
        self.validate_checkpoint_entry(crypto, &resolve.encode_entry()?)?;
        Ok(resolve)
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
        self.control(raw)?
            .map(|c| match c {
                Control::Seal(s) => s.id(),
                Control::Resolve(r) => r.id(),
            })
            .transpose()
            .map_err(Into::into)
    }
    pub(crate) fn fold_control(
        &self,
        next: &mut State,
        checked: &ValidatedEntry,
        height: u64,
        index: u32,
    ) -> Result<()> {
        let Some(control) = checked.control() else {
            return Ok(());
        };
        match control {
            Control::Seal(_) => {
                let p = checked
                    .seal_payment
                    .as_ref()
                    .ok_or(cec_core::Error::InvalidState)?;
                let mut scope = *p.nullifiers();
                scope.sort_unstable();
                let seal = SealRecord {
                    seal_id: checked.entry_id,
                    payment: p.bytes().to_vec(),
                    recovery_id: *p.tx_id(),
                    scope,
                    first_height: height,
                    resolve_applied: false,
                    disposition: None,
                    selected: vec![],
                    verified: p.clone(),
                };
                for nf in scope {
                    if !next.recovery.sealed.contains_key(&nf) {
                        next.recovery.sealed.insert(nf, checked.entry_id);
                    }
                }
                next.recovery.seals.insert(checked.entry_id, seal);
            }
            Control::Resolve(resolve) => {
                let mut seal = next
                    .recovery
                    .seals
                    .get(&resolve.seal_id)
                    .cloned()
                    .ok_or(cec_core::Error::InvalidState)?;
                if seal.resolve_applied {
                    return Err(LedgerError::Spent);
                }
                seal.resolve_applied = true;
                seal.disposition = Some(resolve.disposition);
                seal.selected = resolve.selected.clone();
                next.recovery.seals.insert(resolve.seal_id, seal);
            }
        }
        next.recovery
            .controls
            .insert(checked.entry_id, (height, index));
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn headroom_uses_checked_outcome_count_and_final_block_size() {
        assert!(ensure_headroom(TREE_CAPACITY - 20, 10, 20).is_ok());
        assert!(matches!(
            ensure_headroom(TREE_CAPACITY - 19, 10, 20),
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
            ensure_headroom(0, 0, u64::MAX),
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
    /// C13 component accounting over production fold_control/state_digest.
    /// Crypto authentication and distinct Seal/control IDs are explicit test
    /// assumptions. The genuine verified ordinary fixture supplies only an
    /// abstract public effect token; this is not native recovery admission or
    /// a reachable honest-report execution. Pair with the genuine Seal/Resolve
    /// boundary test in recovery_v2_tests before drawing native conclusions.
    #[test]
    #[ignore = "real public fixture verification plus synthetic authenticated control effects; optimized component test"]
    fn production_fold_more_than_2048_terminal_control_effects() {
        let crypto = NativeCrypto::checked_new().unwrap();
        let ledger = Ledger::initialize(
            &crypto,
            include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
            include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
        )
        .unwrap();
        let effect = ledger
            .validate_entry(
                &crypto,
                include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin"),
            )
            .unwrap();
        let mut next = ledger.state.clone();
        next.recovery_v2_enabled = true;
        next.recovery.ordinary_outcomes = 1;
        let mut scope = *effect.nullifiers();
        scope.sort_unstable();
        // The ordinary monetary outcome is independently production verified
        // and committed. Synthetic recovery work carries no monetary effects.
        let ordinary = ledger
            .prepare(
                &crypto,
                1,
                &[
                    include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin")
                        .to_vec(),
                ],
            )
            .unwrap();
        next.tree = ordinary.next.tree.clone();
        next.spends = ordinary.next.spends.clone();
        next.applied = ordinary.next.applied.clone();
        let limit = ordinary_limit(
            (ledger.genesis.len() as u64) * 2,
            ledger.descriptor.roster(),
        )
        .unwrap();
        let tree_before = next.tree.len();
        let initial_digest = state_digest(&next.recovery);
        for i in 0u64..2050 {
            let seal_id: Id = Sha256::digest(
                [b"synthetic-authenticated-seal".as_slice(), &i.to_le_bytes()].concat(),
            )
            .into();
            let entry_id: Id = Sha256::digest(
                [
                    b"synthetic-authenticated-resolve".as_slice(),
                    &i.to_le_bytes(),
                ]
                .concat(),
            )
            .into();
            next.recovery.seals.insert(
                seal_id,
                SealRecord {
                    seal_id,
                    payment: effect.bytes().to_vec(),
                    recovery_id: *effect.tx_id(),
                    scope,
                    first_height: 1,
                    resolve_applied: false,
                    disposition: None,
                    selected: vec![],
                    verified: effect.clone(),
                },
            );
            for nf in scope {
                if !next.recovery.sealed.contains_key(&nf) {
                    next.recovery.sealed.insert(nf, seal_id);
                }
            }
            // Signature/roster authenticity is assumed only at this internal
            // fold boundary. These q-shaped empty reports are not evidence of
            // honest completeness or of a reachable signing history.
            let reports = (0..ledger.descriptor.roster().quorum())
                .map(|signer| Report {
                    context: ledger.context(),
                    seal_id,
                    seal_height: 1,
                    scope,
                    signer: signer as u32,
                    candidates: vec![],
                    signature: [0; 64],
                })
                .collect();
            let resolve = Resolve {
                context: ledger.context(),
                seal_id,
                reports,
                candidates: vec![],
                selected: vec![],
                disposition: Disposition::AlreadyConsumed,
            };
            let checked = ValidatedEntry {
                entry_id,
                payments: vec![],
                control: Some(Control::Resolve(resolve)),
                seal_payment: None,
            };
            ledger.fold_control(&mut next, &checked, i + 2, 0).unwrap();
            assert!(next.recovery.seals.get(&seal_id).unwrap().resolve_applied);
            assert_eq!(
                next.recovery.seals.get(&seal_id).unwrap().disposition,
                Some(Disposition::AlreadyConsumed)
            );
            assert!(matches!(
                ledger.fold_control(&mut next, &checked, i + 3, 0),
                Err(LedgerError::Spent)
            ));
            ensure_headroom(next.tree.len(), next.recovery.ordinary_outcomes, limit).unwrap();
        }
        assert_eq!(next.recovery.seals.len(), 2050);
        assert_eq!(next.recovery.controls.len(), 2050);
        assert_eq!(next.recovery.sealed.len(), 2);
        assert_eq!(next.recovery.ordinary_outcomes, 1);
        assert_eq!(next.tree.len(), tree_before);
        assert_ne!(state_digest(&next.recovery), initial_digest);
        let changed = state_hash(ledger.context(), &next).unwrap();
        let mut legacy = next.clone();
        legacy.recovery_v2_enabled = false;
        assert_ne!(changed, state_hash(ledger.context(), &legacy).unwrap());
    }
}
