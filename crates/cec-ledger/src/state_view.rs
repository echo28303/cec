//! One monetary/control evaluator over fallible committed-state views. Storage
//! metadata and decoded seals are DATA; only genuine native/certificate checks
//! produce monetary effects. Every lookup is against the same prior snapshot.
use crate::{
    Context, Id, Ledger, LedgerError, Mode, NativeCrypto, NetworkDescriptor, PaymentContext,
    Reader, Receipt, Result, SealRecord, VerifiedPayment, ensure_capacity, hash,
};
use cec_core::recovery_v2::{Candidate, Control, Disposition, ENTRY_PREFIX, Resolve};
use cec_crypto::{PaymentKind, RootMembership};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone)]
pub struct SealData {
    pub seal_id: Id,
    pub payment: Vec<u8>,
    pub recovery_id: Id,
    pub scope: Vec<Id>,
    pub first_height: u64,
    pub resolve_applied: bool,
    pub disposition: Option<Disposition>,
    pub selected: Vec<Id>,
}
impl SealData {
    pub(crate) fn from_record(seal: &SealRecord) -> Self {
        Self {
            seal_id: seal.seal_id,
            payment: seal.payment.clone(),
            recovery_id: seal.recovery_id,
            scope: seal.scope.clone(),
            first_height: seal.first_height,
            resolve_applied: seal.resolve_applied,
            disposition: seal.disposition,
            selected: seal.selected.clone(),
        }
    }
}
#[derive(Clone, Copy)]
pub struct StateSummary {
    pub height: u64,
    pub tree_size: u64,
    pub root: Id,
    pub history: Id,
    pub state_hash: Id,
    pub issued: u128,
    pub genesis_rights_digest: Id,
    pub registry_digest: Id,
    pub fees: u128,
    pub fee_digest: Id,
    pub spent_count: u64,
    pub applied_count: u64,
    pub root_count: u64,
    pub ordinary_outcomes: u64,
    pub sealed_count: u64,
    pub seal_count: u64,
    pub control_count: u64,
    pub genesis_leaves: u64,
}
/// Absence is authenticated by the selected complete index. Missing/corrupt
/// pages return errors; implementations must never turn them into absent rows.
pub trait StateView {
    fn staking(&self) -> Option<crate::staking::State> {
        None
    }

    fn registry(&mut self) -> Result<cec_nam::registry::Registry> {
        Err(LedgerError::PublicStateCorrupt)
    }
    fn genesis_hash(&self) -> Id {
        [0; 32]
    }
    fn block_context(&self) -> crate::BlockContext {
        crate::BlockContext::legacy(self.summary().height)
    }
    fn swap(&mut self, _id: &Id) -> Result<Option<crate::SwapRecord>> {
        Err(LedgerError::PublicStateCorrupt)
    }
    fn visit_swaps(&mut self, _v: &mut dyn FnMut(crate::SwapRecord) -> Result<()>) -> Result<()> {
        Err(LedgerError::PublicStateCorrupt)
    }
    fn summary(&self) -> StateSummary;
    fn fee_holding(&mut self, _block: &Id) -> Result<Option<crate::FeeHolding>> {
        Err(LedgerError::PublicStateCorrupt)
    }
    fn commitment_exists(&mut self, _cm: &Id) -> Result<bool> {
        Err(LedgerError::PublicStateCorrupt)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>>;
    fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>>;
    fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>>;
    fn sealed_by(&mut self, nf: &Id) -> Result<Option<Id>>;
    fn seal(&mut self, id: &Id) -> Result<Option<SealData>>;
    fn accepted_root(&mut self, root: &Id) -> Result<bool>;
    fn record_recovery_digest_bytes(&mut self, _bytes: u64) -> Result<()> {
        Ok(())
    }
    fn visit_sealed(&mut self, visit: &mut dyn FnMut(Id, Id) -> Result<()>) -> Result<()>;
    fn visit_seals(&mut self, visit: &mut dyn FnMut(SealData) -> Result<()>) -> Result<()>;
    fn visit_controls(&mut self, visit: &mut dyn FnMut(Id, (u64, u32)) -> Result<()>)
    -> Result<()>;
}
pub(crate) struct MemoryView<'a> {
    pub ledger: &'a Ledger,
}
impl StateView for MemoryView<'_> {
    fn staking(&self) -> Option<crate::staking::State> {
        self.ledger.staking().cloned()
    }

    fn registry(&mut self) -> Result<cec_nam::registry::Registry> {
        Ok(self.ledger.registry().clone())
    }
    fn genesis_hash(&self) -> Id {
        self.ledger.genesis_hash()
    }
    fn block_context(&self) -> crate::BlockContext {
        self.ledger.block_context()
    }
    fn swap(&mut self, id: &Id) -> Result<Option<crate::SwapRecord>> {
        Ok(self.ledger.swap_record(id).cloned())
    }
    fn visit_swaps(&mut self, v: &mut dyn FnMut(crate::SwapRecord) -> Result<()>) -> Result<()> {
        for r in self.ledger.swap_records().values() {
            v(r.clone())?;
        }
        Ok(())
    }
    fn summary(&self) -> StateSummary {
        let l = self.ledger;
        StateSummary {
            height: l.height(),
            tree_size: l.tree_size(),
            root: l.root(),
            history: l.history(),
            state_hash: l.state_hash(),
            issued: l.issued(),
            genesis_rights_digest: l.genesis_rights_digest(),
            registry_digest: l
                .registry()
                .digest()
                .map_err(LedgerError::Nam)
                .expect("validated registry"),
            fees: l.fees(),
            fee_digest: l.fee_digest(),
            spent_count: l.spends().len() as u64,
            applied_count: l.applied().len() as u64,
            root_count: l.accepted_roots().len() as u64,
            ordinary_outcomes: l.ordinary_outcome_count(),
            sealed_count: l.sealed_nullifiers().len() as u64,
            seal_count: l.recovery_seals().len() as u64,
            control_count: l.recovery_controls().len() as u64,
            genesis_leaves: l.descriptor().nam_genesis().commitments().len() as u64,
        }
    }
    fn fee_holding(&mut self, block: &Id) -> Result<Option<crate::FeeHolding>> {
        Ok(self.ledger.fee_holdings().get(block).copied())
    }
    fn commitment_exists(&mut self, cm: &Id) -> Result<bool> {
        Ok(self.ledger.state.commitment_membership.contains(cm))
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        Ok(self.ledger.spends().get(nf).copied())
    }
    fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        Ok(self.ledger.applied().get(id).copied())
    }
    fn control_position(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        Ok(self.ledger.recovery_controls().get(id).copied())
    }
    fn sealed_by(&mut self, nf: &Id) -> Result<Option<Id>> {
        Ok(self.ledger.sealed_nullifiers().get(nf).copied())
    }
    fn seal(&mut self, id: &Id) -> Result<Option<SealData>> {
        Ok(self.ledger.recovery_seal(id).map(SealData::from_record))
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        Ok(self.ledger.accepted_roots().contains(root))
    }
    fn visit_sealed(&mut self, v: &mut dyn FnMut(Id, Id) -> Result<()>) -> Result<()> {
        for (nf, id) in self.ledger.sealed_nullifiers() {
            v(*nf, *id)?;
        }
        Ok(())
    }
    fn visit_seals(&mut self, v: &mut dyn FnMut(SealData) -> Result<()>) -> Result<()> {
        for (_, seal) in self.ledger.recovery_seals() {
            let mut metadata = SealData::from_record(seal);
            metadata.payment.clear();
            v(metadata)?;
        }
        Ok(())
    }
    fn visit_controls(&mut self, v: &mut dyn FnMut(Id, (u64, u32)) -> Result<()>) -> Result<()> {
        for (id, pos) in self.ledger.recovery_controls() {
            v(*id, *pos)?;
        }
        Ok(())
    }
}
/// This boolean interface is reached only after the fallible lookup of the
/// single canonical anchor requested by this payment has completed successfully.
struct PreloadedRoot {
    root: Id,
    present: bool,
}
impl RootMembership for PreloadedRoot {
    fn contains_root(&self, root: &Id) -> bool {
        self.present && self.root == *root
    }
}
#[derive(Clone)]
pub struct CheckedEntry {
    pub(crate) id: Id,
    pub(crate) fee_group: Option<cec_core::conditional::FeeGroup>,
    pub(crate) payments: Vec<VerifiedPayment>,
    pub(crate) control: Option<Control>,
    pub(crate) seal_payment: Option<VerifiedPayment>,
    pub(crate) swap_control: Option<cec_core::swap::Control>,
    pub(crate) swap_verified: Option<cec_crypto::swap::VerifiedSwapLock>,
    pub(crate) swap_work_id: Option<Id>,
}
impl CheckedEntry {
    pub fn swap_control(&self) -> Option<&cec_core::swap::Control> {
        self.swap_control.as_ref()
    }
    pub fn entry_id(&self) -> Id {
        self.id
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
    pub fn control(&self) -> Option<&Control> {
        self.control.as_ref()
    }
    pub fn seal_id(&self) -> Option<Id> {
        if self.swap_control.is_some() {
            return self.swap_work_id;
        }
        self.control.as_ref().map(|c| match c {
            Control::Seal(_) => self.id,
            Control::Resolve(r) => r.seal_id,
        })
    }
}
#[derive(Default)]
pub struct Overlay {
    pub(crate) registry: Option<cec_nam::registry::Registry>,
    pub(crate) staking: Option<crate::staking::State>,
    pub(crate) swaps: BTreeMap<Id, crate::SwapRecord>,
    pub(crate) commitments: Vec<Id>,
    pub(crate) payments: Vec<VerifiedPayment>,
    pub(crate) payment_positions: Vec<u64>,
    pub(crate) seal_verified: BTreeMap<Id, VerifiedPayment>,
    pub(crate) spends: BTreeMap<Id, Id>,
    pub(crate) applied: BTreeMap<Id, (u64, u32)>,
    pub(crate) sealed: BTreeMap<Id, Id>,
    pub(crate) seals: BTreeMap<Id, SealData>,
    pub(crate) controls: BTreeMap<Id, (u64, u32)>,
    pub(crate) new_seals: u64,
    pub(crate) ordinary_outcomes: u64,
    pub(crate) fees: u128,
    pub(crate) fee_digest: Id,
    pub(crate) fee_holding: Option<crate::FeeHolding>,
}
pub struct Evaluation {
    pub(crate) resource_usage: cec_nam::fees::ResourceUsage,
    pub(crate) fee_rates: Vec<[u128; 2]>,
    pub(crate) block_context: crate::BlockContext,
    pub(crate) height: u64,
    pub(crate) input_hash: Id,
    pub(crate) history: Id,
    pub(crate) effects: Overlay,
    pub(crate) native_authenticated: bool,
    pub(crate) native_context: Option<Id>,
    pub(crate) validator_update: Option<Vec<crate::staking::Power>>,
}
/// This is the common executable evaluator. Memory and paged backends differ
/// only in lookup/materialization; neither implements another payment predicate.
pub struct Evaluator<'a, V: StateView> {
    pub(crate) view: &'a mut V,
    pub(crate) descriptor: &'a NetworkDescriptor,
    context: Context,
    pub(crate) block_context: crate::BlockContext,
    native: Option<crate::NativeBlockInput>,
}
impl<'a, V: StateView> Evaluator<'a, V> {
    pub fn new(view: &'a mut V, descriptor: &'a NetworkDescriptor, context: Context) -> Self {
        Self {
            view,
            descriptor,
            context,
            block_context: crate::BlockContext::legacy(0),
            native: None,
        }
    }
    pub fn with_block_context(mut self, block: crate::BlockContext) -> Self {
        self.block_context = block;
        self
    }
    pub fn with_native_context(mut self, native: &crate::NativeBlockInput) -> Self {
        self.native = Some(native.clone());
        self
    }
    pub(crate) fn context_for_fees(&self) -> Context {
        self.context
    }
    pub fn payment_context(&self) -> PaymentContext {
        PaymentContext {
            network_id: self.context.network,
            config_hash: self.context.config,
            profile_id: self.context.profile,
            fee: self.descriptor.fee(),
        }
    }
    pub(crate) fn decode_receipt<'b>(&self, framed: &'b [u8]) -> Result<Receipt<'b>> {
        let state = self.view.staking();
        let height = self
            .view
            .summary()
            .height
            .checked_add(1)
            .ok_or(LedgerError::Arithmetic)?;
        let baseline = crate::cec_roster(self.descriptor, state.as_ref(), height)?;
        let receipt = Receipt::decode_selected_resolved(
            framed,
            &self.context,
            &baseline,
            self.descriptor.limits().max_transaction_bytes,
            self.descriptor.receipt_profile(),
            |tag| {
                if !self.descriptor.dpos_enabled() || tag.effective_height > height {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                let state = state.as_ref().ok_or(cec_core::Error::InvalidCertificate)?;
                let roster = crate::cec_roster(self.descriptor, Some(state), tag.effective_height)
                    .map_err(|_| cec_core::Error::InvalidCertificate)?;
                if roster.authority_tag() != Some(tag) {
                    return Err(cec_core::Error::InvalidCertificate);
                }
                Ok(roster)
            },
        )?;
        Ok(receipt)
    }
    pub fn entry_payment<'b>(&self, raw: &'b [u8]) -> Result<&'b [u8]> {
        if self.descriptor.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        let mut reader = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let framed = reader.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        reader.finish()?;
        if self.descriptor.is_pndr_public_candidate()
            && (framed.starts_with(cec_core::recovery_v2::ENTRY_PREFIX)
                || framed.starts_with(cec_core::swap::ENTRY_PREFIX))
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        match self.descriptor.mode() {
            Mode::Cec => Ok(self.decode_receipt(framed)?.payment),
            Mode::BftControl => {
                if framed.len() > self.descriptor.limits().max_transaction_bytes {
                    return Err(cec_core::Error::LimitExceeded.into());
                }
                Ok(framed)
            }
        }
    }
    pub fn control(&self, raw: &[u8]) -> Result<Option<Control>> {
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
    pub(crate) fn verify(&mut self, crypto: &NativeCrypto, raw: &[u8]) -> Result<VerifiedPayment> {
        if self.descriptor.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        let candidate = cec_nam::operation::Candidate::decode(raw).map_err(LedgerError::Nam)?;
        self.descriptor.check_payment_kind(&candidate)?;
        if !matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::Transfer
                | cec_nam::operation::Kind::FeeContribution { .. }
                | cec_nam::operation::Kind::Register { .. }
                | cec_nam::operation::Kind::Mint { .. }
                | cec_nam::operation::Kind::Burn { .. }
                | cec_nam::operation::Kind::Rotate { .. }
                | cec_nam::operation::Kind::DposClaim { .. }
        ) {
            return Err(LedgerError::UnsupportedKind);
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::DposClaim { .. }
        ) && !self.descriptor.dpos_enabled()
        {
            return Err(LedgerError::UnsupportedKind);
        }
        let root = candidate.body.root.bytes();
        let present = self.view.accepted_root(&root)?;
        let registry = self.view.registry()?;
        let verify = if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        ) {
            NativeCrypto::verify_nam_conditional_operation::<PreloadedRoot>
        } else {
            NativeCrypto::verify_nam_operation::<PreloadedRoot>
        };
        Ok(verify(
            crypto,
            raw,
            self.descriptor.nam_context(),
            self.descriptor.nam_artifacts(),
            &PreloadedRoot { root, present },
            &registry,
        )?)
    }
    pub(crate) fn unspent(&mut self, payment: &VerifiedPayment) -> Result<bool> {
        if self.view.applied(payment.tx_id())?.is_some() {
            return Ok(false);
        }
        for nf in payment.nullifiers() {
            if self.view.spend(nf)?.is_some() {
                return Ok(false);
            }
        }
        Ok(true)
    }
    pub fn validate_payment(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<VerifiedPayment> {
        let bytes = self.entry_payment(raw)?;
        self.validate_candidate_inner(crypto, bytes)
    }
    /// Read-only eligibility for exact unframed candidate bytes. This verdict
    /// cannot replace the receipt/qualification path that owns application.
    pub fn validate_candidate(&mut self, crypto: &NativeCrypto, bytes: &[u8]) -> Result<Id> {
        self.validate_candidate_inner(crypto, bytes)
            .map(|payment| *payment.tx_id())
    }
    pub(crate) fn validate_candidate_inner(
        &mut self,
        crypto: &NativeCrypto,
        bytes: &[u8],
    ) -> Result<VerifiedPayment> {
        let payment = self.verify(crypto, bytes)?;
        if payment.kind() == PaymentKind::Recovery
            && (!self.descriptor.recovery_enabled() || self.descriptor.mode() != Mode::Cec)
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        if let Some(claim) = payment
            .nam()
            .and_then(|p| p.dpos_claim())
            .filter(|_| self.native.is_none())
        {
            let staking = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            staking
                .check(claim.statement())
                .map_err(LedgerError::Staking)?;
        }
        if self.view.control_position(payment.tx_id())?.is_some() || !self.unspent(&payment)? {
            return Err(LedgerError::Spent);
        }
        for nf in payment.nullifiers() {
            if self.view.sealed_by(nf)?.is_some() {
                return Err(LedgerError::Spent);
            }
        }
        Ok(payment)
    }
    pub fn verify_candidate(
        &mut self,
        crypto: &NativeCrypto,
        seal: &SealData,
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
        let payment = self.verify(crypto, &candidate.payment)?;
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
    fn verified_seal(&mut self, crypto: &NativeCrypto, seal: &SealData) -> Result<VerifiedPayment> {
        let p = self.verify(crypto, &seal.payment)?;
        let mut scope = p.nullifiers().to_vec();
        scope.sort_unstable();
        if p.kind() != PaymentKind::Recovery
            || (cec_core::recovery_v2::Seal {
                context: self.context,
                payment: seal.payment.clone(),
            })
            .id()?
                != seal.seal_id
            || *p.tx_id() != seal.recovery_id
            || scope != seal.scope
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        Ok(p)
    }
    pub fn select_recovery(
        &mut self,
        crypto: &NativeCrypto,
        seal: &SealData,
        candidates: &[Candidate],
    ) -> Result<(Disposition, Vec<VerifiedPayment>)> {
        // Decoded proof bytes carry no authority, including on already-consumed
        // paths. Revalidate only this touched seal, not all historical seals.
        let verified = self.verified_seal(crypto, seal)?;
        let mut payments = Vec::new();
        let mut seen = BTreeSet::new();
        for candidate in candidates {
            let payment = self.verify_candidate(crypto, seal, candidate)?;
            if self.unspent(&payment)? {
                for nf in payment.nullifiers() {
                    if !seen.insert(*nf) {
                        return Err(LedgerError::Spent);
                    }
                }
                payments.push(payment);
            }
        }
        if payments.len() > seal.scope.len() {
            return Err(cec_core::Error::InvalidCertificate.into());
        }
        let disposition = if !payments.is_empty() {
            Disposition::OrdinarySelected
        } else if self.unspent(&verified)? {
            payments.push(verified);
            Disposition::RecoverySelected
        } else {
            let mut all = true;
            for nf in &seal.scope {
                all &= self.view.spend(nf)?.is_some();
            }
            if all {
                Disposition::AlreadyConsumed
            } else {
                Disposition::Superseded
            }
        };
        Ok((disposition, payments))
    }
    pub fn validate_checkpoint_entry(
        &mut self,
        crypto: &NativeCrypto,
        raw: &[u8],
    ) -> Result<CheckedEntry> {
        if self.descriptor.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        let mut outer = Reader::new(raw, self.descriptor.limits().max_checkpoint_bytes)?;
        let body = outer.bytes(self.descriptor.limits().max_checkpoint_bytes)?;
        outer.finish()?;
        if self.descriptor.is_pndr_public_candidate()
            && (body.starts_with(cec_core::recovery_v2::ENTRY_PREFIX)
                || body.starts_with(cec_core::swap::ENTRY_PREFIX))
        {
            return Err(cec_core::Error::InvalidState.into());
        }
        if cec_core::conditional::FeeGroup::is_group(body) {
            return self.validate_fee_group(crypto, body);
        }
        if body.starts_with(cec_core::swap::ENTRY_PREFIX) {
            let control = cec_core::swap::Control::decode_entry(
                raw,
                &self.context,
                self.descriptor.roster(),
                self.descriptor.limits().max_transaction_bytes,
                self.descriptor.limits().max_checkpoint_bytes,
                cec_crypto::swap::SWAP_LOCK_BYTES,
            )?;
            return self.validate_swap(crypto, control);
        }
        let Some(control) = self.control(raw)? else {
            let p = self.validate_payment(crypto, raw)?;
            return Ok(CheckedEntry {
                id: *p.tx_id(),
                fee_group: None,
                payments: vec![p],
                control: None,
                seal_payment: None,
                swap_control: None,
                swap_verified: None,
                swap_work_id: None,
            });
        };
        let (id, payments, seal_payment) = match &control {
            Control::Seal(seal) => {
                let id = seal.id()?;
                if self.view.seal(&id)?.is_some() {
                    return Err(LedgerError::Spent);
                }
                let p = self.verify(crypto, &seal.payment)?;
                if p.kind() != PaymentKind::Recovery {
                    return Err(cec_core::Error::InvalidState.into());
                }
                if !self.unspent(&p)? {
                    return Err(LedgerError::Spent);
                }
                (id, vec![], Some(p))
            }
            Control::Resolve(resolve) => {
                let seal = self
                    .view
                    .seal(&resolve.seal_id)?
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
                    self.select_recovery(crypto, &seal, &resolve.candidates)?;
                if resolve.disposition != disposition
                    || resolve.selected != payments.iter().map(|p| *p.tx_id()).collect::<Vec<_>>()
                {
                    return Err(cec_core::Error::InvalidCertificate.into());
                }
                (resolve.id()?, payments, None)
            }
        };
        if self.view.control_position(&id)?.is_some() || self.view.applied(&id)?.is_some() {
            return Err(LedgerError::Spent);
        }
        Ok(CheckedEntry {
            id,
            fee_group: None,
            payments,
            control: Some(control),
            seal_payment,
            swap_control: None,
            swap_verified: None,
            swap_work_id: None,
        })
    }
    pub(crate) fn fold(
        &mut self,
        next: &mut Overlay,
        checked: &CheckedEntry,
        height: u64,
        index: u32,
    ) -> Result<()> {
        self.fold_swap(next, checked, height, index)?;
        let Some(control) = checked.control() else {
            return Ok(());
        };
        match control {
            Control::Seal(_) => {
                let p = checked
                    .seal_payment
                    .as_ref()
                    .ok_or(cec_core::Error::InvalidState)?;
                let mut scope = p.nullifiers().to_vec();
                scope.sort_unstable();
                for nf in &scope {
                    if !next.sealed.contains_key(nf) && self.view.sealed_by(nf)?.is_none() {
                        next.sealed.insert(*nf, checked.id);
                    }
                }
                next.seal_verified.insert(checked.id, p.clone());
                next.seals.insert(
                    checked.id,
                    SealData {
                        seal_id: checked.id,
                        payment: p.bytes().to_vec(),
                        recovery_id: *p.tx_id(),
                        scope,
                        first_height: height,
                        resolve_applied: false,
                        disposition: None,
                        selected: vec![],
                    },
                );
                next.new_seals = next
                    .new_seals
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
            }
            Control::Resolve(resolve) => {
                let mut seal = next
                    .seals
                    .get(&resolve.seal_id)
                    .cloned()
                    .or(self.view.seal(&resolve.seal_id)?)
                    .ok_or(cec_core::Error::InvalidState)?;
                if seal.resolve_applied {
                    return Err(LedgerError::Spent);
                }
                seal.resolve_applied = true;
                seal.disposition = Some(resolve.disposition);
                seal.selected = resolve.selected.clone();
                next.seals.insert(resolve.seal_id, seal);
            }
        }
        next.controls.insert(checked.id, (height, index));
        Ok(())
    }
    pub fn evaluate(
        &mut self,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<Evaluation> {
        self.evaluate_with(height, entries, |this, _, entry| {
            this.validate_checkpoint_entry(crypto, entry)
        })
    }

    /// Validate resource envelopes before starting independently bounded proof
    /// workers. Both replay backends execute this same preflight and fold.
    pub(crate) fn preflight(&self, height: u64, entries: &[Vec<u8>]) -> Result<StateSummary> {
        if self.descriptor.dpos_reward_only() && !entries.is_empty() {
            return Err(LedgerError::UnsupportedKind);
        }
        let base = self.view.summary();
        if base.height.checked_add(1) != Some(height) {
            return Err(LedgerError::Height);
        }
        if self.descriptor.swaps_enabled() || self.descriptor.dpos_enabled() {
            if self.block_context.height != height {
                return Err(LedgerError::Height);
            }
            let time = self
                .block_context
                .time
                .ok_or(cec_core::Error::InvalidState)?
                .validate()?;
            if self.view.block_context().time.is_some_and(|old| time < old) {
                return Err(LedgerError::Height);
            }
        }
        if let Some(native) = &self.native {
            if !self.descriptor.dpos_enabled()
                || self.block_context.engine_hash.is_none_or(|h| h == [0; 32])
                || native.evidence_hash == [0; 32]
            {
                return Err(LedgerError::Height);
            }
        }
        let limits = self.descriptor.limits();
        if entries.len() > limits.max_checkpoint_transactions {
            return Err(cec_core::Error::LimitExceeded.into());
        }
        let bytes = entries.iter().try_fold(0usize, |sum, e| {
            sum.checked_add(e.len()).ok_or(LedgerError::Arithmetic)
        })?;
        if bytes > limits.max_checkpoint_bytes {
            return Err(cec_core::Error::LimitExceeded.into());
        }

        Ok(base)
    }

    /// The full memory oracle may verify independent entries in parallel. Only
    /// this crate can supply checked results; their constructors remain closed.
    /// Consume each result in original order so an earlier ordering/conflict
    /// error still precedes a later entry's verification error.
    pub(crate) fn evaluate_checked(
        &mut self,
        height: u64,
        entries: &[Vec<u8>],
        checked: Vec<Result<CheckedEntry>>,
    ) -> Result<Evaluation> {
        if checked.len() != entries.len() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        let mut checked = checked.into_iter();
        self.evaluate_with(height, entries, |_, _, _| {
            checked.next().ok_or(LedgerError::PublicStateCorrupt)?
        })
    }

    fn evaluate_with(
        &mut self,
        height: u64,
        entries: &[Vec<u8>],
        mut check: impl FnMut(&mut Self, usize, &[u8]) -> Result<CheckedEntry>,
    ) -> Result<Evaluation> {
        let base = self.preflight(height, entries)?;
        let mut deferred_commission = Vec::new();
        let mut effects = Overlay {
            ordinary_outcomes: base.ordinary_outcomes,
            fees: base.fees,
            fee_digest: base.fee_digest,
            ..Overlay::default()
        };
        effects.staking = self.view.staking();
        let native_authenticated = self.native.is_some();
        if self.descriptor.dpos_enabled() != effects.staking.is_some() {
            return Err(LedgerError::PublicStateCorrupt);
        }
        if let Some(native) = &self.native {
            let staking = effects
                .staking
                .as_mut()
                .ok_or(LedgerError::UnsupportedKind)?;
            let expected = |powers: Vec<crate::staking::Power>| {
                let mut result = powers
                    .into_iter()
                    .map(|p| crate::NativePower {
                        consensus: p.consensus,
                        power: p.power,
                    })
                    .collect::<Vec<_>>();
                result.sort_by_key(|p| p.consensus);
                result
            };
            if native.current
                != expected(staking.authority_at(height).map_err(LedgerError::Staking)?)
                || native.next
                    != expected(
                        staking
                            .authority_at(height.checked_add(1).ok_or(LedgerError::Arithmetic)?)
                            .map_err(LedgerError::Staking)?,
                    )
            {
                return Err(LedgerError::Height);
            }
            let time = self
                .block_context
                .time
                .ok_or(LedgerError::Height)?
                .validate()?;
            staking
                .begin_finalized(
                    height,
                    time.seconds as u64,
                    time.nanos,
                    self.block_context.engine_hash.ok_or(LedgerError::Height)?,
                    native.evidence_hash,
                    &native.evidence,
                )
                .map_err(LedgerError::Staking)?;
        }
        let mut ids = (entries.len() as u32).to_le_bytes().to_vec();
        let mut previous = None;
        let mut work = BTreeSet::new();
        let mut monetary = BTreeSet::new();
        let mut nfs = BTreeSet::new();
        let mut cms = BTreeSet::new();
        // One checkpoint framing item; fee holding lookup/write and current root
        // history/membership writes. These logical inputs are cache independent.
        let mut resources = crate::fee_market::checkpoint_resources(self.view.staking().as_ref())?;
        let mut fee_rates = Vec::new();
        let mut offered = 0u128;
        let mut input = Sha256::new();
        input.update(b"CEC-PREPARED-v0\0");
        input.update(height.to_le_bytes());
        input.update(base.state_hash);
        input.update(self.block_context.engine_hash.unwrap_or([0; 32]));
        if self.descriptor.swaps_enabled() || self.descriptor.dpos_enabled() {
            input.update(
                self.block_context
                    .time
                    .ok_or(cec_core::Error::InvalidState)?
                    .encode()?,
            );
        }
        if let Some(native) = &self.native {
            input.update(native.identity()?);
        }
        input.update((entries.len() as u32).to_le_bytes());
        for (i, entry) in entries.iter().enumerate() {
            input.update((entry.len() as u32).to_le_bytes());
            input.update(entry);
            let checked = check(self, i, entry)?;
            // Immutable checked evidence never substitutes for mutable eligibility.
            for (component_index, p) in checked.payments().iter().enumerate() {
                let candidate = p.nam_candidate().ok_or(LedgerError::UnsupportedKind)?;
                let control = !candidate.body.needs_proof();
                let claim = p.nam().and_then(|p| p.dpos_claim());
                if (!control && claim.is_none() && !self.view.accepted_root(p.anchor())?)
                    || !self.unspent(p)?
                {
                    return Err(LedgerError::Spent);
                }
                if effects.registry.is_none() {
                    effects.registry = Some(self.view.registry()?);
                }
                let registry = effects
                    .registry
                    .as_mut()
                    .ok_or(LedgerError::PublicStateCorrupt)?;
                registry
                    .apply(candidate, p.nam())
                    .map_err(LedgerError::Nam)?;
                if let Some(claim) = claim {
                    let staking = effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?;
                    if claim.statement().action == cec_nam::dpos::Action::AdoptCommission {
                        if !native_authenticated {
                            return Err(LedgerError::UnsupportedKind);
                        }
                        deferred_commission.push(claim.clone());
                    } else {
                        if !native_authenticated
                            && (claim.statement().commission_selection.is_some()
                                || claim.statement().reserve_selection.is_some()
                                || claim.statement().action
                                    == cec_nam::dpos::Action::RealizeReserve
                                || matches!(
                                    claim.statement().action,
                                    cec_nam::dpos::Action::RequestTarget
                                        | cec_nam::dpos::Action::RequestMove
                                        | cec_nam::dpos::Action::RealizeMove
                                        | cec_nam::dpos::Action::RealizeTarget
                                )
                                || (!self.descriptor.network_admission_allowed()
                                    && self.descriptor.staking_config().is_some_and(|c| {
                                        c.local_profile == crate::staking::reserve_core_profile()
                                    })
                                    && matches!(
                                        claim.statement().action,
                                        cec_nam::dpos::Action::Adopt
                                            | cec_nam::dpos::Action::RequestExit
                                            | cec_nam::dpos::Action::RequestReserve
                                            | cec_nam::dpos::Action::RealizeExit
                                            | cec_nam::dpos::Action::Settle
                                            | cec_nam::dpos::Action::Redeem
                                            | cec_nam::dpos::Action::Merge
                                    )))
                        {
                            // Descriptor admission and the staking profile both
                            // retain their class gates. This ordered proposal
                            // fold cannot create durable/native financial state.
                            staking
                                .begin_commission_proposal(height)
                                .map_err(LedgerError::Staking)?;
                        }
                        staking
                            .apply_checked_at_operation(
                                claim,
                                effects
                                    .payments
                                    .len()
                                    .checked_add(component_index)
                                    .ok_or(LedgerError::Arithmetic)?
                                    .try_into()
                                    .map_err(|_| LedgerError::Arithmetic)?,
                            )
                            .map_err(LedgerError::Staking)?;
                    }
                }

                for nf in p.nullifiers() {
                    if self.view.sealed_by(nf)?.is_some() || effects.sealed.contains_key(nf) {
                        return Err(LedgerError::Spent);
                    }
                }
                for cm in p.commitments() {
                    if !cms.insert(*cm) || self.view.commitment_exists(cm)? {
                        return Err(LedgerError::Spent);
                    }
                }
                offered = offered
                    .checked_add(p.fee() as u128)
                    .ok_or(LedgerError::Arithmetic)?;
            }
            let entry_usage = self.entry_resources(entry, &checked)?;
            if !checked.payments().is_empty() {
                fee_rates.push([
                    checked.offered_fee()?,
                    self.descriptor
                        .resource_policy()
                        .work(entry_usage)
                        .map_err(LedgerError::Nam)?,
                ]);
            }
            resources = resources
                .checked_add(entry_usage)
                .map_err(LedgerError::Nam)?;
            self.descriptor
                .resource_policy()
                .check_capacity(resources)
                .map_err(LedgerError::Nam)?;
            let id = checked.entry_id();
            if previous.is_some_and(|p| p >= id) {
                return Err(LedgerError::Order);
            }
            previous = Some(id);
            ids.extend(id);
            if checked.seal_id().is_some_and(|id| !work.insert(id)) {
                return Err(LedgerError::Spent);
            }
            self.fold(&mut effects, &checked, height, i as u32)?;
            if let Some(cec_core::swap::Control::Fund { resolution }) = &checked.swap_control {
                if resolution.disposition == Disposition::RecoverySelected {
                    let record = effects
                        .swaps
                        .get(&resolution.seal_id)
                        .ok_or(cec_core::Error::InvalidState)?;
                    for nf in record.scope {
                        if !nfs.insert(nf) {
                            return Err(LedgerError::Spent);
                        }
                    }
                }
            }
            if effects
                .payments
                .len()
                .checked_add(checked.payments().len())
                .is_none_or(|n| n > self.descriptor.limits().max_checkpoint_transactions)
            {
                return Err(LedgerError::Capacity);
            }
            for p in checked.payments() {
                if !monetary.insert(*p.tx_id()) {
                    return Err(LedgerError::Spent);
                }
                for nf in p.nullifiers() {
                    if !nfs.insert(*nf) {
                        return Err(LedgerError::Spent);
                    }
                }
                effects
                    .payment_positions
                    .push(base.tree_size + effects.commitments.len() as u64);
                effects.commitments.extend_from_slice(p.commitments());
                effects.payments.push(p.clone());
            }
        }
        for id in &monetary {
            if effects.controls.contains_key(id) || self.view.control_position(id)?.is_some() {
                return Err(LedgerError::Spent);
            }
        }
        let mut capacity_size = base
            .tree_size
            .checked_add(effects.commitments.len() as u64)
            .ok_or(LedgerError::Arithmetic)?;
        if self.descriptor.swaps_enabled() {
            let mut reserved = 0u64;
            self.view.visit_swaps(&mut |old| {
                if !effects.swaps.contains_key(&old.seal_id) {
                    reserved = reserved
                        .checked_add(old.reserved_leaves())
                        .ok_or(LedgerError::Arithmetic)?;
                }
                Ok(())
            })?;
            for record in effects.swaps.values() {
                reserved = reserved
                    .checked_add(record.reserved_leaves())
                    .ok_or(LedgerError::Arithmetic)?;
            }
            capacity_size = capacity_size
                .checked_add(reserved)
                .ok_or(LedgerError::Arithmetic)?;
            if capacity_size > cec_crypto::TREE_CAPACITY {
                return Err(LedgerError::Capacity);
            }
        } else {
            ensure_capacity(base.tree_size, effects.commitments.len())?;
        }
        for (i, p) in effects.payments.iter().enumerate() {
            if self.descriptor.recovery_v2_enabled() && p.kind() == PaymentKind::Ordinary {
                effects.ordinary_outcomes = effects
                    .ordinary_outcomes
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
            }
            for nf in p.nullifiers() {
                effects.spends.insert(*nf, *p.tx_id());
            }
            effects.applied.insert(*p.tx_id(), (height, i as u32));
        }
        if self.descriptor.recovery_v2_enabled() {
            let limit =
                crate::recovery_v2::ordinary_limit(base.genesis_leaves, self.descriptor.roster())?;
            if effects.ordinary_outcomes > limit {
                return Err(LedgerError::Arithmetic);
            }
            if self.descriptor.swap_capacity_protected()
                || effects
                    .payments
                    .iter()
                    .any(|p| p.kind() == PaymentKind::Recovery)
            {
                // The prospective tree includes terminal outputs and only the
                // reservations that survive this checkpoint. Ordinary outcomes
                // above reduce the remaining protected budget exactly once.
                crate::recovery_v2::ensure_headroom(
                    capacity_size,
                    effects.ordinary_outcomes,
                    limit,
                )?;
            }
        }
        self.descriptor
            .resource_policy()
            .check_capacity(resources)
            .map_err(LedgerError::Nam)?;
        self.check_fee_source(offered)?;
        let _checked_total = base
            .fees
            .checked_add(offered)
            .ok_or(LedgerError::Arithmetic)?;
        if let Some(block) = self.block_context.engine_hash {
            if block == [0; 32]
                || self.block_context.height != height
                || self.view.fee_holding(&block)?.is_some()
            {
                return Err(LedgerError::Height);
            }
            (effects.fees, effects.fee_digest) =
                crate::credit_fees(base.fees, base.fee_digest, height, block, offered)?;
            effects.fee_holding = Some(crate::FeeHolding {
                height,
                block,
                amount: offered,
            });
        }
        let mut validator_update = None;
        if native_authenticated {
            if base.fees != 0 {
                return Err(LedgerError::PublicStateCorrupt);
            }
            let staking = effects
                .staking
                .as_mut()
                .ok_or(LedgerError::UnsupportedKind)?;
            if effects.registry.is_none() {
                effects.registry = Some(self.view.registry()?);
            }
            let subsidy = effects
                .registry
                .as_mut()
                .ok_or(LedgerError::PublicStateCorrupt)?
                .finalize_native_subsidy()
                .map_err(LedgerError::Nam)?;
            let holding = effects.fee_holding.as_mut().ok_or(LedgerError::Height)?;
            let fee_atoms = u64::try_from(holding.amount).map_err(|_| LedgerError::Arithmetic)?;
            validator_update = staking
                .finish_finalized(subsidy, fee_atoms)
                .map_err(LedgerError::Staking)?
                .validator_update;
            let anchor = self
                .view
                .staking()
                .ok_or(LedgerError::UnsupportedKind)?
                .checkpoint();
            for claim in &deferred_commission {
                staking
                    .apply_commission_after_reward(claim, anchor)
                    .map_err(LedgerError::Staking)?;
            }
            // Debit THIS block's exact real holding in the same common prepared state.
            effects.fees = effects
                .fees
                .checked_sub(holding.amount)
                .ok_or(LedgerError::Arithmetic)?;
            effects.fee_digest = cec_nam::digest(
                b"NAM/fee-holding-consumed-by-staking/v1",
                &[
                    &effects.fee_digest,
                    &holding.height.to_le_bytes(),
                    &holding.block,
                    &holding.amount.to_le_bytes(),
                ],
            );
            holding.amount = 0;
        }
        // Proposal previews must preserve the same finite continuation suffix
        // as finalized execution, including empty and ordinary-only proposals.
        // This read-only resource check creates no timestamp or exit result.
        if !native_authenticated {
            let inherited = if effects.staking.is_none() {
                self.view.staking()
            } else {
                None
            };
            if let Some(staking) = effects.staking.as_ref().or(inherited.as_ref()) {
                if let Some(time) = self.block_context.time {
                    let seconds =
                        u64::try_from(time.seconds).map_err(|_| LedgerError::Arithmetic)?;
                    staking
                        .check_completion_horizon_at_time(height, seconds, time.nanos, 0)
                        .map_err(LedgerError::Staking)?;
                } else {
                    staking
                        .check_completion_horizon_at(height, 0)
                        .map_err(LedgerError::Staking)?;
                }
            }
        }
        if let Some(staking) = &effects.staking {
            crate::ensure_capacity_with_reserve(
                capacity_size,
                0,
                staking.native_completion_reserve(),
            )?;
        }
        let history = hash("HISTORY", &[&base.history, &height.to_le_bytes(), &ids])?;
        Ok(Evaluation {
            resource_usage: resources,
            fee_rates,
            block_context: if self.descriptor.swaps_enabled() || self.block_context.height == height
            {
                self.block_context
            } else {
                crate::BlockContext::legacy(height)
            },
            height,
            input_hash: input.finalize().into(),
            history,
            effects,
            native_authenticated,
            native_context: self
                .native
                .as_ref()
                .map(crate::NativeBlockInput::identity)
                .transpose()?,
            validator_update,
        })
    }
    pub fn validate_report(
        &mut self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        report: &cec_core::recovery_v2::Report,
        candidates: &[Candidate],
    ) -> Result<()> {
        if !self.descriptor.recovery_v2_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        let seal = self
            .view
            .seal(seal_id)?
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
        self.verified_seal(crypto, &seal)?;
        for (id, candidate) in report.candidates.iter().zip(candidates) {
            if *id != candidate.id {
                return Err(cec_core::Error::InvalidCertificate.into());
            }
            self.verify_candidate(crypto, &seal, candidate)?;
        }
        Ok(())
    }
    pub fn recovery_candidate_live(&mut self, crypto: &NativeCrypto, seal_id: &Id) -> Result<bool> {
        let seal = self
            .view
            .seal(seal_id)?
            .ok_or(cec_core::Error::InvalidState)?;
        let p = self.verified_seal(crypto, &seal)?;
        self.unspent(&p)
    }
    pub fn build_resolve(
        &mut self,
        crypto: &NativeCrypto,
        seal_id: &Id,
        reports: Vec<cec_core::recovery_v2::Report>,
        candidates: Vec<Candidate>,
    ) -> Result<Resolve> {
        if !self.descriptor.recovery_v2_enabled() {
            return Err(cec_core::Error::InvalidState.into());
        }
        let seal = self
            .view
            .seal(seal_id)?
            .ok_or(cec_core::Error::InvalidState)?;
        let (disposition, payments) = self.select_recovery(crypto, &seal, &candidates)?;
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
}

fn digest_seal(out: &mut Sha256, seal: &SealData, bytes: &mut u64) -> Result<()> {
    *bytes = bytes
        .checked_add(142)
        .and_then(|n| n.checked_add(32 * seal.selected.len() as u64))
        .ok_or(LedgerError::Arithmetic)?;
    out.update(seal.seal_id);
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
    Ok(())
}
/// Exact original global recovery digest, streamed in sorted key order through
/// bounded page visitors. Its historical hashing cost remains explicit.
pub(crate) fn recovery_digest<V: StateView>(view: &mut V, effects: &Overlay) -> Result<Id> {
    let base = view.summary();
    let mut out = Sha256::new();
    let mut bytes = (b"CEC-RCV2-STATE-v1\0".len() as u64)
        .checked_add(32)
        .and_then(|n| {
            base.sealed_count
                .checked_add(effects.sealed.len() as u64)
                .and_then(|count| count.checked_mul(64))
                .and_then(|count| n.checked_add(count))
        })
        .and_then(|n| {
            base.control_count
                .checked_add(effects.controls.len() as u64)
                .and_then(|count| count.checked_mul(44))
                .and_then(|count| n.checked_add(count))
        })
        .ok_or(LedgerError::Arithmetic)?;
    out.update(b"CEC-RCV2-STATE-v1\0");
    out.update(effects.ordinary_outcomes.to_le_bytes());
    out.update(
        base.sealed_count
            .checked_add(effects.sealed.len() as u64)
            .ok_or(LedgerError::Arithmetic)?
            .to_le_bytes(),
    );
    let mut pending = effects.sealed.iter().peekable();
    view.visit_sealed(&mut |nf, id| {
        while pending.peek().is_some_and(|(key, _)| **key < nf) {
            let (key, value) = pending.next().ok_or(LedgerError::Arithmetic)?;
            out.update(key);
            out.update(value);
        }
        if pending.peek().is_some_and(|(key, _)| **key == nf) {
            return Err(cec_core::Error::InvalidState.into());
        }
        out.update(nf);
        out.update(id);
        Ok(())
    })?;
    for (key, value) in pending {
        out.update(key);
        out.update(value);
    }
    out.update(
        base.seal_count
            .checked_add(effects.new_seals)
            .ok_or(LedgerError::Arithmetic)?
            .to_le_bytes(),
    );
    let mut pending = effects.seals.iter().peekable();
    view.visit_seals(&mut |old| {
        while pending.peek().is_some_and(|(key, _)| **key < old.seal_id) {
            let (_, seal) = pending.next().ok_or(LedgerError::Arithmetic)?;
            digest_seal(&mut out, seal, &mut bytes)?;
        }
        if pending.peek().is_some_and(|(key, _)| **key == old.seal_id) {
            let (_, seal) = pending.next().ok_or(LedgerError::Arithmetic)?;
            digest_seal(&mut out, seal, &mut bytes)?;
        } else {
            digest_seal(&mut out, &old, &mut bytes)?;
        }
        Ok(())
    })?;
    for (_, seal) in pending {
        digest_seal(&mut out, seal, &mut bytes)?;
    }
    out.update(
        base.control_count
            .checked_add(effects.controls.len() as u64)
            .ok_or(LedgerError::Arithmetic)?
            .to_le_bytes(),
    );
    let mut pending = effects.controls.iter().peekable();
    view.visit_controls(&mut |id, (height, index)| {
        while pending.peek().is_some_and(|(key, _)| **key < id) {
            let (key, (h, i)) = pending.next().ok_or(LedgerError::Arithmetic)?;
            out.update(key);
            out.update(h.to_le_bytes());
            out.update(i.to_le_bytes());
        }
        if pending.peek().is_some_and(|(key, _)| **key == id) {
            return Err(cec_core::Error::InvalidState.into());
        }
        out.update(id);
        out.update(height.to_le_bytes());
        out.update(index.to_le_bytes());
        Ok(())
    })?;
    for (key, (height, index)) in pending {
        out.update(key);
        out.update(height.to_le_bytes());
        out.update(index.to_le_bytes());
    }
    view.record_recovery_digest_bytes(bytes)?;
    Ok(out.finalize().into())
}
pub(crate) fn canonical_state_hash(
    context: Context,
    base: StateSummary,
    height: u64,
    root: Id,
    tree_size: u64,
    spent_count: u64,
    history: Id,
    recovery_v2: bool,
    recovery: Id,
    fees: u128,
    fee_digest: Id,
) -> Result<Id> {
    let height = height.to_le_bytes();
    let tree_size = tree_size.to_le_bytes();
    let spent_count = spent_count.to_le_bytes();
    let issued = base.issued.to_string();
    let fees = fees.to_le_bytes();
    let mut fields: Vec<&[u8]> = vec![
        &context.config,
        &context.network,
        &context.profile,
        &fees,
        &fee_digest,
        &height,
        &root,
        &tree_size,
        &spent_count,
        issued.as_bytes(),
        &base.genesis_rights_digest,
        &base.registry_digest,
        &history,
    ];
    if recovery_v2 {
        fields.push(&recovery);
    }
    Ok(hash("NAM-STATE-v1", &fields)?)
}
