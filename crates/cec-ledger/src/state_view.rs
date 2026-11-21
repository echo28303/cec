//! One monetary/control evaluator over fallible committed-state views. Storage
//! metadata and decoded rows are DATA; only genuine native/certificate checks
//! produce monetary effects. Every lookup is against the same prior snapshot.
use crate::{
    Context, Id, Ledger, LedgerError, NativeCrypto, NetworkDescriptor, Reader, Receipt, Result,
    VerifiedPayment, ensure_capacity, hash,
};
use cec_core::certificate::Certificate;
use cec_crypto::RootMembership;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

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
    pub genesis_leaves: u64,
}
/// Absence is authenticated by the selected complete index. Missing/corrupt
/// pages return errors; implementations must never turn them into absent rows.
pub trait StateView {
    /// Borrow the exact selected pre-state for read-only authorization and fee
    /// checks. Only the mutable evaluation overlay clones it, once; a query
    /// must not duplicate the retained history.
    fn staking(&self) -> Option<&crate::staking::State> {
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
    fn native_context_identity(&self) -> Option<Id> {
        None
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
    fn accepted_root(&mut self, root: &Id) -> Result<bool>;
}
/// Mutable native swap eligibility. Provenance comes from production native
/// finalization/signed replay and guarded activation, retained in this pre-state;
/// a proposal time or raw BlockContext alone cannot establish maturity.
pub fn check_swap_eligibility<V: StateView>(
    view: &V,
    descriptor: &NetworkDescriptor,
    payment: &VerifiedPayment,
) -> Result<()> {
    let Some(candidate) = payment.nam_candidate() else {
        return Err(LedgerError::UnsupportedKind);
    };
    let cec_nam::operation::Kind::Swap { statement } = &candidate.body.kind else {
        return Ok(());
    };
    descriptor.check_payment_kind(candidate)?;
    let s = cec_nam::swap::Statement::decode(statement).map_err(LedgerError::Nam)?;
    if s.branch != cec_nam::swap::Branch::Refund {
        return Ok(());
    }
    let height = view.summary().height;
    let prior = view.block_context();
    let staking = view.staking().ok_or(LedgerError::Height)?;
    let time = prior.time.ok_or(LedgerError::Height)?.validate()?;
    if height == 0
        || prior.height != height
        || staking.height() != height
        || prior.engine_hash.is_none_or(|b| b == [0; 32])
        || prior
            != staking
                .committed_native_context(height)
                .map_err(LedgerError::Staking)?
        || view.native_context_identity()
            != Some(
                staking
                    .finalized_native_input(height)
                    .map_err(LedgerError::Staking)?
                    .identity()?,
            )
    {
        return Err(LedgerError::Height);
    }
    if (time.seconds as u64, time.nanos) < (s.refund_after, 0) {
        return Err(LedgerError::Core(cec_core::Error::InvalidState));
    }
    Ok(())
}
pub(crate) struct MemoryView<'a> {
    pub ledger: &'a Ledger,
}
impl StateView for MemoryView<'_> {
    fn staking(&self) -> Option<&crate::staking::State> {
        self.ledger.staking()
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
    fn native_context_identity(&self) -> Option<Id> {
        self.ledger.state.native_context
    }
    fn summary(&self) -> StateSummary {
        let l = self.ledger;
        if let Some(summary) = l.native_summary() {
            return summary;
        }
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
            genesis_leaves: l.descriptor().nam_genesis().commitments().len() as u64,
        }
    }
    fn fee_holding(&mut self, block: &Id) -> Result<Option<crate::FeeHolding>> {
        self.ledger.fee_holding_checked(block)
    }
    fn commitment_exists(&mut self, cm: &Id) -> Result<bool> {
        self.ledger.commitment_exists_checked(cm)
    }
    fn spend(&mut self, nf: &Id) -> Result<Option<Id>> {
        self.ledger.spend_checked(nf)
    }
    fn applied(&mut self, id: &Id) -> Result<Option<(u64, u32)>> {
        self.ledger.applied_checked(id)
    }
    fn accepted_root(&mut self, root: &Id) -> Result<bool> {
        self.ledger.accepted_root_checked(root)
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
pub(crate) enum CheckedAdmin {
    EmergencyRemove(cec_nam::dpos::admin::CheckedEmergencyRemove),
    RemoveAfterRotation(cec_nam::dpos::admin::CheckedRemoveAfterRotation),
    Retire(cec_nam::dpos::admin::CheckedRetire),
    Rotate(cec_nam::dpos::admin::CheckedRotate),
}
#[derive(Clone)]
pub struct CheckedEntry {
    pub(crate) id: Id,
    pub(crate) lifetime: Option<crate::lifetime::Transition>,
    pub(crate) retained: Option<crate::retained_lifetime::Transition>,
    pub(crate) fee_group: Option<cec_core::conditional::FeeGroup>,
    pub(crate) admin: Option<CheckedAdmin>,
    pub(crate) payments: Vec<VerifiedPayment>,
    pub(crate) admission: Option<VerifiedPayment>,
    pub(crate) admission_target:
        Option<(VerifiedPayment, cec_core::certificate::VerifiedCertificate)>,
}
impl CheckedEntry {
    pub fn entry_id(&self) -> Id {
        self.id
    }
    pub fn payments(&self) -> &[VerifiedPayment] {
        &self.payments
    }
}
#[derive(Default)]
pub struct Overlay {
    pub(crate) registry: Option<cec_nam::registry::Registry>,
    pub(crate) staking: Option<crate::staking::State>,
    pub(crate) commitments: Vec<Id>,
    pub(crate) payments: Vec<VerifiedPayment>,
    pub(crate) payment_positions: Vec<u64>,
    pub(crate) spends: BTreeMap<Id, Id>,
    pub(crate) applied: BTreeMap<Id, (u64, u32)>,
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
    checked_evidence: Option<crate::evidence_verifier::CheckedEvidenceBatch>,
    // Set only inside the non-returning B03 advisory evaluator below.
    continuity_proposal: bool,
    history_scheduler: Box<
        dyn for<'s> FnMut(
                crate::staking::HistoricalPreparation<'s>,
            ) -> Result<crate::staking::CheckedHistoricalRead>
            + 'a,
    >,
}
impl<'a, V: StateView> Evaluator<'a, V> {
    pub fn new(view: &'a mut V, descriptor: &'a NetworkDescriptor, context: Context) -> Self {
        Self {
            view,
            descriptor,
            context,
            block_context: crate::BlockContext::legacy(0),
            native: None,
            checked_evidence: None,
            continuity_proposal: false,
            history_scheduler: Box::new(|mut preparation| {
                while !preparation
                    .step(crate::staking::HISTORY_WORK_ROWS)
                    .map_err(LedgerError::Staking)?
                {
                    std::thread::yield_now();
                }
                preparation.finish().map_err(LedgerError::Staking)
            }),
        }
    }
    /// Schedule exact historical reads before the ordered financial predicate.
    /// A worker may execute bounded steps under its own watchdog. The default
    /// synchronous driver yields between steps; total historical work is still
    /// linear and this API does not assert a constant total block-time bound.
    pub fn with_history_scheduler<F>(mut self, scheduler: F) -> Self
    where
        F: for<'s> FnMut(
                crate::staking::HistoricalPreparation<'s>,
            ) -> Result<crate::staking::CheckedHistoricalRead>
            + 'a,
    {
        self.history_scheduler = Box::new(scheduler);
        self
    }
    fn prepare_claim_history(
        &mut self,
        staking: &mut crate::staking::State,
        statement: &cec_nam::dpos::Statement,
    ) -> Result<()> {
        let receipt = match staking
            .prepare_statement_history(statement)
            .map_err(LedgerError::Staking)?
        {
            Some(preparation) => Some((self.history_scheduler)(preparation)?),
            None => None,
        };
        if let Some(receipt) = receipt {
            staking
                .accept_history_receipt(receipt)
                .map_err(LedgerError::Staking)?;
        }
        Ok(())
    }
    /// Run the common complete ordered fold, discarding all hypothetical
    /// effects. Neither a checkpoint nor an evaluation token can escape.
    pub(crate) fn validate_continuity_proposal(
        &mut self,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<()> {
        if !self.descriptor.dpos_authority_continuity() || self.native.is_some() {
            return Err(LedgerError::UnsupportedKind);
        }
        self.continuity_proposal = true;
        let result = self.evaluate(crypto, height, entries).map(|_| ());
        self.continuity_proposal = false;
        result
    }
    /// The same advisory fold with this snapshot's already checked entries.
    /// Discard hypothetical effects; no checkpoint or native token escapes.
    pub(crate) fn validate_checked_continuity_proposal(
        &mut self,
        height: u64,
        entries: &[Vec<u8>],
        checked: Vec<Result<CheckedEntry>>,
    ) -> Result<()> {
        if !self.descriptor.dpos_authority_continuity() || self.native.is_some() {
            return Err(LedgerError::UnsupportedKind);
        }
        self.continuity_proposal = true;
        let result = self.evaluate_checked(height, entries, checked).map(|_| ());
        self.continuity_proposal = false;
        result
    }
    pub fn with_block_context(mut self, block: crate::BlockContext) -> Self {
        self.block_context = block;
        self
    }
    pub fn with_native_context(mut self, native: &crate::NativeBlockInput) -> Self {
        self.native = Some(native.clone());
        self
    }
    pub(crate) fn with_checked_evidence(
        mut self,
        checked: Option<crate::evidence_verifier::CheckedEvidenceBatch>,
    ) -> Self {
        self.checked_evidence = checked;
        self
    }
    pub(crate) fn context_for_fees(&self) -> Context {
        self.context
    }
    pub(crate) fn decode_receipt<'b>(&self, framed: &'b [u8]) -> Result<Receipt<'b>> {
        let state = self.view.staking();
        let height = self
            .view
            .summary()
            .height
            .checked_add(1)
            .ok_or(LedgerError::Arithmetic)?;
        let resolve = |tag: cec_core::certificate::AuthorityTag| {
            if !self.descriptor.dpos_enabled() || tag.effective_height > height {
                return Err(cec_core::Error::InvalidCertificate);
            }
            let state = state.ok_or(cec_core::Error::InvalidCertificate)?;
            let roster = crate::cec_roster(self.descriptor, Some(state), tag.effective_height)
                .map_err(|_| cec_core::Error::InvalidCertificate)?;
            if roster.authority_tag() != Some(tag) {
                return Err(cec_core::Error::InvalidCertificate);
            }
            Ok(roster)
        };
        let baseline = match crate::cec_roster(self.descriptor, state, height) {
            Ok(roster) => roster,
            Err(LedgerError::FinancialAuthorityUnavailable)
                if self.descriptor.dpos_authority_continuity() =>
            {
                // Parsing uses the larger of the two actual historical rosters;
                // each certificate still authenticates under its own exact tag.
                let limits = self.descriptor.limits();
                let mut reader = Reader::new(framed, limits.max_frame_bytes)?;
                reader.bytes(limits.max_transaction_bytes)?;
                let reserve = resolve(
                    Certificate::authority_tag_from_bytes(reader.bytes(limits.max_frame_bytes)?)?
                        .ok_or(cec_core::Error::InvalidCertificate)?,
                )?;
                let publish = resolve(
                    Certificate::authority_tag_from_bytes(reader.bytes(limits.max_frame_bytes)?)?
                        .ok_or(cec_core::Error::InvalidCertificate)?,
                )?;
                reader.finish()?;
                if Certificate::max_size(&reserve)? >= Certificate::max_size(&publish)? {
                    reserve
                } else {
                    publish
                }
            }
            Err(error) => return Err(error),
        };
        let receipt = Receipt::decode_selected_resolved(
            framed,
            &self.context,
            &baseline,
            self.descriptor.limits().max_transaction_bytes,
            self.descriptor.receipt_profile(),
            resolve,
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
        Ok(self.decode_receipt(framed)?.payment)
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
                | cec_nam::operation::Kind::DposAdmin { .. }
                | cec_nam::operation::Kind::Vesting { .. }
                | cec_nam::operation::Kind::Swap { .. }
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
        if matches!(candidate.body.kind, cec_nam::operation::Kind::Swap { .. }) {
            return Ok(crypto.verify_nam_swap_operation(
                raw,
                self.descriptor.nam_context(),
                self.descriptor.nam_artifacts(),
                &PreloadedRoot { root, present },
                &registry,
                self.descriptor.swap_native_bindings()?,
                false,
            )?);
        }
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
        if self.descriptor.dpos_reward_only() {
            return Err(LedgerError::UnsupportedKind);
        }
        let candidate = cec_nam::operation::Candidate::decode(bytes).map_err(LedgerError::Nam)?;
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::FeeContribution { .. }
        ) {
            return Err(LedgerError::UnsupportedKind);
        }
        let payment = self.verify(crypto, bytes)?;
        if let cec_nam::operation::Kind::Vesting { statement } = &candidate.body.kind {
            let statement =
                cec_nam::vesting::Statement::decode(statement).map_err(LedgerError::Nam)?;
            // Ordinary admission uses only the committed native head. The
            // authentic finalization fold rechecks its own exact current h.
            if self.native.is_none() && !self.continuity_proposal {
                let staking = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
                staking
                    .check_vesting(&statement, self.view.summary().height)
                    .map_err(LedgerError::Staking)?;
            }
        }
        if matches!(
            candidate.body.kind,
            cec_nam::operation::Kind::DposAdmin { .. }
        ) {
            let staking = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            staking
                .check_live_control(&candidate, self.descriptor.retirement_context(staking))
                .map_err(LedgerError::Staking)?;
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
        check_swap_eligibility(self.view, self.descriptor, &payment)?;
        if !self.unspent(&payment)? {
            return Err(LedgerError::Spent);
        }
        Ok(payment)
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
        if body.starts_with(crate::retained_lifetime::TAG) {
            if !self.descriptor.dpos_b10_retained_local() {
                return Err(LedgerError::UnsupportedKind);
            }
            let transition = crate::retained_lifetime::Transition::decode_body(body)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            transition.check(
                self.context,
                self.view.genesis_hash(),
                self.descriptor.native_genesis_sha(),
                self.view.summary().state_hash,
                state,
            )?;
            return Ok(CheckedEntry {
                id: transition.identity()?,
                retained: Some(transition),
                lifetime: None,
                fee_group: None,
                admin: None,
                payments: vec![],
                admission: None,
                admission_target: None,
            });
        }
        if body.starts_with(crate::lifetime::TAG) {
            if !self.descriptor.dpos_b10_lifetime_local() {
                return Err(LedgerError::UnsupportedKind);
            }
            let transition = crate::lifetime::Transition::decode_body(body)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            transition.check(
                self.context,
                self.view.genesis_hash(),
                self.descriptor.native_genesis_sha(),
                self.view.summary().state_hash,
                &state,
            )?;
            return Ok(CheckedEntry {
                id: transition.identity()?,
                lifetime: Some(transition),
                retained: None,
                fee_group: None,
                admin: None,
                payments: vec![],
                admission: None,
                admission_target: None,
            });
        }
        if crate::admission::is_body(body) {
            if !self.descriptor.admission_deadlines_enabled() {
                return Err(LedgerError::UnsupportedKind);
            }
            if self
                .view
                .staking()
                .is_some_and(|s| !s.lifetime_fresh_work_allowed())
            {
                return Err(LedgerError::Capacity);
            }
            let (raw, context) = crate::admission::decode_context(body)?;
            let candidate = cec_nam::operation::Candidate::decode(raw).map_err(LedgerError::Nam)?;
            let cec_nam::operation::AdmissionPolicy::ThroughHeight(deadline) =
                candidate.body.admission
            else {
                return Err(LedgerError::UnsupportedKind);
            };
            let height = self
                .view
                .summary()
                .height
                .checked_add(1)
                .ok_or(LedgerError::Arithmetic)?;
            // CheckTx can supply the committed head context, while proposal and
            // Finalize supply the next block. Neither creates permission here.
            if height > deadline {
                return Err(LedgerError::AdmissionExpired);
            }
            let id = crate::admission::identity(&candidate)?;
            if self
                .view
                .staking()
                .ok_or(LedgerError::UnsupportedKind)?
                .admission_permission(&candidate.identity().map_err(LedgerError::Nam)?)
                .map_err(LedgerError::Staking)?
                .is_some()
            {
                return Err(LedgerError::Spent);
            }
            let (payment, admission_target) = if let Some((target, reserve)) = context {
                let (target, payment, reserve) =
                    self.validate_conditional_admission(crypto, raw, target, reserve)?;
                (payment, Some((target, reserve)))
            } else {
                (self.validate_candidate_inner(crypto, raw)?, None)
            };
            if let cec_nam::operation::Kind::Vesting { statement } = &candidate.body.kind {
                // A marker never executes the financial fold. Validate the real
                // current locked right here, including native proposal/Finalize.
                // This read cannot consume the source or append the output.
                let statement =
                    cec_nam::vesting::Statement::decode(statement).map_err(LedgerError::Nam)?;
                self.view
                    .staking()
                    .ok_or(LedgerError::UnsupportedKind)?
                    .check_vesting(&statement, height)
                    .map_err(LedgerError::Staking)?;
            }
            if self.native.is_some()
                && let Some(claim) = payment.nam().and_then(|p| p.dpos_claim())
            {
                // A marker has no financial application below, so it must own
                // the same dry current-state eligibility check as CheckTx.
                // Discard the result: neither the marker nor this validation
                // captures economics, advances a clock or consumes a claim.
                self.view
                    .staking()
                    .ok_or(LedgerError::UnsupportedKind)?
                    .check(claim.statement())
                    .map_err(LedgerError::Staking)?;
            }
            return Ok(CheckedEntry {
                lifetime: None,
                retained: None,
                id,
                fee_group: None,
                admin: None,
                payments: vec![],
                admission: Some(payment),
                admission_target,
            });
        }
        if self.descriptor.dpos_operational_entry()
            && !cec_nam::dpos::admin::Rotate::is_request(body)
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if self.descriptor.dpos_native_lifecycle()
            && !(cec_nam::dpos::admin::Retire::is_request(body)
                || cec_nam::dpos::admin::EmergencyRemove::is_request(body)
                || cec_nam::dpos::admin::RemoveAfterRotation::is_request(body)
                || cec_nam::dpos::admin::Rotate::is_request(body))
        {
            return Err(LedgerError::UnsupportedKind);
        }
        if cec_nam::dpos::admin::Retire::is_request(body) {
            let request = cec_nam::dpos::admin::Retire::decode(body).map_err(LedgerError::Nam)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            let checked = state
                .check_retirement(&request, self.descriptor.retirement_context(&state))
                .map_err(LedgerError::Staking)?;
            return Ok(CheckedEntry {
                lifetime: None,
                retained: None,
                admission: None,
                admission_target: None,
                id: request.identity().map_err(LedgerError::Nam)?,
                fee_group: None,
                admin: Some(CheckedAdmin::Retire(checked)),
                payments: vec![],
            });
        }
        if cec_nam::dpos::admin::EmergencyRemove::is_request(body) {
            let request =
                cec_nam::dpos::admin::EmergencyRemove::decode(body).map_err(LedgerError::Nam)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            let checked = state
                .check_emergency_removal(
                    &request,
                    self.descriptor.emergency_removal_context(&state),
                )
                .map_err(LedgerError::Staking)?;
            return Ok(CheckedEntry {
                lifetime: None,
                retained: None,
                admission: None,
                admission_target: None,
                id: request.identity().map_err(LedgerError::Nam)?,
                fee_group: None,
                admin: Some(CheckedAdmin::EmergencyRemove(checked)),
                payments: vec![],
            });
        }
        if cec_nam::dpos::admin::RemoveAfterRotation::is_request(body) {
            let request = cec_nam::dpos::admin::RemoveAfterRotation::decode(body)
                .map_err(LedgerError::Nam)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            let checked = state
                .check_remove_after_rotation(
                    &request,
                    self.descriptor.rotation_removal_context(&state),
                )
                .map_err(LedgerError::Staking)?;
            return Ok(CheckedEntry {
                lifetime: None,
                retained: None,
                admission: None,
                admission_target: None,
                id: request.identity().map_err(LedgerError::Nam)?,
                fee_group: None,
                admin: Some(CheckedAdmin::RemoveAfterRotation(checked)),
                payments: vec![],
            });
        }
        if cec_nam::dpos::admin::Rotate::is_request(body) {
            let request = cec_nam::dpos::admin::Rotate::decode(body).map_err(LedgerError::Nam)?;
            let state = self.view.staking().ok_or(LedgerError::UnsupportedKind)?;
            let keys = self
                .descriptor
                .members()
                .iter()
                .map(|m| m.cec_public_key)
                .collect::<Vec<_>>();
            let checked = state
                .check_rotation(&request, self.descriptor.retirement_context(&state), &keys)
                .map_err(LedgerError::Staking)?;
            return Ok(CheckedEntry {
                lifetime: None,
                retained: None,
                admission: None,
                admission_target: None,
                id: request.identity().map_err(LedgerError::Nam)?,
                fee_group: None,
                admin: Some(CheckedAdmin::Rotate(checked)),
                payments: vec![],
            });
        }
        if cec_core::conditional::FeeGroup::is_group(body) {
            return self.validate_fee_group(crypto, body);
        }
        let p = self.validate_payment(crypto, raw)?;
        if let Some(candidate) = p.nam_candidate()
            && !crate::admission::admitted(self.view, self.descriptor, candidate)?
        {
            return Err(LedgerError::AdmissionRequired);
        }
        Ok(CheckedEntry {
            lifetime: None,
            retained: None,
            admission: None,
            admission_target: None,
            id: *p.tx_id(),
            fee_group: None,
            admin: None,
            payments: vec![p],
        })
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
        if self.descriptor.dpos_b10_retained_local() {
            let maximum = self
                .descriptor
                .retained_evaluation_height_limit()
                .ok_or(LedgerError::RetainedExecutionAuthorizationRequired)?;
            if height > maximum {
                return Err(LedgerError::Height);
            }
        }
        if (self.descriptor.dpos_reward_only() && !entries.is_empty())
            || (self.descriptor.dpos_operational_entry() && entries.len() > 1)
            || (self.descriptor.dpos_native_lifecycle() && entries.len() > 2)
        {
            return Err(LedgerError::UnsupportedKind);
        }
        let base = self.view.summary();
        if base.height.checked_add(1) != Some(height) {
            return Err(LedgerError::Height);
        }
        if self.descriptor.dpos_enabled() {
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
        let mut admission_count = self
            .view
            .staking()
            .map_or(0, |s| s.admission_permission_count());
        let mut effects = Overlay {
            fees: base.fees,
            fee_digest: base.fee_digest,
            ..Overlay::default()
        };
        effects.staking = self.view.staking().cloned();
        let native_authenticated = self.native.is_some();
        if self.continuity_proposal {
            effects
                .staking
                .as_mut()
                .ok_or(LedgerError::UnsupportedKind)?
                .begin_commission_proposal(height)
                .map_err(LedgerError::Staking)?;
        }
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
                .begin_finalized_checked(
                    height,
                    time.seconds as u64,
                    time.nanos,
                    self.block_context.engine_hash.ok_or(LedgerError::Height)?,
                    native.evidence_hash,
                    &native.evidence,
                    self.checked_evidence.as_ref(),
                )
                .map_err(LedgerError::Staking)?;
        }
        let mut ids = (entries.len() as u32).to_le_bytes().to_vec();
        let mut previous = None;
        let mut monetary = BTreeSet::new();
        let mut nfs = BTreeSet::new();
        let mut cms = BTreeSet::new();
        // One checkpoint framing item; fee holding lookup/write and current root
        // history/membership writes. These logical inputs are cache independent.
        let mut resources = crate::fee_market::checkpoint_resources(self.view.staking())?;
        let mut fee_rates = Vec::new();
        let mut offered = 0u128;
        let mut input = Sha256::new();
        input.update(b"CEC-PREPARED-v0\0");
        input.update(height.to_le_bytes());
        input.update(base.state_hash);
        input.update(self.block_context.engine_hash.unwrap_or([0; 32]));
        if self.descriptor.dpos_enabled() {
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
        let mut operation_position = 0u32;
        for (i, entry) in entries.iter().enumerate() {
            input.update((entry.len() as u32).to_le_bytes());
            input.update(entry);
            let checked = check(self, i, entry)?;
            if let Some(transition) = &checked.retained {
                if entries.len() != 1 {
                    return Err(LedgerError::Capacity);
                }
                if let Some(native) = &self.native {
                    if (!self.descriptor.dpos_synthetic_candidate() && !native.evidence.is_empty())
                        || transition.native_input
                            != crate::retained_lifetime::Transition::native_binding(
                                self.descriptor,
                                native,
                            )?
                    {
                        return Err(LedgerError::Height);
                    }
                    effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?
                        .select_retained_segment(crate::retained_lifetime::SelectedSegment {
                            transition: transition.clone(),
                            selecting_block: self
                                .block_context
                                .engine_hash
                                .ok_or(LedgerError::Height)?,
                        })
                        .map_err(LedgerError::Staking)?;
                }
            }
            if let Some(transition) = &checked.lifetime {
                if entries.len() != 1 {
                    return Err(LedgerError::Capacity);
                }
                if let Some(native) = &self.native {
                    if !native.evidence.is_empty() {
                        return Err(LedgerError::Height);
                    }
                    effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?
                        .select_lifetime_continuation(
                            transition,
                            native,
                            self.block_context.engine_hash.ok_or(LedgerError::Height)?,
                        )
                        .map_err(LedgerError::Staking)?;
                }
            }
            if let Some(payment) = &checked.admission {
                // Immutable proof evidence does not freeze economic authority.
                // Read the actual ordered state after earlier financial entries;
                // earlier markers have changed only the permission map. Never
                // apply a candidate to a hidden copy to test eligibility.
                if let Some((target, _)) = &checked.admission_target {
                    // Earlier actual effects can retire the target. The marker
                    // never simulates settlement or acquires a conditional slot.
                    if !self.unspent(target)?
                        || target.nullifiers().iter().any(|nf| nfs.contains(nf))
                        || monetary.contains(target.tx_id())
                    {
                        return Err(LedgerError::Spent);
                    }
                    for commitment in target.commitments() {
                        if cms.contains(commitment) || self.view.commitment_exists(commitment)? {
                            return Err(LedgerError::Spent);
                        }
                    }
                    let target_candidate =
                        target.nam_candidate().ok_or(LedgerError::UnsupportedKind)?;
                    if let Some(registry) = effects.registry.as_ref() {
                        registry.check(target_candidate).map_err(LedgerError::Nam)?;
                    }
                }
                let candidate = payment
                    .nam_candidate()
                    .ok_or(LedgerError::UnsupportedKind)?;
                if let Some(registry) = effects.registry.as_ref() {
                    registry.check(candidate).map_err(LedgerError::Nam)?;
                } else {
                    self.view
                        .registry()?
                        .check(candidate)
                        .map_err(LedgerError::Nam)?;
                }
                if !self.unspent(payment)? || payment.nullifiers().iter().any(|nf| nfs.contains(nf))
                {
                    return Err(LedgerError::Spent);
                }
                // Outputs in a marker remain unappended, but must still be
                // eligible against committed state and earlier real payments.
                for commitment in payment.commitments() {
                    if cms.contains(commitment) || self.view.commitment_exists(commitment)? {
                        return Err(LedgerError::Spent);
                    }
                }
                let staking = effects
                    .staking
                    .as_mut()
                    .ok_or(LedgerError::UnsupportedKind)?;
                if let cec_nam::operation::Kind::Vesting { statement } = &candidate.body.kind {
                    let statement =
                        cec_nam::vesting::Statement::decode(statement).map_err(LedgerError::Nam)?;
                    staking
                        .check_vesting(&statement, height)
                        .map_err(LedgerError::Staking)?;
                }
                if matches!(
                    candidate.body.kind,
                    cec_nam::operation::Kind::DposAdmin { .. }
                ) {
                    staking
                        .check_live_control(candidate, self.descriptor.retirement_context(staking))
                        .map_err(LedgerError::Staking)?;
                }
                // Cached proof evidence does not freeze refund maturity or the
                // authenticated prior native timestamp. A marker has no real
                // effect; earlier real consumption is rejected by nfs/unspent
                // above, and earlier marker rows cannot provide protected backing.
                check_swap_eligibility(self.view, self.descriptor, payment)?;
                if let Some(claim) = payment.nam().and_then(|p| p.dpos_claim()) {
                    self.prepare_claim_history(staking, claim.statement())?;
                    staking.require_history_receipts(true);
                    let result = staking.check(claim.statement());
                    staking.require_history_receipts(false);
                    result.map_err(LedgerError::Staking)?;
                }
                admission_count = admission_count
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
                if admission_count
                    > self
                        .descriptor
                        .staking_config()
                        .ok_or(LedgerError::UnsupportedKind)?
                        .admission_marker_limit()
                {
                    return Err(LedgerError::Capacity);
                }
                // Proposal checking never installs permission. A non-native
                // PreparedCheckpoint cannot activate a staking ledger. Native
                // Stage remains a private overlay until the existing Commit.
                if native_authenticated {
                    effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?
                        .record_admission_permission(*payment.tx_id(), height)
                        .map_err(LedgerError::Staking)?;
                }
            }
            if let Some(admin) = &checked.admin {
                if !native_authenticated {
                    return Err(LedgerError::UnsupportedKind);
                }
                let state = effects
                    .staking
                    .as_mut()
                    .ok_or(LedgerError::UnsupportedKind)?;
                match admin {
                    CheckedAdmin::Retire(r) => state.accept_retirement(r, operation_position),
                    CheckedAdmin::EmergencyRemove(r) => {
                        state.accept_emergency_removal(r, operation_position)
                    }
                    CheckedAdmin::RemoveAfterRotation(r) => {
                        state.accept_remove_after_rotation(r, operation_position)
                    }
                    CheckedAdmin::Rotate(r) => state.accept_rotation(r, operation_position),
                }
                .map_err(LedgerError::Staking)?;
                operation_position = operation_position
                    .checked_add(1)
                    .ok_or(LedgerError::Arithmetic)?;
            }
            // Immutable checked evidence never substitutes for mutable eligibility.
            for (component_index, p) in checked.payments().iter().enumerate() {
                check_swap_eligibility(self.view, self.descriptor, p)?;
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
                if let cec_nam::operation::Kind::Vesting { statement } = &candidate.body.kind {
                    if !native_authenticated && !self.continuity_proposal {
                        return Err(LedgerError::UnsupportedKind);
                    }
                    let statement =
                        cec_nam::vesting::Statement::decode(statement).map_err(LedgerError::Nam)?;
                    effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?
                        .apply_vesting(&statement)
                        .map_err(LedgerError::Staking)?;
                }
                if matches!(
                    candidate.body.kind,
                    cec_nam::operation::Kind::DposAdmin { .. }
                ) {
                    if !native_authenticated && !self.continuity_proposal {
                        return Err(LedgerError::UnsupportedKind);
                    }
                    let staking = effects
                        .staking
                        .as_mut()
                        .ok_or(LedgerError::UnsupportedKind)?;
                    let checked = staking
                        .check_live_control(candidate, self.descriptor.retirement_context(staking))
                        .map_err(LedgerError::Staking)?;
                    staking
                        .accept_live_control(candidate, &checked, operation_position)
                        .map_err(LedgerError::Staking)?;
                }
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
                                || (self.descriptor.dpos_s06_local()
                                    && matches!(
                                        claim.statement().action,
                                        cec_nam::dpos::Action::Deposit
                                            | cec_nam::dpos::Action::RealizeEntry
                                            | cec_nam::dpos::Action::RefundEntry
                                    ))
                                || (!self.descriptor.network_admission_allowed()
                                    && self.descriptor.staking_config().is_some_and(|c| {
                                        c.local_profile == crate::staking::reserve_core_profile()
                                            || c.local_profile
                                                == crate::staking::funded_entry_core_profile()
                                    })
                                    && matches!(
                                        claim.statement().action,
                                        cec_nam::dpos::Action::Adopt
                                            | cec_nam::dpos::Action::Deposit
                                            | cec_nam::dpos::Action::RealizeEntry
                                            | cec_nam::dpos::Action::RefundEntry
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
                        self.prepare_claim_history(staking, claim.statement())?;
                        staking.require_history_receipts(true);
                        let applied = staking.apply_checked_at_operation(
                            claim,
                            operation_position
                                .checked_add(
                                    u32::try_from(component_index)
                                        .map_err(|_| LedgerError::Arithmetic)?,
                                )
                                .ok_or(LedgerError::Arithmetic)?,
                        );
                        staking.require_history_receipts(false);
                        applied.map_err(LedgerError::Staking)?;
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
            operation_position = operation_position
                .checked_add(
                    u32::try_from(checked.payments().len()).map_err(|_| LedgerError::Arithmetic)?,
                )
                .ok_or(LedgerError::Arithmetic)?;
            let entry_usage = self.entry_resources(entry, &checked)?;
            if !checked.payments().is_empty() || checked.admin.is_some() {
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
        let capacity_size = base
            .tree_size
            .checked_add(effects.commitments.len() as u64)
            .ok_or(LedgerError::Arithmetic)?;
        ensure_capacity(base.tree_size, effects.commitments.len())?;
        for (i, p) in effects.payments.iter().enumerate() {
            for nf in p.nullifiers() {
                effects.spends.insert(*nf, *p.tx_id());
            }
            effects.applied.insert(*p.tx_id(), (height, i as u32));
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
            if !deferred_commission.is_empty() {
                let anchor = self
                    .view
                    .staking()
                    .ok_or(LedgerError::UnsupportedKind)?
                    .checkpoint();
                for claim in &deferred_commission {
                    self.prepare_claim_history(staking, claim.statement())?;
                    staking.require_history_receipts(true);
                    let applied = staking.apply_commission_after_reward(claim, anchor);
                    staking.require_history_receipts(false);
                    applied.map_err(LedgerError::Staking)?;
                }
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
            if let Some(staking) = effects.staking.as_ref().or(inherited) {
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
            block_context: if self.block_context.height == height {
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
}
pub(crate) fn canonical_state_hash(
    context: Context,
    base: StateSummary,
    height: u64,
    root: Id,
    tree_size: u64,
    spent_count: u64,
    history: Id,
    fees: u128,
    fee_digest: Id,
) -> Result<Id> {
    let height = height.to_le_bytes();
    let tree_size = tree_size.to_le_bytes();
    let spent_count = spent_count.to_le_bytes();
    let issued = base.issued.to_string();
    let fees = fees.to_le_bytes();
    let fields: Vec<&[u8]> = vec![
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
    Ok(hash("NAM-STATE-v1", &fields)?)
}
