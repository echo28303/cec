//! Pure fast-path transition model. It does not perform native verification,
//! disk I/O, or signing. The application must validate exact payment bytes with
//! the native adapter, plan on a clone, persist the plan, then expose its intent.
use crate::{
    Error, Id, Result,
    certificate::{AuthorityTag, Roster, VerifiedCertificate},
    wire::{Context, Phase},
};
use im::{OrdMap, OrdSet};
use std::collections::BTreeSet;
#[path = "protocol_handover.rs"]
mod handover_state;
use handover_state::SealedHandover;
#[path = "protocol_conditional.rs"]
mod conditional_state;

pub const NATIVE_TREE_CAPACITY: u64 = 1 << 32;
/// Current monetary proof shape, shared by exclusion and signing obligations.
pub const MAX_INPUT_NULLIFIERS: usize = cec_nam::operation::MAX_INPUTS;
pub const MAX_OUTPUT_LEAVES: u8 = cec_nam::operation::MAX_OUTPUTS as u8;

pub fn reserve_budget(genesis_leaves: u64, validators: usize) -> Result<u64> {
    if validators == 0 {
        return Err(Error::InvalidRoster);
    }
    let available = NATIVE_TREE_CAPACITY
        .checked_sub(genesis_leaves)
        .ok_or(Error::CapacityExhausted)?;
    Ok(available / u64::try_from(validators).map_err(|_| Error::InvalidRoster)?)
}

/// An authenticated operation's exclusion lane, separate from real spent notes.
/// The caller authenticates this claim from the exact candidate and live registry;
/// constructing a claim is never monetary or issuer authorization.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub enum AuthorityClaim {
    Admission { asset: Id },
    Issuer { asset: Id, nonce: u64 },
    Entitlement { identity: Id },
}
impl AuthorityClaim {
    fn asset(self) -> Id {
        match self {
            Self::Admission { asset } | Self::Issuer { asset, .. } => asset,
            Self::Entitlement { identity } => identity,
        }
    }
}

/// Public effects extracted from a payment whose native validity the caller
/// has already established. This type is not a cryptographic verification token.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PaymentFacts {
    pub tx: Id,
    pub nullifiers: Vec<Id>,
    pub authority: Option<AuthorityClaim>,
    /// Exact appended leaves, including any actual tree padding. Zero is only
    /// meaningful for authenticated controls, full burns, or input-only swap locks.
    pub output_count: u8,
}
impl PaymentFacts {
    pub(crate) fn check(&self) -> Result<()> {
        if (self.nullifiers.is_empty() && self.authority.is_none())
            || self.nullifiers.len() > MAX_INPUT_NULLIFIERS
            || self.output_count > MAX_OUTPUT_LEAVES
        {
            return Err(Error::LimitExceeded);
        }
        let mut seen = BTreeSet::new();
        if self.nullifiers.iter().any(|nf| !seen.insert(*nf)) {
            return Err(Error::DuplicateNullifier);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Outcome {
    NewIntent,
    ExistingIntent,
    AlreadyCheckpointed,
    /// Persist halt and contradiction evidence; emit no signature. This is an
    /// applied state transition, not an error that may be discarded on a clone.
    SafetyHalt,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CheckpointOutcome {
    Applied,
    /// Committed effects apply deterministically; only local signing halts.
    AppliedSigningHalted,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LocalState {
    context: Context,
    roster_keys: Vec<Id>,
    authority: Option<AuthorityTag>,
    authority_history: OrdSet<AuthorityTag>,
    authority_snapshots: OrdMap<AuthorityTag, crate::handover::Snapshot>,
    financial_authority: Option<AuthorityTag>,
    handover_enabled: bool,
    handover_originated: OrdSet<Id>,
    handover: Option<SealedHandover>,
    handover_count: u8,
    learned: crate::handover::SafetyProjection,
    continuations: OrdSet<(Phase, Id, AuthorityTag)>,
    signing_authorities: OrdMap<(Phase, Id), Option<AuthorityTag>>,
    budget: u64,
    reserve_count: u64,
    /// Lifetime leaf obligations; completed/uncertain signatures never refund it.
    obligated_leaves: u64,
    reserve_history: OrdMap<Id, Id>,
    // First-owner history is immutable. This separate index contains only
    // exclusions not invalidated by independently committed conflicting spends.
    active_reservations: OrdMap<Id, Id>,
    reserved: OrdSet<Id>,
    published: OrdSet<Id>,
    publication_owner: OrdMap<Id, Id>,
    finalized_owner: OrdMap<Id, Id>,
    certified_owner: OrdMap<Id, Id>,
    authority_reserve_history: OrdMap<AuthorityClaim, Id>,
    authority_active_reservations: OrdMap<AuthorityClaim, Id>,
    authority_publication_owner: OrdMap<AuthorityClaim, Id>,
    authority_finalized_owner: OrdMap<AuthorityClaim, Id>,
    authority_certified_owner: OrdMap<AuthorityClaim, Id>,
    authority_checkpoint_owner: OrdMap<AuthorityClaim, Id>,
    // One unresolved effective sequence per asset; terminal history stays above.
    authority_pending: OrdMap<Id, Id>,
    recovery_limit: Option<u64>,
    recovery_v2: bool,
    sealed: OrdSet<Id>,
    recovery_count: u64,
    recovering: OrdSet<Id>,
    // Local signing fences never change merely because another quorum's
    // candidate is learned. Only committed invalidation of the entire old
    // atomic payment permits reindexing; recovering/facts retain its history.
    local_recovery_owner: OrdMap<Id, Id>,
    recovery_owner: OrdMap<Id, Id>,
    certified_recovery_owner: OrdMap<Id, Id>,
    checkpoint_spends: OrdMap<Id, Id>,
    checkpoint_tx: OrdSet<Id>,
    facts: OrdMap<Id, PaymentFacts>,
    conditional: OrdMap<Id, crate::conditional::ConditionalBinding>,
    conditional_by_contribution: OrdMap<Id, Id>,
    conditional_slots: OrdMap<(Id, u8), Id>,
    halted: bool,
}

impl LocalState {
    pub fn new(context: Context, genesis_leaves: u64, roster: &Roster) -> Result<Self> {
        Ok(Self {
            context,
            roster_keys: roster.keys().collect(),
            authority: roster.authority_tag(),
            authority_history: roster.authority_tag().into_iter().collect(),
            authority_snapshots: if let Some(tag) = roster.authority_tag() {
                [(tag, crate::handover::Snapshot::new(roster)?)]
                    .into_iter()
                    .collect()
            } else {
                OrdMap::new()
            },
            financial_authority: roster.authority_tag(),
            handover_enabled: false,
            handover_originated: OrdSet::new(),
            handover: None,
            handover_count: 0,
            learned: crate::handover::SafetyProjection::default(),
            continuations: OrdSet::new(),
            signing_authorities: OrdMap::new(),
            budget: reserve_budget(genesis_leaves, roster.len())?,
            reserve_count: 0,
            obligated_leaves: 0,
            reserve_history: OrdMap::new(),
            active_reservations: OrdMap::new(),
            reserved: OrdSet::new(),
            published: OrdSet::new(),
            publication_owner: OrdMap::new(),
            finalized_owner: OrdMap::new(),
            certified_owner: OrdMap::new(),
            authority_reserve_history: OrdMap::new(),
            authority_active_reservations: OrdMap::new(),
            authority_publication_owner: OrdMap::new(),
            authority_finalized_owner: OrdMap::new(),
            authority_certified_owner: OrdMap::new(),
            authority_checkpoint_owner: OrdMap::new(),
            authority_pending: OrdMap::new(),
            recovery_limit: None,
            recovery_v2: false,
            sealed: OrdSet::new(),
            recovery_count: 0,
            recovering: OrdSet::new(),
            local_recovery_owner: OrdMap::new(),
            recovery_owner: OrdMap::new(),
            certified_recovery_owner: OrdMap::new(),
            checkpoint_spends: OrdMap::new(),
            checkpoint_tx: OrdSet::new(),
            facts: OrdMap::new(),
            conditional: OrdMap::new(),
            conditional_by_contribution: OrdMap::new(),
            conditional_slots: OrdMap::new(),
            halted: false,
        })
    }
    pub fn reserve_history(&self) -> &OrdMap<Id, Id> {
        &self.reserve_history
    }
    pub fn authority_tag(&self) -> Option<AuthorityTag> {
        self.authority
    }
    /// Apply inside the durable authenticated checkpoint activation. Retain all
    /// monetary, uncertainty, intent, capacity and halt history verbatim.
    pub fn transition_authority(&mut self, roster: &Roster) -> Result<()> {
        if roster.keys().collect::<Vec<_>>() != self.roster_keys {
            return Err(Error::InvalidRoster);
        }
        let next = roster.authority_tag();
        if next == self.authority {
            return Ok(());
        }
        let (Some(previous), Some(next)) = (self.authority, next) else {
            return Err(Error::InvalidRoster);
        };
        if next.effective_height <= previous.effective_height {
            return Err(Error::InvalidRoster);
        }
        self.authority_snapshots
            .insert(next, crate::handover::Snapshot::new(roster)?);
        self.authority_history.insert(next);
        self.authority = Some(next);
        Ok(())
    }
    /// Original signing authority never changes on retry or a power transition.
    pub fn signing_authority(&self, phase: Phase, tx: Id) -> Result<Option<AuthorityTag>> {
        self.signing_authorities
            .get(&(phase, tx))
            .copied()
            .ok_or(Error::InvalidState)
    }
    pub fn authority_reserve_history(&self) -> &OrdMap<AuthorityClaim, Id> {
        &self.authority_reserve_history
    }
    pub fn authority_checkpoint_owner(&self) -> &OrdMap<AuthorityClaim, Id> {
        &self.authority_checkpoint_owner
    }
    pub fn active_reservations(&self) -> &OrdMap<Id, Id> {
        &self.active_reservations
    }
    /// Opt-in must be descriptor-bound by the caller. Repeated enablement may
    /// confirm the same limit, never reset counters or change authority.
    pub fn enable_recovery(&mut self, max_lifetime: u64) -> Result<()> {
        if self.recovery_v2
            || max_lifetime == 0
            || self.recovery_limit.is_some_and(|old| old != max_lifetime)
        {
            return Err(Error::InvalidState);
        }
        if self.recovery_limit.is_none()
            && (!self.reserved.is_empty() || !self.published.is_empty())
        {
            return Err(Error::InvalidState);
        }
        self.recovery_limit = Some(max_lifetime);
        Ok(())
    }
    /// Descriptor-bound v2 authority is checkpoint-only; it never enables Recover votes.
    pub fn enable_recovery_v2(&mut self) -> Result<()> {
        if self.recovery_limit.is_some() || !self.reserved.is_empty() || !self.published.is_empty()
        {
            return Err(Error::InvalidState);
        }
        self.recovery_v2 = true;
        Ok(())
    }
    /// Apply only authenticated committed Seal scope; the fence is permanent.
    pub fn apply_committed_seal(&mut self, scope: impl AsRef<[Id]>) -> Result<()> {
        let scope = scope.as_ref();
        if !self.recovery_v2
            || scope.is_empty()
            || scope.len() > MAX_INPUT_NULLIFIERS
            || scope.windows(2).any(|pair| pair[0] >= pair[1])
        {
            return Err(Error::InvalidState);
        }
        self.sealed.extend(scope.iter().copied());
        Ok(())
    }
    /// Apply only a genuinely verified, authenticated committed swap funding
    /// effect. This records exclusions; it does not create a payment receipt or
    /// authorize deferred output release. Signing history is retained intact.
    pub fn apply_committed_swap_lock(
        &mut self,
        lock_id: Id,
        scope: impl AsRef<[Id]>,
    ) -> Result<CheckpointOutcome> {
        let scope = scope.as_ref();
        if !self.recovery_v2
            || scope.is_empty()
            || scope.len() > MAX_INPUT_NULLIFIERS
            || scope.windows(2).any(|pair| pair[0] >= pair[1])
            || scope.iter().any(|nf| !self.sealed.contains(nf))
        {
            return Err(Error::InvalidState);
        }
        self.checkpoint(&[PaymentFacts {
            tx: lock_id,
            nullifiers: scope.to_vec(),
            output_count: 0,
            authority: None,
        }])
    }
    fn recovery_enabled(&self) -> bool {
        self.recovery_limit.is_some() || self.recovery_v2
    }
    pub fn recovery_count(&self) -> u64 {
        self.recovery_count
    }
    pub fn recovery_owner(&self) -> &OrdMap<Id, Id> {
        &self.recovery_owner
    }
    pub fn certified_owner(&self) -> &OrdMap<Id, Id> {
        &self.certified_owner
    }
    pub fn checkpoint_spends(&self) -> &OrdMap<Id, Id> {
        &self.checkpoint_spends
    }
    /// Exact local Reserve intent; Publish/learned certificates do not create
    /// a local native-leaf signing obligation.
    pub fn has_reservation(&self, tx: &Id) -> bool {
        self.reserved.contains(tx)
    }
    pub fn reserve_count(&self) -> u64 {
        self.reserve_count
    }
    pub fn obligated_leaves(&self) -> u64 {
        self.obligated_leaves
    }
    /// Per-validator lifetime leaf allowance, not a transaction count.
    pub fn budget(&self) -> u64 {
        self.budget
    }
    pub fn halted(&self) -> bool {
        self.halted
    }
    fn common(&self, payment: &PaymentFacts) -> Result<()> {
        if self.halted {
            return Err(Error::SafetyHalt);
        }
        payment.check()?;
        if self
            .facts
            .get(&payment.tx)
            .is_some_and(|old| old != payment)
        {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
    fn invalidated(&self, payment: &PaymentFacts) -> bool {
        payment.authority.is_some_and(|claim| {
            self.authority_checkpoint_owner
                .get(&claim)
                .is_some_and(|owner| *owner != payment.tx)
        }) || payment.nullifiers.iter().any(|nf| {
            self.checkpoint_spends
                .get(nf)
                .is_some_and(|owner| *owner != payment.tx)
        })
    }
    /// Every effective index retains the owner transaction, so evaluating its
    /// complete bounded input scope is bounded. Missing facts remain an exclusion.
    /// Only recovery-enabled networks retire committed-invalidated owners.
    fn owner_active(&self, owner: Id) -> bool {
        !self.conditional_retired(&owner)
            && (!self.recovery_enabled()
                || self.facts.get(&owner).is_none_or(|p| !self.invalidated(p)))
    }
    fn active_owner(&self, owners: &OrdMap<Id, Id>, nf: &Id) -> bool {
        owners
            .get(nf)
            .is_some_and(|owner| self.owner_active(*owner))
    }
    fn active_conflict(&self, owners: &OrdMap<Id, Id>, nf: &Id, tx: Id) -> bool {
        owners
            .get(nf)
            .is_some_and(|owner| *owner != tx && self.owner_active(*owner))
    }
    fn authority_conflict(
        &self,
        owners: &OrdMap<AuthorityClaim, Id>,
        claim: AuthorityClaim,
        tx: Id,
    ) -> bool {
        owners
            .get(&claim)
            .is_some_and(|owner| *owner != tx && self.owner_active(*owner))
    }
    fn authority_sequence_pending(&self, payment: &PaymentFacts) -> bool {
        payment.authority.is_some_and(|claim| {
            self.authority_pending
                .get(&claim.asset())
                .is_some_and(|owner| {
                    *owner != payment.tx
                        && self.owner_active(*owner)
                        && self.facts.get(owner).is_none_or(|old| {
                            old.authority != Some(claim)
                                && !self.checkpoint_tx.contains(owner)
                                && old.authority.is_none_or(|old_claim| {
                                    self.authority_finalized_owner.get(&old_claim) != Some(owner)
                                })
                        })
                })
        })
    }
    fn authority_certified_conflict(&self, payment: &PaymentFacts) -> bool {
        payment.authority.is_some_and(|claim| {
            self.authority_conflict(&self.authority_certified_owner, claim, payment.tx)
                || self
                    .authority_checkpoint_owner
                    .get(&claim)
                    .is_some_and(|owner| *owner != payment.tx)
        })
    }
    fn certificate_matches(
        &self,
        p: &PaymentFacts,
        cert: &VerifiedCertificate,
        phase: Phase,
    ) -> bool {
        cert.context() == self.context
            && cert.phase() == phase
            && cert.tx_id() == p.tx
            && cert.roster_keys() == self.roster_keys
            && match cert.authority_tag() {
                Some(tag) => self.authority.is_some() && self.authority_history.contains(&tag),
                None => self.authority.is_none(),
            }
    }
    /// Historical signatures remain evidence. Settled authority intents and
    /// fenced or terminal recovery-network intents cannot be signed or delivered again.
    pub fn signing_permitted(&self, phase: Phase, tx: Id) -> bool {
        if !self.financial_ready()
            || (self.handover_enabled
                && self
                    .signing_authorities
                    .get(&(phase, tx))
                    .copied()
                    .flatten()
                    != self.authority)
        {
            return false;
        }
        self.phase_signing_safe(phase, tx)
    }
    fn phase_signing_safe(&self, phase: Phase, tx: Id) -> bool {
        if self.halted {
            return false;
        }
        if phase == Phase::ConditionalPublish {
            return self.conditional_signing_safe(tx);
        }
        let known = match phase {
            Phase::Reserve => self.reserved.contains(&tx),
            Phase::Publish => self.published.contains(&tx),
            Phase::Recover => self.recovering.contains(&tx),
            Phase::ConditionalPublish => unreachable!(),
        };
        if !known {
            return false;
        }
        let Some(payment) = self.facts.get(&tx) else {
            return false;
        };
        if self.authority_certified_conflict(payment)
            || self.authority_sequence_pending(payment)
            || (payment.authority.is_some() && self.checkpoint_tx.contains(&tx))
        {
            return false;
        }
        if !self.recovery_enabled() {
            return phase != Phase::Recover;
        }
        if self.recovery_v2
            && (phase == Phase::Recover
                || payment.nullifiers.iter().any(|nf| self.sealed.contains(nf)))
        {
            return false;
        }
        if self.checkpoint_tx.contains(&tx) || self.invalidated(payment) {
            return false;
        }
        if payment.nullifiers.iter().any(|nf| {
            self.finalized_owner
                .get(nf)
                .is_some_and(|owner| *owner != tx)
                || self
                    .certified_recovery_owner
                    .get(nf)
                    .is_some_and(|owner| *owner != tx)
        }) {
            return false;
        }
        payment.nullifiers.iter().all(|nf| match phase {
            Phase::Recover => {
                self.local_recovery_owner.get(nf) == Some(&tx)
                    && self.recovery_owner.get(nf) == Some(&tx)
            }
            Phase::Reserve | Phase::Publish | Phase::ConditionalPublish => {
                !self.active_owner(&self.recovery_owner, nf)
            }
        })
    }
    pub fn reserve(&mut self, payment: &PaymentFacts) -> Result<Outcome> {
        self.reserve_inner(payment, false)
    }
    /// Complete a previously prepaid, ledger-authenticated entitlement or exact
    /// claim continuation, including its genuinely verified liquid fee funding.
    /// The durable caller must verify the genuine operation, current ownership,
    /// exact source and prepaid completion status before selecting this path.
    /// This bypasses only optional admission after the last handover; readiness,
    /// conflicts, signing history and the unchanged 64/256 fact caps still apply.
    pub fn reserve_completion(&mut self, payment: &PaymentFacts) -> Result<Outcome> {
        self.reserve_inner(payment, true)
    }
    fn reserve_inner(
        &mut self,
        payment: &PaymentFacts,
        prepaid_completion: bool,
    ) -> Result<Outcome> {
        self.financial_request(payment, prepaid_completion)?;
        self.common(payment)?;
        self.check_learned(payment, false)?;
        if self.recovery_v2 && payment.nullifiers.iter().any(|nf| self.sealed.contains(nf)) {
            return Err(Error::CertifiedConflict);
        }
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        if self.recovery_enabled() {
            if self.invalidated(payment) {
                return Err(Error::AlreadyCheckpointed);
            }
            if payment
                .nullifiers
                .iter()
                .any(|nf| self.active_owner(&self.recovery_owner, nf))
            {
                return Err(Error::CertifiedConflict);
            }
        }
        if self.authority_sequence_pending(payment) || self.authority_certified_conflict(payment) {
            return Err(Error::CertifiedConflict);
        }
        if let Some(claim) = payment.authority {
            let exclusions = if self.recovery_enabled() {
                &self.authority_active_reservations
            } else {
                &self.authority_reserve_history
            };
            if self.authority_conflict(exclusions, claim, payment.tx) {
                return Err(Error::ReservationConflict);
            }
        }
        if self.reserved.contains(&payment.tx) {
            return Ok(Outcome::ExistingIntent);
        }
        let next_leaves = self
            .obligated_leaves
            .checked_add(u64::from(payment.output_count))
            .filter(|n| *n <= self.budget)
            .ok_or(Error::CapacityExhausted)?;
        for nf in payment.nullifiers.iter().copied() {
            if self
                .checkpoint_spends
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
            {
                return Err(Error::AlreadyCheckpointed);
            }
            if self.active_conflict(&self.certified_owner, &nf, payment.tx) {
                return Err(Error::CertifiedConflict);
            }
            let exclusions = if self.recovery_enabled() {
                &self.active_reservations
            } else {
                &self.reserve_history
            };
            if self.active_conflict(exclusions, &nf, payment.tx) {
                return Err(Error::ReservationConflict);
            }
        }
        let next = self
            .reserve_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        for nf in payment.nullifiers.iter().copied() {
            self.reserve_history.entry(nf).or_insert(payment.tx);
            self.active_reservations.insert(nf, payment.tx);
        }
        if let Some(claim) = payment.authority {
            self.authority_reserve_history
                .entry(claim)
                .or_insert(payment.tx);
            self.authority_active_reservations.insert(claim, payment.tx);
            self.authority_pending.insert(claim.asset(), payment.tx);
        }
        self.facts.insert(payment.tx, payment.clone());
        self.reserved.insert(payment.tx);
        self.signing_authorities
            .insert((Phase::Reserve, payment.tx), self.authority);
        self.record_handover_origin(payment);
        self.reserve_count = next;
        self.obligated_leaves = next_leaves;
        Ok(Outcome::NewIntent)
    }

    pub fn publish(&mut self, payment: &PaymentFacts, rc: &VerifiedCertificate) -> Result<Outcome> {
        self.publish_inner(payment, rc, false)
    }
    /// Publish the exact prepaid entitlement/claim completion authenticated by the
    /// durable caller, with the same verification contract as reserve_completion.
    pub fn publish_completion(
        &mut self,
        payment: &PaymentFacts,
        rc: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.publish_inner(payment, rc, true)
    }
    fn publish_inner(
        &mut self,
        payment: &PaymentFacts,
        rc: &VerifiedCertificate,
        prepaid_completion: bool,
    ) -> Result<Outcome> {
        self.financial_request(payment, prepaid_completion)?;
        self.common(payment)?;
        if !self.certificate_matches(payment, rc, Phase::Reserve) {
            return Err(Error::InvalidCertificate);
        }
        match self.check_learned(payment, true) {
            Err(Error::CertifiedConflict) => {
                self.halted = true;
                return Ok(Outcome::SafetyHalt);
            }
            result => result?,
        }
        if self.recovery_v2 && payment.nullifiers.iter().any(|nf| self.sealed.contains(nf)) {
            return Err(Error::CertifiedConflict);
        }
        if self.authority_certified_conflict(payment) {
            self.halted = true;
            return Ok(Outcome::SafetyHalt);
        }
        if payment.authority.is_some() && self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        if self.recovery_enabled() {
            if self.checkpoint_tx.contains(&payment.tx) {
                return Ok(Outcome::AlreadyCheckpointed);
            }
            if self.invalidated(payment) {
                return Err(Error::AlreadyCheckpointed);
            }
            if payment
                .nullifiers
                .iter()
                .any(|nf| self.active_owner(&self.recovery_owner, nf))
            {
                return Err(Error::CertifiedConflict);
            }
        }
        if self.authority_sequence_pending(payment) {
            return Err(Error::CertifiedConflict);
        }
        for nf in payment.nullifiers.iter().copied() {
            if self.active_conflict(&self.certified_owner, &nf, payment.tx)
                || self
                    .checkpoint_spends
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx)
            {
                // The durable adapter must retain both contradictory artifacts
                // and this halt before returning; never choose by arrival order.
                self.halted = true;
                return Ok(Outcome::SafetyHalt);
            }
        }
        for nf in payment.nullifiers.iter().copied() {
            self.certified_owner.insert(nf, payment.tx);
            self.publication_owner.insert(nf, payment.tx);
        }
        if let Some(claim) = payment.authority {
            self.authority_certified_owner.insert(claim, payment.tx);
            self.authority_publication_owner.insert(claim, payment.tx);
            self.authority_pending.insert(claim.asset(), payment.tx);
        }
        self.facts.insert(payment.tx, payment.clone());
        if !self.published.contains(&payment.tx) {
            self.published.insert(payment.tx);
            self.signing_authorities
                .insert((Phase::Publish, payment.tx), self.authority);
            self.record_handover_origin(payment);
            Ok(Outcome::NewIntent)
        } else {
            Ok(Outcome::ExistingIntent)
        }
    }

    /// Plan an owner-authorized, natively verified recovery payment. All checks
    /// precede either input fence; the durable adapter persists this plan before
    /// exposing a Recover signature. Reserve certificates alone do not forbid it.
    pub fn recover(&mut self, payment: &PaymentFacts) -> Result<Outcome> {
        self.financial_request(payment, false)?;
        if self.handover_enabled {
            return Err(Error::RecoveryGuarded);
        }
        self.common(payment)?;
        if payment.output_count == 0 || payment.authority.is_some() {
            return Err(Error::InvalidState);
        }
        let limit = self.recovery_limit.ok_or(Error::RecoveryGuarded)?;
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        if self.invalidated(payment) {
            return Err(Error::AlreadyCheckpointed);
        }
        for nf in payment.nullifiers.iter().copied() {
            if self.active_owner(&self.publication_owner, &nf)
                || self.finalized_owner.contains_key(&nf)
            {
                return Err(Error::RecoveryGuarded);
            }
            if self.active_conflict(&self.local_recovery_owner, &nf, payment.tx) {
                return Err(Error::RecoveryGuarded);
            }
            if self.active_conflict(&self.recovery_owner, &nf, payment.tx) {
                return Err(Error::RecoveryGuarded);
            }
        }
        if self.recovering.contains(&payment.tx) {
            return Ok(Outcome::ExistingIntent);
        }
        if self.recovery_count >= limit {
            return Err(Error::CapacityExhausted);
        }
        let next_leaves = self
            .obligated_leaves
            .checked_add(u64::from(payment.output_count))
            .filter(|n| *n <= self.budget)
            .ok_or(Error::CapacityExhausted)?;
        let next = self
            .recovery_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        for nf in payment.nullifiers.iter().copied() {
            self.local_recovery_owner.insert(nf, payment.tx);
            self.recovery_owner.insert(nf, payment.tx);
        }
        self.facts.insert(payment.tx, payment.clone());
        self.recovering.insert(payment.tx);
        self.signing_authorities
            .insert((Phase::Recover, payment.tx), self.authority);
        self.recovery_count = next;
        self.obligated_leaves = next_leaves;
        Ok(Outcome::NewIntent)
    }

    /// The caller verifies the complete genuine kind-2 receipt. A nonsigner's
    /// old partial Publish or Recover intent cannot defeat quorum authority;
    /// conflicting authentic final evidence must be retained with a halt.
    pub fn learn_recovery(
        &mut self,
        payment: &PaymentFacts,
        cert: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.common(payment)?;
        if self.recovery_limit.is_none() || payment.authority.is_some() {
            return Err(Error::RecoveryGuarded);
        }
        if !self.certificate_matches(payment, cert, Phase::Recover) {
            return Err(Error::InvalidCertificate);
        }
        let mut contradiction = self.invalidated(payment);
        for nf in payment.nullifiers.iter().copied() {
            contradiction |= self
                .finalized_owner
                .get(&nf)
                .is_some_and(|old| *old != payment.tx)
                || self
                    .certified_recovery_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx);
        }
        self.facts.insert(payment.tx, payment.clone());
        if contradiction {
            self.halted = true;
            return Ok(Outcome::SafetyHalt);
        }
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        let existing = payment
            .nullifiers
            .iter()
            .all(|nf| self.certified_recovery_owner.get(nf) == Some(&payment.tx));
        for nf in payment.nullifiers.iter().copied() {
            self.recovery_owner.insert(nf, payment.tx);
            self.certified_recovery_owner.insert(nf, payment.tx);
        }
        Ok(if existing {
            Outcome::ExistingIntent
        } else {
            Outcome::NewIntent
        })
    }

    /// The caller verifies native bytes and the complete ordinary RC/PC receipt.
    /// The PC token distinguishes genuine final evidence from a Publish intent.
    /// Learning it is not a request to create a local publication signature.
    pub fn learn_final(
        &mut self,
        payment: &PaymentFacts,
        pc: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.common(payment)?;
        if !self.certificate_matches(payment, pc, Phase::Publish) {
            return Err(Error::InvalidCertificate);
        }
        let mut contradiction = self.invalidated(payment)
            || self.authority_certified_conflict(payment)
            || matches!(
                self.check_learned(payment, true),
                Err(Error::CertifiedConflict)
            );
        for nf in payment.nullifiers.iter().copied() {
            contradiction |= self.active_conflict(&self.certified_owner, &nf, payment.tx)
                || self
                    .finalized_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx)
                || self
                    .certified_recovery_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx);
        }
        self.facts.insert(payment.tx, payment.clone());
        if contradiction {
            self.halted = true;
            return Ok(Outcome::SafetyHalt);
        }
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        let existing = payment
            .authority
            .is_none_or(|claim| self.authority_finalized_owner.get(&claim) == Some(&payment.tx))
            && payment
                .nullifiers
                .iter()
                .all(|nf| self.finalized_owner.get(nf) == Some(&payment.tx));
        for nf in payment.nullifiers.iter().copied() {
            self.certified_owner.insert(nf, payment.tx);
            self.finalized_owner.insert(nf, payment.tx);
        }
        if let Some(claim) = payment.authority {
            self.authority_certified_owner.insert(claim, payment.tx);
            self.authority_finalized_owner.insert(claim, payment.tx);
        }
        Ok(if existing {
            Outcome::ExistingIntent
        } else {
            Outcome::NewIntent
        })
    }

    /// Called only after independent deterministic checkpoint/receipt validation.
    /// Partial local reservations are irrelevant. It never rewrites old votes.
    pub fn checkpoint(&mut self, payments: &[PaymentFacts]) -> Result<CheckpointOutcome> {
        self.checkpoint_with_recovery(payments, &[])
    }

    /// `recovery_ids` must identify independently verified Recover receipts.
    /// It is not sufficient for an untrusted caller to label a payment recovery.
    pub fn checkpoint_with_recovery(
        &mut self,
        payments: &[PaymentFacts],
        recovery_ids: &[Id],
    ) -> Result<CheckpointOutcome> {
        let recovery: BTreeSet<_> = recovery_ids.iter().copied().collect();
        if recovery.len() != recovery_ids.len()
            || (!recovery.is_empty() && !self.recovery_enabled())
            || recovery
                .iter()
                .any(|id| !payments.iter().any(|p| p.tx == *id))
        {
            return Err(Error::InvalidState);
        }
        // Validate all effects before changing any committed state.
        let mut pending = BTreeSet::new();
        let mut pending_authorities = BTreeSet::new();
        let mut ids = BTreeSet::new();
        let mut halt = self.halted;
        for payment in payments {
            payment.check()?;
            halt |= matches!(
                self.check_learned(payment, true),
                Err(Error::CertifiedConflict)
            );
            if !ids.insert(payment.tx) || self.checkpoint_tx.contains(&payment.tx) {
                return Err(Error::AlreadyCheckpointed);
            }
            if self
                .facts
                .get(&payment.tx)
                .is_some_and(|old| old != payment)
            {
                return Err(Error::InvalidState);
            }
            if let Some(claim) = payment.authority {
                if recovery.contains(&payment.tx) {
                    return Err(Error::InvalidState);
                }
                if self.authority_checkpoint_owner.contains_key(&claim)
                    || !pending_authorities.insert(claim)
                {
                    return Err(Error::AlreadyCheckpointed);
                }
                halt |= self.authority_certified_conflict(payment);
            }
            for nf in payment.nullifiers.iter().copied() {
                if self.checkpoint_spends.contains_key(&nf) || !pending.insert(nf) {
                    return Err(Error::AlreadyCheckpointed);
                }
                let is_recovery = recovery.contains(&payment.tx);
                halt |= self
                    .finalized_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx)
                    || self
                        .certified_recovery_owner
                        .get(&nf)
                        .is_some_and(|old| *old != payment.tx);
                if !is_recovery {
                    halt |= self.active_conflict(&self.certified_owner, &nf, payment.tx);
                }
            }
        }
        for payment in payments {
            for nf in payment.nullifiers.iter().copied() {
                self.checkpoint_spends.insert(nf, payment.tx);
                // A contradictory old certificate remains available to the
                // durable evidence layer; it cannot invalidate committed bytes.
                if recovery.contains(&payment.tx) {
                    self.recovery_owner.insert(nf, payment.tx);
                    self.certified_recovery_owner
                        .entry(nf)
                        .or_insert(payment.tx);
                } else {
                    if !self.active_owner(&self.certified_owner, &nf) {
                        self.certified_owner.insert(nf, payment.tx);
                    }
                    self.finalized_owner.entry(nf).or_insert(payment.tx);
                }
            }
            if let Some(claim) = payment.authority {
                self.authority_checkpoint_owner.insert(claim, payment.tx);
                if !self.authority_certified_conflict(payment) {
                    self.authority_certified_owner.insert(claim, payment.tx);
                }
                self.authority_finalized_owner
                    .entry(claim)
                    .or_insert(payment.tx);
            }
            self.checkpoint_tx.insert(payment.tx);
            self.facts.insert(payment.tx, payment.clone());
        }
        if self.recovery_enabled() {
            // At most MAX_INPUT_NULLIFIERS active owners are looked up per newly spent input.
            // Their complete atomic reservations retire only after a committed
            // conflict, without scanning or deleting the historical facts.
            for payment in payments {
                for nf in payment.nullifiers.iter().copied() {
                    if let Some(owner) = self.active_reservations.get(&nf).copied() {
                        let historical =
                            self.facts.get(&owner).cloned().ok_or(Error::InvalidState)?;
                        if owner == payment.tx || self.invalidated(&historical) {
                            for old_nf in historical.nullifiers {
                                if self.active_reservations.get(&old_nf) == Some(&owner) {
                                    self.active_reservations.remove(&old_nf);
                                }
                            }
                            if let Some(claim) = historical.authority {
                                if self.authority_active_reservations.get(&claim) == Some(&owner) {
                                    self.authority_active_reservations.remove(&claim);
                                }
                            }
                        }
                    }
                }
            }
        }
        if self.recovery_enabled() {
            for payment in payments {
                if let Some(claim) = payment.authority {
                    if let Some(owner) = self.authority_active_reservations.get(&claim).copied() {
                        let historical = self.facts.get(&owner).ok_or(Error::InvalidState)?;
                        if owner == payment.tx || self.invalidated(historical) {
                            self.authority_active_reservations.remove(&claim);
                        }
                    }
                }
            }
        }
        self.halted = halt;
        Ok(if halt {
            CheckpointOutcome::AppliedSigningHalted
        } else {
            CheckpointOutcome::Applied
        })
    }
}

#[cfg(test)]
mod sharing_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn id(kind: u8, index: u64) -> Id {
        let mut value = [0; 32];
        value[0] = kind;
        value[1..9].copy_from_slice(&index.to_be_bytes());
        value
    }
    fn payment(index: u64) -> PaymentFacts {
        PaymentFacts {
            tx: id(1, index),
            nullifiers: vec![id(2, 2 * index), id(2, 2 * index + 1)],
            output_count: 2,
            authority: None,
        }
    }
    #[test]
    fn retained_local_snapshots_share_history_and_copy_bounded_entries_on_reserve() {
        let roster =
            Roster::from_keys(&[SigningKey::from_bytes(&[19; 32]).verifying_key().to_bytes()])
                .unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        for history in [128u64, 1_024, 8_192] {
            let mut parent = LocalState::new(context, 0, &roster).unwrap();
            for index in 0..history {
                parent.reserve(&payment(index)).unwrap();
            }
            let mut next = parent.clone();
            assert!(next.reserve_history.ptr_eq(&parent.reserve_history));
            assert!(next.reserved.ptr_eq(&parent.reserved));
            assert!(next.published.ptr_eq(&parent.published));
            assert!(next.certified_owner.ptr_eq(&parent.certified_owner));
            assert!(next.checkpoint_spends.ptr_eq(&parent.checkpoint_spends));
            assert!(next.checkpoint_tx.ptr_eq(&parent.checkpoint_tx));
            assert!(next.facts.ptr_eq(&parent.facts));
            next.reserve(&payment(history)).unwrap();
            // Count the actual retained entry addresses relocated by path copy.
            // This explicitly scans in a test; the live mutation does not scan.
            let relocated_owners = parent
                .reserve_history
                .iter()
                .filter(|(key, value)| {
                    !std::ptr::eq(*value, next.reserve_history.get(*key).unwrap())
                })
                .count();
            let relocated_facts = parent
                .facts
                .iter()
                .filter(|(key, value)| !std::ptr::eq(*value, next.facts.get(*key).unwrap()))
                .count();
            println!(
                "P1_LOCAL_SHARING history={history} owner_entries_relocated={relocated_owners} fact_entries_relocated={relocated_facts}"
            );
            assert!(
                relocated_owners <= 256,
                "reserve cloned growing owner history"
            );
            assert!(
                relocated_facts <= 256,
                "reserve cloned growing facts history"
            );
            assert!(next.certified_owner.ptr_eq(&parent.certified_owner));
            assert!(next.checkpoint_spends.ptr_eq(&parent.checkpoint_spends));
            assert_eq!(parent.reserve_count(), history);
            assert_eq!(parent.reserve_history.len(), 2 * history as usize);
            assert_eq!(next.reserve_count(), history + 1);
            assert_eq!(parent.reserve_history.get(&id(2, 2 * history)), None);
        }
    }
}

#[cfg(test)]
mod recovery_v2_durable_core_tests {
    use super::*;
    use crate::certificate::{Certificate, Vote};
    use ed25519_dalek::{Signer, SigningKey};
    fn setup() -> (LocalState, Context, SigningKey, Roster) {
        let key = SigningKey::from_bytes(&[0x73; 32]);
        let roster = Roster::from_keys(&[key.verifying_key().to_bytes()]).unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        (
            LocalState::new(context, 2, &roster).unwrap(),
            context,
            key,
            roster,
        )
    }
    #[test]
    fn committed_swap_consumption_requires_fence_and_preserves_history() {
        let (mut state, _, _, _) = setup();
        state.enable_recovery_v2().unwrap();
        let payment = PaymentFacts {
            tx: [44; 32],
            nullifiers: vec![[45; 32], [46; 32]],
            output_count: 2,
            authority: None,
        };
        state.reserve(&payment).unwrap();
        let history = state.reserve_history().clone();
        assert_eq!(
            state.apply_committed_swap_lock([47; 32], &payment.nullifiers),
            Err(Error::InvalidState)
        );
        state.apply_committed_seal(&payment.nullifiers).unwrap();
        assert_eq!(
            state
                .apply_committed_swap_lock([47; 32], &payment.nullifiers)
                .unwrap(),
            CheckpointOutcome::Applied
        );
        assert_eq!(*state.reserve_history(), history);
        assert!(state.active_reservations().is_empty());
        for nf in payment.nullifiers.iter().copied() {
            assert_eq!(state.checkpoint_spends().get(&nf), Some(&[47; 32]));
        }
        assert_eq!(
            state.apply_committed_swap_lock([47; 32], &payment.nullifiers),
            Err(Error::AlreadyCheckpointed)
        );
        assert!(!state.signing_permitted(Phase::Reserve, payment.tx));
    }
    #[test]
    fn mixed_authority_refuses_in_both_enable_orders() {
        let (mut v2, _, _, _) = setup();
        v2.enable_recovery_v2().unwrap();
        assert_eq!(v2.enable_recovery(2048), Err(Error::InvalidState));
        let (mut v1, _, _, _) = setup();
        v1.enable_recovery(2048).unwrap();
        assert_eq!(v1.enable_recovery_v2(), Err(Error::InvalidState));
    }
    #[test]
    fn permanent_committed_scope_fences_exact_and_conflicting_votes() {
        let (mut state, context, key, roster) = setup();
        state.enable_recovery_v2().unwrap();
        let payment = PaymentFacts {
            tx: [4; 32],
            nullifiers: vec![[5; 32], [6; 32]],
            output_count: 2,
            authority: None,
        };
        assert_eq!(state.reserve(&payment).unwrap(), Outcome::NewIntent);
        let vote = Vote {
            phase: Phase::Reserve,
            tx: payment.tx,
            signer: 0,
            signature: key
                .sign(&context.statement(Phase::Reserve, payment.tx))
                .to_bytes(),
        };
        let rc = Certificate::collect(
            &context,
            &roster,
            Phase::Reserve,
            payment.tx,
            &[vote.clone()],
        )
        .unwrap()
        .verify(&context, &roster)
        .unwrap();
        state.publish(&payment, &rc).unwrap();
        assert!(state.signing_permitted(Phase::Publish, payment.tx));
        state.apply_committed_seal(&payment.nullifiers).unwrap();
        assert!(!state.signing_permitted(Phase::Publish, payment.tx));
        assert!(!state.signing_permitted(Phase::Reserve, payment.tx));
        assert_eq!(state.publish(&payment, &rc), Err(Error::CertifiedConflict));
        assert_eq!(state.reserve(&payment), Err(Error::CertifiedConflict));
        assert_eq!(state.recover(&payment), Err(Error::RecoveryGuarded));
        let recovery = PaymentFacts {
            tx: [7; 32],
            nullifiers: payment.nullifiers.clone(),
            output_count: 2,
            authority: None,
        };
        state
            .checkpoint_with_recovery(&[recovery.clone()], &[recovery.tx])
            .unwrap();
        let survivor = PaymentFacts {
            tx: [8; 32],
            nullifiers: vec![[6; 32], [9; 32]],
            output_count: 2,
            authority: None,
        };
        assert_eq!(state.reserve(&survivor), Err(Error::CertifiedConflict));
        assert_eq!(state.reserve_count(), 1);
        assert_eq!(state.recovery_count(), 0);
        assert_eq!(state.reserve_history().get(&[5; 32]), Some(&payment.tx));
    }
}
