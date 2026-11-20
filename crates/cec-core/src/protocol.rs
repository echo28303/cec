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
pub use handover_state::OwnerAssertedIntentMembership;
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
    Admission {
        asset: Id,
    },
    Issuer {
        asset: Id,
        nonce: u64,
    },
    Entitlement {
        identity: Id,
    },
    /// Original staking administrator exclusion, independent of token issuers.
    Staking {
        pool: Id,
        sequence: u64,
    },
}
impl AuthorityClaim {
    fn pending_identity(self) -> (u8, Id) {
        match self {
            // Preserve existing token/entitlement ordering and exclusion.
            Self::Admission { asset } | Self::Issuer { asset, .. } => (0, asset),
            Self::Entitlement { identity } => (0, identity),
            Self::Staking { pool, .. } => (1, pool),
        }
    }
}

/// Public effects extracted from a payment whose native validity the caller
/// has already established. This type is not a cryptographic verification token.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord)]
pub struct PaymentFacts {
    pub tx: Id,
    pub nullifiers: Vec<Id>,
    pub authority: Option<AuthorityClaim>,
    /// Exact appended leaves, including any actual tree padding. Zero is only
    /// meaningful for authenticated controls, full burns, or no-output contributions.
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
    financial_suspended: bool,
    handover_capacity: Option<crate::handover::Capacity>,
    handover_originated: OrdSet<Id>,
    handover: Option<SealedHandover>,
    handover_count: u64,
    retained_handover_provision: Option<(u64, u64)>,
    handover_completed_root: Id,
    retained_originated_intents: OrdSet<(Phase, Id)>,
    operational_extension: Option<crate::pndr_swaps_s08_extension::VerifiedOperationalExtension>,
    b04_local_capacity: Option<crate::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity>,
    a8_local_financial_facts: bool,
    s01_financial_projection: bool,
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
    authority_pending: OrdMap<(u8, Id), Id>,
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
            financial_suspended: false,
            handover_capacity: None,
            handover_originated: OrdSet::new(),
            handover: None,
            handover_count: 0,
            retained_handover_provision: None,
            handover_completed_root: [0; 32],
            retained_originated_intents: OrdSet::new(),
            operational_extension: None,
            b04_local_capacity: None,
            a8_local_financial_facts: false,
            s01_financial_projection: false,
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
        let keys = roster.keys().collect::<Vec<_>>();
        if let Some(capacity) = self
            .handover_capacity
            .filter(|capacity| capacity.stable_slots())
        {
            crate::handover::Snapshot::new(roster)?.check_with_capacity(capacity)?;
            if keys.len() < self.roster_keys.len() || !keys.starts_with(&self.roster_keys) {
                return Err(Error::InvalidRoster);
            }
        } else if keys != self.roster_keys {
            return Err(Error::InvalidRoster);
        }
        let next = roster.authority_tag();
        if next == self.authority {
            self.financial_suspended = false;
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
        self.roster_keys = keys;
        self.financial_suspended = false;
        self.retain_working_authority_snapshots();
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
    fn owner_active(&self, owner: Id) -> bool {
        !self.conditional_retired(&owner)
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
                .get(&claim.pending_identity())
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
            && match cert.authority_tag() {
                Some(tag) => {
                    self.authority.is_some()
                        && self.authority_history.contains(&tag)
                        && self.authority_snapshots.get(&tag).is_some_and(|snapshot| {
                            snapshot
                                .members
                                .iter()
                                .map(|(key, _)| *key)
                                .eq(cert.roster_keys().iter().copied())
                        })
                }
                None => self.authority.is_none() && cert.roster_keys() == self.roster_keys,
            }
    }
    /// Historical signatures remain evidence. Settled authority intents and
    /// terminal or conflicting authority intents cannot be signed again.
    pub fn signing_permitted(&self, phase: Phase, tx: Id) -> bool {
        if !self.financial_ready()
            || (self.handover_capacity.is_some()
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
        true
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
        if self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        if self.authority_sequence_pending(payment) || self.authority_certified_conflict(payment) {
            return Err(Error::CertifiedConflict);
        }
        if let Some(claim) = payment.authority {
            let exclusions = &self.authority_reserve_history;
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
            let exclusions = &self.reserve_history;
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
            self.authority_pending
                .insert(claim.pending_identity(), payment.tx);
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
        if self.authority_certified_conflict(payment) {
            self.halted = true;
            return Ok(Outcome::SafetyHalt);
        }
        if payment.authority.is_some() && self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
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
        if self.s01_financial_projection && self.checkpoint_tx.contains(&payment.tx) {
            return Ok(Outcome::AlreadyCheckpointed);
        }
        for nf in payment.nullifiers.iter().copied() {
            self.certified_owner.insert(nf, payment.tx);
            self.publication_owner.insert(nf, payment.tx);
        }
        if let Some(claim) = payment.authority {
            self.authority_certified_owner.insert(claim, payment.tx);
            self.authority_publication_owner.insert(claim, payment.tx);
            self.authority_pending
                .insert(claim.pending_identity(), payment.tx);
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
                    .is_some_and(|old| *old != payment.tx);
        }
        let checkpointed = self.checkpoint_tx.contains(&payment.tx);
        if !self.s01_financial_projection || contradiction || !checkpointed {
            self.facts.insert(payment.tx, payment.clone());
        }
        if contradiction {
            self.halted = true;
            return Ok(Outcome::SafetyHalt);
        }
        if checkpointed {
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

    /// Bounded privately known facts whose current canonical exclusions the
    /// retained native owner must resolve before a V2 state transition.
    pub fn retained_native_scope(&self) -> impl Iterator<Item = &PaymentFacts> {
        self.facts.values()
    }
    /// TRUSTED OWNER ASSERTION, not a proof or a client capability. The owning
    /// application supplies points from its exact genesis-validated current
    /// native state under the same private custody lock. Every privately known
    /// fact must be covered; absence is explicit, never a failed storage read.
    /// This type is deliberately absent from all wire decoding.
    pub fn owner_assert_checkpoint_scope(
        &mut self,
        rows: &[(PaymentFacts, bool, Vec<Option<Id>>, Option<Id>)],
    ) -> Result<()> {
        if self.retained_handover_provision.is_none() {
            return Err(Error::InvalidState);
        }
        let mut seen = BTreeSet::new();
        let mut transactions = OrdSet::new();
        let mut spends = OrdMap::new();
        let mut authorities = OrdMap::new();
        for (payment, applied, owners, authority_owner) in rows {
            payment.check()?;
            if !seen.insert(payment.tx)
                || owners.len() != payment.nullifiers.len()
                || self
                    .facts
                    .get(&payment.tx)
                    .is_some_and(|old| old != payment)
                || (payment.authority.is_none() && authority_owner.is_some())
                || (*applied
                    && (owners.iter().any(|owner| *owner != Some(payment.tx))
                        || (payment.authority.is_some() && *authority_owner != Some(payment.tx))))
            {
                return Err(Error::InvalidState);
            }
            if *applied {
                transactions.insert(payment.tx);
            }
            for (nf, owner) in payment.nullifiers.iter().zip(owners) {
                if let Some(owner) = owner {
                    if spends.insert(*nf, *owner).is_some_and(|old| old != *owner) {
                        return Err(Error::InvalidState);
                    }
                }
            }
            if let (Some(claim), Some(owner)) = (payment.authority, authority_owner) {
                if authorities
                    .insert(claim, *owner)
                    .is_some_and(|old| old != *owner)
                {
                    return Err(Error::InvalidState);
                }
            }
        }
        if self.facts.keys().any(|tx| !seen.contains(tx)) {
            return Err(Error::RecoveryGuarded);
        }
        self.checkpoint_tx = transactions;
        self.checkpoint_spends = spends;
        self.authority_checkpoint_owner = authorities;
        Ok(())
    }

    /// Called only after independent deterministic checkpoint/receipt validation.
    /// Partial local reservations are irrelevant. It never rewrites old votes.
    pub fn checkpoint(&mut self, payments: &[PaymentFacts]) -> Result<CheckpointOutcome> {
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
                halt |= self
                    .finalized_owner
                    .get(&nf)
                    .is_some_and(|old| *old != payment.tx);
                halt |= self.active_conflict(&self.certified_owner, &nf, payment.tx);
            }
        }
        for payment in payments {
            if self.retained_handover_provision.is_some() && !self.facts.contains_key(&payment.tx) {
                continue;
            }
            for nf in payment.nullifiers.iter().copied() {
                self.checkpoint_spends.insert(nf, payment.tx);
                // A contradictory old certificate remains available to the
                // durable evidence layer; it cannot invalidate committed bytes.
                if !self.active_owner(&self.certified_owner, &nf) {
                    self.certified_owner.insert(nf, payment.tx);
                }
                self.finalized_owner.entry(nf).or_insert(payment.tx);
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
    fn lifetime_feasibility_public_identity_cannot_restore_private_exclusions() {
        // Protocol DATA, without signatures or a live writer: a public ledger
        // checkpoint does not record a private Reserve that has not settled.
        let roster =
            Roster::from_keys(&[SigningKey::from_bytes(&[19; 32]).verifying_key().to_bytes()])
                .unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let mut retained = LocalState::new(context, 0, &roster).unwrap();
        let first = payment(1);
        assert_eq!(retained.reserve(&first), Ok(Outcome::NewIntent));
        let original = retained.clone();
        let mut conflicting = first.clone();
        conflicting.tx = id(1, 2);
        assert_eq!(
            retained.reserve(&conflicting),
            Err(Error::ReservationConflict)
        );
        assert_eq!(retained, original);
        assert_eq!(retained.reserve_count(), 1);
        assert!(
            first
                .nullifiers
                .iter()
                .all(|nf| { retained.reserve_history().get(nf) == Some(&first.tx) })
        );

        // Deliberately insufficient reconstruction, not a supported recovery
        // API: same public context/roster/genesis tree, missing private history.
        // A checkpoint design that forgets these exclusions changes the next
        // allowed action even before any signature or public ledger effect.
        let mut only_public = LocalState::new(context, 0, &roster).unwrap();
        assert_eq!(only_public.reserve_count(), 0);
        assert_eq!(only_public.reserve(&conflicting), Ok(Outcome::NewIntent));
    }
    #[test]
    fn staking_authority_sequence_conflicts_and_projection_roundtrip() {
        // Protocol DATA isolates exclusion from proof and ledger authority.
        let roster =
            Roster::from_keys(&[SigningKey::from_bytes(&[19; 32]).verifying_key().to_bytes()])
                .unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        let first = PaymentFacts {
            tx: [10; 32],
            nullifiers: vec![],
            authority: Some(AuthorityClaim::Staking {
                pool: [90; 32],
                sequence: 1,
            }),
            output_count: 0,
        };
        assert_eq!(state.reserve(&first), Ok(Outcome::NewIntent));
        assert_eq!(state.reserve(&first), Ok(Outcome::ExistingIntent));
        let mut conflict = first.clone();
        conflict.tx = [11; 32];
        let before = state.clone();
        assert_eq!(state.reserve(&conflict), Err(Error::ReservationConflict));
        assert_eq!(state, before);
        let mut next = conflict.clone();
        next.authority = Some(AuthorityClaim::Staking {
            pool: [90; 32],
            sequence: 2,
        });
        assert_eq!(state.reserve(&next), Err(Error::CertifiedConflict));
        assert_eq!(state, before);
        // Equal raw identity bytes do not join staking and issuer lanes.
        let mut issuer = conflict.clone();
        issuer.tx = [12; 32];
        issuer.authority = Some(AuthorityClaim::Issuer {
            asset: [90; 32],
            nonce: 1,
        });
        assert_eq!(state.reserve(&issuer), Ok(Outcome::NewIntent));
        let projection = state.handover_projection().unwrap();
        let raw = projection.encode().unwrap();
        assert_eq!(
            crate::handover::SafetyProjection::decode(&raw).unwrap(),
            projection
        );
        assert_eq!(state.checkpoint(&[first]), Ok(CheckpointOutcome::Applied));
        assert_eq!(state.reserve(&next), Ok(Outcome::NewIntent));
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
