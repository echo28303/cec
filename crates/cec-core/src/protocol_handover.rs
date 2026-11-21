use super::*;
use crate::handover::{
    self, Capacity, Completion, IntentRecord, Manifest, Restriction, SafetyProjection, Scope,
    Transition,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SealedHandover {
    transition: Transition,
    signer: u32,
    cut: u64,
    joined: bool,
    projection: SafetyProjection,
    installed: Option<Id>,
    released: Option<Id>,
}
/// Trusted application assertion, NOT a cryptographic proof or an unforgeable
/// capability. The pure protocol cannot inspect the owning writer's disk index.
/// The caller must verify exact retained membership under its private writer lock
/// before constructing this process-local input. No wire decoder creates it;
/// client/cache rows must never be used to construct it. The protocol additionally
/// binds the assertion to its current context and completed-history root.
#[derive(Clone, Debug)]
pub struct OwnerAssertedIntentMembership {
    context: Context,
    completed_root: Id,
    records: Vec<IntentRecord>,
}
impl OwnerAssertedIntentMembership {
    pub fn from_trusted_owner_index(
        context: Context,
        completed_root: Id,
        records: Vec<IntentRecord>,
    ) -> Result<Self> {
        if records.len() > 2 {
            return Err(Error::LimitExceeded);
        }
        Ok(Self {
            context,
            completed_root,
            records,
        })
    }
}
impl LocalState {
    /// Selected once from the authenticated P4 core-only descriptor, before
    /// any local financial intent. Earlier admitted profiles retain their limits.
    pub fn enable_handover(&mut self) -> Result<()> {
        self.enable_handover_with_capacity(Capacity::Legacy)
    }
    pub fn enable_handover_with_capacity(&mut self, selected: Capacity) -> Result<()> {
        if let Some(current) = self.handover_capacity {
            return if current == selected {
                Ok(())
            } else {
                Err(Error::InvalidState)
            };
        }
        if !self.signing_authorities.is_empty()
            || self.handover.is_some()
            || self.authority != self.financial_authority
        {
            return Err(Error::InvalidState);
        }
        let snapshot = self
            .authority
            .and_then(|tag| self.authority_snapshots.get(&tag))
            .ok_or(Error::InvalidRoster)?;
        snapshot.check_with_capacity(selected)?;
        if !selected.stable_slots() && snapshot.members.iter().any(|(_, power)| *power == 0) {
            return Err(Error::InvalidRoster);
        }
        self.handover_capacity = Some(selected);
        Ok(())
    }
    /// A separate operational allowance never reselects the signed envelope.
    pub fn installed_transition_allowance(&self) -> u8 {
        self.operational_extension.as_ref().map_or_else(
            || self.handover_capacity.map_or(0, Capacity::max_transitions),
            |e| e.max_handovers(),
        )
    }
    pub fn completed_handovers(&self) -> u64 {
        self.handover_count
    }
    /// Selected only by the trusted owner of a fresh retained-history profile,
    /// before private intent. Historical finite capacities keep their semantics.
    pub fn enable_retained_handover_intervals(&mut self) -> Result<()> {
        if self.retained_handover_provision.is_some() {
            return Ok(());
        }
        if self.handover_capacity != Some(Capacity::DposB03Local)
            || self.handover_count != 0
            || self.handover.as_ref().is_some_and(|h| {
                !h.joined || h.cut != 0 || h.installed.is_some() || h.released.is_some()
            })
            || !self.handover_originated.is_empty()
            || !self.signing_authorities.is_empty()
            || self.operational_extension.is_some()
            || self.b04_local_capacity.is_some()
        {
            return Err(Error::InvalidState);
        }
        self.retained_handover_provision = Some((0, self.installed_transition_allowance() as u64));
        Ok(())
    }
    /// The owning durable segment-selection record authenticates the next
    /// interval and checks its real future byte credit before it is committed.
    /// This changes no original allocation, history row, clock or reservation.
    pub fn select_retained_handover_interval(
        &mut self,
        generation: u64,
        predecessor: Id,
    ) -> Result<()> {
        let (prior, _) = self
            .retained_handover_provision
            .ok_or(Error::InvalidState)?;
        if prior.checked_add(1) != Some(generation) || predecessor != self.handover_completed_root {
            return Err(Error::InvalidState);
        }
        let end = self
            .handover_count
            .checked_add(self.installed_transition_allowance() as u64)
            .ok_or(Error::CapacityExhausted)?;
        self.retained_handover_provision = Some((generation, end));
        Ok(())
    }
    /// Trusted owning-ledger assertion, not wire proof. The writer supplies
    /// this exact roster only after authenticating its retained native snapshot.
    /// It is a bounded working entry, never reconstructed private signer data.
    pub fn owner_assert_historical_roster(&mut self, roster: &Roster) -> Result<()> {
        if self.retained_handover_provision.is_none() {
            return Err(Error::InvalidState);
        }
        let snapshot = handover::Snapshot::new(roster)?;
        snapshot.check_with_capacity(self.handover_capacity.ok_or(Error::InvalidState)?)?;
        if self
            .authority
            .is_none_or(|current| snapshot.tag.effective_height > current.effective_height)
            || snapshot.members.len() > self.roster_keys.len()
            || !self.roster_keys.starts_with(
                &snapshot
                    .members
                    .iter()
                    .map(|(key, _)| *key)
                    .collect::<Vec<_>>(),
            )
            || self
                .authority_snapshots
                .get(&snapshot.tag)
                .is_some_and(|old| *old != snapshot)
        {
            return Err(Error::InvalidRoster);
        }
        self.authority_history.insert(snapshot.tag);
        self.authority_snapshots.insert(snapshot.tag, snapshot);
        Ok(())
    }
    /// V2 keeps current, financial and pinned cut snapshots, plus the finite
    /// original signing tags. Every other old roster remains with the retained
    /// native owner and is supplied only for the request that actually needs it.
    pub fn retain_working_authority_snapshots(&mut self) {
        if self.retained_handover_provision.is_none() {
            return;
        }
        let mut needed = BTreeSet::new();
        needed.extend(self.authority);
        needed.extend(self.financial_authority);
        needed.extend(self.signing_authorities.values().filter_map(|tag| *tag));
        if let Some(h) = &self.handover {
            needed.insert(h.transition.old.tag);
            needed.insert(h.transition.target.tag);
        }
        needed.extend(self.learned.intents.iter().map(|intent| intent.authority));
        self.authority_history = self
            .authority_history
            .iter()
            .filter(|tag| needed.contains(tag))
            .copied()
            .collect();
        self.authority_snapshots = self
            .authority_snapshots
            .iter()
            .filter(|(tag, _)| needed.contains(tag))
            .map(|(tag, snapshot)| (*tag, snapshot.clone()))
            .collect();
    }
    pub fn working_authority_snapshot_count(&self) -> usize {
        self.authority_snapshots.len()
    }
    pub fn handover_completed_root(&self) -> Id {
        self.handover_completed_root
    }
    pub fn remaining_handover_allowance(&self) -> Result<usize> {
        let end = self
            .retained_handover_provision
            .map_or(self.installed_transition_allowance() as u64, |(_, end)| end);
        usize::try_from(
            end.checked_sub(self.handover_count)
                .ok_or(Error::InvalidState)?,
        )
        .map_err(|_| Error::CapacityExhausted)
    }
    fn record_completed_handover(&mut self, completion: Id) -> Result<()> {
        let count = self
            .handover_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        if self.remaining_handover_allowance()? == 0 {
            return Err(Error::CapacityExhausted);
        }
        let mut bytes = Vec::new();
        bytes.extend(self.context.network);
        bytes.extend(self.context.config);
        bytes.extend(self.context.profile);
        bytes.extend(self.handover_completed_root);
        bytes.extend(count.to_le_bytes());
        bytes.extend(completion);
        self.handover_completed_root =
            handover::digest(b"CEC-RETAINED-FINANCIAL-COMPLETIONS-v1\0", &bytes);
        self.handover_count = count;
        if self.retained_handover_provision.is_some() {
            self.retained_originated_intents
                .extend(self.signing_authorities.keys().copied());
            self.continuations.clear();
            self.learned.intents.clear();
        }
        Ok(())
    }
    pub(super) fn imported_intent(
        &self,
        phase: Phase,
        tx: Id,
        authority: AuthorityTag,
        checked: Option<&OwnerAssertedIntentMembership>,
    ) -> bool {
        let intent = IntentRecord {
            phase,
            tx,
            authority,
        };
        self.learned.intents.binary_search(&intent).is_ok()
            || (self.retained_handover_provision.is_some()
                && checked.is_some_and(|proof| {
                    proof.context == self.context
                        && proof.completed_root == self.handover_completed_root
                        && proof.records.contains(&intent)
                }))
    }
    pub fn operational_extension(
        &self,
    ) -> Option<&crate::pndr_swaps_s08_extension::VerifiedOperationalExtension> {
        self.operational_extension.as_ref()
    }
    pub fn install_operational_extension(
        &mut self,
        extension: crate::pndr_swaps_s08_extension::VerifiedOperationalExtension,
        genesis: Id,
    ) -> Result<()> {
        if let Some(old) = self.operational_extension.as_ref() {
            return if old == &extension {
                Ok(())
            } else if extension.is_successor_of(old)
                && extension.matches_context(
                    self.context.network,
                    self.context.config,
                    self.context.profile,
                    genesis,
                )
                && !self.halted
                && self.pending_handover_transition().is_none()
            {
                self.operational_extension = Some(extension);
                Ok(())
            } else {
                Err(Error::InvalidAuthorization)
            };
        }
        if self.handover_capacity != Some(Capacity::Legacy)
            || self.handover_count != crate::pndr_swaps_s08_extension::PRIOR_HANDOVERS as u64
            || self.halted
            || self.pending_handover_transition().is_some()
            || !extension.matches_context(
                self.context.network,
                self.context.config,
                self.context.profile,
                genesis,
            )
        {
            return Err(Error::InvalidAuthorization);
        }
        self.operational_extension = Some(extension);
        Ok(())
    }
    pub fn b04_local_capacity(
        &self,
    ) -> Option<&crate::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity> {
        self.b04_local_capacity.as_ref()
    }
    /// Only the owning writer may select this local provision after admitting
    /// the exact A8 execution. Install at state birth, before history replay.
    pub fn enable_a8_local_financial_facts(&mut self) -> Result<()> {
        if self.handover_capacity != Some(Capacity::DposB03Local)
            || self.retained_handover_provision
                != Some((0, self.installed_transition_allowance().into()))
            || self.b04_local_capacity.is_some()
            || self.handover.is_some()
            || !self.handover_originated.is_empty()
            || !self.signing_authorities.is_empty()
        {
            return Err(Error::InvalidAuthorization);
        }
        self.a8_local_financial_facts = true;
        Ok(())
    }
    /// Selected only by the S01 owning writer at state birth. The exact
    /// archive remains with the writer; this changes its active projection.
    pub fn enable_s01_financial_projection(&mut self) -> Result<()> {
        if !self.a8_local_financial_facts
            || self.handover.is_some()
            || self.handover_count != 0
            || !self.facts.is_empty()
        {
            return Err(Error::InvalidAuthorization);
        }
        self.s01_financial_projection = true;
        Ok(())
    }

    /// The owning writer has proved that each exact original settled no later
    /// than the completed handover's authenticated shared reference. The
    /// private journal and archive retain the removed working records.
    pub fn retire_checkpointed_financial_facts(&mut self, ids: &[Id]) -> Result<()> {
        if !self.s01_financial_projection
            || self.handover_count == 0
            || self
                .handover
                .as_ref()
                .is_some_and(|cut| cut.released.is_none())
            || self.halted
            || self.learned.halted
        {
            return Err(Error::InvalidState);
        }
        let retiring: BTreeSet<Id> = ids.iter().copied().collect();
        if retiring.len() != ids.len() {
            return Err(Error::InvalidState);
        }
        for binding in self.conditional.values().chain(&self.learned.conditional) {
            if retiring.contains(&binding.target)
                || retiring.contains(&binding.contribution)
                || retiring.contains(&binding.statement_id()?)
            {
                return Err(Error::InvalidState);
            }
        }
        for tx in &retiring {
            let fact = self.facts.get(tx).ok_or(Error::InvalidState)?;
            if !self.checkpoint_tx.contains(tx)
                || fact
                    .nullifiers
                    .iter()
                    .any(|nf| self.checkpoint_spends.get(nf) != Some(tx))
                || fact
                    .authority
                    .is_some_and(|scope| self.authority_checkpoint_owner.get(&scope) != Some(tx))
            {
                return Err(Error::InvalidState);
            }
        }
        for tx in &retiring {
            let fact = self.facts.remove(tx).expect("validated settled fact");
            self.handover_originated.remove(tx);
            self.reserved.remove(tx);
            self.published.remove(tx);
            for phase in [Phase::Reserve, Phase::Publish] {
                self.signing_authorities.remove(&(phase, *tx));
                self.retained_originated_intents.remove(&(phase, *tx));
            }
            for map in [
                &mut self.reserve_history,
                &mut self.active_reservations,
                &mut self.publication_owner,
                &mut self.finalized_owner,
                &mut self.certified_owner,
            ] {
                for nf in &fact.nullifiers {
                    if map.get(nf) == Some(tx) {
                        map.remove(nf);
                    }
                }
            }
            if let Some(claim) = fact.authority {
                for map in [
                    &mut self.authority_reserve_history,
                    &mut self.authority_active_reservations,
                    &mut self.authority_publication_owner,
                    &mut self.authority_finalized_owner,
                    &mut self.authority_certified_owner,
                ] {
                    if map.get(&claim) == Some(tx) {
                        map.remove(&claim);
                    }
                }
                let pending = claim.pending_identity();
                if self.authority_pending.get(&pending) == Some(tx) {
                    self.authority_pending.remove(&pending);
                }
            }
        }
        self.learned
            .facts
            .retain(|fact| !retiring.contains(&fact.tx));
        self.learned
            .restrictions
            .retain(|restriction| !retiring.contains(&restriction.owner));
        self.learned
            .intents
            .retain(|intent| !retiring.contains(&intent.tx));
        self.continuations = self
            .continuations
            .iter()
            .filter(|(_, tx, _)| !retiring.contains(tx))
            .copied()
            .collect();
        self.retain_working_authority_snapshots();
        Ok(())
    }
    /// The private writer provision selects only local fact headroom within
    /// the signed B03 envelope.
    pub fn installed_local_payment_limit(&self) -> usize {
        if self.a8_local_financial_facts {
            return crate::pndr_dpos_b10_a8_binding::LOCAL_FINANCIAL_FACTS;
        }
        self.b04_local_capacity.as_ref().map_or_else(
            || {
                self.handover_capacity
                    .map_or(0, Capacity::max_local_payments)
            },
            |extension| extension.local_payment_limit(),
        )
    }
    pub fn install_b04_local_capacity(
        &mut self,
        extension: crate::pndr_dpos_b04_capacity::VerifiedB04LocalCapacity,
        genesis: Id,
    ) -> Result<()> {
        if let Some(old) = self.b04_local_capacity.as_ref() {
            return if old == &extension {
                Ok(())
            } else {
                Err(Error::InvalidAuthorization)
            };
        }
        if self.handover_capacity != Some(Capacity::DposB03Local)
            || self.operational_extension.is_some()
            || self.a8_local_financial_facts
            || self.halted
            || !self.financial_ready()
            || self.pending_handover_transition().is_some()
            || extension.context() != self.context
            || extension.genesis() != genesis
        {
            return Err(Error::InvalidAuthorization);
        }
        self.b04_local_capacity = Some(extension);
        Ok(())
    }
    pub fn handover_capacity(&self) -> Option<Capacity> {
        self.handover_capacity
    }
    fn require_handover_capacity(&self, selected: Capacity) -> Result<()> {
        if self.handover_capacity != Some(selected) {
            return Err(Error::InvalidState);
        }
        Ok(())
    }
    pub fn financial_authority_tag(&self) -> Option<AuthorityTag> {
        self.financial_authority
    }
    /// An unfinished cut remains pinned even when native authority advances.
    pub fn pending_handover_transition(&self) -> Option<&Transition> {
        self.handover
            .as_ref()
            .filter(|handover| handover.released.is_none())
            .map(|handover| &handover.transition)
    }
    /// Only the authenticated B03 checkpoint owner may select this refusal
    /// state when native authority has no usable financial mapping/quorum.
    /// Replay of that same checkpoint reconstructs it; no history is reset.
    pub fn suspend_financial_authority_with_capacity(&mut self, capacity: Capacity) -> Result<()> {
        self.require_handover_capacity(capacity)?;
        if !capacity.stable_slots() {
            return Err(Error::InvalidAuthorization);
        }
        self.financial_suspended = true;
        Ok(())
    }
    pub fn financial_authority_suspended(&self) -> bool {
        self.financial_suspended
    }
    pub fn financial_ready(&self) -> bool {
        if self.financial_suspended {
            return false;
        }
        self.handover_capacity.is_none()
            || (self.financial_authority == self.authority
                && self.handover.as_ref().is_none_or(|h| {
                    h.released.is_some() && h.transition.target.contains_signer(h.signer)
                }))
    }
    pub(super) fn financial_request(
        &self,
        payment: &PaymentFacts,
        prepaid_completion: bool,
    ) -> Result<()> {
        // The common caller authenticates the exact persisted completion
        // source and its reserved capacity. A funded completion may also carry
        // liquid CEC inputs/change; the former zero-funded shape filter would
        // reject that genuine union. PaymentFacts::check still owns the single
        // three-input/seven-output bound for every operation.
        if prepaid_completion && self.handover_capacity.is_none() {
            return Err(Error::InvalidState);
        }
        if !self.financial_ready() {
            return Err(Error::RecoveryGuarded);
        }
        if self.handover_capacity.is_some() {
            let carried = self.learned.facts.iter().any(|old| old == payment);
            if !carried
                && !self.handover_originated.contains(&payment.tx)
                && (self.handover_originated.len() >= self.installed_local_payment_limit()
                    || (!prepaid_completion && self.remaining_handover_allowance()? == 0))
            {
                return Err(Error::CapacityExhausted);
            }
            let mut all = self
                .handover_projection()?
                .facts
                .into_iter()
                .map(|p| p.tx)
                .collect::<BTreeSet<_>>();
            all.insert(payment.tx);
            if all.len() > self.handover_capacity.unwrap().max_payments() {
                return Err(Error::CapacityExhausted);
            }
        }
        Ok(())
    }
    /// Read-only admission guard for already funded future completion facts.
    /// Call on the prospective local state after an optional operation. The
    /// caller supplies its authenticated remaining-obligation count; this does
    /// not invent mutable reservations or enlarge either H01 fact limit.
    pub fn check_financial_completion_headroom(
        &self,
        local_remaining: usize,
        global_remaining: usize,
    ) -> Result<()> {
        if self.handover_capacity.is_none() {
            return Err(Error::InvalidState);
        }
        let local = self
            .handover_originated
            .len()
            .checked_add(local_remaining)
            .ok_or(Error::CapacityExhausted)?;
        let carried = self
            .handover_projection()?
            .facts
            .len()
            .checked_add(global_remaining)
            .ok_or(Error::CapacityExhausted)?;
        if local > self.installed_local_payment_limit()
            || carried > self.handover_capacity.unwrap().max_payments()
        {
            return Err(Error::CapacityExhausted);
        }
        Ok(())
    }
    pub(super) fn record_handover_origin(&mut self, payment: &PaymentFacts) {
        if self.handover_capacity.is_some() && !self.learned.facts.iter().any(|old| old == payment)
        {
            self.handover_originated.insert(payment.tx);
        }
    }
    /// Every original or continuing local vote and every learned restriction is
    /// represented. Common terminal state comes from the shared reference, not a
    /// peer's claim that a transaction has terminated.
    pub fn handover_projection(&self) -> Result<SafetyProjection> {
        let mut needed = self
            .signing_authorities
            .keys()
            .map(|(_, tx)| *tx)
            .collect::<BTreeSet<_>>();
        needed.extend(self.continuations.iter().map(|(_, tx, _)| *tx));
        needed.extend(self.learned.facts.iter().map(|p| p.tx));
        for map in [&self.certified_owner, &self.finalized_owner] {
            needed.extend(
                map.values()
                    .filter(|tx| !self.checkpoint_tx.contains(*tx))
                    .copied(),
            );
        }
        for map in [
            &self.authority_certified_owner,
            &self.authority_finalized_owner,
        ] {
            needed.extend(
                map.values()
                    .filter(|tx| !self.checkpoint_tx.contains(*tx))
                    .copied(),
            );
        }
        needed.extend(self.authority_pending.values().copied());
        let conditional = self
            .conditional
            .values()
            .copied()
            .chain(self.learned.conditional.iter().copied())
            .collect::<BTreeSet<_>>();
        for binding in &conditional {
            needed.remove(&binding.statement_id()?);
            needed.insert(binding.target);
            needed.insert(binding.contribution);
        }
        let mut facts = BTreeMap::new();
        for tx in &needed {
            if let Some(p) = self.facts.get(tx) {
                facts.insert(*tx, p.clone());
            }
        }
        for p in &self.learned.facts {
            if facts.insert(p.tx, p.clone()).is_some_and(|old| old != *p) {
                return Err(Error::InvalidState);
            }
        }
        let mut restrictions = self
            .learned
            .restrictions
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        for (kind, map) in [
            (handover::RESERVE, &self.reserve_history),
            (handover::ACTIVE_RESERVE, &self.active_reservations),
            (handover::PUBLICATION, &self.publication_owner),
            (handover::FINALIZED, &self.finalized_owner),
            (handover::CERTIFIED, &self.certified_owner),
            (handover::CHECKPOINT, &self.checkpoint_spends),
        ] {
            for (scope, owner) in map {
                if needed.contains(owner) {
                    restrictions.insert(Restriction {
                        kind,
                        scope: Scope::Nullifier(*scope),
                        owner: *owner,
                    });
                }
            }
        }
        for (kind, map) in [
            (handover::RESERVE, &self.authority_reserve_history),
            (
                handover::ACTIVE_RESERVE,
                &self.authority_active_reservations,
            ),
            (handover::PUBLICATION, &self.authority_publication_owner),
            (handover::FINALIZED, &self.authority_finalized_owner),
            (handover::CERTIFIED, &self.authority_certified_owner),
            (handover::CHECKPOINT, &self.authority_checkpoint_owner),
        ] {
            for (scope, owner) in map {
                if needed.contains(owner) {
                    restrictions.insert(Restriction {
                        kind,
                        scope: Scope::Authority(*scope),
                        owner: *owner,
                    });
                }
            }
        }
        for owner in self.authority_pending.values() {
            if let Some(claim) = self.facts.get(owner).and_then(|p| p.authority) {
                restrictions.insert(Restriction {
                    kind: handover::PENDING_AUTHORITY,
                    scope: Scope::Authority(claim),
                    owner: *owner,
                });
            }
        }
        let mut intents = self
            .learned
            .intents
            .iter()
            .cloned()
            .collect::<BTreeSet<_>>();
        for ((phase, tx), tag) in &self.signing_authorities {
            if self.retained_handover_provision.is_some()
                && self.retained_originated_intents.contains(&(*phase, *tx))
            {
                continue;
            }
            if let Some(authority) = tag {
                intents.insert(IntentRecord {
                    phase: *phase,
                    tx: *tx,
                    authority: *authority,
                });
            }
        }
        for (phase, tx, authority) in &self.continuations {
            intents.insert(IntentRecord {
                phase: *phase,
                tx: *tx,
                authority: *authority,
            });
        }
        let value = SafetyProjection {
            facts: facts.into_values().collect(),
            conditional: conditional.into_iter().collect(),
            restrictions: restrictions.into_iter().collect(),
            intents: intents.into_iter().collect(),
            reserve_count: self.reserve_count,
            obligated_leaves: self.obligated_leaves,
            halted: self.halted || self.learned.halted,
        };
        value.check_with_capacity(self.handover_capacity.unwrap_or(Capacity::Legacy))?;
        Ok(value)
    }
    fn check_transition(&self, t: &Transition) -> Result<()> {
        if self.handover_capacity.is_none()
            || t.context != self.context
            || self.authority_snapshots.get(&t.old.tag) != Some(&t.old)
            || self.authority_snapshots.get(&t.target.tag) != Some(&t.target)
        {
            return Err(Error::InvalidRoster);
        }
        t.check_with_capacity(self.handover_capacity.ok_or(Error::InvalidState)?)?;
        Ok(())
    }
    pub fn seal_handover(
        &mut self,
        t: &Transition,
        signer: u32,
        cut: u64,
    ) -> Result<SafetyProjection> {
        self.seal_handover_with_capacity(t, signer, cut, Capacity::Legacy)
    }
    /// The envelope is chosen by the trusted writer. The safety projection's
    /// own bound and the durable seal are independent of report byte capacity.
    pub fn seal_handover_with_capacity(
        &mut self,
        t: &Transition,
        signer: u32,
        cut: u64,
        capacity: Capacity,
    ) -> Result<SafetyProjection> {
        self.require_handover_capacity(capacity)?;
        self.check_transition(t)?;
        if let Some(h) = &self.handover {
            if h.transition == *t && h.signer == signer && h.cut == cut {
                return Ok(h.projection.clone());
            }
            if h.released.is_none() {
                return Err(Error::RecoveryGuarded);
            }
        }
        if Some(t.old.tag) != self.financial_authority
            || t.target.tag.effective_height <= t.old.tag.effective_height
            || !t.old.contains_signer(signer)
            || cut == 0
            || self.remaining_handover_allowance()? == 0
        {
            return Err(Error::InvalidState);
        }
        let projection = self.handover_projection()?;
        self.handover = Some(SealedHandover {
            transition: t.clone(),
            signer,
            cut,
            joined: false,
            projection: projection.clone(),
            installed: None,
            released: None,
        });
        Ok(projection)
    }
    /// Admit an authenticated target-only signer without inventing an old seal.
    /// The durable writer must verify enrollment, custody and complete public
    /// history before journaling this call. This creates no signature or readiness.
    pub fn admit_handover_target_with_capacity(
        &mut self,
        t: &Transition,
        own_signer: u32,
        capacity: Capacity,
    ) -> Result<()> {
        self.require_handover_capacity(capacity)?;
        if !capacity.stable_slots() {
            return Err(Error::InvalidAuthorization);
        }
        self.check_transition(t)?;
        if t.old.contains_signer(own_signer)
            || !t.target.contains_signer(own_signer)
            || self.remaining_handover_allowance()? == 0
        {
            return Err(Error::InvalidState);
        }
        if let Some(h) = &self.handover {
            if h.transition == *t && h.signer == own_signer && h.joined {
                return Ok(());
            }
            if h.released.is_none() {
                return Err(Error::RecoveryGuarded);
            }
        }
        // Only an unused signer may adopt the checked public old authority.
        // Existing private history may never be erased or reconstructed here.
        if self.financial_authority != Some(t.old.tag) {
            // Finite legacy reports carry their complete safety union. V2 wire
            // deltas require the exact checked predecessor prefix even for an
            // unused key; no empty store may adopt an unverified old tip.
            if self.retained_handover_provision.is_some() {
                return Err(Error::RecoveryGuarded);
            }
            if !self.signing_authorities.is_empty()
                || !self.continuations.is_empty()
                || !self.handover_originated.is_empty()
                || self.handover.is_some()
            {
                return Err(Error::InvalidState);
            }
        }
        let projection = self.handover_projection()?;
        self.financial_authority = Some(t.old.tag);
        self.handover = Some(SealedHandover {
            transition: t.clone(),
            signer: own_signer,
            cut: 0,
            joined: true,
            projection,
            installed: None,
            released: None,
        });
        Ok(())
    }
    pub fn install_handover(&mut self, manifest: &Manifest, own_signer: u32) -> Result<()> {
        self.install_handover_with_capacity(manifest, own_signer, Capacity::Legacy)
    }
    pub fn install_handover_with_capacity(
        &mut self,
        manifest: &Manifest,
        own_signer: u32,
        capacity: Capacity,
    ) -> Result<()> {
        self.require_handover_capacity(capacity)?;
        manifest.verify_bound_with_capacity(capacity)?;
        let t = manifest.transition()?;
        self.check_transition(t)?;
        let h = self.handover.as_ref().ok_or(Error::RecoveryGuarded)?;
        if h.transition != *t
            || h.signer != own_signer
            || !t.target.contains_signer(own_signer)
            || if h.joined {
                !capacity.stable_slots() || t.old.contains_signer(own_signer)
            } else {
                manifest
                    .reports
                    .iter()
                    .find(|r| r.signer == own_signer)
                    .is_none_or(|r| r.cut != h.cut || r.projection != h.projection)
            }
        {
            return Err(Error::InvalidState);
        }
        let root = manifest.root_with_capacity(capacity)?;
        if let Some(old) = h.installed {
            return if old == root {
                Ok(())
            } else {
                Err(Error::InvalidState)
            };
        }
        self.import_handover_projection(manifest, capacity)?;
        self.handover.as_mut().unwrap().installed = Some(root);
        Ok(())
    }
    fn import_handover_projection(
        &mut self,
        manifest: &Manifest,
        capacity: Capacity,
    ) -> Result<()> {
        let merged = SafetyProjection::merge_with_capacity(
            [
                self.learned.clone(),
                manifest.projection_with_capacity(capacity)?,
            ],
            capacity,
        )?;
        for i in &merged.intents {
            if !self.authority_history.contains(&i.authority) {
                return Err(Error::InvalidRoster);
            }
        }
        for p in &merged.facts {
            if self.facts.get(&p.tx).is_some_and(|old| old != p) {
                return Err(Error::InvalidState);
            }
        }
        let conditional = merged
            .conditional
            .iter()
            .map(|binding| Ok((binding.statement_id()?, *binding)))
            .collect::<Result<Vec<_>>>()?;
        for p in &merged.facts {
            self.facts.insert(p.tx, p.clone());
        }
        for (statement, binding) in conditional {
            self.conditional.insert(statement, binding);
            self.conditional_slots
                .entry((binding.target, binding.slot))
                .or_insert(statement);
            self.conditional_by_contribution
                .entry(binding.contribution)
                .or_insert(statement);
        }
        self.learned = merged;
        Ok(())
    }
    /// Learn one checked public completed interval in intact unused custody.
    /// The signer must be absent from BOTH active rosters: a report or ACK by
    /// this key requires its original private seal/install history instead.
    /// This is not a replacement for a missing private Guard prefix.
    pub fn import_retained_handover_history(
        &mut self,
        completion: &Completion,
        own_signer: u32,
    ) -> Result<()> {
        let (generation, end) = self
            .retained_handover_provision
            .ok_or(Error::InvalidState)?;
        let capacity = self.handover_capacity.ok_or(Error::InvalidState)?;
        completion.verify_bound_with_capacity(capacity)?;
        let transition = completion.manifest.transition()?;
        self.check_transition(transition)?;
        if self.handover.is_some()
            || !self.signing_authorities.is_empty()
            || !self.continuations.is_empty()
            || !self.handover_originated.is_empty()
            || transition.old.contains_signer(own_signer)
            || transition.target.contains_signer(own_signer)
            || self.financial_authority != Some(transition.old.tag)
        {
            return Err(Error::RecoveryGuarded);
        }
        let next_end = end.checked_add(1).ok_or(Error::CapacityExhausted)?;
        let root = completion.root_with_capacity(capacity)?;
        self.import_handover_projection(&completion.manifest, capacity)?;
        // Importing a past public cut preserves exactly the already provisioned
        // future allowance; it creates no additional live transition allowance.
        self.retained_handover_provision = Some((generation, next_end));
        self.record_completed_handover(root)?;
        self.financial_authority = Some(transition.target.tag);
        Ok(())
    }
    /// Non-signing catch-up for a retained signer excluded from the target.
    /// Every target ACK remains mandatory. Old active membership requires the
    /// exact own seal; dormant catch-up requires its prior completed excluded cut.
    /// Observation
    /// preserves custody and obligations but cannot authorize target signing.
    pub fn observe_excluded_handover_completion_with_capacity(
        &mut self,
        completion: &Completion,
        own_signer: u32,
        capacity: Capacity,
    ) -> Result<()> {
        self.require_handover_capacity(capacity)?;
        if !capacity.stable_slots() {
            return Err(Error::InvalidAuthorization);
        }
        completion.verify_bound_with_capacity(capacity)?;
        let t = completion.manifest.transition()?;
        self.check_transition(t)?;
        let h = self.handover.as_ref().ok_or(Error::RecoveryGuarded)?;
        if h.signer != own_signer || t.target.contains_signer(own_signer) {
            return Err(Error::InvalidState);
        }
        let root = completion.manifest.root_with_capacity(capacity)?;
        let done = completion.root_with_capacity(capacity)?;
        if h.transition == *t && h.released.is_some() {
            return if h.released == Some(done) && h.installed == Some(root) {
                Ok(())
            } else {
                Err(Error::InvalidState)
            };
        }
        let old_member = t.old.contains_signer(own_signer);
        if old_member {
            if h.transition != *t
                || h.joined
                || completion
                    .manifest
                    .reports
                    .iter()
                    .find(|r| r.signer == own_signer)
                    .is_none_or(|r| r.cut != h.cut || r.projection != h.projection)
            {
                return Err(Error::InvalidState);
            }
        } else {
            // A continuously dormant signer has no report in this cut. Its
            // intact previous completed excluded cut is required instead; no
            // public replay or unsealed new store can manufacture that history.
            if h.released.is_none()
                || h.transition.target.tag != t.old.tag
                || h.transition.target.contains_signer(own_signer)
                || t.old.members.get(own_signer as usize).map(|m| m.0)
                    != h.transition
                        .target
                        .members
                        .get(own_signer as usize)
                        .map(|m| m.0)
                || t.old.members.get(own_signer as usize).is_none()
            {
                return Err(Error::RecoveryGuarded);
            }
        }
        if self.financial_authority != Some(t.old.tag) {
            return Err(Error::InvalidState);
        }
        if self.remaining_handover_allowance()? == 0 {
            return Err(Error::CapacityExhausted);
        }
        let projection = self.handover_projection()?;
        self.import_handover_projection(&completion.manifest, capacity)?;
        self.financial_authority = Some(t.target.tag);
        self.record_completed_handover(done)?;
        if old_member {
            let h = self.handover.as_mut().unwrap();
            h.installed = Some(root);
            h.released = Some(done);
        } else {
            self.handover = Some(SealedHandover {
                transition: t.clone(),
                signer: own_signer,
                cut: 0,
                joined: true,
                projection,
                installed: Some(root),
                released: Some(done),
            });
        }
        Ok(())
    }
    pub fn release_handover(&mut self, completion: &Completion) -> Result<()> {
        self.release_handover_with_capacity(completion, Capacity::Legacy)
    }
    pub fn release_handover_with_capacity(
        &mut self,
        completion: &Completion,
        capacity: Capacity,
    ) -> Result<()> {
        self.require_handover_capacity(capacity)?;
        completion.verify_bound_with_capacity(capacity)?;
        self.check_transition(completion.manifest.transition()?)?;
        let root = completion.manifest.root_with_capacity(capacity)?;
        let done = completion.root_with_capacity(capacity)?;
        let h = self.handover.as_ref().ok_or(Error::RecoveryGuarded)?;
        if h.transition != *completion.manifest.transition()?
            || h.installed != Some(root)
            || !h.transition.target.contains_signer(h.signer)
        {
            return Err(Error::RecoveryGuarded);
        }
        if let Some(old) = h.released {
            return if old == done {
                Ok(())
            } else {
                Err(Error::InvalidState)
            };
        }
        if Some(h.transition.old.tag) != self.financial_authority {
            return Err(Error::InvalidState);
        }
        if self.remaining_handover_allowance()? == 0 {
            return Err(Error::CapacityExhausted);
        }
        self.financial_authority = Some(h.transition.target.tag);
        self.record_completed_handover(done)?;
        self.handover.as_mut().unwrap().released = Some(done);
        Ok(())
    }
    pub(super) fn check_learned(&self, p: &PaymentFacts, certified: bool) -> Result<()> {
        if self.learned.halted {
            return Err(Error::SafetyHalt);
        }
        if self
            .learned
            .facts
            .iter()
            .any(|old| old.tx == p.tx && old != p)
        {
            return Err(Error::InvalidState);
        }
        for r in &self.learned.restrictions {
            if r.owner == p.tx {
                continue;
            }
            let scope_matches = match r.scope {
                Scope::Nullifier(n) => p.nullifiers.contains(&n),
                Scope::Authority(a) if r.kind == handover::PENDING_AUTHORITY => p
                    .authority
                    .is_some_and(|new| new.pending_identity() == a.pending_identity() && new != a),
                Scope::Authority(a) => p.authority == Some(a),
            };
            if !scope_matches {
                continue;
            }
            let old = self
                .learned
                .facts
                .iter()
                .find(|old| old.tx == r.owner)
                .ok_or(Error::InvalidState)?;
            if self.invalidated(old) || self.conditional_retired(&old.tx) {
                continue;
            }
            if r.kind == handover::PENDING_AUTHORITY
                && (self.checkpoint_tx.contains(&r.owner)
                    || old.authority.is_some_and(|claim| {
                        self.authority_finalized_owner.get(&claim) == Some(&r.owner)
                    }))
            {
                continue;
            }
            match r.kind {
                handover::RESERVE | handover::ACTIVE_RESERVE if certified => {}
                handover::RESERVE | handover::ACTIVE_RESERVE | handover::PENDING_AUTHORITY => {
                    return Err(Error::ReservationConflict);
                }
                _ => return Err(Error::CertifiedConflict),
            }
        }
        Ok(())
    }
    pub fn continue_reserve(&mut self, p: &PaymentFacts) -> Result<Outcome> {
        self.continue_check(p)?;
        let tag = self.authority.ok_or(Error::InvalidRoster)?;
        if self.continuations.contains(&(Phase::Reserve, p.tx, tag)) {
            return Ok(Outcome::ExistingIntent);
        }
        let outcome = self.reserve(p)?;
        if matches!(outcome, Outcome::NewIntent | Outcome::ExistingIntent) {
            self.continuations.insert((Phase::Reserve, p.tx, tag));
        }
        Ok(outcome)
    }
    pub fn continue_publish(
        &mut self,
        p: &PaymentFacts,
        rc: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.continue_check(p)?;
        let tag = self.authority.ok_or(Error::InvalidRoster)?;
        // Verify certificate even for an exact retry; an altered phase dependency
        // cannot inherit an existing continuation decision.
        if !self.certificate_matches(p, rc, Phase::Reserve) {
            return Err(Error::InvalidCertificate);
        }
        if self.continuations.contains(&(Phase::Publish, p.tx, tag)) {
            return Ok(Outcome::ExistingIntent);
        }
        let outcome = self.publish(p, rc)?;
        if matches!(outcome, Outcome::NewIntent | Outcome::ExistingIntent) {
            self.continuations.insert((Phase::Publish, p.tx, tag));
        }
        Ok(outcome)
    }
    fn continue_check(&self, p: &PaymentFacts) -> Result<()> {
        if !self.financial_ready()
            || self.handover.as_ref().is_none_or(|h| h.released.is_none())
            || !self.learned.facts.iter().any(|old| old == p)
        {
            return Err(Error::RecoveryGuarded);
        }
        self.common(p)
    }
    pub fn continue_conditional_publish(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: crate::conditional::ConditionalBinding,
        reserve: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.continue_conditional_publish_with_retained_history(
            target,
            contribution,
            binding,
            reserve,
            None,
        )
    }
    pub fn continue_conditional_publish_with_retained_history(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: crate::conditional::ConditionalBinding,
        reserve: &VerifiedCertificate,
        checked: Option<&OwnerAssertedIntentMembership>,
    ) -> Result<Outcome> {
        self.continue_check(contribution)?;
        if !self.learned.conditional.contains(&binding) {
            return Err(Error::RecoveryGuarded);
        }
        let tag = self.authority.ok_or(Error::InvalidRoster)?;
        let statement = binding.statement_id()?;
        let outcome = self.conditional_publish_with_retained_history(
            target,
            contribution,
            binding,
            reserve,
            checked,
        )?;
        if matches!(outcome, Outcome::NewIntent | Outcome::ExistingIntent) {
            self.continuations
                .insert((Phase::ConditionalPublish, statement, tag));
        }
        Ok(outcome)
    }
    pub fn continuation_permitted(&self, phase: Phase, tx: Id, tag: AuthorityTag) -> bool {
        let payment = if phase == Phase::ConditionalPublish {
            self.conditional
                .get(&tx)
                .and_then(|b| self.facts.get(&b.contribution))
        } else {
            self.facts.get(&tx)
        };
        self.financial_ready()
            && self.authority == Some(tag)
            && self.continuations.contains(&(phase, tx, tag))
            && self.phase_signing_safe(phase, tx)
            && payment.is_some_and(|p| {
                self.check_learned(p, phase == Phase::Publish).is_ok()
                    && !self.checkpoint_tx.contains(&p.tx)
                    && !self.invalidated(p)
            })
    }
}

#[cfg(test)]
mod completion_capacity_tests {
    use super::*;
    use crate::certificate::{Certificate, Roster, Vote};
    use ed25519_dalek::{Signer, SigningKey};

    fn fixture() -> (LocalState, Context, Vec<SigningKey>, Roster) {
        let keys = (31..35)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let roster = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([70, 10, 10, 10])
                .map(|(key, power)| (key.verifying_key().to_bytes(), power))
                .collect::<Vec<_>>(),
            1,
            [9; 32],
        )
        .unwrap();
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state.enable_handover().unwrap();
        (state, context, keys, roster)
    }
    fn facts(index: u16) -> PaymentFacts {
        let mut tx = [0; 32];
        tx[0] = 11;
        tx[1..3].copy_from_slice(&index.to_le_bytes());
        let mut identity = tx;
        identity[0] = 12;
        PaymentFacts {
            tx,
            nullifiers: vec![],
            output_count: 0,
            authority: Some(AuthorityClaim::Entitlement { identity }),
        }
    }
    fn reserve_certificate(
        context: Context,
        keys: &[SigningKey],
        roster: &Roster,
        payment: &PaymentFacts,
    ) -> VerifiedCertificate {
        let vote = Vote {
            phase: Phase::Reserve,
            tx: payment.tx,
            signer: 0,
            signature: keys[0]
                .sign(&roster.statement(&context, Phase::Reserve, payment.tx))
                .to_bytes(),
        };
        Certificate::collect(&context, roster, Phase::Reserve, payment.tx, &[vote])
            .unwrap()
            .verify(&context, roster)
            .unwrap()
    }
    #[test]
    fn s08_operational_allowance_preserves_legacy_capacity_and_refuses_fifteenth() {
        use crate::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let permit =
            VerifiedOperationalExtension::verify(&approved_permit_bytes().unwrap()).unwrap();
        let (_, _, keys, roster) = fixture();
        let original = permit.original_context();
        let context = Context {
            network: original.network,
            config: original.config,
            profile: original.profile,
        };
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state.enable_handover().unwrap();
        assert!(
            state
                .install_operational_extension(permit.clone(), original.genesis)
                .is_err()
        );
        state.handover_count = 8;
        let mut crossed = state.clone();
        assert!(
            crossed
                .install_operational_extension(permit.clone(), [2; 32])
                .is_err()
        );
        state
            .install_operational_extension(permit.clone(), original.genesis)
            .unwrap();
        state
            .install_operational_extension(permit.clone(), original.genesis)
            .unwrap();
        assert_eq!(state.handover_capacity(), Some(Capacity::Legacy));
        assert_eq!(state.installed_transition_allowance(), 14);
        // COMPONENT: seed the retained count with fresh fixture keys; no r2
        // signing history or real activation is claimed by this limit test.
        let target = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([10, 70, 10, 10])
                .map(|(key, power)| (key.verifying_key().to_bytes(), power))
                .collect::<Vec<_>>(),
            2,
            [10; 32],
        )
        .unwrap();
        let transition = Transition::new(context, &roster, &target, [14; 32]).unwrap();
        let mut ninth = state.clone();
        ninth.transition_authority(&target).unwrap();
        let projection = ninth
            .seal_handover_with_capacity(&transition, 0, 1, Capacity::Legacy)
            .unwrap();
        let mut report = handover::Report {
            transition: transition.clone(),
            signer: 0,
            cut: 1,
            projection,
            dependencies: vec![],
            signature: [0; 64],
        };
        report.signature = keys[0]
            .sign(&report.statement_with_capacity(Capacity::Legacy).unwrap())
            .to_bytes();
        let raw = report.encode_with_capacity(Capacity::Legacy).unwrap();
        let decoded = handover::Report::decode_with_capacity(&raw, Capacity::Legacy).unwrap();
        decoded
            .verify_with_capacity(&roster, &target, Capacity::Legacy)
            .unwrap();
        let mut fifteenth = state.clone();
        fifteenth.handover_count = 14;
        fifteenth.transition_authority(&target).unwrap();
        assert_eq!(
            fifteenth.seal_handover_with_capacity(&transition, 0, 1, Capacity::Legacy),
            Err(Error::InvalidState)
        );
        state.handover_count = 13;
        assert_eq!(state.reserve(&facts(940)), Ok(Outcome::NewIntent));
        state.handover_count = 14;
        assert_eq!(state.reserve(&facts(941)), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve(&facts(940)), Ok(Outcome::ExistingIntent));
    }

    #[test]
    fn b04_installed_twenty_preserves_original_sixteen_facts_and_global_envelope() {
        let (_, context, _keys, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        let genesis = [91; 32];
        let extension = crate::pndr_dpos_b04_capacity::test_extension(context, genesis);
        for index in 1..=16 {
            state.reserve(&facts(700 + index)).unwrap();
        }
        let prior = state.handover_projection().unwrap();
        assert_eq!(state.installed_local_payment_limit(), 16);
        assert_eq!(state.reserve(&facts(717)), Err(Error::CapacityExhausted));
        let mut crossed = state.clone();
        assert!(
            crossed
                .install_b04_local_capacity(extension.clone(), [92; 32])
                .is_err()
        );
        state
            .install_b04_local_capacity(extension.clone(), genesis)
            .unwrap();
        state
            .install_b04_local_capacity(extension, genesis)
            .unwrap();
        assert_eq!(state.handover_projection().unwrap(), prior);
        assert_eq!(state.installed_local_payment_limit(), 20);
        assert_eq!(state.handover_capacity(), Some(Capacity::DposB03Local));
        assert_eq!(state.installed_transition_allowance(), 8);
        for index in 17..=20 {
            state.reserve(&facts(700 + index)).unwrap();
        }
        assert_eq!(state.reserve(&facts(721)), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve(&facts(701)), Ok(Outcome::ExistingIntent));
        assert!(state.check_financial_completion_headroom(0, 0).is_ok());
        assert_eq!(
            state.check_financial_completion_headroom(1, 0),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(Capacity::DposB03Local.max_payments(), 512);
    }
    #[test]
    fn selected_a8_provisions_exactly_nineteen_private_facts() {
        let (_, context, _keys, roster) = fixture();
        let mut baseline = LocalState::new(context, 0, &roster).unwrap();
        baseline
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        assert_eq!(
            baseline.enable_a8_local_financial_facts(),
            Err(Error::InvalidAuthorization)
        );
        baseline.enable_retained_handover_intervals().unwrap();
        let mut selected = baseline.clone();
        selected.enable_a8_local_financial_facts().unwrap();
        for index in 1..=5 {
            assert_eq!(
                baseline.reserve(&facts(710 + index)),
                Ok(Outcome::NewIntent)
            );
            assert_eq!(
                selected.reserve(&facts(710 + index)),
                Ok(Outcome::NewIntent)
            );
        }
        assert_eq!(
            baseline.handover_projection(),
            selected.handover_projection()
        );
        assert_eq!(
            baseline.enable_a8_local_financial_facts(),
            Err(Error::InvalidAuthorization)
        );
        assert_eq!(
            baseline.check_financial_completion_headroom(12, 12),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(selected.check_financial_completion_headroom(12, 12), Ok(()));
        for index in 6..=7 {
            assert_eq!(
                selected.reserve(&facts(710 + index)),
                Ok(Outcome::NewIntent)
            );
        }
        assert_eq!(selected.installed_local_payment_limit(), 19);
        assert_eq!(selected.remaining_handover_allowance(), Ok(8));
        assert_eq!(
            selected.check_financial_completion_headroom(12, 505),
            Ok(())
        );
        assert_eq!(
            selected.check_financial_completion_headroom(13, 505),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(
            selected.check_financial_completion_headroom(12, 506),
            Err(Error::CapacityExhausted)
        );
    }

    #[test]
    fn s01_settled_projection_reuses_capacity_without_dropping_an_unsettled_fact() {
        let (_, context, _, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        state.enable_retained_handover_intervals().unwrap();
        state.enable_a8_local_financial_facts().unwrap();
        let mut historical = state.clone();
        state.enable_s01_financial_projection().unwrap();
        let payments = (1..=19).map(facts).collect::<Vec<_>>();
        let settled = &payments[..18];
        let retired = settled.iter().map(|p| p.tx).collect::<Vec<_>>();
        for projection in [&mut state, &mut historical] {
            for fact in &payments {
                assert_eq!(projection.reserve(fact), Ok(Outcome::NewIntent));
            }
            assert_eq!(
                projection.reserve(&facts(20)),
                Err(Error::CapacityExhausted)
            );
            projection.checkpoint(settled).unwrap();
        }
        let before_cut = state.clone();
        assert_eq!(
            state.retire_checkpointed_financial_facts(&retired),
            Err(Error::InvalidState)
        );
        assert_eq!(state, before_cut);
        // This is projection-level DATA. The writer owns signed completion
        // verification and the exact original's position at its common cut.
        for projection in [&mut state, &mut historical] {
            projection.record_completed_handover([91; 32]).unwrap();
        }
        assert_eq!(
            historical.retire_checkpointed_financial_facts(&retired),
            Err(Error::InvalidState)
        );
        let before_refusal = state.clone();
        let mixed = payments.iter().map(|p| p.tx).collect::<Vec<_>>();
        assert_eq!(
            state.retire_checkpointed_financial_facts(&mixed),
            Err(Error::InvalidState)
        );
        assert_eq!(state, before_refusal);
        state.retire_checkpointed_financial_facts(&retired).unwrap();
        assert_eq!(state.reserve_count, before_refusal.reserve_count);
        assert_eq!(state.obligated_leaves, before_refusal.obligated_leaves);
        assert_eq!(
            state.handover_projection().unwrap().payment_facts(),
            &payments[18..]
        );
        assert!(!state.signing_permitted(Phase::Reserve, retired[0]));
        assert_eq!(state.reserve(&payments[18]), Ok(Outcome::ExistingIntent));
        assert_eq!(
            state.reserve(&payments[0]),
            Ok(Outcome::AlreadyCheckpointed)
        );
        for index in 20..=37 {
            assert_eq!(state.reserve(&facts(index)), Ok(Outcome::NewIntent));
        }
        assert_eq!(state.reserve(&facts(38)), Err(Error::CapacityExhausted));
    }

    #[test]
    fn settled_ordinary_projection_retires_without_removing_conditional_evidence() {
        let (_, context, keys, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        state.enable_retained_handover_intervals().unwrap();
        state.enable_a8_local_financial_facts().unwrap();
        state.enable_s01_financial_projection().unwrap();

        let note = |id, nullifier| PaymentFacts {
            nullifiers: vec![[nullifier; 32]],
            output_count: 1,
            authority: None,
            ..facts(id)
        };
        let target = note(1, 21);
        let collected = note(2, 22);
        let omitted = note(3, 23);
        let reuse = note(4, 23);
        let reserve = reserve_certificate(context, &keys, &roster, &target);
        let binding = |contribution: &PaymentFacts, slot| crate::conditional::ConditionalBinding {
            context: [41; 32],
            target: target.tx,
            contribution: contribution.tx,
            exclusion: [42; 32],
            slot,
        };
        let collected_binding = binding(&collected, 0);
        let omitted_binding = binding(&omitted, 1);
        state.reserve(&target).unwrap();
        state
            .conditional_publish(&target, &collected, collected_binding, &reserve)
            .unwrap();
        state
            .conditional_publish(&target, &omitted, omitted_binding, &reserve)
            .unwrap();
        state.checkpoint(&[target.clone(), collected.clone()]).unwrap();
        assert!(state.conditional_retired(&omitted.tx));
        state.reserve(&reuse).unwrap();
        state.checkpoint(std::slice::from_ref(&reuse)).unwrap();

        // Projection-level DATA. The owning writer authenticates the actual
        // completion, archive row, and exact inclusion at the shared cut.
        state.learned = state.handover_projection().unwrap();
        state.record_completed_handover([91; 32]).unwrap();
        let before_retirement = state.clone();
        for protected in [target.tx, collected.tx, omitted.tx] {
            assert_eq!(
                state.retire_checkpointed_financial_facts(&[reuse.tx, protected]),
                Err(Error::InvalidState)
            );
            assert_eq!(state, before_retirement);
        }
        state.retire_checkpointed_financial_facts(&[reuse.tx]).unwrap();

        let kept = state.handover_projection().unwrap();
        assert_eq!(kept.conditional, before_retirement.handover_projection().unwrap().conditional);
        assert_eq!(kept.payment_facts(), &[target.clone(), collected, omitted.clone()]);
        assert!(state.target_terminal(&target.tx));
        assert!(state.conditional_retired(&omitted.tx));
        assert!(!state.signing_permitted(
            Phase::ConditionalPublish,
            omitted_binding.statement_id().unwrap()
        ));
        assert_eq!(state.checkpoint_spends().get(&reuse.nullifiers[0]), Some(&reuse.tx));
        assert_eq!(state.reserve(&reuse), Ok(Outcome::AlreadyCheckpointed));
    }

    #[test]
    fn b08_capacity_is_fresh_finite_and_does_not_inherit_b04() {
        let (_, context, _keys, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB08Local)
            .unwrap();
        assert_eq!(state.installed_transition_allowance(), 16);
        assert_eq!(state.installed_local_payment_limit(), 16);
        assert_eq!(
            state.enable_handover_with_capacity(Capacity::DposB03Local),
            Err(Error::InvalidState)
        );
        let genesis = [91; 32];
        assert!(
            state
                .install_b04_local_capacity(
                    crate::pndr_dpos_b04_capacity::test_extension(context, genesis),
                    genesis
                )
                .is_err()
        );
        state.handover_count = 8;
        assert_eq!(state.reserve(&facts(901)), Ok(Outcome::NewIntent));
        state.handover_count = 16;
        assert_eq!(state.reserve(&facts(902)), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve(&facts(901)), Ok(Outcome::ExistingIntent));
        assert_eq!(Capacity::DposB03Local.max_transitions(), 8);
    }
    #[test]
    fn selected_s06_is_immutable_and_fresh_admission_uses_fifty() {
        let (legacy, context, _keys, roster) = fixture();
        let mut selected = LocalState::new(context, 0, &roster).unwrap();
        selected
            .enable_handover_with_capacity(Capacity::DposS06Local)
            .unwrap();
        selected
            .enable_handover_with_capacity(Capacity::DposS06Local)
            .unwrap();
        assert_eq!(selected.handover_capacity(), Some(Capacity::DposS06Local));
        assert_eq!(selected.enable_handover(), Err(Error::InvalidState));
        let mut wrong = legacy;
        assert_eq!(
            wrong.enable_handover_with_capacity(Capacity::DposS06Local),
            Err(Error::InvalidState)
        );
        let mut late = LocalState::new(context, 0, &roster).unwrap();
        late.reserve(&facts(900)).unwrap();
        assert_eq!(
            late.enable_handover_with_capacity(Capacity::DposS06Local),
            Err(Error::InvalidState)
        );
        selected.handover_count = handover::MAX_TRANSITIONS as u64;
        assert_eq!(selected.reserve(&facts(901)), Ok(Outcome::NewIntent));
        selected.handover_count = Capacity::DposS06Local.max_transitions() as u64;
        assert_eq!(selected.reserve(&facts(902)), Err(Error::CapacityExhausted));
        assert_eq!(selected.reserve(&facts(901)), Ok(Outcome::ExistingIntent));
        // Prepaid completion rules and their existing refusal tests are unchanged.
        assert_eq!(
            selected.reserve_completion(&facts(903)),
            Ok(Outcome::NewIntent)
        );
    }

    #[test]
    fn s06_p3_prepaid_claim_nullifier_keeps_certificate_exclusion_and_leaf_budget() {
        let (mut state, context, keys, roster) = fixture();
        state.handover_count = handover::MAX_TRANSITIONS as u64;
        let mut payment = facts(800);
        payment.authority = None;
        payment.nullifiers = vec![[80; 32]];
        payment.output_count = 1;
        let before = state.obligated_leaves;
        assert_eq!(state.reserve(&payment), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve_completion(&payment), Ok(Outcome::NewIntent));
        assert_eq!(state.obligated_leaves, before + 1);
        assert_eq!(
            state.reserve_completion(&payment),
            Ok(Outcome::ExistingIntent)
        );
        assert_eq!(state.obligated_leaves, before + 1);
        let rc = reserve_certificate(context, &keys, &roster, &payment);
        assert!(state.has_reservation(&payment.tx));
        let mut publish_only = fixture().0;
        let leaf_before = publish_only.obligated_leaves();
        publish_only.publish_completion(&payment, &rc).unwrap();
        assert!(!publish_only.has_reservation(&payment.tx));
        assert_eq!(publish_only.obligated_leaves(), leaf_before);
        assert_eq!(
            state.publish_completion(&payment, &rc),
            Ok(Outcome::NewIntent)
        );
        let mut conflict = payment.clone();
        conflict.tx = [81; 32];
        assert_eq!(
            state.reserve_completion(&conflict),
            Err(Error::CertifiedConflict)
        );
        let mut bad = payment.clone();
        bad.output_count = 2;
        assert_eq!(state.reserve_completion(&bad), Err(Error::InvalidState));
        bad = payment.clone();
        bad.nullifiers.extend([[82; 32], [83; 32]]);
        assert_eq!(state.reserve_completion(&bad), Err(Error::InvalidState));
        let mut exhausted = fixture().0;
        exhausted.budget = 0;
        assert_eq!(
            exhausted.reserve_completion(&payment),
            Err(Error::CapacityExhausted)
        );
    }
    #[test]
    fn s06_p4_prepaid_merge_excludes_both_inputs_and_keeps_one_native_obligation() {
        let (mut state, context, keys, roster) = fixture();
        state.handover_count = handover::MAX_TRANSITIONS as u64;
        let mut merge = facts(810);
        merge.authority = None;
        merge.nullifiers = vec![[90; 32], [91; 32]];
        merge.output_count = 1;
        assert_eq!(state.reserve(&merge), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve_completion(&merge), Ok(Outcome::NewIntent));
        assert_eq!(state.obligated_leaves(), 1);
        assert_eq!(
            state.reserve_completion(&merge),
            Ok(Outcome::ExistingIntent)
        );
        assert_eq!(state.obligated_leaves(), 1);
        for (index, input) in merge.nullifiers.iter().enumerate() {
            let mut conflict = merge.clone();
            conflict.tx = [100 + index as u8; 32];
            conflict.nullifiers = vec![*input];
            assert_eq!(
                state.reserve_completion(&conflict),
                Err(Error::ReservationConflict)
            );
        }
        let rc = reserve_certificate(context, &keys, &roster, &merge);
        state.publish_completion(&merge, &rc).unwrap();
        for (index, input) in merge.nullifiers.iter().enumerate() {
            let mut conflict = merge.clone();
            conflict.tx = [110 + index as u8; 32];
            conflict.nullifiers = vec![*input];
            assert_eq!(
                state.reserve_completion(&conflict),
                Err(Error::CertifiedConflict)
            );
        }
        let mut publish_only = fixture().0;
        publish_only.publish_completion(&merge, &rc).unwrap();
        assert!(!publish_only.has_reservation(&merge.tx));
        assert_eq!(publish_only.obligated_leaves(), 0);
        let mut insufficient = fixture().0;
        insufficient.budget = 0;
        assert_eq!(
            insufficient.reserve_completion(&merge),
            Err(Error::CapacityExhausted)
        );
    }
    #[test]
    fn prepaid_completion_after_eighth_transition_keeps_conflicts_readiness_and_local_cap() {
        let (mut state, context, keys, roster) = fixture();
        // Constructed transition-boundary counter. This is a protocol component,
        // not eight newly executed store handovers or genuine ledger operations.
        state.handover_count = handover::MAX_TRANSITIONS as u64;
        let payment = facts(1);
        assert_eq!(state.reserve(&payment), Err(Error::CapacityExhausted));
        assert_eq!(state.reserve_completion(&payment), Ok(Outcome::NewIntent));
        assert_eq!(
            state.reserve_completion(&payment),
            Ok(Outcome::ExistingIntent)
        );
        assert!(state.signing_permitted(Phase::Reserve, payment.tx));
        let rc = reserve_certificate(context, &keys, &roster, &payment);
        assert_eq!(
            state.publish_completion(&payment, &rc),
            Ok(Outcome::NewIntent)
        );
        assert_eq!(
            state.publish_completion(&payment, &rc),
            Ok(Outcome::ExistingIntent)
        );
        assert!(state.signing_permitted(Phase::Publish, payment.tx));
        let mut conflict = facts(2);
        conflict.authority = payment.authority;
        assert_eq!(
            state.reserve_completion(&conflict),
            Err(Error::CertifiedConflict)
        );
        let mut uncertified = fixture().0;
        uncertified.handover_count = handover::MAX_TRANSITIONS as u64;
        uncertified.reserve_completion(&payment).unwrap();
        assert_eq!(
            uncertified.reserve_completion(&conflict),
            Err(Error::ReservationConflict)
        );
        let mut changed = payment.clone();
        changed.authority = facts(3).authority;
        assert_eq!(state.reserve_completion(&changed), Err(Error::InvalidState));
        assert!(state.check_financial_completion_headroom(63, 255).is_ok());
        assert_eq!(
            state.check_financial_completion_headroom(64, 255),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(
            state.check_financial_completion_headroom(63, 256),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(
            state.check_financial_completion_headroom(usize::MAX, 0),
            Err(Error::CapacityExhausted)
        );
        let mut bad = payment.clone();
        bad.output_count = 1;
        assert_eq!(state.reserve_completion(&bad), Err(Error::InvalidState));
        bad = payment.clone();
        bad.nullifiers = vec![[7; 32]];
        assert_eq!(state.reserve_completion(&bad), Err(Error::InvalidState));
        bad = payment.clone();
        bad.authority = Some(AuthorityClaim::Issuer {
            asset: [8; 32],
            nonce: 0,
        });
        assert_eq!(state.reserve_completion(&bad), Err(Error::InvalidState));
        let mut guarded = state.clone();
        let target = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([10, 70, 10, 10])
                .map(|(key, power)| (key.verifying_key().to_bytes(), power))
                .collect::<Vec<_>>(),
            2,
            [10; 32],
        )
        .unwrap();
        guarded.transition_authority(&target).unwrap();
        assert_eq!(
            guarded.reserve_completion(&facts(4)),
            Err(Error::RecoveryGuarded)
        );
        assert_eq!(
            guarded.publish_completion(&payment, &rc),
            Err(Error::RecoveryGuarded)
        );
        for i in 2..=handover::MAX_LOCAL_PAYMENTS as u16 {
            state.reserve_completion(&facts(i)).unwrap();
        }
        assert_eq!(
            state.handover_originated.len(),
            handover::MAX_LOCAL_PAYMENTS
        );
        assert_eq!(
            state.reserve_completion(&facts(65)),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(
            state.reserve_completion(&payment),
            Ok(Outcome::ExistingIntent)
        );
        assert_eq!(state.check_financial_completion_headroom(0, 0), Ok(()));
        assert_eq!(
            state.check_financial_completion_headroom(1, 0),
            Err(Error::CapacityExhausted)
        );
        println!(
            "P8_CORE_PREPAID_COMPLETION constructed_transition_count=8 optional_refused=true completion_reserve_publish=true unchanged_local_cap=64 genuine_certificate=true conflicts_and_readiness_preserved=true"
        );
    }
    #[test]
    fn prepaid_completion_preserves_global_carried_fact_cap() {
        let (mut state, _, _, _) = fixture();
        state.handover_count = handover::MAX_TRANSITIONS as u64;
        // Constructed authenticated-import projection boundary; no handover
        // signature or ledger-authorization claim is made for these facts.
        state.learned.facts = (1000..1255).map(facts).collect();
        state.learned.facts.sort_by_key(|payment| payment.tx);
        assert_eq!(state.handover_projection().unwrap().facts.len(), 255);
        assert_eq!(state.check_financial_completion_headroom(64, 1), Ok(()));
        assert_eq!(
            state.check_financial_completion_headroom(64, 2),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(
            state.reserve_completion(&facts(500)),
            Ok(Outcome::NewIntent)
        );
        assert_eq!(
            state.handover_projection().unwrap().facts.len(),
            handover::MAX_PAYMENTS
        );
        assert_eq!(
            state.reserve_completion(&facts(501)),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(state.check_financial_completion_headroom(63, 0), Ok(()));
        assert_eq!(
            state.check_financial_completion_headroom(63, 1),
            Err(Error::CapacityExhausted)
        );
        // Existing carried operations keep their ordinary continuation allowance.
        assert_eq!(state.reserve(&facts(1000)), Ok(Outcome::NewIntent));
        assert_eq!(state.handover_originated.len(), 1);
        println!(
            "P8_CORE_PREPAID_HEADROOM constructed_imported_facts=255 completion_admitted_at256=true cap257_refused=true local_global_headroom_independent=true"
        );
    }
    #[test]
    fn retained_point_membership_is_exact_and_expires_with_completed_root() {
        let (_, context, _keys, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        state.enable_retained_handover_intervals().unwrap();
        let tag = roster.authority_tag().unwrap();
        let record = IntentRecord {
            phase: Phase::Reserve,
            tx: [60; 32],
            authority: tag,
        };
        let proof = OwnerAssertedIntentMembership::from_trusted_owner_index(
            context,
            state.handover_completed_root(),
            vec![record.clone()],
        )
        .unwrap();
        assert!(state.imported_intent(record.phase, record.tx, tag, Some(&proof)));
        assert!(!state.imported_intent(Phase::Publish, record.tx, tag, Some(&proof)));
        assert!(!state.imported_intent(record.phase, [61; 32], tag, Some(&proof)));
        state.record_completed_handover([62; 32]).unwrap();
        assert!(!state.imported_intent(record.phase, record.tx, tag, Some(&proof)));
    }
    #[test]
    fn retained_native_checkpoint_projection_keeps_private_facts_and_exact_owner_points() {
        let (_, context, _, roster) = fixture();
        let mut state = LocalState::new(context, 0, &roster).unwrap();
        state
            .enable_handover_with_capacity(Capacity::DposB03Local)
            .unwrap();
        state.enable_retained_handover_intervals().unwrap();
        let native = |index| {
            let mut payment = facts(index);
            payment.nullifiers = vec![payment.tx];
            payment.authority = None;
            payment.output_count = 1;
            payment
        };
        let original = native(4100);
        state.reserve(&original).unwrap();
        for index in 4200..4400 {
            let public = native(index);
            state
                .owner_assert_checkpoint_scope(&[
                    (
                        original.clone(),
                        false,
                        vec![None; original.nullifiers.len()],
                        None,
                    ),
                    (
                        public.clone(),
                        false,
                        vec![None; public.nullifiers.len()],
                        None,
                    ),
                ])
                .unwrap();
            state.checkpoint(&[public]).unwrap();
            assert_eq!(state.facts.len(), 1);
            assert_eq!(state.reserve_count(), 1);
            assert!(state.finalized_owner.is_empty());
        }
        let before = state.clone();
        assert_eq!(
            state.owner_assert_checkpoint_scope(&[]),
            Err(Error::RecoveryGuarded)
        );
        assert_eq!(state, before);
        // The native owner supplies an old exact applied result on demand.
        let public = native(4200);
        state
            .owner_assert_checkpoint_scope(&[
                (
                    original.clone(),
                    false,
                    vec![None; original.nullifiers.len()],
                    None,
                ),
                (
                    public.clone(),
                    true,
                    vec![Some(public.tx); public.nullifiers.len()],
                    None,
                ),
            ])
            .unwrap();
        assert_eq!(state.reserve(&public), Ok(Outcome::AlreadyCheckpointed));
        let mut conflict = public.clone();
        conflict.tx = [99; 32];
        state
            .owner_assert_checkpoint_scope(&[
                (
                    original.clone(),
                    false,
                    vec![None; original.nullifiers.len()],
                    None,
                ),
                (
                    conflict.clone(),
                    false,
                    vec![Some(public.tx); conflict.nullifiers.len()],
                    None,
                ),
            ])
            .unwrap();
        assert_eq!(state.reserve(&conflict), Err(Error::AlreadyCheckpointed));
        assert_eq!(state.reserve(&original), Ok(Outcome::ExistingIntent));
        assert_eq!(state.facts.len(), 1);
    }
}
