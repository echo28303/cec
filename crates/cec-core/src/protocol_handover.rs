use super::*;
use crate::handover::{
    self, Completion, IntentRecord, Manifest, Restriction, SafetyProjection, Scope, Transition,
};
use std::collections::{BTreeMap, BTreeSet};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct SealedHandover {
    transition: Transition,
    signer: u32,
    cut: u64,
    projection: SafetyProjection,
    installed: Option<Id>,
    released: Option<Id>,
}
impl LocalState {
    /// Selected once from the authenticated P4 core-only descriptor, before
    /// any local financial intent. Earlier admitted profiles retain their limits.
    pub fn enable_handover(&mut self) -> Result<()> {
        if self.handover_enabled {
            return Ok(());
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
        if snapshot.members.len() != handover::SIGNERS
            || snapshot.members.iter().any(|(_, power)| *power == 0)
        {
            return Err(Error::InvalidRoster);
        }
        self.handover_enabled = true;
        Ok(())
    }
    pub fn financial_authority_tag(&self) -> Option<AuthorityTag> {
        self.financial_authority
    }
    pub fn financial_ready(&self) -> bool {
        !self.handover_enabled
            || (self.financial_authority == self.authority
                && self.handover.as_ref().is_none_or(|h| h.released.is_some()))
    }
    pub(super) fn financial_request(&self, payment: &PaymentFacts) -> Result<()> {
        if !self.financial_ready() {
            return Err(Error::RecoveryGuarded);
        }
        if self.handover_enabled {
            let carried = self.learned.facts.iter().any(|old| old == payment);
            if !carried
                && !self.handover_originated.contains(&payment.tx)
                && (self.handover_originated.len() >= handover::MAX_LOCAL_PAYMENTS
                    || self.handover_count >= handover::MAX_TRANSITIONS)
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
            if all.len() > handover::MAX_PAYMENTS {
                return Err(Error::CapacityExhausted);
            }
        }
        Ok(())
    }
    pub(super) fn record_handover_origin(&mut self, payment: &PaymentFacts) {
        if self.handover_enabled && !self.learned.facts.iter().any(|old| old == payment) {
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
        for map in [
            &self.certified_owner,
            &self.finalized_owner,
            &self.recovery_owner,
            &self.certified_recovery_owner,
        ] {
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
            (handover::LOCAL_RECOVERY, &self.local_recovery_owner),
            (handover::RECOVERY, &self.recovery_owner),
            (handover::CERTIFIED_RECOVERY, &self.certified_recovery_owner),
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
            restrictions: restrictions.into_iter().collect(),
            intents: intents.into_iter().collect(),
            sealed: self.sealed.iter().copied().collect(),
            reserve_count: self.reserve_count,
            obligated_leaves: self.obligated_leaves,
            recovery_count: self.recovery_count,
            halted: self.halted || self.learned.halted,
        };
        value.check()?;
        Ok(value)
    }
    fn check_transition(&self, t: &Transition) -> Result<()> {
        if !self.handover_enabled
            || t.context != self.context
            || self.authority_snapshots.get(&t.old.tag) != Some(&t.old)
            || self.authority_snapshots.get(&t.target.tag) != Some(&t.target)
            || t.old.members.len() != handover::SIGNERS
            || t.target.members.iter().any(|(_, p)| *p == 0)
            || t.old.members.iter().any(|(_, p)| *p == 0)
        {
            return Err(Error::InvalidRoster);
        }
        Ok(())
    }
    pub fn seal_handover(
        &mut self,
        t: &Transition,
        signer: u32,
        cut: u64,
    ) -> Result<SafetyProjection> {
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
            || signer as usize >= handover::SIGNERS
            || cut == 0
            || self.handover_count >= handover::MAX_TRANSITIONS
        {
            return Err(Error::InvalidState);
        }
        let projection = self.handover_projection()?;
        self.handover = Some(SealedHandover {
            transition: t.clone(),
            signer,
            cut,
            projection: projection.clone(),
            installed: None,
            released: None,
        });
        Ok(projection)
    }
    pub fn install_handover(&mut self, manifest: &Manifest, own_signer: u32) -> Result<()> {
        manifest.verify_bound()?;
        let t = manifest.transition()?;
        self.check_transition(t)?;
        let h = self.handover.as_ref().ok_or(Error::RecoveryGuarded)?;
        if h.transition != *t
            || h.signer != own_signer
            || manifest
                .reports
                .get(own_signer as usize)
                .is_none_or(|r| r.cut != h.cut || r.projection != h.projection)
        {
            return Err(Error::InvalidState);
        }
        let root = manifest.root()?;
        if let Some(old) = h.installed {
            return if old == root {
                Ok(())
            } else {
                Err(Error::InvalidState)
            };
        }
        let merged = SafetyProjection::merge([self.learned.clone(), manifest.projection()?])?;
        for i in &merged.intents {
            if !self.authority_history.contains(&i.authority) {
                return Err(Error::InvalidRoster);
            }
        }
        self.learned = merged;
        self.handover.as_mut().unwrap().installed = Some(root);
        Ok(())
    }
    pub fn release_handover(&mut self, completion: &Completion) -> Result<()> {
        completion.verify_bound()?;
        self.check_transition(completion.manifest.transition()?)?;
        let root = completion.manifest.root()?;
        let done = completion.root()?;
        let h = self.handover.as_ref().ok_or(Error::RecoveryGuarded)?;
        if h.transition != *completion.manifest.transition()? || h.installed != Some(root) {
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
        self.financial_authority = Some(h.transition.target.tag);
        self.handover_count = self
            .handover_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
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
                    .is_some_and(|new| new.asset() == a.asset() && new != a),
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
            if self.invalidated(old) {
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
        if p.nullifiers
            .iter()
            .any(|n| self.learned.sealed.binary_search(n).is_ok())
        {
            return Err(Error::RecoveryGuarded);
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
    pub fn continuation_permitted(&self, phase: Phase, tx: Id, tag: AuthorityTag) -> bool {
        self.financial_ready()
            && self.authority == Some(tag)
            && self.continuations.contains(&(phase, tx, tag))
            && self.phase_signing_safe(phase, tx)
            && self.facts.get(&tx).is_some_and(|p| {
                self.check_learned(p, phase == Phase::Publish).is_ok()
                    && !self.checkpoint_tx.contains(&tx)
                    && !self.invalidated(p)
            })
    }
}
