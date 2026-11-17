//! Conditional fee obligations use the ordinary durable signing state, with
//! target-scoped immutable slots and separately retireable funding exclusions.
use super::*;
use crate::conditional::ConditionalBinding;

impl LocalState {
    pub fn conditional_binding(&self, statement: &Id) -> Option<&ConditionalBinding> {
        self.conditional.get(statement)
    }
    pub fn conditional_bindings(&self) -> impl Iterator<Item = &ConditionalBinding> {
        self.conditional.values()
    }
    /// Bounded admission lookup: one contribution index and exactly eight
    /// immutable target slots. Retired bindings remain visible safety history.
    pub fn conditional_bindings_for(&self, tx: &Id) -> [Option<&ConditionalBinding>; 9] {
        let mut bindings = [None; 9];
        bindings[0] = self
            .conditional_by_contribution
            .get(tx)
            .and_then(|statement| self.conditional.get(statement));
        for slot in 0..8u8 {
            bindings[usize::from(slot) + 1] = self
                .conditional_slots
                .get(&(*tx, slot))
                .and_then(|statement| self.conditional.get(statement));
        }
        bindings
    }
    /// Conservative local duty knowledge, including facts imported by H01.
    /// This does not establish a current signing or publication permission.
    pub fn admission_payment_known(&self, tx: &Id) -> bool {
        self.facts.contains_key(tx)
    }
    pub fn target_terminal(&self, target: &Id) -> bool {
        self.checkpoint_tx.contains(target)
            || self.facts.get(target).is_some_and(|p| self.invalidated(p))
    }
    pub fn conditional_retired(&self, contribution: &Id) -> bool {
        self.conditional_by_contribution
            .get(contribution)
            .and_then(|statement| self.conditional.get(statement))
            .is_some_and(|b| {
                self.target_terminal(&b.target) && !self.checkpoint_tx.contains(contribution)
            })
    }
    pub(super) fn conditional_signing_safe(&self, statement: Id) -> bool {
        let Some(binding) = self.conditional.get(&statement) else {
            return false;
        };
        let Some(payment) = self.facts.get(&binding.contribution) else {
            return false;
        };
        !self.halted
            && !self.learned.halted
            && !self.target_terminal(&binding.target)
            && !self.checkpoint_tx.contains(&payment.tx)
            && !self.invalidated(payment)
            && payment.nullifiers.iter().all(|nf| {
                !self.active_conflict(&self.certified_owner, nf, payment.tx)
                    && !self.active_conflict(&self.active_reservations, nf, payment.tx)
            })
    }
    /// Learn an authenticated Reserve exclusion without manufacturing an
    /// unconditional Publish obligation or a local signing intent.
    pub fn learn_reserve(
        &mut self,
        target: &PaymentFacts,
        reserve: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.common(target)?;
        if !self.certificate_matches(target, reserve, Phase::Reserve) {
            return Err(Error::InvalidCertificate);
        }
        if self.target_terminal(&target.tx) {
            return Err(Error::AlreadyCheckpointed);
        }
        self.check_learned(target, true)?;
        if self.authority_certified_conflict(target)
            || self.authority_sequence_pending(target)
            || target
                .nullifiers
                .iter()
                .any(|nf| self.active_conflict(&self.certified_owner, nf, target.tx))
        {
            return Err(Error::CertifiedConflict);
        }
        let known = self.facts.contains_key(&target.tx);
        for nf in &target.nullifiers {
            self.certified_owner.insert(*nf, target.tx);
        }
        if let Some(claim) = target.authority {
            self.authority_certified_owner.insert(claim, target.tx);
            self.authority_pending
                .insert(claim.pending_identity(), target.tx);
        }
        self.facts.insert(target.tx, target.clone());
        Ok(if known {
            Outcome::ExistingIntent
        } else {
            Outcome::NewIntent
        })
    }
    /// Learn a genuine conditional quorum without creating a local signing
    /// intent. Funds and target proof/protection are independently verified by
    /// the caller. A late certificate cannot revive a terminal target.
    pub fn learn_conditional(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: ConditionalBinding,
        reserve: &VerifiedCertificate,
        conditional: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.learn_conditional_with_retained_history(
            target,
            contribution,
            binding,
            reserve,
            conditional,
            None,
        )
    }
    pub fn learn_conditional_with_retained_history(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: ConditionalBinding,
        reserve: &VerifiedCertificate,
        conditional: &VerifiedCertificate,
        checked: Option<&OwnerAssertedIntentMembership>,
    ) -> Result<Outcome> {
        if !binding.matches(conditional)
            || conditional.context() != self.context
            || conditional.roster_keys() != self.roster_keys
            || match conditional.authority_tag() {
                Some(tag) => !self.authority_history.contains(&tag),
                None => self.authority.is_some(),
            }
        {
            return Err(Error::InvalidCertificate);
        }
        let statement = binding.statement_id()?;
        if self.handover_capacity.is_some() && conditional.authority_tag() != self.authority {
            let tag = conditional.authority_tag().ok_or(Error::InvalidRoster)?;
            if !self.learned.conditional.contains(&binding)
                || !self.imported_intent(Phase::ConditionalPublish, statement, tag, checked)
            {
                return Err(Error::RecoveryGuarded);
            }
        }
        let already = self
            .signing_authorities
            .contains_key(&(Phase::ConditionalPublish, statement));
        let mut planned = self.clone();
        let result = planned.conditional_publish_with_retained_history(
            target,
            contribution,
            binding,
            reserve,
            checked,
        )?;
        if !already {
            planned
                .signing_authorities
                .remove(&(Phase::ConditionalPublish, statement));
        }
        *self = planned;
        Ok(result)
    }
    /// Caller authenticates both monetary candidates, NAM context/evidence ID,
    /// protection and current authority. The opaque RC authenticates the target
    /// Reserve statement, not target monetary validity or fresh ledger status.
    /// The planned state must be committed before releasing a conditional vote.
    pub fn conditional_publish(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: ConditionalBinding,
        reserve: &VerifiedCertificate,
    ) -> Result<Outcome> {
        self.conditional_publish_with_retained_history(target, contribution, binding, reserve, None)
    }
    pub fn conditional_publish_with_retained_history(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: ConditionalBinding,
        reserve: &VerifiedCertificate,
        checked: Option<&OwnerAssertedIntentMembership>,
    ) -> Result<Outcome> {
        let mut planned = self.clone();
        let result =
            planned.conditional_publish_inner(target, contribution, binding, reserve, checked)?;
        if planned.handover_capacity.is_some() {
            if planned.handover_originated.len() > crate::handover::MAX_LOCAL_PAYMENTS {
                return Err(Error::CapacityExhausted);
            }
            planned
                .handover_projection()?
                .encode_with_capacity(planned.handover_capacity.ok_or(Error::InvalidState)?)?;
        }
        *self = planned;
        Ok(result)
    }
    fn conditional_publish_inner(
        &mut self,
        target: &PaymentFacts,
        contribution: &PaymentFacts,
        binding: ConditionalBinding,
        reserve: &VerifiedCertificate,
        checked: Option<&OwnerAssertedIntentMembership>,
    ) -> Result<Outcome> {
        self.financial_request(contribution, false)?;
        self.common(target)?;
        self.common(contribution)?;
        binding.check()?;
        if target.authority.is_some()
            || target.nullifiers.is_empty()
            || contribution.authority.is_some()
            || contribution.nullifiers.is_empty()
            || binding.target != target.tx
            || binding.contribution != contribution.tx
            || !self.certificate_matches(target, reserve, Phase::Reserve)
        {
            return Err(Error::InvalidCertificate);
        }
        // A prior authority's RC is usable for NEW financial signing only
        // when the authenticated H01 import carried that exact target and its
        // Reserve authority. Knowing an old roster alone is insufficient.
        if self.handover_capacity.is_some() && reserve.authority_tag() != self.authority {
            let tag = reserve.authority_tag().ok_or(Error::InvalidRoster)?;
            if !self.learned.facts.iter().any(|old| old == target)
                || !self.imported_intent(Phase::Reserve, target.tx, tag, checked)
            {
                return Err(Error::RecoveryGuarded);
            }
        }
        if self.target_terminal(&target.tx)
            || self.invalidated(target)
            || self.checkpoint_tx.contains(&contribution.tx)
            || self.invalidated(contribution)
        {
            return Err(Error::AlreadyCheckpointed);
        }
        self.check_learned(target, true)?;
        self.check_learned(contribution, false)?;
        let statement = binding.statement_id()?;
        if self
            .conditional_by_contribution
            .get(&contribution.tx)
            .is_some_and(|old| *old != statement)
            || self
                .conditional_slots
                .get(&(target.tx, binding.slot))
                .is_some_and(|old| *old != statement)
        {
            return Err(Error::ReservationConflict);
        }
        if let Some(old) = self.conditional.get(&statement) {
            if *old != binding || !self.conditional_signing_safe(statement) {
                return Err(Error::CertifiedConflict);
            }
            // H01 imports the binding and effective learned exclusions without
            // inventing this signer's private first-owner history. Before its
            // first local conditional intent/vote, materialize that exact
            // contributor's local history and active restrictions as well.
            // All current target, learned-conflict and local-lock checks above
            // still apply; the imported obligation is not a second reservation.
            for nf in &contribution.nullifiers {
                self.reserve_history.entry(*nf).or_insert(contribution.tx);
                self.active_reservations.insert(*nf, contribution.tx);
            }
            self.signing_authorities
                .entry((Phase::ConditionalPublish, statement))
                .or_insert(self.authority);
            return Ok(Outcome::ExistingIntent);
        }
        let mut union = BTreeSet::new();
        for nf in &target.nullifiers {
            if !union.insert(*nf)
                || self.active_conflict(&self.certified_owner, nf, target.tx)
                || self
                    .finalized_owner
                    .get(nf)
                    .is_some_and(|old| *old != target.tx)
            {
                return Err(Error::CertifiedConflict);
            }
        }
        for nf in &contribution.nullifiers {
            if !union.insert(*nf)
                || self.active_conflict(&self.certified_owner, nf, contribution.tx)
                || self.active_conflict(&self.active_reservations, nf, contribution.tx)
                || self
                    .finalized_owner
                    .get(nf)
                    .is_some_and(|old| *old != contribution.tx)
            {
                return Err(Error::ReservationConflict);
            }
        }
        // A target certificate learned from other signers still creates a
        // future complete-group obligation here. Reserve its leaves once,
        // separately from each addition's own change leaves.
        let target_leaves = if self.reserved.contains(&target.tx)
            || self.conditional.values().any(|old| old.target == target.tx)
        {
            0
        } else {
            u64::from(target.output_count)
        };
        let leaves = self
            .obligated_leaves
            .checked_add(target_leaves)
            .and_then(|n| n.checked_add(u64::from(contribution.output_count)))
            .filter(|n| *n <= self.budget)
            .ok_or(Error::CapacityExhausted)?;
        let count = self
            .reserve_count
            .checked_add(1)
            .ok_or(Error::CapacityExhausted)?;
        // All checks precede mutations. Slots and first-owner history are never
        // recycled while pending, including signatures whose replies are lost.
        for nf in &target.nullifiers {
            self.certified_owner.insert(*nf, target.tx);
        }
        for nf in &contribution.nullifiers {
            self.reserve_history.entry(*nf).or_insert(contribution.tx);
            self.active_reservations.insert(*nf, contribution.tx);
        }
        self.facts.insert(target.tx, target.clone());
        self.facts.insert(contribution.tx, contribution.clone());
        self.conditional.insert(statement, binding);
        self.conditional_by_contribution
            .insert(contribution.tx, statement);
        self.conditional_slots
            .insert((target.tx, binding.slot), statement);
        self.signing_authorities
            .insert((Phase::ConditionalPublish, statement), self.authority);
        self.record_handover_origin(target);
        self.record_handover_origin(contribution);
        self.obligated_leaves = leaves;
        self.reserve_count = count;
        Ok(Outcome::NewIntent)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certificate::{Certificate, Vote};
    use ed25519_dalek::{Signer, SigningKey};
    fn fixture() -> (Context, Vec<SigningKey>, Roster, LocalState) {
        let context = Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        };
        let keys = (11..15)
            .map(|n| SigningKey::from_bytes(&[n; 32]))
            .collect::<Vec<_>>();
        let roster = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([40, 30, 20, 10])
                .map(|(k, p)| (k.verifying_key().to_bytes(), p))
                .collect::<Vec<_>>(),
            1,
            [4; 32],
        )
        .unwrap();
        let mut local = LocalState::new(context, 0, &roster).unwrap();
        local.enable_handover().unwrap();
        (context, keys, roster, local)
    }
    fn facts(n: u8) -> PaymentFacts {
        PaymentFacts {
            tx: [n; 32],
            nullifiers: vec![[n + 1; 32]],
            authority: None,
            output_count: 1,
        }
    }
    fn certificate(
        context: Context,
        keys: &[SigningKey],
        roster: &Roster,
        phase: Phase,
        tx: Id,
    ) -> VerifiedCertificate {
        let votes = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| Vote {
                phase,
                tx,
                signer: signer as u32,
                signature: key.sign(&roster.statement(&context, phase, tx)).to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(&context, roster, phase, tx, &votes)
            .unwrap()
            .verify(&context, roster)
            .unwrap()
    }
    fn binding(target: &PaymentFacts, contribution: &PaymentFacts, slot: u8) -> ConditionalBinding {
        ConditionalBinding {
            context: [5; 32],
            target: target.tx,
            contribution: contribution.tx,
            exclusion: [6; 32],
            slot,
        }
    }
    #[test]
    fn learned_reserve_keeps_authority_exclusion_without_signing_history() {
        let (context, keys, roster, mut state) = fixture();
        let mut target = facts(20);
        target.authority = Some(AuthorityClaim::Entitlement { identity: [77; 32] });
        let rc = certificate(context, &keys, &roster, Phase::Reserve, target.tx);
        let before = state.clone();
        state.learn_reserve(&target, &rc).unwrap();
        assert_eq!(state.reserve_count, before.reserve_count);
        assert_eq!(state.obligated_leaves, before.obligated_leaves);
        assert_eq!(state.signing_authorities, before.signing_authorities);
        assert_eq!(state.reserved, before.reserved);
        assert_eq!(state.published, before.published);
        assert_eq!(
            state
                .authority_certified_owner
                .get(&target.authority.unwrap()),
            Some(&target.tx)
        );
        let learned = state.clone();
        state.learn_reserve(&target, &rc).unwrap();
        assert_eq!(state, learned);
        let mut conflict = target.clone();
        conflict.tx = [21; 32];
        conflict.nullifiers = vec![[22; 32]];
        let other = certificate(context, &keys, &roster, Phase::Reserve, conflict.tx);
        assert_eq!(
            state.learn_reserve(&conflict, &other),
            Err(Error::CertifiedConflict)
        );
        assert_eq!(state, learned);
        assert_eq!(state.reserve(&conflict), Err(Error::CertifiedConflict));
        let projection = learned.handover_projection().unwrap();
        assert!(projection.restrictions.iter().any(|r| r.owner == target.tx
            && r.scope == crate::handover::Scope::Authority(target.authority.unwrap())
            && r.kind == crate::handover::CERTIFIED));
    }
    #[test]
    fn conditional_slots_are_quorum_safe_and_exact_retry_is_one_intent() {
        let (context, keys, roster, local) = fixture();
        let mut states = vec![local; 4];
        let target = facts(20);
        let rc = certificate(context, &keys, &roster, Phase::Reserve, target.tx);
        for slot in 0..7 {
            let c = facts(30 + slot * 2);
            let b = binding(&target, &c, slot);
            for state in &mut states {
                assert_eq!(
                    state.conditional_publish(&target, &c, b, &rc),
                    Ok(Outcome::NewIntent)
                );
            }
        }
        let eighth = facts(50);
        let b8 = binding(&target, &eighth, 7);
        for state in &mut states[..2] {
            assert_eq!(
                state.conditional_publish(&target, &eighth, b8, &rc),
                Ok(Outcome::NewIntent)
            );
        }
        let ninth = facts(60);
        let b9 = binding(&target, &ninth, 7);
        let mut votes = vec![];
        for (i, state) in states.iter_mut().enumerate() {
            if state.conditional_publish(&target, &ninth, b9, &rc).is_ok() {
                votes.push(Vote {
                    phase: Phase::ConditionalPublish,
                    tx: b9.statement_id().unwrap(),
                    signer: i as u32,
                    signature: keys[i]
                        .sign(&roster.statement(
                            &context,
                            Phase::ConditionalPublish,
                            b9.statement_id().unwrap(),
                        ))
                        .to_bytes(),
                });
            }
        }
        assert!(
            Certificate::collect(
                &context,
                &roster,
                Phase::ConditionalPublish,
                b9.statement_id().unwrap(),
                &votes
            )
            .is_err()
        );
        let count = states[0].reserve_count();
        assert_eq!(
            states[0].conditional_publish(&target, &eighth, b8, &rc),
            Ok(Outcome::ExistingIntent)
        );
        assert_eq!(states[0].reserve_count(), count);
        let mut variant = b8;
        variant.slot = 0;
        variant.exclusion = [9; 32];
        assert_eq!(
            states[0].conditional_publish(&target, &eighth, variant, &rc),
            Err(Error::ReservationConflict)
        );
        assert!(states[0].conditional_bindings().count() == 8);
        let target_bindings = states[0].conditional_bindings_for(&target.tx);
        assert!(target_bindings[0].is_none());
        for (slot, known) in target_bindings[1..].iter().enumerate() {
            assert_eq!(known.unwrap().slot, slot as u8);
        }
        let contribution_bindings = states[0].conditional_bindings_for(&eighth.tx);
        assert_eq!(contribution_bindings[0], Some(&b8));
        assert!(contribution_bindings[1..].iter().all(Option::is_none));
        assert!(states[0].admission_payment_known(&target.tx));
        assert!(states[0].admission_payment_known(&eighth.tx));
        assert!(!states[0].admission_payment_known(&[250; 32]));
        assert!(
            states[0]
                .conditional_bindings_for(&[250; 32])
                .iter()
                .all(Option::is_none)
        );
    }
    #[test]
    fn terminal_target_retires_only_conditional_funding_and_cannot_revive() {
        let (context, keys, roster, mut state) = fixture();
        let target = facts(20);
        let c = facts(30);
        let rc = certificate(context, &keys, &roster, Phase::Reserve, target.tx);
        let b = binding(&target, &c, 0);
        state.conditional_publish(&target, &c, b, &rc).unwrap();
        let unrelated = facts(40);
        state.reserve(&unrelated).unwrap();
        let mut reuse = c.clone();
        reuse.tx = [70; 32];
        assert_eq!(state.reserve(&reuse), Err(Error::ReservationConflict));
        assert!(!state.conditional_retired(&c.tx));
        let before = state.clone();
        let pc = certificate(
            context,
            &keys,
            &roster,
            Phase::Publish,
            b.statement_id().unwrap(),
        );
        assert!(state.learn_conditional(&target, &c, b, &rc, &pc).is_err());
        assert_eq!(state, before);
        state.checkpoint(&[target.clone()]).unwrap();
        assert!(state.conditional_retired(&c.tx));
        assert!(state.target_terminal(&target.tx));
        assert_eq!(state.conditional_bindings_for(&c.tx)[0], Some(&b));
        assert_eq!(state.conditional_bindings_for(&target.tx)[1], Some(&b));
        assert!(state.admission_payment_known(&c.tx));
        assert!(!state.signing_permitted(Phase::ConditionalPublish, b.statement_id().unwrap()));
        assert_eq!(state.reserve(&reuse), Ok(Outcome::NewIntent));
        assert_eq!(state.reserve_history().get(&c.nullifiers[0]), Some(&c.tx));
        assert_eq!(
            state.active_reservations().get(&unrelated.nullifiers[0]),
            Some(&unrelated.tx)
        );
        let cp = certificate(
            context,
            &keys,
            &roster,
            Phase::ConditionalPublish,
            b.statement_id().unwrap(),
        );
        assert_eq!(
            state.learn_conditional(&target, &c, b, &rc, &cp),
            Err(Error::AlreadyCheckpointed)
        );
        state.checkpoint(&[reuse]).unwrap();
        assert!(state.learn_conditional(&target, &c, b, &rc, &cp).is_err());
        let projection = state.handover_projection().unwrap();
        assert_eq!(
            crate::handover::SafetyProjection::decode(&projection.encode().unwrap()).unwrap(),
            projection
        );
    }
    #[test]
    fn conditional_unknown_target_reserves_both_shapes_before_signature() {
        let (context, keys, roster, mut state) = fixture();
        for n in 0..(crate::handover::MAX_LOCAL_PAYMENTS - 1) {
            let mut payment = facts(100);
            payment.tx[..8].copy_from_slice(&(n as u64).to_le_bytes());
            payment.nullifiers[0][..8].copy_from_slice(&(n as u64).to_le_bytes());
            state.reserve(&payment).unwrap();
        }
        let target = facts(20);
        let c = facts(30);
        let rc = certificate(context, &keys, &roster, Phase::Reserve, target.tx);
        let before = state.clone();
        assert_eq!(
            state.conditional_publish(&target, &c, binding(&target, &c, 0), &rc),
            Err(Error::CapacityExhausted)
        );
        assert_eq!(state, before);
        let (_, _, _, mut state) = fixture();
        state
            .conditional_publish(&target, &c, binding(&target, &c, 0), &rc)
            .unwrap();
        assert_eq!(state.obligated_leaves(), 2);
        assert_eq!(state.handover_projection().unwrap().facts.len(), 2);
    }
    #[test]
    fn old_reserve_without_qualified_h01_target_cannot_start_new_addition() {
        let (context, keys, roster, mut state) = fixture();
        let target = facts(20);
        let c = facts(30);
        let rc = certificate(context, &keys, &roster, Phase::Reserve, target.tx);
        let next = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([40, 30, 20, 10])
                .map(|(k, p)| (k.verifying_key().to_bytes(), p))
                .collect::<Vec<_>>(),
            2,
            [8; 32],
        )
        .unwrap();
        state.transition_authority(&next).unwrap();
        // Model only the already authenticated/released handover readiness;
        // an absent target in the import must still refuse.
        state.financial_authority = next.authority_tag();
        assert_eq!(
            state.conditional_publish(&target, &c, binding(&target, &c, 0), &rc),
            Err(Error::RecoveryGuarded)
        );
        assert!(state.conditional_bindings().next().is_none());
        assert_eq!(roster.authority_tag(), rc.authority_tag());
    }
    #[test]
    fn imported_conditional_materializes_local_history_before_current_vote() {
        use crate::handover::{Completion, InstallAck, Manifest, Report, Transition};
        let (context, keys, old, template) = fixture();
        let target = facts(20);
        let contribution = facts(30);
        let binding = binding(&target, &contribution, 0);
        let statement = binding.statement_id().unwrap();
        let reserve = certificate(context, &keys, &old, Phase::Reserve, target.tx);
        let mut states = vec![template; 4];
        for state in &mut states {
            state.reserve(&target).unwrap();
        }
        states[0]
            .conditional_publish(&target, &contribution, binding, &reserve)
            .unwrap();
        let next = Roster::from_weighted_keys(
            &keys
                .iter()
                .zip([30, 40, 20, 10])
                .map(|(key, power)| (key.verifying_key().to_bytes(), power))
                .collect::<Vec<_>>(),
            2,
            [8; 32],
        )
        .unwrap();
        let transition = Transition::new(context, &old, &next, [9; 32]).unwrap();
        let reports = states
            .iter_mut()
            .enumerate()
            .map(|(signer, state)| {
                state.transition_authority(&next).unwrap();
                let projection = state.seal_handover(&transition, signer as u32, 1).unwrap();
                let mut report = Report {
                    transition: transition.clone(),
                    signer: signer as u32,
                    cut: 1,
                    projection,
                    dependencies: vec![],
                    signature: [0; 64],
                };
                report.signature = keys[signer].sign(&report.statement().unwrap()).to_bytes();
                report
            })
            .collect();
        let manifest = Manifest::new(reports, &old, &next).unwrap();
        for (signer, state) in states.iter_mut().enumerate() {
            state.install_handover(&manifest, signer as u32).unwrap();
        }
        let imported = states[1].clone();
        assert!(
            imported
                .reserve_history()
                .get(&contribution.nullifiers[0])
                .is_none()
        );
        assert!(
            imported
                .signing_authority(Phase::ConditionalPublish, statement)
                .is_err()
        );
        // Installing without all-target release cannot create local history.
        assert_eq!(
            states[1].continue_conditional_publish(&target, &contribution, binding, &reserve),
            Err(Error::RecoveryGuarded)
        );
        assert_eq!(states[1], imported);
        let acks = keys
            .iter()
            .enumerate()
            .map(|(signer, key)| {
                let mut ack = InstallAck {
                    transition: transition.clone(),
                    signer: signer as u32,
                    manifest_root: manifest.root().unwrap(),
                    signature: [0; 64],
                };
                ack.signature = key.sign(&ack.statement().unwrap()).to_bytes();
                ack
            })
            .collect();
        let completion = Completion { manifest, acks };
        completion.verify(&old, &next).unwrap();
        for state in &mut states {
            state.release_handover(&completion).unwrap();
        }
        // Both normal late join and explicit continuation share the same core
        // materialization; genuine roster/certificates, component facts only.
        for continuing in [false, true] {
            let mut state = states[1].clone();
            let leaves = state.obligated_leaves();
            let count = state.reserve_count;
            let outcome = if continuing {
                state.continue_conditional_publish(&target, &contribution, binding, &reserve)
            } else {
                state.conditional_publish(&target, &contribution, binding, &reserve)
            };
            assert_eq!(outcome, Ok(Outcome::ExistingIntent));
            assert_eq!(
                state.reserve_history().get(&contribution.nullifiers[0]),
                Some(&contribution.tx)
            );
            assert_eq!(
                state.active_reservations().get(&contribution.nullifiers[0]),
                Some(&contribution.tx)
            );
            assert_eq!(state.obligated_leaves(), leaves);
            assert_eq!(state.reserve_count, count);
            assert_eq!(
                state
                    .signing_authority(Phase::ConditionalPublish, statement)
                    .unwrap(),
                next.authority_tag()
            );
            if continuing {
                assert!(state.continuation_permitted(
                    Phase::ConditionalPublish,
                    statement,
                    next.authority_tag().unwrap()
                ));
            } else {
                assert!(state.signing_permitted(Phase::ConditionalPublish, statement));
            }
            let current = certificate(context, &keys, &next, Phase::ConditionalPublish, statement);
            assert_eq!(current.authority_tag(), next.authority_tag());
            let mut conflict = contribution.clone();
            conflict.tx = [70; 32];
            assert_eq!(state.reserve(&conflict), Err(Error::ReservationConflict));
            let settled = state.clone();
            state.checkpoint(&[target.clone()]).unwrap();
            assert_eq!(
                state.conditional_publish(&target, &contribution, binding, &reserve),
                Err(Error::AlreadyCheckpointed)
            );
            assert!(state.conditional_retired(&contribution.tx));
            assert_ne!(state, settled);
        }
    }
}
