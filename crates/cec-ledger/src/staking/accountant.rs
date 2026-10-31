use super::*;
use cec_nam::dpos::{Action, Artifacts, CheckedClaim, Metadata, Statement, split_metadata};

#[derive(Clone, PartialEq, Eq)]
pub struct ClaimEffects {
    pub native_commitment: Option<FieldBytes>,
    pub payout_atoms: u64,
    pub outputs: Vec<FieldBytes>,
}
impl State {
    /// Public facts for owner composition. These do not grant acceptance.
    pub fn requested_metadata(
        &self,
        input: &Metadata,
        units: Units,
        request: Id,
    ) -> Result<Vec<Metadata>> {
        if !input.class.is_shares()
            || input.pool != self.pool_id
            || input.role != Role::Delegation
            || units == Units::ZERO
            || units > input.units
            || request == [0; 32]
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let mut outputs = if units == input.units {
            vec![input.clone()]
        } else {
            split_metadata(input, input.units.checked_sub(units)?)?
        };
        let pending = outputs.last_mut().ok_or(Reject::State)?;
        pending.class = Class::Reserved;
        pending.reservation = request;
        pending.encode()?;
        // Current reservation, not stale proof state, limits all competing requests.
        let reserved = self
            .requests
            .values()
            .filter(|r| r.result.is_none())
            .try_fold(Units::ZERO, |sum, r| sum.checked_add(r.pending.units))?;
        if reserved.checked_add(units)? > self.delegation {
            return Err(Reject::Bounds);
        }
        let (projected, _) = self.pool.exit(reserved.checked_add(units)?)?;
        registry::select(
            self.pool_id,
            self.consensus,
            projected,
            self.operator,
            self.minimum,
        )?;
        Ok(outputs)
    }
    fn check_cohort(&self, m: &Metadata) -> Result<()> {
        if m.pool != self.pool_id
            || m.exposures.len() != 1
            || m.exposures[0].history != self.cohort
            || m.exposures[0].accounted != Units::ZERO
            || m.exposures[0].paid != Units::ZERO
            || m.exposures[0].debt != Units::ZERO
            || ((m.class.is_shares() || m.class == Class::Reserved)
                && m.exposures[0].basis != m.units)
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
    pub fn realized_metadata(&self, input: &Metadata) -> Result<Metadata> {
        if input.class != Class::Reserved {
            return Err(Reject::Authorization);
        }
        let r = self
            .requests
            .get(&input.reservation)
            .ok_or(Reject::Authorization)?;
        if r.realized || &r.pending != input {
            return Err(Reject::Conflict);
        }
        r.result
            .as_ref()
            .map(|r| r.metadata.clone())
            .ok_or(Reject::Authorization)
    }
    pub fn redeemed_metadata(&self, input: &Metadata) -> Result<(Metadata, u64)> {
        if input.pool != self.pool_id
            || input.class != Class::Resolved
            || input.role != Role::Delegation
            || u128::from(self.seconds) < input.maturity_seconds
            || self.evidence_status() != EvidenceStatus::Complete
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        if input.exposures.iter().any(|e| e.debt != Units::ZERO) {
            return Err(Reject::Authorization);
        }
        let (atoms, carry) = input.units.atoms_and_carry();
        Ok((
            Metadata {
                pool: input.pool,
                role: input.role,
                class: Class::Mature,
                units: carry,
                effective_height: input.effective_height,
                maturity_seconds: 0,
                reservation: [0; 32],
                exposures: vec![],
            },
            atoms,
        ))
    }
    pub fn merged_metadata(&self, a: &Metadata, b: &Metadata) -> Result<(Metadata, u64)> {
        if a.pool != self.pool_id
            || a.pool != b.pool
            || a.role != b.role
            || a.class != Class::Mature
            || b.class != Class::Mature
        {
            return Err(Reject::Authorization);
        }
        a.encode()?;
        b.encode()?;
        let (atoms, carry) = a.units.checked_add(b.units)?.atoms_and_carry();
        let mut output = a.clone();
        output.units = carry;
        output.effective_height = a.effective_height.max(b.effective_height);
        Ok((output, atoms))
    }
    pub fn check(&self, s: &Statement) -> Result<()> {
        self.check_at(s, self.checkpoint())
    }
    fn check_at(&self, s: &Statement, checkpoint: Id) -> Result<()> {
        s.encode()?;
        if s.nam_context != self.genesis.context().identity()
            || s.binding != self.binding
            || s.profile != Artifacts::profile()
        {
            return Err(Reject::Context);
        }
        if (matches!(s.action, Action::Adopt | Action::AdoptCommission)
            && self.consumed.contains(&s.entitlement))
            || s.nullifiers.iter().any(|n| self.spent.contains(&n.bytes()))
        {
            return Err(Reject::Conflict);
        }
        if s.checkpoint != checkpoint {
            return Err(Reject::Context);
        }
        let outputs = s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>();
        if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.consumed.contains(&s.entitlement) {
                return Err(Reject::Conflict);
            }
            let (owner, metadata) = if s.action == Action::Adopt
                && let Ok(e) = self.entitlement(s.entitlement)
            {
                (e.owner, self.initial_metadata(s.entitlement)?)
            } else {
                (
                    self.financial_owner(),
                    self.pending_credit(s.entitlement)?.metadata,
                )
            };
            if owner != s.genesis_owner || outputs != vec![metadata] {
                return Err(Reject::Context);
            }
        } else {
            if s.root != self.root()? {
                return Err(Reject::Context);
            }
            if s.nullifiers.iter().any(|n| self.spent.contains(&n.bytes())) {
                return Err(Reject::Conflict);
            }
            let input = &s.inputs[0];
            let (expected, payout) = match s.action {
                Action::Split => {
                    self.check_cohort(input)?;
                    if !input.class.is_shares() {
                        return Err(Reject::Authorization);
                    }
                    (split_metadata(input, outputs[0].units)?, 0)
                }
                Action::RequestExit => {
                    let pending = outputs.last().ok_or(Reject::Encoding)?;
                    let id = s.nullifiers[0].bytes();
                    if self.requests.contains_key(&id) {
                        return Err(Reject::Conflict);
                    }
                    (self.requested_metadata(input, pending.units, id)?, 0)
                }
                Action::RealizeExit => (vec![self.realized_metadata(input)?], 0),
                Action::Settle => (vec![self.closure_metadata(input)?], 0),
                Action::Redeem => {
                    let (m, p) = self.redeemed_metadata(input)?;
                    (vec![m], p)
                }
                Action::Merge => {
                    let (m, p) = self.merged_metadata(input, &s.inputs[1])?;
                    (vec![m], p)
                }
                // No selected history, immediate operator exit, new cohort or arbitrary settlement.
                _ => return Err(Reject::Authorization),
            };
            if outputs != expected || s.payout_atoms != payout {
                return Err(Reject::Context);
            }
        }
        if s.payout_atoms > 0 && Units::from_atoms(s.payout_atoms)? > self.held {
            return Err(Reject::Bounds);
        }
        let freed = if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.entitlement(s.entitlement).is_ok() {
                8
            } else {
                self.commission_claim_budget(s.entitlement)?
            }
        } else {
            s.inputs.iter().map(Metadata::reserved_slots).sum()
        };
        let added: u32 = s.outputs.iter().map(|(_, m)| m.reserved_slots()).sum();
        let reserved = self
            .reserved_slots
            .checked_sub(freed)
            .and_then(|v| v.checked_add(added))
            .ok_or(Reject::State)?;
        if self.commitments.len() + s.outputs.len() + reserved as usize > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        let mut commitments = self.commitments.clone();
        commitments.extend(s.outputs.iter().map(|(cm, _)| *cm));
        cec_nam::proof::NoteTree::new(&commitments).map_err(|_| Reject::Conflict)?;
        Ok(())
    }
    /// Opaque proof verification is mandatory before this transactional state update.
    /// The caller appends the returned native commitment in its SAME prepared clone.
    pub fn apply_checked(&mut self, checked: &CheckedClaim) -> Result<ClaimEffects> {
        if checked.statement().action == Action::AdoptCommission {
            return Err(Reject::Authorization);
        }
        self.apply_checked_at(checked, self.checkpoint())
    }
    /// Deferred association, after exact finalized funding, in the same common transition.
    pub(crate) fn apply_commission_after_reward(
        &mut self,
        checked: &CheckedClaim,
        checkpoint: Id,
    ) -> Result<ClaimEffects> {
        if self.in_progress.is_some() || checked.statement().action != Action::AdoptCommission {
            return Err(Reject::Authorization);
        }
        self.apply_checked_at(checked, checkpoint)
    }
    fn apply_checked_at(&mut self, checked: &CheckedClaim, checkpoint: Id) -> Result<ClaimEffects> {
        let s = checked.statement();
        if checked.profile() != Artifacts::profile() {
            return Err(Reject::Context);
        }
        self.check_at(s, checkpoint)?;
        let mut next = self.clone();
        let freed = if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.entitlement(s.entitlement).is_ok() {
                8
            } else {
                self.commission_claim_budget(s.entitlement)?
            }
        } else {
            s.inputs.iter().map(Metadata::reserved_slots).sum()
        };
        let added: u32 = s.outputs.iter().map(|(_, m)| m.reserved_slots()).sum();
        next.reserved_slots = next
            .reserved_slots
            .checked_sub(freed)
            .and_then(|v| v.checked_add(added))
            .ok_or(Reject::State)?;
        next.commitments.extend(s.outputs.iter().map(|(cm, _)| *cm));
        if matches!(s.action, Action::Adopt | Action::AdoptCommission) {
            if self.entitlement(s.entitlement).is_err() {
                next.materialize_credit(s.entitlement, s.action == Action::AdoptCommission)?;
            }
            next.consumed.insert(s.entitlement);
        } else {
            next.spent.extend(s.nullifiers.iter().map(|n| n.bytes()));
        }
        if s.action == Action::RequestExit {
            next.requests.insert(
                s.nullifiers[0].bytes(),
                scheduler::Request {
                    statement: digest(b"CEC/DPoS/owner-request/v1", &[&s.encode()?]),
                    pending: s.outputs.last().ok_or(Reject::Encoding)?.1.clone(),
                    requested_height: self.height,
                    requested_seconds: self.seconds,
                    effective_height: None,
                    result: None,
                    realized: false,
                },
            );
        }
        if s.action == Action::RealizeExit {
            next.requests
                .get_mut(&s.inputs[0].reservation)
                .ok_or(Reject::State)?
                .realized = true;
        }
        let paid = Units::from_atoms(s.payout_atoms)?;
        next.held = next.held.checked_sub(paid)?;
        next.paid_native = next
            .paid_native
            .checked_add(u128::from(paid.get()))
            .ok_or(Reject::Bounds)?;
        next.validate()?;
        let effects = ClaimEffects {
            native_commitment: s.payout_commitment,
            payout_atoms: s.payout_atoms,
            outputs: s.outputs.iter().map(|(c, _)| *c).collect(),
        };
        *self = next;
        Ok(effects)
    }
}
