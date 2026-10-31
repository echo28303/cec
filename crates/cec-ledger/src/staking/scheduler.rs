use super::*;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum EvidenceStatus {
    Complete,
    Unresolved,
}
/// Decoded authenticated native evidence. `validator=None` preserves unclassifiable evidence.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct EvidenceAssessment {
    pub deadline_seconds: u64,
    pub deadline_nanos: u32,
    pub timely: bool,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ObservedEvidence {
    pub identity: Id,
    pub validator: Option<Id>,
    pub offense_height: u64,
    pub offense_seconds: u64,
    pub offense_nanos: u32,
    pub finalized_height: u64,
    pub finalized_seconds: u64,
    pub finalized_nanos: u32,
    pub kind: u32,
}
#[derive(Clone, PartialEq, Eq)]
pub struct ExitResult {
    pub request: Id,
    pub statement: Id,
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub effective_nanos: u32,
    pub block: Id,
    pub quote_backing: Units,
    pub quote_supply: Units,
    pub requested_units: Units,
    pub metadata: Metadata,
    pub liability_deadline: u64,
}
impl ExitResult {
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(
            b"CEC/DPoS/immutable-exit/v1",
            &[
                &self.request,
                &self.statement,
                &self.effective_height.to_le_bytes(),
                &self.effective_seconds.to_le_bytes(),
                &self.effective_nanos.to_le_bytes(),
                &self.block,
                &self.quote_backing.encode(),
                &self.quote_supply.encode(),
                &self.requested_units.encode(),
                &self.metadata.encode()?,
                &self.liability_deadline.to_le_bytes(),
            ],
        ))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Request {
    pub statement: Id,
    pub pending: Metadata,
    pub requested_height: u64,
    pub requested_seconds: u64,
    pub effective_height: Option<u64>,
    pub result: Option<ExitResult>,
    pub realized: bool,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Scheduled {
    pub emitted_height: u64,
    pub power: Power,
    pub requests: Vec<Id>,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct BlockRecord {
    pub seconds: u64,
    pub nanos: u32,
    pub block: Id,
    pub evidence_hash: Id,
    pub reward_atoms: u64,
    pub fee_atoms: u64,
    pub quote_backing: Units,
    pub quote_supply: Units,
    pub reserve_before: Units,
    pub commission: Units,
    pub minted: Units,
    pub cost: Units,
    pub rate_carry: u32,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BlockEffects {
    /// Native update emitted at H, interpreted by the pinned engine at H+2.
    pub validator_update: Option<Power>,
    pub effective: Power,
    pub exits: Vec<Id>,
    pub reward_atoms: u64,
    pub fee_atoms: u64,
}
impl State {
    pub fn funded_subsidy_atoms(&self) -> u128 {
        self.blocks
            .values()
            .map(|b| u128::from(b.reward_atoms))
            .sum()
    }
    pub fn funded_fee_atoms(&self) -> u128 {
        self.blocks.values().map(|b| u128::from(b.fee_atoms)).sum()
    }
    pub fn finalized_native_input(&self, height: u64) -> Result<crate::NativeBlockInput> {
        let block = self.blocks.get(&height).ok_or(Reject::Context)?;
        let power = |p: Power| crate::NativePower {
            consensus: p.consensus,
            power: p.power,
        };
        Ok(crate::NativeBlockInput {
            current: vec![power(self.authority_at(height)?)],
            next: vec![power(
                self.authority_at(height.checked_add(1).ok_or(Reject::Bounds)?)?,
            )],
            evidence_hash: block.evidence_hash,
            evidence: self
                .evidence
                .iter()
                .filter(|e| e.finalized_height == height)
                .cloned()
                .collect(),
        })
    }
    pub fn current(&self) -> Power {
        self.current
    }
    pub fn next(&self) -> Power {
        self.authority_at(self.height + 1)
            .expect("validated bounded height")
    }
    /// Actual retained native authority, plus already emitted immutable updates.
    pub fn authority_snapshot(&self, height: u64) -> Result<AuthoritySnapshot> {
        if height < self.config.initial_height
            || height > self.height.checked_add(2).ok_or(Reject::Bounds)?
        {
            return Err(Reject::Context);
        }
        let selected = if height > self.height {
            self.schedules
                .range(..=height)
                .next_back()
                .map(|(h, s)| (*h, s.power))
                .or_else(|| {
                    self.history
                        .range(..=height)
                        .next_back()
                        .map(|(h, p)| (*h, *p))
                })
        } else {
            self.history
                .range(..=height)
                .next_back()
                .map(|(h, p)| (*h, *p))
        };
        let (effective_height, power) = selected.ok_or(Reject::State)?;
        let identity = digest(
            b"CEC/DPoS/immutable-authority-snapshot/v1",
            &[
                &self.binding,
                &effective_height.to_le_bytes(),
                &power.pool,
                &power.consensus,
                &power.power.to_le_bytes(),
            ],
        );
        Ok(AuthoritySnapshot {
            effective_height,
            identity,
            power,
        })
    }
    pub fn authority_at(&self, height: u64) -> Result<Power> {
        Ok(self.authority_snapshot(height)?.power)
    }
    pub fn historical(&self, height: u64) -> Result<Power> {
        if height > self.height {
            return Err(Reject::Context);
        }
        self.authority_at(height)
    }
    pub(super) fn is_snapshot(&self, height: u64) -> bool {
        height >= self.config.initial_height
            && (height - self.config.initial_height + 1) % EPOCH == 0
    }
    pub fn result(&self, request: Id) -> Option<&ExitResult> {
        self.requests.get(&request)?.result.as_ref()
    }
    pub fn evidence_status(&self) -> EvidenceStatus {
        // This profile contains exactly one fixed validator. There is no supported
        // unrelated evidence class or penalty allocator; retain every observation
        // as an unresolved hold instead of guessing that an unknown key is safe.
        if self.evidence.is_empty() {
            EvidenceStatus::Complete
        } else {
            EvidenceStatus::Unresolved
        }
    }
    pub fn evidence_assessment(&self, e: &ObservedEvidence) -> Result<EvidenceAssessment> {
        let deadline_seconds = e
            .offense_seconds
            .checked_add(self.config.evidence_seconds)
            .ok_or(Reject::Bounds)?;
        Ok(EvidenceAssessment {
            deadline_seconds,
            deadline_nanos: e.offense_nanos,
            timely: (e.finalized_seconds, e.finalized_nanos) <= (deadline_seconds, e.offense_nanos),
        })
    }
    pub fn observed_evidence(&self) -> &[ObservedEvidence] {
        &self.evidence
    }
    /// ONLY the common ledger's authenticated finalized/replay path calls this.
    /// Ingest the complete native evidence set before E and any owner closure.
    /// The common ledger keeps this prepared clone private until finish and activation.
    pub(crate) fn begin_finalized(
        &mut self,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
        evidence_hash: Id,
        evidence: &[ObservedEvidence],
    ) -> Result<BlockEffects> {
        if self.in_progress.is_some()
            || height != self.height.checked_add(1).ok_or(Reject::Bounds)?
            || nanos >= 1_000_000_000
            || (seconds, nanos) < (self.seconds, self.nanos)
            || block == [0; 32]
            || evidence_hash == [0; 32]
            || self.blocks.len() >= MAX_BLOCKS
        {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        for e in evidence {
            if e.identity == [0; 32]
                || e.finalized_height != height
                || e.finalized_seconds != seconds
                || e.finalized_nanos != nanos
                || e.offense_nanos >= 1_000_000_000
                || (e.offense_seconds, e.offense_nanos) > (seconds, nanos)
                || e.offense_height < next.config.initial_height
                || e.offense_height > height
                || e.offense_seconds > seconds
                || next.evidence.iter().any(|old| old.identity == e.identity)
                || next.evidence.len() >= MAX_CLAIMS
            {
                return Err(Reject::Context);
            }
            next.evidence_assessment(e)?;
            next.evidence.push(e.clone());
        }
        next.height = height;
        next.seconds = seconds;
        next.nanos = nanos;
        next.blocks.insert(
            height,
            BlockRecord {
                seconds,
                nanos,
                block,
                evidence_hash,
                reward_atoms: 0,
                fee_atoms: 0,
                quote_backing: Units::ZERO,
                quote_supply: Units::ZERO,
                reserve_before: Units::ZERO,
                commission: Units::ZERO,
                minted: Units::ZERO,
                cost: Units::ZERO,
                rate_carry: 0,
            },
        );
        let mut exits = Vec::new();
        if let Some(scheduled) = next.schedules.remove(&height) {
            for id in scheduled.requests {
                let r = next.requests.get(&id).ok_or(Reject::State)?.clone();
                if r.result.is_some() || r.effective_height != Some(height) {
                    return Err(Reject::State);
                }
                let quote = next.pool;
                let (pool, assets) = quote.exit(r.pending.units)?;
                next.pool = pool;
                next.delegation = next.delegation.checked_sub(r.pending.units)?;
                next.held = next.held.checked_add(assets)?;
                let mut metadata = r.pending.clone();
                metadata.class = Class::Exit;
                metadata.reservation = [0; 32];
                metadata.units = assets;
                metadata.effective_height = height;
                metadata.maturity_seconds = u128::from(
                    seconds
                        .checked_add(next.config.unbonding_seconds)
                        .and_then(|v| v.checked_add(u64::from(nanos > 0)))
                        .ok_or(Reject::Bounds)?,
                );
                metadata.encode()?;
                let result = ExitResult {
                    request: id,
                    statement: r.statement,
                    effective_height: height,
                    effective_seconds: seconds,
                    effective_nanos: nanos,
                    block,
                    quote_backing: quote.backing,
                    quote_supply: quote.supply,
                    requested_units: r.pending.units,
                    metadata,
                    liability_deadline: seconds
                        .checked_add(next.config.evidence_seconds)
                        .ok_or(Reject::Bounds)?,
                };
                next.requests.get_mut(&id).ok_or(Reject::State)?.result = Some(result);
                exits.push(id);
            }
            next.current = scheduled.power;
            next.history.insert(height, scheduled.power);
        }
        next.validate()?;
        let effects = BlockEffects {
            validator_update: None,
            effective: next.current,
            exits,
            reward_atoms: 0,
            fee_atoms: 0,
        };
        next.in_progress = Some(effects.clone());
        *self = next;
        Ok(effects)
    }
    /// Complete the prepared block using only common-ledger funded amounts.
    pub(crate) fn finish_finalized(
        &mut self,
        reward_atoms: u64,
        fee_atoms: u64,
    ) -> Result<BlockEffects> {
        let mut next = self.clone();
        let begun = next.in_progress.take().ok_or(Reject::Context)?;
        let height = next.height;
        let reward = Units::from_atoms(reward_atoms)?.checked_add(Units::from_atoms(fee_atoms)?)?;
        let accrual = rewards::accrue(
            next.pool,
            next.commission.reserve,
            reward,
            next.commission_rate(),
            next.commission.rate_carry,
        )?;
        let record = next.blocks.get_mut(&height).ok_or(Reject::State)?;
        record.reward_atoms = reward_atoms;
        record.fee_atoms = fee_atoms;
        record.quote_backing = next.pool.backing;
        record.quote_supply = next.pool.supply;
        record.reserve_before = next.commission.reserve;
        record.commission = accrual.commission;
        record.minted = accrual.minted;
        record.cost = accrual.cost;
        record.rate_carry = accrual.rate_carry;
        next.pool = accrual.pool;
        next.operator = next.operator.checked_add(accrual.minted)?;
        next.commission.minted = next.commission.minted.checked_add(accrual.minted)?;
        next.commission.reserve = accrual.reserve;
        next.commission.rate_carry = accrual.rate_carry;
        next.funded_rewards = next
            .funded_rewards
            .checked_add(u128::from(reward.get()))
            .ok_or(Reject::Bounds)?;
        let mut validator_update = None;
        if next.is_snapshot(height) {
            let effective = height.checked_add(2).ok_or(Reject::Bounds)?;
            let ids = next
                .requests
                .iter()
                .filter(|(_, r)| r.result.is_none() && r.effective_height.is_none())
                .map(|(id, _)| *id)
                .collect::<Vec<_>>();
            let mut projected = next.pool;
            for id in &ids {
                projected = projected.exit(next.requests[id].pending.units)?.0;
            }
            let power = registry::select(
                next.pool_id,
                next.consensus,
                projected,
                next.operator,
                next.minimum,
            )?;
            for id in &ids {
                next.requests
                    .get_mut(id)
                    .ok_or(Reject::State)?
                    .effective_height = Some(effective);
            }
            if next
                .schedules
                .insert(
                    effective,
                    Scheduled {
                        emitted_height: height,
                        power,
                        requests: ids,
                    },
                )
                .is_some()
            {
                return Err(Reject::Conflict);
            }
            validator_update = Some(power);
        }
        next.validate()?;
        let effects = BlockEffects {
            validator_update,
            effective: next.current,
            exits: begun.exits,
            reward_atoms,
            fee_atoms,
        };
        *self = next;
        Ok(effects)
    }
    pub fn closure_metadata(&self, input: &Metadata) -> Result<Metadata> {
        if input.class != Class::Exit
            || input.pool != self.pool_id
            || input.role != Role::Delegation
        {
            return Err(Reject::Authorization);
        }
        let result = self
            .requests
            .values()
            .filter_map(|r| r.result.as_ref())
            .find(|r| r.metadata == *input)
            .ok_or(Reject::Context)?;
        // Every block from initialized height to the present was ingested contiguously.
        // All liable offenses ended before E; the E-based deadline is conservative.
        if self.height < result.effective_height
            || u128::from(self.seconds) < input.maturity_seconds
            || self.seconds <= result.liability_deadline
            || self.evidence_status() != EvidenceStatus::Complete
        {
            return Err(Reject::Authorization);
        }
        let mut output = input.clone();
        output.class = Class::Resolved;
        for e in &mut output.exposures {
            e.accounted = Units::ZERO;
            e.paid = Units::ZERO;
            e.debt = Units::ZERO;
        }
        output.encode()?;
        Ok(output)
    }
}
