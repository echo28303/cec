//! One pool's finite commission. Sources and activation stay with the common evaluator.
use super::*;
use cec_nam::{dpos::Exposure, genesis_partition::COMMISSION_SCALE};

/// Separate core-only rules identity. Native I5 enrollment still requires its own identity.
pub fn commission_core_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| {
        digest(
            b"CEC/DPoS/S05-P1/core-only/v1",
            &[
                &cec_nam::dpos::Artifacts::profile(),
                include_bytes!("rewards.rs"),
            ],
        )
    })
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CommissionKind {
    Shares,
    Reserve,
}
#[derive(Clone, PartialEq, Eq)]
pub struct CommissionCredit {
    pub identity: Id,
    pub kind: CommissionKind,
    pub from_height: u64,
    pub through_height: u64,
    /// Actual reducer block boundary; phase is given by `after_reward`.
    pub applied_height: u64,
    pub after_reward: bool,
    pub metadata: Metadata,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Commission {
    pub minted: Units,
    pub reserve: Units,
    pub claimed_units: Units,
    pub claimed_reserve: Units,
    pub rate_carry: u32,
    pub credits: BTreeMap<Id, CommissionCredit>,
}
impl Default for Commission {
    fn default() -> Self {
        Self {
            minted: Units::ZERO,
            reserve: Units::ZERO,
            claimed_units: Units::ZERO,
            claimed_reserve: Units::ZERO,
            rate_carry: 0,
            credits: BTreeMap::new(),
        }
    }
}
/// Pure bounded arithmetic used by execution and canonical validation.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Accrual {
    pub pool: Pool,
    pub commission: Units,
    pub minted: Units,
    pub cost: Units,
    pub reserve: Units,
    pub rate_carry: u32,
}
pub(super) fn accrue(
    pool: Pool,
    reserve: Units,
    gross: Units,
    rate: u32,
    carry: u32,
) -> Result<Accrual> {
    if pool.supply == Units::ZERO
        || pool.backing < pool.supply
        || rate > COMMISSION_SCALE
        || carry >= COMMISSION_SCALE
    {
        return Err(Reject::State);
    }
    // Admission/supply owns the funding; check its total envelope before arithmetic.
    pool.backing.checked_add(reserve)?.checked_add(gross)?;
    let numerator = u128::from(gross.get()) * u128::from(rate) + u128::from(carry);
    let commission = Units::new((numerator / u128::from(COMMISSION_SCALE)) as u64)?;
    let rate_carry = (numerator % u128::from(COMMISSION_SCALE)) as u32;
    let net = gross.checked_sub(commission)?;
    let post_net = Pool::new(pool.backing.checked_add(net)?, pool.supply)?;
    let available = reserve.checked_add(commission)?;
    let minted = Units::new(
        (u128::from(available.get()) * u128::from(pool.supply.get())
            / u128::from(post_net.backing.get())) as u64,
    )?;
    if minted == Units::ZERO {
        return Ok(Accrual {
            pool: post_net,
            commission,
            minted,
            cost: Units::ZERO,
            reserve: available,
            rate_carry,
        });
    }
    let (pool, entry) = post_net.deposit_units(minted, available)?;
    Ok(Accrual {
        pool,
        commission,
        minted,
        cost: entry.cost,
        reserve: entry.carry,
        rate_carry,
    })
}
impl State {
    pub fn commission_rate(&self) -> u32 {
        self.genesis.partition().pools()[0].registration.commission
    }
    pub fn financial_owner(&self) -> FieldBytes {
        self.genesis.partition().pools()[0]
            .registration
            .financial_owner
    }
    pub fn commission_credits(&self) -> &BTreeMap<Id, CommissionCredit> {
        &self.commission.credits
    }
    fn completed_height(&self) -> u64 {
        self.height - u64::from(self.in_progress.is_some())
    }
    pub fn commission_credit(&self, kind: CommissionKind) -> Result<CommissionCredit> {
        if self.config.local_profile != commission_core_profile() {
            return Err(Reject::Authorization);
        }
        let units = match kind {
            CommissionKind::Shares => self
                .commission
                .minted
                .checked_sub(self.commission.claimed_units)?,
            CommissionKind::Reserve => self.commission.reserve,
        };
        if units == Units::ZERO {
            return Err(Reject::Authorization);
        }
        let through = self.completed_height();
        let from = self
            .commission
            .credits
            .values()
            .filter(|c| c.kind == kind)
            .map(|c| c.through_height)
            .max()
            .unwrap_or(self.config.initial_height - 1)
            + 1;
        let identity = self.credit_identity(kind, from, through, units)?;
        Ok(CommissionCredit {
            identity,
            kind,
            from_height: from,
            through_height: through,
            applied_height: self.height + u64::from(self.in_progress.is_none()),
            after_reward: false,
            metadata: Metadata {
                pool: self.pool_id,
                role: Role::SelfBond,
                class: match kind {
                    CommissionKind::Shares => Class::Active,
                    CommissionKind::Reserve => Class::BondedReserve,
                },
                units,
                effective_height: from,
                maturity_seconds: 0,
                reservation: [0; 32],
                exposures: vec![Exposure::new(identity, units)],
            },
        })
    }
    fn credit_identity(
        &self,
        kind: CommissionKind,
        from: u64,
        through: u64,
        units: Units,
    ) -> Result<Id> {
        if from > through {
            return Err(Reject::Context);
        }
        let mut origin = Vec::new();
        for (h, b) in self.blocks.range(self.config.initial_height..=through) {
            origin.extend(h.to_le_bytes());
            if *h < through {
                origin.extend(b.block);
            }
            origin.extend(b.reward_atoms.to_le_bytes());
            origin.extend(b.fee_atoms.to_le_bytes());
            origin.extend(b.commission.get().to_le_bytes());
            origin.extend(b.minted.get().to_le_bytes());
        }
        Ok(digest(
            b"CEC/DPoS/commission-credit/v1",
            &[
                &self.binding,
                &[match kind {
                    CommissionKind::Shares => 1,
                    CommissionKind::Reserve => 2,
                }],
                &from.to_le_bytes(),
                &through.to_le_bytes(),
                &units.encode(),
                &origin,
            ],
        ))
    }
    pub(super) fn pending_credit(&self, id: Id) -> Result<CommissionCredit> {
        [CommissionKind::Shares, CommissionKind::Reserve]
            .into_iter()
            .filter_map(|kind| self.commission_credit(kind).ok())
            .find(|c| c.identity == id)
            .ok_or(Reject::Authorization)
    }
    pub(super) fn commission_claim_budget(&self, id: Id) -> Result<u32> {
        self.pending_credit(id)?;
        // Two reserved final adoptions (8 each). Earlier optional adoptions must
        // leave these intact; no reward event consumes append/claim capacity.
        Ok(
            if self.completed_height() == self.config.initial_height + MAX_BLOCKS as u64 - 1 {
                8
            } else {
                0
            },
        )
    }
    pub(super) fn materialize_credit(&mut self, id: Id, after_reward: bool) -> Result<()> {
        let mut credit = self.pending_credit(id)?;
        if after_reward {
            credit.applied_height = self.height;
            credit.after_reward = true;
        }
        match credit.kind {
            CommissionKind::Shares => {
                self.commission.claimed_units = self
                    .commission
                    .claimed_units
                    .checked_add(credit.metadata.units)?
            }
            CommissionKind::Reserve => {
                self.commission.reserve =
                    self.commission.reserve.checked_sub(credit.metadata.units)?;
                self.commission.claimed_reserve = self
                    .commission
                    .claimed_reserve
                    .checked_add(credit.metadata.units)?;
                self.held = self.held.checked_add(credit.metadata.units)?;
            }
        }
        if self.commission.credits.insert(id, credit).is_some() {
            return Err(Reject::Conflict);
        }
        Ok(())
    }
    pub(super) fn validate_commission(&self) -> Result<()> {
        if self.commission.rate_carry >= COMMISSION_SCALE
            || self.commission.claimed_units > self.commission.minted
            || self.commission.credits.len() > MAX_CLAIMS
            || self.pool.backing < self.pool.supply
        {
            return Err(Reject::State);
        }
        let mut shares = Units::ZERO;
        let mut reserve = Units::ZERO;
        for (id, c) in &self.commission.credits {
            if *id != c.identity
                || !self.consumed.contains(id)
                || c.metadata.units == Units::ZERO
                || c.from_height < self.config.initial_height
                || c.through_height > self.height
                || c.applied_height != c.through_height + u64::from(!c.after_reward)
                || c.applied_height > self.height
                || self.credit_identity(
                    c.kind,
                    c.from_height,
                    c.through_height,
                    c.metadata.units,
                )? != *id
                || c.metadata.pool != self.pool_id
                || c.metadata.role != Role::SelfBond
                || c.metadata.effective_height != c.from_height
                || c.metadata.maturity_seconds != 0
                || c.metadata.reservation != [0; 32]
                || c.metadata.exposures != vec![Exposure::new(*id, c.metadata.units)]
            {
                return Err(Reject::State);
            }
            match c.kind {
                CommissionKind::Shares => {
                    if c.metadata.class != Class::Active {
                        return Err(Reject::State);
                    }
                    shares = shares.checked_add(c.metadata.units)?;
                }
                CommissionKind::Reserve => {
                    if c.metadata.class != Class::BondedReserve {
                        return Err(Reject::State);
                    }
                    reserve = reserve.checked_add(c.metadata.units)?;
                }
            }
        }
        for kind in [CommissionKind::Shares, CommissionKind::Reserve] {
            let mut prior = self.config.initial_height - 1;
            let mut prior_minted = Units::ZERO;
            let mut ordered = self
                .commission
                .credits
                .values()
                .filter(|c| c.kind == kind)
                .collect::<Vec<_>>();
            ordered.sort_by_key(|c| c.through_height);
            for c in ordered {
                if c.from_height != prior + 1 || c.through_height < c.from_height {
                    return Err(Reject::State);
                }
                if kind == CommissionKind::Shares {
                    let total = self
                        .blocks
                        .range(..=c.through_height)
                        .try_fold(Units::ZERO, |sum, (_, b)| sum.checked_add(b.minted))?;
                    if total.checked_sub(prior_minted)? != c.metadata.units {
                        return Err(Reject::State);
                    }
                    prior_minted = total;
                }
                prior = c.through_height;
            }
        }
        if shares != self.commission.claimed_units || reserve != self.commission.claimed_reserve {
            return Err(Reject::State);
        }
        Ok(())
    }
}
