//! One pool's finite commission. Sources and activation stay with the common evaluator.
use super::*;
use cec_nam::{
    dpos::{CommissionSelection, Exposure},
    genesis_partition::COMMISSION_SCALE,
};

/// Separate core-only rules identity. Native I5 enrollment still requires its own identity.
pub fn commission_core_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| {
        digest(
            b"CEC/DPoS/S05-P2/core-only/v1",
            &[
                &cec_nam::dpos::Artifacts::profile(),
                include_bytes!("rewards.rs"),
                include_bytes!("retained_history.rs"),
                include_bytes!("history_receipt.rs"),
                include_bytes!("../history_work.rs"),
                include_bytes!("retained_blocks.rs"),
                include_bytes!("retained_mints.rs"),
                include_bytes!("mod.rs"),
                include_bytes!("registry.rs"),
                include_bytes!("scheduler.rs"),
                include_bytes!("redelegation.rs"),
                include_bytes!("accountant.rs"),
                include_bytes!("monetary_retained_evidence.rs"),
                include_bytes!("monetary_retained_partial.rs"),
                include_bytes!("monetary_records_debits.rs"),
                include_bytes!("monetary_records_lineage.rs"),
                include_bytes!("monetary_retained_projection.rs"),
                include_bytes!("retained_evidence.rs"),
                include_bytes!("retained_claims.rs"),
                include_bytes!("retained_operations.rs"),
                include_bytes!("retained_controls.rs"),
                include_bytes!("codec.rs"),
                include_bytes!("horizon.rs"),
                include_bytes!("reserve.rs"),
                include_bytes!("target.rs"),
            ],
        )
    })
}
/// The handover contract changes financial signing and durable transfer bytes.
/// Its context is disjoint from reward-only native P3 and the earlier P2 core.
pub fn financial_handover_core_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| {
        digest(
            b"CEC/DPoS/S05-P4/core-only/v1",
            &[
                &commission_core_profile(),
                include_bytes!("../../../cec-core/src/handover.rs"),
                include_bytes!("../../../cec-core/src/protocol.rs"),
                include_bytes!("../../../cec-core/src/protocol_handover.rs"),
                include_bytes!("../../../cec-core/src/certificate.rs"),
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
    /// Current live Reserve generation; zero for SHARE.
    pub reserve_predecessor: u64,
    pub metadata: Metadata,
}
impl CommissionCredit {
    pub fn reserve_selection(&self) -> Option<cec_nam::dpos::ReserveSelection> {
        (self.kind == CommissionKind::Reserve).then_some(cec_nam::dpos::ReserveSelection {
            pool: self.metadata.pool,
            predecessor: self.reserve_predecessor,
        })
    }
    pub fn selection(&self) -> CommissionSelection {
        CommissionSelection {
            predecessor: self.from_height - 1,
            through_height: self.through_height,
        }
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct Commission {
    pub minted: Shares,
    pub reserve: Units,
    pub claimed_units: Shares,
    pub claimed_reserve: Shares,
    pub rate_carry: u32,
    pub reserve_predecessor: u64,
    pub reserve_results: BTreeMap<Id, ReserveResult>,
    pub credits: BTreeMap<Id, CommissionCredit>,
}
impl Default for Commission {
    fn default() -> Self {
        Self {
            minted: Shares::ZERO,
            reserve: Units::ZERO,
            claimed_units: Shares::ZERO,
            claimed_reserve: Shares::ZERO,
            rate_carry: 0,
            reserve_predecessor: 0,
            reserve_results: BTreeMap::new(),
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
    accrue_inner(pool, reserve, gross, rate, carry)
}
/// Only the S07 reducer's authenticated removal-lag path may use this quote.
/// A zero book has no finite conversion price: preserve the operator-owned
/// commission in Reserve, and credit only the actual residual reward to rights.
pub(super) fn accrue_lag(
    pool: Pool,
    reserve: Units,
    gross: Units,
    rate: u32,
    carry: u32,
) -> Result<Accrual> {
    if pool.backing != Units::ZERO
        || pool.supply != Units::ZERO
        || rate > COMMISSION_SCALE
        || carry >= COMMISSION_SCALE
    {
        return Err(Reject::State);
    }
    reserve.checked_add(gross)?;
    let numerator = u128::from(gross.get()) * u128::from(rate) + u128::from(carry);
    let commission = Units::new(
        u64::try_from(numerator / u128::from(COMMISSION_SCALE)).map_err(|_| Reject::Bounds)?,
    )?;
    Ok(Accrual {
        pool: Pool::new(
            gross.checked_sub(commission)?,
            gross.checked_sub(commission)?,
        )?,
        commission,
        minted: Units::ZERO,
        cost: Units::ZERO,
        reserve: reserve.checked_add(commission)?,
        rate_carry: (numerator % u128::from(COMMISSION_SCALE)) as u32,
    })
}

fn accrue_inner(
    pool: Pool,
    reserve: Units,
    gross: Units,
    rate: u32,
    carry: u32,
) -> Result<Accrual> {
    if pool.supply == Units::ZERO
        || pool.backing == Units::ZERO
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
/// Effective or prospectively committed exact fixed-point pricing.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommissionTerms {
    pub current: u32,
    pub maximum: u32,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct CommissionChange {
    pub request: Id,
    pub accepted_height: u64,
    pub snapshot_height: u64,
    pub effective_height: u64,
    pub terms: CommissionTerms,
}
impl State {
    /// Bound to stable identity and immutable original ownership, never today's
    /// consensus key. Historical rewards query their own block coordinate.
    pub fn commission_terms_at(&self, pool: Id, height: u64) -> Result<CommissionTerms> {
        let row = self.live.get(&pool).ok_or(Reject::Context)?;
        if height < row.registered_height {
            return Err(Reject::Context);
        }
        let mut terms = CommissionTerms {
            current: row.origin.commission,
            maximum: row.origin.maximum_commission,
        };
        if self.retained_controls.is_some() {
            return Ok(self
                .retained_commission_at(pool, height)?
                .map_or(terms, |c| c.terms));
        }
        for change in self.commission_changes(pool)? {
            if change.effective_height <= height {
                terms = change.terms;
            }
        }
        Ok(terms)
    }
    pub fn commission_rate_at(&self, pool: Id, height: u64) -> Result<u32> {
        Ok(self.commission_terms_at(pool, height)?.current)
    }
    pub fn commission_rate(&self, pool: Id) -> Result<u32> {
        self.commission_rate_at(pool, self.height)
    }
    fn commission_changes(&self, pool: Id) -> Result<Vec<CommissionChange>> {
        let mut changes = Vec::new();
        for (id, receipt) in &self.controls {
            let request = receipt.request()?;
            if request.pool != pool {
                continue;
            }
            if let cec_nam::dpos::admin::ControlAction::Commission { current, maximum } =
                request.action
            {
                let snapshot = self.routine_snapshot_including(receipt.accepted_height)?;
                changes.push(CommissionChange {
                    request: *id,
                    accepted_height: receipt.accepted_height,
                    snapshot_height: snapshot,
                    effective_height: snapshot.checked_add(2).ok_or(Reject::Bounds)?,
                    terms: CommissionTerms { current, maximum },
                });
            }
        }
        changes.sort_by_key(|c| (c.accepted_height, c.request));
        Ok(changes)
    }
    /// Accepted pending commitment is distinct from E's effective pricing.
    pub fn pending_commission(&self, pool: Id) -> Result<Option<CommissionChange>> {
        self.registration(pool)?;
        if self.retained_controls.is_some() {
            let row = self.candidate(pool).ok_or(Reject::Context)?;
            if row.commission_effective_height > self.height {
                return self
                    .retained_commission_at(pool, row.commission_effective_height)?
                    .map(Some)
                    .ok_or(Reject::State);
            }
            return Ok(None);
        }
        let mut pending = self
            .commission_changes(pool)?
            .into_iter()
            .filter(|c| c.effective_height > self.height);
        let result = pending.next();
        if pending.next().is_some() {
            return Err(Reject::State);
        }
        Ok(result)
    }
    pub fn financial_owner(&self, pool: Id) -> Result<FieldBytes> {
        Ok(self.registration(pool)?.financial_owner)
    }
    pub fn commission_credit_predecessor(&self, pool: Id, kind: CommissionKind) -> Result<u64> {
        self.credit_predecessor(pool, kind)
    }
    pub(super) fn credit_predecessor(&self, pool: Id, kind: CommissionKind) -> Result<u64> {
        let p = self.account(pool)?;
        Ok(if let Some(rows) = &self.retained_claims {
            rows.credit_predecessor(pool, kind)?
        } else {
            p.commission
                .credits
                .values()
                .filter(|c| c.kind == kind)
                .map(|c| c.through_height)
                .max()
        }
        .unwrap_or(self.config.initial_height - 1))
    }
    pub fn commission_credit_record(&self, pool: Id, id: Id) -> Result<Option<CommissionCredit>> {
        self.account(pool)?;
        match &self.retained_claims {
            Some(rows) => Ok(rows.credit(id)?.filter(|c| c.metadata.pool == pool)),
            None => Ok(self.account(pool)?.commission.credits.get(&id).cloned()),
        }
    }
    /// Borrow the selected immutable credit history with bounded page scratch.
    /// Each row retains storage/decoding failures for the owning caller.
    pub fn commission_credit_records(
        &self,
        pool: Id,
    ) -> Result<Box<dyn Iterator<Item = Result<CommissionCredit>> + '_>> {
        self.credit_rows(pool)
    }
    pub(super) fn credit_rows(
        &self,
        pool: Id,
    ) -> Result<Box<dyn Iterator<Item = Result<CommissionCredit>> + '_>> {
        self.account(pool)?;
        if let Some(rows) = &self.retained_claims {
            return Ok(Box::new(rows.credit_rows(pool)));
        }
        let mut credits = self
            .account(pool)?
            .commission
            .credits
            .values()
            .cloned()
            .collect::<Vec<_>>();
        credits.sort_by_key(|c| {
            (
                match c.kind {
                    CommissionKind::Shares => 1,
                    CommissionKind::Reserve => 2,
                },
                c.through_height,
            )
        });
        Ok(Box::new(credits.into_iter().map(Ok)))
    }
    pub(super) fn phase_credits(
        &self,
        pool: Id,
        height: u64,
        after: bool,
    ) -> Result<Vec<CommissionCredit>> {
        if let Some(rows) = &self.retained_claims {
            return rows.phase_credits(pool, height, after);
        }
        Ok(self
            .account(pool)?
            .commission
            .credits
            .values()
            .filter(|c| c.applied_height == height && c.after_reward == after)
            .cloned()
            .collect())
    }
    pub fn commission_credits(&self, pool: Id) -> Result<&BTreeMap<Id, CommissionCredit>> {
        if self.config.retained_frontier() {
            return Err(Reject::Context);
        }
        Ok(&self.account(pool)?.commission.credits)
    }
    pub(super) fn completed_height(&self) -> u64 {
        self.height - u64::from(self.in_progress.is_some())
    }
    pub fn commission_credit(&self, pool: Id, kind: CommissionKind) -> Result<CommissionCredit> {
        self.credit_at(pool, kind, self.completed_height(), false)
    }
    /// Select only minted shares from an independently authenticated completed
    /// prefix. Later rewards cannot alter this source or selected amount.
    pub fn commission_credit_through(&self, pool: Id, through: u64) -> Result<CommissionCredit> {
        self.credit_at(pool, CommissionKind::Shares, through, false)
    }
    /// Core terminal construction. The containing block cannot hash a proof
    /// which already commits that same block hash. This quote is valid only for
    /// the separate post-reward action in that exact completed block.
    pub fn commission_credit_after_reward(
        &self,
        pool: Id,
        kind: CommissionKind,
    ) -> Result<CommissionCredit> {
        if self.in_progress.is_some() {
            return Err(Reject::Context);
        }
        self.credit_at(pool, kind, self.completed_height(), true)
    }
    pub(super) fn minted_through(&self, pool: Id, through: u64) -> Result<Shares> {
        if through < self.config.initial_height - 1 || through > self.completed_height() {
            return Err(Reject::Context);
        }
        if through == self.config.initial_height - 1 {
            return Ok(Shares::ZERO);
        }
        if let Some(sum) = self.checked_minted_prefix(pool, through)? {
            return Ok(sum);
        }
        if let Some(history) = &self.retained_blocks {
            if let Some(sum) = history.minted_through(pool, through)? {
                for (height, record) in self.blocks.range(..=through) {
                    if history.get(*height)?.as_ref() != Some(record) {
                        return Err(Reject::State);
                    }
                }
                self.retain_checked_minted(pool, through, sum)?;
                return Ok(sum);
            }
        }
        let mut expected = self.config.initial_height;
        let mut sum = Shares::ZERO;
        for (index, row) in self
            .history_records(self.config.initial_height, through)
            .enumerate()
        {
            if self.config.retained_history() && index % retained_blocks::HISTORY_PAGE_ROWS == 0 {
                crate::history_work::checkpoint()?;
            }
            let (height, record) = row?;
            if height != expected {
                return Err(Reject::Context);
            }
            expected = expected.checked_add(1).ok_or(Reject::Bounds)?;
            sum = sum.checked_add(
                record
                    .allocations
                    .get(&pool)
                    .map_or(Units::ZERO, |a| a.minted),
            )?;
        }
        if expected != through.checked_add(1).ok_or(Reject::Bounds)? {
            return Err(Reject::Context);
        }
        self.retain_checked_minted(pool, through, sum)?;
        Ok(sum)
    }
    fn credit_at(
        &self,
        pool: Id,
        kind: CommissionKind,
        through: u64,
        after_reward: bool,
    ) -> Result<CommissionCredit> {
        if !self.config.commission_enabled()
            || through > self.completed_height()
            || through < self.config.initial_height
            || (after_reward && (through != self.height || self.in_progress.is_some()))
        {
            return Err(Reject::Authorization);
        }
        let p = self.account(pool)?;
        let predecessor = self.credit_predecessor(pool, kind)?;
        if through <= predecessor {
            return Err(Reject::Conflict);
        }
        let units = match kind {
            CommissionKind::Shares => {
                if self.minted_through(pool, predecessor)? != p.commission.claimed_units {
                    return Err(Reject::State);
                }
                self.minted_through(pool, through)?
                    .checked_sub(p.commission.claimed_units)?
            }
            CommissionKind::Reserve => {
                if through != self.completed_height() {
                    return Err(Reject::Authorization);
                }
                p.commission.reserve.into()
            }
        };
        if units == Units::ZERO {
            return Err(Reject::Authorization);
        }
        let from = predecessor + 1;
        let reserve_predecessor = if kind == CommissionKind::Reserve {
            p.commission.reserve_predecessor
        } else {
            0
        };
        let identity = self.credit_identity(
            pool,
            kind,
            from,
            through,
            units,
            after_reward,
            reserve_predecessor,
        )?;
        Ok(CommissionCredit {
            identity,
            kind,
            from_height: from,
            through_height: through,
            applied_height: if after_reward {
                self.height
            } else {
                self.height + u64::from(self.in_progress.is_none())
            },
            after_reward,
            reserve_predecessor,
            metadata: Metadata {
                pool,
                role: Role::SelfBond,
                class: match kind {
                    CommissionKind::Shares => Class::Active,
                    CommissionKind::Reserve => Class::BondedReserve,
                },
                units,
                effective_height: from,
                maturity_seconds: 0,
                reservation: [0; 32],
                target_lineage: [0; 32],
                move_lineage: [0; 32],
                exposures: vec![Exposure::new(identity, units)],
            },
        })
    }
    fn credit_identity(
        &self,
        pool: Id,
        kind: CommissionKind,
        from: u64,
        through: u64,
        units: Shares,
        after_reward: bool,
        reserve_predecessor: u64,
    ) -> Result<Id> {
        if from > through {
            return Err(Reject::Context);
        }
        let query = Self::credit_query(
            pool,
            kind,
            from,
            through,
            units,
            after_reward,
            reserve_predecessor,
        );
        if let Some(identity) = self.checked_prefix(&query)? {
            return Ok(identity);
        }
        let mut cursor = self.credit_prefix_cursor(
            pool,
            kind,
            from,
            through,
            units,
            after_reward,
            reserve_predecessor,
        );
        while !cursor.step(retained_history::PREFIX_STEP_ROWS)? {}
        let identity = cursor.finish()?;
        self.retain_checked_prefix(query, identity)?;
        Ok(identity)
    }
    pub(super) fn credit_prefix_cursor(
        &self,
        pool: Id,
        kind: CommissionKind,
        from: u64,
        through: u64,
        units: Shares,
        after_reward: bool,
        reserve_predecessor: u64,
    ) -> retained_history::PrefixCursor<'_> {
        let cursor = retained_history::PrefixCursor::new(
            self.history_records(self.config.initial_height, through),
            pool,
            through,
            retained_history::PrefixKind::Credit { after_reward },
            b"CEC/DPoS/commission-credit/v3",
            &[
                &self.binding,
                &pool,
                &[match kind {
                    CommissionKind::Shares => 1,
                    CommissionKind::Reserve => 2,
                }],
                &from.to_le_bytes(),
                &through.to_le_bytes(),
                &units.encode(),
                &[u8::from(after_reward)],
                &reserve_predecessor.to_le_bytes(),
            ],
            0,
        );
        cursor.scheduled(self.config.retained_history())
    }
    pub(super) fn statement_credit(
        &self,
        s: &cec_nam::dpos::Statement,
    ) -> Result<CommissionCredit> {
        let pool = s.outputs.first().ok_or(Reject::Encoding)?.1.pool;
        let after_reward = s.action == cec_nam::dpos::Action::AdoptCommission;
        let credit = if let Some(selection) = s.commission_selection {
            let credit = self.credit_at(
                pool,
                CommissionKind::Shares,
                selection.through_height,
                after_reward,
            )?;
            if credit.selection() != selection {
                return Err(Reject::Conflict);
            }
            credit
        } else {
            self.credit_at(
                pool,
                CommissionKind::Reserve,
                self.completed_height(),
                after_reward,
            )?
        };
        if credit.kind == CommissionKind::Reserve {
            let expected = self.reserve_selection(pool)?;
            expected.predecessor.checked_add(1).ok_or(Reject::Bounds)?;
            if (self.config.reserve_capture() && s.reserve_selection != Some(expected))
                || s.reserve_selection
                    .is_some_and(|selection| selection != expected)
            {
                return Err(Reject::Conflict);
            }
        }
        if credit.identity != s.entitlement {
            return Err(Reject::Authorization);
        }
        Ok(credit)
    }
    pub(super) fn commission_claim_budget(&self, credit: &CommissionCredit) -> u32 {
        // Optional earlier prefixes leave both prepaid final adoptions intact.
        if credit.through_height == self.config.initial_height + self.lifetime_native_height() - 1 {
            8
        } else {
            0
        }
    }
    pub(super) fn materialize_credit(&mut self, credit: CommissionCredit) -> Result<()> {
        self.charge_claim_rows(3 + u64::from(credit.kind == CommissionKind::Reserve))?;
        let economic_credit = credit.clone();
        let p = self.account_mut(credit.metadata.pool)?;
        match credit.kind {
            CommissionKind::Shares => {
                p.commission.claimed_units = p
                    .commission
                    .claimed_units
                    .checked_add(credit.metadata.units)?
            }
            CommissionKind::Reserve => {
                if credit.reserve_predecessor != p.commission.reserve_predecessor {
                    return Err(Reject::Conflict);
                }
                p.commission.reserve_predecessor = p
                    .commission
                    .reserve_predecessor
                    .checked_add(1)
                    .ok_or(Reject::Bounds)?;
                p.commission.reserve = p.commission.reserve.checked_sub(credit.metadata.units)?;
                p.commission.claimed_reserve = p
                    .commission
                    .claimed_reserve
                    .checked_add(credit.metadata.units)?;
                p.held = p.held.checked_add(credit.metadata.units)?;
            }
        }
        if let Some(rows) = &mut self.retained_claims {
            rows.insert_credit(&credit)?;
        } else if self
            .account_mut(credit.metadata.pool)?
            .commission
            .credits
            .insert(credit.identity, credit)
            .is_some()
        {
            return Err(Reject::Conflict);
        }
        if self.config.pr01_h() && economic_credit.kind == CommissionKind::Reserve {
            self.update_economic(|state, book| {
                state.economic_reserve_credit(book, &economic_credit)
            })?;
        }
        Ok(())
    }
    pub(super) fn validate_commission(&self, pool: Id) -> Result<()> {
        self.validate_commission_inner(pool, !self.config.retained_history())
    }
    // External decode/genesis replay owns complete history validation. The
    // live retained path checks changed credits at normal statement acceptance
    // and carries an exact immutable-prefix receipt between transitions.
    pub(super) fn audit_commission_history(&self, pool: Id) -> Result<()> {
        self.validate_commission_inner(pool, true)
    }
    fn validate_commission_inner(&self, pool: Id, audit_history: bool) -> Result<()> {
        let p = self.account(pool)?;
        if p.commission.rate_carry >= COMMISSION_SCALE
            || p.commission.claimed_units > p.commission.minted
            || p.commission.credits.len() > MAX_CLAIMS
            || (!self.config.pr01_h() && p.pool.backing < p.pool.supply)
        {
            return Err(Reject::State);
        }
        if self.config.retained_frontier() && !audit_history {
            return Ok(());
        }
        let mut shares = Shares::ZERO;
        let mut reserve = Shares::ZERO;
        let mut prior = [self.config.initial_height - 1; 2];
        let mut prior_minted = Shares::ZERO;
        for credit in self.credit_rows(pool)? {
            let c = credit?;
            let id = c.identity;
            let index = usize::from(c.kind == CommissionKind::Reserve);
            if c.from_height != prior[index].checked_add(1).ok_or(Reject::Bounds)?
                || c.through_height < c.from_height
            {
                return Err(Reject::State);
            }
            if c.kind == CommissionKind::Shares && audit_history {
                let total = self.minted_through(pool, c.through_height)?;
                if total.checked_sub(prior_minted)? != c.metadata.units {
                    return Err(Reject::State);
                }
                prior_minted = total;
            }
            prior[index] = c.through_height;
            if id != c.identity
                || !self.source_consumed_checked(id)?
                || c.metadata.units == Units::ZERO
                || c.from_height < self.config.initial_height
                || c.through_height > self.height
                || (c.after_reward && c.applied_height != c.through_height)
                || (!c.after_reward && c.applied_height <= c.through_height)
                || c.applied_height > self.height
                || (audit_history
                    && self.credit_identity(
                        pool,
                        c.kind,
                        c.from_height,
                        c.through_height,
                        c.metadata.units,
                        c.after_reward,
                        c.reserve_predecessor,
                    )? != id)
                || c.metadata.pool != pool
                || c.metadata.role != Role::SelfBond
                || c.metadata.effective_height != c.from_height
                || c.metadata.maturity_seconds != 0
                || c.metadata.reservation != [0; 32]
                || c.metadata.exposures != vec![Exposure::new(id, c.metadata.units)]
            {
                return Err(Reject::State);
            }
            match c.kind {
                CommissionKind::Shares => {
                    if c.metadata.class != Class::Active || c.reserve_predecessor != 0 {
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
        let mut realized = Shares::ZERO;
        for record in self.reserve_result_records(pool)? {
            let r = record?;
            if r.realized_height.is_some() {
                realized = realized.checked_add(r.amount)?;
            }
        }
        if shares != p.commission.claimed_units
            || reserve.checked_add(realized)? != p.commission.claimed_reserve
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}

#[cfg(test)]
mod lag_tests {
    use super::*;

    #[test]
    fn a2_positive_reserve_preflight_uses_unchanged_funded_rounding() {
        use cec_nam::dpos::Q;
        // No keys, genesis, witnesses or proofs: price the proposed equal-pool
        // fixture before creating its sole signed native primary. Four equal
        // ten-atom self bonds split the actual four-million-atom subsidy equally.
        let u = |n| Units::new(n).unwrap();
        let mut pool = Pool::new(u(10 * Q), u(10 * Q)).unwrap();
        let mut reserve = Units::ZERO;
        let mut carry = 0;
        let expected = [
            11347, 119617, 126767, 177605, 43803, 17137, 221635, 91306, 56771, 162097, 210380,
            402823, 399041, 576233, 302423, 90220, 111238, 362037, 80563, 81064, 734510, 334494,
        ];
        for (index, expected_reserve) in expected.into_iter().enumerate() {
            let next = accrue(pool, reserve, u(1_000_000 * Q), 250_000, carry).unwrap();
            assert!(next.minted > Units::ZERO);
            assert_eq!(next.reserve, u(expected_reserve));
            assert_eq!(next.rate_carry, 0);
            assert_eq!(
                next.pool.backing.checked_add(next.reserve).unwrap(),
                u(10 * Q + (index as u64 + 1) * 1_000_000 * Q)
            );
            pool = next.pool;
            reserve = next.reserve;
            carry = next.rate_carry;
        }
        assert_eq!(pool.backing, u(90_111_706_466));
        assert_eq!(pool.supply, u(109_165));
        assert_eq!(reserve.atoms_and_carry(), (81, u(2718)));
    }

    #[test]
    fn zero_net_lag_commission_retains_operator_reserve_and_exact_carry() {
        let u = |n| Units::new(n).unwrap();
        let zero = Pool::new(u(0), u(0)).unwrap();
        assert_eq!(
            accrue(zero, u(3), u(10), COMMISSION_SCALE / 4, 0),
            Err(Reject::State)
        );
        let first = accrue_lag(zero, u(3), u(10), COMMISSION_SCALE / 4, 0).unwrap();
        assert_eq!(first.commission, u(2));
        assert_eq!(first.reserve, u(5));
        assert_eq!(first.rate_carry, COMMISSION_SCALE / 2);
        assert_eq!(first.minted, u(0));
        assert_eq!(first.cost, u(0));
        assert_eq!(first.pool.backing, u(8));
        assert_eq!(first.pool.supply, u(8));
        let second = accrue_lag(
            zero,
            first.reserve,
            u(2),
            COMMISSION_SCALE / 4,
            first.rate_carry,
        )
        .unwrap();
        assert_eq!(second.commission, u(1));
        assert_eq!(second.reserve, u(6));
        assert_eq!(second.rate_carry, 0);
        assert_eq!(second.pool.backing, u(1));
        assert_eq!(
            first
                .pool
                .backing
                .checked_add(second.pool.backing)
                .unwrap()
                .checked_add(second.reserve.checked_sub(u(3)).unwrap()),
            Ok(u(12))
        );
        assert_eq!(accrue_lag(first.pool, u(0), u(1), 0, 0), Err(Reject::State));
        assert_eq!(
            accrue_lag(zero, u(0), u(1), COMMISSION_SCALE + 1, 0),
            Err(Reject::State)
        );
    }
}
