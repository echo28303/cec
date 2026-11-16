//! Execution-time reserve requests reuse the pool accountant and held assets.
use super::*;
use cec_nam::dpos::{Action, Exposure, ReserveSelection, Statement};

pub fn reserve_core_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| {
        digest(
            b"CEC/DPoS/S06-P7/core-only/v1",
            &[
                &financial_handover_core_profile(),
                include_bytes!("reserve.rs"),
                include_bytes!("../descriptor.rs"),
                include_bytes!("../../../cec-store/src/financial_handover.rs"),
                include_bytes!("../../../cec-store/src/validation.rs"),
                include_bytes!("../../../cec-store/src/writer.rs"),
            ],
        )
    })
}

/// Immutable pre-reward result. Realization changes representation only.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReserveResult {
    pub identity: Id,
    pub source: Id,
    pub statement: Id,
    pub pool: Id,
    pub predecessor: u64,
    pub applied_height: u64,
    pub applied_seconds: u64,
    pub applied_nanos: u32,
    pub block: Id,
    /// Complete prior funded economics and preceding reserve-consumption lineage.
    pub origin: Id,
    pub origin_height: u64,
    pub amount: Units,
    pub realized_height: Option<u64>,
}
impl ReserveResult {
    pub(super) fn computed_identity(&self, binding: Id) -> Id {
        digest(
            b"CEC/DPoS/frozen-reserve-result/v1",
            &[
                &binding,
                &self.source,
                &self.statement,
                &self.pool,
                &self.predecessor.to_le_bytes(),
                &self.applied_height.to_le_bytes(),
                &self.applied_seconds.to_le_bytes(),
                &self.applied_nanos.to_le_bytes(),
                &self.block,
                &self.origin,
                &self.origin_height.to_le_bytes(),
                &self.amount.encode(),
            ],
        )
    }
    pub fn metadata(&self) -> Result<Metadata> {
        if self.amount == Units::ZERO {
            return Err(Reject::Authorization);
        }
        let metadata = Metadata {
            pool: self.pool,
            role: Role::SelfBond,
            class: Class::BondedReserve,
            units: self.amount.into(),
            effective_height: self.origin_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(self.identity, self.amount)],
        };
        metadata.encode()?;
        Ok(metadata)
    }
}
impl State {
    pub fn reserve_selection(&self, pool: Id) -> Result<ReserveSelection> {
        Ok(ReserveSelection {
            pool,
            predecessor: self.account(pool)?.commission.reserve_predecessor,
        })
    }
    pub fn reserve_source(&self, pool: Id) -> Result<Id> {
        Ok(self.reserve_selection(pool)?.source(self.binding))
    }
    pub fn reserve_results(&self, pool: Id) -> Result<&BTreeMap<Id, ReserveResult>> {
        Ok(&self.account(pool)?.commission.reserve_results)
    }
    pub fn reserve_result(&self, pool: Id, source: Id) -> Result<&ReserveResult> {
        self.reserve_results(pool)?
            .get(&source)
            .ok_or(Reject::Authorization)
    }
    pub fn reserve_result_by_identity(&self, identity: Id) -> Result<&ReserveResult> {
        self.pools
            .values()
            .flat_map(|p| p.commission.reserve_results.values())
            .find(|r| r.identity == identity)
            .ok_or(Reject::Authorization)
    }
    pub fn reserve_realization_metadata(&self, identity: Id) -> Result<Metadata> {
        let result = self.reserve_result_by_identity(identity)?;
        if result.realized_height.is_some() {
            return Err(Reject::Conflict);
        }
        result.metadata()
    }
    pub(super) fn pending_reserve(&self, pool: Id) -> Result<Units> {
        self.reserve_results(pool)?
            .values()
            .filter(|r| r.realized_height.is_none())
            .try_fold(Units::ZERO, |sum, r| sum.checked_add(r.amount))
    }
    pub(super) fn reserve_record_slots(&self) -> usize {
        self.pools
            .values()
            .map(|p| p.commission.reserve_results.len())
            .sum::<usize>()
            + self.transient_reserve_captures.len()
    }
    pub(super) fn reserve_freed_added(&self, s: &Statement) -> Result<(u32, u32)> {
        match s.action {
            Action::CaptureReserve => {
                let pool = s.reserve_selection.ok_or(Reject::Encoding)?.pool;
                Ok((
                    0,
                    if self.account(pool)?.commission.reserve == Units::ZERO {
                        0
                    } else {
                        6
                    },
                ))
            }
            Action::RealizeReserve => {
                Ok((6, s.outputs.iter().map(|(_, m)| m.reserved_slots()).sum()))
            }
            _ => Err(Reject::Authorization),
        }
    }
    pub(super) fn check_reserve_statement(&self, s: &Statement) -> Result<()> {
        if !self.config.reserve_capture() {
            return Err(Reject::Authorization);
        }
        match s.action {
            Action::CaptureReserve => {
                let selection = s.reserve_selection.ok_or(Reject::Encoding)?;
                let p = self.account(selection.pool)?;
                if selection != self.reserve_selection(selection.pool)?
                    || s.entitlement != selection.source(self.binding)
                    || self.consumed.contains(&s.entitlement)
                    || self
                        .transient_reserve_captures
                        .values()
                        .any(|(pool, _, amount)| *pool == selection.pool && *amount != Units::ZERO)
                    || p.commission
                        .reserve_results
                        .values()
                        .any(|r| r.amount != Units::ZERO && r.realized_height.is_none())
                {
                    return Err(Reject::Conflict);
                }
                selection.predecessor.checked_add(1).ok_or(Reject::Bounds)?;
                if s.genesis_owner != self.financial_owner(selection.pool)? {
                    return Err(Reject::Authorization);
                }
                // Deferred positive obligations require a later admitted block.
                let execution_height = if self.in_progress.is_some() {
                    self.height
                } else {
                    self.height.checked_add(1).ok_or(Reject::Bounds)?
                };
                if !self.config.reserve_withdrawal()
                    && p.commission.reserve != Units::ZERO
                    && execution_height.checked_add(6).ok_or(Reject::Bounds)?
                        > self.config.initial_height + self.lifetime_native_height() - 1
                {
                    return Err(Reject::Bounds);
                }
                if !s.outputs.is_empty() || !s.inputs.is_empty() || !s.nullifiers.is_empty() {
                    return Err(Reject::Encoding);
                }
            }
            Action::RealizeReserve => {
                let r = self.reserve_result_by_identity(s.entitlement)?;
                if r.realized_height.is_some() || self.consumed.contains(&r.identity) {
                    return Err(Reject::Conflict);
                }
                if r.amount == Units::ZERO
                    || r.applied_height >= self.height + u64::from(self.in_progress.is_none())
                    || s.genesis_owner != self.financial_owner(r.pool)?
                    || s.outputs.iter().map(|(_, m)| m.clone()).collect::<Vec<_>>()
                        != vec![r.metadata()?]
                {
                    return Err(Reject::Authorization);
                }
            }
            _ => return Err(Reject::Authorization),
        }
        let (freed, actual_added) = self.reserve_freed_added(s)?;
        // A zero quote can become positive before finalized execution. Admission
        // therefore checks the full positive completion envelope even for EMPTY.
        let added = if s.action == Action::CaptureReserve {
            6
        } else {
            actual_added
        };
        let reserved = self
            .reserved_slots
            .checked_sub(freed)
            .and_then(|n| n.checked_add(added))
            .ok_or(Reject::State)?;
        let history = self.reserve_record_slots() + usize::from(s.action == Action::CaptureReserve);
        if self.commitments.len() + s.outputs.len() + reserved as usize + history > MAX_CLAIMS
            || self.consumed.len() + 1 + reserved as usize > MAX_CLAIMS
        {
            return Err(Reject::Bounds);
        }
        Ok(())
    }
    pub(super) fn reserve_origin(&self, pool: Id, predecessor: u64, through: u64) -> Result<Id> {
        let prior = self.reserve_origin_prior(pool, predecessor)?;
        let query = history_receipt::PrefixQuery::Reserve {
            pool,
            predecessor,
            through,
            prior: Self::reserve_prior_identity(&prior),
        };
        if let Some(identity) = self.checked_prefix(&query)? {
            return Ok(identity);
        }
        let mut cursor = self.reserve_prefix_cursor(pool, predecessor, through, &prior)?;
        while !cursor.step(retained_history::PREFIX_STEP_ROWS)? {}
        for (generation, id) in prior {
            cursor.tail(&generation.to_le_bytes())?;
            cursor.tail(&id)?;
        }
        let identity = cursor.finish()?;
        self.retain_checked_prefix(query, identity)?;
        Ok(identity)
    }
    pub(super) fn reserve_origin_prior(
        &self,
        pool: Id,
        predecessor: u64,
    ) -> Result<Vec<(u64, Id)>> {
        let p = self.account(pool)?;
        let mut prior = Vec::new();
        for r in p
            .commission
            .reserve_results
            .values()
            .filter(|r| r.predecessor < predecessor)
        {
            prior.push((r.predecessor, r.identity));
        }
        for c in
            p.commission.credits.values().filter(|c| {
                c.kind == CommissionKind::Reserve && c.reserve_predecessor < predecessor
            })
        {
            prior.push((c.reserve_predecessor, c.identity));
        }
        prior.sort_by_key(|(generation, _)| *generation);
        Ok(prior)
    }
    pub(super) fn reserve_prefix_cursor(
        &self,
        pool: Id,
        predecessor: u64,
        through: u64,
        prior: &[(u64, Id)],
    ) -> Result<retained_history::PrefixCursor<'_>> {
        let tail_bytes = u64::try_from(prior.len())
            .map_err(|_| Reject::Bounds)?
            .checked_mul(40)
            .ok_or(Reject::Bounds)?;
        let cursor = retained_history::PrefixCursor::new(
            self.history_records(self.config.initial_height, through),
            pool,
            through,
            retained_history::PrefixKind::Reserve,
            b"CEC/DPoS/reserve-accrual-origin/v1",
            &[
                &self.binding,
                &pool,
                &predecessor.to_le_bytes(),
                &through.to_le_bytes(),
            ],
            tail_bytes,
        );
        Ok(cursor)
    }
    pub(super) fn apply_reserve_statement(&mut self, s: &Statement) -> Result<()> {
        let before = self.clone();
        match s.action {
            Action::CaptureReserve => {
                let selection = s.reserve_selection.ok_or(Reject::Encoding)?;
                let amount = self.account(selection.pool)?.commission.reserve;
                let finalized = self.history_record(self.height)?;
                let result = if let Some(b) = finalized {
                    let mut r = ReserveResult {
                        identity: [0; 32],
                        source: s.entitlement,
                        statement: digest(b"CEC/DPoS/reserve-owner-request/v1", &[&s.encode()?]),
                        pool: selection.pool,
                        predecessor: selection.predecessor,
                        applied_height: self.height,
                        applied_seconds: b.seconds,
                        applied_nanos: b.nanos,
                        block: b.block,
                        origin: self.reserve_origin(
                            selection.pool,
                            selection.predecessor,
                            self.height - 1,
                        )?,
                        origin_height: self.config.initial_height,
                        amount,
                        realized_height: None,
                    };
                    r.identity = r.computed_identity(self.binding);
                    Some(r)
                } else {
                    None
                };
                let p = self.account_mut(selection.pool)?;
                p.commission.reserve = Units::ZERO;
                p.commission.reserve_predecessor = p
                    .commission
                    .reserve_predecessor
                    .checked_add(1)
                    .ok_or(Reject::Bounds)?;
                p.held = p.held.checked_add(amount)?;
                if let Some(result) = result {
                    p.commission.reserve_results.insert(s.entitlement, result);
                } else {
                    self.transient_reserve_captures.insert(
                        s.entitlement,
                        (selection.pool, selection.predecessor, amount),
                    );
                }
                self.consumed.insert(s.entitlement);
            }
            Action::RealizeReserve => {
                let r = self.reserve_result_by_identity(s.entitlement)?.clone();
                let height = self.height;
                let p = self.account_mut(r.pool)?;
                p.commission
                    .reserve_results
                    .get_mut(&r.source)
                    .ok_or(Reject::State)?
                    .realized_height = Some(height);
                p.commission.claimed_reserve =
                    p.commission.claimed_reserve.checked_add(r.amount)?;
                self.consumed.insert(r.identity);
            }
            _ => return Err(Reject::Authorization),
        }
        self.apply_completion_transition(&before, s, false)?;
        Ok(())
    }
    pub(super) fn validate_reserve(&self, pool: Id) -> Result<()> {
        self.validate_reserve_inner(pool, !self.config.retained_history())
    }
    pub(super) fn audit_reserve_history(&self, pool: Id) -> Result<()> {
        self.validate_reserve_inner(pool, true)
    }
    fn validate_reserve_inner(&self, pool: Id, audit_history: bool) -> Result<()> {
        let p = self.account(pool)?;
        if !self.config.reserve_capture()
            && (!p.commission.reserve_results.is_empty()
                || self
                    .transient_reserve_captures
                    .values()
                    .any(|(id, _, _)| *id == pool))
        {
            return Err(Reject::Authorization);
        }
        let mut generations = BTreeSet::new();
        let mut pending = 0usize;
        for (source, r) in &p.commission.reserve_results {
            let selection = ReserveSelection {
                pool,
                predecessor: r.predecessor,
            };
            if *source != r.source
                || r.source != selection.source(self.binding)
                || r.pool != pool
                || r.identity != r.computed_identity(self.binding)
                || r.statement == [0; 32]
                || r.origin_height != self.config.initial_height
                || r.applied_height < self.config.initial_height
                || (!self.config.reserve_withdrawal()
                    && r.amount != Units::ZERO
                    && r.applied_height.checked_add(6).ok_or(Reject::Bounds)?
                        > self.config.initial_height + self.lifetime_native_height() - 1)
                || r.applied_height > self.height
                || r.block == [0; 32]
                || r.applied_nanos >= 1_000_000_000
                || !self.consumed.contains(source)
                || !generations.insert(r.predecessor)
                || (audit_history
                    && self.reserve_origin(pool, r.predecessor, r.applied_height - 1)? != r.origin)
            {
                return Err(Reject::State);
            }
            let b = self
                .history_record(r.applied_height)?
                .ok_or(Reject::State)?;
            if r.block != b.block || r.applied_seconds != b.seconds || r.applied_nanos != b.nanos {
                return Err(Reject::State);
            }
            if let Some(h) = r.realized_height {
                if r.amount == Units::ZERO
                    || h <= r.applied_height
                    || h > self.height
                    || !self.consumed.contains(&r.identity)
                {
                    return Err(Reject::State);
                }
            } else if r.amount != Units::ZERO {
                pending += 1;
            }
        }
        for c in p
            .commission
            .credits
            .values()
            .filter(|c| c.kind == CommissionKind::Reserve)
        {
            if !generations.insert(c.reserve_predecessor) {
                return Err(Reject::State);
            }
        }
        for (source, (id, predecessor, amount)) in &self.transient_reserve_captures {
            if *id != pool {
                continue;
            }
            if self.in_progress.is_none()
                || *source
                    != (ReserveSelection {
                        pool,
                        predecessor: *predecessor,
                    })
                    .source(self.binding)
                || !self.consumed.contains(source)
                || !generations.insert(*predecessor)
            {
                return Err(Reject::State);
            }
            if *amount != Units::ZERO {
                pending += 1;
            }
        }
        if pending > 1
            || generations.len() as u64 != p.commission.reserve_predecessor
            || generations
                .iter()
                .copied()
                .ne(0..p.commission.reserve_predecessor)
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
