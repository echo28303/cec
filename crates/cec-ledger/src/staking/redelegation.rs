//! Direct, same-owner delegation movement in the closed CORE domain.
//! One immutable lot owns the original source obligation; successor metadata
//! references that lot without copying its basis into a second collectible debt.
use super::*;
use cec_nam::dpos::{Exposure, Q};
use scheduler::{Request, RequestMode};

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MoveQuote {
    pub source_backing: Units,
    pub source_supply: Units,
    pub destination_backing: Units,
    pub destination_supply: Units,
    pub assets: Units,
    pub destination_units: Units,
    pub cost: Units,
    pub residual: Units,
}
#[derive(Clone, PartialEq, Eq)]
pub struct MoveResult {
    pub request: Id,
    pub statement: Id,
    pub source: Metadata,
    pub destination: Id,
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub effective_nanos: u32,
    pub block: Id,
    /// None is a terminal pre-emission NO_MOVE, with productive source return.
    pub quote: Option<MoveQuote>,
    pub liability_deadline: u64,
    pub maturity_seconds: u128,
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct MoveRecord {
    pub destination: Id,
    pub projection: Option<MoveQuote>,
    pub result: Option<MoveResult>,
}
impl MoveResult {
    pub fn identity(&self) -> Result<Id> {
        let mut b = self.source.encode()?;
        b.extend(self.request);
        b.extend(self.statement);
        b.extend(self.destination);
        b.extend(self.effective_height.to_le_bytes());
        b.extend(self.effective_seconds.to_le_bytes());
        b.extend(self.effective_nanos.to_le_bytes());
        b.extend(self.block);
        b.extend(self.liability_deadline.to_le_bytes());
        b.extend(self.maturity_seconds.to_le_bytes());
        b.push(u8::from(self.quote.is_some()));
        if let Some(q) = &self.quote {
            for u in q.units() {
                b.extend(u.encode());
            }
        }
        Ok(digest(b"CEC/DPoS/direct-move-lot/v1", &[&b]))
    }
    pub fn destination_metadata(&self) -> Result<Option<Metadata>> {
        let Some(q) = &self.quote else {
            return Ok(None);
        };
        let identity = self.identity()?;
        Ok(Some(Metadata {
            pool: self.destination,
            role: Role::Delegation,
            class: Class::Active,
            units: q.destination_units,
            effective_height: self.effective_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: identity,
            exposures: vec![Exposure::new(
                digest(b"CEC/DPoS/move-entry/v1", &[&identity]),
                q.destination_units,
            )],
        }))
    }
    pub fn residual_metadata(&self) -> Result<Option<Metadata>> {
        let Some(q) = &self.quote else {
            return Ok(None);
        };
        if q.residual == Units::ZERO {
            return Ok(None);
        }
        let identity = self.identity()?;
        Ok(Some(Metadata {
            pool: self.source.pool,
            role: Role::Delegation,
            class: Class::Exit,
            units: q.residual,
            effective_height: self.effective_height,
            maturity_seconds: self.maturity_seconds,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: identity,
            exposures: vec![Exposure::new(
                digest(b"CEC/DPoS/move-residual/v1", &[&identity]),
                q.residual,
            )],
        }))
    }
    pub(super) fn outputs(&self) -> Result<Vec<Metadata>> {
        if self.quote.is_none() {
            let mut m = self.source.clone();
            m.class = Class::Active;
            m.reservation = [0; 32];
            m.move_lineage = self.identity()?;
            return Ok(vec![m]);
        }
        let mut out = vec![self.destination_metadata()?.ok_or(Reject::State)?];
        if let Some(r) = self.residual_metadata()? {
            out.push(r)
        }
        Ok(out)
    }
}
impl MoveQuote {
    pub(super) fn units(&self) -> [Units; 8] {
        [
            self.source_backing,
            self.source_supply,
            self.destination_backing,
            self.destination_supply,
            self.assets,
            self.destination_units,
            self.cost,
            self.residual,
        ]
    }
}
pub(super) fn convert(
    source: Pool,
    destination: Pool,
    units: Units,
) -> Result<(Pool, Pool, MoveQuote)> {
    if source.backing == Units::ZERO
        || destination.backing == Units::ZERO
        || destination.supply == Units::ZERO
    {
        return Err(Reject::Authorization);
    }
    let (source_after, assets) = source.exit(units)?;
    let v = u128::from(assets.get()) * u128::from(destination.supply.get())
        / u128::from(destination.backing.get());
    let v = Units::new(u64::try_from(v).map_err(|_| Reject::Bounds)?)?;
    let (destination_after, entry) = destination.deposit_units(v, assets)?;
    Ok((
        source_after,
        destination_after,
        MoveQuote {
            source_backing: source.backing,
            source_supply: source.supply,
            destination_backing: destination.backing,
            destination_supply: destination.supply,
            assets,
            destination_units: v,
            cost: entry.cost,
            residual: entry.carry,
        },
    ))
}
impl State {
    pub fn move_result(&self, request: Id) -> Option<&MoveResult> {
        match &self.requests.get(&request)?.mode {
            RequestMode::Move(m) => m.result.as_ref(),
            _ => None,
        }
    }
    pub(super) fn move_by_identity(&self, identity: Id) -> Result<&MoveResult> {
        self.requests
            .values()
            .filter_map(|r| match &r.mode {
                RequestMode::Move(m) => m.result.as_ref(),
                _ => None,
            })
            .find(|m| m.identity().is_ok_and(|i| i == identity))
            .ok_or(Reject::Context)
    }
    pub fn historical_move_request(&self, request: Id) -> Result<(Id, u64, Metadata, Id)> {
        self.validate_durable()?;
        let r = self.requests.get(&request).ok_or(Reject::Context)?;
        let RequestMode::Move(m) = &r.mode else {
            return Err(Reject::Context);
        };
        Ok((
            r.statement,
            r.requested_height,
            r.pending.clone(),
            m.destination,
        ))
    }
    pub fn requested_move_metadata(
        &self,
        input: &Metadata,
        units: Units,
        destination: Id,
        request: Id,
    ) -> Result<Vec<Metadata>> {
        if !self.config.reserve_withdrawal()
            || input.class != Class::Active
            || input.role != Role::Delegation
            || input.pool == destination
            || request == [0; 32]
            || units == Units::ZERO
            || units > input.units
            || (self.config.local_profile != s07_profile()
                && self.evidence_status() != EvidenceStatus::Complete)
            || (!self.current.iter().any(|p| p.pool == input.pool)
                && !self.is_tombstoned(input.pool))
            || !self.current.iter().any(|p| p.pool == destination)
            || self.is_tombstoned(destination)
            || self.consensus_key_tombstoned(self.account(destination)?.consensus)
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let clear = if self.config.local_profile == s07_profile() {
            self.claim_evidence_clear(input, self.height)?
        } else {
            true
        };
        if !clear {
            return Err(Reject::Authorization);
        }
        self.check_move_clearance(input, self.height, self.seconds, clear)?;
        for id in [input.pool, destination] {
            let p = self.account(id)?;
            if p.pool.backing == Units::ZERO || p.pool.supply == Units::ZERO {
                return Err(Reject::Authorization);
            }
        }
        let mut out = self.requested_metadata(input, units, request)?;
        out.last_mut().ok_or(Reject::State)?.class = Class::MoveReserved;
        if out.len() == 2 && out[0].target_lineage == [0; 32] {
            out[0].target_lineage = request;
        }
        Ok(out)
    }
    pub fn realized_move_metadata(&self, input: &Metadata) -> Result<Vec<Metadata>> {
        let r = self.move_request(input)?;
        if r.realized {
            return Err(Reject::Conflict);
        }
        let RequestMode::Move(m) = &r.mode else {
            return Err(Reject::State);
        };
        m.result.as_ref().ok_or(Reject::Authorization)?.outputs()
    }
    pub fn historical_realized_move_metadata(
        &self,
        input: &Metadata,
        height: u64,
    ) -> Result<Vec<Metadata>> {
        self.validate_durable()?;
        let r = self.move_request(input)?;
        let RequestMode::Move(m) = &r.mode else {
            return Err(Reject::State);
        };
        let result = m.result.as_ref().ok_or(Reject::Context)?;
        if !self.blocks.contains_key(&height) || height < result.effective_height {
            return Err(Reject::Context);
        }
        result.outputs()
    }
    fn move_request(&self, input: &Metadata) -> Result<&Request> {
        if input.class != Class::MoveReserved {
            return Err(Reject::Authorization);
        }
        let r = self
            .requests
            .get(&input.reservation)
            .ok_or(Reject::Context)?;
        if r.pending != *input || !matches!(r.mode, RequestMode::Move(_)) {
            return Err(Reject::Context);
        }
        Ok(r)
    }
    /// Validate the local dimensional history and the one shared original lot.
    pub(super) fn check_move_cohort(&self, m: &Metadata) -> Result<()> {
        let lot = self.move_by_identity(m.move_lineage)?;
        if m.role != Role::Delegation || m.exposures.len() != 1 {
            return Err(Reject::Context);
        }
        let e = &m.exposures[0];
        if lot.quote.is_none() {
            let expected = &lot.source;
            if m.pool != expected.pool
                || ((m.class.is_shares() || m.class.is_reserved())
                    && m.effective_height != expected.effective_height)
                || e.history != expected.exposures[0].history
                || e.basis > expected.exposures[0].basis
                || ((m.class.is_shares() || m.class.is_reserved()) && e.basis != m.units)
                || e.accounted != Units::ZERO
                || e.paid != Units::ZERO
                || e.debt != Units::ZERO
            {
                return Err(Reject::Context);
            }
            return self.check_cohort(expected);
        }
        let dest = lot.destination_metadata()?.ok_or(Reject::Context)?;
        let residual = lot.residual_metadata()?;
        let is_dest = m.pool == dest.pool && e.history == dest.exposures[0].history;
        let is_residual = residual
            .as_ref()
            .is_some_and(|r| m.pool == r.pool && e.history == r.exposures[0].history);
        if !is_dest && !is_residual
            || e.accounted != Units::ZERO
            || e.paid != Units::ZERO
            || e.debt != Units::ZERO
            || m.effective_height < lot.effective_height
        {
            return Err(Reject::Context);
        }
        if is_dest {
            if e.basis > dest.units
                || ((m.class.is_shares() || m.class.is_reserved()) && e.basis != m.units)
                || ((m.class.is_shares() || m.class.is_reserved())
                    && m.effective_height != lot.effective_height)
            {
                return Err(Reject::Context);
            }
        } else if !matches!(m.class, Class::Exit | Class::Resolved)
            || Some(m.units) != residual.as_ref().map(|r| r.units)
            || Some(e.basis) != residual.as_ref().map(|r| r.units)
            || m.maturity_seconds != lot.maturity_seconds
        {
            return Err(Reject::Context);
        }
        // Prior source lots must remain present and strictly older. No cycle or
        // arbitrary imported history can turn a descendant into a genesis claim.
        let mut prior = &lot.source;
        let mut before = lot.effective_height;
        for _ in 0..=self.requests.len() {
            if prior.move_lineage == [0; 32] {
                return self.check_cohort(prior);
            }
            let parent = self.move_by_identity(prior.move_lineage)?;
            if parent.effective_height >= before {
                return Err(Reject::Context);
            }
            before = parent.effective_height;
            prior = &parent.source;
        }
        Err(Reject::Context)
    }
    pub(super) fn check_move_clearance(
        &self,
        m: &Metadata,
        height: u64,
        seconds: u64,
        no_evidence: bool,
    ) -> Result<()> {
        let mut lineage = m.move_lineage;
        for _ in 0..=self.requests.len() {
            if lineage == [0; 32] {
                return Ok(());
            }
            let lot = self.move_by_identity(lineage)?;
            if lot.quote.is_some()
                && (height < lot.effective_height
                    || u128::from(seconds) < lot.maturity_seconds
                    || seconds <= lot.liability_deadline
                    || !no_evidence)
            {
                return Err(Reject::Authorization);
            }
            lineage = lot.source.move_lineage;
        }
        Err(Reject::Context)
    }
}

pub(super) struct RequestProjection {
    pub accounts: BTreeMap<Id, PoolAccount>,
    pub powers: Vec<Power>,
    pub scheduled: Vec<Id>,
    pub moves: BTreeMap<Id, MoveQuote>,
    pub no_moves: Vec<Id>,
}
/// Both scheduling and durable replay use this exact canonical projection.
/// H+1 is not an epoch boundary, but may activate a previously emitted security
/// correction and collect penalties as well as rewards/commission. The reward
/// ceiling must use that already-promised H+1 authority. It is not a lower-bound
/// proof against every intervening monetary debit. Incoming and outgoing move
/// sets are disjoint; moves precede ordinary exits in request-nullifier order.
pub(super) fn projection(
    state: &State,
    accounts: &BTreeMap<Id, PoolAccount>,
    current: &[Power],
    ids: &[Id],
    height: u64,
) -> Result<RequestProjection> {
    if ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Reject::State);
    }
    let mut out = RequestProjection {
        accounts: accounts.clone(),
        powers: vec![],
        scheduled: vec![],
        moves: BTreeMap::new(),
        no_moves: vec![],
    };
    let mut monetary = state.monetary.clone();
    if (state.config.local_profile == s07_profile()) != monetary.is_some() {
        return Err(Reject::State);
    }
    let mut sources = BTreeSet::new();
    let mut destinations = BTreeSet::new();
    let total = accounts
        .values()
        .try_fold(0u128, |s, p| {
            s.checked_add(u128::from(p.pool.backing.get()))
                .and_then(|v| v.checked_add(u128::from(p.commission.reserve.get())))
                .and_then(|v| v.checked_add(u128::from(p.held.get())))
                .and_then(|v| v.checked_add(u128::from(p.unbonded.get())))
        })
        .ok_or(Reject::Bounds)?;
    let total = total
        .checked_add(u128::from(
            monetary
                .as_ref()
                .map_or(Units::ZERO, |book| book.treasury)
                .get(),
        ))
        .ok_or(Reject::Bounds)?;
    let gross = (u128::from(cec_nam::dpos::MAX)
        .checked_sub(total)
        .ok_or(Reject::Bounds)?)
        / u128::from(Q);
    // Use the supplied chronological replay state, not authority_at(): durable
    // reconstruction retains final block records alongside historical schedules.
    let reward_height = height.checked_add(1).ok_or(Reject::Bounds)?;
    let reward_powers = state
        .schedules
        .range(..=reward_height)
        .next_back()
        .map_or(current, |(_, scheduled)| scheduled.powers.as_slice());
    let power_sum = reward_powers.iter().try_fold(0u128, |s, p| {
        s.checked_add(u128::from(p.power)).ok_or(Reject::Bounds)
    })?;
    for id in ids {
        let r = state.requests.get(id).ok_or(Reject::State)?;
        let RequestMode::Move(m) = &r.mode else {
            continue;
        };
        let source = accounts.get(&r.pending.pool).ok_or(Reject::State)?;
        let destination = accounts.get(&m.destination).ok_or(Reject::State)?;
        let dp = current
            .iter()
            .find(|p| p.pool == m.destination)
            .map(|p| u128::from(p.power));
        let reward_power = reward_powers
            .iter()
            .find(|p| p.pool == m.destination)
            .map_or(0, |p| u128::from(p.power));
        let evidence_clear = if monetary.is_some() {
            state.claim_evidence_clear(&r.pending, height)?
        } else {
            !state.evidence.iter().any(|e| e.finalized_height <= height)
        };
        let mut safe = state.config.reserve_withdrawal()
            && evidence_clear
            && r.pending.pool != m.destination
            && (current.iter().any(|p| p.pool == r.pending.pool)
                || state.excluded_at(r.pending.pool, height))
            && !state.excluded_at(m.destination, height)
            && !state.key_excluded_at(destination.consensus, height)
            && dp.is_some()
            && power_sum != 0
            && (monetary.is_some() || source.pool.backing >= source.pool.supply)
            && source.pool.backing != Units::ZERO
            && source.pool.supply != Units::ZERO
            && (monetary.is_some() || destination.pool.backing >= destination.pool.supply)
            && destination.pool.backing != Units::ZERO
            && destination.pool.supply != Units::ZERO
            && !destinations.contains(&r.pending.pool)
            && !sources.contains(&m.destination);
        if safe {
            let ap = gross * reward_power;
            let allocation = ap / power_sum + u128::from(ap % power_sum != 0);
            let backing = u128::from(destination.pool.backing.get()) + allocation * u128::from(Q);
            let supply = u128::from(destination.pool.supply.get());
            let maximum_unit_cost = backing / supply + u128::from(backing % supply != 0);
            let minimum_assets = if let Some(book) = monetary.as_ref() {
                u128::from(state.economic_lower_assets(book, &r.pending)?.get())
            } else {
                u128::from(source.pool.backing.get()) * u128::from(r.pending.units.get())
                    / u128::from(source.pool.supply.get())
            };
            safe = minimum_assets >= maximum_unit_cost;
            for pool_id in [r.pending.pool, m.destination] {
                if monetary.is_some() {
                    continue;
                }
                let p = &accounts[&pool_id];
                let exits = ids.iter().try_fold(Units::ZERO, |sum, id| {
                    let q = &state.requests[id];
                    if q.pending.pool == pool_id
                        && q.pending.role == Role::SelfBond
                        && !matches!(q.mode, RequestMode::Move(_) | RequestMode::Reserve { .. })
                    {
                        sum.checked_add(q.pending.units)
                    } else {
                        Ok(sum)
                    }
                })?;
                let operator = p.operator.checked_sub(exits)?;
                let required = u128::from(p.minimum)
                    .checked_mul(u128::from(Q))
                    .and_then(|v| v.checked_mul(u128::from(p.pool.supply.get())))
                    .ok_or(Reject::Bounds)?;
                safe &= u128::from(p.pool.backing.get()) * u128::from(operator.get()) >= required;
            }
        }
        if safe {
            if let Some(book) = monetary.as_ref() {
                let context = state.blocks.get(&height).ok_or(Reject::Context)?;
                let effective = height.checked_add(2).ok_or(Reject::Bounds)?;
                let mut candidate = book.clone();
                let mut candidate_accounts = out.accounts.clone();
                let (source_after, destination_after, result) = state.economic_move(
                    &mut candidate,
                    *id,
                    r,
                    candidate_accounts[&r.pending.pool].pool,
                    candidate_accounts[&m.destination].pool,
                    effective,
                    context.seconds,
                    context.nanos,
                    context.block,
                )?;
                if result.quote.is_none() {
                    out.no_moves.push(*id);
                    continue;
                }
                candidate_accounts
                    .get_mut(&r.pending.pool)
                    .ok_or(Reject::State)?
                    .pool = source_after;
                candidate_accounts
                    .get_mut(&m.destination)
                    .ok_or(Reject::State)?
                    .pool = destination_after;
                state.economic_sync(&candidate, &mut candidate_accounts)?;
                // Check exact self-bond after the same canonical pending exit
                // sequence. Public claim counts are not economic asset weights.
                let mut eligibility = candidate.clone();
                for exit_id in ids {
                    let exit = &state.requests[exit_id];
                    if matches!(exit.mode, RequestMode::Move(_)) {
                        continue;
                    }
                    let quote = Pool::new(
                        eligibility.pool_assets(exit.pending.pool, None)?,
                        eligibility.pool_economic_shares(exit.pending.pool)?,
                    )?;
                    state.economic_exit(
                        &mut eligibility,
                        *exit_id,
                        exit,
                        quote,
                        effective,
                        context.seconds,
                        context.nanos,
                        context.block,
                    )?;
                }
                for pool_id in [r.pending.pool, m.destination] {
                    if pool_id == r.pending.pool && state.excluded_at(pool_id, height) {
                        continue;
                    }
                    safe &= u128::from(
                        eligibility
                            .pool_assets(pool_id, Some(Role::SelfBond))?
                            .get(),
                    ) >= u128::from(candidate_accounts[&pool_id].minimum) * u128::from(Q);
                }
                if !safe {
                    out.no_moves.push(*id);
                    continue;
                }
                out.moves.insert(*id, result.quote.ok_or(Reject::State)?);
                out.accounts = candidate_accounts;
                monetary = Some(candidate);
            } else {
                let q = apply_move(&mut out.accounts, &r.pending, m.destination)?;
                out.moves.insert(*id, q);
            }
            sources.insert(r.pending.pool);
            destinations.insert(m.destination);
            out.scheduled.push(*id);
        } else {
            out.no_moves.push(*id)
        }
    }
    for id in ids {
        let r = &state.requests[id];
        if matches!(r.mode, RequestMode::Move(_)) {
            continue;
        }
        if let Some(book) = monetary.as_mut() {
            let context = state.blocks.get(&height).ok_or(Reject::Context)?;
            let quote = out.accounts.get(&r.pending.pool).ok_or(Reject::State)?.pool;
            state.economic_exit(
                book,
                *id,
                r,
                quote,
                height.checked_add(2).ok_or(Reject::Bounds)?,
                context.seconds,
                context.nanos,
                context.block,
            )?;
            state.economic_sync(book, &mut out.accounts)?;
        } else {
            let p = out.accounts.get_mut(&r.pending.pool).ok_or(Reject::State)?;
            p.pool = p.pool.exit(r.pending.units)?.0;
            p.debit_role(r.pending.role, r.pending.units)?;
        }
        out.scheduled.push(*id);
    }
    out.powers = if let Some(book) = monetary.as_ref() {
        let net_operator = out
            .accounts
            .keys()
            .map(|pool| Ok((*pool, book.pool_assets(*pool, Some(Role::SelfBond))?)))
            .collect::<Result<BTreeMap<_, _>>>()?;
        registry::select_all_with_operator_assets(
            &out.accounts,
            &current.iter().map(|p| p.pool).collect(),
            &state.genesis,
            &net_operator,
            state.security_transition_at(height),
        )?
    } else {
        registry::select_all(
            &out.accounts,
            &current.iter().map(|p| p.pool).collect(),
            &state.genesis,
        )?
    };
    state.exclude_tombstones(&mut out.powers, height);
    if !out.powers.is_empty() || !state.security_transition_at(height) {
        registry::validate(&out.powers)?;
    }
    Ok(out)
}
pub(super) fn apply_move(
    accounts: &mut BTreeMap<Id, PoolAccount>,
    pending: &Metadata,
    destination: Id,
) -> Result<MoveQuote> {
    if pending.pool == destination || pending.role != Role::Delegation {
        return Err(Reject::Authorization);
    }
    let source = accounts.get(&pending.pool).ok_or(Reject::State)?.pool;
    let target = accounts.get(&destination).ok_or(Reject::State)?.pool;
    let (source_after, destination_after, q) = convert(source, target, pending.units)?;
    let p = accounts.get_mut(&pending.pool).ok_or(Reject::State)?;
    p.pool = source_after;
    p.delegation = p.delegation.checked_sub(pending.units)?;
    p.held = p.held.checked_add(q.residual)?;
    let p = accounts.get_mut(&destination).ok_or(Reject::State)?;
    p.pool = destination_after;
    p.delegation = p.delegation.checked_add(q.destination_units)?;
    Ok(q)
}
pub(super) fn make_result(
    id: Id,
    r: &Request,
    height: u64,
    seconds: u64,
    nanos: u32,
    block: Id,
    quote: Option<MoveQuote>,
    config: Config,
) -> Result<MoveResult> {
    let RequestMode::Move(m) = &r.mode else {
        return Err(Reject::State);
    };
    let moved = quote.is_some();
    Ok(MoveResult {
        request: id,
        statement: r.statement,
        source: r.pending.clone(),
        destination: m.destination,
        effective_height: height,
        effective_seconds: seconds,
        effective_nanos: nanos,
        block,
        quote,
        liability_deadline: if moved {
            seconds
                .checked_add(config.evidence_seconds)
                .ok_or(Reject::Bounds)?
        } else {
            0
        },
        maturity_seconds: if moved {
            u128::from(
                seconds
                    .checked_add(config.unbonding_seconds)
                    .and_then(|s| s.checked_add(u64::from(nanos > 0)))
                    .ok_or(Reject::Bounds)?,
            )
        } else {
            0
        },
    })
}
impl State {
    pub(super) fn transfer_flows(&self, pool: Id) -> Result<(u128, u128)> {
        let initial =
            self.transient_move_flows
                .values()
                .fold((0u128, 0u128), |(i, o), (s, d, c)| {
                    (
                        i + if *d == pool { u128::from(c.get()) } else { 0 },
                        o + if *s == pool { u128::from(c.get()) } else { 0 },
                    )
                });
        self.requests
            .values()
            .try_fold(initial, |(incoming, outgoing), r| {
                let RequestMode::Move(m) = &r.mode else {
                    return Ok((incoming, outgoing));
                };
                let Some(result) = &m.result else {
                    return Ok((incoming, outgoing));
                };
                let Some(q) = &result.quote else {
                    return Ok((incoming, outgoing));
                };
                Ok((
                    incoming
                        + if m.destination == pool {
                            u128::from(q.cost.get())
                        } else {
                            0
                        },
                    outgoing
                        + if r.pending.pool == pool {
                            u128::from(q.cost.get())
                        } else {
                            0
                        },
                ))
            })
    }
    pub(super) fn settle_move(&mut self, id: Id) -> Result<()> {
        let r = self.requests.get(&id).ok_or(Reject::State)?.clone();
        let RequestMode::Move(m) = &r.mode else {
            return Err(Reject::State);
        };
        if r.finished() || r.effective_height != Some(self.height) || m.projection.is_none() {
            return Err(Reject::State);
        }
        let result = if self.config.local_profile == s07_profile() {
            let mut book = self.monetary.clone().ok_or(Reject::State)?;
            let (_, _, result) = self.economic_move(
                &mut book,
                id,
                &r,
                self.account(r.pending.pool)?.pool,
                self.account(m.destination)?.pool,
                self.height,
                self.seconds,
                self.nanos,
                self.blocks[&self.height].block,
            )?;
            let mut accounts = self.pools.clone();
            self.economic_sync(&book, &mut accounts)?;
            self.pools = accounts;
            self.monetary = Some(book);
            result
        } else {
            let q = apply_move(&mut self.pools, &r.pending, m.destination)?;
            make_result(
                id,
                &r,
                self.height,
                self.seconds,
                self.nanos,
                self.blocks.get(&self.height).ok_or(Reject::State)?.block,
                Some(q),
                self.config,
            )?
        };
        let RequestMode::Move(m) = &mut self.requests.get_mut(&id).ok_or(Reject::State)?.mode
        else {
            return Err(Reject::State);
        };
        m.result = Some(result);
        Ok(())
    }
    pub(super) fn move_closure(&self, input: &Metadata) -> Result<Option<(u64, u64)>> {
        if input.move_lineage == [0; 32] {
            return Ok(None);
        }
        let lot = self.move_by_identity(input.move_lineage)?;
        if lot.residual_metadata()?.as_ref() == Some(input) {
            let request = &self.requests[&lot.request];
            if !request.realized {
                return Err(Reject::Context);
            }
            return Ok(Some((lot.effective_height, lot.liability_deadline)));
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "redelegation_tests.rs"]
mod tests;
