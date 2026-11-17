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
/// A pre-emission economic/admission refusal, never a malformed-state escape.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum MoveRefusal {
    Evidence = 1,
    Admission = 2,
    Disjoint = 3,
    ZeroValue = 4,
    Destination = 5,
}
#[derive(Clone, PartialEq, Eq)]
pub struct MoveResult {
    pub key: Id,
    pub request: Id,
    pub statement: Id,
    pub source: Metadata,
    pub destination: Id,
    pub settled_height: u64,
    pub effective_height: u64,
    pub vector: Id,
    pub quote: Option<MoveQuote>,
    pub refusal: Option<MoveRefusal>,
}
/// Derived from the retained authenticated E block, never encoded in a lot.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MoveActivation {
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub effective_nanos: u32,
    pub block: Id,
    pub liability_deadline: u64,
    pub maturity_seconds: u128,
}
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub(super) struct MoveClearance {
    pub activated: bool,
    pub height: u64,
    pub maturity: u128,
    pub deadline: u64,
}
impl MoveClearance {
    fn allows(self, height: u64, seconds: u64, no_evidence: bool) -> bool {
        !self.activated
            || (height >= self.height
                && u128::from(seconds) >= self.maturity
                && seconds > self.deadline
                && no_evidence)
    }
    fn include(&mut self, activation: MoveActivation) {
        self.activated = true;
        self.height = self.height.max(activation.effective_height);
        self.maturity = self.maturity.max(activation.maturity_seconds);
        self.deadline = self.deadline.max(activation.liability_deadline);
    }
}
#[derive(Clone, PartialEq, Eq)]
pub(super) struct MoveRecord {
    pub accepted_operation: u32,
    pub destination: Id,
    pub result: Option<MoveResult>,
}
pub(super) fn lot_key(binding: Id, id: Id, request: &Request, settled: u64, effective: u64) -> Id {
    digest(
        b"CEC/DPoS/PR01-H/lot-key/v1",
        &[
            &binding,
            &id,
            &request.statement,
            &settled.to_le_bytes(),
            &effective.to_le_bytes(),
        ],
    )
}
pub(super) fn vector_digest(powers: &[Power]) -> Id {
    let mut bytes = Vec::new();
    for p in powers {
        bytes.extend(p.pool);
        bytes.extend(p.consensus);
        bytes.extend(p.power.to_le_bytes());
    }
    digest(b"CEC/DPoS/PR01-H/power-vector/v1", &[&bytes])
}
impl MoveResult {
    /// Stable physical key. The immutable body is committed separately so
    /// allocation tie IDs cannot depend on the vector they help determine.
    pub fn identity(&self) -> Result<Id> {
        if self.key == [0; 32] {
            return Err(Reject::Context);
        }
        Ok(self.key)
    }
    pub fn body_identity(&self) -> Result<Id> {
        let mut b = self.source.encode()?;
        b.extend(self.identity()?);
        b.extend(self.request);
        b.extend(self.statement);
        b.extend(self.destination);
        b.extend(self.settled_height.to_le_bytes());
        b.extend(self.effective_height.to_le_bytes());
        b.extend(self.vector);
        b.push(self.refusal.map_or(0, |r| r as u8));
        b.push(u8::from(self.quote.is_some()));
        if let Some(q) = &self.quote {
            for u in q.units() {
                b.extend(u.encode());
            }
        }
        Ok(digest(b"CEC/DPoS/PR01-H/immutable-lot/v1", &[&b]))
    }
    pub(super) fn residual_domain(&self) -> Result<Id> {
        Ok(digest(b"CEC/DPoS/move-residual/v2", &[&self.identity()?]))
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
            units: q.destination_units.into(),
            effective_height: self.effective_height,
            maturity_seconds: 0,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: identity,
            exposures: vec![Exposure::new(
                digest(b"CEC/DPoS/move-entry/v2", &[&identity]),
                q.destination_units,
            )],
        }))
    }
    pub fn residual_metadata(&self, maturity_seconds: u128) -> Result<Option<Metadata>> {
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
            units: q.residual.into(),
            effective_height: self.effective_height,
            maturity_seconds,
            reservation: [0; 32],
            target_lineage: [0; 32],
            move_lineage: identity,
            exposures: vec![Exposure::new(self.residual_domain()?, q.residual)],
        }))
    }
    pub(super) fn outputs(&self, activation: Option<MoveActivation>) -> Result<Vec<Metadata>> {
        if self.quote.is_none() {
            let mut m = self.source.clone();
            m.class = Class::Active;
            m.reservation = [0; 32];
            m.move_lineage = self.identity()?;
            return Ok(vec![m]);
        }
        let mut out = vec![self.destination_metadata()?.ok_or(Reject::State)?];
        if let Some(r) =
            self.residual_metadata(activation.ok_or(Reject::Authorization)?.maturity_seconds)?
        {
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
    pub fn move_result_checked(&self, id: Id) -> Result<Option<MoveResult>> {
        Ok(self.request_record(id)?.and_then(|r| match r.mode {
            RequestMode::Move(m) => m.result,
            _ => None,
        }))
    }
    pub fn move_result(&self, request: Id) -> Option<&MoveResult> {
        assert!(!self.config.retained_frontier(), "use checked Move result");
        match &self.requests.get(&request)?.mode {
            RequestMode::Move(m) => m.result.as_ref(),
            _ => None,
        }
    }
    pub fn move_activation(&self, request: Id) -> Result<Option<MoveActivation>> {
        let Some(lot) = self.move_result_checked(request)? else {
            return Ok(None);
        };
        if lot.quote.is_none() {
            return Ok(None);
        }
        let Some(block) = self.history_record(lot.effective_height)? else {
            return Ok(None);
        };
        // E authority may have left the small resident projection. Authenticate
        // its exact retained row; a floor from an earlier E cannot substitute.
        let authority = self.authority_snapshot(lot.effective_height)?;
        if authority.effective_height != lot.effective_height
            || lot.vector != vector_digest(&authority.powers)
        {
            return Err(Reject::Context);
        }
        Ok(Some(MoveActivation {
            effective_height: lot.effective_height,
            effective_seconds: block.seconds,
            effective_nanos: block.nanos,
            block: block.block,
            liability_deadline: block
                .seconds
                .checked_add(self.config.evidence_seconds)
                .ok_or(Reject::Bounds)?,
            maturity_seconds: u128::from(
                block
                    .seconds
                    .checked_add(self.config.unbonding_seconds)
                    .and_then(|v| v.checked_add(u64::from(block.nanos > 0)))
                    .ok_or(Reject::Bounds)?,
            ),
        }))
    }
    pub(super) fn move_by_identity(&self, identity: Id) -> Result<MoveResult> {
        if let Some(rows) = &self.retained_operations {
            if let Some(r) = rows.request_by_result(identity)? {
                if let RequestMode::Move(m) = r.mode {
                    return m.result.ok_or(Reject::State);
                }
                return Err(Reject::Context);
            }
        }
        self.requests
            .values()
            .find_map(|r| match &r.mode {
                RequestMode::Move(m) => m
                    .result
                    .as_ref()
                    .filter(|m| m.identity() == Ok(identity))
                    .cloned(),
                _ => None,
            })
            .ok_or(Reject::Context)
    }
    pub fn historical_move_request(&self, request: Id) -> Result<(Id, u64, Metadata, Id)> {
        self.validate_durable_for_read()?;
        let r = self.request_record(request)?.ok_or(Reject::Context)?;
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
        units: impl Into<Shares>,
        destination: Id,
        request: Id,
    ) -> Result<Vec<Metadata>> {
        let units = units.into().units()?;
        if !self.config.reserve_withdrawal()
            || input.class != Class::Active
            || input.role != Role::Delegation
            || input.pool == destination
            || request == [0; 32]
            || units == Units::ZERO
            || units > input.units
            || (!self.config.pr01_h() && self.evidence_status() != EvidenceStatus::Complete)
            || (!self.current.iter().any(|p| p.pool == input.pool)
                && !self.is_tombstoned(input.pool))
            || !self.current.iter().any(|p| p.pool == destination)
            || self.is_disabled(destination)
            || self.is_retired(destination)
            || self.is_tombstoned(destination)
            || self.checked_consensus_key_tombstoned(self.account(destination)?.consensus)?
        {
            return Err(Reject::Authorization);
        }
        self.check_cohort(input)?;
        let clear = if self.config.pr01_h() {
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
        let lot = m.result.as_ref().ok_or(Reject::Authorization)?;
        if self.height <= lot.settled_height && lot.quote.is_none() {
            return Err(Reject::Authorization);
        }
        lot.outputs(self.move_activation(lot.request)?)
    }
    pub fn historical_realized_move_metadata(
        &self,
        input: &Metadata,
        height: u64,
    ) -> Result<Vec<Metadata>> {
        self.validate_durable_for_read()?;
        let r = self.move_request(input)?;
        let RequestMode::Move(m) = &r.mode else {
            return Err(Reject::State);
        };
        let result = m.result.as_ref().ok_or(Reject::Context)?;
        if !self.history_record(height)?.is_some() || height < result.effective_height {
            return Err(Reject::Context);
        }
        if result.quote.is_none() && height <= result.settled_height {
            return Err(Reject::Context);
        }
        result.outputs(self.move_activation(result.request)?)
    }
    fn move_request(&self, input: &Metadata) -> Result<Request> {
        if input.class != Class::MoveReserved {
            return Err(Reject::Authorization);
        }
        let r = self
            .request_record(input.reservation)?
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
            if self.config.retained_frontier() {
                self.archived_move_source_portion(lot.identity()?)?
                    .ok_or(Reject::Context)?;
                return Ok(());
            }
            return self.check_cohort(expected);
        }
        let dest = lot.destination_metadata()?.ok_or(Reject::Context)?;
        let activation = self
            .move_activation(lot.request)?
            .ok_or(Reject::Authorization)?;
        let residual = lot.residual_metadata(activation.maturity_seconds)?;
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
            || m.maturity_seconds != activation.maturity_seconds
        {
            return Err(Reject::Context);
        }
        if self.config.retained_frontier() {
            self.archived_move_source_portion(lot.identity()?)?
                .ok_or(Reject::Context)?;
            return Ok(());
        }
        // Prior source lots must remain present and strictly older. No cycle or
        // arbitrary imported history can turn a descendant into a genesis claim.
        let mut prior = lot.source.clone();
        let mut before = lot.effective_height;
        for _ in 0..=usize::try_from(self.request_count()?).map_err(|_| Reject::Bounds)? {
            if prior.move_lineage == [0; 32] {
                return self.check_cohort(&prior);
            }
            let parent = self.move_by_identity(prior.move_lineage)?;
            if parent.effective_height >= before {
                return Err(Reject::Context);
            }
            before = parent.effective_height;
            prior = parent.source;
        }
        Err(Reject::Context)
    }
    pub(super) fn move_source_clearance(&self, lot: &MoveResult) -> Result<MoveClearance> {
        let lineage = lot.source.move_lineage;
        if lineage == [0; 32] {
            return Ok(MoveClearance::default());
        }
        let parent = self.move_by_identity(lineage)?;
        if parent.effective_height >= lot.effective_height {
            return Err(Reject::Context);
        }
        let mut summary = self
            .archived_move_source_clearance(lineage)?
            .ok_or(Reject::Context)?;
        if parent.quote.is_some() {
            summary.include(
                self.move_activation(parent.request)?
                    .ok_or(Reject::Authorization)?,
            );
        }
        Ok(summary)
    }
    pub(super) fn check_move_clearance(
        &self,
        m: &Metadata,
        height: u64,
        seconds: u64,
        no_evidence: bool,
    ) -> Result<()> {
        if self.config.retained_frontier() {
            if m.move_lineage == [0; 32] {
                return Ok(());
            }
            let lot = self.move_by_identity(m.move_lineage)?;
            let mut summary = self
                .archived_move_source_clearance(m.move_lineage)?
                .ok_or(Reject::Context)?;
            if lot.quote.is_some() {
                summary.include(
                    self.move_activation(lot.request)?
                        .ok_or(Reject::Authorization)?,
                );
            }
            return if summary.allows(height, seconds, no_evidence) {
                Ok(())
            } else {
                Err(Reject::Authorization)
            };
        }
        let mut lineage = m.move_lineage;
        for _ in 0..=usize::try_from(self.request_count()?).map_err(|_| Reject::Bounds)? {
            if lineage == [0; 32] {
                return Ok(());
            }
            let lot = self.move_by_identity(lineage)?;
            if lot.quote.is_some() {
                let activation = self
                    .move_activation(lot.request)?
                    .ok_or(Reject::Authorization)?;
                if height < lot.effective_height
                    || u128::from(seconds) < activation.maturity_seconds
                    || seconds <= activation.liability_deadline
                    || !no_evidence
                {
                    return Err(Reject::Authorization);
                }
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
/// Other maintained CORE profiles retain their original E settlement policy.
/// PR01-H never calls this speculative projection; it uses pr01::candidate.
pub(super) fn projection(
    state: &State,
    accounts: &BTreeMap<Id, PoolAccount>,
    current: &[Power],
    ids: &[Id],
    height: u64,
) -> Result<RequestProjection> {
    if state.config.pr01_h() || state.monetary.is_some() || ids.windows(2).any(|w| w[0] >= w[1]) {
        return Err(Reject::State);
    }
    let mut out = RequestProjection {
        accounts: accounts.clone(),
        powers: vec![],
        scheduled: vec![],
        moves: BTreeMap::new(),
        no_moves: vec![],
    };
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
    let gross = u128::from(cec_nam::dpos::MAX)
        .checked_sub(total)
        .ok_or(Reject::Bounds)?
        / u128::from(Q);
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
        let reward_power = reward_powers
            .iter()
            .find(|p| p.pool == m.destination)
            .map_or(0, |p| u128::from(p.power));
        let mut safe = state.config.reserve_withdrawal()
            && !state.evidence.iter().any(|e| e.finalized_height <= height)
            && r.pending.pool != m.destination
            && (current.iter().any(|p| p.pool == r.pending.pool)
                || state.excluded_at(r.pending.pool, height))
            && !state.excluded_at(m.destination, height)
            && !state.key_excluded_at(destination.consensus, height)?
            && current.iter().any(|p| p.pool == m.destination)
            && power_sum != 0
            && source.pool.backing >= source.pool.supply
            && source.pool.backing != Units::ZERO
            && source.pool.supply != Units::ZERO
            && destination.pool.backing >= destination.pool.supply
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
            let minimum_assets = u128::from(source.pool.backing.get())
                * u128::from(r.pending.units.get())
                / u128::from(source.pool.supply.get());
            safe = minimum_assets >= maximum_unit_cost;
            for pool in [r.pending.pool, m.destination] {
                let p = &accounts[&pool];
                let exits = ids.iter().try_fold(Units::ZERO, |sum, id| {
                    let q = &state.requests[id];
                    if q.pending.pool == pool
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
            let q = apply_move(&mut out.accounts, &r.pending, m.destination)?;
            out.moves.insert(*id, q);
            sources.insert(r.pending.pool);
            destinations.insert(m.destination);
            out.scheduled.push(*id);
        } else {
            out.no_moves.push(*id);
        }
    }
    for id in ids {
        let r = &state.requests[id];
        if matches!(r.mode, RequestMode::Move(_)) {
            continue;
        }
        let p = out.accounts.get_mut(&r.pending.pool).ok_or(Reject::State)?;
        p.pool = p.pool.exit(r.pending.units)?.0;
        p.debit_role(r.pending.role, r.pending.units)?;
        out.scheduled.push(*id);
    }
    out.powers = registry::select_all(
        &out.accounts,
        &current.iter().map(|p| p.pool).collect(),
        &state.live,
    )?;
    state.exclude_tombstones(&mut out.powers, height)?;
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
    let (source_after, destination_after, q) = convert(source, target, pending.units.units()?)?;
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
    _seconds: u64,
    _nanos: u32,
    _block: Id,
    quote: Option<MoveQuote>,
    config: Config,
    binding: Id,
) -> Result<MoveResult> {
    let RequestMode::Move(m) = &r.mode else {
        return Err(Reject::State);
    };
    let effective = if quote.is_some() && config.pr01_h() {
        height.checked_add(2).ok_or(Reject::Bounds)?
    } else {
        height
    };
    Ok(MoveResult {
        key: lot_key(binding, id, r, height, effective),
        request: id,
        statement: r.statement,
        source: r.pending.clone(),
        destination: m.destination,
        settled_height: height,
        effective_height: effective,
        vector: [0; 32],
        refusal: quote.is_none().then_some(MoveRefusal::Admission),
        quote,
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
        self.request_records()
            .try_fold(initial, |(incoming, outgoing), row| {
                let (_, r) = row?;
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
        if r.finished() || r.effective_height != Some(self.height) {
            return Err(Reject::State);
        }
        if self.config.pr01_h() {
            return Err(Reject::State);
        }
        let result = {
            let q = apply_move(&mut self.pools, &r.pending, m.destination)?;
            make_result(
                id,
                &r,
                self.height,
                self.seconds,
                self.nanos,
                self.history_record(self.height)?
                    .ok_or(Reject::State)?
                    .block,
                Some(q),
                self.config,
                self.binding,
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
        if lot.quote.is_none() {
            return Ok(None);
        }
        let activation = self
            .move_activation(lot.request)?
            .ok_or(Reject::Authorization)?;
        if lot.residual_metadata(activation.maturity_seconds)?.as_ref() == Some(input) {
            let request = &self.requests[&lot.request];
            if !request.realized {
                return Err(Reject::Context);
            }
            return Ok(Some((lot.effective_height, activation.liability_deadline)));
        }
        Ok(None)
    }
}

#[cfg(test)]
#[path = "redelegation_tests.rs"]
mod tests;

#[cfg(test)]
mod retained_clearance_tests {
    use super::*;
    #[test]
    fn retained_move_clearance_summary_matches_exact_ancestor_boundaries() {
        let ancestors = [
            MoveActivation {
                effective_height: 7,
                effective_seconds: 12,
                effective_nanos: 0,
                block: [1; 32],
                liability_deadline: 110,
                maturity_seconds: 120,
            },
            MoveActivation {
                effective_height: 9,
                effective_seconds: 24,
                effective_nanos: 0,
                block: [2; 32],
                liability_deadline: 105,
                maturity_seconds: 130,
            },
        ];
        let mut summary = MoveClearance::default();
        for a in ancestors {
            summary.include(a);
        }
        for (height, seconds, clear) in [
            (8, 200, true),
            (9, 129, true),
            (9, 130, true),
            (9, 130, false),
            (10, 110, true),
            (10, 200, true),
        ] {
            let exact = ancestors.iter().all(|a| {
                height >= a.effective_height
                    && u128::from(seconds) >= a.maturity_seconds
                    && seconds > a.liability_deadline
                    && clear
            });
            assert_eq!(summary.allows(height, seconds, clear), exact);
        }
        assert!(MoveClearance::default().allows(0, 0, false));
    }
}
