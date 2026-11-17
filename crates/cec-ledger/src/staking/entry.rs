//! Funded owner entitlements remain outside the share book until effective entry.
use super::*;
use cec_nam::dpos::{Exposure, Q};

pub fn funded_entry_core_profile() -> Id {
    static PROFILE: std::sync::OnceLock<Id> = std::sync::OnceLock::new();
    *PROFILE.get_or_init(|| {
        digest(
            b"CEC/DPoS/S06/funded-entry-core/v1",
            &[
                &reserve_core_profile(),
                &cec_nam::dpos::Artifacts::profile(),
                include_bytes!("entry.rs"),
                include_bytes!("accountant.rs"),
                include_bytes!("scheduler.rs"),
                include_bytes!("codec.rs"),
                include_bytes!("horizon.rs"),
                include_bytes!("mod.rs"),
            ],
        )
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EntryQuote {
    pub backing: Units,
    pub supply: Units,
    pub units: Units,
    pub cost: Units,
    pub residual: Units,
}
#[derive(Clone, PartialEq, Eq)]
pub struct EntryResult {
    pub source: Id,
    pub statement: Id,
    pub pending: Metadata,
    pub accepted_height: u64,
    pub effective_height: u64,
    pub effective_seconds: u64,
    pub effective_nanos: u32,
    pub block: Id,
    /// None is an owner-recoverable NO_ENTRY, decided before emission.
    pub quote: Option<EntryQuote>,
}
impl EntryResult {
    pub fn identity(&self) -> Result<Id> {
        let mut q = vec![];
        if let Some(quote) = &self.quote {
            for units in [
                quote.backing,
                quote.supply,
                quote.units,
                quote.cost,
                quote.residual,
            ] {
                q.extend(units.encode());
            }
        }
        Ok(digest(
            b"CEC/DPoS/immutable-funded-entry/v1",
            &[
                &self.source,
                &self.statement,
                &self.pending.encode()?,
                &self.accepted_height.to_le_bytes(),
                &self.effective_height.to_le_bytes(),
                &self.effective_seconds.to_le_bytes(),
                &self.effective_nanos.to_le_bytes(),
                &self.block,
                &[u8::from(self.quote.is_some())],
                &q,
            ],
        ))
    }
    pub fn active_metadata(&self) -> Result<Option<Metadata>> {
        let Some(q) = &self.quote else {
            return Ok(None);
        };
        let mut m = self.pending.clone();
        m.class = Class::Active;
        m.units = q.units.into();
        m.effective_height = self.effective_height;
        m.reservation = [0; 32];
        m.exposures = vec![Exposure::new(self.identity()?, q.units)];
        m.encode()?;
        Ok(Some(m))
    }
    pub fn residual_metadata(&self) -> Result<Option<Metadata>> {
        let amount = self
            .quote
            .as_ref()
            .map_or(self.pending.units, |q| q.residual.into());
        if amount == Units::ZERO {
            return Ok(None);
        }
        let mut m = self.pending.clone();
        m.class = Class::EntryResidual;
        m.units = amount;
        m.effective_height = self.effective_height;
        m.reservation = [0; 32];
        m.exposures = vec![Exposure::new(self.identity()?, amount)];
        m.encode()?;
        Ok(Some(m))
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct EntryRecord {
    pub statement: Id,
    pub pending: Metadata,
    pub accepted_height: u64,
    pub accepted_operation: u32,
    pub effective_height: Option<u64>,
    pub result: Option<EntryResult>,
    pub realized_height: Option<u64>,
    pub refunded_height: Option<u64>,
}
impl State {
    /// Stable private pending facts; actual accepted/effective heights are authenticated records.
    pub fn pending_entry_metadata(
        &self,
        pool: Id,
        role: Role,
        principal: impl Into<Shares>,
        source: Id,
    ) -> Result<Metadata> {
        let principal = principal.into().units()?;
        let p = self.account(pool)?;
        if self.is_disabled(pool)
            || self.is_retired(pool)
            || self.is_tombstoned(pool)
            || self.checked_consensus_key_tombstoned(p.consensus)?
            || (p.pool.supply != Units::ZERO && p.pool.backing == Units::ZERO)
        {
            return Err(Reject::Authorization);
        }
        self.canonical_pending_entry(pool, role, principal, source)
    }
    /// Canonical retained facts are independent of current admission. Replay
    /// separately checks the authenticated acceptance-height eligibility.
    pub(super) fn canonical_pending_entry(
        &self,
        pool: Id,
        role: Role,
        principal: impl Into<Shares>,
        source: Id,
    ) -> Result<Metadata> {
        let principal = principal.into().units()?;
        if !self.config.funded_entry()
            || source == [0; 32]
            || principal == Units::ZERO
            || principal.atoms_and_carry().1 != Units::ZERO
        {
            return Err(Reject::Authorization);
        }
        self.account(pool)?;
        let registration = self.registration(pool)?;
        if registration.retired {
            return Err(Reject::Authorization);
        }
        let m = Metadata {
            pool,
            role,
            class: Class::PendingEntry,
            units: principal.into(),
            effective_height: self.config.initial_height,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![Exposure::new(source, principal)],
        };
        m.encode()?;
        Ok(m)
    }
    pub fn entry_record(&self, source: Id) -> Option<&EntryRecord> {
        assert!(!self.config.retained_frontier(), "use checked entry record");
        self.entries.get(&source)
    }
    pub fn entry_records(&self) -> impl Iterator<Item = (&Id, &EntryRecord)> {
        assert!(
            !self.config.retained_frontier(),
            "use checked entry history"
        );
        self.entries.iter()
    }
    pub fn historical_entry_metadata(
        &self,
        pending: &Metadata,
        height: u64,
    ) -> Result<Vec<Metadata>> {
        let r = self
            .entry_record_checked(pending.reservation)?
            .ok_or(Reject::Context)?;
        if r.pending != *pending || r.realized_height != Some(height) {
            return Err(Reject::Context);
        }
        let result = r.result.as_ref().ok_or(Reject::Context)?;
        if result.effective_height > height {
            return Err(Reject::Context);
        }
        let mut out = vec![];
        out.extend(result.active_metadata()?);
        out.extend(result.residual_metadata()?);
        Ok(out)
    }
    pub fn historical_refund_metadata(
        &self,
        input: &Metadata,
        height: u64,
    ) -> Result<(Metadata, u64)> {
        let r = self.entry_by_identity(input.exposures.first().ok_or(Reject::Context)?.history)?;
        if r.refunded_height != Some(height)
            || r.result
                .as_ref()
                .ok_or(Reject::Context)?
                .residual_metadata()?
                .as_ref()
                != Some(input)
        {
            return Err(Reject::Context);
        }
        Self::refund_output(input)
    }
    pub fn entry_result_checked(&self, source: Id) -> Result<Option<EntryResult>> {
        Ok(self.entry_record_checked(source)?.and_then(|r| r.result))
    }
    pub fn entry_result(&self, source: Id) -> Option<&EntryResult> {
        assert!(!self.config.retained_frontier(), "use checked entry result");
        self.entries.get(&source)?.result.as_ref()
    }
    pub fn realized_entry_metadata(&self, pending: &Metadata) -> Result<Vec<Metadata>> {
        let r = self
            .entry_record_checked(pending.reservation)?
            .ok_or(Reject::Context)?;
        if pending.class != Class::PendingEntry
            || r.pending != *pending
            || r.realized_height.is_some()
        {
            return Err(Reject::Context);
        }
        let result = r.result.as_ref().ok_or(Reject::Context)?;
        let mut outputs = vec![];
        outputs.extend(result.active_metadata()?);
        outputs.extend(result.residual_metadata()?);
        Ok(outputs)
    }
    pub fn entry_refund_metadata(&self, input: &Metadata) -> Result<(Metadata, u64)> {
        let r = self.entry_by_identity(input.exposures.first().ok_or(Reject::Context)?.history)?;
        if r.realized_height.is_none()
            || r.refunded_height.is_some()
            || r.result
                .as_ref()
                .ok_or(Reject::Context)?
                .residual_metadata()?
                .as_ref()
                != Some(input)
        {
            return Err(Reject::Context);
        }
        Self::refund_output(input)
    }
    fn refund_output(input: &Metadata) -> Result<(Metadata, u64)> {
        let (atoms, carry) = input.units.units()?.atoms_and_carry();
        let mut m = input.clone();
        m.class = Class::Mature;
        m.units = carry.into();
        m.exposures.clear();
        m.encode()?;
        Ok((m, atoms))
    }
    pub(super) fn entry_by_identity(&self, identity: Id) -> Result<EntryRecord> {
        if let Some(rows) = &self.retained_operations {
            if let Some(r) = rows.entry_by_result(identity)? {
                return Ok(r);
            }
        }
        self.entries
            .values()
            .find(|r| {
                r.result
                    .as_ref()
                    .is_some_and(|v| v.identity().is_ok_and(|id| id == identity))
            })
            .cloned()
            .ok_or(Reject::Context)
    }
    pub(super) fn check_entry_cohort(&self, m: &Metadata) -> Result<bool> {
        let Some(e) = m.exposures.first() else {
            return Ok(false);
        };
        let Ok(r) = self.entry_by_identity(e.history) else {
            return Ok(false);
        };
        let result = r.result.as_ref().ok_or(Reject::Context)?;
        let active = result.active_metadata()?.ok_or(Reject::Context)?;
        if r.realized_height.is_none()
            || m.pool != active.pool
            || m.role != active.role
            || m.exposures.len() != 1
            || e.basis > active.units
            || e.accounted != Units::ZERO
            || e.paid != Units::ZERO
            || e.debt != Units::ZERO
            || (m.class.is_shares() || m.class.is_reserved())
                && (e.basis != m.units || m.effective_height != result.effective_height)
            || m.effective_height < result.effective_height
        {
            return Err(Reject::Context);
        }
        Ok(true)
    }
    pub(super) fn effective_entry_units(&self, pool: Id, role: Role) -> Result<u128> {
        let transient = self
            .transient_entry_units
            .values()
            .filter(|(p, r, _)| *p == pool && *r == role)
            .try_fold(0u128, |s, (_, _, u)| {
                s.checked_add(u128::from(u.get())).ok_or(Reject::Bounds)
            })?;
        // Activated entries leave the resident scheduler projection. Their
        // exact archived issuance still contributes to the operator invariant.
        let archived = self
            .retained_operations
            .as_ref()
            .map(|rows| rows.effective_entry_units(pool, role))
            .transpose()?
            .unwrap_or(0);
        let entered = transient.checked_add(archived).ok_or(Reject::Bounds)?;
        self.entries
            .values()
            .filter(|r| r.pending.pool == pool && r.pending.role == role)
            .try_fold(entered, |s, r| {
                s.checked_add(
                    r.result
                        .as_ref()
                        .and_then(|r| r.quote.as_ref())
                        .map_or(0, |q| u128::from(q.units.get())),
                )
                .ok_or(Reject::Bounds)
            })
    }
    pub(super) fn accept_entry(
        &mut self,
        source: Id,
        statement: Id,
        pending: Metadata,
    ) -> Result<()> {
        if self.entry_record_checked(source)?.is_some() || self.source_consumed_checked(source)? {
            return Err(Reject::Conflict);
        }
        if pending
            != self.pending_entry_metadata(pending.pool, pending.role, pending.units, source)?
        {
            return Err(Reject::Context);
        }
        let p = self.account_mut(pending.pool)?;
        p.unbonded = p.unbonded.checked_add(pending.units)?;
        p.funded_deposits = p
            .funded_deposits
            .checked_add(u128::from(pending.units.get()))
            .ok_or(Reject::Bounds)?;
        self.entries.insert(
            source,
            EntryRecord {
                statement,
                pending,
                accepted_height: self.height,
                accepted_operation: 0,
                effective_height: None,
                result: None,
                realized_height: None,
                refunded_height: None,
            },
        );
        self.consume_source(source)?;
        if self.config.pr01_h() {
            let record = self.entries.get(&source).ok_or(Reject::State)?.clone();
            self.update_economic(|state, book| state.economic_accept_entry(book, source, &record))?;
        }
        Ok(())
    }
    pub(super) fn settle_entries(
        &mut self,
        height: u64,
        seconds: u64,
        nanos: u32,
        block: Id,
    ) -> Result<()> {
        let ids = self
            .entries
            .iter()
            .filter(|(_, r)| r.effective_height == Some(height) && r.result.is_none())
            .map(|(id, _)| *id)
            .collect::<Vec<_>>();
        for id in ids {
            let r = self.entries[&id].clone();
            let quote = apply_entry(&mut self.pools, &r.pending, self.monetary.as_mut())?;
            self.entries.get_mut(&id).ok_or(Reject::State)?.result = Some(make_result(
                id,
                &r,
                height,
                seconds,
                nanos,
                block,
                Some(quote),
            ));
            if self.config.pr01_h() {
                let result = self.entries[&id]
                    .result
                    .as_ref()
                    .ok_or(Reject::State)?
                    .clone();
                self.update_economic(|state, book| state.economic_activate_entry(book, &result))?;
            }
        }
        Ok(())
    }
}
pub(super) fn quote(pool: Pool, assets: Units) -> Result<(Pool, EntryQuote)> {
    if assets == Units::ZERO || (pool.supply != Units::ZERO && pool.backing == Units::ZERO) {
        return Err(Reject::Authorization);
    }
    let units = if pool.supply == Units::ZERO {
        assets
    } else {
        Units::new(
            u64::try_from(
                u128::from(assets.get()) * u128::from(pool.supply.get())
                    / u128::from(pool.backing.get()),
            )
            .map_err(|_| Reject::Bounds)?,
        )?
    };
    let (next, entry) = pool.deposit_units(units, assets)?;
    Ok((
        next,
        EntryQuote {
            backing: pool.backing,
            supply: pool.supply,
            units,
            cost: entry.cost,
            residual: entry.carry,
        },
    ))
}
pub(super) fn apply_entry(
    accounts: &mut BTreeMap<Id, PoolAccount>,
    pending: &Metadata,
    book: Option<&mut monetary::MonetaryBook>,
) -> Result<EntryQuote> {
    let p = accounts.get_mut(&pending.pool).ok_or(Reject::State)?;
    let (next, q) = if let Some(book) =
        book.filter(|_| p.pool.backing != Units::ZERO && p.pool.supply != Units::ZERO)
    {
        let (price, entry) = book.issuance_quote(pending.pool, pending.units.units()?)?;
        (
            Pool::new(
                price.backing.checked_add(entry.cost)?,
                price.supply.checked_add(entry.units)?,
            )?,
            EntryQuote {
                backing: price.backing,
                supply: price.supply,
                units: entry.units,
                cost: entry.cost,
                residual: entry.carry,
            },
        )
    } else {
        quote(p.pool, pending.units.units()?)?
    };
    p.pool = next;
    match pending.role {
        Role::SelfBond => p.operator = p.operator.checked_add(q.units)?,
        Role::Delegation => p.delegation = p.delegation.checked_add(q.units)?,
    }
    p.unbonded = p.unbonded.checked_sub(q.cost)?;
    Ok(q)
}
pub(super) fn make_result(
    source: Id,
    r: &EntryRecord,
    height: u64,
    seconds: u64,
    nanos: u32,
    block: Id,
    quote: Option<EntryQuote>,
) -> EntryResult {
    EntryResult {
        source,
        statement: r.statement,
        pending: r.pending.clone(),
        accepted_height: r.accepted_height,
        effective_height: height,
        effective_seconds: seconds,
        effective_nanos: nanos,
        block,
        quote,
    }
}
pub(super) struct Projection {
    pub accounts: BTreeMap<Id, PoolAccount>,
    pub monetary: Option<monetary::MonetaryBook>,
    pub scheduled: Vec<Id>,
    pub refused: Vec<Id>,
}
/// Optional entries are admitted before emission only when any H+1 funded reward
/// keeps them representable. Cross-book moves/exits use their existing order;
/// an entry touching one of those books returns owned principal instead.
pub(super) fn projection(
    state: &State,
    accounts: &BTreeMap<Id, PoolAccount>,
    current: &[Power],
    entry_ids: &[Id],
    request_ids: &[Id],
    height: u64,
) -> Result<Projection> {
    let mut out = Projection {
        accounts: accounts.clone(),
        monetary: state.monetary.clone(),
        scheduled: vec![],
        refused: vec![],
    };
    let touched = request_ids
        .iter()
        .flat_map(|id| {
            let r = &state.requests[id];
            let mut ids = vec![r.pending.pool];
            if let scheduler::RequestMode::Move(m) = &r.mode {
                ids.push(m.destination);
            }
            ids
        })
        .collect::<BTreeSet<_>>();
    let stock = accounts
        .values()
        .try_fold(0u128, |n, p| {
            n.checked_add(u128::from(p.pool.backing.get()))
                .and_then(|n| n.checked_add(u128::from(p.commission.reserve.get())))
                .and_then(|n| n.checked_add(u128::from(p.held.get())))
                .and_then(|n| n.checked_add(u128::from(p.unbonded.get())))
        })
        .ok_or(Reject::Bounds)?;
    let stock = stock
        .checked_add(u128::from(
            out.monetary
                .as_ref()
                .map_or(Units::ZERO, |book| book.treasury)
                .get(),
        ))
        .ok_or(Reject::Bounds)?;
    if (state.config.pr01_h()) != out.monetary.is_some() {
        return Err(Reject::State);
    }
    let gross = u128::from(cec_nam::dpos::MAX)
        .checked_sub(stock)
        .ok_or(Reject::Bounds)?
        / u128::from(Q);
    let total_power = u128::from(registry::validate(current)?);
    let mut admitted = BTreeSet::new();
    for id in entry_ids {
        let r = state.entries.get(id).ok_or(Reject::State)?;
        if r.accepted_height > height {
            return Err(Reject::State);
        }
        let p = accounts.get(&r.pending.pool).ok_or(Reject::State)?;
        let registration = state.live.get(&r.pending.pool).ok_or(Reject::State)?;
        let power = current
            .iter()
            .find(|c| c.pool == r.pending.pool)
            .map_or(0, |p| p.power);
        let allocation = gross * u128::from(power);
        let allocation = allocation / total_power + u128::from(allocation % total_power != 0);
        let max_backing = u128::from(p.pool.backing.get()) + allocation * u128::from(Q);
        let max_unit_cost = if p.pool.supply == Units::ZERO {
            1
        } else {
            let s = u128::from(p.pool.supply.get());
            max_backing / s + u128::from(max_backing % s != 0)
        };
        let mut safe = (state.config.live_registry() || !(current.len() == 3 && power == 0))
            && !state.excluded_at(r.pending.pool, height)
            && !state.key_excluded_at(p.consensus, height)?
            && (state.config.live_registry() || !registration.paused)
            && !registration.origin.retired
            && !touched.contains(&r.pending.pool)
            && !admitted.contains(&r.pending.pool)
            // New principal has never participated in a signing population.
            // Unsupported history cannot turn an innocent pending entry into
            // collateral for an earlier offense or a global funding freeze.
            && (out.monetary.is_some() || !state.evidence.iter().any(|e| e.finalized_height <= height))
            && (out.monetary.is_some() || p.pool.backing >= p.pool.supply)
            && (p.pool.supply == Units::ZERO || p.pool.backing != Units::ZERO)
            && u128::from(r.pending.units.get()) >= max_unit_cost;
        if safe {
            // Delegation never relies on prospective self-bond. Self-bond entry
            // may restore eligibility using a conservative already-owned value
            // plus principal less the maximum rounding remainder.
            let prior_operator = if let Some(book) = out.monetary.as_ref() {
                u128::from(
                    book.pool_assets(r.pending.pool, Some(Role::SelfBond))?
                        .get(),
                )
            } else if p.pool.supply == Units::ZERO {
                0
            } else {
                u128::from(p.pool.backing.get()) * u128::from(p.operator.get())
                    / u128::from(p.pool.supply.get())
            };
            let owned = prior_operator
                + if r.pending.role == Role::SelfBond {
                    u128::from(r.pending.units.get()) - (max_unit_cost - 1)
                } else {
                    0
                };
            safe = (state.config.live_registry() && r.pending.role == Role::Delegation)
                || owned >= u128::from(registration.minimum) * u128::from(Q);
        }
        if safe {
            let mut candidate_accounts = out.accounts.clone();
            let mut candidate_book = out.monetary.clone();
            let applied = (|| -> Result<()> {
                let quote =
                    apply_entry(&mut candidate_accounts, &r.pending, candidate_book.as_mut())?;
                if let Some(book) = candidate_book.as_mut() {
                    let context = state.history_record(height)?.ok_or(Reject::Context)?;
                    // Ephemeral projected identity only. No future timestamp,
                    // accepted owner result or consensus authority is created.
                    let result = make_result(
                        *id,
                        r,
                        height.checked_add(2).ok_or(Reject::Bounds)?,
                        context.seconds,
                        context.nanos,
                        context.block,
                        Some(quote),
                    );
                    state.economic_activate_entry(book, &result)?;
                    state.economic_sync(book, &mut candidate_accounts)?;
                }
                Ok(())
            })();
            match applied {
                Ok(()) => {
                    out.accounts = candidate_accounts;
                    out.monetary = candidate_book;
                    out.scheduled.push(*id);
                    admitted.insert(r.pending.pool);
                }
                Err(Reject::Bounds | Reject::Authorization) => out.refused.push(*id),
                Err(e) => return Err(e),
            }
        } else {
            out.refused.push(*id);
        }
    }
    Ok(out)
}
