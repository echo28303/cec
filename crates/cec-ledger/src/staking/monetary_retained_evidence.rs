//! Exact implicit-origin evidence liabilities. Immutable roots are DATA until
//! canonical replay joins the historical cut and current monetary partition.
use super::super::{
    monetary::Liability, monetary_population::logical_publication, monetary_records::Scope,
};
use super::*;
use crate::page_store::{Budget, Change, Root};

#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct EvidenceSnapshot {
    book: RetainedBook,
    pool: Id,
}

/// Only aggregate current facts and an immutable indexed liability root remain
/// resident. Each leaf owns one origin's exact historical basis and roots.
#[derive(Clone, Debug, PartialEq, Eq)]
pub(crate) struct PagedAssessment {
    pub root: Root,
    pub initial_root: Root,
    pub basis: Units,
    pub assessed: Units,
    pub collected: Units,
    pub dense_commitment: Id,
}
impl PagedAssessment {
    pub(crate) fn dense_commitment(
        basis: &BTreeMap<Id, Units>,
        allocation: &BTreeMap<Id, Units>,
    ) -> Result<Id> {
        let mut raw = Vec::new();
        for (id, value) in basis {
            raw.extend(id);
            raw.extend(value.encode());
            raw.extend(allocation.get(id).ok_or(Reject::Context)?.encode());
        }
        Ok(digest(b"CEC/DPoS/paged-evidence-dense/v2", &[&raw]))
    }
    pub(crate) fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = self.root.encode();
        if bytes.len() > 4096 {
            return Err(Reject::Bounds);
        }
        let mut raw = (bytes.len() as u32).to_le_bytes().to_vec();
        raw.append(&mut bytes);
        let initial = self.initial_root.encode();
        raw.extend((initial.len() as u32).to_le_bytes());
        raw.extend(initial);
        for amount in [self.basis, self.assessed, self.collected] {
            raw.extend(amount.encode());
        }
        raw.extend(self.dense_commitment);
        Ok(raw)
    }
    pub(crate) fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = cec_core::wire::Reader::new(raw, 8256).map_err(|_| Reject::Encoding)?;
        let root = Root::decode(r.bytes(4096).map_err(|_| Reject::Encoding)?)
            .map_err(|_| Reject::Encoding)?;
        let initial_root = Root::decode(r.bytes(4096).map_err(|_| Reject::Encoding)?)
            .map_err(|_| Reject::Encoding)?;
        let basis = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
        let assessed = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
        let collected = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
        let dense_commitment = r.fixed().map_err(|_| Reject::Encoding)?;
        r.finish().map_err(|_| Reject::Encoding)?;
        if collected > assessed
            || assessed > basis
            || initial_root.count() == 0
            || root.count() > initial_root.count()
            || (collected < assessed && root.count() == 0)
        {
            return Err(Reject::State);
        }
        Ok(Self {
            root,
            initial_root,
            basis,
            assessed,
            collected,
            dense_commitment,
        })
    }
}
fn storage<T>(value: page_store::Result<T>) -> Result<T> {
    value.map_err(|error| match error {
        page_store::Error::Budget | page_store::Error::Bounds => Reject::Bounds,
        page_store::Error::Context | page_store::Error::Cursor => Reject::Context,
        _ => Reject::State,
    })
}
fn row_bytes(row: &Liability) -> Result<Vec<u8>> {
    if row.roots.is_empty() || row.roots.len() > retained_work::Limits::selected().branches {
        return Err(Reject::Bounds);
    }
    let mut raw = Vec::new();
    for amount in [row.basis, row.assessed, row.collected] {
        raw.extend(amount.encode());
    }
    raw.extend((row.roots.len() as u32).to_le_bytes());
    for root in &row.roots {
        raw.extend(root);
    }
    Ok(raw)
}
fn decode_row(raw: &[u8]) -> Result<Liability> {
    let mut r =
        cec_core::wire::Reader::new(raw, 28 + 32 * retained_work::Limits::selected().branches)
            .map_err(|_| Reject::Encoding)?;
    let basis = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let assessed = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let collected = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let count = r.u32().map_err(|_| Reject::Encoding)? as usize;
    if count == 0 || count > retained_work::Limits::selected().branches || collected > assessed {
        return Err(Reject::Bounds);
    }
    let mut roots = BTreeSet::new();
    let mut previous = None;
    for _ in 0..count {
        let id = r.fixed().map_err(|_| Reject::Encoding)?;
        if previous.is_some_and(|old| old >= id) {
            return Err(Reject::Encoding);
        }
        previous = Some(id);
        roots.insert(id);
    }
    r.finish().map_err(|_| Reject::Encoding)?;
    Ok(Liability {
        roots,
        basis,
        assessed,
        collected,
    })
}
fn edit(
    owner: &SharedStore,
    root: &Root,
    id: Id,
    row: Option<&Liability>,
    work: &mut Work,
) -> Result<Root> {
    work.reads = work.reads.checked_sub(102).ok_or(Reject::Bounds)?;
    work.writes = work.writes.checked_sub(68).ok_or(Reject::Bounds)?;
    let change = match row {
        Some(row) => Change::Put(id.to_vec(), row_bytes(row)?),
        None => Change::Delete(id.to_vec()),
    };
    let budget = Budget {
        changes: 1,
        object_reads: 102,
        object_writes: 68,
        new_bytes: (2 * 1024 * 1024).min(work.new_bytes),
    };
    let mut store = owner.lock().map_err(|_| Reject::State)?;
    logical_publication(&mut store, work, |store| {
        store.apply(root, &[change], budget)
    })
}
impl RetainedBook {
    pub(crate) fn evidence_snapshot(&self, pool: Id) -> Result<Option<EvidenceSnapshot>> {
        if self.implicit_member_count(pool)? == 0 {
            return Ok(None);
        }
        if !self.paged {
            return Err(Reject::Bounds);
        }
        Ok(Some(EvidenceSnapshot {
            book: self.clone(),
            pool,
        }))
    }
    /// Build the asset-weight population once. It includes all implicit rows
    /// and replaces bounded dense origins with their complete historical basis
    /// (including the approved H+1 Move attribution), then floors ONCE globally.
    pub(crate) fn prepare_evidence(
        &self,
        snapshot: &EvidenceSnapshot,
        dense_basis: &BTreeMap<Id, Units>,
        work: &mut Work,
    ) -> Result<(BTreeMap<Id, Units>, PagedAssessment)> {
        if !self.paged
            || snapshot.book.scope != self.scope
            || snapshot.book.context != self.context
            || snapshot.book.store_id != self.store_id
        {
            return Err(Reject::Context);
        }
        let mut historical = snapshot.book.clone();
        let origins = historical.origins_cache.clone();
        let mut branches = historical.branches_cache.clone();
        historical.rebase_after_dense_change(snapshot.pool, &origins, &mut branches, work)?;
        let mut population = historical
            .pools
            .get(&snapshot.pool)
            .ok_or(Reject::State)?
            .population
            .clone();
        for (id, basis) in dense_basis {
            if population.member_weight(*id, work)?.is_some() {
                population = population.remove(*id, work)?.0;
            }
            // Roles do not change Hamilton's origin-ID tie order. Preserve the
            // original role where present; H+1 extra source roots may be Held.
            let role = historical
                .dense_weights
                .get(&(snapshot.pool, *id))
                .map_or(Role::SelfBond, |row| row.0);
            population = population.insert(*id, role, *basis, work)?;
        }
        let basis = population.economic_shares()?;
        let nominal = Units::new(basis.get() / 20)?;
        let allocation = population.frozen_valuation(nominal, work)?;
        let mut allocated = BTreeMap::new();
        for id in dense_basis.keys() {
            allocated.insert(*id, allocation.assets(*id, work)?.ok_or(Reject::State)?);
        }
        let empty = self.store.lock().map_err(|_| Reject::State)?.empty_root();
        let mut result = PagedAssessment {
            root: empty.clone(),
            initial_root: empty,
            basis: Units::ZERO,
            assessed: Units::ZERO,
            collected: Units::ZERO,
            dense_commitment: PagedAssessment::dense_commitment(dense_basis, &allocated)?,
        };
        // Simple implicit origins are indexed once as original SelfBond roots;
        // dense origins are retained separately with their exact scope antichain.
        let mut cursor = None;
        loop {
            let page = historical.records.page(
                Scope::PoolKind {
                    pool: snapshot.pool,
                    kind: BranchKind::Bonded(Role::SelfBond),
                },
                cursor.as_ref(),
                64,
                work,
            )?;
            for (id, anchor) in page.rows {
                let branch = anchor.branch;
                if dense_basis.contains_key(&branch.origin) {
                    continue;
                }
                if branch.domain != branch.origin
                    || branch.kind != BranchKind::Bonded(Role::SelfBond)
                {
                    return Err(Reject::Context);
                }
                let value = population
                    .member_weight(branch.origin, work)?
                    .ok_or(Reject::State)?
                    .0;
                let row = Liability {
                    roots: BTreeSet::from([id]),
                    basis: value,
                    assessed: allocation
                        .assets(branch.origin, work)?
                        .ok_or(Reject::State)?,
                    collected: Units::ZERO,
                };
                let previous_count = result.root.count();
                result.root = edit(&self.store, &result.root, branch.origin, Some(&row), work)?;
                if result.root.count() != previous_count.checked_add(1).ok_or(Reject::Bounds)? {
                    return Err(Reject::State);
                }
                result.basis = result.basis.checked_add(row.basis)?;
                result.assessed = result.assessed.checked_add(row.assessed)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if result.root.count() != snapshot.book.implicit_member_count(snapshot.pool)?
            || result.basis.checked_add(
                dense_basis
                    .values()
                    .copied()
                    .try_fold(Units::ZERO, Units::checked_add)?,
            )? != basis
            || result.assessed.checked_add(
                allocated
                    .values()
                    .copied()
                    .try_fold(Units::ZERO, Units::checked_add)?,
            )? != nominal
        {
            return Err(Reject::State);
        }
        result.initial_root = result.root.clone();
        Ok((allocated, result))
    }
    pub(crate) fn authenticate_evidence_root(
        &self,
        assessment: &PagedAssessment,
        work: &mut Work,
    ) -> Result<()> {
        work.reads = work.reads.checked_sub(34).ok_or(Reject::Bounds)?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&assessment.root, &[0; 32]),
        )?;
        work.reads = work.reads.checked_sub(34).ok_or(Reject::Bounds)?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&assessment.initial_root, &[0; 32]),
        )?;
        Ok(())
    }
    /// A cursor remains bound to the same immutable input root even while the
    /// candidate publishes changed liability leaves. No assertion replays it.
    pub(crate) fn collect_evidence(
        &mut self,
        assessment: &mut PagedAssessment,
        dense_origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<(
        Units,
        BTreeMap<Id, Units>,
        BTreeMap<Id, Units>,
        BTreeSet<Id>,
    )> {
        if assessment.collected == assessment.assessed {
            return Ok((
                Units::ZERO,
                BTreeMap::new(),
                BTreeMap::new(),
                BTreeSet::new(),
            ));
        }
        let quotes = self.frozen_implicit_quotes(work)?;
        let input = assessment.root.clone();
        let mut output = input.clone();
        let mut cursor = None;
        let mut total = Units::ZERO;
        let mut outflows = BTreeMap::new();
        let mut held = BTreeMap::new();
        let mut bonded = BTreeSet::new();
        loop {
            work.reads = work.reads.checked_sub(34 * 65).ok_or(Reject::Bounds)?;
            let page = storage(self.store.lock().map_err(|_| Reject::State)?.page(
                &input,
                &[],
                cursor.as_ref(),
                64,
            ))?;
            for (key, raw) in page.rows {
                let origin: Id = key.try_into().map_err(|_| Reject::State)?;
                let mut row = decode_row(&raw)?;
                let shortfall = row.shortfall()?;
                if shortfall == Units::ZERO {
                    output = edit(&self.store, &output, origin, None, work)?;
                    continue;
                }
                let (amount, current_outflows, current_held, current_bonded) = self
                    .debit_evidence_collateral(
                        origin,
                        &row.roots,
                        shortfall,
                        dense_origins,
                        dense,
                        work,
                        &quotes,
                    )?;
                if amount != Units::ZERO {
                    row.collected = row.collected.checked_add(amount)?;
                    total = total.checked_add(amount)?;
                    output = edit(
                        &self.store,
                        &output,
                        origin,
                        if row.shortfall()? == Units::ZERO {
                            None
                        } else {
                            Some(&row)
                        },
                        work,
                    )?;
                    for (pool, amount) in current_outflows {
                        let value = outflows.entry(pool).or_insert(Units::ZERO);
                        *value = value.checked_add(amount)?;
                    }
                    for (pool, amount) in current_held {
                        let value = held.entry(pool).or_insert(Units::ZERO);
                        *value = value.checked_add(amount)?;
                    }
                    bonded.extend(current_bonded);
                }
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        assessment.root = output;
        assessment.collected = assessment.collected.checked_add(total)?;
        Ok((total, outflows, held, bonded))
    }
}

impl RetainedBook {
    pub(crate) fn lag_population(&self, pool: Id) -> Option<Population> {
        if !self.paged {
            return None;
        }
        self.pools
            .get(&pool)
            .map(|estate| estate.population.clone())
    }
    pub(crate) fn activate_implicit_lag(&mut self, pool: Id, population: Population) -> Result<()> {
        if !self.paged || self.implicit_lag.contains_key(&pool) {
            return Err(Reject::Conflict);
        }
        self.implicit_lag.insert(pool, population);
        Ok(())
    }
    pub(crate) fn implicit_lag_weight(
        &self,
        pool: Id,
        origin: Id,
        work: &mut Work,
    ) -> Result<Units> {
        self.implicit_lag
            .get(&pool)
            .map(|population| {
                population
                    .member_weight(origin, work)
                    .map(|row| row.map_or(Units::ZERO, |row| row.0))
            })
            .transpose()
            .map(|row| row.unwrap_or(Units::ZERO))
    }
    pub(crate) fn remove_implicit_lag(
        &mut self,
        pool: Id,
        origin: Id,
        work: &mut Work,
    ) -> Result<()> {
        if let Some(population) = self.implicit_lag.get_mut(&pool) {
            if population.member_weight(origin, work)?.is_some() {
                *population = population.remove(origin, work)?.0;
            }
        }
        Ok(())
    }
    pub(crate) fn set_implicit_lag(
        &mut self,
        pool: Id,
        origin: Id,
        role: Role,
        weight: Units,
        work: &mut Work,
    ) -> Result<()> {
        if let Some(population) = self.implicit_lag.get_mut(&pool) {
            if population.member_weight(origin, work)?.is_some() {
                *population = population.remove(origin, work)?.0;
            }
            if weight != Units::ZERO {
                *population = population.insert(origin, role, weight, work)?;
            }
        }
        Ok(())
    }
    pub(crate) fn has_implicit_lag(&self, pool: Id) -> Result<bool> {
        self.implicit_lag
            .get(&pool)
            .map(|population| {
                population
                    .economic_shares()
                    .map(|weight| weight != Units::ZERO)
            })
            .transpose()
            .map(|value| value.unwrap_or(false))
    }
    /// Preserve current zero-weight memberships, including later cohorts which
    /// have no fallback right. Only the originally captured still-bonded lag
    /// population receives this reward; global Hamilton runs once for all roles.
    pub(crate) fn reward_implicit_lag(
        &mut self,
        pool: Id,
        amount: Units,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<bool> {
        let Some(lag) = self.implicit_lag.get(&pool).cloned() else {
            return Ok(false);
        };
        if lag.economic_shares()? == Units::ZERO {
            return Ok(false);
        }
        let quote = lag.frozen_valuation(amount, work)?;
        let mut implicit = [Units::ZERO; 2];
        let mut population = self
            .pools
            .get(&pool)
            .ok_or(Reject::State)?
            .population
            .clone();
        lag.visit_members(work, |origin, role, _, work| {
            let value = quote.assets(origin, work)?.ok_or(Reject::State)?;
            let weights: BTreeMap<_, _> = dense
                .iter()
                .filter(|(_, branch)| {
                    branch.pool == pool
                        && branch.origin == origin
                        && matches!(branch.kind, BranchKind::Bonded(_))
                })
                .map(|(id, branch)| (*id, branch.lag_reward_weight))
                .collect();
            if weights.is_empty() {
                // A captured origin may have left Bonded entirely; relocation
                // removes it from the lag population before reaching this path.
                if population.member_weight(origin, work)?.is_none() {
                    return Err(Reject::State);
                }
                population = population.remove(origin, work)?.0;
                population = population.insert(origin, role, value, work)?;
                implicit[slot(role)] = implicit[slot(role)].checked_add(value)?;
            } else {
                for (id, value) in monetary::apportion(value, &weights)? {
                    let branch = dense.get_mut(&id).ok_or(Reject::State)?;
                    branch.assets = branch.assets.checked_add(value)?;
                    branch.economic_shares = branch.assets;
                }
                if population.member_weight(origin, work)?.is_some() {
                    population = population.remove(origin, work)?.0;
                }
                let weight = dense
                    .values()
                    .filter(|branch| {
                        branch.pool == pool
                            && branch.origin == origin
                            && matches!(branch.kind, BranchKind::Bonded(_))
                    })
                    .try_fold(Units::ZERO, |sum, branch| {
                        sum.checked_add(branch.economic_shares)
                    })?;
                population = population.insert(origin, role, weight, work)?;
            }
            Ok(())
        })?;
        let totals = dense_asset_totals(dense)?
            .get(&pool)
            .copied()
            .unwrap_or([Units::ZERO; 2]);
        let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
        estate.assets = implicit;
        estate.population = population;
        estate.valuation = Some((estate.population.clone(), amount));
        estate.valuation_dense = dense
            .values()
            .filter(|branch| branch.pool == pool && matches!(branch.kind, BranchKind::Bonded(_)))
            .map(|branch| branch.origin)
            .collect();
        estate.pending_simple.clear();
        self.dense_weights.retain(|(actual, _), _| *actual != pool);
        for (key, value) in dense_weights(dense, work)? {
            if key.0 == pool {
                self.dense_weights.insert(key, value);
            }
        }
        self.dense_assets.insert(pool, totals);
        Ok(true)
    }
}

impl RetainedBook {
    pub(crate) fn sync_dense_lag(
        &mut self,
        dense: &BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        fn fact(branch: &Branch) -> Option<(Id, Id, Role, Units)> {
            match branch.kind {
                BranchKind::Bonded(role) => {
                    Some((branch.pool, branch.origin, role, branch.lag_reward_weight))
                }
                _ => None,
            }
        }
        let mut changed = BTreeSet::new();
        for id in self.branches_cache.keys().chain(dense.keys()) {
            let old = self.branches_cache.get(id).and_then(fact);
            let new = dense.get(id).and_then(fact);
            if old != new {
                if let Some((pool, origin, _, _)) = old {
                    changed.insert((pool, origin));
                }
                if let Some((pool, origin, _, _)) = new {
                    changed.insert((pool, origin));
                }
            }
        }
        for (pool, origin) in changed {
            if !self.implicit_lag.contains_key(&pool) {
                continue;
            }
            let mut role = None;
            let mut total = Units::ZERO;
            for branch in dense
                .values()
                .filter(|branch| branch.pool == pool && branch.origin == origin)
            {
                if let BranchKind::Bonded(actual) = branch.kind {
                    if role.replace(actual).is_some_and(|prior| prior != actual) {
                        return Err(Reject::State);
                    }
                    total = total.checked_add(branch.lag_reward_weight)?;
                }
            }
            self.set_implicit_lag(pool, origin, role.unwrap_or(Role::SelfBond), total, work)?;
        }
        Ok(())
    }
}

impl RetainedBook {
    pub(crate) fn validate_implicit_lag_markers(&self, markers: &BTreeSet<Id>) -> Result<()> {
        if self.paged && self.implicit_lag.keys().copied().collect::<BTreeSet<_>>() != *markers {
            return Err(Reject::State);
        }
        Ok(())
    }
}
