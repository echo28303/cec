//! Paged simple commission estate joined to the bounded complex monetary book.
//! All roots are DATA until independent canonical replay establishes them.
use super::{
    monetary::{self, Branch, BranchKind, Origin, OriginKind},
    monetary_population::{Limits, Population, SharedStore, Work},
    monetary_records::{BranchAnchor, Records},
    *,
};
use crate::page_store::{self, Coverage, PageStore};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
const MAGIC: &[u8; 8] = b"CECRMON1";
const PAGED_MAGIC: &[u8; 8] = b"CECRMON2";
const MAX_BYTES: usize = 16 * 1024 * 1024;
#[path = "monetary_retained_evidence.rs"]
pub(super) mod evidence;
#[path = "monetary_retained_partial.rs"]
mod partial;
#[derive(Clone, PartialEq, Eq)]
struct PoolEstate {
    population: Population,
    assets: [Units; 2],
    shares: [Shares; 2],
    held: Units,
    valuation: Option<(Population, Units)>,
    valuation_dense: BTreeSet<Id>,
    pending_simple: BTreeMap<Id, Branch>,
}
#[derive(Clone)]
pub(super) struct RetainedBook {
    store: SharedStore,
    directory: PathBuf,
    store_id: Id,
    context: page_store::Context,
    scope: Id,
    limits: Limits,
    records: Records,
    pools: BTreeMap<Id, PoolEstate>,
    dense_weights: BTreeMap<(Id, Id), (Role, Units)>,
    dense_assets: BTreeMap<Id, [Units; 2]>,
    origins_cache: BTreeMap<Id, Origin>,
    branches_cache: BTreeMap<Id, Branch>,
    paged: bool,
    reserved_paged_origins: u64,
    implicit_lag: BTreeMap<Id, Population>,
}
impl PartialEq for RetainedBook {
    fn eq(&self, other: &Self) -> bool {
        self.store_id == other.store_id
            && self.context == other.context
            && self.scope == other.scope
            && self.limits.max_buckets == other.limits.max_buckets
            && self.limits.max_count_queries == other.limits.max_count_queries
            && self.records == other.records
            && self.pools == other.pools
            && self.dense_weights == other.dense_weights
            && self.dense_assets == other.dense_assets
            && self.paged == other.paged
            && self.reserved_paged_origins == other.reserved_paged_origins
            && self.implicit_lag == other.implicit_lag
    }
}
impl Eq for RetainedBook {}
impl std::fmt::Debug for RetainedBook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RetainedBook")
            .field("scope", &self.scope)
            .field("pools", &self.pools.len())
            .field("dense_weights", &self.dense_weights.len())
            .field("record_generation", &self.records.generation())
            .finish()
    }
}
fn slot(role: Role) -> usize {
    match role {
        Role::SelfBond => 0,
        Role::Delegation => 1,
    }
}
fn charge(work: &mut Work) -> Result<()> {
    work.reads = work.reads.checked_sub(1).ok_or(Reject::Bounds)?;
    Ok(())
}
fn pool_scope(scope: Id, pool: Id) -> Id {
    digest(b"CEC/DPoS/A1/monetary-pool/v1", &[&scope, &pool])
}
fn dense_weights(
    branches: &BTreeMap<Id, Branch>,
    work: &mut Work,
) -> Result<BTreeMap<(Id, Id), (Role, Units)>> {
    let mut weights: BTreeMap<(Id, Id), (Role, Units)> = BTreeMap::new();
    let mut origin_roles = BTreeMap::new();
    for branch in branches.values() {
        charge(work)?;
        if let BranchKind::Bonded(role) = branch.kind {
            if origin_roles
                .insert(branch.origin, role)
                .is_some_and(|old| old != role)
            {
                return Err(Reject::State);
            }
            let row = weights
                .entry((branch.pool, branch.origin))
                .or_insert((role, Units::ZERO));
            if row.0 != role {
                return Err(Reject::State);
            }
            row.1 = row.1.checked_add(branch.economic_shares)?;
        }
    }
    Ok(weights)
}
fn dense_asset_totals(branches: &BTreeMap<Id, Branch>) -> Result<BTreeMap<Id, [Units; 2]>> {
    let mut totals = BTreeMap::new();
    for branch in branches.values() {
        if let BranchKind::Bonded(role) = branch.kind {
            let row = totals.entry(branch.pool).or_insert([Units::ZERO; 2]);
            row[slot(role)] = row[slot(role)].checked_add(branch.assets)?;
        }
    }
    Ok(totals)
}
impl RetainedBook {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        scope: Id,
        limits: Limits,
    ) -> Result<Self> {
        if limits.max_buckets == 0 || limits.max_buckets > 1024 {
            return Err(Reject::Bounds);
        }
        let store = Arc::new(Mutex::new(
            PageStore::open(
                directory,
                store_id,
                context,
                "staking-money-a1",
                Coverage::Sparse,
            )
            .map_err(|_| Reject::State)?,
        ));
        let paged = context.profile == cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
        let records = if paged {
            Records::empty_paged(store.clone(), scope)?
        } else {
            Records::empty(store.clone(), scope)?
        };
        Ok(Self {
            store,
            directory: directory.to_path_buf(),
            store_id,
            context,
            scope,
            limits,
            records,
            pools: BTreeMap::new(),
            dense_weights: BTreeMap::new(),
            dense_assets: BTreeMap::new(),
            origins_cache: BTreeMap::new(),
            branches_cache: BTreeMap::new(),
            paged,
            reserved_paged_origins: 0,
            implicit_lag: BTreeMap::new(),
        })
    }
    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }
    pub(super) fn set_publication_budget(
        &self,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        self.store
            .lock()
            .map_err(|_| Reject::State)?
            .set_publication_budget(budget);
        Ok(())
    }
    fn estate(&mut self, pool: Id) -> Result<&mut PoolEstate> {
        if !self.pools.contains_key(&pool) {
            if self.pools.len() >= MAX_LIVE_POOLS {
                return Err(Reject::Bounds);
            }
            let population = Population::empty(
                self.store.clone(),
                pool_scope(self.scope, pool),
                self.limits,
            )?;
            self.pools.insert(
                pool,
                PoolEstate {
                    population,
                    assets: [Units::ZERO; 2],
                    shares: [Shares::ZERO; 2],
                    held: Units::ZERO,
                    valuation: None,
                    valuation_dense: BTreeSet::new(),
                    pending_simple: BTreeMap::new(),
                },
            );
        }
        self.pools.get_mut(&pool).ok_or(Reject::State)
    }
    /// Inputs are the caller's resource-bounded complex projection, not history.
    pub(super) fn sync(
        &mut self,
        origins: &BTreeMap<Id, Origin>,
        branches: &BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        let mut next = self.clone();
        next.sync_inner(origins, branches, work)?;
        *self = next;
        Ok(())
    }
    fn sync_inner(
        &mut self,
        origins: &BTreeMap<Id, Origin>,
        branches: &BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        self.sync_dense_lag(branches, work)?;
        let weights = dense_weights(branches, work)?;
        for branch in branches.values() {
            if !origins.contains_key(&branch.origin) {
                return Err(Reject::State);
            }
        }
        for (key, old) in self.dense_weights.clone() {
            if weights.get(&key) != Some(&old) {
                let estate = self.estate(key.0)?;
                let (population, weight, role) = estate.population.remove(key.1, work)?;
                if (role, weight) != old {
                    return Err(Reject::State);
                }
                estate.population = population;
            }
        }
        for (key, new) in &weights {
            if self.dense_weights.get(key) != Some(new) {
                let estate = self.estate(key.0)?;
                estate.population = estate.population.insert(key.1, new.0, new.1, work)?;
            }
        }
        self.dense_weights = weights;
        self.dense_assets = dense_asset_totals(branches)?;
        for (id, origin) in origins {
            charge(work)?;
            if self.origins_cache.get(id) != Some(origin) {
                self.records = self.records.put_origin(*id, origin.clone(), work)?;
            }
        }
        for (id, branch) in branches {
            charge(work)?;
            if self.branches_cache.get(id) != Some(branch) {
                self.records = self.records.put_branch(
                    *id,
                    BranchAnchor {
                        branch: branch.clone(),
                        valuation_generation: 0,
                        paged: false,
                    },
                    work,
                )?;
            }
        }
        self.origins_cache = origins.clone();
        self.branches_cache = branches.clone();
        Ok(())
    }
    pub(super) fn projection_descendant(
        &self,
        origin: Id,
        id: Id,
        roots: &BTreeSet<Id>,
        work: &mut Work,
    ) -> Result<bool> {
        self.records.lineage_descendant(origin, id, roots, work)
    }
    pub(super) fn projection_check_lineage(
        &self,
        id: Id,
        branch: &Branch,
        work: &mut Work,
    ) -> Result<()> {
        self.records.check_branch_lineage(id, branch, work)
    }
    pub(super) fn projection_origin(&self, id: Id, work: &mut Work) -> Result<Option<Origin>> {
        self.records.origin(id, work)
    }
    pub(super) fn projection_branch(
        &self,
        id: Id,
        work: &mut Work,
    ) -> Result<Option<BranchAnchor>> {
        self.records.branch(id, work)
    }
    pub(super) fn projection_active(&self, origin: Id, work: &mut Work) -> Result<bool> {
        Ok(!self
            .records
            .page(
                super::monetary_records::Scope::Origin(origin),
                None,
                1,
                work,
            )?
            .rows
            .is_empty())
    }
    pub(super) fn economic_debit_records(&self) -> super::monetary_records::DebitRecords {
        self.records.economic_debit_records()
    }
    pub(super) fn economic_debits_at(
        &self,
        height: u64,
    ) -> Result<Vec<super::monetary_state::EconomicDebit>> {
        self.records.economic_debits_at(height)
    }
    pub(super) fn economic_debit_count(&self) -> Result<u64> {
        self.records.economic_debit_count()
    }
    pub(super) fn append_economic_debit(
        &mut self,
        debit: &super::monetary_state::EconomicDebit,
        work: &mut Work,
    ) -> Result<()> {
        self.records = self.records.append_economic_debit(debit, work)?;
        Ok(())
    }
    pub(super) fn paged_enabled(&self) -> bool {
        self.paged
    }
    pub(super) fn paged_completion_origins(&self) -> u64 {
        self.reserved_paged_origins
    }
    pub(super) fn paged_held(&self, pool: Id) -> Units {
        self.pools
            .get(&pool)
            .map_or(Units::ZERO, |estate| estate.held)
    }
    pub(super) fn paged_domain_assets(
        &self,
        pool: Id,
        domain: Id,
        work: &mut Work,
    ) -> Result<Units> {
        Ok(self
            .records
            .paged_exit(pool, domain, work)?
            .filter(|row| row.phase == 2)
            .map_or(Units::ZERO, |row| row.held))
    }
    pub(super) fn reserve_paged_exit(
        &mut self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
        work: &mut Work,
    ) -> Result<()> {
        use super::monetary_records::PagedExit;
        if !self.paged || origins == 0 {
            return Err(Reject::Context);
        }
        if let Some(old) = self.records.paged_exit(pool, domain, work)? {
            return if old.phase == 1 && old.selection == selection && old.origins == origins {
                Ok(())
            } else {
                Err(Reject::Conflict)
            };
        }
        let reserved = self
            .reserved_paged_origins
            .checked_add(origins)
            .ok_or(Reject::Bounds)?;
        let records = self.records.put_paged_exit(
            PagedExit {
                pool,
                domain,
                selection,
                origins,
                held: Units::ZERO,
                phase: 1,
            },
            work,
        )?;
        self.records = records;
        self.reserved_paged_origins = reserved;
        Ok(())
    }
    pub(super) fn check_paged_origin(
        &self,
        id: Id,
        pool: Id,
        shares: Units,
        work: &mut Work,
    ) -> Result<()> {
        if !self.paged || self.origins_cache.contains_key(&id) {
            return Err(Reject::Context);
        }
        let (_, _, branch) = self
            .implicit_origin_branch(id, work)?
            .ok_or(Reject::Context)?;
        if branch.pool != pool || shares == Units::ZERO || shares > branch.shares {
            return Err(Reject::Context);
        }
        if self
            .pools
            .get(&pool)
            .ok_or(Reject::Context)?
            .population
            .member_weight(id, work)?
            .is_none_or(|(_, role)| role != Role::SelfBond)
        {
            return Err(Reject::Context);
        }
        Ok(())
    }
    pub(super) fn check_paged_exit(
        &self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
        required: bool,
        work: &mut Work,
    ) -> Result<()> {
        if !self.paged || origins == 0 || domain == [0; 32] || selection == [0; 32] {
            return Err(Reject::Context);
        }
        match self.records.paged_exit(pool, domain, work)? {
            Some(row) if row.phase == 1 && row.selection == selection && row.origins == origins => {
                Ok(())
            }
            None if !required => Ok(()),
            _ => Err(Reject::Context),
        }
    }
    pub(super) fn frozen_exit_quote(
        &self,
        pool: Id,
        work: &mut Work,
    ) -> Result<super::monetary_population::FrozenValuation> {
        let (source, total) = self
            .pools
            .get(&pool)
            .and_then(|estate| estate.valuation.as_ref())
            .ok_or(Reject::Context)?;
        source.frozen_valuation(*total, work)
    }
    pub(super) fn withdraw_paged_origin(
        &mut self,
        id: Id,
        pool: Id,
        domain: Id,
        shares: Units,
        quote: &super::monetary_population::FrozenValuation,
        work: &mut Work,
    ) -> Result<Units> {
        self.check_paged_origin(id, pool, shares, work)?;
        let estate = self.pools.get(&pool).ok_or(Reject::Context)?;
        let (snapshot, total) = estate.valuation.as_ref().ok_or(Reject::Context)?;
        if !quote.matches(snapshot, *total) {
            return Err(Reject::Context);
        }
        let assets = quote.assets(id, work)?.ok_or(Reject::Context)?;
        let (branch_id, _, branch) = self
            .implicit_origin_branch(id, work)?
            .ok_or(Reject::State)?;
        if branch.shares != shares {
            return Err(Reject::Context);
        }
        let mut anchor = self.records.branch(branch_id, work)?.ok_or(Reject::State)?;
        let (population, _, role) = estate.population.remove(id, work)?;
        if role != Role::SelfBond {
            return Err(Reject::State);
        }
        let old_assets = estate.assets[0].checked_sub(assets)?;
        let old_shares = estate.shares[0].checked_sub(shares)?;
        let held = estate.held.checked_add(assets)?;
        anchor.paged = true;
        anchor.branch.domain = domain;
        anchor.branch.kind = BranchKind::Held;
        anchor.branch.assets = assets;
        anchor.branch.economic_shares = Units::ZERO;
        anchor.branch.lag_reward_weight = Units::ZERO;
        let records = self.records.put_branch(branch_id, anchor, work)?;
        let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
        estate.population = population;
        estate.assets[0] = old_assets;
        estate.shares[0] = old_shares;
        estate.held = held;
        estate.pending_simple.remove(&id);
        self.remove_implicit_lag(pool, id, work)?;
        self.records = records;
        Ok(assets)
    }
    pub(super) fn finish_paged_exit(
        &mut self,
        pool: Id,
        domain: Id,
        selection: Id,
        origins: u64,
        held: Units,
        required: bool,
        work: &mut Work,
    ) -> Result<()> {
        use super::monetary_records::PagedExit;
        let old = self.records.paged_exit(pool, domain, work)?;
        if let Some(old) = &old {
            if old.phase != 1 || old.selection != selection || old.origins != origins {
                return Err(Reject::Context);
            }
        } else if required {
            return Err(Reject::Context);
        }
        let records = self.records.put_paged_exit(
            PagedExit {
                pool,
                domain,
                selection,
                origins,
                held,
                phase: 2,
            },
            work,
        )?;
        if old.is_none() {
            self.reserved_paged_origins = self
                .reserved_paged_origins
                .checked_add(origins)
                .ok_or(Reject::Bounds)?;
        }
        self.records = records;
        Ok(())
    }
    pub(super) fn paged_exit_origins(
        &self,
        pool: Id,
        domain: Id,
        work: &mut Work,
    ) -> Result<Option<u64>> {
        Ok(self
            .records
            .paged_exit(pool, domain, work)?
            .filter(|row| row.phase == 2)
            .map(|row| row.origins))
    }
    pub(super) fn pay_paged_exit(
        &mut self,
        pool: Id,
        domain: Id,
        work: &mut Work,
    ) -> Result<Option<Units>> {
        let Some(mut manifest) = self.records.paged_exit(pool, domain, work)? else {
            return Ok(None);
        };
        if manifest.phase != 2 {
            return Err(Reject::Context);
        }
        let source = self.records.clone();
        let mut cursor = None;
        let mut paid = Units::ZERO;
        let mut count = 0u64;
        loop {
            let page = source.page(
                super::monetary_records::Scope::PoolDomainKind {
                    pool,
                    domain,
                    kind: BranchKind::Held,
                },
                cursor.as_ref(),
                64,
                work,
            )?;
            for (id, mut anchor) in page.rows {
                if !anchor.paged
                    || anchor.branch.domain != domain
                    || anchor.branch.pool != pool
                    || anchor.branch.kind != BranchKind::Held
                {
                    return Err(Reject::State);
                }
                let amount = anchor.branch.assets;
                paid = paid.checked_add(amount)?;
                count = count.checked_add(1).ok_or(Reject::Bounds)?;
                anchor.branch.assets = Units::ZERO;
                anchor.branch.shares = Units::ZERO;
                anchor.branch.economic_shares = Units::ZERO;
                anchor.branch.kind = if amount == Units::ZERO {
                    BranchKind::Terminal
                } else {
                    BranchKind::Paid
                };
                self.records = self.records.put_branch(id, anchor, work)?;
                let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
                estate.held = estate.held.checked_sub(amount)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if count != manifest.origins || paid != manifest.held {
            return Err(Reject::State);
        }
        manifest.phase = 3;
        manifest.held = Units::ZERO;
        self.records = self.records.put_paged_exit(manifest, work)?;
        self.reserved_paged_origins = self
            .reserved_paged_origins
            .checked_sub(count)
            .ok_or(Reject::State)?;
        Ok(Some(paid))
    }
    pub(super) fn simple_add(
        &mut self,
        id: Id,
        origin: Origin,
        branch_id: Id,
        branch: Branch,
        work: &mut Work,
    ) -> Result<()> {
        if origin.kind != OriginKind::Commission
            || origin.accepted_height == 0
            || branch_id != id
            || branch.origin != id
            || branch.parent.is_some()
            || branch.domain != id
            || branch.kind != BranchKind::Bonded(Role::SelfBond)
            || branch.lag_reward_weight != Units::ZERO
            || branch.assets < branch.economic_shares
            || self.origins_cache.contains_key(&id)
        {
            return Err(Reject::Context);
        }
        if self.records.origin(id, work)?.is_some()
            || self.records.branch(branch_id, work)?.is_some()
        {
            return Err(Reject::Conflict);
        }
        let mut next = self.clone();
        next.records = next.records.put_origin(id, origin, work)?;
        next.records = next.records.put_branch(
            branch_id,
            BranchAnchor {
                branch: branch.clone(),
                valuation_generation: 0,
                paged: false,
            },
            work,
        )?;
        let estate = next.estate(branch.pool)?;
        estate.population =
            estate
                .population
                .insert(id, Role::SelfBond, branch.economic_shares, work)?;
        estate.assets[0] = estate.assets[0].checked_add(branch.assets)?;
        estate.shares[0] = estate.shares[0].checked_add(branch.shares)?;
        estate.pending_simple.insert(id, branch);
        *self = next;
        Ok(())
    }
    pub(super) fn implicit_stock(&self) -> Result<Units> {
        self.pools.values().try_fold(Units::ZERO, |sum, estate| {
            sum.checked_add(estate.assets[0])?
                .checked_add(estate.assets[1])?
                .checked_add(estate.held)
        })
    }
    /// Exact selected indexed membership; caller syncs changed dense rows
    /// before using this in a current canonical snapshot/admission boundary.
    pub(super) fn implicit_member_count(&self, pool: Id) -> Result<u64> {
        let members = self
            .pools
            .get(&pool)
            .map(|estate| estate.population.member_count())
            .transpose()?
            .unwrap_or(0);
        let dense = self
            .dense_weights
            .keys()
            .filter(|(actual, _)| *actual == pool)
            .count();
        members
            .checked_sub(u64::try_from(dense).map_err(|_| Reject::Bounds)?)
            .ok_or(Reject::State)
    }
    pub(super) fn pool_assets(
        &self,
        pool: Id,
        role: Option<Role>,
        dense: &BTreeMap<Id, Branch>,
    ) -> Result<Units> {
        let mut total = Units::ZERO;
        if let Some(estate) = self.pools.get(&pool) {
            for actual in [Role::SelfBond, Role::Delegation] {
                if role.is_none_or(|wanted| wanted == actual) {
                    total = total.checked_add(estate.assets[slot(actual)])?;
                }
            }
        }
        for branch in dense.values() {
            if branch.pool == pool
                && matches!(branch.kind,BranchKind::Bonded(actual) if role.is_none_or(|wanted|wanted==actual))
            {
                total = total.checked_add(branch.assets)?;
            }
        }
        Ok(total)
    }
    pub(super) fn pool_shares(
        &self,
        pool: Id,
        role: Option<Role>,
        dense: &BTreeMap<Id, Branch>,
    ) -> Result<Shares> {
        let mut total = Shares::ZERO;
        if let Some(estate) = self.pools.get(&pool) {
            for actual in [Role::SelfBond, Role::Delegation] {
                if role.is_none_or(|wanted| wanted == actual) {
                    total = total.checked_add(estate.shares[slot(actual)])?;
                }
            }
        }
        for branch in dense.values() {
            if branch.pool == pool
                && matches!(branch.kind,BranchKind::Bonded(actual) if role.is_none_or(|wanted|wanted==actual))
            {
                total = total.checked_add(branch.shares)?;
            }
        }
        Ok(total)
    }
    pub(super) fn pool_economic_shares(
        &self,
        pool: Id,
        dense: &BTreeMap<Id, Branch>,
    ) -> Result<Units> {
        let mut total = self
            .pools
            .get(&pool)
            .map(|estate| estate.population.economic_shares())
            .transpose()?
            .unwrap_or(Units::ZERO);
        for ((actual, _), (_, weight)) in &self.dense_weights {
            if *actual == pool {
                total = total.checked_sub(*weight)?;
            }
        }
        for branch in dense.values() {
            if branch.pool == pool && matches!(branch.kind, BranchKind::Bonded(_)) {
                total = total.checked_add(branch.economic_shares)?;
            }
        }
        Ok(total)
    }
    /// Project the WHOLE pool once, then distribute each bounded dense origin's
    /// exact global allocation among its existing branches with old tie order.
    pub(super) fn project(
        &mut self,
        pool: Id,
        total: Units,
        origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        self.project_inner(pool, total, origins, dense, work, false)
    }
    pub(super) fn rebase(
        &mut self,
        pool: Id,
        origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        self.rebase_after_dense_change(pool, origins, dense, work)
    }
    /// Preserve actual current allocations after local complex changes. The
    /// frozen last global valuation is essential: recomputing Hamilton after a
    /// departure/penalty can move innocent origins' rounding quanta.
    pub(super) fn rebase_after_dense_change(
        &mut self,
        pool: Id,
        origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        let mut next = self.clone();
        let mut branches = dense.clone();
        next.estate(pool)?;
        let estate = next.pools.get(&pool).ok_or(Reject::Context)?;
        let mut remove = estate.valuation_dense.clone();
        remove.extend(next.origins_cache.keys().copied());
        remove.extend(origins.keys().copied());
        let mut population = if next.paged {
            let mut selected = estate.population.clone();
            let mut exclusions = remove.clone();
            exclusions.extend(estate.pending_simple.keys().copied());
            for id in exclusions {
                if selected.member_weight(id, work)?.is_some() {
                    selected = selected.remove(id, work)?.0;
                }
            }
            if let Some((snapshot, total)) = &estate.valuation {
                let result = snapshot
                    .project(*total, work)?
                    .rebase_subset(&selected, work)?;
                if result.economic_shares()?
                    != estate.assets[0]
                        .checked_add(estate.assets[1])?
                        .checked_sub(
                            estate
                                .pending_simple
                                .values()
                                .try_fold(Units::ZERO, |n, b| n.checked_add(b.assets))?,
                        )?
                {
                    return Err(Reject::State);
                }
                result
            } else {
                Population::empty(
                    next.store.clone(),
                    pool_scope(next.scope, pool),
                    next.limits,
                )?
            }
        } else {
            let mut population = if let Some((snapshot, total)) = &estate.valuation {
                snapshot.project(*total, work)?.rebase(work)?
            } else {
                Population::empty(
                    next.store.clone(),
                    pool_scope(next.scope, pool),
                    next.limits,
                )?
            };
            for id in remove {
                if population.member_weight(id, work)?.is_some() {
                    population = population.remove(id, work)?.0;
                }
            }
            population
        };
        for branch in branches.values_mut() {
            charge(work)?;
            if branch.pool == pool && matches!(branch.kind, BranchKind::Bonded(_)) {
                branch.economic_shares = branch.assets;
            }
        }
        let weights = dense_weights(&branches, work)?;
        for ((actual, id), (role, weight)) in &weights {
            if *actual == pool {
                population = population.insert(*id, *role, *weight, work)?;
            }
        }
        let pending = next
            .pools
            .get(&pool)
            .ok_or(Reject::State)?
            .pending_simple
            .clone();
        for (id, branch) in pending {
            if !origins.contains_key(&id) {
                population = population.insert(id, Role::SelfBond, branch.assets, work)?;
            }
        }
        let totals = dense_asset_totals(&branches)?;
        let dense_total = totals.get(&pool).copied().unwrap_or([Units::ZERO; 2]);
        let estate = next.pools.get_mut(&pool).ok_or(Reject::State)?;
        estate.population = population;
        let total = estate.assets[0]
            .checked_add(estate.assets[1])?
            .checked_add(dense_total[0])?
            .checked_add(dense_total[1])?;
        estate.valuation = Some((estate.population.clone(), total));
        estate.valuation_dense = weights
            .keys()
            .filter(|(actual, _)| *actual == pool)
            .map(|(_, id)| *id)
            .collect();
        estate.pending_simple.clear();
        // Other pools retain their existing population membership until sync;
        // update this pool's cache only, avoiding uncharged double edits.
        next.dense_weights.retain(|(actual, _), _| *actual != pool);
        for (key, value) in weights {
            if key.0 == pool {
                next.dense_weights.insert(key, value);
            }
        }
        next.dense_assets.insert(pool, dense_total);
        for (id, origin) in origins {
            if next.origins_cache.get(id) != Some(origin) {
                next.records = next.records.put_origin(*id, origin.clone(), work)?;
            }
        }
        for (id, branch) in &branches {
            if next.branches_cache.get(id) != Some(branch) {
                next.records = next.records.put_branch(
                    *id,
                    BranchAnchor {
                        branch: branch.clone(),
                        valuation_generation: 0,
                        paged: false,
                    },
                    work,
                )?;
            }
        }
        next.origins_cache = origins.clone();
        next.branches_cache = branches.clone();
        *dense = branches;
        *self = next;
        Ok(())
    }
    fn project_inner(
        &mut self,
        pool: Id,
        total: Units,
        origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
        rebase: bool,
    ) -> Result<()> {
        let mut next = self.clone();
        let mut branches = dense.clone();
        next.sync_inner(origins, &branches, work)?;
        next.estate(pool)?;
        let estate = next.pools.get(&pool).ok_or(Reject::Context)?;
        let valuation = estate.population.project(total, work)?;
        let global = [
            valuation.role_assets(Role::SelfBond),
            valuation.role_assets(Role::Delegation),
        ];
        let dense_ids = next
            .dense_weights
            .keys()
            .filter(|(actual, _)| *actual == pool)
            .map(|(_, id)| *id)
            .collect::<Vec<_>>();
        let mut dense_totals = [Units::ZERO; 2];
        for id in dense_ids {
            let assets = valuation.assets(id, work)?.ok_or(Reject::State)?;
            let weights = branches
                .iter()
                .filter(|(_, branch)| {
                    branch.origin == id
                        && branch.pool == pool
                        && matches!(branch.kind, BranchKind::Bonded(_))
                })
                .map(|(id, branch)| (*id, branch.economic_shares))
                .collect::<BTreeMap<_, _>>();
            for (branch_id, assets) in monetary::apportion(assets, &weights)? {
                let branch = branches.get_mut(&branch_id).ok_or(Reject::State)?;
                let BranchKind::Bonded(role) = branch.kind else {
                    return Err(Reject::State);
                };
                branch.assets = assets;
                if rebase {
                    branch.economic_shares = assets;
                }
                dense_totals[slot(role)] = dense_totals[slot(role)].checked_add(assets)?;
            }
        }
        let population = if rebase {
            Some(valuation.rebase(work)?)
        } else {
            None
        };
        let estate = next.pools.get_mut(&pool).ok_or(Reject::State)?;
        for role in [Role::SelfBond, Role::Delegation] {
            estate.assets[slot(role)] = global[slot(role)].checked_sub(dense_totals[slot(role)])?;
        }
        if let Some(population) = population {
            estate.population = population;
            next.dense_weights = dense_weights(&branches, work)?;
        }
        let snapshot = next.pools.get_mut(&pool).ok_or(Reject::State)?;
        snapshot.valuation = Some((snapshot.population.clone(), total));
        snapshot.valuation_dense = next
            .dense_weights
            .keys()
            .filter(|(actual, _)| *actual == pool)
            .map(|(_, id)| *id)
            .collect();
        snapshot.pending_simple.clear();
        next.dense_assets.insert(pool, dense_totals);
        // Anchors are refreshed only for bounded dense changes, never simple rows.
        for (id, branch) in &branches {
            if next.branches_cache.get(id) != Some(branch) {
                next.records = next.records.put_branch(
                    *id,
                    BranchAnchor {
                        branch: branch.clone(),
                        valuation_generation: 0,
                        paged: false,
                    },
                    work,
                )?;
            }
        }
        next.branches_cache = branches.clone();
        *dense = branches;
        *self = next;
        Ok(())
    }
    pub(super) fn simple(&self, id: Id, work: &mut Work) -> Result<Option<(Origin, Branch)>> {
        if self.paged {
            return self
                .priced_implicit_origin(id, work)?
                .map(|(_, branch)| {
                    Ok((self.records.origin(id, work)?.ok_or(Reject::State)?, branch))
                })
                .transpose();
        }
        if self.origins_cache.contains_key(&id)
            || self.dense_weights.keys().any(|(_, origin)| *origin == id)
        {
            return Ok(None);
        }
        let Some(origin) = self.records.origin(id, work)? else {
            return Ok(None);
        };
        let Some(anchor) = self.records.branch(id, work)? else {
            return Err(Reject::State);
        };
        let mut branch = anchor.branch;
        if origin.kind != OriginKind::Commission
            || branch.parent.is_some()
            || branch.origin != id
            || branch.domain != id
            || branch.kind != BranchKind::Bonded(Role::SelfBond)
        {
            return Ok(None);
        }
        let estate = self.pools.get(&branch.pool).ok_or(Reject::State)?;
        let Some((weight, role)) = estate.population.member_weight(id, work)? else {
            return Ok(None);
        };
        if role != Role::SelfBond {
            return Err(Reject::State);
        }
        branch.economic_shares = weight;
        branch.assets = if let Some(pending) = estate.pending_simple.get(&id) {
            pending.assets
        } else if let Some((source, total)) = &estate.valuation {
            source
                .project(*total, work)?
                .assets(id, work)?
                .ok_or(Reject::State)?
        } else {
            return Err(Reject::State);
        };
        Ok(Some((origin, branch)))
    }
    pub(super) fn promote(
        &mut self,
        id: Id,
        origins: &mut BTreeMap<Id, Origin>,
        branches: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        if origins.contains_key(&id) || branches.contains_key(&id) {
            return Err(Reject::Conflict);
        }
        let (origin, branch) = self.simple(id, work)?.ok_or(Reject::Context)?;
        if branch.parent.is_some() {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        let estate = next.estate(branch.pool)?;
        estate.assets[0] = estate.assets[0].checked_sub(branch.assets)?;
        estate.shares[0] = estate.shares[0].checked_sub(branch.shares)?;
        estate.pending_simple.remove(&id);
        next.dense_weights
            .insert((branch.pool, id), (Role::SelfBond, branch.economic_shares));
        let dense = next
            .dense_assets
            .entry(branch.pool)
            .or_insert([Units::ZERO; 2]);
        dense[0] = dense[0].checked_add(branch.assets)?;
        next.records = next.records.put_branch(
            id,
            BranchAnchor {
                branch: branch.clone(),
                valuation_generation: 0,
                paged: false,
            },
            work,
        )?;
        next.origins_cache.insert(id, origin.clone());
        next.branches_cache.insert(id, branch.clone());
        origins.insert(id, origin);
        branches.insert(id, branch);
        *self = next;
        Ok(())
    }
}

fn put_blob(bytes: &mut Vec<u8>, value: &[u8]) -> Result<()> {
    bytes.extend(
        u32::try_from(value.len())
            .map_err(|_| Reject::Bounds)?
            .to_le_bytes(),
    );
    bytes.extend(value);
    Ok(())
}
fn put_count(bytes: &mut Vec<u8>, value: usize) -> Result<()> {
    bytes.extend(
        u32::try_from(value)
            .map_err(|_| Reject::Bounds)?
            .to_le_bytes(),
    );
    Ok(())
}
impl RetainedBook {
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = if self.paged { PAGED_MAGIC } else { MAGIC }.to_vec();
        for id in [
            self.store_id,
            self.context.network,
            self.context.config,
            self.context.genesis,
            self.context.profile,
            self.scope,
        ] {
            bytes.extend(id);
        }
        bytes.extend(
            u64::try_from(self.limits.max_buckets)
                .map_err(|_| Reject::Bounds)?
                .to_le_bytes(),
        );
        bytes.extend(
            u64::try_from(self.limits.max_count_queries)
                .map_err(|_| Reject::Bounds)?
                .to_le_bytes(),
        );
        put_blob(&mut bytes, &self.records.encode()?)?;
        if self.paged {
            bytes.extend(self.reserved_paged_origins.to_le_bytes());
        }
        put_count(&mut bytes, self.pools.len())?;
        for (pool, estate) in &self.pools {
            bytes.extend(pool);
            put_blob(&mut bytes, &estate.population.encode()?)?;
            for assets in estate.assets {
                bytes.extend(assets.encode());
            }
            for shares in estate.shares {
                bytes.extend(shares.encode());
            }
            if self.paged {
                bytes.extend(estate.held.encode());
            }
            bytes.push(u8::from(estate.valuation.is_some()));
            if let Some((snapshot, total)) = &estate.valuation {
                put_blob(&mut bytes, &snapshot.encode()?)?;
                bytes.extend(total.encode());
            }
            put_count(&mut bytes, estate.valuation_dense.len())?;
            for id in &estate.valuation_dense {
                bytes.extend(id);
            }
            put_count(&mut bytes, estate.pending_simple.len())?;
            for id in estate.pending_simple.keys() {
                bytes.extend(id);
            }
        }
        put_count(&mut bytes, self.dense_weights.len())?;
        for ((pool, origin), (role, weight)) in &self.dense_weights {
            bytes.extend(pool);
            bytes.extend(origin);
            bytes.push(slot(*role) as u8);
            bytes.extend(weight.encode());
        }
        if self.paged {
            put_count(&mut bytes, self.implicit_lag.len())?;
            for (pool, population) in &self.implicit_lag {
                bytes.extend(pool);
                put_blob(&mut bytes, &population.encode()?)?;
            }
        }
        if bytes.len() > MAX_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(bytes)
    }
    /// Decode root/anchor DATA only. The caller supplies current bounded dense
    /// records and independently selected context; canonical replay owns trust.
    pub(super) fn decode_data(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        scope: Id,
        limits: Limits,
        raw: &[u8],
        origins: &BTreeMap<Id, Origin>,
        dense: &BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<Self> {
        let mut reader =
            cec_core::wire::Reader::new(raw, MAX_BYTES).map_err(|_| Reject::Encoding)?;
        let paged = context.profile == cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile();
        if reader.take(8).map_err(|_| Reject::Encoding)? != if paged { PAGED_MAGIC } else { MAGIC }
        {
            return Err(Reject::Encoding);
        }
        for expected in [
            store_id,
            context.network,
            context.config,
            context.genesis,
            context.profile,
            scope,
        ] {
            if reader.fixed::<32>().map_err(|_| Reject::Encoding)? != expected {
                return Err(Reject::Context);
            }
        }
        if reader.u64().map_err(|_| Reject::Encoding)? != limits.max_buckets as u64
            || reader.u64().map_err(|_| Reject::Encoding)? != limits.max_count_queries as u64
        {
            return Err(Reject::Context);
        }
        let mut result = Self::open(directory, store_id, context, scope, limits)?;
        let records_raw = reader.bytes(4140).map_err(|_| Reject::Encoding)?;
        if records_raw.get(8..40) != Some(scope.as_slice()) {
            return Err(Reject::Context);
        }
        result.records = Records::decode_data(result.store.clone(), records_raw)?;
        if result.records.paged_format() != paged {
            return Err(Reject::Context);
        }
        if paged {
            result.reserved_paged_origins = reader.u64().map_err(|_| Reject::Encoding)?;
        }
        let count = reader.u32().map_err(|_| Reject::Encoding)? as usize;
        if count > MAX_LIVE_POOLS {
            return Err(Reject::Bounds);
        }
        let mut previous = None;
        for _ in 0..count {
            charge(work)?;
            let pool = reader.fixed::<32>().map_err(|_| Reject::Encoding)?;
            if previous.is_some_and(|prior| prior >= pool) {
                return Err(Reject::Encoding);
            }
            previous = Some(pool);
            let population = Population::decode_data(
                result.store.clone(),
                pool_scope(scope, pool),
                limits,
                reader.bytes(1024 * 1024).map_err(|_| Reject::Encoding)?,
                work,
            )?;
            let mut assets = [Units::ZERO; 2];
            let mut shares = [Shares::ZERO; 2];
            for asset in &mut assets {
                *asset = Units::decode(
                    reader
                        .take(cec_nam::dpos::ENCODED_LEN)
                        .map_err(|_| Reject::Encoding)?,
                )?;
            }
            for share in &mut shares {
                *share = Shares::decode(reader.take(16).map_err(|_| Reject::Encoding)?)?;
            }
            let held = if paged {
                Units::decode(reader.take(8).map_err(|_| Reject::Encoding)?)?
            } else {
                Units::ZERO
            };
            let valuation = match reader.u8().map_err(|_| Reject::Encoding)? {
                0 => None,
                1 => Some((
                    Population::decode_data(
                        result.store.clone(),
                        pool_scope(scope, pool),
                        limits,
                        reader.bytes(1024 * 1024).map_err(|_| Reject::Encoding)?,
                        work,
                    )?,
                    Units::decode(
                        reader
                            .take(cec_nam::dpos::ENCODED_LEN)
                            .map_err(|_| Reject::Encoding)?,
                    )?,
                )),
                _ => return Err(Reject::Encoding),
            };
            let mut valuation_dense = BTreeSet::new();
            let mut last = None;
            for _ in 0..reader.u32().map_err(|_| Reject::Encoding)? {
                charge(work)?;
                let id = reader.fixed::<32>().map_err(|_| Reject::Encoding)?;
                if last.is_some_and(|prior| prior >= id) {
                    return Err(Reject::Encoding);
                }
                last = Some(id);
                valuation_dense.insert(id);
            }
            let mut pending_simple = BTreeMap::new();
            last = None;
            for _ in 0..reader.u32().map_err(|_| Reject::Encoding)? {
                charge(work)?;
                let id = reader.fixed::<32>().map_err(|_| Reject::Encoding)?;
                if last.is_some_and(|prior| prior >= id) || origins.contains_key(&id) {
                    return Err(Reject::Encoding);
                }
                last = Some(id);
                let origin = result.records.origin(id, work)?.ok_or(Reject::State)?;
                let branch = result
                    .records
                    .branch(id, work)?
                    .ok_or(Reject::State)?
                    .branch;
                if origin.kind != OriginKind::Commission
                    || branch.parent.is_some()
                    || branch.origin != id
                    || branch.domain != id
                    || branch.pool != pool
                    || branch.kind != BranchKind::Bonded(Role::SelfBond)
                {
                    return Err(Reject::State);
                }
                pending_simple.insert(id, branch);
            }
            result.pools.insert(
                pool,
                PoolEstate {
                    population,
                    assets,
                    shares,
                    held,
                    valuation,
                    valuation_dense,
                    pending_simple,
                },
            );
        }
        let count = reader.u32().map_err(|_| Reject::Encoding)? as usize;
        if count > dense.len() {
            return Err(Reject::Bounds);
        }
        let mut previous = None;
        for _ in 0..count {
            charge(work)?;
            let key = (
                reader.fixed::<32>().map_err(|_| Reject::Encoding)?,
                reader.fixed::<32>().map_err(|_| Reject::Encoding)?,
            );
            if previous.is_some_and(|prior| prior >= key) {
                return Err(Reject::Encoding);
            }
            previous = Some(key);
            let role = match reader.u8().map_err(|_| Reject::Encoding)? {
                0 => Role::SelfBond,
                1 => Role::Delegation,
                _ => return Err(Reject::Encoding),
            };
            let weight = Units::decode(
                reader
                    .take(cec_nam::dpos::ENCODED_LEN)
                    .map_err(|_| Reject::Encoding)?,
            )?;
            result.dense_weights.insert(key, (role, weight));
        }
        if paged {
            let count = reader.u32().map_err(|_| Reject::Encoding)? as usize;
            if count > MAX_LIVE_POOLS {
                return Err(Reject::Bounds);
            }
            let mut previous = None;
            for _ in 0..count {
                let pool: Id = reader.fixed().map_err(|_| Reject::Encoding)?;
                if previous.is_some_and(|old| old >= pool) || !result.pools.contains_key(&pool) {
                    return Err(Reject::Encoding);
                }
                previous = Some(pool);
                let population = Population::decode_data(
                    result.store.clone(),
                    pool_scope(scope, pool),
                    limits,
                    reader.bytes(1024 * 1024).map_err(|_| Reject::Encoding)?,
                    work,
                )?;
                result.implicit_lag.insert(pool, population);
            }
        }
        reader.finish().map_err(|_| Reject::Encoding)?;
        if result.dense_weights != dense_weights(dense, work)? {
            return Err(Reject::State);
        }
        for ((pool, id), expected) in &result.dense_weights {
            if result
                .pools
                .get(pool)
                .ok_or(Reject::State)?
                .population
                .member_weight(*id, work)?
                != Some((expected.1, expected.0))
            {
                return Err(Reject::State);
            }
        }
        for branch in dense.values() {
            if !origins.contains_key(&branch.origin) {
                return Err(Reject::State);
            }
        }
        result.dense_assets = dense_asset_totals(dense)?;
        result.origins_cache = origins.clone();
        result.branches_cache = dense.clone();
        if result.encode()? != raw {
            return Err(Reject::Encoding);
        }
        Ok(result)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn id(n: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        id
    }
    fn u(n: u64) -> Units {
        Units::new(n).unwrap()
    }
    fn work() -> Work {
        Work {
            reads: 1_000_000,
            writes: 200_000,
            new_bytes: 512 * 1024 * 1024,
        }
    }
    fn open() -> (PathBuf, RetainedBook) {
        let directory = std::env::temp_dir().join(format!(
            "cec-retained-book-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        assert!(!directory.exists());
        let context = page_store::Context {
            network: id(1),
            config: id(2),
            genesis: id(3),
            profile: id(4),
        };
        let book = RetainedBook::open(
            &directory,
            id(5),
            context,
            id(6),
            Limits {
                max_buckets: 64,
                max_count_queries: 32768,
            },
        )
        .unwrap();
        (directory, book)
    }
    fn legacy() -> monetary::MonetaryBook {
        monetary::MonetaryBook::new(monetary::Limits {
            pools: 32,
            origins: 1024,
            branches: 2048,
            events: 64,
            liabilities: 4096,
        })
    }
    fn branch(identity: Id, amount: Units, kind: BranchKind) -> Branch {
        Branch {
            parent: None,
            domain: identity,
            origin: identity,
            pool: id(90),
            kind,
            shares: amount,
            economic_shares: amount,
            lag_reward_weight: Units::ZERO,
            assets: amount,
        }
    }
    fn add_simple(
        book: &mut RetainedBook,
        reference: &mut monetary::MonetaryBook,
        n: u64,
        amount: Units,
        w: &mut Work,
    ) {
        let identity = id(n);
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: n,
        };
        let branch = branch(identity, amount, BranchKind::Bonded(Role::SelfBond));
        reference
            .add_origin(identity, origin.clone(), identity, branch.clone())
            .unwrap();
        book.simple_add(identity, origin, identity, branch, w)
            .unwrap();
    }
    fn compare(
        book: &RetainedBook,
        reference: &monetary::MonetaryBook,
        dense: &BTreeMap<Id, Branch>,
    ) {
        for role in [None, Some(Role::SelfBond), Some(Role::Delegation)] {
            assert_eq!(
                book.pool_assets(id(90), role, dense).unwrap(),
                reference.pool_assets(id(90), role).unwrap()
            );
            assert_eq!(
                book.pool_shares(id(90), role, dense).unwrap(),
                reference.pool_shares(id(90), role).unwrap()
            );
        }
        assert_eq!(
            book.pool_economic_shares(id(90), dense).unwrap(),
            reference.pool_economic_shares(id(90)).unwrap()
        );
        for (identity, actual) in dense {
            assert_eq!(actual, reference.branches.get(identity).unwrap());
        }
    }
    #[test]
    fn wide_departure65_shared_budget_primitives_witness() {
        // Cheap DATA eligibility witness BEFORE adding a new representation:
        // one frozen exact Hamilton quote, existing COW branch/population edits,
        // one unchanged candidate Work allocation; no per-origin work reset.
        let (directory, mut book) = open();
        let mut reference = legacy();
        for n in 100..165 {
            add_simple(&mut book, &mut reference, n, u(1 + n % 3), &mut work());
        }
        let origins = BTreeMap::new();
        let mut dense = BTreeMap::new();
        reference.reward(id(90), u(13)).unwrap();
        let total = reference.pool_assets(id(90), None).unwrap();
        book.project(id(90), total, &origins, &mut dense, &mut work())
            .unwrap();
        let (frozen, amount) = book.pools[&id(90)].valuation.clone().unwrap();
        let mut remaining = retained_work::Limits::selected().candidate;
        let initial = remaining;
        // V2 adds one domain-index point per Held row and two manifest phases.
        // Reserve the EXISTING point allowance; these future writes are not
        // mislabeled as measured COW work in this primitive eligibility check.
        let extra_points = 65u64 + 2;
        let extra_reads = 102 * extra_points;
        let extra_writes = 68 * extra_points;
        let extra_bytes = 2 * 1024 * 1024 * extra_points;
        remaining.reads = remaining.reads.checked_sub(extra_reads).unwrap();
        remaining.writes = remaining.writes.checked_sub(extra_writes).unwrap();
        remaining.new_bytes = remaining.new_bytes.checked_sub(extra_bytes).unwrap();
        let measured = remaining;
        let quote = frozen.project(amount, &mut remaining).unwrap();
        let mut held = Units::ZERO;
        for n in 100..165 {
            let identity = id(n);
            let origin = book
                .records
                .origin(identity, &mut remaining)
                .unwrap()
                .unwrap();
            assert_eq!(origin.kind, OriginKind::Commission);
            let mut branch = book
                .records
                .branch(identity, &mut remaining)
                .unwrap()
                .unwrap()
                .branch;
            let assets = quote.assets(identity, &mut remaining).unwrap().unwrap();
            assert_eq!(assets, reference.branches[&identity].assets);
            let estate = book.pools.get_mut(&id(90)).unwrap();
            let (population, weight, role) =
                estate.population.remove(identity, &mut remaining).unwrap();
            assert!(role == Role::SelfBond);
            assert!(weight <= assets);
            estate.population = population;
            estate.assets[0] = estate.assets[0].checked_sub(assets).unwrap();
            estate.shares[0] = estate.shares[0].checked_sub(branch.shares).unwrap();
            branch.assets = assets;
            branch.economic_shares = Units::ZERO;
            branch.domain = id(999);
            branch.kind = BranchKind::Held;
            book.records = book
                .records
                .put_branch(
                    identity,
                    BranchAnchor {
                        branch,
                        valuation_generation: 0,
                        paged: false,
                    },
                    &mut remaining,
                )
                .unwrap();
            held = held.checked_add(assets).unwrap();
            reference
                .relocate(
                    identity,
                    id(90),
                    id(999),
                    BranchKind::Held,
                    reference.branches[&identity].shares,
                )
                .unwrap();
            assert!(dense.len() <= retained_work::Limits::selected().complex_origins);
        }
        assert_eq!(book.pool_assets(id(90), None, &dense).unwrap(), Units::ZERO);
        assert_eq!(held, total);
        assert_eq!(reference.stock().unwrap(), held);
        assert_eq!(
            book.records
                .page(
                    super::super::monetary_records::Scope::PoolKind {
                        pool: id(90),
                        kind: BranchKind::Held
                    },
                    None,
                    64,
                    &mut remaining
                )
                .unwrap()
                .rows
                .len(),
            64
        );
        assert!(remaining.reads > 0 && remaining.writes > 0 && remaining.new_bytes > 0);
        println!(
            "wide65 primitive DATA: origins=65 resident_dense={} measured_reads={} measured_writes={} measured_logical_bytes={} reserved_v2_extra_reads={extra_reads} reserved_v2_extra_writes={extra_writes} reserved_v2_extra_bytes={extra_bytes} fixed_reads={} fixed_writes={} fixed_bytes={}",
            dense.len(),
            measured.reads - remaining.reads,
            measured.writes - remaining.writes,
            measured.new_bytes - remaining.new_bytes,
            initial.reads,
            initial.writes,
            initial.new_bytes
        );
        drop(quote);
        drop(frozen);
        drop(book);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_book_hundred_simple_rewards_rebases_promotion_and_roundtrip() {
        let (directory, mut book) = open();
        let mut reference = legacy();
        for (n, role) in [(1, Role::SelfBond), (2, Role::Delegation)] {
            reference
                .add_origin(
                    id(n),
                    Origin {
                        kind: OriginKind::Genesis,
                        accepted_height: 1,
                    },
                    id(n),
                    branch(id(n), u(1000), BranchKind::Bonded(role)),
                )
                .unwrap();
        }
        let mut origins = reference.origins.clone();
        let mut dense = reference.branches.clone();
        book.sync(&origins, &dense, &mut work()).unwrap();
        for n in 100..200 {
            // One fresh candidate work allocation per COMPONENT DATA block.
            let mut w = work();
            reference.reward(id(90), u(7)).unwrap();
            let total = book
                .pool_assets(id(90), None, &dense)
                .unwrap()
                .checked_add(u(7))
                .unwrap();
            book.project(id(90), total, &origins, &mut dense, &mut w)
                .unwrap();
            let before = reference.pool_economic_shares(id(90)).unwrap();
            let (_, quote) = reference.issuance_quote(id(90), u(3)).unwrap();
            if before != reference.pool_economic_shares(id(90)).unwrap() {
                book.rebase(id(90), &origins, &mut dense, &mut w).unwrap();
            }
            let identity = id(n);
            let origin = Origin {
                kind: OriginKind::Commission,
                accepted_height: n,
            };
            let mut addition = branch(identity, quote.units, BranchKind::Bonded(Role::SelfBond));
            addition.assets = quote.cost;
            reference
                .add_origin(identity, origin.clone(), identity, addition.clone())
                .unwrap();
            book.simple_add(identity, origin, identity, addition, &mut w)
                .unwrap();
            reference.revalue(id(90)).unwrap();
            let total = book.pool_assets(id(90), None, &dense).unwrap();
            book.project(id(90), total, &origins, &mut dense, &mut w)
                .unwrap();
            if n % 11 == 0 {
                reference.rebase(id(90)).unwrap();
                book.rebase(id(90), &origins, &mut dense, &mut w).unwrap();
            }
            let actual = book.simple(identity, &mut w).unwrap().unwrap();
            assert_eq!(actual.0, reference.origins[&identity]);
            assert_eq!(actual.1, reference.branches[&identity]);
            if n == 150 {
                book.promote(id(110), &mut origins, &mut dense, &mut w)
                    .unwrap();
            }
            compare(&book, &reference, &dense);
        }
        assert_eq!(book.implicit_member_count(id(90)).unwrap(), 99);
        assert_eq!(origins.len(), 3);
        assert_eq!(dense.len(), 3);
        let raw = book.encode().unwrap();
        let decoded = RetainedBook::decode_data(
            &directory,
            book.store_id,
            book.context,
            book.scope,
            book.limits,
            &raw,
            &origins,
            &dense,
            &mut work(),
        )
        .unwrap();
        assert_eq!(book, decoded);
        let before = book.clone();
        let before_dense = dense.clone();
        assert!(
            book.project(
                id(90),
                u(1),
                &origins,
                &mut dense,
                &mut Work {
                    reads: 0,
                    writes: 0,
                    new_bytes: 0
                }
            )
            .is_err()
        );
        assert_eq!(book, before);
        assert_eq!(dense, before_dense);
        drop(decoded);
        drop(before);
        drop(book);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_book_preserves_departure_and_postdebit_rounding_phase() {
        let (directory, mut book) = open();
        let mut reference = legacy();
        let mut w = work();
        for (n, weight) in [(1, 1), (2, 1), (3, 1), (4, 3)] {
            add_simple(&mut book, &mut reference, n, u(weight), &mut w);
        }
        let mut origins = BTreeMap::new();
        let mut dense = BTreeMap::new();
        reference.reward(id(90), u(3)).unwrap();
        book.project(id(90), u(9), &origins, &mut dense, &mut w)
            .unwrap();
        book.promote(id(3), &mut origins, &mut dense, &mut w)
            .unwrap();
        reference
            .relocate(id(3), id(90), id(77), BranchKind::Held, u(1))
            .unwrap();
        dense.get_mut(&id(3)).unwrap().kind = BranchKind::Held;
        dense.get_mut(&id(3)).unwrap().domain = id(77);
        dense.get_mut(&id(3)).unwrap().economic_shares = Units::ZERO;
        book.sync(&origins, &dense, &mut w).unwrap();
        assert_eq!(book.simple(id(2), &mut w).unwrap().unwrap().1.assets, u(2));
        assert_eq!(book.simple(id(4), &mut w).unwrap().unwrap().1.assets, u(4));
        reference.rebase(id(90)).unwrap();
        book.rebase(id(90), &origins, &mut dense, &mut w).unwrap();
        compare(&book, &reference, &dense);
        book.promote(id(4), &mut origins, &mut dense, &mut w)
            .unwrap();
        // DATA at the post-debit, pre-rebase boundary of actual collection.
        reference.branches.get_mut(&id(4)).unwrap().assets = u(3);
        dense.get_mut(&id(4)).unwrap().assets = u(3);
        reference.rebase(id(90)).unwrap();
        book.rebase_after_dense_change(id(90), &origins, &mut dense, &mut w)
            .unwrap();
        compare(&book, &reference, &dense);
        assert_eq!(book.simple(id(2), &mut w).unwrap().unwrap().1.assets, u(2));
        assert_eq!(
            book.simple(id(2), &mut w)
                .unwrap()
                .unwrap()
                .1
                .economic_shares,
            u(2)
        );
        drop(book);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
