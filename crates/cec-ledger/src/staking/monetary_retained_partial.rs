//! Checked paged public splits of a commission origin. Private claim splitting
//! changes no public branch. This path retains exact public ancestry and uses
//! one frozen whole-pool Hamilton valuation for the complete selection.
use super::super::monetary_records::Scope;
use super::*;

fn split_id(scope: Id, domain: Id, origin: Id, source: Id, residual: bool) -> Id {
    digest(
        if residual {
            b"CEC/DPoS/economic-retained/v1"
        } else {
            b"CEC/DPoS/economic-exit/v1"
        },
        &[&scope, &domain, &origin, &source],
    )
}
impl RetainedBook {
    pub(in crate::staking) fn implicit_origin_branch(
        &self,
        origin: Id,
        work: &mut Work,
    ) -> Result<Option<(Id, Origin, Branch)>> {
        if self.origins_cache.contains_key(&origin)
            || self.dense_weights.keys().any(|(_, id)| *id == origin)
        {
            return Ok(None);
        }
        let Some(record) = self.records.origin(origin, work)? else {
            return Ok(None);
        };
        if record.kind != OriginKind::Commission {
            return Ok(None);
        }
        let root = self.records.branch(origin, work)?.ok_or(Reject::State)?;
        if root.branch.origin != origin || root.branch.parent.is_some() {
            return Err(Reject::State);
        }
        let page = self.records.page(
            Scope::PoolOriginDomainKind {
                pool: root.branch.pool,
                origin,
                domain: origin,
                kind: BranchKind::Bonded(Role::SelfBond),
            },
            None,
            2,
            work,
        )?;
        if page.next.is_some() || page.rows.len() > 1 {
            return Err(Reject::State);
        }
        let Some((id, anchor)) = page.rows.into_iter().next() else {
            return Ok(None);
        };
        let branch = anchor.branch;
        if branch.origin != origin
            || branch.domain != origin
            || branch.pool != root.branch.pool
            || branch.kind != BranchKind::Bonded(Role::SelfBond)
        {
            return Err(Reject::Context);
        }
        Ok(Some((id, record, branch)))
    }
    pub(in crate::staking) fn priced_implicit_origin(
        &self,
        origin: Id,
        work: &mut Work,
    ) -> Result<Option<(Id, Branch)>> {
        let quotes = self.frozen_implicit_quotes(work)?;
        self.priced_implicit_with_quotes(origin, &quotes, work)
    }
    pub(in crate::staking) fn priced_implicit_with_quotes(
        &self,
        origin: Id,
        quotes: &BTreeMap<Id, super::super::monetary_population::FrozenValuation>,
        work: &mut Work,
    ) -> Result<Option<(Id, Branch)>> {
        let Some((id, _, mut branch)) = self.implicit_origin_branch(origin, work)? else {
            return Ok(None);
        };
        let estate = self.pools.get(&branch.pool).ok_or(Reject::State)?;
        let (weight, role) = estate
            .population
            .member_weight(origin, work)?
            .ok_or(Reject::State)?;
        if role != Role::SelfBond {
            return Err(Reject::State);
        }
        branch.economic_shares = weight;
        branch.assets = match estate.pending_simple.get(&origin) {
            Some(pending) => pending.assets,
            None => quotes
                .get(&branch.pool)
                .ok_or(Reject::State)?
                .assets(origin, work)?
                .ok_or(Reject::State)?,
        };
        branch.lag_reward_weight = self.implicit_lag_weight(branch.pool, origin, work)?;
        Ok(Some((id, branch)))
    }
    pub(in crate::staking) fn withdraw_paged_portion(
        &mut self,
        origin: Id,
        pool: Id,
        domain: Id,
        shares: Units,
        quote: &super::super::monetary_population::FrozenValuation,
        work: &mut Work,
    ) -> Result<(Units, bool)> {
        if !self.paged || shares == Units::ZERO {
            return Err(Reject::Context);
        };
        let (source, _, mut branch) = self
            .implicit_origin_branch(origin, work)?
            .ok_or(Reject::Context)?;
        let estate = self.pools.get(&pool).ok_or(Reject::Context)?;
        let (snapshot, total) = estate.valuation.as_ref().ok_or(Reject::Context)?;
        if branch.pool != pool || shares > branch.shares || !quote.matches(snapshot, *total) {
            return Err(Reject::Context);
        };
        let assets = quote.assets(origin, work)?.ok_or(Reject::Context)?;
        if shares == branch.shares {
            return self
                .withdraw_paged_origin(origin, pool, domain, shares, quote, work)
                .map(|v| (v, false));
        }
        branch.assets = assets;
        branch.lag_reward_weight = self.implicit_lag_weight(pool, origin, work)?;
        let selected = Units::new(
            u128::from(assets.get()) * u128::from(shares.get()) / u128::from(branch.shares.get()),
        )?;
        let residual_assets = assets.checked_sub(selected)?;
        let residual_shares = branch.shares.checked_sub(shares)?;
        let residual = split_id(self.scope, domain, origin, source, true);
        let child = split_id(self.scope, domain, origin, source, false);
        if self.records.branch(residual, work)?.is_some()
            || self.records.branch(child, work)?.is_some()
        {
            return Err(Reject::Conflict);
        };
        let child_lag = Units::new(
            u128::from(branch.lag_reward_weight.get()) * u128::from(shares.get())
                / u128::from(branch.shares.get()),
        )?;
        let mut terminal = branch.clone();
        terminal.assets = Units::ZERO;
        terminal.shares = Units::ZERO;
        terminal.economic_shares = Units::ZERO;
        terminal.lag_reward_weight = Units::ZERO;
        terminal.kind = BranchKind::Terminal;
        let remaining = Branch {
            parent: Some(source),
            domain: branch.domain,
            origin,
            pool,
            kind: branch.kind,
            shares: residual_shares,
            economic_shares: residual_assets,
            lag_reward_weight: branch.lag_reward_weight.checked_sub(child_lag)?,
            assets: residual_assets,
        };
        let held = Branch {
            parent: Some(source),
            domain,
            origin,
            pool,
            kind: BranchKind::Held,
            shares,
            economic_shares: Units::ZERO,
            lag_reward_weight: child_lag,
            assets: selected,
        };
        let mut records = self.records.put_branch(
            source,
            BranchAnchor {
                branch: terminal,
                valuation_generation: 0,
                paged: true,
            },
            work,
        )?;
        records = records.put_branch(
            residual,
            BranchAnchor {
                branch: remaining,
                valuation_generation: 0,
                paged: true,
            },
            work,
        )?;
        records = records.put_branch(
            child,
            BranchAnchor {
                branch: held,
                valuation_generation: 0,
                paged: true,
            },
            work,
        )?;
        let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
        estate.population = estate.population.remove(origin, work)?.0;
        estate.assets[0] = estate.assets[0].checked_sub(assets)?;
        estate.shares[0] = estate.shares[0].checked_sub(branch.shares)?;
        estate.held = estate.held.checked_add(selected)?;
        estate.pending_simple.remove(&origin);
        self.remove_implicit_lag(pool, origin, work)?;
        self.records = records;
        Ok((selected, true))
    }
    pub(in crate::staking) fn finish_paged_partial(
        &mut self,
        pool: Id,
        domain: Id,
        origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<()> {
        // Selected origins are absent until all untouched origins have been
        // rebased from the ORIGINAL frozen plan; no innocent rounding moves.
        self.rebase_after_dense_change(pool, origins, dense, work)?;
        let source = self.records.clone();
        let mut cursor = None;
        loop {
            let page = source.page(
                Scope::PoolDomainKind {
                    pool,
                    domain,
                    kind: BranchKind::Held,
                },
                cursor.as_ref(),
                64,
                work,
            )?;
            for (_, held) in page.rows {
                let Some(parent) = held.branch.parent else {
                    continue;
                };
                let residual = split_id(self.scope, domain, held.branch.origin, parent, true);
                let Some(anchor) = self.records.branch(residual, work)? else {
                    continue;
                };
                let branch = anchor.branch;
                if !anchor.paged
                    || branch.parent != Some(parent)
                    || branch.pool != pool
                    || branch.origin != held.branch.origin
                    || branch.domain != branch.origin
                    || branch.kind != BranchKind::Bonded(Role::SelfBond)
                {
                    return Err(Reject::State);
                };
                let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
                if estate
                    .population
                    .member_weight(branch.origin, work)?
                    .is_some()
                {
                    return Err(Reject::Conflict);
                };
                estate.population = estate.population.insert(
                    branch.origin,
                    Role::SelfBond,
                    branch.economic_shares,
                    work,
                )?;
                estate.assets[0] = estate.assets[0].checked_add(branch.assets)?;
                estate.shares[0] = estate.shares[0].checked_add(branch.shares)?;
                self.set_implicit_lag(
                    pool,
                    branch.origin,
                    Role::SelfBond,
                    branch.lag_reward_weight,
                    work,
                )?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let dense_assets = self
            .dense_assets
            .get(&pool)
            .copied()
            .unwrap_or([Units::ZERO; 2]);
        let estate = self.pools.get_mut(&pool).ok_or(Reject::State)?;
        let total = estate.assets[0]
            .checked_add(estate.assets[1])?
            .checked_add(dense_assets[0])?
            .checked_add(dense_assets[1])?;
        estate.valuation = Some((estate.population.clone(), total));
        Ok(())
    }
}

impl RetainedBook {
    pub(in crate::staking) fn frozen_pool_quote(
        &self,
        pool: Id,
        work: &mut Work,
    ) -> Result<Option<super::super::monetary_population::FrozenValuation>> {
        self.pools
            .get(&pool)
            .and_then(|estate| estate.valuation.as_ref())
            .map(|(source, total)| source.frozen_valuation(*total, work))
            .transpose()
    }
    pub(in crate::staking) fn frozen_implicit_quotes(
        &self,
        work: &mut Work,
    ) -> Result<BTreeMap<Id, super::super::monetary_population::FrozenValuation>> {
        self.pools
            .iter()
            .filter_map(|(pool, estate)| estate.valuation.as_ref().map(|v| (*pool, v)))
            .map(|(pool, (source, total))| Ok((pool, source.frozen_valuation(*total, work)?)))
            .collect()
    }
    fn retained_descendant(
        &self,
        origin: Id,
        id: Id,
        roots: &BTreeSet<Id>,
        _dense: &BTreeMap<Id, Branch>,
        work: &mut Work,
    ) -> Result<bool> {
        self.records.lineage_descendant(origin, id, roots, work)
    }

    /// One historical origin's collateral is reduced across its present
    /// physical descendants. The event has already assigned this origin its
    /// GLOBAL Hamilton liability; this allocation only partitions that debt.
    pub(in crate::staking) fn debit_evidence_collateral(
        &mut self,
        origin: Id,
        roots: &BTreeSet<Id>,
        cap: Units,
        dense_origins: &BTreeMap<Id, Origin>,
        dense: &mut BTreeMap<Id, Branch>,
        work: &mut Work,
        quotes: &BTreeMap<Id, super::super::monetary_population::FrozenValuation>,
    ) -> Result<(
        Units,
        BTreeMap<Id, Units>,
        BTreeMap<Id, Units>,
        BTreeSet<Id>,
    )> {
        let mut collateral = BTreeMap::new();
        for (id, branch) in dense
            .iter()
            .filter(|(_, b)| b.origin == origin && b.kind.collateral())
        {
            charge(work)?;
            if self.retained_descendant(origin, *id, roots, dense, work)? {
                collateral.insert(*id, (branch.clone(), false));
            }
        }
        // The immutable source cursor is unaffected by changed collateral
        // leaves. Only current collateral is indexed; paid/terminal ancestry
        // is read by exact parent key when it establishes historical scope.
        let source = self.records.clone();
        let mut cursor = None;
        loop {
            let page = source.page(Scope::Origin(origin), cursor.as_ref(), 64, work)?;
            for (id, anchor) in page.rows {
                if dense.contains_key(&id)
                    || (!anchor.paged && dense_origins.contains_key(&origin))
                    || !anchor.branch.kind.collateral()
                {
                    continue;
                }
                if !self.retained_descendant(origin, id, roots, dense, work)? {
                    continue;
                }
                let branch = if matches!(anchor.branch.kind, BranchKind::Bonded(_)) {
                    let (actual, _, mut branch) = self
                        .implicit_origin_branch(origin, work)?
                        .ok_or(Reject::State)?;
                    if actual != id {
                        return Err(Reject::State);
                    }
                    let estate = self.pools.get(&branch.pool).ok_or(Reject::State)?;
                    branch.economic_shares = estate
                        .population
                        .member_weight(origin, work)?
                        .ok_or(Reject::State)?
                        .0;
                    branch.assets = match estate.pending_simple.get(&origin) {
                        Some(pending) => pending.assets,
                        None => quotes
                            .get(&branch.pool)
                            .ok_or(Reject::State)?
                            .assets(origin, work)?
                            .ok_or(Reject::State)?,
                    };
                    branch.lag_reward_weight =
                        self.implicit_lag_weight(branch.pool, origin, work)?;
                    branch
                } else {
                    anchor.branch
                };
                collateral.insert(id, (branch, true));
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        let weights: BTreeMap<_, _> = collateral
            .iter()
            .map(|(id, (b, _))| (*id, b.assets))
            .collect();
        let available = weights
            .values()
            .try_fold(Units::ZERO, |n, v| n.checked_add(*v))?;
        let debit = cap.min(available);
        let mut outflows = BTreeMap::new();
        let mut held = BTreeMap::new();
        let mut bonded = BTreeSet::new();
        for (id, amount) in monetary::apportion(debit, &weights)? {
            if amount == Units::ZERO {
                continue;
            }
            let (mut branch, paged) = collateral.remove(&id).ok_or(Reject::State)?;
            branch.assets = branch.assets.checked_sub(amount)?;
            if paged {
                let estate = self.pools.get_mut(&branch.pool).ok_or(Reject::State)?;
                match branch.kind {
                    BranchKind::Bonded(role) => {
                        estate.assets[slot(role)] =
                            estate.assets[slot(role)].checked_sub(amount)?;
                        // Exclude this origin from the old frozen subset, then
                        // restore its exact remaining assets at the one event
                        // rebase. Innocent origins retain their original floor.
                        estate.pending_simple.insert(origin, branch.clone());
                    }
                    BranchKind::Held => {
                        estate.held = estate.held.checked_sub(amount)?;
                        self.records = self.records.debit_paged_exit(
                            branch.pool,
                            branch.domain,
                            amount,
                            work,
                        )?;
                    }
                    _ => return Err(Reject::State),
                }
                self.records = self.records.put_branch(
                    id,
                    BranchAnchor {
                        branch: branch.clone(),
                        valuation_generation: 0,
                        paged: true,
                    },
                    work,
                )?;
            } else {
                *dense.get_mut(&id).ok_or(Reject::State)? = branch.clone();
            }
            let value = outflows.entry(branch.pool).or_insert(Units::ZERO);
            *value = value.checked_add(amount)?;
            if matches!(branch.kind, BranchKind::Bonded(_)) {
                bonded.insert(branch.pool);
            } else if matches!(branch.kind, BranchKind::Held | BranchKind::Reserve) {
                let value = held.entry(branch.pool).or_insert(Units::ZERO);
                *value = value.checked_add(amount)?;
            }
        }
        Ok((debit, outflows, held, bonded))
    }
}
