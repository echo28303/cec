//! Exact paged Hamilton populations. Membership is retained once; current work
//! depends on occupied weight classes and authenticated index paths, not the
//! number of origins. Decoded roots are DATA, never ledger/signing authority.
use super::{hamilton_index as hamilton, *};
use crate::page_store::{self, Budget, Change, PageStore, Root};
use std::sync::{Arc, Mutex};

const MAGIC: &[u8; 8] = b"CECHAM01";
const MAX_DESCRIPTOR_BYTES: usize = 1024 * 1024;
const MAX_ROOT_BYTES: usize = 4096;
// PageStore has depth <=32. A point lookup reads at most33 indexes and one
// record. A COW point edit creates at most two nodes per old level plus a root.
const POINT_READS: u64 = 34;
const POINT_WRITES: u64 = 68;
// Reusing an immutable publication revalidates its bytes without the cache.
const POINT_EDIT_READS: u64 = POINT_READS + POINT_WRITES;
const POINT_NEW_BYTES: u64 = 2 * 1024 * 1024;

pub(super) type SharedStore = Arc<Mutex<PageStore>>;

#[derive(Clone, Copy)]
pub(super) struct Limits {
    pub max_buckets: usize,
    pub max_count_queries: usize,
}

/// One candidate's consumable work allocation; never a financial allowance.
/// Reads include cache hits. Immutable object reuse still consumes write work.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct Work {
    pub reads: u64,
    pub writes: u64,
    pub new_bytes: u64,
}
impl Work {
    fn point_read(&mut self) -> Result<()> {
        self.reads = self.reads.checked_sub(POINT_READS).ok_or(Reject::Bounds)?;
        Ok(())
    }
    fn point_edit(&mut self) -> Result<Budget> {
        let next = Self {
            reads: self
                .reads
                .checked_sub(POINT_EDIT_READS)
                .ok_or(Reject::Bounds)?,
            writes: self
                .writes
                .checked_sub(POINT_WRITES)
                .ok_or(Reject::Bounds)?,
            new_bytes: self.new_bytes,
        };
        *self = next;
        Ok(Budget {
            changes: 1,
            object_reads: POINT_EDIT_READS,
            object_writes: POINT_WRITES,
            new_bytes: POINT_NEW_BYTES.min(self.new_bytes),
        })
    }
}

#[derive(Clone, PartialEq, Eq)]
struct Members {
    self_bond: Root,
    delegation: Root,
}
impl Members {
    fn root(&self, role: Role) -> &Root {
        match role {
            Role::SelfBond => &self.self_bond,
            Role::Delegation => &self.delegation,
        }
    }
    fn set(&mut self, role: Role, root: Root) {
        match role {
            Role::SelfBond => self.self_bond = root,
            Role::Delegation => self.delegation = root,
        }
    }
    fn empty(&self) -> bool {
        self.self_bond.count() == 0 && self.delegation.count() == 0
    }
}

#[derive(Clone)]
pub(super) struct Population {
    store: SharedStore,
    scope: Id,
    generation: u64,
    limits: Limits,
    buckets: BTreeMap<Units, Members>,
}
impl PartialEq for Population {
    fn eq(&self, other: &Self) -> bool {
        self.scope == other.scope
            && self.generation == other.generation
            && self.buckets == other.buckets
    }
}
impl Eq for Population {}

fn storage<T>(result: page_store::Result<T>) -> Result<T> {
    result.map_err(|error| match error {
        page_store::Error::Budget | page_store::Error::Bounds => Reject::Bounds,
        page_store::Error::Context => Reject::Context,
        _ => Reject::State,
    })
}

/// Charge cache-independent logical encoded publication bytes under the same
/// owning store lock as the operation. Immutable object reuse is not free work.
/// A failed operation never supplies a selected root; published immutable data
/// remains available for the original reconciliation.
pub(super) fn logical_publication<T>(
    store: &mut PageStore,
    work: &mut Work,
    operation: impl FnOnce(&mut PageStore) -> page_store::Result<T>,
) -> Result<T> {
    let before = store.work().serialized_bytes;
    let result = operation(store);
    let bytes = store
        .work()
        .serialized_bytes
        .checked_sub(before)
        .ok_or(Reject::State)?;
    work.new_bytes = work.new_bytes.checked_sub(bytes).ok_or(Reject::Bounds)?;
    storage(result)
}

impl Population {
    pub(super) fn empty(store: SharedStore, scope: Id, limits: Limits) -> Result<Self> {
        if limits.max_buckets == 0 || limits.max_buckets > 1024 {
            return Err(Reject::Bounds);
        }
        Ok(Self {
            store,
            scope,
            generation: 0,
            limits,
            buckets: BTreeMap::new(),
        })
    }
    pub(super) fn generation(&self) -> u64 {
        self.generation
    }
    pub(super) fn bucket_count(&self) -> usize {
        self.buckets.len()
    }
    pub(super) fn member_count(&self) -> Result<u64> {
        self.buckets.values().try_fold(0u64, |sum, b| {
            sum.checked_add(b.self_bond.count())
                .and_then(|n| n.checked_add(b.delegation.count()))
                .ok_or(Reject::Bounds)
        })
    }
    pub(super) fn economic_shares(&self) -> Result<Units> {
        let mut sum = 0u128;
        for (weight, members) in &self.buckets {
            let count = members
                .self_bond
                .count()
                .checked_add(members.delegation.count())
                .ok_or(Reject::Bounds)?;
            sum = sum
                .checked_add(u128::from(weight.get()) * u128::from(count))
                .ok_or(Reject::Bounds)?;
        }
        Units::new(sum)
    }
    fn membership(&self, id: Id, work: &mut Work) -> Result<Option<(Units, Role)>> {
        let mut found = None;
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        for (weight, members) in &self.buckets {
            for role in [Role::SelfBond, Role::Delegation] {
                if members.root(role).count() == 0 {
                    continue;
                }
                work.point_read()?;
                if let Some(value) = storage(store.get(members.root(role), &id))? {
                    if value.as_slice() != [role as u8] || found.replace((*weight, role)).is_some()
                    {
                        return Err(Reject::State);
                    }
                }
            }
        }
        Ok(found)
    }
    pub(super) fn member_weight(&self, id: Id, work: &mut Work) -> Result<Option<(Units, Role)>> {
        self.membership(id, work)
    }
    /// Returns an unselected candidate. A refusal leaves this root unchanged;
    /// already published immutable objects remain retained for reconciliation.
    pub(super) fn insert(
        &self,
        id: Id,
        role: Role,
        weight: Units,
        work: &mut Work,
    ) -> Result<Self> {
        if self.membership(id, work)?.is_some() {
            return Err(Reject::Conflict);
        }
        if !self.buckets.contains_key(&weight) && self.buckets.len() >= self.limits.max_buckets {
            return Err(Reject::Bounds);
        }
        let generation = self.generation.checked_add(1).ok_or(Reject::Bounds)?;
        let mut next = self.clone();
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let empty = store.empty_root();
        let members = next.buckets.entry(weight).or_insert_with(|| Members {
            self_bond: empty.clone(),
            delegation: empty,
        });
        let budget = work.point_edit()?;
        let root = logical_publication(&mut store, work, |owner| {
            owner.apply(
                members.root(role),
                &[Change::Put(id.to_vec(), vec![role as u8])],
                budget,
            )
        })?;
        members.set(role, root);
        next.generation = generation;
        Ok(next)
    }
    pub(super) fn remove(&self, id: Id, work: &mut Work) -> Result<(Self, Units, Role)> {
        let (weight, role) = self.membership(id, work)?.ok_or(Reject::Context)?;
        let generation = self.generation.checked_add(1).ok_or(Reject::Bounds)?;
        let mut next = self.clone();
        let members = next.buckets.get_mut(&weight).ok_or(Reject::State)?;
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let budget = work.point_edit()?;
        let root = logical_publication(&mut store, work, |owner| {
            owner.apply(members.root(role), &[Change::Delete(id.to_vec())], budget)
        })?;
        members.set(role, root);
        if members.empty() {
            next.buckets.remove(&weight);
        }
        next.generation = generation;
        Ok((next, weight, role))
    }
    pub(super) fn project<'a>(&'a self, total: Units, work: &mut Work) -> Result<Valuation<'a>> {
        let buckets = self
            .buckets
            .iter()
            .map(|(weight, members)| hamilton::Bucket {
                weight: *weight,
                self_count: members.self_bond.count(),
                delegation_count: members.delegation.count(),
            })
            .collect::<Vec<_>>();
        let roots = self.buckets.values().collect::<Vec<_>>();
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let plan = hamilton::plan(
            total,
            &buckets,
            hamilton::WorkBudget {
                max_buckets: self.limits.max_buckets,
                max_count_queries: self.limits.max_count_queries,
            },
            |index, role, id| {
                let (count, used) =
                    storage(store.count_leq_bounded(roots[index].root(role), &id, work.reads))?;
                work.reads = work.reads.checked_sub(used).ok_or(Reject::Bounds)?;
                Ok(count)
            },
        )?;
        Ok(Valuation { source: self, plan })
    }
    pub(super) fn frozen_valuation(
        &self,
        total: Units,
        work: &mut Work,
    ) -> Result<FrozenValuation> {
        let valuation = self.project(total, work)?;
        Ok(FrozenValuation {
            source: self.clone(),
            plan: valuation.plan,
        })
    }
    /// Owning bounded page traversal of immutable member roots. One consumable
    /// candidate Work covers every page and the callback's mutations.
    pub(super) fn visit_members<F>(&self, work: &mut Work, mut visit: F) -> Result<()>
    where
        F: FnMut(Id, Role, Units, &mut Work) -> Result<()>,
    {
        for (weight, members) in &self.buckets {
            for role in [Role::SelfBond, Role::Delegation] {
                let root = members.root(role);
                let mut cursor = None;
                loop {
                    work.reads = work.reads.checked_sub(34 * 65).ok_or(Reject::Bounds)?;
                    let page = storage(self.store.lock().map_err(|_| Reject::State)?.page(
                        root,
                        &[],
                        cursor.as_ref(),
                        64,
                    ))?;
                    for (key, value) in page.rows {
                        if value != [role as u8] {
                            return Err(Reject::State);
                        }
                        let id = key.try_into().map_err(|_| Reject::State)?;
                        visit(id, role, *weight, work)?;
                    }
                    cursor = page.next;
                    if cursor.is_none() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }

    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let mut bytes = MAGIC.to_vec();
        bytes.extend(self.scope);
        bytes.extend(self.generation.to_le_bytes());
        bytes.extend(
            u32::try_from(self.buckets.len())
                .map_err(|_| Reject::Bounds)?
                .to_le_bytes(),
        );
        for (weight, members) in &self.buckets {
            bytes.extend(weight.encode());
            for root in [&members.self_bond, &members.delegation] {
                let raw = root.encode();
                if raw.len() > MAX_ROOT_BYTES {
                    return Err(Reject::Bounds);
                }
                bytes.extend(
                    u32::try_from(raw.len())
                        .map_err(|_| Reject::Bounds)?
                        .to_le_bytes(),
                );
                bytes.extend(raw);
            }
        }
        if bytes.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Reject::Bounds);
        }
        Ok(bytes)
    }
    /// Decode storage DATA with owning context/limits supplied independently.
    /// Full native/genesis replay must establish origin/role membership before
    /// this data can be used by a canonical monetary transition.
    pub(super) fn decode_data(
        store: SharedStore,
        scope: Id,
        limits: Limits,
        raw: &[u8],
        work: &mut Work,
    ) -> Result<Self> {
        if raw.len() > MAX_DESCRIPTOR_BYTES {
            return Err(Reject::Bounds);
        }
        let mut reader =
            cec_core::wire::Reader::new(raw, MAX_DESCRIPTOR_BYTES).map_err(|_| Reject::Encoding)?;
        if reader.take(8).map_err(|_| Reject::Encoding)? != MAGIC
            || reader.fixed::<32>().map_err(|_| Reject::Encoding)? != scope
        {
            return Err(Reject::Context);
        }
        let generation = reader.u64().map_err(|_| Reject::Encoding)?;
        let count = reader.u32().map_err(|_| Reject::Encoding)? as usize;
        if count > limits.max_buckets || limits.max_buckets == 0 || limits.max_buckets > 1024 {
            return Err(Reject::Bounds);
        }
        let mut buckets = BTreeMap::new();
        let mut previous = None;
        {
            let mut owner = store.lock().map_err(|_| Reject::State)?;
            for _ in 0..count {
                let weight = Units::decode(
                    reader
                        .take(cec_nam::dpos::ENCODED_LEN)
                        .map_err(|_| Reject::Encoding)?,
                )?;
                if previous.is_some_and(|p| p >= weight) {
                    return Err(Reject::Encoding);
                }
                previous = Some(weight);
                let mut roots = Vec::with_capacity(2);
                for _ in 0..2 {
                    let root = storage(Root::decode(
                        reader.bytes(MAX_ROOT_BYTES).map_err(|_| Reject::Encoding)?,
                    ))?;
                    let (count, used) =
                        storage(owner.count_leq_bounded(&root, &[255; 32], work.reads))?;
                    work.reads = work.reads.checked_sub(used).ok_or(Reject::Bounds)?;
                    if count != root.count() {
                        return Err(Reject::State);
                    }
                    roots.push(root);
                }
                let members = Members {
                    self_bond: roots.remove(0),
                    delegation: roots.remove(0),
                };
                if members.empty() {
                    return Err(Reject::Encoding);
                }
                buckets.insert(weight, members);
            }
        }
        reader.finish().map_err(|_| Reject::Encoding)?;
        let value = Self {
            store,
            scope,
            generation,
            limits,
            buckets,
        };
        value.economic_shares()?;
        value.member_count()?;
        if value.encode()? != raw {
            return Err(Reject::Encoding);
        }
        Ok(value)
    }
}

/// Borrows the exact immutable population and amount used for this projection.
/// It cannot become a serialized checked flag or survive mutation of its source.
pub(super) struct Valuation<'a> {
    source: &'a Population,
    plan: hamilton::Plan,
}
/// Owned immutable roots and the one exact global Hamilton plan. It is never
/// encoded or accepted from a client; only the owning checked projection makes it.
pub(super) struct FrozenValuation {
    source: Population,
    plan: hamilton::Plan,
}
impl FrozenValuation {
    pub(super) fn matches(&self, source: &Population, total: Units) -> bool {
        self.source == *source && self.plan.total == total
    }
    pub(super) fn assets(&self, id: Id, work: &mut Work) -> Result<Option<Units>> {
        let Some((weight, _)) = self.source.membership(id, work)? else {
            return Ok(None);
        };
        allocation(&self.plan, id, weight).map(Some)
    }
}
fn allocation(plan: &hamilton::Plan, id: Id, weight: Units) -> Result<Units> {
    let row = plan
        .buckets
        .iter()
        .find(|row| row.old_weight == weight)
        .ok_or(Reject::State)?;
    let winner = match row.winners {
        hamilton::Winners::None => false,
        hamilton::Winners::All => true,
        hamilton::Winners::ThroughId(cut) => id <= cut,
    };
    row.floor.checked_add(Units::new(u64::from(winner))?)
}
impl Valuation<'_> {
    pub(super) fn role_assets(&self, role: Role) -> Units {
        match role {
            Role::SelfBond => self.plan.self_assets,
            Role::Delegation => self.plan.delegation_assets,
        }
    }
    pub(super) fn total(&self) -> Units {
        self.plan.total
    }
    pub(super) fn assets(&self, id: Id, work: &mut Work) -> Result<Option<Units>> {
        let Some((weight, _role)) = self.source.membership(id, work)? else {
            return Ok(None);
        };
        allocation(&self.plan, id, weight).map(Some)
    }
    /// Canonical QN01 preserves every member and original root. Injectivity for
    /// T>=S permits bounded ID-prefix splits and rekeys, not a history scan/union.
    pub(super) fn rebase(self, work: &mut Work) -> Result<Population> {
        let selected = self.source;
        self.rebase_selected(selected, work, true)
    }
    /// Preserve the original global allocation for an owning subset formed by
    /// checked whole-origin removals. Re-running Hamilton on the smaller pool
    /// would redistribute innocent rounding. No membership is imported here.
    pub(super) fn rebase_subset(
        self,
        selected: &Population,
        work: &mut Work,
    ) -> Result<Population> {
        self.rebase_selected(selected, work, false)
    }
    fn rebase_selected(
        self,
        selected: &Population,
        work: &mut Work,
        full: bool,
    ) -> Result<Population> {
        if selected.scope != self.source.scope
            || selected
                .buckets
                .keys()
                .any(|weight| !self.source.buckets.contains_key(weight))
        {
            return Err(Reject::Context);
        }
        self.plan.ensure_injective_rebase()?;
        let generation = selected.generation.checked_add(1).ok_or(Reject::Bounds)?;
        let mut next = Population::empty(
            self.source.store.clone(),
            self.source.scope,
            self.source.limits,
        )?;
        let mut store = self.source.store.lock().map_err(|_| Reject::State)?;
        let mut expected_assets = Units::ZERO;
        for row in &self.plan.buckets {
            let Some(old) = selected.buckets.get(&row.old_weight) else {
                continue;
            };
            let empty = store.empty_root();
            let mut losers = Members {
                self_bond: empty.clone(),
                delegation: empty.clone(),
            };
            let mut winners = losers.clone();
            for role in [Role::SelfBond, Role::Delegation] {
                let root = old.root(role);
                if root.count() == 0 {
                    continue;
                }
                let (won, lost) = match row.winners {
                    hamilton::Winners::None => (empty.clone(), root.clone()),
                    hamilton::Winners::All => (root.clone(), empty.clone()),
                    hamilton::Winners::ThroughId(id) => {
                        let budget = Budget {
                            changes: 1,
                            object_reads: work.reads,
                            object_writes: work.writes,
                            new_bytes: work.new_bytes,
                        };
                        let (left, right, used) = logical_publication(&mut store, work, |owner| {
                            owner.split_at_counted(root, &id, budget)
                        })?;
                        work.reads = work.reads.checked_sub(used.reads).ok_or(Reject::Bounds)?;
                        work.writes = work.writes.checked_sub(used.writes).ok_or(Reject::Bounds)?;

                        (left, right)
                    }
                };
                let expected = match role {
                    Role::SelfBond => row.self_winners,
                    Role::Delegation => row.delegation_winners,
                };
                if (full && won.count() != expected)
                    || won.count().checked_add(lost.count()) != Some(root.count())
                {
                    return Err(Reject::State);
                }
                expected_assets = expected_assets.checked_add(Units::new(
                    u128::from(row.floor.get()) * u128::from(root.count())
                        + u128::from(won.count()),
                )?)?;
                winners.set(role, won);
                losers.set(role, lost);
            }
            for (weight, members) in [
                (row.floor, losers),
                (
                    row.floor
                        .checked_add(Units::new(u64::from(!winners.empty()))?)?,
                    winners,
                ),
            ] {
                if members.empty() {
                    continue;
                }
                if next.buckets.len() >= next.limits.max_buckets
                    || next.buckets.insert(weight, members).is_some()
                {
                    return Err(Reject::Bounds);
                }
            }
        }
        next.generation = generation;
        // The role totals of economic units after QN01 equal the original
        // projected assets. Checking this consumes no origin traversal.
        if next.economic_shares()?
            != if full {
                self.plan.total
            } else {
                expected_assets
            }
            || next.member_count()? != selected.member_count()?
        {
            return Err(Reject::State);
        }
        Ok(next)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_store::{Context, Coverage};
    fn id(n: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        id
    }
    fn u(n: u64) -> Units {
        Units::new(n).unwrap()
    }
    fn limits() -> Limits {
        Limits {
            max_buckets: 64,
            max_count_queries: 64 * 2 * 258,
        }
    }
    fn work() -> Work {
        Work {
            reads: 2_000_000,
            writes: 20_000,
            new_bytes: 64 * 1024 * 1024,
        }
    }
    fn store() -> (std::path::PathBuf, SharedStore) {
        let directory = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/dpos-b10-p7-a1/population-data")
            .join(format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        let store = PageStore::open(
            &directory,
            id(1),
            Context {
                network: id(2),
                config: id(3),
                genesis: id(4),
                profile: id(5),
            },
            "monetary-members",
            Coverage::Sparse,
        )
        .unwrap();
        (directory, Arc::new(Mutex::new(store)))
    }
    #[test]
    fn population_logical_bytes_charge_reuse_and_refuse_before_root_selection() {
        let (directory, store) = store();
        let empty = Population::empty(store.clone(), id(70), limits()).unwrap();
        let before = store.lock().unwrap().work();
        let mut first_work = work();
        let available = first_work.new_bytes;
        let first = empty
            .insert(id(1), Role::SelfBond, u(1), &mut first_work)
            .unwrap();
        let after = store.lock().unwrap().work();
        let bytes = available - first_work.new_bytes;
        assert!(bytes > 0 && bytes < POINT_NEW_BYTES);
        assert_eq!(bytes, after.serialized_bytes - before.serialized_bytes);
        let before_reuse = store.lock().unwrap().work();
        let mut reused_work = work();
        let available = reused_work.new_bytes;
        let reused = empty
            .insert(id(1), Role::SelfBond, u(1), &mut reused_work)
            .unwrap();
        let after_reuse = store.lock().unwrap().work();
        assert_eq!(available - reused_work.new_bytes, bytes);
        assert_eq!(
            after_reuse.serialized_bytes - before_reuse.serialized_bytes,
            bytes
        );
        assert_eq!(after_reuse.bytes_written, before_reuse.bytes_written);
        assert!(first == reused);
        let original = empty.encode().unwrap();
        let mut short = work();
        short.new_bytes = bytes - 1;
        assert!(
            empty
                .insert(id(1), Role::SelfBond, u(1), &mut short)
                .is_err()
        );
        assert_eq!(empty.encode().unwrap(), original);
        // Rebase split work uses the same logical metric even on object reuse.
        let source = first
            .insert(id(2), Role::Delegation, u(1), &mut work())
            .unwrap()
            .insert(id(3), Role::SelfBond, u(1), &mut work())
            .unwrap();
        let mut split_work = work();
        let available = split_work.new_bytes;
        let split = source
            .project(u(4), &mut split_work)
            .unwrap()
            .rebase(&mut split_work)
            .unwrap();
        let split_bytes = available - split_work.new_bytes;
        assert!(split_bytes > 0);
        let mut retry_work = work();
        let available = retry_work.new_bytes;
        let retry = source
            .project(u(4), &mut retry_work)
            .unwrap()
            .rebase(&mut retry_work)
            .unwrap();
        assert_eq!(available - retry_work.new_bytes, split_bytes);
        assert!(split == retry);
        drop(retry);
        drop(split);
        drop(source);
        drop(reused);
        drop(first);
        drop(empty);
        drop(store);
        std::fs::remove_dir_all(directory).unwrap();
    }
    fn add(book: &mut monetary::MonetaryBook, id: Id, role: Role, weight: Units, cost: Units) {
        book.add_origin(
            id,
            monetary::Origin {
                kind: monetary::OriginKind::Commission,
                accepted_height: 1,
            },
            id,
            monetary::Branch {
                parent: None,
                domain: id,
                origin: id,
                pool: self::id(90),
                kind: monetary::BranchKind::Bonded(role),
                shares: weight,
                economic_shares: weight,
                lag_reward_weight: Units::ZERO,
                assets: cost,
            },
        )
        .unwrap();
    }
    fn compare(pop: &Population, book: &monetary::MonetaryBook) {
        assert_eq!(
            pop.economic_shares().unwrap(),
            book.pool_economic_shares(id(90)).unwrap()
        );
        let value = pop
            .project(book.pool_assets(id(90), None).unwrap(), &mut work())
            .unwrap();
        for role in [Role::SelfBond, Role::Delegation] {
            assert_eq!(
                value.role_assets(role),
                book.pool_assets(id(90), Some(role)).unwrap()
            );
        }
        for (id, branch) in &book.branches {
            assert_eq!(value.assets(*id, &mut work()).unwrap(), Some(branch.assets));
        }
    }
    #[test]
    fn paged_population_matches_actual_rewards_qn01_and_preserves_snapshots() {
        let (_directory, store) = store();
        let mut pop = Population::empty(store.clone(), id(90), limits()).unwrap();
        let mut book = monetary::MonetaryBook::new(monetary::Limits {
            pools: 4,
            origins: 128,
            branches: 256,
            events: 8,
            liabilities: 512,
        });
        for (n, role, weight) in [
            (1, Role::SelfBond, 1),
            (2, Role::SelfBond, 3),
            (3, Role::Delegation, 2),
            (4, Role::Delegation, 2),
        ] {
            pop = pop.insert(id(n), role, u(weight), &mut work()).unwrap();
            add(&mut book, id(n), role, u(weight), u(weight));
        }
        let original = pop.clone();
        let original_bytes = pop.encode().unwrap();
        for (step, reward) in [1, 7, 2, 11, 3, 5, 17, 1].into_iter().enumerate() {
            assert_eq!(book.reward(id(90), u(reward)).unwrap(), Units::ZERO);
            compare(&pop, &book);
            // Use the actual QN01 owner and its exact trigger, including the
            // small positive incoming that would otherwise mint zero units.
            let backing = book.pool_assets(id(90), None).unwrap();
            let supply = book.pool_economic_shares(id(90)).unwrap();
            let incoming = u(1);
            let quantize = supply > backing
                || u128::from(incoming.get()) * u128::from(supply.get())
                    < u128::from(backing.get());
            let (_, entry) = book.issuance_quote(id(90), incoming).unwrap();
            if quantize {
                pop = pop
                    .project(backing, &mut work())
                    .unwrap()
                    .rebase(&mut work())
                    .unwrap();
            }
            let fresh = id(20 + step as u64);
            pop = pop
                .insert(fresh, Role::SelfBond, entry.units, &mut work())
                .unwrap();
            add(&mut book, fresh, Role::SelfBond, entry.units, entry.cost);
            book.revalue(id(90)).unwrap();
            compare(&pop, &book);
        }
        assert_eq!(original.encode().unwrap(), original_bytes);
        assert_eq!(
            original
                .project(u(9), &mut work())
                .unwrap()
                .role_assets(Role::SelfBond),
            u(5)
        );
        let raw = pop.encode().unwrap();
        let reopened = Population::decode_data(store, id(90), limits(), &raw, &mut work()).unwrap();
        assert!(reopened == pop);
        compare(&reopened, &book);
        assert!(
            Population::decode_data(reopened.store.clone(), id(91), limits(), &raw, &mut work())
                .is_err()
        );
    }
    #[test]
    fn paged_population_counts_history_without_origin_expansion_and_rebases_by_split() {
        let (_directory, store) = store();
        let mut pop = Population::empty(store, id(90), limits()).unwrap();
        let mut expected = BTreeMap::new();
        for n in 0..260 {
            pop = pop
                .insert(
                    id(n),
                    if n % 3 == 0 {
                        Role::SelfBond
                    } else {
                        Role::Delegation
                    },
                    u(1),
                    &mut work(),
                )
                .unwrap();
            expected.insert(id(n), u(1));
        }
        assert_eq!((pop.bucket_count(), pop.member_count().unwrap()), (1, 260));
        let expected = monetary::apportion(u(513), &expected).unwrap();
        let projected = pop.project(u(513), &mut work()).unwrap();
        assert_eq!(projected.total(), u(513));
        for n in [0, 1, 127, 252, 253, 259] {
            assert_eq!(
                projected.assets(id(n), &mut work()).unwrap(),
                Some(expected[&id(n)])
            );
        }
        let rebased = projected.rebase(&mut work()).unwrap();
        assert!(rebased.bucket_count() <= 2);
        assert_eq!(rebased.member_count().unwrap(), 260);
        assert_eq!(rebased.economic_shares().unwrap(), u(513));
        for n in [0, 1, 127, 252, 253, 259] {
            assert_eq!(
                rebased
                    .member_weight(id(n), &mut work())
                    .unwrap()
                    .unwrap()
                    .0,
                expected[&id(n)]
            );
        }
        let (removed, weight, role) = rebased.remove(id(1), &mut work()).unwrap();
        assert_eq!(weight, expected[&id(1)]);
        assert!(role == Role::Delegation);
        assert_eq!(removed.member_count().unwrap(), 259);
        assert!(rebased.member_weight(id(1), &mut work()).unwrap().is_some());
        assert!(removed.member_weight(id(1), &mut work()).unwrap().is_none());
    }
    #[test]
    fn population_work_and_resource_refusals_leave_selected_roots_unchanged() {
        let (_directory, store) = store();
        let one = Limits {
            max_buckets: 1,
            max_count_queries: 4,
        };
        let pop = Population::empty(store.clone(), id(90), one)
            .unwrap()
            .insert(id(1), Role::SelfBond, u(1), &mut work())
            .unwrap();
        let before = pop.encode().unwrap();
        assert!(
            pop.insert(id(2), Role::Delegation, u(2), &mut work())
                .is_err()
        );
        assert!(
            pop.insert(id(1), Role::Delegation, u(1), &mut work())
                .is_err()
        );
        let mut none = Work {
            reads: 0,
            writes: 0,
            new_bytes: 0,
        };
        assert!(
            pop.insert(id(2), Role::Delegation, u(1), &mut none)
                .is_err()
        );
        assert!(Population::decode_data(store, id(90), one, &before, &mut none).is_err());
        assert_eq!(pop.encode().unwrap(), before);
        let mut two = pop.clone();
        two.limits = limits();
        two = two
            .insert(id(2), Role::Delegation, u(1), &mut work())
            .unwrap();
        let projected = two.project(u(3), &mut work()).unwrap();
        assert!(
            projected
                .rebase(&mut Work {
                    reads: 0,
                    writes: 0,
                    new_bytes: 0
                })
                .is_err()
        );
        assert_eq!(pop.encode().unwrap(), before);
    }
}
