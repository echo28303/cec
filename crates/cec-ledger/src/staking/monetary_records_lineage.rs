//! Exact index of the public single-parent monetary forest. Private claim DAGs
//! do not use this index. New rows are derived in the same owning publication
//! as their branch; external roots remain DATA until independent native replay
//! regenerates every branch and index byte.
use super::*;

#[derive(Clone, PartialEq, Eq)]
struct Lineage {
    origin: Id,
    root: Id,
    depth: u64,
    jumps: Vec<Id>,
}
impl Lineage {
    fn encode(&self) -> Vec<u8> {
        let mut raw = self.origin.to_vec();
        raw.extend(self.root);
        raw.extend(self.depth.to_le_bytes());
        raw.push(self.jumps.len() as u8);
        for jump in &self.jumps {
            raw.extend(jump);
        }
        raw
    }
    fn decode(id: Id, raw: &[u8]) -> Result<Self> {
        let mut reader = Reader::new(raw, 73 + 64 * 32).map_err(|_| Reject::Encoding)?;
        let origin = reader.fixed().map_err(|_| Reject::Encoding)?;
        let root = reader.fixed().map_err(|_| Reject::Encoding)?;
        let depth = reader.u64().map_err(|_| Reject::Encoding)?;
        let count = reader.u8().map_err(|_| Reject::Encoding)? as usize;
        let expected = (64 - depth.leading_zeros()) as usize;
        if count != expected || (depth == 0 && root != id) {
            return Err(Reject::State);
        }
        let mut jumps = Vec::with_capacity(count);
        for _ in 0..count {
            jumps.push(reader.fixed().map_err(|_| Reject::Encoding)?);
        }
        reader.finish().map_err(|_| Reject::Encoding)?;
        Ok(Self {
            origin,
            root,
            depth,
            jumps,
        })
    }
    fn matches_branch(&self, id: Id, branch: &Branch) -> bool {
        self.origin == branch.origin
            && match branch.parent {
                None => self.depth == 0 && self.root == id && self.jumps.is_empty(),
                Some(parent) => self.depth != 0 && self.jumps.first() == Some(&parent),
            }
    }
}
impl Records {
    fn lineage_get(&self, tag: u8, id: Id, work: &mut Work) -> Result<Option<Vec<u8>>> {
        read_work(work, POINT_READS)?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &self.key(tag, id)),
        )
    }
    fn lineage(&self, id: Id, work: &mut Work) -> Result<Option<Lineage>> {
        self.lineage_get(9, id, work)?
            .as_deref()
            .map(|raw| Lineage::decode(id, raw))
            .transpose()
    }
    fn lineage_root(&self, origin: Id, work: &mut Work) -> Result<Option<Id>> {
        self.lineage_get(8, origin, work)?
            .map(|raw| raw.try_into().map_err(|_| Reject::State))
            .transpose()
    }
    /// Called by put_branch BEFORE its one atomic branch/index publication.
    /// Immutable parent/origin facts cannot be rewritten by a later relocation.
    pub(super) fn lineage_changes(
        &self,
        id: Id,
        branch: &Branch,
        old: Option<&Branch>,
        work: &mut Work,
    ) -> Result<Vec<Change>> {
        if !self.paged {
            return Ok(Vec::new());
        }
        if let Some(old) = old {
            if old.parent != branch.parent || old.origin != branch.origin {
                return Err(Reject::Conflict);
            }
            self.check_branch_lineage(id, branch, work)?;
            return Ok(Vec::new());
        }
        if self.lineage(id, work)?.is_some() {
            return Err(Reject::Conflict);
        }
        let root = self.lineage_root(branch.origin, work)?;
        let mut changes = Vec::with_capacity(2);
        let row = if let Some(parent_id) = branch.parent {
            let parent = self.lineage(parent_id, work)?.ok_or(Reject::State)?;
            if parent.origin != branch.origin || root != Some(parent.root) {
                return Err(Reject::State);
            }
            let depth = parent.depth.checked_add(1).ok_or(Reject::Bounds)?;
            let mut jumps = vec![parent_id];
            for level in 1..(64 - depth.leading_zeros()) as usize {
                let middle_id = jumps[level - 1];
                let middle = self.lineage(middle_id, work)?.ok_or(Reject::State)?;
                let span = 1u64.checked_shl((level - 1) as u32).ok_or(Reject::Bounds)?;
                if middle.origin != branch.origin
                    || middle.root != parent.root
                    || middle.depth != depth.checked_sub(span).ok_or(Reject::State)?
                {
                    return Err(Reject::State);
                }
                jumps.push(*middle.jumps.get(level - 1).ok_or(Reject::State)?);
            }
            Lineage {
                origin: branch.origin,
                root: parent.root,
                depth,
                jumps,
            }
        } else {
            if root.is_some() {
                return Err(Reject::Conflict);
            }
            changes.push(Change::Put(self.key(8, branch.origin), id.to_vec()));
            Lineage {
                origin: branch.origin,
                root: id,
                depth: 0,
                jumps: Vec::new(),
            }
        };
        changes.push(Change::Put(self.key(9, id), row.encode()));
        Ok(changes)
    }
    pub(in crate::staking) fn check_branch_lineage(
        &self,
        id: Id,
        branch: &Branch,
        work: &mut Work,
    ) -> Result<()> {
        if !self.paged {
            return Ok(());
        }
        let row = self.lineage(id, work)?.ok_or(Reject::State)?;
        if !row.matches_branch(id, branch)
            || self.lineage_root(branch.origin, work)? != Some(row.root)
        {
            return Err(Reject::State);
        }
        if let Some(parent) = branch.parent {
            let parent = self.branch(parent, work)?.ok_or(Reject::State)?.branch;
            if parent.origin != branch.origin || parent.kind != BranchKind::Terminal {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
    /// Test arbitrary historical antichain roots, rather than just origin root.
    /// Each root takes at most 64 jumps; scratch is one <=64-ID record. Depth
    /// exhaustion is the exact u64 append coordinate, not a new history cap.
    pub(in crate::staking) fn lineage_descendant(
        &self,
        origin: Id,
        current: Id,
        roots: &BTreeSet<Id>,
        work: &mut Work,
    ) -> Result<bool> {
        if !self.paged {
            return Err(Reject::Context);
        }
        let source = self.lineage(current, work)?.ok_or(Reject::State)?;
        if source.origin != origin || self.lineage_root(origin, work)? != Some(source.root) {
            return Err(Reject::State);
        }
        if roots.contains(&current) {
            return Ok(true);
        }
        for root_id in roots {
            let root = self.lineage(*root_id, work)?.ok_or(Reject::State)?;
            if root.origin != origin {
                return Err(Reject::State);
            }
            if root.root != source.root || root.depth > source.depth {
                continue;
            }
            let mut at_id = current;
            let mut at = source.clone();
            let mut distance = source.depth - root.depth;
            while distance != 0 {
                let level = distance.trailing_zeros() as usize;
                let span = 1u64.checked_shl(level as u32).ok_or(Reject::Bounds)?;
                let next_id = *at.jumps.get(level).ok_or(Reject::State)?;
                let next = self.lineage(next_id, work)?.ok_or(Reject::State)?;
                if next.origin != origin
                    || next.root != source.root
                    || next.depth != at.depth.checked_sub(span).ok_or(Reject::State)?
                {
                    return Err(Reject::State);
                }
                at_id = next_id;
                at = next;
                distance -= span;
            }
            if at_id == *root_id {
                return Ok(true);
            }
        }
        Ok(false)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_store::{Context, Coverage};
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    fn id(n: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        id
    }
    fn anchor(parent: Option<Id>, kind: BranchKind) -> BranchAnchor {
        let quantity = if matches!(kind, BranchKind::Terminal) {
            Units::ZERO
        } else {
            Units::new(7).unwrap()
        };
        BranchAnchor {
            branch: Branch {
                parent,
                origin: id(1),
                domain: id(1),
                pool: id(90),
                kind,
                shares: quantity,
                economic_shares: Units::ZERO,
                lag_reward_weight: Units::ZERO,
                assets: quantity,
            },
            valuation_generation: 0,
            paged: false,
        }
    }
    #[test]
    fn indexed_forest_exact_antichain_membership_and_missing_fact_refusal() {
        let directory = std::env::temp_dir().join(format!(
            "cec-money-forest-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        let store = Arc::new(Mutex::new(
            PageStore::open(
                &directory,
                id(900),
                Context {
                    network: id(901),
                    config: id(902),
                    genesis: id(903),
                    profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
                },
                "monetary-forest",
                Coverage::Sparse,
            )
            .unwrap(),
        ));
        let mut work = retained_work::Limits::selected().candidate;
        let mut records = Records::empty_paged(store, id(904)).unwrap();
        records = records
            .put_origin(
                id(1),
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: 1,
                },
                &mut work,
            )
            .unwrap();
        records = records
            .put_branch(id(10), anchor(None, BranchKind::Pending), &mut work)
            .unwrap();
        records = records
            .put_branch(id(10), anchor(None, BranchKind::Terminal), &mut work)
            .unwrap();
        records = records
            .put_branch(id(20), anchor(Some(id(10)), BranchKind::Pending), &mut work)
            .unwrap();
        records = records
            .put_branch(id(30), anchor(Some(id(10)), BranchKind::Pending), &mut work)
            .unwrap();
        let mut current = id(20);
        for n in 0..65 {
            work = retained_work::Limits::selected().candidate;
            let old = records.branch(current, &mut work).unwrap().unwrap();
            records = records
                .put_branch(
                    current,
                    anchor(old.branch.parent, BranchKind::Terminal),
                    &mut work,
                )
                .unwrap();
            let next = id(100 + n);
            records = records
                .put_branch(next, anchor(Some(current), BranchKind::Pending), &mut work)
                .unwrap();
            current = next;
        }
        work = retained_work::Limits::selected().candidate;
        assert!(
            records
                .lineage_descendant(id(1), current, &BTreeSet::from([id(20)]), &mut work)
                .unwrap()
        );
        assert!(
            !records
                .lineage_descendant(id(1), current, &BTreeSet::from([id(30)]), &mut work)
                .unwrap()
        );
        assert!(matches!(
            records.put_branch(id(40), anchor(None, BranchKind::Pending), &mut work),
            Err(Reject::Conflict)
        ));
        let mut changed = records.branch(current, &mut work).unwrap().unwrap();
        changed.branch.parent = Some(id(30));
        assert!(matches!(
            records.put_branch(current, changed, &mut work),
            Err(Reject::Conflict)
        ));
        let encoded = records.encode().unwrap();
        let selected = Records::decode_data(records.store.clone(), &encoded).unwrap();
        assert!(
            selected
                .lineage_descendant(id(1), current, &BTreeSet::from([id(20)]), &mut work)
                .unwrap()
        );
        let mut exhausted = Work {
            reads: 0,
            writes: 0,
            new_bytes: 0,
        };
        assert_eq!(
            records.lineage_descendant(id(1), current, &BTreeSet::from([id(20)]), &mut exhausted),
            Err(Reject::Bounds)
        );
        // A selected summary with a missing canonical fact is DATA, not proof.
        let mut missing = records.clone();
        let changes = [Change::Delete(records.key(9, id(20)))];
        let budget = edit_work(&mut work, 1).unwrap();
        missing.root =
            logical_publication(&mut *missing.store.lock().unwrap(), &mut work, |store| {
                store.apply(&missing.root, &changes, budget)
            })
            .unwrap();
        assert_eq!(
            missing.lineage_descendant(id(1), current, &BTreeSet::from([id(20)]), &mut work),
            Err(Reject::State)
        );
        assert_eq!(records.encode().unwrap(), encoded);
        drop(missing);
        drop(selected);
        drop(records);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
