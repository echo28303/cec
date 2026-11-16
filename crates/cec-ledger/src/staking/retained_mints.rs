//! Exact derived sparse lookup over already authenticated block records. The
//! selected index root is never encoded or imported. A cold reader builds it
//! during its existing full source traversal; live append extends it once.
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

#[derive(Clone)]
pub(super) struct MintIndex {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    pub(super) through: u64,
    totals: BTreeMap<Id, Shares>,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(super) struct MintRow {
    pub height: u64,
    pub minted: Units,
    pub block: Id,
}
fn storage<T>(value: page_store::Result<T>) -> Result<T> {
    value.map_err(|_| Reject::State)
}
fn key(pool: Id, height: u64) -> Vec<u8> {
    [pool.as_slice(), &height.to_be_bytes()].concat()
}
impl MintIndex {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        first: u64,
    ) -> Result<Self> {
        let store = storage(PageStore::open(
            &directory.join("commission-index"),
            store_id,
            context,
            "staking-commission-index-a6",
            Coverage::Sparse,
        ))?;
        let root = store.empty_root();
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            root,
            through: first - 1,
            totals: BTreeMap::new(),
        })
    }
    pub(super) fn reset(&self, first: u64) -> Result<Self> {
        Ok(Self {
            store: self.store.clone(),
            root: self.store.lock().map_err(|_| Reject::State)?.empty_root(),
            through: first - 1,
            totals: BTreeMap::new(),
        })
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
    pub(super) fn append(&mut self, height: u64, row: &scheduler::BlockRecord) -> Result<()> {
        if self.through.checked_add(1) != Some(height) || row.allocations.len() > MAX_LIVE_POOLS {
            return Err(Reject::Context);
        }
        let mut totals = self.totals.clone();
        let mut changes = Vec::new();
        for (pool, accrual) in &row.allocations {
            if accrual.minted == Units::ZERO {
                continue;
            }
            let sum = totals
                .get(pool)
                .copied()
                .unwrap_or(Shares::ZERO)
                .checked_add(accrual.minted)?;
            totals.insert(*pool, sum);
            let mut value = Vec::with_capacity(56);
            value.extend(accrual.minted.encode());
            value.extend(sum.encode());
            value.extend(row.block);
            changes.push(Change::Put(key(*pool, height), value));
        }
        if totals.len() > MAX_LIVE_POOLS {
            return Err(Reject::Bounds);
        }
        if !changes.is_empty() {
            let allowance = retained_work::MINT_INDEX_ROW.checked_mul(changes.len() as u64)?;
            let root = storage(self.store.lock().map_err(|_| Reject::State)?.apply(
                &self.root,
                &changes,
                Budget {
                    changes: changes.len(),
                    new_bytes: allowance.new_bytes,
                    object_reads: allowance.reads,
                    object_writes: allowance.writes,
                },
            ))?;
            self.root = root;
        }
        self.totals = totals;
        self.through = height;
        Ok(())
    }
    pub(super) fn total(&self, pool: Id, through: u64) -> Result<Option<Shares>> {
        if through > self.through {
            return Ok(None);
        }
        let selected = storage(self.store.lock().map_err(|_| Reject::State)?.floor_bounded(
            &self.root,
            &key(pool, through),
            34,
        ))?
        .0;
        match selected {
            Some((selected, value)) if selected.starts_with(&pool) => {
                let (_, total, _) = decode(&selected, &value)?;
                Ok(Some(total))
            }
            _ => Ok(Some(Shares::ZERO)),
        }
    }
    pub(super) fn count(&self, pool: Id, from: u64, through: u64) -> Result<Option<u64>> {
        if from == 0 || from > through {
            return Err(Reject::Context);
        }
        if through > self.through {
            return Ok(None);
        }
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let before = storage(store.count_leq(&self.root, &key(pool, from - 1)))?;
        let end = storage(store.count_leq(&self.root, &key(pool, through)))?;
        Ok(Some(end.checked_sub(before).ok_or(Reject::State)?))
    }
    pub(super) fn page(
        &self,
        pool: Id,
        from: u64,
        through: u64,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Option<Vec<MintRow>>> {
        if from == 0 || from > through || limit == 0 || limit > retained_blocks::HISTORY_PAGE_ROWS {
            return Err(Reject::Bounds);
        }
        if through > self.through {
            return Ok(None);
        }
        let after = key(pool, after.unwrap_or(from - 1));
        let page = storage(self.store.lock().map_err(|_| Reject::State)?.page_after(
            &self.root,
            &pool,
            Some(&after),
            limit,
        ))?;
        let mut rows = Vec::new();
        for (key, value) in page.rows {
            let (height, _, row) = decode(&key, &value)?;
            if height > through {
                break;
            }
            rows.push(row);
        }
        Ok(Some(rows))
    }
}
fn decode(key: &[u8], value: &[u8]) -> Result<(u64, Shares, MintRow)> {
    if key.len() != 40 || value.len() != 56 {
        return Err(Reject::Encoding);
    }
    let height = u64::from_be_bytes(key[32..].try_into().map_err(|_| Reject::Encoding)?);
    let minted = Units::decode(&value[..8])?;
    let total = Shares::decode(&value[8..24])?;
    if minted == Units::ZERO || total < minted {
        return Err(Reject::State);
    }
    Ok((
        height,
        total,
        MintRow {
            height,
            minted,
            block: value[24..].try_into().map_err(|_| Reject::Encoding)?,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{os::unix::fs::PermissionsExt, time::Instant};
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn row(height: u64, minted: u64) -> scheduler::BlockRecord {
        scheduler::BlockRecord {
            seconds: height * 12,
            nanos: 0,
            block: [height as u8; 32],
            evidence_hash: [9; 32],
            reward_atoms: minted,
            fee_atoms: 0,
            authority: [8; 32],
            allocations: BTreeMap::from([(
                [7; 32],
                scheduler::PoolAccrual {
                    allocation_atoms: minted,
                    quote_backing: Units::new(1).unwrap(),
                    quote_supply: Units::new(1).unwrap(),
                    reserve_before: Units::ZERO,
                    commission: Units::ZERO,
                    minted: Units::new(minted).unwrap(),
                    cost: Units::ZERO,
                    rate_carry: 0,
                },
            )]),
        }
    }
    fn index() -> (std::path::PathBuf, MintIndex) {
        let directory = std::env::temp_dir().join(format!(
            "cec-sparse-mints-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let index = MintIndex::open(
            &directory,
            [6; 32],
            page_store::Context {
                network: [1; 32],
                config: [2; 32],
                genesis: [3; 32],
                profile: [4; 32],
            },
            1,
        )
        .unwrap();
        (directory, index)
    }
    #[test]
    fn sparse_minted_index_skips_zero_history_and_authenticates_queries() {
        let (directory, mut index) = index();
        for height in 1..=8 {
            index
                .append(
                    height,
                    &row(
                        height,
                        if height == 2 {
                            3
                        } else if height == 7 {
                            5
                        } else {
                            0
                        },
                    ),
                )
                .unwrap();
        }
        let short = index.clone();
        let short_root = short.root.clone();
        for height in 9..=130 {
            index.append(height, &row(height, 0)).unwrap();
        }
        assert_eq!(index.root, short_root);
        let query = |selected: &MintIndex, through: u64| {
            let before = selected.store.lock().unwrap().work().object_reads;
            let start = Instant::now();
            assert_eq!(
                selected.total([7; 32], through).unwrap(),
                Some(Shares::new(8))
            );
            assert_eq!(selected.count([7; 32], 1, through).unwrap(), Some(2));
            let rows = selected
                .page([7; 32], 1, through, None, 64)
                .unwrap()
                .unwrap();
            assert_eq!(
                rows.iter()
                    .map(|r| (r.height, r.minted.get()))
                    .collect::<Vec<_>>(),
                vec![(2, 3), (7, 5)]
            );
            let elapsed = start.elapsed().as_micros();
            (
                selected.store.lock().unwrap().work().object_reads - before,
                elapsed,
            )
        };
        let (short_reads, short_us) = query(&short, 8);
        let (long_reads, long_us) = query(&index, 130);
        assert_eq!(short_reads, long_reads);
        assert_eq!(index.total([7; 32], 1).unwrap(), Some(Shares::ZERO));
        assert_eq!(index.total([7; 32], 6).unwrap(), Some(Shares::new(3)));
        assert_eq!(index.total([6; 32], 130).unwrap(), Some(Shares::ZERO));
        assert_eq!(index.total([8; 32], 130).unwrap(), Some(Shares::ZERO));
        assert!(index.count([7; 32], 0, 130).is_err());
        assert!(index.page([7; 32], 1, 130, None, 65).is_err());
        assert!(index.total([7; 32], 131).unwrap().is_none());
        // Missing selected index objects cannot become a zero/absent result.
        let objects = directory.join("commission-index/objects");
        let held = directory.join("commission-index/objects-held");
        std::fs::rename(&objects, &held).unwrap();
        index.store.lock().unwrap().clear_cache();
        assert!(index.total([7; 32], 130).is_err());
        std::fs::rename(&held, &objects).unwrap();
        for object in std::fs::read_dir(&objects).unwrap() {
            let path = object.unwrap().path();
            if !path.is_file() {
                continue;
            }
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            std::fs::write(path, b"corrupt").unwrap();
        }
        index.store.lock().unwrap().clear_cache();
        assert!(index.total([7; 32], 130).is_err());
        println!(
            "sparse-index DATA: short_history=8 long_history=130 positive_rows=2 short_reads={short_reads} long_reads={long_reads} short_us={short_us} long_us={long_us}"
        );
        drop(short);
        drop(index);
        std::fs::remove_dir_all(directory).unwrap();
    }
}
