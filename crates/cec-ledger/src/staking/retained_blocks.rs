//! Immutable, authenticated public block-history pages for the new context.
//! A selected root is DATA until normal canonical/native replay validates it.
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

static READER_SCOPE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);

const NAMESPACE: &str = "staking-blocks-a1";
const MAX_ROW_BYTES: usize = 128 + 32 * 140;
pub const HISTORY_PAGE_ROWS: usize = 64;

#[derive(Clone)]
pub(super) struct RetainedBlockHistory {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    first: u64,
    directory: std::path::PathBuf,
    reader_scope: u64,
    mints: Arc<Mutex<retained_mints::MintIndex>>,
}
impl PartialEq for RetainedBlockHistory {
    fn eq(&self, other: &Self) -> bool {
        self.first == other.first && self.root == other.root
    }
}
impl Eq for RetainedBlockHistory {}

fn storage<T>(value: page_store::Result<T>) -> Result<T> {
    value.map_err(|_| Reject::State)
}
impl RetainedBlockHistory {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        first: u64,
        selected: Option<&[u8]>,
    ) -> Result<Self> {
        if first == 0 {
            return Err(Reject::Context);
        }
        let mut store = storage(PageStore::open(
            directory,
            store_id,
            context,
            NAMESPACE,
            Coverage::DenseU64 { first },
        ))?;
        let root = match selected {
            Some(raw) => storage(Root::decode(raw))?,
            None => store.empty_root(),
        };
        // Even an empty decoded selection must match the exact store/context/
        // namespace. Nonempty selection also authenticates its visited root.
        storage(store.page(&root, &[], None, 1))?;
        let mints = retained_mints::MintIndex::open(directory, store_id, context, first)?;
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            mints: Arc::new(Mutex::new(mints)),
            root,
            first,
            directory: directory.to_path_buf(),
            reader_scope: READER_SCOPE
                .fetch_update(
                    std::sync::atomic::Ordering::Relaxed,
                    std::sync::atomic::Ordering::Relaxed,
                    |n| n.checked_add(1),
                )
                .map_err(|_| Reject::Bounds)?,
        })
    }
    pub(super) fn publication_budget(&self) -> Result<Option<page_store::PublicationBudget>> {
        Ok(self
            .store
            .lock()
            .map_err(|_| Reject::State)?
            .publication_budget())
    }
    pub(super) fn set_publication_budget(
        &self,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        self.store
            .lock()
            .map_err(|_| Reject::State)?
            .set_publication_budget(budget.clone());
        self.mints
            .lock()
            .map_err(|_| Reject::State)?
            .set_publication_budget(budget)?;
        Ok(())
    }
    pub(super) fn reader_scope(&self) -> u64 {
        self.reader_scope
    }
    pub(super) fn directory(&self) -> &Path {
        &self.directory
    }
    pub(super) fn encoded_root(&self) -> Vec<u8> {
        self.root.encode()
    }
    pub(super) fn root_identity(&self) -> Id {
        self.root.commitment()
    }
    pub(super) fn generation(&self) -> u64 {
        self.root.generation()
    }
    pub(super) fn count(&self) -> u64 {
        self.root.count()
    }
    pub(super) fn get(&self, height: u64) -> Result<Option<scheduler::BlockRecord>> {
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        storage(store.get(&self.root, &height.to_be_bytes()))?
            .map(|raw| decode_record(&raw))
            .transpose()
    }
    // The index derives only from these exact authenticated source rows. A
    // nonconsecutive query does not create a trusted skipped prefix.
    fn observe(&self, height: u64, record: &scheduler::BlockRecord, resident: bool) -> Result<()> {
        let mut mints = self.mints.lock().map_err(|_| Reject::State)?;
        if mints.through.checked_add(1) != Some(height) {
            return Ok(());
        }
        let end = self.first.checked_add(self.count()).ok_or(Reject::Bounds)?;
        if height >= end {
            return Ok(());
        }
        if resident && self.get(height)?.as_ref() != Some(record) {
            return Err(Reject::State);
        }
        mints.append(height, record)
    }
    pub(super) fn minted_through(&self, pool: Id, through: u64) -> Result<Option<Shares>> {
        self.mints
            .lock()
            .map_err(|_| Reject::State)?
            .total(pool, through)
    }
    pub(super) fn mint_count(&self, pool: Id, from: u64, through: u64) -> Result<Option<u64>> {
        self.mints
            .lock()
            .map_err(|_| Reject::State)?
            .count(pool, from, through)
    }
    pub(super) fn mint_page(
        &self,
        pool: Id,
        from: u64,
        through: u64,
        after: Option<u64>,
        limit: usize,
    ) -> Result<Option<Vec<retained_mints::MintRow>>> {
        self.mints
            .lock()
            .map_err(|_| Reject::State)?
            .page(pool, from, through, after, limit)
    }
    /// One publication changes exactly one bounded record. The predecessor root
    /// and objects remain retained on success, refusal and ambiguous I/O.
    pub(super) fn put(&mut self, height: u64, record: &scheduler::BlockRecord) -> Result<()> {
        let end = self.first.checked_add(self.count()).ok_or(Reject::Bounds)?;
        if height < self.first || height > end {
            return Err(Reject::Context);
        }
        let raw = encode_record(record)?;
        let reader_scope = READER_SCOPE
            .fetch_update(
                std::sync::atomic::Ordering::Relaxed,
                std::sync::atomic::Ordering::Relaxed,
                |n| n.checked_add(1),
            )
            .map_err(|_| Reject::Bounds)?;
        let mut mints = self.mints.lock().map_err(|_| Reject::State)?.clone();
        if height == end {
            // A reopened source's independent full replay must have completed
            // its index before current mutation. Never fill an unbounded gap
            // synchronously at an ordinary live append.
            mints.append(height, record)?;
        } else {
            // Source rewrites invalidate every derived cumulative value.
            mints = mints.reset(self.first)?;
        }
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let next = storage(store.apply(
            &self.root,
            &[Change::Put(height.to_be_bytes().to_vec(), raw)],
            Budget {
                changes: 1,
                new_bytes: 1024 * 1024,
                object_reads: 8192,
                object_writes: 8192,
            },
        ))?;
        self.root = next;
        self.mints = Arc::new(Mutex::new(mints));
        self.reader_scope = reader_scope;
        Ok(())
    }
    /// Bounded exclusive-seek page. The root, context and generation stay fixed
    /// by this immutable borrowed history; every visited record is authenticated.
    pub(super) fn page(
        &self,
        after: Option<u64>,
        through: u64,
        limit: usize,
    ) -> Result<Vec<(u64, scheduler::BlockRecord)>> {
        if limit == 0 || limit > HISTORY_PAGE_ROWS {
            return Err(Reject::Bounds);
        }
        let key = after.map(u64::to_be_bytes);
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let page =
            storage(store.page_after(&self.root, &[], key.as_ref().map(|k| k.as_slice()), limit))?;
        let mut result = Vec::with_capacity(page.rows.len());
        for (key, raw) in page.rows {
            let height = u64::from_be_bytes(key.try_into().map_err(|_| Reject::Encoding)?);
            if height > through {
                break;
            }
            result.push((height, decode_record(&raw)?));
        }
        Ok(result)
    }
}

// Same complete original block/allocation records as the owning legacy codec;
// this format is separately tagged by its new-context namespace/root.
pub(super) fn encode_record(record: &scheduler::BlockRecord) -> Result<Vec<u8>> {
    if record.allocations.len() > 32 || record.nanos >= 1_000_000_000 {
        return Err(Reject::Bounds);
    }
    let mut raw = Vec::with_capacity(MAX_ROW_BYTES);
    raw.extend(record.seconds.to_le_bytes());
    raw.extend(record.nanos.to_le_bytes());
    raw.extend(record.block);
    raw.extend(record.evidence_hash);
    raw.extend(record.reward_atoms.to_le_bytes());
    raw.extend(record.fee_atoms.to_le_bytes());
    raw.extend(record.authority);
    raw.extend((record.allocations.len() as u16).to_le_bytes());
    for (id, a) in &record.allocations {
        raw.extend(id);
        raw.extend(a.allocation_atoms.to_le_bytes());
        for u in [
            a.quote_backing,
            a.quote_supply,
            a.reserve_before,
            a.commission,
            a.minted,
            a.cost,
        ] {
            raw.extend(u.encode());
        }
        raw.extend(a.rate_carry.to_le_bytes());
    }
    if raw.len() > MAX_ROW_BYTES {
        return Err(Reject::Bounds);
    }
    Ok(raw)
}
fn decode_record(raw: &[u8]) -> Result<scheduler::BlockRecord> {
    if raw.len() > MAX_ROW_BYTES {
        return Err(Reject::Bounds);
    }
    let mut reader = RecordReader { raw, at: 0 };
    let seconds = u64::from_le_bytes(reader.take()?);
    let nanos = u32::from_le_bytes(reader.take()?);
    let block = reader.take()?;
    let evidence_hash = reader.take()?;
    let reward_atoms = u64::from_le_bytes(reader.take()?);
    let fee_atoms = u64::from_le_bytes(reader.take()?);
    let authority = reader.take()?;
    let count = u16::from_le_bytes(reader.take()?) as usize;
    if count > 32 || nanos >= 1_000_000_000 {
        return Err(Reject::Bounds);
    }
    let mut allocations = BTreeMap::new();
    let mut previous = None;
    for _ in 0..count {
        let id: Id = reader.take()?;
        if previous.is_some_and(|prior| prior >= id) {
            return Err(Reject::Encoding);
        }
        previous = Some(id);
        let allocation_atoms = u64::from_le_bytes(reader.take()?);
        let a = scheduler::PoolAccrual {
            allocation_atoms,
            quote_backing: reader.units()?,
            quote_supply: reader.units()?,
            reserve_before: reader.units()?,
            commission: reader.units()?,
            minted: reader.units()?,
            cost: reader.units()?,
            rate_carry: u32::from_le_bytes(reader.take()?),
        };
        allocations.insert(id, a);
    }
    if reader.at != raw.len() {
        return Err(Reject::Encoding);
    }
    Ok(scheduler::BlockRecord {
        seconds,
        nanos,
        block,
        evidence_hash,
        reward_atoms,
        fee_atoms,
        authority,
        allocations,
    })
}
struct RecordReader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl RecordReader<'_> {
    fn take<const N: usize>(&mut self) -> Result<[u8; N]> {
        let end = self.at.checked_add(N).ok_or(Reject::Bounds)?;
        let value = self
            .raw
            .get(self.at..end)
            .ok_or(Reject::Encoding)?
            .try_into()
            .map_err(|_| Reject::Encoding)?;
        self.at = end;
        Ok(value)
    }
    fn units(&mut self) -> Result<Units> {
        Units::decode(&self.take::<{ cec_nam::dpos::ENCODED_LEN }>()?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    static SEQUENCE: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
    fn row(height: u64) -> scheduler::BlockRecord {
        scheduler::BlockRecord {
            seconds: height * 12,
            nanos: 0,
            block: [height as u8; 32],
            evidence_hash: [3; 32],
            reward_atoms: height,
            fee_atoms: 0,
            authority: [4; 32],
            allocations: BTreeMap::from([(
                [7; 32],
                scheduler::PoolAccrual {
                    allocation_atoms: height + 20,
                    quote_backing: Units::new(height + 1).unwrap(),
                    quote_supply: Units::new(height + 2).unwrap(),
                    reserve_before: Units::new(height + 3).unwrap(),
                    commission: Units::new(height + 4).unwrap(),
                    minted: Units::new(height + 5).unwrap(),
                    cost: Units::new(height + 6).unwrap(),
                    rate_carry: height as u32,
                },
            )]),
        }
    }
    #[test]
    fn sparse_index_rebuilds_in_existing_source_pass_and_invalidates_rewrites() {
        let directory = std::env::temp_dir().join(format!(
            "cec-sparse-source-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let context = page_store::Context {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let mut history =
            RetainedBlockHistory::open(&directory, [5; 32], context, 1, None).unwrap();
        for height in 1..=130 {
            let mut record = row(height);
            record.allocations.get_mut(&[7; 32]).unwrap().minted = Units::new(if height == 2 {
                3
            } else if height == 129 {
                5
            } else {
                0
            })
            .unwrap();
            history.put(height, &record).unwrap();
        }
        let predecessor = history.clone();
        let root = history.encoded_root();
        let reopened =
            RetainedBlockHistory::open(&directory, [5; 32], context, 1, Some(&root)).unwrap();
        assert_eq!(reopened.minted_through([7; 32], 130).unwrap(), None);
        let tail = BTreeMap::new();
        assert_eq!(
            HistoryRecords::new(Some(&reopened), &tail, 1, 130)
                .try_fold(0, |n, row| row.map(|_| n + 1))
                .unwrap(),
            130
        );
        let before = reopened.store.lock().unwrap().work().object_reads;
        assert_eq!(
            reopened.minted_through([7; 32], 130).unwrap(),
            Some(Shares::new(8))
        );
        assert_eq!(reopened.mint_count([7; 32], 1, 130).unwrap(), Some(2));
        assert_eq!(
            reopened
                .mint_page([7; 32], 1, 130, None, 64)
                .unwrap()
                .unwrap()
                .len(),
            2
        );
        assert_eq!(reopened.store.lock().unwrap().work().object_reads, before);
        let old_lineage = history.reader_scope();
        let mut changed = history.get(2).unwrap().unwrap();
        changed.allocations.get_mut(&[7; 32]).unwrap().minted = Units::ZERO;
        history.put(2, &changed).unwrap();
        assert_ne!(history.reader_scope(), old_lineage);
        assert_eq!(history.minted_through([7; 32], 130).unwrap(), None);
        assert_eq!(
            HistoryRecords::new(Some(&history), &tail, 1, 130)
                .try_fold(0, |n, row| row.map(|_| n + 1))
                .unwrap(),
            130
        );
        assert_eq!(
            history.minted_through([7; 32], 130).unwrap(),
            Some(Shares::new(5))
        );
        assert_eq!(
            predecessor.minted_through([7; 32], 130).unwrap(),
            Some(Shares::new(8))
        );
        drop(reopened);
        drop(predecessor);
        drop(history);
        std::fs::remove_dir_all(directory).unwrap();
    }
    #[test]
    fn retained_blocks_publish_bounded_pages_and_keep_original_roots() {
        let directory = std::env::temp_dir().join(format!(
            "cec-a1-block-pages-{}-{}",
            std::process::id(),
            SEQUENCE.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let context = page_store::Context {
            network: [1; 32],
            config: [2; 32],
            genesis: [3; 32],
            profile: [4; 32],
        };
        let mut history =
            RetainedBlockHistory::open(&directory, [5; 32], context, 1, None).unwrap();
        for height in 1..=65 {
            history.put(height, &row(height)).unwrap();
        }
        let predecessor = history.clone();
        let raw = history.encoded_root();
        let old_root = history.root_identity();
        let old_generation = history.generation();
        history.put(66, &row(66)).unwrap();
        assert_eq!(predecessor.count(), 65);
        assert_eq!(history.count(), 66);
        assert_eq!(predecessor.root_identity(), old_root);
        assert!(history.generation() > old_generation);
        assert!(predecessor.get(66).unwrap().is_none());
        assert!(history.get(66).unwrap().is_some());
        let page = history.page(None, 66, 64).unwrap();
        assert_eq!(page.len(), 64);
        assert_eq!(history.page(Some(64), 66, 64).unwrap().len(), 2);
        assert!(history.page(None, 66, 65).is_err());
        let reopened =
            RetainedBlockHistory::open(&directory, [5; 32], context, 1, Some(&raw)).unwrap();
        assert_eq!(reopened.root_identity(), old_root);
        assert!(reopened.get(65).unwrap() == Some(row(65)));
        assert!(RetainedBlockHistory::open(&directory, [6; 32], context, 1, Some(&raw)).is_err());
        let mut wrong = context;
        wrong.genesis = [9; 32];
        assert!(RetainedBlockHistory::open(&directory, [5; 32], wrong, 1, Some(&raw)).is_err());
        let mut malformed = encode_record(&row(1)).unwrap();
        malformed.push(0);
        assert!(decode_record(&malformed).is_err());
        drop(reopened);
        drop(predecessor);
        drop(history);
        std::fs::remove_dir_all(directory).unwrap();
    }
}

/// An immutable source/selection-scoped stream, holding at most one public page.
#[derive(Clone)]
pub(super) struct HistoryRecords<'a> {
    retained: Option<&'a RetainedBlockHistory>,
    tail: std::collections::btree_map::Range<'a, u64, scheduler::BlockRecord>,
    page: std::collections::VecDeque<(u64, scheduler::BlockRecord)>,
    after: Option<u64>,
    through: u64,
    exhausted: bool,
    failed: bool,
}
impl<'a> HistoryRecords<'a> {
    pub(super) fn new(
        retained: Option<&'a RetainedBlockHistory>,
        tail: &'a BTreeMap<u64, scheduler::BlockRecord>,
        from: u64,
        through: u64,
    ) -> Self {
        Self {
            retained,
            tail: if from > through {
                tail.range(..0)
            } else {
                tail.range(from..=through)
            },
            page: Default::default(),
            after: from.checked_sub(1),
            through: if retained.is_some() {
                tail.first_key_value()
                    .map_or(through, |(h, _)| through.min(h.saturating_sub(1)))
            } else {
                through
            },
            exhausted: retained.is_none() || from > through,
            failed: false,
        }
    }
}
impl Iterator for HistoryRecords<'_> {
    type Item = Result<(u64, scheduler::BlockRecord)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.failed {
            return None;
        }
        if let Some((height, record)) = self.page.pop_front() {
            if let Err(error) = self
                .retained
                .expect("retained source")
                .observe(height, &record, false)
            {
                self.failed = true;
                return Some(Err(error));
            }
            return Some(Ok((height, record)));
        }
        if !self.exhausted {
            match self.retained.expect("retained source").page(
                self.after,
                self.through,
                HISTORY_PAGE_ROWS,
            ) {
                Ok(rows) if rows.is_empty() => self.exhausted = true,
                Ok(rows) => {
                    self.after = rows.last().map(|(height, _)| *height);
                    self.page = rows.into();
                    let (height, record) = self.page.pop_front().expect("nonempty page");
                    if let Err(error) = self
                        .retained
                        .expect("retained source")
                        .observe(height, &record, false)
                    {
                        self.failed = true;
                        return Some(Err(error));
                    }
                    return Some(Ok((height, record)));
                }
                Err(error) => {
                    self.failed = true;
                    return Some(Err(error));
                }
            }
        }
        let (height, row) = self.tail.next()?;
        if let Some(history) = self.retained {
            if let Err(error) = history.observe(*height, row, true) {
                self.failed = true;
                return Some(Err(error));
            }
        }
        Some(Ok((*height, row.clone())))
    }
}
