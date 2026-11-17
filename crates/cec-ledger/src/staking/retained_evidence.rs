//! Exact V2 sealed evidence history. Only the current inclusion batch stays
//! resident; first-identity and per-height reads use authenticated immutable
//! indexes. Selected roots are DATA until the owning genesis replay joins them.
use super::monetary_population::{Work, logical_publication};
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use std::{
    path::Path,
    sync::{Arc, Mutex},
};

type Candidates = BTreeMap<Id, (u64, (u64, u8, Id, Id), SeriousEventReference)>;
#[derive(Clone)]
struct CheckedFold {
    root: Root,
    scope: Id,
    candidates: Candidates,
}
pub(super) struct RetainedEvidence {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    records: u64,
    identities: u64,
    last_height: u64,
    checked: Mutex<Option<CheckedFold>>,
}
impl Clone for RetainedEvidence {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            root: self.root.clone(),
            records: self.records,
            identities: self.identities,
            last_height: self.last_height,
            checked: Mutex::new(self.checked.lock().ok().and_then(|value| value.clone())),
        }
    }
}
impl PartialEq for RetainedEvidence {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for RetainedEvidence {}
fn storage<T>(r: page_store::Result<T>) -> Result<T> {
    r.map_err(|error| match error {
        page_store::Error::Budget | page_store::Error::Bounds => Reject::Bounds,
        page_store::Error::Context | page_store::Error::Cursor => Reject::Context,
        _ => Reject::State,
    })
}
fn row_key(height: u64, ordinal: u32, identity: Id) -> Vec<u8> {
    [
        &[0],
        height.to_be_bytes().as_slice(),
        ordinal.to_be_bytes().as_slice(),
        identity.as_slice(),
    ]
    .concat()
}
fn first_key(identity: Id) -> Vec<u8> {
    [&[1], identity.as_slice()].concat()
}
impl RetainedEvidence {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
    ) -> Result<Self> {
        let store = storage(PageStore::open(
            &directory.join("evidence-records-v2"),
            store_id,
            context,
            "staking-evidence-a6-v2",
            Coverage::Sparse,
        ))?;
        let root = store.empty_root();
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            root,
            records: 0,
            identities: 0,
            last_height: 0,
            checked: Mutex::new(None),
        })
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut b = b"DPEVDV2\0".to_vec();
        for value in [self.records, self.identities, self.last_height] {
            b.extend(value.to_le_bytes());
        }
        b.extend(self.root.encode());
        b
    }
    pub(super) fn select(&self, raw: &[u8]) -> Result<Self> {
        if raw.len() < 32 || &raw[..8] != b"DPEVDV2\0" {
            return Err(Reject::Encoding);
        }
        let records = u64::from_le_bytes(raw[8..16].try_into().map_err(|_| Reject::Encoding)?);
        let identities = u64::from_le_bytes(raw[16..24].try_into().map_err(|_| Reject::Encoding)?);
        let last_height = u64::from_le_bytes(raw[24..32].try_into().map_err(|_| Reject::Encoding)?);
        let root = storage(Root::decode(&raw[32..]))?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&root, &[0]),
        )?;
        if records.checked_add(identities) != Some(root.count())
            || identities > records
            || (records == 0) != (last_height == 0)
        {
            return Err(Reject::State);
        }
        Ok(Self {
            store: self.store.clone(),
            root,
            records,
            identities,
            last_height,
            checked: Mutex::new(None),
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
    pub(super) fn checked_candidates(&self, scope: Id) -> Result<Option<Candidates>> {
        if self.records == 0 && self.root.count() == 0 {
            return Ok(Some(BTreeMap::new()));
        }
        let checked = self.checked.lock().map_err(|_| Reject::State)?;
        Ok(checked
            .as_ref()
            .filter(|value| value.root == self.root && value.scope == scope)
            .map(|value| value.candidates.clone()))
    }
    pub(super) fn install_checked_candidates(
        &self,
        scope: Id,
        candidates: Candidates,
    ) -> Result<()> {
        *self.checked.lock().map_err(|_| Reject::State)? = Some(CheckedFold {
            root: self.root.clone(),
            scope,
            candidates,
        });
        Ok(())
    }
    pub(super) fn advance_checked_scope(&self, previous_scope: Id, new_scope: Id) -> Result<()> {
        let mut checked = self.checked.lock().map_err(|_| Reject::State)?;
        if let Some(value) = checked
            .as_mut()
            .filter(|value| value.root == self.root && value.scope == previous_scope)
        {
            value.scope = new_scope;
        } else {
            *checked = None;
        }
        Ok(())
    }
    pub(super) fn records(&self) -> u64 {
        self.records
    }
    pub(super) fn last_height(&self) -> u64 {
        self.last_height
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, key),
        )
    }
    pub(super) fn first(&self, identity: Id) -> Result<Option<FinalizedEvidenceVerdict>> {
        let Some(raw) = self.get(&first_key(identity))? else {
            return Ok(None);
        };
        if raw.len() != 12 {
            return Err(Reject::State);
        }
        let height = u64::from_le_bytes(raw[..8].try_into().map_err(|_| Reject::State)?);
        let ordinal = u32::from_le_bytes(raw[8..].try_into().map_err(|_| Reject::State)?);
        let raw = self
            .get(&row_key(height, ordinal, identity))?
            .ok_or(Reject::State)?;
        let (observed, verdict) = codec::decode_evidence_record(&raw)?;
        if observed.identity != identity
            || observed.finalized_height != height
            || verdict.verdict.disposition == EvidenceDisposition::DuplicateAlreadyRecorded
        {
            return Err(Reject::State);
        }
        Ok(Some(verdict))
    }
    pub(super) fn append(
        &mut self,
        observed: &[ObservedEvidence],
        verdicts: &[FinalizedEvidenceVerdict],
        work: &mut Work,
        rows: &mut u64,
    ) -> Result<()> {
        if observed.is_empty() && verdicts.is_empty() {
            return Ok(());
        }
        if observed.len() != verdicts.len() || observed.len() > MAX_CLAIMS {
            return Err(Reject::Bounds);
        }
        let height = observed[0].finalized_height;
        let mut unique = BTreeSet::new();
        if height <= self.last_height || observed.iter().any(|row| !unique.insert(row.identity)) {
            return Err(Reject::Context);
        }
        let mut next = self.clone();
        for (ordinal, observed) in observed.iter().enumerate() {
            let ordinal = u32::try_from(ordinal).map_err(|_| Reject::Bounds)?;
            *rows = rows.checked_sub(1).ok_or(Reject::Bounds)?;
            if observed.finalized_height != height {
                return Err(Reject::Context);
            }
            let verdict = verdicts
                .iter()
                .find(|row| {
                    row.finalized_height == height && row.verdict.identity == observed.identity
                })
                .ok_or(Reject::State)?;
            work.reads = work.reads.checked_sub(68).ok_or(Reject::Bounds)?;
            if next
                .get(&row_key(height, ordinal, observed.identity))?
                .is_some()
            {
                return Err(Reject::Conflict);
            }
            let first = next.get(&first_key(observed.identity))?;
            if first.is_some()
                != (verdict.verdict.disposition == EvidenceDisposition::DuplicateAlreadyRecorded)
            {
                return Err(Reject::State);
            }
            let mut changes = vec![Change::Put(
                row_key(height, ordinal, observed.identity),
                codec::encode_evidence_record(observed, verdict)?,
            )];
            if first.is_none() {
                changes.push(Change::Put(
                    first_key(observed.identity),
                    [
                        height.to_le_bytes().as_slice(),
                        ordinal.to_le_bytes().as_slice(),
                    ]
                    .concat(),
                ));
                next.identities = next.identities.checked_add(1).ok_or(Reject::Bounds)?;
            }
            let n = changes.len() as u64;
            work.reads = work.reads.checked_sub(102 * n).ok_or(Reject::Bounds)?;
            work.writes = work.writes.checked_sub(68 * n).ok_or(Reject::Bounds)?;
            let budget = Budget {
                changes: changes.len(),
                object_reads: 102 * n,
                object_writes: 68 * n,
                new_bytes: (2 * 1024 * 1024 * n).min(work.new_bytes),
            };
            let next_root = {
                let mut store = next.store.lock().map_err(|_| Reject::State)?;
                logical_publication(&mut store, work, |store| {
                    store.apply(&next.root, &changes, budget)
                })?
            };
            next.root = next_root;
            next.records = next.records.checked_add(1).ok_or(Reject::Bounds)?;
        }
        next.last_height = height;
        next.checked = Mutex::new(None);
        *self = next;
        Ok(())
    }
    pub(super) fn at_height(
        &self,
        height: u64,
    ) -> Result<Vec<(ObservedEvidence, FinalizedEvidenceVerdict)>> {
        let prefix = [&[0], height.to_be_bytes().as_slice()].concat();
        let mut cursor = None;
        let mut rows = Vec::new();
        loop {
            let page = storage(self.store.lock().map_err(|_| Reject::State)?.page(
                &self.root,
                &prefix,
                cursor.as_ref(),
                64,
            ))?;
            for (key, raw) in page.rows {
                let row = codec::decode_evidence_record(&raw)?;
                let ordinal = u32::try_from(rows.len()).map_err(|_| Reject::Bounds)?;
                if key != row_key(height, ordinal, row.0.identity)
                    || row.0.finalized_height != height
                    || rows.len() >= MAX_CLAIMS
                {
                    return Err(Reject::State);
                }
                rows.push(row);
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        Ok(rows)
    }
    /// A single cold traversal verifies row/index cardinality and calls the
    /// owning evidence/clock/authority validation for each exact retained row.
    pub(super) fn audit_visit<F>(&self, mut visit: F) -> Result<()>
    where
        F: FnMut(&ObservedEvidence, &FinalizedEvidenceVerdict) -> Result<()>,
    {
        let mut cursor = None;
        let mut count = 0u64;
        let mut firsts = 0u64;
        let mut last_height = 0;
        let mut ordinal = 0u32;
        loop {
            crate::history_work::checkpoint()?;
            let page = storage(self.store.lock().map_err(|_| Reject::State)?.page(
                &self.root,
                &[0],
                cursor.as_ref(),
                64,
            ))?;
            for (key, raw) in page.rows {
                let (observed, verdict) = codec::decode_evidence_record(&raw)?;
                if observed.finalized_height != last_height {
                    ordinal = 0;
                }
                if key != row_key(observed.finalized_height, ordinal, observed.identity) {
                    return Err(Reject::State);
                }
                let first = self
                    .get(&first_key(observed.identity))?
                    .ok_or(Reject::State)?;
                if first.len() != 12 {
                    return Err(Reject::State);
                }
                let first_ordinal =
                    u32::from_le_bytes(first[8..].try_into().map_err(|_| Reject::State)?);
                let first = u64::from_le_bytes(first[..8].try_into().map_err(|_| Reject::State)?);
                if verdict.verdict.disposition == EvidenceDisposition::DuplicateAlreadyRecorded {
                    if first >= observed.finalized_height {
                        return Err(Reject::State);
                    }
                } else {
                    if first != observed.finalized_height || first_ordinal != ordinal {
                        return Err(Reject::State);
                    }
                    firsts = firsts.checked_add(1).ok_or(Reject::Bounds)?;
                }
                visit(&observed, &verdict)?;
                count = count.checked_add(1).ok_or(Reject::Bounds)?;
                last_height = observed.finalized_height;
                ordinal = ordinal.checked_add(1).ok_or(Reject::Bounds)?;
            }
            cursor = page.next;
            if cursor.is_none() {
                break;
            }
        }
        if count != self.records
            || firsts != self.identities
            || last_height != self.last_height
            || count.checked_add(firsts) != Some(self.root.count())
        {
            return Err(Reject::State);
        }
        Ok(())
    }
}
