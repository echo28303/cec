//! Exact V2 administration history and bounded historical projections. These
//! pages are DATA: owning cold admission replays every signed control before
//! admitting their selected root. Live transitions only extend that root.
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use cec_nam::dpos::admin::{Context, ControlAction};
use std::{
    collections::VecDeque,
    path::Path,
    sync::{Arc, Mutex},
};

pub(super) struct RetainedControls {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    count: u64,
    context: Option<Context>,
    // Process-local facts, never decoded authority. Every clone owns its memo;
    // an append on another fork cannot retag this root's checked prefix.
    checked: Mutex<Option<(Vec<u8>, Option<(u64, u32)>)>>,
}
impl Clone for RetainedControls {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            root: self.root.clone(),
            count: self.count,
            context: self.context,
            checked: Mutex::new(self.checked.lock().ok().and_then(|v| v.clone())),
        }
    }
}
impl PartialEq for RetainedControls {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for RetainedControls {}
fn storage<T>(r: page_store::Result<T>) -> Result<T> {
    r.map_err(|_| Reject::State)
}
fn id_key(tag: u8, id: Id) -> Vec<u8> {
    [&[tag], id.as_slice()].concat()
}
fn coordinate(height: u64, operation: u32) -> Vec<u8> {
    [
        height.to_be_bytes().as_slice(),
        operation.to_be_bytes().as_slice(),
    ]
    .concat()
}
fn history_key(tag: u8, pool: Option<Id>, height: u64, operation: u32) -> Vec<u8> {
    let mut key = vec![tag];
    if let Some(pool) = pool {
        key.extend(pool);
    }
    key.extend(coordinate(height, operation));
    key
}
fn request_key(pool: Id, request: Id) -> Vec<u8> {
    [&[b'R'], pool.as_slice(), request.as_slice()].concat()
}
fn receipt_bytes(id: Id, r: &ControlReceipt) -> Result<Vec<u8>> {
    let mut b = id.to_vec();
    b.extend(r.accepted_height.to_le_bytes());
    b.extend(r.accepted_operation.to_le_bytes());
    b.extend(&r.candidate);
    Ok(b)
}
fn decode_receipt(b: &[u8]) -> Result<(Id, ControlReceipt)> {
    if b.len() < 44 || b.len() > 44 + cec_nam::operation::MAX_CANDIDATE {
        return Err(Reject::Encoding);
    }
    let id = b[..32].try_into().map_err(|_| Reject::Encoding)?;
    let receipt = ControlReceipt {
        accepted_height: u64::from_le_bytes(b[32..40].try_into().map_err(|_| Reject::Encoding)?),
        accepted_operation: u32::from_le_bytes(b[40..44].try_into().map_err(|_| Reject::Encoding)?),
        candidate: b[44..].to_vec(),
    };
    if cec_nam::operation::Candidate::decode(&receipt.candidate)
        .map_err(|_| Reject::Encoding)?
        .identity()
        .map_err(|_| Reject::Encoding)?
        != id
    {
        return Err(Reject::State);
    }
    Ok((id, receipt))
}
impl RetainedControls {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
    ) -> Result<Self> {
        let store = storage(PageStore::open(
            &directory.join("control-records-v2"),
            store_id,
            context,
            "staking-controls-a6-v2",
            Coverage::Sparse,
        ))?;
        let root = store.empty_root();
        let result = Self {
            store: Arc::new(Mutex::new(store)),
            root,
            count: 0,
            context: None,
            checked: Mutex::new(None),
        };
        // Only the actual newly selected empty root has an empty checked chain.
        if result.root.count() != 0 {
            return Err(Reject::State);
        }
        result.mark_checked(None)?;
        Ok(result)
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut b = b"DPCTRV2\0".to_vec();
        b.extend(self.count.to_le_bytes());
        b.push(u8::from(self.context.is_some()));
        if let Some(c) = self.context {
            for id in [
                c.network,
                c.genesis,
                c.configuration,
                c.profile,
                c.state_binding,
            ] {
                b.extend(id);
            }
        }
        b.extend(self.root.encode());
        b
    }
    pub(super) fn select(&self, b: &[u8]) -> Result<Self> {
        if b.len() < 17 || &b[..8] != b"DPCTRV2\0" {
            return Err(Reject::Encoding);
        }
        let count = u64::from_le_bytes(b[8..16].try_into().map_err(|_| Reject::Encoding)?);
        let (context, offset) = match b[16] {
            0 => (None, 17),
            1 if b.len() >= 177 => {
                let ids = b[17..177]
                    .chunks_exact(32)
                    .map(|s| s.try_into().unwrap())
                    .collect::<Vec<Id>>();
                (
                    Some(Context {
                        network: ids[0],
                        genesis: ids[1],
                        configuration: ids[2],
                        profile: ids[3],
                        state_binding: ids[4],
                    }),
                    177,
                )
            }
            _ => return Err(Reject::Encoding),
        };
        let root = storage(Root::decode(&b[offset..]))?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&root, &[0]),
        )?;
        if (count == 0) != context.is_none()
            || (count == 0 && root.count() != 0)
            || root.count() < count.checked_mul(4).ok_or(Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        Ok(Self {
            store: self.store.clone(),
            root,
            count,
            context,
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
    pub(super) fn count(&self) -> u64 {
        self.count
    }
    pub(super) fn checked_summary(&self, height: u64) -> Result<(u64, Id)> {
        let end = self.checked_prefix()?.ok_or(Reject::Context)?;
        if end.is_some_and(|(accepted, _)| accepted > height) {
            return Err(Reject::State);
        }
        Ok((self.count, self.root.commitment()))
    }
    pub(super) fn context(&self) -> Option<Context> {
        self.context
    }
    pub(super) fn checked_prefix(&self) -> Result<Option<Option<(u64, u32)>>> {
        let memo = self.checked.lock().map_err(|_| Reject::State)?;
        Ok(memo
            .as_ref()
            .filter(|(scope, _)| *scope == self.encode())
            .map(|(_, end)| *end))
    }
    pub(super) fn mark_checked(&self, end: Option<(u64, u32)>) -> Result<()> {
        if (self.count == 0) != end.is_none() {
            return Err(Reject::State);
        }
        *self.checked.lock().map_err(|_| Reject::State)? = Some((self.encode(), end));
        Ok(())
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, key),
        )
    }
    fn floor(&self, prefix: &[u8], key: &[u8]) -> Result<Option<Vec<u8>>> {
        let (row, _) = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .floor_bounded(&self.root, key, 258),
        )?;
        Ok(row.filter(|(k, _)| k.starts_with(prefix)).map(|(_, v)| v))
    }
    pub(super) fn receipt(&self, id: Id) -> Result<Option<ControlReceipt>> {
        self.get(&id_key(b'C', id))?
            .map(|b| {
                let (stored, r) = decode_receipt(&b)?;
                if stored != id {
                    return Err(Reject::State);
                }
                Ok(r)
            })
            .transpose()
    }
    pub(super) fn request(&self, pool: Id, request: Id) -> Result<Option<Id>> {
        self.get(&request_key(pool, request))?
            .map(|b| b.as_slice().try_into().map_err(|_| Reject::State))
            .transpose()
    }
    pub(super) fn registry_row(&self, pool: Id, height: u64) -> Result<Option<LiveCandidate>> {
        let prefix = id_key(b'S', pool);
        self.floor(&prefix, &history_key(b'S', Some(pool), height, u32::MAX))?
            .map(|b| {
                let row = codec::decode_live_candidate_record(&b)?;
                if row.origin.pool != pool {
                    return Err(Reject::State);
                }
                Ok(row)
            })
            .transpose()
    }
    pub(super) fn used_key(&self, key: Id, before: Option<(u64, u32)>) -> Result<Option<Id>> {
        self.get(&id_key(b'U', key))?
            .map(|b| {
                if b.len() != 44 {
                    return Err(Reject::State);
                }
                let h = u64::from_be_bytes(b[32..40].try_into().map_err(|_| Reject::State)?);
                let op = u32::from_be_bytes(b[40..].try_into().map_err(|_| Reject::State)?);
                let pool = b[..32].try_into().map_err(|_| Reject::State)?;
                Ok(if before.is_none_or(|p| (h, op) < p) {
                    Some(pool)
                } else {
                    None
                })
            })
            .transpose()
            .map(Option::flatten)
    }
    pub(super) fn consensus(&self, pool: Id, height: u64) -> Result<Option<Id>> {
        let prefix = id_key(b'E', pool);
        self.floor(&prefix, &history_key(b'E', Some(pool), height, u32::MAX))?
            .map(|b| b.as_slice().try_into().map_err(|_| Reject::State))
            .transpose()
    }
    pub(super) fn commission(
        &self,
        pool: Id,
        height: u64,
    ) -> Result<Option<rewards::CommissionChange>> {
        let prefix = id_key(b'M', pool);
        self.floor(&prefix, &history_key(b'M', Some(pool), height, u32::MAX))?
            .map(|b| decode_commission(&b))
            .transpose()
    }
    pub(super) fn enrollment(&self, pool: Id) -> Result<Option<(Id, u64, u32)>> {
        self.get(&id_key(b'F', pool))?
            .map(|b| {
                if b.len() != 44 {
                    return Err(Reject::State);
                }
                Ok((
                    b[..32].try_into().map_err(|_| Reject::State)?,
                    u64::from_be_bytes(b[32..40].try_into().map_err(|_| Reject::State)?),
                    u32::from_be_bytes(b[40..].try_into().map_err(|_| Reject::State)?),
                ))
            })
            .transpose()
    }
    fn changes(id: Id, r: &ControlReceipt, row: &LiveCandidate) -> Result<Vec<Change>> {
        let request = r.request()?;
        let h = r.accepted_height;
        let op = r.accepted_operation;
        let mut changes = vec![
            Change::Put(id_key(b'C', id), receipt_bytes(id, r)?),
            Change::Put(request_key(request.pool, request.request_id), id.to_vec()),
            Change::Put(history_key(b'H', None, h, op), receipt_bytes(id, r)?),
            Change::Put(
                history_key(b'S', Some(request.pool), h, op),
                codec::encode_live_candidate_record(row)?,
            ),
        ];
        let new_key = match &request.action {
            ControlAction::Register { registration, .. } => Some(registration.consensus),
            ControlAction::RotateConsensus { new_key, .. } => Some(*new_key),
            _ => None,
        };
        if let Some(key) = new_key {
            changes.push(Change::Put(
                id_key(b'U', key),
                [request.pool.as_slice(), &coordinate(h, op)].concat(),
            ));
        }
        match request.action {
            ControlAction::RotateConsensus { new_key, .. } => changes.push(Change::Put(
                history_key(b'E', Some(request.pool), row.consensus_effective_height, op),
                new_key.to_vec(),
            )),
            ControlAction::Commission { current, maximum } => {
                let mut b = id.to_vec();
                b.extend(h.to_le_bytes());
                b.extend(row.commission_effective_height.to_le_bytes());
                b.extend(current.to_le_bytes());
                b.extend(maximum.to_le_bytes());
                changes.push(Change::Put(
                    history_key(
                        b'M',
                        Some(request.pool),
                        row.commission_effective_height,
                        op,
                    ),
                    b,
                ));
            }
            ControlAction::FinancialEnroll { financial_key, .. } => changes.push(Change::Put(
                id_key(b'F', request.pool),
                [financial_key.as_slice(), &coordinate(h, op)].concat(),
            )),
            _ => (),
        }
        Ok(changes)
    }
    pub(super) fn put(
        &mut self,
        checked: &cec_nam::dpos::admin::CheckedControl,
        r: &ControlReceipt,
        row: &LiveCandidate,
    ) -> Result<()> {
        let id = checked.candidate_identity();
        let previous = self.checked_prefix()?.ok_or(Reject::Context)?;
        let position = (r.accepted_height, r.accepted_operation);
        if previous.is_some_and(|end| end >= position) {
            return Err(Reject::Conflict);
        }
        let request = r.request()?;
        if &request != checked.request()
            || cec_nam::operation::Candidate::decode(&r.candidate)
                .map_err(|_| Reject::Encoding)?
                .identity()
                .map_err(|_| Reject::Encoding)?
                != id
            || row.origin.pool != request.pool
            || self.context.is_some_and(|c| c != request.context)
        {
            return Err(Reject::Context);
        }
        let changes = Self::changes(id, r, row)?;
        for change in &changes {
            if let Change::Put(key, _) = change {
                if self.get(key)?.is_some() {
                    return Err(Reject::Conflict);
                }
            }
        }
        let count = self.count.checked_add(1).ok_or(Reject::Bounds)?;
        let root = storage(self.store.lock().map_err(|_| Reject::State)?.apply(
            &self.root,
            &changes,
            Budget {
                changes: changes.len(),
                ..Budget::default()
            },
        ))?;
        self.root = root;
        self.count = count;
        self.context = Some(request.context);
        self.mark_checked(Some(position))?;
        Ok(())
    }
    pub(super) fn insertion_rows(id: Id, r: &ControlReceipt, row: &LiveCandidate) -> Result<u64> {
        u64::try_from(Self::changes(id, r, row)?.len()).map_err(|_| Reject::Bounds)
    }
    pub(super) fn verify_indexes(
        &self,
        id: Id,
        r: &ControlReceipt,
        row: &LiveCandidate,
    ) -> Result<u64> {
        let changes = Self::changes(id, r, row)?;
        for change in &changes {
            if let Change::Put(key, value) = change {
                if self.get(key)?.as_ref() != Some(value) {
                    return Err(Reject::State);
                }
            }
        }
        u64::try_from(changes.len()).map_err(|_| Reject::Bounds)
    }
    pub(super) fn verify_counts(&self, count: u64, indexes: u64) -> Result<()> {
        if count != self.count || indexes != self.root.count() {
            return Err(Reject::State);
        }
        Ok(())
    }
    pub(super) fn rows(&self, height: Option<u64>) -> ControlRows {
        self.rows_after(height, None)
    }

    pub(super) fn rows_after(&self, height: Option<u64>, after: Option<(u64, u32)>) -> ControlRows {
        let mut prefix = vec![b'H'];
        if let Some(height) = height {
            prefix.extend(height.to_be_bytes());
        }
        ControlRows {
            store: self.store.clone(),
            root: self.root.clone(),
            prefix,
            after: after.map(|(height, operation)| history_key(b'H', None, height, operation)),
            buffer: VecDeque::new(),
            finished: false,
            scheduled: false,
        }
    }
}
fn decode_commission(b: &[u8]) -> Result<rewards::CommissionChange> {
    if b.len() != 56 {
        return Err(Reject::State);
    }
    let accepted_height = u64::from_le_bytes(b[32..40].try_into().map_err(|_| Reject::State)?);
    let effective_height = u64::from_le_bytes(b[40..48].try_into().map_err(|_| Reject::State)?);
    Ok(rewards::CommissionChange {
        request: b[..32].try_into().map_err(|_| Reject::State)?,
        accepted_height,
        snapshot_height: effective_height.checked_sub(2).ok_or(Reject::State)?,
        effective_height,
        terms: rewards::CommissionTerms {
            current: u32::from_le_bytes(b[48..52].try_into().map_err(|_| Reject::State)?),
            maximum: u32::from_le_bytes(b[52..].try_into().map_err(|_| Reject::State)?),
        },
    })
}
pub(super) struct ControlRows {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    prefix: Vec<u8>,
    after: Option<Vec<u8>>,
    buffer: VecDeque<(Vec<u8>, Vec<u8>)>,
    finished: bool,
    scheduled: bool,
}
impl ControlRows {
    pub(super) fn scheduled(mut self) -> Self {
        self.scheduled = true;
        self
    }
}
impl Iterator for ControlRows {
    type Item = Result<(Id, ControlReceipt)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.buffer.is_empty() && !self.finished {
            if self.scheduled {
                if let Err(e) = crate::history_work::checkpoint() {
                    self.finished = true;
                    return Some(Err(e));
                }
            }
            let page = self
                .store
                .lock()
                .map_err(|_| Reject::State)
                .and_then(|mut s| {
                    storage(s.page_after(&self.root, &self.prefix, self.after.as_deref(), 64))
                });
            match page {
                Ok(page) => {
                    self.finished = page.next.is_none();
                    self.buffer = page.rows.into();
                }
                Err(e) => {
                    self.finished = true;
                    return Some(Err(e));
                }
            }
        }
        self.buffer.pop_front().map(|(key, value)| {
            self.after = Some(key.clone());
            let (id, r) = decode_receipt(&value)?;
            if key != history_key(b'H', None, r.accepted_height, r.accepted_operation) {
                return Err(Reject::State);
            }
            Ok((id, r))
        })
    }
}
