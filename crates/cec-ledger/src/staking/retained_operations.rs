//! V2 completed operation history. The scheduler retains only unfinished rows;
//! completed exact rows and their result/height indexes remain in immutable COW
//! pages. External admission still owns full genesis replay.
use super::monetary_population::{Work, logical_publication};
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use std::{
    collections::VecDeque,
    path::Path,
    sync::{Arc, Mutex},
};
// Derived DATA only, never encoded or used instead of the full durable audit.
// One entry per live pool/role; immutable source roots prevent fork reuse.
#[derive(Clone)]
struct EntryUnits {
    root: Root,
    units: BTreeMap<(Id, u8), u128>,
}
pub(super) struct RetainedOperations {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    config: Config,
    requests: u64,
    entries: u64,
    refunded_entries: u64,
    no_excess: u64,
    moves: u64,
    entry_units: Mutex<Option<EntryUnits>>,
}
impl Clone for RetainedOperations {
    fn clone(&self) -> Self {
        Self {
            store: self.store.clone(),
            root: self.root.clone(),
            config: self.config,
            requests: self.requests,
            entries: self.entries,
            refunded_entries: self.refunded_entries,
            no_excess: self.no_excess,
            moves: self.moves,
            // Forks share immutable pages, not mutable derived cache state.
            entry_units: Mutex::new(self.entry_units.lock().ok().and_then(|v| v.clone())),
        }
    }
}
impl PartialEq for RetainedOperations {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for RetainedOperations {}
fn storage<T>(r: page_store::Result<T>) -> Result<T> {
    r.map_err(|_| Reject::State)
}
fn key(tag: u8, id: Id) -> Vec<u8> {
    [&[tag], id.as_slice()].concat()
}
impl RetainedOperations {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
        config: Config,
    ) -> Result<Self> {
        let store = storage(PageStore::open(
            &directory.join("operation-records-v2"),
            store_id,
            context,
            "staking-completed-operations-a6-v2",
            Coverage::Sparse,
        ))?;
        let root = store.empty_root();
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            entry_units: Mutex::new(Some(EntryUnits {
                root: root.clone(),
                units: BTreeMap::new(),
            })),
            root,
            config,
            requests: 0,
            entries: 0,
            refunded_entries: 0,
            no_excess: 0,
            moves: 0,
        })
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut b = b"DPOPSV2\0".to_vec();
        b.extend(self.requests.to_le_bytes());
        b.extend(self.entries.to_le_bytes());
        b.extend(self.refunded_entries.to_le_bytes());
        b.extend(self.no_excess.to_le_bytes());
        b.extend(self.moves.to_le_bytes());
        b.extend(self.root.encode());
        b
    }
    pub(super) fn select(&self, b: &[u8]) -> Result<Self> {
        if b.len() < 48 || &b[..8] != b"DPOPSV2\0" {
            return Err(Reject::Encoding);
        }
        let requests = u64::from_le_bytes(b[8..16].try_into().map_err(|_| Reject::Encoding)?);
        let entries = u64::from_le_bytes(b[16..24].try_into().map_err(|_| Reject::Encoding)?);
        let refunded_entries =
            u64::from_le_bytes(b[24..32].try_into().map_err(|_| Reject::Encoding)?);
        let no_excess = u64::from_le_bytes(b[32..40].try_into().map_err(|_| Reject::Encoding)?);
        let moves = u64::from_le_bytes(b[40..48].try_into().map_err(|_| Reject::Encoding)?);
        let root = storage(Root::decode(&b[48..]))?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&root, &[0]),
        )?;
        if requests
            .checked_add(entries)
            .and_then(|n| n.checked_mul(3))
            .and_then(|n| n.checked_add(refunded_entries))
            .and_then(|n| n.checked_add(no_excess))
            .and_then(|n| moves.checked_mul(3).and_then(|m| n.checked_add(m)))
            != Some(root.count())
        {
            return Err(Reject::State);
        }
        Ok(Self {
            store: self.store.clone(),
            root,
            config: self.config,
            requests,
            entries,
            refunded_entries,
            no_excess,
            moves,
            // Selecting even the same descriptor is a fresh read boundary.
            entry_units: Mutex::new(None),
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
    pub(super) fn requests(&self) -> u64 {
        self.requests
    }
    pub(super) fn entries(&self) -> u64 {
        self.entries
    }
    fn cached_entry_units(&self) -> Result<Option<EntryUnits>> {
        Ok(self
            .entry_units
            .lock()
            .map_err(|_| Reject::State)?
            .as_ref()
            .filter(|memo| memo.root == self.root)
            .cloned())
    }
    fn add_entry_units(units: &mut BTreeMap<(Id, u8), u128>, r: &entry::EntryRecord) -> Result<()> {
        let Some(quote) = r.result.as_ref().ok_or(Reject::State)?.quote.as_ref() else {
            return Ok(());
        };
        let key = (r.pending.pool, u8::from(r.pending.role == Role::Delegation));
        if !units.contains_key(&key) && units.len() >= MAX_LIVE_POOLS * 2 {
            return Err(Reject::Bounds);
        }
        let total = units.entry(key).or_default();
        *total = total
            .checked_add(u128::from(quote.units.get()))
            .ok_or(Reject::Bounds)?;
        Ok(())
    }
    pub(super) fn effective_entry_units(&self, pool: Id, role: Role) -> Result<u128> {
        let key = (pool, u8::from(role == Role::Delegation));
        if let Some(memo) = self
            .entry_units
            .lock()
            .map_err(|_| Reject::State)?
            .as_ref()
            .filter(|memo| memo.root == self.root)
        {
            return Ok(memo.units.get(&key).copied().unwrap_or(0));
        }
        // Cold/reselected sources read every exact completed entry once.
        // The page cursor is scheduled; a private critical section cannot
        // silently perform this preparation. Full durable audit remains
        // unconditional and independently checks all indexes/history.
        let mut units = BTreeMap::new();
        let mut count = 0u64;
        for row in self.entry_records() {
            let (_, r) = row?;
            Self::add_entry_units(&mut units, &r)?;
            count = count.checked_add(1).ok_or(Reject::Bounds)?;
        }
        if count != self.entries {
            return Err(Reject::State);
        }
        let total = units.get(&key).copied().unwrap_or(0);
        *self.entry_units.lock().map_err(|_| Reject::State)? = Some(EntryUnits {
            root: self.root.clone(),
            units,
        });
        Ok(total)
    }
    fn get(&self, key: &[u8]) -> Result<Option<Vec<u8>>> {
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, key),
        )
    }
    pub(super) fn request(&self, id: Id) -> Result<Option<scheduler::Request>> {
        self.get(&key(b'T', id))?
            .map(|v| {
                let (k, r) =
                    codec::decode_request_record(v.get(8..).ok_or(Reject::Encoding)?, self.config)?;
                if k != id || !(r.finished() || r.realized) {
                    return Err(Reject::State);
                }
                Ok(r)
            })
            .transpose()
    }
    pub(super) fn entry(&self, id: Id) -> Result<Option<entry::EntryRecord>> {
        self.get(&key(b'D', id))?
            .map(|v| {
                let (k, r) = codec::decode_entry_record(&v, self.config)?;
                if k != id || r.result.is_none() {
                    return Err(Reject::State);
                }
                Ok(r)
            })
            .transpose()
    }
    pub(super) fn request_by_result(&self, id: Id) -> Result<Option<scheduler::Request>> {
        self.get(&key(b'L', id))?
            .map(|v| {
                let id: Id = v.as_slice().try_into().map_err(|_| Reject::State)?;
                self.request(id)?.ok_or(Reject::State)
            })
            .transpose()
    }
    pub(super) fn move_source_portion(
        &self,
        id: Id,
    ) -> Result<Option<monetary_state::EconomicPortion>> {
        self.get(&key(b'F', id))?
            .map(|bytes| {
                if bytes.len() != 105 {
                    return Err(Reject::State);
                }
                Ok(monetary_state::EconomicPortion {
                    origin: bytes[..32].try_into().map_err(|_| Reject::State)?,
                    domain: bytes[32..64].try_into().map_err(|_| Reject::State)?,
                    shares: Units::decode(&bytes[64..72])?,
                })
            })
            .transpose()
    }
    pub(super) fn move_source_clearance(
        &self,
        id: Id,
    ) -> Result<Option<redelegation::MoveClearance>> {
        self.get(&key(b'F', id))?
            .map(|bytes| {
                if bytes.len() != 105 || bytes[72] > 1 {
                    return Err(Reject::State);
                }
                let summary = redelegation::MoveClearance {
                    activated: bytes[72] == 1,
                    height: u64::from_le_bytes(
                        bytes[73..81].try_into().map_err(|_| Reject::State)?,
                    ),
                    maturity: u128::from_le_bytes(
                        bytes[81..97].try_into().map_err(|_| Reject::State)?,
                    ),
                    deadline: u64::from_le_bytes(
                        bytes[97..105].try_into().map_err(|_| Reject::State)?,
                    ),
                };
                if !summary.activated && summary != redelegation::MoveClearance::default() {
                    return Err(Reject::State);
                }
                Ok(summary)
            })
            .transpose()
    }
    pub(super) fn request_by_move_residual(
        &self,
        domain: Id,
    ) -> Result<Option<scheduler::Request>> {
        self.get(&key(b'x', domain))?
            .map(|value| {
                let id: Id = value.as_slice().try_into().map_err(|_| Reject::State)?;
                self.request(id)?.ok_or(Reject::State)
            })
            .transpose()
    }
    pub(super) fn requests_settled_at(&self, height: u64) -> Result<Vec<(Id, scheduler::Request)>> {
        let mut result = Vec::new();
        for row in self.rows([&[b's'][..], &height.to_be_bytes()].concat()) {
            if result.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, value) = row?;
            let id: Id = value.as_slice().try_into().map_err(|_| Reject::State)?;
            let r = self.request(id)?.ok_or(Reject::State)?;
            if !matches!(&r.mode,scheduler::RequestMode::Move(m) if m.result.as_ref().is_some_and(|r|r.settled_height==height))
            {
                return Err(Reject::State);
            }
            result.push((id, r));
        }
        Ok(result)
    }
    pub(super) fn entry_by_result(&self, id: Id) -> Result<Option<entry::EntryRecord>> {
        self.get(&key(b'e', id))?
            .map(|v| {
                let id: Id = v.as_slice().try_into().map_err(|_| Reject::State)?;
                self.entry(id)?.ok_or(Reject::State)
            })
            .transpose()
    }
    fn apply(&mut self, changes: &[Change], work: &mut Work) -> Result<()> {
        let memo = self.cached_entry_units()?;
        let n = changes.len() as u64;
        work.reads = work.reads.checked_sub(136 * n).ok_or(Reject::Bounds)?;
        work.writes = work.writes.checked_sub(68 * n).ok_or(Reject::Bounds)?;
        let budget = Budget {
            changes: changes.len(),
            new_bytes: work.new_bytes,
            object_reads: 136 * n,
            object_writes: 68 * n,
        };
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        self.root = logical_publication(&mut store, work, |store| {
            store.apply(&self.root, changes, budget)
        })?;
        *self.entry_units.lock().map_err(|_| Reject::State)? = memo.map(|mut memo| {
            memo.root = self.root.clone();
            memo
        });
        Ok(())
    }
    pub(super) fn put_request(
        &mut self,
        id: Id,
        r: &scheduler::Request,
        archived_height: u64,
        source_portion: Option<monetary_state::EconomicPortion>,
        source_clearance: Option<redelegation::MoveClearance>,
        work: &mut Work,
        rows: &mut u64,
    ) -> Result<()> {
        *rows = rows.checked_sub(1).ok_or(Reject::Bounds)?;
        if !(r.finished() || r.realized) {
            return Err(Reject::Context);
        }
        let old = self.request(id)?;
        let first_archived = match self.get(&key(b'T', id))? {
            Some(v) => u64::from_le_bytes(
                v.get(..8)
                    .ok_or(Reject::Encoding)?
                    .try_into()
                    .map_err(|_| Reject::Encoding)?,
            ),
            None => archived_height,
        };

        if let Some(old) = &old {
            let mut expected = old.clone();
            expected.realized = r.realized;
            if expected != *r || old.realized || !r.realized {
                return Err(Reject::Conflict);
            }
        }
        let result = match &r.mode {
            scheduler::RequestMode::Move(m) => {
                m.result.as_ref().ok_or(Reject::State)?.identity()?
            }
            _ => match &r.result {
                Some(result) => result.identity()?,
                None => digest(b"CEC/DPoS/completed-owner-request/a6-v2", &[&id]),
            },
        };
        if let Some(owner) = self.get(&key(b'L', result))? {
            if owner.as_slice() != id {
                return Err(Reject::Conflict);
            }
        }
        let count = self
            .requests
            .checked_add(u64::from(old.is_none()))
            .ok_or(Reject::Bounds)?;
        let mut changes = vec![
            Change::Put(
                key(b'T', id),
                [
                    first_archived.to_le_bytes().as_slice(),
                    codec::encode_request_record(id, r, self.config)?.as_slice(),
                ]
                .concat(),
            ),
            Change::Put(
                [
                    &[b't'][..],
                    &r.requested_height.to_be_bytes(),
                    id.as_slice(),
                ]
                .concat(),
                id.to_vec(),
            ),
            Change::Put(key(b'L', result), id.to_vec()),
        ];
        let is_move = matches!(r.mode, scheduler::RequestMode::Move(_));
        if let scheduler::RequestMode::Move(m) = &r.mode {
            let lot = m.result.as_ref().ok_or(Reject::State)?;
            let portion = source_portion.ok_or(Reject::State)?;
            let mut fact = portion.origin.to_vec();
            fact.extend(portion.domain);
            fact.extend(portion.shares.encode());
            let clearance = source_clearance.ok_or(Reject::State)?;
            fact.push(u8::from(clearance.activated));
            fact.extend(clearance.height.to_le_bytes());
            fact.extend(clearance.maturity.to_le_bytes());
            fact.extend(clearance.deadline.to_le_bytes());

            if let Some(existing) = self.get(&key(b'F', lot.identity()?))? {
                if existing != fact {
                    return Err(Reject::Conflict);
                }
            }
            changes.push(Change::Put(key(b'F', lot.identity()?), fact));
            changes.push(Change::Put(key(b'x', lot.residual_domain()?), id.to_vec()));
            changes.push(Change::Put(
                [
                    &[b's'][..],
                    &lot.settled_height.to_be_bytes(),
                    id.as_slice(),
                ]
                .concat(),
                id.to_vec(),
            ));
        }
        let moves = self
            .moves
            .checked_add(u64::from(is_move && old.is_none()))
            .ok_or(Reject::Bounds)?;
        let no_excess = r.result.is_none() && !matches!(r.mode, scheduler::RequestMode::Move(_));
        if no_excess {
            changes.push(Change::Put(
                [&[b'n'][..], &first_archived.to_be_bytes(), id.as_slice()].concat(),
                id.to_vec(),
            ));
        }
        let no_excess_count = self
            .no_excess
            .checked_add(u64::from(no_excess && old.is_none()))
            .ok_or(Reject::Bounds)?;
        self.apply(&changes, work)?;
        self.requests = count;
        self.no_excess = no_excess_count;
        self.moves = moves;
        Ok(())
    }
    pub(super) fn put_entry(
        &mut self,
        id: Id,
        r: &entry::EntryRecord,
        work: &mut Work,
        rows: &mut u64,
    ) -> Result<()> {
        *rows = rows.checked_sub(1).ok_or(Reject::Bounds)?;
        let result = r.result.as_ref().ok_or(Reject::Context)?.identity()?;
        let old = self.entry(id)?;
        if let Some(old) = &old {
            let mut expected = old.clone();
            expected.realized_height = r.realized_height;
            expected.refunded_height = r.refunded_height;
            if expected != *r
                || (old.realized_height.is_some() && old.realized_height != r.realized_height)
                || (old.refunded_height.is_some() && old.refunded_height != r.refunded_height)
            {
                return Err(Reject::Conflict);
            }
        }
        if let Some(owner) = self.get(&key(b'e', result))? {
            if owner.as_slice() != id {
                return Err(Reject::Conflict);
            }
        }
        let count = self
            .entries
            .checked_add(u64::from(old.is_none()))
            .ok_or(Reject::Bounds)?;
        let mut changes = vec![
            Change::Put(
                key(b'D', id),
                codec::encode_entry_record(id, r, self.config)?,
            ),
            Change::Put(
                [&[b'd'][..], &r.accepted_height.to_be_bytes(), id.as_slice()].concat(),
                id.to_vec(),
            ),
            Change::Put(key(b'e', result), id.to_vec()),
        ];
        if let Some(h) = r.refunded_height {
            changes.push(Change::Put(
                [&[b'f'][..], &h.to_be_bytes(), id.as_slice()].concat(),
                id.to_vec(),
            ));
        }
        let refunded = self
            .refunded_entries
            .checked_add(u64::from(
                old.as_ref().and_then(|r| r.refunded_height).is_none()
                    && r.refunded_height.is_some(),
            ))
            .ok_or(Reject::Bounds)?;
        let mut memo = self.cached_entry_units()?;
        if old.is_none() {
            if let Some(memo) = &mut memo {
                Self::add_entry_units(&mut memo.units, r)?;
            }
        }
        self.apply(&changes, work)?;
        *self.entry_units.lock().map_err(|_| Reject::State)? = memo.map(|mut memo| {
            memo.root = self.root.clone();
            memo
        });
        self.entries = count;
        self.refunded_entries = refunded;
        Ok(())
    }
    fn rows(&self, prefix: Vec<u8>) -> Rows {
        Rows {
            store: self.store.clone(),
            root: self.root.clone(),
            prefix,
            after: None,
            buffer: VecDeque::new(),
            finished: false,
        }
    }
    pub(super) fn request_records(&self) -> impl Iterator<Item = Result<(Id, scheduler::Request)>> {
        let config = self.config;
        self.rows(vec![b'T']).map(move |row| {
            let (k, v) = row?;
            let (id, r) =
                codec::decode_request_record(v.get(8..).ok_or(Reject::Encoding)?, config)?;
            if k != key(b'T', id) || !(r.finished() || r.realized) {
                return Err(Reject::State);
            }
            Ok((id, r))
        })
    }
    pub(super) fn entry_records(&self) -> impl Iterator<Item = Result<(Id, entry::EntryRecord)>> {
        let config = self.config;
        self.rows(vec![b'D']).map(move |row| {
            let (k, v) = row?;
            let (id, r) = codec::decode_entry_record(&v, config)?;
            if k != key(b'D', id) || r.result.is_none() {
                return Err(Reject::State);
            }
            Ok((id, r))
        })
    }
    pub(super) fn requests_at(&self, h: u64) -> Result<Vec<(Id, scheduler::Request)>> {
        let mut out = Vec::new();
        for row in self.rows([&[b't'][..], &h.to_be_bytes()].concat()) {
            if out.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, v) = row?;
            let id: Id = v.as_slice().try_into().map_err(|_| Reject::State)?;
            let r = self.request(id)?.ok_or(Reject::State)?;
            if r.requested_height != h {
                return Err(Reject::State);
            }
            out.push((id, r));
        }
        Ok(out)
    }
    pub(super) fn entries_at(&self, h: u64) -> Result<Vec<(Id, entry::EntryRecord)>> {
        let mut out = Vec::new();
        for row in self.rows([&[b'd'][..], &h.to_be_bytes()].concat()) {
            if out.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, v) = row?;
            let id: Id = v.as_slice().try_into().map_err(|_| Reject::State)?;
            let r = self.entry(id)?.ok_or(Reject::State)?;
            if r.accepted_height != h {
                return Err(Reject::State);
            }
            out.push((id, r));
        }
        Ok(out)
    }
    pub(super) fn entry_refunds_at(&self, h: u64) -> Result<Vec<(Id, entry::EntryRecord)>> {
        let mut out = Vec::new();
        for row in self.rows([&[b'f'][..], &h.to_be_bytes()].concat()) {
            if out.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, v) = row?;
            let id: Id = v.as_slice().try_into().map_err(|_| Reject::State)?;
            let r = self.entry(id)?.ok_or(Reject::State)?;
            if r.refunded_height != Some(h) {
                return Err(Reject::State);
            }
            out.push((id, r));
        }
        Ok(out)
    }
    pub(super) fn no_excess_retired_at(&self, h: u64) -> Result<Vec<Id>> {
        let mut ids = Vec::new();
        for row in self.rows([&[b'n'][..], &h.to_be_bytes()].concat()) {
            if ids.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, value) = row?;
            let id: Id = value.as_slice().try_into().map_err(|_| Reject::State)?;
            let bytes = self.get(&key(b'T', id))?.ok_or(Reject::State)?;
            if bytes.get(..8) != Some(h.to_le_bytes().as_slice()) {
                return Err(Reject::State);
            }
            ids.push(id);
        }
        Ok(ids)
    }
    pub(super) fn audit(&self) -> Result<()> {
        let mut requests = 0u64;
        let mut no_excess = 0u64;
        let mut moves = 0u64;
        for row in self.request_records() {
            let (id, r) = row?;
            let result = match &r.mode {
                scheduler::RequestMode::Move(m) => {
                    m.result.as_ref().ok_or(Reject::State)?.identity()?
                }
                _ => match &r.result {
                    Some(result) => result.identity()?,
                    None => digest(b"CEC/DPoS/completed-owner-request/a6-v2", &[&id]),
                },
            };
            if self.get(&key(b'L', result))?.as_deref() != Some(id.as_slice())
                || self
                    .get(
                        &[
                            &[b't'][..],
                            &r.requested_height.to_be_bytes(),
                            id.as_slice(),
                        ]
                        .concat(),
                    )?
                    .as_deref()
                    != Some(id.as_slice())
            {
                return Err(Reject::State);
            }
            if let scheduler::RequestMode::Move(m) = &r.mode {
                let lot = m.result.as_ref().ok_or(Reject::State)?;
                if self.move_source_portion(lot.identity()?)?.is_none()
                    || self.move_source_clearance(lot.identity()?)?.is_none()
                {
                    return Err(Reject::State);
                }
                if self.get(&key(b'x', lot.residual_domain()?))?.as_deref() != Some(id.as_slice())
                    || self
                        .get(
                            &[
                                &[b's'][..],
                                &lot.settled_height.to_be_bytes(),
                                id.as_slice(),
                            ]
                            .concat(),
                        )?
                        .as_deref()
                        != Some(id.as_slice())
                {
                    return Err(Reject::State);
                }
                moves = moves.checked_add(1).ok_or(Reject::Bounds)?;
            }
            if r.result.is_none() && !matches!(r.mode, scheduler::RequestMode::Move(_)) {
                let bytes = self.get(&key(b'T', id))?.ok_or(Reject::State)?;
                let h = u64::from_le_bytes(
                    bytes
                        .get(..8)
                        .ok_or(Reject::Encoding)?
                        .try_into()
                        .map_err(|_| Reject::Encoding)?,
                );
                if h < r.requested_height
                    || self
                        .get(&[&[b'n'][..], &h.to_be_bytes(), id.as_slice()].concat())?
                        .as_deref()
                        != Some(id.as_slice())
                {
                    return Err(Reject::State);
                }
                no_excess = no_excess.checked_add(1).ok_or(Reject::Bounds)?;
            }
            requests = requests.checked_add(1).ok_or(Reject::Bounds)?;
        }
        let mut entries = 0u64;
        let mut refunded = 0u64;
        let mut entry_units = BTreeMap::new();
        for row in self.entry_records() {
            let (id, r) = row?;
            Self::add_entry_units(&mut entry_units, &r)?;
            let result = r.result.as_ref().ok_or(Reject::State)?.identity()?;
            if self.get(&key(b'e', result))?.as_deref() != Some(id.as_slice())
                || self
                    .get(&[&[b'd'][..], &r.accepted_height.to_be_bytes(), id.as_slice()].concat())?
                    .as_deref()
                    != Some(id.as_slice())
            {
                return Err(Reject::State);
            }
            if let Some(h) = r.refunded_height {
                if self
                    .get(&[&[b'f'][..], &h.to_be_bytes(), id.as_slice()].concat())?
                    .as_deref()
                    != Some(id.as_slice())
                {
                    return Err(Reject::State);
                }
                refunded = refunded.checked_add(1).ok_or(Reject::Bounds)?;
            }
            entries = entries.checked_add(1).ok_or(Reject::Bounds)?;
        }
        if requests != self.requests || entries != self.entries || refunded != self.refunded_entries
        {
            return Err(Reject::State);
        }
        for (tag, count) in [
            (b'L', requests),
            (b't', requests),
            (b'e', entries),
            (b'd', entries),
            (b'f', refunded),
            (b'n', no_excess),
            (b'x', moves),
            (b's', moves),
            (b'F', moves),
        ] {
            let mut n = 0u64;
            for row in self.rows(vec![tag]) {
                row?;
                n = n.checked_add(1).ok_or(Reject::Bounds)?;
            }
            if n != count {
                return Err(Reject::State);
            }
        }
        *self.entry_units.lock().map_err(|_| Reject::State)? = Some(EntryUnits {
            root: self.root.clone(),
            units: entry_units,
        });
        Ok(())
    }
}
struct Rows {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    prefix: Vec<u8>,
    after: Option<Vec<u8>>,
    buffer: VecDeque<(Vec<u8>, Vec<u8>)>,
    finished: bool,
}
impl Iterator for Rows {
    type Item = Result<(Vec<u8>, Vec<u8>)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.buffer.is_empty() && !self.finished {
            if let Err(error) = crate::history_work::checkpoint() {
                self.finished = true;
                return Some(Err(error));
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
        self.buffer.pop_front().map(|(k, v)| {
            self.after = Some(k.clone());
            Ok((k, v))
        })
    }
}

/// Derived replay scratch only. A paged root starts empty for each genuine
/// genesis traversal and is never imported, encoded or used as ledger authority.
pub(super) enum ReplayAssignments {
    Legacy(BTreeMap<Id, u64>),
    Paged {
        store: Arc<Mutex<PageStore>>,
        root: Root,
        tag: u8,
    },
}
impl ReplayAssignments {
    pub(super) fn legacy() -> Self {
        Self::Legacy(BTreeMap::new())
    }
    pub(super) fn get(&self, id: Id) -> Result<Option<u64>> {
        match self {
            Self::Legacy(rows) => Ok(rows.get(&id).copied()),
            Self::Paged { store, root, tag } => storage(
                store
                    .lock()
                    .map_err(|_| Reject::State)?
                    .get(root, &key(*tag, id)),
            )?
            .map(|v| {
                v.as_slice()
                    .try_into()
                    .map(u64::from_le_bytes)
                    .map_err(|_| Reject::State)
            })
            .transpose(),
        }
    }
    pub(super) fn insert(&mut self, id: Id, height: u64) -> Result<()> {
        if self.get(id)?.is_some() {
            return Err(Reject::State);
        }
        match self {
            Self::Legacy(rows) => {
                rows.insert(id, height);
                Ok(())
            }
            Self::Paged { store, root, tag } => {
                *root = storage(store.lock().map_err(|_| Reject::State)?.apply(
                    root,
                    &[Change::Put(key(*tag, id), height.to_le_bytes().to_vec())],
                    Budget::default(),
                ))?;
                Ok(())
            }
        }
    }
}
impl RetainedOperations {
    pub(super) fn replay_assignments(&self, entry: bool) -> Result<ReplayAssignments> {
        let root = self.store.lock().map_err(|_| Reject::State)?.empty_root();
        Ok(ReplayAssignments::Paged {
            store: self.store.clone(),
            root,
            tag: if entry { b'b' } else { b'a' },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Directory(std::path::PathBuf);
    impl Directory {
        fn new() -> Self {
            let path = std::env::temp_dir().join(format!(
                "cec-completed-operation-pages-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(path)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn config() -> Config {
        Config {
            initial_height: 1,
            protocol_minimum: 1,
            trust_seconds: TRUST_SECONDS,
            evidence_seconds: EVIDENCE_SECONDS,
            unbonding_seconds: UNBONDING_SECONDS,
            local_profile: cec_core::pndr_dpos_b10_a6_binding::owner_frontier_profile(),
        }
    }
    fn archive(directory: &Directory) -> RetainedOperations {
        RetainedOperations::open(
            &directory.0,
            [1; 32],
            crate::page_store::Context {
                network: [2; 32],
                config: [3; 32],
                genesis: [4; 32],
                profile: config().local_profile,
            },
            config(),
        )
        .unwrap()
    }
    fn id(n: u64) -> Id {
        let mut id = [9; 32];
        id[..8].copy_from_slice(&n.to_le_bytes());
        id
    }
    fn row(n: u64) -> scheduler::Request {
        let request = id(n);
        let height = 1 + (n - 1) / 32;
        let units = Units::new(1000).unwrap();
        let pending = Metadata {
            pool: [7; 32],
            role: Role::Delegation,
            class: Class::Reserved,
            units: units.into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: request,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![cec_nam::dpos::Exposure::new([8; 32], units)],
        };
        let mut row = scheduler::Request {
            mode: scheduler::RequestMode::Fixed,
            statement: id(n + 10000),
            pending,
            requested_height: height,
            requested_seconds: height * 12,
            effective_height: Some(height + 1),
            result: None,
            realized: false,
        };
        row.result = Some(
            scheduler::exit_result(
                request,
                &row,
                Pool::new(Units::new(10000).unwrap(), Units::new(10000).unwrap()).unwrap(),
                height + 1,
                (height + 1) * 12,
                0,
                [6; 32],
                config(),
                None,
            )
            .unwrap()
            .2,
        );
        row
    }
    // Syntactic exact-row storage coverage only. These rows do not claim native
    // Request admission, opaque proofs, signing, or4097 economic exits.
    #[test]
    fn completed_operations_past4096_exact_records_cold_points_and_refusals() {
        let dir = Directory::new();
        let mut pages = archive(&dir);
        let mut work = Work {
            reads: u64::MAX,
            writes: u64::MAX,
            new_bytes: u64::MAX,
        };
        let mut rows = u64::MAX;
        for n in 1..=4097 {
            let r = row(n);
            pages
                .put_request(
                    id(n),
                    &r,
                    r.effective_height.unwrap(),
                    None,
                    None,
                    &mut work,
                    &mut rows,
                )
                .unwrap();
        }
        assert_eq!(pages.requests(), 4097);
        assert!(pages.request(id(1)).unwrap() == Some(row(1)));
        assert!(pages.request(id(4097)).unwrap() == Some(row(4097)));
        assert!(std::mem::size_of::<RetainedOperations>() < 1024);
        let encoded = pages.encode();
        let mut cold = archive(&dir).select(&encoded).unwrap();
        assert_eq!(cold.requests(), 4097);
        assert!(cold.request(id(4097)).unwrap() == Some(row(4097)));
        assert_eq!(cold.requests_at(129).unwrap().len(), 1);
        let old = cold.encode();
        let original = row(1);
        assert_eq!(
            cold.put_request(id(1), &original, 2, None, None, &mut work, &mut rows),
            Err(Reject::Conflict)
        );
        assert_eq!(cold.encode(), old);
        let mut changed = original.clone();
        changed.realized = true;
        cold.put_request(id(1), &changed, 2, None, None, &mut work, &mut rows)
            .unwrap();
        assert!(cold.request(id(1)).unwrap() == Some(changed));
        assert_eq!(cold.requests(), 4097);
        let mut bad = encoded;
        bad[8..16].copy_from_slice(&4098u64.to_le_bytes());
        assert!(cold.select(&bad).is_err());
        cold.set_publication_budget(Some(Arc::new(|_, _| Err(()))))
            .unwrap();
        let before = cold.encode();
        let r = row(4098);
        assert!(
            cold.put_request(id(4098), &r, 130, None, None, &mut work, &mut rows)
                .is_err()
        );
        assert_eq!(cold.encode(), before);
    }
    fn entered(n: u64, role: Role, units: u64) -> entry::EntryRecord {
        let source = id(n);
        let pending = Metadata {
            pool: [7; 32],
            role,
            class: Class::PendingEntry,
            units: Units::new(units).unwrap().into(),
            effective_height: 1,
            maturity_seconds: 0,
            reservation: source,
            target_lineage: [0; 32],
            move_lineage: [0; 32],
            exposures: vec![cec_nam::dpos::Exposure::new(
                source,
                Units::new(units).unwrap(),
            )],
        };
        let mut record = entry::EntryRecord {
            statement: id(n + 10000),
            pending,
            accepted_height: 1,
            accepted_operation: 0,
            effective_height: Some(7),
            result: None,
            realized_height: None,
            refunded_height: None,
        };
        record.result = Some(entry::make_result(
            source,
            &record,
            7,
            84,
            0,
            [6; 32],
            Some(entry::EntryQuote {
                backing: Units::ZERO,
                supply: Units::ZERO,
                units: Units::new(units).unwrap(),
                cost: Units::new(units).unwrap(),
                residual: Units::ZERO,
            }),
        ));
        record
    }
    #[test]
    fn archived_entry_units_exact_forks_reopen_invalidation_and_refusals() {
        // Exact-row storage DATA; the owning State activation is covered by the
        // retained-family regression. No native funding/proof claim is made here.
        let directory = Directory::new();
        let mut pages = archive(&directory);
        let mut work = Work {
            reads: u64::MAX,
            writes: u64::MAX,
            new_bytes: u64::MAX,
        };
        let mut rows = u64::MAX;
        let empty = pages.encode();
        let r = entered(1, Role::SelfBond, 4096);
        pages.put_entry(id(1), &r, &mut work, &mut rows).unwrap();
        assert_eq!(
            pages.effective_entry_units([7; 32], Role::SelfBond),
            Ok(4096)
        );
        assert_eq!(
            pages.effective_entry_units([7; 32], Role::Delegation),
            Ok(0)
        );
        assert_eq!(pages.effective_entry_units([8; 32], Role::SelfBond), Ok(0));
        let original = pages.encode();
        let mut fork = pages.clone();
        let other = entered(2, Role::SelfBond, 8192);
        fork.put_entry(id(2), &other, &mut work, &mut rows).unwrap();
        assert_eq!(
            fork.effective_entry_units([7; 32], Role::SelfBond),
            Ok(12288)
        );
        assert_eq!(
            pages.effective_entry_units([7; 32], Role::SelfBond),
            Ok(4096)
        );
        // Even deliberately crossed in-memory DATA must fail the exact-root
        // match and independently rebuild B, never borrow A's aggregate.
        *fork.entry_units.lock().unwrap() = pages.entry_units.lock().unwrap().clone();
        assert_eq!(
            fork.effective_entry_units([7; 32], Role::SelfBond),
            Ok(12288)
        );
        let request = row(20);
        pages
            .put_request(id(20), &request, 2, None, None, &mut work, &mut rows)
            .unwrap();
        let realized = {
            let mut r = r.clone();
            r.realized_height = Some(8);
            r
        };
        pages
            .put_entry(id(1), &realized, &mut work, &mut rows)
            .unwrap();
        {
            let _critical = crate::history_work::critical_section();
            assert_eq!(
                pages.effective_entry_units([7; 32], Role::SelfBond),
                Ok(4096)
            );
            // A memo never substitutes for the separate full durable audit.
            assert_eq!(pages.audit(), Err(Reject::State));
        }
        pages.audit().unwrap();
        let cold = archive(&directory).select(&original).unwrap();
        assert!(cold.entry_units.lock().unwrap().is_none());
        {
            let _critical = crate::history_work::critical_section();
            assert_eq!(
                cold.effective_entry_units([7; 32], Role::SelfBond),
                Err(Reject::State)
            );
        }
        cold.audit().unwrap();
        assert_eq!(
            cold.effective_entry_units([7; 32], Role::SelfBond),
            Ok(4096)
        );
        assert_eq!(cold.encode(), original);
        assert_eq!(
            cold.select(&empty)
                .unwrap()
                .effective_entry_units([7; 32], Role::SelfBond),
            Ok(0)
        );
        let reselection = cold.select(&original).unwrap();
        assert!(reselection.entry_units.lock().unwrap().is_none());
        assert!(cold.entry_units.lock().unwrap().is_some());
        // An owning failed update preserves both exact archive bytes and fold.
        let before = pages.encode();
        let mut wrong = realized.clone();
        wrong.result.as_mut().unwrap().quote.as_mut().unwrap().units = Units::new(8192).unwrap();
        assert_eq!(
            pages.put_entry(id(1), &wrong, &mut work, &mut rows),
            Err(Reject::Conflict)
        );
        let mut none = Work {
            reads: 0,
            writes: 0,
            new_bytes: 0,
        };
        assert_eq!(
            pages.put_entry(id(2), &other, &mut none, &mut rows),
            Err(Reject::Bounds)
        );
        assert_eq!(pages.encode(), before);
        assert_eq!(
            pages.effective_entry_units([7; 32], Role::SelfBond),
            Ok(4096)
        );
        // A complete-looking descriptor with a missing source row cannot
        // install an aggregate, even if injected with an old cache beforehand.
        let mut broken = cold.clone();
        let changes = [
            Change::Delete(key(b'D', id(1))),
            Change::Put(vec![b'?'], vec![0]),
        ];
        let mut store = broken.store.lock().unwrap();
        broken.root = store
            .apply(
                &broken.root,
                &changes,
                Budget {
                    changes: 2,
                    new_bytes: u64::MAX,
                    object_reads: u64::MAX,
                    object_writes: u64::MAX,
                },
            )
            .unwrap();
        drop(store);
        let broken = broken.select(&broken.encode()).unwrap();
        assert_eq!(
            broken.effective_entry_units([7; 32], Role::SelfBond),
            Err(Reject::State)
        );
        assert!(broken.entry_units.lock().unwrap().is_none());
        assert_eq!(broken.audit(), Err(Reject::State));
    }
    #[test]
    fn completed_operation_shared_work_refuses_before_publication() {
        let dir = Directory::new();
        let mut pages = archive(&dir);
        let mut work = Work {
            reads: 0,
            writes: 0,
            new_bytes: 0,
        };
        let mut rows = 1;
        let before = pages.encode();
        let r = row(1);
        assert_eq!(
            pages.put_request(id(1), &r, 2, None, None, &mut work, &mut rows),
            Err(Reject::Bounds)
        );
        assert_eq!(pages.encode(), before);
    }
}
