//! Canonical monetary base records and active secondary indexes. Roots/decoded
//! rows remain DATA until the owning native replay joins them. Values are base
//! anchors, not eagerly refreshed current Hamilton valuations.
use super::{
    monetary::{Branch, BranchKind, Origin, OriginKind},
    monetary_population::{Work, logical_publication},
    *,
};
use crate::page_store::{self, Budget, Change, PageStore, Root};
use cec_core::wire::Reader;
use std::sync::{Arc, Mutex};
#[path = "monetary_records_debits.rs"]
mod debits;
#[path = "monetary_records_lineage.rs"]
mod lineage;
pub(super) use debits::DebitRecords;
const MAGIC: &[u8; 8] = b"CECMONR1";
const PAGED_MAGIC: &[u8; 8] = b"CECMONR2";
const POINT_READS: u64 = 34;
const POINT_WRITES: u64 = 68;
const POINT_BYTES: u64 = 2 * 1024 * 1024;
pub(super) type SharedStore = Arc<Mutex<PageStore>>;
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct BranchAnchor {
    pub branch: Branch,
    pub valuation_generation: u64,
    pub paged: bool,
}
#[derive(Clone, Copy)]
pub(super) enum Scope {
    PoolOriginDomainKind {
        pool: Id,
        origin: Id,
        domain: Id,
        kind: BranchKind,
    },
    PoolKind {
        pool: Id,
        kind: BranchKind,
    },
    Origin(Id),
    PoolDomainKind {
        pool: Id,
        domain: Id,
        kind: BranchKind,
    },
}
#[derive(Clone)]
pub(super) struct Records {
    store: SharedStore,
    scope: Id,
    root: Root,
    paged: bool,
}
impl PartialEq for Records {
    fn eq(&self, other: &Self) -> bool {
        self.scope == other.scope && self.root == other.root && self.paged == other.paged
    }
}
impl Eq for Records {}
pub(super) struct RecordCursor {
    inner: page_store::Cursor,
}
pub(super) struct RecordPage {
    pub rows: Vec<(Id, BranchAnchor)>,
    pub next: Option<RecordCursor>,
}
fn storage<T>(result: page_store::Result<T>) -> Result<T> {
    result.map_err(|e| match e {
        page_store::Error::Bounds | page_store::Error::Budget => Reject::Bounds,
        page_store::Error::Context | page_store::Error::Cursor => Reject::Context,
        _ => Reject::State,
    })
}
fn read_work(work: &mut Work, n: u64) -> Result<()> {
    work.reads = work.reads.checked_sub(n).ok_or(Reject::Bounds)?;
    Ok(())
}
fn edit_work(work: &mut Work, n: u64) -> Result<Budget> {
    let reads = (POINT_READS + POINT_WRITES)
        .checked_mul(n)
        .ok_or(Reject::Bounds)?;
    let writes = POINT_WRITES.checked_mul(n).ok_or(Reject::Bounds)?;
    let bytes = POINT_BYTES.checked_mul(n).ok_or(Reject::Bounds)?;
    let next = Work {
        reads: work.reads.checked_sub(reads).ok_or(Reject::Bounds)?,
        writes: work.writes.checked_sub(writes).ok_or(Reject::Bounds)?,
        new_bytes: work.new_bytes,
    };
    *work = next;
    Ok(Budget {
        changes: n as usize,
        new_bytes: bytes.min(work.new_bytes),
        object_reads: reads,
        object_writes: writes,
    })
}
fn kind(kind: BranchKind) -> u8 {
    match kind {
        BranchKind::Bonded(Role::SelfBond) => 1,
        BranchKind::Bonded(Role::Delegation) => 2,
        BranchKind::Pending => 3,
        BranchKind::Held => 4,
        BranchKind::Reserve => 5,
        BranchKind::Paid => 6,
        BranchKind::Terminal => 7,
    }
}
fn decode_kind(n: u8) -> Result<BranchKind> {
    Ok(match n {
        1 => BranchKind::Bonded(Role::SelfBond),
        2 => BranchKind::Bonded(Role::Delegation),
        3 => BranchKind::Pending,
        4 => BranchKind::Held,
        5 => BranchKind::Reserve,
        6 => BranchKind::Paid,
        7 => BranchKind::Terminal,
        _ => return Err(Reject::Encoding),
    })
}
fn active(b: &Branch) -> bool {
    !matches!(b.kind, BranchKind::Paid | BranchKind::Terminal)
}
fn origin_bytes(origin: &Origin) -> Vec<u8> {
    let mut b = vec![match origin.kind {
        OriginKind::Genesis => 1,
        OriginKind::Funding => 2,
        OriginKind::Commission => 3,
    }];
    b.extend(origin.accepted_height.to_le_bytes());
    b
}
fn decode_origin(b: &[u8]) -> Result<Origin> {
    if b.len() != 9 {
        return Err(Reject::Encoding);
    }
    Ok(Origin {
        kind: match b[0] {
            1 => OriginKind::Genesis,
            2 => OriginKind::Funding,
            3 => OriginKind::Commission,
            _ => return Err(Reject::Encoding),
        },
        accepted_height: u64::from_le_bytes(b[1..].try_into().map_err(|_| Reject::Encoding)?),
    })
}
fn branch_bytes(anchor: &BranchAnchor, paged_format: bool) -> Result<Vec<u8>> {
    let row = &anchor.branch;
    let mut b = vec![u8::from(row.parent.is_some())];
    if let Some(parent) = row.parent {
        b.extend(parent);
    }
    for id in [row.domain, row.origin, row.pool] {
        b.extend(id);
    }
    b.push(kind(row.kind));
    for n in [
        row.shares,
        row.economic_shares,
        row.lag_reward_weight,
        row.assets,
    ] {
        b.extend(n.encode());
    }
    b.extend(anchor.valuation_generation.to_le_bytes());
    if paged_format {
        b.push(u8::from(anchor.paged));
    } else if anchor.paged {
        return Err(Reject::Context);
    }
    Ok(b)
}
fn decode_branch(raw: &[u8], paged_format: bool) -> Result<BranchAnchor> {
    let mut r = Reader::new(raw, 170 + usize::from(paged_format)).map_err(|_| Reject::Encoding)?;
    let parent = match r.u8().map_err(|_| Reject::Encoding)? {
        0 => None,
        1 => Some(r.fixed().map_err(|_| Reject::Encoding)?),
        _ => return Err(Reject::Encoding),
    };
    let domain = r.fixed().map_err(|_| Reject::Encoding)?;
    let origin = r.fixed().map_err(|_| Reject::Encoding)?;
    let pool = r.fixed().map_err(|_| Reject::Encoding)?;
    let kind = decode_kind(r.u8().map_err(|_| Reject::Encoding)?)?;
    let shares = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let economic_shares = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let lag_reward_weight = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let assets = Units::decode(r.take(8).map_err(|_| Reject::Encoding)?)?;
    let valuation_generation = r.u64().map_err(|_| Reject::Encoding)?;
    let paged = if paged_format {
        match r.u8().map_err(|_| Reject::Encoding)? {
            0 => false,
            1 => true,
            _ => return Err(Reject::Encoding),
        }
    } else {
        false
    };
    r.finish().map_err(|_| Reject::Encoding)?;
    if paged
        && !matches!(
            kind,
            BranchKind::Bonded(Role::SelfBond)
                | BranchKind::Held
                | BranchKind::Paid
                | BranchKind::Terminal
        )
    {
        return Err(Reject::Context);
    }
    Ok(BranchAnchor {
        branch: Branch {
            parent,
            domain,
            origin,
            pool,
            kind,
            shares,
            economic_shares,
            lag_reward_weight,
            assets,
        },
        valuation_generation,
        paged,
    })
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PagedExit {
    pub pool: Id,
    pub domain: Id,
    pub selection: Id,
    pub origins: u64,
    pub held: Units,
    /// 1 = accepted reservation, 2 = effective Held, 3 = paid.
    pub phase: u8,
}
impl PagedExit {
    fn encode(&self) -> Vec<u8> {
        let mut raw = Vec::new();
        for id in [self.pool, self.domain, self.selection] {
            raw.extend(id);
        }
        raw.extend(self.origins.to_le_bytes());
        raw.extend(self.held.encode());
        raw.push(self.phase);
        raw
    }
    fn decode(raw: &[u8], pool: Id, domain: Id) -> Result<Self> {
        if raw.len() != 113 {
            return Err(Reject::Encoding);
        }
        let value = Self {
            pool: raw[..32].try_into().map_err(|_| Reject::Encoding)?,
            domain: raw[32..64].try_into().map_err(|_| Reject::Encoding)?,
            selection: raw[64..96].try_into().map_err(|_| Reject::Encoding)?,
            origins: u64::from_le_bytes(raw[96..104].try_into().map_err(|_| Reject::Encoding)?),
            held: Units::decode(&raw[104..112])?,
            phase: raw[112],
        };
        if value.pool != pool
            || value.domain != domain
            || value.domain == [0; 32]
            || value.selection == [0; 32]
            || value.origins == 0
            || !matches!(value.phase, 1..=3)
            || (value.phase != 2 && value.held != Units::ZERO)
        {
            return Err(Reject::State);
        }
        Ok(value)
    }
}
impl Records {
    pub(super) fn empty(store: SharedStore, scope: Id) -> Result<Self> {
        let root = store.lock().map_err(|_| Reject::State)?.empty_root();
        Ok(Self {
            store,
            scope,
            root,
            paged: false,
        })
    }
    pub(super) fn empty_paged(store: SharedStore, scope: Id) -> Result<Self> {
        let mut records = Self::empty(store, scope)?;
        records.paged = true;
        Ok(records)
    }
    pub(super) fn paged_format(&self) -> bool {
        self.paged
    }
    pub(super) fn generation(&self) -> u64 {
        self.root.generation()
    }
    pub(super) fn encode(&self) -> Result<Vec<u8>> {
        let root = self.root.encode();
        if root.len() > 4096 {
            return Err(Reject::Bounds);
        }
        let mut b = if self.paged { PAGED_MAGIC } else { MAGIC }.to_vec();
        b.extend(self.scope);
        b.extend((root.len() as u32).to_le_bytes());
        b.extend(root);
        Ok(b)
    }
    pub(super) fn decode_data(store: SharedStore, raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw, 4140).map_err(|_| Reject::Encoding)?;
        let magic = r.take(8).map_err(|_| Reject::Encoding)?;
        let paged = if magic == MAGIC {
            false
        } else if magic == PAGED_MAGIC {
            true
        } else {
            return Err(Reject::Encoding);
        };
        let scope = r.fixed().map_err(|_| Reject::Encoding)?;
        let root = storage(Root::decode(r.bytes(4096).map_err(|_| Reject::Encoding)?))?;
        r.finish().map_err(|_| Reject::Encoding)?;
        let result = Self {
            store,
            scope,
            root,
            paged,
        };
        // Context/namespace checks only, no trusted flag or external audit claim.
        storage(
            result
                .store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&result.root, &result.key(0, [0; 32])),
        )?;
        Ok(result)
    }
    fn key(&self, tag: u8, id: Id) -> Vec<u8> {
        let mut k = vec![tag];
        k.extend(self.scope);
        k.extend(id);
        k
    }
    fn prefix(&self, scope: Scope) -> Vec<u8> {
        let mut parts = Vec::new();
        match scope {
            Scope::PoolOriginDomainKind {
                pool,
                origin,
                domain,
                kind: k,
            } => {
                parts.push(1);
                parts.extend(pool);
                parts.extend(origin);
                parts.extend(domain);
                parts.push(kind(k));
            }
            Scope::PoolKind { pool, kind: k } => {
                parts.push(2);
                parts.extend(pool);
                parts.push(kind(k));
            }
            Scope::Origin(id) => {
                parts.push(3);
                parts.extend(id);
            }
            Scope::PoolDomainKind {
                pool,
                domain,
                kind: k,
            } => {
                parts.push(4);
                parts.extend(pool);
                parts.extend(domain);
                parts.push(kind(k));
            }
        }
        let mut prefix = vec![2];
        prefix.extend(digest(
            b"CEC/DPoS/monetary-active-index/v1",
            &[&self.scope, &parts],
        ));
        prefix
    }
    fn index_keys(&self, id: Id, anchor: &BranchAnchor) -> BTreeSet<Vec<u8>> {
        let b = &anchor.branch;
        if !active(b) {
            return BTreeSet::new();
        }
        let mut scopes = vec![
            Scope::PoolOriginDomainKind {
                pool: b.pool,
                origin: b.origin,
                domain: b.domain,
                kind: b.kind,
            },
            Scope::PoolKind {
                pool: b.pool,
                kind: b.kind,
            },
            Scope::Origin(b.origin),
        ];
        if anchor.paged {
            scopes.push(Scope::PoolDomainKind {
                pool: b.pool,
                domain: b.domain,
                kind: b.kind,
            });
        }
        scopes
            .into_iter()
            .map(|scope| {
                let mut key = self.prefix(scope);
                key.extend(id);
                key
            })
            .collect()
    }
    pub(super) fn origin(&self, id: Id, work: &mut Work) -> Result<Option<Origin>> {
        read_work(work, POINT_READS)?;
        let raw = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &self.key(0, id)),
        )?;
        raw.as_deref().map(decode_origin).transpose()
    }
    pub(super) fn branch(&self, id: Id, work: &mut Work) -> Result<Option<BranchAnchor>> {
        read_work(work, POINT_READS)?;
        let raw = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &self.key(1, id)),
        )?;
        raw.as_deref()
            .map(|raw| decode_branch(raw, self.paged))
            .transpose()
    }
    pub(super) fn put_origin(&self, id: Id, origin: Origin, work: &mut Work) -> Result<Self> {
        if let Some(old) = self.origin(id, work)? {
            return if old == origin {
                Ok(self.clone())
            } else {
                Err(Reject::Conflict)
            };
        }
        let changes = [Change::Put(self.key(0, id), origin_bytes(&origin))];
        let budget = edit_work(work, 1)?;
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let root = logical_publication(&mut store, work, |owner| {
            owner.apply(&self.root, &changes, budget)
        })?;
        Ok(Self {
            root,
            ..self.clone()
        })
    }
    pub(super) fn put_branch(&self, id: Id, anchor: BranchAnchor, work: &mut Work) -> Result<Self> {
        if anchor.paged
            && (!self.paged
                || !matches!(
                    anchor.branch.kind,
                    BranchKind::Bonded(Role::SelfBond)
                        | BranchKind::Held
                        | BranchKind::Paid
                        | BranchKind::Terminal
                ))
        {
            return Err(Reject::Context);
        }
        let old = self.branch(id, work)?;
        if old.as_ref().is_some_and(|old| old.paged && !anchor.paged) {
            return Err(Reject::Context);
        }
        if old.as_ref() == Some(&anchor) {
            return Ok(self.clone());
        }
        let origin = self
            .origin(anchor.branch.origin, work)?
            .ok_or(Reject::Context)?;
        if anchor.paged
            && matches!(anchor.branch.kind, BranchKind::Bonded(_))
            && (origin.kind != OriginKind::Commission
                || anchor.branch.domain != anchor.branch.origin)
        {
            return Err(Reject::Context);
        }
        let oldkeys = old
            .as_ref()
            .map_or_else(BTreeSet::new, |b| self.index_keys(id, b));
        let nextkeys = self.index_keys(id, &anchor);
        let mut changes = vec![Change::Put(
            self.key(1, id),
            branch_bytes(&anchor, self.paged)?,
        )];
        for key in oldkeys.difference(&nextkeys) {
            changes.push(Change::Delete(key.clone()));
        }
        for key in nextkeys.difference(&oldkeys) {
            changes.push(Change::Put(key.clone(), vec![1]));
        }
        changes.extend(self.lineage_changes(
            id,
            &anchor.branch,
            old.as_ref().map(|a| &a.branch),
            work,
        )?);
        let budget = edit_work(work, changes.len() as u64)?;
        let mut store = self.store.lock().map_err(|_| Reject::State)?;
        let root = logical_publication(&mut store, work, |owner| {
            owner.apply(&self.root, &changes, budget)
        })?;
        Ok(Self {
            root,
            ..self.clone()
        })
    }
    fn exit_key(&self, pool: Id, domain: Id) -> Vec<u8> {
        self.key(3, digest(b"CEC/DPoS/paged-exit-key/v2", &[&pool, &domain]))
    }
    pub(super) fn paged_exit(
        &self,
        pool: Id,
        domain: Id,
        work: &mut Work,
    ) -> Result<Option<PagedExit>> {
        if !self.paged {
            return Ok(None);
        }
        read_work(work, POINT_READS)?;
        let raw = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &self.exit_key(pool, domain)),
        )?;
        raw.as_deref()
            .map(|raw| PagedExit::decode(raw, pool, domain))
            .transpose()
    }
    pub(super) fn put_paged_exit(&self, value: PagedExit, work: &mut Work) -> Result<Self> {
        if !self.paged || value.origins == 0 {
            return Err(Reject::Context);
        }
        PagedExit::decode(&value.encode(), value.pool, value.domain)?;
        if let Some(old) = self.paged_exit(value.pool, value.domain, work)? {
            if old.selection != value.selection
                || old.origins != value.origins
                || !matches!((old.phase, value.phase), (1, 1) | (1, 2) | (2, 3))
            {
                return Err(Reject::Conflict);
            }
            if old.phase == 1 && value.phase == 1 {
                return if old == value {
                    Ok(self.clone())
                } else {
                    Err(Reject::Conflict)
                };
            }
        } else if value.phase == 3 {
            return Err(Reject::Context);
        }
        let changes = [Change::Put(
            self.exit_key(value.pool, value.domain),
            value.encode(),
        )];
        let budget = edit_work(work, 1)?;
        let mut owner = self.store.lock().map_err(|_| Reject::State)?;
        let root = logical_publication(&mut owner, work, |owner| {
            owner.apply(&self.root, &changes, budget)
        })?;
        Ok(Self {
            root,
            ..self.clone()
        })
    }
    /// Only a checked evidence collateral debit may reduce an effective
    /// manifest. Identity, selection, count and phase remain unchanged.
    pub(super) fn debit_paged_exit(
        &self,
        pool: Id,
        domain: Id,
        amount: Units,
        work: &mut Work,
    ) -> Result<Self> {
        let mut value = self.paged_exit(pool, domain, work)?.ok_or(Reject::State)?;
        if value.phase != 2 {
            return Err(Reject::State);
        }
        value.held = value.held.checked_sub(amount)?;
        let changes = [Change::Put(self.exit_key(pool, domain), value.encode())];
        let budget = edit_work(work, 1)?;
        let mut owner = self.store.lock().map_err(|_| Reject::State)?;
        let root = logical_publication(&mut owner, work, |owner| {
            owner.apply(&self.root, &changes, budget)
        })?;
        Ok(Self {
            root,
            ..self.clone()
        })
    }
    pub(super) fn page(
        &self,
        scope: Scope,
        cursor: Option<&RecordCursor>,
        limit: usize,
        work: &mut Work,
    ) -> Result<RecordPage> {
        if limit == 0 || limit > 64 {
            return Err(Reject::Bounds);
        }
        // A bounded index seek plus its marker rows, then <=64 point lookups;
        // charge logical worst-case work even when pages are cache-resident.
        read_work(
            work,
            ((limit as u64 + 1) * 34) + (limit as u64 * POINT_READS),
        )?;
        let prefix = self.prefix(scope);
        let page = storage(self.store.lock().map_err(|_| Reject::State)?.page(
            &self.root,
            &prefix,
            cursor.map(|c| &c.inner),
            limit,
        ))?;
        let mut rows = Vec::with_capacity(page.rows.len());
        for (key, value) in page.rows {
            if key.len() != 65 || value != [1] {
                return Err(Reject::State);
            }
            let id = key[33..].try_into().map_err(|_| Reject::State)?;
            let raw = storage(
                self.store
                    .lock()
                    .map_err(|_| Reject::State)?
                    .get(&self.root, &self.key(1, id)),
            )?
            .ok_or(Reject::State)?;
            let anchor = decode_branch(&raw, self.paged)?;
            if !self.index_keys(id, &anchor).contains(&key) {
                return Err(Reject::State);
            }
            rows.push((id, anchor));
        }
        Ok(RecordPage {
            rows,
            next: page.next.map(|inner| RecordCursor { inner }),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::page_store::{Context, Coverage};
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "cec-monetary-records-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            Self(p)
        }
        fn store(&self) -> SharedStore {
            Arc::new(Mutex::new(
                PageStore::open(
                    &self.0,
                    [9; 32],
                    Context {
                        network: [1; 32],
                        config: [2; 32],
                        genesis: [3; 32],
                        profile: [4; 32],
                    },
                    "monetary-records",
                    Coverage::Sparse,
                )
                .unwrap(),
            ))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
    fn work() -> Work {
        Work {
            reads: 1_000_000,
            writes: 1_000_000,
            new_bytes: 1024 * 1024 * 1024,
        }
    }
    fn anchor(n: u64) -> BranchAnchor {
        BranchAnchor {
            branch: Branch {
                parent: None,
                domain: [7; 32],
                origin: [5; 32],
                pool: [6; 32],
                kind: BranchKind::Bonded(Role::SelfBond),
                shares: Units::new(n).unwrap(),
                economic_shares: Units::new(n).unwrap(),
                lag_reward_weight: Units::ZERO,
                assets: Units::new(n + 1).unwrap(),
            },
            valuation_generation: 23,
            paged: false,
        }
    }
    fn id(n: u64) -> Id {
        let mut id = [0; 32];
        id[24..].copy_from_slice(&n.to_be_bytes());
        id
    }
    #[test]
    fn nonpaged_records_reopen_economic_debits_in_native_order_with_exact_backlinks() {
        use crate::staking::monetary_state::{EconomicDebit, EconomicDebitKind};

        let fixture = Fixture::new();
        let empty = Records::empty(fixture.store(), [8; 32]).unwrap();
        let mut budget = work();
        let debit = |height, operation_index, identity| EconomicDebit {
            height,
            operation_index,
            statement: id(identity),
            nullifier: id(identity + 100),
            second_nullifier: None,
            pool: id(4),
            role: Role::Delegation,
            kind: EconomicDebitKind::ReserveBranches { count: 2 },
            input_units: Units::ZERO,
            payout_atoms: 0,
            carry: Units::ZERO,
        };
        let first = debit(57, 1, 1);
        let second = debit(57, 2, 2);
        let third = debit(58, 0, 3);
        let records = empty
            .append_economic_debit(&first, &mut budget)
            .unwrap()
            .append_economic_debit(&second, &mut budget)
            .unwrap()
            .append_economic_debit(&third, &mut budget)
            .unwrap();
        assert!(matches!(
            records.append_economic_debit(&debit(57, 3, 4), &mut budget),
            Err(Reject::Conflict)
        ));
        assert!(matches!(
            records.append_economic_debit(&debit(59, 0, 1), &mut budget),
            Err(Reject::Conflict)
        ));
        assert_eq!(empty.economic_debit_count().unwrap(), 0);
        let raw = records.encode().unwrap();
        assert_eq!(&raw[..8], MAGIC);
        drop(records);
        let reopened = Records::decode_data(fixture.store(), &raw).unwrap();
        assert!(!reopened.paged_format());
        assert_eq!(reopened.economic_debit_count().unwrap(), 3);
        assert!(reopened.economic_debits_at(57).unwrap() == vec![first.clone(), second.clone()]);
        assert!(reopened.economic_debits_at(56).unwrap().is_empty());
        assert!(
            reopened
                .economic_debit_records()
                .collect::<Result<Vec<_>>>()
                .unwrap()
                == vec![first.clone(), second, third]
        );
        let root = reopened
            .store
            .lock()
            .unwrap()
            .apply(
                &reopened.root,
                &[Change::Put(reopened.key(6, first.nullifier), vec![0; 12])],
                edit_work(&mut budget, 1).unwrap(),
            )
            .unwrap();
        let inconsistent = Records { root, ..reopened };
        assert!(matches!(
            inconsistent.economic_debits_at(57),
            Err(Reject::State)
        ));
    }
    #[test]
    fn records_logical_bytes_charge_reused_multi_index_publication() {
        let fixture = Fixture::new();
        let store = fixture.store();
        let empty = Records::empty(store.clone(), [8; 32]).unwrap();
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: 2,
        };
        let mut first_work = work();
        let available = first_work.new_bytes;
        let before = store.lock().unwrap().work();
        let records = empty
            .put_origin([5; 32], origin.clone(), &mut first_work)
            .unwrap();
        let origin_bytes = available - first_work.new_bytes;
        let after = store.lock().unwrap().work();
        assert!(origin_bytes > 0 && origin_bytes < POINT_BYTES);
        assert_eq!(
            origin_bytes,
            after.serialized_bytes - before.serialized_bytes
        );
        let mut reuse = work();
        let available = reuse.new_bytes;
        let again = empty.put_origin([5; 32], origin, &mut reuse).unwrap();
        assert_eq!(available - reuse.new_bytes, origin_bytes);
        assert!(again == records);
        let mut first_work = work();
        let available = first_work.new_bytes;
        let before = store.lock().unwrap().work();
        let published = records
            .put_branch(id(15), anchor(3), &mut first_work)
            .unwrap();
        let bytes = available - first_work.new_bytes;
        let after = store.lock().unwrap().work();
        assert!(bytes > 0 && bytes < POINT_BYTES);
        assert_eq!(bytes, after.serialized_bytes - before.serialized_bytes);
        let mut reuse = work();
        let available = reuse.new_bytes;
        let before = store.lock().unwrap().work();
        let retried = records.put_branch(id(15), anchor(3), &mut reuse).unwrap();
        let after = store.lock().unwrap().work();
        assert_eq!(available - reuse.new_bytes, bytes);
        assert_eq!(after.bytes_written, before.bytes_written);
        assert!(retried == published);
        let original = records.encode().unwrap();
        let mut short = work();
        short.new_bytes = bytes - 1;
        assert!(records.put_branch(id(15), anchor(3), &mut short).is_err());
        assert_eq!(records.encode().unwrap(), original);
    }
    #[test]
    fn paged_base_records_reopen_scope_update_and_terminal_history_retention() {
        let f = Fixture::new();
        let mut budget = work();
        let origin = Origin {
            kind: OriginKind::Commission,
            accepted_height: 2,
        };
        let mut records = Records::empty(f.store(), [8; 32])
            .unwrap()
            .put_origin([5; 32], origin.clone(), &mut budget)
            .unwrap();
        let generation = records.generation();
        assert_eq!(
            records
                .put_origin([5; 32], origin, &mut budget)
                .unwrap()
                .generation(),
            generation
        );
        assert!(matches!(
            records.put_origin(
                [5; 32],
                Origin {
                    kind: OriginKind::Funding,
                    accepted_height: 2
                },
                &mut budget
            ),
            Err(Reject::Conflict)
        ));
        for n in 1..=70 {
            records = records.put_branch(id(n), anchor(n), &mut budget).unwrap();
        }
        let first = records
            .page(Scope::Origin([5; 32]), None, 64, &mut budget)
            .unwrap();
        assert_eq!(first.rows.len(), 64);
        assert!(first.next.is_some());
        let second = records
            .page(Scope::Origin([5; 32]), first.next.as_ref(), 64, &mut budget)
            .unwrap();
        assert_eq!(second.rows.len(), 6);
        assert!(second.next.is_none());
        let before = records.clone();
        let before_bytes = before.encode().unwrap();
        let mut moved = anchor(1);
        moved.branch.kind = BranchKind::Held;
        moved.branch.domain = [11; 32];
        records = records
            .put_branch(id(1), moved.clone(), &mut budget)
            .unwrap();
        assert!(matches!(
            records.page(Scope::Origin([5; 32]), first.next.as_ref(), 64, &mut budget),
            Err(Reject::Context)
        ));
        let held = records
            .page(
                Scope::PoolKind {
                    pool: [6; 32],
                    kind: BranchKind::Held,
                },
                None,
                64,
                &mut budget,
            )
            .unwrap();
        assert_eq!(held.rows, vec![(id(1), moved.clone())]);
        let exact = records
            .page(
                Scope::PoolOriginDomainKind {
                    pool: [6; 32],
                    origin: [5; 32],
                    domain: [11; 32],
                    kind: BranchKind::Held,
                },
                None,
                64,
                &mut budget,
            )
            .unwrap();
        assert_eq!(exact.rows.len(), 1);
        let mut terminal = moved.clone();
        terminal.branch.kind = BranchKind::Terminal;
        terminal.branch.assets = Units::ZERO;
        records = records
            .put_branch(id(1), terminal.clone(), &mut budget)
            .unwrap();
        assert!(
            records
                .page(
                    Scope::PoolKind {
                        pool: [6; 32],
                        kind: BranchKind::Held
                    },
                    None,
                    64,
                    &mut budget
                )
                .unwrap()
                .rows
                .is_empty()
        );
        assert_eq!(
            records.branch(id(1), &mut budget).unwrap(),
            Some(terminal.clone())
        );
        assert_eq!(before.branch(id(1), &mut budget).unwrap(), Some(anchor(1)));
        assert_eq!(before.encode().unwrap(), before_bytes);
        let encoded = records.encode().unwrap();
        drop(records);
        drop(before);
        let reopened = Records::decode_data(f.store(), &encoded).unwrap();
        assert_eq!(reopened.branch(id(1), &mut budget).unwrap(), Some(terminal));
        assert!(reopened.origin([5; 32], &mut budget).unwrap().is_some());
        let page = reopened
            .page(Scope::Origin([5; 32]), None, 64, &mut budget)
            .unwrap();
        assert_eq!(page.rows[0].0, id(2));
    }
    #[test]
    fn base_record_candidate_refusals_preserve_roots_and_anchor_codec() {
        let f = Fixture::new();
        let records = Records::empty(f.store(), [8; 32]).unwrap();
        let mut budget = work();
        let bytes = records.encode().unwrap();
        assert!(matches!(
            records.put_branch(id(1), anchor(1), &mut budget),
            Err(Reject::Context)
        ));
        assert_eq!(records.encode().unwrap(), bytes);
        let records = records
            .put_origin(
                [5; 32],
                Origin {
                    kind: OriginKind::Genesis,
                    accepted_height: 0,
                },
                &mut budget,
            )
            .unwrap();
        let bytes = records.encode().unwrap();
        let mut no_reads = work();
        no_reads.reads = 0;
        assert!(matches!(
            records.put_branch(id(1), anchor(1), &mut no_reads),
            Err(Reject::Bounds)
        ));
        let mut no_writes = work();
        no_writes.writes = 0;
        assert!(matches!(
            records.put_branch(id(1), anchor(1), &mut no_writes),
            Err(Reject::Bounds)
        ));
        let mut no_bytes = work();
        no_bytes.new_bytes = 0;
        assert!(matches!(
            records.put_branch(id(1), anchor(1), &mut no_bytes),
            Err(Reject::Bounds)
        ));
        assert_eq!(records.encode().unwrap(), bytes);
        assert!(records.branch(id(1), &mut budget).unwrap().is_none());
        let mut row = anchor(1);
        row.branch.parent = Some(id(3));
        let raw = branch_bytes(&row, false).unwrap();
        assert_eq!(decode_branch(&raw, false), Ok(row.clone()));
        for n in 0..raw.len() {
            assert!(decode_branch(&raw[..n], false).is_err());
        }
        let mut paged = row.clone();
        paged.paged = true;
        paged.branch.parent = None;
        paged.branch.kind = BranchKind::Held;
        let raw = branch_bytes(&paged, true).unwrap();
        assert_eq!(decode_branch(&raw, true), Ok(paged.clone()));
        assert!(decode_branch(&raw, false).is_err());
        assert!(branch_bytes(&paged, false).is_err());
        for n in 0..raw.len() {
            assert!(decode_branch(&raw[..n], true).is_err());
        }
        let mut other_context = records.root.clone();
        // Mutated context DATA cannot be reinterpreted as this page owner.
        let mut value: serde_json::Value = serde_json::from_slice(&other_context.encode()).unwrap();
        value["context"]["profile"] = serde_json::json!(hex::encode([99; 32]));
        other_context = Root::decode(&serde_json::to_vec(&value).unwrap()).unwrap();
        let crossed = Records {
            root: other_context,
            ..records.clone()
        };
        assert!(matches!(
            Records::decode_data(f.store(), &crossed.encode().unwrap()),
            Err(Reject::Context)
        ));
    }
}
