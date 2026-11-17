//! A6V2 exact claim history. Clones share immutable objects and keep independent
//! selected descriptors. Neither decoding roots nor opening objects authenticates
//! a chain: the owning decoder still replays genuine genesis history.
use super::*;
use crate::page_store::{self, Budget, Change, Coverage, PageStore, Root};
use cec_crypto::tree_pages::{PagedCommitmentTree, TreePageDescriptor};
use std::{
    path::{Path, PathBuf},
    sync::{Arc, Mutex},
};
const APPEND: usize = 16;
fn checked_claim_count(current: u64, added: usize) -> Result<u64> {
    if added > APPEND {
        return Err(Reject::Bounds);
    }
    current
        .checked_add(added as u64)
        .filter(|n| *n <= (1u64 << 32))
        .ok_or(Reject::Bounds)
}
#[derive(Clone)]
pub(super) struct RetainedClaims {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    credit_root: Root,
    tree_directory: PathBuf,
    tree: TreePageDescriptor,
    spent: u64,
    consumed: u64,
    credits: u64,
    origins: u64,
    reserves: u64,
    realized_reserves: u64,
    publication_budget: Arc<Mutex<Option<page_store::PublicationBudget>>>,
}
impl PartialEq for RetainedClaims {
    fn eq(&self, other: &Self) -> bool {
        self.encode() == other.encode()
    }
}
impl Eq for RetainedClaims {}
fn storage<T>(v: page_store::Result<T>) -> Result<T> {
    v.map_err(|_| Reject::State)
}
fn key(tag: u8, id: Id) -> Vec<u8> {
    [&[tag], id.as_slice()].concat()
}
impl RetainedClaims {
    pub(super) fn open(
        directory: &Path,
        store_id: Id,
        context: page_store::Context,
    ) -> Result<Self> {
        let store = storage(PageStore::open(
            &directory.join("claim-records-v2"),
            store_id,
            context,
            "staking-claims-a6-v2",
            Coverage::Sparse,
        ))?;
        let root = store.empty_root();
        let tree_directory = directory.join("claim-tree-v2");
        let tree = PagedCommitmentTree::rebuild_empty_reusing_objects(&tree_directory, 4, APPEND)
            .map_err(|_| Reject::State)?
            .descriptor();
        Ok(Self {
            store: Arc::new(Mutex::new(store)),
            credit_root: root.clone(),
            root,
            tree_directory,
            tree,
            spent: 0,
            consumed: 0,
            credits: 0,
            origins: 0,
            reserves: 0,
            realized_reserves: 0,
            publication_budget: Arc::new(Mutex::new(None)),
        })
    }
    pub(super) fn encode(&self) -> Vec<u8> {
        let mut bytes = b"DPCLMV2\0".to_vec();
        bytes.extend(self.tree.encode());
        bytes.extend(self.spent.to_le_bytes());
        bytes.extend(self.consumed.to_le_bytes());
        bytes.extend(self.credits.to_le_bytes());
        bytes.extend(self.origins.to_le_bytes());
        bytes.extend(self.reserves.to_le_bytes());
        bytes.extend(self.realized_reserves.to_le_bytes());
        let root = self.root.encode();
        bytes.extend((root.len() as u32).to_le_bytes());
        bytes.extend(root);
        let credits = self.credit_root.encode();
        bytes.extend((credits.len() as u32).to_le_bytes());
        bytes.extend(credits);
        bytes
    }
    pub(super) fn anchor(&self) -> Vec<u8> {
        let mut bytes = self.tree.encode();
        bytes.extend(self.spent.to_le_bytes());
        bytes.extend(self.consumed.to_le_bytes());
        bytes.extend(self.root.encode());
        bytes
    }
    pub(super) fn select(&self, bytes: &[u8]) -> Result<Self> {
        if bytes.len() < 141 || &bytes[..8] != b"DPCLMV2\0" {
            return Err(Reject::Encoding);
        }
        let tree = TreePageDescriptor::decode(&bytes[8..89]).map_err(|_| Reject::Encoding)?;
        let spent = u64::from_le_bytes(bytes[89..97].try_into().map_err(|_| Reject::Encoding)?);
        let consumed = u64::from_le_bytes(bytes[97..105].try_into().map_err(|_| Reject::Encoding)?);
        let credits = u64::from_le_bytes(bytes[105..113].try_into().map_err(|_| Reject::Encoding)?);
        let origins = u64::from_le_bytes(bytes[113..121].try_into().map_err(|_| Reject::Encoding)?);
        let reserves =
            u64::from_le_bytes(bytes[121..129].try_into().map_err(|_| Reject::Encoding)?);
        let realized_reserves =
            u64::from_le_bytes(bytes[129..137].try_into().map_err(|_| Reject::Encoding)?);
        let size =
            u32::from_le_bytes(bytes[137..141].try_into().map_err(|_| Reject::Encoding)?) as usize;
        let end = size.checked_add(141).ok_or(Reject::Bounds)?;
        if end.checked_add(4).is_none_or(|n| n > bytes.len()) {
            return Err(Reject::Encoding);
        }
        let root = storage(Root::decode(&bytes[141..end]))?;
        let credit_size = u32::from_le_bytes(
            bytes[end..end + 4]
                .try_into()
                .map_err(|_| Reject::Encoding)?,
        ) as usize;
        if end.checked_add(4).and_then(|n| n.checked_add(credit_size)) != Some(bytes.len()) {
            return Err(Reject::Encoding);
        }
        let credit_root = storage(Root::decode(&bytes[end + 4..]))?;
        // Context/store/namespace mismatches and missing selected objects refuse.
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&root, &[0]),
        )?;
        PagedCommitmentTree::open(&self.tree_directory, &tree, 4, APPEND)
            .map_err(|_| Reject::State)?;
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&credit_root, &[0]),
        )?;
        if root.count()
            != tree
                .len()
                .checked_mul(2)
                .and_then(|n| n.checked_add(spent))
                .and_then(|n| n.checked_add(consumed))
                .ok_or(Reject::Bounds)?
            || credit_root.count()
                != credits
                    .checked_mul(3)
                    .and_then(|n| n.checked_add(origins))
                    .and_then(|n| reserves.checked_mul(3).and_then(|r| n.checked_add(r)))
                    .and_then(|n| n.checked_add(realized_reserves))
                    .ok_or(Reject::Bounds)?
        {
            return Err(Reject::State);
        }
        Ok(Self {
            store: self.store.clone(),
            root,
            credit_root,
            tree_directory: self.tree_directory.clone(),
            tree,
            spent,
            consumed,
            credits,
            origins,
            reserves,
            realized_reserves,
            publication_budget: self.publication_budget.clone(),
        })
    }
    pub(super) fn set_publication_budget(
        &self,
        budget: Option<page_store::PublicationBudget>,
    ) -> Result<()> {
        self.store
            .lock()
            .map_err(|_| Reject::State)?
            .set_publication_budget(budget.clone());
        *self.publication_budget.lock().map_err(|_| Reject::State)? = budget;
        Ok(())
    }
    pub(super) fn insert_reserve_origin(
        &mut self,
        pool: Id,
        generation: u64,
        id: Id,
    ) -> Result<()> {
        let k = [&[b'G'], pool.as_slice(), &generation.to_be_bytes()].concat();
        if storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &k),
        )?
        .is_some()
        {
            return Err(Reject::Conflict);
        }
        let prior = self.reserve_prior_identity(pool, generation)?;
        let chain = digest(
            b"CEC/DPoS/checked-reserve-predecessor-chain/a6-v2",
            &[&prior, &generation.to_le_bytes(), &id],
        );
        self.apply_credit(&[Change::Put(k, [id.as_slice(), chain.as_slice()].concat())])?;
        self.origins = self.origins.checked_add(1).ok_or(Reject::Bounds)?;
        Ok(())
    }
    fn reserve_prior_identity(&self, pool: Id, before: u64) -> Result<Id> {
        if before == 0 {
            return Ok(digest(b"CEC/DPoS/checked-reserve-empty/a6-v2", &[&pool]));
        }
        let k = [&[b'G'], pool.as_slice(), &(before - 1).to_be_bytes()].concat();
        let value = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &k),
        )?
        .ok_or(Reject::State)?;
        if value.len() != 64 {
            return Err(Reject::State);
        }
        value[32..].try_into().map_err(|_| Reject::State)
    }
    pub(super) fn realized_reserve_count(&self) -> u64 {
        self.realized_reserves
    }
    pub(super) fn credit_count(&self) -> u64 {
        self.credits
    }
    pub(super) fn reserve_origin_count(&self) -> u64 {
        self.origins
    }
    pub(super) fn reserve_generation(&self, pool: Id, generation: u64) -> Result<Option<Id>> {
        let k = [&[b'G'], pool.as_slice(), &generation.to_be_bytes()].concat();
        let value = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &k),
        )?;
        value
            .map(|v| {
                if v.len() != 64 {
                    return Err(Reject::State);
                }
                v[..32].try_into().map_err(|_| Reject::State)
            })
            .transpose()
    }
    pub(super) fn reserve_prior(
        &self,
        pool: Id,
        before: u64,
    ) -> Result<super::reserve::ReservePrior<'_>> {
        let identity = self.reserve_prior_identity(pool, before)?;
        let mut records = self.id_rows(b'G');
        records.prefix = [&[b'G'], pool.as_slice()].concat();
        let mut previous = digest(b"CEC/DPoS/checked-reserve-empty/a6-v2", &[&pool]);
        let rows=records.take_while(move|row|!matches!(row,Ok((k,_)) if k.len()==41 && u64::from_be_bytes(k[33..].try_into().unwrap())>=before)).map(move|row|{let(k,v)=row?;if k.len()!=41 || v.len()!=64{return Err(Reject::State);}let generation=u64::from_be_bytes(k[33..].try_into().map_err(|_|Reject::State)?);let id:Id=v[..32].try_into().map_err(|_|Reject::State)?;
        let chain=digest(b"CEC/DPoS/checked-reserve-predecessor-chain/a6-v2",&[&previous,&generation.to_le_bytes(),&id]);if chain.as_slice()!=&v[32..]{return Err(Reject::State);}previous=chain;Ok((generation,id))});
        Ok(super::reserve::ReservePrior {
            rows: Box::new(rows),
            len: before,
            identity,
        })
    }
    pub(super) fn put_reserve(&mut self, r: &ReserveResult) -> Result<()> {
        let old = self.reserve_record(r.pool, r.source)?;
        if old.is_none() && r.realized_height.is_some() {
            return Err(Reject::Conflict);
        }
        if let Some(old) = &old {
            let mut expected = old.clone();
            expected.realized_height = r.realized_height;
            if expected != *r || old.realized_height.is_some() || r.realized_height.is_none() {
                return Err(Reject::Conflict);
            }
        }
        let key = [&[b'V'], r.pool.as_slice(), r.source.as_slice()].concat();
        let value = r.record_bytes();
        let applied = [
            &[b'A'],
            r.pool.as_slice(),
            &r.applied_height.to_be_bytes(),
            r.source.as_slice(),
        ]
        .concat();
        let mut changes = vec![
            Change::Put(key.clone(), value.clone()),
            Change::Put(super::retained_claims::key(b'I', r.identity), key),
            Change::Put(applied, value.clone()),
        ];
        if let Some(h) = r.realized_height {
            changes.push(Change::Put(
                [
                    &[b'Z'],
                    r.pool.as_slice(),
                    &h.to_be_bytes(),
                    r.source.as_slice(),
                ]
                .concat(),
                value,
            ));
        }
        let reserves = self
            .reserves
            .checked_add(u64::from(old.is_none()))
            .ok_or(Reject::Bounds)?;
        let realized = self
            .realized_reserves
            .checked_add(u64::from(
                old.as_ref().is_some_and(|r| r.realized_height.is_none())
                    && r.realized_height.is_some(),
            ))
            .ok_or(Reject::Bounds)?;
        self.apply_credit(&changes)?;
        self.reserves = reserves;
        self.realized_reserves = realized;
        Ok(())
    }
    pub(super) fn reserve_record(&self, pool: Id, source: Id) -> Result<Option<ReserveResult>> {
        let key = [&[b'V'], pool.as_slice(), source.as_slice()].concat();
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &key),
        )?
        .map(|v| {
            let r = ReserveResult::from_record_bytes(&v)?;
            if r.pool != pool || r.source != source {
                return Err(Reject::State);
            }
            Ok(r)
        })
        .transpose()
    }
    pub(super) fn reserve_by_identity(&self, id: Id) -> Result<Option<ReserveResult>> {
        let key = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &key(b'I', id)),
        )?;
        match key {
            None => Ok(None),
            Some(key) => {
                if key.len() != 65 || key[0] != b'V' {
                    return Err(Reject::State);
                }
                let r = self
                    .reserve_record(
                        key[1..33].try_into().map_err(|_| Reject::State)?,
                        key[33..].try_into().map_err(|_| Reject::State)?,
                    )?
                    .ok_or(Reject::State)?;
                if r.identity != id {
                    return Err(Reject::State);
                }
                Ok(Some(r))
            }
        }
    }
    pub(super) fn reserve_records(&self, pool: Id) -> impl Iterator<Item = Result<ReserveResult>> {
        let mut rows = self.id_rows(b'V');
        rows.prefix = [&[b'V'], pool.as_slice()].concat();
        rows.map(|row| {
            let (_, v) = row?;
            ReserveResult::from_record_bytes(&v)
        })
    }
    pub(super) fn reserve_phase(
        &self,
        pool: Id,
        height: u64,
        realized: bool,
    ) -> Result<Vec<ReserveResult>> {
        let mut rows = self.id_rows(if realized { b'Z' } else { b'A' });
        rows.prefix = [
            &[if realized { b'Z' } else { b'A' }],
            pool.as_slice(),
            &height.to_be_bytes(),
        ]
        .concat();
        let mut result = Vec::new();
        for row in rows {
            if result.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            let (_, value) = row?;
            result.push(ReserveResult::from_record_bytes(&value)?);
        }
        Ok(result)
    }
    pub(super) fn credit(&self, id: Id) -> Result<Option<CommissionCredit>> {
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.credit_root, &key(b'Q', id)),
        )?
        .map(|v| {
            let c = decode_credit(&v)?;
            if c.identity != id {
                return Err(Reject::State);
            }
            Ok(c)
        })
        .transpose()
    }
    pub(super) fn insert_credit(&mut self, c: &CommissionCredit) -> Result<()> {
        if self.credit(c.identity)?.is_some() {
            return Err(Reject::Conflict);
        }
        let kind = match c.kind {
            CommissionKind::Shares => 1,
            CommissionKind::Reserve => 2,
        };
        let primary = [
            &[b'R'],
            c.metadata.pool.as_slice(),
            &[kind],
            &c.through_height.to_be_bytes(),
        ]
        .concat();
        let phase = [
            &[b'H'],
            c.metadata.pool.as_slice(),
            &c.applied_height.to_be_bytes(),
            &[u8::from(c.after_reward)],
            c.identity.as_slice(),
        ]
        .concat();
        let bytes = encode_credit(c)?;
        self.apply_credit(&[
            Change::Put(key(b'Q', c.identity), bytes.clone()),
            Change::Put(primary, bytes.clone()),
            Change::Put(phase, bytes),
        ])?;
        self.credits = self.credits.checked_add(1).ok_or(Reject::Bounds)?;
        if c.kind == CommissionKind::Reserve {
            self.insert_reserve_origin(c.metadata.pool, c.reserve_predecessor, c.identity)?;
        }
        Ok(())
    }
    pub(super) fn credit_rows(&self, pool: Id) -> CreditRows {
        self.rows([&[b'R'], pool.as_slice()].concat())
    }
    fn rows(&self, prefix: Vec<u8>) -> CreditRows {
        CreditRows {
            store: self.store.clone(),
            root: self.credit_root.clone(),
            prefix,
            after: None,
            buffer: std::collections::VecDeque::new(),
            finished: false,
        }
    }
    pub(super) fn phase_credits(
        &self,
        pool: Id,
        height: u64,
        after: bool,
    ) -> Result<Vec<CommissionCredit>> {
        let prefix = [
            &[b'H'],
            pool.as_slice(),
            &height.to_be_bytes(),
            &[u8::from(after)],
        ]
        .concat();
        let mut result = Vec::new();
        for credit in self.rows(prefix) {
            if result.len() == MAX_CLAIMS {
                return Err(Reject::Bounds);
            }
            result.push(credit?);
        }
        Ok(result)
    }
    pub(super) fn credit_predecessor(&self, pool: Id, kind: CommissionKind) -> Result<Option<u64>> {
        let prefix = [
            &[b'R'],
            pool.as_slice(),
            &[match kind {
                CommissionKind::Shares => 1,
                CommissionKind::Reserve => 2,
            }],
        ]
        .concat();
        let end = [prefix.as_slice(), &u64::MAX.to_be_bytes()].concat();
        let row = storage(self.store.lock().map_err(|_| Reject::State)?.floor_bounded(
            &self.credit_root,
            &end,
            34,
        ))?
        .0;
        match row {
            Some((key, value)) if key.starts_with(&prefix) => {
                Ok(Some(decode_credit(&value)?.through_height))
            }
            _ => Ok(None),
        }
    }
    pub(super) fn id_rows(&self, tag: u8) -> RecordRows {
        RecordRows {
            store: self.store.clone(),
            root: if matches!(tag, b'Q' | b'R' | b'H' | b'G' | b'V' | b'I' | b'A' | b'Z') {
                self.credit_root.clone()
            } else {
                self.root.clone()
            },
            prefix: vec![tag],
            after: None,
            buffer: std::collections::VecDeque::new(),
            finished: false,
        }
    }
    pub(super) fn audit(&self) -> Result<()> {
        let mut tree =
            PagedCommitmentTree::rebuild_empty_reusing_objects(&self.tree_directory, 4, APPEND)
                .map_err(|_| Reject::State)?;
        let mut selected = PagedCommitmentTree::open(&self.tree_directory, &self.tree, 4, APPEND)
            .map_err(|_| Reject::State)?;
        let mut batch = Vec::new();
        let mut count = 0u64;
        for row in self.id_rows(b'P') {
            let (k, v) = row?;
            if k.len() != 9
                || u64::from_be_bytes(k[1..].try_into().map_err(|_| Reject::State)?) != count
            {
                return Err(Reject::State);
            }
            let cm = FieldBytes::new(v.as_slice().try_into().map_err(|_| Reject::State)?)
                .map_err(|_| Reject::State)?;
            selected.nam_witness(count).map_err(|_| Reject::State)?;
            if self.position(cm)? != Some(count) {
                return Err(Reject::State);
            }
            count = count.checked_add(1).ok_or(Reject::Bounds)?;
            batch.push(cm.bytes());
            if batch.len() == APPEND {
                tree.append(&batch).map_err(|_| Reject::State)?;
                batch.clear();
            }
        }
        tree.append(&batch).map_err(|_| Reject::State)?;
        if tree.descriptor() != self.tree {
            return Err(Reject::State);
        }
        for (tag, expected) in [(b'S', self.spent), (b'U', self.consumed)] {
            let mut count = 0u64;
            for row in self.id_rows(tag) {
                let (k, v) = row?;
                if k.len() != 33 || v != [1] {
                    return Err(Reject::State);
                }
                count = count.checked_add(1).ok_or(Reject::Bounds)?;
            }
            if count != expected {
                return Err(Reject::State);
            }
        }
        let mut reserves = 0u64;
        let mut realized = 0u64;
        for row in self.id_rows(b'V') {
            let (key, value) = row?;
            let r = ReserveResult::from_record_bytes(&value)?;
            if key != [&[b'V'], r.pool.as_slice(), r.source.as_slice()].concat() {
                return Err(Reject::State);
            }
            let applied = [
                &[b'A'],
                r.pool.as_slice(),
                &r.applied_height.to_be_bytes(),
                r.source.as_slice(),
            ]
            .concat();
            if storage(
                self.store
                    .lock()
                    .map_err(|_| Reject::State)?
                    .get(&self.credit_root, &applied),
            )?
            .as_ref()
                != Some(&value)
            {
                return Err(Reject::State);
            }
            if self.reserve_by_identity(r.identity)? != Some(r.clone()) {
                return Err(Reject::State);
            }
            if let Some(h) = r.realized_height {
                let k = [
                    &[b'Z'],
                    r.pool.as_slice(),
                    &h.to_be_bytes(),
                    r.source.as_slice(),
                ]
                .concat();
                if storage(
                    self.store
                        .lock()
                        .map_err(|_| Reject::State)?
                        .get(&self.credit_root, &k),
                )?
                .as_ref()
                    != Some(&value)
                {
                    return Err(Reject::State);
                }
                realized = realized.checked_add(1).ok_or(Reject::Bounds)?;
            }
            reserves = reserves.checked_add(1).ok_or(Reject::Bounds)?;
        }
        if reserves != self.reserves || realized != self.realized_reserves {
            return Err(Reject::State);
        }
        let mut credits = 0u64;
        for row in self.id_rows(b'Q') {
            let (k, v) = row?;
            let c = decode_credit(&v)?;
            if k != key(b'Q', c.identity) {
                return Err(Reject::State);
            }
            let kind = match c.kind {
                CommissionKind::Shares => 1,
                CommissionKind::Reserve => 2,
            };
            if c.kind == CommissionKind::Reserve
                && self.reserve_generation(c.metadata.pool, c.reserve_predecessor)?
                    != Some(c.identity)
            {
                return Err(Reject::State);
            }

            let primary = [
                &[b'R'],
                c.metadata.pool.as_slice(),
                &[kind],
                &c.through_height.to_be_bytes(),
            ]
            .concat();
            let phase = [
                &[b'H'],
                c.metadata.pool.as_slice(),
                &c.applied_height.to_be_bytes(),
                &[u8::from(c.after_reward)],
                c.identity.as_slice(),
            ]
            .concat();
            for expected in [primary, phase] {
                if storage(
                    self.store
                        .lock()
                        .map_err(|_| Reject::State)?
                        .get(&self.credit_root, &expected),
                )?
                .as_ref()
                    != Some(&v)
                {
                    return Err(Reject::State);
                }
            }
            credits = credits.checked_add(1).ok_or(Reject::Bounds)?;
        }
        if credits != self.credits {
            return Err(Reject::State);
        }
        for (tag, expected) in [
            (b'C', self.len()),
            (b'R', credits),
            (b'H', credits),
            (b'G', self.origins),
            (b'I', self.reserves),
            (b'A', self.reserves),
            (b'Z', self.realized_reserves),
        ] {
            let mut n = 0u64;
            for row in self.id_rows(tag) {
                row?;
                n = n.checked_add(1).ok_or(Reject::Bounds)?;
            }
            if n != expected {
                return Err(Reject::State);
            }
        }
        Ok(())
    }
    pub(super) fn len(&self) -> u64 {
        self.tree.len()
    }
    pub(super) fn root(&self) -> Result<FieldBytes> {
        FieldBytes::new(self.tree.root().map_err(|_| Reject::State)?.to_bytes())
            .map_err(|_| Reject::State)
    }
    pub(super) fn contains(&self, tag: u8, id: Id) -> Result<bool> {
        match storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &key(tag, id)),
        )? {
            None => Ok(false),
            Some(v) if v == [1] => Ok(true),
            Some(_) => Err(Reject::State),
        }
    }
    pub(super) fn position(&self, cm: FieldBytes) -> Result<Option<u64>> {
        storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &key(b'C', cm.bytes())),
        )?
        .map(|v| {
            v.as_slice()
                .try_into()
                .map(u64::from_le_bytes)
                .map_err(|_| Reject::State)
        })
        .transpose()
    }
    pub(super) fn commitment(&self, position: u64) -> Result<FieldBytes> {
        let k = [&[b'P'], position.to_be_bytes().as_slice()].concat();
        let bytes = storage(
            self.store
                .lock()
                .map_err(|_| Reject::State)?
                .get(&self.root, &k),
        )?
        .ok_or(Reject::Bounds)?;
        FieldBytes::new(bytes.as_slice().try_into().map_err(|_| Reject::State)?)
            .map_err(|_| Reject::State)
    }
    pub(super) fn membership(&self, position: u64) -> Result<cec_nam::proof::Membership> {
        PagedCommitmentTree::open(&self.tree_directory, &self.tree, 4, APPEND)
            .map_err(|_| Reject::State)?
            .nam_witness(position)
            .map_err(|_| Reject::State)
    }
    pub(super) fn check_append(&self, cms: &[FieldBytes]) -> Result<()> {
        checked_claim_count(self.len(), cms.len())?;
        let mut seen = BTreeSet::new();
        for cm in cms {
            if cm.is_zero() || !seen.insert(cm.bytes()) || self.position(*cm)?.is_some() {
                return Err(Reject::Conflict);
            }
        }
        Ok(())
    }
    pub(super) fn append(&mut self, cms: &[FieldBytes]) -> Result<()> {
        self.check_append(cms)?;
        if cms.is_empty() {
            return Ok(());
        }
        let mut changes = Vec::new();
        for (i, cm) in cms.iter().enumerate() {
            let pos = self.len() + i as u64;
            changes.push(Change::Put(
                key(b'C', cm.bytes()),
                pos.to_le_bytes().to_vec(),
            ));
            changes.push(Change::Put(
                [&[b'P'], pos.to_be_bytes().as_slice()].concat(),
                cm.bytes().to_vec(),
            ));
        }
        let mut tree = PagedCommitmentTree::open(&self.tree_directory, &self.tree, 4, APPEND)
            .map_err(|_| Reject::State)?;
        tree.set_publication_budget(
            self.publication_budget
                .lock()
                .map_err(|_| Reject::State)?
                .clone(),
        );
        tree.append(&cms.iter().map(|c| c.bytes()).collect::<Vec<_>>())
            .map_err(|_| Reject::State)?;
        self.apply(&changes)?;
        self.tree = tree.descriptor();
        Ok(())
    }
    fn apply(&mut self, changes: &[Change]) -> Result<()> {
        let root = storage(self.store.lock().map_err(|_| Reject::State)?.apply(
            &self.root,
            changes,
            Budget {
                changes: changes.len(),
                ..Budget::default()
            },
        ))?;
        self.root = root;
        Ok(())
    }
    fn apply_credit(&mut self, changes: &[Change]) -> Result<()> {
        let root = storage(self.store.lock().map_err(|_| Reject::State)?.apply(
            &self.credit_root,
            changes,
            Budget {
                changes: changes.len(),
                ..Budget::default()
            },
        ))?;
        self.credit_root = root;
        Ok(())
    }
    pub(super) fn insert(&mut self, tag: u8, id: Id) -> Result<()> {
        if !matches!(tag, b'S' | b'U') || self.contains(tag, id)? {
            return Err(Reject::Conflict);
        }
        let count = if tag == b'S' {
            self.spent
        } else {
            self.consumed
        };
        let next = count.checked_add(1).ok_or(Reject::Bounds)?;
        self.apply(&[Change::Put(key(tag, id), vec![1])])?;
        if tag == b'S' {
            self.spent = next
        } else {
            self.consumed = next
        };
        Ok(())
    }
}

pub(super) struct CreditRows {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    prefix: Vec<u8>,
    after: Option<Vec<u8>>,
    buffer: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    finished: bool,
}
impl Iterator for CreditRows {
    type Item = Result<CommissionCredit>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.buffer.is_empty() && !self.finished {
            if let Err(error) = crate::history_work::checkpoint() {
                self.finished = true;
                return Some(Err(error));
            }

            let result = self
                .store
                .lock()
                .map_err(|_| Reject::State)
                .and_then(|mut s| {
                    storage(s.page_after(&self.root, &self.prefix, self.after.as_deref(), 64))
                });
            match result {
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
            self.after = Some(key);
            decode_credit(&value)
        })
    }
}
fn encode_credit(c: &CommissionCredit) -> Result<Vec<u8>> {
    let mut b = c.identity.to_vec();
    b.push(match c.kind {
        CommissionKind::Shares => 1,
        CommissionKind::Reserve => 2,
    });
    for h in [
        c.from_height,
        c.through_height,
        c.applied_height,
        c.reserve_predecessor,
    ] {
        b.extend(h.to_le_bytes());
    }
    b.push(u8::from(c.after_reward));
    b.extend(c.metadata.encode()?);
    Ok(b)
}
fn decode_credit(b: &[u8]) -> Result<CommissionCredit> {
    if b.len() < 66 || b[65] > 1 {
        return Err(Reject::Encoding);
    }
    let h = |i| -> Result<u64> {
        Ok(u64::from_le_bytes(
            b[i..i + 8].try_into().map_err(|_| Reject::Encoding)?,
        ))
    };
    Ok(CommissionCredit {
        identity: b[..32].try_into().map_err(|_| Reject::Encoding)?,
        kind: match b[32] {
            1 => CommissionKind::Shares,
            2 => CommissionKind::Reserve,
            _ => return Err(Reject::Encoding),
        },
        from_height: h(33)?,
        through_height: h(41)?,
        applied_height: h(49)?,
        reserve_predecessor: h(57)?,
        after_reward: b[65] != 0,
        metadata: Metadata::decode(&b[66..])?,
    })
}

pub(super) struct RecordRows {
    store: Arc<Mutex<PageStore>>,
    root: Root,
    prefix: Vec<u8>,
    after: Option<Vec<u8>>,
    buffer: std::collections::VecDeque<(Vec<u8>, Vec<u8>)>,
    finished: bool,
}
impl Iterator for RecordRows {
    type Item = Result<(Vec<u8>, Vec<u8>)>;
    fn next(&mut self) -> Option<Self::Item> {
        if self.buffer.is_empty() && !self.finished {
            if let Err(error) = crate::history_work::checkpoint() {
                self.finished = true;
                return Some(Err(error));
            }

            let result = self
                .store
                .lock()
                .map_err(|_| Reject::State)
                .and_then(|mut s| {
                    storage(s.page_after(&self.root, &self.prefix, self.after.as_deref(), 64))
                });
            match result {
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::PermissionsExt,
        sync::atomic::{AtomicU64, Ordering},
    };
    static SEQUENCE: AtomicU64 = AtomicU64::new(0);
    struct Directory(PathBuf);
    impl Directory {
        fn new() -> Self {
            let p = std::env::temp_dir().join(format!(
                "cec-retained-claims-{}-{}",
                std::process::id(),
                SEQUENCE.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&p).unwrap();
            std::fs::set_permissions(&p, std::fs::Permissions::from_mode(0o700)).unwrap();
            Self(p)
        }
    }
    impl Drop for Directory {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    fn claims(directory: &Directory) -> RetainedClaims {
        RetainedClaims::open(
            &directory.0,
            [1; 32],
            page_store::Context {
                network: [2; 32],
                genesis: [3; 32],
                config: [4; 32],
                profile: [5; 32],
            },
        )
        .unwrap()
    }
    fn cm(n: u64) -> FieldBytes {
        let mut b = [0; 32];
        b[..8].copy_from_slice(&n.to_le_bytes());
        FieldBytes::new(b).unwrap()
    }
    #[test]
    fn retained_claims_exact_coordinate_and_batch_refusal() {
        assert_eq!(checked_claim_count((1u64 << 32) - 1, 1), Ok(1u64 << 32));
        assert_eq!(checked_claim_count(1u64 << 32, 1), Err(Reject::Bounds));
        assert_eq!(checked_claim_count(u64::MAX, 1), Err(Reject::Bounds));
        assert_eq!(checked_claim_count(0, APPEND + 1), Err(Reject::Bounds));
    }
    #[test]
    fn retained_claims_fork_witness_conflict_and_external_descriptor() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        state.append(&[cm(1), cm(2)]).unwrap();
        let old = state.clone();
        state.insert(b'S', [9; 32]).unwrap();
        state.insert(b'U', [8; 32]).unwrap();
        state.append(&[cm(3)]).unwrap();
        assert!(!old.contains(b'S', [9; 32]).unwrap());
        assert!(state.contains(b'S', [9; 32]).unwrap());
        assert!(state.contains(b'U', [8; 32]).unwrap());
        assert_eq!(state.position(cm(3)).unwrap(), Some(2));
        assert!(state.commitment(0).unwrap() == cm(1));
        state.membership(2).unwrap();
        assert_eq!(state.append(&[cm(2)]), Err(Reject::Conflict));
        assert_eq!(state.insert(b'S', [9; 32]), Err(Reject::Conflict));
        state.audit().unwrap();
        let reopened = claims(&dir).select(&state.encode()).unwrap();
        assert!(reopened == state);
        reopened.audit().unwrap();
        let mut bad = state.encode();
        bad[89..97].copy_from_slice(&99u64.to_le_bytes());
        assert!(state.select(&bad).is_err());
    }
    #[test]
    fn retained_claims_continue_past_old_4096_without_resident_history() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        for first in (1..=4097).step_by(APPEND) {
            let last = (first + APPEND as u64 - 1).min(4097);
            let leaves = (first..=last).map(cm).collect::<Vec<_>>();
            state.append(&leaves).unwrap();
        }
        assert_eq!(state.len(), 4097);
        assert_eq!(state.position(cm(4097)).unwrap(), Some(4096));
        state.membership(4096).unwrap();
        assert_eq!(state.append(&[cm(1)]), Err(Reject::Conflict));
        assert!(std::mem::size_of::<RetainedClaims>() < 1024);
        let reopened = claims(&dir).select(&state.encode()).unwrap();
        assert_eq!(reopened.len(), 4097);
        reopened.membership(0).unwrap();
    }
    #[test]
    fn retained_claim_anchor_does_not_alias_finalized_reserve_history() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        state.append(&[cm(1)]).unwrap();
        let anchor = state.anchor();
        let full = state.encode();
        state.insert_reserve_origin([7; 32], 0, [8; 32]).unwrap();
        assert_eq!(state.anchor(), anchor);
        assert_ne!(state.encode(), full);
        let first = state.reserve_prior([7; 32], 1).unwrap().identity;
        state.insert_reserve_origin([7; 32], 1, [9; 32]).unwrap();
        assert_eq!(state.reserve_prior([7; 32], 1).unwrap().identity, first);
        assert_eq!(
            state.insert_reserve_origin([7; 32], 1, [9; 32]),
            Err(Reject::Conflict)
        );
        let mut prior = state.reserve_prior([7; 32], 2).unwrap();
        assert_eq!(prior.rows.next().unwrap().unwrap(), (0, [8; 32]));
        assert_eq!(prior.rows.next().unwrap().unwrap(), (1, [9; 32]));
        assert!(prior.rows.next().is_none());
    }
    #[test]
    fn retained_reserve_records_point_phase_reopen_and_original_refusal() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        let mut result = ReserveResult {
            source: [1; 32],
            identity: [2; 32],
            statement: [3; 32],
            pool: [4; 32],
            predecessor: 0,
            applied_height: 1,
            applied_seconds: 12,
            applied_nanos: 0,
            block: [5; 32],
            origin: [6; 32],
            origin_height: 1,
            amount: Units::new(7).unwrap(),
            realized_height: None,
        };
        state.put_reserve(&result).unwrap();
        assert_eq!(
            state.reserve_by_identity(result.identity).unwrap(),
            Some(result.clone())
        );
        assert_eq!(
            state
                .reserve_records(result.pool)
                .collect::<Result<Vec<_>>>()
                .unwrap(),
            vec![result.clone()]
        );
        assert_eq!(
            state.reserve_phase(result.pool, 1, false).unwrap(),
            vec![result.clone()]
        );
        assert_eq!(state.put_reserve(&result), Err(Reject::Conflict));
        result.realized_height = Some(2);
        state.put_reserve(&result).unwrap();
        state.audit().unwrap();
        let cold = claims(&dir).select(&state.encode()).unwrap();
        cold.audit().unwrap();
        assert_eq!(
            cold.reserve_phase(result.pool, 2, true).unwrap(),
            vec![result.clone()]
        );
        assert_eq!(
            cold.reserve_phase(result.pool, 1, false).unwrap(),
            vec![result]
        );
    }
    #[test]
    fn retained_claims_publication_refusal_keeps_selected_root() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        let before = state.encode();
        state
            .set_publication_budget(Some(Arc::new(|_, _| Err(()))))
            .unwrap();
        assert!(state.append(&[cm(1)]).is_err());
        assert_eq!(state.encode(), before);
        assert!(state.insert(b'S', [9; 32]).is_err());
        assert_eq!(state.encode(), before);
    }
    #[test]
    fn retained_claims_corruption_is_an_error_not_unspent() {
        let dir = Directory::new();
        let mut state = claims(&dir);
        state.insert(b'S', [9; 32]).unwrap();
        let records = dir.0.join("claim-records-v2/objects");
        let victim = std::fs::read_dir(&records)
            .unwrap()
            .filter_map(|e| e.ok())
            .find(|e| e.file_type().unwrap().is_file())
            .unwrap()
            .path();
        // Drop cached readers and remove one retained immutable object.
        let encoded = state.encode();
        drop(state);
        std::fs::remove_file(victim).unwrap();
        let cold = claims(&dir);
        let selected = cold.select(&encoded);
        if let Ok(selected) = selected {
            assert!(selected.contains(b'S', [9; 32]).is_err());
        }
    }
}
