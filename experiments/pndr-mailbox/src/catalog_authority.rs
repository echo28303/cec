//! Narrow private master-Catalog authority using this Store's lock, audits,
//! service identity and synchronous WAL. No account journal/FENCE is reused.
#[path = "../../../crates/cec-core/src/pndr_catalog_authority.rs"]
pub mod wire;
use super::{Store, durability};
use crate::{
    Error, Result, metric,
    protocol::{CAP_LEN, Capability},
};
use rocksdb::WriteBatch;
use std::collections::{BTreeMap, BTreeSet};
use wire::{Change, Enrollment, Id, Record, VerifiedDecision};
// This first byte is reserved to master Catalog authority. In particular it
// must not share admission's Z/DRAIN family: the publication funding ledger
// visits every physical row and dispatches those records by first byte.
const ROW: &[u8] = b"B\x01";
const MAX_ARCHIVE: usize = wire::MAX_RETAINED_BYTES + wire::MAX_DECISIONS * 1540 + 4096;
fn row(kind: u8, id: Id) -> Vec<u8> {
    let mut out = ROW.to_vec();
    out.push(kind);
    out.extend(id);
    out
}

pub use wire::{DECIDE, ENROLL, HEADER, MAX_FRAME, QUERY, REPLICATE, Reply, Request};
fn checked<T>(r: wire::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Denied)
}
fn put(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw)
}
struct Read<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Read<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let e = self.at.checked_add(n).ok_or(Error::Invalid)?;
        let v = self.raw.get(self.at..e).ok_or(Error::Invalid)?;
        self.at = e;
        Ok(v)
    }
    fn u32(&mut self) -> Result<usize> {
        Ok(u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Invalid)?) as usize)
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u32()?;
        if n > max {
            return Err(Error::Invalid);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Invalid)
        }
    }
}
/// Canonical fixed authenticated header. Ingress authenticates it before reading
/// or allocating the variable records/payload. The handler repeats authorization
/// and current-state comparison under the same lock as the durable decision.
#[derive(Clone)]
pub struct Header {
    pub op: u8,
    pub capability: Vec<u8>,
    pub authorization: Vec<u8>,
    pub count: usize,
    pub payload_length: usize,
    pub length: usize,
}
impl Header {
    pub fn parse(declared: usize, raw: &[u8]) -> Result<Self> {
        if raw.len() != HEADER
            || raw.get(..9) != Some(b"PNDRCATQ\x01")
            || !(HEADER..=MAX_FRAME).contains(&declared)
        {
            return Err(Error::Invalid);
        }
        let op = raw[9];
        let cap = u16::from_be_bytes(raw[10..12].try_into().unwrap()) as usize;
        let auth = u16::from_be_bytes(raw[12..14].try_into().unwrap()) as usize;
        let count = u16::from_be_bytes(raw[14..16].try_into().unwrap()) as usize;
        let payload_length = u32::from_be_bytes(raw[16..20].try_into().unwrap()) as usize;
        if !matches!(op, ENROLL | DECIDE | REPLICATE | QUERY)
            || cap > CAP_LEN
            || auth > 1024
            || count > wire::MAX_DECISIONS
            || payload_length > wire::MAX_PAYLOAD
            || raw[20 + cap..512]
                .iter()
                .chain(raw[512 + auth..].iter())
                .any(|x| *x != 0)
        {
            return Err(Error::Invalid);
        }
        if declared > HEADER + count * 1540 + payload_length {
            return Err(Error::Invalid);
        }
        Ok(Self {
            op,
            capability: raw[20..20 + cap].to_vec(),
            authorization: raw[512..512 + auth].to_vec(),
            count,
            payload_length,
            length: declared - HEADER,
        })
    }
}
fn parse_request(h: &Header, raw: &[u8]) -> Result<Request> {
    if raw.len() != h.length {
        return Err(Error::Invalid);
    }
    let mut r = Read::new(raw);
    let mut records = Vec::new();
    for _ in 0..h.count {
        records.push(r.blob(1536)?)
    }
    let payload = r.take(h.payload_length)?.to_vec();
    r.end()?;
    Ok(Request {
        op: h.op,
        capability: h.capability.clone(),
        authorization: h.authorization.clone(),
        records,
        payload,
    })
}
pub fn response(value: Result<Reply>) -> Vec<u8> {
    let mut b = vec![0; 4];
    b.extend(b"PNDRCATP\x01");
    match value {
        Ok(v) => {
            b.push(0);
            b.extend((v.records.len() as u32).to_be_bytes());
            for r in v.records {
                put(&mut b, &r)
            }
            put(&mut b, &v.payload);
            put(&mut b, &v.observation)
        }
        Err(_) => b.push(1),
    }
    let n = b.len() - 4;
    b[..4].copy_from_slice(&(n as u32).to_be_bytes());
    b
}
struct Archive {
    enrollment: Enrollment,
    signed: Vec<u8>,
    records: Vec<Vec<u8>>,
    payloads: BTreeMap<Id, Vec<u8>>,
}
impl Archive {
    fn selected(&self) -> Result<VerifiedDecision> {
        let state = if self.records.len() == 1 {
            self.enrollment.initial
        } else {
            let rec = checked(Record::parse(
                self.records.last().ok_or(Error::IntegrityFailure)?,
                &self.enrollment,
            ))?;
            let n = rec
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(Error::IntegrityFailure)?;
            checked(Change::parse(&rec.authorization[..n]))?.after
        };
        checked(VerifiedDecision::verify(
            &self.enrollment,
            &self.records,
            self.payloads
                .get(&state.payload)
                .ok_or(Error::IntegrityFailure)?,
        ))
    }
    fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Read::new(raw);
        if r.take(8)? != b"CECCATS\x01" {
            return Err(Error::IntegrityFailure);
        }
        let signed = r.blob(1024)?;
        let enrollment = checked(Enrollment::authenticate(&signed))?;
        let count = r.u32()?;
        if count == 0 || count > wire::MAX_DECISIONS {
            return Err(Error::IntegrityFailure);
        }
        let mut records = Vec::new();
        for _ in 0..count {
            records.push(r.blob(1536)?)
        }
        let count = r.u32()?;
        if count == 0 || count > wire::MAX_DECISIONS {
            return Err(Error::IntegrityFailure);
        }
        let mut payloads = BTreeMap::new();
        let mut used = 0usize;
        for _ in 0..count {
            let v = r.blob(wire::MAX_PAYLOAD)?;
            used = used.checked_add(v.len()).ok_or(Error::IntegrityFailure)?;
            if used > wire::MAX_RETAINED_BYTES
                || v.is_empty()
                || payloads.insert(wire::payload_identity(&v), v).is_some()
            {
                return Err(Error::IntegrityFailure);
            }
        }
        r.end()?;
        let a = Self {
            enrollment,
            signed,
            records,
            payloads,
        };
        let mut wanted = BTreeSet::from([a.enrollment.initial.payload]);
        for raw in a.records.iter().skip(1) {
            let rec = checked(Record::parse(raw, &a.enrollment))?;
            let n = rec
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(Error::IntegrityFailure)?;
            wanted.insert(
                checked(Change::parse(&rec.authorization[..n]))?
                    .after
                    .payload,
            );
        }
        if wanted.iter().ne(a.payloads.keys()) {
            return Err(Error::IntegrityFailure);
        }
        a.selected()?;
        Ok(a)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        if self.records.len() > wire::MAX_DECISIONS
            || self.payloads.values().map(Vec::len).sum::<usize>() > wire::MAX_RETAINED_BYTES
        {
            return Err(Error::Busy);
        }
        let mut b = b"CECCATS\x01".to_vec();
        put(&mut b, &self.signed);
        b.extend((self.records.len() as u32).to_be_bytes());
        for r in &self.records {
            put(&mut b, r)
        }
        b.extend((self.payloads.len() as u32).to_be_bytes());
        for p in self.payloads.values() {
            put(&mut b, p)
        }
        Ok(b)
    }
    fn reply(&self, index: usize, observation: Vec<u8>) -> Result<Reply> {
        let records = self.records.get(..=index).ok_or(Error::Denied)?.to_vec();
        let state = if index == 0 {
            self.enrollment.initial
        } else {
            let rec = checked(Record::parse(&records[index], &self.enrollment))?;
            let n = rec
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(Error::Denied)?;
            checked(Change::parse(&rec.authorization[..n]))?.after
        };
        Ok(Reply {
            records,
            payload: self
                .payloads
                .get(&state.payload)
                .ok_or(Error::IntegrityFailure)?
                .clone(),
            observation,
        })
    }
    fn authenticate_change(&self, authorization: &[u8]) -> Result<()> {
        let n = authorization.len().checked_sub(64).ok_or(Error::Denied)?;
        let c = checked(Change::parse(&authorization[..n]))?;
        if let Some(i) = self.find(c.request)? {
            let rec = checked(Record::parse(&self.records[i], &self.enrollment))?;
            if rec.authorization != authorization {
                return Err(Error::ImmutableConflict);
            }
        } else {
            checked(Change::authenticate(authorization, &self.selected()?))?;
        }
        Ok(())
    }
    fn find(&self, id: Id) -> Result<Option<usize>> {
        for (i, raw) in self.records.iter().enumerate().skip(1) {
            let rec = checked(Record::parse(raw, &self.enrollment))?;
            let n = rec
                .authorization
                .len()
                .checked_sub(64)
                .ok_or(Error::IntegrityFailure)?;
            if checked(Change::parse(&rec.authorization[..n]))?.request == id {
                return Ok(Some(i));
            }
        }
        Ok(None)
    }
}
impl Store {
    fn catalog_authority_lineage(&self, h: &Header) -> Result<Id> {
        if h.authorization.starts_with(b"CECCATE\x01") {
            return checked(checked(Enrollment::authenticate(&h.authorization))?.identity());
        }
        let n = h.authorization.len().checked_sub(64).ok_or(Error::Denied)?;
        if h.authorization.starts_with(b"CECCATC\x01") {
            return Ok(checked(Change::parse(&h.authorization[..n]))?.lineage);
        }
        if h.authorization.starts_with(b"CECCATQ\x01") && n == 8 + 4 * 32 {
            return h.authorization[8..40].try_into().map_err(|_| Error::Denied);
        }
        Err(Error::Denied)
    }
    fn catalog_authority_archive(&self, lineage: Id) -> Result<Option<Archive>> {
        let result = self
            .read(&row(1, lineage), MAX_ARCHIVE)?
            .map(|v| Archive::parse(&v).map_err(|_| Error::IntegrityFailure))
            .transpose()?;
        if let Some(a) = &result {
            if checked(a.enrollment.identity())? != lineage
                || self.read(&row(0, a.enrollment.root), 32)?.as_deref() != Some(lineage.as_slice())
            {
                return Err(Error::IntegrityFailure);
            }
        }
        Ok(result)
    }
    fn catalog_authority_domain(&self, e: &Enrollment) -> Result<usize> {
        if e.network != *self.pin().network() {
            return Err(Error::Denied);
        }
        e.providers
            .iter()
            .position(|p| p.service == *self.pin().service() && p.key == *self.pin().public_key())
            .ok_or(Error::Denied)
    }
    fn catalog_authority_active(&self) -> Result<()> {
        let now = self.clock.seconds()?;
        let policy = &self.fc()?.policy;
        if now < policy.origin()? || now >= policy.max_funded_until {
            return Err(Error::Denied);
        }
        Ok(())
    }
    fn catalog_authority_capability(&self, raw: &[u8]) -> Result<()> {
        let c = Capability::parse(raw, &self.pin(), &self.metrics)?;
        self.authorize(&c, 1)
    }
    fn catalog_authority_authorize(&self, h: &Header, a: Option<&Archive>) -> Result<()> {
        if self.poisoned.load(std::sync::atomic::Ordering::SeqCst) {
            return Err(Error::StorageUnavailable);
        }
        match h.op {
            ENROLL => {
                self.catalog_authority_capability(&h.capability)?;
                let e = checked(Enrollment::authenticate(&h.authorization))?;
                if self.catalog_authority_domain(&e)? != 0 {
                    return Err(Error::Denied);
                }
                if let Some(a) = a {
                    if a.signed != h.authorization {
                        return Err(Error::ImmutableConflict);
                    }
                }
            }
            REPLICATE => {
                if let Some(a) = a {
                    if self.catalog_authority_domain(&a.enrollment)? != 1 {
                        return Err(Error::Denied);
                    }
                    if h.authorization.starts_with(b"CECCATC\x01") {
                        a.authenticate_change(&h.authorization)?;
                    } else if h.authorization == a.signed {
                        self.catalog_authority_capability(&h.capability)?;
                    } else {
                        checked(wire::authenticate_query(
                            &h.authorization,
                            &a.enrollment,
                            a.selected()?.writer(),
                        ))?;
                    }
                } else {
                    self.catalog_authority_capability(&h.capability)?;
                    let e = checked(Enrollment::authenticate(&h.authorization))?;
                    if self.catalog_authority_domain(&e)? != 1 {
                        return Err(Error::Denied);
                    }
                }
            }
            QUERY => {
                let a = a.ok_or(Error::Denied)?;
                checked(wire::authenticate_query(
                    &h.authorization,
                    &a.enrollment,
                    a.selected()?.writer(),
                ))?;
            }
            DECIDE => {
                let a = a.ok_or(Error::Denied)?;
                if self.catalog_authority_domain(&a.enrollment)? != 0 {
                    return Err(Error::Denied);
                }
                a.authenticate_change(&h.authorization)?;
            }
            _ => return Err(Error::Denied),
        }
        Ok(())
    }
    pub fn authorize_catalog_authority_header(&self, h: &Header) -> Result<()> {
        self.guarded((|| {
            let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
            let a = self.catalog_authority_archive(self.catalog_authority_lineage(h)?)?;
            self.catalog_authority_authorize(h, a.as_ref())
        })())
    }
    pub fn handle_catalog_authority(&self, h: &Header, body: &[u8]) -> Result<Reply> {
        self.guarded((|| {
            let _g = self.write.lock().map_err(|_| Error::StorageUnavailable)?;
            self.audit_inner()?;
            let mut archive = self.catalog_authority_archive(self.catalog_authority_lineage(h)?)?;
            self.catalog_authority_authorize(h, archive.as_ref())?;
            let request = parse_request(h, body)?;
            match h.op {
                ENROLL => {
                    if !request.records.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let e = checked(Enrollment::authenticate(&request.authorization))?;
                    if let Some(a) = archive {
                        if request.payload.is_empty()
                            || wire::payload_identity(&request.payload)
                                != a.enrollment.initial.payload
                            || a.payloads.get(&a.enrollment.initial.payload)
                                != Some(&request.payload)
                        {
                            return Err(Error::ImmutableConflict);
                        }
                        return a.reply(0, Vec::new());
                    }
                    self.catalog_authority_active()?;
                    if request.payload.is_empty()
                        || wire::payload_identity(&request.payload) != e.initial.payload
                    {
                        return Err(Error::Invalid);
                    }
                    let raw =
                        self.signer
                            .catalog_authority_record(0, [0; 32], &request.authorization)?;
                    archive = Some(Archive {
                        enrollment: e,
                        signed: request.authorization,
                        records: vec![raw],
                        payloads: BTreeMap::from([(
                            wire::payload_identity(&request.payload),
                            request.payload,
                        )]),
                    });
                }
                DECIDE => {
                    if !request.records.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let a = archive.as_mut().ok_or(Error::Denied)?;
                    let n = request
                        .authorization
                        .len()
                        .checked_sub(64)
                        .ok_or(Error::Denied)?;
                    let c = checked(Change::parse(&request.authorization[..n]))?;
                    if let Some(i) = a.find(c.request)? {
                        if wire::payload_identity(&request.payload) != c.after.payload
                            || a.payloads.get(&c.after.payload) != Some(&request.payload)
                        {
                            return Err(Error::ImmutableConflict);
                        }
                        return a.reply(i, Vec::new());
                    }
                    self.catalog_authority_active()?;
                    let previous = a.selected()?;
                    checked(Change::authenticate(&request.authorization, &previous))?;
                    if request.payload.is_empty()
                        || wire::payload_identity(&request.payload) != c.after.payload
                    {
                        return Err(Error::Invalid);
                    }
                    let raw = self.signer.catalog_authority_record(
                        a.records.len() as u64,
                        previous.head(),
                        &request.authorization,
                    )?;
                    a.records.push(raw);
                    a.payloads.entry(c.after.payload).or_insert(request.payload);
                }
                REPLICATE => {
                    if request.records.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let signed = if let Some(a) = archive.as_ref() {
                        a.signed.clone()
                    } else {
                        request.authorization.clone()
                    };
                    let e = checked(Enrollment::authenticate(&signed))?;
                    let selected = checked(VerifiedDecision::verify(
                        &e,
                        &request.records,
                        &request.payload,
                    ))?;
                    let a = archive.get_or_insert_with(|| Archive {
                        enrollment: e,
                        signed,
                        records: Vec::new(),
                        payloads: BTreeMap::new(),
                    });
                    // Replication never rolls back, forks, skips retained payloads or
                    // chooses independently of provider zero's authentic decision.
                    if request.records.len() <= a.records.len() {
                        if a.records[..request.records.len()] != request.records
                            || a.payloads.get(&selected.state().payload) != Some(&request.payload)
                        {
                            return Err(Error::ImmutableConflict);
                        }
                        // A historical exact retry is observational, even after
                        // another writer's later decisions have been replicated.
                        return a.reply(request.records.len() - 1, Vec::new());
                    }
                    if request.records[..a.records.len()] != a.records {
                        return Err(Error::ImmutableConflict);
                    }
                    if request.records.len() > a.records.len() + 1 {
                        return Err(Error::Invalid);
                    }
                    if a.records.is_empty() && request.records.len() != 1 {
                        return Err(Error::Invalid);
                    }
                    a.records = request.records;
                    a.payloads
                        .entry(selected.state().payload)
                        .or_insert(request.payload);
                }
                QUERY => {
                    if !request.records.is_empty() || !request.payload.is_empty() {
                        return Err(Error::Invalid);
                    }
                    let a = archive.as_ref().ok_or(Error::Denied)?;
                    let current = a.selected()?;
                    let (challenge, id) = checked(wire::authenticate_query(
                        &request.authorization,
                        &a.enrollment,
                        current.writer(),
                    ))?;
                    if id != [0; 32] {
                        let index = a.find(id)?.ok_or(Error::Denied)?;
                        return a.reply(index, Vec::new());
                    }
                    self.catalog_authority_active()?;
                    let domain = self.catalog_authority_domain(&a.enrollment)?;
                    let observation = self.signer.catalog_authority_observation(
                        &a.enrollment,
                        domain,
                        challenge,
                        current.floor().index,
                        current.head(),
                    )?;
                    return a.reply(a.records.len() - 1, observation);
                }
                _ => return Err(Error::Invalid),
            }
            self.check_host_admission_disk()?;
            let a = archive.ok_or(Error::IntegrityFailure)?;
            let encoded = a.encode()?;
            Archive::parse(&encoded).map_err(|_| Error::IntegrityFailure)?;
            let mut batch = WriteBatch::default();
            let lineage = checked(a.enrollment.identity())?;
            if self
                .read(&row(0, a.enrollment.root), 32)?
                .is_some_and(|id| id != lineage)
            {
                return Err(Error::ImmutableConflict);
            }
            // Bound all Catalog authority retention in this provider namespace,
            // including sibling roots. Capacity refusal precedes any durable change.
            let selected_key = row(1, lineage);
            let pointer_key = row(0, a.enrollment.root);
            let mut used = encoded.len().checked_add(32).ok_or(Error::Busy)?;
            let mut it = self.db.raw_iterator();
            it.seek(ROW);
            while it.valid() && it.key().is_some_and(|k| k.starts_with(ROW)) {
                let k = it.key().ok_or(Error::IntegrityFailure)?;
                if k != selected_key && k != pointer_key {
                    used = used
                        .checked_add(it.value().ok_or(Error::IntegrityFailure)?.len())
                        .ok_or(Error::Busy)?;
                }
                if used > MAX_ARCHIVE {
                    return Err(Error::Busy);
                }
                it.next();
            }
            it.status().map_err(|_| Error::IntegrityFailure)?;
            drop(it);
            batch.put(pointer_key, lineage);
            batch.put(selected_key, encoded);
            self.db
                .write_opt(batch, &durability())
                .map_err(|_| Error::PersistenceUncertain)?;
            self.metrics.add(metric::SYNC_BATCH, 1);
            self.barrier()?;
            a.reply(a.records.len() - 1, Vec::new())
        })())
    }
    pub(super) fn catalog_authority_key(&self, k: &[u8], v: &[u8]) -> bool {
        k.len() == 35
            && k.starts_with(ROW)
            && match k[2] {
                0 => v.len() == 32,
                1 => v.len() <= MAX_ARCHIVE,
                _ => false,
            }
    }
    pub(super) fn catalog_authority_audit(&self) -> Result<()> {
        let mut pointers = BTreeMap::new();
        let mut archives = BTreeMap::new();
        let mut used = 0usize;
        let mut it = self.db.raw_iterator();
        it.seek(ROW);
        while it.valid() && it.key().is_some_and(|k| k.starts_with(ROW)) {
            let k = it.key().ok_or(Error::IntegrityFailure)?;
            let v = it.value().ok_or(Error::IntegrityFailure)?;
            if !self.catalog_authority_key(k, v) {
                return Err(Error::IntegrityFailure);
            }
            used = used.checked_add(v.len()).ok_or(Error::IntegrityFailure)?;
            if used > MAX_ARCHIVE {
                return Err(Error::IntegrityFailure);
            }
            let id: Id = k[3..].try_into().map_err(|_| Error::IntegrityFailure)?;
            if k[2] == 0 {
                pointers.insert(id, v.to_vec());
            } else {
                let a = Archive::parse(v).map_err(|_| Error::IntegrityFailure)?;
                self.catalog_authority_domain(&a.enrollment)?;
                if checked(a.enrollment.identity())? != id {
                    return Err(Error::IntegrityFailure);
                }
                if archives.insert(a.enrollment.root, id.to_vec()).is_some() {
                    return Err(Error::IntegrityFailure);
                }
            }
            it.next();
        }
        it.status().map_err(|_| Error::IntegrityFailure)?;
        if pointers != archives {
            return Err(Error::IntegrityFailure);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        Metrics, admission as a, catalog as c, journal as j, protocol as p, store::Limits,
    };
    use ed25519_dalek::{Signer, SigningKey};
    use std::{os::unix::fs::DirBuilderExt, sync::Arc};
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }
    struct Clock;
    impl a::Clock for Clock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    fn sign(k: &SigningKey, mut raw: Vec<u8>) -> Vec<u8> {
        raw.extend(k.sign(&wire::signing_message(&raw)).to_bytes());
        raw
    }
    fn fixture(path: &std::path::Path, seed: u8) -> Result<(Store, Vec<u8>)> {
        let m = Arc::new(Metrics::default());
        let namespace = [2; 32];
        let stage = [5; 32];
        let capacity = p::Capacity::S28LocalV1;
        let policy = a::Policy::s28_local([3; 32], [4; 32], 100)?;
        let grants = [(1, stage), (2, [7; 32])]
            .into_iter()
            .map(|(right, id)| p::Grant {
                capacity,
                namespace,
                id,
                right,
                max_object: p::MAX_OBJECT as u32,
                max_bytes: 64 * 1024 * 1024,
                max_objects: 16,
                generation: 1,
            })
            .collect();
        let permissions = [
            (1, stage, [0; 32]),
            (2, [6; 32], [0; 32]),
            (3, [8; 32], [9; 32]),
        ]
        .into_iter()
        .map(|(right, grant, set_request)| a::PermissionFields {
            namespace,
            grant,
            account: policy.account,
            policy: policy.id,
            stage,
            set_request,
            generation: 1,
            right,
        })
        .collect();
        let lane = [10; 32];
        let (funded, _, _) = Store::provision_journal_service(
            path,
            [1; 32],
            namespace,
            Limits {
                objects: crate::pndr_s28_capacity::S28Local::NAMESPACE_OBJECTS,
                bytes: crate::pndr_s28_capacity::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            permissions,
            c::DiscoverFields::new(namespace, [15; 32], [16; 32], 1, 2)?,
            c::reserved_metadata(&policy)?,
            j::LaneFields {
                lane,
                config: capacity.config_binding(namespace, policy.account, policy.id, lane),
                writer_generation: 1,
                writer_session: [11; 32],
                writer_grant: [12; 32],
                read_grant: [13; 32],
                recovery_grant: [14; 32],
            },
            Some(&[seed; 32]),
            m.clone(),
        )?;
        let cap = funded
            .legacy
            .capabilities
            .iter()
            .find(|c| c.grant().right == 1)
            .ok_or(Error::Invalid)?
            .bytes()
            .to_vec();
        Ok((Store::open_with_clock(path, m, Arc::new(Clock))?, cap))
    }
    fn call(s: &Store, q: &Request) -> Result<Reply> {
        let raw = checked(q.encode())?;
        let h = Header::parse(raw.len() - 4, &raw[4..4 + HEADER])?;
        s.authorize_catalog_authority_header(&h)?;
        let response = crate::in_process::execute(
            s,
            crate::in_process::Operation::CatalogAuthority(&h, &raw[4 + HEADER..]),
        )?;
        checked(Reply::parse(&response))
    }
    fn query(e: &Enrollment, k: &SigningKey, challenge: Id) -> Request {
        Request {
            op: QUERY,
            capability: Vec::new(),
            authorization: sign(
                k,
                wire::query_body(
                    e.identity().unwrap(),
                    challenge,
                    [0; 32],
                    k.verifying_key().to_bytes(),
                )
                .unwrap(),
            ),
            records: Vec::new(),
            payload: Vec::new(),
        }
    }
    #[test]
    fn catalog_authority_coexists_with_admission_drain_and_publication_ledger() -> Result<()> {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(|_| Error::StorageUnavailable)?;
        let tmp = Temp(
            std::env::temp_dir().join(format!("cec-catalog-drain-{}", u64::from_be_bytes(nonce))),
        );
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let paths = [tmp.0.join("a"), tmp.0.join("b")];
        let (a, cap0) = fixture(&paths[0], 31)?;
        let (b, cap1) = fixture(&paths[1], 32)?;
        let keys = [61, 62, 63].map(|v| SigningKey::from_bytes(&[v; 32]));
        let payload = b"private catalog selected payload".to_vec();
        let enrollment = Enrollment {
            network: [1; 32],
            root: [64; 32],
            scope: [65; 32],
            derivation: [66; 32],
            providers: [
                wire::Provider {
                    service: *a.pin().service(),
                    key: *a.pin().public_key(),
                },
                wire::Provider {
                    service: *b.pin().service(),
                    key: *b.pin().public_key(),
                },
            ],
            peers: [
                keys[0].verifying_key().to_bytes(),
                keys[1].verifying_key().to_bytes(),
            ],
            recovery: keys[2].verifying_key().to_bytes(),
            writer: keys[0].verifying_key().to_bytes(),
            initial: wire::State {
                generation: 0,
                digest: [67; 32],
                payload: wire::payload_identity(&payload),
            },
        };
        let signed = sign(&keys[0], checked(enrollment.encode())?);
        let original = call(
            &a,
            &Request {
                op: ENROLL,
                capability: cap0,
                authorization: signed.clone(),
                records: Vec::new(),
                payload: payload.clone(),
            },
        )?;
        call(
            &b,
            &Request {
                op: REPLICATE,
                capability: cap1,
                authorization: signed,
                records: original.records.clone(),
                payload: payload.clone(),
            },
        )?;
        let initial = checked(VerifiedDecision::verify(
            &enrollment,
            &original.records,
            &payload,
        ))?;
        for store in [&a, &b] {
            // Unlike standard audit's prefiltered admission rows, publication
            // funding invokes the real complete physical-row ledger scan.
            assert!(!store.service_status()?.draining);
            store.publication_fund_batch(
                &mut WriteBatch::default(),
                super::super::publication::Funding::default(),
            )?;
            store.close_admission()?;
            assert_eq!(store.required(a::DRAIN, 8)?, 100u64.to_be_bytes());
            assert!(store.service_status()?.draining);
            store.publication_fund_batch(
                &mut WriteBatch::default(),
                super::super::publication::Funding::default(),
            )?;
            store.audit()?;
        }
        // Closing monetary admission must not corrupt independently retained
        // Catalog authority or prevent authenticating its next metadata state.
        let payload = b"private catalog exact successor payload".to_vec();
        let change = Change {
            lineage: checked(enrollment.identity())?,
            request: [68; 32],
            command: wire::command_identity(b"original catalog operation"),
            predecessor: initial.head(),
            epoch: 1,
            before: *initial.state(),
            after: wire::State {
                generation: 1,
                digest: [69; 32],
                payload: wire::payload_identity(&payload),
            },
            next_writer: enrollment.writer,
            kind: wire::MUTATE,
        };
        let request = Request {
            op: DECIDE,
            capability: Vec::new(),
            authorization: sign(&keys[0], checked(change.encode())?),
            records: Vec::new(),
            payload: payload.clone(),
        };
        let committed = call(&a, &request)?;
        call(
            &b,
            &Request {
                op: REPLICATE,
                capability: Vec::new(),
                authorization: request.authorization.clone(),
                records: committed.records.clone(),
                payload,
            },
        )?;
        let q = query(&enrollment, &keys[0], [70; 32]);
        let one = call(&a, &q)?;
        let two = call(&b, &q)?;
        checked(wire::Current::verify(
            &enrollment,
            Some(initial.floor()),
            [70; 32],
            [&one.observation, &two.observation],
            &one.records,
            &one.payload,
        ))?;
        drop(a);
        drop(b);
        let a = Store::open_with_clock(&paths[0], Arc::new(Metrics::default()), Arc::new(Clock))?;
        let b = Store::open_with_clock(&paths[1], Arc::new(Metrics::default()), Arc::new(Clock))?;
        assert!(a.service_status()?.draining);
        assert!(b.service_status()?.draining);
        assert_eq!(call(&a, &request)?.records, committed.records);
        let one = call(&a, &q)?;
        let two = call(&b, &q)?;
        checked(wire::Current::verify(
            &enrollment,
            Some(initial.floor()),
            [70; 32],
            [&one.observation, &two.observation],
            &one.records,
            &one.payload,
        ))?;
        Ok(())
    }
    #[test]
    fn catalog_authority_real_wal_exact_retry_two_provider_cas_and_fresh_recovery() -> Result<()> {
        let mut nonce = [0; 8];
        getrandom::fill(&mut nonce).map_err(|_| Error::StorageUnavailable)?;
        let tmp = Temp(std::env::temp_dir().join(format!(
            "cec-catalog-authority-{}",
            u64::from_be_bytes(nonce)
        )));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&tmp.0)
            .map_err(|_| Error::StorageUnavailable)?;
        let p0 = tmp.0.join("a");
        let p1 = tmp.0.join("b");
        let (a, cap0) = fixture(&p0, 31)?;
        let (b, cap1) = fixture(&p1, 32)?;
        let keys = [33, 34, 35].map(|n| SigningKey::from_bytes(&[n; 32]));
        let payload = b"genuine encrypted selected Catalog".to_vec();
        let e = Enrollment {
            network: [1; 32],
            root: [40; 32],
            scope: [41; 32],
            derivation: [42; 32],
            providers: [
                wire::Provider {
                    service: *a.pin().service(),
                    key: *a.pin().public_key(),
                },
                wire::Provider {
                    service: *b.pin().service(),
                    key: *b.pin().public_key(),
                },
            ],
            peers: [
                keys[0].verifying_key().to_bytes(),
                keys[1].verifying_key().to_bytes(),
            ],
            recovery: keys[2].verifying_key().to_bytes(),
            writer: keys[0].verifying_key().to_bytes(),
            initial: wire::State {
                generation: 0,
                digest: [43; 32],
                payload: wire::payload_identity(&payload),
            },
        };
        let signed = sign(&keys[0], checked(e.encode())?);
        let initial = call(
            &a,
            &Request {
                op: ENROLL,
                capability: cap0.clone(),
                authorization: signed.clone(),
                records: Vec::new(),
                payload: payload.clone(),
            },
        )?;
        call(
            &b,
            &Request {
                op: REPLICATE,
                capability: cap1,
                authorization: signed.clone(),
                records: initial.records.clone(),
                payload: payload.clone(),
            },
        )?;
        let genesis = checked(VerifiedDecision::verify(&e, &initial.records, &payload))?;
        let next_payload = b"later complete encrypted Catalog with original receipts".to_vec();
        let change = Change {
            lineage: checked(e.identity())?,
            request: [44; 32],
            command: wire::command_identity(b"allocate original exact request"),
            predecessor: genesis.head(),
            epoch: 1,
            before: *genesis.state(),
            after: wire::State {
                generation: 1,
                digest: [45; 32],
                payload: wire::payload_identity(&next_payload),
            },
            next_writer: e.writer,
            kind: wire::MUTATE,
        };
        let request = Request {
            op: DECIDE,
            capability: Vec::new(),
            authorization: sign(&keys[0], checked(change.encode())?),
            records: Vec::new(),
            payload: next_payload.clone(),
        };
        let committed = call(&a, &request)?;
        let competing = Change {
            request: [54; 32],
            ..change.clone()
        };
        assert!(
            call(
                &a,
                &Request {
                    op: DECIDE,
                    capability: Vec::new(),
                    authorization: sign(&keys[0], checked(competing.encode())?),
                    records: Vec::new(),
                    payload: next_payload.clone()
                }
            )
            .is_err()
        );
        // A missing local selection/lost reply retains the exact remote result;
        // reopening the genuine DB does not consume another revision or index.
        drop(a);
        let a = Store::open_with_clock(&p0, Arc::new(Metrics::default()), Arc::new(Clock))?;
        let exact = call(&a, &request)?;
        assert_eq!(committed.records, exact.records);
        assert_eq!(committed.payload, exact.payload);
        let mut conflicting = request.clone();
        conflicting.authorization = sign(
            &keys[0],
            checked(
                Change {
                    command: wire::command_identity(b"changed command under same id"),
                    ..change.clone()
                }
                .encode(),
            )?,
        );
        assert!(call(&a, &conflicting).is_err());
        let challenge = [46; 32];
        let q = query(&e, &keys[0], challenge);
        let oa = call(&a, &q)?;
        let ob = call(&b, &q)?;
        assert!(
            wire::Current::verify(
                &e,
                Some(genesis.floor()),
                challenge,
                [&oa.observation, &ob.observation],
                &oa.records,
                &oa.payload
            )
            .is_err()
        );
        call(
            &b,
            &Request {
                op: REPLICATE,
                capability: Vec::new(),
                authorization: q.authorization.clone(),
                records: committed.records.clone(),
                payload: next_payload.clone(),
            },
        )?;
        let oa = call(&a, &q)?;
        let ob = call(&b, &q)?;
        let current = checked(wire::Current::verify(
            &e,
            Some(genesis.floor()),
            challenge,
            [&oa.observation, &ob.observation],
            &oa.records,
            &oa.payload,
        ))?;
        let handoff = Change {
            request: [47; 32],
            command: wire::command_identity(b"approved standing peer"),
            predecessor: current.decision().head(),
            epoch: 1,
            before: *current.decision().state(),
            after: *current.decision().state(),
            next_writer: e.peers[1],
            kind: wire::HANDOFF,
            ..change.clone()
        };
        let transfer = call(
            &a,
            &Request {
                op: DECIDE,
                capability: Vec::new(),
                authorization: sign(&keys[1], checked(handoff.encode())?),
                records: Vec::new(),
                payload: next_payload.clone(),
            },
        )?;
        let handed = checked(VerifiedDecision::verify(
            &e,
            &transfer.records,
            &next_payload,
        ))?;
        let stale = Change {
            request: [48; 32],
            before: *current.decision().state(),
            after: wire::State {
                generation: 2,
                digest: [49; 32],
                payload: wire::payload_identity(&next_payload),
            },
            predecessor: current.decision().head(),
            ..change.clone()
        };
        assert!(
            call(
                &a,
                &Request {
                    op: DECIDE,
                    capability: Vec::new(),
                    authorization: sign(&keys[0], checked(stale.encode())?),
                    records: Vec::new(),
                    payload: next_payload.clone()
                }
            )
            .is_err()
        );
        // Historical exact retry remains observational after handoff.
        assert_eq!(call(&a, &request)?.records, committed.records);
        let fresh = SigningKey::from_bytes(&[50; 32]);
        let recover = Change {
            request: [51; 32],
            command: wire::command_identity(b"original independent recovery to fresh custody"),
            predecessor: handed.head(),
            epoch: 2,
            before: *handed.state(),
            after: *handed.state(),
            next_writer: fresh.verifying_key().to_bytes(),
            kind: wire::RECOVER,
            ..change
        };
        let recovered = call(
            &a,
            &Request {
                op: DECIDE,
                capability: Vec::new(),
                authorization: sign(&keys[2], checked(recover.encode())?),
                records: Vec::new(),
                payload: next_payload.clone(),
            },
        )?;
        let verified = checked(VerifiedDecision::verify(
            &e,
            &recovered.records,
            &next_payload,
        ))?;
        assert_eq!(verified.writer(), fresh.verifying_key().to_bytes());
        assert_eq!(verified.epoch(), 3);
        call(&a, &query(&e, &fresh, [52; 32]))?;
        assert!(call(&b, &query(&e, &fresh, [55; 32])).is_err());
        // B learns fresh C only from the independently recovery-signed exact
        // transition, not from an unrecognized C query or a force flag.
        for selected in [&transfer, &recovered] {
            let auth = checked(Record::parse(
                selected.records.last().ok_or(Error::Invalid)?,
                &e,
            ))?
            .authorization;
            call(
                &b,
                &Request {
                    op: REPLICATE,
                    capability: Vec::new(),
                    authorization: auth,
                    records: selected.records.clone(),
                    payload: next_payload.clone(),
                },
            )?;
        }
        let qa = query(&e, &fresh, [56; 32]);
        let ca = call(&a, &qa)?;
        let cb = call(&b, &qa)?;
        checked(wire::Current::verify(
            &e,
            Some(genesis.floor()),
            [56; 32],
            [&ca.observation, &cb.observation],
            &ca.records,
            &ca.payload,
        ))?;
        // An original exact replication retry observes history without
        // replacing either provider's newly selected writer/head.
        let old = call(
            &b,
            &Request {
                op: REPLICATE,
                capability: Vec::new(),
                authorization: request.authorization.clone(),
                records: committed.records.clone(),
                payload: next_payload.clone(),
            },
        )?;
        assert_eq!(old.records, committed.records);
        assert_eq!(call(&b, &qa)?.records, recovered.records);
        // Another correctly signed enrollment for the same root cannot create
        // a second allocator, including from a copy made before enrollment.
        let changed = Enrollment {
            scope: [53; 32],
            ..e.clone()
        };
        assert!(
            call(
                &a,
                &Request {
                    op: ENROLL,
                    capability: cap0,
                    authorization: sign(&keys[0], checked(changed.encode())?),
                    records: Vec::new(),
                    payload
                }
            )
            .is_err()
        );
        a.audit()?;
        b.audit()?;
        // The complete locked audit still detects ciphertext corruption even
        // after previously successful requests. Nothing caches current authority.
        let archive_key = row(1, checked(e.identity())?);
        let original = a.required(&archive_key, MAX_ARCHIVE)?;
        let mut corrupt = original.clone();
        *corrupt.last_mut().ok_or(Error::Invalid)? ^= 1;
        a.db.put_opt(&archive_key, corrupt, &durability())
            .map_err(|_| Error::StorageUnavailable)?;
        assert!(a.audit().is_err());
        a.db.put_opt(&archive_key, original, &durability())
            .map_err(|_| Error::StorageUnavailable)?;
        drop(a);
        let a = Store::open_with_clock(&p0, Arc::new(Metrics::default()), Arc::new(Clock))?;
        a.audit()?;
        Ok(())
    }
}
