//! Private master-Catalog authority, deliberately separate from account FENCE.
//!
//! Provider zero serializes decisions; provider one retains authentic decisions.
//! A usable current observation requires both challenged providers to agree.
//! The trusted native custody boundary supplies the private, keyed stable root
//! association. These signatures do not independently prove possession of a root.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};

pub type Id = [u8; 32];
pub const MUTATE: u8 = 1;
pub const HANDOFF: u8 = 2;
pub const RECOVER: u8 = 3;
pub const MAX_PAYLOAD: usize = 8 * 1024 * 1024 + 4096;
pub const MAX_DECISIONS: usize = 16384;
pub const MAX_RETAINED_BYTES: usize = 64 * 1024 * 1024;
const ENROLL_TAG: &[u8] = b"CECCATE\x01";
const CHANGE: &[u8] = b"CECCATC\x01";
const RECORD: &[u8] = b"CECCATR\x01";
const OBSERVE: &[u8] = b"CECCATO\x01";
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Bounds,
    Context,
    Signature,
    Conflict,
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn identity(domain: &[u8], raw: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-CATALOG-AUTHORITY-v1\0");
    h.update((domain.len() as u32).to_be_bytes());
    h.update(domain);
    h.update((raw.len() as u64).to_be_bytes());
    h.update(raw);
    h.finalize().into()
}
pub fn payload_identity(raw: &[u8]) -> Id {
    identity(b"encrypted-payload", raw)
}
pub fn command_identity(raw: &[u8]) -> Id {
    identity(b"canonical-command", raw)
}
pub fn signing_message(raw: &[u8]) -> Vec<u8> {
    let mut b = b"CEC-CATALOG-AUTHORITY-SIGNATURE-v1\0".to_vec();
    b.extend((raw.len() as u64).to_be_bytes());
    b.extend(raw);
    b
}
fn key(raw: Id) -> Result<VerifyingKey> {
    let k = VerifyingKey::from_bytes(&raw).map_err(|_| Error::Signature)?;
    if k.is_weak()
        || !k.to_edwards().is_torsion_free()
        || k.to_edwards().compress().to_bytes() != raw
    {
        return Err(Error::Signature);
    }
    Ok(k)
}
pub fn authenticate(raw: &[u8], signer: Id) -> Result<&[u8]> {
    let n = raw.len().checked_sub(64).ok_or(Error::Encoding)?;
    key(signer)?
        .verify_strict(
            &signing_message(&raw[..n]),
            &Signature::from_bytes(raw[n..].try_into().map_err(|_| Error::Encoding)?),
        )
        .map_err(|_| Error::Signature)?;
    Ok(&raw[..n])
}
fn nonzero(ids: &[Id]) -> Result<()> {
    if ids.iter().any(|v| *v == [0; 32]) {
        Err(Error::Context)
    } else {
        Ok(())
    }
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let v = self.raw.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(v)
    }
    fn id(&mut self) -> Result<Id> {
        self.take(32)?.try_into().map_err(|_| Error::Encoding)
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(
            self.take(8)?.try_into().map_err(|_| Error::Encoding)?,
        ))
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn tag(&mut self, t: &[u8]) -> Result<()> {
        if self.take(t.len())? != t {
            Err(Error::Encoding)
        } else {
            Ok(())
        }
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        if n > max {
            return Err(Error::Bounds);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Encoding)
        }
    }
}
fn blob(out: &mut Vec<u8>, raw: &[u8]) {
    out.extend((raw.len() as u32).to_be_bytes());
    out.extend(raw)
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct State {
    pub generation: u64,
    pub digest: Id,
    pub payload: Id,
}
impl State {
    fn put(&self, out: &mut Vec<u8>) {
        out.extend(self.generation.to_be_bytes());
        out.extend(self.digest);
        out.extend(self.payload)
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            generation: r.u64()?,
            digest: r.id()?,
            payload: r.id()?,
        })
    }
    fn validate(&self) -> Result<()> {
        nonzero(&[self.digest, self.payload])
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Provider {
    pub service: Id,
    pub key: Id,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Enrollment {
    pub network: Id,
    pub root: Id,
    pub scope: Id,
    pub derivation: Id,
    pub providers: [Provider; 2],
    pub peers: [Id; 2],
    pub recovery: Id,
    pub writer: Id,
    pub initial: State,
}
impl Enrollment {
    pub fn encode(&self) -> Result<Vec<u8>> {
        nonzero(&[
            self.network,
            self.root,
            self.scope,
            self.derivation,
            self.providers[0].service,
            self.providers[1].service,
        ])?;
        self.initial.validate()?;
        if self.providers[0].service == self.providers[1].service
            || self.providers[0].key == self.providers[1].key
            || self.peers[0] == self.peers[1]
            || self.peers.contains(&self.recovery)
            || !self.peers.contains(&self.writer)
        {
            return Err(Error::Context);
        }
        let distinct: std::collections::BTreeSet<_> = [
            self.providers[0].key,
            self.providers[1].key,
            self.peers[0],
            self.peers[1],
            self.recovery,
        ]
        .into_iter()
        .collect();
        if distinct.len() != 5 {
            return Err(Error::Context);
        }
        for k in [
            self.providers[0].key,
            self.providers[1].key,
            self.peers[0],
            self.peers[1],
            self.recovery,
        ] {
            key(k)?;
        }
        let mut b = ENROLL_TAG.to_vec();
        for id in [
            self.network,
            self.root,
            self.scope,
            self.derivation,
            self.providers[0].service,
            self.providers[0].key,
            self.providers[1].service,
            self.providers[1].key,
            self.peers[0],
            self.peers[1],
            self.recovery,
            self.writer,
        ] {
            b.extend(id)
        }
        self.initial.put(&mut b);
        Ok(b)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(ENROLL_TAG)?;
        let e = Self {
            network: r.id()?,
            root: r.id()?,
            scope: r.id()?,
            derivation: r.id()?,
            providers: [
                Provider {
                    service: r.id()?,
                    key: r.id()?,
                },
                Provider {
                    service: r.id()?,
                    key: r.id()?,
                },
            ],
            peers: [r.id()?, r.id()?],
            recovery: r.id()?,
            writer: r.id()?,
            initial: State::read(&mut r)?,
        };
        r.end()?;
        e.encode()?;
        Ok(e)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(identity(b"enrollment", &self.encode()?))
    }
    pub fn authenticate(raw: &[u8]) -> Result<Self> {
        let n = raw.len().checked_sub(64).ok_or(Error::Encoding)?;
        let e = Self::parse(&raw[..n])?;
        authenticate(raw, e.writer)?;
        Ok(e)
    }
    pub fn reader(&self, k: Id) -> Result<()> {
        if self.peers.contains(&k) || self.recovery == k {
            Ok(())
        } else {
            Err(Error::Context)
        }
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Change {
    pub lineage: Id,
    pub request: Id,
    pub command: Id,
    pub predecessor: Id,
    pub epoch: u64,
    pub before: State,
    pub after: State,
    pub next_writer: Id,
    pub kind: u8,
}
impl Change {
    pub fn encode(&self) -> Result<Vec<u8>> {
        nonzero(&[self.lineage, self.request, self.command, self.predecessor])?;
        key(self.next_writer)?;
        self.before.validate()?;
        self.after.validate()?;
        if self.epoch == 0 || !matches!(self.kind, MUTATE | HANDOFF | RECOVER) {
            return Err(Error::Context);
        }
        let mut b = CHANGE.to_vec();
        b.push(self.kind);
        for id in [self.lineage, self.request, self.command, self.predecessor] {
            b.extend(id)
        }
        b.extend(self.epoch.to_be_bytes());
        self.before.put(&mut b);
        self.after.put(&mut b);
        b.extend(self.next_writer);
        Ok(b)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(CHANGE)?;
        let c = Self {
            kind: r.byte()?,
            lineage: r.id()?,
            request: r.id()?,
            command: r.id()?,
            predecessor: r.id()?,
            epoch: r.u64()?,
            before: State::read(&mut r)?,
            after: State::read(&mut r)?,
            next_writer: r.id()?,
        };
        r.end()?;
        c.encode()?;
        Ok(c)
    }
    pub fn authenticate(raw: &[u8], previous: &VerifiedDecision) -> Result<Self> {
        let n = raw.len().checked_sub(64).ok_or(Error::Encoding)?;
        let c = Self::parse(&raw[..n])?;
        let signer = match c.kind {
            RECOVER => previous.enrollment.recovery,
            HANDOFF => c.next_writer,
            _ => previous.writer,
        };
        authenticate(raw, signer)?;
        c.check(previous)?;
        Ok(c)
    }
    pub fn check(&self, previous: &VerifiedDecision) -> Result<()> {
        if self.lineage != previous.enrollment.identity()?
            || self.predecessor != previous.head
            || self.epoch != previous.epoch
            || self.before != previous.state
        {
            return Err(Error::Conflict);
        }
        match self.kind {
            MUTATE
                if self.after.generation
                    == self.before.generation.checked_add(1).ok_or(Error::Bounds)?
                    && self.next_writer == previous.writer => {}
            HANDOFF
                if self.after == self.before
                    && previous.enrollment.peers.contains(&self.next_writer)
                    && self.next_writer != previous.writer
                    && self.epoch.checked_add(1).is_some() => {}
            RECOVER
                if self.after == self.before
                    && self.next_writer != previous.writer
                    && self.epoch.checked_add(1).is_some() => {}
            _ => return Err(Error::Conflict),
        }
        Ok(())
    }
}
/// A provider-zero-signed immutable header. Payload bytes are retained separately
/// in the same WAL batch; their exact commitment is part of this header.
#[derive(Clone, Debug)]
pub struct Record {
    pub index: u64,
    pub previous: Id,
    pub authorization: Vec<u8>,
    raw: Vec<u8>,
}
impl Record {
    pub fn body(index: u64, previous: Id, authorization: &[u8]) -> Result<Vec<u8>> {
        if index as usize >= MAX_DECISIONS || authorization.len() > 1024 {
            return Err(Error::Bounds);
        }
        let mut b = RECORD.to_vec();
        b.extend(index.to_be_bytes());
        b.extend(previous);
        blob(&mut b, authorization);
        Ok(b)
    }
    pub fn parse(raw: &[u8], enrollment: &Enrollment) -> Result<Self> {
        let body = authenticate(raw, enrollment.providers[0].key)?;
        let mut r = Reader::new(body);
        r.tag(RECORD)?;
        let index = r.u64()?;
        let previous = r.id()?;
        let authorization = r.blob(1024)?.to_vec();
        r.end()?;
        Self::body(index, previous, &authorization)?;
        Ok(Self {
            index,
            previous,
            authorization,
            raw: raw.to_vec(),
        })
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn identity(&self) -> Id {
        identity(b"decision", &self.raw)
    }
}
/// Authenticated historical decision, never by itself permission for a new write.
#[derive(Clone, Debug)]
pub struct VerifiedDecision {
    enrollment: Enrollment,
    change: Option<Change>,
    state: State,
    head: Id,
    epoch: u64,
    writer: Id,
    payload: Vec<u8>,
    records: Vec<Vec<u8>>,
}
impl VerifiedDecision {
    pub fn verify(enrollment: &Enrollment, records: &[Vec<u8>], payload: &[u8]) -> Result<Self> {
        enrollment.encode()?;
        if records.is_empty()
            || records.len() > MAX_DECISIONS
            || payload.is_empty()
            || payload.len() > MAX_PAYLOAD
        {
            return Err(Error::Bounds);
        }
        let mut current: Option<Self> = None;
        let mut requests = std::collections::BTreeSet::new();
        for (index, raw) in records.iter().enumerate() {
            let rec = Record::parse(raw, enrollment)?;
            if rec.index != index as u64 {
                return Err(Error::Conflict);
            }
            if index == 0 {
                if rec.previous != [0; 32]
                    || Enrollment::authenticate(&rec.authorization)? != *enrollment
                {
                    return Err(Error::Conflict);
                }
                current = Some(Self {
                    enrollment: enrollment.clone(),
                    change: None,
                    state: enrollment.initial,
                    head: rec.identity(),
                    epoch: 1,
                    writer: enrollment.writer,
                    payload: Vec::new(),
                    records: Vec::new(),
                });
            } else {
                let prior = current.as_ref().ok_or(Error::Conflict)?;
                if rec.previous != prior.head {
                    return Err(Error::Conflict);
                }
                let c = Change::authenticate(&rec.authorization, prior)?;
                if !requests.insert(c.request) {
                    return Err(Error::Conflict);
                }
                current = Some(Self {
                    enrollment: enrollment.clone(),
                    state: c.after,
                    head: rec.identity(),
                    epoch: if c.kind == MUTATE {
                        prior.epoch
                    } else {
                        prior.epoch.checked_add(1).ok_or(Error::Bounds)?
                    },
                    writer: c.next_writer,
                    change: Some(c),
                    payload: Vec::new(),
                    records: Vec::new(),
                });
            }
        }
        let mut selected = current.ok_or(Error::Conflict)?;
        if payload_identity(payload) != selected.state.payload {
            return Err(Error::Conflict);
        }
        selected.payload = payload.to_vec();
        selected.records = records.to_vec();
        Ok(selected)
    }
    pub fn enrollment(&self) -> &Enrollment {
        &self.enrollment
    }
    pub fn change(&self) -> Option<&Change> {
        self.change.as_ref()
    }
    pub fn state(&self) -> &State {
        &self.state
    }
    pub fn head(&self) -> Id {
        self.head
    }
    pub fn epoch(&self) -> u64 {
        self.epoch
    }
    pub fn writer(&self) -> Id {
        self.writer
    }
    pub fn payload(&self) -> &[u8] {
        &self.payload
    }
    pub fn records(&self) -> &[Vec<u8>] {
        &self.records
    }
    pub fn floor(&self) -> Floor {
        Floor {
            index: self.records.len() as u64 - 1,
            head: self.head,
        }
    }
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Floor {
    pub index: u64,
    pub head: Id,
}
/// Read authorization is exact challenge-bound standing entitlement. A caller
/// supplies fresh unpredictable challenge bytes; old observations are not current.
pub fn query_body(lineage: Id, challenge: Id, request: Id, reader: Id) -> Result<Vec<u8>> {
    nonzero(&[lineage, challenge, reader])?;
    key(reader)?;
    let mut b = b"CECCATQ\x01".to_vec();
    for id in [lineage, challenge, request, reader] {
        b.extend(id)
    }
    Ok(b)
}
pub fn authenticate_query(
    raw: &[u8],
    enrollment: &Enrollment,
    current_writer: Id,
) -> Result<(Id, Id)> {
    let mut r = Reader::new(
        raw.get(..raw.len().checked_sub(64).ok_or(Error::Encoding)?)
            .ok_or(Error::Encoding)?,
    );
    r.tag(b"CECCATQ\x01")?;
    let lineage = r.id()?;
    let challenge = r.id()?;
    let request = r.id()?;
    let reader = r.id()?;
    r.end()?;
    query_body(lineage, challenge, request, reader)?;
    if lineage != enrollment.identity()? {
        return Err(Error::Context);
    }
    if reader != current_writer {
        enrollment.reader(reader)?;
    }
    authenticate(raw, reader)?;
    Ok((challenge, request))
}
pub fn observation_body(
    enrollment: &Enrollment,
    domain: usize,
    challenge: Id,
    index: u64,
    head: Id,
) -> Result<Vec<u8>> {
    if domain > 1 || index as usize >= MAX_DECISIONS {
        return Err(Error::Bounds);
    }
    nonzero(&[challenge, head])?;
    let mut b = OBSERVE.to_vec();
    b.push(domain as u8);
    for id in [enrollment.identity()?, challenge, head] {
        b.extend(id)
    }
    b.extend(index.to_be_bytes());
    Ok(b)
}
fn check_observation(
    raw: &[u8],
    enrollment: &Enrollment,
    domain: usize,
    challenge: Id,
    selected: &VerifiedDecision,
) -> Result<()> {
    if authenticate(raw, enrollment.providers[domain].key)?
        != observation_body(
            enrollment,
            domain,
            challenge,
            selected.floor().index,
            selected.head,
        )?
    {
        return Err(Error::Conflict);
    }
    Ok(())
}
/// Two-provider challenged agreement plus complete prefix and an authenticated
/// retained floor. It is an observation, not a standalone future CAS permit.
#[derive(Debug)]
pub struct Current {
    decision: VerifiedDecision,
}
impl Current {
    pub fn verify(
        enrollment: &Enrollment,
        floor: Option<Floor>,
        challenge: Id,
        observations: [&[u8]; 2],
        records: &[Vec<u8>],
        payload: &[u8],
    ) -> Result<Self> {
        let decision = VerifiedDecision::verify(enrollment, records, payload)?;
        if let Some(f) = floor {
            let raw = records
                .get(usize::try_from(f.index).map_err(|_| Error::Bounds)?)
                .ok_or(Error::Conflict)?;
            if identity(b"decision", raw) != f.head {
                return Err(Error::Conflict);
            }
        }
        for (domain, raw) in observations.into_iter().enumerate() {
            check_observation(raw, enrollment, domain, challenge, &decision)?
        }
        Ok(Self { decision })
    }
    pub fn decision(&self) -> &VerifiedDecision {
        &self.decision
    }
    pub fn authorize_writer(&self, key: Id) -> Result<()> {
        if self.decision.writer == key {
            Ok(())
        } else {
            Err(Error::Conflict)
        }
    }
}

/// Existing object service capability bytes used only for initial namespace
/// enrollment. Keeping the fixed slot here does not import the provider graph.
pub const HEADER: usize = 2048;
pub const MAX_FRAME: usize = HEADER + MAX_PAYLOAD + MAX_DECISIONS * 1540;
pub const ENROLL: u8 = 1;
pub const DECIDE: u8 = 2;
pub const REPLICATE: u8 = 3;
pub const QUERY: u8 = 4;
#[derive(Clone, Debug)]
pub struct Request {
    pub op: u8,
    pub capability: Vec<u8>,
    pub authorization: Vec<u8>,
    pub records: Vec<Vec<u8>>,
    pub payload: Vec<u8>,
}
impl Request {
    pub fn encode(&self) -> Result<Vec<u8>> {
        // Capability slot ends at byte 512; the provider additionally checks its
        // exact maintained Capability length and signature before body ingress.
        if !matches!(self.op, ENROLL | DECIDE | REPLICATE | QUERY)
            || self.capability.len() > 492
            || self.authorization.len() > 1024
            || self.records.len() > MAX_DECISIONS
            || self.payload.len() > MAX_PAYLOAD
            || self.records.iter().any(|r| r.len() > 1536)
        {
            return Err(Error::Bounds);
        }
        let mut raw = vec![0; 4 + HEADER];
        raw[4..13].copy_from_slice(b"PNDRCATQ\x01");
        raw[13] = self.op;
        raw[14..16].copy_from_slice(&(self.capability.len() as u16).to_be_bytes());
        raw[16..18].copy_from_slice(&(self.authorization.len() as u16).to_be_bytes());
        raw[18..20].copy_from_slice(&(self.records.len() as u16).to_be_bytes());
        raw[20..24].copy_from_slice(&(self.payload.len() as u32).to_be_bytes());
        raw[24..24 + self.capability.len()].copy_from_slice(&self.capability);
        raw[516..516 + self.authorization.len()].copy_from_slice(&self.authorization);
        for r in &self.records {
            blob(&mut raw, r)
        }
        raw.extend(&self.payload);
        let declared = raw.len() - 4;
        raw[..4].copy_from_slice(&(declared as u32).to_be_bytes());
        Ok(raw)
    }
}
#[derive(Clone, Debug)]
pub struct Reply {
    pub records: Vec<Vec<u8>>,
    pub payload: Vec<u8>,
    pub observation: Vec<u8>,
}
impl Reply {
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        let n = u32::from_be_bytes(r.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        if n != raw.len() - 4 || n > MAX_FRAME {
            return Err(Error::Bounds);
        }
        r.tag(b"PNDRCATP\x01")?;
        if r.byte()? != 0 {
            return Err(Error::Conflict);
        }
        let count =
            u32::from_be_bytes(r.take(4)?.try_into().map_err(|_| Error::Encoding)?) as usize;
        if count > MAX_DECISIONS {
            return Err(Error::Bounds);
        }
        let mut records = Vec::new();
        for _ in 0..count {
            records.push(r.blob(1536)?.to_vec())
        }
        let payload = r.blob(MAX_PAYLOAD)?.to_vec();
        let observation = r.blob(1024)?.to_vec();
        r.end()?;
        Ok(Self {
            records,
            payload,
            observation,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn sign(key: &SigningKey, mut raw: Vec<u8>) -> Vec<u8> {
        raw.extend(key.sign(&signing_message(&raw)).to_bytes());
        raw
    }
    fn fixture() -> (Enrollment, [SigningKey; 5], Vec<Vec<u8>>, Vec<u8>) {
        let keys = [1, 2, 3, 4, 5].map(|v| SigningKey::from_bytes(&[v; 32]));
        let public = |i: usize| keys[i].verifying_key().to_bytes();
        let payload = b"encrypted initial complete Catalog".to_vec();
        let e = Enrollment {
            network: [10; 32],
            root: [11; 32],
            scope: [12; 32],
            derivation: [13; 32],
            providers: [
                Provider {
                    service: [14; 32],
                    key: public(0),
                },
                Provider {
                    service: [15; 32],
                    key: public(1),
                },
            ],
            peers: [public(2), public(3)],
            recovery: public(4),
            writer: public(2),
            initial: State {
                generation: 0,
                digest: [16; 32],
                payload: payload_identity(&payload),
            },
        };
        let authorization = sign(&keys[2], e.encode().unwrap());
        let record = sign(&keys[0], Record::body(0, [0; 32], &authorization).unwrap());
        (e, keys, vec![record], payload)
    }
    #[test]
    fn catalog_signed_prefix_handoff_fresh_recovery_and_challenged_current() {
        let (e, keys, mut records, initial) = fixture();
        let genesis = VerifiedDecision::verify(&e, &records, &initial).unwrap();
        let lineage = e.identity().unwrap();
        let payload = b"encrypted exact allocated Catalog".to_vec();
        let c = Change {
            lineage,
            request: [17; 32],
            command: command_identity(b"allocate exact original request"),
            predecessor: genesis.head(),
            epoch: 1,
            before: *genesis.state(),
            after: State {
                generation: 1,
                digest: [18; 32],
                payload: payload_identity(&payload),
            },
            next_writer: e.writer,
            kind: MUTATE,
        };
        let auth = sign(&keys[2], c.encode().unwrap());
        records.push(sign(
            &keys[0],
            Record::body(1, genesis.head(), &auth).unwrap(),
        ));
        let allocated = VerifiedDecision::verify(&e, &records, &payload).unwrap();
        let transfer = Change {
            request: [19; 32],
            command: command_identity(b"standing peer request"),
            predecessor: allocated.head(),
            epoch: 1,
            before: *allocated.state(),
            after: *allocated.state(),
            next_writer: e.peers[1],
            kind: HANDOFF,
            ..c.clone()
        };
        let auth = sign(&keys[3], transfer.encode().unwrap());
        records.push(sign(
            &keys[0],
            Record::body(2, allocated.head(), &auth).unwrap(),
        ));
        let handed = VerifiedDecision::verify(&e, &records, &payload).unwrap();
        assert_eq!(handed.epoch(), 2);
        // The original writer cannot use its former admitted epoch.
        let stale = sign(
            &keys[2],
            Change {
                request: [20; 32],
                ..c.clone()
            }
            .encode()
            .unwrap(),
        );
        assert!(Change::authenticate(&stale, &handed).is_err());
        // A standing peer authenticates handoff but cannot impersonate the
        // independently enrolled recovery authority for fresh destination C.
        let fresh = SigningKey::from_bytes(&[21; 32]);
        let recovery = Change {
            request: [22; 32],
            command: command_identity(b"independent recovery exact destination"),
            predecessor: handed.head(),
            epoch: 2,
            before: *handed.state(),
            after: *handed.state(),
            next_writer: fresh.verifying_key().to_bytes(),
            kind: RECOVER,
            ..c
        };
        assert!(
            Change::authenticate(&sign(&keys[2], recovery.encode().unwrap()), &handed).is_err()
        );
        let auth = sign(&keys[4], recovery.encode().unwrap());
        records.push(sign(
            &keys[0],
            Record::body(3, handed.head(), &auth).unwrap(),
        ));
        let recovered = VerifiedDecision::verify(&e, &records, &payload).unwrap();
        assert_eq!(recovered.epoch(), 3);
        let challenge = [23; 32];
        let obs0 = sign(
            &keys[0],
            observation_body(&e, 0, challenge, 3, recovered.head()).unwrap(),
        );
        let obs1 = sign(
            &keys[1],
            observation_body(&e, 1, challenge, 3, recovered.head()).unwrap(),
        );
        let current = Current::verify(
            &e,
            Some(genesis.floor()),
            challenge,
            [&obs0, &obs1],
            &records,
            &payload,
        )
        .unwrap();
        assert!(current.authorize_writer(e.writer).is_err());
        current
            .authorize_writer(fresh.verifying_key().to_bytes())
            .unwrap();
        assert!(
            Current::verify(
                &e,
                Some(genesis.floor()),
                [24; 32],
                [&obs0, &obs1],
                &records,
                &payload
            )
            .is_err()
        );
        let wrong = sign(
            &keys[1],
            observation_body(&e, 1, challenge, 2, handed.head()).unwrap(),
        );
        assert!(Current::verify(&e, None, challenge, [&obs0, &wrong], &records, &payload).is_err());
        assert!(VerifiedDecision::verify(&e, &records, &initial).is_err());
        let mut fork = records.clone();
        fork[1][31] ^= 1;
        assert!(VerifiedDecision::verify(&e, &fork, &payload).is_err());
        let query = sign(
            &fresh,
            query_body(
                lineage,
                challenge,
                [0; 32],
                fresh.verifying_key().to_bytes(),
            )
            .unwrap(),
        );
        assert!(authenticate_query(&query, &e, recovered.writer()).is_ok());
        assert!(authenticate_query(&query, &e, handed.writer()).is_err());
    }
    #[test]
    fn catalog_closed_codecs_refuse_trailing_and_changed_fields() {
        let (e, keys, records, payload) = fixture();
        let mut signed = sign(&keys[2], e.encode().unwrap());
        for i in 0..signed.len() {
            signed[i] ^= 1;
            assert!(Enrollment::authenticate(&signed).is_err());
            signed[i] ^= 1;
        }
        signed.push(0);
        assert!(Enrollment::authenticate(&signed).is_err());
        let req = Request {
            op: QUERY,
            capability: Vec::new(),
            authorization: vec![1; 200],
            records: Vec::new(),
            payload: Vec::new(),
        };
        assert_eq!(req.encode().unwrap().len(), 4 + HEADER);
        let _ = VerifiedDecision::verify(&e, &records, &payload).unwrap();
    }
}
