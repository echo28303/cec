//! Inactive PNDR publication wire v1. No consensus activation or monetary token.
//!
//! This file is also compiled by source inclusion in the separate mailbox graph.
//! It uses only the already selected sha2/strict Ed25519 implementations. Parsed
//! statements are DATA; only verified provider records authenticate decisions.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub type Id = [u8; 32];
pub const MAX_MEMBERS: usize = 54;
pub const MAX_SETS: usize = 12;
pub const MAX_STATEMENT: usize = 24 * 1024;
pub const MAX_TRANSACTIONS: usize = 16;
pub const RESERVED_METADATA: usize = 512 * 1024;
pub const MEMBER_BYTES: usize = 140;
pub const NATIVE_BINDING_BYTES: usize = 201;
pub const PUBLISH: u8 = 1;
pub const FENCE: u8 = 2;
pub const PREPARED_A: u8 = 1;
pub const PREPARED_B: u8 = 2;
pub const COMMIT: u8 = 3;
pub const ABORT: u8 = 4;
pub const RESOLVED_COMMIT: u8 = 5;
pub const RESOLVED_ABORT: u8 = 6;
pub const SETTLED_COMMIT: u8 = 7;
pub const SETTLED_ABORT: u8 = 8;
const PAIR: &[u8] = b"PNDRPUBP\x01";
const STATEMENT: &[u8] = b"PNDRPUBT\x01";
const INTENT: &[u8] = b"PNDRPUBI\x01";
const RECORD: &[u8] = b"PNDRPUBR\x01";
const SNAPSHOT: &[u8] = b"PNDRPUBO\x01";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Bounds,
    Context,
    Signature,
    Conflict,
}
pub type Result<T> = std::result::Result<T, Error>;

pub fn digest(bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-PUBLICATION-v1\0");
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
pub fn signature_message(body: &[u8]) -> Vec<u8> {
    let mut v = b"CEC-PNDR-PUBLICATION-AUTH-v1\0".to_vec();
    v.extend((body.len() as u32).to_be_bytes());
    v.extend(body);
    v
}
fn verify(key: Id, body: &[u8], signature: &[u8]) -> Result<()> {
    let key = VerifyingKey::from_bytes(&key).map_err(|_| Error::Signature)?;
    if key.is_weak()
        || key.to_edwards().compress().to_bytes() != key.to_bytes()
        || !key.to_edwards().is_torsion_free()
    {
        return Err(Error::Signature);
    }
    let signature: [u8; 64] = signature.try_into().map_err(|_| Error::Encoding)?;
    key.verify_strict(&signature_message(body), &Signature::from_bytes(&signature))
        .map_err(|_| Error::Signature)
}
struct Reader<'a> {
    bytes: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let v = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(v)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        if self.take(tag.len())? != tag {
            return Err(Error::Encoding);
        }
        Ok(())
    }
    fn end(&self) -> Result<()> {
        if self.at != self.bytes.len() {
            return Err(Error::Encoding);
        }
        Ok(())
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct Domain {
    pub service: Id,
    pub key: Id,
    pub enrollment: Id,
}
#[derive(Clone, PartialEq, Eq)]
pub struct Pair {
    pub original: [u8; 160],
    pub domains: [Domain; 2],
}
impl Pair {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.domains[0].service == self.domains[1].service
            || self.domains[0].key == self.domains[1].key
            || self.domains[0].enrollment == self.domains[1].enrollment
        {
            return Err(Error::Context);
        }
        let mut v = PAIR.to_vec();
        v.extend(self.original);
        for d in &self.domains {
            let key = VerifyingKey::from_bytes(&d.key).map_err(|_| Error::Signature)?;
            if key.is_weak()
                || key.to_edwards().compress().to_bytes() != d.key
                || !key.to_edwards().is_torsion_free()
                || d.service == [0; 32]
                || d.enrollment == [0; 32]
            {
                return Err(Error::Context);
            }
            v.extend(d.service);
            v.extend(d.key);
            v.extend(d.enrollment);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(PAIR)?;
        let original = r.array()?;
        let mut domain = || -> Result<Domain> {
            Ok(Domain {
                service: r.array()?,
                key: r.array()?,
                enrollment: r.array()?,
            })
        };
        let domains = [domain()?, domain()?];
        r.end()?;
        let p = Self { original, domains };
        if p.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(p)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
}

/// Exact already sealed opaque member associations; signature/protection and
/// retained-byte checks are performed by the actual provider before preparation.
#[derive(Clone, PartialEq, Eq)]
pub struct Closure {
    pub root: [u8; MEMBER_BYTES],
    pub members: Vec<[u8; MEMBER_BYTES]>,
    pub sets: Vec<[u8; 64]>,
}
impl Closure {
    fn encode_to(&self, v: &mut Vec<u8>) -> Result<()> {
        if self.members.is_empty()
            || self.members.len() > MAX_MEMBERS
            || self.sets.is_empty()
            || self.sets.len() > MAX_SETS
            || !self.members.contains(&self.root)
            || self.members.iter().collect::<BTreeSet<_>>().len() != self.members.len()
            || self.sets.iter().collect::<BTreeSet<_>>().len() != self.sets.len()
        {
            return Err(Error::Bounds);
        }
        v.extend(self.root);
        v.push(self.members.len() as u8);
        for m in &self.members {
            v.extend(m);
        }
        v.push(self.sets.len() as u8);
        for s in &self.sets {
            v.extend(s);
        }
        Ok(())
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        let root = r.array()?;
        let n = r.byte()? as usize;
        if n == 0 || n > MAX_MEMBERS {
            return Err(Error::Bounds);
        }
        let members = (0..n).map(|_| r.array()).collect::<Result<Vec<_>>>()?;
        let n = r.byte()? as usize;
        if n == 0 || n > MAX_SETS {
            return Err(Error::Bounds);
        }
        let sets = (0..n).map(|_| r.array()).collect::<Result<Vec<_>>>()?;
        Ok(Self {
            root,
            members,
            sets,
        })
    }
}

/// The actual native candidate and command are fixed before remote preparation.
#[derive(Clone, PartialEq, Eq)]
pub struct NativeBinding {
    pub parent: Id,
    pub head: Id,
    pub private_manifest: Id,
    pub public_record: Id,
    pub command: Id,
    pub command_kind: u8,
    pub archive_digest: Id,
    pub archive_length: u64,
}
impl NativeBinding {
    pub fn encode(&self) -> [u8; NATIVE_BINDING_BYTES] {
        let mut bytes = Vec::with_capacity(NATIVE_BINDING_BYTES);
        self.encode_to(&mut bytes);
        let mut out = [0u8; NATIVE_BINDING_BYTES];
        out.copy_from_slice(&bytes);
        out
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        let binding = Self::read(&mut r)?;
        r.end()?;
        Ok(binding)
    }
    fn encode_to(&self, v: &mut Vec<u8>) {
        for h in [
            self.parent,
            self.head,
            self.private_manifest,
            self.public_record,
            self.command,
        ] {
            v.extend(h);
        }
        v.push(self.command_kind);
        v.extend(self.archive_digest);
        v.extend(self.archive_length.to_be_bytes());
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            parent: r.array()?,
            head: r.array()?,
            private_manifest: r.array()?,
            public_record: r.array()?,
            command: r.array()?,
            command_kind: r.byte()?,
            archive_digest: r.array()?,
            archive_length: r.u64()?,
        })
    }
}
#[derive(Clone, PartialEq, Eq)]
pub struct Statement {
    pub pair: Id,
    pub request: Id,
    pub kind: u8,
    pub generation: u64,
    pub session: Id,
    pub native: NativeBinding,
    /// Exact original-catalog-discoverable owner-encrypted coordinator intent.
    pub intents: [[u8; MEMBER_BYTES]; 2],
    pub closure: [Closure; 2],
    /// Exact P3 Expected encodings, used only by the v2 FENCE transaction.
    pub expected: [[u8; 112]; 2],
    pub next_session: Id,
    pub next_grants: [Id; 2],
}
impl Statement {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_inner(false)
    }
    fn encode_inner(&self, preimage: bool) -> Result<Vec<u8>> {
        if !matches!(self.kind, PUBLISH | FENCE)
            || self.generation == 0
            || self.session == [0; 32]
            || self.request == [0; 32]
            || self.native.head == [0; 32]
            || self.native.command == [0; 32]
            || self.native.command_kind == 0
            || self.native.archive_digest == [0; 32]
            || self.native.archive_length == 0
        {
            return Err(Error::Encoding);
        }
        if self.kind == PUBLISH {
            if self.next_session != [0; 32]
                || self.next_grants != [[0; 32]; 2]
                || self.expected != [[0; 112]; 2]
                || self.native.head == self.native.parent
            {
                return Err(Error::Encoding);
            }
        } else if self.next_session == [0; 32]
            || self.next_session == self.session
            || self.next_grants.iter().any(|g| *g == [0; 32])
            || self.next_grants[0] == self.next_grants[1]
            || self.native.head != self.native.parent
            || self.generation.checked_add(1).is_none()
        {
            return Err(Error::Encoding);
        }
        let mut v = if preimage {
            INTENT.to_vec()
        } else {
            STATEMENT.to_vec()
        };
        v.extend(self.pair);
        v.extend(self.request);
        v.push(self.kind);
        v.extend(self.generation.to_be_bytes());
        v.extend(self.session);
        self.native.encode_to(&mut v);
        if preimage {
            if self.intents != [[0; MEMBER_BYTES]; 2] {
                return Err(Error::Context);
            }
        } else {
            for i in &self.intents {
                v.extend(i);
            }
        }
        for (i, c) in self.closure.iter().enumerate() {
            if preimage {
                if c.members.len() >= MAX_MEMBERS || c.members.contains(&[0; MEMBER_BYTES]) {
                    return Err(Error::Bounds);
                }
            } else if c.members.last() != Some(&self.intents[i]) {
                return Err(Error::Context);
            }
            c.encode_to(&mut v)?;
        }
        for e in self.expected {
            v.extend(e);
        }
        v.extend(self.next_session);
        for g in self.next_grants {
            v.extend(g);
        }
        if v.len() > MAX_STATEMENT {
            return Err(Error::Bounds);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_inner(raw, false)
    }
    fn parse_inner(raw: &[u8], preimage: bool) -> Result<Self> {
        if raw.len() > MAX_STATEMENT {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(if preimage { INTENT } else { STATEMENT })?;
        let pair = r.array()?;
        let request = r.array()?;
        let kind = r.byte()?;
        let generation = r.u64()?;
        let session = r.array()?;
        let native = NativeBinding::read(&mut r)?;
        let intents = if preimage {
            [[0; MEMBER_BYTES]; 2]
        } else {
            [r.array()?, r.array()?]
        };
        let closure = [Closure::read(&mut r)?, Closure::read(&mut r)?];
        let expected = [r.array()?, r.array()?];
        let next_session = r.array()?;
        let next_grants = [r.array()?, r.array()?];
        r.end()?;
        let s = Self {
            pair,
            request,
            kind,
            generation,
            session,
            native,
            intents,
            closure,
            expected,
            next_session,
            next_grants,
        };
        if s.encode_inner(preimage)? != raw {
            return Err(Error::Encoding);
        }
        Ok(s)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
    /// Recover the exact owner-authenticated preimage. Self associations are the
    /// final members; set grant/request names were allocated before encryption.
    pub fn intent(&self) -> Result<Intent> {
        self.encode()?;
        let mut template = self.clone();
        for c in &mut template.closure {
            c.members.pop();
        }
        template.intents = [[0; MEMBER_BYTES]; 2];
        Intent::new(template)
    }
}

/// Owner-authenticated encrypted intent excludes only its own future receipt
/// associations. It retains the exact base closure, roots, ordered set request
/// names, native head, command, epochs and every control request field.
pub struct Intent {
    template: Statement,
}
impl Intent {
    /// Authenticated preimage DATA; this does not finish the statement or
    /// supply either provider's still-required actual intent association.
    pub fn template(&self) -> &Statement {
        &self.template
    }
    pub fn new(template: Statement) -> Result<Self> {
        template.encode_inner(true)?;
        Ok(Self { template })
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Ok(Self {
            template: Statement::parse_inner(raw, true)?,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.template.encode_inner(true)
    }
    pub fn finish(self, associations: [[u8; MEMBER_BYTES]; 2]) -> Result<Statement> {
        let mut s = self.template;
        s.intents = associations;
        for (c, a) in s.closure.iter_mut().zip(associations) {
            c.members.push(a);
        }
        s.encode()?;
        Ok(s)
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct RecordFields {
    pub pair: Id,
    pub request: Id,
    pub statement: Id,
    pub revision: u64,
    pub previous: Id,
    pub peer_record: Id,
    pub phase: u8,
    pub domain: u8,
}
impl RecordFields {
    pub fn body(&self) -> Result<Vec<u8>> {
        if self.revision == 0
            || !matches!(
                (self.phase, self.domain),
                (
                    PREPARED_A | COMMIT | ABORT | SETTLED_COMMIT | SETTLED_ABORT,
                    0
                ) | (PREPARED_B | RESOLVED_COMMIT | RESOLVED_ABORT, 1)
            )
        {
            return Err(Error::Encoding);
        }
        let mut v = RECORD.to_vec();
        v.extend(self.pair);
        v.extend(self.request);
        v.extend(self.statement);
        if (self.phase == PREPARED_A) != (self.peer_record == [0; 32]) {
            return Err(Error::Encoding);
        }
        v.extend(self.revision.to_be_bytes());
        v.extend(self.previous);
        v.extend(self.peer_record);
        v.extend([self.phase, self.domain]);
        Ok(v)
    }
}
#[derive(Clone)]
pub struct Record {
    fields: RecordFields,
    raw: Vec<u8>,
}
impl Record {
    pub fn parse(raw: &[u8], pair: &Pair) -> Result<Self> {
        if raw.len() < 64 {
            return Err(Error::Encoding);
        }
        let (body, sig) = raw.split_at(raw.len() - 64);
        let mut r = Reader::new(body);
        r.tag(RECORD)?;
        let fields = RecordFields {
            pair: r.array()?,
            request: r.array()?,
            statement: r.array()?,
            revision: r.u64()?,
            previous: r.array()?,
            peer_record: r.array()?,
            phase: r.byte()?,
            domain: r.byte()?,
        };
        r.end()?;
        if fields.body()? != body || fields.pair != pair.identity()? {
            return Err(Error::Context);
        }
        verify(pair.domains[fields.domain as usize].key, body, sig)?;
        Ok(Self {
            fields,
            raw: raw.to_vec(),
        })
    }
    pub fn fields(&self) -> &RecordFields {
        &self.fields
    }
    pub fn bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn identity(&self) -> Id {
        digest(&self.raw)
    }
    pub fn matches(&self, s: &Statement, phase: u8) -> Result<()> {
        if self.fields.pair != s.pair
            || self.fields.request != s.request
            || self.fields.statement != s.identity()?
            || self.fields.phase != phase
        {
            return Err(Error::Conflict);
        }
        Ok(())
    }
}
/// Verification is required even if a transport reports success.
pub struct Committed {
    statement: Statement,
    records: [Record; 5],
}
impl Committed {
    pub fn verify(pair: &Pair, statement: Statement, raw: [&[u8]; 5]) -> Result<Self> {
        if statement.pair != pair.identity()? {
            return Err(Error::Context);
        }
        let records = [
            Record::parse(raw[0], pair)?,
            Record::parse(raw[1], pair)?,
            Record::parse(raw[2], pair)?,
            Record::parse(raw[3], pair)?,
            Record::parse(raw[4], pair)?,
        ];
        for (r, p) in records.iter().zip([
            PREPARED_A,
            PREPARED_B,
            COMMIT,
            RESOLVED_COMMIT,
            SETTLED_COMMIT,
        ]) {
            r.matches(&statement, p)?;
        }
        for i in 1..5 {
            if records[i].fields.peer_record != records[i - 1].identity() {
                return Err(Error::Conflict);
            }
        }
        for (old, new) in [(0, 2), (2, 4), (1, 3)] {
            if records[new].fields.previous != records[old].identity()
                || records[old].fields.revision.checked_add(1) != Some(records[new].fields.revision)
            {
                return Err(Error::Conflict);
            }
        }
        Ok(Self { statement, records })
    }
    pub fn statement(&self) -> &Statement {
        &self.statement
    }
    pub fn records(&self) -> &[Record; 5] {
        &self.records
    }
}

#[derive(Clone, PartialEq, Eq)]
pub struct SnapshotFields {
    pub pair: Id,
    pub challenge: Id,
    pub generation: u64,
    pub session: Id,
    pub head: Id,
    pub publication: Id,
    pub revision: u64,
    pub cut: Id,
    pub pending: Id,
    pub ready: bool,
    pub domain: u8,
}
impl SnapshotFields {
    pub fn body(&self) -> Result<Vec<u8>> {
        if self.domain > 1
            || self.generation == 0
            || self.session == [0; 32]
            || (self.ready && self.pending != [0; 32])
        {
            return Err(Error::Encoding);
        }
        let mut v = SNAPSHOT.to_vec();
        v.extend(self.pair);
        v.extend(self.challenge);
        v.extend(self.generation.to_be_bytes());
        v.extend(self.session);
        v.extend(self.head);
        v.extend(self.publication);
        v.extend(self.revision.to_be_bytes());
        v.extend(self.cut);
        v.extend(self.pending);
        v.extend([u8::from(self.ready), self.domain]);
        Ok(v)
    }
}
pub struct Snapshot {
    fields: SnapshotFields,
}
impl Snapshot {
    pub fn verify(raw: &[u8], pair: &Pair, challenge: Id, domain: u8) -> Result<Self> {
        if raw.len() < 64 {
            return Err(Error::Encoding);
        }
        let (body, sig) = raw.split_at(raw.len() - 64);
        let mut r = Reader::new(body);
        r.tag(SNAPSHOT)?;
        let pair_id = r.array()?;
        let nonce = r.array()?;
        let generation = r.u64()?;
        let session = r.array()?;
        let head = r.array()?;
        let publication = r.array()?;
        let revision = r.u64()?;
        let cut = r.array()?;
        let pending = r.array()?;
        let ready = match r.byte()? {
            0 => false,
            1 => true,
            _ => return Err(Error::Encoding),
        };
        let returned = r.byte()?;
        r.end()?;
        let fields = SnapshotFields {
            pair: pair_id,
            challenge: nonce,
            generation,
            session,
            head,
            publication,
            revision,
            cut,
            pending,
            ready,
            domain: returned,
        };
        if fields.body()? != body
            || pair_id != pair.identity()?
            || nonce != challenge
            || returned != domain
            || domain > 1
        {
            return Err(Error::Context);
        }
        verify(pair.domains[domain as usize].key, body, sig)?;
        Ok(Self { fields })
    }
    pub fn fields(&self) -> &SnapshotFields {
        &self.fields
    }
}
