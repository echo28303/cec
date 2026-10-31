//! Inactive PNDR publication wire v1. No consensus activation or monetary token.
//!
//! This file is also compiled by source inclusion in the separate mailbox graph.
//! It uses only the already selected sha2/strict Ed25519 implementations. Parsed
//! statements are DATA; only verified provider records authenticate decisions.
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
#[path = "pndr_s28_capacity.rs"]
pub mod s28_capacity;
pub use s28_capacity::{DposI5Local, S28Local};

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

/// Finite publication limits. Selecting a value is DATA, not enrollment authority.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Capacity {
    Legacy,
    S18LabV1,
    S28LocalV1,
    DposI5LocalV1,
}
impl Capacity {
    pub const fn is_extended_local(self) -> bool {
        matches!(self, Self::S28LocalV1 | Self::DposI5LocalV1)
    }
    /// Bound selected by authenticated enrollment/profile, never a timer.
    pub const fn max_native_height(self) -> u64 {
        match self {
            Self::S28LocalV1 => S28Local::MAX_NATIVE_HEIGHT,
            Self::DposI5LocalV1 => DposI5Local::MAX_NATIVE_HEIGHT,
            Self::Legacy | Self::S18LabV1 => u64::MAX,
        }
    }
    pub const fn max_members(self) -> usize {
        match self {
            Self::Legacy => MAX_MEMBERS,
            Self::S18LabV1 => 160,
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_MEMBERS,
        }
    }
    pub const fn max_sets(self) -> usize {
        match self {
            Self::Legacy => MAX_SETS,
            Self::S18LabV1 => 32,
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_SETS,
        }
    }
    pub const fn max_statement(self) -> usize {
        match self {
            Self::Legacy => MAX_STATEMENT,
            Self::S18LabV1 => 50 * 1024,
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_STATEMENT_BYTES,
        }
    }
    pub const fn max_body(self) -> usize {
        match self {
            Self::Legacy => 32768,
            Self::S18LabV1 => 65536 - 420,
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_BODY_BYTES,
        }
    }
    pub const fn reserved_metadata(self) -> usize {
        match self {
            Self::Legacy => RESERVED_METADATA,
            Self::S18LabV1 => 2 * 1024 * 1024,
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::METADATA_BYTES,
        }
    }
    pub fn identity(self) -> Id {
        match self {
            Self::Legacy => [0; 32],
            Self::S18LabV1 => digest(b"CEC-PNDR-S18-LAB-CAPACITY-v1\0members=160;sets=32;statement=51200;body=65116;transactions=16;metadata=2097152"),
            Self::S28LocalV1 => S28Local::identity(),
            Self::DposI5LocalV1 => DposI5Local::identity(),
        }
    }
    pub const fn max_transactions(self) -> usize {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_PUBLICATIONS,
            _ => MAX_TRANSACTIONS,
        }
    }
    pub const fn max_object(self) -> usize {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_OBJECT_BYTES,
            _ => 65536,
        }
    }
    pub const fn max_catalog_events(self) -> usize {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => S28Local::MAX_CATALOG_EVENTS,
            Self::S18LabV1 | Self::Legacy => 256,
        }
    }
    pub fn config_binding(self, namespace: Id, account: Id, policy: Id, lane: Id) -> Id {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => {
                let mut bytes = if self == Self::DposI5LocalV1 {
                    b"CEC-PNDR-DPOS-I5-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
                } else {
                    b"CEC-PNDR-S28-LOCAL-SERVICE-CONFIG-v1\0".to_vec()
                };
                bytes.extend(self.identity());
                for id in [namespace, account, policy, lane] {
                    bytes.extend(id);
                }
                digest(&bytes)
            }
            _ => s18_config_binding(namespace, account, policy, lane),
        }
    }
    fn prefix(self, legacy: &[u8]) -> Vec<u8> {
        let mut out = legacy.to_vec();
        if self != Self::Legacy {
            *out.last_mut().expect("nonempty wire tag") = match self {
                Self::DposI5LocalV1 => 4,
                Self::S28LocalV1 => 3,
                _ => 2,
            };
            out.extend(self.identity());
        }
        out
    }
    fn read(r: &mut Reader<'_>, legacy: &[u8]) -> Result<Self> {
        let tag = r.take(legacy.len())?;
        if tag == legacy {
            return Ok(Self::Legacy);
        }
        let mut extended = legacy.to_vec();
        *extended.last_mut().ok_or(Error::Encoding)? = 2;
        if tag == extended {
            if r.array::<32>()? != Self::S18LabV1.identity() {
                return Err(Error::Context);
            }
            return Ok(Self::S18LabV1);
        }
        *extended.last_mut().ok_or(Error::Encoding)? = 3;
        if tag == extended {
            if r.array::<32>()? != Self::S28LocalV1.identity() {
                return Err(Error::Context);
            }
            return Ok(Self::S28LocalV1);
        }
        *extended.last_mut().ok_or(Error::Encoding)? = 4;
        if tag != extended {
            return Err(Error::Encoding);
        }
        if r.array::<32>()? != Self::DposI5LocalV1.identity() {
            return Err(Error::Context);
        }
        Ok(Self::DposI5LocalV1)
    }
}

/// Bind the S18 profile to original service configuration and signed grants.
/// Callers must compare the result to independently retained enrollment fields.
pub fn s18_config_binding(namespace: Id, account: Id, policy: Id, lane: Id) -> Id {
    let mut bytes = b"CEC-PNDR-S18-LAB-SERVICE-CONFIG-v1\0".to_vec();
    bytes.extend(Capacity::S18LabV1.identity());
    for id in [namespace, account, policy, lane] {
        bytes.extend(id);
    }
    digest(&bytes)
}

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
    pub capacity: Capacity,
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
        let mut v = self.capacity.prefix(PAIR);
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
        Self::parse_for_capacity(raw, Capacity::Legacy)
    }
    pub fn parse_for_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        let pair = Self::parse_any(raw)?;
        if pair.capacity != capacity {
            return Err(Error::Context);
        }
        Ok(pair)
    }
    /// Parse bounded DATA only. The encoded capacity never authorizes its use.
    pub fn parse_any(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        let capacity = Capacity::read(&mut r, PAIR)?;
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
        let p = Self {
            capacity,
            original,
            domains,
        };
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
    fn encode_to(&self, v: &mut Vec<u8>, capacity: Capacity) -> Result<()> {
        if self.members.is_empty()
            || self.members.len() > capacity.max_members()
            || (!capacity.is_extended_local() && self.members.len() > u8::MAX as usize)
            || self.sets.is_empty()
            || self.sets.len() > capacity.max_sets()
            || (!capacity.is_extended_local() && self.sets.len() > u8::MAX as usize)
            || !self.members.contains(&self.root)
            || self.members.iter().collect::<BTreeSet<_>>().len() != self.members.len()
            || self.sets.iter().collect::<BTreeSet<_>>().len() != self.sets.len()
        {
            return Err(Error::Bounds);
        }
        v.extend(self.root);
        if capacity.is_extended_local() {
            v.extend(
                u32::try_from(self.members.len())
                    .map_err(|_| Error::Bounds)?
                    .to_be_bytes(),
            );
        } else {
            v.push(self.members.len() as u8);
        }
        for m in &self.members {
            v.extend(m);
        }
        if capacity.is_extended_local() {
            v.extend(
                u32::try_from(self.sets.len())
                    .map_err(|_| Error::Bounds)?
                    .to_be_bytes(),
            );
        } else {
            v.push(self.sets.len() as u8);
        }
        for s in &self.sets {
            v.extend(s);
        }
        Ok(())
    }
    fn read(r: &mut Reader<'_>, capacity: Capacity) -> Result<Self> {
        let root = r.array()?;
        let n = if capacity.is_extended_local() {
            u32::from_be_bytes(r.array()?) as usize
        } else {
            r.byte()? as usize
        };
        if n == 0 || n > capacity.max_members() {
            return Err(Error::Bounds);
        }
        let members = (0..n).map(|_| r.array()).collect::<Result<Vec<_>>>()?;
        let n = if capacity.is_extended_local() {
            u32::from_be_bytes(r.array()?) as usize
        } else {
            r.byte()? as usize
        };
        if n == 0 || n > capacity.max_sets() {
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
    pub capacity: Capacity,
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
            self.capacity.prefix(INTENT)
        } else {
            self.capacity.prefix(STATEMENT)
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
                if c.members.len() >= self.capacity.max_members()
                    || c.members.contains(&[0; MEMBER_BYTES])
                {
                    return Err(Error::Bounds);
                }
            } else if c.members.last() != Some(&self.intents[i]) {
                return Err(Error::Context);
            }
            c.encode_to(&mut v, self.capacity)?;
        }
        for e in self.expected {
            v.extend(e);
        }
        v.extend(self.next_session);
        for g in self.next_grants {
            v.extend(g);
        }
        if v.len() > self.capacity.max_statement() {
            return Err(Error::Bounds);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_for_capacity(raw, Capacity::Legacy)
    }
    pub fn parse_for_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        if raw.len() > capacity.max_statement() {
            return Err(Error::Bounds);
        }
        let mut reader = Reader::new(raw);
        if Capacity::read(&mut reader, STATEMENT)? != capacity {
            return Err(Error::Context);
        }
        let statement = Self::parse_inner(raw, false)?;
        if statement.capacity != capacity {
            return Err(Error::Context);
        }
        Ok(statement)
    }
    /// Parse bounded DATA only; authenticate the enrollment before applying it.
    pub fn parse_any(raw: &[u8]) -> Result<Self> {
        Self::parse_inner(raw, false)
    }
    fn parse_inner(raw: &[u8], preimage: bool) -> Result<Self> {
        if raw.len() > Capacity::S28LocalV1.max_statement() {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        let capacity = Capacity::read(&mut r, if preimage { INTENT } else { STATEMENT })?;
        if raw.len() > capacity.max_statement() {
            return Err(Error::Bounds);
        }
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
        let closure = [
            Closure::read(&mut r, capacity)?,
            Closure::read(&mut r, capacity)?,
        ];
        let expected = [r.array()?, r.array()?];
        let next_session = r.array()?;
        let next_grants = [r.array()?, r.array()?];
        r.end()?;
        let s = Self {
            capacity,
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
        Self::parse_for_capacity(raw, Capacity::Legacy)
    }
    pub fn parse_for_capacity(raw: &[u8], capacity: Capacity) -> Result<Self> {
        if raw.len() > capacity.max_statement() {
            return Err(Error::Bounds);
        }
        let mut reader = Reader::new(raw);
        if Capacity::read(&mut reader, INTENT)? != capacity {
            return Err(Error::Context);
        }
        let intent = Self::parse_any(raw)?;
        if intent.template.capacity != capacity {
            return Err(Error::Context);
        }
        Ok(intent)
    }
    /// Parse bounded DATA only; the profile must come from original enrollment.
    pub fn parse_any(raw: &[u8]) -> Result<Self> {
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
        if statement.capacity != pair.capacity || statement.pair != pair.identity()? {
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

#[cfg(test)]
mod capacity_tests {
    use super::*;
    use ed25519_dalek::SigningKey;

    fn statement(capacity: Capacity, members: usize, sets: usize) -> Statement {
        let closure = |domain: u8| {
            let members: Vec<_> = (0..members)
                .map(|i| {
                    let mut member = [domain; MEMBER_BYTES];
                    member[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    member
                })
                .collect();
            Closure {
                root: members[0],
                members,
                sets: (0..sets).map(|i| [i as u8; 64]).collect(),
            }
        };
        let closure = [closure(1), closure(2)];
        Statement {
            capacity,
            pair: [1; 32],
            request: [2; 32],
            kind: PUBLISH,
            generation: 1,
            session: [3; 32],
            native: NativeBinding {
                parent: [0; 32],
                head: [4; 32],
                private_manifest: [5; 32],
                public_record: [6; 32],
                command: [7; 32],
                command_kind: 1,
                archive_digest: [8; 32],
                archive_length: 1,
            },
            intents: [
                *closure[0].members.last().unwrap(),
                *closure[1].members.last().unwrap(),
            ],
            closure,
            expected: [[0; 112]; 2],
            next_session: [0; 32],
            next_grants: [[0; 32]; 2],
        }
    }

    #[test]
    fn i5_capacity_is_distinct_and_preserves_existing_local_quotas() {
        let old = Capacity::S28LocalV1;
        let i5 = Capacity::DposI5LocalV1;
        assert_eq!(old.max_native_height(), 128);
        assert_eq!(i5.max_native_height(), 4096);
        assert_ne!(old.identity(), i5.identity());
        assert_eq!(old.max_members(), i5.max_members());
        assert_eq!(old.max_sets(), i5.max_sets());
        assert_eq!(old.max_statement(), i5.max_statement());
        assert_eq!(old.max_body(), i5.max_body());
        assert_eq!(old.max_object(), i5.max_object());
        assert_eq!(old.max_transactions(), i5.max_transactions());
        assert_eq!(old.max_catalog_events(), i5.max_catalog_events());
        assert_eq!(old.reserved_metadata(), i5.reserved_metadata());
        assert_ne!(
            old.config_binding([1; 32], [2; 32], [3; 32], [4; 32]),
            i5.config_binding([1; 32], [2; 32], [3; 32], [4; 32]),
        );
        for selected in [old, i5] {
            let value = statement(selected, 300, 1);
            let raw = value.encode().unwrap();
            assert!(Statement::parse_for_capacity(&raw, selected).unwrap() == value);
            let foreign = if selected == old { i5 } else { old };
            assert!(Statement::parse_for_capacity(&raw, foreign).is_err());
            let mut disguised = raw;
            disguised[8] = if selected == old { 4 } else { 3 };
            assert!(Statement::parse_any(&disguised).is_err());
        }
    }

    #[test]
    fn s28_wide_closure_is_bounded_and_profile_bound() {
        let capacity = Capacity::S28LocalV1;
        let mut maximum = statement(capacity, capacity.max_members(), 1);
        for closure in &mut maximum.closure {
            closure.sets = (0..capacity.max_sets())
                .map(|i| {
                    let mut set = [0; 64];
                    set[..8].copy_from_slice(&(i as u64).to_be_bytes());
                    set
                })
                .collect();
        }
        let raw = maximum.encode().unwrap();
        assert_eq!(raw.len(), 1_714_747);
        assert!(raw.len() < capacity.max_statement());
        assert!(Statement::parse_for_capacity(&raw, capacity).unwrap() == maximum);
        let intent = maximum.intent().unwrap().encode().unwrap();
        assert!(intent.len() <= S28Local::CONTROL_PLAINTEXT_BYTES);
        assert!(raw.len() + 5 * (247 + 4) + 5 <= capacity.max_body());
        assert!(Statement::parse_for_capacity(&raw, Capacity::S18LabV1).is_err());
        assert!(Statement::parse(&raw).is_err());
        assert!(
            statement(capacity, capacity.max_members() + 1, 1)
                .encode()
                .is_err()
        );
        let mut unknown = raw;
        unknown[9] ^= 1;
        assert!(Statement::parse_any(&unknown).is_err());
        // The whole prospectively funded envelope fits its existing codecs;
        // this arithmetic is not an executed maximum-size service campaign.
        assert_eq!(S28Local::MAX_PRIVATE_GENERATIONS, 385);
        assert!(9 * S28Local::MAX_SEND_GENERATIONS + 96 < S28Local::MAX_PRIVATE_GENERATIONS as u64);
        assert_eq!(S28Local::MAX_PUBLICATIONS, 352);
        assert_eq!(S28Local::MAX_MEMBERS, 5636);
        assert_eq!(S28Local::MAX_SETS, 1058);
        assert_eq!(S28Local::COMPLETION_RECORDS, 2116);
        assert_eq!(S28Local::MAX_CATALOG_EVENTS, 8810);
        assert_eq!(S28Local::NAMESPACE_OBJECTS, 6156);
        assert_eq!(S28Local::PUT_OBJECTS, [2824, 4928, 353]);
        assert!(S28Local::PUT_BYTES.iter().sum::<u64>() <= S28Local::PROTECTED_BYTES);
        assert!(
            S28Local::PUT_OBJECTS
                .iter()
                .all(|n| *n <= S28Local::NAMESPACE_OBJECTS)
        );
        assert_eq!(S28Local::MAX_EXPORT_MARKS, 213504);
        assert_eq!(S28Local::ARCHIVE_CHUNK_BYTES, 8 * 1024 * 1024);
        assert!(S28Local::ARCHIVE_CHUNK_BYTES <= S28Local::MAX_OBJECT_BYTES);
        assert!(S28Local::MAX_OBJECT_BYTES < 65 * 1024 * 1024);
        assert!(S28Local::MAX_MEMBERS < u16::MAX as usize);
        let control_pieces = S28Local::CONTROL_PLAINTEXT_BYTES.div_ceil(7000);
        assert_eq!(control_pieces, u8::MAX as usize);
        assert!(
            S28Local::CONTROL_PLAINTEXT_BYTES + control_pieces * 1239 + 17
                <= S28Local::CONTROL_SEALED_BYTES
        );
        assert!(S28Local::CONTROL_SEALED_BYTES <= S28Local::MAX_OBJECT_BYTES);
        let protected = S28Local::MAX_PUBLICATIONS as u64
            * (S28Local::SEALED_ARCHIVE_BYTES + 5623 + S28Local::CONTROL_SEALED_BYTES as u64)
            + 3 * S28Local::ARCHIVE_CHUNK_BYTES as u64
            + S28Local::CONTROL_SEALED_BYTES as u64;
        assert!(protected <= S28Local::PROTECTED_BYTES);
        assert_eq!(
            S28Local::NAMESPACE_BYTES,
            S28Local::PROTECTED_BYTES
                + S28Local::COMPLETION_BYTES
                + 8 * S28Local::MAX_OBJECT_BYTES as u64
        );
        let catalog_metadata = S28Local::MAX_CATALOG_EVENTS * (1619 + 10) + 42 + 2 * 8192;
        assert!(
            catalog_metadata + S28Local::MAX_PUBLICATIONS * S28Local::MAX_BODY_BYTES
                < S28Local::METADATA_BYTES
        );
        assert!(
            2 * S28Local::PROTECTED_BYTES as usize + 2 * S28Local::MAX_MEMBERS * (140 + 4) + 14
                <= S28Local::MAX_INVENTORY_BYTES
        );
        assert!(
            S28Local::INITIAL_CIPHERTEXT_BYTES
                + S28Local::MAX_PRIVATE_GENERATIONS as u64 * S28Local::GENERATION_GROWTH_BYTES
                <= S28Local::CIPHERTEXT_ANCESTRY_BYTES
        );
        let export_metadata = b"CEC-WALLET-JOINT-EXPORT-v2\n".len() as u64
            + 4
            + 4096
            + 4
            + 3 * (32 + 4 + 1024 * 1024)
            + 4
            + 2048
            + 36;
        assert!(
            S28Local::CIPHERTEXT_ANCESTRY_BYTES + export_metadata < S28Local::RAW_ARCHIVE_BYTES
        );
        assert!(
            S28Local::RAW_ARCHIVE_BYTES.div_ceil(15173) * (16384 + 4) + 13
                < S28Local::SEALED_ARCHIVE_BYTES
        );
        assert_eq!(S28Local::MAX_NATIVE_HEIGHT, 128);
        assert_eq!(S28Local::FUNDED_SECONDS, 604800);
    }

    #[test]
    fn legacy_wire_bytes_and_profile_refusals() {
        let legacy = statement(Capacity::Legacy, MAX_MEMBERS, MAX_SETS);
        let raw = legacy.encode().unwrap();
        assert!(Statement::parse(&raw).unwrap() == legacy);
        let mut extended = legacy.clone();
        extended.capacity = Capacity::S18LabV1;
        let new = extended.encode().unwrap();
        // Existing v1 payload, digest input and signed record meaning are
        // unchanged; the additive profile occupies a distinct tag and ID.
        assert_eq!(&raw[..9], STATEMENT);
        assert_eq!(&new[41..], &raw[9..]);
        assert_ne!(legacy.identity().unwrap(), extended.identity().unwrap());
        assert!(Statement::parse(&new).is_err());
        assert!(Statement::parse_for_capacity(&raw, Capacity::S18LabV1).is_err());
        assert!(Statement::parse_for_capacity(&new, Capacity::S18LabV1).unwrap() == extended);
        let intent = extended.intent().unwrap().encode().unwrap();
        assert!(Intent::parse(&intent).is_err());
        assert!(Intent::parse_for_capacity(&intent, Capacity::S18LabV1).is_ok());
        let mut unknown = new;
        unknown[9] ^= 1;
        assert!(Statement::parse_any(&unknown).is_err());
    }

    #[test]
    fn finite_extended_boundaries_and_reserved_intent_member() {
        let capacity = Capacity::S18LabV1;
        let maximum = statement(capacity, capacity.max_members(), capacity.max_sets());
        let raw = maximum.encode().unwrap();
        assert_eq!(raw.len(), 1199 + 32 + 2 * 160 * MEMBER_BYTES + 2 * 32 * 64);
        assert!(raw.len() <= capacity.max_statement());
        assert!(Statement::parse(&raw).is_err());
        assert!(Statement::parse_for_capacity(&raw, capacity).unwrap() == maximum);
        assert!(maximum.intent().unwrap().finish(maximum.intents).unwrap() == maximum);
        assert!(
            statement(capacity, capacity.max_members() + 1, 1)
                .encode()
                .is_err()
        );
        assert!(
            statement(capacity, 2, capacity.max_sets() + 1)
                .encode()
                .is_err()
        );
        let mut full_template = maximum;
        full_template.intents = [[0; MEMBER_BYTES]; 2];
        assert!(Intent::new(full_template).is_err());
        assert!(
            Statement::parse_for_capacity(&vec![0; capacity.max_statement() + 1], capacity)
                .is_err()
        );
    }

    #[test]
    fn original_pair_and_service_configuration_bind_profile() {
        let pair = Pair {
            capacity: Capacity::Legacy,
            original: [1; 160],
            domains: std::array::from_fn(|i| Domain {
                service: [i as u8 + 1; 32],
                key: SigningKey::from_bytes(&[i as u8 + 3; 32])
                    .verifying_key()
                    .to_bytes(),
                enrollment: [i as u8 + 5; 32],
            }),
        };
        let legacy = pair.encode().unwrap();
        let mut extended = pair.clone();
        extended.capacity = Capacity::S18LabV1;
        let raw = extended.encode().unwrap();
        assert_eq!(&raw[41..], &legacy[9..]);
        assert!(Pair::parse(&raw).is_err());
        assert!(Pair::parse_for_capacity(&raw, Capacity::S18LabV1).unwrap() == extended);
        assert_ne!(pair.identity().unwrap(), extended.identity().unwrap());
        let mut wrong = statement(Capacity::Legacy, 2, 1);
        wrong.pair = extended.identity().unwrap();
        assert!(Committed::verify(&extended, wrong, [&[]; 5]).is_err());
        let config = s18_config_binding([1; 32], [2; 32], [3; 32], [4; 32]);
        for changed in 0..4 {
            let mut fields = [[1; 32], [2; 32], [3; 32], [4; 32]];
            fields[changed][0] ^= 1;
            assert_ne!(
                config,
                s18_config_binding(fields[0], fields[1], fields[2], fields[3])
            );
        }
    }
}
