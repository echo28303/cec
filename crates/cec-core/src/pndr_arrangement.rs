//! Inactive S13 finite enrollment, migration proof and native-anchor DATA.
//! No codec or service signature supplies owner authentication, complete native
//! replay, funded admission, durable storage, or a current-writer capability.
//! The original enrollment is authenticated by the existing owner recovery kit.
use super::pndr_directory::{self as directory, VerifiedDirectory};
use super::pndr_publication::{self as publication, Domain, Id, NativeBinding, Pair};
use super::pndr_terminal::{TerminalFloor, TerminalPhase, TerminalPrefix};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};

pub const MAX_REPLACEMENTS: u64 = 2;
pub const ENROLLMENT_BYTES: usize = 996;
/// Explicit fresh S21 enrollment: unchanged v1 body plus reviewed capacity ID.
pub const S21_ENROLLMENT_BYTES: usize = ENROLLMENT_BYTES + 32;
pub const S30_ENROLLMENT_BYTES: usize = ENROLLMENT_BYTES + 32;
pub const MAX_ENROLLMENT_BYTES: usize = S30_ENROLLMENT_BYTES;
pub const MAX_RECORDS: usize = 4096;
pub const MAX_OBJECTS: u64 = 256;
pub const MAX_TRANSLATIONS: usize = MAX_OBJECTS as usize * 4;
pub const MAX_DATA_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_METADATA_BYTES: u64 = 4 * 1024 * 1024;
pub const MAX_WIRE_BYTES: usize = 2 * 1024 * 1024;
pub const LEGACY_MAX_PROOF_BYTES: usize = 6 * 1024 * 1024;
// Three epochs, each with the complete admitted publication history, plus two
// finite inventory/translation transitions. Enrollment authenticates this choice.
pub const MAX_PROOF_BYTES: usize = 3
    * (publication::S28Local::MAX_PUBLICATIONS
        * (publication::S28Local::MAX_STATEMENT_BYTES + 5 * 247 + 5))
    + 4 * MAX_WIRE_BYTES
    + 16384;
pub const fn max_history(capacity: publication::Capacity) -> usize {
    match capacity {
        publication::Capacity::S28LocalV1 => publication::S28Local::MAX_PUBLICATIONS,
        _ => MAX_HISTORY,
    }
}
pub const fn max_proof_bytes(capacity: publication::Capacity) -> usize {
    match capacity {
        publication::Capacity::S28LocalV1 => MAX_PROOF_BYTES,
        _ => LEGACY_MAX_PROOF_BYTES,
    }
}
pub const fn max_data_bytes(capacity: publication::Capacity) -> u64 {
    match capacity {
        publication::Capacity::S28LocalV1 => publication::S28Local::PROTECTED_BYTES,
        _ => MAX_DATA_BYTES,
    }
}
pub const fn max_metadata_bytes(capacity: publication::Capacity) -> u64 {
    match capacity {
        publication::Capacity::S28LocalV1 => publication::S28Local::METADATA_BYTES as u64,
        _ => MAX_METADATA_BYTES,
    }
}
pub const MAX_HISTORY: usize = 16;
pub const OBJECT: u8 = 1;
pub const CATALOG: u8 = 2;
pub const PROTECTION: u8 = 3;
pub const PENDING: u8 = 4;
pub const MANIFEST: u8 = 5;
pub const PUBLICATION: u8 = 6;
pub const CONTROL: u8 = 7;
pub const MIGRATION: u8 = 8;
/// Historical signed receipt alias: raw 318-byte metadata, not a new payload.
pub const ASSOCIATION: u8 = 9;
pub const RESERVED: u8 = 1;
pub const FROZEN: u8 = 2;
pub const READY: u8 = 3;
pub const SELECTED: u8 = 4;
pub const ACK: u8 = 5;
const ZERO: Id = [0; 32];

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Bounds,
    Signature,
    Context,
    Conflict,
    Coverage,
    UnknownDecision,
    Freshness,
    Rollback,
}
pub type Result<T> = std::result::Result<T, Error>;
fn context<T>(r: std::result::Result<T, impl Sized>) -> Result<T> {
    r.map_err(|_| Error::Context)
}
fn strict_key(bytes: Id) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(&bytes).map_err(|_| Error::Signature)?;
    if key.is_weak()
        || key.to_edwards().compress().to_bytes() != bytes
        || !key.to_edwards().is_torsion_free()
    {
        return Err(Error::Signature);
    }
    Ok(key)
}
pub fn digest(bytes: &[u8]) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S13-ARRANGEMENT-ID\x01");
    h.update((bytes.len() as u64).to_be_bytes());
    h.update(bytes);
    h.finalize().into()
}
pub fn signature_message(body: &[u8]) -> Vec<u8> {
    let mut v = b"CEC-PNDR-S13-ARRANGEMENT-AUTH\x01".to_vec();
    v.extend((body.len() as u64).to_be_bytes());
    v.extend(body);
    v
}

#[derive(Clone, PartialEq, Eq)]
pub struct Enrollment {
    pub capacity: publication::Capacity,
    pub original: [u8; 160],
    pub network: Id,
    pub directory_key: Id,
    pub domains: [Domain; 4],
    pub namespaces: [Id; 4],
    pub initial_slots: [u8; 2],
    pub retention_until: u64,
    pub initial_native: NativeBinding,
    pub initial_writer_generation: u64,
    pub initial_session: Id,
}
impl Enrollment {
    pub fn encode(&self) -> Result<Vec<u8>> {
        strict_key(self.directory_key)?;
        if self.initial_slots != [0, 1]
            || self.original[..32] != self.network
            || self.retention_until == 0
            || self.initial_writer_generation == 0
            || self.initial_session == ZERO
            || self.initial_native.head == ZERO
            || self.initial_native.archive_digest == ZERO
            || self.initial_native.archive_length == 0
        {
            return Err(Error::Context);
        }
        let mut keys = BTreeSet::from([self.directory_key]);
        let mut services = BTreeSet::new();
        let mut enrollments = BTreeSet::new();
        for (i, d) in self.domains.iter().enumerate() {
            strict_key(d.key)?;
            if d.service != directory::service_id(&d.key)
                || d.enrollment == ZERO
                || self.namespaces[i] == ZERO
                || !keys.insert(d.key)
                || !services.insert(d.service)
                || !enrollments.insert(d.enrollment)
            {
                return Err(Error::Context);
            }
        }
        let mut v = match self.capacity {
            publication::Capacity::Legacy => b"PNDRS13E\x01".to_vec(),
            publication::Capacity::S18LabV1 => b"PNDRS13E\x02".to_vec(),
            publication::Capacity::S28LocalV1 => b"PNDRS13E\x03".to_vec(),
            publication::Capacity::DposI5LocalV1 => return Err(Error::Context),
        };
        v.extend(self.original);
        v.extend(self.network);
        v.extend(self.directory_key);
        for d in &self.domains {
            v.extend(d.service);
            v.extend(d.key);
            v.extend(d.enrollment);
        }
        for namespace in self.namespaces {
            v.extend(namespace);
        }
        v.extend(self.initial_slots);
        v.extend(self.retention_until.to_be_bytes());
        v.extend(self.initial_native.encode());
        v.extend(self.initial_writer_generation.to_be_bytes());
        v.extend(self.initial_session);
        if self.capacity != publication::Capacity::Legacy {
            v.extend(self.capacity.identity());
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if !matches!(raw.len(), ENROLLMENT_BYTES | S21_ENROLLMENT_BYTES) {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        let capacity = match r.take(9)? {
            b"PNDRS13E\x01" if raw.len() == ENROLLMENT_BYTES => publication::Capacity::Legacy,
            b"PNDRS13E\x02" if raw.len() == S21_ENROLLMENT_BYTES => publication::Capacity::S18LabV1,
            b"PNDRS13E\x03" if raw.len() == S30_ENROLLMENT_BYTES => {
                publication::Capacity::S28LocalV1
            }
            _ => return Err(Error::Encoding),
        };
        let original = r.array()?;
        let network = r.array()?;
        let directory_key = r.array()?;
        let mut domain = || -> Result<Domain> {
            Ok(Domain {
                service: r.array()?,
                key: r.array()?,
                enrollment: r.array()?,
            })
        };
        let domains = [domain()?, domain()?, domain()?, domain()?];
        let namespaces = [r.array()?, r.array()?, r.array()?, r.array()?];
        let value = Self {
            capacity,
            original,
            network,
            directory_key,
            domains,
            namespaces,
            initial_slots: r.array()?,
            retention_until: r.u64()?,
            initial_native: context(NativeBinding::parse(
                r.take(publication::NATIVE_BINDING_BYTES)?,
            ))?,
            initial_writer_generation: r.u64()?,
            initial_session: r.array()?,
        };
        if capacity != publication::Capacity::Legacy && r.array::<32>()? != capacity.identity() {
            return Err(Error::Context);
        }
        r.end()?;
        if value.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
    /// Membership only. The recovery envelope separately authenticates owner data.
    pub fn verify_directory(&self, directory: &VerifiedDirectory, now: u64) -> Result<()> {
        self.encode()?;
        if directory.network() != &self.network
            || directory.directory_key() != &self.directory_key
            || (self.capacity == publication::Capacity::S28LocalV1)
                != (directory.capacity() == publication::Capacity::S28LocalV1)
        {
            return Err(Error::Context);
        }
        if now < directory.not_before()
            || now >= directory.expires_at()
            || now >= self.retention_until
        {
            return Err(Error::Freshness);
        }
        for (slot, d) in self.domains.iter().enumerate() {
            let descriptor = context(directory.descriptor(&d.service))?;
            if descriptor.public_key != d.key || descriptor.slot as usize != slot {
                return Err(Error::Context);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Arrangement {
    pub enrollment: Id,
    pub generation: u64,
    pub predecessor: Id,
    pub slots: [u8; 2],
}
impl Arrangement {
    pub fn genesis(enrollment: &Enrollment) -> Result<Self> {
        Ok(Self {
            enrollment: enrollment.identity()?,
            generation: 0,
            predecessor: ZERO,
            slots: enrollment.initial_slots,
        })
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.enrollment == ZERO
            || self.generation > MAX_REPLACEMENTS
            || self.slots[0] > 3
            || self.slots[1] > 3
            || self.slots[0] == self.slots[1]
            || (self.generation == 0) != (self.predecessor == ZERO)
        {
            return Err(Error::Context);
        }
        let mut v = b"PNDRS13A\x01".to_vec();
        v.extend(self.enrollment);
        v.extend(self.generation.to_be_bytes());
        v.extend(self.predecessor);
        v.extend(self.slots);
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS13A\x01")?;
        let v = Self {
            enrollment: r.array()?,
            generation: r.u64()?,
            predecessor: r.array()?,
            slots: r.array()?,
        };
        r.end()?;
        if v.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(v)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
    pub fn pair(&self, e: &Enrollment) -> Result<Pair> {
        self.encode()?;
        if self.enrollment != e.identity()? {
            return Err(Error::Context);
        }
        let p = Pair {
            capacity: e.capacity,
            original: e.original,
            domains: self.slots.map(|s| e.domains[s as usize].clone()),
        };
        context(p.encode())?;
        Ok(p)
    }
    pub fn successor(&self, e: &Enrollment, slots: [u8; 2]) -> Result<Self> {
        self.pair(e)?;
        if self.generation >= MAX_REPLACEMENTS {
            return Err(Error::Bounds);
        }
        let next = Self {
            enrollment: self.enrollment,
            generation: self.generation + 1,
            predecessor: self.identity()?,
            slots,
        };
        next.pair(e)?;
        if self.slots.iter().filter(|s| slots.contains(s)).count() != 1 {
            return Err(Error::Context);
        }
        Ok(next)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MigrationIntent {
    pub enrollment: Id,
    pub request: Id,
    pub old: Arrangement,
    pub new: Arrangement,
    pub survivor: u8,
    pub target: u8,
    pub retention_until: u64,
}
impl MigrationIntent {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.request == ZERO
            || self.enrollment != self.old.enrollment
            || self.enrollment != self.new.enrollment
            || self.survivor > 3
            || self.target > 3
            || self.survivor == self.target
            || self.retention_until == 0
            || !self.old.slots.contains(&self.survivor)
            || !self.new.slots.contains(&self.survivor)
            || self.old.slots.contains(&self.target)
            || !self.new.slots.contains(&self.target)
            || self.new.predecessor != self.old.identity()?
            || self.old.generation.checked_add(1) != Some(self.new.generation)
        {
            return Err(Error::Context);
        }
        let mut v = b"PNDRS13I\x01".to_vec();
        v.extend(self.enrollment);
        v.extend(self.request);
        v.extend(self.old.encode()?);
        v.extend(self.new.encode()?);
        v.extend([self.survivor, self.target]);
        v.extend(self.retention_until.to_be_bytes());
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS13I\x01")?;
        let enrollment = r.array()?;
        let request = r.array()?;
        let old = Arrangement::parse(r.take(83)?)?;
        let new = Arrangement::parse(r.take(83)?)?;
        let v = Self {
            enrollment,
            request,
            old,
            new,
            survivor: r.byte()?,
            target: r.byte()?,
            retention_until: r.u64()?,
        };
        r.end()?;
        if v.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(v)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
    pub fn verify(&self, e: &Enrollment) -> Result<()> {
        self.encode()?;
        if self.enrollment != e.identity()?
            || self.old.successor(e, self.new.slots)? != self.new
            || self.retention_until > e.retention_until
        {
            return Err(Error::Context);
        }
        Ok(())
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Counts {
    pub objects: u64,
    pub bytes: u64,
    pub records: u64,
    pub metadata_bytes: u64,
    pub completion_objects: u64,
    pub completion_bytes: u64,
}
impl Counts {
    pub fn covers(self, actual: Self) -> bool {
        self.values()
            .into_iter()
            .zip(actual.values())
            .all(|(limit, used)| used <= limit)
    }
    fn values(self) -> [u64; 6] {
        [
            self.objects,
            self.bytes,
            self.records,
            self.metadata_bytes,
            self.completion_objects,
            self.completion_bytes,
        ]
    }
    fn encode_to(self, v: &mut Vec<u8>) {
        for n in self.values() {
            v.extend(n.to_be_bytes());
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            objects: r.u64()?,
            bytes: r.u64()?,
            records: r.u64()?,
            metadata_bytes: r.u64()?,
            completion_objects: r.u64()?,
            completion_bytes: r.u64()?,
        })
    }
    pub fn validate(self) -> Result<()> {
        self.validate_for_capacity(publication::Capacity::Legacy)
    }
    pub fn validate_for_capacity(self, capacity: publication::Capacity) -> Result<()> {
        if self
            .objects
            .checked_add(self.completion_objects)
            .ok_or(Error::Bounds)?
            > MAX_OBJECTS
            || self
                .bytes
                .checked_add(self.completion_bytes)
                .ok_or(Error::Bounds)?
                > max_data_bytes(capacity)
            || self.records > MAX_RECORDS as u64
            || self.metadata_bytes > max_metadata_bytes(capacity)
        {
            return Err(Error::Bounds);
        }
        Ok(())
    }
    /// Operator-sponsored service-unit charge, not a CEC monetary/economic rule.
    pub fn maintenance_units(self) -> Result<u64> {
        self.validate()?;
        1u64.checked_add(self.metadata_bytes.div_ceil(1024))
            .and_then(|n| n.checked_add(self.completion_objects))
            .and_then(|n| n.checked_add(self.completion_bytes.div_ceil(1024)))
            .ok_or(Error::Bounds)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub kind: u8,
    pub key: Id,
    pub digest: Id,
    pub length: u64,
    pub association: Vec<u8>,
    pub completion_objects: u64,
    pub completion_bytes: u64,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Inventory {
    pub source: u8,
    pub items: Vec<Entry>,
}
impl Inventory {
    pub fn counts(&self) -> Result<Counts> {
        self.counts_for_capacity(publication::Capacity::Legacy)
    }
    pub fn counts_for_capacity(&self, capacity: publication::Capacity) -> Result<Counts> {
        if self.source > 3 || self.items.len() > MAX_RECORDS {
            return Err(Error::Bounds);
        }
        let mut out = Counts::default();
        let mut previous = None;
        for e in &self.items {
            if !(OBJECT..=ASSOCIATION).contains(&e.kind)
                || e.key == ZERO
                || e.digest == ZERO
                || previous.is_some_and(|p| p >= (e.kind, e.key))
            {
                return Err(Error::Encoding);
            }
            previous = Some((e.kind, e.key));
            out.records = out.records.checked_add(1).ok_or(Error::Bounds)?;
            if e.kind == OBJECT {
                if e.length == 0
                    || e.length > capacity.max_object() as u64
                    || e.association.len() != 318
                    || e.completion_objects != 0
                    || e.completion_bytes != 0
                {
                    return Err(Error::Bounds);
                }
                out.objects = out.objects.checked_add(1).ok_or(Error::Bounds)?;
                out.bytes = out.bytes.checked_add(e.length).ok_or(Error::Bounds)?;
            } else {
                if e.kind == ASSOCIATION {
                    if e.association.len() != 318 || e.length != 318 {
                        return Err(Error::Bounds);
                    }
                } else if !e.association.is_empty() {
                    return Err(Error::Encoding);
                }
                if e.kind != PENDING && (e.completion_objects != 0 || e.completion_bytes != 0) {
                    return Err(Error::Context);
                }
            }
            // Account raw metadata plus every inventory descriptor and preserved
            // association; declaration encoding itself is part of retained work.
            let metadata = e.association.len() as u64 + 1 + 32 + 32 + 8 + 4 + 8 + 8;
            out.metadata_bytes = out
                .metadata_bytes
                .checked_add(metadata)
                .and_then(|n| n.checked_add(if e.kind == OBJECT { 0 } else { e.length }))
                .ok_or(Error::Bounds)?;
            out.completion_objects = out
                .completion_objects
                .checked_add(e.completion_objects)
                .ok_or(Error::Bounds)?;
            out.completion_bytes = out
                .completion_bytes
                .checked_add(e.completion_bytes)
                .ok_or(Error::Bounds)?;
        }
        out.metadata_bytes = out.metadata_bytes.checked_add(14).ok_or(Error::Bounds)?;
        out.validate_for_capacity(capacity)?;
        Ok(out)
    }
    pub fn count(&self) -> Result<Counts> {
        self.counts()
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_for_capacity(publication::Capacity::Legacy)
    }
    pub fn encode_for_capacity(&self, capacity: publication::Capacity) -> Result<Vec<u8>> {
        self.counts_for_capacity(capacity)?;
        let mut v = b"PNDRS13V\x01".to_vec();
        v.push(self.source);
        v.extend((self.items.len() as u32).to_be_bytes());
        for e in &self.items {
            v.push(e.kind);
            v.extend(e.key);
            v.extend(e.digest);
            v.extend(e.length.to_be_bytes());
            put(&mut v, &e.association)?;
            v.extend(e.completion_objects.to_be_bytes());
            v.extend(e.completion_bytes.to_be_bytes());
        }
        if v.len() > MAX_WIRE_BYTES {
            return Err(Error::Bounds);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        Self::parse_for_capacity(raw, publication::Capacity::Legacy)
    }
    pub fn parse_for_capacity(raw: &[u8], capacity: publication::Capacity) -> Result<Self> {
        let mut r = Reader::bounded(raw)?;
        r.tag(b"PNDRS13V\x01")?;
        let source = r.byte()?;
        let n = r.u32()? as usize;
        if n > MAX_RECORDS {
            return Err(Error::Bounds);
        }
        let mut items = Vec::with_capacity(n);
        for _ in 0..n {
            items.push(Entry {
                kind: r.byte()?,
                key: r.array()?,
                digest: r.array()?,
                length: r.u64()?,
                association: r.blob(318)?,
                completion_objects: r.u64()?,
                completion_bytes: r.u64()?,
            });
        }
        r.end()?;
        let v = Self { source, items };
        if v.encode_for_capacity(capacity)? != raw {
            return Err(Error::Encoding);
        }
        Ok(v)
    }
    pub fn commitment(&self) -> Result<Id> {
        self.commitment_for_capacity(publication::Capacity::Legacy)
    }
    pub fn commitment_for_capacity(&self, capacity: publication::Capacity) -> Result<Id> {
        Ok(digest(&self.encode_for_capacity(capacity)?))
    }
    pub fn verify(&self, e: &Enrollment) -> Result<()> {
        self.counts_for_capacity(e.capacity)?;
        let mut associations = BTreeSet::new();
        for item in &self.items {
            if item.kind == OBJECT || item.kind == ASSOCIATION {
                let slot = if item.kind == OBJECT {
                    self.source
                } else {
                    Association::slot(&item.association, e)?
                };
                let a = Association::verify(&item.association, slot, e)?;
                if !associations.insert(item.association.as_slice()) {
                    return Err(Error::Coverage);
                }
                if item.kind == OBJECT {
                    if a.object != item.key || a.digest != item.digest || a.length != item.length {
                        return Err(Error::Coverage);
                    }
                } else if item.key != digest(&item.association)
                    || item.digest != Id::from(Sha256::digest(&item.association))
                    || !self.items.iter().any(|data| {
                        data.kind == OBJECT && data.digest == a.digest && data.length == a.length
                    })
                {
                    return Err(Error::Coverage);
                }
            }
        }
        if associations.len() > MAX_TRANSLATIONS {
            return Err(Error::Bounds);
        }
        Ok(())
    }
}

struct Association {
    object: Id,
    digest: Id,
    length: u64,
}
impl Association {
    fn slot(raw: &[u8], e: &Enrollment) -> Result<u8> {
        if raw.len() != 318 {
            return Err(Error::Encoding);
        }
        e.domains
            .iter()
            .position(|d| raw[42..74] == d.service)
            .map(|s| s as u8)
            .ok_or(Error::Context)
    }
    fn verify(raw: &[u8], slot: u8, e: &Enrollment) -> Result<Self> {
        if slot > 3 || raw.len() != 318 || &raw[..10] != b"PNDRS09A\x01\x01" {
            return Err(Error::Encoding);
        }
        let domain = &e.domains[slot as usize];
        if raw[10..42] != e.network
            || raw[42..74] != domain.service
            || raw[74..106] != e.namespaces[slot as usize]
            || raw[238..246] == [0; 8]
            || raw[246..254] == [0; 8]
        {
            return Err(Error::Context);
        }
        let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
        message.push(2);
        message.extend(254u32.to_be_bytes());
        message.extend(&raw[..254]);
        let signature: [u8; 64] = raw[254..].try_into().map_err(|_| Error::Encoding)?;
        strict_key(domain.key)?
            .verify_strict(&message, &Signature::from_bytes(&signature))
            .map_err(|_| Error::Signature)?;
        let length =
            u32::from_be_bytes(raw[202..206].try_into().map_err(|_| Error::Encoding)?) as u64;
        if length == 0 || length > e.capacity.max_object() as u64 {
            return Err(Error::Bounds);
        }
        Ok(Self {
            object: raw[170..202].try_into().map_err(|_| Error::Encoding)?,
            digest: raw[206..238].try_into().map_err(|_| Error::Encoding)?,
            length,
        })
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Mapping {
    pub source_slot: u8,
    pub source: Vec<u8>,
    pub target_slot: u8,
    pub destination: Vec<u8>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Translation {
    pub entries: Vec<Mapping>,
}
impl Translation {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.entries.len() > MAX_TRANSLATIONS {
            return Err(Error::Bounds);
        }
        let mut v = b"PNDRS13L\x01".to_vec();
        v.extend((self.entries.len() as u32).to_be_bytes());
        let mut previous = None;
        for m in &self.entries {
            if m.source_slot > 3
                || m.target_slot > 3
                // A selected survivor can retain its existing authentic
                // association during a retiring peer's coverage audit. This
                // identity edge carries no new association or service claim.
                || (m.source_slot == m.target_slot && m.source != m.destination)
                || m.source.len() != 318
                || m.destination.len() != 318
                || previous.is_some_and(|p: &[u8]| p >= m.source.as_slice())
            {
                return Err(Error::Encoding);
            }
            previous = Some(m.source.as_slice());
            v.push(m.source_slot);
            v.extend(&m.source);
            v.push(m.target_slot);
            v.extend(&m.destination);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::bounded(raw)?;
        r.tag(b"PNDRS13L\x01")?;
        let n = r.u32()? as usize;
        if n > MAX_TRANSLATIONS {
            return Err(Error::Bounds);
        }
        let mut entries = Vec::with_capacity(n);
        for _ in 0..n {
            entries.push(Mapping {
                source_slot: r.byte()?,
                source: r.take(318)?.to_vec(),
                target_slot: r.byte()?,
                destination: r.take(318)?.to_vec(),
            });
        }
        r.end()?;
        let v = Self { entries };
        if v.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(v)
    }
    pub fn identity(&self) -> Result<Id> {
        Ok(digest(&self.encode()?))
    }
    pub fn verify(
        &self,
        e: &Enrollment,
        intent: &MigrationIntent,
        inventory: &Inventory,
    ) -> Result<()> {
        self.encode()?;
        inventory.verify(e)?;
        let objects: Vec<_> = inventory
            .items
            .iter()
            .filter(|x| x.kind == OBJECT || x.kind == ASSOCIATION)
            .collect();
        if self.entries.len() != objects.len() {
            return Err(Error::Coverage);
        }
        let mut used = BTreeSet::new();
        for m in &self.entries {
            if m.source_slot != Association::slot(&m.source, e)? || m.target_slot != intent.target {
                return Err(Error::Context);
            }
            let source = Association::verify(&m.source, m.source_slot, e)?;
            let target = Association::verify(&m.destination, m.target_slot, e)?;
            // Replica-local object names may differ. The authenticated edge
            // preserves each entire original receipt and binds it to an actual
            // destination receipt for exactly the same immutable ciphertext.
            if source.digest != target.digest
                || source.length != target.length
                || !objects.iter().any(|o| o.association == m.source)
                || !used.insert(m.source.as_slice())
            {
                return Err(Error::Coverage);
            }
        }
        Ok(())
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RecordFields {
    pub kind: u8,
    pub actor: u8,
    pub enrollment: Id,
    pub intent: Id,
    pub old: Id,
    pub new: Id,
    pub inventory: Id,
    pub mappings: Id,
    pub reservation: Id,
    pub freeze: Id,
    pub ready: Id,
    pub selection: Id,
    pub retention_until: u64,
    pub counts: Counts,
}
impl RecordFields {
    pub fn body(&self) -> Result<Vec<u8>> {
        self.body_for_capacity(publication::Capacity::Legacy)
    }
    pub fn body_for_capacity(&self, capacity: publication::Capacity) -> Result<Vec<u8>> {
        if !(RESERVED..=ACK).contains(&self.kind)
            || self.actor > 3
            || self.enrollment == ZERO
            || self.intent == ZERO
            || self.old == ZERO
            || self.new == ZERO
            || (self.inventory == ZERO && self.kind != RESERVED)
            || self.retention_until == 0
        {
            return Err(Error::Context);
        }
        self.counts.validate_for_capacity(capacity)?;
        let mut v = b"PNDRS13R\x01".to_vec();
        v.extend([self.kind, self.actor]);
        for id in [
            self.enrollment,
            self.intent,
            self.old,
            self.new,
            self.inventory,
            self.mappings,
            self.reservation,
            self.freeze,
            self.ready,
            self.selection,
        ] {
            v.extend(id);
        }
        v.extend(self.retention_until.to_be_bytes());
        self.counts.encode_to(&mut v);
        Ok(v)
    }
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Record {
    fields: RecordFields,
    raw: Vec<u8>,
}
pub type SignedRecord = Record;
impl Record {
    pub fn parse(raw: &[u8], e: &Enrollment) -> Result<Self> {
        if raw.len() != 451 {
            return Err(Error::Bounds);
        }
        let (body, sig) = raw.split_at(raw.len() - 64);
        let mut r = Reader::new(body);
        r.tag(b"PNDRS13R\x01")?;
        let fields = RecordFields {
            kind: r.byte()?,
            actor: r.byte()?,
            enrollment: r.array()?,
            intent: r.array()?,
            old: r.array()?,
            new: r.array()?,
            inventory: r.array()?,
            mappings: r.array()?,
            reservation: r.array()?,
            freeze: r.array()?,
            ready: r.array()?,
            selection: r.array()?,
            retention_until: r.u64()?,
            counts: Counts::read(&mut r)?,
        };
        r.end()?;
        if fields.body_for_capacity(e.capacity)? != body || fields.enrollment != e.identity()? {
            return Err(Error::Context);
        }
        let signature: [u8; 64] = sig.try_into().map_err(|_| Error::Encoding)?;
        strict_key(e.domains[fields.actor as usize].key)?
            .verify_strict(&signature_message(body), &Signature::from_bytes(&signature))
            .map_err(|_| Error::Signature)?;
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
}

/// Authenticated service statements about complete opaque movement. Runtime
/// consumers must additionally establish actual durable readback and own CAS.
pub struct VerifiedTransition {
    intent: MigrationIntent,
    inventory: Inventory,
    translation: Translation,
    records: [Record; 5],
}

/// Replay packet data. Starting floors are deliberately absent: verification
/// derives them from the authenticated original genesis and preceding records.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HistoryProof {
    pub statement: Vec<u8>,
    pub records: Vec<Vec<u8>>,
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TransitionProof {
    pub intent: MigrationIntent,
    pub inventory: Inventory,
    pub translation: Translation,
    pub records: [Vec<u8>; 5],
}
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct EpochProof {
    pub history: Vec<HistoryProof>,
    pub transition: Option<TransitionProof>,
}
#[derive(Clone, PartialEq, Eq)]
pub struct AnchorProof {
    pub enrollment: Enrollment,
    pub directory: Vec<u8>,
    pub epochs: Vec<EpochProof>,
}
impl AnchorProof {
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.directory.len() > directory::MAX_ROSTER_BYTES
            || self.epochs.is_empty()
            || self.epochs.len() > 3
        {
            return Err(Error::Bounds);
        }
        let mut v = b"PNDRS13P\x01".to_vec();
        v.extend(self.enrollment.encode()?);
        put(&mut v, &self.directory)?;
        v.push(self.epochs.len() as u8);
        for (i, epoch) in self.epochs.iter().enumerate() {
            if epoch.history.len() > max_history(self.enrollment.capacity)
                || epoch.transition.is_some() != (i + 1 < self.epochs.len())
            {
                return Err(Error::Encoding);
            }
            v.push(epoch.history.len() as u8);
            for history in &epoch.history {
                if history.statement.len() > self.enrollment.capacity.max_statement()
                    || history.records.is_empty()
                    || history.records.len() > 5
                {
                    return Err(Error::Bounds);
                }
                put(&mut v, &history.statement)?;
                v.push(history.records.len() as u8);
                for raw in &history.records {
                    if raw.len() != 243 {
                        return Err(Error::Bounds);
                    }
                    put(&mut v, raw)?;
                }
            }
            v.push(u8::from(epoch.transition.is_some()));
            if let Some(t) = &epoch.transition {
                put(&mut v, &t.intent.encode()?)?;
                put(
                    &mut v,
                    &t.inventory.encode_for_capacity(self.enrollment.capacity)?,
                )?;
                put(&mut v, &t.translation.encode()?)?;
                for record in &t.records {
                    if record.len() != 451 {
                        return Err(Error::Bounds);
                    }
                    put(&mut v, record)?;
                }
            }
        }
        if v.len() > max_proof_bytes(self.enrollment.capacity) {
            return Err(Error::Bounds);
        }
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_PROOF_BYTES {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS13P\x01")?;
        // Enrollment is an exact self-describing prefix, never a guessed size.
        let enrollment_length = match raw.get(r.at..r.at + 9) {
            Some(b"PNDRS13E\x01") => ENROLLMENT_BYTES,
            Some(b"PNDRS13E\x02") => S21_ENROLLMENT_BYTES,
            Some(b"PNDRS13E\x03") => S30_ENROLLMENT_BYTES,
            _ => return Err(Error::Encoding),
        };
        let enrollment = Enrollment::parse(r.take(enrollment_length)?)?;
        let directory = r.blob(directory::MAX_ROSTER_BYTES)?;
        let n = r.byte()? as usize;
        if n == 0 || n > 3 {
            return Err(Error::Bounds);
        }
        let mut epochs = Vec::with_capacity(n);
        for _ in 0..n {
            let count = r.byte()? as usize;
            if count > max_history(enrollment.capacity) {
                return Err(Error::Bounds);
            }
            let mut history = Vec::with_capacity(count);
            for _ in 0..count {
                let statement = r.blob(enrollment.capacity.max_statement())?;
                let records_count = r.byte()? as usize;
                if records_count == 0 || records_count > 5 {
                    return Err(Error::Bounds);
                }
                let mut records = Vec::with_capacity(records_count);
                for _ in 0..records_count {
                    records.push(r.blob(243)?);
                }
                history.push(HistoryProof { statement, records });
            }
            let transition = match r.byte()? {
                0 => None,
                1 => Some(TransitionProof {
                    intent: MigrationIntent::parse(&r.blob(4096)?)?,
                    inventory: Inventory::parse_for_capacity(
                        &r.blob(MAX_WIRE_BYTES)?,
                        enrollment.capacity,
                    )?,
                    translation: Translation::parse(&r.blob(MAX_WIRE_BYTES)?)?,
                    records: [
                        r.blob(451)?,
                        r.blob(451)?,
                        r.blob(451)?,
                        r.blob(451)?,
                        r.blob(451)?,
                    ],
                }),
                _ => return Err(Error::Encoding),
            };
            epochs.push(EpochProof {
                history,
                transition,
            });
        }
        r.end()?;
        let proof = Self {
            enrollment,
            directory,
            epochs,
        };
        if proof.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(proof)
    }
    /// `expected` comes from the independently authenticated original recovery
    /// kit; accepting the packet's own enrollment as this pin is prohibited.
    pub fn verify(
        &self,
        expected: &Enrollment,
        trust: &mut directory::DirectoryTrust,
        now: u64,
    ) -> Result<NativeAnchor> {
        self.encode()?;
        if self.enrollment != *expected {
            return Err(Error::Context);
        }
        let directory = context(trust.verify(&self.directory, now))?;
        let mut anchor = NativeAnchor::genesis(expected.clone(), directory, now)?;
        for epoch in &self.epochs {
            for history in &epoch.history {
                let statement = context(publication::Statement::parse_for_capacity(
                    &history.statement,
                    expected.capacity,
                ))?;
                let records: Vec<_> = history.records.iter().map(Vec::as_slice).collect();
                let prefix = context(TerminalPrefix::verify(
                    anchor.pair(),
                    statement,
                    anchor.floors(),
                    &records,
                ))?;
                anchor = anchor.advance_history(&[prefix])?;
            }
            if let Some(t) = &epoch.transition {
                let records = std::array::from_fn(|i| t.records[i].as_slice());
                let transition = VerifiedTransition::verify(
                    expected,
                    directory,
                    now,
                    t.intent.clone(),
                    t.inventory.clone(),
                    t.translation.clone(),
                    records,
                )?;
                anchor = anchor.successor(&transition)?;
            }
        }
        Ok(anchor)
    }
}
impl VerifiedTransition {
    pub fn verify(
        e: &Enrollment,
        directory: &VerifiedDirectory,
        now: u64,
        intent: MigrationIntent,
        inventory: Inventory,
        translation: Translation,
        raw: [&[u8]; 5],
    ) -> Result<Self> {
        e.verify_directory(directory, now)?;
        intent.verify(e)?;
        if now >= intent.retention_until || inventory.source != intent.survivor {
            return Err(Error::Freshness);
        }
        for slots in [intent.old.slots, intent.new.slots] {
            let a = context(directory.descriptor(&e.domains[slots[0] as usize].service))?;
            let b = context(directory.descriptor(&e.domains[slots[1] as usize].service))?;
            if a.public_key == b.public_key
                || a.service == b.service
                || a.endpoint == b.endpoint
                || a.failure_domain == b.failure_domain
            {
                return Err(Error::Context);
            }
        }
        translation.verify(e, &intent, &inventory)?;
        let records = [
            Record::parse(raw[0], e)?,
            Record::parse(raw[1], e)?,
            Record::parse(raw[2], e)?,
            Record::parse(raw[3], e)?,
            Record::parse(raw[4], e)?,
        ];
        let counts = inventory.counts_for_capacity(e.capacity)?;
        let maps = translation.identity()?;
        for (i, r) in records.iter().enumerate() {
            let f = r.fields();
            if f.kind != i as u8 + 1
                || f.actor
                    != if i == 1 || i == 3 {
                        intent.survivor
                    } else {
                        intent.target
                    }
                || f.intent != intent.identity()?
                || f.old != intent.old.identity()?
                || f.new != intent.new.identity()?
                || (i != 0 && f.inventory != inventory.commitment_for_capacity(e.capacity)?)
                || (i == 0
                    && f.inventory != ZERO
                    && f.inventory != inventory.commitment_for_capacity(e.capacity)?)
                || (i == 0 && !f.counts.covers(counts))
                || (i != 0 && f.counts != counts)
                || f.retention_until < intent.retention_until
                || f.retention_until > e.retention_until
                || f.mappings != if i < 2 { ZERO } else { maps }
                || f.reservation != if i == 0 { ZERO } else { records[0].identity() }
                || f.freeze != if i < 2 { ZERO } else { records[1].identity() }
                || f.ready != if i < 3 { ZERO } else { records[2].identity() }
                || f.selection != if i < 4 { ZERO } else { records[3].identity() }
            {
                return Err(Error::Conflict);
            }
        }
        Ok(Self {
            intent,
            inventory,
            translation,
            records,
        })
    }
    pub fn intent(&self) -> &MigrationIntent {
        &self.intent
    }
    pub fn inventory(&self) -> &Inventory {
        &self.inventory
    }
    pub fn translation(&self) -> &Translation {
        &self.translation
    }
    pub fn records(&self) -> &[Record; 5] {
        &self.records
    }
}

/// Exact native/publication position included as a CONTROL inventory row. It is
/// signed indirectly by the survivor's inventory commitment and must equal the
/// independently verified old anchor before a successor anchor can be created.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FreezeAnchor {
    pub arrangement: Id,
    pub native_binding: Id,
    pub writer_generation: u64,
    pub session: Id,
    pub publication: Id,
    pub floors: [TerminalFloor; 2],
    pub history: Id,
}
impl FreezeAnchor {
    pub fn inventory_key() -> Id {
        digest(b"PNDRS13-FROZEN-NATIVE-POSITION\x01")
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        if self.arrangement == ZERO
            || self.native_binding == ZERO
            || self.writer_generation == 0
            || self.session == ZERO
            || self.publication == ZERO
            || self.history == ZERO
            || self.floors.iter().any(|f| f.cut == ZERO)
        {
            return Err(Error::Context);
        }
        let mut v = b"PNDRS13N\x01".to_vec();
        v.extend(self.arrangement);
        v.extend(self.native_binding);
        v.extend(self.writer_generation.to_be_bytes());
        v.extend(self.session);
        v.extend(self.publication);
        for f in self.floors {
            v.extend(f.revision.to_be_bytes());
            v.extend(f.cut);
        }
        v.extend(self.history);
        Ok(v)
    }
    pub fn parse(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS13N\x01")?;
        let value = Self {
            arrangement: r.array()?,
            native_binding: r.array()?,
            writer_generation: r.u64()?,
            session: r.array()?,
            publication: r.array()?,
            floors: [
                TerminalFloor {
                    revision: r.u64()?,
                    cut: r.array()?,
                },
                TerminalFloor {
                    revision: r.u64()?,
                    cut: r.array()?,
                },
            ],
            history: r.array()?,
        };
        r.end()?;
        if value.encode()? != raw {
            return Err(Error::Encoding);
        }
        Ok(value)
    }
    pub fn inventory_entry(&self) -> Result<Entry> {
        let raw = self.encode()?;
        Ok(Entry {
            kind: CONTROL,
            key: Self::inventory_key(),
            digest: Sha256::digest(&raw).into(),
            length: raw.len() as u64,
            association: Vec::new(),
            completion_objects: 0,
            completion_bytes: 0,
        })
    }
}

/// Selected successor anchor DATA. Only the owner/native consumer can combine
/// it with authentic owner recovery, full native history and a new-pair FENCE.
pub struct NativeAnchor {
    enrollment: Enrollment,
    arrangement: Arrangement,
    pair: Pair,
    native: NativeBinding,
    writer_generation: u64,
    session: Id,
    publication: Id,
    floors: [TerminalFloor; 2],
    ancestry: Vec<Id>,
    used_slots: BTreeSet<u8>,
    terminal: bool,
    history: Id,
    history_steps: usize,
    positions: [BTreeMap<u64, Id>; 2],
    predecessor_positions: Vec<[BTreeMap<u64, Id>; 2]>,
}
impl NativeAnchor {
    pub fn genesis(e: Enrollment, directory: &VerifiedDirectory, now: u64) -> Result<Self> {
        e.verify_directory(directory, now)?;
        let arrangement = Arrangement::genesis(&e)?;
        let pair = arrangement.pair(&e)?;
        let pair_id = context(pair.identity())?;
        let floor = context(TerminalFloor::genesis(&pair))?;
        let ancestry = vec![arrangement.identity()?];
        let used_slots = e.initial_slots.into_iter().collect();
        let history = digest(&e.encode()?);
        Ok(Self {
            native: e.initial_native.clone(),
            writer_generation: e.initial_writer_generation,
            session: e.initial_session,
            enrollment: e,
            arrangement,
            pair,
            publication: pair_id,
            floors: [floor; 2],
            ancestry,
            used_slots,
            terminal: true,
            history,
            history_steps: 0,
            positions: std::array::from_fn(|_| BTreeMap::from([(0, pair_id)])),
            predecessor_positions: Vec::new(),
        })
    }
    /// Extend exact authenticated publication history from independently retained
    /// genesis/previous-prefix floors. The caller cannot substitute a candidate's
    /// extracted first predecessor. Prepared/unknown final state never activates.
    pub fn advance_history(&self, prefixes: &[TerminalPrefix]) -> Result<Self> {
        // AnchorProof feeds one operation per call, so this guard must apply
        // across calls as well as within a call. Reconciliation replays the
        // extended complete prefix from its original terminal predecessor.
        if !self.terminal {
            return Err(Error::UnknownDecision);
        }
        if prefixes.is_empty()
            || self
                .history_steps
                .checked_add(prefixes.len())
                .ok_or(Error::Bounds)?
                > max_history(self.enrollment.capacity)
        {
            return Err(Error::Bounds);
        }
        let mut next = self.copy_data();
        for (index, prefix) in prefixes.iter().enumerate() {
            let s = prefix.statement();
            // Current enrollment already authenticates the first committed
            // PUBLISH's entire native binding. Replay still starts at the
            // original pair's actual genesis floors, not an invented parent H.
            // This one prefix certifies that enrolled H; later prefixes must
            // extend it through the ordinary parent contract below.
            let genesis_floor = context(TerminalFloor::genesis(&next.pair))?;
            let enrolled_bootstrap = next.enrollment.capacity == publication::Capacity::S28LocalV1
                && next.history_steps == 0
                && next.arrangement.generation == 0
                && next.floors == [genesis_floor; 2]
                && prefix.starting_floors() == [genesis_floor; 2]
                && s.kind == publication::PUBLISH
                && s.native == next.enrollment.initial_native
                && prefix.committed_native() == Some(&next.enrollment.initial_native)
                && matches!(
                    prefix.phase(),
                    TerminalPhase::CommitResolved | TerminalPhase::CommitSettled
                );
            if prefix.starting_floors() != next.floors
                || s.pair != context(next.pair.identity())?
                || s.generation != next.writer_generation
                || s.session != next.session
                || (s.native.parent != next.native.head && !enrolled_bootstrap)
            {
                return Err(Error::Conflict);
            }
            next.floors = prefix.ending_floors();
            let mut history = next.history.to_vec();
            history.extend(context(s.encode())?);
            for record in prefix.records() {
                let f = record.fields();
                next.positions[f.domain as usize].insert(f.revision, record.identity());
                history.extend(record.bytes());
            }
            next.history = digest(&history);
            next.history_steps += 1;
            next.terminal = matches!(
                prefix.phase(),
                TerminalPhase::CommitResolved
                    | TerminalPhase::CommitSettled
                    | TerminalPhase::AbortResolved
                    | TerminalPhase::AbortSettled
            );
            if let Some(native) = prefix.committed_native() {
                next.native = native.clone();
                next.publication = context(s.identity())?;
                if s.kind == publication::FENCE {
                    next.writer_generation =
                        next.writer_generation.checked_add(1).ok_or(Error::Bounds)?;
                    next.session = s.next_session;
                }
            }
            if !next.terminal && index + 1 != prefixes.len() {
                return Err(Error::UnknownDecision);
            }
        }
        Ok(next)
    }
    pub fn successor(&self, transition: &VerifiedTransition) -> Result<Self> {
        if !self.terminal {
            return Err(Error::UnknownDecision);
        }
        let i = transition.intent();
        if i.enrollment != self.enrollment_identity()
            || i.old != self.arrangement
            || self.used_slots.contains(&i.target)
        {
            return Err(Error::Conflict);
        }
        let expected = self.freeze_anchor().inventory_entry()?;
        if !transition
            .inventory
            .items
            .iter()
            .any(|entry| entry == &expected)
        {
            return Err(Error::Coverage);
        }
        let mut next = self.copy_data();
        next.predecessor_positions.push(next.positions.clone());
        next.arrangement = i.new.clone();
        next.pair = next.arrangement.pair(&next.enrollment)?;
        next.ancestry.push(next.arrangement.identity()?);
        next.used_slots.insert(i.target);
        next.publication = context(next.pair.identity())?;
        let floor = context(TerminalFloor::genesis(&next.pair))?;
        next.floors = [floor; 2];
        next.history = digest(&transition.records[4].raw);
        next.history_steps = 0;
        next.positions = std::array::from_fn(|_| BTreeMap::from([(0, next.publication)]));
        Ok(next)
    }
    fn copy_data(&self) -> Self {
        Self {
            enrollment: self.enrollment.clone(),
            arrangement: self.arrangement.clone(),
            pair: self.pair.clone(),
            native: self.native.clone(),
            writer_generation: self.writer_generation,
            session: self.session,
            publication: self.publication,
            floors: self.floors,
            ancestry: self.ancestry.clone(),
            used_slots: self.used_slots.clone(),
            terminal: self.terminal,
            history: self.history,
            history_steps: self.history_steps,
            positions: self.positions.clone(),
            predecessor_positions: self.predecessor_positions.clone(),
        }
    }
    pub fn original(&self) -> &[u8; 160] {
        &self.enrollment.original
    }
    pub fn enrollment_identity(&self) -> Id {
        self.arrangement.enrollment
    }
    pub fn arrangement_identity(&self) -> Id {
        self.ancestry[self.arrangement.generation as usize]
    }
    pub fn arrangement_generation(&self) -> u64 {
        self.arrangement.generation
    }
    pub fn pair(&self) -> &Pair {
        &self.pair
    }
    pub fn native_head(&self) -> Id {
        self.native.head
    }
    pub fn native_binding(&self) -> &NativeBinding {
        &self.native
    }
    pub fn writer_generation(&self) -> u64 {
        self.writer_generation
    }
    pub fn session(&self) -> Id {
        self.session
    }
    pub fn publication(&self) -> Id {
        self.publication
    }
    pub fn floors(&self) -> [TerminalFloor; 2] {
        self.floors
    }
    pub fn contains_arrangement(&self, id: Id, generation: u64) -> bool {
        self.ancestry.get(generation as usize) == Some(&id)
    }
    pub fn freeze_anchor(&self) -> FreezeAnchor {
        FreezeAnchor {
            arrangement: self.arrangement_identity(),
            native_binding: digest(&self.native.encode()),
            writer_generation: self.writer_generation,
            session: self.session,
            publication: self.publication,
            floors: self.floors,
            history: self.history,
        }
    }
    pub fn predecessor_floors(&self, id: Id, generation: u64) -> Option<[TerminalFloor; 2]> {
        if !self.contains_arrangement(id, generation) {
            return None;
        }
        let positions = self.predecessor_positions.get(generation as usize)?;
        Some(std::array::from_fn(|i| {
            let (&revision, &cut) = positions[i]
                .last_key_value()
                .expect("retained genesis floor");
            TerminalFloor { revision, cut }
        }))
    }
    pub fn covers_position(
        &self,
        id: Id,
        generation: u64,
        domain: u8,
        revision: u64,
        cut: Id,
    ) -> bool {
        if domain > 1 || !self.contains_arrangement(id, generation) {
            return false;
        }
        let positions = if generation == self.arrangement_generation() {
            Some(&self.positions)
        } else {
            self.predecessor_positions.get(generation as usize)
        };
        positions.is_some_and(|p| p[domain as usize].get(&revision) == Some(&cut))
    }
    pub fn activation_state(&self) -> Result<()> {
        if self.terminal {
            Ok(())
        } else {
            Err(Error::UnknownDecision)
        }
    }
}

fn put(v: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    if raw.len() > MAX_WIRE_BYTES {
        return Err(Error::Bounds);
    }
    v.extend((raw.len() as u32).to_be_bytes());
    v.extend(raw);
    Ok(())
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn bounded(raw: &'a [u8]) -> Result<Self> {
        if raw.len() > MAX_WIRE_BYTES {
            Err(Error::Bounds)
        } else {
            Ok(Self::new(raw))
        }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let v = self.raw.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(v)
    }
    fn tag(&mut self, t: &[u8]) -> Result<()> {
        if self.take(t.len())? != t {
            Err(Error::Encoding)
        } else {
            Ok(())
        }
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn blob(&mut self, max: usize) -> Result<Vec<u8>> {
        let n = self.u32()? as usize;
        if n > max {
            return Err(Error::Bounds);
        }
        Ok(self.take(n)?.to_vec())
    }
    fn end(&self) -> Result<()> {
        if self.at != self.raw.len() {
            Err(Error::Encoding)
        } else {
            Ok(())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn fixture() -> (Enrollment, Vec<u8>) {
        let domains = std::array::from_fn(|i| {
            let public = key(i as u8 + 2).verifying_key().to_bytes();
            Domain {
                service: directory::service_id(&public),
                key: public,
                enrollment: [i as u8 + 20; 32],
            }
        });
        let services = std::array::from_fn(|i| directory::Descriptor {
            slot: i as u8,
            service: domains[i].service,
            public_key: domains[i].key,
            protocol: directory::MAILBOX_PROTOCOL,
            suite: directory::ED25519_SHA256_SUITE,
            operator: "local".into(),
            failure_domain: format!("logical-{}", i),
            endpoint: format!("bootstrap-{}", i),
            limits: directory::Limits {
                objects: 256,
                bytes: MAX_DATA_BYTES,
                object_bytes: 65536,
                catalog_records: 4096,
                control_records: 4096,
                migration_records: 4096,
                completion_objects: 256,
                completion_bytes: MAX_DATA_BYTES,
                retention_seconds: 3600,
            },
        });
        let roster = directory::Roster {
            network: [7; 32],
            directory_key: key(1).verifying_key().to_bytes(),
            generation: 1,
            not_before: 100,
            expires_at: 1000,
            services,
        };
        let mut raw = roster.encode().unwrap();
        let signature = key(1).sign(&directory::signature_message(&raw).unwrap());
        raw.extend(signature.to_bytes());
        let enrollment = Enrollment {
            capacity: publication::Capacity::Legacy,
            original: {
                let mut original = [8; 160];
                original[..32].copy_from_slice(&roster.network);
                original
            },
            network: roster.network,
            directory_key: roster.directory_key,
            domains,
            namespaces: std::array::from_fn(|i| [i as u8 + 30; 32]),
            initial_slots: [0, 1],
            retention_until: 900,
            initial_native: NativeBinding {
                parent: [40; 32],
                head: [41; 32],
                private_manifest: [42; 32],
                public_record: [43; 32],
                command: [44; 32],
                command_kind: 1,
                archive_digest: [45; 32],
                archive_length: 100,
            },
            initial_writer_generation: 1,
            initial_session: [46; 32],
        };
        (enrollment, raw)
    }
    fn trust(e: &Enrollment) -> directory::DirectoryTrust {
        directory::DirectoryTrust::new(e.network, e.directory_key).unwrap()
    }
    fn sign(f: &RecordFields, n: u8) -> Vec<u8> {
        let mut raw = f.body().unwrap();
        let sig = key(n).sign(&signature_message(&raw));
        raw.extend(sig.to_bytes());
        raw
    }
    fn transition(anchor: &NativeAnchor, slots: [u8; 2], request: u8) -> TransitionProof {
        let e = &anchor.enrollment;
        let old = anchor.arrangement.clone();
        let new = old.successor(e, slots).unwrap();
        let survivor = *old.slots.iter().find(|s| slots.contains(s)).unwrap();
        let target = *slots.iter().find(|s| !old.slots.contains(s)).unwrap();
        let intent = MigrationIntent {
            enrollment: e.identity().unwrap(),
            request: [request; 32],
            old,
            new,
            survivor,
            target,
            retention_until: 800,
        };
        let inventory = Inventory {
            source: survivor,
            items: vec![anchor.freeze_anchor().inventory_entry().unwrap()],
        };
        let translation = Translation { entries: vec![] };
        let mut records: [Vec<u8>; 5] = std::array::from_fn(|_| Vec::new());
        for i in 0..5 {
            let f = RecordFields {
                kind: i as u8 + 1,
                actor: if i == 1 || i == 3 { survivor } else { target },
                enrollment: intent.enrollment,
                intent: intent.identity().unwrap(),
                old: intent.old.identity().unwrap(),
                new: intent.new.identity().unwrap(),
                inventory: if i == 0 {
                    ZERO
                } else {
                    inventory.commitment().unwrap()
                },
                mappings: if i < 2 {
                    ZERO
                } else {
                    translation.identity().unwrap()
                },
                reservation: if i == 0 { ZERO } else { digest(&records[0]) },
                freeze: if i < 2 { ZERO } else { digest(&records[1]) },
                ready: if i < 3 { ZERO } else { digest(&records[2]) },
                selection: if i < 4 { ZERO } else { digest(&records[3]) },
                retention_until: 800,
                counts: if i == 0 {
                    Counts {
                        objects: MAX_OBJECTS,
                        bytes: MAX_DATA_BYTES,
                        records: MAX_RECORDS as u64,
                        metadata_bytes: MAX_METADATA_BYTES,
                        completion_objects: 0,
                        completion_bytes: 0,
                    }
                } else {
                    inventory.counts().unwrap()
                },
            };
            records[i] = sign(&f, f.actor + 2);
        }
        TransitionProof {
            intent,
            inventory,
            translation,
            records,
        }
    }
    fn verified(
        e: &Enrollment,
        d: &VerifiedDirectory,
        t: &TransitionProof,
    ) -> Result<VerifiedTransition> {
        VerifiedTransition::verify(
            e,
            d,
            150,
            t.intent.clone(),
            t.inventory.clone(),
            t.translation.clone(),
            std::array::from_fn(|i| t.records[i].as_slice()),
        )
    }

    #[test]
    fn s30_capacity_enrollment_inventory_and_reservation_are_explicit() {
        let (legacy, _) = fixture();
        let mut current = legacy.clone();
        current.capacity = publication::Capacity::S28LocalV1;
        let bytes = current.encode().unwrap();
        assert_eq!(bytes.len(), S30_ENROLLMENT_BYTES);
        assert_eq!(&bytes[..9], b"PNDRS13E\x03");
        assert_eq!(
            Enrollment::parse(&bytes).unwrap().capacity,
            current.capacity
        );
        let mut wrong_identity = bytes.clone();
        wrong_identity[8] = 2;
        assert!(Enrollment::parse(&wrong_identity).is_err());
        let payload = vec![73; publication::S28Local::ARCHIVE_CHUNK_BYTES];
        let object = [91; 32];
        let inventory = Inventory {
            source: 1,
            items: vec![Entry {
                kind: OBJECT,
                key: object,
                digest: Sha256::digest(&payload).into(),
                length: payload.len() as u64,
                association: association(&current, 1, object, &payload),
                completion_objects: 0,
                completion_bytes: 0,
            }],
        };
        assert_eq!(inventory.counts(), Err(Error::Bounds));
        assert!(inventory.verify(&legacy).is_err());
        inventory.verify(&current).unwrap();
        let encoded = inventory.encode_for_capacity(current.capacity).unwrap();
        assert!(Inventory::parse(&encoded).is_err());
        let parsed = Inventory::parse_for_capacity(&encoded, current.capacity).unwrap();
        parsed.verify(&current).unwrap();
        let counts = Counts {
            objects: 248,
            bytes: 128 * 1024 * 1024,
            records: 1648,
            metadata_bytes: 64 * 1024 * 1024,
            completion_objects: 8,
            completion_bytes: 512 * 1024,
        };
        assert_eq!(counts.validate(), Err(Error::Bounds));
        counts.validate_for_capacity(current.capacity).unwrap();
        assert_eq!(
            Counts {
                completion_objects: 9,
                ..counts
            }
            .validate_for_capacity(current.capacity),
            Err(Error::Bounds)
        );
        assert_eq!(
            Counts {
                bytes: publication::S28Local::PROTECTED_BYTES,
                ..counts
            }
            .validate_for_capacity(current.capacity),
            Err(Error::Bounds)
        );
        let fields = RecordFields {
            kind: RESERVED,
            actor: 2,
            enrollment: current.identity().unwrap(),
            intent: [71; 32],
            old: [72; 32],
            new: [73; 32],
            inventory: ZERO,
            mappings: ZERO,
            reservation: ZERO,
            freeze: ZERO,
            ready: ZERO,
            selection: ZERO,
            retention_until: 800,
            counts,
        };
        assert_eq!(fields.body(), Err(Error::Bounds));
        let mut signed = fields.body_for_capacity(current.capacity).unwrap();
        signed.extend(key(4).sign(&signature_message(&signed)).to_bytes());
        assert_eq!(
            Record::parse(&signed, &current).unwrap().fields().counts,
            counts
        );
        assert!(Record::parse(&signed, &legacy).is_err());
        *signed.last_mut().unwrap() ^= 1;
        assert!(matches!(
            Record::parse(&signed, &current),
            Err(Error::Signature)
        ));
        assert_eq!(max_history(current.capacity), 64);
        assert_eq!(max_history(legacy.capacity), 16);
    }

    #[test]
    fn s21_enrollment_capacity_is_explicit_and_authenticated() {
        let (legacy, directory) = fixture();
        let legacy_bytes = legacy.encode().unwrap();
        let mut expanded = legacy.clone();
        expanded.capacity = publication::Capacity::S18LabV1;
        let bytes = expanded.encode().unwrap();
        assert_eq!(legacy_bytes.len(), 996);
        assert_eq!(bytes.len(), 1028);
        assert_eq!(&bytes[9..996], &legacy_bytes[9..]);
        assert_eq!(
            Enrollment::parse(&legacy_bytes).unwrap().capacity,
            publication::Capacity::Legacy
        );
        assert_eq!(
            Enrollment::parse(&bytes).unwrap().capacity,
            publication::Capacity::S18LabV1
        );
        assert_ne!(legacy.identity().unwrap(), expanded.identity().unwrap());
        assert!(Enrollment::parse(&bytes[..996]).is_err());
        let mut unknown = bytes.clone();
        unknown[1027] ^= 1;
        assert!(Enrollment::parse(&unknown).is_err());
        unknown = bytes.clone();
        unknown[8] = 3;
        assert!(Enrollment::parse(&unknown).is_err());
        let proof = AnchorProof {
            enrollment: expanded.clone(),
            directory,
            epochs: vec![EpochProof {
                history: vec![],
                transition: None,
            }],
        };
        let decoded = AnchorProof::parse(&proof.encode().unwrap()).unwrap();
        let anchor = decoded
            .verify(&expanded, &mut trust(&expanded), 150)
            .unwrap();
        assert_eq!(anchor.pair().capacity, publication::Capacity::S18LabV1);
        assert!(decoded.verify(&legacy, &mut trust(&legacy), 150).is_err());
    }
    #[test]
    fn enrollment_exact_layout_and_original_genesis_proof() {
        let (e, raw) = fixture();
        let bytes = e.encode().unwrap();
        assert_eq!(bytes.len(), ENROLLMENT_BYTES);
        assert!(Enrollment::parse(&bytes).unwrap() == e);
        let proof = AnchorProof {
            enrollment: e.clone(),
            directory: raw,
            epochs: vec![EpochProof {
                history: vec![],
                transition: None,
            }],
        };
        let encoded = proof.encode().unwrap();
        let parsed = AnchorProof::parse(&encoded).unwrap();
        let anchor = parsed.verify(&e, &mut trust(&e), 150).unwrap();
        assert_eq!(anchor.original(), &e.original);
        assert_eq!(anchor.native_head(), e.initial_native.head);
        assert_eq!(anchor.arrangement_generation(), 0);
        assert!(anchor.activation_state().is_ok());
        assert!(anchor.covers_position(
            anchor.arrangement_identity(),
            0,
            0,
            0,
            anchor.publication()
        ));
        let mut foreign = e.clone();
        foreign.original[159] ^= 1;
        assert!(matches!(
            parsed.verify(&foreign, &mut trust(&e), 150),
            Err(Error::Context)
        ));
        let mut bad = bytes;
        bad.push(0);
        assert!(matches!(Enrollment::parse(&bad), Err(Error::Bounds)));
    }

    #[test]
    fn complete_selected_control_proof_and_two_replacements() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let first = transition(&original, [1, 2], 60);
        let selected = verified(&e, d, &first).unwrap();
        let next = original.successor(&selected).unwrap();
        assert_eq!(next.native_head(), original.native_head());
        assert_eq!(next.writer_generation(), original.writer_generation());
        assert_eq!(next.session(), original.session());
        assert_eq!(next.arrangement_generation(), 1);
        assert_eq!(
            next.predecessor_floors(original.arrangement_identity(), 0),
            Some(original.floors())
        );
        assert!(!next.covers_position(original.arrangement_identity(), 0, 0, 1, [99; 32]));
        let second = transition(&next, [2, 3], 61);
        let final_anchor = next.successor(&verified(&e, d, &second).unwrap()).unwrap();
        assert_eq!(final_anchor.arrangement_generation(), 2);
        assert!(final_anchor.contains_arrangement(original.arrangement_identity(), 0));
        assert!(matches!(
            final_anchor.arrangement.successor(&e, [3, 0]),
            Err(Error::Bounds)
        ));
        let proof = AnchorProof {
            enrollment: e.clone(),
            directory: raw,
            epochs: vec![
                EpochProof {
                    history: vec![],
                    transition: Some(first),
                },
                EpochProof {
                    history: vec![],
                    transition: Some(second),
                },
                EpochProof {
                    history: vec![],
                    transition: None,
                },
            ],
        };
        let parsed = AnchorProof::parse(&proof.encode().unwrap()).unwrap();
        let recovered = parsed.verify(&e, &mut trust(&e), 150).unwrap();
        assert_eq!(
            recovered.arrangement_identity(),
            final_anchor.arrangement_identity()
        );
        assert_eq!(recovered.native_head(), original.native_head());
    }

    #[test]
    fn signed_wrong_roles_tampering_and_unbound_native_position_refuse() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let good = transition(&original, [1, 2], 62);
        assert!(verified(&e, d, &good).is_ok());
        let mut bad = good.clone();
        *bad.records[2].last_mut().unwrap() ^= 1;
        assert!(matches!(verified(&e, d, &bad), Err(Error::Signature)));
        bad = good.clone();
        let mut fields = Record::parse(&bad.records[2], &e).unwrap().fields().clone();
        fields.actor = bad.intent.survivor;
        bad.records[2] = sign(&fields, fields.actor + 2);
        assert!(matches!(verified(&e, d, &bad), Err(Error::Conflict)));
        bad = good.clone();
        bad.inventory.items.clear();
        assert!(verified(&e, d, &bad).is_err());
        let mut other = original.copy_data();
        other.native.head = [99; 32];
        let selected = verified(&e, d, &good).unwrap();
        assert!(matches!(other.successor(&selected), Err(Error::Coverage)));
        assert!(original.successor(&selected).is_ok());
    }

    #[test]
    fn capacity_pending_canonical_inventory_and_cycles_refuse() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let mut inventory = Inventory {
            source: 1,
            items: vec![Entry {
                kind: PENDING,
                key: [2; 32],
                digest: [3; 32],
                length: 10,
                association: vec![],
                completion_objects: 256,
                completion_bytes: MAX_DATA_BYTES,
            }],
        };
        assert!(inventory.counts().is_ok());
        inventory.items[0].completion_objects += 1;
        assert_eq!(inventory.counts(), Err(Error::Bounds));
        inventory.items[0].completion_objects = 1;
        inventory.items[0].completion_bytes = u64::MAX;
        assert_eq!(inventory.counts(), Err(Error::Bounds));
        inventory.items[0].completion_bytes = 1;
        inventory.items.push(inventory.items[0].clone());
        assert_eq!(inventory.encode(), Err(Error::Encoding));
        assert!(matches!(
            original.arrangement.successor(&e, [2, 3]),
            Err(Error::Context)
        ));
        let first = transition(&original, [1, 2], 63);
        let next = original
            .successor(&verified(&e, d, &first).unwrap())
            .unwrap();
        let cycle = transition(&next, [1, 0], 64);
        assert!(matches!(
            next.successor(&verified(&e, d, &cycle).unwrap()),
            Err(Error::Conflict)
        ));
        let mut truncated = first.intent.encode().unwrap();
        truncated.pop();
        assert!(MigrationIntent::parse(&truncated).is_err());
    }

    fn native_history(
        anchor: &NativeAnchor,
        starting: [TerminalFloor; 2],
    ) -> (publication::Statement, Vec<Vec<u8>>) {
        let intents = [
            [70; publication::MEMBER_BYTES],
            [71; publication::MEMBER_BYTES],
        ];
        let mut native = anchor.native.clone();
        native.parent = anchor.native.head;
        native.head[0] = native.head[0].wrapping_add(1);
        native.command = [73; 32];
        let statement = publication::Statement {
            capacity: anchor.enrollment.capacity,
            pair: anchor.pair.identity().unwrap(),
            request: [74; 32],
            kind: publication::PUBLISH,
            generation: anchor.writer_generation,
            session: anchor.session,
            native,
            intents,
            closure: std::array::from_fn(|i| publication::Closure {
                root: [i as u8 + 75; publication::MEMBER_BYTES],
                members: vec![[i as u8 + 75; publication::MEMBER_BYTES], intents[i]],
                sets: vec![[i as u8 + 77; 64]],
            }),
            expected: [[0; 112]; 2],
            next_session: ZERO,
            next_grants: [ZERO; 2],
        };
        signed_native_history(anchor, starting, statement)
    }
    fn signed_native_history(
        anchor: &NativeAnchor,
        starting: [TerminalFloor; 2],
        statement: publication::Statement,
    ) -> (publication::Statement, Vec<Vec<u8>>) {
        let mut local = starting;
        let mut records: Vec<Vec<u8>> = vec![];
        for (phase, domain) in [
            (publication::PREPARED_A, 0),
            (publication::PREPARED_B, 1),
            (publication::COMMIT, 0),
            (publication::RESOLVED_COMMIT, 1),
            (publication::SETTLED_COMMIT, 0),
        ] {
            let fields = publication::RecordFields {
                pair: statement.pair,
                request: statement.request,
                statement: statement.identity().unwrap(),
                revision: local[domain].revision + 1,
                previous: local[domain].cut,
                peer_record: records
                    .last()
                    .map(|raw| publication::digest(raw))
                    .unwrap_or(ZERO),
                phase,
                domain: domain as u8,
            };
            let mut body = fields.body().unwrap();
            let slot = anchor.arrangement.slots[domain];
            let signature = key(slot + 2).sign(&publication::signature_message(&body));
            body.extend(signature.to_bytes());
            local[domain] = TerminalFloor {
                revision: fields.revision,
                cut: publication::digest(&body),
            };
            records.push(body);
        }
        (statement, records)
    }

    #[test]
    fn s30_first_publish_replays_exact_enrolled_bootstrap_only_once() {
        let (mut e, old_directory) = fixture();
        e.capacity = publication::Capacity::S28LocalV1;
        e.initial_native.parent = ZERO;
        let roster = directory::Roster::parse(&old_directory[..old_directory.len() - 64]).unwrap();
        let mut raw = roster.encode_for_capacity(e.capacity).unwrap();
        raw.extend(
            key(1)
                .sign(&directory::signature_message(&raw).unwrap())
                .to_bytes(),
        );
        let mut retained = trust(&e);
        let directory = retained.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), directory, 150).unwrap();
        let (mut first, _) = native_history(&original, original.floors());
        first.native = e.initial_native.clone();
        let prefix = |anchor: &NativeAnchor, statement: publication::Statement, count: usize| {
            let (statement, records) = signed_native_history(anchor, anchor.floors(), statement);
            let slices: Vec<_> = records.iter().map(Vec::as_slice).collect();
            TerminalPrefix::verify(anchor.pair(), statement, anchor.floors(), &slices[..count])
                .unwrap()
        };
        let current = original
            .advance_history(&[prefix(&original, first.clone(), 4)])
            .unwrap();
        assert_eq!(current.native_head(), e.initial_native.head);
        assert!(current.activation_state().is_ok());
        assert!(
            original
                .advance_history(&[prefix(&original, first.clone(), 5)])
                .is_ok()
        );
        // A COMMIT alone cannot establish this bootstrap; its terminal peer
        // resolution is required even though it exposes committed_native DATA.
        assert!(matches!(
            original.advance_history(&[prefix(&original, first.clone(), 3)]),
            Err(Error::Conflict)
        ));
        let mut changed = first.clone();
        changed.native.command[0] ^= 1;
        assert!(matches!(
            original.advance_history(&[prefix(&original, changed, 4)]),
            Err(Error::Conflict)
        ));
        let mut changed = first.clone();
        changed.native.parent = [99; 32];
        assert!(matches!(
            original.advance_history(&[prefix(&original, changed, 4)]),
            Err(Error::Conflict)
        ));
        // Authentic later records cannot reuse the exception at non-genesis
        // floors, even with the exact original enrollment's native binding.
        assert!(matches!(
            current.advance_history(&[prefix(&current, first, 4)]),
            Err(Error::Conflict)
        ));
        let (later, _) = native_history(&current, current.floors());
        let advanced = current
            .advance_history(&[prefix(&current, later.clone(), 5)])
            .unwrap();
        assert_eq!(advanced.native_head(), later.native.head);
        let mut zero = e;
        zero.initial_native.head = ZERO;
        assert_eq!(zero.encode(), Err(Error::Context));
    }

    #[test]
    fn terminal_history_is_anchored_independently_and_unknown_decision_stays_guarded() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let (statement, records) = native_history(&original, original.floors());
        let slices: Vec<_> = records.iter().map(Vec::as_slice).collect();
        let resolved = TerminalPrefix::verify(
            original.pair(),
            statement.clone(),
            original.floors(),
            &slices[..4],
        )
        .unwrap();
        let current = original.advance_history(&[resolved]).unwrap();
        assert_eq!(current.native_head(), statement.native.head);
        assert!(current.activation_state().is_ok());
        let selected = transition(&current, [1, 2], 90);
        assert!(
            current
                .successor(&verified(&e, d, &selected).unwrap())
                .is_ok()
        );
        let prepared = TerminalPrefix::verify(
            original.pair(),
            statement.clone(),
            original.floors(),
            &slices[..2],
        )
        .unwrap();
        let unknown = original.advance_history(&[prepared]).unwrap();
        assert_eq!(unknown.activation_state(), Err(Error::UnknownDecision));
        let (later_statement, later_records) = native_history(&unknown, unknown.floors());
        let later_slices: Vec<_> = later_records.iter().map(Vec::as_slice).collect();
        let later = TerminalPrefix::verify(
            unknown.pair(),
            later_statement,
            unknown.floors(),
            &later_slices,
        )
        .unwrap();
        assert!(matches!(
            unknown.advance_history(&[later]),
            Err(Error::UnknownDecision)
        ));
        let decided = TerminalPrefix::verify(
            original.pair(),
            statement.clone(),
            original.floors(),
            &slices[..3],
        )
        .unwrap();
        let incomplete_commit = original.advance_history(&[decided]).unwrap();
        let (later_statement, later_records) =
            native_history(&incomplete_commit, incomplete_commit.floors());
        let later_slices: Vec<_> = later_records.iter().map(Vec::as_slice).collect();
        let later = TerminalPrefix::verify(
            incomplete_commit.pair(),
            later_statement,
            incomplete_commit.floors(),
            &later_slices,
        )
        .unwrap();
        assert!(matches!(
            incomplete_commit.advance_history(&[later]),
            Err(Error::UnknownDecision)
        ));
        let selected = transition(&unknown, [1, 2], 91);
        let data = verified(&e, d, &selected).unwrap();
        assert!(matches!(
            unknown.successor(&data),
            Err(Error::UnknownDecision)
        ));
        let foreign = [TerminalFloor {
            revision: 9,
            cut: [92; 32],
        }; 2];
        let (statement, records) = native_history(&original, foreign);
        let slices: Vec<_> = records.iter().map(Vec::as_slice).collect();
        let authentic_but_unanchored =
            TerminalPrefix::verify(original.pair(), statement, foreign, &slices).unwrap();
        assert!(matches!(
            original.advance_history(&[authentic_but_unanchored]),
            Err(Error::Conflict)
        ));
    }

    fn association(e: &Enrollment, slot: u8, object: Id, content: &[u8]) -> Vec<u8> {
        let mut body = b"PNDRS09A\x01\x01".to_vec();
        body.extend(e.network);
        body.extend(e.domains[slot as usize].service);
        body.extend(e.namespaces[slot as usize]);
        body.extend([100; 32]);
        body.extend([101; 32]);
        body.extend(object);
        body.extend((content.len() as u32).to_be_bytes());
        body.extend(Sha256::digest(content));
        body.extend(1u64.to_be_bytes());
        body.extend(1u64.to_be_bytes());
        let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
        message.push(2);
        message.extend(254u32.to_be_bytes());
        message.extend(&body);
        let signature = key(slot + 2).sign(&message);
        body.extend(signature.to_bytes());
        body
    }
    #[test]
    fn mappings_require_actual_independent_signed_destination_associations() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let intent = transition(&original, [1, 2], 95).intent;
        let content = b"opaque encrypted object";
        let source = association(&e, 1, [96; 32], content);
        let destination = association(&e, 2, [97; 32], content);
        let inventory = Inventory {
            source: 1,
            items: vec![Entry {
                kind: OBJECT,
                key: [96; 32],
                digest: Sha256::digest(content).into(),
                length: content.len() as u64,
                association: source.clone(),
                completion_objects: 0,
                completion_bytes: 0,
            }],
        };
        let good = Translation {
            entries: vec![Mapping {
                source_slot: 1,
                source,
                target_slot: 2,
                destination,
            }],
        };
        assert!(good.verify(&e, &intent, &inventory).is_ok());
        let parsed = Translation::parse(&good.encode().unwrap()).unwrap();
        assert_eq!(parsed, good);
        assert_eq!(
            Translation { entries: vec![] }.verify(&e, &intent, &inventory),
            Err(Error::Coverage)
        );
        let mut bad = good.clone();
        bad.entries[0].destination = association(&e, 2, [97; 32], b"changed opaque object");
        assert_eq!(bad.verify(&e, &intent, &inventory), Err(Error::Coverage));
        bad = good.clone();
        bad.entries[0].destination = bad.entries[0].source.clone();
        assert_eq!(bad.verify(&e, &intent, &inventory), Err(Error::Context));
        bad = good.clone();
        *bad.entries[0].destination.last_mut().unwrap() ^= 1;
        assert_eq!(bad.verify(&e, &intent, &inventory), Err(Error::Signature));
        assert!(good.verify(&e, &intent, &inventory).is_ok());
    }

    #[test]
    fn historical_index_aliases_require_complete_mapping_to_same_real_copy() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let d = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), d, 150).unwrap();
        let intent = transition(&original, [1, 2], 105).intent;
        let content = b"unchanged encrypted index dependency";
        let object = [106; 32];
        let old = association(&e, 0, [107; 32], content);
        let survivor = association(&e, 1, object, content);
        let target = association(&e, 2, [108; 32], content);
        let inventory = Inventory {
            source: 1,
            items: vec![
                Entry {
                    kind: OBJECT,
                    key: object,
                    digest: Sha256::digest(content).into(),
                    length: content.len() as u64,
                    association: survivor.clone(),
                    completion_objects: 0,
                    completion_bytes: 0,
                },
                Entry {
                    kind: ASSOCIATION,
                    key: digest(&old),
                    digest: Sha256::digest(&old).into(),
                    length: 318,
                    association: old.clone(),
                    completion_objects: 0,
                    completion_bytes: 0,
                },
            ],
        };
        let mut entries = vec![
            Mapping {
                source_slot: 0,
                source: old,
                target_slot: 2,
                destination: target.clone(),
            },
            Mapping {
                source_slot: 1,
                source: survivor,
                target_slot: 2,
                destination: target,
            },
        ];
        entries.sort_by(|a, b| a.source.cmp(&b.source));
        let complete = Translation { entries };
        assert!(complete.verify(&e, &intent, &inventory).is_ok());
        assert_eq!(inventory.counts().unwrap().objects, 1);
        let mut missing = complete.clone();
        missing.entries.remove(0);
        assert_eq!(
            missing.verify(&e, &intent, &inventory),
            Err(Error::Coverage)
        );
        assert!(
            Inventory::parse(&inventory.encode().unwrap())
                .unwrap()
                .verify(&e)
                .is_ok()
        );
    }

    #[test]
    fn exact_identity_edges_preserve_receipts_without_replacement_authority() {
        let (e, raw) = fixture();
        let mut pin = trust(&e);
        let directory = pin.verify(&raw, 150).unwrap();
        let original = NativeAnchor::genesis(e.clone(), directory, 150).unwrap();
        let intent = transition(&original, [1, 2], 110).intent;
        let content = b"retained exact encrypted association";
        let source = association(&e, 1, [111; 32], content);
        let destination = association(&e, 2, [112; 32], content);
        let inventory = Inventory {
            source: 1,
            items: vec![
                Entry {
                    kind: OBJECT,
                    key: [111; 32],
                    digest: Sha256::digest(content).into(),
                    length: content.len() as u64,
                    association: source.clone(),
                    completion_objects: 0,
                    completion_bytes: 0,
                },
                Entry {
                    kind: ASSOCIATION,
                    key: digest(&destination),
                    digest: Sha256::digest(&destination).into(),
                    length: 318,
                    association: destination.clone(),
                    completion_objects: 0,
                    completion_bytes: 0,
                },
            ],
        };
        let mut entries = vec![
            Mapping {
                source_slot: 1,
                source: source.clone(),
                target_slot: 2,
                destination: destination.clone(),
            },
            Mapping {
                source_slot: 2,
                source: destination.clone(),
                target_slot: 2,
                destination: destination.clone(),
            },
        ];
        entries.sort_by(|a, b| a.source.cmp(&b.source));
        let valid = Translation { entries };
        let parsed = Translation::parse(&valid.encode().unwrap()).unwrap();
        assert_eq!(parsed, valid);
        assert!(valid.verify(&e, &intent, &inventory).is_ok());

        // Even a genuinely signed second association under the same service
        // cannot be smuggled through the identity-only codec allowance.
        let mut changed = valid.clone();
        changed
            .entries
            .iter_mut()
            .find(|m| m.source_slot == 2)
            .unwrap()
            .destination = association(&e, 2, [113; 32], content);
        assert_eq!(changed.encode(), Err(Error::Encoding));

        // An unchanged receipt cannot make the old survivor the migration's
        // replacement: semantic validation still pins the actual new target.
        let mut wrong_target = valid.clone();
        let edge = wrong_target
            .entries
            .iter_mut()
            .find(|m| m.source_slot == 1)
            .unwrap();
        edge.target_slot = 1;
        edge.destination = source;
        assert!(wrong_target.encode().is_ok());
        assert_eq!(
            wrong_target.verify(&e, &intent, &inventory),
            Err(Error::Context)
        );
        assert!(matches!(
            original.arrangement.successor(&e, [0, 1]),
            Err(Error::Context)
        ));
    }
}
