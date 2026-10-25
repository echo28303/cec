//! Inactive, public-service-only PNDR S13 directory wire version 1.
//!
//! Authentication establishes curated laboratory service eligibility, not actual
//! capacity, physical operator independence, owner assignment or native authority.
//! Exactly four original bootstrap slots support the finite A/B/C/D experiment.
//! All times are caller-supplied Unix seconds; no global-current oracle is implied.
//! Callers must durably retain `DirectoryTrust::retained_bytes()` before using a
//! newly accepted generation, and restore that floor after restart.
use super::pndr_publication::{Capacity, S28Local};
use ed25519_dalek::{Signature, VerifyingKey};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;

pub type Id = [u8; 32];
pub const SERVICE_COUNT: usize = 4;
pub const VERSION: u16 = 1;
pub const MAILBOX_PROTOCOL: u16 = 1;
pub const ED25519_SHA256_SUITE: u16 = 1;
pub const MAX_LABEL_BYTES: usize = 32;
pub const MAX_ROSTER_BYTES: usize = 4096;
// New laboratory declaration bounds, not changes to provider admission quotas.
// At most 4096 64-KiB objects, bounded control/catalog state and a 30-day promise.
pub const MAX_OBJECTS: u64 = 4096;
pub const MAX_OBJECT_BYTES: u64 = 65536;
pub const MAX_BYTES: u64 = MAX_OBJECTS * MAX_OBJECT_BYTES;
pub const MAX_CONTROL_RECORDS: u64 = 4096;
pub const MAX_RETENTION_SECONDS: u64 = 30 * 24 * 60 * 60;
pub const MAX_DIRECTORY_LIFETIME_SECONDS: u64 = 24 * 60 * 60;
const MAGIC: &[u8] = b"PNDRDIR\0";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Encoding,
    Bounds,
    Version,
    ProtocolSuite,
    Network,
    Signer,
    Signature,
    Identity,
    Duplicate,
    Freshness,
    Rollback,
    Conflict,
    Domains,
    Capacity,
    Terms,
    NotMember,
}
pub type Result<T> = std::result::Result<T, Error>;

fn strict_key(bytes: &Id) -> Result<VerifyingKey> {
    let key = VerifyingKey::from_bytes(bytes).map_err(|_| Error::Signature)?;
    if key.is_weak()
        || key.to_edwards().compress().to_bytes() != *bytes
        || !key.to_edwards().is_torsion_free()
    {
        return Err(Error::Signature);
    }
    Ok(key)
}

/// The existing S09 service identity derivation, without introducing a new key.
pub fn service_id(public_key: &Id) -> Id {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S09-SERVICE\x01");
    h.update(public_key);
    h.finalize().into()
}

/// Domain-separated bytes signed by the independently pinned directory signer.
pub fn signature_message(body: &[u8]) -> Result<Vec<u8>> {
    if body.len() > MAX_ROSTER_BYTES - 64 {
        return Err(Error::Bounds);
    }
    let mut bytes = b"CEC-PNDR-S13-DIRECTORY-AUTH\x01".to_vec();
    bytes.extend((body.len() as u32).to_be_bytes());
    bytes.extend(body);
    Ok(bytes)
}

/// Public declared capacity. Completion reserves are included in total objects /
/// bytes, not additional capacity. Catalog, control and migration records have
/// separate ceilings; actual funding/admission must be checked at the service.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Limits {
    pub objects: u64,
    pub bytes: u64,
    pub object_bytes: u64,
    pub catalog_records: u64,
    pub control_records: u64,
    pub migration_records: u64,
    pub completion_objects: u64,
    pub completion_bytes: u64,
    pub retention_seconds: u64,
}
impl Limits {
    fn validate(&self, capacity: Capacity) -> Result<()> {
        let (max_bytes, max_object) = if capacity == Capacity::S28LocalV1 {
            (S28Local::PROTECTED_BYTES, S28Local::MAX_OBJECT_BYTES as u64)
        } else {
            (MAX_BYTES, MAX_OBJECT_BYTES)
        };
        if self.objects == 0
            || self.objects > MAX_OBJECTS
            || self.bytes == 0
            || self.bytes > max_bytes
            || self.object_bytes == 0
            || self.object_bytes > max_object
            || self.object_bytes > self.bytes
            || self.catalog_records == 0
            || self.catalog_records > MAX_CONTROL_RECORDS
            || self.control_records == 0
            || self.control_records > MAX_CONTROL_RECORDS
            || self.migration_records == 0
            || self.migration_records > MAX_CONTROL_RECORDS
            || self.completion_objects == 0
            || self.completion_objects > self.objects
            || self.completion_bytes == 0
            || self.completion_bytes > self.bytes
            || self.retention_seconds == 0
            || self.retention_seconds > MAX_RETENTION_SECONDS
        {
            return Err(Error::Bounds);
        }
        Ok(())
    }
    fn values(&self) -> [u64; 9] {
        [
            self.objects,
            self.bytes,
            self.object_bytes,
            self.catalog_records,
            self.control_records,
            self.migration_records,
            self.completion_objects,
            self.completion_bytes,
            self.retention_seconds,
        ]
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            objects: r.u64()?,
            bytes: r.u64()?,
            object_bytes: r.u64()?,
            catalog_records: r.u64()?,
            control_records: r.u64()?,
            migration_records: r.u64()?,
            completion_objects: r.u64()?,
            completion_bytes: r.u64()?,
            retention_seconds: r.u64()?,
        })
    }
}

/// Untrusted public service metadata. Slot 0/1/2/3 means original A/B/C/D.
/// `endpoint` is a logical bootstrap alias, never a socket path, URL or owner ID.
/// Labels are public curated names; this format has no owner/namespace fields.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Descriptor {
    pub slot: u8,
    pub service: Id,
    pub public_key: Id,
    pub protocol: u16,
    pub suite: u16,
    pub operator: String,
    pub failure_domain: String,
    pub endpoint: String,
    pub limits: Limits,
}
impl Descriptor {
    fn validate(&self, slot: usize, capacity: Capacity) -> Result<()> {
        if self.slot as usize != slot {
            return Err(Error::Encoding);
        }
        strict_key(&self.public_key)?;
        if self.service != service_id(&self.public_key) {
            return Err(Error::Identity);
        }
        if self.protocol != MAILBOX_PROTOCOL || self.suite != ED25519_SHA256_SUITE {
            return Err(Error::ProtocolSuite);
        }
        for label in [&self.operator, &self.failure_domain, &self.endpoint] {
            validate_label(label)?;
        }
        self.limits.validate(capacity)
    }
    fn encode_to(&self, v: &mut Vec<u8>) {
        v.push(self.slot);
        v.extend(self.service);
        v.extend(self.public_key);
        v.extend(self.protocol.to_be_bytes());
        v.extend(self.suite.to_be_bytes());
        for label in [&self.operator, &self.failure_domain, &self.endpoint] {
            v.push(label.len() as u8);
            v.extend(label.as_bytes());
        }
        for value in self.limits.values() {
            v.extend(value.to_be_bytes());
        }
    }
    fn read(r: &mut Reader<'_>) -> Result<Self> {
        Ok(Self {
            slot: r.byte()?,
            service: r.array()?,
            public_key: r.array()?,
            protocol: r.u16()?,
            suite: r.u16()?,
            operator: r.label()?,
            failure_domain: r.label()?,
            endpoint: r.label()?,
            limits: Limits::read(r)?,
        })
    }
}
fn validate_label(label: &str) -> Result<()> {
    if label.is_empty()
        || label.len() > MAX_LABEL_BYTES
        || !label.as_bytes()[0].is_ascii_lowercase()
        || !label
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

/// Unsigned construction data. Only `VerifiedDirectory` authenticates membership.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Roster {
    pub network: Id,
    pub directory_key: Id,
    pub generation: u64,
    pub not_before: u64,
    pub expires_at: u64,
    pub services: [Descriptor; SERVICE_COUNT],
}
impl Roster {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.encode_for_capacity(Capacity::Legacy)
    }
    pub fn encode_for_capacity(&self, capacity: Capacity) -> Result<Vec<u8>> {
        strict_key(&self.directory_key)?;
        if self.generation == 0
            || self.expires_at <= self.not_before
            || self.expires_at - self.not_before > MAX_DIRECTORY_LIFETIME_SECONDS
        {
            return Err(Error::Bounds);
        }
        let mut services = BTreeSet::new();
        let mut keys = BTreeSet::new();
        // The directory root and service authentication roles use distinct keys.
        keys.insert(self.directory_key);
        let mut endpoints = BTreeSet::new();
        for (slot, d) in self.services.iter().enumerate() {
            d.validate(slot, capacity)?;
            if !services.insert(d.service)
                || !keys.insert(d.public_key)
                || !endpoints.insert(&d.endpoint)
            {
                return Err(Error::Duplicate);
            }
        }
        let mut v = MAGIC.to_vec();
        v.extend(
            (if capacity == Capacity::S28LocalV1 {
                2u16
            } else {
                VERSION
            })
            .to_be_bytes(),
        );
        if capacity == Capacity::S28LocalV1 {
            v.extend(capacity.identity());
        }
        v.extend(self.network);
        v.extend(self.directory_key);
        v.extend(self.generation.to_be_bytes());
        v.extend(self.not_before.to_be_bytes());
        v.extend(self.expires_at.to_be_bytes());
        v.push(SERVICE_COUNT as u8);
        for d in &self.services {
            d.encode_to(&mut v);
        }
        if v.len() > MAX_ROSTER_BYTES - 64 {
            return Err(Error::Bounds);
        }
        Ok(v)
    }
    pub fn parse(body: &[u8]) -> Result<Self> {
        if body.len() > MAX_ROSTER_BYTES - 64 {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(body);
        if r.take(MAGIC.len())? != MAGIC {
            return Err(Error::Encoding);
        }
        let capacity = match r.u16()? {
            VERSION => Capacity::Legacy,
            2 => {
                if r.array::<32>()? != Capacity::S28LocalV1.identity() {
                    return Err(Error::Identity);
                }
                Capacity::S28LocalV1
            }
            _ => return Err(Error::Version),
        };
        let network = r.array()?;
        let directory_key = r.array()?;
        let generation = r.u64()?;
        let not_before = r.u64()?;
        let expires_at = r.u64()?;
        if r.byte()? as usize != SERVICE_COUNT {
            return Err(Error::Bounds);
        }
        let services = [
            Descriptor::read(&mut r)?,
            Descriptor::read(&mut r)?,
            Descriptor::read(&mut r)?,
            Descriptor::read(&mut r)?,
        ];
        r.end()?;
        let roster = Self {
            network,
            directory_key,
            generation,
            not_before,
            expires_at,
            services,
        };
        if roster.encode_for_capacity(capacity)? != body {
            return Err(Error::Encoding);
        }
        Ok(roster)
    }
}

/// Lower bounds required for a new admission, checked against public declarations.
/// They do not replace actual provider admission/protection or paid reservations.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Requirements {
    pub objects: u64,
    pub bytes: u64,
    pub object_bytes: u64,
    pub catalog_records: u64,
    pub control_records: u64,
    pub migration_records: u64,
    pub completion_objects: u64,
    pub completion_bytes: u64,
    pub retention_seconds: u64,
}
impl Requirements {
    fn check(&self, limits: &Limits) -> Result<()> {
        let required = [
            self.objects,
            self.bytes,
            self.object_bytes,
            self.catalog_records,
            self.control_records,
            self.migration_records,
            self.completion_objects,
            self.completion_bytes,
        ];
        if required.iter().any(|v| *v == 0)
            || required
                .iter()
                .zip(limits.values())
                .any(|(need, have)| *need > have)
            || self.completion_objects > self.objects
            || self.completion_bytes > self.bytes
            || self.object_bytes > self.bytes
        {
            return Err(Error::Capacity);
        }
        if self.retention_seconds == 0 || self.retention_seconds > limits.retention_seconds {
            return Err(Error::Terms);
        }
        Ok(())
    }
}

/// Immutable authenticated roster. No public constructor or mutable field exists.
#[derive(Debug, PartialEq, Eq)]
pub struct VerifiedDirectory {
    roster: Roster,
    raw: Vec<u8>,
}
impl VerifiedDirectory {
    pub fn capacity(&self) -> Capacity {
        if self.raw.get(8..10) == Some(2u16.to_be_bytes().as_slice()) {
            Capacity::S28LocalV1
        } else {
            Capacity::Legacy
        }
    }
    pub fn generation(&self) -> u64 {
        self.roster.generation
    }
    pub fn network(&self) -> &Id {
        &self.roster.network
    }
    pub fn directory_key(&self) -> &Id {
        &self.roster.directory_key
    }
    pub fn not_before(&self) -> u64 {
        self.roster.not_before
    }
    pub fn expires_at(&self) -> u64 {
        self.roster.expires_at
    }
    /// Public service metadata only; canonical signed export has no owner route.
    pub fn public_bytes(&self) -> &[u8] {
        &self.raw
    }
    pub fn descriptors(&self) -> &[Descriptor; SERVICE_COUNT] {
        &self.roster.services
    }
    pub fn descriptor(&self, service: &Id) -> Result<&Descriptor> {
        self.descriptors()
            .iter()
            .find(|d| &d.service == service)
            .ok_or(Error::NotMember)
    }
    /// Check freshness again at use; keeping a verified object does not extend it.
    pub fn eligible(&self, service: &Id, now: u64, need: &Requirements) -> Result<&Descriptor> {
        self.fresh(now)?;
        let d = self.descriptor(service)?;
        need.check(&d.limits)?;
        Ok(d)
    }
    pub fn qualifying_pair(
        &self,
        a: &Id,
        b: &Id,
        now: u64,
        need: &Requirements,
    ) -> Result<[&Descriptor; 2]> {
        let a = self.eligible(a, now, need)?;
        let b = self.eligible(b, now, need)?;
        if a.service == b.service
            || a.public_key == b.public_key
            || a.endpoint == b.endpoint
            || a.failure_domain == b.failure_domain
        {
            return Err(Error::Domains);
        }
        Ok([a, b])
    }
    fn fresh(&self, now: u64) -> Result<()> {
        if now < self.roster.not_before || now >= self.roster.expires_at {
            return Err(Error::Freshness);
        }
        Ok(())
    }
}

/// Locally retained pinned trust and monotonic generation floor. The network/root
/// are supplied out of band (for example from the original enrollment kit), never
/// learned from a received directory. An absent old directory is not revocation.
pub struct DirectoryTrust {
    network: Id,
    directory_key: Id,
    floor: Option<VerifiedDirectory>,
}
impl DirectoryTrust {
    pub fn new(network: Id, directory_key: Id) -> Result<Self> {
        strict_key(&directory_key)?;
        Ok(Self {
            network,
            directory_key,
            floor: None,
        })
    }
    /// Restore the exact previously persisted signed floor. Expired bytes remain
    /// an anti-rollback floor, but cannot pass `verify`/`eligible` freshness checks.
    /// Authentic old bytes alone cannot recover a lost higher local floor.
    pub fn from_retained(network: Id, directory_key: Id, raw: &[u8]) -> Result<Self> {
        let mut trust = Self::new(network, directory_key)?;
        trust.floor = Some(trust.authenticate(raw)?);
        Ok(trust)
    }
    pub fn generation_floor(&self) -> Option<u64> {
        self.floor.as_ref().map(VerifiedDirectory::generation)
    }
    pub fn retained_bytes(&self) -> Option<&[u8]> {
        self.floor.as_ref().map(VerifiedDirectory::public_bytes)
    }
    pub fn verify(&mut self, raw: &[u8], now: u64) -> Result<&VerifiedDirectory> {
        let candidate = self.authenticate(raw)?;
        candidate.fresh(now)?;
        if let Some(old) = &self.floor {
            if candidate.generation() < old.generation() {
                return Err(Error::Rollback);
            }
            if candidate.generation() == old.generation() && candidate.raw != old.raw {
                return Err(Error::Conflict);
            }
        }
        self.floor = Some(candidate);
        // Returning a borrow, rather than a clone, prevents retaining an older
        // eligibility handle while this same trust object accepts a newer floor.
        Ok(self.floor.as_ref().expect("accepted directory floor"))
    }
    fn authenticate(&self, raw: &[u8]) -> Result<VerifiedDirectory> {
        if raw.len() < 64 || raw.len() > MAX_ROSTER_BYTES {
            return Err(Error::Bounds);
        }
        let (body, signature) = raw.split_at(raw.len() - 64);
        let roster = Roster::parse(body)?;
        if roster.network != self.network {
            return Err(Error::Network);
        }
        if roster.directory_key != self.directory_key {
            return Err(Error::Signer);
        }
        let signature: [u8; 64] = signature.try_into().map_err(|_| Error::Encoding)?;
        strict_key(&self.directory_key)?
            .verify_strict(
                &signature_message(body)?,
                &Signature::from_bytes(&signature),
            )
            .map_err(|_| Error::Signature)?;
        Ok(VerifiedDirectory {
            roster,
            raw: raw.to_vec(),
        })
    }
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
        let bytes = self.bytes.get(self.at..end).ok_or(Error::Encoding)?;
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.array()?))
    }
    fn label(&mut self) -> Result<String> {
        let n = self.byte()? as usize;
        if n == 0 || n > MAX_LABEL_BYTES {
            return Err(Error::Bounds);
        }
        let label = std::str::from_utf8(self.take(n)?).map_err(|_| Error::Encoding)?;
        validate_label(label)?;
        Ok(label.to_owned())
    }
    fn end(&self) -> Result<()> {
        if self.at != self.bytes.len() {
            return Err(Error::Encoding);
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};

    fn key(n: u8) -> SigningKey {
        SigningKey::from_bytes(&[n; 32])
    }
    fn limits() -> Limits {
        Limits {
            objects: 64,
            bytes: 4 * 65536,
            object_bytes: 65536,
            catalog_records: 128,
            control_records: 64,
            migration_records: 32,
            completion_objects: 16,
            completion_bytes: 65536,
            retention_seconds: 3600,
        }
    }
    fn need() -> Requirements {
        Requirements {
            objects: 32,
            bytes: 65536,
            object_bytes: 4096,
            catalog_records: 64,
            control_records: 32,
            migration_records: 16,
            completion_objects: 8,
            completion_bytes: 32768,
            retention_seconds: 1800,
        }
    }
    fn roster() -> Roster {
        let services = std::array::from_fn(|slot| {
            let public_key = key(slot as u8 + 2).verifying_key().to_bytes();
            Descriptor {
                slot: slot as u8,
                service: service_id(&public_key),
                public_key,
                protocol: MAILBOX_PROTOCOL,
                suite: ED25519_SHA256_SUITE,
                operator: "local-laboratory".into(),
                failure_domain: format!("logical-{}", (b'a' + slot as u8) as char),
                endpoint: format!("bootstrap-{}", (b'a' + slot as u8) as char),
                limits: limits(),
            }
        });
        Roster {
            network: [7; 32],
            directory_key: key(1).verifying_key().to_bytes(),
            generation: 1,
            not_before: 100,
            expires_at: 200,
            services,
        }
    }
    fn sign(r: &Roster) -> Vec<u8> {
        sign_body(&r.encode().unwrap(), &key(1))
    }
    fn sign_body(body: &[u8], key: &SigningKey) -> Vec<u8> {
        let signature = key.sign(&signature_message(body).unwrap());
        let mut raw = body.to_vec();
        raw.extend(signature.to_bytes());
        raw
    }
    fn trust() -> DirectoryTrust {
        DirectoryTrust::new([7; 32], key(1).verifying_key().to_bytes()).unwrap()
    }

    #[test]
    fn s30_directory_capacity_is_explicit_and_signed() {
        let mut current = roster();
        for descriptor in &mut current.services {
            descriptor.limits.object_bytes = S28Local::ARCHIVE_CHUNK_BYTES as u64;
            descriptor.limits.bytes = 128 * 1024 * 1024;
        }
        assert_eq!(current.encode(), Err(Error::Bounds));
        let body = current.encode_for_capacity(Capacity::S28LocalV1).unwrap();
        assert_eq!(Roster::parse(&body).unwrap(), current);
        let signed = sign_body(&body, &key(1));
        let mut trust = DirectoryTrust::new(current.network, current.directory_key).unwrap();
        assert_eq!(
            trust.verify(&signed, 150).unwrap().capacity(),
            Capacity::S28LocalV1
        );
        let mut wrong = body;
        wrong[10] ^= 1;
        assert_eq!(Roster::parse(&wrong), Err(Error::Identity));
    }

    #[test]
    fn authentic_canonical_public_roster_and_two_domains() {
        let r = roster();
        let raw = sign(&r);
        let mut t = trust();
        let verified = t.verify(&raw, 100).unwrap();
        assert_eq!(verified.public_bytes(), raw);
        assert_eq!(Roster::parse(&raw[..raw.len() - 64]).unwrap(), r);
        assert_eq!(verified.descriptors().len(), 4);
        let a = r.services[0].service;
        let b = r.services[1].service;
        assert!(verified.qualifying_pair(&a, &b, 199, &need()).is_ok());
        assert_eq!(
            verified.qualifying_pair(&a, &a, 150, &need()),
            Err(Error::Domains)
        );
        assert_eq!(
            verified.eligible(&[99; 32], 150, &need()),
            Err(Error::NotMember)
        );
        assert_eq!(t.generation_floor(), Some(1));
    }

    #[test]
    fn actual_signatures_reject_tampering_foreign_signer_and_network() {
        let r = roster();
        let raw = sign(&r);
        let mut forged = raw.clone();
        *forged.last_mut().unwrap() ^= 1;
        assert_eq!(trust().verify(&forged, 150), Err(Error::Signature));
        let wrong_signature = sign_body(&r.encode().unwrap(), &key(9));
        assert_eq!(trust().verify(&wrong_signature, 150), Err(Error::Signature));
        let mut foreign = r.clone();
        foreign.network = [8; 32];
        assert_eq!(trust().verify(&sign(&foreign), 150), Err(Error::Network));
        foreign = r.clone();
        foreign.directory_key = key(9).verifying_key().to_bytes();
        let raw = sign_body(&foreign.encode().unwrap(), &key(9));
        assert_eq!(trust().verify(&raw, 150), Err(Error::Signer));
        assert!(trust().verify(&sign(&r), 150).is_ok());
    }

    #[test]
    fn retained_floor_rejects_rollback_fork_and_survives_expiry() {
        let mut r = roster();
        let first = sign(&r);
        let mut t = trust();
        t.verify(&first, 150).unwrap();
        assert!(t.verify(&first, 150).is_ok());
        r.services[0].operator = "other-public-operator".into();
        assert_eq!(t.verify(&sign(&r), 150), Err(Error::Conflict));
        r.generation = 2;
        let second = sign(&r);
        t.verify(&second, 150).unwrap();
        assert_eq!(t.verify(&first, 150), Err(Error::Rollback));
        let mut restored = DirectoryTrust::from_retained(
            [7; 32],
            key(1).verifying_key().to_bytes(),
            t.retained_bytes().unwrap(),
        )
        .unwrap();
        assert_eq!(restored.generation_floor(), Some(2));
        assert_eq!(restored.verify(&first, 150), Err(Error::Rollback));
        assert_eq!(restored.verify(&second, 200), Err(Error::Freshness));
        assert_eq!(restored.verify(&second, 99), Err(Error::Freshness));
        assert_eq!(restored.retained_bytes(), Some(second.as_slice()));
        r.generation = 3;
        r.not_before = 200;
        r.expires_at = 300;
        assert!(restored.verify(&sign(&r), 200).is_ok());
    }

    #[test]
    fn unsupported_critical_format_and_noncanonical_encoding_refuse() {
        let r = roster();
        let mut body = r.encode().unwrap();
        body[MAGIC.len() + 1] = 3;
        assert_eq!(
            trust().verify(&sign_body(&body, &key(1)), 150),
            Err(Error::Version)
        );
        let mut body = r.encode().unwrap();
        body.push(0);
        assert_eq!(
            trust().verify(&sign_body(&body, &key(1)), 150),
            Err(Error::Encoding)
        );
        let raw = sign(&r);
        assert!(trust().verify(&raw[..raw.len() - 1], 150).is_err());
        let mut unsupported = r.clone();
        unsupported.services[0].suite = 2;
        assert_eq!(unsupported.encode(), Err(Error::ProtocolSuite));
        unsupported = r.clone();
        unsupported.services[0].protocol = 2;
        assert_eq!(unsupported.encode(), Err(Error::ProtocolSuite));
        // Authenticate genuinely signed unsupported wire bodies as well as
        // refusing invalid local construction: the rejection is format support.
        let first_protocol = MAGIC.len() + 2 + 32 + 32 + 8 * 3 + 1 + 1 + 32 + 32;
        for offset in [first_protocol, first_protocol + 2] {
            let mut body = r.encode().unwrap();
            body[offset + 1] = 2;
            assert_eq!(
                trust().verify(&sign_body(&body, &key(1)), 150),
                Err(Error::ProtocolSuite)
            );
        }
        assert!(trust().verify(&sign(&r), 150).is_ok());
    }

    #[test]
    fn identity_alias_weak_key_and_slot_refusals() {
        let r = roster();
        let mut bad = r.clone();
        bad.services[1].public_key = bad.services[0].public_key;
        bad.services[1].service = bad.services[0].service;
        assert_eq!(bad.encode(), Err(Error::Duplicate));
        bad = r.clone();
        bad.services[1].endpoint = bad.services[0].endpoint.clone();
        assert_eq!(bad.encode(), Err(Error::Duplicate));
        bad = r.clone();
        bad.services[0].public_key = bad.directory_key;
        bad.services[0].service = service_id(&bad.directory_key);
        assert_eq!(bad.encode(), Err(Error::Duplicate));
        bad = r.clone();
        bad.services[0].service = [99; 32];
        assert_eq!(bad.encode(), Err(Error::Identity));
        bad = r.clone();
        bad.services[0].public_key = [0; 32];
        assert_eq!(bad.encode(), Err(Error::Signature));
        bad = r.clone();
        bad.services[0].slot = 3;
        assert_eq!(bad.encode(), Err(Error::Encoding));
        bad = r.clone();
        bad.services[0].endpoint = "/private/socket".into();
        assert_eq!(bad.encode(), Err(Error::Encoding));
        assert!(trust().verify(&sign(&r), 150).is_ok());
    }

    #[test]
    fn shared_failure_domain_capacity_terms_and_expiry_do_not_qualify() {
        let mut r = roster();
        r.services[1].failure_domain = r.services[0].failure_domain.clone();
        let mut trust = trust();
        let verified = trust.verify(&sign(&r), 150).unwrap();
        let a = r.services[0].service;
        let b = r.services[1].service;
        let c = r.services[2].service;
        assert_eq!(
            verified.qualifying_pair(&a, &b, 150, &need()),
            Err(Error::Domains)
        );
        assert!(verified.qualifying_pair(&a, &c, 150, &need()).is_ok());
        let mut excessive = need();
        excessive.completion_bytes = 65537;
        excessive.bytes = 65537;
        assert_eq!(verified.eligible(&a, 150, &excessive), Err(Error::Capacity));
        excessive = need();
        excessive.retention_seconds = 3601;
        assert_eq!(verified.eligible(&a, 150, &excessive), Err(Error::Terms));
        assert_eq!(
            verified.qualifying_pair(&a, &c, 200, &need()),
            Err(Error::Freshness)
        );
        assert!(verified.qualifying_pair(&a, &c, 150, &need()).is_ok());
    }

    #[test]
    fn finite_declaration_bounds_reject_before_signing() {
        let r = roster();
        let mut bad = r.clone();
        bad.services[0].limits.objects = MAX_OBJECTS + 1;
        assert_eq!(bad.encode(), Err(Error::Bounds));
        bad = r.clone();
        bad.services[0].limits.completion_objects = bad.services[0].limits.objects + 1;
        assert_eq!(bad.encode(), Err(Error::Bounds));
        bad = r.clone();
        bad.services[0].limits.retention_seconds = MAX_RETENTION_SECONDS + 1;
        assert_eq!(bad.encode(), Err(Error::Bounds));
        bad = r.clone();
        bad.expires_at = bad.not_before + MAX_DIRECTORY_LIFETIME_SECONDS + 1;
        assert_eq!(bad.encode(), Err(Error::Bounds));
        assert!(trust().verify(&sign(&r), 150).is_ok());
    }
}
