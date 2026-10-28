//! Prospective S13 owner enrollment, inactive by default.
//!
//! The existing recovery backend protects a new explicit enrollment before S13
//! deposits. The historical PNDRS12U material is an ENROLLMENT BASELINE only:
//! no latest locator, native archive, currentness assertion or writer permit is
//! stored or returned. Recovery must discover and authenticate the current full
//! encrypted closure through the enrolled services. Sealing uses existing HPKE
//! envelope randomness, never replacement owner/contact/delivery/native keys.
//!
//! This standalone graph has no core/mailbox dependency. It checks the exact
//! core Enrollment byte layout and credential context structurally. Core and
//! actual providers independently verify directory/service signatures and local
//! grants; owner authentication cannot replace those checks.
use super::authority_vault::{recovery_contents as c, *};
use sha2::{Digest, Sha256};
use std::collections::BTreeSet;
use zeroize::Zeroizing;

pub const CORE_BYTES: usize = 996;
pub const S21_CORE_BYTES: usize = CORE_BYTES + 32;
pub const S30_CORE_BYTES: usize = CORE_BYTES + 32;
pub const MAX_CORE_BYTES: usize = S30_CORE_BYTES;
const S18_CAPACITY_BODY: &[u8] = b"CEC-PNDR-S18-LAB-CAPACITY-v1\0members=160;sets=32;statement=51200;body=65116;transactions=16;metadata=2097152";
/// Exact core publication digest framing, shared by both independent readers.
/// This graph does not import the core Cargo graph or replace its identity.
pub fn s21_capacity_id() -> [u8; 32] {
    let mut hash = Sha256::new();
    hash.update(b"CEC-PNDR-PUBLICATION-v1\0");
    hash.update((S18_CAPACITY_BODY.len() as u64).to_be_bytes());
    hash.update(S18_CAPACITY_BODY);
    hash.finalize().into()
}
// Header41 + 4*(slot1 + route104 + 3*role2052 + admission8196 + migration2052).
pub const SCOPE_CAP: usize = 66077;
pub const BASELINE_CAP: usize = 100000;
pub const ENVELOPE_CAP: usize = 262144;
// Complete maximum191675 bytes fits six packets, without truncating key history.
const PLAIN_CAP: usize = 192000;
const CHUNK: usize = 32000;
const CHUNK_TAG: &[u8] = b"PNDRS13F\x01";
const ENVELOPE_TAG: &[u8] = b"PNDRS13K\x01";
const BODY_TAG: &[u8] = b"PNDRS13B\x01";
const SCOPE_TAG: &[u8] = b"PNDRS13P\x01";

fn need(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn hash(bytes: &[u8]) -> [u8; 32] {
    Sha256::digest(bytes).into()
}
fn blob(output: &mut Vec<u8>, bytes: &[u8]) -> Result<()> {
    output.extend(
        u32::try_from(bytes.len())
            .map_err(|_| Error::Bounds)?
            .to_be_bytes(),
    );
    output.extend(bytes);
    Ok(())
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(n).ok_or(Error::Bounds)?;
        let bytes = self.bytes.get(self.offset..end).ok_or(Error::Encoding)?;
        self.offset = end;
        Ok(bytes)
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
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        need(n <= cap, Error::Bounds)?;
        self.take(n)
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        need(self.take(tag.len())? == tag, Error::Encoding)
    }
    fn end(&self) -> Result<()> {
        need(self.offset == self.bytes.len(), Error::Encoding)
    }
}
fn original_bytes(e: &Enrollment) -> Vec<u8> {
    [e.network, e.config, e.profile, e.genesis, e.vault].concat()
}

/// Structural projection of the exact core codec. It grants no service/native
/// authority. All fields originate from the authenticated owner envelope.
struct Core {
    id: [u8; 32],
    services: [[u8; 32]; 4],
    enrollments: [[u8; 32]; 4],
    namespaces: [[u8; 32]; 4],
    native: [u8; 201],
    until: u64,
}
fn core(bytes: &[u8], e: &Enrollment) -> Result<Core> {
    need(
        matches!(bytes.len(), CORE_BYTES | S21_CORE_BYTES),
        Error::Bounds,
    )?;
    let mut r = Reader::new(bytes);
    let capacity = match r.take(9)? {
        // I5 does not authorize an S13/S30 arrangement or migration codec.
        b"PNDRS13E\x04" => return Err(Error::Context),
        b"PNDRS13E\x01" if bytes.len() == CORE_BYTES => 0,
        b"PNDRS13E\x02" if bytes.len() == S21_CORE_BYTES => 1,
        b"PNDRS13E\x03" if bytes.len() == S30_CORE_BYTES => 2,
        _ => return Err(Error::Encoding),
    };
    need(
        r.take(160)? == original_bytes(e) && r.array::<32>()? == e.network,
        Error::Context,
    )?;
    let directory = r.array::<32>()?;
    need(directory != [0; 32], Error::Key)?;
    let mut services = [[0; 32]; 4];
    let mut enrollments = [[0; 32]; 4];
    let mut keys = BTreeSet::new();
    let mut service_set = BTreeSet::new();
    let mut enrollment_set = BTreeSet::new();
    for slot in 0..4 {
        services[slot] = r.array()?;
        let key = r.array::<32>()?;
        enrollments[slot] = r.array()?;
        let mut derivation = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
        derivation.extend(key);
        need(
            key != [0; 32]
                && key != directory
                && enrollments[slot] != [0; 32]
                && services[slot] == hash(&derivation)
                && keys.insert(key)
                && service_set.insert(services[slot])
                && enrollment_set.insert(enrollments[slot]),
            Error::Context,
        )?;
    }
    let mut namespaces = [[0; 32]; 4];
    for namespace in &mut namespaces {
        *namespace = r.array()?;
        need(*namespace != [0; 32], Error::Context)?;
    }
    need(r.take(2)? == [0, 1], Error::Encoding)?;
    let until = r.u64()?;
    need(until != 0, Error::Bounds)?;
    let native = r.array::<201>()?;
    need(
        native[32..64] != [0; 32] && native[161..193] != [0; 32] && native[193..201] != [0; 8],
        Error::Context,
    )?;
    need(r.u64()? != 0 && r.array::<32>()? != [0; 32], Error::Context)?;
    if capacity != 0 {
        let expected = if capacity == 1 {
            s21_capacity_id()
        } else {
            crate::s28_capacity::S28Local::identity()
        };
        need(r.array::<32>()? == expected, Error::Context)?;
    }
    r.end()?;
    let mut identity = b"CEC-PNDR-S13-ARRANGEMENT-ID\x01".to_vec();
    identity.extend((bytes.len() as u64).to_be_bytes());
    identity.extend(bytes);
    Ok(Core {
        id: hash(&identity),
        services,
        enrollments,
        namespaces,
        native,
        until,
    })
}

fn route(bytes: &[u8]) -> Result<()> {
    let text = std::str::from_utf8(bytes).map_err(|_| Error::Encoding)?;
    need(
        !bytes.is_empty()
            && bytes.len() <= 100
            && text.starts_with('/')
            && !bytes.contains(&0)
            && text
                .split('/')
                .skip(1)
                .all(|p| !matches!(p, "" | "." | "..")),
        Error::Encoding,
    )
}
fn migration_capability(
    bytes: &[u8],
    e: &Enrollment,
    core: &Core,
    slot: usize,
    right: u8,
) -> Result<()> {
    let mut r = Reader::new(bytes);
    r.tag(b"PNDRM13G\x01")?;
    need(
        r.array::<32>()? == e.network
            && r.array::<32>()? == core.services[slot]
            && r.array::<32>()? == core.id
            && r.array::<32>()? == core.namespaces[slot],
        Error::Context,
    )?;
    need(
        r.array::<32>()? != [0; 32] && r.byte()? == right && r.u64()? == core.until,
        Error::Permission,
    )?;
    r.take(64)?; // Actual provider independently verifies its signature and registry.
    r.end()
}
fn migration_credentials(bytes: &[u8], e: &Enrollment, core: &Core, slot: usize) -> Result<()> {
    let mut r = Reader::new(bytes);
    r.tag(b"PNDRM13C\x01")?;
    need(
        r.array::<32>()? == core.id
            && r.byte()? as usize == slot
            && r.array::<32>()? == core.namespaces[slot],
        Error::Context,
    )?;
    migration_capability(r.blob(2048)?, e, core, slot, 1)?;
    migration_capability(r.blob(2048)?, e, core, slot, 2)?;
    r.end()
}
struct Scope<'a> {
    route: &'a [u8],
    payload: &'a [u8],
    journal: &'a [u8],
    recovery: &'a [u8],
    admission: &'a [u8],
    maintenance: &'a [u8],
}
fn scopes<'a>(bytes: &'a [u8], e: &Enrollment, core: &Core) -> Result<Vec<Scope<'a>>> {
    need(bytes.len() <= SCOPE_CAP, Error::Bounds)?;
    let mut r = Reader::new(bytes);
    r.tag(SCOPE_TAG)?;
    need(r.array::<32>()? == core.id, Error::Context)?;
    let mut records = Vec::new();
    let mut routes = BTreeSet::new();
    for slot in 0..4 {
        need(r.byte()? as usize == slot, Error::Encoding)?;
        let endpoint = r.blob(100)?;
        route(endpoint)?;
        need(routes.insert(endpoint), Error::Context)?;
        let scope = Scope {
            route: endpoint,
            payload: r.blob(2048)?,
            journal: r.blob(2048)?,
            recovery: r.blob(2048)?,
            admission: r.blob(8192)?,
            maintenance: r.blob(2048)?,
        };
        need(
            !scope.payload.is_empty()
                && !scope.journal.is_empty()
                && !scope.recovery.is_empty()
                && !scope.admission.is_empty(),
            Error::Completeness,
        )?;
        migration_credentials(scope.maintenance, e, core, slot)?;
        // Service-level enrollment IDs are distinct from the original S13
        // envelope identity; ordinary role credentials are checked by providers.
        need(core.enrollments[slot] != [0; 32], Error::Context)?;
        records.push(scope);
    }
    r.end()?;
    Ok(records)
}

struct Material {
    owner: c::GuardedPortable,
    lineage: RetainedDeliveryLineage,
    native: [u8; 201],
}
fn material(
    backend: &SoftwareBackend,
    e: &Enrollment,
    legacy: &[u8],
    baseline: &[u8],
) -> Result<Material> {
    need(baseline.len() <= BASELINE_CAP, Error::Bounds)?;
    let kit = c::ProtectedEnrollment::decode(legacy)?;
    let original = c::open_protected_enrollment(backend, e, &kit)?;
    let mut r = Reader::new(baseline);
    r.tag(b"PNDRS12U\x01")?;
    let owner = c::open_recovery(
        backend,
        e,
        kit.bootstrap_capsule(),
        &c::PortableArchive::decode(r.blob(67058)?)?,
        None,
    )?;
    let identity = r.blob(8192)?;
    let lineage = RetainedDeliveryLineage::decode_owner_private(r.blob(8192)?, e)?;
    let native: [u8; 201] = r.blob(8192)?.try_into().map_err(|_| Error::Encoding)?;
    r.end()?;
    let mut identity = Reader::new(identity);
    identity.tag(b"PNDRS12I\x01")?;
    need(
        identity.take(160)? == original_bytes(e)
            && identity.array::<32>()? == original.bootstrap_identity(),
        Error::Context,
    )?;
    let descriptor = identity.blob(4096)?;
    identity.end()?;
    owner.check_native_descriptor_bytes(descriptor)?;
    owner.verify_retained_delivery(&lineage)?;
    need(
        native[32..64] == owner.selection().public_head
            && native[161..193] == owner.selection().private_head,
        Error::Context,
    )?;
    Ok(Material {
        owner,
        lineage,
        native,
    })
}

/// Authenticated prospective owner enrollment. This contains private credentials
/// and historical baseline material; it intentionally has no Clone/Debug/encode
/// plaintext interface. Ordinary clients receive only their individual scope.
pub struct OpenedEnrollment {
    core: Vec<u8>,
    scopes: Zeroizing<Vec<u8>>,
    legacy: Zeroizing<Vec<u8>>,
    baseline: Zeroizing<Vec<u8>>,
    original: Enrollment,
}
impl OpenedEnrollment {
    /// The capacity comes only from the authenticated exact enrollment format.
    pub fn s21_expanded(&self) -> bool {
        self.core.len() == S21_CORE_BYTES && self.core.starts_with(b"PNDRS13E\x02")
    }
    pub fn s28_local(&self) -> bool {
        self.core.len() == S30_CORE_BYTES && self.core.starts_with(b"PNDRS13E\x03")
    }
    pub fn canonical_enrollment(&self) -> &[u8] {
        &self.core
    }
    pub fn legacy_recovery_kit(&self) -> &[u8] {
        &self.legacy
    }
    pub fn original(&self) -> &Enrollment {
        &self.original
    }
    pub fn bootstrap_route(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .route
                .to_vec(),
        ))
    }
    pub fn owner_recovery_scope(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .recovery
                .to_vec(),
        ))
    }
    pub fn admission_protection_scope(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .admission
                .to_vec(),
        ))
    }
    /// Owner-only export for the explicitly separate real provider handoff.
    pub fn owner_private_scopes(&self) -> &[u8] {
        &self.scopes
    }
    pub fn maintenance_scope(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .maintenance
                .to_vec(),
        ))
    }
    pub fn journal_read_scope(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .journal
                .to_vec(),
        ))
    }
    pub fn payload_read_scope(&self, slot: usize) -> Result<Zeroizing<Vec<u8>>> {
        need(slot < 4, Error::Bounds)?;
        let c = core(&self.core, &self.original)?;
        Ok(Zeroizing::new(
            scopes(&self.scopes, &self.original, &c)?[slot]
                .payload
                .to_vec(),
        ))
    }
    /// Compare newly fetched authenticated material with original enrollment
    /// keys/contact/lineage. This does not select native state or grant writing.
    pub fn check_fetched_owner_material(
        &self,
        backend: &SoftwareBackend,
        fetched: &[u8],
    ) -> Result<OwnerCompatibilityInspection> {
        let baseline = material(backend, &self.original, &self.legacy, &self.baseline)?;
        let fetched = material(backend, &self.original, &self.legacy, fetched)?;
        baseline
            .owner
            .check_successor_material(&fetched.owner, &baseline.lineage, &fetched.lineage)
    }
}

/// Explicit owner operation before new deposits. Neither a legacy root nor an
/// arbitrary plaintext can be passed off as a versioned S13 original envelope.
pub fn seal_prospective(
    backend: &SoftwareBackend,
    e: &Enrollment,
    canonical: &[u8],
    role_scopes: &[u8],
    legacy: &[u8],
    baseline: &[u8],
) -> Result<Vec<u8>> {
    let c = core(canonical, e)?;
    scopes(role_scopes, e, &c)?;
    let authenticated = material(backend, e, legacy, baseline)?;
    need(authenticated.native == c.native, Error::Context)?;
    let mut plain = Zeroizing::new(BODY_TAG.to_vec());
    plain.push(1); // ENROLLMENT_BASELINE, never current-state evidence.
    for bytes in [canonical, role_scopes, legacy, baseline] {
        blob(&mut plain, bytes)?;
    }
    need(plain.len() <= PLAIN_CAP, Error::Bounds)?;
    let whole = hash(&plain);
    let count = plain.len().div_ceil(CHUNK);
    need((1..=6).contains(&count), Error::Bounds)?;
    let mut output = ENVELOPE_TAG.to_vec();
    output.extend(original_bytes(e));
    output.extend((plain.len() as u32).to_be_bytes());
    output.push(count as u8);
    for (ordinal, bytes) in plain.chunks(CHUNK).enumerate() {
        let mut part = Zeroizing::new(CHUNK_TAG.to_vec());
        part.extend(whole);
        part.extend((plain.len() as u32).to_be_bytes());
        part.extend([count as u8, ordinal as u8]);
        blob(&mut part, bytes)?;
        blob(
            &mut output,
            &backend.seal_owner_coordinator_packet(ordinal as u8, &part)?,
        )?;
    }
    need(output.len() <= ENVELOPE_CAP, Error::Bounds)?;
    // Independently reopen through the strict decoder before handing off bytes.
    let opened = open_original(backend, e, &output)?;
    need(
        opened.core == canonical
            && opened.scopes.as_slice() == role_scopes
            && opened.legacy.as_slice() == legacy
            && opened.baseline.as_slice() == baseline,
        Error::Completeness,
    )?;
    Ok(output)
}
pub fn open_original(
    backend: &SoftwareBackend,
    e: &Enrollment,
    bytes: &[u8],
) -> Result<OpenedEnrollment> {
    need(bytes.len() <= ENVELOPE_CAP, Error::Bounds)?;
    let mut r = Reader::new(bytes);
    r.tag(ENVELOPE_TAG)?;
    need(r.take(160)? == original_bytes(e), Error::Context)?;
    let total = u32::from_be_bytes(r.array()?) as usize;
    let count = r.byte()? as usize;
    need(
        total > 0
            && total <= PLAIN_CAP
            && count == total.div_ceil(CHUNK)
            && (1..=6).contains(&count),
        Error::Bounds,
    )?;
    let mut plain = Zeroizing::new(Vec::with_capacity(total));
    let mut expected = None;
    for ordinal in 0..count {
        let part = backend.open_owner_coordinator_packet(ordinal as u8, r.blob(65536)?)?;
        let mut p = Reader::new(&part);
        p.tag(CHUNK_TAG)?;
        let whole = p.array::<32>()?;
        if let Some(expected) = expected {
            need(whole == expected, Error::Fork)?;
        }
        expected = Some(whole);
        need(
            u32::from_be_bytes(p.array()?) as usize == total
                && p.byte()? as usize == count
                && p.byte()? as usize == ordinal,
            Error::Context,
        )?;
        let payload = p.blob(CHUNK)?;
        need(
            payload.len() == CHUNK.min(total - ordinal * CHUNK),
            Error::Completeness,
        )?;
        plain.extend(payload);
        p.end()?;
    }
    r.end()?;
    need(
        plain.len() == total && Some(hash(&plain)) == expected,
        Error::Completeness,
    )?;
    let mut r = Reader::new(&plain);
    r.tag(BODY_TAG)?;
    need(r.byte()? == 1, Error::Encoding)?;
    let canonical = r.blob(MAX_CORE_BYTES)?.to_vec();
    let role_scopes = Zeroizing::new(r.blob(SCOPE_CAP)?.to_vec());
    let legacy = Zeroizing::new(r.blob(c::PROTECTED_ENROLLMENT_CAP)?.to_vec());
    let baseline = Zeroizing::new(r.blob(BASELINE_CAP)?.to_vec());
    r.end()?;
    let c = core(&canonical, e)?;
    scopes(&role_scopes, e, &c)?;
    need(
        material(backend, e, &legacy, &baseline)?.native == c.native,
        Error::Context,
    )?;
    Ok(OpenedEnrollment {
        core: canonical,
        scopes: role_scopes,
        legacy,
        baseline,
        original: e.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn s21_capacity_matches_independent_core_publication_vector() {
        // Independently calculated SHA-256(domain || u64BE(length) || body)
        // from cec-core pndr_publication::Capacity::identity and digest.
        const EXPECTED: [u8; 32] = [
            0xb0, 0xd1, 0x52, 0x5e, 0x5e, 0xf8, 0x4f, 0x79, 0x36, 0x3c, 0x03, 0xff, 0x4e, 0x08,
            0xa4, 0x8d, 0x3c, 0x41, 0x9f, 0xc2, 0x02, 0x98, 0xa1, 0x49, 0x83, 0x9d, 0x0a, 0x60,
            0x1f, 0x6c, 0x3e, 0x10,
        ];
        assert_eq!(s21_capacity_id(), EXPECTED);
        let (e, mut encoded) = fixture();
        encoded[8] = 2;
        encoded.extend(EXPECTED);
        assert!(core(&encoded, &e).is_ok());
        let bare = hash(S18_CAPACITY_BODY);
        assert_ne!(bare, EXPECTED);
        encoded[CORE_BYTES..].copy_from_slice(&bare);
        assert!(core(&encoded, &e).is_err());
    }
    #[test]
    fn s30_capacity_requires_exact_version_length_and_identity() {
        let (e, legacy) = fixture();
        let mut current = legacy;
        current[8] = 3;
        assert!(core(&current, &e).is_err());
        current.extend(crate::s28_capacity::S28Local::identity());
        assert!(core(&current, &e).is_ok());
        current[8] = 2;
        assert!(core(&current, &e).is_err());
        current[8] = 3;
        current[1027] ^= 1;
        assert!(core(&current, &e).is_err());
    }

    #[test]
    fn s21_capacity_requires_exact_version_length_and_identity() {
        let (e, legacy) = fixture();
        assert!(core(&legacy, &e).is_ok());
        let mut expanded = legacy.clone();
        expanded[8] = 2;
        assert!(core(&expanded, &e).is_err());
        expanded.extend(s21_capacity_id());
        assert_eq!(expanded.len(), 1028);
        assert!(core(&expanded, &e).is_ok());
        assert_ne!(
            core(&expanded, &e).unwrap().id,
            core(&legacy, &e).unwrap().id
        );
        expanded[1027] ^= 1;
        assert!(core(&expanded, &e).is_err());
        expanded[1027] ^= 1;
        expanded[8] = 3;
        assert!(core(&expanded, &e).is_err());
        let mut legacy_extra = legacy;
        legacy_extra.extend(s21_capacity_id());
        assert!(core(&legacy_extra, &e).is_err());
    }
    fn fixture() -> (Enrollment, Vec<u8>) {
        let e = Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        };
        let mut bytes = b"PNDRS13E\x01".to_vec();
        bytes.extend(original_bytes(&e));
        bytes.extend(e.network);
        bytes.extend([6; 32]);
        for slot in 0..4 {
            let key = [10 + slot; 32];
            let mut service = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
            service.extend(key);
            bytes.extend(hash(&service));
            bytes.extend(key);
            bytes.extend([20 + slot; 32]);
        }
        for slot in 0..4 {
            bytes.extend([30 + slot; 32]);
        }
        bytes.extend([0, 1]);
        bytes.extend(1000u64.to_be_bytes());
        bytes.extend([7; 201]);
        bytes.extend(1u64.to_be_bytes());
        bytes.extend([8; 32]);
        (e, bytes)
    }
    fn capability(e: &Enrollment, c: &Core, slot: usize, right: u8) -> Vec<u8> {
        let mut bytes = b"PNDRM13G\x01".to_vec();
        for value in [
            e.network,
            c.services[slot],
            c.id,
            c.namespaces[slot],
            [40 + right; 32],
        ] {
            bytes.extend(value);
        }
        bytes.push(right);
        bytes.extend(c.until.to_be_bytes());
        bytes.extend([9; 64]);
        bytes
    }
    #[test]
    fn core_codec_binds_original_context_domains_and_exact_eof() {
        let (e, bytes) = fixture();
        assert_eq!(bytes.len(), CORE_BYTES);
        let c = core(&bytes, &e).unwrap();
        let mut identity = b"CEC-PNDR-S13-ARRANGEMENT-ID\x01".to_vec();
        identity.extend((bytes.len() as u64).to_be_bytes());
        identity.extend(&bytes);
        assert_eq!(c.id, hash(&identity));
        for offset in [0, 9, 169, 265] {
            let mut changed = bytes.clone();
            changed[offset] ^= 1;
            assert!(core(&changed, &e).is_err());
        }
        let mut changed = bytes.clone();
        changed.push(0);
        assert!(core(&changed, &e).is_err());
        let mut changed = bytes.clone();
        changed[361..393].copy_from_slice(&bytes[265..297]);
        assert!(core(&changed, &e).is_err());
    }
    #[test]
    fn migration_roles_namespace_and_enrollment_remain_separate() {
        let (e, bytes) = fixture();
        let c = core(&bytes, &e).unwrap();
        let discovery = capability(&e, &c, 0, 1);
        let maintenance = capability(&e, &c, 0, 2);
        assert!(migration_capability(&discovery, &e, &c, 0, 1).is_ok());
        assert!(migration_capability(&maintenance, &e, &c, 0, 2).is_ok());
        assert!(migration_capability(&discovery, &e, &c, 0, 2).is_err());
        assert!(migration_capability(&maintenance, &e, &c, 1, 2).is_err());
        for offset in [9, 41, 73, 105, 169, 170] {
            let mut changed = maintenance.clone();
            changed[offset] ^= 1;
            assert!(migration_capability(&changed, &e, &c, 0, 2).is_err());
        }
        let mut container = b"PNDRM13C\x01".to_vec();
        container.extend(c.id);
        container.push(0);
        container.extend(c.namespaces[0]);
        blob(&mut container, &discovery).unwrap();
        blob(&mut container, &maintenance).unwrap();
        assert!(migration_credentials(&container, &e, &c, 0).is_ok());
        container.push(0);
        assert!(migration_credentials(&container, &e, &c, 0).is_err());
    }
    #[test]
    fn legacy_and_unknown_envelopes_never_dispatch_as_s13() {
        let mut reader = Reader::new(b"PNDRS12U\x01");
        assert!(matches!(reader.tag(ENVELOPE_TAG), Err(Error::Encoding)));
        let mut reader = Reader::new(b"PNDRS13K\x02");
        assert!(matches!(reader.tag(ENVELOPE_TAG), Err(Error::Encoding)));
    }
    #[test]
    fn bootstrap_routes_are_finite_local_canonical_paths() {
        assert!(route(b"/owned/a.sock").is_ok());
        for bytes in [
            b"https://foreign".as_slice(),
            b"relative",
            b"/a/../b",
            b"/a//b",
            b"/a\0b",
            b"/",
        ] {
            assert!(route(bytes).is_err());
        }
    }
}
