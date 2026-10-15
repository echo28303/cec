//! Inactive S12 P1 portable discovery and owner-issuer recovery.
//! Authentication wraps the unchanged S07 archive; it grants no live authority.
#[path = "financial_journal.rs"]
pub mod financial_journal;
#[path = "packed_transport.rs"]
pub mod packed_transport;
use super::{
    Archive, Domain, DomainGrant, Enrollment, Error, GuardedRecovered, KnownFloor, Owner, Reader,
    Result, Route, SealingGrant, Selection, SoftwareBackend, blob, decrypt, digest, encrypt,
    parse_frame, recover, tag, verify_tag,
};
use cec_crypto::pndr_contacts::{ContactIssuer, ContactPublicKey, OwnerRecoveryMaterial};
use zeroize::Zeroizing;

pub const BOOTSTRAP_CAP: usize = 4096;
pub const EXTENSION_LEN: usize = 300;
pub const CAPSULE_CAP: usize = 16431;
pub const CONTAINER_CAP: usize = 98304;
pub const S11_MAX_EVENTS: u64 = 256;
const BOOT_TAG: &[u8] = b"PNDRS12B\x01";
const WRAP_TAG: &[u8] = b"PNDRS12W\x01";
const OWNER_TAG: &[u8] = b"PNDRS12O\x01";
const ARCHIVE_TAG: &[u8] = b"PNDRS12A\x01";

fn endpoint(bytes: &[u8]) -> Result<()> {
    let s = std::str::from_utf8(bytes).map_err(|_| Error::Encoding)?;
    if !(1..=100).contains(&bytes.len())
        || !s.starts_with('/')
        || bytes.contains(&0)
        || s.split('/')
            .skip(1)
            .any(|p| p.is_empty() || p == "." || p == "..")
    {
        return Err(Error::Encoding);
    }
    Ok(())
}

// Only structural credential association belongs here. The Y provider performs
// real Ed25519 parsing, verification and local registry checks on retrieval.
fn retrieval_pair(bytes: &[u8], expected_network: &[u8; 32]) -> Result<()> {
    if bytes.len() > BOOTSTRAP_CAP {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(bytes);
    if r.byte()? != 2 {
        return Err(Error::Completeness);
    }
    let mut previous = None;
    for _ in 0..2 {
        let len = u16::from_be_bytes(r.array()?) as usize;
        if !(1..=100).contains(&len) {
            return Err(Error::Bounds);
        }
        endpoint(r.take(len)?)?;
        let network = r.array::<32>()?;
        if &network != expected_network {
            return Err(Error::Context);
        }
        let service_public_key = r.array::<32>()?;
        if previous.is_some_and(|p| p >= service_public_key) {
            return Err(Error::Encoding);
        }
        previous = Some(service_public_key);
        let namespace = r.array::<32>()?;
        let catalog = r.array::<32>()?;
        let _config = r.array::<32>()?;
        let max_events = r.u64()?;
        let _account = r.array::<32>()?;
        let _policy = r.array::<32>()?;
        let generation = r.u64()?;
        if max_events == 0 || max_events > S11_MAX_EVENTS || generation == 0 {
            return Err(Error::Encoding);
        }
        let mut service_input = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
        service_input.extend_from_slice(&service_public_key);
        let service = digest(&service_input);
        let d = r.take(243)?;
        let mut discover = Reader::new(d);
        discover.tag(b"PNDRS11C\x01")?;
        if discover.array::<32>()? != network
            || discover.array::<32>()? != service
            || discover.array::<32>()? != namespace
            || discover.array::<32>()? != catalog
        {
            return Err(Error::Context);
        }
        discover.take(32)?; // Opaque bearer grant identifier.
        if discover.u64()? != generation || discover.byte()? != 1 {
            return Err(Error::Context);
        }
        if !(1..=8).contains(&discover.byte()?) {
            return Err(Error::Bounds);
        }
        discover.take(64)?; // Opaque signature; deliberately not verified in X.
        discover.end()?;
        let mut read = Reader::new(r.take(226)?);
        read.tag(b"PNDRS09C\x01")?;
        if read.array::<32>()? != network
            || read.array::<32>()? != service
            || read.array::<32>()? != namespace
        {
            return Err(Error::Context);
        }
        read.take(32)?;
        if read.byte()? != 2 {
            return Err(Error::Permission);
        }
        let max_object = u32::from_be_bytes(read.array()?) as u64;
        let max_bytes = read.u64()?;
        let max_objects = u32::from_be_bytes(read.array()?);
        if max_object == 0
            || max_object > 65536
            || max_bytes == 0
            || max_bytes > 1048576
            || max_object > max_bytes
            || max_objects == 0
            || max_objects > 64
            || read.u64()? != generation
        {
            return Err(Error::Encoding);
        }
        read.take(64)?;
        read.end()?;
    }
    r.end()
}

/// Owner-private canonical enrollment. Credentials clear with the owned buffer.
/// It contains a public issuer pin, never issuer or root secret bytes.
pub struct OwnerBootstrap {
    body: Zeroizing<Vec<u8>>,
    contact_root: ContactPublicKey,
    enrollment: Enrollment,
}
impl OwnerBootstrap {
    pub fn from_retrieval(
        expected: &Enrollment,
        contact_root: ContactPublicKey,
        pair: &[u8],
    ) -> Result<Self> {
        retrieval_pair(pair, &expected.network)?;
        let mut body = Zeroizing::new(BOOT_TAG.to_vec());
        body.extend_from_slice(&expected.vault);
        body.extend_from_slice(&contact_root.contact_exchange_bytes());
        body.extend_from_slice(pair);
        Self::parse(&body, expected)
    }
    pub fn parse(body: &[u8], expected: &Enrollment) -> Result<Self> {
        if body.len() > BOOTSTRAP_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(body);
        r.tag(BOOT_TAG)?;
        if r.array::<32>()? != expected.vault {
            return Err(Error::Context);
        }
        let contact_root = ContactPublicKey::parse(r.array()?).map_err(|_| Error::Key)?;
        retrieval_pair(&body[r.pos..], &expected.network)?;
        Ok(Self {
            body: Zeroizing::new(body.to_vec()),
            contact_root,
            enrollment: expected.clone(),
        })
    }
    pub fn encode(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.body.to_vec())
    }
    pub fn identity(&self) -> [u8; 32] {
        let mut b = Zeroizing::new(b"CEC-PNDR-S12-BOOT-ID\x01".to_vec());
        b.extend_from_slice(&(self.body.len() as u32).to_be_bytes());
        b.extend_from_slice(&self.body);
        digest(&b)
    }
    fn discovery(&self) -> PortableDiscoveryGrant {
        PortableDiscoveryGrant {
            pair: Zeroizing::new(self.body[73..].to_vec()),
        }
    }
}

/// Retrieval-only owned data. No owner, issuer, root, writer or grant pointer.
pub struct PortableDiscoveryGrant {
    pair: Zeroizing<Vec<u8>>,
}
impl PortableDiscoveryGrant {
    pub fn export_retrieval(&self) -> Zeroizing<Vec<u8>> {
        Zeroizing::new(self.pair.to_vec())
    }
    pub fn request_root_administration(&self) -> Result<()> {
        Err(Error::Permission)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
}

fn info(
    expected: &Enrollment,
    purpose: u8,
    route: Route,
    binding: &[u8; 32],
) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(b"CEC-PNDR-S12-INFO\x01".to_vec());
    expected.encode(&mut b);
    b.extend_from_slice(&[purpose, route as u8]);
    b.extend_from_slice(binding);
    b
}
fn checked_frame(frame: &[u8], purpose: u8) -> Result<()> {
    let (_, _, ciphertext) = parse_frame(frame)?;
    match purpose {
        1 if ciphertext.len() <= BOOTSTRAP_CAP + 16 => Ok(()),
        2 if ciphertext.len() == EXTENSION_LEN + 16 => Ok(()),
        1 | 2 => Err(Error::Bounds),
        _ => Err(Error::Domain),
    }
}
/// Opaque authenticated root capsule. A serialized route never selects a backend.
pub struct RootCapsule {
    purpose: u8,
    route: Route,
    frame: Vec<u8>,
    mac: [u8; 32],
}
impl RootCapsule {
    pub fn encode(&self) -> Result<Vec<u8>> {
        checked_frame(&self.frame, self.purpose)?;
        let mut b = WRAP_TAG.to_vec();
        b.extend_from_slice(&[self.purpose, self.route as u8]);
        blob(&mut b, &self.frame);
        b.extend_from_slice(&self.mac);
        if b.len() > CAPSULE_CAP {
            return Err(Error::Bounds);
        }
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CAPSULE_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(bytes);
        r.tag(WRAP_TAG)?;
        let purpose = r.byte()?;
        let route = match r.byte()? {
            1 => Route::Local,
            2 => Route::Recovery,
            _ => return Err(Error::Domain),
        };
        let frame = r.blob(super::FRAME_CAP)?;
        checked_frame(frame, purpose)?;
        let mac = r.array()?;
        r.end()?;
        Ok(Self {
            purpose,
            route,
            frame: frame.to_vec(),
            mac,
        })
    }
}
fn seal(
    plaintext: &[u8],
    purpose: u8,
    binding: &[u8; 32],
    grant: &SealingGrant,
) -> Result<RootCapsule> {
    if (purpose == 1 && plaintext.len() > BOOTSTRAP_CAP)
        || (purpose == 2 && plaintext.len() != EXTENSION_LEN)
    {
        return Err(Error::Bounds);
    }
    let i = info(&grant.enrollment, purpose, grant.route, binding);
    let frame = encrypt(&grant.public, plaintext, &i)?;
    checked_frame(&frame, purpose)?;
    let mac = tag(&grant.mac, &i, &frame)?;
    Ok(RootCapsule {
        purpose,
        route: grant.route,
        frame,
        mac,
    })
}
fn open(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    capsule: &RootCapsule,
    purpose: u8,
    binding: &[u8; 32],
) -> Result<Zeroizing<Vec<u8>>> {
    if &backend.enrollment != expected
        || capsule.route != backend.route
        || capsule.purpose != purpose
    {
        return Err(Error::Context);
    }
    checked_frame(&capsule.frame, purpose)?;
    let i = info(expected, purpose, backend.route, binding);
    verify_tag(&backend.mac, &i, &capsule.frame, &capsule.mac)?;
    decrypt(&backend.seed, &capsule.frame, &i)
}
pub fn seal_bootstrap(bootstrap: &OwnerBootstrap, grant: &SealingGrant) -> Result<RootCapsule> {
    if bootstrap.enrollment != grant.enrollment {
        return Err(Error::Context);
    }
    seal(&bootstrap.body, 1, &[0; 32], grant)
}
fn authenticated_bootstrap(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    capsule: &RootCapsule,
) -> Result<OwnerBootstrap> {
    OwnerBootstrap::parse(&open(backend, expected, capsule, 1, &[0; 32])?, expected)
}
pub fn open_bootstrap(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    capsule: &RootCapsule,
) -> Result<PortableDiscoveryGrant> {
    Ok(authenticated_bootstrap(backend, expected, capsule)?.discovery())
}

// Additive original-kit grammar. RootCapsule and the P1 bootstrap parser remain
// strict: neither accepts these new purpose tags or a protected-kit envelope.
pub const PROTECTED_ENROLLMENT_CAP: usize = 24576;
pub const JOURNAL_EXTENSION_CAP: usize = 2774;
pub const REPAIR_EXTENSION_CAP: usize = 6358;
const KIT_TAG: &[u8] = b"PNDRS12K\x01";
const PROTECTED_WRAP_TAG: &[u8] = b"PNDRS12P\x01";
const JOURNAL_TAG: &[u8] = b"PNDRS12J\x01";
const REPAIR_TAG: &[u8] = b"PNDRS12R\x01";

struct OriginalService {
    network: [u8; 32],
    public: [u8; 32],
    service: [u8; 32],
    namespace: [u8; 32],
    account: [u8; 32],
    policy: [u8; 32],
    generation: u64,
    endpoint: Vec<u8>,
}
fn original_services(bootstrap: &OwnerBootstrap) -> Result<Vec<OriginalService>> {
    let mut r = Reader::new(&bootstrap.body[73..]);
    if r.byte()? != 2 {
        return Err(Error::Completeness);
    }
    let mut services = Vec::new();
    for _ in 0..2 {
        let len = u16::from_be_bytes(r.array()?) as usize;
        let endpoint = r.take(len)?.to_vec();
        let network = r.array()?;
        let public = r.array()?;
        let namespace = r.array()?;
        r.take(32 + 32 + 8)?; // Catalog, catalog configuration and event cap.
        let account = r.array()?;
        let policy = r.array()?;
        let generation = r.u64()?;
        r.take(243 + 226)?;
        let mut service_input = b"CEC-PNDR-S09-SERVICE\x01".to_vec();
        service_input.extend_from_slice(&public);
        services.push(OriginalService {
            network,
            public,
            service: digest(&service_input),
            namespace,
            account,
            policy,
            generation,
            endpoint,
        });
    }
    r.end()?;
    Ok(services)
}
fn extension_header<'a>(
    bytes: &'a [u8],
    tag: &[u8],
    cap: usize,
    bootstrap: &OwnerBootstrap,
) -> Result<Reader<'a>> {
    if bytes.len() > cap {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(bytes);
    r.tag(tag)?;
    if Enrollment::decode(&mut r)? != bootstrap.enrollment
        || r.array::<32>()? != bootstrap.identity()
    {
        return Err(Error::Context);
    }
    if r.byte()? != 2 {
        return Err(Error::Completeness);
    }
    Ok(r)
}
struct JournalOriginal {
    endpoint: Vec<u8>,
    enrollment: Zeroizing<Vec<u8>>,
    read: Zeroizing<Vec<u8>>,
    recovery: Zeroizing<Vec<u8>>,
    service: [u8; 32],
}
// X checks canonical grammar and associations; signatures/local registration are
// deliberately verified by the real Y parsers in the receiving worker, not X.
fn journal_originals(bytes: &[u8], bootstrap: &OwnerBootstrap) -> Result<Vec<JournalOriginal>> {
    let services = original_services(bootstrap)?;
    let mut r = extension_header(bytes, JOURNAL_TAG, JOURNAL_EXTENSION_CAP, bootstrap)?;
    let mut originals = Vec::new();
    for s in services {
        let len = u16::from_be_bytes(r.array()?) as usize;
        if !(1..=100).contains(&len) {
            return Err(Error::Bounds);
        }
        let endpoint_bytes = r.take(len)?;
        endpoint(endpoint_bytes)?;
        if endpoint_bytes != s.endpoint {
            return Err(Error::Context);
        }
        let enrollment = r.take(444)?;
        let mut e = Reader::new(enrollment);
        e.tag(b"PNDRJ12I\x01")?;
        if e.array::<32>()? != s.network
            || e.array::<32>()? != s.service
            || e.array::<32>()? != s.public
            || e.array::<32>()? != s.namespace
            || e.array::<32>()? != s.account
            || e.array::<32>()? != s.policy
        {
            return Err(Error::Context);
        }
        let lane = e.array::<32>()?;
        let config = e.array::<32>()?;
        let session = e.array::<32>()?;
        let writer_id = e.array::<32>()?;
        let read_id = e.array::<32>()?;
        let recovery_id = e.array::<32>()?;
        e.take(32)?; // Base configuration digest is pinned by exact enrollment bytes.
        if e.u64()? == 0
            || session == [0; 32]
            || writer_id == read_id
            || writer_id == recovery_id
            || read_id == recovery_id
            || e.take(3)? != [8, 8, 4]
            || e.u64()? != 131072
        {
            return Err(Error::Encoding);
        }
        e.end()?;
        let mut caps = Vec::new();
        for (right, grant) in [(1, read_id), (3, recovery_id)] {
            let bytes = r.take(370)?;
            let mut c = Reader::new(bytes);
            c.tag(b"PNDRJ12C\x01")?;
            for id in [
                s.network,
                s.service,
                s.namespace,
                s.account,
                s.policy,
                lane,
                config,
                grant,
            ] {
                if c.array::<32>()? != id {
                    return Err(Error::Context);
                }
            }
            if c.array::<32>()? != [0; 32] || c.u64()? != 0 || c.byte()? != right {
                return Err(Error::Permission);
            }
            c.take(64)?;
            c.end()?;
            caps.push(Zeroizing::new(bytes.to_vec()));
        }
        originals.push(JournalOriginal {
            endpoint: endpoint_bytes.to_vec(),
            enrollment: Zeroizing::new(enrollment.to_vec()),
            read: caps.remove(0),
            recovery: caps.remove(0),
            service: s.service,
        });
    }
    r.end()?;
    Ok(originals)
}
struct RepairOriginal {
    service: [u8; 32],
    wire: Zeroizing<Vec<u8>>,
    stages: Vec<[u8; 32]>,
}
fn repair_originals(bytes: &[u8], bootstrap: &OwnerBootstrap) -> Result<Vec<RepairOriginal>> {
    let services = original_services(bootstrap)?;
    let mut r = extension_header(bytes, REPAIR_TAG, REPAIR_EXTENSION_CAP, bootstrap)?;
    let mut originals = Vec::new();
    for s in services {
        let start = r.pos;
        if r.array::<32>()? != s.service {
            return Err(Error::Context);
        }
        let count = r.byte()?;
        if !(1..=3).contains(&count) {
            return Err(Error::Completeness);
        }
        let mut stages = Vec::new();
        for _ in 0..count {
            let mut c = Reader::new(r.take(226)?);
            c.tag(b"PNDRS09C\x01")?;
            if c.array::<32>()? != s.network
                || c.array::<32>()? != s.service
                || c.array::<32>()? != s.namespace
            {
                return Err(Error::Context);
            }
            let stage = c.array::<32>()?;
            if stages.contains(&stage) || c.byte()? != 1 {
                return Err(Error::Permission);
            }
            stages.push(stage);
            let max_object = u32::from_be_bytes(c.array()?) as u64;
            let max_bytes = c.u64()?;
            let max_objects = u32::from_be_bytes(c.array()?);
            if max_object == 0
                || max_object > 65536
                || max_bytes == 0
                || max_bytes > 1048576
                || max_object > max_bytes
                || max_objects == 0
                || max_objects > 64
                || c.u64()? != s.generation
            {
                return Err(Error::Encoding);
            }
            c.take(64)?;
            c.end()?;
        }
        let count = r.byte()?;
        if !(1..=7).contains(&count) {
            return Err(Error::Completeness);
        }
        let mut permissions = Vec::new();
        let mut admitted = Vec::new();
        let mut account = false;
        let mut protected = false;
        for _ in 0..count {
            let mut c = Reader::new(r.take(338)?);
            c.tag(b"PNDRS10C\x01")?;
            if c.array::<32>()? != s.network
                || c.array::<32>()? != s.service
                || c.array::<32>()? != s.namespace
            {
                return Err(Error::Context);
            }
            let grant = c.array::<32>()?;
            if permissions.contains(&grant) {
                return Err(Error::Encoding);
            }
            permissions.push(grant);
            if c.array::<32>()? != s.account || c.array::<32>()? != s.policy {
                return Err(Error::Context);
            }
            let stage = c.array::<32>()?;
            let request = c.array::<32>()?;
            if c.u64()? != s.generation {
                return Err(Error::Context);
            }
            let right = c.byte()?;
            if !matches!(right, 1..=3) || (right != 3 && request != [0; 32]) {
                return Err(Error::Permission);
            }
            match right {
                1 if stages.contains(&stage) => admitted.push(stage),
                1 => return Err(Error::Context),
                2 => account = true,
                3 => protected = true,
                _ => return Err(Error::Permission),
            }
            c.take(64)?;
            c.end()?;
        }
        if !account || !protected || stages.iter().any(|stage| !admitted.contains(stage)) {
            return Err(Error::Completeness);
        }
        originals.push(RepairOriginal {
            service: s.service,
            wire: Zeroizing::new(bytes[start..r.pos].to_vec()),
            stages,
        });
    }
    r.end()?;
    Ok(originals)
}

/// Original owner-private kit, created before any archive or current-state head.
/// Serialized Y signatures remain opaque here and are verified at the Y boundary.
pub struct OwnerProtectedEnrollment {
    bootstrap: OwnerBootstrap,
    journal: Zeroizing<Vec<u8>>,
    repair: Zeroizing<Vec<u8>>,
}
impl OwnerProtectedEnrollment {
    /// Pair bodies are canonical provider order inherited from the P1 bootstrap.
    /// They omit the extension header, which this constructor binds itself.
    pub fn from_original(
        bootstrap: OwnerBootstrap,
        journal_pair: &[u8],
        repair_pair: &[u8],
    ) -> Result<Self> {
        fn bound(
            tag: &[u8],
            bootstrap: &OwnerBootstrap,
            pair: &[u8],
            cap: usize,
        ) -> Result<Zeroizing<Vec<u8>>> {
            if pair.len().checked_add(201).is_none_or(|n| n > cap) {
                return Err(Error::Bounds);
            }
            let mut out = Zeroizing::new(tag.to_vec());
            bootstrap.enrollment.encode(&mut out);
            out.extend_from_slice(&bootstrap.identity());
            out.extend_from_slice(pair);
            Ok(out)
        }
        let journal = bound(JOURNAL_TAG, &bootstrap, journal_pair, JOURNAL_EXTENSION_CAP)?;
        let repair = bound(REPAIR_TAG, &bootstrap, repair_pair, REPAIR_EXTENSION_CAP)?;
        journal_originals(&journal, &bootstrap)?;
        repair_originals(&repair, &bootstrap)?;
        Ok(Self {
            bootstrap,
            journal,
            repair,
        })
    }
}
struct ProtectedCapsule {
    purpose: u8,
    route: Route,
    frame: Vec<u8>,
    mac: [u8; 32],
}
impl ProtectedCapsule {
    fn cap(purpose: u8) -> Result<usize> {
        match purpose {
            3 => Ok(JOURNAL_EXTENSION_CAP),
            4 => Ok(REPAIR_EXTENSION_CAP),
            _ => Err(Error::Domain),
        }
    }
    fn check(&self) -> Result<()> {
        if parse_frame(&self.frame)?.2.len() > Self::cap(self.purpose)? + 16 {
            return Err(Error::Bounds);
        }
        Ok(())
    }
    fn encode(&self) -> Result<Vec<u8>> {
        self.check()?;
        let mut out = PROTECTED_WRAP_TAG.to_vec();
        out.extend_from_slice(&[self.purpose, self.route as u8]);
        blob(&mut out, &self.frame);
        out.extend_from_slice(&self.mac);
        Ok(out)
    }
    fn decode(bytes: &[u8]) -> Result<Self> {
        let mut r = Reader::new(bytes);
        r.tag(PROTECTED_WRAP_TAG)?;
        let purpose = r.byte()?;
        let route = match r.byte()? {
            1 => Route::Local,
            2 => Route::Recovery,
            _ => return Err(Error::Domain),
        };
        let frame = r.blob(super::FRAME_CAP)?.to_vec();
        let mac = r.array()?;
        r.end()?;
        let out = Self {
            purpose,
            route,
            frame,
            mac,
        };
        out.check()?;
        Ok(out)
    }
}
fn protected_info(
    expected: &Enrollment,
    purpose: u8,
    route: Route,
    bootstrap: &OwnerBootstrap,
) -> Zeroizing<Vec<u8>> {
    let mut out = Zeroizing::new(b"CEC-PNDR-S12-PROTECTED-INFO\x01".to_vec());
    expected.encode(&mut out);
    out.extend_from_slice(&[purpose, route as u8]);
    out.extend_from_slice(&bootstrap.identity());
    out
}
fn seal_protected(
    plain: &[u8],
    purpose: u8,
    bootstrap: &OwnerBootstrap,
    grant: &SealingGrant,
) -> Result<ProtectedCapsule> {
    if plain.len() > ProtectedCapsule::cap(purpose)? {
        return Err(Error::Bounds);
    }
    let info = protected_info(&grant.enrollment, purpose, grant.route, bootstrap);
    let frame = encrypt(&grant.public, plain, &info)?;
    let mac = tag(&grant.mac, &info, &frame)?;
    Ok(ProtectedCapsule {
        purpose,
        route: grant.route,
        frame,
        mac,
    })
}
fn open_protected(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    capsule: &ProtectedCapsule,
    purpose: u8,
    bootstrap: &OwnerBootstrap,
) -> Result<Zeroizing<Vec<u8>>> {
    if &backend.enrollment != expected
        || capsule.route != backend.route
        || capsule.purpose != purpose
    {
        return Err(Error::Context);
    }
    capsule.check()?;
    let info = protected_info(expected, purpose, backend.route, bootstrap);
    verify_tag(&backend.mac, &info, &capsule.frame, &capsule.mac)?;
    decrypt(&backend.seed, &capsule.frame, &info)
}

/// Inactive additive v1 encrypted kit. No root/current-head state is required.
pub struct ProtectedEnrollment {
    bootstrap: RootCapsule,
    journal: ProtectedCapsule,
    repair: ProtectedCapsule,
}
impl ProtectedEnrollment {
    /// The exact original P1 ciphertext; exposing it grants no unwrap authority.
    pub fn bootstrap_capsule(&self) -> &RootCapsule {
        &self.bootstrap
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut out = KIT_TAG.to_vec();
        blob(&mut out, &self.bootstrap.encode()?);
        blob(&mut out, &self.journal.encode()?);
        blob(&mut out, &self.repair.encode()?);
        if out.len() > PROTECTED_ENROLLMENT_CAP {
            return Err(Error::Bounds);
        }
        Ok(out)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > PROTECTED_ENROLLMENT_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(bytes);
        r.tag(KIT_TAG)?;
        let bootstrap = RootCapsule::decode(r.blob(CAPSULE_CAP)?)?;
        let journal = ProtectedCapsule::decode(r.blob(super::FRAME_CAP + 47)?)?;
        let repair = ProtectedCapsule::decode(r.blob(super::FRAME_CAP + 47)?)?;
        r.end()?;
        if bootstrap.purpose != 1
            || journal.purpose != 3
            || repair.purpose != 4
            || bootstrap.route != journal.route
            || bootstrap.route != repair.route
        {
            return Err(Error::Context);
        }
        Ok(Self {
            bootstrap,
            journal,
            repair,
        })
    }
}
pub fn seal_protected_enrollment(
    original: &OwnerProtectedEnrollment,
    grant: &SealingGrant,
) -> Result<ProtectedEnrollment> {
    if original.bootstrap.enrollment != grant.enrollment {
        return Err(Error::Context);
    }
    Ok(ProtectedEnrollment {
        bootstrap: seal_bootstrap(&original.bootstrap, grant)?,
        journal: seal_protected(&original.journal, 3, &original.bootstrap, grant)?,
        repair: seal_protected(&original.repair, 4, &original.bootstrap, grant)?,
    })
}
pub struct RecoveredProtectedEnrollment {
    discovery: PortableDiscoveryGrant,
    journals: Vec<JournalOriginal>,
    repairs: Vec<RepairOriginal>,
    bootstrap_identity: [u8; 32],
}
impl RecoveredProtectedEnrollment {
    pub fn bootstrap_identity(&self) -> [u8; 32] {
        self.bootstrap_identity
    }
    /// Exact original provider IDs and three PUT grant IDs for P4 packing.
    /// Actual signatures and current funding/expiry remain Y's responsibility.
    pub fn packed_service_scopes(&self) -> Result<([[u8; 32]; 2], [[[u8; 32]; 3]; 2])> {
        if self.journals.len() != 2 || self.repairs.len() != 2 {
            return Err(Error::Completeness);
        }
        let mut services = [[0; 32]; 2];
        let mut grants = [[[0; 32]; 3]; 2];
        for i in 0..2 {
            if self.journals[i].service != self.repairs[i].service
                || self.repairs[i].stages.len() != 3
            {
                return Err(Error::Context);
            }
            services[i] = self.journals[i].service;
            grants[i].copy_from_slice(&self.repairs[i].stages);
        }
        Ok((services, grants))
    }
    pub fn discovery(&self) -> &PortableDiscoveryGrant {
        &self.discovery
    }
    pub fn journal_grant(
        &self,
        service: &[u8; 32],
        access: super::JournalAccess,
    ) -> Result<super::JournalGrant> {
        let original = self
            .journals
            .iter()
            .find(|j| &j.service == service)
            .ok_or(Error::Context)?;
        let mut wire = Zeroizing::new(b"PNDRS12G\x01".to_vec());
        wire.extend_from_slice(&(original.endpoint.len() as u16).to_be_bytes());
        wire.extend_from_slice(&original.endpoint);
        wire.extend_from_slice(&original.enrollment);
        wire.extend_from_slice(match access {
            super::JournalAccess::Read => &original.read,
            super::JournalAccess::Recovery => &original.recovery,
        });
        Ok(super::JournalGrant { wire, access })
    }
    pub fn repair_grant(&self, service: &[u8; 32]) -> Result<super::CiphertextRepairGrant> {
        let original = self
            .repairs
            .iter()
            .find(|r| &r.service == service)
            .ok_or(Error::Context)?;
        let mut wire = Zeroizing::new(b"PNDRS12H\x01".to_vec());
        wire.extend_from_slice(&original.wire);
        Ok(super::CiphertextRepairGrant { wire })
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_live_spending(&self) -> Result<()> {
        Err(Error::Guarded)
    }
}
pub fn open_protected_enrollment(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    kit: &ProtectedEnrollment,
) -> Result<RecoveredProtectedEnrollment> {
    let bootstrap = authenticated_bootstrap(backend, expected, &kit.bootstrap)?;
    let journal = open_protected(backend, expected, &kit.journal, 3, &bootstrap)?;
    let repair = open_protected(backend, expected, &kit.repair, 4, &bootstrap)?;
    Ok(RecoveredProtectedEnrollment {
        journals: journal_originals(&journal, &bootstrap)?,
        repairs: repair_originals(&repair, &bootstrap)?,
        discovery: bootstrap.discovery(),
        bootstrap_identity: bootstrap.identity(),
    })
}

/// The inner S07 bytes remain exact. Extension absence never means legacy fallback.
pub struct PortableArchive {
    archive: Archive,
    archive_bytes: Vec<u8>,
    extension: RootCapsule,
}
impl PortableArchive {
    pub fn archive(&self) -> &Archive {
        &self.archive
    }
    pub fn archive_bytes(&self) -> &[u8] {
        &self.archive_bytes
    }
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = ARCHIVE_TAG.to_vec();
        blob(&mut b, &self.archive_bytes);
        blob(&mut b, &self.extension.encode()?);
        if b.len() > CONTAINER_CAP {
            return Err(Error::Bounds);
        }
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        if bytes.len() > CONTAINER_CAP {
            return Err(Error::Bounds);
        }
        let mut r = Reader::new(bytes);
        r.tag(ARCHIVE_TAG)?;
        let archive_bytes = r.blob(super::ARCHIVE_CAP)?;
        if r.pos == bytes.len() {
            return Err(Error::Completeness);
        }
        let extension_bytes = r.blob(CAPSULE_CAP)?;
        if extension_bytes.is_empty() {
            return Err(Error::Completeness);
        }
        r.end()?;
        let archive = Archive::decode(archive_bytes)?;
        let extension = RootCapsule::decode(extension_bytes)?;
        if extension.purpose != 2 {
            return Err(Error::Context);
        }
        Ok(Self {
            archive,
            archive_bytes: archive_bytes.to_vec(),
            extension,
        })
    }
}
fn extension_plain(
    bootstrap: &OwnerBootstrap,
    archive_bytes: &[u8],
    selection: &Selection,
    issuer: &ContactIssuer,
) -> Result<Zeroizing<Vec<u8>>> {
    if issuer.public_key() != bootstrap.contact_root {
        return Err(Error::Key);
    }
    let material = issuer.export_owner_recovery();
    let mut b = Zeroizing::new(OWNER_TAG.to_vec());
    b.extend_from_slice(&bootstrap.identity());
    b.extend_from_slice(&digest(archive_bytes));
    selection.encode(&mut b);
    b.extend_from_slice(&1u16.to_be_bytes());
    b.extend_from_slice(&issuer.public_key().contact_exchange_bytes());
    b.extend_from_slice(material.owner_recovery_bytes());
    if b.len() != EXTENSION_LEN {
        return Err(Error::Bounds);
    }
    Ok(b)
}
pub fn seal_checkpoint(
    owner: &Owner,
    issuer: &ContactIssuer,
    bootstrap: &OwnerBootstrap,
    archive: &Archive,
    grant: &SealingGrant,
) -> Result<PortableArchive> {
    if owner.enrollment != bootstrap.enrollment || owner.enrollment != grant.enrollment {
        return Err(Error::Context);
    }
    owner.validate()?;
    let archive_bytes = archive.encode()?;
    // The supplied archive must be this owner's unchanged records. Its root
    // authentication and complete manifest are checked by the normal open path.
    if archive.records != owner.records {
        return Err(Error::Context);
    }
    let plain = extension_plain(bootstrap, &archive_bytes, &owner.manifest.selection, issuer)?;
    let extension = seal(&plain, 2, &digest(&archive_bytes), grant)?;
    Ok(PortableArchive {
        archive: archive.clone(),
        archive_bytes,
        extension,
    })
}
fn authenticated_extension(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    bootstrap: &OwnerBootstrap,
    container: &PortableArchive,
) -> Result<(Selection, ContactIssuer)> {
    let archive_hash = digest(&container.archive_bytes);
    let plain = open(backend, expected, &container.extension, 2, &archive_hash)?;
    if plain.len() != EXTENSION_LEN {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(&plain);
    r.tag(OWNER_TAG)?;
    if r.array::<32>()? != bootstrap.identity() || r.array::<32>()? != archive_hash {
        return Err(Error::Context);
    }
    let selection = Selection::decode(&mut r)?;
    if u16::from_be_bytes(r.array()?) != 1 {
        return Err(Error::Encoding);
    }
    let pin = ContactPublicKey::parse(r.array()?).map_err(|_| Error::Key)?;
    if pin != bootstrap.contact_root {
        return Err(Error::Key);
    }
    let scalar = Zeroizing::new(r.array::<32>()?);
    r.end()?;
    let issuer = ContactIssuer::import_owner_recovery(
        OwnerRecoveryMaterial::from_owner_recovery_bytes(*scalar),
        bootstrap.contact_root,
    )
    .map_err(|_| Error::Key)?;
    Ok((selection, issuer))
}

/// Recovery keeps the restored signer private. Matching floors create no live permit.
pub struct GuardedPortable {
    recovered: GuardedRecovered,
    discovery: PortableDiscoveryGrant,
    issuer: ContactIssuer,
    contact_root: ContactPublicKey,
}
impl GuardedPortable {
    /// Explicit producer fixture seam: the original issuer and genuine sibling
    /// owner are supplied only to the laboratory role, never to fresh recovery.
    pub fn conflicting_middle_fixture(
        &self,
        complete: &super::RetainedDeliveryLineage,
        sibling: &Owner,
        producer_issuer: &ContactIssuer,
    ) -> Result<super::RetainedDeliveryLineage> {
        if self.issuer.public_key() != producer_issuer.public_key()
            || self.issuer.export_owner_recovery().owner_recovery_bytes()
                != producer_issuer
                    .export_owner_recovery()
                    .owner_recovery_bytes()
        {
            return Err(Error::Key);
        }
        self.recovered.conflicting_middle_fixture(complete, sibling)
    }
    /// Compatibility of two actual recovered owners. This has no expected
    /// fixture input and is not an adoption or native history permit.
    pub fn check_successor_material(
        &self,
        candidate: &Self,
        current_lineage: &super::RetainedDeliveryLineage,
        candidate_lineage: &super::RetainedDeliveryLineage,
    ) -> Result<super::OwnerCompatibilityInspection> {
        if self.contact_root != candidate.contact_root
            || self.issuer.public_key() != self.contact_root
            || candidate.issuer.public_key() != candidate.contact_root
            || self.issuer.export_owner_recovery().owner_recovery_bytes()
                != candidate
                    .issuer
                    .export_owner_recovery()
                    .owner_recovery_bytes()
        {
            return Err(Error::Key);
        }
        self.recovered.check_successor_material(
            &candidate.recovered,
            current_lineage,
            candidate_lineage,
        )
    }
    /// Match the complete protected native DATA bytes, including fields that
    /// are not represented by the two P1 selection digests.
    pub fn check_native_descriptor_bytes(&self, descriptor: &[u8]) -> Result<()> {
        let writer = self.recovered.owner.grant(Domain::Writer).payload()?;
        let (_, protected) = super::writer_parts(&writer)?;
        if protected != descriptor {
            return Err(Error::Context);
        }
        Ok(())
    }
    /// Independent parent checker: expected and original state are consumed
    /// only for equality, never for recovery or refreshing guarded authority.
    pub fn check_original_and_exact_material(
        &self,
        original: &Self,
        expected: &Self,
        lineage: &super::RetainedDeliveryLineage,
        expected_lineage: &super::RetainedDeliveryLineage,
    ) -> Result<super::DeliveryLineageInspection> {
        if self.contact_root != original.contact_root
            || self.contact_root != expected.contact_root
            || self.issuer.public_key() != self.contact_root
            || self.issuer.export_owner_recovery().owner_recovery_bytes()
                != original
                    .issuer
                    .export_owner_recovery()
                    .owner_recovery_bytes()
            || self.issuer.export_owner_recovery().owner_recovery_bytes()
                != expected
                    .issuer
                    .export_owner_recovery()
                    .owner_recovery_bytes()
        {
            return Err(Error::Key);
        }
        self.recovered.check_original_and_exact_material(
            &original.recovered,
            &expected.recovered,
            lineage,
            expected_lineage,
        )
    }
    pub fn verify_retained_delivery(
        &self,
        lineage: &super::RetainedDeliveryLineage,
    ) -> Result<super::DeliveryLineageInspection> {
        lineage.verify_owner(&self.recovered.owner)
    }
    /// Re-archive an authenticated recovered owner with a new exact native DATA
    /// binding. No Owner/spending handle or contact-refresh permit is returned.
    /// Genuine history and the actual current publication writer are checked in
    /// the separate native/Y path; these wrapping operations grant neither.
    pub fn next_guarded_checkpoint(
        &self,
        backend: &SoftwareBackend,
        selection: Selection,
        protected_state: &[u8],
        lineage: &mut super::RetainedDeliveryLineage,
    ) -> Result<PortableArchive> {
        if backend.route != Route::Recovery || backend.enrollment != self.recovered.owner.enrollment
        {
            return Err(Error::Permission);
        }
        self.verify_retained_delivery(lineage)?;
        let grant = backend.sealing_grant()?;
        let next = self.recovered.owner.next_snapshot(
            selection,
            protected_state,
            false,
            lineage,
            &grant,
        )?;
        let bootstrap = OwnerBootstrap::from_retrieval(
            &backend.enrollment,
            self.issuer.public_key(),
            &self.discovery.export_retrieval(),
        )?;
        seal_checkpoint(
            &next,
            &self.issuer,
            &bootstrap,
            &next.archive(&grant)?,
            &grant,
        )
    }
    pub fn discovery(&self) -> &PortableDiscoveryGrant {
        &self.discovery
    }
    pub fn selection(&self) -> &Selection {
        self.recovered.selection()
    }
    pub fn grant(&self, domain: Domain) -> Result<DomainGrant> {
        if domain == Domain::Spending {
            return Err(Error::Guarded);
        }
        Ok(self.recovered.grant(domain))
    }
    pub fn latest_history_verified(&self) -> bool {
        false
    }
    pub fn request_live_spending(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_live_writer(&self) -> Result<()> {
        Err(Error::Guarded)
    }
    pub fn request_contact_refresh(&self) -> Result<()> {
        Err(Error::Guarded)
    }
}
/// Local authenticated unlock explicitly retains owner signing authority.
pub struct PortableOwner {
    owner: Owner,
    issuer: ContactIssuer,
    discovery: PortableDiscoveryGrant,
}
impl PortableOwner {
    pub fn owner(&self) -> &Owner {
        &self.owner
    }
    pub fn issuer(&self) -> &ContactIssuer {
        &self.issuer
    }
    pub fn discovery(&self) -> &PortableDiscoveryGrant {
        &self.discovery
    }
}
pub fn open_recovery(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    bootstrap_capsule: &RootCapsule,
    container: &PortableArchive,
    floor: Option<&KnownFloor>,
) -> Result<GuardedPortable> {
    if backend.route != Route::Recovery {
        return Err(Error::Permission);
    }
    let bootstrap = authenticated_bootstrap(backend, expected, bootstrap_capsule)?;
    let (selection, issuer) = authenticated_extension(backend, expected, &bootstrap, container)?;
    let recovered = recover(backend, expected, &container.archive, floor)?;
    if &selection != recovered.selection() {
        return Err(Error::Context);
    }
    Ok(GuardedPortable {
        recovered,
        discovery: bootstrap.discovery(),
        issuer,
        contact_root: bootstrap.contact_root,
    })
}
pub fn open_local(
    backend: &SoftwareBackend,
    expected: &Enrollment,
    bootstrap_capsule: &RootCapsule,
    container: &PortableArchive,
) -> Result<PortableOwner> {
    if backend.route != Route::Local {
        return Err(Error::Permission);
    }
    let bootstrap = authenticated_bootstrap(backend, expected, bootstrap_capsule)?;
    let (selection, issuer) = authenticated_extension(backend, expected, &bootstrap, container)?;
    let owner = Owner::unlock(backend, expected, &container.archive)?;
    if selection != owner.manifest.selection {
        return Err(Error::Context);
    }
    Ok(PortableOwner {
        owner,
        issuer,
        discovery: bootstrap.discovery(),
    })
}

/// Only the source-including qualification harness sees these adversarial seams.
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    pub(crate) fn export_backend(backend: &SoftwareBackend) -> Zeroizing<Vec<u8>> {
        let mut b = Zeroizing::new(Vec::new());
        backend.enrollment.encode(&mut b);
        b.push(backend.route as u8);
        b.extend_from_slice(backend.seed.0.as_ref());
        b.extend_from_slice(backend.mac.0.as_ref());
        b
    }
    pub(crate) fn import_backend(bytes: &[u8]) -> Result<SoftwareBackend> {
        let mut r = Reader::new(bytes);
        let enrollment = Enrollment::decode(&mut r)?;
        let route = match r.byte()? {
            1 => Route::Local,
            2 => Route::Recovery,
            _ => return Err(Error::Domain),
        };
        let seed = super::super::Secret(Zeroizing::new(r.array()?));
        let mac = super::super::Secret(Zeroizing::new(r.array()?));
        r.end()?;
        seed.public()?;
        Ok(SoftwareBackend {
            seed,
            mac,
            enrollment,
            route,
        })
    }
    pub(crate) fn issuer(recovered: &GuardedPortable) -> &ContactIssuer {
        &recovered.issuer
    }
    pub(crate) fn bootstrap_plain(
        backend: &SoftwareBackend,
        capsule: &RootCapsule,
    ) -> Result<Zeroizing<Vec<u8>>> {
        open(backend, &backend.enrollment, capsule, 1, &[0; 32])
    }
    pub(crate) fn extension_plain(
        backend: &SoftwareBackend,
        container: &PortableArchive,
    ) -> Result<Zeroizing<Vec<u8>>> {
        open(
            backend,
            &backend.enrollment,
            &container.extension,
            2,
            &digest(&container.archive_bytes),
        )
    }
    pub(crate) fn replace_extension(
        container: &PortableArchive,
        grant: &SealingGrant,
        plain: &[u8],
    ) -> Result<PortableArchive> {
        let extension = seal(plain, 2, &digest(&container.archive_bytes), grant)?;
        Ok(PortableArchive {
            archive: container.archive.clone(),
            archive_bytes: container.archive_bytes.clone(),
            extension,
        })
    }
    pub(crate) fn replace_bootstrap(grant: &SealingGrant, plain: &[u8]) -> Result<RootCapsule> {
        seal(plain, 1, &[0; 32], grant)
    }
    pub(crate) fn public_reseal(
        capsule: &RootCapsule,
        grant: &SealingGrant,
        plain: &[u8],
        binding: &[u8; 32],
    ) -> Result<RootCapsule> {
        let i = info(&grant.enrollment, capsule.purpose, capsule.route, binding);
        let frame = encrypt(&grant.public, plain, &i)?;
        Ok(RootCapsule {
            purpose: capsule.purpose,
            route: capsule.route,
            frame,
            mac: capsule.mac,
        })
    }
    pub(crate) fn domain_decrypt(
        grant: &DomainGrant,
        capsule: &RootCapsule,
        purpose: u8,
        route: Route,
        binding: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        decrypt(
            &grant.entry.seed,
            &capsule.frame,
            &info(&grant.enrollment, purpose, route, binding),
        )
    }
    pub(crate) fn extension(container: &PortableArchive) -> &RootCapsule {
        &container.extension
    }
    pub(crate) fn capsule_frame(capsule: &RootCapsule) -> &[u8] {
        &capsule.frame
    }
    pub(crate) fn capsule_info(
        expected: &Enrollment,
        purpose: u8,
        route: Route,
        binding: &[u8; 32],
    ) -> Zeroizing<Vec<u8>> {
        info(expected, purpose, route, binding)
    }
    pub(crate) fn replace_capsule(
        container: &PortableArchive,
        extension: RootCapsule,
    ) -> PortableArchive {
        PortableArchive {
            archive: container.archive.clone(),
            archive_bytes: container.archive_bytes.clone(),
            extension,
        }
    }
    pub(crate) fn forge_extension(
        owner: &Owner,
        issuer: &ContactIssuer,
        bootstrap: &OwnerBootstrap,
        archive: &Archive,
        grant: &SealingGrant,
        selection: &Selection,
    ) -> Result<PortableArchive> {
        let archive_bytes = archive.encode()?;
        let mut plain = Zeroizing::new(OWNER_TAG.to_vec());
        plain.extend_from_slice(&bootstrap.identity());
        plain.extend_from_slice(&digest(&archive_bytes));
        selection.encode(&mut plain);
        plain.extend_from_slice(&1u16.to_be_bytes());
        plain.extend_from_slice(&issuer.public_key().contact_exchange_bytes());
        let material = issuer.export_owner_recovery();
        plain.extend_from_slice(material.owner_recovery_bytes());
        if owner.enrollment != grant.enrollment {
            return Err(Error::Context);
        }
        let extension = seal(&plain, 2, &digest(&archive_bytes), grant)?;
        Ok(PortableArchive {
            archive: archive.clone(),
            archive_bytes,
            extension,
        })
    }
    pub(crate) fn verify_recovered_notice(recovered: &GuardedPortable) -> Result<()> {
        use super::super::super::contacts::{NoticeAssociations, TrustedContext};
        let expected_root = recovered.contact_root;
        if recovered.issuer.public_key() != expected_root {
            return Err(Error::Key);
        }
        let e = &recovered.recovered.owner.enrollment;
        let notice = NoticeAssociations::from_held(
            TrustedContext {
                network: e.network,
                config: e.config,
                profile: e.profile,
                genesis: e.genesis,
            },
            expected_root,
            [1; 32],
            b"S12 continuity fixture",
            b"private synthetic memo",
        );
        let bytes = notice
            .sign_private_statement(&recovered.issuer)
            .map_err(|_| Error::Crypto)?;
        let signature = <&[u8; 64]>::try_from(&bytes[265..]).map_err(|_| Error::Bounds)?;
        expected_root
            .verify_notice(&bytes[..265], signature)
            .map_err(|_| Error::Crypto)
    }
    pub(crate) fn seal_extension_override(
        owner: &Owner,
        issuer: &ContactIssuer,
        bootstrap: &OwnerBootstrap,
        archive: &Archive,
        sealing: &SealingGrant,
        selection_override: Option<&Selection>,
    ) -> Result<PortableArchive> {
        forge_extension(
            owner,
            issuer,
            bootstrap,
            archive,
            sealing,
            selection_override.unwrap_or(&owner.manifest.selection),
        )
    }
    pub(crate) fn root_info(
        expected: &Enrollment,
        purpose: u8,
        route: Route,
        binding: &[u8; 32],
    ) -> Zeroizing<Vec<u8>> {
        info(expected, purpose, route, binding)
    }
    pub(crate) fn open_root(
        backend: &SoftwareBackend,
        expected: &Enrollment,
        capsule: &RootCapsule,
        purpose: u8,
        binding: &[u8; 32],
    ) -> Result<Zeroizing<Vec<u8>>> {
        open(backend, expected, capsule, purpose, binding)
    }
}
