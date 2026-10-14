//! Inactive S12 P1 portable discovery and owner-issuer recovery.
//! Authentication wraps the unchanged S07 archive; it grants no live authority.
#[path = "financial_journal.rs"]
pub mod financial_journal;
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
