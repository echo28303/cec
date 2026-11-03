//! Original-kit replacement bindings shared by restore and the owner runtime.
//! A selected directory or copied payload is DATA until the original enrollment,
//! complete migration ancestry, native replay and real owner FENCE agree.
use crate::{Result, WalletError, pndr_send_protection as protection};
use cec_core::{
    Id,
    pndr_arrangement::{AnchorProof, Arrangement, Enrollment, NativeAnchor},
    pndr_directory::DirectoryTrust,
    pndr_publication::Pair,
};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::Path,
};
use zeroize::Zeroizing;

pub(crate) const MAX_BOOTSTRAP: usize = 262_144;
const BOOTSTRAP: &[u8] = b"PNDRS30BOOT\x01";
const DISCOVERY: &[u8] = b"PNDRS30DISC\x01";
const NAMES: [&[u8]; 5] = [b"q/s", b"p/r", b"q/r", b"r/s", b"p/s"];
const NAM_NAMES: [&[u8]; 4] = [b"q/s", b"q/r", b"p/r", b"p/s"];
pub(crate) const DIRECTORY_FLOOR: &str = "pndr-replacement-directory-floor";
const FLOOR_TAG: &[u8] = b"PNDRS30DF\x01";
const MAX_FLOOR: usize = 32 + 64 + 5 * (4 + 4096);

fn floor_lock(path: &Path) -> Result<File> {
    let parent = path.parent().ok_or(WalletError::Permissions)?;
    crate::pndr_owner_setup::private_directory(parent)?;
    if path.file_name().and_then(|s| s.to_str()) != Some(DIRECTORY_FLOOR) {
        return Err(WalletError::Permissions);
    }
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(parent.join("pndr-replacement-directory-floor.lock"))
        .map_err(|_| WalletError::Permissions)?;
    let m = file.metadata().map_err(|_| WalletError::Io)?;
    if !m.is_file()
        || m.nlink() != 1
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o7777 != 0o600
    {
        return Err(WalletError::Permissions);
    }
    if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } != 0 {
        return Err(WalletError::Busy);
    }
    Ok(file)
}
fn floor_packet(original: &[u8], directories: &[Vec<u8>]) -> Result<Vec<u8>> {
    if !matches!(directories.len(), 4 | 5) {
        return Err(WalletError::Artifact);
    }
    let mut out = FLOOR_TAG.to_vec();
    out.extend(Sha256::digest(original));
    for raw in directories {
        if raw.is_empty() || raw.len() > 4096 {
            return Err(WalletError::Limit);
        }
        out.extend((raw.len() as u32).to_be_bytes());
        out.extend(raw);
    }
    Ok(out)
}
fn floor_directories<'a>(original: &[u8], raw: &'a [u8]) -> Result<Vec<&'a [u8]>> {
    if raw.len() > MAX_FLOOR {
        return Err(WalletError::Limit);
    }
    let mut r = Reader { raw, at: 0 };
    if r.take(FLOOR_TAG.len())? != FLOOR_TAG || r.take(32)? != Sha256::digest(original).as_slice() {
        return Err(WalletError::Network);
    }
    let mut directories = Vec::new();
    while r.at < raw.len() && directories.len() < 5 {
        directories.push(r.blob(4096)?);
    }
    r.end()?;
    if !matches!(directories.len(), 4 | 5) {
        return Err(WalletError::Artifact);
    }
    Ok(directories)
}
fn roster(raw: &[u8]) -> Result<cec_core::pndr_directory::Roster> {
    checked(cec_core::pndr_directory::Roster::parse(
        raw.get(..raw.len().checked_sub(64).ok_or(WalletError::Artifact)?)
            .ok_or(WalletError::Artifact)?,
    ))
}
fn retained_trust(
    enrollment: &Enrollment,
    original_directory: &[u8],
    retained: &[u8],
) -> Result<DirectoryTrust> {
    let original = checked(DirectoryTrust::from_retained(
        enrollment.network,
        enrollment.directory_key,
        original_directory,
    ))?;
    let trust = checked(DirectoryTrust::from_retained(
        enrollment.network,
        enrollment.directory_key,
        retained,
    ))?;
    if trust.generation_floor() < original.generation_floor()
        || (trust.generation_floor() == original.generation_floor()
            && retained != original_directory)
        || roster(retained)?.services != roster(original_directory)?.services
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(trust)
}
fn issuer_directory(
    seen: &mut std::collections::BTreeMap<([u8; 32], [u8; 32]), Vec<u8>>,
    enrollment: &Enrollment,
    raw: &[u8],
) -> Result<()> {
    if seen
        .insert((enrollment.network, enrollment.directory_key), raw.to_vec())
        .is_some_and(|previous| previous != raw)
    {
        return Err(WalletError::JournalRollback);
    }
    Ok(())
}
/// Explicit first adoption by the checked configuration producer. Ordinary
/// selection never initializes a missing floor or resets one after loss.
pub(crate) fn initialize_directory_floor(bootstrap_path: &Path, path: &Path) -> Result<()> {
    let original = crate::secret_store::read_private(bootstrap_path, MAX_BOOTSTRAP)?;
    let b = bootstrap(&original)?;
    let _lock = floor_lock(path)?;
    let mut directories = Vec::new();
    for scope in &b.scopes {
        retained_trust(&scope.enrollment, scope.directory, scope.directory)?;
        directories.push(scope.directory.to_vec());
    }
    crate::pndr_owner_restore::write(path, &floor_packet(&original, &directories)?)
}
pub(crate) fn directory_generations(bootstrap_path: &Path, path: &Path) -> Result<Vec<u64>> {
    let original = crate::secret_store::read_private(bootstrap_path, MAX_BOOTSTRAP)?;
    let b = bootstrap(&original)?;
    let _lock = floor_lock(path)?;
    let raw = crate::secret_store::read_private(path, MAX_FLOOR)?;
    let directories = floor_directories(&original, &raw)?;
    if directories.len() != b.scopes.len() {
        return Err(WalletError::Artifact);
    }
    let mut generations = vec![0; b.scopes.len()];
    for (index, scope) in b.scopes.iter().enumerate() {
        generations[index] =
            retained_trust(&scope.enrollment, scope.directory, directories[index])?
                .generation_floor()
                .ok_or(WalletError::Artifact)?;
    }
    Ok(generations)
}
fn replace_floor(path: &Path, expected: &[u8], next: &[u8]) -> Result<()> {
    if crate::secret_store::read_private(path, MAX_FLOOR)?.as_slice() != expected {
        return Err(WalletError::JournalRollback);
    }
    if expected == next {
        return Ok(());
    }
    let parent = path.parent().ok_or(WalletError::Permissions)?;
    use rand_core::RngCore;
    let mut nonce = [0; 16];
    rand_core::OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| WalletError::Io)?;
    let temporary = parent.join(format!(".pndr-directory-floor-{}", hex::encode(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(&temporary)
        .map_err(|_| WalletError::Io)?;
    file.write_all(next)
        .and_then(|_| file.sync_all())
        .map_err(|_| WalletError::Io)?;
    fs::rename(&temporary, path).map_err(|_| WalletError::Io)?;
    File::open(parent)
        .and_then(|f| f.sync_all())
        .map_err(|_| WalletError::Io)
}

fn checked<T>(r: std::result::Result<T, impl Sized>) -> Result<T> {
    r.map_err(|_| WalletError::RecoveryGuarded)
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(WalletError::Limit)?;
        let bytes = self.raw.get(self.at..end).ok_or(WalletError::Artifact)?;
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| WalletError::Artifact)
    }
    fn blob(&mut self, maximum: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.array()?) as usize;
        if n == 0 || n > maximum {
            return Err(WalletError::Limit);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(WalletError::Artifact)
        }
    }
}
struct Catalog {
    failure: [u8; 32],
    network: [u8; 32],
    key: [u8; 32],
    namespace: [u8; 32],
    catalog: [u8; 32],
    config: [u8; 32],
    account: [u8; 32],
    policy: [u8; 32],
    max_events: u64,
}
struct Scope<'a> {
    enrollment: Enrollment,
    directory: &'a [u8],
    catalogs: [Catalog; 4],
}
struct Bootstrap<'a> {
    primary: usize,
    scopes: Vec<Scope<'a>>,
    nam: bool,
    original_recipient_locator: Option<Id>,
    original_sender_locator: Option<Id>,
}
fn bootstrap(raw: &[u8]) -> Result<Bootstrap<'_>> {
    if raw.len() > MAX_BOOTSTRAP {
        return Err(WalletError::Limit);
    }
    let mut r = Reader { raw, at: 0 };
    let tag = r.take(BOOTSTRAP.len())?;
    let nam = tag == b"PNDRS30BOOT\x02";
    if tag != BOOTSTRAP && !nam {
        return Err(WalletError::Artifact);
    }
    let names: &[&[u8]] = if nam { &NAM_NAMES } else { &NAMES };
    let primary = checked(Enrollment::parse(r.blob(4096)?))?;
    if nam && primary.capacity != cec_core::pndr_publication::Capacity::S28LocalV1 {
        return Err(WalletError::Network);
    }
    // Exact original home-service credentials, authenticated by the kit.
    r.blob(16_384)?;
    let (original_recipient_locator, original_sender_locator) = if nam {
        let receive: [u8; 32] = r.array()?;
        let change: [u8; 32] = r.array()?;
        if receive == [0; 32] || change == [0; 32] || receive == change {
            return Err(WalletError::Network);
        }
        (Some(receive), Some(change))
    } else {
        (None, None)
    };
    if r.take(1)? != [names.len() as u8] {
        return Err(WalletError::Artifact);
    }
    let mut scopes = Vec::new();
    for &name in names {
        if r.blob(32)? != name {
            return Err(WalletError::Artifact);
        }
        let enrollment = checked(Enrollment::parse(r.blob(4096)?))?;
        if enrollment.original[..128] != primary.original[..128]
            || enrollment.capacity != primary.capacity
            || enrollment.retention_until != primary.retention_until
        {
            return Err(WalletError::Network);
        }
        let directory = r.blob(4096)?;
        let mut catalogs = Vec::new();
        for slot in 0..4 {
            let failure = r.array()?;
            let service = r.blob(16_384)?;
            let mut s = Reader {
                raw: service,
                at: 0,
            };
            let endpoint = std::str::from_utf8(s.blob(1000)?).map_err(|_| WalletError::Artifact)?;
            if !Path::new(endpoint).is_absolute() || failure == [0; 32] {
                return Err(WalletError::Artifact);
            }
            let catalog = Catalog {
                failure,
                network: s.array()?,
                key: s.array()?,
                namespace: s.array()?,
                catalog: s.array()?,
                config: s.array()?,
                account: s.array()?,
                policy: s.array()?,
                max_events: u64::from_be_bytes(s.array()?),
            };
            if catalog.network != enrollment.network
                || catalog.key != enrollment.domains[slot].key
                || catalog.namespace != enrollment.namespaces[slot]
                || catalog.max_events == 0
                || catalog.max_events > enrollment.capacity.max_catalog_events() as u64
                || [
                    catalog.catalog,
                    catalog.config,
                    catalog.account,
                    catalog.policy,
                ]
                .contains(&[0; 32])
            {
                return Err(WalletError::Network);
            }
            // The maintained service reader authenticates the remaining scoped
            // capabilities. They remain part of the original kit commitment.
            if service.len() <= s.at {
                return Err(WalletError::Artifact);
            }
            r.blob(16_384)?;
            let projection = r.blob(65_536)?;
            let tag: &[u8] = if enrollment == primary {
                b"PNDRS30CF1"
            } else {
                b"PNDRS30BF1"
            };
            if !projection.starts_with(tag) {
                return Err(WalletError::Artifact);
            }
            catalogs.push(catalog);
        }
        if catalogs
            .iter()
            .enumerate()
            .any(|(i, a)| catalogs[..i].iter().any(|b| a.failure == b.failure))
        {
            return Err(WalletError::Network);
        }
        scopes.push(Scope {
            enrollment,
            directory,
            catalogs: catalogs.try_into().map_err(|_| WalletError::Artifact)?,
        });
    }
    r.end()?;
    let primary_index = (if nam { &[0][..] } else { &[0, 3][..] })
        .iter()
        .copied()
        .find(|i| scopes[*i].enrollment == primary)
        .ok_or(WalletError::Network)?;
    let incoming = if nam || primary_index == 0 { 1 } else { 2 };
    if scopes[incoming].enrollment.original != primary.original {
        return Err(WalletError::Network);
    }
    Ok(Bootstrap {
        primary: primary_index,
        scopes,
        nam,
        original_recipient_locator,
        original_sender_locator,
    })
}

pub(crate) fn check_original(raw: &[u8], pair: &Pair, required_until: u64) -> Result<()> {
    let b = bootstrap(raw)?;
    let e = &b.scopes[b.primary].enrollment;
    if checked(checked(Arrangement::genesis(e))?.pair(e))? != *pair
        || e.retention_until < required_until
    {
        return Err(WalletError::Network);
    }
    Ok(())
}

fn encode_catalog(out: &mut Vec<u8>, c: &Catalog, service: [u8; 32]) {
    for id in [
        c.network,
        service,
        c.key,
        c.failure,
        c.namespace,
        c.account,
        c.policy,
        c.catalog,
        c.config,
    ] {
        out.extend(id);
    }
    out.extend(c.max_events.to_be_bytes());
}
fn blob(out: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    out.extend(
        u32::try_from(raw.len())
            .map_err(|_| WalletError::Limit)?
            .to_be_bytes(),
    );
    out.extend(raw);
    Ok(())
}
fn outgoing(b: &Bootstrap<'_>, pairs: [&Pair; 2]) -> Result<Vec<u8>> {
    let mut out = b"PNDRS17EN\x01".to_vec();
    for pair in pairs {
        blob(&mut out, &checked(pair.encode())?)?;
    }
    for domain in 0..2 {
        for (index, pair) in [(2, pairs[1]), (b.primary, pairs[0])] {
            let scope = &b.scopes[index];
            let slot = scope
                .enrollment
                .domains
                .iter()
                .position(|d| *d == pair.domains[domain])
                .ok_or(WalletError::Network)?;
            encode_catalog(
                &mut out,
                &scope.catalogs[slot],
                pair.domains[domain].service,
            );
        }
    }
    Ok(out)
}

pub(crate) struct SelectedArrangement {
    pub anchor: NativeAnchor,
    pub enrollment: Vec<u8>,
    /// Original outgoing contact references remain tied to the saved grants.
    pub original_enrollment: Vec<u8>,
    /// NAM's default outgoing key digest, fixed by the original kit bootstrap.
    pub original_recipient_locator: Option<Id>,
    /// Original sender change-key digest; never supplied by a later request.
    pub original_sender_locator: Option<Id>,
    pub proof: Vec<u8>,
}

/// Authenticate the frozen selected arrangement, including every service scope
/// used by incoming recovery and onward release, against original kit material.
pub(crate) fn decode_selection(
    original_bootstrap: &[u8],
    raw: &[u8],
    now: u64,
    discovery: bool,
) -> Result<(SelectedArrangement, Option<Vec<u8>>)> {
    Ok(decode_selection_floor(original_bootstrap, raw, now, discovery, None)?.0)
}
fn decode_selection_floor(
    original_bootstrap: &[u8],
    raw: &[u8],
    now: u64,
    discovery: bool,
    floor: Option<&[u8]>,
) -> Result<((SelectedArrangement, Option<Vec<u8>>), Vec<u8>)> {
    let b = bootstrap(original_bootstrap)?;
    let retained = floor
        .map(|bytes| floor_directories(original_bootstrap, bytes))
        .transpose()?;
    if retained
        .as_ref()
        .is_some_and(|directories| directories.len() != b.scopes.len())
    {
        return Err(WalletError::Artifact);
    }
    let mut r = Reader { raw, at: 0 };
    if r.take(DISCOVERY.len())? != if b.nam { b"PNDRS30DISC\x02" } else { DISCOVERY } {
        return Err(WalletError::Artifact);
    }
    let primary_proof = r
        .blob(cec_core::pndr_arrangement::MAX_PROOF_BYTES)?
        .to_vec();
    let enrollment = r.blob(16_384)?.to_vec();
    if r.take(1)? != [(b.scopes.len() - 1) as u8] {
        return Err(WalletError::Artifact);
    }
    let mut proofs: Vec<Vec<u8>> = vec![Vec::new(); b.scopes.len()];
    proofs[b.primary] = primary_proof.clone();
    let names: &[&[u8]] = if b.nam { &NAM_NAMES } else { &NAMES };
    for (i, name) in names.iter().enumerate().filter(|(i, _)| *i != b.primary) {
        if r.blob(32)? != *name {
            return Err(WalletError::Artifact);
        }
        proofs[i] = r
            .blob(cec_core::pndr_arrangement::MAX_PROOF_BYTES)?
            .to_vec();
    }
    let objects = if discovery {
        Some(
            r.blob(
                if b.scopes[b.primary].enrollment.capacity
                    == cec_core::pndr_publication::Capacity::S28LocalV1
                {
                    cec_core::pndr_publication::S28Local::MAX_INVENTORY_BYTES
                } else {
                    b.scopes[b.primary].enrollment.capacity.max_body()
                },
            )?
            .to_vec(),
        )
    } else {
        None
    };
    r.end()?;
    let mut anchors = Vec::new();
    let mut directories = Vec::new();
    let mut issuers = std::collections::BTreeMap::new();
    for (index, (scope, raw)) in b.scopes.iter().zip(proofs).enumerate() {
        let proof = checked(AnchorProof::parse(&raw))?;
        // Directory generation is global to its network/issuer, not namespace.
        // No scope may return assurance under a lower or forked sibling view.
        issuer_directory(&mut issuers, &scope.enrollment, &proof.directory)?;
        // Original-only callers have no custody for a newer retained floor.
        // Current runtime renewal uses the explicitly initialized owner file.
        if retained.is_none() && proof.directory != scope.directory {
            return Err(WalletError::JournalRollback);
        }
        let mut trust = retained_trust(
            &scope.enrollment,
            scope.directory,
            retained.as_ref().map_or(scope.directory, |d| d[index]),
        )?;
        let anchor = checked(proof.verify(&scope.enrollment, &mut trust, now))?;
        if roster(&proof.directory)?.services != roster(scope.directory)?.services {
            return Err(WalletError::Network);
        }
        checked(anchor.activation_state())?;
        directories.push(
            trust
                .retained_bytes()
                .ok_or(WalletError::Artifact)?
                .to_vec(),
        );
        anchors.push(anchor);
    }
    let expected = outgoing(&b, [anchors[b.primary].pair(), anchors[2].pair()])?;
    if expected != enrollment {
        return Err(WalletError::Network);
    }
    // Two different service identities are checked by Pair. All closure scopes
    // must use the same independently enrolled selected physical provider pair.
    for (index, anchor) in anchors.iter().enumerate().skip(1) {
        let reference = if b.nam && index >= 2 { 2 } else { 0 };
        for domain in 0..2 {
            if anchor.pair().domains[domain].service
                != anchors[reference].pair().domains[domain].service
            {
                return Err(WalletError::Network);
            }
        }
        if b.nam && index >= 2 && anchor.arrangement_generation() != 0 {
            return Err(WalletError::Network);
        }
    }
    let original_sender = checked(
        checked(Arrangement::genesis(&b.scopes[b.primary].enrollment))?
            .pair(&b.scopes[b.primary].enrollment),
    )?;
    let original_recipient = checked(
        checked(Arrangement::genesis(&b.scopes[2].enrollment))?.pair(&b.scopes[2].enrollment),
    )?;
    let original_enrollment = outgoing(&b, [&original_sender, &original_recipient])?;
    Ok((
        (
            SelectedArrangement {
                anchor: anchors.remove(b.primary),
                enrollment,
                original_enrollment,
                original_recipient_locator: b.original_recipient_locator,
                original_sender_locator: b.original_sender_locator,
                proof: primary_proof,
            },
            objects,
        ),
        floor_packet(original_bootstrap, &directories)?,
    ))
}

pub(crate) fn selection(
    bootstrap_path: &Path,
    endpoint: &Path,
    clock: &Path,
) -> Result<SelectedArrangement> {
    selection_inner(bootstrap_path, endpoint, clock, None)
}
pub(crate) fn selection_with_directory_floor(
    bootstrap_path: &Path,
    endpoint: &Path,
    clock: &Path,
    floor: &Path,
) -> Result<SelectedArrangement> {
    selection_inner(bootstrap_path, endpoint, clock, Some(floor))
}
fn selection_inner(
    bootstrap_path: &Path,
    endpoint: &Path,
    clock: &Path,
    floor: Option<&Path>,
) -> Result<SelectedArrangement> {
    let original = Zeroizing::new(crate::secret_store::read_private(
        bootstrap_path,
        MAX_BOOTSTRAP,
    )?);
    let b = bootstrap(&original)?;
    let raw = Zeroizing::new(checked(protection::coordinator_request_for_capacity(
        endpoint,
        42,
        &[],
        b.scopes[b.primary].enrollment.capacity,
    ))?);
    let now = u64::from_be_bytes(
        crate::secret_store::read_private(clock, 8)?
            .as_slice()
            .try_into()
            .map_err(|_| WalletError::Artifact)?,
    );
    match floor {
        Some(path) => {
            let _lock = floor_lock(path)?;
            // Missing/unreadable custody is a refusal, never BOOT1 reset.
            let retained = crate::secret_store::read_private(path, MAX_FLOOR)?;
            let ((selected, _), next) =
                decode_selection_floor(&original, &raw, now, false, Some(&retained))?;
            replace_floor(path, &retained, &next)?;
            Ok(selected)
        }
        None => Ok(decode_selection(&original, &raw, now, false)?.0),
    }
}

#[cfg(test)]
mod directory_floor_tests {
    use super::*;
    use cec_core::{
        pndr_arrangement::EpochProof,
        pndr_directory as d,
        pndr_publication::{Capacity, Domain, NativeBinding},
    };
    use ed25519_dalek::{Signer, SigningKey};
    fn key(seed: u8) -> SigningKey {
        SigningKey::from_bytes(&[seed; 32])
    }
    fn signed(roster: &d::Roster, signer: u8) -> Vec<u8> {
        let mut raw = roster.encode_for_capacity(Capacity::S28LocalV1).unwrap();
        raw.extend(
            key(signer)
                .sign(&d::signature_message(&raw).unwrap())
                .to_bytes(),
        );
        raw
    }
    fn fixture() -> (Enrollment, d::Roster) {
        let domains: [Domain; 4] = std::array::from_fn(|i| {
            let public = key(i as u8 + 2).verifying_key().to_bytes();
            Domain {
                service: d::service_id(&public),
                key: public,
                enrollment: [i as u8 + 20; 32],
            }
        });
        let roster = d::Roster {
            network: [7; 32],
            directory_key: key(1).verifying_key().to_bytes(),
            generation: 1,
            not_before: 100,
            expires_at: 200,
            services: std::array::from_fn(|i| d::Descriptor {
                slot: i as u8,
                service: domains[i].service,
                public_key: domains[i].key,
                protocol: d::MAILBOX_PROTOCOL,
                suite: d::ED25519_SHA256_SUITE,
                operator: "component".into(),
                failure_domain: format!("domain-{i}"),
                endpoint: format!("bootstrap-{i}"),
                limits: d::Limits {
                    objects: 256,
                    bytes: 16_777_216,
                    object_bytes: 65_536,
                    catalog_records: 4096,
                    control_records: 4096,
                    migration_records: 4096,
                    completion_objects: 256,
                    completion_bytes: 16_777_216,
                    retention_seconds: 3600,
                },
            }),
        };
        let mut original = [8; 160];
        original[..32].copy_from_slice(&roster.network);
        let e = Enrollment {
            capacity: Capacity::S28LocalV1,
            original,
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
        (e, roster)
    }
    #[test]
    fn signed_directory_refresh_keeps_original_authority_and_monotonic_floor() {
        let (e, mut roster) = fixture();
        let original = signed(&roster, 1);
        let mut trust = retained_trust(&e, &original, &original).unwrap();
        let mut proof = AnchorProof {
            enrollment: e.clone(),
            directory: original.clone(),
            epochs: vec![EpochProof {
                history: vec![],
                transition: None,
            }],
        };
        assert!(proof.verify(&e, &mut trust, 210).is_err());
        roster.generation = 2;
        roster.not_before = 200;
        roster.expires_at = 300;
        let current = signed(&roster, 1);
        let mut issuers = std::collections::BTreeMap::new();
        issuer_directory(&mut issuers, &e, &current).unwrap();
        issuer_directory(&mut issuers, &e, &current).unwrap();
        assert!(issuer_directory(&mut issuers, &e, &original).is_err());
        proof.directory = current.clone();
        let anchor = proof.verify(&e, &mut trust, 210).unwrap();
        assert!(anchor.native_binding() == &e.initial_native);
        assert_eq!(anchor.writer_generation(), e.initial_writer_generation);
        assert_eq!(trust.generation_floor(), Some(2));
        let mut resumed = retained_trust(&e, &original, &current).unwrap();
        assert!(proof.verify(&e, &mut resumed, 300).is_err());
        proof.directory = signed(&roster, 6);
        assert!(proof.verify(&e, &mut resumed, 210).is_err());
        let mut fork = roster.clone();
        fork.expires_at = 301;
        proof.directory = signed(&fork, 1);
        assert!(proof.verify(&e, &mut resumed, 210).is_err());
        let mut rollback = roster.clone();
        rollback.generation = 1;
        proof.directory = signed(&rollback, 1);
        assert!(proof.verify(&e, &mut resumed, 210).is_err());
        let mut changed = roster;
        changed.services[0].limits.objects += 1;
        assert!(retained_trust(&e, &original, &signed(&changed, 1)).is_err());
    }
    #[test]
    fn directory_floor_lock_cas_and_failure_never_reset_existing_custody() {
        use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
        let root = std::env::temp_dir().join(format!(
            "cec-directory-floor-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let path = root.join(DIRECTORY_FLOOR);
        let (e, mut roster) = fixture();
        let one = signed(&roster, 1);
        roster.generation = 2;
        roster.not_before = 200;
        roster.expires_at = 300;
        let two = signed(&roster, 1);
        let p1 = floor_packet(b"original", &vec![one.clone(); 5]).unwrap();
        let p2 = floor_packet(b"original", &vec![two.clone(); 5]).unwrap();
        let lock = floor_lock(&path).unwrap();
        assert!(matches!(floor_lock(&path), Err(WalletError::Busy)));
        assert!(replace_floor(&path, &p1, &p2).is_err());
        assert!(!path.exists());
        crate::pndr_owner_restore::write(&path, &p1).unwrap();
        let dirs = floor_directories(b"original", &p2).unwrap();
        for directory in dirs {
            assert_eq!(
                retained_trust(&e, &one, directory)
                    .unwrap()
                    .generation_floor(),
                Some(2)
            );
        }
        fs::set_permissions(&root, fs::Permissions::from_mode(0o500)).unwrap();
        assert!(replace_floor(&path, &p1, &p2).is_err());
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        assert_eq!(fs::read(&path).unwrap(), p1);
        replace_floor(&path, &p1, &p2).unwrap();
        assert!(replace_floor(&path, &p1, &p1).is_err());
        assert_eq!(fs::read(&path).unwrap(), p2);
        assert!(floor_directories(b"other original", &p2).is_err());
        fs::remove_file(&path).unwrap();
        assert!(replace_floor(&path, &p2, &p1).is_err());
        assert!(!path.exists());
        drop(lock);
        fs::remove_dir_all(root).unwrap();
    }
}
