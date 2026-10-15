//! Private S12h X owner process; no C/Y dependency or financial authority.
//! Invocation: s12h-owner PRIVATE_PLAN. Plan starts PNDRS12X\x01, role:u8,
//! enrollment-path:blob, then role fields below. All blobs use u32BE lengths;
//! paths are UTF8<=1000 bytes, under the single private S12h attempt directory.
//! 1 ENROLL: W01-input, native-seed, native-descriptor, recovery-backend-out,
//!   local-backend-out, original-kit-out, owner-state-out (seven path blobs).
//! 2 SNAPSHOT: recovery-backend,local-backend,prior-state,native-descriptor,
//!   rotate:u8(0/1), owner-state-out.
//! 3 PACK: recovery-backend,original-kit,owner-state,native-descriptor,
//!   native-archive,coordinator-sidecar,content-directory,draft-out.
//! 4 ROOT: recovery-backend,original-kit,draft,content-directory,
//!   associations,root-out. Associations: PNDRS12Y\x01,version:u8(0/1),
//!   ordinal0..22 each [provider0 association140,provider1 association140].
//! 5 RECOVER: original-backend,original-kit,root,fetched-content-directory,
//!   associations,provider:u8(0/1),native-archive-out,descriptor-out,owner-data-out.
//! 6 CONTROL SEAL: original-backend,slot:u8,preimage,old-log-path(optional empty
//!   blob),new-log-out,ciphertext-out. 7 CONTROL OPEN: backend,slot,ciphertext,
//!   preimage-out. Control retries retain exact ciphertext and slot identity.
//! 8 GRANT EXPORT: backend,kit,service:u8(0/1),kind:u8(1=DISCOVER/READ,
//!   2=journalREAD,3=journalRECOVERY,4=ciphertextREPAIR),private-grant-out.
//! 9/10 LARGE CONTROL SEAL/OPEN: same fields as6/7, distinct packet/logv2,
//!   preimage<=32768,completeobject<=65536; requires new measured Y admission.
//! 11 RECOVERED SNAPSHOT: original-backend,original-kit,recovered-owner-data,
//!   new-native-descriptor,recovery-only-state-out. No old local source input.
//! 12 CHECK (parent only): backend,kit,original-state,expected-later-state,
//!   recovered-owner-data,expected-descriptor,recovered-descriptor,archive.
//!   These expected/source inputs are never accepted by RECOVER.
//! 13 MISSING OLDEST RETAINED KEY ROOT (intentional laboratory negative):
//!   same six path fields as ROOT. Requires two complete positive rotations;
//!   omits only the oldest retained pair, with fresh valid owner root sealing.
//! 14 RECOVERED COMPATIBILITY: backend,kit,CURRENT-U1,candidate-U1,result-out.
//!   Inputs are fresh role5 outputs; their plaintext sidecars inherit role5's
//!   authenticated packed-root provenance. This role independently opens both
//!   owner archives, checks complete key continuity/native bindings and writes
//!   a379-byte PNDRS12A\x01 result bound to both exact U1 files. No adoption permit.
//! 15 AUTHENTIC MIDDLE FORK ROOT (explicit producer laboratory role): backend,
//!   kit,positive-draft,content-directory,associations,original-local-backend,
//!   original-initial-owner-state,new-negative-root-out. One actual sibling
//!   rotation; current owner/native inputs and oldest real record stay exact.
use cec_crypto::pndr_contacts::ContactIssuer;
use pndr_private::{
    self as x,
    authority_vault::{
        self as v,
        recovery_contents::{self as c},
        *,
    },
};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[path = "../owner_transport.rs"]
mod transport;
use transport as j;
use transport as p;
const W: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S12h/attempt-01";
const S13_W: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
const DRAFT_CAP: usize = 2 * 1024 * 1024;
fn need(b: bool, e: Error) -> Result<()> {
    if b { Ok(()) } else { Err(e) }
}
fn digest(b: &[u8]) -> [u8; 32] {
    Sha256::digest(b).into()
}
fn blob(b: &mut Vec<u8>, raw: &[u8]) -> Result<()> {
    b.extend(
        u32::try_from(raw.len())
            .map_err(|_| Error::Bounds)?
            .to_be_bytes(),
    );
    b.extend(raw);
    Ok(())
}
struct R<'a> {
    b: &'a [u8],
    at: usize,
}
impl<'a> R<'a> {
    fn new(b: &'a [u8]) -> Self {
        Self { b, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Bounds)?;
        let b = self.b.get(self.at..end).ok_or(Error::Bounds)?;
        self.at = end;
        Ok(b)
    }
    fn a<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Encoding)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.a::<1>()?[0])
    }
    fn u64(&mut self) -> Result<u64> {
        Ok(u64::from_be_bytes(self.a()?))
    }
    fn blob(&mut self, cap: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.a()?) as usize;
        need(n <= cap, Error::Bounds)?;
        self.take(n)
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        need(self.take(tag.len())? == tag, Error::Encoding)
    }
    fn end(&self) -> Result<()> {
        need(self.at == self.b.len(), Error::Encoding)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let raw = self.blob(1000)?;
        let s = std::str::from_utf8(raw).map_err(|_| Error::Encoding)?;
        need(!s.contains('\0'), Error::Encoding)?;
        let p = PathBuf::from(s);
        inside(&p)?;
        Ok(p)
    }
}
fn root_path(supplied: Option<&std::ffi::OsStr>) -> Result<PathBuf> {
    let Some(supplied) = supplied else {
        return Ok(PathBuf::from(W));
    };
    let root = PathBuf::from(supplied);
    let raw = supplied.as_encoded_bytes();
    need(
        root.is_absolute()
            && root.starts_with(S13_W)
            && root != Path::new(S13_W)
            && raw.len() <= 1000
            && raw.first() == Some(&b'/')
            && raw[1..].split(|byte| *byte == b'/').all(|part| {
                !part.is_empty() && part != b"." && part != b".." && !part.contains(&0)
            }),
        Error::Storage,
    )?;
    Ok(root)
}
fn selected_root() -> Result<PathBuf> {
    let supplied = std::env::var_os("PNDR_S12H_PRIVATE_DIR");
    let root = root_path(supplied.as_deref())?;
    if supplied.is_some() {
        for ancestor in root.ancestors() {
            let metadata = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
            need(
                metadata.is_dir() && !metadata.file_type().is_symlink(),
                Error::Storage,
            )?;
            if ancestor.starts_with(S13_W) {
                need(
                    metadata.uid() == unsafe { libc::geteuid() }
                        && metadata.mode() & 0o7777 == 0o700,
                    Error::Storage,
                )?;
            }
        }
    }
    Ok(root)
}
fn inside(path: &Path) -> Result<()> {
    let root = selected_root()?;
    need(
        path.is_absolute()
            && path.starts_with(root)
            && path.components().all(|p| {
                matches!(
                    p,
                    std::path::Component::RootDir | std::path::Component::Normal(_)
                )
            }),
        Error::Storage,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    let m = fs::symlink_metadata(path).map_err(|_| Error::Storage)?;
    need(
        m.is_dir() && m.uid() == unsafe { libc::geteuid() } && m.mode() & 0o7777 == 0o700,
        Error::Storage,
    )?;
    for a in path.ancestors() {
        need(
            !fs::symlink_metadata(a)
                .map_err(|_| Error::Storage)?
                .file_type()
                .is_symlink(),
            Error::Storage,
        )?;
    }
    Ok(())
}
fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let m = f.metadata().map_err(|_| Error::Storage)?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && m.nlink() == 1
            && matches!(m.mode() & 0o7777, 0o600 | 0o400)
            && m.len() <= cap as u64,
        Error::Storage,
    )?;
    let mut b = Zeroizing::new(Vec::new());
    Read::by_ref(&mut f)
        .take(cap as u64 + 1)
        .read_to_end(&mut b)
        .map_err(|_| Error::Storage)?;
    need(b.len() <= cap, Error::Bounds)?;
    Ok(b)
}
fn outputs(paths: &[PathBuf]) -> Result<()> {
    let mut all = BTreeSet::new();
    for p in paths {
        inside(p)?;
        directory(p.parent().ok_or(Error::Storage)?)?;
        need(all.insert(p), Error::Context)?;
        match fs::symlink_metadata(p) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
    }
    Ok(())
}
fn write(path: &Path, raw: &[u8]) -> Result<()> {
    outputs(&[path.to_owned()])?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    f.write_all(raw)
        .and_then(|_| f.sync_all())
        .map_err(|_| Error::Storage)?;
    File::open(path.parent().ok_or(Error::Storage)?)
        .and_then(|f| f.sync_all())
        .map_err(|_| Error::Storage)
}
fn e_bytes(e: &Enrollment) -> Vec<u8> {
    [e.network, e.config, e.profile, e.genesis, e.vault].concat()
}
fn enrollment(raw: &[u8]) -> Result<Enrollment> {
    need(raw.len() == 160, Error::Encoding)?;
    let mut r = R::new(raw);
    Ok(Enrollment {
        network: r.a()?,
        config: r.a()?,
        profile: r.a()?,
        genesis: r.a()?,
        vault: r.a()?,
    })
}
fn backend(path: &Path, e: &Enrollment, route: Route) -> Result<SoftwareBackend> {
    inside(path)?;
    SoftwareBackend::read_owner_private(path, e, route)
}
fn kit(
    path: &Path,
    b: &SoftwareBackend,
    e: &Enrollment,
) -> Result<(c::ProtectedEnrollment, c::RecoveredProtectedEnrollment)> {
    let k = c::ProtectedEnrollment::decode(&read(path, c::PROTECTED_ENROLLMENT_CAP)?)?;
    let open = c::open_protected_enrollment(b, e, &k)?;
    Ok((k, open))
}
struct NativeBinding {
    archive: [u8; 32],
    head: [u8; 32],
}
fn native_binding(raw: &[u8], e: &Enrollment) -> Result<NativeBinding> {
    need(raw.len() <= 4096, Error::Bounds)?;
    let mut r = R::new(raw);
    r.tag(b"P4-JOINT-DATA-v1\0")?;
    need(r.take(160)? == e_bytes(e), Error::Context)?;
    let _fee = r.u64()?;
    let _native_generation = r.u64()?;
    r.take(32)?;
    let head = r.blob(4096)?;
    need(!head.is_empty(), Error::Completeness)?;
    need(!r.blob(256)?.is_empty(), Error::Completeness)?;
    r.take(64)?;
    let archive = r.a()?;
    r.u64()?;
    let length = r.u64()?;
    need(length > 0 && length <= j::STREAM_CAP, Error::Bounds)?;
    r.end()?;
    Ok(NativeBinding {
        archive,
        head: digest(head),
    })
}
fn selection(
    e: &Enrollment,
    n: &NativeBinding,
    previous: Option<&Selection>,
    rotate: bool,
) -> Result<Selection> {
    // P1 fields commit the exact native archive and complete joint-head bytes.
    // Native public/private semantics and actual generation remain in the
    // complete descriptor and are checked by the independent native importer.
    if let Some(old) = previous {
        let required_delivery = if rotate {
            [
                old.required_delivery[1],
                old.required_delivery[1]
                    .checked_add(1)
                    .ok_or(Error::Bounds)?,
            ]
        } else {
            old.required_delivery
        };
        Ok(Selection {
            generation: old.generation.checked_add(1).ok_or(Error::Bounds)?,
            identity: e.vault,
            private_head: n.archive,
            public_head: n.head,
            writer_generation: old.writer_generation,
            writer_session: old.writer_session,
            required_delivery,
        })
    } else {
        let mut session = [0; 32];
        getrandom::fill(&mut session).map_err(|_| Error::Random)?;
        Ok(Selection {
            generation: 1,
            identity: e.vault,
            private_head: n.archive,
            public_head: n.head,
            writer_generation: 1,
            writer_session: session,
            required_delivery: [1, 2],
        })
    }
}
struct State {
    local_boot: Vec<u8>,
    local: Vec<u8>,
    recovery: Vec<u8>,
    local_lineage: Vec<u8>,
    recovery_lineage: Vec<u8>,
}
impl State {
    fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = R::new(raw);
        if raw.starts_with(b"PNDRS12S\x02") {
            r.tag(b"PNDRS12S\x02")?;
            let recovery = r.blob(c::CONTAINER_CAP)?.to_vec();
            let recovery_lineage = r.blob(9398)?.to_vec();
            r.end()?;
            return Ok(Self {
                local_boot: Vec::new(),
                local: Vec::new(),
                recovery,
                local_lineage: Vec::new(),
                recovery_lineage,
            });
        }
        r.tag(b"PNDRS12S\x01")?;
        let s = Self {
            local_boot: r.blob(c::CAPSULE_CAP)?.to_vec(),
            local: r.blob(c::CONTAINER_CAP)?.to_vec(),
            recovery: r.blob(c::CONTAINER_CAP)?.to_vec(),
            local_lineage: r.blob(9398)?.to_vec(),
            recovery_lineage: r.blob(9398)?.to_vec(),
        };
        r.end()?;
        Ok(s)
    }
    fn encode(&self) -> Result<Vec<u8>> {
        let mut b = b"PNDRS12S\x01".to_vec();
        for x in [
            &self.local_boot,
            &self.local,
            &self.recovery,
            &self.local_lineage,
            &self.recovery_lineage,
        ] {
            blob(&mut b, x)?;
        }
        Ok(b)
    }
}
fn state(
    owner: &Owner,
    issuer: &ContactIssuer,
    boot: &c::OwnerBootstrap,
    lineage: &RetainedDeliveryLineage,
    local: &SoftwareBackend,
    recovery: &SoftwareBackend,
    local_boot: Vec<u8>,
) -> Result<State> {
    let lg = local.sealing_grant()?;
    let rg = recovery.sealing_grant()?;
    let l = owner.archive(&lg)?;
    let r = owner.archive(&rg)?;
    let plain = lineage.encode_owner_private()?;
    Ok(State {
        local_boot,
        local: c::seal_checkpoint(owner, issuer, boot, &l, &lg)?.encode()?,
        recovery: c::seal_checkpoint(owner, issuer, boot, &r, &rg)?.encode()?,
        local_lineage: local.seal_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &plain)?,
        recovery_lineage: recovery.seal_owner_data(OwnerDataPurpose::DeliveryLineage, 0, &plain)?,
    })
}
fn read_state(path: &Path) -> Result<State> {
    State::decode(&read(path, 256 * 1024)?)
}
fn lineage(b: &SoftwareBackend, e: &Enrollment, raw: &[u8]) -> Result<RetainedDeliveryLineage> {
    RetainedDeliveryLineage::decode_owner_private(
        &b.open_owner_data(OwnerDataPurpose::DeliveryLineage, 0, raw)?,
        e,
    )
}
struct Draft {
    stream: Vec<u8>,
    owner: Vec<u8>,
    native: Vec<u8>,
    lineage: Zeroizing<Vec<u8>>,
    identity: Zeroizing<Vec<u8>>,
    coordinator: Zeroizing<Vec<u8>>,
}
impl Draft {
    fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = R::new(raw);
        r.tag(b"PNDRS12D\x01")?;
        let s = Self {
            stream: r.blob(1500000)?.to_vec(),
            owner: r.blob(p::OWNER_CAP)?.to_vec(),
            native: r.blob(5623)?.to_vec(),
            lineage: Zeroizing::new(r.blob(8192)?.to_vec()),
            identity: Zeroizing::new(r.blob(8192)?.to_vec()),
            coordinator: Zeroizing::new(r.blob(8192)?.to_vec()),
        };
        r.end()?;
        Ok(s)
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut b = Zeroizing::new(b"PNDRS12D\x01".to_vec());
        for x in [
            &self.stream[..],
            &self.owner,
            &self.native,
            &self.lineage,
            &self.identity,
            &self.coordinator,
        ] {
            blob(&mut b, x)?;
        }
        need(b.len() <= DRAFT_CAP, Error::Bounds)?;
        Ok(b)
    }
}
fn object_paths(dir: &Path) -> Result<Vec<PathBuf>> {
    directory(dir)?;
    Ok((0..23)
        .map(|i| dir.join(format!("content-{i:02}")))
        .collect())
}
fn objects(dir: &Path) -> Result<Vec<Vec<u8>>> {
    object_paths(dir)?
        .iter()
        .map(|p| read(p, 65536).map(|x| x.to_vec()))
        .collect()
}
fn associations(path: &Path) -> Result<(usize, [Vec<Vec<u8>>; 2])> {
    let raw = read(path, 6500)?;
    let mut r = R::new(&raw);
    r.tag(b"PNDRS12Y\x01")?;
    let version = r.byte()? as usize;
    need(version < 2, Error::Bounds)?;
    let mut rows = [Vec::new(), Vec::new()];
    for _ in 0..23 {
        rows[0].push(r.take(140)?.to_vec());
        rows[1].push(r.take(140)?.to_vec());
    }
    r.end()?;
    Ok((version, rows))
}
fn identity_sidecar(
    e: &Enrollment,
    boot: [u8; 32],
    descriptor: &[u8],
) -> Result<Zeroizing<Vec<u8>>> {
    let mut out = Zeroizing::new(b"PNDRS12I\x01".to_vec());
    out.extend(e_bytes(e));
    out.extend(boot);
    blob(&mut out, descriptor)?;
    Ok(out)
}
fn controls(raw: &[u8], b: &SoftwareBackend, e: &Enrollment, wide: bool) -> Result<Vec<Vec<u8>>> {
    let mut r = R::new(raw);
    r.tag(if wide {
        b"PNDRS12T\x02"
    } else {
        b"PNDRS12T\x01"
    })?;
    need(r.take(160)? == e_bytes(e), Error::Context)?;
    let n = r.byte()? as usize;
    need(n <= 6, Error::Bounds)?;
    let mut out = Vec::new();
    for slot in 0..n {
        let cipher = r.blob(if wide { 65536 } else { 4096 })?.to_vec();
        if wide {
            b.open_owner_coordinator_packet(slot as u8, &cipher)?;
        } else {
            b.open_owner_data(OwnerDataPurpose::Coordinator, slot as u8, &cipher)?;
        }
        out.push(cipher);
    }
    r.end()?;
    Ok(out)
}
fn control_log(e: &Enrollment, records: &[Vec<u8>], wide: bool) -> Result<Vec<u8>> {
    let mut b = if wide {
        b"PNDRS12T\x02".to_vec()
    } else {
        b"PNDRS12T\x01".to_vec()
    };
    b.extend(e_bytes(e));
    b.push(records.len() as u8);
    for r in records {
        blob(&mut b, r)?;
    }
    Ok(b)
}

fn open_state(
    path: &Path,
    b: &SoftwareBackend,
    e: &Enrollment,
    kit: &c::ProtectedEnrollment,
) -> Result<(c::GuardedPortable, RetainedDeliveryLineage)> {
    let state = read_state(path)?;
    let owner = c::open_recovery(
        b,
        e,
        kit.bootstrap_capsule(),
        &c::PortableArchive::decode(&state.recovery)?,
        None,
    )?;
    let line = lineage(b, e, &state.recovery_lineage)?;
    owner.verify_retained_delivery(&line)?;
    Ok((owner, line))
}

/// Preserve the actual second authenticated record verbatim. The current pair
/// [3,4] and retained pair [2,3] then lack exactly the original generation1.
fn missing_oldest_retained(raw: &[u8], e: &Enrollment) -> Result<Zeroizing<Vec<u8>>> {
    let mut r = R::new(raw);
    r.tag(b"PNDRS12L\x01")?;
    need(r.take(160)? == e_bytes(e), Error::Context)?;
    need(r.byte()? == 2, Error::Completeness)?;
    let header = r.at;
    // Descriptor1+8+32+4+32, unwrap seed32, then bounded sealed frame.
    r.take(77 + 32)?;
    r.blob(8192)?;
    let second = r.at;
    r.take(77 + 32)?;
    r.blob(8192)?;
    r.end()?;
    let mut out = Zeroizing::new(raw[..header].to_vec());
    out[header - 1] = 1;
    out.extend_from_slice(&raw[second..]);
    // Strict decoding authenticates the surviving actual record. This is not
    // a bit-flip or MAC failure; complete semantic lineage will reject it.
    RetainedDeliveryLineage::decode_owner_private(&out, e)?;
    Ok(out)
}

struct CompatibilityOwner {
    owner: c::GuardedPortable,
    lineage: RetainedDeliveryLineage,
    descriptor: Zeroizing<Vec<u8>>,
}
fn compatibility_owner(
    raw: &[u8],
    b: &SoftwareBackend,
    e: &Enrollment,
    kit: &c::ProtectedEnrollment,
    bootstrap_identity: [u8; 32],
) -> Result<CompatibilityOwner> {
    let mut r = R::new(raw);
    r.tag(b"PNDRS12U\x01")?;
    let current = r.blob(p::OWNER_CAP)?;
    let identity = r.blob(8192)?;
    let lineage = RetainedDeliveryLineage::decode_owner_private(r.blob(8192)?, e)?;
    r.blob(8192)?;
    r.end()?;
    let owner = c::open_recovery(
        b,
        e,
        kit.bootstrap_capsule(),
        &c::PortableArchive::decode(current)?,
        None,
    )?;
    owner.verify_retained_delivery(&lineage)?;
    let mut identity = R::new(identity);
    identity.tag(b"PNDRS12I\x01")?;
    need(identity.take(160)? == e_bytes(e), Error::Context)?;
    need(identity.a::<32>()? == bootstrap_identity, Error::Context)?;
    let descriptor = Zeroizing::new(identity.blob(4096)?.to_vec());
    identity.end()?;
    let native = native_binding(&descriptor, e)?;
    owner.check_native_descriptor_bytes(&descriptor)?;
    need(
        native.archive == owner.selection().private_head
            && native.head == owner.selection().public_head,
        Error::Context,
    )?;
    Ok(CompatibilityOwner {
        owner,
        lineage,
        descriptor,
    })
}

fn run(plan: &[u8]) -> Result<()> {
    let mut r = R::new(plan);
    r.tag(b"PNDRS12X\x01")?;
    let role = r.byte()?;
    let original_path = r.path()?;
    let e = enrollment(&read(&original_path, 160)?)?;
    match role {
        1 => {
            let input = r.path()?;
            let native_seed = r.path()?;
            let descriptor = r.path()?;
            let rb = r.path()?;
            let lb = r.path()?;
            let ko = r.path()?;
            let so = r.path()?;
            r.end()?;
            outputs(&[rb.clone(), lb.clone(), ko.clone(), so.clone()])?;
            let input = read(&input, 16384)?;
            let mut source = R::new(&input);
            need(source.take(160)? == e_bytes(&e), Error::Context)?;
            let retrieval = source.blob(c::BOOTSTRAP_CAP)?;
            let journals = source.blob(c::JOURNAL_EXTENSION_CAP)?;
            let repairs = source.blob(c::REPAIR_EXTENSION_CAP)?;
            source.end()?;
            let descriptor = read(&descriptor, 4096)?;
            let binding = native_binding(&descriptor, &e)?;
            let seed = read(&native_seed, 32)?;
            let seed: &[u8; 32] = seed.as_slice().try_into().map_err(|_| Error::Encoding)?;
            let issuer = ContactIssuer::generate().map_err(|_| Error::Crypto)?;
            let boot = c::OwnerBootstrap::from_retrieval(&e, issuer.public_key(), retrieval)?;
            let original = c::OwnerProtectedEnrollment::from_original(
                c::OwnerBootstrap::parse(&boot.encode(), &e)?,
                journals,
                repairs,
            )?;
            let recovery = SoftwareBackend::enroll(e.clone(), Route::Recovery)?;
            let local = SoftwareBackend::enroll(e.clone(), Route::Local)?;
            let protected = c::seal_protected_enrollment(&original, &recovery.sealing_grant()?)?;
            let mut discovery = [0; 96];
            discovery[..32].copy_from_slice(&e.vault);
            discovery[32..64].copy_from_slice(&boot.identity());
            getrandom::fill(&mut discovery[64..]).map_err(|_| Error::Random)?;
            let owner = Owner::enroll_original_native(
                e.clone(),
                selection(&e, &binding, None, false)?,
                seed,
                discovery,
                &descriptor,
                &recovery.sealing_grant()?,
            )?;
            let line = RetainedDeliveryLineage::original(e.clone());
            let local_boot = c::seal_bootstrap(&boot, &local.sealing_grant()?)?.encode()?;
            let s = state(&owner, &issuer, &boot, &line, &local, &recovery, local_boot)?;
            recovery.write_owner_private_new(&rb)?;
            local.write_owner_private_new(&lb)?;
            write(&ko, &protected.encode()?)?;
            write(&so, &s.encode()?)?;
            println!("X_ORIGINAL_ENROLLMENT_COMPLETE=true");
        }
        2 => {
            let rb = r.path()?;
            let lb = r.path()?;
            let prior = r.path()?;
            let descriptor = r.path()?;
            let rotate = r.byte()?;
            need(rotate <= 1, Error::Encoding)?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let recovery = backend(&rb, &e, Route::Recovery)?;
            let local = backend(&lb, &e, Route::Local)?;
            let prior = read_state(&prior)?;
            let current = c::open_local(
                &local,
                &e,
                &c::RootCapsule::decode(&prior.local_boot)?,
                &c::PortableArchive::decode(&prior.local)?,
            )?;
            let mut line = lineage(&local, &e, &prior.local_lineage)?;
            let descriptor = read(&descriptor, 4096)?;
            let binding = native_binding(&descriptor, &e)?;
            let next = current.owner().next_snapshot(
                selection(&e, &binding, Some(current.owner().selection()), rotate == 1)?,
                &descriptor,
                rotate == 1,
                &mut line,
                &recovery.sealing_grant()?,
            )?;
            let boot = c::OwnerBootstrap::from_retrieval(
                &e,
                current.issuer().public_key(),
                &current.discovery().export_retrieval(),
            )?;
            let s = state(
                &next,
                current.issuer(),
                &boot,
                &line,
                &local,
                &recovery,
                prior.local_boot,
            )?;
            write(&out, &s.encode()?)?;
            println!("X_OWNER_SNAPSHOT_COMPLETE=true");
            println!("X_DELIVERY_ROTATION_PERFORMED={}", rotate == 1);
        }
        3 => {
            let rb = r.path()?;
            let kp = r.path()?;
            let sp = r.path()?;
            let descriptor = r.path()?;
            let native_archive = r.path()?;
            let cp = r.path()?;
            let dir = r.path()?;
            let out = r.path()?;
            r.end()?;
            let paths = object_paths(&dir)?;
            let mut targets = paths.clone();
            targets.push(out.clone());
            outputs(&targets)?;
            let recovery = backend(&rb, &e, Route::Recovery)?;
            let (k, original) = kit(&kp, &recovery, &e)?;
            let s = read_state(&sp)?;
            let container = c::PortableArchive::decode(&s.recovery)?;
            let owner = c::open_recovery(&recovery, &e, k.bootstrap_capsule(), &container, None)?;
            let line = lineage(&recovery, &e, &s.recovery_lineage)?;
            owner.verify_retained_delivery(&line)?;
            let descriptor = read(&descriptor, 4096)?;
            let binding = native_binding(&descriptor, &e)?;
            need(
                owner.selection().private_head == binding.archive
                    && owner.selection().public_head == binding.head,
                Error::Context,
            )?;
            let native = read(&native_archive, j::STREAM_CAP as usize)?;
            let mut stream = Vec::new();
            let (capsule, measure) = j::seal_archive(
                &recovery.sealing_grant()?,
                &descriptor,
                &mut Cursor::new(&*native),
                &mut stream,
            )?;
            let packed = p::PackedContent::pack(&stream, &s.recovery)?;
            let draft = Draft {
                stream,
                owner: s.recovery,
                native: capsule.encode()?,
                lineage: line.encode_owner_private()?,
                identity: identity_sidecar(&e, original.bootstrap_identity(), &descriptor)?,
                coordinator: read(&cp, 8192)?,
            };
            need(!draft.coordinator.is_empty(), Error::Completeness)?;
            for (path, bytes) in paths.iter().zip(packed.objects()) {
                write(path, bytes)?;
            }
            write(&out, &draft.encode()?)?;
            println!("X_CONTENT_OBJECTS={}", packed.objects().len());
            println!("X_NATIVE_PIECES={}", measure.pieces);
            println!("X_NATIVE_BYTES={}", measure.bytes);
        }
        4 => {
            let rb = r.path()?;
            let kp = r.path()?;
            let dp = r.path()?;
            let dir = r.path()?;
            let ap = r.path()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let b = backend(&rb, &e, Route::Recovery)?;
            let (_, k) = kit(&kp, &b, &e)?;
            let (pins, grants) = k.packed_service_scopes()?;
            let draft = Draft::decode(&read(&dp, DRAFT_CAP)?)?;
            let packed = p::PackedContent::pack(&draft.stream, &draft.owner)?;
            need(objects(&dir)? == packed.objects(), Error::Completeness)?;
            let (version, rows) = associations(&ap)?;
            let associations = p::ContentAssociations::from_association_bytes(pins, rows, &packed)?;
            associations.check_original_grants(version, grants)?;
            let native = j::Capsule::decode(&draft.native)?;
            let root = p::seal_root(
                &b.sealing_grant()?,
                &packed,
                &associations,
                &native,
                [&draft.identity, &draft.lineage, &draft.coordinator],
            )?;
            p::admit(&[packed.footprint(root.len())?], &[])?;
            write(&out, &root)?;
            println!("X_ROOT_SEALED_AFTER_ASSOCIATIONS=true");
            println!("X_ROOT_BYTES={}", root.len());
        }
        5 => {
            let before = v::metrics();
            let contact_before = cec_crypto::pndr_contacts::metrics();
            // Scope the actual factories across every typed refusal as well as
            // success. Main emits the existing refusal class after these deltas.
            let recovered = (|| -> Result<()> {
                let rb = r.path()?;
                let kp = r.path()?;
                let rp = r.path()?;
                let dir = r.path()?;
                let ap = r.path()?;
                let provider = r.byte()? as usize;
                need(provider < 2, Error::Bounds)?;
                let archive_out = r.path()?;
                let descriptor_out = r.path()?;
                let owner_out = r.path()?;
                r.end()?;
                outputs(&[
                    archive_out.clone(),
                    descriptor_out.clone(),
                    owner_out.clone(),
                ])?;
                let b = backend(&rb, &e, Route::Recovery)?;
                let (k, original) = kit(&kp, &b, &e)?;
                let (pins, grants) = original.packed_service_scopes()?;
                let root = p::open_root(&b, &e, &read(&rp, p::ROOT_CAP)?, pins)?;
                let (version, rows) = associations(&ap)?;
                let fetched = objects(&dir)?;
                let mut stream = Vec::new();
                let mut owner = Vec::new();
                root.reconstruct(
                    &pins[provider],
                    &fetched,
                    &rows[provider],
                    &mut stream,
                    &mut owner,
                )?;
                let canonical = p::PackedContent::pack(&stream, &owner)?;
                p::ContentAssociations::from_association_bytes(pins, rows, &canonical)?
                    .check_original_grants(version, grants)?;
                let recovered = c::open_recovery(
                    &b,
                    &e,
                    k.bootstrap_capsule(),
                    &c::PortableArchive::decode(&owner)?,
                    None,
                )?;
                let mut data = Zeroizing::new(b"PNDRS12U\x01".to_vec());
                blob(&mut data, &owner)?;
                let (inspection, expected_descriptor) = root.with_sidecars(|sidecars| {
                    let mut ir = R::new(sidecars[0]);
                    ir.tag(b"PNDRS12I\x01")?;
                    need(ir.take(160)? == e_bytes(&e), Error::Context)?;
                    need(
                        ir.a::<32>()? == original.bootstrap_identity(),
                        Error::Context,
                    )?;
                    let descriptor = ir.blob(4096)?;
                    ir.end()?;
                    let binding = native_binding(descriptor, &e)?;
                    need(
                        binding.archive == recovered.selection().private_head
                            && binding.head == recovered.selection().public_head,
                        Error::Context,
                    )?;
                    let line = RetainedDeliveryLineage::decode_owner_private(sidecars[1], &e)?;
                    let inspection = recovered.verify_retained_delivery(&line)?;
                    for part in sidecars {
                        blob(&mut data, part)?;
                    }
                    Ok((inspection, Zeroizing::new(descriptor.to_vec())))
                })?;
                let authenticated = j::authenticate_to(
                    &b,
                    &e,
                    root.native_capsule(),
                    &mut Cursor::new(stream),
                    &archive_out,
                )?;
                authenticated.check_descriptor_binding(&expected_descriptor)?;
                authenticated.write_descriptor_owner_private_new(&descriptor_out)?;
                write(&owner_out, &data)?;
                let after = v::metrics();
                let contact_after = cec_crypto::pndr_contacts::metrics();
                need(
                    after.root_keygen == before.root_keygen
                        && after.native_keygen == before.native_keygen
                        && after.delivery_keygen == before.delivery_keygen
                        && contact_before.keys == contact_after.keys,
                    Error::Completeness,
                )?;
                println!(
                    "X_RESTORE_NATIVE_KEYGEN={}",
                    after.native_keygen - before.native_keygen
                );
                println!("X_RESTORED_DELIVERY_GENERATIONS={}", inspection.generations);
                println!("X_RESTORED_ROTATIONS={}", inspection.rotations);
                println!("X_OWNER_RECOVERY_GUARDED=true");
                Ok(())
            })();
            let after = v::metrics();
            let contact_after = cec_crypto::pndr_contacts::metrics();
            println!(
                "X_RESTORE_ROOT_KEYGEN={}",
                after.root_keygen - before.root_keygen
            );
            println!(
                "X_RESTORE_DELIVERY_KEYGEN={}",
                after.delivery_keygen - before.delivery_keygen
            );
            println!(
                "X_RESTORE_CONTACT_KEYGEN={}",
                contact_after.keys - contact_before.keys
            );
            recovered?;
        }
        6 | 9 => {
            let wide = role == 9;
            let bp = r.path()?;
            let slot = r.byte()?;
            need(slot < 6, Error::Bounds)?;
            let preimage = r.path()?;
            let old = r.blob(1000)?;
            let old = if old.is_empty() {
                None
            } else {
                let s = std::str::from_utf8(old).map_err(|_| Error::Encoding)?;
                let p = PathBuf::from(s);
                inside(&p)?;
                Some(p)
            };
            let log_out = r.path()?;
            let cipher_out = r.path()?;
            r.end()?;
            outputs(&[log_out.clone(), cipher_out.clone()])?;
            let b = backend(&bp, &e, Route::Recovery)?;
            let mut records = if let Some(old) = old {
                controls(
                    &read(&old, if wide { 400000 } else { 25000 })?,
                    &b,
                    &e,
                    wide,
                )?
            } else {
                Vec::new()
            };
            let preimage = read(&preimage, if wide { 32768 } else { 2890 })?;
            let retry = (slot as usize) < records.len();
            let cipher = if retry {
                let retained = &records[slot as usize];
                let plain = if wide {
                    b.open_owner_coordinator_packet(slot, retained)?
                } else {
                    b.open_owner_data(OwnerDataPurpose::Coordinator, slot, retained)?
                };
                need(plain.as_slice() == preimage.as_slice(), Error::Fork)?;
                retained.clone()
            } else {
                need(
                    slot as usize == records.len() && records.len() < 6,
                    Error::Bounds,
                )?;
                let c = if wide {
                    b.seal_owner_coordinator_packet(slot, &preimage)?
                } else {
                    b.seal_owner_data(OwnerDataPurpose::Coordinator, slot, &preimage)?
                };
                records.push(c.clone());
                c
            };
            write(&log_out, &control_log(&e, &records, wide)?)?;
            write(&cipher_out, &cipher)?;
            println!("X_CONTROL_EXACT_RETRY={retry}");
            println!("X_CONTROL_COUNT={}", records.len());
        }
        7 | 10 => {
            let wide = role == 10;
            let bp = r.path()?;
            let slot = r.byte()?;
            let cipher = r.path()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let b = backend(&bp, &e, Route::Recovery)?;
            let raw = read(&cipher, if wide { 65536 } else { 4096 })?;
            let plain = if wide {
                b.open_owner_coordinator_packet(slot, &raw)?
            } else {
                b.open_owner_data(OwnerDataPurpose::Coordinator, slot, &raw)?
            };
            write(&out, &plain)?;
            println!("X_CONTROL_PREIMAGE_AUTHENTICATED=true");
        }
        8 => {
            let bp = r.path()?;
            let kp = r.path()?;
            let service = r.byte()? as usize;
            let kind = r.byte()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            need(service < 2, Error::Bounds)?;
            let b = backend(&bp, &e, Route::Recovery)?;
            let (_, k) = kit(&kp, &b, &e)?;
            let (pins, _) = k.packed_service_scopes()?;
            let grant = match kind {
                1 => k.discovery().export_retrieval(),
                2 => k
                    .journal_grant(&pins[service], JournalAccess::Read)?
                    .export_original(),
                3 => k
                    .journal_grant(&pins[service], JournalAccess::Recovery)?
                    .export_original(),
                4 => k.repair_grant(&pins[service])?.export_original(),
                _ => return Err(Error::Domain),
            };
            write(&out, &grant)?;
            println!("X_ORIGINAL_TYPED_GRANT_EXPORTED=true");
        }
        11 => {
            let bp = r.path()?;
            let kp = r.path()?;
            let recovered = r.path()?;
            let descriptor = r.path()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let b = backend(&bp, &e, Route::Recovery)?;
            let (k, _) = kit(&kp, &b, &e)?;
            let recovered = read(&recovered, 100000)?;
            let mut rr = R::new(&recovered);
            rr.tag(b"PNDRS12U\x01")?;
            let current = rr.blob(p::OWNER_CAP)?;
            let _old_identity = rr.blob(8192)?;
            let old_lineage = rr.blob(8192)?;
            let _coordinator = rr.blob(8192)?;
            rr.end()?;
            let owner = c::open_recovery(
                &b,
                &e,
                k.bootstrap_capsule(),
                &c::PortableArchive::decode(current)?,
                None,
            )?;
            let mut line = RetainedDeliveryLineage::decode_owner_private(old_lineage, &e)?;
            owner.verify_retained_delivery(&line)?;
            let descriptor = read(&descriptor, 4096)?;
            let binding = native_binding(&descriptor, &e)?;
            let next = owner.next_guarded_checkpoint(
                &b,
                selection(&e, &binding, Some(owner.selection()), false)?,
                &descriptor,
                &mut line,
            )?;
            let mut state = b"PNDRS12S\x02".to_vec();
            blob(&mut state, &next.encode()?)?;
            blob(
                &mut state,
                &b.seal_owner_data(
                    OwnerDataPurpose::DeliveryLineage,
                    0,
                    &line.encode_owner_private()?,
                )?,
            )?;
            write(&out, &state)?;
            println!("X_RECOVERED_SNAPSHOT_GUARDED=true");
        }
        12 => {
            let bp = r.path()?;
            let kp = r.path()?;
            let original_state = r.path()?;
            let expected_state = r.path()?;
            let recovered_data = r.path()?;
            let expected_descriptor = r.path()?;
            let recovered_descriptor = r.path()?;
            let archive = r.path()?;
            r.end()?;
            let before = v::metrics();
            let contacts_before = cec_crypto::pndr_contacts::metrics();
            let b = backend(&bp, &e, Route::Recovery)?;
            let (k, original_kit) = kit(&kp, &b, &e)?;
            let (original, _) = open_state(&original_state, &b, &e, &k)?;
            let (expected, expected_line) = open_state(&expected_state, &b, &e, &k)?;
            let data = read(&recovered_data, 100000)?;
            let mut rr = R::new(&data);
            rr.tag(b"PNDRS12U\x01")?;
            let current = rr.blob(p::OWNER_CAP)?;
            need(
                current == read_state(&expected_state)?.recovery.as_slice(),
                Error::Context,
            )?;
            let identity = rr.blob(8192)?;
            let line = RetainedDeliveryLineage::decode_owner_private(rr.blob(8192)?, &e)?;
            rr.blob(8192)?;
            rr.end()?;
            let actual = c::open_recovery(
                &b,
                &e,
                k.bootstrap_capsule(),
                &c::PortableArchive::decode(current)?,
                None,
            )?;
            let inspection = actual.check_original_and_exact_material(
                &original,
                &expected,
                &line,
                &expected_line,
            )?;
            let wanted = read(&expected_descriptor, 4096)?;
            let restored = read(&recovered_descriptor, 4096)?;
            need(wanted.as_slice() == restored.as_slice(), Error::Context)?;
            let binding = native_binding(&restored, &e)?;
            actual.check_native_descriptor_bytes(&restored)?;
            expected.check_native_descriptor_bytes(&wanted)?;
            need(
                binding.archive == actual.selection().private_head
                    && binding.head == actual.selection().public_head,
                Error::Context,
            )?;
            let mut ir = R::new(identity);
            ir.tag(b"PNDRS12I\x01")?;
            need(ir.take(160)? == e_bytes(&e), Error::Context)?;
            need(
                ir.a::<32>()? == original_kit.bootstrap_identity(),
                Error::Context,
            )?;
            need(ir.blob(4096)? == restored.as_slice(), Error::Context)?;
            ir.end()?;
            let mut tail = R::new(&restored[restored.len() - 16..]);
            let rows = tail.u64()?;
            let length = tail.u64()?;
            let archive = read(&archive, j::STREAM_CAP as usize)?;
            need(
                archive.len() as u64 == length && digest(&archive) == binding.archive,
                Error::Context,
            )?;
            need(
                !actual.latest_history_verified()
                    && actual.request_live_spending() == Err(Error::Guarded)
                    && actual.request_live_writer() == Err(Error::Guarded)
                    && actual.request_contact_refresh() == Err(Error::Guarded),
                Error::Guarded,
            )?;
            let after = v::metrics();
            let contacts_after = cec_crypto::pndr_contacts::metrics();
            need(
                after.root_keygen == before.root_keygen
                    && after.domain_keygen == before.domain_keygen
                    && after.native_keygen == before.native_keygen
                    && after.delivery_keygen == before.delivery_keygen
                    && contacts_after.keys == contacts_before.keys,
                Error::Completeness,
            )?;
            println!("X_CHECK_ORIGINAL_CONTACT_IDENTITY=true");
            println!("X_CHECK_ORIGINAL_SPENDING_VIEWING_KEYS=true");
            println!("X_CHECK_ORIGINAL_DELIVERY_KEYS=true");
            println!("X_CHECK_EXACT_LATER_OWNER_MATERIAL=true");
            println!("X_CHECK_EXACT_NATIVE_DESCRIPTOR=true");
            println!("X_CHECK_EXACT_NATIVE_ARCHIVE=true");
            println!("X_CHECK_OWNER_REMAINS_GUARDED=true");
            println!("X_CHECK_DELIVERY_GENERATIONS={}", inspection.generations);
            println!("X_CHECK_ROTATIONS={}", inspection.rotations);
            println!("X_CHECK_NATIVE_ROWS={rows}");
            println!("X_CHECK_NATIVE_ARCHIVE_BYTES={length}");
            println!("X_CHECK_ROOT_KEYGEN=0");
            println!("X_CHECK_DOMAIN_KEYGEN=0");
            println!("X_CHECK_NATIVE_KEYGEN=0");
            println!("X_CHECK_DELIVERY_KEYGEN=0");
            println!("X_CHECK_CONTACT_KEYGEN=0");
        }
        13 => {
            let rb = r.path()?;
            let kp = r.path()?;
            let dp = r.path()?;
            let dir = r.path()?;
            let ap = r.path()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let b = backend(&rb, &e, Route::Recovery)?;
            let (kit, original) = kit(&kp, &b, &e)?;
            let (pins, grants) = original.packed_service_scopes()?;
            let draft = Draft::decode(&read(&dp, DRAFT_CAP)?)?;
            let positive = c::open_recovery(
                &b,
                &e,
                kit.bootstrap_capsule(),
                &c::PortableArchive::decode(&draft.owner)?,
                None,
            )?;
            let complete = RetainedDeliveryLineage::decode_owner_private(&draft.lineage, &e)?;
            let inspection = positive.verify_retained_delivery(&complete)?;
            need(
                inspection.rotations == 2 && inspection.generations == 4,
                Error::Completeness,
            )?;
            let missing = missing_oldest_retained(&draft.lineage, &e)?;
            let negative = RetainedDeliveryLineage::decode_owner_private(&missing, &e)?;
            need(
                matches!(
                    negative.open_retained_delivery(1, &[]),
                    Err(Error::Completeness)
                ),
                Error::Completeness,
            )?;
            need(
                matches!(
                    positive.verify_retained_delivery(&negative),
                    Err(Error::Completeness)
                ),
                Error::Completeness,
            )?;
            let packed = p::PackedContent::pack(&draft.stream, &draft.owner)?;
            need(objects(&dir)? == packed.objects(), Error::Completeness)?;
            let (version, rows) = associations(&ap)?;
            let associations = p::ContentAssociations::from_association_bytes(pins, rows, &packed)?;
            associations.check_original_grants(version, grants)?;
            let native = j::Capsule::decode(&draft.native)?;
            let root = p::seal_root(
                &b.sealing_grant()?,
                &packed,
                &associations,
                &native,
                [&draft.identity, &missing, &draft.coordinator],
            )?;
            p::open_root(&b, &e, &root, pins)?.with_sidecars(|sidecars| {
                need(
                    sidecars[0] == draft.identity.as_slice()
                        && sidecars[1] == missing.as_slice()
                        && sidecars[2] == draft.coordinator.as_slice(),
                    Error::Context,
                )?;
                let actual = RetainedDeliveryLineage::decode_owner_private(sidecars[1], &e)?;
                need(
                    matches!(
                        positive.verify_retained_delivery(&actual),
                        Err(Error::Completeness)
                    ),
                    Error::Completeness,
                )
            })?;
            p::admit(&[packed.footprint(root.len())?], &[])?;
            write(&out, &root)?;
            println!("X_NEGATIVE_POSITIVE_ROTATIONS=2");
            println!("X_NEGATIVE_OMITTED_DELIVERY_GENERATION=1");
            println!("X_NEGATIVE_RETAINED_RECORD_AUTHENTICATED=true");
            println!("X_NEGATIVE_OWNER_ROOT_AUTHENTICATED=true");
            println!("X_NEGATIVE_EXPECTED_SEMANTIC_REFUSAL_CLASS=7");
        }
        14 => {
            let bp = r.path()?;
            let kp = r.path()?;
            let current_path = r.path()?;
            let candidate_path = r.path()?;
            let result_out = r.path()?;
            r.end()?;
            outputs(&[result_out.clone()])?;
            let before = v::metrics();
            let contacts_before = cec_crypto::pndr_contacts::metrics();
            let b = backend(&bp, &e, Route::Recovery)?;
            let (kit, original) = kit(&kp, &b, &e)?;
            let current_raw = read(&current_path, 100000)?;
            let candidate_raw = read(&candidate_path, 100000)?;
            let current =
                compatibility_owner(&current_raw, &b, &e, &kit, original.bootstrap_identity())?;
            let candidate =
                compatibility_owner(&candidate_raw, &b, &e, &kit, original.bootstrap_identity())?;
            let compatible = current.owner.check_successor_material(
                &candidate.owner,
                &current.lineage,
                &candidate.lineage,
            )?;
            let mut result = b"PNDRS12A\x01".to_vec();
            result.extend(e_bytes(&e));
            result.extend(digest(&current_raw));
            result.extend(digest(&candidate_raw));
            result.extend(digest(&current.descriptor));
            result.extend(digest(&candidate.descriptor));
            result.extend(current.owner.selection().private_head);
            result.extend(candidate.owner.selection().private_head);
            result.extend(current.owner.selection().generation.to_be_bytes());
            result.extend(candidate.owner.selection().generation.to_be_bytes());
            result.push(u8::try_from(compatible.current_generations).map_err(|_| Error::Bounds)?);
            result.push(u8::try_from(compatible.candidate_generations).map_err(|_| Error::Bounds)?);
            need(result.len() == 379, Error::Encoding)?;
            let after = v::metrics();
            let contacts_after = cec_crypto::pndr_contacts::metrics();
            need(
                after.root_keygen == before.root_keygen
                    && after.domain_keygen == before.domain_keygen
                    && after.native_keygen == before.native_keygen
                    && after.delivery_keygen == before.delivery_keygen
                    && contacts_after.keys == contacts_before.keys,
                Error::Completeness,
            )?;
            write(&result_out, &result)?;
            println!("X_COMPATIBILITY_RESULT_BYTES=379");
            println!(
                "X_COMPATIBILITY_CURRENT_DELIVERY_GENERATIONS={}",
                compatible.current_generations
            );
            println!(
                "X_COMPATIBILITY_CANDIDATE_DELIVERY_GENERATIONS={}",
                compatible.candidate_generations
            );
        }
        15 => {
            let rb = r.path()?;
            let kp = r.path()?;
            let dp = r.path()?;
            let dir = r.path()?;
            let ap = r.path()?;
            let lb = r.path()?;
            let initial_state = r.path()?;
            let out = r.path()?;
            r.end()?;
            outputs(&[out.clone()])?;
            let before = v::metrics();
            let contact_before = cec_crypto::pndr_contacts::metrics();
            let b = backend(&rb, &e, Route::Recovery)?;
            let local = backend(&lb, &e, Route::Local)?;
            let (kit, original) = kit(&kp, &b, &e)?;
            let (pins, grants) = original.packed_service_scopes()?;
            let draft = Draft::decode(&read(&dp, DRAFT_CAP)?)?;
            let positive = c::open_recovery(
                &b,
                &e,
                kit.bootstrap_capsule(),
                &c::PortableArchive::decode(&draft.owner)?,
                None,
            )?;
            let complete = RetainedDeliveryLineage::decode_owner_private(&draft.lineage, &e)?;
            let (original_owner, _) = open_state(&initial_state, &b, &e, &kit)?;
            positive.check_original_and_exact_material(
                &original_owner,
                &positive,
                &complete,
                &complete,
            )?;
            let initial = read_state(&initial_state)?;
            let producer = c::open_local(
                &local,
                &e,
                &c::RootCapsule::decode(&initial.local_boot)?,
                &c::PortableArchive::decode(&initial.local)?,
            )?;
            need(
                producer.owner().selection().required_delivery == [1, 2],
                Error::Completeness,
            )?;
            let mut sibling_lineage = lineage(&local, &e, &initial.local_lineage)?;
            let mut identity = R::new(&draft.identity);
            identity.tag(b"PNDRS12I\x01")?;
            need(identity.take(160)? == e_bytes(&e), Error::Context)?;
            need(
                identity.a::<32>()? == original.bootstrap_identity(),
                Error::Context,
            )?;
            let descriptor = identity.blob(4096)?;
            identity.end()?;
            let native_binding = native_binding(descriptor, &e)?;
            positive.check_native_descriptor_bytes(descriptor)?;
            let sibling = producer.owner().next_snapshot(
                selection(
                    &e,
                    &native_binding,
                    Some(producer.owner().selection()),
                    true,
                )?,
                descriptor,
                true,
                &mut sibling_lineage,
                &b.sealing_grant()?,
            )?;
            let forked =
                positive.conflicting_middle_fixture(&complete, &sibling, producer.issuer())?;
            let forked = forked.encode_owner_private()?;
            let packed = p::PackedContent::pack(&draft.stream, &draft.owner)?;
            need(objects(&dir)? == packed.objects(), Error::Completeness)?;
            let (version, rows) = associations(&ap)?;
            let associations = p::ContentAssociations::from_association_bytes(pins, rows, &packed)?;
            associations.check_original_grants(version, grants)?;
            let native = j::Capsule::decode(&draft.native)?;
            let root = p::seal_root(
                &b.sealing_grant()?,
                &packed,
                &associations,
                &native,
                [&draft.identity, &forked, &draft.coordinator],
            )?;
            p::open_root(&b, &e, &root, pins)?.with_sidecars(|sidecars| {
                need(
                    sidecars[0] == draft.identity.as_slice()
                        && sidecars[1] == forked.as_slice()
                        && sidecars[2] == draft.coordinator.as_slice(),
                    Error::Context,
                )?;
                let authenticated = RetainedDeliveryLineage::decode_owner_private(sidecars[1], &e)?;
                need(
                    matches!(
                        positive.verify_retained_delivery(&authenticated),
                        Err(Error::Fork)
                    ),
                    Error::Completeness,
                )
            })?;
            positive.verify_retained_delivery(&complete)?;
            p::admit(&[packed.footprint(root.len())?], &[])?;
            let after = v::metrics();
            let contact_after = cec_crypto::pndr_contacts::metrics();
            let rotations = after
                .delivery_keygen
                .checked_sub(before.delivery_keygen)
                .ok_or(Error::Bounds)?;
            let rewraps = after
                .domain_keygen
                .checked_sub(before.domain_keygen)
                .ok_or(Error::Bounds)?;
            need(
                rotations == 1
                    && rewraps == 5
                    && after.root_keygen == before.root_keygen
                    && after.credential_random == before.credential_random
                    && contact_after.keys == contact_before.keys,
                Error::Completeness,
            )?;
            write(&out, &root)?;
            println!("X_FORK_FIXTURE_PRODUCER_ROTATIONS={rotations}");
            println!("X_FORK_FIXTURE_DOMAIN_REWRAPS={rewraps}");
            println!(
                "X_FORK_FIXTURE_CONTACT_KEYGEN_DELTA={}",
                contact_after.keys - contact_before.keys
            );
            println!(
                "X_FORK_FIXTURE_ROOT_KEYGEN_DELTA={}",
                after.root_keygen - before.root_keygen
            );
            println!("X_FORK_FIXTURE_NATIVE_KEY_IDENTITY_UNCHANGED=true");
            println!("X_FORK_FIXTURE_OLDEST_RECORD_UNCHANGED=true");
            println!("X_FORK_FIXTURE_AUTHENTICATED_MIDDLE_RECORD=true");
            println!("X_FORK_FIXTURE_EXPECTED_SEMANTIC_REFUSAL_CLASS=5");
        }
        _ => return Err(Error::Encoding),
    }
    Ok(())
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("X_OWNER_PANIC")));
    let args: Vec<_> = std::env::args_os().collect();
    let result = if args.len() == 2 {
        read(Path::new(&args[1]), 65536).and_then(|p| run(&p))
    } else {
        Err(Error::Encoding)
    };
    if let Err(error) = result {
        let code = match error {
            Error::Bounds => 1,
            Error::Storage => 2,
            Error::Context => 3,
            Error::Encoding => 4,
            Error::Fork => 5,
            Error::Rollback => 6,
            Error::Completeness => 7,
            Error::Permission | Error::Guarded => 8,
            _ => 9,
        };
        println!("X_OWNER_REFUSED_CLASS={code}");
        std::process::exit(10);
    }
}

#[cfg(test)]
mod root_tests {
    use super::*;
    #[test]
    fn opt_in_root_is_s13_only_and_default_remains_legacy() {
        assert_eq!(root_path(None).unwrap(), PathBuf::from(W));
        let fresh = format!("{S13_W}/regression-owner");
        assert_eq!(
            root_path(Some(std::ffi::OsStr::new(&fresh))).unwrap(),
            PathBuf::from(&fresh)
        );
        for invalid in [
            "",
            "/tmp/private",
            W,
            S13_W,
            &format!("{S13_W}0/wrong"),
            &format!("{S13_W}/../wrong"),
            &format!("{S13_W}/./wrong"),
            &format!("{S13_W}//wrong"),
            &format!("{S13_W}/wrong/"),
            &format!("{S13_W}/wrong\0"),
        ] {
            assert!(matches!(
                root_path(Some(std::ffi::OsStr::new(invalid))),
                Err(Error::Storage)
            ));
        }
    }
}
