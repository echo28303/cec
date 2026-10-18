//! S13 detached-input authentication only. This does not make a legacy kit
//! migration-capable and never returns current-writer authority.
//!
//! Invocation: s13-owner PRIVATE_PLAN. PNDRS13X\x01, role5:u8, followed by
//! u32BE-length UTF8 paths: original160, recovery-backend, original-kit, root,
//! content-directory, associations; provider:u8; native-archive-out,
//! descriptor-out, owner-data-out. All paths belong to the private S13 attempt.
//! Outputs retain PNDRS12U\x01 compatibility for the guarded native consumer.
use pndr_private::authority_vault::{self as v, recovery_contents as c, *};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::{Cursor, Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
use zeroize::Zeroizing;
#[allow(dead_code)]
#[path = "../owner_transport.rs"]
mod transport;

const ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01";
const S21_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01";
const S20_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01";
const TAG: &[u8] = b"PNDRS13X\x01";

fn need(ok: bool, error: Error) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
struct Reader<'a> {
    bytes: &'a [u8],
    offset: usize,
}
impl<'a> Reader<'a> {
    fn new(bytes: &'a [u8]) -> Self {
        Self { bytes, offset: 0 }
    }
    fn take(&mut self, count: usize) -> Result<&'a [u8]> {
        let end = self.offset.checked_add(count).ok_or(Error::Bounds)?;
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
        let count = u32::from_be_bytes(self.array()?) as usize;
        need(count <= cap, Error::Bounds)?;
        self.take(count)
    }
    fn tag(&mut self, tag: &[u8]) -> Result<()> {
        need(self.take(tag.len())? == tag, Error::Encoding)
    }
    fn end(&self) -> Result<()> {
        need(self.offset == self.bytes.len(), Error::Encoding)
    }
    fn path(&mut self) -> Result<PathBuf> {
        let text = std::str::from_utf8(self.blob(1000)?).map_err(|_| Error::Encoding)?;
        let path = PathBuf::from(text);
        inside(&path)?;
        Ok(path)
    }
}
fn inside(path: &Path) -> Result<()> {
    let text = path.to_str().ok_or(Error::Encoding)?;
    need(
        path.is_absolute()
            && (path.starts_with(ROOT) || path.starts_with(S20_ROOT) || path.starts_with(S21_ROOT))
            && text.len() <= 1000
            && !text.contains('\0')
            && text
                .split('/')
                .skip(1)
                .all(|part| !matches!(part, "" | "." | "..")),
        Error::Storage,
    )
}
fn directory(path: &Path) -> Result<()> {
    inside(path)?;
    for ancestor in path.ancestors() {
        let meta = fs::symlink_metadata(ancestor).map_err(|_| Error::Storage)?;
        need(
            meta.is_dir() && !meta.file_type().is_symlink(),
            Error::Storage,
        )?;
        if (ancestor.starts_with(ROOT)
            || ancestor.starts_with(S20_ROOT)
            || ancestor.starts_with(S21_ROOT))
        {
            need(
                meta.uid() == unsafe { libc::geteuid() } && meta.mode() & 0o7777 == 0o700,
                Error::Storage,
            )?;
        }
    }
    Ok(())
}
fn stamp(meta: &fs::Metadata) -> (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.uid(),
        meta.mode(),
        meta.nlink(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}
fn read(path: &Path, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    inside(path)?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| Error::Storage)?;
    let before = file.metadata().map_err(|_| Error::Storage)?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.nlink() == 1
            && matches!(before.mode() & 0o7777, 0o600 | 0o400)
            && before.len() <= cap as u64,
        Error::Storage,
    )?;
    let mut bytes = Zeroizing::new(Vec::new());
    Read::by_ref(&mut file)
        .take(cap as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| Error::Storage)?;
    need(
        bytes.len() <= cap && bytes.len() as u64 == before.len(),
        Error::Bounds,
    )?;
    need(
        stamp(&before) == stamp(&file.metadata().map_err(|_| Error::Storage)?)
            && stamp(&before) == stamp(&fs::symlink_metadata(path).map_err(|_| Error::Storage)?),
        Error::Storage,
    )?;
    directory(path.parent().ok_or(Error::Storage)?)?;
    Ok(bytes)
}
fn outputs(paths: &[PathBuf]) -> Result<()> {
    let mut unique = BTreeSet::new();
    for path in paths {
        inside(path)?;
        directory(path.parent().ok_or(Error::Storage)?)?;
        need(unique.insert(path), Error::Context)?;
        match fs::symlink_metadata(path) {
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {}
            _ => return Err(Error::Storage),
        }
    }
    Ok(())
}
fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    outputs(&[path.to_owned()])?;
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)
        .map_err(|_| Error::Storage)?;
    file.write_all(bytes)
        .and_then(|_| file.sync_all())
        .map_err(|_| Error::Storage)?;
    File::open(path.parent().ok_or(Error::Storage)?)
        .and_then(|parent| parent.sync_all())
        .map_err(|_| Error::Storage)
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
struct Plan {
    original: PathBuf,
    backend: PathBuf,
    kit: PathBuf,
    root: PathBuf,
    content: PathBuf,
    associations: PathBuf,
    provider: usize,
    archive_out: PathBuf,
    descriptor_out: PathBuf,
    owner_out: PathBuf,
}
impl Plan {
    fn decode(bytes: &[u8]) -> Result<Self> {
        need(bytes.len() <= 16384, Error::Bounds)?;
        let mut reader = Reader::new(bytes);
        reader.tag(TAG)?;
        need(reader.byte()? == 5, Error::Permission)?;
        let original = reader.path()?;
        let backend = reader.path()?;
        let kit = reader.path()?;
        let root = reader.path()?;
        let content = reader.path()?;
        let associations = reader.path()?;
        let provider = reader.byte()? as usize;
        need(provider < 2, Error::Bounds)?;
        let plan = Self {
            original,
            backend,
            kit,
            root,
            content,
            associations,
            provider,
            archive_out: reader.path()?,
            descriptor_out: reader.path()?,
            owner_out: reader.path()?,
        };
        reader.end()?;
        Ok(plan)
    }
}
fn enrollment(bytes: &[u8]) -> Result<Enrollment> {
    need(bytes.len() == 160, Error::Encoding)?;
    let mut reader = Reader::new(bytes);
    Ok(Enrollment {
        network: reader.array()?,
        config: reader.array()?,
        profile: reader.array()?,
        genesis: reader.array()?,
        vault: reader.array()?,
    })
}
fn enrollment_bytes(enrollment: &Enrollment) -> Vec<u8> {
    [
        enrollment.network,
        enrollment.config,
        enrollment.profile,
        enrollment.genesis,
        enrollment.vault,
    ]
    .concat()
}
fn binding(bytes: &[u8], enrollment: &Enrollment) -> Result<([u8; 32], [u8; 32])> {
    need(bytes.len() <= 4096, Error::Bounds)?;
    let mut reader = Reader::new(bytes);
    reader.tag(b"P4-JOINT-DATA-v1\0")?;
    need(
        reader.take(160)? == enrollment_bytes(enrollment),
        Error::Context,
    )?;
    reader.u64()?;
    reader.u64()?;
    reader.take(32)?;
    let head = reader.blob(4096)?;
    need(
        !head.is_empty() && !reader.blob(256)?.is_empty(),
        Error::Completeness,
    )?;
    reader.take(64)?;
    let archive = reader.array()?;
    reader.u64()?;
    let length = reader.u64()?;
    need(length > 0 && length <= transport::STREAM_CAP, Error::Bounds)?;
    reader.end()?;
    Ok((archive, Sha256::digest(head).into()))
}
fn recover(plan: Plan) -> Result<()> {
    outputs(&[
        plan.archive_out.clone(),
        plan.descriptor_out.clone(),
        plan.owner_out.clone(),
    ])?;
    let enrollment = enrollment(&read(&plan.original, 160)?)?;
    // The existing backend reader checks its exact original credential format;
    // this bounded read additionally checks S13 scope and stable file metadata.
    let backend_before = read(&plan.backend, 234)?;
    let backend = SoftwareBackend::read_owner_private(&plan.backend, &enrollment, Route::Recovery)?;
    need(
        backend_before.as_slice() == read(&plan.backend, 234)?.as_slice(),
        Error::Storage,
    )?;
    let kit = c::ProtectedEnrollment::decode(&read(&plan.kit, c::PROTECTED_ENROLLMENT_CAP)?)?;
    let original = c::open_protected_enrollment(&backend, &enrollment, &kit)?;
    let (pins, grants) = original.packed_service_scopes()?;
    let root = transport::open_root(
        &backend,
        &enrollment,
        &read(&plan.root, transport::ROOT_CAP)?,
        pins,
    )?;
    let association_bytes = read(&plan.associations, 6500)?;
    let mut reader = Reader::new(&association_bytes);
    reader.tag(b"PNDRS12Y\x01")?;
    let version = reader.byte()? as usize;
    need(version < 2, Error::Bounds)?;
    let mut rows = [Vec::new(), Vec::new()];
    let mut objects = Vec::new();
    directory(&plan.content)?;
    for ordinal in 0..23 {
        rows[0].push(reader.take(140)?.to_vec());
        rows[1].push(reader.take(140)?.to_vec());
        objects.push(read(&plan.content.join(format!("content-{ordinal:02}")), 65536)?.to_vec());
    }
    reader.end()?;
    let mut stream = Zeroizing::new(Vec::new());
    let mut owner = Zeroizing::new(Vec::new());
    root.reconstruct(
        &pins[plan.provider],
        &objects,
        &rows[plan.provider],
        &mut *stream,
        &mut *owner,
    )?;
    let canonical = transport::PackedContent::pack(&stream, &owner)?;
    transport::ContentAssociations::from_association_bytes(pins, rows, &canonical)?
        .check_original_grants(version, grants)?;
    let recovered = c::open_recovery(
        &backend,
        &enrollment,
        kit.bootstrap_capsule(),
        &c::PortableArchive::decode(&owner)?,
        None,
    )?;
    let mut data = Zeroizing::new(b"PNDRS12U\x01".to_vec());
    blob(&mut data, &owner)?;
    let (inspection, descriptor) = root.with_sidecars(|sidecars| {
        let mut reader = Reader::new(sidecars[0]);
        reader.tag(b"PNDRS12I\x01")?;
        need(
            reader.take(160)? == enrollment_bytes(&enrollment),
            Error::Context,
        )?;
        need(
            reader.array::<32>()? == original.bootstrap_identity(),
            Error::Context,
        )?;
        let descriptor = reader.blob(4096)?;
        reader.end()?;
        let (archive, head) = binding(descriptor, &enrollment)?;
        need(
            archive == recovered.selection().private_head
                && head == recovered.selection().public_head,
            Error::Context,
        )?;
        let lineage = RetainedDeliveryLineage::decode_owner_private(sidecars[1], &enrollment)?;
        let inspection = recovered.verify_retained_delivery(&lineage)?;
        for part in sidecars {
            blob(&mut data, part)?;
        }
        Ok((inspection, Zeroizing::new(descriptor.to_vec())))
    })?;
    let authenticated = transport::authenticate_to(
        &backend,
        &enrollment,
        root.native_capsule(),
        &mut Cursor::new(stream),
        &plan.archive_out,
    )?;
    authenticated.check_descriptor_binding(&descriptor)?;
    authenticated.write_descriptor_owner_private_new(&plan.descriptor_out)?;
    write(&plan.owner_out, &data)?;
    // Inspect every output using the same private file contract. No output is a
    // native import/history seal or a current-writer permit.
    read(&plan.archive_out, transport::STREAM_CAP as usize)?;
    read(&plan.descriptor_out, 4096)?;
    read(&plan.owner_out, 100000)?;
    println!(
        "S13_OWNER_RESTORED_DELIVERY_GENERATIONS={}",
        inspection.generations
    );
    println!("S13_OWNER_RESTORED_ROTATIONS={}", inspection.rotations);
    Ok(())
}
fn refusal_class(error: Error) -> u8 {
    match error {
        Error::Bounds => 1,
        Error::Storage => 2,
        Error::Context | Error::Domain => 3,
        Error::Encoding => 4,
        Error::Fork => 5,
        Error::Rollback => 6,
        Error::Completeness => 7,
        Error::Permission | Error::Guarded => 8,
        _ => 9,
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S13_OWNER_PANIC")));
    let before = v::metrics();
    let contacts_before = cec_crypto::pndr_contacts::metrics();
    let result = std::panic::catch_unwind(|| -> Result<()> {
        unsafe {
            libc::umask(0o077);
            let limit = libc::rlimit {
                rlim_cur: 0,
                rlim_max: 0,
            };
            need(
                libc::setrlimit(libc::RLIMIT_CORE, &limit) == 0,
                Error::Storage,
            )?;
        }
        let args: Vec<_> = std::env::args_os().collect();
        need(args.len() == 2, Error::Encoding)?;
        recover(Plan::decode(&read(Path::new(&args[1]), 16384)?)?)
    })
    .unwrap_or(Err(Error::Storage));
    let after = v::metrics();
    let contacts_after = cec_crypto::pndr_contacts::metrics();
    let counters = [
        ("ROOT_KEYGEN", before.root_keygen, after.root_keygen),
        ("DOMAIN_KEYGEN", before.domain_keygen, after.domain_keygen),
        ("NATIVE_KEYGEN", before.native_keygen, after.native_keygen),
        (
            "DELIVERY_KEYGEN",
            before.delivery_keygen,
            after.delivery_keygen,
        ),
        (
            "CREDENTIAL_RANDOM",
            before.credential_random,
            after.credential_random,
        ),
        ("CONTACT_KEYGEN", contacts_before.keys, contacts_after.keys),
        ("CONTACT_DRAWS", contacts_before.draws, contacts_after.draws),
        ("CONTACT_SIGNS", contacts_before.signs, contacts_after.signs),
    ];
    let mut unchanged = true;
    for (label, start, end) in counters {
        match end.checked_sub(start) {
            Some(delta) => {
                println!("S13_OWNER_{label}={delta}");
                unchanged &= delta == 0;
            }
            None => {
                println!("S13_OWNER_{label}=UNKNOWN");
                unchanged = false;
            }
        }
    }
    let result = if unchanged {
        result
    } else {
        Err(Error::Completeness)
    };
    match result {
        Ok(()) => println!("S13_OWNER_AUTHENTICATED_GUARDED_DATA=true"),
        Err(error) => {
            println!("S13_OWNER_REFUSED_CLASS={}", refusal_class(error));
            std::process::exit(10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn encoded(role: u8, provider: u8) -> Vec<u8> {
        let mut bytes = TAG.to_vec();
        bytes.push(role);
        for name in [
            "original",
            "backend",
            "kit",
            "root",
            "content",
            "associations",
        ] {
            blob(&mut bytes, format!("{ROOT}/{name}").as_bytes()).unwrap();
        }
        bytes.push(provider);
        for name in ["archive", "descriptor", "owner"] {
            blob(&mut bytes, format!("{ROOT}/q/{name}").as_bytes()).unwrap();
        }
        bytes
    }
    #[test]
    fn only_recovery_role_and_original_provider_indices_decode() {
        assert!(Plan::decode(&encoded(5, 0)).is_ok());
        assert!(Plan::decode(&encoded(5, 1)).is_ok());
        for role in [0, 1, 2, 3, 4, 6, 9, 255] {
            assert!(matches!(
                Plan::decode(&encoded(role, 0)),
                Err(Error::Permission)
            ));
        }
        assert!(matches!(Plan::decode(&encoded(5, 2)), Err(Error::Bounds)));
    }
    #[test]
    fn strict_plan_version_eof_and_path_scope() {
        let mut bytes = encoded(5, 0);
        bytes[8] = 2;
        assert!(Plan::decode(&bytes).is_err());
        let mut bytes = encoded(5, 0);
        bytes.push(0);
        assert!(Plan::decode(&bytes).is_err());
        for path in [
            "relative",
            "/tmp/foreign",
            &format!("{ROOT}0/x"),
            &format!("{ROOT}/../x"),
            &format!("{ROOT}/./x"),
            &format!("{ROOT}//x"),
            &format!("{ROOT}/x\0"),
        ] {
            assert!(inside(Path::new(path)).is_err());
        }
        assert!(inside(Path::new(&format!("{ROOT}/input-01/content"))).is_ok());
    }
}
