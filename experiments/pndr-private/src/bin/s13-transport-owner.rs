//! S13 owner transport adapter over the existing locked owner encryption.
//! PNDRS13Y\x01, role:u8, paths original/backend/S13-envelope/selected-pair,
//! then role fields. Paths use u32BE length UTF8, under the private S13 root.
//! Roles3/4/5 PACK/ROOT/RECOVER;8 typed scopes;9/10 control seal/open;
//!11 snapshot(current-U1,new-descriptor,new-native-binding201,next-U1).
//! Pair membership and original owner authentication are mandatory; this
//! executable grants no selected-arrangement/native current-writer authority.
use pndr_private::{
    authority_vault::{self as v, recovery_contents as c, *},
    s13_enrollment,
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
#[allow(dead_code)]
#[path = "../owner_transport.rs"]
mod transport;

// The separately compiled S17 adapter reuses the reviewed owner protocol while
// keeping its path authority disjoint from the sealed S13 evidence tree. This
// is a compiler-selected role, never an argv/environment path override.
const ROOT: &str = if matches!(env!("CARGO_BIN_NAME").as_bytes(), b"s17-transport-owner") {
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S17/attempt-01"
} else {
    "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S13/attempt-01"
};
const S21_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S21/attempt-01";
const S20_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S20/attempt-01";
const TAG: &[u8] = b"PNDRS13Y\x01";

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
            && (path.starts_with(ROOT)
                || (!matches!(env!("CARGO_BIN_NAME").as_bytes(), b"s17-transport-owner")
                    && (path.starts_with(S20_ROOT) || path.starts_with(S21_ROOT))))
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

struct Selected {
    pins: [[u8; 32]; 2],
    grants: [[[u8; 32]; 3]; 2],
    slots: [usize; 2],
}
fn selected(
    raw: &[u8],
    opened: &s13_enrollment::OpenedEnrollment,
    e: &Enrollment,
) -> Result<Selected> {
    let mut r = Reader::new(raw);
    if opened.s21_expanded() {
        r.tag(b"PNDRPUBP\x02")?;
        let expected = s13_enrollment::s21_capacity_id();
        need(r.take(32)? == expected.as_slice(), Error::Context)?;
    } else {
        r.tag(b"PNDRPUBP\x01")?;
    }
    need(r.take(160)? == enrollment_bytes(e), Error::Context)?;
    let canonical = opened.canonical_enrollment();
    need(
        canonical.len()
            == if opened.s21_expanded() {
                s13_enrollment::S21_CORE_BYTES
            } else {
                s13_enrollment::CORE_BYTES
            },
        Error::Encoding,
    )?;
    let mut pins = [[0; 32]; 2];
    let mut slots = [0; 2];
    let mut grants = [[[0; 32]; 3]; 2];
    for i in 0..2 {
        let domain = r.take(96)?;
        let found = (0..4)
            .filter(|slot| canonical[233 + slot * 96..233 + (slot + 1) * 96] == *domain)
            .collect::<Vec<_>>();
        need(found.len() == 1, Error::Permission)?;
        slots[i] = found[0];
        pins[i].copy_from_slice(&domain[32..64]);
        let admission = opened.admission_protection_scope(slots[i])?;
        let mut a = Reader::new(&admission);
        a.tag(b"PNDRS12H\x01")?;
        need(
            a.take(32)? == &domain[..32] && a.byte()? == 3,
            Error::Context,
        )?;
        for grant in &mut grants[i] {
            let mut cap = Reader::new(a.take(226)?);
            cap.tag(if opened.s21_expanded() {
                b"PNDRS09C\x02"
            } else {
                b"PNDRS09C\x01"
            })?;
            need(
                cap.take(32)? == e.network && cap.take(32)? == &domain[..32],
                Error::Context,
            )?;
            need(
                cap.take(32)? == &canonical[617 + slots[i] * 32..649 + slots[i] * 32],
                Error::Context,
            )?;
            *grant = cap.array()?;
            need(cap.byte()? == 1, Error::Permission)?;
            cap.take(4 + 8 + 4 + 8 + 64)?;
            cap.end()?;
        }
        let count = a.byte()? as usize;
        need(count <= 16, Error::Bounds)?;
        a.take(count.checked_mul(338).ok_or(Error::Bounds)?)?;
        a.end()?;
    }
    r.end()?;
    need(slots[0] != slots[1] && pins[0] != pins[1], Error::Context)?;
    Ok(Selected {
        pins,
        grants,
        slots,
    })
}
struct OwnerData {
    owner: Vec<u8>,
    identity: Zeroizing<Vec<u8>>,
    lineage: Zeroizing<Vec<u8>>,
    native: Vec<u8>,
}
impl OwnerData {
    fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS12U\x01")?;
        let data = Self {
            owner: r.blob(transport::OWNER_CAP)?.to_vec(),
            identity: Zeroizing::new(r.blob(8192)?.to_vec()),
            lineage: Zeroizing::new(r.blob(8192)?.to_vec()),
            native: r.blob(8192)?.to_vec(),
        };
        r.end()?;
        need(data.native.len() == 201, Error::Encoding)?;
        Ok(data)
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut raw = Zeroizing::new(b"PNDRS12U\x01".to_vec());
        for bytes in [&self.owner[..], &self.identity, &self.lineage, &self.native] {
            blob(&mut raw, bytes)?;
        }
        need(raw.len() <= s13_enrollment::BASELINE_CAP, Error::Bounds)?;
        Ok(raw)
    }
}
struct Draft {
    stream: Vec<u8>,
    owner: Vec<u8>,
    capsule: Vec<u8>,
    identity: Zeroizing<Vec<u8>>,
    lineage: Zeroizing<Vec<u8>>,
    native: Vec<u8>,
}
impl Draft {
    fn decode(raw: &[u8]) -> Result<Self> {
        let mut r = Reader::new(raw);
        r.tag(b"PNDRS13D\x01")?;
        let draft = Self {
            stream: r.blob(1500000)?.to_vec(),
            owner: r.blob(transport::OWNER_CAP)?.to_vec(),
            capsule: r.blob(5623)?.to_vec(),
            identity: Zeroizing::new(r.blob(8192)?.to_vec()),
            lineage: Zeroizing::new(r.blob(8192)?.to_vec()),
            native: r.blob(201)?.to_vec(),
        };
        r.end()?;
        need(draft.native.len() == 201, Error::Encoding)?;
        Ok(draft)
    }
    fn encode(&self) -> Result<Zeroizing<Vec<u8>>> {
        let mut raw = Zeroizing::new(b"PNDRS13D\x01".to_vec());
        for bytes in [
            &self.stream[..],
            &self.owner,
            &self.capsule,
            &self.identity,
            &self.lineage,
            &self.native,
        ] {
            blob(&mut raw, bytes)?;
        }
        need(raw.len() <= 2 * 1024 * 1024, Error::Bounds)?;
        Ok(raw)
    }
    fn owner_data(&self) -> OwnerData {
        OwnerData {
            owner: self.owner.clone(),
            identity: Zeroizing::new(self.identity.to_vec()),
            lineage: Zeroizing::new(self.lineage.to_vec()),
            native: self.native.clone(),
        }
    }
}
fn content_paths(path: &Path) -> Result<Vec<PathBuf>> {
    directory(path)?;
    Ok((0..23)
        .map(|n| path.join(format!("content-{n:02}")))
        .collect())
}
fn associations(path: &Path, expanded: bool) -> Result<(usize, [Vec<Vec<u8>>; 2])> {
    let raw = read(path, 6500)?;
    let mut r = Reader::new(&raw);
    r.tag(b"PNDRS12Y\x01")?;
    let version = r.byte()? as usize;
    need(version < if expanded { 3 } else { 2 }, Error::Bounds)?;
    let mut rows = [Vec::new(), Vec::new()];
    for _ in 0..23 {
        rows[0].push(r.take(140)?.to_vec());
        rows[1].push(r.take(140)?.to_vec());
    }
    r.end()?;
    Ok((if expanded { 0 } else { version }, rows))
}
fn legacy(
    backend: &SoftwareBackend,
    e: &Enrollment,
    opened: &s13_enrollment::OpenedEnrollment,
) -> Result<(c::ProtectedEnrollment, c::RecoveredProtectedEnrollment)> {
    let kit = c::ProtectedEnrollment::decode(opened.legacy_recovery_kit())?;
    let original = c::open_protected_enrollment(backend, e, &kit)?;
    Ok((kit, original))
}
fn verify_data(
    opened: &s13_enrollment::OpenedEnrollment,
    backend: &SoftwareBackend,
    data: &OwnerData,
) -> Result<()> {
    opened.check_fetched_owner_material(backend, &data.encode()?)?;
    Ok(())
}
fn identity(e: &Enrollment, bootstrap: [u8; 32], descriptor: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
    let mut bytes = Zeroizing::new(b"PNDRS12I\x01".to_vec());
    bytes.extend(enrollment_bytes(e));
    bytes.extend(bootstrap);
    blob(&mut bytes, descriptor)?;
    Ok(bytes)
}
fn run(raw: &[u8]) -> Result<u8> {
    let mut r = Reader::new(raw);
    r.tag(TAG)?;
    let role = r.byte()?;
    need(
        matches!(role, 3 | 4 | 5 | 8 | 9 | 10 | 11),
        Error::Permission,
    )?;
    let original_path = r.path()?;
    let backend_path = r.path()?;
    let envelope_path = r.path()?;
    let pair_path = r.path()?;
    let e = enrollment(&read(&original_path, 160)?)?;
    let before = read(&backend_path, 234)?;
    let backend = SoftwareBackend::read_owner_private(&backend_path, &e, Route::Recovery)?;
    need(
        before.as_slice() == read(&backend_path, 234)?.as_slice(),
        Error::Storage,
    )?;
    let opened = s13_enrollment::open_original(
        &backend,
        &e,
        &read(&envelope_path, s13_enrollment::ENVELOPE_CAP)?,
    )?;
    let pair = selected(&read(&pair_path, 4096)?, &opened, &e)?;
    match role {
        3 => {
            let state_path = r.path()?;
            let descriptor_path = r.path()?;
            let archive_path = r.path()?;
            let native_path = r.path()?;
            let content = r.path()?;
            let draft_out = r.path()?;
            r.end()?;
            let paths = content_paths(&content)?;
            let mut targets = paths.clone();
            targets.push(draft_out.clone());
            outputs(&targets)?;
            let data = OwnerData::decode(&read(&state_path, s13_enrollment::BASELINE_CAP)?)?;
            verify_data(&opened, &backend, &data)?;
            let (kit, _) = legacy(&backend, &e, &opened)?;
            let owner = c::open_recovery(
                &backend,
                &e,
                kit.bootstrap_capsule(),
                &c::PortableArchive::decode(&data.owner)?,
                None,
            )?;
            let descriptor = read(&descriptor_path, 4096)?;
            owner.check_native_descriptor_bytes(&descriptor)?;
            let native = read(&native_path, 201)?;
            need(native.as_slice() == data.native, Error::Context)?;
            let archive = read(&archive_path, 1300000)?;
            let (archive_hash, head) = binding(&descriptor, &e)?;
            let actual_archive: [u8; 32] = Sha256::digest(&archive).into();
            need(
                archive_hash == actual_archive && head == owner.selection().public_head,
                Error::Context,
            )?;
            let mut stream = Vec::new();
            let (capsule, _) = transport::seal_archive(
                &backend.sealing_grant()?,
                &descriptor,
                &mut Cursor::new(&*archive),
                &mut stream,
            )?;
            let packed = transport::PackedContent::pack(&stream, &data.owner)?;
            let draft = Draft {
                stream,
                owner: data.owner,
                capsule: capsule.encode()?,
                identity: data.identity,
                lineage: data.lineage,
                native: data.native,
            };
            for (path, bytes) in paths.iter().zip(packed.objects()) {
                write(path, bytes)?;
            }
            write(&draft_out, &draft.encode()?)?;
        }
        4 => {
            let draft_path = r.path()?;
            let content = r.path()?;
            let association_path = r.path()?;
            let root_out = r.path()?;
            r.end()?;
            outputs(&[root_out.clone()])?;
            let draft = Draft::decode(&read(&draft_path, 2 * 1024 * 1024)?)?;
            verify_data(&opened, &backend, &draft.owner_data())?;
            let packed = transport::PackedContent::pack(&draft.stream, &draft.owner)?;
            for (path, expected) in content_paths(&content)?.iter().zip(packed.objects()) {
                need(
                    read(path, 65536)?.as_slice() == expected,
                    Error::Completeness,
                )?;
            }
            let (version, rows) = associations(&association_path, opened.s21_expanded())?;
            let associations =
                transport::ContentAssociations::from_association_bytes(pair.pins, rows, &packed)?;
            associations.check_original_grants(version, pair.grants)?;
            let root = transport::seal_root(
                &backend.sealing_grant()?,
                &packed,
                &associations,
                &transport::Capsule::decode(&draft.capsule)?,
                [&draft.identity, &draft.lineage, &draft.native],
            )?;
            transport::admit(&[packed.footprint(root.len())?], &[])?;
            write(&root_out, &root)?;
        }
        5 => {
            let root_path = r.path()?;
            let content = r.path()?;
            let association_path = r.path()?;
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
            let root = transport::open_root(
                &backend,
                &e,
                &read(&root_path, transport::ROOT_CAP)?,
                pair.pins,
            )?;
            let (version, rows) = associations(&association_path, opened.s21_expanded())?;
            let fetched = content_paths(&content)?
                .iter()
                .map(|path| read(path, 65536).map(|b| b.to_vec()))
                .collect::<Result<Vec<_>>>()?;
            let mut stream = Vec::new();
            let mut owner = Vec::new();
            root.reconstruct(
                &pair.pins[provider],
                &fetched,
                &rows[provider],
                &mut stream,
                &mut owner,
            )?;
            let canonical = transport::PackedContent::pack(&stream, &owner)?;
            transport::ContentAssociations::from_association_bytes(pair.pins, rows, &canonical)?
                .check_original_grants(version, pair.grants)?;
            let (data, descriptor) = root.with_sidecars(|parts| {
                let data = OwnerData {
                    owner,
                    identity: Zeroizing::new(parts[0].to_vec()),
                    lineage: Zeroizing::new(parts[1].to_vec()),
                    native: parts[2].to_vec(),
                };
                verify_data(&opened, &backend, &data)?;
                let mut i = Reader::new(&data.identity);
                i.tag(b"PNDRS12I\x01")?;
                i.take(160 + 32)?;
                let descriptor = Zeroizing::new(i.blob(4096)?.to_vec());
                i.end()?;
                Ok((data, descriptor))
            })?;
            let authenticated = transport::authenticate_to(
                &backend,
                &e,
                root.native_capsule(),
                &mut Cursor::new(stream),
                &archive_out,
            )?;
            authenticated.check_descriptor_binding(&descriptor)?;
            authenticated.write_descriptor_owner_private_new(&descriptor_out)?;
            write(&owner_out, &data.encode()?)?;
        }
        8 => {
            let index = r.byte()? as usize;
            let kind = r.byte()?;
            let output = r.path()?;
            r.end()?;
            need(index < 2, Error::Bounds)?;
            let slot = pair.slots[index];
            let bytes = match kind {
                1 => opened.payload_read_scope(slot)?,
                2 => opened.journal_read_scope(slot)?,
                3 => opened.owner_recovery_scope(slot)?,
                4 => opened.admission_protection_scope(slot)?,
                5 => opened.maintenance_scope(slot)?,
                _ => return Err(Error::Permission),
            };
            write(&output, &bytes)?;
        }
        9 => {
            let slot = r.byte()?;
            need(slot < 6, Error::Bounds)?;
            let plain_path = r.path()?;
            let previous = r.blob(1000)?;
            let previous = if previous.is_empty() {
                None
            } else {
                let path =
                    PathBuf::from(std::str::from_utf8(previous).map_err(|_| Error::Encoding)?);
                inside(&path)?;
                Some(path)
            };
            let log_out = r.path()?;
            let cipher_out = r.path()?;
            r.end()?;
            outputs(&[log_out.clone(), cipher_out.clone()])?;
            let mut records = Vec::new();
            if let Some(previous) = previous {
                let raw = read(&previous, 400000)?;
                let mut p = Reader::new(&raw);
                p.tag(b"PNDRS12T\x02")?;
                need(p.take(160)? == enrollment_bytes(&e), Error::Context)?;
                let count = p.byte()?;
                need(count <= 6, Error::Bounds)?;
                for ordinal in 0..count {
                    let cipher = p.blob(65536)?.to_vec();
                    if opened.s21_expanded() {
                        backend.open_owner_coordinator_packet_s18(ordinal, &cipher)?;
                    } else {
                        backend.open_owner_coordinator_packet(ordinal, &cipher)?;
                    }
                    records.push(cipher);
                }
                p.end()?;
            }
            let plain = read(
                &plain_path,
                if opened.s21_expanded() {
                    S18_CONTROL_PLAIN_CAP
                } else {
                    32768
                },
            )?;
            let cipher = if (slot as usize) < records.len() {
                let retained = &records[slot as usize];
                need(
                    (if opened.s21_expanded() {
                        backend.open_owner_coordinator_packet_s18(slot, retained)
                    } else {
                        backend.open_owner_coordinator_packet(slot, retained)
                    })?
                    .as_slice()
                        == plain.as_slice(),
                    Error::Fork,
                )?;
                retained.clone()
            } else {
                need(
                    slot as usize == records.len() && records.len() < 6,
                    Error::Bounds,
                )?;
                let cipher = if opened.s21_expanded() {
                    backend.seal_owner_coordinator_packet_s18(slot, &plain)?
                } else {
                    backend.seal_owner_coordinator_packet(slot, &plain)?
                };
                records.push(cipher.clone());
                cipher
            };
            let mut log = b"PNDRS12T\x02".to_vec();
            log.extend(enrollment_bytes(&e));
            log.push(records.len() as u8);
            for cipher in records {
                blob(&mut log, &cipher)?;
            }
            write(&log_out, &log)?;
            write(&cipher_out, &cipher)?;
        }
        10 => {
            let slot = r.byte()?;
            let cipher = r.path()?;
            let output = r.path()?;
            r.end()?;
            let bytes = read(&cipher, 65536)?;
            let plain = if opened.s21_expanded() {
                backend.open_owner_coordinator_packet_s18(slot, &bytes)?
            } else {
                backend.open_owner_coordinator_packet(slot, &bytes)?
            };
            write(&output, &plain)?;
        }
        11 => {
            let state = r.path()?;
            let descriptor_path = r.path()?;
            let native_path = r.path()?;
            let output = r.path()?;
            r.end()?;
            outputs(&[output.clone()])?;
            let mut data = OwnerData::decode(&read(&state, s13_enrollment::BASELINE_CAP)?)?;
            verify_data(&opened, &backend, &data)?;
            let (kit, original) = legacy(&backend, &e, &opened)?;
            let owner = c::open_recovery(
                &backend,
                &e,
                kit.bootstrap_capsule(),
                &c::PortableArchive::decode(&data.owner)?,
                None,
            )?;
            let mut lineage = RetainedDeliveryLineage::decode_owner_private(&data.lineage, &e)?;
            let descriptor = read(&descriptor_path, 4096)?;
            let native = read(&native_path, 201)?;
            need(native.len() == 201, Error::Encoding)?;
            let (archive, head) = binding(&descriptor, &e)?;
            need(
                native[32..64] == head && native[161..193] == archive,
                Error::Context,
            )?;
            let mut selection = owner.selection().clone();
            selection.generation = selection.generation.checked_add(1).ok_or(Error::Bounds)?;
            selection.private_head = archive;
            selection.public_head = head;
            data.owner = owner
                .next_guarded_checkpoint(&backend, selection, &descriptor, &mut lineage)?
                .encode()?;
            data.identity = identity(&e, original.bootstrap_identity(), &descriptor)?;
            data.lineage = lineage.encode_owner_private()?;
            data.native = native.to_vec();
            verify_data(&opened, &backend, &data)?;
            write(&output, &data.encode()?)?;
        }
        _ => return Err(Error::Permission),
    }
    Ok(role)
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
pub(crate) fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S13_TRANSPORT_OWNER_PANIC")));
    let before = v::metrics();
    let contact_before = cec_crypto::pndr_contacts::metrics();
    let result = std::panic::catch_unwind(|| -> Result<u8> {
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
        run(&read(Path::new(&args[1]), 32768)?)
    })
    .unwrap_or(Err(Error::Storage));
    let after = v::metrics();
    let contact_after = cec_crypto::pndr_contacts::metrics();
    let mut unchanged = true;
    for (label, start, end) in [
        ("ROOT_KEYGEN", before.root_keygen, after.root_keygen),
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
        ("CONTACT_KEYGEN", contact_before.keys, contact_after.keys),
        ("CONTACT_DRAWS", contact_before.draws, contact_after.draws),
        ("CONTACT_SIGNS", contact_before.signs, contact_after.signs),
    ] {
        match end.checked_sub(start) {
            Some(delta) => {
                println!("S13_TRANSPORT_{label}={delta}");
                unchanged &= delta == 0;
            }
            None => {
                println!("S13_TRANSPORT_{label}=UNKNOWN");
                unchanged = false;
            }
        }
    }
    for (label, start, end) in [
        (
            "DOMAIN_WRAPPING_KEYGEN",
            before.domain_keygen,
            after.domain_keygen,
        ),
        ("ENVELOPE_SEALS", before.seals, after.seals),
        ("ENVELOPE_OPENS", before.opens, after.opens),
    ] {
        match end.checked_sub(start) {
            Some(delta) => println!("S13_TRANSPORT_{label}={delta}"),
            None => {
                println!("S13_TRANSPORT_{label}=UNKNOWN");
                unchanged = false;
            }
        }
    }
    let domain = after.domain_keygen.checked_sub(before.domain_keygen);
    if result.as_ref().is_ok_and(|role| *role != 11) {
        unchanged &= domain == Some(0);
    }
    match if unchanged {
        result
    } else {
        Err(Error::Completeness)
    } {
        Ok(role) => println!("S13_TRANSPORT_GUARDED_ROLE_COMPLETE={role}"),
        Err(error) => {
            println!("S13_TRANSPORT_OWNER_REFUSED_CLASS={}", refusal_class(error));
            std::process::exit(10);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn unknown_and_legacy_roles_refuse_before_filesystem() {
        for role in [0, 1, 2, 6, 7, 12, 255] {
            let mut raw = TAG.to_vec();
            raw.push(role);
            assert!(matches!(run(&raw), Err(Error::Permission)));
        }
        let mut raw = b"PNDRS12X\x01".to_vec();
        raw.push(5);
        assert!(matches!(run(&raw), Err(Error::Encoding)));
    }
}
