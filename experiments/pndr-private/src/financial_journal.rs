//! Inactive S12b owner-authenticated transport of complete native archives.
//! Outer authentication does not establish native audit, freshness or authority.
use super::super::{FRAME_CAP, Secret};
use super::*;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
};
pub const PIECE: usize = 4096;
pub const STREAM_CAP: u64 = 128 * 1024 * 1024;
pub const PIECES_CAP: u64 = 32768;
const STREAM: &[u8] = b"PNDRS12J\x01";
const MANIFEST: &[u8] = b"PNDRS12M\x01";
const ROOT: &[u8] = b"PNDRS12R\x01";
const NATIVE: &[u8] = b"PNDRS12N\x01";
const NATIVE_SCHEMA: &[u8] = b"cec-wallet-store-v2-prototype-1";
const DESCRIPTOR_CAP: usize = 4096;
fn io<T>(r: std::io::Result<T>) -> Result<T> {
    r.map_err(|_| Error::Storage)
}
fn need(x: bool, e: Error) -> Result<()> {
    if x { Ok(()) } else { Err(e) }
}
fn u32_read(r: &mut impl Read) -> Result<usize> {
    let mut b = [0; 4];
    io(r.read_exact(&mut b))?;
    Ok(u32::from_be_bytes(b) as usize)
}
fn bytes_read(r: &mut impl Read, n: usize, cap: usize) -> Result<Zeroizing<Vec<u8>>> {
    if n > cap {
        return Err(Error::Bounds);
    }
    let mut b = Zeroizing::new(vec![0; n]);
    io(r.read_exact(&mut b))?;
    Ok(b)
}
fn exact(r: &mut impl Read, expected: &[u8]) -> Result<()> {
    let b = bytes_read(r, expected.len(), 64)?;
    need(b.as_slice() == expected, Error::Encoding)
}
fn root_info(e: &Enrollment, route: Route) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(b"CEC-PNDR-S12B-ROOT\x01".to_vec());
    e.encode(&mut b);
    b.extend([3, route as u8]);
    b
}
fn piece_info(e: &Enrollment, id: &[u8; 32], index: u64) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(b"CEC-PNDR-S12B-PIECE\x01".to_vec());
    e.encode(&mut b);
    b.extend([3, 2]);
    b.extend(id);
    b.extend(index.to_be_bytes());
    b
}
fn initial(e: &Enrollment, id: &[u8; 32]) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S12B-ORDER\x01");
    let mut b = Vec::new();
    e.encode(&mut b);
    h.update(&b);
    h.update(id);
    h.finalize().into()
}
fn advance(prior: [u8; 32], index: u64, frame: &[u8]) -> Result<[u8; 32]> {
    let mut h = Sha256::new();
    h.update(b"CEC-PNDR-S12B-ORDER-STEP\x01");
    h.update(prior);
    h.update(index.to_be_bytes());
    h.update(
        u32::try_from(frame.len())
            .map_err(|_| Error::Bounds)?
            .to_be_bytes(),
    );
    h.update(frame);
    Ok(h.finalize().into())
}
fn descriptor(bytes: &[u8], expected: &Enrollment) -> Result<u64> {
    if bytes.len() > DESCRIPTOR_CAP {
        return Err(Error::Bounds);
    }
    let mut r = Reader::new(bytes);
    r.tag(NATIVE)?;
    need(r.byte()? == 1, Error::Encoding)?;
    need(r.blob(64)? == NATIVE_SCHEMA, Error::Encoding)?;
    need(Enrollment::decode(&mut r)? == *expected, Error::Context)?;
    let _fee = r.u64()?;
    let generation = r.u64()?;
    r.take(32)?;
    need(!r.blob(2048)?.is_empty(), Error::Completeness)?;
    need(!r.blob(256)?.is_empty(), Error::Completeness)?;
    r.end()?;
    Ok(generation)
}
/// Compact ciphertext only. Its exact bytes are retained for retransmission.
pub struct Capsule {
    frame: Vec<u8>,
    mac: [u8; 32],
    route: Route,
}
impl Capsule {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = ROOT.to_vec();
        b.extend([3, self.route as u8]);
        blob(&mut b, &self.frame);
        b.extend(self.mac);
        need(b.len() <= super::CAPSULE_CAP, Error::Bounds)?;
        Ok(b)
    }
    pub fn decode(b: &[u8]) -> Result<Self> {
        need(b.len() <= super::CAPSULE_CAP, Error::Bounds)?;
        let mut r = Reader::new(b);
        r.tag(ROOT)?;
        need(r.byte()? == 3, Error::Domain)?;
        let route = match r.byte()? {
            1 => Route::Local,
            2 => Route::Recovery,
            _ => return Err(Error::Domain),
        };
        let frame = r.blob(FRAME_CAP)?.to_vec();
        parse_frame(&frame)?;
        let mac = r.array()?;
        r.end()?;
        Ok(Self { frame, mac, route })
    }
}
struct Manifest {
    descriptor: Zeroizing<Vec<u8>>,
    id: [u8; 32],
    key: Secret,
    total: u64,
    archive: [u8; 32],
    count: u64,
    ordered: [u8; 32],
}
impl Manifest {
    fn encode(&self, e: &Enrollment) -> Result<Zeroizing<Vec<u8>>> {
        descriptor(&self.descriptor, e)?;
        let mut b = Zeroizing::new(MANIFEST.to_vec());
        e.encode(&mut b);
        b.push(1);
        blob(&mut b, &self.descriptor);
        b.extend(self.id);
        b.extend(self.key.0.as_slice());
        b.extend(self.total.to_be_bytes());
        b.extend(self.archive);
        b.extend((PIECE as u32).to_be_bytes());
        b.extend(self.count.to_be_bytes());
        b.extend(self.ordered);
        need(b.len() <= super::super::PLAINTEXT_CAP, Error::Bounds)?;
        Ok(b)
    }
    fn decode(b: &[u8], e: &Enrollment) -> Result<Self> {
        let mut r = Reader::new(b);
        r.tag(MANIFEST)?;
        need(Enrollment::decode(&mut r)? == *e, Error::Context)?;
        need(r.byte()? == 1, Error::Encoding)?;
        let d = Zeroizing::new(r.blob(DESCRIPTOR_CAP)?.to_vec());
        descriptor(&d, e)?;
        let id = r.array()?;
        let key = Secret(Zeroizing::new(r.array()?));
        let total = r.u64()?;
        let archive = r.array()?;
        need(
            u32::from_be_bytes(r.array()?) as usize == PIECE,
            Error::Bounds,
        )?;
        let count = r.u64()?;
        let ordered = r.array()?;
        r.end()?;
        need(
            total > 0
                && total <= STREAM_CAP
                && count > 0
                && count <= PIECES_CAP
                && count == total.div_ceil(PIECE as u64),
            Error::Bounds,
        )?;
        Ok(Self {
            descriptor: d,
            id,
            key,
            total,
            archive,
            count,
            ordered,
        })
    }
}
fn seal_manifest(m: &Manifest, g: &SealingGrant) -> Result<Capsule> {
    let info = root_info(&g.enrollment, g.route);
    let frame = encrypt(&g.public, &m.encode(&g.enrollment)?, &info)?;
    let mac = tag(&g.mac, &info, &frame)?;
    Ok(Capsule {
        frame,
        mac,
        route: g.route,
    })
}
fn authenticate(b: &SoftwareBackend, e: &Enrollment, c: &Capsule) -> Result<Manifest> {
    need(b.enrollment == *e, Error::Context)?;
    need(
        b.route == Route::Recovery && c.route == Route::Recovery,
        Error::Permission,
    )?;
    let info = root_info(e, Route::Recovery);
    verify_tag(&b.mac, &info, &c.frame, &c.mac)?;
    Manifest::decode(&decrypt(&b.seed, &c.frame, &info)?, e)
}
fn piece_plain(id: &[u8; 32], index: u64, bytes: &[u8]) -> Zeroizing<Vec<u8>> {
    let mut b = Zeroizing::new(STREAM.to_vec());
    b.extend(id);
    b.extend(index.to_be_bytes());
    blob(&mut b, bytes);
    b
}
pub struct ExportMeasurements {
    pub bytes: u64,
    pub pieces: u64,
    pub max_plain_buffer: usize,
    pub max_frame: usize,
}
/// Native bytes are never reserialized. A root is sealed only after complete EOF.
pub fn seal_archive(
    g: &SealingGrant,
    descriptor_bytes: &[u8],
    input: &mut impl Read,
    output: &mut impl Write,
) -> Result<(Capsule, ExportMeasurements)> {
    need(g.route == Route::Recovery, Error::Permission)?;
    descriptor(descriptor_bytes, &g.enrollment)?;
    let key = Secret::random()?;
    let pk = key.public()?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    let mut ordered = initial(&g.enrollment, &id);
    let mut total = 0u64;
    let mut count = 0u64;
    let mut sha = Sha256::new();
    let mut max_frame = 0;
    io(output.write_all(STREAM))?;
    let mut buffer = Zeroizing::new([0; PIECE]);
    loop {
        let mut n = 0;
        while n < PIECE {
            let got = io(input.read(&mut buffer[n..]))?;
            if got == 0 {
                break;
            }
            n += got;
        }
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(Error::Bounds)?;
        need(total <= STREAM_CAP && count < PIECES_CAP, Error::Bounds)?;
        let frame = encrypt(
            &pk,
            &piece_plain(&id, count, &buffer[..n]),
            &piece_info(&g.enrollment, &id, count),
        )?;
        max_frame = max_frame.max(frame.len());
        ordered = advance(ordered, count, &frame)?;
        sha.update(&buffer[..n]);
        count = count.checked_add(1).ok_or(Error::Bounds)?;
        io(output.write_all(&(frame.len() as u32).to_be_bytes()))?;
        io(output.write_all(&frame))?;
    }
    need(total > 0, Error::Completeness)?;
    io(output.write_all(&0u32.to_be_bytes()))?;
    io(output.flush())?;
    let m = Manifest {
        descriptor: Zeroizing::new(descriptor_bytes.to_vec()),
        id,
        key,
        total,
        archive: sha.finalize().into(),
        count,
        ordered,
    };
    let capsule = seal_manifest(&m, g)?;
    Ok((
        capsule,
        ExportMeasurements {
            bytes: total,
            pieces: count,
            max_plain_buffer: PIECE + 9 + 32 + 8 + 4,
            max_frame,
        },
    ))
}
/// Only outer-authenticated private staging. Native validation is still mandatory.
/// No constructor, descriptor/key access, wallet or permission API is public.
pub struct AuthenticatedArchive {
    path: PathBuf,
    descriptor: Zeroizing<Vec<u8>>,
}
impl AuthenticatedArchive {
    pub(crate) fn with_native_input<T>(
        &self,
        f: impl FnOnce(&[u8], &mut File) -> Result<T>,
    ) -> Result<T> {
        let mut file = io(File::open(&self.path))?;
        f(&self.descriptor, &mut file)
    }
}
pub fn authenticate_to(
    b: &SoftwareBackend,
    e: &Enrollment,
    c: &Capsule,
    input: &mut impl Read,
    private_staging: &Path,
) -> Result<AuthenticatedArchive> {
    let m = authenticate(b, e, c)?;
    let parent = private_staging.parent().ok_or(Error::Storage)?;
    let meta = io(fs::symlink_metadata(parent))?;
    need(
        meta.is_dir()
            && !meta.file_type().is_symlink()
            && meta.uid() == unsafe { libc::geteuid() }
            && meta.mode() & 0o777 == 0o700,
        Error::Storage,
    )?;
    for p in parent.ancestors() {
        need(
            !io(fs::symlink_metadata(p))?.file_type().is_symlink(),
            Error::Storage,
        )?;
    }
    let mut out = io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(private_staging))?;
    exact(input, STREAM)?;
    let mut total = 0u64;
    let mut sha = Sha256::new();
    let mut ordered = initial(e, &m.id);
    for index in 0..m.count {
        let n = u32_read(input)?;
        need(n > 0 && n <= FRAME_CAP, Error::Bounds)?;
        let frame = bytes_read(input, n, FRAME_CAP)?;
        let plaintext = decrypt(&m.key, &frame, &piece_info(e, &m.id, index))?;
        let mut r = Reader::new(&plaintext);
        r.tag(STREAM)?;
        need(
            r.array::<32>()? == m.id && r.u64()? == index,
            Error::Context,
        )?;
        let bytes = r.blob(PIECE)?;
        let expected = if index + 1 == m.count {
            (m.total - index * PIECE as u64) as usize
        } else {
            PIECE
        };
        need(bytes.len() == expected, Error::Completeness)?;
        r.end()?;
        total = total.checked_add(bytes.len() as u64).ok_or(Error::Bounds)?;
        need(total <= m.total, Error::Bounds)?;
        ordered = advance(ordered, index, &frame)?;
        sha.update(bytes);
        io(out.write_all(bytes))?;
    }
    need(u32_read(input)? == 0, Error::Completeness)?;
    let mut tail = [0];
    need(io(input.read(&mut tail))? == 0, Error::Encoding)?;
    need(
        total == m.total && ordered == m.ordered && <[u8; 32]>::from(sha.finalize()) == m.archive,
        Error::Completeness,
    )?;
    io(out.sync_all())?;
    drop(out);
    Ok(AuthenticatedArchive {
        path: private_staging.to_owned(),
        descriptor: m.descriptor,
    })
}
#[cfg(test)]
pub(crate) mod test_support {
    use super::*;
    pub fn root_reseal_without_mac(
        b: &SoftwareBackend,
        e: &Enrollment,
        c: &Capsule,
    ) -> Result<(Capsule, bool)> {
        let info = root_info(e, Route::Recovery);
        let p = decrypt(&b.seed, &c.frame, &info)?;
        let frame = encrypt(&b.seed.public()?, &p, &info)?;
        let control = decrypt(&b.seed, &frame, &info)?.as_slice() == p.as_slice();
        Ok((
            Capsule {
                frame,
                mac: [0; 32],
                route: Route::Recovery,
            },
            control,
        ))
    }
    pub fn local_route(c: &Capsule) -> Capsule {
        Capsule {
            frame: c.frame.clone(),
            mac: c.mac,
            route: Route::Local,
        }
    }
    pub fn semantic_piece(
        b: &SoftwareBackend,
        e: &Enrollment,
        c: &Capsule,
        index: u64,
        frame: &[u8],
    ) -> Result<Vec<u8>> {
        let m = authenticate(b, e, c)?;
        let info = piece_info(e, &m.id, index);
        let mut p = decrypt(&m.key, frame, &info)?;
        let last = p.last_mut().ok_or(Error::Encoding)?;
        *last ^= 1;
        encrypt(&m.key.public()?, &p, &info)
    }
    pub fn over_limit(b: &SoftwareBackend, e: &Enrollment, c: &Capsule) -> Result<Capsule> {
        let mut m = authenticate(b, e, c)?;
        m.total = STREAM_CAP + 1;
        m.count = PIECES_CAP + 1;
        seal_manifest(&m, &b.sealing_grant()?)
    }
    pub fn raw_wrong_key(key: &Secret, e: &Enrollment, c: &Capsule) -> Result<()> {
        decrypt(key, &c.frame, &root_info(e, Route::Recovery)).map(|_| ())
    }
    pub fn wrong_descriptor(
        b: &SoftwareBackend,
        e: &Enrollment,
        c: &Capsule,
        descriptor: &[u8],
    ) -> Result<Capsule> {
        let mut m = authenticate(b, e, c)?;
        m.descriptor = Zeroizing::new(descriptor.to_vec());
        seal_manifest(&m, &b.sealing_grant()?)
    }
    pub fn root_tamper(c: &Capsule) -> Capsule {
        let mut frame = c.frame.clone();
        let n = frame.len();
        frame[n - 1] ^= 1;
        Capsule {
            frame,
            mac: c.mac,
            route: c.route,
        }
    }
}
