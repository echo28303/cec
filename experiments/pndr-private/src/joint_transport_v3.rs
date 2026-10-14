//! Additive J3 complete native DATA transport; old J2 decoder is unchanged.
use super::*;
pub const PIECE: usize = 8139;
const STREAM: &[u8] = b"PNDRS12J\x03";
const MANIFEST: &[u8] = b"PNDRS12M\x03";
const ROOT: &[u8] = b"PNDRS12R\x03";
pub const PIECES_CAP: u64 = 160;
pub const STREAM_CAP: u64 = 1_300_000;
fn descriptor(bytes: &[u8], e: &Enrollment) -> Result<()> {
    need(bytes.len() <= DESCRIPTOR_CAP, Error::Bounds)?;
    let mut r = Reader::new(bytes);
    r.tag(b"P4-JOINT-DATA-v1\0")?;
    need(Enrollment::decode(&mut r)? == *e, Error::Context)?;
    let _fee = r.u64()?;
    let _generation = r.u64()?;
    r.take(32)?; // Native verifier independently checks the joint context.
    need(!r.blob(4096)?.is_empty(), Error::Completeness)?;
    need(!r.blob(256)?.is_empty(), Error::Completeness)?;
    r.take(32 * 3)?; // Metadata, complete rows, complete archive commitments.
    let _rows = r.u64()?;
    let n = r.u64()?;
    need(n > 0 && n <= STREAM_CAP, Error::Bounds)?;
    r.end()
}
fn info(e: &Enrollment, id: Option<(&[u8; 32], u64)>) -> Vec<u8> {
    let mut b = b"CEC-PNDR-S12H-JOINT\x02".to_vec();
    e.encode(&mut b);
    match id {
        None => b.extend([3, 3, 0]),
        Some((id, n)) => {
            b.extend([3, 3, 1]);
            b.extend(id);
            b.extend(n.to_be_bytes());
        }
    }
    b
}
fn plain(m: &Manifest, e: &Enrollment) -> Result<Zeroizing<Vec<u8>>> {
    descriptor(&m.descriptor, e)?;
    let mut b = Zeroizing::new(MANIFEST.to_vec());
    e.encode(&mut b);
    blob(&mut b, &m.descriptor);
    b.extend(m.id);
    b.extend(m.key.0.as_slice());
    b.extend(m.total.to_be_bytes());
    b.extend(m.archive);
    b.extend((PIECE as u32).to_be_bytes());
    b.extend(m.count.to_be_bytes());
    b.extend(m.ordered);
    need(b.len() <= super::super::super::PLAINTEXT_CAP, Error::Bounds)?;
    Ok(b)
}
fn decode(bytes: &[u8], e: &Enrollment) -> Result<Manifest> {
    let mut r = Reader::new(bytes);
    r.tag(MANIFEST)?;
    need(Enrollment::decode(&mut r)? == *e, Error::Context)?;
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
    // Descriptor length/hash bind the whole archive, independently of stream framing.
    let tail = d.len().checked_sub(16).ok_or(Error::Encoding)?;
    need(
        u64::from_be_bytes(d[tail + 8..].try_into().map_err(|_| Error::Encoding)?) == total,
        Error::Completeness,
    )?;
    let archive_at = tail.checked_sub(32).ok_or(Error::Encoding)?;
    need(d[archive_at..tail] == archive, Error::Completeness)?;
    Ok(Manifest {
        descriptor: d,
        id,
        key,
        total,
        archive,
        count,
        ordered,
    })
}
pub struct Capsule {
    frame: Vec<u8>,
    mac: [u8; 32],
}
impl Capsule {
    pub fn encode(&self) -> Result<Vec<u8>> {
        let mut b = ROOT.to_vec();
        b.extend([4, 3]);
        blob(&mut b, &self.frame);
        b.extend(self.mac);
        need(b.len() <= 5623, Error::Bounds)?;
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        need(bytes.len() <= 5623, Error::Bounds)?;
        let mut r = Reader::new(bytes);
        r.tag(ROOT)?;
        need(r.byte()? == 4 && r.byte()? == 3, Error::Domain)?;
        let frame = r.blob(FRAME_CAP)?.to_vec();
        parse_frame(&frame)?;
        let mac = r.array()?;
        r.end()?;
        Ok(Self { frame, mac })
    }
}
pub fn seal_archive(
    g: &SealingGrant,
    d: &[u8],
    input: &mut impl Read,
    out: &mut impl Write,
) -> Result<(Capsule, ExportMeasurements)> {
    need(g.route == Route::Recovery, Error::Permission)?;
    descriptor(d, &g.enrollment)?;
    let key = Secret::random()?;
    let pk = key.public()?;
    let mut id = [0; 32];
    getrandom::fill(&mut id).map_err(|_| Error::Random)?;
    let mut order = initial(&g.enrollment, &id);
    let mut total = 0u64;
    let mut count = 0u64;
    let mut sha = Sha256::new();
    let mut max_frame = 0;
    io(out.write_all(STREAM))?;
    let mut buffer = Zeroizing::new([0; PIECE]);
    loop {
        let mut n = 0;
        while n < PIECE {
            let k = io(input.read(&mut buffer[n..]))?;
            if k == 0 {
                break;
            }
            n += k;
        }
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or(Error::Bounds)?;
        need(total <= STREAM_CAP && count < PIECES_CAP, Error::Bounds)?;
        let mut p = Zeroizing::new(STREAM.to_vec());
        p.extend(id);
        p.extend(count.to_be_bytes());
        blob(&mut p, &buffer[..n]);
        let frame = encrypt(&pk, &p, &info(&g.enrollment, Some((&id, count))))?;
        max_frame = max_frame.max(frame.len());
        order = advance(order, count, &frame)?;
        sha.update(&buffer[..n]);
        count = count.checked_add(1).ok_or(Error::Bounds)?;
        io(out.write_all(
            &u32::try_from(frame.len())
                .map_err(|_| Error::Bounds)?
                .to_be_bytes(),
        ))?;
        io(out.write_all(&frame))?;
    }
    need(total > 0, Error::Completeness)?;
    io(out.write_all(&0u32.to_be_bytes()))?;
    io(out.flush())?;
    let m = Manifest {
        descriptor: Zeroizing::new(d.to_vec()),
        id,
        key,
        total,
        archive: sha.finalize().into(),
        count,
        ordered: order,
    };
    let p = plain(&m, &g.enrollment)?;
    // Apply identical descriptor/whole-byte checks before issuing a root.
    let _ = decode(&p, &g.enrollment)?;
    let context = info(&g.enrollment, None);
    let frame = encrypt(&g.public, &p, &context)?;
    let mac = tag(&g.mac, &context, &frame)?;
    Ok((
        Capsule { frame, mac },
        ExportMeasurements {
            bytes: total,
            pieces: count,
            max_plain_buffer: PIECE + 53,
            max_frame,
        },
    ))
}
pub struct AuthenticatedArchive {
    path: PathBuf,
    descriptor: Zeroizing<Vec<u8>>,
}
impl AuthenticatedArchive {
    pub fn check_descriptor_binding(&self, expected: &[u8]) -> Result<()> {
        need(self.descriptor.as_slice() == expected, Error::Context)
    }
    /// Private process handoff to the real native importer. The importer
    /// must still perform every identity/history/lease/poison check.
    pub fn write_descriptor_owner_private_new(&self, path: &Path) -> Result<()> {
        super::super::super::private_parents(path)?;
        let mut out = io(OpenOptions::new()
            .create_new(true)
            .write(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(path))?;
        io(out.write_all(&self.descriptor))?;
        io(out.sync_all())?;
        io(File::open(path.parent().ok_or(Error::Storage)?).and_then(|f| f.sync_all()))
    }
    pub(crate) fn with_joint_input<T>(
        &self,
        f: impl FnOnce(&[u8], &mut File) -> Result<T>,
    ) -> Result<T> {
        let mut file = io(OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&self.path))?;
        f(&self.descriptor, &mut file)
    }
}
pub fn authenticate_to(
    b: &SoftwareBackend,
    e: &Enrollment,
    c: &Capsule,
    input: &mut impl Read,
    path: &Path,
) -> Result<AuthenticatedArchive> {
    need(b.enrollment == *e, Error::Context)?;
    need(b.route == Route::Recovery, Error::Permission)?;
    let context = info(e, None);
    verify_tag(&b.mac, &context, &c.frame, &c.mac)?;
    let m = decode(&decrypt(&b.seed, &c.frame, &context)?, e)?;
    let parent = path.parent().ok_or(Error::Storage)?;
    let metadata = io(fs::symlink_metadata(parent))?;
    need(
        metadata.is_dir()
            && metadata.uid() == unsafe { libc::geteuid() }
            && metadata.mode() & 0o7777 == 0o700,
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
        .open(path))?;
    exact(input, STREAM)?;
    let mut total = 0u64;
    let mut sha = Sha256::new();
    let mut order = initial(e, &m.id);
    for index in 0..m.count {
        let n = u32_read(input)?;
        need(n > 0 && n <= FRAME_CAP, Error::Bounds)?;
        let frame = bytes_read(input, n, FRAME_CAP)?;
        let p = decrypt(&m.key, &frame, &info(e, Some((&m.id, index))))?;
        let mut r = Reader::new(&p);
        r.tag(STREAM)?;
        need(
            r.array::<32>()? == m.id && r.u64()? == index,
            Error::Context,
        )?;
        let bytes = r.blob(PIECE)?;
        let start = index.checked_mul(PIECE as u64).ok_or(Error::Bounds)?;
        let expected = if index + 1 == m.count {
            m.total.checked_sub(start).ok_or(Error::Bounds)? as usize
        } else {
            PIECE
        };
        need(bytes.len() == expected, Error::Completeness)?;
        r.end()?;
        total = total.checked_add(bytes.len() as u64).ok_or(Error::Bounds)?;
        need(total <= m.total, Error::Bounds)?;
        order = advance(order, index, &frame)?;
        sha.update(bytes);
        io(out.write_all(bytes))?;
    }
    need(u32_read(input)? == 0, Error::Completeness)?;
    let mut tail = [0];
    need(io(input.read(&mut tail))? == 0, Error::Encoding)?;
    need(
        total == m.total && order == m.ordered && <[u8; 32]>::from(sha.finalize()) == m.archive,
        Error::Completeness,
    )?;
    io(out.sync_all())?;
    drop(out);
    io(File::open(parent).and_then(|f| f.sync_all()))?;
    Ok(AuthenticatedArchive {
        path: path.to_owned(),
        descriptor: m.descriptor,
    })
}
