//! Explicit finite S28LocalV1 archive transport. Historical codecs remain unchanged.
//! Byte authentication does not establish native semantics or provider entitlement.
use super::*;
use crate::authority_vault::{decrypt_s28_local_piece, encrypt_s28_local_piece};
pub const PIECE: usize = 15173;
const STREAM: &[u8] = b"PNDRS12J\x28";
const MANIFEST: &[u8] = b"PNDRS12M\x28";
const ROOT: &[u8] = b"PNDRS12R\x28";
pub const STREAM_CAP: u64 = crate::s28_capacity::S28Local::RAW_ARCHIVE_BYTES;
pub const SEALED_CAP: u64 = crate::s28_capacity::S28Local::SEALED_ARCHIVE_BYTES;
pub const PIECES_CAP: u64 = STREAM_CAP.div_ceil(PIECE as u64);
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
/// Preflight the exact native descriptor framing/context/declared archive bound
/// before reading a potentially large raw archive. Native semantics remain separate.
pub fn check_descriptor(bytes: &[u8], e: &Enrollment) -> Result<()> {
    descriptor(bytes, e)
}
fn info(e: &Enrollment, id: Option<(&[u8; 32], u64)>) -> Vec<u8> {
    let mut b = b"CEC-PNDR-S28-LOCAL-JOINT-v1\0".to_vec();
    e.encode(&mut b);
    match id {
        None => b.extend([40, 1, 0]),
        Some((id, n)) => {
            b.extend([40, 1, 1]);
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
        b.extend([4, 40]);
        blob(&mut b, &self.frame);
        b.extend(self.mac);
        need(b.len() <= 5623, Error::Bounds)?;
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        need(bytes.len() <= 5623, Error::Bounds)?;
        let mut r = Reader::new(bytes);
        r.tag(ROOT)?;
        need(r.byte()? == 4 && r.byte()? == 40, Error::Domain)?;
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
    let mut sealed = STREAM.len() as u64;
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
        let frame = encrypt_s28_local_piece(&pk, &p, &info(&g.enrollment, Some((&id, count))))?;
        sealed = sealed
            .checked_add(4 + frame.len() as u64)
            .ok_or(Error::Bounds)?;
        need(
            sealed.checked_add(4).ok_or(Error::Bounds)? <= SEALED_CAP,
            Error::Bounds,
        )?;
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
    // Cross-profile stream tags refuse before creating an output.
    exact(input, STREAM)?;
    let mut out = io(OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path))?;
    let mut total = 0u64;
    let mut sha = Sha256::new();
    let mut order = initial(e, &m.id);
    let mut sealed = STREAM.len() as u64;
    for index in 0..m.count {
        let n = u32_read(input)?;
        need(n > 0 && n <= FRAME_CAP, Error::Bounds)?;
        sealed = sealed.checked_add(4 + n as u64).ok_or(Error::Bounds)?;
        need(
            sealed.checked_add(4).ok_or(Error::Bounds)? <= SEALED_CAP,
            Error::Bounds,
        )?;
        let frame = bytes_read(input, n, FRAME_CAP)?;
        let p = decrypt_s28_local_piece(&m.key, &frame, &info(e, Some((&m.id, index))))?;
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;
    fn enrollment() -> Enrollment {
        Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        }
    }
    fn descriptor_for(e: &Enrollment, n: u64, hash: [u8; 32]) -> Vec<u8> {
        let mut d = b"P4-JOINT-DATA-v1\0".to_vec();
        e.encode(&mut d);
        d.extend(1u64.to_be_bytes());
        d.extend(1u64.to_be_bytes());
        d.extend([6; 32]);
        blob(&mut d, b"codec-test-head");
        blob(&mut d, b"codec-test-identity");
        d.extend([7; 32]);
        d.extend([8; 32]);
        d.extend(hash);
        d.extend(1u64.to_be_bytes());
        d.extend(n.to_be_bytes());
        d
    }
    #[test]
    fn s28_local_bound_and_early_oversize_refusal() {
        assert_eq!(STREAM_CAP, crate::s28_capacity::S28Local::RAW_ARCHIVE_BYTES);
        assert_eq!(STREAM_CAP, 207 * 1024 * 1024 / 2);
        assert_eq!(PIECES_CAP, 7153);
        // Full frame bound plus stream tag and terminal marker. This is a
        // mathematical upper bound, not financial history or full-run evidence.
        assert_eq!(9 + PIECES_CAP * (4 + FRAME_CAP as u64) + 4, 117_223_377);
        assert!(9 + PIECES_CAP * (4 + FRAME_CAP as u64) + 4 < SEALED_CAP);
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let d = descriptor_for(&e, STREAM_CAP + 1, [0; 32]);
        let mut out = Vec::new();
        assert!(matches!(
            seal_archive(
                &backend.sealing_grant().unwrap(),
                &d,
                &mut &b"unused"[..],
                &mut out
            ),
            Err(Error::Bounds)
        ));
        assert!(out.is_empty());
        let d = descriptor_for(&e, STREAM_CAP, [0; 32]);
        assert!(descriptor(&d, &e).is_ok());
    }
    #[test]
    fn s28_local_piece_and_control_profiles_are_strict() {
        let e = enrollment();
        let key = Secret::random().unwrap();
        let pk = key.public().unwrap();
        let context = info(&e, Some((&[9; 32], 0)));
        let bytes = vec![0x52; PIECE + 53];
        let frame = encrypt_s28_local_piece(&pk, &bytes, &context).unwrap();
        assert_eq!(frame.len(), FRAME_CAP);
        assert_eq!(
            decrypt_s28_local_piece(&key, &frame, &context)
                .unwrap()
                .as_slice(),
            bytes
        );
        assert!(encrypt(&pk, &bytes, &context).is_err());
        assert!(crate::authority_vault::decrypt_joint_v6_piece(&key, &frame, &context).is_err());
        assert!(encrypt_s28_local_piece(&pk, &vec![0; PIECE + 54], &context).is_err());
        assert!(decrypt_s28_local_piece(&key, &frame, &info(&e, None)).is_err());
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        // A small real packet exercises chunking and cross-profile rejection.
        let bytes = vec![0x53; 14_001];
        let cipher = backend
            .seal_owner_coordinator_packet_s28_local_v1(0, &bytes)
            .unwrap();
        assert_eq!(
            backend
                .open_owner_coordinator_packet_s28_local_v1(0, &cipher)
                .unwrap()
                .as_slice(),
            bytes
        );
        assert!(backend.open_owner_coordinator_packet(0, &cipher).is_err());
        assert!(
            backend
                .open_owner_coordinator_packet_s18(0, &cipher)
                .is_err()
        );
        let legacy = backend
            .seal_owner_coordinator_packet_s18(0, b"small")
            .unwrap();
        assert!(
            backend
                .open_owner_coordinator_packet_s28_local_v1(0, &legacy)
                .is_err()
        );
        let mut relabeled = legacy;
        relabeled[8] = 40;
        assert!(
            backend
                .open_owner_coordinator_packet_s28_local_v1(0, &relabeled)
                .is_err()
        );
        assert!(
            backend
                .seal_owner_coordinator_packet_s28_local_v1(
                    0,
                    &vec![0; crate::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES + 1]
                )
                .is_err()
        );
        let mut bad = cipher;
        bad[12..16].copy_from_slice(
            &((crate::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES + 1) as u32).to_be_bytes(),
        );
        assert!(matches!(
            backend.open_owner_coordinator_packet_s28_local_v1(0, &bad),
            Err(Error::Bounds)
        ));
    }
    #[test]
    fn s28_local_exact_control_plaintext_boundary() {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e, Route::Recovery).unwrap();
        let bytes = vec![0x55; crate::s28_capacity::S28Local::CONTROL_PLAINTEXT_BYTES];
        assert_eq!(bytes.len(), 255 * 7000);
        let cipher = backend
            .seal_owner_coordinator_packet_s28_local_v1(0, &bytes)
            .unwrap();
        assert!(cipher.len() <= crate::s28_capacity::S28Local::CONTROL_SEALED_BYTES);
        assert_eq!(cipher[16], u8::MAX);
        assert_eq!(cipher.len(), 2_100_962);
        assert_eq!(
            backend
                .open_owner_coordinator_packet_s28_local_v1(0, &cipher)
                .unwrap()
                .as_slice(),
            bytes
        );
        assert!(
            backend
                .open_owner_coordinator_packet_s28_local_v1(1, &cipher)
                .is_err()
        );
    }
    #[test]
    fn s28_local_small_archive_roundtrip_reopen_and_cross_profile_refusal() {
        archive_roundtrip(PIECE + 1);
    }
    #[test]
    #[ignore = "explicit synthetic full current stream boundary; no financial-history claim"]
    fn s28_local_full_stream_codec_boundary_roundtrip() {
        archive_roundtrip(STREAM_CAP as usize);
    }
    fn archive_roundtrip(n: usize) {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let bytes = vec![0x54; n];
        let d = descriptor_for(&e, bytes.len() as u64, Sha256::digest(&bytes).into());
        let mut stream = Vec::new();
        let (capsule, m) = seal_archive(
            &backend.sealing_grant().unwrap(),
            &d,
            &mut &bytes[..],
            &mut stream,
        )
        .unwrap();
        assert_eq!(m.pieces, (n as u64).div_ceil(PIECE as u64));
        assert!(stream.len() as u64 <= SEALED_CAP);
        if n as u64 == STREAM_CAP {
            assert_eq!(stream.len(), 36_242_025);
        }
        let encoded = capsule.encode().unwrap();
        for refused in [
            super::super::joint_v3::Capsule::decode(&encoded).is_err(),
            super::super::joint_v4::Capsule::decode(&encoded).is_err(),
            super::super::joint_v5::Capsule::decode(&encoded).is_err(),
            super::super::joint_v6::Capsule::decode(&encoded).is_err(),
        ] {
            assert!(refused);
        }
        let mut nonce = [0; 16];
        getrandom::fill(&mut nonce).unwrap();
        let path = std::env::temp_dir().join(format!(
            "pndr-s28-codec-{}",
            nonce.iter().map(|b| format!("{b:02x}")).collect::<String>()
        ));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let out = path.join("archive");
        let decoded = Capsule::decode(&encoded).unwrap();
        let authenticated =
            authenticate_to(&backend, &e, &decoded, &mut &stream[..], &out).unwrap();
        authenticated.check_descriptor_binding(&d).unwrap();
        assert_eq!(fs::read(&out).unwrap(), bytes);
        let mut foreign = stream;
        foreign[8] = 6;
        let refused = path.join("refused");
        assert!(authenticate_to(&backend, &e, &decoded, &mut &foreign[..], &refused).is_err());
        assert!(!refused.exists());
        fs::remove_dir_all(path).unwrap();
    }
}
