//! Explicit S25 J6 amendment: complete native DATA, at most 100 pieces and
//! 1,638,400 sealed bytes. J3/J4/J5 tags, bounds and decoding remain unchanged.
//! The native descriptor/archive format and provider quotas do not change.
use super::*;
use crate::authority_vault::{decrypt_joint_v6_piece, encrypt_joint_v6_piece};
pub const PIECE: usize = 15173;
const STREAM: &[u8] = b"PNDRS12J\x06";
const MANIFEST: &[u8] = b"PNDRS12M\x06";
const ROOT: &[u8] = b"PNDRS12R\x06";
pub const PIECES_CAP: u64 = 100;
pub const STREAM_CAP: u64 = 1_516_887;
pub const SEALED_CAP: u64 = 1_638_400;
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
        None => b.extend([6, 6, 0]),
        Some((id, n)) => {
            b.extend([6, 6, 1]);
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
        b.extend([4, 6]);
        blob(&mut b, &self.frame);
        b.extend(self.mac);
        need(b.len() <= 5623, Error::Bounds)?;
        Ok(b)
    }
    pub fn decode(bytes: &[u8]) -> Result<Self> {
        need(bytes.len() <= 5623, Error::Bounds)?;
        let mut r = Reader::new(bytes);
        r.tag(ROOT)?;
        need(r.byte()? == 4 && r.byte()? == 6, Error::Domain)?;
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
        let frame = encrypt_joint_v6_piece(&pk, &p, &info(&g.enrollment, Some((&id, count))))?;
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
        let p = decrypt_joint_v6_piece(&m.key, &frame, &info(e, Some((&m.id, index))))?;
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

    struct Sandbox(PathBuf);
    impl Sandbox {
        fn new() -> Self {
            let mut nonce = [0; 16];
            getrandom::fill(&mut nonce).unwrap();
            let name: String = nonce.iter().map(|n| format!("{n:02x}")).collect();
            let path = std::env::temp_dir().join(format!("pndr-j6-{name}"));
            fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
            Self(path)
        }
        fn output(&self, name: &str) -> PathBuf {
            self.0.join(name)
        }
    }
    impl Drop for Sandbox {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn enrollment() -> Enrollment {
        Enrollment {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
            genesis: [4; 32],
            vault: [5; 32],
        }
    }
    // Public synthetic bytes exercise the transport only. Native semantics are
    // independently checked by the unchanged archive verifier, never inferred here.
    fn descriptor_for(e: &Enrollment, bytes: &[u8]) -> Vec<u8> {
        let mut d = b"P4-JOINT-DATA-v1\0".to_vec();
        e.encode(&mut d);
        d.extend(1u64.to_be_bytes());
        d.extend(1u64.to_be_bytes());
        d.extend([6; 32]);
        blob(&mut d, b"public-test-head");
        blob(&mut d, b"public-test-identity");
        d.extend([7; 32]);
        d.extend([8; 32]);
        d.extend(<[u8; 32]>::from(Sha256::digest(bytes)));
        d.extend(1u64.to_be_bytes());
        d.extend((bytes.len() as u64).to_be_bytes());
        d
    }
    #[test]
    fn j6_piece_helpers_preserve_legacy_caps_and_refuse_other_purposes() {
        let e = enrollment();
        let key = Secret::random().unwrap();
        let pk = key.public().unwrap();
        let context = info(&e, Some((&[7; 32], 0)));
        let plain = vec![0x37; PIECE + 53];
        assert_eq!(plain.len(), 15_226);
        assert_eq!(crate::authority_vault::PLAINTEXT_CAP, 8192);
        assert_eq!(FRAME_CAP, 16384);
        assert!(matches!(encrypt(&pk, &plain, &context), Err(Error::Bounds)));
        let frame = encrypt_joint_v6_piece(&pk, &plain, &context).unwrap();
        assert_eq!(frame.len(), FRAME_CAP);
        assert!(matches!(parse_frame(&frame), Err(Error::Bounds)));
        assert!(matches!(
            decrypt(&key, &frame, &context),
            Err(Error::Bounds)
        ));
        assert_eq!(
            decrypt_joint_v6_piece(&key, &frame, &context)
                .unwrap()
                .as_slice(),
            plain
        );
        assert!(matches!(
            encrypt_joint_v6_piece(&pk, &vec![0; plain.len() + 1], &context),
            Err(Error::Bounds)
        ));
        let mut oversized = frame.clone();
        oversized.push(0);
        assert!(matches!(
            decrypt_joint_v6_piece(&key, &oversized, &context),
            Err(Error::Bounds)
        ));
        let root_context = info(&e, None);
        assert!(matches!(
            encrypt_joint_v6_piece(&pk, &plain, &root_context),
            Err(Error::Domain)
        ));
        assert!(matches!(
            decrypt_joint_v6_piece(&key, &frame, &root_context),
            Err(Error::Domain)
        ));
        let mut old_context = context.clone();
        let purpose = b"CEC-PNDR-S12H-JOINT\x02".len() + 160;
        old_context[purpose..purpose + 3].copy_from_slice(&[5, 5, 1]);
        assert!(matches!(
            encrypt_joint_v6_piece(&pk, &plain, &old_context),
            Err(Error::Domain)
        ));
        assert!(matches!(
            decrypt_joint_v6_piece(&key, &frame, &old_context),
            Err(Error::Domain)
        ));
        let legacy = vec![0x37; crate::authority_vault::PLAINTEXT_CAP];
        let legacy_frame = encrypt(&pk, &legacy, &context).unwrap();
        assert_eq!(
            decrypt(&key, &legacy_frame, &context).unwrap().as_slice(),
            legacy
        );
        assert!(matches!(
            encrypt(&pk, &vec![0; 8193], &context),
            Err(Error::Bounds)
        ));
    }
    #[test]
    fn j6_actual_seal_exact_boundary_and_retained_size_roundtrip() {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let sandbox = Sandbox::new();
        for (n, sealed, name) in [
            (1_426_181usize, 1_540_404usize, "retained-history-size"),
            (STREAM_CAP as usize, SEALED_CAP as usize, "exact-boundary"),
        ] {
            let raw = vec![0x52; n];
            let d = descriptor_for(&e, &raw);
            let mut stream = Vec::new();
            let (capsule, measurements) = seal_archive(
                &backend.sealing_grant().unwrap(),
                &d,
                &mut &raw[..],
                &mut stream,
            )
            .unwrap();
            assert_eq!(stream.len(), sealed);
            assert_eq!(measurements.bytes, n as u64);
            assert_eq!(measurements.pieces, (n as u64).div_ceil(PIECE as u64));
            assert!(stream.len() as u64 <= SEALED_CAP);
            assert_eq!(measurements.max_frame, FRAME_CAP);
            let encoded = capsule.encode().unwrap();
            assert!(encoded.starts_with(b"PNDRS12R\x06"));
            assert!(super::super::joint_v3::Capsule::decode(&encoded).is_err());
            assert!(super::super::joint_v4::Capsule::decode(&encoded).is_err());
            assert!(super::super::joint_v5::Capsule::decode(&encoded).is_err());
            let decoded = Capsule::decode(&encoded).unwrap();
            let output = sandbox.output(name);
            let authenticated =
                authenticate_to(&backend, &e, &decoded, &mut &stream[..], &output).unwrap();
            authenticated.check_descriptor_binding(&d).unwrap();
            assert_eq!(fs::read(output).unwrap(), raw);
            assert!(
                super::super::joint_v3::seal_archive(
                    &backend.sealing_grant().unwrap(),
                    &d,
                    &mut &raw[..],
                    &mut Vec::new()
                )
                .is_err()
            );
        }
        let over = vec![0x52; STREAM_CAP as usize + 1];
        let d = descriptor_for(&e, &over);
        let mut stream = Vec::new();
        assert!(matches!(
            seal_archive(
                &backend.sealing_grant().unwrap(),
                &d,
                &mut &over[..],
                &mut stream
            ),
            Err(Error::Bounds)
        ));
        assert!(stream.is_empty());
        // A misleading in-bound descriptor cannot allow excess archive input.
        let d = descriptor_for(&e, &over[..over.len() - 1]);
        assert!(matches!(
            seal_archive(
                &backend.sealing_grant().unwrap(),
                &d,
                &mut &over[..],
                &mut Vec::new()
            ),
            Err(Error::Bounds)
        ));
        assert_eq!(super::super::joint_v5::PIECES_CAP, 168);
        assert_eq!(super::super::joint_v5::STREAM_CAP, 1_367_352);
        assert_eq!(super::super::joint_v5::SEALED_CAP, 1_572_864);
        assert_eq!(super::super::joint_v4::PIECES_CAP, 161);
        assert_eq!(super::super::joint_v4::STREAM_CAP, 1_304_372);
        assert_eq!(super::super::joint_v4::SEALED_CAP, 1_500_000);
        assert_eq!(super::super::joint_v3::PIECES_CAP, 160);
        assert_eq!(super::super::joint_v3::STREAM_CAP, 1_300_000);
    }
    #[test]
    fn j6_rejects_tamper_foreign_context_truncation_and_descriptor_conflict() {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let raw = vec![0x23; PIECE + 17];
        let d = descriptor_for(&e, &raw);
        let mut stream = Vec::new();
        let (capsule, _) = seal_archive(
            &backend.sealing_grant().unwrap(),
            &d,
            &mut &raw[..],
            &mut stream,
        )
        .unwrap();
        let sandbox = Sandbox::new();
        let foreign = Enrollment {
            config: [9; 32],
            ..e.clone()
        };
        assert!(matches!(
            authenticate_to(
                &backend,
                &foreign,
                &capsule,
                &mut &stream[..],
                &sandbox.output("foreign")
            ),
            Err(Error::Context)
        ));
        let mut changed = stream.clone();
        *changed.last_mut().unwrap() ^= 1;
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &changed[..],
                &sandbox.output("terminator")
            )
            .is_err()
        );
        changed = stream.clone();
        changed[20] ^= 1;
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &changed[..],
                &sandbox.output("tampered")
            )
            .is_err()
        );
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &stream[..stream.len() - 1],
                &sandbox.output("truncated")
            )
            .is_err()
        );
        changed = stream.clone();
        changed.push(0);
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &changed[..],
                &sandbox.output("trailing")
            )
            .is_err()
        );
        let mut encoded = capsule.encode().unwrap();
        *encoded.last_mut().unwrap() ^= 1;
        let changed_capsule = Capsule::decode(&encoded).unwrap();
        assert!(
            authenticate_to(
                &backend,
                &e,
                &changed_capsule,
                &mut &stream[..],
                &sandbox.output("mac")
            )
            .is_err()
        );
        let mut conflict = d.clone();
        let hash_at = conflict.len() - 16 - 32;
        conflict[hash_at] ^= 1;
        assert!(
            seal_archive(
                &backend.sealing_grant().unwrap(),
                &conflict,
                &mut &raw[..],
                &mut Vec::new()
            )
            .is_err()
        );
        let mut old_stream = Vec::new();
        let old = super::super::joint_v3::seal_archive(
            &backend.sealing_grant().unwrap(),
            &d,
            &mut &raw[..],
            &mut old_stream,
        )
        .unwrap()
        .0;
        assert!(Capsule::decode(&old.encode().unwrap()).is_err());
        let old_auth = super::super::joint_v3::authenticate_to(
            &backend,
            &e,
            &old,
            &mut &old_stream[..],
            &sandbox.output("historical-j3"),
        )
        .unwrap();
        old_auth.check_descriptor_binding(&d).unwrap();
        let mut j4_stream = Vec::new();
        let old4 = super::super::joint_v4::seal_archive(
            &backend.sealing_grant().unwrap(),
            &d,
            &mut &raw[..],
            &mut j4_stream,
        )
        .unwrap()
        .0;
        assert!(Capsule::decode(&old4.encode().unwrap()).is_err());
        let old4_auth = super::super::joint_v4::authenticate_to(
            &backend,
            &e,
            &old4,
            &mut &j4_stream[..],
            &sandbox.output("historical-j4"),
        )
        .unwrap();
        old4_auth.check_descriptor_binding(&d).unwrap();
        let mut j5_stream = Vec::new();
        let old5 = super::super::joint_v5::seal_archive(
            &backend.sealing_grant().unwrap(),
            &d,
            &mut &raw[..],
            &mut j5_stream,
        )
        .unwrap()
        .0;
        assert!(Capsule::decode(&old5.encode().unwrap()).is_err());
        let old5_auth = super::super::joint_v5::authenticate_to(
            &backend,
            &e,
            &old5,
            &mut &j5_stream[..],
            &sandbox.output("historical-j5"),
        )
        .unwrap();
        old5_auth.check_descriptor_binding(&d).unwrap();
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &j5_stream[..],
                &sandbox.output("cross-stream-j5")
            )
            .is_err()
        );
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &j4_stream[..],
                &sandbox.output("cross-stream-j4")
            )
            .is_err()
        );
        assert!(
            authenticate_to(
                &backend,
                &e,
                &capsule,
                &mut &old_stream[..],
                &sandbox.output("cross-stream")
            )
            .is_err()
        );
    }
}
