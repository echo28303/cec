//! Static transport components only. These byte sizes are not native financial
//! measurements, provider receipts, grant funding or joined qualification.
#[allow(dead_code)]
#[path = "../src/owner_transport.rs"]
mod dispatch;
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
// Keep crate-qualified current dependencies in this private-seam test crate.
use sha2::{Digest, Sha256};
use std::{io::Cursor, os::unix::fs::DirBuilderExt};
use subject::authority_vault::{
    self as v,
    recovery_contents::{
        self as c,
        financial_journal::{joint as old, joint_v3 as j},
        packed_transport::{self as legacy, v2 as p},
    },
    *,
};
use subject::{authority_vault, contacts, nd1};
fn disposable_dir(label: &str) -> std::path::PathBuf {
    let mut nonce = [0u8; 16];
    getrandom::fill(&mut nonce).unwrap();
    let nonce: String = nonce.iter().map(|byte| format!("{byte:02x}")).collect();
    let dir = std::env::temp_dir()
        .canonicalize()
        .unwrap()
        .join(format!("cec-pndr-{label}-{nonce}"));
    std::fs::DirBuilder::new().mode(0o700).create(&dir).unwrap();
    dir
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
fn blob(out: &mut Vec<u8>, b: &[u8]) {
    out.extend((b.len() as u32).to_be_bytes());
    out.extend(b);
}
fn descriptor(e: &Enrollment, b: &[u8]) -> Vec<u8> {
    let mut d = b"P4-JOINT-DATA-v1\0".to_vec();
    e.encode(&mut d);
    d.extend(10u64.to_be_bytes());
    d.extend(7u64.to_be_bytes());
    d.extend([6; 32]);
    blob(&mut d, b"static head");
    blob(&mut d, b"static identity");
    d.extend([7; 64]);
    d.extend(<[u8; 32]>::from(Sha256::digest(b)));
    d.extend(12u64.to_be_bytes());
    d.extend((b.len() as u64).to_be_bytes());
    d
}
fn owner(g: &SealingGrant, plain: usize) -> Vec<u8> {
    let frame = v::encrypt(&g.public, &vec![0x41; plain], b"STATIC-TRANSPORT-ONLY").unwrap();
    let mut archive = b"PNDRS07A\x01".to_vec();
    blob(&mut archive, &frame);
    archive.extend([0; 32]);
    archive.push(5);
    for domain in 1..=5 {
        archive.push(domain);
        blob(&mut archive, &frame);
    }
    let extension = v::encrypt(&g.public, &[0x42; 300], b"STATIC-TRANSPORT-ONLY").unwrap();
    let mut capsule = b"PNDRS12W\x01".to_vec();
    capsule.extend([2, 2]);
    blob(&mut capsule, &extension);
    capsule.extend([0; 32]);
    let mut result = b"PNDRS12A\x01".to_vec();
    blob(&mut result, &archive);
    blob(&mut result, &capsule);
    c::PortableArchive::decode(&result).unwrap();
    result
}
struct Fixture {
    e: Enrollment,
    b: SoftwareBackend,
    raw: Vec<u8>,
    stream: Vec<u8>,
    owner: Vec<u8>,
    capsule: j::Capsule,
    packed: p::PackedContent,
}
impl Fixture {
    fn new(bytes: usize, owner_plain: usize) -> Self {
        let e = enrollment();
        let b = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let g = b.sealing_grant().unwrap();
        let raw = vec![0x53; bytes];
        let mut stream = Vec::new();
        let (capsule, m) = j::seal_archive(
            &g,
            &descriptor(&e, &raw),
            &mut Cursor::new(&raw),
            &mut stream,
        )
        .unwrap();
        assert_eq!(m.max_frame, 9350);
        assert_eq!(m.max_plain_buffer, 8192);
        let owner = owner(&g, owner_plain);
        let packed = p::PackedContent::pack(&stream, &owner).unwrap();
        Self {
            e,
            b,
            raw,
            stream,
            owner,
            capsule,
            packed,
        }
    }
    fn rows(&self) -> [Vec<Vec<u8>>; 2] {
        std::array::from_fn(|provider| {
            self.packed
                .objects()
                .iter()
                .enumerate()
                .map(|(i, b)| {
                    let mut a = vec![(provider * 32 + i + 1) as u8; 32];
                    a.extend((b.len() as u32).to_be_bytes());
                    a.extend(<[u8; 32]>::from(Sha256::digest(b)));
                    a.extend([0x31 + provider as u8 * 16 + p::grant_slot(0, i).unwrap() as u8; 32]);
                    a.extend(1u64.to_be_bytes());
                    a.extend([i as u8 + 1; 32]);
                    a
                })
                .collect()
        })
    }
    fn root(&self) -> Vec<u8> {
        let a = p::ContentAssociations::from_association_bytes(
            [[0x21; 32], [0x22; 32]],
            self.rows(),
            &self.packed,
        )
        .unwrap();
        p::seal_root(
            &self.b.sealing_grant().unwrap(),
            &self.packed,
            &a,
            &self.capsule,
            [
                b"complete identity",
                b"complete lineage",
                b"complete obligations",
            ],
        )
        .unwrap()
    }
    fn reconstruct(&self, objects: &[Vec<u8>], rows: &[Vec<u8>]) -> Result<(Vec<u8>, Vec<u8>)> {
        let root = p::open_root(&self.b, &self.e, &self.root(), [[0x21; 32], [0x22; 32]])?;
        let mut stream = Vec::new();
        let mut owner = Vec::new();
        let r = root.reconstruct(&[0x21; 32], objects, rows, &mut stream, &mut owner);
        if r.is_err() {
            assert!(stream.is_empty() && owner.is_empty());
        }
        r.map(|_| (stream, owner))
    }
}
#[test]
fn static_1082963_and_1200000_and_1_2_mib_complete_exact_roundtrip() {
    for bytes in [1_082_963, 1_200_000, 1_258_292] {
        let f = Fixture::new(bytes, 1024);
        println!("J3_STATIC_RAW_BYTES={bytes}");
        println!("J3_STATIC_STREAM_BYTES={}", f.stream.len());
        println!("J3_STATIC_OWNER_BYTES={}", f.owner.len());
        println!("J3_STATIC_ROOT_BYTES={}", f.root().len());
        println!(
            "J3_STATIC_MAX_OBJECT_BYTES={}",
            f.packed.objects().iter().map(Vec::len).max().unwrap()
        );
        assert_eq!(f.packed.objects().len(), 23);
        assert!(f.packed.objects().iter().all(|b| b.len() <= 65536));
        let (s, o) = f.reconstruct(f.packed.objects(), &f.rows()[0]).unwrap();
        assert_eq!(s, f.stream);
        assert_eq!(o, f.owner);
        assert_eq!(
            p::PackedContent::pack(&s, &o).unwrap().objects(),
            f.packed.objects()
        );
        let dir = disposable_dir("j3-static");
        let output = dir.join("archive");
        let opened =
            j::authenticate_to(&f.b, &f.e, &f.capsule, &mut Cursor::new(s), &output).unwrap();
        opened
            .check_descriptor_binding(&descriptor(&f.e, &f.raw))
            .unwrap();
        assert!(std::fs::read(output).unwrap() == f.raw);
        std::fs::remove_dir_all(&dir).unwrap();
    }
}
#[test]
fn raw_1300000_small_owner_fits_and_1_3_mib_refuses_before_output() {
    let f = Fixture::new(1_300_000, 128);
    f.reconstruct(f.packed.objects(), &f.rows()[0]).unwrap();
    let too_large = vec![0x51; 1_363_149];
    let mut output = Vec::new();
    assert!(matches!(
        j::seal_archive(
            &f.b.sealing_grant().unwrap(),
            &descriptor(&f.e, &too_large),
            &mut Cursor::new(too_large),
            &mut output
        ),
        Err(Error::Bounds)
    ));
    assert!(output.is_empty());
}
#[test]
fn independent_combined_payload_bound_preserves_fixed_positive() {
    let f = Fixture::new(1_258_292, 1024);
    let maximum = owner(&f.b.sealing_grant().unwrap(), 8192);
    assert!(maximum.len() <= p::OWNER_CAP);
    assert!(matches!(
        p::PackedContent::pack(&f.stream, &maximum),
        Err(Error::Bounds)
    ));
    assert!(p::PackedContent::pack(&f.stream, &f.owner).is_ok());
    let full_owner = Fixture::new(1_248_000, 8192);
    full_owner
        .reconstruct(full_owner.packed.objects(), &full_owner.rows()[0])
        .unwrap();
}
#[test]
fn old_limits_and_all_version_cross_decode_refusals_remain_strict() {
    let f = Fixture::new(1_082_963, 1024);
    assert!(
        old::seal_archive(
            &f.b.sealing_grant().unwrap(),
            &descriptor(&f.e, &f.raw),
            &mut Cursor::new(&f.raw),
            &mut Vec::new()
        )
        .is_err()
    );
    assert!(old::Capsule::decode(&f.capsule.encode().unwrap()).is_err());
    assert!(legacy::PackedContent::pack(&f.stream, &f.owner).is_err());
    assert!(legacy::open_root(&f.b, &f.e, &f.root(), [[0x21; 32], [0x22; 32]]).is_err());
    let mut stream = Vec::new();
    let bytes = vec![1; 4096];
    let (capsule, _) = old::seal_archive(
        &f.b.sealing_grant().unwrap(),
        &descriptor(&f.e, &bytes),
        &mut Cursor::new(bytes),
        &mut stream,
    )
    .unwrap();
    assert!(j::Capsule::decode(&capsule.encode().unwrap()).is_err());
    assert!(p::PackedContent::pack(&stream, &f.owner).is_err());
    assert!(dispatch::PackedContent::pack(&stream, &f.owner).is_ok());
    assert!(dispatch::PackedContent::pack(&f.stream, &f.owner).is_ok());
}
#[test]
fn fragments_missing_substituted_reordered_and_associations_refuse_atomically() {
    let f = Fixture::new(1_200_000, 1024);
    let rows = f.rows();
    assert!(f.reconstruct(&f.packed.objects()[..22], &rows[0]).is_err());
    let mut moved = f.packed.objects().to_vec();
    moved.swap(0, 1);
    assert!(f.reconstruct(&moved, &rows[0]).is_err());
    let mut changed = f.packed.objects().to_vec();
    changed[1][128] ^= 1;
    assert!(f.reconstruct(&changed, &rows[0]).is_err());
    assert!(f.reconstruct(f.packed.objects(), &rows[1]).is_err());
    assert!(f.reconstruct(f.packed.objects(), &rows[0]).is_ok());
}
#[test]
fn native_stream_order_truncation_and_oversize_refuse() {
    let f = Fixture::new(20000, 1024);
    assert!(p::PackedContent::pack(&f.stream[..f.stream.len() - 1], &f.owner).is_err());
    let mut trailing = f.stream.clone();
    trailing.push(0);
    assert!(p::PackedContent::pack(&trailing, &f.owner).is_err());
    let mut length = f.stream.clone();
    length[9..13].copy_from_slice(&u32::MAX.to_be_bytes());
    assert!(p::PackedContent::pack(&length, &f.owner).is_err());
    assert!(p::PackedContent::pack(&vec![0; p::STREAM_BYTES_CAP + 1], &f.owner).is_err());
}
#[test]
fn reconstructed_reordered_frames_still_require_original_joint_crypto_order() {
    let f = Fixture::new(20000, 1024);
    let first = u32::from_be_bytes(f.stream[9..13].try_into().unwrap()) as usize + 4;
    let second = 9 + first;
    assert_eq!(
        first,
        u32::from_be_bytes(f.stream[second..second + 4].try_into().unwrap()) as usize + 4
    );
    let mut swapped = f.stream.clone();
    swapped[9..second].copy_from_slice(&f.stream[second..second + first]);
    swapped[second..second + first].copy_from_slice(&f.stream[9..second]);
    assert!(p::PackedContent::pack(&swapped, &f.owner).is_ok());
    let dir = disposable_dir("j3-order");
    assert!(
        j::authenticate_to(
            &f.b,
            &f.e,
            &f.capsule,
            &mut Cursor::new(swapped),
            &dir.join("refused")
        )
        .is_err()
    );
    assert!(
        j::authenticate_to(
            &f.b,
            &f.e,
            &f.capsule,
            &mut Cursor::new(&f.stream),
            &dir.join("complete")
        )
        .is_ok()
    );
    let root = f.root();
    let mut corrupt = root.clone();
    let last = corrupt.len() - 1;
    corrupt[last] ^= 1;
    assert!(p::open_root(&f.b, &f.e, &corrupt, [[0x21; 32], [0x22; 32]]).is_err());
    assert!(p::open_root(&f.b, &f.e, &root[..last], [[0x21; 32], [0x22; 32]]).is_err());
    assert!(p::open_root(&f.b, &f.e, &root, [[0x21; 32], [0x22; 32]]).is_ok());
    std::fs::remove_dir_all(&dir).unwrap();
}
#[test]
fn two_versions_fixed_grant_member_caps_are_not_widened() {
    let f = Fixture::new(1_200_000, 1024);
    let root = f.root();
    let a = p::admit(
        &[
            f.packed.footprint(root.len()).unwrap(),
            f.packed.footprint(root.len()).unwrap(),
        ],
        &[4096; 6],
    )
    .unwrap();
    assert_eq!(a.protected_members, 54);
    assert!(a.protected_bytes <= 3 * 1048576);
    assert!(a.grant_bytes.iter().all(|b| *b <= 1048576));
    assert!(p::check_grant_usage([1048577, 0, 0], [1; 3]).is_err());
}
