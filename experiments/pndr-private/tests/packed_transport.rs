//! Ciphertext codec/admission components only. Synthetic association encodings
//! here are not storage receipts, native financial fixtures or joined evidence.
#[allow(dead_code)]
#[path = "../src/lib.rs"]
mod subject;
use sha2::{Digest, Sha256};
use std::io::Cursor;
use subject::authority_vault::{
    self as v,
    recovery_contents::{
        self as c,
        financial_journal::{self as p2, joint},
        packed_transport as p,
    },
    *,
};

fn enrollment() -> Enrollment {
    Enrollment {
        network: [1; 32],
        config: [2; 32],
        profile: [3; 32],
        genesis: [4; 32],
        vault: [5; 32],
    }
}
fn blob(out: &mut Vec<u8>, bytes: &[u8]) {
    out.extend((bytes.len() as u32).to_be_bytes());
    out.extend(bytes);
}
fn owner_container(g: &SealingGrant) -> Vec<u8> {
    let frame = v::encrypt(&g.public, &[0x41; 8192], b"S12H-COMPONENT-ONLY").unwrap();
    let mut archive = b"PNDRS07A\x01".to_vec();
    blob(&mut archive, &frame);
    archive.extend([0; 32]);
    archive.push(5);
    for d in 1..=5 {
        archive.push(d);
        blob(&mut archive, &frame);
    }
    let extension = v::encrypt(&g.public, &[0x42; 300], b"S12H-COMPONENT-ONLY").unwrap();
    let mut capsule = b"PNDRS12W\x01".to_vec();
    capsule.extend([2, 2]);
    blob(&mut capsule, &extension);
    capsule.extend([0; 32]);
    let mut out = b"PNDRS12A\x01".to_vec();
    blob(&mut out, &archive);
    blob(&mut out, &capsule);
    c::PortableArchive::decode(&out).unwrap();
    out
}
fn descriptor(e: &Enrollment, bytes: &[u8]) -> Vec<u8> {
    let mut d = b"P4-JOINT-DATA-v1\0".to_vec();
    e.encode(&mut d);
    d.extend(10u64.to_be_bytes());
    d.extend(7u64.to_be_bytes());
    d.extend([6; 32]);
    blob(&mut d, b"exact head");
    blob(&mut d, b"exact identity");
    d.extend([7; 64]);
    d.extend(<[u8; 32]>::from(Sha256::digest(bytes)));
    d.extend(12u64.to_be_bytes());
    d.extend((bytes.len() as u64).to_be_bytes());
    d
}
struct Fixture {
    e: Enrollment,
    backend: SoftwareBackend,
    stream: Vec<u8>,
    owner: Vec<u8>,
    native: joint::Capsule,
    content: p::PackedContent,
}
impl Fixture {
    fn new(pieces: usize) -> Self {
        let e = enrollment();
        let backend = SoftwareBackend::enroll(e.clone(), Route::Recovery).unwrap();
        let g = backend.sealing_grant().unwrap();
        let bytes = vec![0x49; 4096 * pieces];
        let mut stream = Vec::new();
        let (native, stats) = joint::seal_archive(
            &g,
            &descriptor(&e, &bytes),
            &mut Cursor::new(bytes),
            &mut stream,
        )
        .unwrap();
        assert_eq!(stats.pieces, pieces as u64);
        let owner = owner_container(&g);
        let content = p::PackedContent::pack(&stream, &owner).unwrap();
        Self {
            e,
            backend,
            stream,
            owner,
            native,
            content,
        }
    }
    fn associations(&self) -> [Vec<Vec<u8>>; 2] {
        std::array::from_fn(|provider| {
            self.content
                .objects()
                .iter()
                .enumerate()
                .map(|(i, object)| {
                    let mut a = vec![(provider * 32 + i + 1) as u8; 32];
                    a.extend((object.len() as u32).to_be_bytes());
                    a.extend(<[u8; 32]>::from(Sha256::digest(object)));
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
            self.associations(),
            &self.content,
        )
        .unwrap();
        p::seal_root(
            &self.backend.sealing_grant().unwrap(),
            &self.content,
            &a,
            &self.native,
            [
                b"complete identity",
                b"complete lineage",
                b"complete prior obligations",
            ],
        )
        .unwrap()
    }
    fn open(&self) -> p::OpenedRoot {
        p::open_root(
            &self.backend,
            &self.e,
            &self.root(),
            [[0x21; 32], [0x22; 32]],
        )
        .unwrap()
    }
    fn reconstruct(
        &self,
        root: &p::OpenedRoot,
        objects: &[Vec<u8>],
        rows: &[Vec<u8>],
    ) -> Result<(Vec<u8>, Vec<u8>)> {
        let mut stream = Vec::new();
        let mut owner = Vec::new();
        let result = root.reconstruct(&[0x21; 32], objects, rows, &mut stream, &mut owner);
        if result.is_err() {
            assert!(stream.is_empty() && owner.is_empty());
        }
        result.map(|_| (stream, owner))
    }
}
fn max_version() -> p::VersionFootprint {
    p::VersionFootprint {
        content_bytes: vec![65536; 23],
        root_bytes: 50616,
        pieces: 264,
    }
}
#[test]
fn exact_order_and_retry_bytes() {
    let f = Fixture::new(25);
    let root = f.open();
    let (stream, owner) = f
        .reconstruct(&root, f.content.objects(), &f.associations()[0])
        .unwrap();
    assert_eq!(stream, f.stream);
    assert_eq!(owner, f.owner);
    assert_eq!(
        p::PackedContent::pack(&stream, &owner).unwrap().objects(),
        f.content.objects()
    );
    let again = f
        .reconstruct(&root, f.content.objects(), &f.associations()[0])
        .unwrap();
    assert_eq!(again, (stream, owner));
}
#[test]
fn complete_maximum_piece_profile() {
    let f = Fixture::new(264);
    let root = f.open();
    assert_eq!(f.content.objects().len(), 23);
    assert!(f.content.objects().iter().all(|o| o.len() <= 65536));
    let (s, o) = f
        .reconstruct(&root, f.content.objects(), &f.associations()[0])
        .unwrap();
    assert_eq!(s, f.stream);
    assert_eq!(o, f.owner);
}
#[test]
fn malformed_truncated_frame_refused() {
    let f = Fixture::new(1);
    let mut bad = f.stream.clone();
    bad[13] ^= 1;
    assert!(p::PackedContent::pack(&bad, &f.owner).is_err());
    assert!(p::PackedContent::pack(&f.stream[..f.stream.len() - 1], &f.owner).is_err());
    let mut trailing = f.stream.clone();
    trailing.push(0);
    assert!(p::PackedContent::pack(&trailing, &f.owner).is_err());
}
#[test]
fn missing_reordered_substituted_content_refused() {
    let f = Fixture::new(25);
    let root = f.open();
    let rows = f.associations();
    assert!(
        f.reconstruct(&root, &f.content.objects()[..22], &rows[0])
            .is_err()
    );
    let mut moved = f.content.objects().to_vec();
    moved.swap(0, 1);
    assert!(f.reconstruct(&root, &moved, &rows[0]).is_err());
    let mut replaced = f.content.objects().to_vec();
    replaced[22][128] ^= 1;
    assert!(f.reconstruct(&root, &replaced, &rows[0]).is_err());
    assert!(f.reconstruct(&root, f.content.objects(), &rows[0]).is_ok());
}
#[test]
fn root_missing_substituted_sidecars_and_index_refused() {
    let f = Fixture::new(1);
    let root = f.root();
    assert!(
        p::open_root(
            &f.backend,
            &f.e,
            &root[..root.len() - 1],
            [[0x21; 32], [0x22; 32]]
        )
        .is_err()
    );
    let mut corrupt = root.clone();
    let end = corrupt.len();
    corrupt[end - 1] ^= 1;
    assert!(p::open_root(&f.backend, &f.e, &corrupt, [[0x21; 32], [0x22; 32]]).is_err());
    let mut reserved = root;
    reserved[10] = 1;
    assert!(p::open_root(&f.backend, &f.e, &reserved, [[0x21; 32], [0x22; 32]]).is_err());
}
#[test]
fn association_substitution_and_duplicate_refused() {
    let f = Fixture::new(1);
    let scopes = [
        [[0x31; 32], [0x32; 32], [0x33; 32]],
        [[0x41; 32], [0x42; 32], [0x43; 32]],
    ];
    let a = p::ContentAssociations::from_association_bytes(
        [[0x21; 32], [0x22; 32]],
        f.associations(),
        &f.content,
    )
    .unwrap();
    assert!(a.check_original_grants(0, scopes).is_ok());
    assert!(a.check_original_grants(1, scopes).is_err());
    let mut rows = f.associations();
    rows[0][0][36] ^= 1;
    assert!(
        p::ContentAssociations::from_association_bytes([[0x21; 32], [0x22; 32]], rows, &f.content)
            .is_err()
    );
    let mut rows = f.associations();
    let id = rows[0][0][..32].to_vec();
    rows[0][1][..32].copy_from_slice(&id);
    assert!(
        p::ContentAssociations::from_association_bytes([[0x21; 32], [0x22; 32]], rows, &f.content)
            .is_err()
    );
    let rows = f.associations();
    let root = f.open();
    assert!(f.reconstruct(&root, f.content.objects(), &rows[1]).is_err());
}
#[test]
fn two_versions_six_controls_and_exact_grants() {
    let a = p::admit(&[max_version(), max_version()], &[4096; 6]).unwrap();
    assert_eq!(a.protected_members, 54);
    assert_eq!(a.protected_bytes, 3140464);
    assert_eq!(a.grant_bytes, [1045944, 1048576, 1045944]);
    for version in 0..2 {
        let batches = p::protection_batches(version).unwrap();
        let mut all = std::collections::BTreeSet::new();
        for batch in batches {
            let grant = p::grant_slot(version, batch[0]).unwrap();
            for ordinal in batch {
                assert_eq!(p::grant_slot(version, ordinal).unwrap(), grant);
                assert!(all.insert(ordinal));
            }
        }
        assert_eq!(all.len(), 24);
    }
}
#[test]
fn third_version_control_piece_overflow_refused_without_mutation() {
    assert!(p::admit(&[max_version(), max_version(), max_version()], &[4096; 6]).is_err());
    assert!(p::admit(&[max_version(), max_version()], &[4096; 7]).is_err());
    let mut v = max_version();
    v.pieces = 265;
    assert!(p::admit(&[v], &[]).is_err());
    let mut v = max_version();
    v.content_bytes[0] = u64::MAX;
    assert!(p::admit(&[v], &[]).is_err());
    assert!(p::admit(&[max_version(), max_version()], &[4096; 6]).is_ok());
}
#[test]
fn just_over_object_root_control_refused() {
    let mut v = max_version();
    v.content_bytes[0] = 65537;
    assert!(p::admit(&[v], &[]).is_err());
    let mut v = max_version();
    v.root_bytes = 50617;
    assert!(p::admit(&[v], &[]).is_err());
    assert!(p::admit(&[max_version()], &[4097]).is_err());
    assert!(p::check_grant_usage([1048576; 3], [64; 3]).is_ok());
    assert!(p::check_grant_usage([1048577, 0, 0], [1; 3]).is_err());
    assert!(p::check_grant_usage([1; 3], [65, 0, 0]).is_err());
}
#[test]
fn owner_container_incomplete_and_over_cap_refused() {
    let f = Fixture::new(1);
    assert!(p::PackedContent::pack(&f.stream, &f.owner[..f.owner.len() - 1]).is_err());
    assert!(p::PackedContent::pack(&f.stream, &vec![0; p::OWNER_CAP + 1]).is_err());
    assert!(p::PackedContent::pack(&f.stream, b"plaintext owner material").is_err());
}
#[test]
fn old_version_joint_cross_decode_refused() {
    let f = Fixture::new(1);
    assert!(p2::Capsule::decode(&f.native.encode().unwrap()).is_err());
    let mut old = b"PNDRS12N\x01".to_vec();
    old.push(1);
    blob(&mut old, b"cec-wallet-store-v2-prototype-1");
    f.e.encode(&mut old);
    old.extend(10u64.to_be_bytes());
    old.extend(7u64.to_be_bytes());
    old.extend([6; 32]);
    blob(&mut old, b"head");
    blob(&mut old, b"identity");
    let mut stream = Vec::new();
    let (root, _) = p2::seal_archive(
        &f.backend.sealing_grant().unwrap(),
        &old,
        &mut Cursor::new([1; 5]),
        &mut stream,
    )
    .unwrap();
    assert!(joint::Capsule::decode(&root.encode().unwrap()).is_err());
    let content = p::PackedContent::pack(&stream, &f.owner).unwrap();
    let rows = f.associations(); // lengths differ, so exact association mismatch also refuses.
    assert!(
        p::ContentAssociations::from_association_bytes([[0x21; 32], [0x22; 32]], rows, &content)
            .is_err()
    );
    assert!(
        joint::seal_archive(
            &f.backend.sealing_grant().unwrap(),
            &old,
            &mut Cursor::new([1; 5]),
            &mut Vec::new()
        )
        .is_err()
    );
}
#[test]
fn owner_pin_route_and_whole_hash_binding_refused() {
    let f = Fixture::new(1);
    let root = f.root();
    assert!(p::open_root(&f.backend, &f.e, &root, [[0x22; 32], [0x21; 32]]).is_err());
    let local = SoftwareBackend::enroll(f.e.clone(), Route::Local).unwrap();
    assert!(p::open_root(&local, &f.e, &root, [[0x21; 32], [0x22; 32]]).is_err());
    let bytes = [9; 100];
    let mut bad = descriptor(&f.e, &bytes);
    let at = bad.len() - 48;
    bad[at] ^= 1;
    assert!(
        joint::seal_archive(
            &f.backend.sealing_grant().unwrap(),
            &bad,
            &mut Cursor::new(bytes),
            &mut Vec::new()
        )
        .is_err()
    );
}
