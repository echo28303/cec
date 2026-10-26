use super::*;
use cec_nam::{
    note::{FieldBytes, NATIVE, Opening},
    proof::NoteTree,
};

fn commitment(value: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    bytes
}
fn commitments(count: usize) -> Vec<[u8; 32]> {
    (1..=count).map(|i| commitment(i as u64)).collect()
}
fn assert_current(tree: &CommitmentTree, commitments: &[[u8; 32]]) {
    assert_eq!(tree.len(), commitments.len() as u64);
    if !commitments.is_empty() {
        let leaves: Vec<_> = commitments
            .iter()
            .map(|c| FieldBytes::new(*c).unwrap())
            .collect();
        let direct = NoteTree::new(&leaves).unwrap();
        assert_eq!(tree.root().to_bytes(), direct.root().bytes());
        for position in [0, commitments.len() / 2, commitments.len() - 1] {
            let actual = tree.nam_witness(position as u64).unwrap();
            let expected = direct.membership(position as u32).unwrap();
            assert_eq!(actual.position, position as u32);
            assert_eq!(
                actual.siblings.map(FieldBytes::bytes),
                expected.siblings.map(FieldBytes::bytes)
            );
            assert_eq!(actual.root(leaves[position]).bytes(), direct.root().bytes());
        }
    }
    assert!(matches!(
        tree.nam_witness(tree.len()),
        Err(CryptoError::Witness)
    ));
    assert!(matches!(tree.witness(u64::MAX), Err(CryptoError::Witness)));
}

#[test]
fn tree_current_note_roots_and_witnesses_match_nam_relation() {
    // Actual current note commitments, independent of the tree implementation.
    let leaves: Vec<_> = (1..=33)
        .map(|i| {
            Opening {
                asset: NATIVE,
                amount: i,
                owner: FieldBytes::new(commitment(7)).unwrap(),
                rho: FieldBytes::new(commitment(i)).unwrap(),
            }
            .commitment()
            .unwrap()
            .bytes()
        })
        .collect();
    let mut tree = CommitmentTree::default();
    for size in [1, 2, 3, 7, 8, 9, 16, 17, 32, 33] {
        tree.append(&leaves[tree.len() as usize..size]).unwrap();
        assert_current(&tree, &leaves[..size]);
    }
    assert_eq!(tree.len(), 33); // No inactive proof slot becomes a leaf.
    let mut empty = FieldBytes::new([0; 32]).unwrap().field();
    for level in 0..32 {
        empty = cec_nam::note::tree_hash(level, empty, empty);
    }
    assert_eq!(
        CommitmentTree::default().root().to_bytes(),
        FieldBytes::from_field(empty).bytes()
    );
}

#[test]
fn tree_unbalanced_appends_preserve_snapshots_and_work_bounds() {
    let leaves = commitments(257);
    let mut tree = CommitmentTree::default();
    let mut snapshots = Vec::new();
    for size in [1, 3, 9, 17, 64, 65, 127, 129, 256, 257] {
        let start = tree.len() as usize;
        snapshots.push((tree.clone(), start));
        let before = tree.work();
        tree.append(&leaves[start..size]).unwrap();
        let expected_hashes: u64 = (1..=TREE_DEPTH)
            .map(|h| ((size - 1) as u64 >> h) - (start as u64 >> h) + 1)
            .sum();
        assert_eq!(tree.work().hash_calls - before.hash_calls, expected_hashes);
        assert_eq!(
            tree.work().node_copies - before.node_copies,
            expected_hashes + (size - start) as u64
        );
        assert_current(&tree, &leaves[..size]);
    }
    for (snapshot, len) in snapshots {
        assert_current(&snapshot, &leaves[..len]);
    }
}

#[test]
fn tree_snapshots_share_untouched_nodes_and_query_without_hashing() {
    let leaves = commitments(65);
    let mut tree = CommitmentTree::from_commitments(&leaves[..64]).unwrap();
    let old = tree.clone();
    let old_root = old.root();
    let before = tree.work();
    assert!(Arc::ptr_eq(
        old.root.as_ref().unwrap(),
        tree.root.as_ref().unwrap()
    ));
    tree.append(&leaves[64..]).unwrap();
    assert_eq!(tree.work().hash_calls - before.hash_calls, 32);
    assert_eq!(tree.work().node_copies - before.node_copies, 33);
    assert_eq!(old.root(), old_root);
    let mut old_node = old.root.as_ref().unwrap();
    let mut new_node = tree.root.as_ref().unwrap();
    for _ in 7..=TREE_DEPTH {
        old_node = old_node.left.as_ref().unwrap();
        new_node = new_node.left.as_ref().unwrap();
    }
    assert!(Arc::ptr_eq(old_node, new_node));
    let before = tree.work();
    for _ in 0..100 {
        std::hint::black_box(tree.root());
    }
    for position in [0, 32, 64] {
        tree.nam_witness(position).unwrap();
    }
    assert_eq!(tree.work().hash_calls, before.hash_calls);
    assert_eq!(tree.work().node_copies, before.node_copies);
    assert_eq!(tree.work().witness_nodes - before.witness_nodes, 96);
}

#[test]
fn tree_append_zero_noncanonical_and_empty_are_atomic() {
    let mut tree = CommitmentTree::from_commitments(&commitments(9)).unwrap();
    let before = tree.clone();
    let work = tree.work();
    for invalid in [[0; 32], [0xff; 32]] {
        assert_eq!(
            tree.append(&[commitment(10), invalid, commitment(12)]),
            Err(CryptoError::Malformed("tree commitment"))
        );
        assert_eq!(tree.len(), before.len());
        assert_eq!(tree.root(), before.root());
        assert_eq!(tree.work(), work);
        assert!(Arc::ptr_eq(
            tree.root.as_ref().unwrap(),
            before.root.as_ref().unwrap()
        ));
    }
    tree.append(&[]).unwrap();
    assert_eq!(tree.work(), work);
}

#[test]
fn tree_capacity_arithmetic_refuses_before_allocation() {
    assert_eq!(appended_len(0, TREE_CAPACITY), Ok(TREE_CAPACITY));
    assert_eq!(appended_len(TREE_CAPACITY - 1, 1), Ok(TREE_CAPACITY));
    assert_eq!(appended_len(TREE_CAPACITY, 0), Ok(TREE_CAPACITY));
    for (len, count) in [
        (0, TREE_CAPACITY + 1),
        (TREE_CAPACITY, 1),
        (1, u64::MAX),
        (u64::MAX, 1),
    ] {
        assert_eq!(appended_len(len, count), Err(CryptoError::TreeFull));
    }
}

#[test]
fn tree_last_capacity_position_and_full_append_are_atomic() {
    // A DAG of repeated identical leaves represents a real capacity-sized tree
    // with only O(depth) test allocations; no impossible 2^32-leaf Vec is needed.
    let encoded_leaf = commitment(42);
    let leaf = nam_tree::leaf(&encoded_leaf).unwrap();
    let mut full = vec![Arc::new(Node {
        hash: leaf,
        left: None,
        right: None,
    })];
    for height in 1..=TREE_DEPTH {
        let child = full[height as usize - 1].clone();
        let hash = nam_tree::combine(height - 1, &child.hash, &child.hash);
        full.push(Arc::new(Node {
            hash,
            left: Some(child.clone()),
            right: Some(child),
        }));
    }
    let mut prefix = None;
    for height in 1..=TREE_DEPTH {
        let left = full[height as usize - 1].clone();
        let hash = nam_tree::combine(
            height - 1,
            &left.hash,
            &subtree_hash(prefix.as_ref(), height - 1),
        );
        prefix = Some(Arc::new(Node {
            hash,
            left: Some(left),
            right: prefix,
        }));
    }
    let mut tree = CommitmentTree {
        root: prefix,
        len: TREE_CAPACITY - 1,
        ..CommitmentTree::default()
    };
    let old = tree.clone();
    tree.append(&[encoded_leaf]).unwrap();
    assert_eq!(tree.len(), TREE_CAPACITY);
    assert_eq!(tree.root(), Anchor::from(full[TREE_DEPTH as usize].hash));
    assert_eq!(
        tree.witness(TREE_CAPACITY - 1).unwrap().position(),
        u32::MAX
    );
    assert_eq!(
        tree.nam_witness(TREE_CAPACITY - 1)
            .unwrap()
            .root(FieldBytes::new(encoded_leaf).unwrap())
            .bytes(),
        tree.root().to_bytes()
    );
    assert!(matches!(
        old.witness(TREE_CAPACITY - 1),
        Err(CryptoError::Witness)
    ));
    assert_eq!(old.len(), TREE_CAPACITY - 1);
    let before = tree.work();
    let root = tree.root();
    assert_eq!(tree.append(&[encoded_leaf]), Err(CryptoError::TreeFull));
    assert_eq!(tree.append(&[[0xff; 32]]), Err(CryptoError::TreeFull));
    tree.append(&[]).unwrap();
    assert_eq!(tree.root(), root);
    assert_eq!(tree.len(), TREE_CAPACITY);
    assert_eq!(tree.work(), before);
    assert_eq!(tree.work().hash_calls, 32);
    assert_eq!(tree.work().node_copies, 33);
}
