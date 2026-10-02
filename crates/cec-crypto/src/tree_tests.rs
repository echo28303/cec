use super::*;
use std::time::{Duration, Instant};

// The original production implementation, kept as an independent full-history
// oracle. Its complete root/path rebuild deliberately remains test-only.
#[derive(Clone, Default)]
struct ReferenceTree {
    leaves: Vec<MerkleHashOrchard>,
}
impl ReferenceTree {
    fn append(&mut self, commitments: &[[u8; 32]]) -> Result<()> {
        if (self.leaves.len() as u64)
            .checked_add(commitments.len() as u64)
            .ok_or(CryptoError::TreeFull)?
            > TREE_CAPACITY
        {
            return Err(CryptoError::TreeFull);
        }
        let leaves = commitments
            .iter()
            .map(|c| {
                Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(c))
                    .map(|c| MerkleHashOrchard::from_cmx(&c))
                    .ok_or(CryptoError::Malformed("tree commitment"))
            })
            .collect::<Result<Vec<_>>>()?;
        self.leaves.extend(leaves);
        Ok(())
    }
    fn root_and_path(&self, position: Option<usize>) -> (Anchor, [MerkleHashOrchard; 32]) {
        let mut nodes = self.leaves.clone();
        let mut pos = position.unwrap_or(0);
        let mut path = [MerkleHashOrchard::empty_leaf(); 32];
        for depth in 0..TREE_DEPTH {
            let level = Level::from(depth);
            let empty = MerkleHashOrchard::empty_root(level);
            path[depth as usize] = nodes.get(pos ^ 1).copied().unwrap_or(empty);
            nodes = nodes
                .chunks(2)
                .map(|pair| {
                    MerkleHashOrchard::combine(level, &pair[0], pair.get(1).unwrap_or(&empty))
                })
                .collect();
            pos /= 2;
        }
        (
            nodes
                .first()
                .copied()
                .unwrap_or_else(|| MerkleHashOrchard::empty_root(Level::from(TREE_DEPTH)))
                .into(),
            path,
        )
    }
}

// Canonical public field encodings used only for data-structure tests. These do
// not represent a fabricated payment, proof, or native chain.
fn commitment(value: u64) -> [u8; 32] {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    bytes
}
fn commitments(count: usize) -> Vec<[u8; 32]> {
    (0..count).map(|i| commitment(i as u64)).collect()
}
fn assert_path(tree: &CommitmentTree, reference: &ReferenceTree, position: usize) {
    let (root, path) = reference.root_and_path(Some(position));
    let actual = tree.witness(position as u64).unwrap();
    assert_eq!(actual.position(), position as u32);
    assert_eq!(actual.auth_path(), path);
    let leaf = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
        &reference.leaves[position].to_bytes(),
    ))
    .unwrap();
    assert_eq!(actual.root(leaf), root);
    assert_eq!(tree.root(), root);
}
fn assert_samples(tree: &CommitmentTree, reference: &ReferenceTree) {
    assert_eq!(tree.root(), reference.root_and_path(None).0);
    assert_eq!(tree.len(), reference.leaves.len() as u64);
    assert_eq!(tree.is_empty(), reference.leaves.is_empty());
    if !reference.leaves.is_empty() {
        for position in [0, reference.leaves.len() / 2, reference.leaves.len() - 1] {
            assert_path(tree, reference, position);
        }
    }
    assert!(matches!(
        tree.witness(tree.len()),
        Err(CryptoError::Witness)
    ));
    assert!(matches!(tree.witness(u64::MAX), Err(CryptoError::Witness)));
}

#[test]
fn tree_empty_small_and_power_boundaries_match_reference() {
    let history = commitments(257);
    let mut tree = CommitmentTree::default();
    let mut reference = ReferenceTree::default();
    for size in [
        0, 1, 2, 3, 4, 7, 8, 9, 15, 16, 17, 31, 32, 33, 63, 64, 65, 127, 128, 129, 255, 256, 257,
    ] {
        let start = tree.len() as usize;
        tree.append(&history[start..size]).unwrap();
        reference.append(&history[start..size]).unwrap();
        assert_samples(&tree, &reference);
    }
    assert_eq!(CommitmentTree::default().root(), Anchor::empty_tree());
    let small = CommitmentTree::from_commitments(&history[..33]).unwrap();
    let mut small_reference = ReferenceTree::default();
    small_reference.append(&history[..33]).unwrap();
    for position in 0..33 {
        assert_path(&small, &small_reference, position);
    }
}

#[test]
fn tree_random_chunks_and_retained_snapshot_paths_match_reference() {
    let mut seed = 0x91a6_305f_c482_7d12_u64;
    let mut random = || {
        seed ^= seed << 13;
        seed ^= seed >> 7;
        seed ^= seed << 17;
        seed
    };
    let history: Vec<_> = (0..97).map(|_| commitment(random())).collect();
    let mut tree = CommitmentTree::default();
    let mut reference = ReferenceTree::default();
    let mut snapshots = Vec::new();
    while tree.len() < history.len() as u64 {
        let start = tree.len() as usize;
        let end = (start + 1 + random() as usize % 19).min(history.len());
        snapshots.push((tree.clone(), reference.clone()));
        tree.append(&history[start..end]).unwrap();
        reference.append(&history[start..end]).unwrap();
        assert_samples(&tree, &reference);
    }
    for position in 0..history.len() {
        assert_path(&tree, &reference, position);
    }
    for (old, old_reference) in snapshots {
        assert_samples(&old, &old_reference);
        for position in 0..old_reference.leaves.len() {
            assert_path(&old, &old_reference, position);
        }
    }
}

#[test]
fn tree_batch_schedule_matches_scalar_for_unbalanced_ranges() {
    for (start, count) in [
        (0, 1),
        (0, 2),
        (0, 32), // Configured count-bound component shape:16 payments,two actions each.
        (1, 2),
        (3, 17),
        (31, 32),
        (63, 65),
        (127, 257),
        (1, 512),
        (511, 1024), // Wider public component batch, crossing the 256-pair cap.
    ] {
        let history = commitments(start + count);
        let mut tree = CommitmentTree::from_commitments(&history[..start]).unwrap();
        let old = tree.clone();
        let mut reference = ReferenceTree::default();
        reference.append(&history[..start]).unwrap();
        let old_reference = reference.clone();
        let before = tree.work();
        tree.append(&history[start..]).unwrap();
        reference.append(&history[start..]).unwrap();
        assert_samples(&tree, &reference);
        assert_samples(&old, &old_reference);

        // Independently derive each affected level's width from absolute range
        // endpoints, including odd starts and both bounded-chunk edge cases.
        let mut hashes = 0;
        let mut batch_calls = 0;
        let mut batch_pairs = 0;
        let mut max_width = 0;
        for height in 1..=TREE_DEPTH {
            let width = (((start + count - 1) as u64) >> height) - ((start as u64) >> height) + 1;
            hashes += width;
            let full_chunks = width / MAX_BATCH_PAIRS as u64;
            let remainder = width % MAX_BATCH_PAIRS as u64;
            batch_calls += full_chunks;
            batch_pairs += full_chunks * MAX_BATCH_PAIRS as u64;
            if full_chunks > 0 {
                max_width = MAX_BATCH_PAIRS as u64;
            }
            if remainder > 1 {
                batch_calls += 1;
                batch_pairs += remainder;
                max_width = max_width.max(remainder);
            }
        }
        let after = tree.work();
        assert_eq!(after.hash_calls - before.hash_calls, hashes);
        assert_eq!(
            after.node_copies - before.node_copies,
            hashes + count as u64
        );
        assert_eq!(after.batch_calls - before.batch_calls, batch_calls);
        assert_eq!(after.batch_pairs - before.batch_pairs, batch_pairs);
        assert_eq!(after.batch_max_width, before.batch_max_width.max(max_width));
        assert!(after.batch_max_width <= MAX_BATCH_PAIRS as u64);
        assert_eq!(
            std::mem::size_of::<Node>(),
            std::mem::size_of::<MerkleHashOrchard>() + 2 * std::mem::size_of::<Option<Arc<Node>>>()
        );
    }
}

#[test]
fn tree_snapshots_share_untouched_nodes_and_copy_only_append_path() {
    let mut tree = CommitmentTree::from_commitments(&commitments(64)).unwrap();
    let old_root = tree.root();
    let old_work = tree.work();
    let old = tree.clone();
    assert_eq!(old.work(), old_work);
    assert!(Arc::ptr_eq(
        old.root.as_ref().unwrap(),
        tree.root.as_ref().unwrap()
    ));
    tree.append(&[commitment(64)]).unwrap();
    assert_eq!(tree.work().hash_calls - old_work.hash_calls, 32);
    assert_eq!(tree.work().node_copies - old_work.node_copies, 33);
    assert_eq!(tree.work().batch_calls, old_work.batch_calls);
    assert_eq!(tree.work().batch_pairs, old_work.batch_pairs);
    assert_eq!(old.root(), old_root);
    assert_eq!(old.len(), 64);
    // Walk through the unchanged upper-left branches to the level-6 boundary;
    // the original complete 64-leaf subtree is shared, not recursively copied.
    let mut old_node = old.root.as_ref().unwrap();
    let mut new_node = tree.root.as_ref().unwrap();
    for _ in 7..=TREE_DEPTH {
        old_node = old_node.left.as_ref().unwrap();
        new_node = new_node.left.as_ref().unwrap();
    }
    assert!(Arc::ptr_eq(old_node, new_node));
    let before = tree.work();
    for _ in 0..100 {
        assert_eq!(tree.root(), tree.root());
    }
    assert_eq!(tree.work(), before);
    tree.witness(0).unwrap();
    tree.witness(32).unwrap();
    tree.witness(64).unwrap();
    assert_eq!(tree.work().witness_nodes - before.witness_nodes, 96);
    assert_eq!(old.work(), old_work);
}

#[test]
fn tree_append_invalid_middle_and_empty_are_atomic() {
    let mut tree = CommitmentTree::from_commitments(&commitments(9)).unwrap();
    let before = tree.clone();
    let before_work = tree.work();
    assert_eq!(
        tree.append(&[commitment(10), [0xff; 32], commitment(12)]),
        Err(CryptoError::Malformed("tree commitment"))
    );
    assert_eq!(tree.len(), before.len());
    assert_eq!(tree.root(), before.root());
    assert_eq!(tree.work(), before_work);
    assert!(Arc::ptr_eq(
        tree.root.as_ref().unwrap(),
        before.root.as_ref().unwrap()
    ));
    tree.append(&[]).unwrap();
    assert_eq!(tree.work(), before_work);
    for position in 0..tree.len() {
        assert_eq!(
            tree.witness(position).unwrap().auth_path(),
            before.witness(position).unwrap().auth_path()
        );
    }
    assert!(matches!(
        CommitmentTree::from_commitments(&[commitment(1), [0xff; 32]]),
        Err(CryptoError::Malformed("tree commitment"))
    ));
}

#[test]
fn tree_capacity_and_overflow_arithmetic_reject_before_allocation() {
    assert_eq!(appended_len(0, TREE_CAPACITY), Ok(TREE_CAPACITY));
    assert_eq!(
        appended_len(0, TREE_CAPACITY + 1),
        Err(CryptoError::TreeFull)
    );
    assert_eq!(appended_len(TREE_CAPACITY - 1, 1), Ok(TREE_CAPACITY));
    assert_eq!(appended_len(TREE_CAPACITY, 0), Ok(TREE_CAPACITY));
    assert_eq!(appended_len(TREE_CAPACITY, 1), Err(CryptoError::TreeFull));
    assert_eq!(appended_len(1, u64::MAX), Err(CryptoError::TreeFull));
    assert_eq!(appended_len(u64::MAX, 1), Err(CryptoError::TreeFull));
}

#[test]
fn tree_last_capacity_position_and_full_append_are_atomic() {
    // A DAG of repeated identical leaves represents a real capacity-sized tree
    // with only O(depth) test allocations; no impossible 2^32-leaf Vec is needed.
    let encoded_leaf = commitment(42);
    let leaf =
        Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&encoded_leaf))
            .unwrap();
    let mut full = vec![Arc::new(Node {
        hash: MerkleHashOrchard::from_cmx(&leaf),
        left: None,
        right: None,
    })];
    for height in 1..=TREE_DEPTH {
        let child = full[height as usize - 1].clone();
        let hash = MerkleHashOrchard::combine(Level::from(height - 1), &child.hash, &child.hash);
        full.push(Arc::new(Node {
            hash,
            left: Some(child.clone()),
            right: Some(child),
        }));
    }
    let mut prefix = None;
    for height in 1..=TREE_DEPTH {
        let left = full[height as usize - 1].clone();
        let hash = MerkleHashOrchard::combine(
            Level::from(height - 1),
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
        tree.witness(TREE_CAPACITY - 1).unwrap().root(leaf),
        tree.root()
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
    assert_eq!(tree.work().batch_calls, 0);
    assert_eq!(tree.work().batch_pairs, 0);
}

fn timed(mut operation: impl FnMut(), repetitions: u32) -> Duration {
    let start = Instant::now();
    for _ in 0..repetitions {
        operation();
    }
    start.elapsed()
}

#[test]
#[ignore = "matched real Orchard tree microbenchmark at 64/4096/65536 leaves"]
fn tree_work_and_matched_reference_benchmark() {
    // Public canonical fields provide component evidence, not native payments.
    // k=32 exercises the configured payment-count bound; native byte limits may
    // bind earlier. Initial loading is shared across both steady-state k values.
    // Initialize the pinned library's lazy empty-subtree cache before matching.
    std::hint::black_box(Anchor::empty_tree());
    for size in [64, 4096, 65536] {
        let history = commitments(size);
        let start = Instant::now();
        let mut reference = ReferenceTree::default();
        reference.append(&history).unwrap();
        let root = reference.root_and_path(None).0;
        let reference_load = start.elapsed();
        let start = Instant::now();
        let tree = CommitmentTree::from_commitments(&history).unwrap();
        let candidate_load = start.elapsed();
        let initial_work = tree.work();
        assert_eq!(tree.root(), root);
        let candidate_root = timed(
            || {
                std::hint::black_box(tree.root());
            },
            1000,
        );
        let reference_root = timed(
            || {
                std::hint::black_box(reference.root_and_path(None).0);
            },
            1,
        );
        let candidate_snapshot = timed(
            || {
                std::hint::black_box(tree.clone());
            },
            1000,
        );
        let reference_snapshot = timed(
            || {
                std::hint::black_box(reference.clone());
            },
            1000,
        );
        let positions = [0, size / 2, size - 1];
        let start = Instant::now();
        for position in positions {
            std::hint::black_box(tree.witness(position as u64).unwrap());
        }
        let candidate_witness = start.elapsed();
        let start = Instant::now();
        for position in positions {
            std::hint::black_box(reference.root_and_path(Some(position)));
        }
        let reference_witness = start.elapsed();
        for (count, hashes, copies, batch_calls, batch_pairs) in
            [(2, 32, 34, 0, 0), (32, 58, 90, 4, 30)]
        {
            let append_label = if count == 32 {
                "configured_count_bound_component"
            } else {
                "two_commitment_component"
            };
            // Retain the original snapshots throughout both append experiments.
            // Their setup clones are measured separately above, not in append.
            let mut appended_tree = tree.clone();
            let mut appended_reference = reference.clone();
            let work = appended_tree.work();
            let batch: Vec<_> = (0..count).map(|i| commitment(size as u64 + i)).collect();
            let start = Instant::now();
            appended_tree.append(&batch).unwrap();
            let candidate_append = start.elapsed();
            let start = Instant::now();
            appended_reference.append(&batch).unwrap();
            std::hint::black_box(appended_reference.root_and_path(None).0);
            let reference_append_and_root = start.elapsed();
            assert_eq!(
                appended_tree.root(),
                appended_reference.root_and_path(None).0
            );
            assert_eq!(tree.root(), root);
            for position in positions {
                assert_path(&tree, &reference, position);
            }
            let after = appended_tree.work();
            assert_eq!(after.hash_calls - work.hash_calls, hashes);
            assert_eq!(after.node_copies - work.node_copies, copies);
            assert_eq!(after.batch_calls - work.batch_calls, batch_calls);
            assert_eq!(after.batch_pairs - work.batch_pairs, batch_pairs);
            assert_eq!(after.witness_nodes, work.witness_nodes);
            println!(
                "tree_benchmark history={size} append_k={count} append_label={append_label} candidate_initial_ns={} reference_initial_ns={} candidate_root_1000_ns={} reference_root_1_ns={} candidate_snapshot_1000_ns={} reference_snapshot_1000_ns={} candidate_witness_3_ns={} reference_witness_3_ns={} candidate_append_ns={} reference_append_and_root_ns={} append_hash_calls={} append_node_copies={} append_batch_calls={} append_batch_pairs={} initial_hash_calls={} initial_batch_calls={} initial_batch_pairs={} initial_batch_max_width={} snapshot_node_copies=0 witness_nodes_per_query=32 node_bytes={}",
                candidate_load.as_nanos(),
                reference_load.as_nanos(),
                candidate_root.as_nanos(),
                reference_root.as_nanos(),
                candidate_snapshot.as_nanos(),
                reference_snapshot.as_nanos(),
                candidate_witness.as_nanos(),
                reference_witness.as_nanos(),
                candidate_append.as_nanos(),
                reference_append_and_root.as_nanos(),
                after.hash_calls - work.hash_calls,
                after.node_copies - work.node_copies,
                after.batch_calls - work.batch_calls,
                after.batch_pairs - work.batch_pairs,
                initial_work.hash_calls,
                initial_work.batch_calls,
                initial_work.batch_pairs,
                initial_work.batch_max_width,
                std::mem::size_of::<Node>(),
            );
        }
    }
}

fn incremental_tree(history: &[[u8; 32]], scalar_hashing: bool) -> CommitmentTree {
    let mut tree = CommitmentTree {
        scalar_hashing,
        ..CommitmentTree::default()
    };
    tree.append(history).unwrap();
    tree
}

fn assert_incremental_pair(scalar: &CommitmentTree, batched: &CommitmentTree, positions: &[u64]) {
    assert_eq!(scalar.len(), batched.len());
    assert_eq!(scalar.root(), batched.root());
    for &position in positions {
        let scalar_path = scalar.witness(position).unwrap();
        let batch_path = batched.witness(position).unwrap();
        assert_eq!(scalar_path.position(), batch_path.position());
        assert_eq!(scalar_path.auth_path(), batch_path.auth_path());
        let leaf = Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(
            &commitment(position),
        ))
        .unwrap();
        assert_eq!(scalar_path.root(leaf), scalar.root());
        assert_eq!(batch_path.root(leaf), batched.root());
    }
}

#[test]
fn tree_orchard016_batch_primitive_matches_scalar_at_every_level() {
    let a = MerkleHashOrchard::from_cmx(
        &Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&commitment(
            17,
        )))
        .unwrap(),
    );
    let b = MerkleHashOrchard::from_cmx(
        &Option::<ExtractedNoteCommitment>::from(ExtractedNoteCommitment::from_bytes(&commitment(
            29,
        )))
        .unwrap(),
    );
    for height in 0..TREE_DEPTH {
        let level = Level::from(height);
        let empty = MerkleHashOrchard::empty_root(level);
        let pairs = [
            (empty, empty),
            (a, empty),
            (empty, b),
            (a, b),
            (b, a),
            (a, a),
            (a, b),
        ];
        for count in [0, 1, pairs.len()] {
            let expected: Vec<_> = pairs[..count]
                .iter()
                .map(|(left, right)| MerkleHashOrchard::combine(level, left, right))
                .collect();
            let actual = MerkleHashOrchard::combine_batch(
                level,
                pairs[..count].iter().map(|(left, right)| (left, right)),
            );
            assert_eq!(actual, expected, "level={height} count={count}");
        }
    }
}

#[test]
fn tree_incremental_scalar_and_batch256_match_chunk_edges_and_snapshots() {
    // These are parent-pair chunk edges, rather than merely leaf-count edges.
    for (start, count) in [(0, 510), (0, 512), (0, 514), (1, 1024), (511, 514)] {
        let history = commitments(start + count);
        let mut scalar = incremental_tree(&history[..start], true);
        let mut batched = incremental_tree(&history[..start], false);
        let old_scalar = scalar.clone();
        let old_batched = batched.clone();
        let old_root = old_scalar.root();
        let before_scalar = scalar.work();
        let before_batch = batched.work();
        scalar.append(&history[start..]).unwrap();
        batched.append(&history[start..]).unwrap();
        let after_scalar = scalar.work();
        let after_batch = batched.work();
        assert_eq!(
            after_scalar.hash_calls - before_scalar.hash_calls,
            after_batch.hash_calls - before_batch.hash_calls
        );
        assert_eq!(
            after_scalar.node_copies - before_scalar.node_copies,
            after_batch.node_copies - before_batch.node_copies
        );
        assert_pair_schedule(
            start as u64,
            count as u64,
            true,
            before_scalar,
            after_scalar,
        );
        assert_pair_schedule(start as u64, count as u64, false, before_batch, after_batch);
        assert_eq!(after_scalar.batch_calls, 0);
        assert_eq!(after_scalar.batch_pairs, 0);
        assert!(after_batch.batch_max_width <= MAX_BATCH_PAIRS as u64);
        assert_incremental_pair(
            &scalar,
            &batched,
            &[0, (start + count) as u64 / 2, (start + count - 1) as u64],
        );
        let mut reference = ReferenceTree::default();
        reference.append(&history).unwrap();
        assert_samples(&batched, &reference);
        let old_positions: Vec<_> = if start == 0 {
            vec![]
        } else {
            vec![0, (start - 1) as u64]
        };
        assert_incremental_pair(&old_scalar, &old_batched, &old_positions);
        assert_eq!(old_scalar.root(), old_root);
        assert_eq!(old_batched.root(), old_root);
        assert_eq!(old_scalar.work().hash_calls, before_scalar.hash_calls);
        assert_eq!(old_batched.work().hash_calls, before_batch.hash_calls);
    }
}

// Independently derive the actual chunk schedule from the affected absolute
// parent range. Counter checks bind this description to executed hashing work.
fn pair_schedule(start: u64, count: u64, scalar_hashing: bool) -> serde_json::Value {
    let rows: Vec<_> = (1..=TREE_DEPTH)
        .map(|height| {
            let pairs = ((start + count - 1) >> height) - (start >> height) + 1;
            let full = pairs / MAX_BATCH_PAIRS as u64;
            let remainder = pairs % MAX_BATCH_PAIRS as u64;
            let widths = if scalar_hashing {
                vec![]
            } else {
                let mut widths = Vec::new();
                if full > 0 {
                    widths.push(serde_json::json!({"width": MAX_BATCH_PAIRS, "calls": full}));
                }
                if remainder > 1 {
                    widths.push(serde_json::json!({"width": remainder, "calls": 1}));
                }
                widths
            };
            serde_json::json!({"level": height - 1, "pairs": pairs, "batch_width_counts": widths})
        })
        .collect();
    serde_json::json!(rows)
}

fn assert_pair_schedule(
    start: u64,
    count: u64,
    scalar_hashing: bool,
    before: TreeWorkSnapshot,
    after: TreeWorkSnapshot,
) {
    let schedule = pair_schedule(start, count, scalar_hashing);
    let mut hashes = 0;
    let mut calls = 0;
    let mut pairs = 0;
    let mut max_width = 0;
    for row in schedule.as_array().unwrap() {
        hashes += row["pairs"].as_u64().unwrap();
        for width in row["batch_width_counts"].as_array().unwrap() {
            let size = width["width"].as_u64().unwrap();
            let count = width["calls"].as_u64().unwrap();
            calls += count;
            pairs += count * size;
            max_width = max_width.max(size);
        }
    }
    assert_eq!(after.hash_calls - before.hash_calls, hashes);
    assert_eq!(after.node_copies - before.node_copies, hashes + count);
    assert_eq!(after.batch_calls - before.batch_calls, calls);
    assert_eq!(after.batch_pairs - before.batch_pairs, pairs);
    assert_eq!(after.batch_max_width, before.batch_max_width.max(max_width));
}

fn work_delta_json(before: TreeWorkSnapshot, after: TreeWorkSnapshot) -> serde_json::Value {
    let hashes = after.hash_calls - before.hash_calls;
    let pairs = after.batch_pairs - before.batch_pairs;
    serde_json::json!({
        "hash_calls": hashes,
        "scalar_calls": hashes - pairs,
        "node_allocations": after.node_copies - before.node_copies,
        "batch_calls": after.batch_calls - before.batch_calls,
        "batch_pairs": pairs,
        "cumulative_batch_max_width": after.batch_max_width,
        "witness_nodes": after.witness_nodes - before.witness_nodes,
        "allocator_calls": null,
        "allocated_bytes": null,
        "peak_rss_bytes": null,
    })
}

#[test]
#[ignore = "same-0.16 incremental scalar versus bounded batch256 component, 3 repetitions"]
fn tree_incremental_scalar_vs_batch256_benchmark() {
    const SIZE: usize = 65536;
    // Warm only the shared upstream empty-subtree cache, identically for both
    // arms. No root or complete-history oracle rebuilding enters timed spans.
    std::hint::black_box(Anchor::empty_tree());
    let history = commitments(SIZE);
    for repetition in 0..3 {
        let mut loaded = Vec::new();
        // Alternate order to expose drift instead of always warming one arm.
        for scalar_hashing in if repetition % 2 == 0 {
            [true, false]
        } else {
            [false, true]
        } {
            let arm = if scalar_hashing {
                "incremental_scalar"
            } else {
                "incremental_batch256"
            };
            let start = Instant::now();
            let tree = incremental_tree(&history, scalar_hashing);
            let load_ns = start.elapsed().as_nanos();
            let initial_work = tree.work();
            assert_pair_schedule(
                0,
                SIZE as u64,
                scalar_hashing,
                TreeWorkSnapshot::default(),
                initial_work,
            );
            let root_ns = timed(
                || {
                    std::hint::black_box(tree.root());
                },
                1000,
            )
            .as_nanos();
            let snapshot_ns = timed(
                || {
                    std::hint::black_box(tree.clone());
                },
                1000,
            )
            .as_nanos();
            let positions = [0, SIZE as u64 / 2, SIZE as u64 - 1];
            let witness_ns = timed(
                || {
                    for position in positions {
                        std::hint::black_box(tree.witness(position).unwrap());
                    }
                },
                1,
            )
            .as_nanos();
            assert_eq!(tree.work().hash_calls, initial_work.hash_calls);
            assert_eq!(tree.work().node_copies, initial_work.node_copies);
            assert_eq!(tree.work().witness_nodes - initial_work.witness_nodes, 96);
            println!(
                "tree_ablation {}",
                serde_json::json!({
                    "schema": "cec-tree-ablation-v1", "phase": "initial_load_and_queries",
                    "arm": arm, "repetition": repetition, "history": SIZE,
                    "load_ns": load_ns, "root_1000_ns": root_ns,
                    "snapshot_1000_ns": snapshot_ns, "witness_3_ns": witness_ns,
                    "work": work_delta_json(TreeWorkSnapshot::default(), initial_work),
                    "query_work": work_delta_json(initial_work, tree.work()),
                    "query_work_scope": "root1000 plus snapshot1000 plus witness3; witness queries visit96 nodes",
                    "pair_schedule_scope": "derived from absolute parent ranges and checked against observed counters",
                    "same_level_pairs": pair_schedule(0, SIZE as u64, scalar_hashing),
                    "node_bytes": std::mem::size_of::<Node>(),
                    "retained_unique_node_payload_bytes": initial_work.node_copies * std::mem::size_of::<Node>() as u64,
                    "memory_scope": "node payload only; excludes Arc control blocks, Vec scratch and allocator overhead",
                    "cpu_ns": null, "allocation_copy_bytes": null,
                    "empty_cache": "preinitialized shared upstream cache",
                })
            );
            loaded.push(tree);
        }
        let scalar_index = usize::from(repetition % 2 != 0);
        let scalar = &loaded[scalar_index];
        let batched = &loaded[1 - scalar_index];
        let old_root = scalar.root();
        assert_incremental_pair(scalar, batched, &[0, SIZE as u64 / 2, SIZE as u64 - 1]);
        for count in [2, 32, 512] {
            let batch: Vec<_> = (0..count).map(|i| commitment((SIZE + i) as u64)).collect();
            let mut appended = Vec::new();
            for original in &loaded {
                // Keep the original immutable snapshot retained throughout.
                // This clone is outside the append span and measured above.
                let mut tree = original.clone();
                let before = tree.work();
                let start = Instant::now();
                tree.append(&batch).unwrap();
                let append_ns = start.elapsed().as_nanos();
                let after = tree.work();
                assert_pair_schedule(
                    SIZE as u64,
                    count as u64,
                    tree.scalar_hashing,
                    before,
                    after,
                );
                let expected_hashes: u64 = (1..=TREE_DEPTH)
                    .map(|height| {
                        (((SIZE + count - 1) as u64) >> height) - ((SIZE as u64) >> height) + 1
                    })
                    .sum();
                assert_eq!(after.hash_calls - before.hash_calls, expected_hashes);
                assert_eq!(
                    after.node_copies - before.node_copies,
                    expected_hashes + count as u64
                );
                assert_eq!(after.witness_nodes, before.witness_nodes);
                assert_eq!(original.root(), old_root);
                println!(
                    "tree_ablation {}",
                    serde_json::json!({
                        "schema": "cec-tree-ablation-v1", "phase": "append", "history": SIZE,
                        "append_k": count, "repetition": repetition,
                        "arm": if tree.scalar_hashing { "incremental_scalar" } else { "incremental_batch256" },
                        "append_ns": append_ns, "work": work_delta_json(before, after),
                        "pair_schedule_scope": "derived from absolute parent ranges and checked against observed counters",
                    "same_level_pairs": pair_schedule(SIZE as u64, count as u64, tree.scalar_hashing),
                        "retained_unique_node_payload_bytes": after.node_copies * std::mem::size_of::<Node>() as u64,
                        "memory_scope": "original plus appended snapshot unique node payload; excludes Arc and allocator overhead",
                        "cpu_ns": null, "allocation_copy_bytes": null,
                    })
                );
                appended.push(tree);
            }
            assert_incremental_pair(
                &appended[scalar_index],
                &appended[1 - scalar_index],
                &[
                    0,
                    SIZE as u64 / 2,
                    SIZE as u64 - 1,
                    SIZE as u64,
                    (SIZE + count - 1) as u64,
                ],
            );
            assert_incremental_pair(scalar, batched, &[0, SIZE as u64 / 2, SIZE as u64 - 1]);
            assert_eq!(scalar.root(), old_root);
            assert_eq!(batched.root(), old_root);
        }
    }
}
