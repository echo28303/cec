use super::*;
use std::sync::atomic::{AtomicUsize, Ordering};

fn fixture() -> (NativeCrypto, Ledger, Vec<u8>) {
    let crypto = NativeCrypto::new();
    let ledger = Ledger::initialize(
        &crypto,
        include_bytes!("../../../artifacts/ledger-vectors/network-descriptor.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-metadata.json"),
        include_bytes!("../../../artifacts/ledger-vectors/genesis-bundles.bin"),
    )
    .unwrap();
    let entry = include_bytes!("../../../artifacts/ledger-vectors/checkpoint-entry.bin").to_vec();
    (crypto, ledger, entry)
}

/// Preserved full-history ledger transition oracle: ordinary Vec/BTreeMap
/// snapshots, serial validation, and reconstruction from every commitment.
/// It is used only by tests, never by a live transition or cache fallback.
#[derive(Clone)]
struct ReferenceState {
    height: u64,
    commitments: Vec<Id>,
    spends: BTreeMap<Id, Id>,
    applied: BTreeMap<Id, (u64, u32)>,
    roots: Vec<Id>,
    history: Id,
    hash: Id,
    issued: u128,
    burned: u128,
    payments: Vec<CommittedPayment>,
}
impl ReferenceState {
    fn from_ledger(ledger: &Ledger) -> Self {
        Self {
            height: ledger.height(),
            commitments: ledger.commitments().iter().copied().collect(),
            spends: ledger.spends().iter().map(|(k, v)| (*k, *v)).collect(),
            applied: ledger.applied().iter().map(|(k, v)| (*k, *v)).collect(),
            roots: ledger.accepted_roots().to_vec(),
            history: ledger.history(),
            hash: ledger.state_hash(),
            issued: ledger.issued(),
            burned: ledger.burned(),
            payments: ledger.committed_payments().iter().cloned().collect(),
        }
    }
    fn prepare(
        &self,
        ledger: &Ledger,
        crypto: &NativeCrypto,
        height: u64,
        entries: &[Vec<u8>],
    ) -> Result<(Self, Id)> {
        if self.height.checked_add(1) != Some(height) {
            return Err(LedgerError::Height);
        }
        let limits = ledger.descriptor().limits();
        if entries.len() > limits.max_checkpoint_transactions {
            return Err(cec_core::Error::LimitExceeded.into());
        }
        let bytes = entries.iter().try_fold(0usize, |sum, e| {
            sum.checked_add(e.len()).ok_or(LedgerError::Arithmetic)
        })?;
        if bytes > limits.max_checkpoint_bytes {
            return Err(cec_core::Error::LimitExceeded.into());
        }
        ensure_capacity(self.commitments.len() as u64, entries.len())?;
        let mut payments = Vec::new();
        let mut additions = Vec::new();
        let mut ids = (entries.len() as u32).to_le_bytes().to_vec();
        let mut seen = BTreeSet::new();
        let mut previous = None;
        let mut input = Sha256::new();
        input.update(b"CEC-PREPARED-v0\0");
        input.update(height.to_le_bytes());
        input.update(self.hash);
        input.update((entries.len() as u32).to_le_bytes());
        for entry in entries {
            input.update((entry.len() as u32).to_le_bytes());
            input.update(entry);
            let p = crypto.verify_payment(
                ledger.entry_payment(entry)?,
                &ledger.payment_context(),
                &self.roots,
            )?;
            if self.applied.contains_key(p.tx_id())
                || p.nullifiers().iter().any(|nf| self.spends.contains_key(nf))
            {
                return Err(LedgerError::Spent);
            }
            if previous.is_some_and(|id| id >= *p.tx_id()) {
                return Err(LedgerError::Order);
            }
            previous = Some(*p.tx_id());
            ids.extend(p.tx_id());
            for nf in p.nullifiers() {
                if !seen.insert(*nf) {
                    return Err(LedgerError::Spent);
                }
            }
            additions.extend_from_slice(p.commitments());
            payments.push(p);
        }
        let mut next = self.clone();
        next.height = height;
        next.commitments.extend_from_slice(&additions);
        let tree = CommitmentTree::from_commitments(&next.commitments)?;
        for (i, p) in payments.iter().enumerate() {
            next.burned = next
                .burned
                .checked_add(u128::from(p.fee()))
                .ok_or(LedgerError::Arithmetic)?;
            if next.burned > next.issued {
                return Err(LedgerError::Arithmetic);
            }
            for nf in p.nullifiers() {
                next.spends.insert(*nf, *p.tx_id());
            }
            next.applied.insert(*p.tx_id(), (height, i as u32));
            next.payments.push(CommittedPayment {
                height,
                index: i as u32,
                first_position: self.commitments.len() as u64 + 2 * i as u64,
                payment: p.clone().into(),
            });
        }
        next.history = hash("HISTORY", &[&self.history, &height.to_le_bytes(), &ids])?;
        next.hash = hash(
            "STATE",
            &[
                &ledger.context().config,
                &height.to_le_bytes(),
                &tree.root().to_bytes(),
                &tree.len().to_le_bytes(),
                &(next.spends.len() as u64).to_le_bytes(),
                next.issued.to_string().as_bytes(),
                next.burned.to_string().as_bytes(),
                &next.history,
            ],
        )?;
        next.roots.push(tree.root().to_bytes());
        Ok((next, input.finalize().into()))
    }
    fn assert_ledger(&self, ledger: &Ledger) {
        assert_eq!(self.height, ledger.height());
        assert_eq!(self.hash, ledger.state_hash());
        assert_eq!(self.history, ledger.history());
        assert!(self.commitments.iter().eq(ledger.commitments().iter()));
        assert!(self.spends.iter().eq(ledger.spends().iter()));
        assert!(self.applied.iter().eq(ledger.applied().iter()));
        assert_eq!(self.roots, *ledger.accepted_roots());
        assert_eq!(self.roots.last().copied(), Some(ledger.root()));
        assert_eq!(self.issued, ledger.issued());
        assert_eq!(self.burned, ledger.burned());
        assert_eq!(self.payments.len(), ledger.committed_payments().len());
        for (a, b) in self.payments.iter().zip(ledger.committed_payments()) {
            assert_eq!(a.height(), b.height());
            assert_eq!(a.index(), b.index());
            assert_eq!(a.first_position(), b.first_position());
            assert_eq!(a.payment().bytes(), b.payment().bytes());
        }
    }
}

#[test]
fn indexed_workers_keep_mixed_results_in_serial_order_and_join_all_work() {
    let completed = AtomicUsize::new(0);
    let check = |i| {
        // Intentionally invert completion order within each indexed chunk.
        std::thread::sleep(std::time::Duration::from_millis((31 - i % 32) as u64));
        completed.fetch_add(1, Ordering::SeqCst);
        if i % 7 == 0 { Err(i) } else { Ok(i) }
    };
    let results = parallel_indexed(32, 8, check);
    assert_eq!(completed.load(Ordering::SeqCst), 32);
    assert_eq!(
        results,
        (0..32)
            .map(|i| if i % 7 == 0 { Err(i) } else { Ok(i) })
            .collect::<Vec<_>>()
    );
    assert_eq!(
        parallel_indexed(3, 0, Ok::<_, usize>),
        vec![Ok(0), Ok(1), Ok(2)]
    );
    assert!(parallel_indexed(0, 8, Ok::<_, usize>).is_empty());
}

#[test]
fn ordered_root_index_preserves_duplicates_and_retained_snapshots() {
    let mut history = RootHistory::default();
    let mut reference = Vec::new();
    for i in 0u32..4096 {
        let mut root = [0; 32];
        root[..4].copy_from_slice(&(i / 3).to_le_bytes());
        history.push(root);
        reference.push(root);
    }
    let retained = history.clone();
    assert!(history.ordered.ptr_eq(&retained.ordered));
    assert!(history.membership.ptr_eq(&retained.membership));
    let repeated = history[history.len() - 1];
    history.push(repeated);
    assert_eq!(history.len(), retained.len() + 1);
    assert_eq!(history.get(history.len() - 1), Some(&repeated));
    assert!(history.membership.ptr_eq(&retained.membership));
    history.push([255; 32]);
    assert_eq!(retained.len(), reference.len());
    assert_eq!(retained.to_vec(), reference);
    assert!(!retained.contains(&[255; 32]));
    assert!(history.contains(&[255; 32]));
    for (i, root) in reference.iter().enumerate() {
        assert_eq!(&retained[i], root);
        assert_eq!(retained.get(i), Some(root));
        assert!(retained.contains_root(root));
    }
}

#[test]
fn persistent_collections_copy_bounded_chunks_with_old_snapshot_retained() {
    #[derive(Debug)]
    struct Counted {
        value: usize,
        clones: Arc<AtomicUsize>,
    }
    impl Clone for Counted {
        fn clone(&self) -> Self {
            self.clones.fetch_add(1, Ordering::Relaxed);
            Self {
                value: self.value,
                clones: self.clones.clone(),
            }
        }
    }
    // Source-derived bounds for pinned im 15.1.0:
    // config.rs uses U64 for both node/chunk capacities. OrdMap::insert and
    // nodes/btree.rs::insert copy only one root-to-leaf path; each path node
    // clones at most 64 existing values, and each descent clones the inserted
    // value once. Its insertion-only split leaves 32 keys per non-root node,
    // so h node levels need at least 2*33^(h-1)-1 keys. Splits move keys.
    // VectorInner::push_back and nodes/rrb.rs::push_chunk may clone two value
    // chunks at the append edge (incoming chunk + existing last leaf); upper
    // RRB levels and join_branches clone child references, not value payloads.
    // A nonfull tail copies at most one chunk. These are payload-clone bounds,
    // not claims that pointer-node allocations or total retained bytes are zero.
    const NODE_KEYS: usize = 64;
    const MIN_CHILDREN: usize = NODE_KEYS / 2 + 1;
    const VECTOR_PAYLOAD_BOUND: usize = NODE_KEYS * 2;
    for size in [1024, 16_384, 65_536] {
        let mut map_levels = 1usize;
        let mut minimum_keys = 1usize;
        while let Some(next_minimum) = minimum_keys
            .checked_add(1)
            .and_then(|n| n.checked_mul(MIN_CHILDREN))
            .and_then(|n| n.checked_sub(1))
        {
            if next_minimum > size {
                break;
            }
            minimum_keys = next_minimum;
            map_levels += 1;
        }
        let map_payload_bound = NODE_KEYS * map_levels + map_levels - 1;
        let clones = Arc::new(AtomicUsize::new(0));
        let mut vector: Vector<_> = (0..size)
            .map(|value| Counted {
                value,
                clones: clones.clone(),
            })
            .collect();
        let mut map: OrdMap<_, _> = (0..size)
            .map(|value| {
                (
                    value,
                    Counted {
                        value,
                        clones: clones.clone(),
                    },
                )
            })
            .collect();
        // Matched original Vec/BTreeMap representation with the exact same
        // Counted payload/atomic instrumentation. Populate all four collections
        // before timing any snapshot or update; retain each old snapshot.
        let original_clones = Arc::new(AtomicUsize::new(0));
        let mut original_vector: Vec<_> = (0..size)
            .map(|value| Counted {
                value,
                clones: original_clones.clone(),
            })
            .collect();
        let mut original_map: BTreeMap<_, _> = (0..size)
            .map(|value| {
                (
                    value,
                    Counted {
                        value,
                        clones: original_clones.clone(),
                    },
                )
            })
            .collect();
        original_clones.store(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let original_old_vector = std::hint::black_box(original_vector.clone());
        let original_vector_snapshot_ns = started.elapsed().as_nanos();
        let original_vector_snapshot_copied = original_clones.swap(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let original_old_map = std::hint::black_box(original_map.clone());
        let original_map_snapshot_ns = started.elapsed().as_nanos();
        let original_map_snapshot_copied = original_clones.swap(0, Ordering::Relaxed);
        assert_eq!(original_vector_snapshot_copied, size);
        assert_eq!(original_map_snapshot_copied, size);
        assert_eq!(
            original_vector_snapshot_copied + original_map_snapshot_copied,
            2 * size
        );
        let started = std::time::Instant::now();
        original_vector.push(Counted {
            value: size,
            clones: original_clones.clone(),
        });
        std::hint::black_box(&original_vector);
        let original_vector_push_ns = started.elapsed().as_nanos();
        let original_vector_push_copied = original_clones.swap(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        original_map.insert(
            size,
            Counted {
                value: size,
                clones: original_clones.clone(),
            },
        );
        std::hint::black_box(&original_map);
        let original_map_insert_ns = started.elapsed().as_nanos();
        let original_map_insert_copied = original_clones.swap(0, Ordering::Relaxed);
        assert_eq!(original_vector_push_copied, 0);
        assert_eq!(original_map_insert_copied, 0);
        assert_eq!(original_old_vector.len(), size);
        assert_eq!(original_old_map.len(), size);
        assert_eq!(original_old_vector[size - 1].value, size - 1);
        assert!(!original_old_map.contains_key(&size));
        assert_eq!(original_vector.len(), size + 1);
        assert_eq!(original_map.len(), size + 1);

        clones.store(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let old_vector = std::hint::black_box(vector.clone());
        let vector_snapshot_ns = started.elapsed().as_nanos();
        let vector_snapshot_copied = clones.swap(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        let old_map = std::hint::black_box(map.clone());
        let map_snapshot_ns = started.elapsed().as_nanos();
        let map_snapshot_copied = clones.swap(0, Ordering::Relaxed);
        assert_eq!(vector_snapshot_copied, 0);
        assert_eq!(map_snapshot_copied, 0);
        assert!(vector.ptr_eq(&old_vector));
        assert!(map.ptr_eq(&old_map));
        assert_eq!(clones.load(Ordering::Relaxed), 0);
        let started = std::time::Instant::now();
        vector.push_back(Counted {
            value: size,
            clones: clones.clone(),
        });
        std::hint::black_box(&vector);
        let vector_push_ns = started.elapsed().as_nanos();
        let vector_copied = clones.swap(0, Ordering::Relaxed);
        let started = std::time::Instant::now();
        map.insert(
            size,
            Counted {
                value: size,
                clones: clones.clone(),
            },
        );
        std::hint::black_box(&map);
        let map_insert_ns = started.elapsed().as_nanos();
        let map_copied = clones.load(Ordering::Relaxed);
        let copied = vector_copied + map_copied;
        eprintln!(
            "retained_collection_payload_clones size={size} snapshot=0 vector={vector_copied} map={map_copied} total={copied} vector_bound={VECTOR_PAYLOAD_BOUND} map_levels_bound={map_levels} map_bound={map_payload_bound}"
        );
        // These are instrumented component-collection samples, not whole
        // ledger, proof, native throughput, or uninstrumented speedup claims.
        eprintln!(
            "component_collection_clone arm=original size={size} vector_snapshot_copies={original_vector_snapshot_copied} map_snapshot_copies={original_map_snapshot_copied} snapshot_total_copies={} vector_snapshot_ns={original_vector_snapshot_ns} map_snapshot_ns={original_map_snapshot_ns} vector_push_copies={original_vector_push_copied} map_insert_copies={original_map_insert_copied} vector_push_ns={original_vector_push_ns} map_insert_ns={original_map_insert_ns}",
            original_vector_snapshot_copied + original_map_snapshot_copied
        );
        eprintln!(
            "component_collection_clone arm=persistent size={size} vector_snapshot_copies={vector_snapshot_copied} map_snapshot_copies={map_snapshot_copied} snapshot_total_copies=0 vector_snapshot_ns={vector_snapshot_ns} map_snapshot_ns={map_snapshot_ns} vector_push_copies={vector_copied} map_insert_copies={map_copied} vector_push_ns={vector_push_ns} map_insert_ns={map_insert_ns}"
        );
        assert!(
            vector_copied <= VECTOR_PAYLOAD_BOUND,
            "size={size} vector_copied={vector_copied} bound={VECTOR_PAYLOAD_BOUND}"
        );
        assert!(
            map_copied <= map_payload_bound,
            "size={size} map_copied={map_copied} levels_bound={map_levels} bound={map_payload_bound}"
        );
        assert!(
            copied < size,
            "size={size} copied={copied}: whole-history copying"
        );
        assert_eq!(old_vector.len(), size);
        assert_eq!(old_map.len(), size);
        assert_eq!(old_vector[size - 1].value, size - 1);
        assert!(!old_map.contains_key(&size));
        assert_eq!(vector.len(), size + 1);
        assert_eq!(map.len(), size + 1);
        assert!(
            old_vector
                .iter()
                .map(|p| p.value)
                .eq(original_old_vector.iter().map(|p| p.value))
        );
        assert!(
            old_map
                .iter()
                .map(|(k, p)| (*k, p.value))
                .eq(original_old_map.iter().map(|(k, p)| (*k, p.value)))
        );
        assert!(
            vector
                .iter()
                .map(|p| p.value)
                .eq(original_vector.iter().map(|p| p.value))
        );
        assert!(
            map.iter()
                .map(|(k, p)| (*k, p.value))
                .eq(original_map.iter().map(|(k, p)| (*k, p.value)))
        );
        std::hint::black_box((
            &old_vector,
            &old_map,
            &original_old_vector,
            &original_old_map,
        ));
    }
}

#[test]
#[ignore = "real native public fixture verification; run optimized profile"]
fn full_history_transition_delta_and_error_precedence_match_reference() {
    let (mut crypto, mut ledger, entry) = fixture();
    crypto.configure_verification(4, 64).unwrap();
    let mut reference = ReferenceState::from_ledger(&ledger);
    let original = ledger.clone();
    let original_reference = reference.clone();
    let warm = ledger.validate_entry(&crypto, &entry).unwrap();
    let mut without_root = ledger.clone();
    without_root.state.roots = RootHistory::default();
    assert!(matches!(
        without_root.validate_entry(&crypto, &entry),
        Err(LedgerError::Crypto(cec_crypto::CryptoError::UnknownAnchor))
    ));
    let mut applied = ledger.clone();
    applied.state.applied.insert(*warm.tx_id(), (1, 0));
    assert!(matches!(
        applied.validate_entry(&crypto, &entry),
        Err(LedgerError::Spent)
    ));
    let mut spent = ledger.clone();
    spent.state.spends.insert(warm.nullifiers()[0], [42; 32]);
    assert!(matches!(
        spent.validate_entry(&crypto, &entry),
        Err(LedgerError::Spent)
    ));
    let requests = crypto.verification_stats().requests;
    let excessive = vec![vec![]; ledger.descriptor().limits().max_checkpoint_transactions + 1];
    assert!(
        ledger
            .validate_entries(&crypto, &excessive)
            .into_iter()
            .all(|r| matches!(r, Err(LedgerError::Core(cec_core::Error::LimitExceeded))))
    );
    let excessive = vec![vec![
        0;
        ledger.descriptor().limits().max_checkpoint_bytes + 1
    ]];
    assert!(
        ledger
            .validate_entries(&crypto, &excessive)
            .into_iter()
            .all(|r| matches!(r, Err(LedgerError::Core(cec_core::Error::LimitExceeded))))
    );
    assert_eq!(crypto.verification_stats().requests, requests);
    // Offered proposal candidates use their own 4x count budget. Block caps
    // govern the selected result, not whether an offered entry is eligible.
    let cap = ledger.descriptor().limits().max_checkpoint_transactions;
    let offered = vec![entry.clone(); cap + 1];
    assert!(
        ledger
            .validate_entries(&crypto, &offered)
            .into_iter()
            .all(|r| matches!(r, Err(LedgerError::Core(cec_core::Error::LimitExceeded))))
    );
    assert!(
        ledger
            .validate_candidates(&crypto, &offered)
            .into_iter()
            .all(|r| r.is_ok())
    );
    let block_bytes = ledger.descriptor().limits().max_checkpoint_bytes;
    let count = block_bytes / entry.len() + 1;
    assert!(
        count <= cap * 4,
        "public fixture must support offered-byte regression"
    );
    let offered = vec![entry.clone(); count];
    assert!(offered.iter().map(Vec::len).sum::<usize>() > block_bytes);
    assert!(
        ledger
            .validate_candidates(&crypto, &offered)
            .into_iter()
            .all(|r| r.is_ok())
    );
    let mut offered = vec![entry.clone(), vec![0; block_bytes]];
    let checked = ledger.validate_candidates(&crypto, &offered);
    assert!(checked[0].is_ok());
    assert!(checked[1].is_err());
    offered = vec![vec![]; cap * 4 + 1];
    let requests = crypto.verification_stats().requests;
    assert!(
        ledger
            .validate_candidates(&crypto, &offered)
            .into_iter()
            .all(|r| matches!(r, Err(LedgerError::Core(cec_core::Error::LimitExceeded))))
    );
    assert_eq!(crypto.verification_stats().requests, requests);
    let malformed = vec![0];
    let mut mutated = entry.clone();
    *mutated.last_mut().unwrap() ^= 1;
    for workers in [1, 4] {
        crypto.configure_verification(workers, 64).unwrap();
        for entries in [
            vec![entry.clone()],
            vec![entry.clone(), entry.clone(), malformed.clone()],
            vec![malformed.clone(), entry.clone()],
            vec![entry.clone(), mutated.clone()],
            vec![entry.clone(), malformed.clone()],
        ] {
            let serial = reference.prepare(&ledger, &crypto, 1, &entries);
            let parallel = ledger.prepare(&crypto, 1, &entries);
            match (serial, parallel) {
                (Ok((next, input)), Ok(prepared)) => {
                    assert_eq!(prepared.input_hash(), input);
                    let mut activated = ledger.clone();
                    activated.activate(&prepared).unwrap();
                    next.assert_ledger(&activated);
                    let delta = prepared.delta();
                    assert_eq!(delta.first_commitment_position(), ledger.tree_size());
                    assert_eq!(delta.commitments(), prepared.payments()[0].commitments());
                    assert_eq!(delta.root_history_index(), ledger.accepted_roots().len());
                    assert_eq!(delta.root(), activated.root());
                    assert_eq!(delta.spends().len(), 2);
                    assert!(delta.spends().windows(2).all(|w| w[0].0 < w[1].0));
                    let expected: Vec<_> = next
                        .spends
                        .iter()
                        .filter(|(nf, _)| !reference.spends.contains_key(*nf))
                        .map(|(nf, tx)| (*nf, *tx))
                        .collect();
                    assert_eq!(delta.spends(), expected);
                    let expected: Vec<_> = next
                        .applied
                        .iter()
                        .filter(|(tx, _)| !reference.applied.contains_key(*tx))
                        .map(|(tx, location)| (*tx, *location))
                        .collect();
                    assert_eq!(delta.applied(), expected);
                    let copy = prepared.clone();
                    assert!(Arc::ptr_eq(&prepared.entries, &copy.entries));
                    assert!(Arc::ptr_eq(&prepared.payments, &copy.payments));
                    assert!(Arc::ptr_eq(&prepared.delta, &copy.delta));
                }
                (Err(serial), Err(parallel)) => {
                    assert_eq!(serial.to_string(), parallel.to_string())
                }
                _ => panic!("reference/candidate validity diverged"),
            }
            original_reference.assert_ledger(&ledger);
        }
    }
    // Activate a valid payment, retain its parent, then append repeated empty
    // roots. No full-history state is overwritten or dropped by activation.
    for entries in [vec![], vec![entry.clone()], vec![], vec![], vec![]] {
        let height = ledger.height() + 1;
        let old = ledger.clone();
        let old_reference = reference.clone();
        let prepared = ledger.prepare(&crypto, height, &entries).unwrap();
        let (next_reference, input) = reference
            .prepare(&ledger, &crypto, height, &entries)
            .unwrap();
        assert_eq!(prepared.input_hash(), input);
        if entries.is_empty() {
            assert!(
                prepared
                    .next
                    .roots
                    .membership
                    .ptr_eq(&ledger.state.roots.membership)
            );
            assert_eq!(prepared.root(), ledger.root());
            assert!(prepared.delta().commitments().is_empty());
            assert!(prepared.delta().spends().is_empty());
            assert!(prepared.delta().applied().is_empty());
        }
        ledger.activate(&prepared).unwrap();
        reference = next_reference;
        reference.assert_ledger(&ledger);
        old_reference.assert_ledger(&old);
        original_reference.assert_ledger(&original);
    }
    assert_eq!(ledger.accepted_roots().len(), 6);
    assert!(matches!(
        ledger.validate_entry(&crypto, &entry),
        Err(LedgerError::Spent)
    ));
    assert!(matches!(
        ledger.activate(&original.prepare(&crypto, 1, &[]).unwrap()),
        Err(LedgerError::Height)
    ));
    // Supply/height arithmetic remains atomic and agrees with the serial oracle.
    let mut impossible = original.clone();
    impossible.state.issued = 0;
    let impossible_reference = ReferenceState::from_ledger(&impossible);
    assert!(matches!(
        impossible.prepare(&crypto, 1, &[entry.clone()]),
        Err(LedgerError::Arithmetic)
    ));
    assert!(matches!(
        impossible_reference.prepare(&impossible, &crypto, 1, &[entry]),
        Err(LedgerError::Arithmetic)
    ));
    impossible_reference.assert_ledger(&impossible);
    let mut overflow = original;
    overflow.state.height = u64::MAX;
    let overflow_reference = ReferenceState::from_ledger(&overflow);
    assert!(matches!(
        overflow.prepare(&crypto, 0, &[]),
        Err(LedgerError::Height)
    ));
    assert!(matches!(
        overflow_reference.prepare(&overflow, &crypto, 0, &[]),
        Err(LedgerError::Height)
    ));
    overflow_reference.assert_ledger(&overflow);
}
