//! Genuine public page objects only; no signing, financial roots or chains.
use super::*;
use std::sync::atomic::{AtomicU64, Ordering};
static NEXT: AtomicU64 = AtomicU64::new(0);
struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        let p = std::env::temp_dir().join(format!(
            "cec-page-range-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&p).unwrap();
        Self(p)
    }
    fn store(&self, context: Context, coverage: Coverage) -> PageStore {
        PageStore::open(&self.0, [9; 32], context, "range-index", coverage).unwrap()
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        fs::remove_dir_all(&self.0).unwrap();
    }
}
fn context() -> Context {
    Context {
        network: [1; 32],
        config: [2; 32],
        genesis: [3; 32],
        profile: [4; 32],
    }
}
fn populated(store: &mut PageStore, rows: u64) -> Root {
    let mut root = store.empty_root();
    for first in (1..=rows).step_by(64) {
        let changes = (first..=(first + 63).min(rows))
            .map(|n| Change::Put(n.to_be_bytes().to_vec(), n.to_le_bytes().to_vec()))
            .collect::<Vec<_>>();
        root = store.apply(&root, &changes, Budget::default()).unwrap();
    }
    root
}
fn all_keys(store: &mut PageStore, root: &Root) -> Vec<u64> {
    let mut keys = Vec::new();
    let mut cursor = None;
    loop {
        let page = store.page(root, b"", cursor.as_ref(), 128).unwrap();
        keys.extend(
            page.rows
                .into_iter()
                .map(|(k, _)| u64::from_be_bytes(k.try_into().unwrap())),
        );
        cursor = page.next;
        if cursor.is_none() {
            return keys;
        }
    }
}
#[test]
fn authenticated_count_and_split_reopen_multilevel_and_preserve_predecessor() {
    let f = Fixture::new();
    let mut store = f.store(context(), Coverage::Sparse);
    let root = populated(&mut store, 700);
    assert!(root.index.as_ref().unwrap().depth >= 2);
    let original = root.encode();
    for pivot in [0u64, 1, 16, 31, 32, 257, 699, 700, u64::MAX] {
        let before = store.work();
        assert_eq!(
            store.count_leq(&root, &pivot.to_be_bytes()),
            Ok(pivot.min(700))
        );
        assert!(
            store.work().object_reads - before.object_reads <= (MAX_DEPTH + 1) * FANOUT as u64 + 1
        );
        let (left, right) = store
            .split_at(&root, &pivot.to_be_bytes(), Budget::default())
            .unwrap();
        assert_eq!(left.generation(), root.generation() + 1);
        assert_eq!(right.generation(), root.generation() + 1);
        assert_eq!(
            all_keys(&mut store, &left),
            (1..=pivot.min(700)).collect::<Vec<_>>()
        );
        assert_eq!(
            all_keys(&mut store, &right),
            ((pivot.min(700) + 1)..=700).collect::<Vec<_>>()
        );
        assert_eq!(root.encode(), original);
        let left_bytes = left.encode();
        let right_bytes = right.encode();
        drop(store);
        store = f.store(context(), Coverage::Sparse);
        let left = Root::decode(&left_bytes).unwrap();
        let right = Root::decode(&right_bytes).unwrap();
        assert_eq!(
            store.count_leq(&left, &u64::MAX.to_be_bytes()),
            Ok(pivot.min(700))
        );
        assert_eq!(
            store.count_leq(&right, &u64::MAX.to_be_bytes()),
            Ok(700 - pivot.min(700))
        );
        assert_eq!(
            store.get(&root, &333u64.to_be_bytes()),
            Ok(Some(333u64.to_le_bytes().to_vec()))
        );
    }
}
#[test]
fn range_refusals_authenticate_root_and_charge_cached_work() {
    let f = Fixture::new();
    let mut store = f.store(context(), Coverage::Sparse);
    let root = populated(&mut store, 70);
    let original = root.encode();
    let mut changed = root.clone();
    changed.context.profile[0] ^= 1;
    assert_eq!(
        store.count_leq(&changed, &0u64.to_be_bytes()),
        Err(Error::Context)
    );
    assert!(matches!(
        store.split_at(&changed, &33u64.to_be_bytes(), Budget::default()),
        Err(Error::Context)
    ));
    for key in [0u64, u64::MAX] {
        let mut forged = root.clone();
        forged.index.as_mut().unwrap().count += 1;
        assert_eq!(
            store.count_leq(&forged, &key.to_be_bytes()),
            Err(Error::Corrupt)
        );
        assert!(matches!(
            store.split_at(&forged, &key.to_be_bytes(), Budget::default()),
            Err(Error::Corrupt)
        ));
    }
    // A parent object may itself be well-framed DATA while one copied child
    // advertises a count inconsistent with that child's actual object.
    let Object::Branch(mut children) = store.read(root.index.as_ref().unwrap()).unwrap() else {
        panic!("multileaf fixture")
    };
    let cutoff = children[0].max.clone();
    children[0].count += 1;
    let mut crossed_child = root.clone();
    crossed_child.index = Some(store.write_branch(children).unwrap());
    assert_eq!(
        store.count_leq(&crossed_child, &cutoff),
        Err(Error::Corrupt)
    );
    assert!(matches!(
        store.split_at(&crossed_child, &cutoff, Budget::default()),
        Err(Error::Corrupt)
    ));
    let (rank, reads) = store
        .count_leq_bounded(&root, &35u64.to_be_bytes(), 1057)
        .unwrap();
    assert_eq!(rank, 35);
    assert!(reads > 0);
    assert_eq!(
        store.count_leq_bounded(&root, &35u64.to_be_bytes(), reads - 1),
        Err(Error::Budget)
    );
    let (_, _, used) = store
        .split_at_counted(&root, &36u64.to_be_bytes(), Budget::default())
        .unwrap();
    assert!(used.reads > 0);
    assert!(used.writes > 0);
    assert!(matches!(
        store.split_at_counted(
            &root,
            &36u64.to_be_bytes(),
            Budget {
                object_reads: used.reads - 1,
                ..Budget::default()
            }
        ),
        Err(Error::Budget)
    ));
    // Even cache-warmed index nodes and existing immutable publication reuse
    // consume logical work. No new root is returned after budget refusal.
    assert_eq!(store.count_leq(&root, &35u64.to_be_bytes()), Ok(35));
    let low = Budget {
        object_reads: 0,
        ..Budget::default()
    };
    assert!(matches!(
        store.split_at(&root, &35u64.to_be_bytes(), low),
        Err(Error::Budget)
    ));
    let low = Budget {
        object_writes: 0,
        ..Budget::default()
    };
    assert!(matches!(
        store.split_at(&root, &35u64.to_be_bytes(), low),
        Err(Error::Budget)
    ));
    let low = Budget {
        new_bytes: 0,
        ..Budget::default()
    };
    assert!(matches!(
        store.split_at(&root, &35u64.to_be_bytes(), low),
        Err(Error::Budget)
    ));
    store
        .split_at(&root, &35u64.to_be_bytes(), Budget::default())
        .unwrap();
    // All rewritten objects now exist, but zero logical writes still refuses.
    assert!(matches!(
        store.split_at(
            &root,
            &35u64.to_be_bytes(),
            Budget {
                object_writes: 0,
                ..Budget::default()
            }
        ),
        Err(Error::Budget)
    ));
    assert!(store.turn.is_none());
    assert!(store.pending.is_empty());
    assert_eq!(root.encode(), original);
    assert_eq!(all_keys(&mut store, &root), (1..=70).collect::<Vec<_>>());
    let dense_fixture = Fixture::new();
    let mut dense = dense_fixture.store(context(), Coverage::DenseU64 { first: 1 });
    let dense_root = populated(&mut dense, 3);
    assert!(matches!(
        dense.split_at(&dense_root, &2u64.to_be_bytes(), Budget::default()),
        Err(Error::Unsupported)
    ));
    assert_eq!(dense.count_leq(&dense_root, &2u64.to_be_bytes()), Ok(2));
    // An outside key must still read/authenticate the selected root object.
    let object = root.index.as_ref().unwrap().hash;
    fs::remove_file(store.directory.join(hex(&object))).unwrap();
    store.clear_cache();
    assert_eq!(store.count_leq(&root, &0u64.to_be_bytes()), Err(Error::Io));
    assert_eq!(
        store.count_leq(&root, &u64::MAX.to_be_bytes()),
        Err(Error::Io)
    );
}

#[test]
fn bounded_floor_sparse_multilevel_and_dense_reopen_exactly() {
    let f = Fixture::new();
    let mut store = f.store(context(), Coverage::Sparse);
    let mut root = store.empty_root();
    for first in (1..=700u64).step_by(64) {
        let changes = (first..=(first + 63).min(700))
            .map(|n| Change::Put((n * 3).to_be_bytes().to_vec(), n.to_le_bytes().to_vec()))
            .collect::<Vec<_>>();
        root = store.apply(&root, &changes, Budget::default()).unwrap();
    }
    assert!(root.index.as_ref().unwrap().depth >= 2);
    let bytes = root.encode();
    drop(store);
    let mut store = f.store(context(), Coverage::Sparse);
    let root = Root::decode(&bytes).unwrap();
    for query in [0u64, 1, 2, 3, 4, 95, 96, 97, 768, 769, 2099, 2100, u64::MAX] {
        let (row, used) = store
            .floor_bounded(&root, &query.to_be_bytes(), 34)
            .unwrap();
        let n = (query / 3).min(700);
        let expected = (n != 0).then(|| ((n * 3).to_be_bytes().to_vec(), n.to_le_bytes().to_vec()));
        assert_eq!(row, expected);
        assert!(used > 0 && used <= root.index.as_ref().unwrap().depth + 2);
    }
    assert_eq!(root.encode(), bytes);
    let d = Fixture::new();
    let mut dense = d.store(context(), Coverage::DenseU64 { first: 1 });
    let selected = populated(&mut dense, 70);
    for query in [0u64, 1, 32, 69, 70, u64::MAX] {
        let (row, _) = dense
            .floor_bounded(&selected, &query.to_be_bytes(), 34)
            .unwrap();
        let n = query.min(70);
        assert_eq!(
            row,
            (n != 0).then(|| (n.to_be_bytes().to_vec(), n.to_le_bytes().to_vec()))
        );
    }
    let empty = dense.empty_root();
    assert_eq!(
        dense.floor_bounded(&empty, &0u64.to_be_bytes(), 0),
        Ok((None, 0))
    );
    let mut crossed = empty;
    crossed.context.profile[0] ^= 1;
    assert_eq!(
        dense.floor_bounded(&crossed, &0u64.to_be_bytes(), 0),
        Err(Error::Context)
    );
}

#[test]
fn floor_authenticates_visited_objects_and_charges_cached_path_and_record() {
    let f = Fixture::new();
    let mut store = f.store(context(), Coverage::Sparse);
    let root = populated(&mut store, 70);
    let query = 35u64.to_be_bytes();
    let expected = Some((query.to_vec(), 35u64.to_le_bytes().to_vec()));
    let (row, reads) = store.floor_bounded(&root, &query, 34).unwrap();
    assert_eq!(row, expected);
    assert_eq!(reads, root.index.as_ref().unwrap().depth + 2);
    for _ in 0..2 {
        assert_eq!(
            store.floor_bounded(&root, &query, reads - 1),
            Err(Error::Budget)
        );
        assert_eq!(
            store.floor_bounded(&root, &query, reads),
            Ok((expected.clone(), reads))
        );
    }
    for outside in [0u64, u64::MAX] {
        let mut crossed = root.clone();
        crossed.context.config[0] ^= 1;
        assert_eq!(
            store.floor_bounded(&crossed, &outside.to_be_bytes(), 34),
            Err(Error::Context)
        );
        let mut forged = root.clone();
        forged.index.as_mut().unwrap().count += 1;
        assert_eq!(
            store.floor_bounded(&forged, &outside.to_be_bytes(), 34),
            Err(Error::Corrupt)
        );
    }
    let Object::Branch(mut children) = store.read(root.index.as_ref().unwrap()).unwrap() else {
        panic!("branch fixture")
    };
    // The parent itself is valid DATA. Its selected child must still match
    // the actual child, including an outside-high query's rightmost descent.
    children.last_mut().unwrap().count += 1;
    let mut forged = root.clone();
    forged.index = Some(store.write_branch(children).unwrap());
    assert_eq!(
        store.floor_bounded(&forged, &u64::MAX.to_be_bytes(), 34),
        Err(Error::Corrupt)
    );
    let mut reference = root.index.as_ref().unwrap().clone();
    let record = loop {
        match store.read(&reference).unwrap() {
            Object::Branch(children) => reference = children.last().unwrap().clone(),
            Object::Leaf(rows) => break rows.last().unwrap().record,
            _ => panic!("index fixture"),
        }
    };
    let record_path = store.directory.join(hex(&record));
    let original = fs::read(&record_path).unwrap();
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&record_path, b"corrupt selected record").unwrap();
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o444)).unwrap();
    store.clear_cache();
    assert_eq!(
        store.floor_bounded(&root, &u64::MAX.to_be_bytes(), 34),
        Err(Error::Corrupt)
    );
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o600)).unwrap();
    fs::write(&record_path, original).unwrap();
    fs::set_permissions(&record_path, fs::Permissions::from_mode(0o444)).unwrap();
    fs::remove_file(
        store
            .directory
            .join(hex(&root.index.as_ref().unwrap().hash)),
    )
    .unwrap();
    store.clear_cache();
    for outside in [0u64, u64::MAX] {
        assert_eq!(
            store.floor_bounded(&root, &outside.to_be_bytes(), 34),
            Err(Error::Io)
        );
    }
}
