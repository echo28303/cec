//! Synthetic durable-key accounting only: these are not valid payments or a
//! native throughput result. Genuine writer lifecycle coverage lives alongside
//! this in backlog_tests.rs and the existing crash/fault tests.
use super::*;
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::PathBuf,
};

fn database(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/nsr-backlog-tests");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let root = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(
        root.join("RUN-SENTINEL.json"),
        br#"{"purpose":"NSR synthetic durable aggregate accounting","contains_secrets":false}"#,
    )
    .unwrap();
    root.join("database")
}
fn id(index: u32) -> cec_core::Id {
    let mut id = [0; 32];
    id[..4].copy_from_slice(&index.to_be_bytes());
    id
}
fn receipt(index: u32, variant: u8) -> Vec<u8> {
    let mut key = id(index).to_vec();
    key.extend([variant; 32]);
    key
}
fn snapshot(store: &Store, pending: u64, finalized: u64, retained: u64) {
    let sample = store.aggregate_payment_backlog();
    assert_eq!(
        sample,
        PaymentBacklogSnapshot::aggregate(pending, finalized, retained)
    );
    assert_eq!(sample.observation, "durable_aggregate");
    assert_eq!(sample.scanned_keys, Some(0));
    assert_eq!(sample.examined, None); // not redefined as aggregate coverage
}

#[test]
fn nsr_durable_aggregate_exact_batch_boundary_including_continuity_and_metadata_only() {
    let path = database("exact-batch");
    let mut store = Store::create(&path).unwrap();
    store.write(&[("tx", &id(1), b"public")]).unwrap();
    snapshot(&store, 1, 0, 1);

    // Exactly the codec's finite record maximum. Empty metadata records reuse
    // one key, minimizing this synthetic boundary fixture's disk footprint.
    // The encoded batch stays below the independent 64 MiB byte bound.
    let metadata = codec::Record::new("meta", Vec::new(), Vec::new());
    let mut records = vec![metadata.clone(); codec::MAX_BATCH_ITEMS];
    records[0] = codec::Record::new("tx", id(2), b"public");
    assert_eq!(records.len(), codec::MAX_BATCH_ITEMS);
    assert!(codec::encode_records(&records).unwrap().len() < codec::MAX_RECORD_BYTES);
    // write_records adds one continuity row after validated protocol records.
    store.write_records(&records, 2, [2; 32]).unwrap();
    snapshot(&store, 2, 0, 2);
    assert_eq!(store.get("tx", &id(2)).unwrap(), Some(b"public".to_vec()));

    records[0] = metadata;
    assert!(codec::encode_records(&records).unwrap().len() < codec::MAX_RECORD_BYTES);
    store.write_records(&records, 3, [3; 32]).unwrap();
    snapshot(&store, 2, 0, 2); // metadata-only updates retain available exact totals
    let mut marker = vec![1];
    marker.extend(3u64.to_le_bytes());
    marker.extend([3; 32]);
    assert_eq!(store.get("meta", b"continuity").unwrap(), Some(marker));
    drop(store);
    snapshot(&Store::open_existing(&path).unwrap(), 2, 0, 2);
}

#[test]
fn nsr_durable_aggregate_over_thousand_retained_keys_restart_duplicates_and_commit() {
    let path = database("thousand");
    let mut store = Store::create(&path).unwrap();
    let mut owned: Vec<(&str, Vec<u8>, Vec<u8>)> = Vec::new();
    for index in 0..1450 {
        owned.push((
            "tx",
            id(index).to_vec(),
            b"public-synthetic-payment".to_vec(),
        ));
        if index < 1000 {
            owned.push(("checkpoint_tx", id(index).to_vec(), vec![0; 12]));
        } else if index >= 1300 {
            for variant in 0..3 {
                owned.push((
                    "receipts",
                    receipt(index, variant),
                    b"public-synthetic-receipt".to_vec(),
                ));
            }
        }
    }
    let rows = owned
        .iter()
        .map(|(cf, k, v)| (*cf, k.as_slice(), v.as_slice()))
        .collect::<Vec<_>>();
    store.write(&rows).unwrap();
    snapshot(&store, 300, 150, 1450);
    let before = store.image().unwrap();
    for _ in 0..100 {
        snapshot(&store, 300, 150, 1450);
    }
    assert_eq!(store.image().unwrap(), before);
    // Identical writes, variants and committed entries never count as unique.
    store.write(&rows).unwrap();
    snapshot(&store, 300, 150, 1450);
    store
        .write(&[("prepared", b"public-stage", b"public-stage-value")])
        .unwrap();
    snapshot(&store, 300, 150, 1450); // durable staging alone is not a commit
    store
        .write(&[("receipts", &receipt(1000, 0), b"new-receipt")])
        .unwrap();
    snapshot(&store, 299, 151, 1450);
    store
        .write(&[
            ("checkpoint_tx", &id(1000), &[0; 12]),
            ("checkpoint_tx", &id(1001), &[0; 12]),
        ])
        .unwrap();
    snapshot(&store, 298, 150, 1450); // commit can consume final or pending work
    drop(store);
    let mut store = Store::open_existing(&path).unwrap();
    snapshot(&store, 298, 150, 1450);
    // Receipt/commit rows arriving in either order before retention reconcile
    // correctly when exact transaction availability arrives later.
    store
        .write(&[("receipts", &receipt(2000, 0), b"public-orphan")])
        .unwrap();
    snapshot(&store, 298, 150, 1450);
    store
        .write(&[("tx", &id(2000), b"public-synthetic")])
        .unwrap();
    snapshot(&store, 298, 151, 1451);
    store
        .write(&[
            ("checkpoint_tx", &id(2001), &[0; 12]),
            ("tx", &id(2001), b"public-synthetic"),
        ])
        .unwrap();
    snapshot(&store, 298, 151, 1452);
    drop(store);
    snapshot(&Store::open_existing(&path).unwrap(), 298, 151, 1452);
}

#[test]
fn nsr_durable_aggregate_unknown_integrity_and_failed_batch_are_not_zero() {
    let path = database("errors");
    let mut store = Store::create(&path).unwrap();
    store.write(&[("tx", &id(1), b"public")]).unwrap();
    snapshot(&store, 1, 0, 1);
    // Validation failure before write leaves both durable data and counters intact.
    assert!(matches!(
        store.write(&[
            ("tx", &id(2), b"public"),
            ("absent-family", b"public", b"public")
        ]),
        Err(StoreError::Layout)
    ));
    snapshot(&store, 1, 0, 1);
    assert!(store.get("tx", &id(2)).unwrap().is_none());
    // Low-level fixtures can create corruption. Metrics never reject an otherwise
    // accepted batch or conceal corrupted state as a successful zero population.
    store
        .write(&[("tx", &[9; 31], b"public-malformed")])
        .unwrap();
    let sample = store.aggregate_payment_backlog();
    assert_eq!(sample.state, PaymentBacklogState::Unavailable);
    assert_eq!(
        sample.unavailable_reason,
        Some(PaymentBacklogUnavailable::StoreIntegrityFailure)
    );
    assert_eq!(
        (
            sample.pending_total,
            sample.final_total,
            sample.retained_total
        ),
        (None, None, None)
    );
    assert_eq!(sample.scanned_keys, Some(0));
    drop(store);
    let store = Store::open_existing(&path).unwrap();
    assert_eq!(store.aggregate_payment_backlog(), sample);
}

#[test]
fn nsr_durable_aggregate_checked_overflow_and_underflow_do_not_change_durability() {
    for total in [0, u64::MAX] {
        let path = database("arithmetic");
        let mut store = Store::create(&path).unwrap();
        if total == 0 {
            store.write(&[("tx", &id(1), b"public")]).unwrap();
            store.backlog = Ok(BacklogCounts::default()); // deliberate derived-counter fault
            store
                .write(&[("receipts", &receipt(1, 0), b"public")])
                .unwrap();
        } else {
            store.backlog = Ok(BacklogCounts {
                retained: total,
                pending: total,
                finalized: 0,
            });
            store.write(&[("tx", &id(1), b"public")]).unwrap();
        }
        assert_eq!(
            store.aggregate_payment_backlog().state,
            PaymentBacklogState::Unavailable
        );
        assert!(store.get("tx", &id(1)).unwrap().is_some());
        drop(store);
        snapshot(
            &Store::open_existing(&path).unwrap(),
            u64::from(total != 0),
            u64::from(total == 0),
            1,
        );
    }
}
