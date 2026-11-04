//! Bounded public-key census fixtures and a genuine fresh native writer lifecycle.
//! All directories are newly provisioned, owner-only, and retained for diagnosis.
use super::*;
use rand_core::{OsRng, RngCore};
use std::{
    fs,
    os::unix::fs::{DirBuilderExt, PermissionsExt},
    path::Path,
};

fn directory(label: &str) -> PathBuf {
    let parent = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/backlog-tests");
    fs::create_dir_all(&parent).unwrap();
    fs::set_permissions(&parent, fs::Permissions::from_mode(0o700)).unwrap();
    let root = parent.join(format!(
        "{label}-{}-{}",
        std::process::id(),
        hex::encode(random())
    ));
    fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
    fs::write(root.join("RUN-SENTINEL.json"), br#"{"purpose":"CEC bounded payment backlog tests","private_runtime":true,"disposable":false}"#).unwrap();
    root.canonicalize().unwrap()
}
fn random() -> Id {
    let mut bytes = [0; 32];
    OsRng.fill_bytes(&mut bytes);
    bytes
}
fn config(root: &Path, index: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{index}")),
        identity: root.join(format!("identity-{index}")),
    }
}
fn assert_complete(snapshot: PaymentBacklogSnapshot, pending: u64, finalized: u64, examined: u64) {
    assert_eq!(
        snapshot,
        if snapshot.observation == "durable_aggregate" {
            PaymentBacklogSnapshot::aggregate(pending, finalized, examined)
        } else {
            PaymentBacklogSnapshot::observed(pending, finalized, examined, false)
        }
    );
    assert_eq!(snapshot.pending_total, Some(pending));
    assert_eq!(snapshot.final_total, Some(finalized));
}
fn assert_unavailable(snapshot: PaymentBacklogSnapshot, reason: PaymentBacklogUnavailable) {
    assert_eq!(snapshot.state, PaymentBacklogState::Unavailable);
    assert_eq!(snapshot.unavailable_reason, Some(reason));
    assert_eq!(snapshot.pending_total, None);
    assert_eq!(snapshot.final_total, None);
    assert_eq!(snapshot.pending_observed, None);
    assert_eq!(snapshot.final_observed, None);
    assert_eq!(snapshot.examined, None);
    assert_eq!(snapshot.limit, 64);
}

#[test]
fn retained_keys_exact_cap_and_committed_prefix_tail() {
    let root = directory("cap");
    let mut store = Store::create(&root.join("db")).unwrap();
    let mut applied = BTreeMap::new();
    assert_complete(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        0,
        0,
        0,
    );
    for i in 0..64u8 {
        store
            .write(&[("tx", &[i; 32], b"public-key-only-fixture")])
            .unwrap();
        applied.insert([i; 32], (1, u32::from(i)));
    }
    assert_complete(store.payment_backlog(|_| false).unwrap(), 64, 0, 64);
    assert_complete(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        0,
        0,
        64,
    );
    store
        .write(&[("tx", &[64; 32], b"public-pending-tail")])
        .unwrap();
    let truncated = store
        .payment_backlog(|id| applied.contains_key(id))
        .unwrap();
    assert_eq!(truncated.state, PaymentBacklogState::Truncated);
    assert_eq!(truncated.examined, Some(64));
    assert_eq!(truncated.pending_observed, Some(0));
    assert_eq!(truncated.final_observed, Some(0));
    assert_eq!(truncated.pending_total, None);
    assert_eq!(truncated.final_total, None);
    assert_eq!(
        store.payment_backlog(|_| false).unwrap().pending_observed,
        Some(64)
    );
    let mut receipt_key = [64; 64];
    receipt_key[32..].fill(0);
    store
        .write(&[("receipts", &receipt_key, b"public-final-tail")])
        .unwrap();
    assert_eq!(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        truncated
    );
    // An unexamined tail key's shape must not be inspected either.
    store
        .write(&[("tx", &[255; 33], b"unexamined-test-key")])
        .unwrap();
    assert_eq!(
        store
            .payment_backlog(|id| applied.contains_key(id))
            .unwrap(),
        truncated
    );
}

#[test]
fn distinct_receipt_variants_prefix_absence_and_read_only_census() {
    let root = directory("prefix");
    let mut store = Store::create(&root.join("db")).unwrap();
    for i in [1u8, 2, 3, 4] {
        store
            .write(&[("tx", &[i; 32], b"public-non-payment-value")])
            .unwrap();
    }
    for variant in [0u8, 1, 2] {
        let mut key = [2; 64];
        key[32..].fill(variant);
        // These deliberately opaque values prove census does not parse payloads.
        store
            .write(&[("receipts", &key, b"public-non-receipt-value")])
            .unwrap();
    }
    let before = store.image().unwrap();
    assert_complete(store.payment_backlog(|_| false).unwrap(), 3, 1, 4);
    assert_complete(store.payment_backlog(|id| *id == [2; 32]).unwrap(), 3, 0, 4);
    assert_eq!(store.image().unwrap(), before);
    drop(store);
    let reopened = Store::open_existing(&root.join("db")).unwrap();
    assert_complete(reopened.payment_backlog(|_| false).unwrap(), 3, 1, 4);
}

#[test]
fn census_failure_discards_partial_observations_and_uses_fixed_reasons() {
    let root = directory("unavailable");
    let mut store = Store::create(&root.join("db")).unwrap();
    store
        .write(&[
            ("tx", &[0; 32], b"public-pending"),
            ("tx", &[1; 31], b"public-shape-fixture"),
        ])
        .unwrap();
    let before = store.image().unwrap();
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(store.payment_backlog(|_| false)),
        PaymentBacklogUnavailable::StoreIntegrityFailure,
    );
    assert_eq!(store.image().unwrap(), before);
    let mut receipt_store = Store::create(&root.join("receipt-db")).unwrap();
    receipt_store
        .write(&[
            ("tx", &[1; 32], b"public-pending"),
            ("receipts", &[1; 33], b"public-shape-fixture"),
        ])
        .unwrap();
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(receipt_store.payment_backlog(|_| false)),
        PaymentBacklogUnavailable::StoreIntegrityFailure,
    );
    // A genuine RocksDB missing-directory error exercises error translation;
    // this is not a claim of injected live iterator I/O failure coverage.
    let error = match Store::open_existing(&root.join("never-created")) {
        Err(error @ StoreError::Storage(_)) => error,
        _ => panic!("expected storage error for fresh missing directory"),
    };
    assert_unavailable(
        PaymentBacklogSnapshot::from_census(Err(error)),
        PaymentBacklogUnavailable::StorageFailure,
    );
    assert_eq!(
        PaymentBacklogUnavailable::StorageFailure.code(),
        "STORAGE_FAILURE"
    );
    assert_eq!(
        PaymentBacklogUnavailable::SigningHalted.code(),
        "SIGNING_HALTED"
    );
    assert_eq!(
        PaymentBacklogUnavailable::StoreIntegrityFailure.code(),
        "STORE_INTEGRITY_FAILURE"
    );
}
