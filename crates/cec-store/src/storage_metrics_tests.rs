//! Bounded diagnostic, not payment/benchmark evidence. At most two live DBs,
//! three 1 MiB rounds of explicitly public values, three waited manual flushes,
//! one manual compaction and a five-second background-work wait. Production
//! Options and WAL+sync writes are used unchanged. Run under a 120-second outer
//! test-command bound, one test thread, and CPUs 8-9; preserve failures on disk.
use super::*;
use crate::Store;
use rocksdb::{FlushOptions, WaitForCompactOptions};
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

const SENTINEL: &[u8] =
    b"CEC disposable storage metrics diagnostic; public synthetic values only\n";

struct TestDirectory {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl TestDirectory {
    fn new(label: &str) -> Self {
        let parent =
            Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/storage-metrics-tests");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .unwrap();
        let parent = parent.canonicalize().unwrap();
        let name = format!(
            "{label}-{}-{}",
            std::process::id(),
            SystemTime::now()
                .duration_since(UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        );
        let path = parent.join(name);
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        let meta = fs::symlink_metadata(&path).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        let mut marker = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(path.join("RUN-SENTINEL.txt"))
            .unwrap();
        marker.write_all(SENTINEL).unwrap();
        marker.sync_all().unwrap();
        Self {
            path,
            device: meta.dev(),
            inode: meta.ino(),
        }
    }
    // Called explicitly only after all native handles close and every assertion
    // passes. A panic leaves the positively identified failed diagnostic intact.
    fn complete(self) {
        let meta = fs::symlink_metadata(&self.path).unwrap();
        assert!(meta.is_dir() && !meta.file_type().is_symlink());
        assert!(meta.dev() == self.device && meta.ino() == self.inode);
        assert!(fs::read(self.path.join("RUN-SENTINEL.txt")).unwrap() == SENTINEL);
        assert!(self.path.canonicalize().unwrap() == self.path);
        fs::remove_dir_all(self.path).unwrap();
    }
}

fn available(value: StorageMetric) -> u64 {
    assert!(value.reason_code().is_none(), "EXPECTED_AVAILABLE_METRIC");
    value.value().unwrap()
}
fn check_shape(snapshot: &StorageMetricsSnapshot) {
    assert!(snapshot.sample_started_ns <= snapshot.sample_finished_ns);
    assert!(snapshot.statistics_available);
    assert!(snapshot.column_families.len() == 17);
    for (index, row) in snapshot.column_families.iter().enumerate() {
        assert!(
            row.name
                == if index == 0 {
                    "default"
                } else {
                    COLUMN_FAMILIES[index - 1]
                }
        );
        assert!(available(row.compaction_pending) <= 1);
        assert!(available(row.mem_table_flush_pending) <= 1);
        available(row.immutable_memtables);
        available(row.estimated_pending_compaction_bytes);
        assert!(available(row.background_errors) == 0);
    }
    available(snapshot.running_compactions);
    available(snapshot.running_flushes);
}
fn public_value(round: u8, index: u32) -> Vec<u8> {
    (0..1024u32)
        .map(|offset| (offset.wrapping_mul(73) ^ index ^ u32::from(round)) as u8)
        .collect()
}

#[test]
fn native_diagnostic_flush_compaction_isolation_and_reopen() {
    let directory = TestDirectory::new("flush-compact");
    let a_path = directory.path.join("a");
    let mut a = Store::create(&a_path).unwrap();
    let b = Store::create(&directory.path.join("b")).unwrap();
    let a_before = a.storage_metrics().unwrap();
    let b_before = b.storage_metrics().unwrap();
    check_shape(&a_before);
    check_shape(&b_before);
    assert!(a_before.db_open_epoch != b_before.db_open_epoch);
    let mut flush = FlushOptions::default();
    flush.set_wait(true);
    for round in 0..3u8 {
        let values = (0..1024u32)
            .map(|index| (index.to_be_bytes(), public_value(round, index)))
            .collect::<Vec<_>>();
        let records = values
            .iter()
            .map(|(key, value)| ("tx", key.as_slice(), value.as_slice()))
            .collect::<Vec<_>>();
        // This is the unmodified production WAL-enabled, synchronous batch.
        a.write(&records).unwrap();
        a.db.flush_cf_opt(a.db.cf_handle("tx").unwrap(), &flush)
            .unwrap();
    }
    let flushed = a.storage_metrics().unwrap();
    assert!(
        available(flushed.counters.flush_file_write_bytes)
            > available(a_before.counters.flush_file_write_bytes)
    );
    assert!(
        available(flushed.counters.timed_flush_runs)
            >= available(a_before.counters.timed_flush_runs) + 3
    );
    // Overlapping keys in three L0 files ensure this diagnostic must rewrite
    // data, rather than merely moving a non-overlapping SST's level metadata.
    a.db.compact_range_cf(a.db.cf_handle("tx").unwrap(), None::<&[u8]>, None::<&[u8]>);
    let mut wait = WaitForCompactOptions::default();
    wait.set_flush(false);
    // Native close_db defaults to false; this pinned safe wrapper has no setter.
    wait.set_timeout(5_000_000);
    wait.set_abort_on_pause(true);
    a.db.wait_for_compact(&wait).unwrap();
    let sequence = a.db.latest_sequence_number();
    let a_after = a.storage_metrics().unwrap();
    let a_repeat = a.storage_metrics().unwrap();
    let b_after = b.storage_metrics().unwrap();
    check_shape(&a_after);
    check_shape(&b_after);
    assert!(
        a.db.latest_sequence_number() == sequence,
        "METRICS_MUST_NOT_WRITE"
    );
    assert!(
        a_after.db_open_epoch == a_before.db_open_epoch
            && a_repeat.db_open_epoch == a_after.db_open_epoch
    );
    assert!(
        a_before.sample_finished_ns <= a_after.sample_started_ns
            && a_after.sample_finished_ns <= a_repeat.sample_started_ns
    );
    assert!(
        a_after.counters == a_repeat.counters,
        "METRICS_MUST_NOT_RESET_COUNTERS"
    );
    assert!(
        available(a_after.counters.compact_file_read_bytes)
            > available(a_before.counters.compact_file_read_bytes)
    );
    assert!(
        available(a_after.counters.compact_file_write_bytes)
            > available(a_before.counters.compact_file_write_bytes)
    );
    assert!(
        available(a_after.counters.timed_compaction_runs)
            > available(a_before.counters.timed_compaction_runs)
    );
    available(a_after.counters.compaction_cpu_us);
    available(a_after.counters.compaction_run_us);
    available(a_after.counters.flush_run_us);
    assert!(available(a_after.running_compactions) == 0 && available(a_after.running_flushes) == 0);
    assert!(
        b_before.db_open_epoch == b_after.db_open_epoch && b_before.counters == b_after.counters,
        "PER_STORE_STATISTICS_ISOLATION"
    );
    assert!(a.get("tx", &0u32.to_be_bytes()).unwrap() == Some(public_value(2, 0)));
    drop(a);
    let reopened = Store::open_existing(&a_path).unwrap();
    let reopen_snapshot = reopened.storage_metrics().unwrap();
    check_shape(&reopen_snapshot);
    assert!(
        reopen_snapshot.db_open_epoch != a_before.db_open_epoch,
        "REOPEN_NEEDS_NEW_COUNTER_EPOCH"
    );
    // Reopen may perform recovery work; do not assume its new counters are zero.
    assert!(reopened.get("tx", &0u32.to_be_bytes()).unwrap() == Some(public_value(2, 0)));
    drop(reopened);
    drop(b);
    directory.complete();
}

#[test]
fn native_unsupported_property_and_disabled_statistics_are_unavailable() {
    let directory = TestDirectory::new("unavailable");
    let mut options = crate::options();
    options.create_if_missing(true);
    assert!(options.get_statistics().is_none());
    // Register the default CF handle explicitly, as production Store does.
    // Plain DB::open has a default family but leaves the Rust CF-handle map empty.
    let db = DB::open_cf_descriptors(
        &options,
        directory.path.join("disabled"),
        [rocksdb::ColumnFamilyDescriptor::new(
            "default",
            crate::options(),
        )],
    )
    .unwrap();
    let metrics = StorageMetrics {
        options,
        statistics_available: false,
        epoch: [0; 16],
        origin: Instant::now(),
    };
    let snapshot = metrics.snapshot(&db).unwrap();
    assert!(!snapshot.statistics_available);
    assert!(snapshot.column_families.len() == 17);
    for metric in [
        snapshot.counters.compact_file_read_bytes,
        snapshot.counters.compact_file_write_bytes,
        snapshot.counters.flush_file_write_bytes,
        snapshot.counters.compaction_cpu_us,
        snapshot.counters.timed_compaction_runs,
        snapshot.counters.compaction_run_us,
        snapshot.counters.timed_flush_runs,
        snapshot.counters.flush_run_us,
    ] {
        assert!(metric.value().is_none());
        assert!(metric.reason_code() == Some("STATISTICS_DISABLED"));
    }
    let unknown = property(db.property_int_value("rocksdb.cec-unsupported-diagnostic-property"));
    assert!(unknown.value().is_none() && unknown.reason_code() == Some("UNSUPPORTED_PROPERTY"));
    // A real native string property cannot be parsed as an integer. Discard
    // that error's text rather than exposing its raw statistics content.
    let raw_error = db.property_int_value(properties::STATS);
    assert!(raw_error.is_err(), "EXPECTED_PROPERTY_TYPE_ERROR");
    let failed = property(raw_error);
    assert!(failed.value().is_none() && failed.reason_code() == Some("PROPERTY_READ_FAILED"));
    assert!(format!("{failed:?}") == "Unavailable(PropertyReadFailed)");
    // Gauges remain real observations even when optional Statistics is absent.
    assert!(available(snapshot.running_compactions) == 0);
    assert!(available(snapshot.running_flushes) == 0);
    assert!(available(snapshot.column_families[0].compaction_pending) == 0);
    for row in &snapshot.column_families[1..] {
        assert!(row.compaction_pending.value().is_none());
        assert!(row.compaction_pending.reason_code() == Some("MISSING_COLUMN_FAMILY"));
    }
    drop(db);
    drop(metrics);
    directory.complete();
}

#[test]
fn zero_and_unsupported_have_distinct_fixed_projections() {
    let zero = property(Ok(Some(0)));
    assert!(zero.value() == Some(0) && zero.reason_code().is_none());
    let unsupported = property(Ok(None));
    assert!(
        unsupported.value().is_none() && unsupported.reason_code() == Some("UNSUPPORTED_PROPERTY")
    );
}

#[test]
fn native_boolean_properties_reject_values_above_one() {
    assert!(flag(StorageMetric::Available(0)).value() == Some(0));
    assert!(flag(StorageMetric::Available(1)).value() == Some(1));
    for value in [2, u64::MAX] {
        let invalid = flag(StorageMetric::Available(value));
        assert!(
            invalid.value().is_none() && invalid.reason_code() == Some("INVALID_PROPERTY_VALUE")
        );
    }
}

#[test]
fn snapshot_clock_conversion_never_saturates_or_wraps() {
    assert!(duration_ns(Duration::from_nanos(u64::MAX)).unwrap() == u64::MAX);
    assert!(matches!(
        duration_ns(Duration::from_secs(u64::MAX)),
        Err(StoreError::Limit)
    ));
}
