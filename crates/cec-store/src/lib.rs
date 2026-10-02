//! Reference RocksDB foundation. WAL and synchronous writes are mandatory.
//! Signing authority and protocol persistence are added by the serialized writer;
//! opening this low-level store alone never grants authority to emit a vote.
use rocksdb::{ColumnFamilyDescriptor, DB, DBCompressionType, Options, WriteBatch, WriteOptions};
use std::path::Path;

mod codec;
mod events;
mod guard;
mod identity;
mod performance;
mod storage_metrics;
mod validation;
mod writer;
pub use identity::ProvisionedIdentity;
pub use storage_metrics::{
    ColumnFamilyStorageMetrics, STORAGE_METRICS_COLUMN_FAMILY_COUNT, STORAGE_METRICS_SCHEMA,
    StorageCounters, StorageMetric, StorageMetricUnavailable, StorageMetricsSnapshot,
};
pub use writer::{
    ArtifactKind, CheckpointRecord, CommittedHead, DurableWriter, PAYMENT_BACKLOG_LIMIT,
    PAYMENT_BACKLOG_SCHEMA, PAYMENT_BACKLOG_SCOPE, PaymentBacklogSnapshot, PaymentBacklogState,
    PaymentBacklogUnavailable, PendingCheckpointPage, PendingPublicationPage, PendingVote,
    PublicationArtifact, VoteOutcome, WriterConfig, WriterHealthSnapshot, WriterResourceLimits,
    WriterStatus,
};

type DatabaseImage = std::collections::BTreeMap<(u8, Vec<u8>), Vec<u8>>;
type ReceiptRows = Vec<(cec_core::Id, Vec<u8>)>;
type ReceiptPage = (ReceiptRows, Option<cec_core::Id>);

pub const COLUMN_FAMILIES: &[&str] = &[
    "meta",
    "tx",
    "reserve_history",
    "reserve_votes",
    "certified_owner",
    "rc",
    "publish_votes",
    "receipts",
    "checkpoint_spends",
    "checkpoint_tx",
    "commitments",
    "tree_state",
    "checkpoint_blocks",
    "prepared",
    "outbox",
    "evidence",
];

#[derive(Debug, thiserror::Error)]
pub enum StoreError {
    #[error("STORAGE_FAILURE")]
    Storage(#[from] rocksdb::Error),
    #[error("INVALID_STORE_LAYOUT")]
    Layout,
    #[error("STORE_ALREADY_EXISTS")]
    Exists,
    #[error("IO_FAILURE")]
    Io(#[from] std::io::Error),
    #[error("PROTOCOL_REJECTED: {0}")]
    Core(#[from] cec_core::Error),
    #[error("NATIVE_VERIFICATION_REJECTED: {0}")]
    Crypto(cec_crypto::CryptoError),
    #[error("CHECKPOINT_REJECTED: {0}")]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error("STORE_INTEGRITY_FAILURE")]
    Integrity,
    #[error("SIGNING_HISTORY_UNAVAILABLE")]
    HistoryUnavailable,
    #[error("OWNER_ONLY_PERMISSIONS_REQUIRED")]
    Permissions,
    #[error("SIGNING_IDENTITY_LOCKED")]
    Locked,
    #[error("LOCAL_STORAGE_BOUND_EXCEEDED")]
    Limit,
    #[error("WRITER_CONFIGURATION_MISMATCH")]
    Configuration,
    #[error("SIGNING_HALTED")]
    SigningHalted,
    #[error("FAST_PATH_DISABLED")]
    FastPathDisabled,
    #[error("ARTIFACT_NOT_FOUND")]
    NotFound,
    #[error("VERIFICATION_QUEUE_FULL")]
    Busy,
    #[error("CHECKPOINT_REPLAY_MISMATCH")]
    ReplayMismatch,
}

impl From<cec_crypto::CryptoError> for StoreError {
    fn from(error: cec_crypto::CryptoError) -> Self {
        match error {
            cec_crypto::CryptoError::VerificationBusy => Self::Busy,
            other => Self::Crypto(other),
        }
    }
}

/// No database handle escapes this abstraction. The P2 writer will own one
/// instance and serialize state checks and atomic batches.
pub struct Store {
    db: DB,
    metrics: storage_metrics::StorageMetrics,
}

fn options() -> Options {
    let mut opts = Options::default();
    opts.set_compression_type(DBCompressionType::Lz4);
    opts.set_max_background_jobs(2);
    opts.set_write_buffer_size(16 * 1024 * 1024);
    opts.set_max_write_buffer_number(2);
    opts
}

impl Store {
    /// Examine at most 64 retained transaction keys, including committed IDs.
    /// No transaction or receipt values are read/copied by this census. RocksDB
    /// can still read physical blocks containing values while navigating keys.
    fn payment_backlog(
        &self,
        is_applied: impl Fn(&cec_core::Id) -> bool,
    ) -> Result<PaymentBacklogSnapshot, StoreError> {
        let tx = self.db.cf_handle("tx").ok_or(StoreError::Layout)?;
        let receipts = self.db.cf_handle("receipts").ok_or(StoreError::Layout)?;
        let mut iter = self.db.raw_iterator_cf(tx);
        let mut receipt = self.db.raw_iterator_cf(receipts);
        let (mut examined, mut pending, mut finalized) = (0, 0, 0);
        iter.seek_to_first();
        while iter.valid() && examined < PAYMENT_BACKLOG_LIMIT {
            let id: cec_core::Id = iter
                .key()
                .ok_or(StoreError::Integrity)?
                .try_into()
                .map_err(|_| StoreError::Integrity)?;
            examined += 1;
            if !is_applied(&id) {
                receipt.seek(id);
                let has_receipt = if receipt.valid() {
                    let key = receipt.key().ok_or(StoreError::Integrity)?;
                    if key.starts_with(&id) {
                        if key.len() != 64 {
                            return Err(StoreError::Integrity);
                        }
                        true
                    } else {
                        false
                    }
                } else {
                    false
                };
                // Exhaustion alone is not evidence of absence after an I/O error.
                receipt.status()?;
                if has_receipt {
                    finalized += 1;
                } else {
                    pending += 1;
                }
            }
            iter.next();
        }
        iter.status()?;
        Ok(PaymentBacklogSnapshot::observed(
            pending,
            finalized,
            examined,
            iter.valid(),
        ))
    }
    fn receipt_page(
        &self,
        after: Option<cec_core::Id>,
        limit: usize,
    ) -> Result<ReceiptPage, StoreError> {
        fn successor(mut id: cec_core::Id) -> Option<cec_core::Id> {
            for byte in id.iter_mut().rev() {
                if *byte != 255 {
                    *byte += 1;
                    return Some(id);
                }
                *byte = 0;
            }
            None
        }
        let cf = self.db.cf_handle("receipts").ok_or(StoreError::Layout)?;
        let mut iter = self.db.raw_iterator_cf(cf);
        if let Some(after) = after {
            let Some(start) = successor(after) else {
                return Ok((Vec::new(), None));
            };
            iter.seek(start);
        } else {
            iter.seek_to_first();
        }
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        let mut last = None;
        while iter.valid() && rows.len() < limit {
            let key = iter.key().ok_or(StoreError::Integrity)?;
            let value = iter.value().ok_or(StoreError::Integrity)?;
            if key.len() != 64 || value.len() > codec::MAX_RECORD_BYTES {
                return Err(StoreError::Integrity);
            }
            let tx: cec_core::Id = key[..32].try_into().map_err(|_| StoreError::Integrity)?;
            if bytes
                .checked_add(value.len() + 4)
                .ok_or(StoreError::Limit)?
                > 16 * 1024 * 1024
            {
                if rows.is_empty() {
                    return Err(StoreError::Limit);
                }
                return Ok((rows, last));
            }
            bytes += value.len() + 4;
            rows.push((tx, value.to_vec()));
            last = Some(tx);
            let Some(next) = successor(tx) else {
                return Ok((rows, None));
            };
            // A seek bounds work even if one transaction has many variants.
            iter.seek(next);
        }
        iter.status()?;
        let next = if iter.valid() { last } else { None };
        Ok((rows, next))
    }
    fn variants(
        &self,
        family: &str,
        tx: &cec_core::Id,
        limit: usize,
    ) -> Result<Vec<Vec<u8>>, StoreError> {
        let cf = self.db.cf_handle(family).ok_or(StoreError::Layout)?;
        let mut out = Vec::new();
        for item in self.db.iterator_cf(
            cf,
            rocksdb::IteratorMode::From(tx, rocksdb::Direction::Forward),
        ) {
            let (key, value) = item?;
            if !key.starts_with(tx) {
                break;
            }
            if key.len() != 64 || value.len() > codec::MAX_RECORD_BYTES {
                return Err(StoreError::Integrity);
            }
            out.push(value.to_vec());
            if out.len() == limit {
                break;
            }
        }
        Ok(out)
    }
    fn image(&self) -> Result<DatabaseImage, StoreError> {
        let mut image = std::collections::BTreeMap::new();
        for (index, name) in COLUMN_FAMILIES.iter().enumerate() {
            let cf = self.db.cf_handle(name).ok_or(StoreError::Layout)?;
            for item in self.db.iterator_cf(cf, rocksdb::IteratorMode::Start) {
                let (key, value) = item?;
                image.insert((index as u8, key.to_vec()), value.to_vec());
            }
        }
        // No untracked data may hide in RocksDB's required default family.
        if self
            .db
            .iterator(rocksdb::IteratorMode::Start)
            .next()
            .is_some()
        {
            return Err(StoreError::Integrity);
        }
        Ok(image)
    }
    fn write_records(
        &mut self,
        records: &[codec::Record],
        seq: u64,
        hash: cec_core::Id,
    ) -> Result<(), StoreError> {
        let mut marker = vec![1];
        marker.extend(seq.to_le_bytes());
        marker.extend(hash);
        let mut writes = records
            .iter()
            .map(|r| Ok((r.family()?, r.key.as_slice(), r.value.as_slice())))
            .collect::<Result<Vec<_>, StoreError>>()?;
        writes.push(("meta", b"continuity", &marker));
        self.write(&writes)
    }
    /// Genesis-only creation; cannot silently recreate an old signer's missing DB.
    pub fn create(path: &Path) -> Result<Self, StoreError> {
        if path.exists() {
            return Err(StoreError::Exists);
        }
        let mut opts = options();
        opts.create_if_missing(true);
        opts.create_missing_column_families(true);
        let cfs = COLUMN_FAMILIES
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(*name, options()));
        let metrics = storage_metrics::StorageMetrics::new(opts)?;
        Ok(Self {
            db: DB::open_cf_descriptors(metrics.options(), path, cfs)?,
            metrics,
        })
    }
    pub fn open_existing(path: &Path) -> Result<Self, StoreError> {
        let opts = options();
        let actual = DB::list_cf(&opts, path)?;
        let mut expected = COLUMN_FAMILIES
            .iter()
            .map(|s| s.to_string())
            .collect::<Vec<_>>();
        expected.push("default".into());
        expected.sort();
        let mut actual_sorted = actual;
        actual_sorted.sort();
        if actual_sorted != expected {
            return Err(StoreError::Layout);
        }
        let cfs = COLUMN_FAMILIES
            .iter()
            .map(|name| ColumnFamilyDescriptor::new(*name, options()));
        let metrics = storage_metrics::StorageMetrics::new(opts)?;
        Ok(Self {
            db: DB::open_cf_descriptors(metrics.options(), path, cfs)?,
            metrics,
        })
    }
    fn storage_metrics(&self) -> Result<StorageMetricsSnapshot, StoreError> {
        self.metrics.snapshot(&self.db)
    }
    pub fn get(&self, family: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        let cf = self.db.cf_handle(family).ok_or(StoreError::Layout)?;
        Ok(self.db.get_cf(cf, key)?)
    }
    /// Atomic reference durability, with WAL explicitly enabled and sync=true.
    /// The future serialized protocol writer supplies only fully validated records.
    pub fn write(&mut self, records: &[(&str, &[u8], &[u8])]) -> Result<(), StoreError> {
        let mut batch = WriteBatch::default();
        for (family, key, value) in records {
            let cf = self.db.cf_handle(family).ok_or(StoreError::Layout)?;
            batch.put_cf(cf, key, value);
        }
        let mut durability = WriteOptions::default();
        durability.disable_wal(false);
        durability.set_sync(true);
        self.db.write_opt(batch, &durability)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod startup_identity_tests;

#[cfg(test)]
mod foundation_tests {
    use super::*;
    #[test]
    fn real_database_sync_batch_lock_and_reopen() {
        let root = Path::new(env!("CARGO_MANIFEST_DIR")).join("../../.local/storage-probes");
        std::fs::create_dir_all(&root).unwrap();
        let path = root.join(format!(
            "probe-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir(&path).unwrap();
        std::fs::write(
            path.join("RUN-SENTINEL.json"),
            br#"{"purpose":"CEC P0 public database compatibility probe","contains_secrets":false}"#,
        )
        .unwrap();
        let db_path = path.join("database");
        let mut store = Store::create(&db_path).unwrap();
        assert!(Store::open_existing(&db_path).is_err()); // Native exclusive DB lock.
        store
            .write(&[
                ("tx", b"public-id", b"public-test-bytes"),
                ("reserve_history", b"public-nullifier", b"public-id"),
                ("meta", b"counter", &1u64.to_be_bytes()),
            ])
            .unwrap();
        assert!(
            store
                .write(&[
                    ("missing-family", b"x", b"y"),
                    ("meta", b"not-committed", b"x")
                ])
                .is_err()
        );
        assert_eq!(store.get("meta", b"not-committed").unwrap(), None);
        drop(store);
        let store = Store::open_existing(&db_path).unwrap();
        assert_eq!(
            store.get("reserve_history", b"public-nullifier").unwrap(),
            Some(b"public-id".to_vec())
        );
        assert_eq!(
            store.get("tx", b"public-id").unwrap(),
            Some(b"public-test-bytes".to_vec())
        );
        assert_eq!(
            store.get("meta", b"counter").unwrap(),
            Some(1u64.to_be_bytes().to_vec())
        );
        assert!(Store::create(&db_path).is_err());
        // Preserve the positively identified probe for later evidence inspection.
    }
}
