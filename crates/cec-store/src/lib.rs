//! Reference RocksDB foundation. WAL and synchronous writes are mandatory.
//! Signing authority and protocol persistence are added by the serialized writer;
//! opening this low-level store alone never grants authority to emit a vote.
use rocksdb::{ColumnFamilyDescriptor, DB, DBCompressionType, Options, WriteBatch, WriteOptions};
use std::path::Path;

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
}

/// No database handle escapes this abstraction. The P2 writer will own one
/// instance and serialize state checks and atomic batches.
pub struct Store {
    db: DB,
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
        Ok(Self {
            db: DB::open_cf_descriptors(&opts, path, cfs)?,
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
        Ok(Self {
            db: DB::open_cf_descriptors(&opts, path, cfs)?,
        })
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
mod tests {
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
