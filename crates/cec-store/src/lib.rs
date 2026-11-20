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
    A8FinancialCandidateEvidence, ArtifactKind, B06FinancialAuthority, B08WriterContinuity,
    CheckpointRecord, CommittedHead, DurableWriter, EnrolledWriterAdmission,
    FinancialCandidateStatus, FinancialHandoverStatus, HistoricalPaymentDuties,
    ImportedReservation, NATIVE_ADMISSION_STREAM_HEADER, NativeAuthorityMember,
    NativeAuthorityProjection, PAYMENT_BACKLOG_LIMIT, PAYMENT_BACKLOG_SCHEMA,
    PAYMENT_BACKLOG_SCOPE, PaymentBacklogSnapshot, PaymentBacklogState, PaymentBacklogUnavailable,
    PendingCheckpointPage, PendingPublicationPage, PendingVote, PublicationArtifact, VoteOutcome,
    WRITER_ADMISSION_LIMIT, WriterAdmissionCandidate, WriterAdmissionClass, WriterAdmissionEntry,
    WriterAdmissionView, WriterConfig, WriterHealthSnapshot, WriterResourceLimits, WriterStatus,
    native_history_reconstruction_budget,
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
    // Derived only from successful synchronous batches; never a signing or
    // consensus input. Existing stores reconcile this once during open.
    backlog: Result<BacklogCounts, PaymentBacklogUnavailable>,
}

pub const FORENSIC_MAX_ROWS: usize = 100_000;
pub const FORENSIC_MAX_BYTES: usize = 256 * 1024 * 1024;
pub type ForensicRows = Vec<(Vec<u8>, Vec<u8>)>;

/// An observed database marker, not independent proof of complete signing
/// history. Callers must reconcile it with trusted original continuity history.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ForensicContinuity {
    pub sequence: u64,
    pub hash: cec_core::Id,
}

/// Private, bounded inspection of the visible read-only view of a stopped
/// original database. This cannot issue writes or grant signing authority.
/// Successful enumeration does not prove complete historical coverage: the
/// historical writer does not track/verify every WAL file in its manifest, so a
/// wholly missing WAL may omit rows without a native error. Absence claims need
/// reconciliation against trusted original guard history and expected records.
/// The caller must retain the
/// original database/WAL and prevent concurrent writers throughout inspection;
/// read-only opening does not itself freeze an active writer.
///
/// Returned rows can contain private signing history and payment material. They
/// belong only in local private evidence, never a service response or routine log.
pub struct ForensicStore {
    db: DB,
}
impl ForensicStore {
    /// Open only an existing database, including its existing WAL, using the
    /// pinned RocksDB native read-only API. Any diagnostic log destination is an
    /// explicitly new owner-only directory outside the original database.
    pub fn open_existing(database: &Path, diagnostic_directory: &Path) -> Result<Self, StoreError> {
        use std::{fs, os::unix::fs::DirBuilderExt};
        let metadata = fs::symlink_metadata(database)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(StoreError::Permissions);
        }
        let database = database.canonicalize()?;
        guard::check_private(database.parent().ok_or(StoreError::Layout)?, true)?;
        let parent = diagnostic_directory
            .parent()
            .ok_or(StoreError::Layout)?
            .canonicalize()?;
        let diagnostic_directory =
            parent.join(diagnostic_directory.file_name().ok_or(StoreError::Layout)?);
        // Reject original-DB placement before checking diagnostic-parent mode:
        // historical RocksDB roots can have non-private modes inside a private
        // runtime parent. Neither their mode nor an alias changes this ban.
        if diagnostic_directory.starts_with(&database) {
            return Err(StoreError::Configuration);
        }
        guard::check_private(&parent, true)?;
        // create(), rather than create_dir_all(), rejects existing directories
        // and symlinks instead of sharing another inspection's private logs.
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&diagnostic_directory)?;
        guard::check_private(&diagnostic_directory, true)?;
        let mut opts = options();
        opts.create_if_missing(false);
        opts.create_missing_column_families(false);
        opts.set_db_log_dir(&diagnostic_directory);
        opts.set_max_open_files(128);
        // Reject detected corruption in PRESENT WAL material. This cannot prove
        // that whole WAL files are present; trusted history reconciliation is
        // required before interpreting a visible-row absence as historical.
        opts.set_wal_recovery_mode(rocksdb::DBRecoveryMode::AbsoluteConsistency);
        let mut actual = DB::list_cf(&opts, &database)?;
        let mut expected = COLUMN_FAMILIES
            .iter()
            .copied()
            .chain(["default"])
            .map(str::to_owned)
            .collect::<Vec<_>>();
        actual.sort();
        expected.sort();
        if actual != expected {
            return Err(StoreError::Layout);
        }
        let cfs = COLUMN_FAMILIES
            .iter()
            .copied()
            .chain(["default"])
            .map(|name| ColumnFamilyDescriptor::new(name, options()));
        Ok(Self {
            // false permits reading existing WAL records into the read-only
            // view. It does not enable writable recovery or discard the WAL.
            db: DB::open_cf_descriptors_read_only(&opts, &database, cfs, false)?,
        })
    }
    fn family(&self, family: &str) -> Result<&rocksdb::ColumnFamily, StoreError> {
        if family != "default" && !COLUMN_FAMILIES.contains(&family) {
            return Err(StoreError::Layout);
        }
        self.db.cf_handle(family).ok_or(StoreError::Layout)
    }
    fn row_bytes(key: &[u8], value: &[u8]) -> Result<usize, StoreError> {
        let bytes = key
            .len()
            .checked_add(value.len())
            .ok_or(StoreError::Limit)?;
        if bytes > codec::MAX_RECORD_BYTES {
            return Err(StoreError::Limit);
        }
        Ok(bytes)
    }
    /// Decode the visible database continuity marker without changing it.
    /// None means unestablished history, not a trusted zero/genesis sequence.
    /// Even a present marker must match trusted original guard history; it alone
    /// cannot establish that all earlier immutable rows/WALs remain available.
    pub fn continuity(&self) -> Result<Option<ForensicContinuity>, StoreError> {
        let Some(marker) = self.get("meta", b"continuity")? else {
            return Ok(None);
        };
        if marker.len() != 41 || marker[0] != 1 {
            return Err(StoreError::Integrity);
        }
        Ok(Some(ForensicContinuity {
            sequence: u64::from_le_bytes(
                marker[1..9].try_into().map_err(|_| StoreError::Integrity)?,
            ),
            hash: marker[9..41]
                .try_into()
                .map_err(|_| StoreError::Integrity)?,
        }))
    }
    /// Bounded exact lookup, checking native iterator errors before interpreting
    /// absence. No unbounded get_cf allocation precedes the row-size check.
    pub fn get(&self, family: &str, key: &[u8]) -> Result<Option<Vec<u8>>, StoreError> {
        if key.len() > codec::MAX_RECORD_BYTES {
            return Err(StoreError::Limit);
        }
        let mut iter = self.db.raw_iterator_cf(self.family(family)?);
        iter.seek(key);
        let row = if iter.valid() && iter.key().ok_or(StoreError::Integrity)? == key {
            let value = iter.value().ok_or(StoreError::Integrity)?;
            Self::row_bytes(key, value)?;
            Some(value.to_vec())
        } else {
            None
        };
        iter.status()?;
        Ok(row)
    }
    /// Read every VISIBLE row in this known family in key order, or return an
    /// error. Complete visible enumeration is not complete-history evidence.
    /// Hitting either explicit bound never yields a successful partial census.
    /// Zero bounds permit proving an empty family and reject any nonempty one.
    pub fn rows(
        &self,
        family: &str,
        max_rows: usize,
        max_bytes: usize,
    ) -> Result<ForensicRows, StoreError> {
        if max_rows > FORENSIC_MAX_ROWS || max_bytes > FORENSIC_MAX_BYTES {
            return Err(StoreError::Configuration);
        }
        let mut iter = self.db.raw_iterator_cf(self.family(family)?);
        let mut rows = Vec::new();
        let mut bytes = 0usize;
        iter.seek_to_first();
        while iter.valid() {
            if rows.len() == max_rows {
                return Err(StoreError::Limit);
            }
            let key = iter.key().ok_or(StoreError::Integrity)?;
            let value = iter.value().ok_or(StoreError::Integrity)?;
            bytes = bytes
                .checked_add(Self::row_bytes(key, value)?)
                .ok_or(StoreError::Limit)?;
            if bytes > max_bytes {
                return Err(StoreError::Limit);
            }
            rows.push((key.to_vec(), value.to_vec()));
            iter.next();
        }
        iter.status()?;
        Ok(rows)
    }
}

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
struct BacklogCounts {
    retained: u64,
    pending: u64,
    finalized: u64,
}

#[derive(Clone, Copy, Default)]
struct BacklogPresence {
    retained: bool,
    receipt: bool,
    applied: bool,
}
impl BacklogPresence {
    fn counts(self) -> BacklogCounts {
        BacklogCounts {
            retained: u64::from(self.retained),
            pending: u64::from(self.retained && !self.applied && !self.receipt),
            finalized: u64::from(self.retained && !self.applied && self.receipt),
        }
    }
}
impl BacklogCounts {
    fn replace(self, before: BacklogPresence, after: BacklogPresence) -> Result<Self, StoreError> {
        let before = before.counts();
        let after = after.counts();
        let adjust = |total: u64, old: u64, new: u64| {
            total
                .checked_sub(old)
                .and_then(|v| v.checked_add(new))
                .ok_or(StoreError::Integrity)
        };
        Ok(Self {
            retained: adjust(self.retained, before.retained, after.retained)?,
            pending: adjust(self.pending, before.pending, after.pending)?,
            finalized: adjust(self.finalized, before.finalized, after.finalized)?,
        })
    }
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
    /// Compare complete derived images in canonical column/key order without
    /// materializing either lifetime database in memory.
    pub(crate) fn compare_streamed(&self, expected: &Self) -> Result<(), StoreError> {
        for family in COLUMN_FAMILIES {
            let actual_cf = self.db.cf_handle(family).ok_or(StoreError::Layout)?;
            let expected_cf = expected.db.cf_handle(family).ok_or(StoreError::Layout)?;
            let mut actual = self
                .db
                .iterator_cf(&actual_cf, rocksdb::IteratorMode::Start);
            let mut wanted = expected
                .db
                .iterator_cf(&expected_cf, rocksdb::IteratorMode::Start);
            loop {
                match (actual.next(), wanted.next()) {
                    (None, None) => break,
                    (Some(a), Some(b)) => {
                        if a? != b? {
                            return Err(StoreError::HistoryUnavailable);
                        }
                    }
                    _ => return Err(StoreError::HistoryUnavailable),
                }
            }
        }
        Ok(())
    }

    fn backlog_error(error: StoreError) -> PaymentBacklogUnavailable {
        match error {
            StoreError::Storage(_) => PaymentBacklogUnavailable::StorageFailure,
            _ => PaymentBacklogUnavailable::StoreIntegrityFailure,
        }
    }
    fn backlog_presence(&self, id: &cec_core::Id) -> Result<BacklogPresence, StoreError> {
        // Key-only cursor reads avoid copying payment/receipt values. Iterator
        // errors are checked even on exhaustion: errors never imply absence.
        let has_key = |family: &str| -> Result<bool, StoreError> {
            let cf = self.db.cf_handle(family).ok_or(StoreError::Layout)?;
            let mut iter = self.db.raw_iterator_cf(cf);
            iter.seek(id);
            let found = iter.valid() && iter.key().ok_or(StoreError::Integrity)? == id;
            iter.status()?;
            Ok(found)
        };
        let cf = self.db.cf_handle("receipts").ok_or(StoreError::Layout)?;
        let mut iter = self.db.raw_iterator_cf(cf);
        iter.seek(id);
        let receipt = if iter.valid() {
            let key = iter.key().ok_or(StoreError::Integrity)?;
            if key.starts_with(id) {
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
        iter.status()?;
        Ok(BacklogPresence {
            retained: has_key("tx")?,
            receipt,
            applied: has_key("checkpoint_tx")?,
        })
    }
    /// A one-time, constant-memory key census at original-state open. The
    /// writer's authenticated replay independently verifies the durable image.
    /// No full-history census occurs during a health/metrics sample.
    fn reconcile_backlog(&self) -> Result<BacklogCounts, StoreError> {
        let cf = self.db.cf_handle("tx").ok_or(StoreError::Layout)?;
        let mut iter = self.db.raw_iterator_cf(cf);
        let mut counts = BacklogCounts::default();
        iter.seek_to_first();
        while iter.valid() {
            let id: cec_core::Id = iter
                .key()
                .ok_or(StoreError::Integrity)?
                .try_into()
                .map_err(|_| StoreError::Integrity)?;
            counts = counts.replace(BacklogPresence::default(), self.backlog_presence(&id)?)?;
            iter.next();
        }
        iter.status()?;
        Ok(counts)
    }
    /// Calculate changes for only the bounded batch's affected transaction IDs.
    /// Duplicates and multiple receipt variants contribute at most once.
    fn backlog_after_batch(
        &self,
        records: &[(&str, &[u8], &[u8])],
    ) -> Result<BacklogCounts, StoreError> {
        let mut counts = self.backlog.map_err(|_| StoreError::Integrity)?;
        let mut touched = std::collections::BTreeMap::<cec_core::Id, BacklogPresence>::new();
        for (family, key, _) in records {
            let expected = match *family {
                "tx" | "checkpoint_tx" => 32,
                "receipts" => 64,
                _ => continue,
            };
            if key.len() != expected {
                return Err(StoreError::Integrity);
            }
            let id = key[..32].try_into().map_err(|_| StoreError::Integrity)?;
            // Bound the allocated ID map, not the augmented DB row count:
            // write_records adds continuity after codec validates the protocol
            // batch, and metadata-only rows require no accounting allocation.
            if touched.len() == codec::MAX_BATCH_ITEMS && !touched.contains_key(&id) {
                return Err(StoreError::Limit);
            }
            let flags = touched.entry(id).or_default();
            match *family {
                "tx" => flags.retained = true,
                "receipts" => flags.receipt = true,
                "checkpoint_tx" => flags.applied = true,
                _ => unreachable!(),
            }
        }
        for (id, writes) in touched {
            let before = self.backlog_presence(&id)?;
            let after = BacklogPresence {
                retained: before.retained || writes.retained,
                receipt: before.receipt || writes.receipt,
                applied: before.applied || writes.applied,
            };
            counts = counts.replace(before, after)?;
        }
        Ok(counts)
    }
    fn aggregate_payment_backlog(&self) -> PaymentBacklogSnapshot {
        match self.backlog {
            Ok(counts) => {
                PaymentBacklogSnapshot::aggregate(counts.pending, counts.finalized, counts.retained)
            }
            Err(reason) => PaymentBacklogSnapshot::unavailable(reason),
        }
    }
    /// Examine at most 64 retained transaction keys, including committed IDs.
    /// No transaction or receipt values are read/copied by this census. RocksDB
    /// can still read physical blocks containing values while navigating keys.
    #[cfg(test)]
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
            backlog: Ok(BacklogCounts::default()),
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
        let mut store = Self {
            db: DB::open_cf_descriptors(metrics.options(), path, cfs)?,
            metrics,
            backlog: Ok(BacklogCounts::default()),
        };
        store.backlog = store.reconcile_backlog().map_err(Self::backlog_error);
        Ok(store)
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
        // Metrics errors never change admission/signing/durability behavior.
        // Preserve a prior unavailable reason until original-state reopen.
        let backlog = match self.backlog {
            Ok(_) => self
                .backlog_after_batch(records)
                .map_err(Self::backlog_error),
            Err(reason) => Err(reason),
        };
        if let Err(error) = self.db.write_opt(batch, &durability) {
            self.backlog = Err(PaymentBacklogUnavailable::StorageFailure);
            return Err(error.into());
        }
        self.backlog = backlog;
        Ok(())
    }
}

#[cfg(test)]
mod tests;

#[cfg(test)]
mod nsr_backlog_tests;

#[cfg(test)]
mod forensic_tests;

#[cfg(test)]
mod startup_identity_tests;

#[cfg(test)]
mod lifetime_storage_feasibility_tests;

#[cfg(test)]
mod foundation_tests {
    use super::*;
    #[test]
    fn retained_streamed_database_comparison_checks_late_rows_and_extra_keys() {
        let root = std::path::PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local/dpos-b10-p7-a1/store-component")
            .join(format!(
                "{}-{}",
                std::process::id(),
                std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap()
                    .as_nanos()
            ));
        std::fs::create_dir_all(&root).unwrap();
        let mut actual = Store::create(&root.join("actual")).unwrap();
        let mut expected = Store::create(&root.join("expected")).unwrap();
        let rows = [
            ("meta", b"first".as_slice(), b"selected".as_slice()),
            ("evidence", b"last".as_slice(), b"retained".as_slice()),
        ];
        actual.write(&rows).unwrap();
        expected.write(&rows).unwrap();
        actual.compare_streamed(&expected).unwrap();
        expected
            .write(&[("evidence", b"last", b"changed")])
            .unwrap();
        assert!(matches!(
            actual.compare_streamed(&expected),
            Err(StoreError::HistoryUnavailable)
        ));
        expected.write(&rows).unwrap();
        actual.compare_streamed(&expected).unwrap();
        actual
            .write(&[("evidence", b"zz-extra", b"unaccounted")])
            .unwrap();
        assert!(matches!(
            actual.compare_streamed(&expected),
            Err(StoreError::HistoryUnavailable)
        ));
        assert!(matches!(
            expected.compare_streamed(&actual),
            Err(StoreError::HistoryUnavailable)
        ));
        // Disposable DATA only, no signer/custody. Retain the probe for inspection.
    }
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
