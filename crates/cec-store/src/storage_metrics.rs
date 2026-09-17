//! Bounded, aggregate RocksDB accounting. No keys, paths or native error strings
//! escape. Counters describe RocksDB file I/O, not physical device writes or
//! successful protocol/manifest commits. The DB's durability policy is unchanged.
use crate::{COLUMN_FAMILIES, StoreError};
use rand_core::{OsRng, RngCore};
use rocksdb::{
    DB, Options, properties,
    statistics::{Histogram, StatsLevel, Ticker},
};
use std::time::{Duration, Instant};

pub const STORAGE_METRICS_SCHEMA: &str = "cec-storage-metrics-v1";
pub const STORAGE_METRICS_COLUMN_FAMILY_COUNT: usize = 17;
const _: () = assert!(COLUMN_FAMILIES.len() + 1 == STORAGE_METRICS_COLUMN_FAMILY_COUNT);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageMetricUnavailable {
    StatisticsDisabled,
    UnsupportedProperty,
    PropertyReadFailed,
    InvalidPropertyValue,
    MissingColumnFamily,
}
impl StorageMetricUnavailable {
    pub const fn code(self) -> &'static str {
        match self {
            Self::StatisticsDisabled => "STATISTICS_DISABLED",
            Self::UnsupportedProperty => "UNSUPPORTED_PROPERTY",
            Self::PropertyReadFailed => "PROPERTY_READ_FAILED",
            Self::InvalidPropertyValue => "INVALID_PROPERTY_VALUE",
            Self::MissingColumnFamily => "MISSING_COLUMN_FAMILY",
        }
    }
}

/// Unavailable is distinct from a successfully observed zero.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StorageMetric {
    Available(u64),
    Unavailable(StorageMetricUnavailable),
}
impl StorageMetric {
    pub const fn value(self) -> Option<u64> {
        match self {
            Self::Available(value) => Some(value),
            Self::Unavailable(_) => None,
        }
    }
    pub const fn reason_code(self) -> Option<&'static str> {
        match self {
            Self::Available(_) => None,
            Self::Unavailable(reason) => Some(reason.code()),
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageCounters {
    pub compact_file_read_bytes: StorageMetric,
    pub compact_file_write_bytes: StorageMetric,
    pub flush_file_write_bytes: StorageMetric,
    pub compaction_cpu_us: StorageMetric,
    /// Timed Run phases, not successful manifest commits or all trivial moves.
    pub timed_compaction_runs: StorageMetric,
    pub compaction_run_us: StorageMetric,
    pub timed_flush_runs: StorageMetric,
    pub flush_run_us: StorageMetric,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ColumnFamilyStorageMetrics {
    /// Fixed application name, never obtained from a runtime database record.
    pub name: &'static str,
    pub compaction_pending: StorageMetric,
    pub mem_table_flush_pending: StorageMetric,
    pub immutable_memtables: StorageMetric,
    /// Native estimate, valid for the unchanged level-compaction policy.
    pub estimated_pending_compaction_bytes: StorageMetric,
    pub background_errors: StorageMetric,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StorageMetricsSnapshot {
    /// Public random nonce for this open instance, never persisted to ledger or
    /// signing history. Reopening, even in the same process, creates a new epoch.
    pub db_open_epoch: [u8; 16],
    /// Monotonic nanoseconds since the origin immediately preceding DB open.
    /// Compare only within this epoch; callers bracket requests on their clock.
    pub sample_started_ns: u64,
    pub sample_finished_ns: u64,
    pub statistics_available: bool,
    pub counters: StorageCounters,
    /// These are DB-global gauges. Never sum them once per column family.
    pub running_compactions: StorageMetric,
    pub running_flushes: StorageMetric,
    /// Exactly default followed by the 16 declared application column families.
    pub column_families: [ColumnFamilyStorageMetrics; STORAGE_METRICS_COLUMN_FAMILY_COUNT],
}

pub(crate) struct StorageMetrics {
    // This is the same enabled object supplied as DBOptions at open. It is not
    // replaced by a new Options object during reads or shared across Stores.
    options: Options,
    statistics_available: bool,
    epoch: [u8; 16],
    origin: Instant,
}
impl StorageMetrics {
    pub(crate) fn new(mut options: Options) -> Result<Self, StoreError> {
        let mut epoch = [0; 16];
        OsRng
            .try_fill_bytes(&mut epoch)
            .map_err(|_| std::io::Error::other("METRICS_EPOCH_UNAVAILABLE"))?;
        options.enable_statistics();
        options.set_statistics_level(StatsLevel::ExceptDetailedTimers);
        // The C API returns zero for a disabled ticker. Verify capability once
        // on this retained object; do not expose or parse the statistics text.
        let statistics_available = options.get_statistics().is_some();
        Ok(Self {
            options,
            statistics_available,
            epoch,
            origin: Instant::now(),
        })
    }
    pub(crate) fn options(&self) -> &Options {
        &self.options
    }
    fn elapsed_ns(&self) -> Result<u64, StoreError> {
        duration_ns(self.origin.elapsed())
    }
    fn ticker(&self, ticker: Ticker) -> StorageMetric {
        if self.statistics_available {
            StorageMetric::Available(self.options.get_ticker_count(ticker))
        } else {
            StorageMetric::Unavailable(StorageMetricUnavailable::StatisticsDisabled)
        }
    }
    fn histogram(&self, histogram: Histogram) -> (StorageMetric, StorageMetric) {
        if self.statistics_available {
            let data = self.options.get_histogram_data(histogram);
            (
                StorageMetric::Available(data.count()),
                StorageMetric::Available(data.sum()),
            )
        } else {
            let unavailable =
                StorageMetric::Unavailable(StorageMetricUnavailable::StatisticsDisabled);
            (unavailable, unavailable)
        }
    }
    pub(crate) fn snapshot(&self, db: &DB) -> Result<StorageMetricsSnapshot, StoreError> {
        let sample_started_ns = self.elapsed_ns()?;
        let (timed_compaction_runs, compaction_run_us) = self.histogram(Histogram::CompactionTime);
        let (timed_flush_runs, flush_run_us) = self.histogram(Histogram::FlushTime);
        let counters = StorageCounters {
            compact_file_read_bytes: self.ticker(Ticker::CompactReadBytes),
            compact_file_write_bytes: self.ticker(Ticker::CompactWriteBytes),
            flush_file_write_bytes: self.ticker(Ticker::FlushWriteBytes),
            compaction_cpu_us: self.ticker(Ticker::CompactionCpuTotalTime),
            timed_compaction_runs,
            compaction_run_us,
            timed_flush_runs,
            flush_run_us,
        };
        let running_compactions =
            property(db.property_int_value(properties::NUM_RUNNING_COMPACTIONS));
        let running_flushes = property(db.property_int_value(properties::NUM_RUNNING_FLUSHES));
        let column_families = std::array::from_fn(|index| {
            let name = if index == 0 {
                "default"
            } else {
                COLUMN_FAMILIES[index - 1]
            };
            column_family(db, name)
        });
        let sample_finished_ns = self.elapsed_ns()?;
        Ok(StorageMetricsSnapshot {
            db_open_epoch: self.epoch,
            sample_started_ns,
            sample_finished_ns,
            statistics_available: self.statistics_available,
            counters,
            running_compactions,
            running_flushes,
            column_families,
        })
    }
}

fn property(value: Result<Option<u64>, rocksdb::Error>) -> StorageMetric {
    match value {
        Ok(Some(value)) => StorageMetric::Available(value),
        Ok(None) => StorageMetric::Unavailable(StorageMetricUnavailable::UnsupportedProperty),
        Err(_) => StorageMetric::Unavailable(StorageMetricUnavailable::PropertyReadFailed),
    }
}

fn duration_ns(duration: Duration) -> Result<u64, StoreError> {
    u64::try_from(duration.as_nanos()).map_err(|_| StoreError::Limit)
}

fn flag(value: StorageMetric) -> StorageMetric {
    match value {
        StorageMetric::Available(2..) => {
            StorageMetric::Unavailable(StorageMetricUnavailable::InvalidPropertyValue)
        }
        value => value,
    }
}

fn column_family(db: &DB, name: &'static str) -> ColumnFamilyStorageMetrics {
    let get = |property_name| {
        db.cf_handle(name).map_or(
            StorageMetric::Unavailable(StorageMetricUnavailable::MissingColumnFamily),
            |cf| property(db.property_int_value_cf(cf, property_name)),
        )
    };
    ColumnFamilyStorageMetrics {
        name,
        compaction_pending: flag(get(properties::COMPACTION_PENDING)),
        mem_table_flush_pending: flag(get(properties::MEM_TABLE_FLUSH_PENDING)),
        immutable_memtables: get(properties::NUM_IMMUTABLE_MEM_TABLE),
        estimated_pending_compaction_bytes: get(properties::ESTIMATE_PENDING_COMPACTION_BYTES),
        background_errors: get(properties::BACKGROUND_ERRORS),
    }
}

#[cfg(test)]
#[path = "storage_metrics_tests.rs"]
mod tests;
