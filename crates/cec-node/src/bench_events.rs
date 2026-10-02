//! Opt-in private benchmark observations. This is never protocol state.
use crate::metrics::Diagnostic;
use serde_json::{Value, json};
use std::{
    fs::File,
    io::Write,
    os::unix::fs::{MetadataExt, PermissionsExt},
    path::Path,
    sync::{
        Mutex,
        atomic::{AtomicU64, Ordering},
    },
};

pub(crate) struct BenchEvents {
    enabled: bool,
    state: Mutex<State>,
    lock_losses: AtomicU64,
}
struct State {
    file: Option<Box<dyn Write + Send>>,
    sequence: u64,
    written: u64,
    failures: u64,
    failure: Option<&'static str>,
}
impl Default for BenchEvents {
    fn default() -> Self {
        Self::from_path(std::env::var_os("CEC_BENCH_NODE_EVENTS").as_deref())
    }
}
impl BenchEvents {
    pub(crate) fn from_path(path: Option<&std::ffi::OsStr>) -> Self {
        let opened = path.map(|path| open_private(Path::new(path)));
        let (file, failure) = match opened {
            None => (None, None),
            Some(Ok(file)) => (Some(Box::new(file) as Box<dyn Write + Send>), None),
            Some(Err(code)) => {
                eprintln!("CEC_BENCH_NODE_EVENTS_{code}");
                (None, Some(code))
            }
        };
        Self {
            enabled: path.is_some(),
            state: Mutex::new(State {
                file,
                sequence: 0,
                written: 0,
                failures: 0,
                failure,
            }),
            lock_losses: AtomicU64::new(0),
        }
    }
    pub(crate) fn timestamp(&self) -> Option<u64> {
        if !self.enabled {
            return None;
        }
        let timestamp = monotonic_ns();
        if timestamp.is_none() {
            if let Ok(mut state) = self.state.lock() {
                state.fail("CLOCK_FAILED");
            }
        }
        timestamp
    }
    pub(crate) fn enabled(&self) -> bool {
        self.enabled
    }
    pub(crate) fn record(&self, diagnostic: Diagnostic, timestamp: Option<u64>) {
        if !self.enabled {
            return;
        }
        // Capture the call boundary before waiting for the observation writer.
        // Sequence is append order; concurrent timestamps need not be ordered.
        let observed_ns = timestamp.or_else(monotonic_ns);
        let Ok(mut state) = self.state.lock() else {
            self.lock_losses.fetch_add(1, Ordering::Relaxed);
            eprintln!("CEC_BENCH_NODE_EVENTS_LOCK_POISONED");
            return;
        };
        if state.failure.is_some() {
            return;
        }
        let Some(timestamp) = observed_ns else {
            state.fail("CLOCK_FAILED");
            return;
        };
        let Some(sequence) = state.sequence.checked_add(1) else {
            state.fail("SEQUENCE_EXHAUSTED");
            return;
        };
        state.sequence = sequence;
        let mut raw = match serde_json::to_vec(&json!({
            "schema":"cec-bench-node-events-v1", "sequence":sequence,
            "process_id":std::process::id(),
            "clock":"CLOCK_MONOTONIC", "monotonic_ns":timestamp,
            "tx_id_hex":diagnostic.tx.map(hex::encode),
            "stage":diagnostic.stage, "origin":diagnostic.origin,
            "outcome":diagnostic.outcome, "code":diagnostic.code,
            "attempt":diagnostic.attempt, "peer_index":diagnostic.peer_index,
            "verified_votes":diagnostic.verified_votes, "quorum":diagnostic.quorum,
            "tx_bytes":diagnostic.tx_bytes, "receipt_bytes":diagnostic.receipt_bytes,
            "proof_bytes":null,
        })) {
            Ok(raw) => raw,
            Err(_) => {
                state.fail("SERIALIZE_FAILED");
                return;
            }
        };
        raw.push(b'\n');
        // One process-local mutex protects complete records. No durability or
        // overhead claim: flush completes userspace delivery, not disk fsync.
        let result = state
            .file
            .as_mut()
            .map(|file| file.write_all(&raw).and_then(|_| file.flush()));
        if !matches!(result, Some(Ok(()))) {
            state.fail("WRITE_FAILED");
        } else {
            state.written += 1;
        }
    }
    pub(crate) fn snapshot(&self) -> Value {
        let losses = self.lock_losses.load(Ordering::Relaxed);
        let Ok(state) = self.state.lock() else {
            return json!({"enabled":self.enabled,"complete":false,"failure":"LOCK_POISONED","lock_losses":losses});
        };
        json!({"schema":"cec-bench-node-events-v1", "enabled":self.enabled,
            "complete":self.enabled && state.failure.is_none() && losses == 0,
            "events_written":state.written, "last_sequence":state.sequence,
            "event_failures":state.failures,
            "write_failures":u64::from(state.failure == Some("WRITE_FAILED")),
            "lock_losses":losses, "failure":state.failure,
            "clock":"CLOCK_MONOTONIC", "scope":"private append-only observations; instrumentation overhead unquantified; receipt retention is COMPLETE availability, engine submission is not native finality"})
    }
}
impl State {
    fn fail(&mut self, code: &'static str) {
        self.failures = self.failures.saturating_add(1);
        self.failure = Some(code);
        // Stop after the first failed/possibly partial write. Retain the file
        // unchanged so its prefix and incomplete final record remain evidence.
        self.file = None;
        eprintln!("CEC_BENCH_NODE_EVENTS_{code}");
    }
}
fn open_private(path: &Path) -> Result<File, &'static str> {
    if !path.is_absolute() {
        return Err("INVALID_PATH");
    }
    let fd = rustix::fs::open(
        path,
        rustix::fs::OFlags::WRONLY
            | rustix::fs::OFlags::APPEND
            | rustix::fs::OFlags::CREATE
            | rustix::fs::OFlags::NOFOLLOW
            | rustix::fs::OFlags::NONBLOCK
            | rustix::fs::OFlags::CLOEXEC,
        rustix::fs::Mode::RUSR | rustix::fs::Mode::WUSR,
    )
    .map_err(|_| "OPEN_FAILED")?;
    let file = File::from(fd);
    let metadata = file.metadata().map_err(|_| "METADATA_FAILED")?;
    if !metadata.is_file()
        || metadata.permissions().mode() & 0o077 != 0
        || metadata.uid() != rustix::process::geteuid().as_raw()
        || metadata.nlink() != 1
    {
        return Err("NOT_PRIVATE_REGULAR_FILE");
    }
    Ok(file)
}
fn monotonic_ns() -> Option<u64> {
    let value = rustix::time::clock_gettime_dynamic(rustix::time::DynamicClockId::Known(
        rustix::time::ClockId::Monotonic,
    ))
    .ok()?;
    if value.tv_sec < 0 || !(0..1_000_000_000).contains(&value.tv_nsec) {
        return None;
    }
    (value.tv_sec as u64)
        .checked_mul(1_000_000_000)?
        .checked_add(value.tv_nsec as u64)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::metrics::{Origin, Outcome, Stage};
    use std::sync::Arc;

    fn event() -> Diagnostic {
        Diagnostic::new(
            Some([7; 32]),
            Stage::AdmissionRequest,
            Origin::Local,
            Outcome::Started,
        )
    }
    pub(crate) fn private_test_path() -> std::path::PathBuf {
        let mut nonce = [0u8; 16];
        getrandom::fill(&mut nonce).unwrap();
        std::env::temp_dir().join(format!(
            "cec-node-bench-events-{}.jsonl",
            hex::encode(nonce)
        ))
    }
    #[test]
    fn benchmark_events_disabled_and_invalid_paths_are_explicit() {
        let disabled = BenchEvents::from_path(None);
        assert_eq!(disabled.timestamp(), None);
        disabled.record(event(), None);
        assert_eq!(disabled.snapshot()["enabled"], false);
        assert_eq!(disabled.snapshot()["events_written"], 0);
        let invalid = BenchEvents::from_path(Some(std::ffi::OsStr::new("relative.jsonl")));
        invalid.record(event(), None);
        assert_eq!(invalid.snapshot()["enabled"], true);
        assert_eq!(invalid.snapshot()["complete"], false);
        assert_eq!(invalid.snapshot()["failure"], "INVALID_PATH");
    }
    #[test]
    fn benchmark_events_private_append_and_transaction_correlation() {
        let path = private_test_path();
        let events = BenchEvents::from_path(Some(path.as_os_str()));
        let timestamp = events.timestamp().unwrap();
        let mut diagnostic = event();
        diagnostic.tx_bytes = Some(1234);
        events.record(diagnostic, Some(timestamp));
        assert_eq!(events.snapshot()["complete"], true);
        drop(events);
        let events = BenchEvents::from_path(Some(path.as_os_str()));
        events.record(event(), None);
        drop(events);
        let lines = std::fs::read_to_string(&path).unwrap();
        let lines = lines
            .lines()
            .map(|line| serde_json::from_str::<Value>(line).unwrap())
            .collect::<Vec<_>>();
        assert_eq!(lines.len(), 2);
        assert_eq!(lines[0]["monotonic_ns"].as_u64(), Some(timestamp));
        assert_eq!(lines[0]["tx_id_hex"], hex::encode([7; 32]));
        assert_eq!(lines[0]["tx_bytes"], 1234);
        assert!(lines[1]["monotonic_ns"].as_u64().unwrap() >= timestamp);
        assert_eq!(
            std::fs::metadata(&path).unwrap().permissions().mode() & 0o077,
            0
        );
        std::fs::remove_file(path).unwrap();
    }
    #[test]
    fn benchmark_events_reject_public_files_and_symlinks() {
        let path = private_test_path();
        std::fs::write(&path, []).unwrap();
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        let events = BenchEvents::from_path(Some(path.as_os_str()));
        assert_eq!(events.snapshot()["failure"], "NOT_PRIVATE_REGULAR_FILE");
        let link = private_test_path();
        std::os::unix::fs::symlink(&path, &link).unwrap();
        let events = BenchEvents::from_path(Some(link.as_os_str()));
        assert_eq!(events.snapshot()["failure"], "OPEN_FAILED");
        assert_eq!(std::fs::metadata(&path).unwrap().len(), 0);
        std::fs::remove_file(link).unwrap();
        std::fs::remove_file(path).unwrap();
    }
    struct PartialFailure(Arc<Mutex<Vec<u8>>>);
    impl Write for PartialFailure {
        fn write(&mut self, raw: &[u8]) -> std::io::Result<usize> {
            let mut bytes = self.0.lock().unwrap();
            if bytes.is_empty() {
                bytes.extend_from_slice(&raw[..12]);
                Ok(12)
            } else {
                Err(std::io::ErrorKind::WriteZero.into())
            }
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    #[test]
    fn benchmark_events_partial_write_is_retained_and_reporting_fails_closed() {
        let bytes = Arc::new(Mutex::new(Vec::new()));
        let events = BenchEvents {
            enabled: true,
            state: Mutex::new(State {
                file: Some(Box::new(PartialFailure(bytes.clone()))),
                sequence: 0,
                written: 0,
                failures: 0,
                failure: None,
            }),
            lock_losses: AtomicU64::new(0),
        };
        events.record(event(), None);
        let prefix = bytes.lock().unwrap().clone();
        events.record(event(), None);
        assert_eq!(*bytes.lock().unwrap(), prefix);
        assert_eq!(prefix.len(), 12);
        let status = events.snapshot();
        assert_eq!(status["failure"], "WRITE_FAILED");
        assert_eq!(status["complete"], false);
        assert_eq!(status["events_written"], 0);
        assert_eq!(status["write_failures"], 1);
    }
}
