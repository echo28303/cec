//! Opt-in, bounded DATA observations. One caller supplies the monotonic origin.
//! Spans may nest/overlap; elapsed time is neither CPU nor exclusive stage work.
//! Only finite stage/error enums enter this buffer, never wallet/request data.
use super::RuntimeError;
use serde::Serialize;
use std::{
    sync::{Arc, Mutex},
    time::Instant,
};

const MAX_SPANS: usize = 64;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Stage {
    EnvironmentLoad,
    Configuration,
    Bootstrap,
    RuntimeStart,
    ProtectedOpen,
    HistoryDownload,
    NativeVerification,
    PublicGenesisImport,
    PrivateStage,
    GenesisNoteDiscovery,
    HistoryNoteDiscovery,
    Persistence,
    IndexedRootRestore,
    ProofPool,
    BackendStart,
    ActorStart,
    InitialJournal,
    JournalWait,
    JournalSerializationDurability,
    NextOperation,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Branch {
    Joint,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Outcome {
    Pending,
    Complete,
    Failed,
    MissingOrCancelled,
}
#[derive(Clone, Serialize)]
pub struct Span {
    pub stage: Stage,
    pub started_ns: u64,
    pub finished_ns: Option<u64>,
    pub duration_ns: Option<u64>,
    pub outcome: Outcome,
    pub error: Option<RuntimeError>,
}
#[derive(Clone, Serialize)]
pub struct Snapshot {
    pub schema: &'static str,
    pub branch: Option<Branch>,
    pub spans: Vec<Span>,
    pub omitted_spans: u64,
    pub history_download: Option<HistoryDownload>,
}
/// Only fixed enums and observed counters; applies to the last bounded turn,
/// not a cumulative download or a claim that cached DATA was authenticated.
#[derive(Clone, Serialize)]
pub struct HistoryDownload {
    scope: &'static str,
    error: Option<crate::runtime_history::HistoryError>,
    work: crate::runtime_history::HistoryWork,
}
/// A distinct buffer per admission avoids coupling wallet workers to a logger.
/// Snapshot persistence is the caller's responsibility. A process killed before
/// publishing a snapshot leaves only its caller's durable begin event: UNKNOWN.
#[derive(Clone)]
pub struct Trace {
    origin: Instant,
    data: Arc<Mutex<Snapshot>>,
}
impl Trace {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            data: Arc::new(Mutex::new(Snapshot {
                schema: "cec-runtime-admission-timing-v1",
                branch: None,
                spans: Vec::new(),
                omitted_spans: 0,
                history_download: None,
            })),
        }
    }
    pub fn branch(&self, branch: Branch) {
        if let Ok(mut data) = self.data.lock() {
            data.branch = Some(branch);
        }
    }
    pub fn snapshot(&self) -> Option<Snapshot> {
        self.data.lock().ok().map(|v| v.clone())
    }
    pub(crate) fn history_download(
        &self,
        error: Option<crate::runtime_history::HistoryError>,
        work: crate::runtime_history::HistoryWork,
    ) {
        if let Ok(mut data) = self.data.lock() {
            data.history_download = Some(HistoryDownload {
                scope: "last_bounded_history_download_turn",
                error,
                work,
            });
        }
    }
    pub fn begin(&self, stage: Stage) -> Guard {
        self.begin_at(stage, Instant::now())
    }
    /// Used when the caller must acquire its immutable clock origin through a
    /// journal lock. The invocation precedes that lock, so its wait is included.
    pub fn begin_at(&self, stage: Stage, started: Instant) -> Guard {
        let index = self.data.lock().ok().and_then(|mut data| {
            if data.spans.len() == MAX_SPANS {
                data.omitted_spans = data.omitted_spans.saturating_add(1);
                return None;
            }
            let index = data.spans.len();
            data.spans.push(Span {
                stage,
                started_ns: started
                    .duration_since(self.origin)
                    .as_nanos()
                    .try_into()
                    .unwrap_or(u64::MAX),
                finished_ns: None,
                duration_ns: None,
                outcome: Outcome::Pending,
                error: None,
            });
            Some(index)
        });
        Guard {
            trace: self.clone(),
            index,
        }
    }
    pub fn measure<T, E>(
        &self,
        stage: Stage,
        work: impl FnOnce() -> Result<T, E>,
        class: impl FnOnce(&E) -> RuntimeError,
    ) -> Result<T, E> {
        let guard = self.begin(stage);
        let result = work();
        guard.finish(result.as_ref().err().map(class));
        result
    }
}
pub struct Guard {
    trace: Trace,
    index: Option<usize>,
}
impl Guard {
    pub fn finish(self, error: Option<RuntimeError>) {
        self.finish_at(Instant::now(), error);
    }
    pub fn finish_at(mut self, finished: Instant, error: Option<RuntimeError>) {
        if let Some(index) = self.index.take() {
            let at = finished
                .duration_since(self.trace.origin)
                .as_nanos()
                .try_into()
                .unwrap_or(u64::MAX);
            if let Ok(mut data) = self.trace.data.lock() {
                let span = &mut data.spans[index];
                span.finished_ns = Some(at);
                span.duration_ns = at.checked_sub(span.started_ns);
                span.outcome = if error.is_some() {
                    Outcome::Failed
                } else {
                    Outcome::Complete
                };
                span.error = error;
            }
        }
    }
}
impl Drop for Guard {
    fn drop(&mut self) {
        if let Some(index) = self.index {
            if let Ok(mut data) = self.trace.data.lock() {
                data.spans[index].outcome = Outcome::MissingOrCancelled;
            }
        }
    }
}
pub(crate) fn measure<T>(
    trace: Option<&Trace>,
    stage: Stage,
    work: impl FnOnce() -> super::Result<T>,
) -> super::Result<T> {
    match trace {
        Some(trace) => trace.measure(stage, work, |e| *e),
        None => work(),
    }
}
pub(crate) fn measure_wallet<T>(
    trace: Option<&Trace>,
    stage: Stage,
    work: impl FnOnce() -> crate::Result<T>,
) -> crate::Result<T> {
    match trace {
        Some(trace) => trace.measure(stage, work, |error| match error {
            crate::WalletError::Busy => RuntimeError::Busy,
            _ => RuntimeError::PrivateState,
        }),
        None => work(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn finite_errors_nested_spans_and_missing_tails() {
        let trace = Trace::new(Instant::now());
        let outer = trace.begin(Stage::RuntimeStart);
        trace.branch(Branch::Joint);
        assert!(
            trace
                .measure(
                    Stage::Configuration,
                    || Err::<(), _>(RuntimeError::Busy),
                    |e| *e
                )
                .is_err()
        );
        let cancelled = trace.begin(Stage::IndexedRootRestore);
        assert_eq!(trace.snapshot().unwrap().spans[2].outcome, Outcome::Pending);
        drop(cancelled);
        outer.finish(Some(RuntimeError::Deadline));
        let data = trace.snapshot().unwrap();
        assert_eq!(data.spans[0].error, Some(RuntimeError::Deadline));
        assert_eq!(data.spans[1].error, Some(RuntimeError::Busy));
        assert_eq!(data.spans[2].outcome, Outcome::MissingOrCancelled);
        assert!(data.spans[2].duration_ns.is_none());
        assert!(data.spans[2].finished_ns.is_none());
        assert!(data.spans[0].started_ns <= data.spans[1].started_ns);
        assert!(data.spans[1].finished_ns <= data.spans[0].finished_ns);
    }
    #[test]
    fn bound_and_serialization_have_no_payload_channel() {
        let trace = Trace::new(Instant::now());
        trace.history_download(
            Some(crate::runtime_history::HistoryError::ApiBusy),
            crate::runtime_history::HistoryWork {
                requests_attempted: u64::MAX,
                api_busy_responses: u64::MAX,
                busy_read_retries: u64::MAX,
                last_api_error_code: Some(23),
                last_transport_error_code: Some(19),
                response_json_bytes: u64::MAX,
                binary_response_body_bytes: u64::MAX,
                binary_responses: u64::MAX,
                legacy_json_responses: u64::MAX,
                block_bytes_downloaded: u64::MAX,
                commit_bytes_downloaded: u64::MAX,
                files_written: u64::MAX,
                bytes_written: u64::MAX,
                file_sync_attempts: u64::MAX,
                directory_sync_attempts: u64::MAX,
            },
        );
        for _ in 0..100 {
            trace.begin(Stage::ProtectedOpen).finish(None);
        }
        let mut data = trace.snapshot().unwrap();
        assert_eq!(data.spans.len(), MAX_SPANS);
        assert_eq!(data.omitted_spans, 36);
        // Worst-case scalar widths and long finite enum spellings, rather than
        // relying on the small clock values of this particular unit-test run.
        for span in &mut data.spans {
            span.stage = Stage::JournalSerializationDurability;
            span.started_ns = u64::MAX;
            span.finished_ns = Some(u64::MAX);
            span.duration_ns = Some(u64::MAX);
            span.outcome = Outcome::MissingOrCancelled;
            span.error = Some(RuntimeError::PublicCacheRepairRequired);
        }
        data.omitted_spans = u64::MAX;
        let raw = serde_json::to_string(&data).unwrap();
        assert!(raw.len() < 16384);
        let observed: serde_json::Value = serde_json::from_str(&raw).unwrap();
        for name in [
            "binary_response_body_bytes",
            "binary_responses",
            "legacy_json_responses",
        ] {
            assert_eq!(observed["history_download"]["work"][name], u64::MAX);
        }
        for secret in [
            "/home/",
            "/media/",
            "request_id",
            "wallet_dir",
            "AGE-SECRET-KEY",
            "seed",
        ] {
            assert!(!raw.contains(secret));
        }
    }
    #[test]
    fn failed_history_turn_retains_fixed_subtype_work_and_original_error_class() {
        let trace = Trace::new(Instant::now());
        trace.history_download(
            Some(crate::runtime_history::HistoryError::ApiBusy),
            crate::runtime_history::HistoryWork {
                requests_attempted: 9,
                api_busy_responses: 8,
                busy_read_retries: 7,
                last_api_error_code: Some(13),
                files_written: 2,
                ..Default::default()
            },
        );
        trace
            .begin(Stage::HistoryDownload)
            .finish(Some(RuntimeError::History));
        let value = serde_json::to_value(trace.snapshot().unwrap()).unwrap();
        assert_eq!(value["spans"][0]["error"], "History");
        assert_eq!(
            value["history_download"]["scope"],
            "last_bounded_history_download_turn"
        );
        assert_eq!(value["history_download"]["error"], "API_BUSY");
        assert_eq!(value["history_download"]["work"]["requests_attempted"], 9);
        assert_eq!(value["history_download"]["work"]["last_api_error_code"], 13);
        assert_eq!(value["history_download"]["work"]["files_written"], 2);
    }
}
