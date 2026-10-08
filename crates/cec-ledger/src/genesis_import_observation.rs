//! Opt-in, per-import timing DATA. This carries no ledger authentication authority.
use crate::{LedgerError, Result};
use serde_json::{Value, json};
use std::time::Instant;

pub const MAX_IMPORT_SPANS: usize = 16;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Stage {
    IndexStoreInitialization,
    TreeInitializationAndCommitmentCollection,
    TreeAppendBuild,
    SpendIndex,
    SpendChanges,
    SpendApplication,
    CommitmentIndex,
    CommitmentChanges,
    CommitmentApplication,
    RootIndexes,
    RootHistoryApplication,
    RootMembershipApplication,
    DescriptorSummaryValidation,
}
impl Stage {
    pub const OUTER: [Self; 7] = [
        Self::IndexStoreInitialization,
        Self::TreeInitializationAndCommitmentCollection,
        Self::TreeAppendBuild,
        Self::SpendIndex,
        Self::CommitmentIndex,
        Self::RootIndexes,
        Self::DescriptorSummaryValidation,
    ];
    fn name(self) -> &'static str {
        match self {
            Self::IndexStoreInitialization => "index_store_initialization",
            Self::TreeInitializationAndCommitmentCollection => {
                "tree_initialization_and_commitment_collection"
            }
            Self::TreeAppendBuild => "tree_append_build",
            Self::SpendIndex => "spend_index",
            Self::SpendChanges => "spend_changes",
            Self::SpendApplication => "spend_application",
            Self::CommitmentIndex => "commitment_index",
            Self::CommitmentChanges => "commitment_changes",
            Self::CommitmentApplication => "commitment_application",
            Self::RootIndexes => "root_indexes",
            Self::RootHistoryApplication => "root_history_application",
            Self::RootMembershipApplication => "root_membership_application",
            Self::DescriptorSummaryValidation => "descriptor_summary_validation",
        }
    }
    fn parent(self) -> Option<Self> {
        match self {
            Self::SpendChanges | Self::SpendApplication => Some(Self::SpendIndex),
            Self::CommitmentChanges | Self::CommitmentApplication => Some(Self::CommitmentIndex),
            Self::RootHistoryApplication | Self::RootMembershipApplication => {
                Some(Self::RootIndexes)
            }
            _ => None,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ErrorClass {
    Height,
    Io,
    Corrupt,
    Resource,
    Capacity,
    Arithmetic,
    Other,
}
impl ErrorClass {
    fn of(error: &LedgerError) -> Self {
        match error {
            LedgerError::Height => Self::Height,
            LedgerError::PublicStateIo => Self::Io,
            LedgerError::PublicStateCorrupt => Self::Corrupt,
            LedgerError::ResourceLimit => Self::Resource,
            LedgerError::Capacity => Self::Capacity,
            LedgerError::Arithmetic => Self::Arithmetic,
            _ => Self::Other,
        }
    }
    fn name(self) -> &'static str {
        match self {
            Self::Height => "height",
            Self::Io => "io",
            Self::Corrupt => "corrupt",
            Self::Resource => "resource",
            Self::Capacity => "capacity",
            Self::Arithmetic => "arithmetic",
            Self::Other => "other",
        }
    }
}

#[derive(Clone, Debug)]
struct Span {
    stage: Stage,
    started_ns: u64,
    finished_ns: Option<u64>,
    error: Option<ErrorClass>,
}
/// One invocation only. Missing ends and omitted spans remain explicit DATA.
pub struct GenesisImportObservation {
    origin: Instant,
    started: bool,
    finished_ns: Option<u64>,
    error: Option<ErrorClass>,
    spans: Vec<Span>,
    omitted_spans: u64,
}
impl Default for GenesisImportObservation {
    fn default() -> Self {
        Self::new()
    }
}
impl GenesisImportObservation {
    pub fn new() -> Self {
        Self {
            origin: Instant::now(),
            started: false,
            finished_ns: None,
            error: None,
            spans: Vec::with_capacity(MAX_IMPORT_SPANS),
            omitted_spans: 0,
        }
    }
    fn now(&self) -> u64 {
        self.origin.elapsed().as_nanos().min(u64::MAX as u128) as u64
    }
    pub(crate) fn begin(&mut self) {
        // Reusing an observer never mixes two invocations.
        *self = Self::new();
        self.started = true;
    }
    pub(crate) fn finish<T>(&mut self, result: &Result<T>) {
        self.finished_ns = Some(self.now());
        self.error = result.as_ref().err().map(ErrorClass::of);
    }
    fn start(&mut self, stage: Stage) -> Option<usize> {
        if self.spans.len() == MAX_IMPORT_SPANS {
            self.omitted_spans = self.omitted_spans.saturating_add(1);
            return None;
        }
        let index = self.spans.len();
        self.spans.push(Span {
            stage,
            started_ns: self.now(),
            finished_ns: None,
            error: None,
        });
        Some(index)
    }
    fn end<T>(&mut self, index: Option<usize>, result: &Result<T>) {
        let now = self.now();
        if let Some(index) = index {
            self.spans[index].finished_ns = Some(now);
            self.spans[index].error = result.as_ref().err().map(ErrorClass::of);
        }
    }
    /// Fixed enum/count/duration projection; no paths, records or error payloads.
    pub fn snapshot(&self) -> Value {
        let known_outer_ns: u64 = self
            .spans
            .iter()
            .filter(|span| span.stage.parent().is_none())
            .filter_map(|span| span.finished_ns.map(|end| end - span.started_ns))
            .sum();
        let incomplete_outer = self
            .spans
            .iter()
            .any(|span| span.stage.parent().is_none() && span.finished_ns.is_none());
        let remainder = if incomplete_outer || self.omitted_spans > 0 {
            None
        } else {
            self.finished_ns
                .and_then(|total| total.checked_sub(known_outer_ns))
        };
        let rows: Vec<_> = self.spans.iter().map(|span| {
            let duration = span.finished_ns.map(|end| end - span.started_ns);
            let children: u64 = self.spans.iter().filter(|child| child.stage.parent() == Some(span.stage))
                .filter_map(|child| child.finished_ns.map(|end| end - child.started_ns)).sum();
            let incomplete_child = self.spans.iter().any(|child| child.stage.parent() == Some(span.stage) && child.finished_ns.is_none());
            json!({"stage":span.stage.name(),"parent":span.stage.parent().map(Stage::name),
                "started_ns":span.started_ns,"finished_ns":span.finished_ns,"wall_ns":duration,
                "unassigned_ns":if incomplete_child {None} else {duration.and_then(|ns| ns.checked_sub(children))},
                "status":if span.finished_ns.is_none() {"missing_or_cancelled"} else if span.error.is_some() {"failed"} else {"completed"},
                "error":span.error.map(ErrorClass::name)})
        }).collect();
        let not_run: Vec<_> = Stage::OUTER
            .iter()
            .filter(|stage| !self.spans.iter().any(|span| &span.stage == *stage))
            .map(|stage| stage.name())
            .collect();
        json!({"schema":"cec-genesis-import-observation-v1","status":if !self.started {"not_run"} else if self.finished_ns.is_none() {"missing_or_cancelled"} else if self.error.is_some() {"failed"} else {"completed"},
            "wall_ns":self.finished_ns,"error":self.error.map(ErrorClass::name),"spans":rows,
            "outer_known_ns":known_outer_ns,"unassigned_ns":remainder,"not_run_outer":not_run,
            "omitted_spans":self.omitted_spans,"span_limit":MAX_IMPORT_SPANS})
    }
}

pub(crate) fn measure<T>(
    observation: &mut Option<&mut GenesisImportObservation>,
    stage: Stage,
    operation: impl FnOnce(&mut Option<&mut GenesisImportObservation>) -> Result<T>,
) -> Result<T> {
    let index = observation
        .as_deref_mut()
        .and_then(|value| value.start(stage));
    let result = operation(observation);
    if let Some(value) = observation.as_deref_mut() {
        value.end(index, &result);
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn disabled_observation_executes_once_and_preserves_error() {
        let mut calls = 0;
        let result: Result<()> = measure(&mut None, Stage::SpendIndex, |_| {
            calls += 1;
            Err(LedgerError::Height)
        });
        assert_eq!(calls, 1);
        assert!(matches!(result, Err(LedgerError::Height)));
    }
    #[test]
    fn nested_partition_has_explicit_remainder_without_double_counting() {
        let mut trace = GenesisImportObservation::new();
        trace.begin();
        let result = measure(&mut Some(&mut trace), Stage::SpendIndex, |trace| {
            measure(trace, Stage::SpendChanges, |_| Ok(()))?;
            measure(trace, Stage::SpendApplication, |_| Ok(()))
        });
        trace.finish(&result);
        let value = trace.snapshot();
        assert_eq!(value["spans"].as_array().unwrap().len(), 3);
        assert_eq!(
            value["wall_ns"].as_u64().unwrap(),
            value["outer_known_ns"].as_u64().unwrap() + value["unassigned_ns"].as_u64().unwrap()
        );
        let rows = value["spans"].as_array().unwrap();
        assert_eq!(
            rows[0]["wall_ns"].as_u64().unwrap(),
            rows[0]["unassigned_ns"].as_u64().unwrap()
                + rows[1]["wall_ns"].as_u64().unwrap()
                + rows[2]["wall_ns"].as_u64().unwrap()
        );
    }
    #[test]
    fn fixed_failure_preserves_not_run_tail() {
        let mut trace = GenesisImportObservation::new();
        trace.begin();
        let result: Result<()> = measure(&mut Some(&mut trace), Stage::TreeAppendBuild, |_| {
            Err(LedgerError::PublicStateCorrupt)
        });
        trace.finish(&result);
        let value = trace.snapshot();
        assert_eq!(value["status"], "failed");
        assert_eq!(value["error"], "corrupt");
        assert_eq!(value["not_run_outer"].as_array().unwrap().len(), 6);
        assert_eq!(value["spans"][0]["status"], "failed");
    }
    #[test]
    fn cancelled_and_omitted_tails_are_not_zero_successes() {
        let mut trace = GenesisImportObservation::new();
        trace.begin();
        let caught = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _: Result<()> = measure(&mut Some(&mut trace), Stage::SpendIndex, |_| {
                panic!("fixture_cancel")
            });
        }));
        assert!(caught.is_err());
        let value = trace.snapshot();
        assert!(value["wall_ns"].is_null());
        assert!(value["unassigned_ns"].is_null());
        assert!(value["spans"][0]["wall_ns"].is_null());
        assert_eq!(value["spans"][0]["status"], "missing_or_cancelled");
        for _ in 0..100 {
            trace.start(Stage::SpendChanges);
        }
        let value = trace.snapshot();
        assert_eq!(value["spans"].as_array().unwrap().len(), MAX_IMPORT_SPANS);
        assert_eq!(value["omitted_spans"], 85);
        assert!(serde_json::to_vec(&value).unwrap().len() < 8192);
    }
}
