//! Opt-in, caller-owned observations containing only fixed stage names, durations,
//! public transaction IDs, and fixed result codes. Never part of wallet state.
use crate::{Result, WalletError};
use cec_core::Id;
use cec_crypto::NativeBuildTimings;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    time::{Duration, Instant},
};

const HISTORY_READ_RETRY_LIMIT: u8 = 8;
const HISTORY_READ_RETRY_MAX_BUSY: usize = HISTORY_READ_RETRY_LIMIT as usize + 1;

#[derive(Clone, Debug)]
struct HistoryReadBusy {
    attempt: u64,
    from_height: u64,
    started_ns: u64,
    finished_ns: u64,
    retry_started_ns: Option<u64>,
}

#[derive(Clone, Debug)]
struct HistoryReadRetry {
    deadline: Instant,
    deadline_ns: u64,
    retries_used: u8,
    busy: Vec<HistoryReadBusy>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum WalletStage {
    PrepareStarted,
    InputsAndWitnessesReady,
    NativeBuildReturned,
    LocalVerificationStarted,
    LocalVerificationComplete,
    JournalSyncStarted,
    JournalSyncComplete,
    PendingInputsInstalled,
    PrepareComplete,
}
impl WalletStage {
    const ALL: [Self; 9] = [
        Self::PrepareStarted,
        Self::InputsAndWitnessesReady,
        Self::NativeBuildReturned,
        Self::LocalVerificationStarted,
        Self::LocalVerificationComplete,
        Self::JournalSyncStarted,
        Self::JournalSyncComplete,
        Self::PendingInputsInstalled,
        Self::PrepareComplete,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::PrepareStarted => "wallet_prepare_started",
            Self::InputsAndWitnessesReady => "wallet_inputs_and_witnesses_ready",
            Self::NativeBuildReturned => "wallet_native_build_returned",
            Self::LocalVerificationStarted => "wallet_local_verification_started",
            Self::LocalVerificationComplete => "wallet_local_verification_complete",
            Self::JournalSyncStarted => "wallet_journal_sync_started",
            Self::JournalSyncComplete => "wallet_journal_sync_complete",
            Self::PendingInputsInstalled => "wallet_pending_inputs_installed",
            Self::PrepareComplete => "wallet_prepare_complete",
        }
    }
}

#[derive(Clone, Debug)]
pub struct WalletTimings {
    origin: Instant,
    offsets: [Option<Duration>; 9],
    pub(crate) native: NativeBuildTimings,
    tx: Option<Id>,
}
impl WalletTimings {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            offsets: [None; 9],
            native: NativeBuildTimings::new(origin),
            tx: None,
        }
    }
    pub fn offset(&self, stage: WalletStage) -> Option<Duration> {
        self.offsets[stage as usize]
    }
    pub fn native(&self) -> &NativeBuildTimings {
        &self.native
    }
    pub fn tx_id(&self) -> Option<&Id> {
        self.tx.as_ref()
    }
    pub fn stages(&self) -> impl Iterator<Item = (WalletStage, Option<Duration>)> + '_ {
        WalletStage::ALL
            .into_iter()
            .map(|stage| (stage, self.offset(stage)))
    }
    pub(crate) fn begin(&mut self) {
        *self = Self::new(self.origin);
        self.mark(WalletStage::PrepareStarted);
    }
    pub(crate) fn mark(&mut self, stage: WalletStage) {
        self.offsets[stage as usize] = Some(self.origin.elapsed());
    }
    pub(crate) fn set_tx(&mut self, tx: Id) {
        self.tx = Some(tx);
    }
    fn values(&self, values: &mut BTreeMap<&'static str, Option<u64>>) -> Result<()> {
        for (stage, offset) in self.stages() {
            values.insert(stage.name(), ns(offset)?);
        }
        for (stage, offset) in self.native.stages() {
            values.insert(stage.name(), ns(offset)?);
        }
        Ok(())
    }
    pub fn public_json(&self) -> Result<Value> {
        let mut values = BTreeMap::new();
        self.values(&mut values)?;
        Ok(
            json!({"schema": "cec-wallet-preparation-timings-v1", "clock": "shared-process-monotonic-offsets",
            "tx_id_hex": self.tx.map(hex::encode), "offsets_ns": values}),
        )
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(usize)]
pub enum CommandStage {
    Started,
    WalletOpenStarted,
    WalletOpenComplete,
    BootstrapStarted,
    BootstrapComplete,
    HistorySyncStarted,
    HistorySyncComplete,
    SubmitRequestStarted,
    SubmitRequestComplete,
    ReceiptFetchStarted,
    ReceiptFetchComplete,
    RecipientVerificationStarted,
    RecipientVerificationComplete,
    Finished,
}
impl CommandStage {
    const ALL: [Self; 14] = [
        Self::Started,
        Self::WalletOpenStarted,
        Self::WalletOpenComplete,
        Self::BootstrapStarted,
        Self::BootstrapComplete,
        Self::HistorySyncStarted,
        Self::HistorySyncComplete,
        Self::SubmitRequestStarted,
        Self::SubmitRequestComplete,
        Self::ReceiptFetchStarted,
        Self::ReceiptFetchComplete,
        Self::RecipientVerificationStarted,
        Self::RecipientVerificationComplete,
        Self::Finished,
    ];
    pub fn name(self) -> &'static str {
        match self {
            Self::Started => "command_started",
            Self::WalletOpenStarted => "wallet_open_started",
            Self::WalletOpenComplete => "wallet_open_complete",
            Self::BootstrapStarted => "bootstrap_started",
            Self::BootstrapComplete => "bootstrap_complete",
            Self::HistorySyncStarted => "verified_history_sync_started",
            Self::HistorySyncComplete => "verified_history_sync_complete",
            Self::SubmitRequestStarted => "submit_request_started",
            Self::SubmitRequestComplete => "submit_request_complete",
            Self::ReceiptFetchStarted => "receipt_fetch_started",
            Self::ReceiptFetchComplete => "receipt_fetch_complete",
            Self::RecipientVerificationStarted => "recipient_verification_started",
            Self::RecipientVerificationComplete => "recipient_verification_complete",
            Self::Finished => "command_finished",
        }
    }
}

/// A single CLI/library invocation. Construct several recorders with the same
/// origin for one in-process driver. `run_with_timings` resets one recorder for
/// reuse, retains partial stages on failure, and performs no telemetry IO.
#[derive(Clone, Debug)]
pub struct CommandTimings {
    origin: Instant,
    offsets: [Option<Duration>; 14],
    pub(crate) preparation: WalletTimings,
    tx: Option<Id>,
    command: Option<&'static str>,
    succeeded: Option<bool>,
    error_code: Option<String>,
    history_read_retry: Option<HistoryReadRetry>,
    benchmark_history_retry: bool,
}
impl CommandTimings {
    pub fn new(origin: Instant) -> Self {
        Self {
            origin,
            offsets: [None; 14],
            preparation: WalletTimings::new(origin),
            tx: None,
            command: None,
            succeeded: None,
            error_code: None,
            history_read_retry: None,
            benchmark_history_retry: false,
        }
    }
    pub fn offset(&self, stage: CommandStage) -> Option<Duration> {
        self.offsets[stage as usize]
    }
    pub fn preparation(&self) -> &WalletTimings {
        &self.preparation
    }
    pub fn tx_id(&self) -> Option<&Id> {
        self.tx.as_ref().or(self.preparation.tx_id())
    }
    pub fn succeeded(&self) -> Option<bool> {
        self.succeeded
    }
    pub(crate) fn begin(&mut self) {
        *self = Self::new(self.origin);
        self.mark(CommandStage::Started);
    }
    pub(crate) fn begin_with_history_read_retry(
        &mut self,
        deadline: Instant,
    ) -> std::result::Result<(), WalletError> {
        self.begin();
        self.enable_history_read_retry(deadline)
    }
    pub(crate) fn begin_benchmark(&mut self) {
        self.begin();
        self.benchmark_history_retry = true;
    }
    /// Start the benchmark's history-only deadline immediately before cache/
    /// network reads, excluding wallet unlock and verified genesis bootstrap.
    pub(crate) fn start_benchmark_history_retry(&mut self) -> Result<()> {
        if self.benchmark_history_retry {
            let deadline = Instant::now()
                .checked_add(Duration::from_secs(20))
                .ok_or(WalletError::Limit)?;
            self.enable_history_read_retry(deadline)?;
        }
        Ok(())
    }
    fn enable_history_read_retry(&mut self, deadline: Instant) -> Result<()> {
        let deadline_ns = u64::try_from(
            deadline
                .checked_duration_since(self.origin)
                .unwrap_or_default()
                .as_nanos(),
        )
        .map_err(|_| WalletError::Limit)?;
        self.history_read_retry = Some(HistoryReadRetry {
            deadline,
            deadline_ns,
            retries_used: 0,
            busy: Vec::new(),
        });
        Ok(())
    }
    pub(crate) fn history_read_retry_deadline(&self) -> Option<Instant> {
        self.history_read_retry.as_ref().map(|retry| retry.deadline)
    }
    pub(crate) fn history_read_retries_remaining(&self) -> Option<u8> {
        self.history_read_retry
            .as_ref()
            .map(|retry| HISTORY_READ_RETRY_LIMIT.saturating_sub(retry.retries_used))
    }
    pub(crate) fn record_history_read_busy(
        &mut self,
        from_height: u64,
        started: Instant,
        finished: Instant,
        retry_started: Option<Instant>,
    ) -> std::result::Result<(), WalletError> {
        let relative_ns = |at: Instant| {
            u64::try_from(
                at.checked_duration_since(self.origin)
                    .unwrap_or_default()
                    .as_nanos(),
            )
            .map_err(|_| WalletError::Limit)
        };
        let started_ns = relative_ns(started)?;
        let finished_ns = relative_ns(finished)?;
        let retry_started_ns = retry_started.map(relative_ns).transpose()?;
        let retry = self.history_read_retry.as_mut().ok_or(WalletError::Limit)?;
        if retry.busy.len() >= HISTORY_READ_RETRY_MAX_BUSY
            || retry_started.is_some() && retry.retries_used >= HISTORY_READ_RETRY_LIMIT
        {
            return Err(WalletError::Limit);
        }
        let attempt = u64::try_from(retry.busy.len() + 1).map_err(|_| WalletError::Limit)?;
        retry.busy.push(HistoryReadBusy {
            attempt,
            from_height,
            started_ns,
            finished_ns,
            retry_started_ns,
        });
        if retry_started.is_some() {
            retry.retries_used += 1;
        }
        Ok(())
    }
    pub(crate) fn command(&mut self, value: &str) {
        self.command = Some(match value {
            "send" => "send",
            "retry" => "retry",
            "receive" => "receive",
            "scan" => "scan",
            "status" => "status",
            "address" => "address",
            "create" => "create",
            "export" => "export",
            "restore" => "restore",
            _ => "invalid",
        });
    }
    pub(crate) fn mark(&mut self, stage: CommandStage) {
        self.offsets[stage as usize] = Some(self.origin.elapsed());
    }
    pub(crate) fn set_tx(&mut self, tx: Id) {
        self.tx = Some(tx);
    }
    pub(crate) fn finish(&mut self, succeeded: bool, error_code: Option<String>) {
        self.succeeded = Some(succeeded);
        self.error_code = error_code;
        self.mark(CommandStage::Finished);
    }
    /// Translate existing caller-owned offsets into host CLOCK_MONOTONIC.
    /// The reference clock pair is captured at process entry; reached native
    /// stages remain available on failure. Missing stages emit no fabricated zero.
    pub(crate) fn bench_events(&self, origin_ns: u64) -> Result<()> {
        for stage in CommandStage::ALL {
            if stage == CommandStage::Finished {
                continue;
            }
            if let Some(offset) = ns(self.offset(stage))? {
                crate::bench_events::observed(
                    stage.name(),
                    origin_ns.checked_add(offset).ok_or(WalletError::Limit)?,
                );
            }
        }
        for (stage, offset) in self.preparation.stages() {
            if let Some(offset) = ns(offset)? {
                crate::bench_events::observed(
                    stage.name(),
                    origin_ns.checked_add(offset).ok_or(WalletError::Limit)?,
                );
            }
        }
        for (stage, offset) in self.preparation.native.stages() {
            if let Some(offset) = ns(offset)? {
                crate::bench_events::observed(
                    stage.name(),
                    origin_ns.checked_add(offset).ok_or(WalletError::Limit)?,
                );
            }
        }
        if let Some(retry) = &self.history_read_retry {
            crate::bench_events::history_retry_configuration(
                origin_ns
                    .checked_add(retry.deadline_ns)
                    .ok_or(WalletError::Limit)?,
                self.benchmark_history_retry,
            );
            for row in &retry.busy {
                crate::bench_events::history_busy(
                    origin_ns
                        .checked_add(row.started_ns)
                        .ok_or(WalletError::Limit)?,
                    origin_ns
                        .checked_add(row.finished_ns)
                        .ok_or(WalletError::Limit)?,
                    row.retry_started_ns
                        .map(|at| origin_ns.checked_add(at).ok_or(WalletError::Limit))
                        .transpose()?,
                    row.attempt,
                );
            }
        }
        Ok(())
    }
    pub fn public_json(&self) -> Result<Value> {
        let mut values = BTreeMap::new();
        for stage in CommandStage::ALL {
            values.insert(stage.name(), ns(self.offset(stage))?);
        }
        self.preparation.values(&mut values)?;
        if let Some(retry) = &self.history_read_retry {
            let busy = retry
                .busy
                .iter()
                .map(|row| {
                    json!({
                        "attempt": row.attempt,
                        "from_height": row.from_height,
                        "started_ns": row.started_ns,
                        "finished_ns": row.finished_ns,
                        "retry_started_ns": row.retry_started_ns,
                        "code": "BUSY"
                    })
                })
                .collect::<Vec<_>>();
            Ok(json!({
                "schema": "cec-wallet-command-timings-v2",
                "clock": "shared-process-monotonic-offsets",
                "command": self.command,
                "succeeded": self.succeeded,
                "error_code": self.error_code,
                "tx_id_hex": self.tx_id().map(hex::encode),
                "offsets_ns": values,
                "history_read_retry": {
                    "schema": "cec-wallet-history-read-retry-v1",
                    "request": "stream_checkpoints",
                    "page_limit": 1,
                    "deadline_ns": retry.deadline_ns,
                    "retry_limit": HISTORY_READ_RETRY_LIMIT,
                    "busy": busy
                }
            }))
        } else {
            Ok(json!({
                "schema": "cec-wallet-command-timings-v1",
                "clock": "shared-process-monotonic-offsets",
                "command": self.command,
                "succeeded": self.succeeded,
                "error_code": self.error_code,
                "tx_id_hex": self.tx_id().map(hex::encode),
                "offsets_ns": values
            }))
        }
    }
}

fn ns(offset: Option<Duration>) -> Result<Option<u64>> {
    offset
        .map(|v| u64::try_from(v.as_nanos()).map_err(|_| WalletError::Limit))
        .transpose()
}
pub(crate) fn wallet_mark(timings: &mut Option<&mut WalletTimings>, stage: WalletStage) {
    if let Some(timings) = timings {
        timings.mark(stage);
    }
}
pub(crate) fn command_mark(timings: &mut Option<&mut CommandTimings>, stage: CommandStage) {
    if let Some(timings) = timings {
        timings.mark(stage);
    }
}
