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
    pub fn public_json(&self) -> Result<Value> {
        let mut values = BTreeMap::new();
        for stage in CommandStage::ALL {
            values.insert(stage.name(), ns(self.offset(stage))?);
        }
        self.preparation.values(&mut values)?;
        Ok(
            json!({"schema": "cec-wallet-command-timings-v1", "clock": "shared-process-monotonic-offsets",
            "command": self.command, "succeeded": self.succeeded, "error_code": self.error_code,
            "tx_id_hex": self.tx_id().map(hex::encode), "offsets_ns": values}),
        )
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
