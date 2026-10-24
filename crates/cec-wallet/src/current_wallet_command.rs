//! In-process development composition over the same current indexed wallet.
//! This is not a second disk format or an owner daemon: callers retain the sole
//! writer for each bounded invocation. Production operator commands use IPC.
use crate::{
    CommandStage, CommandTimings, CurrentWallet, PaymentRequest, Submission, WalletError,
    cli::{self, CliError, Outcome},
    runtime_history::{self, HistoryConfig, HistoryError},
    secret_store,
};
use cec_api::{ArtifactKind, Code, Request};
use serde::Deserialize;
use serde_json::json;
use std::{
    path::Path,
    sync::{Arc, atomic::AtomicBool},
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};
type Result<T> = std::result::Result<T, CliError>;

pub fn run_with_timings(args: &[String], timings: &mut CommandTimings) -> Result<Outcome> {
    execute(args, timings, Instant::now() + Duration::from_secs(1800))
}
/// Explicit absolute bound on current public-history reads and replay. The
/// current runtime history implementation supplies its own bounded Busy policy;
/// this entry does not claim the retired CLI's per-attempt timing schema.
pub fn run_with_timings_history_retry(
    args: &[String],
    timings: &mut CommandTimings,
    deadline: Instant,
) -> Result<Outcome> {
    if !args
        .first()
        .is_some_and(|v| matches!(v.as_str(), "send" | "scan"))
    {
        timings.begin();
        timings.finish(false, Some(CliError::Command.to_string()));
        return Err(CliError::Command);
    }
    execute(args, timings, deadline)
}
fn execute(args: &[String], timings: &mut CommandTimings, deadline: Instant) -> Result<Outcome> {
    timings.begin();
    let result = configured(args, timings, deadline);
    let error = match &result {
        Err(error) => Some(error.to_string()),
        Ok(outcome) => outcome
            .value
            .get("code")
            .and_then(serde_json::Value::as_str)
            .map(str::to_owned),
    };
    timings.finish(result.as_ref().is_ok_and(|v| v.exit_code == 0), error);
    result
}
fn history_error(failure: runtime_history::HistoryFailure) -> CliError {
    if matches!(
        failure.error,
        HistoryError::ApiRefused | HistoryError::Unavailable
    ) {
        if let Some(code) = failure
            .work
            .last_api_error_code
            .or(failure.work.last_transport_error_code)
            .and_then(|value| Code::try_from(value).ok())
        {
            return CliError::Api(code);
        }
    }
    match failure.error {
        HistoryError::ApiBusy => CliError::Api(Code::Busy),
        HistoryError::Unavailable => CliError::Api(Code::Unavailable),
        HistoryError::Deadline | HistoryError::Cancelled => CliError::HistorySyncDeadline,
        HistoryError::Io => CliError::Io,
        _ => CliError::History,
    }
}
fn synchronize(wallet: &mut CurrentWallet, offline: Option<u64>, deadline: Instant) -> Result<u64> {
    if Instant::now() >= deadline {
        return Err(CliError::HistorySyncDeadline);
    }
    let height = if let Some(height) = offline {
        height
    } else {
        // CurrentWallet::open has checked the selected store's transport pin.
        let selected = wallet
            .config
            .admitted_network
            .get()
            .ok_or(CliError::Configuration)?
            .clone();
        runtime_history::download_snapshot(
            &HistoryConfig {
                address: wallet.config.api_address,
                private_network: selected,
                cache: wallet.config.history_cache.clone(),
                request_timeout: Duration::from_secs(90),
            },
            wallet.view.height(),
            Arc::new(AtomicBool::new(false)),
            deadline,
        )
        .map_err(history_error)?
    };
    let _cache = cli::CacheLock::open(&wallet.config)?;
    wallet.advance_to_until(&wallet.genesis.crypto(), height, None, deadline)?;
    if Instant::now() >= deadline {
        return Err(CliError::HistorySyncDeadline);
    }
    Ok(height)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRequest {
    address: String,
    amount: u64,
}
impl Drop for LocalRequest {
    fn drop(&mut self) {
        self.address.zeroize();
        self.amount.zeroize();
    }
}
fn configured(args: &[String], timings: &mut CommandTimings, deadline: Instant) -> Result<Outcome> {
    let (command, rest) = args.split_first().ok_or(CliError::Command)?;
    if !matches!(
        command.as_str(),
        "send" | "scan" | "status" | "receive" | "retry" | "address"
    ) {
        return Err(CliError::Command);
    }
    timings.command(command);
    let mut options = cli::parse_options(rest)?;
    let config = Path::new(cli::take(&mut options, "--config")?);
    let request = if matches!(command.as_str(), "send" | "receive") {
        let path = Path::new(cli::take(&mut options, "--request")?);
        let bytes = Zeroizing::new(secret_store::read_private(path, 1024)?);
        Some(serde_json::from_slice::<LocalRequest>(&bytes).map_err(|_| CliError::Command)?)
    } else {
        None
    };
    let tx = if matches!(command.as_str(), "receive" | "retry") {
        Some(cec_api::id(cli::take(&mut options, "--tx-id")?)?)
    } else {
        None
    };
    let offline = if matches!(command.as_str(), "scan" | "status") {
        options
            .remove("--offline-height")
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| CliError::Command)?
    } else {
        None
    };
    cli::done(&options)?;
    // The current constructor authenticates genesis and opens the selected
    // store as one operation. Both inclusive spans bracket that actual call;
    // they are overlapping observations, not separately measured substeps.
    timings.mark(CommandStage::WalletOpenStarted);
    timings.mark(CommandStage::BootstrapStarted);
    let mut wallet = CurrentWallet::open(config)?;
    timings.mark(CommandStage::BootstrapComplete);
    timings.mark(CommandStage::WalletOpenComplete);
    if command == "address" {
        return Ok(cli::success(json!({"address":wallet.receiver()?})));
    }
    let request = request
        .map(|r| {
            PaymentRequest::from_address(
                &r.address,
                &wallet.genesis.ledger().context().network,
                r.amount,
            )
        })
        .transpose()?;
    timings.mark(CommandStage::HistorySyncStarted);
    let height = synchronize(&mut wallet, offline, deadline)?;
    timings.mark(CommandStage::HistorySyncComplete);
    let crypto = wallet.genesis.crypto();
    match command.as_str() {
        "scan" => Ok(cli::success(
            json!({"state":"INDEPENDENT_SCAN_COMPLETE","height":height}),
        )),
        "status" => {
            let balances = wallet.balances()?;
            Ok(cli::success(json!({"height":height,"balances_atomic": {
                "SPENDABLE":balances.spendable.to_string(),
                "FINAL_NOT_YET_SPENDABLE":balances.final_not_yet_spendable.to_string(),
                "PENDING":balances.pending.to_string(),"GUARDED_SEED_RECOVERY":balances.guarded.to_string()},
                "pending_tx_ids":wallet.pending_ids()?.into_iter().map(hex::encode).collect::<Vec<_>>()})))
        }
        "send" => {
            let submission = wallet.prepare_payment_with_timings(
                &crypto,
                &request.ok_or(CliError::Command)?,
                &mut timings.preparation,
            )?;
            Ok(submit(&wallet, submission, timings))
        }
        "retry" => {
            let submission = wallet.retry(&tx.ok_or(CliError::Command)?)?;
            Ok(submit(&wallet, submission, timings))
        }
        "receive" => {
            let tx = tx.ok_or(CliError::Command)?;
            let request = request.as_ref().ok_or(CliError::Command)?;
            let control =
                wallet.genesis.ledger().descriptor().mode() == cec_ledger::Mode::BftControl;
            if control {
                timings.mark(CommandStage::RecipientVerificationStarted);
                wallet.receive_checkpointed(&tx, request)?;
            } else {
                timings.mark(CommandStage::ReceiptFetchStarted);
                let value = wallet.config.request(&Request::GetArtifact {
                    tx_id_hex: hex::encode(tx),
                    kind: ArtifactKind::Receipt,
                })?;
                timings.mark(CommandStage::ReceiptFetchComplete);
                if value["tx_id_hex"].as_str() != Some(&hex::encode(tx))
                    || value["kind"] != "receipt"
                {
                    return Err(CliError::Evidence);
                }
                let raw = cec_api::decode(
                    value["artifact_b64"].as_str().ok_or(CliError::Evidence)?,
                    wallet
                        .genesis
                        .ledger()
                        .descriptor()
                        .limits()
                        .max_frame_bytes,
                )?;
                timings.mark(CommandStage::RecipientVerificationStarted);
                if wallet.receive_final(&crypto, &raw, Some(request))? != tx {
                    return Err(CliError::Evidence);
                }
            }
            timings.mark(CommandStage::RecipientVerificationComplete);
            timings.set_tx(tx);
            let included = wallet
                .view
                .applied(&tx)
                .map_err(|_| WalletError::History)?
                .is_some();
            Ok(cli::success(json!({"tx_id_hex":hex::encode(tx),
                "state":if included {"CHECKPOINTED"} else {"FINAL_NOT_YET_SPENDABLE"},
                "checkpoint_height_verified":height,"receipt_independently_verified":!control,
                "received_spendable":wallet.received_spendability(&tx, request)?})))
        }
        _ => Err(CliError::Command),
    }
}
fn submit(wallet: &CurrentWallet, submission: Submission, timings: &mut CommandTimings) -> Outcome {
    timings.set_tx(*submission.tx_id());
    let tx = hex::encode(submission.tx_id());
    timings.mark(CommandStage::SubmitRequestStarted);
    let response = wallet.config.request(&Request::SubmitPayment {
        payment_b64: cec_api::encode(submission.bytes()),
    });
    timings.mark(CommandStage::SubmitRequestComplete);
    let (admitted, code) = match response {
        Ok(value)
            if value["tx_id_hex"].as_str() == Some(&tx)
                && matches!(
                    value["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                ) =>
        {
            (true, None)
        }
        Ok(_) => (false, Some(CliError::Evidence.to_string())),
        Err(error) => (false, Some(error.to_string())),
    };
    Outcome {
        value: json!({"tx_id_hex":tx,"state":"PENDING_UNKNOWN","admission_reported":admitted,
        "code":code,"retry_exact_bytes":true}),
        exit_code: u8::from(!admitted),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn private_request_remains_strict_and_integer_only() {
        for raw in [
            r#"{"address":"unused","amount":1,"seed":"forbidden"}"#,
            r#"{"address":"unused","amount":1,"amount":2}"#,
            r#"{"address":"unused","amount":1.0}"#,
        ] {
            assert!(serde_json::from_str::<LocalRequest>(raw).is_err());
        }
    }
    #[test]
    fn partial_failure_trace_never_contains_private_arguments() {
        let canary = "PUBLIC_SYNTHETIC_PRIVATE_ARGUMENT_CANARY";
        let args = [canary, "--request", canary].map(str::to_owned);
        let mut trace = CommandTimings::new(Instant::now());
        assert!(matches!(
            run_with_timings(&args, &mut trace),
            Err(CliError::Command)
        ));
        assert_eq!(trace.succeeded(), Some(false));
        let value = trace.public_json().unwrap();
        assert!(!serde_json::to_string(&value).unwrap().contains(canary));
        assert!(value["offsets_ns"]["submit_request_started"].is_null());
        assert!(value["offsets_ns"]["native_proof_complete"].is_null());
    }
}
