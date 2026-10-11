//! Secret-safe local CLI consumer. Files containing private agreement/salt or
//! output material must have owner-only permissions. stdout carries IDs only.
use crate::{
    Wallet,
    cli::{self, CliError, Config, Outcome},
    secret_store,
    swap::EscrowPreparation,
};
use cec_api::Request;
use cec_core::Id;
use serde::Deserialize;
use serde_json::json;
use std::{
    collections::BTreeMap, fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path,
};
use zeroize::Zeroizing;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativePreparation {
    intent: Id,
    quote: cec_swap_core::terms::SignedAgreement,
    salt: cec_swap_core::Secret,
    activation_cutoff: u64,
    minimum_remaining: u64,
}
fn private_output(path: &Path, bytes: &[u8]) -> Result<(), CliError> {
    let mut f = OpenOptions::new()
        .create_new(true)
        .write(true)
        .mode(0o600)
        .open(path)
        .map_err(|_| CliError::Io)?;
    f.write_all(bytes).map_err(|_| CliError::Io)?;
    f.sync_all().map_err(|_| CliError::Io)?;
    std::fs::File::open(path.parent().ok_or(CliError::Command)?)
        .and_then(|p| p.sync_all())
        .map_err(|_| CliError::Io)
}
pub(crate) fn run(args: &[String]) -> Result<Outcome, CliError> {
    if args.first().is_some_and(|arg| arg == "quote") {
        let mut translated = args[1..].to_vec();
        let first = translated.first_mut().ok_or(CliError::Command)?;
        *first = format!("quote-{first}");
        return run(&translated);
    }
    let (action, rest) = args.split_first().ok_or(CliError::Command)?;
    let mut options = cli::parse_options(rest)?;
    if options.contains_key("--engine") {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct EngineConfig {
            journal_dir: std::path::PathBuf,
            keyring_dir: std::path::PathBuf,
            policy: cec_swap_core::engine::LocalPolicy,
        }
        let file = Path::new(cli::take(&mut options, "--engine")?);
        let raw = Zeroizing::new(secret_store::read_private(file, 64 * 1024)?);
        let cfg: EngineConfig =
            serde_json::from_slice(&raw).map_err(|_| CliError::Configuration)?;
        if !cfg.journal_dir.is_absolute() || !cfg.keyring_dir.is_absolute() {
            return Err(CliError::Configuration);
        }
        let output = options.remove("--output").map(Path::new);
        let swap = options.remove("--swap-id").map(cec_api::id).transpose()?;
        let archive = options.remove("--archive").map(Path::new);
        let source = options.remove("--source-keyring").map(Path::new);
        cli::done(&options)?;
        let map = CliError::Swap;
        let engine = if action == "engine-create" {
            cec_swap_core::engine::SwapEngine::create(
                &cfg.journal_dir,
                &cfg.keyring_dir,
                cfg.policy,
            )
            .map_err(map)?
        } else if action == "import-recovery" {
            cec_swap_core::engine::SwapEngine::import_recovery(
                &cfg.journal_dir,
                &cfg.keyring_dir,
                source.ok_or(CliError::Command)?,
                archive.ok_or(CliError::Command)?,
                cfg.policy,
            )
            .map_err(map)?
        } else {
            cec_swap_core::engine::SwapEngine::open(&cfg.journal_dir, &cfg.keyring_dir, cfg.policy)
                .map_err(map)?
        };
        let value = match action.as_str() {
            "engine-create" => {
                json!({"state":"ENCRYPTED_SWAP_ENGINE_CREATED","version":engine.version()})
            }
            "import-recovery" => {
                json!({"state":"SWAP_ENGINE_RESTORED_RECONCILIATION_REQUIRED","version":engine.version()})
            }
            "list" => json!({"schema":"cec-swap-cli-v1","swaps":engine.list().map_err(map)?}),
            "status" => {
                serde_json::to_value(engine.status(swap.ok_or(CliError::Command)?).map_err(map)?)
                    .map_err(|_| CliError::Evidence)?
            }
            "export-recovery" => {
                engine
                    .export_recovery(output.ok_or(CliError::Command)?)
                    .map_err(map)?;
                json!({"state":"ENCRYPTED_SWAP_RECOVERY_WRITTEN","version":engine.version()})
            }
            _ => return Err(CliError::Command),
        };
        return Ok(cli::success(value));
    }
    if action == "capabilities" {
        cli::done(&options)?;
        return Ok(cli::success(
            json!({"schema":"cec-swap-cli-v1","native_suite":1,
            "production_enabled":false,"secret_arguments":false,
            "native_commands":["prepare","inspect","seal","accept","status","list","watch","resume","refund"],
            "pair_funding":"shared SwapConsumer with engine FundingPermit; cec-swap-lab fund-cec/fund-external",
            "recovery":"complete encrypted wallet journal AND separate swap-engine archive + both keyrings"}),
        ));
    }
    if action == "quote-create" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct SigningRequest {
            terms: cec_swap_core::terms::Agreement,
            cec_key: cec_swap_core::Secret,
            external_key: cec_swap_core::Secret,
        }
        let request = Path::new(cli::take(&mut options, "--request")?);
        let output = Path::new(cli::take(&mut options, "--output")?);
        cli::done(&options)?;
        let raw = Zeroizing::new(secret_store::read_private(request, 32 * 1024)?);
        let r: SigningRequest = serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
        let quote = cec_swap_core::terms::SignedAgreement::sign_from_private_bytes(
            r.terms,
            r.cec_key.as_bytes(),
            r.external_key.as_bytes(),
        )?;
        let id = quote.verify()?;
        private_output(
            output,
            &serde_json::to_vec(&quote).map_err(|_| CliError::Evidence)?,
        )?;
        return Ok(cli::success(
            json!({"state":"SIGNED_WHOLE_ORDER_WRITTEN","agreement_id":hex::encode(id)}),
        ));
    }
    if matches!(action.as_str(), "quote-inspect" | "quote-import") {
        let input = Path::new(cli::take(&mut options, "--request")?);
        let output = options.remove("--output").map(Path::new);
        cli::done(&options)?;
        let raw = Zeroizing::new(secret_store::read_private(input, 16 * 1024)?);
        let quote = cec_swap_core::terms::SignedAgreement::from_json(&raw)?;
        let digest = quote.verify()?;
        if let Some(output) = output {
            private_output(
                output,
                &serde_json::to_vec(&quote).map_err(|_| CliError::Evidence)?,
            )?;
        }
        return Ok(cli::success(
            json!({"schema":"cec-swap-cli-v1","state":"SIGNED_WHOLE_ORDER_VERIFIED","agreement_id":hex::encode(digest)}),
        ));
    }
    let config = Config::read(Path::new(cli::take(&mut options, "--config")?))?;
    let request = options.remove("--request").map(Path::new);
    let output = options.remove("--output").map(Path::new);
    let lock_id = options.remove("--lock-id").map(cec_api::id).transpose()?;
    let lock_file = options.remove("--lock-file").map(Path::new);
    let intent = options.remove("--intent-id").map(cec_api::id).transpose()?;
    cli::done(&options)?;
    let genesis = config.bootstrap()?;
    let mut wallet = Wallet::open(&config.wallet_dir, &config.keyring_dir)?;
    wallet.check_network(genesis.ledger())?;
    cli::synchronize(&mut wallet, &config, &genesis, None, None)?;
    let crypto = genesis.crypto();
    match action.as_str() {
        "prepare" => {
            let raw = Zeroizing::new(secret_store::read_private(
                request.ok_or(CliError::Command)?,
                32 * 1024,
            )?);
            let r: NativePreparation =
                serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
            match wallet.prepare_signed_escrow(
                &crypto,
                r.intent,
                &r.quote,
                &r.salt,
                r.activation_cutoff,
                r.minimum_remaining,
            )? {
                EscrowPreparation::SelfPreparation(payment) => {
                    Ok(cli::submit(&config, payment, None))
                }
                EscrowPreparation::Ready(lock) => {
                    if let Some(path) = output {
                        private_output(path, lock.bytes())?;
                    }
                    Ok(cli::success(
                        json!({"schema":"cec-swap-cli-v1","state":"FROZEN_ESCROW_DURABLE","lock_id":hex::encode(lock.lock_id()),"intent_id":hex::encode(r.intent)}),
                    ))
                }
            }
        }
        "seal" => {
            let lock = wallet.escrow_outbox(intent.ok_or(CliError::Command)?)?;
            let value = config.request(&Request::SubmitSwapSeal {
                lock_b64: cec_api::encode(lock.bytes()),
            })?;
            Ok(cli::success(
                json!({"state":"SEAL_SUBMITTED","lock_id":hex::encode(lock.lock_id()),"submission":value}),
            ))
        }
        "fund" => {
            // Pair funding requires the shared engine's fresh two-chain
            // observation and opaque expiring permit. A single native record
            // cannot authorize this irreversible boundary.
            Err(CliError::Swap(cec_swap_core::Error::State))
        }
        "accept" | "inspect" => {
            #[derive(Deserialize)]
            #[serde(deny_unknown_fields)]
            struct Inspection {
                address: String,
                amount: u64,
                branch: String,
            }
            let raw = Zeroizing::new(secret_store::read_private(
                request.ok_or(CliError::Command)?,
                2048,
            )?);
            let expected: Inspection =
                serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
            let id = lock_id.ok_or(CliError::Command)?;
            let r = wallet
                .ledger
                .as_ref()
                .ok_or(CliError::History)?
                .swap_record(&id);
            let bytes = if let Some(path) = lock_file {
                secret_store::read_private(path, cec_crypto::swap::SWAP_LOCK_BYTES)?
            } else {
                r.ok_or(CliError::Evidence)?.lock.clone()
            };
            let payout = crate::PaymentRequest::from_address(
                &expected.address,
                &genesis.ledger().context().network,
                expected.amount,
            )?;
            let branch = match expected.branch.as_str() {
                "claim" => cec_crypto::swap::SwapBranch::Claim,
                "refund" => cec_crypto::swap::SwapBranch::Refund,
                _ => return Err(CliError::Command),
            };
            let verified = wallet.inspect_escrow_output(&crypto, &bytes, branch, &payout)?;
            if *verified.lock_id() != id {
                return Err(CliError::Evidence);
            }
            if action == "accept" {
                wallet.finalized_escrow(&crypto, id)?;
            }
            if let Some(path) = output {
                private_output(path, &bytes)?;
            }
            Ok(cli::success(
                json!({"state":"EXACT_PRIVATE_PAYOUT_VERIFIED","lock_id":hex::encode(id),"funding_finalized":r.is_some_and(|r|matches!(r.status,cec_ledger::SwapStatus::Active|cec_ledger::SwapStatus::Claimed|cec_ledger::SwapStatus::Refunded))}),
            ))
        }
        "refund" => {
            let id = lock_id.ok_or(CliError::Command)?;
            wallet.escrow_refund_entry(&crypto, id)?;
            let value = config.request(&Request::RefundSwap {
                lock_id_hex: hex::encode(id),
            })?;
            Ok(cli::success(
                json!({"state":"REFUND_SUBMITTED","submission":value}),
            ))
        }
        "list" | "status" | "watch" | "resume" => {
            let ledger = wallet.ledger.as_ref().ok_or(CliError::History)?;
            let entries:Vec<_>=ledger.swap_records().values().filter(|r|lock_id.is_none_or(|id|r.lock_id==id)).map(|r|json!({"lock_id":hex::encode(r.lock_id),"seal_id":hex::encode(r.seal_id),"state":format!("{:?}",r.status),"height":ledger.height()})).collect();
            Ok(cli::success(
                json!({"schema":"cec-swap-cli-v1","independent_replay":true,"observation_persisted":true,"height":ledger.height(),"escrows":entries}),
            ))
        }
        _ => Err(CliError::Command),
    }
}
