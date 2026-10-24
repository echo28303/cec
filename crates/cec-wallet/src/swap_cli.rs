//! Secret-safe local CLI consumer. Files containing private agreement/salt or
//! output material must have owner-only permissions. stdout carries IDs only.
use crate::{
    cli::{self, CliError, Outcome},
    secret_store,
};
use serde::Deserialize;
use serde_json::json;
use std::{fs::OpenOptions, io::Write, os::unix::fs::OpenOptionsExt, path::Path};
use zeroize::Zeroizing;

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
    if args.first().is_some_and(|arg| arg == "runtime-command") {
        return cli::run(args);
    }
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
            "native_commands":["swap_prepare","swap_prepared","swap_native"],
            "native_entry":"swap runtime-command; typed owner IPC with retained exact requests",
            "pair_funding":"shared SwapConsumer with engine FundingPermit; cec-swap-lab fund-cec/fund-external",
            "recovery":"complete current wallet archive AND separate swap-engine archive + both keyrings"}),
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
    // Native prepare/inspect/fund/claim/refund and retained recovery use the
    // current single-writer typed actor interface. The swap engine remains the
    // authority for funding/exposure permits; no direct wallet bypass remains.
    Err(CliError::Command)
}
