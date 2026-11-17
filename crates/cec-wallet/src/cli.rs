//! Current owner command client and bounded DPoS development entry points.
use crate::WalletError;
use cec_api::Code;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    net::SocketAddr,
    path::{Path, PathBuf},
    process::ExitCode,
};
#[derive(Debug, thiserror::Error)]
pub enum CliError {
    #[error("INVALID_WALLET_COMMAND")]
    Command,
    #[error("INVALID_WALLET_CONFIGURATION")]
    Configuration,
    #[error("INVALID_TRUSTED_GENESIS_OR_PROFILE")]
    Bootstrap,
    #[error("INVALID_SIGNED_CHECKPOINT_HISTORY")]
    History,
    #[error("INVALID_REMOTE_EVIDENCE")]
    Evidence,
    #[cfg(feature = "pndr-local-network-candidate")]
    #[error("{0}")]
    DposFixture(String),
    #[error("LOCAL_WALLET_RESOURCE_LIMIT")]
    Limit,
    #[error("WALLET_IO_ERROR")]
    Io,
    #[error("HISTORY_SYNC_DEADLINE_REACHED")]
    HistorySyncDeadline,
    #[error(transparent)]
    Api(#[from] Code),
    #[error(transparent)]
    Swap(#[from] cec_swap_core::Error),
    #[error(transparent)]
    Wallet(#[from] WalletError),
    #[error(transparent)]
    RuntimeClient(#[from] crate::runtime_client::ClientError),
}
type Result<T> = std::result::Result<T, CliError>;
/// Already authenticated current-owner paths. This is internal composition
/// data from the original owner opener, never a predecessor wallet loader.
pub(crate) struct Config {
    pub(crate) wallet_dir: PathBuf,
    pub(crate) api_address: SocketAddr,
    pub(crate) native_observer: PathBuf,
    pub(crate) engine_genesis_file: PathBuf,
    pub(crate) history_cache: PathBuf,
    pub(crate) public_pages_v2: Option<PathBuf>,
}
pub struct Outcome {
    pub value: Value,
    pub exit_code: u8,
}
pub(crate) fn success(value: Value) -> Outcome {
    Outcome {
        value,
        exit_code: 0,
    }
}

pub(crate) fn parse_options(args: &[String]) -> Result<BTreeMap<&str, &str>> {
    if !args.len().is_multiple_of(2) {
        return Err(CliError::Command);
    }
    let mut values = BTreeMap::new();
    for pair in args.as_chunks::<2>().0 {
        if !pair[0].starts_with("--")
            || pair[1].starts_with("--")
            || values.insert(pair[0].as_str(), pair[1].as_str()).is_some()
        {
            return Err(CliError::Command);
        }
    }
    Ok(values)
}

pub(crate) fn take<'a>(values: &mut BTreeMap<&str, &'a str>, key: &str) -> Result<&'a str> {
    values.remove(key).ok_or(CliError::Command)
}
pub(crate) fn done(values: &BTreeMap<&str, &str>) -> Result<()> {
    if values.is_empty() {
        Ok(())
    } else {
        Err(CliError::Command)
    }
}

#[cfg(feature = "pndr-local-network-candidate")]
fn dpos_fixture_error(code: String) -> CliError {
    // Only bounded fixed stage codes may cross the private fixture CLI boundary.
    if code.starts_with("DPOS_")
        && code.len() <= 96
        && code
            .bytes()
            .all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
    {
        CliError::DposFixture(code)
    } else {
        CliError::Evidence
    }
}

#[cfg(feature = "pndr-send-candidate")]
fn disclosure_selector(
    options: &mut BTreeMap<&str, &str>,
) -> Result<crate::pndr_disclosure::DisclosureSelector> {
    use crate::pndr_disclosure::DisclosureSelector;
    let source = take(options, "--source")?;
    let id = take(options, "--id")?;
    let index = take(options, "--output-index")?;
    let output_index = index.parse::<u16>().map_err(|_| CliError::Command)?;
    if output_index.to_string() != index || id != id.to_ascii_lowercase() {
        return Err(CliError::Command);
    }
    let include_change = match options.remove("--include-change") {
        None | Some("false") => false,
        Some("true") => true,
        _ => return Err(CliError::Command),
    };
    let bytes = hex::decode(id).map_err(|_| CliError::Command)?;
    let selector = match source {
        "outgoing" => DisclosureSelector::Outgoing {
            workflow_id: bytes.try_into().map_err(|_| CliError::Command)?,
            output_index,
            include_change,
        },
        "incoming" => DisclosureSelector::Incoming {
            transaction_id: bytes.try_into().map_err(|_| CliError::Command)?,
            output_index,
            include_change,
        },
        _ => return Err(CliError::Command),
    };
    if !selector.valid() {
        return Err(CliError::Command);
    }
    Ok(selector)
}

#[cfg(feature = "pndr-send-candidate")]
fn snapshot_request(
    options: &mut BTreeMap<&str, &str>,
) -> Result<crate::pndr_snapshot::SnapshotRequest> {
    use crate::pndr_snapshot::{SnapshotMode, SnapshotRequest};
    let raw = take(options, "--selectors")?;
    let mut selectors = Vec::new();
    for item in raw.split(',') {
        let fields: Vec<_> = item.split(':').collect();
        if fields.len() != 4 || selectors.len() == cec_disclosure::snapshot::MAX_ROWS {
            return Err(CliError::Command);
        }
        let id = fields[1];
        let output_index = fields[2].parse().map_err(|_| CliError::Command)?;
        let include_change = match fields[3] {
            "true" => true,
            "false" => false,
            _ => return Err(CliError::Command),
        };
        selectors.push(match fields[0] {
            "incoming" => crate::pndr_disclosure::DisclosureSelector::Incoming {
                transaction_id: control_hex(id)?,
                output_index,
                include_change,
            },
            "outgoing" => crate::pndr_disclosure::DisclosureSelector::Outgoing {
                workflow_id: {
                    if id.len() != 32 || id != id.to_ascii_lowercase() {
                        return Err(CliError::Command);
                    }
                    hex::decode(id)
                        .map_err(|_| CliError::Command)?
                        .try_into()
                        .map_err(|_| CliError::Command)?
                },
                output_index,
                include_change,
            },
            _ => return Err(CliError::Command),
        });
    }
    let mut assets = take(options, "--assets")?
        .split(',')
        .map(control_hex)
        .collect::<Result<Vec<_>>>()?;
    assets.sort();
    let mode = match take(options, "--mode")? {
        "receipt-only" => SnapshotMode::ReceiptOnly,
        "control-only" => SnapshotMode::ControlOnly,
        "nullifier" => SnapshotMode::Nullifier,
        _ => return Err(CliError::Command),
    };
    let challenge = options.remove("--challenge").map(control_hex).transpose()?;
    let owner_asserted = match options.remove("--coverage").unwrap_or("selected-records") {
        "selected-records" => false,
        "owner-asserted-snapshot" => true,
        _ => return Err(CliError::Command),
    };
    let r = SnapshotRequest {
        selectors,
        assets,
        creation_start: take(options, "--creation-start")?
            .parse()
            .map_err(|_| CliError::Command)?,
        creation_end: take(options, "--creation-end")?
            .parse()
            .map_err(|_| CliError::Command)?,
        cut_height: take(options, "--cut")?
            .parse()
            .map_err(|_| CliError::Command)?,
        mode,
        challenge,
        owner_asserted,
    };
    if !r.valid() {
        return Err(CliError::Command);
    }
    Ok(r)
}

#[cfg(feature = "pndr-send-candidate")]
fn control_request(
    options: &mut BTreeMap<&str, &str>,
) -> Result<crate::pndr_control::ControlRequest> {
    use crate::pndr_control::{ControlMode, ControlRequest};
    let selector = disclosure_selector(options)?;
    let mode = match take(options, "--mode")? {
        "control-only" => ControlMode::ControlOnly,
        "nullifier" => ControlMode::Nullifier,
        _ => return Err(CliError::Command),
    };
    let challenge = control_hex(take(options, "--challenge")?)?;
    Ok(ControlRequest {
        selector,
        mode,
        challenge,
    })
}
#[cfg(feature = "pndr-send-candidate")]
fn control_hex(value: &str) -> Result<[u8; 32]> {
    if value.len() != 64 || value != value.to_ascii_lowercase() {
        return Err(CliError::Command);
    }
    hex::decode(value)
        .map_err(|_| CliError::Command)?
        .try_into()
        .map_err(|_| CliError::Command)
}
#[cfg(feature = "pndr-send-candidate")]
fn control_preview_value(preview: crate::pndr_control::ControlPreview) -> Result<Value> {
    let mut value = serde_json::to_value(&preview).map_err(|_| CliError::Evidence)?;
    value["selection"] = disclosure_preview_value(preview.selection.clone())?;
    value["request"]["challenge"] = json!(hex::encode(preview.request.challenge));
    value["proof_profile"] = json!(hex::encode(preview.proof_profile));
    value["statement_digest"] = json!(hex::encode(preview.statement_digest));
    value["preview_digest"] = json!(hex::encode(preview.preview_digest));
    for (field, id) in [
        ("engine_genesis_sha256", preview.cut.engine_genesis_sha256),
        ("cut_state_hash", preview.cut.cut_state_hash),
        ("anchor_block_hash", preview.cut.anchor_block_hash),
    ] {
        value["cut"][field] = json!(hex::encode(id));
    }
    value["status"] = json!("OWNER_CONTROL_PREVIEW");
    value["knowledge_time"] =
        json!("Proof generation; historical cut does not prove past ownership");
    Ok(value)
}

#[cfg(feature = "pndr-send-candidate")]
fn disclosure_preview_value(preview: crate::pndr_disclosure::DisclosurePreview) -> Result<Value> {
    // Explicit preview DTO only: it has neither rho nor encoded opening bytes.
    let mut value = serde_json::to_value(&preview).map_err(|_| CliError::Evidence)?;
    for (field, bytes) in [
        ("transaction_id", preview.transaction_id),
        ("asset_id", preview.asset_id),
        ("commitment", preview.commitment),
        ("owner_field", preview.owner_field),
        ("network", preview.network),
        ("config", preview.config),
        ("profile", preview.profile),
        ("genesis", preview.genesis),
        ("preview_digest", preview.preview_digest),
    ] {
        value[field] = json!(hex::encode(bytes));
    }
    value["status"] = json!("SELECTED_DISCLOSURE_PREVIEW");
    if preview.origin != cec_disclosure::ReceiptOrigin::Transfer {
        value["claim"] = json!("selected_finalized_native_payout_receipt_only");
        value["current_spendability"] = json!("NOT_ESTABLISHED");
        value["notice"] = json!(
            "Export reveals this payout's complete ordinary opening. It establishes no current balance, owner control, external settlement or whole-trade recovery; stronger viewing modes do not support this Swap origin."
        );
    }
    Ok(value)
}

pub fn run(args: &[String]) -> Result<Outcome> {
    #[cfg(feature = "pndr-local-network-candidate")]
    if args.first().is_some_and(|a| a == "dpos-genesis") {
        if args.len() != 4
            || !Path::new(&args[2]).is_absolute()
            || !Path::new(&args[3]).is_absolute()
        {
            return Err(CliError::Command);
        }
        return crate::dpos_genesis::run(&args[1], Path::new(&args[2]), Path::new(&args[3]))
            .map(success)
            .map_err(dpos_fixture_error);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if args.first().is_some_and(|a| a == "dpos-journey") {
        if args.len() != 4
            || !Path::new(&args[2]).is_absolute()
            || !Path::new(&args[3]).is_absolute()
        {
            return Err(CliError::Command);
        }
        return crate::dpos_i5_journey::run(&args[1], Path::new(&args[2]), Path::new(&args[3]))
            .map(success)
            .map_err(|_| CliError::Evidence);
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if args.first().is_some_and(|a| {
        a == "dpos-p6-journey"
            || a == "dpos-p7-journey"
            || a == "dpos-p9-journey"
            || a == "dpos-p10-journey"
            || a == "dpos-p11-journey"
    }) {
        if args.len() != 4
            || !Path::new(&args[2]).is_absolute()
            || !Path::new(&args[3]).is_absolute()
        {
            return Err(CliError::Command);
        }
        let run = if args[0] == "dpos-p11-journey" {
            crate::dpos_p7_journey::run_p11
        } else if args[0] == "dpos-p10-journey" {
            crate::dpos_p7_journey::run_p10
        } else if args[0] == "dpos-p9-journey" {
            crate::dpos_p7_journey::run_p9
        } else if args[0] == "dpos-p7-journey" {
            crate::dpos_p7_journey::run
        } else {
            crate::dpos_p6_journey::run
        };
        return run(&args[1], Path::new(&args[2]), Path::new(&args[3]))
            .map(success)
            .map_err(|code| {
                if args[0] == "dpos-p7-journey"
                    || args[0] == "dpos-p9-journey"
                    || args[0] == "dpos-p10-journey"
                    || args[0] == "dpos-p11-journey"
                {
                    eprintln!("DPOS_{code}");
                }
                CliError::Evidence
            });
    }
    #[cfg(feature = "pndr-local-network-candidate")]
    if args.first().is_some_and(|a| a == "dpos-owner") {
        if args.len() != 3 {
            return Err(CliError::Command);
        }
        return crate::dpos_i5_native::run(Path::new(&args[1]), Path::new(&args[2]));
    }
    let (command, rest) = args.split_first().ok_or(CliError::Command)?;
    let mut options = parse_options(rest)?;
    match command.as_str() {
        #[cfg(feature = "pndr-send-candidate")]
        "snapshot-preview" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let request = snapshot_request(&mut options)?;
            done(&options)?;
            let p = crate::runtime_client::snapshot_preview(socket, request)?;
            let mut v = serde_json::to_value(&p).map_err(|_| CliError::Evidence)?;
            v["manifest_digest"] = json!(hex::encode(p.manifest_digest));
            v["preview_digest"] = json!(hex::encode(p.preview_digest));
            v["status"] = json!("OWNER_SNAPSHOT_PREVIEW");
            v["coverage_notice"] = json!(if p.request.owner_asserted {
                "Owner asserted, completeness not independently verified"
            } else {
                "SelectedRecords only"
            });
            v["encrypted_delivery_notice"] = json!(
                "Encrypted export uses a fresh independent disclosure key, delivered separately. It opens all approved fields in this snapshot. Recipients can retain the key, ciphertext and plaintext indefinitely; deleting or rotating your copy cannot revoke theirs."
            );
            Ok(success(v))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "snapshot-generate" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let request = snapshot_request(&mut options)?;
            let digest = control_hex(take(&mut options, "--preview-digest")?)?;
            let destination = take(&mut options, "--out")?;
            if destination.len() > 4096 {
                return Err(CliError::Command);
            }
            done(&options)?;
            crate::runtime_client::snapshot_generate(
                socket,
                request,
                digest,
                Path::new(destination),
            )?;
            Ok(success(
                json!({"status":"OWNER_SNAPSHOT_EXPORTED","path":destination}),
            ))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "snapshot-generate-encrypted" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let request = snapshot_request(&mut options)?;
            let digest = control_hex(take(&mut options, "--preview-digest")?)?;
            let destination = take(&mut options, "--out")?;
            let key_destination = take(&mut options, "--audit-key-out")?;
            if destination.len() > 4096 || key_destination.len() > 4096 {
                return Err(CliError::Command);
            }
            done(&options)?;
            crate::runtime_client::snapshot_generate_encrypted(
                socket,
                request,
                digest,
                Path::new(destination),
                Path::new(key_destination),
            )?;
            Ok(success(json!({
                "status":"OWNER_ENCRYPTED_SNAPSHOT_EXPORTED",
                "grant_path":destination,
                "audit_key_path":key_destination
            })))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "control-preview" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let request = control_request(&mut options)?;
            done(&options)?;
            Ok(success(control_preview_value(
                crate::runtime_client::control_preview(socket, request)?,
            )?))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "control-generate" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let request = control_request(&mut options)?;
            let digest = control_hex(take(&mut options, "--preview-digest")?)?;
            let destination = take(&mut options, "--out")?;
            if destination.len() > 4096 {
                return Err(CliError::Command);
            }
            done(&options)?;
            crate::runtime_client::control_generate(
                socket,
                request,
                digest,
                Path::new(destination),
            )?;
            Ok(success(
                json!({"status":"OWNER_CONTROL_EXPORTED","path":destination}),
            ))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "disclosure-preview" => {
            let socket = Path::new(take(&mut options, "--socket")?);
            let selector = disclosure_selector(&mut options)?;
            done(&options)?;
            let preview = crate::runtime_client::disclosure_preview(socket, selector)?;
            Ok(success(disclosure_preview_value(preview)?))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "disclosure-export" => {
            let socket = options.remove("--socket");
            let coordinator = options.remove("--coordinator-fd");
            if !matches!((socket, coordinator), (Some(_), None) | (None, Some("0"))) {
                return Err(CliError::Command);
            }
            let selector = disclosure_selector(&mut options)?;
            let digest = take(&mut options, "--preview-digest")?;
            if digest.len() != 64 || digest != digest.to_ascii_lowercase() {
                return Err(CliError::Command);
            }
            let digest = hex::decode(digest)
                .map_err(|_| CliError::Command)?
                .try_into()
                .map_err(|_| CliError::Command)?;
            let destination = take(&mut options, "--out")?;
            if destination.len() > 4096 {
                return Err(CliError::Command);
            }
            done(&options)?;
            if let Some(socket) = socket {
                crate::runtime_client::disclosure_export(
                    Path::new(socket),
                    selector,
                    digest,
                    Path::new(destination),
                )?;
            } else {
                crate::disclosure_cli::consume_stdin(selector, digest, Path::new(destination))?;
            }
            Ok(success(
                json!({"status":"SELECTED_DISCLOSURE_EXPORTED","path":destination}),
            ))
        }
        #[cfg(feature = "pndr-send-candidate")]
        "swap-public-export" => {
            let input = Path::new(take(&mut options, "--input")?);
            let output = Path::new(take(&mut options, "--out")?);
            done(&options)?;
            crate::runtime_client::export_swap_advertisement(input, output)?;
            Ok(success(
                json!({"state":"SIGNED_PUBLIC_ADVERTISEMENT_WRITTEN"}),
            ))
        }
        "runtime-command" => {
            use crate::runtime_client::{OperatorResult, PrivateOutput, RuntimeClient};
            let socket = Path::new(take(&mut options, "--socket")?);
            let state = Path::new(take(&mut options, "--state")?);
            let output = Path::new(take(&mut options, "--out")?);
            let request = options.remove("--request");
            let original = options.remove("--query-retained");
            let format = options.remove("--format").unwrap_or("json");
            if !matches!(format, "json" | "text") || (format == "text" && original.is_some()) {
                return Err(CliError::Command);
            }
            done(&options)?;
            let client = RuntimeClient::open(socket, state)?;
            let retained = match (request, original) {
                (Some(path), None) => {
                    if format == "text" {
                        #[cfg(feature = "pndr-send-candidate")]
                        {
                            client.retain_swap_review_request(Path::new(path))?
                        }
                        #[cfg(not(feature = "pndr-send-candidate"))]
                        {
                            return Err(CliError::Command);
                        }
                    } else {
                        client.retain_private_request(Path::new(path))?
                    }
                }
                (None, Some(path)) => client.load_retained_file(Path::new(path))?,
                _ => return Err(CliError::Command),
            };
            let mut result = OperatorResult::before_delivery(&client, &retained)?;
            let sink = PrivateOutput::reserve(output, &result)?;
            result.response = if original.is_some() {
                client.query_original(&retained)?
            } else {
                client.deliver_once(&retained)?
            };
            sink.finish(&result)?;
            let exit_code = match result.response.status {
                crate::runtime_ipc::ResponseStatus::Refused => 1,
                crate::runtime_ipc::ResponseStatus::Unknown => 2,
                _ => 0,
            };
            let mut value = json!({"state":"PRIVATE_RUNTIME_RESPONSE_WRITTEN"});
            #[cfg(feature = "pndr-send-candidate")]
            if format == "text" {
                value = crate::swap_presentation::render_response(
                    retained.command(),
                    &result.response,
                )?
                .into();
            }
            Ok(Outcome { value, exit_code })
        }
        _ => Err(CliError::Command),
    }
}
pub fn main_entry() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args.as_slice() == ["--help"] {
        println!(
            "cec-wallet runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON|--query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON [--format json|text]\nText is an owner-private swap Preview or selected offer Status read only; no mutation or automatic refresh."
        );
        #[cfg(feature = "pndr-send-candidate")]
        println!(
            "cec-wallet swap-public-export --input PRIVATE_OPERATOR_RESULT_JSON --out NEW_PUBLIC_JSON"
        );
        #[cfg(feature = "pndr-send-candidate")]
        println!(
            "cec-wallet disclosure-preview --socket ABS --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false]\ncec-wallet disclosure-export (--socket ABS | --coordinator-fd 0) --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false] --preview-digest HEX --out NEW_PRIVATE_BINARY\nThe coordinator FD mode consumes one native-approved canonical record on an inherited private socket; it carries no session or grant. Outgoing IDs are 16-byte workflow IDs; incoming IDs are 32-byte transaction IDs. Change requires explicit true. Export reveals asset, amount, owner and rho; preview contains no rho. Destination parent must be owner-owned 0700; existing files/symlinks refuse."
        );
        #[cfg(feature = "pndr-send-candidate")]
        println!(
            "cec-wallet snapshot-preview --socket ABS --selectors incoming:HEX32:INDEX:false,outgoing:HEX16:INDEX:true --assets HEX32[,HEX32] --creation-start L --creation-end U --cut F --mode receipt-only|control-only|nullifier [--challenge HEX32] [--coverage selected-records|owner-asserted-snapshot]\ncec-wallet snapshot-generate (same options) --preview-digest HEX32 --out NEW_PRIVATE_BUNDLE\ncec-wallet snapshot-generate-encrypted (same options) --preview-digest HEX32 --out NEW_ABSOLUTE_GRANT --audit-key-out NEW_ABSOLUTE_KEY\nEncrypted grants: max32768 bytes, decrypted payload max18485 bytes, key file max256 bytes. Both outputs must be new in separate non-nested canonical private directories. A fresh independent age X25519 key opens every approved snapshot field; deliver it separately through a confidential channel. Keys are not expiring or revocable; recipients can retain copies indefinitely. Two-file publication is not atomic: a crash can leave private partial files. After an uncertain or failed collected export, obtain a fresh preview and use new paths; never reuse its key. Encryption does not establish sender identity, completeness, balances or provenance.\nSnapshots: 1-4 explicit rows, 1-4 assets, max18473 binary bytes; proof modes require challenge; receipt-only forbids challenge and owner assertion. Nullifiers reveal lasting spend linkage. No independently verified complete-wallet coverage.\ncec-wallet control-preview --socket ABS --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false] --mode control-only|nullifier --challenge HEX32\ncec-wallet control-generate (same selection/mode/challenge) --preview-digest HEX32 --out NEW_PRIVATE_ATTACHMENT\nNullifier mode explicitly reveals this note's spend-linking nullifier, potentially indefinitely. Knowledge is at proof generation, not historical ownership at the bound cut. The preview expires after 120 seconds."
        );
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(outcome) => {
            match &outcome.value {
                Value::String(text) => print!("{text}"),
                value => println!("{value}"),
            }
            ExitCode::from(outcome.exit_code)
        }
        Err(error) => {
            eprintln!("{error}");
            ExitCode::FAILURE
        }
    }
}

#[cfg(all(test, feature = "pndr-send-candidate"))]
mod disclosure_cli_tests {
    use super::*;
    use crate::pndr_disclosure::DisclosureSelector;
    #[test]
    fn disclosure_cli_rejects_missing_or_crossed_inherited_transport() {
        for args in [
            vec!["disclosure-export"],
            vec!["disclosure-export", "--coordinator-fd", "1"],
            vec![
                "disclosure-export",
                "--coordinator-fd",
                "0",
                "--socket",
                "/tmp/unused",
            ],
        ] {
            assert!(matches!(
                run(&args.into_iter().map(str::to_owned).collect::<Vec<_>>()),
                Err(CliError::Command)
            ));
        }
    }
    #[test]
    fn disclosure_cli_requires_exact_source_ids_and_explicit_change() {
        fn options<'a>(source: &'a str, id: &'a str) -> BTreeMap<&'static str, &'a str> {
            BTreeMap::from([("--source", source), ("--id", id), ("--output-index", "0")])
        }
        let outgoing = "ab".repeat(16);
        let incoming = "cd".repeat(32);
        assert!(matches!(
            disclosure_selector(&mut options("outgoing", &outgoing)).unwrap(),
            DisclosureSelector::Outgoing {
                include_change: false,
                ..
            }
        ));
        let mut explicit = options("incoming", &incoming);
        explicit.insert("--include-change", "true");
        assert!(matches!(
            disclosure_selector(&mut explicit).unwrap(),
            DisclosureSelector::Incoming {
                include_change: true,
                ..
            }
        ));
        assert!(disclosure_selector(&mut options("outgoing", &incoming)).is_err());
        assert!(disclosure_selector(&mut options("incoming", &outgoing)).is_err());
        assert!(disclosure_selector(&mut options("incoming", &incoming.to_uppercase())).is_err());
        let mut invalid = options("incoming", &incoming);
        invalid.insert("--include-change", "yes");
        assert!(disclosure_selector(&mut invalid).is_err());
        let mut invalid = options("incoming", &incoming);
        invalid.insert("--output-index", "00");
        assert!(disclosure_selector(&mut invalid).is_err());
    }
}
