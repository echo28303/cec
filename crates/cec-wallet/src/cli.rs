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
            let socket = Path::new(take(&mut options, "--socket")?);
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
            crate::runtime_client::disclosure_export(
                socket,
                selector,
                digest,
                Path::new(destination),
            )?;
            Ok(success(
                json!({"status":"SELECTED_DISCLOSURE_EXPORTED","path":destination}),
            ))
        }
        "runtime-command" => {
            use crate::runtime_client::{OperatorResult, PrivateOutput, RuntimeClient};
            let socket = Path::new(take(&mut options, "--socket")?);
            let state = Path::new(take(&mut options, "--state")?);
            let output = Path::new(take(&mut options, "--out")?);
            let request = options.remove("--request");
            let original = options.remove("--query-retained");
            done(&options)?;
            let client = RuntimeClient::open(socket, state)?;
            let retained = match (request, original) {
                (Some(path), None) => client.retain_private_request(Path::new(path))?,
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
            Ok(Outcome {
                value: json!({"state":"PRIVATE_RUNTIME_RESPONSE_WRITTEN"}),
                exit_code,
            })
        }
        _ => Err(CliError::Command),
    }
}
pub fn main_entry() -> ExitCode {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    if args.is_empty() || args.as_slice() == ["--help"] {
        println!(
            "cec-wallet runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON|--query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON"
        );
        #[cfg(feature = "pndr-send-candidate")]
        println!(
            "cec-wallet disclosure-preview --socket ABS --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false]\ncec-wallet disclosure-export --socket ABS --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false] --preview-digest HEX --out NEW_PRIVATE_BINARY\nOutgoing IDs are 16-byte workflow IDs; incoming IDs are 32-byte transaction IDs. Change requires explicit true. Export reveals asset, amount, owner and rho; preview contains no rho. Destination parent must be owner-owned 0700; existing files/symlinks refuse."
        );
        #[cfg(feature = "pndr-send-candidate")]
        println!(
            "cec-wallet control-preview --socket ABS --source outgoing|incoming --id LOWERCASE_HEX --output-index N [--include-change true|false] --mode control-only|nullifier --challenge HEX32\ncec-wallet control-generate (same selection/mode/challenge) --preview-digest HEX32 --out NEW_PRIVATE_ATTACHMENT\nNullifier mode explicitly reveals this note's spend-linking nullifier, potentially indefinitely. Knowledge is at proof generation, not historical ownership at the bound cut. The preview expires after 120 seconds."
        );
        return ExitCode::SUCCESS;
    }
    match run(&args) {
        Ok(outcome) => {
            println!("{}", outcome.value);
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
