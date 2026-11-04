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
