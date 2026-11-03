//! Wallet process composition. HTTP returns public evidence; only the pinned
//! native observer and independent CEC replay can make notes spendable.
use crate::{CommandTimings, WalletError, secret_store};
use cec_abci::genesis::ApplicationGenesis;
use cec_api::{Code, Request, http::post_blocking};
use cec_crypto::ProfileArtifacts;
use serde::Deserialize;
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs::{File, OpenOptions},
    io::Read,
    net::SocketAddr,
    os::unix::fs::OpenOptionsExt,
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, OnceLock},
    time::{Duration, Instant},
};

const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
const HISTORY_JOB_TIMEOUT: Duration = Duration::from_secs(1800);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);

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
    Runtime(#[from] crate::runtime_daemon::RuntimeError),
    #[error(transparent)]
    RuntimeClient(#[from] crate::runtime_client::ClientError),
}
type Result<T> = std::result::Result<T, CliError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub(crate) struct Config {
    pub(crate) schema: String,
    pub(crate) wallet_dir: PathBuf,
    pub(crate) keyring_dir: PathBuf,
    pub(crate) api_address: SocketAddr,
    /// Explicit original-enrollment selection; compiling support never enables it.
    #[serde(default)]
    pub(crate) private_network: Option<crate::private_network::Selection>,
    /// Set only after checking the actual selected Joint store's durable pin.
    #[serde(skip)]
    pub(crate) admitted_network: OnceLock<Option<Arc<crate::private_network::CheckedSelection>>>,
    pub(crate) engine_genesis_file: PathBuf,
    pub(crate) expected_engine_sha256: String,
    pub(crate) expected_config_hash: String,
    pub(crate) native_observer: PathBuf,
    pub(crate) crypto_profile: PathBuf,
    pub(crate) crypto_lock: PathBuf,
    pub(crate) verification_key: PathBuf,
    pub(crate) cargo_lock: PathBuf,
    pub(crate) history_cache: PathBuf,
    /// Explicit location for a cache rebuilt against the unchanged protected
    /// head. This directory supplies DATA; it never supplies replay authority.
    #[serde(default)]
    pub(crate) public_pages_v2: Option<PathBuf>,
    #[serde(default = "default_threads")]
    pub(crate) proof_threads: usize,
    /// Explicit upper uncertainty envelope for the refusal-only swap safety clock.
    #[serde(default)]
    pub(crate) swap_clock_uncertainty_seconds: Option<u64>,
}
fn default_threads() -> usize {
    2
}
impl Config {
    pub(crate) fn read(path: &Path) -> Result<Self> {
        let bytes = secret_store::read_private(path, MAX_CONFIG)?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| CliError::Configuration)?;
        if config.schema != "cec-wallet-cli-v1"
            || !config.api_address.ip().is_loopback()
            || config.api_address.port() == 0
            || !(1..=4).contains(&config.proof_threads)
            || config
                .swap_clock_uncertainty_seconds
                .is_some_and(|v| !(1..=3600).contains(&v))
            || cec_api::id(&config.expected_engine_sha256).is_err()
            || cec_api::id(&config.expected_config_hash).is_err()
        {
            return Err(CliError::Configuration);
        }
        // Absolute paths keep trusted inputs independent of process cwd.
        for path in [
            &config.wallet_dir,
            &config.keyring_dir,
            &config.engine_genesis_file,
            &config.native_observer,
            &config.crypto_profile,
            &config.crypto_lock,
            &config.verification_key,
            &config.cargo_lock,
            &config.history_cache,
        ] {
            if !path.is_absolute() {
                return Err(CliError::Configuration);
            }
        }
        if config
            .public_pages_v2
            .as_ref()
            .is_some_and(|path| !path.is_absolute())
        {
            return Err(CliError::Configuration);
        }
        Ok(config)
    }
    pub(crate) fn bootstrap(&self) -> Result<ApplicationGenesis> {
        self.bootstrap_with_cancel(
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(1800),
        )
    }
    pub(crate) fn bootstrap_with_cancel(
        &self,
        cancel: std::sync::Arc<std::sync::atomic::AtomicBool>,
        deadline: Instant,
    ) -> Result<ApplicationGenesis> {
        let profile = read_public(&self.crypto_profile, 1024 * 1024)?;
        let lock = read_public(&self.crypto_lock, 1024 * 1024)?;
        let vk = read_public(&self.verification_key, 1024 * 1024)?;
        let cargo = read_public(&self.cargo_lock, 4 * 1024 * 1024)?;
        let genesis = ApplicationGenesis::load_with_cancel(
            &self.native_observer,
            &self.engine_genesis_file,
            cec_api::id(&self.expected_engine_sha256)?,
            cec_api::id(&self.expected_config_hash)?,
            ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
            cancel,
            deadline,
        )
        .map_err(|_| CliError::Bootstrap)?;
        self.checked_private_network(&genesis)?;
        Ok(genesis)
    }
    pub(crate) fn checked_private_network(
        &self,
        genesis: &ApplicationGenesis,
    ) -> Result<Option<Arc<crate::private_network::CheckedSelection>>> {
        self.private_network
            .as_ref()
            .map(|selection| {
                selection
                    .check_retained(genesis)
                    .map(Arc::new)
                    .map_err(|_| CliError::Configuration)
            })
            .transpose()
    }
    /// This is an owner-local admission step, before creating an operation or
    /// allowing any Config request. A missing/changed private selection refuses.
    pub(crate) fn admit_transport(
        &self,
        store: &mut crate::wallet_store::WalletStore,
        genesis: &ApplicationGenesis,
    ) -> Result<Option<Arc<crate::private_network::CheckedSelection>>> {
        let selected = self.checked_private_network(genesis)?;
        store.private_transport_pin(selected.as_ref().map(|value| value.durable_pin()))?;
        if let Some(old) = self.admitted_network.get() {
            if old.as_ref().map(|value| value.durable_pin())
                != selected.as_ref().map(|value| value.durable_pin())
            {
                return Err(CliError::Configuration);
            }
        } else {
            self.admitted_network
                .set(selected.clone())
                .map_err(|_| CliError::Configuration)?;
        }
        Ok(selected)
    }
    pub(crate) fn request(&self, request: &Request) -> Result<Value> {
        self.request_with_timeout(request, REQUEST_TIMEOUT)
    }
    fn request_with_timeout(&self, request: &Request, timeout: Duration) -> Result<Value> {
        if let Some(selection) = self.admitted_network.get() {
            return Ok(match selection {
                Some(selection) => selection.post(request, MAX_RESPONSE, timeout)?,
                None => post_blocking(self.api_address, request, MAX_RESPONSE, timeout)?,
            }
            .into_result()?);
        }
        // A configuration file grants no transport authority. The current
        // selected store must admit its immutable private-network pin first.
        Err(CliError::Configuration)
    }
}

fn read_public(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|_| CliError::Io)?;
    let meta = file.metadata().map_err(|_| CliError::Io)?;
    if !meta.is_file() || meta.len() > max as u64 {
        return Err(CliError::Limit);
    }
    let mut bytes = Vec::new();
    file.take((max + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| CliError::Io)?;
    if bytes.len() > max {
        return Err(CliError::Limit);
    }
    Ok(bytes)
}
/// Cache files contain only complete public native block/commit JSON. A second
/// wallet using the same cache must wait; no overlapping partial file reads.
pub(crate) struct CacheLock(File);
impl CacheLock {
    pub(crate) fn open(config: &Config) -> Result<Self> {
        Self::open_inner(config, None)
    }
    pub(crate) fn open_budgeted(
        config: &Config,
        publication: &cec_ledger::page_store::PublicationBudget,
    ) -> Result<Self> {
        Self::open_inner(config, Some(publication))
    }
    fn open_inner(
        config: &Config,
        publication: Option<&cec_ledger::page_store::PublicationBudget>,
    ) -> Result<Self> {
        if !config
            .history_cache
            .try_exists()
            .map_err(|_| CliError::Io)?
        {
            secret_store::create_private_dir(&config.history_cache)?;
        }
        secret_store::private_dir(&config.history_cache)?;
        let cache = config
            .history_cache
            .canonicalize()
            .map_err(|_| CliError::Io)?;
        for private in [&config.wallet_dir, &config.keyring_dir] {
            let private = private.canonicalize().map_err(|_| CliError::Io)?;
            if cache.starts_with(&private) || private.starts_with(&cache) {
                return Err(CliError::Configuration);
            }
        }
        let path = config.history_cache.join("cache.lock");
        let file = if path.try_exists().map_err(|_| CliError::Io)? {
            secret_store::open_private(&path)?
        } else {
            let permit = publication
                .map(|callback| {
                    callback(
                        &config.history_cache,
                        cec_ledger::page_store::PublicationGrowth {
                            bytes: 0,
                            files: 1,
                            retained_bytes: 0,
                            retained_files: 1,
                            height: None,
                        },
                    )
                })
                .transpose()
                .map_err(|_| CliError::Io)?;
            #[cfg(feature = "local-fault-tests")]
            let measurement = if permit.is_none() {
                Some(
                    cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
                        .map_err(|_| CliError::Io)?,
                )
            } else {
                None
            };
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|_| CliError::Io)?;
            if let Some(p) = &permit {
                p.materialized(0, 1).map_err(|_| CliError::Io)?;
            }
            file.sync_all().map_err(|_| CliError::Io)?;
            File::open(&config.history_cache)
                .and_then(|dir| dir.sync_all())
                .map_err(|_| CliError::Io)?;
            #[cfg(feature = "local-fault-tests")]
            drop(measurement);
            if let Some(p) = permit {
                p.published().map_err(|_| CliError::Io)?;
            }
            file
        };
        file.try_lock().map_err(|_| WalletError::Busy)?;
        Ok(Self(file))
    }
}
impl Drop for CacheLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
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

pub fn run(args: &[String]) -> Result<Outcome> {
    run_inner(args, None)
}

/// Execute the same CLI composition with an explicit in-process observer. The
/// caller owns persistence/export of the safe trace; default stdout is unchanged.
/// A recorder is reset for each invocation and retains reached stages on errors.
pub fn run_with_timings(args: &[String], timings: &mut CommandTimings) -> Result<Outcome> {
    timings.begin();
    let result = run_inner(args, Some(timings));
    finish_timed_run(result, timings)
}

fn finish_timed_run(result: Result<Outcome>, timings: &mut CommandTimings) -> Result<Outcome> {
    let (succeeded, error) = match &result {
        Ok(outcome) => (
            outcome.exit_code == 0,
            outcome
                .value
                .get("code")
                .and_then(Value::as_str)
                .map(str::to_owned),
        ),
        Err(error) => (false, Some(error.to_string())),
    };
    timings.finish(succeeded, error);
    result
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

fn run_inner(args: &[String], mut timings: Option<&mut CommandTimings>) -> Result<Outcome> {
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
    if args.first().is_some_and(|a| a == "swap") {
        return crate::swap_cli::run(&args[1..]);
    }
    let (command, rest) = args.split_first().ok_or(CliError::Command)?;
    if let Some(timings) = timings.as_deref_mut() {
        timings.command(command);
    }
    let mut options = parse_options(rest)?;
    match command.as_str() {
        "runtime-receiver" => {
            let config = Path::new(take(&mut options, "--config")?);
            done(&options)?;
            let mut wallet = crate::CurrentWallet::open(config)?;
            Ok(success(json!({"address":wallet.receiver()?})))
        }
        "runtime-start" => {
            let config = Path::new(take(&mut options, "--config")?);
            let socket = Path::new(take(&mut options, "--socket")?);
            done(&options)?;
            let actor = crate::runtime_daemon::RuntimeHandle::start(
                config,
                socket,
                crate::runtime_daemon::RuntimeOpenOptions::default(),
            )?;
            println!("RUNTIME_STARTED");
            let report = actor.join()?;
            Ok(success(json!({"state":"RUNTIME_STOPPED","work":report})))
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
        "runtime-restore" | "runtime-repair" | "runtime-export" => {
            let config = Path::new(take(&mut options, "--config")?);
            let input = Path::new(take(
                &mut options,
                if command == "runtime-restore" {
                    "--archive"
                } else {
                    "--output"
                },
            )?);
            done(&options)?;
            let deadline = Instant::now() + HISTORY_JOB_TIMEOUT;
            let environment =
                crate::runtime_daemon::RuntimeEnvironment::load_until(config, deadline)?;
            let report = if command == "runtime-restore" {
                environment.restore_archive(config, input, deadline)?
            } else if command == "runtime-export" {
                environment.export_archive(config, input, deadline)?
            } else {
                environment.repair_cache(config, input, deadline)?
            };
            Ok(success(json!({"state":if command == "runtime-restore" {
                "EXACT_PRIVATE_ARCHIVE_RESTORED"
                } else if command == "runtime-export" { "COMPLETE_PRIVATE_ARCHIVE_WRITTEN" }
                else { "EXACT_PUBLIC_CACHE_REPAIRED" }, "selection":report})))
        }
        "create" => {
            let dir = Path::new(take(&mut options, "--wallet-dir")?);
            let keyring = Path::new(take(&mut options, "--keyring-dir")?);
            let network = cec_api::id(take(&mut options, "--network-id")?)?;
            let profile = cec_api::id(take(&mut options, "--profile-id")?)?;
            done(&options)?;
            let setup = crate::wallet_setup::WalletSetup::create(dir, keyring, network, profile)?;
            Ok(success(
                json!({"state":"ENROLLMENT_PREPARED", "address":setup.receiver()?}),
            ))
        }
        "runtime-initialize" => {
            let config = Path::new(take(&mut options, "--config")?);
            let height = take(&mut options, "--offline-height")?
                .parse::<u64>()
                .map_err(|_| CliError::Command)?;
            done(&options)?;
            let environment = crate::runtime_daemon::RuntimeEnvironment::load_until(
                config,
                Instant::now() + HISTORY_JOB_TIMEOUT,
            )?;
            let report = environment.initialize_fresh(config, height)?;
            Ok(success(
                json!({"state":"CURRENT_WALLET_INITIALIZED", "selection":report}),
            ))
        }
        _ => Err(CliError::Command),
    }
}

pub fn main_entry() -> ExitCode {
    let origin = Instant::now();
    if let Err(error) = crate::bench_events::initialize_from_env() {
        eprintln!("{error}");
        return ExitCode::FAILURE;
    }
    let origin_ns = if crate::bench_events::enabled() {
        crate::bench_events::monotonic_ns().and_then(|at| {
            u64::try_from(origin.elapsed().as_nanos())
                .ok()
                .and_then(|elapsed| at.checked_sub(elapsed))
        })
    } else {
        None
    };
    if let Some(at) = origin_ns {
        crate::bench_events::observed("command_process_entry", at);
    }
    let args = std::env::args_os()
        .skip(1)
        .map(|value| value.into_string().map_err(|_| CliError::Command))
        .collect::<Result<Vec<_>>>();
    let Ok(args) = args else {
        eprintln!("INVALID_WALLET_COMMAND");
        crate::bench_events::finish(false);
        crate::bench_events::resource_usage();
        if crate::bench_events::flush().is_err() {
            eprintln!("BENCH_EVENT_IO_ERROR");
        }
        return ExitCode::FAILURE;
    };
    if args.is_empty() || args.as_slice() == ["--help"] {
        println!(
            "cec-wallet create --wallet-dir DIR --keyring-dir DIR --network-id HEX --profile-id HEX\ncec-wallet runtime-initialize --config FILE --offline-height N\ncec-wallet runtime-receiver --config FILE\ncec-wallet runtime-start --config FILE --socket ABS\ncec-wallet runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON|--query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON\ncec-wallet runtime-export --config FILE --output NEW_PRIVATE_ARCHIVE\ncec-wallet runtime-restore --config FILE --archive EXACT_PRIVATE_ARCHIVE\ncec-wallet runtime-repair --config FILE --output FRESH_PUBLIC_CACHE_DIR\ncec-wallet swap capabilities\ncec-wallet swap runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON|--query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON\ncec-wallet swap quote-create|quote-inspect|quote-import --request PRIVATE_JSON [--output NEW_PRIVATE_JSON]\ncec-wallet swap engine-create|list|status|export-recovery|import-recovery --engine PRIVATE_CONFIG [--swap-id HEX] [--output NEW_AGE_FILE] [--archive AGE_FILE --source-keyring DIR]"
        );
        crate::bench_events::finish(true);
        crate::bench_events::resource_usage();
        if crate::bench_events::flush().is_err() {
            eprintln!("BENCH_EVENT_IO_ERROR");
            return ExitCode::FAILURE;
        }
        return ExitCode::SUCCESS;
    }
    let result = if crate::bench_events::enabled() {
        let mut timings = CommandTimings::new(origin);
        let result = run_with_timings(&args, &mut timings);
        let emitted = origin_ns
            .ok_or(WalletError::Io)
            .and_then(|at| timings.bench_events(at));
        crate::bench_events::finish(result.as_ref().is_ok_and(|outcome| outcome.exit_code == 0));
        crate::bench_events::resource_usage();
        if emitted.is_err() || crate::bench_events::flush().is_err() {
            eprintln!("BENCH_EVENT_IO_ERROR");
            return ExitCode::FAILURE;
        }
        result
    } else {
        run(&args)
    };
    match result {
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

#[cfg(test)]
mod tests {
    #[cfg(feature = "pndr-local-network-candidate")]
    #[test]
    fn dpos_fixture_errors_expose_only_bounded_fixed_codes() {
        assert_eq!(
            super::dpos_fixture_error("DPOS_P5_FIXTURE_CLAIM".into()).to_string(),
            "DPOS_P5_FIXTURE_CLAIM"
        );
        for rejected in [
            "private witness",
            "DPOS_SECRET=bytes",
            "DPOS_lowercase",
            "DPOS_A\nPRIVATE",
            "DPOS_é",
            "OTHER_ERROR",
            &format!("DPOS_{}", "A".repeat(92)),
        ] {
            assert!(matches!(
                super::dpos_fixture_error(rejected.into()),
                super::CliError::Evidence
            ));
        }
    }
    use super::*;
    #[test]
    fn public_cache_lock_refuses_before_creation_and_reuses_existing_lock() {
        struct Permit;
        impl cec_ledger::page_store::PublicationPermit for Permit {
            fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
                assert_eq!((bytes, files), (0, 1));
                Ok(())
            }
            fn published(self: Box<Self>) -> std::result::Result<(), ()> {
                Ok(())
            }
        }
        let root = std::env::temp_dir().join(format!(
            "cec-cache-lock-public-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        secret_store::create_private_dir(&root).unwrap();
        for name in ["wallet", "keyring", "history"] {
            secret_store::create_private_dir(&root.join(name)).unwrap();
        }
        let config = Config {
            schema: "cec-wallet-cli-v1".into(),
            wallet_dir: root.join("wallet"),
            keyring_dir: root.join("keyring"),
            api_address: "127.0.0.1:1".parse().unwrap(),
            private_network: None,
            admitted_network: OnceLock::new(),
            engine_genesis_file: root.join("unused"),
            expected_engine_sha256: String::new(),
            expected_config_hash: String::new(),
            native_observer: root.join("unused"),
            crypto_profile: root.join("unused"),
            crypto_lock: root.join("unused"),
            verification_key: root.join("unused"),
            cargo_lock: root.join("unused"),
            history_cache: root.join("history"),
            public_pages_v2: None,
            proof_threads: 1,
            swap_clock_uncertainty_seconds: None,
        };
        let refuse: cec_ledger::page_store::PublicationBudget = std::sync::Arc::new(|_, _| Err(()));
        assert!(CacheLock::open_budgeted(&config, &refuse).is_err());
        assert!(!config.history_cache.join("cache.lock").exists());
        let admit: cec_ledger::page_store::PublicationBudget = std::sync::Arc::new(|_, growth| {
            assert_eq!(
                (
                    growth.bytes,
                    growth.files,
                    growth.retained_bytes,
                    growth.retained_files
                ),
                (0, 1, 0, 1)
            );
            Ok(Box::new(Permit))
        });
        drop(CacheLock::open_budgeted(&config, &admit).unwrap());
        drop(CacheLock::open_budgeted(&config, &refuse).unwrap());
        assert_eq!(std::fs::read_dir(&config.history_cache).unwrap().count(), 1);
        std::fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn retired_commands_and_migration_options_refuse_before_open() {
        for command in [
            "send",
            "receive",
            "retry",
            "recover",
            "resolve",
            "export",
            "restore",
            "scan",
            "status",
            "address",
            "observe-payments",
        ] {
            assert!(matches!(run(&[command.to_owned()]), Err(CliError::Command)));
        }
        let args = [
            "runtime-start",
            "--config",
            "/unused",
            "--socket",
            "/unused.sock",
            "--migrate-legacy",
            "true",
        ]
        .map(str::to_owned);
        assert!(matches!(run(&args), Err(CliError::Command)));
        let args = ["--tx-id", "a", "--tx-id", "b"].map(str::to_owned);
        assert!(parse_options(&args).is_err());
    }
}
