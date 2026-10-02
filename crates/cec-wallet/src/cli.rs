//! Wallet process composition. HTTP returns public evidence; only the pinned
//! native observer and independent CEC replay can make notes spendable.
use crate::{
    CommandStage, CommandTimings, PaymentRequest, Submission, Wallet, WalletError, secret_store,
    timings::command_mark,
};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{ArtifactKind, Code, Request, http::post_blocking};
use cec_core::Id;
use cec_crypto::ProfileArtifacts;
use cec_ledger::Mode;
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
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_BLOCK: usize = 16 * 1024 * 1024;
const MAX_COMMIT: usize = 4 * 1024 * 1024;
const MAX_HISTORY_BYTES: usize = 256 * 1024 * 1024;
const MAX_HEIGHT: u64 = 4096;
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const HISTORY_SYNC_RETRY_BACKOFF: Duration = Duration::from_millis(100);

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
    #[error("LOCAL_WALLET_RESOURCE_LIMIT")]
    Limit,
    #[error("WALLET_IO_ERROR")]
    Io,
    #[error("HISTORY_SYNC_DEADLINE_REACHED")]
    HistorySyncDeadline,
    #[error(transparent)]
    Api(#[from] Code),
    #[error(transparent)]
    Wallet(#[from] WalletError),
}
type Result<T> = std::result::Result<T, CliError>;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    wallet_dir: PathBuf,
    keyring_dir: PathBuf,
    api_address: SocketAddr,
    engine_genesis_file: PathBuf,
    expected_engine_sha256: String,
    expected_config_hash: String,
    native_observer: PathBuf,
    crypto_profile: PathBuf,
    crypto_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
    history_cache: PathBuf,
    #[serde(default = "default_threads")]
    proof_threads: usize,
}
fn default_threads() -> usize {
    2
}
impl Config {
    fn read(path: &Path) -> Result<Self> {
        let bytes = secret_store::read_private(path, MAX_CONFIG)?;
        let config: Self = serde_json::from_slice(&bytes).map_err(|_| CliError::Configuration)?;
        if config.schema != "cec-wallet-cli-v1"
            || !config.api_address.ip().is_loopback()
            || config.api_address.port() == 0
            || !(1..=4).contains(&config.proof_threads)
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
        Ok(config)
    }
    fn bootstrap(&self) -> Result<ApplicationGenesis> {
        let profile = read_public(&self.crypto_profile, 1024 * 1024)?;
        let lock = read_public(&self.crypto_lock, 1024 * 1024)?;
        let vk = read_public(&self.verification_key, 1024 * 1024)?;
        let cargo = read_public(&self.cargo_lock, 4 * 1024 * 1024)?;
        ApplicationGenesis::load(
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
        )
        .map_err(|_| CliError::Bootstrap)
    }
    fn request(&self, request: &Request) -> Result<Value> {
        self.request_with_timeout(request, REQUEST_TIMEOUT)
    }
    fn request_with_timeout(&self, request: &Request, timeout: Duration) -> Result<Value> {
        Ok(post_blocking(self.api_address, request, MAX_RESPONSE, timeout)?.into_result()?)
    }
    fn network(&self, genesis: &ApplicationGenesis) -> Result<()> {
        self.network_with_timeout(genesis, REQUEST_TIMEOUT)
    }
    fn network_with_timeout(&self, genesis: &ApplicationGenesis, timeout: Duration) -> Result<()> {
        let remote = self.request_with_timeout(&Request::GetNetwork, timeout)?;
        let ledger = genesis.ledger();
        for (field, wanted) in [
            ("network_id_hex", ledger.context().network),
            ("config_hash_hex", ledger.context().config),
            ("profile_id_hex", ledger.context().profile),
            ("genesis_hash_hex", ledger.genesis_hash()),
            ("engine_genesis_sha256_hex", genesis.engine_sha256()),
        ] {
            if remote_id(&remote, field)? != wanted {
                return Err(CliError::Evidence);
            }
        }
        let mode = match ledger.descriptor().mode() {
            Mode::Cec => "cec",
            Mode::BftControl => "bft-control",
        };
        if remote["mode"].as_str() != Some(mode)
            || cec_api::decode(text(&remote, "network_descriptor_b64")?, 1024 * 1024)?
                != ledger.descriptor().bytes()
            || cec_api::decode(text(&remote, "crypto_profile_b64")?, 1024 * 1024)?
                != read_public(&self.crypto_profile, 1024 * 1024)?
        {
            return Err(CliError::Evidence);
        }
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct LocalRequest {
    address: String,
    amount: u64,
}
fn payment_request(path: &Path, network: &Id) -> Result<PaymentRequest> {
    // The amount and receiver are local private inputs, never process arguments
    // or API parameters. Do not include parser diagnostics in public errors.
    let raw = Zeroizing::new(secret_store::read_private(path, 1024)?);
    let request: LocalRequest = serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
    Ok(PaymentRequest::from_address(
        &request.address,
        network,
        request.amount,
    )?)
}

fn read_public(path: &Path, max: usize) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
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
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or(CliError::Evidence)
}
fn remote_id(value: &Value, key: &str) -> Result<Id> {
    cec_api::id(text(value, key)?).map_err(|_| CliError::Evidence)
}

/// Cache files contain only complete public native block/commit JSON. A second
/// wallet using the same cache must wait; no overlapping partial file reads.
struct CacheLock(File);
impl CacheLock {
    fn open(config: &Config) -> Result<Self> {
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
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&path)
                .map_err(|_| CliError::Io)?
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

#[derive(Deserialize)]
struct Checkpoint {
    height: u64,
    block_json_b64: String,
    commit_json_b64: String,
}
#[derive(Deserialize)]
struct Page {
    checkpoints: Vec<Checkpoint>,
    next_height: u64,
    tip_height: u64,
}

fn request_stream_checkpoint_with_retry<F>(
    from_height: u64,
    action_deadline: Instant,
    timings: &mut CommandTimings,
    backoff: Duration,
    mut request: F,
) -> Result<Value>
where
    F: FnMut(Duration) -> Result<Value>,
{
    let started = Instant::now();
    if started >= action_deadline {
        return Err(CliError::HistorySyncDeadline);
    }
    let request_deadline = started
        .checked_add(REQUEST_TIMEOUT)
        .unwrap_or(action_deadline)
        .min(action_deadline);
    let mut pending_busy: Option<(Instant, Instant)> = None;

    loop {
        // Sample at the last possible point before invoking the request. A
        // retry whose backoff crossed the deadline is not counted as started.
        let request_started = Instant::now();
        let Some(remaining) = request_deadline
            .checked_duration_since(request_started)
            .filter(|duration| !duration.is_zero())
        else {
            if let Some((busy_started, busy_finished)) = pending_busy.take() {
                timings.record_history_read_busy(from_height, busy_started, busy_finished, None)?;
            }
            return Err(CliError::HistorySyncDeadline);
        };
        let result = request(remaining);
        if let Some((busy_started, busy_finished)) = pending_busy.take() {
            // The next request really started, so retain this BUSY with the
            // exact beginning of its retry even though it has now returned.
            timings.record_history_read_busy(
                from_height,
                busy_started,
                busy_finished,
                Some(request_started),
            )?;
        }
        match result {
            Ok(value) => return Ok(value),
            Err(CliError::Api(Code::Busy)) => {
                let finished = Instant::now();
                if timings.history_read_retries_remaining().unwrap_or(0) == 0 {
                    timings.record_history_read_busy(
                        from_height,
                        request_started,
                        finished,
                        None,
                    )?;
                    return Err(CliError::Api(Code::Busy));
                }
                let remaining = request_deadline
                    .checked_duration_since(finished)
                    .unwrap_or_default();
                if remaining.is_zero() || remaining <= backoff {
                    timings.record_history_read_busy(
                        from_height,
                        request_started,
                        finished,
                        None,
                    )?;
                    return Err(CliError::HistorySyncDeadline);
                }

                pending_busy = Some((request_started, finished));
                thread::sleep(backoff);
            }
            Err(error) => return Err(error),
        }
    }
}

fn download_history(config: &Config, mut timings: Option<&mut CommandTimings>) -> Result<u64> {
    let history_started = crate::bench_events::start("history_download");
    let mut next = 1;
    let mut target = None;
    let mut total = 0usize;
    loop {
        // A single entry keeps two base64-encoded bounded native JSON objects
        // below the shared HTTP client limit regardless of page aggregation.
        let request = Request::StreamCheckpoints {
            from_height: next,
            limit: 1,
        };
        let value = if let Some(timings) = timings.as_deref_mut() {
            if let Some(deadline) = timings.history_read_retry_deadline() {
                request_stream_checkpoint_with_retry(
                    next,
                    deadline,
                    timings,
                    HISTORY_SYNC_RETRY_BACKOFF,
                    |timeout| config.request_with_timeout(&request, timeout),
                )?
            } else {
                config.request(&request)?
            }
        } else {
            config.request(&request)?
        };
        let page: Page = serde_json::from_value(value).map_err(|_| CliError::Evidence)?;
        if page.tip_height > MAX_HEIGHT || page.checkpoints.len() > 1 {
            return Err(CliError::Limit);
        }
        let end = *target.get_or_insert(page.tip_height);
        if page.tip_height < end {
            return Err(CliError::Evidence);
        }
        if end == 0 {
            if next != 1 || !page.checkpoints.is_empty() || page.next_height != 1 {
                return Err(CliError::Evidence);
            }
            crate::bench_events::end("history_download", history_started);
            return Ok(0);
        }
        if page.checkpoints.len() != 1 || page.next_height != next + 1 {
            return Err(CliError::Evidence);
        }
        let checkpoint = &page.checkpoints[0];
        if checkpoint.height != next {
            return Err(CliError::Evidence);
        }
        let block = cec_api::decode(&checkpoint.block_json_b64, MAX_BLOCK)?;
        let commit = cec_api::decode(&checkpoint.commit_json_b64, MAX_COMMIT)?;
        total = total
            .checked_add(block.len())
            .and_then(|n| n.checked_add(commit.len()))
            .ok_or(CliError::Limit)?;
        if total > MAX_HISTORY_BYTES {
            return Err(CliError::Limit);
        }
        secret_store::atomic_replace(&config.history_cache, &format!("block-{next}.json"), &block)?;
        secret_store::atomic_replace(
            &config.history_cache,
            &format!("commit-{next}.json"),
            &commit,
        )?;
        if next == end {
            crate::bench_events::end("history_download", history_started);
            return Ok(end);
        }
        next += 1;
    }
}

fn synchronize(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    offline: Option<u64>,
    mut timings: Option<&mut CommandTimings>,
) -> Result<u64> {
    if let Some(timings) = timings.as_deref_mut() {
        timings.start_benchmark_history_retry()?;
    }
    let _cache = CacheLock::open(config)?;
    let retry_deadline = timings
        .as_deref()
        .and_then(CommandTimings::history_read_retry_deadline);
    let height = if let Some(height) = offline {
        if height > MAX_HEIGHT {
            return Err(CliError::Limit);
        }
        // Bound even pre-existing public cache input before the native process.
        let mut total = 0usize;
        for h in 1..=height {
            for (name, max) in [
                (format!("block-{h}.json"), MAX_BLOCK),
                (format!("commit-{h}.json"), MAX_COMMIT),
            ] {
                total = total
                    .checked_add(read_public(&config.history_cache.join(name), max)?.len())
                    .ok_or(CliError::Limit)?;
                if total > MAX_HISTORY_BYTES {
                    return Err(CliError::Limit);
                }
            }
        }
        height
    } else {
        if let Some(deadline) = retry_deadline {
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .filter(|duration| !duration.is_zero())
                .ok_or(CliError::HistorySyncDeadline)?;
            config.network_with_timeout(genesis, remaining.min(REQUEST_TIMEOUT))?;
            download_history(config, timings)?
        } else {
            config.network(genesis)?;
            download_history(config, None)?
        }
    };
    let crypto = genesis.crypto();
    if height == 0 {
        wallet.initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())?;
    } else {
        let replay_started =
            crate::bench_events::start("history_native_verification_ledger_replay");
        let replay = VerifiedReplay::replay(
            genesis,
            &config.native_observer,
            &config.engine_genesis_file,
            &config.history_cache,
            height,
        )
        .map_err(|_| CliError::History)?;
        crate::bench_events::end("history_native_verification_ledger_replay", replay_started);
        wallet.scan(&crypto, &replay)?;
    }
    Ok(height)
}

pub struct Outcome {
    pub value: Value,
    pub exit_code: u8,
}
fn success(value: Value) -> Outcome {
    Outcome {
        value,
        exit_code: 0,
    }
}

fn submit(
    config: &Config,
    submission: Submission,
    mut timings: Option<&mut CommandTimings>,
) -> Outcome {
    let tx = hex::encode(submission.tx_id());
    if let Some(timings) = timings.as_deref_mut() {
        timings.set_tx(*submission.tx_id());
    }
    let request = Request::SubmitPayment {
        payment_b64: cec_api::encode(submission.bytes()),
    };
    // This is the client HTTP-attempt boundary, after durable preparation. It
    // makes no claim about first wire byte, remote receipt, or finality.
    command_mark(&mut timings, CommandStage::SubmitRequestStarted);
    let result = config.request(&request);
    command_mark(&mut timings, CommandStage::SubmitRequestComplete);
    let (admitted, code) = match result {
        Ok(value)
            if value["tx_id_hex"].as_str() == Some(&tx)
                && matches!(
                    value["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                ) =>
        {
            (true, None)
        }
        Ok(_) => (false, Some("INVALID_REMOTE_EVIDENCE".to_owned())),
        Err(error) => (false, Some(error.to_string())),
    };
    // Even an affirmative endpoint response is not finality. Exact local bytes
    // remain available after every transport/decoding/remote rejection outcome.
    Outcome {
        value: json!({"tx_id_hex": tx, "state": "PENDING_UNKNOWN", "admission_reported": admitted,
            "code": code, "retry_exact_bytes": true}),
        exit_code: u8::from(!admitted),
    }
}

fn parse_options(args: &[String]) -> Result<BTreeMap<&str, &str>> {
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
fn take<'a>(values: &mut BTreeMap<&str, &'a str>, key: &str) -> Result<&'a str> {
    values.remove(key).ok_or(CliError::Command)
}
fn done(values: &BTreeMap<&str, &str>) -> Result<()> {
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

/// Execute send/scan with bounded retry of read-only checkpoint history BUSY
/// responses. The deadline is absolute in the caller's monotonic clock domain.
/// Ordinary callers should keep using `run_with_timings`, which retains v1.
pub fn run_with_timings_history_retry(
    args: &[String],
    timings: &mut CommandTimings,
    deadline: Instant,
) -> Result<Outcome> {
    timings.begin_with_history_read_retry(deadline)?;
    let result = if args
        .first()
        .is_some_and(|command| matches!(command.as_str(), "send" | "scan"))
    {
        run_inner(args, Some(timings))
    } else {
        Err(CliError::Command)
    };
    finish_timed_run(result, timings)
}

/// Executable-only benchmark opt-in. Ordinary APIs keep their original retry
/// scope; no retry applies to submission, receipt verification, or wallet state.
fn run_benchmark_with_timings(args: &[String], timings: &mut CommandTimings) -> Result<Outcome> {
    if args
        .first()
        .is_some_and(|command| matches!(command.as_str(), "send" | "receive" | "scan" | "status"))
    {
        timings.begin_benchmark();
        let result = run_inner(args, Some(timings));
        finish_timed_run(result, timings)
    } else {
        run_with_timings(args, timings)
    }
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

fn run_inner(args: &[String], mut timings: Option<&mut CommandTimings>) -> Result<Outcome> {
    let (command, rest) = args.split_first().ok_or(CliError::Command)?;
    if let Some(timings) = timings.as_deref_mut() {
        timings.command(command);
    }
    let mut options = parse_options(rest)?;
    match command.as_str() {
        "create" => {
            let dir = Path::new(take(&mut options, "--wallet-dir")?);
            let keyring = Path::new(take(&mut options, "--keyring-dir")?);
            let network = cec_api::id(take(&mut options, "--network-id")?)?;
            let profile = cec_api::id(take(&mut options, "--profile-id")?)?;
            done(&options)?;
            let mut wallet = Wallet::create(dir, keyring, network, profile)?;
            Ok(success(
                json!({"state":"CREATED", "address":wallet.receiver()?}),
            ))
        }
        "restore" => {
            let kind = take(&mut options, "--kind")?;
            let dir = Path::new(take(&mut options, "--wallet-dir")?);
            let keyring = Path::new(take(&mut options, "--keyring-dir")?);
            let archive = Path::new(take(&mut options, "--archive")?);
            match kind {
                "journal" => {
                    done(&options)?;
                    let _wallet = Wallet::restore_journal(dir, keyring, archive)?;
                    Ok(success(json!({"state":"JOURNAL_RESTORED_RESCAN_REQUIRED"})))
                }
                "seed" => {
                    let source = Path::new(take(&mut options, "--source-keyring")?);
                    done(&options)?;
                    let _wallet = Wallet::restore_seed(dir, keyring, source, archive)?;
                    Ok(success(
                        json!({"state":"GUARDED_SEED_RECOVERY_RESCAN_REQUIRED"}),
                    ))
                }
                _ => Err(CliError::Command),
            }
        }
        "address" | "export" | "scan" | "status" | "send" | "receive" | "retry" => {
            let config = Config::read(Path::new(take(&mut options, "--config")?))?;
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(config.proof_threads)
                .build()
                .map_err(|_| CliError::Limit)?;
            pool.install(|| configured(command, options, &config, timings))
        }
        _ => Err(CliError::Command),
    }
}

fn configured(
    command: &str,
    mut options: BTreeMap<&str, &str>,
    config: &Config,
    mut timings: Option<&mut CommandTimings>,
) -> Result<Outcome> {
    // Validate all syntax before opening or writing private state.
    let output = if command == "export" {
        Some((
            take(&mut options, "--kind")?,
            Path::new(take(&mut options, "--output")?),
        ))
    } else {
        None
    };
    if output.is_some_and(|(kind, _)| !matches!(kind, "journal" | "seed")) {
        return Err(CliError::Command);
    }
    let request = if matches!(command, "send" | "receive") {
        Some(Path::new(take(&mut options, "--request")?))
    } else {
        None
    };
    let tx = if matches!(command, "receive" | "retry") {
        Some(cec_api::id(take(&mut options, "--tx-id")?)?)
    } else {
        None
    };
    let offline = if matches!(command, "scan" | "status") {
        options
            .remove("--offline-height")
            .map(str::parse::<u64>)
            .transpose()
            .map_err(|_| CliError::Command)?
    } else {
        None
    };
    done(&options)?;
    command_mark(&mut timings, CommandStage::WalletOpenStarted);
    let mut wallet = Wallet::open(&config.wallet_dir, &config.keyring_dir)?;
    command_mark(&mut timings, CommandStage::WalletOpenComplete);
    if command == "address" {
        return Ok(success(json!({"address":wallet.receiver()?})));
    }
    if let Some((kind, path)) = output {
        match kind {
            "journal" => wallet.export_journal(path)?,
            "seed" => wallet.export_seed(path)?,
            _ => return Err(CliError::Command),
        }
        return Ok(success(
            json!({"state":"ENCRYPTED_BACKUP_CREATED", "kind":kind}),
        ));
    }
    command_mark(&mut timings, CommandStage::BootstrapStarted);
    let initialization_started = crate::bench_events::start("crypto_genesis_initialization");
    let genesis = config.bootstrap()?;
    crate::bench_events::end("crypto_genesis_initialization", initialization_started);
    command_mark(&mut timings, CommandStage::BootstrapComplete);
    wallet.check_network(genesis.ledger())?;
    if command == "retry" {
        config.network(&genesis)?;
        return Ok(submit(
            config,
            wallet.retry(&tx.ok_or(CliError::Command)?)?,
            timings,
        ));
    }
    let request = request
        .map(|path| payment_request(path, &genesis.ledger().context().network))
        .transpose()?;
    command_mark(&mut timings, CommandStage::HistorySyncStarted);
    let height = synchronize(
        &mut wallet,
        config,
        &genesis,
        offline,
        timings.as_deref_mut(),
    )?;
    command_mark(&mut timings, CommandStage::HistorySyncComplete);
    let crypto = genesis.crypto();
    match command {
        "scan" => Ok(success(
            json!({"state":"INDEPENDENT_SCAN_COMPLETE", "height":height}),
        )),
        "status" => {
            let balances = wallet.balances()?;
            // Private values are displayed only by this explicit local command.
            // Node responses, default diagnostics and scan/send outputs omit them.
            Ok(success(json!({"height":height, "balances_atomic": {
                "SPENDABLE":balances.spendable.to_string(),
                "FINAL_NOT_YET_SPENDABLE":balances.final_not_yet_spendable.to_string(),
                "PENDING":balances.pending.to_string(),
                "GUARDED_SEED_RECOVERY":balances.guarded.to_string()},
                "pending_tx_ids":wallet.pending_ids().map(hex::encode).collect::<Vec<_>>() })))
        }
        "send" => {
            let request = request.ok_or(CliError::Command)?;
            let submission = if let Some(timings) = timings.as_deref_mut() {
                wallet.prepare_payment_with_timings(&crypto, &request, &mut timings.preparation)?
            } else {
                wallet.prepare_payment(&crypto, &request)?
            };
            Ok(submit(config, submission, timings))
        }
        "receive" => {
            let tx = tx.ok_or(CliError::Command)?;
            if genesis.ledger().descriptor().mode() == Mode::BftControl {
                command_mark(&mut timings, CommandStage::RecipientVerificationStarted);
                wallet.receive_checkpointed(&tx, request.as_ref().ok_or(CliError::Command)?)?;
                command_mark(&mut timings, CommandStage::RecipientVerificationComplete);
                if let Some(timings) = timings.as_deref_mut() {
                    timings.set_tx(tx);
                }
                return Ok(success(
                    json!({"tx_id_hex":hex::encode(tx),"state":"CHECKPOINTED",
                    "checkpoint_height_verified":height}),
                ));
            }
            command_mark(&mut timings, CommandStage::ReceiptFetchStarted);
            let value = config.request(&Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind: ArtifactKind::Receipt,
            })?;
            command_mark(&mut timings, CommandStage::ReceiptFetchComplete);
            if remote_id(&value, "tx_id_hex")? != tx || value["kind"].as_str() != Some("receipt") {
                return Err(CliError::Evidence);
            }
            let receipt = cec_api::decode(
                text(&value, "artifact_b64")?,
                genesis.ledger().descriptor().limits().max_frame_bytes,
            )?;
            command_mark(&mut timings, CommandStage::RecipientVerificationStarted);
            if wallet.receive_final(&crypto, &receipt, request.as_ref())? != tx {
                return Err(CliError::Evidence);
            }
            command_mark(&mut timings, CommandStage::RecipientVerificationComplete);
            if let Some(timings) = timings {
                timings.set_tx(tx);
            }
            let spendable = if crate::bench_events::enabled() {
                Some(
                    wallet
                        .received_spendability(&tx, request.as_ref().ok_or(CliError::Command)?)?,
                )
            } else {
                None
            };
            let state = if wallet
                .ledger
                .as_ref()
                .is_some_and(|ledger| ledger.applied().contains_key(&tx))
            {
                "CHECKPOINTED"
            } else {
                "FINAL_NOT_YET_SPENDABLE"
            };
            let mut value = json!({"tx_id_hex":hex::encode(tx),"state":state,"receipt_independently_verified":true,
                "checkpoint_height_verified":height});
            if let Some(spendable) = spendable {
                value["received_spendable"] = json!(spendable);
            }
            Ok(success(value))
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
            "cec-wallet create --wallet-dir DIR --keyring-dir DIR --network-id HEX --profile-id HEX\ncec-wallet address|scan|status --config FILE [--offline-height N (scan/status only)]\ncec-wallet send --config FILE --request PRIVATE_JSON\ncec-wallet receive --config FILE --request PRIVATE_JSON --tx-id HEX\ncec-wallet retry --config FILE --tx-id HEX\ncec-wallet export --config FILE --kind journal|seed --output NEW_AGE_FILE\ncec-wallet restore --kind journal|seed --wallet-dir NEW_DIR --keyring-dir DIR --archive AGE_FILE [--source-keyring DIR (seed only)]"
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
        let result = run_benchmark_with_timings(&args, &mut timings);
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
    use super::*;
    #[test]
    fn strict_cli_rejects_unknown_duplicate_and_secret_options() {
        let args = ["--tx-id", "a", "--tx-id", "b"].map(str::to_owned);
        assert!(parse_options(&args).is_err());
        let args = ["create", "--seed", "forbidden"].map(str::to_owned);
        assert!(run(&args).is_err());
        assert!(
            serde_json::from_str::<LocalRequest>(
                r#"{"address":"unused","amount":1,"seed":"forbidden"}"#
            )
            .is_err()
        );
        assert!(
            serde_json::from_str::<LocalRequest>(r#"{"address":"unused","amount":1,"amount":2}"#)
                .is_err()
        );
        assert!(
            serde_json::from_str::<LocalRequest>(r#"{"address":"unused","amount":1.0}"#).is_err()
        );
    }

    #[test]
    fn opt_in_in_process_timings_preserve_partial_failure_without_private_arguments() {
        let canary = "PUBLIC_SYNTHETIC_PRIVATE_ARGUMENT_CANARY";
        let args = [canary, "--request", canary].map(str::to_owned);
        let mut trace = CommandTimings::new(std::time::Instant::now());
        let plain = run(&args).err().unwrap().to_string();
        let observed = run_with_timings(&args, &mut trace)
            .err()
            .unwrap()
            .to_string();
        assert!(plain == observed);
        assert!(trace.succeeded() == Some(false));
        assert!(trace.offset(CommandStage::Started).is_some());
        assert!(trace.offset(CommandStage::Finished) >= trace.offset(CommandStage::Started));
        assert!(trace.offset(CommandStage::SubmitRequestStarted).is_none());
        let value = trace.public_json().unwrap();
        assert_eq!(value["schema"], "cec-wallet-command-timings-v1");
        assert!(value.get("history_read_retry").is_none());
        assert_eq!(value.as_object().unwrap().len(), 7);
        for key in [
            "schema",
            "clock",
            "command",
            "succeeded",
            "error_code",
            "tx_id_hex",
            "offsets_ns",
        ] {
            assert!(value.as_object().unwrap().contains_key(key));
        }
        assert!(value["command"] == "invalid");
        assert!(value["tx_id_hex"].is_null());
        assert!(value["offsets_ns"]["native_proof_complete"].is_null());
        assert!(!serde_json::to_string(&value).unwrap().contains(canary));
        trace.set_tx([42; 32]);
        trace.mark(CommandStage::SubmitRequestComplete);
        assert!(run_with_timings(&[], &mut trace).is_err());
        assert!(trace.tx_id().is_none());
        assert!(trace.offset(CommandStage::SubmitRequestComplete).is_none());
        let reset = trace.public_json().unwrap();
        assert_eq!(reset["schema"], "cec-wallet-command-timings-v1");
        assert!(reset.get("history_read_retry").is_none());
        assert_eq!(reset.as_object().unwrap().len(), 7);
        assert!(reset["command"].is_null());
    }

    #[test]
    fn benchmark_history_retry_is_armed_at_history_only_and_ordinary_reuse_resets_it() {
        let mut timings = CommandTimings::new(Instant::now());
        timings.begin_benchmark();
        assert!(timings.history_read_retry_deadline().is_none());
        timings.mark(CommandStage::WalletOpenComplete);
        let before = Instant::now();
        timings.start_benchmark_history_retry().unwrap();
        let after = Instant::now();
        let deadline = timings.history_read_retry_deadline().unwrap();
        assert!(deadline >= before + Duration::from_secs(20));
        assert!(deadline <= after + Duration::from_secs(20));
        assert_eq!(timings.history_read_retries_remaining(), Some(8));
        assert!(timings.offset(CommandStage::WalletOpenComplete).is_some());
        let mut calls = 0;
        request_stream_checkpoint_with_retry(1, deadline, &mut timings, Duration::ZERO, |_| {
            calls += 1;
            if calls == 1 {
                Err(CliError::Api(Code::Busy))
            } else {
                Ok(json!({"tip_height":0}))
            }
        })
        .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(timings.history_read_retries_remaining(), Some(7));
        let trace = timings.public_json().unwrap();
        assert_eq!(
            trace["history_read_retry"]["busy"]
                .as_array()
                .unwrap()
                .len(),
            1
        );
        assert!(trace["offsets_ns"]["native_proof_started"].is_null());
        assert!(trace["offsets_ns"]["submit_request_started"].is_null());
        assert!(run_with_timings(&[], &mut timings).is_err());
        timings.start_benchmark_history_retry().unwrap();
        assert!(timings.history_read_retry_deadline().is_none());
        assert_eq!(
            timings.public_json().unwrap()["schema"],
            "cec-wallet-command-timings-v1"
        );
    }

    #[test]
    fn benchmark_history_wrapper_preserves_failure_without_phantom_history_or_proof() {
        for command in ["send", "receive", "scan", "status"] {
            let mut timings = CommandTimings::new(Instant::now());
            assert!(run_benchmark_with_timings(&[command.to_owned()], &mut timings).is_err());
            assert_eq!(timings.succeeded(), Some(false));
            assert!(timings.offset(CommandStage::Started).is_some());
            assert!(timings.offset(CommandStage::Finished).is_some());
            assert!(timings.offset(CommandStage::WalletOpenStarted).is_none());
            assert!(timings.offset(CommandStage::SubmitRequestStarted).is_none());
            assert!(timings.history_read_retry_deadline().is_none());
            assert!(
                timings.public_json().unwrap()["offsets_ns"]["native_proof_complete"].is_null()
            );
        }
    }

    fn retry_test_timings(deadline: Instant) -> CommandTimings {
        let mut timings = CommandTimings::new(Instant::now());
        timings.begin_with_history_read_retry(deadline).unwrap();
        timings
    }

    #[test]
    fn history_busy_retry_succeeds_once_and_records_busy_before_read_only_completion() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let value =
            request_stream_checkpoint_with_retry(7, deadline, &mut timings, Duration::ZERO, |_| {
                calls += 1;
                if calls == 1 {
                    Err(CliError::Api(Code::Busy))
                } else {
                    Ok(json!({"height": 7}))
                }
            })
            .unwrap();
        assert_eq!(calls, 2);
        assert_eq!(value["height"], 7);
        let public = timings.public_json().unwrap();
        assert_eq!(public["schema"], "cec-wallet-command-timings-v2");
        assert_eq!(
            public["history_read_retry"]["schema"],
            "cec-wallet-history-read-retry-v1"
        );
        assert_eq!(public["history_read_retry"].as_object().unwrap().len(), 6);
        assert_eq!(public["history_read_retry"]["retry_limit"], 8);
        let busy = &public["history_read_retry"]["busy"];
        assert_eq!(busy.as_array().unwrap().len(), 1);
        assert_eq!(busy[0].as_object().unwrap().len(), 6);
        assert_eq!(busy[0]["attempt"], 1);
        assert_eq!(busy[0]["from_height"], 7);
        assert_eq!(busy[0]["code"], "BUSY");
        assert!(
            busy[0]["started_ns"].as_u64().unwrap() <= busy[0]["finished_ns"].as_u64().unwrap()
        );
        assert!(
            busy[0]["retry_started_ns"].as_u64().unwrap()
                >= busy[0]["finished_ns"].as_u64().unwrap()
        );
        assert!(timings.offset(CommandStage::SubmitRequestStarted).is_none());
        assert!(
            timings
                .preparation()
                .offset(crate::WalletStage::PrepareStarted)
                .is_none()
        );
    }

    #[test]
    fn history_busy_retry_exhaustion_retains_ninth_busy_without_retry() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let error = request_stream_checkpoint_with_retry(
            11,
            deadline,
            &mut timings,
            Duration::ZERO,
            |_| {
                calls += 1;
                Err(CliError::Api(Code::Busy))
            },
        )
        .unwrap_err();
        assert!(matches!(error, CliError::Api(Code::Busy)));
        assert_eq!(calls, 9);
        let busy = timings.public_json().unwrap()["history_read_retry"]["busy"].clone();
        let rows = busy.as_array().unwrap();
        assert_eq!(rows.len(), 9);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row["attempt"], index as u64 + 1);
            assert_eq!(row["from_height"], 11);
            assert_eq!(row["code"], "BUSY");
            assert_eq!(row["retry_started_ns"].is_u64(), index < 8);
        }
    }

    #[test]
    fn history_retry_budget_is_shared_across_pages_and_page_timeout_only_decreases() {
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut timings = retry_test_timings(deadline);
        for height in 1..=8 {
            let mut calls = 0;
            let result = request_stream_checkpoint_with_retry(
                height,
                deadline,
                &mut timings,
                Duration::ZERO,
                |_| {
                    calls += 1;
                    if calls == 1 {
                        Err(CliError::Api(Code::Busy))
                    } else {
                        Ok(json!({"height": height}))
                    }
                },
            )
            .unwrap();
            assert_eq!(result["height"], height);
            assert_eq!(calls, 2);
        }

        let mut calls = 0;
        let error =
            request_stream_checkpoint_with_retry(9, deadline, &mut timings, Duration::ZERO, |_| {
                calls += 1;
                Err(CliError::Api(Code::Busy))
            })
            .unwrap_err();
        assert!(matches!(error, CliError::Api(Code::Busy)));
        assert_eq!(calls, 1);
        let rows = timings.public_json().unwrap()["history_read_retry"]["busy"].clone();
        let rows = rows.as_array().unwrap();
        assert_eq!(rows.len(), 9);
        for (index, row) in rows.iter().enumerate() {
            assert_eq!(row["attempt"], index as u64 + 1);
            assert_eq!(row["from_height"], index as u64 + 1);
            assert_eq!(row["retry_started_ns"].is_u64(), index < 8);
        }

        // Each page has one original 90-second budget. A retry within the page
        // receives only the remainder; it does not get a fresh 90 seconds.
        let deadline = Instant::now() + Duration::from_secs(120);
        let mut timings = retry_test_timings(deadline);
        let mut timeouts = Vec::new();
        let _ = request_stream_checkpoint_with_retry(
            10,
            deadline,
            &mut timings,
            Duration::from_millis(5),
            |timeout| {
                timeouts.push(timeout);
                if timeouts.len() == 1 {
                    Err(CliError::Api(Code::Busy))
                } else {
                    Ok(json!({}))
                }
            },
        )
        .unwrap();
        assert_eq!(timeouts.len(), 2);
        assert!(timeouts[0] <= REQUEST_TIMEOUT);
        assert!(timeouts[1] < timeouts[0]);
    }

    #[test]
    fn history_busy_retry_deadline_and_nonbusy_are_not_retried() {
        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let error = request_stream_checkpoint_with_retry(
            1,
            deadline,
            &mut timings,
            Duration::from_secs(10),
            |_| {
                calls += 1;
                Err(CliError::Api(Code::Busy))
            },
        )
        .unwrap_err();
        assert!(matches!(error, CliError::HistorySyncDeadline));
        assert_eq!(calls, 1);
        let public = timings.public_json().unwrap();
        let busy = &public["history_read_retry"]["busy"];
        assert_eq!(busy.as_array().unwrap().len(), 1);
        assert!(busy[0]["retry_started_ns"].is_null());

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let error =
            request_stream_checkpoint_with_retry(2, deadline, &mut timings, Duration::ZERO, |_| {
                calls += 1;
                Err(CliError::Api(Code::Unavailable))
            })
            .unwrap_err();
        assert!(matches!(error, CliError::Api(Code::Unavailable)));
        assert_eq!(calls, 1);
        assert!(
            timings.public_json().unwrap()["history_read_retry"]["busy"]
                .as_array()
                .unwrap()
                .is_empty()
        );

        let deadline = Instant::now() + Duration::from_secs(5);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let error =
            request_stream_checkpoint_with_retry(3, deadline, &mut timings, Duration::ZERO, |_| {
                calls += 1;
                Err(CliError::Wallet(WalletError::Busy))
            })
            .unwrap_err();
        assert!(matches!(error, CliError::Wallet(WalletError::Busy)));
        assert_eq!(calls, 1);
        assert!(
            timings.public_json().unwrap()["history_read_retry"]["busy"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn history_retry_does_not_invoke_a_request_after_deadline() {
        let deadline = Instant::now() - Duration::from_millis(1);
        let mut timings = retry_test_timings(deadline);
        let mut calls = 0;
        let error =
            request_stream_checkpoint_with_retry(1, deadline, &mut timings, Duration::ZERO, |_| {
                calls += 1;
                Ok(json!({}))
            })
            .unwrap_err();
        assert!(matches!(error, CliError::HistorySyncDeadline));
        assert_eq!(calls, 0);
        assert!(
            timings.public_json().unwrap()["history_read_retry"]["busy"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn history_retry_opt_in_refuses_non_send_scan_commands() {
        for command in ["create", "address", "receive", "status", "retry"] {
            let deadline = Instant::now() + Duration::from_secs(5);
            let mut timings = CommandTimings::new(Instant::now());
            let error =
                match run_with_timings_history_retry(&[command.to_owned()], &mut timings, deadline)
                {
                    Err(error) => error,
                    Ok(_) => panic!("unsupported command unexpectedly succeeded"),
                };
            assert!(matches!(error, CliError::Command), "{command}");
            let public = timings.public_json().unwrap();
            assert_eq!(public["schema"], "cec-wallet-command-timings-v2");
            assert!(
                public["history_read_retry"]["busy"]
                    .as_array()
                    .unwrap()
                    .is_empty()
            );
            assert!(timings.offset(CommandStage::WalletOpenStarted).is_none());
        }
    }
}
