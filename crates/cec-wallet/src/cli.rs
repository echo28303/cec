//! Wallet process composition. HTTP returns public evidence; only the pinned
//! native observer and independent CEC replay can make notes spendable.
use crate::{
    CommandStage, CommandTimings, OperationStatus, PaymentRequest, Submission, Wallet, WalletError,
    secret_store, timings::command_mark,
};
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{ArtifactKind, Code, Request, http::post_blocking};
use cec_core::Id;
use cec_crypto::ProfileArtifacts;
use cec_ledger::Mode;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    process::ExitCode,
    sync::{Arc, OnceLock},
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
// Native block JSON base64 encodes Data again inside the checkpoint page.
// The engine checks a combined block/commit page below 48 MiB before the
// outer encoding, leaving finite headroom under the 64 MiB HTTP envelope.
const MAX_BLOCK: usize = 48 * 1024 * 1024;
const MAX_COMMIT: usize = 4 * 1024 * 1024;
// Native heights use the actual signed int64 representation. Work is bounded
// by per-frame sizes and finite command deadlines, never cumulative lifetime.
const MAX_NATIVE_HEIGHT: u64 = i64::MAX as u64;
const HISTORY_JOB_TIMEOUT: Duration = Duration::from_secs(1800);
const REQUEST_TIMEOUT: Duration = Duration::from_secs(90);
const HISTORY_SYNC_RETRY_BACKOFF: Duration = Duration::from_millis(100);
const MAX_OBSERVATION_JOB: usize = 1024 * 1024;
const MAX_OBSERVATION_OUTPUT: usize = 4 * 1024 * 1024;
const MAX_OBSERVATION_TARGETS: usize = 1000;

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
        // Legacy CLI owns only a legacy store. A Joint caller must first check
        // its immutable encrypted pin, including when configuration removed the
        // private selection. Config alone cannot grant direct-network fallback.
        if self.private_network.is_some()
            || !crate::runtime_daemon::legacy_transport_allowed(&self.keyring_dir)
        {
            return Err(CliError::Configuration);
        }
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
fn text<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value[key].as_str().ok_or(CliError::Evidence)
}
fn remote_id(value: &Value, key: &str) -> Result<Id> {
    cec_api::id(text(value, key)?).map_err(|_| CliError::Evidence)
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
    let deadline = timings
        .as_deref()
        .and_then(CommandTimings::history_read_retry_deadline)
        .unwrap_or_else(|| Instant::now() + HISTORY_JOB_TIMEOUT);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .filter(|value| !value.is_zero())
            .ok_or(CliError::HistorySyncDeadline)?;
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
                config.request_with_timeout(&request, remaining.min(REQUEST_TIMEOUT))?
            }
        } else {
            config.request_with_timeout(&request, remaining.min(REQUEST_TIMEOUT))?
        };
        let page: Page = serde_json::from_value(value).map_err(|_| CliError::Evidence)?;
        if page.tip_height > MAX_NATIVE_HEIGHT || page.checkpoints.len() > 1 {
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
        if page.checkpoints.len() != 1
            || page.next_height != next.checked_add(1).ok_or(CliError::Limit)?
        {
            return Err(CliError::Evidence);
        }
        let checkpoint = &page.checkpoints[0];
        if checkpoint.height != next {
            return Err(CliError::Evidence);
        }
        let block = cec_api::decode(&checkpoint.block_json_b64, MAX_BLOCK)?;
        let commit = cec_api::decode(&checkpoint.commit_json_b64, MAX_COMMIT)?;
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
        next = next.checked_add(1).ok_or(CliError::Limit)?;
    }
}

pub(crate) fn synchronize(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    offline: Option<u64>,
    timings: Option<&mut CommandTimings>,
) -> Result<u64> {
    Ok(synchronize_snapshot(wallet, config, genesis, offline, timings)?.height)
}

struct HistorySnapshot {
    height: u64,
    native_tip: Option<Id>,
    block_file_hashes: BTreeMap<u64, Id>,
}

fn synchronize_snapshot(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    offline: Option<u64>,
    timings: Option<&mut CommandTimings>,
) -> Result<HistorySnapshot> {
    synchronize_snapshot_until(wallet, config, genesis, offline, timings, None)
}

pub(crate) fn synchronize_until(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    deadline: Instant,
) -> Result<u64> {
    let mut timings = CommandTimings::new(Instant::now());
    timings.begin_with_history_read_retry(deadline)?;
    let snapshot = synchronize_snapshot_until(
        wallet,
        config,
        genesis,
        None,
        Some(&mut timings),
        Some(deadline),
    )?;
    if Instant::now() >= deadline {
        return Err(CliError::HistorySyncDeadline);
    }
    Ok(snapshot.height)
}

fn synchronize_snapshot_until(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    offline: Option<u64>,
    mut timings: Option<&mut CommandTimings>,
    replay_deadline: Option<Instant>,
) -> Result<HistorySnapshot> {
    if let Some(timings) = timings.as_deref_mut() {
        timings.start_benchmark_history_retry()?;
    }
    let _cache = CacheLock::open(config)?;
    let retry_deadline = timings
        .as_deref()
        .and_then(CommandTimings::history_read_retry_deadline);
    let height = if let Some(height) = offline {
        if height > MAX_NATIVE_HEIGHT {
            return Err(CliError::Limit);
        }
        // Bound even pre-existing public cache input before the native process.
        let deadline = retry_deadline.unwrap_or_else(|| Instant::now() + HISTORY_JOB_TIMEOUT);
        for h in 1..=height {
            if Instant::now() >= deadline {
                return Err(CliError::HistorySyncDeadline);
            }
            for (name, max) in [
                (format!("block-{h}.json"), MAX_BLOCK),
                (format!("commit-{h}.json"), MAX_COMMIT),
            ] {
                read_public(&config.history_cache.join(name), max)?;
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
    let (native_tip, block_file_hashes) = if height == 0 {
        wallet.initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())?;
        (None, BTreeMap::new())
    } else {
        let replay_started =
            crate::bench_events::start("history_native_verification_ledger_replay");
        let replay = if let Some(deadline) = replay_deadline {
            VerifiedReplay::replay_until(
                genesis,
                &config.native_observer,
                &config.engine_genesis_file,
                &config.history_cache,
                height,
                deadline,
            )
        } else {
            VerifiedReplay::replay(
                genesis,
                &config.native_observer,
                &config.engine_genesis_file,
                &config.history_cache,
                height,
            )
        }
        .map_err(|_| CliError::History)?;
        crate::bench_events::end("history_native_verification_ledger_replay", replay_started);
        wallet.scan(&crypto, &replay)?;
        (
            Some(replay.native_tip()),
            replay
                .blocks()
                .iter()
                .map(|block| (block.height, block.block_file_sha256))
                .collect(),
        )
    };
    Ok(HistorySnapshot {
        height,
        native_tip,
        block_file_hashes,
    })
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

pub(crate) fn submit(
    config: &Config,
    submission: Submission,
    mut timings: Option<&mut CommandTimings>,
) -> Outcome {
    let tx = hex::encode(submission.tx_id());
    if let Some(timings) = timings.as_deref_mut() {
        timings.set_tx(*submission.tx_id());
    }
    let payment_b64 = cec_api::encode(submission.bytes());
    let is_recovery = submission.bytes().get(114) == Some(&2);
    let request = if is_recovery {
        Request::SubmitRecovery { payment_b64 }
    } else {
        Request::SubmitPayment { payment_b64 }
    };
    // This is the client HTTP-attempt boundary, after durable preparation. It
    // makes no claim about first wire byte, remote receipt, or finality.
    command_mark(&mut timings, CommandStage::SubmitRequestStarted);
    let result = config.request(&request);
    command_mark(&mut timings, CommandStage::SubmitRequestComplete);
    let (admitted, code) = match result {
        Ok(value)
            if value["tx_id_hex"].as_str() == Some(&tx)
                && (matches!(
                    value["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                ) || (is_recovery && value["status"].as_str() == Some("SEALED"))) =>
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

fn semantic_state(status: OperationStatus) -> &'static str {
    match status {
        OperationStatus::Pending => "PENDING",
        OperationStatus::Resolving => "RESOLVING",
        OperationStatus::FinalNotYetSpendable => "FINAL_NOT_YET_SPENDABLE",
        OperationStatus::Checkpointed => "CHECKPOINTED",
        OperationStatus::Conflicted => "CONFLICTED",
        OperationStatus::Recovered => "RECOVERED",
        OperationStatus::Guarded => "GUARDED",
        OperationStatus::Unknown => "UNKNOWN",
    }
}

/// An absent artifact is informational only. A present artifact must pass the
/// wallet's independent native and certificate verification before it is used.
fn learn_available_receipt(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    tx: Id,
) -> Result<()> {
    let value = match config.request(&Request::GetArtifact {
        tx_id_hex: hex::encode(tx),
        kind: ArtifactKind::Receipt,
    }) {
        Ok(value) => value,
        Err(CliError::Api(Code::NotFound)) => return Ok(()),
        Err(error) => return Err(error),
    };
    if remote_id(&value, "tx_id_hex")? != tx || value["kind"].as_str() != Some("receipt") {
        return Err(CliError::Evidence);
    }
    let receipt = cec_api::decode(
        text(&value, "artifact_b64")?,
        genesis.ledger().descriptor().limits().max_frame_bytes,
    )?;
    if wallet.receive_final(&genesis.crypto(), &receipt, None)? != tx {
        return Err(CliError::Evidence);
    }
    Ok(())
}

fn resolve_operation(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    tx: Id,
) -> Result<Value> {
    if wallet.disk.recovery_v2 {
        return resolve_operation_v2(wallet, config, genesis, tx);
    }
    let initial = wallet.operation_state(&tx)?;
    if !wallet.recovery_eligible(&tx)? {
        return Ok(json!({"tx_id_hex":hex::encode(tx), "state":semantic_state(initial)}));
    }
    learn_available_receipt(wallet, config, genesis, tx)?;
    if let Some(recovery_tx) = wallet
        .disk
        .operations
        .iter()
        .find(|op| op.recovery_of == Some(tx))
        .map(|op| op.tx)
    {
        learn_available_receipt(wallet, config, genesis, recovery_tx)?;
    }
    let status = wallet.operation_state(&tx)?;
    if !wallet.recovery_eligible(&tx)? {
        return Ok(json!({"tx_id_hex":hex::encode(tx), "state":semantic_state(status)}));
    }
    let submission = match wallet.prepare_recovery(&genesis.crypto(), &tx) {
        Ok(submission) => submission,
        Err(WalletError::RecoveryGuarded | WalletError::Insufficient | WalletError::Limit) => {
            return Ok(json!({"tx_id_hex":hex::encode(tx), "state":"GUARDED",
                "code":"RECOVERY_AUTHORITY_UNAVAILABLE", "inputs_remain_locked":true}));
        }
        Err(error) => return Err(error.into()),
    };
    let recovery_tx = *submission.tx_id();
    let admitted = submit(config, submission, None);
    Ok(
        json!({"tx_id_hex":hex::encode(tx), "recovery_tx_id_hex":hex::encode(recovery_tx),
        "state":"RESOLVING", "inputs_remain_locked":true,
        "admission_reported":admitted.value["admission_reported"],
        "code":admitted.value["code"]}),
    )
}

fn resolve_operation_v2(
    wallet: &mut Wallet,
    config: &Config,
    genesis: &ApplicationGenesis,
    tx: Id,
) -> Result<Value> {
    // A genuine ordinary final can complete through existing sealed work.
    // Recovery kind-2 has no v2 fast receipt; only replay supplies its result.
    learn_available_receipt(wallet, config, genesis, tx)?;
    let mut work = Vec::new();
    for seal in wallet.recovery_work_ids(&tx, 16)? {
        let result = config.request(&Request::ResolveRecovery {
            seal_id_hex: hex::encode(seal),
        });
        let code = match result {
            Ok(value) if remote_id(&value, "seal_id_hex")? == seal => None,
            Ok(_) => Some("INVALID_REMOTE_EVIDENCE".to_owned()),
            Err(error) => Some(error.to_string()),
        };
        work.push(json!({"seal_id_hex":hex::encode(seal),"code":code}));
    }
    let status = wallet.operation_state(&tx)?;
    if status == OperationStatus::FinalNotYetSpendable {
        if !work.is_empty() {
            return Ok(
                json!({"tx_id_hex":hex::encode(tx),"state":semantic_state(status),"work":work,
                "code":"ORDINARY_FINAL_PROTECTED","inputs_remain_locked":true}),
            );
        }
        let exact = wallet.retry_final_original(&tx)?;
        let admitted = submit(config, exact, None);
        return Ok(
            json!({"tx_id_hex":hex::encode(tx),"state":semantic_state(status),
            "completion":"EXACT_ORIGINAL_RESUBMISSION","inputs_remain_locked":true,
            "admission_reported":admitted.value["admission_reported"],"code":admitted.value["code"]}),
        );
    }
    if !wallet.recovery_eligible(&tx)? {
        return Ok(json!({"tx_id_hex":hex::encode(tx),"state":semantic_state(status),"work":work}));
    }
    let submission = match wallet.prepare_recovery(&genesis.crypto(), &tx) {
        Ok(submission) => submission,
        Err(WalletError::RecoveryGuarded | WalletError::Insufficient | WalletError::Limit) => {
            return Ok(
                json!({"tx_id_hex":hex::encode(tx),"state":semantic_state(status),
                "code":"RECOVERY_AUTHORITY_UNAVAILABLE","inputs_remain_locked":true,"work":work}),
            );
        }
        Err(error) => return Err(error.into()),
    };
    let recovery_tx = *submission.tx_id();
    let admitted = submit(config, submission, None);
    Ok(
        json!({"tx_id_hex":hex::encode(tx),"recovery_tx_id_hex":hex::encode(recovery_tx),
        "state":"RESOLVING","inputs_remain_locked":true,"work":work,
        "admission_reported":admitted.value["admission_reported"],"code":admitted.value["code"]}),
    )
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationJob {
    schema: String,
    deadline_seconds: u64,
    targets: Vec<ObservationTarget>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ObservationTarget {
    index: u64,
    tx_id_hex: String,
    address: String,
    amount: u64,
}
impl Drop for ObservationTarget {
    fn drop(&mut self) {
        self.tx_id_hex.zeroize();
        self.address.zeroize();
        self.amount.zeroize();
    }
}
fn validate_observation_job(job: &ObservationJob) -> Result<()> {
    if job.schema != "cec-wallet-observe-payments-job-v1"
        || !(1..=900).contains(&job.deadline_seconds)
        || !(1..=MAX_OBSERVATION_TARGETS).contains(&job.targets.len())
    {
        return Err(CliError::Command);
    }
    let mut ids = BTreeSet::new();
    let mut indices = BTreeSet::new();
    for target in &job.targets {
        if target.index >= MAX_OBSERVATION_TARGETS as u64
            || !indices.insert(target.index)
            || !ids.insert(cec_api::id(&target.tx_id_hex)?)
            || target.address.is_empty()
            || target.address.len() > 512
            || target.amount == 0
        {
            return Err(CliError::Command);
        }
    }
    Ok(())
}
fn observation_private_directory(path: &Path) -> Result<()> {
    secret_store::private_dir(path)?;
    let meta = fs::symlink_metadata(path).map_err(|_| CliError::Io)?;
    if !path.is_absolute()
        || path.canonicalize().map_err(|_| CliError::Io)? != path
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(CliError::Configuration);
    }
    Ok(())
}
fn observation_private_file(path: &Path) -> Result<fs::Metadata> {
    observation_private_directory(path.parent().ok_or(CliError::Command)?)?;
    let meta = fs::symlink_metadata(path).map_err(|_| CliError::Io)?;
    if path.canonicalize().map_err(|_| CliError::Io)? != path
        || !meta.is_file()
        || meta.uid() != unsafe { libc::geteuid() }
        || meta.nlink() != 1
        || meta.mode() & 0o077 != 0
    {
        return Err(CliError::Configuration);
    }
    Ok(meta)
}
fn observation_identity(meta: &fs::Metadata) -> (u64, u64, u32, u32, u64, u64, i64, i64, i64, i64) {
    (
        meta.dev(),
        meta.ino(),
        meta.mode(),
        meta.uid(),
        meta.nlink(),
        meta.len(),
        meta.mtime(),
        meta.mtime_nsec(),
        meta.ctime(),
        meta.ctime_nsec(),
    )
}
fn read_observation_job(path: &Path, expected: &Id) -> Result<ObservationJob> {
    let before = observation_private_file(path)?;
    let raw = Zeroizing::new(secret_store::read_private(path, MAX_OBSERVATION_JOB)?);
    if observation_identity(&before) != observation_identity(&observation_private_file(path)?)
        || <Id>::from(Sha256::digest(raw.as_slice())) != *expected
    {
        return Err(CliError::Evidence);
    }
    let job: ObservationJob = serde_json::from_slice(&raw).map_err(|_| CliError::Command)?;
    validate_observation_job(&job)?;
    Ok(job)
}
fn observation_stage(state: &str, reason: Option<&str>) -> Value {
    let at = crate::bench_events::monotonic_ns();
    if at.is_none() {
        return json!({"state":"UNKNOWN","observed_ns":null,"reason":"QUERY_UNAVAILABLE"});
    }
    json!({"state":state,"observed_ns":at,"reason":reason})
}
fn unknown_observation(target: &ObservationTarget) -> Value {
    json!({"index":target.index,"tx_id_hex":target.tx_id_hex,
        "receipt":observation_stage("UNKNOWN",Some("QUERY_UNAVAILABLE")),
        "checkpoint":observation_stage("UNKNOWN",Some("QUERY_UNAVAILABLE")),
        "spendability":observation_stage("UNKNOWN",Some("QUERY_UNAVAILABLE"))})
}
fn observation_timeout(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .map(|left| left.min(REQUEST_TIMEOUT))
        .ok_or(CliError::HistorySyncDeadline)
}
fn receipt_observation(result: Result<()>) -> Value {
    match result {
        Ok(()) => observation_stage("PRESENT", None),
        Err(CliError::Api(Code::NotFound)) => observation_stage("ABSENT", None),
        Err(CliError::Api(_)) | Err(CliError::Io) | Err(CliError::HistorySyncDeadline) => {
            observation_stage("UNKNOWN", Some("QUERY_UNAVAILABLE"))
        }
        Err(_) => observation_stage("UNKNOWN", Some("QUERY_FAILED")),
    }
}
fn verify_observed_receipt(
    wallet: &Wallet,
    crypto: &cec_crypto::NativeCrypto,
    tx: &Id,
    request: &PaymentRequest,
    bytes: &[u8],
) -> Result<()> {
    let ledger = wallet.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
    let payment = crate::verify_receipt(crypto, ledger, bytes)?;
    if payment.tx_id() != tx || request.network != ledger.context().network {
        return Err(CliError::Evidence);
    }
    let fvk = wallet.viewing_key()?;
    if fvk.scope_for_address(request.receiver()).is_none() {
        return Err(WalletError::Request.into());
    }
    let mut paid = 0u128;
    for scope in [cec_crypto::Scope::External, cec_crypto::Scope::Internal] {
        for note in payment.trial_decrypt(&fvk.to_ivk(scope)) {
            if note.note.recipient() == *request.receiver() {
                paid = paid
                    .checked_add(u128::from(note.note.value().inner()))
                    .ok_or(WalletError::Arithmetic)?;
            }
        }
    }
    if paid != u128::from(request.amount()) {
        return Err(WalletError::Request.into());
    }
    Ok(())
}

fn checkpoint_block_transactions(
    bytes: &[u8],
    expected: &Id,
    maximum: usize,
) -> Result<Vec<String>> {
    if <Id>::from(Sha256::digest(bytes)) != *expected {
        return Err(CliError::Evidence);
    }
    let value: Value = serde_json::from_slice(bytes).map_err(|_| CliError::Evidence)?;
    let block = value.get("result").unwrap_or(&value);
    let txs = block["block"]["data"]["txs"]
        .as_array()
        .ok_or(CliError::Evidence)?;
    if txs.len() > maximum {
        return Err(CliError::Limit);
    }
    txs.iter()
        .map(|tx| tx.as_str().map(str::to_owned).ok_or(CliError::Evidence))
        .collect()
}

// Read each selected native block once and require the exact hash authenticated
// by this replay. CEC checkpoint entries contain the genuine full receipt;
// verify its certificate/proof and exact recipient independently rather than
// deriving receipt availability from checkpoint presence or an API assertion.
fn checkpoint_receipt_observations(
    wallet: &Wallet,
    config: &Config,
    crypto: &cec_crypto::NativeCrypto,
    history: &HistorySnapshot,
    job: &ObservationJob,
    requests: &[PaymentRequest],
    deadline: Instant,
) -> BTreeMap<Id, Value> {
    let mut result = BTreeMap::new();
    let Some(ledger) = wallet.ledger.as_ref() else {
        return result;
    };
    if ledger.descriptor().mode() != Mode::Cec {
        return result;
    }
    let mut heights: BTreeMap<u64, Vec<(usize, u32, Id)>> = BTreeMap::new();
    for (index, target) in job.targets.iter().enumerate() {
        if let Ok(tx) = cec_api::id(&target.tx_id_hex) {
            if let Some((height, entry)) = ledger.applied().get(&tx) {
                heights
                    .entry(*height)
                    .or_default()
                    .push((index, *entry, tx));
            }
        }
    }
    for (height, targets) in heights {
        let transactions = (|| -> Result<Vec<String>> {
            observation_timeout(deadline)?;
            let expected = history
                .block_file_hashes
                .get(&height)
                .ok_or(CliError::Evidence)?;
            let raw = read_public(
                &config.history_cache.join(format!("block-{height}.json")),
                MAX_BLOCK,
            )?;
            checkpoint_block_transactions(
                &raw,
                expected,
                ledger.descriptor().limits().max_checkpoint_transactions,
            )
        })();
        for (index, entry, tx) in targets {
            let checked = (|| -> Result<()> {
                observation_timeout(deadline)?;
                let transactions = transactions.as_ref().map_err(|_| CliError::Evidence)?;
                let encoded = transactions.get(entry as usize).ok_or(CliError::Evidence)?;
                let raw = Zeroizing::new(cec_api::decode(
                    encoded,
                    ledger.descriptor().limits().max_checkpoint_bytes,
                )?);
                let mut reader = cec_core::wire::Reader::new(
                    &raw,
                    ledger.descriptor().limits().max_checkpoint_bytes,
                )
                .map_err(|_| CliError::Evidence)?;
                let receipt = reader
                    .bytes(ledger.descriptor().limits().max_checkpoint_bytes)
                    .map_err(|_| CliError::Evidence)?;
                reader.finish().map_err(|_| CliError::Evidence)?;
                verify_observed_receipt(wallet, crypto, &tx, &requests[index], receipt)?;
                observation_timeout(deadline)?;
                Ok(())
            })();
            let stage = match checked {
                Ok(()) => observation_stage("PRESENT", None),
                Err(CliError::HistorySyncDeadline) => {
                    observation_stage("UNKNOWN", Some("QUERY_UNAVAILABLE"))
                }
                Err(_) => observation_stage("UNKNOWN", Some("QUERY_FAILED")),
            };
            result.insert(tx, stage);
        }
    }
    result
}

fn observe_target(
    wallet: &Wallet,
    config: &Config,
    crypto: &cec_crypto::NativeCrypto,
    target: &ObservationTarget,
    request: &PaymentRequest,
    deadline: Instant,
    checkpoint_receipts: &BTreeMap<Id, Value>,
) -> Value {
    let mut row = unknown_observation(target);
    let Some(ledger) = wallet.ledger.as_ref() else {
        return row;
    };
    if ledger.descriptor().mode() == Mode::BftControl {
        row["receipt"] = observation_stage("NOT_APPLICABLE", Some("BFT_CONTROL_NO_CEC_RECEIPT"));
    }
    if observation_timeout(deadline).is_err() {
        return row;
    }
    let Ok(tx) = cec_api::id(&target.tx_id_hex) else {
        return row;
    };
    // These two observations use the genuine fixed signed snapshot, never
    // API status or receipt availability as a substitute for a witness.
    row["checkpoint"] = match ledger.applied().get(&tx) {
        Some((height, _)) => {
            let mut stage = observation_stage("PRESENT", None);
            if stage["state"] == "PRESENT" {
                stage["height"] = json!(height);
            }
            stage
        }
        None => observation_stage("ABSENT", None),
    };
    row["spendability"] = match wallet.received_spendability(&tx, request) {
        Ok(true) => observation_stage("PRESENT", None),
        Ok(false) => observation_stage("ABSENT", None),
        Err(_) => observation_stage("UNKNOWN", Some("QUERY_FAILED")),
    };
    if observation_timeout(deadline).is_err() {
        row["spendability"] = observation_stage("UNKNOWN", Some("QUERY_UNAVAILABLE"));
        return row;
    }
    if ledger.descriptor().mode() == Mode::BftControl {
        return row;
    }
    if ledger.applied().contains_key(&tx) {
        row["receipt"] = checkpoint_receipts
            .get(&tx)
            .cloned()
            .unwrap_or_else(|| observation_stage("UNKNOWN", Some("QUERY_UNAVAILABLE")));
        return row;
    }
    let queried = observation_timeout(deadline).and_then(|timeout| {
        config.request_with_timeout(
            &Request::GetArtifact {
                tx_id_hex: target.tx_id_hex.clone(),
                kind: ArtifactKind::Receipt,
            },
            timeout,
        )
    });
    row["receipt"] = receipt_observation(queried.and_then(|value| {
        if remote_id(&value, "tx_id_hex")? != tx || value["kind"] != "receipt" {
            return Err(CliError::Evidence);
        }
        let bytes = Zeroizing::new(cec_api::decode(
            text(&value, "artifact_b64")?,
            ledger.descriptor().limits().max_frame_bytes,
        )?);
        verify_observed_receipt(wallet, crypto, &tx, request, &bytes)?;
        observation_timeout(deadline)?;
        Ok(())
    }));
    row
}

fn observe_payments(mut options: BTreeMap<&str, &str>, config: &Config) -> Result<Outcome> {
    if config.private_network.is_some() {
        return Err(CliError::Configuration);
    }
    if !crate::bench_events::enabled() {
        return Err(CliError::Command);
    }
    let started = Instant::now();
    let started_ns = crate::bench_events::monotonic_ns();
    let job_path = Path::new(take(&mut options, "--job")?);
    let job_sha256 = cec_api::id(take(&mut options, "--job-sha256")?)?;
    let output_path = Path::new(take(&mut options, "--output")?);
    done(&options)?;
    let event_path = std::env::var_os("CEC_BENCH_EVENTS").ok_or(CliError::Command)?;
    let event_path = Path::new(&event_path);
    observation_private_file(event_path)?;
    let parent = event_path.parent().ok_or(CliError::Command)?;
    if job_path.parent() != Some(parent)
        || output_path.parent() != Some(parent)
        || job_path == event_path
        || output_path == job_path
        || output_path == event_path
        || output_path.file_name().is_none()
    {
        return Err(CliError::Configuration);
    }
    let job = read_observation_job(job_path, &job_sha256)?;
    let deadline = started
        .checked_add(Duration::from_secs(job.deadline_seconds))
        .ok_or(CliError::Limit)?;
    // Reserve one fresh private result before stateful scan; never overwrite a
    // retained result. Partial writes remain local on output failure.
    let mut output = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(output_path)
        .map_err(|_| CliError::Io)?;
    let mut targets = job
        .targets
        .iter()
        .map(unknown_observation)
        .collect::<Vec<_>>();
    let mut snapshot = Value::Null;
    let observed = (|| -> Result<()> {
        observation_timeout(deadline)?;
        let genesis = config.bootstrap()?;
        let requests = job
            .targets
            .iter()
            .map(|target| {
                PaymentRequest::from_address(
                    &target.address,
                    &genesis.ledger().context().network,
                    target.amount,
                )
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        let mut wallet = Wallet::open(&config.wallet_dir, &config.keyring_dir)?;
        wallet.check_network(genesis.ledger())?;
        let mut timings = CommandTimings::new(started);
        timings.begin_with_history_read_retry(deadline)?;
        let history =
            synchronize_snapshot(&mut wallet, config, &genesis, None, Some(&mut timings))?;
        let ledger = wallet.ledger.as_ref().ok_or(WalletError::NotSynchronized)?;
        snapshot = json!({"height":history.height,"state_hash_hex":hex::encode(ledger.state_hash()),
            "native_tip_hex":history.native_tip.map(hex::encode),"root_hex":hex::encode(ledger.root()),
            "network_id_hex":hex::encode(ledger.context().network),"profile_id_hex":hex::encode(ledger.context().profile),
            "config_hash_hex":hex::encode(ledger.context().config),"genesis_hash_hex":hex::encode(ledger.genesis_hash()),
            "engine_genesis_sha256_hex":hex::encode(genesis.engine_sha256()),
            "observed_ns":crate::bench_events::monotonic_ns()});
        let crypto = genesis.crypto();
        let receipts = checkpoint_receipt_observations(
            &wallet, config, &crypto, &history, &job, &requests, deadline,
        );
        for (index, (target, request)) in job.targets.iter().zip(&requests).enumerate() {
            targets[index] = observe_target(
                &wallet, config, &crypto, target, request, deadline, &receipts,
            );
        }
        Ok(())
    })();
    let finished_ns = crate::bench_events::monotonic_ns();
    let value = json!({"schema":"cec-wallet-observe-payments-result-v1","job_sha256":hex::encode(job_sha256),
        "completed":true,"clock":"CLOCK_MONOTONIC","started_ns":started_ns,"finished_ns":finished_ns,
        "deadline_seconds":job.deadline_seconds,"snapshot":snapshot,"targets":targets,
        "observation_error":observed.err().map(|error| error.to_string()),
        "scope":"one independently signed fixed snapshot and actual recipient witness checks; receipt queries are bounded point observations; unknown tails retained; no timed-window completion promotion",
        "deadline_scope":"network and row budget; native replay additionally requires the existing outer owned-process timeout"});
    let raw = Zeroizing::new(serde_json::to_vec(&value).map_err(|_| CliError::Io)?);
    if raw.len() > MAX_OBSERVATION_OUTPUT {
        return Err(CliError::Limit);
    }
    output
        .write_all(&raw)
        .and_then(|_| output.sync_all())
        .map_err(|_| CliError::Io)?;
    File::open(parent)
        .and_then(|dir| dir.sync_all())
        .map_err(|_| CliError::Io)?;
    Ok(success(
        json!({"state":"PRIVATE_PAYMENT_OBSERVATIONS_RECORDED"}),
    ))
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
    if args.first().is_some_and(|a| a == "swap") {
        return crate::swap_cli::run(&args[1..]);
    }
    let (command, rest) = args.split_first().ok_or(CliError::Command)?;
    if let Some(timings) = timings.as_deref_mut() {
        timings.command(command);
    }
    let mut options = parse_options(rest)?;
    match command.as_str() {
        "runtime-start" => {
            let config = Path::new(take(&mut options, "--config")?);
            let socket = Path::new(take(&mut options, "--socket")?);
            let migrate_legacy = options
                .remove("--migrate-legacy")
                .map(|value| value.parse::<bool>().map_err(|_| CliError::Command))
                .transpose()?
                .unwrap_or(false);
            let offline_height = options
                .remove("--offline-height")
                .map(|value| value.parse::<u64>().map_err(|_| CliError::Command))
                .transpose()?;
            done(&options)?;
            let actor = crate::runtime_daemon::RuntimeHandle::start(
                config,
                socket,
                crate::runtime_daemon::RuntimeOpenOptions {
                    migrate_legacy,
                    offline_height,
                },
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
        "address" | "export" | "scan" | "status" | "send" | "receive" | "retry" | "recover"
        | "resolve" | "observe-payments" => {
            if command == "observe-payments" && !crate::bench_events::enabled() {
                return Err(CliError::Command);
            }
            let config_path = Path::new(take(&mut options, "--config")?);
            if command == "observe-payments" {
                observation_private_file(config_path)?;
            }
            let config = Config::read(config_path)?;
            let pool = rayon::ThreadPoolBuilder::new()
                .num_threads(config.proof_threads)
                .build()
                .map_err(|_| CliError::Limit)?;
            pool.install(|| {
                if command == "observe-payments" {
                    observe_payments(options, &config)
                } else {
                    configured(command, options, &config, timings)
                }
            })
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
    let tx = if matches!(command, "receive" | "retry" | "recover") {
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
    if config.private_network.is_some() {
        return Err(CliError::Configuration);
    }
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
        "retry" => Ok(submit(
            config,
            wallet.retry(&tx.ok_or(CliError::Command)?)?,
            timings,
        )),
        "recover" => Ok(success(resolve_operation(
            &mut wallet,
            config,
            &genesis,
            tx.ok_or(CliError::Command)?,
        )?)),
        "resolve" => {
            // One bounded pass. The durable candidate is reused across calls;
            // the durable cursor prevents earlier guarded roots from starving
            // later operations. No clock or absence releases any note.
            let (roots, more_pending) = wallet.resolution_batch(16)?;
            let mut operations = Vec::new();
            for tx in roots {
                operations.push(resolve_operation(&mut wallet, config, &genesis, tx)?);
            }
            Ok(success(
                json!({"state":"RESOLUTION_PASS_COMPLETE", "height":height,
                "operations":operations, "more_pending":more_pending}),
            ))
        }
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
                "operations":wallet.disk.operations.iter().map(|operation| {
                    wallet.operation_state(&operation.tx).map(|state| json!({
                        "tx_id_hex":hex::encode(operation.tx), "state":semantic_state(state)
                    }))
                }).collect::<crate::Result<Vec<_>>>()?,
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
                let spendable =
                    if crate::bench_events::enabled() {
                        Some(wallet.received_spendability(
                            &tx,
                            request.as_ref().ok_or(CliError::Command)?,
                        )?)
                    } else {
                        None
                    };
                let mut value = json!({"tx_id_hex":hex::encode(tx),"state":"CHECKPOINTED",
                    "checkpoint_height_verified":height});
                if let Some(spendable) = spendable {
                    value["received_spendable"] = json!(spendable);
                }
                return Ok(success(value));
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
            "cec-wallet swap capabilities\ncec-wallet swap prepare --config FILE --request PRIVATE_JSON [--output NEW_PRIVATE_LOCK]\ncec-wallet swap seal --config FILE --intent-id HEX\ncec-wallet swap fund|accept|inspect|status|refund --config FILE --lock-id HEX [--request PRIVATE_JSON]\ncec-wallet swap engine-create|list|status|export-recovery|import-recovery --engine PRIVATE_CONFIG [--swap-id HEX] [--output NEW_AGE_FILE] [--archive AGE_FILE --source-keyring DIR]\ncec-wallet create --wallet-dir DIR --keyring-dir DIR --network-id HEX --profile-id HEX\ncec-wallet address|scan|status --config FILE [--offline-height N (scan/status only)]\ncec-wallet send --config FILE --request PRIVATE_JSON\ncec-wallet receive --config FILE --request PRIVATE_JSON --tx-id HEX\ncec-wallet retry|recover --config FILE --tx-id HEX\ncec-wallet resolve --config FILE\ncec-wallet export --config FILE --kind journal|seed --output NEW_AGE_FILE\ncec-wallet restore --kind journal|seed --wallet-dir NEW_DIR --keyring-dir DIR --archive AGE_FILE [--source-keyring DIR (seed only)]\ncec-wallet runtime-start --config FILE --socket ABS [--migrate-legacy true] [--offline-height N]\ncec-wallet runtime-command --socket ABS --state PRIVATE_DIR --request PRIVATE_JSON|--query-retained PRIVATE_JSON --out NEW_PRIVATE_JSON\ncec-wallet runtime-export --config FILE --output NEW_PRIVATE_ARCHIVE\ncec-wallet runtime-restore --config FILE --archive EXACT_PRIVATE_ARCHIVE\ncec-wallet runtime-repair --config FILE --output FRESH_PUBLIC_CACHE_DIR"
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
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};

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

    fn synthetic_observation_job(count: usize) -> ObservationJob {
        ObservationJob {
            schema: "cec-wallet-observe-payments-job-v1".to_owned(),
            deadline_seconds: 210,
            targets: (0..count)
                .map(|index| ObservationTarget {
                    index: index as u64,
                    tx_id_hex: format!("{index:064x}"),
                    address: "public-synthetic-address".to_owned(),
                    amount: 1,
                })
                .collect(),
        }
    }

    #[test]
    fn observation_job_finite_bounds_duplicate_ids_indices_and_gaps() {
        validate_observation_job(&synthetic_observation_job(1000)).unwrap();
        for count in [0, 1001] {
            assert!(validate_observation_job(&synthetic_observation_job(count)).is_err());
        }
        for deadline in [0, 901, u64::MAX] {
            let mut job = synthetic_observation_job(1);
            job.deadline_seconds = deadline;
            assert!(validate_observation_job(&job).is_err());
        }
        let mut job = synthetic_observation_job(2);
        job.targets[1].index = 999;
        validate_observation_job(&job).unwrap();
        job.targets[1].tx_id_hex = job.targets[0].tx_id_hex.clone();
        assert!(validate_observation_job(&job).is_err());
        job.targets[1].tx_id_hex = format!("{:064x}", 1);
        job.targets[1].index = 0;
        assert!(validate_observation_job(&job).is_err());
        job.targets[1].index = 1;
        job.targets[1].amount = 0;
        assert!(validate_observation_job(&job).is_err());
    }

    #[test]
    fn observation_job_closed_schema_and_default_disabled_command() {
        for raw in [
            r#"{"schema":"cec-wallet-observe-payments-job-v1","deadline_seconds":true,"targets":[]}"#,
            r#"{"schema":"cec-wallet-observe-payments-job-v1","deadline_seconds":1,"targets":[],"seed":"public-synthetic"}"#,
            r#"{"schema":"cec-wallet-observe-payments-job-v1","deadline_seconds":1,"targets":[{"index":0,"tx_id_hex":"00","address":"public-synthetic","amount":1,"witness":[] }]}"#,
        ] {
            assert!(serde_json::from_str::<ObservationJob>(raw).is_err());
        }
        let args = ["observe-payments", "--config", "/unused/private-config"].map(str::to_owned);
        assert!(matches!(run(&args), Err(CliError::Command)));
    }

    #[test]
    fn observation_receipt_absence_is_not_timeout_or_invalid_evidence() {
        assert_eq!(receipt_observation(Ok(()))["state"], "PRESENT");
        let absent = receipt_observation(Err(CliError::Api(Code::NotFound)));
        assert_eq!(absent["state"], "ABSENT");
        assert!(absent["reason"].is_null());
        for error in [
            CliError::Api(Code::Busy),
            CliError::Api(Code::Unavailable),
            CliError::HistorySyncDeadline,
            CliError::Io,
        ] {
            let stage = receipt_observation(Err(error));
            assert_eq!(stage["state"], "UNKNOWN");
            assert_eq!(stage["reason"], "QUERY_UNAVAILABLE");
        }
        let invalid = receipt_observation(Err(CliError::Evidence));
        assert_eq!(invalid["state"], "UNKNOWN");
        assert_eq!(invalid["reason"], "QUERY_FAILED");
        let stage = unknown_observation(&synthetic_observation_job(1).targets[0]);
        assert_eq!(stage.as_object().unwrap().len(), 5);
        for name in ["receipt", "checkpoint", "spendability"] {
            assert_eq!(stage[name]["state"], "UNKNOWN");
            assert!(stage[name]["observed_ns"].as_u64().is_some());
            assert!(stage[name].get("height").is_none());
        }
        assert!(observation_timeout(Instant::now() - Duration::from_secs(1)).is_err());
    }

    #[test]
    fn observation_checkpoint_bytes_require_replay_hash_and_bounded_entries() {
        let raw = br#"{"result":{"block":{"data":{"txs":["public-synthetic"]}}}}"#;
        let expected: Id = Sha256::digest(raw).into();
        assert_eq!(
            checkpoint_block_transactions(raw, &expected, 1).unwrap(),
            vec!["public-synthetic"]
        );
        assert!(checkpoint_block_transactions(raw, &[0; 32], 1).is_err());
        assert!(checkpoint_block_transactions(raw, &expected, 0).is_err());
        let invalid = br#"{"block":{"data":{"txs":[12]}}}"#;
        assert!(
            checkpoint_block_transactions(invalid, &Sha256::digest(invalid).into(), 1).is_err()
        );
    }

    #[test]
    fn observation_private_job_hash_permissions_links_and_size_are_checked() {
        struct Fixture {
            directory: PathBuf,
            files: Vec<PathBuf>,
        }
        impl Drop for Fixture {
            fn drop(&mut self) {
                for path in &self.files {
                    let _ = fs::remove_file(path);
                }
                let _ = fs::remove_dir(&self.directory);
            }
        }
        let directory = std::env::temp_dir().join(format!(
            "cec-observation-job-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let directory = directory.canonicalize().unwrap();
        let path = directory.join("job.json");
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .open(&path)
            .unwrap();
        let raw = format!(
            r#"{{"schema":"cec-wallet-observe-payments-job-v1","deadline_seconds":1,"targets":[{{"index":0,"tx_id_hex":"{}","address":"public-synthetic-address","amount":1}}]}}"#,
            "01".repeat(32)
        );
        file.write_all(raw.as_bytes()).unwrap();
        let mut fixture = Fixture {
            directory: directory.clone(),
            files: vec![path.clone()],
        };
        let expected: Id = Sha256::digest(raw.as_bytes()).into();
        read_observation_job(&path, &expected).unwrap();
        assert!(read_observation_job(&path, &[0; 32]).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(read_observation_job(&path, &expected).is_err());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o600)).unwrap();
        let link = directory.join("link.json");
        fixture.files.push(link.clone());
        std::os::unix::fs::symlink(&path, &link).unwrap();
        assert!(read_observation_job(&link, &expected).is_err());
        fs::remove_file(&link).unwrap();
        fs::hard_link(&path, &link).unwrap();
        assert!(read_observation_job(&path, &expected).is_err());
        fs::remove_file(&link).unwrap();
        file.set_len(MAX_OBSERVATION_JOB as u64 + 1).unwrap();
        assert!(read_observation_job(&path, &expected).is_err());
    }

    #[test]
    fn nsr_native_data_and_outer_checkpoint_page_fit_checked_reader_envelopes() {
        // Exercise both real base64 layers of a 16 MiB native Data value. This
        // is an envelope test, not native validity or throughput evidence.
        let data = vec![0u8; 16 * 1024 * 1024];
        let block = serde_json::to_vec(&json!({"data":{"txs":[cec_api::encode(&data)]}}))
            .expect("BLOCK_JSON");
        assert!(block.len() > 16 * 1024 * 1024);
        let outer = cec_api::encode(&block);
        assert_eq!(
            cec_api::decode(&outer, MAX_BLOCK).expect("BLOCK_ENVELOPE"),
            block
        );
        let page = serde_json::to_vec(&json!({"checkpoints":[{"height":1,"block_json_b64":outer,"commit_json_b64":"e30="}],"next_height":2,"tip_height":1})).expect("PAGE_JSON");
        assert!(page.len() < MAX_RESPONSE);
        assert_eq!(MAX_NATIVE_HEIGHT, i64::MAX as u64);
        // The worst configured combined page remains finite after the outer
        // encoding and retains room for fixed JSON fields below HTTP's bound.
        let max_combined = 48 * 1024 * 1024usize - 64 * 1024;
        assert!((max_combined + 2) / 3 * 4 + 64 * 1024 < MAX_RESPONSE);
        assert!(cec_api::decode(&cec_api::encode(b"ab"), 1).is_err());
    }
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
