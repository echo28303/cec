//! Bounded public evidence download for the native runtime. Downloaded files,
//! server heights and cached bytes are DATA; only the pinned native observer
//! and common CEC evaluator can authorize a completed replay.
use cec_api::{
    Code, MAX_NATIVE_VALIDATORS, Request,
    checkpoints::{MAX_BLOCK, MAX_BODY as MAX_HTTP, MAX_COMMIT, Page},
    http::{post_blocking, post_checkpoints_blocking},
};
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    time::{Duration, Instant},
};

pub(crate) const MAX_TURN: u64 = 2048;
const BUSY_READ_BACKOFF: Duration = Duration::from_millis(25);

#[derive(Clone)]
pub(crate) struct HistoryConfig {
    pub address: SocketAddr,
    pub private_network: Option<Arc<crate::private_network::CheckedSelection>>,
    pub cache: PathBuf,
    pub request_timeout: Duration,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub(crate) enum HistoryError {
    Configuration,
    Permissions,
    Busy,
    ApiBusy,
    ApiRefused,
    Unavailable,
    Evidence,
    Cancelled,
    Deadline,
    Io,
    Counter,
}
#[derive(Clone, Copy, Debug, Default, Serialize)]
pub(crate) struct HistoryWork {
    pub requests_attempted: u64,
    pub api_busy_responses: u64,
    pub busy_read_retries: u64,
    pub last_api_error_code: Option<u16>,
    pub last_transport_error_code: Option<u16>,
    pub checkpoint_response_body_bytes: u64,
    pub checkpoint_responses: u64,
    pub block_bytes_downloaded: u64,
    pub commit_bytes_downloaded: u64,
    pub files_written: u64,
    pub bytes_written: u64,
    pub file_sync_attempts: u64,
    pub directory_sync_attempts: u64,
}
pub(crate) struct HistoryResult {
    pub after_height: u64,
    pub target_height: u64,
    pub observed_tip: u64,
    pub work: HistoryWork,
    // Retained through native replay; owns no wallet/keyring authority.
    _cache_owner: CacheOwner,
}
pub(crate) struct HistoryFailure {
    pub error: HistoryError,
    pub work: HistoryWork,
}
pub(crate) struct CacheOwner(File);

/// A checkpoint obtained from authenticated CEC/native state, never from a
/// downloader response. The private fields prevent an RPC projection from
/// becoming an automatic repair's expectation.
#[derive(PartialEq, Eq)]
pub(crate) struct PublicRepairCheckpoint {
    context: cec_core::wire::Context,
    genesis: cec_core::Id,
    engine: cec_core::Id,
    height: u64,
    native_tip: cec_core::Id,
    state_hash: cec_core::Id,
    root: cec_core::Id,
    tree_size: u64,
}
impl PublicRepairCheckpoint {
    pub(crate) fn from_replay(replay: &cec_abci::observer::VerifiedReplay) -> Self {
        let ledger = replay.ledger();
        Self {
            context: ledger.context(),
            genesis: ledger.genesis_hash(),
            engine: replay.engine_genesis_sha256(),
            height: ledger.height(),
            native_tip: replay.native_tip(),
            state_hash: ledger.state_hash(),
            root: ledger.root(),
            tree_size: ledger.tree_size(),
        }
    }
    pub(crate) fn from_selected(
        genesis: &cec_abci::genesis::ApplicationGenesis,
        view: &cec_abci::incremental::VerifiedIncremental,
    ) -> Result<Self, HistoryError> {
        let (height, native_tip) = view
            .selected_native_anchor()
            .map_err(|_| HistoryError::Evidence)?;
        if view.context() != genesis.ledger().context()
            || view.genesis_hash() != genesis.ledger().genesis_hash()
        {
            return Err(HistoryError::Evidence);
        }
        Ok(Self {
            context: view.context(),
            genesis: view.genesis_hash(),
            engine: genesis.engine_sha256(),
            height,
            native_tip,
            state_hash: view.state_hash(),
            root: view.root(),
            tree_size: view.tree_size(),
        })
    }
}

/// Verification-only public result. It neither selects nor repairs a financial
/// head; the cache lease remains held while its caller consumes the result.
pub(crate) struct PublicCommitRepair {
    replay: cec_abci::observer::VerifiedReplay,
    work: HistoryWork,
    _cache_owner: CacheOwner,
}
impl PublicCommitRepair {
    pub(crate) fn replay(&self) -> &cec_abci::observer::VerifiedReplay {
        &self.replay
    }
    pub(crate) fn work(&self) -> &HistoryWork {
        &self.work
    }
}

/// Repair exactly one absent public commit beside an unchanged retained block.
/// A durable create-new marker consumes the automatic allowance before I/O;
/// failures, including interrupted validation, never acquire another allowance
/// on reopen. Explicit diagnosis is required thereafter. No private path or
/// arbitrary artifact kind is accepted by this interface.
pub(crate) fn repair_missing_public_commit(
    config: &HistoryConfig,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    helper: &Path,
    engine_genesis: &Path,
    expected: &PublicRepairCheckpoint,
    height: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    budget: Option<cec_ledger::page_store::PublicationBudget>,
) -> Result<PublicCommitRepair, HistoryFailure> {
    let mut work = HistoryWork::default();
    let result = (|| {
        control(&cancel, deadline)?;
        if !cfg!(target_os = "linux")
            || height == 0
            || height > expected.height
            || expected.height > MAX_TURN
        {
            return Err(HistoryError::Configuration);
        }
        if expected.context != genesis.ledger().context()
            || expected.genesis != genesis.ledger().genesis_hash()
            || expected.engine != genesis.engine_sha256()
        {
            return Err(HistoryError::Evidence);
        }
        let owner = acquire(config)?;
        if owner.0.metadata().map_err(|_| HistoryError::Io)?.nlink() != 1 {
            return Err(HistoryError::Evidence);
        }
        let block_name = format!("block-{height}.json");
        let commit_name = format!("commit-{height}.json");
        let block_path = config.cache.join(&block_name);
        let identity = fs::symlink_metadata(&block_path).map_err(|_| HistoryError::Evidence)?;
        if !identity.is_file() || identity.nlink() != 1 {
            return Err(HistoryError::Evidence);
        }
        let block =
            retained_cache(&config.cache, &block_name, MAX_BLOCK)?.ok_or(HistoryError::Evidence)?;
        if retained_cache(&config.cache, &commit_name, MAX_COMMIT)?.is_some() {
            return Err(HistoryError::Evidence);
        }
        // Existing markers (even truncated/unsafe ones) fail closed. Inode,
        // block digest and independent head identify the consumed problem.
        use sha2::{Digest, Sha256};
        let marker = serde_json::to_vec(&serde_json::json!({
            "schema":"cec-public-commit-repair-attempt-v1", "height":height,
            "block_sha256":hex::encode(Sha256::digest(&block)),
            "block_device":identity.dev(), "block_inode":identity.ino(),
            "network":hex::encode(expected.context.network),
            "config":hex::encode(expected.context.config),
            "profile":hex::encode(expected.context.profile),
            "genesis":hex::encode(expected.genesis), "engine":hex::encode(expected.engine),
            "expected_height":expected.height, "native_tip":hex::encode(expected.native_tip),
            "state_hash":hex::encode(expected.state_hash),
            "root":hex::encode(expected.root), "tree_size":expected.tree_size
        }))
        .map_err(|_| HistoryError::Evidence)?;
        let marker_name = format!("public-commit-repair-{height}.attempt");
        if fs::symlink_metadata(config.cache.join(&marker_name)).is_ok() {
            return Err(HistoryError::Evidence);
        }
        // Account this small durable retained file using the same publication
        // budget as the missing leaf. create_new forbids a restart/race reset.
        let marker_budget =
            cec_ledger::page_store::publication_budget(&config.cache, budget.clone());
        let permit = marker_budget
            .as_ref()
            .map(|budget| {
                budget(
                    &config.cache,
                    cec_ledger::page_store::PublicationGrowth {
                        bytes: marker.len() as u64,
                        files: 1,
                        retained_bytes: marker.len() as i64,
                        retained_files: 1,
                        height: Some(height),
                    },
                )
            })
            .transpose()
            .map_err(|_| HistoryError::Evidence)?;
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(config.cache.join(&marker_name))
            .map_err(|_| HistoryError::Evidence)?;
        if let Some(p) = &permit {
            p.materialized(0, 1).map_err(|_| HistoryError::Evidence)?;
        }
        file.write_all(&marker).map_err(|_| HistoryError::Io)?;
        add(&mut work.bytes_written, marker.len() as u64)?;
        if let Some(p) = &permit {
            p.materialized(marker.len() as i64, 1)
                .map_err(|_| HistoryError::Evidence)?;
        }
        add(&mut work.file_sync_attempts, 1)?;
        file.sync_all().map_err(|_| HistoryError::Io)?;
        add(&mut work.directory_sync_attempts, 1)?;
        File::open(&config.cache)
            .and_then(|file| file.sync_all())
            .map_err(|_| HistoryError::Io)?;
        add(&mut work.files_written, 1)?;
        if let Some(p) = permit {
            p.published().map_err(|_| HistoryError::Evidence)?;
        }
        control(&cancel, deadline)?;
        let page = checkpoint_page(config, height, &cancel, deadline, &mut work)?;
        control(&cancel, deadline)?;
        if page.tip_height < expected.height
            || page.tip_height > i64::MAX as u64
            || page.next_height != height + 1
            || page.checkpoints.len() != 1
            || page.checkpoints[0].height != height
            || page.checkpoints[0].block.as_ref() != block
        {
            return Err(HistoryError::Evidence);
        }
        let checkpoint = &page.checkpoints[0];
        add(
            &mut work.block_bytes_downloaded,
            checkpoint.block.len() as u64,
        )?;
        add(
            &mut work.commit_bytes_downloaded,
            checkpoint.commit.len() as u64,
        )?;
        let unchanged = fs::symlink_metadata(&block_path).map_err(|_| HistoryError::Evidence)?;
        if unchanged.dev() != identity.dev()
            || unchanged.ino() != identity.ino()
            || unchanged.nlink() != 1
            || retained_cache(&config.cache, &block_name, MAX_BLOCK)?.as_deref() != Some(&block)
            || retained_cache(&config.cache, &commit_name, MAX_COMMIT)?.is_some()
        {
            return Err(HistoryError::Evidence);
        }
        preserve_cached_pair(
            &config.cache,
            height,
            &block,
            &checkpoint.commit,
            &mut work,
            budget.as_ref(),
        )?;
        complete_native_validators(
            config,
            &block,
            height,
            &cancel,
            deadline,
            &mut work,
            budget.as_ref(),
        )?;
        control(&cancel, deadline)?;
        let replay = cec_abci::observer::VerifiedReplay::replay_until(
            genesis,
            helper,
            engine_genesis,
            &config.cache,
            expected.height,
            deadline,
        )
        .map_err(|_| HistoryError::Evidence)?;
        control(&cancel, deadline)?;
        let ledger = replay.ledger();
        if ledger.context() != expected.context
            || ledger.genesis_hash() != expected.genesis
            || replay.engine_genesis_sha256() != expected.engine
            || ledger.height() != expected.height
            || replay.native_tip() != expected.native_tip
            || ledger.state_hash() != expected.state_hash
            || ledger.root() != expected.root
            || ledger.tree_size() != expected.tree_size
        {
            return Err(HistoryError::Evidence);
        }
        Ok((replay, owner))
    })();
    match result {
        Ok((replay, owner)) => Ok(PublicCommitRepair {
            replay,
            work,
            _cache_owner: owner,
        }),
        Err(error) => Err(HistoryFailure { error, work }),
    }
}
impl Drop for CacheOwner {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
fn private_dir(path: &Path) -> Result<(), HistoryError> {
    let meta = fs::symlink_metadata(path).map_err(|_| HistoryError::Io)?;
    if !meta.is_dir() || meta.mode() & 0o077 != 0 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(HistoryError::Permissions);
    }
    Ok(())
}
fn acquire(config: &HistoryConfig) -> Result<CacheOwner, HistoryError> {
    if !config.address.ip().is_loopback()
        || config.address.port() == 0
        || !config.cache.is_absolute()
        || config.request_timeout.is_zero()
        || config.request_timeout > Duration::from_secs(90)
    {
        return Err(HistoryError::Configuration);
    }
    acquire_public_body_guard(&config.cache)
}
/// The same retained cache-lock inode protects sync and financial body census.
/// This acquires no network or signing authority and never recreates a root.
pub(crate) fn acquire_public_body_guard(cache: &Path) -> Result<CacheOwner, HistoryError> {
    if !cache.is_absolute() {
        return Err(HistoryError::Configuration);
    }
    private_dir(cache)?;
    let path = cache.join("cache.lock");
    let options = || {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    };
    #[cfg(feature = "local-fault-tests")]
    let measurement = cec_swap_core::store::retention_measurement::PathMutation::begin(&[&path])
        .map_err(|_| HistoryError::Io)?;
    let file = match options().open(&path) {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
            match options().create_new(true).mode(0o600).open(&path) {
                Ok(file) => file,
                Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                    options().open(&path).map_err(|_| HistoryError::Io)?
                }
                Err(_) => return Err(HistoryError::Io),
            }
        }
        Err(_) => return Err(HistoryError::Io),
    };
    #[cfg(feature = "local-fault-tests")]
    drop(measurement);
    let meta = file.metadata().map_err(|_| HistoryError::Io)?;
    if !meta.is_file() || meta.mode() & 0o777 != 0o600 || meta.uid() != unsafe { libc::geteuid() } {
        return Err(HistoryError::Permissions);
    }
    file.try_lock().map_err(|_| HistoryError::Busy)?;
    Ok(CacheOwner(file))
}
fn control(cancel: &AtomicBool, deadline: Instant) -> Result<(), HistoryError> {
    if cancel.load(Ordering::Acquire) {
        return Err(HistoryError::Cancelled);
    }
    if Instant::now() >= deadline {
        return Err(HistoryError::Deadline);
    }
    Ok(())
}
fn add(counter: &mut u64, amount: u64) -> Result<(), HistoryError> {
    *counter = counter.checked_add(amount).ok_or(HistoryError::Counter)?;
    Ok(())
}
fn record_transport_failure(
    code: Code,
    deadline: Instant,
    failed_at: Instant,
    work: &mut HistoryWork,
) -> HistoryError {
    work.last_transport_error_code = Some(code as u16);
    // A per-request transport timeout can occur before the caller's total
    // budget expires. Only the observed absolute deadline establishes Deadline;
    // retain the actual transport code and all completed work in either case.
    if failed_at >= deadline {
        HistoryError::Deadline
    } else {
        HistoryError::Unavailable
    }
}
/// Retry only an explicitly returned API Busy for the same public read. Cache
/// leases, evidence checks, transport failures and signing are never retried.
/// Every attempt and backoff remains inside the caller's original deadline.
/// A separate small attempt ceiling would reject valid concurrent readers while
/// capacity is temporarily occupied. The nonzero backoff bounds request rate;
/// cancellation and the unchanged absolute deadline bound the entire wait.
fn checkpoint_page(
    config: &HistoryConfig,
    height: u64,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
) -> Result<Page, HistoryError> {
    checkpoint_page_with_limit(config, height, 1, cancel, deadline, work)
}
fn checkpoint_page_with_limit(
    config: &HistoryConfig,
    height: u64,
    limit: u16,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
) -> Result<Page, HistoryError> {
    let mut retry = false;
    loop {
        control(cancel, deadline)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(HistoryError::Deadline)?;
        if retry {
            add(&mut work.busy_read_retries, 1)?;
        }
        add(&mut work.requests_attempted, 1)?;
        let request = Request::StreamCheckpoints {
            from_height: height,
            limit,
        };
        let response = match &config.private_network {
            Some(selection) => {
                selection.checkpoints_until(&request, MAX_HTTP, config.request_timeout, deadline)
            }
            None => post_checkpoints_blocking(
                config.address,
                &request,
                MAX_HTTP,
                remaining.min(config.request_timeout),
            ),
        }
        .map_err(|code| record_transport_failure(code, deadline, Instant::now(), work))?;
        match observe_checkpoint_response(response, deadline, work)? {
            Ok(value) => return Ok(value),
            Err(code) => {
                work.last_api_error_code = Some(code as u16);
                if code != Code::Busy {
                    return Err(HistoryError::ApiRefused);
                }
                add(&mut work.api_busy_responses, 1)?;
                control(cancel, deadline)?;
                retry = true;
                let remaining = deadline
                    .checked_duration_since(Instant::now())
                    .ok_or(HistoryError::Deadline)?;
                std::thread::sleep(BUSY_READ_BACKOFF.min(remaining));
            }
        }
    }
}
fn observe_checkpoint_response(
    response: cec_api::checkpoints::Decoded,
    _deadline: Instant,
    work: &mut HistoryWork,
) -> Result<cec_api::Result<Page>, HistoryError> {
    add(&mut work.checkpoint_responses, 1)?;
    add(
        &mut work.checkpoint_response_body_bytes,
        response.body_bytes as u64,
    )?;
    Ok(response.result)
}
fn publish(
    cache: &Path,
    name: &str,
    bytes: &[u8],
    work: &mut HistoryWork,
    budget: Option<&cec_ledger::page_store::PublicationBudget>,
    height: u64,
) -> Result<(), HistoryError> {
    private_dir(cache)?;
    let (retained_bytes, retained_files) = replacement_delta(cache, name, bytes)?;
    let publication = cec_ledger::page_store::publication_budget(cache, budget.cloned());
    let permit = publication
        .as_ref()
        .map(|budget| {
            budget(
                cache,
                cec_ledger::page_store::PublicationGrowth {
                    bytes: bytes.len() as u64,
                    files: 1,
                    retained_bytes,
                    retained_files,
                    height: Some(height),
                },
            )
        })
        .transpose()
        .map_err(|_| HistoryError::Evidence)?;
    publish_admitted(
        cache,
        name,
        bytes,
        work,
        permit.as_deref(),
        0,
        0,
        retained_bytes,
        retained_files,
    )?;
    if let Some(p) = permit {
        p.published().map_err(|_| HistoryError::Evidence)?;
    }
    Ok(())
}
fn replacement_delta(cache: &Path, name: &str, bytes: &[u8]) -> Result<(i64, i64), HistoryError> {
    let destination = cache.join(name);
    // Cache objects are reconstructible. Refuse symlinks and foreign files
    // instead of using them as writable aliases to other wallet state.
    let previous = match fs::symlink_metadata(&destination) {
        Ok(meta)
            if !meta.is_file()
                || meta.mode() & 0o077 != 0
                || meta.uid() != unsafe { libc::geteuid() } =>
        {
            return Err(HistoryError::Permissions);
        }
        Ok(meta) => Some(meta.len()),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
        Err(_) => return Err(HistoryError::Io),
    };
    let retained_bytes = i64::try_from(bytes.len()).map_err(|_| HistoryError::Counter)?
        - i64::try_from(previous.unwrap_or(0)).map_err(|_| HistoryError::Counter)?;
    Ok((retained_bytes, i64::from(previous.is_none())))
}
// This helper never acquires an admission/observer permit. Its caller holds
// one permit over sequential physical events, including a partial failure.
fn publish_admitted(
    cache: &Path,
    name: &str,
    bytes: &[u8],
    work: &mut HistoryWork,
    permit: Option<&dyn cec_ledger::page_store::PublicationPermit>,
    base_bytes: i64,
    base_files: i64,
    retained_bytes: i64,
    retained_files: i64,
) -> Result<(), HistoryError> {
    let destination = cache.join(name);
    let mut nonce = [0; 16];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| HistoryError::Io)?;
    let temporary = cache.join(format!(".runtime-cache-{}.tmp", hex::encode(nonce)));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&temporary)
        .map_err(|_| HistoryError::Io)?;
    if let Some(p) = permit {
        p.materialized(base_bytes, base_files + 1)
            .map_err(|_| HistoryError::Evidence)?;
    }
    // Record observed writes, including a partial write preceding a failure.
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let n = file.write(remaining).map_err(|_| HistoryError::Io)?;
        if n == 0 {
            return Err(HistoryError::Io);
        }
        add(&mut work.bytes_written, n as u64)?;
        remaining = &remaining[n..];
        if let Some(p) = permit {
            p.materialized(
                base_bytes + (bytes.len() - remaining.len()) as i64,
                base_files + 1,
            )
            .map_err(|_| HistoryError::Evidence)?;
        }
    }
    add(&mut work.file_sync_attempts, 1)?;
    file.sync_all().map_err(|_| HistoryError::Io)?;
    drop(file);
    if retained_files == 1 {
        // An absent leaf must stay absent until publication. In particular,
        // public repair cannot replace conflicting data installed by an actor
        // that ignored the cache lease between inspection and publication.
        #[cfg(target_os = "linux")]
        {
            use std::os::unix::ffi::OsStrExt;
            let from = std::ffi::CString::new(temporary.as_os_str().as_bytes())
                .map_err(|_| HistoryError::Configuration)?;
            let to = std::ffi::CString::new(destination.as_os_str().as_bytes())
                .map_err(|_| HistoryError::Configuration)?;
            // Both NUL-terminated paths live through the syscall. NOREPLACE
            // preserves any existing destination, including an unsafe alias.
            if unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    from.as_ptr(),
                    libc::AT_FDCWD,
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } != 0
            {
                return Err(HistoryError::Io);
            }
        }
        #[cfg(not(target_os = "linux"))]
        fs::rename(&temporary, destination).map_err(|_| HistoryError::Io)?;
    } else {
        fs::rename(&temporary, destination).map_err(|_| HistoryError::Io)?;
    }
    if let Some(p) = permit {
        p.materialized(base_bytes + retained_bytes, base_files + retained_files)
            .map_err(|_| HistoryError::Evidence)?;
    }
    add(&mut work.directory_sync_attempts, 1)?;
    File::open(cache)
        .and_then(|file| file.sync_all())
        .map_err(|_| HistoryError::Io)?;
    add(&mut work.files_written, 1)?;
    Ok(())
}
fn publish_pair(
    cache: &Path,
    first: (&str, &[u8]),
    second: (&str, &[u8]),
    work: &mut HistoryWork,
    budget: &cec_ledger::page_store::PublicationBudget,
    height: u64,
) -> Result<(), HistoryError> {
    private_dir(cache)?;
    if first.0 == second.0 {
        return Err(HistoryError::Evidence);
    }
    // Check both destinations before either dependent temporary is created.
    let (first_bytes, first_files) = replacement_delta(cache, first.0, first.1)?;
    let (second_bytes, second_files) = replacement_delta(cache, second.0, second.1)?;
    let first_temporary = i64::try_from(first.1.len()).map_err(|_| HistoryError::Counter)?;
    let second_temporary = i64::try_from(second.1.len()).map_err(|_| HistoryError::Counter)?;
    let retained_bytes = first_bytes
        .checked_add(second_bytes)
        .ok_or(HistoryError::Counter)?;
    let retained_files = first_files + second_files;
    // Rename releases each temporary before the next is created. Account the
    // componentwise maximum of these actual sequential phases, not two temps.
    let bytes = first_temporary
        .max(
            first_bytes
                .checked_add(second_temporary)
                .ok_or(HistoryError::Counter)?,
        )
        .max(retained_bytes)
        .max(0) as u64;
    let files = 1.max(first_files + 1).max(retained_files) as u64;
    let permit = budget(
        cache,
        cec_ledger::page_store::PublicationGrowth {
            bytes,
            files,
            retained_bytes,
            retained_files,
            height: Some(height),
        },
    )
    .map_err(|_| HistoryError::Evidence)?;
    publish_admitted(
        cache,
        first.0,
        first.1,
        work,
        Some(permit.as_ref()),
        0,
        0,
        first_bytes,
        first_files,
    )?;
    publish_admitted(
        cache,
        second.0,
        second.1,
        work,
        Some(permit.as_ref()),
        first_bytes,
        first_files,
        second_bytes,
        second_files,
    )?;
    permit.published().map_err(|_| HistoryError::Evidence)
}
/// Fetch only `(after, min(snapshot_tip, after + max_blocks)]`. There is no
/// aggregate lifetime byte cap. A turn, frame and native integer remain finite.
/// Interrupted work is retained as untrusted cache data, never a selected root.
pub(crate) fn download_suffix(
    config: &HistoryConfig,
    after: u64,
    max_blocks: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<HistoryResult, HistoryFailure> {
    download_suffix_budgeted(config, after, max_blocks, cancel, deadline, None)
}
/// Download through one captured observed tip without chasing later growth.
/// Each turn retains its existing bound and shares the caller's total deadline.
/// This releases the cache lease before another turn or native verification;
/// downloaded heights and bytes remain untrusted evidence.
pub(crate) fn download_snapshot(
    config: &HistoryConfig,
    after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<u64, HistoryFailure> {
    download_snapshot_with_pairs(config, after, cancel, deadline, CachePairs::Strict)
}

/// P10 and current NAM restored caches may contain a still-unselected terminal
/// certificate from an earlier snapshot. Retain that exact evidence as DATA
/// when the fresh block is identical; the caller must replay it from its actual
/// selected head. Original-source and owner bindings belong to the caller.
pub(crate) fn download_p10_snapshot(
    config: &HistoryConfig,
    after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<u64, HistoryFailure> {
    download_snapshot_with_pairs(config, after, cancel, deadline, CachePairs::P10Retained)
}

/// One public observation target only. Its untrusted target is bounded before
/// downloading; unlike wallet catch-up this never loops through a distant tip.
pub(crate) fn download_p10_observation(
    config: &HistoryConfig,
    after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<u64, HistoryFailure> {
    let began = Instant::now();
    let downloaded = download_suffix_with_pairs(
        config,
        after,
        MAX_TURN,
        cancel,
        deadline,
        None,
        CachePairs::P10Retained,
    );
    let result = match downloaded {
        Ok(result) => result,
        Err(failure) => {
            eprintln!(
                "SWAP_ABORT_PUBLIC stage=Download evidence={}",
                serde_json::json!({
                    "after_height":after,"elapsed_us":began.elapsed().as_micros(),
                    "error":failure.error,"work":failure.work
                })
            );
            return Err(failure);
        }
    };
    // The final fetched block authenticates its predecessor's application
    // result. It is verification evidence, not a third observation target.
    let target = observation_target(after, result.target_height);
    eprintln!(
        "SWAP_ABORT_PUBLIC stage=Download evidence={}",
        serde_json::json!({
            "after_height":after,"target_height":target.as_ref().ok(),
            "signed_successor_height":result.target_height,"observed_tip":result.observed_tip,
            "elapsed_us":began.elapsed().as_micros(),"error":target.as_ref().err(),"work":result.work
        })
    );
    target.map_err(|error| HistoryFailure {
        error,
        work: result.work,
    })
}

fn observation_target(after: u64, successor: u64) -> Result<u64, HistoryError> {
    let downloaded = successor.checked_sub(after).ok_or(HistoryError::Evidence)?;
    if !(1..=MAX_TURN).contains(&downloaded) {
        return Err(HistoryError::Evidence);
    }
    Ok(successor - 1)
}

#[derive(Clone, Copy)]
enum CachePairs {
    Strict,
    P10Retained,
}

fn download_snapshot_with_pairs(
    config: &HistoryConfig,
    mut after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    pairs: CachePairs,
) -> Result<u64, HistoryFailure> {
    let mut snapshot = None;
    loop {
        let result = download_suffix_with_pairs(
            config,
            after,
            MAX_TURN,
            cancel.clone(),
            deadline,
            None,
            pairs,
        )?;
        let wanted = *snapshot.get_or_insert(result.observed_tip);
        if result.after_height != after
            || result.target_height < after
            || result.target_height > result.observed_tip
            || result.observed_tip < wanted
            || (result.target_height == after && after < wanted)
        {
            return Err(HistoryFailure {
                error: HistoryError::Evidence,
                work: result.work,
            });
        }
        after = result.target_height;
        drop(result);
        if after >= wanted {
            return Ok(wanted);
        }
    }
}
// This is an explicit S23 laboratory read policy, not a generic HTTP or wallet
// retry. The server already permits up to sixteen checkpoints in the same
// finite response envelope; ordinary runtime history continues requesting one.
const S23_PAGE_LIMIT: u16 = 8;
// Let Tor's retained introduction-failure cache and circuit cleanup age while
// keeping the same running Tor and the caller's original aggregate deadline.
const S23_RECONNECT_QUIET: Duration = Duration::from_secs(155);
const S23_RECONNECT_CANCEL_POLL: Duration = Duration::from_millis(250);
#[derive(Default)]
struct S23DataWork {
    cache_pairs_reused: u64,
    fresh_pages: u64,
    transport_read_retries: u64,
    reconnect_allowance_consumed: bool,
}

/// Stage one fresh finite S23 private-history snapshot. Existing cache pairs
/// are bounded DATA only: this result conveys no authenticated height, wallet
/// advancement, inclusion or payment authority. The caller must replay the
/// complete suffix with its existing pinned native verifier before using it.
/// One unavailable read may reconnect, without rearming the original deadline.
pub(crate) fn download_s23_snapshot(
    config: &HistoryConfig,
    after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<u64, HistoryFailure> {
    if config.private_network.is_none() {
        return Err(HistoryFailure {
            error: HistoryError::Configuration,
            work: HistoryWork::default(),
        });
    }
    let mut work = HistoryWork::default();
    let mut data = S23DataWork::default();
    let result = s23_snapshot_data(config, after, &cancel, deadline, &mut work, &mut data);
    eprintln!(
        "S23_HISTORY_DATA_DIAGNOSTIC outcome={} cache_pairs_reused={} fresh_pages={} transport_read_retries={} authenticated=false",
        if result.is_ok() {
            "DATA_STAGED"
        } else {
            "FAILED"
        },
        data.cache_pairs_reused,
        data.fresh_pages,
        data.transport_read_retries,
    );
    result.map_err(|error| HistoryFailure { error, work })
}

fn s23_reconnect_wait(cancel: &AtomicBool, deadline: Instant) -> Result<(), HistoryError> {
    s23_reconnect_wait_with_clock(cancel, deadline, Instant::now, std::thread::sleep)
}
fn s23_reconnect_wait_with_clock(
    cancel: &AtomicBool,
    deadline: Instant,
    mut now: impl FnMut() -> Instant,
    mut sleep: impl FnMut(Duration),
) -> Result<(), HistoryError> {
    let quiet_end = now()
        .checked_add(S23_RECONNECT_QUIET)
        .ok_or(HistoryError::Counter)?;
    loop {
        if cancel.load(Ordering::Acquire) {
            return Err(HistoryError::Cancelled);
        }
        let current = now();
        if current >= deadline {
            return Err(HistoryError::Deadline);
        }
        if current >= quiet_end {
            return Ok(());
        }
        sleep(
            S23_RECONNECT_CANCEL_POLL
                .min(quiet_end.saturating_duration_since(current))
                .min(deadline.saturating_duration_since(current)),
        );
    }
}

fn s23_checkpoint_page(
    config: &HistoryConfig,
    next: u64,
    limit: u16,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
    data: &mut S23DataWork,
    reconnect_wait: &mut dyn FnMut(&AtomicBool, Instant) -> Result<(), HistoryError>,
) -> Result<Page, HistoryError> {
    loop {
        match checkpoint_page_with_limit(config, next, limit, cancel, deadline, work) {
            Ok(value) => {
                add(&mut data.fresh_pages, 1)?;
                return Ok(value);
            }
            Err(HistoryError::Unavailable)
                if work.last_transport_error_code == Some(Code::Unavailable as u16)
                    && !data.reconnect_allowance_consumed =>
            {
                control(cancel, deadline)?;
                // This allowance is shared by the entire snapshot, not renewed
                // per page or hidden inside the lower application transport.
                data.reconnect_allowance_consumed = true;
                eprintln!(
                    "S23_HISTORY_READ_RECONNECT stage=QUIET_WAIT class=UNAVAILABLE transport_code=19 requests_attempted={} retry_allowance_consumed=1 quiet_delay_ms=155000 cancel_poll_ms=250",
                    work.requests_attempted,
                );
                reconnect_wait(cancel, deadline)?;
                control(cancel, deadline)?;
                add(&mut data.transport_read_retries, 1)?;
            }
            Err(error) => return Err(error),
        }
    }
}

fn s23_page(
    page: Page,
    next: u64,
    after: u64,
    limit: u16,
    captured_tip: Option<u64>,
    _work: &mut HistoryWork,
) -> Result<Page, HistoryError> {
    if page.tip_height > i64::MAX as u64
        || page.tip_height < after
        || captured_tip.is_some_and(|tip| page.tip_height < tip)
        || page.checkpoints.len() > usize::from(limit)
    {
        return Err(HistoryError::Evidence);
    }
    if next > page.tip_height {
        if !page.checkpoints.is_empty() || page.next_height != next {
            return Err(HistoryError::Evidence);
        }
    } else {
        if page.checkpoints.is_empty() {
            return Err(HistoryError::Evidence);
        }
        let mut expected = next;
        for checkpoint in &page.checkpoints {
            if checkpoint.height != expected || checkpoint.height > page.tip_height {
                return Err(HistoryError::Evidence);
            }
            expected = expected.checked_add(1).ok_or(HistoryError::Counter)?;
        }
        if page.next_height != expected {
            return Err(HistoryError::Evidence);
        }
    }
    Ok(page)
}

fn s23_cached_pair(cache: &Path, height: u64) -> Result<bool, HistoryError> {
    let mut complete = true;
    for (name, limit) in [("block", MAX_BLOCK), ("commit", MAX_COMMIT)] {
        let path = cache.join(format!("{name}-{height}.json"));
        let metadata = match fs::symlink_metadata(&path) {
            Ok(metadata) => metadata,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                complete = false;
                continue;
            }
            Err(_) => return Err(HistoryError::Io),
        };
        if !metadata.is_file()
            || metadata.mode() & 0o077 != 0
            || metadata.uid() != unsafe { libc::geteuid() }
        {
            return Err(HistoryError::Permissions);
        }
        if metadata.len() > limit as u64 {
            return Err(HistoryError::Evidence);
        }
        // Refuse pathname substitutions between lookup and open, including
        // symlinks/FIFOs. Content remains untrusted until the caller's replay.
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(&path)
            .map_err(|_| HistoryError::Io)?;
        let opened = file.metadata().map_err(|_| HistoryError::Io)?;
        if !opened.is_file()
            || opened.mode() & 0o077 != 0
            || opened.uid() != unsafe { libc::geteuid() }
            || opened.dev() != metadata.dev()
            || opened.ino() != metadata.ino()
        {
            return Err(HistoryError::Permissions);
        }
        if opened.len() > limit as u64 {
            return Err(HistoryError::Evidence);
        }
    }
    Ok(complete)
}

fn s23_snapshot_data(
    config: &HistoryConfig,
    after: u64,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
    data: &mut S23DataWork,
) -> Result<u64, HistoryError> {
    s23_snapshot_data_with_reconnect_wait(
        config,
        after,
        cancel,
        deadline,
        work,
        data,
        &mut s23_reconnect_wait,
    )
}
fn s23_snapshot_data_with_reconnect_wait(
    config: &HistoryConfig,
    after: u64,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
    data: &mut S23DataWork,
    reconnect_wait: &mut dyn FnMut(&AtomicBool, Instant) -> Result<(), HistoryError>,
) -> Result<u64, HistoryError> {
    if after > i64::MAX as u64 {
        return Err(HistoryError::Configuration);
    }
    let mut owner = Some(acquire(config)?);
    let mut next = after.checked_add(1).ok_or(HistoryError::Counter)?;
    // Always challenge the actual selected route before considering cached
    // leaves. A prior filename, cache maximum or previous tip is not a cursor.
    let first = s23_checkpoint_page(
        config,
        next,
        S23_PAGE_LIMIT,
        cancel,
        deadline,
        work,
        data,
        reconnect_wait,
    )?;
    let first = s23_page(first, next, after, S23_PAGE_LIMIT, None, work)?;
    control(cancel, deadline)?;
    let target = first.tip_height;
    let mut pending: std::collections::VecDeque<_> = first.checkpoints.into();
    let mut turn_end = target.min(after.checked_add(MAX_TURN).ok_or(HistoryError::Counter)?);
    while next <= target {
        control(cancel, deadline)?;
        // Preserve the existing finite turn/cache-lease boundary, even when
        // most of this turn needs no network read. No deadline is renewed.
        if next > turn_end {
            drop(owner.take());
            owner = Some(acquire(config)?);
            turn_end = target.min(
                next.checked_add(MAX_TURN - 1)
                    .ok_or(HistoryError::Counter)?,
            );
        }
        let cached = s23_cached_pair(&config.cache, next)?;
        let fetched = if let Some(checkpoint) = pending.pop_front() {
            if checkpoint.height != next {
                return Err(HistoryError::Evidence);
            }
            let block = checkpoint.block;
            let commit = checkpoint.commit;
            add(&mut work.block_bytes_downloaded, block.len() as u64)?;
            add(&mut work.commit_bytes_downloaded, commit.len() as u64)?;
            Some((block, commit))
        } else {
            None
        };
        if cached {
            add(&mut data.cache_pairs_reused, 1)?;
        } else if let Some((block, commit)) = fetched {
            control(cancel, deadline)?;
            publish(
                &config.cache,
                &format!("block-{next}.json"),
                &block,
                work,
                None,
                next,
            )?;
            publish(
                &config.cache,
                &format!("commit-{next}.json"),
                &commit,
                work,
                None,
                next,
            )?;
        } else {
            let limit = u16::try_from((target - next + 1).min(u64::from(S23_PAGE_LIMIT)))
                .map_err(|_| HistoryError::Counter)?;
            let page = s23_checkpoint_page(
                config,
                next,
                limit,
                cancel,
                deadline,
                work,
                data,
                reconnect_wait,
            )?;
            let page = s23_page(page, next, after, limit, Some(target), work)?;
            pending = page.checkpoints.into();
            continue;
        }
        control(cancel, deadline)?;
        next = next.checked_add(1).ok_or(HistoryError::Counter)?;
    }
    control(cancel, deadline)?;
    Ok(target)
}

// These fields select additional public DATA, not a validator authority. Opaque
// non-native transport fixtures remain opaque; the native verifier rejects any
// missing/malformed native header before completing replay.
fn required_native_validators(block: &[u8], height: u64) -> Result<Option<u64>, HistoryError> {
    let Ok(value) = serde_json::from_slice::<serde_json::Value>(block) else {
        return Ok(None);
    };
    if !value["error"].is_null() {
        return Err(HistoryError::Evidence);
    }
    // The maintained native source accepts both a bare Comet ResultBlock and
    // its JSON-RPC envelope. This is the same DATA format distinction as the
    // pinned helper, not a second history or checkpoint parser.
    let result = value.get("result").unwrap_or(&value);
    let Some(header) = result.pointer("/block/header") else {
        return Ok(None);
    };
    if header["height"]
        .as_str()
        .and_then(|s| s.parse::<u64>().ok())
        != Some(height)
    {
        return Err(HistoryError::Evidence);
    }
    let hash = |name| -> Result<[u8; 32], HistoryError> {
        let encoded = header[name].as_str().ok_or(HistoryError::Evidence)?;
        let mut hash = [0; 32];
        hex::decode_to_slice(encoded, &mut hash).map_err(|_| HistoryError::Evidence)?;
        Ok(hash)
    };
    if hash("validators_hash")? == hash("next_validators_hash")? {
        Ok(None)
    } else {
        Ok(Some(height.checked_add(1).ok_or(HistoryError::Counter)?))
    }
}

fn checked_validator_data(bytes: &[u8], height: u64) -> Result<(), HistoryError> {
    if bytes.is_empty() || bytes.len() > MAX_NATIVE_VALIDATORS {
        return Err(HistoryError::Evidence);
    }
    let value: serde_json::Value =
        serde_json::from_slice(bytes).map_err(|_| HistoryError::Evidence)?;
    let result = value.get("result").unwrap_or(&value);
    let validators = result["validators"]
        .as_array()
        .ok_or(HistoryError::Evidence)?;
    let count = validators.len();
    if !value["error"].is_null()
        || result["block_height"]
            .as_str()
            .and_then(|s| s.parse::<u64>().ok())
            != Some(height)
        || !matches!(count, 1 | 3 | 4)
        || result["count"].as_str() != Some(count.to_string().as_str())
        || result["total"].as_str() != Some(count.to_string().as_str())
    {
        return Err(HistoryError::Evidence);
    }
    // Multi-member carrier validation never selects membership. The original
    // admitted genesis and signed native replay own the expected keys/powers.
    // Reject pagination, duplicate keys and aliases before retaining DATA.
    if count > 1 {
        use sha2::{Digest, Sha256};
        let mut keys = std::collections::BTreeSet::new();
        let mut total = 0i64;
        for validator in validators {
            let key = &validator["pub_key"];
            let public: [u8; 32] =
                cec_api::decode(key["value"].as_str().ok_or(HistoryError::Evidence)?, 32)
                    .map_err(|_| HistoryError::Evidence)?
                    .try_into()
                    .map_err(|_| HistoryError::Evidence)?;
            let power = validator["voting_power"]
                .as_str()
                .and_then(|s| s.parse::<i64>().ok())
                .ok_or(HistoryError::Evidence)?;
            total = total.checked_add(power).ok_or(HistoryError::Evidence)?;
            if key["type"] != "tendermint/PubKeyEd25519"
                || !keys.insert(public)
                || power <= 0
                || total > i64::MAX / 8
                || validator["address"].as_str()
                    != Some(hex::encode_upper(&Sha256::digest(public)[..20]).as_str())
            {
                return Err(HistoryError::Evidence);
            }
        }
    }
    // The pinned observer owns exact original-key/address, bounded positive
    // power, signed header hash and commit checks. Rust replay independently
    // compares the result with committed staking current/next powers.
    Ok(())
}

fn retained_cache(cache: &Path, name: &str, bound: usize) -> Result<Option<Vec<u8>>, HistoryError> {
    let path = cache.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(None),
        Err(_) => Err(HistoryError::Io),
        Ok(_) => crate::secret_store::read_private(&path, bound)
            .map(Some)
            .map_err(|_| HistoryError::Evidence),
    }
}

/// Only the native RPC's unsigned terminal-commit metadata may advance here.
/// The exact retained transcript remains the input to native/CEC replay; this
/// comparison grants no validity, finality, writer or provider authority.
fn retained_commit_metadata_transition(retained: &[u8], fresh: &[u8]) -> bool {
    use cec_core::cj;
    use serde_json::Value;

    fn block_id(value: &Value) -> Option<()> {
        let id = cj::exact_fields(value, &["hash", "parts"]).ok()?;
        let parts = cj::exact_fields(&id["parts"], &["total", "hash"]).ok()?;
        if !id["hash"].is_string()
            || parts["total"].as_u64().is_none()
            || !parts["hash"].is_string()
        {
            return None;
        }
        Some(())
    }

    fn complete(value: &Value, canonical: bool) -> Option<()> {
        let root = cj::exact_fields(value, &["jsonrpc", "id", "result"]).ok()?;
        // Engine::raw fixes this request identity; no ID normalization or
        // alternate envelope is admitted by this one metadata exception.
        if root["jsonrpc"] != "2.0" || root["id"].as_u64() != Some(1) {
            return None;
        }
        let result = cj::exact_fields(&root["result"], &["signed_header", "canonical"]).ok()?;
        if result["canonical"].as_bool() != Some(canonical) {
            return None;
        }
        let signed = cj::exact_fields(&result["signed_header"], &["header", "commit"]).ok()?;
        let header = cj::exact_fields(
            &signed["header"],
            &[
                "version",
                "chain_id",
                "height",
                "time",
                "last_block_id",
                "last_commit_hash",
                "data_hash",
                "validators_hash",
                "next_validators_hash",
                "consensus_hash",
                "app_hash",
                "last_results_hash",
                "evidence_hash",
                "proposer_address",
            ],
        )
        .ok()?;
        let commit = cj::exact_fields(
            &signed["commit"],
            &["height", "round", "block_id", "signatures"],
        )
        .ok()?;
        // The frozen I5 RPC omits the zero application version. Keep this
        // metadata exception on that actual carrier shape.
        let version = cj::exact_fields(&header["version"], &["block"]).ok()?;
        if version.values().any(|value| !value.is_string())
            || header.iter().any(|(name, value)| {
                !matches!(name.as_str(), "version" | "last_block_id") && !value.is_string()
            })
            || header["height"].as_str().is_none_or(str::is_empty)
            || header["height"] != commit["height"]
            || commit["round"].as_u64().is_none()
        {
            return None;
        }
        block_id(&header["last_block_id"])?;
        block_id(&commit["block_id"])?;
        let signatures = commit["signatures"].as_array()?;
        if signatures.is_empty() {
            return None;
        }
        for signature in signatures {
            let fields = cj::exact_fields(
                signature,
                &[
                    "block_id_flag",
                    "validator_address",
                    "timestamp",
                    "signature",
                ],
            )
            .ok()?;
            if fields["block_id_flag"].as_u64().is_none()
                || !fields["validator_address"].is_string()
                || !fields["timestamp"].is_string()
                || !(fields["signature"].is_string() || fields["signature"].is_null())
            {
                return None;
            }
        }
        Some(())
    }

    let (Ok(mut retained), Ok(fresh)) = (
        cj::parse_unique(retained, MAX_COMMIT),
        cj::parse_unique(fresh, MAX_COMMIT),
    ) else {
        return false;
    };
    if complete(&retained, false).is_none() || complete(&fresh, true).is_none() {
        return false;
    }
    retained["result"]["canonical"] = Value::Bool(true);
    retained == fresh
}

fn preserve_cached_pair(
    cache: &Path,
    height: u64,
    block: &[u8],
    commit: &[u8],
    work: &mut HistoryWork,
    budget: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<(), HistoryError> {
    let names = [
        format!("block-{height}.json"),
        format!("commit-{height}.json"),
    ];
    let old = [
        retained_cache(cache, &names[0], MAX_BLOCK)?,
        retained_cache(cache, &names[1], MAX_COMMIT)?,
    ];
    if old[0].as_deref().is_some_and(|bytes| bytes != block) {
        return Err(HistoryError::Evidence);
    }
    if let Some(retained) = old[1].as_deref() {
        if retained != commit
            && (old[0].is_none() || !retained_commit_metadata_transition(retained, commit))
        {
            return Err(HistoryError::Evidence);
        }
    }
    if old.iter().all(Option::is_none) {
        if let Some(budget) = budget {
            return publish_pair(
                cache,
                (&names[0], block),
                (&names[1], commit),
                work,
                budget,
                height,
            );
        }
    }
    for ((retained, name), bytes) in old.iter().zip(&names).zip([block, commit]) {
        if retained.is_none() {
            publish(cache, name, bytes, work, budget, height)?;
        }
    }
    Ok(())
}

fn complete_native_validators(
    config: &HistoryConfig,
    block: &[u8],
    block_height: u64,
    cancel: &AtomicBool,
    deadline: Instant,
    work: &mut HistoryWork,
    budget: Option<&cec_ledger::page_store::PublicationBudget>,
) -> Result<(), HistoryError> {
    let Some(height) = required_native_validators(block, block_height)? else {
        return Ok(());
    };
    let name = format!("validators-{height}.json");
    if let Some(bytes) = retained_cache(&config.cache, &name, MAX_NATIVE_VALIDATORS)? {
        return checked_validator_data(&bytes, height);
    }
    if config.private_network.is_some() {
        return Err(HistoryError::ApiRefused);
    }
    let mut retry = false;
    let bytes = loop {
        control(cancel, deadline)?;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(HistoryError::Deadline)?;
        if retry {
            add(&mut work.busy_read_retries, 1)?;
        }
        add(&mut work.requests_attempted, 1)?;
        let response = post_blocking(
            config.address,
            &Request::GetNativeValidators { height },
            MAX_NATIVE_VALIDATORS,
            remaining.min(config.request_timeout),
        )
        .map_err(|code| record_transport_failure(code, deadline, Instant::now(), work))?;
        control(cancel, deadline)?;
        let code = match response.into_result() {
            Ok(value) => {
                let bytes = serde_json::to_vec(&value).map_err(|_| HistoryError::Evidence)?;
                checked_validator_data(&bytes, height)?;
                break bytes;
            }
            Err(code) => code,
        };
        work.last_api_error_code = Some(code as u16);
        if code != Code::Busy {
            return Err(HistoryError::ApiRefused);
        }
        add(&mut work.api_busy_responses, 1)?;
        retry = true;
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .ok_or(HistoryError::Deadline)?;
        std::thread::sleep(remaining.min(BUSY_READ_BACKOFF));
    };
    control(cancel, deadline)?;
    publish(&config.cache, &name, &bytes, work, budget, height)
}

fn p10_retained_pair(cache: &Path, height: u64, fresh_block: &[u8]) -> Result<bool, HistoryError> {
    // Inspect both paths before choosing any fast path, including a partial
    // pair's unsafe second leaf. A filename or prior tip is never authority.
    let complete = s23_cached_pair(cache, height)?;
    let block = retained_cache(cache, &format!("block-{height}.json"), MAX_BLOCK)?;
    let commit = retained_cache(cache, &format!("commit-{height}.json"), MAX_COMMIT)?;
    match (block, commit) {
        (None, None) if !complete => Ok(false),
        (Some(block), Some(_)) if complete && block == fresh_block => Ok(true),
        _ => Err(HistoryError::Evidence),
    }
}

fn p10_retained_through(cache: &Path, after: u64, max_blocks: u64) -> Result<u64, HistoryError> {
    let end = after.checked_add(max_blocks).ok_or(HistoryError::Counter)?;
    let mut through = after;
    for height in after.checked_add(1).ok_or(HistoryError::Counter)?..=end {
        if !s23_cached_pair(cache, height)? {
            // A partial pair cannot act as a retained prefix or be overwritten.
            for (name, bound) in [("block", MAX_BLOCK), ("commit", MAX_COMMIT)] {
                if retained_cache(cache, &format!("{name}-{height}.json"), bound)?.is_some() {
                    return Err(HistoryError::Evidence);
                }
            }
            break;
        }
        through = height;
    }
    Ok(through)
}

pub(crate) fn download_suffix_budgeted(
    config: &HistoryConfig,
    after: u64,
    max_blocks: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    budget: Option<cec_ledger::page_store::PublicationBudget>,
) -> Result<HistoryResult, HistoryFailure> {
    download_suffix_with_pairs(
        config,
        after,
        max_blocks,
        cancel,
        deadline,
        budget,
        CachePairs::Strict,
    )
}

fn download_suffix_with_pairs(
    config: &HistoryConfig,
    after: u64,
    max_blocks: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    budget: Option<cec_ledger::page_store::PublicationBudget>,
    pairs: CachePairs,
) -> Result<HistoryResult, HistoryFailure> {
    let mut work = HistoryWork::default();
    let result = (|| {
        if after > i64::MAX as u64 || !(1..=MAX_TURN).contains(&max_blocks) {
            return Err(HistoryError::Configuration);
        }
        let owner = acquire(config)?;
        let mut next = after.checked_add(1).ok_or(HistoryError::Counter)?;
        let mut target = None;
        let mut retained_through = None;
        loop {
            control(&cancel, deadline)?;
            let response = checkpoint_page(config, next, &cancel, deadline, &mut work)?;
            let page = response;
            control(&cancel, deadline)?;
            if page.tip_height > i64::MAX as u64
                || page.checkpoints.len() > 1
                || page.tip_height < after
            {
                return Err(HistoryError::Evidence);
            }
            let observed_tip = page.tip_height;
            if matches!(pairs, CachePairs::P10Retained) {
                let through = match retained_through {
                    Some(through) => through,
                    None => {
                        let through = p10_retained_through(&config.cache, after, max_blocks)?;
                        retained_through = Some(through);
                        through
                    }
                };
                if observed_tip < through {
                    return Err(HistoryError::Evidence);
                }
            }
            let end = *target.get_or_insert(
                page.tip_height
                    .min(after.checked_add(max_blocks).ok_or(HistoryError::Counter)?),
            );
            if page.tip_height < end {
                return Err(HistoryError::Evidence);
            }
            if end == after {
                if !page.checkpoints.is_empty() || page.next_height != next {
                    return Err(HistoryError::Evidence);
                }
                return Ok((end, observed_tip, owner));
            }
            let wanted_next = next.checked_add(1).ok_or(HistoryError::Counter)?;
            if page.checkpoints.len() != 1
                || page.next_height != wanted_next
                || page.checkpoints[0].height != next
            {
                return Err(HistoryError::Evidence);
            }
            let checkpoint = &page.checkpoints[0];
            let block = &checkpoint.block;
            let commit = &checkpoint.commit;
            add(&mut work.block_bytes_downloaded, block.len() as u64)?;
            add(&mut work.commit_bytes_downloaded, commit.len() as u64)?;
            control(&cancel, deadline)?;
            let retained = match pairs {
                CachePairs::Strict => false,
                CachePairs::P10Retained => p10_retained_pair(&config.cache, next, block)?,
            };
            if !retained {
                preserve_cached_pair(
                    &config.cache,
                    next,
                    block,
                    commit,
                    &mut work,
                    budget.as_ref(),
                )?;
            }
            // This also backfills a missing export when this suffix's matching
            // block/commit pair was already retained by an interrupted read.
            complete_native_validators(
                config,
                block,
                next,
                &cancel,
                deadline,
                &mut work,
                budget.as_ref(),
            )?;
            control(&cancel, deadline)?;
            if next == end {
                return Ok((end, observed_tip, owner));
            }
            next = wanted_next;
        }
    })();
    match result {
        Ok((target_height, observed_tip, owner)) => Ok(HistoryResult {
            after_height: after,
            target_height,
            observed_tip,
            work,
            _cache_owner: owner,
        }),
        Err(error) => Err(HistoryFailure { error, work }),
    }
}

#[cfg(test)]
mod inner_limit_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    fn retained_commit_value(canonical: bool) -> serde_json::Value {
        // Shape-only carrier fixture. Native signature/history authentication
        // remains with the unchanged pinned verifier and CEC replay.
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{
            "canonical":canonical,"signed_header":{
                "header":{
                    "version":{"block":"11"},"chain_id":"component",
                    "height":"540","time":"2026-10-28T00:00:00Z",
                    "last_block_id":{"hash":"data","parts":{"total":1,"hash":"data"}},
                    "last_commit_hash":"data","data_hash":"data","validators_hash":"data",
                    "next_validators_hash":"data","consensus_hash":"data","app_hash":"data",
                    "last_results_hash":"data","evidence_hash":"data","proposer_address":"data"
                },
                "commit":{"height":"540","round":0,
                    "block_id":{"hash":"data","parts":{"total":1,"hash":"data"}},
                    "signatures":[{"block_id_flag":2,"validator_address":"data",
                        "timestamp":"2026-10-28T00:00:00Z","signature":"data"}]}
            }
        }})
    }

    #[test]
    fn retained_commit_metadata_transition_requires_unique_exact_complete_envelopes() {
        let retained = retained_commit_value(false);
        let fresh = retained_commit_value(true);
        let bytes = |value: &serde_json::Value| serde_json::to_vec(value).unwrap();
        let old = bytes(&retained);
        let new = bytes(&fresh);
        assert!(retained_commit_metadata_transition(&old, &new));
        assert!(!retained_commit_metadata_transition(&new, &old));
        assert!(!retained_commit_metadata_transition(&old, &old));
        assert!(!retained_commit_metadata_transition(&new, &new));
        for (pointer, replacement) in [
            ("/jsonrpc", serde_json::json!("1.0")),
            ("/id", serde_json::json!(2)),
            ("/id", serde_json::json!("1")),
            ("/id", serde_json::Value::Null),
            ("/result/canonical", serde_json::json!("true")),
            ("/result/signed_header", serde_json::Value::Null),
            ("/result/signed_header/header", serde_json::json!({})),
            (
                "/result/signed_header/header/height",
                serde_json::json!("541"),
            ),
            (
                "/result/signed_header/header/app_hash",
                serde_json::json!("changed"),
            ),
            ("/result/signed_header/commit/round", serde_json::json!(1)),
            (
                "/result/signed_header/commit/signatures",
                serde_json::json!([]),
            ),
            (
                "/result/signed_header/commit/signatures/0/signature",
                serde_json::json!("changed"),
            ),
        ] {
            let mut changed = fresh.clone();
            *changed.pointer_mut(pointer).unwrap() = replacement;
            assert!(!retained_commit_metadata_transition(&old, &bytes(&changed)));
        }
        // Equal malformed/extended shapes cannot enter the exception merely
        // because their canonical booleans happen to have the expected values.
        for (container, field, extra) in [
            ("", "error", true),
            ("/result", "extra", true),
            ("/result/signed_header", "extra", true),
            ("", "jsonrpc", false),
            ("", "id", false),
            ("/result", "signed_header", false),
            ("/result/signed_header", "header", false),
            ("/result/signed_header/header", "height", false),
            ("/result/signed_header/header/version", "block", false),
            ("/result/signed_header/commit/block_id/parts", "hash", false),
            ("/result/signed_header/commit", "signatures", false),
        ] {
            let mut before = retained.clone();
            let mut after = fresh.clone();
            for value in [&mut before, &mut after] {
                let object = value
                    .pointer_mut(container)
                    .unwrap()
                    .as_object_mut()
                    .unwrap();
                if extra {
                    object.insert(field.into(), serde_json::Value::Null);
                } else {
                    object.remove(field);
                }
            }
            assert!(!retained_commit_metadata_transition(
                &bytes(&before),
                &bytes(&after)
            ));
        }
        let old_text = String::from_utf8(old.clone()).unwrap();
        let new_text = String::from_utf8(new.clone()).unwrap();
        for (from, to) in [
            ("\"id\":1", "\"id\":9,\"id\":1"),
            ("\"id\":1", "\"id\":1,\"\\u0069d\":1"),
            ("\"result\":", "\"result\":{},\"result\":"),
            ("\"height\":\"540\"", "\"height\":\"1\",\"height\":\"540\""),
        ] {
            assert!(!retained_commit_metadata_transition(
                old_text.replacen(from, to, 1).as_bytes(),
                &new,
            ));
            assert!(!retained_commit_metadata_transition(
                &old,
                new_text.replacen(from, to, 1).as_bytes(),
            ));
        }
        assert!(!retained_commit_metadata_transition(
            old_text
                .replacen(
                    "\"canonical\":false",
                    "\"canonical\":true,\"canonical\":false",
                    1
                )
                .as_bytes(),
            &new,
        ));
        assert!(!retained_commit_metadata_transition(
            &old,
            new_text
                .replacen(
                    "\"canonical\":true",
                    "\"canonical\":false,\"canonical\":true",
                    1
                )
                .as_bytes(),
        ));
        assert!(!retained_commit_metadata_transition(&old, b"{"));
        assert!(!retained_commit_metadata_transition(
            &old,
            &vec![b' '; MAX_COMMIT + 1],
        ));
    }

    #[test]
    fn p10_retained_pair_refuses_partial_unsafe_and_changed_block_data() {
        use std::os::unix::fs::PermissionsExt;
        let cache = pair_cache();
        assert_eq!(p10_retained_pair(&cache, 99, b"block"), Ok(false));
        assert_eq!(p10_retained_through(&cache, 98, 2), Ok(98));
        s23_test_cached(&cache, 99, b"block", None);
        assert_eq!(
            p10_retained_pair(&cache, 99, b"block"),
            Err(HistoryError::Evidence)
        );
        assert_eq!(
            p10_retained_through(&cache, 98, 2),
            Err(HistoryError::Evidence)
        );
        publish(
            &cache,
            "commit-99.json",
            b"commit",
            &mut HistoryWork::default(),
            None,
            99,
        )
        .unwrap();
        assert_eq!(p10_retained_pair(&cache, 99, b"block"), Ok(true));
        assert_eq!(p10_retained_through(&cache, 98, 2), Ok(99));
        assert_eq!(
            p10_retained_pair(&cache, 99, b"changed block"),
            Err(HistoryError::Evidence)
        );
        fs::set_permissions(
            cache.join("commit-99.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(
            p10_retained_pair(&cache, 99, b"block"),
            Err(HistoryError::Permissions)
        );
        assert_eq!(fs::read(cache.join("block-99.json")).unwrap(), b"block");
        assert_eq!(fs::read(cache.join("commit-99.json")).unwrap(), b"commit");
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    #[ignore = "read-only retained Run04 public H99/H100 evidence required"]
    fn p10_retained_run04_terminal_certificate_stays_exact_data() {
        use sha2::{Digest, Sha256};
        let run = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S05-P10/run-04",
        );
        let pinned = |name: &str, digest: &str| {
            let bytes = fs::read(run.join(name)).unwrap();
            assert_eq!(hex::encode(Sha256::digest(&bytes)), digest);
            bytes
        };
        let block = pinned(
            "restored/operator/history-cache/block-99.json",
            "1b4675c42787a35878b141d0723f34171b9ea708ba5b0d1b5b688f1fd5ded990",
        );
        let old = pinned(
            "restored/operator/history-cache/commit-99.json",
            "88a8b06739553ee7f3ecf64c7ea4754e586832339377509f00e6d9c6c3fffa13",
        );
        let next = pinned(
            "history/block-100.json",
            "8ec1032e39a5b1472eee1d961563d2471051bbdad881e3ef5104df2c2c7bdeff",
        );
        // Construct disposable request DATA from the actual public next block.
        // This test neither verifies signatures nor supplies a native verdict.
        let mut fresh: serde_json::Value = serde_json::from_slice(&old).unwrap();
        let next: serde_json::Value = serde_json::from_slice(&next).unwrap();
        assert_eq!(fresh["result"]["canonical"], false);
        let old_commit = fresh["result"]["signed_header"]["commit"].clone();
        let next_commit = next["result"]["block"]["last_commit"].clone();
        assert_eq!(old_commit["height"], "99");
        assert_eq!(old_commit["block_id"], next_commit["block_id"]);
        assert_eq!(old_commit["round"], next_commit["round"]);
        assert_ne!(old_commit["signatures"], next_commit["signatures"]);
        fresh["result"]["canonical"] = true.into();
        fresh["result"]["signed_header"]["commit"] = next_commit;
        let fresh = serde_json::to_vec(&fresh).unwrap();
        let cache = pair_cache();
        s23_test_cached(&cache, 99, &block, Some(&old));
        let identity = ["block-99.json", "commit-99.json"].map(|name| {
            let metadata = fs::symlink_metadata(cache.join(name)).unwrap();
            (metadata.dev(), metadata.ino())
        });
        let lease = acquire_public_body_guard(&cache).unwrap();
        assert_eq!(p10_retained_through(&cache, 98, MAX_TURN), Ok(99));
        let mut work = HistoryWork::default();
        assert_eq!(
            preserve_cached_pair(&cache, 99, &block, &fresh, &mut work, None),
            Err(HistoryError::Evidence)
        );
        assert_eq!(p10_retained_pair(&cache, 99, &block), Ok(true));
        assert_eq!(fs::read(cache.join("block-99.json")).unwrap(), block);
        assert_eq!(fs::read(cache.join("commit-99.json")).unwrap(), old);
        for (name, expected) in ["block-99.json", "commit-99.json"]
            .into_iter()
            .zip(identity)
        {
            let metadata = fs::symlink_metadata(cache.join(name)).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), expected);
        }
        assert_eq!((work.files_written, work.bytes_written), (0, 0));
        drop(lease);
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn retained_commit_metadata_transition_preserves_complete_pair_bytes_inode_and_budget() {
        let cache = pair_cache();
        let block = b"exact retained block DATA";
        let old = serde_json::to_vec(&retained_commit_value(false)).unwrap();
        let new = serde_json::to_vec(&retained_commit_value(true)).unwrap();
        s23_test_cached(&cache, 540, block, Some(&old));
        let identity = ["block-540.json", "commit-540.json"].map(|name| {
            let metadata = fs::symlink_metadata(cache.join(name)).unwrap();
            (metadata.dev(), metadata.ino())
        });
        let budget: cec_ledger::page_store::PublicationBudget =
            Arc::new(|_, _| panic!("retained pair must not reserve publication growth"));
        let mut work = HistoryWork::default();
        assert_eq!(
            preserve_cached_pair(&cache, 540, block, &new, &mut work, Some(&budget)),
            Ok(())
        );
        assert_eq!(
            preserve_cached_pair(&cache, 540, block, &old, &mut work, Some(&budget)),
            Ok(())
        );
        assert_eq!(
            preserve_cached_pair(&cache, 540, b"changed", &new, &mut work, Some(&budget)),
            Err(HistoryError::Evidence)
        );
        assert_eq!(
            preserve_cached_pair(&cache, 540, block, b"changed", &mut work, Some(&budget)),
            Err(HistoryError::Evidence)
        );
        assert_eq!(fs::read(cache.join("block-540.json")).unwrap(), block);
        assert_eq!(fs::read(cache.join("commit-540.json")).unwrap(), old);
        for (name, expected) in ["block-540.json", "commit-540.json"]
            .into_iter()
            .zip(identity)
        {
            let metadata = fs::symlink_metadata(cache.join(name)).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), expected);
        }
        assert_eq!(
            (
                work.files_written,
                work.bytes_written,
                work.file_sync_attempts,
                work.directory_sync_attempts
            ),
            (0, 0, 0, 0)
        );
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn retained_commit_metadata_transition_refuses_partial_pair_without_writing() {
        let cache = pair_cache();
        let old = serde_json::to_vec(&retained_commit_value(false)).unwrap();
        let new = serde_json::to_vec(&retained_commit_value(true)).unwrap();
        publish(
            &cache,
            "commit-540.json",
            &old,
            &mut HistoryWork::default(),
            None,
            540,
        )
        .unwrap();
        let inode = fs::symlink_metadata(cache.join("commit-540.json"))
            .unwrap()
            .ino();
        let mut work = HistoryWork::default();
        assert_eq!(
            preserve_cached_pair(&cache, 540, b"block", &new, &mut work, None),
            Err(HistoryError::Evidence)
        );
        assert!(!cache.join("block-540.json").exists());
        assert_eq!(fs::read(cache.join("commit-540.json")).unwrap(), old);
        assert_eq!(
            fs::symlink_metadata(cache.join("commit-540.json"))
                .unwrap()
                .ino(),
            inode
        );
        assert_eq!((work.files_written, work.bytes_written), (0, 0));
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    #[ignore = "one explicitly selected retained I5 H540 public-DATA preservation check; no replay"]
    fn retained_commit_metadata_transition_actual_i5_h540_preserves_originals() {
        use sha2::{Digest, Sha256};
        let root = Path::new(
            "/media/echo/WD4TB1/privacy_coin/cec_subagents/dpos-source/.local/CEC-DPoS/S04-I5/run-01",
        );
        let paths = [
            root.join("recovery/r/history-cache/block-540.json"),
            root.join("recovery/r/history-cache/commit-540.json"),
            root.join("history/commit-540.json"),
        ];
        let expected = [
            (
                1809,
                "0506bc042fe8fb4ff37cc5225fc21e43c218b579dc5862973638be0e54223d64",
            ),
            (
                1604,
                "8ec1756aa8631efea02aaeb3aadb5cd976dfbc35eb4fb10c0ed9e97baa9167b4",
            ),
            (
                1603,
                "47a3040d6a84f842205eaf0afc42ddd543b71ac257e606b4428aea2be0887528",
            ),
        ];
        let bytes = paths.each_ref().map(|path| {
            crate::secret_store::read_private(path, MAX_COMMIT)
                .unwrap_or_else(|_| panic!("I5_H540_PRIVATE_INPUT"))
        });
        let identities = paths.each_ref().map(|path| {
            let metadata = fs::symlink_metadata(path).unwrap();
            (metadata.dev(), metadata.ino())
        });
        for (raw, (length, hash)) in bytes.iter().zip(expected) {
            assert_eq!(raw.len(), length);
            assert!(hex::encode(Sha256::digest(raw)) == hash);
        }
        assert!(retained_commit_metadata_transition(&bytes[1], &bytes[2]));
        // Only this absent disposable scratch receives publication calls.
        let scratch = pair_cache();
        s23_test_cached(&scratch, 540, &bytes[0], Some(&bytes[1]));
        let scratch_path = scratch.join("commit-540.json");
        let scratch_inode = fs::symlink_metadata(&scratch_path).unwrap().ino();
        let mut work = HistoryWork::default();
        assert_eq!(
            preserve_cached_pair(&scratch, 540, &bytes[0], &bytes[2], &mut work, None),
            Ok(())
        );
        assert_eq!(fs::read(&scratch_path).unwrap(), bytes[1]);
        assert_eq!(
            fs::symlink_metadata(&scratch_path).unwrap().ino(),
            scratch_inode
        );
        assert_eq!((work.files_written, work.bytes_written), (0, 0));
        for ((path, original), identity) in paths.iter().zip(&bytes).zip(identities) {
            let after = crate::secret_store::read_private(path, MAX_COMMIT).unwrap();
            assert!(after == *original);
            let metadata = fs::symlink_metadata(path).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), identity);
        }
        fs::remove_dir_all(scratch).unwrap();
    }

    fn native_validators_block(height: u64) -> Vec<u8> {
        serde_json::to_vec(&serde_json::json!({"result":{"block":{"header":{
            "height": height.to_string(), "validators_hash": "11".repeat(32),
            "next_validators_hash": "22".repeat(32)
        }}}}))
        .unwrap()
    }
    fn native_validators_value(height: u64) -> serde_json::Value {
        // Structural carrier DATA only; the genuine archive case owns native
        // signature, header-set hash and expected staking-power evidence.
        serde_json::json!({"jsonrpc":"2.0","id":1,"result":{
            "block_height":height.to_string(), "count":"1", "total":"1",
            "validators":[{"pub_key":{"type":"tendermint/PubKeyEd25519","value":"data"},
                "address":"data", "voting_power":"1", "proposer_priority":"0"}]
        }})
    }

    #[test]
    fn native_validators_requires_exact_transition_height_and_complete_data() {
        let block = native_validators_block(241);
        assert_eq!(required_native_validators(&block, 241), Ok(Some(242)));
        let bare_block: serde_json::Value = serde_json::from_slice(&block).unwrap();
        assert_eq!(
            required_native_validators(&serde_json::to_vec(&bare_block["result"]).unwrap(), 241),
            Ok(Some(242))
        );
        assert_eq!(
            required_native_validators(&block, 240),
            Err(HistoryError::Evidence)
        );
        let mut unchanged: serde_json::Value = serde_json::from_slice(&block).unwrap();
        unchanged["result"]["block"]["header"]["next_validators_hash"] = "11".repeat(32).into();
        assert_eq!(
            required_native_validators(&serde_json::to_vec(&unchanged).unwrap(), 241),
            Ok(None)
        );
        let good = native_validators_value(242);
        assert!(checked_validator_data(&serde_json::to_vec(&good).unwrap(), 242).is_ok());
        assert!(checked_validator_data(&serde_json::to_vec(&good["result"]).unwrap(), 242).is_ok());
        assert_eq!(
            checked_validator_data(&serde_json::to_vec(&good).unwrap(), 243),
            Err(HistoryError::Evidence)
        );
        for field in ["count", "total", "block_height"] {
            let mut changed = good.clone();
            changed["result"][field] = "2".into();
            assert_eq!(
                checked_validator_data(&serde_json::to_vec(&changed).unwrap(), 242),
                Err(HistoryError::Evidence)
            );
        }
        let mut truncated = good;
        truncated["result"]["validators"] = serde_json::json!([]);
        assert_eq!(
            checked_validator_data(&serde_json::to_vec(&truncated).unwrap(), 242),
            Err(HistoryError::Evidence)
        );
        assert_eq!(
            checked_validator_data(&vec![b' '; MAX_NATIVE_VALIDATORS + 1], 242),
            Err(HistoryError::Evidence)
        );
    }

    #[test]
    fn native_validators_complete_s06_subset_data_refuses_truncation_duplicates_and_aliases() {
        use sha2::{Digest, Sha256};
        for count in [3usize, 4] {
            let rows: Vec<_> = (1..=count)
                .map(|i| {
                    let key = [i as u8; 32];
                    serde_json::json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
                    "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},
                    "voting_power":"10","proposer_priority":"0"})
                })
                .collect();
            let value = serde_json::json!({"result":{"block_height":"242", "count":count.to_string(),
                "total":count.to_string(),"validators":rows}});
            assert!(checked_validator_data(&serde_json::to_vec(&value).unwrap(), 242).is_ok());
            assert!(
                checked_validator_data(&serde_json::to_vec(&value["result"]).unwrap(), 242).is_ok()
            );
            for (pointer, replacement) in [
                ("/result/count", serde_json::json!("1")),
                ("/result/total", serde_json::json!((count + 1).to_string())),
                ("/result/block_height", serde_json::json!("243")),
                (
                    "/result/validators/1",
                    value["result"]["validators"][0].clone(),
                ),
                (
                    "/result/validators/1/address",
                    serde_json::json!("00".repeat(20)),
                ),
                ("/result/validators/1/voting_power", serde_json::json!("0")),
            ] {
                let mut bad = value.clone();
                *bad.pointer_mut(pointer).unwrap() = replacement;
                assert_eq!(
                    checked_validator_data(&serde_json::to_vec(&bad).unwrap(), 242),
                    Err(HistoryError::Evidence),
                    "{pointer}"
                );
            }
        }
    }

    #[test]
    #[cfg(feature = "local-fault-tests")]
    fn native_validators_backfills_retained_pair_under_existing_publication_budget() {
        use cec_api::http::{ServerResponse, serve_blocking_for_local_fault};
        use std::sync::atomic::AtomicUsize;
        let cache = pair_cache();
        let block = native_validators_block(1);
        let commit = b"{}";
        s23_test_cached(&cache, 1, &block, Some(commit));
        let original = ["block-1.json", "commit-1.json"].map(|name| {
            let metadata = fs::metadata(cache.join(name)).unwrap();
            (metadata.dev(), metadata.ino())
        });
        let calls = Arc::new(AtomicUsize::new(0));
        let seen = calls.clone();
        let server = serve_blocking_for_local_fault(
            "127.0.0.1:0".parse().unwrap(),
            4096,
            1,
            move |request, _| {
                let block = block.clone();
                let seen = seen.clone();
                async move {
                    match request {
                        Request::StreamCheckpoints {
                            from_height: 1,
                            limit: 1,
                        } => {
                            let mut page = s23_test_page(1, 1, 1);
                            page.checkpoints[0].block = block.into();
                            ServerResponse::Checkpoints {
                                operation: cec_api::checkpoints::Operation::Stream {
                                    from_height: 1,
                                    limit: 1,
                                },
                                result: Ok(page),
                            }
                        }
                        Request::GetNativeValidators { height: 2 } => {
                            seen.fetch_add(1, Ordering::SeqCst);
                            ServerResponse::Json(cec_api::Response::success(
                                native_validators_value(2),
                            ))
                        }
                        _ => ServerResponse::Json(cec_api::Response::error(Code::Malformed)),
                    }
                }
            },
        )
        .unwrap();
        let config = s23_test_config(server.address(), &cache);
        let refuse: cec_ledger::page_store::PublicationBudget = Arc::new(|_, growth| {
            assert_eq!(
                (growth.files, growth.retained_files, growth.height),
                (1, 1, Some(2))
            );
            Err(())
        });
        let failure = download_suffix_budgeted(
            &config,
            0,
            1,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
            Some(refuse),
        )
        .err()
        .unwrap();
        assert_eq!(failure.error, HistoryError::Evidence);
        assert_eq!(failure.work.files_written, 0);
        assert!(!cache.join("validators-2.json").exists());
        let result = download_suffix(
            &config,
            0,
            1,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        )
        .ok()
        .unwrap();
        assert_eq!(
            (result.work.files_written, result.work.requests_attempted),
            (1, 2)
        );
        drop(result);
        for (name, identity) in ["block-1.json", "commit-1.json"].into_iter().zip(original) {
            let metadata = fs::metadata(cache.join(name)).unwrap();
            assert_eq!((metadata.dev(), metadata.ino()), identity);
        }
        let result = download_suffix(
            &config,
            0,
            1,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        )
        .ok()
        .unwrap();
        assert_eq!(
            (result.work.files_written, result.work.requests_attempted),
            (0, 1)
        );
        drop(result);
        assert_eq!(calls.load(Ordering::SeqCst), 2);
        drop(server);
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn native_validators_retains_corrupt_cache_and_obeys_deadline() {
        let cache = pair_cache();
        let config = s23_test_config("127.0.0.1:1".parse().unwrap(), &cache);
        let block = native_validators_block(1);
        let mut work = HistoryWork::default();
        assert_eq!(
            complete_native_validators(
                &config,
                &block,
                1,
                &AtomicBool::new(false),
                Instant::now(),
                &mut work,
                None
            ),
            Err(HistoryError::Deadline)
        );
        assert_eq!(work.requests_attempted, 0);
        publish(
            &cache,
            "validators-2.json",
            b"retained corrupt data",
            &mut work,
            None,
            2,
        )
        .unwrap();
        let before = fs::metadata(cache.join("validators-2.json")).unwrap().ino();
        assert_eq!(
            complete_native_validators(
                &config,
                &block,
                1,
                &AtomicBool::new(false),
                Instant::now() + Duration::from_secs(1),
                &mut work,
                None
            ),
            Err(HistoryError::Evidence)
        );
        assert_eq!(work.requests_attempted, 0);
        assert_eq!(
            fs::metadata(cache.join("validators-2.json")).unwrap().ino(),
            before
        );
        assert_eq!(
            fs::read(cache.join("validators-2.json")).unwrap(),
            b"retained corrupt data"
        );
        assert_eq!(
            preserve_cached_pair(&cache, 1, b"new", b"commit", &mut work, None),
            Ok(())
        );
        assert_eq!(
            preserve_cached_pair(&cache, 1, b"different", b"commit", &mut work, None),
            Err(HistoryError::Evidence)
        );
        assert_eq!(fs::read(cache.join("block-1.json")).unwrap(), b"new");
        fs::remove_dir_all(cache).unwrap();
    }

    fn s23_test_page(first: u64, count: u64, tip: u64) -> Page {
        // Shape-only DATA for bounded transport tests, never signed-history evidence.
        Page {
            checkpoints: (first..first + count)
                .map(|height| cec_api::checkpoints::Checkpoint {
                    height,
                    block: b"{}".as_slice().into(),
                    commit: b"{}".as_slice().into(),
                    replay: cec_api::checkpoints::Replay {
                        state_hash: [1; 32],
                        root: [2; 32],
                        tree_size: 0,
                        engine_block_hash: [3; 32],
                    },
                })
                .collect(),
            next_height: first + count,
            tip_height: tip,
        }
    }
    fn s23_test_server(
        plan: Vec<(u64, u16, Option<Page>)>,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<(u64, u16)>>) {
        checkpoint_test_server(
            plan.into_iter()
                .map(|(height, limit, page)| {
                    (
                        height,
                        limit,
                        page.map(|page| {
                            (
                                cec_api::checkpoints::MEDIA_TYPE,
                                cec_api::checkpoints::encode(
                                    cec_api::checkpoints::Operation::Stream {
                                        from_height: height,
                                        limit,
                                    },
                                    Ok(page),
                                )
                                .unwrap(),
                            )
                        }),
                    )
                })
                .collect(),
        )
    }
    fn checkpoint_test_server(
        plan: Vec<(u64, u16, Option<(&'static str, Vec<u8>)>)>,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<(u64, u16)>>) {
        use std::io::{BufRead, BufReader, Read};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let server = std::thread::spawn(move || {
            let end = Instant::now() + Duration::from_secs(5);
            let mut observed = Vec::new();
            for (expected_height, expected_limit, response) in plan {
                let mut stream = loop {
                    match listener.accept() {
                        Ok((stream, _)) => break stream,
                        Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                            assert!(Instant::now() < end, "S23_COMPONENT_ACCEPT_TIMEOUT");
                            std::thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => panic!("S23_COMPONENT_ACCEPT"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut length = None;
                let mut total = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    total += line.len();
                    assert!(total <= 8192);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let mut body = vec![0; length.filter(|length| *length <= 4096).unwrap()];
                reader.read_exact(&mut body).unwrap();
                let Request::StreamCheckpoints { from_height, limit } =
                    serde_json::from_slice(&body).unwrap()
                else {
                    panic!("S23_COMPONENT_READ_OPERATION_ONLY");
                };
                assert_eq!((from_height, limit), (expected_height, expected_limit));
                observed.push((from_height, limit));
                if let Some((media, body)) = response {
                    write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {media}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
                    stream.write_all(&body).unwrap();
                }
                // None deliberately disconnects this idempotent public read.
            }
            observed
        });
        (address, server)
    }
    fn s23_test_config(address: SocketAddr, cache: &Path) -> HistoryConfig {
        HistoryConfig {
            address,
            private_network: None,
            cache: cache.to_path_buf(),
            request_timeout: Duration::from_secs(1),
        }
    }
    fn s23_test_cached(cache: &Path, height: u64, block: &[u8], commit: Option<&[u8]>) {
        let mut work = HistoryWork::default();
        publish(
            cache,
            &format!("block-{height}.json"),
            block,
            &mut work,
            None,
            height,
        )
        .unwrap();
        if let Some(commit) = commit {
            publish(
                cache,
                &format!("commit-{height}.json"),
                commit,
                &mut work,
                None,
                height,
            )
            .unwrap();
        }
    }

    #[test]
    fn checkpoint_busy_only_retries_and_counts_complete_current_responses() {
        use cec_api::checkpoints::{MEDIA_TYPE, Operation, encode};
        let operation = Operation::Stream {
            from_height: 1,
            limit: 1,
        };
        let response = |code: Option<Code>| {
            (
                MEDIA_TYPE,
                encode(
                    operation,
                    match code {
                        Some(code) => Err(code),
                        None => Ok(s23_test_page(1, 0, 0)),
                    },
                )
                .unwrap(),
            )
        };
        let (address, server) = checkpoint_test_server(vec![
            (1, 1, Some(response(Some(Code::Busy)))),
            (1, 1, Some(response(None))),
        ]);
        let config = s23_test_config(address, Path::new("unused"));
        let mut work = HistoryWork::default();
        let page = checkpoint_page(
            &config,
            1,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(3),
            &mut work,
        )
        .unwrap();
        assert!(page.checkpoints.is_empty());
        assert_eq!(server.join().unwrap(), [(1, 1), (1, 1)]);
        assert_eq!(
            (
                work.requests_attempted,
                work.api_busy_responses,
                work.busy_read_retries
            ),
            (2, 1, 1)
        );
        assert_eq!(work.last_api_error_code, Some(Code::Busy as u16));
        assert_eq!(
            (
                work.checkpoint_responses,
                work.checkpoint_response_body_bytes
            ),
            (2, 64)
        );
        let (address, server) =
            checkpoint_test_server(vec![(1, 1, Some(response(Some(Code::NotFound))))]);
        let config = s23_test_config(address, Path::new("unused"));
        let mut work = HistoryWork::default();
        assert_eq!(
            checkpoint_page(
                &config,
                1,
                &AtomicBool::new(false),
                Instant::now() + Duration::from_secs(3),
                &mut work
            ),
            Err(HistoryError::ApiRefused)
        );
        assert_eq!(server.join().unwrap(), [(1, 1)]);
        assert_eq!(
            (
                work.requests_attempted,
                work.api_busy_responses,
                work.busy_read_retries
            ),
            (1, 0, 0)
        );
        assert_eq!(work.last_api_error_code, Some(Code::NotFound as u16));
        assert_eq!(
            (
                work.checkpoint_responses,
                work.checkpoint_response_body_bytes
            ),
            (1, 32)
        );
        for media in [MEDIA_TYPE, "application/json"] {
            let (address, server) = checkpoint_test_server(vec![(
                1,
                1,
                Some((media, b"{\"ok\":true,\"data\":{}}".to_vec())),
            )]);
            let config = s23_test_config(address, Path::new("unused"));
            let mut work = HistoryWork::default();
            assert!(
                checkpoint_page(
                    &config,
                    1,
                    &AtomicBool::new(false),
                    Instant::now() + Duration::from_secs(3),
                    &mut work
                )
                .is_err()
            );
            assert_eq!(server.join().unwrap(), [(1, 1)]);
            assert_eq!((work.requests_attempted, work.busy_read_retries), (1, 0));
            assert_eq!(work.last_transport_error_code, Some(Code::Malformed as u16));
            assert_eq!(
                (
                    work.api_busy_responses,
                    work.checkpoint_responses,
                    work.checkpoint_response_body_bytes
                ),
                (0, 0, 0)
            );
        }
    }

    #[test]
    fn s23_reconnect_quiet_delay_is_fixed_and_polls_without_real_sleep() {
        use std::cell::{Cell, RefCell};
        let base = Instant::now();
        let clock = Cell::new(base);
        let sleeps = RefCell::new(Vec::new());
        let result = s23_reconnect_wait_with_clock(
            &AtomicBool::new(false),
            base + Duration::from_secs(500),
            || clock.get(),
            |duration| {
                sleeps.borrow_mut().push(duration);
                clock.set(clock.get() + duration);
            },
        );
        assert_eq!(result, Ok(()));
        assert_eq!(S23_RECONNECT_QUIET, Duration::from_secs(155));
        assert_eq!(S23_RECONNECT_CANCEL_POLL, Duration::from_millis(250));
        assert_eq!(clock.get().duration_since(base), Duration::from_secs(155));
        assert_eq!(sleeps.borrow().len(), 620);
        assert!(
            sleeps
                .borrow()
                .iter()
                .all(|duration| *duration == Duration::from_millis(250))
        );
    }

    #[test]
    fn s23_reconnect_quiet_delay_observes_cancel_within_one_poll() {
        use std::cell::Cell;
        let base = Instant::now();
        let clock = Cell::new(base);
        let cancel = AtomicBool::new(false);
        let result = s23_reconnect_wait_with_clock(
            &cancel,
            base + Duration::from_secs(500),
            || clock.get(),
            |duration| {
                clock.set(clock.get() + duration);
                cancel.store(true, Ordering::Release);
            },
        );
        assert_eq!(result, Err(HistoryError::Cancelled));
        assert_eq!(clock.get().duration_since(base), Duration::from_millis(250));
    }

    #[test]
    fn s23_reconnect_quiet_delay_never_rearms_expired_parent_deadline() {
        use std::cell::Cell;
        let base = Instant::now();
        let clock = Cell::new(base);
        let deadline = base + Duration::from_millis(600);
        let result = s23_reconnect_wait_with_clock(
            &AtomicBool::new(false),
            deadline,
            || clock.get(),
            |duration| {
                assert!(duration <= Duration::from_millis(250));
                clock.set(clock.get() + duration);
            },
        );
        assert_eq!(result, Err(HistoryError::Deadline));
        assert_eq!(clock.get(), deadline);
        let mut slept = false;
        assert_eq!(
            s23_reconnect_wait_with_clock(
                &AtomicBool::new(false),
                base,
                || base,
                |_| {
                    slept = true;
                },
            ),
            Err(HistoryError::Deadline)
        );
        assert!(!slept);
    }

    #[test]
    fn s23_snapshot_reuses_untrusted_pairs_and_pins_fresh_tip_across_partial_pages() {
        let cache = pair_cache();
        s23_test_cached(
            &cache,
            1,
            b"CORRUPTED_UNTRUSTED_BLOCK",
            Some(b"CORRUPTED_UNTRUSTED_COMMIT"),
        );
        s23_test_cached(&cache, 2, b"{}", Some(b"{}"));
        s23_test_cached(&cache, 3, b"OLD_PARTIAL_PAIR", None);
        let (address, server) = s23_test_server(vec![
            (1, 8, Some(s23_test_page(1, 2, 5))),
            (3, 3, Some(s23_test_page(3, 2, 6))),
            (5, 1, Some(s23_test_page(5, 1, 7))),
        ]);
        let config = s23_test_config(address, &cache);
        let mut work = HistoryWork::default();
        let mut data = S23DataWork::default();
        // Loopback component transport only. This u64 is downloaded DATA, not
        // a VerifiedIncremental or any monetary/inclusion acceptance result.
        let result = s23_snapshot_data(
            &config,
            0,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(4),
            &mut work,
            &mut data,
        );
        assert_eq!(result, Ok(5));
        assert_eq!(server.join().unwrap(), [(1, 8), (3, 3), (5, 1)]);
        assert_eq!(
            (
                data.cache_pairs_reused,
                data.fresh_pages,
                data.transport_read_retries
            ),
            (2, 3, 0)
        );
        assert_eq!((work.requests_attempted, work.files_written), (3, 6));
        assert_eq!(
            fs::read(cache.join("block-1.json")).unwrap(),
            b"CORRUPTED_UNTRUSTED_BLOCK"
        );
        assert_eq!(
            fs::read(cache.join("commit-1.json")).unwrap(),
            b"CORRUPTED_UNTRUSTED_COMMIT"
        );
        assert_eq!(fs::read(cache.join("block-3.json")).unwrap(), b"{}");
        assert!(!cache.join("block-6.json").exists());
        drop(acquire(&config).unwrap());
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn s23_snapshot_reconnects_same_read_once_and_retains_work_on_later_failure() {
        let cache = pair_cache();
        let (address, server) = s23_test_server(vec![
            (1, 8, None),
            (1, 8, Some(s23_test_page(1, 1, 2))),
            (2, 1, None),
        ]);
        let config = s23_test_config(address, &cache);
        let mut work = HistoryWork::default();
        let mut data = S23DataWork::default();
        let mut waits = 0;
        let mut reconnect_wait = |cancel: &AtomicBool, deadline: Instant| {
            control(cancel, deadline)?;
            waits += 1;
            Ok(())
        };
        let result = s23_snapshot_data_with_reconnect_wait(
            &config,
            0,
            &AtomicBool::new(false),
            Instant::now() + Duration::from_secs(4),
            &mut work,
            &mut data,
            &mut reconnect_wait,
        );
        assert_eq!(result, Err(HistoryError::Unavailable));
        assert_eq!(server.join().unwrap(), [(1, 8), (1, 8), (2, 1)]);
        assert_eq!(data.transport_read_retries, 1);
        assert_eq!(waits, 1);
        assert_eq!(
            (
                work.requests_attempted,
                work.files_written,
                work.busy_read_retries
            ),
            (3, 2, 0)
        );
        assert_eq!(
            work.last_transport_error_code,
            Some(Code::Unavailable as u16)
        );
        assert_eq!(fs::read(cache.join("block-1.json")).unwrap(), b"{}");
        assert_eq!(fs::read(cache.join("commit-1.json")).unwrap(), b"{}");
        drop(acquire(&config).unwrap());
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn s23_reconnect_wait_refusal_consumes_allowance_without_another_read_or_retry_count() {
        for refused in [HistoryError::Cancelled, HistoryError::Deadline] {
            let cache = pair_cache();
            let (address, server) = s23_test_server(vec![(1, 8, None)]);
            let config = s23_test_config(address, &cache);
            let mut work = HistoryWork::default();
            let mut data = S23DataWork::default();
            let mut reconnect_wait = |_: &AtomicBool, _: Instant| Err(refused);
            let result = s23_snapshot_data_with_reconnect_wait(
                &config,
                0,
                &AtomicBool::new(false),
                Instant::now() + Duration::from_secs(4),
                &mut work,
                &mut data,
                &mut reconnect_wait,
            );
            assert_eq!(result, Err(refused));
            assert_eq!(server.join().unwrap(), [(1, 8)]);
            assert!(data.reconnect_allowance_consumed);
            assert_eq!(data.transport_read_retries, 0);
            assert_eq!(work.requests_attempted, 1);
            assert_eq!(work.files_written, 0);
            fs::remove_dir_all(cache).unwrap();
        }
    }

    #[test]
    fn s23_policy_does_not_change_ordinary_transport_failure_or_requirements() {
        let cache = pair_cache();
        let (address, server) = s23_test_server(vec![(1, 1, None)]);
        let config = s23_test_config(address, &cache);
        let error = match download_suffix(
            &config,
            0,
            1,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(2),
        ) {
            Err(error) => error,
            Ok(_) => panic!("S23_COMPONENT_DEFAULT_MUST_NOT_RETRY"),
        };
        assert_eq!(error.error, HistoryError::Unavailable);
        assert_eq!(error.work.requests_attempted, 1);
        assert_eq!(server.join().unwrap(), [(1, 1)]);
        let error = download_s23_snapshot(
            &config,
            0,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(2),
        )
        .unwrap_err();
        assert_eq!(error.error, HistoryError::Configuration);
        assert_eq!(error.work.requests_attempted, 0);
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn s23_cache_pair_refuses_unsafe_or_oversized_leaf_even_when_other_leaf_absent() {
        use std::os::unix::fs::PermissionsExt;
        let cache = pair_cache();
        s23_test_cached(&cache, 1, b"{}", None);
        assert!(!s23_cached_pair(&cache, 1).unwrap());
        std::os::unix::fs::symlink("missing", cache.join("commit-1.json")).unwrap();
        assert_eq!(s23_cached_pair(&cache, 1), Err(HistoryError::Permissions));
        fs::remove_file(cache.join("commit-1.json")).unwrap();
        fs::set_permissions(
            cache.join("block-1.json"),
            fs::Permissions::from_mode(0o644),
        )
        .unwrap();
        assert_eq!(s23_cached_pair(&cache, 1), Err(HistoryError::Permissions));
        fs::set_permissions(
            cache.join("block-1.json"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        OpenOptions::new()
            .write(true)
            .open(cache.join("block-1.json"))
            .unwrap()
            .set_len(MAX_BLOCK as u64 + 1)
            .unwrap();
        assert_eq!(s23_cached_pair(&cache, 1), Err(HistoryError::Evidence));
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn s23_page_refuses_oversized_noncontiguous_or_false_next_and_obeys_deadline() {
        let mut work = HistoryWork::default();
        assert!(matches!(
            s23_page(s23_test_page(1, 9, 9), 1, 0, 8, None, &mut work),
            Err(HistoryError::Evidence)
        ));
        let mut gap = s23_test_page(1, 2, 2);
        gap.checkpoints[1].height = 3;
        assert!(matches!(
            s23_page(gap, 1, 0, 8, None, &mut work),
            Err(HistoryError::Evidence)
        ));
        let mut false_next = s23_test_page(1, 2, 2);
        false_next.next_height = 4;
        assert!(matches!(
            s23_page(false_next, 1, 0, 8, None, &mut work),
            Err(HistoryError::Evidence)
        ));
        let cache = pair_cache();
        let config = s23_test_config("127.0.0.1:1".parse().unwrap(), &cache);
        let mut work = HistoryWork::default();
        let mut data = S23DataWork::default();
        assert_eq!(
            s23_snapshot_data(
                &config,
                0,
                &AtomicBool::new(false),
                Instant::now(),
                &mut work,
                &mut data
            ),
            Err(HistoryError::Deadline)
        );
        assert_eq!(
            (work.requests_attempted, data.transport_read_retries),
            (0, 0)
        );
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn transport_failure_classifies_only_expired_absolute_deadline_and_preserves_work() {
        let deadline = Instant::now() + Duration::from_secs(1);
        let before = HistoryWork {
            requests_attempted: 161,
            api_busy_responses: 0,
            busy_read_retries: 0,
            last_api_error_code: Some(Code::NotReady as u16),
            last_transport_error_code: None,
            checkpoint_response_body_bytes: 1000,
            checkpoint_responses: 0,
            block_bytes_downloaded: 2000,
            commit_bytes_downloaded: 3000,
            files_written: 320,
            bytes_written: 5000,
            file_sync_attempts: 320,
            directory_sync_attempts: 320,
        };
        let mut expected_work = before;
        expected_work.last_transport_error_code = Some(Code::Unavailable as u16);
        for (failed_at, expected_error) in [
            (
                deadline - Duration::from_nanos(1),
                HistoryError::Unavailable,
            ),
            (deadline, HistoryError::Deadline),
            (deadline + Duration::from_nanos(1), HistoryError::Deadline),
        ] {
            let mut work = before;
            assert_eq!(
                record_transport_failure(Code::Unavailable, deadline, failed_at, &mut work),
                expected_error
            );
            assert_eq!(
                serde_json::to_value(work).unwrap(),
                serde_json::to_value(expected_work).unwrap()
            );
        }
    }

    #[test]
    fn snapshot_finishes_at_captured_tip_while_http_tip_advances() {
        use std::io::{BufRead, BufReader, Read};
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "cec-history-moving-tip-{}-{}",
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
        let config = HistoryConfig {
            address: listener.local_addr().unwrap(),
            private_network: None,
            cache: directory.clone(),
            request_timeout: Duration::from_secs(2),
        };
        let stop = Arc::new(AtomicBool::new(false));
        let server_stop = stop.clone();
        let server = std::thread::spawn(move || {
            let mut requests = Vec::new();
            let server_deadline = Instant::now() + Duration::from_secs(10);
            while !server_stop.load(Ordering::Acquire) && Instant::now() < server_deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(connection) => connection,
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(error) => panic!("MOVING_TIP_ACCEPT: {error}"),
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut length = None;
                let mut header_bytes = 0;
                loop {
                    let mut line = String::new();
                    assert_ne!(reader.read_line(&mut line).unwrap(), 0);
                    header_bytes += line.len();
                    assert!(header_bytes <= 8192);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(value) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = Some(value.trim().parse::<usize>().unwrap());
                    }
                }
                let length = length.filter(|length| *length <= 4096).unwrap();
                let mut body = vec![0; length];
                reader.read_exact(&mut body).unwrap();
                let Request::StreamCheckpoints {
                    from_height,
                    limit: 1,
                } = serde_json::from_slice(&body).unwrap()
                else {
                    panic!("MOVING_TIP_EXACT_OPERATION");
                };
                requests.push(from_height);
                assert!(requests.len() <= 4, "MOVING_TIP_CHASED_LATER_TIP");
                assert_eq!(from_height, requests.len() as u64);
                // Turn one fixes its target at 2, then observes 3. Turn two
                // fixes at 4, then observes 5; the captured snapshot stays 3.
                let body = cec_api::checkpoints::encode(
                    cec_api::checkpoints::Operation::Stream {
                        from_height,
                        limit: 1,
                    },
                    Ok(s23_test_page(from_height, 1, from_height + 1)),
                )
                .unwrap();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: {}\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", cec_api::checkpoints::MEDIA_TYPE, body.len()).unwrap();
                stream.write_all(&body).unwrap();
            }
            requests
        });
        let result = download_snapshot(
            &config,
            0,
            Arc::new(AtomicBool::new(false)),
            Instant::now() + Duration::from_secs(5),
        );
        stop.store(true, Ordering::Release);
        let requests = server.join().unwrap();
        assert_eq!(result.map_err(|failure| failure.error), Ok(3));
        assert_eq!(requests, [1, 2, 3, 4]);
        // The next turn already reacquired this same lease; it is also released
        // on completion, before the caller begins authenticated native replay.
        drop(acquire(&config).unwrap());
        for height in 1..=4 {
            for name in ["block", "commit"] {
                assert_eq!(
                    fs::read(directory.join(format!("{name}-{height}.json"))).unwrap(),
                    b"{}"
                );
            }
        }
        assert!(!directory.join("block-5.json").exists());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn native_cache_prepublication_refusal_and_same_path_peak() {
        let cache = std::env::temp_dir().join(format!(
            "cec-cache-precharge-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
        let refuse: cec_ledger::page_store::PublicationBudget = std::sync::Arc::new(|_, _| Err(()));
        let mut work = HistoryWork::default();
        assert!(matches!(
            publish(&cache, "1.block", b"block", &mut work, Some(&refuse), 1),
            Err(HistoryError::Evidence)
        ));
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
        assert_eq!(work.bytes_written, 0);
        struct Permit;
        impl cec_ledger::page_store::PublicationPermit for Permit {
            fn materialized(&self, _: i64, _: i64) -> std::result::Result<(), ()> {
                Ok(())
            }
            fn published(self: Box<Self>) -> std::result::Result<(), ()> {
                Ok(())
            }
        }
        let changes = std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let tracked = changes.clone();
        let accept: cec_ledger::page_store::PublicationBudget =
            std::sync::Arc::new(move |_, growth| {
                tracked.lock().unwrap().push((
                    growth.bytes,
                    growth.files,
                    growth.retained_bytes,
                    growth.retained_files,
                ));
                Ok(Box::new(Permit))
            });
        publish(&cache, "1.block", b"block", &mut work, Some(&accept), 1).unwrap();
        publish(
            &cache,
            "1.block",
            b"replacement",
            &mut work,
            Some(&accept),
            1,
        )
        .unwrap();
        assert_eq!(*changes.lock().unwrap(), vec![(5, 1, 5, 1), (11, 1, 6, 0)]);
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
        assert_eq!(fs::read(cache.join("1.block")).unwrap(), b"replacement");
        fs::remove_dir_all(cache).unwrap();
    }
    #[derive(Default)]
    struct PairState {
        growth: Vec<cec_ledger::page_store::PublicationGrowth>,
        events: Vec<(i64, i64)>,
        completed: u64,
        active: bool,
        fail_second_creation: bool,
    }
    struct PairPermit(std::sync::Arc<std::sync::Mutex<PairState>>);
    impl cec_ledger::page_store::PublicationPermit for PairPermit {
        fn materialized(&self, bytes: i64, files: i64) -> std::result::Result<(), ()> {
            let mut state = self.0.lock().unwrap();
            state.events.push((bytes, files));
            if state.fail_second_creation && bytes == 5 && files == 2 {
                Err(())
            } else {
                Ok(())
            }
        }
        fn published(self: Box<Self>) -> std::result::Result<(), ()> {
            self.0.lock().unwrap().completed += 1;
            Ok(())
        }
    }
    impl Drop for PairPermit {
        fn drop(&mut self) {
            self.0.lock().unwrap().active = false;
        }
    }
    fn pair_budget(
        state: &std::sync::Arc<std::sync::Mutex<PairState>>,
    ) -> cec_ledger::page_store::PublicationBudget {
        let state = state.clone();
        std::sync::Arc::new(move |_, growth| {
            let mut current = state.lock().unwrap();
            assert!(!current.active, "nested cache publication admission");
            current.active = true;
            current.growth.push(growth);
            drop(current);
            Ok(Box::new(PairPermit(state.clone())))
        })
    }
    fn pair_cache() -> std::path::PathBuf {
        let cache = std::env::temp_dir().join(format!(
            "cec-cache-pair-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
        cache
    }
    #[test]
    fn public_cache_pair_refusal_checks_both_destinations_before_any_path() {
        let cache = pair_cache();
        let refuse: cec_ledger::page_store::PublicationBudget = std::sync::Arc::new(|_, growth| {
            assert_eq!(
                (
                    growth.bytes,
                    growth.files,
                    growth.retained_bytes,
                    growth.retained_files
                ),
                (11, 2, 11, 2)
            );
            Err(())
        });
        let mut work = HistoryWork::default();
        assert!(matches!(
            publish_pair(
                &cache,
                ("block", b"block"),
                ("commit", b"commit"),
                &mut work,
                &refuse,
                1
            ),
            Err(HistoryError::Evidence)
        ));
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 0);
        assert_eq!(work.bytes_written, 0);
        std::os::unix::fs::symlink("missing", cache.join("commit")).unwrap();
        let must_not_admit: cec_ledger::page_store::PublicationBudget =
            std::sync::Arc::new(|_, _| panic!("foreign second destination admitted"));
        assert!(matches!(
            publish_pair(
                &cache,
                ("block", b"block"),
                ("commit", b"commit"),
                &mut work,
                &must_not_admit,
                1
            ),
            Err(HistoryError::Permissions)
        ));
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 1);
        assert!(!cache.join("block").exists());
        fs::remove_dir_all(cache).unwrap();
    }
    #[test]
    fn public_cache_pair_exact_sequential_peak_and_same_path_shrink() {
        let cache = pair_cache();
        let state = Default::default();
        let budget = pair_budget(&state);
        let mut work = HistoryWork::default();
        publish_pair(
            &cache,
            ("block", b"block"),
            ("commit", b"commit"),
            &mut work,
            &budget,
            1,
        )
        .unwrap();
        publish_pair(
            &cache,
            ("block", &[0x31; 20]),
            ("commit", b"old"),
            &mut work,
            &budget,
            1,
        )
        .unwrap();
        publish_pair(
            &cache,
            ("block", b"block"),
            ("commit", b"replacement"),
            &mut work,
            &budget,
            1,
        )
        .unwrap();
        let state = state.lock().unwrap();
        let growth = state
            .growth
            .iter()
            .map(|g| (g.bytes, g.files, g.retained_bytes, g.retained_files))
            .collect::<Vec<_>>();
        assert_eq!(growth, vec![(11, 2, 11, 2), (20, 1, 12, 0), (5, 1, -7, 0)]);
        assert_eq!(
            &state.events[..6],
            &[(0, 1), (5, 1), (5, 1), (5, 2), (11, 2), (11, 2)]
        );
        assert_eq!(state.completed, 3);
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 2);
        assert_eq!(work.files_written, 6);
        assert_eq!(fs::read(cache.join("block")).unwrap(), b"block");
        assert_eq!(fs::read(cache.join("commit")).unwrap(), b"replacement");
        fs::remove_dir_all(cache).unwrap();
    }
    #[test]
    fn public_cache_pair_partial_failure_retains_first_and_floor_on_reopen() {
        let cache = pair_cache();
        let state = std::sync::Arc::new(std::sync::Mutex::new(PairState {
            fail_second_creation: true,
            ..Default::default()
        }));
        let budget = pair_budget(&state);
        let mut work = HistoryWork::default();
        assert!(matches!(
            publish_pair(
                &cache,
                ("block", b"block"),
                ("commit", b"commit"),
                &mut work,
                &budget,
                1
            ),
            Err(HistoryError::Evidence)
        ));
        assert_eq!(fs::read(cache.join("block")).unwrap(), b"block");
        assert!(!cache.join("commit").exists());
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 2);
        assert_eq!(work.files_written, 1);
        assert_eq!(state.lock().unwrap().completed, 0);
        assert!(!state.lock().unwrap().active);
        // Reopening reads actual retained paths; failed admission history remains
        // in the authority and is not reduced by a successful later pair.
        private_dir(&cache).unwrap();
        state.lock().unwrap().fail_second_creation = false;
        publish_pair(
            &cache,
            ("block", b"block"),
            ("commit", b"commit"),
            &mut work,
            &budget,
            1,
        )
        .unwrap();
        let state = state.lock().unwrap();
        assert_eq!((state.growth[0].bytes, state.growth[0].files), (11, 2));
        assert_eq!((state.growth[1].bytes, state.growth[1].files), (6, 1));
        assert_eq!(state.completed, 1);
        assert_eq!(fs::read_dir(&cache).unwrap().count(), 3); // failed temp retained
        assert_eq!(fs::read(cache.join("commit")).unwrap(), b"commit");
        fs::remove_dir_all(cache).unwrap();
    }
    #[test]
    fn native_block_48mib_ceiling_accepts_boundary_and_refuses_one_extra_byte() {
        assert_eq!(MAX_BLOCK, 48 * 1024 * 1024);
        // Exercise the canonical decoder used by download_suffix directly:
        // the oversized block's outer base64 would first exceed MAX_HTTP.
        // These are byte framing tests, with no claim of native validity.
        let raw = vec![0x31; MAX_BLOCK + 1];
        let boundary = cec_api::encode(&raw[..MAX_BLOCK]);
        assert_eq!(
            cec_api::decode(&boundary, MAX_BLOCK).unwrap(),
            raw[..MAX_BLOCK]
        );
        drop(boundary);
        let oversized = cec_api::encode(&raw);
        assert!(cec_api::decode(&oversized, MAX_BLOCK).is_err());
    }

    #[test]
    fn native_commit_4mib_ceiling_accepts_boundary_and_refuses_one_extra_byte() {
        assert_eq!(MAX_COMMIT, 4 * 1024 * 1024);
        let raw = vec![0x32; MAX_COMMIT + 1];
        let boundary = cec_api::encode(&raw[..MAX_COMMIT]);
        assert_eq!(
            cec_api::decode(&boundary, MAX_COMMIT).unwrap(),
            raw[..MAX_COMMIT]
        );
        drop(boundary);
        let oversized = cec_api::encode(&raw);
        assert!(cec_api::decode(&oversized, MAX_COMMIT).is_err());
    }

    #[test]
    fn public_body_guard_excludes_original_sync_cache_lease_and_retains_inode() {
        let cache = std::env::temp_dir().join(format!(
            "cec-public-cache-lock-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
        let cfg = HistoryConfig {
            address: "127.0.0.1:1".parse().unwrap(),
            private_network: None,
            cache: cache.clone(),
            request_timeout: Duration::from_millis(100),
        };
        let sync = acquire(&cfg).unwrap();
        let inode = fs::metadata(cache.join("cache.lock")).unwrap().ino();
        assert!(matches!(
            acquire_public_body_guard(&cache),
            Err(HistoryError::Busy)
        ));
        drop(sync);
        let body = acquire_public_body_guard(&cache).unwrap();
        assert!(matches!(acquire(&cfg), Err(HistoryError::Busy)));
        assert_eq!(fs::metadata(cache.join("cache.lock")).unwrap().ino(), inode);
        drop(body);
        drop(acquire(&cfg).unwrap());
        assert_eq!(fs::metadata(cache.join("cache.lock")).unwrap().ino(), inode);
        fs::remove_dir_all(cache).unwrap();
    }

    #[test]
    fn public_observation_download_bound_includes_successor() {
        assert_eq!(observation_target(7, 8), Ok(7));
        assert_eq!(observation_target(7, 7 + MAX_TURN), Ok(7 + MAX_TURN - 1));
        assert_eq!(observation_target(7, 7), Err(HistoryError::Evidence));
        assert_eq!(observation_target(7, 6), Err(HistoryError::Evidence));
        assert_eq!(
            observation_target(7, 8 + MAX_TURN),
            Err(HistoryError::Evidence)
        );
    }

    #[test]
    fn native_turn_2049_refused_before_cache_or_network() {
        assert_eq!(MAX_TURN, 2048);
        let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0)).unwrap();
        let directory = std::env::temp_dir().join(format!(
            "cec-history-limit-{}-{}",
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
        let cache = directory.join("cache");
        let config = HistoryConfig {
            address: listener.local_addr().unwrap(),
            private_network: None,
            cache: cache.clone(),
            request_timeout: Duration::from_millis(100),
        };
        let cancel = Arc::new(AtomicBool::new(false));
        let refused = match download_suffix(
            &config,
            0,
            MAX_TURN + 1,
            cancel.clone(),
            Instant::now() + Duration::from_secs(1),
        ) {
            Err(refused) => refused,
            Ok(_) => panic!("NATIVE_TURN_OVERFLOW_ACCEPTED"),
        };
        assert_eq!(refused.error, HistoryError::Configuration);
        assert_eq!(refused.work.requests_attempted, 0);
        assert_eq!(refused.work.files_written, 0);
        assert_eq!(refused.work.bytes_written, 0);
        assert!(!cache.exists());
        fs::DirBuilder::new().mode(0o700).create(&cache).unwrap();
        // The exact admitted boundary reaches one bounded HTTP request. The
        // listener intentionally supplies no response, not an authenticated tip.
        let admitted = match download_suffix(
            &config,
            0,
            MAX_TURN,
            cancel,
            Instant::now() + Duration::from_secs(1),
        ) {
            Err(admitted) => admitted,
            Ok(_) => panic!("NATIVE_UNANSWERED_REQUEST_SUCCEEDED"),
        };
        assert_eq!(admitted.error, HistoryError::Unavailable);
        assert_eq!(admitted.work.requests_attempted, 1);
        assert_eq!(admitted.work.files_written, 0);
        drop(listener);
        fs::remove_file(cache.join("cache.lock")).unwrap();
        fs::remove_dir(cache).unwrap();
        fs::remove_dir(directory).unwrap();
    }
}

#[cfg(test)]
#[path = "runtime_history_transport_tests.rs"]
mod transport_tests;

#[cfg(all(
    test,
    feature = "local-fault-tests",
    feature = "pndr-local-network-candidate"
))]
#[path = "runtime_history_public_repair_tests.rs"]
mod public_repair_tests;
