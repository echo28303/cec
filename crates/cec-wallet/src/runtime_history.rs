//! Bounded public evidence download for the native runtime. Downloaded JSON,
//! server heights and cached bytes are DATA; only the pinned native observer
//! and common CEC evaluator can authorize a completed replay.
use cec_api::{
    Code, Request,
    checkpoints::{Page, Representation},
    http::post_checkpoints_blocking,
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

const MAX_HTTP: usize = 64 * 1024 * 1024;
const MAX_BLOCK: usize = 48 * 1024 * 1024;
const MAX_COMMIT: usize = 4 * 1024 * 1024;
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
    pub response_json_bytes: u64,
    pub binary_response_body_bytes: u64,
    pub binary_responses: u64,
    pub legacy_json_responses: u64,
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
                false,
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
    response: cec_api::checkpoints::DecodeOutcome,
    deadline: Instant,
    work: &mut HistoryWork,
) -> Result<cec_api::Result<Page>, HistoryError> {
    let response = match response {
        Ok(response) => response,
        Err(failure) => {
            add(
                &mut work.response_json_bytes,
                failure.legacy_data_json_bytes as u64,
            )?;
            return Err(if failure.legacy_data_json_bytes > 0 {
                HistoryError::Evidence
            } else {
                record_transport_failure(failure.code, deadline, Instant::now(), work)
            });
        }
    };
    add(
        &mut work.response_json_bytes,
        response.legacy_data_json_bytes as u64,
    )?;
    match response.representation {
        Representation::Binary => {
            add(&mut work.binary_responses, 1)?;
            add(
                &mut work.binary_response_body_bytes,
                response.binary_body_bytes as u64,
            )?;
        }
        Representation::Json => add(&mut work.legacy_json_responses, 1)?,
    }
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
    fs::rename(&temporary, destination).map_err(|_| HistoryError::Io)?;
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
    mut after: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
) -> Result<u64, HistoryFailure> {
    let mut snapshot = None;
    loop {
        let result = download_suffix(config, after, MAX_TURN, cancel.clone(), deadline)?;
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

pub(crate) fn download_suffix_budgeted(
    config: &HistoryConfig,
    after: u64,
    max_blocks: u64,
    cancel: Arc<AtomicBool>,
    deadline: Instant,
    budget: Option<cec_ledger::page_store::PublicationBudget>,
) -> Result<HistoryResult, HistoryFailure> {
    let mut work = HistoryWork::default();
    let result = (|| {
        if after > i64::MAX as u64 || !(1..=MAX_TURN).contains(&max_blocks) {
            return Err(HistoryError::Configuration);
        }
        let owner = acquire(config)?;
        let mut next = after.checked_add(1).ok_or(HistoryError::Counter)?;
        let mut target = None;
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
            if let Some(budget) = budget.as_ref() {
                publish_pair(
                    &config.cache,
                    (&format!("block-{next}.json"), &block),
                    (&format!("commit-{next}.json"), &commit),
                    &mut work,
                    budget,
                    next,
                )?;
            } else {
                // Ordinary unbound publication retains its original behavior.
                publish(
                    &config.cache,
                    &format!("block-{next}.json"),
                    &block,
                    &mut work,
                    None,
                    next,
                )?;
                publish(
                    &config.cache,
                    &format!("commit-{next}.json"),
                    &commit,
                    &mut work,
                    None,
                    next,
                )?;
            }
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

    fn s23_test_page(first: u64, count: u64, tip: u64) -> serde_json::Value {
        serde_json::json!({
            "checkpoints": (first..first + count).map(|height| serde_json::json!({
                "height":height,"block_json_b64":cec_api::encode(b"{}"),
                "commit_json_b64":cec_api::encode(b"{}")
            })).collect::<Vec<_>>(),
            "next_height":first + count,"tip_height":tip
        })
    }
    fn s23_test_server(
        plan: Vec<(u64, u16, Option<serde_json::Value>)>,
    ) -> (SocketAddr, std::thread::JoinHandle<Vec<(u64, u16)>>) {
        checkpoint_test_server(
            plan.into_iter()
                .map(|(height, limit, value)| {
                    (
                        height,
                        limit,
                        value.map(|value| {
                            (
                                "application/json",
                                serde_json::to_vec(&cec_api::Response::success(value)).unwrap(),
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
    fn checkpoint_busy_only_retries_and_representation_counters_keep_legacy_meaning() {
        use cec_api::checkpoints::{Operation, encode};
        let operation = Operation::Stream {
            from_height: 1,
            limit: 1,
        };
        for binary in [false, true] {
            let response = |code: Option<Code>| {
                if binary {
                    (
                        cec_api::checkpoints::MEDIA_TYPE,
                        encode(
                            operation,
                            match code {
                                Some(code) => Err(code),
                                None => Ok(Page {
                                    checkpoints: vec![],
                                    next_height: 1,
                                    tip_height: 0,
                                }),
                            },
                        )
                        .unwrap(),
                    )
                } else {
                    (
                        "application/json",
                        serde_json::to_vec(&match code {
                            Some(code) => cec_api::Response::error(code),
                            None => cec_api::Response::success(s23_test_page(1, 0, 0)),
                        })
                        .unwrap(),
                    )
                }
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
            assert_eq!(work.binary_responses, if binary { 2 } else { 0 });
            assert_eq!(work.legacy_json_responses, if binary { 0 } else { 2 });
            assert_eq!(work.binary_response_body_bytes, if binary { 64 } else { 0 });
            assert_eq!(
                work.response_json_bytes,
                if binary {
                    0
                } else {
                    serde_json::to_vec(&s23_test_page(1, 0, 0)).unwrap().len() as u64
                }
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
            assert_eq!(work.binary_responses + work.legacy_json_responses, 1);
            assert_eq!(work.last_api_error_code, Some(Code::NotFound as u16));
            assert_eq!(work.binary_responses, if binary { 1 } else { 0 });
            assert_eq!(work.binary_response_body_bytes, if binary { 32 } else { 0 });
            assert_eq!(work.response_json_bytes, 0);
        }
        // A syntactically valid legacy data object was counted before legacy
        // page validation, even when the page is rejected. Keep that meaning.
        let value = s23_test_page(1, 2, 2);
        let expected = serde_json::to_vec(&value).unwrap().len() as u64;
        let mut work = HistoryWork::default();
        assert!(matches!(
            test_decode_page(value, 1, 1, &mut work),
            Err(HistoryError::Evidence)
        ));
        assert_eq!(work.response_json_bytes, expected);
        assert_eq!((work.binary_responses, work.legacy_json_responses), (0, 0));
        let (address, server) = checkpoint_test_server(vec![(
            1,
            1,
            Some((
                cec_api::checkpoints::MEDIA_TYPE,
                b"{\"ok\":true,\"data\":{}}".to_vec(),
            )),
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
        assert_eq!(work.api_busy_responses, 0);
        assert_eq!(
            (
                work.binary_responses,
                work.legacy_json_responses,
                work.binary_response_body_bytes,
                work.response_json_bytes
            ),
            (0, 0, 0, 0)
        );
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

    fn test_decode_page(
        value: serde_json::Value,
        from_height: u64,
        limit: u16,
        work: &mut HistoryWork,
    ) -> Result<Page, HistoryError> {
        let bytes = serde_json::to_vec(&cec_api::Response::success(value)).unwrap();
        let decoded = cec_api::checkpoints::decode_response(
            bytes.into(),
            Representation::Json,
            cec_api::checkpoints::Operation::Stream { from_height, limit },
            false,
        );
        observe_checkpoint_response(decoded, Instant::now() + Duration::from_secs(1), work)?
            .map_err(|_| HistoryError::ApiRefused)
    }
    #[test]
    fn s23_page_refuses_oversized_noncontiguous_or_false_next_and_obeys_deadline() {
        let mut work = HistoryWork::default();
        assert!(matches!(
            test_decode_page(s23_test_page(1, 9, 9), 1, 8, &mut work),
            Err(HistoryError::Evidence)
        ));
        let mut gap = s23_test_page(1, 2, 2);
        gap["checkpoints"][1]["height"] = 3.into();
        assert!(matches!(
            test_decode_page(gap, 1, 8, &mut work),
            Err(HistoryError::Evidence)
        ));
        let mut false_next = s23_test_page(1, 2, 2);
        false_next["next_height"] = 4.into();
        assert!(matches!(
            test_decode_page(false_next, 1, 8, &mut work),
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
            response_json_bytes: 1000,
            binary_response_body_bytes: 0,
            binary_responses: 0,
            legacy_json_responses: 0,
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
                let response = cec_api::Response::success(serde_json::json!({
                    "next_height": from_height + 1,
                    "tip_height": from_height + 1,
                    "checkpoints": [{"height": from_height,
                        "block_json_b64": cec_api::encode(b"{}"),
                        "commit_json_b64": cec_api::encode(b"{}") }]
                }));
                let body = serde_json::to_vec(&response).unwrap();
                write!(stream, "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n", body.len()).unwrap();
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
#[path = "runtime_history_checkpoint_tests.rs"]
mod checkpoint_tests;
