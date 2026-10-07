//! Bounded public evidence download for the native runtime. Downloaded JSON,
//! server heights and cached bytes are DATA; only the pinned native observer
//! and common CEC evaluator can authorize a completed replay.
use cec_api::{http::post_blocking, Request};
use rand_core::{OsRng, RngCore};
use serde::Deserialize;
use std::{
    fs::{self, File, OpenOptions},
    io::Write,
    net::SocketAddr,
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::{Path, PathBuf},
    sync::{
        atomic::{AtomicBool, Ordering},
        Arc,
    },
    time::{Duration, Instant},
};

const MAX_HTTP: usize = 64 * 1024 * 1024;
const MAX_BLOCK: usize = 48 * 1024 * 1024;
const MAX_COMMIT: usize = 4 * 1024 * 1024;
pub(crate) const MAX_TURN: u64 = 2048;

#[derive(Clone)]
pub(crate) struct HistoryConfig {
    pub address: SocketAddr,
    pub cache: PathBuf,
    pub request_timeout: Duration,
}
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub(crate) enum HistoryError {
    Configuration,
    Permissions,
    Busy,
    Unavailable,
    Evidence,
    Cancelled,
    Deadline,
    Io,
    Counter,
}
#[derive(Clone, Copy, Debug, Default)]
pub(crate) struct HistoryWork {
    pub requests_attempted: u64,
    pub response_json_bytes: u64,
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
struct CacheOwner(File);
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
    private_dir(&config.cache)?;
    let path = config.cache.join("cache.lock");
    let options = || {
        let mut options = OpenOptions::new();
        options
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK);
        options
    };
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
fn publish(
    cache: &Path,
    name: &str,
    bytes: &[u8],
    work: &mut HistoryWork,
) -> Result<(), HistoryError> {
    private_dir(cache)?;
    let destination = cache.join(name);
    // Cache objects are reconstructible. Refuse symlinks and foreign files
    // instead of using them as writable aliases to other wallet state.
    match fs::symlink_metadata(&destination) {
        Ok(meta)
            if !meta.is_file()
                || meta.mode() & 0o077 != 0
                || meta.uid() != unsafe { libc::geteuid() } =>
        {
            return Err(HistoryError::Permissions);
        }
        Ok(_) => (),
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => (),
        Err(_) => return Err(HistoryError::Io),
    }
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
    // Record observed writes, including a partial write preceding a failure.
    let mut remaining = bytes;
    while !remaining.is_empty() {
        let n = file.write(remaining).map_err(|_| HistoryError::Io)?;
        if n == 0 {
            return Err(HistoryError::Io);
        }
        add(&mut work.bytes_written, n as u64)?;
        remaining = &remaining[n..];
    }
    add(&mut work.file_sync_attempts, 1)?;
    file.sync_all().map_err(|_| HistoryError::Io)?;
    drop(file);
    fs::rename(&temporary, destination).map_err(|_| HistoryError::Io)?;
    add(&mut work.directory_sync_attempts, 1)?;
    File::open(cache)
        .and_then(|file| file.sync_all())
        .map_err(|_| HistoryError::Io)?;
    add(&mut work.files_written, 1)?;
    Ok(())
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
            let remaining = deadline
                .checked_duration_since(Instant::now())
                .ok_or(HistoryError::Deadline)?;
            let timeout = remaining.min(config.request_timeout);
            add(&mut work.requests_attempted, 1)?;
            let response = post_blocking(
                config.address,
                &Request::StreamCheckpoints {
                    from_height: next,
                    limit: 1,
                },
                MAX_HTTP,
                timeout,
            )
            .map_err(|_| HistoryError::Unavailable)?
            .into_result()
            .map_err(|_| HistoryError::Unavailable)?;
            // HTTP's envelope has already been bounded. These are observed
            // re-encoded JSON bytes, not an invented exact wire-byte counter.
            let bytes = serde_json::to_vec(&response).map_err(|_| HistoryError::Evidence)?;
            add(&mut work.response_json_bytes, bytes.len() as u64)?;
            let page: Page =
                serde_json::from_value(response).map_err(|_| HistoryError::Evidence)?;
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
            let block = cec_api::decode(&checkpoint.block_json_b64, MAX_BLOCK)
                .map_err(|_| HistoryError::Evidence)?;
            let commit = cec_api::decode(&checkpoint.commit_json_b64, MAX_COMMIT)
                .map_err(|_| HistoryError::Evidence)?;
            add(&mut work.block_bytes_downloaded, block.len() as u64)?;
            add(&mut work.commit_bytes_downloaded, commit.len() as u64)?;
            control(&cancel, deadline)?;
            publish(
                &config.cache,
                &format!("block-{next}.json"),
                &block,
                &mut work,
            )?;
            publish(
                &config.cache,
                &format!("commit-{next}.json"),
                &commit,
                &mut work,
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
