//! Authenticated, observation-only B08 snapshot selection. One public format
//! changes; financial/native signer and wallet custody remain in their SAME
//! original locations and are opened by their unchanged owning guards.
use crate::{
    genesis::ApplicationGenesis,
    observer::{BlockEvidence, ReplayError, VerifiedReplay},
};
use cec_core::Id;
use cec_ledger::{
    Ledger,
    paged_state::{B08SnapshotFormat, PagedLedger, PagedStateDescriptor},
};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{MetadataExt, OpenOptionsExt},
    path::Path,
    time::Instant,
};

const MAX_DESCRIPTOR: u64 = 128 * 1024 * 1024;
const CURRENT: &str = "CURRENT";
const ORIGINAL: &str = "ORIGINAL-p2-v2";
const SUCCESSOR: &str = "PREPARED-p2-v3";

#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("B08_SNAPSHOT_IO")]
    Io(#[from] std::io::Error),
    #[error("B08_SNAPSHOT_INVALID")]
    Invalid,
    #[error("B08_SNAPSHOT_LEDGER: {0}")]
    Ledger(#[from] cec_ledger::LedgerError),
    #[error("B08_SNAPSHOT_AUTHENTICATION: {0}")]
    Replay(#[from] ReplayError),
    #[error("B08_SNAPSHOT_SELECTION_INTERRUPTED")]
    Interrupted,
}
type Result<T> = std::result::Result<T, Error>;

/// In-memory authority derived only by the pinned native verifier and full
/// monetary replay rooted in independently authenticated ApplicationGenesis.
/// No snapshot/hash/report/decoded record constructor exists.
pub struct B08SnapshotAnchor<'a> {
    replay: &'a VerifiedReplay,
    follow_on: BlockEvidence,
}
impl VerifiedReplay {
    pub fn b08_snapshot_anchor_until<'a>(
        &'a self,
        genesis: &ApplicationGenesis,
        helper: &Path,
        engine_genesis_file: &Path,
        blocks_directory: &Path,
        deadline: Instant,
    ) -> Result<B08SnapshotAnchor<'a>> {
        if !genesis.ledger().descriptor().dpos_b08_local()
            || self.ledger().context() != genesis.ledger().context()
            || self.ledger().genesis_hash() != genesis.ledger().genesis_hash()
            || self.genesis_state_hash() != genesis.ledger().state_hash()
            || self.engine_genesis_sha256() != genesis.engine_sha256()
        {
            return Err(Error::Invalid);
        }
        let follow_on = self.verify_follow_on_until(
            genesis,
            helper,
            engine_genesis_file,
            blocks_directory,
            deadline,
        )?;
        if follow_on.height
            != self
                .ledger()
                .height()
                .checked_add(1)
                .ok_or(Error::Invalid)?
        {
            return Err(Error::Invalid);
        }
        Ok(B08SnapshotAnchor {
            replay: self,
            follow_on,
        })
    }
}
impl B08SnapshotAnchor<'_> {
    pub fn height(&self) -> u64 {
        self.replay.ledger().height()
    }
    pub fn state_hash(&self) -> Id {
        self.replay.ledger().state_hash()
    }
    pub fn signed_follow_on(&self) -> &BlockEvidence {
        &self.follow_on
    }
    pub fn engine_genesis_sha256(&self) -> Id {
        self.replay.engine_genesis_sha256()
    }
    fn check_genesis(&self, genesis: &Ledger) -> Result<()> {
        if genesis.height() != 0
            || !genesis.descriptor().dpos_b08_local()
            || genesis.context() != self.replay.ledger().context()
            || genesis.genesis_hash() != self.replay.ledger().genesis_hash()
            || genesis.state_hash() != self.replay.genesis_state_hash()
        {
            return Err(Error::Invalid);
        }
        Ok(())
    }
    fn open_checked(
        &self,
        pages: &Path,
        genesis: &Ledger,
        raw: &[u8],
        format: B08SnapshotFormat,
        max_rows: u64,
    ) -> Result<PagedLedger> {
        self.check_genesis(genesis)?;
        let mut ledger = PagedLedger::open_b08_snapshot(pages, genesis, raw, format)?;
        ledger.check_b08_complete_contents(self.replay.ledger(), max_rows)?;
        Ok(ledger)
    }
}

fn private(meta: &fs::Metadata, dir: bool) -> Result<()> {
    if meta.file_type().is_symlink()
        || (if dir {
            !meta.is_dir()
        } else {
            !meta.is_file() || meta.nlink() != 1
        })
        || meta.mode() & 0o077 != 0
        || meta.uid() != unsafe { libc::geteuid() }
    {
        return Err(Error::Invalid);
    }
    Ok(())
}
fn read(path: &Path) -> Result<Vec<u8>> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    private(&meta, false)?;
    if meta.len() > MAX_DESCRIPTOR {
        return Err(Error::Invalid);
    }
    let mut out = Vec::new();
    file.take(MAX_DESCRIPTOR + 1).read_to_end(&mut out)?;
    if out.len() as u64 != meta.len() {
        return Err(Error::Invalid);
    }
    Ok(out)
}
fn sync_dir(directory: &Path) -> Result<()> {
    File::open(directory)?.sync_all()?;
    Ok(())
}
fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(path)?;
    file.write_all(raw)?;
    file.sync_all()?;
    sync_dir(path.parent().ok_or(Error::Invalid)?)
}
fn retain_exact(path: &Path, raw: &[u8]) -> Result<()> {
    match write_new(path, raw) {
        Ok(()) => Ok(()),
        Err(Error::Io(e)) if e.kind() == std::io::ErrorKind::AlreadyExists => {
            if read(path)? != raw {
                return Err(Error::Invalid);
            }
            Ok(())
        }
        Err(e) => Err(e),
    }
}
fn lock(directory: &Path) -> Result<File> {
    private(&fs::symlink_metadata(directory)?, true)?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(directory.join("selection.lock"))?;
    private(&file.metadata()?, false)?;
    if unsafe {
        libc::flock(
            std::os::fd::AsRawFd::as_raw_fd(&file),
            libc::LOCK_EX | libc::LOCK_NB,
        )
    } != 0
    {
        return Err(Error::Io(std::io::Error::last_os_error()));
    }
    Ok(file)
}

/// Create the fresh B08 current selector from a genuine existing descriptor.
/// This only persists DATA. `open_selected` authenticates before serving it.
/// Existing selections are refused rather than replaced/reset.
pub fn initialize_current(directory: &Path, genesis: &Ledger, current: &[u8]) -> Result<()> {
    let _lock = lock(directory)?;
    if !genesis.descriptor().dpos_b08_local() {
        return Err(Error::Invalid);
    }
    let descriptor = PagedStateDescriptor::decode_b08(current, B08SnapshotFormat::DposJsonV2)?;
    if descriptor.context() != genesis.context() || descriptor.genesis() != genesis.genesis_hash() {
        return Err(Error::Invalid);
    }
    write_new(&directory.join(CURRENT), current)
}

/// Ordinary explicit-version reopen. The result has public observation data
/// only. It cannot create/open a writer, clone custody, clear a halt or sign.
pub fn open_selected(
    directory: &Path,
    pages: &Path,
    genesis: &Ledger,
    anchor: &B08SnapshotAnchor<'_>,
    format: B08SnapshotFormat,
    max_rows: u64,
) -> Result<PagedLedger> {
    let _lock = lock(directory)?;
    let raw = read(&directory.join(CURRENT))?;
    anchor.open_checked(pages, genesis, &raw, format, max_rows)
}

/// Validate the complete old snapshot, deterministically compact its descriptor,
/// persist both versions, then atomically replace CURRENT. Immutable pages and
/// every logical state/obligation identity remain unchanged. Failure before the
/// rename retains original selection. The same prepared successor is resumable.
/// Private writer/native/wallet owners must be stopped for this offline call;
/// public import itself grants none of their authority.
pub fn cutover(
    directory: &Path,
    pages: &Path,
    genesis: &Ledger,
    anchor: &B08SnapshotAnchor<'_>,
    max_rows: u64,
) -> Result<PagedLedger> {
    cutover_impl(directory, pages, genesis, anchor, max_rows, false)
}
#[cfg(any(test, feature = "local-fault-tests"))]
pub fn interrupt_before_selection(
    directory: &Path,
    pages: &Path,
    genesis: &Ledger,
    anchor: &B08SnapshotAnchor<'_>,
    max_rows: u64,
) -> Result<PagedLedger> {
    cutover_impl(directory, pages, genesis, anchor, max_rows, true)
}
fn cutover_impl(
    directory: &Path,
    pages: &Path,
    genesis: &Ledger,
    anchor: &B08SnapshotAnchor<'_>,
    max_rows: u64,
    interrupt: bool,
) -> Result<PagedLedger> {
    let _lock = lock(directory)?;
    let original = read(&directory.join(CURRENT))?;
    // A completed cutover is reopened explicitly as v3, never auto-detected.
    let head = PagedStateDescriptor::decode_b08(&original, B08SnapshotFormat::DposJsonV2)?;
    let _checked = anchor.open_checked(
        pages,
        genesis,
        &original,
        B08SnapshotFormat::DposJsonV2,
        max_rows,
    )?;
    let successor = head.encode_b08(B08SnapshotFormat::DposBinaryV3)?;
    let successor_head =
        PagedStateDescriptor::decode_b08(&successor, B08SnapshotFormat::DposBinaryV3)?;
    if successor_head.encode_b08(B08SnapshotFormat::DposJsonV2)? != original {
        return Err(Error::Invalid);
    }
    retain_exact(&directory.join(ORIGINAL), &original)?;
    retain_exact(&directory.join(SUCCESSOR), &successor)?;
    // PREPARED is not a selector. It can survive an interruption unchanged.
    if interrupt {
        return Err(Error::Interrupted);
    }
    // Recheck selector under the same exclusive lock before replacement.
    if read(&directory.join(CURRENT))? != original {
        return Err(Error::Invalid);
    }
    let temporary = directory.join("CURRENT.next");
    retain_exact(&temporary, &successor)?;
    fs::rename(&temporary, directory.join(CURRENT))?;
    sync_dir(directory)?;
    // Reuse the checked immutable pages after exact roundtrip equality. Actual
    // subsequent process reopening uses open_selected(...DposBinaryV3).
    Ok(PagedLedger::open_b08_snapshot(
        pages,
        genesis,
        &successor,
        B08SnapshotFormat::DposBinaryV3,
    )?)
}

#[cfg(test)]
#[path = "b08_snapshot_tests.rs"]
mod tests;
