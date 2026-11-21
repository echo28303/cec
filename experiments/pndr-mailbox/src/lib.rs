//! Inactive owner-local opaque mailbox node. No wallet or public-network role.
pub mod account_reader;
pub mod account_view;
pub mod in_process;
#[path = "../../../crates/cec-core/src/pndr_in_process.rs"]
pub mod pndr_in_process;
#[cfg(feature = "s13-coordinator")]
extern crate self as pndr_mailbox;
#[cfg(feature = "s13-coordinator")]
#[path = "bin/coordinator_common.rs"]
pub mod coordinator_common;
#[cfg(feature = "s13-coordinator")]
mod in_process_abi;
pub mod laboratory;
#[path = "../../../crates/cec-core/src/local_socket.rs"]
pub mod local_socket;
pub mod migration_client;
#[path = "../../../crates/cec-core/src/pndr_s28_capacity.rs"]
pub mod pndr_s28_capacity;
#[path = "../../../crates/cec-core/src/pndr_s28_grant.rs"]
pub mod pndr_s28_grant;
pub mod protocol;
pub mod store;
pub use store::{admission, catalog, catalog_authority, copy_repair, journal, migration, publication};

use protocol::{Header, MAX_REQUEST, REQUEST_FIXED};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::{AsRawFd, FromRawFd},
        unix::{
            fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
#[repr(u8)]
pub enum Error {
    Denied = 1,
    Invalid = 2,
    ImmutableConflict = 3,
    Busy = 4,
    MissingObject = 5,
    IntegrityFailure = 6,
    StorageUnavailable = 7,
    PersistenceUncertain = 8,
    // Authenticated writer epoch fenced or redundant delivery role retired.
    Stale = 9,
}
pub type Result<T> = std::result::Result<T, Error>;
impl Error {
    pub fn from_byte(b: u8) -> Option<Self> {
        Some(match b {
            1 => Self::Denied,
            2 => Self::Invalid,
            3 => Self::ImmutableConflict,
            4 => Self::Busy,
            5 => Self::MissingObject,
            6 => Self::IntegrityFailure,
            7 => Self::StorageUnavailable,
            8 => Self::PersistenceUncertain,
            9 => Self::Stale,
            _ => return None,
        })
    }
}
pub mod metric {
    pub const ACTIVE: usize = 0;
    pub const WORKER_PEAK: usize = 1;
    pub const BODY_LIVE: usize = 2;
    pub const BODY_PEAK: usize = 3;
    pub const BODY_ALLOCS: usize = 4;
    pub const LOOKUP: usize = 5;
    pub const HASH: usize = 6;
    pub const CAP_SIGN: usize = 7;
    pub const RECEIPT_SIGN: usize = 8;
    pub const VERIFY: usize = 9;
    pub const SYNC_BATCH: usize = 10;
    pub const WAL_BARRIER: usize = 11;
    pub const READBACK: usize = 12;
    pub const KEY_GENERATION: usize = 13;
    pub const COMPLETED: usize = 14;
    pub const REFUSED_SLOTS: usize = 15;
    pub const DEADLINE: usize = 16;
    pub const FS_SYNC: usize = 17;
    pub const RESERVATION: usize = 18;
    pub const MATERIALIZED: usize = 19;
    pub const EXPIRED_HOLD: usize = 20;
    pub const PROTECTED_SET: usize = 21;
    pub const PROTECTED_MEMBER: usize = 22;
    pub const UNITS_DEBIT: usize = 23;
    pub const RENEWAL: usize = 24;
    pub const EXACT_RETRY: usize = 25;
    pub const CAT_HEAD_SIGN: usize = 26;
    pub const CAT_PAGE_SIGN: usize = 27;
    pub const CAT_AUDIT: usize = 28;
    pub const CAT_OPEN: usize = 29;
    pub const CAT_PAGE: usize = 30;
    pub const GET: usize = 31;
    pub const CAT_MATERIALIZED: usize = 32;
    pub const CAT_PROTECTED: usize = 33;
    pub const CAT_RENEWED: usize = 34;
    pub const CAT_EVENT_BYTES: usize = 35;
    pub const CAT_RETURNED_EVENTS: usize = 36;
    pub const CAT_DECLARED_EVENTS: usize = 37;
    pub const COUNT: usize = 26;
    pub const S11_COUNT: usize = 38;
    pub const JOURNAL_PREPARED: usize = 38;
    pub const JOURNAL_SELECTED: usize = 39;
    pub const JOURNAL_FENCED: usize = 40;
    pub const JOURNAL_OBSERVED: usize = 41;
    pub const JOURNAL_RECORD_BYTES: usize = 42;
    pub const S12_COUNT: usize = 43;
}
pub struct Metrics {
    values: [AtomicU64; metric::S12_COUNT],
}
impl Default for Metrics {
    fn default() -> Self {
        Self {
            values: std::array::from_fn(|_| AtomicU64::new(0)),
        }
    }
}
impl Metrics {
    pub fn add(&self, i: usize, n: u64) {
        self.values[i].fetch_add(n, Ordering::SeqCst);
    }
    fn sub(&self, i: usize, n: u64) {
        self.values[i].fetch_sub(n, Ordering::SeqCst);
    }
    fn peak(&self, i: usize, n: u64) {
        self.values[i].fetch_max(n, Ordering::SeqCst);
    }
    pub fn snapshot(&self) -> [u64; metric::COUNT] {
        std::array::from_fn(|i| self.values[i].load(Ordering::SeqCst))
    }
    pub fn snapshot_s11(&self) -> [u64; metric::S11_COUNT] {
        std::array::from_fn(|i| self.values[i].load(Ordering::SeqCst))
    }
    pub fn snapshot_s12(&self) -> [u64; metric::S12_COUNT] {
        std::array::from_fn(|i| self.values[i].load(Ordering::SeqCst))
    }
}

/// Descriptor traversal refuses symlinks; the final directory must be owner0700.
/// Same-UID/root path replacement races are outside this local isolation claim.
pub fn private_root(path: &Path) -> Result<File> {
    if !path.is_absolute() {
        return Err(Error::Denied);
    }
    let mut dir = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open("/")
        .map_err(|_| Error::Denied)?;
    for part in path.components() {
        match part {
            Component::RootDir => (),
            Component::Normal(s) => {
                use std::os::unix::ffi::OsStrExt;
                let name = std::ffi::CString::new(s.as_bytes()).map_err(|_| Error::Denied)?;
                // SAFETY: name is NUL terminated, dir is live, successful fd is uniquely owned.
                let fd = unsafe {
                    libc::openat(
                        dir.as_raw_fd(),
                        name.as_ptr(),
                        libc::O_RDONLY | libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC,
                    )
                };
                if fd < 0 {
                    return Err(Error::Denied);
                }
                dir = unsafe { File::from_raw_fd(fd) };
            }
            _ => return Err(Error::Denied),
        }
    }
    let meta = dir.metadata().map_err(|_| Error::Denied)?;
    if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o777 != 0o700 {
        return Err(Error::Denied);
    }
    Ok(dir)
}
pub(crate) fn private_read(root: &Path, name: &str, max: usize) -> Result<Zeroizing<Vec<u8>>> {
    let _dir = private_root(root)?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(name))
        .map_err(|_| Error::StorageUnavailable)?;
    let m = f.metadata().map_err(|_| Error::StorageUnavailable)?;
    if !m.is_file()
        || m.uid() != unsafe { libc::geteuid() }
        || m.mode() & 0o777 != 0o600
        || m.len() > max as u64
    {
        return Err(Error::Denied);
    }
    let mut out = Zeroizing::new(Vec::new());
    f.read_to_end(&mut out)
        .map_err(|_| Error::StorageUnavailable)?;
    if out.len() > max {
        return Err(Error::Denied);
    }
    Ok(out)
}
pub(crate) fn private_write(
    root: &Path,
    name: &str,
    bytes: &[u8],
    metrics: &Metrics,
) -> Result<()> {
    let failure = |stage: &'static str, class: Error, error: std::io::Error| {
        let _ = writeln!(
            std::io::stderr().lock(),
            "PNDR_PRIVATE_WRITE_FAILURE stage={stage} class={class:?} kind={:?} errno={:?}",
            error.kind(),
            error.raw_os_error(),
        );
        class
    };
    let dir = private_root(root)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(name))
        .map_err(|error| failure("CREATE", Error::StorageUnavailable, error))?;
    f.write_all(bytes)
        .map_err(|error| failure("WRITE", Error::StorageUnavailable, error))?;
    f.sync_all()
        .map_err(|error| failure("FILE_SYNC", Error::PersistenceUncertain, error))?;
    metrics.add(metric::FS_SYNC, 1);
    dir.sync_all()
        .map_err(|error| failure("DIRECTORY_SYNC", Error::PersistenceUncertain, error))?;
    metrics.add(metric::FS_SYNC, 1);
    Ok(())
}
// RocksDB 11.8.1 keeps 1000 info logs by default, independently of WALs.
// Share the selected retention with options(), rather than reject a legitimate
// store when diagnostic rotations consume its original database-file budget.
pub(crate) const DB_INFO_LOG_RETENTION: usize = 1000;
const DB_FILE_BUDGET: usize = 256;

fn archived_info_log(name: &std::ffi::OsStr) -> bool {
    let Some(name) = name.to_str() else {
        return false;
    };
    name == "LOG.old"
        || name.strip_prefix("LOG.old.").is_some_and(|suffix| {
            !suffix.is_empty()
                && suffix.len() <= 20
                && suffix.bytes().all(|b| b.is_ascii_digit())
                && suffix.parse::<u64>().is_ok()
        })
}

fn verify_db_file_metadata(m: &fs::Metadata, owner: u32) -> Result<()> {
    if !m.is_file() || m.file_type().is_symlink() || m.uid() != owner || m.mode() & 0o777 != 0o600 {
        return Err(Error::Denied);
    }
    Ok(())
}

pub(crate) fn verify_db_files(root: &Path) -> Result<()> {
    private_root(root)?;
    let (mut files, mut archives) = (0, 0);
    for entry in fs::read_dir(root).map_err(|_| Error::StorageUnavailable)? {
        let e = entry.map_err(|_| Error::StorageUnavailable)?;
        let m = fs::symlink_metadata(e.path()).map_err(|_| Error::StorageUnavailable)?;
        if archived_info_log(&e.file_name()) {
            archives += 1;
        } else {
            files += 1;
        }
        // Current LOG remains in the original file budget. The archive budget
        // allows one rotation before RocksDB's normal purge to retention-1.
        // This is a finite preflight policy, not a claim that repeated failed
        // opens/deletions cannot leave more recoverable diagnostic files.
        if files > DB_FILE_BUDGET || archives > DB_INFO_LOG_RETENTION {
            return Err(Error::Denied);
        }
        verify_db_file_metadata(&m, unsafe { libc::geteuid() })?;
    }
    Ok(())
}

#[cfg(test)]
mod db_file_tests;

fn remaining(deadline: Instant, metrics: &Metrics) -> Result<Duration> {
    let d = deadline
        .checked_duration_since(Instant::now())
        .ok_or_else(|| {
            metrics.add(metric::DEADLINE, 1);
            Error::Invalid
        })?;
    if d.is_zero() {
        return Err(Error::Invalid);
    }
    Ok(d)
}
pub(crate) fn read_deadline(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
    metrics: &Metrics,
) -> Result<()> {
    while !bytes.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline, metrics)?))
            .map_err(|_| Error::StorageUnavailable)?;
        match stream.read(bytes) {
            Ok(0) => return Err(Error::Invalid),
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => {
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                ) {
                    metrics.add(metric::DEADLINE, 1);
                }
                return Err(Error::Invalid);
            }
        }
    }
    Ok(())
}
pub(crate) fn write_deadline(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
    metrics: &Metrics,
) -> Result<()> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline, metrics)?))
            .map_err(|_| Error::StorageUnavailable)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::StorageUnavailable),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(_) => return Err(Error::StorageUnavailable),
        }
    }
    Ok(())
}
fn peer_allowed(stream: &UnixStream) -> bool {
    let mut cred: libc::ucred = unsafe { std::mem::zeroed() };
    let mut size = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    // SAFETY: sized writable ucred and live Unix socket descriptor.
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut cred as *mut libc::ucred).cast(),
            &mut size,
        ) == 0
            && size as usize == std::mem::size_of::<libc::ucred>()
            && cred.uid == libc::geteuid()
    }
}
fn copy_peer_waiting(stream: &UnixStream) -> bool {
    let mut descriptor = libc::pollfd {
        fd: stream.as_raw_fd(),
        events: libc::POLLRDHUP,
        revents: 0,
    };
    // The repair requester keeps its connection open waiting for the reply.
    // A timed-out queued write may not acquire authority after sender FENCE.
    unsafe { libc::poll(&mut descriptor, 1, 0) == 0 }
}

struct WorkerPermit(Arc<Metrics>);
impl Drop for WorkerPermit {
    fn drop(&mut self) {
        self.0.sub(metric::ACTIVE, 1);
        self.0.add(metric::COMPLETED, 1);
    }
}
struct BodyPermit {
    metrics: Arc<Metrics>,
    length: u64,
}
impl Drop for BodyPermit {
    fn drop(&mut self) {
        self.metrics.sub(metric::BODY_LIVE, self.length);
    }
}

#[cfg(test)]
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Stage {
    BeforeWork = 1,
    BeforeBatch = 2,
    AfterSync = 3,
    AfterAck = 4,
    BeforeProtect = 5,
    AfterProtectSync = 6,
    AfterProtectAck = 7,
    BeforeReserve = 8,
    AfterReserveSync = 9,
    BeforeProtectWork = 10,
    BeforeJournalWork = 11,
    BeforeJournalBatch = 12,
    AfterJournalPrepareSync = 13,
    AfterJournalFenceSync = 14,
    AfterMigrationObjectSync = 15,
    AfterMigrationReadySync = 16,
}
#[cfg(test)]
pub type Hook = Arc<dyn Fn(Stage) -> Result<()> + Send + Sync>;

pub struct Node {
    store: Arc<store::Store>,
    listener: UnixListener,
    socket: PathBuf,
    socket_path: local_socket::PinnedSocketPath,
    metrics: Arc<Metrics>,
    cut_role: Option<copy_repair::CutRole>,
}
/// Narrow owner-local administration. This grants no protocol capability or
/// signing-key access and does not permit deleting or re-enabling obligations.
#[derive(Clone)]
pub struct Control {
    store: Arc<store::Store>,
}
impl Control {
    /// Original-only coverage may reuse immutable catalog evidence only when
    /// no migration can retire delivery under an unchanged catalog HEAD.
    pub fn require_original_catalog_delivery(&self) -> Result<()> {
        self.store.require_original_catalog_delivery()
    }

    #[cfg(feature = "s04-disposable-fixture")]
    pub fn omit_disposable_copy(
        &self,
        selection: &copy_repair::RepairSelection,
        maintainer: protocol::Id,
    ) -> Result<()> {
        self.store.omit_disposable_copy(selection, maintainer)
    }

    /// Complete one exact expired, unreleased reservation using this provider's
    /// local authority. This is deliberately absent from the network protocol.
    pub fn complete_late_reservation(
        &self,
        permission: &admission::Permission,
        raw_ticket: &[u8],
        bytes: &[u8],
        not_after: u64,
    ) -> Result<admission::CompletedReservation> {
        self.store
            .complete_late_reservation(permission, raw_ticket, bytes, not_after)
    }
    pub fn close_admission(&self) -> Result<()> {
        self.store.close_admission()
    }
    pub fn status(&self) -> Result<admission::ServiceStatus> {
        self.store.service_status()
    }
}
impl Node {
    pub fn control(&self) -> Control {
        Control {
            store: self.store.clone(),
        }
    }
    pub fn open(root: &Path, metrics: Arc<Metrics>) -> Result<Self> {
        Self::open_with_clock(root, metrics, Arc::new(admission::HostClock))
    }
    pub fn open_with_clock(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
    ) -> Result<Self> {
        Self::open_with_clock_and_admission_floor(root, metrics, clock, 0)
    }
    pub fn open_with_clock_and_admission_floor(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
        admission_free_bytes: u64,
    ) -> Result<Self> {
        Self::open_at_socket_and_admission_floor(
            root,
            &root.join("m.sock"),
            metrics,
            clock,
            admission_free_bytes,
            None,
        )
    }
    /// Explicit private listener alias for isolated nonfinancial transport
    /// fixtures. Store data stays at its original root; the listener is never
    /// substituted under a running process or selected from a remote request.
    pub fn open_with_clock_at_socket(
        root: &Path,
        socket: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
    ) -> Result<Self> {
        Self::open_at_socket_and_admission_floor(root, socket, metrics, clock, 0, None)
    }
    /// Explicit launcher-only selection for an existing local funded copy.
    pub fn open_with_copy_repair(
        root: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
        authority: copy_repair::Authority,
    ) -> Result<Self> {
        Self::open_at_socket_and_admission_floor(
            root,
            &root.join("m.sock"),
            metrics,
            clock,
            0,
            Some(authority),
        )
    }

    fn open_at_socket_and_admission_floor(
        root: &Path,
        socket: &Path,
        metrics: Arc<Metrics>,
        clock: Arc<dyn admission::Clock>,
        admission_free_bytes: u64,
        copy_repair: Option<copy_repair::Authority>,
    ) -> Result<Self> {
        let store = Arc::new(store::Store::open_selected(
            root,
            metrics.clone(),
            clock,
            admission_free_bytes,
            copy_repair,
        )?);
        if !socket.is_absolute()
            || !socket
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
            || socket.to_str().is_none_or(|text| {
                text.as_bytes().contains(&0)
                    || text
                        .split('/')
                        .skip(1)
                        .any(|part| matches!(part, "" | "." | ".."))
            })
            || fs::symlink_metadata(socket).is_ok()
        {
            return Err(Error::StorageUnavailable);
        }
        private_root(socket.parent().ok_or(Error::Denied)?)?;
        let socket_path =
            local_socket::PinnedSocketPath::new(socket).map_err(|_| Error::StorageUnavailable)?;
        socket_path
            .check_current()
            .map_err(|_| Error::StorageUnavailable)?;
        let bound = UnixListener::bind(socket_path.kernel_path());
        socket_path
            .check_current()
            .map_err(|_| Error::StorageUnavailable)?;
        let listener = bound.map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(Self {
            store,
            listener,
            socket: socket.to_path_buf(),
            socket_path,
            metrics,
            cut_role: copy_repair::cut_role(root),
        })
    }
    #[cfg(test)]
    pub fn test_store(&self) -> Arc<store::Store> {
        self.store.clone()
    }
    #[cfg(test)]
    pub fn set_hook(&mut self, hook: Hook) {
        Arc::get_mut(&mut self.store).unwrap().hook = Some(hook);
    }
    pub fn serve(self, stop: Arc<AtomicBool>) -> Result<()> {
        self.serve_inner(stop, false)
    }
    /// Explicit current-local S28/DPoS caller only. Ordinary listeners retain the
    /// original protocol surface and cannot accept the batch envelope.
    pub fn serve_current_s28_batches(self, stop: Arc<AtomicBool>) -> Result<()> {
        self.serve_inner(stop, true)
    }
    fn serve_inner(self, stop: Arc<AtomicBool>, allow_s28_batch: bool) -> Result<()> {
        let mut workers: Vec<JoinHandle<()>> = Vec::new();
        let mut failed = false;
        while !stop.load(Ordering::SeqCst) {
            let mut i = 0;
            while i < workers.len() {
                if workers[i].is_finished() {
                    if workers.swap_remove(i).join().is_err() {
                        failed = true;
                    }
                } else {
                    i += 1;
                }
            }
            if failed {
                break;
            }
            match self.listener.accept() {
                Ok((mut stream, _)) => {
                    if !peer_allowed(&stream) {
                        continue;
                    }
                    if workers.len() >= 2 {
                        self.metrics.add(metric::REFUSED_SLOTS, 1);
                        let raw = protocol::response(0, &[0; 32], Err(Error::Busy));
                        // One nonblocking bounded response; the accept loop never waits for this peer.
                        let _ = stream.set_nonblocking(true);
                        let _ = stream.write(&raw);
                        continue;
                    }
                    self.metrics.add(metric::ACTIVE, 1);
                    self.metrics
                        .peak(metric::WORKER_PEAK, self.metrics.snapshot()[metric::ACTIVE]);
                    let metrics = self.metrics.clone();
                    let store = self.store.clone();
                    let cut_role = self.cut_role;
                    let started = Instant::now();
                    let deadline = started + Duration::from_secs(2);
                    workers.push(thread::spawn(move || {
                        let _permit = WorkerPermit(metrics.clone());
                        let current_s28 =
                            allow_s28_batch;
                        let mut op = 0;
                        let mut query = [0; 32];
                        let mut s28_batch = false;
                        let mut s28_catalog_batch = false;
                        let mut s09 = false;
                        let mut s10 = false;
                        let mut s11 = false;
                        let mut s12e = false;
                        let mut s12pub = false;
                        let mut master_catalog = false;
                        let mut s13 = false;
                        let mut authorized = false;
                        let mut s28_maintenance_work = false;
                        let mut s28_publication_work = false;
                        let mut s28_read_work = false;
                        let mut s28_admission_work = false;
                        let result: Result<Vec<u8>> = (|| {
                            let mut prefix = [0; 4];
                            read_deadline(&mut stream, &mut prefix, deadline, &metrics)?;
                            let declared = u32::from_be_bytes(prefix) as usize;
                            if !(migration::HEADER.min(catalog::HEADER)
                                ..=migration::MAX_FRAME.max(admission::MAX_FRAME).max(catalog_authority::MAX_FRAME))
                                .contains(&declared)
                            {
                                return Err(Error::Invalid);
                            }
                            let mut tag = [0; 9];
                            read_deadline(&mut stream, &mut tag, deadline, &metrics)?;
                            s28_batch = &tag[..8] == b"PNDRS28Q";
                            s28_catalog_batch = &tag == b"PNDRS28Q\x02";
                            s09 = &tag[..8] == b"PNDRS09Q";
                            s10 = &tag[..8] == b"PNDRS10Q";
                            s11 = &tag[..8] == b"PNDRS11Q";
                            s12e = &tag[..8] == b"PNDRJ12Q";
                            s12pub = &tag[..8] == b"PNDRPUBQ";
                            s13 = &tag[..8] == b"PNDRM13Q";
                            master_catalog = &tag == b"PNDRCATQ\x01";
                            if master_catalog {
                                if !(catalog_authority::HEADER..=catalog_authority::MAX_FRAME).contains(&declared) { return Err(Error::Invalid); }
                                let mut fixed=Zeroizing::new(vec![0;catalog_authority::HEADER]);fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream,&mut fixed[9..],deadline,&metrics)?;
                                let header=catalog_authority::Header::parse(declared,&fixed)?;
                                store.authorize_catalog_authority_header(&header)?;authorized=true;
                                metrics.add(metric::BODY_LIVE,header.length as u64);metrics.peak(metric::BODY_PEAK,metrics.snapshot()[metric::BODY_LIVE]);
                                let _body=BodyPermit{metrics:metrics.clone(),length:header.length as u64};
                                let mut body=Zeroizing::new(vec![0;header.length]);read_deadline(&mut stream,&mut body,deadline,&metrics)?;
                                s28_maintenance_work=true;
                                in_process::execute(&store,in_process::Operation::CatalogAuthority(&header,&body))
                            } else if s28_batch {
                                if !allow_s28_batch {
                                    return Err(Error::Denied);
                                }
                                let mut fixed = [0; protocol::GET_BATCH_FIXED];
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                if &tag == b"PNDRS28Q\x03" {
                                    let capacity = store.publication_capacity()?;
                                    if declared != protocol::INVENTORY_REQUEST
                                        || fixed[9..41] != capacity.identity()
                                        || fixed[41..43] != 3u16.to_be_bytes()
                                    {
                                        return Err(Error::Invalid);
                                    }
                                    let mut body = vec![0; protocol::INVENTORY_REQUEST - fixed.len()];
                                    read_deadline(&mut stream, &mut body, deadline, &metrics)?;
                                    let pair = body[..32].try_into().unwrap();
                                    let at = 32 + catalog::HEADER;
                                    let catalog = catalog::Header11::parse(
                                        catalog::HEADER, &body[32..at], &store.pin(), &metrics,
                                    )?;
                                    let object = Header::parse(REQUEST_FIXED,
                                        body[at..at + REQUEST_FIXED].try_into().map_err(|_| Error::Invalid)?, &store.pin(), &metrics)?;
                                    let publication = publication::Header::parse_for_capacity(
                                        publication::HEADER, &body[at + REQUEST_FIXED..],
                                        &store.pin(), &metrics, capacity,
                                    )?;
                                    store.authorize11(&catalog.capability)?;
                                    store.authorize_catalog_access(object.capability.bytes(), catalog::Access::Read)?;
                                    store.authorize_publication_header(&publication.capability)?;
                                    authorized = true;
                                    s28_read_work = true;
                                    op = 2;
                                    query = catalog.query;
                                    #[cfg(test)]
                                    if let Some(hook) = &store.hook { hook(Stage::BeforeWork)?; }
                                    let scope_deadline = Instant::now() + Duration::from_secs(120);
                                    let output = std::sync::Mutex::new(&mut stream);
                                    let emit = |kind, bytes: &[u8]| {
                                        let frame = protocol::inventory_frame(&query, kind, bytes)?;
                                        let mut stream = output.lock().map_err(|_| Error::StorageUnavailable)?;
                                        write_deadline(&mut stream, &frame,
                                            scope_deadline.min(Instant::now() + Duration::from_secs(2)), &metrics)
                                    };
                                    store.startup_inventory(capacity, pair, &catalog, &object, &publication, &emit)?;
                                    return Ok(Vec::new());
                                }
                                if s28_catalog_batch {
                                    let (capacity, count) =
                                        catalog::parse_page_batch_header(declared, &fixed)?;
                                    let mut requests = Vec::with_capacity(count);
                                    for _ in 0..count {
                                        let mut prefix = [0; 4 + catalog::HEADER];
                                        read_deadline(&mut stream, &mut prefix, deadline, &metrics)?;
                                        let length =
                                            u32::from_be_bytes(prefix[..4].try_into().unwrap()) as usize;
                                        let header = catalog::Header11::parse(
                                            length,
                                            &prefix[4..],
                                            &store.pin(),
                                            &metrics,
                                        )?;
                                        if header.op != 2 || header.length != catalog::PAGE_REQUEST {
                                            return Err(Error::Invalid);
                                        }
                                        store.authorize11(&header.capability)?;
                                        let mut body = [0; catalog::PAGE_REQUEST];
                                        read_deadline(&mut stream, &mut body, deadline, &metrics)?;
                                        requests.push((header, body));
                                    }
                                    authorized = true;
                                    op = 2;
                                    s28_read_work = current_s28;
                                    #[cfg(test)]
                                    if let Some(hook) = &store.hook {
                                        hook(Stage::BeforeWork)?;
                                    }
                                    return in_process::execute(
                                        &store,
                                        in_process::Operation::CatalogPages(capacity, &requests),
                                    );
                                }
                                let (capacity, count) = protocol::parse_get_batch_header(declared, &fixed)?;
                                let mut requests = Vec::with_capacity(count);
                                for _ in 0..count {
                                    let mut inner = [0; REQUEST_FIXED];
                                    read_deadline(&mut stream, &mut inner, deadline, &metrics)?;
                                    let h = Header::parse(
                                        REQUEST_FIXED,
                                        &inner,
                                        &store.pin(),
                                        &metrics,
                                    )?;
                                    if h.op != 2
                                        || h.length != 0
                                        || h.capability.grant().capacity
                                            != capacity
                                    {
                                        return Err(Error::Denied);
                                    }
                                    store.authorize_catalog_access(
                                        h.capability.bytes(),
                                        catalog::Access::Read,
                                    )?;
                                    requests.push(h);
                                }
                                authorized = true;
                                op = 2;
                                s28_read_work = current_s28;
                                #[cfg(test)]
                                if let Some(hook) = &store.hook {
                                    hook(Stage::BeforeWork)?;
                                }
                                in_process::execute(&store, in_process::Operation::Objects(&requests))
                            } else if s13 {
                                if declared < migration::HEADER || declared > migration::MAX_FRAME {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new(vec![0; migration::HEADER]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(
                                    &fixed[10 + migration::CAP_LEN..42 + migration::CAP_LEN],
                                );
                                let header =
                                    migration::Header13::parse(declared, &fixed, &store.pin())?;
                                store.authorize13(
                                    &header.capability,
                                    // RETIREMENT_COPY has both maintenance and
                                    // discovery subtypes. Authenticate this exact
                                    // credential before reading the bounded body;
                                    // handle13 then enforces the subtype's right.
                                    if header.op == migration::RETIREMENT_COPY {
                                        header.capability.right() != migration::DISCOVERY
                                    } else {
                                        !matches!(
                                            header.op,
                                            migration::DISCOVER
                                                | migration::ADMISSION
                                                | migration::AUDIT
                                        )
                                    },
                                )?;
                                authorized = true;
                                metrics.add(metric::BODY_LIVE, header.length as u64);
                                metrics
                                    .peak(metric::BODY_PEAK, metrics.snapshot()[metric::BODY_LIVE]);
                                let _body = BodyPermit {
                                    metrics: metrics.clone(),
                                    length: header.length as u64,
                                };
                                let mut body = Zeroizing::new(vec![0; header.length]);
                                read_deadline(&mut stream, &mut body, deadline, &metrics)?;
                                s28_maintenance_work =
                                    allow_s28_batch;
                                #[cfg(test)]
                                if let Some(hook) = &store.hook {
                                    hook(Stage::BeforeWork)?;
                                }
                                let _cut = (cut_role == Some(copy_repair::CutRole::Sender))
                                    .then(|| copy_repair::sender_cut_guard(true))
                                    .transpose()?;
                                let data = store.handle13(&header, &body)?;
                                Ok(migration::response(op, &query, Ok(data)).to_vec())
                            } else if s12pub {
                                if declared < publication::HEADER
                                    || declared + 4 > publication::MAX_WIRE
                                {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new([0; publication::HEADER]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(&fixed[380..412]);
                                let h = publication::Header::parse_for_capacity(
                                    declared,
                                    &fixed[..],
                                    &store.pin(),
                                    &metrics,
                                    store.publication_capacity()?,
                                )?;
                                if h.op == publication::CURRENT_WRITER_AUTHORITY {
                                    // Header parsing requires length zero. Keep
                                    // refusals anonymous, before body allocation,
                                    // and bypass historical DATA authorization.
                                    store.publication_writer_authority(&h.capability)?;
                                    return Ok(publication::response(op, &query, Ok(Vec::new()))
                                        .to_vec());
                                }
                                store.authorize_publication_header(&h.capability)?;
                                authorized = true;
                                metrics.add(metric::BODY_LIVE, h.length as u64);
                                metrics
                                    .peak(metric::BODY_PEAK, metrics.snapshot()[metric::BODY_LIVE]);
                                let _body = BodyPermit {
                                    metrics: metrics.clone(),
                                    length: h.length as u64,
                                };
                                metrics.add(metric::BODY_ALLOCS, 1);
                                let mut body = Zeroizing::new(vec![0; h.length]);
                                read_deadline(&mut stream, &mut body, deadline, &metrics)?;
                                s28_publication_work =
                                    allow_s28_batch;
                                #[cfg(test)]
                                if let Some(hook) = &store.hook {
                                    hook(Stage::BeforeWork)?;
                                }
                                let observe_only = matches!(
                                    h.op,
                                    publication::OBSERVE
                                        | publication::GET
                                        | publication::GET_BATCH
                                        | publication::CURRENT
                                        | publication::GET_ESCAPE
                                        | publication::GET_ESCAPE_FOR
                                );
                                let _cut = (cut_role == Some(copy_repair::CutRole::Sender)
                                    && !observe_only)
                                    .then(|| copy_repair::sender_cut_guard(true))
                                    .transpose()?;
                                in_process::execute(
                                    &store,
                                    in_process::Operation::Publication(&h, &body),
                                )
                            } else if s12e {
                                if declared < journal::HEADER
                                    || declared
                                        .checked_add(4)
                                        .is_none_or(|n| n > journal::MAX_WIRE)
                                {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new([0; journal::HEADER]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(&fixed[380..412]);
                                let h = journal::Header12::parse(
                                    declared,
                                    &fixed[..],
                                    &store.pin(),
                                    &metrics,
                                )?;
                                store.authorize12(&h.capability)?;
                                authorized = true;
                                // Stack bounded body: reject the length before any body allocation.
                                let mut body = Zeroizing::new([0; journal::MAX_BODY]);
                                read_deadline(
                                    &mut stream,
                                    &mut body[..h.length],
                                    deadline,
                                    &metrics,
                                )?;
                                let _cut = (cut_role == Some(copy_repair::CutRole::Sender)
                                    && h.op != journal::OBSERVE)
                                    .then(|| copy_repair::sender_cut_guard(true))
                                    .transpose()?;
                                in_process::execute(
                                    &store,
                                    in_process::Operation::Journal(&h, &body[..h.length]),
                                )
                            } else if s11 {
                                if declared > catalog::MAX_REQUEST11 {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new([0; catalog::HEADER]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(&fixed[253..285]);
                                let h = catalog::Header11::parse(
                                    declared,
                                    &fixed[..],
                                    &store.pin(),
                                    &metrics,
                                )?;
                                store.authorize11(&h.capability)?;
                                authorized = true;
                                let mut body = Zeroizing::new([0; catalog::PAGE_REQUEST]);
                                read_deadline(
                                    &mut stream,
                                    &mut body[..h.length],
                                    deadline,
                                    &metrics,
                                )?;
                                s28_read_work = current_s28 && matches!(h.op, 1 | 2);
                                #[cfg(test)]
                                if s28_read_work {
                                    if let Some(hook) = &store.hook {
                                        hook(Stage::BeforeWork)?;
                                    }
                                }
                                in_process::execute(
                                    &store,
                                    in_process::Operation::Catalog(&h, &body[..h.length]),
                                )
                            } else if s10 {
                                if declared < admission::HEADER {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new([0; admission::HEADER]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(&fixed[348..380]);
                                let h = admission::Header10::parse(
                                    declared,
                                    &fixed[..],
                                    &store.pin(),
                                    &metrics,
                                )?;
                                if matches!(h.op, copy_repair::PROBE | copy_repair::RESTORE) {
                                    store.authorize_copy_repair_header(&h)?;
                                } else {
                                    store.authorize10(&h.permission)?;
                                }
                                if h.length > store.admission_materialize_limit() {
                                    return Err(Error::Denied);
                                }
                                authorized = true;
                                metrics.add(metric::BODY_LIVE, h.length as u64);
                                metrics
                                    .peak(metric::BODY_PEAK, metrics.snapshot()[metric::BODY_LIVE]);
                                let _body = BodyPermit {
                                    metrics: metrics.clone(),
                                    length: h.length as u64,
                                };
                                metrics.add(metric::BODY_ALLOCS, 1);
                                let mut bytes = Zeroizing::new(vec![0; h.length]);
                                read_deadline(&mut stream, &mut bytes, deadline, &metrics)?;
                                s28_admission_work = current_s28;
                                #[cfg(test)]
                                if let Some(hook) = &store.hook {
                                    hook(if matches!(h.op, 3 | 4) {
                                        Stage::BeforeProtectWork
                                    } else {
                                        Stage::BeforeWork
                                    })?;
                                }
                                let cut = (cut_role == Some(copy_repair::CutRole::Recipient)
                                    && h.op == copy_repair::RESTORE)
                                    .then(|| copy_repair::sender_cut_guard(false))
                                    .transpose()?;
                                if cut.is_some() && !copy_peer_waiting(&stream) {
                                    return Err(Error::Denied);
                                }
                                in_process::execute(&store, in_process::Operation::Admission(&h, &bytes))
                            } else {
                                if !(REQUEST_FIXED..=MAX_REQUEST).contains(&declared) {
                                    return Err(Error::Invalid);
                                }
                                let mut fixed = Zeroizing::new([0; REQUEST_FIXED]);
                                fixed[..9].copy_from_slice(&tag);
                                read_deadline(&mut stream, &mut fixed[9..], deadline, &metrics)?;
                                op = fixed[9];
                                query.copy_from_slice(&fixed[236..268]);
                                let h = Header::parse(declared, &fixed, &store.pin(), &metrics)?;
                                store.authorize_object_header(&h)?;
                                authorized = true;
                                metrics.add(metric::BODY_LIVE, h.length as u64);
                                metrics
                                    .peak(metric::BODY_PEAK, metrics.snapshot()[metric::BODY_LIVE]);
                                let _body = BodyPermit {
                                    metrics: metrics.clone(),
                                    length: h.length as u64,
                                };
                                if h.length > 0 {
                                    metrics.add(metric::BODY_ALLOCS, 1);
                                }
                                let mut bytes = Zeroizing::new(vec![0; h.length]);
                                read_deadline(&mut stream, &mut bytes, deadline, &metrics)?;
                                s28_read_work = current_s28 && h.op == 2;
                                #[cfg(test)]
                                if let Some(hook) = &store.hook {
                                    hook(Stage::BeforeWork)?;
                                }
                                in_process::execute(&store, in_process::Operation::Object(&h, &bytes))
                            }
                        })();
                        let success = result.is_ok();
                        let read_family = if current_s28 && s28_catalog_batch {
                            Some("S28_CATALOG_BATCH")
                        } else if current_s28 && s28_batch {
                            Some("S28_GET_BATCH")
                        } else if current_s28 && s11 && matches!(op, 1 | 2) {
                            Some("S11")
                        } else if current_s28 && s09 && op == 2 {
                            Some("S09")
                        } else if current_s28 && s10 {
                            Some("S10")
                        } else {
                            None
                        };
                        let read_failure = |phase: &str, error: Error| {
                            if let Some(family) = read_family {
                                eprintln!(
                                    "S28_READ_FAIL family={family} op={op} phase={phase} elapsed_ms={} class={}",
                                    started.elapsed().as_millis(), error as u8,
                                );
                            }
                        };
                        let raw = match result {
                            Ok(v) => Zeroizing::new(v),
                            Err(e) => {
                                read_failure(
                                    if s28_read_work || s28_admission_work {
                                        "HANDLER"
                                    } else {
                                        "INGRESS"
                                    },
                                    e,
                                );
                                if !authorized {
                                    // No capability authority: one fixed refusal, no
                                    // reflected query/operation or existence diagnostic.
                                    // Clients must retain uncertainty after dispatch;
                                    // this is not an authenticated not-sent assertion.
                                    protocol::response(0, &[0; 32], Err(Error::Denied))
                                } else if master_catalog {
                                    Zeroizing::new(catalog_authority::response(Err(e)))
                                } else if s28_catalog_batch {
                                    catalog::page_batch_response(&[], Err(e)).unwrap_or_else(|_| {
                                        protocol::response(0, &[0; 32], Err(Error::Denied))
                                    })
                                } else if s28_batch {
                                    protocol::get_batch_response(&[], Err(e)).unwrap_or_else(|_| {
                                        protocol::response(0, &[0; 32], Err(Error::Denied))
                                    })
                                } else if s13 {
                                    migration::response(op, &query, Err(e))
                                } else if s12pub {
                                    publication::response(op, &query, Err(e))
                                } else if s12e {
                                    journal::response(op, &query, Err(e))
                                } else if s11 {
                                    catalog::response(op, &query, Err(e))
                                } else if s10 {
                                    admission::response(op, &query, Err(e))
                                } else {
                                    protocol::response(op, &query, Err(e))
                                }
                            }
                        };
                        // Fully admitted current S28 work may finish after ingress
                        // expires. Keep header/body admission on its original bound,
                        // then give only the reply write its separate finite bound.
                        let reply_deadline = if s28_maintenance_work
                            || s28_publication_work
                            || s28_read_work
                            || s28_admission_work
                        {
                            Instant::now() + Duration::from_secs(2)
                        } else {
                            deadline
                        };
                        if !success && Instant::now() >= reply_deadline {
                            // The blocking budget is exhausted. Attempt the fixed refusal
                            // once without waiting; backpressure may still prevent delivery.
                            let written = stream
                                .set_nonblocking(true)
                                .ok()
                                .and_then(|()| stream.write(&raw).ok());
                            if written != Some(raw.len()) {
                                read_failure("REPLY", Error::StorageUnavailable);
                            }
                            return;
                        }
                        let written = write_deadline(&mut stream, &raw, reply_deadline, &metrics);
                        if let Err(error) = written {
                            read_failure("REPLY", error);
                        }
                        if written.is_ok() && success {
                            #[cfg(test)]
                            if let Some(hook) = &store.hook {
                                let _ = hook(if s10 && matches!(op, 3 | 4) {
                                    Stage::AfterProtectAck
                                } else {
                                    Stage::AfterAck
                                });
                            }
                        }
                    }));
                }
                Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                    thread::sleep(Duration::from_millis(2))
                }
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
                Err(_) => {
                    failed = true;
                    break;
                }
            }
        }
        for worker in workers {
            if worker.join().is_err() {
                failed = true;
            }
        }
        // This instance owns this exact path. Crashed instances are cleaned by their supervisor.
        self.socket_path
            .check_current()
            .map_err(|_| Error::StorageUnavailable)?;
        fs::remove_file(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        if failed {
            Err(Error::StorageUnavailable)
        } else {
            Ok(())
        }
    }
}

// Shared inactive S17 wire uses the exact existing publication types.
pub use store::publication::wire as pndr_publication;

#[cfg(test)]
mod s28_admission_reply_tests {
    use super::*;
    use std::os::unix::fs::DirBuilderExt;

    struct Clock;
    impl admission::Clock for Clock {
        fn seconds(&self) -> Result<u64> {
            Ok(100)
        }
    }
    struct Temp(std::path::PathBuf);
    impl Drop for Temp {
        fn drop(&mut self) {
            let _ = fs::remove_dir_all(&self.0);
        }
    }
    fn exchange(socket: &Path, request: &[u8]) -> Result<Vec<u8>> {
        let mut stream = UnixStream::connect(socket).map_err(|_| Error::StorageUnavailable)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(5)))
            .map_err(|_| Error::StorageUnavailable)?;
        stream
            .write_all(request)
            .map_err(|_| Error::StorageUnavailable)?;
        let mut size = [0; 4];
        stream
            .read_exact(&mut size)
            .map_err(|_| Error::PersistenceUncertain)?;
        let n = u32::from_be_bytes(size) as usize;
        if n > protocol::RESPONSE_FIXED + admission::TICKET_LEN {
            return Err(Error::Invalid);
        }
        let mut response = size.to_vec();
        response.resize(4 + n, 0);
        stream
            .read_exact(&mut response[4..])
            .map_err(|_| Error::PersistenceUncertain)?;
        Ok(response)
    }

    #[test]
    fn authenticated_s28_s10_put_replies_after_ingress_deadline() -> Result<()> {
        let mut random = [0; 8];
        getrandom::fill(&mut random).map_err(|_| Error::StorageUnavailable)?;
        let root =
            std::env::temp_dir().join(format!("pndr-s10-reply-{}", u64::from_be_bytes(random)));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::StorageUnavailable)?;
        let _temp = Temp(root.clone());
        let namespace_root = root.join("namespace");
        let metrics = Arc::new(Metrics::default());
        let namespace = [2; 32];
        let stage = [5; 32];
        let lane = [10; 32];
        let policy = admission::Policy::s28_local([3; 32], [4; 32], 100)?;
        let grants = [(1, stage), (2, [7; 32])]
            .into_iter()
            .map(|(right, id)| protocol::Grant {
                capacity: protocol::Capacity::S28LocalV1,
                namespace,
                id,
                right,
                max_object: protocol::MAX_OBJECT as u32,
                max_bytes: 64 * 1024 * 1024,
                max_objects: 16,
                generation: 1,
            })
            .collect();
        let permissions = [
            (1, stage, [0; 32]),
            (2, [6; 32], [0; 32]),
            (3, [8; 32], [9; 32]),
        ]
        .into_iter()
        .map(|(right, grant, set_request)| admission::PermissionFields {
            namespace,
            grant,
            account: policy.account,
            policy: policy.id,
            stage,
            set_request,
            generation: 1,
            right,
        })
        .collect();
        let (funded, _, _) = store::Store::provision_journal_service(
            &namespace_root,
            [1; 32],
            namespace,
            store::Limits {
                objects: pndr_s28_capacity::S28Local::NAMESPACE_OBJECTS,
                bytes: pndr_s28_capacity::S28Local::NAMESPACE_BYTES,
            },
            grants,
            policy.clone(),
            permissions,
            catalog::DiscoverFields::new(namespace, [15; 32], [16; 32], 1, 2)?,
            catalog::reserved_metadata(&policy)?,
            journal::LaneFields {
                lane,
                config: protocol::Capacity::S28LocalV1.config_binding(
                    namespace,
                    policy.account,
                    policy.id,
                    lane,
                ),
                writer_generation: 1,
                writer_session: [11; 32],
                writer_grant: [12; 32],
                read_grant: [13; 32],
                recovery_grant: [14; 32],
            },
            Some(&[17; 32]),
            metrics.clone(),
        )?;
        let store =
            store::Store::open_with_clock(&namespace_root, metrics.clone(), Arc::new(Clock))?;
        let request = [41; 32];
        let object = [31; 32];
        let bytes = b"genuine delayed S28 admission";
        let body = admission::reserve_body(
            object,
            bytes.len() as u32,
            protocol::hash(bytes, &metrics),
            140,
        );
        let ticket = store.handle10(
            &admission::Header10 {
                op: 1,
                permission: funded.permissions[0].clone(),
                request,
                length: body.len(),
            },
            &body,
        )?;
        let pin = store.pin();
        drop(store);
        let mut node = Node::open_with_clock(&namespace_root, metrics.clone(), Arc::new(Clock))?;
        let delay = Arc::new(AtomicBool::new(true));
        node.set_hook(Arc::new(move |stage| {
            if stage == Stage::BeforeWork && delay.swap(false, Ordering::SeqCst) {
                thread::sleep(Duration::from_millis(2100));
            }
            Ok(())
        }));
        let checked_store = node.test_store();
        let socket = namespace_root.join("m.sock");
        let stop = Arc::new(AtomicBool::new(false));
        let child_stop = stop.clone();
        let child = thread::spawn(move || node.serve_current_s28_batches(child_stop));
        // Always stop/join the disposable server, including the old-code EOF.
        let result = (|| {
            let mut body = ticket.clone();
            body.extend_from_slice(bytes);
            let raw = exchange(
                &socket,
                &admission::request(2, &funded.permissions[0], request, &body)?,
            )?;
            let receipt = protocol::Receipt::verify(
                admission::response_body(&raw, 2, &request)?,
                &pin,
                &namespace,
                &object,
                &metrics,
            )?;
            receipt.verify_bytes(bytes, &metrics)?;
            assert_eq!(
                checked_store.test_oracle()?,
                [1, 1, 1, 1, 1, bytes.len() as u64]
            );
            let counts = checked_store.admission_oracle()?;
            let refused = exchange(
                &socket,
                &admission::request(2, &funded.permissions[1], request, &body)?,
            )?;
            assert_eq!(
                refused.as_slice(),
                protocol::response(0, &[0; 32], Err(Error::Denied)).as_slice()
            );
            assert_eq!(checked_store.admission_oracle()?, counts);
            checked_store.audit()?;
            Ok(())
        })();
        stop.store(true, Ordering::SeqCst);
        child.join().map_err(|_| Error::Invalid)??;
        result
    }
}
