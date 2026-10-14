//! Inactive owner-local opaque mailbox node. No wallet or public-network role.
pub mod protocol;
pub mod store;

use protocol::{Header, MAX_OBJECT, MAX_REQUEST, REQUEST_FIXED};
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
    pub const COUNT: usize = 18;
}
pub struct Metrics {
    values: [AtomicU64; metric::COUNT],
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
    let dir = private_root(root)?;
    let mut f = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(root.join(name))
        .map_err(|_| Error::StorageUnavailable)?;
    f.write_all(bytes).map_err(|_| Error::StorageUnavailable)?;
    f.sync_all().map_err(|_| Error::PersistenceUncertain)?;
    metrics.add(metric::FS_SYNC, 1);
    dir.sync_all().map_err(|_| Error::PersistenceUncertain)?;
    metrics.add(metric::FS_SYNC, 1);
    Ok(())
}
pub(crate) fn verify_db_files(root: &Path) -> Result<()> {
    private_root(root)?;
    let mut n = 0;
    for entry in fs::read_dir(root).map_err(|_| Error::StorageUnavailable)? {
        let e = entry.map_err(|_| Error::StorageUnavailable)?;
        let m = fs::symlink_metadata(e.path()).map_err(|_| Error::StorageUnavailable)?;
        n += 1;
        if n > 256
            || !m.is_file()
            || m.file_type().is_symlink()
            || m.uid() != unsafe { libc::geteuid() }
            || m.mode() & 0o777 != 0o600
        {
            return Err(Error::Denied);
        }
    }
    Ok(())
}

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
fn read_deadline(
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
fn write_deadline(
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
}
#[cfg(test)]
pub type Hook = Arc<dyn Fn(Stage) -> Result<()> + Send + Sync>;

pub struct Node {
    store: Arc<store::Store>,
    listener: UnixListener,
    socket: PathBuf,
    metrics: Arc<Metrics>,
}
impl Node {
    pub fn open(root: &Path, metrics: Arc<Metrics>) -> Result<Self> {
        let store = Arc::new(store::Store::open(root, metrics.clone())?);
        let socket = root.join("m.sock");
        if socket.as_os_str().len() > 100 || fs::symlink_metadata(&socket).is_ok() {
            return Err(Error::StorageUnavailable);
        }
        let listener = UnixListener::bind(&socket).map_err(|_| Error::StorageUnavailable)?;
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600))
            .map_err(|_| Error::StorageUnavailable)?;
        listener
            .set_nonblocking(true)
            .map_err(|_| Error::StorageUnavailable)?;
        Ok(Self {
            store,
            listener,
            socket,
            metrics,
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
                    let deadline = Instant::now() + Duration::from_secs(2);
                    workers.push(thread::spawn(move || {
                        let _permit = WorkerPermit(metrics.clone());
                        let mut op = 0;
                        let mut query = [0; 32];
                        let result = (|| {
                            let mut prefix = [0; 4];
                            read_deadline(&mut stream, &mut prefix, deadline, &metrics)?;
                            let declared = u32::from_be_bytes(prefix) as usize;
                            if !(REQUEST_FIXED..=MAX_REQUEST).contains(&declared) {
                                return Err(Error::Invalid);
                            }
                            let mut fixed = Zeroizing::new([0; REQUEST_FIXED]);
                            read_deadline(&mut stream, &mut *fixed, deadline, &metrics)?;
                            op = fixed[9];
                            query.copy_from_slice(&fixed[236..268]);
                            let header = Header::parse(declared, &fixed, &store.pin(), &metrics)?;
                            store.authorize(&header.capability, header.op)?;
                            // A worker owns at most MAX_OBJECT body bytes even while native I/O waits.
                            metrics.add(metric::BODY_LIVE, header.length as u64);
                            metrics.peak(metric::BODY_PEAK, metrics.snapshot()[metric::BODY_LIVE]);
                            let _body = BodyPermit {
                                metrics: metrics.clone(),
                                length: header.length as u64,
                            };
                            if header.length > 0 {
                                metrics.add(metric::BODY_ALLOCS, 1);
                            }
                            let mut bytes = Zeroizing::new(vec![0; header.length]);
                            read_deadline(&mut stream, &mut bytes, deadline, &metrics)?;
                            #[cfg(test)]
                            if let Some(hook) = &store.hook {
                                hook(Stage::BeforeWork)?;
                            }
                            if header.op == 1 {
                                store
                                    .put(&header.capability, header.request, header.object, &bytes)
                                    .map(|r| (r, Vec::new()))
                            } else {
                                store.get(&header.capability, header.object)
                            }
                        })();
                        let success = result.is_ok();
                        let raw = protocol::response(op, &query, result);
                        if write_deadline(&mut stream, &raw, deadline, &metrics).is_ok() && success
                        {
                            #[cfg(test)]
                            if let Some(hook) = &store.hook {
                                let _ = hook(Stage::AfterAck);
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
        fs::remove_file(&self.socket).map_err(|_| Error::StorageUnavailable)?;
        if failed {
            Err(Error::StorageUnavailable)
        } else {
            Ok(())
        }
    }
}
