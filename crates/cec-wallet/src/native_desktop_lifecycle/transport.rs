//! One monotonic native-event channel across the source-denied sandbox.
//!
//! Only the trusted immutable launcher may select the pipe identity. The reader
//! never accepts a path, caller-selected helper, socket service, or secret. Pipe
//! type/ownership alone does not authenticate an arbitrary creator: the exact
//! inherited endpoint and expected identity belong to the reviewed launch role.
use super::*;
use std::{
    io,
    os::fd::{AsRawFd, FromRawFd, OwnedFd},
    sync::Mutex,
    time::{Duration, Instant},
};

const READY: u8 = 0xa1;
const PIPEFS_MAGIC: libc::c_long = 0x50495045;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifecyclePipeIdentity {
    pub dev: u64,
    pub ino: u64,
    pub uid: u32,
}
fn validate(fd: &OwnedFd, expected: LifecyclePipeIdentity, access: i32) -> Result<()> {
    let mut stat: libc::stat = unsafe { std::mem::zeroed() };
    let mut filesystem: libc::statfs = unsafe { std::mem::zeroed() };
    let raw = fd.as_raw_fd();
    let flags = unsafe { libc::fcntl(raw, libc::F_GETFL) };
    if flags < 0
        || flags & libc::O_ACCMODE != access
        || unsafe { libc::fstat(raw, &mut stat) } != 0
        || unsafe { libc::fstatfs(raw, &mut filesystem) } != 0
        || filesystem.f_type != PIPEFS_MAGIC
        || stat.st_mode & libc::S_IFMT != libc::S_IFIFO
        || stat.st_uid != unsafe { libc::geteuid() }
        || expected
            != (LifecyclePipeIdentity {
                dev: stat.st_dev,
                ino: stat.st_ino,
                uid: stat.st_uid,
            })
        || unsafe { libc::fcntl(raw, libc::F_SETFD, libc::FD_CLOEXEC) } < 0
        || unsafe { libc::fcntl(raw, libc::F_SETFL, flags | libc::O_NONBLOCK) } < 0
    {
        return Err(WalletError::Permissions);
    }
    Ok(())
}

/// Exclusive write capability. Revocation closes it; EOF cannot be undone by a
/// wake signal or stale completion. No write is performed on the OS callback.
pub(super) struct PipeSink(Mutex<Option<OwnedFd>>);
impl PipeSink {
    fn new(writer: OwnedFd) -> Self {
        Self(Mutex::new(Some(writer)))
    }
    pub(super) fn revoke(&self) {
        if let Ok(mut writer) = self.0.lock() {
            writer.take();
        }
    }
    fn ready(&self) -> Result<()> {
        let writer = self.0.lock().map_err(|_| WalletError::RecoveryGuarded)?;
        let writer = writer.as_ref().ok_or(WalletError::RecoveryGuarded)?;
        write_ready(writer)
    }
    fn reader_closed(&self) -> bool {
        let Ok(writer) = self.0.lock() else {
            return true;
        };
        let Some(writer) = writer.as_ref() else {
            return true;
        };
        let mut fd = libc::pollfd {
            fd: writer.as_raw_fd(),
            events: 0,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut fd, 1, 0) };
        n < 0 || fd.revents & (libc::POLLERR | libc::POLLHUP | libc::POLLNVAL) != 0
    }
}
fn write_ready(writer: &OwnedFd) -> Result<()> {
    // Block SIGPIPE on only this thread and consume only a newly generated
    // signal on EPIPE, preserving the caller's mask and pending signals.
    let mut blocked: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut previous: libc::sigset_t = unsafe { std::mem::zeroed() };
    let mut pending: libc::sigset_t = unsafe { std::mem::zeroed() };
    unsafe {
        libc::sigemptyset(&mut blocked);
        libc::sigaddset(&mut blocked, libc::SIGPIPE);
    }
    if unsafe { libc::pthread_sigmask(libc::SIG_BLOCK, &blocked, &mut previous) } != 0 {
        return Err(WalletError::Io);
    }
    let pending_ok = unsafe { libc::sigpending(&mut pending) } == 0;
    let had_pending = pending_ok && unsafe { libc::sigismember(&pending, libc::SIGPIPE) } == 1;
    let n = if pending_ok {
        unsafe { libc::write(writer.as_raw_fd(), (&READY as *const u8).cast(), 1) }
    } else {
        -1
    };
    let error = io::Error::last_os_error().raw_os_error();
    if n < 0 && error == Some(libc::EPIPE) && !had_pending {
        let zero = libc::timespec {
            tv_sec: 0,
            tv_nsec: 0,
        };
        unsafe {
            libc::sigtimedwait(&blocked, std::ptr::null_mut(), &zero);
        }
    }
    let restored =
        unsafe { libc::pthread_sigmask(libc::SIG_SETMASK, &previous, std::ptr::null_mut()) } == 0;
    if n != 1 || !restored {
        return Err(WalletError::Io);
    }
    Ok(())
}

struct Shared {
    revoked: AtomicBool,
    sinks: Mutex<Vec<Sink>>,
}
impl Shared {
    fn revoke(&self) {
        self.revoked.store(true, Ordering::Release);
        if let Ok(sinks) = self.sinks.lock() {
            for sink in sinks.iter() {
                sink.revoke(LifecycleEvent::Restart);
            }
        }
    }
    fn bind(&self, sink: Sink) -> Result<()> {
        let mut sinks = self
            .sinks
            .lock()
            .map_err(|_| WalletError::RecoveryGuarded)?;
        if self.revoked.load(Ordering::Acquire) || sinks.len() >= 32 {
            sink.revoke(LifecycleEvent::Restart);
            return Err(WalletError::RecoveryGuarded);
        }
        sinks.push(sink);
        Ok(())
    }
}

/// Native reader of the exact inherited anonymous pipe from the reviewed
/// launcher. Standard input is the bwrap-preserved transport descriptor; callers
/// immediately duplicate it with CLOEXEC and pass the OwnedFd here. PIN input
/// uses the separately selected terminal, never this protocol channel.
pub struct InheritedDesktopLifecycle {
    state: Arc<Shared>,
    stop: Arc<AtomicBool>,
    thread: Option<std::thread::JoinHandle<()>>,
}
impl InheritedDesktopLifecycle {
    pub fn from_inherited_fd(reader: OwnedFd, expected: LifecyclePipeIdentity) -> Result<Self> {
        validate(&reader, expected, libc::O_RDONLY)?;
        let state = Arc::new(Shared {
            revoked: AtomicBool::new(false),
            sinks: Mutex::new(Vec::new()),
        });
        let stop = Arc::new(AtomicBool::new(false));
        let (ready_tx, ready_rx) = std::sync::mpsc::sync_channel(1);
        let (worker_state, worker_stop) = (state.clone(), stop.clone());
        let thread = std::thread::Builder::new()
            .name("cec-inherited-events".into())
            .spawn(move || {
                let ready = read_channel(&reader, &worker_state, &worker_stop, ready_tx.clone());
                worker_state.revoke();
                if ready.is_err() {
                    let _ = ready_tx.try_send(Err(WalletError::RecoveryGuarded));
                }
            })
            .map_err(|_| WalletError::Io)?;
        let adapter = Self {
            state,
            stop,
            thread: Some(thread),
        };
        match ready_rx.recv_timeout(Duration::from_secs(5)) {
            Ok(Ok(())) if !adapter.revoked() => Ok(adapter),
            _ => Err(WalletError::RecoveryGuarded),
        }
    }
    pub fn revoked(&self) -> bool {
        self.state.revoked.load(Ordering::Acquire)
    }
    pub fn bind_opening(&self, lifecycle: OpeningLifecycle) -> Result<()> {
        self.state.bind(Sink::Opening(lifecycle))
    }
    pub fn bind_session(&self, lifecycle: NativeLifecycle) -> Result<()> {
        self.state.bind(Sink::Session(lifecycle))
    }
    pub fn bind_catalog(&self, lifecycle: crate::native_catalog::CatalogLifecycle) -> Result<()> {
        self.state.bind(Sink::Catalog(lifecycle))
    }
    pub fn bind_restore(&self, lifecycle: RestoreLifecycle) -> Result<()> {
        self.state.bind(Sink::Restore(lifecycle))
    }
    pub fn bind_setup(&self, lifecycle: SetupLifecycle) -> Result<()> {
        self.state.bind(Sink::Setup(lifecycle))
    }
    pub(crate) fn bind_authority(&self, authority: Arc<InteractiveAuthority>) -> Result<()> {
        self.state.bind(Sink::Authority(authority))
    }
    /// Independent child channel, never a duplicate competing read endpoint.
    /// Its exclusive writer remains in this monitor and closes on revocation or
    /// parent loss. Pass its read end as the owned child's standard input and
    /// bind the returned identity in the child's independently trusted launch.
    pub fn forward_child(&self) -> Result<(OwnedFd, LifecyclePipeIdentity)> {
        let mut fds = [-1; 2];
        if unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) } != 0 {
            return Err(WalletError::Io);
        }
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        if unsafe { libc::fstat(reader.as_raw_fd(), &mut stat) } != 0 {
            return Err(WalletError::Io);
        }
        let expected = LifecyclePipeIdentity {
            dev: stat.st_dev,
            ino: stat.st_ino,
            uid: stat.st_uid,
        };
        validate(&reader, expected, libc::O_RDONLY)?;
        validate(&writer, expected, libc::O_WRONLY)?;
        let pipe = Arc::new(PipeSink::new(writer));
        self.state.bind(Sink::Pipe(pipe.clone()))?;
        pipe.ready()?;
        Ok((reader, expected))
    }
}
impl Drop for InheritedDesktopLifecycle {
    fn drop(&mut self) {
        self.state.revoke();
        self.stop.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}
fn read_channel(
    reader: &OwnedFd,
    state: &Shared,
    stop: &AtomicBool,
    ready: std::sync::mpsc::SyncSender<Result<()>>,
) -> Result<()> {
    let mut announced = false;
    while !stop.load(Ordering::Acquire) {
        let mut fd = libc::pollfd {
            fd: reader.as_raw_fd(),
            events: libc::POLLIN,
            revents: 0,
        };
        let n = unsafe { libc::poll(&mut fd, 1, 100) };
        if n < 0 {
            if io::Error::last_os_error().raw_os_error() == Some(libc::EINTR) {
                continue;
            }
            return Err(WalletError::Io);
        }
        if n == 0 {
            continue;
        }
        if fd.revents & (libc::POLLERR | libc::POLLNVAL) != 0 {
            return Err(WalletError::Io);
        }
        let mut bytes = [0u8; 2];
        let n = unsafe { libc::read(reader.as_raw_fd(), bytes.as_mut_ptr().cast(), bytes.len()) };
        if n < 0 && io::Error::last_os_error().raw_os_error() == Some(libc::EAGAIN) {
            continue;
        }
        if !announced && n == 1 && bytes[0] == READY && fd.revents & libc::POLLHUP == 0 {
            ready.send(Ok(())).map_err(|_| WalletError::Io)?;
            announced = true;
        } else {
            // EOF, loss before readiness, duplicate READY or any other byte is
            // terminal. There is deliberately no resume/unlock opcode.
            return Err(WalletError::RecoveryGuarded);
        }
    }
    Ok(())
}

/// Same immutable native executable's bounded relay entry point. Its exclusive
/// write endpoint is inherited as FD0, with exact identity supplied by the
/// reviewed launcher; stdout/stderr remain ordinary private diagnostics.
pub fn serve_native_lifecycle_relay(
    writer: OwnedFd,
    expected: LifecyclePipeIdentity,
    budget: Duration,
) -> Result<()> {
    if budget.is_zero() || budget > Duration::from_secs(3600) {
        return Err(WalletError::Limit);
    }
    validate(&writer, expected, libc::O_WRONLY)?;
    let pipe = Arc::new(PipeSink::new(writer));
    let native = NativeDesktopLifecycle::start(Sink::Pipe(pipe.clone()))?;
    pipe.ready()?;
    let deadline = Instant::now() + budget;
    while !native.revoked() && !pipe.reader_closed() {
        if Instant::now() >= deadline {
            pipe.revoke();
            return Err(WalletError::Limit);
        }
        std::thread::sleep(Duration::from_millis(20));
    }
    // Drop revokes before joining the native event monitor.
    drop(native);
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn pair() -> (OwnedFd, OwnedFd, LifecyclePipeIdentity) {
        let mut fds = [-1; 2];
        assert_eq!(
            unsafe { libc::pipe2(fds.as_mut_ptr(), libc::O_CLOEXEC | libc::O_NONBLOCK) },
            0
        );
        let reader = unsafe { OwnedFd::from_raw_fd(fds[0]) };
        let writer = unsafe { OwnedFd::from_raw_fd(fds[1]) };
        let mut stat: libc::stat = unsafe { std::mem::zeroed() };
        assert_eq!(unsafe { libc::fstat(reader.as_raw_fd(), &mut stat) }, 0);
        (
            reader,
            writer,
            LifecyclePipeIdentity {
                dev: stat.st_dev,
                ino: stat.st_ino,
                uid: stat.st_uid,
            },
        )
    }
    #[test]
    fn pipe_identity_and_access_are_bound() {
        let (reader, writer, identity) = pair();
        assert!(validate(&reader, identity, libc::O_RDONLY).is_ok());
        assert!(validate(&writer, identity, libc::O_RDONLY).is_err());
        assert!(
            validate(
                &reader,
                LifecyclePipeIdentity {
                    ino: identity.ino + 1,
                    ..identity
                },
                libc::O_RDONLY
            )
            .is_err()
        );
    }
    #[test]
    fn eof_revokes_bound_authority_and_forwarded_child() {
        let (reader, writer, identity) = pair();
        write_ready(&writer).unwrap();
        let parent = InheritedDesktopLifecycle::from_inherited_fd(reader, identity).unwrap();
        let authority = InteractiveAuthority::new([0x51; 32], true, [0x52; 32]).unwrap();
        parent.bind_authority(authority.clone()).unwrap();
        let stamp = authority.authentication_stamp().unwrap();
        let session = authority.open_session_if(&stamp).unwrap();
        let (child_fd, child_identity) = parent.forward_child().unwrap();
        let child = InheritedDesktopLifecycle::from_inherited_fd(child_fd, child_identity).unwrap();
        drop(writer);
        let deadline = Instant::now() + Duration::from_secs(2);
        while (!parent.revoked() || !child.revoked()) && Instant::now() < deadline {
            std::thread::yield_now();
        }
        assert!(parent.revoked());
        assert!(child.revoked());
        assert!(authority.check_session(&session).is_err());
        assert!(parent.bind_authority(authority).is_err());
    }
    #[test]
    fn unknown_or_duplicate_readiness_is_terminal() {
        for bytes in [&[0xa2u8][..], &[READY, READY][..]] {
            let (reader, writer, identity) = pair();
            assert_eq!(
                unsafe { libc::write(writer.as_raw_fd(), bytes.as_ptr().cast(), bytes.len()) },
                bytes.len() as isize
            );
            assert!(InheritedDesktopLifecycle::from_inherited_fd(reader, identity).is_err());
        }
    }
}
