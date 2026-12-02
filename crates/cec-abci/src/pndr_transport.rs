//! Bounded owner-only IPC to the source-bound separate-graph coordinator.
//! All returned data is still untrusted until Authority verifies both domains.
use crate::pndr_publication::{Error, Floor, Observation, Publication, Result, Transport};
use cec_core::pndr_publication::{Capacity, Id, NativeBinding};
use std::{
    cell::Cell,
    fs,
    io::{Read, Write},
    marker::PhantomData,
    os::unix::{
        fs::{FileTypeExt, MetadataExt},
        net::UnixStream,
    },
    path::{Path, PathBuf},
    rc::Rc,
    time::{Duration, Instant},
};
const REQUEST: &[u8] = b"PNDR-NATIVE-COORD-v1\n";
const RESPONSE: &[u8] = b"PNDR-NATIVE-COORD-RESULT-v1\n";
const MAX_RESPONSE: usize = 65536;
const MAX_REQUEST: usize = 64 * 1024 * 1024 + 32768;
thread_local! {
    static REQUEST_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
    static IN_PROCESS: std::cell::RefCell<Option<std::sync::Arc<InProcessEndpoint>>> = const { std::cell::RefCell::new(None) };
}

/// Untrusted coordinator bytes, exactly like the IPC response body. This seam
/// supplies no checked authority: enrollment, archives, observations and every
/// publication/ESCAPE signature are still verified by their maintained owners.
pub trait InProcessExchange: Send + Sync {
    fn exchange(&self, operation: u8, body: &[u8], maximum: usize) -> Result<Vec<u8>>;
}
struct InProcessEndpoint {
    scope: cec_core::pndr_in_process::ComponentScope,
    exchange: std::sync::Arc<dyn InProcessExchange>,
}
impl InProcessEndpoint {
    fn check(&self) -> Result<()> {
        self.scope.check_current().map_err(|_| Error::Permissions)?;
        let root = self.scope.root().join("p");
        let read = |name: &str| {
            self.scope
                .read(&root.join(name), 16384)
                .map_err(|_| Error::Permissions)
        };
        let enrollment = read("enrollment")?;
        let kit = read("original-recovery-kit")?;
        let a = read("sa/config")?;
        let b = read("sb/config")?;
        cec_core::pndr_s28_grant::verify_local_archive_authority(
            &self.scope.original(),
            &enrollment,
            &kit,
            [&a, &b],
            Capacity::DposI5LocalV1.identity(),
        )
        .map_err(|_| Error::Guarded)?;
        Ok(())
    }
    fn request(
        &self,
        operation: u8,
        body: &[u8],
        maximum: usize,
        deadline: Instant,
    ) -> Result<Vec<u8>> {
        if body.len() > MAX_REQUEST || Instant::now() >= deadline {
            return Err(Error::Unavailable);
        }
        self.check()?;
        let response = self.exchange.exchange(operation, body, maximum)?;
        // No redispatch on a large response or an expired observation. A write
        // may already be durable; its original identity remains uncertain.
        if response.len() > maximum || Instant::now() >= deadline {
            return Err(Error::UnknownDecision);
        }
        self.check()?;
        Ok(response)
    }
}

/// Lexical routing for existing wallet callers. Only this exact endpoint is
/// routed in-process; unrelated endpoints cannot fall through to a socket.
/// The returned guard is thread-affine and changes no enrollment or authority.
pub struct InProcessScope {
    previous: Option<std::sync::Arc<InProcessEndpoint>>,
    _thread: PhantomData<Rc<()>>,
}
impl Drop for InProcessScope {
    fn drop(&mut self) {
        IN_PROCESS.with(|slot| *slot.borrow_mut() = self.previous.take());
    }
}
pub fn in_process_scope(
    scope: cec_core::pndr_in_process::ComponentScope,
    exchange: std::sync::Arc<dyn InProcessExchange>,
) -> Result<InProcessScope> {
    let endpoint = std::sync::Arc::new(InProcessEndpoint { scope, exchange });
    endpoint.check()?;
    let previous = IN_PROCESS.with(|slot| slot.borrow_mut().replace(endpoint));
    Ok(InProcessScope {
        previous,
        _thread: PhantomData,
    })
}
fn selected_in_process(
    endpoint: &Path,
    capacity: Capacity,
) -> Result<Option<std::sync::Arc<InProcessEndpoint>>> {
    IN_PROCESS.with(|slot| {
        let value = slot.borrow().clone();
        if let Some(selected) = &value {
            if capacity != Capacity::DposI5LocalV1
                || endpoint != selected.scope.root().join("p/c.sock")
            {
                return Err(Error::Permissions);
            }
            selected.check()?;
        }
        Ok(value)
    })
}
pub fn in_process_request(
    endpoint: &Path,
    operation: u8,
    body: &[u8],
    capacity: Capacity,
    maximum: usize,
    timeout: Duration,
) -> Option<Result<Vec<u8>>> {
    match selected_in_process(endpoint, capacity) {
        Ok(None) => None,
        Err(error) => Some(Err(error)),
        Ok(Some(selected)) => {
            let deadline = Instant::now() + timeout;
            let deadline =
                current_request_deadline().map_or(deadline, |parent| parent.min(deadline));
            Some(selected.request(operation, body, maximum, deadline))
        }
    }
}

/// A lexical, thread-local parent deadline. Nested scopes can only shorten it.
/// Keep the guard on the requesting thread and drop nested guards in order.
#[must_use]
pub struct RequestDeadlineScope {
    previous: Option<Instant>,
    _thread: PhantomData<Rc<()>>,
}
impl Drop for RequestDeadlineScope {
    fn drop(&mut self) {
        REQUEST_DEADLINE.with(|value| value.set(self.previous));
    }
}
pub fn request_deadline_scope(deadline: Instant) -> RequestDeadlineScope {
    let previous = REQUEST_DEADLINE.with(|value| {
        let previous = value.get();
        value.set(Some(
            previous.map_or(deadline, |parent| parent.min(deadline)),
        ));
        previous
    });
    RequestDeadlineScope {
        previous,
        _thread: PhantomData,
    }
}
pub fn current_request_deadline() -> Option<Instant> {
    REQUEST_DEADLINE.with(Cell::get)
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

fn s28_request_budget(op: u8) -> Duration {
    // Publication and ESCAPE's fresh complete coverage check have the same
    // finite reply allowance. Current reads and ESCAPE may use a shorter
    // explicit parent; other operations still require their full allowance.
    // This extends no parent, service lifetime or financial validity.
    Duration::from_secs(if matches!(op, 3 | 17) { 600 } else { 120 })
}

fn admitted_deadline(budget: Duration) -> Result<Instant> {
    let deadline = Instant::now()
        .checked_add(budget)
        .ok_or(Error::Unavailable)?;
    // Refuse before dispatch if the complete allowed handler/reply cannot fit.
    // A caller must not trim a legitimate server reply to its remaining budget.
    if current_request_deadline().is_some_and(|parent| deadline > parent) {
        return Err(Error::Unavailable);
    }
    Ok(deadline)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum DeadlineMode {
    Legacy,
    CheckedPublication,
    CheckedHistoryPublication,
}

#[cfg(test)]
fn admitted_s28_deadline(op: u8) -> Result<Instant> {
    admitted_s28_deadline_mode(op, DeadlineMode::Legacy)
}
fn admitted_s28_deadline_mode(op: u8, mode: DeadlineMode) -> Result<Instant> {
    let budget = s28_request_budget(op);
    let admitted = match (op, current_request_deadline()) {
        // The allowance is an upper bound, not a minimum observation/ESCAPE
        // validity period. Current reads still require their complete reply.
        // Keep the exact parent as the whole-exchange deadline when shorter;
        // unavailable reads grant nothing; a lost ESCAPE reply stays unknown.
        (1 | 2 | 17, Some(parent)) => Instant::now()
            .checked_add(budget)
            .map(|deadline| deadline.min(parent))
            .filter(|deadline| *deadline > Instant::now())
            .ok_or(Error::Unavailable),
        (3, Some(parent)) if mode == DeadlineMode::CheckedPublication => Instant::now()
            .checked_add(budget)
            .map(|deadline| deadline.min(parent))
            .filter(|deadline| *deadline > Instant::now())
            .ok_or(Error::Unavailable),
        _ => admitted_deadline(budget),
    };
    admitted.inspect_err(|_| {
        let parent_remaining = current_request_deadline().map_or_else(
            || "none".to_owned(),
            |parent| parent.saturating_duration_since(Instant::now()).as_millis().to_string(),
        );
        let _ = writeln!(
            std::io::stderr().lock(),
            "PNDR_NATIVE_TRANSPORT_REFUSAL op={op} phase=ADMISSION budget_ms={} parent_remaining_ms={parent_remaining} dispatched=false",
            budget.as_millis(),
        );
    })
}

fn read_exact_before(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        stream.set_read_timeout(Some(remaining(deadline)?))?;
        match stream.read(bytes) {
            Ok(0) => return Err(std::io::ErrorKind::UnexpectedEof.into()),
            Ok(count) => {
                #[cfg(any(
                    feature = "local-fault-tests",
                    feature = "pndr-local-network-candidate"
                ))]
                crate::pndr_call_metrics::coordinator_read(count);
                bytes = &mut bytes[count..];
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}
fn write_all_before(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<()> {
    while !bytes.is_empty() {
        match write_owner_before(stream, bytes, deadline) {
            Ok(0) => return Err(std::io::ErrorKind::WriteZero.into()),
            Ok(count) => {
                #[cfg(any(
                    feature = "local-fault-tests",
                    feature = "pndr-local-network-candidate"
                ))]
                crate::pndr_call_metrics::coordinator_written(count);
                bytes = &bytes[count..];
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
            Err(error) => return Err(error),
        }
    }
    Ok(())
}

/// Write an unsent prefix on the existing owner IPC connection. A blocking
/// `write` may keep making progress beyond SO_SNDTIMEO; use a nonblocking send
/// and charge every readiness wait to the original deadline instead. This does
/// not reconnect or replay any application bytes.
#[cfg(target_os = "linux")]
pub fn write_owner_before(
    stream: &UnixStream,
    bytes: &[u8],
    deadline: Instant,
) -> std::io::Result<usize> {
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }
    unsafe extern "C" {
        fn send(fd: i32, buffer: *const u8, length: usize, flags: i32) -> isize;
        fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
    }
    if bytes.is_empty() {
        return Ok(0);
    }
    loop {
        remaining(deadline)?;
        // SAFETY: the slice is readable for its length and the stream owns fd.
        // Linux MSG_DONTWAIT | MSG_NOSIGNAL changes this call, not fd state.
        let count = unsafe {
            send(
                stream.as_raw_fd(),
                bytes.as_ptr(),
                bytes.len(),
                0x40 | 0x4000,
            )
        };
        if count >= 0 {
            return Ok(count as usize);
        }
        let error = std::io::Error::last_os_error();
        match error.kind() {
            std::io::ErrorKind::Interrupted => continue,
            std::io::ErrorKind::WouldBlock => (),
            _ => return Err(error),
        }
        let left = remaining(deadline)?;
        let millis = left
            .as_millis()
            .saturating_add(u128::from(left.subsec_nanos() % 1_000_000 != 0));
        let mut fd = PollFd {
            fd: stream.as_raw_fd(),
            events: 4,
            revents: 0,
        };
        // SAFETY: one initialized pollfd; bounded nonnegative millisecond wait.
        let ready = unsafe { poll(&mut fd, 1, millis.min(i32::MAX as u128) as i32) };
        if ready < 0 {
            let error = std::io::Error::last_os_error();
            if error.kind() != std::io::ErrorKind::Interrupted {
                return Err(error);
            }
        }
        // Recheck time before send, including poll timeout, EINTR and HUP/ERR.
    }
}
#[cfg(not(target_os = "linux"))]
pub fn write_owner_before(_: &UnixStream, _: &[u8], _: Instant) -> std::io::Result<usize> {
    Err(std::io::ErrorKind::Unsupported.into())
}

// For the selected owner-local IPC only, a full Unix backlog must fail before
// dispatch instead of blocking in connect. No pending connection is retried.
#[cfg(target_os = "linux")]
fn connect_selected(endpoint: &Path) -> Result<UnixStream> {
    use std::os::{
        fd::{FromRawFd, OwnedFd},
        unix::ffi::OsStrExt,
    };
    #[repr(C)]
    struct Address {
        family: u16,
        path: [u8; 108],
    }
    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        #[link_name = "connect"]
        fn connect_socket(fd: i32, address: *const Address, length: u32) -> i32;
    }
    let (selected, before) = checked_endpoint(endpoint)?;
    selected.check_current().map_err(|_| Error::Permissions)?;
    let bytes = selected.kernel_path().as_os_str().as_bytes();
    // SAFETY: AF_UNIX, SOCK_STREAM, SOCK_NONBLOCK and SOCK_CLOEXEC on Linux.
    let raw = unsafe { socket(1, 1 | 0o4000 | 0o2000000, 0) };
    if raw < 0 {
        return Err(Error::Unavailable);
    }
    // SAFETY: the newly created descriptor is adopted exactly once.
    let owned = unsafe { OwnedFd::from_raw_fd(raw) };
    let mut address = Address {
        family: 1,
        path: [0; 108],
    };
    address.path[..bytes.len()].copy_from_slice(bytes);
    // SAFETY: initialized sockaddr_un contains the path and terminating NUL.
    if unsafe { connect_socket(raw, &address, (2 + bytes.len() + 1) as u32) } != 0 {
        return Err(Error::Unavailable);
    }
    let stream = UnixStream::from(owned);
    selected.check_current().map_err(|_| Error::Permissions)?;
    let (_, after) = checked_endpoint(endpoint)?;
    check_endpoint_identity(&before, &after)?;
    check_owner_peer(&stream, before.uid())?;
    stream.set_nonblocking(false).map_err(|_| Error::Io)?;
    selected.check_current().map_err(|_| Error::Permissions)?;
    Ok(stream)
}
#[cfg(not(target_os = "linux"))]
fn connect_selected(_: &Path) -> Result<UnixStream> {
    Err(Error::Unavailable)
}
#[cfg(target_os = "linux")]
#[repr(C)]
struct OwnerPeerCredentials {
    pid: i32,
    uid: u32,
    gid: u32,
}
#[cfg(target_os = "linux")]
fn owner_peer_credentials(stream: &UnixStream) -> Result<OwnerPeerCredentials> {
    use std::os::fd::AsRawFd;
    unsafe extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *mut core::ffi::c_void,
            length: *mut u32,
        ) -> i32;
    }
    let mut credentials = OwnerPeerCredentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<OwnerPeerCredentials>() as u32;
    // Linux SOL_SOCKET/SO_PEERCRED. All pointers name live correctly sized data.
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            (&mut credentials as *mut OwnerPeerCredentials).cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<OwnerPeerCredentials>()
    {
        return Err(Error::Permissions);
    }
    Ok(credentials)
}
#[cfg(target_os = "linux")]
fn owner_peer_credentials_allowed(owner: u32, pid: i32, uid: u32) -> bool {
    // Preserve current main's namespace-aware transport admission. Linux may
    // report PID zero for a peer in an ancestor PID namespace; the mapped UID,
    // private parent/socket and pinned inode checks establish local ownership.
    // Provider signatures and current writer checks still own protocol authority.
    uid == owner && pid >= 0
}
#[cfg(target_os = "linux")]
fn check_owner_peer(stream: &UnixStream, owner: u32) -> Result<()> {
    let credentials = owner_peer_credentials(stream)?;
    if owner_peer_credentials_allowed(owner, credentials.pid, credentials.uid) {
        Ok(())
    } else {
        Err(Error::Permissions)
    }
}
/// Connect to an explicitly selected owner-local socket without waiting for a
/// full backlog. Validates the same owner/path permissions as UnixTransport.
/// Success grants no application identity, delivery, or retry authority.
pub fn connect_owner_nonblocking(endpoint: &Path) -> Result<UnixStream> {
    connect_selected(endpoint)
}
/// Owner startup selects the reviewed archive codec together with the pinned
/// coordinator/owner worker. A candidate cannot select or widen these bounds.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ArchiveCodec {
    S28LocalV1,
    DposI5LocalV1,
}
impl ArchiveCodec {
    /// Exact plaintext ceiling of the explicitly selected owner codec.
    pub fn raw_archive_limit(self) -> u64 {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => {
                cec_core::pndr_publication::S28Local::RAW_ARCHIVE_BYTES
            }
        }
    }
    /// Conservative sealed-stream bound used by complete workflow admission.
    /// Actual owner sealing independently enforces this same selected limit.
    pub fn sealed_stream_limit(self) -> u64 {
        match self {
            Self::S28LocalV1 | Self::DposI5LocalV1 => {
                cec_core::pndr_publication::S28Local::SEALED_ARCHIVE_BYTES
            }
        }
    }
    fn check_archive_admission(self, archive_length: u64, descriptor_length: usize) -> Result<()> {
        // The owner independently enforces the selected sealed-stream bound.
        // This check grants no storage, funding or financial admission authority.
        if archive_length == 0
            || archive_length > self.raw_archive_limit()
            || descriptor_length == 0
            || descriptor_length > 4096
        {
            return Err(Error::Guarded);
        }
        Ok(())
    }
}
pub struct UnixTransport {
    endpoint: PathBuf,
    capacity: Capacity,
    archive_codec: ArchiveCodec,
    deadline_mode: DeadlineMode,
    in_process: Option<std::sync::Arc<InProcessEndpoint>>,
    receiver_evidence: Option<(
        std::sync::Arc<[u8]>,
        cec_core::pndr_s28_grant::ReceiverEndpointExpectations,
    )>,
    operational_evidence: Option<cec_core::pndr_s28_grant::ReceiverEndpointExpectations>,
}
impl UnixTransport {
    pub fn new_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
    ) -> Result<Self> {
        let in_process = selected_in_process(endpoint, capacity)?;
        if in_process.is_none() {
            validate_endpoint(endpoint)?;
        }
        let expected_local = match archive_codec {
            ArchiveCodec::S28LocalV1 => Capacity::S28LocalV1,
            ArchiveCodec::DposI5LocalV1 => Capacity::DposI5LocalV1,
        };
        if expected_local != capacity {
            return Err(Error::Guarded);
        }
        if in_process.is_none() {
            cec_core::pndr_s28_grant::verify_local_endpoint_files(endpoint, capacity.identity())
                .map_err(|_| Error::Guarded)?;
        }
        Ok(Self {
            endpoint: endpoint.to_path_buf(),
            capacity,
            archive_codec,
            deadline_mode: DeadlineMode::Legacy,
            in_process,
            receiver_evidence: None,
            operational_evidence: None,
        })
    }
    /// Explicit receiver-owned static authority for the finite current DPoS
    /// route. The expectations must originate in the owning authenticated
    /// custody record. There is no source-file fallback or in-process override;
    /// current service replies and all socket checks remain mandatory.
    pub fn new_for_capacity_with_receiver_evidence(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        evidence: std::sync::Arc<[u8]>,
        expectations: cec_core::pndr_s28_grant::ReceiverEndpointExpectations,
    ) -> Result<Self> {
        if capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
            || !(endpoint.as_os_str()
                == Path::new(cec_core::pndr_wallet_gui_s11_binding::RUN_ROOT)
                    .join("p/c.sock")
                    .as_os_str()
                || endpoint.as_os_str()
                    == Path::new(cec_core::pndr_wallet_gui_s25_binding::COORDINATOR).as_os_str()
                || cec_core::pndr_s28_grant::WALLET_W06_W10_S09_R2_ROUTES
                    .iter()
                    .any(|route| endpoint == Path::new(route.root).join("p/c.sock")))
        {
            return Err(Error::Guarded);
        }
        validate_endpoint(endpoint)?;
        cec_core::pndr_s28_grant::verify_dpos_receiver_endpoint_evidence(&evidence, &expectations)
            .map_err(|_| Error::Guarded)?;
        Ok(Self {
            endpoint: endpoint.to_path_buf(),
            capacity,
            archive_codec,
            deadline_mode: DeadlineMode::Legacy,
            in_process: None,
            receiver_evidence: Some((evidence, expectations)),
            operational_evidence: None,
        })
    }

    /// Select the admitted q endpoint from fully authenticated original
    /// evidence. Retain only its public file digest in the transport. The
    /// provider's current authorization and signed reply checks are unchanged.
    pub fn new_operational_receiver_endpoint(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        evidence: &[u8],
        expectations: cec_core::pndr_s28_grant::ReceiverEndpointExpectations,
    ) -> Result<Self> {
        use cec_core::pndr_wallet_installed_binding as installed;
        if capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
            || endpoint.as_os_str() != Path::new(installed::RUN_ROOT).join("q/c.sock").as_os_str()
        {
            return Err(Error::Guarded);
        }
        cec_core::pndr_s28_grant::verify_dpos_receiver_endpoint_evidence(evidence, &expectations)
            .map_err(|_| Error::Guarded)?;
        let transport = Self {
            endpoint: endpoint.to_path_buf(), capacity, archive_codec,
            deadline_mode: DeadlineMode::Legacy, in_process: None,
            receiver_evidence: None, operational_evidence: Some(expectations),
        };
        transport.check_static_authority()?;
        Ok(transport)
    }

    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn with_operational_receiver_deadline(
        mut self,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        use cec_core::pndr_wallet_installed_binding as installed;
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let permit = descriptor.local_pndr_authorization().ok_or(Error::Guarded)?;
        let selected = self.operational_evidence.as_ref().ok_or(Error::Guarded)?;
        let binding = installed::verify_manifest(permit.manifest()).map_err(|_| Error::Guarded)?;
        let context = ledger.context();
        if !descriptor.dpos_s06_local() || !descriptor.network_admission_allowed()
            || binding.capacity != self.capacity.identity()
            || self.endpoint.as_os_str() != binding.owners[1].endpoint_root.join("c.sock").as_os_str()
            || selected.original[..32] != context.network
            || selected.original[32..64] != context.config
            || selected.original[64..96] != context.profile
            || selected.original[96..128] != ledger.genesis_hash()
        {
            return Err(Error::Guarded);
        }
        self.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(self)
    }
    /// The signed S11 receiver route can use its remaining native deadline
    /// for exact history publication. The transport's upper bound and all
    /// existing writer, archive and provider verification still apply.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn with_gui_s11_recovery_deadline(
        mut self,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        use cec_core::pndr_wallet_gui_s11_binding as s11;
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let permit = descriptor.local_pndr_authorization().ok_or(Error::Guarded)?;
        let (_, selected) = self.receiver_evidence.as_ref().ok_or(Error::Guarded)?;
        let original = &selected.original;
        let context = ledger.context();
        if !descriptor.dpos_s06_local()
            || !descriptor.network_admission_allowed()
            || permit.manifest()["schema_version"] != s11::AUTHORIZATION_SCHEMA
            || original[..32] != context.network
            || original[32..64] != context.config
            || original[64..96] != context.profile
            || original[96..128] != ledger.genesis_hash()
        {
            return Err(Error::Guarded);
        }
        let binding = s11::verify(&permit.manifest()["pndr_binding"]).map_err(|_| Error::Guarded)?;
        if binding.capacity != self.capacity.identity()
            || binding.owners.len() != 1
            || self.endpoint != binding.owners[0].endpoint_root.join("c.sock")
        {
            return Err(Error::Guarded);
        }
        self.deadline_mode = DeadlineMode::CheckedHistoryPublication;
        Ok(self)
    }

    /// This exact installed recovery purpose also admits ordinary publication.
    /// Only its admitted original receiver projection can select the transport.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn with_gui_s25_recovery_deadline(
        mut self,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        use cec_core::pndr_wallet_gui_s25_binding as s25;
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let permit = descriptor.local_pndr_authorization().ok_or(Error::Guarded)?;
        let (_, selected) = self.receiver_evidence.as_ref().ok_or(Error::Guarded)?;
        let original = &selected.original;
        let context = ledger.context();
        let binding = s25::verify_manifest(permit.manifest()).map_err(|_| Error::Guarded)?;
        if !descriptor.dpos_s06_local()
            || !descriptor.network_admission_allowed()
            || self.endpoint.as_os_str() != Path::new(s25::COORDINATOR).as_os_str()
            || self.endpoint != binding.owners[1].endpoint_root.join("c.sock")
            || binding.capacity != self.capacity.identity()
            || original[..32] != context.network
            || original[32..64] != context.config
            || original[64..96] != context.profile
            || original[96..128] != ledger.genesis_hash()
        {
            return Err(Error::Guarded);
        }
        self.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(self)
    }
    fn check_static_authority(&self) -> Result<()> {
        if let Some(selected) = &self.operational_evidence {
            use sha2::{Digest, Sha256};
            use std::os::unix::fs::OpenOptionsExt;
            validate_endpoint(&self.endpoint)?;
            let parent = self.endpoint.parent().ok_or(Error::Permissions)?;
            let enrollment = parent.join("enrollment");
            let file = fs::OpenOptions::new().read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
                .open(enrollment).map_err(|_| Error::Permissions)?;
            let meta = file.metadata().map_err(|_| Error::Io)?;
            if !meta.is_file() || meta.nlink() != 1 || meta.mode() & 0o7777 != 0o600
                || meta.uid() != fs::metadata(parent).map_err(|_| Error::Io)?.uid()
                || !(1..=16_384).contains(&meta.len())
            {
                return Err(Error::Permissions);
            }
            let mut bytes = Vec::new();
            file.take(16_385).read_to_end(&mut bytes).map_err(|_| Error::Io)?;
            if <Id>::from(Sha256::digest(&bytes)) != selected.enrollment_digest {
                return Err(Error::Guarded);
            }
        } else if let Some((evidence, expectations)) = &self.receiver_evidence {
            cec_core::pndr_s28_grant::verify_dpos_receiver_endpoint_evidence(
                evidence,
                expectations,
            )
            .map_err(|_| Error::Guarded)?;
        } else {
            cec_core::pndr_s28_grant::verify_local_endpoint_files(
                &self.endpoint,
                self.capacity.identity(),
            )
            .map_err(|_| Error::Guarded)?;
        }
        Ok(())
    }
    /// B06's explicitly checked local route may spend the remaining inherited
    /// parent on publication, within the unchanged 600-second maximum. This
    /// changes only a client resource bound; it grants no financial authority.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn new_b06_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_b06_local()
            || !descriptor.network_admission_allowed()
            || capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
        {
            return Err(Error::Guarded);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Error::Guarded)?;
        if permit.manifest()["schema_version"]
            != cec_core::pndr_dpos_b06_binding::AUTHORIZATION_SCHEMA
        {
            return Err(Error::Guarded);
        }
        let binding = cec_core::pndr_dpos_b06_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| Error::Guarded)?;
        if binding.capacity != capacity.identity()
            || binding.owners.len() != 1
            || endpoint.as_os_str() != binding.owners[0].endpoint_root.join("c.sock").as_os_str()
        {
            return Err(Error::Guarded);
        }
        let mut transport =
            Self::new_for_capacity_with_archive_codec(endpoint, capacity, archive_codec)?;
        transport.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(transport)
    }
    /// B04's separate admitted owner/recipient domains share the bounded
    /// publication transport without reinterpreting any historical permit.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn new_b04_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_b04_local()
            || !descriptor.network_admission_allowed()
            || capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
        {
            return Err(Error::Guarded);
        }
        let permit = descriptor
            .local_pndr_authorization()
            .ok_or(Error::Guarded)?;
        if permit.manifest()["schema_version"]
            != cec_core::pndr_dpos_b04_binding::AUTHORIZATION_SCHEMA
        {
            return Err(Error::Guarded);
        }
        let binding = cec_core::pndr_dpos_b04_binding::verify(&permit.manifest()["pndr_binding"])
            .map_err(|_| Error::Guarded)?;
        if binding.capacity != capacity.identity()
            || !binding
                .owners
                .iter()
                .any(|owner| endpoint.as_os_str() == owner.endpoint_root.join("c.sock").as_os_str())
        {
            return Err(Error::Guarded);
        }
        let mut transport =
            Self::new_for_capacity_with_archive_codec(endpoint, capacity, archive_codec)?;
        transport.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(transport)
    }
    /// Select the same bounded publication behavior for the admitted S02
    /// payer and its exact same-pair endpoint.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn new_s02_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        genesis: &crate::genesis::ApplicationGenesis,
    ) -> Result<Self> {
        let descriptor = genesis.ledger().descriptor();
        if !descriptor.dpos_s02_candidate()
            || !descriptor.network_admission_allowed()
            || capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
        {
            return Err(Error::Guarded);
        }
        let permit = descriptor.local_pndr_authorization().ok_or(Error::Guarded)?;
        if permit.retained_live().is_none() || permit.b10_owner().is_none() {
            return Err(Error::Guarded);
        }
        let binding = cec_core::pndr_dpos_s02_binding::verify_manifest(permit.manifest())
            .map_err(|_| Error::Guarded)?;
        if binding.capacity != capacity.identity()
            || binding.owners.len() != 1
            || endpoint != binding.owners[0].endpoint_root.join("c.sock")
        {
            return Err(Error::Guarded);
        }
        let mut transport =
            Self::new_for_capacity_with_archive_codec(endpoint, capacity, archive_codec)?;
        transport.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(transport)
    }
    /// Retain the existing exact S18 entry point.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn new_gui_s18_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        genesis: &crate::genesis::ApplicationGenesis,
        owner_root: &Path,
        original: &[u8; 160],
    ) -> Result<Self> {
        use cec_core::pndr_dpos_s06_binding as s06;
        let permit = genesis.ledger().descriptor().local_pndr_authorization().ok_or(Error::Guarded)?;
        if s06::installed_payment_root(permit.manifest()) != Some(Path::new(s06::GUI_S18_R1_ROOT)) {
            return Err(Error::Guarded);
        }
        Self::new_gui_installed_for_capacity_with_archive_codec(
            endpoint, capacity, archive_codec, genesis, owner_root, original,
        )
    }

    /// Use the inherited publication deadline for an authenticated installed
    /// local owner and its exact endpoint. The checked publication owner
    /// still supplies writer and archive authority.
    #[cfg(feature = "pndr-local-network-candidate")]
    pub fn new_gui_installed_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
        genesis: &crate::genesis::ApplicationGenesis,
        owner_root: &Path,
        original: &[u8; 160],
    ) -> Result<Self> {
        use cec_core::pndr_dpos_s06_binding as s06;
        let ledger = genesis.ledger();
        let descriptor = ledger.descriptor();
        let permit = descriptor.local_pndr_authorization().ok_or(Error::Guarded)?;
        let manifest = permit.manifest();
        let raw = &manifest["pndr_binding"];
        let context = ledger.context();
        if !descriptor.dpos_s06_local()
            || !descriptor.network_admission_allowed()
            || capacity != Capacity::DposI5LocalV1
            || archive_codec != ArchiveCodec::DposI5LocalV1
            || s06::installed_payment_root(manifest).is_none()
            || original[..32] != context.network
            || original[32..64] != context.config
            || original[64..96] != context.profile
            || original[96..128] != ledger.genesis_hash()
            || original[128..] == [0; 32]
        {
            return Err(Error::Guarded);
        }
        let binding = s06::verify(raw).map_err(|_| Error::Guarded)?;
        if binding.capacity != capacity.identity()
            || !binding.owners.iter().any(|owner| {
                owner_root.as_os_str() == owner.owner_root.as_os_str()
                    && endpoint.as_os_str() == owner.endpoint_root.join("c.sock").as_os_str()
                    && matches!(
                        owner.endpoint_root.file_name().and_then(|part| part.to_str()),
                        Some("p" | "q")
                    )
            })
        {
            return Err(Error::Guarded);
        }
        let mut transport =
            Self::new_for_capacity_with_archive_codec(endpoint, capacity, archive_codec)?;
        if transport.in_process.is_some() {
            return Err(Error::Guarded);
        }
        transport.deadline_mode = DeadlineMode::CheckedPublication;
        Ok(transport)
    }
    fn request(&self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        self.request_with_mode(op, body, self.deadline_mode)
    }
    fn request_with_mode(&self, op: u8, body: &[u8], deadline_mode: DeadlineMode) -> Result<Vec<u8>> {
        if let Some(endpoint) = &self.in_process {
            let maximum = if op == 24 {
                cec_core::pndr_publication::S28Local::MAX_INVENTORY_BYTES
            } else {
                self.capacity.max_body()
            };
            return endpoint.request(
                op,
                body,
                maximum,
                admitted_s28_deadline_mode(op, deadline_mode)?,
            );
        }
        validate_endpoint(&self.endpoint)?;
        if body.len() > MAX_REQUEST {
            return Err(Error::Protocol);
        }
        self.check_static_authority()?;
        let maximum = if op == 24 {
            cec_core::pndr_publication::S28Local::MAX_INVENTORY_BYTES
        } else {
            self.capacity.max_body()
        };
        let deadline = admitted_s28_deadline_mode(op, deadline_mode)?;
        let stream = connect_owner_nonblocking(&self.endpoint).inspect_err(|error| {
            let _ = writeln!(
                std::io::stderr().lock(),
                "PNDR_NATIVE_TRANSPORT_REFUSAL op={op} phase=CONNECT error={error:?} dispatched=false",
            );
        })?;
        selected_exchange_bounded(
            stream,
            op,
            body,
            deadline,
            maximum,
            true,
            deadline_mode,
        )
    }
}
#[cfg(test)]
fn selected_exchange(
    stream: UnixStream,
    op: u8,
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>> {
    selected_exchange_bounded(
        stream,
        op,
        body,
        deadline,
        MAX_RESPONSE,
        false,
        DeadlineMode::Legacy,
    )
}
fn selected_exchange_io_failure(
    op: u8,
    phase: &'static str,
    kind: std::io::ErrorKind,
    started: Instant,
    deadline: Instant,
) {
    let now = Instant::now();
    // Only closed labels and timings: no payload, endpoint or raw error text.
    // This must remain present when cec-abci is a non-test wallet dependency.
    let _ = writeln!(
        std::io::stderr().lock(),
        "PNDR_NATIVE_TRANSPORT_IO_FAILURE op={op} phase={phase} kind={kind:?} elapsed_ms={} remaining_budget_ms={}",
        now.saturating_duration_since(started).as_millis(),
        deadline.saturating_duration_since(now).as_millis(),
    );
}
fn selected_exchange_bounded(
    mut stream: UnixStream,
    op: u8,
    body: &[u8],
    deadline: Instant,
    maximum: usize,
    diagnose_status: bool,
    deadline_mode: DeadlineMode,
) -> Result<Vec<u8>> {
    let started = Instant::now();
    // Connection/setup can consume the last of an admitted shortened parent.
    // Refuse before any request bytes; later reads stay unavailable and a lost
    // ESCAPE decision stays unknown under the existing classification below.
    if (matches!(op, 1 | 2 | 17)
        || (op == 3 && deadline_mode == DeadlineMode::CheckedPublication))
        && started >= deadline
    {
        let _ = writeln!(
            std::io::stderr().lock(),
            "PNDR_NATIVE_TRANSPORT_REFUSAL op={op} phase=BEFORE_WRITE error=Unavailable dispatched=false",
        );
        return Err(Error::Unavailable);
    }
    let ambiguous = || {
        if matches!(op, 3 | 17) {
            Error::UnknownDecision
        } else {
            Error::Unavailable
        }
    };
    let io_failure = |phase, error: std::io::Error| {
        selected_exchange_io_failure(op, phase, error.kind(), started, deadline);
        ambiguous()
    };
    #[cfg(any(
        feature = "local-fault-tests",
        feature = "pndr-local-network-candidate"
    ))]
    crate::pndr_call_metrics::coordinator_started();
    // All request writes share ten seconds, charged to the whole request.
    let write_deadline = (Instant::now() + Duration::from_secs(10)).min(deadline);
    for bytes in [REQUEST, &[op], &(body.len() as u64).to_be_bytes(), body] {
        write_all_before(&mut stream, bytes, write_deadline)
            .map_err(|error| io_failure("WRITE_REQUEST", error))?;
    }
    stream
        .shutdown(std::net::Shutdown::Write)
        .map_err(|error| io_failure("SHUTDOWN_WRITE", error))?;
    let mut magic = [0; RESPONSE.len()];
    read_exact_before(&mut stream, &mut magic, deadline)
        .map_err(|error| io_failure("READ_MAGIC", error))?;
    if magic.as_slice() != RESPONSE {
        return Err(Error::Protocol);
    }
    let mut status = [0];
    read_exact_before(&mut stream, &mut status, deadline)
        .map_err(|error| io_failure("READ_STATUS", error))?;
    let mut length = [0; 8];
    read_exact_before(&mut stream, &mut length, deadline)
        .map_err(|error| io_failure("READ_LENGTH", error))?;
    let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Protocol)?;
    if length > maximum {
        return Err(Error::Protocol);
    }
    let mut out = Vec::new();
    out.try_reserve_exact(length).map_err(|_| Error::Protocol)?;
    out.resize(length, 0);
    read_exact_before(&mut stream, &mut out, deadline)
        .map_err(|error| io_failure("READ_BODY", error))?;
    let mut tail = [0];
    loop {
        stream
            .set_read_timeout(Some(
                remaining(deadline).map_err(|error| io_failure("READ_TAIL", error))?,
            ))
            .map_err(|error| io_failure("READ_TAIL", error))?;
        match stream.read(&mut tail) {
            Ok(0) => break,
            Ok(count) => {
                #[cfg(any(
                    feature = "local-fault-tests",
                    feature = "pndr-local-network-candidate"
                ))]
                crate::pndr_call_metrics::coordinator_read(count);
                return Err(Error::Protocol);
            }
            Err(error) if error.kind() == std::io::ErrorKind::Interrupted => (),
            Err(error) => return Err(io_failure("READ_TAIL", error)),
        }
    }
    status_result(status[0]).inspect_err(|error| {
        if diagnose_status {
            let _ = writeln!(
                std::io::stderr().lock(),
                "PNDR_NATIVE_TRANSPORT_REFUSAL op={op} phase=RESPONSE_STATUS error={error:?}",
            );
        }
    })?;
    Ok(out)
}
impl Transport for UnixTransport {
    fn check_archive_admission(&self, archive_length: u64, descriptor_length: usize) -> Result<()> {
        self.archive_codec
            .check_archive_admission(archive_length, descriptor_length)
    }
    fn observe(&self, challenge: Id, floors: [Floor; 2]) -> [Result<Observation>; 2] {
        let mut request = challenge.to_vec();
        for floor in floors {
            request.extend(floor.revision.to_be_bytes());
            request.extend(floor.cut);
        }
        let raw = match self.request(1, &request) {
            Ok(v) => v,
            Err(e) => return [Err(e), Err(e)],
        };
        match observations(&raw, self.capacity) {
            Ok(outcomes) => {
                if self.capacity == Capacity::S28LocalV1 {
                    for (domain, outcome) in outcomes.iter().enumerate() {
                        if let Err(error) = outcome {
                            let _ = writeln!(
                                std::io::stderr().lock(),
                                "PNDR_NATIVE_TRANSPORT_REFUSAL op=1 phase=OBSERVATION_STATUS domain={domain} error={error:?}",
                            );
                        }
                    }
                }
                outcomes
            }
            Err(e) => [Err(e), Err(e)],
        }
    }

    fn current_publication(&self) -> Result<Publication> {
        publication(&self.request(2, &[])?, self.capacity)
    }
    fn publish(
        &self,
        candidate: &NativeBinding,
        descriptor: &[u8],
        archive: &[u8],
    ) -> Result<Publication> {
        self.check_archive_admission(archive.len() as u64, descriptor.len())?;
        if descriptor.is_empty() || descriptor.len() > 24576 || archive.len() > 64 * 1024 * 1024 {
            return Err(Error::Protocol);
        }
        let mut request = candidate.encode().to_vec();
        request.extend((descriptor.len() as u32).to_be_bytes());
        request.extend(descriptor);
        request.extend((archive.len() as u64).to_be_bytes());
        request.extend(archive);
        let deadline_mode = match (self.deadline_mode, candidate.command_kind) {
            (DeadlineMode::CheckedHistoryPublication, 2) => DeadlineMode::CheckedPublication,
            (selected, _) => selected,
        };
        let result = self
            .request_with_mode(3, &request, deadline_mode)
            .and_then(|raw| publication(&raw, self.capacity));
        // Descriptor contains native owner material. Never leave a routine log.
        for byte in &mut request {
            unsafe {
                std::ptr::write_volatile(byte, 0);
            }
        }
        result
    }
    fn escape(&self, intent: &cec_core::pndr_send_protection::EscapeIntent) -> Result<Vec<u8>> {
        self.request(17, &intent.encode().map_err(|_| Error::Protocol)?)
    }
    fn lookup_escapes(&self, command: Id, candidate: Id) -> Result<Vec<Vec<u8>>> {
        let mut body = command.to_vec();
        body.extend(candidate);
        let raw = self.request(23, &body)?;
        decode_escape_lookup(&raw)
    }
    fn before_materialize(&self, candidate: &NativeBinding) -> Result<()> {
        if !self.request(4, &candidate.encode())?.is_empty() {
            return Err(Error::Protocol);
        }
        Ok(())
    }
}
fn decode_escape_lookup(raw: &[u8]) -> Result<Vec<Vec<u8>>> {
    let mut r = Reader::new(raw);
    let n = r.byte()? as usize;
    if n > 16 {
        return Err(Error::Protocol);
    }
    let records = (0..n)
        .map(|_| r.blob(1024).map(|v| v.to_vec()))
        .collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok(records)
}

fn status_error(status: u8) -> Result<Error> {
    Ok(match status {
        1 => Error::Unavailable,
        2 => Error::Guarded,
        3 => Error::Stale,
        4 => Error::Fork,
        5 => Error::Protocol,
        6 => Error::Permissions,
        7 => Error::Io,
        8 => Error::UnknownDecision,
        9 => Error::Historical,
        _ => return Err(Error::Protocol),
    })
}
fn status_result(status: u8) -> Result<()> {
    if status == 0 {
        Ok(())
    } else {
        Err(status_error(status)?)
    }
}
fn observations(raw: &[u8], capacity: Capacity) -> Result<[Result<Observation>; 2]> {
    let mut reader = Reader::new(raw);
    let mut one = || -> Result<Result<Observation>> {
        let status = reader.byte()?;
        // Each provider reply uses the authenticated original pair's envelope,
        // including a complete current S28 suffix larger than the legacy 64KiB.
        let blob = reader.blob(capacity.max_body())?;
        if status != 0 {
            if !blob.is_empty() {
                return Err(Error::Protocol);
            }
            return Ok(Err(status_error(status)?));
        }
        Ok(Ok(observation(blob, capacity)?))
    };
    let outcomes = [one()?, one()?];
    reader.end()?;
    Ok(outcomes)
}

fn observation(raw: &[u8], capacity: Capacity) -> Result<Observation> {
    if raw.len() > capacity.max_body() {
        return Err(Error::Protocol);
    }
    let mut r = Reader::new(raw);
    let snapshot = r.blob(1024)?.to_vec();
    let n = usize::from(u16::from_be_bytes(
        r.take(2)?.try_into().map_err(|_| Error::Protocol)?,
    ));
    let maximum = capacity.max_transactions() * 3;
    if n > maximum {
        return Err(Error::Protocol);
    }
    let suffix = (0..n)
        .map(|_| r.blob(512).map(|v| v.to_vec()))
        .collect::<Result<Vec<_>>>()?;
    r.end()?;
    Ok(Observation { snapshot, suffix })
}

#[cfg(test)]
mod observation_tests {
    use super::*;

    // Framing DATA only. Authority separately verifies the challenged signed
    // snapshot and every contiguous record against authenticated enrollment.
    fn suffix_frame(count: u16, capacity: Capacity) -> Vec<u8> {
        let mut raw = Vec::new();
        raw.extend(1u32.to_be_bytes());
        raw.push(1);
        let _ = capacity;
        raw.extend(count.to_be_bytes());
        for _ in 0..count {
            raw.extend(1u32.to_be_bytes());
            raw.push(2);
        }
        raw
    }

    #[test]
    fn current_complete_suffix_uses_authenticated_capacity() {
        let current = Capacity::S28LocalV1;
        for count in [69, 132, 256, (current.max_transactions() * 3) as u16] {
            let frame = suffix_frame(count, current);
            assert_eq!(
                observation(&frame, current).unwrap().suffix.len(),
                usize::from(count)
            );
        }
        let excessive = u16::try_from(current.max_transactions() * 3 + 1).unwrap();
        assert!(observation(&suffix_frame(excessive, current), current).is_err());
        let mut trailing = suffix_frame(69, current);
        trailing.push(0);
        assert!(observation(&trailing, current).is_err());
        assert!(observation(&vec![0; current.max_body() + 1], current).is_err());
    }

    #[test]
    fn s28_outer_observation_reply_accepts_authenticated_suffix_beyond_64kib() {
        let capacity = Capacity::S28LocalV1;
        let count = 270u16;
        let mut provider = Vec::new();
        provider.extend(315u32.to_be_bytes());
        provider.extend([1; 315]);
        provider.extend(count.to_be_bytes());
        for _ in 0..count {
            provider.extend(243u32.to_be_bytes());
            provider.extend([2; 243]);
        }
        assert!(provider.len() > MAX_RESPONSE);
        assert!(provider.len() <= capacity.max_body());
        let mut outer = Vec::new();
        for _ in 0..2 {
            outer.push(0);
            outer.extend(u32::try_from(provider.len()).unwrap().to_be_bytes());
            outer.extend(&provider);
        }
        // This is the exact two-provider wrapper decoded by Transport::observe.
        // Framing DATA only: Authority authenticates snapshot/record signatures.
        let decoded = observations(&outer, capacity).unwrap();
        for provider in decoded {
            let provider = provider.unwrap();
            assert_eq!(provider.snapshot, [1; 315]);
            assert_eq!(provider.suffix.len(), usize::from(count));
            assert!(provider.suffix.iter().all(|record| record == &[2; 243]));
        }
        let mut trailing = outer.clone();
        trailing.push(0);
        assert!(observations(&trailing, capacity).is_err());
        assert!(observations(&outer[..outer.len() - 1], capacity).is_err());
        let mut excessive = vec![0];
        excessive.extend(
            u32::try_from(capacity.max_body() + 1)
                .unwrap()
                .to_be_bytes(),
        );
        assert!(observations(&excessive, capacity).is_err());
    }
}
/// Decode bounded publication DATA; callers must authenticate all five records.
pub fn publication(raw: &[u8], capacity: Capacity) -> Result<Publication> {
    let mut r = Reader::new(raw);
    let statement = r.blob(capacity.max_statement())?.to_vec();
    if r.byte()? != 5 {
        return Err(Error::Protocol);
    }
    let mut record = || r.blob(512).map(|v| v.to_vec());
    let records = [record()?, record()?, record()?, record()?, record()?];
    r.end()?;
    Ok(Publication { statement, records })
}
struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn new(raw: &'a [u8]) -> Self {
        Self { raw, at: 0 }
    }
    fn take(&mut self, n: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(n).ok_or(Error::Protocol)?;
        let out = self.raw.get(self.at..end).ok_or(Error::Protocol)?;
        self.at = end;
        Ok(out)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.take(1)?[0])
    }
    fn blob(&mut self, max: usize) -> Result<&'a [u8]> {
        let n = u32::from_be_bytes(self.take(4)?.try_into().map_err(|_| Error::Protocol)?) as usize;
        if n > max {
            return Err(Error::Protocol);
        }
        self.take(n)
    }
    fn end(&self) -> Result<()> {
        if self.at == self.raw.len() {
            Ok(())
        } else {
            Err(Error::Protocol)
        }
    }
}
#[cfg(target_os = "linux")]
fn checked_endpoint(
    path: &Path,
) -> Result<(cec_core::local_socket::PinnedSocketPath, fs::Metadata)> {
    let selected =
        cec_core::local_socket::PinnedSocketPath::new(path).map_err(|_| Error::Permissions)?;
    let owner = fs::metadata("/proc/self").map_err(|_| Error::Io)?.uid();
    let metadata = fs::symlink_metadata(path).map_err(|_| Error::Unavailable)?;
    let parent = path.parent().ok_or(Error::Permissions)?;
    let directory = fs::symlink_metadata(parent).map_err(|_| Error::Io)?;
    if !metadata.file_type().is_socket()
        || metadata.uid() != owner
        || metadata.mode() & 0o777 != 0o600
        || !directory.is_dir()
        || directory.uid() != owner
        || directory.mode() & 0o777 != 0o700
    {
        return Err(Error::Permissions);
    }
    if parent.canonicalize().map_err(|_| Error::Io)? != parent {
        return Err(Error::Permissions);
    }
    selected.check_current().map_err(|_| Error::Permissions)?;
    Ok((selected, metadata))
}
#[cfg(target_os = "linux")]
fn validate_endpoint(path: &Path) -> Result<()> {
    checked_endpoint(path).map(|_| ())
}

#[cfg(not(target_os = "linux"))]
fn validate_endpoint(_: &Path) -> Result<()> {
    Err(Error::Unavailable)
}
#[cfg(target_os = "linux")]
fn check_endpoint_identity(before: &fs::Metadata, after: &fs::Metadata) -> Result<()> {
    if before.dev() != after.dev() || before.ino() != after.ino() {
        Err(Error::Permissions)
    } else {
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::{
            fs::{DirBuilderExt, PermissionsExt},
            net::UnixListener,
        },
        sync::atomic::{AtomicU64, Ordering},
        time::Instant,
    };

    static NEXT: AtomicU64 = AtomicU64::new(0);
    struct Scratch(PathBuf);
    impl Drop for Scratch {
        fn drop(&mut self) {
            let _ = fs::remove_file(self.0.join("c.sock"));
            let _ = fs::remove_dir(&self.0);
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn long_logical_endpoint_connect_keeps_peer_and_inode_guards() {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-long-{}-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed),
            "x".repeat(105)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        assert!(endpoint.as_os_str().as_encoded_bytes().len() > 108);
        let selected = cec_core::local_socket::PinnedSocketPath::new(&endpoint).unwrap();
        let listener = UnixListener::bind(selected.kernel_path()).unwrap();
        selected.check_current().unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        let before = fs::symlink_metadata(&endpoint).unwrap();
        let mut client = connect_owner_nonblocking(&endpoint).unwrap();
        let (mut server, _) = listener.accept().unwrap();
        check_owner_peer(&client, before.uid()).unwrap();
        assert_eq!(
            check_owner_peer(&client, before.uid().wrapping_add(1)),
            Err(Error::Permissions)
        );
        client.write_all(b"x").unwrap();
        let mut actual = [0];
        server.read_exact(&mut actual).unwrap();
        assert_eq!(actual, [b'x']);
        fs::remove_file(&endpoint).unwrap();
        let replacement = UnixListener::bind(selected.kernel_path()).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        let (_, after) = checked_endpoint(&endpoint).unwrap();
        assert_eq!(
            check_endpoint_identity(&before, &after),
            Err(Error::Permissions)
        );
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            connect_owner_nonblocking(&endpoint),
            Err(Error::Permissions)
        ));
        drop(replacement);
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_peer_credentials_accept_namespace_pid_zero_and_require_owner_uid() {
        let owner = 1000;
        for pid in [0, 123] {
            assert!(owner_peer_credentials_allowed(owner, pid, owner));
            assert!(!owner_peer_credentials_allowed(owner, pid, owner + 1));
        }
        assert!(!owner_peer_credentials_allowed(owner, -1, owner));
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn owner_ancestor_peer_connects_the_pinned_dummy_socket_in_private_pid_namespace() {
        const CHILD: &str = "CEC_S08_DUMMY_SOCKET_CHILD";
        const SELECTOR: &str = "pndr_transport::tests::owner_ancestor_peer_connects_the_pinned_dummy_socket_in_private_pid_namespace";
        let fixture = Path::new(cec_core::pndr_swaps_s08_binding::RUN_ROOT);
        if std::env::var_os(CHILD).is_some() {
            // Only independent scratch is mounted at these logical names.
            // No original wallet, service, socket or host process root is visible.
            assert_eq!(
                fs::read_dir("/proc")
                    .unwrap()
                    .filter_map(|e| e.ok())
                    .filter(|e| e.file_name().to_string_lossy().parse::<u32>().is_ok())
                    .count(),
                1
            );
            for role in ["p", "r", "q", "unselected"] {
                let started = Instant::now();
                let endpoint = fixture.join(role).join("c.sock");
                let (pinned, before) = checked_endpoint(&endpoint).unwrap();
                assert_eq!(before.mode() & 0o777, 0o600);
                let parent = fs::metadata(endpoint.parent().unwrap()).unwrap();
                assert_eq!(parent.mode() & 0o777, 0o700);
                assert_eq!(parent.uid(), before.uid());
                // Namespace-aware transport accepts owner-mapped ancestor peers
                // at every independently pinned private socket.
                let sample = UnixStream::connect(pinned.kernel_path()).unwrap();
                let credentials = owner_peer_credentials(&sample).unwrap();
                assert_eq!(credentials.pid, 0);
                assert_eq!(credentials.uid, before.uid());
                assert_eq!(credentials.uid, fs::metadata("/proc/self").unwrap().uid());
                assert_eq!(
                    check_owner_peer(&sample, before.uid() + 1),
                    Err(Error::Permissions)
                );
                assert!(
                    connect_owner_nonblocking(&endpoint.with_file_name("crossed.sock")).is_err()
                );
                assert!(check_owner_peer(&sample, before.uid()).is_ok());
                drop(sample); // No application bytes on this credential sample.
                // Framing DATA only; no enrollment or publication is forged.
                let stream = connect_owner_nonblocking(&endpoint).unwrap();
                assert_eq!(
                    selected_exchange(stream, 2, &[], Instant::now() + Duration::from_secs(2))
                        .unwrap(),
                    b"dummy transport DATA"
                );
                let (_, after) = checked_endpoint(&endpoint).unwrap();
                check_endpoint_identity(&before, &after).unwrap();
                pinned.check_current().unwrap();
                println!(
                    "S08_DUMMY_PEER role={role} pid={} uid={} gid={} parent_mode=0700 socket_mode=0600 inode_stable=true allowed=true elapsed_us={}",
                    credentials.pid,
                    credentials.uid,
                    credentials.gid,
                    started.elapsed().as_micros()
                );
            }
            println!(
                "S08_DUMMY_UID_MAP {}",
                fs::read_to_string("/proc/self/uid_map").unwrap().trim()
            );
            println!("S08_DUMMY_ANCESTOR_PEER_PASS");
            return;
        }
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-s08-peer-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        struct NamespaceScratch(PathBuf);
        impl Drop for NamespaceScratch {
            fn drop(&mut self) {
                let _ = fs::remove_dir_all(&self.0);
            }
        }
        let scratch = NamespaceScratch(root);
        let mut peers = Vec::new();
        for role in ["p", "r", "q", "unselected"] {
            let directory = scratch.0.join(role);
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .unwrap();
            let dummy = directory.join("c.sock");
            let pinned = cec_core::local_socket::PinnedSocketPath::new(&dummy).unwrap();
            let listener = UnixListener::bind(pinned.kernel_path()).unwrap();
            fs::set_permissions(&dummy, fs::Permissions::from_mode(0o600)).unwrap();
            listener.set_nonblocking(true).unwrap();
            peers.push(std::thread::spawn(move || {
                let deadline = Instant::now() + Duration::from_secs(15);
                for connection in 0..2 {
                    let mut stream = loop {
                        match listener.accept() {
                            Ok((stream, _)) => break stream,
                            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                                assert!(Instant::now() < deadline, "dummy accept deadline");
                                std::thread::sleep(Duration::from_millis(1));
                            }
                            Err(e) => panic!("dummy accept: {e}"),
                        }
                    };
                    stream.set_read_timeout(Some(Duration::from_secs(2))).unwrap();
                    stream.set_write_timeout(Some(Duration::from_secs(2))).unwrap();
                    let mut body = Vec::new();
                    stream.read_to_end(&mut body).unwrap();
                    if connection == 1 {
                        assert_eq!(body, [REQUEST, &[2], &0u64.to_be_bytes()].concat());
                        let reply = b"dummy transport DATA";
                        stream.write_all(&[RESPONSE, &[0], &(reply.len() as u64).to_be_bytes(), reply].concat()).unwrap();
                    } else {
                        assert!(body.is_empty(), "refused/sample connection dispatched bytes");
                    }
                }
                assert!(matches!(listener.accept(), Err(e) if e.kind() == std::io::ErrorKind::WouldBlock));
                pinned.check_current().unwrap();
            }));
        }
        // Ancestor listeners remain alive while the source-denied child connects.
        let source_local = fixture.ancestors().nth(3).unwrap();
        assert_eq!(source_local.file_name().unwrap(), ".local");
        let main_local = Path::new("/media/echo/WD4TB1/privacy_coin/cec/.local");
        let executable = std::env::current_exe().unwrap();
        let mut child = std::process::Command::new("/usr/bin/bwrap")
            .args([
                "--ro-bind",
                "/",
                "/",
                "--unshare-user",
                "--unshare-pid",
                "--as-pid-1",
                "--die-with-parent",
                "--dev",
                "/dev",
                "--proc",
                "/proc",
                "--tmpfs",
                "/tmp",
            ])
            .arg("--tmpfs")
            .arg(main_local)
            .arg("--tmpfs")
            .arg(source_local)
            .arg("--dir")
            .arg(fixture.parent().unwrap().parent().unwrap())
            .arg("--dir")
            .arg(fixture.parent().unwrap())
            .arg("--ro-bind")
            .arg(&scratch.0)
            .arg(fixture)
            .arg("--ro-bind")
            .arg(executable)
            .arg("/tmp/pndr-peer-test")
            .args([
                "/tmp/pndr-peer-test",
                SELECTOR,
                "--exact",
                "--nocapture",
                "--test-threads=1",
            ])
            .env(CHILD, "1")
            .stdin(std::process::Stdio::null())
            .stdout(std::process::Stdio::piped())
            .stderr(std::process::Stdio::piped())
            .spawn()
            .unwrap();
        let deadline = Instant::now() + Duration::from_secs(15);
        let status = loop {
            if let Some(status) = child.try_wait().unwrap() {
                break status;
            }
            if Instant::now() >= deadline {
                child.kill().unwrap();
                child.wait().unwrap();
                panic!("dummy socket namespace component exceeded 15 seconds");
            }
            std::thread::sleep(Duration::from_millis(10));
        };
        let output = child.wait_with_output().unwrap();
        assert!(
            status.success(),
            "dummy socket namespace component failed: {}",
            String::from_utf8_lossy(&output.stderr)
        );
        let stdout = String::from_utf8_lossy(&output.stdout);
        assert!(stdout.contains("S08_DUMMY_ANCESTOR_PEER_PASS"));
        print!("{stdout}");
        for peer in peers {
            peer.join().unwrap();
        }
    }

    #[test]
    fn s28_only_current_reads_and_escape_can_use_a_shorter_explicit_parent() {
        assert!(current_request_deadline().is_none());
        for op in 0..=u8::MAX {
            let budget = s28_request_budget(op);
            assert_eq!(
                budget,
                Duration::from_secs(if matches!(op, 3 | 17) { 600 } else { 120 })
            );
            let now = Instant::now();
            {
                let short = now + Duration::from_secs(119);
                let _short = request_deadline_scope(short);
                assert_eq!(
                    admitted_s28_deadline(op),
                    if matches!(op, 1 | 2 | 17) {
                        Ok(short)
                    } else {
                        Err(Error::Unavailable)
                    }
                );
            }
            {
                let parent = now + Duration::from_secs(601);
                let _parent = request_deadline_scope(parent);
                let before = Instant::now();
                let deadline = admitted_s28_deadline(op).unwrap();
                assert!(deadline >= before + budget && deadline <= Instant::now() + budget);
                assert!(deadline <= parent);
                let short = now + Duration::from_secs(119);
                let _short = request_deadline_scope(short);
                let _cannot_widen = request_deadline_scope(now + Duration::from_secs(3300));
                assert_eq!(current_request_deadline(), Some(short));
                assert_eq!(
                    admitted_s28_deadline(op),
                    if matches!(op, 1 | 2 | 17) {
                        Ok(short)
                    } else {
                        Err(Error::Unavailable)
                    }
                );
            }
            assert!(current_request_deadline().is_none());
            assert_eq!(s28_request_budget(op), budget);
            let before = Instant::now();
            let unscoped = admitted_s28_deadline(op).unwrap();
            assert!(unscoped >= before + budget && unscoped <= Instant::now() + budget);
        }
    }

    #[test]
    fn checked_b06_publication_short_parent_keeps_legacy_floors_and_original_ceiling() {
        for op in 0..=u8::MAX {
            let parent = Instant::now() + Duration::from_secs(2);
            let _scope = request_deadline_scope(parent);
            let legacy = admitted_s28_deadline(op);
            let checked = admitted_s28_deadline_mode(op, DeadlineMode::CheckedPublication);
            assert_eq!(
                legacy,
                if matches!(op, 1 | 2 | 17) {
                    Ok(parent)
                } else {
                    Err(Error::Unavailable)
                }
            );
            assert_eq!(
                checked,
                if matches!(op, 1 | 2 | 3 | 17) {
                    Ok(parent)
                } else {
                    Err(Error::Unavailable)
                }
            );
            let _cannot_widen = request_deadline_scope(parent + Duration::from_secs(1000));
            assert_eq!(current_request_deadline(), Some(parent));
            assert_eq!(
                admitted_s28_deadline_mode(3, DeadlineMode::CheckedPublication),
                Ok(parent)
            );
        }
        let before = Instant::now();
        let unscoped = admitted_s28_deadline_mode(3, DeadlineMode::CheckedPublication).unwrap();
        assert!(
            unscoped >= before + Duration::from_secs(600)
                && unscoped <= Instant::now() + Duration::from_secs(600)
        );
        let _expired = request_deadline_scope(Instant::now() - Duration::from_millis(1));
        assert_eq!(
            admitted_s28_deadline_mode(3, DeadlineMode::CheckedPublication),
            Err(Error::Unavailable)
        );
    }

    #[test]
    fn checked_b06_publication_short_parent_completes_only_exact_reply() {
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).unwrap();
            assert_eq!(
                request,
                [REQUEST, &[3], &4u64.to_be_bytes(), b"DATA"].concat()
            );
            server.write_all(RESPONSE).unwrap();
            server.write_all(&[0]).unwrap();
            server.write_all(&5u64.to_be_bytes()).unwrap();
            server.write_all(b"reply").unwrap();
        });
        let parent = Instant::now() + Duration::from_secs(2);
        let _scope = request_deadline_scope(parent);
        assert_eq!(admitted_s28_deadline(3), Err(Error::Unavailable));
        let deadline = admitted_s28_deadline_mode(3, DeadlineMode::CheckedPublication).unwrap();
        assert_eq!(deadline, parent);
        assert_eq!(
            selected_exchange_bounded(
                client,
                3,
                b"DATA",
                deadline,
                MAX_RESPONSE,
                false,
                DeadlineMode::CheckedPublication
            )
            .unwrap(),
            b"reply"
        );
        peer.join().unwrap();
        assert_eq!(current_request_deadline(), Some(parent));
    }

    #[test]
    fn checked_b06_publication_expiry_before_write_sends_nothing_and_lost_reply_is_unknown() {
        let (client, mut server) = UnixStream::pair().unwrap();
        server
            .set_read_timeout(Some(Duration::from_secs(1)))
            .unwrap();
        assert_eq!(
            selected_exchange_bounded(
                client,
                3,
                b"DATA",
                Instant::now() - Duration::from_millis(1),
                MAX_RESPONSE,
                false,
                DeadlineMode::CheckedPublication
            ),
            Err(Error::Unavailable)
        );
        let mut received = Vec::new();
        server.read_to_end(&mut received).unwrap();
        assert!(received.is_empty());
        let (client, mut server) = UnixStream::pair().unwrap();
        let peer = std::thread::spawn(move || {
            server
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut request = Vec::new();
            server.read_to_end(&mut request).unwrap();
            assert_eq!(
                request,
                [REQUEST, &[3], &4u64.to_be_bytes(), b"DATA"].concat()
            );
            // Complete request received, reply deliberately absent.
        });
        assert_eq!(
            selected_exchange_bounded(
                client,
                3,
                b"DATA",
                Instant::now() + Duration::from_secs(1),
                MAX_RESPONSE,
                false,
                DeadlineMode::CheckedPublication
            ),
            Err(Error::UnknownDecision)
        );
        peer.join().unwrap();
    }

    #[test]
    fn current_reads_and_escape_short_parent_complete_exact_transport_reply() {
        for op in [1, 2, 17] {
            let (client, mut server) = UnixStream::pair().unwrap();
            // Transport DATA only: Authority independently authenticates the
            // challenged observations, publication or ESCAPE decision.
            let body: &[u8] = if op == 2 { &[] } else { b"exact request DATA" };
            let reply = b"complete reply DATA";
            let peer = std::thread::spawn(move || {
                server
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut request = Vec::new();
                server.read_to_end(&mut request).unwrap();
                assert_eq!(
                    request,
                    [REQUEST, &[op], &(body.len() as u64).to_be_bytes(), body].concat()
                );
                server.write_all(RESPONSE).unwrap();
                server.write_all(&[0]).unwrap();
                server
                    .write_all(&(reply.len() as u64).to_be_bytes())
                    .unwrap();
                server.write_all(reply).unwrap();
            });
            let parent = Instant::now() + Duration::from_secs(2);
            let _scope = request_deadline_scope(parent);
            let deadline = admitted_s28_deadline(op).unwrap();
            assert_eq!(deadline, parent);
            let result = selected_exchange(client, op, body, deadline);
            peer.join().unwrap();
            assert_eq!(result.unwrap(), reply);
            assert_eq!(current_request_deadline(), Some(parent));
        }
    }

    #[test]
    fn current_reads_and_escape_expired_parent_and_prewrite_expiry_send_no_request() {
        for op in [1, 2, 17] {
            let expired = Instant::now() - Duration::from_millis(1);
            {
                let _scope = request_deadline_scope(expired);
                assert_eq!(admitted_s28_deadline(op), Err(Error::Unavailable));
            }
            // Expire a successfully admitted request during connection/setup.
            let (client, mut server) = UnixStream::pair().unwrap();
            server
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let parent = Instant::now() + Duration::from_millis(10);
            let _scope = request_deadline_scope(parent);
            let deadline = admitted_s28_deadline(op).unwrap();
            assert_eq!(deadline, parent);
            while Instant::now() < parent {
                std::thread::sleep(parent.saturating_duration_since(Instant::now()));
            }
            assert_eq!(
                selected_exchange(client, op, b"must not be dispatched", deadline),
                Err(Error::Unavailable)
            );
            let mut received = Vec::new();
            server.read_to_end(&mut received).unwrap();
            assert!(received.is_empty());
        }
    }
    #[test]
    fn request_scope_takes_minimum_restores_and_does_not_cross_threads() {
        assert!(current_request_deadline().is_none());
        let end = Instant::now() + Duration::from_secs(1000);
        {
            let _outer = request_deadline_scope(end);
            assert_eq!(current_request_deadline(), Some(end));
            {
                let _longer = request_deadline_scope(end + Duration::from_secs(1));
                assert_eq!(current_request_deadline(), Some(end));
                let earlier = end - Duration::from_secs(100);
                let _shorter = request_deadline_scope(earlier);
                assert_eq!(current_request_deadline(), Some(earlier));
                std::thread::spawn(|| assert!(current_request_deadline().is_none()))
                    .join()
                    .unwrap();
            }
            assert_eq!(current_request_deadline(), Some(end));
            assert!(admitted_deadline(Duration::from_secs(610)).is_ok());
            let _short = request_deadline_scope(Instant::now() + Duration::from_secs(129));
            assert_eq!(
                admitted_deadline(Duration::from_secs(130)),
                Err(Error::Unavailable)
            );
        }
        assert!(current_request_deadline().is_none());
        let _ = std::panic::catch_unwind(|| {
            let _guard = request_deadline_scope(end);
            panic!("component unwind");
        });
        assert!(current_request_deadline().is_none());
    }

    #[test]
    fn selected_response_trickle_shares_deadline_and_preserves_unknown_after_dispatch() {
        for op in [1, 2, 3, 17, 23] {
            let (client, mut server) = UnixStream::pair().unwrap();
            let peer = std::thread::spawn(move || {
                server
                    .set_read_timeout(Some(Duration::from_secs(1)))
                    .unwrap();
                let mut request = Vec::new();
                server.read_to_end(&mut request).unwrap();
                assert_eq!(request, [REQUEST, &[op], &0u64.to_be_bytes()].concat());
                // Every individual read can make progress before its old
                // phase timeout, but the whole frame cannot fit the deadline.
                for byte in RESPONSE {
                    std::thread::sleep(Duration::from_millis(8));
                    if server.write_all(&[*byte]).is_err() {
                        break;
                    }
                }
            });
            let start = Instant::now();
            let deadline = start + Duration::from_millis(80);
            let _scope = request_deadline_scope(deadline);
            let deadline = if matches!(op, 1 | 2 | 17) {
                admitted_s28_deadline(op).unwrap()
            } else {
                deadline
            };
            let result = selected_exchange(client, op, &[], deadline);
            assert_eq!(
                result,
                Err(if matches!(op, 3 | 17) {
                    Error::UnknownDecision
                } else {
                    Error::Unavailable
                })
            );
            assert!(start.elapsed() < Duration::from_millis(250));
            peer.join().unwrap();
        }
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn selected_nonblocking_connect_refuses_full_backlog() {
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-backlog-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        use std::os::fd::AsRawFd;
        unsafe extern "C" {
            #[link_name = "listen"]
            fn set_backlog(fd: i32, backlog: i32) -> i32;
        }
        // The standard library chooses a platform-dependent backlog that can
        // exceed 1024. Bound this owned fixture explicitly, not the host sysctl.
        assert_eq!(unsafe { set_backlog(listener.as_raw_fd(), 1) }, 0);
        let mut connections = Vec::new();
        let mut refused = false;
        for _ in 0..4 {
            match connect_selected(&endpoint) {
                Ok(stream) => connections.push(stream),
                Err(Error::Unavailable) => {
                    refused = true;
                    break;
                }
                Err(error) => panic!("unexpected component connect class: {error:?}"),
            }
        }
        assert!(!connections.is_empty());
        assert!(refused);
    }

    fn lookup_reply(status: u8, bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
        let root = std::env::temp_dir()
            .canonicalize()
            .map_err(|_| Error::Io)?
            .join(format!(
                "pndr-lookup-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&root)
            .map_err(|_| Error::Io)?;
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).map_err(|_| Error::Io)?;
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).map_err(|_| Error::Io)?;
        listener.set_nonblocking(true).map_err(|_| Error::Io)?;
        let bytes = bytes.to_vec();
        let server = std::thread::spawn(move || -> Result<()> {
            let deadline = Instant::now() + Duration::from_secs(2);
            let mut stream = loop {
                match listener.accept() {
                    Ok((stream, _)) => break stream,
                    Err(e)
                        if e.kind() == std::io::ErrorKind::WouldBlock
                            && Instant::now() < deadline =>
                    {
                        std::thread::sleep(Duration::from_millis(5))
                    }
                    Err(_) => return Err(Error::Io),
                }
            };
            stream
                .set_read_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::Io)?;
            stream
                .set_write_timeout(Some(Duration::from_secs(2)))
                .map_err(|_| Error::Io)?;
            let mut magic = vec![0; REQUEST.len()];
            let mut op = [0];
            let mut length = [0; 8];
            let mut body = [0; 64];
            stream.read_exact(&mut magic).map_err(|_| Error::Io)?;
            stream.read_exact(&mut op).map_err(|_| Error::Io)?;
            stream.read_exact(&mut length).map_err(|_| Error::Io)?;
            stream.read_exact(&mut body).map_err(|_| Error::Io)?;
            let mut expected = [1; 64];
            expected[32..].fill(2);
            let mut tail = [0];
            if magic != REQUEST
                || op != [23]
                || u64::from_be_bytes(length) != 64
                || body != expected
                || stream.read(&mut tail).map_err(|_| Error::Io)? != 0
            {
                return Err(Error::Protocol);
            }
            stream.write_all(RESPONSE).map_err(|_| Error::Io)?;
            stream.write_all(&[status]).map_err(|_| Error::Io)?;
            stream
                .write_all(&(bytes.len() as u64).to_be_bytes())
                .map_err(|_| Error::Io)?;
            stream.write_all(&bytes).map_err(|_| Error::Io)?;
            Ok(())
        });
        let mut request_body = [1; 64];
        request_body[32..].fill(2);
        let result = selected_exchange(
            connect_owner_nonblocking(&endpoint)?,
            23,
            &request_body,
            Instant::now() + Duration::from_secs(2),
        )
        .and_then(|raw| decode_escape_lookup(&raw));
        server.join().map_err(|_| Error::Io)??;
        result
    }

    #[test]
    fn publication_statement_read_bound_uses_selected_capacity() {
        let capacity = Capacity::S28LocalV1;
        let statement = vec![0; capacity.max_statement()];
        let mut raw = (statement.len() as u32).to_be_bytes().to_vec();
        raw.extend(&statement);
        raw.push(5);
        for _ in 0..5 {
            raw.extend(0u32.to_be_bytes());
        }
        assert_eq!(publication(&raw, capacity).unwrap().statement, statement);
        let over = (capacity.max_statement() as u32 + 1).to_be_bytes();
        assert!(matches!(publication(&over, capacity), Err(Error::Protocol)));
    }

    #[test]
    fn escape_lookup_empty_and_nonempty_reply_frames() -> Result<()> {
        assert!(lookup_reply(0, &[0])?.is_empty());
        assert_eq!(
            lookup_reply(0, &[1, 0, 0, 0, 3, 7, 8, 9])?,
            vec![vec![7, 8, 9]]
        );
        Ok(())
    }

    #[test]
    fn escape_lookup_rejects_malformed_and_error_frames() {
        for raw in [
            &[][..],
            &[0, 9],
            &[17],
            &[1, 0, 0, 0, 4, 7],
            &[1, 0, 0, 4, 1],
        ] {
            assert!(matches!(lookup_reply(0, raw), Err(Error::Protocol)));
        }
        for status in 1..=9 {
            assert!(
                matches!((lookup_reply(status, &[0]), status_error(status)), (Err(actual), Ok(expected)) if actual == expected)
            );
        }
        assert!(matches!(lookup_reply(255, &[0]), Err(Error::Protocol)));
    }
}
