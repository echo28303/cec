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
const S23_ROOT: &str = "/media/echo/WD4TB1/privacy_coin/cec/.local/CEC-PNDR/S23/attempt-01";
thread_local! {
    static REQUEST_DEADLINE: Cell<Option<Instant>> = const { Cell::new(None) };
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

fn s23_request_budget(endpoint: &Path, capacity: Capacity, op: u8) -> Option<Duration> {
    if capacity != Capacity::S18LabV1 {
        return None;
    }
    let root = Path::new(S23_ROOT);
    if ![
        "p/c.sock",
        "p2/c.sock",
        "s/c.sock",
        "rescue-01/p/c.sock",
        "rescue-01/s/c.sock",
        "rescue-01/j2/c.sock",
        "rescue-01/j3/c.sock",
    ]
    .iter()
    .any(|suffix| endpoint.as_os_str() == root.join(suffix).as_os_str())
    {
        return None;
    }
    let remote = matches!(op, 1 | 2 | 17..=21 | 23 | 32..=34);
    Some(Duration::from_secs(
        if matches!(op, 3 | 17 | 21)
            && endpoint.as_os_str() == root.join("rescue-01/p/c.sock").as_os_str()
            || matches!(op, 32 | 33)
                && endpoint.as_os_str() == root.join("rescue-01/s/c.sock").as_os_str()
        {
            1810
        } else if matches!(op, 3 | 32) {
            910
        } else if remote {
            610
        } else {
            130
        },
    ))
}

fn remaining(deadline: Instant) -> std::io::Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or_else(|| std::io::ErrorKind::TimedOut.into())
}

fn s28_request_budget(op: u8) -> Duration {
    // Publication and ESCAPE's fresh complete coverage check have the same
    // finite workload under a history/release scope.
    // A scope may restrict admission; it must not silently replace this reply
    // budget with a shorter watchdog. admitted_deadline still requires the
    // whole operation to fit the original parent before any dispatch.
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

fn admitted_s28_deadline(op: u8) -> Result<Instant> {
    let budget = s28_request_budget(op);
    admitted_deadline(budget).inspect_err(|_| {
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
            Ok(count) => bytes = &mut bytes[count..],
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
            Ok(count) => bytes = &bytes[count..],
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
fn check_owner_peer(stream: &UnixStream, owner: u32) -> Result<()> {
    use std::os::fd::AsRawFd;
    #[repr(C)]
    struct Credentials {
        pid: i32,
        uid: u32,
        gid: u32,
    }
    unsafe extern "C" {
        fn getsockopt(
            fd: i32,
            level: i32,
            name: i32,
            value: *mut core::ffi::c_void,
            length: *mut u32,
        ) -> i32;
    }
    let mut credentials = Credentials {
        pid: 0,
        uid: 0,
        gid: 0,
    };
    let mut length = std::mem::size_of::<Credentials>() as u32;
    // Linux SOL_SOCKET/SO_PEERCRED. All pointers name live correctly sized data.
    if unsafe {
        getsockopt(
            stream.as_raw_fd(),
            1,
            17,
            (&mut credentials as *mut Credentials).cast(),
            &mut length,
        )
    } != 0
        || length as usize != std::mem::size_of::<Credentials>()
        || credentials.pid <= 0
        || credentials.uid != owner
    {
        return Err(Error::Permissions);
    }
    Ok(())
}
/// Connect to an explicitly selected owner-local socket without waiting for a
/// full backlog. Validates the same owner/path permissions as UnixTransport.
/// Success grants no application identity, delivery, or retry authority.
pub fn connect_owner_nonblocking(endpoint: &Path) -> Result<UnixStream> {
    connect_selected(endpoint)
}
/// Owner startup selects the reviewed archive codec together with the pinned
/// coordinator/owner worker. A candidate cannot select or widen these bounds.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ArchiveCodec {
    #[default]
    J3,
    J4,
    J5,
    J6,
    S28LocalV1,
    DposI5LocalV1,
}
impl ArchiveCodec {
    /// Exact plaintext ceiling of the explicitly selected owner codec.
    pub fn raw_archive_limit(self) -> u64 {
        match self {
            Self::J3 => 1_300_000,
            Self::J4 => 1_304_372,
            Self::J5 => 1_367_352,
            Self::J6 => 1_516_887,
            Self::S28LocalV1 | Self::DposI5LocalV1 => {
                cec_core::pndr_publication::S28Local::RAW_ARCHIVE_BYTES
            }
        }
    }
    /// Conservative sealed-stream bound used by complete workflow admission.
    /// Actual owner sealing independently enforces this same selected limit.
    pub fn sealed_stream_limit(self) -> u64 {
        match self {
            Self::J3 | Self::J4 => 1_500_000,
            Self::J5 => 1_572_864,
            Self::J6 => 1_638_400,
            Self::S28LocalV1 | Self::DposI5LocalV1 => {
                cec_core::pndr_publication::S28Local::SEALED_ARCHIVE_BYTES
            }
        }
    }
    fn check_archive_admission(self, archive_length: u64, descriptor_length: usize) -> Result<()> {
        // Existing J3/J4/J5 and explicitly approved J6 plaintext bounds retain
        // the unchanged 4096-byte descriptor. The actual owner codec enforces
        // its selected sealed-stream bound; this is not a provider
        // storage, funding, or ordinary-payment admission grant.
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
}
impl UnixTransport {
    pub fn new(endpoint: &Path) -> Result<Self> {
        Self::new_for_capacity(endpoint, Capacity::Legacy)
    }
    pub fn new_for_capacity(endpoint: &Path, capacity: Capacity) -> Result<Self> {
        Self::new_for_capacity_with_archive_codec(endpoint, capacity, ArchiveCodec::J3)
    }
    pub fn new_for_capacity_with_archive_codec(
        endpoint: &Path,
        capacity: Capacity,
        archive_codec: ArchiveCodec,
    ) -> Result<Self> {
        validate_endpoint(endpoint)?;
        if matches!(
            archive_codec,
            ArchiveCodec::J4 | ArchiveCodec::J5 | ArchiveCodec::J6
        ) && capacity != Capacity::S18LabV1
        {
            return Err(Error::Guarded);
        }
        let expected_local = match archive_codec {
            ArchiveCodec::S28LocalV1 => Some(Capacity::S28LocalV1),
            ArchiveCodec::DposI5LocalV1 => Some(Capacity::DposI5LocalV1),
            _ => None,
        };
        if expected_local != capacity.is_extended_local().then_some(capacity) {
            return Err(Error::Guarded);
        }
        if capacity.is_extended_local() {
            cec_core::pndr_s28_grant::verify_local_endpoint_files(endpoint, capacity.identity())
                .map_err(|_| Error::Guarded)?;
        }
        Ok(Self {
            endpoint: endpoint.to_path_buf(),
            capacity,
            archive_codec,
        })
    }
    fn request(&self, op: u8, body: &[u8]) -> Result<Vec<u8>> {
        validate_endpoint(&self.endpoint)?;
        if body.len() > MAX_REQUEST {
            return Err(Error::Protocol);
        }
        if self.capacity.is_extended_local() {
            cec_core::pndr_s28_grant::verify_local_endpoint_files(
                &self.endpoint,
                self.capacity.identity(),
            )
            .map_err(|_| Error::Guarded)?;
            let maximum = if op == 24 {
                cec_core::pndr_publication::S28Local::MAX_INVENTORY_BYTES
            } else {
                self.capacity.max_body()
            };
            let deadline = admitted_s28_deadline(op)?;
            let stream = connect_owner_nonblocking(&self.endpoint).inspect_err(|error| {
                let _ = writeln!(
                    std::io::stderr().lock(),
                    "PNDR_NATIVE_TRANSPORT_REFUSAL op={op} phase=CONNECT error={error:?} dispatched=false",
                );
            })?;
            return selected_exchange_bounded(stream, op, body, deadline, maximum, true);
        }
        if let Some(budget) = s23_request_budget(&self.endpoint, self.capacity, op) {
            admitted_deadline(budget)?;
            let stream = connect_owner_nonblocking(&self.endpoint)?;
            let deadline = admitted_deadline(budget)?;
            return selected_exchange(stream, op, body, deadline);
        }
        let mut stream = connect_owner_nonblocking(&self.endpoint)?;
        stream
            .set_read_timeout(Some(Duration::from_secs(600)))
            .map_err(|_| Error::Io)?;
        stream
            .set_write_timeout(Some(Duration::from_secs(600)))
            .map_err(|_| Error::Io)?;
        let ambiguous = || {
            if op == 3 || op == 17 {
                Error::UnknownDecision
            } else {
                Error::Unavailable
            }
        };
        stream
            .write_all(REQUEST)
            .and_then(|_| stream.write_all(&[op]))
            .and_then(|_| stream.write_all(&(body.len() as u64).to_be_bytes()))
            .and_then(|_| stream.write_all(body))
            .map_err(|_| ambiguous())?;
        stream
            .shutdown(std::net::Shutdown::Write)
            .map_err(|_| ambiguous())?;
        let mut magic = vec![0; RESPONSE.len()];
        stream.read_exact(&mut magic).map_err(|_| ambiguous())?;
        if magic != RESPONSE {
            return Err(Error::Protocol);
        }
        let mut status = [0];
        stream.read_exact(&mut status).map_err(|_| ambiguous())?;
        let mut length = [0; 8];
        stream.read_exact(&mut length).map_err(|_| ambiguous())?;
        let length = usize::try_from(u64::from_be_bytes(length)).map_err(|_| Error::Protocol)?;
        if length > MAX_RESPONSE {
            return Err(Error::Protocol);
        }
        let mut out = vec![0; length];
        stream.read_exact(&mut out).map_err(|_| ambiguous())?;
        let mut tail = [0];
        if stream.read(&mut tail).map_err(|_| ambiguous())? != 0 {
            return Err(Error::Protocol);
        }
        status_result(status[0])?;
        Ok(out)
    }
}
fn selected_exchange(
    stream: UnixStream,
    op: u8,
    body: &[u8],
    deadline: Instant,
) -> Result<Vec<u8>> {
    selected_exchange_bounded(stream, op, body, deadline, MAX_RESPONSE, false)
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
) -> Result<Vec<u8>> {
    let started = Instant::now();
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
            Ok(_) => return Err(Error::Protocol),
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
        let result = self
            .request(3, &request)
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
        let mut r = Reader::new(&raw);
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
    fn before_materialize(&self, candidate: &NativeBinding) -> Result<()> {
        if !self.request(4, &candidate.encode())?.is_empty() {
            return Err(Error::Protocol);
        }
        Ok(())
    }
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
    let n = if capacity.is_extended_local() {
        usize::from(u16::from_be_bytes(
            r.take(2)?.try_into().map_err(|_| Error::Protocol)?,
        ))
    } else {
        usize::from(r.byte()?)
    };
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
        if capacity == Capacity::S28LocalV1 {
            raw.extend(count.to_be_bytes());
        } else {
            raw.push(u8::try_from(count).unwrap());
        }
        for _ in 0..count {
            raw.extend(1u32.to_be_bytes());
            raw.push(2);
        }
        raw
    }

    #[test]
    fn s28_complete_suffix_uses_authenticated_capacity_and_preserves_old_bound() {
        let current = Capacity::S28LocalV1;
        for count in [69, 132, 256, (current.max_transactions() * 3) as u16] {
            let frame = suffix_frame(count, current);
            assert_eq!(
                observation(&frame, current).unwrap().suffix.len(),
                usize::from(count)
            );
            for old in [Capacity::Legacy, Capacity::S18LabV1] {
                assert!(observation(&frame, old).is_err());
            }
        }
        for old in [Capacity::Legacy, Capacity::S18LabV1] {
            let frame = suffix_frame(48, old);
            assert!(observation(&frame, old).is_ok());
            assert!(observation(&frame, current).is_err());
            assert!(observation(&suffix_frame(49, old), old).is_err());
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
        for old in [Capacity::Legacy, Capacity::S18LabV1] {
            assert!(observations(&outer, old).is_err());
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

    #[test]
    fn archive_admission_preserves_j3_and_requires_explicit_bounded_j4() {
        // C: codec admission boundaries, not native financial verification.
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-codec-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let legacy = UnixTransport::new(&endpoint).unwrap();
        assert_eq!(legacy.archive_codec, ArchiveCodec::J3);
        for capacity in [Capacity::Legacy, Capacity::S18LabV1] {
            let original = UnixTransport::new_for_capacity(&endpoint, capacity).unwrap();
            assert_eq!(original.archive_codec, ArchiveCodec::J3);
            assert_eq!(original.check_archive_admission(1_300_000, 4096), Ok(()));
            assert_eq!(
                original.check_archive_admission(1_300_001, 4096),
                Err(Error::Guarded)
            );
            assert_eq!(
                original.check_archive_admission(1_302_984, 1537),
                Err(Error::Guarded)
            );
        }
        assert!(matches!(
            UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint,
                Capacity::Legacy,
                ArchiveCodec::J4
            ),
            Err(Error::Guarded)
        ));
        let selected = UnixTransport::new_for_capacity_with_archive_codec(
            &endpoint,
            Capacity::S18LabV1,
            ArchiveCodec::J4,
        )
        .unwrap();
        assert_eq!(selected.check_archive_admission(1_302_984, 1537), Ok(()));
        assert_eq!(selected.check_archive_admission(1_304_372, 4096), Ok(()));
        assert_eq!(
            selected.check_archive_admission(1_304_373, 4096),
            Err(Error::Guarded)
        );
        for codec in [ArchiveCodec::J3, ArchiveCodec::J4] {
            for lengths in [(0, 1), (1, 0), (1, 4097)] {
                assert_eq!(
                    codec.check_archive_admission(lengths.0, lengths.1),
                    Err(Error::Guarded)
                );
            }
        }
        // Even direct transport publication refuses before touching a provider.
        // The authority and joint-head additionally enforce this same pure
        // admission before a new publication WAL can be retained.
        let archive = vec![0u8; 1_304_373];
        let binding = NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 1,
            archive_digest: [5; 32],
            archive_length: archive.len() as u64,
        };
        assert!(matches!(
            selected.publish(&binding, &[0; 1537], &archive),
            Err(Error::Guarded)
        ));
        assert!(matches!(
            legacy.publish(&binding, &[0; 1537], &archive),
            Err(Error::Guarded)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn archive_admission_j5_is_explicit_and_preserves_predecessor_bounds() {
        // C: selected codec boundaries, not financial/protection evidence.
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-j5-codec-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        let original = UnixTransport::new_for_capacity(&endpoint, Capacity::S18LabV1).unwrap();
        assert_eq!(original.archive_codec, ArchiveCodec::J3);
        for codec in [ArchiveCodec::J3, ArchiveCodec::J4] {
            let old = UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint,
                Capacity::S18LabV1,
                codec,
            )
            .unwrap();
            assert_eq!(
                old.check_archive_admission(codec.raw_archive_limit(), 4096),
                Ok(())
            );
            assert_eq!(
                old.check_archive_admission(codec.raw_archive_limit() + 1, 4096),
                Err(Error::Guarded)
            );
            assert_eq!(
                old.check_archive_admission(1_322_851, 1537),
                Err(Error::Guarded)
            );
            assert_eq!(codec.sealed_stream_limit(), 1_500_000);
        }
        assert!(matches!(
            UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint,
                Capacity::Legacy,
                ArchiveCodec::J5,
            ),
            Err(Error::Guarded)
        ));
        let selected = UnixTransport::new_for_capacity_with_archive_codec(
            &endpoint,
            Capacity::S18LabV1,
            ArchiveCodec::J5,
        )
        .unwrap();
        assert_eq!(ArchiveCodec::J5.raw_archive_limit(), 1_367_352);
        assert_eq!(ArchiveCodec::J5.sealed_stream_limit(), 1_572_864);
        assert_eq!(selected.check_archive_admission(1_322_851, 1537), Ok(()));
        assert_eq!(selected.check_archive_admission(1_367_352, 4096), Ok(()));
        for (archive, descriptor) in [(1_367_353, 4096), (1, 4097), (0, 1), (1, 0)] {
            assert_eq!(
                selected.check_archive_admission(archive, descriptor),
                Err(Error::Guarded)
            );
        }
        let archive = vec![0u8; 1_367_353];
        let binding = NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 2,
            archive_digest: [5; 32],
            archive_length: archive.len() as u64,
        };
        assert!(matches!(
            selected.publish(&binding, &[0; 1537], &archive),
            Err(Error::Guarded)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn archive_admission_j6_is_explicit_and_preserves_predecessor_bounds() {
        // C: pure codec admission and refusal before provider contact.
        let root = std::env::temp_dir().canonicalize().unwrap().join(format!(
            "pndr-j6-codec-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let scratch = Scratch(root);
        let endpoint = scratch.0.join("c.sock");
        let listener = UnixListener::bind(&endpoint).unwrap();
        fs::set_permissions(&endpoint, fs::Permissions::from_mode(0o600)).unwrap();
        listener.set_nonblocking(true).unwrap();
        assert_eq!(
            UnixTransport::new_for_capacity(&endpoint, Capacity::S18LabV1)
                .unwrap()
                .archive_codec,
            ArchiveCodec::J3
        );
        for codec in [ArchiveCodec::J3, ArchiveCodec::J4, ArchiveCodec::J5] {
            assert_eq!(
                codec.check_archive_admission(codec.raw_archive_limit(), 4096),
                Ok(())
            );
            assert_eq!(
                codec.check_archive_admission(codec.raw_archive_limit() + 1, 4096),
                Err(Error::Guarded)
            );
            assert_eq!(
                codec.check_archive_admission(1_516_887, 1537),
                Err(Error::Guarded)
            );
        }
        assert!(matches!(
            UnixTransport::new_for_capacity_with_archive_codec(
                &endpoint,
                Capacity::Legacy,
                ArchiveCodec::J6,
            ),
            Err(Error::Guarded)
        ));
        let selected = UnixTransport::new_for_capacity_with_archive_codec(
            &endpoint,
            Capacity::S18LabV1,
            ArchiveCodec::J6,
        )
        .unwrap();
        assert_eq!(ArchiveCodec::J6.raw_archive_limit(), 1_516_887);
        assert_eq!(ArchiveCodec::J6.sealed_stream_limit(), 1_638_400);
        assert_eq!(selected.check_archive_admission(1_516_887, 4096), Ok(()));
        for (archive, descriptor) in [(1_516_888, 4096), (1, 4097), (0, 1), (1, 0)] {
            assert_eq!(
                selected.check_archive_admission(archive, descriptor),
                Err(Error::Guarded)
            );
        }
        let archive = vec![0u8; 1_516_888];
        let binding = NativeBinding {
            parent: [0; 32],
            head: [1; 32],
            private_manifest: [2; 32],
            public_record: [3; 32],
            command: [4; 32],
            command_kind: 2,
            archive_digest: [5; 32],
            archive_length: archive.len() as u64,
        };
        assert!(matches!(
            selected.publish(&binding, &[0; 1537], &archive),
            Err(Error::Guarded)
        ));
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            std::io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn s23_budgets_require_exact_endpoint_capacity_and_operation() {
        let root = Path::new(S23_ROOT);
        for name in [
            "p/c.sock",
            "p2/c.sock",
            "s/c.sock",
            "rescue-01/p/c.sock",
            "rescue-01/s/c.sock",
            "rescue-01/j2/c.sock",
            "rescue-01/j3/c.sock",
        ] {
            assert_eq!(
                s23_request_budget(&root.join(name), Capacity::S18LabV1, 3),
                Some(Duration::from_secs(if name == "rescue-01/p/c.sock" {
                    1810
                } else {
                    910
                }))
            );
            assert_eq!(
                s23_request_budget(&root.join(name), Capacity::S18LabV1, 32),
                Some(Duration::from_secs(if name == "rescue-01/s/c.sock" {
                    1810
                } else {
                    910
                }))
            );
            for op in [1, 2, 17, 18, 19, 20, 21, 23, 33, 34] {
                assert_eq!(
                    s23_request_budget(&root.join(name), Capacity::S18LabV1, op),
                    Some(Duration::from_secs(
                        if name == "rescue-01/p/c.sock" && matches!(op, 17 | 21)
                            || name == "rescue-01/s/c.sock" && op == 33
                        {
                            1810
                        } else {
                            610
                        }
                    ))
                );
            }
            for op in [4, 24] {
                assert_eq!(
                    s23_request_budget(&root.join(name), Capacity::S18LabV1, op),
                    Some(Duration::from_secs(130))
                );
            }
            assert_eq!(
                s23_request_budget(&root.join(name), Capacity::Legacy, 3),
                None
            );
        }
        for name in [
            "p/c.sock/extra",
            "p3/c.sock",
            "rescue-01/p2/c.sock",
            "rescue-01/j1/c.sock",
            "rescue-01/j4/c.sock",
            "rescue-01/j20/c.sock",
            "rescue-02/j2/c.sock",
            "j2/c.sock",
            "rescue-01/j2/other.sock",
            "rescue-01/j2/c.sock/extra",
            "rescue-01/j2/./c.sock",
            "rescue-01/j2//c.sock",
            "rescue-01/j2/../j2/c.sock",
            "rescue-01/j30/c.sock",
            "rescue-02/j3/c.sock",
            "j3/c.sock",
            "rescue-01/j3/other.sock",
            "rescue-01/j3/c.sock/extra",
            "rescue-01/j3/./c.sock",
            "rescue-01/j3//c.sock",
            "rescue-01/j3/../j3/c.sock",
            "rescue-02/p/c.sock",
            "rescue-01/p/../p/c.sock",
            "p/./c.sock",
            "p//c.sock",
            "p/other.sock",
        ] {
            assert_eq!(
                s23_request_budget(&root.join(name), Capacity::S18LabV1, 3),
                None
            );
        }
        assert_eq!(
            s23_request_budget(Path::new("p/c.sock"), Capacity::S18LabV1, 3),
            None
        );
    }

    #[test]
    fn s23_publication_budget_requires_complete_parent_allowance() {
        let endpoint = Path::new(S23_ROOT).join("rescue-01/p/c.sock");
        let budget = s23_request_budget(&endpoint, Capacity::S18LabV1, 3).unwrap();
        assert_eq!(budget, Duration::from_secs(1810));
        let now = Instant::now();
        {
            let _short = request_deadline_scope(now + Duration::from_secs(1809));
            assert_eq!(admitted_deadline(budget), Err(Error::Unavailable));
        }
        {
            let _parent = request_deadline_scope(now + Duration::from_secs(21600));
            assert!(admitted_deadline(budget).is_ok());
            let short = now + Duration::from_secs(1809);
            let _short = request_deadline_scope(short);
            let _cannot_widen = request_deadline_scope(now + Duration::from_secs(3300));
            assert_eq!(current_request_deadline(), Some(short));
            assert_eq!(admitted_deadline(budget), Err(Error::Unavailable));
        }
    }
    #[test]
    fn s28_full_workload_budgets_require_full_fit_in_original_parent() {
        assert!(current_request_deadline().is_none());
        for op in 0..=u8::MAX {
            if !matches!(op, 3 | 17) {
                assert_eq!(s28_request_budget(op), Duration::from_secs(120));
            }
        }
        for op in [3, 17] {
            let budget = s28_request_budget(op);
            assert_eq!(budget, Duration::from_secs(600));
            let now = Instant::now();
            {
                let _short = request_deadline_scope(now + Duration::from_secs(119));
                assert_eq!(admitted_s28_deadline(op), Err(Error::Unavailable));
            }
            {
                let _parent = request_deadline_scope(now + Duration::from_secs(121));
                assert_eq!(admitted_s28_deadline(op), Err(Error::Unavailable));
                assert!(admitted_s28_deadline(24).is_ok());
            }
            {
                let parent = now + Duration::from_secs(601);
                let _parent = request_deadline_scope(parent);
                assert!(admitted_s28_deadline(op).unwrap() <= parent);
                let short = now + Duration::from_secs(119);
                let _short = request_deadline_scope(short);
                let _cannot_widen = request_deadline_scope(now + Duration::from_secs(3300));
                assert_eq!(current_request_deadline(), Some(short));
                assert_eq!(admitted_s28_deadline(op), Err(Error::Unavailable));
            }
            assert!(current_request_deadline().is_none());
            assert_eq!(s28_request_budget(op), budget);
        }
    }
    #[test]
    fn s23_retained_financial_budget_is_exact_and_requires_full_parent() {
        let root = Path::new(S23_ROOT);
        for op in [3, 17, 21] {
            let budget =
                s23_request_budget(&root.join("rescue-01/p/c.sock"), Capacity::S18LabV1, op)
                    .unwrap();
            assert_eq!(budget, Duration::from_secs(1810));
            for name in ["p/c.sock", "rescue-01/s/c.sock", "rescue-01/j3/c.sock"] {
                assert_eq!(
                    s23_request_budget(&root.join(name), Capacity::S18LabV1, op),
                    Some(Duration::from_secs(if op == 3 { 910 } else { 610 }))
                );
            }
            assert_eq!(
                s23_request_budget(&root.join("rescue-01/p/c.sock"), Capacity::Legacy, op),
                None
            );
            let now = Instant::now();
            {
                let _ample = request_deadline_scope(now + Duration::from_secs(21600));
                assert!(admitted_deadline(budget).is_ok());
            }
            let _short = request_deadline_scope(now + Duration::from_secs(1809));
            let _cannot_widen = request_deadline_scope(now + Duration::from_secs(10800));
            assert_eq!(admitted_deadline(budget), Err(Error::Unavailable));
            assert!(admitted_deadline(Duration::from_secs(610)).is_ok());
        }
        for op in [32, 33] {
            assert_eq!(
                s23_request_budget(&root.join("rescue-01/s/c.sock"), Capacity::S18LabV1, op),
                Some(Duration::from_secs(1810))
            );
            for name in ["s/c.sock", "rescue-01/p/c.sock", "rescue-01/j3/c.sock"] {
                assert_eq!(
                    s23_request_budget(&root.join(name), Capacity::S18LabV1, op),
                    Some(Duration::from_secs(if op == 32 { 910 } else { 610 }))
                );
            }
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
        for op in [3, 17, 23] {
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
            let result = selected_exchange(client, op, &[], start + Duration::from_millis(80));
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
        let result = UnixTransport::new(&endpoint)
            .and_then(|transport| transport.lookup_escapes([1; 32], [2; 32]));
        server.join().map_err(|_| Error::Io)??;
        result
    }

    #[test]
    fn publication_statement_read_bound_uses_selected_capacity() {
        let statement = vec![0; Capacity::Legacy.max_statement() + 1];
        let mut raw = (statement.len() as u32).to_be_bytes().to_vec();
        raw.extend(&statement);
        raw.push(5);
        for _ in 0..5 {
            raw.extend(0u32.to_be_bytes());
        }
        assert!(matches!(
            publication(&raw, Capacity::Legacy),
            Err(Error::Protocol)
        ));
        // Transport returns bounded DATA; Authority still authenticates its contents.
        assert_eq!(
            publication(&raw, Capacity::S18LabV1).unwrap().statement,
            statement
        );
        let over = (Capacity::S18LabV1.max_statement() as u32 + 1).to_be_bytes();
        assert!(matches!(
            publication(&over, Capacity::S18LabV1),
            Err(Error::Protocol)
        ));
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
