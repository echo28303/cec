//! Explicit, fail-closed PrivateTorV1 SOCKS transport. No resolver, environment
//! proxy discovery, direct-network fallback, or application protocol lives here.
//!
//! A caller must obtain `AuthenticatedRoute` fields from independently verified
//! enrollment/contact/directory authority, and independently supply the expected
//! application binding to `PrivateEndpoint::checked`. This module validates onion
//! syntax and the v3 version byte, **not the SHA3 onion checksum**; the canonical
//! authenticated pin and Tor's onion-address validation remain required. Transport
//! identity never replaces application authentication or operation authorization.
//!
//! Each connection requires RFC1929 authentication with fresh random nonfinancial
//! tokens. Configure the selected Tor Unix SOCKS listener with `IsolateSOCKSAuth`.
//! This is stream-isolation input, not a claim of universal circuit unlinkability.
//! Success only means SOCKS CONNECT completed; it proves no application delivery,
//! finality, Tor protocol qualification, or absence of timing/metadata leakage.
//! Only a timeout before the first CONNECT-reply byte or a fully validated
//! host-unreachable reply (REP 4), after successful SOCKS authentication and a
//! complete CONNECT write, permits a fresh isolated attempt.
//! All attempts share the configured deadline; application bytes are never retried.

use std::fmt;
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::unix::fs::{FileTypeExt, MetadataExt};
use std::os::unix::net::UnixStream;
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

const MAX_CONNECT_ATTEMPTS: usize = 3;
const CONNECT_ATTEMPT_TIMEOUT: Duration = Duration::from_secs(30);

/// Closed RFC1928 failure codes, available only after a complete bounded reply.
/// These wire statuses contain no destination or application information.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(u8)]
pub enum SocksReply {
    GeneralFailure = 1,
    NotAllowed = 2,
    NetworkUnreachable = 3,
    HostUnreachable = 4,
    ConnectionRefused = 5,
    TtlExpired = 6,
    CommandUnsupported = 7,
    AddressUnsupported = 8,
}
impl SocksReply {
    pub fn code(self) -> u8 {
        self as u8
    }
    fn from_code(code: u8) -> Option<Self> {
        Some(match code {
            1 => Self::GeneralFailure,
            2 => Self::NotAllowed,
            3 => Self::NetworkUnreachable,
            4 => Self::HostUnreachable,
            5 => Self::ConnectionRefused,
            6 => Self::TtlExpired,
            7 => Self::CommandUnsupported,
            8 => Self::AddressUnsupported,
            _ => return None,
        })
    }
}

/// Fixed, secret-safe classes. Do not attach socket paths, endpoints or OS errors.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum PrivateTransportError {
    Disabled,
    InvalidConfiguration,
    InvalidRoute,
    BindingMismatch,
    OperationNotAllowed,
    UnsafeSocket,
    Unavailable,
    DeadlineExceeded,
    EntropyUnavailable,
    MalformedReply,
    AuthenticationFailed,
    DestinationRefused(SocksReply),
    HandshakeIo,
}

impl fmt::Display for PrivateTransportError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Disabled => "private_transport_disabled",
            Self::InvalidConfiguration => "private_transport_invalid_configuration",
            Self::InvalidRoute => "private_transport_invalid_route",
            Self::BindingMismatch => "private_transport_binding_mismatch",
            Self::OperationNotAllowed => "private_transport_operation_not_allowed",
            Self::UnsafeSocket => "private_transport_unsafe_socket",
            Self::Unavailable => "private_transport_unavailable",
            Self::DeadlineExceeded => "private_transport_deadline_exceeded",
            Self::EntropyUnavailable => "private_transport_entropy_unavailable",
            Self::MalformedReply => "private_transport_malformed_reply",
            Self::AuthenticationFailed => "private_transport_authentication_failed",
            Self::DestinationRefused(_) => "private_transport_destination_refused",
            Self::HandshakeIo => "private_transport_handshake_io",
        })
    }
}

impl std::error::Error for PrivateTransportError {}
impl PrivateTransportError {
    /// None means that no complete validated negative SOCKS reply is attached.
    pub fn socks_reply(self) -> Option<SocksReply> {
        match self {
            Self::DestinationRefused(reply) => Some(reply),
            _ => None,
        }
    }
}

/// Merely compiling the transport cannot select or activate it.
#[derive(Clone, Default)]
pub enum TransportPolicy {
    #[default]
    Disabled,
    LoopbackDevelopment,
    PrivateTorV1(PrivateTorConfig),
}

#[derive(Clone)]
pub struct AllowedOperation {
    operation: String,
    path: String,
}

impl AllowedOperation {
    pub fn new(operation: &str, path: &str) -> Result<Self, PrivateTransportError> {
        if !valid_label(operation) || !valid_path(path) {
            return Err(PrivateTransportError::InvalidRoute);
        }
        Ok(Self {
            operation: operation.to_owned(),
            path: path.to_owned(),
        })
    }
}

/// Explicit input from the caller's existing independently authenticated trust
/// root. Construction is not an authentication event. Never fill these fields
/// from an unverified response, a redirect, or an unbound latest locator.
#[derive(Clone)]
pub struct AuthenticatedRoute {
    network_context: [u8; 32],
    service_identity: [u8; 32],
    role: String,
    hostname: String,
    port: u16,
    allowed_operations: Vec<AllowedOperation>,
}

impl AuthenticatedRoute {
    pub fn new(
        network_context: [u8; 32],
        service_identity: [u8; 32],
        role: &str,
        hostname: &str,
        port: u16,
        allowed_operations: Vec<AllowedOperation>,
    ) -> Result<Self, PrivateTransportError> {
        if !valid_label(role)
            || !canonical_v3_onion(hostname)
            || port == 0
            || allowed_operations.is_empty()
            || allowed_operations.len() > 256
        {
            return Err(PrivateTransportError::InvalidRoute);
        }
        Ok(Self {
            network_context,
            service_identity,
            role: role.to_owned(),
            hostname: hostname.to_owned(),
            port,
            allowed_operations,
        })
    }
}

/// A single exact authorized application operation, not an arbitrary URL proxy.
#[derive(Clone)]
pub struct PrivateEndpoint {
    route: AuthenticatedRoute,
    operation: String,
    path: String,
}

impl PrivateEndpoint {
    pub fn checked(
        route: AuthenticatedRoute,
        expected_network_context: &[u8; 32],
        expected_service_identity: &[u8; 32],
        expected_role: &str,
        operation: &str,
        path: &str,
    ) -> Result<Self, PrivateTransportError> {
        if route.network_context != *expected_network_context
            || route.service_identity != *expected_service_identity
            || route.role != expected_role
        {
            return Err(PrivateTransportError::BindingMismatch);
        }
        if !route
            .allowed_operations
            .iter()
            .any(|allowed| allowed.operation == operation && allowed.path == path)
        {
            return Err(PrivateTransportError::OperationNotAllowed);
        }
        Ok(Self {
            route,
            operation: operation.to_owned(),
            path: path.to_owned(),
        })
    }

    pub fn hostname(&self) -> &str {
        &self.route.hostname
    }

    pub fn port(&self) -> u16 {
        self.route.port
    }

    pub fn operation(&self) -> &str {
        &self.operation
    }

    pub fn role(&self) -> &str {
        &self.route.role
    }

    pub fn path(&self) -> &str {
        &self.path
    }
}

/// Explicit absolute Unix socket and a finite whole-connect/handshake deadline.
/// Configuration contains no ambient environment or proxy fallback selection.
#[derive(Clone)]
pub struct PrivateTorConfig {
    socks_socket: PathBuf,
    handshake_timeout: Duration,
}

impl PrivateTorConfig {
    pub fn handshake_timeout(&self) -> Duration {
        self.handshake_timeout
    }

    /// Inspect the currently configured SOCKS path without dialing it.
    pub fn check_socket_available(&self) -> Result<(), PrivateTransportError> {
        checked_socket(&self.socks_socket).map(|_| ())
    }

    pub fn new(
        socks_socket: impl Into<PathBuf>,
        handshake_timeout: Duration,
    ) -> Result<Self, PrivateTransportError> {
        let socks_socket = socks_socket.into();
        if !socks_socket.is_absolute()
            || socks_socket
                .components()
                .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
            || handshake_timeout.is_zero()
            || Instant::now().checked_add(handshake_timeout).is_none()
        {
            return Err(PrivateTransportError::InvalidConfiguration);
        }
        Ok(Self {
            socks_socket,
            handshake_timeout,
        })
    }

    /// Returns only after authenticated SOCKS CONNECT success. The stream has
    /// blocking mode and no residual handshake timeouts; the application must set
    /// its own bounded request I/O deadlines. Async callers set nonblocking mode
    /// before `tokio::net::UnixStream::from_std` inside their runtime.
    pub fn connect(&self, endpoint: &PrivateEndpoint) -> Result<UnixStream, PrivateTransportError> {
        let deadline = Instant::now()
            .checked_add(self.handshake_timeout)
            .ok_or(PrivateTransportError::InvalidConfiguration)?;
        self.connect_until(endpoint, deadline, CONNECT_ATTEMPT_TIMEOUT, |_| Ok(()))
    }

    /// A parent's absolute deadline caps every attempt, including time spent
    /// waiting for a blocking worker. This never grants a new handshake budget.
    pub fn connect_before(
        &self,
        endpoint: &PrivateEndpoint,
        parent_deadline: Instant,
    ) -> Result<UnixStream, PrivateTransportError> {
        self.connect_before_guarded(endpoint, parent_deadline, |_| Ok(()))
    }

    pub(crate) fn connect_before_guarded(
        &self,
        endpoint: &PrivateEndpoint,
        parent_deadline: Instant,
        guard: impl FnMut(Instant) -> Result<(), PrivateTransportError>,
    ) -> Result<UnixStream, PrivateTransportError> {
        let deadline = Instant::now()
            .checked_add(self.handshake_timeout)
            .ok_or(PrivateTransportError::InvalidConfiguration)?
            .min(parent_deadline);
        self.connect_until(endpoint, deadline, CONNECT_ATTEMPT_TIMEOUT, guard)
    }

    fn connect_until(
        &self,
        endpoint: &PrivateEndpoint,
        deadline: Instant,
        attempt_timeout: Duration,
        mut guard: impl FnMut(Instant) -> Result<(), PrivateTransportError>,
    ) -> Result<UnixStream, PrivateTransportError> {
        let mut exhausted = PrivateTransportError::DeadlineExceeded;
        for _ in 0..MAX_CONNECT_ATTEMPTS {
            remaining(deadline)?;
            let attempt_deadline = Instant::now()
                .checked_add(attempt_timeout)
                .ok_or(PrivateTransportError::InvalidConfiguration)?
                .min(deadline);
            // Recheck the same explicit socket and peer on every attempt. No
            // destination, route, trust pin or transport fallback is selected.
            let identity = checked_socket(&self.socks_socket)?;
            guard(attempt_deadline)?;
            let mut stream = platform::connect(&self.socks_socket, attempt_deadline)?;
            let after = checked_socket(&self.socks_socket)?;
            if identity != after || !platform::same_uid_peer(&stream)? {
                return Err(PrivateTransportError::UnsafeSocket);
            }
            match handshake(&mut stream, endpoint, attempt_deadline, &mut guard) {
                Ok(()) => {
                    stream
                        .set_read_timeout(None)
                        .and_then(|()| stream.set_write_timeout(None))
                        .map_err(|_| PrivateTransportError::HandshakeIo)?;
                    return Ok(stream);
                }
                Err(HandshakeFailure::Terminal(error)) => return Err(error),
                Err(HandshakeFailure::HostUnreachable) => {
                    exhausted =
                        PrivateTransportError::DestinationRefused(SocksReply::HostUnreachable);
                    drop(stream);
                }
                Err(HandshakeFailure::ConnectReplyTimeout) => {
                    exhausted = PrivateTransportError::DeadlineExceeded;
                    // A running blocking worker never overlaps another
                    // attempt: close this socket here before reconnecting.
                    drop(stream);
                }
            }
        }
        Err(exhausted)
    }
}

fn valid_label(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 128
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || b"-_.:".contains(&byte))
}

fn valid_path(value: &str) -> bool {
    value.starts_with('/')
        && !value.starts_with("//")
        && value.len() <= 4096
        && value
            .bytes()
            .all(|byte| (0x21..=0x7e).contains(&byte) && byte != b'#')
}

fn canonical_v3_onion(hostname: &str) -> bool {
    let Some(label) = hostname.strip_suffix(".onion") else {
        return false;
    };
    if label.len() != 56 {
        return false;
    }
    // Decode the exact 35-byte v3 representation (key, checksum, version).
    // No cryptographic checksum is invented here; see the module contract.
    let mut accumulator = 0_u16;
    let mut bits = 0_u8;
    let mut last = 0_u8;
    for byte in label.bytes() {
        let value = match byte {
            b'a'..=b'z' => byte - b'a',
            b'2'..=b'7' => byte - b'2' + 26,
            _ => return false,
        };
        accumulator = (accumulator << 5) | u16::from(value);
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            last = (accumulator >> bits) as u8;
            accumulator &= (1_u16 << bits) - 1;
        }
    }
    bits == 0 && last == 3
}

fn checked_socket(path: &Path) -> Result<(u64, u64), PrivateTransportError> {
    let mut cursor = PathBuf::new();
    for component in path.components() {
        cursor.push(component);
        let metadata = fs::symlink_metadata(&cursor).map_err(|error| {
            if error.kind() == io::ErrorKind::NotFound {
                PrivateTransportError::Unavailable
            } else {
                PrivateTransportError::UnsafeSocket
            }
        })?;
        if metadata.file_type().is_symlink() {
            return Err(PrivateTransportError::UnsafeSocket);
        }
    }
    let parent = path.parent().ok_or(PrivateTransportError::UnsafeSocket)?;
    let parent = fs::symlink_metadata(parent).map_err(|_| PrivateTransportError::UnsafeSocket)?;
    let socket = fs::symlink_metadata(path).map_err(|_| PrivateTransportError::UnsafeSocket)?;
    let uid = platform::effective_uid();
    if !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o077 != 0
        || !socket.file_type().is_socket()
        || socket.uid() != uid
        || socket.mode() & 0o077 != 0
    {
        return Err(PrivateTransportError::UnsafeSocket);
    }
    Ok((socket.dev(), socket.ino()))
}

fn remaining(deadline: Instant) -> Result<Duration, PrivateTransportError> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|value| !value.is_zero())
        .ok_or(PrivateTransportError::DeadlineExceeded)
}

fn io_class(error: io::Error) -> PrivateTransportError {
    match error.kind() {
        io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock => {
            PrivateTransportError::DeadlineExceeded
        }
        io::ErrorKind::UnexpectedEof => PrivateTransportError::MalformedReply,
        _ => PrivateTransportError::HandshakeIo,
    }
}

fn read_exact(
    stream: &mut UnixStream,
    mut bytes: &mut [u8],
    deadline: Instant,
) -> Result<(), PrivateTransportError> {
    while !bytes.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(io_class)?;
        match stream.read(bytes) {
            Ok(0) => return Err(PrivateTransportError::MalformedReply),
            Ok(count) => bytes = &mut bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_class(error)),
        }
    }
    Ok(())
}

fn write_all(
    stream: &mut UnixStream,
    mut bytes: &[u8],
    deadline: Instant,
) -> Result<(), PrivateTransportError> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(io_class)?;
        match stream.write(bytes) {
            Ok(0) => return Err(PrivateTransportError::HandshakeIo),
            Ok(count) => bytes = &bytes[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error) => return Err(io_class(error)),
        }
    }
    Ok(())
}

enum HandshakeFailure {
    Terminal(PrivateTransportError),
    ConnectReplyTimeout,
    HostUnreachable,
}

impl From<PrivateTransportError> for HandshakeFailure {
    fn from(error: PrivateTransportError) -> Self {
        Self::Terminal(error)
    }
}

fn first_connect_reply(stream: &mut UnixStream, deadline: Instant) -> Result<u8, HandshakeFailure> {
    let mut first = [0_u8; 1];
    loop {
        // Deadline/setup failures are terminal. Only an actual timed-out read
        // at this precise stage authorizes another isolated CONNECT attempt.
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(io_class)?;
        match stream.read(&mut first) {
            Ok(0) => return Err(PrivateTransportError::MalformedReply.into()),
            Ok(_) => return Ok(first[0]),
            Err(error) if error.kind() == io::ErrorKind::Interrupted => continue,
            Err(error)
                if matches!(
                    error.kind(),
                    io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock
                ) =>
            {
                return Err(HandshakeFailure::ConnectReplyTimeout);
            }
            Err(error) => return Err(io_class(error).into()),
        }
    }
}

fn handshake(
    stream: &mut UnixStream,
    endpoint: &PrivateEndpoint,
    deadline: Instant,
    guard: &mut impl FnMut(Instant) -> Result<(), PrivateTransportError>,
) -> Result<(), HandshakeFailure> {
    let mut random = [0_u8; 32];
    File::open("/dev/urandom")
        .and_then(|mut file| file.read_exact(&mut random))
        .map_err(|_| PrivateTransportError::EntropyUnavailable)?;
    let mut credentials = [0_u8; 67];
    credentials[0] = 1;
    credentials[1] = 32;
    credentials[34] = 32;
    const HEX: &[u8; 16] = b"0123456789abcdef";
    for (index, byte) in random.iter().enumerate() {
        let offset = if index < 16 {
            2 + index * 2
        } else {
            35 + (index - 16) * 2
        };
        credentials[offset] = HEX[usize::from(byte >> 4)];
        credentials[offset + 1] = HEX[usize::from(byte & 15)];
    }
    write_all(stream, &[5, 1, 2], deadline)?;
    let mut reply = [0_u8; 2];
    read_exact(stream, &mut reply, deadline)?;
    if reply[0] != 5 {
        return Err(PrivateTransportError::MalformedReply.into());
    }
    if reply[1] != 2 {
        return Err(PrivateTransportError::AuthenticationFailed.into());
    }
    write_all(stream, &credentials, deadline)?;
    read_exact(stream, &mut reply, deadline)?;
    if reply[0] != 1 {
        return Err(PrivateTransportError::MalformedReply.into());
    }
    if reply[1] != 0 {
        return Err(PrivateTransportError::AuthenticationFailed.into());
    }
    let hostname = endpoint.hostname().as_bytes();
    let mut connect = Vec::with_capacity(7 + hostname.len());
    connect.extend_from_slice(&[5, 1, 0, 3, hostname.len() as u8]);
    connect.extend_from_slice(hostname);
    connect.extend_from_slice(&endpoint.port().to_be_bytes());
    guard(deadline)?;
    write_all(stream, &connect, deadline)?;
    let mut header = [0_u8; 4];
    // A timeout after any reply byte is terminal. Only a complete validated
    // REP 4 reply can permit another attempt after this one-byte wait.
    header[0] = first_connect_reply(stream, deadline)?;
    read_exact(stream, &mut header[1..], deadline)?;
    if header[0] != 5 || header[2] != 0 || header[1] > 8 {
        return Err(PrivateTransportError::MalformedReply.into());
    }
    let address_length = match header[3] {
        1 => 4,
        4 => 16,
        3 => {
            let mut length = [0_u8; 1];
            read_exact(stream, &mut length, deadline)?;
            if length[0] == 0 {
                return Err(PrivateTransportError::MalformedReply.into());
            }
            usize::from(length[0])
        }
        _ => return Err(PrivateTransportError::MalformedReply.into()),
    };
    // BND.ADDR is consumed only for framing, never used as a destination.
    let mut bound = [0_u8; 257];
    read_exact(stream, &mut bound[..address_length + 2], deadline)?;
    remaining(deadline)?;
    if let Some(reply) = SocksReply::from_code(header[1]) {
        if reply == SocksReply::HostUnreachable {
            return Err(HandshakeFailure::HostUnreachable);
        }
        return Err(PrivateTransportError::DestinationRefused(reply).into());
    }
    Ok(())
}

// Linux ABI calls avoid an unbounded blocking UnixStream::connect (e.g. a full
// listener backlog). Only AF_UNIX is ever constructed, including on failures.
#[cfg(target_os = "linux")]
mod platform {
    use super::*;
    use std::os::fd::{AsRawFd, FromRawFd, OwnedFd};
    use std::os::unix::ffi::OsStrExt;

    #[repr(C)]
    struct SockAddrUn {
        family: u16,
        path: [u8; 108],
    }

    #[repr(C)]
    struct PollFd {
        fd: i32,
        events: i16,
        revents: i16,
    }

    #[repr(C)]
    struct UCred {
        pid: i32,
        uid: u32,
        gid: u32,
    }

    unsafe extern "C" {
        fn socket(domain: i32, kind: i32, protocol: i32) -> i32;
        #[link_name = "connect"]
        fn c_connect(fd: i32, address: *const SockAddrUn, length: u32) -> i32;
        fn poll(fds: *mut PollFd, count: usize, timeout: i32) -> i32;
        fn getsockopt(fd: i32, level: i32, option: i32, value: *mut u8, length: *mut u32) -> i32;
        fn geteuid() -> u32;
    }

    pub(super) fn effective_uid() -> u32 {
        // SAFETY: geteuid has no arguments or memory preconditions.
        unsafe { geteuid() }
    }

    pub(super) fn connect(
        path: &Path,
        deadline: Instant,
    ) -> Result<UnixStream, PrivateTransportError> {
        let bytes = path.as_os_str().as_bytes();
        if bytes.len() >= 108 || bytes.contains(&0) {
            return Err(PrivateTransportError::InvalidConfiguration);
        }
        remaining(deadline)?;
        // SAFETY: constants select AF_UNIX/SOCK_STREAM with CLOEXEC/NONBLOCK.
        let raw = unsafe { socket(1, 1 | 0o2000000 | 0o4000, 0) };
        if raw < 0 {
            return Err(PrivateTransportError::Unavailable);
        }
        // SAFETY: socket returned a newly owned descriptor, adopted exactly once.
        let owned = unsafe { OwnedFd::from_raw_fd(raw) };
        let mut address = SockAddrUn {
            family: 1,
            path: [0; 108],
        };
        address.path[..bytes.len()].copy_from_slice(bytes);
        // SAFETY: address is valid for the supplied family/path/terminator length.
        let result = unsafe { c_connect(raw, &address, (2 + bytes.len() + 1) as u32) };
        if result < 0 {
            let error = io::Error::last_os_error();
            // Linux AF_UNIX EAGAIN means a full backlog: unlike EINPROGRESS it
            // is not a pending connection. Fail closed without reconnect retries.
            if error.raw_os_error() != Some(115) {
                return Err(PrivateTransportError::Unavailable);
            }
            loop {
                let left = remaining(deadline)?;
                let millis = left.as_millis().saturating_add(1).min(i32::MAX as u128) as i32;
                let mut descriptor = PollFd {
                    fd: raw,
                    events: 4,
                    revents: 0,
                };
                // SAFETY: descriptor points to exactly one initialized pollfd.
                let ready = unsafe { poll(&mut descriptor, 1, millis) };
                if ready < 0 {
                    if io::Error::last_os_error().kind() == io::ErrorKind::Interrupted {
                        continue;
                    }
                    return Err(PrivateTransportError::Unavailable);
                }
                if ready == 0 {
                    remaining(deadline)?;
                    continue;
                }
                let mut socket_error = 0_i32;
                let mut length = std::mem::size_of::<i32>() as u32;
                // SAFETY: output storage and length match SO_ERROR's integer ABI.
                let checked = unsafe {
                    getsockopt(
                        raw,
                        1,
                        4,
                        (&mut socket_error as *mut i32).cast(),
                        &mut length,
                    )
                };
                if checked != 0 || length != 4 || socket_error != 0 {
                    return Err(PrivateTransportError::Unavailable);
                }
                break;
            }
        }
        remaining(deadline)?;
        let stream = UnixStream::from(owned);
        stream
            .set_nonblocking(false)
            .map_err(|_| PrivateTransportError::Unavailable)?;
        Ok(stream)
    }

    pub(super) fn same_uid_peer(stream: &UnixStream) -> Result<bool, PrivateTransportError> {
        let mut credentials = UCred {
            pid: 0,
            uid: u32::MAX,
            gid: u32::MAX,
        };
        let mut length = std::mem::size_of::<UCred>() as u32;
        // SAFETY: output storage/length match Linux SO_PEERCRED's struct ucred.
        let result = unsafe {
            getsockopt(
                stream.as_raw_fd(),
                1,
                17,
                (&mut credentials as *mut UCred).cast(),
                &mut length,
            )
        };
        if result != 0 || length != std::mem::size_of::<UCred>() as u32 {
            return Err(PrivateTransportError::UnsafeSocket);
        }
        Ok(credentials.uid == effective_uid())
    }
}

#[cfg(not(target_os = "linux"))]
mod platform {
    use super::*;
    pub(super) fn effective_uid() -> u32 {
        u32::MAX
    }
    pub(super) fn connect(_: &Path, _: Instant) -> Result<UnixStream, PrivateTransportError> {
        Err(PrivateTransportError::Unavailable)
    }
    pub(super) fn same_uid_peer(_: &UnixStream) -> Result<bool, PrivateTransportError> {
        Err(PrivateTransportError::Unavailable)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::os::unix::net::UnixListener;
    use std::sync::atomic::{AtomicU64, Ordering};
    use std::thread;

    // Fake SOCKS peer COMPONENT tests only: no actual Tor protocol claim.
    fn hostname() -> String {
        format!("{}d.onion", "a".repeat(55))
    }

    fn route() -> AuthenticatedRoute {
        AuthenticatedRoute::new(
            [1; 32],
            [2; 32],
            "provider",
            &hostname(),
            80,
            vec![AllowedOperation::new("GET", "/object").unwrap()],
        )
        .unwrap()
    }

    fn endpoint() -> PrivateEndpoint {
        PrivateEndpoint::checked(route(), &[1; 32], &[2; 32], "provider", "GET", "/object").unwrap()
    }

    fn peer<F>(action: F) -> (PrivateTorConfig, thread::JoinHandle<()>, PathBuf)
    where
        F: FnOnce(UnixStream) + Send + 'static,
    {
        peers(move |listener| action(accept_component(&listener)))
    }

    fn peers<F>(action: F) -> (PrivateTorConfig, thread::JoinHandle<()>, PathBuf)
    where
        F: FnOnce(UnixListener) + Send + 'static,
    {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let path = std::env::temp_dir().join(format!(
            "cec-socks-component-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::create_dir(&path).unwrap();
        fs::set_permissions(&path, fs::Permissions::from_mode(0o700)).unwrap();
        let socket = path.join("socks");
        let listener = UnixListener::bind(&socket).unwrap();
        listener.set_nonblocking(true).unwrap();
        fs::set_permissions(&socket, fs::Permissions::from_mode(0o600)).unwrap();
        let worker = thread::spawn(move || action(listener));
        (
            PrivateTorConfig::new(socket, Duration::from_secs(1)).unwrap(),
            worker,
            path,
        )
    }

    fn accept_component(listener: &UnixListener) -> UnixStream {
        let deadline = Instant::now() + Duration::from_secs(2);
        loop {
            match listener.accept() {
                Ok((stream, _)) => {
                    stream.set_nonblocking(false).unwrap();
                    stream
                        .set_read_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    stream
                        .set_write_timeout(Some(Duration::from_secs(2)))
                        .unwrap();
                    return stream;
                }
                Err(error) if error.kind() == io::ErrorKind::WouldBlock => {
                    assert!(Instant::now() < deadline, "COMPONENT_ACCEPT_DEADLINE");
                    thread::sleep(Duration::from_millis(1));
                }
                Err(_) => panic!("COMPONENT_ACCEPT_IO"),
            }
        }
    }

    // Only fake component peers can select a short attempt slice. The public
    // connector always uses CONNECT_ATTEMPT_TIMEOUT and its configured deadline.
    fn connect_component(
        config: &PrivateTorConfig,
        attempt_timeout: Duration,
    ) -> Result<UnixStream, PrivateTransportError> {
        config.connect_until(
            &endpoint(),
            Instant::now() + config.handshake_timeout,
            attempt_timeout,
            |_| Ok(()),
        )
    }

    fn through_connect(stream: &mut UnixStream) -> [u8; 67] {
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 2]).unwrap();
        let mut auth = [0; 67];
        stream.read_exact(&mut auth).unwrap();
        assert_eq!((auth[0], auth[1], auth[34]), (1, 32, 32));
        assert!(
            auth[2..34]
                .iter()
                .chain(auth[35..].iter())
                .all(u8::is_ascii_hexdigit)
        );
        stream.write_all(&[1, 0]).unwrap();
        let mut request = [0; 69];
        stream.read_exact(&mut request).unwrap();
        assert_eq!(&request[..5], &[5, 1, 0, 3, 62]);
        assert_eq!(&request[5..67], hostname().as_bytes());
        assert_eq!(&request[67..], &[0, 80]);
        auth
    }

    fn cleanup(worker: thread::JoinHandle<()>, path: PathBuf) {
        worker.join().unwrap();
        fs::remove_file(path.join("socks")).unwrap();
        fs::remove_dir(path).unwrap();
    }

    fn closed_without_application(stream: &mut UnixStream) {
        // Rejecting malformed input may close with unread reply bytes queued.
        match stream.read(&mut [0]) {
            Ok(0) => (),
            Err(error) if error.kind() == io::ErrorKind::ConnectionReset => (),
            _ => panic!("COMPONENT_REJECTION_NOT_CLOSED"),
        }
    }

    #[test]
    fn component_refuses_unpinned_destinations_and_bindings() {
        for host in [
            "127.0.0.1",
            "[::1]",
            "example.com",
            "a.onion",
            "http://a.onion",
            "user@a.onion",
            "a.onion:80",
            "a.onion.",
        ] {
            assert!(
                AuthenticatedRoute::new(
                    [1; 32],
                    [2; 32],
                    "provider",
                    host,
                    80,
                    vec![AllowedOperation::new("GET", "/object").unwrap()]
                )
                .is_err()
            );
        }
        assert!(!canonical_v3_onion(&hostname().to_uppercase()));
        assert!(!canonical_v3_onion(&format!("{}.onion", "a".repeat(56))));
        assert!(matches!(
            PrivateEndpoint::checked(route(), &[3; 32], &[2; 32], "provider", "GET", "/object"),
            Err(PrivateTransportError::BindingMismatch)
        ));
        assert!(matches!(
            PrivateEndpoint::checked(route(), &[1; 32], &[2; 32], "provider", "GET", "/other"),
            Err(PrivateTransportError::OperationNotAllowed)
        ));
        assert!(matches!(
            TransportPolicy::default(),
            TransportPolicy::Disabled
        ));
    }

    #[test]
    fn component_partial_and_malformed_replies_fail_closed() {
        for response in [vec![5], vec![4, 2], vec![5, 0]] {
            let (config, worker, path) = peer(move |mut stream| {
                let mut greeting = [0; 3];
                stream.read_exact(&mut greeting).unwrap();
                stream.write_all(&response).unwrap();
            });
            assert!(config.connect(&endpoint()).is_err());
            cleanup(worker, path);
        }
        for response in [
            vec![5, 0, 1, 1],
            vec![5, 0, 0, 9],
            vec![5, 0, 0, 3, 0],
            vec![5, 0, 0, 1, 0],
        ] {
            let (config, worker, path) = peer(move |mut stream| {
                through_connect(&mut stream);
                stream.write_all(&response).unwrap();
            });
            assert!(matches!(
                config.connect(&endpoint()),
                Err(PrivateTransportError::MalformedReply)
            ));
            cleanup(worker, path);
        }
    }

    #[test]
    fn component_no_application_bytes_before_complete_success() {
        let (config, worker, path) = peer(|mut stream| {
            through_connect(&mut stream);
            stream.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0]).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_millis(40)))
                .unwrap();
            let mut byte = [0];
            assert!(matches!(stream.read(&mut byte), Err(error)
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)));
            stream.write_all(&[0]).unwrap();
            stream
                .set_read_timeout(Some(Duration::from_secs(1)))
                .unwrap();
            let mut application = [0; 4];
            stream.read_exact(&mut application).unwrap();
            assert_eq!(&application, b"PING");
        });
        let mut stream = config.connect(&endpoint()).unwrap();
        assert_eq!(stream.read_timeout().unwrap(), None);
        assert_eq!(stream.write_timeout().unwrap(), None);
        stream.write_all(b"PING").unwrap();
        drop(stream);
        cleanup(worker, path);
    }

    #[test]
    fn component_refusal_and_unavailable_are_fixed_classes() {
        let (config, worker, path) = peer(|mut stream| {
            through_connect(&mut stream);
            stream.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
        });
        assert!(matches!(
            config.connect(&endpoint()),
            Err(PrivateTransportError::DestinationRefused(
                SocksReply::ConnectionRefused
            ))
        ));
        cleanup(worker, path);
        assert!(matches!(
            config.connect(&endpoint()),
            Err(PrivateTransportError::Unavailable)
        ));
    }

    #[test]
    fn component_whole_handshake_deadline_and_socket_permissions() {
        let (mut config, worker, path) = peer(|mut stream| {
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).unwrap();
            thread::sleep(Duration::from_millis(90));
        });
        config.handshake_timeout = Duration::from_millis(30);
        assert!(matches!(
            config.connect(&endpoint()),
            Err(PrivateTransportError::DeadlineExceeded)
        ));
        cleanup(worker, path);
        let (config, worker, path) = peer(|_| {});
        fs::set_permissions(path.join("socks"), fs::Permissions::from_mode(0o666)).unwrap();
        assert!(matches!(
            config.connect(&endpoint()),
            Err(PrivateTransportError::UnsafeSocket)
        ));
        // Wake only this fake listener so its owned thread can exit.
        drop(UnixStream::connect(path.join("socks")).unwrap());
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_first_reply_timeout_reconnects_before_application_bytes() {
        assert_eq!(CONNECT_ATTEMPT_TIMEOUT, Duration::from_secs(30));
        let (config, worker, path) = peers(|listener| {
            let mut first = accept_component(&listener);
            let first_auth = through_connect(&mut first);
            // The connector must close this unanswered attempt without ever
            // writing an application byte, before starting another connection.
            assert_eq!(first.read(&mut [0]).unwrap(), 0);
            drop(first);
            let mut second = accept_component(&listener);
            let second_auth = through_connect(&mut second);
            assert_ne!(&first_auth[2..34], &second_auth[2..34]);
            assert_ne!(&first_auth[35..], &second_auth[35..]);
            second.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut application = [0; 4];
            second.read_exact(&mut application).unwrap();
            assert_eq!(&application, b"PING");
            assert_eq!(second.read(&mut [0]).unwrap(), 0);
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        let mut stream = connect_component(&config, Duration::from_millis(100)).unwrap();
        assert_eq!(stream.read_timeout().unwrap(), None);
        assert_eq!(stream.write_timeout().unwrap(), None);
        stream.write_all(b"PING").unwrap();
        drop(stream);
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_host_unreachable_retries_only_after_complete_reply() {
        let (config, worker, path) = peers(|listener| {
            let mut first = accept_component(&listener);
            let first_auth = through_connect(&mut first);
            // A REP 4 header and all but one bound-address byte are not a
            // complete failure reply and cannot authorize a new connection.
            first.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0]).unwrap();
            first
                .set_read_timeout(Some(Duration::from_millis(40)))
                .unwrap();
            assert!(matches!(first.read(&mut [0]), Err(error)
                if matches!(error.kind(), io::ErrorKind::TimedOut | io::ErrorKind::WouldBlock)));
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
            first.write_all(&[0]).unwrap();
            first
                .set_read_timeout(Some(Duration::from_secs(2)))
                .unwrap();
            closed_without_application(&mut first);
            drop(first);
            let mut second = accept_component(&listener);
            let second_auth = through_connect(&mut second);
            assert_ne!(&first_auth[2..34], &second_auth[2..34]);
            assert_ne!(&first_auth[35..], &second_auth[35..]);
            second.write_all(&[5, 0, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            let mut application = [0; 4];
            second.read_exact(&mut application).unwrap();
            assert_eq!(&application, b"PING");
            closed_without_application(&mut second);
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        let mut stream = connect_component(&config, Duration::from_millis(200)).unwrap();
        stream.write_all(b"PING").unwrap();
        drop(stream);
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_host_unreachable_and_timeouts_share_three_attempt_budget() {
        for mixed_timeout in [false, true] {
            let (done, finished) = std::sync::mpsc::channel();
            let (config, worker, path) = peers(move |listener| {
                let mut credentials = vec![];
                for index in 0..3 {
                    let mut stream = accept_component(&listener);
                    let auth = through_connect(&mut stream);
                    assert!(!credentials.contains(&auth));
                    credentials.push(auth);
                    if !mixed_timeout || index != 1 {
                        // Exercise every bounded BND framing family. These
                        // addresses are consumed and never used for routing.
                        let reply = match index {
                            0 => vec![5, 4, 0, 1, 0, 0, 0, 0, 0, 0],
                            1 => vec![5, 4, 0, 3, 1, b'x', 0, 0],
                            _ => {
                                let mut bytes = vec![5, 4, 0, 4];
                                bytes.extend([0; 18]);
                                bytes
                            }
                        };
                        stream.write_all(&reply).unwrap();
                    }
                    closed_without_application(&mut stream);
                }
                finished.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            let started = Instant::now();
            let error = connect_component(&config, Duration::from_millis(100)).unwrap_err();
            assert_eq!(
                error,
                PrivateTransportError::DestinationRefused(SocksReply::HostUnreachable)
            );
            assert_eq!(error.socks_reply().map(SocksReply::code), Some(4));
            assert!(started.elapsed() < config.handshake_timeout + Duration::from_millis(500));
            done.send(()).unwrap();
            cleanup(worker, path);
        }
    }

    #[test]
    fn component_connect_host_unreachable_invalid_or_partial_reply_is_terminal() {
        for (reply, close_write, expected) in [
            (
                vec![4, 4, 0, 1],
                false,
                PrivateTransportError::MalformedReply,
            ),
            (
                vec![5, 4, 1, 1],
                false,
                PrivateTransportError::MalformedReply,
            ),
            (
                vec![5, 4, 0, 9],
                false,
                PrivateTransportError::MalformedReply,
            ),
            (
                vec![5, 4, 0, 3, 0],
                false,
                PrivateTransportError::MalformedReply,
            ),
            (
                vec![5, 4, 0, 1, 0],
                true,
                PrivateTransportError::MalformedReply,
            ),
            (
                vec![5, 4, 0, 1, 0],
                false,
                PrivateTransportError::DeadlineExceeded,
            ),
        ] {
            let (done, finished) = std::sync::mpsc::channel();
            let (config, worker, path) = peers(move |listener| {
                let mut stream = accept_component(&listener);
                through_connect(&mut stream);
                stream.write_all(&reply).unwrap();
                if close_write {
                    stream.shutdown(std::net::Shutdown::Write).unwrap();
                }
                closed_without_application(&mut stream);
                finished.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            let error = connect_component(&config, Duration::from_millis(100)).unwrap_err();
            assert_eq!(error, expected);
            assert_eq!(error.socks_reply(), None);
            done.send(()).unwrap();
            cleanup(worker, path);
        }
    }

    #[test]
    fn component_connect_host_unreachable_retains_original_deadline() {
        let (done, finished) = std::sync::mpsc::channel();
        let (mut config, worker, path) = peers(move |listener| {
            let mut first = accept_component(&listener);
            through_connect(&mut first);
            first.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            closed_without_application(&mut first);
            let mut second = accept_component(&listener);
            through_connect(&mut second);
            closed_without_application(&mut second);
            finished.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        config.handshake_timeout = Duration::from_millis(150);
        let started = Instant::now();
        assert_eq!(
            connect_component(&config, Duration::from_millis(500)).unwrap_err(),
            PrivateTransportError::DeadlineExceeded
        );
        assert!(started.elapsed() < Duration::from_millis(650));
        done.send(()).unwrap();
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_other_socks_refusals_are_numeric_and_terminal() {
        for code in [1, 2, 3, 5, 6, 7, 8] {
            let (done, finished) = std::sync::mpsc::channel();
            let (config, worker, path) = peers(move |listener| {
                let mut stream = accept_component(&listener);
                through_connect(&mut stream);
                stream
                    .write_all(&[5, code, 0, 1, 0, 0, 0, 0, 0, 0])
                    .unwrap();
                closed_without_application(&mut stream);
                finished.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            let error = connect_component(&config, Duration::from_millis(100)).unwrap_err();
            assert_eq!(
                error,
                PrivateTransportError::DestinationRefused(SocksReply::from_code(code).unwrap())
            );
            assert_eq!(error.to_string(), "private_transport_destination_refused");
            assert_eq!(error.socks_reply().map(SocksReply::code), Some(code));
            done.send(()).unwrap();
            cleanup(worker, path);
        }
    }

    #[test]
    fn component_connect_host_unreachable_rechecks_socket_before_retry() {
        let (done, finished) = std::sync::mpsc::channel();
        let (config, worker, path) = peers(move |listener| {
            let mut stream = accept_component(&listener);
            through_connect(&mut stream);
            fs::set_permissions(
                listener.local_addr().unwrap().as_pathname().unwrap(),
                fs::Permissions::from_mode(0o666),
            )
            .unwrap();
            stream.write_all(&[5, 4, 0, 1, 0, 0, 0, 0, 0, 0]).unwrap();
            closed_without_application(&mut stream);
            finished.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        assert_eq!(
            connect_component(&config, Duration::from_millis(100)).unwrap_err(),
            PrivateTransportError::UnsafeSocket
        );
        done.send(()).unwrap();
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_stalls_have_three_attempt_and_original_deadline_bounds() {
        for (total_ms, attempt_ms) in [(550, 200), (1000, 100)] {
            let (done, finished) = std::sync::mpsc::channel();
            let (mut config, worker, path) = peers(move |listener| {
                for _ in 0..3 {
                    let mut stream = accept_component(&listener);
                    through_connect(&mut stream);
                    assert_eq!(stream.read(&mut [0]).unwrap(), 0);
                }
                finished.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            config.handshake_timeout = Duration::from_millis(total_ms);
            let started = Instant::now();
            assert!(matches!(
                connect_component(&config, Duration::from_millis(attempt_ms)),
                Err(PrivateTransportError::DeadlineExceeded)
            ));
            // Tolerance is scheduling slack, not a performance claim. The
            // first case exhausts one original deadline; the second stops at
            // three slices without consuming a fresh whole budget each time.
            assert!(started.elapsed() < Duration::from_millis(total_ms + 500));
            done.send(()).unwrap();
            cleanup(worker, path);
        }
    }

    #[test]
    fn component_connect_partial_reply_timeout_is_terminal() {
        let (done, finished) = std::sync::mpsc::channel();
        let (config, worker, path) = peers(move |listener| {
            let mut stream = accept_component(&listener);
            through_connect(&mut stream);
            stream.write_all(&[5]).unwrap();
            assert_eq!(stream.read(&mut [0]).unwrap(), 0);
            finished.recv_timeout(Duration::from_secs(2)).unwrap();
            assert!(
                matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
            );
        });
        assert!(matches!(
            connect_component(&config, Duration::from_millis(100)),
            Err(PrivateTransportError::DeadlineExceeded)
        ));
        done.send(()).unwrap();
        cleanup(worker, path);
    }

    #[test]
    fn component_connect_explicit_failures_never_reconnect() {
        for (kind, expected) in [
            (0, PrivateTransportError::AuthenticationFailed),
            (1, PrivateTransportError::AuthenticationFailed),
            (
                2,
                PrivateTransportError::DestinationRefused(SocksReply::ConnectionRefused),
            ),
            (3, PrivateTransportError::MalformedReply),
        ] {
            let (done, finished) = std::sync::mpsc::channel();
            let (config, worker, path) = peers(move |listener| {
                let mut stream = accept_component(&listener);
                match kind {
                    0 | 1 => {
                        let mut greeting = [0; 3];
                        stream.read_exact(&mut greeting).unwrap();
                        assert_eq!(greeting, [5, 1, 2]);
                        stream
                            .write_all(&[5, if kind == 0 { 0 } else { 2 }])
                            .unwrap();
                        if kind == 1 {
                            stream.read_exact(&mut [0; 67]).unwrap();
                            stream.write_all(&[1, 1]).unwrap();
                        }
                    }
                    _ => {
                        through_connect(&mut stream);
                        stream
                            .write_all(&[
                                5,
                                if kind == 2 { 5 } else { 0 },
                                if kind == 3 { 1 } else { 0 },
                                1,
                                0,
                                0,
                                0,
                                0,
                                0,
                                0,
                            ])
                            .unwrap();
                    }
                }
                // Rejection can close with unread reply bytes still queued,
                // which Unix sockets may report as reset rather than EOF.
                // Neither outcome permits any positive application byte.
                match stream.read(&mut [0]) {
                    Ok(0) => (),
                    Err(error) if error.kind() == io::ErrorKind::ConnectionReset => (),
                    _ => panic!("COMPONENT_REJECTION_NOT_CLOSED"),
                }
                finished.recv_timeout(Duration::from_secs(2)).unwrap();
                assert!(
                    matches!(listener.accept(), Err(error) if error.kind() == io::ErrorKind::WouldBlock)
                );
            });
            assert!(
                matches!(connect_component(&config, Duration::from_millis(100)), Err(error) if error == expected)
            );
            done.send(()).unwrap();
            cleanup(worker, path);
        }
    }
}
