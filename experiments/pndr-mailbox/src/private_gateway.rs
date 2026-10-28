//! Explicit S23 provider-only local connector. It accepts one bounded existing
//! provider frame per owner-private Unix connection and forwards its exact bytes
//! through authenticated Unix SOCKS to a single original-bootstrap-pinned route.
//! There is no arbitrary URL, CONNECT, local-owner protocol or direct fallback.
//!
//! The config's Binding and expected_manifest_digest must come from the original
//! authenticated enrollment, sealed before deposits, not from the manifest itself
//! or a fetched latest answer. Socket ownership authenticates this local connector
//! boundary only. Remote providers still check capabilities, current registries,
//! writer fencing, admission and durable state themselves.
use crate::{
    Metrics, admission as a, catalog as c, journal as j, migration as m, protocol as p,
    publication as v,
};
#[path = "../../../crates/cec-core/src/pndr_private_routes.rs"]
pub mod routes;
#[path = "../../../crates/cec-api/src/private_transport.rs"]
pub mod transport;

use std::{
    fmt,
    fs::{self, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::{
            fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt},
            net::{UnixListener, UnixStream},
        },
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
    thread::{self, JoinHandle},
    time::{Duration, Instant, SystemTime, UNIX_EPOCH},
};
use zeroize::Zeroizing;

const CONFIG_TAG: &[u8] = b"PNDRS23G\x01";
pub const MAX_CONFIG_BYTES: usize = 16384;
pub const MAX_WORKERS: usize = 2;
pub const FAMILY_OBJECT: u8 = 0x09;
pub const FAMILY_ADMISSION: u8 = 0x0a;
pub const FAMILY_CATALOG: u8 = 0x0b;
pub const FAMILY_JOURNAL: u8 = 0x0c;
pub const FAMILY_PUBLICATION: u8 = 0x0d;
pub const FAMILY_MIGRATION: u8 = 0x0e;

/// Closed operation namespace, high byte family and low byte native wire op.
pub fn operation_id(family: u8, operation: u8) -> Option<u16> {
    let valid = match family {
        FAMILY_OBJECT | FAMILY_CATALOG => matches!(operation, 1..=2),
        FAMILY_ADMISSION => matches!(operation, 1..=6),
        FAMILY_JOURNAL => matches!(operation, 1..=4),
        FAMILY_PUBLICATION => matches!(operation, 1..=13),
        FAMILY_MIGRATION => matches!(operation, 1..=16),
        _ => false,
    };
    valid.then_some((u16::from(family) << 8) | u16::from(operation))
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Error {
    Configuration,
    Trust,
    Socket,
    Peer,
    Busy,
    Deadline,
    Frame,
    Authorization,
    Transport,
    /// Application write was attempted or its exact reply could not be relayed.
    /// Never synthesize a provider refusal or a not-sent assertion in this case.
    DeliveryUncertain,
    Worker,
    Cleanup,
}
impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(match self {
            Self::Configuration => "GATEWAY_CONFIGURATION",
            Self::Trust => "GATEWAY_TRUST",
            Self::Socket => "GATEWAY_SOCKET",
            Self::Peer => "GATEWAY_PEER",
            Self::Busy => "GATEWAY_BUSY",
            Self::Deadline => "GATEWAY_DEADLINE",
            Self::Frame => "GATEWAY_FRAME",
            Self::Authorization => "GATEWAY_AUTHORIZATION",
            Self::Transport => "GATEWAY_TRANSPORT",
            Self::DeliveryUncertain => "GATEWAY_DELIVERY_UNCERTAIN",
            Self::Worker => "GATEWAY_WORKER",
            Self::Cleanup => "GATEWAY_CLEANUP",
        })
    }
}
pub type Result<T> = std::result::Result<T, Error>;

#[derive(Clone, Copy)]
enum TransportStage {
    Configuration,
    Connect,
}
fn transport_diagnostic(
    stage: TransportStage,
    family: u8,
    operation: u8,
    error: transport::PrivateTransportError,
) -> String {
    let stage = match stage {
        TransportStage::Configuration => "CONFIG",
        TransportStage::Connect => "CONNECT",
    };
    let socks_reply = error.socks_reply().map_or(0, transport::SocksReply::code);
    format!(
        "GATEWAY_TRANSPORT_DIAGNOSTIC stage={stage} family={family} operation={operation} class={error} socks_reply={socks_reply}"
    )
}
fn transport_failure(
    stage: TransportStage,
    family: u8,
    operation: u8,
    error: transport::PrivateTransportError,
) -> Error {
    eprintln!("{}", transport_diagnostic(stage, family, operation, error));
    Error::Transport
}

/// Explicit prospective owner-private configuration. No environment lookup.
/// Capacity is independently enrolled; a packet cannot negotiate a larger one.
pub struct Config {
    pub policy: routes::Policy,
    pub binding: routes::Binding,
    pub expected_manifest_digest: routes::Id,
    pub manifest: Vec<u8>,
    pub service_key: routes::Id,
    pub alias: String,
    pub socks_socket: PathBuf,
    pub listen_socket: PathBuf,
    pub capacity: v::wire::Capacity,
    pub handshake_timeout: Duration,
    pub request_timeout: Duration,
    pub service_timeout: Duration,
    pub max_connections: u32,
}
impl Config {
    pub fn encode(&self) -> Result<Vec<u8>> {
        self.checked()?;
        let mut out = CONFIG_TAG.to_vec();
        out.push(self.policy as u8);
        for id in [
            &self.binding.network,
            &self.binding.context,
            &self.binding.enrollment,
            &self.binding.directory_key,
            &self.expected_manifest_digest,
            &self.service_key,
        ] {
            out.extend(id);
        }
        out.push(self.alias.len() as u8);
        out.extend(self.alias.as_bytes());
        for path in [&self.socks_socket, &self.listen_socket] {
            let bytes = path.to_str().ok_or(Error::Configuration)?.as_bytes();
            out.extend((bytes.len() as u16).to_be_bytes());
            out.extend(bytes);
        }
        out.push(match self.capacity {
            v::wire::Capacity::Legacy => 0,
            v::wire::Capacity::S18LabV1 => 1,
            v::wire::Capacity::S28LocalV1 | v::wire::Capacity::DposI5LocalV1 => return Err(Error::Configuration),
        });
        for duration in [
            self.handshake_timeout,
            self.request_timeout,
            self.service_timeout,
        ] {
            out.extend(
                u32::try_from(duration.as_millis())
                    .map_err(|_| Error::Configuration)?
                    .to_be_bytes(),
            );
        }
        out.extend(self.max_connections.to_be_bytes());
        out.extend((self.manifest.len() as u16).to_be_bytes());
        out.extend(&self.manifest);
        if out.len() > MAX_CONFIG_BYTES {
            return Err(Error::Configuration);
        }
        Ok(out)
    }
    pub fn decode(raw: &[u8]) -> Result<Self> {
        if raw.len() > MAX_CONFIG_BYTES {
            return Err(Error::Configuration);
        }
        let mut r = Reader { raw, at: 0 };
        if r.take(CONFIG_TAG.len())? != CONFIG_TAG
            || r.byte()? != routes::Policy::PrivateTorV1 as u8
        {
            return Err(Error::Configuration);
        }
        let binding = routes::Binding::new(r.array()?, r.array()?, r.array()?, r.array()?)
            .map_err(|_| Error::Trust)?;
        let expected_manifest_digest = r.array()?;
        let service_key = r.array()?;
        let len = usize::from(r.byte()?);
        if len == 0 || len > routes::MAX_ALIAS_BYTES {
            return Err(Error::Configuration);
        }
        let alias = r.text(len)?;
        let socks_socket = r.path()?;
        let listen_socket = r.path()?;
        let capacity = match r.byte()? {
            0 => v::wire::Capacity::Legacy,
            1 => v::wire::Capacity::S18LabV1,
            _ => return Err(Error::Configuration),
        };
        let handshake_timeout = Duration::from_millis(u64::from(r.u32()?));
        let request_timeout = Duration::from_millis(u64::from(r.u32()?));
        let service_timeout = Duration::from_millis(u64::from(r.u32()?));
        let max_connections = r.u32()?;
        let len = usize::from(r.u16()?);
        if len > routes::MAX_MANIFEST_BYTES {
            return Err(Error::Configuration);
        }
        let manifest = r.take(len)?.to_vec();
        if r.at != raw.len() {
            return Err(Error::Configuration);
        }
        let config = Self {
            policy: routes::Policy::PrivateTorV1,
            binding,
            expected_manifest_digest,
            manifest,
            service_key,
            alias,
            socks_socket,
            listen_socket,
            capacity,
            handshake_timeout,
            request_timeout,
            service_timeout,
            max_connections,
        };
        if config.encode()? != raw {
            return Err(Error::Configuration);
        }
        Ok(config)
    }
    /// Read only a reviewed owner-private config; no symlinks, special files,
    /// inherited environment, service registry or convenience latest selector.
    pub fn load(path: &Path) -> Result<Self> {
        crate::private_root(path.parent().ok_or(Error::Configuration)?)
            .map_err(|_| Error::Configuration)?;
        let file = OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC | libc::O_NONBLOCK)
            .open(path)
            .map_err(|_| Error::Configuration)?;
        let meta = file.metadata().map_err(|_| Error::Configuration)?;
        if !meta.is_file()
            || meta.uid() != unsafe { libc::geteuid() }
            || !matches!(meta.mode() & 0o7777, 0o400 | 0o600)
            || meta.len() > MAX_CONFIG_BYTES as u64
        {
            return Err(Error::Configuration);
        }
        let mut raw = Zeroizing::new(Vec::new());
        file.take(MAX_CONFIG_BYTES as u64 + 1)
            .read_to_end(&mut raw)
            .map_err(|_| Error::Configuration)?;
        if raw.len() as u64 != meta.len() {
            return Err(Error::Configuration);
        }
        Self::decode(&raw)
    }
    /// Authenticate the retained original route and report its signed window.
    /// This is an offline observation: expired routes are not activated, and no
    /// socket, listener, current provider authority or wall clock is consulted.
    pub fn route_validity(&self) -> Result<(u64, u64)> {
        let checked = self.checked()?;
        Ok((checked.not_before, checked.expires_at))
    }
    fn checked(&self) -> Result<Checked> {
        if self.capacity.is_extended_local()
            || self.policy != routes::Policy::PrivateTorV1
            || !path_syntax(&self.socks_socket)
            || !path_syntax(&self.listen_socket)
            || self.socks_socket == self.listen_socket
            || !bounded_duration(self.handshake_timeout, 120_000)
            || !bounded_duration(self.request_timeout, 120_000)
            || !bounded_duration(self.service_timeout, 86_400_000)
            || !(1..=100_000).contains(&self.max_connections)
        {
            return Err(Error::Configuration);
        }
        if routes::signed_digest(&self.manifest).map_err(|_| Error::Trust)?
            != self.expected_manifest_digest
        {
            return Err(Error::Trust);
        }
        let trust = routes::Trust::from_retained(self.binding.clone(), &self.manifest)
            .map_err(|_| Error::Trust)?;
        // Signature was checked against independent original Binding above.
        let raw = trust.retained_bytes().ok_or(Error::Trust)?;
        let manifest = routes::Manifest::parse(&raw[..raw.len() - 64]).map_err(|_| Error::Trust)?;
        let route = manifest
            .routes
            .iter()
            .find(|route| {
                route.role == routes::RouteRole::Provider
                    && route.service_key == self.service_key
                    && route.alias == self.alias
            })
            .ok_or(Error::Trust)?
            .clone();
        if route
            .operations
            .iter()
            .any(|id| operation_id((id >> 8) as u8, *id as u8) != Some(*id))
        {
            return Err(Error::Authorization);
        }
        let pin = p::Pin::new(self.binding.network, self.service_key, &Metrics::default())
            .map_err(|_| Error::Trust)?;
        transport::PrivateTorConfig::new(self.socks_socket.clone(), self.handshake_timeout)
            .map_err(|_| Error::Configuration)?;
        Ok(Checked {
            route,
            pin,
            socks_socket: self.socks_socket.clone(),
            handshake_timeout: self.handshake_timeout,
            network_context: self.binding.context,
            not_before: manifest.not_before,
            expires_at: manifest.expires_at,
            capacity: self.capacity,
            request_timeout: self.request_timeout,
        })
    }
}
fn bounded_duration(duration: Duration, max_ms: u64) -> bool {
    !duration.is_zero()
        && duration.subsec_nanos() % 1_000_000 == 0
        && duration <= Duration::from_millis(max_ms)
}
fn path_syntax(path: &Path) -> bool {
    path.is_absolute()
        && path.as_os_str().len() <= 100
        && path.to_str().is_some_and(|s| {
            !s.as_bytes().contains(&0)
                && s.split('/')
                    .skip(1)
                    .all(|part| !matches!(part, "" | "." | ".."))
        })
        && path
            .components()
            .all(|c| matches!(c, Component::RootDir | Component::Normal(_)))
}
fn now() -> Result<u64> {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .map_err(|_| Error::Deadline)
}

struct Checked {
    route: routes::Route,
    pin: p::Pin,
    socks_socket: PathBuf,
    handshake_timeout: Duration,
    network_context: routes::Id,
    not_before: u64,
    expires_at: u64,
    capacity: v::wire::Capacity,
    request_timeout: Duration,
}
impl Checked {
    fn endpoint(&self, operation: u16) -> Result<transport::PrivateEndpoint> {
        let time = now()?;
        if time < self.not_before || time >= self.expires_at || !self.route.allows(operation) {
            return Err(Error::Authorization);
        }
        let op = format!("provider-{operation:04x}");
        let allowed = transport::AllowedOperation::new(&op, "/provider-frame")
            .map_err(|_| Error::Authorization)?;
        let route = transport::AuthenticatedRoute::new(
            self.network_context,
            *self.pin.service(),
            "provider",
            &self.route.onion,
            self.route.port,
            vec![allowed],
        )
        .map_err(|_| Error::Trust)?;
        transport::PrivateEndpoint::checked(
            route,
            &self.network_context,
            self.pin.service(),
            "provider",
            &op,
            "/provider-frame",
        )
        .map_err(|_| Error::Authorization)
    }
}

#[derive(Clone, Copy)]
struct Family {
    id: u8,
    header: usize,
    max_request: usize,
    max_response: usize,
    response_tag: &'static [u8; 9],
}
fn family(tag: &[u8]) -> Result<Family> {
    let (id, header, max_request, max_response, response_tag) = match tag {
        b"PNDRS09Q\x01" => (
            FAMILY_OBJECT,
            p::REQUEST_FIXED,
            p::MAX_REQUEST,
            p::MAX_RESPONSE,
            b"PNDRS09R\x01",
        ),
        b"PNDRS10Q\x01" => (
            FAMILY_ADMISSION,
            a::HEADER,
            a::MAX_FRAME,
            43 + a::MAX_BODY,
            b"PNDRS10R\x01",
        ),
        b"PNDRS11Q\x01" => (
            FAMILY_CATALOG,
            c::HEADER,
            c::MAX_REQUEST11,
            c::MAX_RESPONSE11,
            b"PNDRS11R\x01",
        ),
        b"PNDRJ12Q\x01" => (
            FAMILY_JOURNAL,
            j::HEADER,
            j::MAX_WIRE - 4,
            j::MAX_WIRE - 4,
            b"PNDRJ12R\x01",
        ),
        b"PNDRPUBQ\x01" => (
            FAMILY_PUBLICATION,
            v::HEADER,
            v::MAX_WIRE - 4,
            v::MAX_WIRE - 4,
            b"PNDRPUBR\x01",
        ),
        b"PNDRM13Q\x01" => (
            FAMILY_MIGRATION,
            m::HEADER,
            m::MAX_FRAME,
            m::MAX_BODY + 47,
            b"PNDRM13A\x01",
        ),
        _ => return Err(Error::Frame),
    };
    Ok(Family {
        id,
        header,
        max_request,
        max_response,
        response_tag,
    })
}
struct Header {
    operation: u8,
    query: p::Id,
    length: usize,
}
/// Use the real application parsers: every family verifies the credential's
/// network/service association and Ed25519 signature against the enrolled pin.
fn authenticate_header(f: Family, declared: usize, raw: &[u8], state: &Checked) -> Result<Header> {
    let metrics = Metrics::default();
    let failed = |_| Error::Authorization;
    let (operation, query, length) = match f.id {
        FAMILY_OBJECT => {
            let fixed: &[u8; p::REQUEST_FIXED] = raw.try_into().map_err(|_| Error::Frame)?;
            let h = p::Header::parse(declared, fixed, &state.pin, &metrics).map_err(failed)?;
            (h.op, h.request, h.length)
        }
        FAMILY_ADMISSION => {
            let h = a::Header10::parse(declared, raw, &state.pin, &metrics).map_err(failed)?;
            (h.op, h.request, h.length)
        }
        FAMILY_CATALOG => {
            let h = c::Header11::parse(declared, raw, &state.pin, &metrics).map_err(failed)?;
            (h.op, h.query, h.length)
        }
        FAMILY_JOURNAL => {
            let h = j::Header12::parse(declared, raw, &state.pin, &metrics).map_err(failed)?;
            (h.op, h.query, h.length)
        }
        FAMILY_PUBLICATION => {
            let h =
                v::Header::parse_for_capacity(declared, raw, &state.pin, &metrics, state.capacity)
                    .map_err(failed)?;
            (h.op, h.query, h.length)
        }
        FAMILY_MIGRATION => {
            let h = m::Header13::parse(declared, raw, &state.pin).map_err(failed)?;
            (h.op, h.query, h.length)
        }
        _ => return Err(Error::Frame),
    };
    let id = operation_id(f.id, operation).ok_or(Error::Authorization)?;
    state.endpoint(id)?;
    Ok(Header {
        operation,
        query,
        length,
    })
}
fn peer_allowed(stream: &UnixStream) -> bool {
    let mut credentials: libc::ucred = unsafe { std::mem::zeroed() };
    let mut len = std::mem::size_of::<libc::ucred>() as libc::socklen_t;
    unsafe {
        libc::getsockopt(
            stream.as_raw_fd(),
            libc::SOL_SOCKET,
            libc::SO_PEERCRED,
            (&mut credentials as *mut libc::ucred).cast(),
            &mut len,
        ) == 0
            && len as usize == std::mem::size_of::<libc::ucred>()
            && credentials.uid == libc::geteuid()
    }
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Error::Deadline)
}
fn read_before(stream: &mut UnixStream, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Socket)?;
        match stream.read(bytes) {
            Ok(0) => return Err(Error::Frame),
            Ok(n) => bytes = &mut bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::Socket),
        }
    }
    Ok(())
}
fn write_before(stream: &mut UnixStream, mut bytes: &[u8], deadline: Instant) -> Result<()> {
    while !bytes.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Error::Socket)?;
        match stream.write(bytes) {
            Ok(0) => return Err(Error::Socket),
            Ok(n) => bytes = &bytes[n..],
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Error::Socket),
        }
    }
    Ok(())
}
fn validate_response(f: Family, h: &Header, raw: &[u8]) -> Result<()> {
    if raw.len() < 47
        || u32::from_be_bytes(raw[..4].try_into().map_err(|_| Error::Frame)?) as usize
            != raw.len() - 4
        || &raw[4..13] != f.response_tag
        || raw[13] != h.operation
    {
        return Err(Error::Frame);
    }
    let (status, query, minimum) = if f.id == FAMILY_MIGRATION {
        if raw.len() < 51 {
            return Err(Error::Frame);
        }
        let len = u32::from_be_bytes(raw[47..51].try_into().map_err(|_| Error::Frame)?) as usize;
        if len.checked_add(51) != Some(raw.len()) {
            return Err(Error::Frame);
        }
        (raw[46], &raw[14..46], 51)
    } else {
        (raw[14], &raw[15..47], 47)
    };
    if query != h.query.as_slice()
        || (status != 0 && (crate::Error::from_byte(status).is_none() || raw.len() != minimum))
    {
        return Err(Error::Frame);
    }
    Ok(())
}
fn connection(mut local: UnixStream, state: Arc<Checked>, service_deadline: Instant) -> Result<()> {
    if !peer_allowed(&local) {
        return Err(Error::Peer);
    }
    let input_deadline = service_deadline.min(Instant::now() + state.request_timeout);
    let mut prefix = [0; 4];
    read_before(&mut local, &mut prefix, input_deadline)?;
    let declared = u32::from_be_bytes(prefix) as usize;
    if !(10..=m::MAX_FRAME.max(a::MAX_FRAME)).contains(&declared) {
        return Err(Error::Frame);
    }
    let mut tag = [0; 9];
    read_before(&mut local, &mut tag, input_deadline)?;
    let f = family(&tag)?;
    if declared < f.header || declared > f.max_request {
        return Err(Error::Frame);
    }
    // At most the fixed header is read before signature/route authorization.
    let mut fixed = Zeroizing::new(vec![0; f.header]);
    fixed[..9].copy_from_slice(&tag);
    read_before(&mut local, &mut fixed[9..], input_deadline)?;
    let h = authenticate_header(f, declared, &fixed, &state)?;
    if f.header.checked_add(h.length) != Some(declared) {
        return Err(Error::Frame);
    }
    let mut request = Zeroizing::new(Vec::with_capacity(4 + declared));
    request.extend(prefix);
    request.extend_from_slice(&fixed);
    request.resize(4 + declared, 0);
    read_before(&mut local, &mut request[4 + f.header..], input_deadline)?;
    remaining(service_deadline)?;
    let id = operation_id(f.id, h.operation).ok_or(Error::Authorization)?;
    let endpoint = state.endpoint(id)?;
    let tor = transport::PrivateTorConfig::new(
        state.socks_socket.clone(),
        state.handshake_timeout.min(remaining(service_deadline)?),
    )
    .map_err(|error| transport_failure(TransportStage::Configuration, f.id, h.operation, error))?;
    let mut remote = tor
        .connect(&endpoint)
        .map_err(|error| transport_failure(TransportStage::Connect, f.id, h.operation, error))?;
    // No application bytes until successful SOCKS CONNECT and a fresh route check.
    state.endpoint(id)?;
    let deadline = service_deadline.min(Instant::now() + state.request_timeout);
    write_before(&mut remote, &request, deadline).map_err(|_| Error::DeliveryUncertain)?;
    let mut prefix = [0; 4];
    read_before(&mut remote, &mut prefix, deadline).map_err(|_| Error::DeliveryUncertain)?;
    let size = u32::from_be_bytes(prefix) as usize;
    let max_response = if f.id == FAMILY_PUBLICATION {
        f.max_response.min(state.capacity.max_body() + 43)
    } else {
        f.max_response
    };
    if size < 43 || size > max_response {
        return Err(Error::DeliveryUncertain);
    }
    let mut response = Zeroizing::new(Vec::with_capacity(4 + size));
    response.extend(prefix);
    response.resize(4 + size, 0);
    read_before(&mut remote, &mut response[4..], deadline).map_err(|_| Error::DeliveryUncertain)?;
    validate_response(f, &h, &response).map_err(|_| Error::DeliveryUncertain)?;
    write_before(&mut local, &response, deadline).map_err(|_| Error::DeliveryUncertain)
}

struct SocketGuard {
    path: PathBuf,
    dev: u64,
    ino: u64,
    removed: bool,
}
impl SocketGuard {
    fn cleanup(&mut self) -> Result<()> {
        let meta = fs::symlink_metadata(&self.path).map_err(|_| Error::Cleanup)?;
        if !meta.file_type().is_socket()
            || meta.dev() != self.dev
            || meta.ino() != self.ino
            || meta.uid() != unsafe { libc::geteuid() }
        {
            return Err(Error::Cleanup);
        }
        fs::remove_file(&self.path).map_err(|_| Error::Cleanup)?;
        self.removed = true;
        Ok(())
    }
}
impl Drop for SocketGuard {
    fn drop(&mut self) {
        if !self.removed {
            let _ = self.cleanup();
        }
    }
}

/// Reusable foreground server. Caller supplies isolation/positive socket mounts
/// and owns the stop flag. No child subprocesses, background retry or extra IPC.
/// Stops after the explicit lifetime/connection budget, or caller stop; joins all
/// bounded workers and removes only its own unchanged listener inode.
/// Load the immutable enrollment config and its independently retained,
/// coordinated route/roster floor before opening a provider listener.
pub fn effective_route_validity(path: &Path) -> Result<(u64, u64)> {
    let config = Config::load(path)?;
    let root = path.parent().ok_or(Error::Configuration)?;
    let original = crate::s23_bootstrap::Bootstrap::decode(
        &crate::authority_store::read(
            &root.join("original-payload"),
            crate::s23_bootstrap::MAX_BYTES,
        )
        .map_err(|_| Error::Configuration)?
        .ok_or(Error::Configuration)?,
    )
    .map_err(|_| Error::Trust)?;
    let state = checked_renewed(&config, &original.directory, &root.join("authority-floor"))?;
    if now()? < state.not_before || now()? >= state.expires_at {
        return Err(Error::Authorization);
    }
    Ok((state.not_before, state.expires_at))
}
pub fn serve_loaded(path: &Path, stop: &AtomicBool) -> Result<()> {
    let config = Config::load(path)?;
    let root = path.parent().ok_or(Error::Configuration)?;
    if crate::authority_store::read_selected(
        &root.join("authority-floor"),
        crate::authority_renewal::MAX_BYTES,
    )
    .map_err(|_| Error::Trust)?
    .is_none()
    {
        return serve(config, stop);
    }
    let original = crate::s23_bootstrap::Bootstrap::decode(
        &crate::authority_store::read(
            &root.join("original-payload"),
            crate::s23_bootstrap::MAX_BYTES,
        )
        .map_err(|_| Error::Configuration)?
        .ok_or(Error::Configuration)?,
    )
    .map_err(|_| Error::Trust)?;
    let state = checked_renewed(&config, &original.directory, &root.join("authority-floor"))?;
    serve_checked(config, stop, state)
}
fn checked_renewed(config: &Config, directory: &[u8], floor: &Path) -> Result<Checked> {
    let mut state = config.checked()?;
    if let Some(raw) =
        crate::authority_store::read_selected(floor, crate::authority_renewal::MAX_BYTES)
            .map_err(|_| Error::Trust)?
    {
        let bundle = crate::authority_renewal::Bundle::decode(&raw).map_err(|_| Error::Trust)?;
        crate::authority_renewal::check(
            &config.binding,
            &config.manifest,
            directory,
            None,
            &bundle,
            now()?,
        )
        .map_err(|_| Error::Trust)?;
        let terminal = bundle.terminal().map_err(|_| Error::Trust)?;
        let manifest =
            routes::Manifest::parse(&terminal[..terminal.len() - 64]).map_err(|_| Error::Trust)?;
        state.not_before = manifest.not_before;
        state.expires_at = manifest.expires_at;
    }
    Ok(state)
}
pub fn serve(config: Config, stop: &AtomicBool) -> Result<()> {
    let state = config.checked()?;
    serve_checked(config, stop, state)
}
fn serve_checked(config: Config, stop: &AtomicBool, state: Checked) -> Result<()> {
    let state = Arc::new(state);
    if now()? < state.not_before || now()? >= state.expires_at {
        return Err(Error::Authorization);
    }
    crate::private_root(config.listen_socket.parent().ok_or(Error::Socket)?)
        .map_err(|_| Error::Socket)?;
    if fs::symlink_metadata(&config.listen_socket).is_ok() {
        return Err(Error::Socket);
    }
    let listener = UnixListener::bind(&config.listen_socket).map_err(|_| Error::Socket)?;
    let meta = fs::symlink_metadata(&config.listen_socket).map_err(|_| Error::Socket)?;
    let mut owned = SocketGuard {
        path: config.listen_socket.clone(),
        dev: meta.dev(),
        ino: meta.ino(),
        removed: false,
    };
    fs::set_permissions(&config.listen_socket, fs::Permissions::from_mode(0o600))
        .map_err(|_| Error::Socket)?;
    listener.set_nonblocking(true).map_err(|_| Error::Socket)?;
    let deadline = Instant::now()
        .checked_add(config.service_timeout)
        .ok_or(Error::Configuration)?;
    let mut workers: Vec<JoinHandle<Result<()>>> = Vec::new();
    let mut connections = 0;
    let mut result = Ok(());
    while !stop.load(Ordering::SeqCst)
        && connections < config.max_connections
        && Instant::now() < deadline
    {
        let mut at = 0;
        while at < workers.len() {
            if workers[at].is_finished() {
                record_worker(workers.swap_remove(at).join(), &mut result);
            } else {
                at += 1;
            }
        }
        if result.is_err() {
            break;
        }
        match listener.accept() {
            Ok((stream, _)) => {
                connections += 1;
                if workers.len() == MAX_WORKERS {
                    eprintln!("{0}", Error::Busy);
                    continue;
                }
                let state = Arc::clone(&state);
                match thread::Builder::new().spawn(move || connection(stream, state, deadline)) {
                    Ok(worker) => workers.push(worker),
                    Err(_) => {
                        result = Err(Error::Worker);
                        break;
                    }
                }
            }
            Err(e)
                if matches!(
                    e.kind(),
                    std::io::ErrorKind::WouldBlock | std::io::ErrorKind::Interrupted
                ) =>
            {
                thread::sleep(Duration::from_millis(5))
            }
            Err(_) => {
                result = Err(Error::Socket);
                break;
            }
        }
    }
    drop(listener);
    for worker in workers {
        record_worker(worker.join(), &mut result);
    }
    owned.cleanup()?;
    result
}
fn record_worker(outcome: std::thread::Result<Result<()>>, result: &mut Result<()>) {
    match outcome {
        Ok(Ok(())) => (),
        Ok(Err(error)) => eprintln!("{error}"),
        Err(_) => *result = Err(Error::Worker),
    }
}

struct Reader<'a> {
    raw: &'a [u8],
    at: usize,
}
impl<'a> Reader<'a> {
    fn take(&mut self, len: usize) -> Result<&'a [u8]> {
        let end = self.at.checked_add(len).ok_or(Error::Configuration)?;
        let bytes = self.raw.get(self.at..end).ok_or(Error::Configuration)?;
        self.at = end;
        Ok(bytes)
    }
    fn array<const N: usize>(&mut self) -> Result<[u8; N]> {
        self.take(N)?.try_into().map_err(|_| Error::Configuration)
    }
    fn byte(&mut self) -> Result<u8> {
        Ok(self.array::<1>()?[0])
    }
    fn u16(&mut self) -> Result<u16> {
        Ok(u16::from_be_bytes(self.array()?))
    }
    fn u32(&mut self) -> Result<u32> {
        Ok(u32::from_be_bytes(self.array()?))
    }
    fn text(&mut self, len: usize) -> Result<String> {
        Ok(std::str::from_utf8(self.take(len)?)
            .map_err(|_| Error::Configuration)?
            .to_owned())
    }
    fn path(&mut self) -> Result<PathBuf> {
        let len = usize::from(self.u16()?);
        if len == 0 || len > 100 {
            return Err(Error::Configuration);
        }
        let path = PathBuf::from(self.text(len)?);
        if !path_syntax(&path) {
            return Err(Error::Configuration);
        }
        Ok(path)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    fn config() -> Config {
        let signer = SigningKey::from_bytes(&[7; 32]);
        let service_key = SigningKey::from_bytes(&[8; 32]).verifying_key().to_bytes();
        let binding =
            routes::Binding::new([1; 32], [2; 32], [3; 32], signer.verifying_key().to_bytes())
                .unwrap();
        let route = routes::Route::new(
            routes::RouteRole::Provider,
            service_key,
            "provider-a".into(),
            format!("{}d.onion", "a".repeat(55)),
            80,
            vec![0x0901, 0x0902, 0x0b01, 0x0b02],
        )
        .unwrap();
        let manifest =
            routes::Manifest::new(binding.clone(), 1, [0; 32], 100, 200, vec![route]).unwrap();
        let mut raw = manifest.encode().unwrap();
        raw.extend(
            signer
                .sign(&routes::signature_message(&raw).unwrap())
                .to_bytes(),
        );
        Config {
            policy: routes::Policy::PrivateTorV1,
            binding,
            expected_manifest_digest: routes::signed_digest(&raw).unwrap(),
            manifest: raw,
            service_key,
            alias: "provider-a".into(),
            socks_socket: "/private/tor/socks".into(),
            listen_socket: "/private/client/g.sock".into(),
            capacity: v::wire::Capacity::Legacy,
            handshake_timeout: Duration::from_secs(5),
            request_timeout: Duration::from_secs(10),
            service_timeout: Duration::from_secs(60),
            max_connections: 100,
        }
    }
    #[test]
    fn current_local_capacity_cannot_activate_private_gateway() {
        let mut config = config();
        config.capacity = v::wire::Capacity::S28LocalV1;
        assert!(matches!(config.checked(), Err(Error::Configuration)));
        assert!(matches!(config.encode(), Err(Error::Configuration)));
        assert!(matches!(config.route_validity(), Err(Error::Configuration)));
    }
    #[test]
    fn renewed_provider_loads_exact_floor_reopens_and_rejects_conflicts() {
        let (binding, mut original, directory) = crate::authority_renewal::tests::fixture();
        let issuer = SigningKey::from_bytes(&[1; 32]);
        let mut manifest = routes::Manifest::parse(&original[..original.len() - 64]).unwrap();
        let service_key = SigningKey::from_bytes(&[6; 32]).verifying_key().to_bytes();
        manifest.routes.push(
            routes::Route::new(
                routes::RouteRole::Provider,
                service_key,
                "provider-a".into(),
                format!("{}d.onion", "a".repeat(55)),
                81,
                vec![0x0901, 0x0902],
            )
            .unwrap(),
        );
        original = manifest.encode().unwrap();
        let sig = issuer.sign(&routes::signature_message(&original).unwrap());
        original.extend(sig.to_bytes());
        let mut config = config();
        config.binding = binding.clone();
        config.manifest = original.clone();
        config.expected_manifest_digest = routes::signed_digest(&original).unwrap();
        config.service_key = service_key;
        assert!(config.checked().unwrap().endpoint(0x0901).is_err());
        let root =
            std::env::temp_dir().join(format!("cec-provider-renewal-{}", std::process::id()));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let floor = root.join("authority-floor");
        let updated = crate::authority_renewal::issue(
            &binding,
            &original,
            &directory,
            None,
            &issuer,
            now().unwrap(),
            3600,
        )
        .unwrap();
        let raw = updated.encode().unwrap();
        crate::authority_store::accept(&floor, &raw, crate::authority_renewal::MAX_BYTES, |_| {
            Ok(())
        })
        .unwrap();
        for _ in 0..2 {
            let selected = checked_renewed(&config, &directory, &floor).unwrap();
            assert!(selected.endpoint(0x0901).is_ok());
            assert!(selected.endpoint(0x0903).is_err());
            assert_eq!(selected.pin.public_key(), &service_key);
            assert_eq!(
                selected.pin.service(),
                &crate::pndr_directory::service_id(&service_key)
            );
        }
        let mut conflict = updated.clone();
        *conflict.directory.last_mut().unwrap() ^= 1;
        let conflict = conflict.encode().unwrap();
        assert!(
            crate::authority_store::accept(
                &floor,
                &conflict,
                crate::authority_renewal::MAX_BYTES,
                |old| {
                    let retained = crate::authority_renewal::Bundle::decode(old.unwrap()).unwrap();
                    let candidate = crate::authority_renewal::Bundle::decode(&conflict).unwrap();
                    crate::authority_renewal::check(
                        &binding,
                        &original,
                        &directory,
                        Some(&retained),
                        &candidate,
                        now().unwrap(),
                    )
                    .map_err(|_| std::io::Error::other("REJECTED"))
                }
            )
            .is_err()
        );
        assert_eq!(
            crate::authority_store::read_selected(&floor, crate::authority_renewal::MAX_BYTES)
                .unwrap()
                .unwrap(),
            raw
        );
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn transport_diagnostics_are_fixed_and_preserve_gateway_error_class() {
        assert_eq!(
            transport_diagnostic(
                TransportStage::Configuration,
                FAMILY_OBJECT,
                1,
                transport::PrivateTransportError::InvalidConfiguration
            ),
            "GATEWAY_TRANSPORT_DIAGNOSTIC stage=CONFIG family=9 operation=1 class=private_transport_invalid_configuration socks_reply=0"
        );
        assert_eq!(
            transport_diagnostic(
                TransportStage::Connect,
                FAMILY_PUBLICATION,
                13,
                transport::PrivateTransportError::DeadlineExceeded
            ),
            "GATEWAY_TRANSPORT_DIAGNOSTIC stage=CONNECT family=13 operation=13 class=private_transport_deadline_exceeded socks_reply=0"
        );
        assert_eq!(
            transport_failure(
                TransportStage::Connect,
                FAMILY_OBJECT,
                1,
                transport::PrivateTransportError::DestinationRefused(
                    transport::SocksReply::ConnectionRefused
                )
            ),
            Error::Transport
        );
        assert_eq!(
            transport_diagnostic(
                TransportStage::Connect,
                FAMILY_OBJECT,
                2,
                transport::PrivateTransportError::DestinationRefused(
                    transport::SocksReply::HostUnreachable
                )
            ),
            "GATEWAY_TRANSPORT_DIAGNOSTIC stage=CONNECT family=9 operation=2 class=private_transport_destination_refused socks_reply=4"
        );
    }
    #[test]
    fn route_window_inspection_authenticates_expired_original_without_activation() {
        let mut config = config();
        assert!(now().unwrap() >= 200);
        assert_eq!(config.route_validity(), Ok((100, 200)));
        assert!(matches!(
            config.checked().unwrap().endpoint(0x0901),
            Err(Error::Authorization)
        ));
        // A matching digest alone cannot authenticate a corrupted signature.
        *config.manifest.last_mut().unwrap() ^= 1;
        config.expected_manifest_digest = routes::signed_digest(&config.manifest).unwrap();
        assert_eq!(config.route_validity(), Err(Error::Trust));
    }
    #[test]
    fn config_exact_pin_policy_and_private_grammar() {
        let config = config();
        let raw = config.encode().unwrap();
        assert_eq!(Config::decode(&raw).unwrap().encode().unwrap(), raw);
        for len in 0..raw.len() {
            assert!(Config::decode(&raw[..len]).is_err());
        }
        let mut bad = raw.clone();
        bad[CONFIG_TAG.len()] = 0;
        assert!(matches!(Config::decode(&bad), Err(Error::Configuration)));
        let mut bad = config;
        bad.expected_manifest_digest[0] ^= 1;
        assert!(matches!(bad.encode(), Err(Error::Trust)));
        assert!(!path_syntax(Path::new("/private/../owner.sock")));
        assert!(!path_syntax(Path::new("http://provider")));
    }
    #[test]
    fn only_existing_provider_families_and_closed_native_operations() {
        for tag in [
            b"PNDRS09Q\x01",
            b"PNDRS10Q\x01",
            b"PNDRS11Q\x01",
            b"PNDRJ12Q\x01",
            b"PNDRPUBQ\x01",
            b"PNDRM13Q\x01",
        ] {
            assert!(family(tag).is_ok());
        }
        for forbidden in [
            b"PNDRS17D\x01",
            b"PNDRS13C\x01",
            b"PNDRS12G\x01",
            b"PNDRS23G\x01",
        ] {
            assert!(family(forbidden).is_err());
        }
        assert_eq!(operation_id(FAMILY_MIGRATION, 16), Some(0x0e10));
        assert_eq!(operation_id(FAMILY_MIGRATION, 17), None);
        assert_eq!(operation_id(FAMILY_OBJECT, 0), None);
        assert_eq!(operation_id(FAMILY_OBJECT, 3), None);
        assert_eq!(operation_id(0xff, 1), None);
        let mut bad = config();
        bad.service_key = SigningKey::from_bytes(&[9; 32]).verifying_key().to_bytes();
        assert!(matches!(bad.checked(), Err(Error::Trust)));
    }
    #[test]
    fn actual_signed_provider_header_is_checked_before_any_connector_call() {
        let mut config = config();
        let mut manifest =
            routes::Manifest::parse(&config.manifest[..config.manifest.len() - 64]).unwrap();
        manifest.not_before = now().unwrap();
        manifest.expires_at = manifest.not_before + 60;
        let mut raw = manifest.encode().unwrap();
        raw.extend(
            SigningKey::from_bytes(&[7; 32])
                .sign(&routes::signature_message(&raw).unwrap())
                .to_bytes(),
        );
        config.expected_manifest_digest = routes::signed_digest(&raw).unwrap();
        config.manifest = raw;
        let mut state = config.checked().unwrap();
        let mut cap = b"PNDRS09C\x01".to_vec();
        cap.extend(config.binding.network);
        cap.extend(state.pin.service());
        cap.extend([11; 32]); // Disposable namespace.
        cap.extend([12; 32]); // Disposable read grant.
        cap.push(2);
        cap.extend(65536u32.to_be_bytes());
        cap.extend(1048576u64.to_be_bytes());
        cap.extend(64u32.to_be_bytes());
        cap.extend(1u64.to_be_bytes());
        assert_eq!(cap.len(), p::CAP_BODY);
        let mut message = b"CEC-PNDR-S09-AUTH\x01".to_vec();
        message.push(1);
        message.extend((cap.len() as u32).to_be_bytes());
        message.extend(&cap);
        cap.extend(SigningKey::from_bytes(&[8; 32]).sign(&message).to_bytes());
        let cap = p::Capability::parse(&cap, &state.pin, &Metrics::default()).unwrap();
        let request = p::request(2, &cap, [13; 32], [14; 32], &[]).unwrap();
        let f = family(&request[4..13]).unwrap();
        assert!(authenticate_header(f, request.len() - 4, &request[4..], &state).is_ok());
        let mut wrong_network = request.to_vec();
        wrong_network[4 + 10 + 9] ^= 1;
        assert!(matches!(
            authenticate_header(f, wrong_network.len() - 4, &wrong_network[4..], &state),
            Err(Error::Authorization)
        ));
        state.route.operations.retain(|id| *id != 0x0902);
        assert!(matches!(
            authenticate_header(f, request.len() - 4, &request[4..], &state),
            Err(Error::Authorization)
        ));
    }
    #[test]
    fn s24_generic_refusal_remains_delivery_uncertain() {
        let f = family(b"PNDRS09Q\x01").unwrap();
        let h = Header {
            operation: 2,
            query: [4; 32],
            length: 0,
        };
        let raw = p::response(0, &[0; 32], Err(crate::Error::Denied));
        // This is the exact postdispatch validation mapping in connection().
        assert_eq!(
            validate_response(f, &h, &raw).map_err(|_| Error::DeliveryUncertain),
            Err(Error::DeliveryUncertain)
        );
    }

    #[test]
    fn response_association_preserves_errors_and_rejects_wrong_query() {
        let f = family(b"PNDRS10Q\x01").unwrap();
        let h = Header {
            operation: 1,
            query: [4; 32],
            length: 76,
        };
        let mut response = 43u32.to_be_bytes().to_vec();
        response.extend(b"PNDRS10R\x01");
        response.push(1);
        response.push(1); // Actual provider Denied, returned unchanged.
        response.extend([4; 32]);
        assert!(validate_response(f, &h, &response).is_ok());
        response[15] ^= 1;
        assert!(validate_response(f, &h, &response).is_err());
    }
}
