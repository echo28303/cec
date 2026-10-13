//! Bounded, single-origin transport for the disabled public ETH candidate.
//!
//! This boundary authenticates the transport, not Ethereum consensus. Errors
//! deliberately contain neither endpoint credentials nor RPC bodies. Submissions
//! are one-shot; reconciliation and a new durable guard precede any retry.
use serde_json::Value;
use std::{
    io::{Read, Write},
    net::{IpAddr, SocketAddr, TcpStream},
    path::Path,
    sync::{
        Arc, Mutex,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

mod json;
mod wire;

pub const REQUEST_CAP: usize = 256 * 1024;
pub const HEADER_CAP: usize = 16 * 1024;
pub const RESPONSE_CAP: usize = 16 * 1024 * 1024;
pub const JSON_DEPTH: usize = 64;
pub const LOG_CAP: usize = 4096;
pub const TRANSACTION_CAP: usize = 16384;
pub const POOL_CAP: usize = 128;
pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(3);
pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(10);
pub const JOB_TIMEOUT: Duration = Duration::from_secs(30);

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RpcMethod {
    ChainId,
    Syncing,
    GetBlockByNumber,
    GetBlockByHash,
    GetCode,
    GetBalance,
    GetTransactionCount,
    Call,
    GetTransactionReceipt,
    GetTransactionByHash,
    GetLogs,
    EstimateGas,
    FeeHistory,
    SendRawTransaction,
    TxpoolContentFrom,
}
impl RpcMethod {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::ChainId => "eth_chainId",
            Self::Syncing => "eth_syncing",
            Self::GetBlockByNumber => "eth_getBlockByNumber",
            Self::GetBlockByHash => "eth_getBlockByHash",
            Self::GetCode => "eth_getCode",
            Self::GetBalance => "eth_getBalance",
            Self::GetTransactionCount => "eth_getTransactionCount",
            Self::Call => "eth_call",
            Self::GetTransactionReceipt => "eth_getTransactionReceipt",
            Self::GetTransactionByHash => "eth_getTransactionByHash",
            Self::GetLogs => "eth_getLogs",
            Self::EstimateGas => "eth_estimateGas",
            Self::FeeHistory => "eth_feeHistory",
            Self::SendRawTransaction => "eth_sendRawTransaction",
            Self::TxpoolContentFrom => "txpool_contentFrom",
        }
    }
    pub fn from_name(name: &str) -> Result<Self, RpcError> {
        [
            Self::ChainId,
            Self::Syncing,
            Self::GetBlockByNumber,
            Self::GetBlockByHash,
            Self::GetCode,
            Self::GetBalance,
            Self::GetTransactionCount,
            Self::Call,
            Self::GetTransactionReceipt,
            Self::GetTransactionByHash,
            Self::GetLogs,
            Self::EstimateGas,
            Self::FeeHistory,
            Self::SendRawTransaction,
            Self::TxpoolContentFrom,
        ]
        .into_iter()
        .find(|m| m.as_str() == name)
        .ok_or(RpcError::MethodForbidden)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RpcError {
    PublicExecutionDisabled,
    Endpoint,
    Authentication,
    Tls,
    MethodForbidden,
    RequestLimit,
    HeaderLimit,
    ResponseLimit,
    DepthLimit,
    CountLimit,
    DuplicateKey,
    Malformed,
    Envelope,
    Quantity,
    Overflow,
    UnexpectedNull,
    Redirect,
    Compression,
    HttpStatus(u16),
    CapabilityUnsupported,
    Remote { code: i64 },
    Timeout,
    Disconnected,
    GuardRejected,
    SubmissionUnknown,
    SubmissionHashMismatch,
    InFlight,
    RateLimited { retry_at: Instant },
    RateLimitedBeyondDeadline,
}

/// One attempt only. The scheduler owns retry/backoff and releases store leases
/// before waiting. Implementations must invoke the guard at the body-write edge.
pub trait RpcTransport: Send + Sync {
    /// Available only to explicitly compiled local qualification transports.
    /// The shipped public transport never supplies this local capability.
    #[cfg(feature = "local-fault-tests")]
    fn qualification_endpoint(&self) -> Option<SocketAddr> {
        None
    }
    fn request(
        &self,
        method: RpcMethod,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> Result<Value, RpcError>;
    fn read(&self, method: RpcMethod, params: Value) -> Result<Value, RpcError> {
        if method == RpcMethod::SendRawTransaction {
            return Err(RpcError::MethodForbidden);
        }
        self.request(method, params, Instant::now() + JOB_TIMEOUT, &mut || true)
    }
    fn request_guarded(
        &self,
        method: RpcMethod,
        params: Value,
        guard: &mut dyn FnMut() -> bool,
    ) -> Result<Value, RpcError> {
        self.request(method, params, Instant::now() + JOB_TIMEOUT, guard)
    }
}

/// Validated nonsecret connection metadata. Debug never prints a URL or token.
pub struct Endpoint {
    pub(crate) address: SocketAddr,
    pub(crate) host: String,
    pub(crate) path: String,
    pub(crate) tls: bool,
    pub(crate) bearer: Option<Zeroizing<String>>,
}
impl Endpoint {
    /// DNS must be resolved by the operator before admission. A pinned address
    /// avoids unbounded blocking DNS in the absolute request deadline. TLS still
    /// validates the configured DNS name (or literal IP) on every connection.
    pub fn validate(
        url: &str,
        pinned_address: SocketAddr,
        auth_file: Option<&Path>,
    ) -> Result<Self, RpcError> {
        let u = url::Url::parse(url).map_err(|_| RpcError::Endpoint)?;
        let authority = url
            .split_once("://")
            .ok_or(RpcError::Endpoint)?
            .1
            .split(['/', '?', '#'])
            .next()
            .ok_or(RpcError::Endpoint)?;
        if authority.contains('@') {
            return Err(RpcError::Endpoint);
        }
        if !u.username().is_empty()
            || u.password().is_some()
            || u.query().is_some()
            || u.fragment().is_some()
            || u.port_or_known_default() != Some(pinned_address.port())
        {
            return Err(RpcError::Endpoint);
        }
        let host = u
            .host_str()
            .ok_or(RpcError::Endpoint)?
            .trim_matches(['[', ']'])
            .to_owned();
        let literal = host.parse::<IpAddr>().ok();
        if literal.is_some_and(|ip| ip != pinned_address.ip()) {
            return Err(RpcError::Endpoint);
        }
        let raw_host = if authority.starts_with('[') {
            authority.split_once(']').map(|(h, _)| &h[1..])
        } else {
            Some(authority.rsplit_once(':').map_or(authority, |(h, _)| h))
        };
        let tls = match u.scheme() {
            "https" => true,
            "http"
                if literal.is_some_and(|ip| ip.is_loopback())
                    && raw_host.and_then(|h| h.parse::<IpAddr>().ok()) == literal =>
            {
                false
            }
            _ => return Err(RpcError::Endpoint),
        };
        // A DNS label such as localhost does not qualify for unauthenticated
        // loopback or plaintext access, even when its current address is local.
        let loopback = literal.is_some_and(|ip| ip.is_loopback());
        if !loopback && auth_file.is_none() {
            return Err(RpcError::Authentication);
        }
        let bearer = auth_file.map(read_bearer).transpose()?;
        let path = u.path().to_owned();
        if host.len() + path.len() + bearer.as_ref().map_or(0, |s| s.len()) + 512 > HEADER_CAP {
            return Err(RpcError::HeaderLimit);
        }
        Ok(Self {
            address: pinned_address,
            host,
            path,
            tls,
            bearer,
        })
    }
}
fn read_bearer(path: &Path) -> Result<Zeroizing<String>, RpcError> {
    #[cfg(unix)]
    {
        use std::os::unix::{fs::MetadataExt, fs::OpenOptionsExt};
        // O_NOFOLLOW prevents replacing the owner-only file with a symlink.
        let mut file = std::fs::OpenOptions::new()
            .read(true)
            .custom_flags(0x20000)
            .open(path)
            .map_err(|_| RpcError::Authentication)?;
        let metadata = file.metadata().map_err(|_| RpcError::Authentication)?;
        let owner = std::fs::metadata("/proc/self")
            .map_err(|_| RpcError::Authentication)?
            .uid();
        if !metadata.is_file()
            || metadata.uid() != owner
            || metadata.mode() & 0o077 != 0
            || metadata.len() == 0
            || metadata.len() > 8192
        {
            return Err(RpcError::Authentication);
        }
        let mut token = Zeroizing::new(String::new());
        Read::by_ref(&mut file)
            .take(8193)
            .read_to_string(&mut token)
            .map_err(|_| RpcError::Authentication)?;
        if token.len() > 8192 {
            return Err(RpcError::Authentication);
        }
        while token.ends_with('\n') || token.ends_with('\r') {
            token.pop();
        }
        if token.is_empty()
            || !token
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"-._~+/=".contains(&b))
        {
            return Err(RpcError::Authentication);
        }
        Ok(token)
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Err(RpcError::Authentication)
    }
}

pub struct HttpTransport {
    endpoint: Endpoint,
    tls_config: Arc<rustls::ClientConfig>,
    ids: AtomicU64,
    flight: Mutex<()>,
}
impl HttpTransport {
    /// All shipped activation paths stay closed. The TLS and wire implementation
    /// is exercised only with isolated, test-only fixtures in this qualification.
    pub fn new(_endpoint: Endpoint, _roots: rustls::RootCertStore) -> Result<Self, RpcError> {
        Err(RpcError::PublicExecutionDisabled)
    }
    #[cfg(test)]
    pub(crate) fn fixture(endpoint: Endpoint, roots: rustls::RootCertStore) -> Self {
        assert!(endpoint.address.ip().is_loopback());
        Self {
            endpoint,
            tls_config: Arc::new(
                rustls::ClientConfig::builder()
                    .with_root_certificates(roots)
                    .with_no_client_auth(),
            ),
            ids: AtomicU64::new(1),
            flight: Mutex::new(()),
        }
    }
}
impl RpcTransport for HttpTransport {
    fn request(
        &self,
        method: RpcMethod,
        params: Value,
        deadline: Instant,
        guard: &mut dyn FnMut() -> bool,
    ) -> Result<Value, RpcError> {
        let _flight = self.flight.try_lock().map_err(|_| RpcError::InFlight)?;
        let end = deadline.min(Instant::now() + REQUEST_TIMEOUT);
        if !params.is_array() {
            return Err(RpcError::Malformed);
        }
        json::request_depth(&params, 1)?;
        let id = self
            .ids
            .fetch_update(Ordering::SeqCst, Ordering::SeqCst, |n| n.checked_add(1))
            .map_err(|_| RpcError::Overflow)?;
        #[derive(serde::Serialize)]
        struct Request<'a> {
            jsonrpc: &'static str,
            id: u64,
            method: &'static str,
            params: &'a Value,
        }
        let mut writer = BoundedRequest {
            bytes: Zeroizing::new(Vec::new()),
            exceeded: false,
        };
        if serde_json::to_writer(
            &mut writer,
            &Request {
                jsonrpc: "2.0",
                id,
                method: method.as_str(),
                params: &params,
            },
        )
        .is_err()
        {
            return Err(if writer.exceeded {
                RpcError::RequestLimit
            } else {
                RpcError::Malformed
            });
        }
        let body = writer.bytes;
        let expected = if method == RpcMethod::SendRawTransaction {
            let raw = params
                .as_array()
                .filter(|a| a.len() == 1)
                .and_then(|a| a.first())
                .ok_or(RpcError::Malformed)?;
            Some(crate::code_hash(&data(raw)?))
        } else {
            None
        };
        let response = wire::exchange(
            &self.endpoint,
            &self.tls_config,
            &body,
            end,
            guard,
            method == RpcMethod::SendRawTransaction,
        )?;
        let value = json::response(&response, id, method)?;
        if let Some(expected) = expected {
            if data(&value)?.as_slice() != expected {
                return Err(RpcError::SubmissionHashMismatch);
            }
        }
        Ok(value)
    }
}
struct BoundedRequest {
    bytes: Zeroizing<Vec<u8>>,
    exceeded: bool,
}
impl Write for BoundedRequest {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > REQUEST_CAP)
        {
            self.exceeded = true;
            return Err(std::io::Error::from(std::io::ErrorKind::OutOfMemory));
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

pub fn canonical_quantity(v: &Value) -> Result<u128, RpcError> {
    let s = v.as_str().ok_or(RpcError::Quantity)?;
    let digits = s.strip_prefix("0x").ok_or(RpcError::Quantity)?;
    if digits.is_empty()
        || digits.len() > 1 && digits.starts_with('0')
        || !digits
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err(RpcError::Quantity);
    }
    u128::from_str_radix(digits, 16).map_err(|_| RpcError::Overflow)
}
pub fn data(v: &Value) -> Result<Vec<u8>, RpcError> {
    let s = v
        .as_str()
        .and_then(|s| s.strip_prefix("0x"))
        .ok_or(RpcError::Malformed)?;
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err(RpcError::Malformed);
    }
    hex::decode(s).map_err(|_| RpcError::Malformed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RetryDecision {
    Stop,
    WakeAt(Instant),
}
/// The caller records the attempt then returns its lease before the scheduled
/// wakeup. Retry-After is never shortened to fit a deadline. At most two reads.
pub fn read_retry(
    error: &RpcError,
    attempts: u8,
    now: Instant,
    deadline: Instant,
    jitter_ms: u16,
    consecutive_rate_limits: usize,
) -> RetryDecision {
    if attempts >= 2 || now >= deadline {
        return RetryDecision::Stop;
    }
    let wake = match error {
        RpcError::RateLimited { retry_at } => *retry_at,
        RpcError::Timeout | RpcError::Disconnected => {
            now + Duration::from_millis(1000 + u64::from(jitter_ms.min(250)))
        }
        // Invalid/missing Retry-After is represented by HTTP status, never an
        // immediate retry. This 5/10/20/30/60 s schedule belongs to the monitor.
        RpcError::HttpStatus(429 | 503) => {
            now + Duration::from_secs([5, 10, 20, 30, 60][consecutive_rate_limits.min(4)])
        }
        _ => return RetryDecision::Stop,
    };
    if wake >= deadline {
        RetryDecision::Stop
    } else {
        RetryDecision::WakeAt(wake)
    }
}

#[cfg(test)]
mod tests;
