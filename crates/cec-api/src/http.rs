//! Hyper owns HTTP parsing; all endpoints, buffers, concurrency and durations
//! are bounded here. No redirects, proxy environment, DNS or arbitrary URLs.
use crate::checkpoints::{self, Decoded, Operation};
use crate::private_transport::{PrivateEndpoint, PrivateTorConfig, PrivateTransportError};
use crate::{Code, Request, Response, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{
    convert::Infallible,
    future::Future,
    io,
    net::SocketAddr,
    pin::Pin,
    sync::Arc,
    task::{Context, Poll},
    time::{Duration, Instant},
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};
#[path = "http_bench.rs"]
mod bench;
#[path = "http_checkpoint_direct.rs"]
mod checkpoint_direct;
pub use checkpoint_direct::{
    CHECKPOINT_CHALLENGE_HEADER, CHECKPOINT_SIGNATURE_HEADER, ChallengedCheckpoint,
    post_checkpoint_blocking_challenged_direct_until,
};
#[path = "http_guarded_budget.rs"]
mod guarded_budget;
#[path = "http_guarded_diagnostic.rs"]
mod guarded_diagnostic;
#[cfg(feature = "local-fault-tests")]
#[path = "http_local_fault.rs"]
mod local_fault;
use guarded_diagnostic::{Diagnostic, Stage};
#[path = "http_unix.rs"]
mod unix;
pub use unix::{UnixServer, serve_unix, serve_unix_guarded_local, validate_unix_listener_path};

// Current checkpoint responses can exceed an individual payment envelope.
// Keep a finite shared ceiling matching the node page cap;
// request admission still uses the server's smaller configured body budget.
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
struct AbortConnection<T>(JoinHandle<T>);
impl<T> Drop for AbortConnection<T> {
    fn drop(&mut self) {
        self.0.abort();
    }
}

pub async fn post_raw(
    address: SocketAddr,
    path: &str,
    body: Vec<u8>,
    max_response: usize,
    timeout: Duration,
    authorization: Option<&str>,
) -> Result<Vec<u8>> {
    post_raw_response(
        address,
        path,
        body,
        max_response,
        timeout,
        authorization,
        false,
    )
    .await
    .map(|r| r.to_vec())
}
async fn post_raw_response(
    address: SocketAddr,
    path: &str,
    body: Vec<u8>,
    max_response: usize,
    timeout: Duration,
    authorization: Option<&str>,
    checkpoints: bool,
) -> Result<Bytes> {
    if !address.ip().is_loopback()
        || address.port() == 0
        || !matches!(path, "/v0" | "/")
        || body.len() > MAX_RESPONSE
        || max_response == 0
        || max_response > MAX_RESPONSE
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(Code::Malformed);
    }
    let mut observation = bench::Span::new(&body);
    let task = async {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|_| Code::Unavailable)?;
        observation.connect_ns = bench::now();
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Code::Unavailable)?;
        observation.handshake_ns = bench::now();
        let _connection = AbortConnection(tokio::spawn(connection));
        async {
            let mut builder = hyper::Request::post(path)
                .header("host", address.to_string())
                .header("content-type", "application/json")
                .header("connection", "close");
            if checkpoints {
                builder = builder.header("accept", checkpoints::MEDIA_TYPE);
            }
            if let Some(value) = authorization {
                builder = builder.header("authorization", value);
            }
            let request = builder
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| Code::Malformed)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Code::Unavailable)?;
            if !response.status().is_success() {
                return Err(Code::Unavailable);
            }
            if checkpoints {
                checkpoints::validate_response_headers(response.headers())?;
            }
            let bytes = Limited::new(response.into_body(), max_response)
                .collect()
                .await
                .map_err(|_| Code::Malformed)?
                .to_bytes();
            observation.response_bytes = Some(bytes.len());
            observation.succeeded = true;
            Ok(bytes)
        }
        .await
    };
    tokio::time::timeout(timeout, task)
        .await
        .map_err(|_| Code::Unavailable)?
}
pub async fn post(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Response> {
    let serialization_started_ns = bench::now();
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    if serialization_started_ns.is_some() {
        bench::emit(
            serde_json::json!({"schema":"cec-bench-http-v1","clock":"CLOCK_MONOTONIC",
            "pid":std::process::id(),"stage":"request_serialization","start_ns":serialization_started_ns,
            "end_ns":bench::now(),"request_bytes":body.len()}),
        );
    }
    let raw = post_raw(address, "/v0", body, max_response, timeout, None).await?;
    serde_json::from_slice(&raw).map_err(|_| Code::Malformed)
}
pub fn post_blocking(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post(address, request, max_response, timeout))
}

pub async fn post_checkpoints(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Decoded> {
    let operation = Operation::from_request(request).ok_or(Code::Malformed)?;
    operation.validate()?;
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    let raw = post_raw_response(address, "/v0", body, max_response, timeout, None, true).await?;
    checkpoints::decode_response(raw, operation)
}
pub fn post_checkpoints_blocking(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Decoded> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_checkpoints(address, request, max_response, timeout))
}
pub fn post_checkpoints_blocking_private_until(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
) -> Result<Decoded> {
    post_private_checkpoints_until(
        config,
        endpoint,
        request,
        max_response,
        timeout,
        deadline,
        PrivatePost::Checkpoint,
        || Ok(()),
    )
}

/// Run a native checkpoint operation over the selected private route. The
/// caller guard runs before each attempt, before its SOCKS CONNECT selector,
/// and before HTTP socket writes. The original deadline and attempt bounds
/// apply throughout.
pub fn post_checkpoints_blocking_guarded_private_until<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    guard: F,
) -> Result<Decoded> {
    post_private_checkpoints_until(
        config,
        endpoint,
        request,
        max_response,
        timeout,
        deadline,
        PrivatePost::GuardedCheckpoint,
        guard,
    )
}

fn post_private_checkpoints_until<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    mode: PrivatePost,
    mut guard: F,
) -> Result<Decoded> {
    let operation = Operation::from_request(request).ok_or(Code::Malformed)?;
    operation.validate()?;
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(async {
            let raw = post_private_body(
                config,
                endpoint,
                "/v0",
                body,
                max_response,
                timeout,
                None,
                Some(deadline),
                None,
                None,
                mode,
                || {
                    remaining_private(deadline)?;
                    guard()?;
                    remaining_private(deadline).map(|_| ())
                },
            )
            .await?;
            let decoded = checkpoints::decode_response(raw, operation);
            remaining_private(deadline)?;
            decoded
        })
}

// The guard is evaluated when bytes can leave the process, including retries
// after socket backpressure. Checking only before connect or queueing a Hyper
// request would allow delayed writes to cross a signed funding/reveal cutoff.
struct GuardedIo<S, F> {
    stream: S,
    guard: Box<F>,
    #[cfg(feature = "local-fault-tests")]
    first_payment_write: bool,
}
impl<S: AsyncRead + Unpin, F> AsyncRead for GuardedIo<S, F> {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_read(cx, buf)
    }
}
impl<S: AsyncWrite + Unpin, F: FnMut() -> Result<()>> AsyncWrite for GuardedIo<S, F> {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if (this.guard)().is_err() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        #[cfg(feature = "local-fault-tests")]
        if this.first_payment_write {
            match local_fault::before_first_payment_write() {
                Err(error) => return Poll::Ready(Err(error)),
                Ok(true) if (this.guard)().is_err() => {
                    return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
                }
                _ => (),
            }
            this.first_payment_write = false;
        }
        Pin::new(&mut this.stream).poll_write(cx, buf)
    }
    fn poll_write_vectored(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        bufs: &[io::IoSlice<'_>],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if (this.guard)().is_err() {
            return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
        }
        #[cfg(feature = "local-fault-tests")]
        if this.first_payment_write {
            match local_fault::before_first_payment_write() {
                Err(error) => return Poll::Ready(Err(error)),
                Ok(true) if (this.guard)().is_err() => {
                    return Poll::Ready(Err(io::ErrorKind::PermissionDenied.into()));
                }
                _ => (),
            }
            this.first_payment_write = false;
        }
        Pin::new(&mut this.stream).poll_write_vectored(cx, bufs)
    }
    fn is_write_vectored(&self) -> bool {
        self.stream.is_write_vectored()
    }
    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }
    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_shutdown(cx)
    }
}

/// A bounded loopback request whose writes require fresh caller authorization.
/// Guard failures stay fixed-class at this layer; callers can retain the
/// specific nonsecret policy failure in their closure. No detached connection
/// task outlives the borrowed guard or the operation timeout.
pub async fn post_guarded<F: FnMut() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    guard: F,
) -> Result<Response> {
    post_guarded_local_profile(
        address,
        request,
        max_response,
        timeout,
        None,
        guard,
        None::<fn() -> Result<()>>,
    )
    .await
    .map(|(response, _)| response)
}

/// Explicit guarded local HTTP: one cumulative I/O allowance excluding only
/// synchronous authorization, strictly inside the caller's original parent.
/// No deadline or successful guard establishes delivery or financial finality.
pub async fn post_guarded_local_until<F: FnMut() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    guard: F,
) -> Result<Response> {
    post_guarded_local_profile(
        address,
        request,
        max_response,
        timeout,
        Some(deadline),
        guard,
        None::<fn() -> Result<()>>,
    )
    .await
    .map(|(response, _)| response)
}

async fn post_guarded_local_profile<F: FnMut() -> Result<()>, R: Fn() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Option<Instant>,
    mut guard: F,
    ready: Option<R>,
) -> Result<(Response, Duration)> {
    if ready.is_some() && deadline.is_none() {
        return Err(Code::Unavailable);
    }
    let diagnostic = LocalGuardedDiagnostic::new();
    let budget = deadline
        .map(guarded_budget::Budget::new)
        .unwrap_or_else(guarded_budget::Budget::without_parent);
    let result = async {
        if !address.ip().is_loopback()
            || address.port() == 0
            || max_response == 0
            || max_response > MAX_RESPONSE
            || timeout.is_zero()
            || timeout > Duration::from_secs(120)
            || (ready.is_some() && deadline.is_none())
        {
            return Err(Code::Malformed);
        }
        if deadline.is_some_and(|end| end.saturating_duration_since(Instant::now()) < timeout) {
            diagnostic.stage("PARENT_BUDGET");
            return Err(Code::Unavailable);
        }
        diagnostic.guard(true, &mut guard)?;
        diagnostic.stage("SERIALIZE");
        let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
        if body.len() > MAX_RESPONSE {
            return Err(Code::Malformed);
        }
        if let Some(ready) = ready {
            // Scheduling only, after initial authorization. Waiting earns no
            // fresh parent or I/O time, and never substitutes for write guards.
            diagnostic.stage("NATIVE_READY_HANDOFF");
            if deadline.is_none_or(|end| end.saturating_duration_since(Instant::now()) < timeout) {
                return Err(Code::Unavailable);
            }
            let readiness = diagnostic.native_ready(ready);
            if deadline.is_none_or(|end| end.saturating_duration_since(Instant::now()) < timeout) {
                return Err(Code::Unavailable);
            }
            readiness?;
        }
        diagnostic.stage(if deadline.is_some() {
            "PARENT_BUDGET"
        } else {
            "IO_BUDGET"
        });
        // The whole unchanged I/O allowance must fit any absolute parent.
        // Only synchronous write authorization is excluded from this allowance.
        budget.start(timeout)?;
        let task = async {
            diagnostic.stage("TCP_CONNECT");
            let stream = TcpStream::connect(address)
                .await
                .map_err(|_| Code::Unavailable)?;
            let stream = GuardedIo {
                #[cfg(feature = "local-fault-tests")]
                first_payment_write: matches!(
                    request,
                    Request::SubmitPayment { .. }
                        | Request::ReservePayment { .. }
                        | Request::SubmitFeeContribution { .. }
                        | Request::SubmitFeeGroup { .. }
                ),
                stream: guarded_budget::BudgetIo {
                    stream,
                    budget: Some(budget.clone()),
                },
                guard: Box::new(|| {
                    let mut check = || diagnostic.guard(false, &mut guard);
                    budget.guard(&mut check)
                }),
            };
            diagnostic.stage("HTTP_HANDSHAKE");
            let (mut sender, connection) =
                hyper::client::conn::http1::handshake(TokioIo::new(stream))
                    .await
                    .map_err(|_| Code::Unavailable)?;
            let exchange = async {
                let request = hyper::Request::post("/v0")
                    .header("host", address.to_string())
                    .header("content-type", "application/json")
                    .header("connection", "close")
                    .body(Full::new(Bytes::from(body)))
                    .map_err(|_| Code::Malformed)?;
                diagnostic.stage("HTTP_SEND_RESPONSE");
                let response = sender
                    .send_request(request)
                    .await
                    .map_err(|_| Code::Unavailable)?;
                diagnostic.http_status(response.status().as_u16());
                if !response.status().is_success() {
                    diagnostic.stage("HTTP_STATUS");
                    return Err(Code::Unavailable);
                }
                diagnostic.stage("HTTP_BODY");
                let raw = Limited::new(response.into_body(), max_response)
                    .collect()
                    .await
                    .map_err(|_| Code::Malformed)?
                    .to_bytes();
                diagnostic.stage("DECODE");
                let response = serde_json::from_slice(&raw).map_err(|_| Code::Malformed);
                budget.check()?;
                response
            };
            // Drive both borrowed futures. If the connection ends first, the
            // response future still consumes its buffered response or channel error.
            let drive = async {
                let _ = connection.await;
                std::future::pending::<()>().await;
            };
            tokio::select! {
                result = exchange => result,
                _ = drive => unreachable!(),
            }
        };
        let response = guarded_budget::run(&budget, task).await?;
        let remaining = budget
            .deadline()?
            .checked_duration_since(Instant::now())
            .filter(|left| !left.is_zero())
            .ok_or(Code::Unavailable)?;
        Ok((response, remaining.min(timeout)))
    }
    .await;
    if let Err(code) = result {
        diagnostic.report(code);
    }
    result
}

// Fixed labels and scalar timings only: no request, destination, candidate,
// arbitrary error text, or assertion that the remote handler did/did not run.
struct LocalGuardedState {
    stage: &'static str,
    initial_guards: u64,
    write_guards: u64,
    guard_elapsed: Duration,
    initial_guard_elapsed: Duration,
    native_ready_count: u64,
    native_ready_elapsed: Duration,
    native_ready_returned: Option<Instant>,
    first_post_ready_guard: bool,
    guard_code: Option<Code>,
    http_status: Option<u16>,
}
struct LocalGuardedDiagnostic {
    started: Instant,
    state: std::sync::Mutex<LocalGuardedState>,
}
impl LocalGuardedDiagnostic {
    fn new() -> Self {
        Self {
            started: Instant::now(),
            state: std::sync::Mutex::new(LocalGuardedState {
                stage: "VALIDATION",
                initial_guards: 0,
                write_guards: 0,
                guard_elapsed: Duration::ZERO,
                initial_guard_elapsed: Duration::ZERO,
                native_ready_count: 0,
                native_ready_elapsed: Duration::ZERO,
                native_ready_returned: None,
                first_post_ready_guard: false,
                guard_code: None,
                http_status: None,
            }),
        }
    }
    fn stage(&self, stage: &'static str) {
        if let Ok(mut state) = self.state.lock() {
            if state.guard_code.is_none() {
                state.stage = stage;
            }
        }
    }
    fn http_status(&self, status: u16) {
        if let Ok(mut state) = self.state.lock() {
            state.http_status = Some(status);
        }
    }
    fn guard(&self, initial: bool, guard: &mut impl FnMut() -> Result<()>) -> Result<()> {
        let previous = self.state.lock().ok().map(|mut state| {
            let previous = state.stage;
            if initial {
                state.stage = "INITIAL_GUARD";
                state.initial_guards = state.initial_guards.saturating_add(1);
            } else {
                state.stage = "WRITE_GUARD";
                state.write_guards = state.write_guards.saturating_add(1);
            }
            previous
        });
        let started = Instant::now();
        let result = guard();
        if let Ok(mut state) = self.state.lock() {
            let elapsed = started.elapsed();
            state.guard_elapsed = state.guard_elapsed.saturating_add(elapsed);
            if initial {
                state.initial_guard_elapsed = state.initial_guard_elapsed.saturating_add(elapsed);
            } else if !state.first_post_ready_guard {
                if let Some(ready) = state.native_ready_returned {
                    state.first_post_ready_guard = true;
                    eprintln!(
                        "API_LOCAL_GUARDED_HTTP stage=POST_READY_WRITE_AUTH returned auth_elapsed_ms={} ready_to_write_ms={} authorized={}",
                        elapsed.as_millis(),
                        ready.elapsed().as_millis(),
                        result.is_ok()
                    );
                }
            }
            if let Err(code) = result {
                state.guard_code.get_or_insert(code);
            } else if state.guard_code.is_none() {
                if let Some(previous) = previous {
                    state.stage = previous;
                }
            }
        }
        result
    }
    fn native_ready(&self, ready: impl FnOnce() -> Result<()>) -> Result<()> {
        let initial_guard_elapsed_ms = self.state.lock().ok().map_or_else(
            || "UNKNOWN".to_owned(),
            |state| state.initial_guard_elapsed.as_millis().to_string(),
        );
        eprintln!(
            "API_LOCAL_GUARDED_HTTP stage=NATIVE_READY_HANDOFF begin initial_guard_elapsed_ms={initial_guard_elapsed_ms}"
        );
        let started = Instant::now();
        let result = ready();
        let elapsed = started.elapsed();
        if let Ok(mut state) = self.state.lock() {
            state.native_ready_count = state.native_ready_count.saturating_add(1);
            state.native_ready_elapsed = state.native_ready_elapsed.saturating_add(elapsed);
            if result.is_ok() {
                state.native_ready_returned = Some(Instant::now());
            }
        }
        eprintln!(
            "API_LOCAL_GUARDED_HTTP stage=NATIVE_READY_HANDOFF returned elapsed_ms={}",
            elapsed.as_millis()
        );
        result
    }
    fn report(&self, code: Code) {
        if let Ok(state) = self.state.lock() {
            let optional =
                |value: Option<u16>| value.map_or_else(|| "UNKNOWN".to_owned(), |n| n.to_string());
            eprintln!(
                "API_LOCAL_GUARDED_HTTP stage={} api_code={} guard_code={} http_status={} initial_guard_count={} write_guard_count={} guard_elapsed_ms={} initial_guard_elapsed_ms={} native_ready_count={} native_ready_elapsed_ms={} elapsed_ms={} handler_entry=UNKNOWN remote_receipt=UNKNOWN",
                state.stage,
                code as u16,
                optional(state.guard_code.map(|code| code as u16)),
                optional(state.http_status),
                state.initial_guards,
                state.write_guards,
                state.guard_elapsed.as_millis(),
                state.initial_guard_elapsed.as_millis(),
                state.native_ready_count,
                state.native_ready_elapsed.as_millis(),
                self.started.elapsed().as_millis()
            );
        } else {
            eprintln!(
                "API_LOCAL_GUARDED_HTTP stage=UNKNOWN api_code={} observation=UNAVAILABLE handler_entry=UNKNOWN remote_receipt=UNKNOWN",
                code as u16
            );
        }
    }
}

pub fn post_blocking_guarded<F: FnMut() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    guard: F,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_guarded(address, request, max_response, timeout, guard))
}

pub fn post_blocking_guarded_local_until<F: FnMut() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    guard: F,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_guarded_local_until(
            address,
            request,
            max_response,
            timeout,
            deadline,
            guard,
        ))
}

/// In-process local scheduling seam. The synchronous hook must itself wait
/// only within `deadline`; no connection or detached callback precedes it.
/// Successful readiness never caches or replaces actual-write authorization.
pub fn post_blocking_guarded_local_until_ready<F: FnMut() -> Result<()>, R: Fn() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    guard: F,
    ready: R,
) -> Result<Response> {
    post_blocking_guarded_local_accounted(
        address,
        request,
        max_response,
        timeout,
        Some(deadline),
        guard,
        Some(ready),
    )
    .map(|(response, _)| response)
}

/// Return unspent I/O from the same checked exchange budget after decoding.
/// A caller may carry this remainder into a separately authorized attempt;
/// this function grants no retry, fresh parent, or additional I/O allowance.
/// Initial authorization and readiness precede I/O accounting; actual-write
/// authorization is excluded by the existing budget without extending parent.
pub fn post_blocking_guarded_local_accounted<F: FnMut() -> Result<()>, R: Fn() -> Result<()>>(
    address: SocketAddr,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Option<Instant>,
    guard: F,
    ready: Option<R>,
) -> Result<(Response, Duration)> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_guarded_local_profile(
            address,
            request,
            max_response,
            timeout,
            deadline,
            guard,
            ready,
        ))
}

/// Explicit private-policy counterpart of `post_raw`. The route must authorize
/// the actual CEC operation. There is no direct connection or alternate route
/// on any SOCKS, HTTP, response, or authorization failure.
pub async fn post_raw_private(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    path: &str,
    body: Vec<u8>,
    max_response: usize,
    timeout: Duration,
    authorization: Option<&str>,
) -> Result<Vec<u8>> {
    post_private_body(
        config,
        endpoint,
        path,
        body,
        max_response,
        timeout,
        authorization,
        None,
        None,
        None,
        PrivatePost::Ordinary,
        || Ok(()),
    )
    .await
    .map(|r| r.to_vec())
}

async fn private_stream(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
) -> Result<tokio::net::UnixStream> {
    private_stream_until(config, endpoint, None).await
}

async fn private_stream_until(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    parent_deadline: Option<Instant>,
) -> Result<tokio::net::UnixStream> {
    private_stream_observed(
        config,
        endpoint,
        parent_deadline,
        None,
        None::<&mut fn() -> Result<()>>,
    )
    .await
}

async fn private_stream_observed<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    parent_deadline: Option<Instant>,
    diagnostic: Option<&Diagnostic>,
    mut connect_guard: Option<&mut F>,
) -> Result<tokio::net::UnixStream> {
    let deadline = Instant::now()
        .checked_add(config.handshake_timeout())
        .ok_or(Code::Unavailable)?;
    let deadline = parent_deadline.map_or(deadline, |parent| parent.min(deadline));
    let budget = remaining_private(deadline)?;
    let config = config.clone();
    let endpoint = endpoint.clone();
    let (check, requests) = connect_guard
        .is_some()
        .then(|| tokio::sync::mpsc::channel::<(Instant, oneshot::Sender<bool>)>(1))
        .unzip();
    // The connector has its own finite whole-handshake deadline. If this
    // future is cancelled, a running blocking worker finishes within that
    // bound and its returned socket is dropped; it never has HTTP bytes.
    let mut task = AbortConnection(tokio::task::spawn_blocking(move || {
        let Some(check) = check else {
            return config.connect_before(&endpoint, deadline);
        };
        config.connect_before_guarded(&endpoint, deadline, |attempt_deadline| {
            let (reply, authorized) = oneshot::channel();
            // The worker waits for this exact check on the native caller's
            // thread. Dropping the future or the response refuses the attempt.
            check
                .blocking_send((attempt_deadline, reply))
                .map_err(|_| PrivateTransportError::OperationNotAllowed)?;
            if !authorized.blocking_recv().unwrap_or(false) {
                return Err(PrivateTransportError::OperationNotAllowed);
            }
            Ok(())
        })
    }));
    let connect = async {
        let Some(mut requests) = requests else {
            return (&mut task.0).await;
        };
        loop {
            tokio::select! {
                result = &mut task.0 => return result,
                Some((attempt_deadline, reply)) = requests.recv() => {
                    let authorized = Instant::now() < attempt_deadline
                        && connect_guard.as_mut().is_some_and(|guard| guard().is_ok())
                        && Instant::now() < attempt_deadline;
                    let _ = reply.send(authorized);
                }
            }
        }
    };
    let stream = tokio::time::timeout(budget, connect)
        .await
        .map_err(|_| Code::Unavailable)?
        .map_err(|_| Code::Unavailable)?
        .map_err(|error| {
            // Fixed classes only: no destination, path, credentials or request.
            // Qualification captures stderr privately; public API errors stay
            // unchanged and never imply that an earlier operation was unseen.
            if let Some(diagnostic) = diagnostic {
                diagnostic.transport(error);
            }
            eprintln!("{}", private_connect_diagnostic(error));
            Code::Unavailable
        })?;
    stream
        .set_nonblocking(true)
        .map_err(|_| Code::Unavailable)?;
    tokio::net::UnixStream::from_std(stream).map_err(|_| Code::Unavailable)
}

fn private_connect_diagnostic(error: PrivateTransportError) -> String {
    let code = error
        .socks_reply()
        .map_or(0, crate::private_transport::SocksReply::code);
    format!("API_PRIVATE_TRANSPORT_DIAGNOSTIC stage=CONNECT class={error} socks_reply={code}")
}

/// Fetch original signed bootstrap bytes through the explicitly selected route.
/// Only fixed public bootstrap objects and the metadata-only renewal GET are supported. Returned HTTP bytes
/// remain untrusted: existing enrollment/contact/directory signature and context
/// verifiers must authenticate them before use. HTTP creates no trust event.
pub fn blocking_get_private_bytes(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    max_response: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(get_private_bytes(config, endpoint, max_response, timeout))
}

pub async fn get_private_bytes(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    max_response: usize,
    timeout: Duration,
) -> Result<Vec<u8>> {
    let public = endpoint.role() == "public-bootstrap"
        && matches!(
            (endpoint.operation(), endpoint.path()),
            ("receiving-bundle-sender", "/pndr/receiving-bundle-sender")
                | (
                    "receiving-bundle-recipient",
                    "/pndr/receiving-bundle-recipient"
                )
                | ("service-directory", "/pndr/service-directory")
        );
    let metadata_only = endpoint.role() == "signed-metadata-only"
        && endpoint.operation() == "authority-renewal"
        && endpoint.path() == "/pndr/authority-renewal";
    if !(public || metadata_only)
        || max_response == 0
        || max_response > MAX_RESPONSE
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(Code::Malformed);
    }
    // Keep Tor circuit/bootstrap latency separate from the ordinary HTTP
    // request/body deadline, as for the existing private POST callers.
    let stream = private_stream(config, endpoint).await?;
    let task = async {
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Code::Unavailable)?;
        let exchange = async {
            let request = hyper::Request::get(endpoint.path())
                .header(
                    "host",
                    format!("{}:{}", endpoint.hostname(), endpoint.port()),
                )
                .header("accept", "application/octet-stream")
                .header("connection", "close")
                .body(Full::new(Bytes::new()))
                .map_err(|_| Code::Malformed)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Code::Unavailable)?;
            // Hyper's connection API follows no redirect. Never interpret a
            // Location header or open a replacement/direct connection.
            if !response.status().is_success() {
                return Err(Code::Unavailable);
            }
            let bytes = Limited::new(response.into_body(), max_response)
                .collect()
                .await
                .map_err(|_| Code::Malformed)?
                .to_bytes();
            Ok(bytes.to_vec())
        };
        let drive = async {
            let _ = connection.await;
            std::future::pending::<()>().await;
        };
        tokio::select! {
            result = exchange => result,
            _ = drive => unreachable!(),
        }
    };
    tokio::time::timeout(timeout, task)
        .await
        .map_err(|_| Code::Unavailable)?
}

#[derive(PartialEq, Eq)]
enum PrivatePost {
    Ordinary,
    Checkpoint,
    GuardedCheckpoint,
}

async fn post_private_body<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    path: &str,
    body: Vec<u8>,
    max_response: usize,
    timeout: Duration,
    authorization: Option<&str>,
    deadline: Option<Instant>,
    io_budget: Option<guarded_budget::Budget>,
    diagnostic: Option<&Diagnostic>,
    mode: PrivatePost,
    mut guard: F,
) -> Result<Bytes> {
    if let Some(diagnostic) = diagnostic {
        diagnostic.stage(Stage::RequestValidation);
    }
    if path != "/v0"
        || body.len() > MAX_RESPONSE
        || max_response == 0
        || max_response > MAX_RESPONSE
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(Code::Malformed);
    }
    let request: Request = serde_json::from_slice(&body).map_err(|_| Code::Malformed)?;
    if endpoint.role() != "native-api"
        || endpoint.path() != path
        || request.operation_name() != endpoint.operation()
    {
        return Err(Code::Malformed);
    }
    drop(request);
    if let Some(diagnostic) = diagnostic {
        diagnostic.stage(Stage::InitialGuard);
    }
    let connect_guard = if mode == PrivatePost::GuardedCheckpoint {
        Some(&mut guard)
    } else {
        guard()?;
        None
    };
    if let Some(diagnostic) = diagnostic {
        diagnostic.stage(Stage::SocksConnect);
    }
    // Phase caps remain distinct, but aggregate callers must fit both phases
    // inside their original deadline. Cancellation never implies nondelivery.
    let stream =
        private_stream_observed(config, endpoint, deadline, diagnostic, connect_guard).await?;
    let timeout = match (deadline, io_budget.is_some()) {
        (Some(end), false) => timeout.min(remaining_private(end)?),
        _ => timeout,
    };
    if let Some(budget) = &io_budget {
        // SOCKS and its initial authorization are outside the HTTP I/O phase.
        // The entire original I/O allowance must still fit before it begins.
        budget.start(timeout).inspect_err(|_| {
            if let Some(diagnostic) = diagnostic {
                diagnostic.budget_refused();
            }
        })?;
    }
    let write_budget = if mode == PrivatePost::GuardedCheckpoint {
        // A synchronous checkpoint authorization can run past either
        // deadline before Tokio has a chance to poll the outer timer again.
        let fixed = deadline
            .map(guarded_budget::Budget::with_deadline)
            .transpose()?;
        if let Some(budget) = &fixed {
            budget.limit(timeout)?;
        }
        fixed
    } else {
        io_budget.clone()
    };
    let guard_budget = io_budget.clone();
    let task = async {
        let stream = GuardedIo {
            #[cfg(feature = "local-fault-tests")]
            first_payment_write: false,
            stream: guarded_budget::BudgetIo {
                stream,
                budget: write_budget.clone(),
            },
            guard: Box::new(move || {
                let result = match &guard_budget {
                    Some(budget) => budget.guard(&mut guard),
                    None => guard(),
                };
                if result.is_err() {
                    if let Some(diagnostic) = diagnostic {
                        diagnostic.budget_refused();
                    }
                }
                result
            }),
        };
        post_connected_body(
            stream,
            format!("{}:{}", endpoint.hostname(), endpoint.port()),
            path,
            body,
            max_response,
            authorization,
            mode != PrivatePost::Ordinary,
            diagnostic,
            None,
        )
        .await
        .map(|(body, _)| body)
    };
    match io_budget {
        Some(budget) => {
            let result = guarded_budget::run(&budget, task).await;
            if result.is_err() && budget.check().is_err() {
                if let Some(diagnostic) = diagnostic {
                    diagnostic.budget_refused();
                }
            }
            result
        }
        None => tokio::time::timeout(timeout, task)
            .await
            .map_err(|_| Code::Unavailable)?,
    }
}

async fn post_connected_body(
    stream: impl AsyncRead + AsyncWrite + Unpin,
    host: String,
    path: &str,
    body: Vec<u8>,
    max_response: usize,
    authorization: Option<&str>,
    checkpoints: bool,
    diagnostic: Option<&Diagnostic>,
    challenge: Option<[u8; 32]>,
) -> Result<(Bytes, Option<[u8; 64]>)> {
    if let Some(diagnostic) = diagnostic {
        diagnostic.stage(Stage::HttpHandshake);
    }
    let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
        .await
        .map_err(|_| Code::Unavailable)?;
    let exchange = async {
        let mut builder = hyper::Request::post(path)
            .header("host", host)
            .header("content-type", "application/json")
            .header("connection", "close");
        if checkpoints {
            builder = builder.header("accept", checkpoints::MEDIA_TYPE);
        }
        if let Some(value) = authorization {
            builder = builder.header("authorization", value);
        }
        if let Some(challenge) = challenge {
            builder = builder.header(CHECKPOINT_CHALLENGE_HEADER, hex::encode(challenge));
        }
        let request = builder
            .body(Full::new(Bytes::from(body)))
            .map_err(|_| Code::Malformed)?;
        if let Some(diagnostic) = diagnostic {
            diagnostic.stage(Stage::HttpSendResponse);
        }
        let response = sender
            .send_request(request)
            .await
            .map_err(|_| Code::Unavailable)?;
        // Hyper's connection API does not follow redirects. No failure opens
        // a replacement stream.
        if let Some(diagnostic) = diagnostic {
            diagnostic.http_status(response.status().as_u16());
        }
        if !response.status().is_success() {
            if let Some(diagnostic) = diagnostic {
                diagnostic.stage(Stage::HttpStatus);
            }
            return Err(Code::Unavailable);
        }
        if let Some(diagnostic) = diagnostic {
            diagnostic.stage(Stage::HttpBody);
        }
        if checkpoints {
            checkpoints::validate_response_headers(response.headers())?;
        }
        let signature = challenge
            .map(|_| checkpoint_direct::response_signature(response.headers()))
            .transpose()?;
        let body = Limited::new(response.into_body(), max_response)
            .collect()
            .await
            .map_err(|_| Code::Malformed)?
            .to_bytes();
        Ok((body, signature))
    };
    let drive = async {
        let _ = connection.await;
        std::future::pending::<()>().await;
    };
    tokio::select! {
        result = exchange => result,
        _ = drive => unreachable!(),
    }
}

pub async fn post_private(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Response> {
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    let raw = post_raw_private(config, endpoint, "/v0", body, max_response, timeout, None).await?;
    serde_json::from_slice(&raw).map_err(|_| Code::Malformed)
}

pub async fn post_guarded_private<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    guard: F,
) -> Result<Response> {
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    let raw = post_private_body(
        config,
        endpoint,
        "/v0",
        body,
        max_response,
        timeout,
        None,
        None,
        None,
        None,
        PrivatePost::Ordinary,
        guard,
    )
    .await?;
    serde_json::from_slice(&raw).map_err(|_| Code::Malformed)
}

fn remaining_private(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Code::Unavailable)
}

/// One original absolute deadline for SOCKS and HTTP/body together, retaining
/// each phase's configured cap and all existing route/application checks.
pub async fn post_private_until(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
) -> Result<Response> {
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    let raw = post_private_body(
        config,
        endpoint,
        "/v0",
        body,
        max_response,
        timeout,
        None,
        Some(deadline),
        None,
        None,
        PrivatePost::Ordinary,
        || Ok(()),
    )
    .await?;
    serde_json::from_slice(&raw).map_err(|_| Code::Malformed)
}

pub fn post_blocking_private_until(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_private_until(
            config,
            endpoint,
            request,
            max_response,
            timeout,
            deadline,
        ))
}

/// Guarded writes retain the requesting wallet's original absolute deadline.
/// After SOCKS, `timeout` is one cumulative HTTP I/O allowance: only measured
/// synchronous guard execution is excluded. Reads, waits and decoding consume
/// that allowance; each write still requires fresh authorization and sufficient
/// parent time for the entire unspent allowance. No guard is detached.
pub fn post_blocking_guarded_private_until<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    deadline: Instant,
    mut guard: F,
) -> Result<Response> {
    let diagnostic = Diagnostic::new(deadline);
    let io_budget = guarded_budget::Budget::new(deadline);
    let result = (|| {
        let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
        let mut initial_guard = true;
        diagnostic.stage(Stage::Runtime);
        tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .map_err(|_| Code::Unavailable)?
            .block_on(async {
                let raw = post_private_body(
                    config,
                    endpoint,
                    "/v0",
                    body,
                    max_response,
                    timeout,
                    None,
                    Some(deadline),
                    Some(io_budget.clone()),
                    Some(&diagnostic),
                    PrivatePost::Ordinary,
                    || {
                        diagnostic.guard(initial_guard, || {
                            remaining_private(deadline)
                                .inspect_err(|_| diagnostic.budget_refused())?;
                            guard()?;
                            let left = remaining_private(deadline)
                                .inspect_err(|_| diagnostic.budget_refused())?;
                            if initial_guard {
                                initial_guard = false;
                                let required = config
                                    .handshake_timeout()
                                    .checked_add(timeout)
                                    .ok_or(Code::Unavailable)?;
                                if left < required {
                                    diagnostic.budget_refused();
                                    return Err(Code::Unavailable);
                                }
                            }
                            Ok(())
                        })
                    },
                )
                .await?;
                diagnostic.stage(Stage::Decode);
                let response = serde_json::from_slice(&raw).map_err(|_| Code::Malformed);
                // Decoding is I/O-phase work too; it never earns guard credit.
                io_budget
                    .check()
                    .inspect_err(|_| diagnostic.budget_refused())?;
                response
            })
    })();
    if let Err(error) = result {
        // Fixed fields only, before wallet/API callers collapse this result.
        eprintln!("{}", diagnostic.line(error, io_budget.remaining_ms()));
    }
    result
}

pub fn post_blocking_private(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_private(
            config,
            endpoint,
            request,
            max_response,
            timeout,
        ))
}

pub fn post_blocking_guarded_private<F: FnMut() -> Result<()>>(
    config: &PrivateTorConfig,
    endpoint: &PrivateEndpoint,
    request: &Request,
    max_response: usize,
    timeout: Duration,
    guard: F,
) -> Result<Response> {
    tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?
        .block_on(post_guarded_private(
            config,
            endpoint,
            request,
            max_response,
            timeout,
            guard,
        ))
}

pub struct Server {
    pub address: SocketAddr,
    stop: Option<oneshot::Sender<()>>,
    task: JoinHandle<()>,
}
impl Server {
    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        let _ = self.task.await;
    }
}
/// Synchronous local-fault fixtures use the ordinary bounded HTTP server and
/// its existing dependency runtime. Create and drop this owner outside Tokio.
#[cfg(feature = "local-fault-tests")]
pub struct LocalFaultServer {
    runtime: tokio::runtime::Runtime,
    server: Option<Server>,
}
#[cfg(feature = "local-fault-tests")]
impl LocalFaultServer {
    pub fn address(&self) -> SocketAddr {
        self.server.as_ref().expect("held local server").address
    }
}
#[cfg(feature = "local-fault-tests")]
impl Drop for LocalFaultServer {
    fn drop(&mut self) {
        if let Some(server) = self.server.take() {
            self.runtime.block_on(server.shutdown());
        }
    }
}
/// This is a synchronous wrapper only; `serve` retains all loopback, body,
/// response, concurrency and connection-lifetime checks.
#[cfg(feature = "local-fault-tests")]
pub fn serve_blocking_for_local_fault<F, Fut>(
    address: SocketAddr,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<LocalFaultServer>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    if tokio::runtime::Handle::try_current().is_ok() {
        return Err(Code::Malformed);
    }
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| Code::Unavailable)?;
    let server = runtime.block_on(serve(address, max_body, max_connections, handler))?;
    Ok(LocalFaultServer {
        runtime,
        server: Some(server),
    })
}
struct CappedJson {
    bytes: Vec<u8>,
}
impl std::io::Write for CappedJson {
    fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
        if self
            .bytes
            .len()
            .checked_add(bytes.len())
            .is_none_or(|n| n > MAX_RESPONSE)
        {
            return Err(std::io::ErrorKind::FileTooLarge.into());
        }
        self.bytes.extend_from_slice(bytes);
        Ok(bytes.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}
fn json_response(response: Response) -> hyper::Response<Full<Bytes>> {
    let mut bounded = CappedJson { bytes: Vec::new() };
    let bytes = if serde_json::to_writer(&mut bounded, &response).is_ok() {
        bounded.bytes
    } else {
        br#"{"ok":false,"code":"BUSY","data":null}"#.to_vec()
    };
    let mut out = hyper::Response::new(Full::new(Bytes::from(bytes)));
    out.headers_mut().insert(
        "content-type",
        hyper::header::HeaderValue::from_static("application/json"),
    );
    out
}

pub enum ServerResponse {
    Json(Response),
    Checkpoints {
        operation: Operation,
        result: Result<checkpoints::Page>,
    },
}
fn server_response(response: ServerResponse) -> hyper::Response<Full<Bytes>> {
    match response {
        ServerResponse::Json(response) => json_response(response),
        ServerResponse::Checkpoints { operation, result } => {
            let bytes = checkpoints::encode(operation, result).unwrap_or_else(|code| {
                checkpoints::encode(operation, Err(code)).expect("fixed error frame")
            });
            let mut response = hyper::Response::new(Full::new(Bytes::from(bytes)));
            response.headers_mut().insert(
                "content-type",
                hyper::header::HeaderValue::from_static(checkpoints::MEDIA_TYPE),
            );
            response
        }
    }
}

#[derive(Clone, Copy)]
enum ConnectionProfile {
    Default,
    GuardedLocal,
}

// Explicitly admitted local PNDR completion may perform several fresh remote
// guards before writing headers. This finite cap does not change ordinary HTTP
// admission or the thirty-second handler/response allowance after the body.
const GUARDED_LOCAL_CONNECTION_SECONDS: u64 = 21_600;

// Both selected listener types use exactly the same HTTP parser and limits.
async fn serve_connection<S, F, Fut>(stream: S, max_body: usize, handler: Arc<F>)
where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    serve_connection_profile(
        stream,
        max_body,
        handler,
        ConnectionProfile::Default,
        Instant::now(),
    )
    .await;
}

async fn serve_connection_profile<S, F, Fut>(
    stream: S,
    max_body: usize,
    handler: Arc<F>,
    profile: ConnectionProfile,
    accepted_at: Instant,
) where
    S: AsyncRead + AsyncWrite + Unpin + Send + 'static,
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    let guarded = matches!(profile, ConnectionProfile::GuardedLocal);
    let connection_allowance = Duration::from_secs(if guarded {
        GUARDED_LOCAL_CONNECTION_SECONDS
    } else {
        30
    });
    let budget = if guarded {
        match accepted_at
            .checked_add(connection_allowance)
            .ok_or(Code::Unavailable)
            .and_then(guarded_budget::Budget::with_deadline)
        {
            Ok(budget) => Some(budget),
            Err(_) => return,
        }
    } else {
        None
    };
    let response_budget = budget.clone();
    let service = service_fn(move |request: hyper::Request<Incoming>| {
        let handler = handler.clone();
        let response_budget = response_budget.clone();
        async move {
            let response = async {
                if request.method() != hyper::Method::POST
                    || request.uri().path() != "/v0"
                    || request.uri().query().is_some()
                {
                    return ServerResponse::Json(Response::error(Code::Malformed));
                }
                let authorization = request
                    .headers()
                    .get("authorization")
                    .and_then(|h| h.to_str().ok())
                    .map(str::to_owned);
                let Ok(body) = Limited::new(request.into_body(), max_body).collect().await else {
                    return ServerResponse::Json(Response::error(Code::Malformed));
                };
                if let Some(budget) = &response_budget {
                    // Full headers/body may wait for guarded client writes, but
                    // parsing, handler and response share only thirty seconds.
                    if budget.limit(Duration::from_secs(30)).is_err() {
                        return ServerResponse::Json(Response::error(Code::Unavailable));
                    }
                }
                let Ok(request) = serde_json::from_slice::<Request>(&body.to_bytes()) else {
                    return ServerResponse::Json(Response::error(Code::Malformed));
                };
                let operation = Operation::from_request(&request);
                #[cfg(feature = "local-fault-tests")]
                let payment = matches!(
                    request,
                    Request::SubmitPayment { .. }
                        | Request::ReservePayment { .. }
                        | Request::SubmitFeeContribution { .. }
                        | Request::SubmitFeeGroup { .. }
                );
                let handled = handler(request, authorization).await;
                #[cfg(feature = "local-fault-tests")]
                if payment {
                    if let ServerResponse::Json(response) = &handled {
                        if local_fault::withhold_successful_payment_response(response)
                            .await
                            .is_err()
                        {
                            return ServerResponse::Json(Response::error(Code::Unavailable));
                        }
                    }
                }
                match (operation, handled) {
                    (Some(expected), ServerResponse::Checkpoints { operation, result })
                        if expected == operation =>
                    {
                        ServerResponse::Checkpoints { operation, result }
                    }
                    (Some(operation), _) => ServerResponse::Checkpoints {
                        operation,
                        result: Err(Code::Malformed),
                    },
                    (None, ServerResponse::Json(response)) => ServerResponse::Json(response),
                    (None, _) => ServerResponse::Json(Response::error(Code::Malformed)),
                }
            }
            .await;
            Ok::<_, Infallible>(server_response(response))
        }
    });
    let mut builder = hyper::server::conn::http1::Builder::new();
    builder
        .keep_alive(false)
        .max_headers(32)
        .max_buf_size(16 * 1024)
        .timer(TokioTimer::new())
        .header_read_timeout(Duration::from_secs(if guarded {
            GUARDED_LOCAL_CONNECTION_SECONDS
        } else {
            5
        }));
    if let Some(budget) = budget {
        let stream = guarded_budget::BudgetIo {
            stream,
            budget: Some(budget.clone()),
        };
        let _ = guarded_budget::run(&budget, async {
            builder
                .serve_connection(TokioIo::new(stream), service)
                .await
                .map_err(|_| Code::Unavailable)
        })
        .await;
    } else {
        let _ = tokio::time::timeout(
            connection_allowance,
            builder.serve_connection(TokioIo::new(stream), service),
        )
        .await;
    }
}

pub async fn serve<F, Fut>(
    address: SocketAddr,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<Server>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    serve_profile(
        address,
        max_body,
        max_connections,
        handler,
        ConnectionProfile::Default,
    )
    .await
}

/// Select only after the node's explicit local PNDR/genesis admission.
/// A request header cannot select this profile.
pub async fn serve_guarded_local<F, Fut>(
    address: SocketAddr,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<Server>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    serve_profile(
        address,
        max_body,
        max_connections,
        handler,
        ConnectionProfile::GuardedLocal,
    )
    .await
}

async fn serve_profile<F, Fut>(
    address: SocketAddr,
    max_body: usize,
    max_connections: usize,
    handler: F,
    profile: ConnectionProfile,
) -> Result<Server>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = ServerResponse> + Send + 'static,
{
    if !address.ip().is_loopback()
        || max_connections == 0
        || max_connections > 128
        || max_body == 0
        || max_connections
            .checked_mul(max_body)
            .is_none_or(|n| n > 32 * 1024 * 1024)
    {
        return Err(Code::Malformed);
    }
    let listener = TcpListener::bind(address)
        .await
        .map_err(|_| Code::Unavailable)?;
    let address = listener.local_addr().map_err(|_| Code::Unavailable)?;
    let sem = Arc::new(Semaphore::new(max_connections));
    let handler = Arc::new(handler);
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _=&mut stopped=>break,
                _=tasks.join_next(),if !tasks.is_empty()=>{},
                accepted=listener.accept()=>{
                    let Ok((stream,peer))=accepted else { break; };
                    if !peer.ip().is_loopback() {continue;}
                    let Ok(permit)=sem.clone().try_acquire_owned() else {continue;};
                    let handler=handler.clone();
                    tasks.spawn(async move {
                        let _permit=permit;
                        serve_connection_profile(stream, max_body, handler, profile, Instant::now()).await;
                    });
                }
            }
        }
        // Only this server's bounded connection tasks are cancelled on shutdown.
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });
    Ok(Server {
        address,
        stop: Some(stop),
        task,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::private_transport::{AllowedOperation, AuthenticatedRoute};
    use std::cell::Cell;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct PrivateFixture {
        root: PathBuf,
        config: PrivateTorConfig,
        endpoint: PrivateEndpoint,
        listener: tokio::net::UnixListener,
    }
    impl PrivateFixture {
        fn new() -> Self {
            Self::with_operation("native-api", "get_health", "/v0")
        }

        fn with_operation(role: &str, operation: &str, endpoint_path: &str) -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "cec-http-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            std::fs::create_dir(&root).unwrap();
            std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
            let path = root.join("socks");
            let listener = tokio::net::UnixListener::bind(&path).unwrap();
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).unwrap();
            // Syntax/version fixture only; this fake SOCKS peer does not prove
            // a valid onion checksum, Tor protocol or application identity.
            let hostname = format!("{}d.onion", "a".repeat(55));
            let route = AuthenticatedRoute::new(
                [1; 32],
                [2; 32],
                role,
                &hostname,
                80,
                vec![AllowedOperation::new(operation, endpoint_path).unwrap()],
            )
            .unwrap();
            Self {
                root,
                config: PrivateTorConfig::new(&path, Duration::from_secs(2)).unwrap(),
                endpoint: PrivateEndpoint::checked(
                    route,
                    &[1; 32],
                    &[2; 32],
                    role,
                    operation,
                    endpoint_path,
                )
                .unwrap(),
                listener,
            }
        }
    }
    impl Drop for PrivateFixture {
        fn drop(&mut self) {
            std::fs::remove_file(self.root.join("socks")).unwrap();
            std::fs::remove_dir(&self.root).unwrap();
        }
    }
    async fn component_socks(listener: &tokio::net::UnixListener) -> tokio::net::UnixStream {
        let mut stream = component_socks_auth(listener).await;
        component_socks_reply(&mut stream, 0).await;
        stream
    }

    async fn component_socks_auth(listener: &tokio::net::UnixListener) -> tokio::net::UnixStream {
        let (mut stream, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        stream.write_all(&[5, 2]).await.unwrap();
        let mut authentication = [0; 67];
        stream.read_exact(&mut authentication).await.unwrap();
        assert_eq!(
            (authentication[0], authentication[1], authentication[34]),
            (1, 32, 32)
        );
        stream.write_all(&[1, 0]).await.unwrap();
        stream
    }

    async fn component_socks_reply(stream: &mut tokio::net::UnixStream, status: u8) {
        let mut connect = [0; 5];
        stream.read_exact(&mut connect).await.unwrap();
        assert_eq!(&connect[..4], &[5, 1, 0, 3]);
        let mut destination = vec![0; usize::from(connect[4]) + 2];
        stream.read_exact(&mut destination).await.unwrap();
        assert_eq!(&destination[destination.len() - 2..], &80u16.to_be_bytes());
        // No HTTP bytes are accepted before this full SOCKS success reply.
        stream
            .write_all(&[5, status, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
    }

    #[tokio::test]
    async fn private_absolute_deadline_refuses_expired_before_connect() {
        let fixture = PrivateFixture::new();
        assert!(matches!(
            post_private_until(
                &fixture.config,
                &fixture.endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_secs(2),
                Instant::now()
            )
            .await,
            Err(Code::Unavailable)
        ));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), fixture.listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn private_guarded_deadline_expiring_in_guard_refuses_before_connect() {
        let fixture = PrivateFixture::new();
        let config = fixture.config.clone();
        let endpoint = fixture.endpoint.clone();
        let result = tokio::task::spawn_blocking(move || {
            post_blocking_guarded_private_until(
                &config,
                &endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_secs(2),
                Instant::now() + Duration::from_millis(20),
                || {
                    std::thread::sleep(Duration::from_millis(50));
                    Ok(())
                },
            )
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(Code::Unavailable)));
        assert!(
            tokio::time::timeout(Duration::from_millis(30), fixture.listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn private_guarded_write_refuses_positive_but_insufficient_reply_budget() {
        let fixture = PrivateFixture::new();
        let config =
            PrivateTorConfig::new(fixture.root.join("socks"), Duration::from_millis(100)).unwrap();
        let endpoint = fixture.endpoint.clone();
        let client = tokio::task::spawn_blocking(move || {
            let mut checks = 0;
            post_blocking_guarded_private_until(
                &config,
                &endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_millis(500),
                Instant::now() + Duration::from_millis(800),
                || {
                    checks += 1;
                    if checks == 2 {
                        std::thread::sleep(Duration::from_millis(400));
                    }
                    Ok(())
                },
            )
        });
        let mut stream = component_socks(&fixture.listener).await;
        let mut application = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut application))
            .await
            .unwrap()
            .unwrap();
        assert!(application.is_empty());
        assert!(matches!(client.await.unwrap(), Err(Code::Unavailable)));
    }

    #[tokio::test]
    async fn guarded_http_diagnostic_preserves_status_before_api_collapse() {
        let fixture = PrivateFixture::new();
        let peer = async {
            let mut stream = component_socks(&fixture.listener).await;
            let mut received = Vec::new();
            let mut buffer = [0u8; 1024];
            while !received.windows(4).any(|bytes| bytes == b"\r\n\r\n") {
                let count = stream.read(&mut buffer).await.unwrap();
                assert!(count > 0);
                received.extend_from_slice(&buffer[..count]);
            }
            stream.write_all(b"HTTP/1.1 503 Service Unavailable\r\nContent-Length: 0\r\nConnection: close\r\n\r\n").await.unwrap();
        };
        let deadline = Instant::now() + Duration::from_secs(10);
        let diagnostic = Diagnostic::new(deadline);
        let budget = guarded_budget::Budget::new(deadline);
        let mut initial = true;
        let client = post_private_body(
            &fixture.config,
            &fixture.endpoint,
            "/v0",
            serde_json::to_vec(&Request::GetHealth).unwrap(),
            1024,
            Duration::from_secs(2),
            None,
            Some(deadline),
            Some(budget.clone()),
            Some(&diagnostic),
            PrivatePost::Ordinary,
            || {
                let result = diagnostic.guard(initial, || Ok(()));
                initial = false;
                result
            },
        );
        let (result, ()) = tokio::join!(client, peer);
        assert!(matches!(result, Err(Code::Unavailable)));
        let line = diagnostic.line(result.err().unwrap(), budget.remaining_ms());
        assert!(line.starts_with("API_GUARDED_HTTP_DIAGNOSTIC stage=HTTP_STATUS class=UNAVAILABLE api_code=19 http_status=503 socks_reply=UNKNOWN initial_guard_count=1 write_guard_count="));
        assert!(line.ends_with("handler_entry=UNKNOWN remote_receipt=UNKNOWN"));
        assert!(!line.contains("write_guard_count=0 "));
        assert!(!line.contains("io_remaining_ms=UNKNOWN"));
        assert!(!line.contains(&fixture.endpoint.hostname()));
        assert!(!line.contains(&fixture.root.display().to_string()));
        // The projection contains only closed labels and unsigned numbers.
        for field in line.split_whitespace().skip(1) {
            let (key, value) = field.split_once('=').unwrap();
            match key {
                "stage" => assert_eq!(value, "HTTP_STATUS"),
                "class" => assert_eq!(value, "UNAVAILABLE"),
                "socks_reply" | "handler_entry" | "remote_receipt" => assert_eq!(value, "UNKNOWN"),
                _ => {
                    value.parse::<u128>().unwrap();
                }
            }
        }
    }

    #[test]
    fn private_connect_diagnostic_has_only_fixed_classes() {
        use crate::private_transport::{PrivateTransportError as E, SocksReply};
        assert_eq!(
            private_connect_diagnostic(E::DestinationRefused(SocksReply::HostUnreachable)),
            "API_PRIVATE_TRANSPORT_DIAGNOSTIC stage=CONNECT class=private_transport_destination_refused socks_reply=4"
        );
        assert_eq!(
            private_connect_diagnostic(E::MalformedReply),
            "API_PRIVATE_TRANSPORT_DIAGNOSTIC stage=CONNECT class=private_transport_malformed_reply socks_reply=0"
        );
    }

    #[test]
    fn private_absolute_deadline_expires_while_worker_is_queued() {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .max_blocking_threads(1)
            .build()
            .unwrap();
        runtime.block_on(async {
            let fixture = PrivateFixture::new();
            let (started_tx, started_rx) = tokio::sync::oneshot::channel();
            let (release_tx, release_rx) = std::sync::mpsc::channel();
            let occupied = tokio::task::spawn_blocking(move || {
                started_tx.send(()).unwrap();
                release_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            });
            started_rx.await.unwrap();
            let result = post_private_until(
                &fixture.config,
                &fixture.endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_secs(1),
                Instant::now() + Duration::from_millis(50),
            )
            .await;
            release_tx.send(()).unwrap();
            occupied.await.unwrap();
            // Drain the queue after cancellation before asserting no connect.
            tokio::task::spawn_blocking(|| ()).await.unwrap();
            assert!(matches!(result, Err(Code::Unavailable)));
            assert!(
                tokio::time::timeout(Duration::from_millis(30), fixture.listener.accept())
                    .await
                    .is_err()
            );
        });
    }

    #[tokio::test]
    async fn private_cancelled_handshake_closes_without_application_bytes() {
        let fixture = PrivateFixture::new();
        let config = fixture.config.clone();
        let endpoint = fixture.endpoint.clone();
        let task = tokio::spawn(async move {
            post_private_until(
                &config,
                &endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_secs(2),
                Instant::now() + Duration::from_millis(150),
            )
            .await
        });
        let (mut stream, _) = fixture.listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        stream.read_exact(&mut greeting).await.unwrap();
        task.abort();
        assert!(task.await.unwrap_err().is_cancelled());
        let mut rest = Vec::new();
        tokio::time::timeout(Duration::from_secs(1), stream.read_to_end(&mut rest))
            .await
            .unwrap()
            .unwrap();
        assert!(rest.is_empty());
    }

    #[tokio::test]
    async fn private_absolute_deadline_caps_handshake_and_body_together() {
        let fixture = PrivateFixture::new();
        let start = Instant::now();
        let request = post_private_until(
            &fixture.config,
            &fixture.endpoint,
            &Request::GetHealth,
            1024,
            Duration::from_secs(2),
            start + Duration::from_millis(250),
        );
        let peer = async {
            // Spend part of the parent budget in SOCKS; the body cannot receive
            // a fresh two-second allowance after the connector succeeds.
            tokio::time::sleep(Duration::from_millis(100)).await;
            let mut stream = component_socks(&fixture.listener).await;
            let mut application = Vec::new();
            stream.read_to_end(&mut application).await.unwrap();
            assert!(application.starts_with(b"POST /v0 HTTP/1.1"));
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(request, peer)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(Code::Unavailable)));
        assert!(start.elapsed() < Duration::from_millis(750));
    }

    #[tokio::test]
    async fn private_absolute_deadline_caps_blocking_connector_without_application() {
        let fixture = PrivateFixture::new();
        let start = Instant::now();
        let request = post_private_until(
            &fixture.config,
            &fixture.endpoint,
            &Request::GetHealth,
            1024,
            Duration::from_secs(2),
            start + Duration::from_millis(100),
        );
        let peer = async {
            let (mut stream, _) = fixture.listener.accept().await.unwrap();
            let mut greeting = [0; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            assert_eq!(greeting, [5, 1, 2]);
            // No authentication reply: the actual blocking connector must end
            // within the parent budget and close without application bytes.
            let mut rest = Vec::new();
            stream.read_to_end(&mut rest).await.unwrap();
            assert!(rest.is_empty());
        };
        let (result, ()) = tokio::time::timeout(Duration::from_secs(1), async {
            tokio::join!(request, peer)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(Code::Unavailable)));
        assert!(start.elapsed() < Duration::from_millis(750));
    }

    #[tokio::test]
    async fn private_bootstrap_get_component_rejects_unapproved_role_or_pair_before_connect() {
        for (role, operation, path) in [
            ("native-api", "service-directory", "/pndr/service-directory"),
            ("public-bootstrap", "service-directory", "/v0"),
            (
                "public-bootstrap",
                "authority-renewal",
                "/pndr/authority-renewal",
            ),
            ("native-api", "authority-renewal", "/pndr/authority-renewal"),
            (
                "signed-metadata-only",
                "service-directory",
                "/pndr/service-directory",
            ),
            ("signed-metadata-only", "authority-renewal", "/v0"),
            (
                "public-bootstrap",
                "service-directory",
                "/pndr/receiving-bundle-sender",
            ),
            (
                "public-bootstrap",
                "service-directory",
                "/pndr/service-directory?latest=true",
            ),
        ] {
            let fixture = PrivateFixture::with_operation(role, operation, path);
            assert!(matches!(
                get_private_bytes(
                    &fixture.config,
                    &fixture.endpoint,
                    1024,
                    Duration::from_secs(1),
                )
                .await,
                Err(Code::Malformed)
            ));
            assert!(
                tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn private_bootstrap_get_component_exact_bytes_limits_and_redirect_refusal() {
        // Fake SOCKS/HTTP component peers only; neither signed bootstrap bytes
        // nor Tor/application authentication is established by these fixtures.
        for (operation, path, redirect, oversized) in [
            (
                "receiving-bundle-sender",
                "/pndr/receiving-bundle-sender",
                false,
                false,
            ),
            (
                "receiving-bundle-recipient",
                "/pndr/receiving-bundle-recipient",
                false,
                false,
            ),
            ("service-directory", "/pndr/service-directory", false, false),
            ("service-directory", "/pndr/service-directory", true, false),
            ("service-directory", "/pndr/service-directory", false, true),
            ("authority-renewal", "/pndr/authority-renewal", false, false),
            ("authority-renewal", "/pndr/authority-renewal", true, false),
            ("authority-renewal", "/pndr/authority-renewal", false, true),
        ] {
            let role = if operation == "authority-renewal" {
                "signed-metadata-only"
            } else {
                "public-bootstrap"
            };
            let fixture = PrivateFixture::with_operation(role, operation, path);
            let peer = async {
                let mut stream = component_socks(&fixture.listener).await;
                let mut raw = Vec::new();
                let mut next = [0; 512];
                while !raw.ends_with(b"\r\n\r\n") {
                    let count = stream.read(&mut next).await.unwrap();
                    assert!(count != 0 && raw.len() + count <= 4096);
                    raw.extend_from_slice(&next[..count]);
                }
                assert!(raw.starts_with(format!("GET {path} HTTP/1.1\r\n").as_bytes()));
                assert!(
                    !String::from_utf8_lossy(&raw)
                        .to_ascii_lowercase()
                        .contains("authorization")
                );
                let body: &[u8] = if oversized {
                    b"123456789"
                } else {
                    b"\x00\xffraw\r\n"
                };
                let header = if redirect {
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/unsafe\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                };
                stream.write_all(header.as_bytes()).await.unwrap();
                if !redirect {
                    stream.write_all(body).await.unwrap();
                }
            };
            let request = get_private_bytes(
                &fixture.config,
                &fixture.endpoint,
                8,
                Duration::from_secs(2),
            );
            let (result, ()) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(request, peer)
            })
            .await
            .unwrap();
            if redirect {
                assert!(matches!(result, Err(Code::Unavailable)));
            } else if oversized {
                assert!(matches!(result, Err(Code::Malformed)));
            } else {
                assert_eq!(result.unwrap(), b"\x00\xffraw\r\n");
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn private_operation_and_path_mismatch_refuse_before_connect() {
        let fixture = PrivateFixture::new();
        let result = post_private(
            &fixture.config,
            &fixture.endpoint,
            &Request::GetNetwork,
            1024,
            Duration::from_secs(1),
        )
        .await;
        assert!(matches!(result, Err(Code::Malformed)));
        let result = post_raw_private(
            &fixture.config,
            &fixture.endpoint,
            "/",
            serde_json::to_vec(&Request::GetHealth).unwrap(),
            1024,
            Duration::from_secs(1),
            None,
        )
        .await;
        assert!(matches!(result, Err(Code::Malformed)));
        assert!(
            tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn private_http_component_round_trip_and_redirect_refusal() {
        for redirect in [false, true] {
            let fixture = PrivateFixture::new();
            let peer = async {
                let mut stream = component_socks(&fixture.listener).await;
                let mut raw = Vec::new();
                let mut next = [0; 512];
                while !raw.ends_with(br#"{"operation":"get_health"}"#) {
                    let n = stream.read(&mut next).await.unwrap();
                    assert!(n != 0 && raw.len() + n <= 4096);
                    raw.extend_from_slice(&next[..n]);
                }
                let body =
                    serde_json::to_vec(&Response::success(serde_json::json!({"component":true})))
                        .unwrap();
                let header = if redirect {
                    "HTTP/1.1 302 Found\r\nLocation: http://127.0.0.1:1/v0\r\nContent-Length: 0\r\nConnection: close\r\n\r\n".to_owned()
                } else {
                    format!(
                        "HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
                        body.len()
                    )
                };
                stream.write_all(header.as_bytes()).await.unwrap();
                if !redirect {
                    stream.write_all(&body).await.unwrap();
                }
                raw
            };
            let request = post_private(
                &fixture.config,
                &fixture.endpoint,
                &Request::GetHealth,
                1024,
                Duration::from_secs(2),
            );
            let (result, raw) = tokio::time::timeout(Duration::from_secs(5), async {
                tokio::join!(request, peer)
            })
            .await
            .unwrap();
            assert!(raw.starts_with(b"POST /v0 HTTP/1.1\r\n"));
            if redirect {
                assert!(matches!(result, Err(Code::Unavailable)));
            } else {
                assert_eq!(result.unwrap().into_result().unwrap()["component"], true);
            }
            assert!(
                tokio::time::timeout(Duration::from_millis(20), fixture.listener.accept())
                    .await
                    .is_err()
            );
        }
    }

    #[tokio::test]
    async fn private_guard_rechecks_after_socks_before_application_write() {
        let fixture = PrivateFixture::new();
        let peer = async {
            let mut stream = component_socks(&fixture.listener).await;
            let mut bytes = Vec::new();
            stream.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        let checks = Cell::new(0);
        let request = post_guarded_private(
            &fixture.config,
            &fixture.endpoint,
            &Request::GetHealth,
            1024,
            Duration::from_secs(2),
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 1 {
                    Ok(())
                } else {
                    Err(Code::NotReady)
                }
            },
        );
        let (result, bytes) = tokio::time::timeout(Duration::from_secs(5), async {
            tokio::join!(request, peer)
        })
        .await
        .unwrap();
        assert!(matches!(result, Err(Code::Unavailable)));
        assert!(checks.get() >= 2);
        assert!(bytes.is_empty());
    }

    #[test]
    #[cfg(feature = "local-fault-tests")]
    fn local_fault_blocking_server_preserves_bounds_and_owned_shutdown() {
        for (address, body, connections) in [
            ("192.0.2.1:0", 128, 1),
            ("127.0.0.1:0", 0, 1),
            ("127.0.0.1:0", 128, 0),
            ("127.0.0.1:0", usize::MAX, 2),
        ] {
            assert!(matches!(
                serve_blocking_for_local_fault(
                    address.parse().unwrap(),
                    body,
                    connections,
                    |_, _| async {
                        ServerResponse::Json(Response::success(serde_json::json!({"bounded":true})))
                    }
                ),
                Err(Code::Malformed)
            ));
        }
        let server =
            serve_blocking_for_local_fault("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
                ServerResponse::Json(Response::success(serde_json::json!({"bounded":true})))
            })
            .unwrap();
        let address = server.address();
        assert!(address.ip().is_loopback());
        let response = post_blocking(address, &Request::GetHealth, 4096, Duration::from_secs(2))
            .unwrap()
            .into_result()
            .unwrap();
        assert_eq!(response, serde_json::json!({"bounded":true}));
        drop(server);
        assert!(post_blocking(address, &Request::GetHealth, 4096, Duration::from_secs(1)).is_err());
    }

    #[tokio::test]
    #[cfg(feature = "local-fault-tests")]
    async fn local_fault_blocking_server_refuses_nested_runtime() {
        assert!(matches!(
            serve_blocking_for_local_fault("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
                ServerResponse::Json(Response::success(serde_json::json!({"bounded":true})))
            }),
            Err(Code::Malformed)
        ));
    }

    #[tokio::test]
    async fn guarded_request_refuses_socket_write_after_connect() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let address = listener.local_addr().unwrap();
        let received = tokio::spawn(async move {
            let (mut stream, _) = listener.accept().await.unwrap();
            let mut bytes = Vec::new();
            tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut bytes))
                .await
                .unwrap()
                .unwrap();
            bytes
        });
        let checks = Cell::new(0);
        let result = post_guarded(
            address,
            &Request::SubmitPayment {
                payment_b64: crate::encode(&[42; 32]),
            },
            1024,
            Duration::from_secs(2),
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 1 {
                    Ok(())
                } else {
                    Err(Code::NotReady)
                }
            },
        )
        .await;
        assert_eq!(result.unwrap_err(), Code::Unavailable);
        assert!(checks.get() >= 2);
        assert!(received.await.unwrap().is_empty());
    }

    #[tokio::test]
    async fn guarded_backpressure_rechecks_before_later_bytes() {
        let (writer, mut reader) = tokio::io::duplex(1);
        let allowed = Cell::new(true);
        let mut writer = GuardedIo {
            #[cfg(feature = "local-fault-tests")]
            first_payment_write: false,
            stream: writer,
            guard: Box::new(|| {
                if allowed.get() {
                    Ok(())
                } else {
                    Err(Code::NotReady)
                }
            }),
        };
        let writing = async {
            let result = writer.write_all(b"Hsecret").await;
            drop(writer);
            result
        };
        let reading = async {
            tokio::time::sleep(Duration::from_millis(20)).await;
            allowed.set(false);
            let mut bytes = Vec::new();
            reader.read_to_end(&mut bytes).await.unwrap();
            bytes
        };
        let (result, bytes) = tokio::join!(writing, reading);
        assert_eq!(result.unwrap_err().kind(), io::ErrorKind::PermissionDenied);
        assert_eq!(bytes, b"H");
    }

    #[tokio::test]
    async fn guarded_request_completes_with_live_authorization() {
        let server = serve("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
            ServerResponse::Json(Response::success(serde_json::json!({"guarded":true})))
        })
        .await
        .unwrap();
        let checks = Cell::new(0);
        let result = post_guarded(
            server.address,
            &Request::GetHealth,
            1024,
            Duration::from_secs(2),
            || {
                checks.set(checks.get() + 1);
                Ok(())
            },
        )
        .await
        .unwrap()
        .into_result()
        .unwrap();
        assert_eq!(result["guarded"], true);
        assert!(checks.get() >= 2);
        server.shutdown().await;
    }

    #[test]
    fn parentless_guarded_tcp_excludes_only_authorization_and_never_restarts_request() {
        use std::sync::atomic::AtomicUsize;
        for stall in [false, true] {
            let (address_tx, address_rx) = std::sync::mpsc::channel();
            let entered = Arc::new(AtomicUsize::new(0));
            let handler_entered = entered.clone();
            // An independent real server keeps HTTP timing independent from
            // the client's synchronous authorization callbacks.
            let server = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        address_tx.send(listener.local_addr().unwrap()).unwrap();
                        let (stream, _) = listener.accept().await.unwrap();
                        let handler = Arc::new(move |_, _| {
                            handler_entered.fetch_add(1, Ordering::SeqCst);
                            async move {
                                if stall {
                                    tokio::time::sleep(Duration::from_millis(450)).await;
                                }
                                ServerResponse::Json(Response::success(
                                    serde_json::json!({"once":true}),
                                ))
                            }
                        });
                        serve_connection_profile(
                            stream,
                            128,
                            handler,
                            ConnectionProfile::GuardedLocal,
                            Instant::now(),
                        )
                        .await;
                    });
            });
            let checks = Cell::new(0);
            let result = post_blocking_guarded(
                address_rx.recv_timeout(Duration::from_secs(2)).unwrap(),
                &Request::GetHealth,
                1024,
                Duration::from_millis(150),
                || {
                    checks.set(checks.get() + 1);
                    // Each guard individually exceeds the I/O allowance.
                    std::thread::sleep(Duration::from_millis(300));
                    Ok(())
                },
            );
            server.join().unwrap();
            assert!(checks.get() >= 2);
            assert_eq!(entered.load(Ordering::SeqCst), 1);
            if stall {
                assert_eq!(result.unwrap_err(), Code::Unavailable);
            } else {
                assert_eq!(result.unwrap().into_result().unwrap()["once"], true);
            }
        }
    }

    #[test]
    fn guarded_tcp_request_completes_after_slow_successful_write_guard() {
        use std::sync::atomic::AtomicUsize;
        // Run the real TCP HTTP parser independently: blocking authorization
        // must not also stall its header timer and hide the incompatibility.
        // The ordinary profile still refuses delayed headers. Explicit guarded
        // admission must accept them inside the unchanged absolute parent.
        for (profile, slow, succeeds) in [
            (ConnectionProfile::Default, false, true),
            (ConnectionProfile::Default, true, false),
            (ConnectionProfile::GuardedLocal, true, true),
        ] {
            let (address_tx, address_rx) = std::sync::mpsc::channel();
            let (armed_tx, armed_rx) = std::sync::mpsc::channel();
            let entered = Arc::new(AtomicUsize::new(0));
            let handler_entered = entered.clone();
            let server = std::thread::spawn(move || {
                tokio::runtime::Builder::new_current_thread()
                    .enable_all()
                    .build()
                    .unwrap()
                    .block_on(async {
                        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                        address_tx.send(listener.local_addr().unwrap()).unwrap();
                        let (stream, _) = listener.accept().await.unwrap();
                        let handler = Arc::new(move |_, _| {
                            handler_entered.fetch_add(1, Ordering::SeqCst);
                            async {
                                ServerResponse::Json(Response::success(
                                    serde_json::json!({"guarded":true}),
                                ))
                            }
                        });
                        let connection =
                            serve_connection_profile(stream, 128, handler, profile, Instant::now());
                        tokio::pin!(connection);
                        std::future::poll_fn(|cx| {
                            assert!(connection.as_mut().poll(cx).is_pending());
                            Poll::Ready(())
                        })
                        .await;
                        // First poll has armed the production HTTP header
                        // timer before the client enters its slow guard.
                        armed_tx.send(()).unwrap();
                        connection.await;
                    });
            });
            let address = address_rx.recv_timeout(Duration::from_secs(2)).unwrap();
            let checks = Cell::new(0);
            let response = post_blocking_guarded_local_until(
                address,
                &Request::GetHealth,
                1024,
                // A six-second guard exceeds the cumulative two-second I/O
                // allowance; only its own measured interval earns exclusion.
                Duration::from_secs(2),
                Instant::now() + Duration::from_secs(15),
                || {
                    checks.set(checks.get() + 1);
                    if checks.get() == 2 {
                        armed_rx.recv_timeout(Duration::from_secs(2)).unwrap();
                        if slow {
                            std::thread::sleep(Duration::from_secs(6));
                        }
                    }
                    Ok(())
                },
            );
            server.join().unwrap();
            assert!(checks.get() >= 2);
            if !succeeds {
                assert!(matches!(response, Err(Code::Unavailable)));
                assert_eq!(entered.load(Ordering::SeqCst), 0);
                continue;
            }
            // Component transport evidence only, never payment/delivery proof.
            let data = response
                .expect("successful authorization must reach the TCP handler")
                .into_result()
                .unwrap();
            assert_eq!(data["guarded"], true);
            assert_eq!(entered.load(Ordering::SeqCst), 1);
        }
    }

    #[test]
    fn guarded_local_ready_waits_after_initial_guard_before_connect_and_write_guards() {
        use std::sync::atomic::AtomicUsize;
        let phase = Arc::new(AtomicUsize::new(0));
        let accepted = Arc::new(AtomicUsize::new(0));
        let entered = Arc::new(AtomicUsize::new(0));
        let (address_tx, address_rx) = std::sync::mpsc::channel();
        let server_phase = phase.clone();
        let server_accepted = accepted.clone();
        let server_entered = entered.clone();
        let server = std::thread::spawn(move || {
            tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
                .unwrap()
                .block_on(async {
                    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
                    address_tx.send(listener.local_addr().unwrap()).unwrap();
                    let (stream, _) = listener.accept().await.unwrap();
                    assert_eq!(server_phase.load(Ordering::SeqCst), 2);
                    server_accepted.fetch_add(1, Ordering::SeqCst);
                    let handler = Arc::new(move |_, _| {
                        server_entered.fetch_add(1, Ordering::SeqCst);
                        async {
                            ServerResponse::Json(Response::success(
                                serde_json::json!({"ready":true}),
                            ))
                        }
                    });
                    serve_connection_profile(
                        stream,
                        128,
                        handler,
                        ConnectionProfile::GuardedLocal,
                        Instant::now(),
                    )
                    .await;
                });
        });
        let address = address_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        let checks = Cell::new(0);
        let readiness = Cell::new(0);
        let result = post_blocking_guarded_local_until_ready(
            address,
            &Request::GetHealth,
            1024,
            Duration::from_millis(250),
            Instant::now() + Duration::from_secs(3),
            || {
                checks.set(checks.get() + 1);
                if checks.get() == 1 {
                    assert_eq!(phase.swap(1, Ordering::SeqCst), 0);
                } else {
                    assert_eq!(phase.load(Ordering::SeqCst), 2);
                }
                Ok(())
            },
            || {
                assert_eq!(phase.load(Ordering::SeqCst), 1);
                assert_eq!(accepted.load(Ordering::SeqCst), 0);
                readiness.set(readiness.get() + 1);
                // Longer than the I/O allowance: waiting is debited from the
                // original parent, before that I/O allowance begins.
                std::thread::sleep(Duration::from_millis(300));
                assert_eq!(accepted.load(Ordering::SeqCst), 0);
                phase.store(2, Ordering::SeqCst);
                Ok(())
            },
        );
        server.join().unwrap();
        assert_eq!(result.unwrap().into_result().unwrap()["ready"], true);
        assert_eq!(readiness.get(), 1);
        assert!(checks.get() >= 2);
        assert_eq!(accepted.load(Ordering::SeqCst), 1);
        assert_eq!(entered.load(Ordering::SeqCst), 1);
    }

    #[test]
    fn guarded_local_accounted_delayed_headers_use_full_io_allowance() {
        // Real TCP/HTTP scheduling fixture only. Guards and readiness run on
        // this caller, independently of the server's actual header response.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let server = runtime
            .block_on(serve_guarded_local(
                "127.0.0.1:0".parse().unwrap(),
                1024,
                1,
                |_, _| async {
                    // This exceeds the obsolete one-third (300ms) allocation.
                    tokio::time::sleep(Duration::from_millis(450)).await;
                    ServerResponse::Json(Response::success(serde_json::json!({"delayed":true})))
                },
            ))
            .unwrap();
        let checks = Cell::new(0);
        let result = post_blocking_guarded_local_accounted(
            server.address,
            &Request::GetHealth,
            1024,
            Duration::from_millis(900),
            Some(Instant::now() + Duration::from_secs(5)),
            || {
                checks.set(checks.get() + 1);
                std::thread::sleep(Duration::from_millis(500));
                Ok(())
            },
            Some(|| {
                std::thread::sleep(Duration::from_millis(500));
                Ok(())
            }),
        );
        runtime.block_on(server.shutdown());
        let (response, remaining) = result.unwrap();
        assert_eq!(response.into_result().unwrap()["delayed"], true);
        assert!(checks.get() >= 2);
        assert!(remaining <= Duration::from_millis(450));
        assert!(
            remaining > Duration::from_millis(200),
            "authorization/readiness excluded"
        );
    }

    #[test]
    fn guarded_local_ready_refusal_or_parent_budget_never_connects() {
        // Failed initial authorization skips the hook. Failed readiness,
        // expired parent, and insufficient unchanged reply allowance all
        // refuse without a TCP connection or any application bytes.
        for case in 0..4 {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let checks = Cell::new(0);
            let readiness = Cell::new(0);
            let result = post_blocking_guarded_local_until_ready(
                listener.local_addr().unwrap(),
                &Request::GetHealth,
                1024,
                Duration::from_millis(100),
                Instant::now() + Duration::from_millis(250),
                || {
                    checks.set(checks.get() + 1);
                    if case == 0 {
                        Err(Code::NotReady)
                    } else {
                        Ok(())
                    }
                },
                || {
                    readiness.set(readiness.get() + 1);
                    match case {
                        1 => Err(Code::Unavailable),
                        2 => {
                            std::thread::sleep(Duration::from_millis(280));
                            Ok(())
                        }
                        3 => {
                            std::thread::sleep(Duration::from_millis(180));
                            Ok(())
                        }
                        _ => panic!("refused initial authorization must skip readiness"),
                    }
                },
            );
            assert_eq!(checks.get(), 1);
            assert_eq!(readiness.get(), u64::from(case != 0));
            assert_eq!(
                result.unwrap_err(),
                if case == 0 {
                    Code::NotReady
                } else {
                    Code::Unavailable
                }
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let result = post_blocking_guarded_local_accounted(
            listener.local_addr().unwrap(),
            &Request::GetHealth,
            1024,
            Duration::from_millis(100),
            Some(Instant::now()),
            || panic!("expired parent cannot authorize"),
            Some(|| panic!("expired parent cannot schedule readiness")),
        );
        assert_eq!(result.unwrap_err(), Code::Unavailable);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        let result = post_blocking_guarded_local_accounted(
            listener.local_addr().unwrap(),
            &Request::GetHealth,
            1024,
            Duration::from_millis(100),
            None,
            || panic!("readiness without a parent cannot authorize"),
            Some(|| panic!("readiness requires its original parent")),
        );
        assert_eq!(result.unwrap_err(), Code::Unavailable);
        assert_eq!(
            listener.accept().unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
    }

    #[test]
    fn guarded_local_until_refuses_parent_expiry_or_failed_guard_before_connect() {
        for expires_in_guard in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            listener.set_nonblocking(true).unwrap();
            let checks = Cell::new(0);
            let parent = Instant::now() + Duration::from_millis(150);
            let response = post_blocking_guarded_local_until(
                listener.local_addr().unwrap(),
                &Request::GetHealth,
                1024,
                Duration::from_millis(50),
                parent,
                || {
                    checks.set(checks.get() + 1);
                    if expires_in_guard {
                        std::thread::sleep(Duration::from_millis(180));
                        Ok(())
                    } else {
                        Err(Code::NotReady)
                    }
                },
            );
            assert_eq!(checks.get(), 1);
            assert_eq!(
                response.unwrap_err(),
                if expires_in_guard {
                    Code::Unavailable
                } else {
                    Code::NotReady
                }
            );
            assert_eq!(
                listener.accept().unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
        }
    }

    #[test]
    fn guarded_local_until_refuses_expired_or_rejected_write_without_application_bytes() {
        use std::io::Read;
        for expires_in_guard in [false, true] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            let server = std::thread::spawn(move || {
                let (mut stream, _) = listener.accept().unwrap();
                stream
                    .set_read_timeout(Some(Duration::from_secs(2)))
                    .unwrap();
                let mut bytes = Vec::new();
                stream.read_to_end(&mut bytes).unwrap();
                bytes
            });
            let checks = Cell::new(0);
            let response = post_blocking_guarded_local_until(
                address,
                &Request::GetHealth,
                1024,
                Duration::from_millis(50),
                Instant::now() + Duration::from_millis(250),
                || {
                    checks.set(checks.get() + 1);
                    if checks.get() == 2 {
                        if expires_in_guard {
                            std::thread::sleep(Duration::from_millis(300));
                        } else {
                            return Err(Code::NotReady);
                        }
                    }
                    Ok(())
                },
            );
            let bytes = server.join().unwrap();
            assert_eq!(response.unwrap_err(), Code::Unavailable);
            assert_eq!(checks.get(), 2);
            assert!(bytes.is_empty());
        }
    }

    #[tokio::test]
    async fn explicit_guarded_local_tcp_listener_completes_live_request() {
        let server = serve_guarded_local("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
            ServerResponse::Json(Response::success(serde_json::json!({"guarded":true})))
        })
        .await
        .unwrap();
        let checks = Cell::new(0);
        let response = post_guarded_local_until(
            server.address,
            &Request::GetHealth,
            1024,
            Duration::from_secs(1),
            Instant::now() + Duration::from_secs(5),
            || {
                checks.set(checks.get() + 1);
                Ok(())
            },
        )
        .await
        .unwrap()
        .into_result()
        .unwrap();
        assert_eq!(response["guarded"], true);
        assert!(checks.get() >= 2);
        server.shutdown().await;
    }

    fn sized_response(bytes: usize) -> Response {
        let overhead = serde_json::to_vec(&Response::success(serde_json::json!({"payload":""})))
            .unwrap()
            .len();
        Response::success(serde_json::json!({"payload":"a".repeat(bytes - overhead)}))
    }

    #[tokio::test]
    async fn exact_large_response_ceiling_and_one_over_preserve_transport_bounds() {
        // Serializer/HTTP envelope coverage only, not genuine payment throughput.
        let exact = json_response(sized_response(MAX_RESPONSE))
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(exact.len(), MAX_RESPONSE);
        assert!(serde_json::from_slice::<Response>(&exact).unwrap().ok);
        drop(exact);
        let rejected = json_response(sized_response(MAX_RESPONSE + 1))
            .into_body()
            .collect()
            .await
            .unwrap()
            .to_bytes();
        assert_eq!(
            serde_json::from_slice::<Response>(&rejected).unwrap().code,
            Some(Code::Busy)
        );
        let server = serve("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
            ServerResponse::Json(sized_response(MAX_RESPONSE))
        })
        .await
        .unwrap();
        let body = serde_json::to_vec(&Request::GetHealth).unwrap();
        let read = post_raw(
            server.address,
            "/v0",
            body.clone(),
            MAX_RESPONSE,
            Duration::from_secs(20),
            None,
        )
        .await
        .unwrap();
        assert_eq!(read.len(), MAX_RESPONSE);
        drop(read);
        assert_eq!(
            post_raw(
                server.address,
                "/v0",
                body.clone(),
                MAX_RESPONSE - 1,
                Duration::from_secs(20),
                None
            )
            .await
            .unwrap_err(),
            Code::Malformed
        );
        assert_eq!(
            post_raw(
                server.address,
                "/v0",
                body,
                MAX_RESPONSE + 1,
                Duration::from_secs(20),
                None
            )
            .await
            .unwrap_err(),
            Code::Malformed
        );
        server.shutdown().await;
    }

    #[tokio::test]
    async fn loopback_json_limits_and_shutdown() {
        let server = serve(
            "127.0.0.1:0".parse().unwrap(),
            128,
            2,
            |request, _| async move {
                ServerResponse::Json(match request {
                    Request::GetHealth => Response::success(serde_json::json!({"status":"up"})),
                    _ => Response::error(Code::Malformed),
                })
            },
        )
        .await
        .unwrap();
        assert_eq!(
            post(
                server.address,
                &Request::GetHealth,
                1024,
                Duration::from_secs(2)
            )
            .await
            .unwrap()
            .into_result()
            .unwrap()["status"],
            "up"
        );
        let large = Request::SubmitPayment {
            payment_b64: "a".repeat(200),
        };
        assert_eq!(
            post(server.address, &large, 1024, Duration::from_secs(2))
                .await
                .unwrap()
                .code,
            Some(Code::Malformed)
        );
        assert!(
            post(
                "192.0.2.1:80".parse().unwrap(),
                &Request::GetHealth,
                1024,
                Duration::from_secs(1)
            )
            .await
            .is_err()
        );
        assert!(
            post(
                server.address,
                &Request::GetHealth,
                2,
                Duration::from_secs(2)
            )
            .await
            .is_err()
        );
        server.shutdown().await;
    }
    mod checkpoint_transport_tests {
        use super::*;
        include!("http_checkpoint_tests.rs");
    }
}
