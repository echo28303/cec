//! Hyper owns HTTP parsing; all endpoints, buffers, concurrency and durations
//! are bounded here. No redirects, proxy environment, DNS or arbitrary URLs.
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
    time::Duration,
};
use tokio::{
    io::{AsyncRead, AsyncWrite, ReadBuf},
    net::{TcpListener, TcpStream},
    sync::{Semaphore, oneshot},
    task::JoinHandle,
};
#[path = "http_bench.rs"]
mod bench;

// Checkpoint RPC JSON and its second base64 layer exceed the individual
// payment envelope. Keep a finite shared ceiling matching the node page cap;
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
            let bytes = Limited::new(response.into_body(), max_response)
                .collect()
                .await
                .map_err(|_| Code::Malformed)?
                .to_bytes();
            observation.response_bytes = Some(bytes.len());
            observation.succeeded = true;
            Ok(bytes.to_vec())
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

// The guard is evaluated when bytes can leave the process, including retries
// after socket backpressure. Checking only before connect or queueing a Hyper
// request would allow delayed writes to cross a signed funding/reveal cutoff.
struct GuardedIo<S, F> {
    stream: S,
    guard: Box<F>,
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
    mut guard: F,
) -> Result<Response> {
    if !address.ip().is_loopback()
        || address.port() == 0
        || max_response == 0
        || max_response > MAX_RESPONSE
        || timeout.is_zero()
        || timeout > Duration::from_secs(120)
    {
        return Err(Code::Malformed);
    }
    guard()?;
    let body = serde_json::to_vec(request).map_err(|_| Code::Malformed)?;
    if body.len() > MAX_RESPONSE {
        return Err(Code::Malformed);
    }
    let task = async {
        let stream = TcpStream::connect(address)
            .await
            .map_err(|_| Code::Unavailable)?;
        let stream = GuardedIo {
            stream,
            guard: Box::new(guard),
        };
        let (mut sender, connection) = hyper::client::conn::http1::handshake(TokioIo::new(stream))
            .await
            .map_err(|_| Code::Unavailable)?;
        let exchange = async {
            let request = hyper::Request::post("/v0")
                .header("host", address.to_string())
                .header("content-type", "application/json")
                .header("connection", "close")
                .body(Full::new(Bytes::from(body)))
                .map_err(|_| Code::Malformed)?;
            let response = sender
                .send_request(request)
                .await
                .map_err(|_| Code::Unavailable)?;
            if !response.status().is_success() {
                return Err(Code::Unavailable);
            }
            let raw = Limited::new(response.into_body(), max_response)
                .collect()
                .await
                .map_err(|_| Code::Malformed)?
                .to_bytes();
            serde_json::from_slice(&raw).map_err(|_| Code::Malformed)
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
    tokio::time::timeout(timeout, task)
        .await
        .map_err(|_| Code::Unavailable)?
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
    Fut: Future<Output = Response> + Send + 'static,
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

pub async fn serve<F, Fut>(
    address: SocketAddr,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<Server>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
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
                        let service=service_fn(move|request:hyper::Request<Incoming>|{
                            let handler=handler.clone();
                            async move {
                                let response=async {
                                    if request.method()!=hyper::Method::POST || request.uri().path()!="/v0" || request.uri().query().is_some() {return Response::error(Code::Malformed);}
                                    let authorization=request.headers().get("authorization").and_then(|h|h.to_str().ok()).map(str::to_owned);
                                    let Ok(body)=Limited::new(request.into_body(),max_body).collect().await else {return Response::error(Code::Malformed);};
                                    let Ok(request)=serde_json::from_slice::<Request>(&body.to_bytes()) else {return Response::error(Code::Malformed);};
                                    handler(request,authorization).await
                                }.await;
                                Ok::<_,Infallible>(json_response(response))
                            }
                        });
                        let mut builder=hyper::server::conn::http1::Builder::new();
                        builder.keep_alive(false).max_headers(32).max_buf_size(16*1024).timer(TokioTimer::new()).header_read_timeout(Duration::from_secs(5));
                        let _=tokio::time::timeout(Duration::from_secs(30),builder.serve_connection(TokioIo::new(stream),service)).await;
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
    use std::cell::Cell;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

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
                    |_, _| async { Response::success(serde_json::json!({"bounded":true})) }
                ),
                Err(Code::Malformed)
            ));
        }
        let server =
            serve_blocking_for_local_fault("127.0.0.1:0".parse().unwrap(), 128, 1, |_, _| async {
                Response::success(serde_json::json!({"bounded":true}))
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
                Response::success(serde_json::json!({"bounded":true}))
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
            &Request::ClaimSwap {
                lock_id_hex: "01".repeat(32),
                secret_b64: crate::encode(&[42; 32]),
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
            Response::success(serde_json::json!({"guarded":true}))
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
            sized_response(MAX_RESPONSE)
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
                match request {
                    Request::GetHealth => Response::success(serde_json::json!({"status":"up"})),
                    _ => Response::error(Code::Malformed),
                }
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
}
