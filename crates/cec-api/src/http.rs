//! Hyper owns HTTP parsing; all endpoints, buffers, concurrency and durations
//! are bounded here. No redirects, proxy environment, DNS or arbitrary URLs.
use crate::{Code, Request, Response, Result};
use bytes::Bytes;
use http_body_util::{BodyExt, Full, Limited};
use hyper::{body::Incoming, service::service_fn};
use hyper_util::rt::{TokioIo, TokioTimer};
use std::{convert::Infallible, future::Future, net::SocketAddr, sync::Arc, time::Duration};
use tokio::{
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
