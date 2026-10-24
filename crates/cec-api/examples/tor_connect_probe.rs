//! Explicit nonfinancial qualification of the actual PrivateTorV1 connector.
//!
//! The private controller pins the retained Tor onion and this executable. The
//! synthetic route below authorizes only a fixed harmless probe on ports 81..86;
//! it is not CEC enrollment, provider authentication, or wallet qualification.
//! No application bytes are retried by this process.

use cec_api::http::{post_blocking_guarded_private_until, serve_unix_guarded_local};
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig, PrivateTransportError,
    SocksReply,
};
use cec_api::{Code, Request, Response};
use serde::Deserialize;
use std::{
    fs::{self, OpenOptions},
    io::{self, Read, Write},
    os::unix::{
        fs::{MetadataExt, OpenOptionsExt},
        net::UnixStream,
    },
    path::{Component, Path, PathBuf},
    sync::{
        Arc,
        atomic::{AtomicUsize, Ordering},
    },
    time::{Duration, Instant},
};

const SCHEMA: &str = "cec-pndr-s23-tor-connect-probe-plan-v1";
const ROLE: &str = "nonfinancial-probe";
const OPERATION: &str = "probe";
const OPERATION_PATH: &str = "/pndr/s23-probe";
const REQUEST: &[u8] = b"S23_PROBE\n";
const RESPONSE: &[u8] = b"S23_OK\n";
const PLAN_LIMIT: u64 = 4096;
const HTTP_SCHEMA: &str = "cec-pndr-s23-tor-guarded-http-probe-plan-v1";

/// Explicitly synthetic, nonfinancial composition only. The controller starts
/// Tor after ready_marker appears, then creates start_marker after bootstrap.
/// Both markers must be absent initially and share the private plan directory.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct HttpPlan {
    schema: String,
    socks_socket: String,
    onion: String,
    port: u16,
    backend_socket: String,
    ready_marker: String,
    start_marker: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    socks_socket: String,
    onion: String,
    port: u16,
    handshake_timeout_ms: u64,
    application_timeout_ms: u64,
}

#[derive(Clone, Copy)]
enum Failure {
    Configuration,
    Refused(SocksReply),
    Transport(PrivateTransportError),
    Application,
    GuardedHttp,
}

impl Failure {
    fn label(self) -> &'static str {
        match self {
            Self::Configuration => "S23_TOR_CONNECT_PROBE_CONFIGURATION",
            Self::Refused(_) => "S23_TOR_CONNECT_PROBE_REFUSED_BEFORE_APPLICATION",
            Self::Transport(_) => "S23_TOR_CONNECT_PROBE_TRANSPORT",
            Self::Application => "S23_TOR_CONNECT_PROBE_APPLICATION",
            Self::GuardedHttp => "S23_TOR_GUARDED_HTTP_PROBE_FAILED",
        }
    }

    fn exit(self) -> i32 {
        match self {
            Self::Refused(_) => 20,
            Self::Configuration => 21,
            Self::Transport(_) => 22,
            Self::Application => 23,
            Self::GuardedHttp => 25,
        }
    }
}

type Result<T> = std::result::Result<T, Failure>;

fn exact_absolute(path: &Path) -> bool {
    path.is_absolute()
        && path
            .components()
            .collect::<std::path::PathBuf>()
            .as_os_str()
            == path.as_os_str()
        && path
            .components()
            .all(|part| matches!(part, Component::RootDir | Component::Normal(_)))
        && !path.as_os_str().as_encoded_bytes().contains(&0)
}

fn load<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    if !exact_absolute(path) {
        return Err(Failure::Configuration);
    }
    let mut at = std::path::PathBuf::new();
    for part in path.components() {
        at.push(part);
        if fs::symlink_metadata(&at)
            .map_err(|_| Failure::Configuration)?
            .file_type()
            .is_symlink()
        {
            return Err(Failure::Configuration);
        }
    }
    // Linux O_NOFOLLOW | O_NONBLOCK prevents link traversal and FIFO blocking.
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|_| Failure::Configuration)?;
    let before = file.metadata().map_err(|_| Failure::Configuration)?;
    let parent = fs::symlink_metadata(path.parent().ok_or(Failure::Configuration)?)
        .map_err(|_| Failure::Configuration)?;
    unsafe extern "C" {
        fn geteuid() -> u32;
    }
    // SAFETY: geteuid has no arguments or memory preconditions.
    let uid = unsafe { geteuid() };
    if !before.is_file()
        || before.uid() != uid
        || !matches!(before.mode() & 0o7777, 0o400 | 0o600)
        || before.nlink() != 1
        || before.len() == 0
        || before.len() > PLAN_LIMIT
        || !parent.is_dir()
        || parent.uid() != uid
        || parent.mode() & 0o7777 != 0o700
    {
        return Err(Failure::Configuration);
    }
    let mut raw = Vec::new();
    Read::by_ref(&mut file)
        .take(PLAN_LIMIT + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Failure::Configuration)?;
    let after = file.metadata().map_err(|_| Failure::Configuration)?;
    let named = fs::symlink_metadata(path).map_err(|_| Failure::Configuration)?;
    let identity = |m: &fs::Metadata| {
        (
            m.dev(),
            m.ino(),
            m.len(),
            m.mode(),
            m.uid(),
            m.nlink(),
            m.mtime(),
            m.mtime_nsec(),
            m.ctime(),
            m.ctime_nsec(),
        )
    };
    if raw.len() as u64 != before.len()
        || identity(&before) != identity(&after)
        || identity(&before) != identity(&named)
    {
        return Err(Failure::Configuration);
    }
    serde_json::from_slice(&raw).map_err(|_| Failure::Configuration)
}

impl Plan {
    fn endpoint(&self) -> Result<PrivateEndpoint> {
        if self.schema != SCHEMA
            || !(81..=86).contains(&self.port)
            || self.handshake_timeout_ms != 90_000
            || self.application_timeout_ms != 15_000
            || self.socks_socket.len() > 100
            || !exact_absolute(Path::new(&self.socks_socket))
        {
            return Err(Failure::Configuration);
        }
        // Synthetic, closed fixture identity only. Independent original route
        // and service-key authentication remains the wallet's responsibility.
        let context = [0x53; 32];
        let mut service = [0x23; 32];
        service[31] = self.port as u8;
        let route = AuthenticatedRoute::new(
            context,
            service,
            ROLE,
            &self.onion,
            self.port,
            vec![
                AllowedOperation::new(OPERATION, OPERATION_PATH)
                    .map_err(|_| Failure::Configuration)?,
            ],
        )
        .map_err(|_| Failure::Configuration)?;
        PrivateEndpoint::checked(route, &context, &service, ROLE, OPERATION, OPERATION_PATH)
            .map_err(|_| Failure::Configuration)
    }
}

fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|left| !left.is_zero())
        .ok_or(Failure::Application)
}

fn application(mut stream: UnixStream, deadline: Instant) -> Result<()> {
    let mut pending = REQUEST;
    while !pending.is_empty() {
        stream
            .set_write_timeout(Some(remaining(deadline)?))
            .map_err(|_| Failure::Application)?;
        match stream.write(pending) {
            Ok(0) => return Err(Failure::Application),
            Ok(count) => pending = &pending[count..],
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Failure::Application),
        }
    }
    let mut response = [0; 8];
    let mut received = 0;
    loop {
        stream
            .set_read_timeout(Some(remaining(deadline)?))
            .map_err(|_| Failure::Application)?;
        match stream.read(&mut response[received..]) {
            Ok(0) if &response[..received] == RESPONSE => return Ok(()),
            Ok(0) => return Err(Failure::Application),
            Ok(count) => {
                received += count;
                if received > RESPONSE.len() {
                    return Err(Failure::Application);
                }
            }
            Err(error) if error.kind() == io::ErrorKind::Interrupted => (),
            Err(_) => return Err(Failure::Application),
        }
    }
}

struct OwnedMarker {
    path: PathBuf,
    device: u64,
    inode: u64,
}

impl Drop for OwnedMarker {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.is_file()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

fn absent(path: &Path) -> bool {
    matches!(fs::symlink_metadata(path), Err(error) if error.kind() == io::ErrorKind::NotFound)
}

impl HttpPlan {
    fn endpoint(&self, plan_path: &Path) -> Result<PrivateEndpoint> {
        if self.schema != HTTP_SCHEMA
            || !exact_absolute(Path::new(&self.backend_socket))
            || self.backend_socket.len() > 100
            || self.backend_socket == self.socks_socket
            || self.ready_marker == self.start_marker
        {
            return Err(Failure::Configuration);
        }
        for marker in [&self.ready_marker, &self.start_marker] {
            let marker = Path::new(marker);
            if !exact_absolute(marker)
                || marker.parent() != plan_path.parent()
                || marker == Path::new(&self.backend_socket)
                || marker == Path::new(&self.socks_socket)
                || !absent(marker)
            {
                return Err(Failure::Configuration);
            }
        }
        // Preserve the connector probe's closed onion ports and SOCKS budget.
        Plan {
            schema: SCHEMA.into(),
            socks_socket: self.socks_socket.clone(),
            onion: self.onion.clone(),
            port: self.port,
            handshake_timeout_ms: 90_000,
            application_timeout_ms: 15_000,
        }
        .endpoint()?;
        let context = [0x53; 32];
        let service = [0x24; 32];
        // The actual HTTP client requires this role; identity and guard remain
        // explicitly synthetic and the only permitted request is GetHealth.
        let role = "native-api";
        let route = AuthenticatedRoute::new(
            context,
            service,
            role,
            &self.onion,
            self.port,
            vec![AllowedOperation::new("get_health", "/v0").map_err(|_| Failure::Configuration)?],
        )
        .map_err(|_| Failure::Configuration)?;
        PrivateEndpoint::checked(route, &context, &service, role, "get_health", "/v0")
            .map_err(|_| Failure::Configuration)
    }
}

fn guarded_http(plan_path: &Path) -> Result<()> {
    let plan: HttpPlan = load(plan_path)?;
    let endpoint = plan.endpoint(plan_path)?;
    let config = PrivateTorConfig::new(&plan.socks_socket, Duration::from_secs(90))
        .map_err(|_| Failure::Configuration)?;
    let runtime = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .map_err(|_| Failure::GuardedHttp)?;
    let handlers = Arc::new(AtomicUsize::new(0));
    let guards = Arc::new(AtomicUsize::new(0));
    let responses = Arc::new(AtomicUsize::new(0));
    let started = Instant::now();
    let mut request_elapsed_ms = 0;
    let mut stage = "startup";
    let mut ready = None;
    let passed = runtime.block_on(async {
        let seen = handlers.clone();
        let server = match tokio::time::timeout(
            Duration::from_secs(5),
            serve_unix_guarded_local(
                Path::new(&plan.backend_socket),
                1024,
                1,
                move |request, _| {
                    let invocation = seen.fetch_add(1, Ordering::SeqCst) + 1;
                    async move {
                        if invocation != 1 || !matches!(request, Request::GetHealth) {
                            return cec_api::http::ServerResponse::Json(Response::error(
                                Code::Malformed,
                            ));
                        }
                        cec_api::http::ServerResponse::Json(Response::success(
                            serde_json::json!({"s23_nonfinancial_guarded_http_probe": true}),
                        ))
                    }
                },
            ),
        )
        .await
        {
            Ok(Ok(server)) => server,
            _ => return false,
        };
        let work = async {
            let file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(0x20000 | 0x800)
                .open(&plan.ready_marker)
                .map_err(|_| ())?;
            let identity = file.metadata().map_err(|_| ())?;
            ready = Some(OwnedMarker {
                path: PathBuf::from(&plan.ready_marker),
                device: identity.dev(),
                inode: identity.ino(),
            });
            stage = "wait_for_controller";
            let marker_uid = identity.uid();
            tokio::time::timeout(Duration::from_secs(1200), async {
                loop {
                    match fs::symlink_metadata(&plan.start_marker) {
                        Ok(metadata) => {
                            return if metadata.is_file()
                                && metadata.uid() == marker_uid
                                && metadata.mode() & 0o7777 == 0o600
                                && metadata.nlink() == 1
                                && metadata.len() == 0
                            {
                                Ok(())
                            } else {
                                Err(())
                            };
                        }
                        Err(error) if error.kind() == io::ErrorKind::NotFound => (),
                        Err(_) => return Err(()),
                    }
                    tokio::time::sleep(Duration::from_millis(100)).await;
                }
            })
            .await
            .map_err(|_| ())??;
            stage = "request";
            let request_started = Instant::now();
            let counted_guards = guards.clone();
            let counted_responses = responses.clone();
            let mut client = tokio::task::spawn_blocking(move || {
                let result = post_blocking_guarded_private_until(
                    &config,
                    &endpoint,
                    &Request::GetHealth,
                    1024,
                    Duration::from_secs(15),
                    Instant::now() + Duration::from_secs(120),
                    || {
                        if counted_guards.fetch_add(1, Ordering::SeqCst) + 1 == 2 {
                            // Successful bounded synthetic guard; no financial
                            // state, authorization grant or signing operation.
                            std::thread::sleep(Duration::from_secs(6));
                        }
                        Ok(())
                    },
                );
                if result.as_ref().is_ok_and(|response| {
                    response.ok
                        && response.code.is_none()
                        && response.data
                            == Some(
                                serde_json::json!({"s23_nonfinancial_guarded_http_probe": true}),
                            )
                }) {
                    counted_responses.fetch_add(1, Ordering::SeqCst);
                    true
                } else {
                    false
                }
            });
            let result = tokio::time::timeout(Duration::from_secs(125), &mut client).await;
            request_elapsed_ms = request_started.elapsed().as_millis();
            if !matches!(result, Ok(Ok(true))) {
                // Started blocking tasks cannot be cancelled by abort. The
                // fixed inner deadline bounds normal completion; on an outer
                // timeout main exits with failure after bounded server/runtime
                // shutdown, terminating every remaining process-owned thread.
                client.abort();
                return Err(());
            }
            if handlers.load(Ordering::SeqCst) != 1
                || responses.load(Ordering::SeqCst) != 1
                || guards.load(Ordering::SeqCst) < 2
                || request_elapsed_ms < 6000
            {
                return Err(());
            }
            Ok(())
        }
        .await;
        let shutdown_ok = tokio::time::timeout(Duration::from_secs(5), server.shutdown())
            .await
            .is_ok();
        if work.is_ok() {
            stage = if shutdown_ok { "complete" } else { "shutdown" };
        }
        work.is_ok() && shutdown_ok
    });
    runtime.shutdown_timeout(Duration::from_secs(1));
    drop(ready);
    let cleanup = absent(Path::new(&plan.backend_socket)) && absent(Path::new(&plan.ready_marker));
    let passed = passed
        && cleanup
        && handlers.load(Ordering::SeqCst) == 1
        && responses.load(Ordering::SeqCst) == 1
        && guards.load(Ordering::SeqCst) >= 2;
    println!(
        "{}",
        serde_json::json!({
            "schema": "cec-pndr-s23-tor-guarded-http-probe-result-v1",
            "status": if passed { "PASS" } else { "FAIL" },
            "stage": stage,
            "synthetic_guard": true,
            "guard_calls": guards.load(Ordering::SeqCst),
            "handler_calls": handlers.load(Ordering::SeqCst),
            "successful_responses": responses.load(Ordering::SeqCst),
            "elapsed_ms": started.elapsed().as_millis(),
            "request_elapsed_ms": request_elapsed_ms,
            "cleanup": cleanup,
        })
    );
    if passed {
        Ok(())
    } else {
        Err(Failure::GuardedHttp)
    }
}

fn run() -> Result<&'static str> {
    let args: Vec<_> = std::env::args_os().collect();
    if args.len() == 3 && args[1] == "--guarded-http" {
        guarded_http(Path::new(&args[2]))?;
        return Ok("S23_TOR_GUARDED_HTTP_PROBE_PASS");
    }
    if args.len() != 2 {
        return Err(Failure::Configuration);
    }
    let plan: Plan = load(Path::new(&args[1]))?;
    let endpoint = plan.endpoint()?;
    let config = PrivateTorConfig::new(
        &plan.socks_socket,
        Duration::from_millis(plan.handshake_timeout_ms),
    )
    .map_err(|_| Failure::Configuration)?;
    let stream = config.connect(&endpoint).map_err(|error| match error {
        PrivateTransportError::DestinationRefused(reply) => Failure::Refused(reply),
        error => Failure::Transport(error),
    })?;
    application(
        stream,
        Instant::now() + Duration::from_millis(plan.application_timeout_ms),
    )?;
    Ok("S23_TOR_CONNECT_PROBE_PASS")
}

fn main() {
    std::panic::set_hook(Box::new(|_| eprintln!("S23_TOR_CONNECT_PROBE_PANIC")));
    match std::panic::catch_unwind(run) {
        Ok(Ok(label)) => println!("{label}"),
        Ok(Err(error)) => {
            eprintln!("{}", error.label());
            if let Failure::Transport(class) = error {
                // Display is the connector's closed, endpoint-free label set.
                eprintln!("S23_TOR_CONNECT_PROBE_TRANSPORT_CLASS {class}");
            }
            if let Failure::Refused(reply) = error {
                eprintln!("S23_TOR_CONNECT_PROBE_SOCKS_REPLY {}", reply.code());
            }
            std::process::exit(error.exit());
        }
        Err(_) => std::process::exit(24),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn probe_typed_refusal_preserves_exit_and_numeric_status() {
        let error = PrivateTransportError::DestinationRefused(SocksReply::HostUnreachable);
        let failure = match error {
            PrivateTransportError::DestinationRefused(reply) => Failure::Refused(reply),
            error => Failure::Transport(error),
        };
        assert_eq!(failure.exit(), 20);
        assert_eq!(
            failure.label(),
            "S23_TOR_CONNECT_PROBE_REFUSED_BEFORE_APPLICATION"
        );
        assert_eq!(error.socks_reply().map(SocksReply::code), Some(4));
    }

    #[test]
    fn probe_plan_has_closed_ports_and_budgets() {
        let mut plan = Plan {
            schema: SCHEMA.into(),
            socks_socket: "/fixture/client/socks".into(),
            onion: format!("{}d.onion", "a".repeat(55)),
            port: 81,
            handshake_timeout_ms: 90_000,
            application_timeout_ms: 15_000,
        };
        for port in 81..=86 {
            plan.port = port;
            assert!(plan.endpoint().is_ok());
        }
        for port in [0, 80, 87] {
            plan.port = port;
            assert!(plan.endpoint().is_err());
        }
        plan.port = 81;
        plan.handshake_timeout_ms += 1;
        assert!(plan.endpoint().is_err());
        plan.handshake_timeout_ms = 90_000;
        plan.application_timeout_ms += 1;
        assert!(plan.endpoint().is_err());
    }

    #[test]
    fn probe_plan_rejects_unknown_and_duplicate_fields() {
        let raw = serde_json::json!({
            "schema": SCHEMA, "socks_socket": "/fixture/client/socks",
            "onion": format!("{}d.onion", "a".repeat(55)), "port": 81,
            "handshake_timeout_ms": 90000, "application_timeout_ms": 15000,
        })
        .to_string();
        assert!(serde_json::from_str::<Plan>(&raw).is_ok());
        for addition in [r#", "unexpected": true}"#, r#", "schema": "duplicate"}"#] {
            let altered = format!("{}{addition}", raw.strip_suffix('}').unwrap());
            assert!(serde_json::from_str::<Plan>(&altered).is_err());
        }
        for path in [
            "relative",
            "/fixture/./plan",
            "/fixture//plan",
            "/fixture/../plan",
        ] {
            assert!(!exact_absolute(Path::new(path)));
        }
    }

    #[test]
    fn probe_application_requires_exact_response_and_eof() {
        for (response, accepted) in [
            (b"S23_OK\n".as_slice(), true),
            (b"S23_OK\nx".as_slice(), false),
            (b"S23_OK".as_slice(), false),
            (b"".as_slice(), false),
        ] {
            let (client, mut peer) = UnixStream::pair().unwrap();
            let worker = std::thread::spawn(move || {
                let mut request = [0; 10];
                peer.read_exact(&mut request).unwrap();
                assert_eq!(request, REQUEST);
                peer.write_all(response).unwrap();
            });
            let result = application(client, Instant::now() + Duration::from_secs(1));
            worker.join().unwrap();
            assert_eq!(result.is_ok(), accepted);
        }
    }
}
