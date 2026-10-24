//! Nonfinancial S23 timing counterexample: a synthetic SOCKS peer forwards to
//! the real Unix HTTP server. This is not Tor or financial qualification.
//! The default-server slow case preserves the baseline counterexample. Separate
//! selected-profile cases exercise the repaired timing contract.

use cec_api::http::{post_blocking_guarded_private_until, serve_unix, serve_unix_guarded_local};
use cec_api::private_transport::{
    AllowedOperation, AuthenticatedRoute, PrivateEndpoint, PrivateTorConfig,
};
use cec_api::{Code, Request, Response};
use std::os::unix::fs::PermissionsExt;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::time::{Duration, Instant};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{UnixListener, UnixStream};

struct Fixture(PathBuf);
impl Fixture {
    fn new() -> Self {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let root = std::env::temp_dir().join(format!(
            "cec-s23-guard-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        std::fs::create_dir(&root).unwrap();
        std::fs::set_permissions(&root, std::fs::Permissions::from_mode(0o700)).unwrap();
        Self(root)
    }
}
impl Drop for Fixture {
    fn drop(&mut self) {
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}

async fn exchange(
    delay: Duration,
    selected_profile: bool,
    io_timeout: Duration,
    handler_delay: Duration,
) -> (cec_api::Result<Response>, usize, usize) {
    let fixture = Fixture::new();
    let api_path = fixture.0.join("api");
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let handler = move |request, _| {
        assert!(matches!(request, Request::GetHealth));
        seen.fetch_add(1, Ordering::SeqCst);
        async move {
            tokio::time::sleep(handler_delay).await;
            cec_api::http::ServerResponse::Json(Response::success(
                serde_json::json!({"component": true}),
            ))
        }
    };
    let server = if selected_profile {
        serve_unix_guarded_local(&api_path, 1024, 1, handler).await
    } else {
        serve_unix(&api_path, 1024, 1, handler).await
    }
    .unwrap();
    let socks_path = fixture.0.join("socks");
    let listener = UnixListener::bind(&socks_path).unwrap();
    std::fs::set_permissions(&socks_path, std::fs::Permissions::from_mode(0o600)).unwrap();
    let config = PrivateTorConfig::new(&socks_path, Duration::from_secs(2)).unwrap();
    // Syntax-only route fixture, as in the existing HTTP component tests.
    let hostname = format!("{}d.onion", "a".repeat(55));
    let endpoint = PrivateEndpoint::checked(
        AuthenticatedRoute::new(
            [1; 32],
            [2; 32],
            "native-api",
            &hostname,
            80,
            vec![AllowedOperation::new("get_health", "/v0").unwrap()],
        )
        .unwrap(),
        &[1; 32],
        &[2; 32],
        "native-api",
        "get_health",
        "/v0",
    )
    .unwrap();
    let mut bridge = tokio::spawn(async move {
        let (mut client, _) = listener.accept().await.unwrap();
        let mut greeting = [0; 3];
        client.read_exact(&mut greeting).await.unwrap();
        assert_eq!(greeting, [5, 1, 2]);
        client.write_all(&[5, 2]).await.unwrap();
        let mut authentication = [0; 67];
        client.read_exact(&mut authentication).await.unwrap();
        assert_eq!(
            (authentication[0], authentication[1], authentication[34]),
            (1, 32, 32)
        );
        client.write_all(&[1, 0]).await.unwrap();
        let mut connect = [0; 5];
        client.read_exact(&mut connect).await.unwrap();
        assert_eq!(&connect[..4], &[5, 1, 0, 3]);
        let mut destination = vec![0; usize::from(connect[4]) + 2];
        client.read_exact(&mut destination).await.unwrap();
        assert_eq!(&destination[destination.len() - 2..], &80u16.to_be_bytes());
        // The selected API connection exists before SOCKS reports success.
        let mut backend = UnixStream::connect(api_path).await.unwrap();
        client
            .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 80])
            .await
            .unwrap();
        // Either side may close after the server deadline. Preserve the client
        // result below instead of treating a bridge reset as the root failure.
        let _ = tokio::io::copy_bidirectional(&mut client, &mut backend).await;
    });
    let mut client = tokio::task::spawn_blocking(move || {
        let mut guards = 0;
        let result = post_blocking_guarded_private_until(
            &config,
            &endpoint,
            &Request::GetHealth,
            1024,
            io_timeout,
            Instant::now() + Duration::from_secs(60),
            || {
                guards += 1;
                if guards == 2 {
                    std::thread::sleep(delay);
                }
                Ok(())
            },
        );
        (result, guards)
    });
    let observed = tokio::time::timeout(Duration::from_secs(45), &mut client).await;
    server.shutdown().await;
    let joined_client = match observed {
        Ok(result) => result,
        Err(_) => {
            bridge.abort();
            let _ = bridge.await;
            // A started blocking callback cannot be aborted. This synthetic
            // callback sleeps once for six seconds and the transport remains
            // bounded; join it before removing its fixture.
            let _ = client.await;
            panic!("bounded nonfinancial component exchange");
        }
    };
    let joined_bridge = match tokio::time::timeout(Duration::from_secs(5), &mut bridge).await {
        Ok(result) => result,
        Err(_) => {
            bridge.abort();
            let _ = bridge.await;
            panic!("bounded nonfinancial component bridge cleanup");
        }
    };
    joined_bridge.unwrap();
    let (result, guards) = joined_client.unwrap();
    (result, guards, calls.load(Ordering::SeqCst))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn fast_guard_completes_against_actual_unix_server() {
    let (result, guards, handlers) = exchange(
        Duration::ZERO,
        false,
        Duration::from_secs(30),
        Duration::ZERO,
    )
    .await;
    assert!(result.unwrap().ok);
    assert!(guards >= 2);
    assert_eq!(handlers, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_guard_demonstrates_server_header_deadline_gap() {
    let (result, guards, handlers) = exchange(
        Duration::from_secs(6),
        false,
        Duration::from_secs(30),
        Duration::ZERO,
    )
    .await;
    assert!(matches!(result, Err(Code::Unavailable)));
    assert!(guards >= 2);
    assert_eq!(handlers, 0);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selected_local_profile_allows_guard_beyond_default_header_window() {
    let (result, guards, handlers) = exchange(
        Duration::from_secs(6),
        true,
        Duration::from_secs(30),
        Duration::ZERO,
    )
    .await;
    assert!(result.unwrap().ok);
    assert!(guards >= 2);
    assert_eq!(handlers, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selected_local_profile_does_not_charge_guard_time_as_http_io() {
    let (result, guards, handlers) = exchange(
        Duration::from_millis(700),
        true,
        Duration::from_millis(500),
        Duration::ZERO,
    )
    .await;
    assert!(result.unwrap().ok);
    assert!(guards >= 2);
    assert_eq!(handlers, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn selected_local_profile_still_charges_slow_response_against_http_io() {
    let (result, guards, handlers) = exchange(
        Duration::from_millis(700),
        true,
        Duration::from_millis(500),
        Duration::from_secs(1),
    )
    .await;
    assert!(matches!(result, Err(Code::Unavailable)));
    assert!(guards >= 2);
    assert_eq!(handlers, 1);
}
