//! Nonfinancial S23 timing counterexample: a synthetic SOCKS peer forwards to
//! the real Unix HTTP server. This is not Tor or financial qualification.
//! The slow case preserves the current failure until the client/server timing
//! contract is repaired; passing this test does not mean that contract works.

use cec_api::http::{post_blocking_guarded_private_until, serve_unix};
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

async fn exchange(delay: Duration) -> (cec_api::Result<Response>, usize, usize) {
    let fixture = Fixture::new();
    let api_path = fixture.0.join("api");
    let calls = Arc::new(AtomicUsize::new(0));
    let seen = calls.clone();
    let server = serve_unix(&api_path, 1024, 1, move |request, _| {
        assert!(matches!(request, Request::GetHealth));
        seen.fetch_add(1, Ordering::SeqCst);
        async { Response::success(serde_json::json!({"component": true})) }
    })
    .await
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
            Duration::from_secs(30),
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
    let (result, guards, handlers) = exchange(Duration::ZERO).await;
    assert!(result.unwrap().ok);
    assert!(guards >= 2);
    assert_eq!(handlers, 1);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn slow_guard_demonstrates_server_header_deadline_gap() {
    let (result, guards, handlers) = exchange(Duration::from_secs(6)).await;
    assert!(matches!(result, Err(Code::Unavailable)));
    assert!(guards >= 2);
    assert_eq!(handlers, 0);
}
