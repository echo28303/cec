//! Owner-private Unix backend for an exact onion-service mapping of the existing
//! public node HTTP API. It exposes no owner, guard, signing or consensus IPC.
//! Same-UID peer credentials constrain local transport access; they do not grant
//! application authorization. Parsing and all HTTP bounds are shared with TCP.

use super::*;
use std::fs;
use std::os::unix::fs::{FileTypeExt, MetadataExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use tokio::net::UnixListener;

fn effective_uid() -> Result<u32> {
    // Use the same Linux effective-UID source as the node's private-file reader.
    // This status contains no application secrets and is never logged.
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|status| {
            status
                .lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(2))
                .and_then(|value| value.parse().ok())
        })
        .ok_or(Code::Unavailable)
}

/// Preflight without creating directories, unlinking sockets or changing modes.
/// Any existing endpoint, including a stale socket, requires explicit disposition
/// by its owner. Ancestors must have no symlinks; the immediate parent must be an
/// existing effective-UID-owned directory with no group or other permissions.
pub fn validate_unix_listener_path(path: &Path) -> Result<()> {
    use std::os::unix::ffi::OsStrExt;
    if !path.is_absolute()
        || path.as_os_str().as_bytes().len() >= 108
        || path.as_os_str().as_bytes().contains(&0)
        || path
            .components()
            .any(|part| !matches!(part, Component::RootDir | Component::Normal(_)))
    {
        return Err(Code::Malformed);
    }
    let uid = effective_uid()?;
    let parent = path.parent().ok_or(Code::Malformed)?;
    let mut cursor = PathBuf::new();
    for component in parent.components() {
        cursor.push(component);
        let metadata = fs::symlink_metadata(&cursor).map_err(|_| Code::Unavailable)?;
        if !metadata.is_dir() || metadata.file_type().is_symlink() {
            return Err(Code::Malformed);
        }
    }
    let metadata = fs::symlink_metadata(parent).map_err(|_| Code::Unavailable)?;
    if metadata.uid() != uid || metadata.permissions().mode() & 0o077 != 0 {
        return Err(Code::LocalAuthRequired);
    }
    match fs::symlink_metadata(path) {
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        _ => Err(Code::Unavailable),
    }
}

struct OwnedSocket {
    path: PathBuf,
    device: u64,
    inode: u64,
}
impl Drop for OwnedSocket {
    fn drop(&mut self) {
        if let Ok(metadata) = fs::symlink_metadata(&self.path)
            && metadata.file_type().is_socket()
            && !metadata.file_type().is_symlink()
            && metadata.dev() == self.device
            && metadata.ino() == self.inode
        {
            let _ = fs::remove_file(&self.path);
        }
    }
}

pub struct UnixServer {
    stop: Option<oneshot::Sender<()>>,
    task: Option<JoinHandle<()>>,
}
impl UnixServer {
    pub async fn shutdown(mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        if let Some(task) = self.task.take() {
            let _ = task.await;
        }
    }
}
impl Drop for UnixServer {
    fn drop(&mut self) {
        if let Some(stop) = self.stop.take() {
            let _ = stop.send(());
        }
        // Cancellation drops the listener, its JoinSet (aborting this server's
        // connection tasks) and OwnedSocket. No detached accept loop survives.
        if let Some(task) = self.task.take() {
            task.abort();
        }
    }
}

/// Select this listener explicitly instead of a direct TCP listener. The same
/// bounded HTTP connection function and unchanged handler serve both transports.
pub async fn serve_unix<F, Fut>(
    path: &Path,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<UnixServer>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    serve_unix_negotiated(
        path,
        max_body,
        max_connections,
        move |request, authorization, _| {
            let response = handler(request, authorization);
            async move { NegotiatedResponse::Json(response.await) }
        },
    )
    .await
}
pub async fn serve_unix_guarded_local<F, Fut>(
    path: &Path,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<UnixServer>
where
    F: Fn(Request, Option<String>) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = Response> + Send + 'static,
{
    serve_unix_guarded_local_negotiated(
        path,
        max_body,
        max_connections,
        move |request, authorization, _| {
            let response = handler(request, authorization);
            async move { NegotiatedResponse::Json(response.await) }
        },
    )
    .await
}

pub async fn serve_unix_negotiated<F, Fut>(
    path: &Path,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<UnixServer>
where
    F: Fn(Request, Option<String>, Representation) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = NegotiatedResponse> + Send + 'static,
{
    serve_unix_profile(
        path,
        max_body,
        max_connections,
        handler,
        ConnectionProfile::Default,
    )
    .await
}

/// Explicit local guarded-submission profile. Only an already authorized local
/// caller may select this instead of the default five/thirty-second profile.
/// Headers and the accepted connection are capped at 21600 seconds; after the
/// complete request body, parsing, handler and response share thirty seconds.
/// This function grants no protocol, funding, signing or network authorization.
pub async fn serve_unix_guarded_local_negotiated<F, Fut>(
    path: &Path,
    max_body: usize,
    max_connections: usize,
    handler: F,
) -> Result<UnixServer>
where
    F: Fn(Request, Option<String>, Representation) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = NegotiatedResponse> + Send + 'static,
{
    serve_unix_profile(
        path,
        max_body,
        max_connections,
        handler,
        ConnectionProfile::GuardedLocal,
    )
    .await
}

async fn serve_unix_profile<F, Fut>(
    path: &Path,
    max_body: usize,
    max_connections: usize,
    handler: F,
    profile: ConnectionProfile,
) -> Result<UnixServer>
where
    F: Fn(Request, Option<String>, Representation) -> Fut + Send + Sync + 'static,
    Fut: Future<Output = NegotiatedResponse> + Send + 'static,
{
    if max_connections == 0
        || max_connections > 128
        || max_body == 0
        || max_connections
            .checked_mul(max_body)
            .is_none_or(|bytes| bytes > 32 * 1024 * 1024)
    {
        return Err(Code::Malformed);
    }
    validate_unix_listener_path(path)?;
    let uid = effective_uid()?;
    let listener = UnixListener::bind(path).map_err(|_| Code::Unavailable)?;
    let metadata = fs::symlink_metadata(path).map_err(|_| Code::Unavailable)?;
    if !metadata.file_type().is_socket() || metadata.uid() != uid {
        return Err(Code::LocalAuthRequired);
    }
    let owned = OwnedSocket {
        path: path.to_owned(),
        device: metadata.dev(),
        inode: metadata.ino(),
    };
    // The parent is already private, including during bind-to-chmod startup.
    fs::set_permissions(path, fs::Permissions::from_mode(0o600)).map_err(|_| Code::Unavailable)?;
    let sem = Arc::new(Semaphore::new(max_connections));
    let handler = Arc::new(handler);
    let (stop, mut stopped) = oneshot::channel();
    let task = tokio::spawn(async move {
        let _owned = owned;
        let mut tasks = tokio::task::JoinSet::new();
        loop {
            tokio::select! {
                _ = &mut stopped => break,
                _ = tasks.join_next(), if !tasks.is_empty() => {},
                accepted = listener.accept() => {
                    let Ok((stream, _)) = accepted else { break; };
                    let accepted_at = Instant::now();
                    if stream.peer_cred().map(|peer| peer.uid() != uid).unwrap_or(true) {
                        continue;
                    }
                    let Ok(permit) = sem.clone().try_acquire_owned() else { continue; };
                    let handler = handler.clone();
                    tasks.spawn(async move {
                        let _permit = permit;
                        super::serve_connection_profile(stream, max_body, handler, profile, accepted_at).await;
                    });
                }
            }
        }
        tasks.abort_all();
        while tasks.join_next().await.is_some() {}
    });
    Ok(UnixServer {
        stop: Some(stop),
        task: Some(task),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    struct Fixture(PathBuf);
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "cec-http-unix-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            Self(root)
        }
        fn path(&self) -> PathBuf {
            self.0.join("public-api")
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir(&self.0).unwrap();
        }
    }

    #[tokio::test]
    async fn unix_backend_component_uses_shared_http_and_cleans_owned_socket() {
        let fixture = Fixture::new();
        let path = fixture.path();
        let server = serve_unix(&path, 1024, 2, |request, authorization| async move {
            assert!(matches!(request, Request::GetHealth));
            assert_eq!(
                authorization.as_deref(),
                Some("Bearer component-capability")
            );
            Response::success(serde_json::json!({"component": true}))
        })
        .await
        .unwrap();
        assert_eq!(
            fs::symlink_metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        let body = serde_json::to_vec(&Request::GetHealth).unwrap();
        let header = format!(
            "POST /v0 HTTP/1.1\r\nHost: component.invalid\r\nAuthorization: Bearer component-capability\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let mut response = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut response))
            .await
            .unwrap()
            .unwrap();
        assert!(response.starts_with(b"HTTP/1.1 200 OK\r\n"));
        assert!(response.ends_with(br#"{"ok":true,"code":null,"data":{"component":true}}"#));
        server.shutdown().await;
        assert!(!path.exists());
    }

    #[tokio::test]
    async fn unix_backend_component_never_unlinks_existing_or_replacement_endpoint() {
        let fixture = Fixture::new();
        let path = fixture.path();
        fs::write(&path, b"existing-owner-file").unwrap();
        assert_eq!(validate_unix_listener_path(&path), Err(Code::Unavailable));
        fs::remove_file(&path).unwrap();
        let server = serve_unix(&path, 1024, 1, |_, _| async {
            Response::error(Code::Malformed)
        })
        .await
        .unwrap();
        fs::remove_file(&path).unwrap();
        fs::write(&path, b"replacement-owner-file").unwrap();
        server.shutdown().await;
        assert_eq!(fs::read(&path).unwrap(), b"replacement-owner-file");
        fs::remove_file(&path).unwrap();
    }

    #[tokio::test]
    async fn unix_backend_component_shutdown_reaps_partial_connections() {
        let fixture = Fixture::new();
        let path = fixture.path();
        let server = serve_unix(&path, 1024, 1, |_, _| async {
            Response::error(Code::Malformed)
        })
        .await
        .unwrap();
        let mut stream = tokio::net::UnixStream::connect(&path).await.unwrap();
        stream.write_all(b"POST /v0 HTTP/1.1\r\n").await.unwrap();
        tokio::task::yield_now().await;
        tokio::time::timeout(Duration::from_secs(2), server.shutdown())
            .await
            .unwrap();
        let mut remaining = Vec::new();
        // Depending on whether the partial request was accepted, the peer can
        // observe EOF or reset. Either closes this server's owned connection.
        let _ = tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut remaining))
            .await
            .unwrap();
        assert!(!path.exists());
    }

    #[test]
    fn unix_backend_component_refuses_nonprivate_parent_and_symlinks() {
        let fixture = Fixture::new();
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            validate_unix_listener_path(&fixture.path()),
            Err(Code::LocalAuthRequired)
        );
        fs::set_permissions(&fixture.0, fs::Permissions::from_mode(0o700)).unwrap();
        let link = fixture.0.join("linked");
        std::os::unix::fs::symlink(&fixture.0, &link).unwrap();
        assert_eq!(
            validate_unix_listener_path(&link.join("public-api")),
            Err(Code::Malformed)
        );
        fs::remove_file(&link).unwrap();
    }
}
