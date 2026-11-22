//! Owner-only native lifecycle control. A reply is operational state, never
//! checkpoint, payment, or signing-history authority.

use cec_api::{Code, Result};
use rustix::fs::{Mode, OFlags, open, openat};
use serde::Deserialize;
use serde_json::json;
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File},
    os::{
        fd::AsRawFd,
        unix::fs::{FileTypeExt, MetadataExt, PermissionsExt},
    },
    path::{Component, Path},
    sync::Arc,
    time::Duration,
};
use tokio::{
    io::{AsyncReadExt, AsyncWriteExt},
    net::UnixStream,
    sync::Semaphore,
};

pub const SCHEMA: &str = "cec-native-sync-control-v0";
pub const MAX_REQUEST: usize = 1024 * 1024;
pub const MAX_COMMIT: usize = 512 * 1024;
pub const MAX_RESPONSE: usize = 4096;
pub const EXCHANGE_TIMEOUT: Duration = Duration::from_secs(2);

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Context {
    pub run_id: String,
    pub cec_config_hash: String,
    pub genesis_sha256: String,
    pub node_id: String,
}

impl Context {
    fn valid(&self) -> bool {
        lower_hex(&self.run_id, 16)
            && lower_hex(&self.cec_config_hash, 32)
            && lower_hex(&self.genesis_sha256, 32)
            && lower_hex(&self.node_id, 20)
    }
}

#[derive(Clone, Copy, Debug, Deserialize, PartialEq, Eq)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum Outcome {
    Status,
    Accepted,
    AlreadySyncing,
    AlreadyAdvanced,
    Busy,
    Refused,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Reply {
    pub schema: String,
    pub run_id: String,
    pub cec_config_hash: String,
    pub genesis_sha256: String,
    pub node_id: String,
    pub request_id: String,
    pub session_nonce: String,
    pub control_epoch: String,
    pub outcome: Outcome,
    pub code: String,
    pub native_height: String,
    #[serde(default)]
    pub private_signing_height: Option<String>,
    #[serde(default)]
    pub signer_usable: Option<bool>,
    #[serde(default)]
    pub signer_reason: Option<String>,
    #[serde(default)]
    pub signing_history: Option<SigningHistory>,
    pub block_id_hash: String,
    pub app_hash: String,
    pub block_sync: bool,
    pub transition_pending: bool,
}

/// Public identity and a metadata cut of the locked private signing history.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SigningHistory {
    pub public_key_hex: String,
    pub height: String,
    pub round: u32,
    pub step: u8,
    pub journal_sequence: String,
    pub journal_tip_sha256: String,
}

fn lower_hex(value: &str, bytes: usize) -> bool {
    value.len() == bytes * 2
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

fn height(value: &str) -> Option<u64> {
    let parsed = value.parse::<u64>().ok()?;
    (parsed < i64::MAX as u64 && parsed.to_string() == value).then_some(parsed)
}

fn epoch(value: &str) -> Option<u64> {
    let parsed = value.parse::<u64>().ok()?;
    (parsed.to_string() == value).then_some(parsed)
}

fn valid_code(outcome: Outcome, code: &str) -> bool {
    match outcome {
        Outcome::Status => code == "OK",
        Outcome::Accepted => code == "LIFECYCLE_TICKET_QUEUED",
        Outcome::AlreadySyncing => code == "NATIVE_BLOCK_SYNC",
        Outcome::AlreadyAdvanced => matches!(code, "LOCAL_HEIGHT_CHANGED" | "LOCAL_STATE_CHANGED"),
        Outcome::Busy => matches!(
            code,
            "STOPPING"
                | "TRANSITION_PENDING"
                | "REPLAY_OR_COOLDOWN"
                | "LIFECYCLE_QUEUE_FULL"
                | "VERIFIER_OCCUPIED"
                | "SIGNER_NOT_READY"
        ),
        Outcome::Refused => matches!(
            code,
            "IDENTITY_OR_SESSION"
                | "DEADLINE"
                | "NATIVE_HISTORY_UNAVAILABLE"
                | "LOCAL_STATE_CONTEXT"
                | "COMMAND_OR_SESSION"
                | "NATIVE_HINT_INVALID"
                | "EXPECTED_HEIGHT_AHEAD"
                | "CONTROL_EPOCH_STALE"
                | "CONTROL_EPOCH_EXHAUSTED"
        ),
    }
}

impl Reply {
    pub fn usable_height(&self) -> Option<u64> {
        if self.outcome != Outcome::Status
            || self.block_sync
            || self.transition_pending
            || epoch(&self.control_epoch)? == 0
        {
            return None;
        }
        let h = height(&self.native_height)?;
        if !lower_hex(&self.app_hash, 32)
            || (h != 0 && !lower_hex(&self.block_id_hash, 32))
            || (h == 0 && !self.block_id_hash.is_empty())
        {
            return None;
        }
        Some(h)
    }
}

fn parse_reply_for(
    raw: &[u8],
    context: &Context,
    request: &str,
    session: &str,
    signer_query: bool,
) -> Result<Reply> {
    if raw.is_empty() || raw.len() > MAX_RESPONSE {
        return Err(Code::Malformed);
    }
    // Deriving a struct rejects duplicate known members as well as unknown,
    // missing, mistyped and trailing data. UTF-8 must also be exact.
    let reply: Reply = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
    if reply.schema != SCHEMA
        || reply.run_id != context.run_id
        || reply.cec_config_hash != context.cec_config_hash
        || reply.genesis_sha256 != context.genesis_sha256
        || reply.node_id != context.node_id
        || reply.request_id != request
        || !lower_hex(&reply.session_nonce, 32)
        || (!session.is_empty() && reply.session_nonce != session)
        || height(&reply.native_height).is_none()
        || reply
            .private_signing_height
            .as_ref()
            .is_some_and(|h| !h.is_empty() && height(h).is_none())
        || reply.signer_reason.as_ref().is_some_and(|reason| {
            reason.len() > 64 || !reason.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
        })
        || (reply.signer_usable == Some(true)
            && reply
                .private_signing_height
                .as_ref()
                .is_none_or(|h| height(h).is_none()))
        || epoch(&reply.control_epoch).is_none()
        || (!signer_query && reply.outcome == Outcome::Status && reply.control_epoch == "0")
        || reply.signing_history.as_ref().is_some_and(|history| {
            !signer_query
                || reply.outcome != Outcome::Status
                || reply.signer_usable != Some(true)
                || reply.private_signing_height.as_ref() != Some(&history.height)
                || history.step > 3
                || (history.height == "0" && (history.round != 0 || history.step != 0))
                || (history.height != "0" && history.step == 0)
                || height(&history.height).is_none()
                || epoch(&history.journal_sequence).is_none_or(|sequence| sequence == 0)
                || !lower_hex(&history.public_key_hex, 32)
                || !lower_hex(&history.journal_tip_sha256, 32)
        })
        || (signer_query && reply.outcome == Outcome::Status && reply.signing_history.is_none())
        || !(reply.block_id_hash.is_empty() || lower_hex(&reply.block_id_hash, 32))
        || !(reply.app_hash.is_empty() || lower_hex(&reply.app_hash, 32))
        || !valid_code(reply.outcome, &reply.code)
    {
        return Err(Code::Malformed);
    }
    Ok(reply)
}

fn request_body_for(
    context: &Context,
    request: &str,
    session: &str,
    catch_up: Option<(u64, u64, &[u8])>,
    signer_query: bool,
) -> Result<Vec<u8>> {
    if !context.valid()
        || !lower_hex(request, 16)
        || !(session.is_empty() || lower_hex(session, 32))
    {
        return Err(Code::Malformed);
    }
    let mut raw = serde_json::to_vec(&json!({
        "schema": SCHEMA,
        "command": if signer_query { "signer_status" } else if catch_up.is_some() { "catch_up_once" } else { "status" },
        "run_id": context.run_id,
        "cec_config_hash": context.cec_config_hash,
        "genesis_sha256": context.genesis_sha256,
        "node_id": context.node_id,
        "request_id": request,
        "session_nonce": session,
    }))
    .map_err(|_| Code::Malformed)?;
    if let Some((expected_height, expected_control_epoch, commit)) = catch_up {
        if commit.is_empty() || commit.len() > MAX_COMMIT {
            return Err(Code::Malformed);
        }
        let text = std::str::from_utf8(commit)
            .map_err(|_| Code::Malformed)?
            .trim();
        if session.is_empty()
            || expected_control_epoch == 0
            || expected_height >= i64::MAX as u64
            || !text.starts_with('{')
            || !text.ends_with('}')
        {
            return Err(Code::Malformed);
        }
        // Preserve the exact native response, including whitespace and any
        // malformed/duplicate member for the native strict parser to reject.
        // This client never interprets an embedded proof as verified.
        raw.pop();
        raw.extend_from_slice(
            format!(",\"expected_height\":\"{expected_height}\",\"expected_control_epoch\":\"{expected_control_epoch}\",\"commit_response\":").as_bytes(),
        );
        raw.extend_from_slice(commit);
        raw.push(b'}');
    }
    if raw.len() > MAX_REQUEST {
        return Err(Code::Malformed);
    }
    Ok(raw)
}

fn effective_uid() -> Result<u32> {
    fs::read_to_string("/proc/self/status")
        .map_err(|_| Code::Unavailable)?
        .lines()
        .find(|line| line.starts_with("Uid:"))
        .and_then(|line| line.split_whitespace().nth(2))
        .and_then(|value| value.parse().ok())
        .ok_or(Code::Unavailable)
}

/// Keep the actual directory inode open. No request or response may choose a
/// socket path. Component-wise no-follow opens reject symlink substitution.
#[derive(Clone)]
pub struct Client {
    directory: Arc<File>,
    owner: u32,
    context: Context,
    readers: Arc<Semaphore>,
}

/// Use the node's existing shared disk-reader semaphore. Cancellation must
/// not return capacity while an actual blocking filesystem read is still live.
async fn bounded_read<T, F>(readers: Arc<Semaphore>, read: F) -> Result<T>
where
    T: Send + 'static,
    F: FnOnce() -> Result<T> + Send + 'static,
{
    let permit = readers.try_acquire_owned().map_err(|_| Code::Busy)?;
    tokio::task::spawn_blocking(move || {
        let _permit = permit;
        read()
    })
    .await
    .map_err(|_| Code::Unavailable)?
}

impl Client {
    /// Startup filesystem work; call on an existing bounded disk worker.
    pub fn open(path: &Path, context: Context, readers: Arc<Semaphore>) -> Result<Self> {
        if !path.is_absolute() || path.as_os_str().len() > 4096 || !context.valid() {
            return Err(Code::Malformed);
        }
        let flags = OFlags::RDONLY | OFlags::DIRECTORY | OFlags::NOFOLLOW | OFlags::CLOEXEC;
        let mut directory = open("/", flags, Mode::empty()).map_err(|_| Code::Unavailable)?;
        let mut count = 0;
        for component in path.components() {
            match component {
                Component::RootDir => continue,
                Component::Normal(name) => {
                    count += 1;
                    if count > 128 {
                        return Err(Code::Malformed);
                    }
                    directory = openat(&directory, name, flags, Mode::empty())
                        .map_err(|_| Code::Unavailable)?;
                }
                _ => return Err(Code::Malformed),
            }
        }
        let directory = File::from(directory);
        let metadata = directory.metadata().map_err(|_| Code::Unavailable)?;
        let owner = effective_uid()?;
        if count == 0
            || !metadata.is_dir()
            || metadata.uid() != owner
            || metadata.permissions().mode() & 0o7777 != 0o700
        {
            return Err(Code::LocalAuthRequired);
        }
        Ok(Self {
            directory: Arc::new(directory),
            owner,
            context,
            readers,
        })
    }

    async fn socket_identity(&self, socket: String) -> Result<(u64, u64)> {
        let directory = self.directory.clone();
        let owner = self.owner;
        bounded_read(self.readers.clone(), move || {
            let parent = directory.metadata().map_err(|_| Code::Unavailable)?;
            let metadata = fs::symlink_metadata(socket).map_err(|_| Code::Unavailable)?;
            if !parent.is_dir()
                || parent.uid() != owner
                || parent.permissions().mode() & 0o7777 != 0o700
                || !metadata.file_type().is_socket()
                || metadata.uid() != owner
                || metadata.permissions().mode() & 0o7777 != 0o600
            {
                return Err(Code::LocalAuthRequired);
            }
            Ok((metadata.dev(), metadata.ino()))
        })
        .await
    }

    async fn exchange(
        &self,
        session: &str,
        catch_up: Option<(u64, u64, &[u8])>,
        remaining: Duration,
        guard_pid: Option<u32>,
    ) -> Result<Reply> {
        let limit = remaining.min(EXCHANGE_TIMEOUT);
        if limit.is_zero() {
            return Err(Code::Unavailable);
        }
        // One absolute timeout includes bounded filesystem workers, connect,
        // write, read and EOF, clamped to the coordinator's remaining budget.
        // Dropping the future closes the socket, but retains any active disk
        // worker's capacity until that worker really returns. No blind retry.
        tokio::time::timeout(limit, async {
            let mut id = [0; 16];
            getrandom::fill(&mut id).map_err(|_| Code::Unavailable)?;
            let request = hex::encode(id);
            let signer_query = guard_pid.is_some();
            let raw = request_body_for(&self.context, &request, session, catch_up, signer_query)?;
            let socket = format!(
                "/proc/self/fd/{}/sync-control.sock",
                self.directory.as_raw_fd()
            );
            let before = self.socket_identity(socket.clone()).await?;
            let mut stream = UnixStream::connect(&socket)
                .await
                .map_err(|_| Code::Unavailable)?;
            let after = self.socket_identity(socket).await?;
            let peer = stream.peer_cred().map_err(|_| Code::LocalAuthRequired)?;
            if peer.uid() != self.owner
                || guard_pid
                    .is_some_and(|pid| peer.pid().and_then(|p| u32::try_from(p).ok()) != Some(pid))
                || before != after
            {
                return Err(Code::LocalAuthRequired);
            }
            if let Some((expected_height, expected_control_epoch, commit)) = catch_up {
                // Bounded operational evidence only. This is a request intent,
                // not acceptance or synchronization. No payment, header body,
                // session nonce, path, key or sign bytes are logged.
                eprintln!(
                    "{}",
                    json!({"event":"ANCHOR_SYNC_REQUESTING","run_id":self.context.run_id,
                    "request_id":request,"expected_height":expected_height.to_string(),
                    "expected_control_epoch":expected_control_epoch.to_string(),
                    "commit_hint_sha256":hex::encode(Sha256::digest(commit))})
                );
            }
            stream
                .write_u32(raw.len() as u32)
                .await
                .map_err(|_| Code::Unavailable)?;
            stream
                .write_all(&raw)
                .await
                .map_err(|_| Code::Unavailable)?;
            stream.shutdown().await.map_err(|_| Code::Unavailable)?;
            let length = stream.read_u32().await.map_err(|_| Code::Unavailable)? as usize;
            if length == 0 || length > MAX_RESPONSE {
                return Err(Code::Malformed);
            }
            let mut response = vec![0; length];
            stream
                .read_exact(&mut response)
                .await
                .map_err(|_| Code::Unavailable)?;
            let mut tail = [0];
            if stream
                .read(&mut tail)
                .await
                .map_err(|_| Code::Unavailable)?
                != 0
            {
                return Err(Code::Malformed);
            }
            parse_reply_for(&response, &self.context, &request, session, signer_query)
        })
        .await
        .map_err(|_| Code::Unavailable)?
    }

    pub async fn status(&self, session: Option<&str>, remaining: Duration) -> Result<Reply> {
        self.exchange(session.unwrap_or(""), None, remaining, None)
            .await
    }

    #[cfg(all(target_os = "linux", feature = "s10-local-node-test"))]
    pub async fn signer_status(&self, guard_pid: u32, remaining: Duration) -> Result<Reply> {
        self.exchange("", None, remaining, Some(guard_pid)).await
    }

    pub async fn catch_up_once(
        &self,
        status: &Reply,
        commit: &[u8],
        remaining: Duration,
    ) -> Result<Reply> {
        let h = status.usable_height().ok_or(Code::NotReady)?;
        let epoch = epoch(&status.control_epoch).ok_or(Code::Malformed)?;
        self.exchange(
            &status.session_nonce,
            Some((h, epoch, commit)),
            remaining,
            None,
        )
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        path::PathBuf,
        sync::atomic::{AtomicU64, Ordering},
    };
    use tokio::net::UnixListener;

    fn fixture() -> (Client, PathBuf) {
        static NEXT: AtomicU64 = AtomicU64::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .canonicalize()
            .unwrap();
        let directory = base.join(format!(
            "anchor-control-component-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, Ordering::Relaxed)
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        fs::write(
            directory.join("CEC_COMPONENT_TEST_ONLY"),
            b"public synthetic control protocol; no keys or signing history\n",
        )
        .unwrap();
        let long = directory.join("owner-only-component-directory-with-a-path-longer-than-the-native-unix-socket-path-limit");
        fs::DirBuilder::new().mode(0o700).create(&long).unwrap();
        (
            Client::open(&long, context(), Arc::new(Semaphore::new(1))).unwrap(),
            long,
        )
    }

    fn listener(client: &Client) -> UnixListener {
        let path = format!(
            "/proc/self/fd/{}/sync-control.sock",
            client.directory.as_raw_fd()
        );
        let listener = UnixListener::bind(&path).unwrap();
        fs::set_permissions(path, fs::Permissions::from_mode(0o600)).unwrap();
        listener
    }

    async fn receive(stream: &mut UnixStream) -> serde_json::Value {
        let length = stream.read_u32().await.unwrap() as usize;
        assert!(length <= MAX_REQUEST);
        let mut raw = vec![0; length];
        stream.read_exact(&mut raw).await.unwrap();
        let mut tail = [0];
        assert_eq!(stream.read(&mut tail).await.unwrap(), 0);
        serde_json::from_slice(&raw).unwrap()
    }

    #[tokio::test]
    async fn real_owner_socket_supports_long_paths_status_and_one_shot_catch_up() {
        let (client, _) = fixture();
        let server = listener(&client);
        let task = tokio::spawn(async move {
            for command in ["status", "catch_up_once"] {
                let (mut stream, _) = server.accept().await.unwrap();
                let request = receive(&mut stream).await;
                assert_eq!(request["command"], command);
                let mut response = reply();
                response["request_id"] = request["request_id"].clone();
                if command == "catch_up_once" {
                    assert_eq!(request["expected_height"], "7");
                    assert_eq!(request["expected_control_epoch"], "1");
                    assert_eq!(request["session_nonce"], "66".repeat(32));
                    response["outcome"] = json!("ACCEPTED");
                    response["code"] = json!("LIFECYCLE_TICKET_QUEUED");
                    response["transition_pending"] = json!(true);
                }
                let raw = serde_json::to_vec(&response).unwrap();
                stream.write_u32(raw.len() as u32).await.unwrap();
                stream.write_all(&raw).await.unwrap();
            }
        });
        let status = client.status(None, EXCHANGE_TIMEOUT).await.unwrap();
        assert_eq!(status.usable_height(), Some(7));
        let accepted = client
            .catch_up_once(&status, b"{\"public_test_hint\":true}", EXCHANGE_TIMEOUT)
            .await
            .unwrap();
        assert_eq!(accepted.outcome, Outcome::Accepted);
        assert_eq!(accepted.usable_height(), None);
        task.await.unwrap();
    }

    #[tokio::test]
    async fn oversized_partial_and_extra_response_frames_are_refused() {
        for case in 0..3 {
            let (client, _) = fixture();
            let server = listener(&client);
            let task = tokio::spawn(async move {
                let (mut stream, _) = server.accept().await.unwrap();
                let request = receive(&mut stream).await;
                if case == 0 {
                    stream.write_u32(MAX_RESPONSE as u32 + 1).await.unwrap();
                } else if case == 1 {
                    stream.write_u32(32).await.unwrap();
                    stream.write_all(b"{}").await.unwrap();
                } else {
                    let mut value = reply();
                    value["request_id"] = request["request_id"].clone();
                    let raw = serde_json::to_vec(&value).unwrap();
                    stream.write_u32(raw.len() as u32).await.unwrap();
                    stream.write_all(&raw).await.unwrap();
                    stream.write_all(b"x").await.unwrap();
                }
            });
            let code = client.status(None, EXCHANGE_TIMEOUT).await.unwrap_err();
            assert_eq!(
                code,
                if case == 1 {
                    Code::Unavailable
                } else {
                    Code::Malformed
                }
            );
            task.await.unwrap();
        }
    }

    #[tokio::test]
    async fn stalled_peer_has_one_deadline_and_no_implicit_retry() {
        let (client, _) = fixture();
        let server = listener(&client);
        let task = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            receive(&mut stream).await;
            // The client closed its write half before reading; keep the reply
            // half idle longer than its absolute deadline, then drop it.
            tokio::time::sleep(EXCHANGE_TIMEOUT + Duration::from_millis(100)).await;
            drop(stream);
            assert!(
                tokio::time::timeout(Duration::from_millis(50), server.accept())
                    .await
                    .is_err()
            );
        });
        assert_eq!(
            client.status(None, EXCHANGE_TIMEOUT).await.unwrap_err(),
            Code::Unavailable
        );
        task.await.unwrap();
    }

    #[tokio::test]
    async fn remaining_cycle_budget_clamps_the_entire_exchange() {
        let (client, _) = fixture();
        let server = listener(&client);
        let task = tokio::spawn(async move {
            let (mut stream, _) = server.accept().await.unwrap();
            receive(&mut stream).await;
            tokio::time::sleep(Duration::from_millis(150)).await;
        });
        let result = tokio::time::timeout(
            Duration::from_millis(500),
            client.status(None, Duration::from_millis(50)),
        )
        .await
        .unwrap();
        assert_eq!(result.unwrap_err(), Code::Unavailable);
        task.await.unwrap();
        assert_eq!(
            client.status(None, Duration::ZERO).await.unwrap_err(),
            Code::Unavailable
        );
    }

    #[tokio::test]
    async fn cancelled_disk_read_retains_capacity_until_the_worker_really_finishes() {
        let readers = Arc::new(Semaphore::new(1));
        let (entered, running) = tokio::sync::oneshot::channel();
        let (release, held) = std::sync::mpsc::sync_channel(1);
        let limits = readers.clone();
        let job = tokio::spawn(async move {
            bounded_read(limits, move || {
                let _ = entered.send(());
                held.recv_timeout(Duration::from_secs(3))
                    .map_err(|_| Code::Unavailable)?;
                Ok(())
            })
            .await
        });
        running.await.unwrap();
        job.abort();
        assert!(job.await.unwrap_err().is_cancelled());
        assert_eq!(
            bounded_read(readers.clone(), || Ok(())).await,
            Err(Code::Busy)
        );
        release.send(()).unwrap();
        let permit = tokio::time::timeout(Duration::from_secs(1), readers.acquire())
            .await
            .unwrap()
            .unwrap();
        drop(permit);
    }

    #[tokio::test]
    async fn public_permissions_and_symlinked_socket_or_directory_are_refused() {
        let (client, directory) = fixture();
        let _server = listener(&client);
        fs::set_permissions(
            directory.join("sync-control.sock"),
            fs::Permissions::from_mode(0o666),
        )
        .unwrap();
        assert_eq!(
            client.status(None, EXCHANGE_TIMEOUT).await.unwrap_err(),
            Code::LocalAuthRequired
        );
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        fs::set_permissions(
            directory.join("sync-control.sock"),
            fs::Permissions::from_mode(0o600),
        )
        .unwrap();
        assert_eq!(
            client.status(None, EXCHANGE_TIMEOUT).await.unwrap_err(),
            Code::LocalAuthRequired
        );
        assert!(matches!(
            Client::open(&directory, context(), Arc::new(Semaphore::new(1))),
            Err(Code::LocalAuthRequired)
        ));
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o700)).unwrap();
        let alias = directory.parent().unwrap().join("directory-alias");
        std::os::unix::fs::symlink(&directory, &alias).unwrap();
        assert!(Client::open(&alias, context(), Arc::new(Semaphore::new(1))).is_err());
        let (second, second_directory) = fixture();
        std::os::unix::fs::symlink(
            directory.join("sync-control.sock"),
            second_directory.join("sync-control.sock"),
        )
        .unwrap();
        assert_eq!(
            second.status(None, EXCHANGE_TIMEOUT).await.unwrap_err(),
            Code::LocalAuthRequired
        );
    }

    fn context() -> Context {
        Context {
            run_id: "11".repeat(16),
            cec_config_hash: "22".repeat(32),
            genesis_sha256: "33".repeat(32),
            node_id: "44".repeat(20),
        }
    }
    fn reply() -> serde_json::Value {
        let c = context();
        json!({"schema":SCHEMA,"run_id":c.run_id,"cec_config_hash":c.cec_config_hash,
            "genesis_sha256":c.genesis_sha256,"node_id":c.node_id,"request_id":"55".repeat(16),
            "session_nonce":"66".repeat(32),"control_epoch":"1","outcome":"STATUS","code":"OK",
            "native_height":"7","block_id_hash":"77".repeat(32),"app_hash":"88".repeat(32),
            "block_sync":false,"transition_pending":false})
    }
    fn parse_reply(raw: &[u8], ctx: &Context, request: &str, nonce: &str) -> Result<Reply> {
        parse_reply_for(raw, ctx, request, nonce, false)
    }

    fn request_body(
        ctx: &Context,
        request: &str,
        nonce: &str,
        catch_up: Option<(u64, u64, &[u8])>,
    ) -> Result<Vec<u8>> {
        request_body_for(ctx, request, nonce, catch_up, false)
    }

    fn parse(value: &serde_json::Value) -> Result<Reply> {
        parse_reply(
            &serde_json::to_vec(value).unwrap(),
            &context(),
            &"55".repeat(16),
            &"66".repeat(32),
        )
    }

    #[test]
    fn signer_query_requires_current_bound_history_without_catch_up_epoch() {
        let mut value = reply();
        value["control_epoch"] = json!("0");
        value["private_signing_height"] = json!("8");
        value["signer_usable"] = json!(true);
        let sample = |value: &serde_json::Value| {
            parse_reply_for(
                &serde_json::to_vec(value).unwrap(),
                &context(),
                &"55".repeat(16),
                "",
                true,
            )
        };
        assert!(sample(&value).is_err());
        value["signing_history"] = json!({
            "public_key_hex":"99".repeat(32),"height":"8","round":0,"step":3,
            "journal_sequence":"19","journal_tip_sha256":"aa".repeat(32)
        });
        assert!(parse(&value).is_err());
        let valid = sample(&value).unwrap();
        assert_eq!(valid.signing_history.unwrap().height, "8");
        assert!(
            sample(&{
                let mut wrong = value.clone();
                wrong["run_id"] = json!("bb".repeat(16));
                wrong
            })
            .is_err()
        );
        value["signing_history"]["height"] = json!("7");
        assert!(sample(&value).is_err());
        value.as_object_mut().unwrap().remove("signing_history");
        value["signer_usable"] = json!(false);
        value["outcome"] = json!("BUSY");
        value["code"] = json!("SIGNER_NOT_READY");
        assert_eq!(sample(&value).unwrap().outcome, Outcome::Busy);
    }

    #[test]
    fn private_signing_floor_remains_distinct_optional_and_canonical() {
        let missing = parse(&reply()).unwrap();
        assert!(missing.private_signing_height.is_none());
        assert!(missing.signer_usable.is_none());
        let mut value = reply();
        value["private_signing_height"] = json!("8");
        value["signer_usable"] = json!(true);
        value["signer_reason"] = json!("LOCAL_NATIVE");
        let observed = parse(&value).unwrap();
        assert_eq!(observed.usable_height(), Some(7));
        assert_eq!(observed.private_signing_height.as_deref(), Some("8"));
        for bad in ["08", "-1", "9223372036854775807", "unknown"] {
            value["private_signing_height"] = json!(bad);
            assert!(parse(&value).is_err());
        }
        value["private_signing_height"] = json!("");
        assert!(parse(&value).is_err());
        value["signer_usable"] = json!(false);
        value["signer_reason"] = json!("UNAVAILABLE");
        assert!(parse(&value).is_ok());
    }
    #[test]
    fn replies_are_bound_to_every_identity_request_and_session() {
        assert_eq!(parse(&reply()).unwrap().usable_height(), Some(7));
        for field in [
            "schema",
            "run_id",
            "cec_config_hash",
            "genesis_sha256",
            "node_id",
            "request_id",
            "session_nonce",
        ] {
            let mut bad = reply();
            bad[field] = json!("00".repeat(32));
            assert!(parse(&bad).is_err(), "{field}");
        }
    }

    #[test]
    fn malformed_or_ambiguous_replies_never_yield_a_head() {
        let mut unknown = reply();
        unknown["extra"] = json!(true);
        assert!(parse(&unknown).is_err());
        let mut raw = serde_json::to_vec(&reply()).unwrap();
        raw.pop();
        raw.extend_from_slice(b",\"native_height\":\"7\"}");
        assert!(parse_reply(&raw, &context(), &"55".repeat(16), "").is_err());
        for h in [
            "07",
            "-1",
            "+1",
            "1.0",
            "9223372036854775807",
            "18446744073709551615",
        ] {
            let mut bad = reply();
            bad["native_height"] = json!(h);
            assert!(parse(&bad).is_err());
        }
        let mut missing = reply();
        missing.as_object_mut().unwrap().remove("block_sync");
        assert!(parse(&missing).is_err());
        for raw in [b"{} {}".as_slice(), b"\xff", &vec![b' '; MAX_RESPONSE + 1]] {
            assert!(parse_reply(raw, &context(), &"55".repeat(16), "").is_err());
        }
    }

    #[test]
    fn control_epoch_is_canonical_nonzero_for_status_and_preserved_in_request() {
        for invalid in ["0", "01", "-1", "+1", "1.0", "18446744073709551616"] {
            let mut bad = reply();
            bad["control_epoch"] = json!(invalid);
            assert!(parse(&bad).is_err());
        }
        let mut maximum = reply();
        maximum["control_epoch"] = json!(u64::MAX.to_string());
        assert_eq!(parse(&maximum).unwrap().usable_height(), Some(7));
        let raw = request_body(
            &context(),
            &"55".repeat(16),
            &"66".repeat(32),
            Some((7, u64::MAX, b"{}")),
        )
        .unwrap();
        let request: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(request["expected_control_epoch"], u64::MAX.to_string());
        assert!(
            request_body(
                &context(),
                &"55".repeat(16),
                &"66".repeat(32),
                Some((7, 0, b"{}"))
            )
            .is_err()
        );
        let mut stale = reply();
        stale["outcome"] = json!("REFUSED");
        stale["code"] = json!("CONTROL_EPOCH_STALE");
        assert_eq!(parse(&stale).unwrap().usable_height(), None);
    }

    #[test]
    fn only_a_current_ready_status_can_supply_the_expected_height() {
        for (outcome, code) in [
            ("ACCEPTED", "LIFECYCLE_TICKET_QUEUED"),
            ("ALREADY_SYNCING", "NATIVE_BLOCK_SYNC"),
            ("ALREADY_ADVANCED", "LOCAL_STATE_CHANGED"),
            ("BUSY", "STOPPING"),
            ("REFUSED", "DEADLINE"),
        ] {
            let mut value = reply();
            value["outcome"] = json!(outcome);
            value["code"] = json!(code);
            assert_eq!(parse(&value).unwrap().usable_height(), None);
        }
        for flag in ["block_sync", "transition_pending"] {
            let mut value = reply();
            value[flag] = json!(true);
            assert_eq!(parse(&value).unwrap().usable_height(), None);
        }
        let mut value = reply();
        value["app_hash"] = json!("");
        assert_eq!(parse(&value).unwrap().usable_height(), None);
    }

    #[test]
    fn commit_hint_bytes_remain_exact_and_cannot_choose_an_endpoint() {
        let commit = b" {\n \"jsonrpc\": \"2.0\", \"result\": {} } ";
        let raw = request_body(
            &context(),
            &"55".repeat(16),
            &"66".repeat(32),
            Some((7, 1, commit)),
        )
        .unwrap();
        assert!(raw.windows(commit.len()).any(|window| window == commit));
        let value: serde_json::Value = serde_json::from_slice(&raw).unwrap();
        assert_eq!(value["expected_height"], "7");
        assert_eq!(value["command"], "catch_up_once");
        assert_eq!(value.as_object().unwrap().len(), 11);
        assert!(request_body(&context(), &"55".repeat(16), "", Some((7, 1, commit))).is_err());
        assert!(
            request_body(
                &context(),
                &"55".repeat(16),
                &"66".repeat(32),
                Some((7, 1, b"[]"))
            )
            .is_err()
        );
        assert!(
            request_body(
                &context(),
                &"55".repeat(16),
                &"66".repeat(32),
                Some((7, 1, &vec![b' '; MAX_COMMIT + 1]))
            )
            .is_err()
        );
    }
}
