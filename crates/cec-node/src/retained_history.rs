//! Read-only, SHA-pinned historical public checkpoint DATA over the existing API.
//!
//! Manifest schema `cec-retained-checkpoint-history-v1` (all fields mandatory;
//! unknown fields refuse):
//! ```json
//! {"schema":"cec-retained-checkpoint-history-v1","archived_height":1,
//!  "checkpoints":[{"height":1,"block_sha256":"<64 lowercase hex>","block_bytes":123,
//!                  "commit_sha256":"<64 lowercase hex>","commit_bytes":456}]}
//! ```
//! A prospective direct native-result corpus uses schema
//! `cec-retained-checkpoint-history-v2` with the additional mandatory field
//! `"checkpoint_format":"cometbft_result_v1"`. Its block files contain the exact
//! CometBFT ResultBlock object (`block_id`, `block`); commit files contain the
//! exact ResultCommit object (`signed_header`, `canonical`). No auto-detection,
//! wrapping or reserialization occurs. V1 remains RPC-envelope-only.
//!
//! Rows are exactly the dense interval 1..=archived_height (at most 4096).
//! Exact public JSON bytes reside beside the manifest as `block-1.json` and
//! `commit-1.json`, etc., using canonical decimal heights. No path comes from
//! manifest data. Files, including the manifest, are owned regular mode0400,
//! with no symlink ancestors; stable metadata, exact lengths and hashes are
//! checked at load. Manifest <=4MiB; raw corpus <=256MiB. Only immutable in-memory
//! data is served afterward. `tip_height` is the fixed historical archive bound,
//! never a globally latest claim. Envelope checks are not consensus, signature,
//! inclusion, replay or wallet authentication; the unchanged native verifier
//! downstream must establish those facts. This module has no outward transport.
use cec_api::{Code, Request, Response, Result};
use serde::Deserialize;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub const MAX_HEIGHT: u64 = 4096;
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CORPUS_BYTES: usize = 256 * 1024 * 1024;
const MAX_PAGE_BYTES: usize = 64 * 1024 * 1024;
const METADATA_BYTES: usize = 64 * 1024;
const MAX_PAIR_BYTES: usize = 48 * 1024 * 1024 - METADATA_BYTES;
const PAGE_DATA_BYTES: usize = MAX_PAGE_BYTES - METADATA_BYTES;
const O_NOFOLLOW: i32 = 0x20000; // Linux; same local-file policy as http_bench.

#[derive(Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
enum Manifest {
    #[serde(rename = "cec-retained-checkpoint-history-v1")]
    RpcV1 {
        archived_height: u64,
        checkpoints: Vec<Entry>,
    },
    #[serde(rename = "cec-retained-checkpoint-history-v2")]
    DirectV2 {
        checkpoint_format: DirectFormat,
        archived_height: u64,
        checkpoints: Vec<Entry>,
    },
}
#[derive(Clone, Copy, Deserialize)]
enum DirectFormat {
    #[serde(rename = "cometbft_result_v1")]
    CometBftResultV1,
}
#[derive(Clone, Copy)]
enum CheckpointFormat {
    RpcV1,
    CometBftResultV1,
}
impl Manifest {
    fn into_parts(self) -> (CheckpointFormat, u64, Vec<Entry>) {
        match self {
            Self::RpcV1 {
                archived_height,
                checkpoints,
            } => (CheckpointFormat::RpcV1, archived_height, checkpoints),
            Self::DirectV2 {
                checkpoint_format: DirectFormat::CometBftResultV1,
                archived_height,
                checkpoints,
            } => (
                CheckpointFormat::CometBftResultV1,
                archived_height,
                checkpoints,
            ),
        }
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Entry {
    height: u64,
    block_sha256: String,
    block_bytes: usize,
    commit_sha256: String,
    commit_bytes: usize,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicRpc {
    jsonrpc: String,
    id: Value,
    result: Map<String, Value>,
    #[serde(default)]
    error: Option<Value>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectBlock {
    block_id: Value,
    block: Value,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DirectCommit {
    signed_header: Value,
    canonical: Value,
}
struct Checkpoint {
    value: Value,
    bytes: usize,
}
/// Loaded, immutable archive. Construct only through the hash-bound loader.
#[derive(Clone)]
pub struct Corpus {
    checkpoints: Arc<[Checkpoint]>,
}

fn uid() -> Result<u32> {
    fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|s| {
            s.lines()
                .find(|l| l.starts_with("Uid:"))
                .and_then(|l| l.split_whitespace().nth(2))
                .and_then(|s| s.parse().ok())
        })
        .ok_or(Code::Unavailable)
}
fn regular(metadata: &Metadata, owner: u32) -> bool {
    metadata.is_file() && metadata.uid() == owner && metadata.permissions().mode() & 0o7777 == 0o400
}
fn stable(a: &Metadata, b: &Metadata) -> bool {
    a.dev() == b.dev()
        && a.ino() == b.ino()
        && a.len() == b.len()
        && a.mode() == b.mode()
        && a.uid() == b.uid()
        && a.gid() == b.gid()
        && a.nlink() == b.nlink()
        && a.mtime() == b.mtime()
        && a.mtime_nsec() == b.mtime_nsec()
        && a.ctime() == b.ctime()
        && a.ctime_nsec() == b.ctime_nsec()
}
fn ancestors(path: &Path) -> Result<Vec<(PathBuf, Metadata)>> {
    if !path.is_absolute()
        || path
            .components()
            .any(|c| !matches!(c, Component::RootDir | Component::Normal(_)))
    {
        return Err(Code::Malformed);
    }
    let mut cursor = PathBuf::new();
    let mut result = Vec::new();
    for c in path.parent().ok_or(Code::Malformed)?.components() {
        cursor.push(c);
        let m = fs::symlink_metadata(&cursor).map_err(|_| Code::Unavailable)?;
        if !m.is_dir() || m.file_type().is_symlink() {
            return Err(Code::Malformed);
        }
        result.push((cursor.clone(), m));
    }
    Ok(result)
}
fn read_file(path: &Path, maximum: usize, exact: Option<usize>, owner: u32) -> Result<Vec<u8>> {
    let parents = ancestors(path)?;
    let before = fs::symlink_metadata(path).map_err(|_| Code::Unavailable)?;
    if !regular(&before, owner)
        || before.len() == 0
        || before.len() > maximum as u64
        || exact.is_some_and(|n| before.len() != n as u64)
    {
        return Err(Code::Malformed);
    }
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(O_NOFOLLOW)
        .open(path)
        .map_err(|_| Code::Unavailable)?;
    let opened = file.metadata().map_err(|_| Code::Unavailable)?;
    if !regular(&opened, owner) || !stable(&before, &opened) {
        return Err(Code::Malformed);
    }
    let mut raw = Vec::with_capacity(opened.len() as usize);
    (&mut file)
        .take(maximum as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| Code::Unavailable)?;
    let after = file.metadata().map_err(|_| Code::Unavailable)?;
    let named = fs::symlink_metadata(path).map_err(|_| Code::Unavailable)?;
    if raw.len() != opened.len() as usize
        || !stable(&opened, &after)
        || !stable(&after, &named)
        || parents.iter().any(|(p, m)| {
            fs::symlink_metadata(p)
                .map(|n| {
                    !n.is_dir()
                        || n.dev() != m.dev()
                        || n.ino() != m.ino()
                        || n.mode() != m.mode()
                        || n.uid() != m.uid()
                        || n.gid() != m.gid()
                })
                .unwrap_or(true)
        })
    {
        return Err(Code::Malformed);
    }
    Ok(raw)
}
fn block_shape(block_id: &Value, block: &Value, height: u64) -> Result<()> {
    if !block_id.is_object()
        || !block.is_object()
        || block["header"]["height"].as_str() != Some(height.to_string().as_str())
    {
        return Err(Code::Malformed);
    }
    Ok(())
}
fn commit_shape(signed_header: &Value, canonical: &Value, height: u64) -> Result<()> {
    let expected = height.to_string();
    if !signed_header.is_object()
        || !canonical.is_boolean()
        || signed_header["commit"]["height"].as_str() != Some(expected.as_str())
        || signed_header["header"]["height"].as_str() != Some(expected.as_str())
    {
        return Err(Code::Malformed);
    }
    Ok(())
}
fn rpc_shape(raw: &[u8], height: u64, block: bool) -> Result<()> {
    let rpc: PublicRpc = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
    if rpc.jsonrpc != "2.0"
        || rpc.error.is_some()
        || !(rpc.id.is_string() || rpc.id.is_number() || rpc.id.is_null())
    {
        return Err(Code::Malformed);
    }
    let keys = if block {
        ["block_id", "block"]
    } else {
        ["signed_header", "canonical"]
    };
    if rpc.result.len() != keys.len() || keys.iter().any(|key| !rpc.result.contains_key(*key)) {
        return Err(Code::Malformed);
    }
    if block {
        block_shape(&rpc.result["block_id"], &rpc.result["block"], height)
    } else {
        commit_shape(
            &rpc.result["signed_header"],
            &rpc.result["canonical"],
            height,
        )
    }
}
fn checkpoint_shape(raw: &[u8], height: u64, block: bool, format: CheckpointFormat) -> Result<()> {
    match format {
        CheckpointFormat::RpcV1 => rpc_shape(raw, height, block),
        CheckpointFormat::CometBftResultV1 => {
            if block {
                let result: DirectBlock =
                    serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
                block_shape(&result.block_id, &result.block, height)
            } else {
                let result: DirectCommit =
                    serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
                commit_shape(&result.signed_header, &result.canonical, height)
            }
        }
    }
}
fn digest(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn page_bytes(current: usize, next: usize) -> Option<usize> {
    current
        .checked_add(next)?
        .checked_add(1)
        .filter(|n| *n <= PAGE_DATA_BYTES)
}
/// Load only the exact caller-pinned public archive; never opens wallet/provider data.
pub fn corpus(manifest_path: &Path, manifest_sha256: &[u8; 32]) -> Result<Corpus> {
    let owner = uid()?;
    let raw = read_file(manifest_path, MAX_MANIFEST_BYTES, None, owner)?;
    if digest(&raw) != *manifest_sha256 {
        return Err(Code::InvalidProof);
    }
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
    let (format, archived_height, entries) = manifest.into_parts();
    if !(1..=MAX_HEIGHT).contains(&archived_height) || entries.len() != archived_height as usize {
        return Err(Code::Malformed);
    }
    let root = manifest_path.parent().ok_or(Code::Malformed)?;
    let mut total = 0usize;
    let mut checkpoints = Vec::with_capacity(entries.len());
    for (i, row) in entries.into_iter().enumerate() {
        let pair = row
            .block_bytes
            .checked_add(row.commit_bytes)
            .ok_or(Code::Malformed)?;
        total = total.checked_add(pair).ok_or(Code::Malformed)?;
        if row.height != i as u64 + 1
            || row.block_bytes == 0
            || row.commit_bytes == 0
            || pair > MAX_PAIR_BYTES
            || total > MAX_CORPUS_BYTES
        {
            return Err(Code::Malformed);
        }
        let block = read_file(
            &root.join(format!("block-{}.json", row.height)),
            MAX_PAIR_BYTES,
            Some(row.block_bytes),
            owner,
        )?;
        let commit = read_file(
            &root.join(format!("commit-{}.json", row.height)),
            MAX_PAIR_BYTES,
            Some(row.commit_bytes),
            owner,
        )?;
        if digest(&block) != cec_api::id(&row.block_sha256)?
            || digest(&commit) != cec_api::id(&row.commit_sha256)?
        {
            return Err(Code::InvalidProof);
        }
        checkpoint_shape(&block, row.height, true, format)?;
        checkpoint_shape(&commit, row.height, false, format)?;
        let value = json!({"height":row.height,"block_json_b64":cec_api::encode(&block),"commit_json_b64":cec_api::encode(&commit)});
        let bytes = serde_json::to_vec(&value)
            .map_err(|_| Code::Malformed)?
            .len();
        page_bytes(0, bytes).ok_or(Code::Busy)?;
        checkpoints.push(Checkpoint { value, bytes });
    }
    Ok(Corpus {
        checkpoints: checkpoints.into(),
    })
}
impl Corpus {
    pub fn archived_height(&self) -> u64 {
        self.checkpoints.len() as u64
    }
    /// Ordinary API response; hashes and envelope shape never mint authentication.
    pub fn handle(&self, request: Request) -> Response {
        let value = match request {
            Request::GetCheckpoint { height } => {
                if height == 0 {
                    Err(Code::Malformed)
                } else if height > self.archived_height() {
                    Err(Code::NotFound)
                } else {
                    self.checkpoints
                        .get((height - 1) as usize)
                        .map(|r| r.value.clone())
                        .ok_or(Code::NotFound)
                }
            }
            Request::StreamCheckpoints { from_height, limit } => self.page(from_height, limit),
            _ => Err(Code::InvalidAuthorization),
        };
        match value {
            Ok(v) => Response::success(v),
            Err(code) => Response::error(code),
        }
    }
    fn page(&self, from: u64, limit: u16) -> Result<Value> {
        if from == 0 || !(1..=16).contains(&limit) {
            return Err(Code::Malformed);
        }
        let mut values = Vec::new();
        let mut bytes = 0;
        let mut next = from;
        for _ in 0..limit {
            if next > self.archived_height() {
                break;
            }
            let row = &self.checkpoints[(next - 1) as usize];
            let Some(total) = page_bytes(bytes, row.bytes) else {
                if values.is_empty() {
                    return Err(Code::Busy);
                }
                break;
            };
            bytes = total;
            values.push(row.value.clone());
            next = next.checked_add(1).ok_or(Code::Malformed)?;
        }
        Ok(json!({"checkpoints":values,"next_height":next,"tip_height":self.archived_height()}))
    }
    /// Fixed eight-connection, 4096-byte request budget; shared HTTP parser/cleanup.
    pub async fn serve(self, socket: &Path) -> Result<cec_api::http::UnixServer> {
        let parent = socket.parent().ok_or(Code::Malformed)?;
        let metadata = fs::symlink_metadata(parent).map_err(|_| Code::Unavailable)?;
        if metadata.permissions().mode() & 0o7777 != 0o700 {
            return Err(Code::LocalAuthRequired);
        }
        cec_api::http::serve_unix(socket, 4096, 8, move |request, _| {
            let response = self.handle(request);
            async move { response }
        })
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{
        os::unix::fs::DirBuilderExt,
        sync::atomic::{AtomicU64, Ordering},
        time::Duration,
    };
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    struct Fixture {
        root: PathBuf,
        manifest: Value,
        block: Vec<u8>,
    }
    impl Fixture {
        fn new() -> Self {
            static NEXT: AtomicU64 = AtomicU64::new(0);
            let root = std::env::temp_dir().join(format!(
                "cec-retained-public-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, Ordering::Relaxed)
            ));
            fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
            let mut entries = Vec::new();
            let mut first = Vec::new();
            for height in 1u64..=2 {
                // Public-envelope component DATA, not genuine signed-history evidence.
                let block = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"block_id":{},"block":{"header":{"height":height.to_string()}}}})).unwrap();
                let commit = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"signed_header":{"header":{"height":height.to_string()},"commit":{"height":height.to_string()}},"canonical":true}})).unwrap();
                Self::put(&root.join(format!("block-{height}.json")), &block);
                Self::put(&root.join(format!("commit-{height}.json")), &commit);
                entries.push(json!({"height":height,"block_sha256":hex::encode(digest(&block)),"block_bytes":block.len(),"commit_sha256":hex::encode(digest(&commit)),"commit_bytes":commit.len()}));
                if height == 1 {
                    first = block;
                }
            }
            Self {
                root,
                manifest: json!({"schema":"cec-retained-checkpoint-history-v1","archived_height":2,"checkpoints":entries}),
                block: first,
            }
        }
        fn put(path: &Path, bytes: &[u8]) {
            let mut file = OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o400)
                .open(path)
                .unwrap();
            std::io::Write::write_all(&mut file, bytes).unwrap();
        }
        fn load(&self) -> Result<Corpus> {
            let path = self.root.join("manifest.json");
            if path.exists() {
                fs::remove_file(&path).unwrap();
            }
            let raw = serde_json::to_vec(&self.manifest).unwrap();
            Self::put(&path, &raw);
            corpus(&path, &digest(&raw))
        }
    }
    impl Drop for Fixture {
        fn drop(&mut self) {
            fs::remove_dir_all(&self.root).unwrap();
        }
    }

    #[test]
    fn pinned_corpus_refuses_hash_missing_truncation_holes_modes_and_symlinks() {
        let mut f = Fixture::new();
        assert!(f.load().is_ok());
        assert!(matches!(
            corpus(&f.root.join("manifest.json"), &[0; 32]),
            Err(Code::InvalidProof)
        ));
        f.manifest["checkpoints"][0]["block_sha256"] = "00".repeat(32).into();
        assert!(matches!(f.load(), Err(Code::InvalidProof)));
        f.manifest["checkpoints"][0]["block_sha256"] = hex::encode(digest(&f.block)).into();
        f.manifest["checkpoints"][1]["height"] = 3.into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["checkpoints"][1]["height"] = 2.into();
        f.manifest["unexpected_private_input"] = true.into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest
            .as_object_mut()
            .unwrap()
            .remove("unexpected_private_input");
        f.manifest["archived_height"] = 4097.into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["archived_height"] = 2.into();
        let old_bytes = f.manifest["checkpoints"][0]["block_bytes"].clone();
        f.manifest["checkpoints"][0]["block_bytes"] = (MAX_CORPUS_BYTES + 1).into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["checkpoints"][0]["block_bytes"] = old_bytes;
        let block = f.root.join("block-1.json");
        fs::remove_file(&block).unwrap();
        assert!(matches!(f.load(), Err(Code::Unavailable)));
        Fixture::put(&block, b"{}");
        assert!(matches!(f.load(), Err(Code::Malformed)));
        fs::remove_file(&block).unwrap();
        Fixture::put(&block, &f.block);
        fs::set_permissions(&block, fs::Permissions::from_mode(0o600)).unwrap();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        fs::remove_file(&block).unwrap();
        std::os::unix::fs::symlink(f.root.join("block-2.json"), &block).unwrap();
        assert!(matches!(f.load(), Err(Code::Malformed)));
    }

    #[test]
    fn explicit_v2_native_results_preserve_raw_bytes_and_refuse_format_mismatch() {
        let mut f = Fixture::new();
        // V1 positive control remains the original RPC-only manifest/bytes.
        assert!(f.load().is_ok());
        f.manifest["schema"] = "cec-retained-checkpoint-history-v2".into();
        f.manifest["checkpoint_format"] = "cometbft_result_v1".into();
        assert!(matches!(f.load(), Err(Code::Malformed))); // No implicit unwrapping.
        let mut raw_pairs = Vec::new();
        for height in 1u64..=2 {
            // Deliberate whitespace/newlines establish exact-byte preservation.
            // Shape-only public component DATA, not signed native evidence.
            let block = format!("{{ \"block_id\": {{}}, \"block\": {{\"header\": {{\"height\": \"{height}\"}}}} }}\n").into_bytes();
            let commit = format!("{{ \"signed_header\": {{\"header\": {{\"height\": \"{height}\"}}, \"commit\": {{\"height\": \"{height}\"}}}}, \"canonical\": true }}\n").into_bytes();
            for (kind, raw) in [("block", &block), ("commit", &commit)] {
                let path = f.root.join(format!("{kind}-{height}.json"));
                fs::remove_file(&path).unwrap();
                Fixture::put(&path, raw);
                f.manifest["checkpoints"][height as usize - 1][format!("{kind}_sha256")] =
                    hex::encode(digest(raw)).into();
                f.manifest["checkpoints"][height as usize - 1][format!("{kind}_bytes")] =
                    raw.len().into();
            }
            raw_pairs.push((block, commit));
        }
        let loaded = f.load().unwrap();
        for (index, (block, commit)) in raw_pairs.iter().enumerate() {
            let checkpoint = loaded
                .handle(Request::GetCheckpoint {
                    height: index as u64 + 1,
                })
                .into_result()
                .unwrap();
            assert_eq!(
                &cec_api::decode(checkpoint["block_json_b64"].as_str().unwrap(), 4096).unwrap(),
                block
            );
            assert_eq!(
                &cec_api::decode(checkpoint["commit_json_b64"].as_str().unwrap(), 4096).unwrap(),
                commit
            );
        }
        f.manifest["checkpoint_format"] = "unknown".into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest
            .as_object_mut()
            .unwrap()
            .remove("checkpoint_format");
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["schema"] = "cec-retained-checkpoint-history-v1".into();
        assert!(matches!(f.load(), Err(Code::Malformed))); // V1 still refuses direct results.
        assert!(
            checkpoint_shape(&raw_pairs[0].0, 2, true, CheckpointFormat::CometBftResultV1).is_err()
        );
        assert!(
            checkpoint_shape(
                br#"{"block_id":{},"block":{},"extra":true}"#,
                1,
                true,
                CheckpointFormat::CometBftResultV1
            )
            .is_err()
        );
        assert!(
            checkpoint_shape(
                br#"{"block_id":{},"block":{},"block":{}}"#,
                1,
                true,
                CheckpointFormat::CometBftResultV1
            )
            .is_err()
        );
    }

    #[test]
    fn historical_handler_keeps_exact_raw_data_and_refuses_other_operations() {
        let f = Fixture::new();
        let loaded = f.load().unwrap();
        let checkpoint = loaded
            .handle(Request::GetCheckpoint { height: 1 })
            .into_result()
            .unwrap();
        assert_eq!(
            cec_api::decode(checkpoint["block_json_b64"].as_str().unwrap(), 4096).unwrap(),
            f.block
        );
        assert_eq!(checkpoint.as_object().unwrap().len(), 3); // No replay or expected-state input.
        let page = loaded
            .handle(Request::StreamCheckpoints {
                from_height: 1,
                limit: 16,
            })
            .into_result()
            .unwrap();
        assert_eq!(page["tip_height"], 2);
        assert_eq!(page["next_height"], 3);
        assert_eq!(page["checkpoints"].as_array().unwrap().len(), 2);
        let end = loaded
            .handle(Request::StreamCheckpoints {
                from_height: 3,
                limit: 1,
            })
            .into_result()
            .unwrap();
        assert!(end["checkpoints"].as_array().unwrap().is_empty());
        assert_eq!(end["tip_height"], 2);
        assert_eq!(
            loaded
                .handle(Request::GetCheckpoint { height: u64::MAX })
                .into_result(),
            Err(Code::NotFound)
        );
        for (from, limit) in [(0, 1), (1, 0), (1, 17)] {
            assert_eq!(
                loaded
                    .handle(Request::StreamCheckpoints {
                        from_height: from,
                        limit
                    })
                    .into_result(),
                Err(Code::Malformed)
            );
        }
        for request in [
            Request::GetNetwork,
            Request::GetHealth,
            Request::SubmitPayment {
                payment_b64: "private-input-refused".into(),
            },
        ] {
            assert_eq!(
                loaded.handle(request).into_result(),
                Err(Code::InvalidAuthorization)
            );
        }
        // No request reopens a file or follows a changed path after successful load.
        fs::remove_file(f.root.join("block-1.json")).unwrap();
        assert_eq!(
            loaded
                .handle(Request::GetCheckpoint { height: 1 })
                .into_result()
                .unwrap(),
            checkpoint
        );
        assert_eq!(page_bytes(PAGE_DATA_BYTES - 2, 1), Some(PAGE_DATA_BYTES));
        assert_eq!(page_bytes(PAGE_DATA_BYTES - 1, 1), None);
        assert_eq!(page_bytes(usize::MAX, 1), None);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn real_unix_handler_serves_pinned_public_bytes_and_cleans_socket() {
        let f = Fixture::new();
        let socket = f.root.join("api.sock");
        let server = f.load().unwrap().serve(&socket).await.unwrap();
        let mut stream = tokio::net::UnixStream::connect(&socket).await.unwrap();
        let body = serde_json::to_vec(&Request::StreamCheckpoints {
            from_height: 1,
            limit: 2,
        })
        .unwrap();
        let header = format!(
            "POST /v0 HTTP/1.1\r\nHost: retained.invalid\r\nContent-Length: {}\r\nConnection: close\r\n\r\n",
            body.len()
        );
        stream.write_all(header.as_bytes()).await.unwrap();
        stream.write_all(&body).await.unwrap();
        let mut raw = Vec::new();
        tokio::time::timeout(Duration::from_secs(2), stream.read_to_end(&mut raw))
            .await
            .unwrap()
            .unwrap();
        assert!(raw.starts_with(b"HTTP/1.1 200 OK\r\n"));
        let at = raw.windows(4).position(|s| s == b"\r\n\r\n").unwrap() + 4;
        let response: Response = serde_json::from_slice(&raw[at..]).unwrap();
        let page = response.into_result().unwrap();
        assert_eq!(page["tip_height"], 2);
        assert_eq!(
            cec_api::decode(
                page["checkpoints"][0]["block_json_b64"].as_str().unwrap(),
                4096
            )
            .unwrap(),
            f.block
        );
        server.shutdown().await;
        assert!(!socket.exists());
    }
}
