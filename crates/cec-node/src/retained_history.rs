//! Read-only, SHA-pinned historical public checkpoint DATA over the existing API.
//!
//! The sole manifest schema is `cec-retained-checkpoint-history-v3`, with
//! mandatory `archived_height`, `checkpoint_format` (`cometbft_rpc_v1` or
//! `cometbft_result_v1`), and dense `checkpoints`. Each row binds height, exact
//! block/commit byte counts and SHA-256 hashes, plus mandatory replay metadata:
//! state_hash_hex, root_hex, tree_size and engine_block_hash_hex under `replay`.
//! A history with validator-set transitions also supplies `native_validators`: an
//! ascending list of `{height, sha256, bytes}` pins for exact `validators-H.json`
//! files at every changed header's next height. No-transition histories may omit
//! the list. `get_native_validators` returns only this pinned, complete DATA; it
//! grants no membership, power, signing or replay authority.
//! Capture these fields from committed checkpoint records, never infer them from
//! a native header. Both native file shapes remain current upstream contracts;
//! neither is a CEC response representation. Old manifests refuse explicitly.
//!
//! Rows are exactly the dense interval 1..=archived_height (at most 4096 by
//! default). An optional `operational_extension_hex` in the same SHA-pinned
//! manifest must decode to the exact approved S08 permit before accepting its
//! 4608 bound. Every extended row retains the original chain ID, and H3826 must
//! match the permit's block, previous app hash and post-state anchor. This is
//! historical DATA selection, never a clock or native effect authorization.
//! Exact public JSON bytes reside beside the manifest as `block-1.json` and
//! `commit-1.json`, etc., using canonical decimal heights. No path comes from
//! manifest data. Files, including the manifest, are owned regular mode0400,
//! with no symlink ancestors; stable metadata, exact lengths and hashes are
//! checked at load. Manifest <=4MiB; raw corpus <=256MiB. Only immutable in-memory
//! data is served afterward. `tip_height` is the fixed historical archive bound,
//! never a globally latest claim. Envelope checks are not consensus, signature,
//! inclusion, replay or wallet authentication; the unchanged native verifier
//! downstream must establish those facts. This module has no outward transport.
use cec_api::{
    Code, Request, Response, Result,
    checkpoints::{
        Checkpoint, HEADER_BYTES, MAX_BLOCK, MAX_COMMIT, Operation, Page, Replay, checked_page_len,
    },
    http::ServerResponse,
};
use serde::Deserialize;
#[cfg(test)]
use serde_json::json;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, Metadata, OpenOptions},
    io::Read,
    os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt},
    path::{Component, Path, PathBuf},
    sync::Arc,
};

pub const MAX_HEIGHT: u64 = 4096;
pub const MAX_MANIFEST_BYTES: usize = 4 * 1024 * 1024;
pub const MAX_CORPUS_BYTES: usize = 256 * 1024 * 1024;
const O_NOFOLLOW: i32 = 0x20000; // Linux; same local-file policy as http_bench.

#[derive(Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
enum Manifest {
    #[serde(rename = "cec-retained-checkpoint-history-v3")]
    Current {
        checkpoint_format: CheckpointFormat,
        archived_height: u64,
        checkpoints: Vec<Entry>,
        #[serde(default)]
        native_validators: Vec<NativeValidatorsEntry>,
        #[serde(default)]
        operational_extension_hex: Option<String>,
    },
}
#[derive(Clone, Copy, Deserialize)]
enum CheckpointFormat {
    #[serde(rename = "cometbft_rpc_v1")]
    RpcV1,
    #[serde(rename = "cometbft_result_v1")]
    CometBftResultV1,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayMetadata {
    state_hash_hex: String,
    root_hex: String,
    tree_size: u64,
    engine_block_hash_hex: String,
}
impl ReplayMetadata {
    fn checked(self) -> Result<Replay> {
        Ok(Replay {
            state_hash: cec_api::id(&self.state_hash_hex)?,
            root: cec_api::id(&self.root_hex)?,
            tree_size: self.tree_size,
            engine_block_hash: cec_api::id(&self.engine_block_hash_hex)?,
        })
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
    replay: ReplayMetadata,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NativeValidatorsEntry {
    height: u64,
    sha256: String,
    bytes: usize,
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
/// Loaded, immutable archive. Construct only through the hash-bound loader.
#[derive(Clone)]
pub struct Corpus {
    checkpoints: Arc<[Checkpoint]>,
    native_validators: Arc<BTreeMap<u64, Value>>,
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
fn required_validator_height(block: &[u8], height: u64) -> Result<Option<u64>> {
    let value: Value = serde_json::from_slice(block).map_err(|_| Code::Malformed)?;
    let result = value.get("result").unwrap_or(&value);
    let header = &result["block"]["header"];
    // Legacy envelope-only component fixtures have no native hashes. Such
    // fixtures remain DATA; the native verifier refuses malformed real headers.
    if header["validators_hash"].is_null() && header["next_validators_hash"].is_null() {
        return Ok(None);
    }
    let hash = |name: &str| -> Result<[u8; 32]> {
        let encoded = header[name].as_str().ok_or(Code::Malformed)?;
        let mut decoded = [0u8; 32];
        hex::decode_to_slice(encoded, &mut decoded).map_err(|_| Code::Malformed)?;
        Ok(decoded)
    };
    Ok((hash("validators_hash")? != hash("next_validators_hash")?).then_some(height + 1))
}
fn validator_data(raw: &[u8], height: u64) -> Result<Value> {
    let value: Value = serde_json::from_slice(raw).map_err(|_| Code::Malformed)?;
    let result = value.get("result").unwrap_or(&value);
    let validators = result["validators"].as_array().ok_or(Code::Malformed)?;
    let count = validators.len();
    if !value["error"].is_null()
        || !matches!(count, 1 | 3 | 4)
        || result["block_height"].as_str() != Some(height.to_string().as_str())
        || result["count"].as_str() != Some(count.to_string().as_str())
        || result["total"].as_str() != Some(count.to_string().as_str())
    {
        return Err(Code::Malformed);
    }
    let mut seen = BTreeSet::new();
    let mut total = 0i64;
    for row in validators {
        let key = &row["pub_key"];
        let public: [u8; 32] = cec_api::decode(key["value"].as_str().ok_or(Code::Malformed)?, 32)?
            .try_into()
            .map_err(|_| Code::Malformed)?;
        let power = row["voting_power"]
            .as_str()
            .and_then(|s| s.parse::<i64>().ok())
            .ok_or(Code::Malformed)?;
        total = total.checked_add(power).ok_or(Code::Malformed)?;
        if key["type"] != "tendermint/PubKeyEd25519"
            || !seen.insert(public)
            || power <= 0
            || total > i64::MAX / 8
            || (count > 1
                && row["address"].as_str()
                    != Some(hex::encode_upper(&Sha256::digest(public)[..20]).as_str()))
        {
            return Err(Code::Malformed);
        }
    }
    Ok(value)
}
fn digest(raw: &[u8]) -> [u8; 32] {
    Sha256::digest(raw).into()
}
fn operational_extension(
    raw: Option<String>,
) -> Result<Option<cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension>> {
    raw.map(|encoded| {
        if encoded.len() > 2 * cec_core::pndr_swaps_s08_extension::MAX_PERMIT_BYTES {
            return Err(Code::Malformed);
        }
        let bytes = hex::decode(encoded).map_err(|_| Code::Malformed)?;
        cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension::verify(&bytes)
            .map_err(|_| Code::InvalidProof)
    })
    .transpose()
}
fn archive_hash(value: &Value) -> Result<[u8; 32]> {
    let encoded = value.as_str().ok_or(Code::Malformed)?;
    if encoded.len() != 64 {
        return Err(Code::Malformed);
    }
    hex::decode(encoded)
        .map_err(|_| Code::Malformed)?
        .try_into()
        .map_err(|_| Code::Malformed)
}
fn check_operational_checkpoint(
    extension: &cec_core::pndr_swaps_s08_extension::VerifiedOperationalExtension,
    block: &[u8],
    height: u64,
    replay: &Replay,
) -> Result<()> {
    let value: Value = serde_json::from_slice(block).map_err(|_| Code::Malformed)?;
    let result = value.get("result").unwrap_or(&value);
    let header = &result["block"]["header"];
    let chain = format!(
        "cec0-{}",
        &hex::encode(extension.original_context().config)[..40]
    );
    if header["chain_id"].as_str() != Some(chain.as_str()) {
        return Err(Code::InvalidProof);
    }
    let anchor = extension.anchor();
    if height == anchor.height
        && (archive_hash(&result["block_id"]["hash"])? != anchor.block_hash
            || archive_hash(&header["app_hash"])? != anchor.header_app_hash
            || replay.engine_block_hash != anchor.block_hash
            || replay.state_hash != anchor.state_hash)
    {
        return Err(Code::InvalidProof);
    }
    Ok(())
}
/// Load only the exact caller-pinned public archive; never opens wallet/provider data.
pub fn corpus(manifest_path: &Path, manifest_sha256: &[u8; 32]) -> Result<Corpus> {
    let owner = uid()?;
    let raw = read_file(manifest_path, MAX_MANIFEST_BYTES, None, owner)?;
    if digest(&raw) != *manifest_sha256 {
        return Err(Code::InvalidProof);
    }
    let manifest: Manifest = serde_json::from_slice(&raw).map_err(|_| Code::Malformed)?;
    let Manifest::Current {
        checkpoint_format: format,
        archived_height,
        checkpoints: entries,
        native_validators: validator_entries,
        operational_extension_hex,
    } = manifest;
    let extension = operational_extension(operational_extension_hex)?;
    let maximum = extension
        .as_ref()
        .map_or(MAX_HEIGHT, |e| e.max_native_height());
    if !(1..=maximum).contains(&archived_height)
        || extension
            .as_ref()
            .is_some_and(|e| archived_height < e.anchor().height)
        || entries.len() != archived_height as usize
    {
        return Err(Code::Malformed);
    }
    let root = manifest_path.parent().ok_or(Code::Malformed)?;
    let mut total = 0usize;
    let mut checkpoints = Vec::with_capacity(entries.len());
    let mut required_validators = BTreeSet::new();
    for (i, row) in entries.into_iter().enumerate() {
        let pair = row
            .block_bytes
            .checked_add(row.commit_bytes)
            .ok_or(Code::Malformed)?;
        total = total.checked_add(pair).ok_or(Code::Malformed)?;
        if row.height != i as u64 + 1
            || row.block_bytes == 0
            || row.commit_bytes == 0
            || row.block_bytes > MAX_BLOCK
            || row.commit_bytes > MAX_COMMIT
            || total > MAX_CORPUS_BYTES
        {
            return Err(Code::Malformed);
        }
        let block = read_file(
            &root.join(format!("block-{}.json", row.height)),
            MAX_BLOCK,
            Some(row.block_bytes),
            owner,
        )?;
        let commit = read_file(
            &root.join(format!("commit-{}.json", row.height)),
            MAX_COMMIT,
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
        checked_page_len(HEADER_BYTES, block.len(), commit.len())?;
        if let Some(height) = required_validator_height(&block, row.height)? {
            required_validators.insert(height);
        }
        let replay = row.replay.checked()?;
        if let Some(extension) = &extension {
            check_operational_checkpoint(extension, &block, row.height, &replay)?;
        }
        checkpoints.push(Checkpoint {
            height: row.height,
            block: block.into(),
            commit: commit.into(),
            replay,
        });
    }
    let mut native_validators = BTreeMap::new();
    let mut previous = 0;
    for row in validator_entries {
        total = total.checked_add(row.bytes).ok_or(Code::Malformed)?;
        if row.height <= previous
            || row.height > archived_height + 1
            || !required_validators.contains(&row.height)
            || row.bytes == 0
            || row.bytes > cec_api::MAX_NATIVE_VALIDATORS
            || total > MAX_CORPUS_BYTES
        {
            return Err(Code::Malformed);
        }
        let raw = read_file(
            &root.join(format!("validators-{}.json", row.height)),
            cec_api::MAX_NATIVE_VALIDATORS,
            Some(row.bytes),
            owner,
        )?;
        if digest(&raw) != cec_api::id(&row.sha256)? {
            return Err(Code::InvalidProof);
        }
        native_validators.insert(row.height, validator_data(&raw, row.height)?);
        previous = row.height;
    }
    if native_validators.keys().copied().collect::<BTreeSet<_>>() != required_validators {
        return Err(Code::Malformed);
    }
    Ok(Corpus {
        checkpoints: checkpoints.into(),
        native_validators: Arc::new(native_validators),
    })
}
impl Corpus {
    pub fn archived_height(&self) -> u64 {
        self.checkpoints.len() as u64
    }
    /// Hash-bound public DATA; downstream verification establishes authentication.
    pub fn handle(&self, request: Request) -> ServerResponse {
        if let Request::GetNativeValidators { height } = &request {
            return ServerResponse::Json(match self.native_validators.get(height) {
                Some(value) => Response::success(value.clone()),
                None => Response::error(if *height == 0 {
                    Code::Malformed
                } else {
                    Code::NotFound
                }),
            });
        }
        let Some(operation) = Operation::from_request(&request) else {
            return ServerResponse::Json(Response::error(Code::InvalidAuthorization));
        };
        let result = operation.validate().and_then(|()| match operation {
            Operation::Get { height } => self
                .checkpoints
                .get((height - 1) as usize)
                .cloned()
                .ok_or(Code::NotFound)
                .map(Page::get),
            Operation::Stream { from_height, limit } => self.page(from_height, limit),
        });
        ServerResponse::Checkpoints { operation, result }
    }
    fn page(&self, from: u64, limit: u16) -> Result<Page> {
        let mut checkpoints = Vec::new();
        let mut bytes = HEADER_BYTES;
        let mut next = from;
        for _ in 0..limit {
            if next > self.archived_height() {
                break;
            }
            let row = &self.checkpoints[(next - 1) as usize];
            let Ok(total) = checked_page_len(bytes, row.block.len(), row.commit.len()) else {
                if checkpoints.is_empty() {
                    return Err(Code::Busy);
                }
                break;
            };
            bytes = total;
            checkpoints.push(row.clone());
            next = next.checked_add(1).ok_or(Code::Malformed)?;
        }
        Ok(Page {
            checkpoints,
            next_height: next,
            tip_height: self.archived_height(),
        })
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
                entries.push(json!({"height":height,"block_sha256":hex::encode(digest(&block)),"block_bytes":block.len(),"commit_sha256":hex::encode(digest(&commit)),"commit_bytes":commit.len(),"replay":{"state_hash_hex":"01".repeat(32),"root_hex":"02".repeat(32),"tree_size":height,"engine_block_hash_hex":"03".repeat(32)}}));
                if height == 1 {
                    first = block;
                }
            }
            Self {
                root,
                manifest: json!({"schema":"cec-retained-checkpoint-history-v3","checkpoint_format":"cometbft_rpc_v1","archived_height":2,"checkpoints":entries}),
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

    fn transition_fixture(count: usize) -> (Fixture, Value) {
        let mut f = Fixture::new();
        let mut block: Value = serde_json::from_slice(&f.block).unwrap();
        block["result"]["block"]["header"]["validators_hash"] = "11".repeat(32).into();
        block["result"]["block"]["header"]["next_validators_hash"] = "22".repeat(32).into();
        let block = serde_json::to_vec(&block).unwrap();
        fs::remove_file(f.root.join("block-1.json")).unwrap();
        Fixture::put(&f.root.join("block-1.json"), &block);
        f.manifest["checkpoints"][0]["block_sha256"] = hex::encode(digest(&block)).into();
        f.manifest["checkpoints"][0]["block_bytes"] = block.len().into();
        f.block = block;
        let rows: Vec<_> = (1..=count)
            .map(|i| {
                let key = [i as u8; 32];
                json!({"address":hex::encode_upper(&Sha256::digest(key)[..20]),
                "pub_key":{"type":"tendermint/PubKeyEd25519","value":cec_api::encode(&key)},
                "voting_power":"10","proposer_priority":"0"})
            })
            .collect();
        let vector = json!({"result":{"block_height":"2", "count":count.to_string(),
            "total":count.to_string(),"validators":rows}});
        let raw = serde_json::to_vec(&vector).unwrap();
        Fixture::put(&f.root.join("validators-2.json"), &raw);
        f.manifest["native_validators"] =
            json!([{"height":2,"sha256":hex::encode(digest(&raw)),"bytes":raw.len()}]);
        (f, vector)
    }

    #[test]
    fn pinned_transition_vectors_require_complete_exact_hash_bound_data() {
        for count in [3usize, 4] {
            let (mut f, vector) = transition_fixture(count);
            let loaded = f.load().unwrap();
            let ServerResponse::Json(response) =
                loaded.handle(Request::GetNativeValidators { height: 2 })
            else {
                panic!("vector response");
            };
            assert_eq!(response.into_result().unwrap(), vector);
            for (height, code) in [
                (0, Code::Malformed),
                (1, Code::NotFound),
                (3, Code::NotFound),
            ] {
                let ServerResponse::Json(response) =
                    loaded.handle(Request::GetNativeValidators { height })
                else {
                    panic!("vector refusal");
                };
                assert_eq!(response.into_result(), Err(code));
            }
            let pins = f.manifest["native_validators"].clone();
            f.manifest
                .as_object_mut()
                .unwrap()
                .remove("native_validators");
            assert!(matches!(f.load(), Err(Code::Malformed)));
            f.manifest["native_validators"] = pins.clone();
            f.manifest["native_validators"][0]["sha256"] = "00".repeat(32).into();
            assert!(matches!(f.load(), Err(Code::InvalidProof)));
            f.manifest["native_validators"] = pins.clone();
            f.manifest["native_validators"][0]["height"] = 3.into();
            assert!(matches!(f.load(), Err(Code::Malformed)));
            f.manifest["native_validators"] = json!([pins[0], pins[0]]);
            assert!(matches!(f.load(), Err(Code::Malformed)));
            f.manifest["native_validators"] = pins;
            fs::remove_file(f.root.join("validators-2.json")).unwrap();
            assert!(matches!(f.load(), Err(Code::Unavailable)));
            let mut bad = vector.clone();
            bad["result"]["total"] = (count + 1).to_string().into();
            let raw = serde_json::to_vec(&bad).unwrap();
            Fixture::put(&f.root.join("validators-2.json"), &raw);
            f.manifest["native_validators"][0]["sha256"] = hex::encode(digest(&raw)).into();
            f.manifest["native_validators"][0]["bytes"] = raw.len().into();
            assert!(matches!(f.load(), Err(Code::Malformed)));
        }
        let (mut expanded, _) = transition_fixture(5);
        assert!(matches!(expanded.load(), Err(Code::Malformed)));
    }

    fn page(response: ServerResponse) -> Result<Page> {
        match response {
            ServerResponse::Checkpoints { result, .. } => result,
            _ => panic!("checkpoint operation must return binary"),
        }
    }

    #[test]
    fn s08_operational_archive_bound_requires_exact_permit_and_original_anchor() {
        use cec_core::pndr_swaps_s08_extension::{
            VerifiedOperationalExtension, approved_permit_bytes,
        };
        let permit_raw = approved_permit_bytes().unwrap();
        let permit = VerifiedOperationalExtension::verify(&permit_raw).unwrap();
        let mut f = Fixture::new();
        let chain = format!(
            "cec0-{}",
            &hex::encode(permit.original_context().config)[..40]
        );
        let anchor = permit.anchor();
        let mut entries = Vec::new();
        // Public-envelope component DATA with the genuine strict permit. These
        // SHA-pinned synthetic headers do not establish native signatures,
        // inclusion, activated staking state or financial authority.
        for height in 1..=permit.max_native_height() {
            let hash = if height == anchor.height {
                anchor.block_hash
            } else {
                digest(&height.to_le_bytes())
            };
            let app = if height == anchor.height {
                anchor.header_app_hash
            } else {
                [4; 32]
            };
            let state = if height == anchor.height {
                anchor.state_hash
            } else {
                [1; 32]
            };
            let block = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"block_id":{"hash":hex::encode_upper(hash)},"block":{"header":{"height":height.to_string(),"chain_id":chain,"app_hash":hex::encode_upper(app)}}}})).unwrap();
            let commit = serde_json::to_vec(&json!({"jsonrpc":"2.0","id":1,"result":{"signed_header":{"header":{"height":height.to_string()},"commit":{"height":height.to_string()}},"canonical":true}})).unwrap();
            for (kind, bytes) in [("block", &block), ("commit", &commit)] {
                let path = f.root.join(format!("{kind}-{height}.json"));
                if path.exists() {
                    fs::remove_file(&path).unwrap();
                }
                Fixture::put(&path, bytes);
            }
            entries.push(json!({"height":height,"block_sha256":hex::encode(digest(&block)),"block_bytes":block.len(),"commit_sha256":hex::encode(digest(&commit)),"commit_bytes":commit.len(),"replay":{"state_hash_hex":hex::encode(state),"root_hex":"02".repeat(32),"tree_size":height,"engine_block_hash_hex":hex::encode(hash)}}));
        }
        f.manifest["checkpoints"] = entries.into();
        f.manifest["archived_height"] = permit.max_native_height().into();
        f.manifest["operational_extension_hex"] = hex::encode(&permit_raw).into();
        let loaded = f.load().unwrap();
        assert_eq!(loaded.archived_height(), 4608);
        for height in [4097, 4608] {
            assert_eq!(
                page(loaded.handle(Request::GetCheckpoint { height }))
                    .unwrap()
                    .checkpoints[0]
                    .height,
                height
            );
        }
        assert_eq!(
            page(loaded.handle(Request::GetCheckpoint { height: 4609 })),
            Err(Code::NotFound)
        );
        // Both admitted native file carriers use the identical context join.
        let row = &loaded.checkpoints[(anchor.height - 1) as usize];
        let rpc: Value = serde_json::from_slice(&row.block).unwrap();
        check_operational_checkpoint(
            &permit,
            &serde_json::to_vec(&rpc["result"]).unwrap(),
            anchor.height,
            &row.replay,
        )
        .unwrap();
        f.manifest["archived_height"] = 4609.into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["archived_height"] = 4608.into();
        let encoded = f
            .manifest
            .as_object_mut()
            .unwrap()
            .remove("operational_extension_hex")
            .unwrap();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["operational_extension_hex"] = encoded.clone();
        let mut crossed: Value = serde_json::from_slice(&permit_raw).unwrap();
        crossed["bounds"]["max_total_handovers"] = 15.into();
        f.manifest["operational_extension_hex"] =
            hex::encode(cec_core::cj::encode(&crossed).unwrap()).into();
        assert!(matches!(f.load(), Err(Code::InvalidProof)));
        f.manifest["operational_extension_hex"] = encoded;
        let index = (anchor.height - 1) as usize;
        let state = f.manifest["checkpoints"][index]["replay"]["state_hash_hex"].clone();
        f.manifest["checkpoints"][index]["replay"]["state_hash_hex"] = "01".repeat(32).into();
        assert!(matches!(f.load(), Err(Code::InvalidProof)));
        f.manifest["checkpoints"][index]["replay"]["state_hash_hex"] = state;
        let path = f.root.join("block-1.json");
        let original = fs::read(&path).unwrap();
        let mut block: Value = serde_json::from_slice(&original).unwrap();
        block["result"]["block"]["header"]["chain_id"] = "cec0-crossed".into();
        let crossed = serde_json::to_vec(&block).unwrap();
        fs::remove_file(&path).unwrap();
        Fixture::put(&path, &crossed);
        f.manifest["checkpoints"][0]["block_sha256"] = hex::encode(digest(&crossed)).into();
        f.manifest["checkpoints"][0]["block_bytes"] = crossed.len().into();
        assert!(matches!(f.load(), Err(Code::InvalidProof)));
        fs::remove_file(&path).unwrap();
        Fixture::put(&path, &original);
        f.manifest["checkpoints"][0]["block_sha256"] = hex::encode(digest(&original)).into();
        f.manifest["checkpoints"][0]["block_bytes"] = original.len().into();
        f.manifest
            .as_object_mut()
            .unwrap()
            .remove("operational_extension_hex");
        f.manifest["archived_height"] = (MAX_HEIGHT + 1).into();
        f.manifest["checkpoints"]
            .as_array_mut()
            .unwrap()
            .truncate((MAX_HEIGHT + 1) as usize);
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["archived_height"] = MAX_HEIGHT.into();
        f.manifest["checkpoints"]
            .as_array_mut()
            .unwrap()
            .truncate(MAX_HEIGHT as usize);
        assert_eq!(f.load().unwrap().archived_height(), MAX_HEIGHT);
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
    fn native_file_shapes_preserve_raw_bytes_and_refuse_format_mismatch() {
        let mut f = Fixture::new();
        // Current RPC-file positive control.
        assert!(f.load().is_ok());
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
            let checkpoint = page(loaded.handle(Request::GetCheckpoint {
                height: index as u64 + 1,
            }))
            .unwrap()
            .checkpoints
            .remove(0);
            assert_eq!(checkpoint.block.as_ref(), block);
            assert_eq!(checkpoint.commit.as_ref(), commit);
        }
        f.manifest["checkpoint_format"] = "unknown".into();
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest
            .as_object_mut()
            .unwrap()
            .remove("checkpoint_format");
        assert!(matches!(f.load(), Err(Code::Malformed)));
        f.manifest["schema"] = "cec-retained-checkpoint-history-v1".into();
        assert!(matches!(f.load(), Err(Code::Malformed))); // Unsupported manifest, never converted.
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
    fn historical_handler_keeps_exact_raw_data_and_mandatory_replay() {
        let mut f = Fixture::new();
        let loaded = f.load().unwrap();
        let checkpoint = page(loaded.handle(Request::GetCheckpoint { height: 1 }))
            .unwrap()
            .checkpoints
            .remove(0);
        assert_eq!(checkpoint.block.as_ref(), f.block);
        assert_eq!(checkpoint.replay.state_hash, [1; 32]);
        assert_eq!(checkpoint.replay.tree_size, 1);
        let streamed = page(loaded.handle(Request::StreamCheckpoints {
            from_height: 1,
            limit: 16,
        }))
        .unwrap();
        assert_eq!(
            (
                streamed.tip_height,
                streamed.next_height,
                streamed.checkpoints.len()
            ),
            (2, 3, 2)
        );
        let end = page(loaded.handle(Request::StreamCheckpoints {
            from_height: 3,
            limit: 1,
        }))
        .unwrap();
        assert!(end.checkpoints.is_empty());
        assert_eq!(end.tip_height, 2);
        assert_eq!(
            page(loaded.handle(Request::GetCheckpoint { height: u64::MAX })),
            Err(Code::NotFound)
        );
        for (from_height, limit) in [(0, 1), (1, 0), (1, 17)] {
            assert_eq!(
                page(loaded.handle(Request::StreamCheckpoints { from_height, limit })),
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
            let ServerResponse::Json(response) = loaded.handle(request) else {
                panic!("noncheckpoint");
            };
            assert_eq!(response.into_result(), Err(Code::InvalidAuthorization));
        }
        fs::remove_file(f.root.join("block-1.json")).unwrap();
        assert_eq!(
            page(loaded.handle(Request::GetCheckpoint { height: 1 }))
                .unwrap()
                .checkpoints[0],
            checkpoint
        );
        // Missing committed metadata or old schemas fail during manifest decoding,
        // before the now-missing public file is opened.
        f.manifest["checkpoints"][0]
            .as_object_mut()
            .unwrap()
            .remove("replay");
        assert!(matches!(f.load(), Err(Code::Malformed)));
        for schema in [
            "cec-retained-checkpoint-history-v1",
            "cec-retained-checkpoint-history-v2",
            "unknown",
        ] {
            f.manifest["schema"] = schema.into();
            assert!(matches!(f.load(), Err(Code::Malformed)));
        }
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
        assert!(
            std::str::from_utf8(&raw[..at])
                .unwrap()
                .to_lowercase()
                .contains(cec_api::checkpoints::MEDIA_TYPE)
        );
        let page = cec_api::checkpoints::decode(
            raw[at..].to_vec().into(),
            Operation::Stream {
                from_height: 1,
                limit: 2,
            },
        )
        .unwrap()
        .unwrap();
        assert_eq!(page.tip_height, 2);
        assert_eq!(page.checkpoints[0].block.as_ref(), f.block);
        server.shutdown().await;
        assert!(!socket.exists());
    }
}
