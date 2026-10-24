//! Age-only public native history evidence. No wallet/Sync/key/CEC evaluator.
//! FULL observer from genesis authenticates native headers/signatures/data only.
use cec_api::{Request, http::post_blocking};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::{
        fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    thread,
    time::{Duration, Instant},
};
type Result<T> = std::result::Result<T, &'static str>;
const MAX_HEIGHT: u64 = 2048;
const MAX_BLOCK: usize = 48 * 1024 * 1024;
const MAX_COMMIT: usize = 4 * 1024 * 1024;
// Match engine-observer maxFileBytes and cec_abci native genesis inspection.
const MAX_GENESIS: usize = 64 * 1024 * 1024;
const MAX_TOTAL: u64 = 4 * 1024 * 1024 * 1024;
const MAX_HTTP: usize = 64 * 1024 * 1024;
const CLEANUP: Duration = Duration::from_secs(10);
const PUBLICATION: Duration = Duration::from_secs(5);
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Inputs {
    #[serde(default)]
    pub timing_policy: Option<String>,
    pub run_directory: PathBuf,
    pub run_id: String,
    pub manifest_sha256: String,
    pub helper: PathBuf,
    pub helper_sha256: String,
    pub engine_genesis: PathBuf,
    pub engine_genesis_sha256: String,
    pub chain_id: String,
    pub api_address: SocketAddr,
    pub output_directory: PathBuf,
    pub application_genesis_hash_hex: String,
    pub all_held_barrier_ns: u64,
    pub age_phase_started_ns: u64,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ClosedAnchor {
    pub index: usize,
    pub slot_index: usize,
    pub config_path: PathBuf,
    pub config_sha256: String,
    pub snapshot_ns: u64,
    pub stop_ns: u64,
    pub height: u64,
    pub block_hash_hex: String,
    pub genesis_hash_hex: String,
    pub public_record_hash_hex: String,
}
fn need(ok: bool, error: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(error) }
}
fn check_deadline(deadline: Instant) -> Result<()> {
    need(Instant::now() < deadline, "M4_AGE_ABSOLUTE_DEADLINE")
}
fn hex32(s: &str) -> bool {
    s.len() == 64
        && s.bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn digest(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn private_dir(path: &Path) -> Result<()> {
    let m = fs::symlink_metadata(path).map_err(|_| "M4_AGE_DIRECTORY")?;
    need(
        m.is_dir()
            && m.uid() == unsafe { libc::geteuid() }
            && m.mode() & 0o077 == 0
            && fs::canonicalize(path).map_err(|_| "M4_AGE_CANONICAL")? == path,
        "M4_AGE_DIRECTORY_BINDING",
    )
}
fn file_bytes(path: &Path, limit: usize, private: bool, deadline: Instant) -> Result<Vec<u8>> {
    check_deadline(deadline)?;
    need(
        fs::canonicalize(path).map_err(|_| "M4_AGE_CANONICAL")? == path,
        "M4_AGE_SYMLINK",
    )?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "M4_AGE_INPUT_OPEN")?;
    let m = f.metadata().map_err(|_| "M4_AGE_INPUT_METADATA")?;
    need(
        m.is_file()
            && m.uid() == unsafe { libc::geteuid() }
            && (!private || m.mode() & 0o077 == 0)
            && m.len() <= limit as u64,
        "M4_AGE_INPUT_BOUND",
    )?;
    let mut bytes = Vec::new();
    Read::by_ref(&mut f)
        .take(limit as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| "M4_AGE_INPUT_READ")?;
    need(
        bytes.len() <= limit && bytes.len() as u64 == m.len(),
        "M4_AGE_INPUT_CHANGED",
    )?;
    check_deadline(deadline)?;
    Ok(bytes)
}
fn file_digest(path: &Path, limit: u64, deadline: Instant) -> Result<String> {
    check_deadline(deadline)?;
    need(
        fs::canonicalize(path).map_err(|_| "M4_AGE_CANONICAL")? == path,
        "M4_AGE_SYMLINK",
    )?;
    let mut f = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "M4_AGE_INPUT_OPEN")?;
    let before = f.metadata().map_err(|_| "M4_AGE_INPUT_METADATA")?;
    need(
        before.is_file()
            && before.uid() == unsafe { libc::geteuid() }
            && before.mode() & 0o077 == 0
            && before.len() <= limit,
        "M4_AGE_INPUT_BOUND",
    )?;
    let mut h = Sha256::new();
    let mut total = 0u64;
    let mut buf = [0u8; 65536];
    loop {
        check_deadline(deadline)?;
        let n = f.read(&mut buf).map_err(|_| "M4_AGE_INPUT_READ")?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or("M4_AGE_TOTAL_COUNTER")?;
        need(total <= limit, "M4_AGE_INPUT_BOUND")?;
        h.update(&buf[..n]);
    }
    let after = fs::symlink_metadata(path).map_err(|_| "M4_AGE_INPUT_METADATA")?;
    need(
        after.is_file()
            && before.dev() == after.dev()
            && before.ino() == after.ino()
            && before.mode() == after.mode()
            && before.uid() == after.uid()
            && before.len() == after.len()
            && total == before.len(),
        "M4_AGE_INPUT_CHANGED",
    )?;
    Ok(hex::encode(h.finalize()))
}
fn pinned(path: &Path, expected: &str, limit: usize, deadline: Instant) -> Result<Vec<u8>> {
    need(hex32(expected), "M4_AGE_PIN_SHAPE")?;
    let bytes = file_bytes(path, limit, true, deadline)?;
    need(digest(&bytes) == expected, "M4_AGE_SOURCE_PIN")?;
    Ok(bytes)
}
fn new_file(path: &Path) -> Result<File> {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)
        .map_err(|_| "M4_AGE_OUTPUT_CREATE")
}
fn publish(path: &Path, bytes: &[u8], deadline: Instant) -> Result<()> {
    check_deadline(deadline)?;
    let mut f = new_file(path)?;
    f.write_all(bytes).map_err(|_| "M4_AGE_OUTPUT_WRITE")?;
    f.sync_all().map_err(|_| "M4_AGE_OUTPUT_SYNC")?;
    check_deadline(deadline)
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ReplayMetadata {
    state_hash_hex: String,
    root_hex: String,
    #[serde(rename = "tree_size")]
    _tree_size: u64,
    engine_block_hash_hex: String,
}
impl ReplayMetadata {
    fn valid_shape(&self) -> bool {
        hex32(&self.state_hash_hex) && hex32(&self.root_hex) && hex32(&self.engine_block_hash_hex)
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Checkpoint {
    height: u64,
    block_json_b64: String,
    commit_json_b64: String,
    // cec-node::checkpoint adds these public fields to Engine::checkpoint.
    // Shape only: API assertions never replace the FULL native verifier or
    // establish CEC state/root/tree/monetary acceptance in this module.
    replay: ReplayMetadata,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Page {
    checkpoints: Vec<Checkpoint>,
    next_height: u64,
    tip_height: u64,
}
fn page(address: SocketAddr, height: u64, deadline: Instant) -> Result<Page> {
    check_deadline(deadline)?;
    let remaining = deadline
        .checked_duration_since(Instant::now())
        .ok_or("M4_AGE_ABSOLUTE_DEADLINE")?;
    let v = post_blocking(
        address,
        &Request::StreamCheckpoints {
            from_height: height,
            limit: 1,
        },
        MAX_HTTP,
        remaining.min(Duration::from_secs(30)),
    )
    .map_err(|_| "M4_AGE_PUBLIC_TRANSPORT")?
    .into_result()
    .map_err(|_| "M4_AGE_PUBLIC_REFUSED")?;
    check_deadline(deadline)?;
    let p: Page = serde_json::from_value(v).map_err(|_| "M4_AGE_PUBLIC_PAGE")?;
    need(
        p.checkpoints.iter().all(|c| c.replay.valid_shape()),
        "M4_AGE_PUBLIC_PAGE",
    )?;
    need(
        p.tip_height > 0
            && p.tip_height <= MAX_HEIGHT
            && p.checkpoints.len() == 1
            && p.checkpoints[0].height == height
            && p.next_height == height + 1
            && height <= p.tip_height,
        "M4_AGE_PUBLIC_PAGE_SHAPE",
    )?;
    Ok(p)
}
fn tip_equal(observed: u64, target: u64) -> Result<()> {
    if observed > target {
        Err("M4_AGE_TIP_ADVANCED")
    } else if observed < target {
        Err("M4_AGE_TIP_REGRESSED")
    } else {
        Ok(())
    }
}
// Early shape-only compatibility probe. This carries no signature/age claim;
// the full verifier below remains mandatory immediately before release.
pub fn probe_public_page(address: SocketAddr, deadline: Instant) -> Result<()> {
    need(
        address.ip().is_loopback() && address.port() > 0,
        "M4_AGE_API_ADDRESS",
    )?;
    check_deadline(deadline)?;
    page(address, 1, deadline).map(|_| ())
}
fn current_tip_bracket(
    address: SocketAddr,
    head: u64,
    authenticated_hash: &str,
    deadline: Instant,
) -> Result<()> {
    let observed = page(address, head, deadline)?;
    tip_equal(observed.tip_height, head)?;
    let (block, _) = checkpoint_bytes(&observed)?;
    need(
        reported_block_hash(&block)? == authenticated_hash,
        "M4_AGE_CURRENT_TIP_BRACKET",
    )
}
fn reported_block_hash(bytes: &[u8]) -> Result<String> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "M4_AGE_TIP_JSON")?;
    let v = v.get("result").unwrap_or(&v);
    let hash = v["block_id"]["hash"]
        .as_str()
        .ok_or("M4_AGE_TIP_HASH")?
        .to_ascii_lowercase();
    need(hex32(&hash), "M4_AGE_TIP_HASH")?;
    Ok(hash)
}
fn checkpoint_bytes(p: &Page) -> Result<(Vec<u8>, Vec<u8>)> {
    let c = &p.checkpoints[0];
    let b = cec_api::decode(&c.block_json_b64, MAX_BLOCK).map_err(|_| "M4_AGE_BLOCK_BOUND")?;
    let s = cec_api::decode(&c.commit_json_b64, MAX_COMMIT).map_err(|_| "M4_AGE_COMMIT_BOUND")?;
    Ok((b, s))
}
#[derive(Deserialize)]
#[serde(tag = "schema", deny_unknown_fields)]
enum Frame {
    #[serde(rename = "cec-native-observer-start-v2")]
    Start {
        genesis_sha256: String,
        chain_id: String,
        engine_public_keys_hex: Vec<String>,
        equal_power: u64,
        end_height: u64,
        prefix: FramePrefix,
        genesis_bytes: u64,
    },
    #[serde(rename = "cec-native-observer-block-v2")]
    Block {
        height: u64,
        block_hash_hex: String,
        header_app_hash_hex: String,
        block_file_sha256: String,
        commit_file_sha256: String,
        native_data_hash_hex: String,
        native_validators_hash_hex: String,
        native_post_results_hash_hex: String,
        prefix: FramePrefix,
        block_bytes: u64,
        commit_bytes: u64,
        commits_verified: u64,
    },
    #[serde(rename = "cec-native-observer-complete-v2")]
    Complete { verified_height: u64 },
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct FramePrefix {
    schema: String,
    height: u64,
    genesis_sha256: String,
    chain_id: String,
    validators_hash_hex: String,
    consensus_hash_hex: String,
    block_version: u64,
    app_version: u64,
    block_hash_hex: String,
    part_set_total: u32,
    part_set_hash_hex: String,
    time_seconds: i64,
    time_nanos: i32,
    results_hash_hex: String,
}
impl FramePrefix {
    fn check(&self, input: &Inputs, height: u64) -> Result<()> {
        need(
            self.schema == "cec-native-prefix-v1"
                && self.height == height
                && self.genesis_sha256 == input.engine_genesis_sha256
                && self.chain_id == input.chain_id
                && hex32(&self.validators_hash_hex)
                && hex32(&self.consensus_hash_hex)
                && hex32(&self.results_hash_hex)
                && (0..1_000_000_000).contains(&self.time_nanos)
                && (-62135596800..=253402300799).contains(&self.time_seconds)
                && if height == 0 {
                    self.block_hash_hex.is_empty()
                        && self.part_set_total == 0
                        && self.part_set_hash_hex.is_empty()
                } else {
                    hex32(&self.block_hash_hex)
                        && self.part_set_total > 0
                        && hex32(&self.part_set_hash_hex)
                },
            "M4_AGE_NATIVE_PREFIX",
        )
    }
}
// This reader consumes an already captured bounded regular file after the
// owned helper exits; it grants no native or CEC verification capability.
fn replay_frame<R: Read>(
    reader: &mut R,
    deadline: Instant,
) -> Result<Option<(Frame, Vec<Vec<u8>>)>> {
    fn exact<R: Read>(reader: &mut R, mut bytes: &mut [u8], deadline: Instant) -> Result<()> {
        while !bytes.is_empty() {
            check_deadline(deadline)?;
            let n = bytes.len().min(65536);
            match reader.read(&mut bytes[..n]) {
                Ok(0) => return Err("M4_AGE_NATIVE_TRUNCATED"),
                Ok(n) => bytes = &mut bytes[n..],
                Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(_) => return Err("M4_AGE_NATIVE_OUTPUT"),
            }
        }
        Ok(())
    }
    fn integer<R: Read>(reader: &mut R, remaining: &mut usize, deadline: Instant) -> Result<usize> {
        *remaining = remaining
            .checked_sub(4)
            .ok_or("M4_AGE_NATIVE_FRAME_BOUND")?;
        let mut n = [0; 4];
        exact(reader, &mut n, deadline)?;
        Ok(u32::from_be_bytes(n) as usize)
    }
    check_deadline(deadline)?;
    let mut header = [0; 16];
    loop {
        match reader.read(&mut header[..1]) {
            Ok(0) => return Ok(None),
            Ok(_) => break,
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => {
                check_deadline(deadline)?;
                continue;
            }
            Err(_) => return Err("M4_AGE_NATIVE_OUTPUT"),
        }
    }
    exact(reader, &mut header[1..], deadline)?;
    need(
        &header[..8] == b"CECOBS2\0" && (1..=3).contains(&header[8]) && header[9..12] == [0; 3],
        "M4_AGE_NATIVE_FRAME_HEADER",
    )?;
    let mut remaining = u32::from_be_bytes(header[12..].try_into().unwrap()) as usize;
    need(
        remaining
            <= if header[8] == 2 {
                64 * 1024 * 1024
            } else {
                128 * 1024
            },
        "M4_AGE_NATIVE_FRAME_BOUND",
    )?;
    let m = if header[8] == 2 {
        integer(reader, &mut remaining, deadline)?
    } else {
        remaining
    };
    need(
        m <= 128 * 1024 && m <= remaining,
        "M4_AGE_NATIVE_METADATA_BOUND",
    )?;
    let mut metadata = vec![0; m];
    exact(reader, &mut metadata, deadline)?;
    remaining -= m;
    let frame: Frame = serde_json::from_slice(&metadata).map_err(|_| "M4_AGE_NATIVE_SCHEMA")?;
    need(
        matches!(
            (&frame, header[8]),
            (Frame::Start { .. }, 1) | (Frame::Block { .. }, 2) | (Frame::Complete { .. }, 3)
        ),
        "M4_AGE_NATIVE_FRAME_KIND",
    )?;
    let mut entries = Vec::new();
    if header[8] == 2 {
        let count = integer(reader, &mut remaining, deadline)?;
        need(count <= remaining / 4, "M4_AGE_NATIVE_ENTRY_COUNT")?;
        for _ in 0..count {
            let n = integer(reader, &mut remaining, deadline)?;
            need(n <= remaining, "M4_AGE_NATIVE_ENTRY_BOUND")?;
            let mut entry = vec![0; n];
            exact(reader, &mut entry, deadline)?;
            remaining -= n;
            entries.push(entry);
        }
    }
    need(remaining == 0, "M4_AGE_NATIVE_FRAME_TRAILING")?;
    check_deadline(deadline)?;
    Ok(Some((frame, entries)))
}
struct Row {
    hash: String,
    entries: u64,
}
struct Genesis {
    keys: Vec<String>,
    power: u64,
}
fn genesis(bytes: &[u8], chain: &str) -> Result<Genesis> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "M4_AGE_GENESIS_JSON")?;
    need(
        v["chain_id"].as_str() == Some(chain),
        "M4_AGE_GENESIS_CHAIN",
    )?;
    let roster = v["validators"].as_array().ok_or("M4_AGE_GENESIS_ROSTER")?;
    need(
        !roster.is_empty() && roster.len() <= 128,
        "M4_AGE_GENESIS_ROSTER",
    )?;
    let mut keys = Vec::new();
    let mut power = None;
    for val in roster {
        let key = cec_api::decode(
            val["pub_key"]["value"]
                .as_str()
                .ok_or("M4_AGE_GENESIS_KEY")?,
            32,
        )
        .map_err(|_| "M4_AGE_GENESIS_KEY")?;
        need(key.len() == 32, "M4_AGE_GENESIS_KEY")?;
        keys.push(hex::encode(key));
        let p = val["power"]
            .as_u64()
            .or_else(|| val["power"].as_str().and_then(|s| s.parse().ok()))
            .ok_or("M4_AGE_GENESIS_POWER")?;
        need(
            p > 0 && power.is_none_or(|old| old == p),
            "M4_AGE_GENESIS_POWER",
        )?;
        power = Some(p);
    }
    need(
        keys.iter().collect::<BTreeSet<_>>().len() == keys.len(),
        "M4_AGE_GENESIS_DUPLICATE",
    )?;
    Ok(Genesis {
        keys,
        power: power.ok_or("M4_AGE_GENESIS_POWER")?,
    })
}
fn raw_entries(bytes: &[u8]) -> Result<Vec<Vec<u8>>> {
    let v: Value = serde_json::from_slice(bytes).map_err(|_| "M4_AGE_BLOCK_JSON")?;
    let v = v.get("result").unwrap_or(&v);
    let txs = &v["block"]["data"]["txs"];
    if txs.is_null() {
        return Ok(Vec::new());
    }
    txs.as_array()
        .ok_or("M4_AGE_BLOCK_TXS")?
        .iter()
        .map(|t| {
            let raw = cec_api::decode(t.as_str().ok_or("M4_AGE_BLOCK_TX")?, MAX_BLOCK)
                .map_err(|_| "M4_AGE_BLOCK_TX")?;
            Ok(raw)
        })
        .collect()
}
fn parse_stream<R: Read>(
    mut reader: R,
    input: &Inputs,
    expected: &Genesis,
    head: u64,
    export: &Path,
    pins: &mut BTreeMap<String, String>,
    deadline: Instant,
) -> Result<Vec<Row>> {
    match replay_frame(&mut reader, deadline)?
        .ok_or("M4_AGE_NATIVE_MISSING_START")?
        .0
    {
        Frame::Start {
            genesis_sha256,
            chain_id,
            engine_public_keys_hex,
            equal_power,
            end_height,
            prefix,
            genesis_bytes,
        } => {
            prefix.check(input, 0)?;
            need(
                genesis_bytes > 0 && genesis_bytes <= MAX_GENESIS as u64,
                "M4_AGE_NATIVE_GENESIS_BYTES",
            )?;
            need(
                genesis_sha256 == input.engine_genesis_sha256
                    && chain_id == input.chain_id
                    && engine_public_keys_hex == expected.keys
                    && equal_power == expected.power
                    && end_height == head,
                "M4_AGE_NATIVE_START_BINDING",
            )?;
        }
        _ => return Err("M4_AGE_NATIVE_START_ORDER"),
    }
    let mut rows = Vec::new();
    for height in 1..=head {
        check_deadline(deadline)?;
        let (frame, entries) =
            replay_frame(&mut reader, deadline)?.ok_or("M4_AGE_NATIVE_MISSING_BLOCK")?;
        match frame {
            Frame::Block {
                height: h,
                block_hash_hex,
                header_app_hash_hex,
                block_file_sha256,
                commit_file_sha256,
                native_data_hash_hex,
                native_validators_hash_hex,
                native_post_results_hash_hex,
                prefix,
                block_bytes,
                commit_bytes,
                commits_verified,
            } => {
                prefix.check(input, height)?;
                need(
                    prefix.block_hash_hex == block_hash_hex
                        && prefix.validators_hash_hex == native_validators_hash_hex
                        && prefix.results_hash_hex == native_post_results_hash_hex
                        && commits_verified == if height == 1 { 1 } else { 2 },
                    "M4_AGE_NATIVE_CONTINUATION",
                )?;
                need(
                    h == height
                        && hex32(&block_hash_hex)
                        && (header_app_hash_hex.is_empty() || hex32(&header_app_hash_hex))
                        && (native_data_hash_hex.is_empty() || hex32(&native_data_hash_hex))
                        && hex32(&native_validators_hash_hex)
                        && hex32(&native_post_results_hash_hex),
                    "M4_AGE_NATIVE_BLOCK_SHAPE",
                )?;
                let b = export.join(format!("block-{height}.json"));
                let c = export.join(format!("commit-{height}.json"));
                let raw = pinned(&b, &block_file_sha256, MAX_BLOCK, deadline)?;
                let commit = pinned(&c, &commit_file_sha256, MAX_COMMIT, deadline)?;
                need(
                    raw.len() as u64 == block_bytes && commit.len() as u64 == commit_bytes,
                    "M4_AGE_NATIVE_FILE_COUNTS",
                )?;
                need(
                    raw_entries(&raw)? == entries,
                    "M4_AGE_NATIVE_ENTRIES_BINDING",
                )?;
                pins.insert(b.to_string_lossy().into_owned(), block_file_sha256);
                pins.insert(c.to_string_lossy().into_owned(), commit_file_sha256);
                rows.push(Row {
                    hash: block_hash_hex,
                    entries: entries.len() as u64,
                });
            }
            _ => return Err("M4_AGE_NATIVE_BLOCK_ORDER"),
        }
    }
    match replay_frame(&mut reader, deadline)?
        .ok_or("M4_AGE_NATIVE_MISSING_COMPLETE")?
        .0
    {
        Frame::Complete { verified_height } => {
            need(verified_height == head, "M4_AGE_NATIVE_COMPLETE_HEIGHT")?
        }
        _ => return Err("M4_AGE_NATIVE_COMPLETE_ORDER"),
    }
    need(
        replay_frame(&mut reader, deadline)?.is_none(),
        "M4_AGE_NATIVE_TRAILING_FRAME",
    )?;
    check_deadline(deadline)?;
    Ok(rows)
}
fn qualify(
    anchors: &[ClosedAnchor],
    rows: &[Row],
    genesis_hash: &str,
) -> Result<(u64, u64, Value)> {
    qualify_observed(anchors, rows, genesis_hash, false)
}
fn qualify_observed(
    anchors: &[ClosedAnchor],
    rows: &[Row],
    genesis_hash: &str,
    observing: bool,
) -> Result<(u64, u64, Value)> {
    need(
        anchors.len() == 1000 && !rows.is_empty(),
        "M4_AGE_ANCHOR_POPULATION",
    )?;
    let head = rows.len() as u64;
    let mut indices = BTreeSet::new();
    let mut slots = BTreeSet::new();
    let mut configs = BTreeSet::new();
    let (mut max_suffix, mut max_entries) = (0, 0);
    let mut evidence = Vec::new();
    for a in anchors {
        need(
            (1..=1000).contains(&a.index)
                && indices.insert(a.index)
                && slots.insert(a.slot_index)
                && configs.insert(&a.config_path)
                && a.snapshot_ns > 0
                && a.stop_ns > a.snapshot_ns
                && hex32(&a.public_record_hash_hex)
                && a.genesis_hash_hex == genesis_hash,
            "M4_AGE_ANCHOR_IDENTITY",
        )?;
        need(a.height > 0 && a.height <= head, "M4_AGE_ANCHOR_HEIGHT")?;
        need(
            rows[a.height as usize - 1].hash == a.block_hash_hex,
            "M4_AGE_ANCHOR_HASH",
        )?;
        let suffix = head - a.height;
        let count = rows[a.height as usize..].iter().try_fold(0u64, |v, r| {
            v.checked_add(r.entries).ok_or("M4_AGE_ENTRY_COUNTER")
        })?;
        need(
            observing || suffix <= 655 && count <= 4,
            "M4_AGE_ENVELOPE_REFUSED",
        )?;
        max_suffix = max_suffix.max(suffix);
        max_entries = max_entries.max(count);
        evidence.push(json!({"index":a.index,"slot_index":a.slot_index,"config_path":a.config_path,"config_sha256":a.config_sha256,"genesis_hash_hex":a.genesis_hash_hex,"anchor_height":a.height,"anchor_block_hash_hex":a.block_hash_hex,"snapshot_ns":a.snapshot_ns,"stop_ns":a.stop_ns,"public_record_hash_hex":a.public_record_hash_hex,"suffix_checkpoints":suffix,"all_raw_suffix_entries":count}));
    }
    Ok((max_suffix, max_entries, Value::Array(evidence)))
}
struct OwnedChild {
    child: Child,
    terminal: bool,
    deadline: Instant,
}
impl OwnedChild {
    fn close(&mut self) -> Result<()> {
        if self.terminal {
            return Ok(());
        }
        let _ = self.child.kill();
        loop {
            if self
                .child
                .try_wait()
                .map_err(|_| "M4_AGE_CHILD_REAP")?
                .is_some()
            {
                self.terminal = true;
                return Ok(());
            }
            if Instant::now() >= self.deadline {
                return Err("M4_AGE_CHILD_REAP_UNKNOWN");
            }
            thread::sleep(Duration::from_millis(2));
        }
    }
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        let _ = self.close();
    }
}
fn observer(
    input: &Inputs,
    export: &Path,
    head: u64,
    root: &Path,
    bytes: u64,
    work: Instant,
    cleanup: Instant,
) -> Result<PathBuf> {
    let out = root.join("observer.stdout");
    let err = root.join("observer.stderr");
    let child = Command::new(&input.helper)
        .args(["--stream-v2", "--genesis"])
        .arg(&input.engine_genesis)
        .arg("--genesis-sha256")
        .arg(&input.engine_genesis_sha256)
        .arg("--blocks")
        .arg(export)
        .arg("--height")
        .arg(head.to_string())
        .env_clear()
        .env("GOMAXPROCS", "2")
        .stdin(Stdio::null())
        .stdout(new_file(&out)?)
        .stderr(new_file(&err)?)
        .process_group(0)
        .spawn()
        .map_err(|_| "M4_AGE_CHILD_SPAWN")?;
    let mut owned = OwnedChild {
        child,
        terminal: false,
        deadline: cleanup,
    };
    let result = (|| {
        loop {
            check_deadline(work)?;
            need(
                fs::metadata(&out)
                    .map_err(|_| "M4_AGE_CHILD_OUTPUT")?
                    .len()
                    .checked_add(bytes)
                    .is_some_and(|n| n <= MAX_TOTAL)
                    && fs::metadata(&err).map_err(|_| "M4_AGE_CHILD_OUTPUT")?.len() <= 1024 * 1024,
                "M4_AGE_CHILD_OUTPUT_BOUND",
            )?;
            if let Some(status) = owned.child.try_wait().map_err(|_| "M4_AGE_CHILD_WAIT")? {
                owned.terminal = true;
                need(status.success(), "M4_AGE_NATIVE_INVALID_OR_EXIT")?;
                return Ok(out.clone());
            }
            thread::sleep(Duration::from_millis(5));
        }
    })();
    if result.is_err() {
        owned.close()?
    }
    result
}
/// deadline is the caller's original <=120s absolute end, including cleanup/publication.
/// Caller owns exact final pre-stop reports and successful stops; no report is reopened.
pub fn verify(input: &Inputs, anchors: &[ClosedAnchor], deadline: Instant) -> Result<Value> {
    need(anchors.len() == 1000, "M4_AGE_ANCHOR_POPULATION")?;
    need(
        input.timing_policy.is_none()
            || input.timing_policy.as_deref() == Some("completion-observation-v1"),
        "M4_AGE_TIMING_POLICY",
    )?;
    let origin = Instant::now();
    need(
        deadline
            .checked_duration_since(origin)
            .is_some_and(|r| r <= Duration::from_secs(120) && r > CLEANUP + PUBLICATION),
        "M4_AGE_TOTAL_BUDGET",
    )?;
    let cleanup = deadline
        .checked_sub(PUBLICATION)
        .ok_or("M4_AGE_TOTAL_BUDGET")?;
    let work = cleanup.checked_sub(CLEANUP).ok_or("M4_AGE_TOTAL_BUDGET")?;
    private_dir(&input.run_directory)?;
    need(
        input.run_id.len() == 32
            && hex32(&input.application_genesis_hash_hex)
            && input.api_address.ip().is_loopback()
            && input.api_address.port() > 0
            && input.helper.starts_with(&input.run_directory)
            && input.engine_genesis == input.run_directory.join("engine-genesis.json"),
        "M4_AGE_PUBLIC_CONFIGURATION",
    )?;
    let mut pins = BTreeMap::new();
    let manifest_path = input.run_directory.join("manifest.json");
    let manifest = pinned(
        &manifest_path,
        &input.manifest_sha256,
        2 * 1024 * 1024,
        work,
    )?;
    let m: Value = serde_json::from_slice(&manifest).map_err(|_| "M4_AGE_MANIFEST_JSON")?;
    need(
        m["run_id"].as_str() == Some(&input.run_id),
        "M4_AGE_RUN_BINDING",
    )?;
    super::trust_inputs::verify(
        &m,
        &input.run_directory,
        "native_observer",
        &input.helper,
        &input.helper_sha256,
    )?;
    super::trust_inputs::verify(
        &m,
        &input.run_directory,
        "engine_genesis_file",
        &input.engine_genesis,
        &input.engine_genesis_sha256,
    )?;
    let generated_path = input.run_directory.join("generated-public.json");
    let generated_sha = m["immutable_files_sha256"]["generated-public.json"]
        .as_str()
        .ok_or("M4_AGE_GENERATED_ROLE")?;
    let generated = pinned(&generated_path, generated_sha, 2 * 1024 * 1024, work)?;
    let generated: Value =
        serde_json::from_slice(&generated).map_err(|_| "M4_AGE_GENERATED_JSON")?;
    need(
        generated["genesis_hash_hex"].as_str() == Some(input.application_genesis_hash_hex.as_str()),
        "M4_AGE_APPLICATION_GENESIS_BINDING",
    )?;
    pins.insert(
        generated_path.to_string_lossy().into_owned(),
        generated_sha.to_string(),
    );
    need(
        fs::metadata(&input.helper)
            .map_err(|_| "M4_AGE_HELPER_METADATA")?
            .mode()
            & 0o222
            == 0,
        "M4_AGE_HELPER_WRITABLE",
    )?;
    let genesis_raw = pinned(
        &input.engine_genesis,
        &input.engine_genesis_sha256,
        MAX_GENESIS,
        work,
    )?;
    let roster = genesis(&genesis_raw, &input.chain_id)?;
    pinned(&input.helper, &input.helper_sha256, 256 * 1024 * 1024, work)?;
    for (p, h) in [
        (&manifest_path, &input.manifest_sha256),
        (&input.engine_genesis, &input.engine_genesis_sha256),
        (&input.helper, &input.helper_sha256),
    ] {
        pins.insert(p.to_string_lossy().into_owned(), h.clone());
    }
    need(
        input.all_held_barrier_ns > 0
            && input.all_held_barrier_ns <= input.age_phase_started_ns
            && anchors
                .iter()
                .all(|a| a.stop_ns <= input.all_held_barrier_ns),
        "M4_AGE_ALL_HELD_BARRIER",
    )?;
    for a in anchors {
        need(
            a.config_path
                .starts_with(input.run_directory.join("wallet-configs")),
            "M4_AGE_CONFIG_PATH",
        )?;
        let config = pinned(&a.config_path, &a.config_sha256, 65536, work)?;
        let config: Value = serde_json::from_slice(&config).map_err(|_| "M4_AGE_CONFIG_JSON")?;
        need(
            config["native_observer"].as_str() == input.helper.to_str()
                && config["engine_genesis_file"].as_str() == input.engine_genesis.to_str()
                && config["expected_engine_sha256"].as_str()
                    == Some(input.engine_genesis_sha256.as_str())
                && config["expected_config_hash"].as_str() == m["config_hash_hex"].as_str(),
            "M4_AGE_CONFIG_CONTEXT",
        )?;
        pins.insert(
            a.config_path.to_string_lossy().into_owned(),
            a.config_sha256.clone(),
        );
    }
    private_dir(
        input
            .output_directory
            .parent()
            .ok_or("M4_AGE_OUTPUT_PARENT")?,
    )?;
    need(!input.output_directory.exists(), "M4_AGE_OUTPUT_REUSE")?;
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&input.output_directory)
        .map_err(|_| "M4_AGE_OUTPUT_CREATE")?;
    let export = input.output_directory.join("public-history");
    fs::DirBuilder::new()
        .mode(0o700)
        .create(&export)
        .map_err(|_| "M4_AGE_EXPORT_CREATE")?;
    let hint = page(input.api_address, 1, work)?;
    let head = hint.tip_height;
    let before = page(input.api_address, head, work)?;
    tip_equal(before.tip_height, head)?;
    let (before_b, _) = checkpoint_bytes(&before)?;
    let before_hash = reported_block_hash(&before_b)?;
    let mut total = 0u64;
    for height in 1..=head {
        let p = if height == 1 {
            page(input.api_address, 1, work)?
        } else {
            page(input.api_address, height, work)?
        };
        tip_equal(p.tip_height, head)?;
        let (b, c) = checkpoint_bytes(&p)?;
        total = total
            .checked_add((b.len() + c.len()) as u64)
            .ok_or("M4_AGE_TOTAL_COUNTER")?;
        need(total <= MAX_TOTAL, "M4_AGE_TOTAL_BOUND")?;
        if height == head {
            need(
                reported_block_hash(&b)? == before_hash,
                "M4_AGE_BRACKET_HEAD_CHANGED",
            )?
        }
        publish(&export.join(format!("block-{height}.json")), &b, work)?;
        publish(&export.join(format!("commit-{height}.json")), &c, work)?;
    }
    File::open(&export)
        .and_then(|f| f.sync_all())
        .map_err(|_| "M4_AGE_EXPORT_SYNC")?;
    let stdout = observer(
        input,
        &export,
        head,
        &input.output_directory,
        total,
        work,
        cleanup,
    )?;
    let mut output = new_file(&input.output_directory.join("observer-exit.json"))?;
    output
        .write_all(b"{\"exit_code\":0,\"resources_closed\":true}\n")
        .map_err(|_| "M4_AGE_EXIT_RECEIPT")?;
    output.sync_all().map_err(|_| "M4_AGE_EXIT_RECEIPT")?;
    let stdout_sha = file_digest(&stdout, MAX_TOTAL, work)?;
    pins.insert(stdout.to_string_lossy().into_owned(), stdout_sha);
    let reader = File::open(&stdout).map_err(|_| "M4_AGE_NATIVE_OUTPUT")?;
    let rows = parse_stream(reader, input, &roster, head, &export, &mut pins, work)?;
    let (max_suffix, max_entries, selected) = if input.timing_policy.is_some() {
        qualify_observed(anchors, &rows, &input.application_genesis_hash_hex, true)?
    } else {
        qualify(anchors, &rows, &input.application_genesis_hash_hex)?
    };
    let after = page(input.api_address, head, work)?;
    let (after_b, _) = checkpoint_bytes(&after)?;
    tip_equal(after.tip_height, head)?;
    need(
        reported_block_hash(&after_b)? == before_hash
            && rows.last().ok_or("M4_AGE_HEAD_MISSING")?.hash == before_hash,
        "M4_AGE_CURRENT_TIP_BRACKET",
    )?;
    private_dir(&export)?;
    need(
        fs::read_dir(&export)
            .map_err(|_| "M4_AGE_EXPORT_ROSTER")?
            .count()
            == 2 * head as usize,
        "M4_AGE_EXPORT_ROSTER",
    )?;
    for (path, h) in &pins {
        let limit = if path.ends_with("observer.stdout") {
            MAX_TOTAL as usize
        } else if path == input.helper.to_str().ok_or("M4_AGE_HELPER_PATH")? {
            256 * 1024 * 1024
        } else if path == input.engine_genesis.to_str().ok_or("M4_AGE_GENESIS_PATH")? {
            MAX_GENESIS
        } else if path.contains("/block-") {
            MAX_BLOCK
        } else if path.contains("/commit-") {
            MAX_COMMIT
        } else {
            8 * 1024 * 1024
        };
        need(
            file_digest(Path::new(path), limit as u64, work)? == *h,
            "M4_AGE_INPUT_CHANGED",
        )?;
    }
    need(
        fs::metadata(&input.helper)
            .map_err(|_| "M4_AGE_HELPER_METADATA")?
            .mode()
            & 0o222
            == 0,
        "M4_AGE_HELPER_WRITABLE",
    )?;
    // Re-observe the semantic head only AFTER every immutable input/export pin
    // is revalidated. The unsigned observation brackets the authenticated FULL
    // head at this moment; it cannot promise that the native head stays fixed
    // after return. This uses the same original work deadline and reserves.
    let final_observation_started_ns = origin.elapsed().as_nanos().to_string();
    current_tip_bracket(input.api_address, head, &before_hash, work)?;
    let final_observation_completed_ns = origin.elapsed().as_nanos().to_string();
    let evidence = json!({"schema":"cec-llwr-m4-age-only-public-evidence-v1","status":"PASS_NATIVE_ANCESTRY_AGE_ONLY","timing_policy":input.timing_policy,"target_status":if max_suffix<=655 && max_entries<=4 {"PASS"}else{"FAIL"},"target_max_suffix_checkpoints":655,"target_max_all_raw_suffix_entries":4,"hard_max_authenticated_height":MAX_HEIGHT,"run_id":input.run_id,"manifest_sha256":input.manifest_sha256,"authenticated_height":head,"authenticated_block_hash_hex":rows.last().ok_or("M4_AGE_HEAD_MISSING")?.hash,"anchor_population":1000,"all_held_barrier_ns":input.all_held_barrier_ns,"age_phase_started_ns":input.age_phase_started_ns,"max_suffix_checkpoints":max_suffix,"max_all_raw_suffix_entries":max_entries,"current_tip_bracket_equal":true,"final_tip_observation":{"scope":"POST_INPUT_AND_EXPORT_PIN_REVALIDATION_UNSIGNED_SEMANTIC_HEAD_MATCHES_AUTHENTICATED_FULL_HEAD","started_elapsed_ns":final_observation_started_ns,"completed_elapsed_ns":final_observation_completed_ns,"head_may_advance_after_return":true},"input_pins":pins,"public_export_bytes":total,"anchors":selected,"helper_mode":"FULL_FROM_GENESIS_NATIVE_FRAMES_V2","helper_exit_code":0,"helper_reaped":true,"before_after_equal":true,"application_validation":"NOT_PERFORMED_NATIVE_AGE_ONLY","elapsed_ns":origin.elapsed().as_nanos().to_string()});
    publish(
        &input.output_directory.join("age-evidence.json"),
        &serde_json::to_vec_pretty(&evidence).map_err(|_| "M4_AGE_EVIDENCE_JSON")?,
        deadline,
    )?;
    File::open(&input.output_directory)
        .and_then(|f| f.sync_all())
        .map_err(|_| "M4_AGE_EVIDENCE_SYNC")?;
    check_deadline(deadline)?;
    Ok(evidence)
}

#[cfg(test)]
mod tests {
    use super::*;
    fn node_checkpoint(height: u64, block: &[u8], commit: &[u8]) -> Value {
        // Exact cec-node::checkpoint public field contract. Replay values here
        // are synthetic and grant no CEC acceptance; signed block/commit bytes
        // are authenticated independently by the FULL native fixture helper.
        json!({"height":height,"block_json_b64":cec_api::encode(block),"commit_json_b64":cec_api::encode(commit),
            "replay":{"state_hash_hex":"00".repeat(32),"root_hex":"00".repeat(32),"tree_size":0,"engine_block_hash_hex":reported_block_hash(block).unwrap()}})
    }
    fn node_page() -> Value {
        let block = serde_json::to_vec(&json!({"block_id":{"hash":"11".repeat(32)}})).unwrap();
        json!({"checkpoints":[node_checkpoint(2,&block,b"{}")],"next_height":3,"tip_height":2})
    }
    fn real_http_page(value: Value) -> Result<Page> {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let address = listener.local_addr().unwrap();
        listener.set_nonblocking(true).unwrap();
        let deadline = Instant::now() + Duration::from_secs(3);
        let server = thread::spawn(move || {
            let (mut stream, _) = loop {
                assert!(Instant::now() < deadline, "M4_AGE_TEST_SERVER_DEADLINE");
                match listener.accept() {
                    Ok(v) => break v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => panic!("M4_AGE_TEST_SERVER_ACCEPT"),
                }
            };
            let remaining = deadline.saturating_duration_since(Instant::now());
            stream.set_read_timeout(Some(remaining)).unwrap();
            stream.set_write_timeout(Some(remaining)).unwrap();
            let mut reader = BufReader::new(&mut stream);
            let mut length = None;
            let mut headers = 0usize;
            loop {
                let mut line = String::new();
                assert!(reader.read_line(&mut line).unwrap() > 0);
                headers += line.len();
                assert!(headers <= 8192, "M4_AGE_TEST_HEADERS");
                if line == "\r\n" {
                    break;
                }
                if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                    length = v.trim().parse::<usize>().ok();
                }
            }
            let mut body = vec![0; length.filter(|n| *n <= 4096).unwrap()];
            reader.read_exact(&mut body).unwrap();
            assert!(matches!(
                serde_json::from_slice::<Request>(&body).unwrap(),
                Request::StreamCheckpoints {
                    from_height: 2,
                    limit: 1
                }
            ));
            drop(reader);
            let bytes = serde_json::to_vec(&cec_api::Response::success(value)).unwrap();
            let header = format!(
                "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                bytes.len()
            );
            stream.write_all(header.as_bytes()).unwrap();
            stream.write_all(&bytes).unwrap();
        });
        let result = page(address, 2, deadline);
        server.join().unwrap();
        result
    }
    #[test]
    fn public_page_real_http_accepts_exact_node_replay_contract_without_trusting_metadata() {
        let mut value = node_page();
        // A validly shaped API hash is not native authority: retain the actual
        // signed block bytes for independent verification instead of this hint.
        value["checkpoints"][0]["replay"]["engine_block_hash_hex"] = json!("22".repeat(32));
        let page = real_http_page(value).unwrap();
        assert_eq!(page.tip_height, 2);
        let (block, commit) = checkpoint_bytes(&page).unwrap();
        assert_eq!(reported_block_hash(&block).unwrap(), "11".repeat(32));
        assert_eq!(commit, b"{}");
    }
    #[test]
    fn public_page_real_http_refuses_unknown_fields_at_every_contract_level() {
        for pointer in ["", "/checkpoints/0", "/checkpoints/0/replay"] {
            let mut value = node_page();
            value
                .pointer_mut(pointer)
                .unwrap()
                .as_object_mut()
                .unwrap()
                .insert("unknown".into(), json!(true));
            assert_eq!(real_http_page(value).map(|_| ()), Err("M4_AGE_PUBLIC_PAGE"));
        }
    }
    #[test]
    fn public_page_real_http_refuses_missing_or_malformed_replay_metadata() {
        let mut cases = Vec::new();
        let mut missing = node_page();
        missing["checkpoints"][0]
            .as_object_mut()
            .unwrap()
            .remove("replay");
        cases.push(missing);
        for field in [
            "state_hash_hex",
            "root_hex",
            "tree_size",
            "engine_block_hash_hex",
        ] {
            let mut missing = node_page();
            missing["checkpoints"][0]["replay"]
                .as_object_mut()
                .unwrap()
                .remove(field);
            cases.push(missing);
        }
        for (field, malformed) in [
            ("state_hash_hex", json!("00")),
            ("root_hex", json!("gg".repeat(32))),
            ("engine_block_hash_hex", json!("AA".repeat(32))),
            ("tree_size", json!(-1)),
            ("tree_size", json!("0")),
        ] {
            let mut value = node_page();
            value["checkpoints"][0]["replay"][field] = malformed;
            cases.push(value);
        }
        let mut null = node_page();
        null["checkpoints"][0]["replay"] = Value::Null;
        cases.push(null);
        for value in cases {
            assert_eq!(real_http_page(value).map(|_| ()), Err("M4_AGE_PUBLIC_PAGE"));
        }
    }
    #[test]
    fn public_page_real_http_preserves_checkpoint_count_height_and_tip_bounds() {
        let mut cases = Vec::new();
        for (pointer, malformed) in [
            ("/checkpoints/0/height", json!(3)),
            ("/next_height", json!(2)),
            ("/tip_height", json!(MAX_HEIGHT + 1)),
            ("/tip_height", json!(1)),
            ("/checkpoints", json!([])),
        ] {
            let mut value = node_page();
            *value.pointer_mut(pointer).unwrap() = malformed;
            cases.push(value);
        }
        let mut duplicated = node_page();
        let checkpoint = duplicated["checkpoints"][0].clone();
        duplicated["checkpoints"]
            .as_array_mut()
            .unwrap()
            .push(checkpoint);
        cases.push(duplicated);
        for value in cases {
            assert_eq!(
                real_http_page(value).map(|_| ()),
                Err("M4_AGE_PUBLIC_PAGE_SHAPE")
            );
        }
    }
    fn anchors(height: u64, hash: &str) -> Vec<ClosedAnchor> {
        (1..=1000)
            .map(|index| ClosedAnchor {
                index,
                slot_index: index,
                config_path: PathBuf::from(format!("/fresh-public/config-{index}.json")),
                config_sha256: "10".repeat(32),
                snapshot_ns: 10,
                stop_ns: 11,
                height,
                block_hash_hex: hash.into(),
                genesis_hash_hex: "20".repeat(32),
                public_record_hash_hex: "30".repeat(32),
            })
            .collect()
    }
    fn history() -> Vec<Row> {
        (1..=867)
            .map(|h| Row {
                hash: format!("{h:064x}"),
                entries: if h == 867 { 4 } else { 0 },
            })
            .collect()
    }

    #[test]
    fn smaller_retired_populations_never_qualify_the_current1000_scope() {
        let rows = history();
        let all = anchors(212, &rows[211].hash);
        for count in [0, 99, 100, 999] {
            assert_eq!(
                qualify_observed(&all[..count], &rows, &"20".repeat(32), true).unwrap_err(),
                "M4_AGE_ANCHOR_POPULATION"
            );
        }
    }
    #[test]
    fn all1000_exact_655_checkpoints_and_four_raw_entries_pass_shape() {
        let rows = history();
        let a = anchors(212, &rows[211].hash);
        let (s, e, _) = qualify(&a, &rows, &"20".repeat(32)).unwrap();
        assert_eq!((s, e), (655, 4));
    }
    #[test]
    fn observational_age_preserves_ancestry_but_records_dense_and_aged_target_misses() {
        // Shape coverage only: signed FULL fixture is separately qualified.
        let mut rows = history();
        rows[866].entries = 314;
        let a = anchors(813, &rows[812].hash);
        assert_eq!(
            qualify(&a, &rows, &"20".repeat(32)).unwrap_err(),
            "M4_AGE_ENVELOPE_REFUSED"
        );
        let (suffix, raw, _) = qualify_observed(&a, &rows, &"20".repeat(32), true).unwrap();
        assert_eq!((suffix, raw), (54, 314));
        let a = anchors(211, &rows[210].hash);
        assert_eq!(
            qualify_observed(&a, &rows, &"20".repeat(32), true)
                .unwrap()
                .0,
            656
        );
        let mut wrong = a;
        wrong[0].block_hash_hex = "ff".repeat(32);
        assert_eq!(
            qualify_observed(&wrong, &rows, &"20".repeat(32), true).unwrap_err(),
            "M4_AGE_ANCHOR_HASH"
        );
    }
    #[test]
    fn missing_duplicate_foreign_wrong_hash_and_overbound_refuse() {
        let rows = history();
        let a = anchors(212, &rows[211].hash);
        assert!(qualify(&a[..999], &rows, &"20".repeat(32)).is_err());
        let mut bad = a.clone();
        bad[999] = bad[0].clone();
        assert!(qualify(&bad, &rows, &"20".repeat(32)).is_err());
        let mut bad = a.clone();
        bad[0].genesis_hash_hex = "99".repeat(32);
        assert!(qualify(&bad, &rows, &"20".repeat(32)).is_err());
        let mut bad = a.clone();
        bad[0].block_hash_hex = "99".repeat(32);
        assert!(qualify(&bad, &rows, &"20".repeat(32)).is_err());
        let mut bad = a.clone();
        bad[0].height = 211;
        bad[0].block_hash_hex = rows[210].hash.clone();
        assert!(qualify(&bad, &rows, &"20".repeat(32)).is_err());
        let mut changed = history();
        changed[866].entries = 5;
        assert!(qualify(&a, &changed, &"20".repeat(32)).is_err());
    }
    fn framed(kind: u8, value: &Value, entries: &[&[u8]]) -> Vec<u8> {
        let metadata = serde_json::to_vec(value).unwrap();
        let mut payload = Vec::new();
        if kind == 2 {
            payload.extend_from_slice(&(metadata.len() as u32).to_be_bytes());
        }
        payload.extend_from_slice(&metadata);
        if kind == 2 {
            payload.extend_from_slice(&(entries.len() as u32).to_be_bytes());
            for entry in entries {
                payload.extend_from_slice(&(entry.len() as u32).to_be_bytes());
                payload.extend_from_slice(entry);
            }
        }
        let mut raw = b"CECOBS2\0".to_vec();
        raw.extend_from_slice(&[kind, 0, 0, 0]);
        raw.extend_from_slice(&(payload.len() as u32).to_be_bytes());
        raw.extend(payload);
        raw
    }
    #[test]
    fn native_stream_schema_duplicate_field_and_trailing_output_refuse() {
        let valid = r#"{"schema":"cec-native-observer-complete-v2","verified_height":2}"#;
        assert!(serde_json::from_str::<Frame>(valid).is_ok());
        for bad in [
            r#"{"schema":"cec-native-observer-complete-v1","verified_height":2}"#,
            r#"{"schema":"cec-native-observer-complete-v2","verified_height":2,"verified_height":3}"#,
            r#"{"schema":"cec-native-observer-complete-v2","verified_height":2,"extra":true}"#,
        ] {
            assert!(serde_json::from_str::<Frame>(bad).is_err());
        }
        let trailing = valid.to_string() + "\nfalse";
        let mut stream = serde_json::Deserializer::from_str(&trailing).into_iter::<Frame>();
        assert!(stream.next().unwrap().is_ok());
        assert!(stream.next().unwrap().is_err());
    }
    #[test]
    fn final_tip_bracket_real_http_refuses_advance_regression_and_changed_hash() {
        // Only the actual public transport/bracket boundary is exercised here;
        // synthetic page DATA does not claim native signature authentication.
        use std::io::{BufRead, BufReader};
        let wanted = "11".repeat(32);
        for (tip, hash, expected) in [
            (2, wanted.clone(), Ok(())),
            (3, wanted.clone(), Err("M4_AGE_TIP_ADVANCED")),
            (1, wanted.clone(), Err("M4_AGE_TIP_REGRESSED")),
            (2, "22".repeat(32), Err("M4_AGE_CURRENT_TIP_BRACKET")),
        ] {
            let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            let address = listener.local_addr().unwrap();
            listener.set_nonblocking(true).unwrap();
            let deadline = Instant::now() + Duration::from_secs(3);
            let server = thread::spawn(move || {
                let (mut stream, _) = loop {
                    assert!(Instant::now() < deadline, "M4_AGE_TEST_SERVER_DEADLINE");
                    match listener.accept() {
                        Ok(v) => break v,
                        Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                            thread::sleep(Duration::from_millis(1));
                        }
                        Err(_) => panic!("M4_AGE_TEST_SERVER_ACCEPT"),
                    }
                };
                stream
                    .set_read_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                stream
                    .set_write_timeout(Some(Duration::from_secs(3)))
                    .unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut length = None;
                loop {
                    let mut line = String::new();
                    assert!(reader.read_line(&mut line).unwrap() > 0);
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse::<usize>().ok();
                    }
                }
                let mut body = vec![0; length.filter(|n| *n <= 4096).unwrap()];
                reader.read_exact(&mut body).unwrap();
                assert!(matches!(
                    serde_json::from_slice::<Request>(&body).unwrap(),
                    Request::StreamCheckpoints {
                        from_height: 2,
                        limit: 1
                    }
                ));
                drop(reader);
                let block = serde_json::to_vec(&json!({"block_id":{"hash":hash}})).unwrap();
                let response = cec_api::Response::success(json!({
                    "checkpoints":[node_checkpoint(2,&block,b"{}")],
                    "next_height":3,"tip_height":tip
                }));
                let bytes = serde_json::to_vec(&response).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&bytes).unwrap();
            });
            let actual = current_tip_bracket(address, 2, &wanted, deadline);
            server.join().unwrap();
            // A regression below requested height is rejected as page shape;
            // tip_equal independently retains the fixed regression class.
            if tip == 1 {
                assert_eq!(actual, Err("M4_AGE_PUBLIC_PAGE_SHAPE"));
            } else {
                assert_eq!(actual, expected);
            }
        }
        assert_eq!(tip_equal(1, 2), Err("M4_AGE_TIP_REGRESSED"));
    }
    #[test]
    fn actual_owned_child_deadline_closes_same_child_without_rearm() {
        let origin = Instant::now();
        let work_deadline = origin + Duration::from_millis(80);
        let deadline = origin + Duration::from_millis(220);
        let child = Command::new("/bin/sleep")
            .arg("30")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .process_group(0)
            .spawn()
            .unwrap();
        let mut owned = OwnedChild {
            child,
            terminal: false,
            deadline,
        };
        let original_pid = owned.child.id();
        while Instant::now() < work_deadline {
            assert!(owned.child.try_wait().unwrap().is_none());
            thread::sleep(Duration::from_millis(2));
        }
        assert_eq!(
            check_deadline(work_deadline),
            Err("M4_AGE_ABSOLUTE_DEADLINE")
        );
        owned.close().unwrap();
        assert!(owned.terminal);
        assert_eq!(owned.child.id(), original_pid);
        assert!(Instant::now() < deadline);
        assert_eq!(owned.deadline, deadline);
        use std::os::unix::process::ExitStatusExt;
        assert_eq!(
            owned.child.try_wait().unwrap().unwrap().signal(),
            Some(libc::SIGKILL)
        );
    }
    #[test]
    fn parser_shape_requires_exact_export_pins_entries_completion_and_eof() {
        // Synthetic parser DATA only; genuine signed authentication belongs to
        // the FULL helper component selector below, never these made-up bytes.
        let root = std::env::temp_dir().join(format!("cec-m4-age-parser-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let deadline = Instant::now() + Duration::from_secs(10);
        let block = br#"{"block":{"data":{"txs":["AQID"]}}}"#;
        let commit = b"{}";
        publish(&root.join("block-1.json"), block, deadline).unwrap();
        publish(&root.join("commit-1.json"), commit, deadline).unwrap();
        let input = Inputs {
            timing_policy: None,
            run_directory: root.clone(),
            run_id: "10".repeat(16),
            manifest_sha256: "20".repeat(32),
            helper: root.join("helper"),
            helper_sha256: "30".repeat(32),
            engine_genesis: root.join("genesis"),
            engine_genesis_sha256: "40".repeat(32),
            chain_id: "synthetic-parser".into(),
            api_address: "127.0.0.1:1".parse().unwrap(),
            output_directory: root.clone(),
            application_genesis_hash_hex: "50".repeat(32),
            all_held_barrier_ns: 12,
            age_phase_started_ns: 13,
        };
        let expected = Genesis {
            keys: vec!["60".repeat(32)],
            power: 10,
        };
        let prefix = |height: u64| json!({"schema":"cec-native-prefix-v1","height":height,"genesis_sha256":input.engine_genesis_sha256,"chain_id":input.chain_id,"validators_hash_hex":"a0".repeat(32),"consensus_hash_hex":"a1".repeat(32),"block_version":1,"app_version":0,"block_hash_hex":if height==0 {String::new()}else{"70".repeat(32)},"part_set_total":if height==0 {0}else{1},"part_set_hash_hex":if height==0 {String::new()}else{"a2".repeat(32)},"time_seconds":1,"time_nanos":0,"results_hash_hex":"b0".repeat(32)});
        let start = json!({"schema":"cec-native-observer-start-v2","genesis_sha256":input.engine_genesis_sha256,"chain_id":input.chain_id,"engine_public_keys_hex":expected.keys,"equal_power":10,"end_height":1,"prefix":prefix(0),"genesis_bytes":10});
        let frame = json!({"schema":"cec-native-observer-block-v2","height":1,"block_hash_hex":"70".repeat(32),"header_app_hash_hex":"80".repeat(32),"block_file_sha256":digest(block),"commit_file_sha256":digest(commit),"native_data_hash_hex":"90".repeat(32),"native_validators_hash_hex":"a0".repeat(32),"native_post_results_hash_hex":"b0".repeat(32),"prefix":prefix(1),"block_bytes":block.len(),"commit_bytes":commit.len(),"commits_verified":1});
        let complete = json!({"schema":"cec-native-observer-complete-v2","verified_height":1});
        let stream = [
            framed(1, &start, &[]),
            framed(2, &frame, &[&[1, 2, 3]]),
            framed(3, &complete, &[]),
        ]
        .concat();
        let rows = parse_stream(
            stream.as_slice(),
            &input,
            &expected,
            1,
            &root,
            &mut BTreeMap::new(),
            deadline,
        )
        .unwrap();
        assert_eq!(rows[0].entries, 1);
        let mut wrong_commit = frame.clone();
        wrong_commit["commit_file_sha256"] = "ff".repeat(32).into();
        let mut wrong_start = start.clone();
        wrong_start["chain_id"] = "foreign-chain".into();
        for bad in [
            [framed(1, &start, &[]), framed(2, &frame, &[&[1, 2, 3]])].concat(),
            [stream.clone(), framed(3, &complete, &[])].concat(),
            [
                framed(1, &start, &[]),
                framed(2, &frame, &[&[1, 2, 4]]),
                framed(3, &complete, &[]),
            ]
            .concat(),
            [
                framed(1, &start, &[]),
                framed(2, &wrong_commit, &[&[1, 2, 3]]),
                framed(3, &complete, &[]),
            ]
            .concat(),
            [
                framed(1, &wrong_start, &[]),
                framed(2, &frame, &[&[1, 2, 3]]),
                framed(3, &complete, &[]),
            ]
            .concat(),
        ] {
            assert!(
                parse_stream(
                    bad.as_slice(),
                    &input,
                    &expected,
                    1,
                    &root,
                    &mut BTreeMap::new(),
                    deadline
                )
                .is_err()
            );
        }
        assert_eq!(tip_equal(3, 2), Err("M4_AGE_TIP_ADVANCED"));
        assert_eq!(tip_equal(1, 2), Err("M4_AGE_TIP_REGRESSED"));
        fs::remove_file(root.join("block-1.json")).unwrap();
        fs::remove_file(root.join("commit-1.json")).unwrap();
        fs::remove_dir(root).unwrap();
    }
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    struct SignedFixturePlan {
        schema: String,
        inputs: Inputs,
        anchors: Vec<ClosedAnchor>,
        public_history: PathBuf,
        public_files: BTreeMap<String, String>,
        source_files: BTreeMap<PathBuf, String>,
        test_image_sha256: String,
        height: u64,
        tamper_commit: bool,
        #[serde(default)]
        expected_refusal: Option<String>,
    }
    struct PublicFixtureServer {
        stop: std::sync::Arc<std::sync::atomic::AtomicBool>,
        thread: Option<std::thread::JoinHandle<()>>,
        address: SocketAddr,
    }
    impl Drop for PublicFixtureServer {
        fn drop(&mut self) {
            self.stop.store(true, std::sync::atomic::Ordering::Release);
            if let Some(t) = self.thread.take() {
                t.join().unwrap();
            }
        }
    }
    fn corrupt_commit_signatures(raw: &[u8]) -> Vec<u8> {
        let mut value: Value =
            serde_json::from_slice(raw).expect("M4_AGE_FIXTURE_VALID_COMMIT_JSON");
        let doc = if value.get("result").is_some() {
            value.get_mut("result").unwrap()
        } else {
            &mut value
        };
        let signatures = doc["signed_header"]["commit"]["signatures"]
            .as_array_mut()
            .expect("M4_AGE_FIXTURE_VALID_COMMIT_SHAPE");
        let mut changed = 0;
        for signature in signatures {
            if signature["signature"].is_null() {
                continue;
            }
            let mut bytes = cec_api::decode(
                signature["signature"]
                    .as_str()
                    .expect("M4_AGE_FIXTURE_SIGNATURE_ENCODING"),
                64,
            )
            .expect("M4_AGE_FIXTURE_SIGNATURE_ENCODING");
            assert_eq!(bytes.len(), 64, "M4_AGE_FIXTURE_ED25519_SIGNATURE_SHAPE");
            bytes[0] ^= 1;
            signature["signature"] = Value::String(cec_api::encode(&bytes));
            changed += 1;
        }
        assert!(changed > 0, "M4_AGE_FIXTURE_REAL_SIGNATURES_REQUIRED");
        // Header/commit dimensions and all64-byte signature slots are retained;
        // the real FULL helper must reject cryptographically invalid signatures.
        serde_json::to_vec(&value).unwrap()
    }
    fn public_fixture_server(
        history: PathBuf,
        height: u64,
        tamper: bool,
        deadline: Instant,
    ) -> PublicFixtureServer {
        use std::io::{BufRead, BufReader};
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        listener.set_nonblocking(true).unwrap();
        let address = listener.local_addr().unwrap();
        let stop = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
        let cancel = stop.clone();
        let task = thread::spawn(move || {
            while !cancel.load(std::sync::atomic::Ordering::Acquire) && Instant::now() < deadline {
                let (mut stream, _) = match listener.accept() {
                    Ok(v) => v,
                    Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                        continue;
                    }
                    Err(_) => break,
                };
                let remaining = deadline
                    .saturating_duration_since(Instant::now())
                    .min(Duration::from_secs(3));
                if remaining.is_zero() {
                    break;
                }
                stream.set_read_timeout(Some(remaining)).unwrap();
                stream.set_write_timeout(Some(remaining)).unwrap();
                let mut reader = BufReader::new(&mut stream);
                let mut length = None;
                let mut total = 0usize;
                loop {
                    let mut line = String::new();
                    if reader.read_line(&mut line).unwrap_or(0) == 0 {
                        break;
                    }
                    total += line.len();
                    assert!(total <= 8192, "M4_AGE_FIXTURE_HEADERS");
                    if line == "\r\n" {
                        break;
                    }
                    if let Some(v) = line.to_ascii_lowercase().strip_prefix("content-length:") {
                        length = v.trim().parse::<usize>().ok();
                    }
                }
                let len = length.filter(|n| *n <= 4096).expect("M4_AGE_FIXTURE_BODY");
                let mut body = vec![0; len];
                reader.read_exact(&mut body).unwrap();
                drop(reader);
                let request: Request = serde_json::from_slice(&body).unwrap();
                let Request::StreamCheckpoints {
                    from_height,
                    limit: 1,
                } = request
                else {
                    panic!("M4_AGE_FIXTURE_PUBLIC_ONLY")
                };
                assert!((1..=height).contains(&from_height));
                let block = file_bytes(
                    &history.join(format!("block-{from_height}.json")),
                    MAX_BLOCK,
                    true,
                    deadline,
                )
                .unwrap();
                let mut commit = file_bytes(
                    &history.join(format!("commit-{from_height}.json")),
                    MAX_COMMIT,
                    true,
                    deadline,
                )
                .unwrap();
                if tamper && from_height == height {
                    commit = corrupt_commit_signatures(&commit);
                }
                let value = cec_api::Response::success(
                    json!({"checkpoints":[node_checkpoint(from_height,&block,&commit)],"next_height":from_height+1,"tip_height":height}),
                );
                let bytes = serde_json::to_vec(&value).unwrap();
                let header = format!(
                    "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nConnection: close\r\nContent-Length: {}\r\n\r\n",
                    bytes.len()
                );
                stream.write_all(header.as_bytes()).unwrap();
                stream.write_all(&bytes).unwrap();
            }
        });
        PublicFixtureServer {
            stop,
            thread: Some(task),
            address,
        }
    }
    #[test]
    #[ignore = "genuine public FULL native helper + fresh serial loopback; exact source/image/public fixture plan required; no wallet or native initialization"]
    fn genuine_signed_public_age_fixture_and_invalid_commit_refusal() {
        let origin = Instant::now();
        let deadline = origin + Duration::from_secs(120);
        let path = PathBuf::from(
            std::env::var_os("CEC_LLWR_M4_AGE_FIXTURE_PLAN").expect("M4_AGE_FIXTURE_PLAN_REQUIRED"),
        );
        let plan: SignedFixturePlan =
            serde_json::from_slice(&file_bytes(&path, 4 * 1024 * 1024, true, deadline).unwrap())
                .unwrap();
        assert!(
            plan.schema == "cec-llwr-m4-age-only-signed-component-v1"
                && (1..=MAX_HEIGHT).contains(&plan.height)
                && plan.public_files.len() == 2 * plan.height as usize
                && plan.source_files.len() >= 2,
            "M4_AGE_FIXTURE_SCOPE"
        );
        assert_eq!(
            file_digest(
                &std::env::current_exe().unwrap(),
                1024 * 1024 * 1024,
                deadline
            )
            .unwrap(),
            plan.test_image_sha256
        );
        for (p, h) in &plan.source_files {
            assert_eq!(
                digest(&file_bytes(p, 16 * 1024 * 1024, false, deadline).unwrap()),
                *h
            )
        }
        private_dir(&plan.public_history).unwrap();
        for height in 1..=plan.height {
            for kind in ["block", "commit"] {
                let name = format!("{kind}-{height}.json");
                let expected = plan
                    .public_files
                    .get(&name)
                    .expect("M4_AGE_FIXTURE_FILE_PIN");
                assert_eq!(
                    file_digest(&plan.public_history.join(name), MAX_BLOCK as u64, deadline)
                        .unwrap(),
                    *expected
                )
            }
        }
        let server = public_fixture_server(
            plan.public_history.clone(),
            plan.height,
            plan.tamper_commit,
            deadline,
        );
        let mut input = plan.inputs.clone();
        input.api_address = server.address;
        let result = verify(&input, &plan.anchors, deadline);
        drop(server);
        if let Some(expected) = &plan.expected_refusal {
            assert!(
                expected == "M4_AGE_ENVELOPE_REFUSED"
                    && plan.inputs.timing_policy.is_none()
                    && !plan.tamper_commit,
                "M4_AGE_FIXTURE_EXPECTED_REFUSAL_SCOPE"
            );
            assert_eq!(result.unwrap_err(), expected.as_str());
        } else if plan.tamper_commit {
            assert_eq!(result.unwrap_err(), "M4_AGE_NATIVE_INVALID_OR_EXIT");
        } else {
            let evidence = result.unwrap();
            assert_eq!(evidence["anchor_population"], 1000);
            assert_eq!(evidence["authenticated_height"], plan.height);
            assert_eq!(
                evidence["target_status"],
                if evidence["max_suffix_checkpoints"].as_u64().unwrap() <= 655
                    && evidence["max_all_raw_suffix_entries"].as_u64().unwrap() <= 4
                {
                    "PASS"
                } else {
                    "FAIL"
                }
            );
        }
        for (p, h) in &plan.source_files {
            assert_eq!(
                digest(&file_bytes(p, 16 * 1024 * 1024, false, deadline).unwrap()),
                *h
            )
        }
        // These records are synthetic public fixture bindings, not actual
        // stopped native wallets. No key/private wallet state is read or cloned.
        println!(
            "PASS_GENUINE_SIGNED_PUBLIC_AGE_COMPONENT_NO_NATIVE_INITIALIZATION_SYNTHETIC_ANCHORS"
        );
    }
}
