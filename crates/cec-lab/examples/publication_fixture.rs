//! Test-only genuine publication availability before any PC exists.
//! No network launch, receipt assembly, checkpoint import or policy override.
use cec_abci::{cli::ProfileFiles, genesis::ApplicationGenesis};
use cec_core::{
    Id,
    certificate::{Certificate, Vote},
    wire::{Phase, Reader},
};
use cec_crypto::VerifiedPayment;
use cec_store::{ArtifactKind, DurableWriter, VoteOutcome, WriterConfig};
use cec_wallet::{PaymentRequest, Wallet};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};
#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("reviewed only on Linux x86_64");
const NO_FOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;
type Result<T> = std::result::Result<T, &'static str>;
type Image = BTreeMap<(u8, Vec<u8>), Vec<u8>>;
const MAX_GUARD: usize = 64 * 1024 * 1024;
const MAX_ARTIFACT: usize = 64 * 1024;
const CANDIDATE: &str = "401978c9eae149cd52ac4d6b41235198ae1a0844691798ba45f4d2a4158ee961";
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    run: PathBuf,
    run_id: String,
    manifest_sha256: String,
    action: String,
    output: PathBuf,
    artifact_directory: PathBuf,
    sender: Option<String>,
    recipient: Option<String>,
    amount: Option<u64>,
    expected_pre_state_sha256: Option<String>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreState {
    schema: String,
    run_id: String,
    manifest_sha256: String,
    config_hash_hex: String,
    tx_id_hex: String,
    payment_sha256: String,
    rc_sha256: String,
    members: Vec<PreMember>,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct PreMember {
    operator: String,
    signer_index: u32,
    cec_public_key_hex: String,
    transport_peer_id: String,
    reserve_count: u64,
    reserve_history: BTreeMap<String, String>,
    reserve_vote_hex: Option<String>,
    publish_vote_hex: Option<String>,
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok { Ok(()) } else { Err(code) }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn id(raw: &str) -> Result<Id> {
    cec_lab::id(raw).map_err(|_| "ID_ENCODING")
}
fn open_path(path: &Path, directory: bool) -> Result<File> {
    require(
        path.is_absolute() && path.as_os_str().len() <= 4096,
        "ABSOLUTE_BOUNDED_PATH",
    )?;
    let parts = path
        .strip_prefix("/")
        .map_err(|_| "PATH_ROOT")?
        .components()
        .collect::<Vec<_>>();
    require(
        !parts.is_empty() && parts.len() <= 64,
        "PATH_COMPONENT_BOUND",
    )?;
    let mut parent = File::open("/").map_err(|_| "ROOT_OPEN")?;
    for (index, part) in parts.iter().enumerate() {
        let Component::Normal(name) = part else {
            return Err("PATH_COMPONENT");
        };
        let needs_directory = directory || index + 1 < parts.len();
        // The only followed symlink is the kernel-owned descriptor reference.
        // Its File remains alive through this open; each caller component is
        // opened separately with O_NOFOLLOW and checked on the returned fd.
        let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd())).join(name);
        let opened = OpenOptions::new()
            .read(true)
            .custom_flags(NO_FOLLOW | NONBLOCK | if needs_directory { DIRECTORY } else { 0 })
            .open(anchored)
            .map_err(|_| "NO_FOLLOW_OPEN")?;
        let meta = opened.metadata().map_err(|_| "OPENED_METADATA")?;
        require(
            if needs_directory {
                meta.is_dir()
            } else {
                meta.is_file() && meta.nlink() == 1
            },
            "OPENED_FILE_TYPE",
        )?;
        parent = opened;
    }
    Ok(parent)
}
fn read(path: &Path, max: usize) -> Result<Vec<u8>> {
    let meta = fs::symlink_metadata(path).map_err(|_| "INPUT_METADATA")?;
    require(
        path.canonicalize().map_err(|_| "INPUT_CANONICAL")? == path
            && meta.is_file()
            && !meta.file_type().is_symlink()
            && meta.nlink() == 1
            && meta.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "SELF_METADATA")?
                    .uid()
            && meta.mode() & 0o077 == 0
            && meta.len() <= max as u64,
        "PRIVATE_BOUNDED_INPUT",
    )?;
    let mut file = open_path(path, false)?;
    let opened = file.metadata().map_err(|_| "INPUT_METADATA")?;
    require(
        meta.dev() == opened.dev() && meta.ino() == opened.ino(),
        "INPUT_CHANGED",
    )?;
    let mut raw = Vec::new();
    (&mut file)
        .take(max as u64 + 1)
        .read_to_end(&mut raw)
        .map_err(|_| "INPUT_READ")?;
    let after = file.metadata().map_err(|_| "INPUT_METADATA")?;
    require(
        raw.len() == meta.len() as usize
            && raw.len() <= max
            && (
                opened.len(),
                opened.mtime(),
                opened.mtime_nsec(),
                opened.ctime(),
                opened.ctime_nsec(),
            ) == (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "INPUT_LENGTH_OR_CHANGE",
    )?;
    Ok(raw)
}
fn value(path: &Path, max: usize) -> Result<Value> {
    serde_json::from_slice(&read(path, max)?).map_err(|_| "INPUT_JSON")
}
fn private_output(path: &Path, private_root: &Path) -> Result<()> {
    let parent = path.parent().ok_or("OUTPUT_PARENT")?;
    require(
        parent.canonicalize().map_err(|_| "OUTPUT_PARENT")? == parent
            && parent.starts_with(private_root)
            && !path.exists()
            && !path.is_symlink(),
        "NEW_PRIVATE_OUTPUT",
    )?;
    let meta = fs::metadata(parent).map_err(|_| "OUTPUT_PARENT")?;
    require(
        meta.is_dir()
            && meta.mode() & 0o077 == 0
            && meta.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "SELF_METADATA")?
                    .uid(),
        "PRIVATE_OUTPUT_PARENT",
    )
}
fn write_new(path: &Path, raw: &[u8]) -> Result<()> {
    let parent = open_path(path.parent().ok_or("OUTPUT_PARENT")?, true)?;
    let meta = parent.metadata().map_err(|_| "OUTPUT_METADATA")?;
    require(
        meta.mode() & 0o077 == 0
            && meta.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "SELF_METADATA")?
                    .uid(),
        "PRIVATE_OUTPUT_PARENT",
    )?;
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .join(path.file_name().ok_or("OUTPUT_NAME")?);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(NO_FOLLOW | NONBLOCK)
        .open(anchored)
        .map_err(|_| "NEW_OUTPUT_OPEN")?;
    file.write_all(raw).map_err(|_| "OUTPUT_WRITE")?;
    file.sync_all().map_err(|_| "OUTPUT_SYNC")?;
    parent.sync_all().map_err(|_| "OUTPUT_PARENT_SYNC")
}
fn stopped(records: &Value, job: &Job) -> Result<()> {
    require(
        records["run_id"] == job.run_id && records["manifest_sha256"] == job.manifest_sha256,
        "PROCESS_HISTORY_CONTEXT",
    )?;
    let rows = records["processes"].as_array().ok_or("PROCESS_HISTORY")?;
    require(rows.len() <= 1000, "PROCESS_BOUND")?;
    let boot = fs::read_to_string("/proc/sys/kernel/random/boot_id").map_err(|_| "BOOT_ID")?;
    for row in rows {
        let pid = row["pid"].as_u64().ok_or("PROCESS_PID")?;
        require(pid > 1 && pid <= i32::MAX as u64, "PROCESS_PID")?;
        let recorded_boot = row["boot_id"].as_str().ok_or("PROCESS_BOOT_ID")?;
        let ticks = row["start_ticks"].as_str().ok_or("PROCESS_START_TICKS")?;
        require(
            recorded_boot.len() == 36
                && recorded_boot.bytes().enumerate().all(|(i, c)| {
                    if [8, 13, 18, 23].contains(&i) {
                        c == b'-'
                    } else {
                        c.is_ascii_hexdigit()
                    }
                })
                && !ticks.is_empty()
                && ticks.len() <= 32
                && ticks.bytes().all(|c| c.is_ascii_digit()),
            "PROCESS_IDENTITY_SHAPE",
        )?;
        if recorded_boot != boot.trim() {
            continue;
        }
        match fs::read_to_string(format!("/proc/{pid}/stat")) {
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
            Err(_) => return Err("PROCESS_READ"),
            Ok(stat) => {
                let tail = stat.rsplit_once(')').ok_or("PROCESS_STAT")?.1;
                let fields = tail.split_whitespace().collect::<Vec<_>>();
                require(
                    fields.len() > 19 && row["start_ticks"].as_str() != Some(fields[19]),
                    "ORIGINAL_PROCESS_IDENTITY_STILL_PRESENT",
                )?;
            }
        }
    }
    Ok(())
}
fn domain(domain: &[u8], fields: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    for field in fields {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field);
    }
    h.finalize().into()
}
fn complete_guard(raw: &[u8]) -> Result<Image> {
    let mut image = Image::new();
    require(
        raw.len() >= 80 && raw.len() <= MAX_GUARD && &raw[..16] == b"CEC-CONTINUITY1\0",
        "CEC_GUARD_HEADER",
    )?;
    let mut offset = 80;
    let mut seq = 0_u64;
    let mut tip = [0; 32];
    let mut pending = None;
    let mut frames = 0;
    while offset < raw.len() {
        frames += 1;
        require(
            raw.len() - offset >= 4 && frames <= 131072,
            "CEC_GUARD_FRAME",
        )?;
        let n = u32::from_le_bytes(
            raw[offset..offset + 4]
                .try_into()
                .map_err(|_| "CEC_FRAME")?,
        ) as usize;
        offset += 4;
        require(
            (9..=MAX_GUARD).contains(&n) && n + 32 <= raw.len() - offset,
            "CEC_GUARD_FRAME",
        )?;
        let body = &raw[offset..offset + n];
        require(
            domain(b"CEC-GUARD-FRAME-1", &[body]) == raw[offset + n..offset + n + 32],
            "CEC_GUARD_CHECKSUM",
        )?;
        offset += n + 32;
        let mut r = Reader::new(body, MAX_GUARD).map_err(|_| "CEC_GUARD_FRAME")?;
        let kind = r.u8().map_err(|_| "CEC_GUARD_FRAME")?;
        let current = r.u64().map_err(|_| "CEC_GUARD_FRAME")?;
        match kind {
            1 => {
                require(
                    pending.is_none() && current == seq + 1,
                    "CEC_GUARD_SEQUENCE",
                )?;
                let previous = r.fixed::<32>().map_err(|_| "CEC_GUARD_FRAME")?;
                let hash = r.fixed::<32>().map_err(|_| "CEC_GUARD_FRAME")?;
                let records = r.bytes(MAX_GUARD).map_err(|_| "CEC_GUARD_FRAME")?;
                require(
                    previous == tip
                        && domain(
                            b"CEC-GUARD-EVENT-1",
                            &[&current.to_le_bytes(), &previous, records],
                        ) == hash,
                    "CEC_GUARD_EVENT",
                )?;
                let mut rows = Reader::new(records, MAX_GUARD).map_err(|_| "CEC_RECORDS")?;
                require(
                    rows.u8().map_err(|_| "CEC_RECORDS")? == 1,
                    "CEC_RECORD_VERSION",
                )?;
                let count = rows.u32().map_err(|_| "CEC_RECORDS")? as usize;
                require(
                    count <= 1_000_000 && count <= records.len() / 9,
                    "CEC_RECORD_COUNT",
                )?;
                let mut batch = Vec::new();
                for _ in 0..count {
                    let family = rows.u8().map_err(|_| "CEC_RECORDS")?;
                    require(
                        (family as usize) < cec_store::COLUMN_FAMILIES.len(),
                        "CEC_RECORD_FAMILY",
                    )?;
                    let key = rows.bytes(MAX_GUARD).map_err(|_| "CEC_RECORDS")?.to_vec();
                    let value = rows.bytes(MAX_GUARD).map_err(|_| "CEC_RECORDS")?.to_vec();
                    batch.push(((family, key), value));
                }
                rows.finish().map_err(|_| "CEC_RECORD_TRAILING")?;
                pending = Some((current, hash, batch));
            }
            2 => {
                let hash = r.fixed::<32>().map_err(|_| "CEC_GUARD_FRAME")?;
                let (prepared, expected, batch) = pending.take().ok_or("CEC_GUARD_COMMIT")?;
                require((prepared, expected) == (current, hash), "CEC_GUARD_COMMIT")?;
                image.extend(batch);
                seq = current;
                tip = hash;
            }
            _ => return Err("CEC_GUARD_KIND"),
        }
        r.finish().map_err(|_| "CEC_GUARD_TRAILING")?;
    }
    require(
        seq > 0 && pending.is_none(),
        "CEC_GUARD_INCOMPLETE_NO_RECOVERY",
    )?;
    Ok(image)
}
fn wallet_name(raw: Option<&str>) -> Result<&str> {
    let raw = raw.ok_or("WALLET_NAME")?;
    require(
        !raw.is_empty()
            && raw.len() <= 32
            && raw.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_'),
        "WALLET_NAME",
    )?;
    Ok(raw)
}

fn family(image: &Image, name: &str) -> Result<BTreeMap<String, String>> {
    let index = cec_store::COLUMN_FAMILIES
        .iter()
        .position(|x| *x == name)
        .ok_or("FAMILY")? as u8;
    Ok(image
        .iter()
        .filter(|((i, _), _)| *i == index)
        .map(|((_, key), value)| (hex::encode(key), hex::encode(value)))
        .collect())
}
fn pristine_history(image: &Image, genesis_spends: &cec_ledger::SpendMap) -> Result<()> {
    for name in [
        "tx",
        "reserve_history",
        "reserve_votes",
        "rc",
        "publish_votes",
        "receipts",
        "checkpoint_tx",
    ] {
        require(family(image, name)?.is_empty(), "PRISTINE_FAST_HISTORY")?;
    }
    // Initialization already reconciles every genesis dummy nullifier. Those
    // exact committed owners are required; additional fast-path owners are not.
    let expected = genesis_spends
        .iter()
        .map(|(nf, entry)| (hex::encode(nf), hex::encode(entry)))
        .collect::<BTreeMap<_, _>>();
    for name in ["certified_owner", "checkpoint_spends"] {
        require(
            family(image, name)? == expected,
            "PRISTINE_GENESIS_OWNERSHIP",
        )?;
    }
    Ok(())
}
fn private_directory(path: &Path) -> Result<()> {
    let file = open_path(path, true)?;
    let meta = file.metadata().map_err(|_| "DIRECTORY_METADATA")?;
    require(
        meta.uid()
            == fs::metadata("/proc/self")
                .map_err(|_| "SELF_METADATA")?
                .uid()
            && meta.mode() & 0o077 == 0,
        "PRIVATE_DIRECTORY",
    )
}
fn sha_file(path: &Path, max: u64) -> Result<String> {
    let meta = fs::symlink_metadata(path).map_err(|_| "HASH_METADATA")?;
    require(
        path.canonicalize().map_err(|_| "HASH_PATH")? == path
            && meta.is_file()
            && meta.nlink() == 1
            && meta.mode() & 0o077 == 0
            && meta.len() <= max
            && meta.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "SELF_METADATA")?
                    .uid(),
        "PRIVATE_HASH_INPUT",
    )?;
    let mut file = open_path(path, false)?;
    let opened = file.metadata().map_err(|_| "HASH_METADATA")?;
    require(
        (meta.dev(), meta.ino(), meta.len()) == (opened.dev(), opened.ino(), opened.len()),
        "HASH_INPUT_CHANGED",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut total = 0u64;
    loop {
        let remaining = meta.len().saturating_sub(total);
        let n = file
            .read(&mut buffer[..(remaining + 1).min(65536) as usize])
            .map_err(|_| "HASH_READ")?;
        if n == 0 {
            break;
        }
        total = total.checked_add(n as u64).ok_or("HASH_LENGTH")?;
        require(total <= meta.len(), "HASH_INPUT_GREW")?;
        hash.update(&buffer[..n]);
    }
    let after = file.metadata().map_err(|_| "HASH_METADATA")?;
    require(
        total == meta.len()
            && (
                opened.len(),
                opened.mtime(),
                opened.mtime_nsec(),
                opened.ctime(),
                opened.ctime_nsec(),
            ) == (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "HASH_INPUT_CHANGED",
    )?;
    Ok(hex::encode(hash.finalize()))
}
fn relative(run: &Path, name: &str) -> Result<PathBuf> {
    require(
        !name.is_empty()
            && name.len() <= 1024
            && Path::new(name)
                .components()
                .all(|part| matches!(part, Component::Normal(_))),
        "RELATIVE_PATH",
    )?;
    Ok(run.join(name))
}
fn immutable_inputs(job: &Job, manifest: &Value) -> Result<()> {
    let files = manifest["immutable_files_sha256"]
        .as_object()
        .ok_or("IMMUTABLE_MANIFEST")?;
    require(!files.is_empty() && files.len() <= 512, "IMMUTABLE_COUNT")?;
    for (name, expected) in files {
        require(
            sha_file(&relative(&job.run, name)?, 1024 * 1024 * 1024)?
                == expected.as_str().ok_or("IMMUTABLE_HASH")?,
            "IMMUTABLE_CHANGED",
        )?;
    }
    let binaries = manifest["binaries"].as_object().ok_or("BINARY_MANIFEST")?;
    require((1..=16).contains(&binaries.len()), "BINARY_COUNT")?;
    for row in binaries.values() {
        require(
            sha_file(
                &relative(&job.run, row["file"].as_str().ok_or("BINARY_FILE")?)?,
                1024 * 1024 * 1024,
            )? == row["sha256"].as_str().ok_or("BINARY_HASH")?,
            "BINARY_CHANGED",
        )?;
    }
    let sentinel = read(&job.run.join("RUN-SENTINEL.json"), 65536)?;
    require(
        sha(&sentinel)
            == manifest["sentinel_sha256"]
                .as_str()
                .ok_or("SENTINEL_HASH")?,
        "SENTINEL_HASH",
    )?;
    let sentinel: Value = serde_json::from_slice(&sentinel).map_err(|_| "SENTINEL_JSON")?;
    require(
        sentinel["run_id"] == job.run_id
            && sentinel["canonical_path"] == job.run.to_string_lossy().as_ref(),
        "SENTINEL_CONTEXT",
    )
}
#[derive(Clone)]
struct Operator {
    name: String,
    signer: u32,
    key: Id,
    transport: String,
}
fn operators(job: &Job, manifest: &Value, genesis: &ApplicationGenesis) -> Result<Vec<Operator>> {
    let nodes = manifest["validators"].as_array().ok_or("VALIDATORS")?;
    let generated = value(&job.run.join("generated-public.json"), 1024 * 1024)?;
    let public = generated["validators"]
        .as_array()
        .ok_or("GENERATED_VALIDATORS")?;
    let descriptor = genesis.ledger().descriptor();
    require(
        nodes.len() == 4
            && public.len() == 4
            && descriptor.roster().len() == 4
            && descriptor.roster().quorum() == 3,
        "N4_QUORUM",
    )?;
    let mut seen = BTreeSet::new();
    let mut signers = BTreeSet::new();
    let mut result = Vec::new();
    for node in nodes {
        let name = node["operator_id"].as_str().ok_or("OPERATOR")?;
        require(
            ["v000", "v001", "v002", "v003"].contains(&name) && seen.insert(name.to_string()),
            "OPERATOR_SET",
        )?;
        require(
            node["engine_home"] == format!("validators/{name}/comet-home")
                && node["native_guard_directory"] == format!("validators/{name}/native-guard")
                && node["node_config"] == format!("validators/{name}/node.json"),
            "OPERATOR_LAYOUT",
        )?;
        let matched = public
            .iter()
            .filter(|v| v["operator_id"] == name)
            .collect::<Vec<_>>();
        require(matched.len() == 1, "OPERATOR_PUBLIC_IDENTITY")?;
        let row = matched[0];
        let key = id(row["cec_public_key_hex"].as_str().ok_or("OPERATOR_KEY")?)?;
        let index = descriptor
            .members()
            .iter()
            .position(|m| m.cec_public_key == key)
            .ok_or("OPERATOR_ROSTER")?;
        let member = &descriptor.members()[index];
        require(
            signers.insert(index)
                && row["comet_public_key_hex"] == hex::encode(member.comet_public_key)
                && row["libp2p_peer_id"] == member.transport_peer_id.to_string(),
            "OPERATOR_ROSTER_BINDING",
        )?;
        result.push(Operator {
            name: name.into(),
            signer: index as u32,
            key,
            transport: member.transport_peer_id.to_string(),
        });
    }
    result.sort_by(|a, b| a.name.cmp(&b.name));
    Ok(result)
}
fn initial_native(job: &Job, operator: &Operator) -> Result<Vec<String>> {
    let home = job
        .run
        .join("validators")
        .join(&operator.name)
        .join("comet-home");
    let guard = job
        .run
        .join("validators")
        .join(&operator.name)
        .join("native-guard");
    let state = read(&home.join("data/priv_validator_state.json"), 65536)?;
    let fields: Value = serde_json::from_slice(&state).map_err(|_| "NATIVE_STATE_JSON")?;
    require(
        fields["height"] == "0" && fields["round"] == 0 && fields["step"] == 0,
        "PRISTINE_NATIVE_STATE",
    )?;
    let key = sha_file(&home.join("config/priv_validator_key.json"), 65536)?;
    let node_key = sha_file(&home.join("config/node_key.json"), 65536)?;
    let config = sha_file(&home.join("config/config.toml"), 1024 * 1024)?;
    let raw = read(&guard.join("journal.bin"), 1024 * 1024)?;
    let mut offset = 0usize;
    let mut previous = "00".repeat(32);
    for sequence in 1..=2 {
        require(raw.len().saturating_sub(offset) >= 4, "NATIVE_GUARD_FRAME")?;
        let count = u32::from_be_bytes(
            raw[offset..offset + 4]
                .try_into()
                .map_err(|_| "NATIVE_GUARD_FRAME")?,
        ) as usize;
        offset += 4;
        require(
            (1..=65536).contains(&count) && raw.len() - offset >= count + 32,
            "NATIVE_GUARD_FRAME",
        )?;
        let body = &raw[offset..offset + count];
        let hash = sha(body);
        require(
            hex::encode(&raw[offset + count..offset + count + 32]) == hash,
            "NATIVE_GUARD_HASH",
        )?;
        offset += count + 32;
        let row: Value = serde_json::from_slice(body).map_err(|_| "NATIVE_GUARD_JSON")?;
        require(
            row["sequence"] == sequence && row["previous"] == previous,
            "NATIVE_GUARD_LINK",
        )?;
        let data = &row["data"];
        if sequence == 1 {
            require(
                row["kind"] == "CREATE"
                    && data["home"] == home.to_string_lossy().as_ref()
                    && data["guard_directory"] == guard.to_string_lossy().as_ref()
                    && data["key_sha256"] == key
                    && data["node_key_sha256"] == node_key
                    && data["initial_state_hex"] == hex::encode(&state),
                "NATIVE_INITIAL_IDENTITY",
            )?;
        } else {
            let manifest = value(&job.run.join("manifest.json"), 4 * 1024 * 1024)?;
            require(
                row["kind"] == "BIND"
                    && data["run_id"] == job.run_id
                    && data["cec_config_hash"] == manifest["config_hash_hex"]
                    && data["genesis_sha256"] == manifest["engine_genesis_sha256"]
                    && data["native_config_sha256"] == config,
                "NATIVE_BOUND_IDENTITY",
            )?;
        }
        previous = hash;
    }
    require(offset == raw.len(), "NO_PRIOR_NATIVE_SIGNING")?;
    Ok(vec![sha(&raw), sha(&state), key, node_key, config])
}
fn no_monetary_change(writer: &DurableWriter, genesis: &ApplicationGenesis) -> Result<()> {
    let ledger = writer.snapshot().map_err(|_| "STORE_LEDGER")?;
    let original = genesis.ledger();
    require(
        ledger.context() == original.context()
            && ledger.root() == original.root()
            && ledger.commitments() == original.commitments()
            && ledger.spends() == original.spends()
            && ledger.issued() == original.issued()
            && ledger.collected_fees() == original.collected_fees()
            && ledger.committed_payments().is_empty()
            && ledger.applied().is_empty(),
        "GENESIS_MONETARY_STATE_CHANGED",
    )
}
fn one(writer: &DurableWriter, kind: ArtifactKind, tx: Id) -> Result<Option<Vec<u8>>> {
    let mut rows = writer
        .artifacts(kind, tx, 2)
        .map_err(|_| "STORE_ARTIFACT")?;
    require(rows.len() <= 1, "UNEXPECTED_ARTIFACT_VARIANT")?;
    Ok(rows.pop())
}
fn checked_vote(
    raw: &[u8],
    phase: Phase,
    tx: Id,
    operator: &Operator,
    genesis: &ApplicationGenesis,
) -> Result<Vote> {
    let vote = Vote::decode(raw).map_err(|_| "VOTE_ENCODING")?;
    require(
        vote.phase == phase && vote.tx == tx && vote.signer == operator.signer,
        "OWN_VOTE_IDENTITY",
    )?;
    genesis
        .ledger()
        .descriptor()
        .roster()
        .verify_vote(&genesis.ledger().context(), &vote)
        .map_err(|_| "STRICT_VOTE_SIGNATURE")?;
    Ok(vote)
}
fn vote_outcome(
    outcome: VoteOutcome,
    phase: Phase,
    tx: Id,
    operator: &Operator,
    genesis: &ApplicationGenesis,
) -> Result<Vote> {
    let VoteOutcome::Vote(pending) = outcome else {
        return Err("DURABLE_VOTE_REQUIRED");
    };
    checked_vote(&pending.vote.encode(), phase, tx, operator, genesis)
}
fn public_result(
    job: &Job,
    genesis: &ApplicationGenesis,
    tx: Id,
    payment: &[u8],
    rc: &[u8],
    pre_hash: &str,
    ops: &[Operator],
) -> Value {
    json!({"schema":"cec-publication-fixture-result-v0","status":"PASS","action":job.action,
        "run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"config_hash_hex":hex::encode(genesis.ledger().context().config),
        "tx_id_hex":hex::encode(tx),"payment_sha256":sha(payment),"payment_bytes":payment.len(),"rc_sha256":sha(rc),"rc_bytes":rc.len(),
        "pre_state_sha256":pre_hash,"operator_signer_indexes":ops.iter().map(|o|(o.name.clone(),o.signer)).collect::<BTreeMap<_,_>>(),
        "root_hex":hex::encode(genesis.ledger().root()),"tree_size":genesis.ledger().tree_size(),"no_receipt_constructed":true})
}
fn artifact_path(job: &Job, operator: &str, kind: &str) -> PathBuf {
    job.artifact_directory
        .join(format!("api-{operator}-{kind}.bin"))
}
struct LoadedArtifacts {
    pre: PreState,
    payment: Vec<u8>,
    rc: Vec<u8>,
    verified: VerifiedPayment,
    hash: String,
}
fn load_pre(job: &Job, genesis: &ApplicationGenesis, ops: &[Operator]) -> Result<LoadedArtifacts> {
    let raw = read(&job.artifact_directory.join("pre-state.json"), 1024 * 1024)?;
    let hash = sha(&raw);
    require(
        Some(hash.as_str()) == job.expected_pre_state_sha256.as_deref(),
        "PINNED_PRE_STATE_REQUIRED",
    )?;
    let pre: PreState = serde_json::from_slice(&raw).map_err(|_| "PRE_STATE_JSON")?;
    require(
        pre.schema == "cec-publication-pre-state-v0"
            && pre.run_id == job.run_id
            && pre.manifest_sha256 == job.manifest_sha256
            && pre.config_hash_hex == hex::encode(genesis.ledger().context().config)
            && pre.members.len() == 4,
        "PRE_STATE_CONTEXT",
    )?;
    for (operator, prior) in ops.iter().zip(&pre.members) {
        require(
            operator.name == prior.operator
                && operator.signer == prior.signer_index
                && hex::encode(operator.key) == prior.cec_public_key_hex
                && operator.transport == prior.transport_peer_id
                && prior.reserve_count == u64::from(operator.name != "v003")
                && prior.reserve_vote_hex.is_some() == (operator.name != "v003")
                && prior.publish_vote_hex.is_some() == (operator.name == "v000"),
            "PRE_STATE_OPERATOR_BINDING",
        )?;
    }
    let payment = read(
        &job.artifact_directory.join("exact-payment.bin"),
        MAX_ARTIFACT,
    )?;
    let rc = read(&job.artifact_directory.join("exact-rc.bin"), MAX_ARTIFACT)?;
    require(
        sha(&payment) == pre.payment_sha256 && sha(&rc) == pre.rc_sha256,
        "EXACT_SEEDED_ARTIFACTS",
    )?;
    let verified = genesis
        .crypto()
        .verify_payment(
            &payment,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "NATIVE_PAYMENT_VERIFICATION")?;
    require(
        hex::encode(verified.tx_id()) == pre.tx_id_hex,
        "PRE_STATE_TRANSACTION",
    )?;
    let certificate = Certificate::decode(&rc, genesis.ledger().descriptor().roster())
        .map_err(|_| "RC_ENCODING")?;
    require(
        certificate.phase() == Phase::Reserve && certificate.tx_id() == *verified.tx_id(),
        "RC_IDENTITY",
    )?;
    certificate
        .verify(
            &genesis.ledger().context(),
            genesis.ledger().descriptor().roster(),
        )
        .map_err(|_| "RC_SIGNATURES")?;
    Ok(LoadedArtifacts {
        pre,
        payment,
        rc,
        verified,
        hash,
    })
}
fn verify_live(
    job: &Job,
    genesis: &ApplicationGenesis,
    ops: &[Operator],
    payment: &[u8],
    rc: &[u8],
    tx: Id,
) -> Result<Vec<Value>> {
    let mut rows = Vec::new();
    for operator in ops {
        let t = read(&artifact_path(job, &operator.name, "payment"), MAX_ARTIFACT)?;
        let r = read(
            &artifact_path(job, &operator.name, "reservation_certificate"),
            MAX_ARTIFACT,
        )?;
        let p = read(
            &artifact_path(job, &operator.name, "publish_vote"),
            Vote::SIZE,
        )?;
        require(t == payment && r == rc, "API_EXACT_SEEDED_T_AND_RC")?;
        checked_vote(&p, Phase::Publish, tx, operator, genesis)?;
        rows.push(json!({"operator":operator.name,"signer_index":operator.signer,"payment_sha256":sha(&t),
            "rc_sha256":sha(&r),"publish_vote_sha256":sha(&p),"publish_vote_bytes":p.len(),"strict_own_publish_signature":"PASS"}));
    }
    Ok(rows)
}
fn seed(
    job: &Job,
    manifest: &Value,
    genesis: &ApplicationGenesis,
    ops: &[Operator],
    writers: &[DurableWriter],
) -> Result<Value> {
    require(job.expected_pre_state_sha256.is_none(), "SEED_JOB")?;
    let before = ops
        .iter()
        .map(|o| initial_native(job, o))
        .collect::<Result<Vec<_>>>()?;
    for (operator, writer) in ops.iter().zip(writers) {
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        let ledger = writer.snapshot().map_err(|_| "STORE_LEDGER")?;
        require(
            status.reserve_count == 0
                && !status.signing_halted
                && ledger.height() == 0
                && ledger.state_hash() == genesis.ledger().state_hash(),
            "PRISTINE_CEC_STATE",
        )?;
        let guard = read(
            &job.run
                .join("validators")
                .join(&operator.name)
                .join("identity/cec-continuity.bin"),
            MAX_GUARD,
        )?;
        let image = complete_guard(&guard)?;
        pristine_history(&image, genesis.ledger().spends())?;
    }
    for name in ["exact-payment.bin", "exact-rc.bin", "pre-state.json"] {
        private_output(&job.artifact_directory.join(name), &job.artifact_directory)?;
    }
    let sender = wallet_name(job.sender.as_deref())?;
    let recipient = wallet_name(job.recipient.as_deref())?;
    require(sender != recipient, "DISTINCT_WALLETS")?;
    let address = {
        let mut wallet = Wallet::open(
            &job.run.join("wallets").join(recipient),
            &job.run.join("keyrings").join(recipient),
        )
        .map_err(|_| "RECIPIENT_WALLET")?;
        wallet.receiver().map_err(|_| "RECIPIENT_ADDRESS")?
    };
    let request = PaymentRequest::from_address(
        &address,
        &genesis.ledger().context().network,
        job.amount.ok_or("PAYMENT_AMOUNT")?,
    )
    .map_err(|_| "PAYMENT_REQUEST")?;
    let mut wallet = Wallet::open(
        &job.run.join("wallets").join(sender),
        &job.run.join("keyrings").join(sender),
    )
    .map_err(|_| "SENDER_WALLET")?;
    wallet
        .initialize_genesis(
            &genesis.crypto(),
            genesis.ledger(),
            genesis.ledger().genesis_hash(),
        )
        .map_err(|_| "WALLET_GENESIS")?;
    let payment = wallet
        .prepare_payment(&genesis.crypto(), &request)
        .map_err(|_| "GENUINE_PAYMENT_PREPARE")?;
    let verified = genesis
        .crypto()
        .verify_payment(
            payment.bytes(),
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "INDEPENDENT_NATIVE_PAYMENT_VERIFICATION")?;
    let tx = *verified.tx_id();
    require(&tx == payment.tx_id(), "PAYMENT_ID")?;
    write_new(
        &job.artifact_directory.join("exact-payment.bin"),
        payment.bytes(),
    )?;
    let mut votes = Vec::new();
    for (operator, writer) in ops.iter().zip(writers).take(3) {
        votes.push(vote_outcome(
            writer
                .reserve(payment.bytes())
                .map_err(|_| "DURABLE_RESERVE")?,
            Phase::Reserve,
            tx,
            operator,
            genesis,
        )?);
    }
    let certificate = Certificate::collect(
        &genesis.ledger().context(),
        genesis.ledger().descriptor().roster(),
        Phase::Reserve,
        tx,
        &votes,
    )
    .map_err(|_| "GENUINE_RC_COLLECT")?;
    certificate
        .verify(
            &genesis.ledger().context(),
            genesis.ledger().descriptor().roster(),
        )
        .map_err(|_| "INDEPENDENT_RC_SIGNATURES")?;
    let rc = certificate.encode().map_err(|_| "RC_ENCODE")?;
    write_new(&job.artifact_directory.join("exact-rc.bin"), &rc)?;
    vote_outcome(
        writers[0]
            .publish(payment.bytes(), &rc)
            .map_err(|_| "SINGLE_DURABLE_PUBLISH")?,
        Phase::Publish,
        tx,
        &ops[0],
        genesis,
    )?;
    let mut members = Vec::new();
    for (operator, writer) in ops.iter().zip(writers) {
        let count = u64::from(operator.name != "v003");
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        require(
            status.reserve_count == count && !status.signing_halted,
            "EXACT_SEEDED_RESERVATION_COUNTS",
        )?;
        no_monetary_change(writer, genesis)?;
        let guard = read(
            &job.run
                .join("validators")
                .join(&operator.name)
                .join("identity/cec-continuity.bin"),
            MAX_GUARD,
        )?;
        let image = complete_guard(&guard)?;
        let history = family(&image, "reserve_history")?;
        require(
            history.len() == 2 * count as usize
                && family(&image, "receipts")?.is_empty()
                && family(&image, "checkpoint_tx")?.is_empty(),
            "SEEDED_HISTORY_SHAPE",
        )?;
        for nf in verified.nullifiers() {
            require(
                writer
                    .artifact("reserve_history", nf)
                    .map_err(|_| "RESERVE_HISTORY")?
                    == if count == 1 { Some(tx.to_vec()) } else { None },
                "EXACT_SEEDED_RESERVE_HISTORY",
            )?;
        }
        let reserve = one(writer, ArtifactKind::ReserveVote, tx)?;
        let publish = one(writer, ArtifactKind::PublishVote, tx)?;
        require(
            reserve.is_some() == (count == 1) && publish.is_some() == (operator.name == "v000"),
            "SINGLE_INITIAL_PUBLISHER",
        )?;
        if let Some(raw) = &reserve {
            checked_vote(raw, Phase::Reserve, tx, operator, genesis)?;
        }
        if let Some(raw) = &publish {
            checked_vote(raw, Phase::Publish, tx, operator, genesis)?;
        }
        require(
            one(writer, ArtifactKind::Receipt, tx)?.is_none()
                && writer
                    .artifact("checkpoint_tx", &tx)
                    .map_err(|_| "CHECKPOINT_ARTIFACT")?
                    .is_none(),
            "NO_SEEDED_RECEIPT_OR_CHECKPOINT",
        )?;
        require(
            one(writer, ArtifactKind::Payment, tx)?
                == if count == 1 {
                    Some(payment.bytes().to_vec())
                } else {
                    None
                },
            "EXACT_SEEDED_PAYMENT_STORAGE",
        )?;
        require(
            one(writer, ArtifactKind::ReservationCertificate, tx)?
                == if operator.name == "v000" {
                    Some(rc.clone())
                } else {
                    None
                },
            "ONE_SEEDED_RC_PUBLISHER",
        )?;
        members.push(PreMember {
            operator: operator.name.clone(),
            signer_index: operator.signer,
            cec_public_key_hex: hex::encode(operator.key),
            transport_peer_id: operator.transport.clone(),
            reserve_count: count,
            reserve_history: history,
            reserve_vote_hex: reserve.map(hex::encode),
            publish_vote_hex: publish.map(hex::encode),
        });
    }
    for (operator, expected) in ops.iter().zip(before) {
        require(
            initial_native(job, operator)? == expected,
            "SEED_CHANGED_NATIVE_HISTORY",
        )?;
    }
    let pre = PreState {
        schema: "cec-publication-pre-state-v0".into(),
        run_id: job.run_id.clone(),
        manifest_sha256: job.manifest_sha256.clone(),
        config_hash_hex: manifest["config_hash_hex"]
            .as_str()
            .ok_or("CONFIG_HASH")?
            .into(),
        tx_id_hex: hex::encode(tx),
        payment_sha256: sha(payment.bytes()),
        rc_sha256: sha(&rc),
        members,
    };
    let raw = serde_json::to_vec_pretty(&pre).map_err(|_| "PRE_STATE_ENCODE")?;
    write_new(&job.artifact_directory.join("pre-state.json"), &raw)?;
    let mut result = public_result(job, genesis, tx, payment.bytes(), &rc, &sha(&raw), ops);
    result["seed_reserve_operators"] = json!(["v000", "v001", "v002"]);
    result["seed_publisher"] = json!("v000");
    result["wallet_input_lock_and_exact_payment_persisted"] = json!(true);
    result["native_engine_started"] = json!(false);
    Ok(result)
}
fn inspect(
    job: &Job,
    genesis: &ApplicationGenesis,
    ops: &[Operator],
    writers: &[DurableWriter],
    guards: &[Vec<u8>],
) -> Result<Value> {
    let LoadedArtifacts {
        pre,
        payment,
        rc,
        verified,
        hash,
    } = load_pre(job, genesis, ops)?;
    let tx = *verified.tx_id();
    let live = verify_live(job, genesis, ops, &payment, &rc, tx)?;
    let mut rows = Vec::new();
    for (((operator, writer), prior), guard) in
        ops.iter().zip(writers).zip(&pre.members).zip(guards)
    {
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        let ledger = writer.snapshot().map_err(|_| "STORE_LEDGER")?;
        require(
            !status.signing_halted && status.reserve_count == prior.reserve_count,
            "RESERVATION_COUNT_CHANGED",
        )?;
        no_monetary_change(writer, genesis)?;
        let image = complete_guard(guard)?;
        require(
            family(&image, "reserve_history")? == prior.reserve_history
                && family(&image, "reserve_votes")?.len() == prior.reserve_count as usize
                && family(&image, "publish_votes")?.len() == 1
                && family(&image, "receipts")?.is_empty()
                && family(&image, "checkpoint_tx")?.is_empty(),
            "RETAINED_IMMUTABLE_HISTORY_CHANGED",
        )?;
        let reserved = one(writer, ArtifactKind::ReserveVote, tx)?.map(hex::encode);
        require(
            reserved == prior.reserve_vote_hex,
            "ORIGINAL_RESERVE_VOTE_CHANGED",
        )?;
        for nf in verified.nullifiers() {
            require(
                writer
                    .artifact("reserve_history", nf)
                    .map_err(|_| "RESERVE_HISTORY")?
                    .map(hex::encode)
                    == prior.reserve_history.get(&hex::encode(nf)).cloned(),
                "ORIGINAL_RESERVE_OWNER_CHANGED",
            )?;
        }
        require(
            one(writer, ArtifactKind::Payment, tx)? == Some(payment.clone())
                && one(writer, ArtifactKind::ReservationCertificate, tx)? == Some(rc.clone()),
            "RETAINED_PROPAGATED_EXACT_ARTIFACTS",
        )?;
        let published =
            one(writer, ArtifactKind::PublishVote, tx)?.ok_or("RETAINED_PUBLICATION_VOTE")?;
        checked_vote(&published, Phase::Publish, tx, operator, genesis)?;
        require(
            published
                == read(
                    &artifact_path(job, &operator.name, "publish_vote"),
                    Vote::SIZE,
                )?,
            "API_VOTE_NOT_RETAINED",
        )?;
        if let Some(original) = &prior.publish_vote_hex {
            require(
                hex::encode(&published) == *original,
                "ORIGINAL_PUBLICATION_VOTE_CHANGED",
            )?;
        }
        require(
            one(writer, ArtifactKind::Receipt, tx)?.is_none()
                && writer
                    .artifact("checkpoint_tx", &tx)
                    .map_err(|_| "CHECKPOINT_ARTIFACT")?
                    .is_none(),
            "UNEXPECTED_RECEIPT_OR_CHECKPOINT",
        )?;
        require(
            read(
                &job.run
                    .join("validators")
                    .join(&operator.name)
                    .join("identity/cec-continuity.bin"),
                MAX_GUARD,
            )? == *guard,
            "INSPECTION_CHANGED_CONTINUITY",
        )?;
        rows.push(json!({"operator":operator.name,"signer_index":operator.signer,"reserve_count":status.reserve_count,
            "height":ledger.height(),"original_reserve_history_and_vote_unchanged":true,"own_publication_retained":true,
            "no_receipt":true,"no_checkpoint_entry":true,"continuity_unchanged":true}));
    }
    let mut result = public_result(job, genesis, tx, &payment, &rc, &hash, ops);
    result["validators"] = json!(rows);
    result["verified_live_artifacts"] = json!(live);
    result["genesis_monetary_state_exact"] = json!(true);
    result["physical_database_open_metadata_may_change"] = json!(true);
    Ok(result)
}
fn run() -> Result<(PathBuf, Value)> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(args.len() == 2 && args[0] == "--input", "USAGE_INPUT")?;
    let job: Job =
        serde_json::from_slice(&read(&PathBuf::from(&args[1]), 65536)?).map_err(|_| "JOB_JSON")?;
    require(
        job.schema == "cec-publication-fixture-v0"
            && matches!(job.action.as_str(), "seed" | "verify" | "inspect"),
        "JOB_SCHEMA",
    )?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|_| "ROOT")?;
    let local = root
        .join(".local")
        .canonicalize()
        .map_err(|_| "LOCAL_ROOT")?;
    require(
        job.run.canonicalize().map_err(|_| "RUN_CANONICAL")? == job.run
            && job.run.starts_with(&local),
        "RUN_PRIVATE_BOUNDARY",
    )?;
    private_directory(&job.run)?;
    private_directory(&job.artifact_directory)?;
    require(
        job.artifact_directory
            .canonicalize()
            .map_err(|_| "ARTIFACT_PATH")?
            == job.artifact_directory
            && job.artifact_directory.starts_with(&local)
            && (job.artifact_directory.starts_with(job.run.join("evidence"))
                || (!job.artifact_directory.starts_with(&job.run)
                    && !job.run.starts_with(&job.artifact_directory))),
        "ARTIFACT_DIRECTORY_BOUNDARY",
    )?;
    private_output(&job.output, &local)?;
    // Offline mutations/inspection own this lock before current provenance,
    // process, fresh-state and pre-state checks; callers must not nest it.
    // Live verification never opens a validator database or continuity guard.
    let operation = if job.action != "verify" {
        let lock = open_path(&job.run.join("operation.lock"), false)?;
        lock.try_lock().map_err(|_| "OPERATION_ALREADY_OWNED")?;
        Some(lock)
    } else {
        None
    };
    if operation.is_some() {
        let processes = value(&job.run.join("processes.json"), 16 * 1024 * 1024)?;
        stopped(&processes, &job)?;
        if job.action == "seed" {
            require(
                processes["processes"]
                    .as_array()
                    .ok_or("PROCESS_HISTORY")?
                    .is_empty(),
                "NEVER_STARTED_SEED_ONLY",
            )?;
        }
    }
    let manifest_raw = read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?;
    require(sha(&manifest_raw) == job.manifest_sha256, "MANIFEST_HASH")?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["run_id"] == job.run_id
            && manifest["canonical_path"] == job.run.to_string_lossy().as_ref()
            && manifest["mode"] == "cec"
            && manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE,
        "FRESH_GUARDED_CEC_REQUIRED",
    )?;
    immutable_inputs(&job, &manifest)?;
    let marker = value(&job.run.join("PUBLICATION-AVAILABILITY-TEST.json"), 65536)?;
    require(
        marker["run_id"] == job.run_id
            && marker["manifest_sha256"] == job.manifest_sha256
            && !job.run.join("LOCAL-APP-TEST.json").exists(),
        "NATIVE_ELIGIBLE_TEST_MARKER",
    )?;
    if job.action != "seed" {
        require(
            job.sender.is_none()
                && job.recipient.is_none()
                && job.amount.is_none()
                && job
                    .expected_pre_state_sha256
                    .as_deref()
                    .is_some_and(|s| id(s).is_ok()),
            "READ_ONLY_JOB",
        )?;
    }
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "VERIFIED_GENESIS")?;
    require(
        manifest["config_hash_hex"] == hex::encode(genesis.ledger().context().config)
            && manifest["profile_id_hex"] == hex::encode(genesis.ledger().context().profile)
            && genesis.ledger().descriptor().mode() == cec_ledger::Mode::Cec,
        "GENESIS_CONTEXT",
    )?;
    let ops = operators(&job, &manifest, &genesis)?;
    if job.action == "verify" {
        let LoadedArtifacts {
            payment,
            rc,
            verified,
            hash,
            ..
        } = load_pre(&job, &genesis, &ops)?;
        let rows = verify_live(&job, &genesis, &ops, &payment, &rc, *verified.tx_id())?;
        let mut result = public_result(
            &job,
            &genesis,
            *verified.tx_id(),
            &payment,
            &rc,
            &hash,
            &ops,
        );
        result["validators"] = json!(rows);
        result["native_proof_rc_and_all_four_own_votes_verified"] = json!(true);
        return Ok((job.output, result));
    }
    let mut native_locks = Vec::new();
    let mut writers = Vec::new();
    let mut guards = Vec::new();
    let profile = ProfileFiles::load(&job.run.join("profile")).map_err(|_| "PROFILE")?;
    for operator in &ops {
        let directory = job.run.join("validators").join(&operator.name);
        for relative in [
            "native-guard/owner.lock",
            "comet-home/config/priv_validator_key.json",
        ] {
            read(&directory.join(relative), 65536)?;
            let file = open_path(&directory.join(relative), false)?;
            file.try_lock().map_err(|_| "NATIVE_WRITER_ALREADY_OWNED")?;
            native_locks.push(file);
        }
        let raw = read(&directory.join("identity/cec-continuity.bin"), MAX_GUARD)?;
        complete_guard(&raw)?;
        let writer = DurableWriter::open(
            WriterConfig {
                database: directory.join("cec-data"),
                identity: directory.join("identity"),
            },
            genesis.ledger().clone(),
            profile.artifacts(),
        )
        .map_err(|_| "COMPLETE_STOPPED_STORE_OPEN")?;
        require(
            read(&directory.join("identity/cec-continuity.bin"), MAX_GUARD)? == raw,
            "STORE_OPEN_MUST_NOT_RECOVER",
        )?;
        require(
            writer.signer_index().map_err(|_| "WRITER_SIGNER")? == operator.signer
                && writer.public_key().map_err(|_| "WRITER_KEY")? == operator.key,
            "ACTUAL_OPERATOR_SIGNER_BINDING",
        )?;
        let transport = libp2p_identity::Keypair::from_protobuf_encoding(&read(
            &directory.join("transport-key.bin"),
            4096,
        )?)
        .map_err(|_| "TRANSPORT_KEY")?;
        require(
            transport.public().to_peer_id().to_string() == operator.transport,
            "ACTUAL_OPERATOR_TRANSPORT_BINDING",
        )?;
        no_monetary_change(&writer, &genesis)?;
        writers.push(writer);
        guards.push(raw);
    }
    let result = if job.action == "seed" {
        seed(&job, &manifest, &genesis, &ops, &writers)?
    } else {
        inspect(&job, &genesis, &ops, &writers, &guards)?
    };
    drop(writers);
    if job.action == "inspect" {
        for (operator, expected) in ops.iter().zip(&guards) {
            require(
                read(
                    &job.run
                        .join("validators")
                        .join(&operator.name)
                        .join("identity/cec-continuity.bin"),
                    MAX_GUARD,
                )? == *expected,
                "INSPECT_CLOSE_CHANGED_CONTINUITY",
            )?;
        }
    }
    drop(native_locks);
    drop(operation);
    Ok((job.output, result))
}
fn main() {
    match run() {
        Ok((output, result)) => {
            if let Ok(raw) = serde_json::to_vec_pretty(&result)
                && write_new(&output, &raw).is_ok()
            {
                println!("PUBLICATION_FIXTURE_PASS");
                return;
            }
            eprintln!("PUBLICATION_FIXTURE_OUTPUT_FAILURE");
        }
        Err(code) => eprintln!("PUBLICATION_FIXTURE_FAILURE: {code}"),
    }
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::{Image, complete_guard, domain, family, pristine_history};
    use std::collections::BTreeMap;
    fn public_guard(committed: bool) -> Vec<u8> {
        // Explicit public synthetic identity and row, never a signing identity.
        let mut raw = b"CEC-CONTINUITY1\0".to_vec();
        raw.extend([0x99; 64]);
        let key = b"PUBLIC-SYNTHETIC-NULLIFIER";
        let value = b"PUBLIC-SYNTHETIC-TX";
        let mut rows = vec![1];
        rows.extend(1u32.to_le_bytes());
        rows.push(2);
        for bytes in [key.as_slice(), value.as_slice()] {
            rows.extend((bytes.len() as u32).to_le_bytes());
            rows.extend(bytes);
        }
        let event = domain(
            b"CEC-GUARD-EVENT-1",
            &[&1u64.to_le_bytes(), &[0; 32], &rows],
        );
        let mut prepare = vec![1];
        prepare.extend(1u64.to_le_bytes());
        prepare.extend([0; 32]);
        prepare.extend(event);
        prepare.extend((rows.len() as u32).to_le_bytes());
        prepare.extend(rows);
        let mut frames = vec![prepare];
        if committed {
            let mut commit = vec![2];
            commit.extend(1u64.to_le_bytes());
            commit.extend(event);
            frames.push(commit);
        }
        for frame in frames {
            raw.extend((frame.len() as u32).to_le_bytes());
            raw.extend(&frame);
            raw.extend(domain(b"CEC-GUARD-FRAME-1", &[&frame]));
        }
        raw
    }
    #[test]
    fn complete_private_image_requires_matching_committed_intent() {
        let image = complete_guard(&public_guard(true)).expect("public complete frame");
        let rows = family(&image, "reserve_history").expect("known family");
        assert_eq!(rows.len(), 1);
        assert_eq!(
            rows.get(&hex::encode(b"PUBLIC-SYNTHETIC-NULLIFIER")),
            Some(&hex::encode(b"PUBLIC-SYNTHETIC-TX"))
        );
        assert_eq!(
            complete_guard(&public_guard(false)),
            Err("CEC_GUARD_INCOMPLETE_NO_RECOVERY")
        );
    }
    #[test]
    fn changed_or_partial_guard_frame_is_not_recovered() {
        let mut damaged = public_guard(true);
        let last = damaged.len() - 1;
        damaged[last] ^= 1;
        assert_eq!(complete_guard(&damaged), Err("CEC_GUARD_CHECKSUM"));
        let mut partial = public_guard(true);
        partial.pop();
        assert_eq!(complete_guard(&partial), Err("CEC_GUARD_FRAME"));
    }

    #[test]
    fn pristine_history_requires_exact_genesis_owners_and_no_fast_path_events() {
        // Public synthetic genesis facts exercise the helper predicate only.
        // Actual seed passes the independently verified genesis Ledger map.
        let genesis_spends = [([0x11; 32], [0x33; 32]), ([0x22; 32], [0x33; 32])]
            .into_iter()
            .collect::<cec_ledger::SpendMap>();
        let family_index = |name| {
            cec_store::COLUMN_FAMILIES
                .iter()
                .position(|family| *family == name)
                .expect("known family") as u8
        };
        let mut image = Image::new();
        for name in ["certified_owner", "checkpoint_spends"] {
            let index = family_index(name);
            for (nf, entry) in &genesis_spends {
                image.insert((index, nf.to_vec()), entry.to_vec());
            }
        }
        assert_eq!(pristine_history(&image, &genesis_spends), Ok(()));
        for name in ["certified_owner", "checkpoint_spends"] {
            let index = family_index(name);
            let mut missing = image.clone();
            missing.remove(&(index, vec![0x11; 32]));
            let mut changed = image.clone();
            changed.insert((index, vec![0x11; 32]), vec![0x44; 32]);
            let mut additional = image.clone();
            additional.insert((index, vec![0x55; 32]), vec![0x33; 32]);
            for invalid in [missing, changed, additional] {
                assert_eq!(
                    pristine_history(&invalid, &genesis_spends),
                    Err("PRISTINE_GENESIS_OWNERSHIP")
                );
            }
        }
        for name in [
            "tx",
            "reserve_history",
            "reserve_votes",
            "rc",
            "publish_votes",
            "receipts",
            "checkpoint_tx",
        ] {
            let mut used = image.clone();
            used.insert((family_index(name), vec![0x66; 32]), vec![0x77; 32]);
            assert_eq!(
                pristine_history(&used, &genesis_spends),
                Err("PRISTINE_FAST_HISTORY")
            );
        }
    }
}
