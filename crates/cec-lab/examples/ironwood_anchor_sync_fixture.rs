//! Test-only prepare/replay/stopped inspection for a fresh guarded native sync run.
//! Genuine encrypted wallets and VerifiedReplay only; this helper never submits,
//! constructs certificates, signs validator votes, starts engines or repairs history.
use cec_abci::{cli::ProfileFiles, observer::VerifiedReplay};
use cec_core::{
    Id,
    certificate::Vote,
    wire::{Phase, Reader},
};
use cec_store::{ArtifactKind, DurableWriter, WriterConfig};
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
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
compile_error!("reviewed only for Linux x86_64 descriptor-relative private files");
const NO_FOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;
const MAX_GUARD: usize = 64 * 1024 * 1024;
const CANDIDATE: &str = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1";
type Result<T> = std::result::Result<T, &'static str>;
type Image = BTreeMap<(u8, Vec<u8>), Vec<u8>>;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    run: PathBuf,
    run_id: String,
    manifest_sha256: String,
    action: String,
    output: PathBuf,
    sender: Option<String>,
    recipient: Option<String>,
    amount: Option<u64>,
    payment_file: Option<PathBuf>,
    request_file: Option<PathBuf>,
    history_directory: Option<PathBuf>,
    history_height: Option<u64>,
    received_tx_id_hex: Option<String>,
    received_request_file: Option<PathBuf>,
    #[serde(default)]
    transaction_ids: Vec<String>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRequest {
    address: String,
    amount: u64,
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
        if row["boot_id"].as_str() != Some(boot.trim()) {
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

fn job_shape(job: &Job) -> Result<()> {
    require(
        job.schema == "cec-anchor-sync-fixture-v0"
            && job.run_id.len() == 32
            && job
                .run_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b)),
        "JOB_SCHEMA",
    )?;
    id(&job.manifest_sha256)?;
    let history = job.history_directory.is_some();
    require(
        history == job.history_height.is_some()
            && job.history_height.is_none_or(|h| (1..=128).contains(&h)),
        "HISTORY_PAIR_BOUND",
    )?;
    let received = job.received_tx_id_hex.is_some();
    require(
        received == job.received_request_file.is_some() && (!received || history),
        "RECEIVED_PAIR",
    )?;
    match job.action.as_str() {
        "prepare" => {
            let sender = wallet_name(job.sender.as_deref())?;
            let recipient = wallet_name(job.recipient.as_deref())?;
            require(
                sender != recipient
                    && job.amount.is_some_and(|n| n > 0)
                    && job.payment_file.is_some()
                    && job.request_file.is_some()
                    && job.transaction_ids.is_empty(),
                "PREPARE_FIELDS",
            )?;
            require(history == received, "LATER_PREPARE_REQUIRES_RECEIVED_LINK")?;
        }
        "replay" | "inspect" => {
            require(
                job.sender.is_none()
                    && job.recipient.is_none()
                    && job.amount.is_none()
                    && job.payment_file.is_none()
                    && job.request_file.is_none()
                    && !received,
                "READ_ONLY_FIELDS",
            )?;
            require(
                if job.action == "replay" {
                    history && job.transaction_ids.is_empty()
                } else {
                    !history && job.transaction_ids.len() == 2
                },
                "ACTION_FIELDS",
            )?;
            for tx in &job.transaction_ids {
                id(tx)?;
            }
            require(
                job.transaction_ids.iter().collect::<BTreeSet<_>>().len()
                    == job.transaction_ids.len(),
                "DISTINCT_TRANSACTIONS",
            )?;
        }
        _ => return Err("ACTION"),
    }
    Ok(())
}
fn history(
    job: &Job,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    local: &Path,
) -> Result<Option<VerifiedReplay>> {
    let Some(directory) = job.history_directory.as_ref() else {
        return Ok(None);
    };
    require(
        directory.starts_with(local)
            && directory.canonicalize().map_err(|_| "HISTORY_DIRECTORY")? == *directory,
        "HISTORY_PRIVATE_SCOPE",
    )?;
    private_directory(directory)?;
    let height = job.history_height.ok_or("HISTORY_HEIGHT")?;
    let mut total = 0usize;
    let mut hashes = BTreeMap::new();
    for h in 1..=height {
        for (kind, bound) in [("block", 16 * 1024 * 1024), ("commit", 4 * 1024 * 1024)] {
            let path = directory.join(format!("{kind}-{h}.json"));
            let raw = read(&path, bound)?;
            total = total.checked_add(raw.len()).ok_or("HISTORY_SIZE")?;
            require(total <= 64 * 1024 * 1024, "HISTORY_TOTAL_BOUND")?;
            hashes.insert(path, sha(&raw));
        }
    }
    require(
        fs::read_dir(directory)
            .map_err(|_| "HISTORY_DIRECTORY")?
            .take(hashes.len() + 1)
            .collect::<std::io::Result<Vec<_>>>()
            .map_err(|_| "HISTORY_DIRECTORY_ENTRY")?
            .len()
            == hashes.len(),
        "EXACT_HISTORY_FILES",
    )?;
    let replay = VerifiedReplay::replay(
        genesis,
        &job.run.join("bin/cec-engine-observer"),
        &job.run.join("engine-genesis.json"),
        directory,
        height,
    )
    .map_err(|_| "SIGNED_FULL_HISTORY_REPLAY")?;
    for (path, expected) in hashes {
        require(
            sha_file(&path, 16 * 1024 * 1024)? == expected,
            "HISTORY_CHANGED_DURING_REPLAY",
        )?;
    }
    Ok(Some(replay))
}
fn ledger_result(ledger: &cec_ledger::Ledger) -> Value {
    json!({"height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),"root_hex":hex::encode(ledger.root()),
  "tree_size":ledger.tree_size(),"spent_count":ledger.spends().len(),"collected_fees_atomic":ledger.collected_fees().to_string()})
}
fn verified_bindings(
    mode: cec_ledger::Mode,
    members: &[cec_ledger::RosterMember],
    manifest: &Value,
    generated: &Value,
) -> Result<BTreeMap<String, u32>> {
    let mode = match mode {
        cec_ledger::Mode::Cec => "cec",
        cec_ledger::Mode::BftControl => "bft-control",
    };
    require(
        members.len() == 4 && manifest["mode"] == mode && generated["mode"] == mode,
        "VERIFIED_MODE_AND_ROSTER",
    )?;
    let expected = ["v000", "v001", "v002", "v003"]
        .into_iter()
        .collect::<BTreeSet<_>>();
    for value in [manifest, generated] {
        let rows = value["validators"].as_array().ok_or("PUBLIC_VALIDATORS")?;
        require(
            rows.len() == 4
                && rows
                    .iter()
                    .map(|row| row["operator_id"].as_str())
                    .collect::<Option<BTreeSet<_>>>()
                    == Some(expected.clone()),
            "EXACT_OPERATOR_SET",
        )?;
    }
    let mut bindings = BTreeMap::new();
    let mut indices = BTreeSet::new();
    for row in generated["validators"]
        .as_array()
        .ok_or("PUBLIC_VALIDATORS")?
    {
        let key = id(row["cec_public_key_hex"]
            .as_str()
            .ok_or("OPERATOR_PUBLIC_KEY")?)?;
        let comet = id(row["comet_public_key_hex"]
            .as_str()
            .ok_or("OPERATOR_NATIVE_KEY")?)?;
        let peer = row["libp2p_peer_id"]
            .as_str()
            .ok_or("OPERATOR_TRANSPORT_ID")?;
        let matches = members
            .iter()
            .enumerate()
            .filter(|(_, member)| {
                member.cec_public_key == key
                    && member.comet_public_key == comet
                    && member.transport_peer_id.to_string() == peer
            })
            .map(|(index, _)| index)
            .collect::<Vec<_>>();
        require(
            matches.len() == 1 && indices.insert(matches[0]),
            "EXACT_ROSTER_BINDING",
        )?;
        bindings.insert(
            row["operator_id"]
                .as_str()
                .ok_or("OPERATOR_NAME")?
                .to_owned(),
            matches[0] as u32,
        );
    }
    Ok(bindings)
}
fn prepare(
    job: &Job,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    replay: Option<&VerifiedReplay>,
    local: &Path,
) -> Result<Value> {
    let sender = wallet_name(job.sender.as_deref())?;
    let recipient = wallet_name(job.recipient.as_deref())?;
    let payment_file = job.payment_file.as_ref().ok_or("PAYMENT_OUTPUT")?;
    let request_file = job.request_file.as_ref().ok_or("REQUEST_OUTPUT")?;
    require(
        payment_file != request_file && payment_file != &job.output && request_file != &job.output,
        "DISTINCT_OUTPUTS",
    )?;
    private_output(payment_file, local)?;
    private_output(request_file, local)?;
    let crypto = genesis.crypto();
    let ledger = replay.map_or(genesis.ledger(), VerifiedReplay::ledger);
    let address = {
        let mut receiver = Wallet::open(
            &job.run.join("wallets").join(recipient),
            &job.run.join("keyrings").join(recipient),
        )
        .map_err(|_| "RECIPIENT_WALLET")?;
        receiver.receiver().map_err(|_| "RECIPIENT_RECEIVER")?
    };
    let amount = job.amount.ok_or("AMOUNT")?;
    let request = PaymentRequest::from_address(&address, &ledger.context().network, amount)
        .map_err(|_| "PAYMENT_REQUEST")?;
    // The receiver request is private evidence, never stdout or a public result.
    write_new(
        request_file,
        &serde_json::to_vec(&json!({"address":address,"amount":amount}))
            .map_err(|_| "REQUEST_ENCODING")?,
    )?;
    let mut wallet = Wallet::open(
        &job.run.join("wallets").join(sender),
        &job.run.join("keyrings").join(sender),
    )
    .map_err(|_| "SENDER_WALLET")?;
    match replay {
        Some(replay) => wallet
            .scan(&crypto, replay)
            .map_err(|_| "SIGNED_WALLET_SCAN")?,
        None => wallet
            .initialize_genesis(&crypto, ledger, ledger.genesis_hash())
            .map_err(|_| "WALLET_GENESIS")?,
    }
    let received = if let (Some(tx), Some(path)) =
        (&job.received_tx_id_hex, &job.received_request_file)
    {
        require(path.starts_with(local), "RECEIVED_REQUEST_PRIVATE_SCOPE")?;
        let r: PrivateRequest =
            serde_json::from_slice(&read(path, 65536)?).map_err(|_| "RECEIVED_REQUEST_ENCODING")?;
        let request = PaymentRequest::from_address(&r.address, &ledger.context().network, r.amount)
            .map_err(|_| "RECEIVED_REQUEST")?;
        let tx = id(tx)?;
        require(
            wallet
                .received_spendability(&tx, &request)
                .map_err(|_| "RECEIVED_SPENDABILITY")?,
            "EXACT_RECEIVED_OUTPUT_NOT_SPENDABLE",
        )?;
        Some((tx, request))
    } else {
        None
    };
    let payment = wallet
        .prepare_payment(&crypto, &request)
        .map_err(|_| "GENUINE_PAYMENT_PREPARE")?;
    let verified = crypto
        .verify_payment(
            payment.bytes(),
            &ledger.payment_context(),
            ledger.accepted_roots(),
        )
        .map_err(|_| "INDEPENDENT_NATIVE_PAYMENT_VERIFICATION")?;
    require(verified.tx_id() == payment.tx_id(), "PAYMENT_ID")?;
    let linked = if let Some((tx, request)) = received {
        require(
            wallet
                .received_spent_by(&crypto, &tx, &request, payment.tx_id())
                .map_err(|_| "RECEIVED_INPUT_LINK")?,
            "EXACT_RECEIVED_OUTPUT_NOT_CONSUMED",
        )?;
        true
    } else {
        false
    };
    write_new(payment_file, payment.bytes())?;
    Ok(
        json!({"tx_id_hex":hex::encode(payment.tx_id()),"payment_sha256":sha(payment.bytes()),"payment_bytes":payment.bytes().len(),
  "anchor_hex":hex::encode(verified.anchor()),"native_payment_verified":true,"received_output_consumed":linked,
  "wallet_input_lock_and_exact_payment_persisted":true,"ledger":ledger_result(ledger),"submitted":false}),
    )
}
fn inspect(
    job: &Job,
    genesis: &cec_abci::genesis::ApplicationGenesis,
    manifest: &Value,
    bindings: &BTreeMap<String, u32>,
) -> Result<Value> {
    stopped(
        &value(&job.run.join("processes.json"), 16 * 1024 * 1024)?,
        job,
    )?;
    let profile = ProfileFiles::load(&job.run.join("profile")).map_err(|_| "PROFILE")?;
    let mut rows = Vec::new();
    for name in ["v000", "v001", "v002", "v003"] {
        let signer = *bindings.get(name).ok_or("OPERATOR_ROSTER_BINDING")?;
        let identity = job.run.join(format!("validators/{name}/identity"));
        let guard = identity.join("cec-continuity.bin");
        let before = read(&guard, MAX_GUARD)?;
        complete_guard(&before)?; // Never allow production open to reconcile an incomplete test history.
        let writer = DurableWriter::open(
            WriterConfig {
                database: job.run.join(format!("validators/{name}/cec-data")),
                identity,
            },
            genesis.ledger().clone(),
            profile.artifacts(),
        )
        .map_err(|_| "STOPPED_WRITER_VERIFIED_OPEN")?;
        require(
            writer.signer_index().map_err(|_| "WRITER_SIGNER")? == signer,
            "WRITER_SIGNER_BINDING",
        )?;
        let status = writer.status().map_err(|_| "WRITER_STATUS")?;
        require(!status.signing_halted, "SIGNING_HALTED")?;
        let ledger = writer.snapshot().map_err(|_| "WRITER_SNAPSHOT")?;
        let mut artifacts = Vec::new();
        for encoded in &job.transaction_ids {
            let tx = id(encoded)?;
            let mut kinds = serde_json::Map::new();
            require(
                writer
                    .artifact("checkpoint_tx", &tx)
                    .map_err(|_| "CHECKPOINT_ARTIFACT")?
                    .is_some(),
                "TRANSACTION_NOT_CHECKPOINTED",
            )?;
            for (label, kind, phase) in [
                ("payment", ArtifactKind::Payment, None),
                ("rc", ArtifactKind::ReservationCertificate, None),
                ("receipt", ArtifactKind::Receipt, None),
                (
                    "reserve_vote",
                    ArtifactKind::ReserveVote,
                    Some(Phase::Reserve),
                ),
                (
                    "publish_vote",
                    ArtifactKind::PublishVote,
                    Some(Phase::Publish),
                ),
            ] {
                let values = writer
                    .artifacts(kind, tx, 64)
                    .map_err(|_| "STORE_ARTIFACT")?;
                if let Some(phase) = phase {
                    for raw in &values {
                        let vote = Vote::decode(raw).map_err(|_| "VOTE_DECODE")?;
                        require(
                            vote.phase == phase && vote.tx == tx && vote.signer == signer,
                            "OWN_VOTE_IDENTITY",
                        )?;
                        genesis
                            .ledger()
                            .descriptor()
                            .roster()
                            .verify_vote(&genesis.ledger().context(), &vote)
                            .map_err(|_| "STRICT_VOTE_SIGNATURE")?;
                    }
                }
                kinds.insert(
                    label.into(),
                    json!(values.iter().map(|v| sha(v)).collect::<Vec<_>>()),
                );
            }
            if name == "v003" && manifest["mode"] == "cec" && encoded == &job.transaction_ids[0] {
                require(
                    kinds["reserve_vote"]
                        .as_array()
                        .is_some_and(|v| !v.is_empty())
                        && kinds["publish_vote"]
                            .as_array()
                            .is_some_and(|v| !v.is_empty()),
                    "TARGET_OLD_SIGNED_HISTORY_MISSING",
                )?;
            }
            artifacts.push(json!({"tx_id_hex":encoded,"kinds":kinds,"checkpointed":true}));
        }
        drop(writer);
        require(
            read(&guard, MAX_GUARD)? == before,
            "INSPECTION_CHANGED_CEC_HISTORY",
        )?;
        rows.push(json!({"operator":name,"signer_index":signer,"signing_halted":false,"reserve_count":status.reserve_count,
   "durable_sequence":status.durable_sequence,"continuity_sha256":sha(&before),"ledger":ledger_result(&ledger),"artifacts":artifacts}));
    }
    Ok(
        json!({"validators":rows,"no_signing_or_admission":true,"complete_cec_history_unchanged":true,
 "physical_database_open_metadata_may_change":true}),
    )
}
fn run() -> Result<(PathBuf, Value)> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(args.len() == 2 && args[0] == "--input", "USAGE_INPUT")?;
    let job: Job =
        serde_json::from_slice(&read(&PathBuf::from(&args[1]), 65536)?).map_err(|_| "JOB_JSON")?;
    job_shape(&job)?;
    let root = Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .map_err(|_| "ROOT")?;
    let local = root
        .join(".local")
        .canonicalize()
        .map_err(|_| "LOCAL_ROOT")?;
    require(
        job.run.starts_with(&local) && job.run.canonicalize().map_err(|_| "RUN_PATH")? == job.run,
        "RUN_PRIVATE_SCOPE",
    )?;
    private_directory(&job.run)?;
    private_output(&job.output, &local)?;
    let raw = read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?;
    require(sha(&raw) == job.manifest_sha256, "MANIFEST_HASH")?;
    let manifest: Value = serde_json::from_slice(&raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["run_id"] == job.run_id
            && manifest["canonical_path"] == job.run.to_string_lossy().as_ref()
            && manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE
            && manifest["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 4)
            && manifest["native_peer_proxies"]
                .as_array()
                .is_some_and(|v| v.len() == 12),
        "FRESH_SYNC_GUARDED_N4",
    )?;
    let marker = value(&job.run.join("NATIVE-SYNC-TEST.json"), 65536)?;
    require(
        marker["schema"] == "cec-native-sync-test-v0"
            && marker["run_id"] == job.run_id
            && marker["manifest_sha256"] == job.manifest_sha256
            && !job.run.join("LOCAL-APP-TEST.json").exists(),
        "NATIVE_TEST_MARKER",
    )?;
    // One operation lock prevents helper overlap and external run lifecycle actions.
    // Live prepare/replay never opens a validator's private writer or native guard.
    let operation = open_path(&job.run.join("operation.lock"), false)?;
    operation
        .try_lock()
        .map_err(|_| "OPERATION_ALREADY_OWNED")?;
    immutable_inputs(&job, &manifest)?;
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "VERIFIED_GENESIS")?;
    let generated = value(&job.run.join("generated-public.json"), 1024 * 1024)?;
    let descriptor = genesis.ledger().descriptor();
    let bindings = verified_bindings(
        descriptor.mode(),
        descriptor.members(),
        &manifest,
        &generated,
    )?;
    let replay = history(&job, &genesis, &local)?;
    let data = match job.action.as_str() {
        "prepare" => prepare(&job, &genesis, replay.as_ref(), &local)?,
        "replay" => {
            let h = replay.as_ref().ok_or("SIGNED_HISTORY")?;
            json!({"ledger":ledger_result(h.ledger()),"native_tip_hex":hex::encode(h.native_tip()),"verified_blocks":h.blocks().len()})
        }
        "inspect" => inspect(&job, &genesis, &manifest, &bindings)?,
        _ => return Err("ACTION"),
    };
    Ok((
        job.output,
        json!({"schema":"cec-anchor-sync-fixture-result-v0","status":"PASS","action":job.action,
 "run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"mode":manifest["mode"],"data":data}),
    ))
}
fn main() {
    match run() {
        Ok((path, value)) => {
            if let Ok(raw) = serde_json::to_vec_pretty(&value)
                && write_new(&path, &raw).is_ok()
            {
                println!("ANCHOR_SYNC_FIXTURE_PASS");
                return;
            }
            eprintln!("ANCHOR_SYNC_FIXTURE_OUTPUT_FAILURE");
        }
        Err(code) => eprintln!("ANCHOR_SYNC_FIXTURE_FAILURE: {code}"),
    };
    std::process::exit(1);
}
#[cfg(test)]
mod tests {
    use super::*;
    fn valid() -> Job {
        serde_json::from_value(json!({"schema":"cec-anchor-sync-fixture-v0","run":"/private/run","run_id":"11".repeat(16),"manifest_sha256":"22".repeat(32),
 "action":"prepare","output":"/private/result","sender":"alice","recipient":"bob","amount":5,"payment_file":"/private/payment","request_file":"/private/request"})).unwrap()
    }
    #[test]
    fn later_prepare_requires_exact_received_history_pair() {
        let mut j = valid();
        assert!(job_shape(&j).is_ok());
        j.history_directory = Some("/private/blocks".into());
        assert!(job_shape(&j).is_err());
        j.history_height = Some(2);
        assert!(job_shape(&j).is_err());
        j.received_tx_id_hex = Some("33".repeat(32));
        assert!(job_shape(&j).is_err());
        j.received_request_file = Some("/private/received".into());
        assert!(job_shape(&j).is_ok());
        j.history_height = Some(129);
        assert!(job_shape(&j).is_err());
    }
    #[test]
    fn readonly_actions_reject_wallet_and_duplicate_inputs() {
        let mut j = valid();
        j.action = "inspect".into();
        j.transaction_ids = vec!["33".repeat(32), "44".repeat(32)];
        assert!(job_shape(&j).is_err());
        j.sender = None;
        j.recipient = None;
        j.amount = None;
        j.payment_file = None;
        j.request_file = None;
        assert!(job_shape(&j).is_ok());
        j.transaction_ids[1] = j.transaction_ids[0].clone();
        assert!(job_shape(&j).is_err());
    }
    #[test]
    fn unknown_and_duplicate_fields_rejected() {
        let mut v = json!({"schema":"x","run":"/a","run_id":"b","manifest_sha256":"c","action":"replay","output":"/a/o","unsafe":true});
        assert!(serde_json::from_value::<Job>(v.clone()).is_err());
        v.as_object_mut().unwrap().remove("unsafe");
        let raw = serde_json::to_string(&v).unwrap();
        let duplicate = raw.replacen("{", "{\"schema\":\"duplicate\",", 1);
        assert!(serde_json::from_str::<Job>(&duplicate).is_err());
    }

    #[test]
    fn verified_mode_and_complete_unique_roster_cannot_be_relabelled() {
        let members = (0..4u8)
            .map(|index| cec_ledger::RosterMember {
                cec_public_key: [index; 32],
                comet_public_key: [index + 4; 32],
                transport_peer_id: libp2p_identity::PeerId::random(),
            })
            .collect::<Vec<_>>();
        let rows = members.iter().enumerate().map(|(index, member)| json!({
            "operator_id":format!("v{index:03}"),"cec_public_key_hex":hex::encode(member.cec_public_key),
            "comet_public_key_hex":hex::encode(member.comet_public_key),"libp2p_peer_id":member.transport_peer_id.to_string()
        })).collect::<Vec<_>>();
        let good = json!({"mode":"cec","validators":rows});
        let validate = |manifest: &Value, generated: &Value| {
            verified_bindings(cec_ledger::Mode::Cec, &members, manifest, generated)
        };
        assert_eq!(validate(&good, &good).unwrap()["v003"], 3);
        let mut wrong = good.clone();
        wrong["mode"] = json!("bft-control");
        assert!(validate(&wrong, &good).is_err());
        assert!(validate(&good, &wrong).is_err());
        assert!(verified_bindings(cec_ledger::Mode::BftControl, &members, &wrong, &wrong).is_ok());
        assert!(verified_bindings(cec_ledger::Mode::Cec, &members[..3], &good, &good).is_err());
        for key in [
            "operator_id",
            "cec_public_key_hex",
            "comet_public_key_hex",
            "libp2p_peer_id",
        ] {
            let mut wrong = good.clone();
            wrong["validators"][3][key] = wrong["validators"][0][key].clone();
            assert!(validate(&good, &wrong).is_err(), "{key}");
        }
        let mut wrong = good.clone();
        wrong["validators"][3]["operator_id"] = json!("v004");
        assert!(validate(&wrong, &good).is_err());
        wrong = good.clone();
        wrong["validators"]
            .as_array_mut()
            .unwrap()
            .push(rows[0].clone());
        assert!(validate(&good, &wrong).is_err());
        let mut reordered = good.clone();
        reordered["validators"].as_array_mut().unwrap().reverse();
        assert_eq!(validate(&good, &reordered).unwrap()["v003"], 3);
    }
}
