//! Test-only Ironwood publication over a preseeded conflicting partial vote.
//! Genuine T/U overlap in exactly one fixed-action nullifier. Only v003 reserves
//! U; v000-v002 reserve T and only v000 initially publishes its valid q3 RC.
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
        unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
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
const MAX_FORK_JOURNAL: usize = 1024 * 1024;
const CANDIDATE: &str = "0e30afedccc3c8f1fd22ecb2d902d11aa2b51d2486a829d6de42c870b68c71e1";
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
    conflicting_amount: Option<u64>,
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
    conflicting_tx_id_hex: String,
    conflicting_payment_sha256: String,
    real_input_selection_verified: bool,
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
    reserve_vote_records: BTreeMap<String, String>,
    reserved_tx_id_hex: String,
    reserve_vote_hex: String,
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

fn exact_names(directory: &Path, names: &[&str]) -> Result<()> {
    private_directory(directory)?;
    let held = open_path(directory, true)?;
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", held.as_raw_fd()));
    let entries = fs::read_dir(anchored).map_err(|_| "FORK_DIRECTORY_READ")?;
    let mut actual = BTreeSet::new();
    for entry in entries.take(names.len() + 1) {
        actual.insert(entry.map_err(|_| "FORK_DIRECTORY_ENTRY")?.file_name());
    }
    let expected = names
        .iter()
        .map(|name| std::ffi::OsString::from(*name))
        .collect();
    require(actual == expected, "EXACT_FORK_SOURCE_FILES")
}

fn create_private_directory(path: &Path) -> Result<()> {
    private_output(path, path.parent().ok_or("FORK_PARENT")?)?;
    let parent = open_path(path.parent().ok_or("FORK_PARENT")?, true)?;
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .join(path.file_name().ok_or("FORK_NAME")?);
    fs::DirBuilder::new()
        .mode(0o700)
        .create(anchored)
        .map_err(|_| "FORK_DIRECTORY_CREATE")?;
    parent.sync_all().map_err(|_| "FORK_PARENT_SYNC")?;
    private_directory(path)
}

fn fresh_wallet_files(wallet: &Path, keyring: &Path) -> Result<()> {
    exact_names(wallet, &["wallet.age"])?;
    exact_names(keyring, &["identity.txt", "current-head", "writer.lock"])?;
    read(&wallet.join("wallet.age"), MAX_FORK_JOURNAL)?;
    for (name, limit) in [
        ("identity.txt", 256),
        ("current-head", 256),
        ("writer.lock", 0),
    ] {
        read(&keyring.join(name), limit)?;
    }
    Ok(())
}

fn fork_sender(wallet: &Wallet, keyring: &Path, directory: &Path) -> Result<Wallet> {
    // The caller retains this original Wallet and therefore its actual wrapping
    // keyring writer lock through export, restoration and both preparations.
    // This intentional malicious-sender fixture copies no validator material.
    const FILES: [(&str, usize); 3] = [
        ("identity.txt", 256),
        ("current-head", 256),
        ("writer.lock", 0),
    ];
    exact_names(keyring, &["identity.txt", "current-head", "writer.lock"])?;
    let archive = directory.join("fork-sender-journal.age");
    let destination = directory.join("fork-keyring");
    let restored = directory.join("fork-wallet");
    for path in [&archive, &destination, &restored] {
        private_output(path, directory)?;
    }
    let originals = FILES
        .iter()
        .map(|(name, limit)| read(&keyring.join(name), *limit))
        .collect::<Result<Vec<_>>>()?;
    wallet
        .export_journal(&archive)
        .map_err(|_| "EXACT_JOURNAL_EXPORT")?;
    read(&archive, MAX_FORK_JOURNAL)?;
    create_private_directory(&destination)?;
    for ((name, _), raw) in FILES.iter().zip(&originals) {
        write_new(&destination.join(name), raw)?;
    }
    let fork = Wallet::restore_journal(&restored, &destination, &archive)
        .map_err(|_| "PRODUCTION_JOURNAL_RESTORE")?;
    require(
        read(&restored.join("wallet.age"), MAX_FORK_JOURNAL)? == read(&archive, MAX_FORK_JOURNAL)?,
        "RESTORED_EXACT_JOURNAL",
    )?;
    for ((name, limit), original) in FILES.iter().zip(&originals) {
        require(
            read(&keyring.join(name), *limit)? == *original
                && read(&destination.join(name), *limit)? == *original,
            "FORK_CHANGED_SOURCE_OR_WRAPPING_IDENTITY",
        )?;
    }
    exact_names(keyring, &["identity.txt", "current-head", "writer.lock"])?;
    exact_names(
        &destination,
        &["identity.txt", "current-head", "writer.lock"],
    )?;
    exact_names(&restored, &["wallet.age"])?;
    Ok(fork)
}

fn balance_matches(balance: &cec_wallet::Balances, spendable: u128, pending: u128) -> bool {
    balance.spendable == spendable
        && balance.pending == pending
        && balance.final_not_yet_spendable == 0
        && balance.guarded == 0
}

fn require_funding(wallet: &Wallet, spendable: u128, pending: u128) -> Result<()> {
    require(
        balance_matches(
            &wallet.balances().map_err(|_| "FIXTURE_WALLET_BALANCE")?,
            spendable,
            pending,
        ),
        "FIXTURE_REAL_INPUT_SELECTION",
    )
}

fn exact_conflict(tx: Id, t: &[Id], ux: Id, u: &[Id]) -> Result<(Id, Id)> {
    require(tx != ux, "DISTINCT_GENUINE_TRANSACTIONS")?;
    require(
        t.len() == 2 && u.len() == 2 && t[0] != t[1] && u[0] != u[1],
        "TWO_DISTINCT_ACTION_NULLIFIERS",
    )?;
    let shared = u
        .iter()
        .filter(|nf| t.contains(nf))
        .copied()
        .collect::<Vec<_>>();
    let unshared = u
        .iter()
        .filter(|nf| !t.contains(nf))
        .copied()
        .collect::<Vec<_>>();
    require(
        shared.len() == 1 && unshared.len() == 1,
        "EXACT_ONE_NULLIFIER_CONFLICT",
    )?;
    Ok((shared[0], unshared[0]))
}

fn reserve_map(tx: Id, nullifiers: &[Id]) -> BTreeMap<String, String> {
    nullifiers
        .iter()
        .map(|nf| (hex::encode(nf), hex::encode(tx)))
        .collect()
}

fn exact_reservation_history(
    image: &Image,
    prior: &BTreeMap<String, String>,
    expected: &BTreeMap<String, String>,
) -> Result<()> {
    require(
        expected.len() == 2 && prior == expected && family(image, "reserve_history")? == *expected,
        "EXACT_IMMUTABLE_RESERVATION_HISTORY",
    )
}

fn exact_certified_ownership(
    image: &Image,
    genesis_spends: &BTreeMap<Id, Id>,
    published: Option<(Id, &[Id])>,
) -> Result<()> {
    let committed = genesis_spends
        .iter()
        .map(|(nf, tx)| (hex::encode(nf), hex::encode(tx)))
        .collect::<BTreeMap<_, _>>();
    let mut expected = committed.clone();
    if let Some((tx, nullifiers)) = published {
        for nf in nullifiers {
            require(
                expected.insert(hex::encode(nf), hex::encode(tx)).is_none(),
                "NEW_PAYMENT_NULLIFIER_ALREADY_COMMITTED",
            )?;
        }
    }
    require(
        family(image, "certified_owner")? == expected
            && family(image, "checkpoint_spends")? == committed,
        "EXACT_CERTIFIED_AND_COMMITTED_OWNERSHIP",
    )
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
fn pristine_history(image: &Image, genesis_spends: &BTreeMap<Id, Id>) -> Result<()> {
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
fn active_profile(job: &Job, manifest: &Value) -> Result<()> {
    // This public query verifies the embedded active lock/key/Cargo closure;
    // it creates neither a key nor a proof and offers no legacy fallback.
    let active = cec_lab::profile_identity().map_err(|_| "QUALIFIED_ACTIVE_PROFILE")?;
    require(
        active["profile_name"] == "CEC-IRONWOOD-V3"
            && active["profile_id_hex"] == manifest["profile_id_hex"]
            && active["driver_sha256"] == manifest["driver_sha256"]
            && active["driver_sha256"] == manifest["binaries"]["driver"]["sha256"],
        "ACTIVE_PROFILE_AND_DRIVER_IDENTITY",
    )?;
    for name in [
        "crypto-profile.json",
        "crypto-lock.json",
        "verification-key.bin",
        "Cargo.lock",
    ] {
        require(
            sha_file(&job.run.join("profile").join(name), 1024 * 1024 * 1024)?
                == active["artifact_sha256"][name]
                    .as_str()
                    .ok_or("ACTIVE_ARTIFACT_HASH")?,
            "RUN_ACTIVE_PROFILE_ARTIFACTS",
        )?;
    }
    Ok(())
}
fn fixture_genesis(genesis: &ApplicationGenesis) -> Result<()> {
    require(
        genesis.ledger().height() == 0
            && genesis.ledger().tree_size() == 2
            && genesis.ledger().commitments().len() == 2
            && genesis.ledger().issued() == 200
            && genesis.ledger().burned() == 0
            && genesis.ledger().applied().is_empty()
            && genesis.ledger().committed_payments().is_empty()
            && genesis.ledger().payment_context().fee == 1,
        "EXACT_TWO_NOTE_GENESIS_FUNDING",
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
            && ledger.burned() == original.burned()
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
struct Payments {
    t: VerifiedPayment,
    u: VerifiedPayment,
}
fn verify_payments(genesis: &ApplicationGenesis, t: &[u8], u: &[u8]) -> Result<Payments> {
    let crypto = genesis.crypto();
    let context = genesis.ledger().payment_context();
    let roots = genesis.ledger().accepted_roots();
    let t = crypto
        .verify_payment(t, &context, roots)
        .map_err(|_| "NATIVE_T_VERIFICATION")?;
    let u = crypto
        .verify_payment(u, &context, roots)
        .map_err(|_| "NATIVE_U_VERIFICATION")?;
    exact_conflict(*t.tx_id(), t.nullifiers(), *u.tx_id(), u.nullifiers())?;
    require(
        t.anchor() == &genesis.ledger().root() && u.anchor() == t.anchor(),
        "EXACT_GENESIS_PAYMENT_ANCHORS",
    )?;
    Ok(Payments { t, u })
}
fn public_result(
    job: &Job,
    genesis: &ApplicationGenesis,
    payments: &Payments,
    rc: &[u8],
    pre_hash: &str,
    ops: &[Operator],
) -> Value {
    json!({"schema":"cec-publication-conflict-fixture-result-v0","status":"PASS","action":job.action,
        "run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"config_hash_hex":hex::encode(genesis.ledger().context().config),
        "tx_id_hex":hex::encode(payments.t.tx_id()),"payment_sha256":sha(payments.t.bytes()),"payment_bytes":payments.t.bytes().len(),
        "conflicting_tx_id_hex":hex::encode(payments.u.tx_id()),"conflicting_payment_sha256":sha(payments.u.bytes()),
        "conflicting_payment_bytes":payments.u.bytes().len(),"exactly_one_overlapping_nullifier":true,
        "real_input_overlap_seed_evidence":true,
        "rc_sha256":sha(rc),"rc_bytes":rc.len(),"pre_state_sha256":pre_hash,
        "operator_signer_indexes":ops.iter().map(|o|(o.name.clone(),o.signer)).collect::<BTreeMap<_,_>>(),
        "root_hex":hex::encode(genesis.ledger().root()),"tree_size":genesis.ledger().tree_size(),
        "no_receipt_constructed":true,"scope":"preseeded_partial_conflict_publication"})
}
fn artifact_path(job: &Job, operator: &str, kind: &str) -> PathBuf {
    job.artifact_directory
        .join(format!("api-{operator}-{kind}.bin"))
}
struct LoadedArtifacts {
    pre: PreState,
    payments: Payments,
    rc: Vec<u8>,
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
        pre.schema == "cec-publication-conflict-pre-state-v0"
            && pre.run_id == job.run_id
            && pre.manifest_sha256 == job.manifest_sha256
            && pre.config_hash_hex == hex::encode(genesis.ledger().context().config)
            && pre.real_input_selection_verified
            && pre.members.len() == 4,
        "PRE_STATE_CONTEXT",
    )?;
    let t = read(
        &job.artifact_directory.join("exact-payment.bin"),
        MAX_ARTIFACT,
    )?;
    let u = read(
        &job.artifact_directory.join("exact-conflicting-payment.bin"),
        MAX_ARTIFACT,
    )?;
    let rc = read(&job.artifact_directory.join("exact-rc.bin"), MAX_ARTIFACT)?;
    require(
        sha(&t) == pre.payment_sha256
            && sha(&u) == pre.conflicting_payment_sha256
            && sha(&rc) == pre.rc_sha256,
        "EXACT_SEEDED_ARTIFACTS",
    )?;
    let payments = verify_payments(genesis, &t, &u)?;
    require(
        hex::encode(payments.t.tx_id()) == pre.tx_id_hex
            && hex::encode(payments.u.tx_id()) == pre.conflicting_tx_id_hex,
        "PRE_STATE_TRANSACTIONS",
    )?;
    let mut reserve_votes = Vec::new();
    for (operator, prior) in ops.iter().zip(&pre.members) {
        let reserved = if operator.name == "v003" {
            &payments.u
        } else {
            &payments.t
        };
        require(
            operator.name == prior.operator
                && operator.signer == prior.signer_index
                && hex::encode(operator.key) == prior.cec_public_key_hex
                && operator.transport == prior.transport_peer_id
                && prior.reserve_count == 1
                && prior.reserved_tx_id_hex == hex::encode(reserved.tx_id())
                && prior.reserve_history == reserve_map(*reserved.tx_id(), reserved.nullifiers())
                && prior.reserve_vote_records.len() == 1
                && prior
                    .reserve_vote_records
                    .contains_key(&prior.reserved_tx_id_hex)
                && prior.publish_vote_hex.is_some() == (operator.name == "v000"),
            "PRE_STATE_OPERATOR_BINDING",
        )?;
        let vote = checked_vote(
            &hex::decode(&prior.reserve_vote_hex).map_err(|_| "PRE_STATE_VOTE_ENCODING")?,
            Phase::Reserve,
            *reserved.tx_id(),
            operator,
            genesis,
        )?;
        if operator.name != "v003" {
            reserve_votes.push(vote);
        }
        if let Some(published) = &prior.publish_vote_hex {
            checked_vote(
                &hex::decode(published).map_err(|_| "PRE_STATE_VOTE_ENCODING")?,
                Phase::Publish,
                *payments.t.tx_id(),
                operator,
                genesis,
            )?;
        }
    }
    let certificate = Certificate::decode(&rc, genesis.ledger().descriptor().roster())
        .map_err(|_| "RC_ENCODING")?;
    require(
        certificate.phase() == Phase::Reserve && certificate.tx_id() == *payments.t.tx_id(),
        "RC_IDENTITY",
    )?;
    certificate
        .verify(
            &genesis.ledger().context(),
            genesis.ledger().descriptor().roster(),
        )
        .map_err(|_| "RC_SIGNATURES")?;
    let original = Certificate::collect(
        &genesis.ledger().context(),
        genesis.ledger().descriptor().roster(),
        Phase::Reserve,
        *payments.t.tx_id(),
        &reserve_votes,
    )
    .map_err(|_| "ORIGINAL_Q3_RESERVATIONS")?;
    require(
        original.encode().map_err(|_| "RC_ENCODE")? == rc,
        "EXACT_ORIGINAL_Q3_RC",
    )?;
    Ok(LoadedArtifacts {
        pre,
        payments,
        rc,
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
        pristine_history(&complete_guard(&guard)?, genesis.ledger().spends())?;
    }
    for name in [
        "exact-payment.bin",
        "exact-conflicting-payment.bin",
        "exact-rc.bin",
        "pre-state.json",
        "fork-sender-journal.age",
        "fork-keyring",
        "fork-wallet",
    ] {
        private_output(&job.artifact_directory.join(name), &job.artifact_directory)?;
    }
    let sender = wallet_name(job.sender.as_deref())?;
    let recipient = wallet_name(job.recipient.as_deref())?;
    require(sender != recipient, "DISTINCT_WALLETS")?;
    let amount = job.amount.ok_or("PAYMENT_AMOUNT")?;
    let conflicting_amount = job.conflicting_amount.ok_or("CONFLICTING_PAYMENT_AMOUNT")?;
    require(
        amount == 40 && conflicting_amount == 150 && genesis.ledger().payment_context().fee == 1,
        "DECLARED_CONFLICT_PAYMENT_AMOUNTS_AND_FEE",
    )?;
    fresh_wallet_files(
        &job.run.join("wallets").join(recipient),
        &job.run.join("keyrings").join(recipient),
    )?;
    let address = {
        let mut recipient_wallet = Wallet::open(
            &job.run.join("wallets").join(recipient),
            &job.run.join("keyrings").join(recipient),
        )
        .map_err(|_| "RECIPIENT_WALLET")?;
        recipient_wallet
            .receiver()
            .map_err(|_| "RECIPIENT_ADDRESS")?
    };
    let request = |value| {
        PaymentRequest::from_address(&address, &genesis.ledger().context().network, value)
            .map_err(|_| "PAYMENT_REQUEST")
    };
    let sender_directory = job.run.join("wallets").join(sender);
    let sender_keyring = job.run.join("keyrings").join(sender);
    fresh_wallet_files(&sender_directory, &sender_keyring)?;
    let mut wallet =
        Wallet::open(&sender_directory, &sender_keyring).map_err(|_| "SENDER_WALLET")?;
    wallet
        .initialize_genesis(
            &genesis.crypto(),
            genesis.ledger(),
            genesis.ledger().genesis_hash(),
        )
        .map_err(|_| "WALLET_GENESIS")?;
    require(
        wallet.pending_ids().next().is_none(),
        "UNUSED_SENDER_JOURNAL",
    )?;
    require_funding(&wallet, 200, 0)?;
    let mut conflicting_wallet = fork_sender(&wallet, &sender_keyring, &job.artifact_directory)?;
    conflicting_wallet
        .initialize_genesis(
            &genesis.crypto(),
            genesis.ledger(),
            genesis.ledger().genesis_hash(),
        )
        .map_err(|_| "FORK_WALLET_GENESIS")?;
    require(
        conflicting_wallet.pending_ids().next().is_none(),
        "UNUSED_FORK_JOURNAL",
    )?;
    require_funding(&conflicting_wallet, 200, 0)?;
    // With the declared [100,100], fee 1 and amounts 40/150, production input
    // selection uses one positive note for T and both for U. The protocol sees
    // both fixed-action nullifiers in each; actual overlap is checked below.
    let t = wallet
        .prepare_payment(&genesis.crypto(), &request(amount)?)
        .map_err(|_| "GENUINE_T_PREPARE")?;
    let u = conflicting_wallet
        .prepare_payment(&genesis.crypto(), &request(conflicting_amount)?)
        .map_err(|_| "GENUINE_U_PREPARE")?;
    // U's at-most-two positive inputs exhaust the same original funding set;
    // T locks one 100-valued note from that exact cloned set. These production
    // balance checks bind the overlap to a real input without exposing notes.
    require_funding(&wallet, 100, 100)?;
    require_funding(&conflicting_wallet, 0, 200)?;
    let payments = verify_payments(genesis, t.bytes(), u.bytes())?;
    let tx = *payments.t.tx_id();
    let ux = *payments.u.tx_id();
    require(&tx == t.tx_id() && &ux == u.tx_id(), "PAYMENT_IDS")?;
    require(
        wallet.pending_ids().collect::<Vec<_>>() == vec![tx]
            && conflicting_wallet.pending_ids().collect::<Vec<_>>() == vec![ux]
            && wallet.retry(&tx).map_err(|_| "T_JOURNAL_RETRY")?.bytes() == t.bytes()
            && conflicting_wallet
                .retry(&ux)
                .map_err(|_| "U_JOURNAL_RETRY")?
                .bytes()
                == u.bytes(),
        "EXACT_DURABLE_WALLET_INPUT_LOCKS",
    )?;
    write_new(&job.artifact_directory.join("exact-payment.bin"), t.bytes())?;
    write_new(
        &job.artifact_directory.join("exact-conflicting-payment.bin"),
        u.bytes(),
    )?;
    // Preseed the fourth validator's genuine immutable conflicting partial
    // reservation first. No call to reserve(T) is made under that validator.
    vote_outcome(
        writers[3]
            .reserve(u.bytes())
            .map_err(|_| "DURABLE_CONFLICTING_RESERVE")?,
        Phase::Reserve,
        ux,
        &ops[3],
        genesis,
    )?;
    let mut votes = Vec::new();
    for (operator, writer) in ops.iter().zip(writers).take(3) {
        votes.push(vote_outcome(
            writer.reserve(t.bytes()).map_err(|_| "DURABLE_RESERVE")?,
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
            .publish(t.bytes(), &rc)
            .map_err(|_| "SINGLE_DURABLE_PUBLISH")?,
        Phase::Publish,
        tx,
        &ops[0],
        genesis,
    )?;
    let mut members = Vec::new();
    for (operator, writer) in ops.iter().zip(writers) {
        let conflicting = operator.name == "v003";
        let reserved = if conflicting {
            &payments.u
        } else {
            &payments.t
        };
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        require(
            status.reserve_count == 1 && !status.signing_halted,
            "EXACT_SEEDED_RESERVATION_COUNTS",
        )?;
        no_monetary_change(writer, genesis)?;
        let image = complete_guard(&read(
            &job.run
                .join("validators")
                .join(&operator.name)
                .join("identity/cec-continuity.bin"),
            MAX_GUARD,
        )?)?;
        let history = family(&image, "reserve_history")?;
        let expected = reserve_map(*reserved.tx_id(), reserved.nullifiers());
        exact_reservation_history(&image, &history, &expected)?;
        let vote_records = family(&image, "reserve_votes")?;
        require(
            vote_records.len() == 1
                && vote_records.contains_key(&hex::encode(reserved.tx_id()))
                && family(&image, "tx")?.len() == 1
                && family(&image, "publish_votes")?.len() == usize::from(operator.name == "v000")
                && family(&image, "rc")?.len() == usize::from(operator.name == "v000")
                && family(&image, "receipts")?.is_empty()
                && family(&image, "checkpoint_tx")?.is_empty()
                && family(&image, "evidence")?.is_empty(),
            "SEEDED_HISTORY_SHAPE",
        )?;
        let certified =
            (operator.name == "v000").then_some((tx, payments.t.nullifiers().as_slice()));
        exact_certified_ownership(&image, genesis.ledger().spends(), certified)?;
        for nf in reserved.nullifiers() {
            require(
                writer
                    .artifact("reserve_history", nf)
                    .map_err(|_| "RESERVE_HISTORY")?
                    == Some(reserved.tx_id().to_vec()),
                "EXACT_SEEDED_RESERVE_HISTORY",
            )?;
        }
        let reserve = one(writer, ArtifactKind::ReserveVote, *reserved.tx_id())?
            .ok_or("SEEDED_RESERVE_VOTE")?;
        checked_vote(
            &reserve,
            Phase::Reserve,
            *reserved.tx_id(),
            operator,
            genesis,
        )?;
        let other_tx = if conflicting { tx } else { ux };
        require(
            one(writer, ArtifactKind::ReserveVote, other_tx)?.is_none(),
            "NO_CONFLICTING_SECOND_RESERVE",
        )?;
        let publish = one(writer, ArtifactKind::PublishVote, tx)?;
        require(
            publish.is_some() == (operator.name == "v000"),
            "SINGLE_INITIAL_PUBLISHER",
        )?;
        if let Some(raw) = &publish {
            checked_vote(raw, Phase::Publish, tx, operator, genesis)?;
        }
        require(
            one(writer, ArtifactKind::Payment, tx)?
                == if conflicting {
                    None
                } else {
                    Some(t.bytes().to_vec())
                }
                && one(writer, ArtifactKind::Payment, ux)?
                    == if conflicting {
                        Some(u.bytes().to_vec())
                    } else {
                        None
                    }
                && one(writer, ArtifactKind::ReservationCertificate, tx)?
                    == if operator.name == "v000" {
                        Some(rc.clone())
                    } else {
                        None
                    },
            "EXACT_SEEDED_PAYMENT_AND_RC_STORAGE",
        )?;
        for id in [tx, ux] {
            require(
                one(writer, ArtifactKind::Receipt, id)?.is_none()
                    && writer
                        .artifact("checkpoint_tx", &id)
                        .map_err(|_| "CHECKPOINT_ARTIFACT")?
                        .is_none(),
                "NO_SEEDED_RECEIPT_OR_CHECKPOINT",
            )?;
        }
        require(
            one(writer, ArtifactKind::ReservationCertificate, ux)?.is_none()
                && one(writer, ArtifactKind::PublishVote, ux)?.is_none(),
            "NO_U_CERTIFICATE_OR_PUBLICATION",
        )?;
        members.push(PreMember {
            operator: operator.name.clone(),
            signer_index: operator.signer,
            cec_public_key_hex: hex::encode(operator.key),
            transport_peer_id: operator.transport.clone(),
            reserve_count: 1,
            reserve_history: history,
            reserve_vote_records: vote_records,
            reserved_tx_id_hex: hex::encode(reserved.tx_id()),
            reserve_vote_hex: hex::encode(reserve),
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
        schema: "cec-publication-conflict-pre-state-v0".into(),
        run_id: job.run_id.clone(),
        manifest_sha256: job.manifest_sha256.clone(),
        config_hash_hex: manifest["config_hash_hex"]
            .as_str()
            .ok_or("CONFIG_HASH")?
            .into(),
        tx_id_hex: hex::encode(tx),
        payment_sha256: sha(t.bytes()),
        conflicting_tx_id_hex: hex::encode(ux),
        conflicting_payment_sha256: sha(u.bytes()),
        real_input_selection_verified: true,
        rc_sha256: sha(&rc),
        members,
    };
    let raw = serde_json::to_vec_pretty(&pre).map_err(|_| "PRE_STATE_ENCODE")?;
    write_new(&job.artifact_directory.join("pre-state.json"), &raw)?;
    let mut result = public_result(job, genesis, &payments, &rc, &sha(&raw), ops);
    result["seed_reserve_operators"] = json!(["v000", "v001", "v002"]);
    result["seed_conflicting_reserve_operator"] = json!("v003");
    result["seed_publisher"] = json!("v000");
    result["wallet_input_locks_and_exact_payments_persisted"] = json!(true);
    result["conflicting_nonoverlap_reservation_retained"] = json!(true);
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
        payments,
        rc,
        hash,
    } = load_pre(job, genesis, ops)?;
    let tx = *payments.t.tx_id();
    let ux = *payments.u.tx_id();
    let (_, u_only) = exact_conflict(tx, payments.t.nullifiers(), ux, payments.u.nullifiers())?;
    let live = verify_live(job, genesis, ops, payments.t.bytes(), &rc, tx)?;
    let mut rows = Vec::new();
    for (((operator, writer), prior), guard) in
        ops.iter().zip(writers).zip(&pre.members).zip(guards)
    {
        let conflicting = operator.name == "v003";
        let reserved = if conflicting {
            &payments.u
        } else {
            &payments.t
        };
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        let ledger = writer.snapshot().map_err(|_| "STORE_LEDGER")?;
        require(
            !status.signing_halted
                && status.reserve_count == 1
                && status.reserve_count == prior.reserve_count,
            "RESERVATION_COUNT_CHANGED",
        )?;
        no_monetary_change(writer, genesis)?;
        let image = complete_guard(guard)?;
        exact_reservation_history(
            &image,
            &prior.reserve_history,
            &reserve_map(*reserved.tx_id(), reserved.nullifiers()),
        )?;
        require(
            family(&image, "reserve_votes")? == prior.reserve_vote_records
                && family(&image, "publish_votes")?.len() == 1
                && family(&image, "rc")?.len() == 1
                && family(&image, "tx")?.len() == if conflicting { 2 } else { 1 }
                && family(&image, "receipts")?.is_empty()
                && family(&image, "checkpoint_tx")?.is_empty()
                && family(&image, "evidence")?.is_empty(),
            "RETAINED_IMMUTABLE_HISTORY_CHANGED",
        )?;
        exact_certified_ownership(
            &image,
            genesis.ledger().spends(),
            Some((tx, payments.t.nullifiers().as_slice())),
        )?;
        let reserve = one(writer, ArtifactKind::ReserveVote, *reserved.tx_id())?
            .ok_or("RETAINED_ORIGINAL_RESERVE_VOTE")?;
        checked_vote(
            &reserve,
            Phase::Reserve,
            *reserved.tx_id(),
            operator,
            genesis,
        )?;
        require(
            hex::encode(&reserve) == prior.reserve_vote_hex,
            "ORIGINAL_RESERVE_VOTE_CHANGED",
        )?;
        let other_tx = if conflicting { tx } else { ux };
        require(
            one(writer, ArtifactKind::ReserveVote, other_tx)?.is_none(),
            "CONFLICTING_RESERVE_VOTE_CREATED",
        )?;
        for nf in reserved.nullifiers() {
            require(
                writer
                    .artifact("reserve_history", nf)
                    .map_err(|_| "RESERVE_HISTORY")?
                    == Some(reserved.tx_id().to_vec()),
                "ORIGINAL_RESERVE_OWNER_CHANGED",
            )?;
        }
        if conflicting {
            require(
                writer
                    .artifact("reserve_history", &u_only)
                    .map_err(|_| "U_ONLY_RESERVE")?
                    == Some(ux.to_vec())
                    && !family(&image, "certified_owner")?.contains_key(&hex::encode(u_only)),
                "U_NONOVERLAP_RESERVATION_NOT_FREED_OR_CERTIFIED",
            )?;
        }
        require(
            one(writer, ArtifactKind::Payment, tx)? == Some(payments.t.bytes().to_vec())
                && one(writer, ArtifactKind::ReservationCertificate, tx)? == Some(rc.clone())
                && one(writer, ArtifactKind::Payment, ux)?
                    == if conflicting {
                        Some(payments.u.bytes().to_vec())
                    } else {
                        None
                    },
            "RETAINED_EXACT_T_U_AND_RC_ARTIFACTS",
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
            one(writer, ArtifactKind::ReservationCertificate, ux)?.is_none()
                && one(writer, ArtifactKind::PublishVote, ux)?.is_none(),
            "UNEXPECTED_U_CERTIFICATE_OR_PUBLICATION",
        )?;
        for id in [tx, ux] {
            require(
                one(writer, ArtifactKind::Receipt, id)?.is_none()
                    && writer
                        .artifact("checkpoint_tx", &id)
                        .map_err(|_| "CHECKPOINT_ARTIFACT")?
                        .is_none(),
                "UNEXPECTED_RECEIPT_OR_CHECKPOINT",
            )?;
        }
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
        rows.push(
            json!({"operator":operator.name,"signer_index":operator.signer,
            "reserve_count":status.reserve_count,"height":ledger.height(),
            "original_complete_reserve_history_and_vote_records_unchanged":true,
            "original_signed_reserve_vote_unchanged":true,"own_publication_retained":true,
            "exact_T_certified_ownership":true,"conflicting_partial_operator":conflicting,
            "u_nonoverlap_reservation_retained":if conflicting {Some(true)} else {None},
            "no_receipt":true,"no_checkpoint_entry":true,"continuity_unchanged":true}),
        );
    }
    let mut result = public_result(job, genesis, &payments, &rc, &hash, ops);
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
        job.schema == "cec-publication-conflict-fixture-v0"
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
    active_profile(&job, &manifest)?;
    let marker = value(&job.run.join("PUBLICATION-CONFLICT-TEST.json"), 65536)?;
    require(
        marker["schema"] == "cec-publication-conflict-test-v0"
            && marker["run_id"] == job.run_id
            && marker["manifest_sha256"] == job.manifest_sha256
            && !job.run.join("LOCAL-APP-TEST.json").exists(),
        "NATIVE_ELIGIBLE_TEST_MARKER",
    )?;
    if job.action != "seed" {
        require(
            job.sender.is_none()
                && job.recipient.is_none()
                && job.amount.is_none()
                && job.conflicting_amount.is_none()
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
    fixture_genesis(&genesis)?;
    let ops = operators(&job, &manifest, &genesis)?;
    if job.action == "verify" {
        let LoadedArtifacts {
            payments, rc, hash, ..
        } = load_pre(&job, &genesis, &ops)?;
        let rows = verify_live(
            &job,
            &genesis,
            &ops,
            payments.t.bytes(),
            &rc,
            *payments.t.tx_id(),
        )?;
        let mut result = public_result(&job, &genesis, &payments, &rc, &hash, &ops);
        result["validators"] = json!(rows);
        result["native_T_and_U_proofs_rc_and_all_four_own_votes_verified"] = json!(true);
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
                println!("PUBLICATION_CONFLICT_FIXTURE_PASS");
                return;
            }
            eprintln!("PUBLICATION_CONFLICT_FIXTURE_OUTPUT_FAILURE");
        }
        Err(code) => eprintln!("PUBLICATION_CONFLICT_FIXTURE_FAILURE: {code}"),
    }
    std::process::exit(1);
}

#[cfg(test)]
mod tests {
    use super::{
        Image, balance_matches, complete_guard, domain, exact_certified_ownership, exact_conflict,
        exact_reservation_history, family, pristine_history, reserve_map,
    };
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
        let genesis_spends = BTreeMap::from([([0x11; 32], [0x33; 32]), ([0x22; 32], [0x33; 32])]);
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

    #[test]
    fn conflict_requires_distinct_transactions_and_exactly_one_of_two_nullifiers() {
        let t = [[0x11; 32], [0x22; 32]];
        let u = [[0x11; 32], [0x33; 32]];
        assert_eq!(
            exact_conflict([0x44; 32], &t, [0x55; 32], &u),
            Ok(([0x11; 32], [0x33; 32]))
        );
        assert_eq!(
            exact_conflict([0x44; 32], &t, [0x44; 32], &u),
            Err("DISTINCT_GENUINE_TRANSACTIONS")
        );
        for invalid in [t, [[0x66; 32], [0x77; 32]]] {
            assert_eq!(
                exact_conflict([0x44; 32], &t, [0x55; 32], &invalid),
                Err("EXACT_ONE_NULLIFIER_CONFLICT")
            );
        }
        assert_eq!(
            exact_conflict([0x44; 32], &t, [0x55; 32], &[[0x11; 32]; 2]),
            Err("TWO_DISTINCT_ACTION_NULLIFIERS")
        );
        assert_eq!(
            exact_conflict([0x44; 32], &t[..1], [0x55; 32], &u),
            Err("TWO_DISTINCT_ACTION_NULLIFIERS")
        );
    }

    fn insert_rows(image: &mut Image, name: &str, rows: &BTreeMap<String, String>) {
        let index = cec_store::COLUMN_FAMILIES
            .iter()
            .position(|family| *family == name)
            .expect("known family") as u8;
        for (key, value) in rows {
            image.insert(
                (index, hex::decode(key).expect("public hex")),
                hex::decode(value).expect("public hex"),
            );
        }
    }

    #[test]
    fn complete_partial_history_keeps_shared_and_unshared_input_without_extra_reservations() {
        let expected = reserve_map([0x55; 32], &[[0x11; 32], [0x33; 32]]);
        let mut image = Image::new();
        insert_rows(&mut image, "reserve_history", &expected);
        assert_eq!(
            exact_reservation_history(&image, &expected, &expected),
            Ok(())
        );
        let mut missing = expected.clone();
        missing.remove(&hex::encode([0x33; 32]));
        let mut overwritten = expected.clone();
        overwritten.insert(hex::encode([0x11; 32]), hex::encode([0x44; 32]));
        let mut added = expected.clone();
        added.insert(hex::encode([0x22; 32]), hex::encode([0x44; 32]));
        for bad in [missing, overwritten, added] {
            let mut changed = Image::new();
            insert_rows(&mut changed, "reserve_history", &bad);
            assert_eq!(
                exact_reservation_history(&changed, &expected, &expected),
                Err("EXACT_IMMUTABLE_RESERVATION_HISTORY")
            );
            assert_eq!(
                exact_reservation_history(&image, &bad, &expected),
                Err("EXACT_IMMUTABLE_RESERVATION_HISTORY")
            );
        }
    }

    #[test]
    fn certified_ownership_never_certifies_the_unshared_partial_input() {
        let genesis = BTreeMap::from([([0x88; 32], [0x99; 32])]);
        let t = [[0x11; 32], [0x22; 32]];
        let committed = reserve_map([0x99; 32], &[[0x88; 32]]);
        let mut expected = committed.clone();
        expected.extend(reserve_map([0x44; 32], &t));
        let mut image = Image::new();
        insert_rows(&mut image, "checkpoint_spends", &committed);
        insert_rows(&mut image, "certified_owner", &expected);
        assert_eq!(
            exact_certified_ownership(&image, &genesis, Some(([0x44; 32], &t))),
            Ok(())
        );
        for (key, value) in [([0x33; 32], [0x44; 32]), ([0x11; 32], [0x55; 32])] {
            let mut changed = image.clone();
            insert_rows(&mut changed, "certified_owner", &reserve_map(value, &[key]));
            assert_eq!(
                exact_certified_ownership(&changed, &genesis, Some(([0x44; 32], &t))),
                Err("EXACT_CERTIFIED_AND_COMMITTED_OWNERSHIP")
            );
        }
        let mut checkpointed = image.clone();
        insert_rows(
            &mut checkpointed,
            "checkpoint_spends",
            &reserve_map([0x44; 32], &t),
        );
        assert_eq!(
            exact_certified_ownership(&checkpointed, &genesis, Some(([0x44; 32], &t))),
            Err("EXACT_CERTIFIED_AND_COMMITTED_OWNERSHIP")
        );
    }

    #[test]
    fn real_input_selection_balance_premises_refuse_other_funding_states() {
        for (spendable, pending) in [(200, 0), (100, 100), (0, 200)] {
            let mut balance = cec_wallet::Balances {
                spendable,
                pending,
                final_not_yet_spendable: 0,
                guarded: 0,
            };
            assert!(balance_matches(&balance, spendable, pending));
            balance.guarded = 1;
            assert!(!balance_matches(&balance, spendable, pending));
            balance.guarded = 0;
            balance.final_not_yet_spendable = 1;
            assert!(!balance_matches(&balance, spendable, pending));
            balance.final_not_yet_spendable = 0;
            balance.spendable += 1;
            assert!(!balance_matches(&balance, spendable, pending));
            balance.spendable -= 1;
            balance.pending += 1;
            assert!(!balance_matches(&balance, spendable, pending));
        }
    }
}
