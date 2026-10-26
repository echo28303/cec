//! Bounded NSR N9 test-only reliability fixtures and stopped forensic oracles.
//! Malicious wallet forks are explicit retained lineage. Original validator
//! signing histories are never copied, reset or replaced. Stdout is allowlisted.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    certificate::Vote,
    wire::{Phase, Reader},
    Id,
};
use cec_store::{DurableWriter, ForensicStore, VoteOutcome, WriterConfig};
use cec_wallet::{PaymentRequest, Wallet, WalletTimings};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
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
type Result<T> = std::result::Result<T, &'static str>;
const NO_FOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;
const MAX_FORK_JOURNAL: usize = 4 * 1024 * 1024;
const MAX_PAYMENT: usize = 65536;
#[derive(Clone, Deserialize)]
#[serde(deny_unknown_fields)]
struct Reference {
    path: PathBuf,
    sha256: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BorrowedLease {
    owner_pid: u32,
    descriptor: i32,
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Action {
    StoppedInvalid,
    StoppedValid,
    StoppedPendingValid,
    PressurePrepare,
    ConflictPrepare,
    ConflictSeed,
    ConflictAudit,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    manifest_sha256: String,
    helper_sha256: String,
    output_directory: PathBuf,
    action: Action,
    #[serde(default)]
    borrowed_lease: Option<BorrowedLease>,
    #[serde(default)]
    operators: Vec<String>,
    #[serde(default)]
    payments: Vec<Reference>,
    #[serde(default)]
    prepared: Option<Reference>,
    #[serde(default)]
    sender_wallet: Option<String>,
    #[serde(default)]
    recipient_wallet: Option<String>,
    #[serde(default)]
    allocation_atomic: Option<u64>,
    #[serde(default)]
    amount_atomic: Option<u64>,
    #[serde(default)]
    recipient_wallets: Option<[String; 2]>,
    #[serde(default)]
    allocations_atomic: Option<[u64; 2]>,
    #[serde(default)]
    amounts_atomic: Option<[u64; 2]>,
    #[serde(default)]
    history_directory: Option<PathBuf>,
    #[serde(default)]
    height: Option<u64>,
    #[serde(default)]
    audit_before: Option<Reference>,
    #[serde(default)]
    minimum_durable_sequences: BTreeMap<String, u64>,
    #[serde(default)]
    original_receipts: Vec<Reference>,
    #[serde(default)]
    rejected_receipts: Vec<Reference>,
    #[serde(default)]
    source_binding: Option<Reference>,
    #[serde(default)]
    pending_stage: Option<PendingStage>,
    #[serde(default)]
    target_operator: Option<String>,
    #[serde(default)]
    first_response: Option<Reference>,
}
#[derive(Serialize, Default)]
struct Summary {
    schema: &'static str,
    state: &'static str,
    action: Option<Action>,
    operators_examined: u64,
    signed_replays: u64,
    invalid_transactions: u64,
    cf_rows_examined: u64,
    partial_reserve_votes: u64,
    genuine_payment_count: u64,
    overlap_count: u64,
    losing_nonoverlap_nullifiers: u64,
    native_winner_inclusions: u64,
    native_loser_inclusions: u64,
    original_validator_state_unchanged: bool,
    restart_comparison: bool,
}
fn borrowed_lease(run: &Path, lease: &BorrowedLease) -> Result<()> {
    require(
        lease.owner_pid > 1 && lease.descriptor >= 3,
        "BORROWED_LEASE_IDENTITY",
    )?;
    let named = fs::metadata(run.join("operation.lock")).map_err(|_| "LEASE_METADATA")?;
    let fd = fs::metadata(format!("/proc/{}/fd/{}", lease.owner_pid, lease.descriptor))
        .map_err(|_| "LEASE_OWNER_DESCRIPTOR")?;
    require(
        named.is_file()
            && named.nlink() == 1
            && named.mode() & 0o077 == 0
            && (named.dev(), named.ino(), named.uid()) == (fd.dev(), fd.ino(), fd.uid()),
        "BORROWED_LEASE_SAME_INODE",
    )?;
    let locks = fs::read_to_string("/proc/locks").map_err(|_| "KERNEL_LOCK_CENSUS")?;
    let device = named.dev();
    let major = ((device >> 8) & 0xfff) | ((device >> 32) & 0xfffff000);
    let minor = (device & 0xff) | ((device >> 12) & 0xffffff00);
    require(
        locks.lines().any(|line| {
            let f = line.split_whitespace().collect::<Vec<_>>();
            if f.len() < 6 {
                return false;
            }
            let key = f[5].split(':').collect::<Vec<_>>();
            f[1] == "FLOCK"
                && f[3] == "WRITE"
                && f[4] == lease.owner_pid.to_string()
                && key.len() == 3
                && u64::from_str_radix(key[0], 16) == Ok(major)
                && u64::from_str_radix(key[1], 16) == Ok(minor)
                && key[2].parse::<u64>() == Ok(named.ino())
        }),
        "KERNEL_HELD_PARENT_LEASE_REQUIRED",
    )
}
fn require(ok: bool, code: &'static str) -> Result<()> {
    if ok {
        Ok(())
    } else {
        Err(code)
    }
}
fn sha(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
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

fn funded(wallet: &Wallet, spendable: u128, pending: u128) -> Result<()> {
    let balance = wallet.balances().map_err(|_| "WALLET_BALANCES")?;
    require(
        balance.spendable == spendable
            && balance.pending == pending
            && balance.final_not_yet_spendable == 0
            && balance.guarded == 0,
        "EXACT_DECLARED_FUNDING",
    )
}

fn exact_pending(wallet: &Wallet, tx: &[u8; 32], payment: &[u8]) -> Result<()> {
    require(
        wallet.pending_ids().collect::<Vec<_>>() == vec![*tx]
            && wallet.retry(tx).map_err(|_| "PENDING_RETRY")?.tx_id() == tx
            && wallet.retry(tx).map_err(|_| "PENDING_RETRY")?.bytes() == payment,
        "EXACT_SINGLE_PENDING_INTENT",
    )
}

fn identifier(name: &str) -> bool {
    (1..=32).contains(&name.len())
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-')
}
fn pinned(reference: &Reference, run: &Path, max: usize) -> Result<Vec<u8>> {
    require(
        reference.path.starts_with(run) && reference.sha256.len() == 64,
        "REFERENCE_SCOPE",
    )?;
    let raw = read(&reference.path, max)?;
    require(sha(&raw) == reference.sha256, "REFERENCE_PIN")?;
    Ok(raw)
}
fn operator_names(manifest: &Value) -> Result<Vec<String>> {
    let rows = manifest["validators"].as_array().ok_or("ROSTER_MANIFEST")?;
    require(rows.len() == 9, "N9_ROSTER_REQUIRED")?;
    let names = rows
        .iter()
        .map(|v| {
            v["operator_id"]
                .as_str()
                .filter(|n| identifier(n))
                .map(str::to_owned)
                .ok_or("OPERATOR_NAME")
        })
        .collect::<Result<Vec<_>>>()?;
    require(
        names.iter().collect::<BTreeSet<_>>().len() == 9,
        "ROSTER_DUPLICATES",
    )?;
    Ok(names)
}
fn boot_identity(boot: &str) -> bool {
    boot.len() == 36
        && boot.bytes().enumerate().all(|(i, b)| {
            if matches!(i, 8 | 13 | 18 | 23) {
                b == b'-'
            } else {
                b.is_ascii_digit() || (b'a'..=b'f').contains(&b)
            }
        })
}
fn decimal_ticks(ticks: &str) -> Result<u64> {
    require(
        !ticks.is_empty()
            && ticks.len() <= 20
            && !ticks.starts_with('0')
            && ticks.bytes().all(|b| b.is_ascii_digit()),
        "PROCESS_GENERATION_TICKS_UNKNOWN",
    )?;
    ticks
        .parse()
        .map_err(|_| "PROCESS_GENERATION_TICKS_UNKNOWN")
}
fn proc_stat_ticks(stat: &str, pid: u32) -> Result<u64> {
    require(
        stat.len() <= 8192 && stat.is_ascii(),
        "PROCESS_STAT_ENCODING_UNKNOWN",
    )?;
    let (prefix, tail) = stat
        .rsplit_once(')')
        .ok_or("PROCESS_STAT_ENCODING_UNKNOWN")?;
    let (number, _) = prefix
        .split_once(" (")
        .ok_or("PROCESS_STAT_ENCODING_UNKNOWN")?;
    require(
        number.parse::<u32>() == Ok(pid) && tail.starts_with(' '),
        "PROCESS_STAT_IDENTITY_UNKNOWN",
    )?;
    let fields = tail.split_ascii_whitespace().collect::<Vec<_>>();
    require(
        fields.len() >= 20 && fields[0].len() == 1 && fields[0].as_bytes()[0].is_ascii_uppercase(),
        "PROCESS_STAT_ENCODING_UNKNOWN",
    )?;
    decimal_ticks(fields[19])
}
fn proc_text(path: &Path, maximum: usize) -> Result<Option<String>> {
    let file = match OpenOptions::new()
        .read(true)
        .custom_flags(NO_FOLLOW | NONBLOCK)
        .open(path)
    {
        Ok(file) => file,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(_) => return Err("PROCESS_METADATA_READ_UNKNOWN"),
    };
    let mut bytes = Vec::new();
    file.take((maximum + 1) as u64)
        .read_to_end(&mut bytes)
        .map_err(|_| "PROCESS_METADATA_READ_UNKNOWN")?;
    require(bytes.len() <= maximum, "PROCESS_METADATA_BOUND_UNKNOWN")?;
    String::from_utf8(bytes)
        .map(Some)
        .map_err(|_| "PROCESS_METADATA_ENCODING_UNKNOWN")
}
fn original_generation_gone(
    row: &Value,
    boot: &str,
    mut observe: impl FnMut(u32) -> Result<Option<String>>,
) -> Result<()> {
    let pid = row["pid"]
        .as_u64()
        .filter(|p| (2..=i32::MAX as u64).contains(p))
        .ok_or("PROCESS_GENERATION_PID_UNKNOWN")? as u32;
    let recorded_boot = row["boot_id"]
        .as_str()
        .filter(|s| boot_identity(s))
        .ok_or("PROCESS_GENERATION_BOOT_UNKNOWN")?;
    let ticks = decimal_ticks(
        row["start_ticks"]
            .as_str()
            .ok_or("PROCESS_GENERATION_TICKS_UNKNOWN")?,
    )?;
    // Terminal labels cannot prove process absence. An older boot or a reused
    // PID denotes a different generation; never signal that unrelated process.
    if recorded_boot != boot {
        return Ok(());
    }
    if let Some(stat) = observe(pid)? {
        require(
            proc_stat_ticks(&stat, pid)? != ticks,
            "ORIGINAL_PROCESS_GENERATION_SURVIVES",
        )?;
    }
    Ok(())
}
fn stopped(job: &Job) -> Result<()> {
    let census = value(&job.run_directory.join("processes.json"), 1024 * 1024)?;
    require(
        census["run_id"] == job.run_id && census["manifest_sha256"] == job.manifest_sha256,
        "PROCESS_CONTEXT",
    )?;
    let rows = census["processes"].as_array().ok_or("PROCESS_CENSUS")?;
    require(
        rows.len() <= 256
            && (!rows.is_empty()
                || matches!(
                    job.action,
                    Action::ConflictPrepare | Action::ConflictSeed | Action::PressurePrepare
                )),
        "STOPPED_OR_NEVER_STARTED_REQUIRED",
    )?;
    let boot = proc_text(Path::new("/proc/sys/kernel/random/boot_id"), 64)?
        .ok_or("CURRENT_BOOT_ID_UNKNOWN")?;
    let boot = boot.trim();
    require(boot_identity(boot), "CURRENT_BOOT_ID_UNKNOWN")?;
    for row in rows {
        original_generation_gone(row, boot, |pid| {
            proc_text(&PathBuf::from(format!("/proc/{pid}/stat")), 8192)
        })?;
    }
    Ok(())
}
fn require_all_operators(job: &Job, names: &[String]) -> Result<()> {
    require(
        job.operators.iter().collect::<BTreeSet<_>>() == names.iter().collect()
            && job.operators.len() == 9,
        "ALL_N9_OPERATORS_REQUIRED",
    )
}
#[derive(Clone, PartialEq, Eq)]
struct Stamp {
    bytes: u64,
    sha: String,
    mode: u32,
    uid: u32,
    inode: u64,
    device: u64,
    nlink: u64,
    mtime: i64,
    mtime_ns: i64,
    ctime: i64,
    ctime_ns: i64,
}
fn stamp(path: &Path) -> Result<Stamp> {
    let mut file = open_path(path, false)?;
    let before = file.metadata().map_err(|_| "SNAPSHOT_METADATA")?;
    require(
        before.mode() & 0o022 == 0 && before.len() <= 2 * 1024 * 1024 * 1024,
        "SNAPSHOT_FILE_BOUND",
    )?;
    let mut hash = Sha256::new();
    let mut buf = [0u8; 65536];
    let mut bytes = 0u64;
    loop {
        let n = file.read(&mut buf).map_err(|_| "SNAPSHOT_READ")?;
        if n == 0 {
            break;
        }
        bytes = bytes.checked_add(n as u64).ok_or("SNAPSHOT_TOTAL")?;
        hash.update(&buf[..n]);
    }
    let after = file.metadata().map_err(|_| "SNAPSHOT_METADATA")?;
    require(
        bytes == before.len()
            && (
                before.len(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.len(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "SNAPSHOT_SOURCE_CHANGED",
    )?;
    Ok(Stamp {
        bytes,
        sha: hex::encode(hash.finalize()),
        mode: before.mode(),
        uid: before.uid(),
        inode: before.ino(),
        device: before.dev(),
        nlink: before.nlink(),
        mtime: before.mtime(),
        mtime_ns: before.mtime_nsec(),
        ctime: before.ctime(),
        ctime_ns: before.ctime_nsec(),
    })
}
fn snapshot_tree(root: &Path) -> Result<BTreeMap<PathBuf, Stamp>> {
    let mut out = BTreeMap::new();
    let mut queue = vec![root.to_path_buf()];
    let mut total = 0u64;
    while let Some(directory) = queue.pop() {
        let held = open_path(&directory, true)?;
        for entry in fs::read_dir(format!("/proc/self/fd/{}", held.as_raw_fd()))
            .map_err(|_| "SNAPSHOT_DIRECTORY")?
        {
            let name = entry.map_err(|_| "SNAPSHOT_ENTRY")?.file_name();
            let path = directory.join(name);
            let meta = fs::symlink_metadata(&path).map_err(|_| "SNAPSHOT_METADATA")?;
            require(!meta.file_type().is_symlink(), "SNAPSHOT_SYMLINK")?;
            if meta.is_dir() {
                queue.push(path);
            } else {
                let record = stamp(&path)?;
                total = total.checked_add(record.bytes).ok_or("SNAPSHOT_TOTAL")?;
                require(
                    total <= 2 * 1024 * 1024 * 1024 && out.len() < 4096,
                    "SNAPSHOT_TOTAL",
                )?;
                out.insert(path, record);
            }
        }
    }
    Ok(out)
}
fn operator_snapshot(run: &Path, operator: &str) -> Result<BTreeMap<PathBuf, Stamp>> {
    let base = run.join("validators").join(operator);
    let mut out = snapshot_tree(&base.join("cec-data"))?;
    out.extend(snapshot_tree(&base.join("identity"))?);
    if base.join("native-guard").exists() {
        out.extend(snapshot_tree(&base.join("native-guard"))?);
    }
    for relative in [
        "comet-home/data/priv_validator_state.json",
        "comet-home/config/priv_validator_key.json",
    ] {
        let path = base.join(relative);
        if path.exists() {
            out.insert(path.clone(), stamp(&path)?);
        }
    }
    Ok(out)
}
fn history_snapshot(directory: &Path, height: u64) -> Result<BTreeMap<PathBuf, Stamp>> {
    let mut out = BTreeMap::new();
    let mut total = 0u64;
    for h in 1..=height {
        for kind in ["block", "commit"] {
            let path = directory.join(format!("{kind}-{h}.json"));
            let record = stamp(&path)?;
            require(
                record.bytes
                    <= if kind == "block" {
                        48 * 1024 * 1024
                    } else {
                        4 * 1024 * 1024
                    },
                "HISTORY_FILE_BOUND",
            )?;
            total = total.checked_add(record.bytes).ok_or("HISTORY_BOUND")?;
            require(total <= 1024 * 1024 * 1024, "HISTORY_BOUND")?;
            out.insert(path, record);
        }
    }
    Ok(out)
}
fn replay(
    job: &Job,
    operator: &str,
    genesis: &cec_abci::genesis::ApplicationGenesis,
) -> Result<VerifiedReplay> {
    let height = job.height.ok_or("HISTORY_HEIGHT")?;
    require((1..=4096).contains(&height), "HISTORY_HEIGHT")?;
    let root = job.history_directory.as_ref().ok_or("HISTORY_DIRECTORY")?;
    require(root.starts_with(&job.run_directory), "HISTORY_SCOPE")?;
    let directory = root.join(operator);
    let before = history_snapshot(&directory, height)?;
    let result = VerifiedReplay::replay(
        genesis,
        &job.run_directory.join("bin/cec-engine-observer"),
        &job.run_directory.join("engine-genesis.json"),
        &directory,
        height,
    )
    .map_err(|_| "STRICT_SIGNED_FULL_REPLAY")?;
    require(
        before == history_snapshot(&directory, height)?,
        "SIGNED_HISTORY_CHANGED",
    )?;
    Ok(result)
}
fn contains(haystack: &[u8], needle: &[u8]) -> bool {
    !needle.is_empty() && haystack.windows(needle.len()).any(|v| v == needle)
}
fn readonly_rows(job: &Job, operator: &str) -> Result<ForensicStore> {
    let outer = job.output_directory.join(operator);
    create_private_directory(&outer)?;
    ForensicStore::open_existing(
        &job.run_directory
            .join("validators")
            .join(operator)
            .join("cec-data"),
        &outer.join("rocksdb-diagnostics"),
    )
    .map_err(|_| "READ_ONLY_ORIGINAL_DATABASE_OPEN")
}
// This parser mirrors the pinned private guard encoding, without opening its
// mutable recovery API. A truncated/pending tail is unknown, never an empty
// authorization history. Replaying every committed write also detects missing
// older WALs when their final continuity marker remains visible.
struct GuardImage {
    sequence: u64,
    hash: Id,
    record_count: u64,
    image_rows: usize,
    image: BTreeMap<(u8, Vec<u8>), Vec<u8>>,
}
fn guard_digest(domain: &[u8], fields: &[&[u8]]) -> Id {
    let mut h = Sha256::new();
    h.update(domain);
    for field in fields {
        h.update((field.len() as u64).to_le_bytes());
        h.update(field);
    }
    h.finalize().into()
}
fn guard_image(raw: &[u8], public_key: Id) -> Result<GuardImage> {
    require(
        raw.len() >= 80 && raw.len() <= 256 * 1024 * 1024,
        "GUARD_HISTORY_BOUND",
    )?;
    require(
        &raw[..16] == b"CEC-CONTINUITY1\0" && raw[16..48] == public_key,
        "GUARD_SIGNER_BINDING",
    )?;
    let mut r = Reader::new(&raw[80..], 256 * 1024 * 1024).map_err(|_| "GUARD_HISTORY_BOUND")?;
    let mut offset = 80usize;
    let mut result = GuardImage {
        sequence: 0,
        hash: [0; 32],
        record_count: 0,
        image_rows: 0,
        image: BTreeMap::new(),
    };
    let mut pending: Option<(u64, Id, Vec<(u8, Vec<u8>, Vec<u8>)>)> = None;
    while offset < raw.len() {
        let n = r.u32().map_err(|_| "GUARD_TRUNCATED_HISTORY_UNKNOWN")? as usize;
        require(
            (9..=64 * 1024 * 1024 + 128).contains(&n),
            "GUARD_FRAME_BOUND",
        )?;
        let body = r.take(n).map_err(|_| "GUARD_TRUNCATED_HISTORY_UNKNOWN")?;
        let checksum = r
            .fixed::<32>()
            .map_err(|_| "GUARD_TRUNCATED_HISTORY_UNKNOWN")?;
        offset = offset
            .checked_add(4 + n + 32)
            .ok_or("GUARD_HISTORY_BOUND")?;
        require(
            guard_digest(b"CEC-GUARD-FRAME-1", &[body]) == checksum,
            "GUARD_FRAME_CHECKSUM",
        )?;
        let mut frame =
            Reader::new(body, 64 * 1024 * 1024 + 128).map_err(|_| "GUARD_FRAME_BOUND")?;
        let kind = frame.u8().map_err(|_| "GUARD_FRAME_SHAPE")?;
        let seq = frame.u64().map_err(|_| "GUARD_FRAME_SHAPE")?;
        match kind {
            1 => {
                require(
                    pending.is_none() && Some(seq) == result.sequence.checked_add(1),
                    "GUARD_SEQUENCE_CHAIN",
                )?;
                let previous = frame.fixed::<32>().map_err(|_| "GUARD_FRAME_SHAPE")?;
                let hash = frame.fixed::<32>().map_err(|_| "GUARD_FRAME_SHAPE")?;
                let records = frame
                    .bytes(64 * 1024 * 1024)
                    .map_err(|_| "GUARD_RECORD_BOUND")?;
                frame.finish().map_err(|_| "GUARD_FRAME_SHAPE")?;
                require(
                    previous == result.hash
                        && guard_digest(
                            b"CEC-GUARD-EVENT-1",
                            &[&seq.to_le_bytes(), &previous, records],
                        ) == hash,
                    "GUARD_EVENT_HASH_CHAIN",
                )?;
                let mut records_reader =
                    Reader::new(records, 64 * 1024 * 1024).map_err(|_| "GUARD_RECORD_BOUND")?;
                require(
                    records_reader.u8().map_err(|_| "GUARD_RECORD_SHAPE")? == 1,
                    "GUARD_RECORD_VERSION",
                )?;
                let count = records_reader.u32().map_err(|_| "GUARD_RECORD_SHAPE")? as usize;
                require(
                    count <= 1_000_000 && count <= records.len() / 9,
                    "GUARD_RECORD_COUNT_BOUND",
                )?;
                let mut decoded = Vec::with_capacity(count);
                for _ in 0..count {
                    let family = records_reader.u8().map_err(|_| "GUARD_RECORD_SHAPE")?;
                    require(
                        (family as usize) < cec_store::COLUMN_FAMILIES.len(),
                        "GUARD_RECORD_FAMILY",
                    )?;
                    let key = records_reader
                        .bytes(64 * 1024 * 1024)
                        .map_err(|_| "GUARD_RECORD_SHAPE")?
                        .to_vec();
                    let value = records_reader
                        .bytes(64 * 1024 * 1024)
                        .map_err(|_| "GUARD_RECORD_SHAPE")?
                        .to_vec();
                    decoded.push((family, key, value));
                }
                records_reader.finish().map_err(|_| "GUARD_RECORD_SHAPE")?;
                pending = Some((seq, hash, decoded));
            }
            2 => {
                let hash = frame.fixed::<32>().map_err(|_| "GUARD_FRAME_SHAPE")?;
                frame.finish().map_err(|_| "GUARD_FRAME_SHAPE")?;
                let (prepared_seq, prepared_hash, records) =
                    pending.take().ok_or("GUARD_COMMIT_WITHOUT_PREPARE")?;
                require(
                    seq == prepared_seq && hash == prepared_hash,
                    "GUARD_COMMIT_CHAIN",
                )?;
                result.record_count = result
                    .record_count
                    .checked_add(records.len() as u64)
                    .ok_or("GUARD_RECORD_COUNT_BOUND")?;
                require(
                    result.record_count <= 2_000_000,
                    "GUARD_TOTAL_RECORD_COUNT_BOUND",
                )?;
                for (family, key, value) in records {
                    result.image.insert((family, key), value);
                }
                require(result.image.len() <= 100000, "GUARD_IMAGE_ROWS_BOUND")?;
                result.sequence = seq;
                result.hash = hash;
            }
            _ => return Err("GUARD_FRAME_KIND"),
        }
    }
    r.finish().map_err(|_| "GUARD_TRAILING_HISTORY_UNKNOWN")?;
    require(
        pending.is_none() && result.sequence > 0,
        "GUARD_UNCOMMITTED_HISTORY_UNKNOWN",
    )?;
    let mut marker = vec![1];
    marker.extend(result.sequence.to_le_bytes());
    marker.extend(result.hash);
    result.image.insert((0, b"continuity".to_vec()), marker);
    Ok(result)
}
fn trusted_sequence_map(job: &Job, names: &[String]) -> Result<()> {
    require(
        job.minimum_durable_sequences
            .keys()
            .collect::<BTreeSet<_>>()
            == names.iter().collect(),
        "TRUSTED_FINAL_N9_DURABLE_SEQUENCE_REQUIRED",
    )
}
fn reconcile_guard(
    job: &Job,
    manifest: &Value,
    operator: &str,
    database: &ForensicStore,
) -> Result<(GuardImage, Vec<u8>)> {
    let public = read(
        &job.run_directory.join("generated-public.json"),
        4 * 1024 * 1024,
    )?;
    require(
        manifest["immutable_files_sha256"]["generated-public.json"] == sha(&public),
        "GENERATED_PUBLIC_PIN",
    )?;
    let public: Value = serde_json::from_slice(&public).map_err(|_| "GENERATED_PUBLIC_JSON")?;
    let key = public["validators"]
        .as_array()
        .ok_or("GENERATED_ROSTER")?
        .iter()
        .find(|v| v["operator_id"] == operator)
        .and_then(|v| v["cec_public_key_hex"].as_str())
        .ok_or("ORIGINAL_GUARD_SIGNER")?;
    let key = cec_lab::id(key).map_err(|_| "ORIGINAL_GUARD_SIGNER")?;
    let journal = read(
        &job.run_directory
            .join("validators")
            .join(operator)
            .join("identity/cec-continuity.bin"),
        256 * 1024 * 1024,
    )?;
    let mut image = guard_image(&journal, key)?;
    let marker = database
        .continuity()
        .map_err(|_| "READ_ONLY_CONTINUITY_INVALID")?
        .ok_or("READ_ONLY_CONTINUITY_MISSING_UNKNOWN")?;
    let minimum = job
        .minimum_durable_sequences
        .get(operator)
        .ok_or("TRUSTED_FINAL_DURABLE_SEQUENCE_REQUIRED")?;
    require(
        marker.sequence >= *minimum
            && marker.sequence == image.sequence
            && marker.hash == image.hash,
        "ORIGINAL_GUARD_DATABASE_CONTINUITY_REQUIRED",
    )?;
    // Each exact expected key must exist and every visible key must be expected.
    // Full image equality closes the missing-older-WAL ambiguity of markers.
    let image_rows = image.image.len();
    let mut total = 0usize;
    for (index, family) in cec_store::COLUMN_FAMILIES.iter().enumerate() {
        let records = database
            .rows(family, 100000, 256 * 1024 * 1024)
            .map_err(|_| "COMPLETE_GUARD_CF_CENSUS_REQUIRED")?;
        for (key, value) in records {
            total = total
                .checked_add(key.len())
                .and_then(|n| n.checked_add(value.len()))
                .ok_or("DATABASE_CENSUS_BOUND")?;
            require(total <= 1024 * 1024 * 1024, "DATABASE_CENSUS_BOUND")?;
            require(
                image.image.remove(&(index as u8, key)).as_ref() == Some(&value),
                "ORIGINAL_GUARD_DATABASE_IMAGE_REQUIRED",
            )?;
        }
    }
    require(
        image.image.is_empty(),
        "ORIGINAL_GUARD_DATABASE_IMAGE_INCOMPLETE_UNKNOWN",
    )?;
    require(
        database
            .rows("default", 0, 0)
            .map_err(|_| "DEFAULT_FAMILY_NOT_EMPTY")?
            .is_empty(),
        "DEFAULT_FAMILY_NOT_EMPTY",
    )?;
    // Expose the complete row census as a scalar, never the private image.
    image.image_rows = image_rows;
    // Record count is separate from final rows: overwrites remain history.
    Ok((image, journal))
}
fn invalid_audit(job: &Job, manifest: &Value) -> Result<(Summary, Value)> {
    let names = operator_names(manifest)?;
    require_all_operators(job, &names)?;
    trusted_sequence_map(job, &names)?;
    require(
        (1..=8).contains(&job.payments.len()) && job.prepared.is_none(),
        "INVALID_POPULATION_BOUND",
    )?;
    let packets = job
        .payments
        .iter()
        .map(|r| pinned(r, &job.run_directory, MAX_PAYMENT))
        .collect::<Result<Vec<_>>>()?;
    let ids = packets
        .iter()
        .map(|b| cec_crypto::transaction_id(b))
        .collect::<Vec<_>>();
    require(
        ids.iter().collect::<BTreeSet<_>>().len() == ids.len(),
        "DISTINCT_INVALID_TRANSACTIONS",
    )?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let mut summary = Summary {
        schema: "cec-nsr-reliability-fixture-summary-v1",
        state: "PASS",
        action: Some(job.action),
        invalid_transactions: ids.len() as u64,
        original_validator_state_unchanged: true,
        ..Summary::default()
    };
    let mut rows = Vec::new();
    let mut expected_state = None;
    for operator in &job.operators {
        stopped(job)?;
        let before = operator_snapshot(&job.run_directory, operator)?;
        let replay = replay(job, operator, &genesis)?;
        require(
            packets.iter().all(|b| {
                genesis
                    .crypto()
                    .verify_payment(
                        b,
                        &replay.ledger().payment_context(),
                        replay.ledger().accepted_roots(),
                    )
                    .is_err()
            }),
            "INVALID_PROOF_OR_SHAPE_REQUIRED",
        )?;
        require(
            !replay
                .ledger()
                .committed_payments()
                .iter()
                .any(|p| ids.contains(p.payment().tx_id())),
            "INVALID_NATIVE_CHECKPOINT_PRESENT",
        )?;
        let state = replay.ledger().state_hash();
        if let Some(expected) = expected_state {
            require(state == expected, "N9_SIGNED_STATE_CONVERGENCE")?;
        }
        expected_state = Some(state);
        let database = readonly_rows(job, operator)?;
        let (guard, journal) = reconcile_guard(job, manifest, operator, &database)?;
        let mut families = Vec::new();
        let mut total = 0usize;
        for family in cec_store::COLUMN_FAMILIES
            .iter()
            .copied()
            .chain(std::iter::once("default"))
        {
            let records = database
                .rows(family, 100000, 256 * 1024 * 1024)
                .map_err(|_| "COMPLETE_CF_CENSUS_REQUIRED")?;
            if family == "default" {
                require(records.is_empty(), "DEFAULT_FAMILY_NOT_EMPTY")?;
            }
            let mut matched = 0u64;
            for (key, value) in &records {
                total = total
                    .checked_add(key.len())
                    .and_then(|v| v.checked_add(value.len()))
                    .ok_or("DATABASE_CENSUS_BOUND")?;
                require(total <= 1024 * 1024 * 1024, "DATABASE_CENSUS_BOUND")?;
                if ids
                    .iter()
                    .any(|id| contains(key, id) || contains(value, id))
                    || packets.iter().any(|p| contains(value, p))
                {
                    matched += 1;
                }
            }
            require(matched == 0, "INVALID_DURABLE_ROW_OR_INTENT_PRESENT")?;
            summary.cf_rows_examined += records.len() as u64;
            families.push(json!({"family":family,"rows_examined":records.len(),"matched_rows":matched,"complete":true}));
        }
        require(
            !ids.iter().any(|id| contains(&journal, id))
                && !packets.iter().any(|p| contains(&journal, p)),
            "INVALID_SIGNING_HISTORY_INTENT_PRESENT",
        )?;
        drop(database);
        stopped(job)?;
        require(
            before == operator_snapshot(&job.run_directory, operator)?,
            "ORIGINAL_DATABASE_OR_SIGNING_FILE_CHANGED",
        )?;
        stopped(job)?;
        summary.operators_examined += 1;
        summary.signed_replays += 1;
        rows.push(json!({"operator":operator,"families":families,"history_authorization_bytes_examined":journal.len(),"history_authorization_record_count":guard.record_count,"history_authorization_matches":0,"trusted_minimum_durable_sequence":job.minimum_durable_sequences[operator],"verified_durable_sequence":guard.sequence,"full_guard_image_matches":true,"guard_image_rows_examined":guard.image_rows,
    "original_files_unchanged":true,"native_invalid_inclusions":0,"verified_height":replay.ledger().height(),"state_hash_hex":hex::encode(state),
    "issued_atomic":replay.ledger().issued().to_string(),"collected_fees_atomic":replay.ledger().collected_fees().to_string(),"native_tip_hex":hex::encode(replay.native_tip())}));
    }
    Ok((
        summary,
        json!({"operators":rows,"payment_sha256":packets.iter().map(|b|sha(b)).collect::<Vec<_>>(),"invalid_tx_ids_hex":ids.iter().map(hex::encode).collect::<Vec<_>>()}),
    ))
}

// Preserve every distinct original intent and signature row from committed
// private guard history. Exact duplicate rewrites do not invent extra intents;
// changed values have distinct keys and cannot erase an earlier authorization.
fn scoped_row_hash(family: &str, key: &[u8]) -> String {
    hex::encode(guard_digest(
        b"CEC-NSR-SCOPED-ROW-1",
        &[family.as_bytes(), key],
    ))
}
fn valid_genesis_context(manifest: &Value, context: &cec_core::wire::Context) -> Result<()> {
    require(
        manifest["network_id_hex"] == hex::encode(context.network)
            && manifest["config_hash_hex"] == hex::encode(context.config)
            && manifest["profile_id_hex"] == hex::encode(context.profile),
        "VALID_GENESIS_CONTEXT_BINDING",
    )
}
fn observe_valid_receipt_row(
    tx: Id,
    key: &[u8],
    value: &[u8],
    originals: &[Vec<u8>],
    mutants: &[Vec<u8>],
    counts: &mut BTreeMap<String, u64>,
) -> Result<()> {
    for raw in originals.iter().chain(mutants) {
        if value != raw {
            continue;
        }
        if originals.contains(raw) {
            let mut expected_key = tx.to_vec();
            expected_key.extend(guard_digest(b"CEC-PRIVATE-VARIANT-1", &[raw]));
            require(
                key == expected_key,
                "VALID_ORIGINAL_RECEIPT_EXACT_VARIANT_KEY",
            )?;
        }
        let count = counts.get_mut(&sha(raw)).ok_or("VALID_RECEIPT_COUNT_PIN")?;
        *count = count.checked_add(1).ok_or("VALID_RECEIPT_COUNT_OVERFLOW")?;
    }
    Ok(())
}
fn valid_committed_payment<'a>(
    ledger: &'a cec_ledger::Ledger,
    tx: &Id,
    packet: &[u8],
) -> Result<&'a cec_ledger::CommittedPayment> {
    let mut matches = ledger
        .committed_payments()
        .iter()
        .filter(|p| p.payment().tx_id() == tx);
    let committed = matches
        .next()
        .ok_or("VALID_EXACT_NATIVE_PAYMENT_ONCE_REQUIRED")?;
    require(
        matches.next().is_none() && committed.payment().bytes() == packet,
        "VALID_EXACT_NATIVE_PAYMENT_ONCE_REQUIRED",
    )?;
    Ok(committed)
}

fn signing_history(
    journal: &[u8],
    signer: u32,
    tx: Id,
    context: &cec_core::wire::Context,
    roster: &cec_core::certificate::Roster,
) -> Result<BTreeMap<String, String>> {
    // reconcile_guard has already authenticated every PREPARE/COMMIT/checksum
    // and the complete original DB image. This second, read-only traversal
    // retains historical values that the final visible image may overwrite.
    let mut reader =
        Reader::new(&journal[80..], 256 * 1024 * 1024).map_err(|_| "VALID_GUARD_HISTORY_BOUND")?;
    let mut consumed = 80usize;
    let mut intents = BTreeMap::new();
    let mut approved = BTreeSet::new();
    while consumed < journal.len() {
        let n = reader.u32().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")? as usize;
        let body = reader.take(n).map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        reader
            .fixed::<32>()
            .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        consumed = consumed
            .checked_add(n + 36)
            .ok_or("VALID_GUARD_HISTORY_BOUND")?;
        let mut frame =
            Reader::new(body, 64 * 1024 * 1024 + 128).map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        let kind = frame.u8().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        frame.u64().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        if kind != 1 {
            continue;
        }
        frame
            .fixed::<32>()
            .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        frame
            .fixed::<32>()
            .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        let bytes = frame
            .bytes(64 * 1024 * 1024)
            .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        frame.finish().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        let mut records =
            Reader::new(bytes, 64 * 1024 * 1024).map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        require(
            records.u8().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")? == 1,
            "VALID_GUARD_RECORD_VERSION",
        )?;
        let count = records.u32().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
        for _ in 0..count {
            let index = records.u8().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")? as usize;
            let family = *cec_store::COLUMN_FAMILIES
                .get(index)
                .ok_or("VALID_GUARD_FAMILY")?;
            let key = records
                .bytes(64 * 1024 * 1024)
                .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
            let value = records
                .bytes(64 * 1024 * 1024)
                .map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
            if key != tx || !matches!(family, "reserve_votes" | "publish_votes") {
                continue;
            }
            let phase = if family == "reserve_votes" {
                Phase::Reserve
            } else {
                Phase::Publish
            };
            let statement = context.statement(phase, tx);
            let mut expected = vec![1, 0];
            expected.extend(signer.to_le_bytes());
            expected.extend(statement);
            if value == expected {
                approved.insert(family);
            } else {
                require(
                    approved.contains(family),
                    "VALID_SIGNATURE_WITHOUT_ORIGINAL_PRIOR_INTENT",
                )?;
                let mut prefix = vec![1, 1];
                prefix.extend(statement);
                require(
                    value.len() == prefix.len() + Vote::SIZE && value.starts_with(&prefix),
                    "VALID_PRIVATE_SIGNATURE_ROW_SHAPE",
                )?;
                let vote = Vote::decode(&value[prefix.len()..])
                    .map_err(|_| "VALID_PRIVATE_SIGNATURE_ROW")?;
                require(
                    vote.phase == phase && vote.tx == tx && vote.signer == signer,
                    "VALID_PRIVATE_SIGNATURE_IDENTITY",
                )?;
                roster
                    .verify_vote(context, &vote)
                    .map_err(|_| "VALID_PRIVATE_SIGNATURE_AUTHENTICATION")?;
            }
            let identity = hex::encode(guard_digest(
                b"CEC-NSR-ORIGINAL-INTENT-VALUE-1",
                &[family.as_bytes(), key, value],
            ));
            intents.insert(identity, sha(value));
            require(intents.len() <= 16, "VALID_SIGNING_HISTORY_VARIANT_BOUND")?;
        }
        records.finish().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
    }
    reader.finish().map_err(|_| "VALID_GUARD_HISTORY_SHAPE")?;
    Ok(intents)
}
fn exact_reserve_signature_mutation(original: &[u8], mutant: &[u8]) -> Result<()> {
    require(original.len() == mutant.len(), "VALID_MUTANT_LENGTH")?;
    let differences = original
        .iter()
        .zip(mutant)
        .enumerate()
        .filter(|(_, (a, b))| a != b)
        .map(|(i, _)| i)
        .collect::<Vec<_>>();
    require(
        differences.len() == 1 && original[differences[0]] ^ mutant[differences[0]] == 1,
        "VALID_MUTANT_EXACT_ONE_SIGNATURE_BIT",
    )?;
    let mut r = Reader::new(original, 65536 - 83).map_err(|_| "VALID_RECEIPT_FRAME")?;
    let payment = r.bytes(10000).map_err(|_| "VALID_RECEIPT_FRAME")?;
    let reserve = r.bytes(4096).map_err(|_| "VALID_RECEIPT_FRAME")?;
    r.bytes(4096).map_err(|_| "VALID_RECEIPT_FRAME")?;
    r.finish().map_err(|_| "VALID_RECEIPT_FRAME")?;
    let mut certificate = Reader::new(reserve, 4096).map_err(|_| "VALID_RECEIPT_FRAME")?;
    require(
        certificate.u8().map_err(|_| "VALID_RECEIPT_FRAME")? == Phase::Reserve as u8,
        "VALID_RECEIPT_RESERVE_PHASE",
    )?;
    certificate
        .fixed::<32>()
        .map_err(|_| "VALID_RECEIPT_FRAME")?;
    let bitmap = certificate.bytes(2).map_err(|_| "VALID_RECEIPT_FRAME")?;
    let signatures = certificate.u32().map_err(|_| "VALID_RECEIPT_FRAME")? as usize;
    require(
        bitmap.len() == 2 && (7..=9).contains(&signatures),
        "VALID_RECEIPT_N9_CERTIFICATE",
    )?;
    let lower = 4 + payment.len() + 4 + 1 + 32 + 4 + bitmap.len() + 4;
    require(
        reserve.len() == 1 + 32 + 4 + bitmap.len() + 4 + signatures * 64
            && (lower..lower + signatures * 64).contains(&differences[0]),
        "VALID_MUTANT_RESERVE_SIGNATURE_ONLY",
    )
}
fn readonly_image_sha(path: &Path) -> Result<String> {
    // Frozen executables intentionally have multiple immutable hard-link aliases.
    // Open every directory through the existing no-symlink path helper; accept
    // only the owner-only read/execute artifact at the final component.
    let parent = open_path(path.parent().ok_or("VALID_IMAGE_PARENT")?, true)?;
    let anchored = PathBuf::from(format!("/proc/self/fd/{}", parent.as_raw_fd()))
        .join(path.file_name().ok_or("VALID_IMAGE_NAME")?);
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(NO_FOLLOW | NONBLOCK)
        .open(anchored)
        .map_err(|_| "VALID_IMAGE_OPEN")?;
    let before = file.metadata().map_err(|_| "VALID_IMAGE_METADATA")?;
    require(
        before.is_file()
            && before.mode() & 0o777 == 0o500
            && before.uid()
                == fs::metadata("/proc/self")
                    .map_err(|_| "SELF_METADATA")?
                    .uid()
            && (1..=2 * 1024 * 1024 * 1024).contains(&before.len()),
        "VALID_IMAGE_IMMUTABLE",
    )?;
    let mut hash = Sha256::new();
    let mut buffer = [0u8; 65536];
    let mut count = 0u64;
    loop {
        let n = file.read(&mut buffer).map_err(|_| "VALID_IMAGE_READ")?;
        if n == 0 {
            break;
        }
        count = count.checked_add(n as u64).ok_or("VALID_IMAGE_BOUND")?;
        require(count <= before.len(), "VALID_IMAGE_CHANGED")?;
        hash.update(&buffer[..n]);
    }
    let after = file.metadata().map_err(|_| "VALID_IMAGE_METADATA")?;
    require(
        count == before.len()
            && (
                before.len(),
                before.mode(),
                before.mtime(),
                before.mtime_nsec(),
                before.ctime(),
                before.ctime_nsec(),
            ) == (
                after.len(),
                after.mode(),
                after.mtime(),
                after.mtime_nsec(),
                after.ctime(),
                after.ctime_nsec(),
            ),
        "VALID_IMAGE_CHANGED",
    )?;
    Ok(hex::encode(hash.finalize()))
}
#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum PendingStage {
    BeforeFirst,
    AfterFirst,
    AfterRepeat,
}
fn pending_file_fingerprint(files: &BTreeMap<PathBuf, Stamp>) -> Result<String> {
    let rows = files
        .iter()
        .map(|(path, s)| {
            json!([
                path.to_string_lossy(),
                s.bytes,
                s.sha,
                s.mode,
                s.uid,
                s.device,
                s.inode,
                s.nlink,
                s.mtime,
                s.mtime_ns,
                s.ctime,
                s.ctime_ns
            ])
        })
        .collect::<Vec<_>>();
    Ok(sha(
        &serde_json::to_vec(&rows).map_err(|_| "PENDING_FINGERPRINT_JSON")?
    ))
}
fn pending_meta_event(key: &[u8], value: &[u8], packet: &[u8], vote: &Vote) -> Result<()> {
    require(
        key.len() == 14
            && key.starts_with(b"event/")
            && u64::from_be_bytes(key[6..].try_into().map_err(|_| "PENDING_EVENT_KEY")?) > 0,
        "PENDING_EVENT_KEY",
    )?;
    let mut reserve = vec![1, 1];
    reserve.extend((packet.len() as u32).to_le_bytes());
    reserve.extend(packet);
    let mut signed = vec![1, 4];
    signed.extend((Vote::SIZE as u32).to_le_bytes());
    signed.extend(vote.encode());
    require(
        value == reserve || value == signed,
        "PENDING_EXACT_RESERVE_OR_SIGNED_EVENT",
    )
}
fn pending_audit(job: &Job, manifest: &Value) -> Result<(Summary, Value)> {
    let names = operator_names(manifest)?;
    require_all_operators(job, &names)?;
    trusted_sequence_map(job, &names)?;
    let stage = job.pending_stage.ok_or("PENDING_STAGE_REQUIRED")?;
    let target = job
        .target_operator
        .as_ref()
        .ok_or("PENDING_TARGET_REQUIRED")?;
    require(
        manifest["mode"] == "cec"
            && names.contains(target)
            && job.payments.len() == 1
            && job.original_receipts.is_empty()
            && job.rejected_receipts.is_empty()
            && job.prepared.is_none()
            && job.sender_wallet.is_none()
            && job.recipient_wallets.is_none()
            && job.allocations_atomic.is_none()
            && job.amounts_atomic.is_none()
            && (stage == PendingStage::BeforeFirst) == job.first_response.is_none()
            && (stage == PendingStage::AfterRepeat) == job.audit_before.is_some(),
        "STOPPED_PENDING_VALID_EXACT_SCOPE",
    )?;
    let packet = pinned(&job.payments[0], &job.run_directory, 10000)?;
    let tx = cec_crypto::transaction_id(&packet);
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let context = genesis.ledger().context();
    valid_genesis_context(manifest, &context)?;
    let node_image = readonly_image_sha(&job.run_directory.join("bin/cec-node"))?;
    require(
        manifest["binaries"]["node"]["sha256"] == node_image,
        "VALID_EXACT_NODE_IMAGE",
    )?;
    let binding_ref = job
        .source_binding
        .as_ref()
        .ok_or("VALID_QUALIFIED_SOURCE_BINDING_REQUIRED")?;
    let binding: Value =
        serde_json::from_slice(&pinned(binding_ref, &job.run_directory, 1024 * 1024)?)
            .map_err(|_| "VALID_SOURCE_BINDING_JSON")?;
    require(
        binding["schema"] == "cec-nsr-qualified-producer-binding-v1"
            && binding["run_id"] == job.run_id
            && binding["manifest_sha256"] == job.manifest_sha256
            && binding["helper_sha256"] == job.helper_sha256
            && binding["node_image_sha256"] == node_image
            && binding["helper_source_sha256"] == sha(include_bytes!("nsr_reliability_fixture.rs")),
        "VALID_PRODUCER_SOURCE_IMAGE_BINDING",
    )?;
    let process_raw = read(&job.run_directory.join("processes.json"), 1024 * 1024)?;
    let process: Value =
        serde_json::from_slice(&process_raw).map_err(|_| "VALID_PROCESS_CENSUS_JSON")?;
    let generations=process["processes"].as_array().ok_or("VALID_PROCESS_CENSUS")?.iter().filter(|row|row["kind"]=="node")
        .map(|row|json!({"operator_id":row["operator"],"boot_id":row["boot_id"],"pid":row["pid"],"start_ticks":row["start_ticks"]})).collect::<Vec<_>>();
    require(
        names
            .iter()
            .all(|name| generations.iter().any(|row| row["operator_id"] == *name)),
        "VALID_ORIGINAL_N9_GENERATIONS_REQUIRED",
    )?;
    let public_raw = read(
        &job.run_directory.join("generated-public.json"),
        4 * 1024 * 1024,
    )?;
    require(
        manifest["immutable_files_sha256"]["generated-public.json"] == sha(&public_raw),
        "GENERATED_PUBLIC_PIN",
    )?;
    let public: Value = serde_json::from_slice(&public_raw).map_err(|_| "GENERATED_PUBLIC_JSON")?;
    let roster_keys = genesis
        .ledger()
        .descriptor()
        .roster()
        .keys()
        .collect::<Vec<_>>();
    let mut first_vote = None;
    if let Some(reference) = &job.first_response {
        let response: Value =
            serde_json::from_slice(&pinned(reference, &job.run_directory, 1024 * 1024)?)
                .map_err(|_| "PENDING_FIRST_RESULT_JSON")?;
        let rows = response["outcomes"]
            .as_array()
            .ok_or("PENDING_FIRST_RESULT")?;
        require(
            response["schema"] == "cec-nsr-peer-duplicate-single-result-v1"
                && response["run_id"] == job.run_id
                && response["status"] == "completed"
                && rows.len() == 1
                && response["counts"]["planned"] == 1
                && response["counts"]["offered"] == 1
                && response["counts"]["written"] == 1
                && response["counts"]["completed"] == 1
                && rows[0]["case"] == "valid_duplicate_first"
                && rows[0]["offered"] == true
                && rows[0]["written"] == true
                && rows[0]["terminal"] == "completed"
                && rows[0]["code"] == "VALID_DUPLICATE_VOTE",
            "PENDING_FIRST_RESULT",
        )?;
        let encoded = rows[0]["duplicate_observation"]["raw_vote_hex"]
            .as_str()
            .ok_or("PENDING_FIRST_VOTE")?;
        require(encoded.len() == 2 * Vote::SIZE, "PENDING_FIRST_VOTE")?;
        let raw = hex::decode(encoded).map_err(|_| "PENDING_FIRST_VOTE")?;
        let vote = Vote::decode(&raw).map_err(|_| "PENDING_FIRST_VOTE")?;
        require(
            vote.phase == Phase::Reserve
                && vote.tx == tx
                && rows[0]["duplicate_observation"]["vote_sha256"] == sha(&raw),
            "PENDING_FIRST_VOTE_IDENTITY",
        )?;
        genesis
            .ledger()
            .descriptor()
            .roster()
            .verify_vote(&context, &vote)
            .map_err(|_| "PENDING_FIRST_STRICT_VOTE")?;
        first_vote = Some(vote);
    }
    let mut summary = Summary {
        schema: "cec-nsr-reliability-fixture-summary-v1",
        state: "PASS",
        action: Some(job.action),
        genuine_payment_count: 1,
        original_validator_state_unchanged: true,
        restart_comparison: stage == PendingStage::AfterRepeat,
        ..Summary::default()
    };
    let mut operators = Vec::new();
    let mut expected_state = None;
    let prior = job
        .audit_before
        .as_ref()
        .map(|r| raw_reference(job, r))
        .transpose()?;
    for operator in &names {
        stopped(job)?;
        let before = operator_snapshot(&job.run_directory, operator)?;
        let replay = replay(job, operator, &genesis)?;
        let ledger = replay.ledger();
        let history_files = history_snapshot(
            &job.history_directory
                .as_ref()
                .ok_or("HISTORY_DIRECTORY")?
                .join(operator),
            ledger.height(),
        )?
        .into_iter()
        .map(|(path, stamp)| {
            (
                path.file_name()
                    .and_then(|n| n.to_str())
                    .unwrap_or("")
                    .to_owned(),
                stamp.sha,
            )
        })
        .collect::<BTreeMap<_, _>>();
        let monetary=sha(&serde_json::to_vec(&json!({"root":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),
            "issued":ledger.issued().to_string(),"fees":ledger.collected_fees().to_string(),
            "spends":ledger.spends().iter().map(|(nf,owner)|json!([hex::encode(nf),hex::encode(owner)])).collect::<Vec<_>>(),
            "applied":ledger.applied().iter().map(|(id,location)|json!([hex::encode(id),location.0,location.1])).collect::<Vec<_>>()
        })).map_err(|_|"PENDING_MONETARY_FINGERPRINT")?);
        let payment = genesis
            .crypto()
            .verify_payment(&packet, &ledger.payment_context(), ledger.accepted_roots())
            .map_err(|_| "PENDING_GENUINE_CURRENT_ROOT_VERIFICATION")?;
        require(
            payment.tx_id() == &tx
                && ledger.applied().get(&tx).is_none()
                && !ledger
                    .committed_payments()
                    .iter()
                    .any(|row| row.payment().tx_id() == &tx)
                && payment
                    .nullifiers()
                    .iter()
                    .all(|nf| ledger.spends().get(nf).is_none()),
            "PENDING_PAYMENT_ALREADY_APPLIED_OR_SPENT",
        )?;
        if let Some(expected) = expected_state {
            require(
                ledger.state_hash() == expected,
                "N9_SIGNED_STATE_CONVERGENCE",
            )?;
        }
        expected_state = Some(ledger.state_hash());
        let database = readonly_rows(job, operator)?;
        let (guard, journal) = reconcile_guard(job, manifest, operator, &database)?;
        let mut prior_prefix = None;
        if let Some(raw) = &prior {
            let row = raw["data"]["operators"]
                .as_array()
                .ok_or("PENDING_PRIOR_GUARD_ROSTER")?
                .iter()
                .find(|r| r["operator_id"] == *operator)
                .ok_or("PENDING_PRIOR_GUARD_OPERATOR")?;
            let count = row["guard_journal_bytes"]
                .as_u64()
                .ok_or("PENDING_PRIOR_GUARD_BYTES")?;
            let count = usize::try_from(count).map_err(|_| "PENDING_PRIOR_GUARD_BYTES")?;
            require(
                count >= 80
                    && count <= journal.len()
                    && row["guard_journal_sha256"] == sha(&journal[..count])
                    && row["verified_durable_sequence"]
                        .as_u64()
                        .ok_or("PENDING_PRIOR_GUARD_SEQUENCE")?
                        <= guard.sequence,
                "PENDING_COMPLETE_ORIGINAL_GUARD_PREFIX_CHANGED",
            )?;
            prior_prefix = Some((count, sha(&journal[..count])));
        }
        let mut head = vec![1];
        head.extend(ledger.height().to_le_bytes());
        head.extend(ledger.state_hash());
        head.extend(ledger.root());
        head.extend(ledger.tree_size().to_le_bytes());
        head.extend(ledger.history());
        head.extend(ledger.issued().to_le_bytes());
        head.extend(ledger.collected_fees().to_le_bytes());
        require(
            database
                .get("tree_state", b"head")
                .map_err(|_| "PENDING_HEAD_READ")?
                .as_deref()
                == Some(head.as_slice())
                && database
                    .get("meta", b"committed_height")
                    .map_err(|_| "PENDING_HEAD_READ")?
                    .as_deref()
                    == Some(ledger.height().to_le_bytes().as_slice())
                && database
                    .get("meta", b"committed_hash")
                    .map_err(|_| "PENDING_HEAD_READ")?
                    .as_deref()
                    == Some(ledger.state_hash().as_slice()),
            "PENDING_ORIGINAL_SIGNED_HEAD",
        )?;
        let key = public["validators"]
            .as_array()
            .ok_or("GENERATED_ROSTER")?
            .iter()
            .find(|r| r["operator_id"] == *operator)
            .and_then(|r| r["cec_public_key_hex"].as_str())
            .ok_or("VALID_ORIGINAL_SIGNER_KEY")?;
        let key = cec_lab::id(key).map_err(|_| "VALID_ORIGINAL_SIGNER_KEY")?;
        let signer = roster_keys
            .iter()
            .position(|k| k == &key)
            .ok_or("VALID_ORIGINAL_SIGNER_ROSTER")? as u32;
        require(
            database
                .get("meta", b"signer")
                .map_err(|_| "VALID_SIGNER_ROW_READ")?
                .as_deref()
                == Some(signer.to_le_bytes().as_slice()),
            "VALID_ORIGINAL_SIGNER_BINDING",
        )?;
        let positive = stage != PendingStage::BeforeFirst && operator == target;
        let intents =
            signing_history(&journal, signer, tx, &context, ledger.descriptor().roster())?;
        let txrow = database.get("tx", &tx).map_err(|_| "PENDING_TX_READ")?;
        let voterow = database
            .get("reserve_votes", &tx)
            .map_err(|_| "PENDING_VOTE_READ")?;
        if positive {
            let vote = first_vote.as_ref().ok_or("PENDING_FIRST_VOTE_REQUIRED")?;
            require(
                vote.signer == signer && intents.len() == 2,
                "PENDING_ORIGINAL_PRIOR_INTENT_REQUIRED",
            )?;
            let mut expected = vec![1, 1];
            expected.extend(context.statement(Phase::Reserve, tx));
            expected.extend(vote.encode());
            require(
                txrow.as_deref() == Some(packet.as_slice())
                    && voterow.as_deref() == Some(expected.as_slice()),
                "PENDING_EXACT_ORIGINAL_TX_AND_VOTE",
            )?;
            for nf in payment.nullifiers() {
                require(
                    database
                        .get("reserve_history", nf)
                        .map_err(|_| "PENDING_LOCK_READ")?
                        .as_deref()
                        == Some(tx.as_slice()),
                    "PENDING_ATOMIC_ORIGINAL_RESERVE_HISTORY",
                )?;
            }
        } else {
            require(
                txrow.is_none() && voterow.is_none() && intents.is_empty(),
                "PENDING_UNEXPECTED_TX_OR_INTENT",
            )?;
            for nf in payment.nullifiers() {
                require(
                    database
                        .get("reserve_history", nf)
                        .map_err(|_| "PENDING_LOCK_READ")?
                        .is_none(),
                    "PENDING_UNEXPECTED_INPUT_LOCK",
                )?;
            }
        }
        let mut rows = BTreeMap::new();
        let mut immutable = BTreeMap::new();
        let mut outbox = BTreeMap::new();
        let mut families = Vec::new();
        let mut bytes = 0usize;
        for family in cec_store::COLUMN_FAMILIES
            .iter()
            .copied()
            .chain(["default"])
        {
            let records = database
                .rows(family, 100000, 256 * 1024 * 1024)
                .map_err(|_| "PENDING_COMPLETE_CF_CENSUS")?;
            require(
                family != "default" || records.is_empty(),
                "DEFAULT_FAMILY_NOT_EMPTY",
            )?;
            summary.cf_rows_examined = summary
                .cf_rows_examined
                .checked_add(records.len() as u64)
                .ok_or("PENDING_CENSUS_BOUND")?;
            for (key, value) in records {
                bytes = bytes
                    .checked_add(key.len())
                    .and_then(|n| n.checked_add(value.len()))
                    .ok_or("PENDING_CENSUS_BOUND")?;
                require(bytes <= 1024 * 1024 * 1024, "PENDING_CENSUS_BOUND")?;
                let scoped = contains(&key, &tx)
                    || contains(&value, &tx)
                    || contains(&value, &packet)
                    || payment
                        .nullifiers()
                        .iter()
                        .chain(payment.commitments())
                        .any(|id| contains(&key, id) || contains(&value, id));
                if !scoped {
                    continue;
                }
                require(positive, "PENDING_UNEXPECTED_SCOPED_DURABLE_ROW")?;
                require(
                    matches!(
                        family,
                        "tx" | "reserve_history" | "reserve_votes" | "outbox" | "meta"
                    ),
                    "PENDING_PUBLICATION_RECEIPT_OR_APPLICATION_PRESENT",
                )?;
                if family == "meta" {
                    pending_meta_event(
                        &key,
                        &value,
                        &packet,
                        first_vote.as_ref().ok_or("PENDING_FIRST_VOTE_REQUIRED")?,
                    )?;
                }
                let hash = scoped_row_hash(family, &key);
                rows.insert(hash.clone(), sha(&value));
                if family == "outbox" {
                    require(
                        value.len() == 2 + Vote::SIZE
                            && value[0] == 1
                            && value[1] <= 1
                            && Some(&value[2..])
                                == first_vote.as_ref().map(|v| v.encode()).as_deref(),
                        "PENDING_EXACT_OUTBOX_AUTHORIZATION",
                    )?;
                    outbox.insert(hash, sha(&value[2..]));
                } else {
                    immutable.insert(hash, sha(&value));
                }
            }
            families.push(family.to_owned());
        }
        require(
            !positive || (!immutable.is_empty() && outbox.len() == 1),
            "PENDING_COMPLETE_ORIGINAL_ROWS_REQUIRED",
        )?;
        families.sort();
        drop(database);
        stopped(job)?;
        let after = operator_snapshot(&job.run_directory, operator)?;
        require(before == after, "ORIGINAL_DATABASE_OR_SIGNING_FILE_CHANGED")?;
        let before_fingerprint = pending_file_fingerprint(&before)?;
        let after_fingerprint = pending_file_fingerprint(&after)?;
        summary.operators_examined += 1;
        summary.signed_replays += 1;
        operators.push(json!({"operator_id":operator,"signer_index":signer,"rows":rows,"immutable_rows":immutable,"outbox_authorizations":outbox,
            "signing_intents":intents,"complete_families":families,"original_guard_history_verified":true,"original_files_unchanged":true,
            "guard_journal_sha256":sha(&journal),"guard_journal_bytes":journal.len(),"guard_record_count":guard.record_count,
            "prior_guard_prefix_verified":prior_prefix.is_some(),"prior_guard_prefix_bytes":prior_prefix.as_ref().map(|p|p.0),
            "prior_guard_prefix_sha256":prior_prefix.as_ref().map(|p|&p.1),"verified_durable_sequence":guard.sequence,
            "trusted_minimum_durable_sequence":job.minimum_durable_sequences[operator],"guard_image_rows_examined":guard.image_rows,
            "selected_files_before_sha256":before_fingerprint,"selected_files_after_sha256":after_fingerprint,"selected_files_count":before.len(),
            "signed_history_files":history_files,"monetary_state_sha256":monetary,"verified_height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),"native_tip_hex":hex::encode(replay.native_tip()),
            "native_inclusions":0,"applications":0,"exact_receipt_count":0,"all_inputs_unspent":true,"target_original_vote_present":positive}));
    }
    require(
        read(&job.run_directory.join("processes.json"), 1024 * 1024)? == process_raw,
        "VALID_GENERATION_CENSUS_CHANGED",
    )?;
    let data = json!({"schema":"cec-nsr-pending-valid-tx-census-v1","pending_stage":stage,"target_operator":target,"tx_id_hex":hex::encode(tx),
        "payment_sha256":sha(&packet),"complete":true,"signed_replay_verified":true,"run_id":job.run_id,"manifest_sha256":job.manifest_sha256,
        "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),"profile_id_hex":hex::encode(context.profile),
        "genesis_hash_hex":hex::encode(genesis.ledger().genesis_hash()),"engine_genesis_sha256":manifest["engine_genesis_sha256"],
        "node_image_sha256":node_image,"helper_sha256":job.helper_sha256,"helper_source_sha256":sha(include_bytes!("nsr_reliability_fixture.rs")),
        "source_binding_sha256":binding_ref.sha256,"first_response_sha256":job.first_response.as_ref().map(|r|&r.sha256),
        "first_vote_sha256":first_vote.as_ref().map(|v|sha(&v.encode())),"original_generations":generations,"process_census_sha256":sha(&process_raw),"operators":operators});
    if let Some(reference) = &job.audit_before {
        let raw = raw_reference(job, reference)?;
        let previous = &raw["data"];
        require(
            raw["action"] == "stopped_pending_valid"
                && previous["pending_stage"] == "after_first"
                && [
                    "run_id",
                    "manifest_sha256",
                    "network_id_hex",
                    "config_hash_hex",
                    "profile_id_hex",
                    "genesis_hash_hex",
                    "engine_genesis_sha256",
                    "node_image_sha256",
                    "helper_sha256",
                    "helper_source_sha256",
                    "tx_id_hex",
                    "payment_sha256",
                    "target_operator",
                    "first_response_sha256",
                    "first_vote_sha256",
                ]
                .iter()
                .all(|k| previous[*k] == data[*k]),
            "PENDING_BEFORE_EXACT_BINDING",
        )?;
        let old = previous["operators"]
            .as_array()
            .ok_or("PENDING_BEFORE_ROSTER")?;
        let new = data["operators"].as_array().ok_or("PENDING_AFTER_ROSTER")?;
        require(old.len() == 9 && new.len() == 9, "PENDING_BEFORE_ROSTER")?;
        for (a, b) in old.iter().zip(new) {
            require(
                a["operator_id"] == b["operator_id"]
                    && a["complete_families"] == b["complete_families"]
                    && a["immutable_rows"] == b["immutable_rows"]
                    && a["outbox_authorizations"] == b["outbox_authorizations"]
                    && a["signing_intents"] == b["signing_intents"]
                    && a["monetary_state_sha256"] == b["monetary_state_sha256"]
                    && a["immutable_rows"].is_object()
                    && a["signing_intents"].is_object(),
                "PENDING_ORIGINAL_AUTHORIZATION_OR_LOCK_CHANGED",
            )?;
            let prefix = a["signed_history_files"]
                .as_object()
                .ok_or("PENDING_BEFORE_SIGNED_PREFIX")?;
            require(
                !prefix.is_empty()
                    && prefix
                        .iter()
                        .all(|(key, value)| b["signed_history_files"][key] == *value)
                    && a["verified_height"]
                        .as_u64()
                        .ok_or("PENDING_BEFORE_HEIGHT")?
                        <= b["verified_height"]
                            .as_u64()
                            .ok_or("PENDING_AFTER_HEIGHT")?,
                "PENDING_SIGNED_HISTORY_PREFIX_CHANGED",
            )?;
        }
    }
    Ok((summary, data))
}

fn valid_audit(job: &Job, manifest: &Value) -> Result<(Summary, Value)> {
    let names = operator_names(manifest)?;
    require_all_operators(job, &names)?;
    trusted_sequence_map(job, &names)?;
    require(
        manifest["mode"] == "cec"
            && job.payments.len() == 1
            && (1..=4).contains(&job.original_receipts.len())
            && job.rejected_receipts.len() <= 1
            && job.prepared.is_none()
            && job.sender_wallet.is_none()
            && job.recipient_wallets.is_none()
            && job.allocations_atomic.is_none()
            && job.amounts_atomic.is_none()
            && job.audit_before.is_none()
            && job
                .minimum_durable_sequences
                .values()
                .all(|sequence| *sequence > 0),
        "STOPPED_VALID_EXACT_SCOPE",
    )?;
    let packet = pinned(&job.payments[0], &job.run_directory, 10000)?;
    let tx = cec_crypto::transaction_id(&packet);
    let originals = job
        .original_receipts
        .iter()
        .map(|r| pinned(r, &job.run_directory, 65536 - 83))
        .collect::<Result<Vec<_>>>()?;
    let mutants = job
        .rejected_receipts
        .iter()
        .map(|r| pinned(r, &job.run_directory, 65536 - 83))
        .collect::<Result<Vec<_>>>()?;
    require(
        originals
            .iter()
            .chain(&mutants)
            .map(|raw| sha(raw))
            .collect::<BTreeSet<_>>()
            .len()
            == originals.len() + mutants.len(),
        "VALID_DISTINCT_EXACT_RECEIPT_PINS",
    )?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let context = genesis.ledger().context();
    valid_genesis_context(manifest, &context)?;
    let mut required_signature_rows = BTreeSet::new();
    for original in &originals {
        let receipt = cec_core::certificate::Receipt::decode(
            original,
            &context,
            genesis.ledger().descriptor().roster(),
            10000,
        )
        .map_err(|_| "VALID_GENUINE_ORIGINAL_RECEIPT")?;
        require(receipt.payment == packet, "VALID_RECEIPT_EXACT_PAYMENT")?;
        for certificate in [&receipt.reserve, &receipt.publish] {
            let encoded = certificate
                .certificate()
                .encode()
                .map_err(|_| "VALID_RECEIPT_CERTIFICATE")?;
            let mut reader =
                Reader::new(&encoded, 4096).map_err(|_| "VALID_RECEIPT_CERTIFICATE")?;
            reader.u8().map_err(|_| "VALID_RECEIPT_CERTIFICATE")?;
            reader
                .fixed::<32>()
                .map_err(|_| "VALID_RECEIPT_CERTIFICATE")?;
            let bitmap = reader.bytes(2).map_err(|_| "VALID_RECEIPT_CERTIFICATE")?;
            for signer in 0..9u32 {
                if bitmap[signer as usize / 8] & (1 << (signer % 8)) != 0 {
                    required_signature_rows.insert((signer, certificate.phase() as u8));
                }
            }
        }
    }
    for mutant in &mutants {
        require(
            originals
                .iter()
                .any(|original| exact_reserve_signature_mutation(original, mutant).is_ok()),
            "VALID_MUTANT_SIGNATURE_ONLY_BINDING",
        )?;
        require(
            cec_core::certificate::Receipt::decode(
                mutant,
                &context,
                genesis.ledger().descriptor().roster(),
                10000,
            )
            .is_err(),
            "VALID_MUTANT_CERTIFICATE_MUST_FAIL",
        )?;
    }
    let node_image = readonly_image_sha(&job.run_directory.join("bin/cec-node"))?;
    require(
        manifest["binaries"]["node"]["sha256"] == node_image,
        "VALID_EXACT_NODE_IMAGE",
    )?;
    let binding_ref = job
        .source_binding
        .as_ref()
        .ok_or("VALID_QUALIFIED_SOURCE_BINDING_REQUIRED")?;
    let binding: Value =
        serde_json::from_slice(&pinned(binding_ref, &job.run_directory, 1024 * 1024)?)
            .map_err(|_| "VALID_SOURCE_BINDING_JSON")?;
    require(
        binding["schema"] == "cec-nsr-qualified-producer-binding-v1"
            && binding["run_id"] == job.run_id
            && binding["manifest_sha256"] == job.manifest_sha256
            && binding["helper_sha256"] == job.helper_sha256
            && binding["node_image_sha256"] == node_image
            && binding["helper_source_sha256"] == sha(include_bytes!("nsr_reliability_fixture.rs")),
        "VALID_PRODUCER_SOURCE_IMAGE_BINDING",
    )?;
    let process_raw = read(&job.run_directory.join("processes.json"), 1024 * 1024)?;
    let process: Value =
        serde_json::from_slice(&process_raw).map_err(|_| "VALID_PROCESS_CENSUS_JSON")?;
    let process_rows = process["processes"]
        .as_array()
        .ok_or("VALID_PROCESS_CENSUS")?;
    let generations = process_rows.iter().filter(|row| row["kind"] == "node").map(|row|
        json!({"operator_id":row["operator"],"boot_id":row["boot_id"],"pid":row["pid"],"start_ticks":row["start_ticks"]}))
        .collect::<Vec<_>>();
    require(
        names
            .iter()
            .all(|name| generations.iter().any(|row| row["operator_id"] == *name)),
        "VALID_ORIGINAL_N9_GENERATIONS_REQUIRED",
    )?;
    let public = read(
        &job.run_directory.join("generated-public.json"),
        4 * 1024 * 1024,
    )?;
    require(
        manifest["immutable_files_sha256"]["generated-public.json"] == sha(&public),
        "GENERATED_PUBLIC_PIN",
    )?;
    let public: Value = serde_json::from_slice(&public).map_err(|_| "GENERATED_PUBLIC_JSON")?;
    let roster_keys = genesis
        .ledger()
        .descriptor()
        .roster()
        .keys()
        .collect::<Vec<_>>();
    let mut summary = Summary {
        schema: "cec-nsr-reliability-fixture-summary-v1",
        state: "PASS",
        action: Some(job.action),
        genuine_payment_count: 1,
        original_validator_state_unchanged: true,
        ..Summary::default()
    };
    let mut operators = Vec::new();
    let mut expected_state = None;
    let mut history_total = 0usize;
    let mut exact_once = None;
    for operator in &names {
        stopped(job)?;
        let before = operator_snapshot(&job.run_directory, operator)?;
        let replay = replay(job, operator, &genesis)?;
        let ledger = replay.ledger();
        let committed = valid_committed_payment(ledger, &tx, &packet)?;
        let payment = committed.payment();
        let mut total_fees = 0u128;
        for item in ledger.committed_payments() {
            total_fees = total_fees
                .checked_add(item.payment().fee() as u128)
                .ok_or("VALID_NATIVE_FEE_SUM_BOUND")?;
        }
        require(
            ledger.issued() == genesis.ledger().issued() && ledger.collected_fees() == total_fees,
            "VALID_NATIVE_VALUE_AND_FEE_CONSERVATION",
        )?;
        if let Some(expected) = expected_state {
            require(
                ledger.state_hash() == expected,
                "N9_SIGNED_STATE_CONVERGENCE",
            )?;
        }
        expected_state = Some(ledger.state_hash());
        let database = readonly_rows(job, operator)?;
        let (guard, journal) = reconcile_guard(job, manifest, operator, &database)?;
        let mut expected_head = vec![1];
        expected_head.extend(ledger.height().to_le_bytes());
        expected_head.extend(ledger.state_hash());
        expected_head.extend(ledger.root());
        expected_head.extend(ledger.tree_size().to_le_bytes());
        expected_head.extend(ledger.history());
        expected_head.extend(ledger.issued().to_le_bytes());
        expected_head.extend(ledger.collected_fees().to_le_bytes());
        require(
            database
                .get("tree_state", b"head")
                .map_err(|_| "VALID_HEAD_ROW_READ")?
                .as_deref()
                == Some(expected_head.as_slice())
                && database
                    .get("meta", b"committed_height")
                    .map_err(|_| "VALID_HEAD_ROW_READ")?
                    .as_deref()
                    == Some(ledger.height().to_le_bytes().as_slice())
                && database
                    .get("meta", b"committed_hash")
                    .map_err(|_| "VALID_HEAD_ROW_READ")?
                    .as_deref()
                    == Some(ledger.state_hash().as_slice()),
            "VALID_ORIGINAL_DATABASE_SIGNED_HEAD_REQUIRED",
        )?;
        let marker = database
            .get("checkpoint_tx", &tx)
            .map_err(|_| "VALID_CHECKPOINT_MARKER_READ")?;
        let location = ledger
            .applied()
            .get(&tx)
            .copied()
            .ok_or("VALID_SIGNED_APPLICATION_MISSING")?;
        require_durable_winner_marker(marker.as_deref(), location)?;
        require(
            location == (committed.height(), committed.index()),
            "VALID_NATIVE_APPLICATION_LOCATION",
        )?;
        require(
            database
                .get("tx", &tx)
                .map_err(|_| "VALID_PAYMENT_ROW_READ")?
                .as_deref()
                == Some(packet.as_slice()),
            "VALID_ORIGINAL_PAYMENT_ROW_REQUIRED",
        )?;
        for nf in payment.nullifiers() {
            require(
                database
                    .get("checkpoint_spends", nf)
                    .map_err(|_| "VALID_SPEND_ROW_READ")?
                    .as_deref()
                    == Some(tx.as_slice())
                    && ledger.spends().get(nf) == Some(&tx),
                "VALID_EXACT_NATIVE_NULLIFIER_APPLICATION",
            )?;
        }
        for (index, commitment) in payment.commitments().iter().enumerate() {
            let position = committed
                .first_position()
                .checked_add(index as u64)
                .ok_or("VALID_COMMITMENT_POSITION_BOUND")?;
            require(
                database
                    .get("commitments", &position.to_be_bytes())
                    .map_err(|_| "VALID_COMMITMENT_ROW_READ")?
                    .as_deref()
                    == Some(commitment.as_slice()),
                "VALID_EXACT_NATIVE_COMMITMENT_APPLICATION",
            )?;
        }
        let public_key = public["validators"]
            .as_array()
            .ok_or("GENERATED_ROSTER")?
            .iter()
            .find(|row| row["operator_id"] == *operator)
            .and_then(|row| row["cec_public_key_hex"].as_str())
            .ok_or("VALID_ORIGINAL_SIGNER_KEY")?;
        let public_key = cec_lab::id(public_key).map_err(|_| "VALID_ORIGINAL_SIGNER_KEY")?;
        let signer = roster_keys
            .iter()
            .position(|key| key == &public_key)
            .ok_or("VALID_ORIGINAL_SIGNER_ROSTER")? as u32;
        require(
            database
                .get("meta", b"signer")
                .map_err(|_| "VALID_SIGNER_ROW_READ")?
                .as_deref()
                == Some(signer.to_le_bytes().as_slice()),
            "VALID_ORIGINAL_SIGNER_BINDING",
        )?;
        for (phase, family) in [
            (Phase::Reserve, "reserve_votes"),
            (Phase::Publish, "publish_votes"),
        ] {
            if required_signature_rows.contains(&(signer, phase as u8)) {
                let row = database
                    .get(family, &tx)
                    .map_err(|_| "VALID_CERT_SIGNER_ROW_READ")?
                    .ok_or("VALID_ORIGINAL_CERT_SIGNER_ROW_MISSING")?;
                let mut prefix = vec![1, 1];
                prefix.extend(ledger.context().statement(phase, tx));
                require(
                    row.len() == prefix.len() + Vote::SIZE && row.starts_with(&prefix),
                    "VALID_ORIGINAL_CERT_SIGNER_ROW_SHAPE",
                )?;
                let vote = Vote::decode(&row[prefix.len()..])
                    .map_err(|_| "VALID_ORIGINAL_CERT_SIGNER_VOTE")?;
                require(
                    vote.tx == tx && vote.phase == phase && vote.signer == signer,
                    "VALID_ORIGINAL_CERT_SIGNER_IDENTITY",
                )?;
                ledger
                    .descriptor()
                    .roster()
                    .verify_vote(&ledger.context(), &vote)
                    .map_err(|_| "VALID_ORIGINAL_CERT_SIGNER_SIGNATURE")?;
            }
        }
        let intents = signing_history(
            &journal,
            signer,
            tx,
            &ledger.context(),
            ledger.descriptor().roster(),
        )?;
        history_total += intents.len();
        let mut hashes = BTreeMap::new();
        let mut families = Vec::new();
        let mut counts = originals
            .iter()
            .chain(&mutants)
            .map(|raw| (sha(raw), 0u64))
            .collect::<BTreeMap<_, _>>();
        let mut bytes = 0usize;
        for family in cec_store::COLUMN_FAMILIES
            .iter()
            .copied()
            .chain(["default"])
        {
            let records = database
                .rows(family, 100000, 256 * 1024 * 1024)
                .map_err(|_| "VALID_COMPLETE_CF_CENSUS_REQUIRED")?;
            require(
                family != "default" || records.is_empty(),
                "DEFAULT_FAMILY_NOT_EMPTY",
            )?;
            summary.cf_rows_examined += records.len() as u64;
            for (key, value) in &records {
                bytes = bytes
                    .checked_add(key.len())
                    .and_then(|n| n.checked_add(value.len()))
                    .ok_or("VALID_CENSUS_BOUND")?;
                require(bytes <= 1024 * 1024 * 1024, "VALID_CENSUS_BOUND")?;
                let scoped = contains(key, &tx)
                    || contains(value, &tx)
                    || contains(value, &packet)
                    || payment
                        .nullifiers()
                        .iter()
                        .chain(payment.commitments())
                        .any(|id| contains(key, id) || contains(value, id));
                if scoped {
                    hashes.insert(scoped_row_hash(family, key), sha(value));
                }
                if family == "receipts" {
                    observe_valid_receipt_row(tx, key, value, &originals, &mutants, &mut counts)?;
                }
            }
            families.push(family.to_owned());
        }
        for original in &originals {
            require(
                counts[&sha(original)] > 0,
                "VALID_EXACT_ORIGINAL_RECEIPT_MISSING",
            )?;
        }
        for mutant in &mutants {
            require(counts[&sha(mutant)] == 0, "VALID_MUTANT_RECEIPT_RETAINED")?;
        }
        families.sort();
        require(!hashes.is_empty(), "VALID_ORIGINAL_SCOPED_ROWS_REQUIRED")?;
        drop(database);
        stopped(job)?;
        require(
            before == operator_snapshot(&job.run_directory, operator)?,
            "ORIGINAL_DATABASE_OR_SIGNING_FILE_CHANGED",
        )?;
        summary.operators_examined += 1;
        summary.signed_replays += 1;
        summary.native_winner_inclusions += 1;
        operators.push(json!({"operator_id":operator,"rows":hashes,"signing_intents":intents,
            "exact_receipt_counts":counts,"complete_families":families,"original_guard_history_verified":true,
            "original_files_unchanged":true,"guard_journal_sha256":sha(&journal),"guard_record_count":guard.record_count,
            "trusted_minimum_durable_sequence":job.minimum_durable_sequences[operator],"verified_durable_sequence":guard.sequence,
            "guard_image_rows_examined":guard.image_rows,"verified_height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
            "native_tip_hex":hex::encode(replay.native_tip()),"native_inclusions":1,"applications":1,
            "payment_fee_atomic":payment.fee(),"issued_atomic":ledger.issued().to_string(),"collected_fees_atomic":ledger.collected_fees().to_string()}));
        let outcome = json!({"signed_replay_verified":true,"tx_id_hex":hex::encode(tx),"native_inclusions":1,
            "applications":1,"fee_occurrences":1,"value_and_fee_conserved":true,"payment_fee_atomic":payment.fee(),
            "application_height":location.0,"application_index":location.1,"verified_n9_replays":9,
            "inclusion_count_scope":"one_payment_replicated_across_nine_independent_signed_replays"});
        if let Some(previous) = &exact_once {
            require(previous == &outcome, "VALID_N9_EXACT_ONCE_DISAGREEMENT")?;
        }
        exact_once = Some(outcome);
    }
    require(
        history_total > 0,
        "VALID_PRIOR_PRIVATE_SIGNING_HISTORY_REQUIRED",
    )?;
    require(
        read(&job.run_directory.join("processes.json"), 1024 * 1024)? == process_raw,
        "VALID_GENERATION_CENSUS_CHANGED",
    )?;
    Ok((
        summary,
        json!({"schema":"cec-nsr-valid-tx-census-v1","tx_id_hex":hex::encode(tx),"payment_sha256":sha(&packet),
        "complete":true,"signed_replay_verified":true,"run_id":job.run_id,"manifest_sha256":job.manifest_sha256,
        "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),
        "profile_id_hex":hex::encode(context.profile),"genesis_hash_hex":hex::encode(genesis.ledger().genesis_hash()),
        "engine_genesis_sha256":manifest["engine_genesis_sha256"],"node_image_sha256":node_image,
        "helper_sha256":job.helper_sha256,"helper_source_sha256":sha(include_bytes!("nsr_reliability_fixture.rs")),
        "source_binding_sha256":binding_ref.sha256,"original_generations":generations,"process_census_sha256":sha(&process_raw),
        "operators":operators,"exact_once":exact_once}),
    ))
}

// A journal restore retains authenticated history but deliberately clears the
// in-memory ledger/notes. Use the unchanged, strict public genesis scan to
// reconstruct eligibility; never synthesize balances or reset the journal.
fn initialize_restored_fork_genesis(
    fork: &mut Wallet,
    crypto: &cec_crypto::NativeCrypto,
    ledger: &cec_ledger::Ledger,
    trusted_genesis: Id,
) -> Result<()> {
    fork.initialize_genesis(crypto, ledger, trusted_genesis)
        .map_err(|_| "FORK_GENESIS_INITIALIZATION")
}
// Reopening retains the exact pending journal but intentionally has no
// in-memory ledger. Re-scan only the unchanged authenticated original genesis;
// this reconstructs notes and their existing locks without creating an intent.
fn initialize_reopened_pressure_genesis(
    wallet: &mut Wallet,
    crypto: &cec_crypto::NativeCrypto,
    ledger: &cec_ledger::Ledger,
    tx: &Id,
    packet: &[u8],
) -> Result<()> {
    exact_pending(wallet, tx, packet)?;
    wallet
        .initialize_genesis(crypto, ledger, ledger.genesis_hash())
        .map_err(|_| "PRESSURE_REOPEN_GENESIS_INITIALIZATION")?;
    exact_pending(wallet, tx, packet)
}
fn require_durable_winner_marker(marker: Option<&[u8]>, expected: (u64, u32)) -> Result<()> {
    let marker = marker.ok_or("LOCAL_WINNER_CHECKPOINT_MISSING")?;
    // Pinned writer::applied_record stores exactly height:u64LE,index:u32LE.
    let mut exact = expected.0.to_le_bytes().to_vec();
    exact.extend(expected.1.to_le_bytes());
    require(marker == exact, "LOCAL_WINNER_CHECKPOINT_REPLAY_MISMATCH")
}
fn prepare_pressure(job: &Job) -> Result<(Summary, Value)> {
    require(
        job.payments.is_empty()
            && job.operators.is_empty()
            && job.prepared.is_none()
            && job.recipient_wallets.is_none()
            && job.allocations_atomic.is_none()
            && job.amounts_atomic.is_none()
            && job.history_directory.is_none()
            && job.height.is_none()
            && job.audit_before.is_none(),
        "FRESH_PRESSURE_PREPARATION_SCOPE",
    )?;
    let sender = job
        .sender_wallet
        .as_ref()
        .filter(|s| identifier(s))
        .ok_or("PRESSURE_SENDER")?;
    let recipient = job
        .recipient_wallet
        .as_ref()
        .filter(|s| identifier(s))
        .ok_or("PRESSURE_RECIPIENT")?;
    require(
        sender.as_str() == "pressure-s"
            && recipient.as_str() == "pressure-r"
            && sender != recipient
            && job.allocation_atomic == Some(101)
            && job.amount_atomic == Some(100),
        "PRESSURE_EXACT_DISJOINT_FUNDING",
    )?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let crypto = genesis.crypto();
    let fee = genesis.ledger().payment_context().fee;
    require(fee == 1, "PRESSURE_EXACT_FEE")?;
    let input = value(&job.run_directory.join("input-plan.json"), 4 * 1024 * 1024)?;
    let wallets = input["wallets"].as_array().ok_or("INPUT_WALLETS")?;
    require(
        wallets.iter().filter(|v| v["name"] == *sender).count() == 1
            && wallets
                .iter()
                .any(|v| v["name"] == *sender && v["allocations_atomic"] == json!(["101"]))
            && wallets.iter().filter(|v| v["name"] == *recipient).count() == 1
            && wallets
                .iter()
                .any(|v| v["name"] == *recipient && v["allocations_atomic"] == json!([])),
        "PRESSURE_PINNED_GENESIS_WALLETS",
    )?;
    let path = job.run_directory.join("wallets").join(sender);
    let keys = job.run_directory.join("keyrings").join(sender);
    fresh_wallet_files(&path, &keys)?;
    let mut wallet = Wallet::open(&path, &keys).map_err(|_| "PRESSURE_SENDER_OPEN")?;
    require(
        wallet.pending_ids().next().is_none(),
        "PRESSURE_UNUSED_SENDER",
    )?;
    wallet
        .initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())
        .map_err(|_| "PRESSURE_GENESIS_INITIALIZATION")?;
    require(
        wallet.pending_ids().next().is_none(),
        "PRESSURE_UNUSED_SENDER",
    )?;
    funded(&wallet, 101, 0)?;
    let mut receiver = Wallet::open(
        &job.run_directory.join("wallets").join(recipient),
        &job.run_directory.join("keyrings").join(recipient),
    )
    .map_err(|_| "PRESSURE_RECIPIENT_OPEN")?;
    let address = receiver.receiver().map_err(|_| "PRESSURE_ADDRESS")?;
    let request = PaymentRequest::from_address(
        &address,
        &genesis.ledger().context().network,
        100,
    )
    .map_err(|_| "PRESSURE_REQUEST")?;
    let request_path = job.output_directory.join("pressure-request.json");
    let request_bytes = serde_json::to_vec(&json!({"address":address,"amount":100}))
        .map_err(|_| "PRIVATE_PAYMENT_REQUEST_ENCODING")?;
    write_new(&request_path, &request_bytes)?;
    let mut timings = WalletTimings::new(std::time::Instant::now());
    let submission = wallet
        .prepare_payment_with_timings(&crypto, &request, &mut timings)
        .map_err(|_| "GENUINE_PRESSURE_PROVING")?;
    let payment = crypto
        .verify_payment(
            submission.bytes(),
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "GENUINE_PRESSURE_VERIFICATION")?;
    exact_pending(&wallet, payment.tx_id(), payment.bytes())?;
    funded(&wallet, 0, 101)?;
    let payment_path = job.output_directory.join("pressure-payment.bin");
    write_new(&payment_path, payment.bytes())?;
    let wallet_before_reopen = snapshot_tree(&path)?;
    let keyring_before_reopen = snapshot_tree(&keys)?;
    drop(wallet);
    let mut reopened = Wallet::open(&path, &keys).map_err(|_| "PRESSURE_DURABLE_PENDING_REOPEN")?;
    initialize_reopened_pressure_genesis(
        &mut reopened,
        &crypto,
        genesis.ledger(),
        payment.tx_id(),
        payment.bytes(),
    )?;
    funded(&reopened, 0, 101)?;
    require(
        snapshot_tree(&path)? == wallet_before_reopen
            && snapshot_tree(&keys)? == keyring_before_reopen,
        "PRESSURE_REOPEN_PRIVATE_STATE_CHANGED",
    )?;
    Ok((
        Summary {
            schema: "cec-nsr-reliability-fixture-summary-v1",
            state: "PREPARED",
            action: Some(job.action),
            genuine_payment_count: 1,
            ..Summary::default()
        },
        json!({"schema":"cec-nsr-pressure-prepared-v1", "sender_wallet":sender,
            "recipient_wallet":recipient,"allocation_atomic":101,"amount_atomic":100,"fee_atomic":fee,
            "payment":{"path":payment_path,"sha256":sha(payment.bytes())},
            "original_request":{"path":request_path,"sha256":sha(&request_bytes)},
            "tx_id_hex":hex::encode(payment.tx_id()),"real_input_count":1,
            "nullifiers_hex":payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
            "durable_pending_reopened":true,"submission_attempted":false,
            "validator_key_copy":false,"wallet_fork":false,
            "preparation_timings":timings.public_json().map_err(|_| "SAFE_PREPARATION_TIMINGS")?}),
    ))
}

fn prepare_conflict(job: &Job) -> Result<(Summary, Value)> {
    require(
        job.payments.is_empty()
            && job.prepared.is_none()
            && job.history_directory.is_none()
            && job.height.is_none(),
        "FRESH_CONFLICT_PREPARATION_SCOPE",
    )?;
    let sender = job
        .sender_wallet
        .as_ref()
        .filter(|s| identifier(s))
        .ok_or("SENDER_WALLET")?;
    let recipients = job.recipient_wallets.as_ref().ok_or("RECIPIENT_WALLETS")?;
    require(
        recipients.iter().all(|s| identifier(s))
            && recipients[0] != recipients[1]
            && !recipients.contains(sender),
        "DISJOINT_RECIPIENT_WALLETS",
    )?;
    let allocations = job.allocations_atomic.ok_or("DECLARED_TWO_NOTES")?;
    let amounts = job.amounts_atomic.ok_or("DECLARED_AMOUNTS")?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let crypto = genesis.crypto();
    let fee = genesis.ledger().payment_context().fee;
    let minimum = allocations[0].min(allocations[1]);
    let maximum = allocations[0].max(allocations[1]);
    let total = u128::from(allocations[0]) + u128::from(allocations[1]);
    require(
        minimum > fee
            && u128::from(amounts[0]) + u128::from(fee) > u128::from(maximum)
            && u128::from(amounts[0]) + u128::from(fee) <= total
            && amounts[1].checked_add(fee) == Some(minimum),
        "TWO_INPUT_LOSER_SINGLE_INPUT_ZERO_CHANGE_WINNER",
    )?;
    let input = value(&job.run_directory.join("input-plan.json"), 4 * 1024 * 1024)?;
    let declared = input["wallets"]
        .as_array()
        .ok_or("INPUT_WALLETS")?
        .iter()
        .find(|v| v["name"] == *sender)
        .ok_or("DECLARED_SENDER")?;
    require(
        declared["allocations_atomic"]
            == json!([allocations[0].to_string(), allocations[1].to_string()]),
        "EXACT_TWO_GENESIS_NOTE_ALLOCATIONS",
    )?;
    for recipient in recipients {
        require(
            input["wallets"]
                .as_array()
                .ok_or("INPUT_WALLETS")?
                .iter()
                .any(|v| v["name"] == *recipient && v["allocations_atomic"] == json!([])),
            "INITIALLY_UNFUNDED_RECIPIENT",
        )?;
    }
    let wallet_path = job.run_directory.join("wallets").join(sender);
    let keyring = job.run_directory.join("keyrings").join(sender);
    fresh_wallet_files(&wallet_path, &keyring)?;
    let mut original = Wallet::open(&wallet_path, &keyring).map_err(|_| "ORIGINAL_SENDER_OPEN")?;
    require(
        original.pending_ids().next().is_none(),
        "UNUSED_ORIGINAL_SENDER",
    )?;
    original
        .initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())
        .map_err(|_| "ORIGINAL_GENESIS_INITIALIZATION")?;
    require(
        original.pending_ids().next().is_none(),
        "UNUSED_ORIGINAL_SENDER",
    )?;
    funded(&original, total, 0)?;
    let original_pre_fork = sha(&read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)?);
    let mut fork = fork_sender(&original, &keyring, &job.output_directory)?;
    require(fork.pending_ids().next().is_none(), "UNUSED_RESTORED_FORK")?;
    initialize_restored_fork_genesis(
        &mut fork,
        &crypto,
        genesis.ledger(),
        genesis.ledger().genesis_hash(),
    )?;
    require(fork.pending_ids().next().is_none(), "UNUSED_RESTORED_FORK")?;
    funded(&fork, total, 0)?;
    let origin = std::time::Instant::now();
    let mut prepared = Vec::new();
    for (index, wallet) in [&mut original, &mut fork].into_iter().enumerate() {
        let mut receiver = Wallet::open(
            &job.run_directory.join("wallets").join(&recipients[index]),
            &job.run_directory.join("keyrings").join(&recipients[index]),
        )
        .map_err(|_| "RECIPIENT_OPEN")?;
        let address = receiver.receiver().map_err(|_| "RECIPIENT_ADDRESS")?;
        let request = PaymentRequest::from_address(
            &address,
            &genesis.ledger().context().network,
            amounts[index],
        )
        .map_err(|_| "PAYMENT_REQUEST")?;
        let request_path = job.output_directory.join(if index == 0 {
            "original-loser-request.json"
        } else {
            "fork-winner-request.json"
        });
        let request_bytes = serde_json::to_vec(&json!({"address":address,"amount":amounts[index]}))
            .map_err(|_| "PRIVATE_PAYMENT_REQUEST_ENCODING")?;
        write_new(&request_path, &request_bytes)?;
        let mut timings = WalletTimings::new(origin);
        let submission = wallet
            .prepare_payment_with_timings(&crypto, &request, &mut timings)
            .map_err(|_| "GENUINE_CONFLICT_PROVING")?;
        let payment = crypto
            .verify_payment(
                submission.bytes(),
                &genesis.ledger().payment_context(),
                genesis.ledger().accepted_roots(),
            )
            .map_err(|_| "GENUINE_CONFLICT_VERIFICATION")?;
        exact_pending(wallet, payment.tx_id(), payment.bytes())?;
        if index == 0 {
            funded(wallet, 0, total)?;
        } else {
            funded(wallet, u128::from(maximum), u128::from(minimum))?;
        }
        let filename = if index == 0 {
            "original-loser.bin"
        } else {
            "fork-winner.bin"
        };
        write_new(&job.output_directory.join(filename), payment.bytes())?;
        prepared.push((
            payment,
            timings
                .public_json()
                .map_err(|_| "SAFE_PREPARATION_TIMINGS")?,
            json!({"path":request_path,"sha256":sha(&request_bytes)}),
        ));
    }
    let overlap = prepared[0]
        .0
        .nullifiers()
        .iter()
        .filter(|nf| prepared[1].0.nullifiers().contains(nf))
        .copied()
        .collect::<Vec<_>>();
    let nonoverlap = prepared[0]
        .0
        .nullifiers()
        .iter()
        .filter(|nf| !prepared[1].0.nullifiers().contains(nf))
        .copied()
        .collect::<Vec<_>>();
    require(
        overlap.len() == 1
            && nonoverlap.len() == 1
            && prepared[0].0.tx_id() != prepared[1].0.tx_id()
            && prepared[0].0.anchor() == prepared[1].0.anchor(),
        "GENUINE_EXACT_OVERLAP_AND_UNSHARED_INPUT",
    )?;
    let original_pending = sha(&read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)?);
    drop(original);
    drop(fork);
    for (index, (wallet, keys)) in [
        (&wallet_path, &keyring),
        (
            &job.output_directory.join("fork-wallet"),
            &job.output_directory.join("fork-keyring"),
        ),
    ]
    .into_iter()
    .enumerate()
    {
        let reopened = Wallet::open(wallet, keys).map_err(|_| "DURABLE_PENDING_REOPEN")?;
        exact_pending(
            &reopened,
            prepared[index].0.tx_id(),
            prepared[index].0.bytes(),
        )?;
    }
    let branches=prepared.iter().enumerate().map(|(index,(payment,timings,request))|json!({"branch":if index==0{"loser"}else{"winner"},"path":job.output_directory.join(if index==0{"original-loser.bin"}else{"fork-winner.bin"}),"sha256":sha(payment.bytes()),"tx_id_hex":hex::encode(payment.tx_id()),"nullifiers_hex":payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),"amount_atomic":amounts[index],"recipient_wallet":recipients[index],"original_request":request,"real_input_count":if index==0{2}else{1},"preparation_timings":timings})).collect::<Vec<_>>();
    Ok((
        Summary {
            schema: "cec-nsr-reliability-fixture-summary-v1",
            state: "PREPARED",
            action: Some(job.action),
            genuine_payment_count: 2,
            overlap_count: 1,
            losing_nonoverlap_nullifiers: 1,
            ..Summary::default()
        },
        json!({"sender_wallet":sender,"recipient_wallets":recipients,"allocations_atomic":allocations,"amounts_atomic":amounts,"fee_atomic":fee,"branches":branches,"overlap_nullifier_hex":hex::encode(overlap[0]),"losing_nonoverlap_nullifier_hex":hex::encode(nonoverlap[0]),"losing_nonoverlap_value_atomic":maximum,
 "lineage":{"schema":"cec-nsr-intentional-malicious-wallet-fork-v1","source_original_wallet_sha256":original_pre_fork,"original_pending_wallet_sha256":original_pending,"retained_archive":job.output_directory.join("fork-sender-journal.age"),"archive_sha256":sha(&read(&job.output_directory.join("fork-sender-journal.age"),MAX_FORK_JOURNAL)?),"original_reset":false,"validator_key_copy":false},"submission_attempted":false}),
    ))
}
fn raw_reference(job: &Job, reference: &Reference) -> Result<Value> {
    let raw: Value =
        serde_json::from_slice(&pinned(reference, &job.run_directory, 4 * 1024 * 1024)?)
            .map_err(|_| "FIXTURE_RAW_JSON")?;
    require(
        raw["schema"] == "cec-nsr-reliability-fixture-raw-v1"
            && raw["run_id"] == job.run_id
            && raw["manifest_sha256"] == job.manifest_sha256
            && raw["helper_sha256"] == job.helper_sha256,
        "FIXTURE_RAW_BINDING",
    )?;
    Ok(raw)
}
fn prepared_raw(job: &Job) -> Result<(Value, Option<Value>)> {
    let raw = raw_reference(job, job.prepared.as_ref().ok_or("PREPARED_REFERENCE")?)?;
    if raw["action"] == "conflict_prepare" {
        return Ok((raw, None));
    }
    require(
        raw["action"] == "conflict_seed",
        "PREPARED_OR_SEEDED_ACTION",
    )?;
    let reference: Reference = serde_json::from_value(raw["data"]["prepared_reference"].clone())
        .map_err(|_| "SEEDED_PREPARED_REFERENCE")?;
    let prepared = raw_reference(job, &reference)?;
    require(prepared["action"] == "conflict_prepare", "PREPARED_ACTION")?;
    Ok((prepared, Some(raw)))
}
fn branch_payment(job: &Job, prepared: &Value, index: usize) -> Result<Vec<u8>> {
    let branch = &prepared["data"]["branches"]
        .as_array()
        .ok_or("PREPARED_BRANCHES")?
        .get(index)
        .ok_or("PREPARED_BRANCH")?;
    let reference: Reference =
        serde_json::from_value(json!({"path":branch["path"],"sha256":branch["sha256"]}))
            .map_err(|_| "BRANCH_REFERENCE")?;
    let raw = pinned(&reference, &job.run_directory, MAX_PAYMENT)?;
    require(
        branch["tx_id_hex"] == hex::encode(cec_crypto::transaction_id(&raw)),
        "BRANCH_TRANSACTION_ID",
    )?;
    Ok(raw)
}
fn seed_conflict(job: &Job, manifest: &Value) -> Result<(Summary, Value)> {
    require(
        manifest["mode"] == "cec"
            && job.payments.is_empty()
            && job.history_directory.is_none()
            && job.height.is_none(),
        "STOPPED_CEC_SEED_SCOPE",
    )?;
    let names = operator_names(manifest)?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    require(
        !job.operators.is_empty()
            && job.operators.len() <= genesis.ledger().descriptor().roster().faults()
            && job.operators.iter().collect::<BTreeSet<_>>().len() == job.operators.len()
            && job.operators.iter().all(|n| names.contains(n)),
        "PARTIAL_EXCLUSION_SUBSET",
    )?;
    let (prepared, seeded) = prepared_raw(job)?;
    require(seeded.is_none(), "NO_RESEED_OR_REUSE")?;
    let loser = branch_payment(job, &prepared, 0)?;
    let payment = genesis
        .crypto()
        .verify_payment(
            &loser,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "SEED_GENUINE_PROOF")?;
    let profile = cec_abci::cli::ProfileFiles::load(&job.run_directory.join("profile"))
        .map_err(|_| "PROFILE_BINDING")?;
    let mut operators = Vec::new();
    for operator in &job.operators {
        stopped(job)?;
        let base = job.run_directory.join("validators").join(operator);
        let key_before = stamp(&base.join("identity/cec-signing-key.bin"))?;
        let writer = DurableWriter::open(
            WriterConfig {
                database: base.join("cec-data"),
                identity: base.join("identity"),
            },
            genesis.ledger().clone(),
            profile.artifacts(),
        )
        .map_err(|_| "ORIGINAL_DURABLE_WRITER_OPEN")?;
        require(
            writer
                .artifact("reserve_votes", payment.tx_id())
                .map_err(|_| "EXISTING_RESERVE_VOTE")?
                .is_none(),
            "FRESH_PARTIAL_RESERVATION_REQUIRED",
        )?;
        let pending = match writer
            .reserve(&loser)
            .map_err(|_| "DURABLE_TWO_INPUT_RESERVATION")?
        {
            VoteOutcome::Vote(v) => v,
            _ => return Err("RESERVATION_VOTE_REQUIRED"),
        };
        require(
            pending.vote.phase == Phase::Reserve
                && pending.vote.tx == *payment.tx_id()
                && !pending.delivered,
            "EXACT_PARTIAL_RESERVE_VOTE",
        )?;
        genesis
            .ledger()
            .descriptor()
            .roster()
            .verify_vote(&genesis.ledger().context(), &pending.vote)
            .map_err(|_| "STRICT_PARTIAL_RESERVE_SIGNATURE")?;
        for nf in payment.nullifiers() {
            require(
                writer
                    .artifact("reserve_history", nf)
                    .map_err(|_| "RESERVE_HISTORY_READ")?
                    .as_deref()
                    == Some(payment.tx_id().as_slice()),
                "ATOMIC_ALL_INPUT_RESERVATION",
            )?;
        }
        let vote = pending.vote.encode();
        write_new(
            &job.output_directory.join(format!("reserve-{operator}.bin")),
            &vote,
        )?;
        let status = writer.status().map_err(|_| "SEED_STATUS")?;
        drop(writer);
        stopped(job)?;
        require(
            key_before == stamp(&base.join("identity/cec-signing-key.bin"))?,
            "SIGNING_KEY_CHANGED",
        )?;
        operators.push(json!({"operator":operator,"signer_index":pending.vote.signer,"vote_sha256":sha(&vote),"durable_sequence":status.durable_sequence,"reserve_count":status.reserve_count,"reserve_history_nullifiers_hex":payment.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),"reserve_history_owner_hex":hex::encode(payment.tx_id()),"outbox_delivered":false,"signing_key_unchanged":true}));
    }
    let reference = job.prepared.as_ref().ok_or("PREPARED_REFERENCE")?;
    Ok((
        Summary {
            schema: "cec-nsr-reliability-fixture-summary-v1",
            state: "SEEDED",
            action: Some(job.action),
            operators_examined: operators.len() as u64,
            partial_reserve_votes: operators.len() as u64,
            genuine_payment_count: 1,
            overlap_count: 1,
            losing_nonoverlap_nullifiers: 1,
            ..Summary::default()
        },
        json!({"prepared_reference":{"path":reference.path,"sha256":reference.sha256},"operators":operators,"network_submission_attempted":false,"seeded_operators_must_remain_offline_until_winner_quorum_completed":true}),
    ))
}

fn audit_conflict(job: &Job, manifest: &Value) -> Result<(Summary, Value)> {
    require(
        manifest["mode"] == "cec" && job.payments.is_empty(),
        "STOPPED_CEC_CONFLICT_AUDIT_SCOPE",
    )?;
    let names = operator_names(manifest)?;
    require_all_operators(job, &names)?;
    trusted_sequence_map(job, &names)?;
    let (prepared, seeded) = prepared_raw(job)?;
    let seeded = seeded.ok_or("ACTUAL_PARTIAL_RESERVE_SEED_REQUIRED")?;
    let seed_rows = seeded["data"]["operators"]
        .as_array()
        .ok_or("SEEDED_OPERATOR_CENSUS")?;
    let genesis = cec_lab::load_genesis(&job.run_directory).map_err(|_| "GENESIS_BINDING")?;
    let loser_raw = branch_payment(job, &prepared, 0)?;
    let winner_raw = branch_payment(job, &prepared, 1)?;
    let loser = genesis
        .crypto()
        .verify_payment(
            &loser_raw,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "LOSER_GENUINE_PROOF")?;
    let winner = genesis
        .crypto()
        .verify_payment(
            &winner_raw,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "WINNER_GENUINE_PROOF")?;
    let nf = cec_lab::id(
        prepared["data"]["losing_nonoverlap_nullifier_hex"]
            .as_str()
            .ok_or("NONOVERLAP_NULLIFIER")?,
    )
    .map_err(|_| "NONOVERLAP_NULLIFIER")?;
    require(
        loser.nullifiers().contains(&nf) && !winner.nullifiers().contains(&nf),
        "GENUINE_UNSHARED_NULLIFIER_REQUIRED",
    )?;
    let before = job
        .audit_before
        .as_ref()
        .map(|r| raw_reference(job, r))
        .transpose()?;
    if let Some(raw) = &before {
        require(
            raw["action"] == "conflict_audit"
                && raw["data"]["seeded_reference_sha256"]
                    == job.prepared.as_ref().ok_or("PREPARED_REFERENCE")?.sha256,
            "ORIGINAL_RESTART_AUDIT_BINDING",
        )?;
    }
    let mut summary = Summary {
        schema: "cec-nsr-reliability-fixture-summary-v1",
        state: "PASS",
        action: Some(job.action),
        genuine_payment_count: 2,
        overlap_count: 1,
        losing_nonoverlap_nullifiers: 1,
        original_validator_state_unchanged: true,
        restart_comparison: before.is_some(),
        ..Summary::default()
    };
    let mut operators = Vec::new();
    let mut expected_state = None;
    let mut wallet_replay = None;
    for operator in &job.operators {
        stopped(job)?;
        let snapshot = operator_snapshot(&job.run_directory, operator)?;
        let replay = replay(job, operator, &genesis)?;
        let loser_included = replay
            .ledger()
            .committed_payments()
            .iter()
            .filter(|p| p.payment().tx_id() == loser.tx_id())
            .count();
        let committed = replay
            .ledger()
            .committed_payments()
            .iter()
            .filter(|p| p.payment().tx_id() == winner.tx_id())
            .collect::<Vec<_>>();
        require(
            loser_included == 0
                && committed.len() == 1
                && committed[0].payment().bytes() == winner_raw,
            "EXACT_NATIVE_WINNER_ONCE_LOSER_EXCLUDED",
        )?;
        let state = replay.ledger().state_hash();
        if let Some(expected) = expected_state {
            require(state == expected, "N9_SIGNED_STATE_CONVERGENCE")?;
        }
        expected_state = Some(state);
        require(
            !replay.ledger().spends().contains_key(&nf),
            "LOSING_UNSHARED_INPUT_MUST_REMAIN_UNSPENT",
        )?;
        let database = readonly_rows(job, operator)?;
        let (guard, journal) = reconcile_guard(job, manifest, operator, &database)?;
        let reservation = database
            .get("reserve_history", &nf)
            .map_err(|_| "ORIGINAL_NONOVERLAP_RESERVATION_READ")?;
        let certified = database
            .get("certified_owner", &nf)
            .map_err(|_| "ORIGINAL_NONOVERLAP_CERTIFIED_OWNER_READ")?;
        let seed = seed_rows.iter().find(|v| v["operator"] == *operator);
        let mut vote_sha = Value::Null;
        if let Some(seed) = seed {
            require(
                reservation.as_deref() == Some(loser.tx_id().as_slice()),
                "LOSING_NONOVERLAP_RESERVATION_RETAINED",
            )?;
            let reference = job.prepared.as_ref().ok_or("PREPARED_REFERENCE")?;
            let private_vote = read(
                &reference
                    .path
                    .parent()
                    .ok_or("SEEDED_OUTPUT_DIRECTORY")?
                    .join(format!("reserve-{operator}.bin")),
                Vote::SIZE,
            )?;
            require(
                seed["vote_sha256"] == sha(&private_vote),
                "ORIGINAL_SEEDED_VOTE_PIN",
            )?;
            let vote = Vote::decode(&private_vote).map_err(|_| "SEEDED_RESERVE_VOTE")?;
            require(
                vote.phase == Phase::Reserve && vote.tx == *loser.tx_id(),
                "SEEDED_RESERVE_IDENTITY",
            )?;
            genesis
                .ledger()
                .descriptor()
                .roster()
                .verify_vote(&genesis.ledger().context(), &vote)
                .map_err(|_| "SEEDED_STRICT_RESERVE_SIGNATURE")?;
            let stored = database
                .get("reserve_votes", loser.tx_id())
                .map_err(|_| "ORIGINAL_LOSING_RESERVE_VOTE_READ")?
                .ok_or("ORIGINAL_LOSING_RESERVE_VOTE_MISSING")?;
            require(
                stored.ends_with(&private_vote),
                "ORIGINAL_IMMUTABLE_RESERVE_SIGNATURE_RETAINED",
            )?;
            vote_sha = json!(sha(&private_vote));
            summary.partial_reserve_votes += 1;
        }
        require(certified.is_none(), "NO_LOSING_FULL_CERTIFICATE_OR_OWNER")?;
        let local_winner_marker = database
            .get("checkpoint_tx", winner.tx_id())
            .map_err(|_| "LOCAL_WINNER_CHECKPOINT_READ")?;
        let winner_location = replay
            .ledger()
            .applied()
            .get(winner.tx_id())
            .copied()
            .ok_or("VERIFIED_WINNER_CHECKPOINT_LOCATION_MISSING")?;
        require_durable_winner_marker(local_winner_marker.as_deref(), winner_location)?;
        let local_winner = local_winner_marker.is_some();
        let local_loser = database
            .get("checkpoint_tx", loser.tx_id())
            .map_err(|_| "LOCAL_LOSER_CHECKPOINT_READ")?
            .is_some();
        require(!local_loser, "LOCAL_LOSER_CHECKPOINT_PRESENT")?;
        let row = json!({"operator":operator,"history_authorization_record_count":guard.record_count,"history_authorization_bytes_examined":journal.len(),"trusted_minimum_durable_sequence":job.minimum_durable_sequences[operator],"verified_durable_sequence":guard.sequence,"full_guard_image_matches":true,"guard_image_rows_examined":guard.image_rows,"seeded":seed.is_some(),"losing_nonoverlap_reservation_owner_hex":reservation.as_ref().map(hex::encode),"losing_nonoverlap_certified_owner_present":certified.is_some(),"losing_reserve_vote_sha256":vote_sha,"native_winner_inclusions":committed.len(),"native_loser_inclusions":loser_included,"local_checkpoint_winner_present":local_winner,"local_checkpoint_loser_present":local_loser,"verified_height":replay.ledger().height(),"state_hash_hex":hex::encode(state),"issued_atomic":replay.ledger().issued().to_string(),"collected_fees_atomic":replay.ledger().collected_fees().to_string(),"original_validator_files_unchanged":true});
        if let Some(before) = &before {
            let old = before["data"]["operators"]
                .as_array()
                .ok_or("BEFORE_OPERATOR_CENSUS")?
                .iter()
                .find(|v| v["operator"] == *operator)
                .ok_or("BEFORE_OPERATOR_MISSING")?;
            require(
                old["seeded"] == row["seeded"]
                    && old["losing_nonoverlap_reservation_owner_hex"]
                        == row["losing_nonoverlap_reservation_owner_hex"]
                    && old["losing_reserve_vote_sha256"] == row["losing_reserve_vote_sha256"]
                    && old["verified_height"]
                        .as_u64()
                        .is_some_and(|h| h <= replay.ledger().height()),
                "ORIGINAL_RESTART_RETAINS_EXACT_LOSING_LOCK_AND_VOTE",
            )?;
        }
        drop(database);
        stopped(job)?;
        require(
            snapshot == operator_snapshot(&job.run_directory, operator)?,
            "ORIGINAL_DATABASE_OR_SIGNING_FILE_CHANGED",
        )?;
        stopped(job)?;
        summary.operators_examined += 1;
        summary.signed_replays += 1;
        summary.native_winner_inclusions += committed.len() as u64;
        summary.native_loser_inclusions += loser_included as u64;
        if wallet_replay.is_none() {
            wallet_replay = Some(replay);
        }
        operators.push(row);
    }
    require(
        summary.partial_reserve_votes == seed_rows.len() as u64,
        "ALL_SEEDED_LOCKS_AND_SIGNATURES_REQUIRED",
    )?;
    let sender = prepared["data"]["sender_wallet"]
        .as_str()
        .filter(|s| identifier(s))
        .ok_or("ORIGINAL_SENDER_NAME")?;
    let wallet_path = job.run_directory.join("wallets").join(sender);
    let keys = job.run_directory.join("keyrings").join(sender);
    let mut wallet = Wallet::open(&wallet_path, &keys).map_err(|_| "ORIGINAL_SENDER_REOPEN")?;
    require(
        wallet
            .retry(loser.tx_id())
            .map_err(|_| "ORIGINAL_LOSER_RETRY")?
            .bytes()
            == loser_raw,
        "ORIGINAL_EXACT_LOSER_PENDING_BYTES",
    )?;
    wallet
        .scan(
            &genesis.crypto(),
            &wallet_replay.ok_or("WALLET_SIGNED_REPLAY")?,
        )
        .map_err(|_| "ORIGINAL_LOSER_SIGNED_SCAN")?;
    let expected_pending = prepared["data"]["losing_nonoverlap_value_atomic"]
        .as_u64()
        .ok_or("NONOVERLAP_VALUE")?;
    funded(&wallet, 0, u128::from(expected_pending))?;
    require(
        wallet.pending_ids().collect::<Vec<_>>() == vec![*loser.tx_id()]
            && wallet
                .retry(loser.tx_id())
                .map_err(|_| "ORIGINAL_EXACT_RETRY_AFTER_SCAN")?
                .bytes()
                == loser_raw,
        "CONFLICTED_ORIGINAL_PENDING_INTENT_RETAINED",
    )?;
    let recipients = prepared["data"]["recipient_wallets"]
        .as_array()
        .ok_or("PROBE_RECIPIENTS")?;
    let name = recipients
        .first()
        .and_then(Value::as_str)
        .filter(|s| identifier(s))
        .ok_or("PROBE_RECIPIENT")?;
    let mut receiver = Wallet::open(
        &job.run_directory.join("wallets").join(name),
        &job.run_directory.join("keyrings").join(name),
    )
    .map_err(|_| "PROBE_RECIPIENT_OPEN")?;
    let fee = genesis.ledger().payment_context().fee;
    let amount = expected_pending
        .checked_sub(fee)
        .filter(|v| *v > 0)
        .ok_or("LOCK_PROBE_AMOUNT")?;
    let request = PaymentRequest::from_address(
        &receiver.receiver().map_err(|_| "PROBE_RECIPIENT_ADDRESS")?,
        &genesis.ledger().context().network,
        amount,
    )
    .map_err(|_| "LOCK_PROBE_REQUEST")?;
    let journal_before = read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)?;
    let head_before = read(&keys.join("current-head"), 256)?;
    require(
        matches!(
            wallet.prepare_payment(&genesis.crypto(), &request),
            Err(cec_wallet::WalletError::Insufficient)
        ),
        "LOSING_NONOVERLAP_RESELECTION_MUST_BE_INSUFFICIENT",
    )?;
    require(
        read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)? == journal_before
            && read(&keys.join("current-head"), 256)? == head_before,
        "FAILED_RESELECTION_MUST_NOT_CHANGE_JOURNAL_OR_HEAD",
    )?;
    require(
        wallet
            .retry(loser.tx_id())
            .map_err(|_| "LOSER_RETRY_AFTER_PROBE")?
            .bytes()
            == loser_raw,
        "ORIGINAL_BYTES_RETAINED_AFTER_PROBE",
    )?;
    let refpin = job.prepared.as_ref().ok_or("PREPARED_REFERENCE")?;
    Ok((
        summary,
        json!({"operators":operators,"inclusion_count_scope":"sum_of_nine_independent_signed_replays_not_unique_payment_count","seeded_reference_sha256":refpin.sha256,"before_audit_sha256":job.audit_before.as_ref().map(|r|&r.sha256),"losing_nonoverlap_nullifier_hex":hex::encode(nf),"wallet_lock_oracle":{"original_journal_signed_scan":true,"conflicted_original_intent_retained":true,"losing_nonoverlap_pending_atomic":expected_pending,"spendable_atomic":0,"exact_loser_retry_bytes":true,"changed_anchor_reselection_refused_insufficient":true,"failed_reselection_journal_and_head_unchanged":true,"after_scan_journal_sha256":sha(&journal_before)}}),
    ))
}

fn self_sha() -> Result<String> {
    let mut file = File::open("/proc/self/exe").map_err(|_| "EXECUTABLE_IDENTITY")?;
    let mut h = Sha256::new();
    let mut buf = [0u8; 65536];
    loop {
        let n = file.read(&mut buf).map_err(|_| "EXECUTABLE_IDENTITY")?;
        if n == 0 {
            break;
        }
        h.update(&buf[..n]);
    }
    Ok(hex::encode(h.finalize()))
}
fn execute(job: &Job, job_sha: &str) -> Result<Summary> {
    require(
        job.schema == "cec-nsr-reliability-fixture-job-v1"
            && job.run_id.len() == 32
            && job
                .run_id
                .bytes()
                .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
            && job.manifest_sha256.len() == 64
            && job.helper_sha256.len() == 64,
        "JOB_SCOPE",
    )?;
    private_directory(&job.run_directory)?;
    require(
        job.run_directory
            .canonicalize()
            .map_err(|_| "RUN_CANONICAL")?
            == job.run_directory,
        "RUN_CANONICAL",
    )?;
    require(
        job.output_directory.parent() == Some(job.run_directory.join("evidence").as_path())
            && job
                .output_directory
                .file_name()
                .and_then(|s| s.to_str())
                .is_some_and(identifier),
        "NEW_DIRECT_EVIDENCE_OUTPUT_REQUIRED",
    )?;
    require(
        self_sha()? == job.helper_sha256,
        "EXACT_QUALIFIED_EXECUTABLE_REQUIRED",
    )?;
    let raw = read(&job.run_directory.join("manifest.json"), 4 * 1024 * 1024)?;
    require(sha(&raw) == job.manifest_sha256, "MANIFEST_PIN")?;
    let manifest: Value = serde_json::from_slice(&raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["schema"] == "cec-lab-manifest-v0"
            && manifest["run_id"] == job.run_id
            && manifest["canonical_path"] == job.run_directory.to_str().ok_or("RUN_ENCODING")?,
        "MANIFEST_RUN_BINDING",
    )?;
    operator_names(&manifest)?;
    if matches!(
        job.action,
        Action::ConflictPrepare | Action::ConflictSeed | Action::PressurePrepare
    ) {
        require(
            job.minimum_durable_sequences.is_empty(),
            "PREPARATION_HAS_NO_TRUSTED_NATIVE_CENSUS",
        )?;
    }
    if job.action != Action::PressurePrepare {
        require(
            job.recipient_wallet.is_none()
                && job.allocation_atomic.is_none()
                && job.amount_atomic.is_none(),
            "PRESSURE_PREPARE_FIELDS_ACTION_MISMATCH",
        )?;
    }
    if !matches!(
        job.action,
        Action::StoppedValid | Action::StoppedPendingValid
    ) {
        require(
            job.original_receipts.is_empty()
                && job.rejected_receipts.is_empty()
                && job.source_binding.is_none(),
            "VALID_CENSUS_FIELDS_ACTION_MISMATCH",
        )?;
    }
    if job.action != Action::StoppedPendingValid {
        require(
            job.pending_stage.is_none()
                && job.target_operator.is_none()
                && job.first_response.is_none(),
            "PENDING_FIELDS_ACTION_MISMATCH",
        )?;
    }
    let _lease = if let Some(lease) = &job.borrowed_lease {
        borrowed_lease(&job.run_directory, lease)?;
        None
    } else {
        let lock = open_path(&job.run_directory.join("operation.lock"), false)?;
        lock.try_lock().map_err(|_| "RUN_ALREADY_OWNED")?;
        Some(lock)
    };
    stopped(job)?;
    create_private_directory(&job.output_directory)?;
    write_new(&job.output_directory.join("INTENT.json"),&serde_json::to_vec(&json!({"schema":"cec-nsr-reliability-fixture-intent-v1","run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"helper_sha256":job.helper_sha256,"job_sha256":job_sha,"action":job.action,"state":"ONE_SHOT_PRIVATE_TEST_JOB"})).map_err(|_|"INTENT_JSON")?)?;
    let (summary, data) = match job.action {
        Action::StoppedInvalid => invalid_audit(job, &manifest),
        Action::StoppedValid => valid_audit(job, &manifest),
        Action::StoppedPendingValid => pending_audit(job, &manifest),
        Action::PressurePrepare => prepare_pressure(job),
        Action::ConflictPrepare => prepare_conflict(job),
        Action::ConflictSeed => seed_conflict(job, &manifest),
        Action::ConflictAudit => audit_conflict(job, &manifest),
    }?;
    stopped(job)?;
    if let Some(lease) = &job.borrowed_lease {
        borrowed_lease(&job.run_directory, lease)?;
    }
    let result = json!({"schema":"cec-nsr-reliability-fixture-raw-v1","action":job.action,"run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"helper_sha256":job.helper_sha256,"job_sha256":job_sha,"data":data});
    let encoded = serde_json::to_vec(&result).map_err(|_| "RAW_JSON")?;
    require(encoded.len() <= 4 * 1024 * 1024, "RAW_RESULT_BOUND")?;
    write_new(&job.output_directory.join("RAW.json"), &encoded)?;
    write_new(
        &job.output_directory.join("SUMMARY.json"),
        &serde_json::to_vec(&summary).map_err(|_| "SUMMARY_JSON")?,
    )?;
    Ok(summary)
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = std::panic::catch_unwind(|| {
        require(
            args.len() == 4 && args[0] == "--job" && args[2] == "--job-sha256",
            "ARGUMENTS",
        )?;
        let raw = read(Path::new(&args[1]), 65536)?;
        let pin = args[3].to_str().ok_or("JOB_HASH_ENCODING")?;
        require(sha(&raw) == pin, "JOB_PIN")?;
        let job: Job = serde_json::from_slice(&raw).map_err(|_| "STRICT_JOB_SCHEMA")?;
        require(
            Path::new(&args[1]).starts_with(&job.run_directory),
            "JOB_RUN_SCOPE",
        )?;
        execute(&job, pin)
    });
    match result {
        Ok(Ok(summary)) => match serde_json::to_string(&summary) {
            Ok(v) => println!("{v}"),
            Err(_) => {
                eprintln!("SUMMARY_ENCODING");
                std::process::exit(1)
            }
        },
        Ok(Err(code)) => {
            eprintln!("{code}");
            std::process::exit(1)
        }
        Err(_) => {
            eprintln!("NSR_RELIABILITY_FIXTURE_PANIC");
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod nsr_fixture_tests {
    use super::*;
    #[test]
    fn valid_scoped_row_hash_binds_entire_key_and_family() {
        assert_ne!(
            scoped_row_hash("tx", &[9; 32]),
            scoped_row_hash("rc", &[9; 32])
        );
        let mut longer = vec![9; 32];
        longer.extend([7; 32]);
        assert_ne!(
            scoped_row_hash("rc", &[9; 32]),
            scoped_row_hash("rc", &longer)
        );
        let mut changed = longer.clone();
        changed[63] ^= 1;
        assert_ne!(
            scoped_row_hash("rc", &longer),
            scoped_row_hash("rc", &changed)
        );
    }
    fn framed_receipt_for_mutation() -> (Vec<u8>, usize) {
        let payment = vec![4; 200];
        let mut reserve = vec![Phase::Reserve as u8];
        reserve.extend([5; 32]);
        reserve.extend(2u32.to_le_bytes());
        reserve.extend([0x7f, 0]);
        reserve.extend(7u32.to_le_bytes());
        reserve.extend([6; 448]);
        let mut receipt = (payment.len() as u32).to_le_bytes().to_vec();
        receipt.extend(&payment);
        receipt.extend((reserve.len() as u32).to_le_bytes());
        receipt.extend(&reserve);
        receipt.extend(1u32.to_le_bytes());
        receipt.push(9);
        (receipt, 4 + payment.len() + 4 + 43)
    }
    #[test]
    fn valid_receipt_mutation_requires_one_reserve_signature_bit_only() {
        let (raw, offset) = framed_receipt_for_mutation();
        let mut mutant = raw.clone();
        mutant[offset] ^= 1;
        assert!(exact_reserve_signature_mutation(&raw, &mutant).is_ok());
        assert!(exact_reserve_signature_mutation(&raw, &raw).is_err());
        let mut multiple = mutant.clone();
        multiple[offset + 1] ^= 1;
        assert!(exact_reserve_signature_mutation(&raw, &multiple).is_err());
        let mut payment = raw.clone();
        payment[4] ^= 1;
        assert!(exact_reserve_signature_mutation(&raw, &payment).is_err());
        let mut certificate_header = raw.clone();
        certificate_header[offset - 1] ^= 1;
        assert!(exact_reserve_signature_mutation(&raw, &certificate_header).is_err());
        let mut more_bits = raw.clone();
        more_bits[offset] ^= 2;
        assert!(exact_reserve_signature_mutation(&raw, &more_bits).is_err());
        let mut publish = raw.clone();
        *publish.last_mut().unwrap() ^= 1;
        assert!(exact_reserve_signature_mutation(&raw, &publish).is_err());
        assert!(exact_reserve_signature_mutation(&raw, &raw[..raw.len() - 1]).is_err());
    }

    fn frame(body: &[u8]) -> Vec<u8> {
        let mut out = (body.len() as u32).to_le_bytes().to_vec();
        out.extend(body);
        out.extend(guard_digest(b"CEC-GUARD-FRAME-1", &[body]));
        out
    }
    fn fixture(committed: bool) -> Vec<u8> {
        let mut out = b"CEC-CONTINUITY1\0".to_vec();
        out.extend([7; 32]);
        out.extend([8; 32]);
        let mut records = vec![1];
        records.extend(1u32.to_le_bytes());
        records.push(2); // reserve_history
        records.extend(32u32.to_le_bytes());
        records.extend([9; 32]);
        records.extend(32u32.to_le_bytes());
        records.extend([10; 32]);
        let seq = 1u64;
        let hash = guard_digest(
            b"CEC-GUARD-EVENT-1",
            &[&seq.to_le_bytes(), &[0; 32], &records],
        );
        let mut prepare = vec![1];
        prepare.extend(seq.to_le_bytes());
        prepare.extend([0; 32]);
        prepare.extend(hash);
        prepare.extend((records.len() as u32).to_le_bytes());
        prepare.extend(records);
        out.extend(frame(&prepare));
        if committed {
            let mut commit = vec![2];
            commit.extend(seq.to_le_bytes());
            commit.extend(hash);
            out.extend(frame(&commit));
        }
        out
    }
    #[test]
    fn exact_original_guard_records_and_marker_are_reconstructed() {
        let image = guard_image(&fixture(true), [7; 32]).unwrap();
        assert_eq!(image.sequence, 1);
        assert_eq!(image.record_count, 1);
        assert_eq!(image.image.get(&(2, vec![9; 32])), Some(&vec![10; 32]));
        let marker = image.image.get(&(0, b"continuity".to_vec())).unwrap();
        assert_eq!(marker.len(), 41);
        assert_eq!(&marker[9..], &image.hash);
    }
    #[test]
    fn absent_truncated_uncommitted_and_wrong_signer_histories_are_unknown() {
        assert!(guard_image(&[], [7; 32]).is_err());
        assert!(guard_image(&fixture(false), [7; 32]).is_err());
        assert!(guard_image(&fixture(true), [6; 32]).is_err());
        let mut incomplete = fixture(true);
        incomplete.pop();
        assert!(guard_image(&incomplete, [7; 32]).is_err());
        let mut corrupted = fixture(true);
        corrupted[90] ^= 1;
        assert!(guard_image(&corrupted, [7; 32]).is_err());
    }
    #[test]
    fn checksum_valid_event_rewrite_cannot_bypass_hash_chain() {
        let mut raw = fixture(true);
        let n = u32::from_le_bytes(raw[80..84].try_into().unwrap()) as usize;
        raw[84 + n - 1] ^= 1;
        let checksum = guard_digest(b"CEC-GUARD-FRAME-1", &[&raw[84..84 + n]]);
        raw[84 + n..84 + n + 32].copy_from_slice(&checksum);
        assert!(matches!(
            guard_image(&raw, [7; 32]),
            Err("GUARD_EVENT_HASH_CHAIN")
        ));
    }
    fn self_generation() -> (String, Value, String) {
        let pid = std::process::id();
        let boot = proc_text(Path::new("/proc/sys/kernel/random/boot_id"), 64)
            .unwrap()
            .unwrap()
            .trim()
            .to_string();
        let stat = proc_text(&PathBuf::from(format!("/proc/{pid}/stat")), 8192)
            .unwrap()
            .unwrap();
        let ticks = proc_stat_ticks(&stat, pid).unwrap();
        (
            boot.clone(),
            json!({"pid":pid,"boot_id":boot,"start_ticks":ticks.to_string(),"terminal":"EXIT_OBSERVED"}),
            stat,
        )
    }
    #[test]
    fn terminal_label_cannot_hide_live_original_self_generation() {
        let (boot, row, stat) = self_generation();
        assert_eq!(
            original_generation_gone(&row, &boot, |_| Ok(Some(stat.clone()))),
            Err("ORIGINAL_PROCESS_GENERATION_SURVIVES")
        );
        assert_eq!(
            original_generation_gone(&row, &boot, |pid| proc_text(
                &PathBuf::from(format!("/proc/{pid}/stat")),
                8192
            )),
            Err("ORIGINAL_PROCESS_GENERATION_SURVIVES")
        );
    }
    #[test]
    fn old_boot_and_reused_pid_are_other_generations_without_signaling() {
        let (boot, mut row, stat) = self_generation();
        let ticks = row["start_ticks"].as_str().unwrap().parse::<u64>().unwrap();
        row["start_ticks"] = json!((ticks + 1).to_string());
        assert!(original_generation_gone(&row, &boot, |_| Ok(Some(stat.clone()))).is_ok());
        row["boot_id"] = json!(if boot == "00000000-0000-0000-0000-000000000000" {
            "11111111-1111-1111-1111-111111111111"
        } else {
            "00000000-0000-0000-0000-000000000000"
        });
        assert!(original_generation_gone(&row, &boot, |_| panic!(
            "older boot must not inspect reused pid"
        ))
        .is_ok());
    }
    #[test]
    fn absent_process_is_gone_but_permission_and_malformed_metadata_are_unknown() {
        let (boot, mut row, _) = self_generation();
        assert!(original_generation_gone(&row, &boot, |_| Ok(None)).is_ok());
        assert!(
            original_generation_gone(&row, &boot, |_| Err("PROCESS_METADATA_READ_UNKNOWN"))
                .is_err()
        );
        assert!(
            original_generation_gone(&row, &boot, |_| Ok(Some("garbage".to_string()))).is_err()
        );
        row["start_ticks"] = json!("0");
        assert!(original_generation_gone(&row, &boot, |_| Ok(None)).is_err());
        row["start_ticks"] = json!("1");
        row["boot_id"] = json!("garbage");
        assert!(original_generation_gone(&row, &boot, |_| Ok(None)).is_err());
    }
    #[test]
    fn durable_winner_marker_requires_presence_and_exact_verified_location() {
        let mut marker = 17u64.to_le_bytes().to_vec();
        marker.extend(3u32.to_le_bytes());
        assert_eq!(
            require_durable_winner_marker(None, (17, 3)),
            Err("LOCAL_WINNER_CHECKPOINT_MISSING")
        );
        assert!(require_durable_winner_marker(Some(&marker), (17, 3)).is_ok());
        assert_eq!(
            require_durable_winner_marker(Some(&marker), (18, 3)),
            Err("LOCAL_WINNER_CHECKPOINT_REPLAY_MISMATCH")
        );
        assert!(require_durable_winner_marker(Some(&marker), (17, 4)).is_err());
        assert!(require_durable_winner_marker(Some(&marker[..11]), (17, 3)).is_err());
        marker.push(0);
        assert!(require_durable_winner_marker(Some(&marker), (17, 3)).is_err());
    }
    #[test]
    #[ignore = "genuine Ironwood genesis proof and durable encrypted restore; run optimized explicitly"]
    fn genuine_two_note_restored_fork_requires_same_verified_genesis_without_reset() {
        use cec_crypto::{NativeCrypto, PaymentOutput};
        use cec_ledger::{generate_genesis, Ledger, NetworkDescriptor};
        use rand_core::{OsRng, RngCore};
        // Resolve the checkout before creating retained test state. Strict
        // production path checks correctly reject literal parent components.
        let checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let parent = checkout.join(".local/nsr-fixture-tests");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .unwrap();
        private_directory(&parent).unwrap();
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        let root = parent.join(hex::encode(&nonce[..16]));
        create_private_directory(&root).unwrap();
        let members = (0..4).map(|_| {
            let cec = libp2p_identity::Keypair::generate_ed25519();
            let comet = libp2p_identity::Keypair::generate_ed25519();
            let transport = libp2p_identity::Keypair::generate_ed25519();
            json!({"cec_public_key_hex":hex::encode(cec.public().try_into_ed25519().unwrap().to_bytes()),
                "comet_public_key_hex":hex::encode(comet.public().try_into_ed25519().unwrap().to_bytes()),
                "transport_peer_id":transport.public().to_peer_id().to_string()})
        }).collect::<Vec<_>>();
        let descriptor_raw = cec_core::cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
            "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
                "max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
        let descriptor = NetworkDescriptor::parse(&descriptor_raw).unwrap();
        let original_wallet = root.join("original-wallet");
        let original_keys = root.join("original-keyring");
        let mut original = Wallet::create(
            &original_wallet,
            &original_keys,
            descriptor.network_id(),
            descriptor.profile_id(),
        )
        .unwrap();
        let network = descriptor.network_id();
        let a =
            cec_wallet::address::decode_address(&original.receiver().unwrap(), &network).unwrap();
        let b =
            cec_wallet::address::decode_address(&original.receiver().unwrap(), &network).unwrap();
        let crypto = NativeCrypto::new();
        let genuine = generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(a, 100), PaymentOutput::new(b, 100)],
        )
        .unwrap();
        let ledger = Ledger::initialize(
            &crypto,
            &descriptor_raw,
            &genuine.metadata,
            &genuine.bundles,
        )
        .unwrap();
        original
            .initialize_genesis(&crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        funded(&original, 200, 0).unwrap();
        let fork_root = root.join("fork-lineage");
        create_private_directory(&fork_root).unwrap();
        let source_wallet = stamp(&original_wallet.join("wallet.age")).unwrap();
        let source_head = stamp(&original_keys.join("current-head")).unwrap();
        let source_identity = stamp(&original_keys.join("identity.txt")).unwrap();
        let mut fork = fork_sender(&original, &original_keys, &fork_root).unwrap();
        assert!(matches!(
            fork.balances(),
            Err(cec_wallet::WalletError::NotSynchronized)
        ));
        let archive = stamp(&fork_root.join("fork-sender-journal.age")).unwrap();
        let fork_wallet_path = fork_root.join("fork-wallet/wallet.age");
        let fork_head_path = fork_root.join("fork-keyring/current-head");
        let fork_identity_path = fork_root.join("fork-keyring/identity.txt");
        let fork_wallet = stamp(&fork_wallet_path).unwrap();
        let fork_head = stamp(&fork_head_path).unwrap();
        let fork_identity = stamp(&fork_identity_path).unwrap();
        let mut wrong = ledger.genesis_hash();
        wrong[0] ^= 1;
        assert!(matches!(
            fork.initialize_genesis(&crypto, &ledger, wrong),
            Err(cec_wallet::WalletError::History)
        ));
        assert!(fork_wallet == stamp(&fork_wallet_path).unwrap());
        assert!(fork_head == stamp(&fork_head_path).unwrap());
        assert!(archive == stamp(&fork_root.join("fork-sender-journal.age")).unwrap());
        initialize_restored_fork_genesis(&mut fork, &crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        funded(&fork, 200, 0).unwrap();
        funded(&original, 200, 0).unwrap();
        assert!(fork.pending_ids().next().is_none());
        assert!(fork_wallet == stamp(&fork_wallet_path).unwrap());
        assert!(fork_head == stamp(&fork_head_path).unwrap());
        assert!(fork_identity == stamp(&fork_identity_path).unwrap());
        assert!(archive == stamp(&fork_root.join("fork-sender-journal.age")).unwrap());
        assert!(source_wallet == stamp(&original_wallet.join("wallet.age")).unwrap());
        assert!(source_head == stamp(&original_keys.join("current-head")).unwrap());
        assert!(source_identity == stamp(&original_keys.join("identity.txt")).unwrap());
        drop(fork);
        let mut reopened = Wallet::open(
            &fork_root.join("fork-wallet"),
            &fork_root.join("fork-keyring"),
        )
        .unwrap();
        assert!(matches!(
            reopened.balances(),
            Err(cec_wallet::WalletError::NotSynchronized)
        ));
        initialize_restored_fork_genesis(&mut reopened, &crypto, &ledger, ledger.genesis_hash())
            .unwrap();
        funded(&reopened, 200, 0).unwrap();
        assert!(fork_wallet == stamp(&fork_wallet_path).unwrap());
        assert!(fork_head == stamp(&fork_head_path).unwrap());

        // The pressure preparation's actual helper must also reconstruct a
        // reopened ORIGINAL pending wallet without unlocking its inputs. Reuse
        // this genuine two-note genesis rather than another proving fixture.
        let request =
            PaymentRequest::from_address(&original.receiver().unwrap(), &network, 199).unwrap();
        let pending = original.prepare_payment(&crypto, &request).unwrap();
        let verified = crypto
            .verify_payment(
                pending.bytes(),
                &ledger.payment_context(),
                ledger.accepted_roots(),
            )
            .unwrap();
        assert!(verified.tx_id() == pending.tx_id());
        exact_pending(&original, pending.tx_id(), pending.bytes()).unwrap();
        funded(&original, 0, 200).unwrap();
        let original_wallet_before = snapshot_tree(&original_wallet).unwrap();
        let original_keys_before = snapshot_tree(&original_keys).unwrap();
        drop(original);
        let mut pending_reopened = Wallet::open(&original_wallet, &original_keys).unwrap();
        exact_pending(&pending_reopened, pending.tx_id(), pending.bytes()).unwrap();
        assert!(matches!(
            pending_reopened.balances(),
            Err(cec_wallet::WalletError::NotSynchronized)
        ));
        // Reproduce the precise old fixture failure before the correction.
        assert_eq!(funded(&pending_reopened, 0, 200), Err("WALLET_BALANCES"));
        assert!(matches!(
            pending_reopened.initialize_genesis(&crypto, &ledger, wrong),
            Err(cec_wallet::WalletError::History)
        ));
        exact_pending(&pending_reopened, pending.tx_id(), pending.bytes()).unwrap();
        assert!(snapshot_tree(&original_wallet).unwrap() == original_wallet_before);
        assert!(snapshot_tree(&original_keys).unwrap() == original_keys_before);
        initialize_reopened_pressure_genesis(
            &mut pending_reopened,
            &crypto,
            &ledger,
            pending.tx_id(),
            pending.bytes(),
        )
        .unwrap();
        funded(&pending_reopened, 0, 200).unwrap();
        exact_pending(&pending_reopened, pending.tx_id(), pending.bytes()).unwrap();
        assert!(snapshot_tree(&original_wallet).unwrap() == original_wallet_before);
        assert!(snapshot_tree(&original_keys).unwrap() == original_keys_before);
        // The same genesis scan is idempotent, and the pending original inputs
        // remain unavailable to a second genuine preparation.
        initialize_reopened_pressure_genesis(
            &mut pending_reopened,
            &crypto,
            &ledger,
            pending.tx_id(),
            pending.bytes(),
        )
        .unwrap();
        assert!(matches!(
            pending_reopened.prepare_payment(&crypto, &request),
            Err(cec_wallet::WalletError::Insufficient)
        ));
        funded(&pending_reopened, 0, 200).unwrap();
        exact_pending(&pending_reopened, pending.tx_id(), pending.bytes()).unwrap();
        assert!(snapshot_tree(&original_wallet).unwrap() == original_wallet_before);
        assert!(snapshot_tree(&original_keys).unwrap() == original_keys_before);
    }
}

#[cfg(test)]
mod nsr_valid_census_tests {
    use super::*;
    use cec_core::{
        certificate::{Certificate, Receipt, Roster},
        wire::{put_bytes, Context},
    };
    use cec_crypto::{
        generate_spending_key, FullViewingKey, NativeCrypto, PaymentOutput, ProfileArtifacts,
        Scope, SpendInput,
    };
    use cec_ledger::{generate_genesis, Ledger, NetworkDescriptor};
    use libp2p_identity::Keypair;
    use rand_core::{OsRng, RngCore};

    fn context() -> Context {
        Context {
            network: [1; 32],
            config: [2; 32],
            profile: [3; 32],
        }
    }
    fn signatures() -> (Keypair, Roster) {
        let signer = Keypair::generate_ed25519();
        let key = signer.public().try_into_ed25519().unwrap().to_bytes();
        (signer, Roster::from_keys(&[key]).unwrap())
    }
    fn vote(key: &Keypair, context: &Context, phase: Phase, tx: Id) -> Vote {
        Vote {
            phase,
            tx,
            signer: 0,
            signature: key
                .sign(&context.statement(phase, tx))
                .unwrap()
                .try_into()
                .unwrap(),
        }
    }
    fn intent(context: &Context, phase: Phase, tx: Id) -> Vec<u8> {
        let mut value = vec![1, 0];
        value.extend(0u32.to_le_bytes());
        value.extend(context.statement(phase, tx));
        value
    }
    fn signed(context: &Context, vote: &Vote) -> Vec<u8> {
        let mut value = vec![1, 1];
        value.extend(context.statement(vote.phase, vote.tx));
        value.extend(vote.encode());
        value
    }
    fn committed_journal(key: Id, rows: &[(&str, Vec<u8>, Vec<u8>)]) -> Vec<u8> {
        // Synthetic committed guard frames; authentic Ed25519 vote records, no
        // persistent signing API or mutable database. The existing full guard
        // parser verifies checksums and sequence/hash continuity before use.
        let mut output = b"CEC-CONTINUITY1\0".to_vec();
        output.extend(key);
        output.extend([4; 32]);
        let mut previous = [0; 32];
        for (index, (family, k, v)) in rows.iter().enumerate() {
            let sequence = index as u64 + 1;
            let mut records = vec![1];
            records.extend(1u32.to_le_bytes());
            records.push(
                cec_store::COLUMN_FAMILIES
                    .iter()
                    .position(|x| *x == *family)
                    .unwrap() as u8,
            );
            put_bytes(&mut records, k).unwrap();
            put_bytes(&mut records, v).unwrap();
            let hash = guard_digest(
                b"CEC-GUARD-EVENT-1",
                &[&sequence.to_le_bytes(), &previous, &records],
            );
            let mut prepare = vec![1];
            prepare.extend(sequence.to_le_bytes());
            prepare.extend(previous);
            prepare.extend(hash);
            put_bytes(&mut prepare, &records).unwrap();
            let mut commit = vec![2];
            commit.extend(sequence.to_le_bytes());
            commit.extend(hash);
            for body in [&prepare, &commit] {
                output.extend((body.len() as u32).to_le_bytes());
                output.extend(body);
                output.extend(guard_digest(b"CEC-GUARD-FRAME-1", &[body]));
            }
            previous = hash;
        }
        output
    }
    fn receipt_variant(tx: Id, raw: &[u8]) -> Vec<u8> {
        let mut key = tx.to_vec();
        key.extend(guard_digest(b"CEC-PRIVATE-VARIANT-1", &[raw]));
        key
    }
    #[test]
    fn exact_original_receipt_key_and_bytes_cannot_be_substituted() {
        let tx = [5; 32];
        let raw = b"opaque-complete-receipt-bytes".to_vec();
        let originals = vec![raw.clone()];
        let pin = sha(&raw);
        let key = receipt_variant(tx, &raw);
        let mut counts = BTreeMap::from([(pin.clone(), 0)]);
        observe_valid_receipt_row(tx, &key, &raw, &originals, &[], &mut counts).unwrap();
        assert_eq!(counts[&pin], 1);
        let mut wrong_tx = key.clone();
        wrong_tx[0] ^= 1;
        assert_eq!(
            observe_valid_receipt_row(tx, &wrong_tx, &raw, &originals, &[], &mut counts),
            Err("VALID_ORIGINAL_RECEIPT_EXACT_VARIANT_KEY")
        );
        let mut wrong_variant = key.clone();
        wrong_variant[63] ^= 1;
        assert!(
            observe_valid_receipt_row(tx, &wrong_variant, &raw, &originals, &[], &mut counts)
                .is_err()
        );
        let mut changed = raw.clone();
        changed[0] ^= 1;
        observe_valid_receipt_row(tx, &key, &changed, &originals, &[], &mut counts).unwrap();
        assert_eq!(counts[&pin], 1); // changed full bytes do not count as the pinned original
        assert!(
            observe_valid_receipt_row(tx, &key[..32], &raw, &originals, &[], &mut counts).is_err()
        );
    }
    #[test]
    fn exact_receipt_count_overflow_is_failure_and_retains_previous_count() {
        let tx = [5; 32];
        let raw = b"bounded-count-fixture".to_vec();
        let originals = vec![raw.clone()];
        let pin = sha(&raw);
        let mut counts = BTreeMap::from([(pin.clone(), u64::MAX)]);
        assert_eq!(
            observe_valid_receipt_row(
                tx,
                &receipt_variant(tx, &raw),
                &raw,
                &originals,
                &[],
                &mut counts
            ),
            Err("VALID_RECEIPT_COUNT_OVERFLOW")
        );
        assert_eq!(counts[&pin], u64::MAX);
        assert_eq!(
            observe_valid_receipt_row(
                tx,
                &receipt_variant(tx, &raw),
                &raw,
                &originals,
                &[],
                &mut BTreeMap::new()
            ),
            Err("VALID_RECEIPT_COUNT_PIN")
        );
    }
    #[test]
    fn mutant_exact_bytes_count_even_at_wrong_keys_and_cannot_count_as_original() {
        let tx = [5; 32];
        let original = b"complete-genuine-original".to_vec();
        let mut mutant = original.clone();
        mutant[0] ^= 1;
        let original_pin = sha(&original);
        let mutant_pin = sha(&mutant);
        let mut counts = BTreeMap::from([(original_pin.clone(), 0), (mutant_pin.clone(), 0)]);
        observe_valid_receipt_row(
            tx,
            b"unrelated-key",
            &mutant,
            &[original],
            &[mutant.clone()],
            &mut counts,
        )
        .unwrap();
        assert_eq!(counts[&mutant_pin], 1);
        assert_eq!(counts[&original_pin], 0);
    }
    #[test]
    fn original_private_intent_must_precede_strict_signed_history() {
        let (key, roster) = signatures();
        let ctx = context();
        let tx = [5; 32];
        let public = roster.keys().next().unwrap();
        let signed_row = signed(&ctx, &vote(&key, &ctx, Phase::Reserve, tx));
        let missing = committed_journal(
            public,
            &[("reserve_votes", tx.to_vec(), signed_row.clone())],
        );
        guard_image(&missing, public).unwrap();
        assert_eq!(
            signing_history(&missing, 0, tx, &ctx, &roster),
            Err("VALID_SIGNATURE_WITHOUT_ORIGINAL_PRIOR_INTENT")
        );
        let original = committed_journal(
            public,
            &[
                (
                    "reserve_votes",
                    tx.to_vec(),
                    intent(&ctx, Phase::Reserve, tx),
                ),
                ("reserve_votes", tx.to_vec(), signed_row.clone()),
            ],
        );
        let image = guard_image(&original, public).unwrap();
        assert_eq!(
            image.image.get(&(
                cec_store::COLUMN_FAMILIES
                    .iter()
                    .position(|f| *f == "reserve_votes")
                    .unwrap() as u8,
                tx.to_vec()
            )),
            Some(&signed_row)
        );
        let history = signing_history(&original, 0, tx, &ctx, &roster).unwrap();
        assert_eq!(history.len(), 2);
        let duplicate = committed_journal(
            public,
            &[
                (
                    "reserve_votes",
                    tx.to_vec(),
                    intent(&ctx, Phase::Reserve, tx),
                ),
                ("reserve_votes", tx.to_vec(), signed_row.clone()),
                ("reserve_votes", tx.to_vec(), signed_row),
            ],
        );
        guard_image(&duplicate, public).unwrap();
        assert_eq!(
            signing_history(&duplicate, 0, tx, &ctx, &roster).unwrap(),
            history
        );
    }
    #[test]
    fn wrong_context_phase_signer_and_guard_cannot_authorize_history() {
        let (key, roster) = signatures();
        let ctx = context();
        let tx = [5; 32];
        let public = roster.keys().next().unwrap();
        let original = committed_journal(
            public,
            &[
                (
                    "reserve_votes",
                    tx.to_vec(),
                    intent(&ctx, Phase::Reserve, tx),
                ),
                (
                    "reserve_votes",
                    tx.to_vec(),
                    signed(&ctx, &vote(&key, &ctx, Phase::Reserve, tx)),
                ),
            ],
        );
        let mut wrong = ctx;
        wrong.config[0] ^= 1;
        assert!(signing_history(&original, 0, tx, &wrong, &roster).is_err());
        assert!(signing_history(&original, 1, tx, &ctx, &roster).is_err());
        assert!(guard_image(&original, [9; 32]).is_err());
        let substituted = committed_journal(
            public,
            &[
                (
                    "publish_votes",
                    tx.to_vec(),
                    intent(&ctx, Phase::Publish, tx),
                ),
                (
                    "publish_votes",
                    tx.to_vec(),
                    signed(&ctx, &vote(&key, &ctx, Phase::Reserve, tx)),
                ),
            ],
        );
        guard_image(&substituted, public).unwrap();
        assert!(signing_history(&substituted, 0, tx, &ctx, &roster).is_err());
    }
    #[test]
    fn all_bound_genesis_context_fields_are_required_and_wrong_values_fail() {
        let ctx = context();
        let manifest = json!({"network_id_hex":hex::encode(ctx.network),"config_hash_hex":hex::encode(ctx.config),"profile_id_hex":hex::encode(ctx.profile)});
        valid_genesis_context(&manifest, &ctx).unwrap();
        for field in ["network_id_hex", "config_hash_hex", "profile_id_hex"] {
            let mut missing = manifest.clone();
            missing.as_object_mut().unwrap().remove(field);
            assert!(valid_genesis_context(&missing, &ctx).is_err());
            let mut changed = manifest.clone();
            changed[field] = json!(hex::encode([9; 32]));
            assert!(valid_genesis_context(&changed, &ctx).is_err());
        }
    }
    fn root(label: &str) -> PathBuf {
        let checkout = PathBuf::from(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        let parent = checkout.join(".local/nsr-fixture-tests");
        fs::DirBuilder::new()
            .recursive(true)
            .mode(0o700)
            .create(&parent)
            .unwrap();
        private_directory(&parent).unwrap();
        let mut nonce = [0; 16];
        OsRng.fill_bytes(&mut nonce);
        let root = parent.join(format!("valid-{label}-{}", hex::encode(nonce)));
        create_private_directory(&root).unwrap();
        write_new(&root.join("RUN-SENTINEL.json"),br#"{"purpose":"private component census fixture","native_initializer":false,"retained":true}"#).unwrap();
        root
    }
    #[test]
    fn complete_selected_original_file_fingerprint_detects_changed_and_missing_files() {
        let root = root("fingerprint");
        let validator = root.join("validators");
        create_private_directory(&validator).unwrap();
        let operator = validator.join("v00");
        create_private_directory(&operator).unwrap();
        for name in ["cec-data", "identity", "native-guard"] {
            create_private_directory(&operator.join(name)).unwrap();
        }
        let first = operator.join("cec-data/original-WAL.log");
        let second = operator.join("identity/retained-guard.bin");
        write_new(&first, b"original-private-byte-fixture").unwrap();
        write_new(&second, b"guard-history-byte-fixture").unwrap();
        let before = operator_snapshot(&root, "v00").unwrap();
        assert_eq!(before.len(), 2);
        assert!(before == operator_snapshot(&root, "v00").unwrap());
        // Only this newly owned synthetic fixture is modified. Original CEC
        // networks, wallets, private histories and native evidence are untouched.
        {
            let mut file = OpenOptions::new()
                .write(true)
                .custom_flags(NO_FOLLOW)
                .open(&first)
                .unwrap();
            file.write_all(b"x").unwrap();
            file.sync_all().unwrap();
        }
        assert!(before != operator_snapshot(&root, "v00").unwrap());
        fs::rename(
            &second,
            operator.join("identity/retained-renamed-guard.bin"),
        )
        .unwrap();
        assert!(before != operator_snapshot(&root, "v00").unwrap());
    }
    #[test]
    #[ignore = "genuine Ironwood genesis/payment, nine fresh durable writers; component only, no native initializer or engine; root runs optimized explicitly"]
    fn genuine_n9_receipt_history_monetary_checkpoint_and_readonly_fingerprint() {
        let root = root("genuine-n9");
        let mut nonce = [0; 32];
        OsRng.fill_bytes(&mut nonce);
        let config = |index: usize| WriterConfig {
            database: root.join(format!("db-{index}")),
            identity: root.join(format!("identity-{index}")),
        };
        let identities = (0..9)
            .map(|i| cec_store::ProvisionedIdentity::provision(&config(i).identity).unwrap())
            .collect::<Vec<_>>();
        let public_keys = identities
            .iter()
            .map(|id| id.public_key())
            .collect::<Vec<_>>();
        let members=identities.iter().map(|identity|json!({"cec_public_key_hex":hex::encode(identity.public_key()),
            "comet_public_key_hex":hex::encode(Keypair::generate_ed25519().public().try_into_ed25519().unwrap().to_bytes()),
            "transport_peer_id":Keypair::generate_ed25519().public().to_peer_id().to_string()})).collect::<Vec<_>>();
        let descriptor_raw=cec_core::cj::encode(&json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
            "network_nonce_hex":hex::encode(nonce),"mode":"cec","profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
            "roster":members,"fixed_fee_atomic":"1","consensus_limits":{"max_transaction_bytes":10000,"max_frame_bytes":65536,
            "max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64}})).unwrap();
        let descriptor = NetworkDescriptor::parse(&descriptor_raw).unwrap();
        let crypto = NativeCrypto::checked_new().unwrap();
        let spending = generate_spending_key();
        let view = FullViewingKey::from(&spending);
        let genesis = generate_genesis(
            &crypto,
            &descriptor,
            &[PaymentOutput::new(
                view.address_at(0u32, Scope::External),
                100,
            )],
        )
        .unwrap();
        let initial = Ledger::initialize(
            &crypto,
            &descriptor_raw,
            &genesis.metadata,
            &genesis.bundles,
        )
        .unwrap();
        let received = initial.genesis_entries()[0]
            .trial_decrypt(&view.to_ivk(Scope::External))
            .remove(0);
        let input = SpendInput {
            spending_key: spending,
            note: received.note,
            path: initial
                .tree()
                .witness(received.action_index as u64)
                .unwrap(),
        };
        let destination =
            FullViewingKey::from(&generate_spending_key()).address_at(0u32, Scope::External);
        let payment = crypto
            .build_payment(
                &initial.payment_context(),
                &[input],
                &[PaymentOutput::new(destination, 99)],
                initial.tree().root(),
            )
            .unwrap();
        let tx = cec_crypto::transaction_id(&payment);
        let writers = identities
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                DurableWriter::create(config(i), id, initial.clone(), ProfileArtifacts::embedded())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let must_vote = |outcome| match outcome {
            VoteOutcome::Vote(v) => v.vote,
            _ => panic!("GENUINE_VOTE_REQUIRED"),
        };
        let reserve_votes = writers
            .iter()
            .map(|w| must_vote(w.reserve(&payment).unwrap()))
            .collect::<Vec<_>>();
        let reserve = Certificate::collect(
            &initial.context(),
            initial.descriptor().roster(),
            Phase::Reserve,
            tx,
            &reserve_votes,
        )
        .unwrap();
        let encoded_reserve = reserve.encode().unwrap();
        let publish_votes = writers
            .iter()
            .map(|w| must_vote(w.publish(&payment, &encoded_reserve).unwrap()))
            .collect::<Vec<_>>();
        let publish = Certificate::collect(
            &initial.context(),
            initial.descriptor().roster(),
            Phase::Publish,
            tx,
            &publish_votes,
        )
        .unwrap();
        let receipt = Receipt::encode(&payment, &reserve, &publish).unwrap();
        let decoded = Receipt::decode(
            &receipt,
            &initial.context(),
            initial.descriptor().roster(),
            10000,
        )
        .unwrap();
        assert_eq!(decoded.payment, payment);
        let mut wrong_context = initial.context();
        wrong_context.config[0] ^= 1;
        assert!(Receipt::decode(
            &receipt,
            &wrong_context,
            initial.descriptor().roster(),
            10000
        )
        .is_err());
        let mut entry = Vec::new();
        put_bytes(&mut entry, &receipt).unwrap();
        let prepared = initial
            .prepare(&crypto, 1, std::slice::from_ref(&entry))
            .unwrap();
        let mut ledger = initial.clone();
        ledger.activate(&prepared).unwrap();
        let committed = valid_committed_payment(&ledger, &tx, &payment).unwrap();
        assert_eq!((committed.height(), committed.index()), (1, 0));
        assert_eq!(ledger.collected_fees(), 1);
        assert_eq!(ledger.issued(), initial.issued());
        assert!(valid_committed_payment(&initial, &tx, &payment).is_err());
        assert!(valid_committed_payment(&ledger, &[0; 32], &payment).is_err());
        let mut wrong_payment = payment.clone();
        wrong_payment[0] ^= 1;
        assert!(valid_committed_payment(&ledger, &tx, &wrong_payment).is_err());
        assert!(ledger
            .prepare(&crypto, 2, std::slice::from_ref(&entry))
            .is_err()); // duplicate application forbidden
        for writer in &writers {
            writer.learn_receipt(&receipt).unwrap();
            let stage = writer
                .prepare_checkpoint(1, std::slice::from_ref(&entry), [7; 32])
                .unwrap();
            writer.commit_checkpoint(1, stage.input_hash).unwrap();
        }
        drop(writers);
        // Same network/profile/context but incompatible genuine genesis state.
        // The empty genesis costs no additional confidential proof population.
        let alternate = generate_genesis(&crypto, &descriptor, &[]).unwrap();
        let alternate_ledger = Ledger::initialize(
            &crypto,
            &descriptor_raw,
            &alternate.metadata,
            &alternate.bundles,
        )
        .unwrap();
        assert_ne!(alternate_ledger.genesis_hash(), initial.genesis_hash());
        let before_wrong_db = snapshot_tree(&config(0).database).unwrap();
        let before_wrong_identity = snapshot_tree(&config(0).identity).unwrap();
        assert!(
            DurableWriter::open(config(0), alternate_ledger, ProfileArtifacts::embedded()).is_err()
        );
        assert!(before_wrong_db == snapshot_tree(&config(0).database).unwrap());
        assert!(before_wrong_identity == snapshot_tree(&config(0).identity).unwrap());
        for index in 0..9 {
            let cfg = config(index);
            let before_db = snapshot_tree(&cfg.database).unwrap();
            let before_identity = snapshot_tree(&cfg.identity).unwrap();
            let diagnostic = root.join(format!("read-only-{index}"));
            let forensic = ForensicStore::open_existing(&cfg.database, &diagnostic).unwrap();
            let journal =
                read(&cfg.identity.join("cec-continuity.bin"), 256 * 1024 * 1024).unwrap();
            let guard = guard_image(&journal, public_keys[index]).unwrap();
            assert_eq!(
                forensic.continuity().unwrap().unwrap().sequence,
                guard.sequence
            );
            let mut expected = guard.image;
            let mut count = 0;
            for (family_index, family) in cec_store::COLUMN_FAMILIES.iter().enumerate() {
                for (key, value) in forensic.rows(family, 100000, 256 * 1024 * 1024).unwrap() {
                    assert_eq!(expected.remove(&(family_index as u8, key)), Some(value));
                    count += 1;
                }
            }
            assert!(expected.is_empty());
            assert!(count > 0);
            assert!(forensic.rows("default", 0, 0).unwrap().is_empty());
            let history = signing_history(
                &journal,
                index as u32,
                tx,
                &ledger.context(),
                ledger.descriptor().roster(),
            )
            .unwrap();
            assert_eq!(history.len(), 4);
            let key = receipt_variant(tx, &receipt);
            let stored = forensic.get("receipts", &key).unwrap().unwrap();
            assert_eq!(stored, receipt);
            let mut counts = BTreeMap::from([(sha(&receipt), 0)]);
            for (key, value) in forensic
                .rows("receipts", 100000, 256 * 1024 * 1024)
                .unwrap()
            {
                observe_valid_receipt_row(
                    tx,
                    &key,
                    &value,
                    std::slice::from_ref(&receipt),
                    &[],
                    &mut counts,
                )
                .unwrap();
            }
            assert_eq!(counts[&sha(&receipt)], 1);
            require_durable_winner_marker(
                forensic.get("checkpoint_tx", &tx).unwrap().as_deref(),
                (1, 0),
            )
            .unwrap();
            assert_eq!(forensic.get("tx", &tx).unwrap().unwrap(), payment);
            assert_eq!(
                forensic.get("meta", b"committed_hash").unwrap().unwrap(),
                ledger.state_hash().to_vec()
            );
            for nf in committed.payment().nullifiers() {
                assert_eq!(
                    forensic.get("checkpoint_spends", nf).unwrap().unwrap(),
                    tx.to_vec()
                );
            }
            for (action, output) in committed.payment().commitments().iter().enumerate() {
                let position = committed.first_position() + action as u64;
                assert_eq!(
                    forensic
                        .get("commitments", &position.to_be_bytes())
                        .unwrap()
                        .unwrap(),
                    output.to_vec()
                );
            }
            drop(forensic);
            assert!(before_db == snapshot_tree(&cfg.database).unwrap());
            assert!(before_identity == snapshot_tree(&cfg.identity).unwrap());
        }
    }
}

#[cfg(test)]
mod nsr_pending_census_tests {
    use super::*;
    #[test]
    fn exact_original_reserve_and_signed_meta_events_are_required() {
        let packet = b"synthetic-opaque-exact-payment";
        let vote = Vote {
            phase: Phase::Reserve,
            tx: [7; 32],
            signer: 0,
            signature: [9; 64],
        };
        let mut key = b"event/".to_vec();
        key.extend(1u64.to_be_bytes());
        let mut reserve = vec![1, 1];
        reserve.extend((packet.len() as u32).to_le_bytes());
        reserve.extend(packet);
        let mut signed = vec![1, 4];
        signed.extend((Vote::SIZE as u32).to_le_bytes());
        signed.extend(vote.encode());
        pending_meta_event(&key, &reserve, packet, &vote).unwrap();
        pending_meta_event(&key, &signed, packet, &vote).unwrap();
        let mut wrong = key.clone();
        wrong[0] ^= 1;
        assert_eq!(
            pending_meta_event(&wrong, &reserve, packet, &vote),
            Err("PENDING_EVENT_KEY")
        );
        let mut wrong = reserve.clone();
        wrong[1] = 2; // publication cannot masquerade as original reservation
        assert_eq!(
            pending_meta_event(&key, &wrong, packet, &vote),
            Err("PENDING_EXACT_RESERVE_OR_SIGNED_EVENT")
        );
        let mut wrong = signed.clone();
        *wrong.last_mut().unwrap() ^= 1;
        assert!(pending_meta_event(&key, &wrong, packet, &vote).is_err());
        assert!(pending_meta_event(&key[..13], &reserve, packet, &vote).is_err());
        let mut zero = b"event/".to_vec();
        zero.extend(0u64.to_be_bytes());
        assert!(pending_meta_event(&zero, &reserve, packet, &vote).is_err());
    }
    #[test]
    fn selected_file_fingerprint_cannot_hide_changed_bytes_missing_file_or_metadata() {
        let stamp = Stamp {
            bytes: 3,
            sha: sha(b"abc"),
            mode: 0o100600,
            uid: 1,
            inode: 2,
            device: 3,
            nlink: 1,
            mtime: 4,
            mtime_ns: 5,
            ctime: 6,
            ctime_ns: 7,
        };
        let base = BTreeMap::from([(PathBuf::from("/synthetic/cec-data/wal"), stamp)]);
        let expected = pending_file_fingerprint(&base).unwrap();
        assert_eq!(expected, pending_file_fingerprint(&base).unwrap());
        let mut changed = base.clone();
        changed.values_mut().next().unwrap().sha = sha(b"abd");
        assert_ne!(expected, pending_file_fingerprint(&changed).unwrap());
        assert_ne!(
            expected,
            pending_file_fingerprint(&BTreeMap::new()).unwrap()
        );
        let mut changed = base.clone();
        changed.values_mut().next().unwrap().inode += 1;
        assert_ne!(expected, pending_file_fingerprint(&changed).unwrap());
    }
}
