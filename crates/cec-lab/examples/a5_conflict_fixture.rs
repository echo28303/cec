//! Test-only A5 W09 fixture: genuine conflicting payments from an intentional
//! malicious-sender journal fork. No validator keys, reservations or network IO.
//! Original and fork journals remain durable; a failure is never reset/reused.
use cec_abci::observer::VerifiedReplay;
use cec_core::{
    certificate::Vote,
    wire::{Frame, Phase},
};
use cec_wallet::{CommandTimings, PaymentRequest, Wallet, WalletError, WalletTimings};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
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
const MAX_FORK_JOURNAL: usize = 1024 * 1024;
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Job {
    schema: String,
    run: PathBuf,
    run_id: String,
    manifest_sha256: String,
    output_directory: PathBuf,
    phase: String,
    borrowed_lease: Option<BorrowedLease>,
    warmup_trace: Option<PublicReference>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BorrowedLease {
    owner_pid: u32,
    descriptor: i32,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PublicReference {
    path: PathBuf,
    sha256: String,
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
    if ok { Ok(()) } else { Err(code) }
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
fn require_insufficient<T>(result: cec_wallet::Result<T>) -> Result<()> {
    require(
        matches!(result, Err(WalletError::Insufficient)),
        "LOCKED_INPUT_RESELECTION_MUST_BE_INSUFFICIENT",
    )
}
fn unresolved_restore_oracle(
    sender: &Wallet,
    wallet_path: &Path,
    keyring: &Path,
    directory: &Path,
    replay: &VerifiedReplay,
    crypto: &cec_crypto::NativeCrypto,
    request: &PaymentRequest,
    tx: &[u8; 32],
    payment: &[u8],
) -> Result<Value> {
    // Existing W09 is exactly one original 100-unit input. Signed scan plus
    // zero spendable/100 pending and exact single intent establish its full lock.
    exact_pending(sender, tx, payment)?;
    funded(sender, 0, 100)?;
    let original_journal = read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)?;
    let original_head = read(&keyring.join("current-head"), 256)?;
    create_private_directory(directory)?;
    let restored = fork_sender(sender, keyring, directory)?;
    exact_pending(&restored, tx, payment)?;
    drop(restored);
    let restored_path = directory.join("fork-wallet");
    let restored_keys = directory.join("fork-keyring");
    let mut restored =
        Wallet::open(&restored_path, &restored_keys).map_err(|_| "PENDING_RESTORED_REOPEN")?;
    exact_pending(&restored, tx, payment)?;
    restored
        .scan(crypto, replay)
        .map_err(|_| "PENDING_RESTORED_SIGNED_SCAN")?;
    exact_pending(&restored, tx, payment)?;
    funded(&restored, 0, 100)?;
    // Authenticated scan legitimately persists. Record after it, before the
    // production selection probe; never compare against the pre-scan head.
    let restored_journal = read(&restored_path.join("wallet.age"), MAX_FORK_JOURNAL)?;
    let restored_head = read(&restored_keys.join("current-head"), 256)?;
    require_insufficient(restored.prepare_payment(crypto, request))?;
    exact_pending(&restored, tx, payment)?;
    funded(&restored, 0, 100)?;
    exact_pending(sender, tx, payment)?;
    funded(sender, 0, 100)?;
    require(
        read(&restored_path.join("wallet.age"), MAX_FORK_JOURNAL)? == restored_journal
            && read(&restored_keys.join("current-head"), 256)? == restored_head
            && read(&wallet_path.join("wallet.age"), MAX_FORK_JOURNAL)? == original_journal
            && read(&keyring.join("current-head"), 256)? == original_head,
        "PENDING_RESELECTION_CHANGED_JOURNAL_OR_HEAD",
    )?;
    Ok(
        json!({"schema":"cec-a5-w09-pending-restore-oracle-v1","state":"PASS","tx_id_hex":hex::encode(tx),
        "post_remote_journal_restored":true,"same_owner_wrapping_identity":true,
        "restored_reopened":true,"restored_exact_retry":true,"restored_pending_intent":true,
        "restored_full_original_input_locks":true,"restored_signed_history_scan":true,
        "restored_zero_spendable_full_pending":true,"reselection_refused_insufficient":true,
        "original_and_restored_journals_unchanged":true}),
    )
}

fn prepare(job: &Job) -> Result<Value> {
    require(
        job.schema == "cec-a5-w09-fixture-job-v1"
            && job.run.is_absolute()
            && job.run_id.len() == 32
            && job.output_directory == job.run.join("evidence/a5-w09-fixture"),
        "FIXED_JOB_SCOPE",
    )?;
    private_directory(&job.run)?;
    let manifest_raw = read(&job.run.join("manifest.json"), 1024 * 1024)?;
    require(sha(&manifest_raw) == job.manifest_sha256, "MANIFEST_PIN")?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["run_id"] == job.run_id
            && matches!(manifest["mode"].as_str(), Some("cec" | "bft-control"))
            && manifest["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 4),
        "FRESH_N4_MATCHED_CONTEXT",
    )?;
    let _owned_lease = if let Some(lease) = &job.borrowed_lease {
        borrowed_lease(&job.run, lease)?;
        None
    } else {
        let lock = open_path(&job.run.join("operation.lock"), false)?;
        lock.try_lock().map_err(|_| "RUN_ALREADY_OWNED")?;
        Some(lock)
    };
    let processes = value(&job.run.join("processes.json"), 1024 * 1024)?;
    require(processes["run_id"] == job.run_id, "PROCESS_CONTEXT")?;
    if job.phase == "before-native" {
        require(
            job.warmup_trace.is_none()
                && processes["processes"]
                    .as_array()
                    .is_some_and(|v| v.is_empty()),
            "NEVER_STARTED_RUN_REQUIRED",
        )?;
    } else {
        require(
            job.phase == "after-warmup" && job.borrowed_lease.is_some(),
            "EXPLICIT_LIVE_PREPARATION_PHASE",
        )?;
        let reference = job.warmup_trace.as_ref().ok_or("WARMUP_REQUIRED")?;
        require(
            reference.path.starts_with(job.run.join("evidence")),
            "WARMUP_RUN_SCOPE",
        )?;
        let raw = read(&reference.path, 1024 * 1024)?;
        require(sha(&raw) == reference.sha256, "WARMUP_TRACE_PIN")?;
        let trace: Value = serde_json::from_slice(&raw).map_err(|_| "WARMUP_TRACE")?;
        require(
            trace["schema"] == "cec-wallet-end-to-end-trace-v1"
                && trace["state"] == "PASS"
                && trace["run_id"] == job.run_id
                && trace["run_manifest_sha256"] == job.manifest_sha256
                && trace["actions"]
                    .as_array()
                    .is_some_and(|v| v.len() == 1 && v[0]["sample"] == "warmup"),
            "GENUINE_DISJOINT_WARMUP_REQUIRED",
        )?;
    }
    let input = value(&job.run.join("input-plan.json"), 1024 * 1024)?;
    let wallets = input["wallets"].as_array().ok_or("INPUT_WALLETS")?;
    let expected = [
        ("s00", true),
        ("r00", false),
        ("g01", true),
        ("g01a", false),
        ("g01b", false),
        ("g02", true),
        ("g02a", false),
        ("g02b", false),
    ];
    require(
        wallets.len() == expected.len()
            && expected.iter().all(|(name, funded)| {
                wallets.iter().any(|w| {
                    w["name"] == *name
                        && w["allocations_atomic"]
                            == if *funded { json!(["100"]) } else { json!([]) }
                })
            }),
        "EXACT_W09_THREE_DISJOINT_NOTES",
    )?;
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "GENESIS_BINDING")?;
    require(
        genesis.ledger().payment_context().fee == 1 && genesis.ledger().issued() == 300,
        "W09_FEE_AND_SUPPLY",
    )?;
    create_private_directory(&job.output_directory)?;
    write_new(
        &job.output_directory.join("INTENT.json"),
        &serde_json::to_vec(&json!({"schema":"cec-a5-w09-fixture-intent-v1",
            "run_id":job.run_id,"manifest_sha256":job.manifest_sha256,
            "state":"ONE_SHOT_PRIVATE_PREPARATION_NO_SUBMISSION"}))
        .map_err(|_| "INTENT_JSON")?,
    )?;
    let crypto = genesis.crypto();
    let mut groups = Vec::new();
    let timing_origin = std::time::Instant::now();
    for group in ["g01", "g02"] {
        let directory = job.output_directory.join(group);
        create_private_directory(&directory)?;
        let sender_path = job.run.join("wallets").join(group);
        let keyring = job.run.join("keyrings").join(group);
        fresh_wallet_files(&sender_path, &keyring)?;
        let mut original = Wallet::open(&sender_path, &keyring).map_err(|_| "SENDER_OPEN")?;
        original
            .initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())
            .map_err(|_| "GENESIS_INITIALIZATION")?;
        require(original.pending_ids().next().is_none(), "UNUSED_SENDER")?;
        funded(&original, 100, 0)?;
        let mut fork = fork_sender(&original, &keyring, &directory)?;
        funded(&fork, 100, 0)?;
        let mut payments = Vec::new();
        for (branch, amount, wallet) in [("a", 40, &mut original), ("b", 50, &mut fork)] {
            let recipient = format!("{group}{branch}");
            let mut receiver = Wallet::open(
                &job.run.join("wallets").join(&recipient),
                &job.run.join("keyrings").join(&recipient),
            )
            .map_err(|_| "RECIPIENT_OPEN")?;
            let address = receiver.receiver().map_err(|_| "RECIPIENT_ADDRESS")?;
            let request =
                PaymentRequest::from_address(&address, &genesis.ledger().context().network, amount)
                    .map_err(|_| "REQUEST")?;
            let mut timings = WalletTimings::new(timing_origin);
            let prepared = wallet
                .prepare_payment_with_timings(&crypto, &request, &mut timings)
                .map_err(|_| "GENUINE_PREPARATION")?;
            funded(wallet, 0, 100)?;
            let verified = crypto
                .verify_payment(
                    prepared.bytes(),
                    &genesis.ledger().payment_context(),
                    genesis.ledger().accepted_roots(),
                )
                .map_err(|_| "GENUINE_PAYMENT_VERIFICATION")?;
            require(
                verified.tx_id() == prepared.tx_id()
                    && wallet.pending_ids().collect::<Vec<_>>() == vec![*prepared.tx_id()]
                    && wallet
                        .retry(prepared.tx_id())
                        .map_err(|_| "DURABLE_EXACT_RETRY")?
                        .bytes()
                        == prepared.bytes(),
                "DURABLE_PREPARED_INPUT_LOCK",
            )?;
            write_new(
                &directory.join(format!("branch-{branch}.bin")),
                prepared.bytes(),
            )?;
            payments.push((
                verified,
                timings
                    .public_json()
                    .map_err(|_| "PUBLIC_PREPARATION_TIMINGS")?,
            ));
        }
        let overlap = payments[0]
            .0
            .nullifiers()
            .iter()
            .filter(|nf| payments[1].0.nullifiers().contains(nf))
            .count();
        require(
            overlap == 1
                && payments[0].0.tx_id() != payments[1].0.tx_id()
                && payments[0].0.anchor() == payments[1].0.anchor(),
            "EXACT_REAL_CONFLICT",
        )?;
        let original_id = *payments[0].0.tx_id();
        let fork_id = *payments[1].0.tx_id();
        drop(original);
        drop(fork);
        for (path, keys, tx, payment) in [
            (&sender_path, &keyring, original_id, &payments[0].0),
            (
                &directory.join("fork-wallet"),
                &directory.join("fork-keyring"),
                fork_id,
                &payments[1].0,
            ),
        ] {
            let reopened = Wallet::open(path, keys).map_err(|_| "DURABLE_REOPEN")?;
            funded(&reopened, 0, 100)?;
            require(
                reopened
                    .retry(&tx)
                    .map_err(|_| "REOPEN_EXACT_RETRY")?
                    .bytes()
                    == payment.bytes(),
                "REOPEN_RETAINS_EXACT_PREPARED_PAYMENT",
            )?;
        }
        groups.push(json!({"group":group,"real_input_overlap_count":overlap,
            "durable_reopen_exact_retry":true,"branches":payments.iter().zip(["a","b"]).map(|(p,b)|
                json!({"branch":b,"tx_id_hex":hex::encode(p.0.tx_id()),"payment_sha256":sha(p.0.bytes()),
                    "payment_bytes":p.0.bytes().len(),"nullifiers_hex":p.0.nullifiers().iter().map(hex::encode).collect::<Vec<_>>(),
                    "preparation_timings":p.1})
                ).collect::<Vec<_>>()}));
    }
    let result = json!({"schema":"cec-a5-w09-fixture-result-v1","state":"PREPARED_UNSUBMITTED",
        "run_id":job.run_id,"manifest_sha256":job.manifest_sha256,"mode":manifest["mode"],
        "groups":groups,"validator_signing_material_read":false,"submission_attempted":false});
    write_new(
        &job.output_directory.join("RESULT.json"),
        &serde_json::to_vec(&result).map_err(|_| "RESULT_JSON")?,
    )?;
    Ok(result)
}

#[repr(C)]
struct Timespec {
    seconds: std::ffi::c_long,
    nanos: std::ffi::c_long,
}
unsafe extern "C" {
    fn clock_gettime(clock: std::ffi::c_int, result: *mut Timespec) -> std::ffi::c_int;
}
fn monotonic_ns() -> Result<u64> {
    let mut raw = std::mem::MaybeUninit::<Timespec>::uninit();
    require(
        unsafe { clock_gettime(1, raw.as_mut_ptr()) } == 0,
        "MONOTONIC_CLOCK",
    )?;
    let raw = unsafe { raw.assume_init() };
    u64::try_from(raw.seconds)
        .map_err(|_| "MONOTONIC_CLOCK")?
        .checked_mul(1_000_000_000)
        .and_then(|v| v.checked_add(raw.nanos as u64))
        .ok_or("MONOTONIC_CLOCK")
}

fn observe_live(
    run: &Path,
    group: &str,
    branch: &str,
    output: &Path,
    lease: BorrowedLease,
) -> Result<Value> {
    require(
        matches!(group, "g01" | "g02")
            && matches!(branch, "a" | "b")
            && output.starts_with(run.join("evidence")),
        "LIVE_FIXED_SCOPE",
    )?;
    borrowed_lease(run, &lease)?;
    let started = monotonic_ns()?;
    let time_namespace_inode = fs::metadata("/proc/self/ns/time")
        .map_err(|_| "TIME_NAMESPACE")?
        .ino();
    let manifest_raw = read(&run.join("manifest.json"), 1024 * 1024)?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    require(manifest["mode"] == "bft-control", "LIVE_CONTROL_ONLY")?;
    let fixture = value(&run.join("evidence/a5-w09-fixture/RESULT.json"), 65536)?;
    require(
        fixture["run_id"] == manifest["run_id"] && fixture["manifest_sha256"] == sha(&manifest_raw),
        "LIVE_FIXTURE_IDENTITY",
    )?;
    let target = fixture["groups"]
        .as_array()
        .ok_or("GROUPS")?
        .iter()
        .find(|v| v["group"] == group)
        .ok_or("GROUP")?["branches"]
        .as_array()
        .ok_or("BRANCHES")?
        .iter()
        .find(|v| v["branch"] == branch)
        .ok_or("BRANCH")?;
    let tx = cec_lab::id(target["tx_id_hex"].as_str().ok_or("TX_ID")?).map_err(|_| "TX_ID")?;
    let payment = read(
        &run.join("evidence/a5-w09-fixture")
            .join(group)
            .join(format!("branch-{branch}.bin")),
        10000,
    )?;
    require(
        sha(&payment) == target["payment_sha256"],
        "LIVE_PAYMENT_PIN",
    )?;
    let recipient = format!("{group}{branch}");
    let config = run.join("wallet-configs").join(format!("{recipient}.json"));
    let mut command_timings = CommandTimings::new(std::time::Instant::now());
    let scan = cec_wallet::cli::run_with_timings(
        &[
            "scan".into(),
            "--config".into(),
            config.to_str().ok_or("CONFIG_PATH")?.into(),
        ],
        &mut command_timings,
    )
    .map_err(|_| "LIVE_SIGNED_SCAN")?;
    require(scan.exit_code == 0, "LIVE_SIGNED_SCAN")?;
    let height = scan.value["height"].as_u64().ok_or("LIVE_HEIGHT")?;
    require((1..=512).contains(&height), "LIVE_HEIGHT")?;
    let cache = run.join("public-history").join(&recipient);
    let cache_lock = open_path(&cache.join("cache.lock"), false)?;
    cache_lock.try_lock().map_err(|_| "LIVE_CACHE_BUSY")?;
    let genesis = cec_lab::load_genesis(run).map_err(|_| "GENESIS_BINDING")?;
    let mut hashes = Vec::new();
    let mut bytes = 0usize;
    for h in 1..=height {
        for kind in ["block", "commit"] {
            let path = cache.join(format!("{kind}-{h}.json"));
            let raw = read(&path, 16 * 1024 * 1024)?;
            bytes = bytes.checked_add(raw.len()).ok_or("LIVE_HISTORY_BOUND")?;
            require(bytes <= 64 * 1024 * 1024, "LIVE_HISTORY_BOUND")?;
            hashes.push((path, sha(&raw)));
        }
    }
    let replay = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        &cache,
        height,
    )
    .map_err(|_| "LIVE_INDEPENDENT_SIGNED_REPLAY")?;
    for (path, pin) in &hashes {
        require(
            sha(&read(path, 16 * 1024 * 1024)?) == *pin,
            "LIVE_HISTORY_CHANGED",
        )?;
    }
    let included = replay
        .ledger()
        .committed_payments()
        .iter()
        .find(|v| v.payment().tx_id() == &tx);
    require(
        included.is_some_and(|v| v.payment().bytes() == payment),
        "LIVE_EXACT_COMMITTED_PAYMENT",
    )?;
    let checkpoint_verified = monotonic_ns()?;
    let recipient_started = monotonic_ns()?;
    let mut receiver = Wallet::open(
        &run.join("wallets").join(&recipient),
        &run.join("keyrings").join(&recipient),
    )
    .map_err(|_| "LIVE_RECIPIENT_OPEN")?;
    receiver
        .scan(&genesis.crypto(), &replay)
        .map_err(|_| "LIVE_RECIPIENT_REPLAY_SCAN")?;
    let request = PaymentRequest::from_address(
        &receiver.receiver().map_err(|_| "LIVE_RECIPIENT_ADDRESS")?,
        &genesis.ledger().descriptor().network_id(),
        if branch == "a" { 40 } else { 50 },
    )
    .map_err(|_| "LIVE_REQUEST")?;
    require(
        receiver
            .received_spendability(&tx, &request)
            .map_err(|_| "LIVE_NATIVE_RECIPIENT_VALUE")?,
        "LIVE_RECIPIENT_READY",
    )?;
    let ready = monotonic_ns()?;
    borrowed_lease(run, &lease)?;
    let result = json!({"schema":"cec-a5-w09-live-observation-v1","state":"PASS",
        "run_id":manifest["run_id"],"manifest_sha256":sha(&manifest_raw),"tx_id_hex":hex::encode(tx),
        "time_namespace_inode":time_namespace_inode,"clock":"CLOCK_MONOTONIC",
        "started_ns":started,"checkpoint_verified_ns":checkpoint_verified,
        "recipient_verification_started_ns":recipient_started,"recipient_verification_complete_ns":ready,
        "recipient_respend_ready_ns":ready,"finished_ns":monotonic_ns()?,"verified_height":height,
        "exact_committed_payment":true,"recipient_declared_value_verified":true,
        "recipient_witness_spendable":true,"history_bytes":bytes});
    write_new(
        output,
        &serde_json::to_vec(&result).map_err(|_| "LIVE_JSON")?,
    )?;
    Ok(result)
}

fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let result = std::panic::catch_unwind(|| {
        if args.len() == 7 && args[0] == "--observe-live" {
            return observe_live(
                Path::new(&args[1]),
                &args[2],
                &args[3],
                Path::new(&args[4]),
                BorrowedLease {
                    owner_pid: args[5].parse().map_err(|_| "LEASE_PID")?,
                    descriptor: args[6].parse().map_err(|_| "LEASE_FD")?,
                },
            );
        }
        if args.len() == 5 && args[0] == "--verify-delivery" {
            return verify_delivery(Path::new(&args[1]), &args[2], &args[3], Path::new(&args[4]));
        }
        if args.len() == 5 && args[0] == "--verify-replay" {
            return verify_replay(
                Path::new(&args[1]),
                Path::new(&args[2]),
                args[3].parse().map_err(|_| "REPLAY_HEIGHT")?,
                Path::new(&args[4]),
            );
        }
        require(
            args.len() == 4 && args[0] == "--job" && args[2] == "--job-sha256",
            "ARGUMENTS",
        )?;
        let raw = read(Path::new(&args[1]), 65536)?;
        require(sha(&raw) == args[3], "JOB_PIN")?;
        let job: Job = serde_json::from_slice(&raw).map_err(|_| "JOB_SCHEMA")?;
        prepare(&job)
    });
    match result {
        Ok(Ok(value)) => println!("{value}"),
        Ok(Err(code)) => {
            eprintln!("{code}");
            std::process::exit(1);
        }
        Err(_) => {
            eprintln!("W09_FIXTURE_PANIC");
            std::process::exit(1);
        }
    }
}

fn verify_delivery(run: &Path, group: &str, branch: &str, directory: &Path) -> Result<Value> {
    require(
        matches!(group, "g01" | "g02")
            && matches!(branch, "a" | "b")
            && directory.starts_with(run.join("evidence/a5-w09-readiness")),
        "DELIVERY_SCOPE",
    )?;
    private_directory(run)?;
    private_directory(directory)?;
    let fixture = value(&run.join("evidence/a5-w09-fixture/RESULT.json"), 65536)?;
    let manifest_raw = read(&run.join("manifest.json"), 1024 * 1024)?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        fixture["manifest_sha256"] == sha(&manifest_raw)
            && fixture["run_id"] == manifest["run_id"]
            && manifest["mode"] == "cec"
            && fixture["state"] == "PREPARED_UNSUBMITTED",
        "DELIVERY_FIXTURE_BINDING",
    )?;
    let selected = fixture["groups"]
        .as_array()
        .ok_or("GROUPS")?
        .iter()
        .find(|g| g["group"] == group)
        .ok_or("GROUP")?["branches"]
        .as_array()
        .ok_or("BRANCHES")?
        .iter()
        .find(|b| b["branch"] == branch)
        .ok_or("BRANCH")?;
    let payment = read(
        &run.join("evidence/a5-w09-fixture")
            .join(group)
            .join(format!("branch-{branch}.bin")),
        65536,
    )?;
    require(
        selected["payment_sha256"] == sha(&payment),
        "DELIVERY_EXACT_PAYMENT",
    )?;
    let genesis = cec_lab::load_genesis(run).map_err(|_| "GENESIS_BINDING")?;
    let verified = genesis
        .crypto()
        .verify_payment(
            &payment,
            &genesis.ledger().payment_context(),
            genesis.ledger().accepted_roots(),
        )
        .map_err(|_| "GENUINE_PAYMENT_REVERIFY")?;
    require(
        selected["tx_id_hex"] == hex::encode(verified.tx_id()),
        "EXACT_TX_ID",
    )?;
    let context = genesis.ledger().context();
    let mut request_id = [0; 16];
    request_id.copy_from_slice(&verified.tx_id()[..16]);
    let targets = if branch == "a" { [0, 1] } else { [2, 3] };
    let mut responses = Vec::new();
    for (index, signer) in targets.into_iter().enumerate() {
        let raw = read(&directory.join(format!("response-{index}.bin")), 65540)?;
        let frame = Frame::decode(&raw, &context, 65536).map_err(|_| "RESPONSE_FRAME")?;
        let vote = Vote::decode(frame.body).map_err(|_| "RESPONSE_VOTE")?;
        require(
            frame.message_type == 2
                && frame.request_id == request_id
                && vote.phase == Phase::Reserve
                && vote.tx == *verified.tx_id()
                && vote.signer == signer,
            "EXACT_SELECTED_RESERVE_SIGNER",
        )?;
        genesis
            .ledger()
            .descriptor()
            .roster()
            .verify_vote(&context, &vote)
            .map_err(|_| "STRICT_RESERVE_VOTE_SIGNATURE")?;
        responses.push(
            json!({"signer":signer,"response_sha256":sha(&raw),"vote_sha256":sha(frame.body)}),
        );
    }
    let result = json!({"schema":"cec-a5-w09-delivery-verification-v1","state":"PASS",
        "run_id":manifest["run_id"],"group":group,"branch":branch,
        "tx_id_hex":hex::encode(verified.tx_id()),"responses":responses,
        "strict_reserve_vote_signatures_verified":true,"certificate_assembled":false,
        "payments_submitted_by_verifier":false});
    write_new(
        &directory.join("VERIFIED.json"),
        &serde_json::to_vec(&result).map_err(|_| "RESULT_JSON")?,
    )?;
    Ok(result)
}

fn verify_replay(run: &Path, history: &Path, height: u64, output: &Path) -> Result<Value> {
    require(
        (1..=512).contains(&height)
            && history.is_absolute()
            && history.canonicalize().map_err(|_| "HISTORY_ROOT")? == history
            && (output.starts_with(run.join("evidence/a5-w09-readiness"))
                || output.starts_with(run.join("evidence/a5-w09-measured"))),
        "REPLAY_SCOPE",
    )?;
    let manifest_raw = read(&run.join("manifest.json"), 1024 * 1024)?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    let fixture = value(&run.join("evidence/a5-w09-fixture/RESULT.json"), 65536)?;
    require(
        fixture["run_id"] == manifest["run_id"] && fixture["manifest_sha256"] == sha(&manifest_raw),
        "REPLAY_FIXTURE_IDENTITY",
    )?;
    let genesis = cec_lab::load_genesis(run).map_err(|_| "GENESIS_BINDING")?;
    let processes = value(&run.join("processes.json"), 1024 * 1024)?;
    require(
        processes["processes"]
            .as_array()
            .ok_or("PROCESS_CENSUS")?
            .iter()
            .all(|row| row["terminal"] == "EXIT_OBSERVED"),
        "STOPPED_NATIVE_HISTORY_REQUIRED",
    )?;
    let mut rows = Vec::new();
    let mut expected_state = None;
    for role in ["v000", "v001", "v002", "v003"] {
        let directory = history.join(role);
        require(
            directory.canonicalize().map_err(|_| "HISTORY_DIRECTORY")? == directory,
            "CANONICAL_HISTORY_DIRECTORY",
        )?;
        // The source material is public signed engine history. Hash every
        // bounded regular input before and after the production replay.
        let mut hashes = Vec::new();
        let mut total = 0_u64;
        for h in 1..=height {
            for kind in ["block", "commit"] {
                let path = directory.join(format!("{kind}-{h}.json"));
                let meta = fs::symlink_metadata(&path).map_err(|_| "HISTORY_METADATA")?;
                require(
                    meta.is_file()
                        && !meta.file_type().is_symlink()
                        && meta.nlink() == 1
                        && meta.mode() & 0o022 == 0
                        && meta.len() <= 16 * 1024 * 1024
                        && path.canonicalize().map_err(|_| "HISTORY_CANONICAL")? == path,
                    "PUBLIC_HISTORY_BOUND",
                )?;
                total = total.checked_add(meta.len()).ok_or("HISTORY_TOTAL")?;
                require(total <= 64 * 1024 * 1024, "HISTORY_TOTAL")?;
                hashes.push((
                    path.clone(),
                    sha(&fs::read(&path).map_err(|_| "HISTORY_READ")?),
                ));
            }
        }
        let replay = VerifiedReplay::replay(
            &genesis,
            &run.join("bin/cec-engine-observer"),
            &run.join("engine-genesis.json"),
            &directory,
            height,
        )
        .map_err(|_| "STRICT_SIGNED_FULL_REPLAY")?;
        for (path, pin) in &hashes {
            require(
                sha(&fs::read(path).map_err(|_| "HISTORY_READ")?) == *pin,
                "HISTORY_CHANGED",
            )?;
        }
        let ledger = replay.ledger();
        let state = ledger.state_hash();
        if let Some(expected) = expected_state {
            require(state == expected, "FOUR_REPLAY_STATE_CONVERGENCE")?;
        }
        expected_state = Some(state);
        let mut outcomes = Vec::new();
        let database =
            cec_store::Store::open_existing(&run.join("validators").join(role).join("cec-data"))
                .map_err(|_| "STOPPED_DATABASE_OPEN")?;
        for group in fixture["groups"].as_array().ok_or("GROUPS")? {
            let mut included = 0;
            let group_name = group["group"].as_str().ok_or("GROUP_NAME")?;
            require(matches!(group_name, "g01" | "g02"), "GROUP_NAME")?;
            let mut branches = Vec::new();
            for branch in group["branches"].as_array().ok_or("BRANCHES")? {
                let tx = cec_lab::id(branch["tx_id_hex"].as_str().ok_or("TX_ID")?)
                    .map_err(|_| "TX_ID")?;
                let committed = ledger
                    .committed_payments()
                    .iter()
                    .find(|p| p.payment().tx_id() == &tx);
                included += usize::from(committed.is_some());
                let branch_name = branch["branch"].as_str().ok_or("BRANCH_NAME")?;
                require(matches!(branch_name, "a" | "b"), "BRANCH_NAME")?;
                let payment_raw = read(
                    &run.join("evidence/a5-w09-fixture")
                        .join(group_name)
                        .join(format!("branch-{branch_name}.bin")),
                    65536,
                )?;
                require(
                    branch["payment_sha256"] == sha(&payment_raw),
                    "REPLAY_EXACT_PAYMENT",
                )?;
                let payment = genesis
                    .crypto()
                    .verify_payment(
                        &payment_raw,
                        &genesis.ledger().payment_context(),
                        genesis.ledger().accepted_roots(),
                    )
                    .map_err(|_| "REPLAY_GENUINE_PAYMENT")?;
                require(
                    payment.tx_id() == &tx && payment.nullifiers().len() == 1,
                    "REPLAY_TX_AND_INPUT",
                )?;
                let selected = if branch_name == "a" {
                    matches!(role, "v000" | "v001")
                } else {
                    matches!(role, "v002" | "v003")
                };
                let reservation = database
                    .get("reserve_history", &payment.nullifiers()[0])
                    .map_err(|_| "STOPPED_RESERVATION_READ")?;
                if manifest["mode"] == "cec" && selected {
                    require(
                        reservation.as_deref() == Some(tx.as_slice()),
                        "DURABLE_SELECTED_RESERVATION_RETAINED",
                    )?;
                }
                let mut wallet_value = None;
                if role == "v000" {
                    let recipient = format!("{group_name}{branch_name}");
                    let mut receiver = Wallet::open(
                        &run.join("wallets").join(&recipient),
                        &run.join("keyrings").join(&recipient),
                    )
                    .map_err(|_| "STOPPED_RECIPIENT_OPEN")?;
                    receiver
                        .scan(&genesis.crypto(), &replay)
                        .map_err(|_| "STOPPED_RECIPIENT_SIGNED_SCAN")?;
                    let expected = if committed.is_some() {
                        if branch_name == "a" { 40 } else { 50 }
                    } else {
                        0
                    };
                    funded(&receiver, expected, 0)?;
                    let (wallet_path, keyring_path) = if branch_name == "a" {
                        (
                            run.join("wallets").join(group_name),
                            run.join("keyrings").join(group_name),
                        )
                    } else {
                        let directory = run.join("evidence/a5-w09-fixture").join(group_name);
                        (
                            directory.join("fork-wallet"),
                            directory.join("fork-keyring"),
                        )
                    };
                    let mut sender = Wallet::open(&wallet_path, &keyring_path)
                        .map_err(|_| "STOPPED_SENDER_REOPEN")?;
                    require(
                        sender
                            .retry(&tx)
                            .map_err(|_| "STOPPED_EXACT_RETRY")?
                            .bytes()
                            == payment_raw,
                        "STOPPED_PENDING_BYTES_RETAINED",
                    )?;
                    sender
                        .scan(&genesis.crypto(), &replay)
                        .map_err(|_| "STOPPED_SENDER_SIGNED_SCAN")?;
                    // The intentional clone has the same viewing identity.
                    // Both journals therefore own the winner's change, while
                    // the losing operation remains durably conflicted.
                    let mut committed_change = None;
                    for candidate in group["branches"].as_array().ok_or("BRANCHES")? {
                        let candidate_tx =
                            cec_lab::id(candidate["tx_id_hex"].as_str().ok_or("TX_ID")?)
                                .map_err(|_| "TX_ID")?;
                        if ledger
                            .committed_payments()
                            .iter()
                            .any(|p| p.payment().tx_id() == &candidate_tx)
                        {
                            let amount = if candidate["branch"] == "a" { 40 } else { 50 };
                            require(committed_change.is_none(), "ONE_GROUP_WINNER")?;
                            committed_change = Some(100 - amount - 1);
                        }
                    }
                    if let Some(change) = committed_change {
                        funded(&sender, change, 0)?;
                    } else {
                        funded(&sender, 0, 100)?;
                    }
                    let retained_operation = sender.pending_ids().any(|id| id == tx);
                    require(
                        retained_operation == committed.is_none(),
                        "SIGNED_SCAN_OPERATION_RETENTION",
                    )?;
                    let pending_restore = if manifest["mode"] == "cec" && committed_change.is_none()
                    {
                        let address = receiver.receiver().map_err(|_| "PENDING_PROBE_RECIPIENT")?;
                        let request =
                            PaymentRequest::from_address(&address, &ledger.context().network, 1)
                                .map_err(|_| "PENDING_PROBE_REQUEST")?;
                        let directory = output
                            .parent()
                            .ok_or("PENDING_RESTORE_SCOPE")?
                            .join(format!("{group_name}-{branch_name}-pending-restore"));
                        unresolved_restore_oracle(
                            &sender,
                            &wallet_path,
                            &keyring_path,
                            &directory,
                            &replay,
                            &genesis.crypto(),
                            &request,
                            &tx,
                            &payment_raw,
                        )?
                    } else {
                        json!({"schema":"cec-a5-w09-pending-restore-oracle-v1", "state":"NOT_APPLICABLE",
                            "tx_id_hex":hex::encode(tx)})
                    };
                    wallet_value = Some(
                        json!({"pending_restore_oracle":pending_restore,"recipient_declared_value_matches":true,"sender_value_consistent_with_signed_state":true,"recipient_spendable_again":committed.is_some(),"pending_journal_retained_before_scan":true,"signed_history_scan":true,"unresolved_input_still_locked":committed_change.is_none(),"verified_conflict":committed_change.is_some() && committed.is_none(),"retained_noncheckpointed_operation":retained_operation}),
                    );
                }
                branches.push(json!({"branch":branch["branch"],"tx_id_hex":branch["tx_id_hex"],
                    "independently_committed":committed.is_some(), "height":committed.map(|p|p.height()),
                    "selected_reservation_retained": if manifest["mode"] == "cec" && selected { Some(true) } else { None },
                    "wallet_value":wallet_value}));
            }
            require(included <= 1, "CONFLICT_DOUBLE_COMMIT_SAFETY_VIOLATION")?;
            if manifest["mode"] == "cec" {
                require(included == 0, "CEC_PARTIAL_SETS_MUST_STAY_NONFINAL")?;
            }
            outcomes.push(
                json!({"group":group["group"],"included_branches":included,"branches":branches}),
            );
        }
        rows.push(
            json!({"operator_id":role,"height":height,"state_hash_hex":hex::encode(state),
            "history_files":hashes.len(),"history_bytes":total,"groups":outcomes}),
        );
    }
    let result = json!({"schema":"cec-a5-w09-replay-oracle-v1","state":"PASS",
        "run_id":manifest["run_id"],"manifest_sha256":sha(&manifest_raw),"mode":manifest["mode"],
        "validators":rows,"safety":"AT_MOST_ONE_COMMITTED_BRANCH_PER_GROUP",
        "scope":"after actual native stop: signed replay, selected durable reservation history, exact pending wallet journals and independently scanned owned values; resource evidence remains a separate required join"});
    write_new(
        output,
        &serde_json::to_vec(&result).map_err(|_| "RESULT_JSON")?,
    )?;
    Ok(result)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pending_reselection_requires_exact_insufficient_error() {
        assert!(require_insufficient::<()>(Err(WalletError::Insufficient)).is_ok());
        for result in [
            Ok(()),
            Err(WalletError::NotSynchronized),
            Err(WalletError::History),
            Err(WalletError::UnknownOperation),
        ] {
            assert!(require_insufficient(result).is_err());
        }
    }
    #[test]
    fn exact_pending_refuses_empty_intent_after_actual_journal_restore() {
        let root =
            std::env::temp_dir().join(format!("cec-w09-pending-guard-{}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let fixture = root.join("fixture");
        create_private_directory(&fixture).unwrap();
        let keys = root.join("keyring");
        let original = Wallet::create(
            &root.join("wallet"),
            &keys,
            [1; 32],
            cec_crypto::reference_profile_id(),
        )
        .unwrap();
        let restored = fork_sender(&original, &keys, &fixture).unwrap();
        assert!(exact_pending(&restored, &[0; 32], b"public missing retry guard").is_err());
        assert!(exact_pending(&original, &[0; 32], b"public missing retry guard").is_err());
        drop(restored);
        drop(original);
        fs::remove_dir_all(root).unwrap();
    }
    #[test]
    fn malicious_sender_fork_retains_original_and_exact_encrypted_journal() {
        let root = std::env::temp_dir().join(format!(
            "cec-a5-w09-fork-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        let sender = root.join("wallet");
        let keys = root.join("keyring");
        let fixture = root.join("fixture");
        create_private_directory(&fixture).unwrap();
        let original =
            Wallet::create(&sender, &keys, [1; 32], cec_crypto::reference_profile_id()).unwrap();
        let before = read(&sender.join("wallet.age"), MAX_FORK_JOURNAL).unwrap();
        let fork = fork_sender(&original, &keys, &fixture).unwrap();
        assert_eq!(
            read(&sender.join("wallet.age"), MAX_FORK_JOURNAL).unwrap(),
            before
        );
        assert_eq!(
            read(&fixture.join("fork-wallet/wallet.age"), MAX_FORK_JOURNAL).unwrap(),
            before
        );
        assert!(original.pending_ids().next().is_none());
        assert!(fork.pending_ids().next().is_none());
        // The retained original lock stays held; the fork cannot replace it.
        assert!(Wallet::open(&sender, &keys).is_err());
        assert!(fork_sender(&original, &keys, &fixture).is_err());
        drop(fork);
        drop(original);
        assert!(Wallet::open(&sender, &keys).is_ok());
        fs::remove_dir_all(&root).unwrap();
    }
    #[test]
    fn borrowed_run_lease_requires_original_inode_and_kernel_owner() {
        let root = std::env::temp_dir().join(format!(
            "cec-a5-w09-lease-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        write_new(&root.join("operation.lock"), b"public lease test").unwrap();
        let lock = open_path(&root.join("operation.lock"), false).unwrap();
        let lease = BorrowedLease {
            owner_pid: std::process::id(),
            descriptor: lock.as_raw_fd(),
        };
        assert!(borrowed_lease(&root, &lease).is_err());
        lock.lock().unwrap();
        assert!(borrowed_lease(&root, &lease).is_ok());
        fs::rename(
            root.join("operation.lock"),
            root.join("retained-original.lock"),
        )
        .unwrap();
        write_new(
            &root.join("operation.lock"),
            b"replacement is not authority",
        )
        .unwrap();
        assert!(borrowed_lease(&root, &lease).is_err());
        drop(lock);
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn private_reader_rejects_links_and_unowned_public_output() {
        let root = std::env::temp_dir().join(format!(
            "cec-a5-w09-paths-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        fs::DirBuilder::new().mode(0o700).create(&root).unwrap();
        write_new(&root.join("input"), b"public test input").unwrap();
        std::os::unix::fs::symlink(root.join("input"), root.join("link")).unwrap();
        assert!(read(&root.join("link"), 64).is_err());
        fs::hard_link(root.join("input"), root.join("hardlink")).unwrap();
        assert!(read(&root.join("input"), 64).is_err());
        fs::remove_dir_all(&root).unwrap();
    }
}
