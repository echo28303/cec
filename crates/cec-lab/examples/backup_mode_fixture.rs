//! Finite cold-backup/mode fixture for fresh runs. No network launcher.
//! Prepare uses the genuine encrypted wallet; inspect opens the production
//! writer only after rejecting every incomplete/pending continuity frame.
//! Inspect makes no signing/admission call. RocksDB may update physical open
//! metadata, so invoke outside the stopped byte-inventory/copy interval.
use cec_abci::cli::ProfileFiles;
use cec_core::{Id, wire::Reader};
use cec_store::{ArtifactKind, DurableWriter, WriterConfig};
use cec_wallet::{PaymentRequest, Wallet};
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::{
        fd::AsRawFd,
        unix::fs::{MetadataExt, OpenOptionsExt},
    },
    path::{Component, Path, PathBuf},
};

#[cfg(not(all(target_os = "linux", target_arch = "x86_64")))]
compile_error!("this bounded /proc fixture is only reviewed on Linux x86_64");
// Linux x86_64 open(2) flags; this test already requires Linux /proc, flock and
// waitid. These are operational file flags, not a new dependency/consensus type.
const NO_FOLLOW: i32 = 0o400000;
const NONBLOCK: i32 = 0o4000;
const DIRECTORY: i32 = 0o200000;

type Result<T> = std::result::Result<T, &'static str>;
const MAX_GUARD: usize = 64 * 1024 * 1024;
// Reviewed storage candidate used by fresh Ironwood runs. Historical fixture
// source/binaries remain retained with their original candidate and run state.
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
    sender: Option<String>,
    recipient: Option<String>,
    amount: Option<u64>,
    payment_file: Option<PathBuf>,
    expected_guard_sha256: Option<String>,
    transaction_ids: Vec<String>,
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
fn complete_guard(raw: &[u8]) -> Result<()> {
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
                pending = Some((current, hash));
            }
            2 => {
                let hash = r.fixed::<32>().map_err(|_| "CEC_GUARD_FRAME")?;
                require(pending == Some((current, hash)), "CEC_GUARD_COMMIT")?;
                pending = None;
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
    )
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
fn run() -> Result<(PathBuf, Value)> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    require(args.len() == 2 && args[0] == "--input", "USAGE_INPUT")?;
    let input = PathBuf::from(&args[1]);
    let job: Job = serde_json::from_slice(&read(&input, 65536)?).map_err(|_| "JOB_JSON")?;
    require(
        job.schema == "cec-cold-mode-fixture-v0"
            && matches!(job.action.as_str(), "prepare" | "inspect"),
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
    private_output(&job.output, &local)?;
    let manifest_raw = read(&job.run.join("manifest.json"), 4 * 1024 * 1024)?;
    require(sha(&manifest_raw) == job.manifest_sha256, "MANIFEST_HASH")?;
    let manifest: Value = serde_json::from_slice(&manifest_raw).map_err(|_| "MANIFEST_JSON")?;
    require(
        manifest["run_id"] == job.run_id
            && manifest["canonical_path"] == job.run.to_string_lossy().as_ref()
            && manifest["validators"].as_array().ok_or("VALIDATORS")?.len() == 1
            && manifest["guarded_engine"]["candidate_lock_sha256"] == CANDIDATE,
        "FRESH_GUARDED_ONE_ONLY",
    )?;
    let marker = value(&job.run.join("COLD-BACKUP-MODE-TEST.json"), 65536)?;
    require(
        marker["run_id"] == job.run_id
            && marker["manifest_sha256"] == job.manifest_sha256
            && !job.run.join("LOCAL-APP-TEST.json").exists(),
        "TEST_MARKER",
    )?;
    let operation = open_path(&job.run.join("operation.lock"), false)?;
    operation
        .try_lock()
        .map_err(|_| "OPERATION_ALREADY_OWNED")?;
    let processes = value(&job.run.join("processes.json"), 16 * 1024 * 1024)?;
    stopped(&processes, &job)?;
    let genesis = cec_lab::load_genesis(&job.run).map_err(|_| "VERIFIED_GENESIS")?;
    let crypto = genesis.crypto();
    if job.action == "prepare" {
        require(
            processes["processes"]
                .as_array()
                .ok_or("PROCESS_HISTORY")?
                .is_empty()
                && job.transaction_ids.is_empty()
                && job.expected_guard_sha256.is_none(),
            "PRISTINE_PAYMENT_PREPARE_ONLY",
        )?;
        let state = value(
            &job.run
                .join("validators/v000/comet-home/data/priv_validator_state.json"),
            65536,
        )?;
        require(
            state["height"] == "0" && state["round"] == 0 && state["step"] == 0,
            "PRISTINE_NATIVE_STATE",
        )?;
        let sender = wallet_name(job.sender.as_deref())?;
        let recipient = wallet_name(job.recipient.as_deref())?;
        require(sender != recipient, "DISTINCT_WALLETS")?;
        let payment_file = job.payment_file.as_ref().ok_or("PAYMENT_OUTPUT")?;
        private_output(payment_file, &local)?;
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
            .initialize_genesis(&crypto, genesis.ledger(), genesis.ledger().genesis_hash())
            .map_err(|_| "WALLET_GENESIS")?;
        let payment = wallet
            .prepare_payment(&crypto, &request)
            .map_err(|_| "GENUINE_PAYMENT_PREPARE")?;
        let verified = crypto
            .verify_payment(
                payment.bytes(),
                &genesis.ledger().payment_context(),
                genesis.ledger().accepted_roots(),
            )
            .map_err(|_| "INDEPENDENT_NATIVE_PAYMENT_VERIFICATION")?;
        require(verified.tx_id() == payment.tx_id(), "PAYMENT_ID")?;
        write_new(payment_file, payment.bytes()).map_err(|_| "PAYMENT_PERSIST")?;
        Ok((
            job.output,
            json!({"status":"GENUINE_PAYMENT_PREPARED_AND_VERIFIED", "run_id":job.run_id,"mode":manifest["mode"],
            "config_hash_hex":manifest["config_hash_hex"],"tx_id_hex":hex::encode(payment.tx_id()),
            "payment_sha256":sha(payment.bytes()),"payment_bytes":payment.bytes().len(),
            "wallet_input_lock_and_exact_payment_persisted":true,"native_engine_started":false}),
        ))
    } else {
        require(
            job.sender.is_none()
                && job.recipient.is_none()
                && job.amount.is_none()
                && job.payment_file.is_none()
                && job.transaction_ids.len() == 2,
            "INSPECT_JOB",
        )?;
        let guard_path = job.run.join("validators/v000/identity/cec-continuity.bin");
        let before = read(&guard_path, MAX_GUARD)?;
        require(
            Some(sha(&before).as_str()) == job.expected_guard_sha256.as_deref(),
            "CEC_GUARD_PIN",
        )?;
        complete_guard(&before)?;
        let profile = ProfileFiles::load(&job.run.join("profile")).map_err(|_| "PROFILE")?;
        let writer = DurableWriter::open(
            WriterConfig {
                database: job.run.join("validators/v000/cec-data"),
                identity: job.run.join("validators/v000/identity"),
            },
            genesis.ledger().clone(),
            profile.artifacts(),
        )
        .map_err(|_| "STOPPED_VERIFIED_STORE_OPEN")?;
        let status = writer.status().map_err(|_| "STORE_STATUS")?;
        let ledger = writer.snapshot().map_err(|_| "STORE_LEDGER")?;
        let mut artifacts = Vec::new();
        for tx in &job.transaction_ids {
            let mut kinds = serde_json::Map::new();
            for (name, kind) in [
                ("payment", ArtifactKind::Payment),
                ("reserve_vote", ArtifactKind::ReserveVote),
                ("publish_vote", ArtifactKind::PublishVote),
                ("rc", ArtifactKind::ReservationCertificate),
                ("receipt", ArtifactKind::Receipt),
            ] {
                let rows = writer
                    .artifacts(kind, id(tx)?, 64)
                    .map_err(|_| "STORE_ARTIFACT")?;
                kinds.insert(
                    name.into(),
                    json!(rows.iter().map(|row| sha(row)).collect::<Vec<_>>()),
                );
            }
            artifacts.push(json!({"tx_id_hex":tx,"artifacts":kinds,
                "checkpointed":writer.artifact("checkpoint_tx",&id(tx)?).map_err(|_| "CHECKPOINT_ARTIFACT")?.is_some()}));
        }
        let outbox = writer.pending_votes().map_err(|_| "STORE_OUTBOX")?;
        let outbox = outbox.iter().map(|vote|json!({"id":vote.id,"delivered":vote.delivered,"vote_sha256":sha(&vote.vote.encode())})).collect::<Vec<_>>();
        drop(writer);
        require(
            read(&guard_path, MAX_GUARD)? == before,
            "INSPECTION_CHANGED_CONTINUITY",
        )?;
        Ok((
            job.output,
            json!({"status":"STOPPED_STORE_FULL_REPLAY_VALIDATED_WITHOUT_SIGNING", "run_id":job.run_id,
            "reserve_count":status.reserve_count,"reserve_budget":status.reserve_budget,"signing_halted":status.signing_halted,
            "durable_sequence":status.durable_sequence,"height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
            "root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"history_hex":hex::encode(ledger.history()),
            "collected_fees_atomic":ledger.collected_fees().to_string(),"spent_count":ledger.spends().len(),"artifacts":artifacts,"pending_votes":outbox,
            "continuity_unchanged":true,"physical_database_open_metadata_may_change":true}),
        ))
    }
}
fn main() {
    match run() {
        Ok((output, result)) => {
            if let Ok(bytes) = serde_json::to_vec_pretty(&result)
                && write_new(&output, &bytes).is_ok()
            {
                println!("COLD_MODE_FIXTURE_PASS");
                return;
            }
            eprintln!("COLD_MODE_FIXTURE_OUTPUT_FAILURE");
        }
        Err(code) => eprintln!("COLD_MODE_FIXTURE_FAILURE: {code}"),
    }
    std::process::exit(1);
}
