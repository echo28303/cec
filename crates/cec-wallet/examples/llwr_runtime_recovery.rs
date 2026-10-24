//! Inactive B1 M6/T15 service: genuine RuntimeEnvironment/RuntimeHandle actors.
//! The controller supplies only fault/restart barriers. This service NEVER calls
//! Recover, submits a Seal/Resolve, chooses a child, or asserts replay authority.
//! The opted-in production scheduler discovers and constructs its own child.
//! All rich evidence and command/transaction/address association stay private.
#[path = "llwr_fixture_support/trust_inputs.rs"]
mod trust_inputs;
use cec_wallet::{
    runtime_client::{QueryBudget, RetainedCommand, RuntimeClient},
    runtime_daemon::{RuntimeEnvironment, RuntimeHandle, RuntimeOpenOptions},
    runtime_ipc::{
        CommandProgress, HistoryEntry, HistoryKind, RecoveryScope, ResponseStatus, RuntimePolicy,
        TypedRuntimeCommand,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    ffi::CString,
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

const SCHEMA: &str = "cec-llwr-runtime-recovery-plan-v1";
const MAX_FILE: usize = 256 * 1024;
const POLL_MS: u64 = 500;

#[derive(Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    result.map_err(|_| Failure(code))
}
fn need(value: bool, code: &'static str) -> Result<()> {
    if value { Ok(()) } else { Err(Failure(code)) }
}
fn id(value: &str, digits: usize) -> bool {
    value.len() == digits
        && value
            .bytes()
            .all(|x| x.is_ascii_digit() || (b'a'..=b'f').contains(&x))
}
fn hash(raw: &[u8]) -> String {
    hex::encode(Sha256::digest(raw))
}
fn private(path: &Path, directory: bool) -> Result<()> {
    let info = checked(fs::symlink_metadata(path), "PRIVATE_PATH_IO")?;
    need(
        !info.file_type().is_symlink()
            && info.uid() == unsafe { libc::geteuid() }
            && info.mode() & 0o077 == 0
            && if directory {
                info.is_dir()
            } else {
                info.is_file()
            },
        "PRIVATE_PATH_REQUIRED",
    )
}
fn canonical(path: &Path) -> Result<()> {
    need(
        path.is_absolute()
            && path
                .components()
                .all(|part| matches!(part, Component::RootDir | Component::Normal(_))),
        "CANONICAL_PATH_REQUIRED",
    )?;
    let mut current = PathBuf::new();
    for part in path.components() {
        current.push(part);
        let info = checked(fs::symlink_metadata(&current), "CANONICAL_PATH_IO")?;
        need(!info.file_type().is_symlink(), "SYMLINK_REFUSED")?;
    }
    Ok(())
}
fn read(path: &Path, maximum: usize) -> Result<Vec<u8>> {
    canonical(path)?;
    private(path, false)?;
    let file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
            .open(path),
        "FILE_IO",
    )?;
    let info = checked(file.metadata(), "FILE_IO")?;
    need(
        info.is_file() && info.len() <= maximum as u64,
        "FINITE_REGULAR_FILE_REQUIRED",
    )?;
    let mut raw = Vec::new();
    checked(
        file.take(maximum as u64 + 1).read_to_end(&mut raw),
        "FILE_IO",
    )?;
    need(raw.len() <= maximum, "FILE_BOUND")?;
    Ok(raw)
}
fn public_hash(path: &Path) -> Result<String> {
    canonical(path)?;
    let file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
            .open(path),
        "TRUST_INPUT_IO",
    )?;
    let info = checked(file.metadata(), "TRUST_INPUT_IO")?;
    need(
        info.is_file() && info.len() <= 1024 * 1024 * 1024,
        "TRUST_INPUT_BOUND",
    )?;
    let mut digest = Sha256::new();
    let mut stream = file;
    let mut buffer = [0; 65536];
    loop {
        let count = checked(stream.read(&mut buffer), "TRUST_INPUT_IO")?;
        if count == 0 {
            break;
        }
        digest.update(&buffer[..count]);
    }
    Ok(hex::encode(digest.finalize()))
}
fn make_dir(path: &Path) -> Result<()> {
    canonical(path.parent().ok_or(Failure("DIRECTORY_PARENT"))?)?;
    checked(
        fs::DirBuilder::new().mode(0o700).create(path),
        "NEW_DIRECTORY_REQUIRED",
    )
}
fn write_new(path: &Path, value: &Value) -> Result<()> {
    let parent = path.parent().ok_or(Failure("OUTPUT_PARENT"))?;
    private(parent, true)?;
    let name = path
        .file_name()
        .ok_or(Failure("OUTPUT_NAME"))?
        .to_str()
        .ok_or(Failure("OUTPUT_NAME"))?;
    let temporary = parent.join(format!(".{name}.{}.publishing", std::process::id()));
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW | libc::O_CLOEXEC)
            .open(&temporary),
        "EVIDENCE_IO",
    )?;
    let owned = checked(file.metadata(), "EVIDENCE_IO")?;
    let result = (|| {
        checked(serde_json::to_writer(&mut file, value), "EVIDENCE_ENCODING")?;
        checked(file.write_all(b"\n"), "EVIDENCE_IO")?;
        checked(file.sync_all(), "EVIDENCE_IO")?;
        use std::os::unix::ffi::OsStrExt;
        let from = checked(
            CString::new(temporary.as_os_str().as_bytes()),
            "OUTPUT_NAME",
        )?;
        let to = checked(CString::new(path.as_os_str().as_bytes()), "OUTPUT_NAME")?;
        // Linux atomic, exclusive publication: readers see no final file until
        // the complete private bytes have reached durable storage.
        need(
            unsafe {
                libc::renameat2(
                    libc::AT_FDCWD,
                    from.as_ptr(),
                    libc::AT_FDCWD,
                    to.as_ptr(),
                    libc::RENAME_NOREPLACE,
                )
            } == 0,
            "EVIDENCE_PUBLICATION",
        )?;
        checked(
            File::open(parent).and_then(|directory| directory.sync_all()),
            "EVIDENCE_IO",
        )
    })();
    if let Ok(current) = fs::symlink_metadata(&temporary) {
        if current.dev() == owned.dev() && current.ino() == owned.ino() {
            let _ = fs::remove_file(&temporary);
            let _ = File::open(parent).and_then(|directory| directory.sync_all());
        }
    }
    result
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct EpochConfig {
    sender: PathBuf,
    sender_sha256: String,
    recipient: PathBuf,
    recipient_sha256: String,
    api_index: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    prospective_plan_sha256: String,
    output_directory: PathBuf,
    ipc_directory: PathBuf,
    original_sender_config: PathBuf,
    original_recipient_config: PathBuf,
    epochs: Vec<EpochConfig>,
    original_command_id: String,
    receive_command_id: String,
    successor_command_id: String,
    original_amount: u64,
    successor_amount: u64,
    phase_deadline_seconds: u64,
    policy_version: u32,
    max_candidates_per_root: u32,
    max_fee_per_root: u64,
    aggregate_fee_limit: u64,
    max_active_roots: u16,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Barrier {
    schema: String,
    prospective_plan_sha256: String,
    action: String,
}
#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Original {
    schema: String,
    original_command_id: String,
    receive_command_id: String,
    original_tx_id_hex: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Child {
    schema: String,
    original_tx_id_hex: String,
    child_tx_id_hex: String,
    scheduler: String,
}

fn shape(plan: &Plan) -> Result<()> {
    need(
        plan.schema == SCHEMA
            && id(&plan.run_id, 32)
            && id(&plan.run_manifest_sha256, 64)
            && id(&plan.prospective_plan_sha256, 64)
            && plan.epochs.len() == 2
            && plan.epochs[0].api_index == 1
            && plan.epochs[1].api_index == 2,
        "EXACT_N4_PLAN_REQUIRED",
    )?;
    need(
        [
            &plan.original_command_id,
            &plan.receive_command_id,
            &plan.successor_command_id,
        ]
        .iter()
        .all(|value| id(value, 32))
            && plan.original_command_id != plan.receive_command_id
            && plan.original_command_id != plan.successor_command_id
            && plan.receive_command_id != plan.successor_command_id,
        "DURABLE_DISTINCT_IDS_REQUIRED",
    )?;
    need(
        plan.original_amount == 100
            && plan.successor_amount == 99
            && plan.phase_deadline_seconds == 1800
            && plan.policy_version == 1
            && plan.max_candidates_per_root == 1
            && plan.max_fee_per_root == 1
            && plan.aggregate_fee_limit == 1
            && plan.max_active_roots == 1,
        "EXACT_RECOVERY_POPULATION_AND_AUTHORITY_REQUIRED",
    )?;
    for path in [
        &plan.run_directory,
        &plan.output_directory,
        &plan.ipc_directory,
    ] {
        canonical(path)?;
        private(path, true)?;
    }
    need(
        plan.output_directory
            .starts_with(plan.run_directory.join("evidence"))
            && plan.ipc_directory.as_os_str().len() <= 56,
        "PRIVATE_RUN_EVIDENCE_AND_SHORT_IPC_REQUIRED",
    )
}
fn config(
    plan: &Plan,
    manifest: &Value,
    original: &Path,
    derived: &Path,
    expected: &str,
    api_index: u16,
) -> Result<()> {
    need(
        original.starts_with(plan.run_directory.join("wallet-configs"))
            && derived.starts_with(&plan.output_directory),
        "DERIVED_CONFIG_SCOPE",
    )?;
    let raw = Zeroizing::new(read(original, 65536)?);
    let relative = checked(original.strip_prefix(&plan.run_directory), "CONFIG_SCOPE")?
        .to_str()
        .ok_or(Failure("CONFIG_SCOPE"))?;
    need(
        manifest["immutable_files_sha256"][relative].as_str() == Some(hash(&raw).as_str()),
        "ORIGINAL_CONFIG_PIN",
    )?;
    let mut original: Value = checked(serde_json::from_slice(&raw), "CONFIG_ENCODING")?;
    let derived_raw = Zeroizing::new(read(derived, 65536)?);
    need(
        id(expected, 64) && hash(&derived_raw) == expected,
        "DERIVED_CONFIG_PIN",
    )?;
    let derived: Value = checked(serde_json::from_slice(&derived_raw), "CONFIG_ENCODING")?;
    let api = manifest["validators"][usize::from(api_index)]["api_address"]
        .as_str()
        .ok_or(Failure("ROSTER_API"))?;
    original["api_address"] = json!(api);
    need(
        original == derived && derived["proof_threads"].as_u64().unwrap_or(2) == 2,
        "ONLY_MATCHED_API_ENDPOINT_MAY_DIFFER",
    )?;
    for field in ["wallet_dir", "keyring_dir"] {
        let path = PathBuf::from(
            derived[field]
                .as_str()
                .ok_or(Failure("PRIVATE_STATE_PATH"))?,
        );
        need(
            path.starts_with(&plan.run_directory),
            "ORIGINAL_STATE_REQUIRED",
        )?;
        canonical(&path)?;
        private(&path, true)?;
    }
    for field in [
        "engine_genesis_file",
        "native_observer",
        "crypto_profile",
        "crypto_lock",
        "verification_key",
        "cargo_lock",
    ] {
        let path = PathBuf::from(derived[field].as_str().ok_or(Failure("TRUST_INPUT_PATH"))?);
        need(
            path.starts_with(&plan.run_directory),
            "PINNED_RUN_INPUT_REQUIRED",
        )?;
        checked(
            trust_inputs::verify(
                manifest,
                &plan.run_directory,
                field,
                &path,
                &public_hash(&path)?,
            ),
            "TRUST_INPUT_CHANGED",
        )?;
    }
    Ok(())
}

struct Journal {
    file: File,
    origin: Instant,
    events: u32,
    epoch: u16,
}
impl Journal {
    fn new(directory: &Path, epoch: u16) -> Result<Self> {
        let file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(directory.join(format!("epoch-{epoch}-journal.jsonl"))),
            "JOURNAL_ALREADY_STARTED",
        )?;
        Ok(Self {
            file,
            origin: Instant::now(),
            events: 0,
            epoch,
        })
    }
    fn event(&mut self, phase: &'static str, data: Value) -> Result<()> {
        need(self.events < 8192, "FINITE_JOURNAL_EVENT_BOUND")?;
        let event = json!({"schema":"cec-llwr-runtime-recovery-event-v1","epoch":self.epoch,
            "clock":"single-process-Instant-origin-nanoseconds","offset_ns":u64::try_from(self.origin.elapsed().as_nanos()).ok(),
            "phase":phase,"data":data});
        let raw = checked(serde_json::to_vec(&event), "JOURNAL_ENCODING")?;
        need(raw.len() <= MAX_FILE, "FINITE_JOURNAL_FRAME_BOUND")?;
        checked(self.file.write_all(&raw), "JOURNAL_IO")?;
        checked(self.file.write_all(b"\n"), "JOURNAL_IO")?;
        checked(self.file.sync_all(), "JOURNAL_IO")?;
        self.events += 1;
        Ok(())
    }
}
fn barrier(plan: &Plan, name: &str, action: &str) -> Result<bool> {
    let path = plan.output_directory.join(name);
    match fs::symlink_metadata(&path) {
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(false),
        Err(_) => Err(Failure("FAULT_BARRIER_IO")),
        Ok(_) => {
            let value: Barrier = checked(
                serde_json::from_slice(&read(&path, 4096)?),
                "FAULT_BARRIER_ENCODING",
            )?;
            need(
                value.schema == "cec-llwr-runtime-recovery-barrier-v1"
                    && value.prospective_plan_sha256 == plan.prospective_plan_sha256
                    && value.action == action,
                "FAULT_BARRIER_BINDING",
            )?;
            Ok(true)
        }
    }
}
fn timely(
    deadline: Instant,
    log: &mut Journal,
    operation: &'static str,
    data: Value,
) -> Result<()> {
    if Instant::now() < deadline {
        return Ok(());
    }
    log.event(
        "post_cutoff_data_unknown_late",
        json!({"operation":operation,
        "timely":false,"monetary_outcome":"QUERY_ORIGINAL_AFTER_CUTOFF","data":data}),
    )?;
    Err(Failure("POST_CUTOFF_OBSERVATION_UNKNOWN_LATE"))
}
fn query_progress(
    client: &RuntimeClient,
    command: &str,
    deadline: Instant,
    log: &mut Journal,
) -> Result<(String, CommandProgress)> {
    while Instant::now() < deadline {
        let queried = client.command_status(command);
        timely(
            deadline,
            log,
            "command_progress",
            match &queried {
                Ok(response) => {
                    json!({"status":response.status,"transaction_id_hex":response.transaction_id_hex,
                "command_progress":response.command_progress})
                }
                Err(_) => json!({"response_available":false}),
            },
        )?;
        match queried {
            Ok(response) if matches!(response.status, ResponseStatus::Observed) => {
                if let (Some(tx), Some(progress)) =
                    (response.transaction_id_hex, response.command_progress)
                {
                    need(id(&tx, 64), "ACTUAL_PAYMENT_ID_REQUIRED")?;
                    return Ok((tx, progress));
                }
            }
            Ok(response) if matches!(response.status, ResponseStatus::Refused) => {
                return Err(Failure("COMMAND_REFUSED"));
            }
            _ => {}
        }
        thread::sleep(Duration::from_millis(POLL_MS));
    }
    Err(Failure("ORIGINAL_QUERY_DEADLINE_UNKNOWN"))
}
fn policy(
    client: &RuntimeClient,
    plan: &Plan,
    original: &str,
    log: &mut Journal,
    deadline: Instant,
) -> Result<()> {
    let expected = RuntimePolicy {
        version: plan.policy_version,
        enabled: true,
        max_candidates_per_root: plan.max_candidates_per_root,
        max_fee_per_root: plan.max_fee_per_root,
        aggregate_fee_limit: plan.aggregate_fee_limit,
        max_active_roots: plan.max_active_roots,
        scope: Some(RecoveryScope::SelectedOriginals(vec![original.into()])),
    };
    while Instant::now() < deadline {
        let retained = checked(client.policy(expected.clone()), "DURABLE_POLICY_REQUEST")?;
        let response = checked(
            client.deliver_once(&retained),
            "DURABLE_POLICY_DELIVERY_UNKNOWN",
        )?;
        timely(
            deadline,
            log,
            "policy_response",
            json!({"status":response.status}),
        )?;
        log.event("explicit_durable_recovery_opt_in", json!({"status":response.status,"version":plan.policy_version,
            "max_candidates_per_root":plan.max_candidates_per_root,"aggregate_fee_limit":plan.aggregate_fee_limit}))?;
        match response.status {
            ResponseStatus::Accepted => return Ok(()),
            ResponseStatus::Deferred => thread::sleep(Duration::from_millis(POLL_MS)),
            _ => return Err(Failure("POLICY_OPT_IN_UNKNOWN_OR_REFUSED")),
        }
    }
    Err(Failure("POLICY_OPT_IN_DEADLINE"))
}
fn lineage_error_class(error: cec_wallet::runtime_client::ClientError) -> Option<&'static str> {
    use cec_wallet::runtime_client::ClientError;
    match error {
        ClientError::Deferred => None,
        ClientError::PrivatePath => Some("LINEAGE_HISTORY_PRIVATE_PATH"),
        ClientError::PrivateFile => Some("LINEAGE_HISTORY_PRIVATE_FILE"),
        ClientError::Io => Some("LINEAGE_HISTORY_IO"),
        ClientError::Invalid => Some("LINEAGE_HISTORY_INVALID_DATA"),
        ClientError::Context => Some("LINEAGE_HISTORY_CONTEXT_MISMATCH"),
        ClientError::Entropy => Some("LINEAGE_HISTORY_ENTROPY"),
        ClientError::Busy => Some("LINEAGE_HISTORY_BUSY"),
        ClientError::AlreadyAttempted => Some("LINEAGE_HISTORY_ALREADY_ATTEMPTED"),
        ClientError::UnknownQueryOriginal => Some("LINEAGE_HISTORY_UNKNOWN_QUERY_ORIGINAL"),
        ClientError::RuntimeRefused => Some("LINEAGE_HISTORY_RUNTIME_REFUSED"),
        ClientError::NotPrepared => Some("LINEAGE_HISTORY_NOT_PREPARED"),
        ClientError::PublicLimit => Some("LINEAGE_HISTORY_PUBLIC_STORAGE_LIMIT"),
        ClientError::PublicBudget => Some("LINEAGE_HISTORY_PUBLIC_STORAGE_AUTHORITY"),
    }
}
fn child(client: &RuntimeClient, original: &str) -> Result<Option<String>> {
    let mut cursor = None;
    let mut children = BTreeSet::new();
    let mut pages = 0;
    loop {
        let page = match client.history_page(HistoryKind::Operations, cursor, 32) {
            Ok(page) => page,
            Err(error) => {
                return match lineage_error_class(error) {
                    None => Ok(None),
                    Some(code) => Err(Failure(code)),
                };
            }
        };
        for row in page.items {
            if let HistoryEntry::Operation {
                tx_id_hex,
                original_tx_id_hex: Some(parent),
                ..
            } = row
            {
                if parent == original {
                    children.insert(tx_id_hex);
                }
            }
        }
        pages += 1;
        need(
            pages <= 2 && children.len() <= 1,
            "EXACT_EPISODE_CHILD_POPULATION",
        )?;
        cursor = page.next_cursor;
        if cursor.is_none() {
            break;
        }
    }
    Ok(children.into_iter().next())
}
fn response_accepted(status: ResponseStatus) -> bool {
    matches!(
        status,
        ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown
    )
}
fn successor_send_included(
    status: ResponseStatus,
    progress: Option<CommandProgress>,
) -> Result<bool> {
    need(
        !matches!(status, ResponseStatus::Refused | ResponseStatus::Stopped),
        "SUCCESSOR_COMMAND_REFUSED",
    )?;
    // Outgoing inclusion is a send-side milestone. The destination's genuine
    // owned-output witness query below still establishes recipient spendability.
    Ok(matches!(status, ResponseStatus::Observed)
        && matches!(
            progress,
            Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
        ))
}
fn deliver_stable(
    client: &RuntimeClient,
    command: TypedRuntimeCommand,
    deadline: Instant,
    log: &mut Journal,
) -> Result<(RetainedCommand, ResponseStatus)> {
    while Instant::now() < deadline {
        // Deferred is explicit no-admission backpressure. Reuse the SAME exact
        // command ID/payload; an Unknown response is queried, never replaced.
        let retained = checked(client.retain(command.clone()), "ORIGINAL_ID_RETAIN")?;
        let reply = checked(client.deliver_once(&retained), "ORIGINAL_DELIVERY_UNKNOWN")?;
        timely(
            deadline,
            log,
            "command_delivery",
            json!({"status":reply.status}),
        )?;
        if response_accepted(reply.status) {
            return Ok((retained, reply.status));
        }
        if matches!(reply.status, ResponseStatus::Deferred) {
            thread::sleep(Duration::from_millis(POLL_MS));
        } else {
            return Err(Failure("ORIGINAL_COMMAND_REFUSED"));
        }
    }
    Err(Failure("EXACT_COMMAND_ADMISSION_DEADLINE"))
}

fn service(plan_path: &Path, epoch: u16) -> Result<()> {
    need(epoch <= 1, "EXACT_TWO_RUNTIME_BOOTS")?;
    let raw = Zeroizing::new(read(plan_path, MAX_FILE)?);
    let plan: Plan = checked(serde_json::from_slice(&raw), "PLAN_ENCODING")?;
    shape(&plan)?;
    let manifest_raw = read(&plan.run_directory.join("manifest.json"), 4 * 1024 * 1024)?;
    need(
        hash(&manifest_raw) == plan.run_manifest_sha256,
        "MANIFEST_CHANGED",
    )?;
    let manifest: Value = checked(serde_json::from_slice(&manifest_raw), "MANIFEST_ENCODING")?;
    need(
        manifest["run_id"] == plan.run_id
            && manifest["mode"] == "cec"
            && manifest["validators"]
                .as_array()
                .is_some_and(|v| v.len() == 4)
            && manifest["resources"]["checkpoint_interval_ms"] == 15000,
        "REAL_N4_CONTEXT_AND_TIMERS_REQUIRED",
    )?;
    let configuration = &plan.epochs[usize::from(epoch)];
    config(
        &plan,
        &manifest,
        &plan.original_sender_config,
        &configuration.sender,
        &configuration.sender_sha256,
        configuration.api_index,
    )?;
    config(
        &plan,
        &manifest,
        &plan.original_recipient_config,
        &configuration.recipient,
        &configuration.recipient_sha256,
        configuration.api_index,
    )?;
    let epoch_directory = plan.ipc_directory.join(format!("e{epoch}"));
    make_dir(&epoch_directory)?;
    let sender_directory = epoch_directory.join("s");
    make_dir(&sender_directory)?;
    let recipient_directory = epoch_directory.join("r");
    make_dir(&recipient_directory)?;
    let sender_state = sender_directory.join("c");
    make_dir(&sender_state)?;
    let recipient_state = recipient_directory.join("c");
    make_dir(&recipient_state)?;
    let mut log = Journal::new(&plan.output_directory, epoch)?;
    let deadline = Instant::now() + Duration::from_secs(plan.phase_deadline_seconds);
    let environment = checked(
        RuntimeEnvironment::load_until(&configuration.sender, deadline),
        "REAL_GENESIS_BOOTSTRAP_FAILED",
    )?;
    let options = RuntimeOpenOptions::default();
    let sender_handle = checked(
        environment.start_until(
            &configuration.sender,
            &sender_directory.join("s"),
            options,
            deadline,
        ),
        "SENDER_RUNTIME_ADMISSION_FAILED",
    )?;
    let recipient_handle = checked(
        environment.start_until(
            &configuration.recipient,
            &recipient_directory.join("s"),
            options,
            deadline,
        ),
        "RECIPIENT_RUNTIME_ADMISSION_FAILED",
    )?;
    let sender = checked(
        RuntimeClient::open(&sender_directory.join("s"), &sender_state),
        "SENDER_CLIENT_CONTEXT",
    )?;
    let recipient = checked(
        RuntimeClient::open(&recipient_directory.join("s"), &recipient_state),
        "RECIPIENT_CLIENT_CONTEXT",
    )?;
    write_new(
        &plan
            .output_directory
            .join(format!("runtime-ready-{epoch}.json")),
        &json!({"schema":"cec-llwr-runtime-recovery-ready-v1",
        "epoch":epoch,"prospective_plan_sha256":plan.prospective_plan_sha256,"driver_plan_sha256":hash(&raw),
        "run_manifest_sha256":plan.run_manifest_sha256,"runtime_actors":2,"original_state_retained":true}),
    )?;
    let original = if epoch == 0 {
        while !barrier(&plan, "arm.json", "nonquorate_fault_applied")? {
            need(Instant::now() < deadline, "FAULT_ARM_DEADLINE")?;
            thread::sleep(Duration::from_millis(POLL_MS));
        }
        let (receive, _) = deliver_stable(
            &recipient,
            TypedRuntimeCommand::Receive {
                command_id: plan.receive_command_id.clone(),
            },
            deadline,
            &mut log,
        )?;
        let address = loop {
            need(Instant::now() < deadline, "RECEIVE_QUERY_DEADLINE")?;
            let observed = recipient.receive_address(&receive);
            timely(
                deadline,
                &mut log,
                "receive_address",
                json!({"address_returned":observed.is_ok()}),
            )?;
            match observed {
                Ok(address) => break Zeroizing::new(address),
                Err(
                    cec_wallet::runtime_client::ClientError::Deferred
                    | cec_wallet::runtime_client::ClientError::UnknownQueryOriginal,
                ) => thread::sleep(Duration::from_millis(POLL_MS)),
                Err(_) => return Err(Failure("RECEIVE_ORIGINAL_QUERY_REFUSED")),
            }
        };
        let (prepared, _) = deliver_stable(
            &sender,
            TypedRuntimeCommand::Prepare {
                command_id: plan.original_command_id.clone(),
                address: address.to_string(),
                amount: plan.original_amount,
            },
            deadline,
            &mut log,
        )?;
        let prepared_result = sender.wait_prepared(
            &prepared,
            QueryBudget {
                timeout: deadline.saturating_duration_since(Instant::now()),
                interval: Duration::from_millis(POLL_MS),
                max_queries: 4096,
            },
        );
        timely(
            deadline,
            &mut log,
            "prepared_proof",
            json!({"response_available":prepared_result.is_ok()}),
        )?;
        checked(prepared_result, "REAL_HELD_PROOF_DEADLINE_UNKNOWN")?;
        let (tx, progress) =
            query_progress(&sender, &plan.original_command_id, deadline, &mut log)?;
        need(
            progress == CommandProgress::ProvedHeld,
            "ORIGINAL_MUST_REMAIN_UNRELEASED",
        )?;
        let original = Original {
            schema: "cec-llwr-runtime-recovery-original-v1".into(),
            original_command_id: plan.original_command_id.clone(),
            receive_command_id: plan.receive_command_id.clone(),
            original_tx_id_hex: tx,
        };
        write_new(
            &plan.output_directory.join("original-held.json"),
            &checked(serde_json::to_value(&original), "EVIDENCE_ENCODING")?,
        )?;
        policy(
            &sender,
            &plan,
            &original.original_tx_id_hex,
            &mut log,
            deadline,
        )?;
        original
    } else {
        let original: Original = checked(
            serde_json::from_slice(&read(
                &plan.output_directory.join("original-held.json"),
                4096,
            )?),
            "RETAINED_ORIGINAL_ENCODING",
        )?;
        need(
            original.schema == "cec-llwr-runtime-recovery-original-v1"
                && original.original_command_id == plan.original_command_id
                && original.receive_command_id == plan.receive_command_id
                && id(&original.original_tx_id_hex, 64),
            "EXACT_RETAINED_ORIGINAL_ID_REQUIRED",
        )?;
        let (tx, _) = query_progress(&sender, &plan.original_command_id, deadline, &mut log)?;
        need(
            tx == original.original_tx_id_hex,
            "RESTART_CHANGED_ORIGINAL_PAYMENT_ID",
        )?;
        let status = checked(sender.status_details(), "REAL_RESTART_STATUS_REQUIRED")?;
        timely(
            deadline,
            &mut log,
            "restart_status",
            json!({"status":status}),
        )?;
        need(
            status.policy_enabled,
            "OPT_IN_POLICY_MUST_SURVIVE_ACTUAL_PROCESS_DEATH",
        )?;
        log.event(
            "original_id_and_durable_policy_reopened",
            json!({"original_tx_id_hex":tx,"generation":status.generation}),
        )?;
        original
    };
    let mut observed_child = if epoch == 1 {
        let prior: Child = checked(
            serde_json::from_slice(&read(
                &plan.output_directory.join("automatic-child.json"),
                4096,
            )?),
            "RETAINED_CHILD_ENCODING",
        )?;
        need(
            prior.schema == "cec-llwr-runtime-recovery-child-v1"
                && prior.original_tx_id_hex == original.original_tx_id_hex
                && id(&prior.child_tx_id_hex, 64)
                && prior.scheduler == "actual_production_automatic",
            "EXACT_PREDEATH_AUTOMATIC_CHILD_REQUIRED",
        )?;
        Some(prior.child_tx_id_hex)
    } else {
        None
    };
    let mut original_child_witness = false;
    let mut successor = None;
    let mut report_tick = Instant::now();
    while Instant::now() < deadline {
        let lineage = child(&sender, &original.original_tx_id_hex)?;
        timely(
            deadline,
            &mut log,
            "indexed_lineage",
            json!({"child_tx_id_hex":lineage}),
        )?;
        if let Some(actual) = lineage {
            if let Some(prior) = observed_child.as_ref() {
                need(prior == &actual, "AUTOMATIC_CHILD_ID_CHANGED")?;
            }
            if observed_child.is_none() {
                log.event("automatic_child_observed_from_actual_indexed_lineage", json!({"original_tx_id_hex":original.original_tx_id_hex,"child_tx_id_hex":actual}))?;
                if epoch == 0 {
                    write_new(
                        &plan.output_directory.join("automatic-child.json"),
                        &json!({"schema":"cec-llwr-runtime-recovery-child-v1",
                    "original_tx_id_hex":original.original_tx_id_hex,"child_tx_id_hex":actual,"scheduler":"actual_production_automatic"}),
                    )?;
                }
                observed_child = Some(actual);
            }
        }
        if let Some(tx) = observed_child.as_deref() {
            let observation = sender.received_spendability(tx);
            timely(
                deadline,
                &mut log,
                "recovery_received_spendability",
                match &observation {
                    Ok(value) => json!({"child_tx_id_hex":tx,"observation":value}),
                    Err(_) => json!({"response_available":false}),
                },
            )?;
            if let Ok(observed) = observation {
                if observed.spendable() && !original_child_witness {
                    original_child_witness = true;
                    log.event(
                        "genuine_recovery_output_witness_verified",
                        json!({"child_tx_id_hex":tx,"observation":observed}),
                    )?;
                }
            }
        }
        if epoch == 1
            && original_child_witness
            && successor.is_none()
            && barrier(
                &plan,
                "successor.json",
                "native_driver_loss_and_runtime_restart_observed",
            )?
        {
            let received = recipient.command_status(&plan.receive_command_id);
            timely(
                deadline,
                &mut log,
                "retained_receive",
                json!({"response_available":received.is_ok()}),
            )?;
            let address = checked(received, "RETAINED_RECEIVE_QUERY_UNKNOWN")?
                .receive_address
                .ok_or(Failure("RETAINED_RECEIVE_ADDRESS_UNAVAILABLE"))?;
            let (retained, status) = deliver_stable(
                &sender,
                TypedRuntimeCommand::Send {
                    command_id: plan.successor_command_id.clone(),
                    address,
                    amount: plan.successor_amount,
                },
                deadline,
                &mut log,
            )?;
            log.event(
                "genuine_successor_original_id_delivered",
                json!({"status":status}),
            )?;
            successor = Some(retained);
        }
        if successor.is_some() {
            let reply = checked(
                sender.command_status(&plan.successor_command_id),
                "SUCCESSOR_QUERY_UNKNOWN",
            )?;
            timely(
                deadline,
                &mut log,
                "successor_command_progress",
                json!({"status":reply.status,
                "transaction_id_hex":reply.transaction_id_hex,"command_progress":reply.command_progress}),
            )?;
            log.event(
                "successor_command_progress",
                json!({"status":reply.status,
                "transaction_id_hex":reply.transaction_id_hex,"command_progress":reply.command_progress}),
            )?;
            let sender_complete = successor_send_included(reply.status, reply.command_progress)?;
            if let Some(tx) = reply.transaction_id_hex {
                if sender_complete {
                    let observation = recipient.received_spendability(&tx);
                    timely(
                        deadline,
                        &mut log,
                        "successor_received_spendability",
                        match &observation {
                            Ok(value) => json!({"successor_tx_id_hex":tx,"observation":value}),
                            Err(_) => json!({"response_available":false}),
                        },
                    )?;
                    if let Ok(observed) = observation {
                        if observed.spendable() {
                            log.event(
                                "genuine_successor_recipient_spendability",
                                json!({"successor_tx_id_hex":tx,"observation":observed}),
                            )?;
                            write_new(
                                &plan.output_directory.join("wallet-complete.json"),
                                &json!({"schema":"cec-llwr-runtime-recovery-wallet-result-v1",
                                "status":"WALLET_OBSERVED_PENDING_INDEPENDENT_SIGNED_CENSUS","original_tx_id_hex":original.original_tx_id_hex,
                                "child_tx_id_hex":observed_child,"successor_tx_id_hex":tx,"automatic_candidates":1,
                                "successor_payments":1,"timely_wallet_observed":true,"native_authority":"NOT_PROVIDED_BY_THIS_DRIVER"}),
                            )?;
                            shutdown(sender_handle, recipient_handle, &mut log)?;
                            return Ok(());
                        }
                    }
                }
            }
        }
        if report_tick.elapsed() >= Duration::from_secs(2) {
            for (name, handle) in [("sender", &sender_handle), ("recipient", &recipient_handle)] {
                log.event(
                    "actual_backend_work_snapshot",
                    json!({"wallet":name,"report":handle.report_snapshot()}),
                )?;
            }
            report_tick = Instant::now();
        }
        thread::sleep(Duration::from_millis(POLL_MS));
    }
    Err(Failure("RECOVERY_PHASE_DEADLINE_UNKNOWN"))
}
fn shutdown(sender: RuntimeHandle, recipient: RuntimeHandle, log: &mut Journal) -> Result<()> {
    let sender = checked(sender.shutdown(), "SENDER_SHUTDOWN_UNKNOWN")?;
    let recipient = checked(recipient.shutdown(), "RECIPIENT_SHUTDOWN_UNKNOWN")?;
    log.event(
        "actual_runtime_workers_joined",
        json!({"sender":sender,"recipient":recipient}),
    )
}
fn run() -> Result<()> {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    need(
        args.len() == 4 && args[0] == "--plan" && args[2] == "--epoch",
        "BOUNDED_ARGUMENTS_REQUIRED",
    )?;
    let epoch = checked(
        args[3]
            .to_str()
            .ok_or(Failure("EPOCH_ENCODING"))?
            .parse::<u16>(),
        "EPOCH_ENCODING",
    )?;
    service(Path::new(&args[1]), epoch)
}
fn main() -> ExitCode {
    match run() {
        Ok(()) => {
            println!("LLWR_RUNTIME_RECOVERY_WALLET_OBSERVED");
            ExitCode::SUCCESS
        }
        Err(error) => {
            eprintln!("{}", error.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lineage_error_classes_preserve_every_failure_and_only_defer_backpressure() {
        use cec_wallet::runtime_client::ClientError;
        assert_eq!(lineage_error_class(ClientError::Deferred), None);
        for (error, expected) in [
            (ClientError::PrivatePath, "LINEAGE_HISTORY_PRIVATE_PATH"),
            (ClientError::PrivateFile, "LINEAGE_HISTORY_PRIVATE_FILE"),
            (ClientError::Io, "LINEAGE_HISTORY_IO"),
            (ClientError::Invalid, "LINEAGE_HISTORY_INVALID_DATA"),
            (ClientError::Context, "LINEAGE_HISTORY_CONTEXT_MISMATCH"),
            (ClientError::Entropy, "LINEAGE_HISTORY_ENTROPY"),
            (ClientError::Busy, "LINEAGE_HISTORY_BUSY"),
            (
                ClientError::AlreadyAttempted,
                "LINEAGE_HISTORY_ALREADY_ATTEMPTED",
            ),
            (
                ClientError::UnknownQueryOriginal,
                "LINEAGE_HISTORY_UNKNOWN_QUERY_ORIGINAL",
            ),
            (
                ClientError::RuntimeRefused,
                "LINEAGE_HISTORY_RUNTIME_REFUSED",
            ),
            (ClientError::NotPrepared, "LINEAGE_HISTORY_NOT_PREPARED"),
        ] {
            let code = lineage_error_class(error).expect("every non-Deferred class must fail");
            assert_eq!(code, expected);
            assert!(code.len() <= 95 && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_'));
        }
    }
    #[test]
    fn successor_outgoing_inclusion_requires_observed_status_and_preserves_unknown_queries() {
        for progress in [
            CommandProgress::CheckpointIncluded,
            CommandProgress::Spendable,
        ] {
            assert!(matches!(
                successor_send_included(ResponseStatus::Observed, Some(progress)),
                Ok(true)
            ));
            for status in [
                ResponseStatus::Accepted,
                ResponseStatus::Unknown,
                ResponseStatus::Deferred,
            ] {
                assert!(matches!(
                    successor_send_included(status, Some(progress)),
                    Ok(false)
                ));
            }
        }
        assert!(matches!(
            successor_send_included(
                ResponseStatus::Observed,
                Some(CommandProgress::AuthenticatedFinal)
            ),
            Ok(false)
        ));
        assert!(matches!(
            successor_send_included(ResponseStatus::Observed, None),
            Ok(false)
        ));
    }
    #[test]
    fn successor_terminal_refusal_never_waits_for_missing_transaction_id() {
        for status in [ResponseStatus::Refused, ResponseStatus::Stopped] {
            for progress in [None, Some(CommandProgress::CheckpointIncluded)] {
                assert!(matches!(
                    successor_send_included(status, progress),
                    Err(Failure("SUCCESSOR_COMMAND_REFUSED"))
                ));
            }
        }
    }
    #[test]
    fn ids_and_uncertain_delivery_never_generate_replacement_authority() {
        assert!(id(&"01".repeat(16), 32));
        assert!(!id(&"01".repeat(32), 32));
        assert!(response_accepted(ResponseStatus::Unknown));
        assert!(!response_accepted(ResponseStatus::Deferred));
        assert!(!response_accepted(ResponseStatus::Refused));
    }
    fn fixture_directory(label: &str) -> PathBuf {
        let nonce = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos();
        let path =
            std::env::temp_dir().join(format!("cec-llwr-{label}-{}-{nonce}", std::process::id()));
        fs::DirBuilder::new().mode(0o700).create(&path).unwrap();
        path
    }
    #[test]
    fn evidence_publication_is_complete_and_never_overwrites_existing_marker() {
        let directory = fixture_directory("publication");
        let path = directory.join("complete.json");
        let expected = json!({"schema":"test-only-public-marker-v1","height":1});
        assert!(write_new(&path, &expected).is_ok());
        let bytes = fs::read(&path).unwrap();
        assert_eq!(serde_json::from_slice::<Value>(&bytes).unwrap(), expected);
        assert!(write_new(&path, &json!({"height":2})).is_err());
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(fs::read_dir(&directory).unwrap().count(), 1);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&directory).unwrap();
    }
    #[test]
    fn post_cutoff_terminal_data_is_retained_and_never_timely_success() {
        let directory = fixture_directory("deadline");
        let mut log = Journal::new(&directory, 1)
            .ok()
            .expect("FIXTURE_JOURNAL_OPEN");
        let expired = Instant::now() - Duration::from_secs(1);
        let late = timely(
            expired,
            &mut log,
            "received_spendability",
            json!({"included":true,"owned_output_count":1,"witness_verified_output_count":1}),
        );
        assert_eq!(
            late.err().unwrap().0,
            "POST_CUTOFF_OBSERVATION_UNKNOWN_LATE"
        );
        drop(log);
        let path = directory.join("epoch-1-journal.jsonl");
        let row: Value = serde_json::from_slice(&fs::read(&path).unwrap()).unwrap();
        assert_eq!(row["phase"], "post_cutoff_data_unknown_late");
        assert_eq!(row["data"]["timely"], false);
        assert_eq!(row["data"]["data"]["included"], true);
        fs::remove_file(&path).unwrap();
        fs::remove_dir(&directory).unwrap();
    }
}
