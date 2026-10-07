//! T06 native post-submit/before-reply service. Real actor and clients;
//! only the external qualified transport faults the reply. No replacement ID,
//! controller-produced payment, recovery child, or unsigned finality claim.
//! Protected command inspection is explicit and fails closed.
#[path = "llwr_fixture_support/trust_inputs.rs"]
mod trust_inputs;
use cec_wallet::{
    runtime_client::{QueryBudget, RetainedCommand, RuntimeClient},
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    runtime_ipc::{
        CommandProgress, HistoryEntry, HistoryKind, ResponseStatus, TypedRuntimeCommand,
    },
};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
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
const MAX_FILE: usize = 256 * 1024;
const POLL_MS: u64 = 200;
#[derive(Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(result: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    result.map_err(|_| Failure(code))
}
fn need(value: bool, code: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Failure(code))
    }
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
    let mut stream = file.take(info.len() + 1);
    let mut total = 0_u64;
    let mut buffer = [0; 65536];
    loop {
        let count = checked(stream.read(&mut buffer), "TRUST_INPUT_IO")?;
        if count == 0 {
            break;
        }
        total += count as u64;
        need(total <= info.len(), "TRUST_INPUT_CHANGED")?;
        digest.update(&buffer[..count]);
    }
    need(total == info.len(), "TRUST_INPUT_CHANGED")?;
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
    sender_config: PathBuf,
    sender_sha256: String,
    recipient_config: PathBuf,
    recipient_sha256: String,
    proxy_address: String,
    original_api_address: String,
    original_command_id: String,
    recipient_receive_id: String,
    sender_receive_id: String,
    successor_command_id: String,
    original_amount: u64,
    successor_amount: u64,
    phase_deadline_seconds: u64,
    command_inspection_schema: String,
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Held {
    schema: String,
    original_command_id: String,
    original_tx_id_hex: String,
    prepare_request_file: PathBuf,
    prepare_request_sha256: String,
    release_request_file: PathBuf,
    release_request_sha256: String,
    recipient_receive_request_file: PathBuf,
    sender_receive_request_file: PathBuf,
    held_payment_evidence: Value,
    recipient_receive_evidence: Value,
    sender_receive_evidence: Value,
}
fn command(
    client: &RuntimeClient,
    value: TypedRuntimeCommand,
    deadline: Instant,
    log: &mut Journal,
) -> Result<RetainedCommand> {
    loop {
        need(
            Instant::now() < deadline,
            "COMMAND_ADMISSION_DEADLINE_UNKNOWN",
        )?;
        let retained = checked(
            client.retain(value.clone()),
            "RETAIN_ORIGINAL_LOCAL_REQUEST",
        )?;
        let response = client.deliver_once(&retained);
        timely(
            deadline,
            log,
            "local_delivery",
            match &response {
                Ok(reply) => json!({"status":reply.status}),
                Err(_) => json!({"response_available":false}),
            },
        )?;
        let response = checked(response, "DELIVERY_UNKNOWN_QUERY_ORIGINAL")?;
        match response.status {
            ResponseStatus::Accepted | ResponseStatus::Observed | ResponseStatus::Unknown => {
                return Ok(retained);
            }
            ResponseStatus::Deferred => thread::sleep(Duration::from_millis(POLL_MS)),
            _ => return Err(Failure("COMMAND_REFUSED")),
        }
    }
}
fn receive(
    client: &RuntimeClient,
    retained: &RetainedCommand,
    deadline: Instant,
    log: &mut Journal,
) -> Result<Zeroizing<String>> {
    loop {
        need(Instant::now() < deadline, "RECEIVE_QUERY_DEADLINE_UNKNOWN")?;
        let value = client.receive_address(retained);
        timely(
            deadline,
            log,
            "receive_original_query",
            json!({"address_returned":value.is_ok()}),
        )?;
        match value {
            Ok(address) => return Ok(Zeroizing::new(address)),
            Err(
                cec_wallet::runtime_client::ClientError::Deferred
                | cec_wallet::runtime_client::ClientError::UnknownQueryOriginal,
            ) => thread::sleep(Duration::from_millis(POLL_MS)),
            Err(_) => return Err(Failure("RECEIVE_REFUSED")),
        }
    }
}
fn inspection(
    plan: &Plan,
    recipient: bool,
    command: &str,
    deadline: Instant,
    log: &mut Journal,
) -> Result<Value> {
    let raw = checked(hex::decode(command), "LOCAL_INSPECTION_ID")?;
    let local: [u8; 16] = checked(raw.try_into(), "LOCAL_INSPECTION_ID")?;
    let config = if recipient {
        &plan.recipient_config
    } else {
        &plan.sender_config
    };
    // Root-owned narrow owning offline inspection. Call only after actual
    // actor stop/join or authenticated process death + group reaping. It opens
    // the SAME writer/selected source; no copies, reset or new runtime command.
    let environment = checked(
        RuntimeEnvironment::load_until(config, deadline),
        "ACTUAL_INSPECTION_BOOTSTRAP",
    )?;
    let response = environment.inspect_command(config, local, deadline);
    timely(
        deadline,
        log,
        "offline_protected_inspection",
        json!({"response_available":response.is_ok()}),
    )?;
    let value = checked(
        serde_json::to_value(checked(response, "OFFLINE_INSPECTION_UNAVAILABLE")?),
        "INSPECTION_ENCODING",
    )?;
    need(
        value["schema"] == "cec-wallet-command-inspection-v1"
            && value["command_id"] == command
            && value["coherent"].as_bool() == Some(true),
        "REAL_COHERENT_OFFLINE_INSPECTION_REQUIRED",
    )?;
    Ok(value)
}

fn retained(client: &RuntimeClient, path: &Path, expected: &str) -> Result<RetainedCommand> {
    need(
        public_hash(path)? == expected,
        "ORIGINAL_LOCAL_REQUEST_BYTES_CHANGED",
    )?;
    checked(
        client.load_retained_file(path),
        "ORIGINAL_CLIENT_CONTEXT_REQUIRED",
    )
}
fn socket_data(path: &Path) -> Result<Value> {
    use std::os::unix::fs::FileTypeExt;
    let data = checked(fs::symlink_metadata(path), "SOCKET_IDENTITY")?;
    need(
        data.file_type().is_socket()
            && data.uid() == unsafe { libc::geteuid() }
            && data.mode() & 0o777 == 0o600,
        "OWNED_SOCKET_REQUIRED",
    )?;
    Ok(
        json!({"path":path,"device":data.dev(),"inode":data.ino(),"owner_uid":data.uid(),"mode":384}),
    )
}
fn check_retention(before: &Value, after: &Value, payment: bool) -> Result<()> {
    need(
        before["kind"] == after["kind"] && before["command_id"] == after["command_id"],
        "COMMAND_ASSOCIATION_CHANGED",
    )?;
    for field in [
        "payload_sha256",
        "internal_counter_digest",
        "external_counter_digest",
    ] {
        need(
            before[field].as_str().is_some_and(|v| id(v, 64)) && before[field] == after[field],
            "COUNTER_OR_PAYLOAD_CHANGED_ON_RESTART",
        )?;
    }
    if payment {
        for field in ["transaction_id_hex", "outbox_sha256"] {
            need(
                before[field].as_str().is_some_and(|v| id(v, 64)) && before[field] == after[field],
                "DURABLE_PAYMENT_BYTES_CHANGED",
            )?;
        }
        let owned = after["owned_input_count"]
            .as_u64()
            .ok_or(Failure("REAL_INPUT_COUNT_REQUIRED"))?;
        let reserved = after["reservation_owned_count"]
            .as_u64()
            .ok_or(Failure("REAL_RESERVATION_COUNT_REQUIRED"))?;
        let spent = after["authenticated_spent_count"]
            .as_u64()
            .ok_or(Failure("REAL_SPENT_COUNT_REQUIRED"))?;
        need(
            owned == 1 && reserved <= owned && spent <= owned && reserved + spent >= owned,
            "ORIGINAL_INPUT_AUTHORITY_NOT_RETAINED",
        )?;
    } else {
        need(
            before["receive_assignment_digest"]
                .as_str()
                .is_some_and(|v| id(v, 64))
                && before["receive_assignment_digest"] == after["receive_assignment_digest"],
            "RECEIVE_ASSIGNMENT_CHANGED",
        )?;
    }
    Ok(())
}
fn empty_history(client: &RuntimeClient) -> Result<()> {
    let page = checked(
        client.history_page(HistoryKind::Operations, None, 32),
        "INITIAL_HISTORY_QUERY",
    )?;
    need(
        page.items.is_empty() && page.next_cursor.is_none(),
        "FRESH_UNTOUCHED_PAIR_REQUIRED",
    )
}
fn population(client: &RuntimeClient, expected: &str) -> Result<()> {
    let page = checked(
        client.history_page(HistoryKind::Operations, None, 32),
        "ACTUAL_OPERATION_HISTORY",
    )?;
    let mut originals = 0;
    for item in page.items {
        if let HistoryEntry::Operation {
            tx_id_hex,
            original_tx_id_hex,
            ..
        } = item
        {
            need(
                original_tx_id_hex.is_none() && tx_id_hex == expected,
                "EXTRA_OR_RECOVERY_OPERATION_FORBIDDEN",
            )?;
            originals += 1;
        }
    }
    need(
        originals == 1 && page.next_cursor.is_none(),
        "EXACT_SINGLE_DURABLE_OPERATION_REQUIRED",
    )
}
fn barrier(plan: &Plan, name: &str) -> Result<bool> {
    let path = plan.output_directory.join(name);
    if !path.exists() {
        return Ok(false);
    }
    let value: Value = checked(
        serde_json::from_slice(&read(&path, 4096)?),
        "BARRIER_ENCODING",
    )?;
    need(
        value["schema"] == "cec-llwr-submit-loss-barrier-v1"
            && value["prospective_plan_sha256"] == plan.prospective_plan_sha256,
        "BARRIER_BINDING",
    )?;
    Ok(true)
}
fn config(
    plan: &Plan,
    manifest: &Value,
    original: &Path,
    derived: &Path,
    expected: &str,
    endpoint: &str,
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
    original["api_address"] = json!(endpoint);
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
// The immutable lab manifest binds the actual roster array, not a plan-only count.
fn original_n4_manifest(manifest: &Value, run_id: &str, first_api: &str) -> bool {
    manifest["schema"] == "cec-lab-manifest-v0"
        && manifest["run_id"] == run_id
        && manifest["validators"]
            .as_array()
            .is_some_and(|validators| validators.len() == 4)
        && manifest["validators"][0]["api_address"] == first_api
}
// Preserve the exact checked plan bytes for the later durable ready receipt.
// No additional plan read occurs between validation and actual service use.
struct PreflightData {
    plan: Plan,
    raw: Zeroizing<Vec<u8>>,
}
fn preflight_plan(path: &Path, epoch: u16) -> Result<PreflightData> {
    let raw = Zeroizing::new(read(path, MAX_FILE)?);
    let plan: Plan = checked(serde_json::from_slice(&raw), "PLAN_ENCODING")?;
    need(
        plan.schema == "cec-llwr-submit-loss-driver-v1"
            && epoch <= 1
            && id(&plan.run_id, 32)
            && id(&plan.run_manifest_sha256, 64)
            && id(&plan.prospective_plan_sha256, 64)
            && plan.original_amount == 100
            && plan.successor_amount == 99
            && plan.phase_deadline_seconds == 1800
            && plan.command_inspection_schema == "cec-wallet-command-inspection-v1",
        "EXACT_T06_PLAN_REQUIRED",
    )?;
    let ids = [
        &plan.original_command_id,
        &plan.recipient_receive_id,
        &plan.sender_receive_id,
        &plan.successor_command_id,
    ];
    need(
        ids.iter().all(|v| id(v, 32))
            && ids
                .iter()
                .enumerate()
                .all(|(i, v)| ids[..i].iter().all(|old| old != v)),
        "DISTINCT_STABLE_IDS_REQUIRED",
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
        "PRIVATE_EVIDENCE_SCOPE",
    )?;
    let manifest_raw = read(&plan.run_directory.join("manifest.json"), 4 * 1024 * 1024)?;
    need(
        hash(&manifest_raw) == plan.run_manifest_sha256,
        "ORIGINAL_MANIFEST_CHANGED",
    )?;
    let manifest: Value = checked(serde_json::from_slice(&manifest_raw), "MANIFEST_ENCODING")?;
    need(
        original_n4_manifest(&manifest, &plan.run_id, &plan.original_api_address),
        "ORIGINAL_N4_NETWORK_REQUIRED",
    )?;
    config(
        &plan,
        &manifest,
        &plan.original_sender_config,
        &plan.sender_config,
        &plan.sender_sha256,
        &plan.proxy_address,
    )?;
    config(
        &plan,
        &manifest,
        &plan.original_recipient_config,
        &plan.recipient_config,
        &plan.recipient_sha256,
        &plan.original_api_address,
    )?;
    Ok(PreflightData { plan, raw })
}
fn service(path: &Path, epoch: u16) -> Result<()> {
    let PreflightData { plan, raw } = preflight_plan(path, epoch)?;
    let mut log = Journal::new(&plan.output_directory, epoch)?;
    let deadline = Instant::now() + Duration::from_secs(plan.phase_deadline_seconds);
    let restart_held: Option<Held> = if epoch == 1 {
        let held: Held = checked(
            serde_json::from_slice(&read(&plan.output_directory.join("held.json"), MAX_FILE)?),
            "RETAINED_HELD_ENCODING",
        )?;
        need(
            held.schema == "cec-llwr-submit-loss-held-v1"
                && held.original_command_id == plan.original_command_id
                && id(&held.original_tx_id_hex, 64),
            "ORIGINAL_HELD_BINDING",
        )?;
        let payment = inspection(&plan, false, &plan.original_command_id, deadline, &mut log)?;
        let receive_recipient =
            inspection(&plan, true, &plan.recipient_receive_id, deadline, &mut log)?;
        let receive_sender = inspection(&plan, false, &plan.sender_receive_id, deadline, &mut log)?;
        check_retention(&held.held_payment_evidence, &payment, true)?;
        check_retention(&held.recipient_receive_evidence, &receive_recipient, false)?;
        check_retention(&held.sender_receive_evidence, &receive_sender, false)?;
        write_new(
            &plan
                .output_directory
                .join("postdeath-offline-inspection.json"),
            &json!({"payment":payment,"recipient_receive":receive_recipient,"sender_receive":receive_sender,
            "actor_started":false,"scope":"same retained owning selected source before runtime restart; no latest-chain assertion"}),
        )?;
        Some(held)
    } else {
        None
    };
    let environment = checked(
        RuntimeEnvironment::load_until(&plan.recipient_config, deadline),
        "REAL_RUNTIME_BOOTSTRAP",
    )?;
    let sd = plan.ipc_directory.join("s");
    let rd = plan.ipc_directory.join("r");
    if epoch == 0 {
        make_dir(&sd)?;
        make_dir(&rd)?;
        make_dir(&sd.join("client"))?;
        make_dir(&rd.join("client"))?;
    }
    let sh = checked(
        environment.start_until(
            &plan.sender_config,
            &sd.join("sock"),
            RuntimeOpenOptions {
                migrate_legacy: epoch == 0,
                offline_height: None,
            },
            deadline,
        ),
        "ACTUAL_SENDER_START",
    )?;
    let rh = checked(
        environment.start_until(
            &plan.recipient_config,
            &rd.join("sock"),
            RuntimeOpenOptions {
                migrate_legacy: epoch == 0,
                offline_height: None,
            },
            deadline,
        ),
        "ACTUAL_RECIPIENT_START",
    )?;
    let sender = checked(
        RuntimeClient::open(&sd.join("sock"), &sd.join("client")),
        "SENDER_CLIENT",
    )?;
    let recipient = checked(
        RuntimeClient::open(&rd.join("sock"), &rd.join("client")),
        "RECIPIENT_CLIENT",
    )?;
    need(
        !checked(sender.status_details(), "REAL_STATUS")?.policy_enabled
            && !checked(recipient.status_details(), "REAL_STATUS")?.policy_enabled,
        "NO_RECOVERY_AUTHORITY_REQUIRED",
    )?;
    write_new(
        &plan.output_directory.join(format!("ready-{epoch}.json")),
        &json!({"schema":"cec-llwr-submit-loss-ready-v1","epoch":epoch,"driver_plan_sha256":hash(&raw),
        "sockets":[socket_data(&sd.join("sock"))?,socket_data(&sd.join("sock.control"))?,socket_data(&rd.join("sock"))?,socket_data(&rd.join("sock.control"))?]}),
    )?;
    if epoch == 0 {
        empty_history(&sender)?;
        empty_history(&recipient)?;
        let rr = command(
            &recipient,
            TypedRuntimeCommand::Receive {
                command_id: plan.recipient_receive_id.clone(),
            },
            deadline,
            &mut log,
        )?;
        let sr = command(
            &sender,
            TypedRuntimeCommand::Receive {
                command_id: plan.sender_receive_id.clone(),
            },
            deadline,
            &mut log,
        )?;
        let destination = receive(&recipient, &rr, deadline, &mut log)?;
        let _return_address = receive(&sender, &sr, deadline, &mut log)?;
        let prep = command(
            &sender,
            TypedRuntimeCommand::Prepare {
                command_id: plan.original_command_id.clone(),
                address: destination.to_string(),
                amount: plan.original_amount,
            },
            deadline,
            &mut log,
        )?;
        let prepared = sender.wait_prepared(
            &prep,
            QueryBudget {
                timeout: deadline.saturating_duration_since(Instant::now()),
                interval: Duration::from_millis(POLL_MS),
                max_queries: 8192,
            },
        );
        timely(
            deadline,
            &mut log,
            "real_prepared",
            json!({"response_available":prepared.is_ok()}),
        )?;
        let prepared = checked(prepared, "GENUINE_HELD_PROOF_REQUIRED")?;
        let tx = prepared
            .transaction_id_hex
            .ok_or(Failure("ACTUAL_PREPARED_TX_REQUIRED"))?;
        population(&sender, &tx)?;
        let release = checked(
            sender.release_prepared(&plan.original_command_id),
            "RETAIN_RELEASE_ORIGINAL",
        )?;
        let release_path = checked(sender.request_file(&release), "RETAINED_RELEASE_PATH")?;
        let prep_path = checked(sender.request_file(&prep), "RETAINED_PREPARE_PATH")?;
        log.event(
            "clean_setup_stop_outside_crash_clock",
            json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}),
        )?;
        checked(sh.shutdown(), "SETUP_SENDER_STOP_JOIN")?;
        checked(rh.shutdown(), "SETUP_RECIPIENT_STOP_JOIN")?;
        let held_payment_evidence =
            inspection(&plan, false, &plan.original_command_id, deadline, &mut log)?;
        let recipient_receive_evidence =
            inspection(&plan, true, &plan.recipient_receive_id, deadline, &mut log)?;
        let sender_receive_evidence =
            inspection(&plan, false, &plan.sender_receive_id, deadline, &mut log)?;
        let held = Held {
            schema: "cec-llwr-submit-loss-held-v1".into(),
            original_command_id: plan.original_command_id.clone(),
            original_tx_id_hex: tx,
            prepare_request_sha256: public_hash(&prep_path)?,
            prepare_request_file: prep_path,
            release_request_sha256: public_hash(&release_path)?,
            release_request_file: release_path,
            recipient_receive_request_file: checked(
                recipient.request_file(&rr),
                "RECEIVE_REQUEST_PATH",
            )?,
            sender_receive_request_file: checked(sender.request_file(&sr), "RECEIVE_REQUEST_PATH")?,
            held_payment_evidence,
            recipient_receive_evidence,
            sender_receive_evidence,
        };
        write_new(
            &plan.output_directory.join("held.json"),
            &checked(serde_json::to_value(&held), "EVIDENCE_ENCODING")?,
        )?;
        let sh = checked(
            environment.start_until(
                &plan.sender_config,
                &sd.join("sock"),
                RuntimeOpenOptions {
                    migrate_legacy: false,
                    offline_height: None,
                },
                deadline,
            ),
            "SETUP_SENDER_RESTART",
        )?;
        let rh = checked(
            environment.start_until(
                &plan.recipient_config,
                &rd.join("sock"),
                RuntimeOpenOptions {
                    migrate_legacy: false,
                    offline_height: None,
                },
                deadline,
            ),
            "SETUP_RECIPIENT_RESTART",
        )?;
        write_new(
            &plan.output_directory.join("submit-ready.json"),
            &json!({"schema":"cec-llwr-submit-loss-ready-v1","epoch":0,
            "setup_clean_stop_join_complete":true,"setup_outside_crash_clock":true,
            "sockets":[socket_data(&sd.join("sock"))?,socket_data(&sd.join("sock.control"))?,socket_data(&rd.join("sock"))?,socket_data(&rd.join("sock.control"))?]}),
        )?;
        while !barrier(&plan, "arm.json")? {
            need(Instant::now() < deadline, "FAULT_ARM_DEADLINE")?;
            thread::sleep(Duration::from_millis(POLL_MS));
        }
        let reply = sender.deliver_once(&release);
        timely(
            deadline,
            &mut log,
            "release_local_reply",
            match &reply {
                Ok(v) => json!({"status":v.status}),
                Err(_) => json!({"response_available":false}),
            },
        )?;
        log.event(
            "original_release_local_observation",
            match reply {
                Ok(v) => json!({"status":v.status}),
                Err(_) => json!({"outcome":"UNKNOWN_QUERY_ORIGINAL"}),
            },
        )?;
        loop {
            need(Instant::now() < deadline, "POST_SUBMIT_FAULT_NOT_OBSERVED")?;
            log.event(
                "predeath_actual_reports",
                json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}),
            )?;
            thread::sleep(Duration::from_millis(500));
        }
    }
    let held = restart_held.ok_or(Failure("POSTDEATH_OFFLINE_INSPECTION_REQUIRED"))?;
    let prep = retained(
        &sender,
        &held.prepare_request_file,
        &held.prepare_request_sha256,
    )?;
    let release = retained(
        &sender,
        &held.release_request_file,
        &held.release_request_sha256,
    )?;
    need(
        prep.command_id() == Some(plan.original_command_id.as_str())
            && release.command_id() == prep.command_id(),
        "ORIGINAL_REQUEST_ID_CHANGED",
    )?;
    let before_query = sender.query_original(&release);
    timely(
        deadline,
        &mut log,
        "original_postrestart_query",
        json!({"response_available":before_query.is_ok()}),
    )?;
    let queried = checked(before_query, "ORIGINAL_QUERY_UNKNOWN")?;
    need(
        queried.transaction_id_hex.as_deref() == Some(held.original_tx_id_hex.as_str()),
        "RESTART_CHANGED_TRANSACTION",
    )?;
    write_new(
        &plan.output_directory.join("retention-verified.json"),
        &json!({"schema":"cec-llwr-submit-loss-retention-v1","status":"ACTUAL_PROTECTED_EVIDENCE_MATCHED",
        "original_local_request_sha256":held.prepare_request_sha256,"original_release_request_sha256":held.release_request_sha256,
        "same_command_id":true,"same_transaction_id":true,"same_outbox_bytes":true,"same_counter_state":true,"original_input_authority_retained":true,
        "no_replacement_operation":true}),
    )?;
    let rr = checked(
        recipient.load_retained_file(&held.recipient_receive_request_file),
        "ORIGINAL_RECIPIENT_RECEIVE_REQUEST",
    )?;
    let sr = checked(
        sender.load_retained_file(&held.sender_receive_request_file),
        "ORIGINAL_SENDER_RECEIVE_REQUEST",
    )?;
    let _original_destination = receive(&recipient, &rr, deadline, &mut log)?;
    let return_address = receive(&sender, &sr, deadline, &mut log)?;
    let mut successor: Option<RetainedCommand> = None;
    loop {
        need(
            Instant::now() < deadline,
            "NATIVE_WITNESS_OR_SUCCESSOR_DEADLINE_UNKNOWN",
        )?;
        let observed = recipient.received_spendability(&held.original_tx_id_hex);
        timely(
            deadline,
            &mut log,
            "original_recipient_witness",
            match &observed {
                Ok(v) => json!({"observation":v}),
                Err(_) => json!({"response_available":false}),
            },
        )?;
        if observed.is_ok_and(|v| v.spendable()) && successor.is_none() {
            population(&sender, &held.original_tx_id_hex)?;
            successor = Some(command(
                &recipient,
                TypedRuntimeCommand::Send {
                    command_id: plan.successor_command_id.clone(),
                    address: return_address.to_string(),
                    amount: plan.successor_amount,
                },
                deadline,
                &mut log,
            )?);
        }
        if let Some(retained) = successor.as_ref() {
            let status = recipient.query_original(retained);
            timely(
                deadline,
                &mut log,
                "successor_original_query",
                match &status {
                    Ok(v) => {
                        json!({"status":v.status,"transaction_id_hex":v.transaction_id_hex,"command_progress":v.command_progress})
                    }
                    Err(_) => json!({"response_available":false}),
                },
            )?;
            if let Ok(reply) = status {
                if let Some(tx) = reply.transaction_id_hex {
                    if matches!(reply.status, ResponseStatus::Observed)
                        && matches!(
                            reply.command_progress,
                            Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
                        )
                    {
                        let witness = sender.received_spendability(&tx);
                        timely(
                            deadline,
                            &mut log,
                            "successor_recipient_witness",
                            match &witness {
                                Ok(v) => json!({"observation":v}),
                                Err(_) => json!({"response_available":false}),
                            },
                        )?;
                        if witness.is_ok_and(|v| v.spendable()) {
                            population(&sender, &held.original_tx_id_hex)?;
                            population(&recipient, &tx)?;
                            write_new(
                                &plan.output_directory.join("wallet-complete.json"),
                                &json!({"schema":"cec-llwr-submit-loss-wallet-result-v1",
                            "status":"WALLET_OBSERVED_PENDING_INDEPENDENT_SIGNED_CENSUS","original_tx_id_hex":held.original_tx_id_hex,"successor_tx_id_hex":tx,
                            "first_effects_planned":1,"successor_effects_planned":1,"no_recovery_children":true,"timely_wallet_observed":true}),
                            )?;
                            log.event("actual_final_reports",json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}))?;
                            checked(sh.shutdown(), "SENDER_STOP")?;
                            checked(rh.shutdown(), "RECIPIENT_STOP")?;
                            let original_final = inspection(
                                &plan,
                                false,
                                &plan.original_command_id,
                                deadline,
                                &mut log,
                            )?;
                            let successor_final = inspection(
                                &plan,
                                true,
                                &plan.successor_command_id,
                                deadline,
                                &mut log,
                            )?;
                            need(
                                original_final["transaction_id_hex"] == held.original_tx_id_hex
                                    && original_final["authenticated_spent_count"].as_u64()
                                        == Some(1)
                                    && original_final["outbox_sha256"]
                                        == held.held_payment_evidence["outbox_sha256"],
                                "FINAL_ORIGINAL_LOCK_SPEND_OR_BYTES_INVALID",
                            )?;
                            write_new(
                                &plan.output_directory.join("final-offline-inspection.json"),
                                &json!({"original":original_final,"successor":successor_final,
                            "scope":"actual stopped selected store after genuine native checkpoint and private witness; no remote tip authority"}),
                            )?;
                            return Ok(());
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(500));
    }
}
enum Outcome {
    WalletObserved,
    PlanPreflight,
}
fn run() -> Result<Outcome> {
    let args: Vec<_> = std::env::args_os().skip(1).collect();
    if args.len() == 2 && args[0] == "--preflight-plan" {
        preflight_plan(Path::new(&args[1]), 0)?;
        return Ok(Outcome::PlanPreflight);
    }
    need(
        args.len() == 4 && args[0] == "--plan" && args[2] == "--epoch",
        "PRIVATE_PLAN_AND_EPOCH_ONLY",
    )?;
    let epoch = checked(
        args[3]
            .to_str()
            .ok_or(Failure("EPOCH_ENCODING"))?
            .parse::<u16>(),
        "EPOCH_ENCODING",
    )?;
    service(Path::new(&args[1]), epoch)?;
    Ok(Outcome::WalletObserved)
}
fn main() -> ExitCode {
    match run() {
        Ok(Outcome::PlanPreflight) => {
            println!(
                "{}",
                json!({"schema":"cec-llwr-t06-plan-preflight-v1",
                "status":"PASS_READ_ONLY_PLAN","wallet_opened":false,"native_executed":false})
            );
            ExitCode::SUCCESS
        }
        Ok(Outcome::WalletObserved) => {
            println!("LLWR_SUBMIT_LOSS_WALLET_OBSERVED");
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
    fn retention_rejects_replacement_and_counter_rewind() {
        let original = json!({"kind":"prepare","command_id":"01".repeat(16),"payload_sha256":"02".repeat(32),
            "internal_counter_digest":"03".repeat(32),"external_counter_digest":"04".repeat(32),"transaction_id_hex":"05".repeat(32),
            "outbox_sha256":"06".repeat(32),"owned_input_count":1,"reservation_owned_count":1,"authenticated_spent_count":0});
        assert!(check_retention(&original, &original, true).is_ok());
        let mut replaced = original.clone();
        replaced["transaction_id_hex"] = json!("07".repeat(32));
        assert!(check_retention(&original, &replaced, true).is_err());
        let mut rewind = original.clone();
        rewind["internal_counter_digest"] = json!("08".repeat(32));
        assert!(check_retention(&original, &rewind, true).is_err());
        let mut lost = original.clone();
        lost["reservation_owned_count"] = json!(0);
        assert!(check_retention(&original, &lost, true).is_err());
        let mut committed = original.clone();
        committed["reservation_owned_count"] = json!(0);
        committed["authenticated_spent_count"] = json!(1);
        assert!(check_retention(&original, &committed, true).is_ok());
    }
}

#[cfg(test)]
mod manifest_contract_tests {
    use super::*;
    fn fixture() -> Value {
        json!({"schema":"cec-lab-manifest-v0","run_id":"fixture-run",
            "validators":[{"api_address":"127.0.0.1:4100"},{},{},{}]})
    }
    #[test]
    fn actual_manifest_schema_without_top_count_accepts() {
        let manifest = fixture();
        assert!(manifest.get("validator_count").is_none());
        assert!(original_n4_manifest(
            &manifest,
            "fixture-run",
            "127.0.0.1:4100"
        ));
    }
    #[test]
    fn incorrect_three_or_five_validator_rosters_refuse() {
        for count in [3, 5] {
            let mut manifest = fixture();
            let mut validators = vec![json!({}); count];
            validators[0] = json!({"api_address":"127.0.0.1:4100"});
            manifest["validators"] = json!(validators);
            assert!(!original_n4_manifest(
                &manifest,
                "fixture-run",
                "127.0.0.1:4100"
            ));
        }
    }
    #[test]
    fn missing_or_nonarray_roster_refuses() {
        for value in [Value::Null, json!({"length":4}), json!(4), json!("four")] {
            let mut manifest = fixture();
            manifest["validators"] = value;
            assert!(!original_n4_manifest(
                &manifest,
                "fixture-run",
                "127.0.0.1:4100"
            ));
        }
        let mut manifest = fixture();
        manifest.as_object_mut().unwrap().remove("validators");
        assert!(!original_n4_manifest(
            &manifest,
            "fixture-run",
            "127.0.0.1:4100"
        ));
    }
    #[test]
    fn foreign_manifest_schema_refuses() {
        let mut manifest = fixture();
        manifest["schema"] = json!("cec-lab-plan-v0");
        assert!(!original_n4_manifest(
            &manifest,
            "fixture-run",
            "127.0.0.1:4100"
        ));
    }
    #[test]
    fn different_original_run_id_refuses() {
        assert!(!original_n4_manifest(
            &fixture(),
            "foreign-run",
            "127.0.0.1:4100"
        ));
    }
    #[test]
    fn different_first_original_api_refuses() {
        assert!(!original_n4_manifest(
            &fixture(),
            "fixture-run",
            "127.0.0.1:4101"
        ));
    }
    #[test]
    fn top_count_cannot_replace_actual_incorrect_roster() {
        let mut manifest = fixture();
        manifest["validator_count"] = json!(4);
        manifest["validators"].as_array_mut().unwrap().pop();
        assert!(!original_n4_manifest(
            &manifest,
            "fixture-run",
            "127.0.0.1:4100"
        ));
        manifest["validators"] = Value::Null;
        assert!(!original_n4_manifest(
            &manifest,
            "fixture-run",
            "127.0.0.1:4100"
        ));
    }
}
