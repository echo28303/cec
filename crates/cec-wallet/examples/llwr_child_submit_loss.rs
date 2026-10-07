//! T06 CHILD after native submission/before reply. Real protected runtime,
//! explicit opted-in Recover, one candidate0 DATA ID, retained original state.
//! HTTP and IPC transport faults live outside the wallet authority boundary.
//! M6 autonomous policy and six pre-submit store kills remain separate evidence.
#[path = "llwr_fixture_support/trust_inputs.rs"]
mod trust_inputs;
use cec_wallet::{
    runtime_client::{QueryBudget, RetainedCommand, RuntimeClient},
    runtime_daemon::{RuntimeEnvironment, RuntimeOpenOptions},
    runtime_ipc::{
        CommandProgress, HistoryEntry, HistoryKind, RecoveryScope, ResponseStatus, RuntimePolicy,
        TypedRuntimeCommand,
    },
};
use serde::Deserialize;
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
    let mut stream = file.take(info.len().saturating_add(1));
    let mut bytes = 0u64;
    let mut buffer = [0; 65536];
    loop {
        let count = checked(stream.read(&mut buffer), "TRUST_INPUT_IO")?;
        if count == 0 {
            break;
        }
        bytes = bytes
            .checked_add(count as u64)
            .ok_or(Failure("TRUST_INPUT_BOUND"))?;
        need(bytes <= info.len(), "TRUST_INPUT_CHANGED")?;
        digest.update(&buffer[..count]);
    }
    need(bytes == info.len(), "TRUST_INPUT_CHANGED")?;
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
    let _owned = checked(file.metadata(), "EVIDENCE_IO")?;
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
    // Failed private evidence temporaries are retained; no failure cleanup
    // may erase the only recorded uncertain outcome.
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
    child_command_derivation: String,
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
        value["schema"] == "cec-llwr-child-submit-loss-barrier-v1"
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

fn counter_digest(value: u8, external: bool) -> String {
    let mut hash = Sha256::new();
    hash.update(if external {
        b"CEC-WALLET-EXTERNAL-COUNTER-v1\0".as_slice()
    } else {
        b"CEC-WALLET-INTERNAL-COUNTER-v1\0".as_slice()
    });
    let mut counter = [0u8; 11];
    counter[0] = value;
    hash.update(counter);
    hex::encode(hash.finalize())
}
fn child_id(plan: &Plan, original: &str, deadline: Instant) -> Result<String> {
    need(
        plan.child_command_derivation == "production-automatic-candidate0-v1",
        "EXACT_CHILD_ID_DERIVATION",
    )?;
    // This strict codec reads pinned configuration DATA only. Financial context
    // comes from the public genuine native+CEC genesis verifier below.
    #[derive(Deserialize)]
    #[serde(deny_unknown_fields)]
    #[allow(dead_code)]
    struct BootstrapData {
        schema: String,
        wallet_dir: PathBuf,
        keyring_dir: PathBuf,
        api_address: std::net::SocketAddr,
        engine_genesis_file: PathBuf,
        expected_engine_sha256: String,
        expected_config_hash: String,
        native_observer: PathBuf,
        crypto_profile: PathBuf,
        crypto_lock: PathBuf,
        verification_key: PathBuf,
        cargo_lock: PathBuf,
        history_cache: PathBuf,
        #[serde(default)]
        public_pages_v2: Option<PathBuf>,
        #[serde(default = "default_proof_threads")]
        proof_threads: usize,
    }
    fn default_proof_threads() -> usize {
        2
    }
    let config_raw = Zeroizing::new(read(&plan.sender_config, 65536)?);
    need(hash(&config_raw) == plan.sender_sha256, "ACTUAL_CONFIG_PIN")?;
    let config: BootstrapData =
        checked(serde_json::from_slice(&config_raw), "ACTUAL_CONFIG_CODEC")?;
    need(
        config.schema == "cec-wallet-cli-v1"
            && config.proof_threads == 2
            && config.api_address.ip().is_loopback()
            && config.api_address.port() != 0,
        "ACTUAL_CONFIG_SHAPE",
    )?;
    let manifest_raw = read(&plan.run_directory.join("manifest.json"), 4 * 1024 * 1024)?;
    need(
        hash(&manifest_raw) == plan.run_manifest_sha256,
        "ACTUAL_MANIFEST_PIN",
    )?;
    let manifest: Value = checked(
        serde_json::from_slice(&manifest_raw),
        "ACTUAL_MANIFEST_CODEC",
    )?;
    let pinned = |path: &Path, maximum: usize| -> Result<Vec<u8>> {
        canonical(path)?;
        let relative = checked(
            path.strip_prefix(&plan.run_directory),
            "BOOTSTRAP_INPUT_SCOPE",
        )?
        .to_str()
        .ok_or(Failure("BOOTSTRAP_INPUT_SCOPE"))?;
        let file = checked(
            OpenOptions::new()
                .read(true)
                .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
                .open(path),
            "BOOTSTRAP_INPUT_IO",
        )?;
        let info = checked(file.metadata(), "BOOTSTRAP_INPUT_IO")?;
        need(
            info.is_file() && info.len() <= maximum as u64,
            "BOOTSTRAP_INPUT_BOUND",
        )?;
        let mut raw = Vec::new();
        checked(
            file.take(maximum as u64 + 1).read_to_end(&mut raw),
            "BOOTSTRAP_INPUT_IO",
        )?;
        need(
            raw.len() <= maximum
                && raw.len() as u64 == info.len()
                && manifest["immutable_files_sha256"][relative].as_str()
                    == Some(hash(&raw).as_str()),
            "BOOTSTRAP_INPUT_PIN",
        )?;
        Ok(raw)
    };
    let profile = pinned(&config.crypto_profile, 1024 * 1024)?;
    let lock = pinned(&config.crypto_lock, 1024 * 1024)?;
    let vk = pinned(&config.verification_key, 1024 * 1024)?;
    let cargo = pinned(&config.cargo_lock, 4 * 1024 * 1024)?;
    let genesis = checked(
        cec_abci::genesis::ApplicationGenesis::load_with_cancel(
            &config.native_observer,
            &config.engine_genesis_file,
            checked(
                cec_api::id(&config.expected_engine_sha256),
                "NATIVE_ENGINE_PIN",
            )?,
            checked(cec_api::id(&config.expected_config_hash), "CEC_CONFIG_PIN")?,
            cec_crypto::ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
            std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            deadline,
        ),
        "ACTUAL_CHILD_CONTEXT",
    )?;
    need(
        config.keyring_dir.starts_with(&plan.run_directory),
        "ACTUAL_KEYRING_SCOPE",
    )?;
    canonical(&config.keyring_dir)?;
    private(&config.keyring_dir, true)?;
    let wallet = read(&config.keyring_dir.join("llwr-wallet-id"), 32)?;
    need(wallet.len() == 32, "ACTUAL_WALLET_ID_LENGTH")?;
    let mut h = Sha256::new();
    h.update(b"CEC-WALLET-AUTOMATIC-RECOVERY-v1\0");
    h.update(genesis.ledger().context().network);
    h.update(genesis.ledger().context().profile);
    h.update(wallet);
    h.update(checked(hex::decode(original), "ORIGINAL_TX_ID")?);
    h.update(0u32.to_be_bytes());
    Ok(hex::encode(&h.finalize()[..16]))
}
fn population_child(
    client: &RuntimeClient,
    original: &str,
    child: &str,
    successor: Option<&str>,
) -> Result<()> {
    let page = checked(
        client.history_page(HistoryKind::Operations, None, 8),
        "EXACT_CHILD_HISTORY",
    )?;
    let mut found = std::collections::BTreeSet::new();
    for row in page.items {
        if let HistoryEntry::Operation {
            tx_id_hex,
            original_tx_id_hex,
            ..
        } = row
        {
            let expected_parent = if tx_id_hex == child {
                Some(original)
            } else {
                None
            };
            need(
                tx_id_hex == original
                    || tx_id_hex == child
                    || successor == Some(tx_id_hex.as_str()),
                "NO_EXTRA_CHILD_OR_ORIGINAL",
            )?;
            need(
                original_tx_id_hex.as_deref() == expected_parent && found.insert(tx_id_hex),
                "EXACT_SINGLE_CHILD_LINEAGE",
            )?;
        }
    }
    need(
        page.next_cursor.is_none() && found.len() == if successor.is_some() { 3 } else { 2 },
        "BOUNDED_EXACT_CHILD_POPULATION",
    )
}
fn accepted_control(
    client: &RuntimeClient,
    value: TypedRuntimeCommand,
    deadline: Instant,
    log: &mut Journal,
) -> Result<()> {
    let saved = command(client, value, deadline, log)?;
    let response = checked(
        client.load(saved.local_request_id()),
        "CONTROL_REQUEST_RETAINED",
    )?;
    need(
        response.request_sha256_hex() == saved.request_sha256_hex(),
        "CONTROL_RETAINED_BYTES",
    )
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
        plan.schema == "cec-llwr-child-submit-loss-driver-v1"
            && epoch <= 1
            && id(&plan.run_id, 32)
            && id(&plan.run_manifest_sha256, 64)
            && id(&plan.prospective_plan_sha256, 64)
            && plan.original_amount == 100
            && plan.successor_amount == 99
            && plan.phase_deadline_seconds == 1800
            && plan.command_inspection_schema == "cec-wallet-command-inspection-v1"
            && plan.child_command_derivation == "production-automatic-candidate0-v1",
        "EXACT_CHILD_T06_PLAN_REQUIRED",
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
    for p in [
        &plan.run_directory,
        &plan.output_directory,
        &plan.ipc_directory,
    ] {
        canonical(p)?;
        private(p, true)?;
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
    need(
        plan.original_sender_config == plan.run_directory.join("wallet-configs/late.json")
            && plan.original_recipient_config
                == plan
                    .run_directory
                    .join("wallet-configs/late-recipient.json"),
        "ONLY_RESERVED_LATE_PAIR",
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
    let ids = [
        &plan.original_command_id,
        &plan.recipient_receive_id,
        &plan.sender_receive_id,
        &plan.successor_command_id,
    ];
    let mut log = Journal::new(&plan.output_directory, epoch)?;
    let end = Instant::now() + Duration::from_secs(plan.phase_deadline_seconds);
    let sd = plan.ipc_directory.join("s");
    let rd = plan.ipc_directory.join("r");
    let fd = plan.ipc_directory.join("f");
    let restart = if epoch == 1 {
        let held: Value = checked(
            serde_json::from_slice(&read(&plan.output_directory.join("held.json"), MAX_FILE)?),
            "RETAINED_CHILD_SETUP",
        )?;
        let request: Value = checked(
            serde_json::from_slice(&read(
                &plan.output_directory.join("child-request.json"),
                MAX_FILE,
            )?),
            "RETAINED_CHILD_REQUEST",
        )?;
        let child = request["child_command_id"]
            .as_str()
            .ok_or(Failure("CHILD_REQUEST_ID"))?;
        let prior = inspection(&plan, false, child, end, &mut log)?;
        let boundary: Value = checked(
            serde_json::from_slice(&read(
                &plan.output_directory.join("boundary.json"),
                MAX_FILE,
            )?),
            "ACTUAL_CHILD_BOUNDARY",
        )?;
        need(
            prior["kind"] == "recover"
                && prior["transaction_id_hex"] == boundary["tx_id_hex"]
                && prior["outbox_sha256"] == boundary["payment_sha256"]
                && prior["owned_input_count"].as_u64() == Some(1)
                && prior["reservation_owned_count"]
                    .as_u64()
                    .zip(prior["authenticated_spent_count"].as_u64())
                    .is_some_and(|(locked, spent)| {
                        locked <= 1 && spent <= 1 && locked + spent >= 1
                    })
                && prior["internal_counter_digest"] == counter_digest(2, false)
                && prior["external_counter_digest"] == counter_digest(1, true),
            "ACTUAL_CHILD_SELECTED_BEFORE_SIGNED_OUTCOME",
        )?;
        let parent = inspection(&plan, false, &plan.original_command_id, end, &mut log)?;
        need(
            parent["transaction_id_hex"] == held["original_tx_id_hex"]
                && parent["outbox_sha256"] == held["held_payment_evidence"]["outbox_sha256"],
            "IMMUTABLE_ORIGINAL_PRESERVED",
        )?;
        write_new(
            &plan
                .output_directory
                .join("postdeath-offline-inspection.json"),
            &json!({"child":prior,"original":parent,"actor_started":false}),
        )?;
        Some((held, request, prior))
    } else {
        None
    };
    let environment = checked(
        RuntimeEnvironment::load_until(&plan.recipient_config, end),
        "REAL_RUNTIME_BOOTSTRAP",
    )?;
    if epoch == 0 {
        make_dir(&sd)?;
        make_dir(&rd)?;
        make_dir(&sd.join("client"))?;
        make_dir(&rd.join("client"))?;
        make_dir(&fd.join("client"))?;
    }
    let sh = checked(
        environment.start_until(
            &plan.sender_config,
            &sd.join("sock"),
            RuntimeOpenOptions {
                migrate_legacy: epoch == 0,
                offline_height: None,
            },
            end,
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
            end,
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
    let fault = checked(
        RuntimeClient::open(&fd.join("sock"), &fd.join("client")),
        "EXACT_IPC_TRANSPORT_CLIENT",
    )?;
    write_new(
        &plan.output_directory.join(format!("ready-{epoch}.json")),
        &json!({"schema":"cec-llwr-child-submit-loss-ready-v1","epoch":epoch,
        "driver_plan_sha256":hash(&raw),"sockets":[socket_data(&sd.join("sock"))?,socket_data(&sd.join("sock.control"))?,socket_data(&rd.join("sock"))?,socket_data(&rd.join("sock.control"))?]}),
    )?;
    if epoch == 0 {
        need(
            !checked(sender.status_details(), "INITIAL_POLICY")?.policy_enabled,
            "INITIAL_POLICY_DISABLED",
        )?;
        empty_history(&sender)?;
        empty_history(&recipient)?;
        let rr = command(
            &recipient,
            TypedRuntimeCommand::Receive {
                command_id: plan.recipient_receive_id.clone(),
            },
            end,
            &mut log,
        )?;
        let sr = command(
            &sender,
            TypedRuntimeCommand::Receive {
                command_id: plan.sender_receive_id.clone(),
            },
            end,
            &mut log,
        )?;
        let destination = receive(&recipient, &rr, end, &mut log)?;
        let _self_address = receive(&sender, &sr, end, &mut log)?;
        let prep = command(
            &sender,
            TypedRuntimeCommand::Prepare {
                command_id: plan.original_command_id.clone(),
                address: destination.to_string(),
                amount: 100,
            },
            end,
            &mut log,
        )?;
        let prepared = checked(
            sender.wait_prepared(
                &prep,
                QueryBudget {
                    timeout: end.saturating_duration_since(Instant::now()),
                    interval: Duration::from_millis(POLL_MS),
                    max_queries: 8192,
                },
            ),
            "GENUINE_HELD_ORIGINAL",
        )?;
        let original = prepared
            .transaction_id_hex
            .ok_or(Failure("PREPARED_ORIGINAL_TX"))?;
        population(&sender, &original)?;
        accepted_control(&sender, TypedRuntimeCommand::Pause, end, &mut log)?;
        let policy = RuntimePolicy {
            version: 1,
            enabled: true,
            max_candidates_per_root: 1,
            max_fee_per_root: 1,
            aggregate_fee_limit: 1,
            max_active_roots: 1,
            scope: Some(RecoveryScope::SelectedOriginals(vec![original.clone()])),
        };
        accepted_control(
            &sender,
            TypedRuntimeCommand::Policy { policy },
            end,
            &mut log,
        )?;
        need(
            {
                let status = checked(sender.status_details(), "PAUSED_POLICY_STATUS")?;
                status.policy_enabled && status.paused
            },
            "ACTUAL_SELECTED_ROOT_POLICY",
        )?;
        log.event(
            "clean_setup_stop_outside_crash_clock",
            json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}),
        )?;
        checked(sh.shutdown(), "SETUP_SENDER_STOP")?;
        checked(rh.shutdown(), "SETUP_RECIPIENT_STOP")?;
        let baseline = inspection(&plan, false, &plan.original_command_id, end, &mut log)?;
        need(
            baseline["internal_counter_digest"] == counter_digest(1, false)
                && baseline["external_counter_digest"] == counter_digest(1, true),
            "UNTOUCHED_ORIGINAL_COUNTER_SCOPE",
        )?;
        let child = child_id(&plan, &original, end)?;
        need(!ids.iter().any(|old| *old == &child), "CHILD_ID_COLLISION")?;
        let held = json!({"schema":"cec-llwr-child-submit-loss-held-v1","original_command_id":plan.original_command_id,"original_tx_id_hex":original,
            "held_payment_evidence":baseline,"prepare_request_file":sender.request_file(&prep).map_err(|_|Failure("PREPARE_PATH"))?,
            "prepare_request_sha256":prep.request_sha256_hex(),"recipient_receive_request_file":recipient.request_file(&rr).map_err(|_|Failure("RECEIVE_PATH"))?,
            "sender_receive_request_file":sender.request_file(&sr).map_err(|_|Failure("RECEIVE_PATH"))?,"child_command_id":child,
            "original_unreleased":true,"one_backed_candidate_policy":true});
        write_new(&plan.output_directory.join("held.json"), &held)?;
        let sh = checked(
            environment.start_until(
                &plan.sender_config,
                &sd.join("sock"),
                RuntimeOpenOptions {
                    migrate_legacy: false,
                    offline_height: None,
                },
                end,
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
                end,
            ),
            "SETUP_RECIPIENT_RESTART",
        )?;
        write_new(
            &plan.output_directory.join("submit-ready.json"),
            &json!({"schema":"cec-llwr-child-submit-loss-ready-v1","epoch":0,"setup_clean_stop_join_complete":true,
            "sockets":[socket_data(&sd.join("sock"))?,socket_data(&sd.join("sock.control"))?,socket_data(&rd.join("sock"))?,socket_data(&rd.join("sock.control"))?]}),
        )?;
        while !barrier(&plan, "arm.json")? {
            need(Instant::now() < end, "CHILD_FAULT_ARM_DEADLINE")?;
            thread::sleep(Duration::from_millis(POLL_MS));
        }
        let request = checked(
            fault.retain(TypedRuntimeCommand::Recover {
                command_id: child.clone(),
                original_tx_id_hex: original.clone(),
            }),
            "ONE_RETAINED_RECOVER_REQUEST",
        )?;
        write_new(
            &plan.output_directory.join("child-request.json"),
            &json!({"schema":"cec-llwr-child-submit-loss-request-v1","child_command_id":child,
            "request_file":fault.request_file(&request).map_err(|_|Failure("RECOVER_PATH"))?,"request_sha256":request.request_sha256_hex()}),
        )?;
        let reply = checked(
            fault.deliver_once(&request),
            "RECOVER_DELIVERY_UNKNOWN_QUERY_ORIGINAL",
        )?;
        need(
            reply.status == ResponseStatus::Unknown,
            "ORIGINAL_RECOVER_REPLY_MUST_BE_WITHHELD",
        )?;
        write_new(
            &plan.output_directory.join("recover-unknown.json"),
            &json!({"schema":"cec-llwr-child-submit-loss-unknown-v1","command_id":child,
            "request_sha256":request.request_sha256_hex(),"client_receipt_file":fault.receipt_file(&request).map_err(|_|Failure("RECOVER_RECEIPT_PATH"))?,
            "outcome":"UNKNOWN_QUERY_ORIGINAL","note":"original IPC call timed out before asynchronous proof; financial HTTP boundary is separately qualified"}),
        )?;
        accepted_control(&sender, TypedRuntimeCommand::Resume, end, &mut log)?;
        need(
            !checked(sender.status_details(), "ACTUAL_RESUME_STATUS")?.paused,
            "ACTUAL_RESUME_REQUIRED",
        )?;
        loop {
            need(Instant::now() < end, "CHILD_SUBMIT_FAULT_NOT_OBSERVED")?;
            let reply = fault.query_original(&request);
            log.event(
                "exact_child_original_query",
                match reply {
                    Ok(v) => json!({"status":v.status,"transaction_id_hex":v.transaction_id_hex}),
                    Err(_) => json!({"response_available":false}),
                },
            )?;
            log.event(
                "predeath_reports",
                json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}),
            )?;
            thread::sleep(Duration::from_millis(POLL_MS));
        }
    }
    let (held, request, prior) = restart.ok_or(Failure("ORIGINAL_RESTART_SETUP"))?;
    let child_command = request["child_command_id"]
        .as_str()
        .ok_or(Failure("CHILD_LOCAL_ID"))?;
    while !barrier(&plan, "retry-arm.json")? {
        need(Instant::now() < end, "RETRY_ARM_DEADLINE")?;
        thread::sleep(Duration::from_millis(POLL_MS));
    }
    let path = PathBuf::from(
        request["request_file"]
            .as_str()
            .ok_or(Failure("RECOVER_REQUEST_PATH"))?,
    );
    let saved = checked(
        fault.load_retained_file(&path),
        "SAME_ORIGINAL_RECOVER_CLIENT_CONTEXT",
    )?;
    need(
        saved.request_sha256_hex()
            == request["request_sha256"]
                .as_str()
                .ok_or(Failure("REQUEST_HASH"))?,
        "SAME_RECOVER_BYTES_REQUIRED",
    )?;
    let original = held["original_tx_id_hex"]
        .as_str()
        .ok_or(Failure("ORIGINAL_TX"))?;
    let child = prior["transaction_id_hex"]
        .as_str()
        .ok_or(Failure("ACTUAL_CHILD_TX"))?;
    // deliver_once cannot repeat an uncertain financial delivery. Queries target
    // the same durable command; automatic network retries read its exact outbox.
    need(
        fault.deliver_once(&saved).is_err(),
        "UNCERTAIN_DELIVERY_CANNOT_BE_RECREATED",
    )?;
    let rr = checked(
        recipient.load_retained_file(Path::new(
            held["recipient_receive_request_file"]
                .as_str()
                .ok_or(Failure("RECEIVE_PATH"))?,
        )),
        "RETAINED_RECIPIENT_RECEIVE",
    )?;
    let destination = receive(&recipient, &rr, end, &mut log)?;
    write_new(
        &plan.output_directory.join("retention-verified.json"),
        &json!({"schema":"cec-llwr-child-submit-loss-retention-v1","original_tx_id_hex":original,
        "child_tx_id_hex":child,"same_original_recover_request":true,"fresh_financial_delivery_refused":true,"expected_internal_counter":2,"postdeath_child":prior}),
    )?;
    let mut successor: Option<RetainedCommand> = None;
    loop {
        need(Instant::now() < end, "CHILD_AND_SUCCESSOR_NATIVE_DEADLINE")?;
        let queried = fault.query_original(&saved);
        timely(
            end,
            &mut log,
            "same_child_query",
            json!({"response_available":queried.is_ok()}),
        )?;
        if let Ok(v) = queried {
            need(
                v.transaction_id_hex.as_deref().is_none_or(|tx| tx == child),
                "RESTART_REPLACED_CHILD_ID",
            )?;
        }
        let observation = sender.received_spendability(child);
        if observation.is_ok_and(|v| v.spendable()) && successor.is_none() {
            population_child(&sender, original, child, None)?;
            successor = Some(command(
                &sender,
                TypedRuntimeCommand::Send {
                    command_id: plan.successor_command_id.clone(),
                    address: destination.to_string(),
                    amount: 99,
                },
                end,
                &mut log,
            )?);
        }
        if let Some(next) = successor.as_ref() {
            let state = sender.query_original(next);
            if let Ok(v) = state {
                if let Some(tx) = v.transaction_id_hex {
                    if matches!(
                        v.command_progress,
                        Some(CommandProgress::CheckpointIncluded | CommandProgress::Spendable)
                    ) {
                        let witness = recipient.received_spendability(&tx);
                        if witness.is_ok_and(|v| v.spendable()) {
                            population_child(&sender, original, child, Some(&tx))?;
                            log.event("final_actual_reports",json!({"sender":sh.report_snapshot(),"recipient":rh.report_snapshot()}))?;
                            checked(sh.shutdown(), "FINAL_SENDER_STOP")?;
                            checked(rh.shutdown(), "FINAL_RECIPIENT_STOP")?;
                            let final_child =
                                inspection(&plan, false, child_command, end, &mut log)?;
                            need(
                                [
                                    "kind",
                                    "command_id",
                                    "payload_sha256",
                                    "transaction_id_hex",
                                    "outbox_sha256",
                                ]
                                .iter()
                                .all(|key| prior[*key] == final_child[*key])
                                    && final_child["internal_counter_digest"]
                                        == counter_digest(3, false)
                                    && final_child["external_counter_digest"]
                                        == counter_digest(1, true)
                                    && final_child["owned_input_count"].as_u64() == Some(1)
                                    && final_child["authenticated_spent_count"].as_u64() == Some(1),
                                "CHILD_EXACT_BYTES_AND_SINGLE_COUNTER_DRAWS",
                            )?;
                            let final_parent =
                                inspection(&plan, false, &plan.original_command_id, end, &mut log)?;
                            need(
                                final_parent["outbox_sha256"]
                                    == held["held_payment_evidence"]["outbox_sha256"]
                                    && final_parent["authenticated_spent_count"].as_u64()
                                        == Some(1),
                                "ORIGINAL_BYTES_OR_NATIVE_LOCK_OUTCOME_CHANGED",
                            )?;
                            write_new(
                                &plan.output_directory.join("final-offline-inspection.json"),
                                &json!({"child":final_child,"original":final_parent}),
                            )?;
                            write_new(
                                &plan.output_directory.join("wallet-complete.json"),
                                &json!({"schema":"cec-llwr-child-submit-loss-wallet-result-v1",
                        "status":"WALLET_OBSERVED_PENDING_INDEPENDENT_SIGNED_CENSUS","original_tx_id_hex":original,"child_tx_id_hex":child,"successor_tx_id_hex":tx,
                        "explicit_recover":true,"automatic_m6":"NOT_COVERED","original_never_released":true,"planned_child_effects":1,"planned_successor_effects":1}),
                            )?;
                            return Ok(());
                        }
                    }
                }
            }
        }
        thread::sleep(Duration::from_millis(POLL_MS));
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
        args[3].to_str().ok_or(Failure("EPOCH"))?.parse::<u16>(),
        "EPOCH",
    )?;
    service(Path::new(&args[1]), epoch)?;
    Ok(Outcome::WalletObserved)
}
fn main() -> ExitCode {
    std::panic::set_hook(Box::new(|_| eprintln!("CHILD_SUBMIT_LOSS_INTERNAL_PANIC")));
    match run() {
        Ok(Outcome::PlanPreflight) => {
            println!(
                "{}",
                json!({"schema":"cec-llwr-t06-plan-preflight-v1",
                "status":"PASS_READ_ONLY_PLAN","wallet_opened":false,"native_executed":false})
            );
            ExitCode::SUCCESS
        }
        Ok(Outcome::WalletObserved) => ExitCode::SUCCESS,
        Err(Failure(code)) => {
            eprintln!("{code}");
            ExitCode::FAILURE
        }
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
