//! Closed-loop observations of the unchanged production wallet command path.
//! Input is private; output has only fixed labels, public identities and clocks.
//! A separately supervised CEC lab owns node lifecycle and process resource limits.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{ArtifactKind, Code, Request, http::post_blocking};
use cec_core::{
    Id,
    certificate::{Certificate, Receipt},
    wire::Phase,
};
use cec_crypto::ProfileArtifacts;
use cec_ledger::{Ledger, Mode};
use cec_wallet::{CommandTimings, PaymentRequest, Wallet, cli};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, File, OpenOptions},
    io::{Read, Write},
    net::SocketAddr,
    os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt},
    path::{Component, Path, PathBuf},
    process::ExitCode,
    thread,
    time::{Duration, Instant},
};
use zeroize::{Zeroize, Zeroizing};

#[path = "load_driver/mod.rs"]
mod load_driver;

pub fn load_driver_main() -> ExitCode {
    load_driver::main_entry()
}

#[path = "concurrent_driver/mod.rs"]
mod concurrent_driver;

pub fn concurrent_driver_main() -> ExitCode {
    concurrent_driver::main_entry()
}

#[path = "note_shapes/mod.rs"]
mod note_shapes;

pub fn note_shapes_main(economic: bool) -> ExitCode {
    note_shapes::main_entry(economic)
}

const MAX_PLAN: usize = 64 * 1024;
const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 32 * 1024 * 1024;
const MAX_TRACE: usize = 16 * 1024 * 1024;
const MAX_HEIGHT: u64 = 4096;
const MAX_HISTORY: usize = 256 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(value: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    value.map_err(|_| Failure(code))
}
fn require(value: bool, code: &'static str) -> Result<()> {
    if value { Ok(()) } else { Err(Failure(code)) }
}
fn ns(origin: Instant) -> u64 {
    u64::try_from(origin.elapsed().as_nanos()).unwrap_or(u64::MAX)
}
fn sha(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}
fn ident(raw: &str) -> Result<Id> {
    checked(cec_api::id(raw), "INVALID_IDENTITY")
}
fn file_hash(path: &Path) -> Result<String> {
    let mut file = checked(File::open(path), "HASH_IO")?;
    let mut hasher = Sha256::new();
    let mut buffer = [0u8; 65536];
    loop {
        let n = checked(file.read(&mut buffer), "HASH_IO")?;
        if n == 0 {
            return Ok(hex::encode(hasher.finalize()));
        }
        hasher.update(&buffer[..n]);
    }
}
fn private_metadata(path: &Path, directory: bool) -> Result<fs::Metadata> {
    let meta = checked(fs::symlink_metadata(path), "PRIVATE_PATH_IO")?;
    // SAFETY: geteuid reads process identity and has no memory or mutation contract.
    let owner = unsafe { libc::geteuid() };
    require(
        !meta.file_type().is_symlink()
            && meta.uid() == owner
            && meta.mode() & 0o077 == 0
            && if directory {
                meta.is_dir()
            } else {
                meta.is_file()
            },
        "PRIVATE_PATH_REQUIRED",
    )?;
    Ok(meta)
}
fn inside(root: &Path, path: &Path, exists: bool) -> Result<()> {
    require(
        path.is_absolute()
            && path.starts_with(root)
            && path != root
            && path
                .components()
                .all(|p| matches!(p, Component::RootDir | Component::Normal(_))),
        "PATH_OUTSIDE_RUN",
    )?;
    let mut current = root.to_path_buf();
    let parts = checked(path.strip_prefix(root), "PATH_OUTSIDE_RUN")?;
    for component in parts.components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(meta) => {
                require(!meta.file_type().is_symlink(), "SYMLINK_REJECTED")?;
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound && !exists => break,
            Err(_) => return Err(Failure("PATH_IO")),
        }
    }
    if exists {
        require(
            checked(path.canonicalize(), "PATH_IO")? == path,
            "NONCANONICAL_PATH",
        )?;
    }
    Ok(())
}
fn read(path: &Path, maximum: usize, private: bool) -> Result<Vec<u8>> {
    if private {
        private_metadata(path, false)?;
    }
    let file = checked(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "FILE_IO",
    )?;
    let meta = checked(file.metadata(), "FILE_IO")?;
    require(meta.is_file() && meta.len() <= maximum as u64, "FILE_LIMIT")?;
    let mut bytes = Vec::new();
    checked(
        file.take((maximum + 1) as u64).read_to_end(&mut bytes),
        "FILE_IO",
    )?;
    require(bytes.len() <= maximum, "FILE_LIMIT")?;
    Ok(bytes)
}
fn json_file(path: &Path, maximum: usize) -> Result<Value> {
    checked(
        serde_json::from_slice(&read(path, maximum, true)?),
        "JSON_ENCODING",
    )
}
fn field<'a>(value: &'a Value, key: &str) -> Result<&'a str> {
    value
        .get(key)
        .and_then(Value::as_str)
        .ok_or(Failure("EVIDENCE_FIELD"))
}

#[derive(Clone, Copy, Deserialize, Serialize, PartialEq, Eq)]
#[serde(rename_all = "snake_case")]
enum Sample {
    Warmup,
    Measured,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Action {
    sample: Sample,
    sender_config: PathBuf,
    recipient_config: PathBuf,
    request_file: PathBuf,
    deadline_seconds: u64,
    depends_on: Option<usize>,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Plan {
    schema: String,
    run_directory: PathBuf,
    run_id: String,
    run_manifest_sha256: String,
    output_directory: PathBuf,
    poll_interval_ms: u64,
    max_polls_per_action: u32,
    artifact_timeout_ms: u64,
    max_exact_retries: u8,
    actions: Vec<Action>,
}
impl Plan {
    fn shape(&self) -> Result<()> {
        require(
            self.schema == "cec-wallet-end-to-end-plan-v1"
                && self.run_id.len() == 32
                && self
                    .run_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && ident(&self.run_manifest_sha256).is_ok()
                && !self.actions.is_empty()
                && self.actions.len() <= 16
                && (100..=5000).contains(&self.poll_interval_ms)
                && (1..=120).contains(&self.max_polls_per_action)
                && (100..=5000).contains(&self.artifact_timeout_ms)
                && self.max_exact_retries <= 2,
            "PLAN_LIMIT",
        )?;
        let mut measured = false;
        for (index, action) in self.actions.iter().enumerate() {
            require(
                (1..=120).contains(&action.deadline_seconds),
                "ACTION_DEADLINE_LIMIT",
            )?;
            if action.sample == Sample::Measured {
                measured = true;
            } else {
                require(!measured, "WARMUP_AFTER_MEASUREMENT")?;
            }
            if let Some(prior) = action.depends_on {
                require(prior < index, "DEPENDENCY_ORDER")?;
            }
        }
        require(measured, "MEASURED_ACTION_REQUIRED")
    }
}

// Mirror only the production CLI's private configuration shape. All monetary and
// engine verification is delegated to the production constructors below.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    schema: String,
    wallet_dir: PathBuf,
    keyring_dir: PathBuf,
    api_address: SocketAddr,
    engine_genesis_file: PathBuf,
    expected_engine_sha256: String,
    expected_config_hash: String,
    native_observer: PathBuf,
    crypto_profile: PathBuf,
    crypto_lock: PathBuf,
    verification_key: PathBuf,
    cargo_lock: PathBuf,
    history_cache: PathBuf,
    #[serde(default = "default_threads")]
    proof_threads: usize,
}
fn default_threads() -> usize {
    2
}
impl Config {
    fn bootstrap(&self) -> Result<ApplicationGenesis> {
        let profile = read(&self.crypto_profile, 1024 * 1024, true)?;
        let lock = read(&self.crypto_lock, 1024 * 1024, true)?;
        let key = read(&self.verification_key, 1024 * 1024, true)?;
        let cargo = read(&self.cargo_lock, 4 * 1024 * 1024, true)?;
        checked(
            ApplicationGenesis::load(
                &self.native_observer,
                &self.engine_genesis_file,
                ident(&self.expected_engine_sha256)?,
                ident(&self.expected_config_hash)?,
                ProfileArtifacts {
                    profile: Some(&profile),
                    lock: Some(&lock),
                    verification_key: Some(&key),
                    cargo_lock: Some(&cargo),
                },
            ),
            "TRUSTED_BOOTSTRAP_FAILED",
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PrivateRequest {
    address: String,
    amount: u64,
}
impl Drop for PrivateRequest {
    fn drop(&mut self) {
        self.address.zeroize();
        self.amount.zeroize();
    }
}
fn request(path: &Path, network: &Id) -> Result<(PaymentRequest, String)> {
    let bytes = Zeroizing::new(read(path, 1024, true)?);
    let value: PrivateRequest =
        checked(serde_json::from_slice(&bytes), "PRIVATE_REQUEST_ENCODING")?;
    let parsed = checked(
        PaymentRequest::from_address(&value.address, network, value.amount),
        "PRIVATE_REQUEST_INVALID",
    )?;
    Ok((parsed, sha(&bytes)))
}

struct Run {
    plan: Plan,
    configs: BTreeMap<PathBuf, Config>,
    requests: Vec<PaymentRequest>,
    private_request_hashes: Vec<String>,
    manifest: Value,
    genesis: ApplicationGenesis,
    // Cooperating benchmark drivers cannot overlap. This is deliberately not a
    // validator lifecycle lock; the external watchdog remains able to stop nodes.
    _lock: File,
}
fn pinned_file(run: &Path, manifest: &Value, path: &Path) -> Result<()> {
    inside(run, path, true)?;
    private_metadata(path, false)?;
    let name = checked(path.strip_prefix(run), "PATH_OUTSIDE_RUN")?
        .to_str()
        .ok_or(Failure("PATH_ENCODING"))?;
    let wanted = manifest["immutable_files_sha256"][name]
        .as_str()
        .ok_or(Failure("UNPINNED_TRUST_INPUT"))?;
    require(file_hash(path)? == wanted, "PINNED_TRUST_INPUT_CHANGED")
}
impl Run {
    fn stable_inputs(&self, index: usize) -> Result<()> {
        let action = &self.plan.actions[index];
        for path in [&action.sender_config, &action.recipient_config] {
            pinned_file(&self.plan.run_directory, &self.manifest, path)?;
        }
        let raw = Zeroizing::new(read(&action.request_file, 1024, true)?);
        require(
            sha(&raw) == self.private_request_hashes[index],
            "PRIVATE_REQUEST_CHANGED",
        )
    }
    fn load(path: &Path) -> Result<Self> {
        let plan: Plan = checked(
            serde_json::from_slice(&Zeroizing::new(read(path, MAX_PLAN, true)?)),
            "PLAN_ENCODING",
        )?;
        plan.shape()?;
        let project = checked(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .canonicalize(),
            "PROJECT_PATH",
        )?;
        let local = checked(project.join(".local").canonicalize(), "LOCAL_PATH")?;
        inside(&local, &plan.run_directory, true)?;
        private_metadata(&plan.run_directory, true)?;
        inside(&plan.run_directory, path, true)?;
        inside(&plan.run_directory, &plan.output_directory, false)?;
        let sentinel_path = plan.run_directory.join("RUN-SENTINEL.json");
        let sentinel = json_file(&sentinel_path, MAX_PLAN)?;
        require(
            field(&sentinel, "schema")? == "cec-lab-run-v0"
                && field(&sentinel, "run_id")? == plan.run_id
                && field(&sentinel, "canonical_path")?
                    == plan
                        .run_directory
                        .to_str()
                        .ok_or(Failure("PATH_ENCODING"))?,
            "RUN_SENTINEL_MISMATCH",
        )?;
        let manifest_path = plan.run_directory.join("manifest.json");
        let manifest = json_file(&manifest_path, 4 * 1024 * 1024)?;
        let actual = file_hash(&manifest_path)?;
        require(
            actual == plan.run_manifest_sha256
                && std::str::from_utf8(&read(
                    &plan.run_directory.join("manifest.sha256"),
                    128,
                    true,
                )?)
                .ok()
                .map(str::trim)
                    == Some(actual.as_str())
                && field(&manifest, "schema")? == "cec-lab-manifest-v0"
                && field(&manifest, "run_id")? == plan.run_id
                && field(&manifest, "canonical_path")? == field(&sentinel, "canonical_path")?
                && field(&manifest, "sentinel_sha256")? == file_hash(&sentinel_path)?,
            "RUN_MANIFEST_MISMATCH",
        )?;
        let lock = checked(
            OpenOptions::new()
                .read(true)
                .write(true)
                .create(true)
                .truncate(false)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(plan.run_directory.join("wallet-benchmark.lock")),
            "BENCHMARK_LOCK_IO",
        )?;
        private_metadata(&plan.run_directory.join("wallet-benchmark.lock"), false)?;
        checked(lock.try_lock(), "BENCHMARK_ALREADY_RUNNING")?;
        let mut configs = BTreeMap::new();
        for action in &plan.actions {
            inside(&plan.run_directory, &action.request_file, true)?;
            for path in [&action.sender_config, &action.recipient_config] {
                if configs.contains_key(path) {
                    continue;
                }
                pinned_file(&plan.run_directory, &manifest, path)?;
                let config: Config = checked(
                    serde_json::from_slice(&read(path, MAX_CONFIG, true)?),
                    "WALLET_CONFIG_ENCODING",
                )?;
                require(
                    config.schema == "cec-wallet-cli-v1"
                        && config.api_address.ip().is_loopback()
                        && config.api_address.port() != 0
                        && (1..=4).contains(&config.proof_threads),
                    "WALLET_CONFIG_INVALID",
                )?;
                require(
                    config.expected_engine_sha256 == field(&manifest, "engine_genesis_sha256")?
                        && config.expected_config_hash == field(&manifest, "config_hash_hex")?,
                    "WALLET_TRUST_IDENTITY",
                )?;
                for public in [
                    &config.engine_genesis_file,
                    &config.crypto_profile,
                    &config.crypto_lock,
                    &config.verification_key,
                    &config.cargo_lock,
                ] {
                    pinned_file(&plan.run_directory, &manifest, public)?;
                }
                inside(&plan.run_directory, &config.native_observer, true)?;
                private_metadata(&config.native_observer, false)?;
                let helper = manifest["binaries"]
                    .as_object()
                    .ok_or(Failure("RUN_BINARY_MANIFEST"))?
                    .values()
                    .find(|entry| {
                        entry["file"].as_str().is_some_and(|name| {
                            plan.run_directory.join(name) == config.native_observer
                        })
                    })
                    .ok_or(Failure("UNPINNED_NATIVE_HELPER"))?;
                require(
                    file_hash(&config.native_observer)? == field(helper, "sha256")?,
                    "NATIVE_HELPER_CHANGED",
                )?;
                for private in [&config.wallet_dir, &config.keyring_dir] {
                    inside(&plan.run_directory, private, true)?;
                    private_metadata(private, true)?;
                    require(
                        !plan.output_directory.starts_with(private)
                            && !private.starts_with(&plan.output_directory),
                        "TRACE_PRIVATE_OVERLAP",
                    )?;
                }
                inside(&plan.run_directory, &config.history_cache, false)?;
                require(
                    !plan.output_directory.starts_with(&config.history_cache)
                        && !config.history_cache.starts_with(&plan.output_directory),
                    "TRACE_CACHE_OVERLAP",
                )?;
                configs.insert(path.clone(), config);
            }
        }
        let first = configs.values().next().ok_or(Failure("NO_CONFIG"))?;
        let genesis = first.bootstrap()?;
        require(
            field(&manifest, "mode")? == mode_name(genesis.ledger().descriptor().mode()),
            "RUN_MODE_MISMATCH",
        )?;
        let (requests, private_request_hashes): (Vec<_>, Vec<_>) = plan
            .actions
            .iter()
            .map(|action| request(&action.request_file, &genesis.ledger().context().network))
            .collect::<Result<Vec<_>>>()?
            .into_iter()
            .unzip();
        for (index, action) in plan.actions.iter().enumerate() {
            require(
                configs[&action.sender_config].wallet_dir
                    != configs[&action.recipient_config].wallet_dir,
                "SELF_PAYMENT_UNSUPPORTED",
            )?;
            if let Some(prior) = action.depends_on {
                require(
                    configs[&action.sender_config].wallet_dir
                        == configs[&plan.actions[prior].recipient_config].wallet_dir
                        && requests[index]
                            .amount()
                            .checked_add(genesis.ledger().payment_context().fee)
                            .is_some_and(|total| total <= requests[prior].amount()),
                    "DEPENDENT_ACTION_MISMATCH",
                )?;
            }
        }
        Ok(Self {
            plan,
            configs,
            requests,
            private_request_hashes,
            manifest,
            genesis,
            _lock: lock,
        })
    }
}
fn mode_name(mode: Mode) -> &'static str {
    match mode {
        Mode::Cec => "cec",
        Mode::BftControl => "bft-control",
    }
}

fn safe_resources(manifest: &Value) -> BTreeMap<&'static str, Option<u64>> {
    [
        "proof_workers",
        "verification_workers",
        "node_proof_threads",
        "collector_workers",
        "max_pending",
        "max_per_peer",
        "request_timeout_ms",
    ]
    .into_iter()
    .map(|name| (name, manifest["resources"][name].as_u64()))
    .collect()
}

#[derive(Serialize)]
struct Poll {
    kind: &'static str,
    started_ns: u64,
    finished_ns: u64,
    result: String,
}
#[derive(Default, Serialize)]
struct Sizes {
    payment: Option<usize>,
    reserve_certificate: Option<usize>,
    publish_certificate: Option<usize>,
    receipt: Option<usize>,
}
#[derive(Serialize)]
struct Observation {
    sample: Sample,
    depends_on: Option<usize>,
    started_ns: Option<u64>,
    deadline_ns: Option<u64>,
    finished_ns: Option<u64>,
    outcome: &'static str,
    failure_code: Option<&'static str>,
    tx_id_hex: Option<String>,
    attempted: bool,
    exact_retries: u8,
    poll_count: u32,
    in_flight_command: Option<&'static str>,
    offsets_ns: BTreeMap<&'static str, Option<u64>>,
    commands: Vec<Value>,
    polls: Vec<Poll>,
    artifact_sha256: BTreeMap<&'static str, String>,
    artifact_bytes: Sizes,
    checkpoint: Option<Value>,
}
const OBSERVATIONS: [&str; 9] = [
    "pending_journal_complete",
    "admission_reported",
    "rc_strictly_verified",
    "pc_strictly_verified",
    "native_recipient_verified",
    "final_verified",
    "checkpoint_inclusion_verified",
    "target_notes_spendable",
    "dependent_input_consumption_verified",
];
impl Observation {
    fn new(action: &Action) -> Self {
        Self {
            sample: action.sample,
            depends_on: action.depends_on,
            started_ns: None,
            deadline_ns: None,
            finished_ns: None,
            outcome: "NOT_STARTED",
            failure_code: None,
            tx_id_hex: None,
            attempted: false,
            exact_retries: 0,
            poll_count: 0,
            in_flight_command: None,
            offsets_ns: OBSERVATIONS.into_iter().map(|name| (name, None)).collect(),
            commands: Vec::new(),
            polls: Vec::new(),
            artifact_sha256: BTreeMap::new(),
            artifact_bytes: Sizes::default(),
            checkpoint: None,
        }
    }
    fn mark(&mut self, key: &'static str, at: u64) {
        if let Some(slot) = self.offsets_ns.get_mut(key) {
            slot.get_or_insert(at);
        }
    }
    fn at(&self, key: &str) -> Option<u64> {
        self.offsets_ns.get(key).copied().flatten()
    }
    fn timely(&self, key: &str) -> bool {
        self.at(key)
            .zip(self.deadline_ns)
            .is_some_and(|(time, deadline)| time <= deadline)
    }
    fn remaining(&self, origin: Instant) -> Result<Duration> {
        let deadline = self.deadline_ns.ok_or(Failure("ACTION_NOT_STARTED"))?;
        let now = ns(origin);
        if now >= deadline {
            Err(Failure("OBSERVATION_DEADLINE"))
        } else {
            Ok(Duration::from_nanos(deadline - now))
        }
    }
}

#[derive(Serialize)]
struct Trace {
    schema: &'static str,
    state: &'static str,
    clock: &'static str,
    run_id: String,
    run_manifest_sha256: String,
    mode: &'static str,
    provenance: Value,
    bounds: Value,
    setup_commands: Vec<Value>,
    initial_empty_wallet_checks: Vec<usize>,
    actions: Vec<Observation>,
    summary: Option<Value>,
}
struct Writer {
    directory: PathBuf,
}
impl Writer {
    fn new(path: &Path) -> Result<Self> {
        let parent = path.parent().ok_or(Failure("TRACE_PATH"))?;
        private_metadata(parent, true)?;
        checked(
            fs::DirBuilder::new().mode(0o700).create(path),
            "TRACE_DIRECTORY_MUST_BE_NEW",
        )?;
        Ok(Self {
            directory: path.into(),
        })
    }
    fn save(&self, trace: &Trace) -> Result<()> {
        let bytes = checked(serde_json::to_vec_pretty(trace), "TRACE_ENCODING")?;
        require(bytes.len() <= MAX_TRACE, "TRACE_LIMIT")?;
        let temporary = self.directory.join("trace.next");
        let mut file = checked(
            OpenOptions::new()
                .write(true)
                .create_new(true)
                .mode(0o600)
                .custom_flags(libc::O_NOFOLLOW)
                .open(&temporary),
            "TRACE_IO",
        )?;
        checked(file.write_all(&bytes), "TRACE_IO")?;
        checked(file.sync_all(), "TRACE_IO")?;
        checked(
            fs::rename(&temporary, self.directory.join("trace.json")),
            "TRACE_IO",
        )?;
        checked(
            File::open(&self.directory).and_then(|file| file.sync_all()),
            "TRACE_IO",
        )
    }
}
fn provenance() -> Result<Value> {
    let sources = [
        (
            "examples/end_to_end.rs",
            include_bytes!("end_to_end.rs").as_slice(),
        ),
        (
            "cec-wallet/src/lib.rs",
            include_bytes!("../src/lib.rs").as_slice(),
        ),
        (
            "cec-wallet/src/cli.rs",
            include_bytes!("../src/cli.rs").as_slice(),
        ),
        (
            "cec-wallet/src/timings.rs",
            include_bytes!("../src/timings.rs").as_slice(),
        ),
        (
            "cec-wallet/src/secret_store.rs",
            include_bytes!("../src/secret_store.rs").as_slice(),
        ),
        (
            "cec-crypto/src/lib.rs",
            include_bytes!("../../cec-crypto/src/lib.rs").as_slice(),
        ),
        (
            "cec-crypto/src/timings.rs",
            include_bytes!("../../cec-crypto/src/timings.rs").as_slice(),
        ),
        (
            "cec-ledger/src/lib.rs",
            include_bytes!("../../cec-ledger/src/lib.rs").as_slice(),
        ),
        (
            "cec-core/src/certificate.rs",
            include_bytes!("../../cec-core/src/certificate.rs").as_slice(),
        ),
        (
            "cec-abci/src/genesis.rs",
            include_bytes!("../../cec-abci/src/genesis.rs").as_slice(),
        ),
        (
            "cec-abci/src/observer.rs",
            include_bytes!("../../cec-abci/src/observer.rs").as_slice(),
        ),
        (
            "cec-api/src/http.rs",
            include_bytes!("../../cec-api/src/http.rs").as_slice(),
        ),
        (
            "Cargo.lock",
            include_bytes!("../../../Cargo.lock").as_slice(),
        ),
        (
            "Cargo.toml",
            include_bytes!("../../../Cargo.toml").as_slice(),
        ),
        (
            "cec-wallet/Cargo.toml",
            include_bytes!("../Cargo.toml").as_slice(),
        ),
        (
            "crypto-profile.json",
            include_bytes!("../../../artifacts/crypto-profile.json").as_slice(),
        ),
        (
            "crypto-lock.json",
            include_bytes!("../../../artifacts/crypto-lock.json").as_slice(),
        ),
    ];
    Ok(
        json!({"executing_binary_sha256":file_hash(Path::new("/proc/self/exe"))?,
        "embedded_source_sha256": sources.into_iter().map(|(name, bytes)| (name, sha(bytes))).collect::<BTreeMap<_,_>>(),
        "compiler_and_features":"recorded_by_external_locked_build_manifest"}),
    )
}

fn args(
    command: &str,
    config: &Path,
    request_path: Option<&Path>,
    tx: Option<&Id>,
) -> Result<Vec<String>> {
    let mut out = vec![
        command.to_owned(),
        "--config".into(),
        config.to_str().ok_or(Failure("PATH_ENCODING"))?.to_owned(),
    ];
    if let Some(path) = request_path {
        out.extend([
            "--request".into(),
            path.to_str().ok_or(Failure("PATH_ENCODING"))?.to_owned(),
        ]);
    }
    if let Some(tx) = tx {
        out.extend(["--tx-id".into(), hex::encode(tx)]);
    }
    Ok(out)
}
fn command(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
    name: &'static str,
    values: &[String],
) -> Result<std::result::Result<cli::Outcome, cli::CliError>> {
    run.stable_inputs(index)?;
    trace.actions[index].remaining(origin)?;
    trace.actions[index].in_flight_command = Some(name);
    if name == "send" {
        trace.actions[index].attempted = true;
    }
    writer.save(trace)?;
    let mut timings = CommandTimings::new(origin);
    let result = cli::run_with_timings(values, &mut timings);
    let observation = &mut trace.actions[index];
    observation.in_flight_command = None;
    if let Some(tx) = timings.tx_id() {
        let encoded = hex::encode(tx);
        if let Some(wanted) = &observation.tx_id_hex {
            require(wanted == &encoded, "COMMAND_TX_MISMATCH")?;
        } else {
            observation.tx_id_hex = Some(encoded);
        }
    }
    let value = checked(timings.public_json(), "SAFE_TIMING_ENCODING")?;
    if name == "send"
        && let Some(time) = value["offsets_ns"]["wallet_journal_sync_complete"].as_u64()
    {
        observation.mark("pending_journal_complete", time);
    }
    if matches!(name, "send" | "retry")
        && result
            .as_ref()
            .is_ok_and(|r| r.value["admission_reported"] == true)
    {
        let time = value["offsets_ns"]["submit_request_complete"]
            .as_u64()
            .ok_or(Failure("MISSING_SUBMIT_CLOCK"))?;
        observation.mark("admission_reported", time);
    }
    if name == "receive" && result.as_ref().is_ok_and(|r| r.exit_code == 0) {
        let time = value["offsets_ns"]["recipient_verification_complete"]
            .as_u64()
            .ok_or(Failure("MISSING_RECIPIENT_CLOCK"))?;
        observation.mark("native_recipient_verified", time);
        observation.mark("final_verified", time);
    }
    observation.commands.push(value);
    writer.save(trace)?;
    Ok(result)
}

enum History {
    Genesis,
    Checkpoints(Box<VerifiedReplay>),
}
impl History {
    fn ledger<'a>(&'a self, genesis: &'a ApplicationGenesis) -> &'a Ledger {
        match self {
            Self::Genesis => genesis.ledger(),
            Self::Checkpoints(replay) => replay.ledger(),
        }
    }
    fn scan(&self, wallet: &mut Wallet, genesis: &ApplicationGenesis) -> Result<()> {
        match self {
            Self::Genesis => checked(
                wallet.initialize_genesis(
                    &genesis.crypto(),
                    genesis.ledger(),
                    genesis.ledger().genesis_hash(),
                ),
                "WALLET_GENESIS_SCAN",
            ),
            Self::Checkpoints(replay) => {
                checked(wallet.scan(&genesis.crypto(), replay), "WALLET_SIGNED_SCAN")
            }
        }
    }
}
fn history(config: &Config, genesis: &ApplicationGenesis, height: u64) -> Result<(History, File)> {
    require(height <= MAX_HEIGHT, "HISTORY_LIMIT")?;
    private_metadata(&config.history_cache, true)?;
    let path = config.history_cache.join("cache.lock");
    private_metadata(&path, false)?;
    let cache_lock = checked(
        OpenOptions::new()
            .read(true)
            .write(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "CACHE_LOCK_IO",
    )?;
    checked(cache_lock.try_lock(), "CACHE_ALREADY_OPEN")?;
    let mut total = 0usize;
    for h in 1..=height {
        for (name, max) in [
            (format!("block-{h}.json"), 16 * 1024 * 1024),
            (format!("commit-{h}.json"), 4 * 1024 * 1024),
        ] {
            total = total
                .checked_add(read(&config.history_cache.join(name), max, true)?.len())
                .ok_or(Failure("HISTORY_LIMIT"))?;
            require(total <= MAX_HISTORY, "HISTORY_LIMIT")?;
        }
    }
    let verified = if height == 0 {
        History::Genesis
    } else {
        History::Checkpoints(Box::new(checked(
            VerifiedReplay::replay(
                genesis,
                &config.native_observer,
                &config.engine_genesis_file,
                &config.history_cache,
                height,
            ),
            "INDEPENDENT_NATIVE_REPLAY",
        )?))
    };
    Ok((verified, cache_lock))
}
fn height(outcome: &cli::Outcome) -> Result<u64> {
    require(outcome.exit_code == 0, "SCAN_FAILED")?;
    outcome.value["height"]
        .as_u64()
        .ok_or(Failure("SCAN_HEIGHT"))
}
fn inspect_target(
    config: &Config,
    genesis: &ApplicationGenesis,
    at_height: u64,
    tx: &Id,
    requested: &PaymentRequest,
    original: &[u8],
    origin: Instant,
) -> Result<(Option<Value>, bool, u64, u64)> {
    let (verified, _lock) = history(config, genesis, at_height)?;
    let ledger = verified.ledger(genesis);
    let inclusion = if let Some((committed_height, position)) = ledger.applied().get(tx) {
        let entry = ledger
            .committed_payments()
            .iter()
            .find(|entry| entry.payment().tx_id() == tx)
            .ok_or(Failure("COMMITTED_PAYMENT_MISSING"))?;
        require(
            entry.payment().bytes() == original,
            "COMMITTED_PAYMENT_BYTES_CHANGED",
        )?;
        let History::Checkpoints(replay) = &verified else {
            return Err(Failure("PAYMENT_AT_GENESIS"));
        };
        let block = replay
            .blocks()
            .iter()
            .find(|block| block.height == *committed_height)
            .ok_or(Failure("COMMITTED_BLOCK_MISSING"))?;
        Some(
            json!({"height":committed_height,"entry_index":position,"verified_tip_height":ledger.height(),
            "native_block_hash_hex":hex::encode(block.block_hash),"block_file_sha256":hex::encode(block.block_file_sha256),
            "commit_file_sha256":hex::encode(block.commit_file_sha256),"state_hash_hex":hex::encode(block.state_hash)}),
        )
    } else {
        None
    };
    let inclusion_at = ns(origin);
    let mut wallet = checked(
        Wallet::open(&config.wallet_dir, &config.keyring_dir),
        "WALLET_OPEN",
    )?;
    verified.scan(&mut wallet, genesis)?;
    let spendable = checked(
        wallet.received_spendability(tx, requested),
        "TARGET_NOTE_VALIDATION",
    )?;
    Ok((inclusion, spendable, inclusion_at, ns(origin)))
}
fn original_payment(config: &Config, tx: &Id) -> Result<Vec<u8>> {
    let wallet = checked(
        Wallet::open(&config.wallet_dir, &config.keyring_dir),
        "WALLET_OPEN",
    )?;
    let submission = checked(wallet.retry(tx), "EXACT_JOURNAL_BYTES_UNAVAILABLE")?;
    require(submission.tx_id() == tx, "JOURNAL_TX_MISMATCH")?;
    Ok(submission.bytes().to_vec())
}
fn retryable(error: &cli::CliError) -> bool {
    matches!(
        error,
        cli::CliError::Api(Code::Unavailable | Code::Busy | Code::NotFound | Code::NotReady)
    )
}

fn awaiting_control_inclusion(mode: Mode, error: &cli::CliError, command_trace: &Value) -> bool {
    // The production control branch marks these stages immediately around
    // receive_checkpointed. Its only Receipt error is absent applied(tx).
    // Earlier Receipt failures during history/cached receipt validation do not
    // reach this marker and must never be demoted to pending.
    mode == Mode::BftControl
        && matches!(
            error,
            cli::CliError::Wallet(cec_wallet::WalletError::Receipt)
        )
        && command_trace["command"].as_str() == Some("receive")
        && command_trace["offsets_ns"]["verified_history_sync_complete"]
            .as_u64()
            .is_some()
        && command_trace["offsets_ns"]["recipient_verification_started"]
            .as_u64()
            .is_some()
        && command_trace["offsets_ns"]["recipient_verification_complete"].is_null()
}

fn api_poll(
    run: &Run,
    observation: &mut Observation,
    origin: Instant,
    address: SocketAddr,
    request: &Request,
    kind: &'static str,
) -> Result<Option<Value>> {
    let timeout = observation
        .remaining(origin)?
        .min(Duration::from_millis(run.plan.artifact_timeout_ms));
    let start = ns(origin);
    let result =
        post_blocking(address, request, MAX_RESPONSE, timeout).and_then(|r| r.into_result());
    let finish = ns(origin);
    let label = result
        .as_ref()
        .map(|_| "RESPONSE".to_owned())
        .unwrap_or_else(|code| code.to_string());
    observation.polls.push(Poll {
        kind,
        started_ns: start,
        finished_ns: finish,
        result: label,
    });
    match result {
        Ok(value) => Ok(Some(value)),
        Err(Code::Unavailable | Code::Busy | Code::NotReady | Code::NotFound) => Ok(None),
        Err(_) => Err(Failure("API_EVIDENCE_REJECTED")),
    }
}
fn artifact(value: &Value, tx: &Id, kind: &str, limit: usize) -> Result<Vec<u8>> {
    require(
        ident(field(value, "tx_id_hex")?)? == *tx && field(value, "kind")? == kind,
        "ARTIFACT_IDENTITY",
    )?;
    checked(
        cec_api::decode(field(value, "artifact_b64")?, limit),
        "ARTIFACT_ENCODING",
    )
}
fn certificates(
    run: &Run,
    observation: &mut Observation,
    origin: Instant,
    address: SocketAddr,
    tx: &Id,
    original: &[u8],
) -> Result<()> {
    let ledger = run.genesis.ledger();
    let roster = ledger.descriptor().roster();
    if observation.at("rc_strictly_verified").is_none()
        && let Some(value) = api_poll(
            run,
            observation,
            origin,
            address,
            &Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind: ArtifactKind::ReservationCertificate,
            },
            "reservation_certificate",
        )?
    {
        let raw = artifact(
            &value,
            tx,
            "reservation_certificate",
            checked(Certificate::max_size(roster), "CERTIFICATE_LIMIT")?,
        )?;
        let decoded = checked(
            Certificate::decode(&raw, roster),
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        let certificate = checked(
            decoded.verify(&ledger.context(), roster),
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        require(
            certificate.tx_id() == *tx && certificate.phase() == Phase::Reserve,
            "INVALID_RESERVATION_CERTIFICATE",
        )?;
        observation.mark("rc_strictly_verified", ns(origin));
        observation.artifact_bytes.reserve_certificate = Some(raw.len());
        observation
            .artifact_sha256
            .insert("reserve_certificate", sha(&raw));
    }
    if observation.at("pc_strictly_verified").is_none()
        && let Some(value) = api_poll(
            run,
            observation,
            origin,
            address,
            &Request::GetArtifact {
                tx_id_hex: hex::encode(tx),
                kind: ArtifactKind::Receipt,
            },
            "receipt",
        )?
    {
        let raw = artifact(
            &value,
            tx,
            "receipt",
            ledger.descriptor().limits().max_frame_bytes,
        )?;
        let receipt = checked(
            Receipt::decode(
                &raw,
                &ledger.context(),
                roster,
                ledger.descriptor().limits().max_transaction_bytes,
            ),
            "INVALID_RECEIPT_CERTIFICATES",
        )?;
        require(receipt.payment == original, "RECEIPT_PAYMENT_CHANGED")?;
        let at = ns(origin);
        observation.mark("rc_strictly_verified", at);
        observation.mark("pc_strictly_verified", at);
        let rc = checked(
            receipt.reserve.certificate().encode(),
            "CERTIFICATE_ENCODING",
        )?;
        let pc = checked(
            receipt.publish.certificate().encode(),
            "CERTIFICATE_ENCODING",
        )?;
        observation.artifact_bytes.reserve_certificate = Some(rc.len());
        observation.artifact_bytes.publish_certificate = Some(pc.len());
        observation.artifact_bytes.receipt = Some(raw.len());
        observation
            .artifact_sha256
            .insert("reserve_certificate", sha(&rc));
        observation
            .artifact_sha256
            .insert("publish_certificate", sha(&pc));
        observation.artifact_sha256.insert("receipt", sha(&raw));
    }
    Ok(())
}

fn setup(run: &Run, trace: &mut Trace, writer: &Writer, origin: Instant) -> Result<()> {
    // Only dependency senders need an initially-unfunded check. Raw balances are
    // inspected in-process and discarded, never copied into the public trace.
    let mut checked_wallets = BTreeSet::new();
    for (index, action) in run
        .plan
        .actions
        .iter()
        .enumerate()
        .filter(|(_, action)| action.depends_on.is_some())
    {
        let config = &run.configs[&action.sender_config];
        if !checked_wallets.insert(&config.wallet_dir) {
            continue;
        }
        let mut timings = CommandTimings::new(origin);
        let result = cli::run_with_timings(
            &args("status", &action.sender_config, None, None)?,
            &mut timings,
        );
        trace
            .setup_commands
            .push(checked(timings.public_json(), "SAFE_TIMING_ENCODING")?);
        writer.save(trace)?;
        let result = checked(result, "DEPENDENT_INITIAL_SCAN_FAILED")?;
        require(
            result.exit_code == 0
                && [
                    "SPENDABLE",
                    "FINAL_NOT_YET_SPENDABLE",
                    "PENDING",
                    "GUARDED_SEED_RECOVERY",
                ]
                .into_iter()
                .all(|key| result.value["balances_atomic"][key].as_str() == Some("0"))
                && result.value["pending_tx_ids"]
                    .as_array()
                    .is_some_and(Vec::is_empty),
            "DEPENDENT_WALLET_NOT_INITIALLY_EMPTY",
        )?;
        trace.initial_empty_wallet_checks.push(index);
        writer.save(trace)?;
    }
    Ok(())
}

fn dependency_ready(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
) -> Result<Option<Id>> {
    let action = &run.plan.actions[index];
    let Some(prior) = action.depends_on else {
        return Ok(None);
    };
    require(
        trace.actions[prior].outcome == "PASS",
        "DEPENDENCY_UNREACHED",
    )?;
    let tx = ident(
        trace.actions[prior]
            .tx_id_hex
            .as_deref()
            .ok_or(Failure("DEPENDENCY_UNREACHED"))?,
    )?;
    let source = &run.configs[&run.plan.actions[prior].sender_config];
    let original = original_payment(source, &tx)?;
    let result = command(
        run,
        trace,
        writer,
        origin,
        index,
        "scan",
        &args("scan", &action.sender_config, None, None)?,
    )?;
    let at_height = height(&checked(result, "DEPENDENT_SCAN_FAILED")?)?;
    let config = &run.configs[&action.sender_config];
    let (_, spendable, _, _) = inspect_target(
        config,
        &run.genesis,
        at_height,
        &tx,
        &run.requests[prior],
        &original,
        origin,
    )?;
    require(spendable, "DEPENDENT_TARGET_NOT_SPENDABLE")?;
    let (verified, _lock) = history(config, &run.genesis, at_height)?;
    let mut wallet = checked(
        Wallet::open(&config.wallet_dir, &config.keyring_dir),
        "WALLET_OPEN",
    )?;
    verified.scan(&mut wallet, &run.genesis)?;
    let balances = checked(wallet.balances(), "WALLET_BALANCE_CHECK")?;
    // Exact target validation above establishes which notes are eligible. This
    // additional equality excludes any *other* positive-value spending source.
    require(
        balances.spendable == u128::from(run.requests[prior].amount())
            && balances.final_not_yet_spendable == 0
            && balances.pending == 0
            && balances.guarded == 0
            && wallet.pending_ids().next().is_none(),
        "DEPENDENT_OTHER_FUNDS_OR_HISTORY",
    )?;
    Ok(Some(tx))
}

fn observe_once(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
    tx: &Id,
    original: &[u8],
) -> Result<bool> {
    let action = &run.plan.actions[index];
    let source = &run.configs[&action.sender_config];
    let recipient = &run.configs[&action.recipient_config];
    let mode = run.genesis.ledger().descriptor().mode();
    trace.actions[index].remaining(origin)?;
    trace.actions[index].poll_count += 1;
    if mode == Mode::Cec {
        certificates(
            run,
            &mut trace.actions[index],
            origin,
            source.api_address,
            tx,
            original,
        )?;
        writer.save(trace)?;
    }
    // Both modes observe the production recipient operation before the
    // same additional checkpoint/target-eligibility inspection. In control
    // mode an as-yet absent target is pending only at the exact proven
    // receive_checkpointed boundary below.
    if (mode == Mode::BftControl || trace.actions[index].at("pc_strictly_verified").is_some())
        && trace.actions[index]
            .at("native_recipient_verified")
            .is_none()
    {
        let result = command(
            run,
            trace,
            writer,
            origin,
            index,
            "receive",
            &args(
                "receive",
                &action.recipient_config,
                Some(&action.request_file),
                Some(tx),
            )?,
        )?;
        if let Err(error) = result
            && !retryable(&error)
            && !awaiting_control_inclusion(
                mode,
                &error,
                trace.actions[index]
                    .commands
                    .last()
                    .ok_or(Failure("MISSING_COMMAND_TRACE"))?,
            )
        {
            return Err(Failure("NATIVE_RECIPIENT_REJECTED"));
        }
    }
    let result = command(
        run,
        trace,
        writer,
        origin,
        index,
        "scan",
        &args("scan", &action.recipient_config, None, None)?,
    )?;
    match result {
        Ok(scanned) => {
            let (inclusion, spendable, included_at, spendable_at) = inspect_target(
                recipient,
                &run.genesis,
                height(&scanned)?,
                tx,
                &run.requests[index],
                original,
                origin,
            )?;
            if let Some(inclusion) = inclusion {
                trace.actions[index].mark("checkpoint_inclusion_verified", included_at);
                trace.actions[index].checkpoint.get_or_insert(inclusion);
                // The independent replay has verified the exact payment and
                // signed block. In the control, this is finality (spec 12.2),
                // even if a prior receive poll preceded the block's arrival.
                if mode == Mode::BftControl {
                    trace.actions[index].mark("final_verified", included_at);
                }
            }
            if spendable {
                trace.actions[index].mark("target_notes_spendable", spendable_at);
                // received_spendability includes receive_checkpointed and
                // exact recipient/value plus commitment/witness validation.
                if mode == Mode::BftControl {
                    trace.actions[index].mark("native_recipient_verified", spendable_at);
                }
            }
        }
        Err(error) if retryable(&error) => {}
        Err(_) => return Err(Failure("SIGNED_SCAN_REJECTED")),
    }
    writer.save(trace)?;
    if [
        "final_verified",
        "checkpoint_inclusion_verified",
        "target_notes_spendable",
    ]
    .into_iter()
    .all(|key| trace.actions[index].timely(key))
    {
        trace.actions[index].outcome = "PASS";
        return Ok(true);
    }
    Ok(false)
}

fn perform(
    run: &Run,
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
) -> Result<()> {
    let action = &run.plan.actions[index];
    let source = &run.configs[&action.sender_config];
    let dependency = dependency_ready(run, trace, writer, origin, index)?;
    let result = command(
        run,
        trace,
        writer,
        origin,
        index,
        "send",
        &args(
            "send",
            &action.sender_config,
            Some(&action.request_file),
            None,
        )?,
    )?;
    let sent = checked(result, "LOCAL_SEND_REJECTED")?;
    let tx = ident(
        trace.actions[index]
            .tx_id_hex
            .as_deref()
            .ok_or(Failure("SEND_WITHOUT_TX_ID"))?,
    )?;
    require(
        field(&sent.value, "tx_id_hex")? == hex::encode(tx),
        "SEND_TX_MISMATCH",
    )?;
    let original = original_payment(source, &tx)?;
    trace.actions[index].artifact_bytes.payment = Some(original.len());
    trace.actions[index]
        .artifact_sha256
        .insert("payment", sha(&original));
    if let Some(prior_tx) = dependency {
        let prior = action.depends_on.ok_or(Failure("DEPENDENCY_ORDER"))?;
        // Send itself synchronizes to a potentially newer tip; use a fresh
        // independently signed scan, never rewind to the pre-send snapshot.
        let scan = command(
            run,
            trace,
            writer,
            origin,
            index,
            "scan",
            &args("scan", &action.sender_config, None, None)?,
        )?;
        let (verified, _lock) = history(
            source,
            &run.genesis,
            height(&checked(scan, "DEPENDENT_SCAN_FAILED")?)?,
        )?;
        let mut wallet = checked(
            Wallet::open(&source.wallet_dir, &source.keyring_dir),
            "WALLET_OPEN",
        )?;
        verified.scan(&mut wallet, &run.genesis)?;
        require(
            checked(
                wallet.received_spent_by(
                    &run.genesis.crypto(),
                    &prior_tx,
                    &run.requests[prior],
                    &tx,
                ),
                "DEPENDENT_JOURNAL_CORRELATION",
            )?,
            "DEPENDENT_INPUT_NOT_CONSUMED",
        )?;
        trace.actions[index].mark("dependent_input_consumption_verified", ns(origin));
    }
    writer.save(trace)?;
    if trace.actions[index].at("admission_reported").is_none() {
        for _ in 0..run.plan.max_exact_retries {
            trace.actions[index].remaining(origin)?;
            require(
                original_payment(source, &tx)? == original,
                "RETRY_BYTES_CHANGED",
            )?;
            trace.actions[index].exact_retries += 1;
            let _ = command(
                run,
                trace,
                writer,
                origin,
                index,
                "retry",
                &args("retry", &action.sender_config, None, Some(&tx))?,
            )?;
            require(
                original_payment(source, &tx)? == original,
                "RETRY_BYTES_CHANGED",
            )?;
            if trace.actions[index].at("admission_reported").is_some() {
                break;
            }
        }
    }
    for _ in 0..run.plan.max_polls_per_action {
        if observe_once(run, trace, writer, origin, index, &tx, &original)? {
            return Ok(());
        }
        let remaining = trace.actions[index].remaining(origin)?;
        thread::sleep(remaining.min(Duration::from_millis(run.plan.poll_interval_ms)));
    }
    Err(Failure("OBSERVATION_POLL_LIMIT"))
}

fn quantiles(mut values: Vec<u64>) -> Value {
    values.sort_unstable();
    let nth = |percent: usize| -> Option<u64> {
        if values.is_empty() {
            None
        } else {
            Some(values[(values.len() * percent).div_ceil(100) - 1])
        }
    };
    json!({"samples":values.len(),"median_ns":nth(50),"p95_ns":nth(95),"p99_ns":nth(99),"raw_ns":values})
}
fn command_offset(action: &Observation, name: &str, stage: &str) -> Option<u64> {
    action
        .commands
        .iter()
        .find(|value| value["command"].as_str() == Some(name))?["offsets_ns"][stage]
        .as_u64()
}
fn sample_summary(actions: &[Observation], kind: Sample) -> Value {
    let selected = actions
        .iter()
        .filter(|action| action.sample == kind)
        .collect::<Vec<_>>();
    let start = selected.iter().filter_map(|a| a.started_ns).min();
    let end = selected.iter().filter_map(|a| a.finished_ns).max();
    let interval = start.zip(end).and_then(|(s, e)| e.checked_sub(s));
    let mut metrics = BTreeMap::new();
    for (label, begin, finish) in [
        (
            "wallet_prepare",
            "wallet_prepare_started",
            "wallet_prepare_complete",
        ),
        (
            "native_unsigned_build",
            "native_unsigned_started",
            "native_unsigned_complete",
        ),
        (
            "native_proof",
            "native_proof_started",
            "native_proof_complete",
        ),
        (
            "native_authorization",
            "native_authorization_started",
            "native_authorization_complete",
        ),
    ] {
        let values = selected
            .iter()
            .filter_map(|a| {
                let first = command_offset(a, "send", begin)?;
                let last = command_offset(a, "send", finish)?;
                if last > a.deadline_ns? {
                    None
                } else {
                    last.checked_sub(first)
                }
            })
            .collect();
        metrics.insert(label, quantiles(values));
    }
    for (label, finish) in [
        ("submit_to_rc", "rc_strictly_verified"),
        ("submit_to_pc", "pc_strictly_verified"),
        ("submit_to_recipient", "native_recipient_verified"),
        ("submit_to_final", "final_verified"),
        ("submit_to_checkpoint", "checkpoint_inclusion_verified"),
        ("submit_to_spendable", "target_notes_spendable"),
    ] {
        let values = selected
            .iter()
            .filter_map(|a| {
                if !a.timely(finish) {
                    return None;
                }
                a.at(finish)?
                    .checked_sub(command_offset(a, "send", "submit_request_started")?)
            })
            .collect();
        metrics.insert(label, quantiles(values));
    }
    let count = |stage: &str| selected.iter().filter(|a| a.timely(stage)).count();
    let checkpointed = count("checkpoint_inclusion_verified");
    json!({"planned":selected.len(),"attempted":selected.iter().filter(|a| a.attempted).count(),
        "locally_rejected":selected.iter().filter(|a| a.outcome == "LOCAL_REJECTED").count(),
        "admission_reported":count("admission_reported"),"reserved":count("rc_strictly_verified"),
        "pc_observed":count("pc_strictly_verified"),"final":count("final_verified"),"checkpointed":checkpointed,
        "spendable":count("target_notes_spendable"),"passed":selected.iter().filter(|a| a.outcome == "PASS").count(),
        "invalid":selected.iter().filter(|a| a.outcome == "INVALID_EVIDENCE").count(),
        "stalled":selected.iter().filter(|a| a.outcome == "POLL_LIMIT").count(),
        "timed_out":selected.iter().filter(|a| a.outcome == "TIMED_OUT").count(),
        "still_pending":selected.iter().filter(|a| a.tx_id_hex.is_some() && !a.timely("checkpoint_inclusion_verified")).count(),
        "not_attempted":selected.iter().filter(|a| !a.attempted).count(),"observation_interval_ns":interval,
        "closed_loop_checkpointed_per_second": interval.filter(|v| *v > 0).map(|v| checkpointed as f64 * 1e9 / v as f64),
        "quantile_method":"nearest_rank","latencies":metrics,
        "open_loop_throughput":null,"drain_time_ns":null,"network_bytes":null,"backlog_growth":null})
}

fn execute(path: &Path, origin: Instant) -> Result<bool> {
    let run = Run::load(path)?;
    let writer = Writer::new(&run.plan.output_directory)?;
    let mut trace = Trace {
        schema: "cec-wallet-end-to-end-trace-v1",
        state: "SETUP",
        clock: "single-process-Instant-origin-nanoseconds",
        run_id: run.plan.run_id.clone(),
        run_manifest_sha256: run.plan.run_manifest_sha256.clone(),
        mode: mode_name(run.genesis.ledger().descriptor().mode()),
        provenance: provenance()?,
        bounds: json!({"poll_interval_ms":run.plan.poll_interval_ms,
            "max_polls_per_action":run.plan.max_polls_per_action,"artifact_timeout_ms":run.plan.artifact_timeout_ms,
            "max_exact_retries":run.plan.max_exact_retries,"action_deadlines_seconds":run.plan.actions.iter().map(|a|a.deadline_seconds).collect::<Vec<_>>(),
            "max_history_height":MAX_HEIGHT,"max_history_bytes":MAX_HISTORY,"production_cli_http_timeout_seconds":90,
            "deadline_semantics":"dispatch-and-observation-boundary; in-flight durable commands finish; late events remain censored",
            "declared_resources": safe_resources(&run.manifest), "status_is_finality":false,
            "single_writer_workload_required":true,"extra_signed_replay_for_target_eligibility":true}),
        setup_commands: Vec::new(),
        initial_empty_wallet_checks: Vec::new(),
        actions: run.plan.actions.iter().map(Observation::new).collect(),
        summary: None,
    };
    writer.save(&trace)?;
    if let Err(error) = setup(&run, &mut trace, &writer, origin) {
        trace.state = "SETUP_FAILED";
        for action in &mut trace.actions {
            action.failure_code = Some(error.0);
        }
        writer.save(&trace)?;
        return Ok(false);
    }
    trace.state = "RUNNING";
    for (index, action) in run.plan.actions.iter().enumerate() {
        let start = ns(origin);
        trace.actions[index].started_ns = Some(start);
        trace.actions[index].deadline_ns =
            Some(start.saturating_add(action.deadline_seconds * 1_000_000_000));
        trace.actions[index].outcome = "RUNNING";
        writer.save(&trace)?;
        if let Err(error) = perform(&run, &mut trace, &writer, origin, index) {
            let observation = &mut trace.actions[index];
            observation.failure_code = Some(error.0);
            observation.outcome = match error.0 {
                "OBSERVATION_DEADLINE" => "TIMED_OUT",
                "OBSERVATION_POLL_LIMIT" => "POLL_LIMIT",
                "LOCAL_SEND_REJECTED" if observation.tx_id_hex.is_none() => "LOCAL_REJECTED",
                "DEPENDENCY_UNREACHED" => "DEPENDENCY_UNREACHED",
                "INVALID_RESERVATION_CERTIFICATE"
                | "INVALID_RECEIPT_CERTIFICATES"
                | "NATIVE_RECIPIENT_REJECTED"
                | "SIGNED_SCAN_REJECTED"
                | "COMMITTED_PAYMENT_BYTES_CHANGED"
                | "TARGET_NOTE_VALIDATION" => "INVALID_EVIDENCE",
                _ => "FAILED",
            };
        }
        trace.actions[index].finished_ns = Some(ns(origin));
        writer.save(&trace)?;
    }
    let passed = trace.actions.iter().all(|action| action.outcome == "PASS");
    trace.state = if passed { "PASS" } else { "INCOMPLETE" };
    trace.summary = Some(json!({"scope":"bounded_closed_loop_wallet_driver_only",
        "warmup":sample_summary(&trace.actions, Sample::Warmup),"measured":sample_summary(&trace.actions, Sample::Measured)}));
    writer.save(&trace)?;
    Ok(passed)
}

fn main() -> ExitCode {
    let origin = Instant::now();
    std::panic::set_hook(Box::new(|_| eprintln!("END_TO_END_DRIVER_PANIC_REDACTED")));
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    if args.len() != 2 || args[0] != "--plan" {
        eprintln!("END_TO_END_PRIVATE_PLAN_REQUIRED");
        return ExitCode::FAILURE;
    }
    match execute(Path::new(&args[1]), origin) {
        Ok(true) => {
            println!("END_TO_END_PASS");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            eprintln!("END_TO_END_INCOMPLETE_TRACE_PRESERVED");
            ExitCode::FAILURE
        }
        Err(error) => {
            eprintln!("END_TO_END_{}", error.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn plan_value() -> Value {
        json!({"schema":"cec-wallet-end-to-end-plan-v1", "run_directory":"/public-synthetic/run",
            "run_id":"00000000000000000000000000000000", "run_manifest_sha256":"00".repeat(32),
            "output_directory":"/public-synthetic/run/trace", "poll_interval_ms":250,
            "max_polls_per_action":16, "artifact_timeout_ms":1000, "max_exact_retries":0,
            "actions":[{"sample":"measured", "sender_config":"/public-synthetic/run/a.json",
                "recipient_config":"/public-synthetic/run/b.json", "request_file":"/public-synthetic/run/request.json",
                "deadline_seconds":120, "depends_on":null}]})
    }
    #[test]
    fn only_absent_control_target_at_recipient_boundary_is_pending() {
        let mut trace = json!({"command":"receive", "offsets_ns":{
            "verified_history_sync_complete":10, "recipient_verification_started":11,
            "recipient_verification_complete":null}});
        let absent = cli::CliError::Wallet(cec_wallet::WalletError::Receipt);
        assert!(awaiting_control_inclusion(
            Mode::BftControl,
            &absent,
            &trace
        ));
        assert!(!awaiting_control_inclusion(Mode::Cec, &absent, &trace));
        for error in [
            cec_wallet::WalletError::Request,
            cec_wallet::WalletError::Crypto,
            cec_wallet::WalletError::History,
            cec_wallet::WalletError::Note,
        ] {
            assert!(!awaiting_control_inclusion(
                Mode::BftControl,
                &cli::CliError::Wallet(error),
                &trace
            ));
        }
        trace["offsets_ns"]["recipient_verification_started"] = Value::Null;
        assert!(!awaiting_control_inclusion(
            Mode::BftControl,
            &absent,
            &trace
        ));
        trace["offsets_ns"]["recipient_verification_started"] = json!(11);
        trace["offsets_ns"]["verified_history_sync_complete"] = Value::Null;
        assert!(!awaiting_control_inclusion(
            Mode::BftControl,
            &absent,
            &trace
        ));
    }
    #[test]
    fn plan_rejects_unknown_fields_unbounded_actions_and_forward_dependency() {
        let mut value = plan_value();
        assert!(
            serde_json::from_value::<Plan>(value.clone())
                .unwrap()
                .shape()
                .is_ok()
        );
        value["unexpected"] = json!(true);
        assert!(serde_json::from_value::<Plan>(value).is_err());
        let mut value = plan_value();
        value["actions"][0]["depends_on"] = json!(0);
        assert!(
            serde_json::from_value::<Plan>(value)
                .unwrap()
                .shape()
                .is_err()
        );
        let mut value = plan_value();
        value["actions"][0]["deadline_seconds"] = json!(121);
        assert!(
            serde_json::from_value::<Plan>(value)
                .unwrap()
                .shape()
                .is_err()
        );
        let mut value = plan_value();
        value["actions"] = json!(vec![value["actions"][0].clone(); 17]);
        assert!(
            serde_json::from_value::<Plan>(value)
                .unwrap()
                .shape()
                .is_err()
        );
        let raw = serde_json::to_string(&plan_value()).unwrap();
        let duplicate = raw.replacen('{', "{\"schema\":\"cec-wallet-end-to-end-plan-v1\",", 1);
        assert!(serde_json::from_str::<Plan>(&duplicate).is_err());
    }
    #[test]
    fn quantiles_have_declared_nearest_rank_small_sample_semantics() {
        let value = quantiles(vec![50, 10, 40, 20, 30]);
        assert_eq!(value["median_ns"], 30);
        assert_eq!(value["p95_ns"], 50);
        assert_eq!(value["p99_ns"], 50);
        assert!(quantiles(Vec::new())["median_ns"].is_null());
    }
    #[test]
    fn late_observation_is_retained_but_not_counted_as_success() {
        let action = Action {
            sample: Sample::Measured,
            sender_config: PathBuf::new(),
            recipient_config: PathBuf::new(),
            request_file: PathBuf::new(),
            deadline_seconds: 1,
            depends_on: None,
        };
        let mut value = Observation::new(&action);
        value.deadline_ns = Some(100);
        value.mark("target_notes_spendable", 101);
        assert_eq!(value.at("target_notes_spendable"), Some(101));
        assert!(!value.timely("target_notes_spendable"));
        assert_eq!(sample_summary(&[value], Sample::Measured)["spendable"], 0);
    }
}
