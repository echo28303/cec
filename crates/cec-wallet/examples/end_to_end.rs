//! Closed-loop observations of the current indexed-wallet development composition.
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
use cec_wallet::{
    CommandTimings, CurrentWallet as Wallet, PaymentRequest, cli, current_wallet_command,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::{BTreeMap, BTreeSet},
    ffi::OsString,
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

const MAX_PLAN: usize = 2 * 1024 * 1024;
const LEGACY_MAX_PLAN: usize = 64 * 1024;
const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
const MAX_TRACE: usize = 128 * 1024 * 1024;
const MAX_NSR_TRACE: usize = 1024 * 1024 * 1024;
const MAX_HEIGHT: u64 = 4096;
const MAX_HISTORY: usize = 1024 * 1024 * 1024;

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
fn repository_root(explicit: Option<OsString>) -> Result<PathBuf> {
    let selected = match explicit {
        Some(path) if path.is_empty() => return Err(Failure("LAB_REPOSITORY_INVALID")),
        Some(path) => {
            let path = PathBuf::from(path);
            require(path.is_absolute(), "LAB_REPOSITORY_INVALID")?;
            path
        }
        None => Path::new(env!("CARGO_MANIFEST_DIR")).join("../.."),
    };
    let repository = checked(selected.canonicalize(), "LAB_REPOSITORY_INVALID")?;
    require(repository.is_dir(), "LAB_REPOSITORY_INVALID")?;
    Ok(repository)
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
    #[serde(default, deserialize_with = "present_drain_seconds")]
    drain_seconds: Option<u64>,
    #[serde(default, deserialize_with = "present_drain_seconds")]
    serial_completion_seconds: Option<u64>,
    actions: Vec<Action>,
}
// Absence is the original v1 format. An explicit null must not silently become
// absence: that field was previously unknown and v1 rejected it.
fn present_drain_seconds<'de, D: serde::Deserializer<'de>>(
    deserializer: D,
) -> std::result::Result<Option<u64>, D::Error> {
    u64::deserialize(deserializer).map(Some)
}
impl Plan {
    fn is_nsr(&self) -> bool {
        self.schema == "cec-wallet-end-to-end-plan-v4"
    }
    fn trace_schema(&self) -> &'static str {
        if self.is_nsr() {
            "cec-wallet-end-to-end-trace-v2"
        } else {
            "cec-wallet-end-to-end-trace-v1"
        }
    }
    fn drain_schema(&self) -> &'static str {
        if self.is_nsr() {
            "cec-wallet-end-to-end-drain-v2"
        } else {
            "cec-wallet-end-to-end-drain-v1"
        }
    }
    fn drain_max_seconds(&self) -> u64 {
        if self.is_nsr() { 900 } else { 120 }
    }
    fn shape(&self) -> Result<()> {
        let versioned_shape = match self.schema.as_str() {
            "cec-wallet-end-to-end-plan-v1" => self.drain_seconds.is_none(),
            "cec-wallet-end-to-end-plan-v2" | "cec-wallet-end-to-end-plan-v3" => self
                .drain_seconds
                .is_some_and(|seconds| (1..=120).contains(&seconds)),
            "cec-wallet-end-to-end-plan-v4" => self
                .drain_seconds
                .is_some_and(|seconds| (1..=900).contains(&seconds)),
            _ => false,
        };
        let action_limit = if self.schema == "cec-wallet-end-to-end-plan-v4" {
            1001
        } else if self.schema == "cec-wallet-end-to-end-plan-v3" {
            62
        } else {
            16
        };
        require(
            versioned_shape
                && self.run_id.len() == 32
                && self
                    .run_id
                    .bytes()
                    .all(|b| b.is_ascii_hexdigit() && !b.is_ascii_uppercase())
                && ident(&self.run_manifest_sha256).is_ok()
                && !self.actions.is_empty()
                && self.actions.len() <= action_limit
                && (100..=5000).contains(&self.poll_interval_ms)
                && (1..=if self.schema == "cec-wallet-end-to-end-plan-v4" {
                    900
                } else {
                    120
                })
                    .contains(&self.max_polls_per_action)
                && (100..=5000).contains(&self.artifact_timeout_ms)
                && self.max_exact_retries <= 2,
            "PLAN_LIMIT",
        )?;
        let mut measured = false;
        for (index, action) in self.actions.iter().enumerate() {
            require(
                (1..=if self.schema == "cec-wallet-end-to-end-plan-v4" {
                    600
                } else {
                    120
                })
                    .contains(&action.deadline_seconds),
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
        if let Some(seconds) = self.serial_completion_seconds {
            let maximum = self.actions.iter().try_fold(0u64, |sum, action| {
                sum.checked_add(action.deadline_seconds)
                    .ok_or(Failure("SERIAL_CLOCK_BOUND"))
            })?;
            require(
                self.is_nsr()
                    && self
                        .actions
                        .iter()
                        .any(|action| action.depends_on.is_some())
                    && self
                        .actions
                        .iter()
                        .all(|action| action.sample == Sample::Measured)
                    && seconds > 0
                    && seconds <= maximum,
                "SERIAL_COMPLETION_BOUND",
            )?;
        }
        require(measured, "MEASURED_ACTION_REQUIRED")
    }
}

// Mirror only the production CLI's private configuration shape. All monetary and
// engine verification is delegated to the production constructors below.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Config {
    #[serde(skip)]
    configuration_path: PathBuf,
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
    #[serde(default)]
    public_pages_v2: Option<PathBuf>,
    #[serde(default)]
    private_network: Option<Value>,
    #[serde(default)]
    swap_clock_uncertainty_seconds: Option<u64>,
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
    plan_sha256: String,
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
        let plan_raw = Zeroizing::new(read(path, MAX_PLAN, true)?);
        let plan: Plan = checked(serde_json::from_slice(&plan_raw), "PLAN_ENCODING")?;
        plan.shape()?;
        require(
            plan.schema == "cec-wallet-end-to-end-plan-v4" || plan_raw.len() <= LEGACY_MAX_PLAN,
            "PLAN_LIMIT",
        )?;
        let repository = repository_root(std::env::var_os("CEC_LAB_REPOSITORY"))?;
        let local = checked(repository.join(".local").canonicalize(), "LOCAL_PATH")?;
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
                let mut config: Config = checked(
                    serde_json::from_slice(&read(path, MAX_CONFIG, true)?),
                    "WALLET_CONFIG_ENCODING",
                )?;
                config.configuration_path = path.clone();
                require(
                    config.private_network.is_none()
                        && config.schema == "cec-wallet-cli-v1"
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
            plan_sha256: sha(&plan_raw),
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

#[derive(Clone, Copy, Serialize)]
#[serde(rename_all = "snake_case")]
enum RecipientEmptyCheckPhase {
    Legacy,
    BeforeWarmup,
    AfterWarmup,
}

#[derive(Clone, Copy, Serialize)]
struct RecipientEmptyCheck {
    phase: RecipientEmptyCheckPhase,
    representative_index: usize,
}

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
    initial_empty_wallet_checks: Vec<RecipientEmptyCheck>,
    actions: Vec<Observation>,
    summary: Option<Value>,
}
impl Serialize for Trace {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        use serde::ser::SerializeStruct;
        let mut trace = serializer.serialize_struct(
            "Trace",
            if self.bounds.get("serial_measurement").is_some() {
                16
            } else {
                12
            },
        )?;
        trace.serialize_field("schema", self.schema)?;
        trace.serialize_field("state", self.state)?;
        trace.serialize_field("clock", self.clock)?;
        trace.serialize_field("run_id", &self.run_id)?;
        trace.serialize_field("run_manifest_sha256", &self.run_manifest_sha256)?;
        trace.serialize_field("mode", self.mode)?;
        trace.serialize_field("provenance", &self.provenance)?;
        trace.serialize_field("bounds", &self.bounds)?;
        trace.serialize_field("setup_commands", &self.setup_commands)?;
        if self.schema == "cec-concurrent-load-setup-v2" {
            if self
                .initial_empty_wallet_checks
                .iter()
                .any(|check| matches!(check.phase, RecipientEmptyCheckPhase::Legacy))
            {
                return Err(serde::ser::Error::custom("RECIPIENT_PHASE_REQUIRED"));
            }
            trace.serialize_field("recipient_empty_checks", &self.initial_empty_wallet_checks)?;
        } else {
            let checks = self
                .initial_empty_wallet_checks
                .iter()
                .map(|check| check.representative_index)
                .collect::<Vec<_>>();
            trace.serialize_field("initial_empty_wallet_checks", &checks)?;
        }
        trace.serialize_field("actions", &self.actions)?;
        trace.serialize_field("summary", &self.summary)?;
        if let Some(serial) = self.bounds.get("serial_measurement") {
            trace.serialize_field("arrival_start_ns", &serial["epoch_ns"])?;
            trace.serialize_field("arrival_window_end_ns", &serial["completion_cutoff_ns"])?;
            trace.serialize_field("global_drain_deadline_ns", &serial["completion_cutoff_ns"])?;
            trace.serialize_field("clock_bridge", &serial["clock_bridge"])?;
        }
        trace.end()
    }
}
struct Writer {
    directory: PathBuf,
    max_trace_bytes: usize,
}
impl Writer {
    fn new(path: &Path) -> Result<Self> {
        Self::with_limit(path, MAX_TRACE)
    }
    fn new_nsr(path: &Path) -> Result<Self> {
        Self::with_limit(path, MAX_NSR_TRACE)
    }
    fn with_limit(path: &Path, max_trace_bytes: usize) -> Result<Self> {
        require(
            matches!(max_trace_bytes, MAX_TRACE | MAX_NSR_TRACE),
            "TRACE_BOUND",
        )?;
        let parent = path.parent().ok_or(Failure("TRACE_PATH"))?;
        private_metadata(parent, true)?;
        checked(
            fs::DirBuilder::new().mode(0o700).create(path),
            "TRACE_DIRECTORY_MUST_BE_NEW",
        )?;
        Ok(Self {
            directory: path.into(),
            max_trace_bytes,
        })
    }
    fn save(&self, trace: &Trace) -> Result<()> {
        self.save_named("trace", trace)
    }
    fn save_named(&self, name: &str, value: &impl Serialize) -> Result<()> {
        require(matches!(name, "trace" | "drain"), "TRACE_NAME")?;
        let bytes = checked(serde_json::to_vec_pretty(value), "TRACE_ENCODING")?;
        require(bytes.len() <= self.max_trace_bytes, "TRACE_LIMIT")?;
        let temporary = self.directory.join(format!("{name}.next"));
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
            fs::rename(&temporary, self.directory.join(format!("{name}.json"))),
            "TRACE_IO",
        )?;
        checked(
            File::open(&self.directory).and_then(|file| file.sync_all()),
            "TRACE_IO",
        )
    }
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PreofferRelease {
    run_id: String,
    reference_plan_sha256: String,
}

// Optional measurement coordination, outside all action/arrival clocks. It
// grants no admission, recovery, signing-history reset or protocol authority.
fn nsr_preoffer_paths(
    writer: &Writer,
    allowed: bool,
    ready: Option<OsString>,
    release: Option<OsString>,
) -> Result<Option<(PathBuf, PathBuf)>> {
    let (ready, release) = match (ready, release) {
        (None, None) => return Ok(None),
        (Some(ready), Some(release)) if allowed => (PathBuf::from(ready), PathBuf::from(release)),
        _ => return Err(Failure("PREOFFER_MEASUREMENT_CONFIGURATION")),
    };
    private_metadata(&writer.directory, true)?;
    require(
        checked(writer.directory.canonicalize(), "PREOFFER_PATH")? == writer.directory,
        "PREOFFER_PATH",
    )?;
    for path in [&ready, &release] {
        inside(&writer.directory, path, false)?;
        require(
            path.parent() == Some(writer.directory.as_path()),
            "PREOFFER_PATH",
        )?;
        require(
            !checked(path.try_exists(), "PREOFFER_PATH")?,
            "PREOFFER_STALE_FILE",
        )?;
    }
    require(ready != release, "PREOFFER_PATH")?;
    Ok(Some((ready, release)))
}
fn nsr_preoffer_environment(writer: &Writer, allowed: bool) -> Result<Option<(PathBuf, PathBuf)>> {
    nsr_preoffer_paths(
        writer,
        allowed,
        std::env::var_os("CEC_NSR_PREOFFER_READY"),
        std::env::var_os("CEC_NSR_PREOFFER_RELEASE"),
    )
}
fn nsr_preoffer_barrier(run: &Run, writer: &Writer, origin: Instant, allowed: bool) -> Result<()> {
    let Some((ready, release)) = nsr_preoffer_environment(writer, allowed)? else {
        return Ok(());
    };
    let bridge = concurrent_driver::measurement_clock_bridge(origin)?;
    let value = json!({"schema":"cec-nsr-preoffer-ready-v1","run_id":run.plan.run_id,
        "reference_plan_sha256":run.plan_sha256,"phase":"SETUP_COMPLETE",
        "clock_monotonic_ns":bridge["monotonic_after_ns"],"clock_bridge":bridge,"wait_limit_seconds":300});
    let bytes = checked(serde_json::to_vec(&value), "PREOFFER_ENCODING")?;
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&ready),
        "PREOFFER_READY_IO",
    )?;
    checked(file.write_all(&bytes), "PREOFFER_READY_IO")?;
    checked(file.sync_all(), "PREOFFER_READY_IO")?;
    checked(
        File::open(&writer.directory).and_then(|f| f.sync_all()),
        "PREOFFER_READY_IO",
    )?;
    let deadline = Instant::now()
        .checked_add(Duration::from_secs(300))
        .ok_or(Failure("CLOCK_BOUND"))?;
    loop {
        if Instant::now() >= deadline {
            return Err(Failure("PREOFFER_MEASUREMENT_TIMEOUT"));
        }
        match fs::symlink_metadata(&release) {
            Ok(_) => {
                inside(&writer.directory, &release, true)?;
                let release: PreofferRelease = checked(
                    serde_json::from_slice(&read(&release, 4096, true)?),
                    "PREOFFER_RELEASE_ENCODING",
                )?;
                require(
                    release.run_id == run.plan.run_id
                        && release.reference_plan_sha256 == run.plan_sha256,
                    "PREOFFER_RELEASE_IDENTITY",
                )?;
                return Ok(());
            }
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                thread::sleep(Duration::from_millis(25))
            }
            Err(_) => return Err(Failure("PREOFFER_RELEASE_IO")),
        }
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
            "cec-wallet/src/current_wallet_command.rs",
            include_bytes!("../src/current_wallet_command.rs").as_slice(),
        ),
        (
            "cec-wallet/src/timings.rs",
            include_bytes!("../src/timings.rs").as_slice(),
        ),
        (
            "cec-wallet/src/current_wallet.rs",
            include_bytes!("../src/current_wallet.rs").as_slice(),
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
    command_dispatch(
        trace,
        writer,
        origin,
        index,
        CommandInvocation {
            name,
            values,
            initial_submission: false,
        },
        || run.stable_inputs(index),
        current_wallet_command::run_with_timings,
    )
}

struct CommandInvocation<'a> {
    name: &'static str,
    values: &'a [String],
    // W08 prepares its journal first, then submits those bytes through retry.
    initial_submission: bool,
}

fn command_dispatch(
    trace: &mut Trace,
    writer: &Writer,
    origin: Instant,
    index: usize,
    invocation: CommandInvocation<'_>,
    stable_inputs: impl FnOnce() -> Result<()>,
    invoke: impl FnOnce(
        &[String],
        &mut CommandTimings,
    ) -> std::result::Result<cli::Outcome, cli::CliError>,
) -> Result<std::result::Result<cli::Outcome, cli::CliError>> {
    stable_inputs()?;
    trace.actions[index].remaining(origin)?;
    let CommandInvocation {
        name,
        values,
        initial_submission,
    } = invocation;
    trace.actions[index].in_flight_command = Some(name);
    if name == "send" || initial_submission {
        trace.actions[index].attempted = true;
    }
    writer.save(trace)?;
    let mut timings = CommandTimings::new(origin);
    let result = invoke(values, &mut timings);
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
            (format!("block-{h}.json"), 48 * 1024 * 1024),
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
    let mut wallet = checked(Wallet::open(&config.configuration_path), "WALLET_OPEN")?;
    verified.scan(&mut wallet, genesis)?;
    let spendable = checked(
        wallet.received_spendability(tx, requested),
        "TARGET_NOTE_VALIDATION",
    )?;
    Ok((inclusion, spendable, inclusion_at, ns(origin)))
}
fn original_payment(config: &Config, tx: &Id) -> Result<Vec<u8>> {
    let mut wallet = checked(Wallet::open(&config.configuration_path), "WALLET_OPEN")?;
    let bytes = checked(
        wallet.retained_payment_bytes(tx),
        "EXACT_RETAINED_BYTES_UNAVAILABLE",
    )?;
    require(
        cec_crypto::transaction_id(&bytes) == *tx,
        "RETAINED_TX_MISMATCH",
    )?;
    Ok(bytes)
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
        let result = current_wallet_command::run_with_timings(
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
        trace.initial_empty_wallet_checks.push(RecipientEmptyCheck {
            phase: RecipientEmptyCheckPhase::Legacy,
            representative_index: index,
        });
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
    let mut wallet = checked(Wallet::open(&config.configuration_path), "WALLET_OPEN")?;
    verified.scan(&mut wallet, &run.genesis)?;
    let balances = checked(wallet.balances(), "WALLET_BALANCE_CHECK")?;
    // Exact target validation above establishes which notes are eligible. This
    // additional equality excludes any *other* positive-value spending source.
    require(
        balances.spendable == u128::from(run.requests[prior].amount())
            && balances.final_not_yet_spendable == 0
            && balances.pending == 0
            && balances.guarded == 0
            && checked(wallet.pending_ids(), "CURRENT_PENDING_IDS")?.is_empty(),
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
        let mut wallet = checked(Wallet::open(&source.configuration_path), "WALLET_OPEN")?;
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

#[derive(Serialize)]
struct DrainAction {
    index: usize,
    sample: Sample,
    original_outcome: &'static str,
    original_deadline_ns: Option<u64>,
    tx_id_hex: Option<String>,
    submitted: bool,
    disposition: &'static str,
    failure_code: Option<&'static str>,
    checks: Vec<Value>,
    resolved_at_ns: Option<u64>,
}

// A journal or local send attempt alone does not demonstrate dispatch. A lost
// acknowledgement still qualifies once the real HTTP request has started.
fn drain_submitted(action: &Observation) -> bool {
    action.tx_id_hex.is_some()
        && action.commands.iter().any(|command| {
            matches!(command["command"].as_str(), Some("send" | "retry"))
                && command["offsets_ns"]["submit_request_started"]
                    .as_u64()
                    .is_some()
        })
}

fn drain_action(index: usize, action: &Observation) -> DrainAction {
    let disposition = if action.outcome == "INVALID_EVIDENCE" {
        "INVALID_ORIGINAL_EVIDENCE"
    } else if !drain_submitted(action) {
        "NOT_SUBMITTED"
    } else if action.at("checkpoint_inclusion_verified").is_some()
        && action.at("target_notes_spendable").is_some()
    {
        "COMPLETE_BEFORE_DRAIN"
    } else {
        "PENDING"
    };
    DrainAction {
        index,
        sample: action.sample,
        original_outcome: action.outcome,
        original_deadline_ns: action.deadline_ns,
        tx_id_hex: action.tx_id_hex.clone(),
        submitted: drain_submitted(action),
        disposition,
        failure_code: (disposition == "INVALID_ORIGINAL_EVIDENCE")
            .then_some("INVALID_ORIGINAL_EVIDENCE"),
        checks: Vec::new(),
        resolved_at_ns: None,
    }
}

#[derive(Serialize)]
struct DrainPopulation {
    sample: Sample,
    started_ns: u64,
    planned: usize,
    submitted: usize,
    excluded_not_submitted: usize,
    invalid_original: usize,
    pending_at_start: usize,
    unresolved_at_cutoff: Option<usize>,
    disposition: &'static str,
    first_observed_drained_ns: Option<u64>,
}

fn drain_population_complete(actions: &[DrainAction], sample: Sample) -> bool {
    actions.iter().any(|a| a.sample == sample && a.submitted)
        && actions.iter().filter(|a| a.sample == sample).all(|a| {
            a.failure_code.is_none()
                && (!a.submitted
                    || matches!(
                        a.disposition,
                        "COMPLETE_BEFORE_DRAIN" | "COMPLETE_DURING_DRAIN"
                    ))
        })
}

impl DrainPopulation {
    fn new(sample: Sample, actions: &[DrainAction], started: u64) -> Self {
        let selected = actions
            .iter()
            .filter(|a| a.sample == sample)
            .collect::<Vec<_>>();
        let submitted = selected.iter().filter(|a| a.submitted).count();
        let complete = drain_population_complete(actions, sample);
        Self {
            sample,
            started_ns: started,
            planned: selected.len(),
            submitted,
            excluded_not_submitted: selected.iter().filter(|a| !a.submitted).count(),
            invalid_original: selected
                .iter()
                .filter(|a| a.disposition == "INVALID_ORIGINAL_EVIDENCE")
                .count(),
            pending_at_start: selected
                .iter()
                .filter(|a| a.submitted && a.disposition == "PENDING")
                .count(),
            unresolved_at_cutoff: None,
            disposition: if submitted == 0 {
                "EMPTY_SUBMITTED_POPULATION"
            } else if complete {
                "DRAINED_AT_START"
            } else {
                "OBSERVING"
            },
            first_observed_drained_ns: complete.then_some(started),
        }
    }

    fn observe(&mut self, actions: &[DrainAction], bookkeeping_at: u64, cutoff: u64) {
        // Resolution is already bounded by each retained check's finished
        // clock. Bookkeeping may occur after cutoff; do not turn a timely,
        // observed empty target set into a contradictory unresolved result.
        let completion = actions
            .iter()
            .filter(|a| a.sample == self.sample && a.submitted)
            .map(|a| match a.disposition {
                "COMPLETE_BEFORE_DRAIN" => Some(self.started_ns),
                "COMPLETE_DURING_DRAIN" => a.resolved_at_ns,
                _ => None,
            })
            .collect::<Option<Vec<_>>>()
            .and_then(|times| times.into_iter().max());
        if let Some(at) = completion
            && at <= cutoff
            && at <= bookkeeping_at
            && drain_population_complete(actions, self.sample)
            && self.first_observed_drained_ns.is_none()
        {
            self.first_observed_drained_ns = Some(at);
            self.disposition = "DRAINED_WITHIN_BOUND";
        }
    }

    fn finish(&mut self, actions: &[DrainAction]) {
        self.unresolved_at_cutoff = Some(
            actions
                .iter()
                .filter(|a| {
                    a.sample == self.sample
                        && a.submitted
                        && !matches!(
                            a.disposition,
                            "COMPLETE_BEFORE_DRAIN" | "COMPLETE_DURING_DRAIN"
                        )
                })
                .count(),
        );
        self.disposition = if actions
            .iter()
            .any(|a| a.sample == self.sample && a.failure_code.is_some())
        {
            "OBSERVATION_FAILED"
        } else if self.submitted == 0 {
            "EMPTY_SUBMITTED_POPULATION"
        } else if self.first_observed_drained_ns.is_none() {
            "UNRESOLVED_AT_CUTOFF"
        } else {
            self.disposition
        };
    }
}

#[derive(Serialize)]
struct DrainTrace {
    schema: &'static str,
    state: &'static str,
    clock: &'static str,
    run_id: String,
    run_manifest_sha256: String,
    mode: &'static str,
    provenance: Value,
    original_trace_sha256: String,
    original_plan_sha256: String,
    original_trace_state: &'static str,
    measurement_finished_ns: u64,
    started_ns: u64,
    cutoff_ns: u64,
    finished_ns: Option<u64>,
    dispatch_bound_seconds: u64,
    poll_interval_ms: u64,
    max_observation_rounds: u64,
    observation_rounds: u64,
    overrun_ns: Option<u64>,
    pending_at_start: usize,
    unresolved_at_cutoff: Option<usize>,
    population_scope: &'static str,
    populations: [DrainPopulation; 2],
    in_flight_action: Option<usize>,
    actions: Vec<DrainAction>,
    limitations: [&'static str; 4],
}

fn drain_receive_clock(
    result: &std::result::Result<cli::Outcome, cli::CliError>,
    command: &Value,
    tx: &Id,
) -> Result<Option<u64>> {
    let outcome = match result {
        Ok(outcome) => outcome,
        Err(error) if retryable(error) => return Ok(None),
        Err(_) => return Err(Failure("DRAIN_NATIVE_RECEIPT_REJECTED")),
    };
    require(
        outcome.exit_code == 0
            && outcome.value["receipt_independently_verified"] == true
            && outcome.value["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str())
            && matches!(
                outcome.value["state"].as_str(),
                Some("CHECKPOINTED" | "FINAL_NOT_YET_SPENDABLE")
            )
            && command["command"] == "receive"
            && command["succeeded"] == true
            && command["tx_id_hex"].as_str() == Some(hex::encode(tx).as_str()),
        "DRAIN_NATIVE_RECEIPT_CONTEXT",
    )?;
    let time = command["offsets_ns"]["recipient_verification_complete"]
        .as_u64()
        .ok_or(Failure("DRAIN_NATIVE_RECEIPT_CLOCK"))?;
    require(
        command["offsets_ns"]["recipient_verification_started"]
            .as_u64()
            .is_some_and(|t| t <= time)
            && command["offsets_ns"]["command_finished"]
                .as_u64()
                .is_some_and(|t| time <= t),
        "DRAIN_NATIVE_RECEIPT_CLOCK",
    )?;
    Ok(Some(time))
}

fn drain_check(
    run: &Run,
    original: &Observation,
    index: usize,
    origin: Instant,
    cutoff: u64,
) -> Value {
    let mut check = json!({"started_ns":ns(origin),"finished_ns":null,"code":"IN_FLIGHT",
        "failure_code":null,"certificates":null,"receive_command":null,"command":null,
        "checkpoint":null,"verified_height":null,"payment_sha256":null,"payment_bytes":null,
        "native_receipt_verified_ns":null,"native_recipient_verified_ns":null,"final_verified_ns":null,
        "checkpoint_inclusion_verified_ns":null,"target_notes_spendable":false,"target_notes_spendable_ns":null});
    let result =
        drain_check_inner(run, original, index, origin, cutoff, &mut check).and_then(|()| {
            run.stable_inputs(index)?;
            if let Some(expected) = check["payment_sha256"].as_str() {
                let action = &run.plan.actions[index];
                let tx = ident(original.tx_id_hex.as_deref().ok_or(Failure("DRAIN_TX"))?)?;
                require(
                    sha(&original_payment(&run.configs[&action.sender_config], &tx)?) == expected,
                    "DRAIN_JOURNAL_CHANGED",
                )?;
            }
            Ok(())
        });
    check["finished_ns"] = json!(ns(origin));
    match result {
        Ok(()) => {}
        Err(Failure("DRAIN_DISPATCH_CUTOFF")) => check["code"] = json!("NOT_DISPATCHED_AT_CUTOFF"),
        Err(error) => {
            check["code"] = json!("OBSERVATION_FAILED");
            check["failure_code"] = json!(error.0);
        }
    }
    check
}

fn drain_check_inner(
    run: &Run,
    original: &Observation,
    index: usize,
    origin: Instant,
    cutoff: u64,
    check: &mut Value,
) -> Result<()> {
    // This phase has no send/retry/dependency execution path. The existing
    // Retained outbox DATA readback below grants no retry or submission authority.
    run.stable_inputs(index)?;
    require(drain_submitted(original), "DRAIN_NOT_SUBMITTED")?;
    let action = &run.plan.actions[index];
    let source = &run.configs[&action.sender_config];
    let recipient = &run.configs[&action.recipient_config];
    let tx = ident(original.tx_id_hex.as_deref().ok_or(Failure("DRAIN_TX"))?)?;
    let payment = original_payment(source, &tx)?;
    require(
        cec_crypto::transaction_id(&payment) == tx,
        "DRAIN_JOURNAL_TX",
    )?;
    if let Some(expected) = original.artifact_sha256.get("payment") {
        require(sha(&payment) == *expected, "DRAIN_JOURNAL_CHANGED")?;
    }
    check["payment_sha256"] = json!(sha(&payment));
    check["payment_bytes"] = json!(payment.len());
    let started = ns(origin);
    require(started < cutoff, "DRAIN_DISPATCH_CUTOFF")?;
    let mut certificates_observed = Observation::new(action);
    certificates_observed.started_ns = Some(started);
    certificates_observed.deadline_ns = Some(cutoff);
    let mode = run.genesis.ledger().descriptor().mode();
    if mode == Mode::Cec {
        let result = certificates(
            run,
            &mut certificates_observed,
            origin,
            source.api_address,
            &tx,
            &payment,
        );
        check["certificates"] = json!({"rc_verified_ns":certificates_observed.at("rc_strictly_verified"),
            "pc_verified_ns":certificates_observed.at("pc_strictly_verified"),
            "artifact_sha256":certificates_observed.artifact_sha256,
            "artifact_bytes":certificates_observed.artifact_bytes,"polls":certificates_observed.polls,
            "enforcement":"strict validator certificates and exact payment bytes; native receipt verification is separate"});
        match result {
            Ok(()) | Err(Failure("OBSERVATION_DEADLINE")) => {}
            Err(error) => return Err(error),
        }
    }
    if ns(origin) >= cutoff {
        check["code"] = json!("CUTOFF_AFTER_CERTIFICATES");
        return Ok(());
    }
    // A strictly signed PC is not native receipt verification. The ordinary
    // receive path verifies proof, authorization, recipient and exact request;
    // it never submits a payment. BFT finality is recorded only from inclusion.
    if mode == Mode::Cec && certificates_observed.at("pc_strictly_verified").is_some() {
        let mut timings = CommandTimings::new(origin);
        let received = current_wallet_command::run_with_timings(
            &args(
                "receive",
                &action.recipient_config,
                Some(&action.request_file),
                Some(&tx),
            )?,
            &mut timings,
        );
        check["receive_command"] = checked(timings.public_json(), "SAFE_TIMING_ENCODING")?;
        let at = drain_receive_clock(&received, &check["receive_command"], &tx)?;
        check["native_receipt_verified_ns"] = json!(at);
        check["native_recipient_verified_ns"] = json!(at);
        check["final_verified_ns"] = json!(at);
        if ns(origin) >= cutoff {
            check["code"] = json!("RECEIVE_FINISHED_AFTER_CUTOFF");
            return Ok(());
        }
    }
    let mut timings = CommandTimings::new(origin);
    let scan = current_wallet_command::run_with_timings(
        &args("scan", &action.recipient_config, None, None)?,
        &mut timings,
    );
    check["command"] = checked(timings.public_json(), "SAFE_TIMING_ENCODING")?;
    let mut checkpoint = None;
    let mut spendable = false;
    let mut inclusion_at = None;
    let mut spendable_at = None;
    let mut verified_height = None;
    let code = match scan {
        Ok(_) if ns(origin) >= cutoff => "SCAN_FINISHED_AFTER_CUTOFF",
        Ok(scanned) => {
            let at_height = height(&scanned)?;
            let (included, ready, included_time, ready_time) = inspect_target(
                recipient,
                &run.genesis,
                at_height,
                &tx,
                &run.requests[index],
                &payment,
                origin,
            )?;
            verified_height = Some(at_height);
            inclusion_at = included.as_ref().map(|_| included_time);
            spendable_at = ready.then_some(ready_time);
            checkpoint = included;
            spendable = ready;
            "VERIFIED"
        }
        Err(error) if retryable(&error) => "UNAVAILABLE",
        Err(_) => return Err(Failure("DRAIN_SIGNED_SCAN_REJECTED")),
    };
    check["code"] = json!(code);
    check["checkpoint"] = json!(checkpoint);
    check["verified_height"] = json!(verified_height);
    check["checkpoint_inclusion_verified_ns"] = json!(inclusion_at);
    check["target_notes_spendable"] = json!(spendable);
    check["target_notes_spendable_ns"] = json!(spendable_at);
    if mode == Mode::BftControl {
        check["final_verified_ns"] = json!(inclusion_at);
        check["native_recipient_verified_ns"] = json!(spendable_at);
    }
    Ok(())
}

fn drain_resolved(check: &Value, cutoff: u64) -> Option<u64> {
    let inclusion = check["checkpoint_inclusion_verified_ns"].as_u64()?;
    let spendable = check["target_notes_spendable_ns"].as_u64()?;
    let finished = check["finished_ns"].as_u64()?;
    (check["code"] == "VERIFIED"
        && check["target_notes_spendable"] == true
        && !check["checkpoint"].is_null()
        && inclusion <= spendable
        && spendable <= finished
        && finished <= cutoff)
        .then_some(finished)
}

fn retain_drain_check(action: &mut DrainAction, check: Value, cutoff: u64) {
    if check["code"] == "OBSERVATION_FAILED" {
        action.failure_code = Some("DRAIN_OBSERVATION_FAILED");
        action.disposition = "OBSERVATION_FAILED";
    } else if let Some(at) = drain_resolved(&check, cutoff) {
        action.resolved_at_ns = Some(at);
        action.disposition = "COMPLETE_DURING_DRAIN";
    }
    action.checks.push(check);
}

fn validate_drain_bound(plan: &Plan, plan_sha256: &str, trace: &Trace, seconds: u64) -> Result<()> {
    require(
        (1..=plan.drain_max_seconds()).contains(&seconds)
            && plan.drain_seconds == Some(seconds)
            && trace.schema == plan.trace_schema()
            && matches!(trace.state, "PASS" | "INCOMPLETE")
            && (!plan.is_nsr()
                || (trace.bounds["plan_schema"].as_str() == Some(plan.schema.as_str())
                    && trace.bounds["plan_sha256"].as_str() == Some(plan_sha256)
                    && trace.bounds["declared_drain_seconds"].as_u64() == Some(seconds)
                    && trace.bounds["drain_max_seconds"].as_u64()
                        == Some(plan.drain_max_seconds()))),
        "DRAIN_BOUND",
    )
}

fn drain(run: &Run, trace: &Trace, writer: &Writer, origin: Instant, seconds: u64) -> Result<bool> {
    validate_drain_bound(&run.plan, &run.plan_sha256, trace, seconds)?;
    let frozen = read(
        &writer.directory.join("trace.json"),
        writer.max_trace_bytes,
        true,
    )?;
    require(
        frozen == checked(serde_json::to_vec_pretty(trace), "TRACE_ENCODING")?,
        "DRAIN_TRACE_CHANGED",
    )?;
    let started = ns(origin);
    let cutoff = started
        .checked_add(seconds * 1_000_000_000)
        .ok_or(Failure("DRAIN_CLOCK"))?;
    let actions = trace
        .actions
        .iter()
        .enumerate()
        .map(|(i, a)| drain_action(i, a))
        .collect::<Vec<_>>();
    let pending = actions
        .iter()
        .filter(|a| a.disposition == "PENDING")
        .count();
    let mut value = DrainTrace {
        schema: run.plan.drain_schema(),
        state: "RUNNING",
        clock: trace.clock,
        run_id: trace.run_id.clone(),
        run_manifest_sha256: trace.run_manifest_sha256.clone(),
        mode: trace.mode,
        provenance: trace.provenance.clone(),
        original_trace_sha256: sha(&frozen),
        original_trace_state: trace.state,
        original_plan_sha256: run.plan_sha256.clone(),
        measurement_finished_ns: trace
            .actions
            .iter()
            .filter(|a| a.sample == Sample::Measured)
            .filter_map(|a| a.finished_ns)
            .max()
            .ok_or(Failure("DRAIN_MEASUREMENT_MISSING"))?,
        started_ns: started,
        cutoff_ns: cutoff,
        finished_ns: None,
        dispatch_bound_seconds: seconds,
        poll_interval_ms: run.plan.poll_interval_ms,
        max_observation_rounds: (seconds * 1000).div_ceil(run.plan.poll_interval_ms),
        observation_rounds: 0,
        overrun_ns: None,
        pending_at_start: pending,
        unresolved_at_cutoff: None,
        population_scope: "originally-dispatched-targets-only; separate warmup and measured populations; not network-wide drain",
        populations: [
            DrainPopulation::new(Sample::Warmup, &actions, started),
            DrainPopulation::new(Sample::Measured, &actions, started),
        ],
        in_flight_action: None,
        actions,
        limitations: [
            "dispatch-and-observation cutoff; in-flight durable scan/replay may overrun; outer owned service bounds the process tree",
            "original outcomes and deadlines remain immutable; no new payment, retry, dependent action or input unlock",
            "scan updates wallet/cache/witness state; this is no-submission observation, not read-only filesystem access",
            "driver resource collection includes this phase; separate phase CPU, peak memory and network totals are unmeasured",
        ],
    };
    require(value.measurement_finished_ns <= started, "DRAIN_CLOCK")?;
    writer.save_named("drain", &value)?;
    while ns(origin) < cutoff && value.observation_rounds < value.max_observation_rounds {
        value.observation_rounds += 1;
        for index in 0..value.actions.len() {
            if ns(origin) >= cutoff {
                break;
            }
            if value.actions[index].disposition != "PENDING" {
                continue;
            }
            value.in_flight_action = Some(index);
            writer.save_named("drain", &value)?;
            let dispatch = ns(origin);
            if dispatch >= cutoff {
                value.in_flight_action = None;
                break;
            }
            let check = drain_check(run, &trace.actions[index], index, origin, cutoff);
            value.in_flight_action = None;
            retain_drain_check(&mut value.actions[index], check, cutoff);
            for population in &mut value.populations {
                population.observe(&value.actions, ns(origin), cutoff);
            }
            writer.save_named("drain", &value)?;
        }
        let now = ns(origin);
        if now < cutoff {
            thread::sleep(
                Duration::from_nanos(cutoff - now)
                    .min(Duration::from_millis(run.plan.poll_interval_ms)),
            );
        }
    }
    // Even an empty backlog gets the declared fixed observation interval.
    let now = ns(origin);
    if now < cutoff {
        thread::sleep(Duration::from_nanos(cutoff - now));
    }
    let finished = ns(origin);
    value.finished_ns = Some(finished);
    value.overrun_ns = Some(finished.saturating_sub(cutoff));
    value.unresolved_at_cutoff = Some(
        value
            .actions
            .iter()
            .filter(|a| {
                matches!(
                    a.disposition,
                    "PENDING" | "OBSERVATION_FAILED" | "INVALID_ORIGINAL_EVIDENCE"
                )
            })
            .count(),
    );
    for population in &mut value.populations {
        population.finish(&value.actions);
    }
    require(
        read(
            &writer.directory.join("trace.json"),
            writer.max_trace_bytes,
            true,
        )? == frozen,
        "DRAIN_TRACE_CHANGED",
    )?;
    let complete = value.actions.iter().all(|a| a.failure_code.is_none());
    value.state = if complete {
        "COLLECTION_COMPLETE"
    } else {
        "INCOMPLETE"
    };
    writer.save_named("drain", &value)?;
    Ok(complete)
}

// Only this host observation clock bounds success. Native header time is separate.
fn serial_deadline(start: u64, seconds: u64, cutoff: Option<u64>) -> Result<Option<u64>> {
    if cutoff.is_some_and(|stop| start >= stop) {
        return Ok(None);
    }
    let end = start
        .checked_add(
            seconds
                .checked_mul(1_000_000_000)
                .ok_or(Failure("SERIAL_CLOCK_BOUND"))?,
        )
        .ok_or(Failure("SERIAL_CLOCK_BOUND"))?;
    Ok(Some(cutoff.map_or(end, |stop| end.min(stop))))
}
fn serial_measurement_clock(origin: Instant, seconds: u64) -> Result<Value> {
    let bridge = concurrent_driver::measurement_clock_bridge(origin)?;
    let epoch = bridge["rust_relative_marker_ns"]
        .as_u64()
        .ok_or(Failure("SERIAL_CLOCK_BOUND"))?;
    let cutoff = serial_deadline(epoch, seconds, None)?.ok_or(Failure("SERIAL_CLOCK_BOUND"))?;
    let raw = checked(fs::read("/proc/self/stat"), "SERIAL_GENERATION_IO")?;
    require(raw.len() <= 65536, "SERIAL_GENERATION_IO")?;
    let text = checked(String::from_utf8(raw), "SERIAL_GENERATION_IO")?;
    let fields = text
        .rsplit_once(')')
        .ok_or(Failure("SERIAL_GENERATION_IO"))?
        .1
        .split_whitespace()
        .collect::<Vec<_>>();
    let ticks = fields
        .get(19)
        .and_then(|s| s.parse::<u64>().ok())
        .filter(|ticks| *ticks > 0)
        .ok_or(Failure("SERIAL_GENERATION_IO"))?;
    Ok(
        json!({"schema":"cec-nsr-serial-measurement-v1","epoch_ns":epoch,
        "completion_cutoff_ns":cutoff,"completion_bound_seconds":seconds,"clock_bridge":bridge,
        "generation":{"pid":std::process::id(),"start_ticks":ticks,"boot_id":bridge["boot_id"]},
        "scope":"serial real-wallet eligibility through complete observations; separate original-target drain cannot upgrade outcomes"}),
    )
}

fn execute(path: &Path, origin: Instant) -> Result<bool> {
    let run = Run::load(path)?;
    let writer = if run.plan.is_nsr() {
        Writer::new_nsr(&run.plan.output_directory)?
    } else {
        Writer::new(&run.plan.output_directory)?
    };
    nsr_preoffer_environment(&writer, run.plan.schema == "cec-wallet-end-to-end-plan-v4")?;
    let mut trace = Trace {
        schema: run.plan.trace_schema(),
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
    if run.plan.is_nsr() {
        trace.bounds["plan_schema"] = json!(run.plan.schema);
        trace.bounds["plan_sha256"] = json!(run.plan_sha256);
        trace.bounds["declared_drain_seconds"] = json!(run.plan.drain_seconds);
        trace.bounds["drain_max_seconds"] = json!(run.plan.drain_max_seconds());
    }
    writer.save(&trace)?;
    if let Err(error) = setup(&run, &mut trace, &writer, origin) {
        trace.state = "SETUP_FAILED";
        for action in &mut trace.actions {
            action.failure_code = Some(error.0);
        }
        writer.save(&trace)?;
        return Ok(false);
    }
    if let Err(error) = nsr_preoffer_barrier(
        &run,
        &writer,
        origin,
        run.plan.schema == "cec-wallet-end-to-end-plan-v4",
    ) {
        trace.state = "SETUP_FAILED";
        for action in &mut trace.actions {
            action.failure_code = Some(error.0);
        }
        writer.save(&trace)?;
        return Ok(false);
    }
    let serial_cutoff = if let Some(seconds) = run.plan.serial_completion_seconds {
        let serial = serial_measurement_clock(origin, seconds)?;
        let cutoff = serial["completion_cutoff_ns"]
            .as_u64()
            .ok_or(Failure("SERIAL_CLOCK_BOUND"))?;
        trace.bounds["serial_measurement"] = serial;
        Some(cutoff)
    } else {
        None
    };
    trace.state = "RUNNING";
    writer.save(&trace)?;
    for (index, action) in run.plan.actions.iter().enumerate() {
        let start = ns(origin);
        let Some(deadline) = serial_deadline(start, action.deadline_seconds, serial_cutoff)? else {
            // No zero clocks or new commands after the whole budget. Every
            // remaining planned row stays visible as genuinely not dispatched.
            trace.actions[index].failure_code = Some("SERIAL_COMPLETION_CUTOFF");
            writer.save(&trace)?;
            continue;
        };
        trace.actions[index].started_ns = Some(start);
        trace.actions[index].deadline_ns = Some(deadline);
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
    if serial_cutoff.is_some() {
        trace.bounds["serial_measurement"]["measurement_finished_ns"] = json!(ns(origin));
    }
    let passed = trace.actions.iter().all(|action| action.outcome == "PASS");
    trace.state = if passed { "PASS" } else { "INCOMPLETE" };
    trace.summary = Some(json!({"scope":"bounded_closed_loop_wallet_driver_only",
        "warmup":sample_summary(&trace.actions, Sample::Warmup),"measured":sample_summary(&trace.actions, Sample::Measured)}));
    writer.save(&trace)?;
    if let Some(seconds) = run.plan.drain_seconds {
        let collected = drain(&run, &trace, &writer, origin, seconds)?;
        return Ok(passed && collected);
    }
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
    fn drain_test_ok<T>(result: Result<T>) -> T {
        match result {
            Ok(value) => value,
            Err(_) => panic!("DRAIN_PUBLIC_TEST_FAILURE"),
        }
    }

    #[test]
    fn repository_selection_retains_compile_time_default() {
        let expected = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../..")
            .canonicalize()
            .unwrap();
        assert_eq!(drain_test_ok(repository_root(None)), expected);
    }

    #[test]
    fn repository_selection_rejects_every_invalid_explicit_value_without_fallback() {
        let invalid = |value| {
            assert!(matches!(
                repository_root(Some(value)),
                Err(Failure("LAB_REPOSITORY_INVALID"))
            ));
        };
        invalid(OsString::new());
        invalid(OsString::from("relative/repository"));
        invalid(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join(format!("missing-repository-{}", std::process::id()))
                .into_os_string(),
        );
        invalid(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("Cargo.toml")
                .into_os_string(),
        );
    }

    #[test]
    fn explicit_sibling_runtime_repository_preserves_strict_local_containment() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let default = drain_test_ok(repository_root(None));
        let base = default.join(".local").join(format!(
            "e2e-repository-root-public-{}-{}",
            std::process::id(),
            NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
        ));
        let build = base.join("build-repository");
        let runtime = base.join("runtime-repository");
        let runtime_child = runtime.join("canonicalize-child");
        let build_local = build.join(".local");
        let runtime_local = runtime.join(".local");
        let run = runtime_local.join("runs/public-synthetic-run");
        for directory in [&build_local, &runtime_child, &run] {
            fs::DirBuilder::new()
                .recursive(true)
                .mode(0o700)
                .create(directory)
                .unwrap();
        }

        let selected = drain_test_ok(repository_root(Some(
            runtime_child.join("..").into_os_string(),
        )));
        assert_eq!(selected, runtime.canonicalize().unwrap());
        let selected_local = selected.join(".local").canonicalize().unwrap();
        let run = run.canonicalize().unwrap();
        assert!(inside(&selected_local, &run, true).is_ok());
        assert!(matches!(
            inside(&build_local.canonicalize().unwrap(), &run, true),
            Err(Failure("PATH_OUTSIDE_RUN"))
        ));

        fs::remove_dir_all(base).unwrap();
    }

    #[test]
    fn sequential_drain_explicit_null_is_not_absent() {
        for schema in [
            "cec-wallet-end-to-end-plan-v1",
            "cec-wallet-end-to-end-plan-v2",
        ] {
            let mut value = plan_value();
            value["schema"] = json!(schema);
            value["drain_seconds"] = Value::Null;
            assert!(serde_json::from_value::<Plan>(value).is_err(), "{schema}");
        }
    }
    #[test]
    fn sequential_drain_requires_explicit_bounded_v2_plan() {
        let mut value = plan_value();
        value["schema"] = json!("cec-wallet-end-to-end-plan-v2");
        let plan: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(plan.shape().is_err());
        for seconds in [0, 121] {
            value["drain_seconds"] = json!(seconds);
            let plan: Plan = serde_json::from_value(value.clone()).unwrap();
            assert!(plan.shape().is_err());
        }
        value["drain_seconds"] = json!(30);
        let plan: Plan = serde_json::from_value(value.clone()).unwrap();
        assert!(plan.shape().is_ok());
        value["schema"] = json!("cec-wallet-end-to-end-plan-v1");
        let plan: Plan = serde_json::from_value(value).unwrap();
        assert!(plan.shape().is_err());
    }

    fn submitted_observation() -> Observation {
        let plan: Plan = serde_json::from_value(plan_value()).unwrap();
        let mut action = Observation::new(&plan.actions[0]);
        action.outcome = "TIMED_OUT";
        action.tx_id_hex = Some("a".repeat(64));
        action.deadline_ns = Some(100);
        action
            .commands
            .push(json!({"command":"send","offsets_ns":{"submit_request_started":20}}));
        action
    }

    #[test]
    fn sequential_drain_requires_actual_submission_not_journal_or_attempt() {
        let mut action = submitted_observation();
        assert!(drain_submitted(&action));
        action.commands.clear();
        action.attempted = true;
        action.mark("pending_journal_complete", 10);
        assert!(!drain_submitted(&action));
        action
            .commands
            .push(json!({"command":"scan","offsets_ns":{"submit_request_started":20}}));
        assert!(!drain_submitted(&action));
        action.commands[0]["command"] = json!("retry");
        assert!(drain_submitted(&action));
        action.tx_id_hex = None;
        assert!(!drain_submitted(&action));
    }

    #[test]
    fn sequential_drain_never_promotes_late_original_completion() {
        let mut action = submitted_observation();
        action.mark("checkpoint_inclusion_verified", 105);
        action.mark("target_notes_spendable", 110);
        let before = serde_json::to_vec(&action).unwrap();
        let row = drain_action(0, &action);
        assert_eq!(row.disposition, "COMPLETE_BEFORE_DRAIN");
        assert_eq!(row.original_outcome, "TIMED_OUT");
        assert!(!action.timely("checkpoint_inclusion_verified"));
        assert_eq!(serde_json::to_vec(&action).unwrap(), before);
    }

    #[test]
    fn sequential_drain_keeps_unreached_dependency_unsubmitted() {
        let mut action = submitted_observation();
        action.outcome = "DEPENDENCY_UNREACHED";
        action.depends_on = Some(0);
        action.commands.clear();
        action.tx_id_hex = None;
        let before = serde_json::to_vec(&action).unwrap();
        let row = drain_action(1, &action);
        assert_eq!(row.disposition, "NOT_SUBMITTED");
        assert_eq!(row.original_outcome, "DEPENDENCY_UNREACHED");
        assert_eq!(serde_json::to_vec(&action).unwrap(), before);
    }

    #[test]
    fn sequential_drain_retains_invalid_original_evidence() {
        let mut action = submitted_observation();
        action.outcome = "INVALID_EVIDENCE";
        let row = drain_action(0, &action);
        assert_eq!(row.disposition, "INVALID_ORIGINAL_EVIDENCE");
        assert_eq!(row.failure_code, Some("INVALID_ORIGINAL_EVIDENCE"));
    }

    #[test]
    fn sequential_drain_late_inflight_result_is_not_timely_resolution() {
        let check = json!({"code":"VERIFIED","checkpoint":{"height":3},
            "checkpoint_inclusion_verified_ns":80,"target_notes_spendable_ns":90,
            "target_notes_spendable":true,"finished_ns":100});
        assert_eq!(drain_resolved(&check, 100), Some(100));
        assert_eq!(drain_resolved(&check, 99), None);
        for field in [
            "checkpoint",
            "target_notes_spendable_ns",
            "checkpoint_inclusion_verified_ns",
        ] {
            let mut absent = check.clone();
            absent[field] = Value::Null;
            assert_eq!(drain_resolved(&absent, 100), None);
        }
        let mut wrong = check;
        wrong["target_notes_spendable_ns"] = json!(70);
        assert_eq!(drain_resolved(&wrong, 100), None);
    }

    #[test]
    fn sequential_drain_empty_and_warmup_only_never_invent_measured_drain_time() {
        let mut measured = submitted_observation();
        measured.commands.clear();
        let before = serde_json::to_vec(&measured).unwrap();
        let mut warmup = submitted_observation();
        warmup.sample = Sample::Warmup;
        warmup.mark("checkpoint_inclusion_verified", 50);
        warmup.mark("target_notes_spendable", 60);
        for warmup_submitted in [false, true] {
            let mut rows = vec![drain_action(0, &measured)];
            if warmup_submitted {
                rows.push(drain_action(1, &warmup));
            }
            let mut population = DrainPopulation::new(Sample::Measured, &rows, 200);
            population.observe(&rows, 250, 300);
            population.finish(&rows);
            assert_eq!(population.planned, 1);
            assert_eq!(population.submitted, 0);
            assert_eq!(population.excluded_not_submitted, 1);
            assert_eq!(population.disposition, "EMPTY_SUBMITTED_POPULATION");
            assert_eq!(population.first_observed_drained_ns, None);
            let warmup_population = DrainPopulation::new(Sample::Warmup, &rows, 200);
            assert_eq!(
                warmup_population.first_observed_drained_ns,
                warmup_submitted.then_some(200)
            );
        }
        assert_eq!(serde_json::to_vec(&measured).unwrap(), before);
    }

    #[test]
    fn sequential_drain_unknown_absence_and_failure_remain_distinct() {
        let original = submitted_observation();
        let frozen = serde_json::to_vec(&original).unwrap();
        for check in [
            json!({"code":"UNAVAILABLE","finished_ns":210,"checkpoint":null,"verified_height":null}),
            json!({"code":"VERIFIED","finished_ns":210,"checkpoint":null,"verified_height":4,
                "target_notes_spendable":false}),
            json!({"code":"OBSERVATION_FAILED","finished_ns":210,"failure_code":"DRAIN_SIGNED_SCAN_REJECTED",
                "command":{"command":"scan","succeeded":false,"offsets_ns":{"command_started":200}}}),
        ] {
            let hard_failure = check["code"] == "OBSERVATION_FAILED";
            let retained = check.clone();
            let mut rows = vec![drain_action(0, &original)];
            let mut population = DrainPopulation::new(Sample::Measured, &rows, 200);
            retain_drain_check(&mut rows[0], check, 300);
            population.observe(&rows, 215, 300);
            population.finish(&rows);
            assert_eq!(rows[0].checks[0], retained);
            assert_eq!(rows[0].failure_code.is_some(), hard_failure);
            assert_eq!(rows[0].resolved_at_ns, None);
            assert_eq!(population.unresolved_at_cutoff, Some(1));
            assert_eq!(population.first_observed_drained_ns, None);
            assert_eq!(
                population.disposition,
                if hard_failure {
                    "OBSERVATION_FAILED"
                } else {
                    "UNRESOLVED_AT_CUTOFF"
                }
            );
        }
        assert_eq!(serde_json::to_vec(&original).unwrap(), frozen);
    }

    #[test]
    fn sequential_drain_late_receipt_is_final_but_not_checkpoint_resolution() {
        // Public command-shape checks only; this does not fabricate native proof evidence.
        let tx = [42; 32];
        let outcome = Ok(cli::Outcome {
            exit_code: 0,
            value: json!({"tx_id_hex":hex::encode(tx),
            "state":"FINAL_NOT_YET_SPENDABLE","receipt_independently_verified":true}),
        });
        let mut command = json!({"command":"receive","succeeded":true,"tx_id_hex":hex::encode(tx),
            "offsets_ns":{"recipient_verification_started":200,"recipient_verification_complete":210,"command_finished":215}});
        assert_eq!(
            drain_test_ok(drain_receive_clock(&outcome, &command, &tx)),
            Some(210)
        );
        let mut row = drain_action(0, &submitted_observation());
        retain_drain_check(
            &mut row,
            json!({"code":"VERIFIED","finished_ns":220,
            "native_receipt_verified_ns":210,"native_recipient_verified_ns":210,"final_verified_ns":210,
            "checkpoint":null,"checkpoint_inclusion_verified_ns":null,"target_notes_spendable":false,
            "target_notes_spendable_ns":null}),
            300,
        );
        assert_eq!(row.disposition, "PENDING");
        assert_eq!(row.resolved_at_ns, None);
        let unavailable = Err(cli::CliError::Api(Code::Unavailable));
        assert_eq!(
            drain_test_ok(drain_receive_clock(&unavailable, &command, &tx)),
            None
        );
        let invalid = Err(cli::CliError::Wallet(cec_wallet::WalletError::Crypto));
        assert!(matches!(
            drain_receive_clock(&invalid, &command, &tx),
            Err(Failure("DRAIN_NATIVE_RECEIPT_REJECTED"))
        ));
        command["offsets_ns"]["recipient_verification_complete"] = Value::Null;
        assert!(matches!(
            drain_receive_clock(&outcome, &command, &tx),
            Err(Failure("DRAIN_NATIVE_RECEIPT_CLOCK"))
        ));
    }

    #[test]
    fn sequential_drain_records_late_inflight_success_without_promoting_population() {
        let original = submitted_observation();
        let frozen = serde_json::to_vec(&original).unwrap();
        for finish in [299, 301] {
            let mut rows = vec![drain_action(0, &original)];
            let mut population = DrainPopulation::new(Sample::Measured, &rows, 200);
            retain_drain_check(
                &mut rows[0],
                json!({"code":"VERIFIED","checkpoint":{"height":4},
                "finished_ns":finish,"checkpoint_inclusion_verified_ns":270,"target_notes_spendable":true,
                "target_notes_spendable_ns":280}),
                300,
            );
            population.observe(&rows, finish, 300);
            population.finish(&rows);
            assert_eq!(
                population.first_observed_drained_ns,
                (finish <= 300).then_some(finish)
            );
            assert_eq!(
                population.unresolved_at_cutoff,
                Some(usize::from(finish > 300))
            );
            assert_eq!(rows[0].checks.len(), 1);
        }
        assert_eq!(serde_json::to_vec(&original).unwrap(), frozen);
    }

    #[test]
    fn sequential_drain_bookkeeping_lateness_keeps_timely_resolution_clock() {
        let mut rows = vec![drain_action(0, &submitted_observation())];
        let mut population = DrainPopulation::new(Sample::Measured, &rows, 200);
        retain_drain_check(
            &mut rows[0],
            json!({"code":"VERIFIED","checkpoint":{"height":4},
            "finished_ns":299,"checkpoint_inclusion_verified_ns":270,"target_notes_spendable":true,
            "target_notes_spendable_ns":280}),
            300,
        );
        population.observe(&rows, 301, 300);
        population.finish(&rows);
        assert_eq!(population.unresolved_at_cutoff, Some(0));
        assert_eq!(population.disposition, "DRAINED_WITHIN_BOUND");
        assert_eq!(population.first_observed_drained_ns, Some(299));
    }

    #[test]
    fn sequential_drain_writer_caps_output_and_preserves_terminal_trace() {
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let base = Path::new(env!("CARGO_MANIFEST_DIR"))
            .join("../../.local")
            .join(format!(
                "e2e-drain-public-writer-{}-{}",
                std::process::id(),
                NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed)
            ));
        fs::DirBuilder::new().mode(0o700).create(&base).unwrap();
        let writer = drain_test_ok(Writer::new(&base.join("output")));
        let original = json!({"state":"PASS","public_synthetic":true});
        drain_test_ok(writer.save_named("trace", &original));
        let frozen = fs::read(writer.directory.join("trace.json")).unwrap();
        let running = json!({"state":"RUNNING","in_flight_action":1});
        drain_test_ok(writer.save_named("drain", &running));
        assert!(matches!(
            writer.save_named("drain", &"x".repeat(MAX_TRACE)),
            Err(Failure("TRACE_LIMIT"))
        ));
        assert_eq!(
            fs::read(writer.directory.join("trace.json")).unwrap(),
            frozen
        );
        let retained: Value =
            serde_json::from_slice(&fs::read(writer.directory.join("drain.json")).unwrap())
                .unwrap();
        assert_eq!(retained, running);
        assert!(!writer.directory.join("drain.next").exists());
        assert!(matches!(
            writer.save_named("../trace", &original),
            Err(Failure("TRACE_NAME"))
        ));
        fs::remove_dir_all(base).unwrap();
    }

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
    fn nsr_v4_drain_bound_is_versioned_exact_and_does_not_extend_legacy() {
        // Structural bound checks only, with no fabricated native/payment evidence.
        let hash = "ab".repeat(32);
        let mut value = plan_value();
        value["schema"] = json!("cec-wallet-end-to-end-plan-v4");
        value["drain_seconds"] = json!(240);
        let mut plan: Plan = serde_json::from_value(value).expect("NSR_DRAIN_PLAN");
        drain_test_ok(plan.shape());
        let mut trace = Trace {
            schema: plan.trace_schema(),
            state: "PASS",
            clock: "synthetic-bound-check",
            run_id: plan.run_id.clone(),
            run_manifest_sha256: plan.run_manifest_sha256.clone(),
            mode: "cec",
            provenance: Value::Null,
            bounds: json!({"plan_schema":plan.schema,"plan_sha256":hash,"declared_drain_seconds":240,"drain_max_seconds":900}),
            setup_commands: vec![],
            initial_empty_wallet_checks: vec![],
            actions: vec![],
            summary: None,
        };
        assert_eq!(trace.schema, "cec-wallet-end-to-end-trace-v2");
        assert_eq!(plan.drain_schema(), "cec-wallet-end-to-end-drain-v2");
        drain_test_ok(validate_drain_bound(&plan, &hash, &trace, 240));
        assert!(matches!(
            validate_drain_bound(&plan, &hash, &trace, 120),
            Err(Failure("DRAIN_BOUND"))
        ));
        assert!(matches!(
            validate_drain_bound(&plan, &"cd".repeat(32), &trace, 240),
            Err(Failure("DRAIN_BOUND"))
        ));
        plan.drain_seconds = Some(900);
        trace.bounds["declared_drain_seconds"] = json!(900);
        drain_test_ok(validate_drain_bound(&plan, &hash, &trace, 900));
        plan.drain_seconds = Some(901);
        trace.bounds["declared_drain_seconds"] = json!(901);
        assert!(matches!(
            validate_drain_bound(&plan, &hash, &trace, 901),
            Err(Failure("DRAIN_BOUND"))
        ));
        for schema in [
            "cec-wallet-end-to-end-plan-v2",
            "cec-wallet-end-to-end-plan-v3",
        ] {
            plan.schema = schema.into();
            plan.drain_seconds = Some(120);
            trace.schema = plan.trace_schema();
            trace.bounds = Value::Null;
            drain_test_ok(validate_drain_bound(&plan, &hash, &trace, 120));
            assert_eq!(plan.drain_schema(), "cec-wallet-end-to-end-drain-v1");
            plan.drain_seconds = Some(240);
            assert!(matches!(
                validate_drain_bound(&plan, &hash, &trace, 240),
                Err(Failure("DRAIN_BOUND"))
            ));
        }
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
    #[test]
    fn serial_whole_deadline_caps_actions_and_never_resets() {
        assert_eq!(drain_test_ok(serial_deadline(10, 300, Some(20))), Some(20));
        assert_eq!(drain_test_ok(serial_deadline(19, 300, Some(20))), Some(20));
        assert_eq!(drain_test_ok(serial_deadline(20, 300, Some(20))), None);
        assert_eq!(drain_test_ok(serial_deadline(21, 300, Some(20))), None);
        assert_eq!(
            drain_test_ok(serial_deadline(0, 300, Some(9600_000_000_000))),
            Some(300_000_000_000)
        );
    }
    #[test]
    fn serial_whole_deadline_refuses_overflow_without_saturation() {
        assert!(serial_deadline(u64::MAX, 1, None).is_err());
        assert!(serial_deadline(0, u64::MAX, None).is_err());
    }
    #[test]
    fn serial_plan_requires_explicit_positive_v4_dependency_bound() {
        let mut value = plan_value();
        value["schema"] = json!("cec-wallet-end-to-end-plan-v4");
        value["drain_seconds"] = json!(240);
        value["actions"] = json!([value["actions"][0].clone(), value["actions"][0].clone()]);
        value["actions"][1]["depends_on"] = json!(0);
        value["serial_completion_seconds"] = json!(240);
        assert!(
            serde_json::from_value::<Plan>(value.clone())
                .unwrap()
                .shape()
                .is_ok()
        );
        for bad in [json!(0), json!(241), json!(true), Value::Null] {
            let mut wrong = value.clone();
            wrong["serial_completion_seconds"] = bad;
            assert!(match serde_json::from_value::<Plan>(wrong) {
                Err(_) => true,
                Ok(plan) => plan.shape().is_err(),
            });
        }
        value["actions"][1]["depends_on"] = Value::Null;
        assert!(
            serde_json::from_value::<Plan>(value)
                .unwrap()
                .shape()
                .is_err()
        );
    }
    #[test]
    fn serial_trace_exports_actual_epoch_and_host_bridge() {
        let serial = json!({"epoch_ns":10,"completion_cutoff_ns":20,"clock_bridge":{"clock_name":"CLOCK_MONOTONIC"}});
        let trace = Trace {
            schema: "cec-wallet-end-to-end-trace-v2",
            state: "INCOMPLETE",
            clock: "single-process-Instant-origin-nanoseconds",
            run_id: "a".repeat(32),
            run_manifest_sha256: "b".repeat(64),
            mode: "cec",
            provenance: json!({}),
            bounds: json!({"serial_measurement":serial}),
            setup_commands: vec![],
            initial_empty_wallet_checks: vec![],
            actions: vec![],
            summary: None,
        };
        let value = serde_json::to_value(trace).unwrap();
        assert_eq!(value["arrival_start_ns"], 10);
        assert_eq!(value["arrival_window_end_ns"], 20);
        assert_eq!(value["global_drain_deadline_ns"], 20);
        assert_eq!(value["clock_bridge"]["clock_name"], "CLOCK_MONOTONIC");
    }
    #[test]
    fn serial_measurement_bridge_binds_whole_epoch_to_original_process() {
        let value = drain_test_ok(serial_measurement_clock(Instant::now(), 9600));
        assert_eq!(
            value["completion_cutoff_ns"].as_u64().unwrap() - value["epoch_ns"].as_u64().unwrap(),
            9600_000_000_000
        );
        assert_eq!(
            value["epoch_ns"],
            value["clock_bridge"]["rust_relative_marker_ns"]
        );
        assert_eq!(value["generation"]["pid"], std::process::id());
        assert_eq!(
            value["generation"]["boot_id"],
            value["clock_bridge"]["boot_id"]
        );
        assert!(value["generation"]["start_ticks"].as_u64().unwrap() > 0);
    }
}
