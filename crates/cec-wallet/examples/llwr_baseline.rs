//! B0 M2 explicit-driver reference: six production Wallet objects remain open
//! across genuine warmups and three isolated measured payments. No scheduler.
//! Production sources, age persistence and native full VerifiedReplay are unchanged.
//! This intentionally continues full history download/replay and full private rewrites.
use cec_abci::{genesis::ApplicationGenesis, observer::VerifiedReplay};
use cec_api::{http::post_blocking, ArtifactKind, Code, Request};
use cec_core::Id;
use cec_crypto::ProfileArtifacts;
use cec_wallet::{PaymentRequest, Wallet, WalletTimings};
use serde::Deserialize;
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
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
const MAX_CONFIG: usize = 64 * 1024;
const MAX_RESPONSE: usize = 64 * 1024 * 1024;
const MAX_TRACE: usize = 128 * 1024 * 1024;
const MAX_HEIGHT: u64 = 4096;
const MAX_HISTORY: usize = 1024 * 1024 * 1024;

#[derive(Clone, Copy)]
struct Failure(&'static str);
type Result<T> = std::result::Result<T, Failure>;
fn checked<T, E>(value: std::result::Result<T, E>, code: &'static str) -> Result<T> {
    value.map_err(|_| Failure(code))
}
fn require(value: bool, code: &'static str) -> Result<()> {
    if value {
        Ok(())
    } else {
        Err(Failure(code))
    }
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

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PairPlan {
    sender_config: PathBuf,
    recipient_config: PathBuf,
    warmup_request_file: PathBuf,
    request_file: PathBuf,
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
    deadline_seconds: u64,
    pairs: Vec<PairPlan>,
}
struct Pair {
    config: Config,
    sender: Wallet,
    recipient: Wallet,
    warmup: PaymentRequest,
    measured: PaymentRequest,
    request_hashes: [String; 2],
}
fn pinned(run: &Path, manifest: &Value, path: &Path) -> Result<()> {
    inside(run, path, true)?;
    private_metadata(path, false)?;
    let name = path
        .strip_prefix(run)
        .map_err(|_| Failure("PATH_OUTSIDE_RUN"))?
        .to_str()
        .ok_or(Failure("PATH_ENCODING"))?;
    require(
        manifest["immutable_files_sha256"][name].as_str() == Some(file_hash(path)?.as_str()),
        "TRUST_INPUT_CHANGED",
    )
}
fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = checked(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "TRACE_IO",
    )?;
    checked(file.write_all(bytes), "TRACE_IO")?;
    checked(file.sync_all(), "TRACE_IO")
}
fn save(dir: &Path, name: &str, value: &Value) -> Result<()> {
    let temporary = dir.join(format!(".{name}.pending"));
    write_new(
        &temporary,
        &checked(serde_json::to_vec_pretty(value), "TRACE_ENCODING")?,
    )?;
    checked(fs::rename(temporary, dir.join(name)), "TRACE_IO")?;
    checked(File::open(dir).and_then(|file| file.sync_all()), "TRACE_IO")
}
fn mark(row: &mut Value, name: &str, origin: Instant) {
    row["offsets_ns"][name] = json!(ns(origin));
}
fn remaining(deadline: Instant) -> Result<Duration> {
    deadline
        .checked_duration_since(Instant::now())
        .filter(|d| !d.is_zero())
        .ok_or(Failure("ACTION_DEADLINE"))
}
fn api(
    config: &Config,
    req: &Request,
    plan: &Plan,
    deadline: Instant,
) -> Result<std::result::Result<Value, Code>> {
    let timeout = remaining(deadline)?.min(Duration::from_millis(plan.artifact_timeout_ms));
    Ok(post_blocking(config.api_address, req, MAX_RESPONSE, timeout).and_then(|r| r.into_result()))
}
fn transient(code: Code) -> bool {
    matches!(
        code,
        Code::Unavailable | Code::Busy | Code::NotReady | Code::NotFound
    )
}
fn network(
    config: &Config,
    genesis: &ApplicationGenesis,
    plan: &Plan,
    deadline: Instant,
) -> Result<()> {
    let remote = checked(
        api(config, &Request::GetNetwork, plan, deadline)?,
        "NETWORK_UNAVAILABLE",
    )?;
    let ledger = genesis.ledger();
    for (name, wanted) in [
        ("network_id_hex", ledger.context().network),
        ("config_hash_hex", ledger.context().config),
        ("profile_id_hex", ledger.context().profile),
        ("genesis_hash_hex", ledger.genesis_hash()),
        ("engine_genesis_sha256_hex", genesis.engine_sha256()),
    ] {
        require(ident(field(&remote, name)?)? == wanted, "NETWORK_CONTEXT")?;
    }
    require(
        remote["mode"] == "cec"
            && checked(
                cec_api::decode(field(&remote, "network_descriptor_b64")?, 1024 * 1024),
                "NETWORK_CONTEXT",
            )? == ledger.descriptor().bytes()
            && checked(
                cec_api::decode(field(&remote, "crypto_profile_b64")?, 1024 * 1024),
                "NETWORK_CONTEXT",
            )? == read(&config.crypto_profile, 1024 * 1024, true)?,
        "NETWORK_CONTEXT",
    )
}
struct CacheLock(File);
impl Drop for CacheLock {
    fn drop(&mut self) {
        let _ = self.0.unlock();
    }
}
fn cache_lock(config: &Config) -> Result<CacheLock> {
    if !config.history_cache.exists() {
        checked(
            fs::DirBuilder::new()
                .mode(0o700)
                .create(&config.history_cache),
            "CACHE_IO",
        )?;
    }
    private_metadata(&config.history_cache, true)?;
    let path = config.history_cache.join("cache.lock");
    let file = checked(
        OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path),
        "CACHE_IO",
    )?;
    private_metadata(&path, false)?;
    checked(file.try_lock(), "CACHE_ALREADY_OPEN")?;
    Ok(CacheLock(file))
}
fn cache_write(config: &Config, name: &str, bytes: &[u8]) -> Result<()> {
    let temporary = config.history_cache.join(format!(".{name}.llwr-pending"));
    write_new(&temporary, bytes)?;
    checked(
        fs::rename(temporary, config.history_cache.join(name)),
        "CACHE_IO",
    )?;
    checked(
        File::open(&config.history_cache).and_then(|f| f.sync_all()),
        "CACHE_IO",
    )
}
#[derive(Deserialize)]
struct Checkpoint {
    height: u64,
    block_json_b64: String,
    commit_json_b64: String,
}
#[derive(Deserialize)]
struct Page {
    checkpoints: Vec<Checkpoint>,
    next_height: u64,
    tip_height: u64,
}
// Deliberately full B0 path: old blocks are downloaded, native verified and CEC
// replayed again. Both wallet objects receive the same verified maximum prefix.
fn sync(
    pair: &mut Pair,
    genesis: &ApplicationGenesis,
    plan: &Plan,
    deadline: Instant,
    row: &mut Value,
    origin: Instant,
) -> Result<(u64, bool)> {
    let _lock = cache_lock(&pair.config)?;
    let started = ns(origin);
    let mut next = 1;
    let mut target = None;
    let mut total = 0usize;
    let mut busy = 0;
    loop {
        let value = match api(
            &pair.config,
            &Request::StreamCheckpoints {
                from_height: next,
                limit: 1,
            },
            plan,
            deadline,
        )? {
            Ok(value) => value,
            Err(Code::Busy) if busy < 8 => {
                busy += 1;
                thread::sleep(
                    remaining(deadline)?.min(Duration::from_millis(plan.poll_interval_ms)),
                );
                continue;
            }
            Err(_) => return Err(Failure("HISTORY_FETCH")),
        };
        let page: Page = checked(serde_json::from_value(value), "HISTORY_PAGE")?;
        require(
            page.tip_height <= MAX_HEIGHT && page.checkpoints.len() <= 1,
            "HISTORY_LIMIT",
        )?;
        let end = *target.get_or_insert(page.tip_height);
        require(page.tip_height >= end, "HISTORY_REWOUND")?;
        if end == 0 {
            require(
                next == 1 && page.checkpoints.is_empty() && page.next_height == 1,
                "HISTORY_PAGE",
            )?;
            break;
        }
        require(
            page.checkpoints.len() == 1
                && page.next_height == next + 1
                && page.checkpoints[0].height == next,
            "HISTORY_PAGE",
        )?;
        let checkpoint = &page.checkpoints[0];
        let block = checked(
            cec_api::decode(&checkpoint.block_json_b64, 48 * 1024 * 1024),
            "HISTORY_ENCODING",
        )?;
        let commit = checked(
            cec_api::decode(&checkpoint.commit_json_b64, 4 * 1024 * 1024),
            "HISTORY_ENCODING",
        )?;
        total = total
            .checked_add(block.len())
            .and_then(|v| v.checked_add(commit.len()))
            .ok_or(Failure("HISTORY_LIMIT"))?;
        require(total <= MAX_HISTORY, "HISTORY_LIMIT")?;
        cache_write(&pair.config, &format!("block-{next}.json"), &block)?;
        cache_write(&pair.config, &format!("commit-{next}.json"), &commit)?;
        if next == end {
            break;
        }
        next += 1;
    }
    let height = target.ok_or(Failure("HISTORY_PAGE"))?;
    let fetched = ns(origin);
    remaining(deadline)?;
    let crypto = genesis.crypto();
    let replay = if height == 0 {
        None
    } else {
        Some(checked(
            VerifiedReplay::replay(
                genesis,
                &pair.config.native_observer,
                &pair.config.engine_genesis_file,
                &pair.config.history_cache,
                height,
            ),
            "FULL_NATIVE_REPLAY",
        )?)
    };
    let verified = ns(origin);
    let included = row["tx_id_hex"]
        .as_str()
        .and_then(|raw| cec_api::id(raw).ok())
        .is_some_and(|tx| {
            replay
                .as_ref()
                .is_some_and(|replay| replay.ledger().applied().contains_key(&tx))
        });
    let sync_index = row["syncs"]
        .as_array()
        .ok_or(Failure("TRACE_ENCODING"))?
        .len();
    row["syncs"].as_array_mut().ok_or(Failure("TRACE_ENCODING"))?.push(json!({"height":height,
        "fetch_started_ns":started,"fetch_complete_ns":fetched,"native_verify_and_cec_replay_complete_ns":verified,
        "scan_and_durable_persistence_complete_ns":null,"blocks_fetched":height,"raw_block_commit_bytes_fetched":total,"busy_retries":busy,
        "native_verification_ns":null,"cec_replay_ns":null,"trial_decryption_ns":null,"scan_persistence_ns":null,
        "missing_reason":"public_baseline_apis_expose_inclusive_spans_only"}));
    if included {
        row["checkpointed"] = json!(true);
        if row["offsets_ns"]["verified_checkpoint"].is_null() {
            row["offsets_ns"]["verified_checkpoint"] = json!(verified);
        }
    }
    // Preserve an authenticated but late checkpoint before the deadline gate.
    remaining(deadline)?;
    match &replay {
        Some(replay) => {
            checked(pair.sender.scan(&crypto, replay), "SENDER_SIGNED_SCAN")?;
            checked(
                pair.recipient.scan(&crypto, replay),
                "RECIPIENT_SIGNED_SCAN",
            )?;
        }
        None => {
            checked(
                pair.sender.initialize_genesis(
                    &crypto,
                    genesis.ledger(),
                    genesis.ledger().genesis_hash(),
                ),
                "SENDER_GENESIS_SCAN",
            )?;
            checked(
                pair.recipient.initialize_genesis(
                    &crypto,
                    genesis.ledger(),
                    genesis.ledger().genesis_hash(),
                ),
                "RECIPIENT_GENESIS_SCAN",
            )?;
        }
    }
    let scanned = ns(origin);
    row["syncs"][sync_index]["scan_and_durable_persistence_complete_ns"] = json!(scanned);
    row["offsets_ns"]["durable_scan_returned"] = json!(scanned);
    // A late durable scan remains evidence, never a timely completion.
    remaining(deadline)?;
    Ok((height, included))
}
// Crash-censored traces retain the latest completed boundary before any HTTP
// dispatch. The final trace remains allowlisted and never copies wallet inputs.
fn save_observation(plan: &Plan, index: usize, row: &Value) -> Result<()> {
    let mut trace = json_file(&plan.output_directory.join("trace.json"), MAX_TRACE)?;
    trace["observations"][index] = row.clone();
    save(&plan.output_directory, "trace.json", &trace)
}
fn payment(
    pair: &mut Pair,
    measured: bool,
    index: usize,
    genesis: &ApplicationGenesis,
    plan: &Plan,
    row: &mut Value,
    origin: Instant,
) -> Result<()> {
    let started = Instant::now();
    let deadline = started
        .checked_add(Duration::from_secs(plan.deadline_seconds))
        .ok_or(Failure("ACTION_DEADLINE"))?;
    row["started_ns"] = json!(relative_ns(origin, started)?);
    row["deadline_ns"] = json!(relative_ns(origin, deadline)?);
    mark(row, "intent_created", origin);
    // Every warm operation still performs the production baseline full sync;
    // retention is real Wallet objects, not a claim of incremental performance.
    sync(pair, genesis, plan, deadline, row, origin)?;
    mark(row, "sender_synchronized", origin);
    save_observation(plan, index, row)?;
    let request = if measured {
        &pair.measured
    } else {
        &pair.warmup
    };
    let mut timings = WalletTimings::new(origin);
    let result = pair
        .sender
        .prepare_payment_with_timings(&genesis.crypto(), request, &mut timings);
    row["preparation"] = checked(timings.public_json(), "SAFE_TIMING_ENCODING")?;
    let submission = checked(result, "PAYMENT_PREPARATION")?;
    row["constructed"] = json!(true);
    row["tx_id_hex"] = json!(hex::encode(submission.tx_id()));
    mark(row, "authorization_durably_persisted", origin);
    remaining(deadline)?;
    row["dispatch_intent_persisted"] = json!(true);
    save_observation(plan, index, row)?;
    row["offered"] = json!(true);
    mark(row, "first_dispatch", origin);
    row["dispatched"] = json!(true);
    let result = api(
        &pair.config,
        &Request::SubmitPayment {
            payment_b64: cec_api::encode(submission.bytes()),
        },
        plan,
        deadline,
    )?;
    mark(row, "submit_response", origin);
    match result {
        Ok(value)
            if value["tx_id_hex"] == row["tx_id_hex"]
                && matches!(
                    value["status"].as_str(),
                    Some("PENDING_UNKNOWN" | "CHECKPOINTED")
                ) =>
        {
            row["admitted"] = json!(true)
        }
        Ok(_) => return Err(Failure("SUBMIT_EVIDENCE")),
        Err(code) if transient(code) => row["submit_uncertain"] = json!(true),
        Err(_) => return Err(Failure("SUBMIT_REJECTED")),
    }
    save_observation(plan, index, row)?;
    let tx = *submission.tx_id();
    for poll in 0..plan.max_polls_per_action {
        remaining(deadline)?;
        row["poll_count"] = json!(poll + 1);
        if row["authenticated_final"] != true {
            match api(
                &pair.config,
                &Request::GetArtifact {
                    tx_id_hex: hex::encode(tx),
                    kind: ArtifactKind::Receipt,
                },
                plan,
                deadline,
            )? {
                Ok(value) => {
                    require(
                        ident(field(&value, "tx_id_hex")?)? == tx
                            && field(&value, "kind")? == "receipt",
                        "RECEIPT_IDENTITY",
                    )?;
                    let raw = checked(
                        cec_api::decode(
                            field(&value, "artifact_b64")?,
                            genesis.ledger().descriptor().limits().max_frame_bytes,
                        ),
                        "RECEIPT_ENCODING",
                    )?;
                    let request = if measured {
                        &pair.measured
                    } else {
                        &pair.warmup
                    };
                    // The production Wallet verifies real proofs, context, strict
                    // certificates, expected receiver/value, and persists finality.
                    mark(row, "receipt_verification_started", origin);
                    require(
                        checked(
                            pair.recipient
                                .receive_final(&genesis.crypto(), &raw, Some(request)),
                            "RECIPIENT_RECEIPT_VERIFICATION",
                        )? == tx,
                        "RECEIPT_IDENTITY",
                    )?;
                    row["authenticated_final"] = json!(true);
                    mark(row, "first_authenticated_receipt", origin);
                    remaining(deadline)?;
                    require(
                        checked(
                            pair.sender.receive_final(&genesis.crypto(), &raw, None),
                            "SENDER_RECEIPT_VERIFICATION",
                        )? == tx,
                        "RECEIPT_IDENTITY",
                    )?;
                    mark(row, "sender_authenticated_receipt", origin);
                    remaining(deadline)?;
                }
                Err(code) if transient(code) => {}
                Err(_) => return Err(Failure("RECEIPT_FETCH_REJECTED")),
            }
        }
        let (_, included) = sync(pair, genesis, plan, deadline, row, origin)?;
        if included {
            row["checkpointed"] = json!(true);
            if row["offsets_ns"]["verified_checkpoint"].is_null() {
                mark(row, "verified_checkpoint", origin);
            }
            mark(row, "durable_scan_returned", origin);
            let request = if measured {
                &pair.measured
            } else {
                &pair.warmup
            };
            mark(row, "witness_eligibility_check_started", origin);
            let spendable = checked(
                pair.recipient.received_spendability(&tx, request),
                "RECIPIENT_WITNESS_CHECK",
            )?;
            mark(row, "witness_eligibility_check_complete", origin);
            if spendable {
                row["spendable"] = json!(true);
                mark(row, "durable_spendable_observed", origin);
            }
            // Record actual witness/spendability facts even when they arrive late.
            remaining(deadline)?;
            if spendable && row["authenticated_final"] == true {
                return Ok(());
            }
        }
        save_observation(plan, index, row)?;
        thread::sleep(remaining(deadline)?.min(Duration::from_millis(plan.poll_interval_ms)));
    }
    Err(Failure("POLL_BUDGET_EXHAUSTED"))
}
fn load_config(path: &Path, plan: &Plan, manifest: &Value) -> Result<Config> {
    pinned(&plan.run_directory, manifest, path)?;
    let config: Config = checked(
        serde_json::from_slice(&read(path, MAX_CONFIG, true)?),
        "CONFIG_ENCODING",
    )?;
    require(
        config.schema == "cec-wallet-cli-v1"
            && config.api_address.ip().is_loopback()
            && config.api_address.port() != 0
            && (1..=4).contains(&config.proof_threads),
        "CONFIG_INVALID",
    )?;
    require(
        config.expected_engine_sha256 == field(manifest, "engine_genesis_sha256")?
            && config.expected_config_hash == field(manifest, "config_hash_hex")?,
        "TRUST_CONTEXT",
    )?;
    for path in [
        &config.engine_genesis_file,
        &config.crypto_profile,
        &config.crypto_lock,
        &config.verification_key,
        &config.cargo_lock,
    ] {
        pinned(&plan.run_directory, manifest, path)?;
    }
    inside(&plan.run_directory, &config.native_observer, true)?;
    private_metadata(&config.native_observer, false)?;
    let helper = manifest["binaries"]
        .as_object()
        .ok_or(Failure("RUN_BINARIES"))?
        .values()
        .find(|entry| {
            entry["file"]
                .as_str()
                .is_some_and(|name| plan.run_directory.join(name) == config.native_observer)
        })
        .ok_or(Failure("UNPINNED_NATIVE_HELPER"))?;
    require(
        file_hash(&config.native_observer)? == field(helper, "sha256")?,
        "NATIVE_HELPER_CHANGED",
    )?;
    for path in [&config.wallet_dir, &config.keyring_dir] {
        inside(&plan.run_directory, path, true)?;
        private_metadata(path, true)?;
        require(
            !plan.output_directory.starts_with(path) && !path.starts_with(&plan.output_directory),
            "TRACE_PRIVATE_OVERLAP",
        )?;
    }
    inside(&plan.run_directory, &config.history_cache, false)?;
    for path in [
        &config.wallet_dir,
        &config.keyring_dir,
        &plan.output_directory,
    ] {
        require(
            !path.starts_with(&config.history_cache) && !config.history_cache.starts_with(path),
            "CACHE_PRIVATE_OVERLAP",
        )?;
    }
    Ok(config)
}
fn relative_ns(origin: Instant, at: Instant) -> Result<u64> {
    let span = at
        .checked_duration_since(origin)
        .ok_or(Failure("CLOCK_ORDER"))?;
    checked(u64::try_from(span.as_nanos()), "CLOCK_OVERFLOW")
}
fn finish_payment(row: &mut Value, result: Result<()>, finished_ns: u64) {
    row["finished_ns"] = json!(finished_ns);
    let late = row["deadline_ns"]
        .as_u64()
        .is_some_and(|deadline| finished_ns >= deadline);
    row["deadline_exceeded"] = json!(late);
    row["stage_error_code"] = json!(result.as_ref().err().map(|failure| failure.0));
    if late {
        row["status"] = json!("FAIL");
        row["error_code"] = json!("ACTION_DEADLINE");
    } else if let Err(failure) = result {
        row["status"] = json!("FAIL");
        row["error_code"] = json!(failure.0);
    } else {
        row["status"] = json!("PASS");
    }
}
fn population(rows: &[Value]) -> Value {
    let count = |key: &str| rows.iter().filter(|row| row[key] == true).count();
    let ids = rows
        .iter()
        .filter_map(|r| r["tx_id_hex"].as_str())
        .collect::<BTreeSet<_>>();
    let completed = rows.iter().filter(|row| row["status"] == "PASS").count();
    let timed_out = rows
        .iter()
        .filter(|row| {
            matches!(
                row["error_code"].as_str(),
                Some("ACTION_DEADLINE" | "POLL_BUDGET_EXHAUSTED")
            )
        })
        .count();
    let failed = rows.iter().filter(|row| row["status"] == "FAIL").count() - timed_out;
    let not_run = rows.iter().filter(|row| row["status"] == "NOT_RUN").count();
    let unknown = rows
        .iter()
        .filter(|row| row["dispatched"] == true && row["spendable"] != true)
        .count();
    json!({"planned":rows.len(),"constructed":count("constructed"),"offered":count("offered"),"dispatched":count("dispatched"),
        "admitted_observable":count("admitted"),"unique_ids":ids.len(),"authenticated_final":count("authenticated_final"),
        "checkpointed":count("checkpointed"),"spendable":count("spendable"),"completed":completed,"failed":failed,
        "timed_out":timed_out,"not_run":not_run,"unknown_monetary_outcome":unknown,"remaining_backlog":unknown,
        "terminal_partition":{"pass":completed,"fail":failed,"timed_out":timed_out,"not_run":not_run},
        "partition_note":"terminal_partition_is_disjoint; lifecycle_counts_and_unknown_monetary_outcome_overlap"})
}
fn execute(path: &Path) -> Result<bool> {
    let origin = Instant::now();
    let raw = Zeroizing::new(read(path, 64 * 1024, true)?);
    let plan: Plan = checked(serde_json::from_slice(&raw), "PLAN_ENCODING")?;
    require(
        plan.schema == "cec-llwr-baseline-warm-v1"
            && plan.pairs.len() == 3
            && (1..=2000).contains(&plan.max_polls_per_action)
            && (10..=5000).contains(&plan.poll_interval_ms)
            && (10..=90000).contains(&plan.artifact_timeout_ms)
            && (1..=900).contains(&plan.deadline_seconds),
        "PLAN_INVALID",
    )?;
    let repository = repository_root(std::env::var_os("CEC_LAB_REPOSITORY"))?;
    inside(
        &checked(repository.join(".local").canonicalize(), "LOCAL_PATH")?,
        &plan.run_directory,
        true,
    )?;
    private_metadata(&plan.run_directory, true)?;
    inside(&plan.run_directory, path, true)?;
    inside(&plan.run_directory, &plan.output_directory, false)?;
    let manifest_path = plan.run_directory.join("manifest.json");
    let manifest = json_file(&manifest_path, 4 * 1024 * 1024)?;
    let sentinel_path = plan.run_directory.join("RUN-SENTINEL.json");
    let sentinel = json_file(&sentinel_path, 64 * 1024)?;
    require(
        file_hash(&manifest_path)? == plan.run_manifest_sha256
            && field(&manifest, "schema")? == "cec-lab-manifest-v0"
            && field(&manifest, "run_id")? == plan.run_id
            && field(&manifest, "canonical_path")?
                == plan
                    .run_directory
                    .to_str()
                    .ok_or(Failure("PATH_ENCODING"))?
            && field(&sentinel, "schema")? == "cec-lab-run-v0"
            && field(&sentinel, "run_id")? == plan.run_id
            && field(&sentinel, "canonical_path")? == field(&manifest, "canonical_path")?
            && field(&manifest, "sentinel_sha256")? == file_hash(&sentinel_path)?
            && std::str::from_utf8(&read(
                &plan.run_directory.join("manifest.sha256"),
                128,
                true,
            )?)
            .ok()
            .map(str::trim)
                == Some(plan.run_manifest_sha256.as_str()),
        "RUN_MANIFEST",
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
    checked(
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&plan.output_directory),
        "OUTPUT_ALREADY_EXISTS_OR_IO",
    )?;
    let mut rows=(0..6).map(|i|json!({"sample":if i<3 {"warmup"}else{"measured"},"pair_index":i%3,"status":"NOT_RUN",
        "error_code":null,"started_ns":null,"deadline_ns":null,"finished_ns":null,
        "constructed":false,"offered":false,"dispatched":false,"admitted":false,"authenticated_final":false,
        "checkpointed":false,"spendable":false,"tx_id_hex":null,"offsets_ns":{},"syncs":[],"preparation":null})).collect::<Vec<_>>();
    let mut trace = json!({"schema":"cec-llwr-baseline-warm-trace-v1","clock":"shared-process-monotonic-offsets", "plan_sha256":sha(&raw),
        "manifest_sha256":plan.run_manifest_sha256,"adapter_sha256":file_hash(&checked(std::env::current_exe(),"EXECUTABLE_PATH")?)?,
        "workflow":"explicit-driver-retained-production-wallet-full-history-no-automatic-scheduler", "runtime_retained":true,
        "retained_wallet_count":6,"wallet_open_count":0,"bootstrap_count":0,"setup":[],"observations":rows,
        "missing_observations":{"native_verification_separate":"VerifiedReplay_public_API_includes_CEC_replay",
            "trial_decryption_separate":"Wallet_scan_public_API_includes_persistence","witness_build_separate":"received_spendability_includes_private_eligibility_and_witness_checks",
            "work_counters":"baseline_public_API_does_not_expose_commit_proof_decryption_or_private_IO_counters"}});
    save(&plan.output_directory, "trace.json", &trace)?;
    let result = (|| -> Result<()> {
        let configs = plan
            .pairs
            .iter()
            .map(|p| {
                Ok((
                    load_config(&p.sender_config, &plan, &manifest)?,
                    load_config(&p.recipient_config, &plan, &manifest)?,
                ))
            })
            .collect::<Result<Vec<_>>>()?;
        let shared_genesis = configs[0].0.engine_genesis_file.clone();
        let shared_helper = configs[0].0.native_observer.clone();
        let shared_profile = configs[0].0.crypto_profile.clone();
        let shared_crypto_lock = configs[0].0.crypto_lock.clone();
        let shared_vk = configs[0].0.verification_key.clone();
        let shared_cargo = configs[0].0.cargo_lock.clone();
        let threads = configs[0].0.proof_threads;
        require(
            configs
                .iter()
                .all(|(s, r)| s.proof_threads == threads && r.proof_threads == threads),
            "PROOF_THREADS_MISMATCH",
        )?;
        checked(
            rayon::ThreadPoolBuilder::new()
                .num_threads(threads)
                .build_global(),
            "PROOF_POOL_INIT",
        )?;
        let boot_started = ns(origin);
        let genesis = configs[0].0.bootstrap()?;
        trace["bootstrap_count"] = json!(1);
        trace["bootstrap_started_ns"] = json!(boot_started);
        trace["bootstrap_complete_ns"] = json!(ns(origin));
        require(
            genesis.ledger().descriptor().mode() == cec_ledger::Mode::Cec
                && genesis.ledger().descriptor().members().len() == 9,
            "N9_CEC_REQUIRED",
        )?;
        let mut directories = BTreeSet::new();
        let mut pairs = Vec::new();
        for (i, (sender_config, recipient_config)) in configs.into_iter().enumerate() {
            for config in [&sender_config, &recipient_config] {
                require(
                    config.engine_genesis_file == shared_genesis
                        && config.native_observer == shared_helper
                        && config.crypto_profile == shared_profile
                        && config.crypto_lock == shared_crypto_lock
                        && config.verification_key == shared_vk
                        && config.cargo_lock == shared_cargo
                        && config.expected_engine_sha256 == hex::encode(genesis.engine_sha256()),
                    "GENESIS_CONTEXT",
                )?;
                require(
                    directories.insert(config.wallet_dir.clone())
                        && directories.insert(config.keyring_dir.clone()),
                    "WALLETS_NOT_INDEPENDENT",
                )?;
                network(
                    config,
                    &genesis,
                    &plan,
                    Instant::now() + Duration::from_secs(plan.deadline_seconds),
                )?;
            }
            let open_started = ns(origin);
            let sender = checked(
                Wallet::open(&sender_config.wallet_dir, &sender_config.keyring_dir),
                "SENDER_OPEN",
            )?;
            let recipient = checked(
                Wallet::open(&recipient_config.wallet_dir, &recipient_config.keyring_dir),
                "RECIPIENT_OPEN",
            )?;
            trace["wallet_open_count"] = json!(2 * (i + 1));
            trace["setup"].as_array_mut().ok_or(Failure("TRACE_ENCODING"))?.push(json!({"pair_index":i,"wallet_open_started_ns":open_started,"wallet_open_complete_ns":ns(origin)}));
            let spec = &plan.pairs[i];
            inside(&plan.run_directory, &spec.warmup_request_file, true)?;
            inside(&plan.run_directory, &spec.request_file, true)?;
            let (warmup, warm_hash) = request(
                &spec.warmup_request_file,
                &genesis.ledger().context().network,
            )?;
            let (measured, measured_hash) =
                request(&spec.request_file, &genesis.ledger().context().network)?;
            require(
                warmup.receiver() == measured.receiver(),
                "PAIR_RECIPIENT_CHANGED",
            )?;
            pairs.push(Pair {
                config: sender_config,
                sender,
                recipient,
                warmup,
                measured,
                request_hashes: [warm_hash, measured_hash],
            });
        }
        save(&plan.output_directory, "trace.json", &trace)?;
        for i in 0..6 {
            let pair_index = i % 3;
            let pair = &mut pairs[pair_index];
            let spec = &plan.pairs[pair_index];
            pinned(&plan.run_directory, &manifest, &spec.sender_config)?;
            pinned(&plan.run_directory, &manifest, &spec.recipient_config)?;
            let request_path = if i < 3 {
                &spec.warmup_request_file
            } else {
                &spec.request_file
            };
            require(
                sha(&Zeroizing::new(read(request_path, 1024, true)?))
                    == pair.request_hashes[usize::from(i >= 3)],
                "PRIVATE_REQUEST_CHANGED",
            )?;
            rows[i]["status"] = json!("RUNNING");
            save_observation(&plan, i, &rows[i])?;
            let result = payment(pair, i >= 3, i, &genesis, &plan, &mut rows[i], origin);
            finish_payment(&mut rows[i], result, relative_ns(origin, Instant::now())?);
            trace["observations"] = json!(rows);
            save(&plan.output_directory, "trace.json", &trace)?;
            // Continue independent populations after a measured failure. A failed
            // warmup cannot honestly qualify its subsequent sample as warm.
            if i < 3 && rows[i]["status"] != "PASS" {
                return Err(Failure("WARMUP_FAILED"));
            }
        }
        Ok(())
    })();
    trace["observations"] = json!(rows);
    trace["setup_error_code"] = json!(result.as_ref().err().map(|f| f.0));
    trace["finished_ns"] = json!(ns(origin));
    save(&plan.output_directory, "trace.json", &trace)?;
    let warmups = population(&rows[..3]);
    let measured = population(&rows[3..]);
    let pass = result.is_ok() && warmups["completed"] == 3 && measured["completed"] == 3;
    let metrics = json!({"schema":"cec-llwr-baseline-warm-metrics-v1","arm":"B0","cell":"M2","status":if pass {"PASS"}else{"FAIL"},
        "planned_measured":3,"completed_measured":measured["completed"],"planned_warmups":3,"completed_warmups":warmups["completed"],
        "runtime_retained":true,"wallet_open_count":trace["wallet_open_count"],"bootstrap_count":trace["bootstrap_count"],
        "measured_population":measured,"warmup_population":warmups,"workflow":"explicit-driver-retained-library-no-automatic-scheduler",
        "monetary_census":"NOT_PROVIDED_requires_independent_final_replay_census","timing_comparison":"wallet_object_retention_only_full_B0_sync_and_age_persistence_preserved",
        "abrupt_termination_rule":"RUNNING_or_dispatch_intent_without_final_output_is_censored_unknown_reconcile_original_wallet_state",
        "work_counters":null,"work_counters_reason":"baseline_public_APIs_do_not_expose_private_history_work_quantities"});
    save(&plan.output_directory, "metrics.json", &metrics)?;
    Ok(pass)
}
fn main() -> ExitCode {
    let args = std::env::args_os().skip(1).collect::<Vec<_>>();
    let result = if args.len() == 2 && args[0] == "--plan" {
        execute(&PathBuf::from(&args[1]))
    } else {
        Err(Failure("ARGUMENTS"))
    };
    match result {
        Ok(true) => {
            println!("status=PASS cell=M2 measured=3 warmups=3 runtime_retained=true");
            ExitCode::SUCCESS
        }
        Ok(false) => {
            println!("status=FAIL cell=M2");
            ExitCode::FAILURE
        }
        Err(f) => {
            eprintln!("status=FAIL code={}", f.0);
            ExitCode::FAILURE
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    fn row() -> Value {
        json!({"status":"RUNNING","deadline_ns":20,"error_code":null,"dispatched":true,
            "authenticated_final":true,"checkpointed":true,"spendable":true,"tx_id_hex":"public"})
    }
    #[test]
    fn completion_before_deadline_is_timely() {
        let mut observation = row();
        finish_payment(&mut observation, Ok(()), 19);
        assert_eq!(observation["status"], "PASS");
        assert_eq!(observation["finished_ns"], 19);
        assert_eq!(observation["deadline_exceeded"], false);
    }
    #[test]
    fn late_spendability_retains_facts_but_cannot_promote_timeout() {
        for finished in [20, 21] {
            let mut observation = row();
            finish_payment(&mut observation, Ok(()), finished);
            assert_eq!(observation["status"], "FAIL");
            assert_eq!(observation["error_code"], "ACTION_DEADLINE");
            assert_eq!(observation["authenticated_final"], true);
            assert_eq!(observation["checkpointed"], true);
            assert_eq!(observation["spendable"], true);
            let census = population(&[observation]);
            assert_eq!(census["completed"], 0);
            assert_eq!(census["spendable"], 1);
            assert_eq!(
                census["terminal_partition"],
                json!({"pass":0,"fail":0,"timed_out":1,"not_run":0})
            );
        }
    }
    #[test]
    fn timely_failure_and_unattempted_rows_keep_disjoint_partition() {
        let mut observation = row();
        finish_payment(&mut observation, Err(Failure("RECEIPT_FETCH_REJECTED")), 19);
        let census = population(&[observation, json!({"status":"NOT_RUN"})]);
        assert_eq!(
            census["terminal_partition"],
            json!({"pass":0,"fail":1,"timed_out":0,"not_run":1})
        );
    }
}
