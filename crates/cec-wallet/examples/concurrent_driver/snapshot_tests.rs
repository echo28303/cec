//! Focused wallet snapshot ordering regressions. The signed-history case is
//! explicitly ignored because it needs a separately reviewed public fixture.
use super::*;
#[path = "../../test-support/checkpoint_records.rs"]
mod checkpoint_records;
use std::{
    fs::{self, OpenOptions},
    io::{Read, Write},
    net::{SocketAddr, TcpListener, TcpStream},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    sync::{
        Arc,
        atomic::{AtomicBool, AtomicU64, Ordering},
        mpsc,
    },
    thread,
    time::{Duration, SystemTime, UNIX_EPOCH},
};

use serde::Deserialize;
use sha2::{Digest, Sha256};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Fixture {
    schema: String,
    engine_genesis_file: PathBuf,
    engine_genesis_sha256: String,
    expected_config_hash: String,
    native_observer: PathBuf,
    native_observer_sha256: String,
    crypto_profile: PathBuf,
    crypto_profile_sha256: String,
    crypto_lock: PathBuf,
    crypto_lock_sha256: String,
    verification_key: PathBuf,
    verification_key_sha256: String,
    cargo_lock: PathBuf,
    cargo_lock_sha256: String,
    history_dir: PathBuf,
    history_heights: Vec<u64>,
    checkpoints: Vec<CheckpointIdentity>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct CheckpointIdentity {
    height: u64,
    block_sha256: String,
    commit_sha256: String,
}

struct CheckpointBytes {
    block: Vec<u8>,
    commit: Vec<u8>,
}

fn fixed<T, E>(result: std::result::Result<T, E>, message: &'static str) -> T {
    match result {
        Ok(value) => value,
        Err(_) => panic!("{message}"),
    }
}

fn sha256(bytes: &[u8]) -> String {
    hex::encode(Sha256::digest(bytes))
}

fn read_public(path: &Path, maximum: usize) -> Vec<u8> {
    let mut file = fixed(
        OpenOptions::new()
            .read(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "W07_SNAPSHOT_FIXTURE_FILE",
    );
    let metadata = fixed(file.metadata(), "W07_SNAPSHOT_FIXTURE_FILE");
    assert!(
        metadata.is_file() && metadata.len() <= maximum as u64,
        "W07_SNAPSHOT_FIXTURE_BOUND"
    );
    let mut bytes = Vec::new();
    fixed(
        Read::by_ref(&mut file)
            .take((maximum + 1) as u64)
            .read_to_end(&mut bytes),
        "W07_SNAPSHOT_FIXTURE_READ",
    );
    assert!(bytes.len() <= maximum, "W07_SNAPSHOT_FIXTURE_BOUND");
    bytes
}

fn fixture() -> (
    Fixture,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<u8>,
    Vec<CheckpointBytes>,
) {
    let descriptor = fixed(
        std::env::var_os("CEC_W07_SNAPSHOT_FIXTURE").ok_or(()),
        "CEC_W07_SNAPSHOT_FIXTURE_REQUIRED",
    );
    let raw = read_public(Path::new(&descriptor), 64 * 1024);
    let fixture: Fixture = fixed(
        serde_json::from_slice(&raw),
        "W07_SNAPSHOT_FIXTURE_ENCODING",
    );
    assert!(
        fixture.schema == "cec-wallet-w07-snapshot-fixture-v1",
        "W07_SNAPSHOT_FIXTURE_SCHEMA"
    );
    assert!(
        fixture.history_heights == [5, 6, 7],
        "W07_SNAPSHOT_FIXTURE_HEIGHTS"
    );
    assert!(
        fixture.checkpoints.len() == 7,
        "W07_SNAPSHOT_FIXTURE_CHECKPOINT_COUNT"
    );

    let engine_genesis = read_public(&fixture.engine_genesis_file, 4 * 1024 * 1024);
    let native_observer = read_public(&fixture.native_observer, 1024 * 1024 * 1024);
    let profile = read_public(&fixture.crypto_profile, 1024 * 1024);
    let crypto_lock = read_public(&fixture.crypto_lock, 1024 * 1024);
    let verification_key = read_public(&fixture.verification_key, 1024 * 1024);
    let cargo_lock = read_public(&fixture.cargo_lock, 4 * 1024 * 1024);
    for (bytes, wanted) in [
        (&engine_genesis, &fixture.engine_genesis_sha256),
        (&native_observer, &fixture.native_observer_sha256),
        (&profile, &fixture.crypto_profile_sha256),
        (&crypto_lock, &fixture.crypto_lock_sha256),
        (&verification_key, &fixture.verification_key_sha256),
        (&cargo_lock, &fixture.cargo_lock_sha256),
    ] {
        assert!(sha256(bytes) == *wanted, "W07_SNAPSHOT_FIXTURE_HASH");
    }

    let mut checkpoints = Vec::with_capacity(7);
    for (offset, identity) in fixture.checkpoints.iter().enumerate() {
        let height = offset as u64 + 1;
        assert!(
            identity.height == height,
            "W07_SNAPSHOT_FIXTURE_HEIGHT_ORDER"
        );
        let block = read_public(
            &fixture.history_dir.join(format!("block-{height}.json")),
            16 * 1024 * 1024,
        );
        let commit = read_public(
            &fixture.history_dir.join(format!("commit-{height}.json")),
            4 * 1024 * 1024,
        );
        assert!(
            sha256(&block) == identity.block_sha256,
            "W07_SNAPSHOT_FIXTURE_BLOCK_HASH"
        );
        assert!(
            sha256(&commit) == identity.commit_sha256,
            "W07_SNAPSHOT_FIXTURE_COMMIT_HASH"
        );
        checkpoints.push(CheckpointBytes { block, commit });
    }
    (
        fixture,
        engine_genesis,
        native_observer,
        profile,
        crypto_lock,
        verification_key,
        checkpoints,
    )
}

struct OwnedRoot {
    path: PathBuf,
}

impl OwnedRoot {
    fn new() -> Self {
        let repository = fixed(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("../..")
                .canonicalize(),
            "W07_SNAPSHOT_REPOSITORY",
        );
        let local = fixed(
            repository.join(".local").canonicalize(),
            "W07_SNAPSHOT_LOCAL",
        );
        assert!(local.is_dir(), "W07_SNAPSHOT_LOCAL");
        let nonce = fixed(
            SystemTime::now().duration_since(UNIX_EPOCH),
            "W07_SNAPSHOT_CLOCK",
        )
        .as_nanos();
        let path = local.join(format!("w07-snapshot-tests-{}-{nonce}", std::process::id()));
        fixed(
            fs::DirBuilder::new().mode(0o700).create(&path),
            "W07_SNAPSHOT_ROOT_CREATE",
        );
        private_write(
            &path.join("CEC-TEST-SENTINEL"),
            b"cec-w07-snapshot-test-v1\n",
        );
        // Retain encrypted synthetic state and failed journals under ignored
        // .local. All threads and native helpers still close before return.
        Self { path }
    }
}

fn private_dir(path: &Path) {
    fixed(
        fs::DirBuilder::new().mode(0o700).create(path),
        "W07_SNAPSHOT_PRIVATE_DIR",
    );
}

fn private_write(path: &Path, bytes: &[u8]) {
    let mut file = fixed(
        OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(path),
        "W07_SNAPSHOT_PRIVATE_FILE",
    );
    fixed(file.write_all(bytes), "W07_SNAPSHOT_PRIVATE_WRITE");
    fixed(file.sync_all(), "W07_SNAPSHOT_PRIVATE_SYNC");
}

fn cache_write(cache: &Path, height: u64, bytes: &[u8], suffix: &str) {
    private_write(&cache.join(format!("{suffix}-{height}.json")), bytes);
}

struct TipServer {
    address: SocketAddr,
    tip: Arc<AtomicU64>,
    stopped: Arc<AtomicBool>,
    thread: Option<thread::JoinHandle<()>>,
}

fn request_body(stream: &mut TcpStream) -> std::io::Result<Option<Vec<u8>>> {
    stream.set_read_timeout(Some(Duration::from_secs(2)))?;
    stream.set_write_timeout(Some(Duration::from_secs(2)))?;
    let mut raw = Vec::with_capacity(1024);
    let mut buffer = [0u8; 1024];
    let end = loop {
        if let Some(position) = raw.windows(4).position(|part| part == b"\r\n\r\n") {
            break position + 4;
        }
        if raw.len() >= 64 * 1024 {
            return Ok(None);
        }
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&buffer[..count]);
    };
    let headers = std::str::from_utf8(&raw[..end]).map_err(std::io::Error::other)?;
    if !headers.starts_with("POST /v0 HTTP/1.1\r\n") {
        return Ok(None);
    }
    let length = headers
        .lines()
        .find_map(|line| {
            line.to_ascii_lowercase()
                .strip_prefix("content-length: ")
                .map(str::to_owned)
        })
        .and_then(|value| value.parse::<usize>().ok())
        .filter(|length| *length <= 64 * 1024)
        .ok_or_else(|| std::io::Error::other("W07_SNAPSHOT_HTTP_LENGTH"))?;
    let total = end
        .checked_add(length)
        .ok_or_else(|| std::io::Error::other("W07_SNAPSHOT_HTTP_LENGTH"))?;
    while raw.len() < total {
        let count = stream.read(&mut buffer)?;
        if count == 0 {
            return Ok(None);
        }
        raw.extend_from_slice(&buffer[..count]);
        if raw.len() > total {
            return Ok(None);
        }
    }
    Ok(Some(raw[end..total].to_vec()))
}

fn server_response(
    body: &[u8],
    network: &serde_json::Value,
    checkpoints: &[cec_api::checkpoints::Checkpoint],
    tip: u64,
) -> (&'static str, Vec<u8>) {
    let request = serde_json::from_slice::<cec_api::Request>(body);
    if let Ok(request) = &request {
        if let Some(operation) = cec_api::checkpoints::Operation::from_request(request) {
            let result = operation.validate().and_then(|()| {
                let cec_api::checkpoints::Operation::Stream {
                    from_height,
                    limit: 1,
                } = operation
                else {
                    return Err(cec_api::Code::Malformed);
                };
                let checkpoints = if from_height <= tip {
                    vec![checkpoints[(from_height - 1) as usize].clone()]
                } else {
                    vec![]
                };
                Ok(cec_api::checkpoints::Page {
                    next_height: from_height + u64::from(!checkpoints.is_empty()),
                    checkpoints,
                    tip_height: tip,
                })
            });
            return (
                cec_api::checkpoints::MEDIA_TYPE,
                fixed(
                    cec_api::checkpoints::encode(operation, result),
                    "W07_SNAPSHOT_CHECKPOINT_RESPONSE",
                ),
            );
        }
    }
    let response = match request {
        Ok(cec_api::Request::GetNetwork) => cec_api::Response::success(network.clone()),
        _ => cec_api::Response::error(cec_api::Code::Malformed),
    };
    (
        "application/json",
        fixed(serde_json::to_vec(&response), "W07_SNAPSHOT_HTTP_RESPONSE"),
    )
}

impl TipServer {
    fn start(
        network: serde_json::Value,
        checkpoints: Arc<Vec<cec_api::checkpoints::Checkpoint>>,
        initial_tip: u64,
    ) -> Self {
        let listener = fixed(TcpListener::bind("127.0.0.1:0"), "W07_SNAPSHOT_API_BIND");
        fixed(listener.set_nonblocking(true), "W07_SNAPSHOT_API_NONBLOCK");
        let address = fixed(listener.local_addr(), "W07_SNAPSHOT_API_ADDRESS");
        let tip = Arc::new(AtomicU64::new(initial_tip));
        let server_tip = Arc::clone(&tip);
        let stopped = Arc::new(AtomicBool::new(false));
        let server_stopped = Arc::clone(&stopped);
        let thread = thread::spawn(move || {
            while !server_stopped.load(Ordering::Acquire) {
                match listener.accept() {
                    Ok((mut stream, _)) => {
                        if let Ok(Some(body)) = request_body(&mut stream) {
                            let (media, response) = server_response(
                                &body,
                                &network,
                                &checkpoints,
                                server_tip.load(Ordering::Acquire),
                            );
                            let header = format!(
                                "HTTP/1.1 200 OK\r\ncontent-type: {media}\r\ncontent-length: {}\r\nconnection: close\r\n\r\n",
                                response.len()
                            );
                            let _ = stream.write_all(header.as_bytes());
                            let _ = stream.write_all(&response);
                        }
                    }
                    Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(1));
                    }
                    Err(_) => thread::sleep(Duration::from_millis(2)),
                }
            }
        });
        Self {
            address,
            tip,
            stopped,
            thread: Some(thread),
        }
    }

    fn set_tip(&self, height: u64) {
        self.tip.store(height, Ordering::Release);
    }

    fn close(mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            assert!(thread.join().is_ok(), "W07_SNAPSHOT_API_THREAD");
        }
    }
}

impl Drop for TipServer {
    fn drop(&mut self) {
        self.stopped.store(true, Ordering::Release);
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

fn network_data(genesis: &ApplicationGenesis, profile: &[u8]) -> serde_json::Value {
    let ledger = genesis.ledger();
    let mode = match ledger.descriptor().mode() {
        cec_ledger::Mode::Cec => "cec",
        cec_ledger::Mode::BftControl => "bft-control",
    };
    json!({
        "network_id_hex":hex::encode(ledger.context().network),
        "config_hash_hex":hex::encode(ledger.context().config),
        "profile_id_hex":hex::encode(ledger.context().profile),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),
        "engine_genesis_sha256_hex":hex::encode(genesis.engine_sha256()),
        "mode":mode,
        "network_descriptor_b64":cec_api::encode(ledger.descriptor().bytes()),
        "crypto_profile_b64":cec_api::encode(profile),
    })
}

fn ensure_verified_dir(path: &Path) {
    private_dir(path);
    private_write(&path.join("cache.lock"), b"");
}

fn create_snapshot(config: &Config, genesis: &ApplicationGenesis, height: u64) -> Snapshot {
    let (history, _lock) = fixed(history(config, genesis, height), "W07_SNAPSHOT_REPLAY");
    let History::Checkpoints(replay) = history else {
        panic!("W07_SNAPSHOT_SIGNED_HISTORY_REQUIRED");
    };
    Snapshot {
        replay: Arc::from(replay),
        verified_ns: 0,
        source_cache: config.history_cache.clone(),
    }
}

fn diagnostics_journal<'a>(
    directory: &Path,
    origin: Instant,
    cancelled: &'a AtomicBool,
    capacity: usize,
) -> (Journal<'a>, mpsc::Receiver<Delivery>) {
    private_dir(directory);
    let (sender, receiver) = mpsc::sync_channel(capacity);
    let journal = fixed(
        Journal::new(directory, Role::Recipient, origin, sender, cancelled),
        "W07_SNAPSHOT_JOURNAL",
    );
    (journal, receiver)
}

fn phase_rows(receiver: &mpsc::Receiver<Delivery>) -> Vec<(String, String)> {
    receiver
        .try_iter()
        .filter_map(|delivery| match delivery.record.event {
            Event::Phase { kind, code, .. } => Some((kind.to_owned(), code.to_owned())),
            _ => None,
        })
        .collect()
}

#[test]
fn recipient_scan_diagnostics_use_fixed_classes_and_preserve_the_primary_failure() {
    let root = OwnedRoot::new();
    let origin = Instant::now();
    let cancelled = AtomicBool::new(false);
    let (mut journal, receiver) = diagnostics_journal(
        &root.path.join("diagnostic-mapping"),
        origin,
        &cancelled,
        64,
    );
    let expected = || {
        [
            (cec_wallet::WalletError::Address, "INVALID_CEC_ADDRESS"),
            (cec_wallet::WalletError::Network, "WRONG_NETWORK_OR_PROFILE"),
            (cec_wallet::WalletError::Artifact, "INVALID_WALLET_ARTIFACT"),
            (
                cec_wallet::WalletError::NotSynchronized,
                "WALLET_NOT_SYNCHRONIZED",
            ),
            (
                cec_wallet::WalletError::History,
                "UNVERIFIED_OR_REWOUND_HISTORY",
            ),
            (cec_wallet::WalletError::Receipt, "INVALID_RECEIPT"),
            (
                cec_wallet::WalletError::Request,
                "RECIPIENT_OR_AMOUNT_MISMATCH",
            ),
            (
                cec_wallet::WalletError::Crypto,
                "NATIVE_CRYPTOGRAPHY_FAILED",
            ),
            (
                cec_wallet::WalletError::Note,
                "INVALID_NOTE_COMMITMENT_OR_OWNERSHIP",
            ),
            (
                cec_wallet::WalletError::Insufficient,
                "INSUFFICIENT_SPENDABLE_NOTES",
            ),
            (
                cec_wallet::WalletError::Consolidation,
                "CHECKPOINTED_CONSOLIDATION_REQUIRED",
            ),
            (cec_wallet::WalletError::Arithmetic, "ARITHMETIC_OVERFLOW"),
            (
                cec_wallet::WalletError::Limit,
                "LOCAL_WALLET_RESOURCE_LIMIT",
            ),
            (cec_wallet::WalletError::Io, "WALLET_IO_ERROR"),
            (
                cec_wallet::WalletError::Permissions,
                "PRIVATE_FILE_PERMISSIONS_REQUIRED",
            ),
            (cec_wallet::WalletError::Busy, "WALLET_ALREADY_OPEN"),
            (cec_wallet::WalletError::Encryption, "AGE_ENCRYPTION_ERROR"),
            (
                cec_wallet::WalletError::JournalRollback,
                "MISSING_OR_STALE_OPERATION_JOURNAL",
            ),
            (
                cec_wallet::WalletError::PersistenceUncertain,
                "PERSISTENCE_UNCERTAIN_REOPEN_REQUIRED",
            ),
            (cec_wallet::WalletError::Entropy, "OS_ENTROPY_UNAVAILABLE"),
            (
                cec_wallet::WalletError::UnknownOperation,
                "UNKNOWN_OUTGOING_OPERATION",
            ),
            (
                cec_wallet::WalletError::RecoveryGuarded,
                "RECOVERY_NOT_AUTHORIZED_OR_GUARDED",
            ),
            (
                cec_wallet::WalletError::TerminalOperation,
                "TERMINAL_OR_SUPERSEDED_OPERATION",
            ),
        ]
    };
    for ((initial, _), (later, _)) in expected().into_iter().zip(expected()) {
        let result = recipient_scan_result(
            || Err(initial),
            &mut journal,
            RecipientScanStage::InitialOwner,
        );
        assert!(
            matches!(result, Err(Failure("RECIPIENT_SIGNED_SCAN_REJECTED"))),
            "W07_SCAN_PRIMARY_ERROR"
        );
        let result = recipient_scan_result(
            || Err(later),
            &mut journal,
            RecipientScanStage::SharedSnapshot,
        );
        assert!(
            matches!(result, Err(Failure("RECIPIENT_SIGNED_SCAN_REJECTED"))),
            "W07_SCAN_PRIMARY_ERROR"
        );
    }
    drop(journal);
    let rows = phase_rows(&receiver);
    assert!(
        rows.len() == expected().len() * 2,
        "W07_SCAN_DIAGNOSTIC_COUNT"
    );
    for (index, (_, wanted)) in expected().iter().enumerate() {
        assert!(
            rows[index * 2] == ("recipient_owner_initial_scan".into(), (*wanted).into()),
            "W07_SCAN_INITIAL_DIAGNOSTIC"
        );
        assert!(
            rows[index * 2 + 1] == ("recipient_shared_snapshot_apply".into(), (*wanted).into()),
            "W07_SCAN_SHARED_DIAGNOSTIC"
        );
    }

    let cancelled = AtomicBool::new(false);
    let (mut journal, receiver) = diagnostics_journal(
        &root.path.join("diagnostic-delivery-failure"),
        origin,
        &cancelled,
        1,
    );
    drop(receiver);
    let invoked = std::cell::Cell::new(false);
    let result = recipient_scan_result(
        || {
            invoked.set(true);
            Err(cec_wallet::WalletError::History)
        },
        &mut journal,
        RecipientScanStage::InitialOwner,
    );
    assert!(invoked.get(), "W07_SCAN_FAILURE_NOT_SUPPRESSED");
    assert!(
        matches!(result, Err(Failure("RECIPIENT_SIGNED_SCAN_REJECTED"))),
        "W07_SCAN_PRIMARY_ERROR_PRESERVED"
    );
    assert!(
        cancelled.load(Ordering::Acquire),
        "W07_SCAN_DIAGNOSTIC_DELIVERY_FAILURE"
    );
}

#[test]
#[ignore = "requires an explicit hash-pinned public signed-history fixture; launches no CEC nodes or W07 run"]
fn w07_after_warmup_checks_replace_stale_snapshot_and_allow_monotonic_replay() {
    let (fixture, engine_file, observer_file, profile, crypto_lock, verification_key, checkpoints) =
        fixture();
    let cargo_lock = read_public(&fixture.cargo_lock, 4 * 1024 * 1024);
    assert!(
        sha256(&cargo_lock) == fixture.cargo_lock_sha256,
        "W07_SNAPSHOT_FIXTURE_HASH"
    );
    let genesis = fixed(
        ApplicationGenesis::load(
            &fixture.native_observer,
            &fixture.engine_genesis_file,
            fixed(
                cec_api::id(&fixture.engine_genesis_sha256),
                "W07_SNAPSHOT_ENGINE_ID",
            ),
            fixed(
                cec_api::id(&fixture.expected_config_hash),
                "W07_SNAPSHOT_CONFIG_ID",
            ),
            ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&crypto_lock),
                verification_key: Some(&verification_key),
                cargo_lock: Some(&cargo_lock),
            },
        ),
        "W07_SNAPSHOT_TRUSTED_GENESIS",
    );
    assert!(
        sha256(&engine_file) == fixture.engine_genesis_sha256,
        "W07_SNAPSHOT_ENGINE_HASH"
    );
    assert!(
        sha256(&observer_file) == fixture.native_observer_sha256,
        "W07_SNAPSHOT_OBSERVER_HASH"
    );

    let root = OwnedRoot::new();
    let run_dir = root.path.join("run");
    private_dir(&run_dir);
    let config_dir = run_dir.join("configs");
    let request_dir = run_dir.join("requests");
    let owner_dir = run_dir.join("owners");
    private_dir(&config_dir);
    private_dir(&request_dir);
    private_dir(&owner_dir);
    let current = fixed(
        checkpoint_records::verified_records(
            &genesis,
            &fixture.native_observer,
            &fixture.engine_genesis_file,
            &fixture.history_dir,
            checkpoints.len() as u64,
            Instant::now() + Duration::from_secs(300),
        ),
        "W07_SNAPSHOT_CURRENT_METADATA",
    );
    for (old, new) in checkpoints.iter().zip(&current) {
        assert_eq!(old.block, new.block.as_ref());
        assert_eq!(old.commit, new.commit.as_ref());
    }
    let checkpoints = Arc::new(current);
    let network = network_data(&genesis, &profile);
    let origin = Instant::now();
    let mut servers = Vec::new();
    let mut configs = BTreeMap::new();
    let mut config_paths = Vec::new();
    let mut addresses = Vec::new();
    let mut cache_paths = Vec::new();
    let mut immutable = serde_json::Map::new();
    let mut requests = Vec::new();
    let mut request_hashes = Vec::new();

    for index in 0..=6 {
        let wallet_dir = owner_dir.join(format!("wallet-{index:02}"));
        let keyring_dir = owner_dir.join(format!("keyring-{index:02}"));
        let wallet = fixed(
            cec_wallet::wallet_setup::WalletSetup::create(
                &wallet_dir,
                &keyring_dir,
                genesis.ledger().context().network,
                genesis.ledger().context().profile,
            ),
            "W07_SNAPSHOT_FRESH_WALLET",
        );
        let address = fixed(wallet.receiver(), "W07_SNAPSHOT_FRESH_ADDRESS");
        drop(wallet);
        let server = TipServer::start(network.clone(), Arc::clone(&checkpoints), 5);
        let cache = run_dir.join(format!("cache-{index:02}"));
        ensure_verified_dir(&cache);
        let config_path = config_dir.join(format!("recipient-{index:02}.json"));
        let value = json!({
            "schema":"cec-wallet-cli-v1",
            "wallet_dir":wallet_dir,
            "keyring_dir":keyring_dir,
            "api_address":server.address.to_string(),
            "engine_genesis_file":fixture.engine_genesis_file,
            "expected_engine_sha256":fixture.engine_genesis_sha256,
            "expected_config_hash":fixture.expected_config_hash,
            "native_observer":fixture.native_observer,
            "crypto_profile":fixture.crypto_profile,
            "crypto_lock":fixture.crypto_lock,
            "verification_key":fixture.verification_key,
            "cargo_lock":fixture.cargo_lock,
            "history_cache":cache,
            "proof_threads":1
        });
        let encoded = fixed(serde_json::to_vec(&value), "W07_SNAPSHOT_CONFIG_ENCODING");
        private_write(&config_path, &encoded);
        let mut config: Config = fixed(
            serde_json::from_slice(&encoded),
            "W07_SNAPSHOT_CONFIG_ENCODING",
        );
        config.configuration_path = config_path.clone();
        let environment = fixed(
            cec_wallet::runtime_daemon::RuntimeEnvironment::load(&config_path),
            "W07_SNAPSHOT_CURRENT_ENVIRONMENT",
        );
        fixed(
            environment.initialize_fresh(&config_path, 0),
            "W07_SNAPSHOT_DIRECT_CURRENT_INITIALIZE",
        );
        let relative = fixed(
            config_path.strip_prefix(&run_dir),
            "W07_SNAPSHOT_CONFIG_PATH",
        );
        immutable.insert(
            fixed(relative.to_str().ok_or(()), "W07_SNAPSHOT_CONFIG_PATH").to_owned(),
            json!(sha256(&encoded)),
        );
        let request_path = request_dir.join(format!("request-{index:02}.json"));
        let request = json!({"address":address,"amount":1});
        let request_bytes = fixed(
            serde_json::to_vec(&request),
            "W07_SNAPSHOT_REQUEST_ENCODING",
        );
        private_write(&request_path, &request_bytes);
        let relative = fixed(
            request_path.strip_prefix(&run_dir),
            "W07_SNAPSHOT_REQUEST_PATH",
        );
        immutable.insert(
            fixed(relative.to_str().ok_or(()), "W07_SNAPSHOT_REQUEST_PATH").to_owned(),
            json!(sha256(&request_bytes)),
        );
        requests.push(fixed(
            PaymentRequest::from_address(
                request["address"].as_str().unwrap_or(""),
                &genesis.ledger().context().network,
                1,
            ),
            "W07_SNAPSHOT_REQUEST_VALUE",
        ));
        request_hashes.push(sha256(&request_bytes));
        configs.insert(config_path.clone(), config);
        config_paths.push(config_path);
        addresses.push(request["address"].as_str().unwrap_or("").to_owned());
        cache_paths.push(cache);
        servers.push(server);
    }

    for (offset, checkpoint) in checkpoints.iter().enumerate() {
        let height = offset as u64 + 1;
        cache_write(&cache_paths[0], height, &checkpoint.block, "block");
        cache_write(&cache_paths[0], height, &checkpoint.commit, "commit");
    }

    let mut actions = Vec::with_capacity(7);
    for index in 0..=6 {
        actions.push(Action {
            sample: if index == 0 {
                Sample::Warmup
            } else {
                Sample::Measured
            },
            sender_config: config_paths[if index == 0 { 1 } else { 0 }].clone(),
            recipient_config: config_paths[index].clone(),
            request_file: request_dir.join(format!("request-{index:02}.json")),
            deadline_seconds: 120,
            depends_on: None,
        });
    }
    let plan = Plan {
        schema: "cec-wallet-end-to-end-plan-v3".into(),
        run_directory: run_dir.clone(),
        run_id: "a".repeat(32),
        run_manifest_sha256: "b".repeat(64),
        output_directory: root.path.join("output"),
        poll_interval_ms: 1000,
        max_polls_per_action: 120,
        artifact_timeout_ms: 2000,
        max_exact_retries: 2,
        drain_seconds: Some(120),
        serial_completion_seconds: None,
        actions,
    };
    let concurrent: ConcurrentPlan = fixed(
        serde_json::from_value(json!({
            "schema":"cec-concurrent-load-plan-v3",
            "reference_plan_file":run_dir.join("reference-plan.json"),
            "kind":"real_wallet","measured_actions":6,"arrival_interval_ms":5000,
            "offered_interval_ms":30000,"drain_seconds":120,
            "artifact_poll_interval_ms":1000,"history_poll_interval_ms":1000,
            "observer_roles":2,"retry_rounds":2,
            "w07_barrier":{"schema":"cec-w07-driver-barrier-v1",
                "socket_path":run_dir.join("w07.sock"),"supervisor_pid":1,
                "supervisor_start_ticks":1,"supervisor_executable_sha256":"c".repeat(64),
                "hold_timeout_seconds":30}
        })),
        "W07_SNAPSHOT_PLAN",
    );
    let lock_path = run_dir.join("wallet-benchmark.lock");
    private_write(&lock_path, b"");
    let lock = fixed(
        OpenOptions::new().read(true).write(true).open(lock_path),
        "W07_SNAPSHOT_RUN_LOCK",
    );
    let run = Run {
        plan,
        plan_sha256: "d".repeat(64),
        configs,
        requests,
        private_request_hashes: request_hashes,
        manifest: json!({"immutable_files_sha256":immutable}),
        genesis,
        _lock: lock,
    };

    let trace_root = root.path.join("trace");
    let trace_writer = fixed(Writer::new(&trace_root), "W07_SNAPSHOT_TRACE_ROOT");
    let setup_writer = fixed(
        Writer::new(&trace_writer.directory.join("setup")),
        "W07_SNAPSHOT_TRACE_SETUP",
    );
    let mut trace = Trace {
        schema: "cec-concurrent-load-setup-v2",
        state: "SETUP",
        clock: "single-process-Instant-origin-nanoseconds",
        run_id: run.plan.run_id.clone(),
        run_manifest_sha256: run.plan.run_manifest_sha256.clone(),
        mode: "cec",
        provenance: json!({"scope":"public signed replay regression"}),
        bounds: json!({"warmup":1,"measured":6,"setup_is_measured":false}),
        setup_commands: Vec::new(),
        initial_empty_wallet_checks: Vec::new(),
        actions: run.plan.actions.iter().map(Observation::new).collect(),
        summary: None,
    };

    // Exercise every setup status through the real CLI and signed replay.
    // Represent completed warmup with retained signed history; create no
    // payment, validator, engine, or native W07 attempt.
    for index in concurrent.recipient_check_indices(false) {
        let before_height = fixed(
            recipient_empty_check(
                &run,
                &mut trace,
                &setup_writer,
                origin,
                index,
                Some("before_warmup"),
            ),
            "W07_SNAPSHOT_BEFORE_CHECK",
        );
        assert!(before_height == 5, "W07_SNAPSHOT_BEFORE_HEIGHT");
    }
    let initial = create_snapshot(&run.configs[&config_paths[0]], &run.genesis, 5);
    assert!(initial.height() == 5, "W07_SNAPSHOT_INITIAL_HEIGHT");

    // The highest observed status need not be the final check. Preserve the
    // historical first rejection at owner 4 while testing maximum selection.
    for (index, height) in [(1usize, 5u64), (2, 5), (3, 5), (4, 6), (5, 6), (6, 5)] {
        servers[index].set_tip(height);
    }
    let stale = Snapshot {
        replay: Arc::clone(&initial.replay),
        verified_ns: initial.verified_ns,
        source_cache: initial.source_cache.clone(),
    };
    let refreshed = fixed(
        after_warmup_snapshot(
            &run,
            &mut trace,
            &setup_writer,
            origin,
            &concurrent,
            initial,
        ),
        "W07_SNAPSHOT_REFRESH",
    );
    assert!(refreshed.height() == 6, "W07_SNAPSHOT_REFRESHED_HEIGHT");
    assert!(
        trace.initial_empty_wallet_checks.len() == 13,
        "W07_SNAPSHOT_ALL_SETUP_CHECKS"
    );

    let window = fixed(
        Window::bounded_v3(100, 6, 5_000_000_000, 120_000_000_000),
        "W07_SNAPSHOT_WINDOW",
    );
    let old_cancelled = AtomicBool::new(false);
    let (mut old_journal, old_events) =
        diagnostics_journal(&root.path.join("journal-stale"), origin, &old_cancelled, 64);
    let stale_result = V3Consumer::new(&run, window, &stale, &mut old_journal);
    assert!(
        matches!(stale_result, Err(Failure("RECIPIENT_SIGNED_SCAN_REJECTED"))),
        "W07_STALE_OWNER_SCAN_REJECTED"
    );
    drop(old_journal);
    let old_rows = phase_rows(&old_events);
    assert!(
        old_rows.iter().any(|row| row
            == &(
                "recipient_owner_initial_scan".into(),
                "UNVERIFIED_OR_REWOUND_HISTORY".into()
            )),
        "W07_STALE_SCAN_DIAGNOSTIC"
    );
    let old_json = fixed(
        fs::read(root.path.join("journal-stale/recipient.jsonl")),
        "W07_STALE_JOURNAL_READ",
    );
    let old_json = fixed(std::str::from_utf8(&old_json), "W07_STALE_JOURNAL_ENCODING");
    assert!(
        addresses.iter().all(|address| !old_json.contains(address)),
        "W07_STALE_DIAGNOSTIC_PRIVATE_ADDRESS"
    );

    let refreshed_cancelled = AtomicBool::new(false);
    let (mut refreshed_journal, _refreshed_events) = diagnostics_journal(
        &root.path.join("journal-refreshed"),
        origin,
        &refreshed_cancelled,
        64,
    );
    let mut consumer = fixed(
        V3Consumer::new(&run, window, &refreshed, &mut refreshed_journal),
        "W07_REFRESHED_OWNER_SCAN",
    );
    assert!(consumer.owners.len() == 6, "W07_REFRESHED_OWNER_COUNT");

    let later = create_snapshot(&run.configs[&config_paths[0]], &run.genesis, 7);
    assert!(later.height() == 7, "W07_SNAPSHOT_LATER_HEIGHT");
    fixed(
        consumer.apply_snapshot(&run, &later, &mut refreshed_journal),
        "W07_SNAPSHOT_MONOTONIC_APPLY",
    );
    assert!(
        matches!(
            consumer.apply_snapshot(&run, &refreshed, &mut refreshed_journal),
            Err(Failure("RECIPIENT_OWNER_SNAPSHOT_ORDER"))
        ),
        "W07_OWNER_REWIND_REJECTED",
    );
    assert!(
        consumer
            .owners
            .values()
            .all(|owner| owner.applied_height == 7),
        "W07_OWNER_HEIGHT_PRESERVED"
    );
    drop(consumer);
    drop(refreshed_journal);

    for index in 1..=6 {
        let config = &run.configs[&config_paths[index]];
        let mut wallet = fixed(
            Wallet::open(&config.configuration_path),
            "W07_SNAPSHOT_REOPEN",
        );
        // Keep ciphertext/head fingerprints in process only. A rejected scan
        // must leave durable state unchanged, even before a later valid scan.
        let durable_state = || {
            let mut pending = vec![config.wallet_dir.join("indexed-objects-v2")];
            let mut files = BTreeMap::new();
            files.insert(
                config.keyring_dir.join("current-head"),
                sha256(&read_public(&config.keyring_dir.join("current-head"), 4096)),
            );
            while let Some(directory) = pending.pop() {
                for entry in fixed(fs::read_dir(&directory), "W07_CURRENT_STORE_CENSUS") {
                    let path = fixed(entry, "W07_CURRENT_STORE_CENSUS").path();
                    let metadata = fixed(fs::symlink_metadata(&path), "W07_CURRENT_STORE_CENSUS");
                    assert!(
                        !metadata.file_type().is_symlink(),
                        "W07_CURRENT_STORE_CENSUS"
                    );
                    if metadata.is_dir() {
                        pending.push(path);
                    } else {
                        assert!(metadata.is_file(), "W07_CURRENT_STORE_CENSUS");
                        files.insert(path.clone(), sha256(&read_public(&path, 4 * 1024 * 1024)));
                    }
                }
            }
            files
        };
        let before = durable_state();
        for older in [&stale, &refreshed] {
            assert!(
                matches!(
                    wallet.scan_from_cache(
                        &run.genesis.crypto(),
                        &older.replay,
                        &older.source_cache
                    ),
                    Err(cec_wallet::WalletError::History)
                ),
                "W07_PERSISTED_HISTORY_REWIND_REJECTED"
            );
            assert!(durable_state() == before, "W07_REWIND_MUST_NOT_WRITE_STATE");
        }
        fixed(
            wallet.scan_from_cache(&run.genesis.crypto(), &later.replay, &later.source_cache),
            "W07_SNAPSHOT_REOPEN_MONOTONIC_REPLAY",
        );
    }
    for server in servers.drain(..) {
        server.close();
    }
}
