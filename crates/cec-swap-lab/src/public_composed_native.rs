//! Fresh genuine native half of the composed public qualification. This module
//! is test-only: injected time schedules real signed checkpoints, never a mocked
//! monetary observation. Retained templates supply only public crypto artifacts.
use super::{Result, digest};
use cec_abci::{
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{
    block_context::{BlockContext, ConsensusTime},
    certificate::{Certificate, Receipt as NativeReceipt, Vote},
    recovery_v2::Report,
    swap::Control,
    wire::Phase,
};
use cec_crypto::{NativeCrypto, PaymentOutput, ProfileArtifacts};
use cec_swap_core::{
    Secret,
    adapter::{Action, ExposurePermit, FundingPermit, Receipt},
    terms::{Agreement, Role, SignedAgreement},
};
use cec_wallet::{
    PaymentRequest, Submission, Wallet,
    swap::EscrowPreparation,
    swap_native::{NativePublicStoragePaths, NativeTransport},
};
use ed25519_dalek::{Signer, SigningKey};
use serde_json::{Value, json};
use std::{
    collections::BTreeMap,
    fs,
    io::Write,
    os::unix::{
        fs::{DirBuilderExt, OpenOptionsExt},
        process::CommandExt,
    },
    path::{Path, PathBuf},
    process::{Child, Command, Stdio},
    sync::{
        Arc, Mutex, MutexGuard,
        atomic::{AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use zeroize::Zeroizing;

pub const WORKLOAD_HEIGHTS: u64 = 11_520;
pub const CHECKPOINT_SECONDS: u64 = 15;
pub const ORDINARY_PAYMENTS: usize = 16;
const MAX_HEIGHT: u64 = WORKLOAD_HEIGHTS + 1;

/// Only fixed setup stages/classes cross the qualification error boundary.
/// Discard underlying errors here: parser and artifact errors must not expose
/// arbitrary input contents, paths or private key material in routine logs.
#[derive(Debug)]
pub(super) struct FreshNativeSetupError {
    stage: &'static str,
    class: &'static str,
}
impl std::fmt::Display for FreshNativeSetupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "COMPOSED_NATIVE_SETUP_{}: {}", self.stage, self.class)
    }
}
impl std::error::Error for FreshNativeSetupError {}
fn setup_stage<T, E>(
    stage: &'static str,
    class: &'static str,
    result: std::result::Result<T, E>,
) -> Result<T> {
    result.map_err(|_| Box::new(FreshNativeSetupError { stage, class }) as _)
}

fn private_dir(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    Ok(())
}
fn private_save(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut measurement =
        cec_swap_core::store::retention_measurement::PathMutation::begin(&[path])?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(path)?;
    measurement.checkpoint()?;
    file.write_all(bytes)?;
    measurement.checkpoint()?;
    file.sync_all()?;
    Ok(())
}
fn sha(path: &Path) -> Result<String> {
    Ok(hex::encode(digest(&fs::read(path)?)))
}

/// Always reap the complete owned helper process group, including panic paths.
struct OwnedChild {
    child: Child,
    finished: bool,
}
impl Drop for OwnedChild {
    fn drop(&mut self) {
        if !self.finished {
            unsafe {
                libc::kill(-(self.child.id() as i32), libc::SIGKILL);
            }
            let _ = self.child.wait();
        }
    }
}
fn run_builder(
    builder: &Path,
    root: &Path,
    name: &str,
    selector: &str,
    variables: &[(&str, String)],
    seeds: Option<&[u8]>,
) -> Result<()> {
    let log = |suffix: &str| {
        fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(root.join(format!("{name}.{suffix}")))
    };
    let mut command = Command::new(builder);
    command
        .arg(format!("-test.run=^{selector}$"))
        .arg("-test.timeout=1200s")
        .env_clear()
        .env("GOMAXPROCS", "4")
        .process_group(0)
        .stdin(if seeds.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(log("stdout")?)
        .stderr(log("stderr")?);
    for (key, value) in variables {
        command.env(key, value);
    }
    let mut owned = OwnedChild {
        child: command.spawn()?,
        finished: false,
    };
    if let Some(bytes) = seeds {
        let mut pipe = owned
            .child
            .stdin
            .take()
            .ok_or("COMPOSED_NATIVE_HELPER_PIPE")?;
        pipe.write_all(bytes)?;
        drop(pipe);
    }
    let deadline = Instant::now() + Duration::from_secs(1200);
    loop {
        if let Some(status) = owned.child.try_wait()? {
            owned.finished = true;
            if !status.success() {
                return Err("COMPOSED_NATIVE_HELPER_FAILED".into());
            }
            return Ok(());
        }
        if Instant::now() >= deadline {
            return Err("COMPOSED_NATIVE_HELPER_TIMEOUT".into());
        }
        std::thread::sleep(Duration::from_millis(25));
    }
}

#[derive(Clone)]
pub struct NativeRolePaths {
    pub root: PathBuf,
    pub wallet: PathBuf,
    pub keyring: PathBuf,
    pub history: PathBuf,
    pub pages: PathBuf,
    pub config: PathBuf,
    /// Named required genesis alias inside this original role root. Register
    /// this file and config explicitly with the role ledger; hard-linking saves
    /// physical bytes without reducing each role's logical recovery debit.
    pub genesis: PathBuf,
    pub address: String,
}
impl NativeRolePaths {
    pub fn storage(&self) -> NativePublicStoragePaths {
        NativePublicStoragePaths {
            wallet_dir: self.wallet.clone(),
            keyring_dir: self.keyring.clone(),
            history_cache: self.history.clone(),
            public_pages: Some(self.pages.clone()),
        }
    }
}

/// One new network, genesis, validator signing history and recipient pair.
/// Wallets remain sole-writer objects held by the caller; the chain contains no
/// wallet signing keys. CEC/native validator seeds never enter files or reports.
pub struct FreshNative {
    pub root: PathBuf,
    pub genesis_path: PathBuf,
    pub genesis: ApplicationGenesis,
    pub crypto: Arc<NativeCrypto>,
    pub ledger: cec_ledger::Ledger,
    pub roles: [NativeRolePaths; 2],
    role_retention: [Option<cec_swap_core::store::retention_measurement::RetentionMeasurement>; 2],
    role_publication_observers: [Option<cec_crypto::tree_pages::PublicationObserverLease>; 2],
    pub start_seconds: u64,
    pub safety_seconds: u64,
    pub visible_height: u64,
    pub ordinary_count: usize,
    pub signed_public: Vec<Value>,
    builder: PathBuf,
    observer: PathBuf,
    source_root: PathBuf,
    cec_seeds: Zeroizing<Vec<u8>>,
    native_seeds: Zeroizing<Vec<u8>>,
    rows: Vec<Value>,
    payment_schedule: BTreeMap<u64, Vec<u8>>,
    published_height: u64,
    publication: u64,
    deferred_visibility: bool,
    /// Fixed once before Joint actors own their original role caches.
    http_producer_only: bool,
    verified_cache: Mutex<Option<Box<VerifiedReplay>>>,
    /// Separately accounted test-chain producer data is never an implicit
    /// native-role cache. Original role aliases are handed off monotonically.
    current_publication: Option<PathBuf>,
    handed_off_height: u64,
}
/// One serialized fixture owner shared by the harness and loopback worker.
/// This preserves the existing borrow API without sharing any wallet writer.
#[derive(Clone)]
pub struct NativeHandle(Arc<Mutex<FreshNative>>);
impl NativeHandle {
    pub fn borrow(&self) -> MutexGuard<'_, FreshNative> {
        self.0.lock().expect("COMPOSED_NATIVE_OWNER_POISONED")
    }
    pub fn borrow_mut(&self) -> MutexGuard<'_, FreshNative> {
        self.borrow()
    }
}

/// Owned loopback fixture node. HTTP acknowledgment never supplies payment or
/// replay evidence: original Joint actors independently download and verify the
/// genuine signed producer prefix before applying any wallet effect.
pub struct OwnedNativeHttp {
    server: cec_api::http::LocalFaultServer,
    requests: Arc<AtomicU64>,
    financial_requests: Arc<AtomicU64>,
}
impl OwnedNativeHttp {
    pub fn start(chain: &NativeHandle) -> Result<Self> {
        {
            let mut owner = chain.borrow_mut();
            if owner.http_producer_only
                || owner.visible_height == 0
                || owner.visible_height != owner.ledger.height()
                || owner.published_height != owner.ledger.height()
                || owner.handed_off_height != owner.visible_height
                || owner.current_publication.is_none()
            {
                return Err("COMPOSED_NATIVE_HTTP_INITIAL_PREFIX".into());
            }
            // Permanent even if listener creation fails. A failed actor setup
            // cannot reopen direct wallet/cache mutation as a fallback.
            owner.http_producer_only = true;
        }
        let chain = chain.clone();
        let requests = Arc::new(AtomicU64::new(0));
        let financial_requests = Arc::new(AtomicU64::new(0));
        let observed = requests.clone();
        let financial = financial_requests.clone();
        let server = cec_api::http::serve_blocking_for_local_fault(
            "127.0.0.1:0".parse()?,
            128 << 10,
            4,
            move |request, _| {
                observed.fetch_add(1, Ordering::Relaxed);
                if matches!(
                    &request,
                    cec_api::Request::SubmitSwapSeal { .. }
                        | cec_api::Request::FundSwap { .. }
                        | cec_api::Request::ClaimSwap { .. }
                        | cec_api::Request::RefundSwap { .. }
                        | cec_api::Request::SubmitPayment { .. }
                ) {
                    financial.fetch_add(1, Ordering::Relaxed);
                }
                // No guard crosses an await. Never wait indefinitely for a
                // harness owner holding the chain while waiting on actor IPC.
                let response = match chain.0.try_lock() {
                    Ok(mut owner) => match owner.http_request(request) {
                        Ok(value) => cec_api::Response::success(value),
                        Err(code) => cec_api::Response::error(code),
                    },
                    Err(std::sync::TryLockError::WouldBlock) => {
                        cec_api::Response::error(cec_api::Code::Busy)
                    }
                    Err(std::sync::TryLockError::Poisoned(_)) => {
                        cec_api::Response::error(cec_api::Code::SafetyHalt)
                    }
                };
                async move { response }
            },
        )
        .map_err(|_| "COMPOSED_NATIVE_HTTP_LISTENER")?;
        Ok(Self {
            server,
            requests,
            financial_requests,
        })
    }
    pub fn address(&self) -> std::net::SocketAddr {
        self.server.address()
    }
    /// Counts requests, including refusals. These are dispatch diagnostics,
    /// never authenticated inclusion or monetary-success denominators.
    pub fn requests(&self) -> u64 {
        self.requests.load(Ordering::Acquire)
    }
    pub fn financial_requests(&self) -> u64 {
        self.financial_requests.load(Ordering::Acquire)
    }
}

impl FreshNative {
    fn http_checkpoint(&self, height: u64) -> cec_api::Result<Value> {
        use cec_api::Code;
        if height == 0 || height > self.visible_height || height > self.published_height {
            return Err(Code::NotFound);
        }
        let producer = self.current_publication.as_ref().ok_or(Code::NotReady)?;
        let read = |prefix: &str, ceiling: u64| -> cec_api::Result<String> {
            let path = producer.join(format!("{prefix}-{height}.json"));
            let metadata = fs::symlink_metadata(&path).map_err(|_| Code::Unavailable)?;
            if !metadata.is_file() || metadata.file_type().is_symlink() || metadata.len() > ceiling
            {
                return Err(Code::Unavailable);
            }
            let bytes = fs::read(path).map_err(|_| Code::Unavailable)?;
            if bytes.len() as u64 > ceiling {
                return Err(Code::Unavailable);
            }
            Ok(cec_api::encode(&bytes))
        };
        Ok(
            json!({"height":height,"block_json_b64":read("block",48 << 20)?,
            "commit_json_b64":read("commit",4 << 20)?}),
        )
    }
    fn http_swap_status(&self, id: [u8; 32]) -> cec_api::Result<Value> {
        use cec_api::Code;
        // The producer may have a future suffix. Never report that future
        // ledger state as the currently visible committed swap observation.
        if self.visible_height != self.ledger.height()
            || self.published_height != self.ledger.height()
        {
            return Err(Code::NotReady);
        }
        let record = self.ledger.swap_record(&id).ok_or(Code::NotFound)?;
        if record.lock_id != id {
            return Err(Code::NotFound);
        }
        let status = match record.status {
            cec_ledger::SwapStatus::Sealed => "SEALED",
            cec_ledger::SwapStatus::Active => "ACTIVE",
            cec_ledger::SwapStatus::OrdinarySelected => "ORDINARY_SELECTED",
            cec_ledger::SwapStatus::Guarded => "GUARDED",
            cec_ledger::SwapStatus::Claimed => "CLAIMED",
            cec_ledger::SwapStatus::Refunded => "REFUNDED",
        };
        Ok(
            json!({"schema_version":"cec-swap-record-v1","status":status,
            "seal_id_hex":hex::encode(record.seal_id),"lock_id_hex":hex::encode(record.lock_id),
            "lock_b64":cec_api::encode(&record.lock),"scope_hex":record.scope.map(hex::encode),
            "seal_height":record.first_height,"resolution_height":record.resolution_height,
            "first_commitment_position":record.first_position,"reserved_leaves":record.reserved_leaves(),
            "checkpoint_height":self.visible_height,"state_hash_hex":hex::encode(self.ledger.state_hash()),
            "consensus_time":self.ledger.block_context().time,
            "assurance":"LOCAL_COMMITTED_REPLAY_REQUIRES_INDEPENDENT_HISTORY_VERIFICATION"}),
        )
    }
    fn http_financial_ready(&self) -> cec_api::Result<()> {
        if self.visible_height != self.ledger.height()
            || self.published_height != self.ledger.height()
            || self.deferred_visibility
        {
            return Err(cec_api::Code::NotReady);
        }
        Ok(())
    }
    fn http_ack(&self, id: [u8; 32], operation: Option<[u8; 32]>) -> cec_api::Result<Value> {
        let record = self
            .ledger
            .swap_record(&id)
            .ok_or(cec_api::Code::SafetyHalt)?;
        Ok(json!({"operation_id_hex":operation.map(hex::encode),
            "seal_id_hex":hex::encode(record.seal_id),"lock_id_hex":hex::encode(record.lock_id),
            "status":"PENDING_UNKNOWN","receipt_available":false}))
    }
    fn http_request(&mut self, request: cec_api::Request) -> cec_api::Result<Value> {
        use cec_api::{Code, Request};
        if !self.http_producer_only {
            return Err(Code::SafetyHalt);
        }
        match request {
            Request::StreamCheckpoints { from_height, limit } => {
                // Maintained wallet history download requests one signed
                // checkpoint at a time. Keep the response allocation bounded.
                let tip = self.visible_height.min(self.published_height);
                if limit != 1 || from_height == 0 || from_height > tip + 1 {
                    return Err(Code::Malformed);
                }
                let checkpoints = if from_height <= tip {
                    vec![self.http_checkpoint(from_height)?]
                } else {
                    vec![]
                };
                let next = from_height + u64::from(!checkpoints.is_empty());
                Ok(json!({"checkpoints":checkpoints,"next_height":next,"tip_height":tip}))
            }
            Request::GetCheckpoint { height } => self.http_checkpoint(height),
            Request::GetNetwork => {
                let context = self.ledger.context();
                Ok(
                    json!({"network_descriptor_b64":cec_api::encode(self.ledger.descriptor().bytes()),
                    "crypto_profile_b64":cec_api::encode(include_bytes!("../../../artifacts/crypto-profile.json")),
                    "network_id_hex":hex::encode(context.network),"config_hash_hex":hex::encode(context.config),
                    "profile_id_hex":hex::encode(context.profile),"genesis_hash_hex":hex::encode(self.ledger.genesis_hash()),
                    "engine_genesis_sha256_hex":hex::encode(self.genesis.engine_sha256()),"mode":"cec"}),
                )
            }
            Request::GetSwapCapabilities => {
                let descriptor = self.ledger.descriptor();
                Ok(
                    json!({"schema_version":"cec-swap-capabilities-v1","enabled":descriptor.swaps_enabled(),
                    "native_suite":"CEC-IRONWOOD-V3","swap_version":1,"max_lock_bytes":cec_crypto::swap::SWAP_LOCK_BYTES,
                    "fixed_fee_atomic":descriptor.fee().to_string(),"fee_policy_id_hex":descriptor.swap_fee_policy_id().map(hex::encode),
                    "quorum":descriptor.roster().quorum(),"claim_before_expiry":true,"refund_at_or_after_expiry":true,
                    "public_status_requires_independent_signed_replay":true}),
                )
            }
            Request::GetSwap { lock_id_hex } => self.http_swap_status(cec_api::id(&lock_id_hex)?),
            Request::SubmitSwapSeal { lock_b64 } => {
                self.http_financial_ready()?;
                let bytes = cec_api::decode(&lock_b64, cec_crypto::swap::SWAP_LOCK_BYTES)?;
                if bytes.len() != cec_crypto::swap::SWAP_LOCK_BYTES {
                    return Err(Code::Malformed);
                }
                let operation = Control::Seal {
                    lock: bytes.clone(),
                }
                .id()
                .map_err(|_| Code::Malformed)?;
                let id = self.seal(&bytes).map_err(|_| Code::InvalidProof)?;
                self.publish().map_err(|_| Code::StorageFailure)?;
                self.http_ack(id, Some(operation))
            }
            Request::FundSwap { seal_id_hex } => {
                self.http_financial_ready()?;
                let seal = cec_api::id(&seal_id_hex)?;
                let record = self.ledger.swap_record(&seal).ok_or(Code::NotFound)?;
                if record.seal_id != seal {
                    return Err(Code::NotFound);
                }
                let id = record.lock_id;
                self.finish_funding(id)
                    .map_err(|_| Code::InvalidCertificate)?;
                self.publish().map_err(|_| Code::StorageFailure)?;
                self.http_ack(id, None)
            }
            Request::ClaimSwap {
                lock_id_hex,
                secret_b64,
            } => {
                self.http_financial_ready()?;
                let id = cec_api::id(&lock_id_hex)?;
                let secret = Zeroizing::new(cec_api::decode(&secret_b64, 32)?);
                let secret: [u8; 32] = secret.as_slice().try_into().map_err(|_| Code::Malformed)?;
                self.http_release(Control::Claim {
                    lock_id: id,
                    secret,
                })
            }
            Request::RefundSwap { lock_id_hex } => {
                self.http_financial_ready()?;
                self.http_release(Control::Refund {
                    lock_id: cec_api::id(&lock_id_hex)?,
                })
            }
            Request::SubmitPayment { payment_b64 } => {
                self.http_financial_ready()?;
                let bytes = cec_api::decode(&payment_b64, cec_crypto::PAYMENT_BYTES)?;
                if bytes.len() != cec_crypto::PAYMENT_BYTES {
                    return Err(Code::Malformed);
                }
                let tx = cec_crypto::transaction_id(&bytes);
                if !self.ledger.applied().contains_key(&tx) {
                    let entry = self
                        .ordinary_entry(&bytes)
                        .map_err(|_| Code::InvalidCertificate)?;
                    self.append(vec![entry]).map_err(|_| Code::InvalidProof)?;
                    self.publish().map_err(|_| Code::StorageFailure)?;
                }
                Ok(
                    json!({"tx_id_hex":hex::encode(tx),"status":"PENDING_UNKNOWN","receipt_available":false}),
                )
            }
            Request::GetPaymentStatus { tx_id_hex } => {
                let tx = cec_api::id(&tx_id_hex)?;
                let checkpoint = self
                    .ledger
                    .applied()
                    .get(&tx)
                    .map(|(height, _)| *height)
                    .filter(|height| {
                        *height <= self.visible_height && *height <= self.published_height
                    });
                Ok(
                    json!({"tx_id_hex":hex::encode(tx),"status":if checkpoint.is_some(){"CHECKPOINTED"}else{"UNKNOWN"},
                    "receipt_b64":null,"checkpoint_height":checkpoint,"last_error":null}),
                )
            }
            // No recovery, wallet, signing, arbitrary RPC or nonpayment API.
            _ => Err(Code::Malformed),
        }
    }
    fn http_release(&mut self, control: Control) -> cec_api::Result<Value> {
        use cec_api::Code;
        let (id, desired) = match &control {
            Control::Claim { lock_id, .. } => (*lock_id, cec_ledger::SwapStatus::Claimed),
            Control::Refund { lock_id } => (*lock_id, cec_ledger::SwapStatus::Refunded),
            _ => return Err(Code::Malformed),
        };
        let record = self.ledger.swap_record(&id).ok_or(Code::NotFound)?;
        if record.lock_id != id {
            return Err(Code::NotFound);
        }
        let operation = control.id().map_err(|_| Code::Malformed)?;
        if record.status != desired {
            // Ledger preparation authenticates the branch, secret, actual
            // proposal timestamp, permanent consumption and payout output.
            self.release(&control).map_err(|_| Code::InvalidProof)?;
            self.publish().map_err(|_| Code::StorageFailure)?;
        }
        self.http_ack(id, Some(operation))
    }
    /// The template is configuration DATA only. All identities, signing keys,
    /// wallets, genesis proofs, directories and block histories are fresh.
    /// The sixteen ordinary submissions are proved now, on separate real notes,
    /// and committed at fixed heights throughout the same 48-hour history.
    pub fn fresh(
        template: &Path,
        builder: &Path,
        root: &Path,
        start_seconds: u64,
    ) -> Result<(NativeHandle, [Wallet; 2])> {
        Self::fresh_with_background_start(template, builder, root, start_seconds, 2)
    }
    /// Explicit prospective sparse profile. The same sixteen genuine ordinary
    /// payments occur at heights122+720*i, ending at10922 within the unchanged
    /// 11520-checkpoint/48-hour horizon. It does not alter old fresh callers or
    /// rebase any existing role, accepted projection or retained native prefix.
    pub fn fresh_delayed_background(
        template: &Path,
        builder: &Path,
        root: &Path,
        start_seconds: u64,
    ) -> Result<(NativeHandle, [Wallet; 2])> {
        Self::fresh_with_background_start(template, builder, root, start_seconds, 122)
    }
    fn fresh_with_background_start(
        template: &Path,
        builder: &Path,
        root: &Path,
        start_seconds: u64,
        first_background_height: u64,
    ) -> Result<(NativeHandle, [Wallet; 2])> {
        // Reserve the existing final checkpoint for the recipient's genuine
        // ordinary re-spend. Neither profile extends any native height bound.
        let last_background_height = first_background_height
            .checked_add((ORDINARY_PAYMENTS as u64 - 1) * 720)
            .ok_or("COMPOSED_NATIVE_BACKGROUND_HEIGHT_BOUND")?;
        if first_background_height < 2 || last_background_height > WORKLOAD_HEIGHTS {
            return Err("COMPOSED_NATIVE_BACKGROUND_HEIGHT_BOUND".into());
        }
        if !root.is_absolute() || !builder.is_absolute() {
            return Err("COMPOSED_NATIVE_ABSOLUTE_PATHS".into());
        }
        setup_stage("ROOT", "CREATE_FAILED", private_dir(root))?;
        // Observe original named aliases before their first wallet/keyring file.
        // The producer, W wallet and signed network publications are separate.
        let role_retention = [
            Some(cec_swap_core::store::retention_measurement::register(
                &root.join("A"),
            )?),
            Some(cec_swap_core::store::retention_measurement::register(
                &root.join("B"),
            )?),
        ];
        let role_publication_observers = [
            Some(
                cec_wallet::swap_actor_client::register_local_publication_observer(
                    &root.join("A"),
                )?,
            ),
            Some(
                cec_wallet::swap_actor_client::register_local_publication_observer(
                    &root.join("B"),
                )?,
            ),
        ];
        let template_bytes = setup_stage("TEMPLATE", "READ_FAILED", fs::read(template))?;
        let config: Value = setup_stage(
            "TEMPLATE",
            "JSON_DECODE_FAILED",
            serde_json::from_slice(&template_bytes),
        )?;
        let genesis_path = config["engine_genesis_file"]
            .as_str()
            .ok_or(FreshNativeSetupError {
                stage: "GENESIS",
                class: "PATH_MISSING",
            })?;
        let genesis_bytes = setup_stage("GENESIS", "READ_FAILED", fs::read(genesis_path))?;
        let original: Value = setup_stage(
            "GENESIS",
            "JSON_DECODE_FAILED",
            serde_json::from_slice(&genesis_bytes),
        )?;
        let descriptor_hex = original["app_state"]["network_descriptor_hex"]
            .as_str()
            .ok_or(FreshNativeSetupError {
                stage: "DESCRIPTOR",
                class: "FIELD_MISSING",
            })?;
        let descriptor_bytes = setup_stage(
            "DESCRIPTOR",
            "HEX_DECODE_FAILED",
            hex::decode(descriptor_hex),
        )?;
        let mut descriptor: Value = setup_stage(
            "DESCRIPTOR",
            "JSON_DECODE_FAILED",
            serde_json::from_slice(&descriptor_bytes),
        )?;
        let mut cec_seeds = Zeroizing::new(Vec::new());
        let mut native_seeds = Zeroizing::new(Vec::new());
        let mut public = Vec::new();
        for member in descriptor["roster"]
            .as_array_mut()
            .ok_or(FreshNativeSetupError {
                stage: "DESCRIPTOR",
                class: "ROSTER_MISSING",
            })?
        {
            let cec = setup_stage("CEC_KEY", "ENTROPY_FAILED", Secret::generate())?;
            let native = setup_stage("COMET_KEY", "ENTROPY_FAILED", Secret::generate())?;
            cec_seeds.extend_from_slice(cec.as_bytes());
            native_seeds.extend_from_slice(native.as_bytes());
            member["cec_public_key_hex"] = json!(hex::encode(
                SigningKey::from_bytes(cec.as_bytes())
                    .verifying_key()
                    .to_bytes()
            ));
            member["comet_public_key_hex"] = json!(hex::encode(
                SigningKey::from_bytes(native.as_bytes())
                    .verifying_key()
                    .to_bytes()
            ));
            member["transport_peer_id"] = json!(
                libp2p_identity::Keypair::generate_ed25519()
                    .public()
                    .to_peer_id()
                    .to_string()
            );
            public.push(member["comet_public_key_hex"].clone());
        }
        if public.len() != 4 {
            return Err("COMPOSED_NATIVE_FOUR_VALIDATOR_BUILDER".into());
        }
        let network_nonce = setup_stage("NETWORK_NONCE", "ENTROPY_FAILED", Secret::generate())?;
        descriptor["network_nonce_hex"] = json!(hex::encode(network_nonce.as_bytes()));
        descriptor["schema_version"] = json!("cec-network-descriptor-v3");
        descriptor["recovery_contract"] = json!("cec-recovery-convergence-v2");
        descriptor["swap_contract"] = json!(cec_ledger::descriptor::SWAP_CONTRACT);
        descriptor["swap_fee_policy_id_hex"] = json!(hex::encode([87; 32]));
        let descriptor = setup_stage(
            "CANONICAL",
            "ENCODE_FAILED",
            cec_core::cj::encode(&descriptor),
        )?;
        let network = setup_stage(
            "DESCRIPTOR",
            "PARSE_REJECTED",
            cec_ledger::NetworkDescriptor::parse(&descriptor),
        )?;
        let crypto = NativeCrypto::checked_new().map_err(|error| FreshNativeSetupError {
            stage: "CRYPTO",
            class: match error {
                cec_crypto::CryptoError::ProfileMismatch => "PROFILE_MISMATCH",
                cec_crypto::CryptoError::MissingProfile => "PROFILE_MISSING",
                _ => "CHECK_FAILED",
            },
        })?;
        let mut paths = Vec::new();
        let mut wallets = Vec::new();
        for name in ["A", "B"] {
            let role = root.join(name);
            private_dir(&role)?;
            let wallets_root = role.join("wallets");
            let keyrings_root = role.join("keyrings");
            private_dir(&wallets_root)?;
            private_dir(&keyrings_root)?;
            let wallet_dir = wallets_root.join(name);
            let keyring = keyrings_root.join(name);
            let history = role.join("history");
            let pages = role.join("public-pages");
            private_dir(&history)?;
            private_dir(&pages)?;
            let mut wallet = Wallet::create(
                &wallet_dir,
                &keyring,
                network.network_id(),
                network.profile_id(),
            )?;
            let address = wallet.receiver()?;
            paths.push(NativeRolePaths {
                root: role.clone(),
                wallet: wallet_dir,
                keyring,
                history,
                pages,
                config: role.join(format!("swap-wallet-{name}.json")),
                genesis: role.join("engine-genesis.json"),
                address,
            });
            wallets.push(wallet);
        }
        if paths[0].address == paths[1].address {
            return Err("COMPOSED_NATIVE_DISTINCT_RECIPIENTS".into());
        }
        let recipient =
            cec_wallet::address::decode_address(&paths[0].address, &network.network_id())?;
        let mut ordinary_wallet = Wallet::create(
            &root.join("workload-wallet"),
            &root.join("workload-keyring"),
            network.network_id(),
            network.profile_id(),
        )?;
        let ordinary_address = ordinary_wallet.receiver()?;
        let ordinary_recipient =
            cec_wallet::address::decode_address(&ordinary_address, &network.network_id())?;
        let mut genesis_outputs = vec![
            PaymentOutput::new(recipient, 51),
            PaymentOutput::new(recipient, 50),
        ];
        genesis_outputs
            .extend((0..ORDINARY_PAYMENTS).map(|_| PaymentOutput::new(ordinary_recipient, 101)));
        let generated = cec_ledger::generate_genesis(&crypto, &network, &genesis_outputs)?;
        let ledger = cec_ledger::Ledger::initialize(
            &crypto,
            &descriptor,
            &generated.metadata,
            &generated.bundles,
        )?;
        let app = EngineAppState {
            network_descriptor: descriptor,
            crypto_profile_descriptor: fs::read(
                config["crypto_profile"]
                    .as_str()
                    .ok_or("COMPOSED_PROFILE")?,
            )?,
            genesis_metadata: generated.metadata,
            genesis_bundles: generated.bundles,
            config_hash: ledger.context().config,
        };
        let genesis_path = root.join("engine-genesis.json");
        let wrapper = root.join("genesis-request.json");
        private_save(
            &wrapper,
            &serde_json::to_vec(
                &json!({"schema":"cec-eth-public-composed-genesis-request-v1","output":genesis_path,"chain_id":ledger.chain_id(),"app_hash_hex":hex::encode(ledger.state_hash()),"app_state":serde_json::from_slice::<Value>(&app.encode()?)?,"native_public_keys_hex":public,"empty_prefix_rows":[],"genesis_time_seconds":start_seconds}),
            )?,
        )?;
        let source_root = Path::new(env!("CARGO_MANIFEST_DIR"))
            .ancestors()
            .nth(2)
            .ok_or("COMPOSED_SOURCE_ROOT")?
            .to_path_buf();
        run_builder(
            builder,
            root,
            "genesis",
            "TestETHPublicComposedGenesisWrapper",
            &[
                (
                    "CEC_ETH_PUBLIC_COMPOSED_GENESIS_REQUEST",
                    wrapper.to_string_lossy().into(),
                ),
                (
                    "CEC_ETH_PUBLIC_COMPOSED_GENESIS_REQUEST_SHA256",
                    sha(&wrapper)?,
                ),
                (
                    "CEC_ETH_PUBLIC_WORKLOAD_SOURCE_SHA256",
                    sha(&source_root
                        .join("tools/engine-observer/eth_public_workload_fixture_test.go"))?,
                ),
            ],
            None,
        )?;
        let profile = fs::read(
            config["crypto_profile"]
                .as_str()
                .ok_or("COMPOSED_PROFILE")?,
        )?;
        let lock = fs::read(
            config["crypto_lock"]
                .as_str()
                .ok_or("COMPOSED_CRYPTO_LOCK")?,
        )?;
        let vk = fs::read(config["verification_key"].as_str().ok_or("COMPOSED_VK")?)?;
        let cargo = fs::read(config["cargo_lock"].as_str().ok_or("COMPOSED_CARGO_LOCK")?)?;
        let observer = PathBuf::from(
            config["native_observer"]
                .as_str()
                .ok_or("COMPOSED_OBSERVER")?,
        );
        let genesis = ApplicationGenesis::load(
            &observer,
            &genesis_path,
            digest(&fs::read(&genesis_path)?),
            ledger.context().config,
            ProfileArtifacts {
                profile: Some(&profile),
                lock: Some(&lock),
                verification_key: Some(&vk),
                cargo_lock: Some(&cargo),
            },
        )?;
        for wallet in &mut wallets {
            wallet.initialize_genesis(
                &crypto,
                genesis.ledger(),
                genesis.ledger().genesis_hash(),
            )?;
        }
        ordinary_wallet.initialize_genesis(
            &crypto,
            genesis.ledger(),
            genesis.ledger().genesis_hash(),
        )?;
        let mut payment_schedule = BTreeMap::new();
        for index in 0..ORDINARY_PAYMENTS {
            let submission = ordinary_wallet.prepare_payment(
                &crypto,
                &PaymentRequest::from_address(&ordinary_address, &network.network_id(), 100)?,
            )?;
            payment_schedule.insert(
                first_background_height + index as u64 * 720,
                submission.bytes().to_vec(),
            );
        }
        for paths in &paths {
            {
                let _measurement =
                    cec_swap_core::store::retention_measurement::PathMutation::begin(&[
                        &paths.genesis
                    ])?;
                fs::hard_link(&genesis_path, &paths.genesis)?;
            }
            let mut role_config = config.clone();
            role_config["wallet_dir"] = json!(paths.wallet);
            role_config["keyring_dir"] = json!(paths.keyring);
            role_config["history_cache"] = json!(paths.history);
            role_config["public_pages_v2"] = json!(paths.pages);
            role_config["engine_genesis_file"] = json!(paths.genesis);
            role_config["expected_engine_sha256"] = json!(sha(&genesis_path)?);
            role_config["expected_config_hash"] = json!(hex::encode(ledger.context().config));
            role_config["swap_clock_uncertainty_seconds"] = json!(5);
            role_config["proof_threads"] = json!(2);
            // A reserved loopback port avoids conflicts if a protected runtime
            // is separately started from this exact config.
            let listener = std::net::TcpListener::bind((std::net::Ipv4Addr::LOCALHOST, 0))?;
            role_config["api_address"] = json!(listener.local_addr()?.to_string());
            private_save(&paths.config, &serde_json::to_vec(&role_config)?)?;
        }
        let roles: [NativeRolePaths; 2] = paths.try_into().map_err(|_| "COMPOSED_ROLE_COUNT")?;
        let wallets: [Wallet; 2] = wallets.try_into().map_err(|_| "COMPOSED_WALLET_COUNT")?;
        let crypto = genesis.crypto();
        Ok((
            NativeHandle(Arc::new(Mutex::new(Self {
                root: root.into(),
                genesis_path,
                genesis,
                crypto,
                ledger,
                roles,
                role_retention,
                role_publication_observers,
                start_seconds,
                safety_seconds: start_seconds,
                visible_height: 0,
                ordinary_count: 0,
                signed_public: public,
                builder: builder.into(),
                observer,
                source_root,
                cec_seeds,
                native_seeds,
                rows: Vec::new(),
                payment_schedule,
                published_height: 0,
                publication: 0,
                deferred_visibility: false,
                http_producer_only: false,
                verified_cache: Mutex::new(None),
                current_publication: None,
                handed_off_height: 0,
            }))),
            wallets,
        ))
    }
    pub fn role(&self, role: Role) -> &NativeRolePaths {
        &self.roles[usize::from(role == Role::ExternalContributor)]
    }
    pub fn role_retention_snapshot(
        &self,
        role: Role,
    ) -> Option<cec_swap_core::store::retention_measurement::Metrics> {
        self.role_retention[usize::from(role == Role::ExternalContributor)]
            .as_ref()
            .map(|m| m.snapshot())
    }
    pub fn verify_role_retention(
        &self,
        role: Role,
    ) -> Result<cec_swap_core::store::retention_measurement::Metrics> {
        let metrics = self.role_retention[usize::from(role == Role::ExternalContributor)]
            .as_ref()
            .ok_or("COMPOSED_ORIGINAL_RETENTION_SCOPE_FINISHED")?
            .verify_current()?;
        if !metrics.complete || !metrics.empty_baseline || !metrics.verified_current {
            return Err("COMPOSED_ORIGINAL_RETENTION_INCOMPLETE".into());
        }
        Ok(metrics)
    }
    /// End the original-root scope before portable recovery relocates sources.
    /// Restored and export roots require their own complete publisher coverage.
    pub fn finish_role_retention(
        &mut self,
    ) -> Result<[cec_swap_core::store::retention_measurement::Metrics; 2]> {
        let result = [
            self.verify_role_retention(Role::CecContributor)?,
            self.verify_role_retention(Role::ExternalContributor)?,
        ];
        self.role_publication_observers = [None, None];
        self.role_retention = [None, None];
        Ok(result)
    }
    pub fn bind_agreement(&self, agreement: &mut Agreement) -> Result<()> {
        let c = self.ledger.context();
        agreement.cec_network = c.network;
        agreement.cec_configuration = c.config;
        agreement.cec_genesis = self.ledger.genesis_hash();
        agreement.native_profile = c.profile;
        agreement.native_suite = 1;
        agreement.cec_fee_policy = [87; 32];
        agreement.fees.cec_native_fee = self.ledger.payment_context().fee;
        agreement.cec_claim_destination =
            cec_wallet::address::decode_address(&self.roles[1].address, &c.network)?
                .to_raw_address_bytes()
                .to_vec();
        agreement.cec_refund_destination =
            cec_wallet::address::decode_address(&self.roles[0].address, &c.network)?
                .to_raw_address_bytes()
                .to_vec();
        Ok(())
    }
    pub fn prepare_lock(
        &self,
        wallet: &mut Wallet,
        quote: &SignedAgreement,
        salt: &Secret,
    ) -> Result<Vec<u8>> {
        if self.http_producer_only {
            return Err("COMPOSED_NATIVE_HTTP_DIRECT_WALLET_REFUSED".into());
        }
        match wallet.prepare_signed_escrow(
            &self.crypto,
            *Secret::generate()?.as_bytes(),
            quote,
            salt,
            quote.terms.cec_activation_cutoff,
            quote.terms.cec_minimum_remaining,
        )? {
            EscrowPreparation::Ready(lock) => Ok(lock.bytes().to_vec()),
            EscrowPreparation::SelfPreparation(_) => {
                Err("COMPOSED_NATIVE_EXPECTED_TWO_REAL_INPUTS".into())
            }
        }
    }
    fn context_at(&self, height: u64) -> Result<BlockContext> {
        if !(1..=MAX_HEIGHT).contains(&height) {
            return Err("COMPOSED_NATIVE_HEIGHT_BOUND".into());
        }
        let seconds = self
            .start_seconds
            .checked_add(
                (height - 1)
                    .checked_mul(CHECKPOINT_SECONDS)
                    .ok_or("COMPOSED_NATIVE_TIME_OVERFLOW")?,
            )
            .ok_or("COMPOSED_NATIVE_TIME_OVERFLOW")?;
        Ok(BlockContext {
            height,
            time: Some(ConsensusTime {
                seconds: i64::try_from(seconds)?,
                nanos: 0,
            }),
        })
    }
    fn certificate(&self, phase: Phase, tx: [u8; 32]) -> Result<Certificate> {
        let votes = (0..self.ledger.descriptor().roster().quorum())
            .map(|index| Vote {
                phase,
                tx,
                signer: index as u32,
                signature: SigningKey::from_bytes(
                    self.cec_seeds[index * 32..(index + 1) * 32]
                        .try_into()
                        .expect("COMPOSED_SIGNER_BOUND"),
                )
                .sign(&self.ledger.context().statement(phase, tx))
                .to_bytes(),
            })
            .collect::<Vec<_>>();
        Ok(Certificate::collect(
            &self.ledger.context(),
            self.ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )?)
    }
    pub fn ordinary_entry(&self, bytes: &[u8]) -> Result<Vec<u8>> {
        let tx = cec_crypto::transaction_id(bytes);
        let receipt = NativeReceipt::encode(
            bytes,
            &self.certificate(Phase::Reserve, tx)?,
            &self.certificate(Phase::Publish, tx)?,
        )?;
        let mut framed = Vec::new();
        cec_core::wire::put_bytes(&mut framed, &receipt)?;
        Ok(framed)
    }
    /// Public schedule only: no payment bytes, keys, notes or witness material.
    /// The retained schedule is immutable even after a payment is committed.
    pub fn background_payment_heights(&self) -> Vec<u64> {
        self.payment_schedule.keys().copied().collect()
    }
    pub fn append(&mut self, mut entries: Vec<Vec<u8>>) -> Result<()> {
        let context = self.context_at(self.ledger.height() + 1)?;
        let ordinary = self.payment_schedule.contains_key(&context.height);
        if let Some(bytes) = self.payment_schedule.get(&context.height) {
            entries.push(self.ordinary_entry(bytes)?);
        }
        // Mixed swap-control/ordinary blocks must use the protocol's exact
        // canonical entry identity, not insertion order or raw-byte ordering.
        let mut ordered = entries
            .into_iter()
            .map(|entry| {
                self.ledger
                    .entry_id(&entry)
                    .map(|id| (id, entry))
                    .map_err(|_| "COMPOSED_NATIVE_CHECKPOINT_ENTRY_ID")
            })
            .collect::<std::result::Result<Vec<_>, _>>()?;
        ordered.sort_by_key(|(id, _)| *id);
        let entries = ordered
            .into_iter()
            .map(|(_, entry)| entry)
            .collect::<Vec<_>>();
        let header = self.ledger.state_hash();
        let checkpoint = self
            .ledger
            .prepare_with_context(&self.crypto, context, &entries)
            .map_err(|error| match error {
                cec_ledger::LedgerError::Order => "COMPOSED_NATIVE_CHECKPOINT_ENTRY_ORDER",
                cec_ledger::LedgerError::Spent => "COMPOSED_NATIVE_CHECKPOINT_SCOPE_CONFLICT",
                _ => "COMPOSED_NATIVE_CHECKPOINT_PREPARE",
            })?;
        self.ledger
            .activate(&checkpoint)
            .map_err(|_| "COMPOSED_NATIVE_CHECKPOINT_ACTIVATE")?;
        if ordinary {
            self.ordinary_count += 1;
        }
        let time = context.time.ok_or("COMPOSED_NATIVE_SIGNED_TIME")?;
        if !self.deferred_visibility {
            self.safety_seconds = u64::try_from(time.seconds)?;
            self.visible_height = context.height;
        }
        self.rows.push(json!({"schema":"cec-swap-signed-schedule-row-v1","height":context.height,
            "header_app_hash_hex":hex::encode(header),"post_app_hash_hex":hex::encode(self.ledger.state_hash()),
            "entries_hex":entries.iter().map(hex::encode).collect::<Vec<_>>(),"time_seconds":time.seconds,"time_nanos":time.nanos}));
        Ok(())
    }
    pub fn advance_to(&mut self, height: u64) -> Result<()> {
        if height < self.ledger.height() || height > MAX_HEIGHT {
            return Err("COMPOSED_NATIVE_FORWARD_ONLY".into());
        }
        while self.ledger.height() < height {
            self.append(Vec::new())?;
        }
        Ok(())
    }
    pub fn advance_to_seconds(&mut self, seconds: u64) -> Result<()> {
        let elapsed = seconds
            .checked_sub(self.start_seconds)
            .ok_or("COMPOSED_NATIVE_TIME_REWIND")?;
        self.advance_to(1 + elapsed.div_ceil(CHECKPOINT_SECONDS))
    }
    /// The separately accounted chain producer may construct future ordinary
    /// blocks. Roles receive only the monotonic visible prefix, with full logical
    /// alias debits, and never remove or hide any previously handed-off file.
    pub fn freeze_visibility(&mut self) {
        self.deferred_visibility = true;
    }
    /// Resume effects only after the wallet-visible signed prefix has caught
    /// up completely. The final recipient spend uses a reserved existing slot;
    /// this method never enlarges the signed history bound or changes old rows.
    pub fn resume_live_visibility(&mut self) -> Result<()> {
        if self.visible_height != self.ledger.height()
            || self.published_height != self.ledger.height()
        {
            return Err("COMPOSED_NATIVE_VISIBLE_PREFIX_INCOMPLETE".into());
        }
        self.deferred_visibility = false;
        Ok(())
    }
    pub fn set_visible_height(&mut self, height: u64) -> Result<()> {
        if !self.deferred_visibility
            || height < self.visible_height
            || height > self.published_height
        {
            return Err("COMPOSED_NATIVE_VISIBLE_PREFIX_BOUND".into());
        }
        let time = self
            .context_at(height)?
            .time
            .ok_or("COMPOSED_NATIVE_VISIBLE_TIME")?;
        let source = self
            .current_publication
            .clone()
            .ok_or("COMPOSED_NATIVE_PRODUCER_REQUIRED")?;
        if !self.http_producer_only {
            self.handoff(&source, height, false)?;
        }
        self.visible_height = height;
        self.safety_seconds = u64::try_from(time.seconds)?;
        Ok(())
    }
    pub fn fund(&mut self, bytes: &[u8]) -> Result<[u8; 32]> {
        let id = self.seal(bytes)?;
        self.finish_funding(id)
    }
    pub fn seal(&mut self, bytes: &[u8]) -> Result<[u8; 32]> {
        if self.visible_height != self.ledger.height() {
            return Err("COMPOSED_NATIVE_NO_HIDDEN_EFFECT".into());
        }
        let lock = self.crypto.verify_swap_lock(
            bytes,
            &self.ledger.payment_context(),
            &self.ledger.genesis_hash(),
            self.ledger.accepted_roots(),
        )?;
        let id = *lock.lock_id();
        if let Some(record) = self.ledger.swap_record(&id) {
            if record.lock != bytes {
                return Err("COMPOSED_NATIVE_EXACT_LOCK".into());
            }
            if matches!(
                record.status,
                cec_ledger::SwapStatus::Active
                    | cec_ledger::SwapStatus::Claimed
                    | cec_ledger::SwapStatus::Refunded
            ) {
                return Ok(id);
            }
        } else {
            self.append(vec![
                Control::Seal {
                    lock: bytes.to_vec(),
                }
                .encode_entry()?,
            ])?;
        }
        Ok(id)
    }
    pub fn finish_funding(&mut self, id: [u8; 32]) -> Result<[u8; 32]> {
        if self.visible_height != self.ledger.height() {
            return Err("COMPOSED_NATIVE_NO_HIDDEN_EFFECT".into());
        }
        let record = self.ledger.swap_record(&id).ok_or("COMPOSED_NATIVE_SEAL")?;
        if matches!(
            record.status,
            cec_ledger::SwapStatus::Active
                | cec_ledger::SwapStatus::Claimed
                | cec_ledger::SwapStatus::Refunded
        ) {
            return Ok(id);
        }
        let seal = record.seal_id;
        let reports = (0..self.ledger.descriptor().roster().quorum())
            .map(|index| {
                let mut report = Report {
                    context: self.ledger.context(),
                    seal_id: seal,
                    seal_height: record.first_height,
                    scope: record.scope,
                    signer: index as u32,
                    candidates: vec![],
                    signature: [0; 64],
                };
                report.signature = SigningKey::from_bytes(
                    self.cec_seeds[index * 32..(index + 1) * 32]
                        .try_into()
                        .expect("COMPOSED_REPORT_SIGNER"),
                )
                .sign(&report.statement().expect("COMPOSED_REPORT_STATEMENT"))
                .to_bytes();
                report
            })
            .collect();
        let funding = self.ledger.build_swap_funding(
            &self.crypto,
            self.context_at(self.ledger.height() + 1)?,
            seal,
            reports,
            vec![],
        )?;
        self.append(vec![funding.encode_entry()?])?;
        if self
            .ledger
            .swap_record(&id)
            .is_none_or(|r| r.status != cec_ledger::SwapStatus::Active)
        {
            return Err("COMPOSED_NATIVE_NOT_ACTIVE".into());
        }
        Ok(id)
    }
    pub fn release(&mut self, control: &Control) -> Result<[u8; 32]> {
        if self.visible_height != self.ledger.height() {
            return Err("COMPOSED_NATIVE_NO_HIDDEN_EFFECT".into());
        }
        let id = match control {
            Control::Claim { lock_id, .. } | Control::Refund { lock_id } => *lock_id,
            _ => return Err("COMPOSED_NATIVE_RELEASE_CONTROL".into()),
        };
        self.append(vec![control.encode_entry()?])?;
        Ok(id)
    }
    /// Bind the terminal commit to the next fixed15-second timestamp without
    /// signing any speculative future block. Every existing byte must match.
    pub fn publish(&mut self) -> Result<()> {
        let height = self.ledger.height();
        if height == self.published_height {
            return Ok(());
        }
        let terminal_next = self
            .start_seconds
            .checked_add(
                height
                    .checked_mul(CHECKPOINT_SECONDS)
                    .ok_or("COMPOSED_NATIVE_TIME_OVERFLOW")?,
            )
            .ok_or("COMPOSED_NATIVE_TIME_OVERFLOW")?;
        self.publication += 1;
        let name = format!("publication-{}", self.publication);
        let request = self.root.join(format!("{name}.json"));
        let output = self.root.join(&name);
        private_save(
            &request,
            &serde_json::to_vec(
                &json!({"schema":"cec-eth-public-workload-request-v1","engine_genesis_file":self.genesis_path,
            "engine_genesis_sha256":sha(&self.genesis_path)?,"output_directory":output,"native_public_keys_hex":self.signed_public,"rows":self.rows,
            "genesis_time_seconds":self.start_seconds,"terminal_next_time_seconds":terminal_next}),
            )?,
        )?;
        run_builder(
            &self.builder,
            &self.root,
            &name,
            "TestETHPublicPolicySignedWorkload",
            &[
                (
                    "CEC_ETH_PUBLIC_WORKLOAD_REQUEST",
                    request.to_string_lossy().into(),
                ),
                ("CEC_ETH_PUBLIC_WORKLOAD_REQUEST_SHA256", sha(&request)?),
                (
                    "CEC_ETH_PUBLIC_WORKLOAD_SOURCE_SHA256",
                    sha(&self
                        .source_root
                        .join("tools/engine-observer/eth_public_workload_fixture_test.go"))?,
                ),
            ],
            Some(&self.native_seeds),
        )?;
        let replay = self.replay_from(&output)?;
        if replay.ledger().state_hash() != self.ledger.state_hash() {
            return Err("COMPOSED_NATIVE_REPLAY_ORACLE".into());
        }
        if self.http_producer_only {
            // The producer can sign a future suffix, but every prior committed
            // byte is immutable, including the prior terminal commit timestamp.
            if let Some(previous) = &self.current_publication {
                for h in 1..=self.published_height {
                    for prefix in ["block", "commit"] {
                        let name = format!("{prefix}-{h}.json");
                        let old = previous.join(&name);
                        let new = output.join(name);
                        for path in [&old, &new] {
                            let metadata = fs::symlink_metadata(path)?;
                            if !metadata.is_file() || metadata.file_type().is_symlink() {
                                return Err("COMPOSED_NATIVE_PRODUCER_FILE".into());
                            }
                        }
                        if digest(&fs::read(old)?) != digest(&fs::read(new)?) {
                            return Err("COMPOSED_NATIVE_PRODUCER_PREFIX_REWRITE".into());
                        }
                    }
                }
            }
        } else {
            self.handoff(&output, self.visible_height, true)?;
        }
        self.current_publication = Some(output);
        self.published_height = height;
        Ok(())
    }
    fn handoff(&mut self, producer: &Path, height: u64, compare_existing: bool) -> Result<()> {
        if self.http_producer_only {
            return Err("COMPOSED_NATIVE_HTTP_DIRECT_HANDOFF_REFUSED".into());
        }
        if height < self.handed_off_height || height > self.ledger.height() {
            return Err("COMPOSED_NATIVE_HANDOFF_BOUND".into());
        }
        // A newly built producer must prove equality of every earlier handed
        // off byte. Advancing within that same immutable producer only creates
        // new aliases; it never touches the already compared historical prefix.
        let start = if compare_existing {
            1
        } else {
            self.handed_off_height + 1
        };
        for role in &self.roles {
            for h in start..=height {
                for prefix in ["block", "commit"] {
                    let name = format!("{prefix}-{h}.json");
                    let source = producer.join(&name);
                    let destination = role.history.join(name);
                    let source_meta = fs::symlink_metadata(&source)?;
                    if !source_meta.is_file() || source_meta.file_type().is_symlink() {
                        return Err("COMPOSED_NATIVE_PRODUCER_FILE".into());
                    }
                    if destination.try_exists()? {
                        let metadata = fs::symlink_metadata(&destination)?;
                        if !metadata.is_file()
                            || metadata.file_type().is_symlink()
                            || digest(&fs::read(&source)?) != digest(&fs::read(&destination)?)
                        {
                            return Err("COMPOSED_NATIVE_HISTORY_REWRITE".into());
                        }
                    } else {
                        if h <= self.handed_off_height {
                            return Err("COMPOSED_NATIVE_ORIGINAL_HISTORY_MISSING".into());
                        }
                        let _measurement =
                            cec_swap_core::store::retention_measurement::PathMutation::begin(&[
                                &destination,
                            ])?;
                        fs::hard_link(&source, &destination)?;
                    }
                }
            }
        }
        self.handed_off_height = height;
        Ok(())
    }
    fn replay_from(&self, history: &Path) -> Result<VerifiedReplay> {
        Ok(VerifiedReplay::replay_until(
            &self.genesis,
            &self.observer,
            &self.genesis_path,
            history,
            self.ledger.height(),
            Instant::now() + Duration::from_secs(1800),
        )?)
    }
    pub fn synchronize(&self, wallet: &mut Wallet, role: Role) -> Result<()> {
        if self.http_producer_only {
            return Err("COMPOSED_NATIVE_HTTP_DIRECT_WALLET_REFUSED".into());
        }
        if self.published_height != self.ledger.height() {
            return Err("COMPOSED_NATIVE_UNPUBLISHED".into());
        }
        if self.visible_height == 0 {
            return Ok(());
        }
        let mut cache = self
            .verified_cache
            .lock()
            .map_err(|_| "COMPOSED_NATIVE_REPLAY_CACHE_POISONED")?;
        let replay = match cache.as_ref() {
            Some(previous) if previous.ledger().height() == self.visible_height => {
                wallet.scan(&self.crypto, previous)?;
                return Ok(());
            }
            Some(previous) if previous.ledger().height() < self.visible_height => {
                Box::new(previous.qualification_extend_until(
                    &self.genesis,
                    &self.observer,
                    &self.genesis_path,
                    &self.role(role).history,
                    self.visible_height,
                    Instant::now() + Duration::from_secs(1800),
                )?)
            }
            Some(_) => return Err("COMPOSED_NATIVE_VERIFIED_PREFIX_REWIND".into()),
            None => Box::new(VerifiedReplay::replay_until(
                &self.genesis,
                &self.observer,
                &self.genesis_path,
                &self.role(role).history,
                self.visible_height,
                Instant::now() + Duration::from_secs(1800),
            )?),
        };
        wallet.scan(&self.crypto, &replay)?;
        *cache = Some(replay);
        Ok(())
    }
    /// Produce a genuine ordinary payment by the recipient after native release;
    /// B has no genesis funds, so its payment can only consume the claim payout.
    pub fn spend_recipient(
        &mut self,
        wallet: &mut Wallet,
        role: Role,
        amount: u64,
    ) -> Result<[u8; 32]> {
        let submission = self.prepare_recipient_payment(wallet, role, amount)?;
        self.commit_recipient_payment(wallet, role, &submission)
    }
    /// Reserve exact genuine recipient payment bytes without advancing history.
    /// The caller may inspect the actual pending private state before committing.
    pub fn prepare_recipient_payment(
        &self,
        wallet: &mut Wallet,
        role: Role,
        amount: u64,
    ) -> Result<Submission> {
        self.synchronize(wallet, role)?;
        Ok(wallet.prepare_payment(
            &self.crypto,
            &PaymentRequest::from_address(
                &self.role(role).address,
                &self.ledger.context().network,
                amount,
            )?,
        )?)
    }
    /// Commit the original opaque wallet submission; no preparation or retry.
    pub fn commit_recipient_payment(
        &mut self,
        wallet: &mut Wallet,
        role: Role,
        submission: &Submission,
    ) -> Result<[u8; 32]> {
        if self.http_producer_only {
            return Err("COMPOSED_NATIVE_HTTP_DIRECT_WALLET_REFUSED".into());
        }
        let tx = *submission.tx_id();
        if !wallet.pending_ids().any(|pending| pending == tx) {
            return Err("COMPOSED_NATIVE_RECIPIENT_PAYMENT_NOT_PENDING".into());
        }
        let entry = self.ordinary_entry(submission.bytes())?;
        self.append(vec![entry])?;
        self.publish()?;
        self.synchronize(wallet, role)?;
        if !self.ledger.applied().contains_key(&tx) {
            return Err("COMPOSED_NATIVE_RECIPIENT_SPEND_NOT_APPLIED".into());
        }
        Ok(tx)
    }
    pub fn transport(handle: &NativeHandle, role: Role) -> SignedNativeTransport {
        SignedNativeTransport {
            chain: handle.clone(),
            role,
        }
    }
}

/// This test transport replaces only HTTP scheduling and the safety-time source.
/// Genuine ledger validation, signed native history, wallet ownership, body
/// census and the engine's opaque authorization loans remain enforced.
pub struct SignedNativeTransport {
    pub chain: NativeHandle,
    pub role: Role,
}
impl SignedNativeTransport {
    fn core<T>(result: Result<T>) -> cec_swap_core::Result<T> {
        result.map_err(|_| cec_swap_core::Error::Adapter)
    }
    fn body_census(
        &self,
        wallet: &Wallet,
        loan: &cec_swap_core::public_policy::NativePublicStoragePermit,
    ) -> cec_swap_core::Result<()> {
        cec_wallet::swap_native::qualification_refresh_native_body_census(
            wallet,
            &self.chain.borrow().role(self.role).storage(),
            loan,
        )
    }
}
impl NativeTransport for SignedNativeTransport {
    fn public_native_storage_paths(&self) -> cec_swap_core::Result<NativePublicStoragePaths> {
        Ok(self.chain.borrow().role(self.role).storage())
    }
    fn safety_time(&mut self) -> cec_swap_core::Result<u64> {
        Ok(self.chain.borrow().safety_seconds)
    }
    fn refresh(
        &mut self,
        wallet: &mut Wallet,
        _crypto: &NativeCrypto,
    ) -> cec_swap_core::Result<()> {
        Self::core(self.chain.borrow().synchronize(wallet, self.role))
    }
    fn refresh_until(
        &mut self,
        wallet: &mut Wallet,
        crypto: &NativeCrypto,
        deadline: Instant,
    ) -> cec_swap_core::Result<()> {
        if Instant::now() >= deadline {
            return Err(cec_swap_core::Error::Deadline);
        }
        self.refresh(wallet, crypto)?;
        if Instant::now() >= deadline {
            return Err(cec_swap_core::Error::Deadline);
        }
        Ok(())
    }
    fn fund(
        &mut self,
        wallet: &mut Wallet,
        crypto: &NativeCrypto,
        agreement: &Agreement,
        permit: &FundingPermit,
        bytes: &[u8],
        payload_digest: [u8; 32],
    ) -> cec_swap_core::Result<Receipt> {
        if permit.action() != Action::FundCec || permit.agreement_digest() != agreement.digest()? {
            return Err(cec_swap_core::Error::Terms);
        }
        self.refresh(wallet, crypto)?;
        permit.check_funding_time()?;
        cec_wallet::swap_native::validate_native_funding_time(
            agreement,
            wallet
                .synchronized_ledger()
                .map_err(|_| cec_swap_core::Error::Observation)?
                .block_context(),
            self.safety_time()?,
        )?;
        if let Some(loan) = permit.public_native_storage() {
            self.body_census(wallet, loan)?;
        }
        let id = Self::core(self.chain.borrow_mut().seal(bytes))?;
        Self::core(self.chain.borrow_mut().publish())?;
        self.refresh(wallet, crypto)?;
        // Seal inclusion changes the actual retained prefix. Recheck the same
        // opaque permit and original storage basis before the FundSwap effect.
        permit.check_funding_time()?;
        cec_wallet::swap_native::validate_native_funding_time(
            agreement,
            wallet
                .synchronized_ledger()
                .map_err(|_| cec_swap_core::Error::Observation)?
                .block_context(),
            self.safety_time()?,
        )?;
        if let Some(loan) = permit.public_native_storage() {
            self.body_census(wallet, loan)?;
        }
        Self::core(self.chain.borrow_mut().finish_funding(id))?;
        Self::core(self.chain.borrow_mut().publish())?;
        self.refresh(wallet, crypto)?;
        wallet
            .finalized_escrow(crypto, id)
            .map_err(|_| cec_swap_core::Error::Observation)?;
        Ok(Receipt {
            locator: id.to_vec(),
            payload_digest,
        })
    }
    fn release(
        &mut self,
        _control: &Control,
        _payload_digest: [u8; 32],
        _permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        Err(cec_swap_core::Error::ProductionDisabled)
    }
    fn release_with_storage_guard(
        &mut self,
        wallet: &Wallet,
        control: &Control,
        payload_digest: [u8; 32],
        permit: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        if self.chain.borrow().http_producer_only {
            return Err(cec_swap_core::Error::ProductionDisabled);
        }
        if matches!(control, Control::Claim { .. }) {
            let permit = permit.ok_or(cec_swap_core::Error::State)?;
            permit.check_disclosure_time()?;
            if let Some(loan) = permit.public_native_storage() {
                self.body_census(wallet, loan)?;
            }
        }
        let id = Self::core(self.chain.borrow_mut().release(control))?;
        Self::core(self.chain.borrow_mut().publish())?;
        Ok(Receipt {
            locator: id.to_vec(),
            payload_digest,
        })
    }
}
