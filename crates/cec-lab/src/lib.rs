//! Genuine local experiment construction. Plan/resource limits are operational
//! choices; the exact CEC descriptor and genesis remain ledger-validated bytes.
use cec_abci::{
    cli::ProfileFiles,
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{Id, certificate::Certificate, cj};
use cec_crypto::{NativeCrypto, PaymentOutput, ProfileArtifacts};
use cec_ledger::{Ledger, NetworkDescriptor, generate_genesis};
use cec_store::{DurableWriter, ProvisionedIdentity, WriterConfig};
use cec_wallet::{Wallet, address::decode_address};
use libp2p_identity::Keypair;
use rand_core::{OsRng, RngCore};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io::Write,
    os::unix::fs::{DirBuilderExt, OpenOptionsExt, PermissionsExt},
    path::{Path, PathBuf},
};

pub type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
// Operational construction bounds: 1,000 independent sender/recipient pairs
// plus finite setup inventory. They do not enter deterministic block validity.
const MAX_INPUT: u64 = 4 * 1024 * 1024;
const MAX_WALLETS: usize = 2048;
const MAX_ALLOCATIONS: usize = 2048;
const MAX_AGGREGATE_WORKERS: usize = 256;
const MAX_APP_STATE: usize = 63 * 1024 * 1024;
pub const DEFAULT_NATIVE_BLOCK_MAX_BYTES: usize = 32 * 1024 * 1024;
fn default_native_block_max_bytes() -> usize {
    DEFAULT_NATIVE_BLOCK_MAX_BYTES
}
fn default_aggregate_worker_budget() -> usize {
    128
}
fn default_initializer_proof_threads() -> usize {
    8
}
fn require_initializer_pool_threads(requested: usize, actual: usize) -> Result<()> {
    if !(1..=8).contains(&requested) || requested != actual {
        return Err("LAB_INITIALIZER_PROOF_POOL_MISMATCH".into());
    }
    Ok(())
}
pub const REFERENCE_PROFILE_NAME: &str = "CEC-IRONWOOD-V3";
pub const REFERENCE_DRIVER: &[u8] = include_bytes!("../../../scripts/cec-lab");

/// Public build identity only: no entropy, native key construction, proof or
/// filesystem mutation. Unqualified or historical artifacts are not a fallback.
pub fn profile_identity() -> Result<Value> {
    let artifacts = ProfileArtifacts::embedded();
    let profile_id =
        cec_crypto::verify_profile_artifacts(artifacts, &cec_crypto::reference_profile_id())?;
    let profile: Value = serde_json::from_slice(artifacts.profile.ok_or("LAB_PROFILE_MISSING")?)?;
    let lock: Value = serde_json::from_slice(artifacts.lock.ok_or("LAB_PROFILE_MISSING")?)?;
    if profile["profile_name"] != REFERENCE_PROFILE_NAME
        || lock["profile_name"] != REFERENCE_PROFILE_NAME
    {
        return Err("LAB_ACTIVE_PROFILE_REQUIRED".into());
    }
    let mut hashes = serde_json::Map::new();
    for (name, bytes) in [
        ("crypto-profile.json", artifacts.profile),
        ("crypto-lock.json", artifacts.lock),
        ("verification-key.bin", artifacts.verification_key),
        ("Cargo.lock", artifacts.cargo_lock),
    ] {
        hashes.insert(
            name.to_owned(),
            Value::String(hex::encode(Sha256::digest(
                bytes.ok_or("LAB_PROFILE_MISSING")?,
            ))),
        );
    }
    Ok(json!({
        "schema": "cec-lab-profile-identity-v1",
        "profile_name": REFERENCE_PROFILE_NAME,
        "profile_id_hex": hex::encode(profile_id),
        "artifact_sha256": hashes,
        "driver_sha256": hex::encode(Sha256::digest(REFERENCE_DRIVER))
    }))
}

#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ConsensusLimits {
    pub max_transaction_bytes: usize,
    pub max_frame_bytes: usize,
    pub max_checkpoint_bytes: usize,
    pub max_checkpoint_transactions: usize,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct WalletPlan {
    pub name: String,
    pub allocations_atomic: Vec<String>,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct LocalPlan {
    pub checkpoint_interval_ms: u64,
    pub proof_workers: usize,
    /// Setup-only inner-proof pool; generation ends before runtime timing.
    #[serde(default = "default_initializer_proof_threads")]
    pub initializer_proof_threads: usize,
    pub verification_workers: usize,
    pub node_proof_threads: usize,
    pub collector_workers: usize,
    pub max_pending: usize,
    pub max_per_peer: usize,
    pub request_timeout_ms: u64,
    pub engine_workers: usize,
    /// Native block envelope, separate from exact CEC transaction payload bytes.
    #[serde(default = "default_native_block_max_bytes")]
    pub native_block_max_bytes: usize,
    /// Declared finite aggregate execution budget, checked before fresh keys.
    #[serde(default = "default_aggregate_worker_budget")]
    pub aggregate_worker_budget: usize,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct Plan {
    pub schema: String,
    pub mode: String,
    pub validator_count: usize,
    pub wallets: Vec<WalletPlan>,
    pub fixed_fee_atomic: String,
    pub consensus_limits: ConsensusLimits,
    pub local: LocalPlan,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub recovery_contract: Option<String>,
}
fn identifier(value: &str) -> bool {
    !value.is_empty()
        && value.len() <= 64
        && value.as_bytes()[0].is_ascii_alphanumeric()
        && value
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"._-".contains(&b))
}
pub fn read_json<T: serde::de::DeserializeOwned>(path: &Path) -> Result<T> {
    if fs::metadata(path)?.len() > MAX_INPUT {
        return Err("LAB_INPUT_LIMIT".into());
    }
    Ok(serde_json::from_slice(&fs::read(path)?)?)
}
impl Plan {
    pub fn read(path: &Path) -> Result<Self> {
        let plan: Self = read_json(path)?;
        plan.validate()?;
        Ok(plan)
    }
    pub fn validate(&self) -> Result<()> {
        let limits = &self.consensus_limits;
        let local = &self.local;
        if self.schema != "cec-lab-plan-v0"
            || !matches!(self.mode.as_str(), "cec" | "bft-control")
            || !(1..=16).contains(&self.validator_count)
            || self.wallets.len() > MAX_WALLETS
            || !(1..=1_048_576).contains(&limits.max_transaction_bytes)
            || !(1..=1_048_576).contains(&limits.max_frame_bytes)
            || !(1..=16_777_216).contains(&limits.max_checkpoint_bytes)
            || !(1..=1024).contains(&limits.max_checkpoint_transactions)
            || !(100..=60_000).contains(&local.checkpoint_interval_ms)
            || !(1..=4).contains(&local.proof_workers)
            || !(1..=8).contains(&local.initializer_proof_threads)
            || !(1..=4).contains(&local.verification_workers)
            || !(1..=4).contains(&local.node_proof_threads)
            || !(1..=4).contains(&local.collector_workers)
            || !(1..=1024).contains(&local.max_pending)
            || local.max_per_peer == 0
            || local.max_per_peer > local.max_pending
            || !(100..=120_000).contains(&local.request_timeout_ms)
            || !(1..=4).contains(&local.engine_workers)
            || !(262_144..=DEFAULT_NATIVE_BLOCK_MAX_BYTES).contains(&local.native_block_max_bytes)
            || !(1..=MAX_AGGREGATE_WORKERS).contains(&local.aggregate_worker_budget)
            || self.recovery_contract.as_ref().is_some_and(|contract| {
                !matches!(
                    contract.as_str(),
                    cec_ledger::RECOVERY_CONTRACT | cec_ledger::RECOVERY_V2_CONTRACT
                ) || self.mode != "cec"
            })
        {
            return Err("LAB_PLAN_OR_RESOURCE_LIMIT".into());
        }
        let workers = local
            .node_proof_threads
            .checked_add(local.engine_workers)
            .and_then(|n| n.checked_add(local.verification_workers))
            .and_then(|n| n.checked_add(local.collector_workers))
            .and_then(|n| n.checked_mul(self.validator_count))
            .and_then(|n| n.checked_add(local.proof_workers))
            .ok_or("LAB_PLAN_OR_RESOURCE_LIMIT")?;
        // Fresh generation and native runtime are non-overlapping phases.
        if workers.max(local.initializer_proof_threads) > local.aggregate_worker_budget {
            return Err("LAB_PLAN_OR_RESOURCE_LIMIT".into());
        }
        let needed = limits
            .max_checkpoint_transactions
            .checked_mul(6)
            .and_then(|n| n.checked_add(limits.max_checkpoint_bytes))
            // Conservative preliminary header/commit/evidence reserve. Native
            // genesis inspection validates the exact max_data_bytes before start.
            .and_then(|n| n.checked_add(131_072 + 1024 * self.validator_count + 8192))
            .ok_or("LAB_NATIVE_CAPACITY")?;
        if needed > local.native_block_max_bytes {
            return Err("LAB_NATIVE_CAPACITY".into());
        }
        cj::decimal_amount(&self.fixed_fee_atomic, i64::MAX as u64)?;
        let mut names = BTreeSet::new();
        let mut outputs = 0_usize;
        for wallet in &self.wallets {
            if !identifier(&wallet.name) || !names.insert(&wallet.name) {
                return Err("LAB_WALLET_IDENTITY".into());
            }
            outputs = outputs
                .checked_add(wallet.allocations_atomic.len())
                .ok_or("LAB_ALLOCATION_LIMIT")?;
            for amount in &wallet.allocations_atomic {
                cj::decimal_amount(amount, i64::MAX as u64)?;
            }
        }
        if outputs > MAX_ALLOCATIONS {
            return Err("LAB_ALLOCATION_LIMIT".into());
        }
        // Canonical ASCII and exact integer rules also apply to local generated
        // inputs; this prevents float/string coercion or hidden Unicode labels.
        cj::encode(&serde_json::to_value(self)?)?;
        Ok(())
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NativeValidator {
    pub operator_id: String,
    pub comet_public_key_hex: String,
    pub engine_node_id: String,
    pub listen_multiaddress: String,
    pub abci_listen_address: String,
    pub api_listen_address: String,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct GenerationRequest {
    pub schema: String,
    pub run_directory: PathBuf,
    pub plan: Plan,
    pub validators: Vec<NativeValidator>,
}
pub fn id(encoded: &str) -> Result<Id> {
    if encoded.len() != 64
        || !encoded
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
    {
        return Err("LAB_ID_ENCODING".into());
    }
    Ok(hex::decode(encoded)?
        .try_into()
        .map_err(|_| "LAB_ID_LENGTH")?)
}
pub fn write_new(path: &Path, bytes: &[u8]) -> Result<()> {
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(path)?;
    file.write_all(bytes)?;
    file.sync_all()?;
    File::open(path.parent().ok_or("LAB_PATH")?)?.sync_all()?;
    Ok(())
}
fn private_directory(path: &Path) -> Result<()> {
    fs::DirBuilder::new().mode(0o700).create(path)?;
    File::open(path.parent().ok_or("LAB_PATH")?)?.sync_all()?;
    Ok(())
}
fn check_run(run: &Path) -> Result<()> {
    if !run.is_absolute()
        || run.canonicalize()? != run
        || fs::symlink_metadata(run)?.file_type().is_symlink()
        || fs::metadata(run)?.permissions().mode() & 0o077 != 0
    {
        return Err("LAB_PRIVATE_RUN_REQUIRED".into());
    }
    let sentinel: Value = read_json(&run.join("RUN-SENTINEL.json"))?;
    if sentinel["schema"] != "cec-lab-run-v0" || sentinel["canonical_path"].as_str() != run.to_str()
    {
        return Err("LAB_RUN_SENTINEL".into());
    }
    Ok(())
}
fn json_new(path: &Path, value: &Value) -> Result<()> {
    write_new(path, &serde_json::to_vec_pretty(value)?)
}

#[cfg(target_os = "linux")]
fn monotonic_ns() -> Result<u64> {
    #[repr(C)]
    struct Timespec {
        seconds: std::ffi::c_long,
        nanos: std::ffi::c_long,
    }
    unsafe extern "C" {
        fn clock_gettime(clock: std::ffi::c_int, result: *mut Timespec) -> std::ffi::c_int;
    }
    let mut value = Timespec {
        seconds: 0,
        nanos: 0,
    };
    // SAFETY: value is an initialized Linux timespec, and Linux
    // CLOCK_MONOTONIC=1 writes exactly one timespec through the valid pointer.
    if unsafe { clock_gettime(1, &mut value) } != 0 || !(0..1_000_000_000).contains(&value.nanos) {
        return Err("LAB_MONOTONIC_CLOCK".into());
    }
    u64::try_from(value.seconds)
        .ok()
        .and_then(|seconds| seconds.checked_mul(1_000_000_000))
        .and_then(|seconds| seconds.checked_add(value.nanos as u64))
        .ok_or_else(|| "LAB_MONOTONIC_CLOCK".into())
}

#[cfg(not(target_os = "linux"))]
fn monotonic_ns() -> Result<u64> {
    Err("LAB_BENCHMARK_CLOCK_UNSUPPORTED".into())
}

fn benchmark_timings_path(directory: &Path) -> Result<PathBuf> {
    let metadata = fs::symlink_metadata(directory)?;
    if !directory.is_absolute()
        || directory.canonicalize()? != directory
        || !metadata.is_dir()
        || metadata.permissions().mode() & 0o077 != 0
    {
        return Err("LAB_PRIVATE_TIMINGS_DIRECTORY".into());
    }
    let path = directory.join("generation-timings.json");
    if fs::symlink_metadata(&path).is_ok() {
        return Err("LAB_TIMINGS_ALREADY_EXISTS".into());
    }
    Ok(path)
}

fn timing_phase(start_ns: u64, end_ns: u64) -> Result<Value> {
    let elapsed_ns = end_ns.checked_sub(start_ns).ok_or("LAB_MONOTONIC_CLOCK")?;
    Ok(json!({"start_ns":start_ns,"end_ns":end_ns,"elapsed_ns":elapsed_ns}))
}

// Construction holds one age-wallet lock at a time. The on-disk wallet/keyring
// remains the original state; releasing a handle does not reset its history.
fn with_created_wallet<T>(
    run: &Path,
    plan: &WalletPlan,
    network: &NetworkDescriptor,
    work: impl FnOnce(&mut Wallet) -> Result<T>,
) -> Result<T> {
    let mut wallet = Wallet::create(
        &run.join("wallets").join(&plan.name),
        &run.join("keyrings").join(&plan.name),
        network.network_id(),
        network.profile_id(),
    )?;
    work(&mut wallet)
}
fn with_initialized_wallet<T>(
    run: &Path,
    plan: &WalletPlan,
    crypto: &NativeCrypto,
    ledger: &Ledger,
    work: impl FnOnce(&mut Wallet) -> Result<T>,
) -> Result<T> {
    let mut wallet = Wallet::open(
        &run.join("wallets").join(&plan.name),
        &run.join("keyrings").join(&plan.name),
    )?;
    wallet.initialize_genesis(crypto, ledger, ledger.genesis_hash())?;
    work(&mut wallet)
}

/// Every key is fresh; operational wallet seeds are written only by age storage.
pub fn generate(request: GenerationRequest) -> Result<Value> {
    let run = &request.run_directory;
    check_run(run)?;
    request.plan.validate()?;
    let plan = &request.plan;
    if request.schema != "cec-lab-generation-request-v0"
        || request.validators.len() != plan.validator_count
    {
        return Err("LAB_GENERATION_CONTRACT".into());
    }
    // Opt-in benchmark telemetry contains aggregate counts and phase clocks only.
    // Reject an unsafe or already-used destination before provisioning fresh keys.
    let timings_path = std::env::var_os("CEC_BENCH_TIMINGS_DIR")
        .map(|directory| benchmark_timings_path(Path::new(&directory)))
        .transpose()?;
    let timestamp = || -> Result<u64> {
        if timings_path.is_some() {
            monotonic_ns()
        } else {
            Ok(0)
        }
    };
    timestamp()?;
    // Direct internal generation is also an active-reference entry point.
    // Both artifact qualification and native known answers precede fresh keys.
    profile_identity()?;
    let initializer_threads = cec_wallet::current_proof_pool_threads();
    require_initializer_pool_threads(plan.local.initializer_proof_threads, initializer_threads)?;
    let crypto = NativeCrypto::checked_new()?;
    let mut operators = BTreeSet::new();
    let mut endpoints = BTreeSet::new();
    let mut identities = Vec::new();
    let mut members = Vec::new();
    let mut resolved_validators = Vec::new();
    let mut native_node_ids = BTreeSet::new();
    let mut nonce = [0; 32];
    OsRng
        .try_fill_bytes(&mut nonce)
        .map_err(|_| "LAB_ENTROPY")?;
    let mut possession = Vec::new();
    for validator in &request.validators {
        if !identifier(&validator.operator_id)
            || !operators.insert(validator.operator_id.clone())
            || validator.engine_node_id.len() != 40
            || !validator
                .engine_node_id
                .bytes()
                .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
            || !native_node_ids.insert(validator.engine_node_id.clone())
        {
            return Err("LAB_VALIDATOR_IDENTITY".into());
        }
        for address in [
            &validator.abci_listen_address,
            &validator.api_listen_address,
        ] {
            let socket: std::net::SocketAddr = address.parse()?;
            if !socket.ip().is_loopback()
                || socket.port() == 0
                || !endpoints.insert(address.clone())
            {
                return Err("LAB_LOOPBACK_ENDPOINT".into());
            }
        }
        if !validator
            .listen_multiaddress
            .starts_with("/ip4/127.0.0.1/tcp/")
        {
            return Err("LAB_LOOPBACK_TRANSPORT".into());
        }
        let directory = run.join("validators").join(&validator.operator_id);
        let identity = ProvisionedIdentity::provision(&directory.join("identity"))?;
        let transport = Keypair::generate_ed25519();
        write_new(
            &directory.join("transport-key.bin"),
            &transport.to_protobuf_encoding()?,
        )?;
        let peer = transport.public().to_peer_id().to_string();
        let mut token = [0; 32];
        OsRng
            .try_fill_bytes(&mut token)
            .map_err(|_| "LAB_ENTROPY")?;
        write_new(
            &directory.join("metrics-token"),
            hex::encode(token).as_bytes(),
        )?;
        let comet = id(&validator.comet_public_key_hex)?;
        members.push(
            json!({"cec_public_key_hex":hex::encode(identity.public_key()),
            "comet_public_key_hex":hex::encode(comet),"transport_peer_id":peer}),
        );
        resolved_validators.push(json!({"operator_id":validator.operator_id,
            "cec_public_key_hex":hex::encode(identity.public_key()),"comet_public_key_hex":validator.comet_public_key_hex,
            "libp2p_peer_id":peer,"listen_multiaddress":validator.listen_multiaddress,
            "abci_listen_address":validator.abci_listen_address,"api_listen_address":validator.api_listen_address}));
        possession.push(identity.prove_possession(nonce)?);
        identities.push(identity);
    }
    let mut descriptor_value = json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":plan.mode,"profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":plan.fixed_fee_atomic,"consensus_limits":plan.consensus_limits});
    if let Some(contract) = &plan.recovery_contract {
        descriptor_value["schema_version"] =
            json!(if contract == cec_ledger::RECOVERY_V2_CONTRACT {
                "cec-network-descriptor-v2"
            } else {
                "cec-network-descriptor-v1"
            });
        descriptor_value["recovery_contract"] = json!(contract);
    }
    let descriptor = cj::encode(&descriptor_value)?;
    let network = NetworkDescriptor::parse(&descriptor)?;
    network.roster().verify_possession(nonce, &possession)?;
    json_new(
        &run.join("key-possession.json"),
        &json!({"challenge_hex":hex::encode(nonce),
        "signatures_hex":possession.iter().map(hex::encode).collect::<Vec<_>>()}),
    )?;
    private_directory(&run.join("wallets"))?;
    private_directory(&run.join("keyrings"))?;
    private_directory(&run.join("wallet-configs"))?;
    private_directory(&run.join("public-history"))?;
    let mut allocations = Vec::new();
    let mut resolved_allocations = Vec::new();
    let mut receiver_set = BTreeSet::new();
    let wallet_creation_start_ns = timestamp()?;
    for wallet_plan in &plan.wallets {
        with_created_wallet(run, wallet_plan, &network, |wallet| {
            for encoded in &wallet_plan.allocations_atomic {
                let address = wallet.receiver()?;
                let receiver = decode_address(&address, &network.network_id())?;
                let raw = hex::encode(receiver.to_raw_address_bytes());
                if !receiver_set.insert(raw.clone()) {
                    return Err("LAB_DUPLICATE_RECEIVER".into());
                }
                let value = cj::decimal_amount(encoded, i64::MAX as u64)?;
                allocations.push(PaymentOutput::new(receiver, value));
                resolved_allocations
                    .push(json!({"recipient_receiver_hex":raw,"amount_atomic":encoded}));
            }
            Ok(())
        })?;
    }
    let wallet_creation_end_ns = timestamp()?;
    let genesis_funding_start_ns = timestamp()?;
    let artifacts = generate_genesis(&crypto, &network, &allocations)?;
    let ledger = Ledger::initialize(
        &crypto,
        &descriptor,
        &artifacts.metadata,
        &artifacts.bundles,
    )?;
    let genesis_funding_end_ns = timestamp()?;
    let genesis_scan_start_ns = timestamp()?;
    for wallet_plan in &plan.wallets {
        with_initialized_wallet(run, wallet_plan, &crypto, &ledger, |_| Ok(()))?;
    }
    let genesis_scan_end_ns = timestamp()?;
    let profile = ProfileArtifacts::embedded();
    private_directory(&run.join("profile"))?;
    for (name, bytes) in [
        ("crypto-profile.json", profile.profile),
        ("crypto-lock.json", profile.lock),
        ("verification-key.bin", profile.verification_key),
        ("Cargo.lock", profile.cargo_lock),
    ] {
        write_new(
            &run.join("profile").join(name),
            bytes.ok_or("LAB_PROFILE_MISSING")?,
        )?;
    }
    write_new(&run.join("network-descriptor.json"), &descriptor)?;
    write_new(&run.join("genesis-public.json"), &artifacts.metadata)?;
    write_new(&run.join("genesis-bundles.bin"), &artifacts.bundles)?;
    let wrapper = EngineAppState {
        network_descriptor: descriptor,
        crypto_profile_descriptor: profile.profile.ok_or("LAB_PROFILE_MISSING")?.to_vec(),
        genesis_metadata: artifacts.metadata,
        genesis_bundles: artifacts.bundles,
        config_hash: ledger.context().config,
    };
    let app_state = wrapper.encode()?;
    // JSON bytes become InitChain.app_state_bytes; decoded protobuf overhead is
    // checked by the native inspection contract before services can start.
    if app_state.len() > MAX_APP_STATE {
        return Err("LAB_APP_STATE_LIMIT".into());
    }
    write_new(&run.join("app-state.json"), &app_state)?;
    for (validator, identity) in request.validators.iter().zip(identities) {
        let directory = run.join("validators").join(&validator.operator_id);
        let writer = DurableWriter::create(
            WriterConfig {
                database: directory.join("cec-data"),
                identity: directory.join("identity"),
            },
            identity,
            ledger.clone(),
            profile,
        )?;
        if writer.committed_head()?.state_hash != ledger.state_hash()
            || writer.status()?.reserve_count != 0
        {
            return Err("LAB_INITIAL_DURABLE_STATE".into());
        }
    }
    // This file intentionally remains private: it links genesis receiver bytes
    // and individual amounts. Public exports contain only prescribed totals.
    let resolved = json!({"schema_version":"cec-network-input-v0","mode":plan.mode,
        "network_nonce_hex":hex::encode(nonce),"crypto_lock_path":run.join("profile/crypto-lock.json"),
        "validators":resolved_validators,"genesis_allocations":resolved_allocations,
        "fixed_fee_atomic":plan.fixed_fee_atomic,"consensus_limits":plan.consensus_limits,
        "local":{"run_directory":run,"checkpoint_interval_ms":plan.local.checkpoint_interval_ms,
        "proof_workers":plan.local.proof_workers,"verification_workers":plan.local.verification_workers,"load_profile_path":null}});
    write_new(
        &run.join("resolved-network-input.json"),
        &cj::encode(&resolved)?,
    )?;
    let public = json!({"schema":"cec-lab-generated-v0","mode":plan.mode,"network_id_hex":hex::encode(ledger.context().network),
        "config_hash_hex":hex::encode(ledger.context().config),"profile_id_hex":hex::encode(ledger.context().profile),
        "genesis_hash_hex":hex::encode(ledger.genesis_hash()),"genesis_state_hash_hex":hex::encode(ledger.state_hash()),
        "genesis_root_hex":hex::encode(ledger.root()),"issued_atomic":ledger.issued().to_string(),
        "validators":resolved["validators"],"wallet_names":plan.wallets.iter().map(|w|&w.name).collect::<Vec<_>>(),
        "chain_id":ledger.chain_id(),"tree_size":ledger.tree_size(),
        "capacity":{
            "initializer_proof_threads_requested":plan.local.initializer_proof_threads,
            "initializer_proof_threads_actual":initializer_threads,
            "certificate_max_bytes":Certificate::max_size(ledger.descriptor().roster())?,
            "payment_bytes":cec_crypto::PAYMENT_BYTES,
            "genesis_bundle_bytes":cec_crypto::GENESIS_BYTES,
            "app_state_bytes":app_state.len(),
            "genesis_allocation_count":allocations.len(),
            "wallet_count":plan.wallets.len(),
            "max_wallets":MAX_WALLETS,"max_allocations":MAX_ALLOCATIONS}});
    json_new(&run.join("generated-public.json"), &public)?;
    if let Some(path) = timings_path {
        json_new(
            &path,
            &json!({
                "schema":"cec-lab-generation-timings-v1",
                "clock":"CLOCK_MONOTONIC",
                "initializer_proof_threads_requested":plan.local.initializer_proof_threads,
                "initializer_proof_threads_actual":initializer_threads,
                "wallet_count":plan.wallets.len(),
                "allocation_count":allocations.len(),
                "wallet_creation":timing_phase(wallet_creation_start_ns, wallet_creation_end_ns)?,
                "genesis_funding":timing_phase(genesis_funding_start_ns, genesis_funding_end_ns)?,
                "genesis_scan":timing_phase(genesis_scan_start_ns, genesis_scan_end_ns)?
            }),
        )?;
    }
    Ok(public)
}

/// Public-only validation; it neither opens a validator DB nor reconstructs
/// private signing history. The orchestrator separately pins the manifest.
pub fn load_genesis(run: &Path) -> Result<ApplicationGenesis> {
    check_run(run)?;
    let manifest: Value = read_json(&run.join("manifest.json"))?;
    let generated: Value = read_json(&run.join("generated-public.json"))?;
    let profile = ProfileFiles::load(&run.join("profile"))?;
    Ok(ApplicationGenesis::load(
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        id(manifest["engine_genesis_sha256"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?,
        id(generated["config_hash_hex"]
            .as_str()
            .ok_or("LAB_MANIFEST")?)?,
        profile.artifacts(),
    )?)
}
pub fn validate_run(run: &Path) -> Result<Value> {
    let genesis = load_genesis(run)?;
    let generated: Value = read_json(&run.join("generated-public.json"))?;
    let mut node_count = 0;
    for validator in generated["validators"].as_array().ok_or("LAB_MANIFEST")? {
        let name = validator["operator_id"].as_str().ok_or("LAB_MANIFEST")?;
        if !identifier(name) {
            return Err("LAB_MANIFEST".into());
        }
        let config =
            cec_node::runtime::read_config(&run.join("validators").join(name).join("node.json"))?;
        if config.config_hash_hex != hex::encode(genesis.ledger().context().config)
            || config.engine_genesis_sha256_hex != hex::encode(genesis.engine_sha256())
        {
            return Err("LAB_NODE_CONFIGURATION".into());
        }
        node_count += 1;
    }
    Ok(
        json!({"status":"VALIDATED","validators":node_count,"config_hash_hex":hex::encode(genesis.ledger().context().config),
        "genesis_state_hash_hex":hex::encode(genesis.ledger().state_hash())}),
    )
}
pub fn replay(run: &Path, blocks: &Path, height: u64) -> Result<Value> {
    let genesis = load_genesis(run)?;
    let history = VerifiedReplay::replay(
        &genesis,
        &run.join("bin/cec-engine-observer"),
        &run.join("engine-genesis.json"),
        blocks,
        height,
    )?;
    let ledger = history.ledger();
    Ok(
        json!({"status":"VERIFIED_SIGNED_FULL_REPLAY","height":ledger.height(),"state_hash_hex":hex::encode(ledger.state_hash()),
        "root_hex":hex::encode(ledger.root()),"tree_size":ledger.tree_size(),"spent_count":ledger.spends().len(),
        "issued_atomic":ledger.issued().to_string(),"burned_atomic":ledger.burned().to_string(),
        "native_tip_hex":hex::encode(history.native_tip()),"verified_blocks":history.blocks().len(),
        "engine_genesis_sha256":hex::encode(history.engine_genesis_sha256())}),
    )
}
pub fn sha256(path: &Path) -> Result<String> {
    Ok(hex::encode(Sha256::digest(fs::read(path)?)))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn benchmark_plan() -> Plan {
        let mut plan: Plan =
            serde_json::from_str(include_str!("../examples/local-plan.json")).expect("sample plan");
        plan.wallets = (1..=100)
            .map(|index| WalletPlan {
                name: format!("S{index:03}"),
                allocations_atomic: vec!["100".into()],
            })
            .chain((1..=100).map(|index| WalletPlan {
                name: format!("R{index:03}"),
                allocations_atomic: vec![],
            }))
            .collect();
        plan
    }

    #[test]
    fn recovery_plan_requires_the_exact_contract_and_cec_mode_before_initialization() {
        let mut plan = benchmark_plan();
        plan.validate().unwrap();
        assert!(
            serde_json::to_value(&plan)
                .unwrap()
                .get("recovery_contract")
                .is_none()
        );
        plan.recovery_contract = Some(cec_ledger::RECOVERY_CONTRACT.into());
        plan.validate().unwrap();
        plan.recovery_contract = Some(cec_ledger::RECOVERY_V2_CONTRACT.into());
        plan.consensus_limits.max_frame_bytes = 1_048_576;
        plan.validate().unwrap();
        plan.mode = "bft-control".into();
        assert!(plan.validate().is_err());
        plan.mode = "cec".into();
        plan.recovery_contract = Some("unrecognized-contract".into());
        assert!(plan.validate().is_err());
    }

    #[test]
    fn plan_accepts_1000_independent_wallet_requests_and_rejects_2049_wallets() {
        let mut plan = benchmark_plan();
        assert_eq!(plan.wallets.len(), 200);
        assert_eq!(
            plan.wallets
                .iter()
                .filter(|wallet| wallet.allocations_atomic.is_empty())
                .count(),
            100
        );
        assert!(plan.validate().is_ok());
        let encoded = serde_json::to_vec(&plan).expect("plan encoding");
        assert!(encoded.len() as u64 <= MAX_INPUT);
        let decoded: Plan = serde_json::from_slice(&encoded).expect("plan round trip");
        assert!(decoded.validate().is_ok());
        plan.wallets = (0..MAX_WALLETS)
            .map(|index| WalletPlan {
                name: format!("W{index:04}"),
                allocations_atomic: vec![],
            })
            .collect();
        for wallet in plan.wallets.iter_mut().take(1000) {
            wallet.allocations_atomic.push("100".into());
        }
        assert!(plan.validate().is_ok());
        plan.wallets.push(WalletPlan {
            name: "one-over".into(),
            allocations_atomic: vec![],
        });
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_PLAN_OR_RESOURCE_LIMIT"
        );
    }

    #[test]
    fn plan_200_wallets_preserves_unique_safe_names() {
        let mut plan = benchmark_plan();
        plan.wallets[199].name = plan.wallets[0].name.clone();
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_WALLET_IDENTITY"
        );
        plan.wallets[199].name = "../R100".into();
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_WALLET_IDENTITY"
        );
    }

    #[test]
    fn plan_preserves_2048_allocation_bound_and_amount_validation() {
        let mut plan = benchmark_plan();
        plan.wallets[0].allocations_atomic = vec!["100".into(); MAX_ALLOCATIONS - 99];
        assert!(plan.validate().is_ok());
        plan.wallets[0].allocations_atomic.push("100".into());
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_ALLOCATION_LIMIT"
        );
        plan.wallets[0].allocations_atomic.pop();
        plan.wallets[0].allocations_atomic[0] = "1.5".into();
        assert!(plan.validate().is_err());
    }

    #[test]
    fn plan_200_wallets_preserves_aggregate_worker_and_queue_limits() {
        let mut plan = benchmark_plan();
        plan.validator_count = 15;
        plan.local.proof_workers = 2;
        plan.local.aggregate_worker_budget = 62;
        assert!(plan.validate().is_ok()); // 15 * (1 + 1 + 1 + 1) + 2 = 62.
        plan.local.proof_workers = 3;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_PLAN_OR_RESOURCE_LIMIT"
        );
        plan.local.proof_workers = 2;
        plan.local.max_per_peer = plan.local.max_pending + 1;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_PLAN_OR_RESOURCE_LIMIT"
        );
    }

    #[test]
    fn initializer_pool_readback_must_match_before_fresh_keys() {
        for threads in [1, 2, 4, 8] {
            assert!(require_initializer_pool_threads(threads, threads).is_ok());
        }
        for (requested, actual) in [(8, 2), (2, 8), (0, 0), (9, 9)] {
            assert_eq!(
                require_initializer_pool_threads(requested, actual)
                    .unwrap_err()
                    .to_string(),
                "LAB_INITIALIZER_PROOF_POOL_MISMATCH"
            );
        }
    }

    #[test]
    fn initializer_proof_threads_are_bounded_separately_from_runtime() {
        let value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        let mut legacy = value.clone();
        legacy["local"]
            .as_object_mut()
            .unwrap()
            .remove("initializer_proof_threads");
        let plan: Plan = serde_json::from_value(legacy).unwrap();
        assert_eq!(plan.local.initializer_proof_threads, 8);
        assert_eq!(plan.local.proof_workers, 2);
        for threads in [1, 2, 4, 8] {
            let mut plan = plan.clone();
            plan.local.initializer_proof_threads = threads;
            assert!(plan.validate().is_ok());
        }
        for threads in [0, 9, usize::MAX] {
            let mut plan = plan.clone();
            plan.local.initializer_proof_threads = threads;
            assert!(plan.validate().is_err());
        }
        for threads in [json!(true), json!(-1), json!(1.5), json!("8")] {
            let mut malformed = value.clone();
            malformed["local"]["initializer_proof_threads"] = threads;
            assert!(serde_json::from_value::<Plan>(malformed).is_err());
        }
        let mut bounded = plan;
        bounded.validator_count = 1;
        bounded.local.aggregate_worker_budget = 7;
        assert!(bounded.validate().is_err());
        bounded.local.aggregate_worker_budget = 8;
        assert!(bounded.validate().is_ok());
    }

    #[test]
    fn nsr_exact_capacity_and_operational_boundaries() {
        let mut plan = benchmark_plan();
        plan.validator_count = 9;
        plan.local.max_pending = 1024;
        plan.local.max_per_peer = 1024;
        assert!(plan.validate().is_ok());
        plan.local.max_pending = 1025;
        assert!(plan.validate().is_err());
        plan.local.max_pending = 1024;
        plan.consensus_limits.max_checkpoint_bytes += 1;
        assert!(plan.validate().is_err());
        plan.consensus_limits.max_checkpoint_bytes -= 1;
        plan.consensus_limits.max_checkpoint_transactions += 1;
        assert!(plan.validate().is_err());
        plan.consensus_limits.max_checkpoint_transactions -= 1;
        plan.local.native_block_max_bytes = 262_144;
        assert_eq!(
            plan.validate().unwrap_err().to_string(),
            "LAB_NATIVE_CAPACITY"
        );
        plan.local.native_block_max_bytes = DEFAULT_NATIVE_BLOCK_MAX_BYTES + 1;
        assert!(plan.validate().is_err());
        plan.local.native_block_max_bytes = DEFAULT_NATIVE_BLOCK_MAX_BYTES;
        plan.local.node_proof_threads = usize::MAX;
        assert!(plan.validate().is_err());
    }

    #[test]
    fn nsr_legacy_explicit_small_profile_remains_bounded() {
        let mut value: Value =
            serde_json::from_str(include_str!("../examples/local-plan.json")).unwrap();
        value["consensus_limits"]["max_checkpoint_bytes"] = json!(65_536);
        value["consensus_limits"]["max_checkpoint_transactions"] = json!(16);
        value["local"]
            .as_object_mut()
            .unwrap()
            .remove("native_block_max_bytes");
        value["local"]
            .as_object_mut()
            .unwrap()
            .remove("aggregate_worker_budget");
        let mut plan: Plan = serde_json::from_value(value).unwrap();
        assert_eq!(
            plan.local.native_block_max_bytes,
            DEFAULT_NATIVE_BLOCK_MAX_BYTES
        );
        plan.local.native_block_max_bytes = 262_144;
        assert!(plan.validate().is_ok());
    }

    #[test]
    fn benchmark_timing_phase_preserves_exact_ns_and_rejects_rewind() {
        assert_eq!(
            timing_phase(10, 21).unwrap(),
            json!({"start_ns":10,"end_ns":21,"elapsed_ns":11})
        );
        assert_eq!(
            timing_phase(21, 10).unwrap_err().to_string(),
            "LAB_MONOTONIC_CLOCK"
        );
    }

    #[test]
    fn benchmark_timing_destination_is_private_and_never_overwritten() {
        let directory = std::env::temp_dir().join(format!(
            "cec-lab-timing-test-{}-{}",
            std::process::id(),
            OsRng.next_u64()
        ));
        fs::DirBuilder::new()
            .mode(0o700)
            .create(&directory)
            .unwrap();
        let directory = directory.canonicalize().unwrap();
        let path = benchmark_timings_path(&directory).unwrap();
        write_new(&path, b"{}").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
        assert_eq!(
            benchmark_timings_path(&directory).unwrap_err().to_string(),
            "LAB_TIMINGS_ALREADY_EXISTS"
        );
        assert!(write_new(&path, b"replacement").is_err());
        assert_eq!(fs::read(&path).unwrap(), b"{}");
        fs::remove_file(&path).unwrap();
        fs::set_permissions(&directory, fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(
            benchmark_timings_path(&directory).unwrap_err().to_string(),
            "LAB_PRIVATE_TIMINGS_DIRECTORY"
        );
        fs::remove_dir(&directory).unwrap();
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn benchmark_clock_reads_monotonic_nanoseconds() {
        let first = monotonic_ns().unwrap();
        let second = monotonic_ns().unwrap();
        assert!(second >= first);
        assert!(first > 0);
    }
}

#[cfg(all(test, target_os = "linux", target_pointer_width = "64"))]
#[path = "nsr_wallet_lifecycle_tests.rs"]
mod nsr_wallet_lifecycle_tests;
