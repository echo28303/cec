//! Genuine local experiment construction. Plan/resource limits are operational
//! choices; the exact CEC descriptor and genesis remain ledger-validated bytes.
use cec_abci::{
    cli::ProfileFiles,
    genesis::{ApplicationGenesis, EngineAppState},
    observer::VerifiedReplay,
};
use cec_core::{Id, cj};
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
const MAX_INPUT: u64 = 1024 * 1024;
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
    pub verification_workers: usize,
    pub node_proof_threads: usize,
    pub collector_workers: usize,
    pub max_pending: usize,
    pub max_per_peer: usize,
    pub request_timeout_ms: u64,
    pub engine_workers: usize,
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
            || self.wallets.len() > 64
            || !(1..=1_048_576).contains(&limits.max_transaction_bytes)
            || !(1..=1_048_576).contains(&limits.max_frame_bytes)
            || !(1..=16_777_216).contains(&limits.max_checkpoint_bytes)
            || !(1..=1024).contains(&limits.max_checkpoint_transactions)
            || !(100..=60_000).contains(&local.checkpoint_interval_ms)
            || !(1..=4).contains(&local.proof_workers)
            || !(1..=4).contains(&local.verification_workers)
            || !(1..=4).contains(&local.node_proof_threads)
            || !(1..=4).contains(&local.collector_workers)
            || !(1..=128).contains(&local.max_pending)
            || local.max_per_peer == 0
            || local.max_per_peer > local.max_pending
            || !(100..=120_000).contains(&local.request_timeout_ms)
            || !(1..=4).contains(&local.engine_workers)
            || self.validator_count * (local.node_proof_threads + local.engine_workers)
                + local.proof_workers
                > 32
        {
            return Err("LAB_PLAN_OR_RESOURCE_LIMIT".into());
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
        if outputs > 256 {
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
    // Direct internal generation is also an active-reference entry point.
    // Both artifact qualification and native known answers precede fresh keys.
    profile_identity()?;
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
    let descriptor = cj::encode(
        &json!({"schema_version":"cec-network-descriptor-v0","protocol_version":0,"epoch":0,
        "network_nonce_hex":hex::encode(nonce),"mode":plan.mode,"profile_id_hex":hex::encode(cec_crypto::reference_profile_id()),
        "roster":members,"fixed_fee_atomic":plan.fixed_fee_atomic,"consensus_limits":plan.consensus_limits}),
    )?;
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
    let mut wallets = Vec::new();
    let mut allocations = Vec::new();
    let mut resolved_allocations = Vec::new();
    let mut receiver_set = BTreeSet::new();
    for wallet_plan in &plan.wallets {
        let mut wallet = Wallet::create(
            &run.join("wallets").join(&wallet_plan.name),
            &run.join("keyrings").join(&wallet_plan.name),
            network.network_id(),
            network.profile_id(),
        )?;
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
        wallets.push(wallet);
    }
    let artifacts = generate_genesis(&crypto, &network, &allocations)?;
    let ledger = Ledger::initialize(
        &crypto,
        &descriptor,
        &artifacts.metadata,
        &artifacts.bundles,
    )?;
    for wallet in &mut wallets {
        wallet.initialize_genesis(&crypto, &ledger, ledger.genesis_hash())?;
    }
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
    write_new(&run.join("app-state.json"), &wrapper.encode()?)?;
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
        "chain_id":ledger.chain_id(),"tree_size":ledger.tree_size()});
    json_new(&run.join("generated-public.json"), &public)?;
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
