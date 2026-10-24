//! Independent local actor using the production wallet, durable engine and real adapters.
//! Private requests arrive through owner-only files; stdout carries no secrets.
mod accounting;
#[cfg(feature = "local-fault-tests")]
mod capability_probe;
#[cfg(feature = "local-fault-tests")]
mod halted;
mod operator;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_actor;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_evm;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_joint;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_lifecycle;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_native;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_preflight;
#[cfg(all(test, feature = "local-fault-tests"))]
mod public_composed_recovery;
mod public_recovery;
#[cfg(test)]
mod public_workload;
mod recovery_bundle;
mod rooted;
use bitcoin::{PublicKey, ScriptBuf, hashes::Hash as _, secp256k1::SecretKey};
use cec_crypto::{NativeCrypto, swap::SwapBranch};
use cec_swap_core::{
    Hash, Secret,
    adapter::*,
    engine::{BranchArtifacts, LocalPolicy, SwapEngine},
    quote::{SignedOffer, verify_imported},
    store::EncryptedJournal,
    terms::*,
};
use cec_wallet::{
    runtime_daemon::RuntimeEnvironment,
    runtime_ipc::{self, TypedRuntimeCommand},
    swap_actor_client::actor_command_id,
    swap_consumer::SwapConsumer,
};
use ed25519_dalek::SigningKey;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{
    fs,
    io::Read,
    os::unix::fs::PermissionsExt,
    path::{Path, PathBuf},
};
type Result<T> = std::result::Result<T, Box<dyn std::error::Error>>;
fn check(b: bool, code: &'static str) -> Result<()> {
    if b { Ok(()) } else { Err(code.into()) }
}
fn checked_own_identity(signing: &Secret, public_identity: Hash) -> Result<Hash> {
    let own = SigningKey::from_bytes(signing.as_bytes())
        .verifying_key()
        .to_bytes();
    check(own == public_identity, "SWAP_LAB_OWN_IDENTITY_MISMATCH")?;
    Ok(own)
}
fn read<T: serde::de::DeserializeOwned>(p: &Path) -> Result<T> {
    let m = fs::symlink_metadata(p)?;
    check(
        m.is_file() && m.permissions().mode() & 0o077 == 0 && m.len() <= 1024 * 1024,
        "SWAP_LAB_PRIVATE_INPUT",
    )?;
    Ok(serde_json::from_slice(&fs::read(p)?)?)
}
fn write(p: &Path, v: &impl Serialize) -> Result<()> {
    cec_lab::write_new(p, &serde_json::to_vec(v)?)
}
fn random() -> Result<Hash> {
    Ok(*Secret::generate()?.as_bytes())
}
fn digest(b: &[u8]) -> Hash {
    Sha256::digest(b).into()
}
#[derive(Clone, Copy, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
enum PublicExecutionProfile {
    Sepolia,
    Mainnet,
}
#[derive(Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct ActorConfig {
    run: PathBuf,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    wallet_configuration: Option<PathBuf>,
    directory: PathBuf,
    role: Role,
    pair: String,
    bitcoin_cli: Option<PathBuf>,
    bitcoin_datadir: Option<PathBuf>,
    bitcoin_port: Option<u16>,
    base_endpoint: Option<std::net::SocketAddr>,
    base_identity: Option<cec_swap_base::Identity>,
    base_address: Option<[u8; 20]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eth_endpoint: Option<std::net::SocketAddr>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eth_identity: Option<cec_swap_eth::Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eth_address: Option<[u8; 20]>,
    confirmations: u32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    public_profile: Option<PublicExecutionProfile>,
    engine_directory: Option<PathBuf>,
    engine_keyring: Option<PathBuf>,
    #[serde(default)]
    actor_socket: Option<PathBuf>,
}
impl ActorConfig {
    fn name(&self) -> &'static str {
        match self.role {
            Role::CecContributor => "A",
            Role::ExternalContributor => "B",
        }
    }
    fn wallet_config(&self) -> PathBuf {
        self.wallet_configuration
            .clone()
            .unwrap_or_else(|| self.run.join(format!("swap-wallet-{}.json", self.name())))
    }
    fn core(&self) -> Result<cec_swap_btc::rpc::CoreRpc> {
        Ok(cec_swap_btc::rpc::CoreRpc {
            bitcoin_cli: self.bitcoin_cli.clone().ok_or("SWAP_LAB_BTC_CONFIG")?,
            datadir: self.bitcoin_datadir.clone().ok_or("SWAP_LAB_BTC_CONFIG")?,
            port: self.bitcoin_port.ok_or("SWAP_LAB_BTC_CONFIG")?,
        })
    }
    fn evm_endpoint(&self) -> Result<std::net::SocketAddr> {
        (if self.pair == "eth" {
            self.eth_endpoint
        } else {
            self.base_endpoint
        })
        .ok_or_else(|| "SWAP_LAB_EVM_CONFIG".into())
    }
    fn evm_address(&self) -> Result<[u8; 20]> {
        (if self.pair == "eth" {
            self.eth_address
        } else {
            self.base_address
        })
        .ok_or_else(|| "SWAP_LAB_EVM_SIGNER".into())
    }
    fn signer(&self) -> SignerRef {
        if self.pair == "btc" {
            SignerRef {
                provider: "local-software".into(),
                key_reference: self.name().into(),
                scheme: SignerScheme::BitcoinP2wshV1,
            }
        } else {
            SignerRef {
                provider: if self.pair == "eth" && self.public_profile.is_some() {
                    "public-eth-software-candidate"
                } else if self.pair == "eth" {
                    "local-eth-software"
                } else {
                    "local-anvil-unlocked"
                }
                .into(),
                key_reference: format!("0x{}", hex::encode(self.evm_address().unwrap_or([0; 20]))),
                scheme: SignerScheme::EvmTransaction,
            }
        }
    }
    fn native_signer(&self) -> SignerRef {
        SignerRef {
            provider: "cec-native-local".into(),
            key_reference: self.name().into(),
            scheme: SignerScheme::CecNative,
        }
    }
    fn actor_socket(&self) -> Result<&Path> {
        self.actor_socket
            .as_deref()
            .ok_or_else(|| "SWAP_LAB_ACTOR_SOCKET".into())
    }
    /// Read the actor's selected authenticated prefix without opening a second
    /// native wallet writer. Unsigned target hints never select the replay tip.
    fn native_history(&self) -> Result<cec_abci::observer::VerifiedReplay> {
        let socket = self.actor_socket()?;
        let response = runtime_ipc::call(socket, TypedRuntimeCommand::Status)?;
        check(
            response.error_code.is_none(),
            "SWAP_LAB_ACTOR_STATUS_REFUSED",
        )?;
        let status = response.payload.ok_or("SWAP_LAB_ACTOR_STATUS_REQUIRED")?;
        check(
            status.valid()
                && !status.seed_only_guard
                && !status.contradiction_guard
                && status.verified_height > 0
                && status.private_scan_height == status.verified_height,
            "SWAP_LAB_ACTOR_PREFIX_REQUIRED",
        )?;
        let configuration = self.wallet_config();
        let environment = RuntimeEnvironment::load(&configuration)?;
        let config: Value = read(&configuration)?;
        let path = |name: &str| -> Result<PathBuf> {
            Ok(PathBuf::from(
                config[name].as_str().ok_or("SWAP_LAB_WALLET_CONFIG")?,
            ))
        };
        Ok(cec_abci::observer::VerifiedReplay::replay(
            environment.validated_genesis(),
            &path("native_observer")?,
            &path("engine_genesis_file")?,
            &path("history_cache")?,
            status.verified_height,
        )?)
    }
    fn receive(&self) -> Result<String> {
        let socket = self.actor_socket()?;
        let command_id = actor_command_id(digest(self.directory.as_os_str().as_encoded_bytes()));
        let mut response = runtime_ipc::call(
            socket,
            TypedRuntimeCommand::Receive {
                command_id: command_id.clone(),
            },
        )?;
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(300);
        loop {
            check(
                response.error_code.is_none(),
                "SWAP_LAB_ACTOR_RECEIVE_REFUSED",
            )?;
            if let Some(address) = response.receive_address {
                return Ok(address);
            }
            check(
                std::time::Instant::now() < deadline,
                "SWAP_LAB_ACTOR_RECEIVE_TIMEOUT",
            )?;
            std::thread::sleep(std::time::Duration::from_millis(100));
            response = runtime_ipc::call(
                socket,
                TypedRuntimeCommand::CommandStatus {
                    command_id: command_id.clone(),
                },
            )?;
        }
    }
}
#[derive(Clone, Serialize, Deserialize)]
struct ActorState {
    signing: Secret,
    bitcoin: Secret,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eth_signing: Option<Secret>,
    secret: Option<Secret>,
    salt: Option<Secret>,
    quote: Option<SignedAgreement>,
    nonce: Hash,
}
fn state(c: &ActorConfig) -> Result<(EncryptedJournal, ActorState)> {
    let (j, b) =
        EncryptedJournal::open(&c.directory.join("private"), &c.directory.join("keyring"))?;
    Ok((j, serde_json::from_slice(&b)?))
}
fn commit(j: &mut EncryptedJournal, s: &ActorState) -> Result<()> {
    j.append(j.sequence(), &serde_json::to_vec(s)?)?;
    Ok(())
}
#[derive(Clone, Serialize, Deserialize)]
struct PublicActor {
    role: Role,
    identity: Hash,
    receiver: Vec<u8>,
    bitcoin_key: Vec<u8>,
    base_address: Option<[u8; 20]>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    eth_address: Option<[u8; 20]>,
}
/// Generate the original LAB actor material once, before any negotiation. The
/// same initialization is used by the maintained command and local composed
/// qualification; neither route reconstructs a signer from later swap state.
fn generate_actor_state(role: Role, pair: &str) -> Result<ActorState> {
    Ok(ActorState {
        signing: Secret::generate()?,
        bitcoin: Secret::generate()?,
        eth_signing: if pair == "eth" {
            Some(Secret::generate()?)
        } else {
            None
        },
        secret: if role == Role::CecContributor {
            Some(Secret::generate()?)
        } else {
            None
        },
        salt: if role == Role::CecContributor {
            Some(Secret::generate()?)
        } else {
            None
        },
        quote: None,
        nonce: random()?,
    })
}
fn initialize_actor_material(c: &ActorConfig, s: &ActorState, raw: Vec<u8>) -> Result<PublicActor> {
    check(!c.directory.exists(), "SWAP_LAB_ACTOR_ALREADY_EXISTS")?;
    fs::create_dir(&c.directory)?;
    fs::set_permissions(&c.directory, fs::Permissions::from_mode(0o700))?;
    let public = PublicActor {
        role: c.role,
        identity: SigningKey::from_bytes(s.signing.as_bytes())
            .verifying_key()
            .to_bytes(),
        receiver: raw,
        bitcoin_key: pubkey(s)?.to_bytes(),
        base_address: c.base_address,
        eth_address: s
            .eth_signing
            .as_ref()
            .map(|key| cec_swap_base::transaction::address_for_key(key.as_bytes()))
            .transpose()?,
    };
    EncryptedJournal::create(
        &c.directory.join("private"),
        &c.directory.join("keyring"),
        &serde_json::to_vec(s)?,
    )?;
    write(&c.directory.join("public.json"), &public)?;
    Ok(public)
}
fn pubkey(s: &ActorState) -> Result<PublicKey> {
    Ok(
        cec_swap_btc::SoftwareSigner::new(SecretKey::from_slice(s.bitcoin.as_bytes())?)
            .public_key(),
    )
}
#[derive(Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Invitation {
    quote: SignedAgreement,
    salt: Secret,
}
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OfferInput {
    peer: PathBuf,
    output: PathBuf,
    external_delay: u64,
    cec_delay: u64,
    financial_terms: Option<operator::FinancialTerms>,
}
fn local_deadlines(btc: bool, external_expiry: u64, cec_expiry: u64) -> Result<DeadlinePolicy> {
    let uncertainty = 2u64;
    let external_lag = if btc { 180 } else { 60 };
    let threshold = external_expiry
        .checked_add(u64::from(btc))
        .ok_or("SWAP_LAB_TIME")?;
    let earliest = threshold
        .checked_sub(2 * uncertainty)
        .ok_or("SWAP_LAB_TIME")?;
    let policy = DeadlinePolicy {
        cec_refund_earliest: cec_expiry
            .checked_sub(2 * uncertainty)
            .ok_or("SWAP_LAB_TIME")?,
        external_refund_earliest: earliest,
        external_refund_latest: threshold.checked_add(external_lag).ok_or("SWAP_LAB_TIME")?,
        external_resolution_budget: 120,
        secret_observation_budget: 30,
        cec_claim_budget: 120,
        cec_recovery_budget: 60,
        external_claim_budget: 120,
        safety_margin: 60,
        max_observation_age: 120,
        cec_clock_lag_max: 90,
        external_clock_lag_max: external_lag,
        clock_uncertainty: uncertainty,
        latest_new_exposure: earliest.checked_sub(120 + 60 + 1).ok_or("SWAP_LAB_TIME")?,
    };
    policy.validate()?;
    Ok(policy)
}
fn signers(c: &ActorConfig) -> Vec<SignerRef> {
    vec![c.native_signer(), c.signer()]
}
struct LocalSigner {
    c: ActorConfig,
    btc_settlement: Option<(Action, u128)>,
}
impl LocalSigner {
    fn new(c: &ActorConfig) -> Self {
        Self {
            c: c.clone(),
            btc_settlement: None,
        }
    }
    fn for_action(c: &ActorConfig, a: &Agreement, action: Action) -> cec_swap_core::Result<Self> {
        a.validate()?;
        if !matches!(
            (c.role, action),
            (
                Role::CecContributor,
                Action::FundCec
                    | Action::RefundCec
                    | Action::ClaimExternal
                    | Action::WithdrawExternal { .. }
            ) | (
                Role::ExternalContributor,
                Action::FundExternal
                    | Action::RefundExternal
                    | Action::ClaimCec
                    | Action::WithdrawExternal { .. }
            )
        ) {
            return Err(cec_swap_core::Error::Signer);
        }
        let mut provider = Self::new(c);
        if c.pair == "btc" {
            if c.role == Role::CecContributor {
                provider.btc_settlement = Some((
                    Action::ClaimExternal,
                    a.external_gross
                        .checked_sub(a.external_min_receive)
                        .ok_or(cec_swap_core::Error::Fee)?,
                ));
            } else if action == Action::RefundExternal {
                provider.btc_settlement = Some((
                    action,
                    a.external_gross
                        .checked_sub(330)
                        .ok_or(cec_swap_core::Error::Fee)?,
                ));
            }
        }
        Ok(provider)
    }
    fn external_fee_source(&self) -> &'static str {
        if self.c.pair != "btc" {
            "LIVE_ACCOUNT_ETH_BALANCE"
        } else if matches!(self.btc_settlement, Some((Action::ClaimExternal, _))) {
            "SIGNED_HTLC_GROSS_MINUS_MINIMUM_RECEIVE"
        } else if matches!(self.btc_settlement, Some((Action::RefundExternal, _))) {
            "SIGNED_HTLC_GROSS_MINUS_REFUND_DUST_330"
        } else {
            "LIVE_CORE_CONFIRMED_FUNDING_WALLET_BALANCE"
        }
    }
}
fn public_capabilities(c: &SignerCapabilities) -> Value {
    json!({"reference":c.reference,"actions":c.actions,
        "max_fee":c.max_fee.to_string(),
        "available_fee_reserve":c.available_fee_reserve.to_string()})
}
impl SignerProvider for LocalSigner {
    fn capabilities(&mut self, r: &SignerRef) -> cec_swap_core::Result<SignerCapabilities> {
        let mut actions = if r == &self.c.native_signer() {
            match self.c.role {
                Role::CecContributor => vec![Action::FundCec, Action::RefundCec],
                Role::ExternalContributor => vec![Action::ClaimCec],
            }
        } else if r == &self.c.signer() {
            match self.c.role {
                Role::CecContributor => vec![Action::ClaimExternal],
                Role::ExternalContributor => vec![Action::FundExternal, Action::RefundExternal],
            }
        } else {
            return Err(cec_swap_core::Error::Signer);
        };
        if self.c.pair == "eth" && r == &self.c.signer() {
            actions.push(Action::WithdrawExternal {
                destination: self.c.eth_address.ok_or(cec_swap_core::Error::Signer)?,
            });
        }
        let (max_fee, reserve) = if r.scheme == SignerScheme::CecNative {
            (1, 1)
        } else if self.c.pair == "btc" {
            let reserve = if let Some((_, reserve)) = self.btc_settlement {
                reserve
            } else {
                let v = self
                    .c
                    .core()
                    .map_err(|_| cec_swap_core::Error::Signer)?
                    .call("getbalances", &[], Some("funder"))
                    .map_err(|_| cec_swap_core::Error::Fee)?;
                bitcoin::Amount::from_str_in(
                    &v["mine"]["trusted"].to_string(),
                    bitcoin::Denomination::Bitcoin,
                )
                .map_err(|_| cec_swap_core::Error::Fee)?
                .to_sat() as u128
            };
            (1000, reserve)
        } else {
            let rpc = cec_swap_base::local_rpc::LocalRpc::new(
                self.c
                    .evm_endpoint()
                    .map_err(|_| cec_swap_core::Error::Signer)?,
            )
            .map_err(|_| cec_swap_core::Error::Signer)?;
            let v = rpc
                .call(
                    "eth_getBalance",
                    json!([
                        format!(
                            "0x{}",
                            hex::encode(
                                self.c
                                    .evm_address()
                                    .map_err(|_| cec_swap_core::Error::Signer)?
                            )
                        ),
                        "latest"
                    ]),
                )
                .map_err(|_| cec_swap_core::Error::Fee)?;
            let balance = u128::from_str_radix(
                v.as_str()
                    .ok_or(cec_swap_core::Error::Fee)?
                    .strip_prefix("0x")
                    .ok_or(cec_swap_core::Error::Fee)?,
                16,
            )
            .map_err(|_| cec_swap_core::Error::Fee)?;
            (5_000_000_000_000_000, balance)
        };
        Ok(SignerCapabilities {
            reference: r.clone(),
            actions,
            max_fee,
            available_fee_reserve: reserve,
        })
    }
}
fn policy(a: &Agreement) -> LocalPolicy {
    LocalPolicy {
        cec_genesis: a.cec_genesis,
        cec_network: a.cec_network,
        cec_configuration: a.cec_configuration,
        native_profile: a.native_profile,
        external: a.external.clone(),
    }
}
fn escrow(a: &Agreement, peers: &[PublicActor; 2]) -> Result<cec_swap_btc::Escrow> {
    Ok(cec_swap_btc::Escrow {
        hash: a.hashlock,
        claim_key: PublicKey::from_slice(&peers[0].bitcoin_key)?,
        refund_key: PublicKey::from_slice(&peers[1].bitcoin_key)?,
        expiry: a.external_expiry.try_into()?,
    })
}
#[derive(Deserialize)]
struct Operation {
    action: String,
    request: Option<PathBuf>,
    output: Option<PathBuf>,
    intent: Option<Hash>,
    transaction: Option<String>,
    fault: Option<String>,
}
/// Scoped process crash injection around the real durable engine/adapter boundary.
/// No mocked observation/effect and no mutation of accepted state.
struct CrashAdapter<A> {
    inner: A,
    point: Option<String>,
}
impl<A: ChainAdapter> CrashAdapter<A> {
    fn crash(&self, point: &str) {
        if self.point.as_deref() == Some(point) {
            std::process::exit(98);
        }
    }
    fn marker(point: &'static str, action: Action) -> cec_swap_core::Result<()> {
        #[cfg(feature = "local-fault-tests")]
        cec_swap_core::local_fault::checkpoint(point, Some(action))?;
        #[cfg(not(feature = "local-fault-tests"))]
        let _ = (point, action);
        Ok(())
    }
    fn prepared_summary(&self, e: &PreparedEffect) -> cec_swap_core::Result<()> {
        #[cfg(feature = "local-fault-tests")]
        if e.action == Action::ClaimExternal
            && matches!(
                self.inner.external_network(),
                ExternalNetwork::BaseUsdc { .. } | ExternalNetwork::EthereumEth { .. }
            )
            && std::env::var("CEC_SWAP_LOCAL_FAULT_POINT").as_deref() == Ok("adapter-prepare-after")
        {
            let path = PathBuf::from(
                std::env::var_os("CEC_SWAP_LOCAL_FAULT_MARKER").ok_or(cec_swap_core::Error::Io)?,
            )
            .with_extension("effect-summary.json");
            // The real Base adapter returns only after eth_signTransaction,
            // cryptographic signer/nonce/calldata verification and durable
            // signed-effect publication. Retain only the resulting digest.
            if !path.is_absolute()
                || e.payload.first() != Some(&2)
                || digest(&e.payload) != e.payload_digest
            {
                return Err(cec_swap_core::Error::Terms);
            }
            let data = serde_json::to_vec(&json!({"schema":1,
                "stage":if matches!(self.inner.external_network(),ExternalNetwork::EthereumEth{..}) {"ETH_SECRET_SIGNED_VERIFIED_DURABLE_PREPARATION_RETURNED"} else {"BASE_SECRET_RPC_SIGNED_VERIFIED_DURABLE_PREPARATION_RETURNED"},
                "action":"ClaimExternal","agreement_digest_hex":hex::encode(e.agreement_digest),
                "payload_sha256":hex::encode(e.payload_digest),"signed_payload_bytes":e.payload.len(),
                "transaction_type":2,"maximum_fee_wei":e.fee.to_string()}))
                .map_err(|_| cec_swap_core::Error::Io)?;
            cec_lab::write_new(&path, &data).map_err(|_| cec_swap_core::Error::Io)?;
        }
        #[cfg(not(feature = "local-fault-tests"))]
        let _ = e;
        Ok(())
    }
}
impl<A: ChainAdapter> ChainAdapter for CrashAdapter<A> {
    fn external_network(&self) -> ExternalNetwork {
        self.inner.external_network()
    }
    fn version(&self) -> u32 {
        self.inner.version()
    }
    fn observe(&mut self, a: &Agreement) -> cec_swap_core::Result<Observation> {
        self.inner.observe(a)
    }
    fn confirmed_effect(
        &mut self,
        a: &Agreement,
        e: &PreparedEffect,
        o: &Observation,
    ) -> cec_swap_core::Result<Option<Receipt>> {
        self.inner.confirmed_effect(a, e, o)
    }
    fn validate_artifacts(
        &mut self,
        a: &Agreement,
        c: &[u8],
        r: &[u8],
    ) -> cec_swap_core::Result<()> {
        self.inner.validate_artifacts(a, c, r)
    }
    fn validate_lock(&mut self, a: &Agreement, l: &[u8]) -> cec_swap_core::Result<()> {
        self.inner.validate_lock(a, l)
    }
    fn prepare(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        s: &SignerRef,
        p: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.crash("before-prepare");
        Self::marker("capability-write-before", action)?;
        if action == Action::ClaimExternal {
            Self::marker("risk-write-before", action)?;
        }
        Self::marker("adapter-prepare-before", action)?;
        let e = self.inner.prepare(a, action, intent, s, p)?;
        self.prepared_summary(&e)?;
        Self::marker("adapter-prepare-after", action)?;
        self.crash("after-prepare");
        Ok(e)
    }
    fn validate_effect(&mut self, a: &Agreement, e: &PreparedEffect) -> cec_swap_core::Result<()> {
        self.inner.validate_effect(a, e)
    }
    fn prepare_with_funding_guard(
        &mut self,
        a: &Agreement,
        action: Action,
        intent: Hash,
        s: &SignerRef,
        p: &FundingPermit,
    ) -> cec_swap_core::Result<PreparedEffect> {
        self.crash("before-prepare");
        Self::marker("capability-write-before", action)?;
        Self::marker("adapter-prepare-before", action)?;
        let e = self
            .inner
            .prepare_with_funding_guard(a, action, intent, s, p)?;
        Self::marker("adapter-prepare-after", action)?;
        self.crash("after-prepare");
        Ok(e)
    }
    fn submit_with_funding_guard(
        &mut self,
        e: &PreparedEffect,
        p: &FundingPermit,
    ) -> cec_swap_core::Result<Receipt> {
        self.crash("before-submit");
        Self::marker("capability-write-before", e.action)?;
        if e.action == Action::ClaimExternal {
            Self::marker("risk-write-before", e.action)?;
        }
        Self::marker("adapter-submit-before", e.action)?;
        let r = self.inner.submit_with_funding_guard(e, p)?;
        Self::marker("adapter-submit-after", e.action)?;
        self.crash("after-submit");
        Ok(r)
    }
    fn submit(
        &mut self,
        e: &PreparedEffect,
        p: Option<&ExposurePermit<'_>>,
    ) -> cec_swap_core::Result<Receipt> {
        self.crash("before-submit");
        Self::marker("capability-write-before", e.action)?;
        if e.action == Action::ClaimExternal {
            Self::marker("risk-write-before", e.action)?;
        }
        Self::marker("adapter-submit-before", e.action)?;
        let r = self.inner.submit(e, p)?;
        Self::marker("adapter-submit-after", e.action)?;
        self.crash("after-submit");
        Ok(r)
    }
}

fn operate<A: ChainAdapter>(
    c: &ActorConfig,
    s: &ActorState,
    adapter: A,
    op: &Operation,
    branches: BranchArtifacts,
) -> Result<Value> {
    let q = s.quote.clone().ok_or("SWAP_LAB_QUOTE_REQUIRED")?;
    let swap = q.verify()?;
    let path = c
        .engine_directory
        .clone()
        .unwrap_or_else(|| c.directory.join("engine"));
    let keys = c
        .engine_keyring
        .clone()
        .unwrap_or_else(|| c.directory.join("engine-keyring"));
    if op.action == "import-recovery" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Import {
            archive: PathBuf,
            source_keyring: PathBuf,
        }
        let input: Import = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        check(
            !path.exists() && !keys.exists(),
            "SWAP_LAB_FRESH_RESTORE_DESTINATION",
        )?;
        let mut consumer = SwapConsumer::new(
            SwapEngine::import_recovery(
                &path,
                &keys,
                &input.source_keyring,
                &input.archive,
                policy(&q.terms),
            )?,
            adapter,
            LocalSigner::new(c),
        );
        let status = consumer.resume(swap)?;
        return Ok(
            json!({"state":"ENGINE_RESTORED_ORIGINAL_OPERATION","status":status,"scope":"Engine archive; original actor/native wallet/adapter histories and all keyrings also required"}),
        );
    }
    let engine = if path.exists() {
        SwapEngine::open(&path, &keys, policy(&q.terms))?
    } else {
        SwapEngine::create(&path, &keys, policy(&q.terms))?
    };
    check(
        op.fault.as_deref().is_none_or(|p| {
            matches!(
                p,
                "before-prepare" | "after-prepare" | "before-submit" | "after-submit"
            )
        }),
        "SWAP_LAB_FAULT_SELECTOR",
    )?;
    let adapter = CrashAdapter {
        inner: adapter,
        point: op.fault.clone(),
    };
    #[cfg(feature = "local-fault-tests")]
    let probe = if op.action == "capability-probe" {
        let request: capability_probe::ProbeRequest =
            read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        check(
            matches!(
                (c.role, request.action),
                (Role::CecContributor, Action::FundCec)
                    | (Role::ExternalContributor, Action::FundExternal)
            ) && std::env::var("CEC_SWAP_LOCAL_FAULT_POINT").as_deref()
                == Ok("capability-write-before")
                && op.output.is_some(),
            "SWAP_LAB_CAPABILITY_PROBE_SCOPE",
        )?;
        Some(request)
    } else {
        None
    };
    let executing_action = match op.action.as_str() {
        "fund-cec" => Some(Action::FundCec),
        "fund-external" => Some(Action::FundExternal),
        "claim" => Some(if c.role == Role::CecContributor {
            Action::ClaimExternal
        } else {
            Action::ClaimCec
        }),
        "refund" => Some(if c.role == Role::CecContributor {
            Action::RefundCec
        } else {
            Action::RefundExternal
        }),
        "withdraw" | "withdraw-to" => {
            check(c.pair == "eth", "SWAP_LAB_ETH_WITHDRAWAL_ONLY")?;
            let destination = if op.action == "withdraw-to" {
                #[derive(Deserialize)]
                #[serde(deny_unknown_fields)]
                struct Withdrawal {
                    destination: [u8; 20],
                }
                read::<Withdrawal>(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?.destination
            } else {
                c.eth_address.ok_or("SWAP_LAB_ETH_SIGNER")?
            };
            Some(Action::WithdrawExternal { destination })
        }
        #[cfg(feature = "local-fault-tests")]
        "capability-probe" => probe.as_ref().map(|p| p.action),
        _ => None,
    };
    let base_provider = executing_action
        .map(|action| LocalSigner::for_action(c, &q.terms, action))
        .transpose()?
        .unwrap_or_else(|| LocalSigner::new(c));
    #[cfg(feature = "local-fault-tests")]
    let provider = capability_probe::PolicySigner::new(
        base_provider,
        probe
            .as_ref()
            .map(|p| p.restriction(&c.native_signer(), &c.signer()))
            .transpose()?,
    );
    #[cfg(feature = "local-fault-tests")]
    let probe_calls = provider.target_counter();
    #[cfg(not(feature = "local-fault-tests"))]
    let provider = base_provider;
    let mut consumer = SwapConsumer::new(engine, adapter, provider);
    let result = match op.action.as_str() {
        #[cfg(feature = "local-fault-tests")]
        "capability-probe" => {
            let request = probe.as_ref().ok_or("SWAP_LAB_CAPABILITY_PROBE_SCOPE")?;
            let reference = if request.action == Action::FundCec {
                c.native_signer()
            } else {
                c.signer()
            };
            let withheld_reference = match request.authority {
                capability_probe::Authority::Native => c.native_signer(),
                capability_probe::Authority::External => c.signer(),
            };
            let before = consumer.status(swap)?;
            let attempted = consumer.execute(
                op.intent.ok_or("SWAP_LAB_INTENT_REQUIRED")?,
                swap,
                request.action,
                &reference,
            );
            let error = attempted
                .err()
                .ok_or("SWAP_LAB_CAPABILITY_UNEXPECTED_SUCCESS")?;
            let calls = probe_calls.load(std::sync::atomic::Ordering::Relaxed);
            check(calls > 0, "SWAP_LAB_CAPABILITY_PROVIDER_NOT_CONSULTED")?;
            check(
                matches!(
                    error,
                    cec_swap_core::Error::Signer | cec_swap_core::Error::Fee
                ),
                "SWAP_LAB_CAPABILITY_UNEXPECTED_ERROR",
            )?;
            // The withdrawn provider remains installed while genuine protected
            // observations continue; watch never prepares a monetary effect.
            let after = consumer.watch(swap)?;
            write(
                op.output.as_deref().ok_or("SWAP_LAB_OUTPUT")?,
                &json!({"schema":1,"scope":"CONFIGURED_REGISTERED_PROVIDER_POLICY",
                    "request":request,"registered_reference":withheld_reference,
                    "execution_reference":reference,"target_provider_calls":calls,
                    "intent":op.intent,"agreement_digest_hex":hex::encode(swap),
                    "error":error.to_string(),"role":c.role,
                    "cec_before":before.cec,"cec_after":after.cec,
                    "external_before":before.external,"external_after":after.external,
                    "disclosure_before":before.disclosure,"disclosure_after":after.disclosure,
                    "pending_effects_before":before.pending_effects,
                    "pending_effects_after":after.pending_effects,
                    "cec_cursor_after":after.cec_cursor,"external_cursor_after":after.external_cursor,
                    "monitoring_under_withdrawn_policy":true,
                    "native_fee_cap_source":"SIGNED_FIXTURE_DECLARATION_NOT_LIVE_RESERVE"}),
            )?;
            return Err(error.into());
        }
        "accept" => {
            consumer.accept(
                op.intent.ok_or("SWAP_LAB_INTENT_REQUIRED")?,
                q,
                c.role,
                s.secret.clone(),
                s.salt.clone().ok_or("SWAP_LAB_SALT")?,
                branches,
                signers(c),
            )?;
            json!({"state":"ACCEPTED","swap_id":hex::encode(swap)})
        }
        "observe" | "watch" | "resume" => {
            let status = consumer.watch(swap)?;
            let cec_ready = status
                .cec_cursor
                .as_ref()
                .is_some_and(|p| p.native_time >= q.terms.cec_expiry)
                && matches!(status.cec, LegState::Funded(_) | LegState::RefundEligible);
            let external_ready = status.external_cursor.as_ref().is_some_and(|p| {
                if c.pair == "btc" {
                    p.native_time > q.terms.external_expiry
                } else {
                    p.native_time >= q.terms.external_expiry
                }
            }) && matches!(
                status.external,
                LegState::Funded(_) | LegState::RefundEligible
            );
            let mut value = serde_json::to_value(status)?;
            value["cec_refund_ready"] = json!(cec_ready);
            value["external_refund_ready"] = json!(external_ready);
            value
        }
        "export" | "export-recovery" => {
            consumer.export_recovery(op.output.as_deref().ok_or("SWAP_LAB_OUTPUT")?)?;
            json!({"state":"ENCRYPTED_EXPORT_WRITTEN"})
        }
        "fund-cec" | "fund-external" | "claim" | "refund" | "withdraw" | "withdraw-to" => {
            let action = executing_action.ok_or("SWAP_LAB_ACTION")?;
            let signer = if matches!(
                action,
                Action::FundCec | Action::ClaimCec | Action::RefundCec
            ) {
                c.native_signer()
            } else {
                c.signer()
            };
            let receipt = consumer.execute(
                op.intent.ok_or("SWAP_LAB_INTENT_REQUIRED")?,
                swap,
                action,
                &signer,
            )?;
            serde_json::to_value(receipt)?
        }
        "cancel-unfunded" => {
            consumer.cancel_unfunded(swap)?;
            json!({"state":"UNFUNDED_CANCELLED"})
        }
        "external-accounting" => accounting::snapshot(
            c,
            &q.terms,
            &consumer.watch(swap)?,
            op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?,
        )?,
        "signer-capabilities" => {
            let action = if c.role == Role::CecContributor {
                Action::ClaimExternal
            } else {
                Action::FundExternal
            };
            let mut provider = LocalSigner::for_action(c, &q.terms, action)?;
            let native = provider.capabilities(&c.native_signer())?;
            let external = provider.capabilities(&c.signer())?;
            let mut native_value = public_capabilities(&native);
            native_value["fee_source"] = json!("SIGNED_FIXTURE_DECLARATION_NOT_LIVE_RESERVE");
            let mut external_value = public_capabilities(&external);
            external_value["fee_source"] = json!(provider.external_fee_source());
            external_value["fee_action_context"] = json!(action);
            let mut action_views = vec![external_value.clone()];
            if c.role == Role::ExternalContributor {
                let mut refund = LocalSigner::for_action(c, &q.terms, Action::RefundExternal)?;
                let mut view = public_capabilities(&refund.capabilities(&c.signer())?);
                view["fee_source"] = json!(refund.external_fee_source());
                view["fee_action_context"] = json!(Action::RefundExternal);
                action_views.push(view);
            }
            json!({"role":c.role,"native":native_value,"external":external_value,
                "external_action_fee_views":action_views,"production_enabled":false})
        }
        "track-funding" => json!({"state":"ACTUAL_FUNDING_IMPORTED"}),
        _ => return Err("SWAP_LAB_ACTION".into()),
    };
    Ok(result)
}
fn native_accounting(
    l: &cec_ledger::Ledger,
    lock: &cec_crypto::swap::VerifiedSwapLock,
) -> Result<Value> {
    let r = l
        .swap_record(lock.lock_id())
        .ok_or("SWAP_LAB_ACTIVE_RECORD_REQUIRED")?;
    check(r.lock == lock.bytes(), "SWAP_LAB_STORED_BRANCHES_CHANGED")?;
    let claim = lock.commitments(SwapBranch::Claim);
    let refund = lock.commitments(SwapBranch::Refund);
    let count = |values: &[Hash; 2]| {
        values
            .iter()
            .filter(|v| l.commitments().iter().any(|c| c == *v))
            .count()
    };
    check(
        lock.nullifiers().iter().all(|n| l.spends().contains_key(n)),
        "SWAP_LAB_INPUTS_NOT_CONSUMED",
    )?;
    let cc = count(&claim);
    let rc = count(&refund);
    use cec_ledger::SwapStatus::*;
    match r.status {
        Active => check(
            cc == 0 && rc == 0 && l.reserved_swap_leaves() == 2,
            "SWAP_LAB_DEFERRED_OUTPUTS",
        )?,
        Claimed => check(
            cc == 2 && rc == 0 && l.reserved_swap_leaves() == 0,
            "SWAP_LAB_CLAIM_ACCOUNTING",
        )?,
        Refunded => check(
            cc == 0 && rc == 2 && l.reserved_swap_leaves() == 0,
            "SWAP_LAB_REFUND_ACCOUNTING",
        )?,
        _ => return Err("SWAP_LAB_NON_MONETARY_STATE".into()),
    };
    check(
        l.issued() == 100 && (l.burned() == 1 || l.burned() == 2),
        "SWAP_LAB_FEE_ACCOUNTING",
    )?;
    return Ok(
        json!({"state":"EXACT_MONETARY_ACCOUNTING_VERIFIED","status":format!("{:?}",r.status),"fees":l.burned().to_string(),"claim_commitments":cc,"refund_commitments":rc,"reserved_leaves":l.reserved_swap_leaves(),"original_nullifiers_consumed":2,"checkpoint_height":l.height(),"state_hash_hex":hex::encode(l.state_hash()),"swap_record_sha256":hex::encode(digest(&r.encode()?)),"terminal_height":r.resolution_height}),
    );
}

fn run(config: &Path, op: Operation) -> Result<Value> {
    let c: ActorConfig = read(config)?;
    if matches!(c.public_profile, Some(PublicExecutionProfile::Mainnet))
        || c.public_profile.is_some()
            && !matches!(
                op.action.as_str(),
                "export-public-bundle" | "import-public-bundle"
            )
    {
        return Err(cec_swap_core::Error::ProductionDisabled.into());
    }
    check(
        matches!(c.pair.as_str(), "btc" | "base" | "eth") && c.confirmations > 0,
        "SWAP_LAB_CONFIG",
    )?;
    if c.pair == "eth" {
        check(
            c.base_endpoint.is_none() && c.base_identity.is_none() && c.base_address.is_none(),
            "SWAP_LAB_CROSS_LANE_CONFIG",
        )?;
    } else {
        check(
            c.eth_endpoint.is_none() && c.eth_identity.is_none() && c.eth_address.is_none(),
            "SWAP_LAB_CROSS_LANE_CONFIG",
        )?;
    }
    if c.directory.join("restore-uncertain.json").is_file() {
        let restored: Value = read(&c.directory.join("restore-uncertain.json"))?;
        if (restored["schema"] == public_recovery::SCHEMA
            || restored["schema"] == public_recovery::SCHEMA_V4)
            && matches!(
                op.action.as_str(),
                "init"
                    | "accept"
                    | "fund-cec"
                    | "fund-external"
                    | "claim"
                    | "refund"
                    | "withdraw"
                    | "withdraw-to"
            )
        {
            return Err(cec_swap_core::Error::ProductionDisabled.into());
        }
    }
    if op.action == "verify-received" {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct ExpectedPayment {
            address: String,
            amount: u64,
        }
        let expected: ExpectedPayment = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let transaction = op.transaction.as_deref().ok_or("SWAP_LAB_TRANSACTION")?;
        let tx = cec_api::id(transaction)?;
        let configuration = c.wallet_config();
        let environment = RuntimeEnvironment::load(&configuration)?;
        let request = cec_wallet::PaymentRequest::from_address(
            &expected.address,
            &environment.validated_genesis().ledger().context().network,
            expected.amount,
        )?;
        // The launcher must join the recipient actor first. Opening the same
        // current protected store refuses while its original writer is live.
        let mut wallet = cec_wallet::CurrentWallet::open(&configuration)?;
        wallet.receive_checkpointed(&tx, &request)?;
        check(
            wallet.received_spendability(&tx, &request)?,
            "SWAP_LAB_EXPECTED_PAYMENT_NOT_SPENDABLE",
        )?;
        return Ok(
            json!({"state":"EXPECTED_PAYMENT_SPENDABLE", "tx_id_hex":transaction,
            "request_matches_verified":true,"current_protected_wallet":true}),
        );
    }
    // Runtime supervision and ordinary recipient observations do not require a
    // swap journal or quote. They retain the same sole current wallet owner.
    if matches!(
        op.action.as_str(),
        "actor-status" | "actor-stop" | "actor-receive" | "actor-received-spendability"
    ) {
        if op.action == "actor-receive" {
            return Ok(json!({"receive_address":c.receive()?}));
        }
        let command = match op.action.as_str() {
            "actor-status" => TypedRuntimeCommand::Status,
            "actor-stop" => TypedRuntimeCommand::Stop,
            _ => TypedRuntimeCommand::ReceivedSpendability {
                tx_id_hex: op.transaction.clone().ok_or("SWAP_LAB_TRANSACTION")?,
            },
        };
        return Ok(serde_json::to_value(runtime_ipc::call(
            c.actor_socket()?,
            command,
        )?)?);
    }
    if op.action == "eth-identity" {
        check(c.pair == "eth", "SWAP_LAB_ETH_CONFIG")?;
        let escrow: [u8; 20] = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let rpc = cec_swap_base::local_rpc::LocalRpc::new(c.evm_endpoint()?)?;
        return Ok(serde_json::to_value(cec_swap_eth::Identity::from_rpc(
            &rpc, escrow,
        )?)?);
    }
    if op.action == "export-public-bundle" {
        return recovery_bundle::export_public_bundle(
            config,
            &c,
            op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?,
        );
    }
    if op.action == "import-public-bundle" {
        return recovery_bundle::import_public_bundle(
            config,
            &c,
            op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?,
        );
    }
    if op.action == "export-bundle" {
        return recovery_bundle::export_bundle(
            config,
            &c,
            op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?,
        );
    }
    if op.action == "import-bundle" {
        let imported = recovery_bundle::import_bundle(
            config,
            &c,
            op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?,
        )?;
        // Current restore returns before any runtime restart or financial
        // reconciliation; the launcher must repair the exact protected cache.
        check(
            imported.get("native_format").and_then(Value::as_str) == Some("joint"),
            "SWAP_LAB_CURRENT_NATIVE_FORMAT",
        )?;
        return Ok(imported);
    }
    if op.action == "base-identity" {
        let addresses: [[u8; 20]; 2] = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let rpc = cec_swap_base::local_rpc::LocalRpc::new(
            c.base_endpoint.ok_or("SWAP_LAB_BASE_CONFIG")?,
        )?;
        return Ok(serde_json::to_value(
            rpc.identity(addresses[0], addresses[1])?,
        )?);
    }
    if op.action == "init" {
        check(!c.directory.exists(), "SWAP_LAB_ACTOR_ALREADY_EXISTS")?;
        let history = c.native_history()?;
        let raw = cec_wallet::address::decode_address(
            &c.receive()?,
            &history.ledger().context().network,
        )?
        .to_raw_address_bytes()
        .to_vec();
        let s = generate_actor_state(c.role, &c.pair)?;
        let public = initialize_actor_material(&c, &s, raw)?;
        return Ok(
            json!({"state":"INDEPENDENT_ACTOR_INITIALIZED","role":c.role,"identity":hex::encode(public.identity)}),
        );
    }
    let (mut j, mut s) = state(&c)?;
    if c.pair == "eth" {
        check(
            cec_swap_base::transaction::address_for_key(
                s.eth_signing
                    .as_ref()
                    .ok_or("SWAP_LAB_ETH_SIGNER")?
                    .as_bytes(),
            )? == c.evm_address()?,
            "SWAP_LAB_ETH_SIGNER_IDENTITY",
        )?;
    }
    if matches!(op.action.as_str(), "list" | "status") {
        let path = c
            .engine_directory
            .clone()
            .unwrap_or_else(|| c.directory.join("engine"));
        let keys = c
            .engine_keyring
            .clone()
            .unwrap_or_else(|| c.directory.join("engine-keyring"));
        if !path.exists() || s.quote.is_none() {
            check(op.action == "list", "SWAP_LAB_UNKNOWN_ORDER")?;
            return Ok(json!({"observation_scope":"saved","swaps":[]}));
        }
        let q = s.quote.as_ref().ok_or("SWAP_LAB_QUOTE")?;
        let engine = SwapEngine::open(&path, &keys, policy(&q.terms))?;
        return if op.action == "list" {
            Ok(json!({"observation_scope":"saved","swaps":engine.list()?}))
        } else {
            let mut status = serde_json::to_value(engine.status(q.verify()?)?)?;
            status["observation_scope"] = json!("saved");
            Ok(status)
        };
    }
    if op.action == "inspect-quote" {
        let invitation: Invitation = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let agreement = if invitation.quote.external_signature.is_empty() {
            SignedOffer::from_partial(invitation.quote.clone())?.verify()?
        } else {
            invitation.quote.verify()?
        };
        return Ok(json!({"agreement_hex":hex::encode(agreement),
            "terms_json":serde_json::to_string(&invitation.quote.terms)?,
            "financial_terms":operator::FinancialTerms::from_agreement(&invitation.quote.terms)}));
    }
    if op.action == "offer" {
        check(c.role == Role::CecContributor, "SWAP_LAB_ROLE")?;
        let input: OfferInput = read(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let me: PublicActor = read(&c.directory.join("public.json"))?;
        let peer: PublicActor = read(&input.peer)?;
        check(peer.role == Role::ExternalContributor, "SWAP_LAB_ROLE")?;
        let history = c.native_history()?;
        let l = history.ledger();
        let now: u64 = l
            .block_context()
            .time
            .ok_or("SWAP_LAB_AUTHENTICATED_TIME")?
            .seconds
            .try_into()?;
        let ext = now
            .checked_add(input.external_delay)
            .ok_or("SWAP_LAB_TIME")?;
        let end = now.checked_add(input.cec_delay).ok_or("SWAP_LAB_TIME")?;
        let secret = s.secret.as_ref().ok_or("SWAP_LAB_SECRET")?;
        let (external, claim_dest, refund_dest, gross, min, claim_cap) = if c.pair == "btc" {
            let e = cec_swap_btc::Escrow {
                hash: secret.hashlock(),
                claim_key: PublicKey::from_slice(&me.bitcoin_key)?,
                refund_key: PublicKey::from_slice(&peer.bitcoin_key)?,
                expiry: ext.try_into()?,
            };
            (
                ExternalNetwork::Bitcoin {
                    genesis: bitcoin::blockdata::constants::genesis_block(
                        bitcoin::Network::Regtest,
                    )
                    .block_hash()
                    .to_byte_array(),
                    script_template: digest(e.witness_script()?.as_bytes()),
                },
                ScriptBuf::new_p2wpkh(&e.claim_key.wpubkey_hash()?).into_bytes(),
                ScriptBuf::new_p2wpkh(&e.refund_key.wpubkey_hash()?).into_bytes(),
                1_000_000,
                999_000,
                1_000,
            )
        } else if c.pair == "eth" {
            let i = c.eth_identity.as_ref().ok_or("SWAP_LAB_ETH_CONFIG")?;
            i.permit_write()?;
            (
                ExternalNetwork::EthereumEth {
                    chain_id: i.chain,
                    genesis: i.genesis,
                    contract: i.escrow,
                    bytecode: i.escrow_code_hash,
                    template: cec_swap_eth::domain(),
                },
                me.eth_address.ok_or("SWAP_LAB_ETH_CONFIG")?.to_vec(),
                peer.eth_address.ok_or("SWAP_LAB_ETH_CONFIG")?.to_vec(),
                1_000_000_000_000_000_000,
                1_000_000_000_000_000_000,
                5_000_000_000_000_000,
            )
        } else {
            let i = c.base_identity.as_ref().ok_or("SWAP_LAB_BASE_CONFIG")?;
            (
                ExternalNetwork::BaseUsdc {
                    chain_id: i.chain,
                    token: i.token,
                    contract: i.escrow,
                    bytecode: i.escrow_code_hash,
                    template: cec_swap_base::code_hash(b"CEC-BASE-USDC-SWAP-V1"),
                },
                me.base_address.ok_or("SWAP_LAB_BASE_CONFIG")?.to_vec(),
                peer.base_address.ok_or("SWAP_LAB_BASE_CONFIG")?.to_vec(),
                1_000_000,
                1_000_000,
                5_000_000_000_000_000,
            )
        };
        let deadlines = local_deadlines(c.pair == "btc", ext, end)?;
        let cutoff = deadlines.latest_new_exposure;
        let mut a = Agreement {
            schema: if c.pair == "eth" { 2 } else { 1 },
            protocol: 1,
            cec_genesis: l.genesis_hash(),
            cec_network: l.context().network,
            cec_configuration: l.context().config,
            native_suite: 1,
            native_profile: l.context().profile,
            external,
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: gross,
            external_min_receive: min,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: claim_cap,
                external_claim_max: claim_cap,
                external_refund_max: claim_cap,
                external_withdrawal_max: if c.pair == "eth" { claim_cap } else { 0 },
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: peer.receiver,
            cec_refund_destination: me.receiver,
            external_claim_destination: claim_dest,
            external_refund_destination: refund_dest,
            hashlock: secret.hashlock(),
            cec_expiry: end,
            cec_activation_cutoff: cutoff,
            cec_minimum_remaining: input
                .cec_delay
                .checked_sub(input.external_delay)
                .ok_or("SWAP_LAB_TIME")?,
            cec_fee_policy: l
                .descriptor()
                .swap_fee_policy_id()
                .ok_or("SWAP_LAB_CAPABILITY")?,
            external_expiry: ext,
            quote_expiry: cutoff,
            confirmation_policy: if c.pair == "btc" {
                cec_swap_btc::pair::ConfirmationPolicy::local(c.confirmations).digest()
            } else if c.pair == "eth" {
                cec_swap_eth::FinalityPolicy {
                    maximum_head_age: 60,
                    maximum_ancestry: 8192,
                    synthetic_local: true,
                }
                .digest(31337)
            } else {
                cec_swap_base::FinalityPolicy {
                    maximum_head_age: 60,
                    maximum_ancestry: 8192,
                    synthetic_local: true,
                }
                .digest(31337)
            },
            deadlines,
            nonce: s.nonce,
            cec_identity: me.identity,
            external_identity: peer.identity,
            adapter_version: 1,
        };
        if let Some(financial) = input.financial_terms {
            financial.apply(&mut a, l.payment_context().fee)?;
        }
        let invite = Invitation {
            quote: SignedOffer::create(a, &SigningKey::from_bytes(s.signing.as_bytes()))?
                .to_partial()?,
            salt: s.salt.clone().ok_or("SWAP_LAB_SALT")?,
        };
        write(&input.output, &invite)?;
        return Ok(json!({"state":"SIGNED_CEC_OFFER_WRITTEN"}));
    }
    if matches!(op.action.as_str(), "sign" | "import") {
        let (mut invitation, approval) =
            operator::load(op.request.as_deref().ok_or("SWAP_LAB_REQUEST")?)?;
        let public: PublicActor = read(&c.directory.join("public.json"))?;
        let own_identity = checked_own_identity(&s.signing, public.identity)?;
        let history = c.native_history()?;
        let ledger = history.ledger();
        let a = &invitation.quote.terms;
        if c.pair == "eth" {
            let identity = c.eth_identity.as_ref().ok_or("SWAP_LAB_ETH_CONFIG")?;
            identity.validate()?;
            check(
                a.external
                    == ExternalNetwork::EthereumEth {
                        chain_id: identity.chain,
                        genesis: identity.genesis,
                        contract: identity.escrow,
                        bytecode: identity.escrow_code_hash,
                        template: cec_swap_eth::domain(),
                    },
                "SWAP_LAB_NEGOTIATED_ETH_IDENTITY",
            )?;
        }
        check(
            (
                a.cec_network,
                a.cec_configuration,
                a.cec_genesis,
                a.native_profile,
            ) == (
                ledger.context().network,
                ledger.context().config,
                ledger.genesis_hash(),
                ledger.context().profile,
            ) && a.fees.cec_native_fee == ledger.payment_context().fee,
            "SWAP_LAB_NEGOTIATED_NATIVE_TERMS",
        )?;
        operator::verify(a, &c.pair, approval.as_ref())?;
        let own_external = if c.pair == "btc" {
            ScriptBuf::new_p2wpkh(&pubkey(&s)?.wpubkey_hash()?).into_bytes()
        } else {
            c.evm_address()?.to_vec()
        };
        check(
            match c.role {
                Role::CecContributor => {
                    a.cec_refund_destination == public.receiver
                        && a.external_claim_destination == own_external
                }
                Role::ExternalContributor => {
                    a.cec_claim_destination == public.receiver
                        && a.external_refund_destination == own_external
                }
            },
            "SWAP_LAB_NEGOTIATED_PAYOUT",
        )?;
        if op.action == "sign" {
            check(
                c.role == Role::ExternalContributor
                    && invitation.quote.terms.external_identity == public.identity
                    && invitation.quote.terms.cec_claim_destination == public.receiver,
                "SWAP_LAB_QUOTE_OWNERSHIP",
            )?;
            invitation.quote = SignedOffer::from_partial(invitation.quote)?
                .countersign(&SigningKey::from_bytes(s.signing.as_bytes()))?;
        } else {
            check(
                c.role == Role::CecContributor
                    && invitation.quote.terms.cec_identity == public.identity
                    && s.secret.as_ref().map(Secret::hashlock)
                        == Some(invitation.quote.terms.hashlock),
                "SWAP_LAB_QUOTE_OWNERSHIP",
            )?;
        }
        let agreement = verify_imported(&invitation.quote, c.role, own_identity)?;
        s.quote = Some(invitation.quote.clone());
        s.salt = Some(invitation.salt.clone());
        commit(&mut j, &s)?;
        if let Some(p) = &op.output {
            write(p, &invitation)?;
        }
        return Ok(
            json!({"state":"INDEPENDENT_SIGNED_QUOTE_VERIFIED","agreement":hex::encode(agreement)}),
        );
    }
    s.quote.as_ref().ok_or("SWAP_LAB_QUOTE")?;
    if op.action == "halt-claim-probe" {
        #[cfg(feature = "local-fault-tests")]
        return halted::run(&c, &s, &op);
        #[cfg(not(feature = "local-fault-tests"))]
        return Err("SWAP_LAB_HALT_PROBE_FEATURE_REQUIRED".into());
    }
    rooted::run(&c, &s, &op)
}
fn pair_with_native<C: NativeCecLeg>(
    c: &ActorConfig,
    s: &ActorState,
    op: &Operation,
    native: C,
    branches: BranchArtifacts,
) -> Result<Value> {
    let q = s.quote.as_ref().ok_or("SWAP_LAB_QUOTE")?;
    let directory = c.directory.join("adapter");
    let keys = c.directory.join("adapter-keyring");
    if c.pair == "btc" {
        let peers: [PublicActor; 2] = read(&c.run.join("swap-peers.json"))?;
        let e = escrow(&q.terms, &peers)?;
        let signer = Some(cec_swap_btc::SoftwareSigner::new(SecretKey::from_slice(
            s.bitcoin.as_bytes(),
        )?));
        let mut adapter = if directory.exists() {
            cec_swap_btc::pair::PairAdapter::open(
                native,
                c.core()?,
                e,
                signer,
                c.signer(),
                "funder".into(),
                c.confirmations,
                &directory,
                &keys,
            )?
        } else {
            cec_swap_btc::pair::PairAdapter::create(
                native,
                c.core()?,
                e,
                signer,
                c.signer(),
                "funder".into(),
                c.confirmations,
                &directory,
                &keys,
                q.verify()?,
            )?
        };
        if op.action == "track-funding" {
            let txid = op.transaction.as_ref().ok_or("SWAP_LAB_TRANSACTION")?;
            let raw = c.core()?.call("getrawtransaction", &[txid.clone()], None)?;
            let tx = bitcoin::consensus::deserialize(&hex::decode(
                raw.as_str().ok_or("SWAP_LAB_TRANSACTION")?,
            )?)?;
            adapter.track_funding(tx, &q.terms)?;
        }
        operate(c, s, adapter, op, branches)
    } else if c.pair == "eth" {
        let identity = c.eth_identity.clone().ok_or("SWAP_LAB_ETH_CONFIG")?;
        let terms = cec_swap_eth::Terms {
            funder: q.terms.external_refund_destination.as_slice().try_into()?,
            recipient: q.terms.external_claim_destination.as_slice().try_into()?,
            refund_recipient: q.terms.external_refund_destination.as_slice().try_into()?,
            amount: q.terms.external_gross,
            hashlock: q.terms.hashlock,
            refund_at: q.terms.external_expiry,
            nonce: q.terms.nonce,
            offer: q.verify()?,
        };
        let rpc = cec_swap_base::local_rpc::LocalRpc::new(c.evm_endpoint()?)?;
        // The ETH adapter accounts for signed future resolution/withdrawal gas
        // itself. No second copy of those obligations is added here.
        let reserve = 0;
        let mut adapter = if directory.exists() {
            cec_swap_eth::pair::PairAdapter::open(
                native,
                rpc,
                identity,
                terms,
                c.signer(),
                c.evm_address()?,
                reserve,
                &directory,
                &keys,
            )?
        } else {
            cec_swap_eth::pair::PairAdapter::create(
                native,
                rpc,
                identity,
                terms,
                c.signer(),
                c.evm_address()?,
                reserve,
                &directory,
                &keys,
                q.verify()?,
            )?
        };
        adapter.set_signer_key(s.eth_signing.clone().ok_or("SWAP_LAB_ETH_SIGNER")?)?;
        if op.action == "track-funding" {
            let transaction = op.transaction.as_ref().ok_or("SWAP_LAB_TRANSACTION")?;
            adapter.track_funding(
                hex::decode(transaction.strip_prefix("0x").unwrap_or(transaction))?
                    .try_into()
                    .map_err(|_| "SWAP_LAB_TRANSACTION")?,
            )?;
        }
        operate(c, s, adapter, op, branches)
    } else {
        let identity = c.base_identity.clone().ok_or("SWAP_LAB_BASE_CONFIG")?;
        let terms = cec_swap_base::Terms {
            funder: q.terms.external_refund_destination.as_slice().try_into()?,
            recipient: q.terms.external_claim_destination.as_slice().try_into()?,
            amount: q.terms.external_gross,
            hashlock: q.terms.hashlock,
            refund_at: q.terms.external_expiry,
            nonce: q.terms.nonce,
            offer: q.verify()?,
        };
        let rpc = cec_swap_base::local_rpc::LocalRpc::new(
            c.base_endpoint.ok_or("SWAP_LAB_BASE_CONFIG")?,
        )?;
        let adapter = if directory.exists() {
            cec_swap_base::pair::PairAdapter::open(
                native,
                rpc,
                identity,
                terms,
                c.signer(),
                c.base_address.ok_or("SWAP_LAB_BASE_CONFIG")?,
                5_000_000_000_000_000,
                &directory,
                &keys,
            )?
        } else {
            cec_swap_base::pair::PairAdapter::create(
                native,
                rpc,
                identity,
                terms,
                c.signer(),
                c.base_address.ok_or("SWAP_LAB_BASE_CONFIG")?,
                5_000_000_000_000_000,
                &directory,
                &keys,
                q.verify()?,
            )?
        };
        operate(c, s, adapter, op, branches)
    }
}
fn main() {
    let argsvec: Vec<_> = std::env::args().skip(1).collect();
    if argsvec.as_slice() == ["--help"] || argsvec.as_slice() == ["--capabilities"] {
        println!(
            "{}",
            json!({"schema":"cec-swap-lab-actor-v1","usage":"cec-swap-lab OWNER_ONLY_CONFIG_JSON < OWNER_ONLY_OPERATION_JSON","commands":["init","offer","sign","import","inspect-quote","list","status","prepare","accept","observe","watch","resume","fund-cec","fund-external","claim","refund","withdraw","withdraw-to","track-funding","accounting","external-accounting","signer-capabilities","respend-check","audit-final-history","cancel-unfunded","export-recovery","import-recovery","export-bundle","import-bundle","export-public-bundle","import-public-bundle","actor-status","actor-send","actor-stop","actor-receive","actor-received-spendability","verify-received"],"pairs":["btc","base","eth"],"production_enabled":false,"local_fault_tests":cfg!(feature="local-fault-tests"),"fault_exit":98,"faults":["before-prepare","after-prepare","before-submit","after-submit"]})
        );
        return;
    }
    let mut args = argsvec.into_iter();
    let result = (|| -> Result<Value> {
        let config = PathBuf::from(args.next().ok_or("SWAP_LAB_CONFIG")?);
        check(args.next().is_none(), "SWAP_LAB_ARGUMENTS")?;
        let op: Operation = serde_json::from_reader(std::io::stdin().take(1024 * 1024))?;
        run(&config, op)
    })();
    match result {
        Ok(v) => println!("{}", v),
        Err(e) => {
            let code = e.to_string();
            if code.starts_with("SWAP_")
                && code.len() < 120
                && code.bytes().all(|b| b.is_ascii_uppercase() || b == b'_')
            {
                eprintln!("{code}")
            } else {
                eprintln!("SWAP_LAB_OPERATION_FAILED")
            };
            std::process::exit(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn public_cli_sepolia_and_mainnet_activation_refuse_before_keys_or_network() {
        for profile in ["sepolia", "mainnet"] {
            let root = std::env::temp_dir().join(format!(
                "cec-public-cli-{profile}-{}",
                hex::encode(random().unwrap())
            ));
            fs::create_dir(&root).unwrap();
            fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
            let config = root.join("config.json");
            write(&config,&json!({"run":root.join("absent-run"),"directory":root.join("absent-actor"),"role":"CecContributor","pair":"eth","bitcoin_cli":null,"bitcoin_datadir":null,"bitcoin_port":null,"base_endpoint":null,"base_identity":null,"base_address":null,"eth_endpoint":"192.0.2.1:1","eth_identity":null,"eth_address":null,"confirmations":1,"public_profile":profile,"engine_directory":null,"engine_keyring":null,"actor_socket":null})).unwrap();
            let error = run(
                &config,
                Operation {
                    action: "init".into(),
                    request: None,
                    output: None,
                    intent: None,
                    transaction: None,
                    fault: None,
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "SWAP_PRODUCTION_DISABLED");
            assert!(!root.join("absent-run").exists());
            assert!(!root.join("absent-actor").exists());
        }
    }

    #[test]
    fn native_initialization_requires_actor_before_wallet_or_actor_mutation() {
        let root = std::env::temp_dir().join(format!(
            "cec-swap-current-actor-{}",
            hex::encode(random().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let config = root.join("config.json");
        write(
            &config,
            &json!({
                "run":root.join("absent-native-run"),"directory":root.join("absent-actor"),
                "role":"CecContributor","pair":"btc","bitcoin_cli":null,
                "bitcoin_datadir":null,"bitcoin_port":null,"base_endpoint":null,
                "base_identity":null,"base_address":null,"eth_endpoint":null,
                "eth_identity":null,"eth_address":null,"confirmations":1,
                "public_profile":null,"engine_directory":null,"engine_keyring":null,
                "actor_socket":null
            }),
        )
        .unwrap();
        let before = fs::read(&config).unwrap();
        let error = run(
            &config,
            Operation {
                action: "init".into(),
                request: None,
                output: None,
                intent: None,
                transaction: None,
                fault: None,
            },
        )
        .unwrap_err();
        assert_eq!(error.to_string(), "SWAP_LAB_ACTOR_SOCKET");
        assert_eq!(fs::read(&config).unwrap(), before);
        assert!(!root.join("absent-native-run").exists());
        assert!(!root.join("absent-actor").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn restored_v4_remains_disabled_when_public_profile_is_removed() {
        let root = std::env::temp_dir().join(format!(
            "cec-public-v4-gate-{}",
            hex::encode(random().unwrap())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let actor = root.join("actor");
        fs::create_dir(&actor).unwrap();
        fs::set_permissions(&actor, fs::Permissions::from_mode(0o700)).unwrap();
        write(
            &actor.join("restore-uncertain.json"),
            &json!({"schema":public_recovery::SCHEMA_V4}),
        )
        .unwrap();
        let config = root.join("config.json");
        write(&config, &json!({"run":root.join("absent-run"),"directory":actor,"role":"CecContributor","pair":"eth","bitcoin_cli":null,"bitcoin_datadir":null,"bitcoin_port":null,"base_endpoint":null,"base_identity":null,"base_address":null,"eth_endpoint":"192.0.2.1:1","eth_identity":null,"eth_address":null,"confirmations":1,"public_profile":null,"engine_directory":null,"engine_keyring":null,"actor_socket":null})).unwrap();
        for action in [
            "init",
            "accept",
            "fund-cec",
            "fund-external",
            "claim",
            "refund",
            "withdraw",
            "withdraw-to",
        ] {
            let error = run(
                &config,
                Operation {
                    action: action.into(),
                    request: None,
                    output: None,
                    intent: None,
                    transaction: None,
                    fault: None,
                },
            )
            .unwrap_err();
            assert_eq!(error.to_string(), "SWAP_PRODUCTION_DISABLED");
        }
        assert!(!root.join("absent-run").exists());
        assert!(!actor.join("private").exists());
        fs::remove_dir_all(root).unwrap();
    }

    #[test]
    fn negotiation_requires_public_metadata_match_retained_private_identity() {
        let signing = Secret::from_bytes([1; 32]);
        let identity = SigningKey::from_bytes(signing.as_bytes())
            .verifying_key()
            .to_bytes();
        assert_eq!(checked_own_identity(&signing, identity).unwrap(), identity);
        let foreign = SigningKey::from_bytes(&[2; 32]).verifying_key().to_bytes();
        assert!(checked_own_identity(&signing, foreign).is_err());
    }

    #[test]
    fn saved_views_work_without_native_wallet_or_running_adapter() {
        let root = std::env::temp_dir().join(format!(
            "cec-swap-saved-view-{}-{}",
            std::process::id(),
            hex::encode(Secret::generate().unwrap().hashlock())
        ));
        fs::create_dir(&root).unwrap();
        fs::set_permissions(&root, fs::Permissions::from_mode(0o700)).unwrap();
        let mut terms = generated_quote(true).terms;
        if let ExternalNetwork::Bitcoin { genesis, .. } = &mut terms.external {
            *genesis = bitcoin::blockdata::constants::genesis_block(bitcoin::Network::Regtest)
                .block_hash()
                .to_byte_array();
        }
        let quote = SignedAgreement::sign(
            terms,
            &SigningKey::from_bytes(&[1; 32]),
            &SigningKey::from_bytes(&[2; 32]),
        )
        .unwrap();
        let config = ActorConfig {
            run: root.join("absent-native-run"),
            wallet_configuration: None,
            directory: root.clone(),
            role: Role::CecContributor,
            pair: "btc".into(),
            bitcoin_cli: None,
            bitcoin_datadir: None,
            bitcoin_port: None,
            base_endpoint: None,
            base_identity: None,
            base_address: None,
            eth_endpoint: None,
            eth_identity: None,
            eth_address: None,
            confirmations: 1,
            public_profile: None,
            engine_directory: None,
            engine_keyring: None,
            actor_socket: Some(root.join("absent.sock")),
        };
        let state = ActorState {
            signing: Secret::from_bytes([1; 32]),
            bitcoin: Secret::from_bytes([3; 32]),
            eth_signing: None,
            secret: Some(Secret::from_bytes([7; 32])),
            salt: Some(Secret::from_bytes([8; 32])),
            quote: Some(quote.clone()),
            nonce: [9; 32],
        };
        let journal = EncryptedJournal::create(
            &root.join("private"),
            &root.join("keyring"),
            &serde_json::to_vec(&state).unwrap(),
        )
        .unwrap();
        drop(journal);
        let config_path = root.join("config.json");
        write(&config_path, &config).unwrap();
        let operation = |action: &str| Operation {
            action: action.into(),
            request: None,
            output: None,
            intent: None,
            transaction: None,
            fault: None,
        };
        assert_eq!(
            run(&config_path, operation("list")).unwrap()["swaps"],
            json!([])
        );
        assert!(!root.join("engine").exists());
        drop(
            SwapEngine::create(
                &root.join("engine"),
                &root.join("engine-keyring"),
                policy(&quote.terms),
            )
            .unwrap(),
        );
        assert_eq!(
            run(&config_path, operation("list")).unwrap()["swaps"],
            json!([])
        );
        assert!(run(&config_path, operation("status")).is_err());
        assert!(!config.run.exists());
        assert!(!config.actor_socket.unwrap().exists());
        fs::remove_dir_all(&root).unwrap();
    }

    #[test]
    fn public_fee_capabilities_preserve_large_integer_precision() {
        let c = SignerCapabilities {
            reference: SignerRef {
                provider: "local-anvil-unlocked".into(),
                key_reference: "0x0000000000000000000000000000000000000001".into(),
                scheme: SignerScheme::EvmTransaction,
            },
            actions: vec![Action::ClaimExternal],
            max_fee: 5_000_000_000_000_000,
            available_fee_reserve: u128::MAX,
        };
        let encoded = serde_json::to_vec(&public_capabilities(&c)).unwrap();
        let value: Value = serde_json::from_slice(&encoded).unwrap();
        assert_eq!(value["available_fee_reserve"], u128::MAX.to_string());
        assert_eq!(value["max_fee"], "5000000000000000");
        assert_eq!(value["actions"], json!(["ClaimExternal"]));
    }

    pub(super) fn generated_quote(btc: bool) -> SignedAgreement {
        let cec = SigningKey::from_bytes(&[1; 32]);
        let external = SigningKey::from_bytes(&[2; 32]);
        let now = 1_800_000_000;
        let ext = now + 900;
        let end = now + 1800;
        let deadlines = local_deadlines(btc, ext, end).unwrap();
        let quote = Agreement {
            schema: 1,
            protocol: 1,
            cec_genesis: [3; 32],
            cec_network: [4; 32],
            cec_configuration: [5; 32],
            native_suite: 1,
            native_profile: [6; 32],
            external: if btc {
                ExternalNetwork::Bitcoin {
                    genesis: [7; 32],
                    script_template: [8; 32],
                }
            } else {
                ExternalNetwork::BaseUsdc {
                    chain_id: 31337,
                    token: [7; 20],
                    contract: [8; 20],
                    bytecode: [9; 32],
                    template: [10; 32],
                }
            },
            cec_gross: 100,
            cec_min_receive: 99,
            external_gross: 1_000_000,
            external_min_receive: 999_000,
            fees: FeePolicy {
                cec_native_fee: 1,
                external_funding_max: 1000,
                external_claim_max: 1000,
                external_refund_max: 1000,
                external_withdrawal_max: 0,
                cec_payer: Role::CecContributor,
                external_payer: Role::ExternalContributor,
            },
            cec_claim_destination: vec![11; 43],
            cec_refund_destination: vec![12; 43],
            external_claim_destination: vec![13; 20],
            external_refund_destination: vec![14; 20],
            hashlock: [15; 32],
            cec_expiry: end,
            cec_activation_cutoff: deadlines.latest_new_exposure,
            cec_minimum_remaining: 900,
            cec_fee_policy: [16; 32],
            external_expiry: ext,
            quote_expiry: deadlines.latest_new_exposure,
            confirmation_policy: [17; 32],
            deadlines,
            nonce: [18; 32],
            cec_identity: cec.verifying_key().to_bytes(),
            external_identity: external.verifying_key().to_bytes(),
            adapter_version: 1,
        };
        SignedAgreement::sign(quote, &cec, &external).unwrap()
    }

    fn verify_generated_envelope(btc: bool) {
        let quote = generated_quote(btc);
        quote.verify().unwrap();
        let a = &quote.terms;
        let skew = 2 * a.deadlines.clock_uncertainty;
        assert_eq!(a.deadlines.cec_refund_earliest, a.cec_expiry - skew);
        assert_eq!(
            a.deadlines.external_refund_earliest,
            a.external_expiry + u64::from(btc) - skew
        );
        let mut old = a.clone();
        old.deadlines.cec_refund_earliest = old.cec_expiry - old.deadlines.clock_uncertainty;
        assert!(matches!(
            old.validate(),
            Err(cec_swap_core::Error::Deadline)
        ));
        let mut unsafe_cutoff = a.clone();
        unsafe_cutoff.deadlines.latest_new_exposure =
            unsafe_cutoff.deadlines.external_refund_earliest
                - unsafe_cutoff.deadlines.external_claim_budget
                - unsafe_cutoff.deadlines.safety_margin;
        assert!(matches!(
            unsafe_cutoff.validate(),
            Err(cec_swap_core::Error::Deadline)
        ));
    }

    #[test]
    fn generated_btc_quote_respects_double_clock_uncertainty() {
        verify_generated_envelope(true);
    }
    #[test]
    fn generated_base_quote_respects_double_clock_uncertainty() {
        verify_generated_envelope(false);
    }
}
