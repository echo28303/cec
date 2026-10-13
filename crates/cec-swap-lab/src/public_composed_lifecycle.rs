//! Original maintained LAB actor lifecycle for local composed qualification.
//! Actor material exists before the agreement and is retained from init through
//! signing, acceptance and recovery. The public command's execution gate stays
//! closed; these helpers exist only in the explicit local test target.
#![cfg(all(test, feature = "local-fault-tests"))]

use super::{
    ActorConfig, ActorState, PublicActor, PublicExecutionProfile, Result, check, commit,
    generate_actor_state, initialize_actor_material, public_composed_evm::LocalEvm,
    public_composed_native::NativeHandle, read, state, write,
};
use cec_swap_core::{
    Hash, Secret,
    quote::verify_imported,
    terms::{Role, SignedAgreement},
};
use cec_swap_eth::{
    Identity, code_hash, public_evidence::DeploymentPins, public_rpc::RpcTransport,
};
use ed25519_dalek::SigningKey;
use std::path::{Path, PathBuf};
use zeroize::Zeroizing;

pub(super) struct Lifecycle {
    original: [ActorState; 2],
    configs: [Option<ActorConfig>; 2],
    config_paths: [Option<PathBuf>; 2],
}

impl Lifecycle {
    pub(super) fn fresh() -> Result<Self> {
        Ok(Self {
            original: [
                generate_actor_state(Role::CecContributor, "eth")?,
                generate_actor_state(Role::ExternalContributor, "eth")?,
            ],
            configs: [None, None],
            config_paths: [None, None],
        })
    }
    pub(super) fn evm_keys(&self) -> Result<[Zeroizing<[u8; 32]>; 2]> {
        Ok([
            Zeroizing::new(
                *self.original[0]
                    .eth_signing
                    .as_ref()
                    .ok_or("COMPOSED_LAB_EOA_KEY")?
                    .as_bytes(),
            ),
            Zeroizing::new(
                *self.original[1]
                    .eth_signing
                    .as_ref()
                    .ok_or("COMPOSED_LAB_EOA_KEY")?
                    .as_bytes(),
            ),
        ])
    }
    pub(super) fn identity_signing_key(&self, role: Role) -> SigningKey {
        SigningKey::from_bytes(self.original[index(role)].signing.as_bytes())
    }
    pub(super) fn secret(&self) -> Result<Secret> {
        Ok(self.original[0]
            .secret
            .clone()
            .ok_or("COMPOSED_LAB_SECRET")?)
    }
    pub(super) fn salt(&self) -> Result<Secret> {
        Ok(self.original[0].salt.clone().ok_or("COMPOSED_LAB_SALT")?)
    }
    pub(super) fn nonce(&self) -> Hash {
        self.original[0].nonce
    }
    pub(super) fn config(&self, role: Role) -> Result<&ActorConfig> {
        self.configs[index(role)]
            .as_ref()
            .ok_or_else(|| "COMPOSED_LAB_NOT_INITIALIZED".into())
    }
    pub(super) fn config_path(&self, role: Role) -> Result<&Path> {
        self.config_paths[index(role)]
            .as_deref()
            .ok_or_else(|| "COMPOSED_LAB_NOT_INITIALIZED".into())
    }
    pub(super) fn initialize(&mut self, chain: &NativeHandle, evm: &LocalEvm) -> Result<()> {
        check(
            self.configs.iter().all(Option::is_none),
            "COMPOSED_LAB_ALREADY_INITIALIZED",
        )?;
        let pins = evm.pins();
        let endpoint = evm
            .rpc()
            .qualification_endpoint()
            .ok_or("COMPOSED_LAB_LOOPBACK")?;
        let mut peers = Vec::new();
        for role in [Role::CecContributor, Role::ExternalContributor] {
            let i = index(role);
            let native = chain.borrow().role(role).clone();
            let name = if i == 0 { "A" } else { "B" };
            check(
                native.wallet == native.root.join("wallets").join(name)
                    && native.keyring == native.root.join("keyrings").join(name)
                    && native.config == native.root.join(format!("swap-wallet-{name}.json")),
                "COMPOSED_LAB_NATIVE_LAYOUT",
            )?;
            let key = self.original[i]
                .eth_signing
                .as_ref()
                .ok_or("COMPOSED_LAB_EOA_KEY")?;
            let address = cec_swap_base::transaction::address_for_key(key.as_bytes())?;
            check(
                address == evm.role_address(role),
                "COMPOSED_LAB_EOA_OWNERSHIP",
            )?;
            let raw = cec_wallet::address::decode_address(
                &native.address,
                &chain.borrow().ledger.context().network,
            )?
            .to_raw_address_bytes()
            .to_vec();
            let config = ActorConfig {
                run: native.root.clone(),
                wallet_configuration: None,
                directory: native.root.join("actor"),
                role,
                pair: "eth".into(),
                bitcoin_cli: None,
                bitcoin_datadir: None,
                bitcoin_port: None,
                base_endpoint: None,
                base_identity: None,
                base_address: None,
                eth_endpoint: Some(endpoint),
                eth_identity: Some(public_candidate_identity(&pins)?),
                eth_address: Some(address),
                confirmations: 1,
                public_profile: Some(PublicExecutionProfile::Sepolia),
                engine_directory: Some(native.root.join("public-engine")),
                engine_keyring: Some(native.root.join("public-engine-keyring")),
                actor_socket: None,
            };
            let public = initialize_actor_material(&config, &self.original[i], raw)?;
            let config_path = native.root.join("actor-config.json");
            write(&config_path, &config)?;
            self.configs[i] = Some(config);
            self.config_paths[i] = Some(config_path);
            peers.push(public);
        }
        // Both original public identities and native recipients precede the
        // offer. Each role retains the same actual peer metadata for recovery.
        for role in [Role::CecContributor, Role::ExternalContributor] {
            write(&self.config(role)?.run.join("swap-peers.json"), &peers)?;
        }
        Ok(())
    }
    pub(super) fn persist_quote(&mut self, quote: &SignedAgreement) -> Result<()> {
        quote.verify()?;
        check(
            quote.terms.nonce == self.nonce() && quote.terms.hashlock == self.secret()?.hashlock(),
            "COMPOSED_LAB_ORIGINAL_OFFER",
        )?;
        let salt = self.salt()?;
        for role in [Role::CecContributor, Role::ExternalContributor] {
            let i = index(role);
            let config = self.config(role)?;
            let public: PublicActor = read(&config.directory.join("public.json"))?;
            let own = self.identity_signing_key(role).verifying_key().to_bytes();
            check(public.identity == own, "COMPOSED_LAB_ORIGINAL_IDENTITY")?;
            verify_imported(quote, role, own)?;
            let address = config.eth_address.ok_or("COMPOSED_LAB_EOA_ADDRESS")?;
            check(
                match role {
                    Role::CecContributor => {
                        quote.terms.cec_refund_destination == public.receiver
                            && quote.terms.external_claim_destination == address.to_vec()
                    }
                    Role::ExternalContributor => {
                        quote.terms.cec_claim_destination == public.receiver
                            && quote.terms.external_refund_destination == address.to_vec()
                    }
                },
                "COMPOSED_LAB_ORIGINAL_PAYOUT",
            )?;
            let (mut journal, mut retained) = state(config)?;
            check(
                retained.quote.is_none()
                    && retained.signing.as_bytes() == self.original[i].signing.as_bytes()
                    && retained.eth_signing.as_ref().map(Secret::as_bytes)
                        == self.original[i].eth_signing.as_ref().map(Secret::as_bytes),
                "COMPOSED_LAB_ORIGINAL_PRIVATE_STATE",
            )?;
            retained.quote = Some(quote.clone());
            retained.salt = Some(salt.clone());
            commit(&mut journal, &retained)?;
            self.original[i] = retained;
        }
        Ok(())
    }
}
fn index(role: Role) -> usize {
    match role {
        Role::CecContributor => 0,
        Role::ExternalContributor => 1,
    }
}

// `local_fixture` selects the older chain-31337 identity/write route; it does
// not describe the physical RPC location. The composed transport remains owned
// loopback Anvil with synthetic Sepolia pins/finality, while the identity must
// retain the same public-candidate interpretation as ordinary recovery.
fn public_candidate_identity(pins: &DeploymentPins) -> Result<Identity> {
    pins.validate()?;
    Ok(Identity {
        chain: pins.chain,
        genesis: pins.genesis,
        escrow: pins.escrow,
        escrow_code_hash: code_hash(&pins.runtime),
        local_fixture: false,
    })
}

#[test]
fn public_candidate_identity_preflight_preserves_pins_and_disabled_write_routes() -> Result<()> {
    use cec_swap_core::{Error, public_policy};
    let artifact: serde_json::Value = serde_json::from_str(include_str!(
        "../../../contracts/native-eth-swap/artifacts/NativeEthSwap.bytecode.json"
    ))?;
    let bytes = |field: &str| -> Result<Vec<u8>> {
        Ok(hex::decode(
            artifact[field]
                .as_str()
                .ok_or("COMPOSED_LAB_ARTIFACT")?
                .strip_prefix("0x")
                .ok_or("COMPOSED_LAB_ARTIFACT")?,
        )?)
    };
    let pins = DeploymentPins {
        chain: public_policy::CHAIN_ID,
        genesis: public_policy::GENESIS,
        escrow: [1; 20],
        deployment_transaction: [2; 32],
        deployment: cec_swap_eth::Header {
            number: 1,
            hash: [3; 32],
            parent: public_policy::GENESIS,
            timestamp: 1,
        },
        creation_input: bytes("creation")?,
        creation_value: 0,
        runtime: bytes("runtime")?,
        build_provenance: super::digest(include_bytes!(
            "../../../contracts/native-eth-swap/artifacts/build-provenance.json"
        )),
    };
    let identity = public_candidate_identity(&pins)?;
    assert_eq!(identity.chain, public_policy::CHAIN_ID);
    assert_eq!(identity.genesis, public_policy::GENESIS);
    assert_eq!(identity.escrow, pins.escrow);
    assert_eq!(identity.escrow_code_hash, public_policy::RUNTIME_HASH);
    assert!(!identity.local_fixture);
    candidate_actor_lane_preflight(&identity)?;
    assert!(matches!(
        identity.validate(),
        Err(Error::ProductionDisabled)
    ));
    assert!(matches!(
        identity.permit_write(),
        Err(Error::ProductionDisabled)
    ));
    assert!(matches!(pins.activate(), Err(Error::ProductionDisabled)));
    for field in ["chain", "genesis", "runtime"] {
        let mut wrong = pins.clone();
        match field {
            "chain" => wrong.chain = cec_swap_eth::LOCAL_CHAIN,
            "genesis" => wrong.genesis[0] ^= 1,
            "runtime" => wrong.runtime[0] ^= 1,
            _ => unreachable!(),
        }
        assert!(public_candidate_identity(&wrong).is_err(), "{field}");
    }
    Ok(())
}

fn candidate_actor_lane_preflight(identity: &Identity) -> Result<()> {
    use cec_swap_core::{
        public_policy,
        terms::{Agreement, ExternalNetwork, FeePolicy},
    };
    // Actual fresh identity keys and a signed agreement exercise the unchanged
    // ordinary recovery guard without native processes, files or RPC traffic.
    let lifecycle = Lifecycle::fresh()?;
    let keys = [
        lifecycle.identity_signing_key(Role::CecContributor),
        lifecycle.identity_signing_key(Role::ExternalContributor),
    ];
    let addresses = [
        cec_swap_base::transaction::address_for_key(
            lifecycle.original[0]
                .eth_signing
                .as_ref()
                .unwrap()
                .as_bytes(),
        )?,
        cec_swap_base::transaction::address_for_key(
            lifecycle.original[1]
                .eth_signing
                .as_ref()
                .unwrap()
                .as_bytes(),
        )?,
    ];
    let profile = public_policy::deadline_profile(1)?;
    let fees = public_policy::PolicyVersion::V1_1.action_fee();
    let terms = Agreement {
        schema: 2,
        protocol: 1,
        cec_genesis: [1; 32],
        cec_network: [2; 32],
        cec_configuration: [3; 32],
        native_suite: 1,
        native_profile: [4; 32],
        external: ExternalNetwork::EthereumEth {
            chain_id: identity.chain,
            genesis: identity.genesis,
            contract: identity.escrow,
            bytecode: identity.escrow_code_hash,
            template: cec_swap_eth::domain(),
        },
        cec_gross: 100,
        cec_min_receive: 99,
        external_gross: 1000,
        external_min_receive: 1000,
        fees: FeePolicy {
            cec_native_fee: 1,
            external_funding_max: fees[0],
            external_claim_max: fees[1],
            external_refund_max: fees[2],
            external_withdrawal_max: fees[3],
            cec_payer: Role::CecContributor,
            external_payer: Role::ExternalContributor,
        },
        cec_claim_destination: vec![7; 43],
        cec_refund_destination: vec![8; 43],
        external_claim_destination: addresses[0].to_vec(),
        external_refund_destination: addresses[1].to_vec(),
        hashlock: lifecycle.secret()?.hashlock(),
        cec_expiry: profile.cec_expiry,
        cec_activation_cutoff: profile.activation,
        cec_minimum_remaining: profile.minimum_remaining,
        cec_fee_policy: [12; 32],
        external_expiry: profile.external_expiry,
        quote_expiry: profile.activation,
        confirmation_policy: public_policy::PolicyVersion::V1_1.digest(),
        deadlines: profile.deadlines,
        nonce: lifecycle.nonce(),
        cec_identity: keys[0].verifying_key().to_bytes(),
        external_identity: keys[1].verifying_key().to_bytes(),
        adapter_version: 1,
    };
    let quote = SignedAgreement::sign(terms, &keys[0], &keys[1])?;
    quote.verify()?;
    for role in [Role::CecContributor, Role::ExternalContributor] {
        let i = index(role);
        let config = ActorConfig {
            run: PathBuf::from("/unused-composed-identity-preflight"),
            wallet_configuration: None,
            directory: PathBuf::from("/unused-composed-identity-preflight/actor"),
            role,
            pair: "eth".into(),
            bitcoin_cli: None,
            bitcoin_datadir: None,
            bitcoin_port: None,
            base_endpoint: None,
            base_identity: None,
            base_address: None,
            eth_endpoint: Some("127.0.0.1:1".parse()?),
            eth_identity: Some(identity.clone()),
            eth_address: Some(addresses[i]),
            confirmations: 1,
            public_profile: Some(PublicExecutionProfile::Sepolia),
            engine_directory: None,
            engine_keyring: None,
            actor_socket: None,
        };
        let mut actor = lifecycle.original[i].clone();
        actor.quote = Some(quote.clone());
        let public = PublicActor {
            role,
            identity: keys[i].verifying_key().to_bytes(),
            receiver: if i == 0 { vec![8; 43] } else { vec![7; 43] },
            bitcoin_key: vec![],
            base_address: None,
            eth_address: Some(addresses[i]),
        };
        super::recovery_bundle::check_actor_lane(&config, &actor, &public)?;
        for field in ["local_fixture", "chain", "genesis", "runtime"] {
            let mut wrong = config.clone();
            let identity = wrong.eth_identity.as_mut().unwrap();
            match field {
                "local_fixture" => identity.local_fixture = true,
                "chain" => identity.chain = cec_swap_eth::LOCAL_CHAIN,
                "genesis" => identity.genesis[0] ^= 1,
                "runtime" => identity.escrow_code_hash[0] ^= 1,
                _ => unreachable!(),
            }
            let error =
                super::recovery_bundle::check_actor_lane(&wrong, &actor, &public).unwrap_err();
            assert_eq!(error.to_string(), "PUBLIC_RECOVERY_NETWORK", "{field}");
        }
    }
    Ok(())
}
