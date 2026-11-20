//! Fresh disposable NAM genesis for native component callers.

use cec_abci::genesis::EngineAppState;
use cec_crypto::NativeCrypto;
use cec_ledger::{InitializationTrust, Ledger};
use cec_nam::{
    fees::{ResourcePolicy, ResourceUsage},
    genesis,
    note::{FieldBytes, NATIVE},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
use cec_wallet::wallet_recovery_package::portable::random_package_id;
use ed25519_dalek::SigningKey;
use libp2p_identity::Keypair;
use serde_json::json;
use std::{path::Path, sync::Arc};

type Id = [u8; 32];

fn random() -> Id {
    random_package_id().unwrap()
}

pub(super) struct Generated {
    pub artifacts: Arc<Artifacts>,
    pub ledger: Ledger,
    pub trust: InitializationTrust,
    pub state: EngineAppState,
    pub native: [SigningKey; 4],
}

pub(super) fn fixture_token(asset: Id, issuer: Id, issued: u64) -> TokenRecord {
    TokenRecord {
        asset,
        precision: 2,
        issuer,
        policy: SupplyPolicy::LifetimeCap(issued.into()),
        lifetime_issued: issued.into(),
        burned: 0,
        authority_nonce: 0,
    }
}

pub(super) fn generate(owner: Id, token: Id) -> Generated {
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let policy = ResourcePolicy {
        weights: ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 1_048_576,
        max_work: 2_000_000,
    };
    let admission = SigningKey::from_bytes(&random()).verifying_key().to_bytes();
    let bootstrap = Bootstrap {
        network: random(),
        native_precision: 0,
        admission_key: admission,
    }
    .encode()
    .unwrap();
    let registry = supply::encode_registry(
        &NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        },
        &[fixture_token(token, admission, 1400)],
    )
    .unwrap();
    let owner = FieldBytes::new(owner).unwrap();
    let remainder = FieldBytes::new(cec_wallet::nam_owner_from_seed(&random()).unwrap()).unwrap();
    let allocations = supply::encode_allocations(&[
        Allocation {
            asset: NATIVE,
            ordinal: 0,
            amount: 1000,
            owner,
        },
        Allocation {
            asset: NATIVE,
            ordinal: 1,
            amount: u64::try_from(supply::GENESIS_CEC).unwrap() - 1000,
            owner: remainder,
        },
        Allocation {
            asset: token,
            ordinal: 0,
            amount: 1400,
            owner,
        },
    ])
    .unwrap();
    let bytes = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let genesis_trust = genesis::Trust {
        artifact: genesis::artifact_identity(&bytes),
        proof: artifacts.identity(),
        policy: policy.id().unwrap(),
    };
    let native: [SigningKey; 4] = std::array::from_fn(|_| SigningKey::from_bytes(&random()));
    let roster = native.iter().map(|key| json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&random()).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(key.verifying_key().to_bytes()),"transport_peer_id":Keypair::ed25519_from_bytes(random()).unwrap().public().to_peer_id().to_string()})).collect::<Vec<_>>();
    let descriptor = cec_core::cj::encode(&json!({"schema_version":"cec-network-nam-v1","genesis_artifact":hex::encode(genesis_trust.artifact),"profile_id":hex::encode(artifacts.identity()),"roster":roster,"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()}})).unwrap();
    let trust = InitializationTrust {
        genesis: genesis_trust,
        descriptor: cec_ledger::descriptor_digest(&descriptor),
    };
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        artifacts.clone(),
        &descriptor,
        &bytes,
        &trust,
    )
    .unwrap();
    let state = EngineAppState {
        network_descriptor: descriptor,
        nam_genesis: bytes,
        config_hash: ledger.context().config,
    };
    Generated {
        artifacts,
        ledger,
        trust,
        state,
        native,
    }
}

pub(super) fn write_profile(profile: &Path, generated: &Generated, put: impl Fn(&Path, &[u8])) {
    let Generated {
        trust, artifacts, ..
    } = generated;
    put(&profile.join("initialization-trust.json"), &serde_json::to_vec(&json!({"schema":"cec-nam-initialization-trust-v1", "genesis_artifact":hex::encode(trust.genesis.artifact), "proof":hex::encode(trust.genesis.proof), "policy":hex::encode(trust.genesis.policy), "descriptor":hex::encode(trust.descriptor)})).unwrap());
    put(
        &profile.join("nam-parameters.bin"),
        artifacts.parameter_bytes(),
    );
    put(
        &profile.join("nam-verifier.bin"),
        artifacts.verifier_bytes(),
    );
    put(
        &profile.join("Cargo.lock"),
        include_bytes!("../../../../Cargo.lock"),
    );
}
