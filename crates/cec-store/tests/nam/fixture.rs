//! Genuine NAM core composition over public synthetic allocations and identities.
//! Synthetic engine hashes authorize this isolated core fixture only; no network
//! admission, owner-runtime journey, or validator distribution is exercised.
pub(crate) use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, Reader, put_bytes},
};
pub(crate) use cec_crypto::{CryptoError, NativeCrypto};
pub(crate) use cec_ledger::{
    BlockContext, FeeHolding, InitializationTrust, Ledger,
    paged_state::{PagedLedger, PagedStateDescriptor},
    state_view::StateView,
};
pub(crate) use cec_nam::{
    Id,
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis, Trust},
    genesis_partition::{self as gp, AllocationClass, AllocationKey, Role},
    note::{self, FieldBytes, NATIVE, Opening},
    operation::{Candidate, Kind},
    proof::{Artifacts, Prover, SpendWitness, TransferKind, Verifier},
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply, SupplyPolicy, TokenRecord},
};
pub(crate) use cec_store::{
    ArtifactKind, DurableWriter, ProvisionedIdentity, StoreError, WriterConfig,
};
pub(crate) use ed25519_dalek::{Signer, SigningKey};
pub(crate) use libp2p_identity::Keypair;
pub(crate) use serde_json::json;
pub(crate) use std::{os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc};

pub(crate) const A: Id = [1; 32];
pub(crate) const B: Id = [2; 32];
pub(crate) const SECRETS: [u64; 8] = [11, 77, 88, 11, 44, 44, 11, 44];
pub(crate) fn field(value: u64) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    FieldBytes::new(bytes).unwrap()
}
pub(crate) fn owner(secret: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(field(secret).field()).unwrap())
}
pub(crate) fn output(asset: Id, amount: u64, secret: u64) -> Opening {
    Opening::new(asset, amount, owner(secret)).unwrap()
}
pub(crate) fn block(height: u64) -> BlockContext {
    let mut engine = [91; 32];
    engine[..8].copy_from_slice(&height.to_le_bytes());
    BlockContext {
        height,
        time: None,
        engine_hash: Some(engine),
    }
}
pub(crate) struct Directory(pub(crate) PathBuf);
impl Directory {
    pub(crate) fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cec-nam-s05-{}", std::process::id()));
        // Refuse to reuse any predecessor private or failed-test state.
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for Directory {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!("retaining failed NAM core fixture at {}", self.0.display());
            return;
        }
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
pub(crate) struct Fixture {
    pub(crate) artifacts: Arc<Artifacts>,
    pub(crate) prover: Prover,
    pub(crate) genesis: Genesis,
    pub(crate) genesis_bytes: Vec<u8>,
    pub(crate) trust: InitializationTrust,
    pub(crate) descriptor: Vec<u8>,
}
impl Fixture {
    pub(crate) fn new(writer_key: Id) -> Self {
        Self::new_with_artifacts(writer_key, Arc::new(Artifacts::derive().unwrap()))
    }
    pub(crate) fn new_with_artifacts(writer_key: Id, artifacts: Arc<Artifacts>) -> Self {
        let prover = Prover::new(artifacts.clone()).unwrap();
        // Explicit bounded test policy; these weights are not economic calibration.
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
        let admission = SigningKey::from_bytes(&[41; 32]).verifying_key().to_bytes();
        let bootstrap = Bootstrap {
            network: [9; 32],
            native_precision: 0,
            admission_key: admission,
        }
        .encode()
        .unwrap();
        let native = NativeSupply {
            precision: 0,
            genesis_issued: supply::GENESIS_CEC,
            future_issued: 0,
            burned: 0,
            eligible_rewards: 0,
        };
        let tokens = [
            TokenRecord {
                asset: A,
                precision: 0,
                issuer: admission,
                policy: SupplyPolicy::LifetimeCap(2000),
                lifetime_issued: 1400,
                burned: 0,
                authority_nonce: 0,
            },
            TokenRecord {
                asset: B,
                precision: 0,
                issuer: admission,
                policy: SupplyPolicy::IssuerManaged,
                lifetime_issued: 1800,
                burned: 0,
                authority_nonce: 0,
            },
        ];
        let declarations = [
            (NATIVE, 0, 1000),
            (NATIVE, 1, 100),
            (
                NATIVE,
                2,
                u64::try_from(supply::GENESIS_CEC).unwrap() - 1100,
            ),
            (A, 0, 700),
            (A, 1, 300),
            (A, 2, 400),
            (B, 0, 900),
            (B, 1, 900),
        ];
        let allocations = declarations
            .iter()
            .enumerate()
            .map(|(i, &(asset, ordinal, amount))| Allocation {
                asset,
                ordinal,
                amount,
                owner: owner(SECRETS[i]),
            })
            .collect::<Vec<_>>();
        let registry = supply::encode_registry(&native, &tokens).unwrap();
        let allocations = supply::encode_allocations(&allocations).unwrap();
        let config = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        };
        let genesis_bytes =
            genesis::build(&config, artifacts.identity(), policy.id().unwrap()).unwrap();
        assert_eq!(
            genesis_bytes,
            genesis::build(&config, artifacts.identity(), policy.id().unwrap()).unwrap()
        );
        Self::complete(writer_key, artifacts, prover, genesis_bytes, policy)
    }
    pub(crate) fn complete(
        writer_key: Id,
        artifacts: Arc<Artifacts>,
        prover: Prover,
        genesis_bytes: Vec<u8>,
        policy: ResourcePolicy,
    ) -> Self {
        let trust = Trust {
            artifact: genesis::artifact_identity(&genesis_bytes),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        // The test harness appoints this exact complete fixture as its trust anchor.
        let genesis = Genesis::authenticate(&genesis_bytes, &trust).unwrap();
        let roster = (0..4u8).map(|i|json!({
            "cec_public_key_hex":hex::encode(if i==3 {writer_key} else {SigningKey::from_bytes(&[i+1;32]).verifying_key().to_bytes()}),
            "comet_public_key_hex":hex::encode(SigningKey::from_bytes(&[i+5;32]).verifying_key().to_bytes()),
            "transport_peer_id":Keypair::ed25519_from_bytes([i+21;32]).unwrap().public().to_peer_id().to_string()
        })).collect::<Vec<_>>();
        let descriptor = cj::encode(&json!({
            "schema_version":"cec-network-nam-v1", "genesis_artifact":hex::encode(trust.artifact),
            "profile_id":hex::encode(artifacts.identity()),"roster":roster,
            "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,
                "max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
            "resource_policy":{"weights":[policy.weights.public_bytes,policy.weights.decode_items,
                policy.weights.monetary_proofs,policy.weights.auth_signatures,policy.weights.state_queries,
                policy.weights.nullifier_writes,policy.weights.output_appends],"max_public_bytes":policy.max_public_bytes,
                "max_work":policy.max_work.to_string()}
        })).unwrap();
        let trust = InitializationTrust {
            genesis: trust,
            descriptor: cec_ledger::descriptor_digest(&descriptor),
        };
        Self {
            artifacts,
            prover,
            genesis,
            genesis_bytes,
            trust,
            descriptor,
        }
    }
    pub(crate) fn ledger(&self, crypto: &NativeCrypto) -> Ledger {
        Ledger::initialize_nam(
            crypto,
            self.artifacts.clone(),
            &self.descriptor,
            &self.genesis_bytes,
            &self.trust,
        )
        .unwrap()
    }
    pub(crate) fn reopen(&self, directory: &Directory, head: &PagedStateDescriptor) -> PagedLedger {
        PagedLedger::open_nam(
            &directory.0.join("pages"),
            &self.descriptor,
            &self.genesis_bytes,
            &self.trust,
            self.artifacts.clone(),
            head,
        )
        .unwrap()
    }
}
pub(crate) fn installed_spends(
    ledger: &Ledger,
    genesis: &Genesis,
    positions: &[usize],
) -> Vec<SpendWitness> {
    positions
        .iter()
        .map(|&position| {
            let opening = genesis.opening(position).unwrap();
            assert_eq!(
                ledger.commitments()[position],
                opening.commitment().unwrap().bytes()
            );
            let path = ledger.tree().nam_witness(position as u64).unwrap();
            assert_eq!(
                path.root(opening.commitment().unwrap()).bytes(),
                ledger.root()
            );
            SpendWitness::new(opening, field(SECRETS[position]).field(), path).unwrap()
        })
        .collect()
}
