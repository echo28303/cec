//! Genuine NAM core composition over public synthetic allocations and identities.
//! Synthetic engine hashes authorize this isolated core fixture only; no network
//! admission, owner-runtime journey, or validator distribution is exercised.
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, Reader, put_bytes},
};
use cec_crypto::{CryptoError, NativeCrypto};
use cec_ledger::{
    BlockContext, FeeHolding, InitializationTrust, Ledger,
    paged_state::{PagedLedger, PagedStateDescriptor},
    state_view::StateView,
};
use cec_nam::{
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
use cec_store::{ArtifactKind, DurableWriter, ProvisionedIdentity, StoreError, WriterConfig};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use serde_json::json;
use std::{os::unix::fs::DirBuilderExt, path::PathBuf, sync::Arc};

const A: Id = [1; 32];
const B: Id = [2; 32];
const SECRETS: [u64; 8] = [11, 77, 88, 11, 44, 44, 11, 44];
fn field(value: u64) -> FieldBytes {
    let mut bytes = [0; 32];
    bytes[..8].copy_from_slice(&value.to_le_bytes());
    FieldBytes::new(bytes).unwrap()
}
fn owner(secret: u64) -> FieldBytes {
    FieldBytes::from_field(note::owner(field(secret).field()).unwrap())
}
fn output(asset: Id, amount: u64, secret: u64) -> Opening {
    Opening::new(asset, amount, owner(secret)).unwrap()
}
fn block(height: u64) -> BlockContext {
    let mut engine = [91; 32];
    engine[..8].copy_from_slice(&height.to_le_bytes());
    BlockContext {
        height,
        time: None,
        engine_hash: Some(engine),
    }
}
struct Directory(PathBuf);
impl Directory {
    fn new() -> Self {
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
    fn new(writer_key: Id) -> Self {
        Self::new_with_artifacts(writer_key, Arc::new(Artifacts::derive().unwrap()))
    }
    fn new_with_artifacts(writer_key: Id, artifacts: Arc<Artifacts>) -> Self {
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
    fn complete(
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
    fn reopen(&self, directory: &Directory, head: &PagedStateDescriptor) -> PagedLedger {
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
fn entry(ledger: &Ledger, bytes: &[u8]) -> Vec<u8> {
    let tx = Candidate::decode(bytes).unwrap().identity().unwrap();
    let cert = |phase| {
        let votes = [0u8, 1, 2]
            .iter()
            .map(|&i| Vote {
                phase,
                tx,
                signer: u32::from(i),
                signature: SigningKey::from_bytes(&[i + 1; 32])
                    .sign(&ledger.context().statement(phase, tx))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &ledger.context(),
            ledger.descriptor().roster(),
            phase,
            tx,
            &votes,
        )
        .unwrap()
    };
    let receipt = Receipt::encode_selected(
        bytes,
        &cert(Phase::Reserve),
        &cert(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
fn installed_spends(ledger: &Ledger, genesis: &Genesis, positions: &[usize]) -> Vec<SpendWitness> {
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
fn assert_same(memory: &Ledger, paged: &mut PagedLedger) {
    assert_eq!(memory.height(), paged.height());
    assert_eq!(memory.state_hash(), paged.state_hash());
    assert_eq!(memory.root(), paged.root());
    assert_eq!(memory.tree_size(), paged.tree_size());
    assert_eq!(memory.collected_fees(), paged.collected_fees());
    assert_eq!(memory.context(), paged.context());
    assert_eq!(
        memory.registry().encode().unwrap(),
        paged.registry().unwrap().encode().unwrap()
    );
    assert_eq!(memory.genesis_rights_bytes(), paged.genesis_rights_bytes());
    assert_eq!(
        memory.genesis_rights_digest(),
        paged.genesis_rights_digest()
    );
    let summary = StateView::summary(paged);
    assert_eq!(summary.spent_count, memory.spends().len() as u64);
    assert_eq!(summary.applied_count, memory.applied().len() as u64);
    assert_eq!(summary.root_count, memory.accepted_roots().len() as u64);
    assert_eq!(summary.issued, memory.issued());
    assert_eq!(summary.fees, memory.collected_fees());

    assert_eq!(
        memory.descriptor().nam_genesis().bytes(),
        paged.nam_genesis().bytes()
    );
    assert_eq!(
        memory
            .descriptor()
            .nam_genesis()
            .registry()
            .encode_records()
            .unwrap(),
        paged.nam_genesis().registry().encode_records().unwrap()
    );
    for (i, cm) in memory.commitments().iter().enumerate() {
        assert_eq!(*cm, paged.commitment(i as u64).unwrap());
        let path = paged.nam_witness(i as u64).unwrap();
        assert_eq!(
            path.root(FieldBytes::new(*cm).unwrap()).bytes(),
            memory.root()
        );
    }
    for (nf, tx) in memory.spends().iter() {
        assert_eq!(StateView::spend(paged, nf).unwrap(), Some(*tx));
    }
    for (tx, position) in memory.applied().iter() {
        assert_eq!(StateView::applied(paged, tx).unwrap(), Some(*position));
    }
    for (i, root) in memory.accepted_roots().iter().enumerate() {
        assert_eq!(*root, paged.root_at(i as u64).unwrap());
        assert!(StateView::accepted_root(paged, root).unwrap());
    }
    for (i, committed) in memory.committed_payments().iter().enumerate() {
        let row = paged.payment(i as u64).unwrap();
        let checked = committed.payment();
        assert_eq!(
            (row.height, row.index, row.first_position, row.tx),
            (
                committed.height(),
                committed.index(),
                committed.first_position(),
                *checked.tx_id()
            )
        );
        assert_eq!(row.payment, checked.bytes());
        assert_eq!(row.nullifiers, checked.nullifiers());
        assert_eq!(
            row.output_positions,
            (0..checked.commitments().len())
                .map(|i| committed.first_position() + i as u64)
                .collect::<Vec<_>>()
        );
    }
    for height in 1..=memory.height() {
        let hash = block(height).engine_hash.unwrap();
        assert_eq!(
            memory.fee_holding(&hash).copied(),
            paged.fee_holding(&hash).unwrap()
        );
    }
}

/// The fixture appoints complete public initialization pins independently of the
/// supplied decoder input. All keys and owners below are synthetic test data.
fn dpos_fixture(
    writer_key: Id,
) -> (
    Fixture,
    gp::Plan,
    cec_nam::registry::AllocationState,
    gp::OwnerArtifacts,
) {
    dpos_fixture_mode(writer_key, false)
}
fn dpos_fixture_mode(
    writer_key: Id,
    commissioned: bool,
) -> (
    Fixture,
    gp::Plan,
    cec_nam::registry::AllocationState,
    gp::OwnerArtifacts,
) {
    dpos_fixture_config(writer_key, commissioned, false)
}
fn dpos_fixture_config(
    writer_key: Id,
    commissioned: bool,
    multipool: bool,
) -> (
    Fixture,
    gp::Plan,
    cec_nam::registry::AllocationState,
    gp::OwnerArtifacts,
) {
    let artifacts = Arc::new(Artifacts::derive().unwrap());
    let prover = Prover::new(artifacts.clone()).unwrap();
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
        max_public_bytes: if multipool {
            16 * 1024 * 1024
        } else {
            1_048_576
        },
        max_work: if multipool {
            32 * 1024 * 1024
        } else {
            2_000_000
        },
    };
    let finalizer = SigningKey::from_bytes(&[41; 32]);
    let bootstrap = Bootstrap {
        network: [9; 32],
        native_precision: 0,
        admission_key: finalizer.verifying_key().to_bytes(),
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
    let token = TokenRecord {
        asset: A,
        precision: 3,
        issuer: finalizer.verifying_key().to_bytes(),
        policy: SupplyPolicy::LifetimeCap(2000),
        lifetime_issued: 555,
        burned: 0,
        authority_nonce: 0,
    };
    let t = gp::TRILLION;
    let declarations = if multipool {
        vec![
            (NATIVE, 0, 1000, 11),
            (NATIVE, 1, 20 * t - 1000, 77),
            (NATIVE, 2, 120 * t, 88),
            (NATIVE, 3, 50 * t, 44),
            (NATIVE, 4, 10 * t, 66),
            (A, 0, 555, 11),
        ]
    } else {
        vec![
            (NATIVE, 0, 1000, 11),
            (NATIVE, 1, 30 * t - 1000, 77),
            (NATIVE, 2, 120 * t, 88),
            (NATIVE, 3, 50 * t, 44),
            (A, 0, 555, 11),
        ]
    };
    let allocations = declarations
        .into_iter()
        .map(|(asset, ordinal, amount, secret)| Allocation {
            asset,
            ordinal,
            amount,
            owner: owner(secret),
        })
        .collect::<Vec<_>>();
    let registry = supply::encode_registry(&native, &[token]).unwrap();
    let allocation_bytes = supply::encode_allocations(&allocations).unwrap();
    let config = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocation_bytes,
    };
    let state = cec_nam::registry::AllocationState::initialize(&config, &config).unwrap();
    let mut plan = gp::Plan {
        config: gp::Config {
            network: [9; 32],
            campaign: [51; 32],
            rules: [52; 32],
            cutoff_policy: [53; 32],
            finalizer: finalizer.verifying_key().to_bytes(),
            protocol_self_bond_minimum: 1,
            schedule: gp::Schedule {
                origin_height: 10,
                interval_blocks: 172800,
            },
            classes: if multipool {
                vec![
                    AllocationClass::PublicRecipient,
                    AllocationClass::PublicRecipient,
                    AllocationClass::PublicInventory,
                    AllocationClass::PeerLync,
                    AllocationClass::PublicRecipient,
                    AllocationClass::Token,
                ]
            } else {
                vec![
                    AllocationClass::PublicRecipient,
                    AllocationClass::PublicRecipient,
                    AllocationClass::PublicInventory,
                    AllocationClass::PeerLync,
                    AllocationClass::Token,
                ]
            },
        },
        registrations: vec![],
        instructions: vec![],
        finalizer_signature: [0; 64],
    };
    let registration_context = plan
        .registration_context(&state, artifacts.identity(), policy.id().unwrap())
        .unwrap();
    let mut pool_ids = vec![];
    for (admin_seed, consensus_seed, financial_secret) in [(61, 71, 77), (62, 72, 44), (63, 73, 66)]
        .into_iter()
        .take(if multipool {
            3
        } else if commissioned {
            1
        } else {
            2
        })
    {
        let admin = SigningKey::from_bytes(&[admin_seed; 32]);
        let consensus = SigningKey::from_bytes(&[consensus_seed; 32]);
        let rate = if multipool {
            match admin_seed {
                61 => 0,
                62 => 250_000,
                _ => 1_000_000,
            }
        } else {
            100_000
        };
        let registration = gp::Registration {
            pool: gp::stable_pool_id([9; 32], admin.verifying_key().to_bytes()),
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: owner(financial_secret),
            initial_commission: if multipool { rate } else { 200000 },
            commission: rate,
            maximum_commission: if multipool { rate } else { 150000 },
            self_bond_minimum: 1,
            metadata: "synthetic I1 pool".to_owned(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        pool_ids.push(registration.pool);
        let admin_signature = admin
            .sign(&registration.admin_message(registration_context).unwrap())
            .to_bytes();
        let consensus_pop = consensus
            .sign(&registration.pop_message(registration_context).unwrap())
            .to_bytes();
        plan.registrations.push(gp::SignedRegistration {
            registration,
            admin_signature,
            consensus_pop,
        });
    }
    plan.registrations.sort_by_key(|s| s.registration.pool);
    let context = plan
        .instruction_context(&state, artifacts.identity(), policy.id().unwrap())
        .unwrap();
    let owner_artifacts = gp::OwnerArtifacts::derive().unwrap();
    let mut final_legs = if commissioned {
        vec![gp::Leg {
            pool: pool_ids[0],
            amount: 3,
            role: Role::SelfBond,
        }]
    } else {
        vec![
            gp::Leg {
                pool: pool_ids[0],
                amount: t,
                role: Role::SelfBond,
            },
            gp::Leg {
                pool: pool_ids[1],
                amount: 2 * t,
                role: Role::Delegation,
            },
        ]
    };
    final_legs.sort_by_key(|leg| leg.pool);
    let instructions = if multipool {
        vec![
            (
                1,
                1,
                77,
                vec![gp::Leg {
                    pool: pool_ids[0],
                    amount: 3,
                    role: Role::SelfBond,
                }],
            ),
            (
                3,
                1,
                44,
                vec![
                    gp::Leg {
                        pool: pool_ids[1],
                        amount: 7,
                        role: Role::SelfBond,
                    },
                    gp::Leg {
                        pool: pool_ids[0],
                        amount: 1,
                        role: Role::Delegation,
                    },
                ],
            ),
            (
                4,
                1,
                66,
                vec![gp::Leg {
                    pool: pool_ids[2],
                    amount: 9,
                    role: Role::SelfBond,
                }],
            ),
        ]
    } else {
        vec![
            (
                1,
                1,
                77,
                vec![gp::Leg {
                    pool: pool_ids[0],
                    amount: t,
                    role: Role::SelfBond,
                }],
            ),
            (1, 2, 77, final_legs),
            (
                3,
                1,
                44,
                vec![gp::Leg {
                    pool: pool_ids[if commissioned { 0 } else { 1 }],
                    amount: if commissioned { 1 } else { t },
                    role: if commissioned {
                        Role::Delegation
                    } else {
                        Role::SelfBond
                    },
                }],
            ),
        ]
    };
    for (ordinal, revision, secret, mut legs) in instructions {
        legs.sort_by_key(|leg| leg.pool);
        let instruction = gp::Instruction {
            allocation: AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision,
            legs,
        };
        let evidence = owner_artifacts
            .prove(field(secret).field(), instruction.message(context).unwrap())
            .unwrap();
        plan.instructions.push(gp::SignedInstruction {
            instruction,
            evidence,
        });
    }
    plan.finalizer_signature = finalizer
        .sign(
            &plan
                .manifest_message(&state, artifacts.identity(), policy.id().unwrap())
                .unwrap(),
        )
        .to_bytes();
    let bytes = genesis::build_partitioned(
        &config,
        artifacts.identity(),
        policy.id().unwrap(),
        &plan.encode().unwrap(),
    )
    .unwrap();
    (
        {
            let mut f = Fixture::complete(writer_key, artifacts, prover, bytes, policy);
            if commissioned || multipool {
                let consensus = f.genesis.partition().pools()[0].registration.consensus;
                let mut descriptor: serde_json::Value =
                    serde_json::from_slice(&f.descriptor).unwrap();
                descriptor["schema_version"] = json!("cec-network-dpos-s05-p2-core-v1");
                descriptor["roster"] = if multipool {
                    json!(f.genesis.partition().pools().iter().enumerate().map(|(i,p)| {
                        json!({"cec_public_key_hex":hex::encode(if i==0 {writer_key} else {SigningKey::from_bytes(&[81+i as u8;32]).verifying_key().to_bytes()}),"comet_public_key_hex":hex::encode(p.registration.consensus),"transport_peer_id":Keypair::ed25519_from_bytes([21+i as u8;32]).unwrap().public().to_peer_id().to_string()})
                    }).collect::<Vec<_>>())
                } else {
                    json!([{"cec_public_key_hex":hex::encode(writer_key),"comet_public_key_hex":hex::encode(consensus),"transport_peer_id":Keypair::ed25519_from_bytes([21;32]).unwrap().public().to_peer_id().to_string()}])
                };
                if multipool {
                    descriptor["consensus_limits"]["max_checkpoint_bytes"] =
                        json!(16 * 1024 * 1024);
                }
                descriptor["staking"] = json!({"initial_height":1,"protocol_minimum":1,"trust_seconds":5,"evidence_seconds":6,"unbonding_seconds":7,"local_profile_hex":hex::encode(cec_ledger::staking::commission_core_profile())});
                f.descriptor = cj::encode(&descriptor).unwrap();
                f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
            }
            f
        },
        plan,
        state,
        owner_artifacts,
    )
}

/// Run the same test executable in a fresh process, reopen the actual writer,
/// stage the genuine payment and exit without running Rust destructors. The
/// parent then validates the persisted Stage -> reopen -> Activate boundary.
fn i1_stage_child() -> bool {
    let Ok(root) = std::env::var("CEC_I1_STAGE_CHILD") else {
        return false;
    };
    let root = PathBuf::from(root);
    let pins = std::env::var("CEC_I1_PUBLIC_PINS")
        .unwrap()
        .split(',')
        .map(|s| hex::decode(s).unwrap().try_into().unwrap())
        .collect::<Vec<Id>>();
    assert_eq!(pins.len(), 4);
    let trust = InitializationTrust {
        genesis: Trust {
            artifact: pins[0],
            proof: pins[1],
            policy: pins[2],
        },
        descriptor: pins[3],
    };
    let crypto = NativeCrypto::new();
    let ledger = Ledger::initialize_nam(
        &crypto,
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam(
        WriterConfig {
            database: root.join("db"),
            identity: root.join("identity"),
        },
        ledger,
    )
    .unwrap();
    let record = writer
        .prepare_checkpoint_with_context(
            block(1),
            &[std::fs::read(root.join("entry.bin")).unwrap()],
            block(1).engine_hash.unwrap(),
        )
        .unwrap();
    assert!(!record.committed);
    assert_eq!(writer.snapshot().unwrap().height(), 0);
    std::process::exit(73);
}

#[test]
#[ignore = "genuine DPoS initializer, owner authorization, ordinary proofs and durable process interruption"]
fn genuine_dpos_genesis_partition_fee_and_durable_replay() {
    if i1_stage_child() {
        unreachable!();
    }
    let directory = Directory::new();
    let writer_config = WriterConfig {
        database: directory.0.join("db"),
        identity: directory.0.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&writer_config.identity).unwrap();
    let (f, plan, state, owner_artifacts) = dpos_fixture(identity.public_key());
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let p = f.genesis.partition();
    let t = u128::from(gp::TRILLION);
    assert_eq!(
        (
            p.totals().liquid,
            p.totals().bonded,
            p.totals().locked,
            p.totals().issued,
            p.totals().future_unissued
        ),
        (151 * t, 4 * t, 45 * t, 200 * t, 800 * t)
    );
    assert_eq!(memory.tree_size(), 5);
    assert_eq!(p.liquid_allocations()[0].amount, 1000);
    assert_eq!(p.liquid_allocations()[3].amount, 4 * gp::TRILLION);
    assert_eq!(p.entitlements().len(), 3);
    assert!(p.entitlements().iter().all(|e| !e.consumed));
    assert_eq!(
        p.entitlements()
            .iter()
            .map(|e| u128::from(e.amount))
            .sum::<u128>(),
        4 * t
    );
    assert_eq!(
        p.entitlements()
            .iter()
            .map(|e| e.identity)
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        3
    );
    assert_eq!(p.pools().iter().map(|p| p.self_bond).sum::<u128>(), 2 * t);
    assert_eq!(p.pools().iter().map(|p| p.delegation).sum::<u128>(), 2 * t);
    assert!(p.pools().iter().all(|p| p.selected));
    let lock = p.locked().unwrap();
    assert!(lock.owner == owner(44));
    assert_eq!(lock.amount, 45 * gp::TRILLION);
    assert_eq!(
        (
            lock.eligible_tranches,
            lock.released_tranches,
            lock.redeemed_tranches,
            lock.released_amount,
            lock.redeemed_amount
        ),
        (0, 0, 0, 0, 0)
    );
    assert_eq!(
        (
            lock.schedule.height(1).unwrap(),
            lock.schedule.height(45).unwrap()
        ),
        (172810, 7776010)
    );
    assert_eq!(f.genesis.registry().tokens()[&A].precision, 3);
    assert_eq!(f.genesis.registry().tokens()[&A].lifetime_issued, 555);
    assert_eq!(f.genesis.opening(4).unwrap().amount, 555);
    assert!(!memory.descriptor().network_admission_allowed());
    let rights = memory.genesis_rights_bytes().to_vec();
    let initial_hash = memory.state_hash();
    let initial_root = memory.root();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    assert_same(&memory, &mut paged);
    let initial_head = paged.descriptor();
    let writer =
        DurableWriter::create_nam(writer_config.clone(), identity, f.ledger(&crypto)).unwrap();

    // Authenticated external input refusals. The test reselects only the complete
    // artifact pin to reach each inner boundary; signatures/proofs stay genuine.
    let replace_plan = |replacement: &[u8]| {
        let mut bytes = f.genesis_bytes.clone();
        let mut at = 5;
        for _ in 0..3 {
            let n = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
            at += 4 + n;
        }
        at += 64;
        let n = u32::from_le_bytes(bytes[at..at + 4].try_into().unwrap()) as usize;
        bytes.splice(at + 4..at + 4 + n, replacement.iter().copied());
        bytes[at..at + 4].copy_from_slice(&u32::try_from(replacement.len()).unwrap().to_le_bytes());
        bytes
    };
    let mut bad_plans = vec![];
    let mut changed = plan.clone();
    changed.config.schedule.interval_blocks += 1;
    bad_plans.push(changed.encode().unwrap());
    // Even a genuine owner-authorized instruction cannot stake locked backing.
    let mut early_stake = plan.clone();
    let context = early_stake
        .instruction_context(&state, f.artifacts.identity(), f.trust.genesis.policy)
        .unwrap();
    let peer = early_stake.instructions.last_mut().unwrap();
    peer.instruction.legs[0].amount = 6 * gp::TRILLION;
    let message = peer.instruction.message(context).unwrap();
    peer.evidence = owner_artifacts.prove(field(44).field(), message).unwrap();
    owner_artifacts
        .verify(owner(44), message, &peer.evidence)
        .unwrap();
    early_stake.finalizer_signature = SigningKey::from_bytes(&[41; 32])
        .sign(
            &early_stake
                .manifest_message(&state, f.artifacts.identity(), f.trust.genesis.policy)
                .unwrap(),
        )
        .to_bytes();
    bad_plans.push(early_stake.encode().unwrap());
    let mut changed = plan.clone();
    changed.registrations[0].registration.financial_owner = owner(99);
    bad_plans.push(changed.encode().unwrap());
    let mut changed = plan.clone();
    changed.config.finalizer = SigningKey::from_bytes(&[42; 32]).verifying_key().to_bytes();
    bad_plans.push(changed.encode().unwrap());
    let mut changed = plan.clone();
    changed.instructions[1].instruction.revision = 3;
    changed.finalizer_signature = SigningKey::from_bytes(&[41; 32])
        .sign(
            &changed
                .manifest_message(&state, f.artifacts.identity(), f.trust.genesis.policy)
                .unwrap(),
        )
        .to_bytes();
    bad_plans.push(changed.encode().unwrap());
    let mut trailing = plan.encode().unwrap();
    trailing.push(0);
    bad_plans.push(trailing);
    for bytes in bad_plans {
        let bytes = replace_plan(&bytes);
        let mut trust = f.trust;
        trust.genesis.artifact = genesis::artifact_identity(&bytes);
        assert!(
            Ledger::initialize_nam(&crypto, f.artifacts.clone(), &f.descriptor, &bytes, &trust)
                .is_err()
        );
        assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
        assert_eq!(
            paged.descriptor().encode().unwrap(),
            initial_head.encode().unwrap()
        );
    }
    let mut bad_pins = f.trust;
    bad_pins.genesis.proof[0] ^= 1;
    assert!(
        Ledger::initialize_nam(
            &crypto,
            f.artifacts.clone(),
            &f.descriptor,
            &f.genesis_bytes,
            &bad_pins
        )
        .is_err()
    );
    let mut bad_pins = f.trust;
    bad_pins.descriptor[0] ^= 1;
    assert!(
        Ledger::initialize_nam(
            &crypto,
            f.artifacts.clone(),
            &f.descriptor,
            &f.genesis_bytes,
            &bad_pins
        )
        .is_err()
    );
    let bootstrap = state.bootstrap().encode().unwrap();
    let registry = supply::encode_registry(state.native(), state.tokens()).unwrap();
    let allocations = supply::encode_allocations(state.allocations()).unwrap();
    let cfg = GenesisConfig {
        bootstrap: &bootstrap,
        registry: &registry,
        allocations: &allocations,
    };
    let all_liquid = genesis::build(&cfg, f.artifacts.identity(), f.trust.genesis.policy).unwrap();
    assert!(Genesis::authenticate(&all_liquid, &f.trust.genesis).is_err());
    let hostile_genesis = Genesis::authenticate(
        &all_liquid,
        &Trust {
            artifact: genesis::artifact_identity(&all_liquid),
            ..f.trust.genesis
        },
    )
    .unwrap();
    assert!(
        !memory
            .accepted_roots()
            .contains(&hostile_genesis.root().bytes())
    );
    let mut predecessor = f.genesis_bytes.clone();
    predecessor[..5].copy_from_slice(b"NAMI1");
    assert!(
        Genesis::authenticate(
            &predecessor,
            &Trust {
                artifact: genesis::artifact_identity(&predecessor),
                ..f.trust.genesis
            }
        )
        .is_err()
    );

    // Cryptographic validity and authoritative membership are separate. These
    // full-size would-be backing notes exist only in a deliberately hostile tree.
    let hostile_notes = [
        output(NATIVE, 45 * gp::TRILLION, 44),
        output(NATIVE, 3 * gp::TRILLION, 77),
    ];
    let hostile_tree = cec_nam::proof::NoteTree::new(
        &hostile_notes
            .iter()
            .map(|n| n.commitment().unwrap())
            .collect::<Vec<_>>(),
    )
    .unwrap();
    let hostile_spends = hostile_notes
        .iter()
        .cloned()
        .enumerate()
        .map(|(i, n)| {
            SpendWitness::new(
                n,
                field([44, 77][i]).field(),
                hostile_tree.membership(i as u32).unwrap(),
            )
            .unwrap()
        })
        .collect();
    let hostile_bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            hostile_spends,
            &[output(NATIVE, 48 * gp::TRILLION, 22)],
            0,
        )
        .unwrap();
    let verifier = Verifier::new(f.genesis.context().clone(), f.artifacts.clone()).unwrap();
    verifier.verify(&hostile_bytes).unwrap();
    assert!(matches!(
        memory.verify_payment(&crypto, &hostile_bytes),
        Err(cec_ledger::LedgerError::Crypto(CryptoError::UnknownAnchor))
    ));
    let hostile_entry = entry(&memory, &hostile_bytes);
    assert!(
        memory
            .prepare_with_context(&crypto, block(1), std::slice::from_ref(&hostile_entry))
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(1), std::slice::from_ref(&hostile_entry))
            .is_err()
    );
    assert!(
        writer
            .prepare_checkpoint_with_context(
                block(1),
                &[hostile_entry],
                block(1).engine_hash.unwrap()
            )
            .is_err()
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);

    let bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[0]),
            &[output(NATIVE, 100, 22), output(NATIVE, 893, 11)],
            7,
        )
        .unwrap();
    let valid = Candidate::decode(&bytes).unwrap();
    verifier.verify(&bytes).unwrap();
    let mut invalid = valid.clone();
    invalid.proof[0] ^= 1;
    assert!(verifier.verify(&invalid.encode().unwrap()).is_err());
    let invalid_entry = entry(&memory, &invalid.encode().unwrap());
    assert!(
        memory
            .prepare_with_context(&crypto, block(1), &[invalid_entry])
            .is_err()
    );
    let payment_entry = entry(&memory, &bytes);
    let entries = std::slice::from_ref(&payment_entry);
    let prepared = memory
        .prepare_with_context(&crypto, block(1), entries)
        .unwrap();
    let page_prepared = paged
        .prepare_with_context(&crypto, block(1), entries)
        .unwrap();
    assert_eq!(prepared.state_hash(), page_prepared.state_hash());
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("entry.bin"), &payment_entry).unwrap();
    let original_status = writer.status().unwrap();
    drop(writer);
    // A separately valid initialization still cannot replace this store's
    // selected descriptor. Close the original handle so this is a binding
    // refusal rather than an incidental database-lock failure.
    let guard_path = writer_config.identity.join("cec-continuity.bin");
    let guard_before = std::fs::read(&guard_path).unwrap();
    let mut other_descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    other_descriptor["consensus_limits"]["max_checkpoint_transactions"] = json!(63);
    let other_descriptor = cj::encode(&other_descriptor).unwrap();
    let mut other_trust = f.trust;
    other_trust.descriptor = cec_ledger::descriptor_digest(&other_descriptor);
    let otherwise_valid = Ledger::initialize_nam(
        &crypto,
        f.artifacts.clone(),
        &other_descriptor,
        &f.genesis_bytes,
        &other_trust,
    )
    .unwrap();
    assert!(matches!(
        DurableWriter::open_nam(writer_config.clone(), otherwise_valid),
        Err(StoreError::HistoryUnavailable)
    ));
    assert_eq!(std::fs::read(&guard_path).unwrap(), guard_before);
    assert!(
        PagedLedger::open_nam(
            &directory.0.join("pages"),
            &other_descriptor,
            &f.genesis_bytes,
            &other_trust,
            f.artifacts.clone(),
            &initial_head
        )
        .is_err()
    );
    let original = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(original.status().unwrap(), original_status);
    assert_eq!(original.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(original.snapshot().unwrap().genesis_rights_bytes(), rights);
    drop(original);
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "genuine_dpos_genesis_partition_fee_and_durable_replay",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_I1_STAGE_CHILD", &directory.0)
        .env(
            "CEC_I1_PUBLIC_PINS",
            [
                f.trust.genesis.artifact,
                f.trust.genesis.proof,
                f.trust.genesis.policy,
                f.trust.descriptor,
            ]
            .map(hex::encode)
            .join(","),
        )
        .output()
        .unwrap();
    assert_eq!(
        child.status.code(),
        Some(73),
        "stage interruption child: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    let writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().genesis_rights_bytes(), rights);
    let staged = writer.checkpoint_record(1).unwrap().unwrap();
    assert!(!staged.committed);
    assert_eq!(
        writer
            .stage_checkpoint(prepared.clone(), block(1).engine_hash.unwrap())
            .unwrap(),
        staged
    );
    writer.commit_checkpoint(1, staged.input_hash).unwrap();
    drop(writer);
    let writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    let committed = writer.committed_head().unwrap();
    assert_eq!(
        writer.commit_checkpoint(1, staged.input_hash).unwrap(),
        committed
    );
    memory.activate(&prepared).unwrap();
    paged.activate(&page_prepared).unwrap();
    assert_same(&memory, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);
    assert_eq!(memory.genesis_rights_bytes(), rights);
    assert_eq!(memory.height(), 1);
    assert_eq!(memory.tree_size(), 7);
    assert_eq!(memory.spends().len(), 1);
    assert_eq!(memory.applied().len(), 1);
    assert_eq!(memory.collected_fees(), 7);
    assert_eq!(memory.issued(), 200 * t);
    assert_eq!(
        memory
            .fee_holding(&block(1).engine_hash.unwrap())
            .unwrap()
            .amount,
        7
    );
    assert_eq!(
        (151 * t - 1000 + 100 + 893)
            + memory.collected_fees()
            + p.totals().bonded
            + p.totals().locked,
        200 * t
    );
    assert!(
        !memory
            .accepted_roots()
            .contains(&hostile_tree.root().bytes())
    );
    assert!(
        !memory
            .accepted_roots()
            .contains(&hostile_genesis.root().bytes())
    );
    let head = paged.descriptor();
    drop(paged);
    let mut reopened = f.reopen(&directory, &head);
    assert_same(&memory, &mut reopened);
    for field_name in ["genesis_rights", "genesis_rights_digest"] {
        let mut changed: serde_json::Value =
            serde_json::from_slice(&head.encode().unwrap()).unwrap();
        let mut value = hex::decode(changed[field_name].as_str().unwrap()).unwrap();
        value[0] ^= 1;
        changed[field_name] = json!(hex::encode(value));
        assert!(PagedStateDescriptor::decode(&cj::encode(&changed).unwrap()).is_err());
    }
    let mut replay = f.ledger(&crypto);
    let replayed = replay
        .prepare_with_context(&crypto, block(1), entries)
        .unwrap();
    replay.activate(&replayed).unwrap();
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(replay.genesis_rights_bytes(), rights);
    assert_eq!(initial_root, f.genesis.root().bytes());
    assert!(
        replay
            .prepare_with_context(&crypto, block(2), entries)
            .is_err()
    );
    println!(
        "S04-I1: full 200T partition; 4 owner proofs including locked-stake refusal; genuine liquid fee7; valid hostile-root proof refused; process exit73 after Stage, reopen/activate/retry and complete rights replay PASS; monetary_profile={} owner_profile={}",
        hex::encode(f.artifacts.identity()),
        hex::encode(gp::OwnerArtifacts::profile())
    );
}

#[test]
#[ignore = "genuine NAM setup and four proofs; run optimized for S05 core composition"]
fn genuine_genesis_many_note_fees_atomicity_reopen_and_replay() {
    let directory = Directory::new();
    let writer_config = WriterConfig {
        database: directory.0.join("db"),
        identity: directory.0.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&writer_config.identity).unwrap();
    let f = Fixture::new(identity.public_key());
    println!(
        "NAM public fixture identity proof={} source={} policy={} genesis={} genesis_artifact={} descriptor={}",
        hex::encode(f.artifacts.identity()),
        hex::encode(f.artifacts.source_identity()),
        hex::encode(f.genesis.context().policy),
        hex::encode(f.genesis.context().genesis),
        hex::encode(f.trust.genesis.artifact),
        hex::encode(f.trust.descriptor)
    );
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    assert!(!memory.descriptor().network_admission_allowed());
    assert_eq!(memory.tree_size(), 8);
    assert_eq!(memory.root(), f.genesis.root().bytes());
    assert!(memory.spends().is_empty() && memory.applied().is_empty());
    assert_eq!(memory.collected_fees(), 0);
    let registry = f.genesis.registry().encode_records().unwrap();
    let mut writer =
        DurableWriter::create_nam(writer_config.clone(), identity, f.ledger(&crypto)).unwrap();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let initial_head = paged.descriptor();
    assert_same(&memory, &mut paged);
    let initial_hash = memory.state_hash();
    let mut bad_trust = f.trust;
    bad_trust.genesis.artifact[0] ^= 1;
    assert!(
        Ledger::initialize_nam(
            &crypto,
            f.artifacts.clone(),
            &f.descriptor,
            &f.genesis_bytes,
            &bad_trust
        )
        .is_err()
    );
    assert!(
        PagedLedger::open_nam(
            &directory.0.join("pages"),
            &f.descriptor,
            &f.genesis_bytes,
            &bad_trust,
            f.artifacts.clone(),
            &initial_head
        )
        .is_err()
    );
    // A supplied valid roster/limit change cannot appoint a new trusted config.
    for change_roster in [false, true] {
        let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
        if change_roster {
            descriptor["roster"][0]["transport_peer_id"] = json!(
                Keypair::ed25519_from_bytes([61; 32])
                    .unwrap()
                    .public()
                    .to_peer_id()
                    .to_string()
            );
        } else {
            descriptor["consensus_limits"]["max_checkpoint_transactions"] = json!(65);
        }
        let changed = cj::encode(&descriptor).unwrap();
        assert!(
            Ledger::initialize_nam(
                &crypto,
                f.artifacts.clone(),
                &changed,
                &f.genesis_bytes,
                &f.trust
            )
            .is_err()
        );
        assert!(
            PagedLedger::open_nam(
                &directory.0.join("pages"),
                &changed,
                &f.genesis_bytes,
                &f.trust,
                f.artifacts.clone(),
                &initial_head
            )
            .is_err()
        );
    }
    assert!(
        Ledger::initialize_nam(
            &crypto,
            f.artifacts.clone(),
            b"cec-network-descriptor-v0",
            &f.genesis_bytes,
            &f.trust
        )
        .is_err()
    );
    let mut truncated = f.genesis_bytes.clone();
    truncated.pop();
    assert!(
        Ledger::initialize_nam(
            &crypto,
            f.artifacts.clone(),
            &f.descriptor,
            &truncated,
            &f.trust
        )
        .is_err()
    );

    let outputs = [
        output(NATIVE, 100, 22),
        output(NATIVE, 893, 11),
        output(A, 200, 22),
        output(A, 150, 33),
        output(A, 350, 11),
        output(B, 300, 22),
        output(B, 600, 11),
    ];
    let mixed_bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[0, 3, 6]),
            &outputs,
            7,
        )
        .unwrap();
    let mixed = memory.verify_payment(&crypto, &mixed_bytes).unwrap();
    assert_eq!(
        (
            mixed.nullifiers().len(),
            mixed.commitments().len(),
            mixed.fee()
        ),
        (3, 7, 7)
    );
    assert_eq!(mixed.anchor(), &memory.root());
    {
        // Reuse this genuine, still-unspent ordinary proof across rotation.
        // This isolated branch adds no proof and leaves the original history intact.
        let mut rotated = memory.clone();
        let mut rotated_paged =
            PagedLedger::import_genesis(&directory.0.join("rotated-pages"), &memory).unwrap();
        let issuer = SigningKey::from_bytes(&[41; 32]);
        let next_issuer = SigningKey::from_bytes(&[42; 32]);
        let mut expected_tokens = memory.registry().tokens().clone();
        let expected = expected_tokens.get_mut(&A).unwrap();
        assert_eq!(expected.issuer, issuer.verifying_key().to_bytes());
        expected.issuer = next_issuer.verifying_key().to_bytes();
        expected.authority_nonce = expected.next_nonce().unwrap();
        let mut rotation = Candidate {
            body: cec_nam::operation::Body {
                context: f.genesis.context().clone(),
                root: field(0),
                nullifiers: vec![],
                outputs: vec![],
                fee: 0,
                kind: Kind::Rotate {
                    asset: A,
                    new_issuer: expected.issuer,
                    nonce: expected.authority_nonce,
                },
            },
            proof: vec![],
            signature: None,
        };
        rotation.signature = Some(
            issuer
                .sign(&rotation.authorization_message().unwrap())
                .to_bytes(),
        );
        let rotation_entry = entry(&rotated, &rotation.encode().unwrap());
        let prepared = rotated
            .prepare_with_context(&crypto, block(1), &[rotation_entry.clone()])
            .unwrap();
        let prepared_paged = rotated_paged
            .prepare_with_context(&crypto, block(1), &[rotation_entry])
            .unwrap();
        rotated.activate(&prepared).unwrap();
        rotated_paged.activate(&prepared_paged).unwrap();
        assert_same(&rotated, &mut rotated_paged);
        assert_eq!(rotated.registry().tokens(), &expected_tokens);
        assert_eq!(rotated.registry().native(), memory.registry().native());
        assert_eq!(rotated.commitments(), memory.commitments());
        assert_eq!(rotated.root(), memory.root());
        assert_eq!(rotated.spends(), memory.spends());
        assert_eq!(rotated.collected_fees(), memory.collected_fees());
        let rotated_registry = rotated.registry().encode().unwrap();

        let candidate = Candidate::decode(&mixed_bytes).unwrap();
        assert!(matches!(candidate.body.kind, Kind::Transfer));
        assert!(candidate.signature.is_none());
        assert!(!rotated.applied().contains_key(mixed.tx_id()));
        assert_eq!(
            rotated
                .verify_payment(&crypto, &mixed_bytes)
                .unwrap()
                .bytes(),
            mixed_bytes
        );
        let transfer_entry = entry(&rotated, &mixed_bytes);
        let prepared = rotated
            .prepare_with_context(&crypto, block(2), &[transfer_entry.clone()])
            .unwrap();
        let prepared_paged = rotated_paged
            .prepare_with_context(&crypto, block(2), &[transfer_entry])
            .unwrap();
        rotated.activate(&prepared).unwrap();
        rotated_paged.activate(&prepared_paged).unwrap();
        assert_same(&rotated, &mut rotated_paged);
        assert_eq!(rotated.registry().encode().unwrap(), rotated_registry);
        assert_eq!(rotated.issued(), memory.issued());
        assert_eq!(rotated.collected_fees(), 7);
        assert_eq!(rotated.spends().len(), 3);
        assert_eq!(rotated.tree_size(), memory.tree_size() + 7);
        for nf in mixed.nullifiers() {
            assert_eq!(rotated.spends().get(nf), Some(mixed.tx_id()));
        }
        for (index, commitment) in mixed.commitments().iter().enumerate() {
            assert_eq!(
                rotated
                    .commitments()
                    .get(memory.tree_size() as usize + index),
                Some(commitment)
            );
        }
        assert_eq!(rotated.applied().get(mixed.tx_id()), Some(&(2, 0)));
        assert_eq!(memory.state_hash(), initial_hash);
        assert_same(&memory, &mut paged);
    }
    let usage =
        cec_nam::fees::candidate_resources(&Candidate::decode(&mixed_bytes).unwrap()).unwrap();
    assert_eq!(
        (
            usage.nullifier_writes,
            usage.output_appends,
            usage.monetary_proofs
        ),
        (3, 7, 1)
    );
    memory
        .descriptor()
        .resource_policy()
        .check_capacity(usage)
        .unwrap();
    assert_eq!(usage.state_queries, 8); // Candidate-local root/applied and both lookups for all inputs.
    let mut boundary = memory.descriptor().resource_policy();
    let work = boundary.work(usage).unwrap();
    boundary.max_public_bytes = usage.public_bytes;
    boundary.max_work = work;
    boundary.check_capacity(usage).unwrap();
    boundary.max_public_bytes -= 1;
    assert!(boundary.check_capacity(usage).is_err());
    boundary.max_public_bytes = usage.public_bytes;
    boundary.max_work = work - 1;
    assert!(boundary.check_capacity(usage).is_err());

    let cold = crypto.verification_stats();
    memory.verify_payment(&crypto, &mixed_bytes).unwrap();
    assert_eq!(crypto.verification_stats().hits, cold.hits + 1);
    assert!(matches!(
        crypto.verify_nam_operation(
            &mixed_bytes,
            f.genesis.context(),
            f.artifacts.clone(),
            &[],
            memory.registry()
        ),
        Err(CryptoError::UnknownAnchor)
    ));
    let mut wrong_context = f.genesis.context().clone();
    wrong_context.policy[0] ^= 1;
    assert!(
        crypto
            .verify_nam_operation(
                &mixed_bytes,
                &wrong_context,
                f.artifacts.clone(),
                &[memory.root()],
                memory.registry(),
            )
            .is_err()
    );
    let mixed_entry = entry(&memory, &mixed_bytes);
    let id = *mixed.tx_id();
    let mut carrier =
        Reader::new(&mixed_entry, memory.descriptor().limits().max_frame_bytes).unwrap();
    let raw_receipt = carrier
        .bytes(memory.descriptor().limits().max_frame_bytes)
        .unwrap()
        .to_vec();
    carrier.finish().unwrap();
    let receipt = Receipt::decode_selected(
        &raw_receipt,
        &memory.context(),
        memory.descriptor().roster(),
        memory.descriptor().limits().max_transaction_bytes,
        ReceiptProfile::Nam,
    )
    .unwrap();
    let reservation_certificate = receipt.reserve.certificate().encode().unwrap();
    // Native signing stays closed. Refusal exposes no durable intent or vote.
    let closed_status = writer.status().unwrap();
    let closed_votes = writer.pending_votes().unwrap();
    assert!(matches!(
        writer.reserve(&mixed_bytes),
        Err(StoreError::FastPathDisabled)
    ));
    assert!(matches!(
        writer.publish(&mixed_bytes, &reservation_certificate),
        Err(StoreError::FastPathDisabled)
    ));
    assert_eq!(writer.status().unwrap(), closed_status);
    assert_eq!(writer.pending_votes().unwrap(), closed_votes);
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    // Actual certified receipt retention is allowed without local signing. It
    // establishes neither a committed payment nor conserved fee collection.
    writer.learn_receipt(&raw_receipt).unwrap();
    assert_eq!(
        writer.artifacts(ArtifactKind::Receipt, id, 64).unwrap(),
        vec![raw_receipt.clone()]
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    let learned_status = writer.status().unwrap();
    assert!(learned_status.durable_sequence > closed_status.durable_sequence);
    drop(writer);
    writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.status().unwrap(), learned_status);
    assert_eq!(writer.pending_votes().unwrap(), closed_votes);
    assert_eq!(
        writer.artifacts(ArtifactKind::Receipt, id, 64).unwrap(),
        vec![raw_receipt]
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);

    // Ensure the valid entry precedes the invalid one in selected canonical ID order.
    let mut invalid = Candidate::decode(&mixed_bytes).unwrap();
    let invalid_bytes = (1..=255u8)
        .find_map(|byte| {
            invalid.proof[0] = byte;
            let bytes = invalid.encode().unwrap();
            (bytes != mixed_bytes && invalid.identity().unwrap() > id).then_some(bytes)
        })
        .expect("bounded malformed-proof search supplies later canonical ID");
    let invalid_entry = entry(&memory, &invalid_bytes);
    assert!(
        memory
            .prepare_with_context(
                &crypto,
                block(1),
                &[mixed_entry.clone(), invalid_entry.clone()]
            )
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(1), &[mixed_entry.clone(), invalid_entry])
            .is_err()
    );
    assert!(
        writer
            .prepare_checkpoint_with_context(
                block(1),
                &[mixed_entry.clone(), entry(&memory, &invalid_bytes)],
                block(1).engine_hash.unwrap()
            )
            .is_err()
    );
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(memory.state_hash(), initial_hash);
    assert_eq!(
        paged.descriptor().encode().unwrap(),
        initial_head.encode().unwrap()
    );
    assert_same(&memory, &mut paged);

    // Unfinalized proposal preparation owns no engine identity or fee credit.
    let provisional = memory
        .prepare(&crypto, 1, std::slice::from_ref(&mixed_entry))
        .unwrap();
    let provisional_page = paged
        .prepare(&crypto, 1, std::slice::from_ref(&mixed_entry))
        .unwrap();
    assert_eq!(provisional.block_context().engine_hash, None);
    assert_eq!(provisional_page.block_context().engine_hash, None);
    assert!(memory.activate(&provisional).is_err());
    assert!(paged.activate(&provisional_page).is_err());
    assert!(
        writer
            .stage_checkpoint(provisional, block(1).engine_hash.unwrap())
            .is_err()
    );
    assert_eq!(memory.state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    assert_eq!(
        paged.descriptor().encode().unwrap(),
        initial_head.encode().unwrap()
    );

    // Publication refusal occurs during materialization, before head selection.
    paged.set_publication_budget(Some(Arc::new(|_, _| Err(()))));
    assert!(
        paged
            .prepare_with_context(&crypto, block(1), std::slice::from_ref(&mixed_entry))
            .is_err()
    );
    assert_eq!(
        paged.descriptor().encode().unwrap(),
        initial_head.encode().unwrap()
    );
    paged.set_publication_budget(None);
    let mut reopened_old = f.reopen(&directory, &initial_head);
    assert_same(&memory, &mut reopened_old);
    drop(reopened_old);
    let prepared = memory
        .prepare_with_context(&crypto, block(1), std::slice::from_ref(&mixed_entry))
        .unwrap();
    let page_prepared = paged
        .prepare_with_context(&crypto, block(1), std::slice::from_ref(&mixed_entry))
        .unwrap();
    assert_eq!(prepared.state_hash(), page_prepared.state_hash());
    assert_eq!(memory.collected_fees(), 0);
    assert_eq!(paged.collected_fees(), 0);
    let staged = writer
        .stage_checkpoint(prepared.clone(), block(1).engine_hash.unwrap())
        .unwrap();
    assert!(!staged.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    drop(writer);
    writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    assert_eq!(writer.snapshot().unwrap().state_hash(), initial_hash);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 0);
    assert_eq!(writer.checkpoint_record(1).unwrap(), Some(staged.clone()));
    assert_eq!(
        writer
            .stage_checkpoint(prepared.clone(), block(1).engine_hash.unwrap())
            .unwrap(),
        staged
    );
    // The same durable checkpoint survives Stage -> restart -> Activate.
    writer.commit_checkpoint(1, staged.input_hash).unwrap();
    // Restart immediately after durable commit, before any caller retry/ack.
    drop(writer);
    writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    let committed = writer.committed_head().unwrap();
    assert_eq!(
        writer.commit_checkpoint(1, staged.input_hash).unwrap(),
        committed
    );
    memory.activate(&prepared).unwrap();
    paged.activate(&page_prepared).unwrap();
    assert_eq!(memory.tree_size(), 15);
    assert_eq!(memory.collected_fees(), 7);
    assert_eq!(
        memory.fee_holding(&block(1).engine_hash.unwrap()),
        Some(&FeeHolding {
            height: 1,
            block: block(1).engine_hash.unwrap(),
            amount: 7
        })
    );
    assert_eq!(memory.spends().len(), 3);
    for nf in mixed.nullifiers() {
        assert_eq!(memory.spends().get(nf), Some(&id));
    }
    for (i, cm) in mixed.commitments().iter().enumerate() {
        assert_eq!(memory.commitments()[8 + i], *cm);
    }
    assert!(memory.activate(&prepared).is_err() && paged.activate(&page_prepared).is_err());
    assert!(
        memory
            .prepare_with_context(&crypto, block(2), std::slice::from_ref(&mixed_entry))
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(2), std::slice::from_ref(&mixed_entry))
            .is_err()
    );
    assert_same(&memory, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);
    let first_head = paged.descriptor();
    drop(paged);
    let mut paged = f.reopen(&directory, &first_head);
    assert_same(&memory, &mut paged);

    // Spend actual appended output 4 (A=350), with its authoritative NAM path.
    let position = 8 + 4;
    let reconstructed = Opening::decode(&outputs[4].encode().unwrap()).unwrap();
    let witness = memory.tree().nam_witness(position).unwrap();
    assert_eq!(
        witness.root(reconstructed.commitment().unwrap()).bytes(),
        memory.root()
    );
    let zero_outputs = [output(A, 100, 55), output(A, 100, 66), output(A, 150, 11)];
    assert!(zero_outputs.iter().all(|note| note.asset != NATIVE));
    let zero_bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            vec![SpendWitness::new(reconstructed, field(11).field(), witness).unwrap()],
            &zero_outputs,
            0,
        )
        .unwrap();
    let zero = memory.verify_payment(&crypto, &zero_bytes).unwrap();
    assert_eq!(
        (
            zero.nullifiers().len(),
            zero.commitments().len(),
            zero.fee()
        ),
        (1, 3, 0)
    );
    let zero_entry = entry(&memory, &zero_bytes);
    let second = memory
        .prepare_with_context(&crypto, block(2), std::slice::from_ref(&zero_entry))
        .unwrap();
    let second_page = paged
        .prepare_with_context(&crypto, block(2), std::slice::from_ref(&zero_entry))
        .unwrap();
    let zero_staged = writer
        .stage_checkpoint(second.clone(), block(2).engine_hash.unwrap())
        .unwrap();
    assert!(!zero_staged.committed);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 7);
    writer.commit_checkpoint(2, zero_staged.input_hash).unwrap();
    memory.activate(&second).unwrap();
    paged.activate(&second_page).unwrap();
    assert_eq!(memory.tree_size(), 18);
    assert_eq!(memory.collected_fees(), 7);
    assert_eq!(
        memory
            .fee_holding(&block(2).engine_hash.unwrap())
            .unwrap()
            .amount,
        0
    );
    assert_eq!(memory.issued(), supply::GENESIS_CEC);
    assert_eq!(
        memory
            .descriptor()
            .nam_genesis()
            .registry()
            .encode_records()
            .unwrap(),
        registry
    );
    assert_same(&memory, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);
    drop(writer);
    writer = DurableWriter::open_nam(writer_config.clone(), f.ledger(&crypto)).unwrap();
    let final_committed = writer.committed_head().unwrap();
    assert_eq!(
        writer.commit_checkpoint(2, zero_staged.input_hash).unwrap(),
        final_committed
    );
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 7);
    let final_head = paged.descriptor();
    drop(paged);
    let mut paged = f.reopen(&directory, &final_head);
    assert_same(&memory, &mut paged);
    for change_index in [false, true] {
        let mut encoded: serde_json::Value =
            serde_json::from_slice(&final_head.encode().unwrap()).unwrap();
        if change_index {
            let raw = hex::decode(encoded["indexes"][0].as_str().unwrap()).unwrap();
            let mut root: serde_json::Value = serde_json::from_slice(&raw).unwrap();
            let count = root["index"]["count"].as_u64().unwrap();
            root["index"]["count"] = json!(count + 1);
            encoded["indexes"][0] = json!(hex::encode(cj::encode(&root).unwrap()));
        } else {
            encoded["spent_count"] = json!(memory.spends().len() + 1);
        }
        let changed = cj::encode(&encoded).unwrap();
        if let Ok(head) = PagedStateDescriptor::decode(&changed) {
            assert!(
                PagedLedger::open_nam(
                    &directory.0.join("pages"),
                    &f.descriptor,
                    &f.genesis_bytes,
                    &f.trust,
                    f.artifacts.clone(),
                    &head
                )
                .is_err()
            );
        }
    }

    // A genuine conserving proof may reproduce an existing note commitment;
    // only the current-state uniqueness guard can refuse this monetary replay.
    let repeated_output = f.genesis.opening(3).unwrap();
    let duplicate_bytes = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&memory, &f.genesis, &[4, 5]),
            &[repeated_output],
            0,
        )
        .unwrap();
    memory.verify_payment(&crypto, &duplicate_bytes).unwrap();
    let duplicate_entry = entry(&memory, &duplicate_bytes);
    assert!(
        memory
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&duplicate_entry))
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&duplicate_entry))
            .is_err()
    );
    assert!(
        writer
            .prepare_checkpoint_with_context(
                block(3),
                std::slice::from_ref(&duplicate_entry),
                block(3).engine_hash.unwrap()
            )
            .is_err()
    );
    assert_same(&memory, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);

    // Genuine conditional evidence remains typed and refused by ordinary dispatch.
    let sponsor_opening = f.genesis.opening(1).unwrap();
    let sponsor_path = memory.tree().nam_witness(1).unwrap();
    let contribution = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Contribution {
                target: id,
                exclusion: [50; 32],
            },
            vec![SpendWitness::new(sponsor_opening, field(77).field(), sponsor_path).unwrap()],
            &[output(NATIVE, 97, 77)],
            3,
        )
        .unwrap();
    let verified = Verifier::new(f.genesis.context().clone(), f.artifacts.clone())
        .unwrap()
        .verify(&contribution)
        .unwrap();
    assert!(matches!(verified.body().kind, Kind::FeeContribution { .. }));
    assert!(memory.verify_payment(&crypto, &contribution).is_err());
    let contribution_status = writer.status().unwrap();
    let contribution_votes = writer.pending_votes().unwrap();
    let contribution_head = writer.committed_head().unwrap();
    assert!(writer.reserve(&contribution).is_err());
    assert_eq!(writer.status().unwrap(), contribution_status);
    assert_eq!(writer.pending_votes().unwrap(), contribution_votes);
    assert_eq!(writer.committed_head().unwrap(), contribution_head);
    assert_eq!(writer.snapshot().unwrap().collected_fees(), 7);

    // Even a hand-framed receipt cannot bypass the evaluator's kind gate.
    let conditional_candidate = Candidate::decode(&contribution).unwrap();
    let conditional_id = conditional_candidate.identity().unwrap();
    let cert = |phase| {
        let votes = (0..3u8)
            .map(|i| Vote {
                phase,
                tx: conditional_id,
                signer: u32::from(i),
                signature: SigningKey::from_bytes(&[i + 1; 32])
                    .sign(&memory.context().statement(phase, conditional_id))
                    .to_bytes(),
            })
            .collect::<Vec<_>>();
        Certificate::collect(
            &memory.context(),
            memory.descriptor().roster(),
            phase,
            conditional_id,
            &votes,
        )
        .unwrap()
    };
    let reserve = cert(Phase::Reserve);
    let publish = cert(Phase::Publish);
    assert!(
        Receipt::encode_selected(&contribution, &reserve, &publish, ReceiptProfile::Nam).is_err()
    );
    let mut forced = vec![];
    put_bytes(
        &mut forced,
        &Receipt::encode(&contribution, &reserve, &publish).unwrap(),
    )
    .unwrap();
    assert!(
        writer
            .learn_receipt(&Receipt::encode(&contribution, &reserve, &publish).unwrap())
            .is_err()
    );
    assert_eq!(writer.status().unwrap(), contribution_status);
    assert_eq!(writer.pending_votes().unwrap(), contribution_votes);
    assert_eq!(writer.committed_head().unwrap(), contribution_head);

    assert!(
        memory
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&forced))
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&forced))
            .is_err()
    );
    assert!(
        memory
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&zero_entry))
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(3), std::slice::from_ref(&zero_entry))
            .is_err()
    );
    assert_eq!(
        paged.descriptor().encode().unwrap(),
        final_head.encode().unwrap()
    );
    assert_same(&memory, &mut paged);

    // Current replay starts from the exact same direct genesis and reuses exact
    // canonical receipts. Reverification/cache luck cannot change final state.
    let mut replay = f.ledger(&crypto);
    for (height, entry) in [(1, mixed_entry), (2, zero_entry)] {
        let prepared = replay
            .prepare_with_context(&crypto, block(height), &[entry])
            .unwrap();
        replay.activate(&prepared).unwrap();
    }
    assert_eq!(replay.state_hash(), memory.state_hash());
    assert_eq!(replay.history(), memory.history());
    assert_eq!(replay.collected_fees(), 7);
    assert_same(&replay, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);
    println!(
        "NAM public result state={} root={} mixed_id={} zero_id={} fee_total={} tree_leaves={} spent={} applied={}",
        hex::encode(memory.state_hash()),
        hex::encode(memory.root()),
        hex::encode(id),
        hex::encode(zero.tx_id()),
        memory.collected_fees(),
        memory.tree_size(),
        memory.spends().len(),
        memory.applied().len()
    );
    println!(
        "NAM S05 genuine core PASS: installed genesis -> 3-input/7-output mixed fee7 -> appended output4 token-only fee0; memory/paged/durable-writer/reopen/replay exact; native signing remains closed, certified receipt retention/restart collects0; durable stage/restart/activate/postcommit restart/retry exact; atomic rejection/publication refusal/stale retry/conditional refusal; distribution NOT_IMPLEMENTED"
    );
}

#[test]
#[ignore = "genuine S08 supply proofs and common memory/paged/durable composition"]
fn genuine_supply_registry_notes_fees_reopen_and_replay() {
    if i1_stage_child() {
        unreachable!();
    }
    let directory = Directory::new();
    let config = WriterConfig {
        database: directory.0.join("db"),
        identity: directory.0.join("identity"),
    };
    let identity = ProvisionedIdentity::provision(&config.identity).unwrap();
    let f = Fixture::new(identity.public_key());
    let crypto = NativeCrypto::new();
    let mut memory = f.ledger(&crypto);
    let rights = memory.genesis_rights_bytes().to_vec();
    let rights_digest = memory.genesis_rights_digest();
    let mut paged = PagedLedger::import_genesis(&directory.0.join("pages"), &memory).unwrap();
    let mut writer =
        DurableWriter::create_nam(config.clone(), identity, f.ledger(&crypto)).unwrap();
    let issuer = SigningKey::from_bytes(&[41; 32]);
    let next_issuer = SigningKey::from_bytes(&[42; 32]);
    let sign = |mut c: Candidate, key: &SigningKey| {
        c.signature = Some(key.sign(&c.authorization_message().unwrap()).to_bytes());
        c.encode().unwrap()
    };
    let control = |kind| Candidate {
        body: cec_nam::operation::Body {
            context: f.genesis.context().clone(),
            root: field(0),
            nullifiers: vec![],
            outputs: vec![],
            fee: 0,
            kind,
        },
        proof: vec![],
        signature: None,
    };
    let c = [3; 32];
    let d = [4; 32];
    let mut history = Vec::new();
    let mut apply = |bytes: Vec<u8>,
                     memory: &mut Ledger,
                     paged: &mut PagedLedger,
                     writer: &mut DurableWriter| {
        let height = memory.height() + 1;
        let framed = entry(memory, &bytes);
        let prepared = memory
            .prepare_with_context(&crypto, block(height), &[framed.clone()])
            .unwrap();
        let pp = paged
            .prepare_with_context(&crypto, block(height), &[framed.clone()])
            .unwrap();
        assert_eq!(prepared.state_hash(), pp.state_hash());
        let record = writer
            .stage_checkpoint(prepared.clone(), block(height).engine_hash.unwrap())
            .unwrap();
        assert_eq!(writer.snapshot().unwrap().height(), height - 1);
        writer.commit_checkpoint(height, record.input_hash).unwrap();
        memory.activate(&prepared).unwrap();
        paged.activate(&pp).unwrap();
        assert_same(memory, paged);
        assert_same(&writer.snapshot().unwrap(), paged);
        assert_eq!(memory.genesis_rights_bytes(), rights);
        assert_eq!(memory.genesis_rights_digest(), rights_digest);
        assert_eq!(
            memory.verify_payment(&crypto, &bytes).unwrap().bytes(),
            bytes
        ); // exact old-key/nonce retry
        history.push(framed);
    };
    for (asset, policy) in [
        (c, SupplyPolicy::LifetimeCap(100)),
        (d, SupplyPolicy::IssuerManaged),
    ] {
        let registration = sign(
            control(Kind::Register {
                asset,
                precision: 0,
                policy,
                issuer: issuer.verifying_key().to_bytes(),
                nonce: 0,
            }),
            &issuer,
        );
        let conflict = sign(
            control(Kind::Register {
                asset,
                precision: 0,
                policy,
                issuer: next_issuer.verifying_key().to_bytes(),
                nonce: 0,
            }),
            &issuer,
        );
        let mut pair = vec![registration.clone(), conflict];
        pair.sort_by_key(|b| Candidate::decode(b).unwrap().identity().unwrap());
        let pair = pair.iter().map(|b| entry(&memory, b)).collect::<Vec<_>>();
        assert!(
            memory
                .prepare_with_context(&crypto, block(memory.height() + 1), &pair)
                .is_err()
        );
        assert!(
            paged
                .prepare_with_context(&crypto, block(memory.height() + 1), &pair)
                .is_err()
        );
        apply(registration, &mut memory, &mut paged, &mut writer);
    }
    assert_eq!(memory.tree_size(), 8);
    let c80 = output(c, 80, 11);
    let mint_c = sign(
        f.prover
            .mint(
                f.genesis.context(),
                FieldBytes::new(memory.root()).unwrap(),
                c,
                80,
                1,
                &[c80.clone()],
            )
            .unwrap(),
        &issuer,
    );
    let competing_mint = sign(
        f.prover
            .mint(
                f.genesis.context(),
                FieldBytes::new(memory.root()).unwrap(),
                c,
                80,
                1,
                &[output(c, 80, 77)],
            )
            .unwrap(),
        &issuer,
    );
    let mut same_nonce = vec![mint_c.clone(), competing_mint];
    same_nonce.sort_by_key(|b| Candidate::decode(b).unwrap().identity().unwrap());
    let same_nonce = same_nonce
        .iter()
        .map(|b| entry(&memory, b))
        .collect::<Vec<_>>();
    let prior_hash = memory.state_hash();
    assert!(
        memory
            .prepare_with_context(&crypto, block(3), &same_nonce)
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(3), &same_nonce)
            .is_err()
    );
    assert!(
        writer
            .prepare_checkpoint_with_context(block(3), &same_nonce, block(3).engine_hash.unwrap())
            .is_err()
    );
    assert_eq!(memory.state_hash(), prior_hash);
    assert_eq!(writer.snapshot().unwrap().state_hash(), prior_hash);
    let racing_rotation = sign(
        control(Kind::Rotate {
            asset: c,
            new_issuer: next_issuer.verifying_key().to_bytes(),
            nonce: 1,
        }),
        &issuer,
    );
    let mut race = vec![mint_c.clone(), racing_rotation];
    race.sort_by_key(|b| Candidate::decode(b).unwrap().identity().unwrap());
    let race = race.iter().map(|b| entry(&memory, b)).collect::<Vec<_>>();
    assert!(
        memory
            .prepare_with_context(&crypto, block(3), &race)
            .is_err()
    );
    assert!(
        paged
            .prepare_with_context(&crypto, block(3), &race)
            .is_err()
    );
    apply(mint_c.clone(), &mut memory, &mut paged, &mut writer);
    let d80 = output(d, 80, 11);
    apply(
        sign(
            f.prover
                .mint(
                    f.genesis.context(),
                    FieldBytes::new(memory.root()).unwrap(),
                    d,
                    80,
                    1,
                    &[d80.clone()],
                )
                .unwrap(),
            &issuer,
        ),
        &mut memory,
        &mut paged,
        &mut writer,
    );
    let c60 = output(c, 60, 11);
    let native_change = output(NATIVE, 993, 11);
    let c_spend = SpendWitness::new(
        c80,
        field(11).field(),
        memory.tree().nam_witness(8).unwrap(),
    )
    .unwrap();
    let mut inputs = installed_spends(&memory, &f.genesis, &[0]);
    inputs.push(c_spend);
    let burn_c = sign(
        f.prover
            .burn(
                f.genesis.context(),
                c,
                20,
                2,
                inputs,
                &[c60.clone(), native_change],
                7,
            )
            .unwrap(),
        &issuer,
    );
    apply(burn_c, &mut memory, &mut paged, &mut writer);
    let d60 = output(d, 60, 11);
    let d_spend = SpendWitness::new(
        d80,
        field(11).field(),
        memory.tree().nam_witness(9).unwrap(),
    )
    .unwrap();
    apply(
        sign(
            f.prover
                .burn(f.genesis.context(), d, 20, 2, vec![d_spend], &[d60], 0)
                .unwrap(),
            &issuer,
        ),
        &mut memory,
        &mut paged,
        &mut writer,
    );
    let token = &memory.registry().tokens()[&c];
    assert_eq!(
        (
            token.lifetime_issued,
            token.burned,
            token.outstanding().unwrap(),
            token.remaining().unwrap()
        ),
        (80, 20, 60, Some(20))
    );
    // Correct new issuer signature is not enough to appoint itself.
    let rotate = control(Kind::Rotate {
        asset: c,
        new_issuer: next_issuer.verifying_key().to_bytes(),
        nonce: 3,
    });
    assert!(
        memory
            .verify_payment(&crypto, &sign(rotate.clone(), &next_issuer))
            .is_err()
    );
    apply(sign(rotate, &issuer), &mut memory, &mut paged, &mut writer);
    let mut over_cap = Candidate::decode(&mint_c).unwrap();
    over_cap.body.root = FieldBytes::new(memory.root()).unwrap();
    over_cap.body.kind = Kind::Mint {
        asset: c,
        amount: 21,
        nonce: 4,
    };
    over_cap.signature = Some(
        next_issuer
            .sign(&over_cap.authorization_message().unwrap())
            .to_bytes(),
    );
    assert_eq!(
        memory.registry().check(&over_cap),
        Err(cec_nam::Reject::Bounds)
    );
    // This is a current-state cap refusal, not a proof-verifier claim.
    let c20 = output(c, 20, 77);
    let final_c = f
        .prover
        .mint(
            f.genesis.context(),
            FieldBytes::new(memory.root()).unwrap(),
            c,
            20,
            4,
            &[c20.clone()],
        )
        .unwrap();
    assert!(
        memory
            .verify_payment(&crypto, &sign(final_c.clone(), &issuer))
            .is_err()
    );
    apply(
        sign(final_c, &next_issuer),
        &mut memory,
        &mut paged,
        &mut writer,
    );
    apply(
        sign(
            f.prover
                .mint(
                    f.genesis.context(),
                    FieldBytes::new(memory.root()).unwrap(),
                    d,
                    50,
                    3,
                    &[output(d, 50, 77)],
                )
                .unwrap(),
            &issuer,
        ),
        &mut memory,
        &mut paged,
        &mut writer,
    );
    assert_eq!(
        (
            memory.registry().tokens()[&c].lifetime_issued,
            memory.registry().tokens()[&c].burned
        ),
        (100, 20)
    );
    assert_eq!(
        (
            memory.registry().tokens()[&d].lifetime_issued,
            memory.registry().tokens()[&d].burned,
            memory.registry().tokens()[&d].outstanding().unwrap()
        ),
        (130, 20, 110)
    );
    let mut exhausted = over_cap;
    exhausted.body.kind = Kind::Mint {
        asset: c,
        amount: 1,
        nonce: 5,
    };
    exhausted.signature = Some(
        next_issuer
            .sign(&exhausted.authorization_message().unwrap())
            .to_bytes(),
    );
    assert_eq!(
        memory.registry().check(&exhausted),
        Err(cec_nam::Reject::Bounds)
    );
    assert_eq!(memory.collected_fees(), 7);
    // A genuine zero-output full burn passes both materializations, without a dummy note.
    let witness = SpendWitness::new(
        c20,
        field(77).field(),
        memory.tree().nam_witness(13).unwrap(),
    )
    .unwrap();
    let full = sign(
        f.prover
            .burn(f.genesis.context(), c, 20, 5, vec![witness], &[], 0)
            .unwrap(),
        &next_issuer,
    );
    let tree_size = memory.tree_size();
    apply(full, &mut memory, &mut paged, &mut writer);
    assert_eq!(memory.tree_size(), tree_size);
    assert_eq!(memory.registry().tokens()[&c].burned, 40);
    // Missing or corrupted mandatory live registry is a current-state error.
    let head = paged.descriptor();
    let mut v: serde_json::Value = serde_json::from_slice(&head.encode().unwrap()).unwrap();
    v.as_object_mut().unwrap().remove("registry");
    assert!(PagedStateDescriptor::decode(&cj::encode(&v).unwrap()).is_err());
    let mut v: serde_json::Value = serde_json::from_slice(&head.encode().unwrap()).unwrap();
    v["registry"] = json!("00");
    assert!(PagedStateDescriptor::decode(&cj::encode(&v).unwrap()).is_err());
    drop(writer);
    writer = DurableWriter::open_nam(config, f.ledger(&crypto)).unwrap();
    drop(paged);
    let mut paged = f.reopen(&directory, &head);
    assert_same(&memory, &mut paged);
    assert_same(&writer.snapshot().unwrap(), &mut paged);
    // Historical old-key mint retry must survive reopen without a new signature.
    assert_eq!(
        writer
            .snapshot()
            .unwrap()
            .verify_payment(&crypto, &mint_c)
            .unwrap()
            .bytes(),
        mint_c
    );
    let mut replay = f.ledger(&crypto);
    for (i, framed) in history.iter().enumerate() {
        let p = replay
            .prepare_with_context(&crypto, block(i as u64 + 1), &[framed.clone()])
            .unwrap();
        replay.activate(&p).unwrap();
    }
    assert_same(&replay, &mut paged);
}

#[path = "nam/dpos_commission.rs"]
mod dpos_commission;

#[path = "nam/dpos_multipool.rs"]
mod dpos_multipool;

#[path = "nam/financial_handover.rs"]
pub(crate) mod financial_handover;

#[path = "nam/dpos_prefix.rs"]
mod dpos_prefix;
#[path = "nam/dpos_reserve.rs"]
mod dpos_reserve;

#[path = "nam/conditional.rs"]
mod conditional;

#[path = "nam/funded_supply.rs"]
mod funded_supply;

#[path = "nam/swaps.rs"]
pub(crate) mod swaps;
