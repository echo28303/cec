//! Genuine P8 core composition. Public block inputs are COMPONENT_PUBLIC_INPUTS.
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Roster, Vote},
    cj,
    wire::{Phase, put_bytes},
};
use cec_crypto::NativeCrypto;
use cec_ledger::{
    BlockContext, ConsensusTime, InitializationTrust, Ledger, NativeBlockInput, NativePower,
    paged_state::{PagedLedger, PublicPaymentRow},
};
use cec_nam::{
    dpos::{self, Witness},
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis},
    genesis_partition as gp,
    note::{self, FieldBytes, NATIVE},
    operation::{Candidate, Kind},
    proof::Artifacts,
    registry::GenesisConfig,
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use cec_store::{
    DurableWriter, ProvisionedIdentity, VoteOutcome, WriterConfig, WriterResourceLimits,
};
use ed25519_dalek::{Signer, SigningKey};
use libp2p_identity::Keypair;
use std::{
    collections::BTreeMap,
    io::{Read, Write},
    os::unix::fs::{DirBuilderExt, OpenOptionsExt},
    path::Path,
    sync::Arc,
};

const PUBLIC_RAW_CAP: usize = 32 * 1024 * 1024;
const PUBLIC_JSON_CAP: usize = 48 * 1024 * 1024;
const PUBLIC_FILE_CAP: usize = 20_000;

#[derive(serde::Serialize, serde::Deserialize)]
#[serde(deny_unknown_fields)]
struct ComponentPublicClosure {
    version: u8,
    descriptor: String,
    genesis: String,
    pins: [[u8; 32]; 4],
    head: String,
    state_hashes: BTreeMap<u64, [u8; 32]>,
    files: BTreeMap<String, String>,
}

fn public_page_name(relative: &str) -> bool {
    let parts = relative.split('/').collect::<Vec<_>>();
    let hash = |value: &str| {
        value.len() == 64
            && value
                .bytes()
                .all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
    };
    match parts.as_slice() {
        ["orchard", file] => file.strip_suffix(".tree").is_some_and(hash),
        [namespace, "objects", file] => {
            cec_ledger::paged_state::PagedStateDescriptor::index_names().contains(namespace)
                && hash(file)
        }
        _ => false,
    }
}

fn public_page_directory(relative: &str) -> bool {
    let parts = relative.split('/').collect::<Vec<_>>();
    match parts.as_slice() {
        ["orchard"] => true,
        [namespace] | [namespace, "objects"] => {
            cec_ledger::paged_state::PagedStateDescriptor::index_names().contains(namespace)
        }
        _ => false,
    }
}

fn read_public_file(path: &Path) -> crate::Result<Vec<u8>> {
    use crate::WalletError;
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(0x20000 | 0x800)
        .open(path)
        .map_err(|_| WalletError::Io)?;
    let metadata = file.metadata().map_err(|_| WalletError::Io)?;
    if !metadata.is_file() || metadata.len() > PUBLIC_RAW_CAP as u64 {
        return Err(WalletError::Limit);
    }
    let mut bytes = Vec::new();
    file.take(PUBLIC_RAW_CAP as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|_| WalletError::Io)?;
    if bytes.len() > PUBLIC_RAW_CAP {
        return Err(WalletError::Limit);
    }
    Ok(bytes)
}

fn collect_public_pages(root: &Path) -> crate::Result<BTreeMap<String, Vec<u8>>> {
    use crate::WalletError;
    let mut pending = vec![root.to_path_buf()];
    let mut files = BTreeMap::new();
    let mut total = 0usize;
    while let Some(directory) = pending.pop() {
        if !std::fs::symlink_metadata(&directory)
            .map_err(|_| WalletError::Io)?
            .file_type()
            .is_dir()
        {
            return Err(WalletError::Artifact);
        }
        for entry in std::fs::read_dir(&directory).map_err(|_| WalletError::Io)? {
            let entry = entry.map_err(|_| WalletError::Io)?;
            let path = entry.path();
            let relative = path
                .strip_prefix(root)
                .map_err(|_| WalletError::Artifact)?
                .to_str()
                .ok_or(WalletError::Artifact)?;
            let kind = entry.file_type().map_err(|_| WalletError::Io)?;
            if kind.is_dir() && public_page_directory(relative) {
                pending.push(path);
            } else if kind.is_file() && public_page_name(relative) {
                let bytes = read_public_file(&path)?;
                total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
                if total > PUBLIC_RAW_CAP || files.len() >= PUBLIC_FILE_CAP {
                    return Err(WalletError::Limit);
                }
                files.insert(relative.to_owned(), bytes);
            } else if kind.is_file() && {
                // PageStore publication remnants are unselected scratch, not
                // content-addressed dependencies. Preserve them at the source.
                let parts = relative.split('/').collect::<Vec<_>>();
                match parts.as_slice() {
                    [namespace, "objects", name]
                        if cec_ledger::paged_state::PagedStateDescriptor::index_names()
                            .contains(namespace) =>
                    {
                        name.strip_prefix(".publication-").is_some_and(|suffix| {
                            let numbers = suffix.split('-').collect::<Vec<_>>();
                            numbers.len() == 3
                                && numbers
                                    .iter()
                                    .all(|n| !n.is_empty() && n.bytes().all(|c| c.is_ascii_digit()))
                        })
                    }
                    _ => false,
                }
            } {
                continue;
            } else {
                return Err(WalletError::Artifact);
            }
        }
    }
    Ok(files)
}

pub(super) struct Core {
    pub ledger: Ledger,
    pub initial: Ledger,
    pub pages: PagedLedger,
    pub writers: Vec<DurableWriter>,
    pub proofs: dpos::Artifacts,
    pub proof_count: usize,
    pub own_pool: [u8; 32],
    pub foreign_pool: [u8; 32],
    crypto: NativeCrypto,
    initial_backing: BTreeMap<[u8; 32], dpos::Units>,
    root: std::path::PathBuf,
    journal: Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>,
    pub state_hashes: BTreeMap<u64, [u8; 32]>,
}

pub(super) fn field(n: u64) -> FieldBytes {
    let mut b = [0; 32];
    b[..8].copy_from_slice(&n.to_le_bytes());
    FieldBytes::new(b).unwrap()
}
fn owner(secret: FieldBytes) -> FieldBytes {
    FieldBytes::from_field(note::owner(secret.field()).unwrap())
}
fn config(root: &Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
fn vote(result: VoteOutcome) -> Vote {
    match result {
        VoteOutcome::Vote(v) => v.vote,
        other => panic!("guarded vote required: {other:?}"),
    }
}
fn certificate(l: &Ledger, r: &Roster, phase: Phase, votes: &[Vote]) -> Certificate {
    Certificate::collect(&l.context(), r, phase, votes[0].tx, votes).unwrap()
}

impl Core {
    pub fn new(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(root, own, foreign, false, false, false, false, false, false)
    }
    pub fn new_delegation(root: &Path, own: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(root, own, operator, true, false, false, false, false, false)
    }
    pub fn new_reserve(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, false, false, false, false,
        )
    }
    pub fn new_inactive(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, true, false, false, false,
        )
    }
    pub fn new_move(root: &Path, delegator: FieldBytes, operator: FieldBytes) -> Self {
        Self::new_mode(
            root, delegator, operator, true, true, false, true, false, false,
        )
    }
    pub fn new_funded(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(root, own, foreign, false, false, false, false, true, false)
    }
    pub fn new_entry(root: &Path, own: FieldBytes, foreign: FieldBytes) -> Self {
        Self::new_mode(root, own, foreign, false, false, false, false, true, true)
    }
    fn new_mode(
        root: &Path,
        own: FieldBytes,
        foreign: FieldBytes,
        delegation: bool,
        reserve: bool,
        inactive: bool,
        move_mode: bool,
        fee_funding: bool,
        entry: bool,
    ) -> Self {
        let identities = (0..4)
            .map(|i| ProvisionedIdentity::provision(&config(root, i).identity).unwrap())
            .collect::<Vec<_>>();
        let public = identities
            .iter()
            .map(ProvisionedIdentity::public_key)
            .collect::<Vec<_>>();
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
        let mut finalizer_seed = [41; 32];
        if reserve || fee_funding {
            rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut finalizer_seed);
        }
        let finalizer = SigningKey::from_bytes(&finalizer_seed);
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
        let registry = supply::encode_registry(&native, &[]).unwrap();
        // Ordinary fixtures fully self-bond these allocations. The funded-fee
        // case leaves CEC30 liquid from the same conserved partition.
        let own_amount = if entry {
            1_200_030_000
        } else if fee_funding {
            1_200_000_030
        } else if inactive {
            300
        } else if reserve && !move_mode {
            2
        } else {
            1_200_000_000
        };
        let foreign_amount = if inactive {
            100
        } else if reserve && !move_mode {
            4
        } else if delegation {
            400_000_000
        } else {
            100_000_000
        };
        let allocations = [
            Allocation {
                asset: NATIVE,
                ordinal: 0,
                amount: own_amount,
                owner: owner(own),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 1,
                amount: foreign_amount,
                owner: owner(foreign),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 2,
                amount: 150 * gp::TRILLION - own_amount - foreign_amount,
                owner: owner(field(44)),
            },
            Allocation {
                asset: NATIVE,
                ordinal: 3,
                amount: 50 * gp::TRILLION,
                owner: owner(field(44)),
            },
        ];
        let allocation_bytes = supply::encode_allocations(&allocations).unwrap();
        let input = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocation_bytes,
        };
        let unpartitioned =
            genesis::build(&input, artifacts.identity(), policy.id().unwrap()).unwrap();
        let trust = genesis::Trust {
            artifact: genesis::artifact_identity(&unpartitioned),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let ordinary = Genesis::authenticate(&unpartitioned, &trust).unwrap();
        let mut plan = gp::Plan {
            config: gp::Config {
                network: [9; 32],
                campaign: [181; 32],
                rules: [182; 32],
                cutoff_policy: [183; 32],
                finalizer: finalizer.verifying_key().to_bytes(),
                protocol_self_bond_minimum: 1,
                schedule: gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
                classes: vec![
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PeerLync,
                ],
            },
            registrations: vec![],
            instructions: vec![],
            finalizer_signature: [0; 64],
        };
        let rc = plan
            .registration_context(
                ordinary.allocations(),
                artifacts.identity(),
                policy.id().unwrap(),
            )
            .unwrap();
        let mut order = (0..if inactive { 5u8 } else { 4u8 })
            .map(|i| {
                let mut admin_seed = [111 + i; 32];
                let mut consensus_seed = [121 + i; 32];
                if reserve || fee_funding {
                    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut admin_seed);
                    rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut consensus_seed);
                }
                let admin = SigningKey::from_bytes(&admin_seed);
                let consensus = SigningKey::from_bytes(&consensus_seed);
                (
                    gp::stable_pool_id([9; 32], admin.verifying_key().to_bytes()),
                    admin,
                    consensus,
                )
            })
            .collect::<Vec<_>>();
        order.sort_by_key(|(pool, _, _)| *pool);
        for (rank, (_, operator, consensus)) in order.into_iter().enumerate() {
            let paused = inactive && rank == 1;
            let rate = if reserve && rank == 1 {
                333_333
            } else {
                [0, 250_000, 500_000, 1_000_000][rank % 4]
            };
            let registration = gp::Registration {
                pool: gp::stable_pool_id([9; 32], operator.verifying_key().to_bytes()),
                operator: operator.verifying_key().to_bytes(),
                consensus: consensus.verifying_key().to_bytes(),
                financial_owner: owner(if inactive && !paused {
                    field(44)
                } else if delegation || rank == 2 {
                    foreign
                } else {
                    own
                }),
                initial_commission: rate,
                commission: rate,
                maximum_commission: rate,
                self_bond_minimum: 1,
                metadata: "Core component pool".into(),
                sequence: 0,
                paused,
                retired: false,
            };
            plan.registrations.push(gp::SignedRegistration {
                admin_signature: operator
                    .sign(&registration.admin_message(rc).unwrap())
                    .to_bytes(),
                consensus_pop: consensus
                    .sign(&registration.pop_message(rc).unwrap())
                    .to_bytes(),
                registration,
            });
        }
        plan.registrations.sort_by_key(|r| r.registration.pool);
        let own_pool = plan
            .registrations
            .iter()
            .find(|r| r.registration.commission == if reserve { 333_333 } else { 250_000 })
            .unwrap()
            .registration
            .pool;
        let foreign_pool = plan
            .registrations
            .iter()
            .find(|r| r.registration.commission == 500_000)
            .unwrap()
            .registration
            .pool;
        let ic = plan
            .instruction_context(
                ordinary.allocations(),
                artifacts.identity(),
                policy.id().unwrap(),
            )
            .unwrap();
        let owners = gp::OwnerArtifacts::derive().unwrap();
        let funding = if inactive {
            vec![(0, own), (1, foreign), (2, field(44))]
        } else {
            vec![(0, own), (1, foreign)]
        };
        for (ordinal, secret) in funding {
            let instruction = gp::Instruction {
                allocation: gp::AllocationKey {
                    asset: NATIVE,
                    ordinal,
                },
                revision: 1,
                legs: if delegation && ordinal == 0 {
                    vec![gp::Leg {
                        pool: own_pool,
                        amount: own_amount,
                        role: gp::Role::Delegation,
                    }]
                } else {
                    plan.registrations
                        .iter()
                        .filter(|r| r.registration.financial_owner == owner(secret))
                        .map(|r| gp::Leg {
                            pool: r.registration.pool,
                            amount: if inactive && r.registration.paused {
                                foreign_amount
                            } else if reserve && !move_mode {
                                1
                            } else if !delegation && r.registration.pool == own_pool {
                                1_000_000_000
                            } else {
                                100_000_000
                            },
                            role: gp::Role::SelfBond,
                        })
                        .collect()
                },
            };
            plan.instructions.push(gp::SignedInstruction {
                evidence: owners
                    .prove(secret.field(), instruction.message(ic).unwrap())
                    .unwrap(),
                instruction,
            });
        }
        plan.finalizer_signature = finalizer
            .sign(
                &plan
                    .manifest_message(
                        ordinary.allocations(),
                        artifacts.identity(),
                        policy.id().unwrap(),
                    )
                    .unwrap(),
            )
            .to_bytes();
        let bytes = genesis::build_partitioned(
            &input,
            artifacts.identity(),
            policy.id().unwrap(),
            &plan.encode().unwrap(),
        )
        .unwrap();
        let trust = genesis::Trust {
            artifact: genesis::artifact_identity(&bytes),
            proof: artifacts.identity(),
            policy: policy.id().unwrap(),
        };
        let g = Genesis::authenticate(&bytes, &trust).unwrap();
        let roster = g.partition().pools().iter().filter(|p| p.selected).zip(&public).enumerate().map(|(i, (p, key))| serde_json::json!({ "cec_public_key_hex":hex::encode(key), "comet_public_key_hex":hex::encode(p.registration.consensus), "transport_peer_id":Keypair::ed25519_from_bytes([131 + i as u8; 32]).unwrap().public().to_peer_id().to_string() })).collect::<Vec<_>>();
        let descriptor = cj::encode(&serde_json::json!({
            "schema_version":if entry {"cec-network-dpos-s06-entry-core-v1"} else {"cec-network-dpos-s05-p8-core-v1"}, "genesis_artifact":hex::encode(trust.artifact), "profile_id":hex::encode(artifacts.identity()), "roster":roster,
            "consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":131072,"max_checkpoint_bytes":1048576,"max_checkpoint_transactions":64},
            "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,"max_work":policy.max_work.to_string()},
            "staking":{"initial_height":1,"protocol_minimum":1,"trust_seconds":if delegation {432000}else{5},"evidence_seconds":if delegation {518400}else{6},"unbonding_seconds":if delegation {604800}else{7},"local_profile_hex":hex::encode(if entry {cec_ledger::staking::funded_entry_core_profile()} else {cec_ledger::staking::reserve_core_profile()})}
        })).unwrap();
        let trust = InitializationTrust {
            genesis: trust,
            descriptor: cec_ledger::descriptor_digest(&descriptor),
        };
        if delegation || fee_funding {
            std::fs::write(root.join("descriptor.json"), &descriptor).unwrap();
            std::fs::write(root.join("genesis.bin"), &bytes).unwrap();
            std::fs::write(
                root.join("pins.json"),
                serde_json::to_vec(&[
                    trust.genesis.artifact,
                    trust.genesis.proof,
                    trust.genesis.policy,
                    trust.descriptor,
                ])
                .unwrap(),
            )
            .unwrap();
        }
        let crypto = NativeCrypto::new();
        let make_ledger = || {
            Ledger::initialize_nam(&crypto, artifacts.clone(), &descriptor, &bytes, &trust).unwrap()
        };
        let ledger = make_ledger();
        let initial_backing = ledger
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|p| {
                (
                    p,
                    ledger
                        .staking()
                        .unwrap()
                        .diagnostics_for(p)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        let pages = PagedLedger::import_genesis(&root.join("pages"), &ledger).unwrap();
        let writers = identities
            .into_iter()
            .enumerate()
            .map(|(i, id)| {
                DurableWriter::create_nam_with_limits(
                    config(root, i),
                    id,
                    make_ledger(),
                    WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap()
            })
            .collect();
        Self {
            initial: ledger.clone(),
            ledger,
            pages,
            writers,
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 0,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal: vec![],
            state_hashes: BTreeMap::new(),
        }
    }
    /// Test-only continuation of the current retained two-block component.
    /// Original signed checkpoint records and all four guarded stores own the
    /// result. Rebuild only a fresh public view; never issue votes or proofs.
    pub fn reopen_retained_component(root: &Path) -> Self {
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&std::fs::read(root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        let crypto = NativeCrypto::new();
        let initial = Ledger::initialize_nam(
            &crypto,
            Arc::new(Artifacts::derive().unwrap()),
            &std::fs::read(root.join("descriptor.json")).unwrap(),
            &std::fs::read(root.join("genesis.bin")).unwrap(),
            &trust,
        )
        .expect("retained current profile/context must match; no conversion");
        let writers = (0..4)
            .map(|i| {
                DurableWriter::open_nam_with_limits(config(root, i), initial.clone(), limits())
                    .unwrap()
            })
            .collect::<Vec<_>>();
        let final_snapshot = writers[0].snapshot().unwrap();
        assert_eq!(
            final_snapshot.height(),
            2,
            "retained prepared-archive fixture cut"
        );
        for writer in &writers {
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                final_snapshot.state_hash()
            );
        }
        let mut suffix = [0; 16];
        rand_core::RngCore::fill_bytes(&mut rand_core::OsRng, &mut suffix);
        let pages_root = root.join(format!("retained-public-pages-{}", hex::encode(suffix)));
        let mut pages = PagedLedger::import_genesis(&pages_root, &initial).unwrap();
        let mut ledger = initial.clone();
        let mut journal = Vec::new();
        let mut state_hashes = BTreeMap::new();
        for height in 1..=final_snapshot.height() {
            let record = writers[0].checkpoint_record(height).unwrap().unwrap();
            assert!(record.committed);
            assert_eq!(record.height, height);
            assert_eq!(record.previous_hash, ledger.state_hash());
            for writer in &writers {
                assert_eq!(
                    writer.checkpoint_record(height).unwrap().as_ref(),
                    Some(&record)
                );
            }
            let context = BlockContext {
                height,
                time: record.time,
                engine_hash: Some(record.engine_block_hash),
            };
            let native = record
                .native_input
                .clone()
                .expect("original native component input required");
            let checked = ledger
                .prepare_with_native_context(&crypto, context, &record.entries, &native)
                .unwrap();
            let paged = pages
                .prepare_with_native_context(&crypto, context, &record.entries, &native)
                .unwrap();
            assert_eq!(checked.input_hash(), record.input_hash);
            assert_eq!(checked.state_hash(), record.state_hash);
            assert_eq!(paged.state_hash(), record.state_hash);
            assert_eq!(paged.root(), record.root);
            ledger.activate(&checked).unwrap();
            pages.activate(&paged).unwrap();
            assert_eq!(pages.tree_size(), record.tree_size);
            state_hashes.insert(height, record.state_hash);
            journal.push((context, record.entries, native));
        }
        assert_eq!(ledger.state_hash(), final_snapshot.state_hash());
        assert_eq!(pages.state_hash(), final_snapshot.state_hash());
        assert_eq!(
            ledger.staking().unwrap().encode().unwrap(),
            final_snapshot.staking().unwrap().encode().unwrap()
        );
        let initial_backing = initial
            .staking()
            .unwrap()
            .pool_ids()
            .into_iter()
            .map(|pool| {
                (
                    pool,
                    initial
                        .staking()
                        .unwrap()
                        .diagnostics_for(pool)
                        .unwrap()
                        .backing,
                )
            })
            .collect();
        let pools = initial.descriptor().nam_genesis().partition().pools();
        let own_pool = pools
            .iter()
            .find(|p| p.registration.commission == 250_000)
            .unwrap()
            .registration
            .pool;
        let foreign_pool = pools
            .iter()
            .find(|p| p.registration.commission == 500_000)
            .unwrap()
            .registration
            .pool;
        Self {
            ledger,
            initial,
            pages,
            writers,
            proofs: dpos::Artifacts::derive().unwrap(),
            proof_count: 0,
            own_pool,
            foreign_pool,
            crypto,
            initial_backing,
            root: root.to_path_buf(),
            journal,
            state_hashes,
        }
    }
    pub fn share(&self, pool: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        let credit = s
            .commission_credit_through(pool, self.ledger.height())
            .unwrap();
        Witness::adoption(
            s.binding(),
            s.checkpoint(),
            credit.identity,
            secret.field(),
            credit.metadata.clone(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
        .with_commission_selection(credit.selection())
        .unwrap()
    }
    pub fn capture(&self, pool: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        Witness::reserve_capture(
            s.binding(),
            s.checkpoint(),
            s.reserve_selection(pool).unwrap(),
            secret.field(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
    }
    pub fn realize(&self, result: [u8; 32], secret: FieldBytes) -> Witness {
        let s = self.ledger.staking().unwrap();
        Witness::reserve_realization(
            s.binding(),
            s.checkpoint(),
            result,
            secret.field(),
            s.reserve_realization_metadata(result).unwrap(),
            self.ledger.descriptor().nam_context().identity(),
            FieldBytes::new(self.ledger.root()).unwrap(),
        )
        .unwrap()
    }
    pub fn prove(&mut self, witness: &Witness) -> Candidate {
        let candidate = cec_nam::proof::Prover::new(self.ledger.descriptor().nam_artifacts())
            .unwrap()
            .fund_claim(
                self.ledger.descriptor().nam_context(),
                &self.proofs,
                witness,
                vec![],
                &[],
                0,
            )
            .unwrap();
        self.proof_count += 1;
        candidate
    }
    pub fn rejects_candidate(&self, candidate: &Candidate) -> bool {
        match candidate.encode() {
            Ok(bytes) => self.ledger.verify_payment(&self.crypto, &bytes).is_err(),
            Err(_) => true,
        }
    }
    pub fn apply(&mut self, candidate: Option<&Candidate>) {
        self.apply_inner(candidate, false, None, vec![])
    }
    pub fn apply_with_stage_interruption(&mut self, candidate: &Candidate) {
        self.apply_inner(Some(candidate), true, None, vec![])
    }
    pub fn apply_at(
        &mut self,
        candidate: Option<&Candidate>,
        seconds: u64,
        nanos: u32,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) {
        self.apply_inner(candidate, false, Some((seconds, nanos)), evidence)
    }
    pub fn apply_at_with_stage_interruption(
        &mut self,
        candidate: &Candidate,
        seconds: u64,
        nanos: u32,
    ) {
        self.apply_inner(Some(candidate), true, Some((seconds, nanos)), vec![])
    }
    /// Exercise a scheduler-owned effective debit, without an owner callback at E.
    pub fn apply_empty_at_with_stage_interruption(&mut self, seconds: u64, nanos: u32) {
        self.apply_inner(None, true, Some((seconds, nanos)), vec![])
    }
    pub fn certified_entries(&self, candidate: Option<&Candidate>) -> Vec<Vec<u8>> {
        candidate
            .map(|c| {
                let bytes = c.encode().unwrap();
                self.ledger.verify_payment(&self.crypto, &bytes).unwrap();
                let r = self.ledger.cec_roster_at(self.ledger.height() + 1).unwrap();
                let rv = self
                    .writers
                    .iter()
                    .map(|w| vote(w.reserve(&bytes).unwrap()))
                    .collect::<Vec<_>>();
                let rc = certificate(&self.ledger, &r, Phase::Reserve, &rv);
                let pv = self
                    .writers
                    .iter()
                    .map(|w| vote(w.publish(&bytes, &rc.encode().unwrap()).unwrap()))
                    .collect::<Vec<_>>();
                let pc = certificate(&self.ledger, &r, Phase::Publish, &pv);
                let mut entry = vec![];
                put_bytes(
                    &mut entry,
                    &Receipt::encode_selected(&bytes, &rc, &pc, ReceiptProfile::Nam).unwrap(),
                )
                .unwrap();
                vec![entry]
            })
            .unwrap_or_default()
    }
    /// Deliberately supplied time/evidence are COMPONENT DATA, not native input verification.
    pub fn next_input(
        &self,
        seconds: u64,
        nanos: u32,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) -> (BlockContext, NativeBlockInput) {
        let h = self.ledger.height() + 1;
        let mut engine = [91; 32];
        engine[..8].copy_from_slice(&h.to_le_bytes());
        let ctx = BlockContext {
            height: h,
            time: Some(ConsensusTime {
                seconds: seconds as i64,
                nanos,
            }),
            engine_hash: Some(engine),
        };
        let powers = |height| {
            let mut p = self
                .ledger
                .staking()
                .unwrap()
                .authority_at(height)
                .unwrap()
                .into_iter()
                .map(|v| NativePower {
                    consensus: v.consensus,
                    power: v.power,
                })
                .collect::<Vec<_>>();
            p.sort_by_key(|p| p.consensus);
            p
        };
        let native = NativeBlockInput {
            current: powers(h),
            next: powers(h + 1),
            evidence_hash: [188; 32],
            evidence,
        };
        (ctx, native)
    }
    fn apply_inner(
        &mut self,
        candidate: Option<&Candidate>,
        interrupt: bool,
        time: Option<(u64, u32)>,
        evidence: Vec<cec_ledger::staking::ObservedEvidence>,
    ) {
        let entries = self.certified_entries(candidate);
        let h = self.ledger.height() + 1;
        let (seconds, nanos) = time.unwrap_or((h, 37));
        let (ctx, native) = self.next_input(seconds, nanos, evidence);
        let engine = ctx.engine_hash.unwrap();
        if !entries.is_empty() {
            // Both maintained proposal interfaces are ordered transient folds.
            let selected = self
                .ledger
                .proposal_candidates_with_context(&self.crypto, ctx, entries.clone())
                .prepare_selected(&[0])
                .unwrap();
            let processed = self
                .ledger
                .prepare_with_context(&self.crypto, ctx, &entries)
                .unwrap();
            for preview in [&selected, &processed] {
                assert!(!preview.native_authenticated());
                if matches!(candidate.unwrap().body.kind, Kind::DposClaim { .. }) {
                    assert!(preview.staking().unwrap().encode().is_err());
                }
                assert!(self.ledger.clone().activate(preview).is_err());
            }
            assert!(
                self.ledger
                    .proposal_candidates_with_context(
                        &self.crypto,
                        ctx,
                        vec![entries[0].clone(), entries[0].clone()]
                    )
                    .prepare_selected(&[0, 1])
                    .is_err()
            );
            assert!(
                self.ledger
                    .prepare_with_context(
                        &self.crypto,
                        ctx,
                        &[entries[0].clone(), entries[0].clone()]
                    )
                    .is_err()
            );
            assert!(self.writers[0].stage_checkpoint(processed, engine).is_err());
        }
        let expected = self
            .ledger
            .prepare_with_native_context(&self.crypto, ctx, &entries, &native)
            .unwrap();
        let pages = self
            .pages
            .prepare_with_native_context(&self.crypto, ctx, &entries, &native)
            .unwrap();
        assert_eq!(expected.state_hash(), pages.state_hash());
        if interrupt {
            std::fs::write(
                self.root.join("stage-entry.bin"),
                entries.first().map(Vec::as_slice).unwrap_or_default(),
            )
            .unwrap();
            std::fs::write(
                self.root.join("stage-time.json"),
                serde_json::to_vec(&(seconds, nanos)).unwrap(),
            )
            .unwrap();
            drop(self.writers.remove(0));
            let child = std::process::Command::new(std::env::current_exe().unwrap())
                .args(["--exact", "wallet_store::dpos_mixed_tests::exit_tests::genuine_partial_delegation_exit_archive_and_replay", "--ignored", "--nocapture", "--test-threads=1"])
                .env("CEC_S06_P1_STAGE_CHILD", &self.root)
                .output().unwrap();
            assert_eq!(
                child.status.code(),
                Some(73),
                "Stage child: {}",
                String::from_utf8_lossy(&child.stderr)
            );
            let writer = DurableWriter::open_nam_with_limits(
                config(&self.root, 0),
                self.initial.clone(),
                limits(),
            )
            .unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
            assert!(!writer.checkpoint_record(h).unwrap().unwrap().committed);
            self.writers.insert(0, writer);
        }
        for writer in &self.writers {
            let record = writer
                .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
                .unwrap();
            writer.commit_checkpoint(h, record.input_hash).unwrap();
            assert_eq!(
                writer.snapshot().unwrap().state_hash(),
                expected.state_hash()
            );
        }
        self.ledger.activate(&expected).unwrap();
        self.pages.activate(&pages).unwrap();
        if interrupt {
            let retried = self.writers[0]
                .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
                .unwrap();
            assert!(retried.committed);
            assert_eq!(
                self.writers[0].snapshot().unwrap().state_hash(),
                self.ledger.state_hash()
            );
        }
        self.state_hashes.insert(h, self.ledger.state_hash());
        self.journal.push((ctx, entries, native));
        self.conservation();
    }
    pub fn complete_handover(&self, old_height: u64, new_height: u64) {
        use cec_core::handover::{Completion, Manifest};
        let old = self.ledger.cec_roster_at(old_height).unwrap();
        let new = self.ledger.cec_roster_at(new_height).unwrap();
        let transition = self.writers[0].handover_transition().unwrap();
        let reports = self
            .writers
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap())
            .collect();
        let manifest = Manifest::new(reports, &old, &new).unwrap();
        let acks = self
            .writers
            .iter()
            .map(|w| w.install_financial(&manifest).unwrap())
            .collect();
        let completion = Completion { manifest, acks };
        completion.verify(&old, &new).unwrap();
        for w in &self.writers {
            w.release_financial(&completion).unwrap();
        }
    }
    pub fn contradictory_stage_refuses(&self) {
        let (ctx, entries, native) = self.journal.last().unwrap();
        let mut conflicting = native.clone();
        conflicting.evidence_hash[0] ^= 1;
        let head = self.writers[0].committed_head().unwrap();
        assert!(matches!(
            self.writers[0].prepare_checkpoint_with_native_context(
                *ctx,
                entries,
                ctx.engine_hash.unwrap(),
                &conflicting
            ),
            Err(cec_store::StoreError::ReplayMismatch)
        ));
        assert!(self.writers[0].status().unwrap().signing_halted);
        assert_eq!(self.writers[0].committed_head().unwrap(), head);
        assert_eq!(
            self.writers[0].snapshot().unwrap().state_hash(),
            self.ledger.state_hash()
        );
    }
    /// Retain public COMPONENT DATA only. Signers, wallets and native histories
    /// are outside this bounded page/initialization dependency closure.
    pub fn archive_public_closure(&self) -> Vec<u8> {
        let files = collect_public_pages(&self.root.join("pages")).unwrap();
        let descriptor = read_public_file(&self.root.join("descriptor.json")).unwrap();
        let genesis = read_public_file(&self.root.join("genesis.bin")).unwrap();
        let pins = serde_json::from_slice(&read_public_file(&self.root.join("pins.json")).unwrap())
            .unwrap();
        let head = self.pages.descriptor().encode().unwrap();
        assert!(
            files.values().map(Vec::len).sum::<usize>()
                + descriptor.len()
                + genesis.len()
                + head.len()
                <= PUBLIC_RAW_CAP
        );
        let bytes = serde_json::to_vec(&ComponentPublicClosure {
            version: 1,
            descriptor: cec_api::encode(&descriptor),
            genesis: cec_api::encode(&genesis),
            pins,
            head: cec_api::encode(&head),
            state_hashes: self.state_hashes.clone(),
            files: files
                .into_iter()
                .map(|(path, bytes)| (path, cec_api::encode(&bytes)))
                .collect(),
        })
        .unwrap();
        assert!(bytes.len() <= PUBLIC_JSON_CAP);
        bytes
    }

    /// Reopen exclusively from the imported archive's selected public objects.
    /// An existing extraction must still be byte complete; never heal a missing
    /// dependency from this fixture or silently re-extract it on later reopen.
    pub fn reopen_archived_public(
        &self,
        store: &crate::indexed_store::IndexedStore,
    ) -> crate::Result<(PagedLedger, BTreeMap<u64, [u8; 32]>)> {
        use crate::WalletError;
        let bytes = store.component_retained_public_closure()?;
        if bytes.len() > PUBLIC_JSON_CAP {
            return Err(WalletError::Limit);
        }
        let closure: ComponentPublicClosure =
            serde_json::from_slice(&bytes).map_err(|_| WalletError::Artifact)?;
        if closure.version != 1 || closure.files.len() > PUBLIC_FILE_CAP {
            return Err(WalletError::Artifact);
        }
        let decode =
            |value: &str| cec_api::decode(value, PUBLIC_RAW_CAP).map_err(|_| WalletError::Artifact);
        let descriptor = decode(&closure.descriptor)?;
        let genesis = decode(&closure.genesis)?;
        let head_bytes = decode(&closure.head)?;
        let initial = self.initial.descriptor();
        let initial_genesis = initial.nam_genesis();
        let expected_pins = [
            initial_genesis.artifact_identity(),
            initial_genesis.context().proof,
            initial_genesis.context().policy,
            cec_ledger::descriptor_digest(initial.bytes()),
        ];
        if descriptor != initial.bytes()
            || genesis != initial_genesis.bytes()
            || closure.pins != expected_pins
        {
            return Err(WalletError::Network);
        }
        let metadata = store
            .joint_head()?
            .selected_backup_objects()
            .map_err(|_| WalletError::Artifact)?;
        if metadata
            .get(2)
            .is_none_or(|(_, bytes)| *bytes != head_bytes)
        {
            return Err(WalletError::History);
        }
        let head = cec_ledger::paged_state::PagedStateDescriptor::decode(&head_bytes)
            .map_err(|_| WalletError::Artifact)?;
        if head.context() != self.initial.context()
            || head.genesis() != self.initial.genesis_hash()
            || closure.state_hashes.len() as u64 != head.height()
            || closure.state_hashes.keys().copied().ne(1..=head.height())
            || closure.state_hashes.get(&head.height()) != Some(&head.state_hash())
        {
            return Err(WalletError::History);
        }
        let mut files = BTreeMap::new();
        let mut total = descriptor.len() + genesis.len() + head_bytes.len();
        for (name, encoded) in closure.files {
            if !public_page_name(&name) {
                return Err(WalletError::Artifact);
            }
            let bytes = decode(&encoded)?;
            total = total.checked_add(bytes.len()).ok_or(WalletError::Limit)?;
            if total > PUBLIC_RAW_CAP {
                return Err(WalletError::Limit);
            }
            files.insert(name, bytes);
        }
        let directory = store
            .joint_head()?
            .objects_directory()
            .parent()
            .ok_or(WalletError::Artifact)?
            .join("component-public-pages");
        if directory.exists() || std::fs::symlink_metadata(&directory).is_ok() {
            if collect_public_pages(&directory)? != files {
                return Err(WalletError::History);
            }
        } else {
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(&directory)
                .map_err(|_| WalletError::Io)?;
            for namespace in cec_ledger::paged_state::PagedStateDescriptor::index_names() {
                std::fs::DirBuilder::new()
                    .recursive(true)
                    .mode(0o700)
                    .create(directory.join(namespace).join("objects"))
                    .map_err(|_| WalletError::Io)?;
            }
            std::fs::DirBuilder::new()
                .mode(0o700)
                .create(directory.join("orchard"))
                .map_err(|_| WalletError::Io)?;
            for (name, bytes) in files {
                let mut file = std::fs::OpenOptions::new()
                    .write(true)
                    .create_new(true)
                    .mode(0o444)
                    .custom_flags(0x20000)
                    .open(directory.join(name))
                    .map_err(|_| WalletError::Io)?;
                file.write_all(&bytes).map_err(|_| WalletError::Io)?;
                file.sync_all().map_err(|_| WalletError::Io)?;
            }
        }
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: closure.pins[0],
                proof: closure.pins[1],
                policy: closure.pins[2],
            },
            descriptor: closure.pins[3],
        };
        let pages = PagedLedger::open_nam(
            &directory,
            &descriptor,
            &genesis,
            &trust,
            initial.nam_artifacts(),
            &head,
        )
        .map_err(|_| WalletError::History)?;
        Ok((pages, closure.state_hashes))
    }

    pub fn reopen_pages(
        &self,
        descriptor: &cec_ledger::paged_state::PagedStateDescriptor,
    ) -> PagedLedger {
        let pins: [[u8; 32]; 4] =
            serde_json::from_slice(&std::fs::read(self.root.join("pins.json")).unwrap()).unwrap();
        let trust = InitializationTrust {
            genesis: genesis::Trust {
                artifact: pins[0],
                proof: pins[1],
                policy: pins[2],
            },
            descriptor: pins[3],
        };
        PagedLedger::open_nam(
            &self.root.join("pages"),
            &std::fs::read(self.root.join("descriptor.json")).unwrap(),
            &std::fs::read(self.root.join("genesis.bin")).unwrap(),
            &trust,
            self.initial.descriptor().nam_artifacts(),
            descriptor,
        )
        .unwrap()
    }
    pub fn replay_and_reopen(&mut self) {
        let mut replay = self.initial.clone();
        for (context, entries, native) in &self.journal {
            let checked = replay
                .prepare_with_native_context(&self.crypto, *context, entries, native)
                .unwrap();
            replay.activate(&checked).unwrap();
        }
        assert_eq!(replay.state_hash(), self.ledger.state_hash());
        assert_eq!(
            replay.staking().unwrap().encode().unwrap(),
            self.ledger.staking().unwrap().encode().unwrap()
        );
        if self.root.join("pins.json").is_file() {
            let reopened = self.reopen_pages(&self.pages.descriptor());
            assert_eq!(reopened.state_hash(), self.ledger.state_hash());
            assert_eq!(
                reopened.staking().unwrap().encode().unwrap(),
                self.ledger.staking().unwrap().encode().unwrap()
            );
            self.pages = reopened;
        }
        self.writers.clear();
        self.writers = (0..4)
            .map(|i| {
                let writer = DurableWriter::open_nam_with_limits(
                    config(&self.root, i),
                    self.initial.clone(),
                    WriterResourceLimits {
                        max_journal_bytes: 64 * 1024 * 1024 * 1024,
                        ..Default::default()
                    },
                )
                .unwrap();
                assert_eq!(
                    writer.snapshot().unwrap().state_hash(),
                    self.ledger.state_hash()
                );
                assert_eq!(
                    writer
                        .snapshot()
                        .unwrap()
                        .staking()
                        .unwrap()
                        .encode()
                        .unwrap(),
                    self.ledger.staking().unwrap().encode().unwrap()
                );
                writer
            })
            .collect();
    }
    pub fn public_accounting(&self) -> serde_json::Value {
        let state = self.ledger.staking().unwrap();
        let pools = state.pool_ids().into_iter().map(|pool| {
            let d = state.diagnostics_for(pool).unwrap();
            serde_json::json!({"pool":hex::encode(pool),"backing_quanta":d.backing.get(),"live_reserve_quanta":d.commission_reserve.get(),"held_reserve_quanta":d.held_reserve.get(),"funded_reward_quanta":d.funded_rewards.to_string(),"minted_share_units":d.commission_units.get(),"materialized_share_units":d.commission_materialized_units.get(),"outstanding_share_units":d.commission_units.checked_sub(d.commission_materialized_units).unwrap().get(),"pending_reserve_quanta":d.commission_pending_reserve.get(),"realized_reserve_quanta":d.commission_materialized_reserve.get(),"paid_native_quanta":d.paid_native.to_string()})
        }).collect::<Vec<_>>();
        serde_json::json!({"height":self.ledger.height(),"funded_subsidy_atoms":state.funded_subsidy_atoms().to_string(),"funded_fee_atoms":state.funded_fee_atoms().to_string(),"ordinary_tree_count_initial":self.initial.tree_size(),"ordinary_tree_count_final":self.ledger.tree_size(),"ordinary_tree_root_unchanged":self.initial.root()==self.ledger.root(),"pools":pools})
    }
    pub fn accrue(&mut self, require_share: bool) {
        for _ in 0..96 {
            self.apply(None);
            let s = self.ledger.staking().unwrap();
            if s.diagnostics_for(self.own_pool).unwrap().commission_reserve > dpos::Units::ZERO
                && (!require_share
                    || s.commission_credit_through(self.own_pool, self.ledger.height())
                        .is_ok())
            {
                return;
            }
        }
        panic!("bounded funded accounting did not produce mixed commission inventory");
    }
    pub fn conservation(&self) {
        let s = self.ledger.staking().unwrap();
        let mut assets = 0u128;
        for pool in s.pool_ids() {
            let d = s.diagnostics_for(pool).unwrap();
            let actual = u128::from(d.backing.get())
                + u128::from(d.held_reserve.get())
                + u128::from(d.commission_reserve.get())
                + u128::from(d.unbonded.get())
                + d.paid_native;
            assert_eq!(
                actual,
                u128::from(self.initial_backing[&pool].get())
                    + d.funded_rewards
                    + d.funded_deposits
                    + d.transfer_in
                    - d.transfer_out
            );
            assets += actual;
        }
        assert_eq!(
            assets,
            self.initial_backing
                .values()
                .map(|x| u128::from(x.get()))
                .sum::<u128>()
                + (s.funded_subsidy_atoms() + s.funded_fee_atoms()) * u128::from(dpos::Q)
                + s.pool_ids()
                    .iter()
                    .map(|pool| s.diagnostics_for(*pool).unwrap().funded_deposits)
                    .sum::<u128>()
        );
    }
}

impl crate::wallet_store::pndr_recovery::DposRecoveryView for Core {
    fn commitment(&mut self, position: u64) -> crate::Result<[u8; 32]> {
        self.ledger
            .commitments()
            .get(position as usize)
            .copied()
            .ok_or(crate::WalletError::History)
    }
    fn spend(&mut self, nf: &[u8; 32]) -> crate::Result<Option<[u8; 32]>> {
        Ok(self.ledger.spends().get(nf).copied())
    }
    fn state_hash_at(&mut self, height: u64) -> crate::Result<[u8; 32]> {
        if height == 0 {
            return Ok(self.initial.state_hash());
        }
        self.state_hashes
            .get(&height)
            .copied()
            .ok_or(crate::WalletError::History)
    }
    fn note_tree(&mut self) -> crate::Result<([u8; 32], u64)> {
        Ok((self.ledger.root(), self.ledger.tree_size()))
    }
    fn staking(&mut self) -> crate::Result<Option<cec_ledger::staking::State>> {
        Ok(self.ledger.staking().cloned())
    }
    fn accepted_root(&mut self, root: &[u8; 32]) -> crate::Result<bool> {
        Ok(self.ledger.accepted_roots().contains(root))
    }
    fn applied(&mut self, tx: &[u8; 32]) -> crate::Result<Option<(u64, u32)>> {
        Ok(self.ledger.applied().get(tx).copied())
    }
    fn payment_count(&self) -> crate::Result<u64> {
        Ok(self.ledger.committed_payments().len() as u64)
    }
    fn payment(&mut self, index: u64) -> crate::Result<PublicPaymentRow> {
        self.pages
            .payment(index)
            .map_err(|_| crate::WalletError::History)
    }
}

fn limits() -> WriterResourceLimits {
    WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}
/// A real child stops after durable Stage, before Activate; reopens the SAME guard.
pub(super) fn stage_child() -> bool {
    let Ok(root) = std::env::var("CEC_S06_P1_STAGE_CHILD") else {
        return false;
    };
    let root = std::path::PathBuf::from(root);
    let pins: [[u8; 32]; 4] =
        serde_json::from_slice(&std::fs::read(root.join("pins.json")).unwrap()).unwrap();
    let trust = InitializationTrust {
        genesis: genesis::Trust {
            artifact: pins[0],
            proof: pins[1],
            policy: pins[2],
        },
        descriptor: pins[3],
    };
    let ledger = Ledger::initialize_nam(
        &NativeCrypto::new(),
        Arc::new(Artifacts::derive().unwrap()),
        &std::fs::read(root.join("descriptor.json")).unwrap(),
        &std::fs::read(root.join("genesis.bin")).unwrap(),
        &trust,
    )
    .unwrap();
    let writer = DurableWriter::open_nam_with_limits(config(&root, 0), ledger, limits()).unwrap();
    let ledger = writer.snapshot().unwrap();
    let h = ledger.height() + 1;
    let (seconds, nanos): (u64, u32) =
        serde_json::from_slice(&std::fs::read(root.join("stage-time.json")).unwrap()).unwrap();
    let mut engine = [91; 32];
    engine[..8].copy_from_slice(&h.to_le_bytes());
    let ctx = BlockContext {
        height: h,
        time: Some(ConsensusTime {
            seconds: seconds as i64,
            nanos,
        }),
        engine_hash: Some(engine),
    };
    let powers = |height| {
        let mut p = ledger
            .staking()
            .unwrap()
            .authority_at(height)
            .unwrap()
            .into_iter()
            .map(|v| NativePower {
                consensus: v.consensus,
                power: v.power,
            })
            .collect::<Vec<_>>();
        p.sort_by_key(|p| p.consensus);
        p
    };
    let native = NativeBlockInput {
        current: powers(h),
        next: powers(h + 1),
        evidence_hash: [188; 32],
        evidence: vec![],
    };
    let entry = std::fs::read(root.join("stage-entry.bin")).unwrap();
    let entries = if entry.is_empty() {
        vec![]
    } else {
        vec![entry]
    };
    let record = writer
        .prepare_checkpoint_with_native_context(ctx, &entries, engine, &native)
        .unwrap();
    assert!(!record.committed);
    assert_eq!(writer.snapshot().unwrap().state_hash(), ledger.state_hash());
    std::process::exit(73);
}
