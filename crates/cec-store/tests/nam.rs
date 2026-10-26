//! Genuine NAM core composition over public synthetic allocations and identities.
//! Synthetic engine hashes authorize this isolated core fixture only; no network
//! admission, owner-runtime journey, or validator distribution is exercised.
use cec_core::{
    certificate::{Certificate, Receipt, ReceiptProfile, Vote},
    cj,
    wire::{Phase, Reader, put_bytes},
};
use cec_crypto::{CheckedPayment, CryptoError, NativeCrypto};
use cec_ledger::{
    BlockContext, FeeHolding, InitializationTrust, Ledger,
    paged_state::{PagedLedger, PagedStateDescriptor},
    state_view::StateView,
};
use cec_nam::{
    Id,
    fees::{ResourcePolicy, ResourceUsage},
    genesis::{self, Genesis, Trust},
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
        std::fs::remove_dir_all(&self.0).unwrap();
    }
}
struct Fixture {
    artifacts: Arc<Artifacts>,
    prover: Prover,
    genesis: Genesis,
    genesis_bytes: Vec<u8>,
    trust: InitializationTrust,
    descriptor: Vec<u8>,
}
impl Fixture {
    fn new(writer_key: Id) -> Self {
        let artifacts = Arc::new(Artifacts::derive().unwrap());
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
            "resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":policy.max_public_bytes,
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
    fn ledger(&self, crypto: &NativeCrypto) -> Ledger {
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
    let summary = StateView::summary(paged);
    assert_eq!(summary.spent_count, memory.spends().len() as u64);
    assert_eq!(summary.applied_count, memory.applied().len() as u64);
    assert_eq!(summary.root_count, memory.accepted_roots().len() as u64);
    assert_eq!(summary.issued, memory.issued());
    assert_eq!(summary.fees, memory.collected_fees());
    assert_eq!(
        (
            summary.sealed_count,
            summary.seal_count,
            summary.control_count
        ),
        (0, 0, 0)
    );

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
    assert!(Ledger::initialize(&crypto, &f.descriptor, &[], &[]).is_err());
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
        crypto.verify_nam_payment(&mixed_bytes, f.genesis.context(), f.artifacts.clone(), &[]),
        Err(CryptoError::UnknownAnchor)
    ));
    let mut wrong_context = f.genesis.context().clone();
    wrong_context.policy[0] ^= 1;
    assert!(
        crypto
            .verify_nam_payment(
                &mixed_bytes,
                &wrong_context,
                f.artifacts.clone(),
                &[memory.root()]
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
    assert!(CheckedPayment::try_from(verified).is_err());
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
