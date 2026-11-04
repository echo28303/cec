//! S05-P4 uses genuine monetary proofs and four independent guarded writers.
//! Genesis allocations, identities and block inputs are synthetic core fixtures;
//! NativeBlockInput still has to match the complete maintained staking authority.
use super::*;
use cec_core::certificate::Roster;
use cec_ledger::{ConsensusTime, NativeBlockInput, NativePower};
use cec_store::VoteOutcome;

pub(super) fn fixture(public: &[Id; 4]) -> Fixture {
    fixture_with_commission(public, false, 1, false, None)
}
/// Same authenticated fixed-four core fixture, with rates selected prospectively.
pub(super) fn commissioned_fixture(public: &[Id; 4]) -> Fixture {
    fixture_with_commission(public, true, 1, false, None)
}
/// P8-only monetary scale, selected prospectively in genuine genesis instructions.
/// Existing P4/P7 fixtures retain scale one and their original allocations.
pub(super) fn commissioned_fixture_scaled(public: &[Id; 4], scale: u64) -> Fixture {
    assert!(scale > 0);
    fixture_with_commission(public, true, scale, false, None)
}
pub(super) fn fee_fixture(public: &[Id; 4], policy: ResourcePolicy) -> Fixture {
    fixture_with_commission(public, false, 1, true, Some(policy))
}
fn fixture_with_commission(
    public: &[Id; 4],
    commissioned: bool,
    scale: u64,
    selector_extra: bool,
    selected_policy: Option<ResourcePolicy>,
) -> Fixture {
    let base = Fixture::new(public[0]);
    // Reuse proof material, but construct the required 150T public / 50T
    // PeerLync allocation classes before applying the staking partition.
    let original = base.genesis.allocations();
    let mut allocations = original.allocations().to_vec();
    for a in &mut allocations {
        if a.asset == NATIVE && a.ordinal == 1 {
            a.amount = 30 * gp::TRILLION - 1000;
        }
        if a.asset == NATIVE && a.ordinal == 2 {
            a.amount = 120 * gp::TRILLION;
        }
    }
    allocations.push(Allocation {
        asset: NATIVE,
        ordinal: 3,
        amount: 50 * gp::TRILLION,
        owner: owner(44),
    });
    if selector_extra {
        let reserve = allocations
            .iter_mut()
            .find(|a| a.asset == NATIVE && a.ordinal == 2)
            .unwrap();
        reserve.amount = reserve.amount.checked_sub(30).unwrap();
        allocations.push(Allocation {
            asset: NATIVE,
            ordinal: 4,
            amount: 30,
            owner: owner(99),
        });
    }
    allocations.sort_by_key(|a| (a.asset, a.ordinal));
    let bootstrap = original.bootstrap().encode().unwrap();
    let registry = supply::encode_registry(original.native(), original.tokens()).unwrap();
    let allocation_bytes = supply::encode_allocations(&allocations).unwrap();
    let policy = selected_policy.unwrap_or(ResourcePolicy {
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
    });
    let ordinary = genesis::build(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocation_bytes,
        },
        base.artifacts.identity(),
        policy.id().unwrap(),
    )
    .unwrap();
    let base = Fixture::complete(public[0], base.artifacts, base.prover, ordinary, policy);
    let state = base.genesis.allocations();
    let finalizer = SigningKey::from_bytes(&[41; 32]);
    let mut plan = gp::Plan {
        config: gp::Config {
            network: state.bootstrap().network,
            campaign: [181; 32],
            rules: [182; 32],
            cutoff_policy: [183; 32],
            finalizer: finalizer.verifying_key().to_bytes(),
            protocol_self_bond_minimum: 1,
            schedule: gp::Schedule {
                origin_height: 10,
                interval_blocks: 172800,
            },
            classes: state
                .allocations()
                .iter()
                .map(|a| {
                    if a.asset == NATIVE && a.ordinal == 3 {
                        AllocationClass::PeerLync
                    } else if a.asset == NATIVE {
                        AllocationClass::PublicRecipient
                    } else {
                        AllocationClass::Token
                    }
                })
                .collect(),
        },
        registrations: vec![],
        instructions: vec![],
        finalizer_signature: [0; 64],
    };
    let context = plan
        .registration_context(state, base.artifacts.identity(), policy.id().unwrap())
        .unwrap();
    for i in 0..4u8 {
        let operator = SigningKey::from_bytes(&[111 + i; 32]);
        let consensus = SigningKey::from_bytes(&[121 + i; 32]);
        let registration = gp::Registration {
            pool: gp::stable_pool_id(
                state.bootstrap().network,
                operator.verifying_key().to_bytes(),
            ),
            operator: operator.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: owner(88),
            initial_commission: if commissioned {
                [0, 250_000, 500_000, 1_000_000][i as usize]
            } else {
                0
            },
            commission: if commissioned {
                [0, 250_000, 500_000, 1_000_000][i as usize]
            } else {
                0
            },
            maximum_commission: if commissioned {
                [0, 250_000, 500_000, 1_000_000][i as usize]
            } else {
                0
            },
            self_bond_minimum: 1,
            metadata: "S05-P4 synthetic pool".to_owned(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        plan.registrations.push(gp::SignedRegistration {
            admin_signature: operator
                .sign(&registration.admin_message(context).unwrap())
                .to_bytes(),
            consensus_pop: consensus
                .sign(&registration.pop_message(context).unwrap())
                .to_bytes(),
            registration,
        });
    }
    plan.registrations.sort_by_key(|p| p.registration.pool);
    let owners = gp::OwnerArtifacts::derive().unwrap();
    let context = plan
        .instruction_context(state, base.artifacts.identity(), policy.id().unwrap())
        .unwrap();
    // Two independent allocation owners: immutable operator bonds remain at all
    // four pools when the delegation owner later requests its complete exit.
    for (ordinal, secret, role, amounts) in [
        (1, 77, Role::Delegation, [69u64, 0, 9, 9]),
        (2, 88, Role::SelfBond, [1, 10, 1, 1]),
    ] {
        let instruction = gp::Instruction {
            allocation: AllocationKey {
                asset: NATIVE,
                ordinal,
            },
            revision: 1,
            legs: plan
                .registrations
                .iter()
                .zip(amounts)
                .filter(|(_, amount)| *amount > 0)
                .map(|(p, amount)| gp::Leg {
                    pool: p.registration.pool,
                    amount: amount.checked_mul(scale).unwrap(),
                    role,
                })
                .collect(),
        };
        plan.instructions.push(gp::SignedInstruction {
            evidence: owners
                .prove(field(secret).field(), instruction.message(context).unwrap())
                .unwrap(),
            instruction,
        });
    }
    plan.finalizer_signature = finalizer
        .sign(
            &plan
                .manifest_message(state, base.artifacts.identity(), policy.id().unwrap())
                .unwrap(),
        )
        .to_bytes();
    let bootstrap = state.bootstrap().encode().unwrap();
    let registry = supply::encode_registry(state.native(), state.tokens()).unwrap();
    let allocations = supply::encode_allocations(state.allocations()).unwrap();
    let bytes = genesis::build_partitioned(
        &GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        },
        base.artifacts.identity(),
        policy.id().unwrap(),
        &plan.encode().unwrap(),
    )
    .unwrap();
    let mut f = Fixture::complete(public[0], base.artifacts, base.prover, bytes, policy);
    let mut descriptor: serde_json::Value = serde_json::from_slice(&f.descriptor).unwrap();
    descriptor["schema_version"] = json!("cec-network-dpos-s05-p4-core-v1");
    descriptor["roster"] = json!(f.genesis.partition().pools().iter().zip(public).enumerate().map(|(i,(p,key))| {
        json!({
            "cec_public_key_hex":hex::encode(key),
            "comet_public_key_hex":hex::encode(p.registration.consensus),
            "transport_peer_id":Keypair::ed25519_from_bytes([131+i as u8;32]).unwrap().public().to_peer_id().to_string()
        })
    }).collect::<Vec<_>>());
    descriptor["staking"] = json!({
        "initial_height":1,"protocol_minimum":1,
        "trust_seconds":5,"evidence_seconds":6,"unbonding_seconds":7,
        "local_profile_hex":hex::encode(cec_ledger::staking::financial_handover_core_profile())
    });
    f.descriptor = cj::encode(&descriptor).unwrap();
    f.trust.descriptor = cec_ledger::descriptor_digest(&f.descriptor);
    f
}

pub(super) fn context(height: u64) -> BlockContext {
    BlockContext {
        time: Some(ConsensusTime {
            seconds: height as i64,
            nanos: 29,
        }),
        ..block(height)
    }
}
pub(super) fn native(ledger: &Ledger, height: u64) -> NativeBlockInput {
    let powers = |h| {
        let mut ps = ledger
            .staking()
            .unwrap()
            .authority_at(h)
            .unwrap()
            .into_iter()
            .map(|p| NativePower {
                consensus: p.consensus,
                power: p.power,
            })
            .collect::<Vec<_>>();
        ps.sort_by_key(|p| p.consensus);
        ps
    };
    NativeBlockInput {
        current: powers(height),
        next: powers(height + 1),
        evidence_hash: [184; 32],
        evidence: vec![],
    }
}
pub(super) fn config(root: &std::path::Path, i: usize) -> WriterConfig {
    WriterConfig {
        database: root.join(format!("db-{i}")),
        identity: root.join(format!("identity-{i}")),
    }
}
pub(super) fn limits() -> cec_store::WriterResourceLimits {
    cec_store::WriterResourceLimits {
        max_journal_bytes: 64 * 1024 * 1024 * 1024,
        ..Default::default()
    }
}
pub(super) fn vote(outcome: VoteOutcome) -> Vote {
    match outcome {
        VoteOutcome::Vote(pending) => pending.vote,
        other => panic!("expected durable vote, got {other:?}"),
    }
}
pub(super) fn certificate(
    ledger: &Ledger,
    roster: &Roster,
    phase: Phase,
    votes: &[Vote],
) -> Certificate {
    assert!(!votes.is_empty());
    Certificate::collect(&ledger.context(), roster, phase, votes[0].tx, votes).unwrap()
}
fn entry(payment: &[u8], reserve: &Certificate, publish: &Certificate) -> Vec<u8> {
    let receipt = Receipt::encode_selected(payment, reserve, publish, ReceiptProfile::Nam).unwrap();
    let mut framed = vec![];
    put_bytes(&mut framed, &receipt).unwrap();
    framed
}
pub(super) fn advance(
    writers: &[DurableWriter],
    entries: &[Vec<u8>],
) -> (BlockContext, NativeBlockInput) {
    let before = writers[0].snapshot().unwrap();
    let h = before.height() + 1;
    let ctx = context(h);
    let n = native(&before, h);
    let mut expected = None;
    for writer in writers {
        let record = writer
            .prepare_checkpoint_with_native_context(ctx, entries, ctx.engine_hash.unwrap(), &n)
            .unwrap();
        writer.commit_checkpoint(h, record.input_hash).unwrap();
        let hash = writer.snapshot().unwrap().state_hash();
        if let Some(expected) = expected {
            assert_eq!(hash, expected);
        } else {
            expected = Some(hash);
        }
    }
    (ctx, n)
}

fn certified_entry(writers: &[DurableWriter], bytes: &[u8]) -> Vec<u8> {
    let ledger = writers[0].snapshot().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let votes = writers
        .iter()
        .map(|w| vote(w.reserve(bytes).unwrap()))
        .collect::<Vec<_>>();
    let rc = certificate(&ledger, &roster, Phase::Reserve, &votes);
    let votes = writers
        .iter()
        .map(|w| vote(w.publish(bytes, &rc.encode().unwrap()).unwrap()))
        .collect::<Vec<_>>();
    let pc = certificate(&ledger, &roster, Phase::Publish, &votes);
    entry(bytes, &rc, &pc)
}
fn claim_bytes(ledger: &Ledger, evidence: &cec_nam::dpos::Evidence) -> Vec<u8> {
    Candidate {
        body: cec_nam::operation::Body {
            context: ledger.descriptor().nam_context().clone(),
            root: FieldBytes::new(ledger.root()).unwrap(),
            nullifiers: evidence.statement.nullifiers.clone(),
            outputs: evidence.statement.payout_commitment.into_iter().collect(),
            fee: 0,
            kind: Kind::DposClaim {
                statement: evidence.statement.encode().unwrap(),
            },
        },
        proof: evidence.proof.clone(),
        signature: None,
    }
    .encode()
    .unwrap()
}
fn request_exits(
    f: &Fixture,
    writers: &[DurableWriter],
    journal: &mut Vec<(BlockContext, Vec<Vec<u8>>, NativeBlockInput)>,
) {
    use cec_nam::dpos::{Action, Artifacts, Witness};
    let artifacts = Artifacts::derive().unwrap();
    let entitlements = f
        .genesis
        .partition()
        .entitlements()
        .iter()
        .filter(|e| e.role == Role::Delegation)
        .cloned()
        .collect::<Vec<_>>();
    assert_eq!(entitlements.len(), 3);
    for entitlement in entitlements {
        let ledger = writers[0].snapshot().unwrap();
        let state = ledger.staking().unwrap();
        let witness = Witness::adoption(
            state.binding(),
            state.checkpoint(),
            entitlement.identity,
            field(77).field(),
            state.initial_metadata(entitlement.identity).unwrap(),
            ledger.descriptor().nam_context().identity(),
            FieldBytes::new(ledger.root()).unwrap(),
        )
        .unwrap();
        let retained = witness.output_claims()[0].clone();
        let evidence = artifacts.prove(&witness).unwrap();
        artifacts.verify(&evidence).unwrap();
        let e = certified_entry(writers, &claim_bytes(&ledger, &evidence));
        let (ctx, n) = advance(writers, std::slice::from_ref(&e));
        journal.push((ctx, vec![e], n));

        let ledger = writers[0].snapshot().unwrap();
        let state = ledger.staking().unwrap();
        let request = retained
            .nullifier(state.binding(), Artifacts::profile(), field(77).field())
            .unwrap()
            .bytes();
        let requested = state
            .requested_metadata(&retained.metadata, retained.metadata.units, request)
            .unwrap();
        let tree = cec_nam::proof::NoteTree::new(state.commitments()).unwrap();
        let commitment = retained
            .commitment(state.binding(), Artifacts::profile())
            .unwrap();
        let position = state
            .commitments()
            .iter()
            .position(|cm| *cm == commitment)
            .unwrap();
        let witness = Witness::continuation(
            state.binding(),
            state.checkpoint(),
            tree.root(),
            &[retained],
            vec![tree.membership(position as u32).unwrap()],
            field(77).field(),
            requested,
            Action::RequestExit,
            None,
            ledger.descriptor().nam_context().identity(),
            FieldBytes::new(ledger.root()).unwrap(),
        )
        .unwrap();
        let evidence = artifacts.prove(&witness).unwrap();
        artifacts.verify(&evidence).unwrap();
        let e = certified_entry(writers, &claim_bytes(&ledger, &evidence));
        let (ctx, n) = advance(writers, std::slice::from_ref(&e));
        journal.push((ctx, vec![e], n));
    }
}

fn interruption_child() {
    let root = PathBuf::from(std::env::var("CEC_S05_P4_INSTALL_CHILD").unwrap());
    let pins = std::env::var("CEC_S05_P4_PINS")
        .unwrap()
        .split(',')
        .map(|v| hex::decode(v).unwrap().try_into().unwrap())
        .collect::<Vec<Id>>();
    let trust = InitializationTrust {
        genesis: Trust {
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
    let writer = DurableWriter::open_nam_with_limits(config(&root, 3), ledger, limits()).unwrap();
    let manifest =
        cec_core::handover::Manifest::decode(&std::fs::read(root.join("manifest.bin")).unwrap())
            .unwrap();
    // The child durably installs, then dies before delivering any installation
    // acknowledgement to the parent. No Rust/RocksDB destructor is executed.
    let _withheld_ack = writer.install_financial(&manifest).unwrap();
    std::process::exit(73);
}

#[test]
#[ignore = "genuine four-store S05-P4 handover, six stake claims, NAM proofs and abrupt install/reopen"]
fn genuine_four_store_handover_continues_original_payment_once() {
    use cec_core::handover::{Completion, Manifest};
    if std::env::var_os("CEC_S05_P4_INSTALL_CHILD").is_some() {
        interruption_child();
    }
    let directory = HandoverDirectory::new();
    let mut identities = (0..4)
        .map(|i| ProvisionedIdentity::provision(&config(&directory.0, i).identity).unwrap())
        .collect::<Vec<_>>();
    let public: [Id; 4] = identities
        .iter()
        .map(ProvisionedIdentity::public_key)
        .collect::<Vec<_>>()
        .try_into()
        .unwrap();
    assert_eq!(
        public
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .len(),
        4
    );
    let f = fixture(&public);
    let crypto = NativeCrypto::new();
    let initial = f.ledger(&crypto);
    assert!(!initial.descriptor().network_admission_allowed());
    assert!(initial.descriptor().financial_handover_enabled());
    let old = initial.cec_roster_at(1).unwrap();
    assert_eq!(
        (0..4).map(|i| old.power(i)).collect::<Vec<_>>(),
        [70, 10, 10, 10]
    );
    let mut writers = identities
        .drain(..)
        .enumerate()
        .map(|(i, id)| {
            DurableWriter::create_nam_with_limits(
                config(&directory.0, i),
                id,
                f.ledger(&crypto),
                limits(),
            )
            .unwrap()
        })
        .collect::<Vec<_>>();
    let mut wrong_native = native(&initial, 1);
    wrong_native.current[2].power += 1;
    assert!(
        writers[0]
            .prepare_checkpoint_with_native_context(
                context(1),
                &[],
                context(1).engine_hash.unwrap(),
                &wrong_native,
            )
            .is_err()
    );
    assert_eq!(
        writers[0].snapshot().unwrap().state_hash(),
        initial.state_hash()
    );
    let t = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&initial, &f.genesis, &[0]),
            &[output(NATIVE, 100, 22), output(NATIVE, 893, 11)],
            7,
        )
        .unwrap();
    let u = f
        .prover
        .build(
            f.genesis.context(),
            TransferKind::Payment,
            installed_spends(&initial, &f.genesis, &[0]),
            &[output(NATIVE, 101, 23), output(NATIVE, 892, 11)],
            7,
        )
        .unwrap();
    let verifier = Verifier::new(f.genesis.context().clone(), f.artifacts.clone()).unwrap();
    verifier.verify(&t).unwrap();
    verifier.verify(&u).unwrap();
    initial.verify_payment(&crypto, &t).unwrap();
    initial.verify_payment(&crypto, &u).unwrap();
    let decoded = Candidate::decode(&t).unwrap();
    assert!(decoded.body.nullifiers == Candidate::decode(&u).unwrap().body.nullifiers);
    let tx = decoded.identity().unwrap();
    for writer in &writers {
        let unknown = writer.financial_candidate_status(tx).unwrap();
        assert!(!unknown.payment_known && !unknown.fact_known);
        assert_eq!(unknown.restriction_count, 0);
    }
    let original_pending = match writers[0].reserve(&t).unwrap() {
        VoteOutcome::Vote(pending) => pending,
        other => panic!("expected durable original vote, got {other:?}"),
    };
    writers[0]
        .validate_vote_emission(&original_pending)
        .unwrap();
    let mut substituted_vote = original_pending.clone();
    substituted_vote.vote.signature[0] ^= 1;
    assert!(
        writers[0]
            .validate_vote_emission(&substituted_vote)
            .is_err()
    );
    let original_a = original_pending.vote.clone();
    // Merely querying the untouched participant cannot install knowledge.
    assert!(
        !writers[1]
            .financial_candidate_status(tx)
            .unwrap()
            .payment_known
    );
    let original_b = vote(writers[1].reserve(&t).unwrap());
    let old_rc = certificate(
        &initial,
        &old,
        Phase::Reserve,
        std::slice::from_ref(&original_a),
    );
    assert!(
        Certificate::collect(
            &initial.context(),
            &old,
            Phase::Reserve,
            original_b.tx,
            std::slice::from_ref(&original_b)
        )
        .is_err()
    );
    let mut journal = vec![];
    request_exits(&f, &writers, &mut journal);
    while writers[0].snapshot().unwrap().height() < 240 {
        let (ctx, n) = advance(&writers, &[]);
        journal.push((ctx, vec![], n));
    }
    // Race an old-epoch intent/signature with the guarded H+2 authority switch.
    // Either the returned old vote belongs to the sealed projection, or the
    // request observes the new closed financial epoch and refuses.
    let barrier = std::sync::Barrier::new(2);
    let raced = std::thread::scope(|scope| {
        let pending = scope.spawn(|| {
            barrier.wait();
            writers[2].reserve(&t)
        });
        barrier.wait();
        let (ctx, n) = advance(&writers, &[]);
        journal.push((ctx, vec![], n));
        pending.join().unwrap()
    });
    let before = writers[0].snapshot().unwrap();
    let mut target = before.cec_roster_at(before.height() + 1).unwrap();
    assert_ne!(old.authority_tag(), target.authority_tag());
    assert!(
        u128::from(target.power(1)) * 3
            > target
                .keys()
                .enumerate()
                .map(|(i, _)| u128::from(target.power(i as u32)))
                .sum::<u128>()
                * 2
    );
    for w in &writers {
        assert!(!w.financial_handover_status().unwrap().ready);
        assert!(w.reserve(&u).is_err());
        assert!(w.reserve(&t).is_err());
    }
    assert!(
        writers[0]
            .validate_vote_emission(&original_pending)
            .is_err()
    );
    let transition = writers[0].handover_transition().unwrap();
    let credit = writers[0]
        .financial_handover_status()
        .unwrap()
        .reserved_journal_bytes;
    let journal_bytes =
        std::fs::metadata(config(&directory.0, 0).identity.join("cec-continuity.bin"))
            .unwrap()
            .len();
    let mut tight = limits();
    tight.max_journal_bytes = journal_bytes + credit;
    drop(writers.remove(0));
    writers.insert(
        0,
        DurableWriter::open_nam_with_limits(config(&directory.0, 0), f.ledger(&crypto), tight)
            .unwrap(),
    );
    let first_report = writers[0].seal_financial(&transition).unwrap();
    // Financial sealing never delays the checked H+2 block. A missing signer
    // seals the same authenticated boundary after consensus has progressed.
    while writers[0].snapshot().unwrap().height() < 481 {
        let (ctx, n) = advance(&writers, &[]);
        journal.push((ctx, vec![], n));
    }
    let mut reports = vec![first_report];
    reports.extend(
        writers[1..]
            .iter()
            .map(|w| w.seal_financial(&transition).unwrap()),
    );
    if let Ok(VoteOutcome::Vote(ref exposed)) = raced {
        old.verify_vote(&initial.context(), &exposed.vote).unwrap();
        assert!(
            reports[2]
                .projection
                .intents
                .iter()
                .any(|i| i.tx == original_a.tx && i.phase == Phase::Reserve)
        );
    }
    for (w, report) in writers.iter().zip(&reports) {
        assert_eq!(&w.seal_financial(&transition).unwrap(), report);
        assert!(w.pending_votes().unwrap().is_empty());
    }
    let manifest = Manifest::new(reports.clone(), &old, &target).unwrap();
    let mut reversed = reports.clone();
    reversed.reverse();
    assert_eq!(manifest, Manifest::new(reversed, &old, &target).unwrap());
    let mut bad = manifest.clone();
    bad.reports[2].signature[0] ^= 1;
    let protected = writers[1].status().unwrap();
    assert!(writers[1].install_financial(&bad).is_err());
    assert_eq!(writers[1].status().unwrap(), protected);
    let mut bad = manifest.clone();
    bad.reports[2].dependencies.pop();
    assert!(writers[1].install_financial(&bad).is_err());
    let mut acks = writers[..3]
        .iter()
        .map(|w| w.install_financial(&manifest).unwrap())
        .collect::<Vec<_>>();
    let incomplete = Completion {
        manifest: manifest.clone(),
        acks: acks.clone(),
    };
    for w in &writers {
        assert!(w.release_financial(&incomplete).is_err());
    }
    std::fs::write(directory.0.join("descriptor.json"), &f.descriptor).unwrap();
    std::fs::write(directory.0.join("genesis.bin"), &f.genesis_bytes).unwrap();
    std::fs::write(directory.0.join("manifest.bin"), manifest.encode().unwrap()).unwrap();
    drop(writers.pop().unwrap());
    let child = std::process::Command::new(std::env::current_exe().unwrap())
        .args([
            "--exact",
            "financial_handover::genuine_four_store_handover_continues_original_payment_once",
            "--ignored",
            "--nocapture",
            "--test-threads=1",
        ])
        .env("CEC_S05_P4_INSTALL_CHILD", &directory.0)
        .env(
            "CEC_S05_P4_PINS",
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
        "installation child: {}",
        String::from_utf8_lossy(&child.stderr)
    );
    writers.push(
        DurableWriter::open_nam_with_limits(config(&directory.0, 3), f.ledger(&crypto), limits())
            .unwrap(),
    );
    assert!(!writers[3].financial_handover_status().unwrap().ready);
    assert_eq!(
        writers[3].financial_handover_status().unwrap().installed,
        Some(manifest.root().unwrap())
    );
    acks.push(writers[3].install_financial(&manifest).unwrap());
    let completion = Completion {
        manifest: manifest.clone(),
        acks,
    };
    completion.verify(&old, &target).unwrap();
    let mut bad = completion.clone();
    bad.acks[2].manifest_root[0] ^= 1;
    assert!(writers[1].release_financial(&bad).is_err());
    let mut duplicate = completion.clone();
    duplicate.acks[3] = duplicate.acks[2].clone();
    assert!(writers[1].release_financial(&duplicate).is_err());
    for w in &writers {
        w.release_financial(&completion).unwrap();
        w.release_financial(&completion).unwrap();
        assert!(!w.financial_handover_status().unwrap().ready);
        assert!(w.reserve(&u).is_err());
    }
    // Native H+2 reached a second target while the first handover was waiting.
    // Finish its explicit monotone successor before allowing any new signature.
    let successor = writers[0].handover_transition().unwrap();
    assert_eq!(successor.old.tag, target.authority_tag().unwrap());
    let current = writers[0].snapshot().unwrap();
    let next = current.cec_roster_at(current.height() + 1).unwrap();
    assert_ne!(next.authority_tag(), target.authority_tag());
    let reports2 = writers
        .iter()
        .map(|w| w.seal_financial(&successor).unwrap())
        .collect();
    let manifest2 = Manifest::new(reports2, &target, &next).unwrap();
    let acks2 = writers
        .iter()
        .map(|w| w.install_financial(&manifest2).unwrap())
        .collect();
    let completion2 = Completion {
        manifest: manifest2,
        acks: acks2,
    };
    completion2.verify(&target, &next).unwrap();
    for w in &writers {
        w.release_financial(&completion2).unwrap();
        w.release_financial(&completion).unwrap();
        assert!(w.financial_handover_status().unwrap().ready);
        assert_eq!(
            w.financial_handover_status().unwrap().financial,
            next.authority_tag()
        );
        assert!(w.reserve(&u).is_err());
        let carried = w.financial_candidate_status(tx).unwrap();
        assert!(carried.payment_known && carried.fact_known);
        assert!(carried.restriction_count > 0);
    }
    target = next;
    let local_reserves_before = writers[1].status().unwrap().reserve_count;
    let continued_b = vote(
        writers[1]
            .continue_financial(Phase::Reserve, &t, None)
            .unwrap(),
    );
    assert_ne!(continued_b.signature, original_b.signature);
    old.verify_vote(&initial.context(), &original_b).unwrap();
    target
        .verify_vote(&initial.context(), &continued_b)
        .unwrap();
    assert!(target.verify_vote(&initial.context(), &original_b).is_err());
    assert_eq!(
        vote(
            writers[1]
                .continue_financial(Phase::Reserve, &t, None)
                .unwrap()
        ),
        continued_b
    );
    assert!(
        writers[1]
            .continue_financial(Phase::Reserve, &u, None)
            .is_err()
    );
    assert_eq!(
        writers[1].status().unwrap().reserve_count,
        local_reserves_before
    );
    let rc_bytes = old_rc.encode().unwrap();
    let continuing_pending = match writers[1]
        .continue_financial(Phase::Publish, &t, Some(&rc_bytes))
        .unwrap()
    {
        VoteOutcome::Vote(pending) => pending,
        other => panic!("expected durable continuation, got {other:?}"),
    };
    writers[1]
        .validate_vote_emission(&continuing_pending)
        .unwrap();
    assert!(
        writers[0]
            .validate_vote_emission(&original_pending)
            .is_err()
    );
    let published_b = continuing_pending.vote.clone();
    assert_eq!(
        vote(
            writers[1]
                .continue_financial(Phase::Publish, &t, Some(&rc_bytes))
                .unwrap()
        ),
        published_b
    );
    let pc = certificate(
        &before,
        &target,
        Phase::Publish,
        std::slice::from_ref(&published_b),
    );
    let e = entry(&t, &old_rc, &pc);
    let (ctx, n) = advance(&writers, std::slice::from_ref(&e));
    journal.push((ctx, vec![e.clone()], n));
    let settled = writers[0].snapshot().unwrap();
    assert!(
        writers[1]
            .validate_vote_emission(&continuing_pending)
            .is_err()
    );
    assert_eq!(settled.staking().unwrap().funded_fee_atoms(), 7);
    assert_eq!(settled.tree_size(), initial.tree_size() + 2);
    assert_eq!(
        settled.spends().get(&decoded.body.nullifiers[0].bytes()),
        Some(&decoded.identity().unwrap())
    );
    assert_eq!(
        settled
            .commitments()
            .iter()
            .skip(initial.tree_size() as usize)
            .copied()
            .collect::<Vec<_>>(),
        decoded
            .body
            .outputs
            .iter()
            .map(|x| x.bytes())
            .collect::<Vec<_>>()
    );
    for w in &writers {
        assert!(w.reserve(&u).is_err());
        assert_eq!(w.snapshot().unwrap().state_hash(), settled.state_hash());
        let repeated = w
            .prepare_checkpoint_with_native_context(
                ctx,
                std::slice::from_ref(&e),
                ctx.engine_hash.unwrap(),
                &journal.last().unwrap().2,
            )
            .unwrap();
        assert!(repeated.committed);
        assert_eq!(
            w.snapshot().unwrap().staking().unwrap().funded_fee_atoms(),
            7
        );
    }
    let mut replay = f.ledger(&crypto);
    for (ctx, entries, n) in &journal {
        let p = replay
            .prepare_with_native_context(&crypto, *ctx, entries, n)
            .unwrap();
        replay.activate(&p).unwrap();
    }
    assert_eq!(replay.state_hash(), settled.state_hash());
    for w in writers {
        drop(w);
    }
    for i in 0..4 {
        let w = DurableWriter::open_nam_with_limits(
            config(&directory.0, i),
            f.ledger(&crypto),
            limits(),
        )
        .unwrap();
        assert_eq!(w.snapshot().unwrap().state_hash(), settled.state_hash());
        assert_eq!(
            w.snapshot().unwrap().staking().unwrap().funded_fee_atoms(),
            7
        );
    }
    // A complete transferred manifest cannot substitute for missing original
    // private continuity history. Move the original guard aside, never create a
    // replacement or sign with this identity while the history is unavailable.
    let guard = config(&directory.0, 3).identity.join("cec-continuity.bin");
    let held_guard = config(&directory.0, 3).identity.join("cec-continuity.held");
    std::fs::rename(&guard, &held_guard).unwrap();
    assert!(
        DurableWriter::open_nam_with_limits(config(&directory.0, 3), f.ledger(&crypto), limits())
            .is_err()
    );
    std::fs::rename(&held_guard, &guard).unwrap();
    println!(
        "S05-P4 genuine four-store PASS: 2 genesis owner proofs, 6 claim proofs, 2 independent NAM proofs; old A70 sufficient -> checked H242 newly-sufficient B; complete signed seal/install/release, withheld child ack exit73/reopen, original B partial + explicit new epoch signatures, immutable T/fee7/input/output once, full deterministic replay. Synthetic initialized stake and block inputs; native/PNDR/live admission NOT_RUN."
    );
}
struct HandoverDirectory(PathBuf);
impl HandoverDirectory {
    fn new() -> Self {
        let path = std::env::temp_dir().join(format!("cec-s05-p4-{}", std::process::id()));
        std::fs::DirBuilder::new()
            .mode(0o700)
            .create(&path)
            .unwrap();
        Self(path)
    }
}
impl Drop for HandoverDirectory {
    fn drop(&mut self) {
        if std::thread::panicking() {
            eprintln!(
                "Retained failed S05-P4 disposable state: {}",
                self.0.display()
            );
        } else {
            std::fs::remove_dir_all(&self.0).unwrap();
        }
    }
}
