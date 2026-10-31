use super::*;
use cec_nam::{
    dpos::{Action, Artifacts, Q, Witness, exact_basis_split},
    genesis, genesis_partition as gp,
    note::{self, NATIVE},
    registry::{AllocationState, GenesisConfig},
    supply::{self, Allocation, Bootstrap, NativeSupply},
};
use ed25519_dalek::{Signer, SigningKey};
use std::sync::OnceLock;
fn scalar(n: u8) -> FieldBytes {
    let mut b = [0; 32];
    b[0] = n;
    FieldBytes::new(b).unwrap()
}
struct Fixture {
    state: State,
    trust: Trust,
    delegator: Id,
}
fn nam_artifacts() -> std::sync::Arc<cec_nam::proof::Artifacts> {
    static ARTIFACTS: OnceLock<std::sync::Arc<cec_nam::proof::Artifacts>> = OnceLock::new();
    ARTIFACTS
        .get_or_init(|| std::sync::Arc::new(cec_nam::proof::Artifacts::derive().unwrap()))
        .clone()
}
fn resource_policy() -> cec_nam::fees::ResourcePolicy {
    cec_nam::fees::ResourcePolicy {
        weights: cec_nam::fees::ResourceUsage {
            public_bytes: 1,
            decode_items: 1,
            monetary_proofs: 1,
            auth_signatures: 1,
            state_queries: 1,
            nullifier_writes: 1,
            output_appends: 1,
        },
        max_public_bytes: 16 * 1024 * 1024,
        max_work: 32 * 1024 * 1024,
    }
}
fn fixture() -> &'static Fixture {
    static FIXTURE: OnceLock<Fixture> = OnceLock::new();
    FIXTURE.get_or_init(|| {
        let proof = nam_artifacts().identity();
        let policy = resource_policy().id().unwrap();
        let network = [43; 32];
        let t = gp::TRILLION;
        let owners =
            [77, 88, 44].map(|n| FieldBytes::from_field(note::owner_hash(scalar(n).field())));
        let finalizer = SigningKey::from_bytes(&[51; 32]);
        let admin = SigningKey::from_bytes(&[52; 32]);
        let consensus = SigningKey::from_bytes(&[53; 32]);
        let bootstrap = Bootstrap {
            network,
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
        let allocations = [30 * t, 120 * t, 50 * t]
            .into_iter()
            .enumerate()
            .map(|(i, amount)| Allocation {
                asset: NATIVE,
                ordinal: i as u32,
                amount,
                owner: owners[i],
            })
            .collect::<Vec<_>>();
        let allocations = supply::encode_allocations(&allocations).unwrap();
        let gc = GenesisConfig {
            bootstrap: &bootstrap,
            registry: &registry,
            allocations: &allocations,
        };
        let allocation_state = AllocationState::initialize(&gc, &gc).unwrap();
        let mut plan = gp::Plan {
            config: gp::Config {
                network,
                campaign: [54; 32],
                rules: [55; 32],
                cutoff_policy: [56; 32],
                finalizer: finalizer.verifying_key().to_bytes(),
                protocol_self_bond_minimum: 2,
                schedule: gp::Schedule {
                    origin_height: 10,
                    interval_blocks: 172800,
                },
                classes: vec![
                    gp::AllocationClass::PublicRecipient,
                    gp::AllocationClass::PublicInventory,
                    gp::AllocationClass::PeerLync,
                ],
            },
            registrations: vec![],
            instructions: vec![],
            finalizer_signature: [0; 64],
        };
        let rc = plan
            .registration_context(&allocation_state, proof, policy)
            .unwrap();
        let registration = gp::Registration {
            pool: gp::stable_pool_id(network, admin.verifying_key().to_bytes()),
            operator: admin.verifying_key().to_bytes(),
            consensus: consensus.verifying_key().to_bytes(),
            financial_owner: owners[0],
            initial_commission: 0,
            commission: 0,
            maximum_commission: 0,
            self_bond_minimum: 1,
            metadata: String::new(),
            sequence: 0,
            paused: false,
            retired: false,
        };
        let pool = registration.pool;
        let admin_signature = admin
            .sign(&registration.admin_message(rc).unwrap())
            .to_bytes();
        let consensus_pop = consensus
            .sign(&registration.pop_message(rc).unwrap())
            .to_bytes();
        plan.registrations.push(gp::SignedRegistration {
            registration,
            admin_signature,
            consensus_pop,
        });
        let ic = plan
            .instruction_context(&allocation_state, proof, policy)
            .unwrap();
        let artifacts = gp::OwnerArtifacts::derive().unwrap();
        for (ordinal, amount, role, secret) in
            [(0, 3 * t, Role::SelfBond, 77), (2, t, Role::Delegation, 44)]
        {
            let instruction = gp::Instruction {
                allocation: gp::AllocationKey {
                    asset: NATIVE,
                    ordinal,
                },
                revision: 1,
                legs: vec![gp::Leg { pool, amount, role }],
            };
            let evidence = artifacts
                .prove(scalar(secret).field(), instruction.message(ic).unwrap())
                .unwrap();
            plan.instructions.push(gp::SignedInstruction {
                instruction,
                evidence,
            });
        }
        plan.finalizer_signature = finalizer
            .sign(
                &plan
                    .manifest_message(&allocation_state, proof, policy)
                    .unwrap(),
            )
            .to_bytes();
        let bytes =
            genesis::build_partitioned(&gc, proof, policy, &plan.encode().unwrap()).unwrap();
        let trust = Trust {
            artifact: genesis::artifact_identity(&bytes),
            proof,
            policy,
        };
        let genesis = Genesis::authenticate(&bytes, &trust).unwrap();
        let delegator = genesis
            .partition()
            .entitlements()
            .iter()
            .find(|e| e.role == Role::Delegation)
            .unwrap()
            .identity;
        let config = Config {
            initial_height: 1,
            protocol_minimum: 2,
            trust_seconds: 5,
            evidence_seconds: 6,
            unbonding_seconds: 7,
            local_profile: cec_core::pndr_s28_capacity::DposI5Local::identity(),
        };
        Fixture {
            state: State::initialize(&genesis, &trust, config).unwrap(),
            trust,
            delegator,
        }
    })
}
fn block(s: &mut State, h: u64, reward: u64) {
    s.begin_finalized(h, h, 0, [h as u8 | 1; 32], [99; 32], &[])
        .unwrap();
    s.finish_finalized(reward, 0).unwrap();
}
fn staged(s: &mut State) -> Id {
    // Tests of the scheduler seam stage the same already-validated public request;
    // the separate genuine-proof test below exercises opaque authorization.
    let f = fixture();
    let m = s.initial_metadata(f.delegator).unwrap();
    let id = [81; 32];
    let units = Units::new(m.units.get() / 2 + 1).unwrap();
    let pending = s.requested_metadata(&m, units, id).unwrap().pop().unwrap();
    s.spent.insert(id);
    s.requests.insert(
        id,
        scheduler::Request {
            statement: [82; 32],
            pending,
            requested_height: s.height,
            requested_seconds: s.seconds,
            effective_height: None,
            result: None,
            realized: false,
        },
    );
    id
}
#[test]
fn exact_fraction_p01_and_production_windows() {
    let f = fixture();
    let mut s = f.state.clone();
    let id = staged(&mut s);
    let r = &s.requests[&id];
    assert_eq!(r.pending.units.get(), 500_000_000_000 * Q + 1);
    assert_eq!(r.pending.exposures[0].basis, r.pending.units);
    let full = Units::from_atoms(1_000_000_000_000).unwrap();
    assert_eq!(
        exact_basis_split(full, r.pending.units, full).unwrap(),
        r.pending.units
    );
    let p = Pool::new(Units::new(7 * Q + 1).unwrap(), Units::new(2 * Q).unwrap()).unwrap();
    assert_eq!(
        registry::select([1; 32], [2; 32], p, Units::new(Q).unwrap(), 3)
            .unwrap()
            .power,
        7
    );
    assert!(registry::select([1; 32], [2; 32], p, Units::new(Q).unwrap(), 4).is_err());
    assert_eq!(
        (TRUST_SECONDS, EVIDENCE_SECONDS, UNBONDING_SECONDS),
        (5 * 86400, 6 * 86400, 7 * 86400)
    );
}
#[test]
fn native_funded_order_immutable_result_repeat_and_codec() {
    let f = fixture();
    let mut s = f.state.clone();
    let id = staged(&mut s);
    let anchor = s.checkpoint();
    let original = s.current();
    for h in 1..=241 {
        block(&mut s, h, 4_000_000);
        if h == 240 {
            assert_eq!(s.next(), original);
            assert_ne!(s.authority_at(242).unwrap(), original);
        }
        if h == 241 {
            assert_eq!(s.next(), s.authority_at(242).unwrap());
        }
    }
    assert_eq!(s.checkpoint(), anchor);
    let quote = s.pool;
    let units = s.requests[&id].pending.units;
    let expected = quote.exit(units).unwrap();
    let begun = s
        .begin_finalized(242, 242, 0, [22; 32], [99; 32], &[])
        .unwrap();
    assert_eq!(begun.exits, vec![id]);
    assert_eq!(s.pool, expected.0);
    assert_eq!(s.held, expected.1);
    assert!(s.encode().is_err());
    s.finish_finalized(4_000_000, 7).unwrap();
    let result = s.result(id).unwrap().clone();
    assert_eq!(result.quote_backing, quote.backing);
    assert_eq!(result.metadata.maturity_seconds, 249);
    assert_eq!(
        s.pool.backing,
        expected
            .0
            .backing
            .checked_add(Units::from_atoms(4_000_007).unwrap())
            .unwrap()
    );
    let bytes = s.encode().unwrap();
    assert!(
        s.begin_finalized(242, 242, 0, [22; 32], [99; 32], &[])
            .is_err()
    );
    assert_eq!(s.encode().unwrap(), bytes);
    let decoded = State::decode(&f.state.genesis, &f.trust, s.config, &bytes).unwrap();
    assert_eq!(decoded.encode().unwrap(), bytes);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(State::decode(&f.state.genesis, &f.trust, s.config, &trailing).is_err());
    let mut version = bytes.clone();
    version[6] = 2;
    assert!(State::decode(&f.state.genesis, &f.trust, s.config, &version).is_err());
    for n in [0, 8, 100, bytes.len() - 1] {
        assert!(State::decode(&f.state.genesis, &f.trust, s.config, &bytes[..n]).is_err());
    }
    assert!(s.closure_metadata(&result.metadata).is_err());
    for h in 243..=250 {
        block(&mut s, h, 4_000_000);
    }
    assert!(s.result(id) == Some(&result));
    let resolved = s.closure_metadata(&result.metadata).unwrap();
    let (carry, payout) = s.redeemed_metadata(&resolved).unwrap();
    assert_eq!(
        Units::from_atoms(payout)
            .unwrap()
            .checked_add(carry.units)
            .unwrap(),
        result.metadata.units
    );
    assert!(carry.units.get() < Q);
    let e = ObservedEvidence {
        identity: [91; 32],
        validator: None,
        offense_height: 240,
        offense_seconds: 240,
        offense_nanos: 0,
        finalized_height: 251,
        finalized_seconds: 251,
        finalized_nanos: 0,
        kind: 99,
    };
    s.begin_finalized(251, 251, 0, [24; 32], [99; 32], &[e])
        .unwrap();
    assert_eq!(s.evidence_status(), EvidenceStatus::Unresolved);
    assert!(s.redeemed_metadata(&resolved).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    assert!(s.encode().is_ok());
}
#[test]
fn current_context_owner_effect_refusal_and_genuine_adoption() {
    let f = fixture();
    let mut s = f.state.clone();
    let a = Artifacts::shared().unwrap();
    let (mut ledger, descriptor, trust) = initialized_ledger();
    let native_root = FieldBytes::new(ledger.root()).unwrap();
    let witness = Witness::adoption(
        s.binding(),
        s.checkpoint(),
        f.delegator,
        scalar(44).field(),
        s.initial_metadata(f.delegator).unwrap(),
        s.genesis.context().identity(),
        native_root,
    )
    .unwrap();
    let e = a.prove(&witness).unwrap();
    let checked = a.verify(&e).unwrap();
    // The SAME genuine proof must pass the maintained receipt/evaluator fold,
    // consume the actual entitlement, and append no ordinary native value.
    let crypto = crate::NativeCrypto::new();
    let entry = claim_receipt(&ledger, &e);
    let candidate = {
        let mut view = crate::state_view::MemoryView { ledger: &ledger };
        let mut evaluator = crate::state_view::Evaluator::new(
            &mut view,
            ledger.descriptor(),
            ledger.context(),
        );
        let bytes = evaluator.entry_payment(&entry).unwrap().to_vec();
        let mut candidate = cec_nam::operation::Candidate::decode(&bytes).unwrap();
        assert_eq!(
            evaluator.validate_candidate(&crypto, &bytes).unwrap(),
            candidate.identity().unwrap(),
        );
        assert!(
            evaluator
                .validate_candidate(&crypto, &bytes[..bytes.len() - 1])
                .is_err()
        );
        candidate.body.root = scalar(99);
        let cec_nam::operation::Kind::DposClaim { statement } = &mut candidate.body.kind else {
            panic!("claim fixture");
        };
        let mut wrong_root = cec_nam::dpos::Statement::decode(statement).unwrap();
        wrong_root.native_root = candidate.body.root;
        *statement = wrong_root.encode().unwrap();
        assert!(evaluator
            .validate_candidate(&crypto, &candidate.encode().unwrap())
            .is_err());
        // A read-only bare verdict never fabricates the mandatory CEC receipt.
        assert!(evaluator.validate_payment(&crypto, &bytes).is_err());
        bytes
    };
    let original_tree = ledger.tree_size();
    let context = crate::BlockContext {
        height: 1,
        engine_hash: Some([31; 32]),
        time: Some(crate::ConsensusTime {
            seconds: 100,
            nanos: 0,
        }),
    };
    let p = ledger.staking().unwrap().current();
    let power = crate::NativePower {
        consensus: p.consensus,
        power: p.power,
    };
    let native = crate::NativeBlockInput {
        current: vec![power.clone()],
        next: vec![power],
        evidence_hash: [32; 32],
        evidence: vec![],
    };
    let page_root = std::env::temp_dir().join(format!(
        "cec-i5-claim-pages-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let mut paged = crate::paged_state::PagedLedger::import_genesis(&page_root, &ledger).unwrap();
    let prepared = ledger
        .prepare_with_native_context(&crypto, context, &[entry.clone()], &native)
        .unwrap();
    let page_prepared = paged
        .prepare_with_native_context(&crypto, context, &[entry.clone()], &native)
        .unwrap();
    assert_eq!(prepared.state_hash(), page_prepared.state_hash());
    assert_eq!(prepared.staking().unwrap().commitments().len(), 1);
    assert_eq!(prepared.tree_size(), original_tree);
    ledger.activate(&prepared).unwrap();
    paged.activate(&page_prepared).unwrap();
    let row = paged.payment(0).unwrap();
    assert_eq!(row.payment, candidate);
    assert_eq!(
        (row.height, row.index, row.first_position),
        (1, 0, original_tree),
    );
    assert_eq!(
        row.tx,
        cec_nam::operation::Candidate::decode(&candidate)
            .unwrap()
            .identity()
            .unwrap(),
    );
    let page_head =
        crate::paged_state::PagedStateDescriptor::decode(&paged.public_root_descriptor().unwrap())
            .unwrap();
    drop(paged);
    let mut reopened = crate::paged_state::PagedLedger::open_nam(
        &page_root,
        &descriptor,
        f.state.genesis.bytes(),
        &trust,
        nam_artifacts(),
        &page_head,
    )
    .unwrap();
    assert_eq!(reopened.state_hash(), ledger.state_hash());
    assert_eq!(reopened.payment(0).unwrap().payment, candidate);
    assert_eq!(reopened.staking().unwrap().commitments().len(), 1);
    drop(reopened);
    std::fs::remove_dir_all(&page_root).unwrap();
    assert!(ledger.staking().unwrap().check(&e.statement).is_err());
    {
        let mut view = crate::state_view::MemoryView { ledger: &ledger };
        assert!(crate::state_view::Evaluator::new(
            &mut view,
            ledger.descriptor(),
            ledger.context(),
        )
        .validate_candidate(&crypto, &candidate)
        .is_err());
    }
    let next_context = crate::BlockContext {
        height: 2,
        engine_hash: Some([33; 32]),
        time: Some(crate::ConsensusTime {
            seconds: 101,
            nanos: 0,
        }),
    };
    assert!(
        ledger
            .prepare_with_native_context(&crypto, next_context, &[entry], &native)
            .is_err()
    );
    let mut wrong = e.statement.clone();
    wrong.binding = [3; 32];
    assert!(s.check(&wrong).is_err());
    wrong = e.statement.clone();
    wrong.genesis_owner = scalar(1);
    assert!(s.check(&wrong).is_err());
    wrong = e.statement.clone();
    wrong.outputs[0].1.units = Units::new(1).unwrap();
    assert!(s.check(&wrong).is_err());
    let before = s.encode().unwrap();
    assert_eq!(s.encode().unwrap(), before);
    s.apply_checked(&checked).unwrap();
    let after = s.encode().unwrap();
    assert!(s.apply_checked(&checked).is_err());
    assert_eq!(s.encode().unwrap(), after);
    let claim = witness.output_claims()[0].clone();
    let outputs = s
        .requested_metadata(
            &claim.metadata,
            Units::new(claim.metadata.units.get() / 2 + 1).unwrap(),
            claim
                .nullifier(s.binding(), Artifacts::profile(), scalar(44).field())
                .unwrap()
                .bytes(),
        )
        .unwrap();
    let tree = cec_nam::proof::NoteTree::new(s.commitments()).unwrap();
    let request = Witness::continuation(
        s.binding(),
        s.checkpoint(),
        tree.root(),
        &[claim],
        vec![tree.membership(0).unwrap()],
        scalar(44).field(),
        outputs,
        Action::RequestExit,
        None,
        s.genesis.context().identity(),
        native_root,
    )
    .unwrap();
    // A genuinely verified competing action has the SAME action-independent NF.
    let competing = Witness::continuation(
        s.binding(),
        s.checkpoint(),
        tree.root(),
        &[witness.output_claims()[0].clone()],
        vec![tree.membership(0).unwrap()],
        scalar(44).field(),
        cec_nam::dpos::split_metadata(&witness.output_claims()[0].metadata, Units::new(1).unwrap())
            .unwrap(),
        Action::Split,
        None,
        s.genesis.context().identity(),
        native_root,
    )
    .unwrap();
    let competing = a.verify(&a.prove(&competing).unwrap()).unwrap();
    let e = a.prove(&request).unwrap();
    let checked = a.verify(&e).unwrap();
    assert!(checked.statement().nullifiers == competing.statement().nullifiers);
    s.apply_checked(&checked).unwrap();
    assert!(matches!(s.apply_checked(&competing), Err(Reject::Conflict)));
    assert_eq!(s.requests.len(), 1);
    assert!(s.apply_checked(&checked).is_err());
}

#[test]
fn authenticated_floor_epoch_origin_and_production_maturity() {
    let f = fixture();
    let mut c = f.state.config;
    c.protocol_minimum = 1;
    assert!(State::initialize(&f.state.genesis, &f.trust, c).is_err());
    c.protocol_minimum = 2;
    c.initial_height = 11;
    c.trust_seconds = TRUST_SECONDS;
    c.evidence_seconds = EVIDENCE_SECONDS;
    c.unbonding_seconds = UNBONDING_SECONDS;
    let mut s = State::initialize(&f.state.genesis, &f.trust, c).unwrap();
    let id = staged(&mut s);
    for h in 11..=251 {
        block(&mut s, h, 4_000_000);
    }
    assert!(s.result(id).is_none());
    assert_eq!(s.requests[&id].effective_height, Some(252));
    block(&mut s, 252, 4_000_000);
    let result = s.result(id).unwrap().clone();
    assert_eq!(
        result.metadata.maturity_seconds,
        252 + u128::from(UNBONDING_SECONDS)
    );
    let maturity = u64::try_from(result.metadata.maturity_seconds).unwrap();
    s.begin_finalized(253, maturity - 1, 0, [11; 32], [99; 32], &[])
        .unwrap();
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    s.begin_finalized(254, maturity, 0, [12; 32], [99; 32], &[])
        .unwrap();
    assert!(s.closure_metadata(&result.metadata).is_ok());
    s.finish_finalized(4_000_000, 0).unwrap();
    let e = ObservedEvidence {
        identity: [93; 32],
        validator: Some(s.consensus),
        offense_height: 250,
        offense_seconds: 250,
        offense_nanos: 0,
        finalized_height: 255,
        finalized_seconds: maturity + 1,
        finalized_nanos: 0,
        kind: 1,
    };
    let assessment = s.evidence_assessment(&e).unwrap();
    assert_eq!(assessment.deadline_seconds, 250 + EVIDENCE_SECONDS);
    assert!(!assessment.timely);
    s.begin_finalized(255, maturity + 1, 0, [13; 32], [99; 32], &[e])
        .unwrap();
    assert_eq!(s.evidence_status(), EvidenceStatus::Unresolved);
    assert!(s.closure_metadata(&result.metadata).is_err());
    s.finish_finalized(4_000_000, 0).unwrap();
    assert!(s.encode().is_ok());
}

fn initialized_ledger() -> (crate::Ledger, Vec<u8>, crate::InitializationTrust) {
    let f = fixture();
    let config = f.state.config();
    let member = serde_json::json!({"cec_public_key_hex":hex::encode(SigningKey::from_bytes(&[52;32]).verifying_key().to_bytes()),"comet_public_key_hex":hex::encode(f.state.consensus),"transport_peer_id":libp2p_identity::Keypair::generate_ed25519().public().to_peer_id().to_string()});
    let bytes=cec_core::cj::encode(&serde_json::json!({"schema_version":"cec-network-dpos-i5-local-v1","genesis_artifact":hex::encode(f.trust.artifact),"profile_id":hex::encode(f.trust.proof),"roster":[member],"consensus_limits":{"max_transaction_bytes":cec_nam::operation::MAX_CANDIDATE,"max_frame_bytes":2*1024*1024,"max_checkpoint_bytes":8*1024*1024,"max_checkpoint_transactions":64},"resource_policy":{"weights":[1,1,1,1,1,1,1],"max_public_bytes":resource_policy().max_public_bytes,"max_work":resource_policy().max_work.to_string()},"staking":{"initial_height":config.initial_height,"protocol_minimum":config.protocol_minimum,"trust_seconds":config.trust_seconds,"evidence_seconds":config.evidence_seconds,"unbonding_seconds":config.unbonding_seconds,"local_profile_hex":hex::encode(config.local_profile)}})).unwrap();
    let trust = crate::InitializationTrust {
        genesis: f.trust,
        descriptor: crate::descriptor_digest(&bytes),
    };
    let ledger = crate::Ledger::initialize_nam(
        &crate::NativeCrypto::new(),
        nam_artifacts(),
        &bytes,
        f.state.genesis.bytes(),
        &trust,
    )
    .unwrap();
    (ledger, bytes, trust)
}
#[test]
fn common_memory_paged_finalized_subsidy_restart_and_preview_refusal() {
    let (mut ledger, descriptor, trust) = initialized_ledger();
    let crypto = crate::NativeCrypto::new();
    let before = ledger.state_hash();
    let issued = ledger.issued();
    let context = crate::BlockContext {
        height: 1,
        engine_hash: Some([71; 32]),
        time: Some(crate::ConsensusTime {
            seconds: 100,
            nanos: 333,
        }),
    };
    let preview = ledger.prepare_with_context(&crypto, context, &[]).unwrap();
    assert!(!preview.native_authenticated());
    assert!(ledger.activate(&preview).is_err());
    assert_eq!(ledger.state_hash(), before);
    assert_eq!(ledger.issued(), issued);
    let st = ledger.staking().unwrap();
    let power = |p: Power| crate::NativePower {
        consensus: p.consensus,
        power: p.power,
    };
    let native = crate::NativeBlockInput {
        current: vec![power(st.authority_at(1).unwrap())],
        next: vec![power(st.authority_at(2).unwrap())],
        evidence_hash: [72; 32],
        evidence: vec![],
    };
    let mut wrong = native.clone();
    wrong.current[0].power -= 1;
    assert!(
        ledger
            .prepare_with_native_context(&crypto, context, &[], &wrong)
            .is_err()
    );
    let root = std::env::temp_dir().join(format!(
        "cec-i5-staking-{}-{}",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos()
    ));
    let mut paged = crate::paged_state::PagedLedger::import_genesis(&root, &ledger).unwrap();
    let memory = ledger
        .prepare_with_native_context(&crypto, context, &[], &native)
        .unwrap();
    let pages = paged
        .prepare_with_native_context(&crypto, context, &[], &native)
        .unwrap();
    assert!(memory.native_authenticated());
    assert!(pages.native_authenticated());
    assert_eq!(memory.state_hash(), pages.state_hash());
    assert!(memory.native_block_input().unwrap() == Some(native.clone()));
    let tree = ledger.tree_size();
    ledger.activate(&memory).unwrap();
    paged.activate(&pages).unwrap();
    assert_eq!(ledger.issued(), issued + 4_000_000);
    assert_eq!(ledger.tree_size(), tree);
    assert_eq!(ledger.fees(), 0);
    assert_eq!(ledger.fee_holding(&[71; 32]).unwrap().amount, 0);
    assert_eq!(ledger.staking().unwrap().funded_subsidy_atoms(), 4_000_000);
    assert!(
        ledger
            .prepare_with_native_context(&crypto, context, &[], &native)
            .is_err()
    );
    let head =
        crate::paged_state::PagedStateDescriptor::decode(&paged.public_root_descriptor().unwrap())
            .unwrap();
    drop(paged);
    let reopened = crate::paged_state::PagedLedger::open_nam(
        &root,
        &descriptor,
        fixture().state.genesis.bytes(),
        &trust,
        nam_artifacts(),
        &head,
    )
    .unwrap();
    assert_eq!(reopened.state_hash(), ledger.state_hash());
    assert_eq!(reopened.staking().unwrap().nanos(), 333);
    assert_eq!(
        reopened.staking().unwrap().funded_subsidy_atoms(),
        4_000_000
    );
    drop(reopened);
    std::fs::remove_dir_all(&root).unwrap();
}

fn claim_receipt(ledger: &crate::Ledger, evidence: &cec_nam::dpos::Evidence) -> Vec<u8> {
    use cec_core::{
        certificate::{Certificate, Receipt, ReceiptProfile, Vote},
        wire::Phase,
    };
    let candidate = cec_nam::operation::Candidate {
        body: cec_nam::operation::Body {
            context: ledger.descriptor().nam_context().clone(),
            root: FieldBytes::new(ledger.root()).unwrap(),
            nullifiers: evidence.statement.nullifiers.clone(),
            outputs: evidence.statement.payout_commitment.into_iter().collect(),
            fee: 0,
            kind: cec_nam::operation::Kind::DposClaim {
                statement: evidence.statement.encode().unwrap(),
            },
        },
        proof: evidence.proof.clone(),
        signature: None,
    };
    let bytes = candidate.encode().unwrap();
    let tx = candidate.identity().unwrap();
    let roster = ledger.cec_roster_at(ledger.height() + 1).unwrap();
    let key = SigningKey::from_bytes(&[52; 32]);
    let certificate = |phase| {
        let vote = Vote {
            phase,
            tx,
            signer: 0,
            signature: key
                .sign(&roster.statement(&ledger.context(), phase, tx))
                .to_bytes(),
        };
        Certificate::collect(&ledger.context(), &roster, phase, tx, &[vote]).unwrap()
    };
    let receipt = Receipt::encode_selected(
        &bytes,
        &certificate(Phase::Reserve),
        &certificate(Phase::Publish),
        ReceiptProfile::Nam,
    )
    .unwrap();
    let mut entry = Vec::new();
    cec_core::wire::put_bytes(&mut entry, &receipt).unwrap();
    entry
}
#[test]
fn canonical_native_input_bounds_and_nanosecond_maturity() {
    let f = fixture();
    assert!(f.state.commitments().is_empty());
    assert!(!f.state.root().unwrap().is_zero());
    let mut s = f.state.clone();
    let id = staged(&mut s);
    for h in 1..=241 {
        block(&mut s, h, 4_000_000);
    }
    s.begin_finalized(242, 242, 123, [18; 32], [19; 32], &[])
        .unwrap();
    s.finish_finalized(4_000_000, 0).unwrap();
    let result = s.result(id).unwrap();
    assert_eq!(result.effective_nanos, 123);
    assert_eq!(result.metadata.maturity_seconds, 250);
    let input = s.finalized_native_input(242).unwrap();
    let bytes = input.encode().unwrap();
    assert!(crate::NativeBlockInput::decode(&bytes).unwrap() == input);
    let mut trailing = bytes.clone();
    trailing.push(0);
    assert!(crate::NativeBlockInput::decode(&trailing).is_err());
    let mut wrong = bytes;
    wrong[5] = 2;
    assert!(crate::NativeBlockInput::decode(&wrong).is_err());
    let mut duplicate = input.clone();
    duplicate.current.push(duplicate.current[0].clone());
    assert!(duplicate.encode().is_err());
    let mut empty = input;
    empty.current.clear();
    assert!(empty.encode().is_err());
    assert!(s.encode().is_ok());
}
